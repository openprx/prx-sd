//! Signature updates through the SDK: `start_signature_update` against a
//! loopback HTTP server, with synthetic, inert archives.
//!
//! No test touches the real network: the server listens on 127.0.0.1 and the
//! SDK is pointed at it with `SignatureSource::Custom`.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use flate2::Compression;
use flate2::write::GzEncoder;
use prx_sd_sdk::{
    ErrorCode, InstallStage, JobKind, Refusal, SdkError, SdkOptions, SignatureSource, UpdateEvent, UpdateLimits,
    UpdateOutcome, UpdateRequest,
};
use prx_sd_signatures::SignatureDatabase;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Generous bound for anything that must finish; CI runners are slow.
const LIMIT: Duration = Duration::from_secs(120);

const REMOTE: &str = "1111111111111111111111111111111111111111";
const LOCAL: &str = "2222222222222222222222222222222222222222";
const ROOT: &str = "prx-sd-signatures-main";
/// A hash the fixture archive lists, and its name.
const LISTED_HASH: &str = "aa00000000000000000000000000000000000000000000000000000000000001";

// ---------------------------------------------------------------------------
// Loopback HTTP server
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum Reply {
    /// 200 with the body; `content_length: false` sends no length and closes
    /// the connection after the body.
    Body { body: Vec<u8>, content_length: bool },
    /// A redirect to `location`.
    Redirect(String),
    /// Headers with a length, part of the body, then silence.
    Stall { prefix: Vec<u8>, total: u64 },
}

struct Server {
    base: String,
    routes: Arc<parking_lot::Mutex<HashMap<String, Reply>>>,
    hits: Arc<parking_lot::Mutex<HashMap<String, u32>>>,
    accept: tokio::task::JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

impl Server {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let routes: Arc<parking_lot::Mutex<HashMap<String, Reply>>> = Arc::default();
        let hits: Arc<parking_lot::Mutex<HashMap<String, u32>>> = Arc::default();
        let (r, h) = (Arc::clone(&routes), Arc::clone(&hits));
        let accept = tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                tokio::spawn(serve(sock, Arc::clone(&r), Arc::clone(&h)));
            }
        });
        Self {
            base,
            routes,
            hits,
            accept,
        }
    }

    fn set(&self, path: &str, reply: Reply) {
        self.routes.lock().insert(path.to_string(), reply);
    }

    fn hits(&self, path: &str) -> u32 {
        self.hits.lock().get(path).copied().unwrap_or(0)
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    fn source(&self) -> SignatureSource {
        SignatureSource::Custom {
            commits_api_url: self.url("/commits"),
            tarball_url: self.url("/tarball.tar.gz"),
        }
    }
}

async fn serve(
    mut sock: tokio::net::TcpStream,
    routes: Arc<parking_lot::Mutex<HashMap<String, Reply>>>,
    hits: Arc<parking_lot::Mutex<HashMap<String, u32>>>,
) {
    let mut head = Vec::new();
    let mut buf = [0_u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let Ok(n) = sock.read(&mut buf).await else { return };
        if n == 0 || head.len() > 64 * 1024 {
            return;
        }
        head.extend_from_slice(&buf[..n]);
    }
    let text = String::from_utf8_lossy(&head);
    let path = text.split_whitespace().nth(1).unwrap_or("/").to_string();
    *hits.lock().entry(path.clone()).or_insert(0) += 1;
    let reply = routes.lock().get(&path).cloned();
    let _ = match reply {
        None => {
            sock.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
        }
        Some(Reply::Body { body, content_length }) => {
            let head = if content_length {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
            } else {
                "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_string()
            };
            let _ = sock.write_all(head.as_bytes()).await;
            sock.write_all(&body).await
        }
        Some(Reply::Redirect(location)) => {
            let head =
                format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            sock.write_all(head.as_bytes()).await
        }
        Some(Reply::Stall { prefix, total }) => {
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {total}\r\nConnection: close\r\n\r\n");
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(&prefix).await;
            tokio::time::sleep(Duration::from_secs(600)).await;
            Ok(())
        }
    };
    let _ = sock.shutdown().await;
}

fn commits_json(sha: &str) -> Vec<u8> {
    format!(
        r#"[{{"sha":"{sha}","commit":{{"committer":{{"date":"2026-11-30T12:00:00Z"}},"message":"sync: update signatures\n\nbody"}}}}]"#
    )
    .into_bytes()
}

// ---------------------------------------------------------------------------
// Archives
// ---------------------------------------------------------------------------

/// A tar header with a raw name (no validation by the `tar` crate), so that
/// hostile names can be written.
fn raw_header(name: &[u8], kind: tar::EntryType, size: u64) -> tar::Header {
    let mut header = tar::Header::new_gnu();
    {
        let old = header.as_old_mut();
        old.name = [0; 100];
        old.name[..name.len()].copy_from_slice(name);
    }
    header.set_mode(if kind == tar::EntryType::Directory {
        0o755
    } else {
        0o644
    });
    header.set_size(size);
    header.set_entry_type(kind);
    header.set_mtime(0);
    header.set_cksum();
    header
}

/// One pax record `"<len> <key>=<value>\n"`, where `<len>` counts the whole
/// record.
fn pax_record(key: &str, value: &[u8]) -> Vec<u8> {
    let body_len = 1 + key.len() + 1 + value.len() + 1;
    let mut len = body_len + 1;
    while len.to_string().len() + body_len != len {
        len = len.to_string().len() + body_len;
    }
    let mut out = format!("{len} {key}=").into_bytes();
    out.extend_from_slice(value);
    out.push(b'\n');
    out
}

/// Builds a gzip-compressed tarball shaped like a GitHub archive.
struct Archive {
    tar: tar::Builder<Vec<u8>>,
}

impl Archive {
    /// A pax global header with the commit (as GitHub writes), then the root
    /// directory.
    fn new() -> Self {
        let mut tar = tar::Builder::new(Vec::new());
        let comment = pax_record("comment", REMOTE.as_bytes());
        let header = raw_header(
            b"pax_global_header",
            tar::EntryType::XGlobalHeader,
            comment.len() as u64,
        );
        tar.append(&header, comment.as_slice()).unwrap();
        let mut archive = Self { tar };
        archive.dir(&format!("{ROOT}/"));
        archive
    }

    fn dir(&mut self, name: &str) -> &mut Self {
        let header = raw_header(name.as_bytes(), tar::EntryType::Directory, 0);
        self.tar.append(&header, std::io::empty()).unwrap();
        self
    }

    fn file(&mut self, name: &str, data: &[u8]) -> &mut Self {
        self.raw(name.as_bytes(), tar::EntryType::Regular, data)
    }

    fn raw(&mut self, name: &[u8], kind: tar::EntryType, data: &[u8]) -> &mut Self {
        let header = raw_header(name, kind, data.len() as u64);
        self.tar.append(&header, data).unwrap();
        self
    }

    fn link(&mut self, name: &str, kind: tar::EntryType, target: &str) -> &mut Self {
        let mut header = raw_header(name.as_bytes(), kind, 0);
        header.set_link_name(target).unwrap();
        header.set_cksum();
        self.tar.append(&header, std::io::empty()).unwrap();
        self
    }

    /// An entry whose effective name comes from a GNU long-name record.
    fn gnu_long_name(&mut self, long: &[u8], data: &[u8]) -> &mut Self {
        let mut name = long.to_vec();
        name.push(0);
        self.raw(b"././@LongLink", tar::EntryType::GNULongName, &name);
        self.raw(
            format!("{ROOT}/yara/short.yar").as_bytes(),
            tar::EntryType::Regular,
            data,
        )
    }

    /// An entry whose effective name comes from a pax `path` record.
    fn pax_path(&mut self, path: &[u8], data: &[u8]) -> &mut Self {
        let record = pax_record("path", path);
        self.raw(b"PaxHeaders/x", tar::EntryType::XHeader, &record);
        self.raw(
            format!("{ROOT}/yara/short.yar").as_bytes(),
            tar::EntryType::Regular,
            data,
        )
    }

    fn gzip(self) -> Vec<u8> {
        let tar = self.tar.into_inner().unwrap();
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar).unwrap();
        gz.finish().unwrap()
    }
}

/// The standard valid archive: two rules (one nested), two IOC lists and a
/// hash list.
fn valid_archive() -> Archive {
    let mut a = Archive::new();
    a.dir(&format!("{ROOT}/yara/"))
        .file(&format!("{ROOT}/yara/new.yar"), b"rule new_rule { condition: false }\n")
        .dir(&format!("{ROOT}/yara/feed/"))
        .file(
            &format!("{ROOT}/yara/feed/nested.yar"),
            b"rule nested { condition: false }\n",
        )
        .dir(&format!("{ROOT}/ioc/"))
        .file(&format!("{ROOT}/ioc/ips.txt"), b"192.0.2.1\n")
        .file(&format!("{ROOT}/ioc/domains.txt"), b"example.invalid\n")
        .dir(&format!("{ROOT}/hashes/"))
        .dir(&format!("{ROOT}/hashes/sha256/"))
        .file(
            &format!("{ROOT}/hashes/sha256/list.txt"),
            format!("# comment\n{LISTED_HASH} Test.Listed\n\nnot-hex Bad\n").as_bytes(),
        )
        .file(&format!("{ROOT}/README.md"), b"not installed\n");
    a
}

// ---------------------------------------------------------------------------
// Data directory fixtures and snapshots
// ---------------------------------------------------------------------------

/// A data directory with a previous signature set (commit [`LOCAL`]), user
/// rules in `yara-local/`, and an SDK pointed at `server`.
fn fixture(server: &Server, limits: Option<UpdateLimits>) -> (tempfile::TempDir, prx_sd_sdk::Sdk, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().canonicalize().unwrap().join("data");
    fs::create_dir_all(data.join("yara/old")).unwrap();
    fs::write(data.join("yara/old.yar"), b"rule old { condition: false }\n").unwrap();
    fs::write(data.join("yara/old/deep.yar"), b"rule deep { condition: false }\n").unwrap();
    fs::create_dir_all(data.join("ioc")).unwrap();
    fs::write(data.join("ioc/old.txt"), b"198.51.100.1\n").unwrap();
    fs::create_dir_all(data.join("yara-local")).unwrap();
    fs::write(data.join("yara-local/mine.yar"), b"rule mine { condition: false }\n").unwrap();
    fs::create_dir_all(data.join("signatures")).unwrap();
    fs::write(data.join("signatures/commit_sha"), LOCAL).unwrap();
    let mut opts = SdkOptions::new(&data).with_signature_source(server.source());
    if let Some(limits) = limits {
        opts = opts.with_update_limits(limits);
    }
    let sdk = prx_sd_sdk::Sdk::open(opts).unwrap();
    (tmp, sdk, data)
}

/// Every entry below `dir`: relative path to file contents, `None` for a
/// directory, the link target for a symbolic link.
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    if !dir.exists() {
        return out;
    }
    for entry in walkdir::WalkDir::new(dir).min_depth(1).sort_by_file_name() {
        let entry = entry.unwrap();
        let rel = entry.path().strip_prefix(dir).unwrap().to_path_buf();
        let ft = entry.file_type();
        let value = if ft.is_symlink() {
            Some(
                fs::read_link(entry.path())
                    .unwrap()
                    .into_os_string()
                    .into_encoded_bytes(),
            )
        } else if ft.is_file() {
            Some(fs::read(entry.path()).unwrap())
        } else {
            None
        };
        out.insert(rel, value);
    }
    out
}

/// Names in the data directory that start with the staging prefix.
fn staging_leftovers(data: &Path) -> Vec<String> {
    fs::read_dir(data)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".update-staging-"))
        .collect()
}

fn assert_no_staging(data: &Path) {
    assert_eq!(staging_leftovers(data), Vec::<String>::new());
}

/// Run a job to the end: its events and its result.
async fn run(sdk: &prx_sd_sdk::Sdk, req: UpdateRequest) -> (Vec<UpdateEvent>, Result<UpdateOutcome, SdkError>) {
    let mut job = sdk.start_signature_update(req).unwrap();
    let mut events = Vec::new();
    let result = tokio::time::timeout(LIMIT, async {
        while let Some(event) = job.next_event().await {
            events.push(event);
        }
        job.wait().await
    })
    .await
    .expect("update job did not finish");
    (events, result)
}

fn install_req() -> UpdateRequest {
    UpdateRequest::default()
}

fn assert_refused(result: &Result<UpdateOutcome, SdkError>, want: Refusal) {
    match result {
        Err(SdkError::Refused { reason, .. }) => assert_eq!(*reason, want, "{result:?}"),
        other => panic!("expected refusal {want:?}, got {other:?}"),
    }
}

/// Serve `archive` and run an update that must fail; checks that the
/// previous `yara/`, `ioc/`, `yara-local/` and `commit_sha` are
/// byte-identical and no staging directory is left. Returns the result.
async fn refused_update(archive: Vec<u8>, limits: Option<UpdateLimits>) -> Result<UpdateOutcome, SdkError> {
    refused_update_with_events(archive, limits).await.1
}

/// [`refused_update`], with the job's events.
async fn refused_update_with_events(
    archive: Vec<u8>,
    limits: Option<UpdateLimits>,
) -> (Vec<UpdateEvent>, Result<UpdateOutcome, SdkError>) {
    let server = Server::start().await;
    server.set(
        "/commits",
        Reply::Body {
            body: commits_json(REMOTE),
            content_length: true,
        },
    );
    server.set(
        "/tarball.tar.gz",
        Reply::Body {
            body: archive,
            content_length: true,
        },
    );
    let (_tmp, sdk, data) = fixture(&server, limits);
    let before = snapshot(&data);
    let (events, result) = run(&sdk, install_req()).await;
    assert!(result.is_err(), "update succeeded: {result:?}");
    assert_eq!(snapshot(&data), before, "the data directory changed");
    assert_no_staging(&data);
    (events, result)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn valid_tarball_installs_yara_ioc_imports_hashes_and_writes_commit_last() {
    let server = Server::start().await;
    server.set(
        "/commits",
        Reply::Body {
            body: commits_json(REMOTE),
            content_length: true,
        },
    );
    server.set(
        "/tarball.tar.gz",
        Reply::Body {
            body: valid_archive().gzip(),
            content_length: true,
        },
    );
    let (_tmp, sdk, data) = fixture(&server, None);
    let local_rules = snapshot(&data.join("yara-local"));

    let (events, result) = run(&sdk, install_req()).await;
    let outcome = result.unwrap();
    // First update: no record yet, so the old rules are kept (copy over).
    assert_eq!(
        outcome,
        UpdateOutcome::Updated {
            commit: REMOTE.to_string(),
            yara_files: 4,
            ioc_files: 2,
            hashes_imported: 1,
        }
    );
    assert_eq!(events.last(), Some(&UpdateEvent::Finished(outcome)));
    assert_eq!(events.first(), Some(&UpdateEvent::Checking));
    assert!(events.iter().any(|e| matches!(
        e,
        UpdateEvent::RemoteVersion { commit, local_commit: Some(local), message_first_line, committed_at: Some(_) }
            if commit == REMOTE && local == LOCAL && message_first_line == "sync: update signatures"
    )));
    assert!(events.iter().any(|e| matches!(e, UpdateEvent::Downloading { .. })));
    let stages: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            UpdateEvent::Installing { stage, done } => Some((*stage, *done)),
            _ => None,
        })
        .collect();
    assert_eq!(
        stages,
        vec![
            (InstallStage::Yara, 0),
            (InstallStage::Yara, 4),
            (InstallStage::Ioc, 0),
            (InstallStage::Ioc, 2),
            (InstallStage::Hashes, 0),
            (InstallStage::Hashes, 1),
        ]
    );

    assert_eq!(
        fs::read(data.join("yara/new.yar")).unwrap(),
        b"rule new_rule { condition: false }\n"
    );
    assert_eq!(
        fs::read(data.join("yara/feed/nested.yar")).unwrap(),
        b"rule nested { condition: false }\n"
    );
    assert!(data.join("yara/old.yar").is_file());
    assert!(data.join("yara/old/deep.yar").is_file());
    // ioc/ is replaced as a whole.
    assert_eq!(
        snapshot(&data.join("ioc")).keys().cloned().collect::<Vec<_>>(),
        vec![PathBuf::from("domains.txt"), PathBuf::from("ips.txt")]
    );
    assert!(!data.join("README.md").exists());
    assert_eq!(snapshot(&data.join("yara-local")), local_rules);
    assert_eq!(fs::read_to_string(data.join("signatures/commit_sha")).unwrap(), REMOTE);

    let record: serde_json::Value =
        serde_json::from_slice(&fs::read(data.join("signatures/yara-installed.json")).unwrap()).unwrap();
    let files = record.get("files").unwrap().as_object().unwrap();
    assert_eq!(files.keys().collect::<Vec<_>>(), vec!["feed/nested.yar", "new.yar"]);

    // Normalised modes: directories 0755, files 0644.
    let mode = |p: &str| fs::metadata(data.join(p)).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode("yara"), 0o755);
    assert_eq!(mode("yara/feed"), 0o755);
    assert_eq!(mode("yara/new.yar"), 0o644);
    assert_eq!(mode("ioc"), 0o755);

    let db = SignatureDatabase::open(&data.join("signatures")).unwrap();
    let hash: Vec<u8> = (0..LISTED_HASH.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&LISTED_HASH[i..i + 2], 16).unwrap())
        .collect();
    assert_eq!(db.sha256_lookup_raw(&hash).unwrap().as_deref(), Some("Test.Listed"));
    assert_no_staging(&data);
    assert_eq!(server.hits("/tarball.tar.gz"), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn commit_sha_is_not_written_when_a_later_stage_fails() {
    let server = Server::start().await;
    server.set(
        "/commits",
        Reply::Body {
            body: commits_json(REMOTE),
            content_length: true,
        },
    );
    server.set(
        "/tarball.tar.gz",
        Reply::Body {
            body: valid_archive().gzip(),
            content_length: true,
        },
    );
    let (_tmp, sdk, data) = fixture(&server, None);
    // The database cannot be opened: the hashes stage, which follows the
    // yara and ioc swaps, fails.
    fs::create_dir(data.join("signatures/data.mdb")).unwrap();

    let (_events, result) = run(&sdk, install_req()).await;
    assert!(result.is_err(), "{result:?}");
    assert!(
        data.join("yara/new.yar").is_file(),
        "yara was not installed before the hashes stage"
    );
    assert_eq!(fs::read_to_string(data.join("signatures/commit_sha")).unwrap(), LOCAL);
    assert_no_staging(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn check_only_changes_nothing_on_disk() {
    let server = Server::start().await;
    server.set(
        "/commits",
        Reply::Body {
            body: commits_json(REMOTE),
            content_length: true,
        },
    );
    server.set(
        "/tarball.tar.gz",
        Reply::Body {
            body: valid_archive().gzip(),
            content_length: true,
        },
    );
    let (_tmp, sdk, data) = fixture(&server, None);
    // A leftover staging directory is not removed by a check either.
    fs::create_dir(data.join(".update-staging-leftover")).unwrap();
    let before = snapshot(&data);

    let req = UpdateRequest {
        check_only: true,
        force: true,
    };
    let (_events, result) = run(&sdk, req).await;
    assert_eq!(
        result.unwrap(),
        UpdateOutcome::UpdateAvailable {
            local: Some(LOCAL.to_string()),
            remote: REMOTE.to_string(),
        }
    );
    assert_eq!(snapshot(&data), before);
    assert_eq!(server.hits("/tarball.tar.gz"), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn up_to_date_returns_without_download() {
    let server = Server::start().await;
    server.set(
        "/commits",
        Reply::Body {
            body: commits_json(LOCAL),
            content_length: true,
        },
    );
    server.set(
        "/tarball.tar.gz",
        Reply::Body {
            body: valid_archive().gzip(),
            content_length: true,
        },
    );
    let (_tmp, sdk, data) = fixture(&server, None);
    let before = snapshot(&data);

    let (events, result) = run(&sdk, install_req()).await;
    assert_eq!(
        result.unwrap(),
        UpdateOutcome::UpToDate {
            commit: LOCAL.to_string()
        }
    );
    assert!(!events.iter().any(|e| matches!(e, UpdateEvent::Downloading { .. })));
    assert_eq!(server.hits("/commits"), 1);
    assert_eq!(server.hits("/tarball.tar.gz"), 0);
    assert_eq!(snapshot(&data), before);

    // `force` installs anyway.
    let req = UpdateRequest {
        check_only: false,
        force: true,
    };
    let (_events, result) = run(&sdk, req).await;
    assert!(matches!(result.unwrap(), UpdateOutcome::Updated { .. }));
    assert_eq!(server.hits("/tarball.tar.gz"), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn absolute_path_entry_is_refused() {
    let mut a = valid_archive();
    a.raw(b"/tmp/prx-sd-update-test-absolute", tar::EntryType::Regular, b"x");
    let result = refused_update(a.gzip(), None).await;
    assert_refused(&result, Refusal::ArchiveEntryEscapes);
}

#[tokio::test(flavor = "multi_thread")]
async fn parent_dir_entry_is_refused() {
    let mut a = valid_archive();
    a.raw(
        format!("{ROOT}/yara/../../escape.yar").as_bytes(),
        tar::EntryType::Regular,
        b"x",
    );
    let result = refused_update(a.gzip(), None).await;
    assert_refused(&result, Refusal::ArchiveEntryEscapes);
}

#[tokio::test(flavor = "multi_thread")]
async fn gnu_long_name_with_parent_dir_is_refused() {
    let mut a = valid_archive();
    let long = format!("{ROOT}/yara/{}/../../../../escape.yar", "d".repeat(120));
    a.gnu_long_name(long.as_bytes(), b"x");
    let result = refused_update(a.gzip(), None).await;
    assert_refused(&result, Refusal::ArchiveEntryEscapes);
}

#[tokio::test(flavor = "multi_thread")]
async fn gnu_long_name_absolute_is_refused() {
    let mut a = valid_archive();
    let long = format!("/tmp/{}/escape.yar", "d".repeat(120));
    a.gnu_long_name(long.as_bytes(), b"x");
    let result = refused_update(a.gzip(), None).await;
    assert_refused(&result, Refusal::ArchiveEntryEscapes);
}

#[tokio::test(flavor = "multi_thread")]
async fn pax_path_with_parent_dir_is_refused() {
    let mut a = valid_archive();
    a.pax_path(format!("{ROOT}/yara/../../escape.yar").as_bytes(), b"x");
    let result = refused_update(a.gzip(), None).await;
    assert_refused(&result, Refusal::ArchiveEntryEscapes);
}

#[tokio::test(flavor = "multi_thread")]
async fn pax_path_absolute_is_refused() {
    let mut a = valid_archive();
    a.pax_path(b"/tmp/prx-sd-update-test-pax", b"x");
    let result = refused_update(a.gzip(), None).await;
    assert_refused(&result, Refusal::ArchiveEntryEscapes);
}

#[tokio::test(flavor = "multi_thread")]
async fn symlink_entry_is_refused() {
    let mut a = valid_archive();
    a.link(&format!("{ROOT}/yara/link.yar"), tar::EntryType::Symlink, "/etc/passwd");
    let result = refused_update(a.gzip(), None).await;
    assert_refused(&result, Refusal::ArchiveEntryLink);
}

#[tokio::test(flavor = "multi_thread")]
async fn hard_link_entry_is_refused() {
    let mut a = valid_archive();
    a.link(
        &format!("{ROOT}/yara/hard.yar"),
        tar::EntryType::Link,
        &format!("{ROOT}/yara/new.yar"),
    );
    let result = refused_update(a.gzip(), None).await;
    assert_refused(&result, Refusal::ArchiveEntryLink);
}

#[tokio::test(flavor = "multi_thread")]
async fn device_and_fifo_entries_are_refused() {
    for kind in [tar::EntryType::Char, tar::EntryType::Block, tar::EntryType::Fifo] {
        let mut a = valid_archive();
        a.raw(format!("{ROOT}/yara/special").as_bytes(), kind, b"");
        let result = refused_update(a.gzip(), None).await;
        assert_refused(&result, Refusal::ArchiveEntryLink);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn entry_over_the_unpacked_cap_is_refused() {
    let mut a = valid_archive();
    a.file(&format!("{ROOT}/yara/big.yar"), &vec![b'a'; 200 * 1024]);
    let limits = UpdateLimits::new(64 * 1024 * 1024, 128 * 1024);
    let result = refused_update(a.gzip(), Some(limits)).await;
    assert_refused(&result, Refusal::ArchiveTooLarge);
    // Refused on the declared size, before the entry is read (the stream cap
    // would refuse later, without naming the entry).
    match result {
        Err(SdkError::Refused { path: Some(path), .. }) => {
            assert_eq!(path.as_path(), Path::new(&format!("{ROOT}/yara/big.yar")));
        }
        other => panic!("expected a refusal naming the entry, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn unpacked_stream_over_the_cap_is_refused() {
    // The bytes are in a pax global header, which carries no file: only the
    // cap on the decompressed stream sees them.
    let mut a = Archive::new();
    let mut big = Vec::new();
    while big.len() < 200 * 1024 {
        big.extend_from_slice(&pax_record("comment", &[b'c'; 1000]));
    }
    a.raw(b"pax_global_header", tar::EntryType::XGlobalHeader, &big);
    a.dir(&format!("{ROOT}/yara/"))
        .file(&format!("{ROOT}/yara/new.yar"), b"rule new_rule { condition: false }\n");
    let limits = UpdateLimits::new(64 * 1024 * 1024, 128 * 1024);
    let result = refused_update(a.gzip(), Some(limits)).await;
    assert_refused(&result, Refusal::ArchiveTooLarge);
}

#[tokio::test(flavor = "multi_thread")]
async fn download_over_the_cap_is_refused_by_content_length() {
    let archive = valid_archive().gzip();
    let limits = UpdateLimits::new(archive.len() as u64 - 1, 64 * 1024 * 1024);
    let (events, result) = refused_update_with_events(archive, Some(limits)).await;
    assert_refused(&result, Refusal::ArchiveTooLarge);
    // Refused on the announced length, before any byte is read.
    assert!(!events.iter().any(|e| matches!(e, UpdateEvent::Downloading { .. })));
}

#[tokio::test(flavor = "multi_thread")]
async fn download_over_the_cap_is_refused_while_streaming() {
    let server = Server::start().await;
    let archive = valid_archive().gzip();
    server.set(
        "/commits",
        Reply::Body {
            body: commits_json(REMOTE),
            content_length: true,
        },
    );
    server.set(
        "/tarball.tar.gz",
        Reply::Body {
            body: archive.clone(),
            content_length: false,
        },
    );
    let limits = UpdateLimits::new(archive.len() as u64 - 1, 64 * 1024 * 1024);
    let (_tmp, sdk, data) = fixture(&server, Some(limits));
    let before = snapshot(&data);
    let (_events, result) = run(&sdk, install_req()).await;
    assert_refused(&result, Refusal::ArchiveTooLarge);
    assert_eq!(snapshot(&data), before);
    assert_no_staging(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn truncated_gzip_leaves_the_previous_set_intact() {
    let archive = valid_archive().gzip();
    let half = archive[..archive.len() / 2].to_vec();
    let result = refused_update(half, None).await;
    assert!(matches!(result, Err(SdkError::Corrupt { .. })), "{result:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn gzip_without_its_trailer_is_corrupt() {
    // The tar stream is complete; only the gzip trailer (CRC and length) is
    // missing.
    let archive = valid_archive().gzip();
    let cut = archive[..archive.len() - 8].to_vec();
    let result = refused_update(cut, None).await;
    assert!(matches!(result, Err(SdkError::Corrupt { .. })), "{result:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn archive_with_two_roots_is_corrupt() {
    let mut a = valid_archive();
    a.file("other-root/yara/x.yar", b"x");
    let result = refused_update(a.gzip(), None).await;
    assert!(matches!(result, Err(SdkError::Corrupt { .. })), "{result:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn update_server_url_set_returns_not_supported() {
    let server = Server::start().await;
    server.set(
        "/commits",
        Reply::Body {
            body: commits_json(REMOTE),
            content_length: true,
        },
    );
    let (_tmp, sdk, data) = fixture(&server, None);
    fs::write(
        data.join("config.json"),
        br#"{"update_server_url": "https://updates.example.org"}"#,
    )
    .unwrap();
    let before = snapshot(&data);
    let (_events, result) = run(&sdk, install_req()).await;
    match result {
        Err(e @ SdkError::NotSupported { .. }) => {
            assert_eq!(e.code(), ErrorCode::NotSupported);
            assert_eq!(e.to_dto().hint.as_deref(), Some("run `sd update`"));
        }
        other => panic!("expected NotSupported, got {other:?}"),
    }
    assert_eq!(server.hits("/commits"), 0);
    assert_eq!(snapshot(&data), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn non_loopback_http_custom_url_is_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let source = SignatureSource::Custom {
        commits_api_url: "http://updates.example.org/commits".to_string(),
        tarball_url: "http://updates.example.org/tarball.tar.gz".to_string(),
    };
    let sdk = prx_sd_sdk::Sdk::open(SdkOptions::new(tmp.path()).with_signature_source(source)).unwrap();
    let result = sdk.start_signature_update(install_req());
    assert!(
        matches!(
            result,
            Err(SdkError::InvalidInput {
                field: "signature_source",
                ..
            })
        ),
        "{result:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn redirect_to_non_loopback_http_is_refused() {
    let server = Server::start().await;
    server.set(
        "/commits",
        Reply::Body {
            body: commits_json(REMOTE),
            content_length: true,
        },
    );
    // Refused by the redirect policy before any connection is made.
    server.set(
        "/tarball.tar.gz",
        Reply::Redirect("http://updates.example.org/x.tar.gz".to_string()),
    );
    let (_tmp, sdk, data) = fixture(&server, None);
    let before = snapshot(&data);
    let (_events, result) = run(&sdk, install_req()).await;
    assert!(matches!(result, Err(SdkError::Network { .. })), "{result:?}");
    assert_eq!(snapshot(&data), before);
    assert_no_staging(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn second_update_drops_stale_installed_files_and_keeps_user_files() {
    let server = Server::start().await;
    server.set(
        "/commits",
        Reply::Body {
            body: commits_json(REMOTE),
            content_length: true,
        },
    );
    server.set(
        "/tarball.tar.gz",
        Reply::Body {
            body: valid_archive().gzip(),
            content_length: true,
        },
    );
    let (_tmp, sdk, data) = fixture(&server, None);
    run(&sdk, install_req()).await.1.unwrap();

    // The user edits one installed rule and adds one of their own.
    fs::write(data.join("yara/feed/nested.yar"), b"rule edited { condition: false }\n").unwrap();
    fs::write(data.join("yara/feed/user.yar"), b"rule user { condition: false }\n").unwrap();

    // Upstream drops both files of the first update.
    let next = "3333333333333333333333333333333333333333";
    let mut a = Archive::new();
    a.dir(&format!("{ROOT}/yara/")).file(
        &format!("{ROOT}/yara/second.yar"),
        b"rule second { condition: false }\n",
    );
    server.set(
        "/commits",
        Reply::Body {
            body: commits_json(next),
            content_length: true,
        },
    );
    server.set(
        "/tarball.tar.gz",
        Reply::Body {
            body: a.gzip(),
            content_length: true,
        },
    );
    run(&sdk, install_req()).await.1.unwrap();

    assert!(!data.join("yara/new.yar").exists(), "unchanged stale file kept");
    assert_eq!(
        fs::read(data.join("yara/feed/nested.yar")).unwrap(),
        b"rule edited { condition: false }\n"
    );
    assert!(data.join("yara/feed/user.yar").is_file());
    assert!(data.join("yara/second.yar").is_file());
    assert!(data.join("yara/old.yar").is_file());
    assert!(data.join("yara-local/mine.yar").is_file());
    // No ioc/ in the archive: the previous one stays.
    assert!(data.join("ioc/ips.txt").is_file());
    assert_eq!(fs::read_to_string(data.join("signatures/commit_sha")).unwrap(), next);
}

#[tokio::test(flavor = "multi_thread")]
async fn leftover_staging_directories_are_removed_without_following_links() {
    let server = Server::start().await;
    server.set(
        "/commits",
        Reply::Body {
            body: commits_json(REMOTE),
            content_length: true,
        },
    );
    server.set(
        "/tarball.tar.gz",
        Reply::Body {
            body: valid_archive().gzip(),
            content_length: true,
        },
    );
    let (tmp, sdk, data) = fixture(&server, None);
    fs::create_dir_all(data.join(".update-staging-old/a/b")).unwrap();
    fs::write(data.join(".update-staging-old/a/b/f"), b"x").unwrap();
    let outside = tmp.path().canonicalize().unwrap().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("keep"), b"keep").unwrap();
    std::os::unix::fs::symlink(&outside, data.join(".update-staging-link")).unwrap();

    run(&sdk, install_req()).await.1.unwrap();
    assert!(!data.join(".update-staging-old").exists());
    assert_eq!(fs::read(outside.join("keep")).unwrap(), b"keep");
    assert!(
        fs::symlink_metadata(data.join(".update-staging-link"))
            .unwrap()
            .is_symlink()
    );
    assert_eq!(staging_leftovers(&data), vec![".update-staging-link".to_string()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn yara_symlink_in_the_data_directory_is_refused_and_not_followed() {
    let server = Server::start().await;
    server.set(
        "/commits",
        Reply::Body {
            body: commits_json(REMOTE),
            content_length: true,
        },
    );
    server.set(
        "/tarball.tar.gz",
        Reply::Body {
            body: valid_archive().gzip(),
            content_length: true,
        },
    );
    let (tmp, sdk, data) = fixture(&server, None);
    let outside = tmp.path().canonicalize().unwrap().join("outside-yara");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("theirs.yar"), b"rule theirs { condition: false }\n").unwrap();
    fs::remove_dir_all(data.join("yara")).unwrap();
    std::os::unix::fs::symlink(&outside, data.join("yara")).unwrap();
    let before = snapshot(&data);
    let outside_before = snapshot(&outside);

    let (_events, result) = run(&sdk, install_req()).await;
    assert_refused(&result, Refusal::Symlink);
    assert_eq!(snapshot(&data), before);
    assert_eq!(snapshot(&outside), outside_before);
    assert_no_staging(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn one_update_at_a_time_and_cancel_during_download_cleans_up() {
    let server = Server::start().await;
    server.set(
        "/commits",
        Reply::Body {
            body: commits_json(REMOTE),
            content_length: true,
        },
    );
    server.set(
        "/tarball.tar.gz",
        Reply::Stall {
            prefix: vec![0x1f; 100],
            total: 1_000_000,
        },
    );
    let (_tmp, sdk, data) = fixture(&server, None);
    let before = snapshot(&data);

    let mut job = sdk.start_signature_update(install_req()).unwrap();
    let busy = sdk.start_signature_update(install_req());
    assert!(
        matches!(
            busy,
            Err(SdkError::Busy {
                job: JobKind::SignatureUpdate
            })
        ),
        "{busy:?}"
    );

    // Wait until the download has started, then cancel.
    tokio::time::timeout(LIMIT, async {
        while let Some(event) = job.next_event().await {
            if matches!(event, UpdateEvent::Downloading { .. }) {
                break;
            }
        }
    })
    .await
    .unwrap();
    job.cancel();
    let result = tokio::time::timeout(LIMIT, job.wait()).await.unwrap();
    assert!(matches!(result, Err(SdkError::Cancelled)), "{result:?}");
    assert_eq!(snapshot(&data), before);
    assert_no_staging(&data);

    // The slot is free again.
    server.set(
        "/commits",
        Reply::Body {
            body: commits_json(LOCAL),
            content_length: true,
        },
    );
    let (_events, result) = run(&sdk, install_req()).await;
    assert!(matches!(result.unwrap(), UpdateOutcome::UpToDate { .. }));
}
