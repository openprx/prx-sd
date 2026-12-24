//! Signature updates through the SDK: `start_signature_update` against a
//! loopback HTTP server, with synthetic, inert archives.
//!
//! No test touches the real network: the server listens on 127.0.0.1 and the
//! SDK is pointed at it with `SignatureSource::Custom`.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
// Test fixtures build signature databases directly; shipped code goes through prx_sd_core::open_signature_db.
#![allow(clippy::disallowed_methods)]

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
    DataDirCause, ErrorCode, InstallStage, JobKind, Refusal, SdkError, SdkOptions, SignatureSource, UpdateEvent,
    UpdateLimits, UpdateOutcome, UpdateRequest,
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
    /// 200 with `Transfer-Encoding: chunked` (no length), 64 KiB chunks.
    Chunked(Vec<u8>),
    /// Headers with a length, part of the body, then silence.
    Stall { prefix: Vec<u8>, total: u64 },
    /// 200 with the body and its length, after running `act`: a change to
    /// the data directory while the update runs, after its start checks.
    BodyAfter {
        body: Vec<u8>,
        act: Arc<dyn Fn() + Send + Sync>,
    },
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
        Some(Reply::BodyAfter { body, act }) => {
            act();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(head.as_bytes()).await;
            sock.write_all(&body).await
        }
        Some(Reply::Chunked(body)) => {
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
                .await;
            for chunk in body.chunks(64 * 1024) {
                let _ = sock.write_all(format!("{:x}\r\n", chunk.len()).as_bytes()).await;
                let _ = sock.write_all(chunk).await;
                let _ = sock.write_all(b"\r\n").await;
            }
            sock.write_all(b"0\r\n\r\n").await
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
    fixture_in(server, limits, root_safe_tempdir())
}

/// A temporary directory for a data directory fixture. Run as root, it is
/// placed where the root rule (contract A28: every directory from `/` owned
/// by root and not writable by group or others, no sticky exception) holds:
/// the system temporary directory when it qualifies, otherwise `HOME` or the
/// directory of the test binary. A `TMPDIR` below `/tmp` (mode 1777) does
/// not qualify, and the product rightly refuses it as root.
fn root_safe_tempdir() -> tempfile::TempDir {
    if prx_sd_safefs::fsat::effective_uid() != 0 {
        return tempfile::tempdir().unwrap();
    }
    let qualifies = |dir: &std::path::Path| {
        prx_sd_safefs::fsat::walk(dir, 0)
            .is_ok_and(|walked| walked.missing.is_empty() && walked.chain.iter().all(|info| info.trusted))
    };
    let exe_dir = std::env::current_exe().unwrap().parent().unwrap().to_path_buf();
    let candidates = [
        Some(std::env::temp_dir()),
        std::env::var_os("HOME").map(std::path::PathBuf::from),
        Some(exe_dir),
    ];
    let base = candidates
        .into_iter()
        .flatten()
        .find(|dir| qualifies(dir))
        .unwrap_or_else(|| {
            panic!("run as root, the test needs TMPDIR, HOME or the target directory on a path only root can change")
        });
    tempfile::tempdir_in(base).unwrap()
}

/// [`fixture`] with the data directory at `<tmp>/data`.
fn fixture_in(
    server: &Server,
    limits: Option<UpdateLimits>,
    tmp: tempfile::TempDir,
) -> (tempfile::TempDir, prx_sd_sdk::Sdk, PathBuf) {
    let data = tmp.path().canonicalize().unwrap().join("data");
    build_data_tree(&data);
    let mut opts = SdkOptions::new(&data).with_signature_source(server.source());
    if let Some(limits) = limits {
        opts = opts.with_update_limits(limits);
    }
    let sdk = prx_sd_sdk::Sdk::open(opts).unwrap();
    (tmp, sdk, data)
}

/// The previous signature set of [`fixture`] at `data`.
fn build_data_tree(data: &Path) {
    fs::create_dir_all(data.join("yara/old")).unwrap();
    fs::write(data.join("yara/old.yar"), b"rule old { condition: false }\n").unwrap();
    fs::write(data.join("yara/old/deep.yar"), b"rule deep { condition: false }\n").unwrap();
    fs::create_dir_all(data.join("ioc")).unwrap();
    fs::write(data.join("ioc/old.txt"), b"198.51.100.1\n").unwrap();
    fs::create_dir_all(data.join("yara-local")).unwrap();
    fs::write(data.join("yara-local/mine.yar"), b"rule mine { condition: false }\n").unwrap();
    fs::create_dir_all(data.join("signatures")).unwrap();
    fs::write(data.join("signatures/commit_sha"), LOCAL).unwrap();
}

/// Every entry below `dir`: relative path to file contents, `None` for a
/// directory, the link target for a symbolic link. The update's lock file
/// (`.update.lock`, empty, created on the first install attempt and kept,
/// because removing a lock file races with the next locker) is left out
/// when it is a regular file; anything else at that name is listed.
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    if !dir.exists() {
        return out;
    }
    for entry in walkdir::WalkDir::new(dir).min_depth(1).sort_by_file_name() {
        let entry = entry.unwrap();
        let rel = entry.path().strip_prefix(dir).unwrap().to_path_buf();
        if rel == Path::new(".update.lock") && entry.file_type().is_file() {
            assert_eq!(fs::read(entry.path()).unwrap(), b"", "the lock file holds data");
            continue;
        }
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

/// Audit MF-1: a status read on a database that nothing in this process
/// holds open (as at a TUI start), then an update install in the same
/// process: the read closes its read-only environment, so the install's
/// read-write open (the hashes stage) neither waits for it nor fails.
#[tokio::test(flavor = "multi_thread")]
async fn status_read_then_update_install_in_one_process() {
    let server = valid_server().await;
    let (_tmp, sdk, data) = fixture(&server, None);
    let db = SignatureDatabase::open(&data.join("signatures")).unwrap();
    db.import_hashes(&[(prx_sd_signatures::hash::sha256_hash(b"inert"), "Test.Inert".into())])
        .unwrap();
    assert!(db.close(), "the fixture's database did not close");
    let info = sdk.engine_info().await.unwrap();
    assert_eq!(info.signature_db.map(|d| d.sha256_count), Some(1));

    // With the read-only handle left open, the hashes stage waits 5 s for
    // it and then fails the install.
    let (_events, result) = run(&sdk, install_req()).await;
    match result {
        Ok(UpdateOutcome::Updated { hashes_imported, .. }) => assert_eq!(hashes_imported, 1),
        other => panic!("the install failed after a status read: {other:?}"),
    }
    let info = sdk.engine_info().await.unwrap();
    assert_eq!(info.signature_db.map(|d| d.sha256_count), Some(2));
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
    let db = data.join("signatures/data.mdb");
    if nix::unistd::geteuid().is_root() {
        // Run as root (container), the root rule refuses a directory there
        // at the start of the job, before any request; it is put there
        // after the start checks, while the archive downloads, so that the
        // hashes stage is still the one that fails.
        server.set(
            "/tarball.tar.gz",
            Reply::BodyAfter {
                body: valid_archive().gzip(),
                act: Arc::new(move || fs::create_dir(&db).unwrap()),
            },
        );
    } else {
        fs::create_dir(&db).unwrap();
    }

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
    assert!(!data.join(".update.lock").exists(), "a check took the update lock");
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
            let hint = e.to_dto().hint.unwrap_or_default();
            assert!(
                hint.contains("update_server_url") && hint.contains("--from-dir"),
                "hint must not misdirect to `sd update` without clearing custom URL: {hint}"
            );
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

// ---------------------------------------------------------------------------
// Round 2 (security audit 2026-12-06)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn hard_linked_user_file_in_yara_is_not_carried_over() {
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
    let outside = tmp.path().canonicalize().unwrap().join("outside-secret");
    fs::write(&outside, b"secret, not a rule\n").unwrap();
    fs::hard_link(&outside, data.join("yara/linked.yar")).unwrap();

    run(&sdk, install_req()).await.1.unwrap();
    assert!(
        !data.join("yara/linked.yar").exists(),
        "a hard-linked file was copied by content"
    );
    assert_eq!(fs::read(&outside).unwrap(), b"secret, not a rule\n");
    // Single-link files of the user are still carried over.
    assert!(data.join("yara/old.yar").is_file());
}

#[tokio::test(flavor = "multi_thread")]
async fn many_empty_entries_are_refused_by_the_per_entry_charge() {
    let mut a = Archive::new();
    a.dir(&format!("{ROOT}/yara/"));
    for i in 0..400 {
        a.file(&format!("{ROOT}/yara/e{i}.yar"), b"");
    }
    let limits = UpdateLimits::new(64 * 1024 * 1024, 128 * 1024);
    let result = refused_update(a.gzip(), Some(limits)).await;
    assert_refused(&result, Refusal::ArchiveTooLarge);
    // The per-entry charge refuses, naming an entry; the stream cap would
    // refuse later without a name.
    match result {
        Err(SdkError::Refused { path: Some(path), .. }) => {
            assert!(path.as_path().starts_with(format!("{ROOT}/yara")), "{path:?}");
        }
        other => panic!("expected a refusal naming an entry, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn second_process_update_is_busy_while_one_runs() {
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
    let (_tmp, first, data) = fixture(&server, None);
    // A second `Sdk` on the same data directory stands in for a second
    // process: the job slots are per `Sdk`, the lock is on the directory.
    let second = prx_sd_sdk::Sdk::open(SdkOptions::new(&data).with_signature_source(server.source())).unwrap();

    let mut job = first.start_signature_update(install_req()).unwrap();
    tokio::time::timeout(LIMIT, async {
        while let Some(event) = job.next_event().await {
            if matches!(event, UpdateEvent::Downloading { .. }) {
                break;
            }
        }
    })
    .await
    .unwrap();
    let staging = staging_leftovers(&data);
    assert_eq!(staging.len(), 3, "{staging:?}");

    let (_events, result) = run(&second, install_req()).await;
    assert!(
        matches!(
            result,
            Err(SdkError::Busy {
                job: JobKind::SignatureUpdate
            })
        ),
        "{result:?}"
    );
    // The running update's staging directories were not taken for leftovers.
    assert_eq!(staging_leftovers(&data), staging);

    job.cancel();
    let result = tokio::time::timeout(LIMIT, job.wait()).await.unwrap();
    assert!(matches!(result, Err(SdkError::Cancelled)), "{result:?}");

    // The lock is released with the first job.
    server.set(
        "/tarball.tar.gz",
        Reply::Body {
            body: valid_archive().gzip(),
            content_length: true,
        },
    );
    let (_events, result) = run(&second, install_req()).await;
    assert!(matches!(result.unwrap(), UpdateOutcome::Updated { .. }));
    assert_no_staging(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn archive_without_yara_ioc_or_hashes_is_corrupt() {
    let mut a = Archive::new();
    a.file(&format!("{ROOT}/README.md"), b"nothing to install\n");
    let result = refused_update(a.gzip(), None).await;
    assert!(matches!(result, Err(SdkError::Corrupt { .. })), "{result:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn commits_response_over_the_cap_without_length_is_refused() {
    let server = Server::start().await;
    // Valid JSON (the up-to-date commit) padded past 1 MiB, sent chunked.
    let mut body = commits_json(LOCAL);
    body.extend(std::iter::repeat_n(b' ', 1024 * 1024 + 1));
    server.set("/commits", Reply::Chunked(body));
    server.set(
        "/tarball.tar.gz",
        Reply::Body {
            body: valid_archive().gzip(),
            content_length: true,
        },
    );
    let (_tmp, sdk, data) = fixture(&server, None);
    let before = snapshot(&data);
    let (_events, result) = run(&sdk, install_req()).await;
    assert!(matches!(result, Err(SdkError::Network { .. })), "{result:?}");
    assert_eq!(server.hits("/tarball.tar.gz"), 0);
    assert_eq!(snapshot(&data), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn cancel_during_extraction_stops_before_installing() {
    // Many entries, then one that would be refused: an extraction that does
    // not stop at the cancel reaches it and fails as `ArchiveEntryLink`.
    let mut a = valid_archive();
    a.dir(&format!("{ROOT}/yara/many/"));
    for i in 0..8000 {
        a.file(&format!("{ROOT}/yara/many/r{i}.yar"), b"rule r { condition: false }\n");
    }
    a.link(&format!("{ROOT}/yara/last.yar"), tar::EntryType::Symlink, "/etc/passwd");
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
            body: a.gzip(),
            content_length: true,
        },
    );
    let (_tmp, sdk, data) = fixture(&server, None);
    let before = snapshot(&data);

    let mut job = sdk.start_signature_update(install_req()).unwrap();
    let mut events = Vec::new();
    let result = tokio::time::timeout(LIMIT, async {
        while let Some(event) = job.next_event().await {
            if event == UpdateEvent::Extracting {
                job.cancel();
            }
            events.push(event);
        }
        job.wait().await
    })
    .await
    .unwrap();
    assert!(matches!(result, Err(SdkError::Cancelled)), "{result:?}");
    assert!(events.contains(&UpdateEvent::Extracting));
    assert!(!events.iter().any(|e| matches!(e, UpdateEvent::Installing { .. })));
    assert_eq!(snapshot(&data), before);
    assert_no_staging(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn nul_in_an_entry_name_is_corrupt() {
    let mut a = valid_archive();
    a.pax_path(format!("{ROOT}/yara/a\0b.yar").as_bytes(), b"x");
    let result = refused_update(a.gzip(), None).await;
    assert!(matches!(result, Err(SdkError::Corrupt { .. })), "{result:?}");
}

// ---------------------------------------------------------------------------
// Real root (`--ignored`, run in the isolated root container)
// ---------------------------------------------------------------------------

/// Snake-case name of a trust failure, as the refusal's cause names it.
fn reason_name(reason: prx_sd_safefs::error::SymlinkReason) -> String {
    use prx_sd_safefs::error::SymlinkReason;
    match reason {
        SymlinkReason::UntrustedMount => "untrusted_mount".to_string(),
        SymlinkReason::UntrustedOwner => "foreign_owner".to_string(),
        SymlinkReason::WritableByOthers => "writable_by_others".to_string(),
        other => format!("{other:?}"),
    }
}

/// A fresh directory (mode `0755`, owner 0) for one root test, created in
/// `$PRX_SD_ROOT_TEST_DIR` or, when unset, in `/`; never under `/tmp`, whose
/// sticky, world-writable directory fails the root rule. Fails loudly when
/// the base's own chain does not pass the rule (a FUSE or `nosuid` root file
/// system), so no test passes for the wrong reason.
fn root_test_base() -> tempfile::TempDir {
    assert_eq!(nix::unistd::geteuid().as_raw(), 0, "run as root");
    let parent = std::env::var_os("PRX_SD_ROOT_TEST_DIR").map_or_else(|| PathBuf::from("/"), PathBuf::from);
    let base = tempfile::Builder::new()
        .prefix("prx-sd-root-test-")
        .tempdir_in(&parent)
        .unwrap();
    std::os::unix::fs::chown(base.path(), Some(0), Some(0)).unwrap();
    fs::set_permissions(base.path(), fs::Permissions::from_mode(0o755)).unwrap();
    let path = base.path().canonicalize().unwrap();
    let walked = prx_sd_safefs::fsat::walk(&path, 0).unwrap();
    let mut at = PathBuf::from("/");
    let mut components = walked.physical.components().skip(1);
    for (i, info) in walked.chain.iter().enumerate() {
        if i > 0
            && let Some(component) = components.next()
        {
            at.push(component);
        }
        if let Some(reason) = prx_sd_safefs::fsat::untrusted_reason(info.uid, info.mode, info.mount_trusted, 0) {
            panic!(
                "root test base {} is not a trusted chain for root: {} at {}",
                path.display(),
                reason_name(reason),
                at.display()
            );
        }
    }
    base
}

/// Give every directory below and at `dir` mode `0755` and every file mode
/// `0644` (links untouched), so the tree does not depend on the umask.
fn normalise_modes(dir: &Path) {
    for entry in walkdir::WalkDir::new(dir) {
        let entry = entry.unwrap();
        let mode = match entry.file_type() {
            t if t.is_dir() => 0o755,
            t if t.is_file() => 0o644,
            _ => continue,
        };
        fs::set_permissions(entry.path(), fs::Permissions::from_mode(mode)).unwrap();
    }
}

/// [`fixture`] in a fresh [`root_test_base`], every entry root's with modes
/// `0755` and `0644`.
fn root_fixture(server: &Server) -> (tempfile::TempDir, prx_sd_sdk::Sdk, PathBuf) {
    let (base, sdk, data) = fixture_in(server, None, root_test_base());
    normalise_modes(&data);
    (base, sdk, data)
}

/// An SDK on `data_dir`, pointed at `server`.
fn sdk_on(server: &Server, data_dir: &Path) -> prx_sd_sdk::Sdk {
    prx_sd_sdk::Sdk::open(SdkOptions::new(data_dir).with_signature_source(server.source())).unwrap()
}

/// A server with the latest commit [`REMOTE`] and the valid archive.
async fn valid_server() -> Server {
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
    server
}

/// The result is `UntrustedDataDir` with `cause`, `owner` (when given) and
/// the physical path `path`.
fn assert_untrusted(result: &Result<UpdateOutcome, SdkError>, cause: DataDirCause, owner: Option<u32>, path: &Path) {
    match result {
        Err(SdkError::Refused {
            reason:
                Refusal::UntrustedDataDir {
                    cause: got,
                    owner: got_owner,
                },
            path: Some(got_path),
            ..
        }) => {
            assert_eq!(*got, cause, "{result:?}");
            if let Some(owner) = owner {
                assert_eq!(*got_owner, owner, "{result:?}");
            }
            assert_eq!(got_path.as_path(), path, "{result:?}");
        }
        other => panic!(
            "expected untrusted_data_dir ({cause:?}) at {}, got {other:?}",
            path.display()
        ),
    }
}

fn assert_no_hits(server: &Server) {
    assert_eq!(server.hits("/commits"), 0);
    assert_eq!(server.hits("/tarball.tar.gz"), 0);
}

/// Root on a data directory owned by uid 1000, with the audit's planted
/// `signatures/data.mdb` link, is refused before any request and nothing is
/// created.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root: run in the isolated root container"]
async fn root_update_on_a_user_owned_data_directory_is_refused() {
    let server = valid_server().await;
    let (base, sdk, data) = root_fixture(&server);
    let victim = base.path().canonicalize().unwrap().join("victim");
    std::os::unix::fs::symlink(&victim, data.join("signatures/data.mdb")).unwrap();
    for entry in walkdir::WalkDir::new(&data) {
        let entry = entry.unwrap();
        std::os::unix::fs::lchown(entry.path(), Some(1000), Some(1000)).unwrap();
    }
    let before = snapshot(&data);

    let (_events, result) = run(&sdk, install_req()).await;
    assert_untrusted(&result, DataDirCause::ForeignOwner, Some(1000), &data);
    assert_no_hits(&server);
    assert_eq!(snapshot(&data), before);
    assert!(fs::symlink_metadata(&victim).is_err(), "the link target was created");
}

/// A leftover staging directory owned by another user is not removed by
/// root's update.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root: run in the isolated root container"]
async fn root_update_keeps_a_leftover_staging_directory_of_another_user() {
    let server = valid_server().await;
    let (_base, sdk, data) = root_fixture(&server);
    let foreign = data.join(".update-staging-foreign");
    fs::create_dir(&foreign).unwrap();
    fs::write(foreign.join("f"), b"x").unwrap();
    std::os::unix::fs::lchown(&foreign, Some(1000), Some(1000)).unwrap();
    let own = data.join(".update-staging-own");
    fs::create_dir(&own).unwrap();

    run(&sdk, install_req()).await.1.unwrap();
    assert_eq!(fs::read(foreign.join("f")).unwrap(), b"x");
    assert!(!own.exists());
}

/// A root-owned, trusted tree is updated, and every entry the update
/// creates is root's.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root: run in the isolated root container"]
async fn root_update_on_a_root_owned_tree_installs_root_owned_files() {
    use std::os::unix::fs::MetadataExt;
    let server = valid_server().await;
    let (_base, sdk, data) = root_fixture(&server);

    let (_events, result) = run(&sdk, install_req()).await;
    assert!(matches!(result, Ok(UpdateOutcome::Updated { .. })), "{result:?}");
    for entry in walkdir::WalkDir::new(&data) {
        let entry = entry.unwrap();
        let meta = fs::symlink_metadata(entry.path()).unwrap();
        assert_eq!(meta.uid(), 0, "{:?}", entry.path());
    }
    for dir in ["yara", "ioc", "signatures"] {
        let meta = fs::symlink_metadata(data.join(dir)).unwrap();
        assert!(meta.is_dir(), "{dir}");
        assert_eq!(meta.mode() & 0o7777, 0o755, "{dir}");
    }
    let db = fs::symlink_metadata(data.join("signatures/data.mdb")).unwrap();
    assert!(db.is_file());
    assert_eq!(db.nlink(), 1);
    assert_no_staging(&data);
}

/// A link in a root-owned directory below a user's directory leads to a
/// root-owned tree: the physical chain decides, and the update writes only
/// there.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root: run in the isolated root container"]
async fn root_update_through_a_trusted_link_below_a_user_directory_is_accepted() {
    let server = valid_server().await;
    let base = root_test_base();
    let root = base.path().canonicalize().unwrap();
    let data = root.join("real/data");
    build_data_tree(&data);
    normalise_modes(&root.join("real"));
    fs::create_dir_all(root.join("u/sub")).unwrap();
    normalise_modes(&root.join("u"));
    std::os::unix::fs::chown(root.join("u"), Some(1000), Some(1000)).unwrap();
    std::os::unix::fs::symlink(&data, root.join("u/sub/link")).unwrap();
    let before = snapshot(&root.join("u"));

    let sdk = sdk_on(&server, &root.join("u/sub/link"));
    let (_events, result) = run(&sdk, install_req()).await;
    assert!(matches!(result, Ok(UpdateOutcome::Updated { .. })), "{result:?}");
    assert!(data.join("signatures/data.mdb").is_file());
    assert_eq!(fs::read_to_string(data.join("signatures/commit_sha")).unwrap(), REMOTE);
    assert_eq!(snapshot(&root.join("u")), before);
}

/// A root-owned data directory below a sticky, world-writable directory is
/// refused: no sticky exception.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root: run in the isolated root container"]
async fn root_update_under_a_sticky_directory_is_refused() {
    let server = valid_server().await;
    let base = root_test_base();
    let root = base.path().canonicalize().unwrap();
    let data = root.join("sticky/data");
    build_data_tree(&data);
    normalise_modes(&root.join("sticky"));
    fs::set_permissions(root.join("sticky"), fs::Permissions::from_mode(0o1777)).unwrap();
    let before = snapshot(&data);

    let sdk = sdk_on(&server, &data);
    let (_events, result) = run(&sdk, install_req()).await;
    assert_untrusted(&result, DataDirCause::WritableByOthers, Some(0), &root.join("sticky"));
    assert_no_hits(&server);
    assert_eq!(snapshot(&data), before);
}

/// Unmounts a test mount when dropped; lazily, so a descriptor a failed
/// test left open does not keep the mount.
#[cfg(target_os = "linux")]
struct Unmount(PathBuf);

#[cfg(target_os = "linux")]
impl Drop for Unmount {
    fn drop(&mut self) {
        let _ = std::process::Command::new("umount").arg("-l").arg(&self.0).status();
    }
}

/// A root-owned data tree on a `nosuid` tmpfs is refused: the mount's
/// ownership claims are not believed. Needs `CAP_SYS_ADMIN`.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root: run in the isolated root container"]
async fn root_update_on_a_nosuid_mount_is_refused() {
    let server = valid_server().await;
    let base = root_test_base();
    let root = base.path().canonicalize().unwrap();
    let mnt = root.join("mnt");
    fs::create_dir(&mnt).unwrap();
    let status = std::process::Command::new("mount")
        .args(["-t", "tmpfs", "-o", "nosuid,mode=0755", "tmpfs"])
        .arg(&mnt)
        .status()
        .unwrap();
    assert!(status.success(), "mount failed: {status}");
    let _unmount = Unmount(mnt.clone());
    let data = mnt.join("data");
    build_data_tree(&data);
    normalise_modes(&data);
    let before = snapshot(&data);

    let sdk = sdk_on(&server, &data);
    let (_events, result) = run(&sdk, install_req()).await;
    assert_untrusted(&result, DataDirCause::UntrustedMount, None, &mnt);
    assert_no_hits(&server);
    assert_eq!(snapshot(&data), before);
}

/// `signatures/data.mdb` hard-linked to a root file elsewhere is refused
/// before any request; the other file is unchanged.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root: run in the isolated root container"]
async fn root_update_refuses_a_hard_linked_data_mdb() {
    let server = valid_server().await;
    let (base, sdk, data) = root_fixture(&server);
    let victim = base.path().canonicalize().unwrap().join("victim");
    fs::write(&victim, b"victim bytes").unwrap();
    fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).unwrap();
    fs::hard_link(&victim, data.join("signatures/data.mdb")).unwrap();

    let (_events, result) = run(&sdk, install_req()).await;
    assert_untrusted(
        &result,
        DataDirCause::HardLinked,
        Some(0),
        &data.join("signatures/data.mdb"),
    );
    assert_no_hits(&server);
    assert_eq!(fs::read(&victim).unwrap(), b"victim bytes");
}

/// A `signatures/data.mdb` owned by another user is refused before any
/// request.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root: run in the isolated root container"]
async fn root_update_refuses_a_user_owned_data_mdb() {
    let server = valid_server().await;
    let (_base, sdk, data) = root_fixture(&server);
    let db = data.join("signatures/data.mdb");
    fs::write(&db, b"").unwrap();
    fs::set_permissions(&db, fs::Permissions::from_mode(0o644)).unwrap();
    std::os::unix::fs::chown(&db, Some(1000), Some(1000)).unwrap();
    let before = snapshot(&data);

    let (_events, result) = run(&sdk, install_req()).await;
    assert_untrusted(&result, DataDirCause::ForeignOwner, Some(1000), &db);
    assert_no_hits(&server);
    assert_eq!(snapshot(&data), before);
}

/// Audit F-R3-4, as the user on the user's own tree: a planted
/// `signatures/data.mdb` link is refused right before the database opens,
/// naming the physical path; the link target is never created and nothing
/// else changes.
#[tokio::test(flavor = "multi_thread")]
async fn planted_data_mdb_symlink_is_refused_before_the_database_opens() {
    let mut archive = Archive::new();
    archive.dir(&format!("{ROOT}/hashes/")).file(
        &format!("{ROOT}/hashes/list.txt"),
        format!("{LISTED_HASH} Test.Listed\n").as_bytes(),
    );
    let gz = archive.gzip();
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
            body: gz.clone(),
            content_length: true,
        },
    );
    let (tmp, sdk, data) = fixture(&server, None);
    let victim_dir = tmp.path().canonicalize().unwrap().join("victim");
    fs::create_dir(&victim_dir).unwrap();
    let victim = victim_dir.join("data.mdb");
    let link = data.join("signatures/data.mdb");
    let plant = {
        let (victim, link) = (victim.clone(), link.clone());
        move || std::os::unix::fs::symlink(&victim, &link).unwrap()
    };
    plant();
    let before = snapshot(&data);
    if nix::unistd::geteuid().is_root() {
        // Run as root (container), the root rule refuses the link at the
        // start of the job, before any request; it is planted after the
        // start checks instead, while the archive downloads, so that the
        // refusal under test is still the one before the database opens.
        fs::remove_file(&link).unwrap();
        server.set(
            "/tarball.tar.gz",
            Reply::BodyAfter {
                body: gz,
                act: Arc::new(plant),
            },
        );
    }

    let (_events, result) = run(&sdk, install_req()).await;
    match &result {
        Err(SdkError::Refused {
            reason: Refusal::Symlink,
            path: Some(path),
            ..
        }) => assert_eq!(path.as_path(), data.join("signatures/data.mdb").as_path()),
        other => panic!("expected a symlink refusal for data.mdb, got {other:?}"),
    }
    assert_eq!(server.hits("/tarball.tar.gz"), 1);
    assert!(fs::symlink_metadata(&victim).is_err(), "the link target was created");
    assert_eq!(snapshot(&data), before, "commit_sha, yara/ or ioc/ changed");
    assert_no_staging(&data);
}

// ---------------------------------------------------------------------------
// Round 3 (security audit 2026-12-06, round 2)
// ---------------------------------------------------------------------------

/// Run an update against a data directory whose `.update.lock` was replaced
/// by `plant`; it must be refused at once with `want`, naming the lock file,
/// with nothing changed.
async fn lock_refused(plant: impl FnOnce(&Path, &Path), want: Refusal) {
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
    let lock = data.join(".update.lock");
    plant(&lock, tmp.path());
    let before = snapshot(&data);
    let started = std::time::Instant::now();
    let (_events, result) = tokio::time::timeout(Duration::from_secs(20), run(&sdk, install_req()))
        .await
        .expect("the update blocked on the lock file");
    assert!(started.elapsed() < Duration::from_secs(20));
    match &result {
        Err(SdkError::Refused {
            reason,
            path: Some(path),
            ..
        }) => {
            assert_eq!(*reason, want, "{result:?}");
            assert_eq!(path.as_path(), lock.as_path());
        }
        other => panic!("expected a refusal naming the lock file, got {other:?}"),
    }
    assert_eq!(snapshot(&data), before);
    assert_eq!(server.hits("/tarball.tar.gz"), 0);
    assert_no_staging(&data);
}

#[tokio::test(flavor = "multi_thread")]
async fn lock_file_that_is_a_symlink_is_refused() {
    lock_refused(
        |lock, tmp| std::os::unix::fs::symlink(tmp.join("lock-target"), lock).unwrap(),
        Refusal::Symlink,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn lock_file_that_is_a_fifo_is_refused_without_blocking() {
    lock_refused(
        |lock, _| nix::unistd::mkfifo(lock, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap(),
        Refusal::NotARegularFile,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn lock_file_that_is_a_directory_is_refused() {
    lock_refused(|lock, _| fs::create_dir(lock).unwrap(), Refusal::NotARegularFile).await;
}

/// The audit's round-2 attack 2: a root-owned data directory whose
/// `signatures/` belongs to uid 1000 and holds a planted `data.mdb` link.
/// Refused before any request; the link target is never created.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root: run in the isolated root container"]
async fn root_update_with_a_user_owned_signatures_directory_is_refused() {
    let server = valid_server().await;
    let (base, sdk, data) = root_fixture(&server);
    let victim = base.path().canonicalize().unwrap().join("victim");
    std::os::unix::fs::symlink(&victim, data.join("signatures/data.mdb")).unwrap();
    std::os::unix::fs::lchown(data.join("signatures/data.mdb"), Some(1000), Some(1000)).unwrap();
    std::os::unix::fs::lchown(data.join("signatures"), Some(1000), Some(1000)).unwrap();
    let before = snapshot(&data);

    let (_events, result) = run(&sdk, install_req()).await;
    assert_untrusted(
        &result,
        DataDirCause::ForeignOwner,
        Some(1000),
        &data.join("signatures"),
    );
    assert_no_hits(&server);
    assert_eq!(snapshot(&data), before);
    assert!(fs::symlink_metadata(&victim).is_err(), "the link target was created");
}
