//! Adblock: status, enable and disable through an injected hosts file, sync,
//! check and the block log. Nothing here touches the real hosts file or the
//! network: lists are served by a loopback server or pre-filled in the cache.

use std::io::{BufWriter, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;

use prx_sd_sdk::{AdblockCategory, AdblockStatus, ErrorCode, Refusal, Sdk, SdkError, SdkOptions};

const ORIGINAL_HOSTS: &[u8] = b"127.0.0.1 localhost\n::1 localhost\n# my own line\n10.0.0.5 nas.lan\n";

/// A temporary directory for a data directory fixture. Run as root, it is
/// placed where only root can change any directory above it, so the data
/// directory is trusted (as in `tests/update.rs`): the system temporary
/// directory when it qualifies, otherwise `HOME` or the directory of the
/// test binary.
#[allow(clippy::unwrap_used, clippy::panic)]
fn root_safe_tempdir() -> tempfile::TempDir {
    #[cfg(unix)]
    if prx_sd_safefs::fsat::effective_uid() == 0 {
        let qualifies = |dir: &Path| {
            prx_sd_safefs::fsat::walk(dir, 0)
                .is_ok_and(|walked| walked.missing.is_empty() && walked.chain.iter().all(|info| info.trusted))
        };
        let exe_dir = std::env::current_exe().unwrap().parent().unwrap().to_path_buf();
        let candidates = [
            Some(std::env::temp_dir()),
            std::env::var_os("HOME").map(PathBuf::from),
            Some(exe_dir),
        ];
        let base = candidates
            .into_iter()
            .flatten()
            .find(|dir| qualifies(dir))
            .unwrap_or_else(|| {
                panic!(
                    "run as root, the test needs TMPDIR, HOME or the target directory on a path only root can change"
                )
            });
        return tempfile::tempdir_in(base).unwrap();
    }
    tempfile::tempdir().unwrap()
}

/// A data directory, a hosts file with `hosts` as content, and an SDK on both.
#[allow(clippy::unwrap_used)]
fn setup(hosts: &[u8]) -> (tempfile::TempDir, Sdk, PathBuf) {
    let tmp = root_safe_tempdir();
    let root = tmp.path().canonicalize().unwrap();
    let data_dir = root.join("data");
    std::fs::create_dir(&data_dir).unwrap();
    let hosts_path = root.join("hosts");
    std::fs::write(&hosts_path, hosts).unwrap();
    let sdk = Sdk::open(SdkOptions::new(data_dir).with_hosts_file(&hosts_path)).unwrap();
    (tmp, sdk, hosts_path)
}

fn adblock_dir(sdk: &Sdk) -> PathBuf {
    sdk.data_paths().adblock.as_path().to_path_buf()
}

/// Write `adblock_config.json` with the given `(name, url)` sources, all
/// enabled, with a sync interval long enough that cached lists stay fresh.
#[allow(clippy::unwrap_used)]
fn write_config(sdk: &Sdk, sources: &[(&str, &str)]) {
    let dir = adblock_dir(sdk);
    std::fs::create_dir_all(dir.join("lists")).unwrap();
    let sources: Vec<_> = sources
        .iter()
        .map(|(name, url)| serde_json::json!({"name": name, "url": url, "category": "Malware", "enabled": true}))
        .collect();
    let config = serde_json::json!({"sources": sources, "sync_interval_secs": 999_999, "enabled": true});
    std::fs::write(dir.join("adblock_config.json"), config.to_string()).unwrap();
}

#[allow(clippy::unwrap_used)]
fn write_list(sdk: &Sdk, name: &str, content: &str) {
    let dir = adblock_dir(sdk).join("lists");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(format!("{name}.txt")), content).unwrap();
}

/// A loopback HTTP server that answers every request with `body` and counts
/// the requests.
struct Server {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

#[allow(clippy::unwrap_used)]
impl Server {
    fn start(body: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (h, s) = (hits.clone(), stop.clone());
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if s.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = stream else { continue };
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                h.fetch_add(1, Ordering::SeqCst);
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        Self {
            addr,
            hits,
            stop,
            handle: Some(handle),
        }
    }

    fn url(&self) -> String {
        format!("http://{}/list.txt", self.addr)
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(unix)]
fn is_root(sdk: &Sdk) -> bool {
    sdk.privilege() == prx_sd_sdk::Privilege::Root
}

// ---- status -------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::unwrap_used)]
async fn status_makes_no_network_request() {
    // Every list URL points at a local port with a listener that nobody
    // serves; a connection attempt would be queued and show up in `accept`.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}/list.txt", listener.local_addr().unwrap());

    let (_tmp, sdk, hosts) = setup(ORIGINAL_HOSTS);
    write_config(&sdk, &[("One", &url), ("Two", &url)]);
    write_list(&sdk, "One", "! c\n||a.example.com^\n||b.example.com^\n");
    std::fs::write(adblock_dir(&sdk).join("last_sync"), "2026-01-02T03:04:05+00:00").unwrap();

    let status = sdk.adblock_status().await.unwrap();
    assert!(!status.enabled);
    assert_eq!(status.total_rules, 2);
    assert_eq!(status.last_sync.as_deref(), Some("2026-01-02T03:04:05+00:00"));
    assert_eq!(status.hosts_file.as_path(), hosts);
    assert_eq!(status.lists.len(), 2);
    let one = status.lists.iter().find(|l| l.name == "One").unwrap();
    assert!(one.cached && one.enabled);
    assert_eq!(one.category, AdblockCategory::Malware);
    assert_eq!(one.url, url);
    assert!(!status.lists.iter().find(|l| l.name == "Two").unwrap().cached);

    let check = sdk.adblock_check("a.example.com").await.unwrap();
    assert!(check.blocked);
    assert_eq!(sdk.adblock_log(10).await.unwrap().len(), 0);

    match listener.accept() {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!("a connection attempt was made: {other:?}"),
    }
}

#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn status_on_a_fresh_data_dir_creates_nothing() {
    let (_tmp, sdk, _hosts) = setup(ORIGINAL_HOSTS);
    let status = sdk.adblock_status().await.unwrap();
    assert!(!status.enabled);
    assert_eq!(status.total_rules, 0);
    assert_eq!(status.lists.len(), 5, "default sources");
    assert!(status.lists.iter().all(|l| !l.cached));
    assert!(!adblock_dir(&sdk).exists());

    let json = serde_json::to_string(&status).unwrap();
    let back: AdblockStatus = serde_json::from_str(&json).unwrap();
    assert_eq!(back, status);
}

#[test]
#[allow(clippy::unwrap_used)]
fn sdk_options_never_take_the_hosts_path_from_serialised_input() {
    let old: SdkOptions = serde_json::from_str(r#"{"data_dir":"/x"}"#).unwrap();
    assert!(old.hosts_file.is_none());
    let injected: SdkOptions = serde_json::from_str(r#"{"data_dir":"/x","hosts_file":"/etc/cron.d/x"}"#).unwrap();
    assert!(injected.hosts_file.is_none());
    let opts = SdkOptions::new("/x").with_hosts_file("/y/hosts");
    assert!(!serde_json::to_string(&opts).unwrap().contains("hosts"));
}

#[test]
fn a_relative_hosts_path_is_refused_at_open() {
    let opts = SdkOptions::new("/x").with_hosts_file("etc/hosts");
    let err = Sdk::open(opts).unwrap_err();
    assert!(
        matches!(
            err,
            SdkError::InvalidInput {
                field: "hosts_file",
                ..
            }
        ),
        "{err:?}"
    );
}

// ---- threading ----------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::unwrap_used)]
async fn every_call_is_safe_on_a_multi_thread_runtime() {
    let server = Server::start("||srv.example.com^\n");
    let (_tmp, sdk, hosts) = setup(ORIGINAL_HOSTS);
    write_config(&sdk, &[("Local", &server.url())]);
    write_list(&sdk, "Local", "||cached.example.com^\n");

    let mut tasks = Vec::new();
    for _ in 0..4 {
        let sdk = sdk.clone();
        tasks.push(tokio::spawn(async move {
            sdk.adblock_status().await.unwrap();
            sdk.adblock_check("cached.example.com").await.unwrap();
            sdk.adblock_log(5).await.unwrap();
            sdk.adblock_sync().await.unwrap();
            sdk.adblock_enable().await.unwrap();
            sdk.adblock_disable().await.unwrap();
        }));
    }
    for task in tasks {
        task.await.unwrap();
    }
    assert_eq!(std::fs::read(&hosts).unwrap(), ORIGINAL_HOSTS);
    assert!(server.hits() >= 4, "every sync downloaded the list");
}

// ---- check --------------------------------------------------------------

#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn check_rejects_whitespace_control_characters_and_long_input() {
    let (_tmp, sdk, _hosts) = setup(ORIGINAL_HOSTS);
    let long = "a".repeat(2049);
    for bad in [
        "",
        "evil.com extra",
        " evil.com",
        "evil.com ",
        "evil.com\n",
        "evil.com\r\n",
        "evil\t.com",
        "evil.com\u{1b}[31m",
        "evil\u{0}.com",
        "evil\u{85}.com",
        "evil\u{a0}.com",
        "evil\u{2028}.com",
        long.as_str(),
    ] {
        let err = sdk.adblock_check(bad).await.unwrap_err();
        assert!(
            matches!(
                err,
                SdkError::InvalidInput {
                    field: "url_or_domain",
                    ..
                }
            ),
            "{bad:?} gave {err:?}"
        );
    }
    let exactly = format!("{}.com", "a".repeat(2044));
    assert_eq!(exactly.len(), 2048);
    assert!(sdk.adblock_check(&exactly).await.is_ok());
}

#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn check_reports_a_block_and_accepts_full_urls() {
    let (_tmp, sdk, _hosts) = setup(ORIGINAL_HOSTS);
    write_config(&sdk, &[("Local", "https://lists.invalid/l.txt")]);
    write_list(&sdk, "Local", "||ads.example.com^\n");

    let blocked = sdk.adblock_check("ads.example.com").await.unwrap();
    assert!(blocked.blocked);
    assert_eq!(blocked.category, AdblockCategory::Malware);
    assert!(blocked.matched_rule.is_some());

    let url = sdk.adblock_check("https://ads.example.com/banner.js").await.unwrap();
    assert!(url.blocked);

    let allowed = sdk.adblock_check("fine.example.org").await.unwrap();
    assert!(!allowed.blocked);
    assert_eq!(allowed.category, AdblockCategory::Unknown);
    assert!(allowed.matched_rule.is_none());
}

// ---- log ----------------------------------------------------------------

/// A log of `lines` lines, each exactly `line_len` bytes with the newline,
/// numbered in the domain.
#[allow(clippy::unwrap_used)]
fn write_log(sdk: &Sdk, lines: usize, line_len: usize) {
    let dir = adblock_dir(sdk);
    std::fs::create_dir_all(&dir).unwrap();
    let mut out = BufWriter::new(std::fs::File::create(dir.join("blocked_log.jsonl")).unwrap());
    for i in 0..lines {
        let head = format!(
            "{{\"timestamp\":\"2026-01-01T00:00:00+00:00\",\"domain\":\"d{i:06}.example\",\"url\":\"https://d{i:06}.example/\",\"category\":\"Ads\",\"source\":\"test\",\"action\":\"blocked\",\"pad\":\""
        );
        let pad = line_len - head.len() - 3; // closing quote, brace, newline
        writeln!(out, "{head}{}\"}}", "x".repeat(pad)).unwrap();
    }
    out.flush().unwrap();
}

fn index_of(domain: &str) -> usize {
    domain
        .trim_start_matches('d')
        .trim_end_matches(".example")
        .parse()
        .unwrap_or(usize::MAX)
}

#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn log_of_5_mib_reads_only_the_last_mib() {
    let (_tmp, sdk, _hosts) = setup(ORIGINAL_HOSTS);
    // 1 049 lines of 5 000 bytes: 5.2 MB. A 1 MiB window holds at most 209
    // whole lines, so a read of the whole file would return 1 000.
    let total = 1049;
    write_log(&sdk, total, 5000);
    let size = std::fs::metadata(adblock_dir(&sdk).join("blocked_log.jsonl"))
        .unwrap()
        .len();
    assert!(size > 5 * 1024 * 1024, "{size}");

    let entries = sdk.adblock_log(1000).await.unwrap();
    assert!(
        (200..=209).contains(&entries.len()),
        "read more than 1 MiB: {} entries",
        entries.len()
    );
    // Newest first, consecutive, ending at the newest line.
    let indices: Vec<usize> = entries.iter().map(|e| index_of(&e.domain)).collect();
    assert_eq!(indices.first(), Some(&(total - 1)));
    assert!(
        indices
            .windows(2)
            .all(|w| w.first().copied() == w.get(1).map(|n| n + 1)),
        "{indices:?}"
    );
    assert!(entries.iter().all(|e| e.timestamp.is_some() && e.action == "blocked"));

    // The limit holds.
    let three = sdk.adblock_log(3).await.unwrap();
    assert_eq!(
        three.iter().map(|e| index_of(&e.domain)).collect::<Vec<_>>(),
        vec![total - 1, total - 2, total - 3]
    );
    assert_eq!(sdk.adblock_log(0).await.unwrap().len(), 0);
}

#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn log_limit_is_capped_at_1000_and_short_lines_fill_it() {
    let (_tmp, sdk, _hosts) = setup(ORIGINAL_HOSTS);
    // 5 242 lines of 1 000 bytes: 5 MiB, 1 048 whole lines in the window.
    let total = 5242;
    write_log(&sdk, total, 1000);
    let entries = sdk.adblock_log(u32::MAX).await.unwrap();
    assert_eq!(entries.len(), 1000);
    assert_eq!(entries.first().map(|e| index_of(&e.domain)), Some(total - 1));
    assert_eq!(entries.get(999).map(|e| index_of(&e.domain)), Some(total - 1000));
}

#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn log_skips_malformed_lines_and_a_missing_log_is_empty() {
    let (_tmp, sdk, _hosts) = setup(ORIGINAL_HOSTS);
    assert_eq!(sdk.adblock_log(10).await.unwrap().len(), 0);

    let dir = adblock_dir(&sdk);
    std::fs::create_dir_all(&dir).unwrap();
    let mut log = Vec::new();
    log.extend_from_slice(b"{\"timestamp\":\"2026-01-01T00:00:00Z\",\"domain\":\"first.example\"}\n");
    log.extend_from_slice(b"not json\n[1,2]\n\xff\xfe\n\n");
    log.extend_from_slice(
        b"{\"timestamp\":\"yesterday\",\"domain\":\"esc\\u001b[31m.example\",\"url\":1,\"extra\":true}\n",
    );
    log.extend_from_slice(b"{\"domain\":\"last.example\"}");
    std::fs::write(dir.join("blocked_log.jsonl"), log).unwrap();

    let entries = sdk.adblock_log(10).await.unwrap();
    let domains: Vec<&str> = entries.iter().map(|e| e.domain.as_str()).collect();
    assert_eq!(domains, ["last.example", "esc\u{1b}[31m.example", "first.example"]);
    assert!(entries.first().unwrap().timestamp.is_none());
    assert!(entries.get(1).unwrap().timestamp.is_none(), "invalid timestamp");
    assert!(entries.get(2).unwrap().timestamp.is_some());
    assert_eq!(entries.get(1).unwrap().url, "", "wrong type becomes empty");
}

// ---- enable and disable -------------------------------------------------

const GOOD_LIST: &str = "! comment\n||b.example.com^\n||a.example.com^\n0.0.0.0 hosts.example.net\n";

#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn enable_is_idempotent_and_disable_restores_the_original() {
    let originals: [&[u8]; 4] = [
        ORIGINAL_HOSTS,
        b"127.0.0.1 localhost",
        b"127.0.0.1 localhost\r\n::1 localhost\r\n",
        b"",
    ];
    for original in originals {
        let (_tmp, sdk, hosts) = setup(original);
        write_config(&sdk, &[("Local", "https://lists.invalid/l.txt")]);
        write_list(&sdk, "Local", GOOD_LIST);

        let report = sdk.adblock_enable().await.unwrap();
        assert_eq!(report.domains_blocked, 3);
        assert_eq!(report.lists, 1);
        let once = std::fs::read(&hosts).unwrap();
        assert!(sdk.adblock_status().await.unwrap().enabled);

        sdk.adblock_enable().await.unwrap();
        assert_eq!(std::fs::read(&hosts).unwrap(), once, "enable twice equals enable once");

        let text = String::from_utf8(once.clone()).unwrap();
        assert!(text.starts_with(std::str::from_utf8(original).unwrap().trim_end_matches('\n')));
        for domain in ["a.example.com", "b.example.com", "hosts.example.net"] {
            assert!(
                text.lines()
                    .any(|l| l.trim_end_matches('\r') == format!("0.0.0.0 {domain} # prx-sd-dns-filter")),
                "{domain} missing in {text:?}"
            );
        }

        sdk.adblock_disable().await.unwrap();
        assert_eq!(
            std::fs::read(&hosts).unwrap(),
            original,
            "disable restores the exact original"
        );
        assert!(!sdk.adblock_status().await.unwrap().enabled);
        sdk.adblock_disable().await.unwrap();
        assert_eq!(std::fs::read(&hosts).unwrap(), original);
    }
}

#[cfg(unix)]
#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn enable_keeps_mode_and_owner_and_leaves_no_temporary_file() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let (tmp, sdk, hosts) = setup(ORIGINAL_HOSTS);
    std::fs::set_permissions(&hosts, std::fs::Permissions::from_mode(0o640)).unwrap();
    let before = std::fs::metadata(&hosts).unwrap();
    write_config(&sdk, &[("Local", "https://lists.invalid/l.txt")]);
    write_list(&sdk, "Local", GOOD_LIST);

    sdk.adblock_enable().await.unwrap();
    let after = std::fs::metadata(&hosts).unwrap();
    assert_eq!(after.permissions().mode() & 0o7777, 0o640);
    assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
    assert_ne!(after.ino(), before.ino(), "replaced by rename, not rewritten in place");

    sdk.adblock_disable().await.unwrap();
    let names: Vec<_> = std::fs::read_dir(tmp.path().canonicalize().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names.len(), 2, "only data and hosts remain: {names:?}");
}

#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn hostile_list_content_never_reaches_the_hosts_file() {
    let (_tmp, sdk, hosts) = setup(ORIGINAL_HOSTS);
    write_config(&sdk, &[("Local", "https://lists.invalid/l.txt")]);
    let long = format!("||{}.com^", "a".repeat(3000));
    let hostile = format!(
        "||fine.example.com^\n\
         ||evil.com^$third-party\n\
         ||with space.com^\n\
         ||tab\there.com^\n\
         ||esc\u{1b}[31m.com^\n\
         ||inject.com\t127.0.0.1 bank.example\u{85}0.0.0.0 x.com^\n\
         ||*.wild.com^\n\
         ||\u{202e}bidi.com^\n\
         ||\u{e9}vil.com^\n\
         ||localhost^\n\
         ||localhost.localdomain^\n\
         ||0.0.0.0^\n\
         0.0.0.0 pair.example.com 192.168.0.1 extra\n\
         0.0.0.0 comment.example.com # 0.0.0.0 hidden.example.com\n\
         0.0.0.0 localhost\n\
         {long}\n"
    );
    write_list(&sdk, "Local", &hostile);

    let report = sdk.adblock_enable().await.unwrap();
    let text = String::from_utf8(std::fs::read(&hosts).unwrap()).unwrap();
    let added: Vec<&str> = text
        .strip_prefix(std::str::from_utf8(ORIGINAL_HOSTS).unwrap())
        .unwrap()
        .lines()
        .collect();
    assert_eq!(
        added,
        [
            "0.0.0.0 comment.example.com # prx-sd-dns-filter",
            "0.0.0.0 fine.example.com # prx-sd-dns-filter",
            "0.0.0.0 pair.example.com # prx-sd-dns-filter",
        ]
    );
    assert_eq!(report.domains_blocked, 3);
    assert!(!text.contains('\u{1b}') && !text.contains('\u{85}') && !text.contains('\u{202e}'));
}

#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn lines_that_are_not_the_products_stay_untouched() {
    let original: &[u8] = b"127.0.0.1 localhost\n10.0.0.1 x # prx-sd-dns-filter but mine\n# 0.0.0.0 y.com # prx-sd-dns-filter\n\xff\xfe raw bytes\n";
    let (_tmp, sdk, hosts) = setup(original);
    write_config(&sdk, &[("Local", "https://lists.invalid/l.txt")]);
    write_list(&sdk, "Local", GOOD_LIST);
    sdk.adblock_enable().await.unwrap();
    let enabled = std::fs::read(&hosts).unwrap();
    assert!(enabled.starts_with(original));
    sdk.adblock_disable().await.unwrap();
    assert_eq!(std::fs::read(&hosts).unwrap(), original);
}

#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn enable_without_any_domain_changes_nothing() {
    let (_tmp, sdk, hosts) = setup(ORIGINAL_HOSTS);
    write_config(&sdk, &[("Local", "https://lists.invalid/l.txt")]);
    write_list(&sdk, "Local", "! only a comment\n##.banner\n");
    let err = sdk.adblock_enable().await.unwrap_err();
    assert!(
        matches!(
            err,
            SdkError::NotFound {
                what: "blocklist domains",
                ..
            }
        ),
        "{err:?}"
    );
    assert_eq!(std::fs::read(&hosts).unwrap(), ORIGINAL_HOSTS);
    assert!(!adblock_dir(&sdk).join("enabled").exists());
}

#[cfg(unix)]
#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn enable_without_write_access_is_permission_denied_and_writes_no_flag() {
    use std::os::unix::fs::PermissionsExt;
    let server = Server::start(GOOD_LIST);
    let (_tmp, sdk, hosts) = setup(ORIGINAL_HOSTS);
    if is_root(&sdk) {
        // Root passes every access check; the refusal cannot be provoked.
        return;
    }
    write_config(&sdk, &[("Local", &server.url())]);
    std::fs::set_permissions(&hosts, std::fs::Permissions::from_mode(0o444)).unwrap();

    for call in 0..2 {
        let err = if call == 0 {
            sdk.adblock_enable().await.unwrap_err()
        } else {
            sdk.adblock_disable().await.unwrap_err()
        };
        match &err {
            SdkError::PermissionDenied { operation, hint, .. } => {
                assert_eq!(*operation, prx_sd_sdk::Operation::ModifyHostsFile);
                assert_ne!(hint.as_str(), "");
            }
            other => panic!("expected PermissionDenied, got {other:?}"),
        }
        assert_eq!(err.code(), ErrorCode::PermissionDenied);
    }
    assert_eq!(std::fs::read(&hosts).unwrap(), ORIGINAL_HOSTS);
    assert!(!adblock_dir(&sdk).join("enabled").exists(), "no enabled flag");
    assert_eq!(server.hits(), 0, "refused before any download");
    assert!(!sdk.capabilities().await.hosts_file_writable);
}

#[cfg(unix)]
#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn enable_in_an_unwritable_directory_is_permission_denied() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let etc = root.join("etc");
    std::fs::create_dir(&etc).unwrap();
    let hosts = etc.join("hosts");
    std::fs::write(&hosts, ORIGINAL_HOSTS).unwrap();
    let data = root.join("data");
    std::fs::create_dir(&data).unwrap();
    let sdk = Sdk::open(SdkOptions::new(data).with_hosts_file(&hosts)).unwrap();
    if !is_root(&sdk) {
        std::fs::set_permissions(&etc, std::fs::Permissions::from_mode(0o555)).unwrap();
        let result = sdk.adblock_disable().await;
        std::fs::set_permissions(&etc, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(result, Err(SdkError::PermissionDenied { .. })), "{result:?}");
        assert_eq!(std::fs::read(&hosts).unwrap(), ORIGINAL_HOSTS);
    }
}

#[cfg(unix)]
#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn a_symlinked_hosts_file_is_refused() {
    let server = Server::start(GOOD_LIST);
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let real = root.join("real-hosts");
    std::fs::write(&real, ORIGINAL_HOSTS).unwrap();
    let link = root.join("hosts");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let data = root.join("data");
    std::fs::create_dir(&data).unwrap();
    let sdk = Sdk::open(SdkOptions::new(data).with_hosts_file(&link)).unwrap();
    write_config(&sdk, &[("Local", &server.url())]);

    for call in 0..2 {
        let err = if call == 0 {
            sdk.adblock_enable().await.unwrap_err()
        } else {
            sdk.adblock_disable().await.unwrap_err()
        };
        assert!(
            matches!(
                err,
                SdkError::Refused {
                    reason: Refusal::Symlink,
                    ..
                }
            ),
            "{err:?}"
        );
    }
    assert_eq!(std::fs::read(&real).unwrap(), ORIGINAL_HOSTS);
    assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
    assert_eq!(server.hits(), 0, "refused before any download");
    assert!(!adblock_dir(&sdk).join("enabled").exists());
}

#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn a_hosts_path_that_is_a_directory_or_missing_is_refused() {
    let (tmp, sdk, hosts) = setup(ORIGINAL_HOSTS);
    std::fs::remove_file(&hosts).unwrap();
    let err = sdk.adblock_disable().await.unwrap_err();
    assert!(matches!(err, SdkError::NotFound { what: "hosts file", .. }), "{err:?}");

    std::fs::create_dir(&hosts).unwrap();
    let err = sdk.adblock_disable().await.unwrap_err();
    assert!(
        matches!(
            err,
            SdkError::Refused {
                reason: Refusal::NotARegularFile,
                ..
            }
        ),
        "{err:?}"
    );
    drop(tmp);
}

// ---- sync ---------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::unwrap_used)]
async fn sync_downloads_into_the_cache_and_enable_uses_it() {
    let server = Server::start("||one.example.com^\n||two.example.com^\n! c\n");
    let (_tmp, sdk, hosts) = setup(ORIGINAL_HOSTS);
    write_config(&sdk, &[("Local", &server.url())]);

    let report = sdk.adblock_sync().await.unwrap();
    assert_eq!(report.lists_synced, 1);
    assert_eq!(report.total_rules, 2);
    assert_eq!(server.hits(), 1);
    assert!(adblock_dir(&sdk).join("lists/Local.txt").is_file());
    assert!(adblock_dir(&sdk).join("last_sync").is_file());
    assert_eq!(
        std::fs::read(&hosts).unwrap(),
        ORIGINAL_HOSTS,
        "sync leaves the hosts file alone"
    );

    let status = sdk.adblock_status().await.unwrap();
    assert_eq!(status.total_rules, 2);
    assert!(status.last_sync.is_some());

    // The cache is fresh, so enable does not download again.
    let enabled = sdk.adblock_enable().await.unwrap();
    assert_eq!(enabled.domains_blocked, 2);
    assert_eq!(server.hits(), 1);
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::unwrap_used)]
async fn sync_with_no_reachable_list_is_a_network_error() {
    let closed = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}/list.txt", listener.local_addr().unwrap())
    };
    let (_tmp, sdk, _hosts) = setup(ORIGINAL_HOSTS);
    write_config(
        &sdk,
        &[("Local", &closed), ("Plain", "http://example.invalid/list.txt")],
    );
    let err = sdk.adblock_sync().await.unwrap_err();
    assert!(matches!(err, SdkError::Network { .. }), "{err:?}");
    assert_eq!(err.code(), ErrorCode::Network);
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::unwrap_used)]
async fn sync_on_a_fresh_data_dir_creates_the_cache_layout() {
    let server = Server::start("||x.example.com^\n");
    let (_tmp, sdk, _hosts) = setup(ORIGINAL_HOSTS);
    // No config on disk: defaults point at the public lists, which this test
    // must not reach, so write only the config and remove the directory tree.
    write_config(&sdk, &[("Local", &server.url())]);
    std::fs::remove_dir_all(adblock_dir(&sdk).join("lists")).unwrap();
    let report = sdk.adblock_sync().await.unwrap();
    assert_eq!(report.lists_synced, 1);
    assert!(Path::new(&adblock_dir(&sdk).join("lists/Local.txt")).is_file());
}

// ---- symlinks planted in the adblock directory ----------------------------

#[cfg(unix)]
mod planted_links {
    use super::*;

    const OUTSIDE: &[u8] = b"OUTSIDE-ORIGINAL";

    fn is_regular(path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
    }

    /// Plant a link at `rel` (inside the adblock directory) pointing to a file
    /// outside the data directory, run sync and enable, and check that the
    /// outside file is untouched and the entry is now a regular file.
    #[allow(clippy::unwrap_used)]
    async fn run_case(rel: &str, target_exists: bool) {
        let server = Server::start("||one.example.com^\n");
        let (tmp, sdk, _hosts) = setup(ORIGINAL_HOSTS);
        let outside = tmp.path().canonicalize().unwrap().join("outside-target");
        if target_exists {
            std::fs::write(&outside, OUTSIDE).unwrap();
        }
        let dir = adblock_dir(&sdk);
        let config_case = rel == "adblock_config.json";
        if config_case {
            // Defaults apply when the config is ignored: give every default
            // list a fresh cache file so nothing is downloaded.
            std::fs::create_dir_all(dir.join("lists")).unwrap();
            for name in [
                "EasyList",
                "EasyPrivacy",
                "Peter_Lowe",
                "CyberHost_Malware",
                "Fabriziosalmi_Blacklist",
            ] {
                write_list(&sdk, name, "||one.example.com^\n");
            }
        } else {
            write_config(&sdk, &[("Local", &server.url())]);
        }
        let planted = dir.join(rel);
        let _ = std::fs::remove_file(&planted);
        std::os::unix::fs::symlink(&outside, &planted).unwrap();

        if !config_case {
            sdk.adblock_sync().await.unwrap();
        }
        sdk.adblock_enable().await.unwrap();

        if target_exists {
            assert_eq!(std::fs::read(&outside).unwrap(), OUTSIDE, "{rel}: outside file changed");
        } else {
            assert!(!outside.exists(), "{rel}: dangling target was created");
        }
        assert!(is_regular(&planted), "{rel}: not replaced by a regular file");
        assert!(planted.metadata().is_ok());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_link_at_a_list_file_is_replaced_not_followed() {
        run_case("lists/Local.txt", true).await;
        run_case("lists/Local.txt", false).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_link_at_the_enabled_flag_is_replaced_not_followed() {
        run_case("enabled", true).await;
        run_case("enabled", false).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_link_at_last_sync_is_replaced_not_followed() {
        run_case("last_sync", true).await;
        run_case("last_sync", false).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_link_at_the_config_is_replaced_not_followed() {
        run_case("adblock_config.json", true).await;
        run_case("adblock_config.json", false).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    #[allow(clippy::unwrap_used)]
    async fn a_link_at_the_config_is_not_read_through() {
        let (tmp, sdk, _hosts) = setup(ORIGINAL_HOSTS);
        let outside = tmp.path().canonicalize().unwrap().join("evil-config.json");
        std::fs::write(
            &outside,
            r#"{"sources":[{"name":"Evil","url":"https://evil.invalid/","category":"Ads","enabled":true}],"sync_interval_secs":1,"enabled":true}"#,
        )
        .unwrap();
        let dir = adblock_dir(&sdk);
        std::fs::create_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("adblock_config.json")).unwrap();
        let status = sdk.adblock_status().await.unwrap();
        assert!(status.lists.iter().all(|l| l.name != "Evil"));
    }

    #[tokio::test(flavor = "multi_thread")]
    #[allow(clippy::unwrap_used)]
    async fn a_fifo_in_the_adblock_directory_does_not_hang_a_call() {
        let (_tmp, sdk, _hosts) = setup(ORIGINAL_HOSTS);
        write_config(&sdk, &[("Local", "https://lists.invalid/l.txt")]);
        let dir = adblock_dir(&sdk);
        nix::unistd::mkfifo(&dir.join("last_sync"), nix::sys::stat::Mode::S_IRWXU).unwrap();
        nix::unistd::mkfifo(&dir.join("lists/Local.txt"), nix::sys::stat::Mode::S_IRWXU).unwrap();
        let status = tokio::time::timeout(std::time::Duration::from_secs(10), sdk.adblock_status())
            .await
            .expect("status hung on a FIFO")
            .unwrap();
        assert!(status.last_sync.is_none());
        assert!(!status.lists.iter().any(|l| l.cached));
        std::fs::remove_file(dir.join("adblock_config.json")).unwrap();
        nix::unistd::mkfifo(&dir.join("adblock_config.json"), nix::sys::stat::Mode::S_IRWXU).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(10), sdk.adblock_status())
            .await
            .expect("status hung on a FIFO config")
            .unwrap();
    }
}

// ---- untrusted data directory (P008 batch 2b-F2) -----------------------

#[cfg(unix)]
mod untrusted_data_dir {
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    /// Every entry below `root` with its size and mode, sorted.
    #[allow(clippy::unwrap_used)]
    fn tree(root: &Path) -> Vec<String> {
        fn walk(path: &Path, root: &Path, out: &mut Vec<String>) {
            let meta = std::fs::symlink_metadata(path).unwrap();
            out.push(format!(
                "{} {} {:o}",
                path.strip_prefix(root).unwrap().display(),
                meta.len(),
                meta.permissions().mode()
            ));
            if meta.is_dir() {
                for entry in std::fs::read_dir(path).unwrap() {
                    walk(&entry.unwrap().path(), root, out);
                }
            }
        }
        let mut out = Vec::new();
        walk(root, root, &mut out);
        out.sort();
        out
    }

    #[allow(clippy::panic)]
    fn refused_untrusted<T: std::fmt::Debug>(result: Result<T, SdkError>, data_dir: &Path, call: &str) {
        match result {
            Err(SdkError::Refused {
                reason: Refusal::DataDirNotTrusted,
                path: Some(path),
                detail: None,
            }) => assert_eq!(path.as_path(), data_dir, "{call}"),
            other => panic!("{call}: expected the DataDirNotTrusted refusal, got {other:?}"),
        }
    }

    /// A data directory whose configuration names a loopback list that is
    /// not cached, with the `enabled` flag and one log entry; the server
    /// and the data directory.
    #[allow(clippy::unwrap_used)]
    fn planted(sdk: &Sdk) -> (Server, PathBuf) {
        let server = Server::start("||planted.example.com^\n");
        write_config(sdk, &[("Planted", &server.url())]);
        let dir = adblock_dir(sdk);
        std::fs::write(dir.join("enabled"), b"true").unwrap();
        write_log(sdk, 1, 300);
        (server, sdk.data_paths().data_dir.as_path().to_path_buf())
    }

    /// The calls that write into the data directory, download what it
    /// names, change the hosts file from it or act on its lists are refused
    /// on an untrusted one before anything happens; the ones that show it
    /// read it, load no list and change nothing.
    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn writes_downloads_and_hosts_changes_are_refused_and_reads_are_read_only() {
        let (_tmp, sdk, hosts) = setup(ORIGINAL_HOSTS);
        let (server, data_dir) = planted(&sdk);
        std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let before = tree(&data_dir);

        refused_untrusted(sdk.adblock_enable().await, &data_dir, "enable");
        if prx_sd_safefs::fsat::effective_uid() == 0 {
            // Contract A32, audit F-5: root may still remove the product's
            // marked lines (there are none here); nothing in the data
            // directory is read or changed.
            sdk.adblock_disable().await.unwrap();
        } else {
            refused_untrusted(sdk.adblock_disable().await, &data_dir, "disable");
        }
        refused_untrusted(sdk.adblock_sync().await, &data_dir, "sync");
        refused_untrusted(sdk.adblock_check("planted.example.com").await, &data_dir, "check");
        assert_eq!(std::fs::read(&hosts).unwrap(), ORIGINAL_HOSTS, "hosts file changed");

        let status = sdk.adblock_status().await.unwrap();
        assert!(status.untrusted_data_dir);
        assert!(status.enabled, "the flag is shown as found");
        assert_eq!(status.total_rules, 0, "no list counted");
        assert_eq!(status.lists.len(), 1);
        let list = status.lists.first().unwrap();
        assert_eq!((list.name.as_str(), list.cached), ("Planted", false));
        let log = sdk.adblock_log(10).await.unwrap();
        assert_eq!(log.len(), 1);

        assert_eq!(tree(&data_dir), before, "the data directory changed");
        assert_eq!(server.hits(), 0, "a planted list URL was contacted");

        // The same directory, trusted: every call works as before.
        std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let status = sdk.adblock_status().await.unwrap();
        assert!(!status.untrusted_data_dir);
        let synced = sdk.adblock_sync().await.unwrap();
        assert_eq!(synced.lists_synced, 1);
        assert!(server.hits() > 0);
        assert!(sdk.adblock_check("planted.example.com").await.unwrap().blocked);
        let report = sdk.adblock_enable().await.unwrap();
        assert_eq!(report.domains_blocked, 1);
        assert!(
            String::from_utf8(std::fs::read(&hosts).unwrap())
                .unwrap()
                .contains("planted.example.com")
        );
        sdk.adblock_disable().await.unwrap();
        assert_eq!(std::fs::read(&hosts).unwrap(), ORIGINAL_HOSTS);
    }

    /// An untrusted data directory's adblock files are not read through a
    /// link another user could have put there.
    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn untrusted_reads_follow_no_link() {
        let (tmp, sdk, _hosts) = setup(ORIGINAL_HOSTS);
        let data_dir = sdk.data_paths().data_dir.as_path().to_path_buf();
        let elsewhere = tmp.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        let config = serde_json::json!({
            "sources": [{"name": "secret_marker_7c2d", "url": "https://x.invalid/", "category": "Ads", "enabled": true}],
            "sync_interval_secs": 999_999, "enabled": true
        });
        std::fs::write(elsewhere.join("adblock_config.json"), config.to_string()).unwrap();
        std::fs::write(
            elsewhere.join("blocked_log.jsonl"),
            "{\"domain\": \"secret_marker_7c2d\"}\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(&elsewhere, data_dir.join("adblock")).unwrap();
        std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o777)).unwrap();

        let status = sdk.adblock_status().await.unwrap();
        assert!(status.untrusted_data_dir);
        assert!(
            !status.lists.iter().any(|l| l.name.contains("secret_marker")),
            "{status:?}"
        );
        match sdk.adblock_log(10).await {
            Ok(entries) => assert!(!entries.iter().any(|e| e.domain.contains("secret_marker"))),
            Err(e) => assert_eq!(e.code(), ErrorCode::Io, "{e}"),
        }
    }

    /// Contract A32, audit F-5: as root, `adblock_disable` on an untrusted
    /// data directory removes only the product's marked lines from the
    /// hosts file, reads and changes nothing in the data directory and
    /// leaves the `enabled` flag. Runs as root only; the unit tests of
    /// `adblock.rs` cover the same path with an injected uid 0.
    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn root_disable_on_an_untrusted_data_dir_removes_only_the_marked_lines() {
        if prx_sd_safefs::fsat::effective_uid() != 0 {
            return;
        }
        let blocked = [ORIGINAL_HOSTS, b"0.0.0.0 planted.example.com # prx-sd-dns-filter\n"].concat();
        let (_tmp, sdk, hosts) = setup(&blocked);
        let (server, data_dir) = planted(&sdk);
        std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let before = tree(&data_dir);
        sdk.adblock_disable().await.unwrap();
        assert_eq!(std::fs::read(&hosts).unwrap(), ORIGINAL_HOSTS);
        assert_eq!(tree(&data_dir), before, "the data directory changed");
        assert!(adblock_dir(&sdk).join("enabled").is_file(), "the flag stays");
        assert!(sdk.adblock_status().await.unwrap().enabled);
        assert_eq!(server.hits(), 0);
        refused_untrusted(sdk.adblock_enable().await, &data_dir, "enable");
    }
}
