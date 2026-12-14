//! The data directory commands that are not scans make one trust decision.
//!
//! The commands (`import`, `import-clamav`, `quarantine`, `config`, `policy`) use only the
//! directory it judged (P008 batch 2b-F, audit R2-2): the commands that write refuse an untrusted
//! data directory before anything is read or written, and the read-only ones say that it is not
//! trusted and change nothing in it.
//!
//! Inert data only, in temporary directories.
// Test fixtures build signature databases directly; shipped code goes through prx_sd_core::open_signature_db.
#![allow(clippy::disallowed_methods)]
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use assert_cmd::Command;

const REFUSAL_TAIL: &str = "writes nothing into it. Run as its owner, or pass --data-dir with a directory owned by you";
const NOTICE: &str = "is not trusted for this user (it is writable by group or others); shown read-only, nothing \
                      in it is used or changed";

/// A temporary directory for a data directory fixture. Run as root, it is
/// placed where the data directory rule holds for root (every directory
/// above it owned by root and not writable by group or others, or sticky):
/// the system temporary directory when it qualifies, otherwise `HOME` or the
/// directory of the test binary (the pattern of `crates/sdk/tests`).
fn root_safe_tempdir() -> tempfile::TempDir {
    if prx_sd_safefs::fsat::effective_uid() != 0 {
        return tempfile::tempdir().unwrap();
    }
    let exe_dir = std::env::current_exe().unwrap().parent().unwrap().to_path_buf();
    let candidates = [
        Some(std::env::temp_dir()),
        std::env::var_os("HOME").map(PathBuf::from),
        Some(exe_dir),
    ];
    let base = candidates
        .into_iter()
        .flatten()
        .find(|dir| prx_sd_core::DataDirTrust::assess(dir).is_trusted())
        .unwrap_or_else(|| {
            panic!("run as root, the test needs TMPDIR, HOME or the target directory on a path only root can change")
        });
    tempfile::tempdir_in(base).unwrap()
}

/// A data directory with a signature database, a quarantine vault holding
/// one entry, `config.json` and a remediation policy. Returns the directory
/// and the entry's ID.
fn populated_data_dir() -> (tempfile::TempDir, String) {
    let dir = root_safe_tempdir();
    let dd = dir.path();
    fs::create_dir_all(dd.join("signatures")).unwrap();
    fs::create_dir_all(dd.join("yara")).unwrap();
    drop(prx_sd_signatures::SignatureDatabase::open(&dd.join("signatures")).unwrap());
    fs::write(dd.join("config.json"), r#"{"scan": {"threads": 3}}"#).unwrap();
    fs::write(
        dd.join("remediation_policy.json"),
        serde_json::to_string(&prx_sd_remediation::policy::RemediationPolicy::default()).unwrap(),
    )
    .unwrap();
    let vault = prx_sd_quarantine::Quarantine::new(dd.join("quarantine")).unwrap();
    let sample = dd.join("sample.txt");
    fs::write(&sample, b"inert quarantine test content").unwrap();
    let id = vault.quarantine(&sample, "Test.Inert").unwrap().to_string();
    (dir, id)
}

/// [`populated_data_dir`], made writable by group and others: untrusted.
fn untrusted_data_dir() -> (tempfile::TempDir, String) {
    let (dir, id) = populated_data_dir();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o777)).unwrap();
    (dir, id)
}

/// `sd --data-dir <dd>` with `HOME` in a directory of its own, outside `dd`.
fn sd_in(dd: &Path, home: &Path) -> Command {
    let mut cmd = Command::cargo_bin("sd").unwrap();
    cmd.env("HOME", home).args(["--data-dir", dd.to_str().unwrap()]);
    cmd
}

/// Every entry below `root` with its kind, size, mode and modification
/// time, sorted.
fn tree(root: &Path) -> Vec<String> {
    fn walk(path: &Path, root: &Path, out: &mut Vec<String>) {
        let meta = fs::symlink_metadata(path).unwrap();
        let mtime = meta.modified().unwrap().duration_since(std::time::UNIX_EPOCH).unwrap();
        out.push(format!(
            "{} {} {:o} {}",
            path.strip_prefix(root).unwrap().display(),
            meta.len(),
            meta.permissions().mode(),
            mtime.as_nanos()
        ));
        if meta.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                walk(&entry.unwrap().path(), root, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

/// Inputs for the import commands, outside the data directory.
struct Inputs {
    _dir: tempfile::TempDir,
    blocklist: PathBuf,
    hdb: PathBuf,
}

fn inputs() -> Inputs {
    let dir = tempfile::tempdir().unwrap();
    let blocklist = dir.path().join("blocklist.txt");
    fs::write(&blocklist, format!("{} Test.Inert\n", "ab".repeat(32))).unwrap();
    let hdb = dir.path().join("test.hdb");
    fs::write(&hdb, format!("{}:30:Test.Inert\n", "cd".repeat(16))).unwrap();
    Inputs {
        _dir: dir,
        blocklist,
        hdb,
    }
}

#[test]
fn writing_commands_refuse_an_untrusted_data_dir_and_write_nothing() {
    let (dir, id) = untrusted_data_dir();
    let dd = dir.path();
    let home = tempfile::tempdir().unwrap();
    let inputs = inputs();
    let before = tree(dd);
    let short = &id[..8];
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (vec!["import", inputs.blocklist.to_str().unwrap()], "sd import "),
        (vec!["import-clamav", inputs.hdb.to_str().unwrap()], "sd import-clamav "),
        (vec!["config", "set", "scan.threads", "8"], "sd config set "),
        (vec!["config", "reset"], "sd config reset "),
        (vec!["policy", "set", "kill_processes", "true"], "sd policy set "),
        (vec!["policy", "reset"], "sd policy reset "),
        (vec!["quarantine", "restore", short], "sd quarantine restore "),
        (vec!["quarantine", "delete", short], "sd quarantine delete "),
        (vec!["quarantine", "delete-all", "--yes"], "sd quarantine delete-all "),
        (vec!["quarantine", "migrate"], "sd quarantine migrate "),
    ];
    for (args, command) in cases {
        let output = sd_in(dd, home.path()).args(&args).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&format!(
                "is not trusted for this user (it is writable by group or others); {command}{REFUSAL_TAIL}"
            )),
            "{args:?}: {stderr}"
        );
        assert!(output.stdout.is_empty(), "{args:?}: nothing ran: {output:?}");
        assert_eq!(tree(dd), before, "{args:?} changed the data directory");
    }
}

#[test]
fn read_only_commands_on_an_untrusted_data_dir_say_so_and_change_nothing() {
    let (dir, id) = untrusted_data_dir();
    let dd = dir.path();
    let home = tempfile::tempdir().unwrap();
    let before = tree(dd);
    for (args, shown) in [
        (&["quarantine", "list"][..], &id[..8]),
        (&["quarantine", "stats"][..], "Total files:  1"),
        (&["config", "show"][..], "\"threads\": 3"),
        (&["policy", "show"][..], "\"on_malicious\""),
    ] {
        let output = sd_in(dd, home.path()).args(args).output().unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(NOTICE), "{args:?}: {stderr}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains(shown), "{args:?}: {stdout}");
        assert_eq!(tree(dd), before, "{args:?} changed the data directory");
    }
}

#[test]
fn listing_an_untrusted_data_dir_without_a_vault_creates_none() {
    let dir = tempfile::tempdir().unwrap();
    let dd = dir.path();
    fs::set_permissions(dd, fs::Permissions::from_mode(0o777)).unwrap();
    let home = tempfile::tempdir().unwrap();
    for args in [&["quarantine", "list"][..], &["quarantine", "stats"][..]] {
        let output = sd_in(dd, home.path()).args(args).output().unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains(NOTICE), "{output:?}");
    }
    assert_eq!(fs::read_dir(dd).unwrap().count(), 0, "nothing created");
}

#[test]
fn reading_an_untrusted_data_dir_does_not_follow_links() {
    let (dir, _) = untrusted_data_dir();
    let dd = dir.path();
    let home = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let secret = elsewhere.path().join("secret.json");
    fs::write(&secret, r#"{"secret_marker_5c1e": true}"#).unwrap();
    fs::remove_file(dd.join("config.json")).unwrap();
    std::os::unix::fs::symlink(&secret, dd.join("config.json")).unwrap();
    let output = sd_in(dd, home.path()).args(["config", "show"]).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(!stdout.contains("secret_marker_5c1e"), "{stdout}");
}

#[test]
fn writing_commands_use_the_judged_directory_of_a_trusted_data_dir() {
    let (dir, _) = populated_data_dir();
    let real = dir.path();
    let home = tempfile::tempdir().unwrap();
    // The data directory is named through a link: the writes land in the
    // directory it resolved to when the command started.
    let links = tempfile::tempdir().unwrap();
    let link = links.path().join("dd");
    std::os::unix::fs::symlink(real, &link).unwrap();
    let inputs = inputs();
    for args in [
        &["config", "set", "scan.threads", "8"][..],
        &["policy", "set", "kill_processes", "false"][..],
        &["import", inputs.blocklist.to_str().unwrap()][..],
        &["quarantine", "list"][..],
    ] {
        let output = sd_in(&link, home.path()).args(args).output().unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        assert!(
            !String::from_utf8_lossy(&output.stderr).contains("not trusted"),
            "{output:?}"
        );
    }
    let config: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(real.join("config.json")).unwrap()).unwrap();
    assert_eq!(config["scan"]["threads"], 8);
    let policy: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(real.join("remediation_policy.json")).unwrap()).unwrap();
    assert_eq!(policy["kill_processes"], false);
    let db = prx_sd_signatures::SignatureDatabase::open(&real.join("signatures")).unwrap();
    assert_eq!(db.get_stats().unwrap().hash_count, 1);
}

#[test]
fn update_repairs_installed_modes_before_the_network() {
    let (dir, _) = populated_data_dir();
    let dd = dir.path();
    let home = tempfile::tempdir().unwrap();
    fs::create_dir_all(dd.join("yara/feed")).unwrap();
    fs::write(dd.join("yara/feed/r.yar"), "rule R { condition: false }").unwrap();
    // What an earlier version installed from a GitHub tarball.
    fs::set_permissions(dd.join("yara/feed/r.yar"), fs::Permissions::from_mode(0o664)).unwrap();
    fs::set_permissions(dd.join("yara/feed"), fs::Permissions::from_mode(0o775)).unwrap();
    let mode = |rel: &str| fs::metadata(dd.join(rel)).unwrap().permissions().mode() & 0o7777;
    // --check-only changes nothing.
    let output = sd_in(dd, home.path())
        .args(["update", "--check-only", "--server-url", "http://127.0.0.1:9"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert_eq!(mode("yara/feed/r.yar"), 0o664);
    // A run that is refused (a self-hosted server is not supported) still
    // repairs, first.
    let output = sd_in(dd, home.path())
        .args(["update", "--server-url", "http://127.0.0.1:9"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "self-hosted server accepted: {output:?}");
    assert_eq!(mode("yara/feed/r.yar"), 0o644);
    assert_eq!(mode("yara/feed"), 0o755);
}

/// Run `sd --data-dir <link> <args>` with `link` pointing at `a`, and point
/// the link at `b` once the command has made its trust decision (the
/// pause point of test builds). Returns the command's output.
fn run_while_the_link_moves(link: &Path, a: &Path, b: &Path, home: &Path, args: &[&str]) -> std::process::Output {
    let scratch = tempfile::tempdir().unwrap();
    let fifo = scratch.path().join("pause");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let _ = fs::remove_file(link);
    std::os::unix::fs::symlink(a, link).unwrap();
    let mut child = std::process::Command::new(assert_cmd::cargo::cargo_bin("sd"))
        .env("HOME", home)
        .env("PRX_SD_TEST_PAUSE_AFTER_DATA_DIR_DECISION", &fifo)
        .arg("--data-dir")
        .arg(link)
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // Opening the FIFO for writing returns once sd opened it for reading,
    // that is, once it is past the decision.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(fs::OpenOptions::new().write(true).open(fifo).unwrap());
    });
    let Ok(writer) = rx.recv_timeout(std::time::Duration::from_secs(60)) else {
        // Never reached the pause point: the caller sees the failed output.
        let _ = child.kill();
        return child.wait_with_output().unwrap();
    };
    fs::remove_file(link).unwrap();
    std::os::unix::fs::symlink(b, link).unwrap();
    drop(writer);
    child.wait_with_output().unwrap()
}

/// Audit FU-3: a writing command writes into the directory it judged, not
/// through the path as given, even when that path is moved after the
/// decision.
#[test]
fn writing_commands_write_into_the_judged_directory_when_the_link_moves() {
    let base = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let inputs = inputs();
    let link = base.path().join("dd");
    for (args, written) in [
        (vec!["import", inputs.blocklist.to_str().unwrap()], "signatures"),
        (vec!["import-clamav", inputs.hdb.to_str().unwrap()], "signatures"),
        (vec!["config", "set", "scan.threads", "8"], "config.json"),
        (
            vec!["policy", "set", "kill_processes", "false"],
            "remediation_policy.json",
        ),
        (vec!["webhook", "add", "n", "http://127.0.0.1:9/"], "webhooks.json"),
        (vec!["email-alert", "configure"], "email_config.json"),
    ] {
        let a = tempfile::tempdir_in(base.path()).unwrap();
        let b = tempfile::tempdir_in(base.path()).unwrap();
        let untouched = tree(b.path());
        let output = run_while_the_link_moves(&link, a.path(), b.path(), home.path(), &args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        assert!(a.path().join(written).exists(), "{args:?}: {:?}", tree(a.path()));
        assert_eq!(tree(b.path()), untouched, "{args:?} wrote through the moved link");
    }
}

// ── Alerting and adblock (P008 batch 2b-F2, audit FU-2) ─────────────────────

/// A local HTTP server that answers every request with `200 OK` and `body`,
/// and counts the connections it accepted. It stands for every endpoint a
/// planted file could name: a webhook, an SMTP server, a filter list URL.
struct Server {
    port: u16,
    hits: Arc<AtomicUsize>,
}

impl Server {
    fn start(body: &'static str) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&hits);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                counted.fetch_add(1, Ordering::SeqCst);
                stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        Self { port, hits }
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}/{path}", self.port)
    }

    /// Connections accepted so far, after a moment for a pending one.
    fn hits(&self) -> usize {
        std::thread::sleep(Duration::from_millis(300));
        self.hits.load(Ordering::SeqCst)
    }
}

/// The list the server hands out, which blocks `ads.example.com`.
const LIST: &str = "||ads.example.com^\n";

/// [`populated_data_dir`] with `webhooks.json`, `email_config.json` and an
/// adblock configuration whose one list is not cached yet, each naming
/// `server`, and a block log entry. Names and log text carry a terminal
/// control.
fn alerting_data_dir(server: &Server) -> tempfile::TempDir {
    let (dir, _) = populated_data_dir();
    let dd = dir.path();
    let webhooks = serde_json::json!({"webhooks": [{
        "name": "planted\u{1b}[31m", "url": server.url("hook"), "format": "Generic", "enabled": true
    }]});
    fs::write(dd.join("webhooks.json"), webhooks.to_string()).unwrap();
    let email = serde_json::json!({
        "smtp_host": "127.0.0.1", "smtp_port": server.port, "username": "", "password": "",
        "from": "sender@example.com", "to": ["recipient@example.com"], "use_tls": false, "enabled": true
    });
    fs::write(dd.join("email_config.json"), email.to_string()).unwrap();
    fs::create_dir(dd.join("adblock")).unwrap();
    let adblock = serde_json::json!({
        "sources": [{"name": "Local", "url": server.url("list.txt"), "category": "Ads", "enabled": true}],
        "sync_interval_secs": 999_999,
        "enabled": true
    });
    fs::write(dd.join("adblock/adblock_config.json"), adblock.to_string()).unwrap();
    let record = serde_json::json!({
        "timestamp": "2026-12-07T10:00:00+00:00", "domain": "logged\u{1b}[2J.example.com", "url": "https://x/",
        "category": "Ads", "source": "manual_check", "action": "blocked"
    });
    fs::write(dd.join("adblock/blocked_log.jsonl"), format!("{record}\n")).unwrap();
    dir
}

/// `sd --data-dir <dd>` as [`sd_in`], with no proxy between it and the
/// local server.
fn sd_net(dd: &Path, home: &Path) -> Command {
    let mut cmd = sd_in(dd, home);
    for var in [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        cmd.env_remove(var);
    }
    cmd.timeout(Duration::from_secs(120));
    cmd
}

/// The commands that write into the data directory or act on what it holds
/// refuse an untrusted one with exit status 2 before anything is read,
/// written or sent: nothing reaches the endpoints its files name.
#[test]
fn alert_and_adblock_commands_refuse_an_untrusted_data_dir_and_use_nothing_in_it() {
    let server = Server::start(LIST);
    let dir = alerting_data_dir(&server);
    let dd = dir.path();
    fs::set_permissions(dd, fs::Permissions::from_mode(0o777)).unwrap();
    let home = tempfile::tempdir().unwrap();
    let before = tree(dd);
    let other = server.url("other.txt");
    let writes = "writes nothing into it";
    let webhook = "sends nothing to the endpoints its webhooks.json names";
    let email = "sends nothing to the server its email_config.json names";
    let mut cases: Vec<(Vec<&str>, &str, &str)> = vec![
        (vec!["webhook", "add", "new", &other], "sd webhook add", writes),
        (vec!["webhook", "remove", "planted"], "sd webhook remove", writes),
        (vec!["webhook", "test"], "sd webhook test", webhook),
        (vec!["email-alert", "configure"], "sd email-alert configure", writes),
        (vec!["email-alert", "test"], "sd email-alert test", email),
        (
            vec!["email-alert", "send", "T", "high", "/x"],
            "sd email-alert send",
            email,
        ),
        (vec!["adblock", "enable"], "sd adblock enable", writes),
        (vec!["adblock", "disable"], "sd adblock disable", writes),
        (vec!["adblock", "sync"], "sd adblock sync", writes),
        (vec!["adblock", "check", "ads.example.com"], "sd adblock check", writes),
        (vec!["adblock", "add", "new", &other], "sd adblock add", writes),
        (vec!["adblock", "remove", "Local"], "sd adblock remove", writes),
        (
            vec!["dns-proxy", "--listen", "127.0.0.1:0", "--upstream", "127.0.0.1:9"],
            "sd dns-proxy",
            "loads no filter list from it and writes nothing into it",
        ),
    ];
    // As root, `adblock disable` cleans the real hosts file instead (audit
    // F-5; covered with an injected hosts file in `crates/sdk/tests`).
    if prx_sd_safefs::fsat::effective_uid() == 0 {
        cases.retain(|(args, _, _)| args.as_slice() != ["adblock", "disable"]);
    }
    for (args, command, consequence) in cases {
        let output = sd_net(dd, home.path()).args(&args).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&format!(
                "is not trusted for this user (it is writable by group or others); {command} {consequence}. Run as \
                 its owner, or pass --data-dir with a directory owned by you"
            )),
            "{args:?}: {stderr}"
        );
        assert!(output.stdout.is_empty(), "{args:?}: nothing ran: {output:?}");
        assert_eq!(tree(dd), before, "{args:?} changed the data directory");
    }
    assert_eq!(server.hits(), 0, "an endpoint named by a planted file was contacted");
}

/// The listings show an untrusted data directory read-only after the
/// notice, escape its text, and load, download and write nothing.
#[test]
fn alert_and_adblock_listings_of_an_untrusted_data_dir_say_so_and_use_nothing() {
    let server = Server::start(LIST);
    let dir = alerting_data_dir(&server);
    let dd = dir.path();
    fs::set_permissions(dd, fs::Permissions::from_mode(0o777)).unwrap();
    let home = tempfile::tempdir().unwrap();
    let before = tree(dd);
    for (args, shown) in [
        (&["webhook", "list"][..], &["planted\\x1b[31m", "/hook"][..]),
        (
            &["adblock", "stats"][..],
            &["not loaded", "Local (http://127.0.0.1:"][..],
        ),
        (&["adblock", "log"][..], &["logged\\x1b[2J.example.com"][..]),
    ] {
        let output = sd_net(dd, home.path()).args(args).output().unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(NOTICE), "{args:?}: {stderr}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        for text in shown {
            assert!(stdout.contains(text), "{args:?}: {text} in {stdout}");
        }
        assert!(!stdout.contains('\u{1b}'), "{args:?}: unescaped control: {stdout:?}");
        assert_eq!(tree(dd), before, "{args:?} changed the data directory");
    }
    assert_eq!(server.hits(), 0, "adblock stats downloaded a planted list");
}

/// A planted file of an untrusted data directory that does not parse puts
/// none of its text on the terminal (audit MF-1): serde quotes an unknown
/// enum value as it is, so a value carrying terminal controls would reach
/// standard error raw. The commands fail, and neither output stream holds
/// ESC (0x1b) or BEL (0x07).
#[test]
fn a_planted_file_of_an_untrusted_data_dir_that_does_not_parse_writes_no_control_to_the_terminal() {
    let server = Server::start(LIST);
    let dir = alerting_data_dir(&server);
    let dd = dir.path();
    let hooks = "{\"webhooks\":[{\"name\":\"a\",\"url\":\"u\",\"format\":\"\\u001b[2J\\u001b]52;c;aGk=\\u0007\",\
                 \"enabled\":true}]}";
    fs::write(dd.join("webhooks.json"), hooks).unwrap();
    let adblock = "{\"sources\":[{\"name\":\"Local\",\"url\":\"u\",\"category\":\"\\u001b]0;x\\u0007\",\"enabled\":true}],\
                   \"sync_interval_secs\":1,\"enabled\":true}";
    fs::write(dd.join("adblock/adblock_config.json"), adblock).unwrap();
    let mut policy = serde_json::to_value(prx_sd_remediation::policy::RemediationPolicy::default()).unwrap();
    policy["on_malicious"] = serde_json::json!(["\u{1b}[2J"]);
    fs::write(dd.join("remediation_policy.json"), policy.to_string()).unwrap();
    assert!(
        fs::read_to_string(dd.join("remediation_policy.json"))
            .unwrap()
            .contains("\\u001b[2J")
    );
    fs::set_permissions(dd, fs::Permissions::from_mode(0o777)).unwrap();
    let home = tempfile::tempdir().unwrap();
    let before = tree(dd);
    for (args, file) in [
        (&["webhook", "list"][..], "webhooks.json"),
        (&["adblock", "stats"][..], "adblock/adblock_config.json"),
        (&["policy", "show"][..], "remediation_policy.json"),
    ] {
        let output = sd_net(dd, home.path())
            .env("NO_COLOR", "1")
            .env("CLICOLOR", "0")
            .env_remove("CLICOLOR_FORCE")
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{args:?}: {output:?}");
        for stream in [&output.stdout, &output.stderr] {
            assert!(
                !stream.iter().any(|b| *b == 0x1b || *b == 0x07),
                "{args:?}: a control reached the terminal: {output:?}"
            );
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(NOTICE), "{args:?}: {stderr}");
        assert!(
            stderr.contains(&format!(
                "failed to parse {file}: it does not have the expected fields and values (line 1, column "
            )) && stderr.contains("its content is not shown because the data directory is not trusted"),
            "{args:?}: {stderr}"
        );
        assert!(!stderr.contains("unknown variant"), "{args:?}: {stderr}");
        assert_eq!(tree(dd), before, "{args:?} changed the data directory");
    }
    assert_eq!(server.hits(), 0);
}

/// An untrusted data directory's alert and adblock files are not read
/// through a link another user could have put there.
#[test]
fn untrusted_alert_and_adblock_files_are_not_read_through_links() {
    let server = Server::start(LIST);
    let dir = alerting_data_dir(&server);
    let dd = dir.path();
    let elsewhere = tempfile::tempdir().unwrap();
    let secret_hooks = serde_json::json!({"webhooks": [{
        "name": "secret_marker_9a1f", "url": "http://127.0.0.1:9/", "format": "Generic", "enabled": true
    }]});
    fs::write(elsewhere.path().join("webhooks.json"), secret_hooks.to_string()).unwrap();
    fs::write(
        elsewhere.path().join("blocked_log.jsonl"),
        "{\"domain\": \"secret_marker_9a1f\"}\n",
    )
    .unwrap();
    fs::remove_file(dd.join("webhooks.json")).unwrap();
    std::os::unix::fs::symlink(elsewhere.path().join("webhooks.json"), dd.join("webhooks.json")).unwrap();
    fs::remove_dir_all(dd.join("adblock")).unwrap();
    std::os::unix::fs::symlink(elsewhere.path(), dd.join("adblock")).unwrap();
    fs::set_permissions(dd, fs::Permissions::from_mode(0o777)).unwrap();
    let home = tempfile::tempdir().unwrap();
    for args in [&["webhook", "list"][..], &["adblock", "log"][..]] {
        let output = sd_net(dd, home.path()).args(args).output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(!stdout.contains("secret_marker_9a1f"), "{args:?}: {stdout}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(NOTICE),
            "{args:?}: {output:?}"
        );
    }
}

/// On a trusted data directory, named through a link, the same commands
/// work as before, in the directory the decision judged. The adblock
/// commands that download (`stats` of an uncached list, `add`, `sync`) run
/// their blocking HTTP client off the async runtime.
#[test]
fn alert_and_adblock_commands_use_a_trusted_data_dir() {
    let server = Server::start(LIST);
    let dir = alerting_data_dir(&server);
    let real = dir.path();
    let links = tempfile::tempdir().unwrap();
    let link = links.path().join("dd");
    std::os::unix::fs::symlink(real, &link).unwrap();
    let home = tempfile::tempdir().unwrap();
    let run = |args: &[&str]| {
        let output = sd_net(&link, home.path()).args(args).output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("not trusted"), "{args:?}: {stderr}");
        assert_ne!(output.status.code(), Some(2), "{args:?}: {output:?}");
        output
    };
    let ok = |args: &[&str], shown: &str| {
        let output = run(args);
        assert!(output.status.success(), "{args:?}: {output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains(shown), "{args:?}: {shown} in {stdout}");
    };
    let hooks = |dd: &Path| {
        let doc: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dd.join("webhooks.json")).unwrap()).unwrap();
        doc["webhooks"].as_array().unwrap().len()
    };

    ok(&["webhook", "list"], "planted\\x1b[31m");
    let other = server.url("other");
    ok(&["webhook", "add", "second", &other], "Added webhook 'second'.");
    assert_eq!(hooks(real), 2);
    ok(&["webhook", "remove", "second"], "Removed webhook 'second'.");
    assert_eq!(hooks(real), 1);
    let hits = server.hits();
    ok(&["webhook", "test"], "Test alert sent successfully.");
    assert!(server.hits() > hits, "the test alert reached the endpoint");

    ok(&["email-alert", "configure"], "already exists");
    let hits = server.hits();
    // The local server is no SMTP server: the send fails after connecting.
    run(&["email-alert", "test"]);
    assert!(server.hits() > hits, "email-alert test contacted the server");

    let hits = server.hits();
    ok(&["adblock", "stats"], "Lists loaded:  1");
    assert!(server.hits() > hits, "the uncached list was downloaded");
    assert!(
        real.join("adblock/lists/Local.txt").is_file(),
        "cached in the judged directory"
    );
    ok(&["adblock", "check", "ads.example.com"], "BLOCKED");
    ok(&["adblock", "log"], "ads.example.com");
    assert_eq!(
        fs::read_to_string(real.join("adblock/blocked_log.jsonl"))
            .unwrap()
            .lines()
            .count(),
        2,
        "check appended to the log"
    );
    let hits = server.hits();
    ok(
        &["adblock", "add", "second", &server.url("second.txt")],
        "Added 'second': 1 rules loaded",
    );
    assert!(server.hits() > hits, "add downloaded its list");
    assert!(real.join("adblock/lists/second.txt").is_file());
    let hits = server.hits();
    ok(&["adblock", "sync"], "Synced 2 lists");
    assert!(server.hits() >= hits + 2, "sync downloaded both lists");
    ok(&["adblock", "remove", "second"], "Removed 'second'");
    // `enable` and `disable` edit the hosts file: past the trust decision, a
    // user without write access to it fails there (never run as root here).
    if prx_sd_safefs::fsat::effective_uid() != 0 {
        for args in [&["adblock", "enable"][..], &["adblock", "disable"][..]] {
            let output = run(args);
            assert!(!output.status.success(), "{args:?} wrote the hosts file: {output:?}");
        }
    }

    // dns-proxy starts (it serves until stopped), its query log by default
    // in the judged directory (audit F-1), or where --log-path names.
    let start_proxy = |log_args: &[&std::ffi::OsStr]| {
        let mut child = std::process::Command::new(assert_cmd::cargo::cargo_bin("sd"))
            .env("HOME", home.path())
            .arg("--data-dir")
            .arg(&link)
            .args(["dns-proxy", "--listen", "127.0.0.1:0", "--upstream", "127.0.0.1:9"])
            .args(log_args)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let mut first = String::new();
        let mut stdout = child.stdout.take().unwrap();
        let mut byte = [0u8; 1];
        while !first.ends_with('\n') && stdout.read(&mut byte).unwrap() == 1 {
            first.push(char::from(byte[0]));
        }
        child.kill().unwrap();
        child.wait().unwrap();
        first
    };
    let scratch = tempfile::tempdir().unwrap();
    let log = scratch.path().join("dns.log");
    let first = start_proxy(&["--log-path".as_ref(), log.as_os_str()]);
    assert!(first.contains("Starting DNS proxy"), "{first:?}");
    assert!(log.is_file(), "the named query log was opened at start");
    assert!(!real.join("dns-proxy.log").exists());
    let first = start_proxy(&[]);
    assert!(first.contains("Starting DNS proxy"), "{first:?}");
    let default_log = fs::canonicalize(real).unwrap().join("dns-proxy.log");
    assert!(first.contains(default_log.to_str().unwrap()), "{first:?}");
    let meta = fs::symlink_metadata(&default_log).unwrap();
    // No group or other bits: the low six bits of the mode are clear.
    assert!(
        meta.is_file() && meta.permissions().mode().trailing_zeros() >= 6,
        "{meta:?}"
    );
}

/// `sd dns-proxy` never appends its query log through a link or to a
/// second name of another file put at the log path (audit F-1): it stops
/// before serving, and the other file is unchanged.
#[test]
fn dns_proxy_refuses_a_query_log_that_is_a_link_or_a_hard_link() {
    let (dir, _) = populated_data_dir();
    let dd = dir.path();
    let home = tempfile::tempdir().unwrap();
    let scratch = tempfile::tempdir().unwrap();
    let target = scratch.path().join("target");
    fs::write(&target, "untouched").unwrap();
    let linked = scratch.path().join("linked.log");
    std::os::unix::fs::symlink(&target, &linked).unwrap();
    let dangling = scratch.path().join("dangling.log");
    std::os::unix::fs::symlink(scratch.path().join("created"), &dangling).unwrap();
    let hard = scratch.path().join("hard.log");
    fs::hard_link(&target, &hard).unwrap();
    for (log, why) in [
        (&linked, "symbolic link not followed"),
        (&dangling, "symbolic link not followed"),
        (&hard, "more than one name"),
    ] {
        let output = sd_net(dd, home.path())
            .args([
                "dns-proxy",
                "--listen",
                "127.0.0.1:0",
                "--upstream",
                "127.0.0.1:9",
                "--log-path",
            ])
            .arg(log)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{log:?}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(why),
            "{log:?}: {output:?}"
        );
        assert!(
            !String::from_utf8_lossy(&output.stdout).contains("Starting DNS proxy"),
            "{log:?}: {output:?}"
        );
    }
    assert_eq!(fs::read_to_string(&target).unwrap(), "untouched");
    assert!(!scratch.path().join("created").exists());
    assert!(!dd.join("dns-proxy.log").exists());
}

// ── Bounded listing of an untrusted vault (audit FU-6) ──────────────────────

/// Copy the metadata record of the vault's one entry `count` times under
/// new IDs, and write one valid record padded past 64 KiB.
fn plant_records(dd: &Path, id: &str, count: usize) {
    let meta = dd.join("quarantine/meta");
    let record = fs::read_to_string(meta.join(format!("{id}.json"))).unwrap();
    let name = |n: usize| format!("{n:08x}-0000-4000-8000-00000000f006.json");
    for n in 0..count {
        fs::write(meta.join(name(n)), &record).unwrap();
    }
    let padded = format!("{}{record}", " ".repeat(65 * 1024));
    fs::write(meta.join(name(count)), padded).unwrap();
}

#[test]
fn listing_an_untrusted_vault_is_bounded_and_says_so() {
    let (dir, id) = populated_data_dir();
    let dd = dir.path();
    let home = tempfile::tempdir().unwrap();
    // 1 + 1 000 records of normal size, and one of 65 KiB.
    plant_records(dd, &id, 1000);
    fs::set_permissions(dd, fs::Permissions::from_mode(0o777)).unwrap();
    let before = tree(dd);
    for args in [&["quarantine", "list"][..], &["quarantine", "stats"][..]] {
        let output = sd_in(dd, home.path()).args(args).output().unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(NOTICE), "{args:?}: {stderr}");
        assert!(
            stderr.contains(
                "note: the vault of the untrusted data directory is shown in part: reading stopped at 1000 entries \
                 or 10000 names per directory, so more entries exist than are shown"
            ),
            "{args:?}: {stderr}"
        );
        // 1 000 records were read; the padded one is skipped when it was
        // among them.
        let stdout = String::from_utf8_lossy(&output.stdout);
        let shown = stdout
            .lines()
            .find_map(|l| {
                l.strip_suffix(" quarantined file(s)")
                    .or_else(|| l.trim().strip_prefix("Total files:"))
            })
            .map(|n| n.trim().parse::<usize>().unwrap());
        assert!(shown.is_some_and(|n| (999..=1000).contains(&n)), "{args:?}: {stdout}");
        assert_eq!(tree(dd), before, "{args:?} changed the data directory");
    }
    // The same vault, trusted: read whole, no note.
    fs::set_permissions(dd, fs::Permissions::from_mode(0o700)).unwrap();
    let output = sd_in(dd, home.path()).args(["quarantine", "list"]).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1002 quarantined file(s)"),
        "{output:?}"
    );
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("shown in part"),
        "{output:?}"
    );
}

#[test]
fn an_oversized_record_of_an_untrusted_vault_is_skipped_and_counted() {
    let (dir, id) = populated_data_dir();
    let dd = dir.path();
    let home = tempfile::tempdir().unwrap();
    plant_records(dd, &id, 0);
    fs::set_permissions(dd, fs::Permissions::from_mode(0o777)).unwrap();
    let output = sd_in(dd, home.path()).args(["quarantine", "list"]).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("1 quarantined file(s)"),
        "{output:?}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(
            "note: the vault of the untrusted data directory is shown in part: 1 record(s) skipped (unreadable, \
             larger than 64 KiB, or not valid)"
        ),
        "{stderr}"
    );
    fs::set_permissions(dd, fs::Permissions::from_mode(0o700)).unwrap();
    let output = sd_in(dd, home.path()).args(["quarantine", "list"]).output().unwrap();
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("2 quarantined file(s)"),
        "{output:?}"
    );
}

// ── Community sharing (P008 batch 2b-F2) ────────────────────────────────────

/// [`populated_data_dir`] with a `community.json`, not enrolled, that names
/// `server` and carries a terminal control in its URL.
fn community_data_dir(server: &Server) -> tempfile::TempDir {
    let (dir, _) = populated_data_dir();
    let config = serde_json::json!({
        "enabled": true, "server_url": format!("{}\u{1b}[31m", server.url("community")),
        "api_key": null, "machine_id": null, "batch_size": 50, "flush_interval_secs": 30, "sync_interval_secs": 300
    });
    fs::write(dir.path().join("community.json"), config.to_string()).unwrap();
    dir
}

#[test]
fn community_commands_refuse_an_untrusted_data_dir_and_status_is_read_only() {
    let server = Server::start("{}");
    let dir = community_data_dir(&server);
    let dd = dir.path();
    fs::set_permissions(dd, fs::Permissions::from_mode(0o777)).unwrap();
    let home = tempfile::tempdir().unwrap();
    let before = tree(dd);
    for (args, tail) in [
        (
            &["community", "enroll"][..],
            "sd community enroll sends nothing to the server its config names",
        ),
        (
            &["community", "disable"][..],
            "sd community disable writes nothing into it",
        ),
    ] {
        let output = sd_net(dd, home.path()).args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&format!(
                "is not trusted for this user (it is writable by group or others); {tail}. Run as its owner, or \
                 pass --data-dir with a directory owned by you"
            )),
            "{args:?}: {stderr}"
        );
        assert!(output.stdout.is_empty(), "{args:?}: {output:?}");
        assert_eq!(tree(dd), before, "{args:?} changed the data directory");
    }
    let output = sd_net(dd, home.path()).args(["community", "status"]).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains(NOTICE), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("/community\\x1b[31m"), "{stdout}");
    assert!(!stdout.contains('\u{1b}'), "{stdout:?}");
    assert_eq!(tree(dd), before);
    assert_eq!(server.hits(), 0, "the planted server was contacted");
}

#[test]
fn community_commands_use_a_trusted_data_dir() {
    let server = Server::start("{}");
    let dir = community_data_dir(&server);
    let real = dir.path();
    // A URL the request can go to.
    let config = serde_json::json!({
        "enabled": true, "server_url": server.url("community"), "api_key": null, "machine_id": null,
        "batch_size": 50, "flush_interval_secs": 30, "sync_interval_secs": 300
    });
    fs::write(real.join("community.json"), config.to_string()).unwrap();
    let links = tempfile::tempdir().unwrap();
    let link = links.path().join("dd");
    std::os::unix::fs::symlink(real, &link).unwrap();
    let home = tempfile::tempdir().unwrap();

    let output = sd_net(&link, home.path())
        .args(["community", "status"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("not trusted"),
        "{output:?}"
    );
    // The local server answers no enrolment: the command fails after the request.
    let output = sd_net(&link, home.path())
        .args(["community", "enroll"])
        .output()
        .unwrap();
    assert_ne!(output.status.code(), Some(2), "{output:?}");
    assert!(server.hits() > 0, "enroll contacted the configured server");
    let output = sd_net(&link, home.path())
        .args(["community", "disable"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let saved: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(real.join("community.json")).unwrap()).unwrap();
    assert_eq!(saved["enabled"], false, "written in the judged directory");
}

/// `sd status` reads the PID file of an untrusted data directory without
/// following a link and only from a regular file (audit F-2): a planted
/// link to `/dev/zero` or a FIFO neither exhausts memory nor hangs it, and
/// the read-only notice is shown.
#[test]
fn status_never_reads_a_planted_pid_file_through_a_link_or_from_a_fifo() {
    let (dir, _) = untrusted_data_dir();
    let dd = dir.path();
    let home = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink("/dev/zero", dd.join("prx-sd.pid")).unwrap();
    let run = || {
        let mut cmd = sd_in(dd, home.path());
        cmd.timeout(Duration::from_secs(60)).arg("status");
        cmd.output().unwrap()
    };
    let output = run();
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains(NOTICE), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("(no PID file)"),
        "{output:?}"
    );
    fs::remove_file(dd.join("prx-sd.pid")).unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg(dd.join("prx-sd.pid"))
        .status()
        .unwrap();
    assert!(made.success());
    let output = run();
    assert!(output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("(no PID file)"),
        "{output:?}"
    );
    // A regular PID file is still read (the PID of no running process).
    fs::remove_file(dd.join("prx-sd.pid")).unwrap();
    fs::write(dd.join("prx-sd.pid"), "4194303\n").unwrap();
    let output = run();
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("stale PID file, PID 4194303"),
        "{output:?}"
    );
}

/// `sd status` on an untrusted data directory opens neither its signature
/// database nor its vault (audit MF-2): a `signatures` link to an empty
/// directory elsewhere stays empty (no `data.mdb` or `lock.mdb` created
/// through it), a `quarantine` link elsewhere is not walked, and both
/// lines say they were not read. On the same directory, trusted, both are
/// read as before.
#[test]
fn status_opens_neither_the_signature_database_nor_the_vault_of_an_untrusted_data_dir() {
    let (dir, _) = populated_data_dir();
    let dd = dir.path();
    let home = tempfile::tempdir().unwrap();
    let run = || {
        let mut cmd = sd_in(dd, home.path());
        cmd.timeout(Duration::from_secs(60))
            .env("NO_COLOR", "1")
            .env("CLICOLOR", "0")
            .env_remove("CLICOLOR_FORCE")
            .arg("status");
        cmd.output().unwrap()
    };

    let output = run();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Signature version:"), "{stdout}");
    assert!(
        stdout.contains("Threats blocked:") && !stdout.contains("not read"),
        "{stdout}"
    );

    let elsewhere = tempfile::tempdir().unwrap();
    let empty = elsewhere.path().join("empty");
    fs::create_dir(&empty).unwrap();
    let other_vault = elsewhere.path().join("quarantine/vault");
    fs::create_dir_all(&other_vault).unwrap();
    fs::write(other_vault.join("planted.enc"), b"inert").unwrap();
    fs::remove_dir_all(dd.join("signatures")).unwrap();
    std::os::unix::fs::symlink(&empty, dd.join("signatures")).unwrap();
    fs::remove_dir_all(dd.join("quarantine")).unwrap();
    std::os::unix::fs::symlink(elsewhere.path().join("quarantine"), dd.join("quarantine")).unwrap();
    fs::set_permissions(dd, fs::Permissions::from_mode(0o777)).unwrap();
    let before = tree(dd);
    let elsewhere_before = tree(elsewhere.path());

    let output = run();
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains(NOTICE), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        stdout.matches("not read (data directory not trusted)").count(),
        2,
        "signatures and vault: {stdout}"
    );
    assert!(
        !stdout.contains("Signature version:") && !stdout.contains("file(s)"),
        "{stdout}"
    );
    assert_eq!(
        fs::read_dir(&empty).unwrap().count(),
        0,
        "the signature database was opened through the link"
    );
    assert_eq!(tree(elsewhere.path()), elsewhere_before);
    assert_eq!(tree(dd), before, "sd status changed the data directory");
}
