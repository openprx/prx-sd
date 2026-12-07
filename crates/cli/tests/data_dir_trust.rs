//! The data directory commands that are not scans (`import`,
//! `import-clamav`, `quarantine`, `config`, `policy`) make one trust
//! decision and use only the directory it judged (P008 batch 2b-F, audit
//! R2-2): the commands that write refuse an untrusted data directory before
//! anything is read or written, and the read-only ones say that it is not
//! trusted and change nothing in it.
//!
//! Inert data only, in temporary directories.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use assert_cmd::Command;

const REFUSAL_TAIL: &str = "writes nothing into it. Run as its owner, or pass --data-dir with a directory owned by you";
const NOTICE: &str = "is not trusted for this user (it is writable by group or others); shown read-only, nothing \
                      in it is used or changed";

/// A data directory with a signature database, a quarantine vault holding
/// one entry, `config.json` and a remediation policy. Returns the directory
/// and the entry's ID.
fn populated_data_dir() -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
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
    // A run that cannot reach the server still repairs, first.
    let output = sd_in(dd, home.path())
        .args(["update", "--server-url", "http://127.0.0.1:9"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "nothing listens: {output:?}");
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
