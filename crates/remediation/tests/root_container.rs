//! Root-only checks of the P010 L0-D1 hot-fix.
//!
//! Persistence cleanup is
//! report-only, network isolation writes nothing under `/tmp`, and restore
//! ignores a rules file planted there.
//!
//! These tests write system files (`/etc/crontab`, `/etc/passwd`, `/root`,
//! `/tmp`) and change firewall rules, so they run only as root inside an
//! isolated, disposable Linux container: they are `#[ignore]`d and, when run
//! with `--ignored`, do nothing unless the effective uid is 0 and
//! `PRX_SD_ROOT_CONTAINER_TESTS=1` is set. Run them with
//! `--ignored --test-threads=1`.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use prx_sd_quarantine::Quarantine;
use prx_sd_remediation::RemediationAction;
use prx_sd_remediation::actions::{NETWORK_RESTORE_REFUSED, RemediationEngine};
use prx_sd_remediation::policy::{ActionType, RemediationPolicy};

const IGNORE: &str = "root only: run in the isolated Linux container";

/// Whether this is the disposable root container the tests are meant for.
fn in_root_container() -> bool {
    let ok =
        prx_sd_safefs::fsat::effective_uid() == 0 && std::env::var("PRX_SD_ROOT_CONTAINER_TESTS").as_deref() == Ok("1");
    if !ok {
        let _ = writeln!(
            std::io::stderr(),
            "skipped: needs euid 0 and PRX_SD_ROOT_CONTAINER_TESTS=1 ({IGNORE})"
        );
    }
    ok
}

fn engine(dir: &Path, actions: Vec<ActionType>) -> RemediationEngine {
    let quarantine = Arc::new(Quarantine::new(dir.join("vault")).unwrap());
    let policy = RemediationPolicy {
        on_malicious: actions,
        kill_processes: false,
        clean_persistence: true,
        network_isolation: true,
        audit_logging: false,
        ..RemediationPolicy::default()
    };
    RemediationEngine::new(policy, quarantine, dir.join("audit")).unwrap()
}

type Facts = (Vec<u8>, u32, u32, i64, i64, Option<PathBuf>);

/// Content, mode, owner, mtime and link target of `path`, without
/// following a link at it.
fn facts(path: &Path) -> Facts {
    let m = std::fs::symlink_metadata(path).unwrap();
    let content = if m.is_file() {
        std::fs::read(path).unwrap()
    } else {
        Vec::new()
    };
    let link = m.file_type().is_symlink().then(|| std::fs::read_link(path).unwrap());
    (content, m.mode(), m.uid(), m.mtime(), m.mtime_nsec(), link)
}

fn snapshot(paths: &[&Path]) -> BTreeMap<PathBuf, Facts> {
    paths.iter().map(|p| (p.to_path_buf(), facts(p))).collect()
}

fn write(path: &Path, content: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

fn tmp_names() -> Vec<std::ffi::OsString> {
    let mut names: Vec<_> = std::fs::read_dir("/tmp")
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    names.sort();
    names
}

/// `iptables -S`, or `None` when iptables cannot run here.
fn iptables_rules() -> Option<String> {
    let out = Command::new("iptables").arg("-S").output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

#[tokio::test]
#[ignore = "root only: run in the isolated Linux container"]
async fn root_persistence_cleanup_reports_and_changes_nothing() {
    if !in_root_container() {
        return;
    }
    let work = tempfile::tempdir().unwrap();
    let detected = PathBuf::from("/opt/prx-sd-hotfix/dropper");
    write(&detected, "inert test content");
    let line = format!("* * * * * root {} --run", detected.display());

    let crontab = Path::new("/etc/crontab");
    write(crontab, &format!("SHELL=/bin/sh\n{line}\n"));
    let cron_d = Path::new("/etc/cron.d/prx-sd-hotfix");
    write(cron_d, &format!("# test\n{line}\n"));
    let profile_d = Path::new("/etc/profile.d/prx-sd-hotfix.sh");
    write(profile_d, &format!("export A=1\n{}\n", detected.display()));

    // A root file an attacker wants rewritten, naming the detected path, and
    // links to it planted at rc paths of root and of a local user.
    let target = Path::new("/etc/prx-sd-hotfix-target");
    write(target, &format!("root data\n{}\n", detected.display()));
    let root_bashrc = Path::new("/root/.bashrc");
    let _ = std::fs::remove_file(root_bashrc);
    std::os::unix::fs::symlink(target, root_bashrc).unwrap();
    let passwd = std::fs::read_to_string("/etc/passwd").unwrap();
    if !passwd.contains("prxvictim:") {
        std::fs::write(
            "/etc/passwd",
            format!("{passwd}prxvictim:x:1000:1000::/home/prxvictim:/bin/sh\n"),
        )
        .unwrap();
    }
    let victim_profile = Path::new("/home/prxvictim/.profile");
    let victim_bashrc = Path::new("/home/prxvictim/.bashrc");
    std::fs::create_dir_all("/home/prxvictim").unwrap();
    let _ = std::fs::remove_file(victim_profile);
    std::os::unix::fs::symlink(target, victim_profile).unwrap();
    write(victim_bashrc, &format!("alias l=ls\n{} &\n", detected.display()));
    for p in ["/home/prxvictim", "/home/prxvictim/.bashrc"] {
        std::os::unix::fs::chown(p, Some(1000), Some(1000)).unwrap();
    }
    std::os::unix::fs::lchown(victim_profile, Some(1000), Some(1000)).unwrap();

    let watched = [
        crontab,
        cron_d,
        profile_d,
        target,
        root_bashrc,
        victim_profile,
        victim_bashrc,
    ];
    let before = snapshot(&watched);

    let results = engine(work.path(), vec![ActionType::CleanPersistence])
        .handle_threat(&detected, None, "Test.Persistence", "malicious", "hash")
        .await;

    assert_eq!(snapshot(&watched), before, "a persistence file was changed");
    let details: Vec<String> = results
        .iter()
        .map(|r| {
            assert!(!r.success, "{r:?}");
            assert_eq!(
                r.error.as_deref(),
                Some("reported, not changed: persistence cleanup is report-only; remove the entry by hand")
            );
            match &r.action {
                RemediationAction::PersistenceCleaned { detail, .. } => detail.clone(),
                other => panic!("unexpected action {other:?}"),
            }
        })
        .collect();
    let has = |needle: &str| details.iter().any(|d| d.contains(needle));
    assert!(has("would remove line 2 of /etc/crontab: "), "{details:#?}");
    assert!(
        has("would remove line 2 of /etc/cron.d/prx-sd-hotfix: "),
        "{details:#?}"
    );
    assert!(
        has("would remove file /etc/profile.d/prx-sd-hotfix.sh (line 2: "),
        "{details:#?}"
    );
    assert!(has("would remove line 2 of /home/prxvictim/.bashrc: "), "{details:#?}");
    assert!(
        details.iter().all(|d| d.starts_with("reported, not changed: ")),
        "{details:#?}"
    );
    assert!(
        !has("/root/.bashrc") && !has("/home/prxvictim/.profile") && !has("root data"),
        "{details:#?}"
    );

    for p in [crontab, cron_d, profile_d, target, victim_bashrc] {
        let _ = std::fs::remove_file(p);
    }
    let _ = std::fs::remove_file(root_bashrc);
    let _ = std::fs::remove_file(victim_profile);
}

/// The fixed `/tmp` names the old isolation and restore wrote and read.
const OLD_TMP_RULES: [&str; 3] = [
    "/tmp/prx-sd-iptables-backup.rules",
    "/tmp/prx-sd-pf-backup.rules",
    "/tmp/prx-sd-pf-isolation.rules",
];

/// How a local user pre-creates one of the fixed names.
#[derive(Debug, Clone, Copy)]
enum Planted {
    /// A ruleset that opens everything, owned by the user.
    UserFile,
    /// A link to a root file, for root to overwrite or load.
    SymlinkToRootFile,
    /// A FIFO: any open of it for reading or writing blocks, so a run that
    /// opens the name at all does not finish in time.
    Fifo,
}

/// Plant every old name as `kind`, run `op` with a time limit, and check
/// that it finished, left every planted name and the link targets as they
/// were, added or removed no name under `/tmp`, and did not change the
/// firewall rules when `rules_must_stay` is set.
fn planted_names_are_never_touched(kind: Planted, rules_must_stay: bool, op: fn(&RemediationEngine) -> bool) {
    let work = tempfile::tempdir().unwrap();
    let victim = Path::new("/etc/prx-sd-hotfix-victim.rules");
    write(victim, "*filter\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n");
    for name in OLD_TMP_RULES {
        let path = Path::new(name);
        let _ = std::fs::remove_file(path);
        match kind {
            Planted::UserFile => {
                write(
                    path,
                    "*filter\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\npass all\n",
                );
                std::os::unix::fs::chown(path, Some(1000), Some(1000)).unwrap();
            }
            Planted::SymlinkToRootFile => {
                std::os::unix::fs::symlink(victim, path).unwrap();
                std::os::unix::fs::lchown(path, Some(1000), Some(1000)).unwrap();
            }
            Planted::Fifo => {
                nix::unistd::mkfifo(path, nix::sys::stat::Mode::from_bits_truncate(0o666)).unwrap();
                std::os::unix::fs::chown(path, Some(1000), Some(1000)).unwrap();
            }
        }
    }
    let watched: Vec<&Path> = OLD_TMP_RULES.iter().map(Path::new).chain([victim]).collect();
    let before = snapshot(&watched);
    let names_before = tmp_names();
    let rules_before = iptables_rules();

    let engine = engine(work.path(), vec![]);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(op(&engine));
    });
    let outcome = rx.recv_timeout(std::time::Duration::from_secs(20));

    let after = snapshot(&watched);
    let names_after = tmp_names();
    if outcome.is_err() {
        // Release an open blocked on a planted FIFO (O_RDWR opens both
        // ends), so the test process can exit after the failure below.
        for name in OLD_TMP_RULES {
            let _ = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(nix::fcntl::OFlag::O_NONBLOCK.bits())
                .open(name);
        }
    }
    for name in OLD_TMP_RULES {
        let _ = std::fs::remove_file(name);
    }
    let _ = std::fs::remove_file(victim);

    let ok = outcome.unwrap_or_else(|_| panic!("{kind:?}: the run opened a planted name and blocked"));
    assert!(ok, "{kind:?}: unexpected result");
    assert_eq!(after, before, "{kind:?}: a planted name or its link target changed");
    assert_eq!(
        names_after, names_before,
        "{kind:?}: a name under /tmp was added or removed"
    );
    if rules_must_stay {
        assert_eq!(iptables_rules(), rules_before, "{kind:?}: the firewall rules changed");
    }
}

/// Restore refuses with its message.
fn restore_refuses(engine: &RemediationEngine) -> bool {
    let result = engine.restore_network();
    !result.success && result.error.as_deref() == Some(NETWORK_RESTORE_REFUSED)
}

/// Isolation succeeds; when iptables runs here, its policy is then DROP,
/// and it is reset to ACCEPT for the next run.
fn isolate_succeeds(engine: &RemediationEngine) -> bool {
    let result = engine.isolate_network();
    let isolated = result.success && matches!(result.action, RemediationAction::NetworkIsolated);
    let applied = iptables_rules().is_none_or(|rules| rules.contains("-P OUTPUT DROP"));
    if iptables_rules().is_some() {
        for chain in ["INPUT", "OUTPUT", "FORWARD"] {
            let _ = Command::new("iptables").args(["-P", chain, "ACCEPT"]).status();
        }
        let _ = Command::new("iptables").arg("-F").status();
    } else {
        let _ = writeln!(std::io::stderr(), "iptables not available: only the /tmp checks ran");
    }
    isolated && applied
}

#[test]
#[ignore = "root only: run in the isolated Linux container"]
fn root_restore_never_reads_or_writes_planted_tmp_rules() {
    if !in_root_container() {
        return;
    }
    for kind in [Planted::UserFile, Planted::SymlinkToRootFile, Planted::Fifo] {
        planted_names_are_never_touched(kind, true, restore_refuses);
    }
}

#[test]
#[ignore = "root only: run in the isolated Linux container"]
fn root_isolation_never_reads_or_writes_planted_tmp_rules() {
    if !in_root_container() {
        return;
    }
    for kind in [Planted::UserFile, Planted::SymlinkToRootFile, Planted::Fifo] {
        planted_names_are_never_touched(kind, false, isolate_succeeds);
    }
}
