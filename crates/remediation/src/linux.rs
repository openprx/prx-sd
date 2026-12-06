//! Linux-specific remediation actions.
//!
//! Provides functions for killing processes via signals, reporting
//! persistence entries (crontab, systemd, init scripts, shell profiles,
//! `LD_PRELOAD`) that name a detected file, and network isolation via
//! iptables.
//!
//! The persistence functions only report (P010 decision L0-D1, see
//! [`crate::persistence`]): nothing is written, removed or disabled.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::PersistenceType;
use crate::persistence::{PersistenceFinding, Scan, read_text};

/// Kill a process by PID using SIGKILL.
pub fn kill_process(pid: u32) -> Result<()> {
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;

    #[allow(clippy::cast_possible_wrap)]
    let nix_pid = Pid::from_raw(pid as i32);
    kill(nix_pid, Signal::SIGKILL).with_context(|| format!("failed to kill process {pid}"))?;
    tracing::info!(pid = pid, "killed process via SIGKILL");
    Ok(())
}

/// Report the persistence entries that name `path`; nothing is changed.
///
/// These are the entries the old cleanup would have removed: lines of `/etc/crontab`, `/etc/cron.d/*`,
/// `/var/spool/cron/crontabs/*`, `/etc/rc.local`, `/etc/profile`,
/// `/etc/bash.bashrc`, `/etc/environment`, `/etc/ld.so.preload` and every
/// user's `.bashrc`, `.profile`, `.bash_profile` and `.zshrc`; whole
/// systemd units and timers, `/etc/init.d/*` scripts and `/etc/profile.d/*`
/// files.
///
/// `root` is the directory the absolute system paths are taken under: `/`
/// in production, a test tree in tests.
pub fn report_persistence(root: &Path, path: &Path) -> Vec<PersistenceFinding> {
    let pattern = path.to_string_lossy();
    let at = |p: &str| root.join(p.trim_start_matches('/'));
    let mut scan = Scan::new(&pattern);

    scan.lines(&at("/etc/crontab"), &PersistenceType::Crontab);
    for dir in ["/etc/cron.d", "/var/spool/cron/crontabs"] {
        scan.lines_in_dir(&at(dir), &PersistenceType::Crontab);
    }

    for dir in ["/etc/systemd/system", "/usr/lib/systemd/system"] {
        scan.files_in_dir(&at(dir), |name| {
            match Path::new(name).extension().and_then(|e| e.to_str()) {
                Some(ext) if ext.eq_ignore_ascii_case("service") => Some(PersistenceType::SystemdService),
                Some(ext) if ext.eq_ignore_ascii_case("timer") => Some(PersistenceType::SystemdTimer),
                _ => None,
            }
        });
    }

    scan.lines(&at("/etc/rc.local"), &PersistenceType::InitScript);
    scan.files_in_dir(&at("/etc/init.d"), |_| Some(PersistenceType::InitScript));

    for file in ["/etc/profile", "/etc/bash.bashrc", "/etc/environment"] {
        scan.lines(&at(file), &PersistenceType::BashProfile);
    }
    scan.files_in_dir(&at("/etc/profile.d"), |_| Some(PersistenceType::BashProfile));
    for home in home_dirs(root) {
        for name in [".bashrc", ".profile", ".bash_profile", ".zshrc"] {
            scan.lines(&home.join(name), &PersistenceType::BashProfile);
        }
    }

    scan.lines(&at("/etc/ld.so.preload"), &PersistenceType::LdPreload);

    scan.finish()
}

/// The distinct absolute home directories in `root`'s `/etc/passwd`, taken
/// under `root`.
fn home_dirs(root: &Path) -> BTreeSet<PathBuf> {
    let Some(passwd) = read_text(&root.join("etc/passwd")) else {
        return BTreeSet::new();
    };
    passwd
        .lines()
        .filter_map(|line| line.split(':').nth(5))
        .filter(|home| home.starts_with('/'))
        .map(|home| root.join(home.trim_start_matches('/')))
        .collect()
}

/// Network isolation via iptables: drops all traffic except loopback and
/// established connections.
///
/// The current rules are not saved: the backup used to be written to a fixed
/// file under `/tmp`, which any local user could plant or redirect, and was
/// read back as root on restore (P010 decision L0-D1). Save the rules
/// yourself before enabling isolation (`iptables-save`).
pub fn isolate_network_iptables() -> Result<()> {
    tracing::warn!("isolating the network; the current iptables rules are not saved by prx-sd");
    isolate_with(run_iptables)?;
    tracing::info!("network isolated via iptables (IPv4 only)");
    Ok(())
}

/// The iptables invocations of the isolation, in order.
const ISOLATION_COMMANDS: [&[&str]; 8] = [
    &["-F"],
    &["-A", "INPUT", "-i", "lo", "-j", "ACCEPT"],
    &["-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"],
    &[
        "-A",
        "INPUT",
        "-m",
        "conntrack",
        "--ctstate",
        "ESTABLISHED,RELATED",
        "-j",
        "ACCEPT",
    ],
    &[
        "-A",
        "OUTPUT",
        "-m",
        "conntrack",
        "--ctstate",
        "ESTABLISHED,RELATED",
        "-j",
        "ACCEPT",
    ],
    &["-P", "INPUT", "DROP"],
    &["-P", "OUTPUT", "DROP"],
    &["-P", "FORWARD", "DROP"],
];

/// Run one `iptables` command; the error says why it failed.
fn run_iptables(args: &[&str]) -> std::result::Result<(), String> {
    let output = std::process::Command::new("iptables")
        .args(args)
        .output()
        .map_err(|e| format!("cannot run iptables: {e}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    Err(format!("{}: {}", output.status, stderr.trim()))
}

/// Run every isolation command through `run` and fail unless all succeeded.
/// The error names each failed command, and says whether the isolation is
/// partly in place.
fn isolate_with(mut run: impl FnMut(&[&str]) -> std::result::Result<(), String>) -> Result<()> {
    let mut failed = Vec::new();
    for args in ISOLATION_COMMANDS {
        if let Err(reason) = run(args) {
            failed.push(format!("`iptables {}` ({reason})", args.join(" ")));
        }
    }
    if failed.is_empty() {
        return Ok(());
    }
    let state = if failed.len() == ISOLATION_COMMANDS.len() {
        "network isolation failed, no iptables command succeeded"
    } else {
        "network isolation only partly applied, the host may be partly isolated or may have lost its rules"
    };
    anyhow::bail!("{state}; failed: {}", failed.join("; "))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::persistence::WouldRemove;
    use crate::persistence::test_support::{snapshot, write};

    const DETECTED: &str = "/opt/evil/dropper";

    #[test]
    fn report_lists_file_and_line_and_changes_nothing() {
        let tree = tempfile::tempdir().expect("tempdir");
        let root = tree.path();
        let home = root.join("home/alice");
        write(
            &root.join("etc/crontab"),
            &format!("SHELL=/bin/sh\n* * * * * root {DETECTED} --x\n"),
        );
        write(
            &root.join("etc/cron.d/job"),
            &format!("# job\n\n@reboot root {DETECTED}\n"),
        );
        write(
            &root.join("etc/systemd/system/evil.service"),
            &format!("[Service]\nExecStart={DETECTED}\n"),
        );
        write(
            &root.join("etc/systemd/system/fine.service"),
            "[Service]\nExecStart=/usr/bin/true\n",
        );
        write(&root.join("etc/systemd/system/notes.txt"), DETECTED);
        write(
            &root.join("etc/rc.local"),
            &format!("#!/bin/sh\n{DETECTED} &\nexit 0\n"),
        );
        write(&root.join("etc/profile.d/x.sh"), &format!("export X=1\n{DETECTED}\n"));
        write(&root.join("etc/ld.so.preload"), &format!("{DETECTED}.so\n"));
        write(
            &root.join("etc/passwd"),
            "alice:x:1000:1000::/home/alice:/bin/sh\nbob:x:1001:1001::/home/alice:/bin/sh\n",
        );
        write(&home.join(".bashrc"), &format!("alias ll='ls -l'\n({DETECTED} &)\n"));
        let before = snapshot(root);

        let findings = report_persistence(root, Path::new(DETECTED));

        assert_eq!(snapshot(root), before, "the report changed a file");
        let details: Vec<String> = findings.iter().map(PersistenceFinding::detail).collect();
        let expected = [
            format!(
                "reported, not changed: would remove line 2 of {}: * * * * * root {DETECTED} --x",
                root.join("etc/crontab").display()
            ),
            format!(
                "reported, not changed: would remove line 3 of {}: @reboot root {DETECTED}",
                root.join("etc/cron.d/job").display()
            ),
            format!(
                "reported, not changed: would remove file {} (line 2: ExecStart={DETECTED})",
                root.join("etc/systemd/system/evil.service").display()
            ),
            format!(
                "reported, not changed: would remove line 2 of {}: {DETECTED} &",
                root.join("etc/rc.local").display()
            ),
            format!(
                "reported, not changed: would remove file {} (line 2: {DETECTED})",
                root.join("etc/profile.d/x.sh").display()
            ),
            format!(
                "reported, not changed: would remove line 2 of {}: ({DETECTED} &)",
                home.join(".bashrc").display()
            ),
            format!(
                "reported, not changed: would remove line 1 of {}: {DETECTED}.so",
                root.join("etc/ld.so.preload").display()
            ),
        ];
        assert_eq!(details, expected);
        assert!(matches!(findings[2].persistence_type, PersistenceType::SystemdService));
        assert!(matches!(findings[6].persistence_type, PersistenceType::LdPreload));
    }

    #[test]
    fn symlink_planted_at_rc_path_is_not_followed() {
        let tree = tempfile::tempdir().expect("tempdir");
        let root = tree.path().join("root");
        let outside = tree.path().join("outside");
        // A file the attacker wants root to rewrite, naming the detected path.
        let target = outside.join("shadow");
        write(&target, &format!("keep me\n{DETECTED}\n"));
        write(&root.join("etc/passwd"), "alice:x:1000:1000::/home/alice:/bin/sh\n");
        std::fs::create_dir_all(root.join("home/alice")).expect("mkdir");
        std::fs::create_dir_all(root.join("etc/cron.d")).expect("mkdir");
        std::os::unix::fs::symlink(&target, root.join("home/alice/.bashrc")).expect("symlink");
        std::os::unix::fs::symlink(&target, root.join("etc/profile")).expect("symlink");
        std::os::unix::fs::symlink(&target, root.join("etc/cron.d/job")).expect("symlink");
        let before = (snapshot(&root), snapshot(&outside));

        let findings = report_persistence(&root, Path::new(DETECTED));

        assert!(findings.is_empty(), "a link was followed: {findings:?}");
        assert_eq!((snapshot(&root), snapshot(&outside)), before);
        assert!(
            std::fs::symlink_metadata(root.join("home/alice/.bashrc"))
                .expect("lstat")
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn fifo_at_rc_path_does_not_block_the_report() {
        let tree = tempfile::tempdir().expect("tempdir");
        let root = tree.path();
        std::fs::create_dir_all(root.join("etc")).expect("mkdir");
        nix::unistd::mkfifo(&root.join("etc/rc.local"), nix::sys::stat::Mode::S_IRWXU).expect("mkfifo");
        write(&root.join("etc/profile"), &format!("{DETECTED}\n"));
        let findings = report_persistence(root, Path::new(DETECTED));
        let [finding] = findings.as_slice() else {
            panic!("expected one finding: {findings:?}");
        };
        assert!(matches!(&finding.would_remove, WouldRemove::Line { line: 1, .. }));
    }

    #[test]
    fn isolation_reports_failure_when_every_command_fails() {
        let err = isolate_with(|_| Err("no iptables".to_string())).expect_err("must fail");
        let text = err.to_string();
        assert!(text.contains("no iptables command succeeded"), "{text}");
        assert!(text.contains("`iptables -F`"), "{text}");
        assert!(text.contains("`iptables -P FORWARD DROP`"), "{text}");
    }

    #[test]
    fn isolation_reports_partial_failure_naming_the_command() {
        let mut calls = 0;
        let err = isolate_with(|args| {
            calls += 1;
            if args.first() == Some(&"-P") && args.get(1) == Some(&"OUTPUT") {
                Err("exit status: 4".to_string())
            } else {
                Ok(())
            }
        })
        .expect_err("must fail");
        let text = err.to_string();
        assert_eq!(calls, ISOLATION_COMMANDS.len());
        assert!(text.contains("partly applied"), "{text}");
        assert!(text.contains("`iptables -P OUTPUT DROP` (exit status: 4)"), "{text}");
        assert!(!text.contains("-P INPUT"), "{text}");
    }

    #[test]
    fn isolation_succeeds_when_every_command_succeeds() {
        isolate_with(|_| Ok(())).expect("all commands succeeded");
    }
}
