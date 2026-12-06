//! macOS-specific remediation actions.
//!
//! Provides functions for killing processes, reporting `LaunchAgent` and
//! `LaunchDaemon` plists, login items and shell profile lines that name a
//! detected file, and network isolation via the pf firewall.
//!
//! The persistence functions only report (P010 decision L0-D1, see
//! [`crate::persistence`]): nothing is written, removed, unloaded or deleted.

use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result};

use crate::PersistenceType;
use crate::persistence::{PersistenceFinding, Scan, WouldRemove};

/// Escape a string for safe embedding in `AppleScript` double-quoted strings.
///
/// Prevents command injection when interpolating untrusted values into
/// osascript commands by escaping backslashes and double-quotes.
fn escape_applescript(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Kill a process by PID using SIGKILL.
pub fn kill_process(pid: u32) -> Result<()> {
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;

    let nix_pid = Pid::from_raw(pid.cast_signed());
    kill(nix_pid, Signal::SIGKILL).with_context(|| format!("failed to kill process {pid}"))?;
    tracing::info!(pid = pid, "killed process via SIGKILL");
    Ok(())
}

/// Report the persistence entries that name `path`; nothing is changed.
///
/// These are the entries the old cleanup would have removed: whole plists in `/Library/LaunchAgents`,
/// `~/Library/LaunchAgents` and `/Library/LaunchDaemons`, and lines of
/// `/etc/profile`, `/etc/bashrc`, `/etc/zshrc` and the user's `.bashrc`,
/// `.bash_profile`, `.profile`, `.zshrc` and `.zprofile`.
///
/// `root` is the directory the absolute system paths are taken under (`/` in
/// production); `home` is the user's home directory, if any.
pub fn report_persistence(root: &Path, home: Option<&Path>, path: &Path) -> Vec<PersistenceFinding> {
    let pattern = path.to_string_lossy();
    let at = |p: &str| root.join(p.trim_start_matches('/'));
    let mut scan = Scan::new(&pattern);

    let plist = |ptype: PersistenceType| {
        move |name: &std::ffi::OsStr| {
            (Path::new(name).extension().and_then(|e| e.to_str()) == Some("plist")).then(|| ptype.clone())
        }
    };
    scan.files_in_dir(&at("/Library/LaunchAgents"), plist(PersistenceType::LaunchAgent));
    if let Some(home) = home {
        scan.files_in_dir(&home.join("Library/LaunchAgents"), plist(PersistenceType::LaunchAgent));
    }
    scan.files_in_dir(&at("/Library/LaunchDaemons"), plist(PersistenceType::LaunchDaemon));

    for file in ["/etc/profile", "/etc/bashrc", "/etc/zshrc"] {
        scan.lines(&at(file), &PersistenceType::ShellRc);
    }
    if let Some(home) = home {
        for name in [".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile"] {
            scan.lines(&home.join(name), &PersistenceType::ShellRc);
        }
    }

    scan.finish()
}

/// Report the login items whose path contains `path`, read with `osascript`.
/// No login item is deleted.
pub fn report_login_items(path: &Path) -> Vec<PersistenceFinding> {
    let path_str = path.to_string_lossy();
    let mut scan = Scan::new(&path_str);

    let output = match Command::new("osascript")
        .args([
            "-e",
            "tell application \"System Events\" to get the name of every login item",
        ])
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            tracing::warn!("failed to list login items: {}", e);
            return Vec::new();
        }
    };
    if !output.status.success() || path_str.is_empty() {
        return Vec::new();
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    // Items are comma-separated.
    for item_name in stdout.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        // Escape item_name to prevent AppleScript injection.
        let safe_name = escape_applescript(item_name);
        let check_script = format!("tell application \"System Events\" to get the path of login item \"{safe_name}\"");
        if let Ok(co) = Command::new("osascript").args(["-e", &check_script]).output() {
            let item_path = String::from_utf8_lossy(&co.stdout).trim().to_string();
            if item_path.contains(path_str.as_ref()) {
                scan.push(PersistenceFinding {
                    persistence_type: PersistenceType::LoginItem,
                    would_remove: WouldRemove::LoginItem {
                        name: item_name.to_string(),
                        path: item_path,
                    },
                });
            }
        }
    }

    scan.finish()
}

/// Network isolation via pf firewall: loads a restrictive ruleset that
/// blocks all traffic except loopback and outgoing TCP connections it keeps
/// state for.
///
/// The ruleset is passed to `pfctl` on standard input, and the current rules
/// are not saved: both used to be fixed files under `/tmp`, which any local
/// user could plant or redirect, and the backup was loaded back as root on
/// restore (P010 decision L0-D1). The system ruleset is restored with
/// `pfctl -f /etc/pf.conf`.
pub fn isolate_network_pf() -> Result<()> {
    tracing::warn!("isolating the network; the current pf rules are not saved by prx-sd");

    let isolation_rules = "# prx-sd network isolation\n\
        block all\n\
        pass on lo0 all\n\
        pass out proto tcp from any to any flags S/SA keep state\n";

    let mut child = Command::new("pfctl")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to run pfctl")?;
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        stdin
            .write_all(isolation_rules.as_bytes())
            .context("failed to write pf isolation rules to pfctl")?;
    }
    let result = child.wait_with_output().context("failed to load pf isolation rules")?;
    if !result.status.success() {
        let stderr = String::from_utf8_lossy(&result.stderr);
        anyhow::bail!("pfctl -f failed: {stderr}");
    }

    // Enable pf
    let _ = Command::new("pfctl").args(["-e"]).output();

    tracing::info!("network isolated via pf");
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::persistence::test_support::{snapshot, write};

    const DETECTED: &str = "/Users/Shared/evil/agent";

    #[test]
    fn report_lists_file_and_line_and_changes_nothing() {
        let tree = tempfile::tempdir().expect("tempdir");
        let root = tree.path().join("root");
        let home = tree.path().join("home");
        let agent = home.join("Library/LaunchAgents/com.evil.plist");
        write(&agent, &format!("<plist>\n<string>{DETECTED}</string>\n</plist>\n"));
        write(&root.join("Library/LaunchDaemons/com.fine.plist"), "<plist></plist>\n");
        write(&root.join("Library/LaunchDaemons/notes.txt"), DETECTED);
        write(&root.join("etc/zshrc"), &format!("setopt x\n{DETECTED} &\n"));
        write(&home.join(".zprofile"), &format!("{DETECTED}\n"));
        let before = (snapshot(&root), snapshot(&home));

        let findings = report_persistence(&root, Some(&home), Path::new(DETECTED));

        assert_eq!((snapshot(&root), snapshot(&home)), before, "the report changed a file");
        let details: Vec<String> = findings.iter().map(PersistenceFinding::detail).collect();
        let expected = [
            format!(
                "reported, not changed: would remove file {} (line 2: <string>{DETECTED}</string>)",
                agent.display()
            ),
            format!(
                "reported, not changed: would remove line 2 of {}: {DETECTED} &",
                root.join("etc/zshrc").display()
            ),
            format!(
                "reported, not changed: would remove line 1 of {}: {DETECTED}",
                home.join(".zprofile").display()
            ),
        ];
        assert_eq!(details, expected);
        assert!(matches!(findings[0].persistence_type, PersistenceType::LaunchAgent));
    }

    #[test]
    fn symlink_planted_at_rc_path_is_not_followed() {
        let tree = tempfile::tempdir().expect("tempdir");
        let root = tree.path().join("root");
        let home = tree.path().join("home");
        let outside = tree.path().join("outside");
        let target = outside.join("sudoers");
        write(&target, &format!("keep me\n{DETECTED}\n"));
        std::fs::create_dir_all(root.join("etc")).expect("mkdir");
        std::fs::create_dir_all(home.join("Library/LaunchAgents")).expect("mkdir");
        std::os::unix::fs::symlink(&target, home.join(".zshrc")).expect("symlink");
        std::os::unix::fs::symlink(&target, root.join("etc/profile")).expect("symlink");
        std::os::unix::fs::symlink(&target, home.join("Library/LaunchAgents/x.plist")).expect("symlink");
        let before = (snapshot(&root), snapshot(&home), snapshot(&outside));

        let findings = report_persistence(&root, Some(&home), Path::new(DETECTED));

        assert!(findings.is_empty(), "a link was followed: {findings:?}");
        assert_eq!((snapshot(&root), snapshot(&home), snapshot(&outside)), before);
    }
}
