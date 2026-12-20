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
use std::io;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};

use crate::PersistenceType;
use crate::persistence::{PersistenceFinding, Scan, read_text};

/// Kill a process by PID using SIGKILL, through a pidfd (P010 X2).
///
/// The caller has no start time to check, so this is only as safe against
/// pid reuse as the caller's pid; callers that know the start time use
/// [`ProcessRef::open`] with an [`ExpectedStart`].
pub fn kill_process(pid: u32) -> Result<()> {
    let Some(process) = ProcessRef::open(pid, ExpectedStart::Any).with_context(|| format!("pidfd for {pid}"))? else {
        anyhow::bail!("failed to kill process {pid}: no such process");
    };
    process
        .signal(ProcSignal::Kill)
        .with_context(|| format!("failed to kill process {pid}"))?;
    tracing::info!(pid = pid, "killed process via SIGKILL");
    Ok(())
}

// ── Processes held by a pidfd (P010 X2, B0-L4 tree stop) ────────────────────

/// The start time a process must have for a pid to still name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpectedStart {
    /// No check (the pid was learnt a moment ago from a trusted source).
    Any,
    /// `/proc/<pid>/stat` field 22, in clock ticks since boot.
    Ticks(u64),
    /// The kernel's `task->start_boottime` in nanoseconds (as a BPF task
    /// iterator reports it); `/proc` prints it divided down to clock ticks.
    BootNs(u64),
}

impl ExpectedStart {
    /// Whether a process whose `/proc` start time is `ticks` (at `ticks_per_sec`) is the expected one.
    pub const fn matches(self, ticks: u64, ticks_per_sec: u64) -> bool {
        match self {
            Self::Any => true,
            Self::Ticks(t) => t == ticks,
            Self::BootNs(ns) => {
                if ticks_per_sec == 0 {
                    return false;
                }
                let ns_per_tick = 1_000_000_000 / ticks_per_sec;
                ns_per_tick != 0 && ns / ns_per_tick == ticks
            }
        }
    }
}

/// The signals the tree stop and the remediation send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcSignal {
    /// `SIGKILL`.
    Kill,
    /// `SIGSTOP`.
    Stop,
    /// `SIGCONT`.
    Cont,
}

impl ProcSignal {
    const fn raw(self) -> rustix::process::Signal {
        match self {
            Self::Kill => rustix::process::Signal::KILL,
            Self::Stop => rustix::process::Signal::STOP,
            Self::Cont => rustix::process::Signal::CONT,
        }
    }
}

/// Field 22 (start time in clock ticks) of a `/proc/<pid>/stat` line.
pub fn parse_stat_start_ticks(stat: &str) -> Option<u64> {
    let after = stat.rsplit_once(')')?.1;
    // Field 3 (state) is the first after the command; field 22 is 19 further.
    after.split_whitespace().nth(19)?.parse().ok()
}

/// The start time of process `pid` in clock ticks (`/proc/<pid>/stat` field 22).
pub fn start_ticks(pid: u32) -> Option<u64> {
    parse_stat_start_ticks(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

/// Clock ticks per second of `/proc/<pid>/stat`.
pub fn ticks_per_second() -> u64 {
    rustix::param::clock_ticks_per_second()
}

/// Whether a `pidfd_open` failure allows the `kill(2)` fallback: `ENOSYS`
/// (kernel before 5.3) or `EPERM` (a container seccomp profile that predates
/// pidfds). Any other error is reported.
pub const fn pidfd_fallback_allowed(errno: rustix::io::Errno) -> bool {
    matches!(errno, rustix::io::Errno::NOSYS | rustix::io::Errno::PERM)
}

/// Converts a pid to the kernel's type, refusing the values `kill(2)` reads
/// as process groups or as the caller's own group: 0, and anything above
/// `i32::MAX` (negative as an `i32`).
pub fn checked_pid(pid: u32) -> Option<rustix::process::Pid> {
    i32::try_from(pid).ok().and_then(rustix::process::Pid::from_raw)
}

/// How a [`ProcessRef`] reaches its process.
#[derive(Debug)]
enum Handle {
    /// A pidfd: signals reach this process or nobody.
    Pidfd(OwnedFd),
    /// No pidfd on this kernel or under this seccomp profile: `kill(2)` on
    /// the pid, each time after checking that the pid still names the
    /// process with this start time (ticks). The check and the signal are
    /// two steps, so a reuse inside that window is not excluded; the pid
    /// would have to wrap around between them.
    Pid { pid: rustix::process::Pid, start: u64 },
}

/// A process held by a pidfd (`pidfd_open`, Linux 5.3), or, where pidfds are
/// unavailable, by its pid and start time.
///
/// A signal sent through the descriptor reaches the process it was opened
/// on, or nobody: never a later process that reused the pid. The descriptor
/// becomes readable when the process has exited, which tells a zombie that
/// still holds its pid from a live process.
#[derive(Debug)]
pub struct ProcessRef {
    pid: u32,
    handle: Handle,
}

/// Whether `pid` names a process with start time `start` (ticks) that has not exited.
fn pid_alive(pid: u32, start_tick: u64) -> bool {
    let Ok(line) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let state = line
        .rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .and_then(|s| s.chars().next());
    parse_stat_start_ticks(&line) == Some(start_tick) && !matches!(state, Some('Z' | 'X' | 'x') | None)
}

impl ProcessRef {
    /// Opens a pidfd on thread-group leader `pid` and checks that the
    /// process it names still has the `expected` start time. The check runs
    /// after the open: a process the pid named before the open and still
    /// names after it held it throughout, so the descriptor is on that
    /// process.
    ///
    /// Where `pidfd_open` fails with `ENOSYS` or `EPERM`, the process is
    /// held by pid and start time instead (see [`pidfd_fallback_allowed`]).
    ///
    /// `Ok(None)` when no such process exists any more, when the pid now
    /// names another process (reuse), or for pid 0 and pids above
    /// `i32::MAX`, which name no single process.
    pub fn open(pid: u32, expected: ExpectedStart) -> io::Result<Option<Self>> {
        let Some(p) = checked_pid(pid) else {
            return Ok(None);
        };
        let handle = match rustix::process::pidfd_open(p, rustix::process::PidfdFlags::empty()) {
            Ok(fd) => {
                if !matches!(expected, ExpectedStart::Any) {
                    let Some(ticks) = start_ticks(pid) else {
                        return Ok(None); // gone between the open and the read
                    };
                    if !expected.matches(ticks, ticks_per_second()) {
                        return Ok(None);
                    }
                }
                Handle::Pidfd(fd)
            }
            // ESRCH: no such task. EINVAL (with valid pid and empty flags):
            // the pid now names a non-leader thread, so the original
            // thread-group leader is gone.
            Err(rustix::io::Errno::SRCH | rustix::io::Errno::INVAL) => return Ok(None),
            Err(e) if pidfd_fallback_allowed(e) => {
                let Some(ticks) = start_ticks(pid) else {
                    return Ok(None);
                };
                if !expected.matches(ticks, ticks_per_second()) {
                    return Ok(None);
                }
                tracing::debug!(pid, errno = %e, "pidfd_open unavailable; holding the process by pid and start time");
                Handle::Pid { pid: p, start: ticks }
            }
            Err(e) => return Err(e.into()),
        };
        Ok(Some(Self { pid, handle }))
    }

    /// The pid the process was opened on.
    pub const fn pid(&self) -> u32 {
        self.pid
    }

    /// Whether the process is held by a pidfd (false: the `kill(2)` fallback).
    pub const fn has_pidfd(&self) -> bool {
        matches!(self.handle, Handle::Pidfd(_))
    }

    /// The pidfd, when the process is held by one.
    pub fn pidfd(&self) -> Option<BorrowedFd<'_>> {
        match &self.handle {
            Handle::Pidfd(fd) => Some(fd.as_fd()),
            Handle::Pid { .. } => None,
        }
    }

    /// Sends `sig` (`pidfd_send_signal`, or `kill(2)` after the start-time
    /// recheck). `Ok(false)` when the process has already gone (`ESRCH`, or
    /// the pid names another process now).
    pub fn signal(&self, sig: ProcSignal) -> io::Result<bool> {
        let r = match &self.handle {
            Handle::Pidfd(fd) => rustix::process::pidfd_send_signal(fd, sig.raw()),
            Handle::Pid { pid, start } => {
                if !pid_alive(self.pid, *start) {
                    return Ok(false);
                }
                rustix::process::kill_process(*pid, sig.raw())
            }
        };
        match r {
            Ok(()) => Ok(true),
            Err(rustix::io::Errno::SRCH) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Whether the process has exited; a zombie counts as exited.
    pub fn has_exited(&self) -> io::Result<bool> {
        self.wait_exit(Duration::ZERO)
    }

    /// Waits up to `timeout` for the process to exit; true once it has.
    pub fn wait_exit(&self, timeout: Duration) -> io::Result<bool> {
        let deadline = Instant::now().checked_add(timeout);
        match &self.handle {
            Handle::Pidfd(fd) => loop {
                let left = deadline.map_or(Duration::ZERO, |d| d.saturating_duration_since(Instant::now()));
                let ts = rustix::event::Timespec {
                    tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
                    tv_nsec: i64::from(left.subsec_nanos()),
                };
                let mut fds = [rustix::event::PollFd::new(fd, rustix::event::PollFlags::IN)];
                match rustix::event::poll(&mut fds, Some(&ts)) {
                    Ok(_) => return Ok(fds.first().is_some_and(|f| !f.revents().is_empty())),
                    Err(rustix::io::Errno::INTR) => {}
                    Err(e) => return Err(e.into()),
                }
            },
            Handle::Pid { start, .. } => loop {
                if !pid_alive(self.pid, *start) {
                    return Ok(true);
                }
                let left = deadline.map_or(Duration::ZERO, |d| d.saturating_duration_since(Instant::now()));
                if left.is_zero() {
                    return Ok(false);
                }
                std::thread::sleep(left.min(Duration::from_millis(5)));
            },
        }
    }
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

    #[test]
    fn stat_start_ticks_parsed_after_the_command_name() {
        // A command name with spaces and a closing parenthesis inside it.
        let stat = format!("42 (a) b (c)) S {}777 0 0", "1 ".repeat(18));
        assert_eq!(parse_stat_start_ticks(&stat), Some(777));
        assert_eq!(parse_stat_start_ticks("42 (x) S 1 2"), None);
    }

    #[test]
    fn expected_start_matches_ticks_and_boot_ns() {
        assert!(ExpectedStart::Any.matches(5, 100));
        assert!(ExpectedStart::Ticks(500).matches(500, 100));
        assert!(!ExpectedStart::Ticks(500).matches(501, 100));
        // 5.009 s at 100 Hz is tick 500.
        assert!(ExpectedStart::BootNs(5_009_000_000).matches(500, 100));
        assert!(!ExpectedStart::BootNs(5_010_000_000).matches(500, 100));
        assert!(!ExpectedStart::BootNs(5_000_000_000).matches(500, 0));
    }

    /// An inert child (`sleep`) of this test, killed through a pidfd.
    #[test]
    fn pidfd_kill_reaches_the_process_and_reports_exit() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        let start = start_ticks(pid).expect("start time of the child");
        let p = ProcessRef::open(pid, ExpectedStart::Ticks(start))
            .expect("pidfd_open")
            .expect("the child is there");
        assert_eq!(p.pid(), pid);
        assert!(!p.has_exited().expect("poll"), "the child runs");
        assert!(p.signal(ProcSignal::Kill).expect("pidfd_send_signal"));
        assert!(p.wait_exit(Duration::from_secs(5)).expect("poll"), "the child exited");
        // A zombie: still exited, signalling it is harmless.
        assert!(p.has_exited().expect("poll"));
        let status = child.wait().expect("wait");
        assert!(!status.success());
    }

    #[test]
    fn pidfd_open_refuses_a_different_start_time() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        let start = start_ticks(pid).expect("start time of the child");
        // The pid names a process that started at another time: treated as reused.
        let wrong = ProcessRef::open(pid, ExpectedStart::Ticks(start.wrapping_add(1))).expect("pidfd_open");
        assert!(wrong.is_none(), "a pid with another start time is never held");
        let _ = child.kill();
        let _ = child.wait();
        // Reaped: the pid names nothing (or, after reuse, another start time).
        let gone = ProcessRef::open(pid, ExpectedStart::Ticks(start)).expect("pidfd_open");
        assert!(gone.is_none());
    }
    #[test]
    fn pids_that_name_no_single_process_are_refused() {
        // 0 is the caller's own process group for kill(2); values above
        // i32::MAX are negative pids, which name process groups.
        assert!(checked_pid(0).is_none());
        assert!(checked_pid(1u32 << 31).is_none());
        assert!(checked_pid(u32::MAX).is_none());
        assert_eq!(
            checked_pid(1).map(rustix::process::Pid::as_raw_nonzero).map(i32::from),
            Some(1)
        );
        for pid in [0, 1u32 << 31, u32::MAX] {
            assert!(
                ProcessRef::open(pid, ExpectedStart::Any).expect("no error").is_none(),
                "{pid}"
            );
        }
        assert!(kill_process(0).is_err());
    }

    #[test]
    fn only_enosys_and_eperm_fall_back_to_kill() {
        assert!(pidfd_fallback_allowed(rustix::io::Errno::NOSYS));
        assert!(pidfd_fallback_allowed(rustix::io::Errno::PERM));
        assert!(!pidfd_fallback_allowed(rustix::io::Errno::SRCH));
        assert!(!pidfd_fallback_allowed(rustix::io::Errno::MFILE));
        assert!(!pidfd_fallback_allowed(rustix::io::Errno::INVAL));
    }

    /// The `kill(2)` fallback, as on a kernel without pidfds: the start time
    /// is rechecked before every signal.
    #[test]
    fn fallback_handle_rechecks_the_start_time_before_kill() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        let start = start_ticks(pid).expect("start time of the child");
        let p = checked_pid(pid).expect("a valid pid");
        let stale = ProcessRef {
            pid,
            handle: Handle::Pid {
                pid: p,
                start: start.wrapping_add(1),
            },
        };
        assert!(!stale.has_pidfd() && stale.pidfd().is_none());
        assert!(
            !stale.signal(ProcSignal::Kill).expect("no error"),
            "another start time: not signalled"
        );
        assert!(stale.has_exited().expect("no error"));
        let live = ProcessRef {
            pid,
            handle: Handle::Pid { pid: p, start },
        };
        assert!(!live.has_exited().expect("no error"), "the child still runs");
        assert!(live.signal(ProcSignal::Kill).expect("kill"));
        assert!(
            live.wait_exit(Duration::from_secs(5)).expect("no error"),
            "a zombie counts as exited"
        );
        let _ = child.wait();
        assert!(
            !live.signal(ProcSignal::Kill).expect("no error"),
            "reaped: nothing to signal"
        );
    }
}
