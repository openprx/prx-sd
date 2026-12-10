//! The fanotify reader's own-process rules and the events the ransomware
//! detector gets from it (P010 batch L1; L0 sections 2.4, 2.7 K16, 2.8
//! F2-L4 and 4).
//!
//! Root only (fanotify needs `CAP_SYS_ADMIN`), so every test is ignored and
//! runs in the disposable VM lane:
//! `cargo test -p prx-sd-realtime --test fanotify_own_processes -- --ignored`.
//! Inert data only: copies of `/bin/true` and plain text files. The marks
//! cover a whole superblock, with program-start permission events: each test
//! marks only a tmpfs it mounted itself ([`support::DedicatedFs`]) and holds a
//! hard [`support::Watchdog`]. Each one takes a process-wide lock for its
//! whole run.
//!
//! The test process is the service here: its own events are answered by
//! pre-pass rule 1, so every exec and write under test comes from a child.
//! Hardened mode (`realtime.fail_closed_exec`) and the worker pool arrive
//! with batches L2 and R2; [`deny_test_programs`] stands in for hardened
//! mode with zero workers ready, and the tests publish child PIDs
//! themselves.

#![cfg(all(target_os = "linux", feature = "test-hooks"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::fs::File;
use std::io::Write as _;
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use prx_sd_realtime::FileSystemMonitor;
use prx_sd_realtime::event::FileEvent;
use prx_sd_realtime::linux::{FanotifyMonitor, HashChecker};
use prx_sd_realtime::own_processes::{HeldExit, Origin, OwnProcesses, SelfBinary};
use prx_sd_realtime::ransomware::{RansomwareConfig, RansomwareDetector, RansomwareVerdict};

/// Held for a whole test: the watchdog's clean-up kills every process below
/// the test process.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const EPERM: i32 = 1;

/// A copy of `/bin/true` named `name` on the marked mount, made executable.
fn exec_copy(dir: &Path, name: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let path = dir.join(name);
    std::fs::copy("/bin/true", &path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

/// Hardened mode with zero workers ready, for the programs under test.
///
/// Every exec of a program with the content of `/bin/true` (every program
/// the tests start is a copy of it) that the pre-pass does not allow is
/// denied. It matches the content instead of denying every exec so that the
/// result does not depend on the mount layout: when `TMPDIR` is on the root
/// mount, the exec of the ELF interpreter (`ld-linux`, opened with
/// `FMODE_EXEC` for every dynamically linked program) is on the marked
/// mount too, and denying it would deny the recorded `sd` binary as well.
/// How real hardened mode treats that interpreter is for batch L2.
fn deny_test_programs() -> HashChecker {
    use sha2::{Digest as _, Sha256};
    let digest: [u8; 32] = Sha256::digest(std::fs::read("/bin/true").unwrap()).into();
    Arc::new(move |hash: &[u8]| hash == digest)
}

/// Every exec is allowed by the hash check.
fn allow_all() -> HashChecker {
    Arc::new(|_: &[u8]| false)
}

/// Starts `monitor` on `dir`, which must be on a [`support::DedicatedFs`];
/// fails the test when a mark landed on a shared file system.
async fn start(mut monitor: FanotifyMonitor, dir: &Path) -> FanotifyMonitor {
    support::refuse_shared_fs(dir);
    monitor
        .start(&[dir.to_path_buf()])
        .await
        .expect("fanotify start (root needed)");
    let record = monitor.coverage().expect("a coverage record after start");
    support::assert_marks_dedicated(record.marked.iter().map(|m| m.device.as_str()));
    monitor
}

/// A shell that waits for one line on stdin, then `exec`s `program`.
///
/// The `exec` keeps the same process. With `own`, its PID is published as a
/// worker before the line is sent, and its exit is acknowledged after it ends.
fn shell_exec(program: &Path, own: Option<&OwnProcesses>) -> ExitStatus {
    let mut shell = support::spawn_grouped(
        Command::new("/bin/sh")
            .args(["-c", "read _ && exec \"$0\""])
            .arg(program)
            .stdin(Stdio::piped())
            .stderr(Stdio::null()),
    )
    .unwrap();
    if let Some(own) = own {
        own.publish_worker(0, shell.id()).unwrap();
    }
    writeln!(shell.stdin.take().unwrap()).unwrap();
    let status = shell.wait().unwrap();
    if let Some(own) = own {
        let _ack = own.worker_exited(shell.id());
    }
    status
}

/// The error of an exec that the kernel refused, if it was refused.
fn exec_errno(program: &Path) -> Option<i32> {
    let result = Command::new(program).status();
    if let Ok(status) = &result {
        assert!(status.success(), "{} ran but failed: {status:?}", program.display());
    }
    result.err().and_then(|e| e.raw_os_error())
}

// ── K16 and section 4: published workers and the sd binary ─────────────────

#[tokio::test(flavor = "multi_thread")]
#[ignore = "root only: fanotify permission marks; run in the VM lane"]
async fn published_worker_exec_is_denied() {
    let _serial = SERIAL.lock().await;
    let _watchdog = support::Watchdog::arm();
    let dir = support::DedicatedFs::new();
    let program = exec_copy(dir.path(), "true-copy");
    let mut monitor = start(FanotifyMonitor::with_hash_checker(4096, allow_all()), dir.path()).await;
    let own = monitor.own_processes();

    // Control: the same shell, unpublished, runs the program.
    assert!(shell_exec(&program, None).success(), "an unpublished exec failed");
    // Published as a worker: its exec is denied, whatever the hash check says.
    let status = shell_exec(&program, Some(&own));
    assert!(!status.success(), "a published worker's exec ran: {status:?}");
    assert_eq!(own.classify(std::process::id()), Origin::Service);
    monitor.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "root only: fanotify permission marks; run in the VM lane"]
async fn worker_exec_allowed_by_self_binary_identity() {
    let _serial = SERIAL.lock().await;
    let _watchdog = support::Watchdog::arm();
    let dir = support::DedicatedFs::new();
    let sd = exec_copy(dir.path(), "sd");
    let other = exec_copy(dir.path(), "other");
    let mut monitor = FanotifyMonitor::with_hash_checker(4096, deny_test_programs());
    monitor
        .set_self_binary(SelfBinary::from_file(File::open(&sd).unwrap()).unwrap())
        .unwrap();
    let mut monitor = start(monitor, dir.path()).await;

    assert_eq!(exec_errno(&sd), None, "the recorded sd binary was not allowed");
    // Same bytes, another inode: not the recorded binary.
    assert_eq!(exec_errno(&other), Some(EPERM), "another program was not denied");
    // Allowed again: the identity is never cached away or consumed.
    assert_eq!(
        exec_errno(&sd),
        None,
        "the second exec of the sd binary was not allowed"
    );
    monitor.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "root only: fanotify permission marks; run in the VM lane"]
async fn hardened_mode_respawns_workers_with_zero_ready() {
    let _serial = SERIAL.lock().await;
    let _watchdog = support::Watchdog::arm();
    let dir = support::DedicatedFs::new();
    let sd = exec_copy(dir.path(), "sd");
    let other = exec_copy(dir.path(), "other");
    let mut monitor = FanotifyMonitor::with_hash_checker(4096, deny_test_programs());
    monitor
        .set_self_binary(SelfBinary::from_file(File::open(&sd).unwrap()).unwrap())
        .unwrap();
    let mut monitor = start(monitor, dir.path()).await;
    let own = monitor.own_processes();

    // Spawn, Ready (published), exit held, slot cleared, reaped: three
    // rounds, each with no worker ready while the next one starts.
    for round in 0..3 {
        let child = support::spawn_grouped(&mut Command::new(&sd))
            .unwrap_or_else(|e| panic!("round {round}: worker spawn refused: {e}"));
        let pid = child.id();
        own.publish_worker(0, pid).unwrap();
        let held = HeldExit::wait(pid).unwrap();
        assert_eq!(held.status(), 0, "round {round}");
        assert_eq!(
            own.classify(pid),
            Origin::Worker,
            "round {round}: held zombie unpublished"
        );
        let ack = own.worker_exited(pid);
        assert_eq!(own.classify(pid), Origin::Other);
        assert_eq!(held.reap(ack.pid()).unwrap(), 0);
        drop(child);
    }
    // What hardened mode cannot judge is still denied.
    assert_eq!(exec_errno(&other), Some(EPERM));
    monitor.stop().await.unwrap();
}

/// The spawner's exec of its held `sd` descriptor is allowed after an upgrade.
///
/// L0 2.8 F2-L4 with amendment L1-A1 11.1: the pre-pass allows the held
/// descriptor's `(dev, ino)` also after a package upgrade renamed a new file
/// over the path (that changes the held inode's ctime, which is not part of the
/// identity). The child's exec of `/proc/self/fd/<n>` of the inherited
/// descriptor stands in for the real spawner's
/// `execveat(fd, "", AT_EMPTY_PATH)` (L2 replaces it).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "root only: fanotify permission marks; run in the VM lane"]
async fn worker_respawn_after_binary_upgrade_in_hardened_mode() {
    let _serial = SERIAL.lock().await;
    let _watchdog = support::Watchdog::arm();
    let dir = support::DedicatedFs::new();
    let sd = exec_copy(dir.path(), "sd");
    let held = File::open(&sd).unwrap();
    let mut monitor = FanotifyMonitor::with_hash_checker(4096, deny_test_programs());
    monitor
        .set_self_binary(SelfBinary::from_file(held.try_clone().unwrap()).unwrap())
        .unwrap();
    let mut monitor = start(monitor, dir.path()).await;

    // The upgrade: a new file is renamed over the path, as dpkg and rpm do.
    let staged = exec_copy(dir.path(), "sd.new");
    std::fs::rename(&staged, &sd).unwrap();

    let through_fd = PathBuf::from(format!("/proc/self/fd/{}", held.as_raw_fd()));
    assert_eq!(
        exec_errno(&through_fd),
        None,
        "the held sd binary was not allowed after the upgrade"
    );
    // The new file at the path is not the recorded binary until a restart.
    assert_eq!(exec_errno(&sd), Some(EPERM));
    monitor.stop().await.unwrap();
}

// ── Section 2.4: the ransomware detector gets real PIDs ────────────────────

#[tokio::test(flavor = "multi_thread")]
#[ignore = "root only: fanotify permission marks; run in the VM lane"]
async fn ransomware_detector_gets_real_pids_from_fanotify() {
    let _serial = SERIAL.lock().await;
    let _watchdog = support::Watchdog::arm();
    let dir = support::DedicatedFs::new();
    let root = dir.path().canonicalize().unwrap();
    let mut monitor = start(FanotifyMonitor::new(4096), &root).await;

    // One child writes five files itself (a builtin with a redirection).
    let mut writer = support::spawn_grouped(
        Command::new("/bin/sh")
            .args(["-c", "for i in 1 2 3 4 5; do echo inert > \"$0/f$i.txt\"; done"])
            .arg(&root),
    )
    .unwrap();
    let writer_pid = writer.id();
    assert!(writer.wait().unwrap().success());

    let mut detector = RansomwareDetector::new(RansomwareConfig {
        modification_threshold: 5,
        ..RansomwareConfig::default()
    });
    let mut close_write_pids = Vec::new();
    let mut verdict = RansomwareVerdict::Clean;
    let rx = monitor.event_receiver_mut();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && close_write_pids.len() < 5 {
        let Ok(Some(event)) = tokio::time::timeout(Duration::from_millis(100), rx.recv()).await else {
            continue;
        };
        if let FileEvent::CloseWrite { path, pid, .. } = &event
            && path.starts_with(&root)
        {
            close_write_pids.push(*pid);
        }
        let v = detector.on_file_event(&event);
        if v != RansomwareVerdict::Clean {
            verdict = v;
        }
    }
    assert_eq!(
        close_write_pids,
        vec![writer_pid; 5],
        "close-write events without the writer's PID"
    );
    match verdict {
        RansomwareVerdict::Suspicious { pid, .. } | RansomwareVerdict::RansomwareDetected { pid, .. } => {
            assert_eq!(pid, writer_pid, "the detector counted the writes under another PID");
        }
        RansomwareVerdict::Clean => panic!("five writes by one process were not counted together"),
    }
    monitor.stop().await.unwrap();
}
