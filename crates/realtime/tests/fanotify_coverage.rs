//! Cross-mount coverage of the fanotify monitor (P010 batch L2-M; L0 2.2,
//! claims K4 and K5 of 2.7).
//!
//! Root only (fanotify and mount need `CAP_SYS_ADMIN`), so every test is
//! ignored and runs in the disposable VM lane:
//! `cargo test -p prx-sd-realtime --test fanotify_coverage -- --ignored`.
//! Inert: the only file systems are tmpfs, bind and mqueue (or proc) mounts
//! the tests make below their own temporary directories and detach again,
//! plus one FUSE mount with no daemon behind it, which nothing opens (its
//! connection is aborted before it is detached); the only files are plain
//! text written by a child shell. The test process
//! is the service here (pre-pass rule 1 answers its own events and passes
//! none on), so every write under test comes from a child. Each group places
//! program-start permission marks, so every test roots its marks in a tmpfs
//! it mounted itself ([`support::DedicatedFs`]), holds a hard
//! [`support::Watchdog`] and takes a process-wide lock.

#![cfg(all(target_os = "linux", feature = "test-hooks"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, unsafe_code)]

mod support;

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use prx_sd_realtime::FileSystemMonitor;
use prx_sd_realtime::coverage::{CoverageRecord, ExcludeRule, MarkMode, SkipRule};
use prx_sd_realtime::event::FileEvent;
use prx_sd_realtime::linux::FanotifyMonitor;

/// Held for a whole test: the watchdog's clean-up kills every process below
/// the test process.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const WITHIN: Duration = Duration::from_secs(3);

fn c_path(path: &Path) -> CString {
    CString::new(path.as_os_str().as_bytes()).unwrap()
}

/// A mount made by the test, detached (`MNT_DETACH`) when dropped.
struct Mounted {
    point: PathBuf,
}

impl Mounted {
    fn mount(source: &str, point: &Path, fs_type: Option<&str>, flags: libc::c_ulong) -> std::io::Result<Self> {
        std::fs::create_dir_all(point).unwrap();
        let source = CString::new(source).unwrap();
        let target = c_path(point);
        let fs_type = fs_type.map(|t| CString::new(t).unwrap());
        // SAFETY: every pointer is either null or a NUL-terminated string
        // that outlives the call; no data argument is passed.
        let rc = unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                fs_type.as_ref().map_or(std::ptr::null(), |t| t.as_ptr()),
                flags,
                std::ptr::null(),
            )
        };
        if rc == 0 {
            Ok(Self {
                point: point.to_path_buf(),
            })
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    fn tmpfs(point: &Path) -> Self {
        Self::mount("prx-l2m-test", point, Some("tmpfs"), 0).expect("mount tmpfs (root needed)")
    }

    fn bind(from: &Path, point: &Path) -> Self {
        let from = from.to_str().unwrap();
        Self::mount(from, point, None, libc::MS_BIND).expect("bind mount")
    }

    fn unmount(self) {
        drop(self);
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        let target = c_path(&self.point);
        // SAFETY: target is a NUL-terminated string that outlives the call.
        unsafe {
            libc::umount2(target.as_ptr(), libc::MNT_DETACH);
        }
    }
}

/// A tmpfs of the test's own and its root, canonical, as mountinfo and the
/// events name it.
fn base() -> (support::DedicatedFs, PathBuf) {
    let fs = support::DedicatedFs::new();
    let path = fs.path().to_path_buf();
    (fs, path)
}

/// Fails the test when one of `roots` is on a shared file system.
fn refuse_shared(roots: &[PathBuf]) {
    for root in roots {
        support::refuse_shared_fs(root);
    }
}

async fn started(roots: &[PathBuf]) -> FanotifyMonitor {
    refuse_shared(roots);
    let mut monitor = FanotifyMonitor::new(4096);
    monitor.start(roots).await.expect("fanotify start (root needed)");
    let record = monitor.coverage().expect("a coverage record after start");
    support::assert_marks_dedicated(record.marked.iter().map(|m| m.device.as_str()));
    monitor
}

fn shown(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn marked_at<'a>(record: &'a CoverageRecord, point: &Path) -> Option<&'a prx_sd_realtime::coverage::MarkedFs> {
    record.marked.iter().find(|m| m.mount_point == shown(point))
}

fn listed_anywhere(record: &CoverageRecord, point: &Path) -> bool {
    let point = shown(point);
    record
        .marked
        .iter()
        .any(|m| m.mount_point == point || m.also_at.contains(&point))
        || record.skipped.iter().any(|s| s.mount_point == point)
        || record.excluded.iter().any(|e| e.mount_point == point)
        || record.failed.iter().any(|f| f.mount_point == point)
}

/// Wait until the monitor's record satisfies `ready`.
async fn wait_coverage(monitor: &FanotifyMonitor, ready: impl Fn(&CoverageRecord) -> bool) -> CoverageRecord {
    let deadline = Instant::now() + WITHIN;
    loop {
        let record = monitor.coverage().expect("a record after start");
        if ready(&record) {
            return record;
        }
        assert!(
            Instant::now() < deadline,
            "coverage did not change as expected: {record:#?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// One plain-text write by a child shell (not the service).
fn child_write(path: &Path) {
    let status = Command::new("/bin/sh")
        .args(["-c", "echo inert > \"$0\""])
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success(), "write of {} failed", path.display());
}

/// The paths of the close-write events that arrive within `within`, until
/// one is `until`.
async fn close_writes(monitor: &mut FanotifyMonitor, within: Duration, until: Option<&Path>) -> Vec<PathBuf> {
    let rx = monitor.event_receiver_mut();
    let deadline = Instant::now() + within;
    let mut seen = Vec::new();
    while Instant::now() < deadline {
        if let Ok(Some(FileEvent::CloseWrite { path, .. })) =
            tokio::time::timeout(Duration::from_millis(50), rx.recv()).await
        {
            let done = until.is_some_and(|u| u == path);
            seen.push(path);
            if done {
                break;
            }
        }
    }
    seen
}

async fn assert_close_write(monitor: &mut FanotifyMonitor, file: &Path) {
    let seen = close_writes(monitor, WITHIN, Some(file)).await;
    assert!(
        seen.iter().any(|p| p == file),
        "no close-write for {}; saw {seen:?}",
        file.display()
    );
}

// ── K5: a file system mounted after start ──────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
#[ignore = "root only: fanotify and mount; run in the VM lane"]
async fn root_tmpfs_mounted_after_start_is_marked_and_reports_events() {
    let _serial = SERIAL.lock().await;
    let _watchdog = support::Watchdog::arm();
    let (_dir, root) = base();
    let mut monitor = started(std::slice::from_ref(&root)).await;
    let point = root.join("late");
    let mount = Mounted::tmpfs(&point);
    let record = wait_coverage(&monitor, |c| marked_at(c, &point).is_some()).await;
    assert_eq!(
        record.mark_mode,
        MarkMode::Filesystem,
        "kernel of the lane is newer than 4.20"
    );
    let file = point.join("written.txt");
    child_write(&file);
    assert_close_write(&mut monitor, &file).await;
    monitor.stop().await.unwrap();
    drop(mount);
}

// ── K4: a second file system under the root at start ───────────────────────

#[tokio::test(flavor = "multi_thread")]
#[ignore = "root only: fanotify and mount; run in the VM lane"]
async fn root_second_filesystem_under_root_at_start_is_covered() {
    let _serial = SERIAL.lock().await;
    let _watchdog = support::Watchdog::arm();
    let (_dir, root) = base();
    let point = root.join("second");
    let mount = Mounted::tmpfs(&point);
    let mut monitor = started(std::slice::from_ref(&root)).await;
    let record = monitor.coverage().unwrap();
    assert!(marked_at(&record, &point).is_some(), "{record:#?}");
    assert_eq!(record.roots, [shown(&root)]);
    let file = point.join("written.txt");
    child_write(&file);
    assert_close_write(&mut monitor, &file).await;
    monitor.stop().await.unwrap();
    drop(mount);
}

// ── Superblock dedupe ──────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
#[ignore = "root only: fanotify and mount; run in the VM lane"]
async fn root_bind_mount_is_not_double_marked() {
    let _serial = SERIAL.lock().await;
    let _watchdog = support::Watchdog::arm();
    let (_dir, root) = base();
    let first = root.join("a");
    let second = root.join("b");
    let tmpfs = Mounted::tmpfs(&first);
    let bind = Mounted::bind(&first, &second);
    let mut monitor = started(std::slice::from_ref(&root)).await;
    let record = monitor.coverage().unwrap();
    let marked = marked_at(&record, &first).expect("the tmpfs is marked");
    let same = record.marked.iter().filter(|m| m.device == marked.device).count();
    assert_eq!(same, 1, "one mark per superblock: {record:#?}");
    assert_eq!(marked.also_at, [shown(&second)]);
    // The one mark covers writes through the bind mount too.
    let file = second.join("through-bind.txt");
    child_write(&file);
    assert_close_write(&mut monitor, &file).await;
    monitor.stop().await.unwrap();
    drop(bind);
    drop(tmpfs);
}

// ── Skip list ──────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
#[ignore = "root only: fanotify and mount; run in the VM lane"]
async fn root_skip_list_filesystem_is_not_marked() {
    let _serial = SERIAL.lock().await;
    let _watchdog = support::Watchdog::arm();
    let (_dir, root) = base();
    let point = root.join("skipped");
    let mount = Mounted::mount("mqueue", &point, Some("mqueue"), 0)
        .or_else(|_| Mounted::mount("proc", &point, Some("proc"), 0))
        .expect("mount mqueue or proc (root needed)");
    let monitor = started(std::slice::from_ref(&root)).await;
    let record = monitor.coverage().unwrap();
    let skipped = record
        .skipped
        .iter()
        .find(|s| s.mount_point == shown(&point))
        .unwrap_or_else(|| panic!("not listed as skipped: {record:#?}"));
    assert_eq!(skipped.rule, SkipRule::SkipList);
    assert!(marked_at(&record, &point).is_none());
    assert!(record.failed.is_empty(), "{record:#?}");
    drop(monitor);
    drop(mount);
}

// ── Unmount ────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
#[ignore = "root only: fanotify and mount; run in the VM lane"]
async fn root_unmounted_filesystem_leaves_coverage() {
    let _serial = SERIAL.lock().await;
    let _watchdog = support::Watchdog::arm();
    let (_dir, root) = base();
    let mut monitor = started(std::slice::from_ref(&root)).await;
    let point = root.join("gone");
    let mount = Mounted::tmpfs(&point);
    wait_coverage(&monitor, |c| marked_at(c, &point).is_some()).await;
    mount.unmount();
    let record = wait_coverage(&monitor, |c| !listed_anywhere(c, &point)).await;
    // The file system holding the root stays marked.
    assert!(!record.marked.is_empty(), "{record:#?}");
    monitor.stop().await.unwrap();
}

// ── Path filter ────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
#[ignore = "root only: fanotify and mount; run in the VM lane"]
async fn root_write_outside_the_roots_on_a_marked_superblock_is_not_reported() {
    let _serial = SERIAL.lock().await;
    let _watchdog = support::Watchdog::arm();
    let (_dir, top) = base();
    // A superblock of the test's own: the root is one directory of it.
    let fs = top.join("fs");
    let mount = Mounted::tmpfs(&fs);
    let watched = fs.join("watched");
    let outside = fs.join("outside");
    std::fs::create_dir(&watched).unwrap();
    std::fs::create_dir(&outside).unwrap();
    let mut monitor = started(std::slice::from_ref(&watched)).await;
    let record = monitor.coverage().unwrap();
    assert!(marked_at(&record, &fs).is_some(), "{record:#?}");

    child_write(&outside.join("not-reported.txt"));
    let inside = watched.join("reported.txt");
    child_write(&inside);
    let seen = close_writes(&mut monitor, WITHIN, Some(&inside)).await;
    assert!(seen.contains(&inside), "the write inside was not reported: {seen:?}");
    assert!(
        !seen.iter().any(|p| p.starts_with(&outside)),
        "a write outside the roots was reported: {seen:?}"
    );
    monitor.stop().await.unwrap();
    drop(mount);
}

/// L2-M security check Q1: scope is decided by the event's mount, in file
/// system terms. A write under the root made through a bind mount outside
/// the roots is reported; one through a bind of a directory outside the root
/// is not.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "root only: fanotify and mount; run in the VM lane"]
async fn root_write_through_a_bind_mount_outside_the_roots_is_reported() {
    let _serial = SERIAL.lock().await;
    let _watchdog = support::Watchdog::arm();
    let (_dir, top) = base();
    let fs = top.join("fs");
    let mount = Mounted::tmpfs(&fs);
    let watched = fs.join("watched");
    let outside = fs.join("outside");
    std::fs::create_dir(&watched).unwrap();
    std::fs::create_dir(&outside).unwrap();
    let via_watched = top.join("via-watched");
    let via_outside = top.join("via-outside");
    let bind_watched = Mounted::bind(&watched, &via_watched);
    let bind_outside = Mounted::bind(&outside, &via_outside);
    let mut monitor = started(std::slice::from_ref(&watched)).await;

    child_write(&via_outside.join("not-reported.txt"));
    let through_bind = via_watched.join("reported.txt");
    child_write(&through_bind);
    let seen = close_writes(&mut monitor, WITHIN, Some(&through_bind)).await;
    assert!(
        seen.contains(&through_bind),
        "the write under the root through a bind mount was not reported: {seen:?}"
    );
    assert!(
        !seen.iter().any(|p| p.starts_with(&via_outside)),
        "a write outside the root through a bind mount was reported: {seen:?}"
    );
    monitor.stop().await.unwrap();
    drop(bind_outside);
    drop(bind_watched);
    drop(mount);
}

/// L2-M security check M2(a): a FUSE mount is excluded by rule, neither
/// marked nor a failure. The mount has no daemon: nothing may open it, and
/// its connection is aborted (the `/dev/fuse` descriptor closed) before it is
/// detached. Skipped where `/dev/fuse` cannot be opened.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "root only: fanotify and mount; run in the VM lane"]
async fn root_fuse_mount_is_excluded_by_rule() {
    use std::os::fd::AsRawFd as _;
    let _serial = SERIAL.lock().await;
    let _watchdog = support::Watchdog::arm();
    let Ok(device) = std::fs::OpenOptions::new().read(true).write(true).open("/dev/fuse") else {
        return;
    };
    let (_dir, root) = base();
    let point = root.join("fuse");
    std::fs::create_dir(&point).unwrap();
    let target = c_path(&point);
    let data = CString::new(format!("fd={},rootmode=40000,user_id=0,group_id=0", device.as_raw_fd())).unwrap();
    // SAFETY: every pointer is a NUL-terminated string that outlives the
    // call.
    let rc = unsafe {
        libc::mount(
            c"prx-l2m-fuse".as_ptr(),
            target.as_ptr(),
            c"fuse".as_ptr(),
            0,
            data.as_ptr().cast(),
        )
    };
    assert_eq!(rc, 0, "mount fuse: {}", std::io::Error::last_os_error());
    let mount = Mounted { point: point.clone() };

    let mut monitor = started(std::slice::from_ref(&root)).await;
    let record = monitor.coverage().unwrap();
    let excluded = record
        .excluded
        .iter()
        .find(|e| e.mount_point == shown(&point))
        .unwrap_or_else(|| panic!("the FUSE mount is not excluded: {record:#?}"));
    assert_eq!(excluded.rule, ExcludeRule::Fuse);
    assert_eq!(excluded.reason, "FUSE needs its own permission group (follow-up)");
    assert!(marked_at(&record, &point).is_none());
    assert!(!record.failed.iter().any(|f| f.mount_point == shown(&point)));
    monitor.stop().await.unwrap();
    drop(device);
    drop(mount);
}

// ── The control thread ─────────────────────────────────────────────────────

/// L2-M security check M3: a control thread that hangs before its first mark
/// set fails the start within its bound, with a clear error.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "root only: fanotify; run in the VM lane"]
async fn root_hanging_control_thread_fails_the_start() {
    let _serial = SERIAL.lock().await;
    let _watchdog = support::Watchdog::arm();
    let (_dir, root) = base();
    refuse_shared(std::slice::from_ref(&root));
    let mut monitor = FanotifyMonitor::new(4096);
    monitor.inject_control_hang();
    let began = Instant::now();
    let err = monitor
        .start(std::slice::from_ref(&root))
        .await
        .expect_err("a hanging control thread did not fail the start");
    assert!(
        began.elapsed() < Duration::from_secs(15),
        "the start took {:?}",
        began.elapsed()
    );
    let text = format!("{err:#}");
    assert!(text.contains("did not finish marking within 10 s"), "{text}");
}

/// M3: a control thread that hangs later stops stamping its liveness, which
/// the service guard watches; the reader's stays fresh.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "root only: fanotify; run in the VM lane"]
async fn root_hanging_control_thread_goes_stale() {
    let _serial = SERIAL.lock().await;
    let _watchdog = support::Watchdog::arm();
    let (_dir, root) = base();
    let mut monitor = started(std::slice::from_ref(&root)).await;
    let control = monitor.control_liveness().expect("control liveness after start");
    let reader = monitor.liveness().expect("reader liveness after start");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(control.age_ms().unwrap() < 1000, "an idle control thread is stamped");
    monitor.inject_control_hang();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(
        control.age_ms().unwrap() >= 1000,
        "a hanging control thread kept its stamp fresh"
    );
    assert!(!control.is_dead());
    assert!(reader.age_ms().unwrap() < 1000);
    monitor.stop().await.unwrap();
}

// ── The record file ────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
#[ignore = "root only: fanotify and mount; run in the VM lane"]
async fn root_coverage_record_is_written_0644_and_removed_on_stop() {
    use std::os::unix::fs::MetadataExt as _;
    let _serial = SERIAL.lock().await;
    let _watchdog = support::Watchdog::arm();
    let (_dir, root) = base();
    let run_dir = tempfile::tempdir().unwrap();
    let run = run_dir.path().canonicalize().unwrap();
    let file = run.join("prx-sd").join("coverage.json");
    refuse_shared(std::slice::from_ref(&root));
    let mut monitor = FanotifyMonitor::new(4096);
    monitor.set_coverage_file(Some(file.clone()));
    monitor
        .start(std::slice::from_ref(&root))
        .await
        .expect("fanotify start");

    let deadline = Instant::now() + WITHIN;
    while !file.exists() {
        assert!(Instant::now() < deadline, "no record at {}", file.display());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let meta = std::fs::symlink_metadata(&file).unwrap();
    assert_eq!(meta.mode() & 0o7777, 0o644);
    assert_eq!(meta.uid(), 0);
    let dir_meta = std::fs::metadata(file.parent().unwrap()).unwrap();
    assert_eq!(dir_meta.mode() & 0o7777, 0o755);
    let written = CoverageRecord::from_json(&std::fs::read(&file).unwrap()).unwrap();
    assert_eq!(written.pid, std::process::id());
    assert!(written.same_content(&monitor.coverage().unwrap()));

    monitor.stop().await.unwrap();
    assert!(!file.exists(), "the record outlived the monitor");
}
