//! Liveness of the fanotify reader (P002 batch 4g-F1).
//!
//! Root only (fanotify needs `CAP_SYS_ADMIN`), so every test is ignored and
//! runs in the disposable VM lane:
//! `cargo test -p prx-sd-realtime --test fanotify_liveness -- --ignored`.
//! The marks cover a whole superblock, with program-start permission events.
//! Each test marks only a tmpfs it mounted itself ([`support::DedicatedFs`])
//! and holds a hard [`support::Watchdog`], so a hung or dead reader holds
//! nothing else and turns into a failure within 60 s. Each test also takes a
//! process-wide lock for its whole run.

#![cfg(all(target_os = "linux", feature = "test-hooks"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use prx_sd_realtime::FileSystemMonitor;
use prx_sd_realtime::linux::{FanotifyMonitor, HashChecker, ReaderFault};
use prx_sd_realtime::liveness::SourceLiveness;

/// Held for a whole test: one test's deny-all or slow group must not stall
/// the program starts of another, and the watchdog's clean-up kills every
/// process below the test process.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn serial() -> tokio::sync::MutexGuard<'static, ()> {
    SERIAL.lock().await
}

const DEAD_WITHIN: Duration = Duration::from_secs(1);

async fn started(dir: &std::path::Path) -> (FanotifyMonitor, SourceLiveness) {
    start_guarded(FanotifyMonitor::new(64), dir).await
}

/// Starts `monitor` on `dir`, which must be on a [`support::DedicatedFs`];
/// fails the test when a mark landed on a shared file system.
async fn start_guarded(mut monitor: FanotifyMonitor, dir: &Path) -> (FanotifyMonitor, SourceLiveness) {
    support::refuse_shared_fs(dir);
    monitor
        .start(&[dir.to_path_buf()])
        .await
        .expect("fanotify start (root needed)");
    let record = monitor.coverage().expect("a coverage record after start");
    support::assert_marks_dedicated(record.marked.iter().map(|m| m.device.as_str()));
    let liveness = monitor.liveness().expect("liveness after start");
    (monitor, liveness)
}

#[tokio::test]
#[ignore = "root only: fanotify permission marks; run in the VM lane"]
async fn root_fanotify_idle_source_stays_fresh() {
    let _serial = serial().await;
    let _watchdog = support::Watchdog::arm();
    let dir = support::DedicatedFs::new();
    let (mut monitor, liveness) = started(dir.path()).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!liveness.is_dead());
    let age = liveness.age_ms().expect("fanotify stamps while idle");
    assert!(age < 1000, "idle reader age {age} ms");
    monitor.stop().await.unwrap();
    assert!(liveness.is_dead(), "a stopped reader is dead");
}

#[tokio::test]
#[ignore = "root only: fanotify permission marks; run in the VM lane"]
async fn root_fanotify_reader_read_error_marks_source_dead() {
    let _serial = serial().await;
    let _watchdog = support::Watchdog::arm();
    let dir = support::DedicatedFs::new();
    let (monitor, liveness) = started(dir.path()).await;
    assert!(!liveness.is_dead());
    monitor.inject_reader_fault(ReaderFault::ReadError);
    tokio::time::timeout(DEAD_WITHIN, liveness.dead())
        .await
        .expect("the reader did not die within 1 s");
    drop(monitor);
}

#[tokio::test]
#[ignore = "root only: fanotify permission marks; run in the VM lane"]
async fn root_fanotify_reader_panic_marks_source_dead() {
    let _serial = serial().await;
    let _watchdog = support::Watchdog::arm();
    let dir = support::DedicatedFs::new();
    let (monitor, liveness) = started(dir.path()).await;
    monitor.inject_reader_fault(ReaderFault::Panic);
    tokio::time::timeout(DEAD_WITHIN, liveness.dead())
        .await
        .expect("the reader did not die within 1 s");
    drop(monitor);
}

/// Since L2-M the only permission event is a program start (no
/// `FAN_OPEN_PERM`), so the exec of a copy of `/bin/true` on the marked mount
/// is what a dead reader would hold.
#[tokio::test]
#[ignore = "root only: fanotify permission marks; run in the VM lane"]
async fn root_fanotify_drop_after_reader_death_releases_execs() {
    let _serial = serial().await;
    let _watchdog = support::Watchdog::arm();
    let dir = support::DedicatedFs::new();
    let program = exec_copy(dir.path());
    let (monitor, liveness) = started(dir.path()).await;
    monitor.inject_reader_fault(ReaderFault::ReadError);
    tokio::time::timeout(DEAD_WITHIN, liveness.dead())
        .await
        .expect("the reader did not die within 1 s");
    // What the exit path does: the fanotify fd is closed without a join.
    drop(monitor);

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let ran = std::process::Command::new(&program).status().is_ok_and(|s| s.success());
        let _ = tx.send(ran);
    });
    let ran = rx
        .recv_timeout(DEAD_WITHIN)
        .expect("a program start on the marked mount still hangs after the drop");
    assert!(ran);
}

/// L2-M security check M2(b), re-check test gap: no open waits for the
/// reader. With the reader hung on a program start (the exec stays held), a
/// plain open, a read and a write-and-close of a file on the marked mount
/// complete at once. They run in this process: an open permission event would
/// wait for the hung reader whoever opened, since the pre-pass that allows
/// the service's own events runs only after the reader reads the event.
///
/// The held program start comes from a shell forked before the group exists.
/// A child forked while this process holds the fanotify descriptor has a copy
/// of it until its exec completes, and an exec held by that very group never
/// completes: dropping the monitor would then not close the group, the exec
/// would wait for ever, and the orphaned group would hold every later program
/// start on the superblock (gate l2ma).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "root only: fanotify permission marks; run in the VM lane"]
async fn root_fanotify_plain_open_completes_while_the_reader_hangs() {
    use std::io::{Read as _, Write as _};
    let _serial = serial().await;
    let _watchdog = support::Watchdog::arm();
    let dir = support::DedicatedFs::new();
    let program = exec_copy(dir.path());
    let data = dir.path().join("data");
    std::fs::write(&data, b"inert").unwrap();
    let mut held = support::spawn_grouped(
        std::process::Command::new("/bin/sh")
            .args(["-c", "read _ && exec \"$0\""])
            .arg(&program)
            .stdin(std::process::Stdio::piped()),
    )
    .unwrap();
    let (monitor, liveness) = started(dir.path()).await;
    monitor.inject_reader_fault(ReaderFault::Hang);

    // The shell execs the program on the line; the hung reader holds it.
    writeln!(held.stdin.take().unwrap()).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        held.try_wait().unwrap().is_none(),
        "the program start was not held: the reader did not hang"
    );

    let (open_tx, open_rx) = std::sync::mpsc::channel();
    let target = data.clone();
    std::thread::spawn(move || {
        let started = Instant::now();
        let mut bytes = Vec::new();
        let read = std::fs::File::open(&target).and_then(|mut f| f.read_to_end(&mut bytes));
        let written = std::fs::OpenOptions::new()
            .append(true)
            .open(&target)
            .and_then(|mut f| f.write_all(b" more"));
        let _ = open_tx.send((read.is_ok() && written.is_ok() && bytes == b"inert", started.elapsed()));
    });
    let (ok, took) = open_rx
        .recv_timeout(DEAD_WITHIN)
        .expect("a plain open waited for the hung reader");
    assert!(ok, "the open, read or write failed");
    assert!(took < Duration::from_millis(100), "the open took {took:?}");
    assert!(
        held.try_wait().unwrap().is_none(),
        "the reader stopped hanging before the open completed"
    );
    assert!(!liveness.is_dead(), "a hung reader keeps its stamp");

    // What the exit path does: the group is closed, so the held program start
    // is allowed by the kernel. The hung reader thread is left behind.
    drop(monitor);
    let deadline = Instant::now() + DEAD_WITHIN;
    let status = loop {
        if let Some(status) = held.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "the held program start was not released by the drop"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(status.success(), "the released program failed: {status:?}");
}

// ── Round 2: no self-wait, prompt answers, per-event stamps ──────────────────

/// Samples `liveness.age_ms()` every 5 ms until dropped; the maximum seen.
struct AgeSampler {
    stop: Arc<AtomicBool>,
    max: Arc<AtomicU64>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl AgeSampler {
    fn start(liveness: &SourceLiveness) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let max = Arc::new(AtomicU64::new(0));
        let (s, m, l) = (Arc::clone(&stop), Arc::clone(&max), liveness.clone());
        let thread = std::thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                if let Some(age) = l.age_ms() {
                    m.fetch_max(age, Ordering::SeqCst);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        Self {
            stop,
            max,
            thread: Some(thread),
        }
    }

    fn finish(mut self) -> u64 {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            t.join().unwrap();
        }
        self.max.load(Ordering::SeqCst)
    }
}

/// Run `program` in a child process (not this process, so not "own"); its
/// wall time.
fn timed_exec(program: &Path) -> Duration {
    let started = Instant::now();
    let status = std::process::Command::new(program).status().unwrap();
    assert!(status.success());
    started.elapsed()
}

/// A copy of `/bin/true` on the marked mount, made executable.
fn exec_copy(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let path = dir.join("true-copy");
    std::fs::copy("/bin/true", &path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

async fn started_with(dir: &Path, checker: HashChecker) -> (FanotifyMonitor, SourceLiveness) {
    start_guarded(FanotifyMonitor::with_hash_checker(4096, checker), dir).await
}

/// A program start on the marked mount is answered at once, alone and ten
/// at a time. (Before L2-M this test timed opens; opens no longer raise a
/// permission event.)
#[tokio::test(flavor = "multi_thread")]
#[ignore = "root only: fanotify permission marks; run in the VM lane"]
async fn root_fanotify_exec_answered_within_100ms() {
    let _serial = serial().await;
    let _watchdog = support::Watchdog::arm();
    let dir = support::DedicatedFs::new();
    let program = exec_copy(dir.path());
    let (mut monitor, liveness) = started(dir.path()).await;
    let sampler = AgeSampler::start(&liveness);

    // The first `cat` after the start took 190 to 200 ms on the one-CPU VM in
    // two runs, the next ones a few: a one-time cost of the first spawn, not
    // of the answers. It is held to the dead-reader bound; the 100 ms bound
    // is for the answers that follow.
    let first = timed_exec(&program);
    assert!(first < DEAD_WITHIN, "the first exec took {first:?}");
    let mut slow = Vec::new();
    for i in 0..20 {
        let took = timed_exec(&program);
        assert!(took < DEAD_WITHIN, "sequential exec {i} took {took:?}");
        if took >= Duration::from_millis(100) {
            slow.push((i, took));
        }
    }
    assert!(
        slow.len() <= 2,
        "more than 2 sequential execs exceeded 100 ms: {slow:?}"
    );
    let program = Arc::new(program);
    let handles: Vec<_> = (0..10)
        .map(|_| {
            let program = Arc::clone(&program);
            std::thread::spawn(move || timed_exec(&program))
        })
        .collect();
    for (i, h) in handles.into_iter().enumerate() {
        let took = h.join().unwrap();
        assert!(took < Duration::from_millis(100), "concurrent exec {i} took {took:?}");
    }
    let max_age = sampler.finish();
    assert!(max_age < 1000, "max source age {max_age} ms");
    assert!(!liveness.is_dead());
    monitor.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "root only: fanotify permission marks; run in the VM lane"]
async fn root_fanotify_block_exec_completes() {
    let _serial = serial().await;
    let _watchdog = support::Watchdog::arm();
    let dir = support::DedicatedFs::new();
    let program = exec_copy(dir.path());
    let (mut monitor, liveness) = started_with(dir.path(), Arc::new(|_: &[u8]| false)).await;
    let started = Instant::now();
    let (tx, rx) = std::sync::mpsc::channel();
    let p = program.clone();
    std::thread::spawn(move || {
        let _ = tx.send(std::process::Command::new(&p).status().map(|s| s.success()));
    });
    let ran = rx
        .recv_timeout(Duration::from_secs(1))
        .expect("the exec did not complete within 1 s");
    assert!(ran.unwrap(), "the exec did not exit 0");
    assert!(started.elapsed() < Duration::from_secs(1));
    assert!(!liveness.is_dead());
    monitor.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "root only: fanotify permission marks; run in the VM lane"]
async fn root_fanotify_block_denies_exec_of_listed_hash() {
    let _serial = serial().await;
    let _watchdog = support::Watchdog::arm();
    let dir = support::DedicatedFs::new();
    let program = exec_copy(dir.path());
    let (mut monitor, liveness) = started_with(dir.path(), Arc::new(|_: &[u8]| true)).await;
    let (tx, rx) = std::sync::mpsc::channel();
    let p = program.clone();
    std::thread::spawn(move || {
        let _ = tx.send(std::process::Command::new(&p).status().map_err(|e| e.raw_os_error()));
    });
    let result = rx
        .recv_timeout(Duration::from_secs(1))
        .expect("the exec was not answered within 1 s");
    assert_eq!(
        result.err(),
        Some(Some(libc_eperm())),
        "the exec was not denied with EPERM"
    );
    assert!(!liveness.is_dead());
    monitor.stop().await.unwrap();
}

const fn libc_eperm() -> i32 {
    1
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "root only: fanotify permission marks; run in the VM lane"]
async fn root_fanotify_exec_burst_stamps_per_event() {
    let _serial = serial().await;
    let _watchdog = support::Watchdog::arm();
    let dir = support::DedicatedFs::new();
    let program = Arc::new(exec_copy(dir.path()));
    let checker: HashChecker = Arc::new(|_: &[u8]| {
        std::thread::sleep(Duration::from_millis(50));
        false
    });
    let (mut monitor, liveness) = started_with(dir.path(), checker).await;
    let sampler = AgeSampler::start(&liveness);
    let started = Instant::now();
    let handles: Vec<_> = (0..100)
        .map(|_| {
            let p = Arc::clone(&program);
            std::thread::spawn(move || std::process::Command::new(&*p).status().map(|s| s.success()))
        })
        .collect();
    for h in handles {
        assert!(h.join().unwrap().unwrap(), "an exec failed");
    }
    let elapsed = started.elapsed();
    let max_age = sampler.finish();
    assert!(elapsed < Duration::from_secs(15), "100 execs took {elapsed:?}");
    assert!(max_age < 1000, "max source age {max_age} ms during the burst");
    monitor.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "root only: fanotify permission marks; run in the VM lane"]
async fn fanotify_skips_own_pid_events() {
    let _serial = serial().await;
    let _watchdog = support::Watchdog::arm();
    let dir = support::DedicatedFs::new();
    let own = dir.path().join("own.txt");
    let child = dir.path().join("child.txt");
    std::fs::write(&own, b"inert").unwrap();
    std::fs::write(&child, b"inert").unwrap();
    let (mut monitor, _liveness) = started(dir.path()).await;

    // Our own open and write: answered at once, not emitted. (Opens raise no
    // permission event since L2-M and were never emitted; the write's
    // close-write would be, were it not ours.)
    let started = Instant::now();
    drop(std::fs::File::open(&own).unwrap());
    std::fs::write(&own, b"inert, rewritten by the service").unwrap();
    assert!(
        started.elapsed() < Duration::from_millis(100),
        "own open and write took {:?}",
        started.elapsed()
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    let rx = monitor.event_receiver_mut();
    while let Ok(event) = rx.try_recv() {
        assert_ne!(
            event.path(),
            own.as_path(),
            "an own-process event was emitted: {event:?}"
        );
    }

    // A published worker (P010 L0 section 4): its close-write is dropped,
    // never emitted. The shell does both itself
    // (builtins with redirections), after it is published.
    let worker_file = dir.path().join("worker.txt");
    // A whole line: `read` returns non-zero at end of file without a newline.
    std::fs::write(&worker_file, b"inert\n").unwrap();
    let worker_file = worker_file.canonicalize().unwrap();
    let mut worker = support::spawn_grouped(
        std::process::Command::new("/bin/sh")
            .args(["-c", "read _ && read line < \"$0\" && echo inert >> \"$0\""])
            .arg(&worker_file)
            .stdin(std::process::Stdio::piped()),
    )
    .unwrap();
    let own_set = monitor.own_processes();
    own_set.publish_worker(0, worker.id()).unwrap();
    {
        use std::io::Write as _;
        let mut stdin = worker.stdin.take().unwrap();
        writeln!(stdin).unwrap();
    }
    let started = Instant::now();
    assert!(worker.wait().unwrap().success(), "the worker's open or write failed");
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "the worker's open and write took {:?}",
        started.elapsed()
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    let rx = monitor.event_receiver_mut();
    while let Ok(event) = rx.try_recv() {
        assert_ne!(
            event.path(),
            worker_file.as_path(),
            "a published worker's event was emitted: {event:?}"
        );
    }
    let _ack = own_set.worker_exited(worker.id());

    // A child's write is emitted (its close-write).
    let child = child.canonicalize().unwrap();
    let rx = monitor.event_receiver_mut();
    let status = std::process::Command::new("/bin/sh")
        .args(["-c", "echo inert >> \"$0\""])
        .arg(&child)
        .status()
        .unwrap();
    assert!(status.success());
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut seen = false;
    while Instant::now() < deadline && !seen {
        match tokio::time::timeout(Duration::from_millis(100), rx.recv()).await {
            Ok(Some(event)) => seen = event.path() == child.as_path(),
            Ok(None) => break,
            Err(_) => {}
        }
    }
    assert!(seen, "the child's close-write was not emitted");
    monitor.stop().await.unwrap();
}
