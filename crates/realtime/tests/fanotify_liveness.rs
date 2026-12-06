//! Liveness of the fanotify reader (P002 batch 4g-F1).
//!
//! Root only (fanotify needs `CAP_SYS_ADMIN`), so every test is ignored and
//! runs in the root container:
//! `cargo test -p prx-sd-realtime --test fanotify_liveness -- --ignored --test-threads=1`.
//! The marks cover the whole mount of the temporary directory; point
//! `TMPDIR` at a mount of its own (a tmpfs) so that a dead reader holds
//! nothing else, and run the tests one at a time.

#![cfg(all(target_os = "linux", feature = "test-hooks"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use prx_sd_realtime::FileSystemMonitor;
use prx_sd_realtime::linux::{FanotifyMonitor, ReaderFault};
use prx_sd_realtime::liveness::SourceLiveness;

const DEAD_WITHIN: Duration = Duration::from_secs(1);

async fn started(dir: &std::path::Path) -> (FanotifyMonitor, SourceLiveness) {
    let mut monitor = FanotifyMonitor::new(64);
    monitor
        .start(&[dir.to_path_buf()])
        .await
        .expect("fanotify start (root needed)");
    let liveness = monitor.liveness().expect("liveness after start");
    (monitor, liveness)
}

#[tokio::test]
#[ignore = "root only: fanotify; run in the root container"]
async fn root_fanotify_idle_source_stays_fresh() {
    let dir = tempfile::tempdir().unwrap();
    let (mut monitor, liveness) = started(dir.path()).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!liveness.is_dead());
    let age = liveness.age_ms().expect("fanotify stamps while idle");
    assert!(age < 1000, "idle reader age {age} ms");
    monitor.stop().await.unwrap();
    assert!(liveness.is_dead(), "a stopped reader is dead");
}

#[tokio::test]
#[ignore = "root only: fanotify; run in the root container"]
async fn root_fanotify_reader_read_error_marks_source_dead() {
    let dir = tempfile::tempdir().unwrap();
    let (monitor, liveness) = started(dir.path()).await;
    assert!(!liveness.is_dead());
    monitor.inject_reader_fault(ReaderFault::ReadError);
    tokio::time::timeout(DEAD_WITHIN, liveness.dead())
        .await
        .expect("the reader did not die within 1 s");
    drop(monitor);
}

#[tokio::test]
#[ignore = "root only: fanotify; run in the root container"]
async fn root_fanotify_reader_panic_marks_source_dead() {
    let dir = tempfile::tempdir().unwrap();
    let (monitor, liveness) = started(dir.path()).await;
    monitor.inject_reader_fault(ReaderFault::Panic);
    tokio::time::timeout(DEAD_WITHIN, liveness.dead())
        .await
        .expect("the reader did not die within 1 s");
    drop(monitor);
}

#[tokio::test]
#[ignore = "root only: fanotify; run in the root container"]
async fn root_fanotify_drop_after_reader_death_releases_opens() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("probe.txt");
    std::fs::write(&file, b"inert").unwrap();
    let (monitor, liveness) = started(dir.path()).await;
    monitor.inject_reader_fault(ReaderFault::ReadError);
    tokio::time::timeout(DEAD_WITHIN, liveness.dead())
        .await
        .expect("the reader did not die within 1 s");
    // What the exit path does: the fanotify fd is closed without a join.
    drop(monitor);

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let opened = std::fs::File::open(&file).is_ok();
        let _ = tx.send(opened);
    });
    let opened = rx
        .recv_timeout(DEAD_WITHIN)
        .expect("an open on the marked mount still hangs after the drop");
    assert!(opened);
}
