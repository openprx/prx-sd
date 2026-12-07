//! The service watchdog ends a monitor whose fanotify reader is wedged (P002
//! batch 4g-F1 round 2).
//!
//! Root only and Linux only: run in the root container with
//! `cargo test -p sd --test root_watchdog -- --ignored`. `TMPDIR` must be a
//! private tmpfs: the marks cover its whole mount, and while the reader hangs
//! every open on it waits. The `sd` binary built for this test carries the
//! fanotify reader fault hook (the `test-hooks` dev-dependency feature).

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const SOCKET: &str = "/run/prx-sd/status.sock";

/// Kills and reaps a child on every exit path.
struct Reaped(Child);

impl Drop for Reaped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_until(limit: Duration, mut ready: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if ready() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    ready()
}

fn spawn_cat(path: &Path) -> Reaped {
    Reaped(Command::new("cat").arg(path).stdout(Stdio::null()).spawn().unwrap())
}

/// A child that appends one line to `path`: its close-write is what the
/// monitor scans (P010 L1: opens are not scanned).
fn spawn_append(path: &Path) -> Reaped {
    Reaped(
        Command::new("/bin/sh")
            .args(["-c", "echo inert >> \"$0\""])
            .arg(path)
            .spawn()
            .unwrap(),
    )
}

fn stderr_of(path: &Path) -> String {
    let mut text = String::new();
    std::fs::File::open(path).unwrap().read_to_string(&mut text).unwrap();
    text
}

#[test]
#[ignore = "root only: fanotify; run in the root container"]
fn root_sd_monitor_hung_reader_exits_70() {
    use std::os::unix::fs::MetadataExt as _;
    assert_eq!(std::fs::metadata("/proc/self").unwrap().uid(), 0, "run as root");
    assert!(!Path::new(SOCKET).exists(), "{SOCKET} already exists");

    let tmp = tempfile::tempdir().unwrap();
    let root: PathBuf = tmp.path().canonicalize().unwrap();
    let data = root.join("data");
    let watched = root.join("watched");
    std::fs::create_dir(&data).unwrap();
    std::fs::create_dir(&watched).unwrap();
    let file_a = watched.join("a.txt");
    let file_b = watched.join("b.txt");
    std::fs::write(&file_a, b"inert file a").unwrap();
    std::fs::write(&file_b, b"inert file b").unwrap();
    // The log lives outside the marked mount, so writing it never waits on
    // the hung reader.
    let log_dir = tempfile::Builder::new().tempdir_in("/var/tmp").unwrap();
    let log = log_dir.path().join("sd.log");

    let mut sd = Reaped(
        Command::new(env!("CARGO_BIN_EXE_sd"))
            .arg("--data-dir")
            .arg(&data)
            .args(["--log-level", "info", "monitor"])
            .arg(&watched)
            .args(["--backend", "fanotify", "--block"])
            .env("PRX_SD_TEST_READER_FAULT", "hang")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&log).unwrap())
            .spawn()
            .unwrap(),
    );
    assert!(
        wait_until(Duration::from_secs(120), || Path::new(SOCKET).exists()
            || sd.0.try_wait().unwrap().is_some()),
        "no status socket:\n{}",
        stderr_of(&log)
    );
    assert!(
        sd.0.try_wait().unwrap().is_none(),
        "sd exited early:\n{}",
        stderr_of(&log)
    );
    assert!(
        stderr_of(&log).contains("test hook armed"),
        "hook not armed:\n{}",
        stderr_of(&log)
    );

    // A: an external write, answered by the healthy reader. The loop's scan
    // of A (its close-write) then raises an own-process event and the reader
    // hangs on it.
    let mut write_a = spawn_append(&file_a);
    assert!(
        wait_until(Duration::from_secs(1), || write_a.0.try_wait().unwrap().is_some()),
        "the write of A did not complete within 1 s"
    );
    let a_done = Instant::now();

    // B: blocks behind the hung reader until the process exits.
    std::thread::sleep(Duration::from_millis(500));
    let mut cat_b = spawn_cat(&file_b);

    let mut status = None;
    assert!(
        wait_until(Duration::from_secs(35), || {
            status = sd.0.try_wait().unwrap();
            status.is_some()
        }),
        "sd did not exit within 35 s of A:\n{}",
        stderr_of(&log)
    );
    let exited = Instant::now();
    let status = status.unwrap();
    let text = stderr_of(&log);
    assert_eq!(status.code(), Some(70), "{status:?}:\n{text}");
    assert!(exited.duration_since(a_done) < Duration::from_secs(35));
    assert!(text.contains("has not answered"), "not a wedge:\n{text}");
    assert!(!Path::new(SOCKET).exists(), "the status socket survived the exit");

    assert!(
        wait_until(Duration::from_secs(2), || cat_b.0.try_wait().unwrap().is_some()),
        "cat of B still blocked 2 s after the exit"
    );
    let started = Instant::now();
    drop(std::fs::File::open(&file_a).unwrap());
    assert!(
        started.elapsed() < Duration::from_millis(100),
        "a fresh open took {:?}",
        started.elapsed()
    );
}
