//! The service watchdog ends a monitor whose fanotify reader is wedged (P002
//! batch 4g-F1 round 2).
//!
//! Root only and Linux only: run in the disposable VM lane with
//! `cargo test -p sd --test root_watchdog -- --ignored`. The marks cover a
//! whole superblock, and while the reader hangs every program start on it
//! waits, so the test watches a tmpfs it mounted itself
//! ([`support::DedicatedFs`]) and holds a hard [`support::Watchdog`]: should
//! `sd` not exit, the test kills it within 60 s and fails. The `sd` binary
//! built for this test carries the fanotify reader fault hook (the
//! `test-hooks` dev-dependency feature).

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../realtime/tests/support/mod.rs"]
mod support;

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

/// A child that runs `program`: a program start, since L2-M the only
/// permission event (no `FAN_OPEN_PERM`).
///
/// Through a shell that `exec`s it (same process): `spawn` returns only once
/// the child's own exec has completed, so a direct spawn of `program` would
/// block this thread on the hung reader until `sd` exits (gate l2ma). The
/// shell is not on the marked file system, so its start never waits.
fn spawn_exec(program: &Path) -> Reaped {
    Reaped(
        support::spawn_grouped(
            Command::new("/bin/sh")
                .args(["-c", "exec \"$0\""])
                .arg(program)
                .stdout(Stdio::null()),
        )
        .unwrap(),
    )
}

/// A copy of `/bin/true` at `path`, made executable.
fn exec_copy(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::copy("/bin/true", path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn stderr_of(path: &Path) -> String {
    let mut text = String::new();
    std::fs::File::open(path).unwrap().read_to_string(&mut text).unwrap();
    text
}

#[test]
#[ignore = "root only: fanotify permission marks; run in the VM lane"]
fn root_sd_monitor_hung_reader_exits_70() {
    use std::os::unix::fs::MetadataExt as _;
    assert_eq!(std::fs::metadata("/proc/self").unwrap().uid(), 0, "run as root");
    assert!(!Path::new(SOCKET).exists(), "{SOCKET} already exists");
    let _watchdog = support::Watchdog::arm();

    let fs = support::DedicatedFs::new();
    let root: PathBuf = fs.path().to_path_buf();
    let data = root.join("data");
    let watched = root.join("watched");
    std::fs::create_dir(&data).unwrap();
    std::fs::create_dir(&watched).unwrap();
    let program_a = watched.join("a-true");
    let program_b = watched.join("b-true");
    exec_copy(&program_a);
    exec_copy(&program_b);
    // The log lives outside the marked mount, so writing it never waits on
    // the hung reader.
    let log_dir = tempfile::Builder::new().tempdir_in("/var/tmp").unwrap();
    let log = log_dir.path().join("sd.log");
    support::refuse_shared_fs(&watched);

    let mut sd = Reaped(
        support::spawn_grouped(
            Command::new(env!("CARGO_BIN_EXE_sd"))
                .arg("--data-dir")
                .arg(&data)
                .args(["--log-level", "info", "monitor"])
                .arg(&watched)
                .args(["--backend", "fanotify", "--block"])
                .env("PRX_SD_TEST_READER_FAULT", "hang")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(std::fs::File::create(&log).unwrap()),
        )
        .unwrap(),
    );
    assert!(
        wait_until(Duration::from_secs(20), || Path::new(SOCKET).exists()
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

    // A: a program start by a child. The hook makes the reader hang on its
    // permission event (the first one since the hook was armed), so A waits.
    let mut exec_a = spawn_exec(&program_a);
    let a_started = Instant::now();
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        exec_a.0.try_wait().unwrap().is_none(),
        "A ran although the reader hangs:\n{}",
        stderr_of(&log)
    );

    // B: blocks behind the hung reader until the process exits.
    let mut exec_b = spawn_exec(&program_b);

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
    assert!(exited.duration_since(a_started) < Duration::from_secs(35));
    assert!(text.contains("has not answered"), "not a wedge:\n{text}");
    assert!(!Path::new(SOCKET).exists(), "the status socket survived the exit");

    for (name, exec) in [("A", &mut exec_a), ("B", &mut exec_b)] {
        assert!(
            wait_until(Duration::from_secs(2), || exec.0.try_wait().unwrap().is_some()),
            "the start of {name} still blocked 2 s after the exit"
        );
    }
    let started = Instant::now();
    let status = Command::new(&program_a).status().unwrap();
    assert!(status.success());
    assert!(
        started.elapsed() < Duration::from_millis(100),
        "a fresh program start took {:?}",
        started.elapsed()
    );
}
