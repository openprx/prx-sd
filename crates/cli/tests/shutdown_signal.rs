//! `sd monitor` and `sd daemon` stop on SIGTERM through the same path as
//! Ctrl+C (P002 batch 4g): the shutdown message is printed and, for the
//! daemon, the PID file is removed. As root the same path removes the status
//! socket; that case is covered by the SDK's root container test.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{BufRead as _, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

/// Kills and reaps the child on every exit path.
struct Reaped(Child);

impl Drop for Reaped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Start `sd --data-dir <data> <args>`; stdout lines arrive on the receiver.
fn spawn_sd(data: &Path, args: &[&str]) -> (Reaped, Receiver<String>) {
    let mut child = Command::new(assert_cmd::cargo::cargo_bin("sd"))
        .arg("--data-dir")
        .arg(data)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { return };
            if tx.send(line).is_err() {
                return;
            }
        }
    });
    (Reaped(child), rx)
}

/// Wait for a stdout line containing `needle`; panic after `limit`.
fn wait_for_line(rx: &Receiver<String>, needle: &str, limit: Duration, seen: &mut Vec<String>) {
    let deadline = Instant::now() + limit;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(line) => {
                let found = line.contains(needle);
                seen.push(line);
                if found {
                    return;
                }
            }
            Err(RecvTimeoutError::Timeout) => panic!("no line with {needle:?} within {limit:?}: {seen:?}"),
            Err(RecvTimeoutError::Disconnected) => panic!("sd closed stdout before {needle:?}: {seen:?}"),
        }
    }
}

/// Send SIGTERM and wait (at most 30 s) for a successful exit.
fn terminate(child: &mut Reaped) {
    let status = Command::new("kill")
        .args(["-TERM", &child.0.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(status.success(), "sd exited with {status:?} after SIGTERM");
            return;
        }
        assert!(Instant::now() < deadline, "sd did not stop within 30 s of SIGTERM");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn dirs() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let data = tmp.path().join("data");
    let watched = tmp.path().join("watched");
    std::fs::create_dir(&data).unwrap();
    std::fs::create_dir(&watched).unwrap();
    (tmp, data, watched)
}

#[test]
fn monitor_stops_on_sigterm_through_shutdown_path() {
    let (_tmp, data, watched) = dirs();
    let (mut child, rx) = spawn_sd(&data, &["monitor", "--backend", "notify", watched.to_str().unwrap()]);
    let mut seen = Vec::new();
    wait_for_line(&rx, "Monitoring active", Duration::from_secs(120), &mut seen);
    terminate(&mut child);
    wait_for_line(&rx, "Monitor stopped.", Duration::from_secs(5), &mut seen);
}

#[test]
fn daemon_stops_on_sigterm_and_removes_pid_file() {
    let (_tmp, data, watched) = dirs();
    let (mut child, rx) = spawn_sd(&data, &["daemon", watched.to_str().unwrap()]);
    let mut seen = Vec::new();
    wait_for_line(&rx, "Daemon active", Duration::from_secs(120), &mut seen);
    let pid_file = data.join("prx-sd.pid");
    assert!(pid_file.exists());
    terminate(&mut child);
    wait_for_line(&rx, "Daemon stopped.", Duration::from_secs(5), &mut seen);
    assert!(!pid_file.exists(), "the PID file survived SIGTERM");
}
