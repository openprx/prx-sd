//! Child processes with captured output and a wall-clock limit (design 9.2
//! step 4).
//!
//! Standard output and standard error are read through pipes on
//! their own threads, so a child that fills one pipe cannot dead-lock the
//! harness. Standard error is kept only as a byte count: its text is never
//! written anywhere (design 11.1).

use std::io::Read;
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Largest standard output kept from one child.
pub const MAX_STDOUT: u64 = 256 * 1024 * 1024;

/// How a child ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    Exit(i32),
    Signal(i32),
    Timeout,
}

/// Output of one child.
#[derive(Debug)]
pub struct Captured {
    pub stdout: Vec<u8>,
    /// True if standard output was longer than [`MAX_STDOUT`].
    pub stdout_truncated: bool,
    pub stderr_bytes: u64,
    pub ending: Ending,
    pub elapsed: Duration,
}

impl Captured {
    pub const fn success(&self) -> bool {
        matches!(self.ending, Ending::Exit(0))
    }
}

fn ending_of(status: ExitStatus) -> Ending {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return Ending::Signal(sig);
        }
    }
    Ending::Exit(status.code().unwrap_or(-1))
}

/// Runs `cmd` with standard input closed, capturing its output, and kills it
/// after `timeout`.
pub fn run_captured(mut cmd: Command, timeout: Duration) -> std::io::Result<Captured> {
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let start = Instant::now();
    let mut child = cmd.spawn()?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_thread = thread::spawn(move || -> (Vec<u8>, bool) {
        let mut buf = Vec::new();
        let mut truncated = false;
        if let Some(mut s) = stdout {
            let _ = (&mut s).take(MAX_STDOUT).read_to_end(&mut buf);
            let mut sink = [0u8; 8192];
            while let Ok(n) = s.read(&mut sink) {
                if n == 0 {
                    break;
                }
                truncated = true;
            }
        }
        (buf, truncated)
    });
    let err_thread = thread::spawn(move || -> u64 {
        stderr.map_or(0, |mut s| std::io::copy(&mut s, &mut std::io::sink()).unwrap_or(0))
    });
    let ending = loop {
        if let Some(status) = child.try_wait()? {
            break ending_of(status);
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            break Ending::Timeout;
        }
        thread::sleep(Duration::from_millis(20));
    };
    let (stdout, stdout_truncated) = out_thread.join().unwrap_or_default();
    let stderr_bytes = err_thread.join().unwrap_or(0);
    Ok(Captured {
        stdout,
        stdout_truncated,
        stderr_bytes,
        ending,
        elapsed: start.elapsed(),
    })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn captures_exit_and_timeout() {
        let mut c = Command::new("/bin/sh");
        c.args(["-c", "echo out; echo err >&2; exit 3"]);
        let r = run_captured(c, Duration::from_secs(10)).unwrap();
        assert_eq!(r.ending, Ending::Exit(3));
        assert_eq!(r.stdout, b"out\n");
        assert_eq!(r.stderr_bytes, 4);

        let mut c = Command::new("/bin/sleep");
        c.arg("5");
        let r = run_captured(c, Duration::from_millis(200)).unwrap();
        assert_eq!(r.ending, Ending::Timeout);
    }
}
