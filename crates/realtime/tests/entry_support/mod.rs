//! Guards for the B0-L2E root tests (`b0_entry.rs`): a bound on every test,
//! process groups the bound can kill, and a file system of the test's own.
//!
//! - every child goes through [`spawn_grouped`], so a [`Watchdog`] can kill
//!   it and everything it forked with one `kill`;
//! - every test holds a [`Watchdog`]: after [`WATCHDOG_BOUND`] it kills every
//!   recorded group and every process below the test process, then aborts
//!   the test process; dropped at the end of the test it kills what is left;
//! - test files live on a [`DedicatedFs`], a tmpfs the test mounts itself,
//!   so object marks, trust entries and package locations of one test never
//!   touch the container's storage.
//!
//! Uses only `std` and `tempfile`, and no `unsafe`.

#![allow(dead_code, reason = "each test uses a part of the helpers")]

use std::io::Write as _;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// The longest one root test may run.
pub const WATCHDOG_BOUND: Duration = Duration::from_secs(60);

/// The bound in force: an hour while `PRX_SD_BPF_SWEEP` loads every
/// program of a refused object alone (the sweep of a failed load), or while
/// `PRX_SD_BPF_SMOKE` marks the load smoke (a load that leaves refused
/// programs out loads the object once per refused program).
pub fn watchdog_bound() -> Duration {
    if std::env::var_os("PRX_SD_BPF_SWEEP").is_some() || std::env::var_os("PRX_SD_BPF_SMOKE").is_some() {
        Duration::from_secs(3600)
    } else {
        WATCHDOG_BOUND
    }
}

const SAMPLE_EVERY: Duration = Duration::from_millis(250);

fn dev_of(path: &Path) -> u64 {
    std::fs::metadata(path)
        .unwrap_or_else(|e| panic!("stat {}: {e}", path.display()))
        .dev()
}

/// A tmpfs mounted by the test on a fresh temporary directory (tmpfs is
/// trust-eligible). Unmounted lazily when dropped.
pub struct DedicatedFs {
    path: PathBuf,
    _point: tempfile::TempDir,
}

impl DedicatedFs {
    /// Mounts the tmpfs (root needed), with exec allowed.
    pub fn new() -> Self {
        let point = tempfile::Builder::new()
            .prefix("prx-b0e-")
            .tempdir()
            .expect("a temporary mount point");
        let parent = dev_of(point.path());
        let status = Command::new("mount")
            .args(["-t", "tmpfs", "-o", "mode=0755,size=256m", "prx-b0e-test"])
            .arg(point.path())
            .stdin(Stdio::null())
            .status()
            .expect("run mount (root needed)");
        assert!(status.success(), "mount tmpfs at {}: {status}", point.path().display());
        let fs = Self {
            path: point.path().canonicalize().expect("canonical mount point"),
            _point: point,
        };
        assert_ne!(
            dev_of(&fs.path),
            parent,
            "{} is not a file system of its own",
            fs.path.display()
        );
        fs
    }

    /// The root of the tmpfs, canonical.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for DedicatedFs {
    fn drop(&mut self) {
        let _ = Command::new("umount")
            .arg("-l")
            .arg(&self.path)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Field 22 of `/proc/<pid>/stat`: the start time, which with the pid names
/// one process for good.
fn start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = stat.get(stat.rfind(')')? + 1..)?;
    rest.split_whitespace().nth(19)?.parse().ok()
}

const GROUP_SLOTS: usize = 256;
static GROUPS: [AtomicU32; GROUP_SLOTS] = [const { AtomicU32::new(0) }; GROUP_SLOTS];
static NEXT_GROUP: AtomicUsize = AtomicUsize::new(0);

/// Spawns `command` as the leader of a fresh process group and records it.
pub fn spawn_grouped(command: &mut Command) -> std::io::Result<Child> {
    let child = command.process_group(0).spawn()?;
    let slot = NEXT_GROUP.fetch_add(1, Ordering::Relaxed) % GROUP_SLOTS;
    if let Some(cell) = GROUPS.get(slot) {
        cell.store(child.id(), Ordering::SeqCst);
    }
    Ok(child)
}

fn recorded_groups() -> Vec<u32> {
    let mut groups: Vec<u32> = GROUPS
        .iter()
        .map(|g| g.load(Ordering::SeqCst))
        .filter(|g| *g != 0)
        .collect();
    groups.sort_unstable();
    groups.dedup();
    groups
}

/// The processes below this one, with their start times.
fn descendants() -> Vec<(u32, u64)> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let links: Vec<(u32, u32)> = entries
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .filter_map(|pid| {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            let rest = stat.get(stat.rfind(')')? + 1..)?;
            let ppid = rest.split_whitespace().nth(1)?.parse().ok()?;
            Some((pid, ppid))
        })
        .collect();
    let mut found = vec![std::process::id()];
    let mut next = 0;
    while let Some(&parent) = found.get(next) {
        found.extend(links.iter().filter(|(_, ppid)| *ppid == parent).map(|(pid, _)| *pid));
        next += 1;
    }
    found
        .split_off(1)
        .into_iter()
        .filter_map(|pid| Some((pid, start_time(pid)?)))
        .collect()
}

fn note_new(seen: &mut Vec<(u32, u64)>) {
    for (pid, start) in descendants() {
        if !seen.iter().any(|(p, _)| *p == pid) {
            seen.push((pid, start));
        }
    }
}

fn run_kill(args: &[String]) {
    let _ = Command::new("kill")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// SIGKILLs every recorded group, then every descendant still matching the
/// start time recorded when it was first seen (a reused pid is never hit).
fn kill_all(seen: &mut Vec<(u32, u64)>) {
    for pgid in recorded_groups() {
        run_kill(&["-s".to_owned(), "KILL".to_owned(), "--".to_owned(), format!("-{pgid}")]);
    }
    note_new(seen);
    let victims: Vec<String> = seen
        .iter()
        .filter(|(pid, start)| start_time(*pid) == Some(*start))
        .map(|(pid, _)| pid.to_string())
        .collect();
    if !victims.is_empty() {
        let mut args = vec!["-s".to_owned(), "KILL".to_owned(), "--".to_owned()];
        args.extend(victims);
        run_kill(&args);
    }
}

/// A hard bound on one root test, held for the test's whole run.
pub struct Watchdog {
    disarm: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<Vec<(u32, u64)>>>,
}

impl Watchdog {
    /// Arms [`watchdog_bound()`] for the current test.
    pub fn arm() -> Self {
        let test = std::thread::current().name().unwrap_or("a root test").to_owned();
        let (disarm, armed) = mpsc::channel::<()>();
        let thread = std::thread::Builder::new()
            .name("b0e-watchdog".to_owned())
            .spawn(move || {
                let mut seen: Vec<(u32, u64)> = Vec::new();
                let started = Instant::now();
                loop {
                    let left = watchdog_bound().saturating_sub(started.elapsed());
                    if left.is_zero() {
                        fire(&test, &mut seen);
                    }
                    match armed.recv_timeout(left.min(SAMPLE_EVERY)) {
                        Err(mpsc::RecvTimeoutError::Timeout) => note_new(&mut seen),
                        Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => return seen,
                    }
                }
            })
            .expect("spawn the watchdog thread");
        Self {
            disarm: Some(disarm),
            thread: Some(thread),
        }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        drop(self.disarm.take());
        let mut seen = self.thread.take().and_then(|t| t.join().ok()).unwrap_or_default();
        kill_all(&mut seen);
    }
}

fn fire(test: &str, seen: &mut Vec<(u32, u64)>) -> ! {
    let _ = writeln!(
        std::io::stderr(),
        "WATCHDOG: {test} still runs after {} s; killing its processes and aborting",
        watchdog_bound().as_secs()
    );
    kill_all(seen);
    std::process::abort();
}
