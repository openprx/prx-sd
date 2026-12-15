//! Guards for the tree-stop root tests (`b0_stop.rs`).
//!
//! The tests freeze and kill process trees, so each one:
//!
//! - signals, freezes and kills only processes it started itself, inside its
//!   own test cgroup (the scope) and, for the ungoverned bystanders, in a
//!   process group of their own ([`spawn_grouped`]);
//! - holds a [`Watchdog`] for its whole run: after [`WATCHDOG_BOUND`] it
//!   thaws the test's cgroups, kills every process group the test recorded
//!   and every process below the test process (start time checked, so a
//!   reused pid is never signalled), and aborts the test process. A stop
//!   that hangs becomes a failure within a bounded time, and nothing the
//!   test froze stays frozen.
//!
//! Only `std`, no `unsafe` (the pattern of the fanotify root-test guards).

#![allow(dead_code, reason = "each test uses a part of the helpers")]

use std::io::Write as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// The longest one tree-stop root test may run.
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

/// Field 22 of `/proc/<pid>/stat`: the start time in clock ticks since boot.
pub fn start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = stat.get(stat.rfind(')')? + 1..)?;
    rest.split_whitespace().nth(19)?.parse().ok()
}

/// Field 3 of `/proc/<pid>/stat`: the state letter (`T` stopped, `Z` zombie).
pub fn state(pid: u32) -> Option<char> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = stat.get(stat.rfind(')')? + 1..)?;
    rest.split_whitespace().next()?.chars().next()
}

/// Whether `pid` still names the process that started at `start` and has not exited.
pub fn running(pid: u32, start: u64) -> bool {
    start_time(pid) == Some(start) && state(pid).is_some_and(|s| s != 'Z' && s != 'X')
}

const GROUP_SLOTS: usize = 256;
static GROUPS: [AtomicU32; GROUP_SLOTS] = [const { AtomicU32::new(0) }; GROUP_SLOTS];
static NEXT_GROUP: AtomicUsize = AtomicUsize::new(0);

/// Spawns `command` as the leader of a fresh process group and records the
/// group for the [`Watchdog`].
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

/// The processes below this one with their start times.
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

/// Cgroup directories of the tests (their scopes), thawed with every
/// cgroup below them before anything is killed: a task in a frozen cgroup
/// handles `SIGKILL` only once thawed.
const CG_SLOTS: usize = 16;
static SCOPES: [parking_lot::Mutex<Option<PathBuf>>; CG_SLOTS] = [const { parking_lot::const_mutex(None) }; CG_SLOTS];
static NEXT_CG: AtomicUsize = AtomicUsize::new(0);

/// Records a cgroup directory of the test (its scope) for the watchdog to thaw.
pub fn record_cgroup(dir: PathBuf) {
    let slot = NEXT_CG.fetch_add(1, Ordering::Relaxed) % CG_SLOTS;
    if let Some(cell) = SCOPES.get(slot) {
        *cell.lock() = Some(dir);
    }
}

fn thaw_below(dir: &Path) {
    let _ = std::fs::write(dir.join("cgroup.freeze"), "0");
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                thaw_below(&e.path());
            }
        }
    }
}

fn thaw_scopes() {
    for cell in &SCOPES {
        let dir = cell.lock().take();
        if let Some(dir) = dir {
            thaw_below(&dir);
        }
    }
}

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

/// A hard bound on one root test, held for the test's whole run; dropped at
/// the end of the test (pass or panic), it also kills what the test left.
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
            .name("stop-test-watchdog".to_owned())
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
        thaw_scopes();
        kill_all(&mut seen);
    }
}

fn fire(test: &str, seen: &mut Vec<(u32, u64)>) -> ! {
    let _ = writeln!(
        std::io::stderr(),
        "WATCHDOG: {test} still runs after {} s; thawing and killing its processes and aborting",
        watchdog_bound().as_secs()
    );
    thaw_scopes();
    kill_all(seen);
    std::process::abort();
}
