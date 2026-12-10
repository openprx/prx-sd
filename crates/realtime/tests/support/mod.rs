//! Guards for the root tests that place fanotify permission marks.
//!
//! Every fanotify group of the product marks with `FAN_OPEN_EXEC_PERM`
//! through `FAN_MARK_FILESYSTEM` (or `FAN_MARK_MOUNT` on old kernels). While
//! such a listener hangs, every program start on the marked superblock waits,
//! whoever starts it. A test therefore:
//!
//! - marks only a file system it mounted itself: a [`DedicatedFs`], a fresh
//!   tmpfs per test, never the container's or the host's storage;
//! - checks that with [`refuse_shared_fs`] before the start, and the marked
//!   devices with [`assert_marks_dedicated`] after it, so no mark lands on the
//!   file system of `/` or of the cargo target directory;
//! - holds a [`Watchdog`] for its whole run: after [`WATCHDOG_BOUND`] it kills
//!   every process the test started and ends the test process, which closes
//!   its fanotify descriptors and so releases every pending permission event.
//!   A hang becomes a failure within a bounded time, never a stuck process.
//!
//! Shared by the root tests of `prx-sd-realtime` and of `sd` (the latter
//! includes this file with `#[path]`), so it uses only `std` and `tempfile`
//! and no `unsafe`.

#![allow(dead_code, reason = "each test file uses a part of the helpers")]

use std::io::Write as _;
use std::os::unix::fs::MetadataExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// The longest a root test with a permission listener may run.
pub const WATCHDOG_BOUND: Duration = Duration::from_secs(60);

/// How often the watchdog thread notes the descendants it sees.
const SAMPLE_EVERY: Duration = Duration::from_millis(250);

fn dev_of(path: &Path) -> u64 {
    std::fs::metadata(path)
        .unwrap_or_else(|e| panic!("stat {}: {e}", path.display()))
        .dev()
}

/// `major:minor` of a `dev_t`, as `/proc/self/mountinfo` and the coverage
/// record name it (the glibc encoding of `gnu_dev_major`/`gnu_dev_minor`).
fn major_minor(dev: u64) -> String {
    let major = ((dev >> 32) & 0xffff_f000) | ((dev >> 8) & 0x0fff);
    let minor = ((dev >> 12) & 0xffff_ff00) | (dev & 0x00ff);
    format!("{major}:{minor}")
}

/// The file systems no test may mark: the one of `/` and the one holding the
/// cargo target directory (the running test binary lives in
/// `<target>/<profile>/deps`; `CARGO_TARGET_DIR` too when it is set).
fn shared_devices() -> Vec<(String, u64)> {
    let mut shared = vec![("/".to_owned(), dev_of(Path::new("/")))];
    let exe = std::env::current_exe().expect("the path of the test binary");
    shared.push((format!("the cargo target directory ({})", exe.display()), dev_of(&exe)));
    if let Some(dir) = std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from)
        && dir.exists()
    {
        shared.push((format!("CARGO_TARGET_DIR ({})", dir.display()), dev_of(&dir)));
    }
    shared
}

/// Panics when `path` lies on the file system of `/` or of the cargo target
/// directory: a permission mark there could stall every program start of the
/// container or the host.
pub fn refuse_shared_fs(path: &Path) {
    let dev = dev_of(path);
    for (what, shared) in shared_devices() {
        assert_ne!(
            dev,
            shared,
            "refusing to mark {}: it is on the file system of {what}; mark only a DedicatedFs",
            path.display()
        );
    }
}

/// Panics when one of `devices` (`major:minor`, the `device` field of the
/// coverage record's marked file systems) is the file system of `/` or of the
/// cargo target directory.
pub fn assert_marks_dedicated<'a>(devices: impl IntoIterator<Item = &'a str>) {
    let shared: Vec<(String, String)> = shared_devices()
        .into_iter()
        .map(|(what, dev)| (what, major_minor(dev)))
        .collect();
    for device in devices {
        for (what, dev) in &shared {
            assert_ne!(device, dev, "a fanotify mark was placed on the file system of {what}");
        }
    }
}

/// A tmpfs mounted by the test on a fresh temporary directory, for the test's
/// fanotify marks alone. Unmounted (lazily) and removed when dropped; create
/// it before the monitor, so that the monitor is dropped first.
pub struct DedicatedFs {
    path: PathBuf,
    _point: tempfile::TempDir,
}

impl DedicatedFs {
    /// Mounts the tmpfs (root needed). It allows exec and suid, like the
    /// private tmpfs the root lanes used before.
    pub fn new() -> Self {
        let point = tempfile::Builder::new()
            .prefix("prx-fanotify-")
            .tempdir()
            .expect("a temporary mount point");
        let parent = dev_of(point.path());
        let status = Command::new("mount")
            .args(["-t", "tmpfs", "-o", "mode=0700,size=512m", "prx-fanotify-test"])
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
        refuse_shared_fs(&fs.path);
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

/// Field 22 of `/proc/<pid>/stat`: the start time of the process in clock
/// ticks since boot. With the pid it names one process for good, so a reused
/// pid never matches the value recorded for its earlier owner.
fn start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // After the command name in parentheses the fields restart at field 3
    // (state), so field 22 is the 20th one.
    let rest = stat.get(stat.rfind(')')? + 1..)?;
    rest.split_whitespace().nth(19)?.parse().ok()
}

/// Process groups of the children the tests started through [`spawn_grouped`]
/// (the group id is the leader's pid), as a lock-free ring: no `std` lock
/// (disallowed in this workspace) and no `unsafe`. A slot holds the group id,
/// 0 when empty.
const GROUP_SLOTS: usize = 256;
static GROUPS: [AtomicU32; GROUP_SLOTS] = [const { AtomicU32::new(0) }; GROUP_SLOTS];
static NEXT_GROUP: AtomicUsize = AtomicUsize::new(0);

/// Spawns `command` as the leader of a fresh process group and records the
/// group, so a [`Watchdog`] can SIGKILL the child and everything it forked in
/// one `kill`, whatever the parent chain and whether or not the children were
/// reparented. Every test child that may hold a program start or a copy of a
/// fanotify descriptor goes through here.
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

/// The processes below this one (children, grandchildren, ...) with their
/// start times, from the parent pid in `/proc/<pid>/stat`.
fn descendants() -> Vec<(u32, u64)> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let links: Vec<(u32, u32)> = entries
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .filter_map(|pid| {
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            // After the command name in parentheses: state, then ppid.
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

/// Adds the descendants not seen before, each with its start time.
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

/// SIGKILL every process the test started: first each recorded process
/// group, then, as a fallback for descendants outside every recorded group
/// (spawned without [`spawn_grouped`], or having left their group), the
/// processes below this one. `seen` holds the (pid, start time) pairs the
/// watchdog sampled earlier; a process is killed only while its start time
/// still equals the one recorded when it was first seen, so a pid that was
/// reused is never signalled. A child that held a copy of a fanotify
/// descriptor keeps it until its exec completes; killing it releases the
/// copy.
fn kill_all(seen: &mut Vec<(u32, u64)>) {
    for pgid in recorded_groups() {
        // A live leader must still be the process that was spawned; a gone
        // leader leaves at most orphans, and while any member exists the id
        // cannot be taken by another process.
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
///
/// When the test is still running after the bound, the watchdog thread kills
/// every process group the test recorded and every process below the test
/// process (the `sd` under test, held program
/// starts, children that hold a copy of a fanotify descriptor), then aborts
/// the test process. The exit closes every fanotify descriptor the process
/// holds, the kernel allows every pending permission event of those groups,
/// and the test fails. Dropped at the end of the test (pass or panic), it
/// also kills any process the test left behind.
pub struct Watchdog {
    disarm: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<Vec<(u32, u64)>>>,
}

impl Watchdog {
    /// Arms [`WATCHDOG_BOUND`] for the current test.
    pub fn arm() -> Self {
        let test = std::thread::current().name().unwrap_or("a root test").to_owned();
        let (disarm, armed) = mpsc::channel::<()>();
        let thread = std::thread::Builder::new()
            .name("root-test-watchdog".to_owned())
            .spawn(move || {
                // Sample the descendants while the test runs, so each pid is
                // tied to its start time from the first sighting.
                let mut seen: Vec<(u32, u64)> = Vec::new();
                let started = Instant::now();
                loop {
                    let left = WATCHDOG_BOUND.saturating_sub(started.elapsed());
                    if left.is_zero() {
                        fire(&test, &mut seen);
                    }
                    match armed.recv_timeout(left.min(SAMPLE_EVERY)) {
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            note_new(&mut seen);
                        }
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
    // Straight to the descriptor: the harness's output capture would be lost
    // with the abort.
    let _ = writeln!(
        std::io::stderr(),
        "WATCHDOG: {test} still runs after {} s; killing its processes and aborting the test process, \
         which closes its fanotify descriptors and releases every pending permission event",
        WATCHDOG_BOUND.as_secs()
    );
    kill_all(seen);
    std::process::abort();
}

#[test]
fn major_minor_matches_the_glibc_encoding() {
    assert_eq!(major_minor(0x0803), "8:3");
    assert_eq!(major_minor(0x0000_0000_0010_0000), "0:256");
    assert_eq!(
        major_minor((0x0000_1000_u64 << 32) | (0x0000_0001 << 8) | 0x02),
        "4097:2"
    );
}
