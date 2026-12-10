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
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

/// The longest a root test with a permission listener may run.
pub const WATCHDOG_BOUND: Duration = Duration::from_secs(60);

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

/// The processes below this one (children, grandchildren, ...), from the
/// parent pid in `/proc/<pid>/stat`.
fn descendants() -> Vec<u32> {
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
    found.split_off(1)
}

/// SIGKILL every process below this one. A child that was forked while this
/// process held a fanotify descriptor keeps a copy of it until its exec
/// completes; while its exec waits on that group, the group outlives every
/// close in this process. Killing the child releases the copy.
fn kill_descendants() {
    let pids = descendants();
    if pids.is_empty() {
        return;
    }
    let _ = Command::new("kill")
        .arg("-KILL")
        .args(pids.iter().map(ToString::to_string))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// A hard bound on one root test, held for the test's whole run.
///
/// When the test is still running after the bound, the watchdog thread kills
/// every process below the test process (the `sd` under test, held program
/// starts, children that hold a copy of a fanotify descriptor), then aborts
/// the test process. The exit closes every fanotify descriptor the process
/// holds, the kernel allows every pending permission event of those groups,
/// and the test fails. Dropped at the end of the test (pass or panic), it
/// also kills any process the test left behind.
pub struct Watchdog {
    disarm: Option<mpsc::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Watchdog {
    /// Arms [`WATCHDOG_BOUND`] for the current test.
    pub fn arm() -> Self {
        let test = std::thread::current().name().unwrap_or("a root test").to_owned();
        let (disarm, armed) = mpsc::channel::<()>();
        let thread = std::thread::Builder::new()
            .name("root-test-watchdog".to_owned())
            .spawn(move || {
                if armed.recv_timeout(WATCHDOG_BOUND) == Err(mpsc::RecvTimeoutError::Timeout) {
                    fire(&test);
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
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        kill_descendants();
    }
}

fn fire(test: &str) -> ! {
    // Straight to the descriptor: the harness's output capture would be lost
    // with the abort.
    let _ = writeln!(
        std::io::stderr(),
        "WATCHDOG: {test} still runs after {} s; killing its processes and aborting the test process, \
         which closes its fanotify descriptors and releases every pending permission event",
        WATCHDOG_BOUND.as_secs()
    );
    kill_descendants();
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
