//! B0-L2 core in-kernel taint: the named tests of design
//! `P000-B0-default-protection-design.md` (revision 6.1), section 10.2, row
//! B0-L2 (with the revision 2, 4, 5, 6 and 6.1 additions), and the kernel
//! claims KC-1 to KC-4, KC-9, KC-14 and KC-18.
//!
//! Root only (BPF, fanotify, cgroupfs, `binfmt_misc`, mount), so every test is
//! ignored and runs in the rootful lane on qa-vm (a disposable VM when KVM is
//! available, else a rootful `--rm` container), on ext4 and on a
//! btrfs-subvolume layout:
//!
//! ```text
//! cargo test -p prx-sd-realtime --features ebpf --test b0_taint -- --ignored --test-threads=1
//! ```
//!
//! **Test scope (design 1.10, audit M1).** Every test runs inside its own
//! cgroup, `/sys/fs/cgroup/prxsd-b0-<pid>-<n>/runner`, into which the test
//! process moves itself, and loads the programs with that cgroup as
//! `scope_cgroup`: they act on nothing outside it, the service never moves a
//! process outside it, and tree cgroups are created inside it. A test build
//! refuses to attach without a scope. The lane needs the host pid namespace
//! (`--pid=host` for a container), because kernel tgids are global; the
//! suite asserts it. Leftover `prxsdt*` `binfmt_misc` entries and `prxsd-b0-*`
//! cgroups of earlier runs are removed at the start.
//!
//! Environment:
//! - `PRXSD_TEST_DIR`: where test files go (default: the temp dir); must not
//!   be `nosuid` (the setuid test). Run once with it on ext4 and once on a
//!   btrfs subvolume.
//! - `PRXSD_TEST_BTRFS_DIR`: a directory on btrfs where the test may create
//!   subvolumes (KC-14 tests); `PRXSD_TEST_REQUIRE_BTRFS=1` makes its absence
//!   a failure instead of a skip.
//! - `PRXSD_TEST_DISABLE_FMOD_RET=1`: the test switch that runs tier 2 on a
//!   kernel where KC-1 holds (design 10.2).
//! - `PRXSD_TEST_REQUIRE_LOOP=1`: `losetup` and `mkfs.ext4` must be present
//!   (loop-device tests); otherwise those tests skip.
//! - `PRXSD_TEST_REQUIRE_OVERLAY=1`: an overlayfs mount must succeed.
//! - `PRXSD_TEST_REQUIRE_FUSE=1`: `/dev/fuse` must open and a FUSE mount
//!   (with no daemon) must succeed; otherwise the stalled-FUSE test skips.
//!
//! Inert only: copies of `/bin/true`, `sleep` and `sh`, shell scripts that
//! sleep, small tmpfs, overlay and loop-backed ext4 mounts made by the test,
//! and a copy of this test binary as a helper. Nothing is downloaded or run
//! that is not built here. The test process stays ungoverned (it ran before
//! the programs were loaded); every governed process is a child.

#![cfg(all(target_os = "linux", feature = "ebpf"))]
#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::too_many_lines,
    clippy::missing_const_for_fn,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    // Every test holds its harness `H` (programs, pins, test scope) to its end on purpose.
    clippy::significant_drop_tightening
)]

use std::ffi::CString;
use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use prx_sd_realtime::cgroup::{CgroupLayout, DEFAULT_CGROUP_ROOT, Member, PlacementMode, TreePlacer};
use prx_sd_realtime::ebpf::probe::{self, Kc1Hook};
use prx_sd_realtime::ebpf::{GOV_RECOVERED, TaintMaps, TaintOptions, TaintRuntime, TaintService};
use prx_sd_realtime::taint::{
    self, EventKind, FS_NOTRUST, NotrustReason, ObjKey, PT_EXEC_UNTRUSTED, PT_HIJACKED, PT_INTERP_PENDING, PT_ROOTCRED,
    PT_SD_STOPPED, PT_STOP_GOVLOST, PT_UNTRUSTED, ProcTrust, ProcTrustFb, Refusal, TRANSIENT_RETRIES, TRUST_ANY_UID,
    TaintEvent, Tier, TierDecision, TrustClass,
};

static SERIAL: parking_lot::Mutex<()> = parking_lot::const_mutex(());
static SEQ: AtomicU32 = AtomicU32::new(0);

const WAIT: Duration = Duration::from_secs(5);
const EPERM: i32 = 1;
const EACCES: i32 = 13;
const ECANCELED: i32 = 125;
const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;
const CLONE_VM: u64 = 0x100;
const CLONE_SIGHAND: u64 = 0x800;
const CLONE_THREAD: u64 = 0x1_0000;

// ── Helper process (a copy of this test binary) ─────────────────────────────

/// Entry point of the helper modes. Does nothing unless `PRXSD_TAINT_HELPER`
/// is set, which only the tests below do when they run this binary again.
#[test]
#[ignore = "helper entry point; started by the tests themselves"]
fn helper_entry() {
    let Ok(mode) = std::env::var("PRXSD_TAINT_HELPER") else {
        return;
    };
    let args: Vec<String> = std::env::var("PRXSD_TAINT_ARGS")
        .unwrap_or_default()
        .split('\u{1f}')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    match mode.as_str() {
        "threads" => helper_threads(&args),
        "exec_worker" => helper_exec_worker(&args),
        "fexecve" => helper_fexecve(&args),
        "drop_exec" => helper_drop_exec(&args),
        "cgwrite_as" => helper_cgwrite_as(&args),
        "clone_into_cgroup" => helper_clone_into_cgroup(&args),
        "clone_thread_into_cgroup" => helper_clone_thread_into_cgroup(&args),
        "cgwrite_fd" => helper_cgwrite_fd(&args),
        "write_many" => helper_write_many(&args),
        "orphan_fork" => helper_orphan_fork(&args),
        "fuse_mount" => helper_fuse_mount(&args),
        "exec_fuse_mount" => helper_exec_fuse_mount(&args),
        other => panic!("unknown helper mode {other}"),
    }
}

fn say(line: &str) {
    println!("{line}");
    std::io::stdout().flush().unwrap();
}

fn wait_go() {
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).unwrap();
}

fn tid() -> u32 {
    probe::current_tid()
}

fn errno_of<T>(r: &std::io::Result<T>) -> i32 {
    r.as_ref().err().and_then(std::io::Error::raw_os_error).unwrap_or(0)
}

fn cstrings(v: &[String]) -> Vec<CString> {
    v.iter().map(|s| CString::new(s.as_bytes()).unwrap()).collect()
}

fn execv(argv: &[String]) -> i32 {
    let c = cstrings(argv);
    let mut ptrs: Vec<*const libc::c_char> = c.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    // SAFETY: NUL-terminated strings and a NULL-terminated array that outlive the call.
    unsafe { libc::execv(ptrs[0], ptrs.as_ptr()) };
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// `threads <file> [cgroup.procs]`: a second thread, created before GO, then
/// on GO write-opens `<file>`, forks `sleep`, and optionally writes its pid
/// into a cgroup.procs file.
fn helper_threads(args: &[String]) {
    let file = args[0].clone();
    let cg = args.get(1).cloned();
    let sleep = std::env::var("PRXSD_SLEEP").unwrap();
    let (tx, rx) = mpsc::channel::<()>();
    let t = std::thread::spawn(move || {
        rx.recv().unwrap();
        say(&format!("TID {}", tid()));
        let w = fs::OpenOptions::new().append(true).create(true).open(&file);
        say(&format!("OPENED {}", errno_of(&w)));
        let child = Command::new(&sleep).arg("30").spawn();
        say(&format!("CHILD {}", child.as_ref().map_or(0, Child::id)));
        if let Some(cg) = cg {
            let r = fs::OpenOptions::new()
                .write(true)
                .open(&cg)
                .and_then(|mut f| f.write_all(format!("{}\n", std::process::id()).as_bytes()));
            say(&format!("CGWRITE {}", errno_of(&r)));
        }
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    });
    say(&format!("READY {}", std::process::id()));
    wait_go();
    tx.send(()).unwrap();
    t.join().unwrap();
}

/// `exec_worker <path> <args...>`: on GO, a non-leader thread execs `<path>`.
fn helper_exec_worker(args: &[String]) {
    let exec_args = args.to_vec();
    say(&format!("READY {}", std::process::id()));
    wait_go();
    let t = std::thread::spawn(move || {
        let e = execv(&exec_args);
        say(&format!("EXECFAIL {e}"));
    });
    t.join().unwrap();
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// `fexecve <script> <args...>`: execs the script by descriptor.
fn helper_fexecve(args: &[String]) {
    let path = CString::new(args[0].as_bytes()).unwrap();
    // SAFETY: a valid path; the descriptor is inherited by the exec on purpose (no O_CLOEXEC),
    // so the script interpreter can open /dev/fd/N.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY) };
    assert!(fd >= 0, "open {}", args[0]);
    let c = cstrings(args);
    let mut arg_ptrs: Vec<*const libc::c_char> = c.iter().map(|s| s.as_ptr()).collect();
    arg_ptrs.push(std::ptr::null());
    let envp: [*const libc::c_char; 1] = [std::ptr::null()];
    // SAFETY: valid descriptor and NULL-terminated arrays that outlive the call.
    unsafe { libc::fexecve(fd, arg_ptrs.as_ptr(), envp.as_ptr()) };
    say(&format!("EXECFAIL {}", std::io::Error::last_os_error()));
}

/// The kernel encoding of the device of the mount at `dir`, from
/// `/proc/self/mountinfo` (a stat would wait on a FUSE daemon that never
/// answers).
fn mount_kdev(dir: &Path) -> u32 {
    let want = dir.to_str().unwrap();
    let info = fs::read_to_string("/proc/self/mountinfo").unwrap();
    let line = info
        .lines()
        .rev()
        .find(|l| l.split(' ').nth(4) == Some(want))
        .unwrap_or_else(|| panic!("{want} not in mountinfo"));
    let (major, minor) = line.split(' ').nth(2).unwrap().split_once(':').unwrap();
    taint::kernel_dev(major.parse().unwrap(), minor.parse().unwrap())
}

/// `fuse_mount <dir>`: mounts a FUSE file system over `<dir>` whose daemon
/// never answers (as the `AppImage` runtime mounts its image) and prints
/// `MOUNTED <kdev>`, or `MOUNTED 0 <error>`; on GO aborts the connection,
/// detaches the mount and prints `UNMOUNTED`.
fn helper_fuse_mount(args: &[String]) {
    let dir = PathBuf::from(&args[0]);
    let dev = match fs::OpenOptions::new().read(true).write(true).open("/dev/fuse") {
        Ok(f) => f,
        Err(e) => {
            say(&format!("MOUNTED 0 /dev/fuse: {e}"));
            return;
        }
    };
    let data = format!("fd={},rootmode=40000,user_id=0,group_id=0", dev.as_raw_fd());
    if let Err(e) = mount_fs("prxsd-img", &dir, "fuse", Some(&data)) {
        say(&format!("MOUNTED 0 fuse mount: {e}"));
        return;
    }
    say(&format!("MOUNTED {}", mount_kdev(&dir)));
    wait_go();
    drop(dev);
    let t = CString::new(dir.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: a valid path.
    unsafe { libc::umount2(t.as_ptr(), libc::MNT_DETACH) };
    say("UNMOUNTED");
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// `exec_fuse_mount <runtime> <dir>`: execs `<runtime>` (a copy of this
/// test binary) in the `fuse_mount <dir>` mode, so the mount is made by a
/// process whose taint came from before the exec.
fn helper_exec_fuse_mount(args: &[String]) {
    // SAFETY: single-threaded helper process; the environment is only read after the exec.
    unsafe {
        std::env::set_var("PRXSD_TAINT_HELPER", "fuse_mount");
        std::env::set_var("PRXSD_TAINT_ARGS", &args[1]);
    }
    let e = execv(&[
        args[0].clone(),
        "--exact".into(),
        "helper_entry".into(),
        "--ignored".into(),
        "--nocapture".into(),
        "--test-threads=1".into(),
    ]);
    say(&format!("EXECFAIL {e}"));
}

fn drop_to(uid: u32) {
    if uid == 0 {
        return;
    }
    // SAFETY: plain credential system calls with integer arguments.
    unsafe {
        assert_eq!(libc::setgroups(0, std::ptr::null()), 0);
        assert_eq!(libc::setgid(uid), 0);
        assert_eq!(libc::setuid(uid), 0);
    }
}

/// `drop_exec <uid> <path> <args...>`: drops to `<uid>` and execs.
fn helper_drop_exec(args: &[String]) {
    drop_to(args[0].parse().unwrap());
    let e = execv(&args[1..]);
    say(&format!("EXECFAIL {e}"));
}

/// `cgwrite_as <uid> <cgroup.procs>...`: drops to `<uid>`, then on GO
/// writes its pid into each file and reports the errno of each.
fn helper_cgwrite_as(args: &[String]) {
    drop_to(args[0].parse().unwrap());
    say(&format!("READY {}", std::process::id()));
    wait_go();
    for target in &args[1..] {
        let r = fs::OpenOptions::new()
            .write(true)
            .open(target)
            .and_then(|mut f| f.write_all(format!("{}\n", std::process::id()).as_bytes()));
        say(&format!("CGWRITE {} {}", errno_of(&r), target));
    }
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[repr(C)]
#[derive(Default)]
struct CloneArgs {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
    set_tid: u64,
    set_tid_size: u64,
    cgroup: u64,
}

/// `clone_into_cgroup <cgroup dir>`: `clone3(CLONE_INTO_CGROUP)`; reports the errno.
fn helper_clone_into_cgroup(args: &[String]) {
    let dir = fs::File::open(&args[0]).unwrap();
    let mut ca = CloneArgs {
        flags: CLONE_INTO_CGROUP,
        exit_signal: libc::SIGCHLD as u64,
        cgroup: dir.as_raw_fd() as u64,
        ..CloneArgs::default()
    };
    // SAFETY: clone3 with a valid argument struct and no stack: the child continues like fork
    // and calls only _exit, which is async-signal-safe.
    let rc = unsafe { libc::syscall(libc::SYS_clone3, &raw mut ca, std::mem::size_of::<CloneArgs>()) };
    if rc == 0 {
        // SAFETY: in the child; _exit never returns.
        unsafe { libc::_exit(0) };
    }
    let err = if rc < 0 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    } else {
        0
    };
    if rc > 0 {
        let mut status = 0;
        // SAFETY: waiting for the child just created.
        unsafe { libc::waitpid(rc as libc::pid_t, &raw mut status, 0) };
    }
    say(&format!("CLONE3 {err}"));
}

/// `clone_thread_into_cgroup <cgroup dir>`: `clone3(CLONE_THREAD | CLONE_INTO_CGROUP)`
/// into another cgroup; reports the errno. clone3 accepts the combination and
/// `security_task_alloc` runs before the cgroup checks, so tier 1 must refuse
/// it there (audit S3). Without B0 the kernel refuses a thread in another
/// domain cgroup (`EOPNOTSUPP`), so no thread is ever created here.
fn helper_clone_thread_into_cgroup(args: &[String]) {
    let dir = fs::File::open(&args[0]).unwrap();
    // Allowed under the Box::leak ban: the clone3 child needs a stack that
    // outlives this helper process's call; test-only, no key material
    // (P007-update-format 3.3).
    #[allow(clippy::disallowed_methods)]
    let stack: &'static mut [u8] = Box::leak(vec![0u8; 1 << 16].into_boxed_slice());
    let mut ca = CloneArgs {
        flags: CLONE_THREAD | CLONE_SIGHAND | CLONE_VM | CLONE_INTO_CGROUP,
        stack: stack.as_mut_ptr() as u64,
        stack_size: stack.len() as u64,
        cgroup: dir.as_raw_fd() as u64,
        ..CloneArgs::default()
    };
    // SAFETY: clone3 with a valid argument struct and a private stack. The call is refused
    // (EPERM by B0 tier 1, EOPNOTSUPP by the cgroup core), so no thread starts.
    let rc = unsafe { libc::syscall(libc::SYS_clone3, &raw mut ca, std::mem::size_of::<CloneArgs>()) };
    if rc == 0 {
        // SAFETY: only reached in a thread the kernel should never have created; end it at once.
        unsafe { libc::syscall(libc::SYS_exit, 0) };
    }
    let err = if rc < 0 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    } else {
        0
    };
    say(&format!("CLONE3 {err}"));
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// `cgwrite_fd <cgroup.procs>`: opens the file for writing at once (before it
/// is governed), then on GO writes its pid through that descriptor (audit S3).
fn helper_cgwrite_fd(args: &[String]) {
    let mut f = fs::OpenOptions::new().write(true).open(&args[0]).unwrap();
    say(&format!("READY {}", std::process::id()));
    wait_go();
    let r = f.write_all(format!("{}\n", std::process::id()).as_bytes());
    say(&format!("CGWRITE {}", errno_of(&r)));
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// `write_many <dir> <n>`: on GO, creates and write-opens `n` distinct files;
/// the first refused open is reported, then the helper idles.
fn helper_write_many(args: &[String]) {
    let dir = PathBuf::from(&args[0]);
    let n: usize = args[1].parse().unwrap();
    say(&format!("READY {}", std::process::id()));
    wait_go();
    for i in 0..n {
        if let Err(e) = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(format!("w{i}")))
        {
            say(&format!("REFUSED {i} {}", e.raw_os_error().unwrap_or(0)));
            break;
        }
    }
    say("DONE");
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// `orphan_fork`: on GO, forks a child that writes one line to stdout and
/// exits; reports the child's pid and its wait status.
fn helper_orphan_fork(_args: &[String]) {
    say(&format!("READY {}", std::process::id()));
    wait_go();
    // SAFETY: the child calls only write and _exit, which are async-signal-safe.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        let msg = b"ORPHAN_ALIVE\n";
        // SAFETY: writes a static buffer to stdout, then ends the child.
        unsafe {
            libc::write(1, msg.as_ptr().cast(), msg.len());
            libc::_exit(0);
        }
    }
    assert!(pid > 0, "fork: {}", std::io::Error::last_os_error());
    say(&format!("CHILD {pid}"));
    let mut status = 0;
    // SAFETY: waiting for the child just created.
    unsafe { libc::waitpid(pid, &raw mut status, 0) };
    say(&format!("CHILDSTATUS {status}"));
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

// ── Harness ─────────────────────────────────────────────────────────────────

fn which_opt(name: &str) -> Option<PathBuf> {
    ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
        .iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|p| p.exists())
        .map(|p| fs::canonicalize(p).unwrap())
}

fn which(name: &str) -> PathBuf {
    which_opt(name).unwrap_or_else(|| panic!("{name} not found"))
}

fn base_dir() -> PathBuf {
    std::env::var_os("PRXSD_TEST_DIR").map_or_else(std::env::temp_dir, PathBuf::from)
}

/// The kernel's tgids are global: the suite must run in the host pid namespace.
fn assert_host_pidns() {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let nspid = status
        .lines()
        .find_map(|l| l.strip_prefix("NSpid:"))
        .map_or(1, |v| v.split_whitespace().count());
    assert_eq!(
        nspid, 1,
        "run in the host pid namespace (--pid=host): kernel tgids must equal the test's pids"
    );
}

/// Suite start: removes `prxsdt*` `binfmt_misc` entries and `prxsd-b0-*`
/// cgroups that an earlier, interrupted run left behind (design 1.10).
fn suite_start() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        if let Ok(rd) = fs::read_dir("/proc/sys/fs/binfmt_misc") {
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().starts_with("prxsdt") {
                    let _ = fs::write(e.path(), "-1");
                }
            }
        }
        let own = format!("prxsd-b0-{}-", std::process::id());
        if let Ok(rd) = fs::read_dir(DEFAULT_CGROUP_ROOT) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.starts_with("prxsd-b0-") && !name.starts_with(&own) {
                    let _ = fs::write(e.path().join("cgroup.kill"), "1");
                    std::thread::sleep(Duration::from_millis(100));
                    remove_cgroup_tree(&e.path());
                }
            }
        }
    });
}

/// Removes a cgroup directory and everything below it, deepest first.
fn remove_cgroup_tree(dir: &Path) {
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                remove_cgroup_tree(&e.path());
            }
        }
    }
    for _ in 0..50 {
        if fs::remove_dir(dir).is_ok() || !dir.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The test scope (design 1.10, audit M1): a cgroup of its own with the
/// test process moved into its `runner` child, so every process the test
/// starts is inside it. Dropping it moves the test process back, kills what
/// is left inside and removes the cgroups.
struct Scope {
    dir: PathBuf,
    rel: String,
    home: String,
}

impl Scope {
    fn new() -> Self {
        assert_host_pidns();
        suite_start();
        prepare_cgroup_root();
        let name = format!(
            "prxsd-b0-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let root = Path::new(DEFAULT_CGROUP_ROOT);
        // Best effort: the scope can hand controllers down only when the root does.
        if let Ok(avail) = fs::read_to_string(root.join("cgroup.controllers")) {
            for c in avail
                .split_whitespace()
                .filter(|c| ["pids", "memory", "cpu"].contains(c))
            {
                let _ = fs::write(root.join("cgroup.subtree_control"), format!("+{c}"));
            }
        }
        let dir = root.join(&name);
        fs::create_dir_all(dir.join("runner")).unwrap();
        let home = proc_cgroup(std::process::id());
        fs::write(dir.join("runner/cgroup.procs"), std::process::id().to_string()).unwrap();
        Self {
            dir,
            rel: format!("/{name}"),
            home,
        }
    }

    fn runner(&self) -> PathBuf {
        self.dir.join("runner")
    }

    /// A placer confined to the scope, with the slice inside it.
    fn placer(&self, mode: PlacementMode) -> TreePlacer {
        TreePlacer::new(CgroupLayout::system().with_slice_base(&self.rel), mode)
            .unwrap()
            .with_scope(&self.rel)
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        let home = Path::new(DEFAULT_CGROUP_ROOT).join(self.home.trim_start_matches('/'));
        let _ = fs::write(home.join("cgroup.procs"), std::process::id().to_string());
        let _ = fs::write(self.dir.join("cgroup.kill"), "1");
        std::thread::sleep(Duration::from_millis(100));
        remove_cgroup_tree(&self.dir);
    }
}

fn decision() -> TierDecision {
    let report = probe::run_probes();
    let disable = std::env::var("PRXSD_TEST_DISABLE_FMOD_RET").is_ok_and(|v| v == "1");
    taint::decide_tier(&report, disable)
}

struct Helper {
    child: Child,
    stdin: ChildStdin,
    lines: mpsc::Receiver<String>,
}

impl Helper {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    /// The first output line starting with `prefix`, without the prefix.
    ///
    /// With one test thread libtest prints `test helper_entry ... ` before it
    /// runs the helper and ends that line only when the test ends, so the
    /// helper's first line arrives behind that lead; it is stripped here.
    fn expect(&self, prefix: &str) -> String {
        const LIBTEST_LEAD: &str = "test helper_entry ... ";
        let deadline = Instant::now() + WAIT;
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            match self.lines.recv_timeout(left) {
                Ok(l) => {
                    let l = l.strip_prefix(LIBTEST_LEAD).unwrap_or(&l);
                    if let Some(rest) = l.strip_prefix(prefix) {
                        return rest.trim().to_owned();
                    }
                }
                Err(_) => break,
            }
        }
        panic!("helper {} never printed {prefix}", self.child.id());
    }

    fn go(&mut self) {
        self.stdin.write_all(b"GO\n").unwrap();
        self.stdin.flush().unwrap();
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct H {
    rt: TaintRuntime,
    maps: TaintMaps,
    opts: TaintOptions,
    dir: tempfile::TempDir,
    decision: TierDecision,
    sh: PathBuf,
    sleep: PathBuf,
    truebin: PathBuf,
    children: Vec<Child>,
    scope: Scope,
    _serial: parking_lot::MutexGuard<'static, ()>,
}

impl H {
    fn new() -> Self {
        Self::with(|_| {})
    }

    fn with(f: impl FnOnce(&mut TaintOptions)) -> Self {
        let serial = SERIAL.lock();
        let scope = Scope::new();
        let decision = decision();
        assert_ne!(decision.tier, Tier::Off, "B0 is off on this kernel: {decision:?}");
        let mut opts = TaintOptions::from_decision(&decision);
        opts.pin_dir = PathBuf::from(format!(
            "/sys/fs/bpf/prx-sd-test-{}-{}/v{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed),
            prx_sd_realtime::ebpf::loader::LAYOUT_VERSION
        ));
        opts.scope_cgroup = Some(scope.dir.clone());
        f(&mut opts);
        let rt = TaintRuntime::start(&opts).expect("taint programs load (root and BTF needed)");
        let maps = rt.maps().clone();
        let dir = tempfile::Builder::new()
            .prefix("b0-l2-")
            .tempdir_in(base_dir())
            .unwrap();
        // The trusted tools are copies in the test directory: only ext4, xfs,
        // btrfs and tmpfs are eligible for trust, and a container's root
        // filesystem (overlay) is not.
        let bin = dir.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        // Setuid/drop-uid tests execute helpers under `dir` as uid 65534 (nobody).
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let tool = |name: &str| {
            let p = bin.join(name);
            fs::copy(which(name), &p).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            p
        };
        let h = Self {
            rt,
            maps,
            opts,
            sh: tool("sh"),
            sleep: tool("sleep"),
            truebin: tool("true"),
            dir,
            decision,
            children: Vec::new(),
            scope,
            _serial: serial,
        };
        for p in [h.sh.clone(), h.sleep.clone(), h.truebin.clone()] {
            let bits = if p == h.sh {
                taint::ID_SHELL | taint::ID_INTERP
            } else {
                0
            };
            h.trust(&p, bits);
        }
        // System tools spawned by harness setup/cleanup (loop devices, mkfs, mount).
        for name in [
            "losetup",
            "mkfs.ext4",
            "mkfs.btrfs",
            "sfdisk",
            "udevadm",
            "mount",
            "umount",
        ] {
            if let Some(p) = which_opt(name)
                && let Ok(f) = fs::File::open(&p)
                && let Ok(snap) = h.maps.write_snapshot(&f)
            {
                let _ = h
                    .maps
                    .trust_file(&f, &snap, TrustClass::PackageVerified, 0, TRUST_ANY_UID);
            }
        }
        let exe = std::env::current_exe().unwrap();
        h.trust(&exe, 0);
        assert!(
            h.kernel_trusted(&h.sleep) && h.kernel_trusted(&exe),
            "the test directory (PRXSD_TEST_DIR) and the test binary (CARGO_TARGET_DIR) must be on a \
             trust-eligible filesystem: ext4, xfs, btrfs or tmpfs, not overlay"
        );
        h
    }

    fn tier1(&self) -> bool {
        self.decision.tier == Tier::Tier1
    }

    /// Restarts the programs on the same pinned state, as a service restart
    /// does: generation n+1 replaces generation n (audit S4).
    fn restart(&mut self) {
        let rt = TaintRuntime::start(&self.opts).expect("restart");
        self.maps = rt.maps().clone();
        let old = std::mem::replace(&mut self.rt, rt);
        drop(old);
    }

    /// The kernel's trust answer for `path` (calibration of a read-only descriptor).
    fn kernel_trusted(&self, path: &Path) -> bool {
        let f = fs::File::open(path).unwrap();
        self.maps
            .calibrate()
            .unwrap()
            .iter()
            .find(|r| r.fd == f.as_raw_fd() as u32)
            .expect("calibration saw the descriptor")
            .trusted
    }

    /// Trusts a file the way the indexer does: snapshot (reservation, ctime,
    /// size) before the hash, then the insert with the snapshot's values.
    fn trust(&self, path: &Path, bits: u32) -> ObjKey {
        let f = fs::File::open(path).unwrap();
        let snap = self.maps.write_snapshot(&f).unwrap();
        self.maps
            .trust_file(&f, &snap, TrustClass::PackageVerified, bits, TRUST_ANY_UID)
            .unwrap()
    }

    /// Inserts a trusted entry with the snapshot's values and no checks after
    /// the insert, as an entry loaded from persistent trust arrives. The
    /// indexer's [`Self::trust`] refuses while a writer is open (S20, R3-M1),
    /// so the tests of the kernel's own lookup checks plant entries this way.
    fn plant_trusted(&self, path: &Path, bits: u32) -> ObjKey {
        let f = fs::File::open(path).unwrap();
        let snap = self.maps.write_snapshot(&f).unwrap();
        self.maps
            .insert_trusted(
                &snap.key,
                &taint::TrustedVal {
                    ctime_ns: snap.ctime_ns,
                    size: snap.size,
                    id_bits: bits,
                    uid: TRUST_ANY_UID,
                    class: TrustClass::PackageVerified,
                    wgen: snap.wgen,
                },
            )
            .unwrap();
        snap.key
    }

    /// The indexer's own refusal while a writer is open (S20, R3-M1;
    /// `trust_file`'s writers check): with the generation unchanged since the
    /// snapshot, only that check can refuse, and it leaves no entry.
    fn assert_indexer_refuses_open_writer(&self, path: &Path, key: &ObjKey) {
        let f = fs::File::open(path).unwrap();
        let snap = self.maps.write_snapshot(&f).unwrap();
        assert_eq!(snap.key, *key);
        let err = self
            .maps
            .trust_file(&f, &snap, TrustClass::PackageVerified, 0, TRUST_ANY_UID)
            .expect_err("no insert while a writer has the file open");
        assert_eq!(
            self.maps.write_gen_of(key).unwrap(),
            snap.wgen,
            "the generation did not move, so the writer check refused"
        );
        assert!(format!("{err:#}").contains("a writer has it open"), "{err:#}");
        assert!(
            self.maps.trusted(key).unwrap().is_none(),
            "the refused insert left no entry"
        );
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// An untrusted executable copy of `src`.
    fn copy_exe(&self, src: &Path, name: &str) -> PathBuf {
        let p = self.path(name);
        fs::copy(src, &p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    /// An untrusted executable script.
    fn script(&self, name: &str, body: &str) -> PathBuf {
        let p = self.path(name);
        fs::write(&p, body).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    fn spawn(&mut self, cmd: &mut Command) -> u32 {
        let c = cmd.stdin(Stdio::null()).spawn().unwrap();
        let pid = c.id();
        self.children.push(c);
        pid
    }

    fn entry(&self, pid: u32) -> Option<ProcTrust> {
        self.maps.lookup_pid(pid).unwrap_or(None)
    }

    fn wait_entry(&self, pid: u32, pred: impl Fn(&ProcTrust) -> bool) -> Option<ProcTrust> {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(e) = self.entry(pid)
                && pred(&e)
            {
                return Some(e);
            }
            if Instant::now() > deadline {
                return self.entry(pid);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn wait_governed(&self, pid: u32) -> ProcTrust {
        self.wait_entry(pid, ProcTrust::governed)
            .unwrap_or_else(|| panic!("process {pid} never became governed"))
    }

    fn assert_not_governed(&self, pid: u32) {
        std::thread::sleep(Duration::from_millis(200));
        let e = self.entry(pid);
        assert!(!e.is_some_and(|e| e.governed()), "process {pid} is governed: {e:?}");
    }

    /// Runs this test binary (`exe`: the trusted original or an untrusted copy) in a helper mode.
    fn helper(&self, exe: &Path, mode: &str, args: &[&str]) -> Helper {
        let mut child = Command::new(exe)
            .args([
                "--exact",
                "helper_entry",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("PRXSD_TAINT_HELPER", mode)
            .env("PRXSD_TAINT_ARGS", args.join("\u{1f}"))
            .env("PRXSD_SLEEP", &self.sleep)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Helper {
            child,
            stdin,
            lines: rx,
        }
    }

    fn exe() -> PathBuf {
        std::env::current_exe().unwrap()
    }

    /// An untrusted copy of this test binary.
    fn untrusted_exe(&self) -> PathBuf {
        self.copy_exe(&Self::exe(), "helper-copy")
    }

    /// A service thread with a placer over a plain directory (events only;
    /// it writes pids into regular files and moves no process).
    fn events(&self) -> (TaintService, mpsc::Receiver<TaintEvent>) {
        let layout = CgroupLayout::new(self.path("cgfake"), "/proc");
        fs::create_dir_all(layout.root()).unwrap();
        let (tx, rx) = mpsc::channel();
        let svc = TaintService::start(
            self.maps.clone(),
            TreePlacer::new_unchecked(layout, PlacementMode::Slice),
            Some(tx),
        )
        .unwrap();
        (svc, rx)
    }

    /// A service thread with the real placer, confined to the scope.
    fn service(&self) -> TaintService {
        let mode = if self.tier1() {
            PlacementMode::Leaf
        } else {
            PlacementMode::Slice
        };
        TaintService::start(self.maps.clone(), self.scope.placer(mode), None).unwrap()
    }
}

impl Drop for H {
    fn drop(&mut self) {
        for c in &mut self.children {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = self.rt.unpin_all();
        if let Some(parent) = self.rt.pin_dir().parent() {
            let _ = fs::remove_dir(parent);
        }
    }
}

fn wait_event(rx: &mpsc::Receiver<TaintEvent>, pred: impl Fn(&TaintEvent) -> bool) -> TaintEvent {
    let deadline = Instant::now() + WAIT;
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        if let Ok(ev) = rx.recv_timeout(left)
            && pred(&ev)
        {
            return ev;
        }
    }
    panic!("event never arrived");
}

fn exe_of(pid: u32) -> Option<PathBuf> {
    fs::read_link(format!("/proc/{pid}/exe")).ok()
}

fn wait_exe(pid: u32, want: &Path) {
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline {
        if exe_of(pid).is_some_and(|e| e == want) {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("process {pid} never ran {}", want.display());
}

/// The processes in the test scope's `runner` cgroup that run `exe` (not zombies).
fn scope_procs_running(h: &H, exe: &Path) -> Vec<u32> {
    fs::read_to_string(h.scope.runner().join("cgroup.procs"))
        .unwrap()
        .lines()
        .filter_map(|l| l.trim().parse::<u32>().ok())
        .filter(|p| exe_of(*p).is_some_and(|e| e == exe))
        .collect()
}

/// Live children of `pid` (not zombies).
fn children_of(pid: u32) -> Vec<u32> {
    let mut out = Vec::new();
    for e in fs::read_dir("/proc").unwrap().flatten() {
        let Ok(child) = e.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(stat) = fs::read_to_string(format!("/proc/{child}/stat")) else {
            continue;
        };
        let Some((_, rest)) = stat.rsplit_once(')') else {
            continue;
        };
        let f: Vec<&str> = rest.split_whitespace().collect();
        if f.len() > 2 && f[1].parse::<u32>().ok() == Some(pid) && f[0] != "Z" {
            out.push(child);
        }
    }
    out
}

fn wait_children(pid: u32, n: usize) -> Vec<u32> {
    let deadline = Instant::now() + WAIT;
    loop {
        let c = children_of(pid);
        if c.len() >= n || Instant::now() > deadline {
            return c;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn proc_cgroup(pid: u32) -> String {
    prx_sd_realtime::cgroup::parse_proc_cgroup(&fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap()).unwrap()
}

// ── Exec, fork, exit (TR-1, TR-2, TR-3, TR-7, TR-8, TR-10) ──────────────────

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn untrusted_child_of_trusted_shell_is_tainted() {
    let mut h = H::new();
    let u = h.copy_exe(&h.sleep.clone(), "u");
    let sh = h.sh.clone();
    let pid = h.spawn(Command::new(&sh).arg("-c").arg(format!("{} 30; true", u.display())));
    let kids = wait_children(pid, 1);
    let child = *kids.first().expect("sh started its child");
    let e = h.wait_governed(child);
    assert_ne!(e.flags & PT_UNTRUSTED, 0);
    assert_ne!(e.tree_id, 0);
    h.assert_not_governed(pid);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn taint_survives_exec_of_trusted_binary() {
    let mut h = H::new();
    let ush = h.copy_exe(&h.sh.clone(), "ush");
    let sleep = h.sleep.clone();
    let pid = h.spawn(
        Command::new(&ush)
            .arg("-c")
            .arg(format!("sleep 0.3; exec {} 30", sleep.display())),
    );
    let before = h.wait_governed(pid);
    wait_exe(pid, &sleep);
    let after = h.entry(pid).expect("entry kept across exec");
    assert_ne!(
        after.flags & PT_UNTRUSTED,
        0,
        "TR-2: exec of a trusted binary keeps the taint"
    );
    assert_eq!(after.tree_id, before.tree_id);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn trusted_inode_write_clears_trust() {
    let mut h = H::new();
    let p = h.copy_exe(&h.sleep.clone(), "trusted-then-written");
    let key = h.trust(&p, 0);
    assert!(h.maps.trusted(&key).unwrap().is_some());
    // A write-open by anyone (here the ungoverned test) ends the trust at once (TR-7).
    drop(fs::OpenOptions::new().write(true).open(&p).unwrap());
    assert!(
        h.maps.trusted(&key).unwrap().is_none(),
        "write-open deleted the trusted_inode entry"
    );
    let pid = h.spawn(Command::new(&p).arg("30"));
    h.wait_governed(pid);

    // O_RDONLY | O_TRUNC truncates without FMODE_WRITE: it is a write too (audit S6).
    let q = h.copy_exe(&h.sleep.clone(), "trusted-then-truncated");
    let qkey = h.trust(&q, 0);
    drop(
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_TRUNC)
            .open(&q)
            .unwrap(),
    );
    assert!(
        h.maps.trusted(&qkey).unwrap().is_none(),
        "O_RDONLY|O_TRUNC ended the trust"
    );
}

#[test]
#[ignore = "root only: BPF and ptrace; run in the rootful container"]
fn taint_set_before_first_user_instruction() {
    // KC-4: at the post-exec ptrace stop (after sched_process_exec, before the
    // new image's first instruction) the taint is already set.
    let h = H::new();
    let u = h.copy_exe(&h.truebin.clone(), "kc4");
    let mut cmd = Command::new(&u);
    // SAFETY: PTRACE_TRACEME only, between fork and exec.
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(&mut cmd, || {
            if libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    let pid = child.id();
    let mut status = 0;
    // SAFETY: waiting for our own child.
    let rc = unsafe { libc::waitpid(pid as libc::pid_t, &raw mut status, 0) };
    assert_eq!(rc, pid as libc::pid_t);
    assert!(
        libc::WIFSTOPPED(status) && libc::WSTOPSIG(status) == libc::SIGTRAP,
        "exec stop"
    );
    let e = h.entry(pid).expect("entry present at the exec stop");
    assert_ne!(e.flags & PT_UNTRUSTED, 0);
    assert_eq!(
        e.flags & PT_EXEC_UNTRUSTED,
        0,
        "the pending flag was applied and cleared"
    );
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
#[ignore = "root only: BPF and ptrace; run in the rootful container"]
fn kc2_child_tainted_before_first_instruction() {
    // KC-2: a fork child stopped by PTRACE_O_TRACEFORK has not run user code; its
    // entry is already there (sched_process_fork ran before it was scheduled).
    let h = H::new();
    let ush = h.copy_exe(&h.sh.clone(), "kc2sh");
    let mut cmd = Command::new(&ush);
    cmd.arg("-c").arg(format!("{} 30 & wait", h.sleep.display()));
    // SAFETY: PTRACE_TRACEME only, between fork and exec.
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(&mut cmd, || {
            if libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    let pid = child.id() as libc::pid_t;
    let mut status = 0;
    // SAFETY: ptrace and waitpid on our own traced child and its traced children.
    unsafe {
        assert_eq!(libc::waitpid(pid, &raw mut status, 0), pid);
        let opts = libc::PTRACE_O_TRACEFORK | libc::PTRACE_O_TRACEVFORK | libc::PTRACE_O_TRACECLONE;
        assert_eq!(libc::ptrace(libc::PTRACE_SETOPTIONS, pid, 0, opts), 0);
        assert_eq!(libc::ptrace(libc::PTRACE_CONT, pid, 0, 0), 0);
        loop {
            assert_eq!(libc::waitpid(pid, &raw mut status, libc::__WALL), pid);
            let event = (status >> 16) & 0xff;
            if event == libc::PTRACE_EVENT_FORK
                || event == libc::PTRACE_EVENT_VFORK
                || event == libc::PTRACE_EVENT_CLONE
            {
                break;
            }
            assert!(libc::WIFSTOPPED(status), "sh exited before forking");
            assert_eq!(libc::ptrace(libc::PTRACE_CONT, pid, 0, 0), 0);
        }
        let mut grandchild: libc::c_ulong = 0;
        assert_eq!(libc::ptrace(libc::PTRACE_GETEVENTMSG, pid, 0, &raw mut grandchild), 0);
        let gc = grandchild as u32;
        let parent = h.entry(pid as u32).expect("governed parent");
        let e = h.entry(gc).expect("child entry present before the child ran");
        assert_ne!(e.flags & PT_UNTRUSTED, 0);
        assert_eq!(e.tree_id, parent.tree_id);
        libc::kill(gc as libc::pid_t, libc::SIGKILL);
        libc::waitpid(gc as libc::pid_t, &raw mut status, libc::__WALL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn shebang_script_untrusted_is_tainted() {
    let mut h = H::new();
    let s = h.script(
        "s.sh",
        &format!("#!{}\nexec {} 30\n", h.sh.display(), h.sleep.display()),
    );
    let pid = h.spawn(&mut Command::new(&s));
    let e = h.wait_governed(pid);
    assert_ne!(e.flags & PT_UNTRUSTED, 0, "TR-3: the #! script itself is checked");
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn fexecve_untrusted_script_is_tainted() {
    let h = H::new();
    let s = h.script(
        "fx.sh",
        &format!("#!{}\nexec {} 30\n", h.sh.display(), h.sleep.display()),
    );
    let helper = h.helper(&H::exe(), "fexecve", &[s.to_str().unwrap()]);
    let e = h.wait_governed(helper.pid());
    assert_ne!(e.flags & PT_UNTRUSTED, 0);
}

/// Registers a `binfmt_misc` format for `.prxsdt` files run by `interp`; removed on drop.
struct BinfmtFormat(PathBuf);

impl BinfmtFormat {
    fn register(interp: &Path) -> Self {
        let root = Path::new("/proc/sys/fs/binfmt_misc");
        if !root.join("register").exists() {
            let src = CString::new("binfmt_misc").unwrap();
            let dst = CString::new(root.as_os_str().as_encoded_bytes()).unwrap();
            // SAFETY: valid strings; mounting binfmt_misc in the test container.
            let rc = unsafe { libc::mount(src.as_ptr(), dst.as_ptr(), src.as_ptr(), 0, std::ptr::null()) };
            assert_eq!(rc, 0, "mount binfmt_misc: {}", std::io::Error::last_os_error());
        }
        let name = format!("prxsdt{}", std::process::id());
        let rule = format!(":{name}:E::prxsdt::{}:", interp.display());
        fs::write(root.join("register"), rule).unwrap();
        Self(root.join(name))
    }
}

impl Drop for BinfmtFormat {
    fn drop(&mut self) {
        let _ = fs::write(&self.0, "-1");
    }
}

#[test]
#[ignore = "root only: BPF and binfmt_misc; run in the rootful container"]
fn binfmt_misc_untrusted_target_is_tainted() {
    let mut h = H::new();
    let _fmt = BinfmtFormat::register(&h.sh);
    let target = h.script("t.prxsdt", &format!("exec {} 30\n", h.sleep.display()));
    let pid = h.spawn(&mut Command::new(&target));
    let e = h.wait_governed(pid);
    assert_ne!(e.flags & PT_UNTRUSTED, 0, "TR-3: the binfmt_misc target is checked");
}

#[test]
#[ignore = "root only: BPF and binfmt_misc; run in the rootful container"]
fn kc9_bprm_check_sees_each_binfmt_level() {
    let mut h = H::with(|o| o.trace_bprm = true);
    let (_svc, rx) = h.events();
    let sh_key = h.maps.object_key(&fs::File::open(&h.sh).unwrap()).unwrap().unwrap();

    // #! script: the script first, then its interpreter.
    let s = h.script("kc9.sh", &format!("#!{}\ntrue\n", h.sh.display()));
    let script_key = h.maps.object_key(&fs::File::open(&s).unwrap()).unwrap().unwrap();
    let pid = h.spawn(&mut Command::new(&s));
    let first = wait_event(&rx, |e| e.kind == EventKind::BprmLevel && e.tgid == pid);
    assert_eq!(first.obj, script_key, "level 1 is the script");
    assert_eq!(first.aux, 1, "the script is untrusted");
    let second = wait_event(&rx, |e| e.kind == EventKind::BprmLevel && e.tgid == pid);
    assert_eq!(second.obj, sh_key, "level 2 is the interpreter");
    assert_eq!(second.aux, 0);

    // binfmt_misc: the target first, then the registered interpreter.
    let _fmt = BinfmtFormat::register(&h.sh);
    let t = h.script("kc9.prxsdt", "true\n");
    let t_key = h.maps.object_key(&fs::File::open(&t).unwrap()).unwrap().unwrap();
    let pid = h.spawn(&mut Command::new(&t));
    let first = wait_event(&rx, |e| e.kind == EventKind::BprmLevel && e.tgid == pid);
    assert_eq!(first.obj, t_key, "level 1 is the binfmt_misc target");
    let second = wait_event(&rx, |e| e.kind == EventKind::BprmLevel && e.tgid == pid);
    assert_eq!(second.obj, sh_key, "level 2 is the interpreter");
}

#[test]
#[ignore = "root only: BPF and setuid; run in the rootful container"]
fn tainted_root_via_sudo_still_governed() {
    // TR-8 without depending on sudo being installed: a governed process drops
    // to an unprivileged uid and execs a trusted setuid-root binary.
    let h = H::new();
    let suid = h.copy_exe(&h.sleep.clone(), "suid-sleep");
    fs::set_permissions(&suid, fs::Permissions::from_mode(0o4755)).unwrap();
    h.trust(&suid, 0); // after chmod: the identity includes ctime
    let ucopy = h.untrusted_exe();
    let helper = h.helper(&ucopy, "drop_exec", &["65534", suid.to_str().unwrap(), "30"]);
    let pid = helper.pid();
    wait_exe(pid, &suid);
    let e = h.wait_entry(pid, |e| e.flags & PT_ROOTCRED != 0).expect("entry");
    assert_ne!(e.flags & PT_UNTRUSTED, 0, "setuid exec does not clear the taint");
    assert_ne!(e.flags & PT_ROOTCRED, 0, "privileged credentials after the setuid exec");
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn planted_path_binary_is_untrusted() {
    let mut h = H::new();
    let bin = h.path("planted");
    fs::create_dir_all(&bin).unwrap();
    let ls = bin.join("ls");
    fs::copy(&h.sleep, &ls).unwrap();
    fs::set_permissions(&ls, fs::Permissions::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap_or_default());
    let sh = h.sh.clone();
    let pid = h.spawn(Command::new(&sh).env("PATH", path).arg("-c").arg("ls 30; true"));
    let child = *wait_children(pid, 1).first().expect("child");
    h.wait_governed(child);
    h.assert_not_governed(pid);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn proc_trust_entry_removed_on_exit() {
    let mut h = H::new();
    let (_svc, rx) = h.events();
    let u = h.copy_exe(&h.sleep.clone(), "exiting");
    let pid = h.spawn(Command::new(&u).arg("0.5"));
    let e = h.wait_governed(pid);
    assert!(h.maps.members().unwrap().iter().any(|r| r.tgid == pid));
    let end = wait_event(&rx, |ev| ev.kind == EventKind::TreeEnd && ev.tree_id == e.tree_id);
    assert_eq!(end.tgid, pid);
    let c = h.children.pop().unwrap();
    let mut c = c;
    c.wait().unwrap();
    assert!(
        !h.maps.members().unwrap().iter().any(|r| r.tgid == pid),
        "TR-10: entry gone with the task"
    );
    assert_eq!(
        h.maps.tree_members(e.tree_id).unwrap(),
        None,
        "member count removed at tree end"
    );
    assert!(h.maps.lookup_pid(pid).is_err(), "a reaped process cannot be looked up");
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn proc_trust_entry_removed_on_exit_fallback() {
    let mut h = H::with(|o| {
        o.task_storage = false;
        o.fallback_capacity = Some(4096);
    });
    let u = h.copy_exe(&h.sleep.clone(), "exiting-fb");
    let pid = h.spawn(Command::new(&u).arg("0.5"));
    h.wait_governed(pid);
    let mut c = h.children.pop().unwrap();
    c.wait().unwrap();
    assert!(
        h.maps.lookup_fb(pid).unwrap().is_none(),
        "TR-10: the fallback entry is deleted at exit"
    );
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn stale_entry_rejected_after_pid_reuse() {
    let mut h = H::with(|o| {
        o.task_storage = false;
        o.fallback_capacity = Some(4096);
    });
    let sh = h.sh.clone();
    let mut c = Command::new(&sh)
        .arg("-c")
        .arg(format!("read x; exec {} 30", h.sleep.display()))
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = c.id();
    // An entry left by an earlier process with the same id: wrong start time.
    let stale = ProcTrustFb {
        trust: ProcTrust {
            tree_id: 99,
            flags: PT_UNTRUSTED,
            ..ProcTrust::default()
        },
        start_boottime: 12_345,
    };
    h.maps.update_fb(pid, &stale).unwrap();
    assert_eq!(
        h.maps.lookup_pid(pid).unwrap(),
        None,
        "userspace rejects the stale entry"
    );
    c.stdin.take().unwrap().write_all(b"go\n").unwrap();
    wait_exe(pid, &h.sleep);
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        h.maps.lookup_pid(pid).unwrap(),
        None,
        "the kernel did not adopt the stale entry at exec"
    );
    let raw = h.maps.lookup_fb(pid).unwrap();
    assert!(raw.is_none_or(|fb| fb.trust.flags & PT_UNTRUSTED == 0 || fb.start_boottime == 12_345));
    h.children.push(c);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn proc_trust_full_fails_closed() {
    // M15 with the fallback hash at a small size: no child of a governed
    // process runs without an entry (tier 1 refuses the fork, tier 2 kills
    // the child at its exec).
    const CAP: u32 = 32;
    let mut h = H::with(|o| {
        o.task_storage = false;
        o.fallback_capacity = Some(CAP);
    });
    let ush = h.copy_exe(&h.sh.clone(), "fullsh");
    // The shell waits on a FIFO before it forks: in tier 1 its fork past the
    // capacity is refused and a non-interactive shell exits on that, which
    // could happen before the governed check below ever saw its entry.
    let go = h.path("fullsh-go");
    let c = CString::new(go.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: a valid path and a plain mode.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    let script = format!(
        "read x < {}; i=0; while [ $i -lt 100 ]; do {} 30 & i=$((i+1)); done; wait",
        go.display(),
        h.sleep.display()
    );
    let pid = h.spawn(Command::new(&ush).arg("-c").arg(script).stderr(Stdio::null()));
    h.wait_governed(pid);
    // Non-blocking: a shell that died before it opened the FIFO fails the test
    // instead of hanging it (ENXIO while there is no reader).
    let deadline = Instant::now() + WAIT;
    let mut fifo = loop {
        match fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&go)
        {
            Ok(f) => break f,
            Err(e) if e.raw_os_error() == Some(libc::ENXIO) && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("the shell never opened the FIFO: {e}"),
        }
    };
    fifo.write_all(b"go\n").unwrap();
    drop(fifo);
    std::thread::sleep(Duration::from_secs(2));
    // Every live sleep in the test scope, whether or not the shell is still
    // there to be its parent (a shell that exited leaves them reparented).
    let kids = scope_procs_running(&h, &h.sleep);
    assert!(!kids.is_empty(), "the per-child entry check saw children");
    assert!(
        kids.len() < 100,
        "some children were refused or killed ({} alive)",
        kids.len()
    );
    assert!(
        kids.len() <= CAP as usize,
        "no more live children than capacity ({})",
        kids.len()
    );
    for k in &kids {
        let e = h.maps.lookup_pid(*k).unwrap();
        assert!(e.is_some_and(|e| e.governed()), "live child {k} has no entry");
    }
    let c = h.maps.counters().unwrap();
    let closed = c[taint::CNT_FAIL_CLOSED as usize] + c[taint::CNT_FORK_REFUSED as usize];
    assert!(closed > 0, "the fail-closed path ran: {c:?}");
    for k in kids {
        // SAFETY: killing our grandchildren.
        unsafe { libc::kill(k as libc::pid_t, libc::SIGKILL) };
    }
}

// ── Threads and exec from a non-leader thread (KC-18) ───────────────────────

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn thread_of_governed_process_is_governed() {
    let h = H::new();
    let (_svc, rx) = h.events();
    let file = h.path("thread-write");
    let ucopy = h.untrusted_exe();
    let mut helper = h.helper(&ucopy, "threads", &[file.to_str().unwrap()]);
    let pid: u32 = helper.expect("READY ").parse().unwrap();
    let e = h.wait_governed(pid);
    helper.go();
    let tid: u32 = helper.expect("TID ").parse().unwrap();
    assert_ne!(tid, pid, "the write comes from a second thread");
    assert_eq!(helper.expect("OPENED "), "0");
    let key = h.maps.object_key(&fs::File::open(&file).unwrap()).unwrap().unwrap();
    let intent = h
        .maps
        .open_intent_raw(pid, &key)
        .unwrap()
        .expect("open intent recorded for the thread's open");
    assert_ne!(intent & taint::INTENT_WRITE, 0);
    let ev = wait_event(&rx, |ev| ev.kind == EventKind::GovWritten && ev.obj == key);
    assert_eq!(ev.tree_id, e.tree_id);
    assert_eq!(ev.tid, tid);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn fork_from_worker_thread_child_governed() {
    let h = H::new();
    let file = h.path("fork-worker");
    let ucopy = h.untrusted_exe();
    let mut helper = h.helper(&ucopy, "threads", &[file.to_str().unwrap()]);
    let pid: u32 = helper.expect("READY ").parse().unwrap();
    let parent = h.wait_governed(pid);
    helper.go();
    let child: u32 = helper.expect("CHILD ").parse().unwrap();
    assert_ne!(child, 0);
    let e = h.wait_governed(child);
    assert_eq!(e.tree_id, parent.tree_id, "TR-1 copies from the parent thread's leader");
    // SAFETY: killing the helper's child.
    unsafe { libc::kill(child as libc::pid_t, libc::SIGKILL) };
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn hijack_flag_visible_to_existing_threads() {
    let h = H::new();
    let file = h.path("hijack-write");
    let mut helper = h.helper(&H::exe(), "threads", &[file.to_str().unwrap()]);
    let pid: u32 = helper.expect("READY ").parse().unwrap();
    h.assert_not_governed(pid);
    // TR-6 plumbing: a hijack flag set on the leader after the thread exists.
    let set = h.maps.or_flags(pid, None, PT_HIJACKED).unwrap();
    assert_ne!(set.tree_id, 0);
    helper.go();
    assert_eq!(helper.expect("OPENED "), "0");
    let child: u32 = helper.expect("CHILD ").parse().unwrap();
    let e = h.wait_governed(child);
    assert_ne!(e.flags & PT_HIJACKED, 0, "the existing thread's fork carries the flag");
    assert_eq!(e.tree_id, set.tree_id);
    let key = h.maps.object_key(&fs::File::open(&file).unwrap()).unwrap().unwrap();
    assert!(
        h.maps.open_intent_raw(pid, &key).unwrap().is_some(),
        "the existing thread's open is governed"
    );
    // SAFETY: killing the helper's child.
    unsafe { libc::kill(child as libc::pid_t, libc::SIGKILL) };
}

/// A harness in fallback-hash mode (audit M4: the KC-18 tests run in both modes).
fn fallback_h() -> H {
    H::with(|o| {
        o.task_storage = false;
        o.fallback_capacity = Some(4096);
    })
}

fn harness(fallback: bool) -> H {
    if fallback { fallback_h() } else { H::new() }
}

/// In fallback mode, every entry a test created is gone once its processes
/// were reaped: `CNT_FB_USED` is back at `baseline`.
fn assert_fb_baseline(h: &H, baseline: i64) {
    if h.maps.task_storage() {
        return;
    }
    let deadline = Instant::now() + WAIT;
    while h.maps.counter(taint::CNT_FB_USED).unwrap() != baseline && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        h.maps.counter(taint::CNT_FB_USED).unwrap(),
        baseline,
        "no fallback entry leaked"
    );
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn exec_from_non_leader_thread_keeps_taint() {
    exec_from_non_leader_thread_keeps_taint_in(false);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn exec_from_non_leader_thread_keeps_taint_fallback() {
    exec_from_non_leader_thread_keeps_taint_in(true);
}

fn exec_from_non_leader_thread_keeps_taint_in(fallback: bool) {
    let h = harness(fallback);
    let baseline = h.maps.counter(taint::CNT_FB_USED).unwrap();
    let ucopy = h.untrusted_exe();
    let sleep = h.sleep.clone();
    let mut helper = h.helper(&ucopy, "exec_worker", &[sleep.to_str().unwrap(), "30"]);
    let pid: u32 = helper.expect("READY ").parse().unwrap();
    let before = h.wait_governed(pid);
    helper.go();
    wait_exe(pid, &sleep);
    let after = h.entry(pid).expect("entry after a non-leader exec");
    assert_ne!(after.flags & PT_UNTRUSTED, 0);
    assert_eq!(after.tree_id, before.tree_id);
    drop(helper);
    assert_fb_baseline(&h, baseline);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn nonleader_exec_of_untrusted_script_governed() {
    nonleader_exec_of_untrusted_script_governed_in(false);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn nonleader_exec_of_untrusted_script_governed_fallback() {
    nonleader_exec_of_untrusted_script_governed_in(true);
}

fn nonleader_exec_of_untrusted_script_governed_in(fallback: bool) {
    let h = harness(fallback);
    let baseline = h.maps.counter(taint::CNT_FB_USED).unwrap();
    let s = h.script(
        "nl.sh",
        &format!("#!{}\nexec {} 30\n", h.sh.display(), h.sleep.display()),
    );
    let mut helper = h.helper(&H::exe(), "exec_worker", &[s.to_str().unwrap()]);
    let pid: u32 = helper.expect("READY ").parse().unwrap();
    h.assert_not_governed(pid);
    helper.go();
    let e = h.wait_governed(pid);
    assert_ne!(
        e.flags & PT_UNTRUSTED,
        0,
        "TR-3 on the exec'ing thread's entry (task storage, merged at release_task) or the leader key (fallback)"
    );
    drop(helper);
    assert_fb_baseline(&h, baseline);
}

#[test]
#[ignore = "root only: BPF and binfmt_misc; run in the rootful container"]
fn nonleader_exec_of_binfmt_misc_target_governed() {
    nonleader_exec_of_binfmt_misc_target_governed_in(false);
}

#[test]
#[ignore = "root only: BPF and binfmt_misc; run in the rootful container"]
fn nonleader_exec_of_binfmt_misc_target_governed_fallback() {
    nonleader_exec_of_binfmt_misc_target_governed_in(true);
}

fn nonleader_exec_of_binfmt_misc_target_governed_in(fallback: bool) {
    let h = harness(fallback);
    let baseline = h.maps.counter(taint::CNT_FB_USED).unwrap();
    let _fmt = BinfmtFormat::register(&h.sh);
    let t = h.script("nl.prxsdt", &format!("exec {} 30\n", h.sleep.display()));
    let mut helper = h.helper(&H::exe(), "exec_worker", &[t.to_str().unwrap()]);
    let pid: u32 = helper.expect("READY ").parse().unwrap();
    h.assert_not_governed(pid);
    helper.go();
    let e = h.wait_governed(pid);
    assert_ne!(e.flags & PT_UNTRUSTED, 0);
    drop(helper);
    assert_fb_baseline(&h, baseline);
}

/// A fanotify group holding `FAN_OPEN_EXEC_PERM` or `FAN_OPEN_PERM` on one file.
struct PermGroup(OwnedFd);

impl PermGroup {
    fn new(path: &Path, mask: u64) -> Self {
        // SAFETY: integer arguments; returns a descriptor or -1.
        let fd = unsafe { libc::fanotify_init(libc::FAN_CLASS_CONTENT | libc::FAN_CLOEXEC, libc::O_RDONLY as u32) };
        assert!(fd >= 0, "fanotify_init: {}", std::io::Error::last_os_error());
        // SAFETY: fd was just returned by the kernel.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let c = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: valid descriptor and path.
        let rc = unsafe { libc::fanotify_mark(fd.as_raw_fd(), libc::FAN_MARK_ADD, mask, libc::AT_FDCWD, c.as_ptr()) };
        assert_eq!(rc, 0, "fanotify_mark: {}", std::io::Error::last_os_error());
        Self(fd)
    }

    /// Reads one event; returns (pid, event descriptor).
    fn next(&self) -> (u32, OwnedFd) {
        let mut buf = [0u8; 4096];
        let mut f = fs::File::from(self.0.try_clone().unwrap());
        let n = f.read(&mut buf).unwrap();
        assert!(n >= std::mem::size_of::<libc::fanotify_event_metadata>());
        // SAFETY: the kernel wrote at least one metadata record at the start of the buffer.
        let m: libc::fanotify_event_metadata = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast()) };
        assert!(m.fd >= 0);
        // SAFETY: the event descriptor belongs to this process now.
        (m.pid as u32, unsafe { OwnedFd::from_raw_fd(m.fd) })
    }

    fn allow(&self, event_fd: &OwnedFd) {
        let resp = libc::fanotify_response {
            fd: event_fd.as_raw_fd(),
            response: libc::FAN_ALLOW,
        };
        // SAFETY: plain struct of two integers.
        let bytes = unsafe {
            std::slice::from_raw_parts(
                std::ptr::addr_of!(resp).cast::<u8>(),
                std::mem::size_of::<libc::fanotify_response>(),
            )
        };
        fs::File::from(self.0.try_clone().unwrap()).write_all(bytes).unwrap();
    }
}

#[test]
#[ignore = "root only: BPF and fanotify; run in the rootful container"]
fn flag_set_by_other_thread_during_exec_survives() {
    // A trusted helper's worker thread execs a trusted script whose interpreter
    // open is held by fanotify, i.e. after security_bprm_creds_for_exec and
    // before de_thread. During the hold the service sets a flag through the
    // leader entry (a pidfd resolves to the old leader, R5-2); release_task
    // must merge it into the new leader.
    let h = H::new();
    let sh2 = h.copy_exe(&h.sh.clone(), "held-sh");
    h.trust(&sh2, taint::ID_SHELL | taint::ID_INTERP);
    let s = h.script(
        "held.sh",
        &format!("#!{}\nexec {} 30\n", sh2.display(), h.sleep.display()),
    );
    h.trust(&s, 0);
    let group = PermGroup::new(&sh2, libc::FAN_OPEN_EXEC_PERM);
    let mut helper = h.helper(&H::exe(), "exec_worker", &[s.to_str().unwrap()]);
    let pid: u32 = helper.expect("READY ").parse().unwrap();
    h.assert_not_governed(pid);
    helper.go();
    let (ev_pid, ev_fd) = group.next();
    assert_eq!(ev_pid, pid);
    let set = h.maps.or_flags(pid, None, PT_HIJACKED).unwrap();
    group.allow(&ev_fd);
    wait_exe(pid, &h.sleep);
    let e = h.entry(pid).expect("entry after the exec");
    assert_ne!(
        e.flags & PT_HIJACKED,
        0,
        "flag set during the exec window survived de_thread"
    );
    assert_eq!(e.tree_id, set.tree_id);
}

// ── Open intents and tree state (M15, KC-3) ─────────────────────────────────

#[test]
#[ignore = "root only: BPF and fanotify; run in the rootful container"]
fn kc3_open_intent_present_at_perm_event() {
    let h = H::new();
    let target = h.path("kc3-target");
    fs::write(&target, "x").unwrap();
    let group = PermGroup::new(&target, libc::FAN_OPEN_PERM);
    let ush = h.copy_exe(&h.sh.clone(), "kc3sh");
    let mut c = Command::new(&ush)
        .arg("-c")
        .arg(format!("echo y >> {}", target.display()))
        .spawn()
        .unwrap();
    let (pid, ev_fd) = group.next();
    let key = h
        .maps
        .object_key(&fs::File::from(ev_fd.try_clone().unwrap()))
        .unwrap()
        .unwrap();
    let intent = h.maps.open_intent_raw(pid, &key).unwrap();
    group.allow(&ev_fd);
    c.wait().unwrap();
    let intent = intent.expect("intent recorded before the permission event was read");
    assert_ne!(intent & taint::INTENT_WRITE, 0);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn tree_state_missing_treated_as_doc_read() {
    let mut h = H::new();
    let u = h.copy_exe(&h.sleep.clone(), "ts");
    let pid = h.spawn(Command::new(&u).arg("30"));
    let e = h.wait_governed(pid);
    assert!(
        h.maps.tree_state(e.tree_id).unwrap().is_some(),
        "the kernel created the tree state"
    );
    assert_eq!(h.maps.tree_flags(e.tree_id).unwrap() & taint::TS_DOC_READ, 0);
    h.maps.delete_tree_state(e.tree_id).unwrap();
    assert_eq!(h.maps.tree_flags(e.tree_id).unwrap(), taint::TS_DOC_READ);
    // A missing state stays missing (audit M5): recording the cgroup and a flag
    // change never recreate it with flags 0.
    h.maps.set_tree_cgroup(e.tree_id, 42).unwrap();
    assert!(h.maps.tree_state(e.tree_id).unwrap().is_none());
    assert!(h.maps.or_tree_flags(e.tree_id, taint::TS_NET_CONNECTED).is_err());
    assert!(h.maps.tree_state(e.tree_id).unwrap().is_none());
    assert_eq!(h.maps.tree_flags(e.tree_id).unwrap(), taint::TS_DOC_READ);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn missing_open_intent_treated_as_read_write() {
    let mut h = H::new();
    let target = h.path("intent-read");
    fs::write(&target, "x").unwrap();
    let ush = h.copy_exe(&h.sh.clone(), "intentsh");
    let pid = h.spawn(
        Command::new(&ush)
            .arg("-c")
            .arg(format!("exec 3< {}; sleep 30", target.display())),
    );
    h.wait_governed(pid);
    let key = h.maps.object_key(&fs::File::open(&target).unwrap()).unwrap().unwrap();
    let deadline = Instant::now() + WAIT;
    while h.maps.open_intent_raw(pid, &key).unwrap().is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        h.maps.open_intent(pid, &key).unwrap(),
        taint::INTENT_READ,
        "a read-only open records read"
    );
    h.maps.delete_open_intent(pid, &key).unwrap();
    assert_eq!(
        h.maps.open_intent(pid, &key).unwrap(),
        taint::INTENT_READ | taint::INTENT_WRITE
    );
}

// ── Object key (design 1.2, KC-14) ──────────────────────────────────────────

fn btrfs_dir() -> Option<PathBuf> {
    let d = std::env::var_os("PRXSD_TEST_BTRFS_DIR").map(PathBuf::from);
    if d.is_none() {
        assert!(
            !std::env::var("PRXSD_TEST_REQUIRE_BTRFS").is_ok_and(|v| v == "1"),
            "PRXSD_TEST_BTRFS_DIR is required on this lane"
        );
        eprintln!("skipped: PRXSD_TEST_BTRFS_DIR not set");
    }
    d
}

/// `BTRFS_IOC_SUBVOL_CREATE` of `name` in `parent` (no `btrfs` tool needed).
fn btrfs_subvol(parent: &Path, name: &str) -> PathBuf {
    let path = parent.join(name);
    if path.exists() {
        return path;
    }
    let dir = fs::File::open(parent).unwrap();
    let mut args = [0u8; 4096];
    args[8..8 + name.len()].copy_from_slice(name.as_bytes());
    // SAFETY: BTRFS_IOC_SUBVOL_CREATE reads a 4096-byte struct btrfs_ioctl_vol_args.
    let rc = unsafe { libc::ioctl(dir.as_raw_fd(), BTRFS_IOC_SUBVOL_CREATE, args.as_mut_ptr()) };
    assert_eq!(rc, 0, "subvolume create: {}", std::io::Error::last_os_error());
    path
}

/// `BTRFS_IOC_SUBVOL_CREATE`: `_IOW(0x94, 14, struct btrfs_ioctl_vol_args)`.
const BTRFS_IOC_SUBVOL_CREATE: libc::Ioctl = 0x5000_940E;
/// `BTRFS_IOC_INO_LOOKUP`: `_IOWR(0x94, 18, struct btrfs_ioctl_ino_lookup_args)`.
const BTRFS_IOC_INO_LOOKUP: libc::Ioctl = 0xD000_9412;

/// The subvolume id of an open file (`BTRFS_IOC_INO_LOOKUP` with tree id 0).
fn btrfs_tree_id(f: &fs::File) -> u64 {
    let mut args = [0u8; 4096];
    args[8..16].copy_from_slice(&256u64.to_ne_bytes()); // BTRFS_FIRST_FREE_OBJECTID
    // SAFETY: BTRFS_IOC_INO_LOOKUP reads and writes a 4096-byte struct btrfs_ioctl_ino_lookup_args.
    let rc = unsafe { libc::ioctl(f.as_raw_fd(), BTRFS_IOC_INO_LOOKUP, args.as_mut_ptr()) };
    assert_eq!(rc, 0, "ino lookup: {}", std::io::Error::last_os_error());
    u64::from_ne_bytes(args[..8].try_into().unwrap())
}

#[test]
#[ignore = "root only: BPF; run in the rootful container (btrfs lane)"]
fn kc14_btrfs_subvol_id_readable() {
    let Some(base) = btrfs_dir() else { return };
    let h = H::new();
    assert!(h.decision.btrfs_key, "btrfs BTF present for the subvolume key");
    let sv = btrfs_subvol(&base, &format!("kc14-{}", std::process::id()));
    let p = sv.join("f");
    fs::write(&p, "x").unwrap();
    let f = fs::File::open(&p).unwrap();
    let want = btrfs_tree_id(&f);
    let cal = h.maps.calibrate().unwrap();
    let rec = cal
        .iter()
        .find(|r| r.fd == f.as_raw_fd() as u32)
        .expect("calibration saw the descriptor");
    let key = rec.key.expect("btrfs superblock in fs_index");
    assert_eq!(key.subvol, want, "kernel subvolume id equals BTRFS_IOC_INO_LOOKUP");
    assert_ne!(key.subvol, 0);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container (btrfs lane)"]
fn identity_unique_across_btrfs_subvolumes() {
    let Some(base) = btrfs_dir() else { return };
    let mut h = H::new();
    let a = btrfs_subvol(&base, &format!("uniq-a-{}", std::process::id()));
    let b = btrfs_subvol(&base, &format!("uniq-b-{}", std::process::id()));
    let (pa, pb) = (a.join("x"), b.join("x"));
    for p in [&pa, &pb] {
        fs::copy(&h.sleep, p).unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let ka = h.trust(&pa, 0);
    let kb = h.maps.object_key(&fs::File::open(&pb).unwrap()).unwrap().unwrap();
    assert_ne!(ka, kb, "same inode number in two subvolumes, different keys");
    if fs::metadata(&pa).unwrap().ino() == fs::metadata(&pb).unwrap().ino() {
        assert_ne!(ka.subvol, kb.subvol);
    }
    let trusted = h.spawn(Command::new(&pa).arg("30"));
    let untrusted = h.spawn(Command::new(&pb).arg("30"));
    h.wait_governed(untrusted);
    h.assert_not_governed(trusted);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn object_key_round_trip_kernel_userspace() {
    let h = H::new();
    let mut dirs = vec![h.dir.path().to_path_buf()];
    if Path::new("/dev/shm").is_dir() {
        dirs.push(tempfile::tempdir_in("/dev/shm").unwrap().keep());
    }
    dirs.push(tempfile::tempdir_in("/var/tmp").unwrap().keep());
    if let Some(b) = btrfs_dir() {
        dirs.push(btrfs_subvol(&b, &format!("rt-{}", std::process::id())));
    }
    let files: Vec<fs::File> = dirs
        .iter()
        .map(|d| {
            let p = d.join("rt");
            fs::write(&p, "x").unwrap();
            fs::File::open(&p).unwrap()
        })
        .collect();
    let cal = h.maps.calibrate().unwrap();
    for f in &files {
        let user = h.maps.object_key(f).unwrap().expect("userspace key");
        let kernel = cal
            .iter()
            .find(|r| r.fd == f.as_raw_fd() as u32)
            .and_then(|r| r.key)
            .expect("kernel key");
        assert_eq!(user, kernel, "one derivation in kernel and userspace");
        let md = f.metadata().unwrap();
        let rec = cal.iter().find(|r| r.fd == f.as_raw_fd() as u32).unwrap();
        assert_eq!(
            rec.ctime_ns,
            md.ctime() * 1_000_000_000 + md.ctime_nsec(),
            "kernel ctime equals statx"
        );
        assert_eq!(rec.size, md.size());
    }
}

// ── Tiers and KC-1 ──────────────────────────────────────────────────────────

#[test]
#[ignore = "root only: BPF; run in the rootful container (with and without lsm=bpf)"]
fn tier_reported_with_and_without_lsm_bpf() {
    let report = probe::run_probes();
    let disable = std::env::var("PRXSD_TEST_DISABLE_FMOD_RET").is_ok_and(|v| v == "1");
    let d = taint::decide_tier(&report, disable);
    let lsm = fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    let bpf_lsm = lsm.trim().split(',').any(|l| l == "bpf");
    eprintln!("lsm={} report={report:?} decision={d:?}", lsm.trim());
    if bpf_lsm {
        assert_eq!((d.tier, d.refusal), (Tier::Tier1, Some(Refusal::Lsm)));
    } else if report.fmod_ret && !disable {
        assert_eq!((d.tier, d.refusal), (Tier::Tier1, Some(Refusal::FmodRet)));
    } else {
        assert_eq!(d.tier, Tier::Tier2);
    }
    assert!(report.btf && report.trampolines && report.fanotify_perm);
    assert!(
        report.sb_shutdown,
        "generic_shutdown_super is traceable (design 1.2, G4)"
    );
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn no_superblock_teardown_hook_refuses_start() {
    // F2 (Lead decision 2026-12-09): without fentry/generic_shutdown_super a
    // stale fs_index entry could match old trust in either tier, so no tier is
    // reported and the taint programs refuse to start, before pinning anything.
    let _serial = SERIAL.lock();
    let scope = Scope::new();
    let report = probe::run_probes();
    let d = taint::decide_tier(
        &taint::ProbeReport {
            sb_shutdown: false,
            ..report
        },
        false,
    );
    assert_eq!(
        (d.tier, d.refusal, d.off_reason),
        (Tier::Off, None, Some(taint::OffReason::NoSuperblockTeardown))
    );
    let mut opts = TaintOptions::from_decision(&decision());
    opts.pin_dir = PathBuf::from(format!(
        "/sys/fs/bpf/prx-sd-test-{}-{}/v{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed),
        prx_sd_realtime::ebpf::loader::LAYOUT_VERSION
    ));
    opts.scope_cgroup = Some(scope.dir.clone());
    opts.hide_sb_shutdown = true;
    let err = TaintRuntime::start(&opts)
        .err()
        .expect("start refused without the teardown hook");
    assert!(format!("{err:#}").contains("generic_shutdown_super"), "{err:#}");
    assert!(!opts.pin_dir.parent().unwrap().exists(), "nothing was pinned");
}

#[test]
#[ignore = "root only: BPF; run in the rootful container (without lsm=bpf)"]
fn kc1_fmod_ret_refuses_without_bpf_lsm() {
    let _g = SERIAL.lock();
    let lsm = fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    eprintln!("active LSMs: {}", lsm.trim());
    let dir = tempfile::tempdir_in(base_dir()).unwrap();
    let file = dir.path().join("kc1");
    fs::write(&file, "x").unwrap();
    let mut sleeper = Command::new(which("sleep")).arg("30").spawn().unwrap();
    let spid = sleeper.id() as libc::pid_t;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let mut failures = Vec::new();

    for hook in Kc1Hook::ALL {
        let outcome = match hook {
            Kc1Hook::FileOpen => probe::kc1_check(hook, ECANCELED, || errno_of(&fs::File::open(&file))),
            Kc1Hook::PathUnlink => probe::kc1_check(hook, ECANCELED, || errno_of(&fs::remove_file(&file))),
            Kc1Hook::PtraceAccessCheck => probe::kc1_check(hook, ECANCELED, || {
                // SAFETY: PTRACE_ATTACH to our own child; detached at once if it succeeds.
                let rc = unsafe { libc::ptrace(libc::PTRACE_ATTACH, spid, 0, 0) };
                let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if rc == 0 {
                    // SAFETY: as above.
                    unsafe { libc::ptrace(libc::PTRACE_DETACH, spid, 0, 0) };
                    0
                } else {
                    e
                }
            }),
            Kc1Hook::TaskKill => probe::kc1_check(hook, ECANCELED, || {
                // SAFETY: signal 0 only checks permission.
                let rc = unsafe { libc::kill(spid, 0) };
                if rc == 0 {
                    0
                } else {
                    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
                }
            }),
            Kc1Hook::KernelReadFile => probe::kc1_check(hook, ECANCELED, || {
                let f = fs::File::open(&file).unwrap();
                let empty = CString::new("").unwrap();
                // SAFETY: finit_module on a descriptor of an inert text file; refused before parsing.
                let rc = unsafe { libc::syscall(libc::SYS_finit_module, f.as_raw_fd(), empty.as_ptr(), 0) };
                if rc == 0 {
                    0
                } else {
                    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
                }
            }),
            Kc1Hook::Bpf => probe::kc1_check(hook, ECANCELED, || {
                // SAFETY: bpf(BPF_MAP_CREATE) through libbpf with no name and no options; the
                // descriptor is closed at once when the call succeeds.
                let fd = unsafe {
                    libbpf_rs::libbpf_sys::bpf_map_create(
                        libbpf_rs::libbpf_sys::BPF_MAP_TYPE_ARRAY,
                        std::ptr::null(),
                        4,
                        4,
                        1,
                        std::ptr::null(),
                    )
                };
                if fd >= 0 {
                    // SAFETY: the descriptor was just returned and is owned here.
                    drop(unsafe { OwnedFd::from_raw_fd(fd) });
                    0
                } else {
                    -fd
                }
            }),
            Kc1Hook::LockedDown => probe::kc1_check(hook, ECANCELED, || {
                i32::from(probe::load_read_kernel_program().is_err())
            }),
            Kc1Hook::SocketConnect => {
                probe::kc1_check(hook, ECANCELED, || errno_of(&std::net::TcpStream::connect(addr)))
            }
        };
        match outcome {
            Ok(o) => {
                let refused = match hook {
                    Kc1Hook::LockedDown => o.refused == 1,
                    _ => o.refused == ECANCELED,
                };
                eprintln!("KC-1 {hook:?}: result {} hits {}", o.refused, o.hits);
                if !refused || o.hits == 0 {
                    failures.push(format!("{hook:?}: not refused (result {}, hits {})", o.refused, o.hits));
                }
            }
            Err(e) => failures.push(format!("{hook:?}: program did not load or attach: {e:#}")),
        }
        if !file.exists() {
            fs::write(&file, "x").unwrap();
        }
    }
    // After the checks nothing is refused any more.
    assert!(probe::load_read_kernel_program().is_ok());
    let _ = sleeper.kill();
    let _ = sleeper.wait();
    assert!(failures.is_empty(), "KC-1 fails on this kernel: {failures:#?}");
}

// ── Per-tree cgroups (design 1.10, Lead audit decision 1) ───────────────────

/// In a container with a private cgroup namespace the root cgroup holds the
/// container's processes, which blocks enabling controllers; move them to a
/// leaf first, as container init scripts do.
fn prepare_cgroup_root() {
    let root = Path::new(DEFAULT_CGROUP_ROOT);
    let procs = fs::read_to_string(root.join("cgroup.procs")).unwrap_or_default();
    let in_container = Path::new("/run/.containerenv").exists() || Path::new("/.dockerenv").exists();
    if procs.trim().is_empty() || !in_container {
        return;
    }
    let init = root.join("prxsd-test-init");
    let _ = fs::create_dir(&init);
    for pid in procs.split_whitespace() {
        let _ = fs::OpenOptions::new()
            .write(true)
            .open(init.join("cgroup.procs"))
            .and_then(|mut f| f.write_all(pid.as_bytes()));
    }
}

fn wait_cgroup(pid: u32, pred: impl Fn(&str) -> bool) -> String {
    let deadline = Instant::now() + WAIT;
    loop {
        let cg = proc_cgroup(pid);
        if pred(&cg) || Instant::now() > deadline {
            return cg;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn is_tree_cgroup(cg: &str, tree_id: u64) -> bool {
    cg.ends_with(&format!("/t{tree_id:016x}")) || cg.ends_with(&format!("/sd-tree-{tree_id:016x}"))
}

#[test]
#[ignore = "root only: BPF and cgroupfs; run in the rootful container"]
fn untrusted_exec_lands_in_untrusted_cgroup() {
    let mut h = H::new();
    let svc = h.service();
    let u = h.copy_exe(&h.sleep.clone(), "cg-untrusted");
    let pid = h.spawn(Command::new(&u).arg("30"));
    let e = h.wait_governed(pid);
    let cg = wait_cgroup(pid, |c| is_tree_cgroup(c, e.tree_id));
    assert!(is_tree_cgroup(&cg, e.tree_id), "placed in its tree cgroup: {cg}");
    assert!(
        cg.starts_with(&h.scope.rel),
        "the tree cgroup is inside the test scope: {cg}"
    );
    let id = fs::metadata(Path::new(DEFAULT_CGROUP_ROOT).join(cg.trim_start_matches('/')))
        .unwrap()
        .ino();
    let deadline = Instant::now() + WAIT;
    while h.maps.tree_cgroup(e.tree_id).unwrap().is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        h.maps.tree_cgroup(e.tree_id).unwrap(),
        Some(id),
        "tree_cgroup records the cgroup"
    );
    drop(svc);
}

#[test]
#[ignore = "root only: cgroupfs; run in the rootful container"]
fn cgroup_placement_inside_leaf_and_fallback() {
    let _g = SERIAL.lock();
    let scope = Scope::new();
    let layout = CgroupLayout::system().with_slice_base(&scope.rel);
    let placer = scope.placer(PlacementMode::Leaf);
    let leaf = scope.dir.join("leaf");
    fs::create_dir_all(&leaf).unwrap();
    let mut a = Command::new(which("sleep")).arg("30").spawn().unwrap();
    fs::write(leaf.join("cgroup.procs"), a.id().to_string()).unwrap();
    let p = placer.place(0xa1, 0, a.id(), &[Member::pid(a.id())]).unwrap();
    assert!(!p.fell_back);
    assert_eq!(p.path, leaf.join(format!("sd-tree-{:016x}", 0xa1)));
    assert!(proc_cgroup(a.id()).ends_with(&format!("sd-tree-{:016x}", 0xa1)));

    // A leaf that refuses children (cgroup.max.descendants = 0): the tree goes to the slice.
    let leaf2 = scope.dir.join("full");
    fs::create_dir_all(&leaf2).unwrap();
    fs::write(leaf2.join("cgroup.max.descendants"), "0").unwrap();
    let mut b = Command::new(which("sleep")).arg("30").spawn().unwrap();
    fs::write(leaf2.join("cgroup.procs"), b.id().to_string()).unwrap();
    let q = placer.place(0xa2, 0, b.id(), &[Member::pid(b.id())]).unwrap();
    assert!(q.fell_back);
    assert_eq!(q.path, layout.slice_tree_dir(0, 0xa2));
    assert!(proc_cgroup(b.id()).ends_with(&format!("t{:016x}", 0xa2)));

    for c in [&mut a, &mut b] {
        let _ = c.kill();
        let _ = c.wait();
    }
    std::thread::sleep(Duration::from_millis(100));
    let _ = placer.remove(&p.path);
    let _ = placer.remove(&q.path);
}

#[test]
#[ignore = "root only: cgroupfs; run in the rootful container"]
fn tree_cgroup_inherits_user_pids_max() {
    let _g = SERIAL.lock();
    let scope = Scope::new();
    let layout = CgroupLayout::system().with_slice_base(&scope.rel);
    let uid = 4242;
    let us = layout.user_slice(uid);
    fs::create_dir_all(&us).unwrap();
    let parent = us.parent().unwrap().to_path_buf();
    for level in [layout.root(), parent.as_path()] {
        let _ = fs::write(level.join("cgroup.subtree_control"), "+pids");
    }
    fs::write(us.join("pids.max"), "777").unwrap();
    let placer = scope.placer(PlacementMode::Slice);
    let mut c = Command::new(which("sleep")).arg("30").spawn().unwrap();
    let p = placer.place(0xb1, uid, c.id(), &[Member::pid(c.id())]).unwrap();
    let got = fs::read_to_string(layout.user_dir(uid).join("pids.max")).unwrap();
    assert_eq!(got.trim(), "777", "u<uid> copies the user slice's pids.max");
    let _ = c.kill();
    let _ = c.wait();
    std::thread::sleep(Duration::from_millis(100));
    let _ = placer.remove(&p.path);
    let _ = fs::remove_dir(&us);
}

#[test]
#[ignore = "root only: BPF and cgroupfs; run in the rootful container"]
fn governed_cannot_leave_tree_cgroup() {
    let h = H::new();
    let svc = h.service();
    let runner_procs = h.scope.runner().join("cgroup.procs");
    let root_procs = runner_procs.to_str().unwrap();
    // Tier 2: an unprivileged governed tree cannot write outside the root-owned slice.
    // Tier 1: even governed root is refused every cgroup control-file write-open.
    let uid = if h.tier1() { "0" } else { "65534" };
    let ucopy = h.untrusted_exe();
    let mut helper = h.helper(&ucopy, "cgwrite_as", &[uid, root_procs]);
    let pid: u32 = helper.expect("READY ").parse().unwrap();
    let e = h.wait_governed(pid);
    let placed = wait_cgroup(pid, |c| is_tree_cgroup(c, e.tree_id));
    assert!(is_tree_cgroup(&placed, e.tree_id), "placed first: {placed}");
    // The tree's own cgroup.procs is refused as well in tier 1 (R2-3).
    helper.go();
    let r = helper.expect("CGWRITE ");
    let errno: i32 = r.split_whitespace().next().unwrap().parse().unwrap();
    if h.tier1() {
        assert_eq!(errno, EPERM, "tier 1 refuses the write-open");
    } else {
        assert!(errno == EACCES || errno == EPERM, "tier 2: no permission ({errno})");
    }
    assert_eq!(proc_cgroup(pid), placed, "still in the tree cgroup");
    drop(svc);
}

#[test]
#[ignore = "root only: BPF and cgroupfs; run in the rootful container (tier 1)"]
fn clone_into_cgroup_refused_for_governed_t1() {
    let h = H::new();
    if !h.tier1() {
        eprintln!("skipped: tier 1 only (this kernel runs {:?})", h.decision.tier);
        return;
    }
    let runner = h.scope.runner();
    let target = runner.to_str().unwrap();
    let ucopy = h.untrusted_exe();
    let helper = h.helper(&ucopy, "clone_into_cgroup", &[target]);
    let r: i32 = helper.expect("CLONE3 ").parse().unwrap();
    assert_eq!(r, EPERM, "task_alloc refuses CLONE_INTO_CGROUP for a governed process");
    // The same call from a trusted, ungoverned helper is not refused by B0.
    let trusted = h.helper(&H::exe(), "clone_into_cgroup", &[target]);
    let r: i32 = trusted.expect("CLONE3 ").parse().unwrap();
    assert_ne!(r, EPERM);
}

#[test]
#[ignore = "root only: BPF and cgroupfs; run in the rootful container"]
fn pending_never_binding_tree_placed_after_one_second() {
    // S3-1: a process governed only through PT_INTERP_PENDING is placed 1 s
    // after it becomes pending if the operand never binds. B0-L2E sets the
    // flag from the interpreter grammar; here the service sets it.
    let mut h = H::new();
    let svc = h.service();
    let sleep = h.sleep.clone();
    let pid = h.spawn(Command::new(&sleep).arg("30"));
    h.assert_not_governed(pid);
    let before = proc_cgroup(pid);
    let set = h.maps.or_flags(pid, None, PT_INTERP_PENDING).unwrap();
    let start = Instant::now();
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(proc_cgroup(pid), before, "not placed while the delay runs");
    let cg = wait_cgroup(pid, |c| is_tree_cgroup(c, set.tree_id));
    assert!(is_tree_cgroup(&cg, set.tree_id), "placed after the delay: {cg}");
    assert!(
        start.elapsed() < Duration::from_millis(2600),
        "within the delay plus one sweep"
    );
    drop(svc);
}

// ── Fix round 2: audit M1 to M10, S1 to S11 and revision 6.1 (G1 to G4) ─────

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn test_build_refuses_attach_without_scope_filter() {
    let _g = SERIAL.lock();
    let mut opts = TaintOptions::from_decision(&decision());
    opts.pin_dir = PathBuf::from(format!("/sys/fs/bpf/prx-sd-test-noscope-{}/v2", std::process::id()));
    opts.scope_cgroup = None;
    let err = TaintRuntime::start(&opts)
        .err()
        .expect("a test build refuses to attach");
    assert!(format!("{err:#}").contains("test scope"), "{err:#}");
    assert!(!opts.pin_dir.exists(), "nothing was pinned");
}

#[test]
#[ignore = "root only: BPF and cgroupfs; run in the rootful container"]
fn scope_filter_ignores_processes_outside_test_cgroup() {
    let mut h = H::new();
    let svc = h.service();
    let outside = Path::new(DEFAULT_CGROUP_ROOT).join(format!("prxsd-b0-{}-outside", std::process::id()));
    fs::create_dir_all(&outside).unwrap();
    let procs = CString::new(outside.join("cgroup.procs").as_os_str().as_encoded_bytes()).unwrap();
    let u = h.copy_exe(&h.sleep.clone(), "outside-untrusted");
    let mut cmd = Command::new(&u);
    cmd.arg("30");
    // SAFETY: between fork and exec the child only opens, writes and closes with a prepared path.
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(&mut cmd, move || {
            let fd = libc::open(procs.as_ptr(), libc::O_WRONLY);
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let rc = libc::write(fd, b"0".as_ptr().cast(), 1);
            libc::close(fd);
            if rc != 1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut out = cmd.stdin(Stdio::null()).spawn().unwrap();
    let opid = out.id();
    // The same untrusted file run inside the scope is governed (control).
    let inside = h.spawn(Command::new(&u).arg("30"));
    h.wait_governed(inside);
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(h.entry(opid), None, "no entry for a process outside the scope");
    assert!(
        !h.maps.members().unwrap().iter().any(|r| r.tgid == opid),
        "the iterator never reports it"
    );
    assert!(
        proc_cgroup(opid).ends_with(&format!("prxsd-b0-{}-outside", std::process::id())),
        "the service never moved it"
    );
    let _ = out.kill();
    let _ = out.wait();
    drop(svc);
    remove_cgroup_tree(&outside);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn fallback_or_flags_keeps_kernel_taint() {
    // Audit M2 and M3: the service's flag change is an atomic OR in the kernel,
    // and the fallback key keeps the kernel's exact start time.
    let mut h = fallback_h();
    let u = h.copy_exe(&h.sleep.clone(), "fb-or");
    let pid = h.spawn(Command::new(&u).arg("30"));
    let before = h.wait_governed(pid);
    let raw = h.maps.lookup_fb(pid).unwrap().expect("fallback entry");
    let out = h.maps.or_flags(pid, Some(raw.start_boottime), PT_HIJACKED).unwrap();
    assert_eq!(out.tree_id, before.tree_id);
    let after = h.maps.lookup_fb(pid).unwrap().expect("fallback entry");
    assert_ne!(after.trust.flags & PT_UNTRUSTED, 0, "the kernel's taint is kept");
    assert_ne!(after.trust.flags & PT_HIJACKED, 0);
    assert_eq!(
        after.start_boottime, raw.start_boottime,
        "exact start time, no tick conversion"
    );
    // A wrong start time is refused (pid reuse).
    assert!(h.maps.or_flags(pid, Some(raw.start_boottime + 1), PT_HIJACKED).is_err());
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn orphan_killed_before_it_runs_hooked_code() {
    // M15, audit M6 and S2: with the fallback hash physically full, a governed
    // process's child gets no entry, is recorded as an orphan and is killed at
    // its first hooked operation (here its first write).
    const CAP: u32 = 64;
    let h = H::with(|o| {
        o.task_storage = false;
        o.fallback_capacity = Some(CAP);
    });
    let ucopy = h.untrusted_exe();
    let mut helper = h.helper(&ucopy, "orphan_fork", &[]);
    let pid: u32 = helper.expect("READY ").parse().unwrap();
    h.wait_governed(pid);
    let filler = ProcTrustFb {
        trust: ProcTrust::default(),
        start_boottime: 1,
    };
    for i in 0..CAP {
        if h.maps.update_fb(0x3fff_0000 + i, &filler).is_err() {
            break;
        }
    }
    let closed_before = h.maps.counter(taint::CNT_FAIL_CLOSED).unwrap();
    helper.go();
    let _child: u32 = helper.expect("CHILD ").parse().unwrap();
    let status: i32 = helper.expect("CHILDSTATUS ").parse().unwrap();
    assert!(
        libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGKILL,
        "the orphan was killed (status {status:#x})"
    );
    assert!(h.maps.counter(taint::CNT_FAIL_CLOSED).unwrap() > closed_before);
    let deadline = Instant::now() + Duration::from_millis(300);
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        if let Ok(l) = helper.lines.recv_timeout(left) {
            assert!(!l.contains("ORPHAN_ALIVE"), "the orphan ran hooked code");
        }
    }
}

#[test]
#[ignore = "root only: BPF and cgroupfs; run in the rootful container (tier 1)"]
fn clone_thread_into_cgroup_refused_for_governed_t1() {
    let h = H::new();
    if !h.tier1() {
        eprintln!("skipped: tier 1 only (this kernel runs {:?})", h.decision.tier);
        return;
    }
    let other = h.scope.dir.join("other");
    fs::create_dir_all(&other).unwrap();
    let ucopy = h.untrusted_exe();
    let helper = h.helper(&ucopy, "clone_thread_into_cgroup", &[other.to_str().unwrap()]);
    let r: i32 = helper.expect("CLONE3 ").parse().unwrap();
    assert_eq!(
        r, EPERM,
        "CLONE_THREAD does not bypass the CLONE_INTO_CGROUP refusal (audit S3)"
    );
}

#[test]
#[ignore = "root only: BPF and cgroupfs; run in the rootful container (tier 1)"]
fn inherited_cgroup_fd_write_refused_t1() {
    // Audit S3: a cgroupfs descriptor opened before the process was governed
    // cannot be used to leave the tree.
    let h = H::new();
    if !h.tier1() {
        eprintln!("skipped: tier 1 only (this kernel runs {:?})", h.decision.tier);
        return;
    }
    let procs = h.scope.runner().join("cgroup.procs");
    let mut helper = h.helper(&H::exe(), "cgwrite_fd", &[procs.to_str().unwrap()]);
    let pid: u32 = helper.expect("READY ").parse().unwrap();
    h.assert_not_governed(pid);
    h.maps.or_flags(pid, None, PT_HIJACKED).unwrap();
    helper.go();
    assert_eq!(helper.expect("CGWRITE "), EPERM.to_string());
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn stale_write_gen_entry_untrusted_at_exec() {
    // G1: a writer that opened before the hash and closes after the insert
    // moves the write generation at its final release; the entry no longer counts.
    let mut h = H::new();
    let p = h.copy_exe(&h.sleep.clone(), "wgen-stale");
    let writer = fs::OpenOptions::new().write(true).open(&p).unwrap();
    // The indexer refuses an insert while a writer is open (S20, R3-M1); an
    // entry loaded from persistent trust is not checked that way, so plant it.
    let key = h.maps.object_key(&fs::File::open(&p).unwrap()).unwrap().expect("keyed");
    h.assert_indexer_refuses_open_writer(&p, &key);
    assert_eq!(h.plant_trusted(&p, 0), key);
    let recorded = h.maps.trusted(&key).unwrap().expect("entry inserted").wgen;
    drop(writer); // no byte written: ctime and size stay, only the generation moves
    assert_ne!(
        h.maps.write_gen_of(&key).unwrap(),
        recorded,
        "final release moved the generation"
    );
    assert!(h.maps.trusted(&key).unwrap().is_some(), "the entry is still there");
    assert!(!h.kernel_trusted(&p), "but the kernel lookup answers untrusted");
    let pid = h.spawn(Command::new(&p).arg("30"));
    h.wait_governed(pid);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn exec_while_writer_open_untrusted() {
    let h = H::new();
    let p = h.copy_exe(&h.sleep.clone(), "wgen-writer-open");
    let key = h.trust(&p, 0);
    assert!(h.kernel_trusted(&p), "control: trusted with no writer");
    let writer = fs::OpenOptions::new().write(true).open(&p).unwrap();
    assert!(h.maps.trusted(&key).unwrap().is_none(), "the write-open ended trust");
    h.assert_indexer_refuses_open_writer(&p, &key);
    // Re-inserted while the writer holds it open, at the current generation: the
    // indexer refuses that (above), so the entry is planted to reach the
    // kernel's own i_writecount check at lookup.
    assert_eq!(h.plant_trusted(&p, 0), key);
    assert_eq!(
        h.maps.trusted(&key).unwrap().expect("planted").wgen,
        h.maps.write_gen_of(&key).unwrap(),
        "the generation matches: only the open writer can make it untrusted"
    );
    let f = fs::File::open(&p).unwrap();
    assert!(h.maps.writers_open(&f).unwrap(), "the kernel sees the writer");
    assert!(!h.kernel_trusted(&p), "i_writecount > 0: untrusted at lookup");
    drop(writer);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn write_gen_table_full_raises_floor_t2() {
    // G1, last resort: when a trusted object needs a write-generation entry and
    // the table is full, the floor rises and every entry recorded below it reads
    // untrusted (fails closed). Only trusted or reserved objects take entries
    // (audit round 2, R2-M1), so this needs a full trusted set.
    let mut h = H::with(|o| o.wgen_capacity = Some(16));
    let x = h.copy_exe(&h.sleep.clone(), "wgen-floor");
    let key = h.trust(&x, 0);
    let recorded = h.maps.trusted(&key).unwrap().expect("trusted").wgen;
    assert!(h.kernel_trusted(&x));
    // Fill the table with reservations of trusted objects until it refuses.
    let mut refused = false;
    for i in 0..64 {
        let f = h.path(&format!("t-{i}"));
        fs::write(&f, b"x").unwrap();
        let file = fs::File::open(&f).unwrap();
        let Ok(snap) = h.maps.write_snapshot(&file) else {
            refused = true;
            break;
        };
        h.maps.trust_file(&file, &snap, TrustClass::Learned, 0, 0).unwrap();
    }
    assert!(
        refused,
        "a full table refuses new reservations: the object is not trusted"
    );
    assert_eq!(
        h.maps.wgen_state().unwrap().floor,
        0,
        "reservations never raise the floor"
    );
    // A trusted entry without a reservation (as loaded from persistent trust):
    // its first write needs an entry the full table cannot give.
    let y = h.path("persisted");
    fs::write(&y, b"y").unwrap();
    let ykey = h.maps.object_key(&fs::File::open(&y).unwrap()).unwrap().unwrap();
    let md = fs::metadata(&y).unwrap();
    h.maps
        .insert_trusted(
            &ykey,
            &taint::TrustedVal {
                ctime_ns: md.ctime() * 1_000_000_000 + md.ctime_nsec(),
                size: md.size(),
                id_bits: 0,
                uid: 0,
                class: TrustClass::Learned,
                wgen: 0,
            },
        )
        .unwrap();
    drop(fs::OpenOptions::new().write(true).open(&y).unwrap());
    let st = h.maps.wgen_state().unwrap();
    assert!(st.floor > recorded, "the floor rose above the entry ({st:?})");
    assert!(!h.kernel_trusted(&x), "an entry below the floor reads untrusted");
    let pid = h.spawn(Command::new(&x).arg("30"));
    h.wait_governed(pid);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn untrusted_write_load_leaves_trust_intact() {
    // Audit round 2, R2-M1: a build, a clone or a package install writes many
    // untrusted files; none of them takes a write-generation entry, so even a
    // tiny table never fills, the floor stays at 0 and trust stays intact.
    let mut h = H::with(|o| o.wgen_capacity = Some(32));
    let x = h.copy_exe(&h.sleep.clone(), "wgen-load");
    h.trust(&x, 0);
    let before = h.maps.wgen_state().unwrap();
    let dir = h.path("load");
    fs::create_dir_all(&dir).unwrap();
    for i in 0..5000 {
        let p = dir.join(format!("f{i}"));
        fs::write(&p, b"build output").unwrap();
        fs::OpenOptions::new()
            .append(true)
            .open(&p)
            .unwrap()
            .write_all(b"!")
            .unwrap();
        fs::OpenOptions::new().write(true).open(&p).unwrap().set_len(1).unwrap();
    }
    let after = h.maps.wgen_state().unwrap();
    assert_eq!(after.floor, 0, "the floor never rose");
    assert_eq!(after.counter, before.counter, "no generation moved for untrusted files");
    assert!(h.kernel_trusted(&x), "trust is intact");
    let pid = h.spawn(Command::new(&x).arg("30"));
    h.assert_not_governed(pid);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn write_racing_reservation_is_caught() {
    // R2-M1: the indexer reserves the entry before hashing, so a write between
    // the reservation and the insert moves it although the object was untrusted.
    let h = H::new();
    let p = h.copy_exe(&h.sleep.clone(), "wgen-race");
    let f = fs::File::open(&p).unwrap();
    let snap = h.maps.write_snapshot(&f).unwrap();
    assert!(h.maps.trusted(&snap.key).unwrap().is_none(), "untrusted so far");
    drop(fs::OpenOptions::new().write(true).open(&p).unwrap()); // the racing writer
    assert_ne!(
        h.maps.write_gen_of(&snap.key).unwrap(),
        snap.wgen,
        "the reserved entry moved"
    );
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn write_after_hash_before_insert_never_trusted() {
    // Audit round 3, R3-M1: the snapshot is taken before the hash; a write that
    // lands after the hash and before the insert must not be recorded as trusted,
    // whether it rewrites bytes in place (same size; the ctime may not move
    // within one timestamp tick, the generation does) or changes the size.
    let h = H::new();
    for (name, rewrite) in [("same-size", false), ("grown", true)] {
        let p = h.copy_exe(&h.sleep.clone(), &format!("r3-{name}"));
        let f = fs::File::open(&p).unwrap();
        let snap = h.maps.write_snapshot(&f).unwrap();
        let mut hashed = Vec::new();
        (&f).read_to_end(&mut hashed).unwrap(); // the hash reads the content
        {
            let mut w = fs::OpenOptions::new().write(true).open(&p).unwrap();
            if rewrite {
                w.write_all(b"#!/bin/sh\nexit 0\n").unwrap();
                w.set_len(64).unwrap();
            } else {
                w.write_all(&hashed[..16]).unwrap(); // same bytes, same size
            }
        }
        let err = h
            .maps
            .trust_file(&f, &snap, TrustClass::Learned, 0, TRUST_ANY_UID)
            .expect_err("a write after the hash refuses the insert");
        assert!(format!("{err:#}").contains("not trusted"), "{err:#}");
        assert!(h.maps.trusted(&snap.key).unwrap().is_none(), "{name}: no entry left");
        assert!(!h.kernel_trusted(&p), "{name}: untrusted");
    }
    // A writer still open at the insert refuses it too.
    let p = h.copy_exe(&h.sleep.clone(), "r3-open-writer");
    let f = fs::File::open(&p).unwrap();
    let snap = h.maps.write_snapshot(&f).unwrap();
    let writer = fs::OpenOptions::new().write(true).open(&p).unwrap();
    // The open moved the generation as well; either check refuses.
    assert!(
        h.maps
            .trust_file(&f, &snap, TrustClass::Learned, 0, TRUST_ANY_UID)
            .is_err()
    );
    assert!(h.maps.trusted(&snap.key).unwrap().is_none());
    drop(writer);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn unused_reservation_released() {
    // Round 3 should-fix: the indexer deletes the reservation of an object it
    // hashed but did not trust; a trusted object's entry is never deleted.
    let h = H::new();
    let p = h.copy_exe(&h.sleep.clone(), "r3-unused");
    let f = fs::File::open(&p).unwrap();
    let snap = h.maps.write_snapshot(&f).unwrap();
    drop(fs::OpenOptions::new().write(true).open(&p).unwrap());
    assert_ne!(
        h.maps.write_gen_of(&snap.key).unwrap(),
        0,
        "the reservation exists and moved"
    );
    assert!(h.maps.release_reservation(&snap).unwrap());
    assert_eq!(h.maps.write_gen_of(&snap.key).unwrap(), 0, "deleted");
    assert!(!h.maps.release_reservation(&snap).unwrap(), "nothing left to delete");
    let t = h.copy_exe(&h.sleep.clone(), "r3-trusted");
    h.trust(&t, 0);
    let tf = fs::File::open(&t).unwrap();
    let tsnap = h.maps.write_snapshot(&tf).unwrap();
    assert!(
        !h.maps.release_reservation(&tsnap).unwrap(),
        "a trusted object keeps its entry"
    );
    assert!(h.kernel_trusted(&t));
}

fn mount_fs(src: &str, target: &Path, fstype: &str, data: Option<&str>) -> std::io::Result<()> {
    fs::create_dir_all(target)?;
    let s = CString::new(src).unwrap();
    let t = CString::new(target.as_os_str().as_encoded_bytes()).unwrap();
    let f = CString::new(fstype).unwrap();
    let d = data.map(|d| CString::new(d).unwrap());
    // SAFETY: valid NUL-terminated strings that outlive the call.
    let rc = unsafe {
        libc::mount(
            s.as_ptr(),
            t.as_ptr(),
            f.as_ptr(),
            0,
            d.as_ref().map_or(std::ptr::null(), |d| d.as_ptr().cast()),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn umount(target: &Path) {
    let t = CString::new(target.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: a valid path.
    let rc = unsafe { libc::umount2(t.as_ptr(), 0) };
    assert_eq!(
        rc,
        0,
        "umount {}: {}",
        target.display(),
        std::io::Error::last_os_error()
    );
}

/// The kernel encoding of a path's `st_dev`.
fn kdev_of(path: &Path) -> u32 {
    let (major, minor) = taint::dev_major_minor(fs::metadata(path).unwrap().dev());
    taint::kernel_dev(major, minor)
}

#[test]
#[ignore = "root only: BPF and mount; run in the rootful container"]
fn fs_number_never_reused_across_restart() {
    // Audit M8, G4: a torn-down superblock's number is retired at once, its
    // entries are purged, and a restarted service never hands the number out again.
    let mut h = H::new();
    let mnt = h.path("tmpfs-a");
    mount_fs("tmpfs", &mnt, "tmpfs", Some("size=16m")).unwrap();
    h.maps.refresh_fs_table().unwrap();
    let kdev = kdev_of(&mnt);
    let first = h.maps.fs_entry(kdev).unwrap().expect("tmpfs in fs_index").fs;
    let f = mnt.join("x");
    fs::copy(&h.sleep, &f).unwrap();
    let old_key = h.trust(&f, 0);
    assert_eq!(old_key.fs, first);
    umount(&mnt);
    assert_eq!(h.maps.fs_entry(kdev).unwrap(), None, "deleted at superblock teardown");

    h.restart();
    assert_eq!(h.rt.generation(), 2, "the restart replaced generation 1");
    assert!(!h.rt.pin_dir().join("links/g1").exists(), "the old links are gone");

    mount_fs("tmpfs", &mnt, "tmpfs", Some("size=16m")).unwrap();
    h.maps.refresh_fs_table().unwrap();
    let again = h
        .maps
        .fs_entry(kdev_of(&mnt))
        .unwrap()
        .expect("new superblock keyed")
        .fs;
    assert!(again > first, "a new number ({again}), never the retired {first}");
    let (retired, _) = h.maps.purge_retired().unwrap();
    assert!(retired.contains(&first));
    assert!(
        h.maps.trusted(&old_key).unwrap().is_none(),
        "entries under the retired number purged"
    );
    umount(&mnt);
}

/// `losetup` and `mkfs.ext4`, or a skip (a failure with `PRXSD_TEST_REQUIRE_LOOP=1`).
fn loop_tools() -> Option<(PathBuf, PathBuf)> {
    let tools = which_opt("losetup").zip(which_opt("mkfs.ext4"));
    if tools.is_none() {
        assert!(
            !std::env::var("PRXSD_TEST_REQUIRE_LOOP").is_ok_and(|v| v == "1"),
            "losetup and mkfs.ext4 are required on this lane"
        );
        eprintln!("skipped: losetup or mkfs.ext4 missing");
    }
    tools
}

/// A loop device over a fresh 16 MiB ext4 image owned by `uid`.
struct LoopFs {
    dev: String,
    losetup: PathBuf,
}

impl LoopFs {
    fn new(image: &Path, uid: u32, losetup: &Path, mkfs: &Path) -> Self {
        let f = fs::File::create(image).unwrap();
        f.set_len(16 << 20).unwrap();
        drop(f);
        let ok = Command::new(mkfs).args(["-q", "-F"]).arg(image).status().unwrap();
        assert!(ok.success(), "mkfs.ext4");
        let c = CString::new(image.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a valid path and plain ids.
        assert_eq!(unsafe { libc::chown(c.as_ptr(), uid, uid) }, 0);
        fs::set_permissions(image, fs::Permissions::from_mode(0o600)).unwrap();
        let out = Command::new(losetup)
            .args(["-f", "--show"])
            .arg(image)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "losetup: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Self {
            dev: String::from_utf8(out.stdout).unwrap().trim().to_owned(),
            losetup: losetup.to_path_buf(),
        }
    }
}

impl Drop for LoopFs {
    fn drop(&mut self) {
        let _ = Command::new(&self.losetup).arg("-d").arg(&self.dev).status();
    }
}

const LOOP_UNVERIFIED: Option<NotrustReason> = Some(NotrustReason::LoopBackedUnverified);

/// Clears `FS_NOTRUST` on the filesystem of `path`: a stand-in for a loop
/// device that a later batch's probe verified as root-attached, for tests
/// whose subject is not the classification (audit M9: every loop-backed
/// filesystem is untrusted until then).
fn clear_notrust(h: &H, path: &Path) {
    let flags = h.maps.fs_entry(kdev_of(path)).unwrap().expect("keyed").flags;
    h.maps
        .set_fs_flags(&fs::File::open(path).unwrap(), flags & !FS_NOTRUST)
        .unwrap();
}

/// A FUSE mount whose daemon never answers: `/dev/fuse` is opened and the
/// mount made, but nothing reads the device, so the kernel's `FUSE_INIT`
/// stays unanswered and every lookup under the mount waits (P010 L0 12.1
/// fact 4). Dropping it aborts the connection (the only device descriptor
/// is closed, which fails every waiting request) and detaches the mount.
struct StalledFuse {
    dir: PathBuf,
    dev: Option<fs::File>,
}

impl StalledFuse {
    /// Mounts over `dir`, or `None` (a skip; a failure with
    /// `PRXSD_TEST_REQUIRE_FUSE=1`).
    fn mount(dir: &Path) -> Option<Self> {
        let required = std::env::var("PRXSD_TEST_REQUIRE_FUSE").is_ok_and(|v| v == "1");
        let dev = match fs::OpenOptions::new().read(true).write(true).open("/dev/fuse") {
            Ok(f) => f,
            Err(e) => {
                assert!(!required, "/dev/fuse: {e}");
                eprintln!("skipped: /dev/fuse: {e}");
                return None;
            }
        };
        let data = format!("fd={},rootmode=40000,user_id=0,group_id=0", dev.as_raw_fd());
        if let Err(e) = mount_fs("prxsd-stall", dir, "fuse", Some(&data)) {
            assert!(!required, "fuse mount: {e}");
            eprintln!("skipped: fuse mount: {e}");
            return None;
        }
        Some(Self {
            dir: dir.to_path_buf(),
            dev: Some(dev),
        })
    }

    /// Aborts the connection: every request waiting on it fails at once.
    fn abort(&mut self) {
        self.dev.take();
    }
}

impl Drop for StalledFuse {
    fn drop(&mut self) {
        self.abort();
        let t = CString::new(self.dir.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a valid path.
        unsafe { libc::umount2(t.as_ptr(), libc::MNT_DETACH) };
    }
}

/// Runs `refresh_fs_table` on another thread and waits at most `bound`; on
/// a timeout `unblock` runs before the thread is joined.
fn refresh_within(h: &H, bound: Duration, unblock: impl FnOnce()) -> Option<Duration> {
    let maps = h.maps.clone();
    let (tx, rx) = mpsc::channel();
    let t0 = Instant::now();
    let t = std::thread::spawn(move || {
        let r = maps.refresh_fs_table().map(|_| ()).map_err(|e| format!("{e:#}"));
        let _ = tx.send(r);
    });
    let got = rx.recv_timeout(bound);
    let took = t0.elapsed();
    if got.is_err() {
        unblock();
    }
    let _ = t.join();
    got.ok().map(|r| {
        r.expect("refresh_fs_table");
        took
    })
}

#[test]
#[ignore = "root only: BPF, loop devices and mount; run in the rootful lane"]
fn remount_same_loop_device_old_key_never_matches() {
    let Some((losetup, mkfs)) = loop_tools() else { return };
    let mut h = H::new();
    let lo = LoopFs::new(&h.path("root.img"), 0, &losetup, &mkfs);
    let mnt = h.path("loop-a");
    mount_fs(&lo.dev, &mnt, "ext4", None).unwrap();
    h.maps.refresh_fs_table().unwrap();
    assert_eq!(
        h.maps.notrust_reason(kdev_of(&mnt)),
        LOOP_UNVERIFIED,
        "a root-owned image is untrusted too (audit M9)"
    );
    let f = mnt.join("x");
    fs::copy(&h.sleep, &f).unwrap();
    fs::set_permissions(&f, fs::Permissions::from_mode(0o755)).unwrap();
    // The subject is the key, not the classification: clear FS_NOTRUST on
    // both superblocks so that only the key decides.
    clear_notrust(&h, &f);
    let old_key = h.trust(&f, 0);
    assert!(h.kernel_trusted(&f), "control: trusted once FS_NOTRUST is cleared");
    umount(&mnt);

    mount_fs(&lo.dev, &mnt, "ext4", None).unwrap();
    h.maps.refresh_fs_table().unwrap();
    assert_eq!(h.maps.notrust_reason(kdev_of(&mnt)), LOOP_UNVERIFIED);
    clear_notrust(&h, &f);
    let new_key = h
        .maps
        .object_key(&fs::File::open(&f).unwrap())
        .unwrap()
        .expect("keyed again");
    assert_eq!(new_key.ino, old_key.ino, "same device, same inode");
    assert_ne!(new_key.fs, old_key.fs, "a new filesystem number for the new superblock");
    assert!(!h.kernel_trusted(&f), "the old key never matches the remounted file");
    let pid = h.spawn(Command::new(&f).arg("30"));
    h.wait_governed(pid);
    let c = h.children.pop();
    if let Some(mut c) = c {
        let _ = c.kill();
        let _ = c.wait();
    }
    umount(&mnt);
}

#[test]
#[ignore = "root only: BPF, loop devices and mount; run in the rootful lane"]
fn user_owned_loop_image_not_trusted() {
    // G3: metadata of a user-owned image can be forged offline.
    let Some((losetup, mkfs)) = loop_tools() else { return };
    let mut h = H::new();
    let lo = LoopFs::new(&h.path("user.img"), 1000, &losetup, &mkfs);
    let mnt = h.path("loop-user");
    mount_fs(&lo.dev, &mnt, "ext4", None).unwrap();
    h.maps.refresh_fs_table().unwrap();
    let entry = h.maps.fs_entry(kdev_of(&mnt)).unwrap().expect("keyed");
    assert_ne!(entry.flags & FS_NOTRUST, 0, "user-owned loop image is FS_NOTRUST");
    assert_eq!(h.maps.notrust_reason(kdev_of(&mnt)), LOOP_UNVERIFIED);
    let f = mnt.join("x");
    fs::copy(&h.sleep, &f).unwrap();
    fs::set_permissions(&f, fs::Permissions::from_mode(0o755)).unwrap();
    h.trust(&f, 0);
    assert!(!h.kernel_trusted(&f));
    let pid = h.spawn(Command::new(&f).arg("30"));
    h.wait_governed(pid);
    if let Some(mut c) = h.children.pop() {
        let _ = c.kill();
        let _ = c.wait();
    }
    umount(&mnt);
}

#[test]
#[ignore = "root only: BPF and mount; run in the rootful lane"]
fn overlay_layer_write_out_of_band_untrusted() {
    // Audit M9: a write to the lower layer changes the overlay file without a
    // write-open of the overlay inode, so overlayfs holds no trust.
    let mut h = H::new();
    let (lower, upper, work, merged) = (h.path("ov-lower"), h.path("ov-upper"), h.path("ov-work"), h.path("ov"));
    for d in [&lower, &upper, &work] {
        fs::create_dir_all(d).unwrap();
    }
    fs::copy(&h.sleep, lower.join("x")).unwrap();
    fs::set_permissions(lower.join("x"), fs::Permissions::from_mode(0o755)).unwrap();
    let opts = format!(
        "lowerdir={},upperdir={},workdir={}",
        lower.display(),
        upper.display(),
        work.display()
    );
    if let Err(e) = mount_fs("overlay", &merged, "overlay", Some(&opts)) {
        assert!(
            !std::env::var("PRXSD_TEST_REQUIRE_OVERLAY").is_ok_and(|v| v == "1"),
            "overlay mount: {e}"
        );
        eprintln!("skipped: overlay mount failed: {e}");
        return;
    }
    h.maps.refresh_fs_table().unwrap();
    let entry = h.maps.fs_entry(kdev_of(&merged)).unwrap().expect("keyed");
    assert_ne!(entry.flags & FS_NOTRUST, 0, "overlayfs is FS_NOTRUST");
    let f = merged.join("x");
    h.trust(&f, 0);
    assert!(!h.kernel_trusted(&f));
    // Out of band: the lower layer changes under the overlay inode.
    fs::OpenOptions::new()
        .append(true)
        .open(lower.join("x"))
        .unwrap()
        .write_all(b"\0")
        .unwrap();
    let pid = h.spawn(Command::new(&f).arg("30"));
    h.wait_governed(pid);
    if let Some(mut c) = h.children.pop() {
        let _ = c.kill();
        let _ = c.wait();
    }
    umount(&merged);
}

#[test]
#[ignore = "root only: BPF and mount; run in the rootful container"]
fn fuse_and_network_fs_never_trusted() {
    // Audit M9: the kernel path of FS_NOTRUST, with a tmpfs marked as FUSE and
    // network filesystems are marked (their classification is unit-tested).
    let mut h = H::new();
    let mnt = h.path("netfs");
    mount_fs("tmpfs", &mnt, "tmpfs", Some("size=16m")).unwrap();
    h.maps.refresh_fs_table().unwrap();
    let f = mnt.join("x");
    fs::copy(&h.sleep, &f).unwrap();
    fs::set_permissions(&f, fs::Permissions::from_mode(0o755)).unwrap();
    h.trust(&f, 0);
    assert!(h.kernel_trusted(&f), "control: trusted on a plain tmpfs");
    h.maps.set_fs_flags(&fs::File::open(&f).unwrap(), FS_NOTRUST).unwrap();
    assert!(!h.kernel_trusted(&f), "FS_NOTRUST: the trusted entry never counts");
    let pid = h.spawn(Command::new(&f).arg("30"));
    h.wait_governed(pid);
    if let Some(mut c) = h.children.pop() {
        let _ = c.kill();
        let _ = c.wait();
    }
    umount(&mnt);
}

/// A copy of this test binary carrying the `AppImage` type-2 magic at
/// `e_ident[8..11]` (bytes the ELF loader ignores), so it runs as before.
fn appimage_copy(h: &H, name: &str) -> PathBuf {
    let p = h.copy_exe(&H::exe(), name);
    let f = fs::OpenOptions::new().write(true).open(&p).unwrap();
    std::os::unix::fs::FileExt::write_all_at(&f, b"AI\x02", 8).unwrap();
    drop(f);
    assert!(taint::is_appimage_runtime(&fs::File::open(&p).unwrap()));
    p
}

/// Waits until `dev` has a mark (`present`) or none; returns the last value.
fn wait_image_mark(h: &H, dev: u32, present: bool) -> Option<taint::ImageMark> {
    let deadline = Instant::now() + WAIT;
    loop {
        let got = h.maps.image_mark(dev).unwrap();
        if got.is_some() == present || Instant::now() > deadline {
            return got;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The mount of a helper in `fuse_mount` mode, or `None` (a skip; a failure
/// with `PRXSD_TEST_REQUIRE_FUSE=1`).
fn helper_mount(helper: &Helper) -> Option<u32> {
    let line = helper.expect("MOUNTED ");
    let (dev, why) = line.split_once(' ').unwrap_or((line.as_str(), ""));
    let dev: u32 = dev.parse().unwrap();
    if dev == 0 {
        assert!(
            !std::env::var("PRXSD_TEST_REQUIRE_FUSE").is_ok_and(|v| v == "1"),
            "{why}"
        );
        eprintln!("skipped: {why}");
        return None;
    }
    Some(dev)
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn appimage_runtime_marks_its_fuse_mount() {
    // Lead decision 2026-12-15: a trusted, not governed AppImage runtime
    // marks the FUSE mount it makes for its uid; the mark goes with the
    // superblock.
    let h = H::new();
    let rt = appimage_copy(&h, "app.AppImage");
    let key = h.trust(&rt, 0);
    let dir = h.path("img");
    let mut helper = h.helper(&rt, "fuse_mount", &[dir.to_str().unwrap()]);
    let Some(dev) = helper_mount(&helper) else {
        return;
    };
    let mark = wait_image_mark(&h, dev, true).expect("the trusted runtime marked its mount");
    assert_eq!((mark.uid, mark.runtime), (0, key));
    assert_eq!(mark.wgen, h.maps.write_gen_of(&key).unwrap());
    helper.go();
    helper.expect("UNMOUNTED");
    drop(helper);
    assert_eq!(
        wait_image_mark(&h, dev, false),
        None,
        "the mark went with the superblock"
    );
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn untrusted_or_governed_runtime_marks_nothing() {
    let h = H::new();
    // The magic alone counts for nothing: this copy is not trusted.
    let plain = appimage_copy(&h, "plain.AppImage");
    let dir = h.path("img1");
    let helper = h.helper(&plain, "fuse_mount", &[dir.to_str().unwrap()]);
    let Some(dev) = helper_mount(&helper) else {
        return;
    };
    assert_eq!(
        wait_image_mark(&h, dev, true),
        None,
        "an untrusted runtime marks nothing"
    );
    drop(helper);

    // A trusted runtime that a governed process started is governed itself.
    let rt = appimage_copy(&h, "app.AppImage");
    h.trust(&rt, 0);
    let ucopy = h.untrusted_exe();
    let dir = h.path("img2");
    let helper = h.helper(
        &ucopy,
        "exec_fuse_mount",
        &[rt.to_str().unwrap(), dir.to_str().unwrap()],
    );
    let e = h.wait_governed(helper.pid());
    if h.tier1() {
        // Tier 1 refuses the governed mount outright (rule A3).
        let line = helper.expect("MOUNTED ");
        assert!(line.starts_with("0 fuse mount:"), "{line}");
        return;
    }
    let Some(dev) = helper_mount(&helper) else {
        return;
    };
    assert_ne!(e.flags & PT_UNTRUSTED, 0);
    assert_eq!(wait_image_mark(&h, dev, true), None, "a governed runtime marks nothing");
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn image_files_trusted_for_the_runtime_uid_only() {
    // The kernel side of the lookup, on a tmpfs marked as an image: its
    // files count as trusted for the marked uid and for no other, and only
    // while the runtime file is trusted and unwritten since the mount.
    let h = H::new();
    let rt = h.copy_exe(&h.sleep.clone(), "rt");
    let key = h.trust(&rt, 0);
    let mnt = h.path("imgfs");
    mount_fs("tmpfs", &mnt, "tmpfs", Some("size=16m")).unwrap();
    h.maps.refresh_fs_table().unwrap();
    let f = mnt.join("x");
    fs::copy(&h.sleep, &f).unwrap();
    fs::set_permissions(&f, fs::Permissions::from_mode(0o755)).unwrap();
    let mirror = |uid: u32| h.maps.file_trusted(&fs::File::open(&f).unwrap(), uid).unwrap();
    assert!(!h.kernel_trusted(&f), "control: an untrusted file");
    let dev = kdev_of(&mnt);
    h.maps.set_image_mark(dev, Some((0, key))).unwrap();
    assert!(h.kernel_trusted(&f), "a file of the image, for the runtime's uid");
    assert!(mirror(0), "the userspace mirror agrees");
    {
        let _w = fs::OpenOptions::new().append(true).open(&f).unwrap();
        assert!(!h.kernel_trusted(&f), "never while a writer has it open");
    }
    h.maps.set_image_mark(dev, Some((1000, key))).unwrap();
    assert!(!h.kernel_trusted(&f), "another uid's image");
    assert!(!mirror(0));
    h.maps.set_image_mark(dev, Some((0, key))).unwrap();
    assert!(h.kernel_trusted(&f));
    // A write-open of the runtime file moves its generation: the image it
    // serves may no longer be the one that was trusted.
    drop(fs::OpenOptions::new().append(true).open(&rt).unwrap());
    assert!(!h.kernel_trusted(&f), "the runtime was written since the mount");
    assert!(!mirror(0));
    h.maps.set_image_mark(dev, None).unwrap();
    assert!(!h.kernel_trusted(&f));
    umount(&mnt);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn lost_gov_written_record_refuses_t1_stops_t2() {
    // 1.10, audit M10: with nobody reading the critical ring it fills; the next
    // governed write-open is refused in tier 1, and in tier 2 its writer is
    // stopped until the service has recorded the object and resumes it.
    const N: usize = 6000;
    let h = H::new();
    let dir = h.path("many");
    fs::create_dir_all(&dir).unwrap();
    let ucopy = h.untrusted_exe();
    let mut helper = h.helper(&ucopy, "write_many", &[dir.to_str().unwrap(), &N.to_string()]);
    let pid: u32 = helper.expect("READY ").parse().unwrap();
    h.wait_governed(pid);
    helper.go();
    if h.tier1() {
        let r = helper.expect("REFUSED ");
        let errno: i32 = r.split_whitespace().nth(1).unwrap().parse().unwrap();
        assert_eq!(errno, EPERM, "tier 1 refuses the write whose record was lost");
        assert!(h.maps.counter(taint::CNT_GOV_FAILSAFE).unwrap() > 0);
        return;
    }
    let state = |pid: u32| {
        fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|s| s.rsplit_once(')').map(|(_, r)| r.trim_start().chars().next()))
            .flatten()
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    while state(pid) != Some('T') && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(state(pid), Some('T'), "tier 2 stopped the writer");
    let e = h.entry(pid).expect("entry");
    assert_ne!(e.flags & PT_SD_STOPPED, 0);
    assert_ne!(e.flags & PT_STOP_GOVLOST, 0, "stopped for this reason (G-R2-3)");
    assert!(h.maps.counter(taint::CNT_GOV_LOST).unwrap() > 0);
    // The service drains the ring and gov_lost, records the object, resumes the writer.
    let (_svc, rx) = h.events();
    let ev = wait_event(&rx, |ev| ev.kind == EventKind::GovWritten && ev.aux == GOV_RECOVERED);
    assert_eq!(ev.tgid, pid);
    assert_eq!(helper.expect("DONE"), "", "the writer was resumed and finished");
    assert_eq!(h.entry(pid).unwrap().flags & (PT_SD_STOPPED | PT_STOP_GOVLOST), 0);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container (tier 1)"]
fn governed_write_open_of_trusted_object_refused_t1() {
    // Revision 6.1 G2, tier 1 part: a governed writer never rewrites a current
    // trusted object, and the refused open costs it no trust.
    let h = H::new();
    if !h.tier1() {
        eprintln!("skipped: tier 1 only (this kernel runs {:?})", h.decision.tier);
        return;
    }
    let target = h.copy_exe(&h.sleep.clone(), "g2-target");
    let key = h.trust(&target, 0);
    let ucopy = h.untrusted_exe();
    let mut helper = h.helper(&ucopy, "threads", &[target.to_str().unwrap()]);
    let pid: u32 = helper.expect("READY ").parse().unwrap();
    h.wait_governed(pid);
    helper.go();
    assert_eq!(
        helper.expect("OPENED "),
        EPERM.to_string(),
        "governed write-open refused"
    );
    assert!(
        h.maps.trusted(&key).unwrap().is_some(),
        "the refused open kept the entry"
    );
    assert!(h.kernel_trusted(&target), "and the object stays trusted");
}

// ── Fix round 3: audit round 2 (R2-M1, R2-M2, G-R2-1, G-R2-3) ───────────────

fn proc_state(pid: u32) -> Option<char> {
    fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|s| s.rsplit_once(')').and_then(|(_, r)| r.trim_start().chars().next()))
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn lost_write_drain_resumes_only_its_own_stops() {
    // G-R2-3: a process another stopper (B0-L2S absent mode) also stopped stays
    // stopped when the lost-write drain releases its own reason.
    const OTHER: u32 = 1 << 29;
    let mut h = H::new();
    let shared = h.spawn(Command::new(h.sleep.clone()).arg("30"));
    let own = h.spawn(Command::new(h.sleep.clone()).arg("30"));
    for (pid, bits) in [
        (shared, PT_SD_STOPPED | PT_STOP_GOVLOST | OTHER),
        (own, PT_SD_STOPPED | PT_STOP_GOVLOST),
    ] {
        // SAFETY: stopping a child of this test.
        assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGSTOP) }, 0);
        // The stop takes effect only when the child next runs (one CPU in the
        // lane): wait for it, or the release check below passes vacuously.
        let deadline = Instant::now() + WAIT;
        while proc_state(pid) != Some('T') && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(proc_state(pid), Some('T'), "process {pid} stopped");
        h.maps.or_flags(pid, None, bits).unwrap();
    }
    let (_svc, _rx) = h.events();
    let deadline = Instant::now() + WAIT;
    while proc_state(own) == Some('T') && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_ne!(proc_state(own), Some('T'), "its own stop was released");
    assert_eq!(h.entry(own).unwrap().flags & (PT_SD_STOPPED | PT_STOP_GOVLOST), 0);
    std::thread::sleep(Duration::from_millis(2500)); // two more sweeps
    let f = h.entry(shared).unwrap().flags;
    assert_eq!(f & PT_STOP_GOVLOST, 0, "its own reason is gone");
    assert_eq!(
        f & (PT_SD_STOPPED | OTHER),
        PT_SD_STOPPED | OTHER,
        "the other stop is kept"
    );
    assert_eq!(proc_state(shared), Some('T'), "and the process stays stopped");
    // The plain flag-clearing control never releases a stop.
    h.maps.clear_flags(shared, None, PT_SD_STOPPED | OTHER).unwrap();
    assert_eq!(h.entry(shared).unwrap().flags & PT_SD_STOPPED, PT_SD_STOPPED);
    assert!(h.maps.unstop(shared, None, OTHER).unwrap(), "the last reason resumes");
    // SAFETY: resuming a child of this test.
    unsafe { libc::kill(shared as i32, libc::SIGCONT) };
}

/// A loop device over a partitioned 32 MiB image whose first partition holds
/// ext4 (what a desktop "Disk Image Mounter" sets up with partition scanning).
struct LoopPart {
    part: PathBuf,
    made_node: bool,
    // Dropped after the node is removed: detaches the loop device.
    _lo: LoopFs,
}

impl LoopPart {
    fn new(image: &Path, uid: u32, losetup: &Path, mkfs: &Path, sfdisk: &Path) -> Self {
        let f = fs::File::create(image).unwrap();
        f.set_len(32 << 20).unwrap();
        drop(f);
        let mut p = Command::new(sfdisk)
            .arg("-q")
            .arg(image)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        p.stdin.take().unwrap().write_all(b"start=2048, type=83\n").unwrap();
        assert!(p.wait().unwrap().success(), "sfdisk");
        let out = Command::new(losetup)
            .args(["-f", "--show", "-P"])
            .arg(image)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "losetup -P: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let dev = String::from_utf8(out.stdout).unwrap().trim().to_owned();
        let name = Path::new(&dev).file_name().unwrap().to_string_lossy().into_owned();
        let lo = LoopFs {
            dev,
            losetup: losetup.to_path_buf(),
        };
        let sys = PathBuf::from(format!("/sys/block/{name}/{name}p1/dev"));
        let deadline = Instant::now() + WAIT;
        while !sys.exists() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        // udev processes the new loop device and re-reads its partition table,
        // which drops and re-adds p1 for a moment (ENXIO): let it finish first.
        if let Some(udevadm) = which_opt("udevadm") {
            let _ = Command::new(udevadm).args(["settle", "--timeout=10"]).status();
        }
        let mm = fs::read_to_string(&sys).expect("partition scanned");
        let (ma, mi) = mm.trim().split_once(':').unwrap();
        let part = PathBuf::from(format!("/dev/{name}p1"));
        // A container's /dev does not follow new partitions: make the node.
        let made_node = !part.exists();
        if made_node {
            let c = CString::new(part.as_os_str().as_encoded_bytes()).unwrap();
            let rdev = libc::makedev(ma.parse().unwrap(), mi.parse().unwrap());
            // SAFETY: a valid path, a block-device mode and a device number read from sysfs.
            assert_eq!(unsafe { libc::mknod(c.as_ptr(), libc::S_IFBLK | 0o600, rdev) }, 0);
        }
        let deadline = Instant::now() + WAIT;
        while fs::File::open(&part).is_err() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let ok = Command::new(mkfs).args(["-q", "-F"]).arg(&part).status().unwrap();
        assert!(ok.success(), "mkfs.ext4 on the partition");
        let c = CString::new(image.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a valid path and plain ids.
        assert_eq!(unsafe { libc::chown(c.as_ptr(), uid, uid) }, 0);
        fs::set_permissions(image, fs::Permissions::from_mode(0o600)).unwrap();
        Self {
            part,
            made_node,
            _lo: lo,
        }
    }
}

impl Drop for LoopPart {
    fn drop(&mut self) {
        if self.made_node {
            let _ = fs::remove_file(&self.part);
        }
    }
}

#[test]
#[ignore = "root only: BPF, loop devices and mount; run in the rootful lane"]
fn loop_partition_of_user_image_not_trusted() {
    // R2-M2: loop0p1 has no loop/ directory of its own; the whole loop device
    // is part of its stack. Audit M9: whoever owns the image, it is untrusted.
    let Some((losetup, mkfs)) = loop_tools() else { return };
    let Some(sfdisk) = which_opt("sfdisk") else {
        assert!(
            !std::env::var("PRXSD_TEST_REQUIRE_LOOP").is_ok_and(|v| v == "1"),
            "sfdisk is required on this lane"
        );
        eprintln!("skipped: sfdisk missing");
        return;
    };
    let h = H::new();
    for uid in [1000, 0] {
        let lp = LoopPart::new(&h.path(&format!("part-{uid}.img")), uid, &losetup, &mkfs, &sfdisk);
        let mnt = h.path(&format!("loop-part-{uid}"));
        mount_fs(lp.part.to_str().unwrap(), &mnt, "ext4", None).unwrap();
        h.maps.refresh_fs_table().unwrap();
        let entry = h.maps.fs_entry(kdev_of(&mnt)).unwrap().expect("keyed");
        assert_ne!(
            entry.flags & FS_NOTRUST,
            0,
            "partition of an image owned by uid {uid}: {entry:?}"
        );
        assert_eq!(h.maps.notrust_reason(kdev_of(&mnt)), LOOP_UNVERIFIED, "uid {uid}");
        let f = mnt.join("x");
        fs::copy(&h.sleep, &f).unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o755)).unwrap();
        h.trust(&f, 0);
        assert!(!h.kernel_trusted(&f), "uid {uid}");
        umount(&mnt);
    }
}

#[test]
#[ignore = "root only: BPF, loop devices and mount; run in the rootful lane"]
fn loop_fs_notrust_set_again_at_every_refresh() {
    // Round 2 should-fix and audit M9: classification is evaluated again at
    // every refresh, so an entry without FS_NOTRUST on a loop gets it back.
    let Some((losetup, mkfs)) = loop_tools() else { return };
    let h = H::new();
    let lo = LoopFs::new(&h.path("later.img"), 0, &losetup, &mkfs);
    let mnt = h.path("loop-later");
    mount_fs(&lo.dev, &mnt, "ext4", None).unwrap();
    h.maps.refresh_fs_table().unwrap();
    let kdev = kdev_of(&mnt);
    assert_ne!(
        h.maps.fs_entry(kdev).unwrap().unwrap().flags & FS_NOTRUST,
        0,
        "at mount"
    );
    let f = mnt.join("x");
    fs::write(&f, b"x").unwrap();
    clear_notrust(&h, &f);
    assert_eq!(h.maps.fs_entry(kdev).unwrap().unwrap().flags & FS_NOTRUST, 0, "cleared");
    assert_eq!(h.maps.notrust_reason(kdev), None);
    h.maps.refresh_fs_table().unwrap();
    assert_ne!(
        h.maps.fs_entry(kdev).unwrap().unwrap().flags & FS_NOTRUST,
        0,
        "set again by the next refresh"
    );
    assert_eq!(h.maps.notrust_reason(kdev), LOOP_UNVERIFIED);
    h.maps.refresh_fs_table().unwrap();
    assert_ne!(
        h.maps.fs_entry(kdev).unwrap().unwrap().flags & FS_NOTRUST,
        0,
        "and it stays"
    );
    umount(&mnt);
}

#[test]
#[ignore = "root only: BPF, loop devices, FUSE and mount; run in the rootful lane"]
fn loop_backed_by_stalled_fuse_path_refresh_bounded_and_untrusted() {
    // Audit M9, P010 rule F-1: a loop whose backing_file text resolves into a
    // FUSE mount whose daemon never answers. Any path walk of that text from
    // the service would wait for good, holding the filesystem table; the
    // refresh must finish within the bound and the filesystem be untrusted.
    let Some((losetup, mkfs)) = loop_tools() else { return };
    let h = H::new();
    let shadow = h.path("fuse-shadow");
    fs::create_dir_all(&shadow).unwrap();
    let lo = LoopFs::new(&shadow.join("img"), 1000, &losetup, &mkfs);
    let mnt = h.path("loop-on-fuse");
    mount_fs(&lo.dev, &mnt, "ext4", None).unwrap();
    let kdev = kdev_of(&mnt);
    // From here the text <shadow>/img resolves through the stalled mount.
    let Some(mut fuse) = StalledFuse::mount(&shadow) else {
        umount(&mnt);
        return;
    };
    // Control (spot check F-B): a plain stat of the backing path really blocks
    // on this kernel. It is released when the connection is aborted below.
    let (probe_tx, probe_rx) = mpsc::channel();
    let probe_path = shadow.join("img");
    let probe = std::thread::spawn(move || {
        let r = fs::metadata(&probe_path).map(|_| ()).map_err(|e| e.to_string());
        let _ = probe_tx.send(r);
    });
    let stat_blocked = matches!(
        probe_rx.recv_timeout(Duration::from_secs(1)),
        Err(mpsc::RecvTimeoutError::Timeout)
    );
    let took = refresh_within(&h, Duration::from_secs(10), || fuse.abort());
    let entry = h.maps.fs_entry(kdev).unwrap();
    let reason = h.maps.notrust_reason(kdev);
    drop(fuse);
    // Bounded: a stat that the abort did not release is left behind, and fails below.
    let released = !stat_blocked || probe_rx.recv_timeout(Duration::from_secs(10)).is_ok();
    if released {
        let _ = probe.join();
    }
    umount(&mnt);
    assert!(
        stat_blocked,
        "control: a stat of the backing path through the stalled FUSE mount returned within 1 s"
    );
    assert!(
        released,
        "the stalled stat returned once the FUSE connection was aborted"
    );
    let took = took.expect("refresh_fs_table finished within 10 s with a loop backed through a stalled FUSE mount");
    eprintln!("refresh took {took:?}");
    let entry = entry.expect("keyed");
    assert_ne!(entry.flags & FS_NOTRUST, 0, "loop-backed: FS_NOTRUST");
    assert_eq!(reason, LOOP_UNVERIFIED);
}

/// A symlink under `/dev/disk/by-label/` that the test points at device
/// nodes, as udev does for a filesystem label: relative (`../../<name>`), so
/// it resolves beneath `/dev`. Removed on drop, with the directories the test
/// had to make.
struct LabelLink {
    path: PathBuf,
    made: Vec<PathBuf>,
}

impl LabelLink {
    fn new(label: &str, dev: &str) -> Self {
        let mut made = Vec::new();
        for d in ["/dev/disk", "/dev/disk/by-label"] {
            if !Path::new(d).exists() {
                fs::create_dir(d).unwrap();
                made.push(PathBuf::from(d));
            }
        }
        let link = Self {
            path: Path::new("/dev/disk/by-label").join(label),
            made,
        };
        link.point_at(dev);
        link
    }

    /// Points the link at `/dev/<name>` of `dev` (`/dev/loop3`, say), atomically.
    fn point_at(&self, dev: &str) {
        let name = Path::new(dev).strip_prefix("/dev").unwrap();
        let tmp = self.path.with_extension("tmp");
        let _ = fs::remove_file(&tmp);
        std::os::unix::fs::symlink(Path::new("../..").join(name), &tmp).unwrap();
        fs::rename(&tmp, &self.path).unwrap();
    }

    fn source(&self) -> &str {
        self.path.to_str().unwrap()
    }
}

impl Drop for LabelLink {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
        for d in self.made.iter().rev() {
            let _ = fs::remove_dir(d);
        }
    }
}

/// `/dev/<DEVNAME>` of the block device a path lives on; `None` when it is
/// not on a block device (an overlay or tmpfs root).
fn block_dev_node(path: &Path) -> Option<String> {
    let (major, minor) = taint::dev_major_minor(fs::metadata(path).ok()?.dev());
    if major == 0 {
        return None;
    }
    let uevent = fs::read_to_string(format!("/sys/dev/block/{major}:{minor}/uevent")).ok()?;
    uevent
        .lines()
        .find_map(|l| l.strip_prefix("DEVNAME="))
        .map(|n| format!("/dev/{}", n.trim()))
}

const TRANSIENT: Option<NotrustReason> = Some(NotrustReason::UninspectableTransient);

#[test]
#[ignore = "root only: BPF, loop devices and mount; run in the rootful lane"]
fn loop_mounted_through_relabelled_link_not_trusted() {
    // Spot check F-A: root mounts a user's image through a content-derived link
    // (mount(2) with /dev/disk/by-label/<L>, no canonicalisation). The user
    // relabels the image so that udev points the link at a fixed disk with the
    // same label. The classifier must inspect the mounted device, not the disk
    // the link names now; the link is ignored (B0-L2F audit F-F2).
    let Some((losetup, mkfs)) = loop_tools() else { return };
    let Some(fixed) = block_dev_node(Path::new("/")) else {
        assert!(
            !std::env::var("PRXSD_TEST_REQUIRE_LOOP").is_ok_and(|v| v == "1"),
            "the root filesystem must be on a block device on this lane"
        );
        eprintln!("skipped: the root filesystem is not on a block device");
        return;
    };
    let h = H::new();
    // Control (audit F-T1): the disk the link will name classifies clean, so the
    // old code, which inspected the link's target, would have trusted the loop.
    let root = kdev_of(Path::new("/"));
    let root_entry = h.maps.fs_entry(root).unwrap().expect("root keyed");
    let root_reason = h.maps.notrust_reason(root);
    let lo = LoopFs::new(&h.path("relabel.img"), 1000, &losetup, &mkfs);
    let link = LabelLink::new(&format!("prxsd-relabel-{}", std::process::id()), &lo.dev);
    let mnt = h.path("loop-relabel");
    mount_fs(link.source(), &mnt, "ext4", None).unwrap();
    let kdev = kdev_of(&mnt);
    // The relabel, before the first classification of the mount.
    link.point_at(&fixed);
    h.maps.refresh_fs_table().unwrap();
    let entry = h.maps.fs_entry(kdev).unwrap().expect("keyed");
    let reason = h.maps.notrust_reason(kdev);
    let root_after = h.maps.fs_entry(root).unwrap().expect("root keyed").flags & FS_NOTRUST;
    let f = mnt.join("x");
    fs::copy(&h.sleep, &f).unwrap();
    fs::set_permissions(&f, fs::Permissions::from_mode(0o755)).unwrap();
    h.trust(&f, 0);
    let trusted = h.kernel_trusted(&f);
    umount(&mnt);
    drop(link);
    eprintln!("link pointed at {fixed}: {entry:?} {reason:?}");
    assert_eq!(
        root_entry.flags & FS_NOTRUST,
        0,
        "control: the root disk {fixed} classifies clean"
    );
    assert_eq!(root_reason, None, "control: the root disk {fixed} classifies clean");
    assert_ne!(
        entry.flags & FS_NOTRUST,
        0,
        "a relabelled link never makes the loop trusted"
    );
    assert_eq!(reason, LOOP_UNVERIFIED, "the mounted loop decides, not the link");
    assert!(!trusted, "the kernel refuses trust on the loop's filesystem");
    assert_eq!(root_after, 0, "the root disk is untouched");
}

/// A brd RAM disk `/dev/ram0` with a fresh ext4 (fixed, local storage that
/// classifies clean), or a skip (a failure with
/// `PRXSD_TEST_REQUIRE_RAMDISK=1`). Only a RAM disk this test loaded is
/// used, and the module is removed on drop.
struct RamDisk {
    dev: String,
}

impl RamDisk {
    fn new(mkfs: &Path) -> Option<Self> {
        let required = std::env::var("PRXSD_TEST_REQUIRE_RAMDISK").is_ok_and(|v| v == "1");
        let skip = |why: &str| {
            assert!(!required, "RAM disk: {why}");
            eprintln!("skipped: RAM disk: {why}");
        };
        if Path::new("/sys/block/ram0").exists() {
            skip("ram0 exists already and is not this test's");
            return None;
        }
        let Some(modprobe) = which_opt("modprobe") else {
            skip("no modprobe");
            return None;
        };
        let loaded = Command::new(modprobe)
            .args(["brd", "rd_nr=1", "rd_size=32768"])
            .status()
            .is_ok_and(|s| s.success());
        if !loaded {
            skip("modprobe brd failed");
            return None;
        }
        let disk = Self {
            dev: "/dev/ram0".to_owned(),
        };
        let deadline = Instant::now() + WAIT;
        while fs::File::open(&disk.dev).is_err() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        let ok = Command::new(mkfs).args(["-q", "-F"]).arg(&disk.dev).status().unwrap();
        assert!(ok.success(), "mkfs.ext4 on the RAM disk");
        Some(disk)
    }
}

impl Drop for RamDisk {
    fn drop(&mut self) {
        if let Some(rmmod) = which_opt("rmmod") {
            let _ = Command::new(rmmod).arg("brd").status();
        }
    }
}

/// Removes the device node `node` (as while udev re-creates it).
fn remove_node(node: &str) {
    fs::remove_file(node).unwrap();
}

/// Creates `/dev/<name>` again as the block device of `/sys/block/<name>/dev`, mode 0600.
fn make_node(node: &str) {
    let name = Path::new(node).file_name().unwrap().to_string_lossy().into_owned();
    let mm = fs::read_to_string(format!("/sys/block/{name}/dev")).unwrap();
    let (ma, mi) = mm.trim().split_once(':').unwrap();
    let c = CString::new(node).unwrap();
    let rdev = libc::makedev(ma.parse().unwrap(), mi.parse().unwrap());
    // SAFETY: a valid path, a block-device mode and a device number read from sysfs.
    assert_eq!(unsafe { libc::mknod(c.as_ptr(), libc::S_IFBLK | 0o600, rdev) }, 0);
}

#[test]
#[ignore = "root only: BPF, a RAM disk and mount; run in the rootful lane"]
fn transient_missing_node_lifted_then_final_after_retries() {
    // Spot check F-F: a device node that is not there for a while (udev
    // re-creating it) is transient: untrusted, inspected again at the next
    // refresh, and its mark is cleared once the mount classifies clean; after
    // TRANSIENT_RETRIES failed retries it is final.
    let Some((_, mkfs)) = loop_tools() else { return };
    let Some(ram) = RamDisk::new(&mkfs) else { return };
    let h = H::new();
    let mnt = h.path("ram");
    mount_fs(&ram.dev, &mnt, "ext4", None).unwrap();
    let kdev = kdev_of(&mnt);
    let notrust = |h: &H| h.maps.fs_entry(kdev).unwrap().expect("keyed").flags & FS_NOTRUST != 0;
    h.maps.refresh_fs_table().unwrap();
    let control = (notrust(&h), h.maps.notrust_reason(kdev));
    let f = mnt.join("x");
    fs::copy(&h.sleep, &f).unwrap();
    fs::set_permissions(&f, fs::Permissions::from_mode(0o755)).unwrap();
    h.trust(&f, 0);
    let control_trusted = h.kernel_trusted(&f);
    // The node is gone: transient, untrusted.
    remove_node(&ram.dev);
    h.maps.refresh_fs_table().unwrap();
    let marked = (notrust(&h), h.maps.notrust_reason(kdev), h.kernel_trusted(&f));
    // It is back: the mark is lifted, the old trust counts again.
    make_node(&ram.dev);
    h.maps.refresh_fs_table().unwrap();
    let lifted = (notrust(&h), h.maps.notrust_reason(kdev), h.kernel_trusted(&f));
    // Gone for good: transient through every retry, then final.
    remove_node(&ram.dev);
    let mut seen = Vec::new();
    for _ in 0..=TRANSIENT_RETRIES {
        h.maps.refresh_fs_table().unwrap();
        seen.push(h.maps.notrust_reason(kdev));
    }
    make_node(&ram.dev);
    h.maps.refresh_fs_table().unwrap();
    let final_state = (notrust(&h), h.maps.notrust_reason(kdev), h.kernel_trusted(&f));
    umount(&mnt);
    drop(ram);
    assert_eq!(control, (false, None), "control: a fixed RAM disk");
    assert!(control_trusted, "control: trusted on the RAM disk");
    assert_eq!(marked, (true, TRANSIENT, false), "a transient state never grants trust");
    assert_eq!(lifted, (false, None, true), "lifted once the mount classifies clean");
    let (last, retries) = seen.split_last().unwrap();
    assert!(
        retries.iter().all(|r| *r == TRANSIENT),
        "transient while retried: {seen:?}"
    );
    assert_eq!(
        *last,
        Some(NotrustReason::Uninspectable),
        "final after the last retry: {seen:?}"
    );
    assert_eq!(
        final_state,
        (true, Some(NotrustReason::Uninspectable), false),
        "a final state is never lifted"
    );
}

#[test]
#[ignore = "root only: BPF, loop devices and mount; run in the rootful lane"]
fn loop_backing_text_spoofed_root_owned_still_untrusted() {
    // Audit M9 (the M1 spoof): the user's image sits on a mount that is then
    // lazily detached. The backing_file text is then the image's path inside
    // the detached mount, which the user chose to equal the path of a
    // root-owned host file (here the trusted copy of sleep). The text names a
    // root-owned file the loop does not read; the classification never
    // consults it.
    let Some((losetup, mkfs)) = loop_tools() else { return };
    let h = H::new();
    let holder = h.path("spoof-holder");
    mount_fs("tmpfs", &holder, "tmpfs", Some("size=40m")).unwrap();
    let image = holder.join(h.sleep.strip_prefix("/").unwrap());
    fs::create_dir_all(image.parent().unwrap()).unwrap();
    let lo = LoopFs::new(&image, 1000, &losetup, &mkfs);
    let mnt = h.path("loop-spoof");
    mount_fs(&lo.dev, &mnt, "ext4", None).unwrap();
    let t = CString::new(holder.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: a valid path.
    assert_eq!(unsafe { libc::umount2(t.as_ptr(), libc::MNT_DETACH) }, 0);
    let name = Path::new(&lo.dev).file_name().unwrap().to_string_lossy().into_owned();
    let text = fs::read_to_string(format!("/sys/block/{name}/loop/backing_file")).unwrap();
    let named = fs::metadata(text.trim()).expect("the text names an existing file");
    eprintln!("backing_file text: {}", text.trim());
    assert!(
        named.uid() == 0 && named.mode() & 0o022 == 0,
        "the text names a root-owned file not writable by others: {} {:o}",
        named.uid(),
        named.mode()
    );
    h.maps.refresh_fs_table().unwrap();
    let kdev = kdev_of(&mnt);
    let entry = h.maps.fs_entry(kdev).unwrap().expect("keyed");
    assert_ne!(entry.flags & FS_NOTRUST, 0, "spoofed text: still FS_NOTRUST");
    assert_eq!(h.maps.notrust_reason(kdev), LOOP_UNVERIFIED);
    let f = mnt.join("x");
    fs::copy(&h.sleep, &f).unwrap();
    fs::set_permissions(&f, fs::Permissions::from_mode(0o755)).unwrap();
    h.trust(&f, 0);
    assert!(!h.kernel_trusted(&f));
    umount(&mnt);
}

#[test]
#[ignore = "root only: BPF and mount; run in the rootful container"]
fn vanished_device_deleted_from_filesystem_table() {
    // Round 2 should-fix: an entry whose device is gone from mountinfo is
    // deleted and retired at the next refresh, even when the kernel program
    // did not see the teardown (the first load window, D10).
    let h = H::new();
    let kdev = taint::kernel_dev(4095, 0xf_fff0); // no such mounted device
    let fs_no = h.maps.cfg().unwrap().fs_next + 1000;
    h.maps
        .put_fs_entry(
            kdev,
            &taint::FsEntry {
                fs: fs_no,
                flags: 0,
                magic: 0,
            },
        )
        .unwrap();
    assert!(h.maps.fs_entry(kdev).unwrap().is_some());
    h.maps.refresh_fs_table().unwrap();
    assert_eq!(h.maps.fs_entry(kdev).unwrap(), None, "deleted");
    let (retired, _) = h.maps.purge_retired().unwrap();
    assert!(retired.contains(&fs_no), "retired: {retired:?}");
}
