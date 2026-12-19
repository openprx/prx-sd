//! B0-L4 tree stop: the named tests of design
//! `P000-B0-default-protection-design.md` (revision 6.1), section 10.2, row
//! B0-L4, and claim KC-11.
//!
//! Root only (BPF, cgroupfs, pidfds of other users' processes), so every test
//! is ignored and runs in the rootful lane on qa-vm (a rootful `--rm`
//! container with `--pid=host`, or a disposable VM):
//!
//! ```text
//! cargo test -p prx-sd-realtime --features ebpf --test b0_stop -- --ignored --test-threads=1
//! ```
//!
//! **Scope.** Every test runs inside its own cgroup,
//! `/sys/fs/cgroup/prxsd-b0s-<pid>-<n>/runner`, with the programs scoped to
//! it (design 1.10): the stop refusals, the taint and the tree cgroups act
//! on nothing outside it. Every process a test freezes or kills is one it
//! started itself: a copy of this test binary in a helper mode (governed,
//! because the copy is untrusted) and the `sleep` children it forks, plus
//! ungoverned bystander `sleep`s in process groups of their own. A
//! [`support::Watchdog`] bounds every test and thaws and kills what is left.
//!
//! **Inert only.** The helpers sleep, fork `sleep`, open, write, map,
//! truncate, unlink and rename files in the test's own temporary directory,
//! connect to a closed local port, and signal or `ptrace` a bystander `sleep`
//! of the test. The
//! mass-encryption behaviour that triggers rule M is not simulated here; the
//! stop is requested directly, as rule M and rule K request it.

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
    clippy::significant_drop_tightening,
    // Helper processes are stopped and killed by the code under test, never waited for.
    clippy::zombie_processes
)]

mod b0_stop_support;
use b0_stop_support as support;

use std::fs;
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{FileExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use prx_sd_realtime::cgroup::{self, CgroupLayout, DEFAULT_CGROUP_ROOT, PlacementMode, TreePlacer};
use prx_sd_realtime::ebpf::stop::{
    STOP_CNT_CONNECT, STOP_CNT_FORK, STOP_CNT_KC11, STOP_CNT_MMAP, STOP_CNT_PTRACE, STOP_CNT_RENAME, STOP_CNT_SIGCONT,
    STOP_CNT_SIGIO, STOP_CNT_SIGNAL, STOP_CNT_UNLINK, STOP_CNT_WRITE,
};
use prx_sd_realtime::ebpf::{
    StopOptions, StopRuntime, TaintMaps, TaintOptions, TaintRuntime, TaintService, TaintTreeSource, probe,
};
use prx_sd_realtime::stop::{
    CgroupKill, Delivery, FreezeOutcome, KernelRefusals, Liveness, ProcExeCapture, ProcStopOps, StopCause, StopConfig,
    StopDegradation, StopOps, StopReport, StopRequest, StopSignal, StopWorker, StoppingMarker, TreeMember, X7_BOUND,
    run_stop,
};
use prx_sd_realtime::taint::{self, ProcTrust, Tier, TierDecision};

static SERIAL: parking_lot::Mutex<()> = parking_lot::const_mutex(());
static SEQ: AtomicU32 = AtomicU32::new(0);

const WAIT: Duration = Duration::from_secs(5);
const EPERM: i32 = 1;
const CLONE_INTO_CGROUP: u64 = 0x2_0000_0000;
/// Content of the file the `attempts` helper holds open across `t0`.
const HELD: &[u8] = b"held-data";
const PAGE: usize = 4096;
/// `F_SETSIG` (`fcntl.h`; not exported by `libc` for every target).
const F_SETSIG: libc::c_int = 10;

// ── Helper process (a copy of this test binary) ─────────────────────────────

/// Entry point of the helper modes; does nothing unless `PRXSD_STOP_HELPER`
/// is set, which only the tests below do when they run a copy of this binary.
#[test]
#[ignore = "helper entry point; started by the tests themselves"]
fn helper_entry() {
    let Ok(mode) = std::env::var("PRXSD_STOP_HELPER") else {
        return;
    };
    let args: Vec<String> = std::env::var("PRXSD_STOP_ARGS")
        .unwrap_or_default()
        .split('\u{1f}')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    match mode.as_str() {
        "tree" => helper_tree(&args),
        "forker" => helper_forker(),
        "attempts" => helper_attempts(&args),
        "outsider" => helper_outsider(&args),
        "clone_into" => helper_clone_into(&args),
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

fn sleep_bin() -> String {
    std::env::var("PRXSD_SLEEP").unwrap()
}

fn errno_of<T>(r: &std::io::Result<T>) -> i32 {
    r.as_ref().err().and_then(std::io::Error::raw_os_error).unwrap_or(0)
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Why a member was not killed: its state, its start time against the
/// record, and a `SIGKILL` through the same handle the stop uses (sent: this
/// runs only once a test has failed).
fn kill_facts(m: &TreeMember) -> String {
    use prx_sd_remediation::linux::{ExpectedStart, ProcSignal, ProcessRef, start_ticks, ticks_per_second};
    let tps = ticks_per_second().max(1);
    let record = m.start_boottime / (1_000_000_000 / tps).max(1);
    let state = fs::read_to_string(format!("/proc/{}/stat", m.tgid)).ok().and_then(|s| {
        s.rsplit_once(')')
            .and_then(|(_, r)| r.split_whitespace().next().map(str::to_owned))
    });
    let kill = match ProcessRef::open(m.tgid, ExpectedStart::BootNs(m.start_boottime)) {
        Ok(Some(p)) => format!("pidfd {}, kill {:?}", p.has_pidfd(), p.signal(ProcSignal::Kill)),
        Ok(None) => "open: gone or another process".to_owned(),
        Err(e) => format!("open: {e}"),
    };
    let fds = fs::read_dir("/proc/self/fd").map_or(0, Iterator::count);
    format!(
        "member {}: state {state:?}, start ticks {:?} (record {record}), {kill}, own fds {fds}",
        m.tgid,
        start_ticks(m.tgid)
    )
}

fn members_facts(rep: &StopReport<std::os::fd::OwnedFd>) -> String {
    rep.members
        .iter()
        .map(|s| kill_facts(&s.member))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The errno of a libc call that returns -1 on failure, 0 on success.
fn rc_errno(rc: libc::c_int) -> i32 {
    if rc == -1 { last_errno() } else { 0 }
}

/// The errno of a shared `mmap` of `fd`, 0 on success (the mapping is removed again).
fn mmap_errno(fd: libc::c_int, prot: libc::c_int) -> i32 {
    // SAFETY: a new mapping of a file this helper opened; never accessed, unmapped at once.
    let p = unsafe { libc::mmap(std::ptr::null_mut(), PAGE, prot, libc::MAP_SHARED, fd, 0) };
    if p == libc::MAP_FAILED {
        return last_errno();
    }
    // SAFETY: the mapping just made, of PAGE bytes.
    unsafe { libc::munmap(p, PAGE) };
    0
}

/// `tree <n>`: forks `n` `sleep 30` children and one `sh -c 'sleep 30 & wait'`
/// grandparent, prints their pids, then sleeps.
fn helper_tree(args: &[String]) {
    use std::os::unix::process::CommandExt as _;
    let n: usize = args.first().map_or(2, |a| a.parse().unwrap());
    // The members ignore SIGHUP: when the stop kills this process first, the
    // kernel sends SIGHUP and SIGCONT to its orphaned, stopped process group;
    // members that outlive the SIGHUP leave the kill to the stop itself.
    let ignore_hup = || {
        // SAFETY: async-signal-safe; sets one disposition in the forked child before exec.
        unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) };
        Ok(())
    };
    let mut kids = Vec::new();
    for _ in 0..n {
        // SAFETY: the closure only calls signal(2), which is async-signal-safe.
        kids.push(unsafe { Command::new(sleep_bin()).arg("30").pre_exec(ignore_hup).spawn() }.unwrap());
    }
    // SAFETY: as above.
    let sh = unsafe {
        Command::new("/bin/sh")
            .args(["-c", &format!("{} 30 & wait", sleep_bin())])
            .pre_exec(ignore_hup)
            .spawn()
    }
    .unwrap();
    // READY once the shell has forked its child: the tree is whole before the test acts.
    let children = format!("/proc/{0}/task/{0}/children", sh.id());
    let deadline = Instant::now() + WAIT;
    while fs::read_to_string(&children).unwrap_or_default().trim().is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    let pids: Vec<String> = kids.iter().chain([&sh]).map(|c| c.id().to_string()).collect();
    say(&format!("READY {} {}", std::process::id(), pids.join(" ")));
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// `forker`: on GO, forks a `sleep 30` child every 5 ms, for good (a tree
/// that keeps forking while it is stopped).
fn helper_forker() {
    say(&format!("READY {}", std::process::id()));
    wait_go();
    loop {
        // Children are never waited for: the stop kills them.
        let _ = Command::new(sleep_bin()).arg("30").spawn();
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// `attempts <dir> <bystander pid>`: forks a `sleep` member first and opens
/// `victim2` for writing with a read-only shared mapping of it; on GO (sent
/// while the tree is stopping), tries every refused operation of design 3.7
/// step 1, the `ptrace` attach last, and keeps the errnos; prints them only
/// on a second GO, sent once the test cleared `TS_STOPPING` again (while
/// stopping, writes to stdout are refused too).
fn helper_attempts(args: &[String]) {
    let dir = PathBuf::from(&args[0]);
    let bystander: libc::pid_t = args[1].parse().unwrap();
    let member_child = Command::new(sleep_bin()).arg("30").spawn().unwrap();
    let member = member_child.id() as libc::pid_t;
    // Opened for writing, and mapped shared read-only, before t0.
    let held = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dir.join("victim2"))
        .unwrap();
    let fd = held.as_raw_fd();
    // SAFETY: a read-only shared mapping of the file just opened; only its protection is changed below.
    let ro = unsafe { libc::mmap(std::ptr::null_mut(), PAGE, libc::PROT_READ, libc::MAP_SHARED, fd, 0) };
    assert_ne!(ro, libc::MAP_FAILED, "read-only shared mapping of victim2");
    say(&format!("READY {} {member}", std::process::id()));
    wait_go();
    let mut r: Vec<(&str, i32)> = Vec::new();
    // Writes through the descriptor held across t0 (MF-2).
    r.push(("HELDWRITE", errno_of(&(&held).write(b"X"))));
    r.push(("PWRITE", errno_of(&held.write_at(b"Y", 1))));
    // SAFETY: fallocate on the descriptor this helper holds.
    let fa = unsafe { libc::fallocate(fd, libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE, 0, 2) };
    r.push(("FALLOCATE", rc_errno(fa)));
    r.push(("FTRUNCATE", errno_of(&held.set_len(0))));
    // SIGIO arming (S-1).
    // SAFETY: fcntl on the descriptor this helper holds.
    let so = unsafe { libc::fcntl(fd, libc::F_SETOWN, bystander) };
    r.push(("FSETOWN", rc_errno(so)));
    // SAFETY: as above.
    let ss = unsafe { libc::fcntl(fd, F_SETSIG, libc::SIGCONT) };
    r.push(("FSETSIG", rc_errno(ss)));
    // SAFETY: as above.
    let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    // SAFETY: as above.
    let sa = unsafe { libc::fcntl(fd, libc::F_SETFL, fl | libc::O_ASYNC) };
    r.push(("FASYNC", rc_errno(sa)));
    // Writable shared mappings (S-2).
    r.push(("MMAPSHARED", mmap_errno(fd, libc::PROT_READ | libc::PROT_WRITE)));
    // SAFETY: the read-only mapping made above, of PAGE bytes.
    let mp = unsafe { libc::mprotect(ro, PAGE, libc::PROT_READ | libc::PROT_WRITE) };
    r.push(("MPROTECT", rc_errno(mp)));
    let w = fs::OpenOptions::new().write(true).open(dir.join("victim"));
    r.push(("WRITEOPEN", errno_of(&w)));
    // O_RDONLY | O_TRUNC truncates without FMODE_WRITE.
    let t = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_TRUNC)
        .open(dir.join("victim"));
    r.push(("TRUNC", errno_of(&t)));
    r.push(("UNLINK", errno_of(&fs::remove_file(dir.join("victim")))));
    r.push(("RENAME", errno_of(&fs::rename(dir.join("other"), dir.join("renamed")))));
    let c = std::net::TcpStream::connect_timeout(&"127.0.0.1:9".parse().unwrap(), Duration::from_millis(200));
    r.push(("CONNECT", errno_of(&c)));
    r.push(("FORK", errno_of(&Command::new(sleep_bin()).arg("0").spawn())));
    // SAFETY: plain signal syscalls to processes this test started.
    let k0 = unsafe { libc::kill(bystander, 0) };
    r.push(("SIG0OUT", if k0 == 0 { 0 } else { last_errno() }));
    // SAFETY: as above.
    let kt = unsafe { libc::kill(bystander, libc::SIGTERM) };
    r.push(("SIGTERMOUT", if kt == 0 { 0 } else { last_errno() }));
    // SAFETY: as above; the target is a member of the same tree.
    let kc = unsafe { libc::kill(member, libc::SIGCONT) };
    r.push(("SIGCONTIN", if kc == 0 { 0 } else { last_errno() }));
    // SAFETY: as above; a signal 0 inside the tree stays allowed.
    let ki = unsafe { libc::kill(member, 0) };
    r.push(("SIG0IN", if ki == 0 { 0 } else { last_errno() }));
    // SAFETY: PTRACE_ATTACH to the bystander; detached at once if it succeeds.
    let pa = unsafe {
        libc::ptrace(
            libc::PTRACE_ATTACH,
            bystander,
            std::ptr::null_mut::<libc::c_void>(),
            std::ptr::null_mut::<libc::c_void>(),
        )
    };
    let pe = if pa == 0 { 0 } else { last_errno() };
    if pa == 0 {
        // SAFETY: detaching the tracee just attached.
        unsafe {
            libc::ptrace(
                libc::PTRACE_DETACH,
                bystander,
                std::ptr::null_mut::<libc::c_void>(),
                std::ptr::null_mut::<libc::c_void>(),
            )
        };
    }
    r.push(("PTRACE", pe));
    wait_go();
    for (k, v) in r {
        say(&format!("{k} {v}"));
    }
    say("DONE");
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// `outsider <dir> <member pid>`: a process of another tree; on GO (sent
/// while the member's tree is stopping), does what the stop refuses members
/// and prints each errno at once, then `DONE`.
fn helper_outsider(args: &[String]) {
    let dir = PathBuf::from(&args[0]);
    let member: libc::pid_t = args[1].parse().unwrap();
    say(&format!("READY {}", std::process::id()));
    wait_go();
    let f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("outsider"));
    say(&format!("WRITEOPEN {}", errno_of(&f)));
    let f = f.unwrap();
    say(&format!("WRITE {}", errno_of(&(&f).write(b"outsider"))));
    say(&format!("FTRUNCATE {}", errno_of(&f.set_len(PAGE as u64))));
    say(&format!(
        "MMAPSHARED {}",
        mmap_errno(f.as_raw_fd(), libc::PROT_READ | libc::PROT_WRITE)
    ));
    // SAFETY: fcntl on the descriptor just opened; the owner is this process.
    let so = unsafe { libc::fcntl(f.as_raw_fd(), libc::F_SETOWN, std::process::id() as libc::pid_t) };
    say(&format!("FSETOWN {}", rc_errno(so)));
    let fork = Command::new(sleep_bin()).arg("0").status();
    say(&format!("FORK {}", errno_of(&fork)));
    // SAFETY: a signal 0 (no signal) to a process the test started.
    let k0 = unsafe { libc::kill(member, 0) };
    say(&format!("SIG0 {}", rc_errno(k0)));
    say("DONE");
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

/// `clone_into <cgroup dir>`: on GO, `clone3(CLONE_INTO_CGROUP)` of a child
/// that pauses for good; prints `CLONE3 <errno> <child pid>`.
fn helper_clone_into(args: &[String]) {
    say(&format!("READY {}", std::process::id()));
    wait_go();
    let dir = fs::File::open(&args[0]).unwrap();
    let mut ca = CloneArgs {
        flags: CLONE_INTO_CGROUP,
        exit_signal: libc::SIGCHLD as u64,
        cgroup: dir.as_raw_fd() as u64,
        ..CloneArgs::default()
    };
    // SAFETY: clone3 with a valid argument struct and no stack: the child continues like fork
    // and calls only pause and _exit, which are async-signal-safe.
    let rc = unsafe { libc::syscall(libc::SYS_clone3, &raw mut ca, std::mem::size_of::<CloneArgs>()) };
    if rc == 0 {
        loop {
            // SAFETY: in the child; pause only waits for a signal.
            unsafe { libc::pause() };
        }
    }
    let err = if rc < 0 { last_errno() } else { 0 };
    say(&format!("CLONE3 {err} {}", rc.max(0)));
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

// ── Harness ─────────────────────────────────────────────────────────────────

fn which(name: &str) -> PathBuf {
    ["/usr/bin", "/bin"]
        .iter()
        .map(|d| Path::new(d).join(name))
        .find(|p| p.exists())
        .map_or_else(|| panic!("{name} not found"), |p| fs::canonicalize(p).unwrap())
}

fn assert_host_pidns() {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let nspid = status
        .lines()
        .find_map(|l| l.strip_prefix("NSpid:"))
        .map_or(1, |v| v.split_whitespace().count());
    assert_eq!(nspid, 1, "run in the host pid namespace (--pid=host)");
}

fn proc_cgroup(pid: u32) -> String {
    cgroup::parse_proc_cgroup(&fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap()).unwrap()
}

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

/// In a container the root cgroup holds the container's processes, which
/// blocks enabling controllers; they move to a leaf first.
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
        let _ = fs::write(init.join("cgroup.procs"), pid);
    }
}

/// The test's own cgroup with the test process in its `runner` child.
struct Scope {
    dir: PathBuf,
    rel: String,
    home: String,
}

impl Scope {
    fn new() -> Self {
        assert_host_pidns();
        prepare_cgroup_root();
        let name = format!(
            "prxsd-b0s-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let dir = Path::new(DEFAULT_CGROUP_ROOT).join(&name);
        fs::create_dir_all(dir.join("runner")).unwrap();
        let home = proc_cgroup(std::process::id());
        fs::write(dir.join("runner/cgroup.procs"), std::process::id().to_string()).unwrap();
        support::record_cgroup(dir.clone());
        Self {
            dir,
            rel: format!("/{name}"),
            home,
        }
    }

    fn layout(&self) -> CgroupLayout {
        CgroupLayout::system().with_slice_base(&self.rel)
    }

    fn placer(&self, mode: PlacementMode) -> TreePlacer {
        TreePlacer::new(self.layout(), mode).unwrap().with_scope(&self.rel)
    }

    /// A cgroup of the scope outside every tree cgroup.
    fn side(&self, name: &str) -> PathBuf {
        let d = self.dir.join(name);
        fs::create_dir_all(&d).unwrap();
        d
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

    /// Every line up to the one starting with `last` (that one excluded).
    fn lines_until(&self, last: &str) -> Vec<String> {
        const LIBTEST_LEAD: &str = "test helper_entry ... ";
        let deadline = Instant::now() + WAIT;
        let mut said = Vec::new();
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            match self.lines.recv_timeout(left) {
                Ok(l) => {
                    let l = l.strip_prefix(LIBTEST_LEAD).unwrap_or(&l).to_owned();
                    if l.starts_with(last) {
                        return said;
                    }
                    said.push(l);
                }
                Err(_) => break,
            }
        }
        panic!("helper {} never printed {last}: {said:?}", self.child.id());
    }

    fn go(&mut self) {
        self.stdin.write_all(b"GO\n").unwrap();
        self.stdin.flush().unwrap();
    }

    /// Reaps the helper after the stop killed it.
    fn reap(&mut self) {
        let _ = self.child.wait();
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The programs (taint and stop), the service, the scope and the guards of one test.
struct H {
    stop_rt: StopRuntime,
    rt: TaintRuntime,
    maps: TaintMaps,
    decision: TierDecision,
    dir: tempfile::TempDir,
    sleep: PathBuf,
    bystanders: Vec<Child>,
    svc: Option<TaintService>,
    scope: Scope,
    _watchdog: support::Watchdog,
    _serial: parking_lot::MutexGuard<'static, ()>,
}

impl H {
    /// Programs loaded and the service placing trees in the scope.
    fn new() -> Self {
        Self::build(true, false)
    }

    fn build(service: bool, kc11_trace: bool) -> Self {
        let serial = SERIAL.lock();
        let watchdog = support::Watchdog::arm();
        let scope = Scope::new();
        let decision = decision();
        assert_ne!(decision.tier, Tier::Off, "B0 is off on this kernel: {decision:?}");
        let mut opts = TaintOptions::from_decision(&decision);
        opts.pin_dir = PathBuf::from(format!(
            "/sys/fs/bpf/prx-sd-stoptest-{}-{}/v{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed),
            prx_sd_realtime::ebpf::loader::LAYOUT_VERSION
        ));
        opts.scope_cgroup = Some(scope.dir.clone());
        let rt = TaintRuntime::start(&opts).expect("taint programs load (root and BTF needed)");
        let mut sopts = StopOptions::from_decision(&decision);
        sopts.kc11_trace = kc11_trace;
        let stop_rt = StopRuntime::start(&rt, &sopts).expect("stop programs load");
        let maps = rt.maps().clone();
        let dir = tempfile::Builder::new().prefix("b0-l4-").tempdir().unwrap();
        let sleep = dir.path().join("sleep");
        fs::copy(which("sleep"), &sleep).unwrap();
        fs::set_permissions(&sleep, fs::Permissions::from_mode(0o755)).unwrap();
        let svc = service.then(|| {
            let mode = if decision.tier == Tier::Tier1 {
                PlacementMode::Leaf
            } else {
                PlacementMode::Slice
            };
            TaintService::start(maps.clone(), scope.placer(mode), None).unwrap()
        });
        Self {
            stop_rt,
            rt,
            maps,
            decision,
            dir,
            sleep,
            bystanders: Vec::new(),
            svc,
            scope,
            _watchdog: watchdog,
            _serial: serial,
        }
    }

    fn tier1(&self) -> bool {
        self.decision.tier == Tier::Tier1
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// Runs an untrusted copy of this test binary in a helper mode: a governed tree.
    fn helper(&self, mode: &str, args: &[&str]) -> Helper {
        let copy = self.path("helper-copy");
        if !copy.exists() {
            fs::copy(std::env::current_exe().unwrap(), &copy).unwrap();
            fs::set_permissions(&copy, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut cmd = Command::new(&copy);
        cmd.args([
            "--exact",
            "helper_entry",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("PRXSD_STOP_HELPER", mode)
        .env("PRXSD_STOP_ARGS", args.join("\u{1f}"))
        .env("PRXSD_SLEEP", &self.sleep)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
        let mut child = support::spawn_grouped(&mut cmd).unwrap();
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

    /// An ungoverned `sleep` of the test in a process group of its own.
    fn bystander(&mut self) -> (u32, u64) {
        let c = support::spawn_grouped(Command::new(which("sleep")).arg("60").stdin(Stdio::null())).unwrap();
        let pid = c.id();
        self.bystanders.push(c);
        let start = wait_some(|| support::start_time(pid));
        (pid, start)
    }

    fn wait_governed(&self, pid: u32) -> ProcTrust {
        wait_some(|| self.maps.lookup_pid(pid).ok().flatten().filter(ProcTrust::governed))
    }

    /// Waits until the tree's root is in its tree cgroup and the cgroup is recorded.
    fn wait_placed(&self, pid: u32, tree_id: u64) -> PathBuf {
        let rel = wait_some(|| {
            let cg = proc_cgroup(pid);
            is_tree_cgroup(&cg, tree_id).then_some(cg)
        });
        wait_some(|| self.maps.tree_cgroup(tree_id).ok().flatten());
        Path::new(DEFAULT_CGROUP_ROOT).join(rel.trim_start_matches('/'))
    }

    fn ops(&self) -> ProcStopOps<TaintTreeSource> {
        ProcStopOps::new(
            TaintTreeSource::new(self.maps.clone(), self.stop_rt.kernel_refusals()),
            self.scope.layout(),
        )
    }

    fn config(&self) -> StopConfig {
        prx_sd_realtime::ebpf::stop_config(&self.decision)
    }

    /// Sets `TS_STOPPING` (t0) and runs the stop, as `StopHandle::request` and the worker do.
    fn stop(&self, tree_id: u64, cfg: &StopConfig) -> StopReport<std::os::fd::OwnedFd> {
        let mut ops = self.ops();
        let t0 = Instant::now();
        assert!(ops.mark_stopping(tree_id).unwrap(), "the tree has a tree_state");
        run_stop(
            &mut ops,
            &StopRequest {
                tree_id,
                cause: StopCause::RuleM,
                t0,
            },
            cfg,
        )
    }

    /// Members of `tree_id` the iterator still lists that run.
    fn running_members(&self, tree_id: u64) -> Vec<u32> {
        self.maps
            .members()
            .unwrap()
            .into_iter()
            .filter(|r| r.tree_id == tree_id)
            .filter(|r| {
                let m = TreeMember {
                    tgid: r.tgid,
                    start_boottime: r.start_boottime,
                    cgroup_id: r.cgroup_id,
                    flags: r.flags,
                    uid: r.uid,
                };
                self.ops().liveness(&m) == Liveness::Running
            })
            .map(|r| r.tgid)
            .collect()
    }

    fn counter(&self, idx: u32) -> i64 {
        self.stop_rt.counter(idx).unwrap()
    }
}

impl Drop for H {
    fn drop(&mut self) {
        drop(self.svc.take());
        for c in &mut self.bystanders {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = self.stop_rt.unpin_all();
        let _ = self.rt.unpin_all();
        if let Some(parent) = self.rt.pin_dir().parent() {
            let _ = fs::remove_dir(parent);
        }
    }
}

fn wait_some<T>(mut f: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(Instant::now() < deadline, "condition never held");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn is_tree_cgroup(cg: &str, tree_id: u64) -> bool {
    cg.ends_with(&format!("/t{tree_id:016x}")) || cg.ends_with(&format!("/sd-tree-{tree_id:016x}"))
}

fn cgroup_id(dir: &Path) -> u64 {
    fs::metadata(dir).unwrap().ino()
}

fn assert_gone(h: &H, rep: &StopReport<std::os::fd::OwnedFd>) {
    assert!(rep.gone(), "the stop finished: {rep:?}");
    assert!(
        rep.gone_within(X7_BOUND),
        "X7: no member runs 1 s after t0: {:?}",
        rep.timings
    );
    assert!(
        h.running_members(rep.tree_id).is_empty(),
        "no member with the tree id runs: {:?}",
        h.running_members(rep.tree_id)
    );
}

/// Starts a governed `tree` helper with `n` `sleep` children and one `sh`
/// (with its own `sleep`), placed in its tree cgroup; returns the helper, the
/// tree id, the tree cgroup and the pids of the helper's children.
fn placed_tree(h: &H, n: usize) -> (Helper, u64, PathBuf, Vec<u32>) {
    let helper = h.helper("tree", &[&n.to_string()]);
    let line = helper.expect("READY ");
    let pids: Vec<u32> = line.split_whitespace().skip(1).map(|p| p.parse().unwrap()).collect();
    let tree_id = h.wait_governed(helper.pid()).tree_id;
    let dir = h.wait_placed(helper.pid(), tree_id);
    for p in &pids {
        assert_eq!(h.wait_governed(*p).tree_id, tree_id, "{p} is a member");
    }
    (helper, tree_id, dir, pids)
}

// ── The stop sequence (design 3.7 steps 1 to 3, X7) ─────────────────────────

#[test]
#[ignore = "root only: BPF and cgroupfs; run in the rootful container"]
fn m_tree_gone_within_one_second() {
    let h = H::new();
    let (mut helper, tree_id, dir, pids) = placed_tree(&h, 3);
    let starts: Vec<(u32, u64)> = pids.iter().map(|p| (*p, support::start_time(*p).unwrap())).collect();
    let rep = h.stop(tree_id, &h.config());
    assert_gone(&h, &rep);
    assert_eq!(rep.cgroup.as_ref().map(|c| c.path.clone()), Some(dir));
    assert_eq!(rep.cgroup_kill, CgroupKill::Used);
    if h.config().cgroup_freezer {
        assert_eq!(rep.freeze, FreezeOutcome::Cgroup { confirmed: true });
    }
    for (p, s) in starts {
        assert!(!support::running(p, s), "member {p} still runs");
    }
    // Every member had its executable captured while frozen (B0-L5 quarantine input).
    let root = rep.members.iter().find(|m| m.member.tgid == helper.pid()).unwrap();
    assert!(root.exe.is_some(), "the root's executable was captured");
    helper.reap();
}

#[test]
#[ignore = "root only: BPF and cgroupfs; run in the rootful container"]
fn m_freeze_includes_late_fork() {
    let h = H::new();
    let mut helper = h.helper("forker", &[]);
    let pid: u32 = helper.expect("READY ").parse().unwrap();
    let tree_id = h.wait_governed(pid).tree_id;
    h.wait_placed(pid, tree_id);
    helper.go();
    // Let it fork a while, so forks race the freeze.
    wait_some(|| (h.running_members(tree_id).len() >= 10).then_some(()));
    let before = h.running_members(tree_id).len();
    let mut ops = Observe::new(h.ops(), tree_id);
    let rep = observed_stop(&mut ops, tree_id, &h.config());
    assert_gone(&h, &rep);
    assert!(
        rep.members.len() >= before,
        "every member forked up to the freeze was seen ({} < {before})",
        rep.members.len()
    );
    assert_eq!(rep.cgroup_kill, CgroupKill::Used);
    if rep.freeze == (FreezeOutcome::Cgroup { confirmed: true }) {
        // The forks that raced the freeze were frozen with the tree, not left running.
        let at_freeze = ops.at_freeze.expect("the freeze was observed");
        let kill = ops.at_kill.as_ref().expect("cgroup.kill was observed");
        assert!(kill.frozen, "cgroup.events shows frozen 1 at cgroup.kill");
        assert!(
            kill.running.is_empty(),
            "no task in the tree cgroup runs at cgroup.kill: {:?}",
            kill.running
        );
        assert!(
            kill.members >= at_freeze,
            "the members at the kill include every one at the freeze ({} < {at_freeze})",
            kill.members
        );
    }
    // Nothing forked after the freeze or the kill escaped: the cgroup is empty.
    if let Some(cg) = &rep.cgroup
        && cg.path.exists()
    {
        assert_eq!(cgroup::procs(&cg.path).unwrap_or_default(), Vec::<u32>::new());
    }
    helper.reap();
}

#[test]
#[ignore = "root only: BPF and cgroupfs; run in the rootful container"]
fn sigstop_fallback_without_cgroup() {
    // No service: the tree is never placed, so it has no cgroup to freeze.
    let h = H::build(false, false);
    let helper = h.helper("tree", &["2"]);
    let line = helper.expect("READY ");
    let pids: Vec<u32> = line.split_whitespace().map(|p| p.parse().unwrap()).collect();
    let tree_id = h.wait_governed(helper.pid()).tree_id;
    for p in &pids {
        h.wait_governed(*p);
    }
    let mut ops = Observe::new(h.ops(), tree_id);
    let rep = observed_stop(&mut ops, tree_id, &h.config());
    assert_gone(&h, &rep);
    assert_eq!(rep.freeze, FreezeOutcome::NoCgroup);
    assert_eq!(rep.cgroup_kill, CgroupKill::NoCgroup);
    assert!(rep.degraded.contains(&StopDegradation::FreezeBySigstop));
    assert!(rep.sigstopped >= pids.len(), "{rep:?}\n{}", members_facts(&rep));
    // Every member was stopped (state T) before the first SIGKILL.
    let states = ops.stopped_at_first_kill.unwrap();
    assert_ne!(states.len(), 0);
    for (pid, st) in states {
        assert_eq!(st, Some('T'), "member {pid} was not stopped before the kill");
    }
    // The same with the freezer switched off on a placed tree.
    drop(helper);
    drop(h);
    let h2 = H::new();
    let (mut helper2, tree2, _dir, _) = placed_tree(&h2, 1);
    let cfg = StopConfig {
        cgroup_freezer: false,
        ..h2.config()
    };
    let rep2 = h2.stop(tree2, &cfg);
    assert_gone(&h2, &rep2);
    assert_eq!(rep2.freeze, FreezeOutcome::NoFreezer);
    helper2.reap();
}

/// What the tree cgroup looked like when `cgroup.kill` was written.
#[derive(Debug)]
struct AtKill {
    /// `frozen 1` in `cgroup.events`.
    frozen: bool,
    /// Tasks in the cgroup (and below it) in state `R`.
    running: Vec<u32>,
    /// Members the iterator listed.
    members: usize,
}

/// [`ProcStopOps`] that notes the state of every member at the first
/// `SIGKILL`, the member count right after the freeze, and the tree cgroup
/// at `cgroup.kill`.
struct Observe {
    inner: ProcStopOps<TaintTreeSource>,
    tree_id: u64,
    stopped_at_first_kill: Option<Vec<(u32, Option<char>)>>,
    at_freeze: Option<usize>,
    at_kill: Option<AtKill>,
}

impl Observe {
    fn new(inner: ProcStopOps<TaintTreeSource>, tree_id: u64) -> Self {
        Self {
            inner,
            tree_id,
            stopped_at_first_kill: None,
            at_freeze: None,
            at_kill: None,
        }
    }
}

/// Sets `TS_STOPPING` and runs the stop through `ops`.
fn observed_stop(ops: &mut Observe, tree_id: u64, cfg: &StopConfig) -> StopReport<std::os::fd::OwnedFd> {
    let t0 = Instant::now();
    assert!(ops.mark_stopping(tree_id).unwrap());
    run_stop(
        ops,
        &StopRequest {
            tree_id,
            cause: StopCause::RuleK,
            t0,
        },
        cfg,
    )
}

impl StopOps for Observe {
    type Exe = std::os::fd::OwnedFd;
    type Capture = ProcExeCapture;
    fn now(&self) -> Instant {
        self.inner.now()
    }
    fn sleep(&mut self, d: Duration) {
        self.inner.sleep(d);
    }
    fn mark_stopping(&mut self, t: u64) -> anyhow::Result<bool> {
        self.inner.mark_stopping(t)
    }
    fn mark_frozen(&mut self, t: u64) -> anyhow::Result<()> {
        self.inner.mark_frozen(t)
    }
    fn members(&mut self, t: u64) -> anyhow::Result<Vec<TreeMember>> {
        self.inner.members(t)
    }
    fn tree_cgroup(&mut self, t: u64, m: &[TreeMember]) -> Option<prx_sd_realtime::stop::TreeCgroup> {
        self.inner.tree_cgroup(t, m)
    }
    fn freeze(&mut self, cg: &prx_sd_realtime::stop::TreeCgroup) -> std::io::Result<()> {
        self.inner.freeze(cg)?;
        self.at_freeze = Some(self.inner.members(self.tree_id).as_ref().map_or(0, Vec::len));
        Ok(())
    }
    fn frozen(&mut self, cg: &prx_sd_realtime::stop::TreeCgroup) -> std::io::Result<bool> {
        self.inner.frozen(cg)
    }
    fn thaw(&mut self, cg: &prx_sd_realtime::stop::TreeCgroup) -> std::io::Result<()> {
        self.inner.thaw(cg)
    }
    fn procs(&mut self, cg: &prx_sd_realtime::stop::TreeCgroup) -> std::io::Result<Vec<u32>> {
        self.inner.procs(cg)
    }
    fn cgroup_kill(&mut self, cg: &prx_sd_realtime::stop::TreeCgroup) -> std::io::Result<()> {
        let frozen = cgroup::events(&cg.path).is_ok_and(|e| e.frozen);
        let running = cgroup::procs_below(&cg.path)
            .unwrap_or_default()
            .into_iter()
            .filter(|p| support::state(*p) == Some('R'))
            .collect();
        let members = self.inner.members(self.tree_id).as_ref().map_or(0, Vec::len);
        self.at_kill = Some(AtKill {
            frozen,
            running,
            members,
        });
        self.inner.cgroup_kill(cg)
    }
    fn signal(&mut self, m: &TreeMember, sig: StopSignal) -> Delivery {
        if sig == StopSignal::Kill && self.stopped_at_first_kill.is_none() {
            let all = self.inner.members(self.tree_id).unwrap_or_default();
            self.stopped_at_first_kill = Some(
                all.iter()
                    .filter(|x| self.inner.liveness(x) == Liveness::Running)
                    .map(|x| (x.tgid, support::state(x.tgid)))
                    .collect(),
            );
        }
        self.inner.signal(m, sig)
    }
    fn liveness(&mut self, m: &TreeMember) -> Liveness {
        self.inner.liveness(m)
    }
    fn same_process(&mut self, m: &TreeMember) -> bool {
        self.inner.same_process(m)
    }
    fn tracers(&mut self, m: &TreeMember) -> Vec<u32> {
        self.inner.tracers(m)
    }
    fn capturer(&self) -> ProcExeCapture {
        self.inner.capturer()
    }
    fn kernel_refusals(&self) -> KernelRefusals {
        self.inner.kernel_refusals()
    }
}

#[test]
#[ignore = "root only: BPF and cgroupfs; run in the rootful container"]
fn m_kill_sweeps_tree_id_after_cgroup_kill() {
    let h = H::new();
    let (mut helper, tree_id, _dir, pids) = placed_tree(&h, 2);
    // A member outside the tree cgroup (as tainted root in tier 2 can move
    // one): the test, not governed, moves it to a side cgroup of the scope.
    let side = h.scope.side("side");
    let moved = pids[0];
    let moved_start = support::start_time(moved).unwrap();
    fs::write(side.join("cgroup.procs"), moved.to_string()).unwrap();
    let side_id = cgroup_id(&side);
    wait_some(|| {
        let r = h.maps.members().ok()?;
        r.iter()
            .any(|r| r.tgid == moved && r.cgroup_id == side_id)
            .then_some(())
    });
    let rep = h.stop(tree_id, &h.config());
    assert_gone(&h, &rep);
    assert_eq!(rep.cgroup_kill, CgroupKill::Used, "cgroup.kill was used first");
    assert!(
        rep.killed >= 1,
        "the sweep killed the member outside the cgroup: {rep:?}\n{}",
        members_facts(&rep)
    );
    assert!(!support::running(moved, moved_start));
    helper.reap();
}

#[test]
#[ignore = "root only: BPF and cgroupfs; run in the rootful container"]
fn clone_into_cgroup_member_still_killed() {
    let h = H::new();
    let side = h.scope.side("elsewhere");
    let mut helper = h.helper("clone_into", &[side.to_str().unwrap()]);
    let _ = helper.expect("READY ");
    let tree_id = h.wait_governed(helper.pid()).tree_id;
    // Placed first, so the clone leaves the tree cgroup (the placer moves members in).
    h.wait_placed(helper.pid(), tree_id);
    helper.go();
    let r = helper.expect("CLONE3 ");
    let mut it = r.split_whitespace();
    let errno: i32 = it.next().unwrap().parse().unwrap();
    let child: u32 = it.next().unwrap().parse().unwrap();
    if h.tier1() {
        assert_eq!(errno, EPERM, "tier 1 refuses CLONE_INTO_CGROUP for a member");
    } else {
        assert_eq!(errno, 0, "tier 2: the clone into another cgroup succeeds");
        assert_eq!(proc_cgroup(child), format!("{}/elsewhere", h.scope.rel));
        assert_eq!(h.wait_governed(child).tree_id, tree_id, "the clone carries the tree id");
    }
    let child_start = (child != 0).then(|| support::start_time(child).unwrap());
    let rep = h.stop(tree_id, &h.config());
    assert_gone(&h, &rep);
    if let Some(s) = child_start {
        assert!(
            !support::running(child, s),
            "the clone outside the tree cgroup was killed"
        );
    }
    helper.reap();
}

#[test]
#[ignore = "root only: BPF and cgroupfs; run in the rootful container"]
fn rule_m_kill_spares_foreign_tasks_in_tree_cgroup() {
    let mut h = H::new();
    let (mut helper, tree_id, dir, _pids) = placed_tree(&h, 1);
    // A foreign process moved into the tree cgroup by root: no tree id.
    let (foreign, fstart) = h.bystander();
    fs::write(dir.join("cgroup.procs"), foreign.to_string()).unwrap();
    let rep = h.stop(tree_id, &h.config());
    assert_gone(&h, &rep);
    assert_eq!(rep.cgroup_kill, CgroupKill::SkippedForeign(vec![foreign]));
    assert!(support::running(foreign, fstart), "the foreign process was spared");
    if h.config().cgroup_freezer {
        assert!(
            !cgroup::events(&dir).unwrap().frozen,
            "the tree cgroup was thawed for the foreign process"
        );
    }
    assert!(rep.members.iter().all(|m| m.member.tgid != foreign));
    helper.reap();
}

// ── pidfd kill (P010 X2) ────────────────────────────────────────────────────

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn kill_uses_pidfd_and_survives_pid_reuse() {
    let mut h = H::new();
    let (mut helper, tree_id, _dir, _pids) = placed_tree(&h, 1);
    let mut ops = h.ops();
    let root = ops
        .members(tree_id)
        .unwrap()
        .into_iter()
        .find(|m| m.tgid == helper.pid())
        .unwrap();
    // A record whose pid now names another process (pid reuse): the start
    // time does not match, so nothing is signalled.
    let (other, ostart) = h.bystander();
    let stale = TreeMember {
        tgid: other,
        start_boottime: root.start_boottime,
        ..root
    };
    assert_eq!(ops.signal(&stale, StopSignal::Kill), Delivery::Gone);
    assert_eq!(ops.liveness(&stale), Liveness::Exited);
    assert!(
        support::running(other, ostart),
        "the process behind the reused pid lives"
    );
    // The real member: killed through its pidfd.
    assert_eq!(ops.liveness(&root), Liveness::Running);
    let d = ops.signal(&root, StopSignal::Kill);
    let pidfd_diag = if d == Delivery::Sent {
        String::new()
    } else {
        // SAFETY: SYS_pidfd_open with a positive pid and flags = 0.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, root.tgid, 0u32) };
        if fd >= 0 {
            // SAFETY: closing the valid descriptor returned by SYS_pidfd_open.
            unsafe { libc::close(fd as libc::c_int) };
            "direct pidfd_open=ok".to_owned()
        } else {
            format!("direct pidfd_open={}", std::io::Error::last_os_error())
        }
    };
    assert_eq!(
        d,
        Delivery::Sent,
        "{}; own entry {:?}; {}",
        kill_facts(&root),
        h.maps.lookup_pid(std::process::id()),
        pidfd_diag
    );
    wait_some(|| (ops.liveness(&root) == Liveness::Exited).then_some(()));
    helper.reap();
    // Reaped: the pid may be reused now; the record still never matches.
    assert_eq!(ops.signal(&root, StopSignal::Kill), Delivery::Gone);
}

// ── Refusals while stopping (design 3.7 step 1, M14) ────────────────────────

/// Sets `TS_STOPPING` on a governed `attempts` helper, lets it try every
/// refused operation, clears the flag and returns its errnos.
/// The errnos of each refused operation, then two counters.
type Attempts = (Vec<(String, i32)>, i64, i64);

fn attempts(h: &mut H) -> Option<Attempts> {
    if !h.tier1() {
        assert!(!h.stop_rt.refusals_in_kernel(), "tier 2 attaches no stop refusals");
        eprintln!("skipped: tier 1 only (this kernel runs {:?})", h.decision.tier);
        return None;
    }
    fs::write(h.path("victim"), b"data").unwrap();
    fs::write(h.path("victim2"), HELD).unwrap();
    fs::write(h.path("other"), b"data").unwrap();
    let (bystander, _) = h.bystander();
    let dir = h.dir.path().to_str().unwrap().to_owned();
    let mut helper = h.helper("attempts", &[&dir, &bystander.to_string()]);
    let line = helper.expect("READY ");
    let ids: Vec<u32> = line.split_whitespace().map(|p| p.parse().unwrap()).collect();
    let tree_id = h.wait_governed(ids[0]).tree_id;
    assert_eq!(h.wait_governed(ids[1]).tree_id, tree_id, "the sleep child is a member");
    let before_sig = h.counter(STOP_CNT_SIGNAL);
    let before_ptrace = h.counter(STOP_CNT_PTRACE);
    assert!(
        TaintTreeSource::new(h.maps.clone(), KernelRefusals::Full)
            .mark_stopping(tree_id)
            .unwrap()
    );
    helper.go();
    wait_some(|| (h.counter(STOP_CNT_PTRACE) > before_ptrace).then_some(()));
    h.maps.clear_tree_flags(tree_id, taint::TS_STOPPING).unwrap();
    helper.go();
    let keys = [
        "WRITEOPEN",
        "TRUNC",
        "UNLINK",
        "RENAME",
        "CONNECT",
        "FORK",
        "SIG0OUT",
        "SIGTERMOUT",
        "SIGCONTIN",
        "SIG0IN",
        "HELDWRITE",
        "PWRITE",
        "FALLOCATE",
        "FTRUNCATE",
        "FSETOWN",
        "FSETSIG",
        "FASYNC",
        "MMAPSHARED",
        "MPROTECT",
        "PTRACE",
    ];
    // The helper prints in its own order: gather every line up to DONE.
    let said = helper.lines_until("DONE");
    let out = keys
        .iter()
        .map(|k| {
            let v = said
                .iter()
                .find_map(|l| l.strip_prefix(&format!("{k} ")))
                .unwrap_or_else(|| panic!("helper never printed {k}: {said:?}"));
            ((*k).to_owned(), v.trim().parse().unwrap())
        })
        .collect();
    Some((out, before_sig, before_ptrace))
}

#[test]
#[ignore = "root only: BPF; run in the rootful container (tier 1)"]
fn stopping_tree_refused_writes_and_forks() {
    let mut h = H::new();
    let counters = [
        STOP_CNT_WRITE,
        STOP_CNT_UNLINK,
        STOP_CNT_RENAME,
        STOP_CNT_CONNECT,
        STOP_CNT_FORK,
        STOP_CNT_SIGIO,
        STOP_CNT_MMAP,
    ];
    let c0: Vec<i64> = counters.iter().map(|i| h.counter(*i)).collect();
    let Some((r, before_sig, before_ptrace)) = attempts(&mut h) else {
        return;
    };
    let get = |k: &str| r.iter().find(|(n, _)| n == k).unwrap().1;
    for k in [
        "WRITEOPEN",
        "TRUNC",
        "UNLINK",
        "RENAME",
        "CONNECT",
        "FORK",
        "SIG0OUT",
        "SIGTERMOUT",
        "HELDWRITE",
        "PWRITE",
        "FALLOCATE",
        "FTRUNCATE",
        "FSETOWN",
        "FSETSIG",
        "FASYNC",
        "MMAPSHARED",
        "MPROTECT",
        "PTRACE",
    ] {
        assert_eq!(get(k), EPERM, "{k} refused while stopping");
    }
    assert_eq!(get("SIG0IN"), 0, "a signal inside the tree stays allowed");
    let c1: Vec<i64> = counters.iter().map(|i| h.counter(*i)).collect();
    for (i, (a, b)) in c0.iter().zip(&c1).enumerate() {
        assert!(b > a, "counter {} counted the refusal", counters[i]);
    }
    // Write-open, O_TRUNC, held write, pwrite, fallocate, ftruncate.
    assert!(c1[0] >= c0[0] + 6, "every write was counted: {} -> {}", c0[0], c1[0]);
    assert!(c1[5] >= c0[5] + 3, "F_SETOWN, F_SETSIG and O_ASYNC were counted");
    assert!(c1[6] >= c0[6] + 2, "mmap and mprotect were counted");
    assert!(h.counter(STOP_CNT_SIGNAL) >= before_sig + 2);
    assert!(h.counter(STOP_CNT_PTRACE) > before_ptrace);
    // The files are untouched, the one written through the held descriptor included.
    assert_eq!(fs::read(h.path("victim")).unwrap(), b"data");
    assert_eq!(fs::read(h.path("victim2")).unwrap(), HELD, "victim2 is byte-identical");
    assert!(h.path("other").exists() && !h.path("renamed").exists());
}

#[test]
#[ignore = "root only: BPF; run in the rootful container (tier 1)"]
fn stopping_tree_sigcont_refused_t1() {
    let mut h = H::new();
    let before = h.counter(STOP_CNT_SIGCONT);
    let Some((r, _, _)) = attempts(&mut h) else {
        return;
    };
    let get = |k: &str| r.iter().find(|(n, _)| n == k).unwrap().1;
    assert_eq!(get("SIGCONTIN"), EPERM, "SIGCONT refused even inside the tree");
    assert!(h.counter(STOP_CNT_SIGCONT) > before);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container (tier 1)"]
fn stopping_tree_sigcont_from_non_member_refused_t1() {
    let h = H::new();
    if !h.tier1() {
        eprintln!("skipped: tier 1 only (this kernel runs {:?})", h.decision.tier);
        return;
    }
    let (mut helper, tree_id, _dir, pids) = placed_tree(&h, 1);
    let member = pids[0];
    let before = h.counter(STOP_CNT_SIGCONT);
    assert!(
        TaintTreeSource::new(h.maps.clone(), KernelRefusals::Full)
            .mark_stopping(tree_id)
            .unwrap()
    );
    // From a process that is neither a member nor the service: a shell of the test.
    let st = Command::new("/bin/sh")
        .args(["-c", &format!("kill -s CONT {member}")])
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!st.success(), "SIGCONT to a member of a stopping tree is refused");
    assert!(h.counter(STOP_CNT_SIGCONT) > before, "the refusal was counted");
    // The service (sd_tgid is this test process) may still send it.
    // SAFETY: a signal to a process this test started.
    let rc = unsafe { libc::kill(member as libc::pid_t, libc::SIGCONT) };
    assert_eq!(rc, 0, "the service is not refused");
    let rep = h.stop(tree_id, &h.config());
    assert_gone(&h, &rep);
    helper.reap();
}

#[test]
#[ignore = "root only: BPF; run in the rootful container (tier 1)"]
fn stopping_tree_refusals_spare_non_members_t1() {
    let h = H::new();
    if !h.tier1() {
        eprintln!("skipped: tier 1 only (this kernel runs {:?})", h.decision.tier);
        return;
    }
    let (mut helper, tree_id, _dir, pids) = placed_tree(&h, 1);
    let dir = h.dir.path().to_str().unwrap().to_owned();
    let mut outsider = h.helper("outsider", &[&dir, &pids[0].to_string()]);
    let opid: u32 = outsider.expect("READY ").parse().unwrap();
    assert_ne!(
        h.wait_governed(opid).tree_id,
        tree_id,
        "the outsider is a tree of its own"
    );
    assert!(
        TaintTreeSource::new(h.maps.clone(), KernelRefusals::Full)
            .mark_stopping(tree_id)
            .unwrap()
    );
    outsider.go();
    for k in [
        "WRITEOPEN",
        "WRITE",
        "FTRUNCATE",
        "MMAPSHARED",
        "FSETOWN",
        "FORK",
        "SIG0",
    ] {
        assert_eq!(
            outsider.expect(&format!("{k} ")),
            "0",
            "{k} by a non-member while another tree stops"
        );
    }
    let _ = outsider.expect("DONE");
    let rep = h.stop(tree_id, &h.config());
    assert_gone(&h, &rep);
    assert!(rep.members.iter().all(|m| m.member.tgid != opid));
    assert_eq!(
        support::state(opid).map(|c| c != 'Z'),
        Some(true),
        "the outsider still runs"
    );
    helper.reap();
}

// ── KC-11 ───────────────────────────────────────────────────────────────────

#[test]
#[ignore = "root only: BPF and cgroupfs; run in the rootful container"]
fn kc11_cgroup_kill_bypasses_task_kill() {
    let mut h = H::build(false, true);
    let target = h.scope.side("kc11");
    // Control: a pidfd SIGKILL goes through security_task_kill.
    let (a, _) = h.bystander();
    fs::write(target.join("cgroup.procs"), a.to_string()).unwrap();
    h.stop_rt.set_kc11_target(a).unwrap();
    let c0 = h.counter(STOP_CNT_KC11);
    let pa = prx_sd_remediation::linux::ProcessRef::open(a, prx_sd_remediation::linux::ExpectedStart::Any)
        .unwrap()
        .unwrap();
    assert!(pa.signal(prx_sd_remediation::linux::ProcSignal::Kill).unwrap());
    assert!(pa.wait_exit(WAIT).unwrap());
    assert!(h.counter(STOP_CNT_KC11) > c0, "the trace sees a task kill");
    // cgroup.kill: the kernel signals without security_task_kill.
    let (b, bstart) = h.bystander();
    fs::write(target.join("cgroup.procs"), b.to_string()).unwrap();
    h.stop_rt.set_kc11_target(b).unwrap();
    let c1 = h.counter(STOP_CNT_KC11);
    cgroup::kill(&target).unwrap();
    wait_some(|| (!support::running(b, bstart)).then_some(()));
    assert_eq!(
        h.counter(STOP_CNT_KC11),
        c1,
        "KC-11: cgroup.kill bypasses security_task_kill"
    );
    h.stop_rt.set_kc11_target(0).unwrap();
}

// ── The worker (B0-L5 interface) ────────────────────────────────────────────

#[test]
#[ignore = "root only: BPF and cgroupfs; run in the rootful container"]
fn stop_worker_runs_requested_stop_and_reports() {
    let h = H::new();
    let (mut helper, tree_id, _dir, _pids) = placed_tree(&h, 1);
    let (tx, rx) = mpsc::channel();
    let source = TaintTreeSource::new(h.maps.clone(), h.stop_rt.kernel_refusals());
    let marker: Arc<dyn StoppingMarker> = Arc::new(source.clone());
    let (mut worker, handle) = StopWorker::spawn(
        ProcStopOps::new(source, h.scope.layout()),
        h.config(),
        marker,
        move |r: StopReport<std::os::fd::OwnedFd>| {
            let _ = tx.send(r);
        },
    )
    .unwrap();
    assert!(handle.request(tree_id, StopCause::RuleK));
    let rep = rx.recv_timeout(WAIT).unwrap();
    assert_eq!((rep.tree_id, rep.cause), (tree_id, StopCause::RuleK));
    assert_gone(&h, &rep);
    worker.stop();
    helper.reap();
}
