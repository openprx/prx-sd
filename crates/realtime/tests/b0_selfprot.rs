//! B0-L2S self-protection: the named tests of design
//! `P000-B0-default-protection-design.md` (revision 6.1), section 10.2, row
//! B0-L2S, and the kernel claims KC-12 and KC-15.
//!
//! Root only (BPF, cgroupfs, mount), so every test is ignored and runs in the
//! disposable VM lane, never on a shared host:
//!
//! ```text
//! cargo test -p prx-sd-realtime --features ebpf --test b0_selfprot -- --ignored --test-threads=1
//! ```
//!
//! **Scope and bounds.** Every test runs inside its own cgroup
//! (`/sys/fs/cgroup/prxsd-sp-<pid>-<n>/runner`), loads the programs with that
//! cgroup as `scope_cgroup`, and pins under `/sys/fs/bpf/prx-sd-test-<pid>-<n>/`.
//! A watchdog bounds each test: after [`WATCHDOG_BOUND`] it kills the scope
//! (stopped processes included) and ends the test process.
//!
//! **Harmless operations only.** Every operation a test expects to be refused
//! is chosen so that it changes nothing if the refusal fails: a kernel value
//! is written back with its current value, `sysrq` gets `h` (help text in the
//! kernel log), mounts and unmounts target instances the test mounted itself,
//! a cgroup kill targets a sacrificial cgroup, a `binfmt_misc` registration
//! uses a `prxsdt` name the test removes. The test process stays ungoverned;
//! every governed process is a child running an untrusted copy of this test
//! binary (helper mode `ops`), which runs as root and is therefore tainted
//! root. Inert only: nothing is downloaded, nothing with virus behaviour runs.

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
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use libbpf_rs::{MapCore as _, MapFlags, MapHandle};
use prx_sd_realtime::cgroup::DEFAULT_CGROUP_ROOT;
use prx_sd_realtime::ebpf::pin::monotonic_ns;
use prx_sd_realtime::ebpf::{ArmAt, TaintMaps, TaintOptions, TaintRuntime};
use prx_sd_realtime::ebpf::{loader::LAYOUT_VERSION, probe};
use prx_sd_realtime::selfprot::{
    self as sp, ABSENT_DELIBERATE, ABSENT_EXIT, ABSENT_NONE, PT_STOP_ABSENT, SPC_ABSENT_ENTERED, StartKind,
};
use prx_sd_realtime::taint::{self, ObjKey, TRUST_ANY_UID, Tier, TierDecision, TrustClass};

static SERIAL: parking_lot::Mutex<()> = parking_lot::const_mutex(());
static SEQ: AtomicU32 = AtomicU32::new(0);

const WAIT: Duration = Duration::from_secs(5);
/// The longest one test may run before the watchdog ends it.
const WATCHDOG_BOUND: Duration = Duration::from_secs(90);

/// The bound in force: an hour while `PRX_SD_BPF_SWEEP` loads every
/// program of a refused object alone (the sweep of a failed load), or while
/// `PRX_SD_BPF_SMOKE` marks the load smoke (a load that leaves refused
/// programs out loads the object once per refused program).
fn watchdog_bound() -> Duration {
    if std::env::var_os("PRX_SD_BPF_SWEEP").is_some() || std::env::var_os("PRX_SD_BPF_SMOKE").is_some() {
        Duration::from_secs(3600)
    } else {
        WATCHDOG_BOUND
    }
}
const EPERM: i32 = 1;
const SEP: char = '\u{1f}';

// ── Helper process (an untrusted copy of this test binary) ──────────────────

/// Entry point of the helper modes. Does nothing unless `PRXSD_SP_HELPER` is
/// set, which only the tests below do when they run this binary again.
#[test]
#[ignore = "helper entry point; started by the tests themselves"]
fn helper_entry() {
    let Ok(mode) = std::env::var("PRXSD_SP_HELPER") else {
        return;
    };
    match mode.as_str() {
        "ops" => helper_ops(),
        "service" => helper_service(),
        other => panic!("unknown helper mode {other}"),
    }
}

fn say(line: &str) {
    println!("{line}");
    std::io::stdout().flush().unwrap();
}

fn errno_of<T>(r: &std::io::Result<T>) -> i32 {
    r.as_ref().err().map_or(0, |e| e.raw_os_error().unwrap_or(-1))
}

fn last_errno(rc: i64) -> i32 {
    if rc < 0 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    } else {
        0
    }
}

fn cstr(s: &str) -> CString {
    CString::new(s).unwrap()
}

/// One operation per input line (fields separated by U+001F); prints
/// `RES <errno>` after each (0: success). A process stopped or killed in the
/// middle prints nothing.
fn helper_ops() {
    say("READY");
    let stdin = std::io::stdin();
    let mut held: Vec<fs::File> = Vec::new();
    for line in stdin.lock().lines().map_while(Result::ok) {
        let p: Vec<&str> = line.split(SEP).collect();
        let r = match p[0] {
            "bpf" => {
                let cmd: i64 = p[1].parse().unwrap();
                let mut attr = [0u8; 128];
                // SAFETY: bpf(2) with a zeroed attribute buffer of the size given.
                let rc = unsafe { libc::syscall(libc::SYS_bpf, cmd, attr.as_mut_ptr(), attr.len()) };
                last_errno(rc)
            }
            "open_r" => errno_of(&fs::File::open(p[1])),
            "open_w" => errno_of(&fs::OpenOptions::new().write(true).open(p[1])),
            "hold_w" => {
                let f = fs::OpenOptions::new().write(true).open(p[1]);
                let e = errno_of(&f);
                if let Ok(f) = f {
                    held.push(f);
                }
                e
            }
            "write_held" => {
                let r = held.last_mut().map_or(Ok(()), |f| f.write_all(p[1].as_bytes()));
                errno_of(&r)
            }
            "write" => errno_of(
                &fs::OpenOptions::new()
                    .write(true)
                    .open(p[1])
                    .and_then(|mut f| f.write_all(p[2].as_bytes())),
            ),
            "create" => errno_of(
                &fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(p[1])
                    .and_then(|mut f| f.write_all(b"new")),
            ),
            "unlink" => errno_of(&fs::remove_file(p[1])),
            "symlink" => errno_of(&std::os::unix::fs::symlink(p[1], p[2])),
            "mkdir" => errno_of(&fs::create_dir(p[1])),
            "kill" => {
                let (pid, sig): (i32, i32) = (p[1].parse().unwrap(), p[2].parse().unwrap());
                // SAFETY: kill(2) with a pid and a signal number.
                let rc = unsafe { libc::kill(pid, sig) };
                last_errno(i64::from(rc))
            }
            "prlimit" => {
                // The target's own RLIMIT_NOFILE written back: harmless if the refusal fails.
                let pid: i32 = p[1].parse().unwrap();
                let mut cur = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                // SAFETY: prlimit(2) reading into a valid rlimit.
                let rc = unsafe { libc::prlimit(pid, libc::RLIMIT_NOFILE, std::ptr::null(), &raw mut cur) };
                if rc == 0 {
                    // SAFETY: prlimit(2) writing a valid rlimit.
                    let rc = unsafe { libc::prlimit(pid, libc::RLIMIT_NOFILE, &raw const cur, std::ptr::null_mut()) };
                    last_errno(i64::from(rc))
                } else {
                    last_errno(i64::from(rc))
                }
            }
            "ioctl" => {
                // A snapshot destruction command on an ordinary file: ENOTTY
                // if the refusal fails (no snapshot is named).
                let f = fs::File::open(p[1]);
                match f {
                    Ok(f) => {
                        let cmd: u64 = u64::from_str_radix(p[2], 16).unwrap();
                        let mut arg = vec![0u8; 4096];
                        // SAFETY: ioctl(2) on an open descriptor with a zeroed buffer of the
                        // largest argument size these commands take.
                        let rc =
                            unsafe { libc::ioctl(std::os::fd::AsRawFd::as_raw_fd(&f), cmd as _, arg.as_mut_ptr()) };
                        last_errno(i64::from(rc))
                    }
                    Err(e) => e.raw_os_error().unwrap_or(-1),
                }
            }
            "rename" => errno_of(&fs::rename(p[1], p[2])),
            "link" => errno_of(&fs::hard_link(p[1], p[2])),
            "connect" => errno_of(&std::os::unix::net::UnixStream::connect(p[1])),
            "connect_dgram" => {
                let s = std::os::unix::net::UnixDatagram::unbound();
                errno_of(&s.and_then(|s| s.connect(p[1])))
            }
            "listen_connect" => {
                // A listener of its own tree, then a connect to it (R3-6 own tree).
                let l = std::os::unix::net::UnixListener::bind(p[1]);
                let e = errno_of(&l);
                if e == 0 {
                    errno_of(&std::os::unix::net::UnixStream::connect(p[1]))
                } else {
                    e
                }
            }
            "mount" => {
                let (src, dst, ty) = (cstr(p[1]), cstr(p[2]), cstr(p[3]));
                // SAFETY: mount(2) with valid NUL-terminated strings and no data.
                let rc = unsafe { libc::mount(src.as_ptr(), dst.as_ptr(), ty.as_ptr(), 0, std::ptr::null()) };
                last_errno(i64::from(rc))
            }
            "umount" => {
                let dst = cstr(p[1]);
                // SAFETY: umount2(2) with a valid NUL-terminated path.
                let rc = unsafe { libc::umount2(dst.as_ptr(), libc::MNT_DETACH) };
                last_errno(i64::from(rc))
            }
            other => panic!("unknown op {other}"),
        };
        say(&format!("RES {r}"));
    }
}

/// A separate service process: starts the runtime on the pin directory and
/// scope the test passes, arms, prints `READY` and waits to be killed.
fn helper_service() {
    let decision = decision();
    let mut opts = TaintOptions::from_decision(&decision);
    opts.pin_dir = PathBuf::from(std::env::var("PRXSD_SP_PIN").unwrap());
    opts.scope_cgroup = Some(PathBuf::from(std::env::var("PRXSD_SP_SCOPE").unwrap()));
    opts.arm = ArmAt::Start;
    let mut rt = TaintRuntime::start(&opts).expect("service start");
    if rt.selfprot().is_none() {
        let _ = rt.unpin_all();
        panic!("self-protection loaded");
    }
    say("READY");
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

// ── Harness ─────────────────────────────────────────────────────────────────

fn decision() -> TierDecision {
    let report = probe::run_probes();
    let disable = std::env::var("PRXSD_TEST_DISABLE_FMOD_RET").is_ok_and(|v| v == "1");
    taint::decide_tier(&report, disable)
}

fn which(name: &str) -> PathBuf {
    ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
        .iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|p| p.exists())
        .map_or_else(|| panic!("{name} not found"), |p| fs::canonicalize(p).unwrap())
}

fn base_dir() -> PathBuf {
    std::env::var_os("PRXSD_TEST_DIR").map_or_else(std::env::temp_dir, PathBuf::from)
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

fn own_cgroup() -> String {
    let s = fs::read_to_string("/proc/self/cgroup").unwrap();
    s.lines().find_map(|l| l.strip_prefix("0::")).unwrap_or("/").to_owned()
}

/// The test's own cgroup with the test process moved into `runner`.
/// Dropping it moves the test process back and kills what is left inside.
struct Scope {
    dir: PathBuf,
    home: String,
}

impl Scope {
    fn new() -> Self {
        let status = fs::read_to_string("/proc/self/status").unwrap();
        let nspid = status
            .lines()
            .find_map(|l| l.strip_prefix("NSpid:"))
            .map_or(1, |v| v.split_whitespace().count());
        assert_eq!(
            nspid, 1,
            "run in the host pid namespace: kernel tgids must equal the test's pids"
        );
        let name = format!(
            "prxsd-sp-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let dir = Path::new(DEFAULT_CGROUP_ROOT).join(name);
        fs::create_dir_all(dir.join("runner")).unwrap();
        let home = own_cgroup();
        fs::write(dir.join("runner/cgroup.procs"), std::process::id().to_string()).unwrap();
        Self { dir, home }
    }

    /// A sibling cgroup inside the scope (a sacrificial target).
    fn child(&self, name: &str) -> PathBuf {
        let d = self.dir.join(name);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn kill_all(&self) {
        let _ = fs::write(self.dir.join("cgroup.kill"), "1");
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        let home = Path::new(DEFAULT_CGROUP_ROOT).join(self.home.trim_start_matches('/'));
        let _ = fs::write(home.join("cgroup.procs"), std::process::id().to_string());
        self.kill_all();
        std::thread::sleep(Duration::from_millis(100));
        remove_cgroup_tree(&self.dir);
    }
}

/// Bounds a test: after [`watchdog_bound()`] it kills every process of the
/// scope (stopped ones too) and ends the test process.
struct Watchdog {
    done: Arc<AtomicBool>,
}

impl Watchdog {
    fn new(scope: &Path) -> Self {
        let done = Arc::new(AtomicBool::new(false));
        let d = Arc::clone(&done);
        let kill = scope.join("cgroup.kill");
        std::thread::spawn(move || {
            let start = Instant::now();
            while start.elapsed() < watchdog_bound() {
                if d.load(Ordering::Acquire) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            eprintln!("watchdog: test exceeded {:?}; killing the scope", watchdog_bound());
            // The test process itself is in the scope: this ends it too.
            let _ = fs::write(&kill, "1");
            std::process::exit(101);
        });
        Self { done }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
    }
}

struct Ops {
    child: Child,
    stdin: ChildStdin,
    lines: mpsc::Receiver<String>,
}

impl Ops {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn line(&self, prefix: &str, wait: Duration) -> Option<String> {
        let deadline = Instant::now() + wait;
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            match self.lines.recv_timeout(left) {
                Ok(l) => {
                    // libtest prints its lead before the helper's first line.
                    let l = l.strip_prefix("test helper_entry ... ").unwrap_or(&l);
                    if let Some(rest) = l.strip_prefix(prefix) {
                        return Some(rest.trim().to_owned());
                    }
                }
                Err(_) => break,
            }
        }
        None
    }

    fn send(&mut self, op: &[&str]) {
        let line = op.join(&SEP.to_string());
        self.stdin.write_all(line.as_bytes()).unwrap();
        self.stdin.write_all(b"\n").unwrap();
        self.stdin.flush().unwrap();
    }

    /// Runs one operation; its errno.
    fn run(&mut self, op: &[&str]) -> i32 {
        self.send(op);
        self.line("RES ", WAIT)
            .unwrap_or_else(|| panic!("no result for {op:?}"))
            .parse()
            .unwrap()
    }

    /// Runs one operation the process is expected not to survive or finish.
    fn run_no_result(&mut self, op: &[&str]) -> Option<i32> {
        self.send(op);
        self.line("RES ", Duration::from_millis(800))
            .map(|s| s.parse().unwrap())
    }

    /// `R`, `S`, `T` (stopped) ... of `/proc/<pid>/stat`; `None` once reaped or gone.
    fn state(&self) -> Option<char> {
        let s = fs::read_to_string(format!("/proc/{}/stat", self.pid())).ok()?;
        s.rsplit_once(") ").and_then(|(_, rest)| rest.chars().next())
    }

    fn wait_state(&self, want: char) -> bool {
        let deadline = Instant::now() + WAIT;
        while Instant::now() < deadline {
            if self.state() == Some(want) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    /// Waits for the process to end; the signal that ended it.
    fn wait_killed(&mut self) -> Option<i32> {
        use std::os::unix::process::ExitStatusExt as _;
        let deadline = Instant::now() + WAIT;
        while Instant::now() < deadline {
            if let Ok(Some(st)) = self.child.try_wait() {
                return st.signal();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        None
    }
}

impl Drop for Ops {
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
    helper_exe: PathBuf,
    _watchdog: Watchdog,
    scope: Scope,
    _serial: parking_lot::MutexGuard<'static, ()>,
}

fn pin_dir_for(n: u32, layout: u32) -> PathBuf {
    PathBuf::from(format!("/sys/fs/bpf/prx-sd-test-{}-{n}/v{layout}", std::process::id()))
}

impl H {
    fn new() -> Self {
        Self::with(|_| {})
    }

    fn with(f: impl FnOnce(&mut TaintOptions)) -> Self {
        let serial = SERIAL.lock();
        let scope = Scope::new();
        let watchdog = Watchdog::new(&scope.dir);
        let decision = decision();
        assert_ne!(decision.tier, Tier::Off, "B0 is off on this kernel: {decision:?}");
        let mut opts = TaintOptions::from_decision(&decision);
        opts.pin_dir = pin_dir_for(SEQ.fetch_add(1, Ordering::Relaxed), LAYOUT_VERSION);
        opts.scope_cgroup = Some(scope.dir.clone());
        opts.arm = ArmAt::Start;
        f(&mut opts);
        let mut rt = TaintRuntime::start(&opts).expect("programs load (root and BTF needed)");
        if rt.selfprot().is_none() {
            // Unpinned before the failure: pinned maps outlive the process,
            // and a run of failing tests would exhaust kernel memory.
            let _ = rt.unpin_all();
            panic!("self-protection loaded");
        }
        let maps = rt.maps().clone();
        let dir = tempfile::Builder::new()
            .prefix("b0-l2s-")
            .tempdir_in(base_dir())
            .unwrap();
        let helper_exe = dir.path().join("helper-copy");
        fs::copy(std::env::current_exe().unwrap(), &helper_exe).unwrap();
        fs::set_permissions(&helper_exe, fs::Permissions::from_mode(0o755)).unwrap();
        let h = Self {
            rt,
            maps,
            opts,
            dir,
            decision,
            helper_exe,
            _watchdog: watchdog,
            scope,
            _serial: serial,
        };
        h.trust_basics();
        h
    }

    /// Trusts the test binary (the service helper runs it ungoverned).
    fn trust_basics(&self) {
        let exe = std::env::current_exe().unwrap();
        let f = fs::File::open(&exe).unwrap();
        let snap = self.maps.write_snapshot(&f).unwrap();
        self.maps
            .trust_file(&f, &snap, TrustClass::PackageVerified, 0, TRUST_ANY_UID)
            .unwrap();
    }

    fn tier1(&self) -> bool {
        self.decision.tier == Tier::Tier1
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn key(&self, path: &Path) -> ObjKey {
        let f = fs::File::open(path).unwrap();
        self.maps.object_key(&f).unwrap().expect("object key")
    }

    /// Marks the test directory's filesystem as having a version store, so
    /// absent mode applies to its files (the versioning batch sets this in
    /// production).
    fn versioned(&self) {
        let f = fs::File::open(self.dir.path()).unwrap();
        let (_, _, flags, _) = self.maps.fs_calibration(&f).unwrap().expect("calibration");
        self.maps.set_fs_flags(&f, flags | taint::FS_VERSIONED).unwrap();
    }

    /// A governed, tainted-root helper (an untrusted copy of this binary).
    fn ops(&self) -> Ops {
        let mut child = Command::new(&self.helper_exe)
            .args([
                "--exact",
                "helper_entry",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("PRXSD_SP_HELPER", "ops")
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
        let ops = Ops {
            child,
            stdin,
            lines: rx,
        };
        ops.line("READY", WAIT).expect("helper ready");
        let e = self.wait_governed(ops.pid());
        assert_ne!(e.flags & taint::PT_ROOTCRED, 0, "the helper is tainted root");
        ops
    }

    fn wait_governed(&self, pid: u32) -> taint::ProcTrust {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(e) = self.maps.lookup_pid(pid).unwrap_or(None)
                && e.governed()
            {
                return e;
            }
            assert!(Instant::now() < deadline, "process {pid} never became governed");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn sd_state(&self) -> sp::SdState {
        self.rt.selfprot().unwrap().maps().sd_state().unwrap()
    }

    /// Puts absent mode in force the way a deliberate stop does.
    fn go_absent(&mut self) {
        self.rt.selfprot_mut().unwrap().deliberate_exit().unwrap();
        assert_eq!(self.sd_state().absent, ABSENT_DELIBERATE);
    }

    fn rearm(&mut self) -> prx_sd_realtime::ebpf::Armed {
        self.rt.selfprot_mut().unwrap().arm(Box::new(|_| true)).unwrap()
    }

    /// Arms with a copier that versions each file under the test directory a
    /// stopped process holds open as `<path>.v1`; `ok` false: the copy fails.
    fn rearm_copying(&mut self, ok: bool) -> prx_sd_realtime::ebpf::Armed {
        let base = fs::canonicalize(self.dir.path()).unwrap();
        self.rt
            .selfprot_mut()
            .unwrap()
            .arm(Box::new(move |r| {
                if !ok {
                    return false;
                }
                let Ok(rd) = fs::read_dir(format!("/proc/{}/fd", r.tgid)) else {
                    return false;
                };
                for e in rd.flatten() {
                    if let Ok(t) = fs::read_link(e.path())
                        && t.starts_with(&base)
                        && t.is_file()
                    {
                        let mut v = t.clone().into_os_string();
                        v.push(".v1");
                        if fs::copy(&t, v).is_err() {
                            return false;
                        }
                    }
                }
                true
            }))
            .unwrap()
    }

    /// The parked-stop kill is attached (`fexit/get_signal`): an outside
    /// `SIGCONT` ends an absent-stopped process before it runs again.
    fn parked_kill(&self) -> bool {
        !self.rt.selfprot().unwrap().status().missing.contains(&"sp_get_signal")
    }

    /// Forgets that `pid` is parked, so an outside `SIGCONT` resumes it (the
    /// kernels without `fexit/get_signal`, and the KC-12 check behind them).
    fn unpark(&self, pid: u32) {
        let _ = self.pinned("absent_parked").delete(&pid.to_ne_bytes());
    }

    /// A start on the same pinned state, as a service restart does.
    fn restart(&mut self) {
        let rt = TaintRuntime::start(&self.opts).expect("restart");
        self.maps = rt.maps().clone();
        let old = std::mem::replace(&mut self.rt, rt);
        drop(old);
    }

    /// A pinned map of the runtime, by name.
    fn pinned(&self, name: &str) -> MapHandle {
        MapHandle::from_pinned_path(self.rt.pin_dir().join("maps").join(name)).unwrap()
    }

    fn pre_existing(&self, name: &str) -> PathBuf {
        let p = self.path(name);
        fs::write(&p, b"original").unwrap();
        p
    }
}

impl Drop for H {
    fn drop(&mut self) {
        let _ = self.rt.unpin_all();
        if let Some(parent) = self.rt.pin_dir().parent() {
            if let Ok(entries) = fs::read_dir(parent) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        let _ = fs::remove_dir_all(&path);
                    } else {
                        let _ = fs::remove_file(&path);
                    }
                }
            }
            let _ = fs::remove_dir(parent);
        }
    }
}

fn skip_unless(cond: bool, why: &str) -> bool {
    if !cond {
        eprintln!("skipped: {why}");
    }
    !cond
}

/// The current value of a kernel control file (written back unchanged).
fn current(path: &str) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim_end().to_owned())
}

/// A root-owned listener made by the (ungoverned) test process: a stand-in
/// for a root daemon's socket.
fn root_listener(dir: &Path, name: &str) -> (PathBuf, std::os::unix::net::UnixListener) {
    let p = dir.join(name);
    let l = std::os::unix::net::UnixListener::bind(&p).unwrap();
    (p, l)
}

// ── Pinned state, restart, migration, reconstruction ────────────────────────

#[test]
#[ignore = "root: BPF"]
fn taint_survives_service_restart() {
    let mut h = H::new();
    let ops = h.ops();
    let before = h.wait_governed(ops.pid());
    h.restart();
    assert_eq!(h.rt.start_kind(), StartKind::Restarted);
    let after = h.wait_governed(ops.pid());
    assert_eq!(after.tree_id, before.tree_id, "taint kept across the restart");
}

/// Starts the runtime in a separate service process on `h`'s pinned state;
/// the test's own heartbeat stops first, so the service process alone is sd.
fn service_process(h: &mut H) -> Child {
    h.rt.selfprot_mut().unwrap().stop_heartbeat();
    let mut c = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "helper_entry",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("PRXSD_SP_HELPER", "service")
        .env("PRXSD_SP_PIN", h.rt.pin_dir())
        .env("PRXSD_SP_SCOPE", &h.scope.dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let out = BufReader::new(c.stdout.take().unwrap());
    let ready = out.lines().map_while(Result::ok).any(|l| l.contains("READY"));
    assert!(ready, "service helper started");
    c
}

#[test]
#[ignore = "root: BPF"]
fn taint_survives_oom_kill_of_service() {
    let mut h = H::new();
    let ops = h.ops();
    let before = h.wait_governed(ops.pid());
    let mut svc = service_process(&mut h);
    assert_eq!(h.sd_state().tgid, svc.id(), "the service process took over");
    // SIGKILL is what the OOM killer sends.
    svc.kill().unwrap();
    svc.wait().unwrap();
    assert_eq!(h.sd_state().absent, ABSENT_EXIT);
    assert_eq!(h.wait_governed(ops.pid()).tree_id, before.tree_id);
    h.restart();
    assert_eq!(h.rt.start_kind(), StartKind::Restarted);
    assert_eq!(h.sd_state().absent, ABSENT_NONE, "armed again");
    assert_eq!(h.wait_governed(ops.pid()).tree_id, before.tree_id);
}

#[test]
#[ignore = "root: BPF"]
fn kc15_absent_mode_before_group_release() {
    let mut h = H::new();
    let entered = h.rt.selfprot().unwrap().maps().counter(SPC_ABSENT_ENTERED).unwrap();
    let mut svc = service_process(&mut h);
    svc.kill().unwrap();
    // The exit tracepoint runs before exit_files: by the time the process is
    // reaped, absent mode is in force and recorded.
    svc.wait().unwrap();
    let st = h.sd_state();
    assert_eq!(st.tgid, 0);
    assert_eq!(st.absent, ABSENT_EXIT);
    assert_ne!(st.absent_since_ns, 0);
    assert_eq!(
        h.rt.selfprot().unwrap().maps().counter(SPC_ABSENT_ENTERED).unwrap(),
        entered + 1
    );
}

#[test]
#[ignore = "root: BPF"]
fn upgrade_with_layout_change_fresh_start_reconstructs() {
    // Without the migrator (migration design Part B) a start of layout L+1
    // next to the pinned state of layout L does not carry it over: it starts
    // fresh, retires L after the flip and reports D-MIGRATE, and the
    // conservative reconstruction governs the running untrusted process again.
    let mut h = H::new();
    let ops = h.ops();
    h.wait_governed(ops.pid());
    let old_dir = h.rt.pin_dir().to_owned();
    let mut next = h.opts.clone();
    next.pin_dir = old_dir.parent().unwrap().join(format!("v{}", LAYOUT_VERSION + 1));
    let rt = TaintRuntime::start(&next).expect("start of the next layout");
    assert_eq!(rt.start_kind(), StartKind::Fresh);
    let degraded = rt.selfprot_degraded();
    assert_eq!(degraded.migrate_from, Some(LAYOUT_VERSION));
    assert_ne!(degraded.rows() & sp::D_MIGRATE, 0);
    assert!(!old_dir.exists(), "the old layout is retired");
    h.opts = next;
    h.maps = rt.maps().clone();
    let old = std::mem::replace(&mut h.rt, rt);
    drop(old);
    h.trust_basics();
    let sp = h.rt.selfprot_mut().unwrap();
    sp.set_trust_loaded(1, 1);
    let report = sp.reconstruct().unwrap();
    assert!(report.stable && report.governed >= 1, "{report:?}");
    h.wait_governed(ops.pid());
}

#[test]
#[ignore = "root: BPF"]
fn taint_survives_upgrade_with_layout_change() {
    // The opt-in copy (`layout_migration`): the pinned state of layout L is
    // found by a start of layout L+1 next to it, the planner reuses every
    // unchanged map, so taint carries over, and the old layout is retired.
    // (Value conversions are unit-tested.)
    let mut h = H::new();
    let ops = h.ops();
    let before = h.wait_governed(ops.pid());
    let old_dir = h.rt.pin_dir().to_owned();
    let mut next = h.opts.clone();
    next.pin_dir = old_dir.parent().unwrap().join(format!("v{}", LAYOUT_VERSION + 1));
    next.layout_migration = true;
    let rt = TaintRuntime::start(&next).expect("start of the next layout");
    assert_eq!(rt.start_kind(), StartKind::Migrated { from: LAYOUT_VERSION });
    assert!(!old_dir.exists(), "the old layout is retired");
    h.opts = next;
    h.maps = rt.maps().clone();
    let old = std::mem::replace(&mut h.rt, rt);
    drop(old);
    assert_eq!(h.wait_governed(ops.pid()).tree_id, before.tree_id);
}

#[test]
#[ignore = "root: BPF"]
fn start_without_pins_governs_untrusted_running_processes() {
    let mut h = H::new();
    // No pinned state: unpin everything, so nothing tracks what starts now.
    h.rt.unpin_all().unwrap();
    let sh = which("sh");
    let sleep = which("sleep");
    let bin = h.path("bin");
    fs::create_dir_all(&bin).unwrap();
    let copy = |src: &Path, name: &str| {
        let p = bin.join(name);
        fs::copy(src, &p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    };
    let tsleep = copy(&sleep, "sleep");
    let ush = copy(&sh, "untrusted-sh");
    let mut trusted = Command::new(&tsleep).arg("600").spawn().unwrap();
    let mut parent = Command::new(&ush)
        .arg("-c")
        .arg(format!("{} 600 & wait", tsleep.display()))
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let child = fs::read_to_string(format!("/proc/{}/task/{}/children", parent.id(), parent.id()))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse::<u32>()
        .unwrap();
    let rt = TaintRuntime::start(&h.opts).expect("fresh start");
    assert_eq!(rt.start_kind(), StartKind::Fresh);
    h.maps = rt.maps().clone();
    let old = std::mem::replace(&mut h.rt, rt);
    drop(old);
    // Trust data first: reconstruction is refused without it.
    let f = fs::File::open(&tsleep).unwrap();
    let snap = h.maps.write_snapshot(&f).unwrap();
    h.maps
        .trust_file(&f, &snap, TrustClass::PackageVerified, 0, TRUST_ANY_UID)
        .unwrap();
    h.trust_basics();
    let sp = h.rt.selfprot_mut().unwrap();
    sp.set_trust_loaded(1, 2);
    let report = sp.reconstruct().unwrap();
    assert!(report.stable, "{report:?}");
    assert!(report.roots >= 1 && report.governed >= 2, "{report:?}");
    let root = h.wait_governed(parent.id());
    let desc = h.wait_governed(child);
    assert_eq!(
        desc.tree_id, root.tree_id,
        "the descendant joins the untrusted ancestor's tree"
    );
    let t = h.maps.lookup_pid(trusted.id()).unwrap();
    assert!(!t.is_some_and(|e| e.governed()), "a trusted process stays ungoverned");
    let _ = trusted.kill();
    let _ = parent.kill();
    let _ = trusted.wait();
    let _ = parent.wait();
}

#[test]
#[ignore = "root: BPF"]
fn tree_stop_in_progress_requeued_after_restart() {
    let mut h = H::new();
    let ops = h.ops();
    let tree = h.wait_governed(ops.pid()).tree_id;
    h.maps.or_tree_flags(tree, taint::TS_STOPPING).unwrap();
    h.restart();
    let seen = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let s = Arc::clone(&seen);
    let sp = h.rt.selfprot_mut().unwrap();
    sp.set_stop_requeue(Box::new(move |t| s.lock().push(t)));
    assert!(sp.requeue_stopping().contains(&tree));
    assert!(seen.lock().contains(&tree), "handed to the stop hook");
    h.go_absent();
    assert!(h.rearm().stopping.contains(&tree), "and again at each arm");
}

#[test]
#[ignore = "root: BPF"]
fn absent_stop_resumed_by_other_then_unlink_killed_t2() {
    // Absent mode never holds by SIGSTOP alone: an outside SIGCONT is
    // answered on the target by a kill at the next modification.
    let mut h = H::new();
    if skip_unless(!h.tier1(), "tier 2 only") {
        return;
    }
    h.versioned();
    let f = h.pre_existing("doc.txt");
    let other = h.pre_existing("other.txt");
    let mut ops = h.ops();
    h.go_absent();
    assert_eq!(ops.run_no_result(&["hold_w", f.to_str().unwrap()]), None);
    assert!(ops.wait_state('T'));
    if h.parked_kill() {
        // SAFETY: kill(2) with a child's pid and SIGCONT.
        unsafe { libc::kill(ops.pid() as i32, libc::SIGCONT) };
        assert_eq!(ops.wait_killed(), Some(libc::SIGKILL), "killed before it runs again");
        assert!(other.exists());
        return;
    }
    // SAFETY: kill(2) with a child's pid and SIGCONT.
    unsafe { libc::kill(ops.pid() as i32, libc::SIGCONT) };
    let _ = ops.line("RES ", WAIT);
    assert_eq!(ops.run_no_result(&["unlink", other.to_str().unwrap()]), None);
    assert_eq!(ops.wait_killed(), Some(libc::SIGKILL));
}

#[test]
#[ignore = "root: BPF, tier 2"]
fn absent_stop_resumed_by_other_killed_at_once_t2() {
    // S-5: the parked stop is ended by a kill the moment anyone but the
    // service continues it; the process never runs another instruction.
    let mut h = H::new();
    if skip_unless(!h.tier1(), "tier 2 only") || skip_unless(h.parked_kill(), "no fexit/get_signal") {
        return;
    }
    h.versioned();
    let f = h.pre_existing("doc.txt");
    let mut ops = h.ops();
    h.go_absent();
    assert_eq!(ops.run_no_result(&["hold_w", f.to_str().unwrap()]), None);
    assert!(ops.wait_state('T'));
    // SAFETY: kill(2) with a child's pid and SIGCONT.
    unsafe { libc::kill(ops.pid() as i32, libc::SIGCONT) };
    assert_eq!(ops.wait_killed(), Some(libc::SIGKILL));
    assert!(
        ops.line("RES ", Duration::from_millis(300)).is_none(),
        "the open never returned"
    );
    assert_eq!(fs::read(&f).unwrap(), b"original");
}

#[test]
#[ignore = "root: BPF"]
fn reconstruction_refused_without_trust_data() {
    let mut h = H::new();
    h.rt.unpin_all().unwrap();
    let rt = TaintRuntime::start(&h.opts).expect("fresh start");
    h.maps = rt.maps().clone();
    let old = std::mem::replace(&mut h.rt, rt);
    drop(old);
    let sp = h.rt.selfprot_mut().unwrap();
    let err = sp.reconstruct().unwrap_err();
    assert!(format!("{err:#}").contains("not marked loaded"), "{err:#}");
    // Marked loaded while trusted_inode is still empty: refused all the same.
    sp.set_trust_loaded(1, 5);
    let err = sp.reconstruct().unwrap_err();
    assert!(format!("{err:#}").contains("0 trusted entries loaded"), "{err:#}");
}

// ── Heartbeat and absent mode ───────────────────────────────────────────────

#[test]
#[ignore = "root: BPF"]
fn heartbeat_not_stale_after_suspend() {
    // CLOCK_MONOTONIC (the heartbeat's clock and bpf_ktime_get_ns) stands
    // still during suspend; the unit test covers the rule, this one that the
    // thread writes that clock.
    let h = H::new();
    std::thread::sleep(Duration::from_millis(300));
    let st = h.sd_state();
    let now = monotonic_ns();
    assert_eq!(st.absent, ABSENT_NONE);
    assert!(now.saturating_sub(st.heartbeat_ns) < 500_000_000, "{st:?} at {now}");
    assert_eq!(sp::absent_reason(&st, now), None);
}

#[test]
#[ignore = "root: BPF"]
fn heartbeat_stale_puts_absent_mode_in_force() {
    let mut h = H::new();
    h.versioned();
    let f = h.pre_existing("doc.txt");
    let mut ops = h.ops();
    h.rt.selfprot_mut().unwrap().stop_heartbeat();
    std::thread::sleep(Duration::from_millis(1300));
    if h.tier1() {
        assert_eq!(ops.run(&["write", f.to_str().unwrap(), "x"]), EPERM);
    } else {
        assert_eq!(ops.run_no_result(&["open_w", f.to_str().unwrap()]), None);
        assert!(ops.wait_state('T'), "stopped by absent mode");
    }
    assert_eq!(fs::read(&f).unwrap(), b"original");
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn governed_write_refused_while_service_down_t1() {
    let mut h = H::new();
    if skip_unless(h.tier1(), "tier 1 only") {
        return;
    }
    h.versioned();
    let f = h.pre_existing("doc.txt");
    let mut ops = h.ops();
    h.go_absent();
    let f = f.to_str().unwrap();
    assert_eq!(ops.run(&["write", f, "x"]), EPERM, "write-open of a pre-existing file");
    assert_eq!(ops.run(&["rename", f, &format!("{f}.moved")]), EPERM);
    let new = h.path("new.txt");
    assert_eq!(ops.run(&["create", new.to_str().unwrap()]), 0, "creates are allowed");
    assert_eq!(
        ops.run(&["write", new.to_str().unwrap(), "more"]),
        0,
        "its own new file"
    );
    assert_eq!(fs::read(f).unwrap(), b"original");
    h.rearm();
    assert_eq!(ops.run(&["write", f, "x"]), 0, "present again: the normal rules");
}

#[test]
#[ignore = "root: BPF, tier 2"]
fn governed_stopped_on_write_open_while_service_down_t2() {
    let mut h = H::new();
    if skip_unless(!h.tier1(), "tier 2 only") {
        return;
    }
    h.versioned();
    let f = h.pre_existing("doc.txt");
    let mut ops = h.ops();
    h.go_absent();
    assert_eq!(ops.run_no_result(&["hold_w", f.to_str().unwrap()]), None);
    assert!(ops.wait_state('T'), "stopped");
    let e = h.maps.lookup_pid(ops.pid()).unwrap().unwrap();
    assert_ne!(e.flags & PT_STOP_ABSENT, 0);
    let armed = h.rearm_copying(true);
    assert!(armed.resumed.contains(&ops.pid()), "resumed at the restart");
    assert_eq!(ops.line("RES ", WAIT).as_deref(), Some("0"));
    // MF-3: what it held open was versioned before it ran again.
    assert_eq!(fs::read(h.path("doc.txt.v1")).unwrap(), b"original");
}

#[test]
#[ignore = "root: BPF, tier 2"]
fn absent_stopped_held_when_copy_fails_t2() {
    // MF-3: a process whose open files could not be copied is not resumed.
    let mut h = H::new();
    if skip_unless(!h.tier1(), "tier 2 only") {
        return;
    }
    h.versioned();
    let f = h.pre_existing("doc.txt");
    let mut ops = h.ops();
    h.go_absent();
    assert_eq!(ops.run_no_result(&["hold_w", f.to_str().unwrap()]), None);
    assert!(ops.wait_state('T'), "stopped");
    let armed = h.rearm_copying(false);
    assert!(armed.held.contains(&ops.pid()), "{armed:?}");
    assert!(!armed.resumed.contains(&ops.pid()));
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(ops.state(), Some('T'), "still stopped");
    let e = h.maps.lookup_pid(ops.pid()).unwrap().unwrap();
    assert_ne!(e.flags & PT_STOP_ABSENT, 0, "the stop reason stays");
}

#[test]
#[ignore = "root: BPF, tier 2"]
fn resumed_stopped_process_write_killed_t2() {
    let mut h = H::new();
    if skip_unless(!h.tier1(), "tier 2 only") {
        return;
    }
    h.versioned();
    let f = h.pre_existing("doc.txt");
    let mut ops = h.ops();
    h.go_absent();
    assert_eq!(ops.run_no_result(&["hold_w", f.to_str().unwrap()]), None);
    assert!(ops.wait_state('T'));
    // Someone else resumes it while the service is down (a kernel without
    // the parked kill, or a park record lost).
    h.unpark(ops.pid());
    // SAFETY: kill(2) with a child's pid and SIGCONT.
    unsafe { libc::kill(ops.pid() as i32, libc::SIGCONT) };
    assert_eq!(ops.line("RES ", WAIT).as_deref(), Some("0"), "the open completes");
    assert_eq!(ops.run_no_result(&["write_held", "evil"]), None);
    assert_eq!(ops.wait_killed(), Some(libc::SIGKILL));
    assert_eq!(fs::read(&f).unwrap(), b"original");
}

#[test]
#[ignore = "root: BPF, tier 2"]
fn kc12_fentry_sigkill_no_further_write() {
    // KC-12: the SIGKILL sent from fentry/security_file_permission lands
    // before the write copies a byte.
    let mut h = H::new();
    if skip_unless(!h.tier1(), "tier 2 only") {
        return;
    }
    h.versioned();
    let f = h.pre_existing("doc.txt");
    let mut ops = h.ops();
    h.go_absent();
    assert_eq!(ops.run_no_result(&["hold_w", f.to_str().unwrap()]), None);
    assert!(ops.wait_state('T'));
    h.unpark(ops.pid());
    // SAFETY: kill(2) with a child's pid and SIGCONT.
    unsafe { libc::kill(ops.pid() as i32, libc::SIGCONT) };
    let _ = ops.line("RES ", WAIT);
    for _ in 0..3 {
        let _ = ops.run_no_result(&["write_held", "XXXXXXXXXXXXXXXX"]);
    }
    assert_eq!(ops.wait_killed(), Some(libc::SIGKILL));
    assert_eq!(fs::read(&f).unwrap(), b"original", "no byte written");
}

#[test]
#[ignore = "root: BPF"]
fn governed_set_open_killed_while_service_down_t2() {
    let mut h = H::new();
    let f = h.pre_existing("secret.key");
    let key = h.key(&f);
    // The object-set batch fills protected_inode; the test plants the entry.
    h.pinned("protected_inode")
        .update(&key.to_kernel_bytes(), &1u32.to_ne_bytes(), MapFlags::ANY)
        .unwrap();
    let mut ops = h.ops();
    h.go_absent();
    if h.tier1() {
        assert_eq!(ops.run(&["open_r", f.to_str().unwrap()]), EPERM);
    } else {
        assert_eq!(ops.run_no_result(&["open_r", f.to_str().unwrap()]), None);
        assert_eq!(ops.wait_killed(), Some(libc::SIGKILL));
    }
}

#[test]
#[ignore = "root: BPF"]
fn absent_mode_t2_doc_read_after_connect_killed() {
    let mut h = H::new();
    let f = h.pre_existing("letter.odt");
    let key = h.key(&f);
    // The network batch fills doc_inode and the connect flag; the test plants both.
    h.pinned("doc_inode")
        .update(&key.to_kernel_bytes(), &1u32.to_ne_bytes(), MapFlags::ANY)
        .unwrap();
    let mut ops = h.ops();
    let tree = h.wait_governed(ops.pid()).tree_id;
    h.maps.or_tree_flags(tree, taint::TS_NET_CONNECTED).unwrap();
    h.go_absent();
    if h.tier1() {
        assert_eq!(ops.run(&["open_r", f.to_str().unwrap()]), EPERM);
    } else {
        assert_eq!(ops.run_no_result(&["open_r", f.to_str().unwrap()]), None);
        assert_eq!(ops.wait_killed(), Some(libc::SIGKILL));
    }
}

#[test]
#[ignore = "root: BPF"]
fn absent_mode_unlink_refused_t1_stopped_t2() {
    let mut h = H::new();
    h.versioned();
    let f = h.pre_existing("doc.txt");
    let mut ops = h.ops();
    h.go_absent();
    if h.tier1() {
        assert_eq!(ops.run(&["unlink", f.to_str().unwrap()]), EPERM);
        assert!(f.exists());
    } else {
        // Tier 2 stops the process; the unlink in flight completes (one
        // operation per process, reported as a residual).
        let _ = ops.run_no_result(&["unlink", f.to_str().unwrap()]);
        assert!(ops.wait_state('T'), "stopped");
        let armed = h.rearm();
        assert!(armed.resumed.contains(&ops.pid()));
    }
}

#[test]
#[ignore = "root: BPF"]
fn mirror_entries_orphaned_during_absence_are_governed_restore_points() {
    let mut h = H::new();
    let f = h.pre_existing("pending.txt");
    let key = h.key(&f);
    h.rt.selfprot().unwrap().maps().set_unmirrored(&key).unwrap();
    let mut ops = h.ops();
    if h.tier1() {
        assert_eq!(
            ops.run(&["unlink", f.to_str().unwrap()]),
            EPERM,
            "no unlink inside the mirror lag"
        );
    }
    h.go_absent();
    let armed = h.rearm();
    assert!(
        armed.unmirrored.contains(&key),
        "handed to the mirror as a restore point"
    );
    h.rt.selfprot().unwrap().maps().clear_unmirrored(&key).unwrap();
}

#[test]
#[ignore = "root: BPF"]
fn tree_created_defines_pre_existing_in_kernel() {
    let h = H::new();
    let old = h.pre_existing("old.txt");
    let mut ops = h.ops();
    let tree = h.wait_governed(ops.pid()).tree_id;
    let new = h.path("made-by-tree.txt");
    assert_eq!(ops.run(&["create", new.to_str().unwrap()]), 0);
    let maps = h.rt.selfprot().unwrap().maps();
    assert_eq!(maps.created(&h.key(&new)).unwrap(), Some(tree));
    assert_eq!(maps.created(&h.key(&old)).unwrap(), None);
    // A hard link to a pre-existing file does not make it created.
    let link = h.path("link.txt");
    fs::hard_link(&old, &link).unwrap();
    assert_eq!(maps.created(&h.key(&old)).unwrap(), None);
}

// ── Refusals that protect sd from tainted root (tier 1) ─────────────────────

fn t1() -> Option<H> {
    let h = H::new();
    if skip_unless(h.tier1(), "tier 1 only") {
        return None;
    }
    Some(h)
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn bpf_map_update_by_tainted_root_refused_t1() {
    let Some(h) = t1() else { return };
    let mut ops = h.ops();
    // BPF_MAP_GET_NEXT_ID: every bpf() command is refused.
    assert_eq!(ops.run(&["bpf", "12"]), EPERM);
    let cfg = h.rt.pin_dir().join("maps").join("taint_cfg");
    assert_eq!(ops.run(&["open_r", cfg.to_str().unwrap()]), EPERM, "bpffs node");
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn bpf_link_detach_by_tainted_root_refused_t1() {
    let Some(h) = t1() else { return };
    let mut ops = h.ops();
    // BPF_LINK_GET_NEXT_ID.
    assert_eq!(ops.run(&["bpf", "31"]), EPERM);
    let gen_dir = h.rt.pin_dir().join("links").join(format!("g{}", h.rt.generation()));
    let link = gen_dir.join("sp_exit");
    assert_eq!(ops.run(&["unlink", link.to_str().unwrap()]), EPERM, "unpin");
    assert!(link.exists());
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn bpffs_umount_by_tainted_root_refused_t1() {
    let Some(h) = t1() else { return };
    // A bpffs instance of the test's own: harmless if the refusal failed.
    let point = h.path("bpffs");
    fs::create_dir_all(&point).unwrap();
    let src = CString::new("bpf").unwrap();
    let dst = CString::new(point.to_str().unwrap()).unwrap();
    // SAFETY: NUL-terminated source, target and fstype strings for mount(2).
    let rc = unsafe { libc::mount(src.as_ptr(), dst.as_ptr(), src.as_ptr(), 0, std::ptr::null()) };
    assert_eq!(rc, 0, "mount bpffs: {}", std::io::Error::last_os_error());
    let mut ops = h.ops();
    assert_eq!(ops.run(&["umount", point.to_str().unwrap()]), EPERM);
    // SAFETY: NUL-terminated target string for umount2(2).
    unsafe {
        libc::umount2(dst.as_ptr(), libc::MNT_DETACH);
    }
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn bpffs_symlink_by_tainted_root_refused_t1() {
    // MF-1: a symlink planted among the pins would redirect the service's
    // own unpin; no new name is made on bpffs by a governed caller.
    let Some(h) = t1() else { return };
    let mut ops = h.ops();
    let planted = h.rt.pin_dir().join("maps").join("planted");
    let target = h.path("victim");
    fs::create_dir_all(&target).unwrap();
    assert_eq!(
        ops.run(&["symlink", target.to_str().unwrap(), planted.to_str().unwrap()]),
        EPERM
    );
    assert!(fs::symlink_metadata(&planted).is_err());
    // A hard link to a pin is refused too.
    let cfg = h.rt.pin_dir().join("maps").join("taint_cfg");
    let other = h.rt.pin_dir().join("maps").join("cfg-link");
    assert_eq!(
        ops.run(&["link", cfg.to_str().unwrap(), other.to_str().unwrap()]),
        EPERM
    );
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn bpffs_mkdir_symlink_refused_t1() {
    let Some(h) = t1() else { return };
    let mut ops = h.ops();
    let gen_dir = h.rt.pin_dir().join("links").join(format!("g{}", h.rt.generation() + 1));
    assert_eq!(
        ops.run(&["mkdir", gen_dir.to_str().unwrap()]),
        EPERM,
        "next generation directory"
    );
    assert!(!gen_dir.exists());
    let top =
        h.rt.pin_dir()
            .parent()
            .unwrap()
            .join(format!("v{}", LAYOUT_VERSION + 1));
    assert_eq!(
        ops.run(&["symlink", h.rt.pin_dir().to_str().unwrap(), top.to_str().unwrap()]),
        EPERM,
        "a fake newer layout"
    );
    assert!(fs::symlink_metadata(&top).is_err());
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn bpffs_move_by_tainted_root_refused_t1() {
    let Some(h) = t1() else { return };
    let mut ops = h.ops();
    let maps = h.rt.pin_dir().join("maps");
    let cfg = maps.join("sd_state");
    let moved = maps.join("sd_state.old");
    assert_eq!(
        ops.run(&["rename", cfg.to_str().unwrap(), moved.to_str().unwrap()]),
        EPERM
    );
    let links = h.rt.pin_dir().join("links");
    let away = h.rt.pin_dir().join("links-away");
    assert_eq!(
        ops.run(&["rename", links.to_str().unwrap(), away.to_str().unwrap()]),
        EPERM
    );
    assert!(cfg.exists() && links.exists());
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn mount_over_proc_by_tainted_root_refused_t1() {
    let Some(h) = t1() else { return };
    let point = h.path("proc");
    fs::create_dir_all(&point).unwrap();
    let src = CString::new("proc").unwrap();
    let dst = CString::new(point.to_str().unwrap()).unwrap();
    // SAFETY: NUL-terminated source, target and fstype strings for mount(2).
    let rc = unsafe { libc::mount(src.as_ptr(), dst.as_ptr(), src.as_ptr(), 0, std::ptr::null()) };
    assert_eq!(rc, 0, "mount proc: {}", std::io::Error::last_os_error());
    let mut ops = h.ops();
    let target = point.join("sys");
    assert_eq!(ops.run(&["mount", "none", target.to_str().unwrap(), "tmpfs"]), EPERM);
    let target_c = CString::new(target.to_str().unwrap()).unwrap();
    // SAFETY: NUL-terminated target strings for umount2(2).
    unsafe {
        libc::umount2(target_c.as_ptr(), libc::MNT_DETACH);
        libc::umount2(dst.as_ptr(), libc::MNT_DETACH);
    }
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn cgroup_kill_of_sd_by_tainted_root_refused_t1() {
    let Some(h) = t1() else { return };
    // A sacrificial cgroup with an ungoverned process stands in for sd's.
    let victim_cg = h.scope.child("victim");
    let mut victim = Command::new(which("sleep")).arg("600").spawn().unwrap();
    fs::write(victim_cg.join("cgroup.procs"), victim.id().to_string()).unwrap();
    let mut ops = h.ops();
    let kill = victim_cg.join("cgroup.kill");
    assert_eq!(ops.run(&["write", kill.to_str().unwrap(), "1"]), EPERM);
    assert!(victim.try_wait().unwrap().is_none(), "the victim lives");
    let _ = victim.kill();
    let _ = victim.wait();
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn sd_cgroup_memory_max_by_tainted_root_refused_t1() {
    // MF-6: no cgroup v2 file is written by a governed caller (sd's memory
    // limit, its pids limit, a freeze). A sacrificial cgroup stands in for
    // sd's, and the value written is its current one.
    let Some(h) = t1() else { return };
    let cg = h.scope.child("victim-limits");
    let mut ops = h.ops();
    let mut tried = 0;
    for file in ["memory.max", "pids.max", "cgroup.max.depth", "cgroup.freeze"] {
        let p = cg.join(file);
        let Some(v) = current(p.to_str().unwrap()) else {
            continue;
        };
        tried += 1;
        assert_eq!(ops.run(&["write", p.to_str().unwrap(), &v]), EPERM, "{file}");
    }
    assert!(tried > 0, "no cgroup file to write");
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn oom_score_adj_of_sd_by_tainted_root_refused_t1() {
    let Some(h) = t1() else { return };
    let mut ops = h.ops();
    let me = std::process::id();
    for file in ["oom_score_adj", "oom_adj", "timerslack_ns"] {
        let p = format!("/proc/{me}/{file}");
        let Some(v) = current(&p) else { continue };
        assert_eq!(ops.run(&["write", &p, &v]), EPERM, "{p}");
        assert_eq!(current(&p).as_deref(), Some(v.as_str()));
    }
    // Its own proc files stay writable.
    let own = format!("/proc/{}/oom_score_adj", ops.pid());
    let v = current(&own).unwrap();
    assert_eq!(ops.run(&["write", &own, &v]), 0);
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn prlimit_of_sd_by_tainted_root_refused_t1() {
    let Some(h) = t1() else { return };
    h.maps
        .protect_process(std::process::id(), None, prx_sd_realtime::memory::PP_SD)
        .unwrap();
    let mut ops = h.ops();
    assert_eq!(ops.run(&["prlimit", &std::process::id().to_string()]), EPERM);
    assert_eq!(ops.run(&["prlimit", "0"]), 0, "its own limits");
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn pid1_signal_by_tainted_root_refused_t1() {
    // MF-8: a signal to the service manager. SIGRTMIN+21 turns systemd's
    // status display off: harmless if the refusal failed. The runtime unit
    // half of MF-8 (/run/systemd/transient and the generator directories) is
    // enforced by the object-set merge and tested with it.
    let Some(h) = t1() else { return };
    if skip_unless(Path::new("/run/systemd/system").exists(), "PID 1 is not systemd") {
        return;
    }
    let mut ops = h.ops();
    let sig = libc::SIGRTMIN() + 21;
    assert_eq!(ops.run(&["kill", "1", &sig.to_string()]), EPERM);
    assert_eq!(ops.run(&["kill", "1", "0"]), 0, "signal 0 only tests existence");
}

#[test]
#[ignore = "root: BPF"]
fn selfprot_load_failure_keeps_running_generation() {
    // MF-4: a restart whose self-protection fails to load is refused before
    // the flip; the running generation, its self-protection included, stays.
    let mut h = H::new();
    let gen_before = h.rt.generation();
    let exit_link =
        h.rt.pin_dir()
            .join("links")
            .join(format!("g{gen_before}"))
            .join("sp_exit");
    assert!(exit_link.exists());
    let mut bad = h.opts.clone();
    bad.fail_selfprot = true;
    let err = TaintRuntime::start(&bad).err().expect("the restart is refused");
    assert!(format!("{err:#}").contains("running generation stays"), "{err:#}");
    assert!(exit_link.exists(), "the old exit hook stays attached");
    let next = h.rt.pin_dir().join("links").join(format!("g{}", gen_before + 1));
    assert!(!next.exists(), "nothing of the refused start is left pinned");
    assert_eq!(
        h.sd_state().absent,
        ABSENT_NONE,
        "the running service still owns the record"
    );
    // A fresh start (nothing pinned) goes on without it: D-SVC.
    h.rt.unpin_all().unwrap();
    let rt = TaintRuntime::start(&bad).expect("a fresh start degrades");
    assert!(rt.selfprot().is_none());
    assert_ne!(rt.selfprot_degraded().rows() & sp::D_SVC, 0);
    let _ = std::mem::replace(&mut h.rt, rt);
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn pull_sd_into_own_tree_cgroup_refused_t1() {
    let Some(h) = t1() else { return };
    let own = h.scope.child("own-tree");
    let mut ops = h.ops();
    let procs = own.join("cgroup.procs");
    assert_eq!(
        ops.run(&["write", procs.to_str().unwrap(), &std::process::id().to_string()]),
        EPERM
    );
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn pull_trusted_shell_into_own_tree_refused_t1() {
    let Some(h) = t1() else { return };
    let own = h.scope.child("own-tree");
    let mut shell = Command::new(which("sleep")).arg("600").spawn().unwrap();
    let mut ops = h.ops();
    let procs = own.join("cgroup.procs");
    assert_eq!(
        ops.run(&["write", procs.to_str().unwrap(), &shell.id().to_string()]),
        EPERM
    );
    let _ = shell.kill();
    let _ = shell.wait();
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn own_tree_cgroup_procs_write_refused_t1() {
    let Some(h) = t1() else { return };
    let mut ops = h.ops();
    let cg = own_cgroup_of(ops.pid());
    let procs = Path::new(DEFAULT_CGROUP_ROOT)
        .join(cg.trim_start_matches('/'))
        .join("cgroup.procs");
    assert_eq!(
        ops.run(&["write", procs.to_str().unwrap(), &ops.pid().to_string()]),
        EPERM
    );
}

fn own_cgroup_of(pid: u32) -> String {
    let s = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
    s.lines().find_map(|l| l.strip_prefix("0::")).unwrap_or("/").to_owned()
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn systemctl_stop_sd_by_tainted_root_refused_t1() {
    let Some(h) = t1() else { return };
    let mut ops = h.ops();
    for sock in ["/run/systemd/private", "/run/initctl"] {
        if !Path::new(sock).exists() {
            eprintln!("{sock} absent: skipped");
            continue;
        }
        let op = if sock.ends_with("initctl") { "open_w" } else { "connect" };
        assert_eq!(ops.run(&[op, sock]), EPERM, "{sock}");
    }
}

fn write_back_refused(h: &H, path: &str) {
    let Some(v) = current(path) else {
        eprintln!("{path} absent: skipped");
        return;
    };
    let mut ops = h.ops();
    assert_eq!(ops.run(&["write", path, &v]), EPERM, "{path}");
    assert_eq!(current(path).as_deref(), Some(v.as_str()));
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn sysrq_trigger_by_tainted_root_refused_t1() {
    let Some(h) = t1() else { return };
    let mut ops = h.ops();
    // `h` only prints the help text if the refusal failed.
    assert_eq!(ops.run(&["write", "/proc/sysrq-trigger", "h"]), EPERM);
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn core_pattern_write_by_tainted_root_refused_t1() {
    let Some(h) = t1() else { return };
    write_back_refused(&h, "/proc/sys/kernel/core_pattern");
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn modprobe_path_write_refused_t1() {
    let Some(h) = t1() else { return };
    write_back_refused(&h, "/proc/sys/kernel/modprobe");
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn ptrace_scope_write_refused_t1() {
    let Some(h) = t1() else { return };
    write_back_refused(&h, "/proc/sys/kernel/yama/ptrace_scope");
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn binfmt_misc_register_refused_t1() {
    let Some(h) = t1() else { return };
    let reg = "/proc/sys/fs/binfmt_misc/register";
    if skip_unless(Path::new(reg).exists(), "binfmt_misc not mounted") {
        return;
    }
    let mut ops = h.ops();
    let entry = ":prxsdt-sp:E::prxsdtsp::/bin/true:";
    assert_eq!(ops.run(&["write", reg, entry]), EPERM);
    let _ = fs::write("/proc/sys/fs/binfmt_misc/prxsdt-sp", "-1");
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn planted_module_dir_write_refused() {
    let Some(h) = t1() else { return };
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
    let dir = Path::new("/lib/modules").join(release.trim());
    if skip_unless(dir.exists(), "no module directory") {
        return;
    }
    let planted = dir.join("prxsdt-planted.ko");
    let mut ops = h.ops();
    assert_eq!(ops.run(&["create", planted.to_str().unwrap()]), EPERM);
    let _ = fs::remove_file(&planted);
    let conf = Path::new("/etc/modprobe.d/prxsdt-planted.conf");
    if Path::new("/etc/modprobe.d").exists() {
        assert_eq!(ops.run(&["create", conf.to_str().unwrap()]), EPERM);
        let _ = fs::remove_file(conf);
    }
}

// ── Tier 2: sysctl drift ────────────────────────────────────────────────────

#[test]
#[ignore = "root: BPF, tier 2"]
fn sysctl_drift_detected_and_restored_t2() {
    let h = H::new();
    if skip_unless(!h.tier1(), "tier 2 only") {
        return;
    }
    let path = "/proc/sys/kernel/sysrq";
    let was = current(path).unwrap();
    let other = if was == "0" { "1" } else { "0" };
    fs::write(path, other).unwrap();
    let found = h.rt.selfprot().unwrap().check_drift();
    let now = current(path).unwrap();
    fs::write(path, &was).unwrap();
    assert!(
        found
            .iter()
            .any(|d| matches!(d, sp::Drift::Value { path: p, .. } if p == Path::new(path))),
        "{found:?}"
    );
    assert_eq!(now, was, "restored");
    assert!(!h.rt.selfprot().unwrap().drift().is_empty(), "ATTENTION NEEDED kept");
}

// ── Governed root and root daemons' sockets (R3-6) ──────────────────────────

fn socket_refused(name: &str) {
    let Some(h) = t1() else { return };
    let (path, _l) = root_listener(h.dir.path(), name);
    let mut ops = h.ops();
    assert_eq!(ops.run(&["connect", path.to_str().unwrap()]), EPERM, "{name}");
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn snapd_install_by_tainted_root_refused_t1() {
    // A root listener off the allow list stands in for /run/snapd.socket.
    socket_refused("snapd.socket");
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn incus_socket_by_tainted_root_refused_t1() {
    socket_refused("unix.socket");
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn machined_varlink_shell_by_tainted_root_refused_t1() {
    socket_refused("io.systemd.Machine");
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn tainted_root_journal_and_resolve_still_allowed() {
    let Some(h) = t1() else { return };
    let mut ops = h.ops();
    let own = h.path("own.sock");
    assert_eq!(
        ops.run(&["listen_connect", own.to_str().unwrap()]),
        0,
        "own tree's listener"
    );
    for (sock, op) in [
        ("/run/systemd/journal/stdout", "connect"),
        ("/run/systemd/journal/socket", "connect_dgram"),
        ("/run/systemd/resolve/io.systemd.Resolve", "connect"),
    ] {
        if !Path::new(sock).exists() {
            eprintln!("{sock} absent: skipped");
            continue;
        }
        assert_eq!(ops.run(&[op, sock]), 0, "{sock}");
    }
}

// ── Object sets in the kernel (B0-L3, design 3.2 to 3.5) ────────────────────

fn load_sets(h: &H, plan: &sp::SetPlan) -> sp::SetLoadReport {
    let r = h.rt.selfprot().unwrap().maps().load_sets(&h.maps, plan).unwrap();
    assert!(r.unresolved.is_empty(), "every test path is named: {:?}", r.unresolved);
    r
}

fn set_refusals(h: &H) -> i64 {
    h.rt.selfprot().unwrap().maps().counter(sp::SPC_SET_REFUSALS).unwrap()
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn credential_store_read_refused_and_own_files_allowed_t1() {
    // A1: a governed process reads no credential store it did not create.
    let Some(h) = t1() else { return };
    let cred = h.path("id_test");
    fs::write(&cred, b"secret").unwrap();
    let plain = h.path("notes");
    fs::write(&plain, b"x").unwrap();
    load_sets(
        &h,
        &sp::SetPlan {
            members: vec![(cred.clone(), sp::set_bits::CRED)],
            ..sp::SetPlan::default()
        },
    );
    let before = set_refusals(&h);
    let mut ops = h.ops();
    assert_eq!(ops.run(&["open_r", cred.to_str().unwrap()]), EPERM);
    assert_eq!(ops.run(&["open_w", cred.to_str().unwrap()]), EPERM);
    assert_eq!(ops.run(&["open_r", plain.to_str().unwrap()]), 0);
    assert!(set_refusals(&h) >= before + 2);
    // The ungoverned test process is not affected.
    assert_eq!(fs::read(&cred).unwrap(), b"secret");
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn persistence_names_refuse_create_before_they_exist_t1() {
    // A3: names not created yet (`*.desktop`, `autostart/**`) are refused at
    // create, long names included; an exclusion is honoured.
    use prx_sd_trust::setmap::{NM_NOT, NM_SUBTREE, NameKey};
    let Some(h) = t1() else { return };
    let anchor = h.dir.path().to_path_buf();
    let desktop = NameKey::of("*.desktop");
    let name = |key: NameKey, value: u32| sp::SetName {
        anchor: anchor.clone(),
        depth: 0,
        chain: 0,
        name: key.hash(),
        value,
    };
    let auto = h.path("autostart");
    fs::create_dir(&auto).unwrap();
    load_sets(
        &h,
        &sp::SetPlan {
            names: vec![
                name(desktop, sp::set_bits::PERSIST),
                name(NameKey::of("keep.desktop"), sp::set_bits::PERSIST | NM_NOT),
                name(NameKey::of("autostart"), sp::set_bits::PERSIST | NM_SUBTREE),
            ],
            suffix_lens: vec![8],
            ..sp::SetPlan::default()
        },
    );
    let mut ops = h.ops();
    let p = |n: &str| h.path(n).to_str().unwrap().to_owned();
    assert_eq!(ops.run(&["create", &p("evil.desktop")]), EPERM);
    let long = format!("{}.desktop", "a".repeat(90));
    assert_eq!(
        ops.run(&["create", &p(&long)]),
        EPERM,
        "a long name matches by its tail"
    );
    assert_eq!(ops.run(&["create", &p("keep.desktop")]), 0, "exclusion");
    assert_eq!(ops.run(&["create", &p("plain.txt")]), 0);
    assert_eq!(ops.run(&["create", &p("autostart/job")]), EPERM, "below a subtree name");
    assert_eq!(ops.run(&["mkdir", &p("autostart/sub")]), EPERM);
    // A rename into a persistence name is refused too.
    assert_eq!(ops.run(&["rename", &p("plain.txt"), &p("moved.desktop")]), EPERM);
    assert!(!h.path("evil.desktop").exists());
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn backups_unlink_refused_read_allowed_t1() {
    // A2: backups are read, never removed, renamed or written.
    let Some(h) = t1() else { return };
    let repo = h.path("backup");
    fs::create_dir(&repo).unwrap();
    let snap = repo.join("snap.tar");
    fs::write(&snap, b"data").unwrap();
    load_sets(
        &h,
        &sp::SetPlan {
            dirs: vec![(repo, sp::set_bits::BACKUPS, 0)],
            ..sp::SetPlan::default()
        },
    );
    let mut ops = h.ops();
    let s = snap.to_str().unwrap();
    assert_eq!(ops.run(&["open_r", s]), 0);
    assert_eq!(ops.run(&["unlink", s]), EPERM);
    assert_eq!(ops.run(&["open_w", s]), EPERM);
    assert_eq!(ops.run(&["rename", s, h.path("out.tar").to_str().unwrap()]), EPERM);
    assert_eq!(ops.run(&["link", s, h.path("hard").to_str().unwrap()]), EPERM);
    assert_eq!(fs::read(&snap).unwrap(), b"data");
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn trust_anchor_and_its_ancestor_refused_t1() {
    // A6: a trust anchor is not modified, and a directory above one is not
    // renamed away (the anchor would leave its path).
    let Some(h) = t1() else { return };
    let up = h.path("etc-like");
    fs::create_dir(&up).unwrap();
    let anchor = up.join("trusted.gpg");
    fs::write(&anchor, b"key").unwrap();
    load_sets(
        &h,
        &sp::SetPlan {
            members: vec![(anchor.clone(), sp::set_bits::ANCHORS)],
            dirs: vec![(up.clone(), 0, prx_sd_trust::setmap::PD_ANCHOR_ANCESTOR)],
            ..sp::SetPlan::default()
        },
    );
    let mut ops = h.ops();
    assert_eq!(ops.run(&["open_r", anchor.to_str().unwrap()]), 0);
    assert_eq!(ops.run(&["open_w", anchor.to_str().unwrap()]), EPERM);
    assert_eq!(ops.run(&["unlink", anchor.to_str().unwrap()]), EPERM);
    assert_eq!(
        ops.run(&["rename", up.to_str().unwrap(), h.path("moved").to_str().unwrap()]),
        EPERM
    );
    assert!(anchor.exists());
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn snapshot_destroy_ioctl_refused_t1() {
    // A2 (M13): snapshot and device-mapper destruction commands.
    let Some(h) = t1() else { return };
    let f = h.path("plain");
    fs::write(&f, b"x").unwrap();
    let mut ops = h.ops();
    // BTRFS_IOC_SNAP_DESTROY: _IOW(0x94, 15, struct btrfs_ioctl_vol_args).
    assert_eq!(ops.run(&["ioctl", f.to_str().unwrap(), "5000940f"]), EPERM);
    // DM_DEV_REMOVE: _IOWR(0xfd, 4, struct dm_ioctl).
    assert_eq!(ops.run(&["ioctl", f.to_str().unwrap(), "c138fd04"]), EPERM);
    // An unrelated command reaches the filesystem (FIONREAD on a file: 0).
    assert_eq!(ops.run(&["ioctl", f.to_str().unwrap(), "541b"]), 0);
}

#[test]
#[ignore = "root: BPF, tier 1"]
fn block_device_write_open_refused_t1() {
    // A2: a governed process opens no block device for writing.
    let Some(h) = t1() else { return };
    let dev = h.path("blk");
    let c = cstr(dev.to_str().unwrap());
    // SAFETY: mknod(2) with a valid path; loop device 7:0 (opening it changes nothing).
    let rc = unsafe { libc::mknod(c.as_ptr(), libc::S_IFBLK | 0o600, libc::makedev(7, 0)) };
    assert_eq!(rc, 0, "mknod");
    let own = fs::OpenOptions::new().write(true).open(&dev);
    if skip_unless(errno_of(&own) != libc::EACCES, "the test directory is on a nodev mount") {
        return;
    }
    drop(own);
    let mut ops = h.ops();
    assert_eq!(ops.run(&["open_w", dev.to_str().unwrap()]), EPERM);
}
