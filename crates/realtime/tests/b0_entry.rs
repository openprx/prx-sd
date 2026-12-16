//! B0-L2E entry-point taint: the named tests of design
//! `P000-B0-default-protection-design.md` (revision 6.1), section 10.2, rows
//! B0-L2E of revisions 2 to 6, that run inert in a rootful container (TR-4,
//! TR-5, TR-5b, TR-11, H-6, KC-16).
//!
//! Root only (BPF, cgroupfs, mount), so every test is ignored and runs in the
//! rootful lane on qa-vm, in the host pid namespace:
//!
//! ```text
//! cargo test -p prx-sd-realtime --features ebpf --test b0_entry -- --ignored --test-threads=1
//! ```
//!
//! Every test runs in its own cgroup scope (design 1.10), holds a watchdog
//! (`entry_support`), and keeps its files on a tmpfs it mounts itself. The
//! trusted tools are copies on that tmpfs, trusted with the identity word the
//! indexer stores (`prx_sd_trust::interp::GrammarTable::kernel_word`), and
//! the grammar tables are the compiled floor of `interpreters.toml`.
//!
//! The container's libraries live on overlay, which is never trust-eligible,
//! while a host's are package-verified; so the library directories are
//! loaded as exempt package locations here, standing in for that trust.
//!
//! Inert only: copies of `sh`, `bash`, `cat`, `cp`, `mv`, `sleep`, `make`
//! and of this test binary, shell scripts that write a pid file and sleep,
//! and a TCP listener on 127.0.0.1 inside the test process (no network is
//! needed; the gate runs with `--network=none`). Nothing is downloaded.

#![cfg(all(target_os = "linux", feature = "ebpf"))]
#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stdout,
    clippy::too_many_lines,
    clippy::missing_const_for_fn,
    clippy::cast_possible_truncation,
    // Every test holds its harness (programs, pins, scope) to its end on purpose.
    clippy::significant_drop_tightening
)]

mod entry_support;

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use entry_support::{DedicatedFs, Watchdog, spawn_grouped};
use prx_sd_realtime::cgroup::{CgroupLayout, DEFAULT_CGROUP_ROOT, PlacementMode, TreePlacer};
use prx_sd_realtime::ebpf::probe;
use prx_sd_realtime::ebpf::rule_k::TaintLookup;
use prx_sd_realtime::ebpf::{TaintMaps, TaintOptions, TaintRuntime, TaintService};
use prx_sd_realtime::linux::FanotifyMonitor;
use prx_sd_realtime::monitor::FileSystemMonitor as _;
use prx_sd_realtime::origin_capture::{OriginEvent, OriginKind, OriginReader};
use prx_sd_realtime::rule_k::{
    B0Lookup, ExecRefusal, ExecScanner, GateConfig, Identity, KBasis, KScan, KVerdict, RuleKGate, ScanPlan, Scanners,
};
use prx_sd_realtime::taint::{
    self, EventKind, ObjKey, PT_HIJACKED, PT_INTERP, PT_INTERP_PENDING, PT_NETDATA, PT_NETPIPE, PT_OPERAND_BOUND,
    PT_PKGFILE, ProcTrust, TRUST_ANY_UID, TaintEvent, Tier, TrustClass,
};
use prx_sd_realtime::taint_entry::{
    EntryTables, H6_SKIP_SUBTREE, ImplicitSpec, OM_NET_DERIVED, OM_PKGFILE_OK, PKG_DIRS, PKGDIR_EXEMPT,
};
use prx_sd_trust::interp::GrammarTable;
use prx_sd_trust::objsets::ObjectSets;
use prx_sd_trust::pattern::Homes;
use prx_sd_trust::provenance::bits;

static SERIAL: parking_lot::Mutex<()> = parking_lot::const_mutex(());
static SEQ: AtomicU32 = AtomicU32::new(0);

const WAIT: Duration = Duration::from_secs(5);
const HELPER_WAIT: Duration = Duration::from_secs(30);

// ── Helper modes (a trusted copy of this test binary) ───────────────────────

/// Entry point of the helper modes; does nothing unless `PRXSD_ENTRY_HELPER` is set.
#[test]
#[ignore = "helper entry point; started by the tests themselves"]
fn entry_helper() {
    let Ok(mode) = std::env::var("PRXSD_ENTRY_HELPER") else {
        return;
    };
    let args: Vec<String> = std::env::var("PRXSD_ENTRY_ARGS")
        .unwrap_or_default()
        .split('\u{1f}')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    match mode.as_str() {
        "splice_to_fifo" => helper_splice_to_fifo(&args),
        "dgram_send" => helper_dgram_send(&args),
        "dgram_recv" => helper_dgram_recv(&args),
        "origin_download" => helper_origin_download(&args),
        "origin_setxattr" => helper_origin_setxattr(&args),
        other => panic!("unknown helper mode {other}"),
    }
}

/// Sets (`args[1]` non-empty) or removes `user.xdg.origin.url` on `args[0]`;
/// returns the errno (0: done).
fn origin_xattr(path: &str, url: &str) -> i32 {
    let p = std::ffi::CString::new(path).unwrap();
    let name = std::ffi::CString::new("user.xdg.origin.url").unwrap();
    // SAFETY: NUL-terminated path and name; the value pointer and length come from one live slice.
    let rc = unsafe {
        if url.is_empty() {
            libc::removexattr(p.as_ptr(), name.as_ptr())
        } else {
            libc::setxattr(p.as_ptr(), name.as_ptr(), url.as_ptr().cast(), url.len(), 0)
        }
    };
    if rc == 0 {
        0
    } else {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    }
}

/// A stand-in download: creates `args[0]`, writes it, sets its origin URL
/// `args[1]`, and writes the errno of the attribute call to `args[2]`.
fn helper_origin_download(args: &[String]) {
    fs::write(&args[0], b"downloaded bytes\n").unwrap();
    let rc = origin_xattr(&args[0], &args[1]);
    fs::write(&args[2], rc.to_string()).unwrap();
}

/// Sets (or, with an empty `args[1]`, removes) the origin URL of `args[0]`
/// and writes the errno to `args[2]`.
fn helper_origin_setxattr(args: &[String]) {
    let rc = origin_xattr(&args[0], &args[1]);
    fs::write(&args[2], rc.to_string()).unwrap();
}

/// Moves stdin into the FIFO `args[0]` with splice(2) only (KC-16: no
/// `pipe_write`, so only the splice fill points can record the bits).
fn helper_splice_to_fifo(args: &[String]) {
    let out = fs::OpenOptions::new().write(true).open(&args[0]).unwrap();
    loop {
        // SAFETY: both descriptors are open for the whole call; null offsets
        // are allowed for pipes.
        let n = unsafe { libc::splice(0, std::ptr::null_mut(), out.as_raw_fd(), std::ptr::null_mut(), 65536, 0) };
        if n <= 0 {
            break;
        }
    }
}

/// Connects to 127.0.0.1:`args[0]` (network data), then sends one datagram
/// to the unbound Unix socket path `args[1]`.
fn helper_dgram_send(args: &[String]) {
    let mut s = TcpStream::connect(("127.0.0.1", args[0].parse::<u16>().unwrap())).unwrap();
    let mut b = [0u8; 4];
    s.read_exact(&mut b).unwrap();
    let u = std::os::unix::net::UnixDatagram::unbound().unwrap();
    u.send_to(b"data", &args[1]).unwrap();
}

/// Binds the Unix datagram socket `args[0]`, writes its pid to `args[1]`,
/// receives one datagram and sleeps.
fn helper_dgram_recv(args: &[String]) {
    let u = std::os::unix::net::UnixDatagram::bind(&args[0]).unwrap();
    fs::write(&args[1], std::process::id().to_string()).unwrap();
    let mut b = [0u8; 16];
    let _ = u.recv(&mut b).unwrap();
    fs::write(format!("{}.got", args[1]), "1").unwrap();
    std::thread::sleep(Duration::from_secs(10));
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

fn assert_host_pidns() {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let nspid = status
        .lines()
        .find_map(|l| l.strip_prefix("NSpid:"))
        .map_or(1, |v| v.split_whitespace().count());
    assert_eq!(nspid, 1, "run in the host pid namespace (--pid=host)");
}

fn proc_cgroup(pid: u32) -> String {
    prx_sd_realtime::cgroup::parse_proc_cgroup(&fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap()).unwrap()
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

/// A container's processes sit in the cgroup root, which cannot have
/// children with processes; they move to a leaf first.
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

/// The test scope (design 1.10): the test process moves into
/// `prxsd-b0e-<pid>-<n>/runner`, so the programs act on its children only.
struct Scope {
    dir: PathBuf,
    home: String,
}

impl Scope {
    fn new() -> Self {
        assert_host_pidns();
        prepare_cgroup_root();
        let name = format!(
            "prxsd-b0e-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let dir = Path::new(DEFAULT_CGROUP_ROOT).join(name);
        fs::create_dir_all(dir.join("runner")).unwrap();
        let home = proc_cgroup(std::process::id());
        fs::write(dir.join("runner/cgroup.procs"), std::process::id().to_string()).unwrap();
        Self { dir, home }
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

/// The library directories of the container, exempt as a host's
/// package-verified libraries would be trusted.
const LIB_DIRS: &[&str] = &["/lib", "/lib64", "/usr/lib", "/usr/lib64", "/usr/libexec", "/usr/share"];

struct E {
    rt: TaintRuntime,
    maps: TaintMaps,
    tier: Tier,
    table: GrammarTable,
    sets: ObjectSets,
    sh: PathBuf,
    sleep: PathBuf,
    exe: PathBuf,
    children: Vec<Child>,
    // Field order is drop order: the programs go before the scope and the file system.
    _scope: Scope,
    fs: DedicatedFs,
    _wd: Watchdog,
    _serial: parking_lot::MutexGuard<'static, ()>,
}

impl E {
    fn new() -> Self {
        Self::with(|_| {})
    }

    /// As [`Self::new`], with the start options adjusted by `adjust`.
    fn with(adjust: impl FnOnce(&mut TaintOptions)) -> Self {
        let serial = SERIAL.lock();
        let wd = Watchdog::arm();
        // Mounted before the programs start, so the start's filesystem table has it.
        let fs = DedicatedFs::new();
        let scope = Scope::new();
        let decision = taint::decide_tier(
            &probe::run_probes(),
            std::env::var("PRXSD_TEST_DISABLE_FMOD_RET").is_ok_and(|v| v == "1"),
        );
        assert_ne!(decision.tier, Tier::Off, "B0 is off on this kernel: {decision:?}");
        let mut opts = TaintOptions::from_decision(&decision);
        opts.pin_dir = PathBuf::from(format!(
            "/sys/fs/bpf/prx-sd-b0e-{}-{}/v{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed),
            prx_sd_realtime::ebpf::loader::LAYOUT_VERSION
        ));
        opts.scope_cgroup = Some(scope.dir.clone());
        adjust(&mut opts);
        let rt = TaintRuntime::start(&opts).expect("taint programs load (root and BTF needed)");
        let maps = rt.maps().clone();

        let sets = ObjectSets::compiled(&Homes::from_passwd("root:x:0:0:root:/root:/bin/sh\n"));
        let table = GrammarTable::from_sets(&sets).unwrap();
        let tables = EntryTables {
            opts: table.kernel_opts(),
            grammars: table.kernel_grammars(),
            names: table.kernel_names(),
            implicit: table
                .kernel_implicit()
                .iter()
                .map(|r| ImplicitSpec {
                    tool: r.tool,
                    flags: r.flags,
                    names: r.names[..r.count as usize].to_vec(),
                })
                .collect(),
            subs: table.kernel_implicit_subs(),
        };
        maps.load_entry_tables(&tables).unwrap();
        let mut dirs: Vec<(&str, u32)> = PKG_DIRS.to_vec();
        dirs.extend(LIB_DIRS.iter().map(|d| (*d, PKGDIR_EXEMPT)));
        maps.load_pkg_dir_list(Path::new("/"), &dirs).unwrap();

        let bin = fs.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        let mut e = Self {
            rt,
            maps,
            tier: decision.tier,
            table,
            sets,
            sh: PathBuf::new(),
            sleep: PathBuf::new(),
            exe: PathBuf::new(),
            children: Vec::new(),
            _scope: scope,
            fs,
            _wd: wd,
            _serial: serial,
        };
        e.sh = e.tool("sh");
        e.sleep = e.tool("sleep");
        let exe = e.path("bin/helper");
        fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        e.trust(&exe);
        e.exe = exe;
        e
    }

    fn path(&self, name: &str) -> PathBuf {
        self.fs.path().join(name)
    }

    /// A trusted copy of a system tool, with the identity word the indexer stores.
    fn tool(&self, name: &str) -> PathBuf {
        self.tool_as(&which(name), name)
    }

    fn tool_as(&self, src: &Path, name: &str) -> PathBuf {
        let p = self.path(&format!("bin/{name}"));
        fs::copy(src, &p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        self.trust(&p);
        p
    }

    /// Trusts `path` with the identity word of its resolved name.
    fn trust(&self, path: &Path) -> ObjKey {
        let bits = self.sets.identity_bits(path, &[]);
        let word = self.table.kernel_word(path, bits);
        let f = fs::File::open(path).unwrap();
        let snap = self.maps.write_snapshot(&f).unwrap();
        self.maps
            .trust_file(&f, &snap, TrustClass::PackageVerified, word, TRUST_ANY_UID)
            .unwrap()
    }

    fn key(&self, path: &Path) -> ObjKey {
        self.maps.object_key(&fs::File::open(path).unwrap()).unwrap().unwrap()
    }

    /// An untrusted file.
    fn file(&self, name: &str, body: &str) -> PathBuf {
        let p = self.path(name);
        fs::write(&p, body).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        p
    }

    /// A script body that records its pid in `pidfile` and then sleeps.
    fn park(&self, pidfile: &Path) -> String {
        format!("echo $$ > {}\n{} 10\n", pidfile.display(), self.sleep.display())
    }

    fn spawn(&mut self, cmd: &mut Command) -> u32 {
        let c = spawn_grouped(cmd.current_dir(self.fs.path())).unwrap();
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

    fn wait_flags(&self, pid: u32, flags: u32) -> ProcTrust {
        self.wait_entry(pid, |e| e.flags & flags == flags)
            .filter(|e| e.flags & flags == flags)
            .unwrap_or_else(|| {
                panic!(
                    "process {pid} never had {flags:#x}: {:?}\n{:?}\n{}",
                    self.entry(pid),
                    self.ep(pid),
                    self.facts()
                )
            })
    }

    /// The entry-point state of `pid` (task storage only).
    fn ep(&self, pid: u32) -> Option<prx_sd_realtime::taint_entry::EntryProc> {
        use std::os::fd::{AsFd as _, FromRawFd as _};
        // SAFETY: pidfd_open with no flags; the descriptor is owned right below.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, libc::pid_t::try_from(pid).ok()?, 0) };
        let fd = i32::try_from(fd).ok().filter(|f| *f >= 0)?;
        // SAFETY: a fresh descriptor nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        self.maps.entry_proc_pidfd(fd.as_fd()).ok().flatten()
    }

    /// What a failed wait reports besides the entry: the entry counters, the
    /// fail-closed count and the memory left (task storage and the mark
    /// tables allocate atomically, so a short kernel fails them silently).
    fn facts(&self) -> String {
        let mem = fs::read_to_string("/proc/meminfo")
            .unwrap_or_default()
            .lines()
            .filter(|l| l.starts_with("MemAvailable") || l.starts_with("VmallocUsed"))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "entry counters {:?}, fail-closed {:?}, {mem}",
            self.maps.entry_counters(),
            self.maps.counter(taint::CNT_FAIL_CLOSED)
        )
    }

    fn assert_not_governed(&self, pid: u32) {
        std::thread::sleep(Duration::from_millis(300));
        let e = self.entry(pid);
        assert!(!e.is_some_and(|e| e.governed()), "process {pid} is governed: {e:?}");
    }

    /// Runs this test binary (trusted copy) in a helper mode.
    fn helper(&mut self, mode: &str, args: &[&str], stdin: Stdio) -> u32 {
        let exe = self.exe.clone();
        self.helper_as(&exe, mode, args, stdin)
    }

    /// Runs `exe`, a copy of this test binary, in a helper mode.
    fn helper_as(&mut self, exe: &Path, mode: &str, args: &[&str], stdin: Stdio) -> u32 {
        let exe = exe.to_path_buf();
        self.spawn(
            Command::new(exe)
                .args(["--exact", "entry_helper", "--ignored", "--test-threads=1"])
                .env("PRXSD_ENTRY_HELPER", mode)
                .env("PRXSD_ENTRY_ARGS", args.join("\u{1f}"))
                .stdin(stdin)
                .stdout(Stdio::null()),
        )
    }

    /// A service thread whose placer writes into a plain directory (events only).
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
}

impl Drop for E {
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

fn wait_pid(file: &Path) -> u32 {
    let deadline = Instant::now() + HELPER_WAIT;
    loop {
        if let Some(pid) = fs::read_to_string(file).ok().and_then(|s| s.trim().parse().ok()) {
            return pid;
        }
        assert!(Instant::now() < deadline, "{} never got a pid", file.display());
        std::thread::sleep(Duration::from_millis(20));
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

/// A loopback listener that sends `body` to every connection and keeps it open.
fn serve(body: impl Into<String>) -> u16 {
    let body: String = body.into();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let _ = s.write_all(body.as_bytes());
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_secs(15));
                drop(s);
            });
        }
    });
    port
}

fn mkfifo(path: &Path) {
    let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
    // SAFETY: a valid NUL-terminated path.
    let rc = unsafe { libc::mkfifo(c.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo {}", path.display());
}

// ── TR-4: interpreter rule by identity ──────────────────────────────────────

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn learned_home_interpreter_runs_untrusted_script_tainted() {
    let mut e = E::new();
    // A learned interpreter in a home version manager: trusted, INTERP by its name.
    let dir = e.path("home/u/.pyenv/versions/3.12/bin");
    fs::create_dir_all(&dir).unwrap();
    let interp = dir.join("sh");
    fs::copy(&e.sh, &interp).unwrap();
    fs::set_permissions(&interp, fs::Permissions::from_mode(0o755)).unwrap();
    e.trust(&interp);
    let pidfile = e.path("p");
    let script = e.file("x.sh", &e.park(&pidfile));
    let pid = e.spawn(Command::new(&interp).arg(&script));
    let ev = e.wait_flags(pid, PT_INTERP);
    assert_eq!(ev.flags & PT_INTERP_PENDING, 0, "bound, no longer pending: {ev:?}");
    assert_eq!(wait_pid(&pidfile), pid);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn symlinked_interpreter_name_still_interpreter() {
    let mut e = E::new();
    let link = e.path("mytool");
    std::os::unix::fs::symlink(&e.sh, &link).unwrap();
    let pidfile = e.path("p");
    let script = e.file("x", &e.park(&pidfile));
    let pid = e.spawn(Command::new(&link).arg(&script));
    e.wait_flags(pid, PT_INTERP);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn busybox_sh_untrusted_script_tainted() {
    let Some(bb) = which_opt("busybox") else {
        println!("busybox absent: skipped");
        return;
    };
    let mut e = E::new();
    let busybox = e.tool_as(&bb, "busybox");
    let pidfile = e.path("p");
    let script = e.file("x.sh", &e.park(&pidfile));
    let pid = e.spawn(Command::new(&busybox).arg("sh").arg(&script));
    e.wait_flags(pid, PT_INTERP);
    // A non-interpreter applet is not an interpreter.
    let pid = e.spawn(Command::new(&busybox).args(["sleep", "5"]));
    e.assert_not_governed(pid);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn trusted_operand_binds_and_releases_pending_tree() {
    let mut e = E::new();
    let (_svc, rx) = e.events();
    let pidfile = e.path("p");
    let script = e.file("ok.sh", &format!("echo $$ > {}\nread x\n", pidfile.display()));
    e.trust(&script);
    let sh = e.sh.clone();
    let pid = e.spawn(Command::new(&sh).arg(&script).stdin(Stdio::piped()));
    let new = wait_event(&rx, |ev| ev.kind == EventKind::TreeNew && ev.tgid == pid);
    assert_ne!(new.flags & PT_INTERP_PENDING, 0);
    let rel = wait_event(&rx, |ev| ev.kind == EventKind::TreeReleased && ev.tgid == pid);
    assert_eq!(rel.tree_id, new.tree_id);
    let t = e.wait_flags(pid, PT_OPERAND_BOUND);
    assert!(!t.governed(), "{t:?}");
    assert_eq!(t.tree_id, 0);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn shebang_via_alternatives_symlink_not_pending() {
    let mut e = E::new();
    let alt = e.path("alternatives-sh");
    std::os::unix::fs::symlink(&e.sh, &alt).unwrap();
    let pidfile = e.path("p");
    let script = e.file("tool", &format!("#!{}\n{}", alt.display(), e.park(&pidfile)));
    e.trust(&script);
    e.spawn(&mut Command::new(&script));
    let pid = wait_pid(&pidfile);
    e.assert_not_governed(pid);
    assert!(e.entry(pid).is_none_or(|t| t.flags & PT_INTERP_PENDING == 0));
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn bash_stdin_from_untrusted_file_tainted() {
    let mut e = E::new();
    let pidfile = e.path("p");
    let script = e.file("in.sh", &e.park(&pidfile));
    let sh = e.sh.clone();
    let pid = e.spawn(Command::new(&sh).stdin(fs::File::open(&script).unwrap()));
    e.wait_flags(pid, PT_INTERP);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn process_substitution_operand_tainted() {
    let mut e = E::new();
    let bash = e.tool("bash");
    let pidfile = e.path("p");
    let inner = e.sh.clone();
    // The operand is /dev/fd/63, a pipe: it never binds, so the process stays governed.
    let cmd = format!(
        "{} <(printf '%s' '{}')",
        inner.display(),
        e.park(&pidfile).replace('\'', "")
    );
    e.spawn(Command::new(&bash).arg("-c").arg(cmd));
    let pid = wait_pid(&pidfile);
    let t = e.wait_entry(pid, ProcTrust::governed).unwrap();
    assert!(t.governed(), "{t:?}");
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn operand_reopened_after_swap_still_tainted() {
    let mut e = E::new();
    let mv = e.tool("mv");
    let pidfile = e.path("p");
    let evil = e.file("evil", &e.park(&pidfile));
    // The trusted script replaces itself with an untrusted one and sources it
    // by the same name: the second open binds untrusted, which wins.
    let body = format!("{} {} ./run.sh\n. ./run.sh\n", mv.display(), evil.display());
    let script = e.file("run.sh", &body);
    e.trust(&script);
    let sh = e.sh.clone();
    let pid = e.spawn(Command::new(&sh).arg("run.sh"));
    e.wait_flags(pid, PT_INTERP);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn make_with_untrusted_makefile_governed() {
    let Some(m) = which_opt("make") else {
        println!("make absent: skipped");
        return;
    };
    let mut e = E::new();
    let make = e.tool_as(&m, "make");
    let (_svc, rx) = e.events();
    // `-n`: nothing runs; reading the implicit Makefile is the binding (TR-4 (f)).
    let mk = e.file("Makefile", "all:\n\techo hi\n");
    let pid = e.spawn(Command::new(&make).arg("-n").stdout(Stdio::null()));
    // Pending at exec, then governed by the untrusted Makefile (make exits fast, so by events).
    let new = wait_event(&rx, |ev| ev.kind == EventKind::TreeNew && ev.tgid == pid);
    assert_ne!(new.flags & PT_INTERP_PENDING, 0, "{new:?}");
    let now = wait_event(&rx, |ev| ev.kind == EventKind::PlaceNow && ev.tgid == pid);
    assert_ne!(now.flags & PT_INTERP, 0, "{now:?}");

    // A trusted Makefile releases the pending tree.
    e.trust(&mk);
    let pid = e.spawn(Command::new(&make).arg("-n").stdout(Stdio::null()));
    wait_event(&rx, |ev| ev.kind == EventKind::TreeReleased && ev.tgid == pid);
}

// ── TR-5, TR-5b: network data ──────────────────────────────────────────────

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn inet_socket_on_fd0_is_tainted() {
    let mut e = E::new();
    let pidfile = e.path("p");
    let port = serve(e.park(&pidfile));
    let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let sh = e.sh.clone();
    let pid = e.spawn(Command::new(&sh).stdin(Stdio::from(OwnedFd::from(s))));
    e.wait_flags(pid, PT_NETPIPE);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn bash_dev_tcp_eval_loop_is_tainted() {
    let mut e = E::new();
    let bash = e.tool("bash");
    let port = serve("x\n");
    let pidfile = e.path("p");
    let cmd = format!(
        "exec 3<>/dev/tcp/127.0.0.1/{port}; echo $$ > {}; read -r x <&3; {} 10",
        pidfile.display(),
        e.sleep.display()
    );
    let pid = e.spawn(Command::new(&bash).arg("-c").arg(cmd));
    e.wait_flags(pid, PT_NETPIPE | PT_NETDATA);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn curl_pipe_cat_pipe_sh_is_tainted() {
    let mut e = E::new();
    let bash = e.tool("bash");
    let cat = e.tool("cat");
    let pidfile = e.path("p");
    let port = serve(e.park(&pidfile));
    let cmd = format!(
        "{cat} </dev/tcp/127.0.0.1/{port} | {cat} | {sh}",
        cat = cat.display(),
        sh = e.sh.display()
    );
    e.spawn(Command::new(&bash).arg("-c").arg(cmd));
    let pid = wait_pid(&pidfile);
    e.wait_flags(pid, PT_NETPIPE);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn kc16_splice_fill_carries_netdata() {
    let mut e = E::new();
    let bash = e.tool("bash");
    let cat = e.tool("cat");
    let pidfile = e.path("p");
    let port = serve(e.park(&pidfile));
    let fifo = e.path("fifo");
    mkfifo(&fifo);
    // The reader: code from the FIFO, which only splice(2) fills.
    let sh = e.sh.clone();
    let read_cmd = format!("exec {} < {}", sh.display(), fifo.display());
    e.spawn(Command::new(&sh).arg("-c").arg(read_cmd));
    // The source: network bytes through a pipe into the splicing helper.
    let (r, w) = std::io::pipe().unwrap();
    e.helper("splice_to_fifo", &[fifo.to_str().unwrap()], Stdio::from(r));
    let feed = format!("{} </dev/tcp/127.0.0.1/{port}", cat.display());
    e.spawn(Command::new(&bash).arg("-c").arg(feed).stdout(Stdio::from(w)));
    let pid = wait_pid(&pidfile);
    e.wait_flags(pid, PT_NETPIPE);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn unix_dgram_netdata_propagates() {
    let mut e = E::new();
    let port = serve("data");
    let sock = e.path("dgram.sock");
    let pidfile = e.path("p");
    e.helper(
        "dgram_recv",
        &[sock.to_str().unwrap(), pidfile.to_str().unwrap()],
        Stdio::null(),
    );
    let recv = wait_pid(&pidfile);
    assert!(e.entry(recv).is_none_or(|t| t.flags & PT_NETDATA == 0));
    e.helper(
        "dgram_send",
        &[port.to_string().as_str(), sock.to_str().unwrap()],
        Stdio::null(),
    );
    e.wait_flags(recv, PT_NETDATA);
}

/// bash (`SHELL` with `PT_NETIO`, a marking process) writes `name` from the network.
fn net_derived_file(e: &E, name: &str) -> PathBuf {
    let bash = e.tool("bash");
    let port = serve("echo hi\n");
    let f = e.path(name);
    let cmd = format!(
        "exec 3</dev/tcp/127.0.0.1/{port}; read -r l <&3; echo \"$l\" > {}",
        f.display()
    );
    let mut c = spawn_grouped(Command::new(&bash).arg("-c").arg(cmd).current_dir(e.fs.path())).unwrap();
    assert!(c.wait().unwrap().success());
    assert_ne!(
        e.maps.obj_mark(&e.key(&f)).unwrap() & OM_NET_DERIVED,
        0,
        "the download is NET_DERIVED"
    );
    f
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn net_derived_file_sourced_by_shell_governs_shell() {
    let mut e = E::new();
    let f = net_derived_file(&e, "dl");
    let pidfile = e.path("p");
    let sh = e.sh.clone();
    let pid = e.spawn(Command::new(&sh).arg("-c").arg(format!(
        "echo $$ > {}; . {}; {} 10",
        pidfile.display(),
        f.display(),
        e.sleep.display()
    )));
    e.wait_flags(pid, PT_NETPIPE);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn net_derived_mark_cleared_by_trusted_rewrite() {
    let e = E::new();
    let f = net_derived_file(&e, "dl");
    let sh = e.sh.clone();
    let mut c = spawn_grouped(Command::new(&sh).arg("-c").arg(format!("echo clean > {}", f.display()))).unwrap();
    assert!(c.wait().unwrap().success());
    assert_eq!(e.maps.obj_mark(&e.key(&f)).unwrap() & OM_NET_DERIVED, 0);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn net_derived_mark_follows_copy() {
    let e = E::new();
    let f = net_derived_file(&e, "dl");
    let cp = e.tool("cp");
    let g = e.path("copy");
    let mut c = spawn_grouped(Command::new(&cp).arg(&f).arg(&g)).unwrap();
    assert!(c.wait().unwrap().success());
    assert_ne!(
        e.maps.obj_mark(&e.key(&g)).unwrap() & OM_NET_DERIVED,
        0,
        "R3-4: the mark follows the bytes"
    );
}

// ── H-6 ────────────────────────────────────────────────────────────────────

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn interpreter_reading_untrusted_code_file_hijacked() {
    let mut e = E::new();
    let bash = e.tool("bash");
    let module = e.file("mod.py", "print(1)\n");
    let pidfile = e.path("p");
    let cmd = format!(
        "echo $$ > {}; exec 3< {}; {} 10",
        pidfile.display(),
        module.display(),
        e.sleep.display()
    );
    e.spawn(Command::new(&bash).arg("-c").arg(cmd));
    let pid = wait_pid(&pidfile);
    e.wait_flags(pid, PT_HIJACKED);

    // A trusted code file is not.
    e.trust(&module);
    let second_pidfile = e.path("p2");
    let cmd = format!(
        "echo $$ > {}; exec 3< {}; {} 10",
        second_pidfile.display(),
        module.display(),
        e.sleep.display()
    );
    e.spawn(Command::new(&bash).arg("-c").arg(cmd));
    e.assert_not_governed(wait_pid(&second_pidfile));
}

// ── TR-11: package managers by identity and location ───────────────────────

/// A stand-in manager: a trusted copy of `sh` named `dpkg`, so its identity
/// carries `PKGMGR` by name (and no grammar), reading what the test names.
fn manager(e: &E) -> PathBuf {
    let dpkg = e.tool_as(&e.sh, "dpkg");
    let bits = e.sets.identity_bits(&dpkg, &[]);
    assert_ne!(bits & bits::PKGMGR, 0);
    dpkg
}

fn manager_reads(e: &mut E, dpkg: &Path, what: &str, stdin: Stdio) -> u32 {
    let pidfile = e.path("pm");
    let _ = fs::remove_file(&pidfile);
    let cmd = format!(
        "echo $$ > {}; exec 3< {what}; {} 10",
        pidfile.display(),
        e.sleep.display()
    );
    e.spawn(Command::new(dpkg).arg("-c").arg(cmd).stdin(stdin));
    wait_pid(&pidfile)
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn dpkg_i_renamed_deb_runs_governed() {
    let mut e = E::new();
    let dpkg = manager(&e);
    let zoom = e.file("zoom", "!<arch>\n");
    let pid = manager_reads(&mut e, &dpkg, zoom.to_str().unwrap(), Stdio::null());
    e.wait_flags(pid, PT_INTERP | PT_PKGFILE);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn dpkg_i_from_stdin_runs_governed() {
    let mut e = E::new();
    let dpkg = manager(&e);
    let pid = manager_reads(&mut e, &dpkg, "/dev/stdin", Stdio::piped());
    e.wait_flags(pid, PT_INTERP | PT_PKGFILE);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn pkgfile_exemption_not_inherited() {
    let mut e = E::new();
    let dpkg = manager(&e);
    let zoom = e.file("zoom.deb", "!<arch>\n");
    let pidfile = e.path("child");
    let cmd = format!(
        "exec 3< {}; {sh} -c 'echo $$ > {}; {sleep} 10' & wait",
        zoom.display(),
        pidfile.display(),
        sh = e.sh.display(),
        sleep = e.sleep.display()
    );
    e.spawn(Command::new(&dpkg).arg("-c").arg(cmd));
    let child = wait_pid(&pidfile);
    let t = e.wait_flags(child, PT_INTERP);
    assert_eq!(t.flags & PT_PKGFILE, 0, "PT_PKGFILE is never inherited: {t:?}");
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn verified_or_exempt_package_files_not_governed() {
    let mut e = E::new();
    let dpkg = manager(&e);
    // A verified package file.
    let deb = e.file("ok.deb", "!<arch>\n");
    e.maps.mark_pkgfile_ok(&e.key(&deb)).unwrap();
    let pid = manager_reads(&mut e, &dpkg, deb.to_str().unwrap(), Stdio::null());
    e.assert_not_governed(pid);
    // A file under an exempt location (the manager's own database).
    let db = e.path("var-lib-dpkg");
    fs::create_dir_all(&db).unwrap();
    let status = db.join("status");
    fs::write(&status, "Package: x\n").unwrap();
    let mut dirs: Vec<(&str, u32)> = PKG_DIRS.to_vec();
    dirs.extend(LIB_DIRS.iter().map(|d| (*d, PKGDIR_EXEMPT)));
    let db_str = db.to_str().unwrap().to_owned();
    dirs.push((db_str.as_str(), PKGDIR_EXEMPT));
    e.maps.load_pkg_dir_list(Path::new("/"), &dirs).unwrap();
    let pid = manager_reads(&mut e, &dpkg, status.to_str().unwrap(), Stdio::null());
    e.assert_not_governed(pid);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn governed_write_to_pkgfile_object_refused_t1() {
    let e = E::new();
    if e.tier != Tier::Tier1 {
        println!("tier 2 on this kernel: the race is stated under D-ROOT; skipped");
        return;
    }
    let deb = e.file("ok.deb", "!<arch>\n");
    e.maps.mark_pkgfile_ok(&e.key(&deb)).unwrap();
    assert_ne!(e.maps.obj_mark(&e.key(&deb)).unwrap() & OM_PKGFILE_OK, 0);
    // An untrusted copy of sh is governed from its exec on.
    let u = e.path("u");
    fs::copy(&e.sh, &u).unwrap();
    fs::set_permissions(&u, fs::Permissions::from_mode(0o755)).unwrap();
    let mut c = spawn_grouped(Command::new(&u).arg("-c").arg(format!("echo x >> {}", deb.display()))).unwrap();
    assert!(!c.wait().unwrap().success(), "the write-open is refused");
    assert_eq!(fs::read_to_string(&deb).unwrap(), "!<arch>\n");
}

// ── Audit round 2 (2026-12-11 L2E audit) ────────────────────────────────────

/// bash (a marking process) writes the two-line park script for `pidfile` from the network into `name`.
fn net_derived_script(e: &E, name: &str, pidfile: &Path) -> PathBuf {
    let bash = e.tool("bash");
    let port = serve(e.park(pidfile));
    let f = e.path(name);
    let cmd = format!(
        "exec 3</dev/tcp/127.0.0.1/{port}; read -r a <&3; read -r b <&3; printf '%s\\n%s\\n' \"$a\" \"$b\" > {}",
        f.display()
    );
    let mut c = spawn_grouped(Command::new(&bash).arg("-c").arg(cmd).current_dir(e.fs.path())).unwrap();
    assert!(c.wait().unwrap().success());
    assert_ne!(e.maps.obj_mark(&e.key(&f)).unwrap() & OM_NET_DERIVED, 0);
    f
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn cat_of_net_derived_file_piped_to_sh_is_tainted() {
    // MF-7: what a marking reader passes on through a pipe is network data.
    let mut e = E::new();
    let pidfile = e.path("p");
    let f = net_derived_script(&e, "dl.sh", &pidfile);
    let cat = e.tool("cat");
    let sh = e.sh.clone();
    let cmd = format!("{} {} | {}", cat.display(), f.display(), sh.display());
    e.spawn(Command::new(&sh).arg("-c").arg(cmd));
    let pid = wait_pid(&pidfile);
    e.wait_flags(pid, PT_NETPIPE);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn sh_c_of_cat_net_derived_is_tainted() {
    // MF-7: `sh -c "$(cat x)"`: the substitution's bytes are network data.
    let mut e = E::new();
    let pidfile = e.path("p");
    let f = net_derived_script(&e, "dl.sh", &pidfile);
    let cat = e.tool("cat");
    let bash = e.tool("bash");
    let cmd = format!("{} -c \"$({} {})\"", e.sh.display(), cat.display(), f.display());
    e.spawn(Command::new(&bash).arg("-c").arg(cmd));
    let pid = wait_pid(&pidfile);
    e.wait_flags(pid, PT_NETPIPE);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn trusted_manager_reading_own_info_files_not_governed() {
    // MF-2: dpkg reading info/ files it created itself, with the verification hold on.
    let mut e = E::new();
    let dpkg = manager(&e);
    let db = e.path("var-lib-dpkg");
    fs::create_dir_all(db.join("info")).unwrap();
    let mut dirs: Vec<(&str, u32)> = PKG_DIRS.to_vec();
    dirs.extend(LIB_DIRS.iter().map(|d| (*d, PKGDIR_EXEMPT)));
    let db_str = db.to_str().unwrap().to_owned();
    dirs.push((db_str.as_str(), PKGDIR_EXEMPT));
    e.maps.load_pkg_dir_list(Path::new("/"), &dirs).unwrap();
    e.maps.set_pkg_verify_hold(true).unwrap();
    let list = db.join("info/tool.list");
    let pidfile = e.path("pm");
    let cmd = format!(
        "echo /usr/bin/tool > {l}; echo $$ > {}; exec 3< {l}; {} 10",
        pidfile.display(),
        e.sleep.display(),
        l = list.display()
    );
    e.spawn(Command::new(&dpkg).arg("-c").arg(cmd));
    let pid = wait_pid(&pidfile);
    e.assert_not_governed(pid);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn dpkg_reading_package_under_user_writable_dir_governed() {
    // MF-3: a user-writable directory below an exempt one ($XDG_RUNTIME_DIR, /run/lock under /run).
    let mut e = E::new();
    let dpkg = manager(&e);
    let run = e.path("run");
    let user = run.join("user-1000");
    fs::create_dir_all(&user).unwrap();
    fs::set_permissions(&user, fs::Permissions::from_mode(0o1777)).unwrap();
    let mut dirs: Vec<(&str, u32)> = PKG_DIRS.to_vec();
    dirs.extend(LIB_DIRS.iter().map(|d| (*d, PKGDIR_EXEMPT)));
    let run_str = run.to_str().unwrap().to_owned();
    dirs.push((run_str.as_str(), PKGDIR_EXEMPT));
    e.maps.load_pkg_dir_list(Path::new("/"), &dirs).unwrap();
    let deb = user.join("zoom.deb");
    fs::write(&deb, "!<arch>\n").unwrap();
    let pid = manager_reads(&mut e, &dpkg, deb.to_str().unwrap(), Stdio::null());
    e.wait_flags(pid, PT_INTERP | PT_PKGFILE);
    // Control: a file directly in the exempt root-owned directory stays exempt.
    let own = run.join("dpkg.state");
    fs::write(&own, "x\n").unwrap();
    let pid = manager_reads(&mut e, &dpkg, own.to_str().unwrap(), Stdio::null());
    e.assert_not_governed(pid);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn dpkg_deb_child_reading_package_governs_parent_manager() {
    // MF-1: dpkg runs dpkg-deb on the archive, then writes and runs the scripts itself.
    let mut e = E::new();
    let dpkg = manager(&e);
    let dpkg_deb = e.tool_as(&e.sh, "dpkg-deb");
    let deb = e.file("zoom.deb", "!<arch>\n");
    let pidfile = e.path("pm");
    let cmd = format!(
        "echo $$ > {}; {} -c 'exec 3< {}'; {} 10",
        pidfile.display(),
        dpkg_deb.display(),
        deb.display(),
        e.sleep.display()
    );
    e.spawn(Command::new(&dpkg).arg("-c").arg(cmd));
    let pid = wait_pid(&pidfile);
    e.wait_flags(pid, PT_INTERP | PT_PKGFILE);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn bashrc_d_sh_sourced_by_interactive_bash_not_hijacked() {
    // MF-8: a persistence directory's code files are A3's, not H-6's.
    let mut e = E::new();
    let bash = e.tool("bash");
    let rcd = e.path("bashrc.d");
    fs::create_dir_all(&rcd).unwrap();
    let part = rcd.join("aliases.sh");
    fs::write(&part, "alias ll='ls -l'\n").unwrap();
    let run = |e: &mut E, file: &Path, tag: &str| {
        let pidfile = e.path(tag);
        let cmd = format!(
            "echo $$ > {}; . {}; {} 10",
            pidfile.display(),
            file.display(),
            e.sleep.display()
        );
        e.spawn(Command::new(&bash).arg("-c").arg(cmd));
        wait_pid(&pidfile)
    };
    // Control first: without the directory listed, H-6 applies.
    let pid = run(&mut e, &part, "p0");
    e.wait_flags(pid, PT_HIJACKED);
    let written = e.maps.load_h6_skip(&[(rcd.clone(), H6_SKIP_SUBTREE)]).unwrap();
    assert_eq!(written, vec![rcd]);
    let pid = run(&mut e, &part, "p1");
    e.assert_not_governed(pid);
    // Network data written into it is H-6's again.
    let pidfile = e.path("p2x");
    let dl = net_derived_script(&e, "bashrc.d/dl.sh", &pidfile);
    let pid = run(&mut e, &dl, "p2");
    e.wait_flags(pid, PT_HIJACKED);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn editor_linking_a_runtime_is_not_h6() {
    // D-3: an INTERP identity without a grammar (vim with libpython) reading a .py is not hijacked.
    let mut e = E::new();
    let vim = e.tool_as(&e.sh, "vim");
    let f = e.file("plugin.py", "print(1)\n");
    let pidfile = e.path("p");
    let word = prx_sd_trust::interp::kernel_id_word(bits::INTERP, 0, 0);
    let file = fs::File::open(&vim).unwrap();
    let snap = e.maps.write_snapshot(&file).unwrap();
    e.maps
        .trust_file(&file, &snap, TrustClass::PackageVerified, word, TRUST_ANY_UID)
        .unwrap();
    let cmd = format!(
        "echo $$ > {}; exec 3< {}; {} 10",
        pidfile.display(),
        f.display(),
        e.sleep.display()
    );
    e.spawn(Command::new(&vim).arg("-c").arg(cmd));
    e.assert_not_governed(wait_pid(&pidfile));
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn second_code_option_keeps_trusted_operand_pending() {
    // MF-6c: `bash --rcfile x trusted.sh` binds the trusted operand but is never released.
    let mut e = E::new();
    let bash = e.tool("bash");
    let pidfile = e.path("p");
    let script = e.file("ok.sh", &e.park(&pidfile));
    e.trust(&script);
    let rc = e.file("rc", "true\n");
    e.spawn(Command::new(&bash).arg("--rcfile").arg(&rc).arg(&script));
    let pid = wait_pid(&pidfile);
    let t = e.wait_flags(pid, PT_OPERAND_BOUND);
    assert_ne!(t.flags & PT_INTERP_PENDING, 0, "still pending: {t:?}");
    // Control: the same script alone is released.
    let second = e.path("p2");
    let script2 = e.file("ok2.sh", &e.park(&second));
    e.trust(&script2);
    e.spawn(Command::new(&bash).arg(&script2));
    let pid = wait_pid(&second);
    e.assert_not_governed(pid);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn without_bpf_loop_operands_bind_by_literal_and_options_stay_pending() {
    // MF-4 (D-ARGV): the pre-5.17 rule, forced on this kernel.
    let mut e = E::with(|o| o.no_bpf_loop = true);
    let bash = e.tool("bash");
    // A trusted operand binds by its literal form and is released.
    let p1 = e.path("p1");
    let ok = e.file("ok.sh", &e.park(&p1));
    e.trust(&ok);
    e.spawn(Command::new(&bash).arg(&ok));
    e.assert_not_governed(wait_pid(&p1));
    // An untrusted one governs.
    let p2 = e.path("p2");
    let bad = e.file("bad.sh", &e.park(&p2));
    e.spawn(Command::new(&bash).arg(&bad));
    e.wait_flags(wait_pid(&p2), PT_INTERP);
    // An option first: undecided, so pending (governed).
    let p3 = e.path("p3");
    let ok3 = e.file("ok3.sh", &e.park(&p3));
    e.trust(&ok3);
    e.spawn(Command::new(&bash).arg("-e").arg(&ok3));
    e.wait_flags(wait_pid(&p3), PT_INTERP_PENDING);
    // Inline code is decided from argv[1] alone.
    let p4 = e.path("p4");
    e.spawn(Command::new(&bash).arg("-c").arg(e.park(&p4)));
    e.assert_not_governed(wait_pid(&p4));
}

// ── B0-L6: origin capture (design 3.9) ──────────────────────────────────────

impl E {
    /// The origin ring's records, read from now on.
    fn origin(&self) -> (OriginReader, mpsc::Receiver<OriginEvent>) {
        assert!(self.rt.origin_loaded(), "origin capture did not load on this kernel");
        let (tx, rx) = mpsc::channel();
        let reader = self.rt.origin_reader(tx).unwrap().expect("origin reader");
        (reader, rx)
    }

    /// A trusted copy of this test binary under `name` (its identity word
    /// carries the origin role of the name).
    fn helper_copy(&self, name: &str) -> PathBuf {
        let p = self.path(&format!("bin/{name}"));
        fs::copy(&self.exe, &p).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        self.trust(&p);
        p
    }
}

/// Waits for the errno a helper wrote to `file`.
fn wait_rc(file: &Path) -> i32 {
    // A helper is a fresh exec of this (large) test binary: slow on a small, loaded VM.
    let deadline = Instant::now() + HELPER_WAIT;
    loop {
        if let Some(rc) = fs::read_to_string(file).ok().and_then(|s| s.trim().parse().ok()) {
            return rc;
        }
        assert!(Instant::now() < deadline, "{} never got a result", file.display());
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Every origin record that arrives within `quiet` of the last one.
fn drain_origin(rx: &mpsc::Receiver<OriginEvent>, quiet: Duration) -> Vec<OriginEvent> {
    let mut out = Vec::new();
    while let Ok(ev) = rx.recv_timeout(quiet) {
        out.push(ev);
    }
    out
}

const EOPNOTSUPP: i32 = 95;

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn origin_download_from_stand_in_browser() {
    let mut e = E::new();
    let (_reader, rx) = e.origin();
    let firefox = e.helper_copy("firefox");
    let target = e.path("dl.bin");
    let rc_file = e.path("rc");
    let url = "https://downloads.example.org/tool.bin";
    e.helper_as(
        &firefox,
        "origin_download",
        &[target.to_str().unwrap(), url, rc_file.to_str().unwrap()],
        Stdio::null(),
    );
    let rc = wait_rc(&rc_file);
    let key = e.key(&target);
    let browser = e.key(&firefox);
    let evs = drain_origin(&rx, Duration::from_millis(500));
    let created = evs
        .iter()
        .find(|o| o.kind == OriginKind::Created && o.obj == key)
        .unwrap_or_else(|| panic!("no creation record for the download: {evs:?}"));
    assert_ne!(
        created.actor.id_word & u32::from(bits::BROWSER),
        0,
        "the creator carries the browser role"
    );
    assert_eq!(created.actor.tree_id, 0, "a trusted browser is not governed");
    assert_eq!(
        created.actor.exe.map(|(k, _, _)| k),
        Some(browser),
        "the creator's identity"
    );
    if rc == EOPNOTSUPP {
        println!("SKIP the attribute half: this tmpfs has no user.* attributes");
        return;
    }
    assert_eq!(rc, 0, "setxattr failed");
    let set = evs
        .iter()
        .find(|o| o.kind == OriginKind::XattrSet && o.obj == key)
        .unwrap_or_else(|| panic!("no attribute record: {evs:?}"));
    assert_eq!(set.value, url.as_bytes());
    assert_eq!(set.actor.exe.map(|(k, _, _)| k), Some(browser), "set by the creator");
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn origin_change_by_another_program_names_its_setter() {
    let mut e = E::new();
    let (_reader, rx) = e.origin();
    let target = e.file("doc.bin", "x");
    let rc_file = e.path("rc1");
    e.helper(
        "origin_setxattr",
        &[
            target.to_str().unwrap(),
            "https://other.example/",
            rc_file.to_str().unwrap(),
        ],
        Stdio::null(),
    );
    let rc = wait_rc(&rc_file);
    if rc == EOPNOTSUPP {
        println!("SKIP: this tmpfs has no user.* attributes");
        return;
    }
    assert_eq!(rc, 0);
    let rc2 = e.path("rc2");
    e.helper(
        "origin_setxattr",
        &[target.to_str().unwrap(), "", rc2.to_str().unwrap()],
        Stdio::null(),
    );
    assert_eq!(wait_rc(&rc2), 0);
    let key = e.key(&target);
    let setter = e.key(&e.exe);
    let evs = drain_origin(&rx, Duration::from_millis(500));
    let set = evs
        .iter()
        .find(|o| o.kind == OriginKind::XattrSet && o.obj == key)
        .unwrap_or_else(|| panic!("no attribute record: {evs:?}"));
    assert_eq!(set.actor.exe.map(|(k, _, _)| k), Some(setter), "the setter's identity");
    assert_eq!(set.actor.id_word & u32::from(bits::ORIGIN_ROLES), 0, "no origin role");
    assert!(
        evs.iter().any(|o| o.kind == OriginKind::XattrRemoved && o.obj == key),
        "the removal is recorded: {evs:?}"
    );
    // A change of another attribute is not origin.
    assert!(
        !evs.iter().any(|o| o.kind == OriginKind::Created && o.obj == key),
        "the test process's own creation is not recorded"
    );
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn origin_network_pipe_creation_recorded() {
    let mut e = E::new();
    let (_reader, rx) = e.origin();
    let out = e.path("from-net.txt");
    let pidfile = e.path("p");
    let port = serve(format!("echo x > {}\n{}", out.display(), e.park(&pidfile)));
    let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let sh = e.sh.clone();
    e.spawn(Command::new(&sh).stdin(Stdio::from(OwnedFd::from(s))));
    wait_pid(&pidfile);
    let key = e.key(&out);
    let evs = drain_origin(&rx, Duration::from_millis(500));
    let created = evs
        .iter()
        .find(|o| o.kind == OriginKind::Created && o.obj == key)
        .unwrap_or_else(|| panic!("no creation record: {evs:?}"));
    assert_ne!(created.actor.flags & PT_NETPIPE, 0, "the creator runs network code");
    assert_ne!(created.actor.tree_id, 0, "and is governed");
    assert_eq!(created.actor.exe.map(|(k, _, _)| k), Some(e.key(&sh)));
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn origin_plain_creation_not_recorded() {
    let mut e = E::new();
    let (_reader, rx) = e.origin();
    let out = e.path("plain.txt");
    let pidfile = e.path("p");
    let cmd = format!("echo x > {}; {}", out.display(), e.park(&pidfile));
    let sh = e.sh.clone();
    e.spawn(Command::new(&sh).arg("-c").arg(cmd));
    e.assert_not_governed(wait_pid(&pidfile));
    let key = e.key(&out);
    let evs = drain_origin(&rx, Duration::from_millis(500));
    assert!(
        !evs.iter().any(|o| o.obj == key),
        "a trusted shell without an origin role is not recorded: {evs:?}"
    );
}

// ── B0-L10: rule K at exec (design 3.8) ─────────────────────────────────────

/// Inert bytes a test appends to a copy of `true`: the stand-in scanner
/// refuses any file that holds them.
const K_MARKER: &[u8] = b"PRXSD-RULE-K-TEST-MARKER-0f3a";

/// A scanner that refuses the marker and records the plans it ran.
struct MarkerScanner {
    plans: Arc<parking_lot::Mutex<Vec<ScanPlan>>>,
}

impl ExecScanner for MarkerScanner {
    type Evidence = ();

    fn scan(&self, file: &fs::File, plan: ScanPlan) -> KScan<()> {
        self.plans.lock().push(plan);
        let mut data = Vec::new();
        let mut reader: &fs::File = file;
        if let Err(e) = reader.read_to_end(&mut data) {
            return KScan::bare(KVerdict::Failed(e.to_string()));
        }
        if data.windows(K_MARKER.len()).any(|w| w == K_MARKER) {
            let basis = if plan == ScanPlan::HashOnly {
                KBasis::HashListed
            } else {
                KBasis::Malicious
            };
            KScan::bare(KVerdict::Refuse {
                basis,
                threat: "Test.RuleK.Marker".into(),
            })
        } else {
            KScan::bare(KVerdict::Clean)
        }
    }
}

/// A fanotify monitor on the test's file system with a rule K gate over
/// the taint maps; refusals arrive on the receiver.
struct KGate {
    monitor: FanotifyMonitor,
    rt: tokio::runtime::Runtime,
    plans: Arc<parking_lot::Mutex<Vec<ScanPlan>>>,
    refusals: mpsc::Receiver<ExecRefusal<()>>,
}

impl KGate {
    fn start(e: &E) -> Self {
        let plans = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let (tx, refusals) = mpsc::channel();
        let lookup: Arc<dyn B0Lookup> = Arc::new(TaintLookup::new(e.maps.clone()));
        let gate = RuleKGate::start(
            Scanners::in_process(MarkerScanner {
                plans: Arc::clone(&plans),
            }),
            Some(&lookup),
            move |r: ExecRefusal<()>| {
                let _ = tx.send(r);
            },
            GateConfig::default(),
        )
        .unwrap();
        let mut monitor = FanotifyMonitor::new(256);
        monitor.set_rule_k(Arc::new(gate)).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(monitor.start(&[e.fs.path().to_path_buf()])).unwrap();
        Self {
            monitor,
            rt,
            plans,
            refusals,
        }
    }

    fn refusal(&self) -> ExecRefusal<()> {
        self.refusals.recv_timeout(WAIT).expect("a rule K refusal")
    }
}

impl Drop for KGate {
    fn drop(&mut self) {
        let _ = self.rt.block_on(self.monitor.stop());
    }
}

fn k_program(e: &E, name: &str, marked: bool) -> PathBuf {
    let p = e.path(name);
    let mut bytes = fs::read(which("true")).unwrap();
    if marked {
        bytes.extend_from_slice(K_MARKER);
    }
    fs::write(&p, bytes).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    p
}

const EPERM_K: i32 = 1;

#[test]
#[ignore = "root only: BPF and fanotify; run in the rootful container"]
fn k_untrusted_marker_binary_refused_at_exec() {
    let e = E::new();
    let k = KGate::start(&e);
    let bad = k_program(&e, "k-bad", true);
    let err = Command::new(&bad).current_dir(e.fs.path()).status().unwrap_err();
    assert_eq!(err.raw_os_error(), Some(EPERM_K), "the exec is refused: {err}");
    let r = k.refusal();
    assert_eq!(r.identity, Identity::Untrusted);
    assert_eq!(r.basis, KBasis::Malicious);
    assert!(!r.late, "answered by the verdict, within the budget");
    assert_eq!(r.path.as_deref(), Some(bad.as_path()));
    assert!(
        k.plans.lock().contains(&ScanPlan::Full),
        "an untrusted program gets the full scan"
    );
}

#[test]
#[ignore = "root only: BPF and fanotify; run in the rootful container"]
fn k_trusted_hash_listed_still_refused() {
    let e = E::new();
    let k = KGate::start(&e);
    let listed = k_program(&e, "k-listed", true);
    e.trust(&listed);
    let err = Command::new(&listed).current_dir(e.fs.path()).status().unwrap_err();
    assert_eq!(
        err.raw_os_error(),
        Some(EPERM_K),
        "trust never overrides known-bad: {err}"
    );
    let r = k.refusal();
    assert_eq!(r.identity, Identity::Trusted);
    assert_eq!(r.basis, KBasis::HashListed);
    assert_eq!(
        k.plans.lock().as_slice(),
        &[ScanPlan::HashOnly],
        "a trusted program keeps the hash path"
    );
}

#[test]
#[ignore = "root only: BPF and fanotify; run in the rootful container"]
fn k_clean_untrusted_program_runs() {
    let e = E::new();
    let k = KGate::start(&e);
    let ok = k_program(&e, "k-ok", false);
    let status = Command::new(&ok).current_dir(e.fs.path()).status().unwrap();
    assert!(status.success());
    assert!(k.refusals.try_recv().is_err(), "nothing refused");
    assert_eq!(k.plans.lock().as_slice(), &[ScanPlan::Full]);
}
