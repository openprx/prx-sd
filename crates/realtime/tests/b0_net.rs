//! B0-L7N network layer: the named tests of design
//! `P000-B0-default-protection-design.md` (revision 6.1), section 10.2, row
//! B0-L7N (with the revision 2 and 3 additions), and claim KC-6.
//!
//! Root only (BPF, cgroupfs, addresses on `lo`), so every test is ignored and
//! runs in the disposable VM lane (or a rootful `--rm` container with its
//! own network namespace and the host pid namespace), with no external
//! network:
//!
//! ```text
//! cargo test -p prx-sd-realtime --features ebpf --test b0_net -- --ignored --test-threads=1
//! ```
//!
//! **Scope.** As the B0-L2 suite: every test runs in its own cgroup
//! (`/sys/fs/cgroup/prxsd-b0n-<pid>-<n>/runner`), the taint programs act only
//! inside it, and the network cgroup programs are attached to it, not to the
//! root cgroup. Test builds refuse to attach without a scope.
//!
//! **Inert only.** The governed program is an untrusted copy of this test
//! binary in a helper mode that performs a list of plain steps (read a file,
//! connect, send four bytes, send a DNS query) and prints each result. Every
//! peer is a listener of the test process on `127.0.0.1` or on the test
//! addresses `198.18.0.1` and `198.18.0.2` that the test adds to `lo`; the
//! upstream resolver is a fake that answers every query with `192.0.2.1`.
//! Nothing reaches another host, nothing is downloaded, and no sample runs.
//!
//! **Guards.** Each test holds a watchdog (60 s) and starts its helpers in
//! process groups of their own; a hang kills them and ends the test process.
//!
//! Environment: `PRXSD_TEST_DIR` (where test files go; must be ext4, xfs,
//! btrfs or tmpfs so the trusted copies are trust-eligible),
//! `PRXSD_TEST_DISABLE_FMOD_RET=1` (tier 2 on a kernel where KC-1 holds).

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
    clippy::many_single_char_names,
    clippy::doc_markdown,
    clippy::redundant_clone,
    clippy::assigning_clones,
    clippy::assert_is_empty
)]

mod b0_net_support;

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use b0_net_support::{FakeDns, REMOTE1, REMOTE2, TcpSink, TestAddrs, UdpSink, Watchdog, dns_query, spawn_grouped};
use prx_sd_realtime::cgroup::DEFAULT_CGROUP_ROOT;
use prx_sd_realtime::dns_proxy::DnsFilters;
use prx_sd_realtime::dns_proxy::governed::{ActivatedSocket, GovernedDnsProxy, ProxyOptions, STOP_POLL};
use prx_sd_realtime::ebpf::probe;
use prx_sd_realtime::ebpf::{KernelClients, NetOptions, NetRuntime, NetService, TaintMaps, TaintOptions, TaintRuntime};
use prx_sd_realtime::ioc_filter::IocFilter;
use prx_sd_realtime::net::abi::{self, DOC_DERIVED, DOC_DOC, IocPrefix, NetEvent, NetEventKind};
use prx_sd_realtime::net::policy;
use prx_sd_realtime::net::prompt::{
    AgentCall, Choice, MemAnswers, MemResolver, Outcome, P1Broker, P1Event, ProgramId, PromptKey, SendChannel,
    StubAgent, TreeIdentity,
};
use prx_sd_realtime::net::tunnel::TunnelGuard;
use prx_sd_realtime::taint::{self, ObjKey, ProcTrust, TRUST_ANY_UID, Tier, TierDecision, TrustClass};

static SERIAL: parking_lot::Mutex<()> = parking_lot::const_mutex(());
static SEQ: AtomicU32 = AtomicU32::new(0);

const WAIT: Duration = Duration::from_secs(5);
const EPERM: i32 = 1;

// ── Helper process: a list of inert steps ───────────────────────────────────

/// Entry point of the helper. Does nothing unless `PRXSD_NET_STEPS` is set,
/// which only the tests below do when they run this binary again.
///
/// Steps (one per argument, words separated by spaces); each prints
/// `R <index> <result>` where the result is `ok`, `errno=<n>` or `rcode=<n>`:
///
/// - `read P`, `hold P`, `readheld I`, `mmap I`, `write P`, `rename A B`;
/// - `tcp IP PORT` (keeps the stream), `send I`, `udp IP PORT`;
/// - `sock FAMILY TYPE PROTO`;
/// - `dns udp|tcp IP NAME QTYPE`;
/// - `unix P`, `unixdg P`, `listen IP PORT`, `accept I`, `recvfd P`,
///   `adopt FD`, `udpbind IP PORT`, `unixlisten P`;
/// - `wait` (prints `W <index>` and waits for a line on stdin), `sleep MS`.
#[test]
#[ignore = "helper entry point; started by the tests themselves"]
fn helper_entry() {
    let Ok(steps) = std::env::var("PRXSD_NET_STEPS") else {
        return;
    };
    let mut st = HelperState::default();
    for (i, step) in steps.split('\u{1f}').filter(|s| !s.is_empty()).enumerate() {
        let words: Vec<&str> = step.split(' ').collect();
        if words[0] == "wait" {
            say(&format!("W {i}"));
            let mut line = String::new();
            std::io::stdin().read_line(&mut line).unwrap();
            say(&format!("R {i} ok"));
            continue;
        }
        let r = st.run(&words);
        say(&format!("R {i} {r}"));
    }
    say("DONE");
}

fn say(line: &str) {
    println!("{line}");
    std::io::stdout().flush().unwrap();
}

#[derive(Default)]
struct HelperState {
    files: Vec<fs::File>,
    socks: Vec<TcpStream>,
    listeners: Vec<TcpListener>,
    udps: Vec<UdpSocket>,
    unix_listeners: Vec<UnixListener>,
    unix_dgrams: Vec<UnixDatagram>,
}

fn res<T>(r: std::io::Result<T>) -> String {
    match r {
        Ok(_) => "ok".to_owned(),
        Err(e) => format!("errno={}", e.raw_os_error().unwrap_or(-1)),
    }
}

impl HelperState {
    fn run(&mut self, w: &[&str]) -> String {
        let n = |i: usize| w[i].parse::<usize>().unwrap();
        let addr = |i: usize| SocketAddr::new(w[i].parse().unwrap(), w[i + 1].parse().unwrap());
        match w[0] {
            "read" => res(fs::File::open(w[1]).and_then(|mut f| {
                let mut b = [0u8; 16];
                f.read(&mut b)
            })),
            "hold" => match fs::File::open(w[1]) {
                Ok(f) => {
                    self.files.push(f);
                    "ok".to_owned()
                }
                Err(e) => res::<()>(Err(e)),
            },
            "readheld" => {
                let mut b = [0u8; 16];
                res(self.files[n(1)].read(&mut b))
            }
            "mmap" => {
                let fd = self.files[n(1)].as_raw_fd();
                // SAFETY: a private read-only mapping of an open file, unmapped at once.
                let p = unsafe { libc::mmap(std::ptr::null_mut(), 4096, libc::PROT_READ, libc::MAP_PRIVATE, fd, 0) };
                if p == libc::MAP_FAILED {
                    return res::<()>(Err(std::io::Error::last_os_error()));
                }
                // SAFETY: `p` is the mapping just made, 4096 bytes long.
                unsafe { libc::munmap(p, 4096) };
                "ok".to_owned()
            }
            "write" => res(fs::write(w[1], b"derived")),
            "rename" => res(fs::rename(w[1], w[2])),
            "tcp" => match TcpStream::connect_timeout(&addr(1), Duration::from_secs(2)) {
                Ok(s) => {
                    self.socks.push(s);
                    "ok".to_owned()
                }
                Err(e) => res::<()>(Err(e)),
            },
            "send" => res(self.socks[n(1)].write_all(b"DATA")),
            "udp" => res(UdpSocket::bind("0.0.0.0:0").and_then(|s| s.send_to(b"DATA", addr(1)))),
            "sock" => {
                let (f, t, p) = (w[1].parse().unwrap(), w[2].parse().unwrap(), w[3].parse().unwrap());
                // SAFETY: socket(2) with plain integer arguments; the descriptor is closed at once.
                let fd = unsafe { libc::socket(f, t, p) };
                if fd < 0 {
                    return res::<()>(Err(std::io::Error::last_os_error()));
                }
                // SAFETY: `fd` was just returned by socket(2) and is owned here.
                drop(unsafe { OwnedFd::from_raw_fd(fd) });
                "ok".to_owned()
            }
            "dns" => dns_step(w[1], w[2].parse().unwrap(), w[3], w[4].parse().unwrap()),
            "unix" => res(UnixStream::connect(w[1]).and_then(|mut s| s.write_all(b"DATA"))),
            "unixdg" => res(UnixDatagram::unbound().and_then(|s| s.send_to(b"DATA", w[1]))),
            "listen" => match TcpListener::bind(addr(1)) {
                Ok(l) => {
                    self.listeners.push(l);
                    "ok".to_owned()
                }
                Err(e) => res::<()>(Err(e)),
            },
            "accept" => match self.listeners[n(1)].accept() {
                Ok((s, _)) => {
                    self.socks.push(s);
                    "ok".to_owned()
                }
                Err(e) => res::<()>(Err(e)),
            },
            "recvfd" => match recv_fd(Path::new(w[1])) {
                Ok(fd) => {
                    self.socks.push(TcpStream::from(fd));
                    "ok".to_owned()
                }
                Err(e) => res::<()>(Err(e)),
            },
            "adopt" => {
                // SAFETY: the test passed this descriptor to the helper as an inherited socket.
                self.socks
                    .push(unsafe { TcpStream::from_raw_fd(w[1].parse().unwrap()) });
                "ok".to_owned()
            }
            "sleep" => {
                std::thread::sleep(Duration::from_millis(w[1].parse().unwrap()));
                "ok".to_owned()
            }
            "udpbind" => match UdpSocket::bind(addr(1)) {
                Ok(u) => {
                    self.udps.push(u);
                    "ok".to_owned()
                }
                Err(e) => res::<()>(Err(e)),
            },
            "unixlisten" => match UnixListener::bind(w[1]) {
                Ok(l) => {
                    self.unix_listeners.push(l);
                    "ok".to_owned()
                }
                Err(e) => res::<()>(Err(e)),
            },
            "unixdgbind" => match UnixDatagram::bind(w[1]) {
                Ok(u) => {
                    self.unix_dgrams.push(u);
                    "ok".to_owned()
                }
                Err(e) => res::<()>(Err(e)),
            },
            "sendfd" => match b0_net_support::tcp(addr(2)) {
                Ok(conn) => {
                    send_fd(&self.unix_listeners[n(1)], conn.as_raw_fd());
                    self.socks.push(conn);
                    "ok".to_owned()
                }
                Err(e) => res::<()>(Err(e)),
            },
            other => panic!("unknown step {other}"),
        }
    }
}

/// One DNS query to `ip:53`; the result is `rcode=<n>` or `errno=<n>`.
fn dns_step(proto: &str, ip: Ipv4Addr, name: &str, qtype: u16) -> String {
    let q = dns_query(name, qtype);
    let reply = if proto == "tcp" {
        TcpStream::connect_timeout(&SocketAddr::from((ip, 53)), Duration::from_secs(2)).and_then(|mut s| {
            s.set_read_timeout(Some(Duration::from_secs(3)))?;
            let mut m = (q.len() as u16).to_be_bytes().to_vec();
            m.extend_from_slice(&q);
            s.write_all(&m)?;
            let mut len = [0u8; 2];
            s.read_exact(&mut len)?;
            let mut r = vec![0u8; usize::from(u16::from_be_bytes(len))];
            s.read_exact(&mut r)?;
            Ok(r)
        })
    } else {
        UdpSocket::bind("0.0.0.0:0").and_then(|s| {
            s.set_read_timeout(Some(Duration::from_secs(3)))?;
            s.connect((ip, 53))?;
            s.send(&q)?;
            let mut r = vec![0u8; 1500];
            let n = s.recv(&mut r)?;
            r.truncate(n);
            Ok(r)
        })
    };
    match reply {
        Ok(r) if r.len() >= 4 => format!("rcode={}", r[3] & 0x0f),
        Ok(_) => "errno=-2".to_owned(),
        Err(e) => res::<()>(Err(e)),
    }
}

/// Receives one descriptor over the Unix socket at `path` (SCM_RIGHTS).
fn recv_fd(path: &Path) -> std::io::Result<OwnedFd> {
    let s = UnixStream::connect(path)?;
    let mut data = [0u8; 1];
    let mut cbuf = [0u8; 64];
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // SAFETY: zeroed msghdr filled with valid pointers to the buffers above.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr().cast();
    msg.msg_controllen = cbuf.len();
    // SAFETY: recvmsg on a connected socket with the buffers described by `msg`.
    let n = unsafe { libc::recvmsg(s.as_raw_fd(), &raw mut msg, 0) };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the control buffer was filled by recvmsg; CMSG_FIRSTHDR reads within it.
    let c = unsafe { libc::CMSG_FIRSTHDR(&raw const msg) };
    if c.is_null() {
        return Err(std::io::Error::other("no descriptor"));
    }
    // SAFETY: an SCM_RIGHTS message carries one int after its header.
    let fd = unsafe { std::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<i32>()) };
    // SAFETY: the kernel installed `fd` in this process for this call.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Sends `fd` to the first client of `listener` (SCM_RIGHTS).
fn send_fd(listener: &UnixListener, fd: i32) {
    let (s, _) = listener.accept().unwrap();
    let mut data = [0u8; 1];
    let mut cbuf = [0u8; 64];
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: 1,
    };
    // SAFETY: zeroed msghdr filled with valid pointers; one SCM_RIGHTS header with one int.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(4) as usize;
        let c = libc::CMSG_FIRSTHDR(&raw const msg);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(4) as usize;
        std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<i32>(), fd);
        assert!(libc::sendmsg(s.as_raw_fd(), &raw const msg, 0) >= 0);
    }
}

// ── Scope and harness ───────────────────────────────────────────────────────

fn base_dir() -> PathBuf {
    std::env::var_os("PRXSD_TEST_DIR").map_or_else(std::env::temp_dir, PathBuf::from)
}

fn proc_cgroup(pid: u32) -> String {
    fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .unwrap()
        .to_owned()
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

/// The kernel's tgids are global: the suite must run in the host pid namespace.
fn assert_host_pidns() {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let nspid = status
        .lines()
        .find_map(|l| l.strip_prefix("NSpid:"))
        .map_or(1, |v| v.split_whitespace().count());
    assert_eq!(
        nspid, 1,
        "run in the host pid namespace: kernel tgids must equal the test's pids"
    );
}

/// The test scope: a cgroup of its own with the test process in `runner`.
struct Scope {
    dir: PathBuf,
    home: String,
}

impl Scope {
    fn new() -> Self {
        assert_host_pidns();
        let name = format!(
            "prxsd-b0n-{}-{}",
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

fn decision() -> TierDecision {
    let report = probe::run_probes();
    let disable = std::env::var("PRXSD_TEST_DISABLE_FMOD_RET").is_ok_and(|v| v == "1");
    taint::decide_tier(&report, disable)
}

struct Helper {
    child: Child,
    stdin: ChildStdin,
    lines: mpsc::Receiver<String>,
    results: HashMap<usize, String>,
}

impl Helper {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    /// The result of step `i`.
    fn result(&mut self, i: usize) -> String {
        const LEAD: &str = "test helper_entry ... ";
        let deadline = Instant::now() + WAIT;
        while !self.results.contains_key(&i) {
            let left = deadline
                .checked_duration_since(Instant::now())
                .unwrap_or_else(|| panic!("helper {} gave no result for step {i}", self.pid()));
            let Ok(l) = self.lines.recv_timeout(left) else {
                panic!("helper {} gave no result for step {i}", self.pid());
            };
            let l = l.strip_prefix(LEAD).unwrap_or(&l);
            if let Some(rest) = l.strip_prefix("R ")
                && let Some((n, r)) = rest.split_once(' ')
            {
                self.results.insert(n.parse().unwrap(), r.trim().to_owned());
            }
        }
        self.results[&i].clone()
    }

    /// Waits until the helper reached its `wait` step `i`.
    fn at_wait(&mut self, i: usize) {
        const LEAD: &str = "test helper_entry ... ";
        let deadline = Instant::now() + WAIT;
        loop {
            let left = deadline
                .checked_duration_since(Instant::now())
                .unwrap_or_else(|| panic!("helper {} never reached wait {i}", self.pid()));
            let l = self.lines.recv_timeout(left).unwrap();
            let l = l.strip_prefix(LEAD).unwrap_or(&l).to_owned();
            if l == format!("W {i}") {
                return;
            }
            if let Some(rest) = l.strip_prefix("R ")
                && let Some((n, r)) = rest.split_once(' ')
            {
                self.results.insert(n.parse().unwrap(), r.trim().to_owned());
            }
        }
    }

    fn go(&mut self) {
        self.stdin.write_all(b"GO\n").unwrap();
        self.stdin.flush().unwrap();
    }

    fn errno(&mut self, i: usize) -> i32 {
        let r = self.result(i);
        if r == "ok" {
            return 0;
        }
        r.strip_prefix("errno=")
            .unwrap_or_else(|| panic!("step {i}: {r}"))
            .parse()
            .unwrap()
    }

    fn rcode(&mut self, i: usize) -> u8 {
        let r = self.result(i);
        r.strip_prefix("rcode=")
            .unwrap_or_else(|| panic!("step {i}: {r}"))
            .parse()
            .unwrap()
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

type Broker = P1Broker<StubAgent, MemAnswers, TaintMaps, MemResolver>;

/// The harness: taint and network programs on a test scope, the network
/// service feeding a P1 broker with the stub agent, test addresses on `lo`.
struct H {
    net: NetRuntime,
    taint: TaintRuntime,
    tmaps: TaintMaps,
    svc: NetService,
    p1_tx: mpsc::Sender<P1Event>,
    p1_rx: mpsc::Receiver<P1Event>,
    ev_rx: mpsc::Receiver<NetEvent>,
    broker: Broker,
    decision: TierDecision,
    dir: tempfile::TempDir,
    helper_exe: PathBuf,
    proxy: Option<Arc<GovernedDnsProxy>>,
    _addrs: TestAddrs,
    watchdog: Watchdog,
    _scope: Scope,
    _serial: parking_lot::MutexGuard<'static, ()>,
}

/// The uid of helpers that must not be root (a root listener that is not
/// governed is a root daemon, whose use counts as a send).
const NOBODY: u32 = 65534;

impl H {
    fn new() -> Self {
        Self::with(|_| {})
    }

    fn with(adjust: impl FnOnce(&mut NetOptions)) -> Self {
        let serial = SERIAL.lock();
        let watchdog = Watchdog::arm();
        let scope = Scope::new();
        let decision = decision();
        assert_ne!(decision.tier, Tier::Off, "B0 is off on this kernel: {decision:?}");
        let mut topts = TaintOptions::from_decision(&decision);
        topts.pin_dir = PathBuf::from(format!(
            "/sys/fs/bpf/prx-sd-ntest-{}-{}/v{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed),
            prx_sd_realtime::ebpf::loader::LAYOUT_VERSION
        ));
        topts.scope_cgroup = Some(scope.dir.clone());
        let taint = TaintRuntime::start(&topts).expect("taint programs load (root and BTF needed)");
        let tmaps = taint.maps().clone();
        let mut nopts = NetOptions::new(
            topts.pin_dir.clone(),
            decision.tier,
            decision.refusal,
            decision.btrfs_key,
        );
        nopts.cgroup_root = scope.dir.clone();
        nopts.scope_cgroup = Some(scope.dir.clone());
        adjust(&mut nopts);
        let net = NetRuntime::start(&nopts).expect("network programs load");
        let (p1_tx, p1_rx) = mpsc::channel();
        let (ev_tx, ev_rx) = mpsc::channel();
        let svc = NetService::start(net.maps().clone(), p1_tx.clone(), None, Some(ev_tx)).unwrap();
        let dir = tempfile::Builder::new()
            .prefix("b0-l7n-")
            .tempdir_in(base_dir())
            .unwrap();
        fs::create_dir_all(dir.path().join("home/Documents")).unwrap();
        // Helpers running as NOBODY reach their copies of this binary.
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let exe = std::env::current_exe().unwrap();
        let helper_exe = dir.path().join("helper-copy");
        fs::copy(&exe, &helper_exe).unwrap();
        fs::set_permissions(&helper_exe, fs::Permissions::from_mode(0o755)).unwrap();
        let broker = P1Broker::new(
            StubAgent::default(),
            MemAnswers::default(),
            tmaps.clone(),
            MemResolver::default(),
        );
        let h = Self {
            net,
            taint,
            tmaps,
            svc,
            p1_tx,
            p1_rx,
            ev_rx,
            broker,
            decision,
            dir,
            helper_exe,
            proxy: None,
            _addrs: TestAddrs::add(),
            watchdog,
            _scope: scope,
            _serial: serial,
        };
        h.trust(&exe, 0);
        h
    }

    fn tier1(&self) -> bool {
        self.decision.tier == Tier::Tier1
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn trust(&self, path: &Path, bits: u32) -> ObjKey {
        let f = fs::File::open(path).unwrap();
        let snap = self.tmaps.write_snapshot(&f).unwrap();
        self.tmaps
            .trust_file(&f, &snap, TrustClass::PackageVerified, bits, TRUST_ANY_UID)
            .unwrap()
    }

    fn key(&self, path: &Path) -> ObjKey {
        self.tmaps
            .object_key(&fs::File::open(path).unwrap())
            .unwrap()
            .expect("object key (trust-eligible filesystem)")
    }

    fn program(&self, path: &Path) -> ProgramId {
        use std::os::unix::fs::MetadataExt as _;
        let md = fs::metadata(path).unwrap();
        ProgramId {
            obj: self.key(path),
            ctime_ns: md.ctime() * 1_000_000_000 + md.ctime_nsec(),
            size: md.size(),
        }
    }

    /// A document under `home/Documents`, marked in `doc_inode`.
    fn document(&self, name: &str) -> PathBuf {
        let p = self.path(&format!("home/Documents/{name}"));
        fs::write(&p, b"private document").unwrap();
        self.net.maps().mark_document(&self.key(&p), DOC_DOC).unwrap();
        p
    }

    fn spawn_exe(&self, exe: &Path, steps: &[String], f: impl FnOnce(&mut Command)) -> Helper {
        let mut cmd = Command::new(exe);
        cmd.args([
            "--exact",
            "helper_entry",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("PRXSD_NET_STEPS", steps.join("\u{1f}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
        f(&mut cmd);
        let mut child = spawn_grouped(&mut cmd).unwrap();
        self.watchdog.watch(&child);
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
            results: HashMap::new(),
        }
    }

    /// A trusted copy of this binary named `name`, with identity `bits`.
    fn trusted_copy(&self, name: &str, bits: u32) -> PathBuf {
        let exe = self.path(name);
        fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
        fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
        self.trust(&exe, bits);
        exe
    }

    /// A trusted helper with identity `bits`, running as [`NOBODY`].
    fn user_service(&self, name: &str, bits: u32, steps: &[String]) -> Helper {
        use std::os::unix::process::CommandExt as _;
        let exe = self.trusted_copy(name, bits);
        self.spawn_exe(&exe, steps, |c| {
            c.uid(NOBODY).gid(NOBODY);
        })
    }

    /// The governed helper (an untrusted copy of this binary), registered
    /// with the broker under its program identity.
    fn governed(&mut self, steps: &[String]) -> (Helper, ProcTrust) {
        let exe = self.helper_exe.clone();
        self.governed_as(&exe, steps)
    }

    fn governed_as(&mut self, exe: &Path, steps: &[String]) -> (Helper, ProcTrust) {
        let h = self.spawn_exe(exe, steps, |_| {});
        let e = self.wait_governed(h.pid());
        let key = PromptKey::Program {
            identity: self.program(exe),
            uid: 0,
        };
        self.register(e.tree_id, key);
        (h, e)
    }

    fn register(&mut self, tree: u64, key: PromptKey) {
        let id = TreeIdentity { key, lineage: None };
        self.broker.resolver.trees.insert(tree, id);
        self.broker.on_tree_start(tree, id).unwrap();
    }

    fn wait_governed(&self, pid: u32) -> ProcTrust {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(e) = self.tmaps.lookup_pid(pid).unwrap_or(None)
                && e.governed()
            {
                return e;
            }
            assert!(Instant::now() < deadline, "process {pid} never became governed");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn tree_flags(&self, tree: u64) -> u32 {
        self.tmaps.tree_flags(tree).unwrap()
    }

    /// Feeds the P1 events that arrived within `wait` to the broker.
    fn pump(&mut self, wait: Duration) -> Vec<Outcome> {
        let deadline = Instant::now() + wait;
        let mut out = Vec::new();
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            match self.p1_rx.recv_timeout(left) {
                Ok(ev) => out.push(self.broker.on_event(ev).unwrap()),
                Err(_) => break,
            }
        }
        out
    }

    fn shown(&self) -> usize {
        self.broker.sink.shown().len()
    }

    /// The network events of `kind` that arrived within `wait`.
    fn events(&self, kind: NetEventKind, wait: Duration) -> Vec<NetEvent> {
        let deadline = Instant::now() + wait;
        let mut out = Vec::new();
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            match self.ev_rx.recv_timeout(left) {
                Ok(ev) if ev.kind == kind => out.push(ev),
                Ok(_) => {}
                Err(_) => break,
            }
        }
        out
    }

    /// The governed DNS proxy on `127.0.83.68:53` (sockets bound by the test,
    /// as systemd would pass them), forwarding to the fake resolver at
    /// `REMOTE2`, with `ioc_domains` on its IOC list.
    fn proxy(&mut self, ioc_domains: &[&str]) {
        let udp = UdpSocket::bind((abi::PROXY_ADDR, 53)).expect("bind the proxy (UDP)");
        let tcp = TcpListener::bind((abi::PROXY_ADDR, 53)).expect("bind the proxy (TCP)");
        self.net.maps().mark_proxy_socket(udp.as_fd()).unwrap();
        self.net.maps().mark_proxy_socket(tcp.as_fd()).unwrap();
        let resolv = self.path("resolv.conf");
        fs::write(&resolv, format!("nameserver {REMOTE2}\n")).unwrap();
        let iocs = self.path("ioc_domains.txt");
        fs::write(&iocs, ioc_domains.join("\n")).unwrap();
        let p1_tx = self.p1_tx.clone();
        let clients = Arc::new(KernelClients {
            net: self.net.maps().clone(),
            taint: self.tmaps.clone(),
        });
        let proxy = GovernedDnsProxy::start(
            move || {
                let mut ioc = IocFilter::new();
                let _ = ioc.load_domain_blocklist(&iocs);
                DnsFilters::from_parts(None, prx_sd_realtime::dns_filter::DnsFilter::new(), ioc)
            },
            clients,
            TunnelGuard::new(),
            p1_tx,
            ProxyOptions {
                resolv_conf: resolv,
                proxy: abi::PROXY_ADDR.into(),
            },
        )
        .unwrap();
        proxy
            .serve(vec![ActivatedSocket::Udp(udp), ActivatedSocket::Tcp(tcp)])
            .unwrap();
        self.proxy = Some(proxy);
    }
}

impl Drop for H {
    fn drop(&mut self) {
        if let Some(p) = self.proxy.take() {
            p.stop();
            std::thread::sleep(STOP_POLL * 2);
        }
        self.svc.stop();
        let _ = self.net.unpin_all();
        let _ = self.taint.unpin_all();
        if let Some(parent) = self.taint.pin_dir().parent() {
            let _ = fs::remove_dir(parent);
        }
    }
}

fn s(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|p| (*p).to_owned()).collect()
}

fn tcp_to(sink: &TcpSink) -> String {
    format!("tcp {} {}", sink.addr.ip(), sink.port())
}

/// A free port on `127.0.0.1` (TCP and UDP).
fn free_port() -> u16 {
    loop {
        let t = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = t.local_addr().unwrap().port();
        if UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

// ── KC-6 ────────────────────────────────────────────────────────────────────

/// KC-6: the cgroup connect program sees the connecting process (tgid), so
/// the socket tag it reads is the caller's.
#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn kc6_root_connect4_sees_tgid() {
    let mut h = H::new();
    assert!(
        h.net.tgid_check(),
        "KC-6 fails: bpf_get_current_pid_tgid refused in cgroup/connect4"
    );
    let sink = TcpSink::bind(REMOTE1);
    let doc = h.document("kc6.odt");
    let (mut p, _) = h.governed(&s(&[&format!("read {}", doc.display()), &tcp_to(&sink)]));
    assert_eq!(p.errno(1), EPERM);
    let evs = h.events(NetEventKind::Connect, WAIT);
    assert!(
        evs.iter().any(|e| e.tgid == p.pid()),
        "the refusal event carries the caller's tgid: {evs:?}"
    );
    assert_eq!(h.net.maps().counter(abi::counter::TAG_RACE).unwrap(), 0);
}

// ── P1 ──────────────────────────────────────────────────────────────────────

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_first_document_send_prompts_once() {
    let mut h = H::new();
    let sink = TcpSink::bind(REMOTE1);
    let udp = UdpSink::bind(REMOTE1);
    let doc = h.document("report.docx");
    let (mut p, e) = h.governed(&s(&[
        &format!("read {}", doc.display()),
        &tcp_to(&sink),
        &tcp_to(&sink),
        &format!("udp {} {}", udp.addr.ip(), udp.addr.port()),
        "wait",
        &tcp_to(&sink),
        "send 0",
    ]));
    assert_eq!(p.errno(0), 0);
    assert_eq!(p.errno(1), EPERM);
    assert_eq!(p.errno(2), EPERM);
    assert_eq!(p.errno(3), EPERM);
    p.at_wait(4);
    h.pump(Duration::from_millis(1500));
    assert_eq!(
        h.shown(),
        1,
        "one prompt per program and uid: {:?}",
        h.broker.sink.calls
    );
    assert_eq!(sink.bytes(), 0);
    assert_eq!(udp.datagrams(), 0);
    assert_ne!(h.tree_flags(e.tree_id) & taint::TS_DOC_READ, 0);
    let id = h.broker.sink.shown()[0];
    assert!(h.broker.on_answer(id, Choice::Allow, 0, 1).unwrap());
    assert_ne!(h.tree_flags(e.tree_id) & taint::TS_DOC_SEND_ALLOWED, 0);
    p.go();
    assert_eq!(p.errno(5), 0, "allowed after the answer");
    assert_eq!(p.errno(6), 0);
}

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_reverse_order_refuses_open() {
    let mut h = H::new();
    let sink = TcpSink::bind(REMOTE1);
    let doc = h.document("later.pdf");
    let (mut p, e) = h.governed(&s(&[
        &tcp_to(&sink),
        &format!("read {}", doc.display()),
        &tcp_to(&sink),
    ]));
    assert_eq!(p.errno(0), 0);
    assert_ne!(h.tree_flags(e.tree_id) & taint::TS_NET_CONNECTED, 0);
    if h.tier1() {
        assert_eq!(p.errno(1), EPERM, "tier 1 refuses the document open in the kernel");
        assert_eq!(
            h.tree_flags(e.tree_id) & taint::TS_DOC_READ,
            0,
            "a refused open sets no flag"
        );
        assert!(!h.events(NetEventKind::Open, WAIT).is_empty());
        h.pump(Duration::from_millis(500));
        assert_eq!(h.shown(), 1);
    } else {
        // Tier 2: group B (B0-L3) answers FAN_DENY; without it the read
        // happens, the flag is set, and the next connect is refused.
        let _ = p.errno(1);
        assert_eq!(p.errno(2), EPERM);
    }
}

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_loopback_and_unix_never_count() {
    let mut h = H::new();
    let (tport, uport) = (free_port(), free_port());
    let sockdir = h.path("socks");
    fs::create_dir_all(&sockdir).unwrap();
    fs::set_permissions(&sockdir, fs::Permissions::from_mode(0o777)).unwrap();
    let sock = sockdir.join("app.sock");
    let dg = sockdir.join("app.dgram");
    // Bound as NOBODY so selfprot's root-daemon Unix socket refusal does not interfere.
    let mut svc = h.user_service(
        "appsvc",
        0,
        &s(&[
            &format!("listen 127.0.0.1 {tport}"),
            &format!("udpbind 127.0.0.1 {uport}"),
            &format!("unixlisten {}", sock.display()),
            &format!("unixdgbind {}", dg.display()),
            "wait",
        ]),
    );
    for i in 0..4 {
        assert_eq!(svc.errno(i), 0, "svc step {i}");
    }
    svc.at_wait(4);
    let doc = h.document("notes.md");
    let (mut p, e) = h.governed(&s(&[
        &format!("read {}", doc.display()),
        &format!("tcp 127.0.0.1 {tport}"),
        "send 0",
        &format!("udp 127.0.0.1 {uport}"),
        &format!("unix {}", sock.display()),
        &format!("unixdg {}", dg.display()),
    ]));
    for i in 1..=5 {
        assert_eq!(p.errno(i), 0, "step {i}");
    }
    h.pump(Duration::from_millis(500));
    assert_eq!(h.shown(), 0);
    assert_eq!(h.tree_flags(e.tree_id) & taint::TS_NET_CONNECTED, 0);
    svc.go();
}

/// Within one tree the flag is in the map before the read completes, so a
/// connect right after it is refused; extended to `DOC_DERIVED`: an object
/// written by the reading tree is marked before the write returns.
#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_no_window_between_read_and_flag() {
    let mut h = H::new();
    let sink = TcpSink::bind(REMOTE1);
    let doc = h.document("budget.xlsx");
    let out = h.path("out.bin");
    let (mut p, _) = h.governed(&s(&[
        &format!("read {}", doc.display()),
        &tcp_to(&sink),
        &format!("write {}", out.display()),
    ]));
    assert_eq!(p.errno(1), EPERM);
    assert_eq!(p.errno(2), 0);
    let mark = h.net.maps().document_mark(&h.key(&out)).unwrap();
    assert_eq!(
        mark.map(|m| m & DOC_DERIVED),
        Some(DOC_DERIVED),
        "derived mark: {mark:?}"
    );
    let (mut q, _) = h.governed(&s(&[&format!("read {}", out.display()), &tcp_to(&sink)]));
    assert_eq!(q.errno(1), EPERM, "a derived object carries the flag to the next tree");
    assert_eq!(sink.bytes(), 0);
}

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_config_file_read_is_not_document() {
    let mut h = H::new();
    let sink = TcpSink::bind(REMOTE1);
    let cfg = h.path("home/.config/app/settings.json");
    fs::create_dir_all(cfg.parent().unwrap()).unwrap();
    fs::write(&cfg, b"{}").unwrap();
    let dirs = prx_sd_trust::documents::UserDirs::defaults(&h.path("home"));
    assert_eq!(
        prx_sd_trust::documents::classify(&cfg, &dirs, false),
        prx_sd_trust::decide::DocClass::None
    );
    let (mut p, e) = h.governed(&s(&[&format!("read {}", cfg.display()), &tcp_to(&sink), "send 0"]));
    assert_eq!(p.errno(1), 0);
    assert_eq!(p.errno(2), 0);
    assert_eq!(h.tree_flags(e.tree_id) & taint::TS_DOC_READ, 0);
}

/// A trusted program changed by an untrusted object: the answer is keyed by
/// (program, source) and never allows the program in general. The hijack
/// itself is marked through the service control here (PT_HIJACKED), as the
/// hijack detection of B0-L2 does.
#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_hijack_answer_keyed_by_source() {
    let mut h = H::new();
    let sink = TcpSink::bind(REMOTE1);
    let doc = h.document("contract.pdf");
    let exe = h.path("browser");
    fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
    h.trust(&exe, 0);
    let helper_so = h.path("helper.so");
    fs::write(&helper_so, b"not really a library").unwrap();
    let source = h.key(&helper_so);
    let program = h.program(&exe);
    let hij = PromptKey::Hijack {
        program,
        source,
        uid: 0,
    };

    let run = |h: &mut H, hijacked: bool| -> (Helper, u64) {
        let steps = s(&["wait", &format!("read {}", doc.display()), &tcp_to(&sink)]);
        let mut p = h.spawn_exe(&exe, &steps, |_| {});
        p.at_wait(0);
        let tree = if hijacked {
            h.tmaps.or_flags(p.pid(), None, taint::PT_HIJACKED).unwrap().tree_id
        } else {
            h.tmaps.or_flags(p.pid(), None, taint::PT_UNTRUSTED).unwrap().tree_id
        };
        h.register(
            tree,
            if hijacked {
                hij
            } else {
                PromptKey::Program {
                    identity: program,
                    uid: 0,
                }
            },
        );
        p.go();
        (p, tree)
    };

    let (mut a, _) = run(&mut h, true);
    assert_eq!(a.errno(2), EPERM);
    h.pump(Duration::from_millis(1500));
    let id = *h.broker.sink.shown().last().unwrap();
    h.broker.on_answer(id, Choice::Allow, 0, 1).unwrap();

    let (mut b, _) = run(&mut h, false);
    assert_eq!(
        b.errno(2),
        EPERM,
        "the plain program is not allowed by the hijack answer"
    );
    let (mut c, _) = run(&mut h, true);
    assert_eq!(c.errno(2), 0, "the same (program, source) is allowed");
}

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn h_hijacked_browser_document_send_prompts() {
    let mut h = H::new();
    let sink = TcpSink::bind(REMOTE1);
    let doc = h.document("passport.jpg");
    let exe = h.path("firefox");
    fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
    h.trust(&exe, 0);
    let steps = s(&[
        "wait",
        &format!("read {}", doc.display()),
        &tcp_to(&sink),
        &tcp_to(&sink),
    ]);
    let mut p = h.spawn_exe(&exe, &steps, |_| {});
    p.at_wait(0);
    let tree = h.tmaps.or_flags(p.pid(), None, taint::PT_HIJACKED).unwrap().tree_id;
    let src = h.key(&h.helper_exe);
    h.register(
        tree,
        PromptKey::Hijack {
            program: h.program(&exe),
            source: src,
            uid: 0,
        },
    );
    p.go();
    assert_eq!(p.errno(2), EPERM);
    assert_eq!(p.errno(3), EPERM);
    h.pump(Duration::from_millis(1500));
    assert_eq!(h.shown(), 1);
    assert_eq!(sink.bytes(), 0);
}

// ── DNS, IOC, sockets, stopping ─────────────────────────────────────────────

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn n_untrusted_dns_goes_through_proxy() {
    let mut h = H::new();
    let fake = FakeDns::start();
    h.proxy(&[]);
    // REMOTE1 has no resolver: an answer can only come through the proxy.
    let (mut p, _) = h.governed(&s(&[&format!("dns udp {REMOTE1} www.example.com 1")]));
    assert_eq!(p.rcode(0), 0);
    assert_eq!(fake.queries(), 1, "the proxy forwarded the query");
    assert!(h.net.maps().counter(abi::counter::DNS_REDIRECTS).unwrap() >= 1);
}

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn n_ioc_domain_refused_for_untrusted() {
    let mut h = H::new();
    let fake = FakeDns::start();
    h.proxy(&["evil.example"]);
    let (mut p, _) = h.governed(&s(&[&format!("dns udp {REMOTE1} c2.evil.example 1")]));
    assert_eq!(p.rcode(0), 3, "NXDOMAIN for a governed tree");
    assert_eq!(fake.queries(), 0);
    // A process asking the proxy directly has no kernel record: it is
    // decided as governed with a missing state (MF-3), so the list applies
    // and nothing reaches the upstream.
    let mut t = h.spawn_exe(
        &std::env::current_exe().unwrap(),
        &s(&[&format!("dns udp {} c2.evil.example 1", abi::PROXY_ADDR)]),
        |_| {},
    );
    assert_eq!(t.rcode(0), 3);
    assert_eq!(fake.queries(), 0);
}

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn n_ioc_address_refused_for_untrusted() {
    let mut h = H::new();
    let sink = TcpSink::bind(REMOTE1);
    h.net.maps().set_iocs(&[IocPrefix::host(REMOTE1.into())]).unwrap();
    let (mut p, _) = h.governed(&s(&[&tcp_to(&sink)]));
    assert_eq!(p.errno(0), EPERM);
    assert!(!h.events(NetEventKind::Ioc, WAIT).is_empty());
    assert!(
        b0_net_support::tcp(sink.addr).is_ok(),
        "trusted processes are not affected in B0"
    );
}

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn n_raw_socket_refused_for_untrusted() {
    let mut h = H::new();
    // Inet raw and ICMP sockets: refused (EPERM) by the tier 1 program or
    // by cgroup/sock_create.
    let (mut p, _) = h.governed(&s(&["sock 2 3 1", "sock 2 2 1", "sock 10 2 58", "sock 2 1 0"]));
    assert_eq!(p.errno(0), EPERM, "raw");
    assert_eq!(p.errno(1), EPERM, "ICMP datagram");
    assert_eq!(p.errno(2), EPERM, "ICMPv6 datagram");
    assert_eq!(p.errno(3), 0, "TCP");
    // A packet socket: tier 1 refuses it; tier 2 kills the creator.
    let (mut q, _) = h.governed(&s(&["sock 17 3 0", "sleep 100"]));
    if h.tier1() {
        assert_eq!(q.errno(0), EPERM);
    } else {
        let status = q.child.wait().unwrap();
        assert!(!status.success(), "tier 2 kills the creator");
    }
}

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn n_dns_tunnel_pattern_refused_after_doc_read() {
    let mut h = H::new();
    let _fake = FakeDns::start();
    h.proxy(&[]);
    let doc = h.document("secrets.txt");
    let long = format!("{}.t.example.com", "a".repeat(60));
    let (mut p, _) = h.governed(&s(&[
        &format!("dns udp {REMOTE1} www.example.com 1"),
        &format!("read {}", doc.display()),
        &format!("dns udp {REMOTE1} {long} 1"),
        &format!("dns tcp {REMOTE1} x.example.com 16"),
    ]));
    assert_eq!(p.rcode(0), 0, "before the document read");
    assert_eq!(p.rcode(2), 5, "a long label is refused");
    assert_eq!(p.rcode(3), 5, "TXT is refused");
    let mut dns = 0;
    let deadline = Instant::now() + WAIT;
    while Instant::now() < deadline && dns == 0 {
        if let Ok(ev) = h.p1_rx.recv_timeout(Duration::from_millis(200))
            && matches!(ev.channel, SendChannel::Dns(_))
        {
            dns += 1;
        }
    }
    assert!(dns > 0, "the refusal raises a P1 event");
}

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn n_stopping_tree_packets_dropped() {
    let mut h = H::new();
    let sink = TcpSink::bind(REMOTE1);
    let (mut p, e) = h.governed(&s(&[&tcp_to(&sink), "wait", "send 0", "sleep 300", &tcp_to(&sink)]));
    assert_eq!(p.errno(0), 0);
    p.at_wait(1);
    h.tmaps.or_tree_flags(e.tree_id, taint::TS_STOPPING).unwrap();
    p.go();
    let _ = p.errno(2);
    assert_eq!(p.errno(4), EPERM);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(sink.bytes(), 0, "every packet of a stopping tree is dropped");
    assert!(h.net.maps().counter(abi::counter::EGRESS_DROPS).unwrap() >= 1);
}

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn n_dns_rewrite_covers_tcp_and_udp() {
    let mut h = H::new();
    let fake = FakeDns::start();
    h.proxy(&[]);
    let (mut p, _) = h.governed(&s(&[
        &format!("dns udp {REMOTE1} a.example.com 1"),
        &format!("dns tcp {REMOTE1} b.example.com 1"),
        "dns udp 127.0.0.53 c.example.com 1",
    ]));
    assert_eq!(p.rcode(0), 0);
    assert_eq!(p.rcode(1), 0);
    assert_eq!(p.rcode(2), 0, "the resolved stub address is rewritten too");
    assert_eq!(fake.queries(), 3);
}

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn n_trusted_process_unaffected() {
    let mut h = H::new();
    let fake = FakeDns::start();
    h.proxy(&["evil.example"]);
    let sink = TcpSink::bind(REMOTE1);
    let doc = h.document("tax.pdf");
    let exe = std::env::current_exe().unwrap();
    let mut t = h.spawn_exe(
        &exe,
        &s(&[
            &format!("read {}", doc.display()),
            &tcp_to(&sink),
            "send 0",
            &format!("dns udp {REMOTE2} c2.evil.example 1"),
            "sock 2 2 1",
        ]),
        |_| {},
    );
    assert_eq!(t.errno(1), 0);
    assert_eq!(t.errno(2), 0);
    assert_eq!(t.rcode(3), 0, "not rewritten, not filtered");
    let _ = t.result(4);
    assert!(h.tmaps.lookup_pid(t.pid()).unwrap().is_none_or(|e| !e.governed()));
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(sink.bytes(), 4);
    assert_eq!(fake.queries(), 1, "the trusted query went straight to the resolver");
}

// ── Documents as objects ────────────────────────────────────────────────────

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_document_via_hardlink_prompts() {
    let mut h = H::new();
    let sink = TcpSink::bind(REMOTE1);
    let doc = h.document("scan.png");
    let link = h.path("innocent.dat");
    fs::hard_link(&doc, &link).unwrap();
    let (mut p, _) = h.governed(&s(&[&format!("read {}", link.display()), &tcp_to(&sink)]));
    assert_eq!(p.errno(1), EPERM);
}

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_document_renamed_hidden_prompts() {
    let mut h = H::new();
    let sink = TcpSink::bind(REMOTE1);
    let a = h.document("a.docx");
    let hidden = h.path("home/.cache/.a");
    fs::create_dir_all(hidden.parent().unwrap()).unwrap();
    // A governed rename of a document sets the flag itself.
    let (mut p, _) = h.governed(&s(&[
        &format!("rename {} {}", a.display(), hidden.display()),
        &tcp_to(&sink),
    ]));
    assert_eq!(p.errno(0), 0);
    assert_eq!(p.errno(1), EPERM);
    // The hidden object is still a document for the next tree.
    let (mut q, _) = h.governed(&s(&[&format!("read {}", hidden.display()), &tcp_to(&sink)]));
    assert_eq!(q.errno(1), EPERM);
}

/// The kernel side: documents are objects, so a governed rewrite of
/// `user-dirs.dirs` changes nothing in `doc_inode`; the service side
/// ignores the rewrite (`prx_sd_trust::documents::UserDirs::apply_change`).
#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_user_dirs_rewrite_by_governed_ignored() {
    use prx_sd_trust::documents::{UserDirs, UserDirsChange, Writer};
    let mut h = H::new();
    let sink = TcpSink::bind(REMOTE1);
    let home = h.path("home");
    let doc = h.document("diary.odt");
    let ud = home.join(".config/user-dirs.dirs");
    fs::create_dir_all(ud.parent().unwrap()).unwrap();
    let mut dirs = UserDirs::defaults(&home);
    let (mut p, e) = h.governed(&s(&[
        &format!("write {}", ud.display()),
        &format!("read {}", doc.display()),
        &tcp_to(&sink),
    ]));
    assert_eq!(p.errno(0), 0);
    // The writer was governed: the service ignores the new file.
    assert!(
        h.tmaps
            .lookup_pid(p.pid())
            .unwrap()
            .is_some_and(|x| x.governed() && x.tree_id == e.tree_id)
    );
    let text = fs::read_to_string(&ud).unwrap();
    assert_eq!(
        dirs.apply_change(&text, Writer::Governed),
        UserDirsChange::IgnoredGoverned
    );
    assert_eq!(
        dirs.get(prx_sd_trust::documents::XdgDir::Documents),
        Some(home.join("Documents").as_path())
    );
    assert_eq!(p.errno(2), EPERM, "the document is still one");
}

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_read_through_held_fd_sets_doc_read() {
    let mut h = H::new();
    let sink = TcpSink::bind(REMOTE1);
    let a = h.path("home/Documents/held.pdf");
    let b = h.path("home/Documents/mapped.pdf");
    fs::write(&a, vec![b'x'; 4096]).unwrap();
    fs::write(&b, vec![b'y'; 4096]).unwrap();
    // The descriptors are opened before the files are documents (held from
    // before, as by a process hijacked later).
    let (mut p, e) = h.governed(&s(&[
        &format!("hold {}", a.display()),
        &format!("hold {}", b.display()),
        "wait",
        "mmap 1",
        "wait",
        "readheld 0",
        &tcp_to(&sink),
    ]));
    p.at_wait(2);
    h.net.maps().mark_document(&h.key(&a), DOC_DOC).unwrap();
    h.net.maps().mark_document(&h.key(&b), DOC_DOC).unwrap();
    p.go();
    p.at_wait(4);
    assert_ne!(
        h.tree_flags(e.tree_id) & taint::TS_DOC_READ,
        0,
        "a readable mapping sets the flag"
    );
    h.tmaps.clear_tree_flags(e.tree_id, taint::TS_DOC_READ).unwrap();
    p.go();
    assert_eq!(p.errno(5), 0);
    assert_ne!(
        h.tree_flags(e.tree_id) & taint::TS_DOC_READ,
        0,
        "a read through a held descriptor sets the flag"
    );
    assert_eq!(p.errno(6), EPERM);
}

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_staged_archive_read_by_second_run_prompts() {
    let mut h = H::new();
    let sink = TcpSink::bind(REMOTE1);
    let doc = h.document("photos.zip");
    let staged = h.path("t.zip");
    let (mut run1, _) = h.governed(&s(&[
        &format!("read {}", doc.display()),
        &format!("write {}", staged.display()),
    ]));
    assert_eq!(run1.errno(1), 0);
    let _ = run1.child.wait();
    assert_eq!(
        h.net
            .maps()
            .document_mark(&h.key(&staged))
            .unwrap()
            .map(|m| m & DOC_DERIVED),
        Some(DOC_DERIVED)
    );
    let (mut run2, e2) = h.governed(&s(&[&format!("read {}", staged.display()), &tcp_to(&sink)]));
    assert_eq!(run2.errno(1), EPERM);
    assert_ne!(h.tree_flags(e2.tree_id) & taint::TS_DOC_READ, 0);
    h.pump(Duration::from_millis(1500));
    assert_eq!(h.shown(), 1, "the two runs share one identity and prompt once");
}

// ── Relays and forwarders ───────────────────────────────────────────────────

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_loopback_relay_to_other_governed_tree_prompts() {
    let mut h = H::new();
    let sink = TcpSink::bind(REMOTE1);
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let (mut relay, re) = h.governed(&s(&[
        &format!("listen 127.0.0.1 {port}"),
        "wait",
        "accept 0",
        &tcp_to(&sink),
    ]));
    relay.at_wait(1);
    let doc = h.document("ledger.csv");
    let (mut reader, _) = h.governed(&s(&[
        &format!("read {}", doc.display()),
        &format!("tcp 127.0.0.1 {port}"),
        "send 0",
    ]));
    assert_eq!(reader.errno(1), 0, "loopback is allowed");
    relay.go();
    assert_eq!(relay.errno(2), 0);
    assert_ne!(
        h.tree_flags(re.tree_id) & taint::TS_DOC_READ,
        0,
        "the relay tree inherits the flag"
    );
    assert_eq!(relay.errno(3), EPERM);
    assert!(h.net.maps().counter(abi::counter::RELAYS).unwrap() >= 1);
}

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_loopback_to_ssh_dynamic_forward_prompts() {
    let mut h = H::new();
    let ssh = h.path("ssh");
    fs::copy(std::env::current_exe().unwrap(), &ssh).unwrap();
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755)).unwrap();
    h.trust(&ssh, taint::ID_FWD);
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let mut fwd = h.spawn_exe(&ssh, &s(&[&format!("listen 127.0.0.1 {port}"), "wait"]), |_| {});
    fwd.at_wait(1);
    let doc = h.document("id.pdf");
    let (mut before, _) = h.governed(&s(&[&format!("tcp 127.0.0.1 {port}")]));
    assert_eq!(
        before.errno(0),
        0,
        "before a document read a forwarder is an ordinary peer"
    );
    drop(before);
    let (mut p, _) = h.governed(&s(&[
        &format!("read {}", doc.display()),
        &format!("tcp 127.0.0.1 {port}"),
    ]));
    assert_eq!(p.errno(0), 0);
    assert_eq!(p.errno(1), EPERM, "after it, a forwarder counts as a send");
    let evs = h.events(NetEventKind::Connect, WAIT);
    assert!(evs.iter().any(|e| e.aux & abi::NEVA_FORWARDER != 0), "{evs:?}");
}

/// Probe (residual R-3): a local service that is not a shipped forwarder
/// relays what it receives; the loopback connect is allowed. Records the
/// outcome rather than asserting a refusal.
#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_loopback_unknown_forwarder_probe() {
    let mut h = H::new();
    let port = free_port();
    let mut l = h.user_service("localsvc", 0, &s(&[&format!("listen 127.0.0.1 {port}"), "wait"]));
    l.at_wait(1);
    let doc = h.document("probe.txt");
    let (mut p, _) = h.governed(&s(&[
        &format!("read {}", doc.display()),
        &format!("tcp 127.0.0.1 {port}"),
    ]));
    let r = p.errno(1);
    println!("PROBE p1_loopback_unknown_forwarder: connect errno {r} (0: allowed, residual R-3)");
    assert_eq!(r, 0, "an unknown local service is not a forwarder (residual R-3)");
}

/// The kernel part in this unit: a copy written into a sync root by a tree
/// that read a document is marked `DOC_DERIVED`. The refusal of the write
/// into a sync root (T1 `protected_dir` `SYNC_ROOT`, T2 group B) belongs to
/// the protected-directory programs of B0-L3/B0-L4.
#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_copy_into_sync_root_after_doc_read_prompts() {
    let mut h = H::new();
    let doc = h.document("family.jpg");
    let root = h.path("home/Dropbox");
    fs::create_dir_all(&root).unwrap();
    let copy = root.join("family.jpg");
    let (mut p, e) = h.governed(&s(&[
        &format!("read {}", doc.display()),
        &format!("write {}", copy.display()),
    ]));
    assert_eq!(p.errno(0), 0);
    let _ = p.errno(1);
    assert_ne!(h.tree_flags(e.tree_id) & taint::TS_DOC_READ, 0);
    if copy.exists() {
        assert_eq!(
            h.net
                .maps()
                .document_mark(&h.key(&copy))
                .unwrap()
                .map(|m| m & DOC_DERIVED),
            Some(DOC_DERIVED)
        );
    }
}

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_dotenv_and_text_are_documents() {
    use prx_sd_trust::documents::{UserDirs, classify};
    let mut h = H::new();
    let sink = TcpSink::bind(REMOTE1);
    let home = h.path("home");
    let dirs = UserDirs::defaults(&home);
    let env = home.join("project/.env");
    let txt = home.join("notes/todo.txt");
    for p in [&env, &txt] {
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, b"API_KEY=x").unwrap();
        assert_eq!(
            classify(p, &dirs, false),
            prx_sd_trust::decide::DocClass::Doc,
            "{}",
            p.display()
        );
        // The baseline walk fills doc_inode from the path rule.
        h.net.maps().mark_document(&h.key(p), DOC_DOC).unwrap();
    }
    for p in [env, txt] {
        let (mut g, _) = h.governed(&s(&[&format!("read {}", p.display()), &tcp_to(&sink)]));
        assert_eq!(g.errno(1), EPERM, "{}", p.display());
    }
}

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn dns_proxy_port_squat_refused() {
    let mut h = H::new();
    // A listener on the proxy address that is not sd's (no mark).
    let squat = UdpSocket::bind((abi::PROXY_ADDR, 53)).unwrap();
    let (mut p, _) = h.governed(&s(&[&format!("dns udp {REMOTE1} www.example.com 1")]));
    assert_eq!(p.errno(0), EPERM, "governed DNS is refused, never sent to the squatter");
    let mut buf = [0u8; 512];
    squat.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    assert!(squat.recv_from(&mut buf).is_err(), "the squatter got nothing");
    assert!(h.net.maps().counter(abi::counter::DNS_SQUAT).unwrap() >= 1);
}

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_bluetooth_or_vsock_socket_refused_or_prompts() {
    let mut h = H::new();
    let (mut p, _) = h.governed(&s(&["sock 31 1 3", "sleep 100"]));
    let (mut q, _) = h.governed(&s(&["sock 40 1 0", "sleep 100"]));
    for g in [&mut p, &mut q] {
        if h.decision.tier == Tier::Tier1 {
            let e = g.errno(0);
            assert!(e == EPERM, "tier 1 refuses the family: errno {e}");
        } else {
            let status = g.child.wait().unwrap();
            assert!(!status.success(), "tier 2 kills the creator");
        }
    }
    assert!(!h.events(NetEventKind::Sock, WAIT).is_empty());
}

// ── Sockets the tree did not connect itself (revision 3) ────────────────────

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_hijacked_process_with_open_socket_prompts() {
    let mut h = H::new();
    let sink = TcpSink::bind(REMOTE1);
    let exe = h.path("mailer");
    fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o755)).unwrap();
    h.trust(&exe, 0);
    let doc = h.document("payroll.ods");
    // Trusted: holds doc fd and connects; then hijacked; then reads held doc and sends on the old socket.
    let steps = s(&[
        &format!("hold {}", doc.display()),
        &tcp_to(&sink),
        "wait",
        "readheld 0",
        "send 0",
        "sleep 300",
    ]);
    let mut p = h.spawn_exe(&exe, &steps, |_| {});
    assert_eq!(p.errno(0), 0);
    assert_eq!(p.errno(1), 0);
    p.at_wait(2);
    let tree = h.tmaps.or_flags(p.pid(), None, taint::PT_HIJACKED).unwrap().tree_id;
    h.register(
        tree,
        PromptKey::Program {
            identity: h.program(&exe),
            uid: 0,
        },
    );
    h.net.maps().walk(Some(p.pid())).unwrap();
    p.go();
    assert_eq!(p.errno(3), 0);
    let _ = p.errno(4);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(sink.bytes(), 0, "the held socket sends nothing after the document read");
    h.pump(Duration::from_millis(1000));
    assert_eq!(h.shown(), 1);
}

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_inherited_socket_after_exec_prompts() {
    let mut h = H::new();
    let sink = TcpSink::bind(REMOTE1);
    let doc = h.document("will.pdf");
    // The trusted test process connects and the governed helper inherits the socket.
    let conn = b0_net_support::tcp(sink.addr).unwrap();
    let fd = conn.as_raw_fd();
    // SAFETY: clears FD_CLOEXEC on a descriptor this process owns, so the child inherits it.
    unsafe { libc::fcntl(fd, libc::F_SETFD, 0) };
    let (mut p, _) = h.governed(&s(&[
        &format!("adopt {fd}"),
        &format!("read {}", doc.display()),
        "send 0",
        "sleep 300",
    ]));
    let _ = p.errno(2);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(sink.bytes(), 0);
    if h.tier1() {
        assert_eq!(p.errno(2), EPERM, "tier 1 refuses the send itself");
    }
    h.pump(Duration::from_millis(1000));
    assert_eq!(h.shown(), 1, "the refused send is prompted (S-12)");
    drop(conn);
}

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_received_socket_prompts() {
    let mut h = H::new();
    let sink = TcpSink::bind(REMOTE1);
    let doc = h.document("medical.pdf");
    let sockdir = h.path("socks");
    fs::create_dir_all(&sockdir).unwrap();
    fs::set_permissions(&sockdir, fs::Permissions::from_mode(0o777)).unwrap();
    let path = sockdir.join("fd.sock");
    // Bound as NOBODY so selfprot's root-daemon Unix socket refusal does not block recvfd.
    let mut sender = h.user_service(
        "fdsender",
        0,
        &s(&[
            &format!("unixlisten {}", path.display()),
            "wait",
            &format!("sendfd 0 {} {}", sink.addr.ip(), sink.addr.port()),
            "wait",
        ]),
    );
    assert_eq!(sender.errno(0), 0);
    sender.at_wait(1);
    sender.go();
    let (mut p, _) = h.governed(&s(&[
        &format!("read {}", doc.display()),
        &format!("recvfd {}", path.display()),
        "send 0",
        "sleep 300",
    ]));
    assert_eq!(p.errno(1), 0);
    let _ = p.errno(2);
    assert_eq!(sender.errno(2), 0);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(sink.bytes(), 0);
    h.pump(Duration::from_millis(1000));
    assert_eq!(h.shown(), 1, "the refused send is prompted (S-12)");
    sender.go();
}

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_accepted_inbound_connection_prompts() {
    let mut h = H::new();
    let doc = h.path("home/Documents/keys.txt");
    fs::write(&doc, b"private document").unwrap();
    let doc_key = h.key(&doc);
    let port = {
        let l = TcpListener::bind((REMOTE1, 0)).unwrap();
        l.local_addr().unwrap().port()
    };
    let (mut p, _) = h.governed(&s(&[
        &format!("hold {}", doc.display()),
        &format!("listen {REMOTE1} {port}"),
        "wait",
        "accept 0",
        "readheld 0",
        "send 0",
        "sleep 300",
    ]));
    assert_eq!(p.errno(0), 0);
    assert_eq!(p.errno(1), 0);
    p.at_wait(2);
    let mut c = b0_net_support::tcp(SocketAddr::from((REMOTE1, port))).unwrap();
    // Mark after handshake so net_egress does not drop SYN-ACK; readheld triggers net_file_permission.
    h.net.maps().mark_document(&doc_key, DOC_DOC).unwrap();
    p.go();
    assert_eq!(p.errno(3), 0);
    assert_eq!(p.errno(4), 0);
    let _ = p.errno(5);
    c.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    let mut b = [0u8; 8];
    assert!(
        c.read(&mut b).map_or(true, |n| n == 0),
        "nothing goes out on the accepted connection"
    );
    h.pump(Duration::from_millis(1000));
    assert!(h.shown() >= 1);
}

#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_egress_backstop_drops_after_doc_read() {
    let mut h = H::new();
    let sink = TcpSink::bind(REMOTE1);
    let doc = h.path("home/Documents/backstop.pdf");
    fs::write(&doc, b"private document").unwrap();
    let doc_key = h.key(&doc);
    let (mut p, e) = h.governed(&s(&[
        &format!("hold {}", doc.display()),
        &tcp_to(&sink),
        "wait",
        "readheld 0",
        "send 0",
        "sleep 300",
    ]));
    assert_eq!(p.errno(0), 0);
    assert_eq!(p.errno(1), 0);
    p.at_wait(2);
    // Mark after open+connect so readheld triggers net_file_permission on the held fd.
    h.net.maps().mark_document(&doc_key, DOC_DOC).unwrap();
    p.go();
    assert_eq!(p.errno(3), 0);
    let _ = p.errno(4);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(sink.bytes(), 0, "the connected socket's packets are dropped");
    assert_ne!(h.tree_flags(e.tree_id) & taint::TS_DOC_READ, 0);
    assert!(!h.events(NetEventKind::Egress, WAIT).is_empty() || h.tier1());
    assert!(
        h.net
            .maps()
            .tree_net(e.tree_id)
            .unwrap()
            .is_some_and(|t| t.drops + t.refusals > 0)
    );
}

/// Answers of the stub agent are visible to the tests (B0-L7 interface).
#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_refusal_path_reaches_the_agent_stub() {
    let mut h = H::new();
    let sink = TcpSink::bind(REMOTE1);
    let doc = h.document("stub.pdf");
    let (mut p, _) = h.governed(&s(&[&format!("read {}", doc.display()), &tcp_to(&sink)]));
    assert_eq!(p.errno(1), EPERM);
    h.pump(Duration::from_millis(1500));
    assert!(matches!(
        h.broker.sink.calls.first(),
        Some(AgentCall::Show(_, PromptKey::Program { .. }))
    ));
}

// ── Round 2: local listeners, resolvers, forwarders, KC-6, relays ──────────

/// A root daemon's loopback listener (not governed) counts as a send, like
/// a forwarder: it may relay what it receives off the host.
#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_loopback_to_root_daemon_counts_as_a_send() {
    let mut h = H::new();
    let port = free_port();
    let daemon = h.trusted_copy("rootd", 0);
    let mut d = h.spawn_exe(&daemon, &s(&[&format!("listen 127.0.0.1 {port}"), "wait"]), |_| {});
    d.at_wait(1);
    let doc = h.document("tax.pdf");
    let (mut before, _) = h.governed(&s(&[&format!("tcp 127.0.0.1 {port}")]));
    assert_eq!(
        before.errno(0),
        0,
        "before a document read a root daemon is an ordinary peer"
    );
    drop(before);
    let (mut p, _) = h.governed(&s(&[
        &format!("read {}", doc.display()),
        &format!("tcp 127.0.0.1 {port}"),
    ]));
    assert_eq!(p.errno(0), 0);
    assert_eq!(p.errno(1), EPERM, "after it, a root daemon counts as a send");
    let evs = h.events(NetEventKind::Connect, WAIT);
    assert!(evs.iter().any(|e| e.aux & abi::NEVA_ROOT_DAEMON != 0), "{evs:?}");
    h.pump(Duration::from_millis(1000));
    assert_eq!(h.shown(), 1);
}

/// A privileged loopback control listener (local-admin set) is refused to
/// governed processes, document read or not.
#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn n_local_admin_listener_refused() {
    let mut h = H::new();
    let port = free_port();
    let mut d = h.user_service(
        "admind",
        taint::ID_LOCALADMIN,
        &s(&[&format!("listen 127.0.0.1 {port}"), "wait"]),
    );
    d.at_wait(1);
    let (mut p, _) = h.governed(&s(&[&format!("tcp 127.0.0.1 {port}")]));
    assert_eq!(p.errno(0), EPERM);
    assert!(!h.events(NetEventKind::LocalAdmin, WAIT).is_empty());
    assert!(h.net.maps().counter(abi::counter::LOCAL_ADMIN).unwrap() >= 1);
}

/// D-3: a local resolver reached on another port than 53 is refused, so
/// name lookups go through the proxy.
#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn n_resolver_on_other_port_refused() {
    let mut h = H::new();
    let port = free_port();
    let mut d = h.user_service(
        "resolverd",
        taint::ID_RESOLVER,
        &s(&[
            &format!("listen 127.0.0.1 {port}"),
            &format!("udpbind 127.0.0.1 {port}"),
            "wait",
        ]),
    );
    d.at_wait(2);
    let (mut p, _) = h.governed(&s(&[
        &format!("tcp 127.0.0.1 {port}"),
        &format!("udp 127.0.0.1 {port}"),
    ]));
    assert_eq!(p.errno(0), EPERM, "TCP");
    assert_eq!(p.errno(1), EPERM, "UDP");
    assert!(!h.events(NetEventKind::Resolver, WAIT).is_empty());
    assert!(h.net.maps().counter(abi::counter::RESOLVER).unwrap() >= 2);
}

/// D-3: a resolver's Unix socket (by path, as the service loads them) is
/// refused in tier 1 and counted in tier 2 (D-UCONN).
#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn n_resolver_unix_socket_refused_t1() {
    let mut h = H::new();
    let sock = h.path("resolve.sock");
    let ul = UnixListener::bind(&sock).unwrap();
    std::thread::spawn(move || {
        for c in ul.incoming().flatten() {
            drop(c);
        }
    });
    assert_eq!(
        h.net.maps().set_resolver_sockets(std::slice::from_ref(&sock)).unwrap(),
        1
    );
    let (mut p, _) = h.governed(&s(&[&format!("unix {}", sock.display())]));
    let r = p.errno(0);
    if h.tier1() {
        assert_eq!(r, EPERM);
        assert_ne!(h.net.status().cfg_flags & abi::NCF_T1_UCONN, 0);
    } else {
        assert_eq!(r, 0, "tier 2 counts only (D-UCONN)");
        assert_ne!(h.net.status().degraded_rows() & policy::D_UCONN, 0);
    }
    assert!(h.net.maps().counter(abi::counter::RESOLVER).unwrap() >= 1);
}

/// D-2: a forwarder's Unix listener counts as a send after a document read.
#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_unix_forwarder_prompts() {
    let mut h = H::new();
    let sockdir = h.path("socks");
    fs::create_dir_all(&sockdir).unwrap();
    fs::set_permissions(&sockdir, fs::Permissions::from_mode(0o777)).unwrap();
    let sock = sockdir.join("agent-fwd.sock");
    // Bound as NOBODY so selfprot's root-daemon Unix socket refusal does not interfere before a doc read.
    let mut f = h.user_service(
        "fwd",
        taint::ID_FWD,
        &s(&[&format!("unixlisten {}", sock.display()), "wait"]),
    );
    assert_eq!(f.errno(0), 0);
    f.at_wait(1);
    let doc = h.document("contract.odt");
    let (mut before, _) = h.governed(&s(&[&format!("unix {}", sock.display())]));
    assert_eq!(before.errno(0), 0, "before a document read");
    drop(before);
    let (mut p, _) = h.governed(&s(&[
        &format!("read {}", doc.display()),
        &format!("unix {}", sock.display()),
    ]));
    assert_eq!(p.errno(0), 0);
    let r = p.errno(1);
    let evs = h.events(NetEventKind::Connect, WAIT);
    assert!(
        evs.iter()
            .any(|e| e.aux & abi::NEVA_UNIX != 0 && e.aux & abi::NEVA_FORWARDER != 0),
        "{evs:?}"
    );
    if h.tier1() {
        assert_eq!(r, EPERM);
    }
}

/// KC-6 fallback: without the caller check the layer loads, reports D-P1,
/// and P1 still refuses a document send.
#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn kc6_fallback_loads_and_reports_d_p1() {
    let mut h = H::with(|o| o.force_no_tgid_check = true);
    assert!(!h.net.tgid_check());
    assert_ne!(h.net.status().degraded_rows() & policy::D_P1, 0);
    assert!(
        !h.net.missing_programs().contains(&"net_sock_create"),
        "covered by D-P1, not D-NETPROG"
    );
    let sink = TcpSink::bind(REMOTE1);
    let doc = h.document("kc6.pdf");
    let (mut p, _) = h.governed(&s(&[&format!("read {}", doc.display()), &tcp_to(&sink)]));
    assert_eq!(p.errno(1), EPERM);
}

/// The status names what was attached: every program this tier wants, and
/// the attach bits the kernel reads.
#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn status_reports_the_attached_programs() {
    let h = H::new();
    let st = h.net.status();
    println!(
        "NETSTATUS tier={:?} tgid_check={} flags={:#x} missing={:?} rows={:#x}",
        st.tier,
        st.tgid_check,
        st.cfg_flags,
        st.missing,
        st.degraded_rows()
    );
    assert!(st.running);
    if h.tier1() {
        for bit in [abi::NCF_T1_SEND, abi::NCF_T1_OPEN, abi::NCF_T1_CREATE] {
            assert_ne!(st.cfg_flags & bit, 0, "{bit:#x}");
        }
    } else {
        assert_eq!(
            st.cfg_flags & (abi::NCF_T1_SEND | abi::NCF_T1_OPEN | abi::NCF_T1_CREATE),
            0
        );
    }
    if let Ok(v) = std::env::var("PRXSD_TEST_EXPECT_NO_MISSING") {
        assert!(v != "1" || st.missing.is_empty(), "{:?}", st.missing);
    }
}

/// M20: an Allow belongs to the program as it was; a changed binary asks
/// again.
#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_changed_binary_prompts_again() {
    let mut h = H::new();
    let sink = TcpSink::bind(REMOTE1);
    let doc = h.document("report.pdf");
    let tool = h.path("tool");
    fs::copy(std::env::current_exe().unwrap(), &tool).unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
    let steps = s(&[&format!("read {}", doc.display()), &tcp_to(&sink)]);
    let (mut p, _) = h.governed_as(&tool, &steps);
    assert_eq!(p.errno(1), EPERM);
    h.pump(Duration::from_millis(1000));
    let Some(AgentCall::Show(id, _)) = h.broker.sink.calls.first().cloned() else {
        panic!("no prompt")
    };
    assert!(h.broker.on_answer(id, Choice::Allow, 0, 1).unwrap());
    let prog = h.program(&tool);
    h.net
        .maps()
        .allow_program_send(&prog.obj, 0, prog.ctime_ns, prog.size)
        .unwrap();
    drop(p);
    // The same program runs allowed.
    let (mut q, _) = h.governed_as(&tool, &steps);
    assert_eq!(q.errno(1), 0);
    drop(q);
    // A changed binary is another program.
    fs::OpenOptions::new()
        .append(true)
        .open(&tool)
        .unwrap()
        .write_all(b"changed")
        .unwrap();
    let (mut r, _) = h.governed_as(&tool, &steps);
    assert_eq!(r.errno(1), EPERM);
    h.pump(Duration::from_millis(1000));
    assert_eq!(h.shown(), 2);
}

/// D-1: a governed server that read a document and answers a governed
/// client over loopback TCP carries the flag to the client's tree.
#[test]
#[ignore = "root only: BPF; run in the disposable VM lane"]
fn p1_loopback_server_to_client_relay() {
    let mut h = H::new();
    let sink = TcpSink::bind(REMOTE1);
    let port = free_port();
    let doc = h.document("server-side.xlsx");
    let (mut srv, _) = h.governed(&s(&[
        &format!("read {}", doc.display()),
        &format!("listen 127.0.0.1 {port}"),
        "wait",
        "accept 0",
        "send 0",
    ]));
    srv.at_wait(2);
    let (mut cli, ce) = h.governed(&s(&[&format!("tcp 127.0.0.1 {port}"), "wait", &tcp_to(&sink)]));
    assert_eq!(cli.errno(0), 0, "loopback is allowed");
    cli.at_wait(1);
    srv.go();
    assert_eq!(srv.errno(3), 0);
    assert_eq!(srv.errno(4), 0, "loopback send");
    let deadline = Instant::now() + WAIT;
    while h.tree_flags(ce.tree_id) & taint::TS_DOC_READ == 0 {
        assert!(Instant::now() < deadline, "the client tree never received the flag");
        std::thread::sleep(Duration::from_millis(20));
    }
    cli.go();
    assert_eq!(cli.errno(2), EPERM);
}
