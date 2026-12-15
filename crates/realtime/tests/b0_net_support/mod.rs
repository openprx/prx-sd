//! Guards and local endpoints for the B0-L7N root tests (`b0_net.rs`).
//!
//! The pattern follows the fanotify root-test guards: every test holds a
//! [`Watchdog`] for its whole run, and every process a test starts runs in a
//! process group of its own ([`spawn_grouped`]), so that after
//! [`WATCHDOG_BOUND`] the watchdog kills every process the test started and
//! ends the test process. A hang becomes a failure within a bounded time.
//!
//! The network is local only. [`TestAddrs`] adds the test-net addresses
//! `198.18.0.1` and `198.18.0.2` (RFC 2544 benchmarking range) to `lo` in
//! the test's network namespace and removes them when dropped; the kernel
//! programs see them as non-loopback destinations (only `127.0.0.0/8` and
//! `::1` are loopback to them), so a "remote" peer is a listener of the
//! test process itself. [`TcpSink`], [`UdpSink`] and [`FakeDns`] are those
//! listeners. Nothing leaves the host.

#![allow(dead_code, reason = "each test uses a part of the helpers")]
#![allow(
    clippy::many_single_char_names,
    clippy::excessive_nesting,
    reason = "small test servers"
)]

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::process::CommandExt as _;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// The longest a network root test may run.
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

/// The first non-loopback test address.
pub const REMOTE1: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
/// The second non-loopback test address (the fake upstream resolver).
pub const REMOTE2: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);

/// Starts `command` as the leader of a new process group, so one `kill` of
/// the group reaches every process it starts.
pub fn spawn_grouped(command: &mut Command) -> std::io::Result<Child> {
    command.process_group(0).spawn()
}

fn kill_group(pgid: u32) {
    let _ = Command::new("kill")
        .args(["-s", "KILL", "--", &format!("-{pgid}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// Kills the registered process groups and aborts the test process when the
/// test still runs after [`watchdog_bound()`]; kills them on drop too.
pub struct Watchdog {
    groups: Arc<parking_lot::Mutex<Vec<u32>>>,
    done: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Watchdog {
    pub fn arm() -> Self {
        let groups: Arc<parking_lot::Mutex<Vec<u32>>> = Arc::default();
        let done = Arc::new(AtomicBool::new(false));
        let (g, d) = (Arc::clone(&groups), Arc::clone(&done));
        let name = std::thread::current().name().unwrap_or("test").to_owned();
        let thread = std::thread::spawn(move || {
            let start = Instant::now();
            while !d.load(Ordering::Acquire) {
                if start.elapsed() > watchdog_bound() {
                    eprintln!(
                        "WATCHDOG: {name} still runs after {} s; killing its processes and aborting",
                        watchdog_bound().as_secs()
                    );
                    for pgid in g.lock().iter() {
                        kill_group(*pgid);
                    }
                    std::process::abort();
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        Self {
            groups,
            done,
            thread: Some(thread),
        }
    }

    /// Registers the group of a child started with [`spawn_grouped`].
    pub fn watch(&self, child: &Child) {
        self.groups.lock().push(child.id());
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
        for pgid in self.groups.lock().iter() {
            kill_group(*pgid);
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// The test addresses on `lo` for the life of the value.
pub struct TestAddrs {
    added: Vec<Ipv4Addr>,
}

impl TestAddrs {
    pub fn add() -> Self {
        let mut added = Vec::new();
        for a in [REMOTE1, REMOTE2] {
            let status = Command::new("ip")
                .args(["addr", "add", &format!("{a}/32"), "dev", "lo"])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .expect("ip(8) is needed");
            // Present from an earlier interrupted run is fine.
            if status.success() {
                added.push(a);
            }
        }
        Self { added }
    }
}

impl Drop for TestAddrs {
    fn drop(&mut self) {
        for a in &self.added {
            let _ = Command::new("ip")
                .args(["addr", "del", &format!("{a}/32"), "dev", "lo"])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

/// A TCP listener of the test process that accepts and counts bytes.
pub struct TcpSink {
    pub addr: SocketAddr,
    pub bytes: Arc<AtomicU64>,
    pub conns: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
}

impl TcpSink {
    pub fn bind(ip: Ipv4Addr) -> Self {
        let l = TcpListener::bind((ip, 0)).expect("bind a test listener");
        l.set_nonblocking(true).unwrap();
        let addr = l.local_addr().unwrap();
        let bytes = Arc::new(AtomicU64::new(0));
        let conns = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (b, c, s) = (Arc::clone(&bytes), Arc::clone(&conns), Arc::clone(&stop));
        std::thread::spawn(move || {
            while !s.load(Ordering::Acquire) {
                match l.accept() {
                    Ok((mut st, _)) => {
                        c.fetch_add(1, Ordering::AcqRel);
                        let b = Arc::clone(&b);
                        std::thread::spawn(move || {
                            let _ = st.set_read_timeout(Some(Duration::from_secs(10)));
                            let mut buf = [0u8; 4096];
                            while let Ok(n) = st.read(&mut buf) {
                                if n == 0 {
                                    break;
                                }
                                b.fetch_add(n as u64, Ordering::AcqRel);
                            }
                        });
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        });
        Self {
            addr,
            bytes,
            conns,
            stop,
        }
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    pub fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::Acquire)
    }
}

impl Drop for TcpSink {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

/// A UDP socket of the test process that counts datagrams.
pub struct UdpSink {
    pub addr: SocketAddr,
    pub datagrams: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
}

impl UdpSink {
    pub fn bind(ip: Ipv4Addr) -> Self {
        let s = UdpSocket::bind((ip, 0)).unwrap();
        s.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        let addr = s.local_addr().unwrap();
        let datagrams = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (d, st) = (Arc::clone(&datagrams), Arc::clone(&stop));
        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while !st.load(Ordering::Acquire) {
                if s.recv_from(&mut buf).is_ok() {
                    d.fetch_add(1, Ordering::AcqRel);
                }
            }
        });
        Self { addr, datagrams, stop }
    }

    pub fn datagrams(&self) -> u64 {
        self.datagrams.load(Ordering::Acquire)
    }
}

impl Drop for UdpSink {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

/// A resolver of the test process on `REMOTE2:53` (UDP and TCP): answers
/// every query `NOERROR` with one `A 192.0.2.1`, and counts the queries it
/// saw (a query that reached it bypassed the proxy).
pub struct FakeDns {
    pub queries: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
}

fn answer(q: &[u8]) -> Vec<u8> {
    let mut r = q.to_vec();
    if r.len() < 12 {
        return Vec::new();
    }
    r[2] |= 0x80;
    r[3] = 0x80;
    r[7] = 1;
    r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
    r
}

impl FakeDns {
    pub fn start() -> Self {
        let queries = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let u = UdpSocket::bind((REMOTE2, 53)).expect("bind the fake resolver (UDP)");
        u.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        let (q, s) = (Arc::clone(&queries), Arc::clone(&stop));
        std::thread::spawn(move || {
            let mut buf = [0u8; 1500];
            while !s.load(Ordering::Acquire) {
                if let Ok((n, peer)) = u.recv_from(&mut buf) {
                    q.fetch_add(1, Ordering::AcqRel);
                    let _ = u.send_to(&answer(&buf[..n]), peer);
                }
            }
        });
        let t = TcpListener::bind((REMOTE2, 53)).expect("bind the fake resolver (TCP)");
        t.set_nonblocking(true).unwrap();
        let (q, s) = (Arc::clone(&queries), Arc::clone(&stop));
        std::thread::spawn(move || {
            while !s.load(Ordering::Acquire) {
                match t.accept() {
                    Ok((mut st, _)) => {
                        let _ = st.set_nonblocking(false);
                        let _ = st.set_read_timeout(Some(Duration::from_secs(3)));
                        let mut len = [0u8; 2];
                        if st.read_exact(&mut len).is_err() {
                            continue;
                        }
                        let mut m = vec![0u8; usize::from(u16::from_be_bytes(len))];
                        if st.read_exact(&mut m).is_err() {
                            continue;
                        }
                        q.fetch_add(1, Ordering::AcqRel);
                        let a = answer(&m);
                        let mut out = (a.len() as u16).to_be_bytes().to_vec();
                        out.extend_from_slice(&a);
                        let _ = st.write_all(&out);
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(10)),
                }
            }
        });
        Self { queries, stop }
    }

    pub fn queries(&self) -> u64 {
        self.queries.load(Ordering::Acquire)
    }
}

impl Drop for FakeDns {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

/// A DNS query for `name` of `qtype`, id `0x4242`.
pub fn dns_query(name: &str, qtype: u16) -> Vec<u8> {
    let mut p = vec![0x42, 0x42, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in name.split('.').filter(|l| !l.is_empty()) {
        p.push(l.len() as u8);
        p.extend_from_slice(l.as_bytes());
    }
    p.push(0);
    p.extend_from_slice(&qtype.to_be_bytes());
    p.extend_from_slice(&1u16.to_be_bytes());
    p
}

/// Connects to `addr` with a short timeout.
pub fn tcp(addr: SocketAddr) -> std::io::Result<TcpStream> {
    TcpStream::connect_timeout(&addr, Duration::from_secs(2))
}
