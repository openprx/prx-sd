//! The DNS proxy for governed process trees (P000 B0 design 4.2 step 2, 4.4, 4.5).
//!
//! The kernel rewrites every port-53 destination of a governed tree to this
//! proxy, after checking that the listener carries sd's socket mark. The
//! proxy:
//!
//! - learns the querying tree from the kernel (`dns_client`, keyed by the
//!   query's source port and protocol, written at egress);
//! - answers `NXDOMAIN` to governed trees for names on the adblock, IOC and
//!   custom lists;
//! - refuses (`REFUSED`) queries matching the tunnelling rule for trees with
//!   `TS_DOC_READ` and no remembered Allow, and raises a P1 event;
//! - forwards everything else with the service's own sockets to the
//!   resolvers of `/etc/resolv.conf` (re-read on change), UDP and TCP, with
//!   bounded responses.
//!
//! It listens on sockets passed by systemd socket activation
//! (`packaging/systemd/prx-sd-dns.socket`), so no governed process can take
//! the port while sd restarts. Trusted processes never pass through it.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;

use super::{BlockReason, DnsFilters};
use crate::net::policy::p1_refuses;
use crate::net::tunnel::{TunnelGuard, TunnelReason};

/// `NXDOMAIN`.
pub const RCODE_NXDOMAIN: u8 = 3;
/// `REFUSED`.
pub const RCODE_REFUSED: u8 = 5;
/// `SERVFAIL`.
pub const RCODE_SERVFAIL: u8 = 2;
/// Largest UDP response relayed.
pub const MAX_UDP: usize = 4096;
/// Largest TCP message relayed.
pub const MAX_TCP: usize = 65_535;

/// The question of a query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub id: u16,
    /// Lower-case dotted name without the root dot.
    pub name: String,
    pub qtype: u16,
    /// Offset just past the question (QNAME, QTYPE, QCLASS).
    pub end: usize,
}

/// Parses the first question of a query. `None` for a response, a query
/// without a question, a compressed or over-long name, or a truncated
/// packet.
pub fn parse_question(packet: &[u8]) -> Option<DnsQuestion> {
    let id = u16::from_be_bytes([*packet.first()?, *packet.get(1)?]);
    let flags = *packet.get(2)?;
    if flags & 0x80 != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([*packet.get(4)?, *packet.get(5)?]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels: Vec<String> = Vec::new();
    let mut wire = 0usize;
    loop {
        let len = usize::from(*packet.get(pos)?);
        pos = pos.checked_add(1)?;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 {
            return None;
        }
        let end = pos.checked_add(len)?;
        let label = packet.get(pos..end)?;
        wire = wire.saturating_add(len + 1);
        if wire > 255 {
            return None;
        }
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        pos = end;
    }
    let qtype = u16::from_be_bytes([*packet.get(pos)?, *packet.get(pos.checked_add(1)?)?]);
    let end = pos.checked_add(4)?;
    if packet.len() < end {
        return None;
    }
    Some(DnsQuestion {
        id,
        name: labels.join("."),
        qtype,
        end,
    })
}

/// A response carrying only the header and the question, with `rcode`.
pub fn rcode_response(query: &[u8], q: &DnsQuestion, rcode: u8) -> Vec<u8> {
    let Some(head) = query.get(..q.end) else {
        return Vec::new();
    };
    let mut r = head.to_vec();
    if let Some(b) = r.get_mut(2) {
        // QR=1, keep OPCODE and RD.
        *b = 0x80 | (*b & 0x79);
    }
    if let Some(b) = r.get_mut(3) {
        // RA=1, RCODE.
        *b = 0x80 | (rcode & 0x0f);
    }
    // QDCOUNT 1, no answers, authority or additional records.
    for (i, v) in [(4usize, 0u8), (5, 1), (6, 0), (7, 0), (8, 0), (9, 0), (10, 0), (11, 0)] {
        if let Some(b) = r.get_mut(i) {
            *b = v;
        }
    }
    r
}

/// What the kernel knows of a querying client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientTree {
    pub tree_id: u64,
    pub tgid: u32,
    pub uid: u32,
    /// `tree_state` flags; `None` when the tree has no state (M15: read as a
    /// document read).
    pub flags: Option<u32>,
}

/// Maps a query's source to its tree (the kernel's `dns_client` and
/// `tree_state`); `None` for a client that is not governed.
pub trait ClientResolver: Send + Sync {
    fn client(&self, tcp: bool, peer: SocketAddr) -> Option<ClientTree>;
}

/// No client is governed (tests, and the service before the kernel side is
/// up).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoClients;

impl ClientResolver for NoClients {
    fn client(&self, _tcp: bool, _peer: SocketAddr) -> Option<ClientTree> {
        None
    }
}

/// The decision for one query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryVerdict {
    Forward,
    /// `NXDOMAIN`: a listed name, for a governed tree.
    NxDomain(BlockReason),
    /// `REFUSED` and a P1 event: the tunnelling rule.
    Refused(TunnelReason),
}

/// Decides one query of `client` (4.4).
pub fn decide_query(
    filters: &DnsFilters,
    client: Option<&ClientTree>,
    q: &DnsQuestion,
    guard: &mut TunnelGuard,
    now_ms: u64,
) -> QueryVerdict {
    let Some(c) = client else {
        return QueryVerdict::Forward;
    };
    if let (true, Some(reason)) = filters.check_domain(&q.name) {
        return QueryVerdict::NxDomain(reason);
    }
    let flags = c.flags.unwrap_or(crate::taint::TS_DOC_READ);
    if p1_refuses(flags)
        && let Err(reason) = guard.check(c.tree_id, &q.name, q.qtype, now_ms)
    {
        return QueryVerdict::Refused(reason);
    }
    QueryVerdict::Forward
}

/// The resolvers of `resolv.conf` text, port 53, without `exclude` (the
/// proxy's own address) and without unspecified addresses; at most three,
/// as the C library uses. Scoped IPv6 (`fe80::1%eth0`) is skipped.
pub fn parse_resolv_conf(text: &str, exclude: &[IpAddr]) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        if it.next() != Some("nameserver") {
            continue;
        }
        let Some(Ok(ip)) = it.next().map(str::parse::<IpAddr>) else {
            continue;
        };
        if ip.is_unspecified() || exclude.contains(&ip) {
            continue;
        }
        let sa = SocketAddr::new(ip, 53);
        if !out.contains(&sa) {
            out.push(sa);
        }
        if out.len() == 3 {
            break;
        }
    }
    out
}

/// The default `resolv.conf`.
pub const RESOLV_CONF: &str = "/etc/resolv.conf";

/// The resolvers when `resolv.conf` names none (glibc's default).
pub fn fallback_upstreams() -> Vec<SocketAddr> {
    vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 53))]
}

/// Reads the resolvers of `path`; the fallback when it names none.
pub fn read_upstreams(path: &Path, exclude: &[IpAddr]) -> Vec<SocketAddr> {
    let found = std::fs::read_to_string(path).map_or_else(|_| Vec::new(), |t| parse_resolv_conf(&t, exclude));
    if found.is_empty() { fallback_upstreams() } else { found }
}

#[cfg(target_os = "linux")]
pub use server::{ActivatedSocket, Decider, GovernedDnsProxy, ProxyOptions, STOP_POLL, Step, activated_sockets};

#[cfg(target_os = "linux")]
mod server {
    use std::io::{Read, Write};
    use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::os::fd::{AsRawFd, FromRawFd, RawFd};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc::{Sender, SyncSender};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant, SystemTime};

    use anyhow::{Context, Result, bail};
    use parking_lot::Mutex;

    use super::{
        ClientResolver, DnsQuestion, MAX_TCP, MAX_UDP, QueryVerdict, RCODE_NXDOMAIN, RCODE_REFUSED, RCODE_SERVFAIL,
        decide_query, parse_question, rcode_response, read_upstreams,
    };
    use crate::dns_proxy::DnsFilters;
    use crate::net::prompt::{P1Event, SendChannel};
    use crate::net::tunnel::TunnelGuard;

    /// Upstream timeout per resolver.
    const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);
    /// Client read timeout of a TCP connection.
    const TCP_IDLE: Duration = Duration::from_secs(10);
    /// TCP connections served at once.
    const MAX_TCP_CONNS: usize = 64;
    /// How often `resolv.conf` is checked for a change.
    const RESOLV_CHECK: Duration = Duration::from_secs(2);
    /// How long an I/O thread waits for the decider.
    const DECIDE_TIMEOUT: Duration = Duration::from_secs(2);
    /// How often the serving threads look at the stop flag.
    pub const STOP_POLL: Duration = Duration::from_millis(250);
    /// Pause of the TCP accept loop when no connection is waiting.
    const ACCEPT_IDLE: Duration = Duration::from_millis(20);

    /// A socket passed by systemd (`LISTEN_FDS`).
    #[derive(Debug)]
    pub enum ActivatedSocket {
        Udp(UdpSocket),
        Tcp(TcpListener),
    }

    impl ActivatedSocket {
        pub fn raw_fd(&self) -> RawFd {
            match self {
                Self::Udp(s) => s.as_raw_fd(),
                Self::Tcp(s) => s.as_raw_fd(),
            }
        }

        pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
            match self {
                Self::Udp(s) => s.local_addr(),
                Self::Tcp(s) => s.local_addr(),
            }
        }
    }

    fn so_type(fd: RawFd) -> Result<i32> {
        let mut ty: libc::c_int = 0;
        let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).unwrap_or(4);
        // SAFETY: `fd` is a descriptor number; getsockopt writes at most
        // `len` bytes into `ty`, which is a c_int of that size.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                std::ptr::from_mut(&mut ty).cast(),
                &raw mut len,
            )
        };
        if rc != 0 {
            bail!("fd {fd} is not a socket: {}", std::io::Error::last_os_error());
        }
        Ok(ty)
    }

    /// The sockets systemd passed to this process (`LISTEN_PID` is this
    /// process, `LISTEN_FDS` counts from descriptor 3), each marked
    /// close-on-exec. Empty when the process was not socket-activated.
    pub fn activated_sockets() -> Result<Vec<ActivatedSocket>> {
        let pid = std::env::var("LISTEN_PID").ok().and_then(|v| v.parse::<u32>().ok());
        if pid != Some(std::process::id()) {
            return Ok(Vec::new());
        }
        let n = std::env::var("LISTEN_FDS")
            .ok()
            .and_then(|v| v.parse::<i32>().ok())
            .unwrap_or(0);
        if !(0..=16).contains(&n) {
            bail!("LISTEN_FDS={n} out of range");
        }
        let mut out = Vec::new();
        for fd in 3..3 + n {
            // SAFETY: fcntl on a descriptor number only reads and sets its
            // flags; an invalid descriptor returns an error.
            let rc = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
            if rc != 0 {
                bail!("LISTEN_FDS descriptor {fd}: {}", std::io::Error::last_os_error());
            }
            let ty = so_type(fd)?;
            // SAFETY: systemd passed `fd` to this process for its exclusive
            // use (LISTEN_PID matched); it is a socket of the checked type,
            // and ownership moves into the std socket, which closes it.
            let s = unsafe {
                match ty {
                    libc::SOCK_DGRAM => ActivatedSocket::Udp(UdpSocket::from_raw_fd(fd)),
                    libc::SOCK_STREAM => ActivatedSocket::Tcp(TcpListener::from_raw_fd(fd)),
                    other => bail!("LISTEN_FDS descriptor {fd} has socket type {other}"),
                }
            };
            out.push(s);
        }
        Ok(out)
    }

    /// Options of the governed proxy.
    #[derive(Debug, Clone)]
    pub struct ProxyOptions {
        /// `/etc/resolv.conf`.
        pub resolv_conf: PathBuf,
        /// The proxy's own address, never used as an upstream.
        pub proxy: IpAddr,
    }

    impl Default for ProxyOptions {
        fn default() -> Self {
            Self {
                resolv_conf: PathBuf::from(super::RESOLV_CONF),
                proxy: IpAddr::V4(crate::net::abi::PROXY_ADDR),
            }
        }
    }

    /// What the decider tells an I/O thread.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Step {
        /// Send this reply.
        Reply(Vec<u8>),
        /// Forward the query upstream.
        Forward(DnsQuestion),
    }

    /// The decision half of the proxy.
    ///
    /// The filter engines (adblock) are neither `Send` nor `Sync`, so one
    /// thread owns the decider and the I/O threads ask it through a channel;
    /// forwarding happens on the I/O threads.
    pub struct Decider {
        filters: DnsFilters,
        resolver: Arc<dyn ClientResolver>,
        guard: TunnelGuard,
        events: Sender<P1Event>,
        started: Instant,
    }

    impl Decider {
        pub fn new(
            filters: DnsFilters,
            resolver: Arc<dyn ClientResolver>,
            guard: TunnelGuard,
            events: Sender<P1Event>,
        ) -> Self {
            Self {
                filters,
                resolver,
                guard,
                events,
                started: Instant::now(),
            }
        }

        fn now_ms(&self) -> u64 {
            u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
        }

        /// Forgets a tree's tunnelling state (the tree ended or was allowed).
        pub fn forget_tree(&mut self, tree: u64) {
            self.guard.forget(tree);
        }

        /// Decides one query from `peer`; `None` drops it.
        pub fn decide(&mut self, query: &[u8], peer: SocketAddr, tcp: bool) -> Option<Step> {
            let q = parse_question(query)?;
            let client = self.resolver.client(tcp, peer);
            let now = self.now_ms();
            match decide_query(&self.filters, client.as_ref(), &q, &mut self.guard, now) {
                QueryVerdict::Forward => Some(Step::Forward(q)),
                QueryVerdict::NxDomain(reason) => {
                    tracing::info!(name = %q.name, ?reason, tree = client.map(|c| c.tree_id), "governed DNS: NXDOMAIN");
                    Some(Step::Reply(rcode_response(query, &q, RCODE_NXDOMAIN)))
                }
                QueryVerdict::Refused(reason) => {
                    tracing::warn!(
                        name = %q.name,
                        reason = reason.tag(),
                        tree = client.map(|c| c.tree_id),
                        "governed DNS: refused after a document read"
                    );
                    if let Some(c) = client {
                        let ev = P1Event {
                            tree_id: c.tree_id,
                            tgid: c.tgid,
                            uid: c.uid,
                            channel: SendChannel::Dns(reason),
                            dest: None,
                            port: 53,
                            obj: None,
                            forwarder: false,
                            tree_missing: c.flags.is_none(),
                            at_ms: now,
                        };
                        if self.events.send(ev).is_err() {
                            tracing::warn!("P1 broker gone; DNS refusal not prompted");
                        }
                    }
                    Some(Step::Reply(rcode_response(query, &q, RCODE_REFUSED)))
                }
            }
        }
    }

    /// A message to the decider thread.
    enum Job {
        Decide {
            query: Vec<u8>,
            peer: SocketAddr,
            tcp: bool,
            reply: SyncSender<Option<Step>>,
        },
        Forget(u64),
    }

    struct Upstreams {
        list: Vec<SocketAddr>,
        mtime: Option<SystemTime>,
        checked: Instant,
    }

    /// The I/O half of the governed proxy.
    pub struct GovernedDnsProxy {
        jobs: Mutex<Sender<Job>>,
        upstreams: Mutex<Upstreams>,
        opts: ProxyOptions,
        tcp_conns: AtomicUsize,
        stopping: AtomicBool,
    }

    fn mtime(p: &std::path::Path) -> Option<SystemTime> {
        std::fs::metadata(p).and_then(|m| m.modified()).ok()
    }

    impl GovernedDnsProxy {
        /// Starts the decider thread, which builds the filters with `filters`
        /// (for example `|| DnsFilters::load(dir)`) and owns them, the
        /// kernel's client table, the tunnelling guard and the sender of P1
        /// events to the broker's thread.
        pub fn start<F>(
            filters: F,
            resolver: Arc<dyn ClientResolver>,
            guard: TunnelGuard,
            events: Sender<P1Event>,
            opts: ProxyOptions,
        ) -> Result<Arc<Self>>
        where
            F: FnOnce() -> DnsFilters + Send + 'static,
        {
            let (tx, rx) = std::sync::mpsc::channel::<Job>();
            std::thread::Builder::new()
                .name("sd-dns-decide".into())
                .spawn(move || {
                    let mut d = Decider::new(filters(), resolver, guard, events);
                    while let Ok(job) = rx.recv() {
                        match job {
                            Job::Decide {
                                query,
                                peer,
                                tcp,
                                reply,
                            } => {
                                // The asker may have timed out.
                                let _ = reply.send(d.decide(&query, peer, tcp));
                            }
                            Job::Forget(tree) => d.forget_tree(tree),
                        }
                    }
                })
                .context("spawn the DNS decider thread")?;
            let list = read_upstreams(&opts.resolv_conf, &[opts.proxy]);
            Ok(Arc::new(Self {
                jobs: Mutex::new(tx),
                upstreams: Mutex::new(Upstreams {
                    list,
                    mtime: mtime(&opts.resolv_conf),
                    checked: Instant::now(),
                }),
                opts,
                tcp_conns: AtomicUsize::new(0),
                stopping: AtomicBool::new(false),
            }))
        }

        /// The current upstreams; `resolv.conf` is re-read when it changed.
        pub fn upstreams(&self) -> Vec<SocketAddr> {
            let mut u = self.upstreams.lock();
            if u.checked.elapsed() >= RESOLV_CHECK {
                u.checked = Instant::now();
                let m = mtime(&self.opts.resolv_conf);
                if m != u.mtime {
                    u.mtime = m;
                    u.list = read_upstreams(&self.opts.resolv_conf, &[self.opts.proxy]);
                    tracing::info!(upstreams = ?u.list, "resolv.conf changed");
                }
            }
            u.list.clone()
        }

        /// Forgets a tree's tunnelling state (the tree ended or was allowed).
        pub fn forget_tree(&self, tree: u64) {
            let _ = self.jobs.lock().send(Job::Forget(tree));
        }

        /// Ends the serving threads within [`STOP_POLL`] (open TCP
        /// connections end at their next query or idle timeout).
        pub fn stop(&self) {
            self.stopping.store(true, Ordering::Release);
        }

        fn stopped(&self) -> bool {
            self.stopping.load(Ordering::Acquire)
        }

        /// Serves `sockets` on one thread each (TCP connections on their
        /// own threads, at most [`MAX_TCP_CONNS`]).
        pub fn serve(self: &Arc<Self>, sockets: Vec<ActivatedSocket>) -> Result<Vec<JoinHandle<()>>> {
            let mut handles = Vec::new();
            for s in sockets {
                let me = Arc::clone(self);
                let h = match s {
                    ActivatedSocket::Udp(u) => std::thread::Builder::new()
                        .name("sd-dns-udp".into())
                        .spawn(move || me.serve_udp(&u))
                        .context("spawn the DNS UDP thread")?,
                    ActivatedSocket::Tcp(t) => std::thread::Builder::new()
                        .name("sd-dns-tcp".into())
                        .spawn(move || me.serve_tcp(&t))
                        .context("spawn the DNS TCP thread")?,
                };
                handles.push(h);
            }
            Ok(handles)
        }

        /// Answers one query from `peer`; `None` drops it.
        pub fn answer(&self, query: &[u8], peer: SocketAddr, tcp: bool) -> Option<Vec<u8>> {
            let (reply, wait) = std::sync::mpsc::sync_channel(1);
            let job = Job::Decide {
                query: query.to_vec(),
                peer,
                tcp,
                reply,
            };
            self.jobs.lock().send(job).ok()?;
            match wait.recv_timeout(DECIDE_TIMEOUT).ok()?? {
                Step::Reply(r) => Some(r),
                Step::Forward(q) => Some(self.forward(query, &q, tcp)),
            }
        }

        fn forward(&self, query: &[u8], q: &DnsQuestion, tcp: bool) -> Vec<u8> {
            for up in self.upstreams() {
                let r = if tcp {
                    forward_tcp(query, up)
                } else {
                    forward_udp(query, up)
                };
                match r {
                    Ok(resp) if resp.get(..2) == Some(&q.id.to_be_bytes()[..]) => return resp,
                    Ok(_) => tracing::debug!(%up, "upstream answered another id"),
                    Err(e) => tracing::debug!(%up, error = %e, "upstream failed"),
                }
            }
            rcode_response(query, q, RCODE_SERVFAIL)
        }

        fn serve_udp(&self, sock: &UdpSocket) {
            let mut buf = vec![0u8; MAX_UDP];
            if let Err(e) = sock.set_read_timeout(Some(STOP_POLL)) {
                tracing::warn!(error = %e, "DNS UDP socket timeout");
            }
            while !self.stopped() {
                let (len, peer) = match sock.recv_from(&mut buf) {
                    Ok(p) => p,
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                        continue;
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "DNS UDP receive failed");
                        continue;
                    }
                };
                let Some(query) = buf.get(..len) else {
                    continue;
                };
                if let Some(resp) = self.answer(query, peer, false)
                    && let Err(e) = sock.send_to(&resp, peer)
                {
                    tracing::debug!(error = %e, %peer, "DNS UDP reply failed");
                }
            }
        }

        fn serve_tcp(self: &Arc<Self>, listener: &TcpListener) {
            if let Err(e) = listener.set_nonblocking(true) {
                tracing::warn!(error = %e, "DNS TCP listener mode");
            }
            while !self.stopped() {
                let stream = match listener.accept() {
                    Ok((s, _)) => s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(ACCEPT_IDLE);
                        continue;
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "DNS TCP accept failed");
                        std::thread::sleep(ACCEPT_IDLE);
                        continue;
                    }
                };
                if stream.set_nonblocking(false).is_err() {
                    continue;
                }
                if self.tcp_conns.fetch_add(1, Ordering::AcqRel) >= MAX_TCP_CONNS {
                    self.tcp_conns.fetch_sub(1, Ordering::AcqRel);
                    continue;
                }
                let me = Arc::clone(self);
                let spawned = std::thread::Builder::new().name("sd-dns-conn".into()).spawn(move || {
                    me.serve_conn(stream);
                    me.tcp_conns.fetch_sub(1, Ordering::AcqRel);
                });
                if spawned.is_err() {
                    self.tcp_conns.fetch_sub(1, Ordering::AcqRel);
                }
            }
        }

        fn serve_conn(&self, mut stream: TcpStream) {
            let Ok(peer) = stream.peer_addr() else {
                return;
            };
            if stream.set_read_timeout(Some(TCP_IDLE)).is_err() {
                return;
            }
            while !self.stopped() {
                let Ok(query) = read_framed(&mut stream) else {
                    return;
                };
                let Some(resp) = self.answer(&query, peer, true) else {
                    return;
                };
                if write_framed(&mut stream, &resp).is_err() {
                    return;
                }
            }
        }
    }

    fn read_framed(s: &mut TcpStream) -> Result<Vec<u8>> {
        let mut len = [0u8; 2];
        s.read_exact(&mut len)?;
        let n = usize::from(u16::from_be_bytes(len));
        if n == 0 || n > MAX_TCP {
            bail!("bad DNS TCP length {n}");
        }
        let mut buf = vec![0u8; n];
        s.read_exact(&mut buf)?;
        Ok(buf)
    }

    fn write_framed(s: &mut TcpStream, msg: &[u8]) -> Result<()> {
        let n = u16::try_from(msg.len()).context("DNS message too long")?;
        let mut out = Vec::with_capacity(msg.len() + 2);
        out.extend_from_slice(&n.to_be_bytes());
        out.extend_from_slice(msg);
        s.write_all(&out)?;
        Ok(())
    }

    fn forward_udp(query: &[u8], up: SocketAddr) -> Result<Vec<u8>> {
        let bind: SocketAddr = if up.is_ipv4() {
            ([0, 0, 0, 0], 0).into()
        } else {
            ([0u16; 8], 0).into()
        };
        let sock = UdpSocket::bind(bind).context("bind an upstream socket")?;
        sock.set_read_timeout(Some(UPSTREAM_TIMEOUT))?;
        sock.connect(up)?;
        sock.send(query)?;
        let mut buf = vec![0u8; MAX_UDP];
        let n = sock.recv(&mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    fn forward_tcp(query: &[u8], up: SocketAddr) -> Result<Vec<u8>> {
        let mut s = TcpStream::connect_timeout(&up, UPSTREAM_TIMEOUT)?;
        s.set_read_timeout(Some(UPSTREAM_TIMEOUT))?;
        s.set_write_timeout(Some(UPSTREAM_TIMEOUT))?;
        write_framed(&mut s, query)?;
        read_framed(&mut s)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;
    use crate::ioc_filter::IocFilter;
    use crate::taint::{TS_DOC_READ, TS_DOC_SEND_ALLOWED};

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut p = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            p.push(u8::try_from(l.len()).unwrap());
            p.extend_from_slice(l.as_bytes());
        }
        p.push(0);
        p.extend_from_slice(&qtype.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        p
    }

    fn filters_with(domain: &str) -> DnsFilters {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ioc.txt");
        std::fs::write(&path, format!("{domain}\n")).unwrap();
        let mut ioc = IocFilter::new();
        ioc.load_domain_blocklist(&path).unwrap();
        DnsFilters::from_parts(None, crate::dns_filter::DnsFilter::new(), ioc)
    }

    fn client(flags: Option<u32>) -> ClientTree {
        ClientTree {
            tree_id: 9,
            tgid: 100,
            uid: 1000,
            flags,
        }
    }

    #[test]
    fn questions_parse() {
        let q = parse_question(&query("WWW.Example.com", 1)).unwrap();
        assert_eq!(q.id, 0x1234);
        assert_eq!(q.name, "www.example.com");
        assert_eq!(q.qtype, 1);
        assert_eq!(q.end, query("WWW.Example.com", 1).len());
        // A response is not a query.
        let mut r = query("a.b", 1);
        r[2] |= 0x80;
        assert!(parse_question(&r).is_none());
        // Truncated.
        let full = query("a.b", 1);
        assert!(parse_question(&full[..full.len() - 1]).is_none());
        // Compression in a query is refused.
        let mut c = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1, 0, 1];
        assert!(parse_question(&c).is_none());
        c[4] = 0;
        c[5] = 0;
        assert!(parse_question(&c).is_none(), "no question");
    }

    #[test]
    fn rcode_responses_keep_only_the_question() {
        let mut qb = query("x.example.com", 16);
        // An EDNS additional record after the question is dropped.
        qb[11] = 1;
        qb.extend_from_slice(&[0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0]);
        let q = parse_question(&qb).unwrap();
        let r = rcode_response(&qb, &q, RCODE_REFUSED);
        assert_eq!(r.len(), q.end);
        assert_eq!(&r[..2], &[0x12, 0x34]);
        assert_eq!(r[2] & 0x80, 0x80, "QR");
        assert_eq!(r[2] & 0x01, 0x01, "RD kept");
        assert_eq!(r[3] & 0x0f, RCODE_REFUSED);
        assert_eq!(&r[4..12], &[0, 1, 0, 0, 0, 0, 0, 0]);
    }

    /// `n_ioc_domain_refused_for_untrusted` (the proxy part).
    #[test]
    fn ioc_names_get_nxdomain_for_governed_trees_only() {
        let f = filters_with("evil.example");
        let mut g = TunnelGuard::new();
        let q = parse_question(&query("c2.evil.example", 1)).unwrap();
        assert_eq!(
            decide_query(&f, Some(&client(Some(0))), &q, &mut g, 0),
            QueryVerdict::NxDomain(BlockReason::IocMalicious)
        );
        assert_eq!(decide_query(&f, None, &q, &mut g, 0), QueryVerdict::Forward);
    }

    /// `n_dns_tunnel_pattern_refused_after_doc_read` (the proxy part).
    #[test]
    fn tunnelling_is_refused_only_after_a_document_read_without_allow() {
        let f = DnsFilters::empty();
        let mut g = TunnelGuard::new();
        let txt = parse_question(&query("x.example.com", 16)).unwrap();
        assert_eq!(
            decide_query(&f, Some(&client(Some(0))), &txt, &mut g, 0),
            QueryVerdict::Forward
        );
        assert!(matches!(
            decide_query(&f, Some(&client(Some(TS_DOC_READ))), &txt, &mut g, 0),
            QueryVerdict::Refused(TunnelReason::RecordType { qtype: 16 })
        ));
        assert!(matches!(
            decide_query(&f, Some(&client(None)), &txt, &mut g, 0),
            QueryVerdict::Refused(_)
        ));
        assert_eq!(
            decide_query(
                &f,
                Some(&client(Some(TS_DOC_READ | TS_DOC_SEND_ALLOWED))),
                &txt,
                &mut g,
                0
            ),
            QueryVerdict::Forward
        );
        assert_eq!(decide_query(&f, None, &txt, &mut g, 0), QueryVerdict::Forward);
    }

    #[test]
    fn resolv_conf_upstreams() {
        let text = "# generated\nnameserver 127.0.0.53\nnameserver 127.0.83.68\nnameserver ::1\n\
                    nameserver fe80::1%eth0\nnameserver 0.0.0.0\nnameserver 127.0.0.53\noptions edns0\n\
                    nameserver 192.0.2.1\nnameserver 192.0.2.2\n";
        let ups = parse_resolv_conf(text, &["127.0.83.68".parse().unwrap()]);
        assert_eq!(
            ups,
            vec![
                "127.0.0.53:53".parse().unwrap(),
                "[::1]:53".parse().unwrap(),
                "192.0.2.1:53".parse().unwrap()
            ]
        );
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("resolv.conf");
        std::fs::write(&p, "search lan\n").unwrap();
        assert_eq!(read_upstreams(&p, &[]), fallback_upstreams());
        assert_eq!(read_upstreams(&dir.path().join("absent"), &[]), fallback_upstreams());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_proxy_answers_listed_names_without_an_upstream() {
        struct One;
        impl ClientResolver for One {
            fn client(&self, _tcp: bool, _peer: SocketAddr) -> Option<ClientTree> {
                Some(ClientTree {
                    tree_id: 1,
                    tgid: 2,
                    uid: 1000,
                    flags: Some(TS_DOC_READ),
                })
            }
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let mut d = Decider::new(
            filters_with("evil.example"),
            std::sync::Arc::new(One),
            TunnelGuard::new(),
            tx,
        );
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let Some(Step::Reply(nx)) = d.decide(&query("a.evil.example", 1), peer, false) else {
            panic!("no reply")
        };
        assert_eq!(nx[3] & 0x0f, RCODE_NXDOMAIN);
        let Some(Step::Reply(refused)) = d.decide(&query("x.example.com", 16), peer, true) else {
            panic!("no reply")
        };
        assert_eq!(refused[3] & 0x0f, RCODE_REFUSED);
        let ev = rx.try_recv().unwrap();
        assert_eq!(ev.tree_id, 1);
        assert!(matches!(ev.channel, crate::net::prompt::SendChannel::Dns(_)));
        assert!(matches!(
            d.decide(&query("www.example.com", 1), peer, false),
            Some(Step::Forward(_))
        ));
        assert!(d.decide(&[1, 2, 3], peer, false).is_none());

        // The I/O half: a listed name is answered without any upstream.
        let dir = tempfile::tempdir().unwrap();
        let resolv = dir.path().join("resolv.conf");
        std::fs::write(&resolv, "nameserver 127.0.83.68\n").unwrap();
        let (tx, _rx) = std::sync::mpsc::channel();
        let proxy = GovernedDnsProxy::start(
            || filters_with("evil.example"),
            std::sync::Arc::new(One),
            TunnelGuard::new(),
            tx,
            ProxyOptions {
                resolv_conf: resolv,
                proxy: "127.0.83.68".parse().unwrap(),
            },
        )
        .unwrap();
        assert_eq!(
            proxy.upstreams(),
            fallback_upstreams(),
            "the proxy is never its own upstream"
        );
        let nx = proxy.answer(&query("a.evil.example", 1), peer, false).unwrap();
        assert_eq!(nx[3] & 0x0f, RCODE_NXDOMAIN);
        assert!(proxy.answer(&[1, 2, 3], peer, false).is_none());
    }
}
