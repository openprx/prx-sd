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

use std::net::{IpAddr, SocketAddr};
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

/// The EDNS(0) record of a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Edns {
    /// The client's UDP payload size.
    pub payload: u16,
    /// The DNSSEC OK bit.
    pub do_bit: bool,
    /// The record carries options (data beyond the fixed fields).
    pub options: bool,
}

/// The question of a query, and what else the query carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub id: u16,
    /// Lower-case dotted name without the root dot.
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    /// Offset just past the question (QNAME, QTYPE, QCLASS).
    pub end: usize,
    /// The header's OPCODE (0 is QUERY).
    pub opcode: u8,
    /// The header's QDCOUNT.
    pub qdcount: u16,
    /// Recursion desired.
    pub rd: bool,
    /// Checking disabled.
    pub cd: bool,
    /// The QNAME as the client sent it (wire form, with its case).
    pub wire_name: Vec<u8>,
    /// One OPT record in the additional section, if the query has one.
    pub edns: Option<Edns>,
    /// The query carries more than the question and one OPT record:
    /// answer or authority records, other additional records, a second
    /// OPT, bytes past the records, or records that do not parse.
    pub extra: bool,
}

/// The EDNS payload size the proxy forwards (DNS flag day 2020); smaller
/// client sizes are kept, down to 512.
pub const EDNS_PAYLOAD: u16 = 1232;
/// `OPT` (41).
const QTYPE_OPT: u16 = 41;

fn be16(p: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*p.get(at)?, *p.get(at.checked_add(1)?)?]))
}

/// The offset past a name at `pos` (labels or a compression pointer).
fn skip_name(p: &[u8], mut pos: usize) -> Option<usize> {
    for _ in 0..128 {
        let len = *p.get(pos)?;
        match len & 0xC0 {
            0 if len == 0 => return pos.checked_add(1),
            0 => pos = pos.checked_add(1 + usize::from(len))?,
            0xC0 => return pos.checked_add(2),
            _ => return None,
        }
    }
    None
}

/// Walks the `count` records at `pos`: the OPT record of the additional
/// section (records past `first_additional`), and whether anything else is
/// present. `None` when a record does not parse.
fn scan_records(p: &[u8], mut pos: usize, count: usize, first_additional: usize) -> Option<(Option<Edns>, bool)> {
    let mut edns = None;
    let mut extra = false;
    for i in 0..count {
        let root = p.get(pos) == Some(&0);
        let at = skip_name(p, pos)?;
        let rtype = be16(p, at)?;
        let class = be16(p, at.checked_add(2)?)?;
        let ttl_flags = be16(p, at.checked_add(6)?)?;
        let rdlen = usize::from(be16(p, at.checked_add(8)?)?);
        pos = at.checked_add(10)?.checked_add(rdlen)?;
        if pos > p.len() {
            return None;
        }
        if i >= first_additional && rtype == QTYPE_OPT && root && edns.is_none() {
            edns = Some(Edns {
                payload: class,
                do_bit: ttl_flags & 0x8000 != 0,
                options: rdlen > 0,
            });
        } else {
            extra = true;
        }
    }
    Some((edns, extra || pos != p.len()))
}

/// Parses the first question of a query and what follows it. `None` for a
/// response, a query without a question, a compressed or over-long name, or
/// a truncated question.
pub fn parse_question(packet: &[u8]) -> Option<DnsQuestion> {
    let id = be16(packet, 0)?;
    let flags = *packet.get(2)?;
    if flags & 0x80 != 0 {
        return None;
    }
    let flags2 = *packet.get(3)?;
    let qdcount = be16(packet, 4)?;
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
    let wire_name = packet.get(12..pos)?.to_vec();
    let qtype = be16(packet, pos)?;
    let qclass = be16(packet, pos.checked_add(2)?)?;
    let end = pos.checked_add(4)?;
    if packet.len() < end {
        return None;
    }
    let (edns, extra) = if qdcount == 1 {
        let an = usize::from(be16(packet, 6)?);
        let ns = usize::from(be16(packet, 8)?);
        let ar = usize::from(be16(packet, 10)?);
        scan_records(packet, end, an + ns + ar, an + ns).unwrap_or((None, true))
    } else {
        (None, true)
    };
    Some(DnsQuestion {
        id,
        name: labels.join("."),
        qtype,
        qclass,
        end,
        opcode: (flags >> 3) & 0x0f,
        qdcount,
        rd: flags & 0x01 != 0,
        cd: flags2 & 0x10 != 0,
        wire_name,
        edns,
        extra,
    })
}

/// The query the proxy forwards, rebuilt from the question (MF-4).
///
/// It has the client's id, RD and CD flags, OPCODE 0, the one question with
/// a lower-case name, and at most one OPT record with a fixed payload and
/// only the DO bit; nothing else of the client's packet goes upstream.
pub fn rebuild_query(q: &DnsQuestion) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + q.wire_name.len() + 4 + 11);
    out.extend_from_slice(&q.id.to_be_bytes());
    out.push(u8::from(q.rd));
    out.push(if q.cd { 0x10 } else { 0 });
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, u8::from(q.edns.is_some())]);
    // Length bytes are below 64, so lower-casing leaves them alone.
    out.extend(q.wire_name.iter().map(u8::to_ascii_lowercase));
    out.extend_from_slice(&q.qtype.to_be_bytes());
    out.extend_from_slice(&q.qclass.to_be_bytes());
    if let Some(e) = q.edns {
        let payload = e.payload.clamp(512, EDNS_PAYLOAD);
        let flags: u16 = if e.do_bit { 0x8000 } else { 0 };
        out.extend_from_slice(&[0, 0, 41]);
        out.extend_from_slice(&payload.to_be_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&[0, 0]);
    }
    out
}

/// Puts the client's question-name bytes back into an upstream reply to a
/// rebuilt query, when the reply's question is that name.
pub fn restore_name(mut resp: Vec<u8>, q: &DnsQuestion) -> Vec<u8> {
    let n = q.wire_name.len();
    if let Some(name) = resp.get_mut(12..12 + n)
        && name.eq_ignore_ascii_case(&q.wire_name)
    {
        name.copy_from_slice(&q.wire_name);
    }
    resp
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

impl ClientTree {
    /// A local client the kernel did not record (MF-3): treated as governed
    /// with missing state, so as a document read; no prompt names it.
    pub const UNKNOWN: Self = Self {
        tree_id: 0,
        tgid: 0,
        uid: 0,
        flags: None,
    };
}

/// Maps a query's source to its tree (the kernel's `dns_client` and
/// `tree_state`). `None` only for a peer that is not on this host; a local
/// peer without a record is [`ClientTree::UNKNOWN`].
pub trait ClientResolver: Send + Sync {
    fn client(&self, tcp: bool, peer: SocketAddr) -> Option<ClientTree>;

    /// Drops idle client records (called periodically by the decider).
    fn sweep(&self) {}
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
    /// `REFUSED` without a prompt: not a standard query of one question.
    NotAQuery,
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
    if q.opcode != 0 || q.qdcount != 1 {
        return QueryVerdict::NotAQuery;
    }
    if let (true, Some(reason)) = filters.check_domain(&q.name) {
        return QueryVerdict::NxDomain(reason);
    }
    let flags = c.flags.unwrap_or(crate::taint::TS_DOC_READ);
    if p1_refuses(flags) {
        // Data hidden beside the question is a send channel (MF-4).
        if q.extra || q.edns.is_some_and(|e| e.options) {
            return QueryVerdict::Refused(TunnelReason::ExtraData);
        }
        if let Err(reason) = guard.check(c.tree_id, &q.name, q.qtype, now_ms) {
            return QueryVerdict::Refused(reason);
        }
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

/// Reads the resolvers of `path`; empty when it names none (the proxy then
/// answers `SERVFAIL` and reports the upstream missing, S-10: no guessed
/// fallback that could be the proxy itself or a local listener).
pub fn read_upstreams(path: &Path, exclude: &[IpAddr]) -> Vec<SocketAddr> {
    std::fs::read_to_string(path).map_or_else(|_| Vec::new(), |t| parse_resolv_conf(&t, exclude))
}

#[cfg(target_os = "linux")]
pub use server::{ActivatedSocket, Decider, GovernedDnsProxy, ProxyOptions, STOP_POLL, Step, activated_sockets};

#[cfg(target_os = "linux")]
mod server {
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::os::fd::{AsRawFd, FromRawFd, RawFd};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender, TrySendError};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant, SystemTime};

    use anyhow::{Context, Result, bail};
    use parking_lot::Mutex;

    use super::{
        ClientResolver, DnsQuestion, MAX_TCP, MAX_UDP, QueryVerdict, RCODE_NXDOMAIN, RCODE_REFUSED, RCODE_SERVFAIL,
        decide_query, parse_question, rcode_response, read_upstreams, rebuild_query, restore_name,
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
    /// Threads answering UDP queries (S-10).
    const UDP_WORKERS: usize = 8;
    /// UDP queries waiting for a worker; past this a query is dropped.
    const UDP_QUEUE: usize = 256;
    /// Forwarded queries of one tree in flight; past this `SERVFAIL` (S-10).
    const MAX_INFLIGHT_PER_TREE: usize = 4;
    /// TCP connections of one tree at once (S-10).
    const MAX_TCP_PER_TREE: usize = 8;
    /// How often the decider drops idle client records.
    const SWEEP_EVERY: Duration = Duration::from_secs(10);
    /// The bucket of peers that are not on this host.
    const NOT_LOCAL: u64 = u64::MAX;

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
        /// Forward the rebuilt query upstream, for this tree (0: unknown).
        Forward(DnsQuestion, u64),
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

        /// Drops idle client records.
        pub fn sweep(&self) {
            self.resolver.sweep();
        }

        /// Decides one query from `peer`; `None` drops it.
        pub fn decide(&mut self, query: &[u8], peer: SocketAddr, tcp: bool) -> Option<Step> {
            let q = parse_question(query)?;
            let client = self.resolver.client(tcp, peer);
            let now = self.now_ms();
            match decide_query(&self.filters, client.as_ref(), &q, &mut self.guard, now) {
                QueryVerdict::Forward => {
                    let tree = client.map_or(NOT_LOCAL, |c| c.tree_id);
                    Some(Step::Forward(q, tree))
                }
                QueryVerdict::NotAQuery => Some(Step::Reply(rcode_response(query, &q, RCODE_REFUSED))),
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
                    // The unknown client (tree 0) is refused without a prompt: nothing names it.
                    if let Some(c) = client.filter(|c| c.tree_id != 0) {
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
        resolver: Arc<dyn ClientResolver>,
        tcp_conns: AtomicUsize,
        /// Forwarded queries in flight, by tree.
        inflight: Mutex<HashMap<u64, usize>>,
        /// Open TCP connections, by tree.
        tcp_trees: Mutex<HashMap<u64, usize>>,
        stopping: AtomicBool,
    }

    fn mtime(p: &std::path::Path) -> Option<SystemTime> {
        std::fs::metadata(p).and_then(|m| m.modified()).ok()
    }

    /// One slot of a per-tree count, released on drop.
    struct Slot<'a> {
        map: &'a Mutex<HashMap<u64, usize>>,
        tree: u64,
    }

    impl<'a> Slot<'a> {
        fn take(map: &'a Mutex<HashMap<u64, usize>>, tree: u64, cap: usize) -> Option<Self> {
            let mut m = map.lock();
            let n = m.entry(tree).or_insert(0);
            if *n >= cap {
                return None;
            }
            *n += 1;
            drop(m);
            Some(Self { map, tree })
        }
    }

    impl Drop for Slot<'_> {
        fn drop(&mut self) {
            let mut m = self.map.lock();
            if let Some(n) = m.get_mut(&self.tree) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    m.remove(&self.tree);
                }
            }
        }
    }

    /// The decider thread: decides queries, forgets trees, and sweeps the
    /// client records every [`SWEEP_EVERY`].
    fn run_decider(mut d: Decider, rx: &Receiver<Job>) {
        let mut swept = Instant::now();
        loop {
            match rx.recv_timeout(SWEEP_EVERY) {
                Ok(Job::Decide {
                    query,
                    peer,
                    tcp,
                    reply,
                }) => {
                    // The asker may have timed out.
                    let _ = reply.send(d.decide(&query, peer, tcp));
                }
                Ok(Job::Forget(tree)) => d.forget_tree(tree),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            if swept.elapsed() >= SWEEP_EVERY {
                swept = Instant::now();
                d.sweep();
            }
        }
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
            let decider_resolver = Arc::clone(&resolver);
            std::thread::Builder::new()
                .name("sd-dns-decide".into())
                .spawn(move || {
                    let d = Decider::new(filters(), decider_resolver, guard, events);
                    run_decider(d, &rx);
                })
                .context("spawn the DNS decider thread")?;
            let list = read_upstreams(&opts.resolv_conf, &[opts.proxy]);
            if list.is_empty() {
                tracing::error!(path = %opts.resolv_conf.display(), "no upstream resolver; governed DNS answers SERVFAIL");
            }
            Ok(Arc::new(Self {
                jobs: Mutex::new(tx),
                upstreams: Mutex::new(Upstreams {
                    list,
                    mtime: mtime(&opts.resolv_conf),
                    checked: Instant::now(),
                }),
                opts,
                resolver,
                tcp_conns: AtomicUsize::new(0),
                inflight: Mutex::new(HashMap::new()),
                tcp_trees: Mutex::new(HashMap::new()),
                stopping: AtomicBool::new(false),
            }))
        }

        /// `resolv.conf` names no usable resolver: governed DNS answers
        /// `SERVFAIL` (status).
        pub fn upstream_missing(&self) -> bool {
            self.upstreams().is_empty()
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
                Step::Forward(q, tree) => {
                    let Some(_slot) = Slot::take(&self.inflight, tree, MAX_INFLIGHT_PER_TREE) else {
                        tracing::debug!(tree, "governed DNS: too many queries in flight");
                        return Some(rcode_response(query, &q, RCODE_SERVFAIL));
                    };
                    Some(self.forward(query, &q, tcp))
                }
            }
        }

        /// Forwards the rebuilt query (MF-4) and restores the client's
        /// question name in the reply.
        fn forward(&self, query: &[u8], q: &DnsQuestion, tcp: bool) -> Vec<u8> {
            let out = rebuild_query(q);
            for up in self.upstreams() {
                let r = if tcp {
                    forward_tcp(&out, up)
                } else {
                    forward_udp(&out, up)
                };
                match r {
                    Ok(resp) if resp.get(..2) == Some(&q.id.to_be_bytes()[..]) => return restore_name(resp, q),
                    Ok(_) => tracing::debug!(%up, "upstream answered another id"),
                    Err(e) => tracing::debug!(%up, error = %e, "upstream failed"),
                }
            }
            rcode_response(query, q, RCODE_SERVFAIL)
        }

        /// One UDP worker: answers queued queries until the queue closes.
        fn udp_worker(&self, rx: &Mutex<Receiver<(Vec<u8>, SocketAddr)>>, out: &UdpSocket) {
            loop {
                let next = rx.lock().recv();
                let Ok((query, peer)) = next else {
                    return;
                };
                if let Some(resp) = self.answer(&query, peer, false)
                    && let Err(e) = out.send_to(&resp, peer)
                {
                    tracing::debug!(error = %e, %peer, "DNS UDP reply failed");
                }
            }
        }

        /// Receives on `sock` and hands each query to one of
        /// [`UDP_WORKERS`] threads through a queue of [`UDP_QUEUE`] (S-10:
        /// a slow upstream holds a worker, not the socket).
        fn serve_udp(self: &Arc<Self>, sock: &UdpSocket) {
            let mut buf = vec![0u8; MAX_UDP];
            if let Err(e) = sock.set_read_timeout(Some(STOP_POLL)) {
                tracing::warn!(error = %e, "DNS UDP socket timeout");
            }
            let (tx, rx) = std::sync::mpsc::sync_channel::<(Vec<u8>, SocketAddr)>(UDP_QUEUE);
            let rx = Arc::new(Mutex::new(rx));
            let mut workers = Vec::new();
            for _ in 0..UDP_WORKERS {
                let Ok(out) = sock.try_clone() else {
                    tracing::warn!("DNS UDP socket not cloned for a worker");
                    continue;
                };
                let me = Arc::clone(self);
                let rx = Arc::clone(&rx);
                let spawned = std::thread::Builder::new()
                    .name("sd-dns-udpw".into())
                    .spawn(move || me.udp_worker(&rx, &out));
                match spawned {
                    Ok(h) => workers.push(h),
                    Err(e) => tracing::warn!(error = %e, "DNS UDP worker not started"),
                }
            }
            if workers.is_empty() {
                tracing::error!("no DNS UDP worker; governed UDP DNS is not answered");
                return;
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
                match tx.try_send((query.to_vec(), peer)) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => tracing::debug!(%peer, "DNS UDP queue full; query dropped"),
                    Err(TrySendError::Disconnected(_)) => return,
                }
            }
            drop(tx);
            for h in workers {
                let _ = h.join();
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
                let tree = stream.peer_addr().ok().map_or(NOT_LOCAL, |peer| {
                    self.resolver.client(true, peer).map_or(NOT_LOCAL, |c| c.tree_id)
                });
                if self.tcp_conns.fetch_add(1, Ordering::AcqRel) >= MAX_TCP_CONNS {
                    self.tcp_conns.fetch_sub(1, Ordering::AcqRel);
                    continue;
                }
                let me = Arc::clone(self);
                let spawned = std::thread::Builder::new().name("sd-dns-conn".into()).spawn(move || {
                    if let Some(_slot) = Slot::take(&me.tcp_trees, tree, MAX_TCP_PER_TREE) {
                        me.serve_conn(stream);
                    } else {
                        tracing::debug!(tree, "governed DNS: too many TCP connections");
                    }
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
        assert_eq!(
            read_upstreams(&p, &[]),
            Vec::<SocketAddr>::new(),
            "no guessed upstream (S-10)"
        );
        assert_eq!(
            read_upstreams(&dir.path().join("absent"), &[]),
            Vec::<SocketAddr>::new()
        );
    }

    fn with_opt(mut q: Vec<u8>, payload: u16, flags: u16, rdata: &[u8]) -> Vec<u8> {
        q[11] += 1;
        q.extend_from_slice(&[0, 0, 41]);
        q.extend_from_slice(&payload.to_be_bytes());
        q.extend_from_slice(&[0, 0]);
        q.extend_from_slice(&flags.to_be_bytes());
        q.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
        q.extend_from_slice(rdata);
        q
    }

    /// MF-4: only the question, RD, CD and the DO bit go upstream.
    #[test]
    fn the_forwarded_query_is_rebuilt_from_the_question() {
        let mut raw = with_opt(
            query("WwW.Example.COM", 1),
            4096,
            0x8000,
            &[0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8],
        );
        raw[2] |= 0x04; // AA, ignored
        raw[3] |= 0x10 | 0x20; // CD kept, AD dropped
        let q = parse_question(&raw).unwrap();
        assert_eq!(q.opcode, 0);
        assert!(q.rd && q.cd);
        assert_eq!(
            q.edns,
            Some(Edns {
                payload: 4096,
                do_bit: true,
                options: true
            })
        );
        assert!(!q.extra);
        let out = rebuild_query(&q);
        let mut want = query("www.example.com", 1);
        want[3] = 0x10;
        want[11] = 1;
        want.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0]);
        assert_eq!(out, want);
        // The reply's question name gets the client's case back.
        let mut resp = out;
        resp[2] |= 0x80;
        let back = restore_name(resp, &q);
        assert_eq!(&back[12..12 + q.wire_name.len()], &raw[12..12 + q.wire_name.len()]);
        // A reply to another name is left alone.
        let other = query("other.example", 1);
        assert_eq!(restore_name(other.clone(), &q), other);
        // A small client payload is kept, a tiny one raised to 512.
        let small = parse_question(&with_opt(query("a.b", 1), 600, 0, &[])).unwrap();
        assert_eq!(
            &rebuild_query(&small)[small.end + 3..small.end + 5],
            &600u16.to_be_bytes()
        );
        let tiny = parse_question(&with_opt(query("a.b", 1), 100, 0, &[])).unwrap();
        assert_eq!(&rebuild_query(&tiny)[tiny.end + 3..tiny.end + 5], &512u16.to_be_bytes());
    }

    #[test]
    fn extra_records_are_seen() {
        let plain = parse_question(&query("a.example", 1)).unwrap();
        assert!(!plain.extra && plain.edns.is_none());
        // An answer record in a query.
        let mut an = query("a.example", 1);
        an[7] = 1;
        an.extend_from_slice(&[0xC0, 0x0C, 0, 16, 0, 1, 0, 0, 0, 0, 0, 3, 2, b'h', b'i']);
        assert!(parse_question(&an).unwrap().extra);
        // Two OPT records.
        let two = with_opt(with_opt(query("a.example", 1), 1232, 0, &[]), 1232, 0, &[]);
        assert!(parse_question(&two).unwrap().extra);
        // Bytes past the records.
        let mut tail = query("a.example", 1);
        tail.push(0x55);
        assert!(parse_question(&tail).unwrap().extra);
        // A record that does not parse.
        let mut bad = query("a.example", 1);
        bad[11] = 1;
        bad.extend_from_slice(&[0, 0, 41]);
        assert!(parse_question(&bad).unwrap().extra);
        // Two questions.
        let mut qd2 = query("a.example", 1);
        qd2[5] = 2;
        assert_eq!(parse_question(&qd2).unwrap().qdcount, 2);
    }

    #[test]
    fn only_standard_queries_of_one_question_are_answered() {
        let f = DnsFilters::empty();
        let mut g = TunnelGuard::new();
        let mut notify = query("a.example", 6);
        notify[2] = (4 << 3) | 0x01;
        let q = parse_question(&notify).unwrap();
        assert_eq!(q.opcode, 4);
        assert_eq!(
            decide_query(&f, Some(&client(Some(0))), &q, &mut g, 0),
            QueryVerdict::NotAQuery
        );
        let mut qd2 = query("a.example", 1);
        qd2[5] = 2;
        let q2 = parse_question(&qd2).unwrap();
        assert_eq!(
            decide_query(&f, Some(&client(Some(0))), &q2, &mut g, 0),
            QueryVerdict::NotAQuery
        );
    }

    /// MF-4: after a document read, data beside the question is refused.
    #[test]
    fn data_beside_the_question_is_refused_after_a_document_read() {
        let f = DnsFilters::empty();
        let mut g = TunnelGuard::new();
        let opts = parse_question(&with_opt(query("a.example", 1), 1232, 0, &[0, 10, 0, 2, 9, 9])).unwrap();
        assert_eq!(
            decide_query(&f, Some(&client(Some(0))), &opts, &mut g, 0),
            QueryVerdict::Forward,
            "options are dropped by the rebuild before a document read"
        );
        assert_eq!(
            decide_query(&f, Some(&client(Some(TS_DOC_READ))), &opts, &mut g, 0),
            QueryVerdict::Refused(TunnelReason::ExtraData)
        );
        let plain_edns = parse_question(&with_opt(query("a.example", 1), 1232, 0x8000, &[])).unwrap();
        assert_eq!(
            decide_query(&f, Some(&client(Some(TS_DOC_READ))), &plain_edns, &mut g, 0),
            QueryVerdict::Forward
        );
        assert_eq!(
            decide_query(&f, Some(&ClientTree::UNKNOWN), &opts, &mut g, 0),
            QueryVerdict::Refused(TunnelReason::ExtraData),
            "an unknown local client is treated as a document read (MF-3)"
        );
    }

    #[cfg(target_os = "linux")]
    struct Unknown;

    #[cfg(target_os = "linux")]
    impl ClientResolver for Unknown {
        fn client(&self, _tcp: bool, _peer: SocketAddr) -> Option<ClientTree> {
            Some(ClientTree::UNKNOWN)
        }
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
            Some(Step::Forward(_, 1))
        ));
        assert!(d.decide(&[1, 2, 3], peer, false).is_none());

        // The unknown client is refused without a prompt (MF-3).
        let (utx, urx) = std::sync::mpsc::channel();
        let mut u = Decider::new(
            DnsFilters::empty(),
            std::sync::Arc::new(Unknown),
            TunnelGuard::new(),
            utx,
        );
        let Some(Step::Reply(r)) = u.decide(&query("x.example.com", 16), peer, false) else {
            panic!("no reply")
        };
        assert_eq!(r[3] & 0x0f, RCODE_REFUSED);
        assert!(urx.try_recv().is_err(), "no prompt for an unknown client");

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
        assert!(proxy.upstreams().is_empty(), "the proxy is never its own upstream");
        assert!(proxy.upstream_missing());
        let nx = proxy.answer(&query("a.evil.example", 1), peer, false).unwrap();
        assert_eq!(nx[3] & 0x0f, RCODE_NXDOMAIN);
        assert!(proxy.answer(&[1, 2, 3], peer, false).is_none());
        // Without an upstream a forwarded query fails, it is not guessed.
        let sf = proxy.answer(&query("www.example.com", 1), peer, false).unwrap();
        assert_eq!(sf[3] & 0x0f, RCODE_SERVFAIL);
    }
}
