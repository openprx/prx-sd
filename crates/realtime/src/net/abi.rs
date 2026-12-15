//! Byte-exact mirrors of the structs in `src/bpf/net.h`, encoded in native
//! byte order as the kernel stores them. Nothing here touches the kernel.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::taint::ObjKey;

// ── Constants (net.h) ───────────────────────────────────────────────────────

/// `doc_inode` value: a document (X-7, S9).
pub const DOC_DOC: u32 = 1 << 0;
/// `doc_inode` value: written by a tree that had read a document (4.5).
pub const DOC_DERIVED: u32 = 1 << 1;

/// `sk_tag.flags`: `user_tree` names the governed process that last connected or sent.
pub const SKT_USER_GOV: u32 = 1 << 0;
/// `sk_tag.flags`: `owner_tree` names the governed binder or listener.
pub const SKT_OWNER_GOV: u32 = 1 << 1;
/// `sk_tag.flags`: tagged at listen.
pub const SKT_LISTENER: u32 = 1 << 2;
/// `sk_tag.flags`: connected to a forwarders listener.
pub const SKT_FWD_PEER: u32 = 1 << 3;
/// `sk_tag.flags`: connected to a listener of another governed tree.
pub const SKT_RELAY_PEER: u32 = 1 << 4;
/// `sk_tag.flags`: the egress backstop raised its prompt for this socket.
pub const SKT_PROMPTED: u32 = 1 << 5;
/// `sk_tag.flags`: connected to, or accepted from, a non-loopback peer.
pub const SKT_REMOTE: u32 = 1 << 6;
/// `sk_tag.flags`: bound or listened by a root process that is not governed.
pub const SKT_ROOT_OWNER: u32 = 1 << 7;

/// `sk_tag.kind`: an ordinary socket.
pub const SKK_ORDINARY: u32 = 0;
/// `sk_tag.kind`: sd's DNS proxy socket.
pub const SKK_SD_DNS: u32 = 1;

/// `net_cfg.flags`: IOC addresses refused for every process (B2; off in B0).
pub const NCF_IOC_FOR_ALL: u32 = 1 << 0;
/// `net_cfg.flags`: governed port-53 traffic is rewritten to the proxy.
pub const NCF_DNS_REDIRECT: u32 = 1 << 1;
/// `net_cfg.flags`: the cgroup programs verify the tag's tgid (KC-6).
pub const NCF_TGID_CHECK: u32 = 1 << 2;
/// `net_cfg.flags`: the tier 1 `socket_create` refusal is attached (S-3).
pub const NCF_T1_CREATE: u32 = 1 << 3;
/// `net_cfg.flags`: the tier 1 `socket_sendmsg` refusal is attached.
pub const NCF_T1_SEND: u32 = 1 << 4;
/// `net_cfg.flags`: the tier 1 `file_open` refusal is attached.
pub const NCF_T1_OPEN: u32 = 1 << 5;
/// `net_cfg.flags`: the tier 1 `unix_stream_connect` refusal is attached.
pub const NCF_T1_UCONN: u32 = 1 << 6;
/// `net_cfg.flags`: `cgroup/sock_create` is attached.
pub const NCF_SOCK_CREATE: u32 = 1 << 7;

/// Counter indices of `net_counters`.
pub mod counter {
    pub const RING_DROPS: u32 = 0;
    pub const CONNECT_REFUSED: u32 = 1;
    pub const SEND_REFUSED: u32 = 2;
    pub const EGRESS_DROPS: u32 = 3;
    pub const DNS_REDIRECTS: u32 = 4;
    pub const DNS_SQUAT: u32 = 5;
    pub const IOC_REFUSED: u32 = 6;
    pub const SOCK_REFUSED: u32 = 7;
    pub const OPEN_REFUSED: u32 = 8;
    pub const DOC_FULL: u32 = 9;
    pub const RELAYS: u32 = 10;
    pub const TAG_RACE: u32 = 11;
    pub const TAG_FAIL: u32 = 12;
    pub const RELAY_FULL: u32 = 13;
    pub const RESOLVER: u32 = 14;
    pub const VERDICT_FAIL: u32 = 15;
    pub const LOCAL_ADMIN: u32 = 16;
    pub const SOCK_GOV_FULL: u32 = 17;
    pub const KILLED: u32 = 18;
    pub const MAX: u32 = 19;
}

/// `net_event.aux`: the destination was a forwarders listener.
pub const NEVA_FORWARDER: u32 = 1 << 0;
/// `net_event.aux`: through a Unix socket.
pub const NEVA_UNIX: u32 = 1 << 1;
/// `net_event.aux`: through a loopback inet socket.
pub const NEVA_LOOPBACK: u32 = 1 << 2;
/// `net_event.aux`: `tree_state` was missing (read as `TS_DOC_READ`, M15).
pub const NEVA_TREE_MISSING: u32 = 1 << 3;
/// `net_event.aux`: tier 2, the creator was killed instead of refused.
pub const NEVA_KILLED: u32 = 1 << 4;
/// `net_event.aux`: decided on a tag of another process (fail closed).
pub const NEVA_TAG_RACE: u32 = 1 << 5;
/// `net_event.aux`: the destination was a loopback listener of a root daemon.
pub const NEVA_ROOT_DAEMON: u32 = 1 << 6;
/// `net_event.aux`: the destination was a resolver.
pub const NEVA_RESOLVER: u32 = 1 << 7;

/// The address of sd's DNS proxy for governed trees (design 4.4): distinct
/// from `systemd-resolved`'s `127.0.0.53` and `127.0.0.54`.
pub const PROXY_ADDR: Ipv4Addr = Ipv4Addr::new(127, 0, 83, 68);
/// The proxy's port (a privileged port, held by systemd socket activation).
pub const PROXY_PORT: u16 = 53;

// ── Codec ───────────────────────────────────────────────────────────────────

struct Rd<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Rd<'a> {
    const fn new(b: &'a [u8]) -> Self {
        Self { b, at: 0 }
    }

    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let end = self.at.checked_add(N)?;
        let s = self.b.get(self.at..end)?;
        self.at = end;
        s.try_into().ok()
    }

    fn u32(&mut self) -> Option<u32> {
        self.take::<4>().map(u32::from_ne_bytes)
    }

    fn u64(&mut self) -> Option<u64> {
        self.take::<8>().map(u64::from_ne_bytes)
    }
}

struct Wr<const N: usize> {
    buf: [u8; N],
    at: usize,
}

impl<const N: usize> Wr<N> {
    const fn new() -> Self {
        Self { buf: [0; N], at: 0 }
    }

    fn put(&mut self, b: &[u8]) {
        let end = self.at.saturating_add(b.len());
        if let Some(d) = self.buf.get_mut(self.at..end) {
            d.copy_from_slice(b);
        }
        self.at = end;
    }

    fn u32(&mut self, v: u32) {
        self.put(&v.to_ne_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.put(&v.to_ne_bytes());
    }

    const fn done(self) -> [u8; N] {
        self.buf
    }
}

/// An address as the kernel records it: IPv4 in the first 4 bytes (network
/// order), else 16 bytes of IPv6.
pub fn addr_bytes(ip: IpAddr) -> [u8; 16] {
    let mut out = [0u8; 16];
    match ip {
        IpAddr::V4(v4) => {
            if let Some(d) = out.get_mut(..4) {
                d.copy_from_slice(&v4.octets());
            }
        }
        IpAddr::V6(v6) => out = v6.octets(),
    }
    out
}

/// Decodes an address recorded for `family` (`AF_INET` 2, `AF_INET6` 10).
pub fn addr_of(family: u32, b: &[u8; 16]) -> Option<IpAddr> {
    match family {
        2 => {
            let o: [u8; 4] = b.get(..4)?.try_into().ok()?;
            Some(IpAddr::V4(Ipv4Addr::from(o)))
        }
        10 => Some(IpAddr::V6(Ipv6Addr::from(*b))),
        _ => None,
    }
}

// ── Structures ──────────────────────────────────────────────────────────────

/// `struct sk_tag` (socket storage).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SkTag {
    pub user_tree: u64,
    pub owner_tree: u64,
    pub peer_tree: u64,
    pub user_tgid: u32,
    pub flags: u32,
    pub id_bits: u32,
    pub kind: u32,
}

impl SkTag {
    pub const KERNEL_SIZE: usize = 40;

    /// The mark the service writes on its own DNS proxy sockets (4.2 step 2).
    pub const fn sd_dns() -> Self {
        Self {
            user_tree: 0,
            owner_tree: 0,
            peer_tree: 0,
            user_tgid: 0,
            flags: 0,
            id_bits: 0,
            kind: SKK_SD_DNS,
        }
    }

    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut w = Wr::<{ Self::KERNEL_SIZE }>::new();
        w.u64(self.user_tree);
        w.u64(self.owner_tree);
        w.u64(self.peer_tree);
        w.u32(self.user_tgid);
        w.u32(self.flags);
        w.u32(self.id_bits);
        w.u32(self.kind);
        w.done()
    }

    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        Some(Self {
            user_tree: r.u64()?,
            owner_tree: r.u64()?,
            peer_tree: r.u64()?,
            user_tgid: r.u32()?,
            flags: r.u32()?,
            id_bits: r.u32()?,
            kind: r.u32()?,
        })
    }
}

/// `struct net_cfg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetCfg {
    pub generation: u32,
    pub flags: u32,
    /// The proxy address.
    pub proxy: Option<Ipv4Addr>,
    /// The proxy port (host order here; network order in the kernel).
    pub proxy_port: u16,
}

impl NetCfg {
    pub const KERNEL_SIZE: usize = 16;

    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut w = Wr::<{ Self::KERNEL_SIZE }>::new();
        w.u32(self.generation);
        w.u32(self.flags);
        // Network order: the address bytes as they are.
        w.put(&self.proxy.map_or([0; 4], |a| a.octets()));
        // bpf_sock_addr.user_port: network order in the low 16 bits.
        let p = self.proxy_port.to_be_bytes();
        w.put(&[p[0], p[1], 0, 0]);
        w.done()
    }

    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        let generation = r.u32()?;
        let flags = r.u32()?;
        let ip: [u8; 4] = r.take::<4>()?;
        let port: [u8; 4] = r.take::<4>()?;
        let proxy = (ip != [0; 4]).then(|| Ipv4Addr::from(ip));
        Some(Self {
            generation,
            flags,
            proxy,
            proxy_port: u16::from_be_bytes([port[0], port[1]]),
        })
    }
}

/// `struct tree_net`: per-tree audit counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TreeNet {
    pub bytes: u64,
    pub packets: u64,
    pub drops: u64,
    pub refusals: u64,
}

impl TreeNet {
    pub const KERNEL_SIZE: usize = 32;

    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        Some(Self {
            bytes: r.u64()?,
            packets: r.u64()?,
            drops: r.u64()?,
            refusals: r.u64()?,
        })
    }
}

/// `struct dns_client_key`: the client end as the proxy sees the query's
/// source (MF-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DnsClientKey {
    /// `IPPROTO_UDP` (17) or `IPPROTO_TCP` (6).
    pub proto: u32,
    /// The client's source address.
    pub addr: Ipv4Addr,
    /// The client's source port.
    pub port: u16,
}

impl DnsClientKey {
    pub const KERNEL_SIZE: usize = 12;

    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut w = Wr::<{ Self::KERNEL_SIZE }>::new();
        w.u32(self.proto);
        w.put(&self.addr.octets());
        w.u32(u32::from(self.port));
        w.done()
    }

    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        let proto = r.u32()?;
        let addr = Ipv4Addr::from(r.take::<4>()?);
        let port = u16::try_from(r.u32()?).ok()?;
        Some(Self { proto, addr, port })
    }
}

/// `struct dns_client_val`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsClientVal {
    pub tree_id: u64,
    pub tgid: u32,
    /// Boot time of the client's last packet to the proxy.
    pub ts_ns: u64,
}

impl DnsClientVal {
    pub const KERNEL_SIZE: usize = 24;

    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        let tree_id = r.u64()?;
        let tgid = r.u32()?;
        let _pad = r.u32()?;
        Some(Self {
            tree_id,
            tgid,
            ts_ns: r.u64()?,
        })
    }

    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut w = Wr::<{ Self::KERNEL_SIZE }>::new();
        w.u64(self.tree_id);
        w.u32(self.tgid);
        w.u32(0);
        w.u64(self.ts_ns);
        w.done()
    }
}

/// `struct conn_val` (D-1); the service only sweeps `conn_peer` by its time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnVal {
    pub tree_id: u64,
    pub ts_ns: u64,
}

impl ConnVal {
    pub const KERNEL_SIZE: usize = 16;
    /// Size of `struct conn_key`.
    pub const KEY_SIZE: usize = 48;

    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        Some(Self {
            tree_id: r.u64()?,
            ts_ns: r.u64()?,
        })
    }
}

/// `struct sock_ino_key`: a resolver's Unix socket (D-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SockInoKey {
    /// The kernel's `dev_t` (`crate::taint::kernel_dev`).
    pub dev: u32,
    pub ino: u64,
}

impl SockInoKey {
    pub const KERNEL_SIZE: usize = 16;

    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut w = Wr::<{ Self::KERNEL_SIZE }>::new();
        w.u32(self.dev);
        w.u32(0);
        w.u64(self.ino);
        w.done()
    }
}

/// An IOC prefix for the LPM tries `ioc_v4` and `ioc_v6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IocPrefix {
    pub addr: IpAddr,
    pub len: u8,
}

impl IocPrefix {
    /// A host prefix (/32 or /128).
    pub const fn host(addr: IpAddr) -> Self {
        let len = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Self { addr, len }
    }

    /// Parses `a.b.c.d`, `a.b.c.d/n`, an IPv6 address, or `v6/n`. An
    /// IPv4-mapped IPv6 address is stored as IPv4 (the kernel looks mapped
    /// destinations up in the IPv4 trie).
    pub fn parse(s: &str) -> Option<Self> {
        let (a, len) = match s.split_once('/') {
            Some((a, l)) => (a, Some(l.parse::<u8>().ok()?)),
            None => (s, None),
        };
        let addr: IpAddr = a.trim().parse().ok()?;
        let addr = match addr {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            v4 @ IpAddr::V4(_) => v4,
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let len = len.unwrap_or(max);
        (len <= max && len > 0).then_some(Self { addr, len })
    }

    /// The trie key: `struct ioc4_key` (8 bytes) or `struct ioc6_key` (20).
    pub fn to_kernel_bytes(&self) -> Vec<u8> {
        let mut out = u32::from(self.len).to_ne_bytes().to_vec();
        match self.addr {
            IpAddr::V4(v4) => out.extend_from_slice(&v4.octets()),
            IpAddr::V6(v6) => out.extend_from_slice(&v6.octets()),
        }
        out
    }
}

/// Kind of a network-ring event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NetEventKind {
    /// P1 order 1: a connect refused.
    Connect,
    /// P1 order 1: a send refused.
    Send,
    /// The egress backstop dropped the first packet of a socket.
    Egress,
    /// P1 order 2: a document read-open refused (tier 1).
    Open,
    /// An inbound non-loopback connection accepted after a document read.
    Accept,
    /// An IOC address refused.
    Ioc,
    /// A socket family or type refused, or its creator killed (tier 2).
    Sock,
    /// Port-53 traffic refused: the proxy listener is not sd's.
    DnsSquat,
    /// A document read carried to another governed tree.
    Relay,
    /// A packet of a stopping tree dropped.
    Stopping,
    /// A resolver reached around the proxy refused (D-3).
    Resolver,
    /// A privileged loopback listener refused (command server, local admin).
    LocalAdmin,
    /// A governed process killed because state could not be stored (`aux`: the counter).
    FailClosed,
    /// A kind this build does not know.
    Unknown(u32),
}

impl NetEventKind {
    pub const fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::Connect,
            2 => Self::Send,
            3 => Self::Egress,
            4 => Self::Open,
            5 => Self::Accept,
            6 => Self::Ioc,
            7 => Self::Sock,
            8 => Self::DnsSquat,
            9 => Self::Relay,
            10 => Self::Stopping,
            11 => Self::Resolver,
            12 => Self::LocalAdmin,
            13 => Self::FailClosed,
            other => Self::Unknown(other),
        }
    }

    pub const fn as_u32(self) -> u32 {
        match self {
            Self::Connect => 1,
            Self::Send => 2,
            Self::Egress => 3,
            Self::Open => 4,
            Self::Accept => 5,
            Self::Ioc => 6,
            Self::Sock => 7,
            Self::DnsSquat => 8,
            Self::Relay => 9,
            Self::Stopping => 10,
            Self::Resolver => 11,
            Self::LocalAdmin => 12,
            Self::FailClosed => 13,
            Self::Unknown(v) => v,
        }
    }

    /// Whether the event is a P1 trigger: a document send was refused and
    /// the user is asked (design 4.3; DNS tunnelling is raised by the proxy).
    pub const fn prompts(self) -> bool {
        matches!(
            self,
            Self::Connect | Self::Send | Self::Egress | Self::Open | Self::Accept
        )
    }
}

/// `struct net_event`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetEvent {
    pub ts_ns: u64,
    pub tree_id: u64,
    pub kind: NetEventKind,
    pub tgid: u32,
    pub uid: u32,
    pub tree_flags: u32,
    pub family: u32,
    pub proto: u32,
    pub port: u32,
    pub aux: u32,
    pub addr: [u8; 16],
    pub obj: ObjKey,
}

impl NetEvent {
    pub const KERNEL_SIZE: usize = 88;

    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        let ts_ns = r.u64()?;
        let tree_id = r.u64()?;
        let kind = NetEventKind::from_u32(r.u32()?);
        let tgid = r.u32()?;
        let uid = r.u32()?;
        let tree_flags = r.u32()?;
        let family = r.u32()?;
        let proto = r.u32()?;
        let port = r.u32()?;
        let aux = r.u32()?;
        let addr = r.take::<16>()?;
        let obj = ObjKey::from_kernel_bytes(b.get(64..88)?)?;
        Some(Self {
            ts_ns,
            tree_id,
            kind,
            tgid,
            uid,
            tree_flags,
            family,
            proto,
            port,
            aux,
            addr,
            obj,
        })
    }

    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut w = Wr::<{ Self::KERNEL_SIZE }>::new();
        w.u64(self.ts_ns);
        w.u64(self.tree_id);
        w.u32(self.kind.as_u32());
        w.u32(self.tgid);
        w.u32(self.uid);
        w.u32(self.tree_flags);
        w.u32(self.family);
        w.u32(self.proto);
        w.u32(self.port);
        w.u32(self.aux);
        w.put(&self.addr);
        w.put(&self.obj.to_kernel_bytes());
        w.done()
    }

    /// The destination address, when the event has one.
    pub fn dest(&self) -> Option<IpAddr> {
        addr_of(self.family, &self.addr)
    }
}

/// `struct net_walk_rec`: one socket the walk iterator tagged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetWalkRec {
    pub tgid: u32,
    pub fd: u32,
    pub tree_id: u64,
    pub family: u32,
    pub flags: u32,
}

impl NetWalkRec {
    pub const KERNEL_SIZE: usize = 24;

    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        Some(Self {
            tgid: r.u32()?,
            fd: r.u32()?,
            tree_id: r.u64()?,
            family: r.u32()?,
            flags: r.u32()?,
        })
    }

    /// Splits an iterator's output into records.
    pub fn parse_all(out: &[u8]) -> Vec<Self> {
        out.as_chunks::<{ Self::KERNEL_SIZE }>()
            .0
            .iter()
            .filter_map(|c| Self::from_kernel_bytes(c))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn struct_sizes_match_net_h() {
        assert_eq!(SkTag::default().to_kernel_bytes().len(), 40);
        assert_eq!(NetCfg::default().to_kernel_bytes().len(), 16);
        let k = DnsClientKey {
            proto: 17,
            addr: Ipv4Addr::LOCALHOST,
            port: 40000,
        };
        assert_eq!(k.to_kernel_bytes().len(), 12);
        assert_eq!(&k.to_kernel_bytes()[4..8], &[127, 0, 0, 1], "network order");
        assert_eq!(DnsClientKey::from_kernel_bytes(&k.to_kernel_bytes()), Some(k));
        let v = DnsClientVal {
            tree_id: 1,
            tgid: 2,
            ts_ns: 3,
        };
        assert_eq!(v.to_kernel_bytes().len(), 24);
        assert_eq!(DnsClientVal::from_kernel_bytes(&v.to_kernel_bytes()), Some(v));
        assert_eq!(SockInoKey { dev: 1, ino: 2 }.to_kernel_bytes().len(), 16);
        assert_eq!(ConnVal::KEY_SIZE, 48);
        for k in 11..=13 {
            assert_eq!(NetEventKind::from_u32(k).as_u32(), k);
            assert!(!matches!(NetEventKind::from_u32(k), NetEventKind::Unknown(_)));
        }
        assert_eq!(NetEvent::KERNEL_SIZE, 88);
        assert_eq!(NetWalkRec::KERNEL_SIZE, 24);
        assert_eq!(TreeNet::KERNEL_SIZE, 32);
    }

    #[test]
    fn sk_tag_round_trip() {
        let t = SkTag {
            user_tree: 7,
            owner_tree: 8,
            peer_tree: 9,
            user_tgid: 10,
            flags: SKT_USER_GOV | SKT_FWD_PEER,
            id_bits: crate::taint::ID_FWD,
            kind: SKK_ORDINARY,
        };
        assert_eq!(SkTag::from_kernel_bytes(&t.to_kernel_bytes()), Some(t));
        assert_eq!(SkTag::sd_dns().kind, SKK_SD_DNS);
    }

    #[test]
    fn net_cfg_stores_the_proxy_in_network_order() {
        let c = NetCfg {
            generation: 3,
            flags: NCF_DNS_REDIRECT,
            proxy: Some(PROXY_ADDR),
            proxy_port: PROXY_PORT,
        };
        let b = c.to_kernel_bytes();
        assert_eq!(&b[8..12], &[127, 0, 83, 68]);
        assert_eq!(&b[12..16], &[0, 53, 0, 0]);
        assert_eq!(NetCfg::from_kernel_bytes(&b), Some(c));
    }

    #[test]
    fn net_event_round_trip() {
        let e = NetEvent {
            ts_ns: 1,
            tree_id: 2,
            kind: NetEventKind::Connect,
            tgid: 3,
            uid: 1000,
            tree_flags: crate::taint::TS_DOC_READ,
            family: 2,
            proto: 6,
            port: 443,
            aux: NEVA_FORWARDER,
            addr: addr_bytes("198.18.0.1".parse().unwrap()),
            obj: ObjKey {
                fs: 1,
                subvol: 0,
                ino: 42,
                generation: 5,
            },
        };
        let b = e.to_kernel_bytes();
        assert_eq!(NetEvent::from_kernel_bytes(&b), Some(e));
        assert_eq!(e.dest(), Some("198.18.0.1".parse().unwrap()));
        assert!(NetEvent::from_kernel_bytes(&b[..87]).is_none());
        assert!(e.kind.prompts());
        assert!(!NetEventKind::Ioc.prompts());
        assert_eq!(NetEventKind::from_u32(99), NetEventKind::Unknown(99));
    }

    #[test]
    fn ioc_prefixes_parse_and_encode() {
        let p = IocPrefix::parse("203.0.113.7").unwrap();
        assert_eq!(p.len, 32);
        assert_eq!(
            p.to_kernel_bytes(),
            [32u32.to_ne_bytes().as_slice(), &[203, 0, 113, 7]].concat()
        );
        let n = IocPrefix::parse("198.51.100.0/24").unwrap();
        assert_eq!(n.len, 24);
        let mapped = IocPrefix::parse("::ffff:203.0.113.7").unwrap();
        assert_eq!(mapped, p, "mapped addresses go to the IPv4 trie");
        let v6 = IocPrefix::parse("2001:db8::1").unwrap();
        assert_eq!(v6.to_kernel_bytes().len(), 20);
        assert!(IocPrefix::parse("10.0.0.0/33").is_none());
        assert!(
            IocPrefix::parse("10.0.0.0/0").is_none(),
            "a zero prefix would refuse everything"
        );
        assert!(IocPrefix::parse("not an ip").is_none());
    }

    #[test]
    fn walk_records_split() {
        let mut out = Vec::new();
        for i in 0..3u32 {
            out.extend_from_slice(&i.to_ne_bytes());
            out.extend_from_slice(&(i + 3).to_ne_bytes());
            out.extend_from_slice(&u64::from(i + 10).to_ne_bytes());
            out.extend_from_slice(&2u32.to_ne_bytes());
            out.extend_from_slice(&SKT_REMOTE.to_ne_bytes());
        }
        let recs = NetWalkRec::parse_all(&out);
        assert_eq!(recs.len(), 3);
        assert_eq!(recs[2].tree_id, 12);
        assert_eq!(recs[1].fd, 4);
    }
}
