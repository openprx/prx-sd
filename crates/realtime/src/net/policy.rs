//! The decisions of the network programs as pure functions (design 4.2 to 4.5).
//!
//! The kernel programs in `src/bpf/net.bpf.c` are the enforcement;
//! these functions state the same rules step by step so they can be unit
//! tested without a kernel, and the root tests in `tests/b0_net.rs` check
//! that the kernel agrees on the same cases.

use std::net::{IpAddr, Ipv4Addr};

use super::abi::{PROXY_ADDR, PROXY_PORT};
use crate::taint::{
    ID_CMDSRV, ID_FWD, ID_LOCALADMIN, ID_RESOLVER, TS_DOC_READ, TS_DOC_SEND_ALLOWED, TS_STOPPING, Tier,
};

// ── Family table (4.2, 4.4, M16) ────────────────────────────────────────────

pub const AF_UNIX: u16 = 1;
pub const AF_INET: u16 = 2;
pub const AF_NETLINK: u16 = 16;
pub const AF_PACKET: u16 = 17;
pub const AF_INET6: u16 = 10;
pub const AF_BLUETOOTH: u16 = 31;
pub const AF_ALG: u16 = 38;
pub const AF_VSOCK: u16 = 40;
pub const SOCK_STREAM: u16 = 1;
pub const SOCK_DGRAM: u16 = 2;
pub const SOCK_RAW: u16 = 3;
/// The type bits below `SOCK_NONBLOCK` and `SOCK_CLOEXEC`.
pub const SOCK_TYPE_MASK: u16 = 0xf;

/// Whether a governed process may create a socket of `family`, `kind` and `protocol`.
///
/// The same table as `family_allowed` in `net.bpf.c` and
/// `prx_sd_trust::decide::socket_allowed`: inet and inet6 stream sockets
/// with TCP or MPTCP, datagram sockets with UDP, and `AF_UNIX`, `AF_NETLINK`
/// and `AF_ALG`. Raw, ICMP and packet sockets and every other family
/// (Bluetooth, vsock, CAN, TIPC, RDS, XDP, ...) are refused.
pub const fn socket_allowed(family: u16, kind: u16, protocol: u16) -> bool {
    let kind = kind & SOCK_TYPE_MASK;
    match family {
        AF_UNIX | AF_NETLINK | AF_ALG => true,
        AF_INET | AF_INET6 => match kind {
            SOCK_STREAM => matches!(protocol, 0 | 6 | 262),
            SOCK_DGRAM => matches!(protocol, 0 | 17),
            _ => false,
        },
        _ => false,
    }
}

// ── Connect and send (4.2 steps 1 to 5, 4.3 order 1) ────────────────────────

/// What the caller's socket tag says (`sk_tag`, written in the same system
/// call by the tracing programs; KC-6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caller {
    /// The caller's tree.
    pub tree: u64,
    /// `tree_state` flags, `None` when the tree has no state (M15: read as
    /// `TS_DOC_READ`).
    pub tree_flags: Option<u32>,
    /// The tag belongs to another thread group than the caller (a socket
    /// shared across processes raced the tag): fail closed, as a document
    /// read.
    pub tag_race: bool,
}

/// The listener at a loopback destination, from its socket tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Listener {
    /// Identity bits of the listening program (`ID_FWD` for forwarders).
    pub id_bits: u32,
    /// The governed tree that owns it (for a UDP socket, its governed
    /// user), 0 when not governed.
    pub owner_tree: u64,
    /// Bound or listened by a root process that is not governed
    /// (`SKT_ROOT_OWNER`).
    pub root_daemon: bool,
}

impl Listener {
    /// Its use counts as a send (4.2 1a): a shipped forwarder, or a root
    /// daemon that is not governed.
    pub const fn counts_as_send(&self) -> bool {
        self.id_bits & ID_FWD != 0 || (self.root_daemon && self.owner_tree == 0)
    }
}

/// One connect or unconnected send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dest {
    pub addr: IpAddr,
    pub port: u16,
}

/// The network configuration the decision reads (`net_cfg`, `ioc_v4/v6`).
pub trait NetView {
    fn dns_redirect(&self) -> bool;
    fn ioc_for_all(&self) -> bool;
    fn proxy(&self) -> (Ipv4Addr, u16) {
        (PROXY_ADDR, PROXY_PORT)
    }
    /// Whether the proxy listener carries sd's mark.
    fn proxy_is_sd(&self) -> bool;
    fn ioc_hit(&self, addr: IpAddr) -> bool;
    /// The listener at a loopback destination, if any.
    fn listener(&self, dest: Dest) -> Option<Listener>;
}

/// The decision for one connect or send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetVerdict {
    /// Allowed; `connected` when `TS_NET_CONNECTED` is set on the tree.
    Allow { connected: bool },
    /// Allowed after rewriting the destination to the proxy.
    RedirectDns,
    /// Allowed loopback to another governed tree's listener: `doc_read`
    /// when that tree inherits `TS_DOC_READ` (4.5).
    Relay { to: u64, doc_read: bool },
    /// Refused: the tree is stopping.
    RefuseStopping,
    /// Refused: the proxy port is held by something other than sd.
    RefuseDnsSquat,
    /// Refused: an IOC address.
    RefuseIoc,
    /// Refused by P1 (4.3 order 1); `forwarder` for a loopback listener
    /// that counts as a send (a forwarder or a root daemon). `prompt` is
    /// false for a raced tag (S-4: refused and counted only).
    RefuseP1 { forwarder: bool, prompt: bool },
    /// Refused: a local resolver reached on another port than 53 (D-3).
    RefuseResolver,
    /// Refused: a privileged loopback control listener (a command server,
    /// a local-admin daemon).
    RefuseLocalAdmin,
}

impl NetVerdict {
    pub const fn allowed(self) -> bool {
        matches!(self, Self::Allow { .. } | Self::RedirectDns | Self::Relay { .. })
    }

    /// Whether the refusal raises a P1 prompt.
    pub const fn prompts(self) -> bool {
        matches!(self, Self::RefuseP1 { prompt: true, .. })
    }
}

/// P1 refuses: a document read (or a missing state) without a remembered
/// Allow.
pub const fn p1_refuses(tree_flags: u32) -> bool {
    tree_flags & TS_DOC_READ != 0 && tree_flags & TS_DOC_SEND_ALLOWED == 0
}

fn loopback(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(
            || v6.is_loopback() || v6.is_unspecified(),
            |v4| v4.is_loopback() || v4.is_unspecified(),
        ),
    }
}

/// The decision of `decide()` in `net.bpf.c` for a caller with a tag
/// (`None`: not governed).
pub fn decide(caller: Option<Caller>, dest: Dest, net: &impl NetView) -> NetVerdict {
    let Some(c) = caller else {
        if net.ioc_for_all() && net.ioc_hit(dest.addr) {
            return NetVerdict::RefuseIoc;
        }
        return NetVerdict::Allow { connected: false };
    };
    let missing = c.tree_flags.is_none();
    let flags = if c.tag_race {
        TS_DOC_READ
    } else {
        c.tree_flags.unwrap_or(TS_DOC_READ)
    };
    if flags & TS_STOPPING != 0 {
        return NetVerdict::RefuseStopping;
    }
    let p1 = |forwarder| NetVerdict::RefuseP1 {
        forwarder,
        prompt: !c.tag_race,
    };
    let (proxy_ip, _) = net.proxy();
    let v4 = match dest.addr {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    };
    if dest.port == 53 && v4 != Some(proxy_ip) {
        if net.dns_redirect() {
            if !net.proxy_is_sd() {
                return NetVerdict::RefuseDnsSquat;
            }
            return NetVerdict::RedirectDns;
        }
        // No proxy (D-DNS): after a document read a query is a send, loopback included (S-9).
        if p1_refuses(flags) {
            return p1(false);
        }
    }
    if loopback(dest.addr) {
        let l = net.listener(dest).unwrap_or_default();
        if l.id_bits & ID_RESOLVER != 0 && dest.port != 53 {
            return NetVerdict::RefuseResolver;
        }
        if l.id_bits & (ID_CMDSRV | ID_LOCALADMIN) != 0 {
            return NetVerdict::RefuseLocalAdmin;
        }
        if l.counts_as_send() {
            if p1_refuses(flags) {
                return p1(true);
            }
            return NetVerdict::Allow { connected: !missing };
        }
        if l.owner_tree != 0 && l.owner_tree != c.tree && !c.tag_race {
            return NetVerdict::Relay {
                to: l.owner_tree,
                doc_read: flags & TS_DOC_READ != 0 && !missing,
            };
        }
        return NetVerdict::Allow { connected: false };
    }
    if net.ioc_hit(dest.addr) {
        return NetVerdict::RefuseIoc;
    }
    if p1_refuses(flags) {
        return p1(false);
    }
    NetVerdict::Allow { connected: !missing }
}

// ── Degraded rows (design 1.9) ──────────────────────────────────────────────

/// D-P1 (`b0_degraded` bit 7): the cgroup programs cannot check the caller
/// (KC-6), so a socket shared with another process can race the decision.
pub const D_P1: u32 = 1 << 7;
/// D-NETPROG (bit 20): network programs this tier wants are not loaded or
/// attached (S-13); with none at all P1 is unavailable.
pub const D_NETPROG: u32 = 1 << 20;
/// D-DNS (bit 21): governed DNS is not rewritten to the proxy; after a
/// document read every query is refused as a send (S-9), and lists and the
/// tunnelling rule do not apply.
pub const D_DNS: u32 = 1 << 21;
/// D-SOCK (bit 22): a socket outside the family table is not refused in
/// the kernel; its governed creator is killed instead (tier 2, S-2).
pub const D_SOCK: u32 = 1 << 22;
/// D-UCONN (bit 23): Unix-stream connects to resolvers and forwarders are
/// counted and prompted but not refused (tier 2, D-3 and D-2).
pub const D_UCONN: u32 = 1 << 23;

/// What the network layer's degraded rows depend on.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetStatus {
    /// The programs are attached and their generation is current.
    pub running: bool,
    pub tier: Tier,
    /// The cgroup programs check the caller (KC-6).
    pub tgid_check: bool,
    /// `net_cfg.flags` as set at the flip (`NCF_*`).
    pub cfg_flags: u32,
    /// Programs this tier wants that are not attached.
    pub missing: Vec<&'static str>,
}

impl NetStatus {
    /// The layer did not start: P1 is unavailable.
    pub fn unavailable(tier: Tier) -> Self {
        Self {
            tier,
            ..Self::default()
        }
    }

    /// The `b0_degraded` bits of this layer.
    pub const fn degraded_rows(&self) -> u32 {
        use super::abi::{NCF_DNS_REDIRECT, NCF_T1_CREATE, NCF_T1_UCONN};
        if matches!(self.tier, Tier::Off) {
            return 0;
        }
        if !self.running {
            return D_NETPROG | D_DNS | D_SOCK | D_UCONN;
        }
        let mut rows = 0;
        if !self.tgid_check {
            rows |= D_P1;
        }
        if !self.missing.is_empty() {
            rows |= D_NETPROG;
        }
        if self.cfg_flags & NCF_DNS_REDIRECT == 0 {
            rows |= D_DNS;
        }
        if self.cfg_flags & NCF_T1_CREATE == 0 {
            rows |= D_SOCK;
        }
        if self.cfg_flags & NCF_T1_UCONN == 0 {
            rows |= D_UCONN;
        }
        rows
    }
}

/// P1 order 2 (4.3): `TS_NET_CONNECTED` already set, then a document
/// read-open, refused in tier 1 by `lsm/file_open`.
pub const fn order2_refuses(tree_flags: u32) -> bool {
    use crate::taint::TS_NET_CONNECTED;
    tree_flags & TS_NET_CONNECTED != 0 && tree_flags & TS_DOC_SEND_ALLOWED == 0
}

/// The egress backstop (revision 3): a packet of a governed socket is
/// dropped when its tree is stopping, or when P1 refuses and the packet
/// leaves the host (or goes to a forwarder).
pub const fn egress_drops(tree_flags: u32, leaves_host: bool, forwarder_peer: bool) -> bool {
    if tree_flags & TS_STOPPING != 0 {
        return true;
    }
    (leaves_host || forwarder_peer) && p1_refuses(tree_flags)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::unnecessary_wraps
    )]
    use std::collections::HashMap;

    use super::*;
    use crate::taint::TS_NET_CONNECTED;

    #[derive(Default)]
    struct View {
        redirect: bool,
        ioc_all: bool,
        squatted: bool,
        ioc: Vec<IpAddr>,
        listeners: HashMap<u16, Listener>,
    }

    impl NetView for View {
        fn dns_redirect(&self) -> bool {
            self.redirect
        }
        fn ioc_for_all(&self) -> bool {
            self.ioc_all
        }
        fn proxy_is_sd(&self) -> bool {
            !self.squatted
        }
        fn ioc_hit(&self, addr: IpAddr) -> bool {
            self.ioc.contains(&addr)
        }
        fn listener(&self, dest: Dest) -> Option<Listener> {
            self.listeners.get(&dest.port).copied()
        }
    }

    fn dest(a: &str, port: u16) -> Dest {
        Dest {
            addr: a.parse().unwrap(),
            port,
        }
    }

    fn gov(tree: u64, flags: u32) -> Option<Caller> {
        Some(Caller {
            tree,
            tree_flags: Some(flags),
            tag_race: false,
        })
    }

    fn view() -> View {
        View {
            redirect: true,
            ..View::default()
        }
    }

    #[test]
    fn family_table() {
        assert!(socket_allowed(AF_INET, SOCK_STREAM, 0));
        assert!(socket_allowed(AF_INET6, SOCK_DGRAM | 0x800, 17));
        assert!(socket_allowed(AF_UNIX, SOCK_DGRAM, 0));
        assert!(socket_allowed(AF_NETLINK, SOCK_RAW, 0));
        assert!(socket_allowed(AF_ALG, 5, 0));
        assert!(!socket_allowed(AF_INET, SOCK_RAW, 1));
        assert!(!socket_allowed(AF_INET, SOCK_DGRAM, 1), "ICMP datagram socket");
        assert!(!socket_allowed(AF_INET6, SOCK_DGRAM, 58), "ICMPv6 datagram socket");
        assert!(!socket_allowed(AF_PACKET, SOCK_RAW, 0));
        assert!(!socket_allowed(AF_BLUETOOTH, SOCK_STREAM, 3));
        assert!(!socket_allowed(AF_VSOCK, SOCK_STREAM, 0));
        assert!(!socket_allowed(44, SOCK_RAW, 0), "AF_XDP");
    }

    #[test]
    fn not_governed_is_allowed_unless_ioc_for_all() {
        let mut v = view();
        v.ioc.push("203.0.113.9".parse().unwrap());
        let d = dest("203.0.113.9", 443);
        assert!(decide(None, d, &v).allowed());
        v.ioc_all = true;
        assert_eq!(decide(None, d, &v), NetVerdict::RefuseIoc);
    }

    /// `p1_first_document_send_prompts_once` (the decision part).
    #[test]
    fn document_read_then_remote_connect_is_refused_with_a_prompt() {
        let v = view();
        let r = decide(gov(1, TS_DOC_READ), dest("198.18.0.5", 443), &v);
        assert_eq!(
            r,
            NetVerdict::RefuseP1 {
                forwarder: false,
                prompt: true
            }
        );
        assert!(r.prompts());
        let allowed = decide(gov(1, TS_DOC_READ | TS_DOC_SEND_ALLOWED), dest("198.18.0.5", 443), &v);
        assert_eq!(allowed, NetVerdict::Allow { connected: true });
        assert_eq!(
            decide(gov(1, 0), dest("198.18.0.5", 443), &v),
            NetVerdict::Allow { connected: true }
        );
    }

    #[test]
    fn missing_tree_state_reads_as_document_read() {
        let v = view();
        let c = Some(Caller {
            tree: 1,
            tree_flags: None,
            tag_race: false,
        });
        assert_eq!(
            decide(c, dest("198.18.0.5", 443), &v),
            NetVerdict::RefuseP1 {
                forwarder: false,
                prompt: true
            }
        );
    }

    #[test]
    fn a_raced_tag_fails_closed_without_a_prompt() {
        // S-4: refused and counted; the other process's prompt would be misleading.
        let v = view();
        let c = Some(Caller {
            tree: 1,
            tree_flags: Some(0),
            tag_race: true,
        });
        let r = decide(c, dest("198.18.0.5", 443), &v);
        assert_eq!(
            r,
            NetVerdict::RefuseP1 {
                forwarder: false,
                prompt: false
            }
        );
        assert!(!r.prompts());
    }

    #[test]
    fn dns_without_the_proxy_is_a_send_after_a_document_read() {
        // S-9: the redirect is off (D-DNS): a query to any resolver, loopback included.
        let mut v = view();
        v.redirect = false;
        for a in ["8.8.8.8", "127.0.0.53"] {
            assert!(decide(gov(1, TS_DOC_READ), dest(a, 53), &v).prompts(), "{a}");
        }
        assert!(decide(gov(1, 0), dest("127.0.0.53", 53), &v).allowed());
    }

    #[test]
    fn resolvers_off_port_53_and_privileged_listeners_are_refused() {
        let mut v = view();
        let resolver = Listener {
            id_bits: ID_RESOLVER,
            ..Listener::default()
        };
        v.listeners.insert(5353, resolver);
        assert_eq!(
            decide(gov(1, 0), dest("127.0.0.1", 5353), &v),
            NetVerdict::RefuseResolver
        );
        for bits in [ID_CMDSRV, ID_LOCALADMIN] {
            v.listeners.insert(
                8384,
                Listener {
                    id_bits: bits,
                    ..Listener::default()
                },
            );
            assert_eq!(
                decide(gov(1, 0), dest("127.0.0.1", 8384), &v),
                NetVerdict::RefuseLocalAdmin
            );
        }
    }

    #[test]
    fn a_root_daemon_listener_counts_as_a_send() {
        let mut v = view();
        let cupsd = Listener {
            root_daemon: true,
            ..Listener::default()
        };
        v.listeners.insert(631, cupsd);
        assert_eq!(
            decide(gov(1, TS_DOC_READ), dest("127.0.0.1", 631), &v),
            NetVerdict::RefuseP1 {
                forwarder: true,
                prompt: true
            }
        );
        assert_eq!(
            decide(gov(1, 0), dest("127.0.0.1", 631), &v),
            NetVerdict::Allow { connected: true }
        );
        // A root listener that is governed is a tree of its own, not a daemon.
        let governed_root = Listener {
            root_daemon: true,
            owner_tree: 7,
            ..Listener::default()
        };
        v.listeners.insert(632, governed_root);
        assert!(matches!(
            decide(gov(1, TS_DOC_READ), dest("127.0.0.1", 632), &v),
            NetVerdict::Relay { to: 7, .. }
        ));
    }

    /// `p1_loopback_and_unix_never_count` (the inet part).
    #[test]
    fn loopback_never_counts() {
        let v = view();
        for a in ["127.0.0.1", "127.9.9.9", "::1", "::ffff:127.0.0.1", "0.0.0.0"] {
            assert_eq!(
                decide(gov(1, TS_DOC_READ), dest(a, 8080), &v),
                NetVerdict::Allow { connected: false },
                "{a}"
            );
        }
    }

    /// `p1_loopback_to_ssh_dynamic_forward_prompts`.
    #[test]
    fn loopback_forwarder_counts_as_a_send() {
        let mut v = view();
        v.listeners.insert(
            1080,
            Listener {
                id_bits: ID_FWD,
                ..Listener::default()
            },
        );
        assert_eq!(
            decide(gov(1, TS_DOC_READ), dest("127.0.0.1", 1080), &v),
            NetVerdict::RefuseP1 {
                forwarder: true,
                prompt: true
            }
        );
        assert_eq!(
            decide(gov(1, 0), dest("127.0.0.1", 1080), &v),
            NetVerdict::Allow { connected: true }
        );
    }

    /// `p1_loopback_relay_to_other_governed_tree_prompts` (the relay part).
    #[test]
    fn loopback_relay_carries_the_document_flag() {
        let mut v = view();
        v.listeners.insert(
            9000,
            Listener {
                owner_tree: 2,
                ..Listener::default()
            },
        );
        assert_eq!(
            decide(gov(1, TS_DOC_READ), dest("127.0.0.1", 9000), &v),
            NetVerdict::Relay { to: 2, doc_read: true }
        );
        assert_eq!(
            decide(gov(1, 0), dest("127.0.0.1", 9000), &v),
            NetVerdict::Relay { to: 2, doc_read: false }
        );
        // Its own listener is not a relay.
        assert_eq!(
            decide(gov(2, TS_DOC_READ), dest("127.0.0.1", 9000), &v),
            NetVerdict::Allow { connected: false }
        );
    }

    /// `n_dns_rewrite_covers_tcp_and_udp` and `dns_proxy_port_squat_refused`.
    #[test]
    fn dns_goes_to_the_proxy_or_is_refused_when_squatted() {
        let mut v = view();
        for a in ["8.8.8.8", "127.0.0.53", "2001:4860:4860::8888", "::ffff:1.1.1.1"] {
            assert_eq!(
                decide(gov(1, TS_DOC_READ), dest(a, 53), &v),
                NetVerdict::RedirectDns,
                "{a}"
            );
        }
        // To the proxy itself: loopback, allowed, not rewritten.
        assert_eq!(
            decide(gov(1, TS_DOC_READ), dest("127.0.83.68", 53), &v),
            NetVerdict::Allow { connected: false }
        );
        v.squatted = true;
        assert_eq!(decide(gov(1, 0), dest("8.8.8.8", 53), &v), NetVerdict::RefuseDnsSquat);
        v.redirect = false;
        assert_eq!(
            decide(gov(1, 0), dest("8.8.8.8", 53), &v),
            NetVerdict::Allow { connected: true }
        );
        assert!(decide(gov(1, TS_DOC_READ), dest("8.8.8.8", 53), &v).prompts(), "S-9");
    }

    /// `n_ioc_address_refused_for_untrusted`.
    #[test]
    fn ioc_addresses_are_refused_before_p1() {
        let mut v = view();
        v.ioc.push("203.0.113.9".parse().unwrap());
        assert_eq!(decide(gov(1, 0), dest("203.0.113.9", 443), &v), NetVerdict::RefuseIoc);
        assert_eq!(
            decide(gov(1, TS_DOC_READ | TS_DOC_SEND_ALLOWED), dest("203.0.113.9", 443), &v),
            NetVerdict::RefuseIoc
        );
    }

    /// `n_stopping_tree_packets_dropped` (the decision part).
    #[test]
    fn stopping_trees_send_nothing() {
        let v = view();
        assert_eq!(
            decide(gov(1, TS_STOPPING), dest("127.0.0.1", 80), &v),
            NetVerdict::RefuseStopping
        );
        assert!(egress_drops(TS_STOPPING, false, false));
    }

    /// `p1_egress_backstop_drops_after_doc_read` (the decision part).
    #[test]
    fn egress_backstop() {
        assert!(egress_drops(TS_DOC_READ, true, false));
        assert!(egress_drops(TS_DOC_READ, false, true));
        assert!(!egress_drops(TS_DOC_READ, false, false), "loopback");
        assert!(!egress_drops(TS_DOC_READ | TS_DOC_SEND_ALLOWED, true, false));
        assert!(!egress_drops(0, true, false));
    }

    #[test]
    fn degraded_rows_follow_what_was_attached() {
        use crate::net::abi::{NCF_DNS_REDIRECT, NCF_T1_CREATE, NCF_T1_OPEN, NCF_T1_SEND, NCF_T1_UCONN};
        assert_eq!(NetStatus::unavailable(Tier::Off).degraded_rows(), 0);
        assert_eq!(
            NetStatus::unavailable(Tier::Tier1).degraded_rows(),
            D_NETPROG | D_DNS | D_SOCK | D_UCONN
        );
        let t1 = NetStatus {
            running: true,
            tier: Tier::Tier1,
            tgid_check: true,
            cfg_flags: NCF_DNS_REDIRECT | NCF_T1_CREATE | NCF_T1_SEND | NCF_T1_OPEN | NCF_T1_UCONN,
            missing: Vec::new(),
        };
        assert_eq!(t1.degraded_rows(), 0);
        let t2 = NetStatus {
            tier: Tier::Tier2,
            cfg_flags: NCF_DNS_REDIRECT,
            ..t1
        };
        assert_eq!(t2.degraded_rows(), D_SOCK | D_UCONN);
        let kc6 = NetStatus {
            tgid_check: false,
            missing: vec!["net_sockops"],
            cfg_flags: 0,
            ..t2
        };
        assert_eq!(kc6.degraded_rows(), D_P1 | D_NETPROG | D_DNS | D_SOCK | D_UCONN);
    }

    /// `p1_reverse_order_refuses_open` (the decision part).
    #[test]
    fn order_two() {
        assert!(order2_refuses(TS_NET_CONNECTED));
        assert!(!order2_refuses(TS_NET_CONNECTED | TS_DOC_SEND_ALLOWED));
        assert!(!order2_refuses(TS_DOC_READ));
    }
}
