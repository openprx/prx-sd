/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * prx-sd B0 network layer (batch B0-L7N): the kernel/userspace ABI of
 * net.bpf.c.
 *
 * Every struct here has a byte-exact mirror in `crates/realtime/src/net/abi.rs`
 * (sizes are checked by unit tests there). No implicit padding: map keys are
 * compared byte by byte.
 *
 * The network programs share the pinned B0-L2 maps (proc_trust, tree_state,
 * taint_cfg, fs_index, trusted_inode, wgen, wgen_state); their layouts come
 * from taint.h, which this header includes.
 *
 * Design reference: docs/plans/P000-B0-default-protection-design.md
 * (revision 6.1), sections 4.2 (egress control), 4.3 (P1), 4.4 (C2 and
 * exfiltration), 4.5 (document-derived data, relays), 1.11 (pinning).
 */

#ifndef __PRXSD_NET_H
#define __PRXSD_NET_H

#include "taint.h"

/* ── Document marks: value of doc_inode[obj_key] (design 4.3, 4.5) ────── */

#define DOC_DOC      (1u << 0) /* a document (X-7, S9) */
#define DOC_DERIVED  (1u << 1) /* written by a tree that had read a document */

/* ── Socket tag flags (sk_tag.flags) ─────────────────────────────────── */

#define SKT_USER_GOV   (1u << 0) /* user_tree names the governed process that last connected or sent */
#define SKT_OWNER_GOV  (1u << 1) /* owner_tree names the governed binder or listener */
#define SKT_LISTENER   (1u << 2) /* tagged at listen */
#define SKT_FWD_PEER   (1u << 3) /* connected to a forwarders listener: every send counts as non-loopback (4.2 1a) */
#define SKT_RELAY_PEER (1u << 4) /* connected to a listener of another governed tree (peer_tree) (4.5) */
#define SKT_PROMPTED   (1u << 5) /* the egress backstop raised its prompt for this socket */
#define SKT_REMOTE     (1u << 6) /* connected to, or accepted from, a non-loopback peer */

/* sk_tag.kind */
#define SKK_ORDINARY 0
#define SKK_SD_DNS   1 /* sd's DNS proxy socket, marked by the service through its descriptor */

/* ── Configuration flags (net_cfg.flags) ──────────────────────────────── */

#define NCF_IOC_FOR_ALL  (1u << 0) /* B2 switch: IOC addresses refused for every process (off in B0) */
#define NCF_DNS_REDIRECT (1u << 1) /* rewrite governed port-53 traffic to the proxy */
#define NCF_TGID_CHECK   (1u << 2) /* informational: the cgroup programs verify the tag's tgid (KC-6) */

/* ── Counter indices (net_counters) ───────────────────────────────────── */

#define NCNT_RING_DROPS      0
#define NCNT_CONNECT_REFUSED 1
#define NCNT_SEND_REFUSED    2
#define NCNT_EGRESS_DROPS    3
#define NCNT_DNS_REDIRECTS   4
#define NCNT_DNS_SQUAT       5
#define NCNT_IOC_REFUSED     6
#define NCNT_SOCK_REFUSED    7
#define NCNT_OPEN_REFUSED    8
#define NCNT_DOC_FULL        9  /* doc_inode had no room for a DOC_DERIVED mark */
#define NCNT_RELAYS          10
#define NCNT_TAG_RACE        11 /* a tag written by another process was read (fail closed) */
#define NCNT_MAX             12

/* ── Network ring event kinds (net_event.kind) ────────────────────────── */

#define NEV_CONNECT    1  /* P1 order 1: a connect refused (aux: NEVA_*) */
#define NEV_SEND       2  /* P1 order 1: a send refused */
#define NEV_EGRESS     3  /* the egress backstop dropped the first packet of a socket */
#define NEV_OPEN       4  /* P1 order 2: a document read-open refused (tier 1) */
#define NEV_ACCEPT     5  /* an inbound non-loopback connection accepted after a document read */
#define NEV_IOC        6  /* an IOC address refused */
#define NEV_SOCK       7  /* a socket family or type refused (tier 1) or its creator killed (tier 2) */
#define NEV_DNS_SQUAT  8  /* port-53 traffic refused: the listener at the proxy address is not sd's */
#define NEV_RELAY      9  /* a document read carried to another governed tree (aux: NEVA_*) */
#define NEV_STOPPING   10 /* a packet of a stopping tree dropped */

/* net_event.aux */
#define NEVA_FORWARDER  (1u << 0) /* the destination was a forwarders listener */
#define NEVA_UNIX       (1u << 1) /* through a Unix socket */
#define NEVA_LOOPBACK   (1u << 2) /* through a loopback inet socket */
#define NEVA_TREE_MISSING (1u << 3) /* tree_state was missing (read as TS_DOC_READ, M15) */
#define NEVA_KILLED     (1u << 4) /* tier 2: the creator was killed instead of refused */
#define NEVA_TAG_RACE   (1u << 5) /* decided on a tag of another process (fail closed) */

/* ── Structures ───────────────────────────────────────────────────────── */

/* Socket-local storage (BPF_MAP_TYPE_SK_STORAGE), design 4.2 and 4.5. */
struct sk_tag {
    __u64 user_tree;  /* tree of the governed process that last connected or sent; 0 when not governed */
    __u64 owner_tree; /* tree of the governed binder or listener; 0 when not governed */
    __u64 peer_tree;  /* SKT_RELAY_PEER: the governed tree that owns the peer listener */
    __u32 user_tgid;  /* the process that last wrote user_tree (KC-6 check) */
    __u32 flags;      /* SKT_* */
    __u32 id_bits;    /* identity bits (ID_*) of the binder or listener's executable */
    __u32 kind;       /* SKK_* */
};

/* The original destination of a redirected DNS socket (sk_dns, socket storage). */
struct dns_orig {
    __u8 addr[16];  /* IPv4 in the first 4 bytes (network order) when family is AF_INET */
    __u32 port;     /* network order in the low 16 bits, as bpf_sock_addr.user_port */
    __u32 family;   /* AF_INET or AF_INET6 */
};

/* Key of dns_client: the client end the proxy sees as the query's source. */
struct dns_client_key {
    __u32 proto; /* IPPROTO_UDP or IPPROTO_TCP */
    __u32 port;  /* client source port, host order */
};

struct dns_client_val {
    __u64 tree_id;
    __u32 tgid;
    __u32 pad;
};

/* Per-tree audit counters (design 4.2: per-tree byte counters). */
struct tree_net {
    __u64 bytes;
    __u64 packets;
    __u64 drops;
    __u64 refusals;
};

struct ioc4_key {
    __u32 prefixlen;
    __u32 addr; /* network order */
};

struct ioc6_key {
    __u32 prefixlen;
    __u8 addr[16];
};

struct net_cfg {
    __u32 generation; /* generation of the network programs that act (restart replacement) */
    __u32 flags;      /* NCF_* */
    __u32 proxy_ip4;  /* the DNS proxy address, network order (127.0.83.68) */
    __u32 proxy_port; /* network order in the low 16 bits */
};

struct net_event {
    __u64 ts_ns;
    __u64 tree_id;
    __u32 kind;       /* NEV_* */
    __u32 tgid;
    __u32 uid;
    __u32 tree_flags; /* TS_* when decided (TS_DOC_READ when missing, NEVA_TREE_MISSING) */
    __u32 family;     /* AF_* (0 for file events) */
    __u32 proto;      /* IPPROTO_* or socket type */
    __u32 port;       /* destination port, host order */
    __u32 aux;        /* NEVA_* */
    __u8 addr[16];    /* destination; IPv4 in the first 4 bytes */
    struct obj_key obj; /* NEV_OPEN: the document */
};

/* One record per socket the tag iterator tagged (start-up walk, transitions). */
struct net_walk_rec {
    __u32 tgid;
    __u32 fd;
    __u64 tree_id;
    __u32 family;
    __u32 flags; /* SKT_* after tagging */
};

#endif /* __PRXSD_NET_H */
