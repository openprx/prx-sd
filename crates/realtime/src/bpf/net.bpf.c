// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//
// prx-sd B0 network layer (batch B0-L7N).
//
// Design: docs/plans/P000-B0-default-protection-design.md, revision 6.1:
//   4.2  egress control: cgroup programs at the root cgroup keyed by the
//        taint state; non-inet socket families refused; loopback listeners
//        found with bpf_sk_lookup_* and classified by socket storage
//        (forwarders count as a send, other governed trees receive the
//        document flag); port-53 traffic of governed processes rewritten to
//        sd's socket-activated proxy after a check of the listener's mark;
//        IOC addresses refused; P1 at connect and send; sockets the tree did
//        not connect itself (held before a hijack, inherited across exec,
//        received, accepted) tagged at their first use and by a descriptor
//        walk; the egress backstop drops the packets of a tree after a
//        document read, and every packet of a stopping tree
//   4.3  TS_DOC_READ set synchronously by read-opens, reads through held
//        descriptors and readable mappings of doc_inode objects, and by a
//        governed rename or link of one; order 2 refused in tier 1
//   4.5  DOC_DERIVED marks on what a reading tree writes; cross-tree relays
//        over loopback inet and Unix sockets carry the document flag
//
// The programs share the pinned B0-L2 maps (proc_trust, tree_state,
// taint_cfg, fs_index, trusted_inode, wgen, wgen_state): the loader points
// those maps at the pinned objects of the running taint programs, so this
// unit never creates taint state of its own. Its own maps are pinned in the
// same directory.
//
// The connecting task's taint (KC-6). The cgroup programs do not read task
// storage: the tracing programs on security_socket_connect, _sendmsg and
// _create run in the same task immediately before the cgroup hook of the
// same system call, and copy the caller's taint into the socket's storage
// (sk_tag) or, for socket creation, into a per-thread relay. The cgroup
// programs read that tag, and with bpf_get_current_pid_tgid (KC-6) verify
// that the tag was written by the calling process; a tag written by another
// process (a socket shared across processes, used concurrently) is read as
// governed with a missing tree state, which fails closed.
//
// Every program returns at once for processes that are not governed, except
// for the bookkeeping that keeps a socket's tag current.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include "net.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define EPERM 1
#define SIGKILL 9
#define AF_UNIX 1
#define AF_INET 2
#define AF_INET6 10
#define AF_NETLINK 16
#define AF_ALG 38
#define SOCK_STREAM 1
#define SOCK_DGRAM 2
#define SOCK_RAW 3
#define SOCK_TYPE_MASK 0xf
#define IPPROTO_IP 0
#define IPPROTO_ICMP 1
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define IPPROTO_ICMPV6 58
#define IPPROTO_MPTCP 262
#define FMODE_READ 0x1
#define FMODE_WRITE 0x2
#define O_TRUNC 00001000
#define MAY_WRITE 0x2
#define MAY_READ 0x4
#define PROT_READ 0x1
#define PROT_WRITE 0x2
#define MAP_SHARED 0x01
#define MAP_SHARED_VALIDATE 0x03
#define MAP_TYPE 0x0f
#define S_IFMT 00170000
#define S_IFREG 0100000
#define S_IFSOCK 0140000
#define BTRFS_SUPER_MAGIC 0x9123683E
#define I_CTIME_QUERIED (1u << 31)
#define SCOPE_MAX_DEPTH 32
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86DD
#define DNS_PORT 53
#define PROMPT_GAP_NS 1000000000ULL

/* ── Load-time configuration ─────────────────────────────────────────── */

/* 1: proc_trust is task storage; 0: the fallback hash (as the taint programs). */
const volatile __u32 use_task_storage = 1;
const volatile __u32 btrfs_key_ok = 0;
/* The generation of this program set; it acts only while net_cfg.generation equals it. */
const volatile __u32 my_gen = 0;
/*
 * 1 when the cgroup programs may call bpf_get_current_pid_tgid (KC-6).
 *
 * 0 is the KC-6 fallback (degraded row D-P1 as this unit implements it,
 * restated): the cgroup programs then cannot tell which process uses a
 * socket. They decide on the socket's tag, which names the governed process
 * that last connected or sent on it, so a socket shared between a tree that
 * read a document and another process (another governed tree without a
 * document read, or a trusted process) can be raced: the cgroup decision
 * may use the other process's tag and allow the reading tree's connect or
 * send. That needs a second, cooperating process in another tree or a
 * trusted one; the tier 2 egress backstop has the same exposure, and
 * cgroup/sock_create is not loaded (it needs the same helper), so in tier 2
 * the creator of a refused inet socket is killed instead. The tier 1 send
 * refusal reads the caller from current and is not affected. The loader
 * reports the fallback as D-P1 (status bit 7) and sets no NCF_TGID_CHECK.
 */
const volatile __u32 tgid_check = 1;

/* ── Shared B0-L2 maps (reused from their pins by the loader) ────────── */

struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct proc_trust);
} proc_trust SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1); /* the pinned map's size is kept */
    __type(key, __u32);
    __type(value, struct proc_trust_fb);
} proc_trust_fb SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 262144);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, __u64);
    __type(value, struct tree_state);
} tree_state SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 2097152);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct obj_key);
    __type(value, struct trusted_val);
} trusted_inode SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct fs_entry);
} fs_index SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 262144);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct obj_key);
    __type(value, __u64);
} wgen SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct wgen_state);
} wgen_state SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct taint_cfg);
} taint_cfg SEC(".maps");

/* ── Maps of this unit (pinned) ──────────────────────────────────────── */

/* Documents by object (design 4.3, 4.5); mirrored in the LMDB table `doc`. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1048576);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct obj_key);
    __type(value, __u32);
} doc_inode SEC(".maps");

/*
 * Programs a user allowed to send what they read (design 4.3, M20), by
 * object and uid, with the identity allowed: filled by the service from the
 * stored answers and read at the exec of a tree's root, so the Allow is in
 * the tree before the program runs. An evicted entry falls back to the
 * service setting the flag after the exec.
 */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct send_allow_key);
    __type(value, struct send_allow_val);
} send_allow SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_SK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct sk_tag);
} sk_tag SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_SK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct dns_orig);
} sk_dns SEC(".maps");

/*
 * Which tree sent a query to the proxy (MF-3). A plain hash: an entry is
 * never evicted by other traffic; the service drops entries idle for a
 * minute. A query without an entry is decided by the proxy as governed with
 * a missing state (fail closed).
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, struct dns_client_key);
    __type(value, struct dns_client_val);
} dns_client SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 262144);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct ioc4_key);
    __type(value, __u32);
} ioc_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 262144);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct ioc6_key);
    __type(value, __u32);
} ioc_v6 SEC(".maps");

/* Per-tree audit counters. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, struct tree_net);
} tree_net SEC(".maps");

/* Last prompt event per tree (one event per second per tree; the agent keeps one prompt). */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, __u64);
} p1_seen SEC(".maps");

/*
 * security_socket_create to cgroup/sock_create relay, by thread id: the
 * caller's PT_* flags. A plain hash (S-2): an entry is never evicted; it is
 * deleted by cgroup/sock_create, and by the exit of __sock_create when the
 * creation failed before it. A full map kills the creator (fail closed).
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);
    __type(value, __u32);
} sock_gov SEC(".maps");

/*
 * The per-thread refusal decision (MF-2): the fentry programs, which may
 * read socket storage, decide; the tier 1 LSM and fmod_ret programs of the
 * same call only take the decision. An entry lives for one call.
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, struct t1_key);
    __type(value, __u32);
} t1_verdict SEC(".maps");

/* Loopback TCP connections of governed clients, for the accepting side (D-1). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, struct conn_key);
    __type(value, struct conn_val);
} conn_peer SEC(".maps");

/* The Unix sockets of local name resolvers (D-3), written by the service. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, struct sock_ino_key);
    __type(value, __u32);
} resolver_sock SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct net_cfg);
} net_cfg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, NCNT_MAX);
    __type(key, __u32);
    __type(value, __s64);
} net_counters SEC(".maps");

/* Prompt and refusal events (design 4.2 step 4; the agent channel of B0-L7 consumes them). */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} net_ring SEC(".maps");

/* ── CO-RE flavours (as taint.bpf.c) ─────────────────────────────────── */

struct inode___pre66 {
    struct timespec64 i_ctime;
} __attribute__((preserve_access_index));

struct inode___66 {
    struct timespec64 __i_ctime;
} __attribute__((preserve_access_index));

struct inode___611 {
    time64_t i_ctime_sec;
    u32 i_ctime_nsec;
} __attribute__((preserve_access_index));

struct btrfs_key___sd {
    __u64 objectid;
} __attribute__((preserve_access_index));

struct btrfs_root___sd {
    struct btrfs_key___sd root_key;
} __attribute__((preserve_access_index));

struct btrfs_inode___sd {
    struct btrfs_root___sd *root;
    struct inode vfs_inode;
} __attribute__((preserve_access_index));

/* ── Small helpers ───────────────────────────────────────────────────── */

static __always_inline void ncnt(__u32 idx)
{
    __s64 *c = bpf_map_lookup_elem(&net_counters, &idx);
    if (c)
        __sync_fetch_and_add(c, 1);
}

static __always_inline struct net_cfg *ncfg(void)
{
    __u32 zero = 0;
    struct net_cfg *c = bpf_map_lookup_elem(&net_cfg, &zero);
    if (!c || c->generation != my_gen)
        return NULL;
    return c;
}

/* Whether this generation is current and `bit` (NCF_*) is set. */
static __always_inline bool ncf(__u32 bit)
{
    struct net_cfg *c = ncfg();
    return c && (c->flags & bit);
}

static __always_inline struct taint_cfg *tcfg(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&taint_cfg, &zero);
}

static __always_inline bool cgroup_in_scope(struct cgroup *cg, __u64 scope)
{
    for (int i = 0; i < SCOPE_MAX_DEPTH; i++) {
        if (!cg)
            return false;
        if (BPF_CORE_READ(cg, kn, id) == scope)
            return true;
        cg = (struct cgroup *)BPF_CORE_READ(cg, self.parent);
    }
    return false;
}

/*
 * The tracing programs act for `t` only while this generation is current,
 * the taint programs are configured (a tier is set) and `t` is in the test
 * scope when one is set (design 1.10, audit M1).
 */
static __always_inline bool active_for(struct task_struct *t)
{
    if (!ncfg())
        return false;
    struct taint_cfg *c = tcfg();
    if (!c || c->tier == TIER_OFF)
        return false;
    if (!c->scope_cgroup)
        return true;
    return cgroup_in_scope(BPF_CORE_READ(t, cgroups, dfl_cgrp), c->scope_cgroup);
}

static __always_inline bool governed(__u32 flags)
{
    return (flags & PT_GOVERNED_MASK) != 0;
}

static __always_inline __u32 task_uid(struct task_struct *t)
{
    return BPF_CORE_READ(t, cred, uid.val);
}

static __always_inline __u32 task_euid(struct task_struct *t)
{
    return BPF_CORE_READ(t, cred, euid.val);
}

/* Read-only proc_trust lookup of the thread-group leader (design 1.4, R3-1). */
static __always_inline struct proc_trust *trust_of(struct task_struct *t)
{
    struct task_struct *l = t->group_leader;
    if (!l)
        return NULL;
    if (use_task_storage)
        return bpf_task_storage_get(&proc_trust, l, 0, 0);
    __u32 tid = BPF_CORE_READ(l, pid);
    struct proc_trust_fb *fb = bpf_map_lookup_elem(&proc_trust_fb, &tid);
    if (!fb || fb->start_boottime != BPF_CORE_READ(l, start_boottime))
        return NULL;
    return &fb->t;
}

/* The governed entry of `t`, or NULL. */
static __always_inline struct proc_trust *gov_of(struct task_struct *t)
{
    struct proc_trust *p = trust_of(t);
    if (!p || !governed(p->flags) || !p->tree_id)
        return NULL;
    return p;
}

/* Tree flags with the M15 default: a missing tree_state reads as TS_DOC_READ. */
static __always_inline __u32 tree_flags(__u64 tree, bool *missing)
{
    struct tree_state *ts = bpf_map_lookup_elem(&tree_state, &tree);
    if (!ts) {
        *missing = true;
        return TS_DOC_READ;
    }
    *missing = false;
    return ts->flags;
}

static __always_inline void tree_or(__u64 tree, __u32 bits)
{
    struct tree_state *ts = bpf_map_lookup_elem(&tree_state, &tree);
    if (ts && (ts->flags & bits) != bits)
        __sync_fetch_and_or(&ts->flags, bits);
}

/* P1 refuses: a document read (or a missing state) without a remembered Allow. */
static __always_inline bool p1_refuses(__u32 tflags)
{
    return (tflags & TS_DOC_READ) && !(tflags & TS_DOC_SEND_ALLOWED);
}

static __always_inline void tree_count(__u64 tree, __u64 bytes, bool drop, bool refusal)
{
    struct tree_net *n = bpf_map_lookup_elem(&tree_net, &tree);
    if (!n) {
        struct tree_net z = {};
        bpf_map_update_elem(&tree_net, &tree, &z, BPF_NOEXIST);
        n = bpf_map_lookup_elem(&tree_net, &tree);
        if (!n)
            return;
    }
    if (drop)
        __sync_fetch_and_add(&n->drops, 1);
    else if (refusal)
        __sync_fetch_and_add(&n->refusals, 1);
    else {
        __sync_fetch_and_add(&n->bytes, bytes);
        __sync_fetch_and_add(&n->packets, 1);
    }
}

/* At most one prompt-carrying event per tree and second; the agent keeps one prompt per program (4.3). */
static __always_inline bool prompt_due(__u64 tree)
{
    __u64 now = bpf_ktime_get_boot_ns();
    __u64 *last = bpf_map_lookup_elem(&p1_seen, &tree);
    if (last) {
        if (now - *last < PROMPT_GAP_NS)
            return false;
        *last = now;
        return true;
    }
    bpf_map_update_elem(&p1_seen, &tree, &now, BPF_ANY);
    return true;
}

struct ev_args {
    __u64 tree;
    __u32 kind;
    __u32 tflags;
    __u32 family;
    __u32 proto;
    __u32 port;
    __u32 aux;
    __u32 tgid;
    __u32 uid;
    __u32 addr[4];
};

static __always_inline void emit(struct ev_args *a, const struct obj_key *obj)
{
    struct net_event *e = bpf_ringbuf_reserve(&net_ring, sizeof(*e), 0);
    if (!e) {
        ncnt(NCNT_RING_DROPS);
        return;
    }
    e->ts_ns = bpf_ktime_get_boot_ns();
    e->tree_id = a->tree;
    e->kind = a->kind;
    e->tgid = a->tgid;
    /* Prompts and answers are routed by the tree's uid (M20, S-5), never the task's. */
    struct tree_state *ts = a->tree ? bpf_map_lookup_elem(&tree_state, &a->tree) : NULL;
    e->uid = ts ? ts->uid : a->uid;
    e->tree_flags = a->tflags;
    e->family = a->family;
    e->proto = a->proto;
    e->port = a->port;
    e->aux = a->aux;
    __builtin_memcpy(e->addr, a->addr, 16);
    if (obj) {
        e->obj = *obj;
    } else {
        e->obj.fs = 0;
        e->obj.generation = 0;
        e->obj.subvol = 0;
        e->obj.ino = 0;
    }
    bpf_ringbuf_submit(e, 0);
}

/*
 * Fail closed (S-1, S-2, S-6, MF-2): state a governed decision depends on
 * could not be stored, so the caller is killed before its system call
 * returns. Counted under `idx` and reported.
 */
static __always_inline void kill_closed(struct task_struct *cur, __u64 tree, __u32 idx)
{
    ncnt(idx);
    ncnt(NCNT_KILLED);
    bpf_send_signal(SIGKILL);
    struct ev_args a = {};
    a.tree = tree;
    a.kind = NEV_FAIL_CLOSED;
    a.aux = idx;
    a.tgid = BPF_CORE_READ(cur, tgid);
    a.uid = task_uid(cur);
    emit(&a, NULL);
}

/*
 * Records the refusal of the current call at `hook` for the tier 1 LSM or
 * fmod_ret program of the same call (MF-2); a full map kills the caller.
 */
static __always_inline void set_verdict(struct task_struct *cur, __u64 tree, __u32 hook)
{
    struct t1_key k = {.tid = (__u32)bpf_get_current_pid_tgid(), .hook = hook};
    __u32 v = EPERM;
    if (bpf_map_update_elem(&t1_verdict, &k, &v, BPF_ANY) != 0)
        kill_closed(cur, tree, NCNT_VERDICT_FAIL);
}

/* The tier 1 side: the decision of this call at `hook`, taken once. */
static __always_inline int take_verdict(__u32 hook)
{
    struct t1_key k = {.tid = (__u32)bpf_get_current_pid_tgid(), .hook = hook};
    __u32 *v = bpf_map_lookup_elem(&t1_verdict, &k);
    if (!v)
        return 0;
    bpf_map_delete_elem(&t1_verdict, &k);
    return -EPERM;
}

/* ── Object key and identity (as taint.bpf.c, read-only) ─────────────── */

static __always_inline __s64 inode_ctime_ns(struct inode *inode)
{
    __s64 sec = 0;
    __s64 nsec = 0;
    if (bpf_core_field_exists(struct inode___611, i_ctime_sec)) {
        struct inode___611 *i = (void *)inode;
        sec = BPF_CORE_READ(i, i_ctime_sec);
        nsec = BPF_CORE_READ(i, i_ctime_nsec) & ~I_CTIME_QUERIED;
    } else if (bpf_core_field_exists(struct inode___66, __i_ctime)) {
        struct inode___66 *i = (void *)inode;
        sec = BPF_CORE_READ(i, __i_ctime.tv_sec);
        nsec = BPF_CORE_READ(i, __i_ctime.tv_nsec);
    } else {
        struct inode___pre66 *i = (void *)inode;
        sec = BPF_CORE_READ(i, i_ctime.tv_sec);
        nsec = BPF_CORE_READ(i, i_ctime.tv_nsec);
    }
    return sec * 1000000000LL + nsec;
}

static __always_inline __u64 btrfs_subvol(struct inode *inode)
{
    if (!btrfs_key_ok)
        return 0;
    if (!bpf_core_type_exists(struct btrfs_inode___sd))
        return 0;
    __u64 off = bpf_core_field_offset(struct btrfs_inode___sd, vfs_inode);
    struct btrfs_inode___sd *bi = (void *)((char *)inode - off);
    return BPF_CORE_READ(bi, root, root_key.objectid);
}

static __always_inline bool obj_key_of(struct inode *inode, struct obj_key *k, __u32 *fs_flags)
{
    struct super_block *sb = BPF_CORE_READ(inode, i_sb);
    __u32 dev = BPF_CORE_READ(sb, s_dev);
    struct fs_entry *fe = bpf_map_lookup_elem(&fs_index, &dev);
    if (!fe)
        return false;
    __u32 flags = fe->flags;
    k->fs = fe->fs;
    k->ino = BPF_CORE_READ(inode, i_ino);
    k->generation = (flags & FS_HAS_GEN) ? BPF_CORE_READ(inode, i_generation) : 0;
    k->subvol = 0;
    if (BPF_CORE_READ(sb, s_magic) == BTRFS_SUPER_MAGIC)
        k->subvol = btrfs_subvol(inode);
    if (fs_flags)
        *fs_flags = flags;
    return true;
}

/*
 * The identity bits of the executable of `t` when it is a current trusted
 * identity (design 1.1, TR-7 G1), else 0: listeners are classified by the
 * identity of the process that binds or listens (1.12, 4.2 1a).
 */
static __always_inline __u32 exe_id_bits(struct task_struct *t)
{
    struct file *exe = BPF_CORE_READ(t, mm, exe_file);
    if (!exe)
        return 0;
    struct inode *inode = BPF_CORE_READ(exe, f_inode);
    if (!inode)
        return 0;
    if ((BPF_CORE_READ(inode, i_mode) & S_IFMT) != S_IFREG)
        return 0;
    struct obj_key k = {};
    __u32 fs_flags = 0;
    if (!obj_key_of(inode, &k, &fs_flags) || (fs_flags & FS_NOTRUST))
        return 0;
    if (BPF_CORE_READ(inode, i_writecount.counter) > 0)
        return 0;
    struct trusted_val *tv = bpf_map_lookup_elem(&trusted_inode, &k);
    if (!tv || tv->class == TC_UNTRUSTED)
        return 0;
    if (tv->ctime_ns != inode_ctime_ns(inode) || tv->size != (__u64)BPF_CORE_READ(inode, i_size))
        return 0;
    __u32 zero = 0;
    struct wgen_state *st = bpf_map_lookup_elem(&wgen_state, &zero);
    if (!st || tv->wgen < st->floor)
        return 0;
    __u64 *g = bpf_map_lookup_elem(&wgen, &k);
    if (tv->wgen != (g ? *g : 0))
        return 0;
    if (tv->class == TC_USER_ALLOWED && tv->uid != TRUST_ANY_UID && tv->uid != task_uid(t))
        return 0;
    return tv->id_bits;
}

/* ── Addresses ───────────────────────────────────────────────────────── */

static __always_inline bool v4_loopback(__u32 ip_net)
{
    __u32 ip = bpf_ntohl(ip_net);
    /* 127.0.0.0/8, and 0.0.0.0, which a connect reaches on this host */
    return (ip >> 24) == 127 || ip == 0;
}

static __always_inline bool v6_mapped(const __u32 *ip6)
{
    return ip6[0] == 0 && ip6[1] == 0 && ip6[2] == bpf_htonl(0xffff);
}

static __always_inline bool v6_loopback(const __u32 *ip6)
{
    if (v6_mapped(ip6))
        return v4_loopback(ip6[3]);
    /* ::1 and :: */
    return ip6[0] == 0 && ip6[1] == 0 && ip6[2] == 0 && (ip6[3] == 0 || ip6[3] == bpf_htonl(1));
}

/* The peer of a connected socket: true and `remote` set when it has one. */
static __always_inline bool sock_peer(struct sock *sk, bool *remote, __u32 *family, __u32 addr[4], __u32 *port)
{
    __u16 fam = BPF_CORE_READ(sk, __sk_common.skc_family);
    *family = fam;
    *port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    if (fam == AF_INET) {
        __u32 d = BPF_CORE_READ(sk, __sk_common.skc_daddr);
        if (!d)
            return false;
        addr[0] = d;
        addr[1] = 0;
        addr[2] = 0;
        addr[3] = 0;
        *remote = !v4_loopback(d);
        return true;
    }
    if (fam == AF_INET6) {
        __u32 d[4] = {};
        BPF_CORE_READ_INTO(&d, sk, __sk_common.skc_v6_daddr.in6_u.u6_addr32);
        if (!d[0] && !d[1] && !d[2] && !d[3])
            return false;
        addr[0] = d[0];
        addr[1] = d[1];
        addr[2] = d[2];
        addr[3] = d[3];
        *remote = !v6_loopback(d);
        return true;
    }
    return false;
}

/* ── Socket tags ─────────────────────────────────────────────────────── */

/*
 * Socket pointers handed to helpers are BTF pointers (MF-1): `sock->sk` is
 * read by direct dereference (the verifier tracks `struct socket::sk` as a
 * trusted-or-null pointer), never through BPF_CORE_READ, which yields a
 * scalar that bpf_sk_storage_get refuses.
 */
static __always_inline struct sock *sk_of(struct socket *sock)
{
    if (!sock)
        return NULL;
    return sock->sk;
}

/* The socket of a socket file (bpf_sock_from_file, MF-1). */
static __always_inline struct sock *file_sock(struct file *file)
{
    if (!file)
        return NULL;
    struct socket *sock = bpf_sock_from_file(file);
    if (!sock)
        return NULL;
    return sock->sk;
}

static __always_inline struct sk_tag *tag_get(struct sock *sk, bool create)
{
    if (!sk)
        return NULL;
    return bpf_sk_storage_get(&sk_tag, sk, 0, create ? BPF_SK_STORAGE_GET_F_CREATE : 0);
}

/*
 * Records the caller as the socket's current user (connect, send, receive,
 * accept). A governed caller creates the tag; a non-governed caller only
 * updates an existing one, so trusted sockets carry no storage.
 */
static __always_inline struct sk_tag *tag_user(struct sock *sk, struct task_struct *cur, struct proc_trust *p)
{
    struct sk_tag *tg = tag_get(sk, p != NULL);
    if (!tg)
        return NULL;
    tg->user_tgid = BPF_CORE_READ(cur, tgid);
    if (p) {
        tg->user_tree = p->tree_id;
        __sync_fetch_and_or(&tg->flags, SKT_USER_GOV);
    } else {
        tg->user_tree = 0;
        __sync_fetch_and_and(&tg->flags, ~SKT_USER_GOV);
    }
    return tg;
}

/*
 * Records the binder or listener of a socket (1.12, 4.2 1a): a governed
 * tree, a trusted identity with identity bits (forwarders, resolvers,
 * command servers, local-admin daemons), or a root daemon that is not
 * governed (SKT_ROOT_OWNER). `t` is the holder (current, or the task of the
 * descriptor walk).
 */
static __always_inline void tag_owner(struct sock *sk, struct task_struct *t, bool listener)
{
    struct proc_trust *p = gov_of(t);
    __u32 bits = p ? 0 : exe_id_bits(t);
    bool root = !p && task_euid(t) == 0;
    /* Ordinary trusted listeners without identity bits need no storage. */
    if (!p && !bits && !root) {
        struct sk_tag *old = tag_get(sk, false);
        if (!old)
            return;
        old->owner_tree = 0;
        old->id_bits = 0;
        __sync_fetch_and_and(&old->flags, ~(SKT_OWNER_GOV | SKT_ROOT_OWNER));
        return;
    }
    struct sk_tag *tg = tag_get(sk, true);
    if (!tg) {
        if (p)
            kill_closed(t, p->tree_id, NCNT_TAG_FAIL);
        return;
    }
    tg->id_bits = bits; /* a governed forwarder is a governed tree, not a shipped forwarder */
    if (p) {
        tg->owner_tree = p->tree_id;
        __sync_fetch_and_or(&tg->flags, SKT_OWNER_GOV);
        __sync_fetch_and_and(&tg->flags, ~SKT_ROOT_OWNER);
    } else {
        tg->owner_tree = 0;
        __sync_fetch_and_and(&tg->flags, ~SKT_OWNER_GOV);
        if (root)
            __sync_fetch_and_or(&tg->flags, SKT_ROOT_OWNER);
        else
            __sync_fetch_and_and(&tg->flags, ~SKT_ROOT_OWNER);
    }
    if (listener)
        __sync_fetch_and_or(&tg->flags, SKT_LISTENER);
}

/*
 * The governed user of a socket was recorded, or the caller dies (S-1): a
 * governed socket without its tag would pass the cgroup programs and the
 * egress backstop as not governed. Tier 1 sends are refused instead
 * (`t1_hook`, 0 for none).
 */
static __always_inline struct sk_tag *tag_user_closed(struct sock *sk, struct task_struct *cur, struct proc_trust *p,
                                                      __u32 t1_hook)
{
    struct sk_tag *tg = tag_user(sk, cur, p);
    if (tg || !p)
        return tg;
    if (t1_hook) {
        ncnt(NCNT_TAG_FAIL);
        set_verdict(cur, p->tree_id, t1_hook);
    } else {
        kill_closed(cur, p->tree_id, NCNT_TAG_FAIL);
    }
    return NULL;
}

/* Carries the document flag from `from` to the governed tree `to` (4.5). */
static __always_inline void relay_doc(__u64 from, __u64 to, struct task_struct *cur, __u32 aux)
{
    if (!to || to == from)
        return;
    bool missing = false;
    __u32 f = tree_flags(from, &missing);
    if (!(f & TS_DOC_READ))
        return;
    struct tree_state *ts = bpf_map_lookup_elem(&tree_state, &to);
    if (!ts || (ts->flags & TS_DOC_READ))
        return;
    __sync_fetch_and_or(&ts->flags, TS_DOC_READ);
    ncnt(NCNT_RELAYS);
    struct ev_args a = {};
    a.tree = to;
    a.kind = NEV_RELAY;
    a.tflags = f;
    a.aux = aux;
    a.tgid = BPF_CORE_READ(cur, tgid);
    a.uid = task_uid(cur);
    emit(&a, NULL);
}

/* ── Socket families (design 4.2, M16) ───────────────────────────────── */

/*
 * The family table: AF_INET and AF_INET6 stream (TCP, MPTCP) and datagram
 * (UDP) sockets, AF_UNIX, AF_NETLINK and AF_ALG. Raw inet sockets, ICMP
 * datagram sockets, AF_PACKET, AF_BLUETOOTH, AF_VSOCK, AF_CAN, AF_TIPC,
 * AF_RDS, AF_XDP and every other family are refused. Mirrored by
 * prx_sd_trust::decide (Access::SockCreate) and net::family.
 */
static __always_inline bool family_allowed(__u32 family, __u32 type, __u32 proto)
{
    __u32 t = type & SOCK_TYPE_MASK;
    switch (family) {
    case AF_UNIX:
    case AF_NETLINK:
    case AF_ALG:
        return true;
    case AF_INET:
    case AF_INET6:
        if (t == SOCK_STREAM)
            return proto == IPPROTO_IP || proto == IPPROTO_TCP || proto == IPPROTO_MPTCP;
        if (t == SOCK_DGRAM)
            return proto == IPPROTO_IP || proto == IPPROTO_UDP;
        return false;
    default:
        return false;
    }
}

static __always_inline void sock_event(struct task_struct *cur, struct proc_trust *p, __u32 family, __u32 type,
                                       __u32 proto, __u32 aux)
{
    ncnt(NCNT_SOCK_REFUSED);
    tree_count(p->tree_id, 0, false, true);
    struct ev_args a = {};
    a.tree = p->tree_id;
    a.kind = NEV_SOCK;
    a.family = family;
    a.proto = (type & 0xffff) | (proto << 16);
    a.aux = aux;
    a.tgid = BPF_CORE_READ(cur, tgid);
    a.uid = task_uid(cur);
    emit(&a, NULL);
}

/*
 * Both tiers. Inet families: records the governed caller for
 * cgroup/sock_create, which refuses raw and ICMP sockets (EPERM). Tier 2
 * has no in-kernel refusal before the socket exists, so the governed
 * creator of a socket outside the family table is also killed before the
 * call returns, for inet types and protocols as for the other families
 * (D-SOCK, S-2). In tier 1 the refusal program refuses every family.
 */
SEC("fentry/security_socket_create")
int BPF_PROG(net_socket_create, int family, int type, int protocol, int kern)
{
    if (kern)
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    __u32 tid = BPF_CORE_READ(cur, pid);
    if (!active_for(cur))
        return 0;
    struct proc_trust *p = gov_of(cur);
    bool inet = family == AF_INET || family == AF_INET6;
    if (!p || !inet || !ncf(NCF_SOCK_CREATE)) {
        /* cgroup/sock_create does not run for this creation: no relay. */
        bpf_map_delete_elem(&sock_gov, &tid);
    } else {
        __u32 flags = p->flags;
        if (bpf_map_update_elem(&sock_gov, &tid, &flags, BPF_ANY) != 0) {
            kill_closed(cur, p->tree_id, NCNT_SOCK_GOV_FULL);
            return 0;
        }
    }
    if (!p || family_allowed(family, type, protocol))
        return 0;
    if (ncf(NCF_T1_CREATE))
        return 0;
    sock_event(cur, p, family, type, protocol, NEVA_KILLED);
    ncnt(NCNT_KILLED);
    bpf_send_signal(SIGKILL);
    return 0;
}

/* The relay entry of a creation that failed before cgroup/sock_create ran (S-2). */
SEC("fexit/__sock_create")
int BPF_PROG(net_sock_create_exit, struct net *net, int family, int type, int protocol, struct socket **res, int kern,
             int ret)
{
    __u32 tid = (__u32)bpf_get_current_pid_tgid();
    bpf_map_delete_elem(&sock_gov, &tid);
    return 0;
}

static __always_inline int t1_socket_create(int family, int type, int protocol, int kern)
{
    if (kern)
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct proc_trust *p = gov_of(cur);
    if (!p)
        return 0;
    if (family_allowed(family, type, protocol))
        return 0;
    sock_event(cur, p, family, type, protocol, 0);
    return -EPERM;
}

SEC("lsm/socket_create")
int BPF_PROG(net_t1_socket_create_lsm, int family, int type, int protocol, int kern, int ret)
{
    if (ret)
        return ret;
    return t1_socket_create(family, type, protocol, kern);
}

SEC("fmod_ret/security_socket_create")
int BPF_PROG(net_t1_socket_create_fmod, int family, int type, int protocol, int kern, int ret)
{
    if (ret)
        return ret;
    return t1_socket_create(family, type, protocol, kern);
}

/* Both tiers, inet families only (the kernel runs this hook in inet_create and inet6_create). */
SEC("cgroup/sock_create")
int net_sock_create(struct bpf_sock *ctx)
{
    if (!ncfg())
        return 1;
    __u32 tid = (__u32)bpf_get_current_pid_tgid();
    __u32 *flags = bpf_map_lookup_elem(&sock_gov, &tid);
    if (!flags)
        return 1;
    bool gov = governed(*flags);
    bpf_map_delete_elem(&sock_gov, &tid);
    if (!gov)
        return 1;
    if (family_allowed(ctx->family, ctx->type, ctx->protocol))
        return 1;
    ncnt(NCNT_SOCK_REFUSED);
    return 0;
}

/*
 * Every socket a governed process creates carries its tree from the start
 * (S-11, D-1): owner_tree names the creator, so replies to an autobound or
 * unnamed socket (UDP, Unix datagram, socketpair) find the governed tree
 * behind it, and user_tree is set before the first use.
 */
SEC("fentry/security_socket_post_create")
int BPF_PROG(net_socket_post_create, struct socket *sock, int family, int type, int protocol, int kern)
{
    if (kern)
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct proc_trust *p = gov_of(cur);
    if (!p)
        return 0;
    if (family != AF_INET && family != AF_INET6 && family != AF_UNIX)
        return 0;
    struct sock *sk = sk_of(sock);
    if (!sk)
        return 0;
    struct sk_tag *tg = tag_get(sk, true);
    if (!tg) {
        kill_closed(cur, p->tree_id, NCNT_TAG_FAIL);
        return 0;
    }
    tg->owner_tree = p->tree_id;
    tg->user_tree = p->tree_id;
    tg->user_tgid = BPF_CORE_READ(cur, tgid);
    __sync_fetch_and_or(&tg->flags, SKT_OWNER_GOV | SKT_USER_GOV);
    return 0;
}

/* ── Tags kept current from the caller's taint (KC-6, R2-4) ──────────── */

SEC("fentry/security_socket_connect")
int BPF_PROG(net_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct sock *sk = sk_of(sock);
    if (!sk)
        return 0;
    __u16 fam = sk->__sk_common.skc_family;
    if (fam != AF_INET && fam != AF_INET6)
        return 0;
    tag_user_closed(sk, cur, gov_of(cur), 0);
    return 0;
}

static __always_inline void send_event(struct task_struct *cur, struct proc_trust *p, __u32 f, bool missing,
                                       struct sock *sk, __u32 family, __u32 port, __u32 addr[4], __u32 aux)
{
    if (!prompt_due(p->tree_id))
        return;
    struct ev_args a = {};
    a.tree = p->tree_id;
    a.kind = NEV_SEND;
    a.tflags = f;
    a.family = family;
    a.proto = BPF_CORE_READ(sk, sk_protocol);
    a.port = port;
    a.aux = (missing ? NEVA_TREE_MISSING : 0) | aux;
    a.tgid = BPF_CORE_READ(cur, tgid);
    a.uid = task_uid(cur);
    __builtin_memcpy(a.addr, addr, 16);
    emit(&a, NULL);
}

/*
 * A send. The tag follows the caller (held, inherited and received sockets
 * are tagged here at their first use, R2-4); a governed send on a connected
 * non-loopback socket sets TS_NET_CONNECTED; through a Unix or loopback
 * relay socket, the document flag goes to the peer tree (4.5, D-1).
 *
 * This program also takes the tier 1 decision for sends on connected
 * sockets (MF-2: the refusal programs may not read socket storage): a
 * stopping tree, or a document read without an Allow, on a socket connected
 * to a non-loopback peer, a shipped forwarder or a root daemon (inet or
 * Unix, D-2). The refusal program of the same call refuses. In tier 2 a
 * Unix forwarder send is not refused (D-UFWD); it raises the prompt.
 */
SEC("fentry/security_socket_sendmsg")
int BPF_PROG(net_socket_sendmsg, struct socket *sock, struct msghdr *msg, int size)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct sock *sk = sk_of(sock);
    if (!sk)
        return 0;
    __u16 fam = sk->__sk_common.skc_family;
    struct proc_trust *p = gov_of(cur);
    bool t1 = ncf(NCF_T1_SEND);
    if (fam == AF_UNIX) {
        if (!p)
            return 0;
        struct sk_tag *tg = tag_get(sk, false);
        if (!tg)
            return 0;
        if (tg->flags & SKT_RELAY_PEER)
            relay_doc(p->tree_id, tg->peer_tree, cur, NEVA_UNIX);
        if (tg->flags & SKT_FWD_PEER) {
            bool missing = false;
            __u32 f = tree_flags(p->tree_id, &missing);
            if (!(f & TS_STOPPING) && !p1_refuses(f)) {
                tree_or(p->tree_id, TS_NET_CONNECTED);
                return 0;
            }
            __u32 none[4] = {};
            ncnt(NCNT_SEND_REFUSED);
            tree_count(p->tree_id, 0, false, true);
            if (t1)
                set_verdict(cur, p->tree_id, T1H_SEND);
            send_event(cur, p, f, missing, sk, AF_UNIX, 0, none, NEVA_UNIX | NEVA_FORWARDER);
        }
        return 0;
    }
    if (fam != AF_INET && fam != AF_INET6)
        return 0;
    struct sk_tag *tg = tag_user_closed(sk, cur, p, t1 ? T1H_SEND : 0);
    if (!p || !tg)
        return 0;
    bool remote = false;
    __u32 family = 0, port = 0, addr[4] = {};
    if (!sock_peer(sk, &remote, &family, addr, &port))
        return 0; /* unconnected: cgroup/sendmsg decides with the destination */
    if (remote) {
        __sync_fetch_and_or(&tg->flags, SKT_REMOTE);
    } else if (tg->flags & SKT_RELAY_PEER) {
        relay_doc(p->tree_id, tg->peer_tree, cur, NEVA_LOOPBACK);
    }
    bool fwd = tg->flags & SKT_FWD_PEER;
    if (!remote && !fwd)
        return 0;
    bool missing = false;
    __u32 f = tree_flags(p->tree_id, &missing);
    if (!(f & TS_STOPPING) && !p1_refuses(f)) {
        if (!missing)
            tree_or(p->tree_id, TS_NET_CONNECTED);
        return 0;
    }
    if (!t1)
        return 0; /* tier 2: the egress backstop drops (both tiers) */
    ncnt(NCNT_SEND_REFUSED);
    tree_count(p->tree_id, 0, false, true);
    set_verdict(cur, p->tree_id, T1H_SEND);
    send_event(cur, p, f, missing, sk, family, port, addr, fwd ? NEVA_FORWARDER : 0);
    return 0;
}

SEC("fentry/security_socket_recvmsg")
int BPF_PROG(net_socket_recvmsg, struct socket *sock, struct msghdr *msg, int size, int flags)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct proc_trust *p = gov_of(cur);
    if (!p)
        return 0;
    struct sock *sk = sk_of(sock);
    if (!sk)
        return 0;
    __u16 fam = sk->__sk_common.skc_family;
    if (fam != AF_INET && fam != AF_INET6)
        return 0;
    bool remote = false;
    __u32 family = 0, port = 0, addr[4] = {};
    if (!sock_peer(sk, &remote, &family, addr, &port) || !remote)
        return 0;
    struct sk_tag *tg = tag_user_closed(sk, cur, p, 0);
    if (tg)
        __sync_fetch_and_or(&tg->flags, SKT_REMOTE);
    tree_or(p->tree_id, TS_NET_CONNECTED);
    return 0;
}

SEC("fentry/security_socket_bind")
int BPF_PROG(net_socket_bind, struct socket *sock, struct sockaddr *address, int addrlen)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct sock *sk = sk_of(sock);
    if (sk)
        tag_owner(sk, cur, false);
    return 0;
}

SEC("fentry/security_socket_listen")
int BPF_PROG(net_socket_listen, struct socket *sock, int backlog)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct sock *sk = sk_of(sock);
    if (sk)
        tag_owner(sk, cur, true);
    return 0;
}

/*
 * Accept (R2-4.3): the new socket is grafted onto the acceptor's socket
 * with its peer address known. A governed acceptor of a non-loopback peer
 * gets TS_NET_CONNECTED; after a document read without an Allow a prompt is
 * raised, and the egress backstop (both tiers) and the tier 1 send refusal
 * keep data from leaving through it.
 */
SEC("fentry/security_sock_graft")
int BPF_PROG(net_sock_graft, struct sock *sk, struct socket *parent)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct proc_trust *p = gov_of(cur);
    if (!p)
        return 0;
    __u16 fam = sk->__sk_common.skc_family;
    if (fam != AF_INET && fam != AF_INET6)
        return 0;
    struct sk_tag *tg = tag_user_closed(sk, cur, p, 0);
    bool remote = false;
    __u32 family = 0, port = 0, addr[4] = {};
    if (!sock_peer(sk, &remote, &family, addr, &port) || !remote)
        return 0;
    if (tg)
        __sync_fetch_and_or(&tg->flags, SKT_REMOTE);
    tree_or(p->tree_id, TS_NET_CONNECTED);
    bool missing = false;
    __u32 f = tree_flags(p->tree_id, &missing);
    if (!p1_refuses(f) || !prompt_due(p->tree_id))
        return 0;
    struct ev_args a = {};
    a.tree = p->tree_id;
    a.kind = NEV_ACCEPT;
    a.tflags = f;
    a.family = family;
    a.proto = BPF_CORE_READ(sk, sk_protocol);
    a.port = port;
    a.aux = missing ? NEVA_TREE_MISSING : 0;
    a.tgid = BPF_CORE_READ(cur, tgid);
    a.uid = task_uid(cur);
    __builtin_memcpy(a.addr, addr, 16);
    emit(&a, NULL);
    return 0;
}

/* A socket received over SCM_RIGHTS by a governed process (R2-4.2). */
SEC("fentry/security_file_receive")
int BPF_PROG(net_file_receive, struct file *file)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct proc_trust *p = gov_of(cur);
    if (!p)
        return 0;
    struct sock *sk = file_sock(file);
    if (!sk)
        return 0;
    __u16 fam = sk->__sk_common.skc_family;
    if (fam != AF_INET && fam != AF_INET6)
        return 0;
    struct sk_tag *tg = tag_user_closed(sk, cur, p, 0);
    bool remote = false;
    __u32 family = 0, port = 0, addr[4] = {};
    if (sock_peer(sk, &remote, &family, addr, &port) && remote) {
        if (tg)
            __sync_fetch_and_or(&tg->flags, SKT_REMOTE);
        tree_or(p->tree_id, TS_NET_CONNECTED);
    }
    return 0;
}

/* Whether the Unix listener `other` is bound at a resolver socket path (D-3). */
static __always_inline bool resolver_path(struct sock *other)
{
    struct unix_sock *u = (void *)other;
    struct inode *inode = BPF_CORE_READ(u, path.dentry, d_inode);
    if (!inode)
        return false;
    struct sock_ino_key k = {};
    k.dev = BPF_CORE_READ(inode, i_sb, s_dev);
    k.ino = BPF_CORE_READ(inode, i_ino);
    return bpf_map_lookup_elem(&resolver_sock, &k) != NULL;
}

/*
 * Unix stream connect:
 * - to a resolver's socket (by path or identity, D-3): a governed connect is
 *   refused in tier 1, so the C library falls back to DNS on port 53 and
 *   the proxy; tier 2 cannot refuse it (D-RESOLV), and counts it;
 * - to a shipped forwarder's listener (D-2): the client's socket counts as
 *   a send, for every caller (a process hijacked later, S-7); after a
 *   document read a governed connect is refused in tier 1;
 * - to a listener of another governed tree: a relay both ways (4.5).
 * The refusal itself is taken by the tier 1 program of the same call (MF-2).
 */
SEC("fentry/security_unix_stream_connect")
int BPF_PROG(net_unix_stream_connect, struct sock *sock, struct sock *other, struct sock *newsk)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct proc_trust *p = gov_of(cur);
    struct sk_tag *peer = tag_get(other, false);
    __u32 bits = peer ? peer->id_bits : 0;
    if (p && ((bits & ID_RESOLVER) || resolver_path(other))) {
        ncnt(NCNT_RESOLVER);
        tree_count(p->tree_id, 0, false, true);
        if (ncf(NCF_T1_UCONN))
            set_verdict(cur, p->tree_id, T1H_UCONN);
        if (prompt_due(p->tree_id)) {
            struct ev_args a = {};
            a.tree = p->tree_id;
            a.kind = NEV_RESOLVER;
            a.aux = NEVA_UNIX | NEVA_RESOLVER;
            a.tgid = BPF_CORE_READ(cur, tgid);
            a.uid = task_uid(cur);
            emit(&a, NULL);
        }
        return 0;
    }
    if (bits & ID_FWD) {
        struct sk_tag *mine = tag_get(sock, p != NULL);
        if (mine)
            __sync_fetch_and_or(&mine->flags, SKT_FWD_PEER);
        else if (p)
            kill_closed(cur, p->tree_id, NCNT_TAG_FAIL);
        if (!p)
            return 0;
        bool missing = false;
        __u32 f = tree_flags(p->tree_id, &missing);
        if (!(f & TS_STOPPING) && !p1_refuses(f))
            return 0;
        ncnt(NCNT_CONNECT_REFUSED);
        tree_count(p->tree_id, 0, false, true);
        if (ncf(NCF_T1_UCONN))
            set_verdict(cur, p->tree_id, T1H_UCONN);
        if (prompt_due(p->tree_id)) {
            struct ev_args a = {};
            a.tree = p->tree_id;
            a.kind = NEV_CONNECT;
            a.tflags = f;
            a.family = AF_UNIX;
            a.aux = NEVA_UNIX | NEVA_FORWARDER | (missing ? NEVA_TREE_MISSING : 0);
            a.tgid = BPF_CORE_READ(cur, tgid);
            a.uid = task_uid(cur);
            emit(&a, NULL);
        }
        return 0;
    }
    if (!peer || !(peer->flags & SKT_OWNER_GOV) || !peer->owner_tree)
        return 0;
    __u64 owner = peer->owner_tree;
    if (!p || owner == p->tree_id)
        return 0;
    struct sk_tag *mine = tag_get(sock, true);
    if (mine) {
        mine->peer_tree = owner;
        __sync_fetch_and_or(&mine->flags, SKT_RELAY_PEER);
    } else {
        kill_closed(cur, p->tree_id, NCNT_TAG_FAIL);
        return 0;
    }
    relay_doc(p->tree_id, owner, cur, NEVA_UNIX);
    /* The server's end relays back to the client's tree. */
    struct sk_tag *srv = tag_get(newsk, true);
    if (srv) {
        srv->peer_tree = p->tree_id;
        srv->owner_tree = owner;
        __sync_fetch_and_or(&srv->flags, SKT_RELAY_PEER | SKT_OWNER_GOV);
    } else {
        kill_closed(cur, p->tree_id, NCNT_TAG_FAIL);
    }
    return 0;
}

static __always_inline int t1_unix_connect(void)
{
    if (!ncfg())
        return 0;
    return take_verdict(T1H_UCONN);
}

SEC("lsm/unix_stream_connect")
int BPF_PROG(net_t1_unix_connect_lsm, struct sock *sock, struct sock *other, struct sock *newsk, int ret)
{
    /* Taken even when an earlier module refused: a verdict left behind would refuse a later call. */
    int v = t1_unix_connect();
    return ret ? ret : v;
}

SEC("fmod_ret/security_unix_stream_connect")
int BPF_PROG(net_t1_unix_connect_fmod, struct sock *sock, struct sock *other, struct sock *newsk, int ret)
{
    /* Taken even when an earlier module refused: a verdict left behind would refuse a later call. */
    int v = t1_unix_connect();
    return ret ? ret : v;
}

/*
 * Unix datagrams: to a socket of another governed tree, named or not (its
 * owner is the creating tree, S-11), the document flag goes to that tree.
 */
SEC("fentry/security_unix_may_send")
int BPF_PROG(net_unix_may_send, struct socket *sock, struct socket *other)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct proc_trust *p = gov_of(cur);
    if (!p)
        return 0;
    struct sk_tag *peer = tag_get(sk_of(other), false);
    if (peer && (peer->flags & SKT_OWNER_GOV))
        relay_doc(p->tree_id, peer->owner_tree, cur, NEVA_UNIX);
    return 0;
}

/*
 * Loopback TCP relays from server to client (D-1). The client's side is
 * recorded when its connection is established (it is always before the
 * server's, which waits for the client's ACK); the server's accepted socket
 * is marked when it is established, so data from a server tree that read a
 * document reaches a governed client tree with the flag, whoever accepts.
 */
static __always_inline bool sockops_key(struct bpf_sock *sk, struct conn_key *k, bool client_side)
{
    __u32 fam = sk->family;
    k->family = fam;
    __u32 lp = sk->src_port;
    __u32 rp = bpf_ntohs((__u16)sk->dst_port);
    __u32 l[4] = {}, r[4] = {};
    bool loop;
    if (fam == AF_INET) {
        l[0] = sk->src_ip4;
        r[0] = sk->dst_ip4;
        loop = v4_loopback(r[0]);
    } else if (fam == AF_INET6) {
        l[0] = sk->src_ip6[0];
        l[1] = sk->src_ip6[1];
        l[2] = sk->src_ip6[2];
        l[3] = sk->src_ip6[3];
        r[0] = sk->dst_ip6[0];
        r[1] = sk->dst_ip6[1];
        r[2] = sk->dst_ip6[2];
        r[3] = sk->dst_ip6[3];
        loop = v6_loopback(r);
    } else {
        return false;
    }
    if (!loop)
        return false;
    if (client_side) {
        __builtin_memcpy(k->client, l, 16);
        __builtin_memcpy(k->server, r, 16);
        k->client_port = lp;
        k->server_port = rp;
    } else {
        __builtin_memcpy(k->client, r, 16);
        __builtin_memcpy(k->server, l, 16);
        k->client_port = rp;
        k->server_port = lp;
    }
    return true;
}

SEC("sockops")
int net_sockops(struct bpf_sock_ops *skops)
{
    __u32 op = skops->op;
    if (op != BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB && op != BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB)
        return 1;
    if (!ncfg())
        return 1;
    struct bpf_sock *sk = skops->sk;
    if (!sk)
        return 1;
    struct conn_key k = {};
    if (op == BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB) {
        struct sk_tag *tg = bpf_sk_storage_get(&sk_tag, sk, 0, 0);
        if (!tg || !(tg->flags & SKT_USER_GOV) || !tg->user_tree)
            return 1;
        if (!sockops_key(sk, &k, true))
            return 1;
        struct conn_val v = {.tree_id = tg->user_tree, .ts_ns = bpf_ktime_get_boot_ns()};
        if (bpf_map_update_elem(&conn_peer, &k, &v, BPF_ANY) != 0) {
            /* No room: the client tree may receive a document from the server (fail closed). */
            ncnt(NCNT_RELAY_FULL);
            tree_or(tg->user_tree, TS_DOC_READ);
        }
        return 1;
    }
    if (!sockops_key(sk, &k, false))
        return 1;
    struct conn_val *v = bpf_map_lookup_elem(&conn_peer, &k);
    if (!v)
        return 1;
    __u64 client = v->tree_id;
    bpf_map_delete_elem(&conn_peer, &k);
    struct sk_tag *tg = bpf_sk_storage_get(&sk_tag, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
    if (!tg) {
        ncnt(NCNT_RELAY_FULL);
        tree_or(client, TS_DOC_READ);
        return 1;
    }
    tg->peer_tree = client;
    __sync_fetch_and_or(&tg->flags, SKT_RELAY_PEER);
    return 1;
}

/* ── The cgroup decision (design 4.2 steps 1 to 5) ───────────────────── */

struct dest {
    __u32 family;  /* AF_INET or AF_INET6 (the socket's family) */
    __u32 ip4;     /* IPv4 destination (also the v4 part of a mapped v6 one), network order */
    __u32 ip6[4];
    bool v4;       /* the destination is IPv4 (or IPv4-mapped) */
    __u32 port;    /* network order, low 16 bits */
};

/* The caller's tag, with the KC-6 check: NULL when not governed. */
static __always_inline struct sk_tag *caller_tag(struct bpf_sock *sk, bool *race)
{
    *race = false;
    struct sk_tag *tg = bpf_sk_storage_get(&sk_tag, sk, 0, 0);
    if (!tg || !(tg->flags & SKT_USER_GOV))
        return NULL;
    if (tgid_check) {
        __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
        if (tgid != tg->user_tgid) {
            *race = true;
            ncnt(NCNT_TAG_RACE);
        }
    }
    return tg;
}

/* The listener at a loopback destination and its tag (4.2 step 1a); 0 when none or untagged. */
static __always_inline __u32 loopback_listener(struct bpf_sock_addr *ctx, struct dest *d, __u64 *owner_tree,
                                               __u32 *lflags)
{
    struct bpf_sock_tuple tuple = {};
    struct bpf_sock *l = NULL;
    *owner_tree = 0;
    *lflags = 0;
    if (d->v4) {
        tuple.ipv4.daddr = d->ip4;
        tuple.ipv4.dport = (__be16)d->port;
        if (ctx->type == SOCK_STREAM)
            l = bpf_sk_lookup_tcp(ctx, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
        else
            l = bpf_sk_lookup_udp(ctx, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
    } else {
        tuple.ipv6.daddr[0] = d->ip6[0];
        tuple.ipv6.daddr[1] = d->ip6[1];
        tuple.ipv6.daddr[2] = d->ip6[2];
        tuple.ipv6.daddr[3] = d->ip6[3];
        tuple.ipv6.dport = (__be16)d->port;
        if (ctx->type == SOCK_STREAM)
            l = bpf_sk_lookup_tcp(ctx, &tuple, sizeof(tuple.ipv6), BPF_F_CURRENT_NETNS, 0);
        else
            l = bpf_sk_lookup_udp(ctx, &tuple, sizeof(tuple.ipv6), BPF_F_CURRENT_NETNS, 0);
    }
    if (!l)
        return 0;
    __u32 bits = 0;
    struct sk_tag *lt = bpf_sk_storage_get(&sk_tag, l, 0, 0);
    if (lt) {
        bits = lt->id_bits;
        /* A UDP socket is never listened on: its governed user stands for the owner (D-1). */
        if (lt->flags & SKT_OWNER_GOV)
            *owner_tree = lt->owner_tree;
        else if (lt->flags & SKT_USER_GOV)
            *owner_tree = lt->user_tree;
        *lflags = lt->flags;
    }
    bpf_sk_release(l);
    return bits;
}

/* The listener at the proxy address carries sd's mark (4.2 step 2, M16). */
static __always_inline bool proxy_is_sd(struct bpf_sock_addr *ctx, struct net_cfg *c)
{
    struct bpf_sock_tuple tuple = {};
    tuple.ipv4.daddr = c->proxy_ip4;
    tuple.ipv4.dport = (__be16)c->proxy_port;
    struct bpf_sock *l;
    if (ctx->type == SOCK_STREAM)
        l = bpf_sk_lookup_tcp(ctx, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
    else
        l = bpf_sk_lookup_udp(ctx, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
    if (!l)
        return false;
    bool ok = false;
    struct sk_tag *lt = bpf_sk_storage_get(&sk_tag, l, 0, 0);
    if (lt && lt->kind == SKK_SD_DNS)
        ok = true;
    bpf_sk_release(l);
    return ok;
}

static __always_inline bool ioc_hit(struct dest *d)
{
    if (d->v4) {
        struct ioc4_key k = {.prefixlen = 32, .addr = d->ip4};
        return bpf_map_lookup_elem(&ioc_v4, &k) != NULL;
    }
    struct ioc6_key k = {.prefixlen = 128};
    __builtin_memcpy(k.addr, d->ip6, 16);
    return bpf_map_lookup_elem(&ioc_v6, &k) != NULL;
}

static __always_inline void dest_event(struct bpf_sock_addr *ctx, struct dest *d, __u64 tree, __u32 kind,
                                       __u32 tflags, __u32 aux)
{
    struct ev_args a = {};
    __u64 pt = bpf_get_current_pid_tgid();
    a.tree = tree;
    a.kind = kind;
    a.tflags = tflags;
    a.family = d->v4 ? AF_INET : AF_INET6;
    a.proto = ctx->protocol;
    a.port = bpf_ntohs((__u16)d->port);
    a.aux = aux;
    a.tgid = tgid_check ? (__u32)(pt >> 32) : 0;
    a.uid = (__u32)bpf_get_current_uid_gid();
    if (d->v4) {
        a.addr[0] = d->ip4;
    } else {
        a.addr[0] = d->ip6[0];
        a.addr[1] = d->ip6[1];
        a.addr[2] = d->ip6[2];
        a.addr[3] = d->ip6[3];
    }
    emit(&a, NULL);
}

/* Rewrites the destination to the proxy and keeps the original for recvmsg (4.2 step 2). */
static __always_inline void dns_rewrite(struct bpf_sock_addr *ctx, struct dest *d, struct net_cfg *c)
{
    struct dns_orig *o = bpf_sk_storage_get(&sk_dns, ctx->sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
    if (o) {
        o->family = d->family;
        o->port = d->port;
        if (d->family == AF_INET) {
            __builtin_memcpy(o->addr, &d->ip4, 4);
        } else {
            __builtin_memcpy(o->addr, d->ip6, 16);
        }
    }
    if (d->family == AF_INET) {
        ctx->user_ip4 = c->proxy_ip4;
    } else {
        /* IPv4-mapped: a dual-stack socket reaches the IPv4 proxy; a v6-only one fails (closed). */
        ctx->user_ip6[0] = 0;
        ctx->user_ip6[1] = 0;
        ctx->user_ip6[2] = bpf_htonl(0xffff);
        ctx->user_ip6[3] = c->proxy_ip4;
    }
    ctx->user_port = c->proxy_port;
    ncnt(NCNT_DNS_REDIRECTS);
}

/*
 * A loopback listener whose use counts as a send (4.2 1a): a shipped
 * forwarder, or a root daemon that is not governed (its data leaves on the
 * caller's behalf; a trusted daemon has no tree to carry the flag to).
 */
static __always_inline bool counts_as_send(__u32 bits, __u32 lflags)
{
    return (bits & ID_FWD) || ((lflags & SKT_ROOT_OWNER) && !(lflags & SKT_OWNER_GOV));
}

/*
 * A refusal of the decision: counted, and (not for a raced tag, S-4) a
 * prompt-carrying event at most once a second per tree.
 */
static __always_inline int refuse(struct bpf_sock_addr *ctx, struct dest *d, __u64 tree, __u32 cnt, __u32 kind,
                                  __u32 tflags, __u32 aux, bool race)
{
    ncnt(cnt);
    tree_count(tree, 0, false, true);
    if (!race && prompt_due(tree))
        dest_event(ctx, d, tree, kind, tflags, aux);
    return 0;
}

/*
 * A caller that is not governed, to a loopback forwarder or root daemon:
 * its socket is marked, so its sends count once the process is governed
 * later (a hijack, S-7). Port 53 is the proxy's business.
 */
static __always_inline void mark_ungoverned_peer(struct bpf_sock_addr *ctx, struct dest *d)
{
    __u64 owner = 0;
    __u32 lflags = 0;
    __u32 bits = loopback_listener(ctx, d, &owner, &lflags);
    if (!counts_as_send(bits, lflags))
        return;
    struct sk_tag *tg = bpf_sk_storage_get(&sk_tag, ctx->sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
    if (tg)
        __sync_fetch_and_or(&tg->flags, SKT_FWD_PEER);
}

/*
 * The decision for one connect or unconnected send (`send`): 1 allow,
 * 0 refuse (EPERM). Governed callers only; for the others only the B2
 * switch ioc_for_all acts, and loopback forwarders are marked (S-7).
 */
static __always_inline int decide(struct bpf_sock_addr *ctx, struct dest *d, bool send)
{
    struct net_cfg *c = ncfg();
    if (!c)
        return 1;
    bool loopback = d->v4 ? v4_loopback(d->ip4) : v6_loopback(d->ip6);
    __u32 port = bpf_ntohs((__u16)d->port);
    bool race = false;
    struct sk_tag *tg = caller_tag(ctx->sk, &race);
    if (!tg) {
        if ((c->flags & NCF_IOC_FOR_ALL) && ioc_hit(d)) {
            ncnt(NCNT_IOC_REFUSED);
            return 0;
        }
        if (loopback && port != DNS_PORT)
            mark_ungoverned_peer(ctx, d);
        return 1;
    }
    __u64 tree = tg->user_tree;
    bool missing = false;
    __u32 tflags = race ? TS_DOC_READ : tree_flags(tree, &missing);
    __u32 miss = (missing ? NEVA_TREE_MISSING : 0) | (race ? NEVA_TAG_RACE : 0);
    __u32 refuse_kind = send ? NEV_SEND : NEV_CONNECT;
    __u32 refuse_cnt = send ? NCNT_SEND_REFUSED : NCNT_CONNECT_REFUSED;
    if (tflags & TS_STOPPING) {
        tree_count(tree, 0, false, true);
        return 0;
    }

    /* 2. DNS (UDP or TCP) to anything but the proxy goes to the proxy. */
    if (port == DNS_PORT && !(d->v4 && d->ip4 == c->proxy_ip4)) {
        if (c->flags & NCF_DNS_REDIRECT) {
            if (!proxy_is_sd(ctx, c)) {
                ncnt(NCNT_DNS_SQUAT);
                tree_count(tree, 0, false, true);
                if (!race && prompt_due(tree))
                    dest_event(ctx, d, tree, NEV_DNS_SQUAT, tflags, miss);
                return 0;
            }
            dns_rewrite(ctx, d, c);
            return 1; /* DNS is decided by the proxy and is not a connection for P1 */
        }
        /* No proxy (D-DNS): after a document read a query is a send, to loopback as well (S-9). */
        if (p1_refuses(tflags))
            return refuse(ctx, d, tree, refuse_cnt, refuse_kind, tflags, miss, race);
    }

    if (loopback) {
        /* 1a. The listener decides. */
        __u64 owner = 0;
        __u32 lflags = 0;
        __u32 bits = loopback_listener(ctx, d, &owner, &lflags);
        if ((bits & ID_RESOLVER) && port != DNS_PORT)
            /* A resolver reached around the proxy (D-3). */
            return refuse(ctx, d, tree, NCNT_RESOLVER, NEV_RESOLVER, tflags, miss | NEVA_RESOLVER | NEVA_LOOPBACK,
                          race);
        if (bits & (ID_CMDSRV | ID_LOCALADMIN))
            /* A privileged control listener (a command server, a local-admin daemon). */
            return refuse(ctx, d, tree, NCNT_LOCAL_ADMIN, NEV_LOCAL_ADMIN, tflags, miss | NEVA_LOOPBACK, race);
        if (counts_as_send(bits, lflags)) {
            /* A forwarder or a root daemon counts as a non-loopback send (Lead decision 4). */
            __u32 aux = miss | ((bits & ID_FWD) ? NEVA_FORWARDER : NEVA_ROOT_DAEMON);
            __sync_fetch_and_or(&tg->flags, SKT_FWD_PEER);
            if (p1_refuses(tflags))
                return refuse(ctx, d, tree, refuse_cnt, refuse_kind, tflags, aux, race);
            if (!missing)
                tree_or(tree, TS_NET_CONNECTED);
            return 1;
        }
        if (owner && owner != tree && !race) {
            tg->peer_tree = owner;
            __sync_fetch_and_or(&tg->flags, SKT_RELAY_PEER);
            if ((tflags & TS_DOC_READ) && !missing) {
                struct tree_state *ots = bpf_map_lookup_elem(&tree_state, &owner);
                if (ots && !(ots->flags & TS_DOC_READ)) {
                    __sync_fetch_and_or(&ots->flags, TS_DOC_READ);
                    ncnt(NCNT_RELAYS);
                    dest_event(ctx, d, owner, NEV_RELAY, tflags, NEVA_LOOPBACK);
                }
            }
        }
        return 1; /* loopback never counts */
    }

    /* 3. IOC addresses. */
    if (ioc_hit(d)) {
        ncnt(NCNT_IOC_REFUSED);
        tree_count(tree, 0, false, true);
        if (!race)
            dest_event(ctx, d, tree, NEV_IOC, tflags, miss);
        return 0;
    }

    /* 4. P1. */
    if (p1_refuses(tflags))
        return refuse(ctx, d, tree, refuse_cnt, refuse_kind, tflags, miss, race);

    /* 5. Allow. */
    __sync_fetch_and_or(&tg->flags, SKT_REMOTE);
    if (!missing)
        tree_or(tree, TS_NET_CONNECTED);
    return 1;
}

static __always_inline void dest4(struct bpf_sock_addr *ctx, struct dest *d)
{
    d->family = AF_INET;
    d->v4 = true;
    d->ip4 = ctx->user_ip4;
    d->port = ctx->user_port;
}

static __always_inline void dest6(struct bpf_sock_addr *ctx, struct dest *d)
{
    d->family = AF_INET6;
    d->ip6[0] = ctx->user_ip6[0];
    d->ip6[1] = ctx->user_ip6[1];
    d->ip6[2] = ctx->user_ip6[2];
    d->ip6[3] = ctx->user_ip6[3];
    d->v4 = v6_mapped(d->ip6);
    d->ip4 = d->ip6[3];
    d->port = ctx->user_port;
}

SEC("cgroup/connect4")
int net_connect4(struct bpf_sock_addr *ctx)
{
    struct dest d = {};
    dest4(ctx, &d);
    return decide(ctx, &d, false);
}

SEC("cgroup/connect6")
int net_connect6(struct bpf_sock_addr *ctx)
{
    struct dest d = {};
    dest6(ctx, &d);
    return decide(ctx, &d, false);
}

SEC("cgroup/sendmsg4")
int net_sendmsg4(struct bpf_sock_addr *ctx)
{
    struct dest d = {};
    dest4(ctx, &d);
    return decide(ctx, &d, true);
}

SEC("cgroup/sendmsg6")
int net_sendmsg6(struct bpf_sock_addr *ctx)
{
    struct dest d = {};
    dest6(ctx, &d);
    return decide(ctx, &d, true);
}

/* The reply of the proxy carries the original resolver's address (4.2 step 2). */
SEC("cgroup/recvmsg4")
int net_recvmsg4(struct bpf_sock_addr *ctx)
{
    struct net_cfg *c = ncfg();
    if (!c || ctx->user_ip4 != c->proxy_ip4 || ctx->user_port != c->proxy_port)
        return 1;
    struct dns_orig *o = bpf_sk_storage_get(&sk_dns, ctx->sk, 0, 0);
    if (!o || o->family != AF_INET)
        return 1;
    __u32 a = 0;
    __builtin_memcpy(&a, o->addr, 4);
    ctx->user_ip4 = a;
    ctx->user_port = o->port;
    return 1;
}

SEC("cgroup/recvmsg6")
int net_recvmsg6(struct bpf_sock_addr *ctx)
{
    struct net_cfg *c = ncfg();
    if (!c || ctx->user_port != c->proxy_port)
        return 1;
    __u32 ip6[4] = {ctx->user_ip6[0], ctx->user_ip6[1], ctx->user_ip6[2], ctx->user_ip6[3]};
    if (!v6_mapped(ip6) || ip6[3] != c->proxy_ip4)
        return 1;
    struct dns_orig *o = bpf_sk_storage_get(&sk_dns, ctx->sk, 0, 0);
    if (!o || o->family != AF_INET6)
        return 1;
    __u32 a[4] = {};
    __builtin_memcpy(a, o->addr, 16);
    ctx->user_ip6[0] = a[0];
    ctx->user_ip6[1] = a[1];
    ctx->user_ip6[2] = a[2];
    ctx->user_ip6[3] = a[3];
    ctx->user_port = o->port;
    return 1;
}

/* ── Tier 1: sends on sockets connected before the document read ─────── */

/* The decision net_socket_sendmsg took for this call (MF-2: this program may not read socket storage). */
static __always_inline int t1_socket_sendmsg(struct socket *sock)
{
    if (!ncfg())
        return 0;
    return take_verdict(T1H_SEND);
}

SEC("lsm/socket_sendmsg")
int BPF_PROG(net_t1_socket_sendmsg_lsm, struct socket *sock, struct msghdr *msg, int size, int ret)
{
    /* Taken even when an earlier module refused: a verdict left behind would refuse a later call. */
    int v = t1_socket_sendmsg(sock);
    return ret ? ret : v;
}

SEC("fmod_ret/security_socket_sendmsg")
int BPF_PROG(net_t1_socket_sendmsg_fmod, struct socket *sock, struct msghdr *msg, int size, int ret)
{
    /* Taken even when an earlier module refused: a verdict left behind would refuse a later call. */
    int v = t1_socket_sendmsg(sock);
    return ret ? ret : v;
}

/* ── Egress backstop, both tiers (R2-4.4) ────────────────────────────── */

/*
 * The destination of a packet from its IP header (cgroup skb data starts at
 * the network header), and for IPv4 its source address (`saddr`).
 */
static __always_inline bool pkt_dest(struct __sk_buff *skb, bool *loopback, __u32 addr[4], bool *v4, __u32 *saddr)
{
    if (skb->protocol == bpf_htons(ETH_P_IP)) {
        struct iphdr ih = {};
        if (bpf_skb_load_bytes(skb, 0, &ih, sizeof(ih)))
            return false;
        addr[0] = ih.daddr;
        *saddr = ih.saddr;
        *v4 = true;
        *loopback = v4_loopback(ih.daddr);
        return true;
    }
    if (skb->protocol == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr ih = {};
        if (bpf_skb_load_bytes(skb, 0, &ih, sizeof(ih)))
            return false;
        __u32 d[4] = {};
        __builtin_memcpy(d, &ih.daddr, 16);
        addr[0] = d[0];
        addr[1] = d[1];
        addr[2] = d[2];
        addr[3] = d[3];
        *v4 = false;
        *loopback = v6_loopback(d);
        return true;
    }
    return false;
}

/*
 * Reads the tree from the socket's tag, not from current, so it is right in
 * softirq context (retransmissions, ACK-clocked sends). Drops every packet
 * of a stopping tree, and the non-loopback packets (and those to a
 * forwarders listener) of a tree with TS_DOC_READ and no Allow; the first
 * drop on a socket raises the prompt, and an Allow lets retransmission
 * resume. Also records which tree sent a query to the DNS proxy.
 */
SEC("cgroup_skb/egress")
int net_egress(struct __sk_buff *skb)
{
    struct net_cfg *c = ncfg();
    if (!c)
        return 1;
    struct bpf_sock *bs = skb->sk;
    if (!bs)
        return 1;
    bs = bpf_sk_fullsock(bs);
    if (!bs)
        return 1;
    struct sk_tag *tg = bpf_sk_storage_get(&sk_tag, bs, 0, 0);
    if (!tg || !(tg->flags & SKT_USER_GOV) || !tg->user_tree)
        return 1;
    __u64 tree = tg->user_tree;
    bool missing = false;
    __u32 f = tree_flags(tree, &missing);
    bool loopback = false, v4 = false;
    __u32 addr[4] = {};
    __u32 saddr = 0;
    if (!pkt_dest(skb, &loopback, addr, &v4, &saddr))
        return 1;
    if (f & TS_STOPPING) {
        tree_count(tree, 0, true, false);
        ncnt(NCNT_EGRESS_DROPS);
        if (!(tg->flags & SKT_PROMPTED)) {
            __sync_fetch_and_or(&tg->flags, SKT_PROMPTED);
            struct ev_args a = {};
            a.tree = tree;
            a.kind = NEV_STOPPING;
            a.tflags = f;
            a.family = v4 ? AF_INET : AF_INET6;
            a.tgid = tg->user_tgid;
            __builtin_memcpy(a.addr, addr, 16);
            emit(&a, NULL);
        }
        return 0;
    }
    /*
     * Which tree asked the proxy: the proxy reads it by the query's source
     * address and port (MF-3). A full table leaves the query without an
     * entry, which the proxy decides as governed with a missing state.
     */
    if (loopback && v4 && addr[0] == c->proxy_ip4) {
        struct dns_client_key k = {.proto = bs->protocol, .addr = saddr, .port = bs->src_port};
        struct dns_client_val v = {.tree_id = tree, .tgid = tg->user_tgid, .ts_ns = bpf_ktime_get_boot_ns()};
        bpf_map_update_elem(&dns_client, &k, &v, BPF_ANY);
        return 1;
    }
    bool counts = !loopback || (tg->flags & SKT_FWD_PEER);
    if (!counts)
        return 1;
    if (p1_refuses(f)) {
        tree_count(tree, 0, true, false);
        ncnt(NCNT_EGRESS_DROPS);
        if (!(tg->flags & SKT_PROMPTED)) {
            __sync_fetch_and_or(&tg->flags, SKT_PROMPTED);
            struct ev_args a = {};
            a.tree = tree;
            a.kind = NEV_EGRESS;
            a.tflags = f;
            a.family = v4 ? AF_INET : AF_INET6;
            a.proto = bs->protocol;
            a.port = bpf_ntohs(bs->dst_port);
            a.aux = (missing ? NEVA_TREE_MISSING : 0) | ((tg->flags & SKT_FWD_PEER) ? NEVA_FORWARDER : 0);
            a.tgid = tg->user_tgid;
            __builtin_memcpy(a.addr, addr, 16);
            emit(&a, NULL);
        }
        return 0;
    }
    tree_count(tree, skb->len, false, false);
    return 1;
}

/* ── Documents (design 4.3, 4.5) ─────────────────────────────────────── */

/* The doc_inode mark of `inode`, and its key. */
static __always_inline __u32 doc_mark(struct inode *inode, struct obj_key *k)
{
    if (!inode || !obj_key_of(inode, k, NULL))
        return 0;
    __u32 *m = bpf_map_lookup_elem(&doc_inode, k);
    return m ? *m : 0;
}

/* TS_DOC_READ on the reader's tree, synchronously (4.3). */
static __always_inline void doc_read(struct proc_trust *p)
{
    tree_or(p->tree_id, TS_DOC_READ);
}

/*
 * A governed write by a tree that read a document marks the object
 * DOC_DERIVED (4.5). False when the mark was needed and could not be stored
 * (S-6): the caller then fails closed.
 */
static __always_inline bool doc_derive(struct proc_trust *p, struct inode *inode)
{
    bool missing = false;
    __u32 f = tree_flags(p->tree_id, &missing);
    if (!(f & TS_DOC_READ))
        return true;
    struct obj_key k = {};
    if (!inode || !obj_key_of(inode, &k, NULL))
        return true;
    __u32 *m = bpf_map_lookup_elem(&doc_inode, &k);
    if (m) {
        if (!(*m & DOC_DERIVED))
            __sync_fetch_and_or(m, DOC_DERIVED);
        return true;
    }
    __u32 v = DOC_DERIVED;
    if (bpf_map_update_elem(&doc_inode, &k, &v, BPF_NOEXIST) != 0) {
        m = bpf_map_lookup_elem(&doc_inode, &k);
        if (!m)
            return false;
        __sync_fetch_and_or(m, DOC_DERIVED);
    }
    return true;
}

/*
 * Order 2 in tier 1: the refusal program decides a read-open of a document
 * by a tree with TS_NET_CONNECTED and no Allow, and the flag is not set for
 * an open it refuses.
 */
static __always_inline bool order2_refused(__u32 f)
{
    return ncf(NCF_T1_OPEN) && (f & TS_NET_CONNECTED) && !(f & TS_DOC_SEND_ALLOWED);
}

/* A derived mark that could not be stored: the open is refused in tier 1, else the writer dies (S-6). */
static __always_inline void derive_failed(struct task_struct *cur, struct proc_trust *p, bool at_open)
{
    if (at_open && ncf(NCF_T1_OPEN)) {
        ncnt(NCNT_DOC_FULL);
        set_verdict(cur, p->tree_id, T1H_OPEN);
        return;
    }
    kill_closed(cur, p->tree_id, NCNT_DOC_FULL);
}

/* The flags of a tree root that make it something other than an untrusted program of its own. */
#define SEND_NOT_A_PROGRAM \
    (PT_HIJACKED | PT_INTERP | PT_NETPIPE | PT_PENDING_HASH | PT_INTERP_PENDING | PT_EXEC_MEMONLY)

static __always_inline __u64 mix64(__u64 x)
{
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

/* The id the taint programs give a tree that `t` starts (tree_id_of there). */
static __always_inline __u64 own_tree_id(struct task_struct *t)
{
    struct taint_cfg *c = tcfg();
    __u64 boot = c ? c->boot_id : 0;
    __u64 tgid = (__u64)BPF_CORE_READ(t, tgid);
    __u64 start = BPF_CORE_READ(t, start_boottime);
    __u64 id = mix64(mix64(tgid ^ boot) ^ start);
    return id ? id : 1;
}

/*
 * A remembered Allow at the exec of a tree's root (4.3, M20). It runs after
 * the taint programs of the same tracepoint, which set the root's flags and
 * start its tree, and before the program's first instruction, so a program
 * the user allowed that reads a document and sends at once is not refused.
 * Only the root of a tree it started itself, untrusted by its own image.
 */
SEC("tp_btf/sched_process_exec")
int BPF_PROG(net_exec_send_allow, struct task_struct *t, pid_t old_pid, struct linux_binprm *bprm)
{
    if (!active_for(t))
        return 0;
    struct proc_trust *p = gov_of(t);
    if (!p || !(p->flags & PT_UNTRUSTED) || (p->flags & SEND_NOT_A_PROGRAM))
        return 0;
    if (p->tree_id != own_tree_id(t))
        return 0;
    struct file *file = BPF_CORE_READ(bprm, file);
    struct inode *inode = file ? BPF_CORE_READ(file, f_inode) : NULL;
    if (!inode || (BPF_CORE_READ(inode, i_mode) & S_IFMT) != S_IFREG)
        return 0;
    if (BPF_CORE_READ(inode, i_writecount.counter) > 0)
        return 0;
    struct send_allow_key k = {};
    __u32 fs_flags = 0;
    if (!obj_key_of(inode, &k.obj, &fs_flags) || (fs_flags & FS_NOTRUST))
        return 0;
    k.uid = task_uid(t);
    struct send_allow_val *v = bpf_map_lookup_elem(&send_allow, &k);
    if (!v || v->ctime_ns != inode_ctime_ns(inode) || v->size != (__u64)BPF_CORE_READ(inode, i_size))
        return 0;
    tree_or(p->tree_id, TS_DOC_SEND_ALLOWED);
    return 0;
}

SEC("fentry/security_file_open")
int BPF_PROG(net_file_open, struct file *file)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct proc_trust *p = gov_of(cur);
    if (!p)
        return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    __u32 fmode = BPF_CORE_READ(file, f_mode);
    bool write = (fmode & FMODE_WRITE) || (BPF_CORE_READ(file, f_flags) & O_TRUNC);
    if (fmode & FMODE_READ) {
        struct obj_key k = {};
        if (doc_mark(inode, &k)) {
            bool missing = false;
            if (!order2_refused(tree_flags(p->tree_id, &missing)))
                doc_read(p);
        }
    }
    if (write && !doc_derive(p, inode))
        derive_failed(cur, p, true);
    return 0;
}

/* Reads and writes through descriptors held from before (S8, 4.5). */
SEC("fentry/security_file_permission")
int BPF_PROG(net_file_permission, struct file *file, int mask)
{
    if (!(mask & (MAY_READ | MAY_WRITE)))
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct proc_trust *p = gov_of(cur);
    if (!p)
        return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (mask & MAY_READ) {
        struct obj_key k = {};
        if (doc_mark(inode, &k))
            doc_read(p);
    }
    if ((mask & MAY_WRITE) && !doc_derive(p, inode))
        derive_failed(cur, p, false);
    return 0;
}

/* Readable mappings set TS_DOC_READ; shared writable mappings by a reading tree derive (S8, 4.5). */
SEC("fentry/security_mmap_file")
int BPF_PROG(net_mmap_file, struct file *file, unsigned long prot, unsigned long flags)
{
    if (!file)
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct proc_trust *p = gov_of(cur);
    if (!p)
        return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (prot & PROT_READ) {
        struct obj_key k = {};
        if (doc_mark(inode, &k))
            doc_read(p);
    }
    __u32 type = flags & MAP_TYPE;
    if ((prot & PROT_WRITE) && (type == MAP_SHARED || type == MAP_SHARED_VALIDATE) && !doc_derive(p, inode))
        derive_failed(cur, p, false);
    return 0;
}

/* A splice from a FIFO a reading tree marked carries the document to the splicing tree (S-11). */
SEC("fentry/do_splice")
int BPF_PROG(net_do_splice, struct file *in, loff_t *off_in, struct file *out)
{
    if (!in)
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct proc_trust *p = gov_of(cur);
    if (!p)
        return 0;
    struct obj_key k = {};
    if (doc_mark(BPF_CORE_READ(in, f_inode), &k))
        doc_read(p);
    return 0;
}

/* A governed rename or link of a document reads it (4.3). */
SEC("fentry/security_inode_rename")
int BPF_PROG(net_inode_rename, struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir,
             struct dentry *new_dentry)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct proc_trust *p = gov_of(cur);
    if (!p)
        return 0;
    struct obj_key k = {};
    if (doc_mark(BPF_CORE_READ(old_dentry, d_inode), &k))
        doc_read(p);
    return 0;
}

SEC("fentry/security_inode_link")
int BPF_PROG(net_inode_link, struct dentry *old_dentry, struct inode *dir, struct dentry *new_dentry)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct proc_trust *p = gov_of(cur);
    if (!p)
        return 0;
    struct obj_key k = {};
    if (doc_mark(BPF_CORE_READ(old_dentry, d_inode), &k))
        doc_read(p);
    return 0;
}

static __always_inline int t1_file_open(struct file *file)
{
    if (!ncfg())
        return 0;
    /* A decision of net_file_open for this call (a derived mark that could not be stored). */
    if (take_verdict(T1H_OPEN))
        return -EPERM;
    __u32 fmode = BPF_CORE_READ(file, f_mode);
    if (!(fmode & FMODE_READ))
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct proc_trust *p = gov_of(cur);
    if (!p)
        return 0;
    struct obj_key k = {};
    if (!doc_mark(BPF_CORE_READ(file, f_inode), &k))
        return 0;
    bool missing = false;
    __u32 f = tree_flags(p->tree_id, &missing);
    if (!order2_refused(f))
        return 0;
    ncnt(NCNT_OPEN_REFUSED);
    tree_count(p->tree_id, 0, false, true);
    if (prompt_due(p->tree_id)) {
        struct ev_args a = {};
        a.tree = p->tree_id;
        a.kind = NEV_OPEN;
        a.tflags = f;
        a.tgid = BPF_CORE_READ(cur, tgid);
        a.uid = task_uid(cur);
        emit(&a, &k);
    }
    return -EPERM;
}

SEC("lsm/file_open")
int BPF_PROG(net_t1_file_open_lsm, struct file *file, int ret)
{
    if (ret) {
        /* Drop this call's verdict: left behind it would refuse a later open. */
        if (ncfg())
            take_verdict(T1H_OPEN);
        return ret;
    }
    return t1_file_open(file);
}

SEC("fmod_ret/security_file_open")
int BPF_PROG(net_t1_file_open_fmod, struct file *file, int ret)
{
    if (ret) {
        /* Drop this call's verdict: left behind it would refuse a later open. */
        if (ncfg())
            take_verdict(T1H_OPEN);
        return ret;
    }
    return t1_file_open(file);
}

/* ── Descriptor walk (R2-4.1, 4.2; listeners that existed before sd) ─── */

/*
 * Tags the sockets of governed processes (all of them, or one task's when
 * the iterator link is created with a tid filter, Linux 6.1) with
 * their tree, sets TS_NET_CONNECTED for a non-loopback peer, and classifies
 * every inet listener by its holder's identity, so that forwarders started
 * before sd are recognised. Run at start and at every transition of a
 * running process to governed.
 */
SEC("iter/task_file")
int net_walk(struct bpf_iter__task_file *ctx)
{
    struct seq_file *seq = ctx->meta->seq;
    struct task_struct *task = ctx->task;
    struct file *file = ctx->file;
    if (!task || !file)
        return 0;
    if (task->group_leader != task)
        return 0;
    __u32 tgid = BPF_CORE_READ(task, tgid);
    if (!active_for(task))
        return 0;
    struct sock *sk = file_sock(file);
    if (!sk)
        return 0;
    __u16 fam = sk->__sk_common.skc_family;
    if (fam != AF_INET && fam != AF_INET6 && fam != AF_UNIX)
        return 0;
    struct proc_trust *p = gov_of(task);
    __u8 state = sk->__sk_common.skc_state;
    /* TCP_LISTEN is 10 (Unix listeners use it too) */
    if (state == 10) {
        tag_owner(sk, task, true);
        return 0;
    }
    if (!p)
        return 0;
    struct sk_tag *tg = tag_get(sk, true);
    if (!tg)
        return 0;
    tg->user_tree = p->tree_id;
    tg->user_tgid = tgid;
    __sync_fetch_and_or(&tg->flags, SKT_USER_GOV);
    /* A governed holder of an ownerless socket owns it, so replies to it find its tree (S-11). */
    if (!(tg->flags & SKT_OWNER_GOV)) {
        tg->owner_tree = p->tree_id;
        __sync_fetch_and_or(&tg->flags, SKT_OWNER_GOV);
    }
    if (fam == AF_UNIX)
        return 0;
    bool remote = false;
    __u32 family = 0, port = 0, addr[4] = {};
    if (sock_peer(sk, &remote, &family, addr, &port) && remote) {
        __sync_fetch_and_or(&tg->flags, SKT_REMOTE);
        tree_or(p->tree_id, TS_NET_CONNECTED);
    }
    struct net_walk_rec r = {};
    r.tgid = tgid;
    r.fd = ctx->fd;
    r.tree_id = p->tree_id;
    r.family = fam;
    r.flags = tg->flags;
    bpf_seq_write(seq, &r, sizeof(r));
    return 0;
}
