// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//
// prx-sd B0 self-protection (batch B0-L2S).
//
// Design: docs/plans/P000-B0-default-protection-design.md, revision 6.1:
//   1.11 heartbeat and absent mode (the exit hook, KC-15; tier 1 refuses,
//        tier 2 stops or kills governed processes, KC-12; tree_created defines
//        "pre-existing" in the kernel, scope_obj the mirror lag); the tier 1
//        refusals that protect sd from tainted root: every bpf() command, the
//        prx-sd node of bpffs, mounts over kernel filesystems, cgroup v1
//        and v2 files (MF-5), per-process proc files of protected processes (MF-6), the governed-root
//        socket allow list (R3-6, Lead decision 3), /run/initctl; the
//        kernel-control and kernel-code sets (M12); conservative
//        reconstruction when no pinned state exists.
//
// A separate object from taint.bpf.c: it shares the taint maps through their
// pinned paths (libbpf reuses a pinned map whose definition is identical, so
// every shared map below is declared exactly as in taint.bpf.c), and it acts
// under the same generation gate (taint_cfg.generation, audit S4). The few
// helpers it needs from taint.bpf.c are repeated here; they must stay equal.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "selfprot.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define EPERM 1
#define ENOMEM 12
#define SIGKILL 9
#define SIGSTOP 19
#define FMODE_READ 0x1
#define FMODE_WRITE 0x2
#define FMODE_CREATED 0x100000
#define O_TRUNC 00001000
#define MAY_WRITE 0x2
#define PROT_WRITE 0x2
#define MAP_SHARED 0x01
#define S_IFMT 00170000
#define S_IFREG 0100000
#define PF_KTHREAD 0x00200000
#define BTRFS_SUPER_MAGIC 0x9123683E
#define BPF_FS_MAGIC 0xcafe4a11
#define CGROUP_SUPER_MAGIC 0x27e0eb
#define CGROUP2_SUPER_MAGIC 0x63677270
#define PROC_SUPER_MAGIC 0x9fa0
#define SYSFS_MAGIC 0x62656572
#define SECURITYFS_MAGIC 0x73636673
#define BINFMTFS_MAGIC 0x42494e4d
#define SELINUX_MAGIC 0xf97cff8c
#define DEBUGFS_MAGIC 0x64626720
#define TRACEFS_MAGIC 0x74726163
#define MS_MOVE 8192
#define JOBCTL_STOP_PENDING (1UL << 17)
#define I_CTIME_QUERIED (1u << 31)
#define SCOPE_MAX_DEPTH 32
#define WALK_MAX_DEPTH 16
#define KCTL_MAX_DEPTH 8
#define NAME_MAX_HASH 64

/* ── Load-time configuration (set by the loader, equal to taint.bpf.c's) ─ */

const volatile __u32 use_task_storage = 1;
const volatile __u32 fb_cap = 1;
const volatile __u32 btrfs_key_ok = 0;
const volatile __u32 my_gen = 0;
/* 1 when the tier 1 refusal programs are attached: absent mode then refuses instead of stopping. */
const volatile __u32 tier1_progs = 0;

/* ── Maps shared with taint.bpf.c (definitions identical; pinned) ─────── */

struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct proc_trust);
} proc_trust SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1); /* resized by the loader, as in taint.bpf.c */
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
    __uint(max_entries, 262144);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, __u64);
    __type(value, __s64);
} tree_members SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct fs_entry);
} fs_index SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct taint_cfg);
} taint_cfg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, CNT_MAX);
    __type(key, __u32);
    __type(value, __s64);
} counters SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} crit_ring SEC(".maps");

/* ── Maps of this unit (pinned) ───────────────────────────────────────── */

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct sd_state);
} sd_state SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct sp_cfg);
} sp_cfg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, SPC_MAX);
    __type(key, __u32);
    __type(value, __s64);
} sp_counters SEC(".maps");

/*
 * Objects a governed process created (design 1.11, R2-11): "pre-existing" in
 * the kernel is "not in here". A full map leaves an object out, so it reads
 * as pre-existing: safe. The service removes entries of ended trees.
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1048576);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct obj_key);
    __type(value, __u64);
} tree_created SEC(".maps");

/* In-scope objects whose mirror link is not yet made (3.6.3); written by the mirror service. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1048576);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct obj_key);
    __type(value, __u32);
} scope_obj SEC(".maps");

/*
 * Set objects (1.6, the object-set batch fills it) and document inodes (4.2,
 * the network batch fills it). Declared here so absent mode can read them;
 * the batches that own them must declare them identically.
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1048576);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct obj_key);
    __type(value, __u32);
} protected_inode SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1048576);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct obj_key);
    __type(value, __u32);
} doc_inode SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct kctl_key);
    __type(value, __u32);
} kctl_path SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct obj_key);
    __type(value, __u32);
} kcode_obj SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct sock_key);
    __type(value, __u32);
} sock_allow SEC(".maps");

/* The tree of a governed process that put a socket into listening state, by socket address (R3-6 own tree). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, __u64);
    __type(value, __u64);
} listen_tree SEC(".maps");

/* sd, the agent and security processes by tgid: memory.bpf.c's map, shared through its pin. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, struct prot_proc);
} protected_proc SEC(".maps");

/*
 * Processes absent mode stopped whose SIGSTOP was delivered, by tgid, value
 * the leader's start time (S-1): one that returns to user mode with
 * PT_STOP_ABSENT still set was resumed by someone else.
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, __u64);
} absent_parked SEC(".maps");

/* The reconstruction plan the service hands to sp_recon_apply, by tgid. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, __u32);
    __type(value, struct recon_ent);
} recon_plan SEC(".maps");

/* ── Helpers (as in taint.bpf.c) ─────────────────────────────────────── */

static __always_inline void cnt_add(__u32 idx, __s64 v)
{
    __s64 *c = bpf_map_lookup_elem(&counters, &idx);
    if (c)
        __sync_fetch_and_add(c, v);
}

static __always_inline __s64 cnt_get(__u32 idx)
{
    __s64 *c = bpf_map_lookup_elem(&counters, &idx);
    return c ? *c : 0;
}

static __always_inline void sp_cnt(__u32 idx)
{
    __s64 *c = bpf_map_lookup_elem(&sp_counters, &idx);
    if (c)
        __sync_fetch_and_add(c, 1);
}

static __always_inline struct taint_cfg *cfg(void)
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

static __always_inline bool task_in_scope(struct task_struct *t, struct taint_cfg *c)
{
    if (!c->scope_cgroup)
        return true;
    return cgroup_in_scope(BPF_CORE_READ(t, cgroups, dfl_cgrp), c->scope_cgroup);
}

static __always_inline struct taint_cfg *active_for(struct task_struct *t)
{
    struct taint_cfg *c = cfg();
    if (!c || c->generation != my_gen)
        return NULL;
    if (!task_in_scope(t, c))
        return NULL;
    return c;
}

static __always_inline bool active_global(void)
{
    struct taint_cfg *c = cfg();
    return c && c->generation == my_gen;
}

static __always_inline bool governed(__u32 flags)
{
    return (flags & PT_GOVERNED_MASK) != 0;
}

static __always_inline __u64 mix64(__u64 x)
{
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

static __always_inline __u32 task_uid(struct task_struct *t)
{
    return BPF_CORE_READ(t, cred, uid.val);
}

static __always_inline bool task_rootcred(struct task_struct *t)
{
    __u32 euid = BPF_CORE_READ(t, cred, euid.val);
    __u64 caps = 0;
    const struct cred *cr = BPF_CORE_READ(t, cred);
    bpf_core_read(&caps, sizeof(caps), &cr->cap_effective);
    return euid == 0 || caps != 0;
}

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

static __always_inline bool is_reg(struct inode *inode)
{
    __u16 mode = BPF_CORE_READ(inode, i_mode);
    return (mode & S_IFMT) == S_IFREG;
}

static __always_inline struct proc_trust *trust_get(struct task_struct *t, bool create)
{
    if (use_task_storage)
        return bpf_task_storage_get(&proc_trust, t, 0, create ? BPF_LOCAL_STORAGE_GET_F_CREATE : 0);

    __u32 tid = BPF_CORE_READ(t, pid);
    __u64 start = BPF_CORE_READ(t, start_boottime);
    struct proc_trust_fb *fb = bpf_map_lookup_elem(&proc_trust_fb, &tid);
    if (fb) {
        if (fb->start_boottime == start)
            return &fb->t;
        if (!create)
            return NULL;
        __builtin_memset(&fb->t, 0, sizeof(fb->t));
        fb->start_boottime = start;
        return &fb->t;
    }
    if (!create)
        return NULL;
    if (cnt_get(CNT_FB_USED) >= (__s64)fb_cap)
        return NULL;
    struct proc_trust_fb init = {};
    init.start_boottime = start;
    if (bpf_map_update_elem(&proc_trust_fb, &tid, &init, BPF_NOEXIST) != 0)
        return NULL;
    cnt_add(CNT_FB_USED, 1);
    fb = bpf_map_lookup_elem(&proc_trust_fb, &tid);
    return fb ? &fb->t : NULL;
}

static __always_inline struct proc_trust *trust_of_group(struct task_struct *t)
{
    struct task_struct *l = t->group_leader;
    if (!l)
        return NULL;
    return trust_get(l, false);
}

/* The governed entry of current when this program set acts for it, else NULL. */
static __always_inline struct proc_trust *governed_current(struct task_struct *cur)
{
    if (!active_for(cur))
        return NULL;
    struct proc_trust *p = trust_of_group(cur);
    if (!p || !governed(p->flags))
        return NULL;
    return p;
}

/* Counts the process with entry `p` once in its tree (as taint.bpf.c count_member). */
static __always_inline void count_member(struct proc_trust *p)
{
    __u64 tree = p->tree_id;
    if (!tree)
        return;
    if (__sync_fetch_and_or(&p->flags, PT_COUNTED) & PT_COUNTED)
        return;
    __s64 one = 1;
    if (bpf_map_update_elem(&tree_members, &tree, &one, BPF_NOEXIST) != 0) {
        __s64 *m = bpf_map_lookup_elem(&tree_members, &tree);
        if (m)
            __sync_fetch_and_add(m, 1);
    }
}

static __always_inline void emit(__u32 kind, struct task_struct *t, __u64 tree, __u32 flags, __u32 aux,
                                 const struct obj_key *obj)
{
    struct taint_event *e = bpf_ringbuf_reserve(&crit_ring, sizeof(*e), 0);
    if (!e) {
        cnt_add(CNT_CRIT_DROPS, 1);
        return;
    }
    e->ts_ns = bpf_ktime_get_boot_ns();
    e->tree_id = tree;
    e->kind = kind;
    e->tgid = BPF_CORE_READ(t, tgid);
    e->tid = BPF_CORE_READ(t, pid);
    e->uid = task_uid(t);
    e->flags = flags;
    e->aux = aux;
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

/* ── Heartbeat and absent mode (design 1.11) ─────────────────────────── */

static __always_inline struct sd_state *sd_st(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&sd_state, &zero);
}

/*
 * Absent mode is in force when the service set it (deliberate exit, start
 * not yet ready), when the exit hook set it, or when the heartbeat is older
 * than HEARTBEAT_STALE_NS on CLOCK_MONOTONIC (suspend does not age it).
 */
static __always_inline bool sd_absent(void)
{
    struct sd_state *st = sd_st();
    if (!st)
        return true;
    if (st->absent != ABSENT_NONE)
        return true;
    __u64 hb = st->heartbeat_ns;
    if (!hb)
        return true;
    __u64 now = bpf_ktime_get_ns();
    if (hb > now + HEARTBEAT_STALE_NS)
        return true; /* a heartbeat from the future was not written by a running service (S-2) */
    return now > hb && now - hb > HEARTBEAT_STALE_NS;
}

/*
 * The last thread of the recorded service exits: absent mode at once. The
 * tracepoint runs before exit_files releases the events its fanotify groups
 * hold, so there is no allow window between the release and absent mode
 * (KC-15).
 */
/*
 * The recorded service, by taint_cfg.sd_tgid (the one source of truth, S-6)
 * and the leader's start time when one is recorded.
 */
static __always_inline bool is_service(struct task_struct *p, struct taint_cfg *c, struct sd_state *st)
{
    __u32 sd = c->sd_tgid;
    if (!sd || BPF_CORE_READ(p, tgid) != sd)
        return false;
    return !st->start_boottime || BPF_CORE_READ(p, group_leader, start_boottime) == st->start_boottime;
}

/*
 * The service is gone (`why`): absent mode, and the recorded identity is
 * cleared whatever the CAS found, so a reused tgid is never taken for sd.
 */
static __always_inline void service_gone(struct task_struct *p, struct taint_cfg *c, struct sd_state *st, __u32 why)
{
    if (__sync_val_compare_and_swap(&st->absent, ABSENT_NONE, why) == ABSENT_NONE) {
        st->absent_since_ns = bpf_ktime_get_ns();
        __sync_fetch_and_add(&st->absences, 1);
        sp_cnt(SPC_ABSENT_ENTERED);
        emit(EV_SP_ENTERED, p, 0, 0, why, NULL);
    }
    st->tgid = 0;
    c->sd_tgid = 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(sp_exit, struct task_struct *p)
{
    struct taint_cfg *c = cfg();
    if (!c || c->generation != my_gen)
        return 0;
    struct sd_state *st = sd_st();
    if (!st || !is_service(p, c, st))
        return 0;
    if (BPF_CORE_READ(p, signal, live.counter) != 0)
        return 0;
    service_gone(p, c, st, ABSENT_EXIT);
    return 0;
}

/* The service replaced its image: whatever runs now is not the service that armed (S-8). */
SEC("tp_btf/sched_process_exec")
int BPF_PROG(sp_exec, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
{
    struct taint_cfg *c = cfg();
    if (!c || c->generation != my_gen)
        return 0;
    struct sd_state *st = sd_st();
    if (!st || !is_service(p, c, st))
        return 0;
    service_gone(p, c, st, ABSENT_EXEC);
    return 0;
}

/* Pre-existing (not made by a governed creator) and on a filesystem with a version store. */
static __always_inline bool pre_existing_versioned(struct inode *inode, struct obj_key *k)
{
    __u32 fs_flags = 0;
    if (!inode || !obj_key_of(inode, k, &fs_flags))
        return false;
    if (!(fs_flags & FS_VERSIONED))
        return false;
    return !bpf_map_lookup_elem(&tree_created, k);
}

static __always_inline bool tree_connected(struct proc_trust *p)
{
    __u64 tree = p->tree_id;
    struct tree_state *ts = bpf_map_lookup_elem(&tree_state, &tree);
    /* A missing tree state reads as the worst case (M15). */
    return !ts || (ts->flags & TS_NET_CONNECTED);
}

static __always_inline void created(struct proc_trust *p, struct inode *inode)
{
    struct obj_key k = {};
    if (!inode || !obj_key_of(inode, &k, NULL))
        return;
    __u64 tree = p->tree_id;
    if (bpf_map_update_elem(&tree_created, &k, &tree, BPF_ANY) != 0)
        sp_cnt(SPC_CREATED_FULL);
}

/* Tier 2: stop the governed actor (bpf_send_signal targets current's thread group). */
static __always_inline void absent_stop(struct task_struct *cur, struct proc_trust *p, __u32 op,
                                        const struct obj_key *k)
{
    bpf_send_signal(SIGSTOP);
    /* Signal first, then the flag: the service resumes only after it sees the flag. */
    __sync_fetch_and_or(&p->flags, PT_SD_STOPPED | PT_STOP_ABSENT);
    sp_cnt(SPC_ABSENT_STOPS);
    emit(EV_SP_ABSENT, cur, p->tree_id, p->flags, op, k);
}

static __always_inline void absent_kill(struct task_struct *cur, struct proc_trust *p, __u32 op,
                                        const struct obj_key *k)
{
    bpf_send_signal(SIGKILL);
    sp_cnt(SPC_ABSENT_KILLS);
    emit(EV_SP_ABSENT, cur, p->tree_id, p->flags, op, k);
}

static __always_inline int absent_refuse(struct task_struct *cur, struct proc_trust *p, __u32 op,
                                         const struct obj_key *k)
{
    sp_cnt(SPC_ABSENT_REFUSALS);
    emit(EV_SP_ABSENT, cur, p->tree_id, p->flags, op, k);
    return -EPERM;
}

/*
 * Absent mode never holds a process by SIGSTOP alone: any process of the same
 * user can send SIGCONT, and tier 2 cannot refuse that signal. The hold is
 * PT_STOP_ABSENT, enforced on the target: the service clears it before its
 * own SIGCONT, so a process that runs with it set was resumed by someone
 * else, and its next modification (write-open, write, writable shared map,
 * unlink, rename) kills it.
 */
static __always_inline bool resumed_by_other(const struct proc_trust *p)
{
    return p->flags & PT_STOP_ABSENT;
}

/*
 * The absent-mode decision for an open by a governed process (design 1.11
 * table). Returns the ABS_* kind of what is to happen, 0 for nothing.
 */
#define AO_NONE  0
#define AO_SET   1
#define AO_DOC   2
#define AO_WRITE 3
static __always_inline __u32 absent_open_kind(struct file *file, struct proc_trust *p, struct obj_key *k)
{
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode)
        return AO_NONE;
    __u32 fs_flags = 0;
    if (!obj_key_of(inode, k, &fs_flags))
        return AO_NONE;
    if (bpf_map_lookup_elem(&protected_inode, k))
        return AO_SET;
    __u32 fmode = BPF_CORE_READ(file, f_mode);
    __u32 fflags = BPF_CORE_READ(file, f_flags);
    bool write = (fmode & FMODE_WRITE) || (fflags & O_TRUNC);
    if ((fmode & FMODE_READ) && bpf_map_lookup_elem(&doc_inode, k) && tree_connected(p))
        return AO_DOC;
    if (write && is_reg(inode) && (fs_flags & FS_VERSIONED) && !(fmode & FMODE_CREATED) &&
        !bpf_map_lookup_elem(&tree_created, k))
        return AO_WRITE;
    return AO_NONE;
}

/* ── Both tiers: tree_created, stopped processes, listeners ──────────── */

/*
 * sp_file_open (fentry/security_file_open) lives below t1_file_open so it can
 * share is_blk/kctl_match/set_refused/refused for Tier 2 raw-disk and
 * kernel-control enforcement.
 */

/* A process stopped by absent mode that someone else resumed writes: killed before the data moves (KC-12). */
SEC("fentry/security_file_permission")
int BPF_PROG(sp_file_permission, struct file *file, int mask)
{
    if (!(mask & MAY_WRITE))
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct proc_trust *p = trust_of_group(cur);
    if (!p || !(p->flags & PT_STOP_ABSENT))
        return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode || !is_reg(inode))
        return 0;
    struct obj_key k = {};
    obj_key_of(inode, &k, NULL);
    absent_kill(cur, p, ABS_KILL_RESUMED, &k);
    return 0;
}

/* ... or maps a file shared and writable. */
/* security_mmap_file has three arguments (the LSM hook's reqprot is not one of them). */
SEC("fentry/security_mmap_file")
int BPF_PROG(sp_mmap_file, struct file *file, unsigned long prot, unsigned long flags)
{
    if (!file || !(prot & PROT_WRITE) || !(flags & MAP_SHARED))
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct proc_trust *p = trust_of_group(cur);
    if (!p || !(p->flags & PT_STOP_ABSENT))
        return 0;
    struct obj_key k = {};
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (inode)
        obj_key_of(inode, &k, NULL);
    absent_kill(cur, p, ABS_KILL_RESUMED, &k);
    return 0;
}

SEC("fentry/security_inode_unlink")
int BPF_PROG(sp_inode_unlink, struct inode *dir, struct dentry *dentry)
{
    if (tier1_progs)
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = governed_current(cur);
    if (!p)
        return 0;
    struct obj_key k = {};
    if (resumed_by_other(p)) {
        struct inode *inode = BPF_CORE_READ(dentry, d_inode);
        if (inode)
            obj_key_of(inode, &k, NULL);
        absent_kill(cur, p, ABS_KILL_RESUMED, &k);
        return 0;
    }
    if (!sd_absent())
        return 0;
    if (pre_existing_versioned(BPF_CORE_READ(dentry, d_inode), &k))
        absent_stop(cur, p, ABS_STOP_UNLINK, &k);
    return 0;
}

SEC("fentry/security_inode_rename")
int BPF_PROG(sp_inode_rename, struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir,
             struct dentry *new_dentry)
{
    if (tier1_progs)
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = governed_current(cur);
    if (!p)
        return 0;
    struct obj_key k = {};
    if (resumed_by_other(p)) {
        struct inode *inode = BPF_CORE_READ(old_dentry, d_inode);
        if (inode)
            obj_key_of(inode, &k, NULL);
        absent_kill(cur, p, ABS_KILL_RESUMED, &k);
        return 0;
    }
    if (!sd_absent())
        return 0;
    if (pre_existing_versioned(BPF_CORE_READ(old_dentry, d_inode), &k) ||
        pre_existing_versioned(BPF_CORE_READ(new_dentry, d_inode), &k))
        absent_stop(cur, p, ABS_STOP_RENAME, &k);
    return 0;
}

/* Creations outside open(O_CREAT): mknod of a regular file, mkdir, symlink (both tiers). */
static __always_inline int created_dentry(struct dentry *dentry)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = governed_current(cur);
    if (!p || !dentry)
        return 0;
    /* A negative dentry: the call failed, or (6.15+ vfs_mkdir) another dentry was returned. */
    created(p, BPF_CORE_READ(dentry, d_inode));
    return 0;
}

SEC("fexit/vfs_create")
int BPF_PROG(sp_vfs_create, void *idmap, struct inode *dir, struct dentry *dentry)
{
    return created_dentry(dentry);
}

SEC("fexit/vfs_mkdir")
int BPF_PROG(sp_vfs_mkdir, void *idmap, struct inode *dir, struct dentry *dentry)
{
    return created_dentry(dentry);
}

SEC("fexit/vfs_symlink")
int BPF_PROG(sp_vfs_symlink, void *idmap, struct inode *dir, struct dentry *dentry)
{
    return created_dentry(dentry);
}

/*
 * A link names an existing inode, which a governed creator did not make
 * unless it had no name before: an O_TMPFILE file linked in (i_nlink is 1
 * after the link). A link to a pre-existing object never makes it "created".
 */
SEC("fexit/vfs_link")
int BPF_PROG(sp_vfs_link, struct dentry *old_dentry, void *idmap, struct inode *dir, struct dentry *new_dentry)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = governed_current(cur);
    if (!p || !new_dentry)
        return 0;
    struct inode *inode = BPF_CORE_READ(new_dentry, d_inode);
    if (!inode || BPF_CORE_READ(inode, __i_nlink) != 1)
        return 0;
    created(p, inode);
    return 0;
}

/* A governed process puts a socket into listening state: its tree owns it (R3-6). */
SEC("fentry/security_socket_listen")
int BPF_PROG(sp_socket_listen, struct socket *sock, int backlog)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = governed_current(cur);
    if (!p || !p->tree_id)
        return 0;
    __u64 sk = (__u64)BPF_CORE_READ(sock, sk);
    __u64 tree = p->tree_id;
    if (sk && bpf_map_update_elem(&listen_tree, &sk, &tree, BPF_ANY) != 0)
        sp_cnt(SPC_LISTEN_FULL);
    return 0;
}

SEC("fentry/security_sk_free")
int BPF_PROG(sp_sk_free, struct sock *sk)
{
    __u64 key = (__u64)sk;
    bpf_map_delete_elem(&listen_tree, &key);
    return 0;
}

/*
 * truncate(2) and ftruncate(2) (S-1): the open of a pre-existing file for
 * writing is decided at open, but truncate by path needs no open, and an fd
 * opened before the absence truncates without one. A resumed process is
 * killed; tier 2 stops the truncating process while absent (the cut data is
 * not recoverable: D-SVC), tier 1 refuses it below.
 */
static __always_inline void t2_truncate(struct inode *inode)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = governed_current(cur);
    if (!p || !inode)
        return;
    struct obj_key k = {};
    if (resumed_by_other(p)) {
        obj_key_of(inode, &k, NULL);
        absent_kill(cur, p, ABS_KILL_RESUMED, &k);
        return;
    }
    if (tier1_progs || !sd_absent() || !is_reg(inode))
        return;
    if (pre_existing_versioned(inode, &k))
        absent_stop(cur, p, ABS_STOP_TRUNC, &k);
}

SEC("fentry/security_path_truncate")
int BPF_PROG(sp_path_truncate, const struct path *path)
{
    t2_truncate(BPF_CORE_READ(path, dentry, d_inode));
    return 0;
}

SEC("fentry/security_file_truncate")
int BPF_PROG(sp_file_truncate, struct file *file)
{
    t2_truncate(BPF_CORE_READ(file, f_inode));
    return 0;
}

/*
 * A process absent mode stopped is held by PT_STOP_ABSENT, not by the stop
 * alone (S-1): the SIGSTOP delivery is recorded here, in the stopped
 * process's own context, and the record checked when it leaves get_signal.
 * A record that cannot be kept kills at once: the hold would not hold.
 */
SEC("tp_btf/signal_deliver")
int BPF_PROG(sp_signal_deliver, int sig, struct kernel_siginfo *info, struct k_sigaction *ka)
{
    if (sig != SIGSTOP)
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct proc_trust *p = trust_of_group(cur);
    if (!p || !(p->flags & PT_STOP_ABSENT))
        return 0;
    struct task_struct *l = BPF_CORE_READ(cur, group_leader);
    __u32 tgid = BPF_CORE_READ(cur, tgid);
    __u64 start = BPF_CORE_READ(l, start_boottime);
    if (bpf_map_update_elem(&absent_parked, &tgid, &start, BPF_ANY) != 0) {
        sp_cnt(SPC_PARK_FULL);
        absent_kill(cur, p, ABS_KILL_PARKED, NULL);
    }
    return 0;
}

/*
 * Leaving get_signal after the stop: the service clears PT_STOP_ABSENT before
 * its own SIGCONT, so a flag still set means someone else resumed the
 * process. It is killed before it runs a user instruction (the SIGKILL is
 * taken on the same return to user mode); every thread of the group passes
 * here, so a thread that skipped the delivery is caught too.
 */
SEC("fexit/get_signal")
int BPF_PROG(sp_get_signal, struct ksignal *ksig, bool ret)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    __u32 tgid = BPF_CORE_READ(cur, tgid);
    __u64 *start = bpf_map_lookup_elem(&absent_parked, &tgid);
    if (!start)
        return 0;
    struct task_struct *l = BPF_CORE_READ(cur, group_leader);
    if (*start != BPF_CORE_READ(l, start_boottime)) {
        bpf_map_delete_elem(&absent_parked, &tgid); /* a reused tgid */
        return 0;
    }
    struct proc_trust *p = trust_of_group(cur);
    if (!p || !(p->flags & PT_STOP_ABSENT)) {
        bpf_map_delete_elem(&absent_parked, &tgid); /* resumed by the service */
        return 0;
    }
    if (BPF_CORE_READ(cur, jobctl) & JOBCTL_STOP_PENDING)
        return 0; /* still stopping (a group stop other threads have not joined yet) */
    absent_kill(cur, p, ABS_KILL_PARKED, NULL);
    return 0;
}

/* A deleted object's inode is freed: its tree_created key could match a reused inode number (S-9). */
SEC("fentry/security_inode_free")
int BPF_PROG(sp_inode_free, struct inode *inode)
{
    if (BPF_CORE_READ(inode, __i_nlink) != 0)
        return 0;
    struct obj_key k = {};
    if (obj_key_of(inode, &k, NULL))
        bpf_map_delete_elem(&tree_created, &k);
    return 0;
}

/* ── Tier 1 refusals ─────────────────────────────────────────────────── */

static __always_inline void refused(struct task_struct *cur, struct proc_trust *p, __u32 what)
{
    sp_cnt(SPC_SELF_REFUSALS);
    emit(EV_SP_REFUSED, cur, p->tree_id, p->flags, what, NULL);
}

static __always_inline __u64 name_hash(const unsigned char *name)
{
    char buf[NAME_MAX_HASH] = {};
    __u64 h = 0xcbf29ce484222325ULL;
    if (bpf_probe_read_kernel_str(buf, sizeof(buf), name) < 0)
        return 0;
    for (int i = 0; i < NAME_MAX_HASH; i++) {
        if (!buf[i])
            break;
        h ^= (__u8)buf[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

/* bpffs: the dentry lies under a top-level node whose name starts with "prx-sd". */
static __always_inline bool under_prxsd_node(struct dentry *d)
{
    for (int i = 0; i < WALK_MAX_DEPTH; i++) {
        if (!d)
            return false;
        struct dentry *parent = BPF_CORE_READ(d, d_parent);
        if (!parent || parent == d)
            return false; /* the root itself */
        if (BPF_CORE_READ(parent, d_parent) == parent) {
            char name[8] = {};
            const unsigned char *n = BPF_CORE_READ(d, d_name.name);
            if (bpf_probe_read_kernel_str(name, sizeof(name), n) < 0)
                return true; /* unreadable: fail closed */
            return name[0] == 'p' && name[1] == 'r' && name[2] == 'x' && name[3] == '-' && name[4] == 's' &&
                   name[5] == 'd';
        }
        d = parent;
    }
    return true; /* deeper than the walk: fail closed */
}

static __always_inline bool on_bpffs_node(struct dentry *d)
{
    if (!d)
        return false;
    if (BPF_CORE_READ(d, d_sb, s_magic) != BPF_FS_MAGIC)
        return false;
    return under_prxsd_node(d);
}

/* kernel-control (M12): by path from the filesystem root, see struct kctl_key. */
static __always_inline bool kctl_match(struct dentry *d)
{
    __u32 magic = BPF_CORE_READ(d, d_sb, s_magic);
    if (magic != PROC_SUPER_MAGIC && magic != SYSFS_MAGIC && magic != SECURITYFS_MAGIC && magic != BINFMTFS_MAGIC &&
        magic != SELINUX_MAGIC && magic != DEBUGFS_MAGIC && magic != TRACEFS_MAGIC)
        return false;
    struct kctl_key key = {};
    key.magic = magic;
    if (bpf_map_lookup_elem(&kctl_path, &key))
        return true; /* the whole filesystem (binfmt_misc) */
    __u64 h = 0;
    __u32 depth = 0;
    for (int i = 0; i < KCTL_MAX_DEPTH; i++) {
        struct dentry *parent = BPF_CORE_READ(d, d_parent);
        if (!parent || parent == d)
            break;
        h = mix64(h ^ name_hash(BPF_CORE_READ(d, d_name.name)));
        depth++;
        d = parent;
    }
    key.depth = depth;
    key.hash = h;
    return bpf_map_lookup_elem(&kctl_path, &key) != NULL;
}

/* kernel-code (M12): the object, or an ancestor directory registered as a subtree. */
static __always_inline __u32 kcode_flags(struct dentry *d, bool self)
{
    for (int i = 0; i < WALK_MAX_DEPTH; i++) {
        if (!d)
            return 0;
        struct inode *inode = BPF_CORE_READ(d, d_inode);
        if (inode) {
            struct obj_key k = {};
            if (obj_key_of(inode, &k, NULL)) {
                __u32 *v = bpf_map_lookup_elem(&kcode_obj, &k);
                if (v) {
                    __u32 f = *v;
                    if (i == 0 && self)
                        return f;
                    if (f & KC_SUBTREE)
                        return f;
                }
            }
        }
        struct dentry *parent = BPF_CORE_READ(d, d_parent);
        if (!parent || parent == d)
            return 0;
        d = parent;
    }
    return 0;
}

static __always_inline bool kcode_object(struct dentry *d)
{
    return (kcode_flags(d, true) & (KC_EXACT | KC_SUBTREE)) != 0;
}

/* A new name in `parent` (a directory dentry): refused below a kernel-code subtree. */
static __always_inline bool kcode_dir(struct dentry *parent)
{
    return (kcode_flags(parent, true) & KC_SUBTREE) != 0;
}

/* sd (taint_cfg.sd_tgid), the agent and security processes (protected_proc, start time checked), PID 1. */
static __always_inline bool proc_protected(struct task_struct *t)
{
    struct task_struct *l = BPF_CORE_READ(t, group_leader);
    if (!l)
        return true; /* fail closed */
    __u32 tgid = BPF_CORE_READ(l, pid);
    if (tgid == 1)
        return true;
    struct taint_cfg *c = cfg();
    if (c && c->sd_tgid && c->sd_tgid == tgid)
        return true;
    struct prot_proc *pp = bpf_map_lookup_elem(&protected_proc, &tgid);
    if (!pp || !(pp->bits & (PP_SD | PP_AGENT | PP_SECPROC)))
        return false;
    return !pp->start_boottime || pp->start_boottime == BPF_CORE_READ(l, start_boottime);
}

/*
 * A per-process proc file (/proc/<pid>/..., /proc/<pid>/task/<tid>/...) of a
 * protected process (MF-6): oom_score_adj, oom_adj, make-it-fail,
 * timerslack_ns, sched settings, the attr files. The proc inode names the pid; its
 * PIDTYPE_PID task is the thread the directory stands for.
 */
static __always_inline bool proc_file_of_protected(struct inode *inode)
{
    if (!bpf_core_type_exists(struct proc_inode))
        return false;
    __u64 off = bpf_core_field_offset(struct proc_inode, vfs_inode);
    struct proc_inode *pi = (void *)((char *)inode - off);
    struct pid *pid = BPF_CORE_READ(pi, pid);
    if (!pid)
        return false; /* not a per-process file (sysctl, /proc/self link target, ...) */
    struct hlist_node *first = BPF_CORE_READ(pid, tasks[0].first);
    if (!first)
        return false; /* the task is gone */
    __u64 toff = bpf_core_field_offset(struct task_struct, pid_links);
    struct task_struct *t = (void *)((char *)first - toff);
    return proc_protected(t);
}

/* A governed write (open for writing or write) to a protected object of this unit; the SPR_* code or 0. */
static __always_inline __u32 write_refusal(struct task_struct *cur, struct dentry *d)
{
    __u32 magic = BPF_CORE_READ(d, d_sb, s_magic);
    if (magic == CGROUP_SUPER_MAGIC)
        return SPR_CGROUP_V1;
    if (magic == CGROUP2_SUPER_MAGIC)
        return SPR_CGROUP;
    if (magic == PROC_SUPER_MAGIC) {
        struct inode *inode = BPF_CORE_READ(d, d_inode);
        if (inode && proc_file_of_protected(inode))
            return SPR_PROCFS;
    }
    if (kctl_match(d))
        return SPR_KCTL;
    __u32 kf = kcode_flags(d, true);
    if (kf & KC_SYSMGR)
        return task_rootcred(cur) ? SPR_SYSMGR : 0;
    if (kf & (KC_EXACT | KC_SUBTREE))
        return SPR_KCODE;
    return 0;
}

/* The mirror-lag refusal (3.6.3): an in-scope object whose mirror link is not yet made. */
static __always_inline bool unmirrored(struct inode *inode)
{
    struct obj_key k = {};
    if (!inode || !obj_key_of(inode, &k, NULL))
        return false;
    __u32 *v = bpf_map_lookup_elem(&scope_obj, &k);
    return v && *v == SCOPE_UNMIRRORED;
}

#include "sets.bpf.h"

static __always_inline int t1_file_open(struct file *file)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = governed_current(cur);
    if (!p)
        return 0;
    struct dentry *d = BPF_CORE_READ(file, f_path.dentry);
    if (on_bpffs_node(d)) {
        refused(cur, p, SPR_BPFFS);
        return -EPERM;
    }
    __u32 fmode = BPF_CORE_READ(file, f_mode);
    __u32 fflags = BPF_CORE_READ(file, f_flags);
    bool write = (fmode & FMODE_WRITE) || (fflags & O_TRUNC);
    if (write && d) {
        __u32 why = write_refusal(cur, d);
        if (why) {
            refused(cur, p, why);
            return -EPERM;
        }
    }
    if (d) {
        int r = set_check(cur, p, d, write ? SOP_WRITE : SOP_READ);
        if (r)
            return r;
    }
    if (!sd_absent())
        return 0;
    struct obj_key k = {};
    switch (absent_open_kind(file, p, &k)) {
    case AO_SET:
        return absent_refuse(cur, p, ABS_REFUSE_SET, &k);
    case AO_DOC:
        return absent_refuse(cur, p, ABS_REFUSE_DOC, &k);
    case AO_WRITE:
        return absent_refuse(cur, p, ABS_REFUSE_WRITE, &k);
    default:
        return 0;
    }
}

SEC("lsm/file_open")
int BPF_PROG(sp_t1_file_open_lsm, struct file *file)
{
    return t1_file_open(file);
}

SEC("fmod_ret/security_file_open")
int BPF_PROG(sp_t1_file_open_fmod, struct file *file)
{
    return t1_file_open(file);
}

/*
 * An open that created its file (FMODE_CREATED: open(O_CREAT) on a local
 * filesystem creates through ->create or ->atomic_open, never vfs_create)
 * records it for a governed creator; in tier 2 it also kills governed openers
 * of raw block devices (A2) and kernel-control writes (A5) where fanotify
 * FAN_OPEN_PERM is unsupported by the kernel, and stops or kills in absent mode.
 */
SEC("fentry/security_file_open")
int BPF_PROG(sp_file_open, struct file *file)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = governed_current(cur);
    if (!p)
        return 0;
    __u32 fmode = BPF_CORE_READ(file, f_mode);
    if (fmode & FMODE_CREATED) {
        created(p, BPF_CORE_READ(file, f_inode));
        if (sd_absent()) {
            struct obj_key k = {};
            struct inode *inode = BPF_CORE_READ(file, f_inode);
            if (inode)
                obj_key_of(inode, &k, NULL);
            emit(EV_SP_ABSENT, cur, p->tree_id, p->flags, ABS_CREATE, &k);
        }
    }
    __u32 fflags = BPF_CORE_READ(file, f_flags);
    bool write = (fmode & FMODE_WRITE) || (fflags & O_TRUNC);
    if (resumed_by_other(p) && write) {
        struct obj_key rk = {};
        struct inode *inode = BPF_CORE_READ(file, f_inode);
        if (inode)
            obj_key_of(inode, &rk, NULL);
        absent_kill(cur, p, ABS_KILL_RESUMED, &rk);
        return 0;
    }
    if (tier1_progs)
        return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    struct dentry *d = BPF_CORE_READ(file, f_path.dentry);
    if (inode && is_blk(inode)) {
        set_refused(cur, p, 2, write ? SOP_WRITE : SOP_READ, 0, NULL);
        bpf_send_signal(SIGKILL);
        return 0;
    }
    if (write && d && kctl_match(d)) {
        refused(cur, p, SPR_KCTL);
        bpf_send_signal(SIGKILL);
        return 0;
    }
    if (!sd_absent())
        return 0;
    struct obj_key k = {};
    switch (absent_open_kind(file, p, &k)) {
    case AO_SET:
        absent_kill(cur, p, ABS_KILL_SET, &k);
        break;
    case AO_DOC:
        absent_kill(cur, p, ABS_KILL_DOC, &k);
        break;
    case AO_WRITE:
        absent_stop(cur, p, ABS_STOP_WRITE, &k);
        break;
    default:
        break;
    }
    return 0;
}

/*
 * A write through a held descriptor (inherited from a trusted parent, as in `prog >> ~/.bashrc`, or opened before
 * the process was governed) into a set member: the rule of a write-open, decided by the object and its directory
 * (two lookups; deeper subtrees and names are left to the open).
 */
static __always_inline int held_set_write(struct task_struct *cur, struct proc_trust *p, struct dentry *d)
{
    struct sets_cfg *c = scfg();
    if (!c || !c->loaded)
        return 0;
    struct inode *inode = BPF_CORE_READ(d, d_inode);
    if (!inode || !is_reg(inode))
        return 0;
    struct obj_key k = {};
    if (!obj_key_of(inode, &k, NULL))
        return 0;
    __u32 bits = 0;
    __u32 *m = bpf_map_lookup_elem(&protected_inode, &k);
    if (m)
        bits |= *m;
    /* a file directly in a protected subtree directory (/etc/cron.d/x, ~/.config/autostart/x.desktop) */
    struct dentry *up = parent_of(d);
    struct inode *ui = up ? BPF_CORE_READ(up, d_inode) : NULL;
    struct obj_key uk = {};
    if (ui && obj_key_of(ui, &uk, NULL)) {
        struct set_dir_val *v = bpf_map_lookup_elem(&protected_dir, &uk);
        if (v)
            bits |= v->subtree;
    }
    bits &= SM_BITS;
    if (!bits)
        return 0;
    bool own = false;
    if (bits & SM_CRED) {
        __u64 *t = bpf_map_lookup_elem(&tree_created, &k);
        own = t && *t == p->tree_id;
    }
    __u32 rule = set_rule(bits, SOP_WRITE, own, p->flags & PT_PKGFILE, task_rootcred(cur), false);
    if (!rule)
        return 0;
    set_refused(cur, p, rule, SOP_WRITE, bits, &k);
    return -EPERM;
}

/* Writes through inherited or received descriptors of kernel-control, kernel-code or cgroup v1 objects, and of
 * set members. */
static __always_inline int t1_file_permission(struct file *file, int mask)
{
    if (!(mask & MAY_WRITE))
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = governed_current(cur);
    if (!p)
        return 0;
    struct dentry *d = BPF_CORE_READ(file, f_path.dentry);
    if (!d)
        return 0;
    __u32 why = write_refusal(cur, d);
    if (why) {
        refused(cur, p, why);
        return -EPERM;
    }
    return held_set_write(cur, p, d);
}

SEC("lsm/file_permission")
int BPF_PROG(sp_t1_file_permission_lsm, struct file *file, int mask)
{
    return t1_file_permission(file, mask);
}

SEC("fmod_ret/security_file_permission")
int BPF_PROG(sp_t1_file_permission_fmod, struct file *file, int mask)
{
    return t1_file_permission(file, mask);
}

/* Every bpf() command from a governed process (design 1.11). */
static __always_inline int t1_bpf(void)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = governed_current(cur);
    if (!p)
        return 0;
    refused(cur, p, SPR_BPF);
    return -EPERM;
}

SEC("lsm/bpf")
int BPF_PROG(sp_t1_bpf_lsm, int cmd, union bpf_attr *attr, unsigned int size)
{
    return t1_bpf();
}

SEC("fmod_ret/security_bpf")
int BPF_PROG(sp_t1_bpf_fmod, int cmd, union bpf_attr *attr, unsigned int size)
{
    return t1_bpf();
}

/* /sys/fs/bpf, /sys/fs/cgroup (v1 and v2), /proc, /sys/kernel/security, and sysfs that holds them. */
static __always_inline bool kernel_fs(__u32 magic)
{
    return magic == BPF_FS_MAGIC || magic == CGROUP2_SUPER_MAGIC || magic == CGROUP_SUPER_MAGIC ||
           magic == PROC_SUPER_MAGIC || magic == SECURITYFS_MAGIC || magic == SYSFS_MAGIC;
}

/*
 * Mount changes are refused only to callers in the initial user namespace:
 * a caller in a child user namespace (a rootless container) changes mounts
 * of its own mount namespaces only, never the kernel filesystems sd uses.
 */
static __always_inline bool init_userns(struct task_struct *t)
{
    return BPF_CORE_READ(t, cred, user_ns, level) == 0;
}

static __always_inline int t1_mount_over(__u32 magic)
{
    if (!kernel_fs(magic))
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = governed_current(cur);
    if (!p || !init_userns(cur))
        return 0;
    refused(cur, p, SPR_MOUNT);
    return -EPERM;
}

/* A governed mount call refused whatever its target: mount moves, move_mount, pivot_root, remounts. */
static __always_inline int t1_refuse_governed(__u32 why)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = governed_current(cur);
    if (!p || !init_userns(cur))
        return 0;
    refused(cur, p, why);
    return -EPERM;
}

/*
 * A mount move takes a mount from under the eyes of every path rule (MF-2),
 * so it is refused whatever the target; other mounts over a kernel
 * filesystem are refused by the target.
 */
static __always_inline int t1_sb_mount(const struct path *path, unsigned long flags)
{
    if (flags & MS_MOVE)
        return t1_refuse_governed(SPR_PIVOT);
    return t1_mount_over(BPF_CORE_READ(path, dentry, d_sb, s_magic));
}

SEC("lsm/sb_mount")
int BPF_PROG(sp_t1_sb_mount_lsm, const char *dev_name, const struct path *path, const char *type,
             unsigned long flags)
{
    return t1_sb_mount(path, flags);
}

SEC("fmod_ret/security_sb_mount")
int BPF_PROG(sp_t1_sb_mount_fmod, const char *dev_name, const struct path *path, const char *type,
             unsigned long flags)
{
    return t1_sb_mount(path, flags);
}

/* A remount of a kernel filesystem: read-only bpffs or cgroupfs would stop sd's own writes (S-4). */
static __always_inline int t1_remount(struct super_block *sb)
{
    if (!kernel_fs(BPF_CORE_READ(sb, s_magic)))
        return 0;
    return t1_refuse_governed(SPR_REMOUNT);
}

SEC("lsm/sb_remount")
int BPF_PROG(sp_t1_sb_remount_lsm, struct super_block *sb, void *mnt_opts)
{
    return t1_remount(sb);
}

SEC("fmod_ret/security_sb_remount")
int BPF_PROG(sp_t1_sb_remount_fmod, struct super_block *sb, void *mnt_opts)
{
    return t1_remount(sb);
}

SEC("lsm/sb_pivotroot")
int BPF_PROG(sp_t1_sb_pivotroot_lsm, const struct path *old_path, const struct path *new_path)
{
    return t1_refuse_governed(SPR_PIVOT);
}

SEC("fmod_ret/security_sb_pivotroot")
int BPF_PROG(sp_t1_sb_pivotroot_fmod, const struct path *old_path, const struct path *new_path)
{
    return t1_refuse_governed(SPR_PIVOT);
}

SEC("lsm/sb_umount")
int BPF_PROG(sp_t1_sb_umount_lsm, struct vfsmount *mnt)
{
    return t1_mount_over(BPF_CORE_READ(mnt, mnt_sb, s_magic));
}

SEC("fmod_ret/security_sb_umount")
int BPF_PROG(sp_t1_sb_umount_fmod, struct vfsmount *mnt)
{
    return t1_mount_over(BPF_CORE_READ(mnt, mnt_sb, s_magic));
}

/* Every governed move_mount (MF-2): with the new mount API it is also how a detached tree is attached. */
SEC("lsm/move_mount")
int BPF_PROG(sp_t1_move_mount_lsm, const struct path *from_path, const struct path *to_path)
{
    return t1_refuse_governed(SPR_PIVOT);
}

SEC("fmod_ret/security_move_mount")
int BPF_PROG(sp_t1_move_mount_fmod, const struct path *from_path, const struct path *to_path)
{
    return t1_refuse_governed(SPR_PIVOT);
}

/* A new name under a kernel-code subtree (create, mkdir, mknod, symlink, link target directory). */
static __always_inline int t1_new_name(struct dentry *dentry, __u32 op)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = governed_current(cur);
    if (!p || !dentry)
        return 0;
    /* create, mkdir, mknod, symlink or link below the prx-sd node: a planted symlink would steer sd's unpin (MF-1) */
    if (on_bpffs_node(dentry)) {
        refused(cur, p, SPR_BPFFS);
        return -EPERM;
    }
    if (kcode_dir(BPF_CORE_READ(dentry, d_parent))) {
        refused(cur, p, SPR_KCODE);
        return -EPERM;
    }
    return set_check(cur, p, dentry, op);
}

SEC("lsm/inode_create")
int BPF_PROG(sp_t1_inode_create_lsm, struct inode *dir, struct dentry *dentry)
{
    return t1_new_name(dentry, SOP_CREATE);
}

SEC("fmod_ret/security_inode_create")
int BPF_PROG(sp_t1_inode_create_fmod, struct inode *dir, struct dentry *dentry)
{
    return t1_new_name(dentry, SOP_CREATE);
}

SEC("lsm/inode_mkdir")
int BPF_PROG(sp_t1_inode_mkdir_lsm, struct inode *dir, struct dentry *dentry)
{
    return t1_new_name(dentry, SOP_CREATE);
}

SEC("fmod_ret/security_inode_mkdir")
int BPF_PROG(sp_t1_inode_mkdir_fmod, struct inode *dir, struct dentry *dentry)
{
    return t1_new_name(dentry, SOP_CREATE);
}

SEC("lsm/inode_mknod")
int BPF_PROG(sp_t1_inode_mknod_lsm, struct inode *dir, struct dentry *dentry)
{
    return t1_new_name(dentry, SOP_CREATE);
}

SEC("fmod_ret/security_inode_mknod")
int BPF_PROG(sp_t1_inode_mknod_fmod, struct inode *dir, struct dentry *dentry)
{
    return t1_new_name(dentry, SOP_CREATE);
}

SEC("lsm/inode_symlink")
int BPF_PROG(sp_t1_inode_symlink_lsm, struct inode *dir, struct dentry *dentry)
{
    return t1_new_name(dentry, SOP_CREATE);
}

SEC("fmod_ret/security_inode_symlink")
int BPF_PROG(sp_t1_inode_symlink_fmod, struct inode *dir, struct dentry *dentry)
{
    return t1_new_name(dentry, SOP_CREATE);
}

static __always_inline int t1_link(struct dentry *old_dentry, struct dentry *new_dentry)
{
    int r = t1_new_name(new_dentry, SOP_LINK_INTO);
    if (r)
        return r;
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = governed_current(cur);
    if (!p)
        return 0;
    if (on_bpffs_node(old_dentry)) {
        refused(cur, p, SPR_BPFFS);
        return -EPERM;
    }
    if (kcode_object(old_dentry)) {
        refused(cur, p, SPR_KCODE);
        return -EPERM;
    }
    return set_check(cur, p, old_dentry, SOP_LINK);
}

/*
 * chmod of a pin or directory below the prx-sd node, or of a kernel-code
 * object (MF-1). chown is not hooked: its kuid_t and kgid_t arguments are
 * passed by value, which trampolines accept only from 6.1, and a pin handed
 * to another uid is still only reachable through bpf(), refused above.
 */
static __always_inline int t1_chmod(const struct path *path)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = governed_current(cur);
    if (!p)
        return 0;
    struct dentry *d = BPF_CORE_READ(path, dentry);
    if (on_bpffs_node(d)) {
        refused(cur, p, SPR_BPFFS);
        return -EPERM;
    }
    if (kcode_object(d)) {
        refused(cur, p, SPR_KCODE);
        return -EPERM;
    }
    return 0;
}

SEC("lsm/path_chmod")
int BPF_PROG(sp_t1_path_chmod_lsm, const struct path *path)
{
    return t1_chmod(path);
}

SEC("fmod_ret/security_path_chmod")
int BPF_PROG(sp_t1_path_chmod_fmod, const struct path *path)
{
    return t1_chmod(path);
}

SEC("lsm/inode_link")
int BPF_PROG(sp_t1_inode_link_lsm, struct dentry *old_dentry, struct inode *dir, struct dentry *new_dentry)
{
    return t1_link(old_dentry, new_dentry);
}

SEC("fmod_ret/security_inode_link")
int BPF_PROG(sp_t1_inode_link_fmod, struct dentry *old_dentry, struct inode *dir, struct dentry *new_dentry)
{
    return t1_link(old_dentry, new_dentry);
}

/*
 * Removing a name: the prx-sd node of bpffs (an unpinned link detaches its
 * program), a kernel-code object, an object in the mirror lag, and while
 * absent a pre-existing object on a versioned filesystem.
 */
static __always_inline int t1_remove(struct dentry *dentry, __u32 op)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = governed_current(cur);
    if (!p || !dentry)
        return 0;
    if (on_bpffs_node(dentry)) {
        refused(cur, p, SPR_BPFFS);
        return -EPERM;
    }
    if (kcode_object(dentry)) {
        refused(cur, p, SPR_KCODE);
        return -EPERM;
    }
    struct inode *inode = BPF_CORE_READ(dentry, d_inode);
    if (unmirrored(inode)) {
        refused(cur, p, SPR_MIRROR);
        return -EPERM;
    }
    int r = set_check(cur, p, dentry, op);
    if (r)
        return r;
    struct obj_key k = {};
    if (sd_absent() && pre_existing_versioned(inode, &k))
        return absent_refuse(cur, p, ABS_REFUSE_UNLINK, &k);
    return 0;
}

SEC("lsm/inode_unlink")
int BPF_PROG(sp_t1_inode_unlink_lsm, struct inode *dir, struct dentry *dentry)
{
    return t1_remove(dentry, SOP_UNLINK);
}

SEC("fmod_ret/security_inode_unlink")
int BPF_PROG(sp_t1_inode_unlink_fmod, struct inode *dir, struct dentry *dentry)
{
    return t1_remove(dentry, SOP_UNLINK);
}

SEC("lsm/inode_rmdir")
int BPF_PROG(sp_t1_inode_rmdir_lsm, struct inode *dir, struct dentry *dentry)
{
    return t1_remove(dentry, SOP_RMDIR);
}

SEC("fmod_ret/security_inode_rmdir")
int BPF_PROG(sp_t1_inode_rmdir_fmod, struct inode *dir, struct dentry *dentry)
{
    return t1_remove(dentry, SOP_RMDIR);
}

/*
 * A rename: the object renamed and the name renamed into or over. The LSM
 * hook sees RENAME_EXCHANGE as two calls (security_inode_rename calls it
 * once each way); the fmod_ret program sees one call with the flags and
 * checks both ways itself (`exchange`).
 */
#define RENAME_EXCHANGE (1 << 1)
static __always_inline int t1_rename(struct dentry *old_dentry, struct dentry *new_dentry, bool exchange)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = governed_current(cur);
    if (!p)
        return 0;
    if (on_bpffs_node(old_dentry) || on_bpffs_node(new_dentry)) {
        refused(cur, p, SPR_BPFFS);
        return -EPERM;
    }
    if (kcode_object(old_dentry) || kcode_dir(BPF_CORE_READ(new_dentry, d_parent)) || kcode_object(new_dentry)) {
        refused(cur, p, SPR_KCODE);
        return -EPERM;
    }
    struct inode *src = BPF_CORE_READ(old_dentry, d_inode);
    struct inode *dst = BPF_CORE_READ(new_dentry, d_inode);
    if (unmirrored(src) || unmirrored(dst)) {
        refused(cur, p, SPR_MIRROR);
        return -EPERM;
    }
    int r = set_check(cur, p, old_dentry, SOP_RENAME);
    if (!r)
        r = set_check(cur, p, new_dentry, SOP_INTO);
    if (!r && exchange)
        r = set_check(cur, p, new_dentry, SOP_RENAME);
    if (!r && exchange)
        r = set_check(cur, p, old_dentry, SOP_INTO);
    if (r)
        return r;
    if (!sd_absent())
        return 0;
    struct obj_key k = {};
    if (pre_existing_versioned(src, &k) || pre_existing_versioned(dst, &k))
        return absent_refuse(cur, p, ABS_REFUSE_RENAME, &k);
    return 0;
}

SEC("lsm/inode_rename")
int BPF_PROG(sp_t1_inode_rename_lsm, struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir,
             struct dentry *new_dentry)
{
    return t1_rename(old_dentry, new_dentry, false);
}

SEC("fmod_ret/security_inode_rename")
int BPF_PROG(sp_t1_inode_rename_fmod, struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir,
             struct dentry *new_dentry, unsigned int flags)
{
    return t1_rename(old_dentry, new_dentry, flags & RENAME_EXCHANGE);
}

/*
 * Tier 1 truncate (S-1): a set object by its rules (a write); refused while
 * absent for a pre-existing file; a resumed process is killed.
 */
static __always_inline int t1_truncate(struct dentry *d)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = governed_current(cur);
    struct inode *inode = d ? BPF_CORE_READ(d, d_inode) : NULL;
    if (!p || !inode)
        return 0;
    struct obj_key k = {};
    if (resumed_by_other(p)) {
        obj_key_of(inode, &k, NULL);
        absent_kill(cur, p, ABS_KILL_RESUMED, &k);
        return -EPERM;
    }
    int r = set_check(cur, p, d, SOP_WRITE);
    if (r)
        return r;
    if (!sd_absent() || !is_reg(inode))
        return 0;
    if (pre_existing_versioned(inode, &k))
        return absent_refuse(cur, p, ABS_REFUSE_TRUNC, &k);
    return 0;
}

SEC("lsm/path_truncate")
int BPF_PROG(sp_t1_path_truncate_lsm, const struct path *path)
{
    return t1_truncate(BPF_CORE_READ(path, dentry));
}

SEC("fmod_ret/security_path_truncate")
int BPF_PROG(sp_t1_path_truncate_fmod, const struct path *path)
{
    return t1_truncate(BPF_CORE_READ(path, dentry));
}

SEC("lsm/file_truncate")
int BPF_PROG(sp_t1_file_truncate_lsm, struct file *file)
{
    return t1_truncate(BPF_CORE_READ(file, f_path.dentry));
}

SEC("fmod_ret/security_file_truncate")
int BPF_PROG(sp_t1_file_truncate_fmod, struct file *file)
{
    return t1_truncate(BPF_CORE_READ(file, f_path.dentry));
}

/*
 * Governed root may reach root-owned listeners only on the allow list, or
 * listeners of its own tree (R3-6, Lead decision 3). "Root-owned" is a
 * listener created by a uid at or below sp_cfg.sys_uid_max (sk_uid: PID 1
 * for socket-activated daemons). Path sockets are matched by their
 * directory's object key and name; abstract and unbound ones are never on
 * the allow list.
 */
static __always_inline int t1_peer(struct sock *other)
{
    if (!other)
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = governed_current(cur);
    if (!p || !task_rootcred(cur))
        return 0;
    __u32 zero = 0;
    struct sp_cfg *sc = bpf_map_lookup_elem(&sp_cfg, &zero);
    if (!sc || !(sc->flags & SPCF_ENFORCE_SOCKETS))
        return 0;
    __u32 owner = BPF_CORE_READ(other, sk_uid.val);
    if (owner > sc->sys_uid_max)
        return 0;
    __u64 sk = (__u64)other;
    __u64 *tree = bpf_map_lookup_elem(&listen_tree, &sk);
    if (tree && *tree == p->tree_id)
        return 0;
    struct unix_sock *u = (void *)other;
    struct dentry *d = BPF_CORE_READ(u, path.dentry);
    if (d) {
        struct sock_key key = {};
        struct inode *dir = BPF_CORE_READ(d, d_parent, d_inode);
        if (dir && obj_key_of(dir, &key.dir, NULL)) {
            key.name_hash = name_hash(BPF_CORE_READ(d, d_name.name));
            if (bpf_map_lookup_elem(&sock_allow, &key))
                return 0;
        }
    }
    refused(cur, p, SPR_SOCKET);
    return -EPERM;
}

SEC("lsm/unix_stream_connect")
int BPF_PROG(sp_t1_unix_connect_lsm, struct sock *sock, struct sock *other, struct sock *newsk)
{
    return t1_peer(other);
}

SEC("fmod_ret/security_unix_stream_connect")
int BPF_PROG(sp_t1_unix_connect_fmod, struct sock *sock, struct sock *other, struct sock *newsk)
{
    return t1_peer(other);
}

SEC("lsm/unix_may_send")
int BPF_PROG(sp_t1_unix_send_lsm, struct socket *sock, struct socket *other)
{
    return t1_peer(BPF_CORE_READ(other, sk));
}

SEC("fmod_ret/security_unix_may_send")
int BPF_PROG(sp_t1_unix_send_fmod, struct socket *sock, struct socket *other)
{
    return t1_peer(BPF_CORE_READ(other, sk));
}

/* ── Conservative reconstruction (design 1.11) ───────────────────────── */

/* Every thread-group leader with its parent, start time, entry and executable facts. */
SEC("iter/task")
int sp_recon_dump(struct bpf_iter__task *ctx)
{
    struct seq_file *seq = ctx->meta->seq;
    struct task_struct *task = ctx->task;
    if (!task)
        return 0;
    if (task->group_leader != task)
        return 0;
    struct taint_cfg *c = cfg();
    if (!c || !task_in_scope(task, c))
        return 0;
    struct recon_rec r = {};
    r.tgid = BPF_CORE_READ(task, tgid);
    r.ppid = BPF_CORE_READ(task, real_parent, tgid);
    r.start_boottime = BPF_CORE_READ(task, start_boottime);
    r.uid = task_uid(task);
    r.kthread = (BPF_CORE_READ(task, flags) & PF_KTHREAD) ? 1 : 0;
    struct proc_trust *t = trust_get(task, false);
    if (t) {
        r.has_entry = 1;
        r.flags = t->flags;
        r.tree_id = t->tree_id;
    }
    struct file *exe = BPF_CORE_READ(task, mm, exe_file);
    if (exe) {
        struct inode *inode = BPF_CORE_READ(exe, f_inode);
        if (inode) {
            __u32 fs_flags = 0;
            r.exe_has_key = obj_key_of(inode, &r.exe, &fs_flags) ? 1 : 0;
            r.exe_fs_flags = fs_flags;
            r.exe_ctime_ns = inode_ctime_ns(inode);
            r.exe_size = BPF_CORE_READ(inode, i_size);
            int writers = BPF_CORE_READ(inode, i_writecount.counter);
            r.exe_writers = writers > 0 ? (__u32)writers : 0;
            r.exe_reg = is_reg(inode) ? 1 : 0;
            r.exe_nlink = BPF_CORE_READ(inode, __i_nlink);
            r.exe_uid = BPF_CORE_READ(inode, i_uid.val);
        }
    }
    bpf_seq_write(seq, &r, sizeof(r));
    return 0;
}

/*
 * A process forked by a planned process while the reconstruction runs (S-3):
 * it would be missed between the dump and the apply, so it joins the plan
 * with its parent's tree, as a member. The service keeps the plan entries
 * until the reconstruction ends and applies until no entry is left undone.
 */
SEC("tp_btf/sched_process_fork")
int BPF_PROG(sp_recon_fork, struct task_struct *parent, struct task_struct *child)
{
    if (BPF_CORE_READ(child, pid) != BPF_CORE_READ(child, tgid))
        return 0; /* a thread: the process is already planned */
    __u32 ptgid = BPF_CORE_READ(parent, tgid);
    struct recon_ent *e = bpf_map_lookup_elem(&recon_plan, &ptgid);
    if (!e)
        return 0;
    struct recon_ent ce = {};
    ce.start_boottime = BPF_CORE_READ(child, start_boottime);
    ce.tree_id = e->tree_id;
    ce.bits = e->bits;
    __u32 ctgid = BPF_CORE_READ(child, tgid);
    bpf_map_update_elem(&recon_plan, &ctgid, &ce, BPF_NOEXIST);
    return 0;
}

/* Applies the plan: entry, tree, count, tree state; a root raises EV_TREE_NEW so the service places it. */
SEC("iter/task")
int sp_recon_apply(struct bpf_iter__task *ctx)
{
    struct task_struct *task = ctx->task;
    if (!task)
        return 0;
    if (task->group_leader != task)
        return 0;
    struct taint_cfg *c = cfg();
    if (!c || !task_in_scope(task, c))
        return 0;
    __u32 tgid = BPF_CORE_READ(task, tgid);
    struct recon_ent *e = bpf_map_lookup_elem(&recon_plan, &tgid);
    if (!e || e->done)
        return 0;
    if (e->start_boottime != BPF_CORE_READ(task, start_boottime))
        return 0;
    e->done = 1;
    struct proc_trust *p = trust_get(task, true);
    if (!p) {
        e->result = -ENOMEM;
        return 0;
    }
    if (governed(p->flags)) {
        e->result = 1;
        return 0;
    }
    __u64 tree = e->tree_id;
    __sync_val_compare_and_swap(&p->tree_id, 0, tree);
    tree = p->tree_id;
    __sync_fetch_and_or(&p->flags, e->bits & PT_GOVERNED_MASK);
    if (task_rootcred(task))
        __sync_fetch_and_or(&p->flags, PT_ROOTCRED);
    struct tree_state ts = {};
    ts.uid = task_uid(task);
    bpf_map_update_elem(&tree_state, &tree, &ts, BPF_NOEXIST);
    count_member(p);
    if (e->root)
        emit(EV_TREE_NEW, task, tree, p->flags, RECON_AUX, NULL);
    e->result = 0;
    return 0;
}
