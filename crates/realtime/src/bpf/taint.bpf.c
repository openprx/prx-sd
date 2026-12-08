// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//
// prx-sd B0 core in-kernel taint (batch B0-L2).
//
// Design: docs/plans/P000-B0-default-protection-design.md, revision 6:
//   1.2  object key in the kernel (fs index, btrfs subvolume, inode, generation)
//   1.4  process trust state on the thread-group leader (task storage), atomic
//        OR updates, exec from a non-leader thread (copy at
//        security_bprm_creds_for_exec, exec-window flags on the exec'ing
//        thread, merge at fentry/release_task inside de_thread), fail closed
//        when an entry cannot be created
//   1.5  TR-1 (fork), TR-2 (sticky across exec), TR-3 (every binfmt level),
//        TR-6 plumbing (governed-flag helper), TR-7 (trusted_inode cleared on
//        write-open, gov_written events), TR-8 (setuid), TR-10 (exit)
//   1.10 tier 1 refusals that keep a tree in its cgroup: governed write-opens
//        of cgroupfs control files, CLONE_INTO_CGROUP
//
// Readers read the leader's entry. Writers in the exec window of a non-leader
// thread write the exec'ing thread's own entry (design 1.4, N1).

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "taint.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define EPERM 1
#define ENOMEM 12
#define SIGKILL 9
#define CLONE_THREAD 0x00010000ULL
#define CLONE_INTO_CGROUP 0x200000000ULL
#define FMODE_READ 0x1
#define FMODE_WRITE 0x2
#define O_TRUNC 00001000
#define MAY_WRITE 0x2
#define S_IFMT 00170000
#define S_IFREG 0100000
#define BTRFS_SUPER_MAGIC 0x9123683E
#define CGROUP2_SUPER_MAGIC 0x63677270

/* ── Load-time configuration (set by the loader before load) ─────────── */

/* 1: proc_trust is BPF task storage (authoritative); 0: fallback hash (1.8). */
const volatile __u32 use_task_storage = 1;
/* Capacity of the fallback hash; forks are refused in tier 1 when it is full. */
const volatile __u32 fb_cap = 1;
/* 1 when the btrfs subvolume key program may run (KC-14 probe). */
const volatile __u32 btrfs_key_ok = 0;

/* ── Maps (all pinned by the loader under /sys/fs/bpf/prx-sd/v<layout>/) ─ */

struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct proc_trust);
} proc_trust SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1); /* resized by the loader to min(pid_max, 4194304) */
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

/* Live member count per tree (TR-10: a tree ends when its last member exits). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 262144);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, __u64);
    __type(value, __s64);
} tree_members SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 2097152);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct obj_key);
    __type(value, struct trusted_val);
} trusted_inode SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct open_intent_key);
    __type(value, __u32);
} open_intent SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32); /* sb->s_dev */
    __type(value, struct fs_entry);
} fs_index SEC(".maps");

/* Children whose entry could not be created: killed at their first hooked
 * operation (M15). Preallocated so that inserting does not allocate. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);   /* tid of the child (its tgid) */
    __type(value, __u64); /* start_boottime */
} orphan SEC(".maps");

/* Suppresses repeated gov_written events for one (object, tree). */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct obj_key);
    __type(value, __u64);
} gov_seen SEC(".maps");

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

/* The critical ring (design 1.10): tree creation and end, gov_written,
 * placement requests, fail-closed records. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} crit_ring SEC(".maps");

/* ── CO-RE flavours for fields that moved between kernels ────────────── */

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

/* btrfs lives in module BTF (KC-14). */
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

static __always_inline struct taint_cfg *cfg(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&taint_cfg, &zero);
}

static __always_inline bool governed(__u32 flags)
{
    return (flags & PT_GOVERNED_MASK) != 0;
}

/* Governed only through PT_INTERP_PENDING (placement waits, design 1.4). */
static __always_inline bool pending_only(__u32 flags)
{
    return (flags & PT_GOVERNED_MASK) == PT_INTERP_PENDING;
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

/* tree_id = hash(root tgid, root start_boottime, boot id), never 0 (1.4). */
static __always_inline __u64 tree_id_of(struct task_struct *t)
{
    struct taint_cfg *c = cfg();
    __u64 boot = c ? c->boot_id : 0;
    __u64 tgid = (__u64)BPF_CORE_READ(t, tgid);
    __u64 start = BPF_CORE_READ(t, start_boottime);
    __u64 id = mix64(mix64(tgid ^ boot) ^ start);
    return id ? id : 1;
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
    /* kernel_cap_t is one u64 from 6.3 and two u32 before; both are 8 bytes. */
    bpf_core_read(&caps, sizeof(caps), &cr->cap_effective);
    return euid == 0 || caps != 0;
}

/* ── Object key (design 1.2) ─────────────────────────────────────────── */

static __always_inline __s64 inode_ctime_ns(struct inode *inode)
{
    __s64 sec = 0;
    __s64 nsec = 0;
    if (bpf_core_field_exists(struct inode___611, i_ctime_sec)) {
        struct inode___611 *i = (void *)inode;
        sec = BPF_CORE_READ(i, i_ctime_sec);
        nsec = BPF_CORE_READ(i, i_ctime_nsec);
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

/* Fills `k`; returns false when the superblock is not in fs_index. */
static __always_inline bool obj_key_of(struct inode *inode, struct obj_key *k)
{
    struct super_block *sb = BPF_CORE_READ(inode, i_sb);
    __u32 dev = BPF_CORE_READ(sb, s_dev);
    struct fs_entry *fe = bpf_map_lookup_elem(&fs_index, &dev);
    if (!fe)
        return false;
    k->fs = fe->fs;
    k->ino = BPF_CORE_READ(inode, i_ino);
    k->gen = (fe->flags & FS_HAS_GEN) ? BPF_CORE_READ(inode, i_generation) : 0;
    k->subvol = 0;
    if (BPF_CORE_READ(sb, s_magic) == BTRFS_SUPER_MAGIC)
        k->subvol = btrfs_subvol(inode);
    return true;
}

static __always_inline bool is_reg(struct inode *inode)
{
    __u16 mode = BPF_CORE_READ(inode, i_mode);
    return (mode & S_IFMT) == S_IFREG;
}

/*
 * True when `file` is a trusted identity for a process of `uid`: present in
 * trusted_inode with the same ctime and size (design 1.2, TR-3). Anything
 * else, including a superblock missing from fs_index, is untrusted.
 */
static __always_inline bool file_trusted(struct file *file, __u32 uid)
{
    struct obj_key k = {};
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode || !is_reg(inode))
        return false;
    if (!obj_key_of(inode, &k))
        return false;
    struct trusted_val *tv = bpf_map_lookup_elem(&trusted_inode, &k);
    if (!tv)
        return false;
    if (tv->ctime_ns != inode_ctime_ns(inode))
        return false;
    if (tv->size != (__u64)BPF_CORE_READ(inode, i_size))
        return false;
    if (tv->class == TC_UNTRUSTED)
        return false;
    if (tv->class == TC_USER_ALLOWED && tv->uid != TRUST_ANY_UID && tv->uid != uid)
        return false;
    return true;
}

/* ── Ring events ─────────────────────────────────────────────────────── */

static __always_inline bool emit(__u32 kind, struct task_struct *t, __u64 tree, __u32 flags, __u32 aux,
                                 const struct obj_key *obj)
{
    struct taint_event *e = bpf_ringbuf_reserve(&crit_ring, sizeof(*e), 0);
    if (!e) {
        cnt_add(CNT_CRIT_DROPS, 1);
        return false;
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
        e->obj.gen = 0;
        e->obj.subvol = 0;
        e->obj.ino = 0;
    }
    bpf_ringbuf_submit(e, 0);
    return true;
}

/* ── proc_trust access (design 1.4) ──────────────────────────────────── */

static __always_inline struct proc_trust *trust_get(struct task_struct *t, bool create)
{
    if (use_task_storage)
        return bpf_task_storage_get(&proc_trust, t, 0, create ? BPF_LOCAL_STORAGE_GET_F_CREATE : 0);

    /* Fallback: keyed by thread id, checked against start_boottime. */
    __u32 tid = BPF_CORE_READ(t, pid);
    __u64 start = BPF_CORE_READ(t, start_boottime);
    struct proc_trust_fb *fb = bpf_map_lookup_elem(&proc_trust_fb, &tid);
    if (fb) {
        if (fb->start_boottime == start)
            return &fb->t;
        if (!create)
            return NULL; /* stale entry of a reused id (test stale_entry_rejected_after_pid_reuse) */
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

static __always_inline void trust_delete_fb(struct task_struct *t)
{
    if (use_task_storage)
        return;
    __u32 tid = BPF_CORE_READ(t, pid);
    __u64 start = BPF_CORE_READ(t, start_boottime);
    struct proc_trust_fb *fb = bpf_map_lookup_elem(&proc_trust_fb, &tid);
    if (fb && fb->start_boottime == start) {
        if (bpf_map_delete_elem(&proc_trust_fb, &tid) == 0)
            cnt_add(CNT_FB_USED, -1);
    }
}

static __always_inline struct task_struct *leader_of(struct task_struct *t)
{
    return t->group_leader;
}

/* The entry the readers use: the thread-group leader's. */
static __always_inline struct proc_trust *trust_of_group(struct task_struct *t)
{
    struct task_struct *l = leader_of(t);
    if (!l)
        return NULL;
    return trust_get(l, false);
}

static __always_inline __u32 group_flags(struct task_struct *t)
{
    struct proc_trust *p = trust_of_group(t);
    return p ? p->flags : 0;
}

/* ── Orphans: children without an entry (M15) ────────────────────────── */

static __always_inline void orphan_add(struct task_struct *child)
{
    __u32 tid = BPF_CORE_READ(child, pid);
    __u64 start = BPF_CORE_READ(child, start_boottime);
    if (bpf_map_update_elem(&orphan, &tid, &start, BPF_ANY) == 0)
        cnt_add(CNT_ORPHANS, 1);
    cnt_add(CNT_FAIL_CLOSED, 1);
    emit(EV_FAIL_CLOSED, child, 0, 0, 0, NULL);
}

/* SIGKILLs `cur` and returns true when its group leader is a recorded orphan. */
static __always_inline bool orphan_kill(struct task_struct *cur)
{
    if (cnt_get(CNT_ORPHANS) <= 0)
        return false;
    struct task_struct *l = leader_of(cur);
    if (!l)
        return false;
    __u32 tid = BPF_CORE_READ(l, pid);
    __u64 *start = bpf_map_lookup_elem(&orphan, &tid);
    if (!start)
        return false;
    if (*start != BPF_CORE_READ(l, start_boottime)) {
        /* A recycled id: the orphan is gone. */
        if (bpf_map_delete_elem(&orphan, &tid) == 0)
            cnt_add(CNT_ORPHANS, -1);
        return false;
    }
    bpf_send_signal(SIGKILL);
    return true;
}

/* ── Governed-flag helper (TR-6 plumbing, S3-1) ──────────────────────── */

/* Starts a tree for `t` (a leader with entry `p`) when it has none. */
static __always_inline void tree_start(struct task_struct *t, struct proc_trust *p)
{
    if (p->tree_id)
        return;
    __u64 id = tree_id_of(t);
    /* Two threads may race here (fork from two threads of a pending process). */
    if (__sync_val_compare_and_swap(&p->tree_id, 0, id) != 0)
        return;
    struct tree_state ts = {};
    ts.uid = task_uid(t);
    bpf_map_update_elem(&tree_state, &id, &ts, BPF_NOEXIST);
    __s64 one = 1;
    if (bpf_map_update_elem(&tree_members, &id, &one, BPF_NOEXIST) != 0) {
        __s64 *m = bpf_map_lookup_elem(&tree_members, &id);
        if (m)
            __sync_fetch_and_add(m, 1);
    }
    emit(EV_TREE_NEW, t, id, p->flags, 0, NULL);
}

/*
 * ORs governed flags into the entry of leader `t` and gives it a tree when it
 * becomes governed without one. Shared by TR-3 and the hijack, interpreter,
 * network and package-manager rules of later batches (TR-6 plumbing).
 */
static __always_inline void add_governed(struct task_struct *t, struct proc_trust *p, __u32 bits)
{
    __u32 before = __sync_fetch_and_or(&p->flags, bits);
    __u32 after = before | bits;
    if (!governed(after))
        return;
    if (!p->tree_id) {
        tree_start(t, p);
        return;
    }
    /* A pending-only tree gained another governed flag: place it now. */
    if (pending_only(before) && !pending_only(after))
        emit(EV_PLACE_NOW, t, p->tree_id, after, 0, NULL);
}

/* ── TR-1: fork (both tiers) ─────────────────────────────────────────── */

SEC("tp_btf/sched_process_fork")
int BPF_PROG(taint_fork, struct task_struct *parent, struct task_struct *child)
{
    if (BPF_CORE_READ(child, tgid) == BPF_CORE_READ(parent, tgid))
        return 0; /* CLONE_THREAD: the leader's entry already covers it */

    if (orphan_kill(parent))
        return 0;

    struct task_struct *pl = leader_of(parent);
    if (!pl)
        return 0;
    struct proc_trust *pt = trust_get(pl, false);
    if (!pt)
        return 0;

    __u32 pflags = pt->flags;
    __u32 copy = pflags & ~PT_FORK_NOCOPY;
    /* TR-4 (d): an operand still unbound at the first fork governs the children. */
    if (pflags & PT_INTERP_PENDING) {
        add_governed(pl, pt, PT_INTERP);
        copy |= PT_INTERP;
    }
    __u64 tree = pt->tree_id;
    if (!copy && !tree)
        return 0;

    struct proc_trust *ct = trust_get(child, true);
    if (!ct) {
        if (governed(copy))
            orphan_add(child);
        return 0;
    }
    ct->tree_id = tree;
    ct->root_ident_slot = pt->root_ident_slot;
    __sync_fetch_and_or(&ct->flags, copy);
    if (tree && governed(copy)) {
        __s64 *m = bpf_map_lookup_elem(&tree_members, &tree);
        if (m)
            __sync_fetch_and_add(m, 1);
    }
    return 0;
}

/* ── Tier 1: fork refusal for a missing entry, CLONE_INTO_CGROUP (1.4, 1.10) ── */

static __always_inline int t1_task_alloc(struct task_struct *task, unsigned long clone_flags)
{
    if (clone_flags & CLONE_THREAD)
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *pt = trust_of_group(cur);
    if (!pt || !governed(pt->flags))
        return 0;
    if ((__u64)clone_flags & CLONE_INTO_CGROUP)
        return -EPERM;
    if (use_task_storage) {
        if (!bpf_task_storage_get(&proc_trust, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE)) {
            cnt_add(CNT_FORK_REFUSED, 1);
            return -ENOMEM;
        }
    } else if (cnt_get(CNT_FB_USED) >= (__s64)fb_cap) {
        cnt_add(CNT_FORK_REFUSED, 1);
        return -ENOMEM;
    }
    return 0;
}

SEC("lsm/task_alloc")
int BPF_PROG(taint_t1_task_alloc_lsm, struct task_struct *task, unsigned long clone_flags, int ret)
{
    if (ret)
        return ret;
    return t1_task_alloc(task, clone_flags);
}

SEC("fmod_ret/security_task_alloc")
int BPF_PROG(taint_t1_task_alloc_fmod, struct task_struct *task, unsigned long clone_flags, int ret)
{
    if (ret)
        return ret;
    return t1_task_alloc(task, clone_flags);
}

/* ── Exec (TR-2, TR-3, TR-8; design 1.4 exec from a non-leader thread) ── */

/*
 * Before de_thread: a non-leader thread copies the leader's entry onto its
 * own (an optimisation since revision 5; release_task merges anyway), and the
 * exec target's pending flag is cleared so a failed exec leaves none (R5-2).
 */
SEC("fentry/security_bprm_creds_for_exec")
int BPF_PROG(taint_bprm_creds, struct linux_binprm *bprm)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct task_struct *l = leader_of(cur);
    if (!l)
        return 0;

    if (cur != l) {
        struct proc_trust *lt = trust_get(l, false);
        struct proc_trust *ct = trust_get(cur, lt != NULL);
        if (lt && !ct) {
            if (governed(lt->flags))
                orphan_add(cur);
            return 0;
        }
        if (ct) {
            if (lt) {
                ct->tree_id = lt->tree_id;
                ct->root_ident_slot = lt->root_ident_slot;
                ct->cwd_ino = lt->cwd_ino;
                __builtin_memcpy(ct->operand_chain, lt->operand_chain, sizeof(ct->operand_chain));
                ct->flags = lt->flags & ~PT_EXEC_UNTRUSTED;
            } else {
                /* A stale own entry left by an earlier failed exec. */
                ct->tree_id = 0;
                ct->flags = 0;
            }
        }
        return 0;
    }

    struct proc_trust *p = trust_get(cur, false);
    if (p)
        __sync_fetch_and_and(&p->flags, ~PT_EXEC_UNTRUSTED);
    return 0;
}

/* Every binfmt level: the script, a binfmt_misc target, then each interpreter (KC-9). */
SEC("fentry/security_bprm_check")
int BPF_PROG(taint_bprm_check, struct linux_binprm *bprm)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct file *file = bprm->file;
    if (!file)
        return 0;
    bool untrusted = !file_trusted(file, task_uid(cur));

    struct taint_cfg *c = cfg();
    if (c && (c->flags & CFG_TRACE_BPRM)) {
        struct obj_key k = {};
        struct inode *inode = BPF_CORE_READ(file, f_inode);
        if (inode)
            obj_key_of(inode, &k);
        emit(EV_BPRM_LEVEL, cur, 0, 0, untrusted ? 1 : 0, &k);
    }
    if (!untrusted)
        return 0;

    /* Exec-window writes go to the exec'ing thread's own entry (N1). */
    struct task_struct *l = leader_of(cur);
    struct task_struct *target = (l && cur != l) ? cur : l;
    if (!target)
        return 0;
    struct proc_trust *p = trust_get(target, true);
    if (!p) {
        orphan_add(cur);
        return 0;
    }
    __sync_fetch_and_or(&p->flags, PT_EXEC_UNTRUSTED);
    return 0;
}

/*
 * Inside de_thread, for the old leader, after every other thread is dead
 * and while its storage still exists: OR its flags into the new leader
 * (`current`) and take its tree when current has none (N1, R5-1).
 */
SEC("fentry/release_task")
int BPF_PROG(taint_release_task, struct task_struct *p)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (p == cur)
        return 0;
    if (p->signal != cur->signal)
        return 0;
    if (bpf_core_field_exists(cur->in_execve) && !BPF_CORE_READ_BITFIELD_PROBED(cur, in_execve))
        return 0;

    if (use_task_storage) {
        struct proc_trust *old = bpf_task_storage_get(&proc_trust, p, 0, 0);
        if (!old)
            return 0;
        struct proc_trust *nw = bpf_task_storage_get(&proc_trust, cur, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
        if (!nw) {
            if (governed(old->flags))
                bpf_send_signal(SIGKILL);
            return 0;
        }
        __sync_fetch_and_or(&nw->flags, old->flags);
        if (!nw->tree_id) {
            nw->tree_id = old->tree_id;
            nw->root_ident_slot = old->root_ident_slot;
        }
        return 0;
    }

    /*
     * Fallback hash keyed by thread id: de_thread has already exchanged the
     * ids, so `cur` (now holding the tgid) finds the old leader's entry and
     * `p` (now holding the exec'ing thread's old id) finds the exec-window
     * entry. Merge into the tgid key with current's start time.
     */
    __u32 tgid = BPF_CORE_READ(cur, pid);
    __u32 oldtid = BPF_CORE_READ(p, pid);
    struct proc_trust_fb *lead = bpf_map_lookup_elem(&proc_trust_fb, &tgid);
    struct proc_trust_fb *win = bpf_map_lookup_elem(&proc_trust_fb, &oldtid);
    __u64 start = BPF_CORE_READ(cur, start_boottime);
    if (win && win->start_boottime == start) {
        if (lead) {
            __u64 wtree = win->t.tree_id;
            lead->t.flags |= win->t.flags;
            if (wtree)
                lead->t.tree_id = wtree;
            lead->start_boottime = start;
        } else {
            struct proc_trust_fb n = {};
            n.t.tree_id = win->t.tree_id;
            n.t.flags = win->t.flags;
            n.t.root_ident_slot = win->t.root_ident_slot;
            n.start_boottime = start;
            if (bpf_map_update_elem(&proc_trust_fb, &tgid, &n, BPF_ANY) == 0)
                cnt_add(CNT_FB_USED, 1);
            else if (governed(n.t.flags))
                bpf_send_signal(SIGKILL);
        }
        if (bpf_map_delete_elem(&proc_trust_fb, &oldtid) == 0)
            cnt_add(CNT_FB_USED, -1);
    } else if (lead) {
        lead->start_boottime = start;
    }
    return 0;
}

/* After the new image is committed and before its first instruction (KC-4). */
SEC("tp_btf/sched_process_exec")
int BPF_PROG(taint_exec, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
{
    if (orphan_kill(p))
        return 0;

    struct proc_trust *t = trust_get(p, false);
    bool final_untrusted = false;
    struct file *file = bprm->file;
    if (!t || !(t->flags & PT_EXEC_UNTRUSTED))
        final_untrusted = file && !file_trusted(file, task_uid(p));
    if (!t && !final_untrusted)
        return 0;
    if (!t) {
        t = trust_get(p, true);
        if (!t) {
            /* No entry for an untrusted image: fail closed (M15). */
            cnt_add(CNT_FAIL_CLOSED, 1);
            bpf_send_signal(SIGKILL);
            return 0;
        }
    }

    __u32 flags = t->flags;
    if ((flags & PT_EXEC_UNTRUSTED) || final_untrusted) {
        __sync_fetch_and_and(&t->flags, ~PT_EXEC_UNTRUSTED);
        add_governed(p, t, PT_UNTRUSTED);
    }
    /* TR-4 (d): an operand still unbound at exec governs the new image. */
    if (flags & PT_INTERP_PENDING) {
        __sync_fetch_and_and(&t->flags, ~(PT_INTERP_PENDING | PT_OPERAND_BOUND));
        add_governed(p, t, PT_INTERP);
    } else if (flags & PT_OPERAND_BOUND) {
        __sync_fetch_and_and(&t->flags, ~PT_OPERAND_BOUND);
    }
    /* TR-8: privileged credentials select the degraded rows. */
    if (governed(t->flags)) {
        if (task_rootcred(p))
            __sync_fetch_and_or(&t->flags, PT_ROOTCRED);
        else
            __sync_fetch_and_and(&t->flags, ~PT_ROOTCRED);
    }
    return 0;
}

/* ── TR-10: exit ─────────────────────────────────────────────────────── */

SEC("tp_btf/sched_process_exit")
int BPF_PROG(taint_exit, struct task_struct *p)
{
    if (cnt_get(CNT_ORPHANS) > 0) {
        __u32 tid = BPF_CORE_READ(p, pid);
        __u64 *start = bpf_map_lookup_elem(&orphan, &tid);
        if (start && *start == BPF_CORE_READ(p, start_boottime)) {
            if (bpf_map_delete_elem(&orphan, &tid) == 0)
                cnt_add(CNT_ORPHANS, -1);
        }
    }

    struct signal_struct *sig = p->signal;
    int live = BPF_CORE_READ(sig, live.counter);
    struct task_struct *l = leader_of(p);
    if (p != l) {
        /* An exec-window entry of a non-leader thread (fallback hash only). */
        trust_delete_fb(p);
        if (live != 0 || !l)
            return 0;
    } else if (live != 0) {
        return 0;
    }

    struct proc_trust *t = trust_get(l, false);
    if (t && t->tree_id && governed(t->flags)) {
        __u64 tree = t->tree_id;
        __s64 *m = bpf_map_lookup_elem(&tree_members, &tree);
        if (m && __sync_fetch_and_add(m, -1) <= 1) {
            bpf_map_delete_elem(&tree_members, &tree);
            emit(EV_TREE_END, p, tree, t->flags, 0, NULL);
        }
    }
    trust_delete_fb(l);
    return 0;
}

/* ── TR-7 and open intents (both tiers) ──────────────────────────────── */

static __always_inline void gov_written(struct task_struct *cur, struct proc_trust *p, struct inode *inode)
{
    struct obj_key k = {};
    if (!inode || !obj_key_of(inode, &k))
        return;
    __u64 tree = p->tree_id;
    __u64 *seen = bpf_map_lookup_elem(&gov_seen, &k);
    if (seen && *seen == tree)
        return;
    bpf_map_update_elem(&gov_seen, &k, &tree, BPF_ANY);
    if (!emit(EV_GOV_WRITTEN, cur, tree, p->flags, 0, &k))
        bpf_map_delete_elem(&gov_seen, &k); /* retried on the next write */
}

static __always_inline void intent_record(__u32 tgid, struct obj_key *k, __u32 bits)
{
    struct open_intent_key ik = {};
    ik.tgid = tgid;
    ik.obj = *k;
    __u32 *v = bpf_map_lookup_elem(&open_intent, &ik);
    if (v) {
        __sync_fetch_and_or(v, bits);
        return;
    }
    if (bpf_map_update_elem(&open_intent, &ik, &bits, BPF_NOEXIST) != 0) {
        /* Created by a concurrent opener, or the map is full (reads as read plus write). */
        v = bpf_map_lookup_elem(&open_intent, &ik);
        if (v)
            __sync_fetch_and_or(v, bits);
    }
}

SEC("fentry/security_file_open")
int BPF_PROG(taint_file_open, struct file *file)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (orphan_kill(cur))
        return 0;

    __u32 fmode = BPF_CORE_READ(file, f_mode);
    __u32 fflags = BPF_CORE_READ(file, f_flags);
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode)
        return 0;
    bool write = (fmode & FMODE_WRITE) != 0;
    struct obj_key k = {};
    bool have_key = false;

    /* TR-7: a write-open of a trusted inode by anyone ends its trust at once. */
    if (write && is_reg(inode)) {
        have_key = obj_key_of(inode, &k);
        if (have_key)
            bpf_map_delete_elem(&trusted_inode, &k);
    }

    struct proc_trust *p = trust_of_group(cur);
    if (!p || !governed(p->flags))
        return 0;

    if (!have_key)
        have_key = obj_key_of(inode, &k);
    if (!have_key)
        return 0;

    __u32 bits = fmode & (FMODE_READ | FMODE_WRITE);
    if (fflags & O_TRUNC)
        bits |= INTENT_TRUNC;
    intent_record(BPF_CORE_READ(cur, tgid), &k, bits);

    if (write)
        gov_written(cur, p, inode);
    return 0;
}

SEC("fentry/security_file_permission")
int BPF_PROG(taint_file_permission, struct file *file, int mask)
{
    if (!(mask & MAY_WRITE))
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (orphan_kill(cur))
        return 0;
    struct proc_trust *p = trust_of_group(cur);
    if (!p || !governed(p->flags))
        return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (inode && is_reg(inode))
        gov_written(cur, p, inode);
    return 0;
}

SEC("fentry/security_inode_rename")
int BPF_PROG(taint_inode_rename, struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir,
             struct dentry *new_dentry)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = trust_of_group(cur);
    if (!p || !governed(p->flags))
        return 0;
    gov_written(cur, p, BPF_CORE_READ(old_dentry, d_inode));
    return 0;
}

SEC("fentry/security_inode_link")
int BPF_PROG(taint_inode_link, struct dentry *old_dentry, struct inode *dir, struct dentry *new_dentry)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = trust_of_group(cur);
    if (!p || !governed(p->flags))
        return 0;
    gov_written(cur, p, BPF_CORE_READ(old_dentry, d_inode));
    return 0;
}

/* truncate(2) by path; loaded only when CONFIG_SECURITY_PATH is present. */
SEC("fentry/security_path_truncate")
int BPF_PROG(taint_path_truncate, const struct path *path)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = trust_of_group(cur);
    if (!p || !governed(p->flags))
        return 0;
    gov_written(cur, p, BPF_CORE_READ(path, dentry, d_inode));
    return 0;
}

/* ── Tier 1: governed write-opens of cgroupfs control files (1.10, R2-3) ── */

static __always_inline bool name_is(const char *buf, const char *want, int len)
{
    for (int i = 0; i < len; i++) {
        if (buf[i] != want[i])
            return false;
    }
    return true;
}

static __always_inline int t1_file_open(struct file *file)
{
    __u32 fmode = BPF_CORE_READ(file, f_mode);
    if (!(fmode & FMODE_WRITE))
        return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode)
        return 0;
    if (BPF_CORE_READ(inode, i_sb, s_magic) != CGROUP2_SUPER_MAGIC)
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!governed(group_flags(cur)))
        return 0;

    char name[32] = {};
    const unsigned char *n = BPF_CORE_READ(file, f_path.dentry, d_name.name);
    if (bpf_probe_read_kernel_str(name, sizeof(name), n) < 0)
        return -EPERM; /* unreadable name: fail closed */
    /* cgroup.procs, cgroup.threads, cgroup.subtree_control, cgroup.kill, cgroup.freeze, cgroup.type */
    if (name_is(name, "cgroup.procs", 13) || name_is(name, "cgroup.threads", 15) ||
        name_is(name, "cgroup.subtree_control", 23) || name_is(name, "cgroup.kill", 12) ||
        name_is(name, "cgroup.freeze", 14) || name_is(name, "cgroup.type", 12))
        return -EPERM;
    return 0;
}

SEC("lsm/file_open")
int BPF_PROG(taint_t1_file_open_lsm, struct file *file, int ret)
{
    if (ret)
        return ret;
    return t1_file_open(file);
}

SEC("fmod_ret/security_file_open")
int BPF_PROG(taint_t1_file_open_fmod, struct file *file, int ret)
{
    if (ret)
        return ret;
    return t1_file_open(file);
}

/* ── Iterators ───────────────────────────────────────────────────────── */

/* Members of every tree and their flags (design 1.4: never a hash that can fill). */
SEC("iter/task")
int taint_dump(struct bpf_iter__task *ctx)
{
    struct seq_file *seq = ctx->meta->seq;
    struct task_struct *task = ctx->task;
    if (!task)
        return 0;
    if (task->group_leader != task)
        return 0;
    struct proc_trust *t = trust_get(task, false);
    if (!t)
        return 0;
    struct trust_rec r = {};
    r.tgid = BPF_CORE_READ(task, tgid);
    r.flags = t->flags;
    r.tree_id = t->tree_id;
    r.start_boottime = BPF_CORE_READ(task, start_boottime);
    r.cgroup_id = BPF_CORE_READ(task, cgroups, dfl_cgrp, kn, id);
    r.uid = task_uid(task);
    r.root_ident_slot = t->root_ident_slot;
    bpf_seq_write(seq, &r, sizeof(r));
    return 0;
}

/*
 * Object-key calibration (design 1.2): the key of every descriptor of
 * taint_cfg.calib_tgid, computed by the same code as the enforcement
 * programs, so userspace derives keys without a second code path.
 */
SEC("iter/task_file")
int taint_calib(struct bpf_iter__task_file *ctx)
{
    struct seq_file *seq = ctx->meta->seq;
    struct task_struct *task = ctx->task;
    struct file *file = ctx->file;
    if (!task || !file)
        return 0;
    struct taint_cfg *c = cfg();
    if (!c || BPF_CORE_READ(task, tgid) != c->calib_tgid)
        return 0;
    if (task->group_leader != task)
        return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode)
        return 0;
    struct calib_rec r = {};
    r.fd = ctx->fd;
    r.dev = BPF_CORE_READ(inode, i_sb, s_dev);
    r.magic = BPF_CORE_READ(inode, i_sb, s_magic);
    r.mode = BPF_CORE_READ(inode, i_mode);
    r.ctime_ns = inode_ctime_ns(inode);
    r.size = BPF_CORE_READ(inode, i_size);
    r.has_key = obj_key_of(inode, &r.key) ? 1 : 0;
    bpf_seq_write(seq, &r, sizeof(r));
    return 0;
}
