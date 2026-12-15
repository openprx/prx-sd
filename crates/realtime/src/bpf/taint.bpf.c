// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//
// prx-sd B0 core in-kernel taint (batch B0-L2).
//
// Design: docs/plans/P000-B0-default-protection-design.md, revision 6.1:
//   1.2  object key in the kernel (fs index, btrfs subvolume, inode, generation);
//        FS_NOTRUST filesystems; fs numbers retired at superblock teardown
//   1.4  process trust state on the thread-group leader (task storage), atomic
//        OR updates, exec from a non-leader thread (copy at
//        security_bprm_creds_for_exec, exec-window flags on the exec'ing
//        thread, merge at fentry/release_task inside de_thread), fail closed
//        when an entry cannot be created
//   1.5  TR-1 (fork), TR-2 (sticky across exec), TR-3 (every binfmt level),
//        TR-6 plumbing (governed-flag helper), TR-7 (trusted_inode cleared on
//        write-open, write generation, gov_written events), TR-8 (setuid),
//        TR-10 (exit)
//   1.10 tier 1 refusals that keep a tree in its cgroup (governed writes to
//        cgroupfs control files, CLONE_INTO_CGROUP); the fail-safe branch for
//        lost gov_written records (refuse in T1, SIGSTOP in T2); the test-scope
//        filter
//   TR-7 G2 (tier 1 part): governed write-opens, truncates and renames over an
//        object with a current trusted entry are refused
//
// Every program first checks active(): only the programs of the current
// generation act (restart replacement, audit S4), and with a test scope set
// only tasks inside that cgroup subtree are touched (audit M1).
//
// Readers read the leader's entry. With task storage, writers in the exec
// window of a non-leader thread write the exec'ing thread's own entry (design
// 1.4, N1); with the fallback hash they write the leader's key, which
// de_thread hands to the exec'ing thread (audit M4).

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "taint.h"
#include "memory.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define EPERM 1
#define ENOENT 2
#define ESRCH 3
/* include/uapi/asm-generic/errno-base.h; vmlinux.h carries no errno macros. */
#ifndef EAGAIN
#define EAGAIN 11
#endif
#define ENOMEM 12
#define EINVAL 22
#define ESTALE 116
#define SIGKILL 9
#define SIGSTOP 19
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
#define I_CTIME_QUERIED (1u << 31)
#define SCOPE_MAX_DEPTH 32

/* ── Load-time configuration (set by the loader before load) ─────────── */

/* 1: proc_trust is BPF task storage (authoritative); 0: fallback hash (1.8, audit M7). */
const volatile __u32 use_task_storage = 1;
/* Capacity of the fallback hash; forks are refused in tier 1 when it is full. */
const volatile __u32 fb_cap = 1;
/* 1 when the btrfs subvolume key may be read (KC-14 probe). */
const volatile __u32 btrfs_key_ok = 0;
/* The generation of this program set; it acts only while taint_cfg.generation equals it. */
const volatile __u32 my_gen = 0;
/* 1 when the tier 1 refusal programs are attached (they then own governed writes). */
const volatile __u32 tier1_progs = 0;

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

/* A zero proc_trust_fb: the source of a new fallback entry, so no initialiser sits on the stack (B0-L2E stack). */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct proc_trust_fb);
} pt_zero SEC(".maps");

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

/* The cgroup each tree was placed in; written by the service only (audit M2). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 262144);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, __u64);
    __type(value, __u64);
} tree_cgroup SEC(".maps");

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

/*
 * AppImage runtimes (ELF e_ident[8..10] "AI\x02") among the trusted files,
 * by object; the service adds each one it trusts. Only a trusted, not
 * governed process running one of them can mark a FUSE mount (img_sb).
 */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct obj_key);
    __type(value, __u32);
} appimage_rt SEC(".maps");

/*
 * FUSE superblocks served by a trusted AppImage runtime, by sb->s_dev: the
 * runtime serves its own image, whose content the trust in the runtime
 * file covers, so its files are trusted for the runtime's uid while that
 * file keeps its trusted entry and the write generation it had at the
 * mount (the server reads the image from it). Entries go with the
 * superblock (taint_sb_shutdown): anonymous FUSE devices are reused.
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u32);
    __type(value, struct img_sb_val);
} img_sb SEC(".maps");

/* fs numbers whose superblock was torn down; the service purges their entries (G4). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);   /* fs number */
    __type(value, __u64); /* boot time of the teardown */
} fs_retired SEC(".maps");

/*
 * Write generation per object (TR-7, revision 6.1 G1); resized by the loader
 * to the trusted_inode capacity plus headroom. Only objects that hold a
 * trusted entry, or that the indexer reserved before hashing, have an entry
 * (audit round 2, R2-M1): writes to untrusted files never take a slot.
 */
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

/* Children whose entry could not be created: killed at their first hooked
 * operation (M15). Preallocated so that inserting does not allocate. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);   /* tgid of the child (its leader's id) */
    __type(value, __u64); /* start_boottime */
} orphan SEC(".maps");

/* Suppresses repeated gov_written events for one (object, tree). */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct obj_key);
    __type(value, __u64);
} gov_seen SEC(".maps");

/* gov_written records the critical ring could not take (1.10, audit M10). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, struct gov_lost_key);
    __type(value, struct gov_lost_val);
} gov_lost SEC(".maps");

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

/* The request the iterator variant of the service control reads (audit M2). */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct ctl_req);
} ctl_req SEC(".maps");

/* The critical ring (design 1.10): tree creation and end, gov_written,
 * placement requests, fail-closed records. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} crit_ring SEC(".maps");

/* ── kfuncs for the syscall variant of the service control ───────────── */

extern struct task_struct *bpf_task_from_pid(s32 pid) __ksym __weak;
extern void bpf_task_release(struct task_struct *p) __ksym __weak;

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

/* True when cgroup `cg` is `scope` or below it (walks at most SCOPE_MAX_DEPTH levels). */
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

/* The configuration when this program set acts for `t` (normally current), else NULL. */
static __always_inline struct taint_cfg *active_for(struct task_struct *t)
{
    struct taint_cfg *c = cfg();
    if (!c || c->generation != my_gen)
        return NULL;
    if (!task_in_scope(t, c))
        return NULL;
    return c;
}

static __always_inline struct taint_cfg *active(void)
{
    return active_for(bpf_get_current_task_btf());
}

/* For programs that do not run in a task's context (superblock teardown, inode eviction). */
static __always_inline bool active_global(void)
{
    struct taint_cfg *c = cfg();
    return c && c->generation == my_gen;
}

static __always_inline bool governed(__u32 flags)
{
    return (flags & PT_GOVERNED_MASK) != 0;
}

/*
 * Governed only through PT_INTERP_PENDING or PT_PENDING_HASH: placement
 * waits (design 1.4 S3-1 for the operand; B0-L2M for the hash, which
 * resolves within the same delay and must not move a trusted runc clone).
 */
static __always_inline bool pending_only(__u32 flags)
{
    __u32 g = flags & PT_GOVERNED_MASK;
    return g && !(g & ~(PT_INTERP_PENDING | PT_PENDING_HASH));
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
        /* 6.13+ multigrain timestamps keep a flag in the top bit (audit S7). */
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

/* Fills `k` (and `fs_flags` when given); false when the superblock is not in fs_index. */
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

/* ── Write generation (TR-7, revision 6.1 G1) ────────────────────────── */

static __always_inline struct wgen_state *wgen_st(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&wgen_state, &zero);
}

static __always_inline __u64 wgen_current(struct obj_key *k)
{
    __u64 *g = bpf_map_lookup_elem(&wgen, k);
    return g ? *g : 0;
}

/* Raises the floor to at least `g`: every trusted entry recorded before reads untrusted. */
static __always_inline void wgen_raise_floor(struct wgen_state *st, __u64 g)
{
    for (int i = 0; i < 4; i++) {
        __u64 old = st->floor;
        if (old >= g)
            return;
        if (__sync_val_compare_and_swap(&st->floor, old, g) == old)
            return;
    }
}

/*
 * Moves the object's write generation (write-open, final writer release,
 * truncate). An existing entry (a trusted object, or one the indexer
 * reserved before hashing) always moves. A new entry is created only for an
 * object that holds a trusted entry (audit round 2, R2-M1): an untrusted
 * object needs none, because nothing trusts it and an indexer that starts
 * hashing it reserves its entry first (TaintMaps::write_gen). So ordinary
 * write load never fills the table; the floor stays the last resort.
 */
static __always_inline void wgen_bump(struct inode *inode)
{
    struct obj_key k = {};
    if (!inode || !is_reg(inode) || !obj_key_of(inode, &k, NULL))
        return; /* no key: never trusted */
    struct wgen_state *st = wgen_st();
    if (!st)
        return;
    __u64 *cur = bpf_map_lookup_elem(&wgen, &k);
    if (cur) {
        *cur = __sync_fetch_and_add(&st->counter, 1) + 1;
        return;
    }
    if (!bpf_map_lookup_elem(&trusted_inode, &k))
        return;
    __u64 g = __sync_fetch_and_add(&st->counter, 1) + 1;
    if (bpf_map_update_elem(&wgen, &k, &g, BPF_NOEXIST) == 0)
        return;
    cur = bpf_map_lookup_elem(&wgen, &k);
    if (cur) {
        *cur = g; /* created by a concurrent writer */
        return;
    }
    wgen_raise_floor(st, g); /* table full: fail closed */
}

/*
 * The object holds a trusted entry whose identity and write generation are
 * current (any uid's grant counts). Used for the tier 1 trusted-object
 * refusals (TR-7, G2).
 */
static __always_inline bool trusted_current(struct inode *inode, struct obj_key *k, __u32 fs_flags)
{
    if (fs_flags & FS_NOTRUST)
        return false;
    struct trusted_val *tv = bpf_map_lookup_elem(&trusted_inode, k);
    if (!tv || tv->class == TC_UNTRUSTED)
        return false;
    if (tv->ctime_ns != inode_ctime_ns(inode))
        return false;
    if (tv->size != (__u64)BPF_CORE_READ(inode, i_size))
        return false;
    struct wgen_state *st = wgen_st();
    if (!st || tv->wgen < st->floor)
        return false;
    return tv->wgen == wgen_current(k);
}

/*
 * Whether the image mark `img` still holds for a process of `uid`: the
 * runtime file is trusted and not written since the mount.
 */
static __always_inline bool img_current(struct img_sb_val *img, __u32 uid)
{
    if (img->uid != uid)
        return false;
    struct trusted_val *tv = bpf_map_lookup_elem(&trusted_inode, &img->rt);
    if (!tv || tv->class == TC_UNTRUSTED || tv->wgen != img->wgen)
        return false;
    return wgen_current(&img->rt) == img->wgen;
}

/*
 * True when `file` is a trusted identity for a process of `uid` (design 1.2,
 * TR-3, TR-7): on a filesystem without FS_NOTRUST, present in trusted_inode
 * with the same ctime, size and write generation, at or above the floor, and
 * not open for writing by anyone. Anything else is untrusted.
 */
static __always_inline bool file_trusted(struct file *file, __u32 uid)
{
    struct obj_key k = {};
    __u32 fs_flags = 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode || !is_reg(inode))
        return false;
    /* A file of the image a trusted AppImage runtime of this uid serves. */
    __u32 sdev = BPF_CORE_READ(inode, i_sb, s_dev);
    struct img_sb_val *img = bpf_map_lookup_elem(&img_sb, &sdev);
    if (img)
        return img_current(img, uid) && BPF_CORE_READ(inode, i_writecount.counter) <= 0;
    if (!obj_key_of(inode, &k, &fs_flags))
        return false;
    if (BPF_CORE_READ(inode, i_writecount.counter) > 0)
        return false;
    if (!trusted_current(inode, &k, fs_flags))
        return false;
    struct trusted_val *tv = bpf_map_lookup_elem(&trusted_inode, &k);
    if (!tv)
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
        e->obj.generation = 0;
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

    /* Fallback: keyed by thread id, checked against the exact start_boottime (audit M3). */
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
    __u32 zero = 0;
    struct proc_trust_fb *init = bpf_map_lookup_elem(&pt_zero, &zero);
    if (!init)
        return NULL;
    if (bpf_map_update_elem(&proc_trust_fb, &tid, init, BPF_NOEXIST) != 0)
        return NULL;
    cnt_add(CNT_FB_USED, 1);
    fb = bpf_map_lookup_elem(&proc_trust_fb, &tid);
    if (!fb)
        return NULL;
    fb->start_boottime = start;
    return &fb->t;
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

/* ── Orphans: children without an entry (M15, audit M6 and S2) ───────── */

static __always_inline void orphan_add(struct task_struct *child)
{
    __u32 tgid = BPF_CORE_READ(child, tgid);
    __u64 start = BPF_CORE_READ(child, start_boottime);
    if (bpf_map_update_elem(&orphan, &tgid, &start, BPF_ANY) == 0)
        cnt_add(CNT_ORPHANS, 1);
    else
        cnt_add(CNT_ORPHAN_OVERFLOW, 1);
    cnt_add(CNT_FAIL_CLOSED, 1);
    emit(EV_FAIL_CLOSED, child, 0, 0, 0, NULL);
}

/* SIGKILLs `cur` and returns true when its thread group is an orphan. */
static __always_inline bool orphan_kill(struct task_struct *cur)
{
    bool overflow = cnt_get(CNT_ORPHAN_OVERFLOW) > 0;
    if (cnt_get(CNT_ORPHANS) <= 0 && !overflow)
        return false;
    struct task_struct *l = leader_of(cur);
    if (!l)
        return false;
    __u32 tgid = BPF_CORE_READ(l, pid);
    __u64 *start = bpf_map_lookup_elem(&orphan, &tgid);
    if (start) {
        if (*start == BPF_CORE_READ(l, start_boottime)) {
            bpf_send_signal(SIGKILL);
            return true;
        }
        /* A recycled id: the orphan is gone. */
        if (bpf_map_delete_elem(&orphan, &tgid) == 0)
            cnt_add(CNT_ORPHANS, -1);
    }
    if (!overflow)
        return false;
    /*
     * Orphan records overflowed: a process without an entry whose parent is
     * governed may be an unrecorded orphan, so it is killed. A child forked
     * before its parent became governed is killed too. The overflow is
     * sticky: nothing clears CNT_ORPHAN_OVERFLOW, because clearing it would
     * release children that were never recorded (audit D9). Residual: an
     * unrecorded orphan already reparented away from its governed parent is
     * not caught here.
     */
    if (trust_get(l, false))
        return false;
    struct task_struct *pp = l->real_parent;
    if (!pp)
        return false;
    if (!governed(group_flags(pp)))
        return false;
    bpf_send_signal(SIGKILL);
    return true;
}

/* ── Governed-flag helper (TR-6 plumbing, S3-1) ──────────────────────── */

/* Counts the process with entry `p` once in its tree (audit S1). */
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
    count_member(p);
    emit(EV_TREE_NEW, t, id, p->flags, 0, NULL);
}

/*
 * ORs flags into the entry of leader `t` and gives it a tree when it becomes
 * governed without one. Shared by TR-3, the service control and the hijack,
 * interpreter, network and package-manager rules of later batches (TR-6
 * plumbing).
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
    count_member(p);
    /* A pending-only tree gained another governed flag: place it now. */
    if (pending_only(before) && !pending_only(after))
        emit(EV_PLACE_NOW, t, p->tree_id, after, 0, NULL);
}

/* Call-ins of the memory layer (memory.bpf.c, included at the end of this file). */
static __always_inline __u32 mem_exec_pending_bit(struct file *file);
static __always_inline void mem_exec_memonly(struct task_struct *p, struct proc_trust *t, bool was_gov);
static __always_inline bool mem_t1_keeps_trust(struct task_struct *cur, struct proc_trust *p, bool gov,
                                               struct inode *inode);
static __always_inline void mem_write_open(struct task_struct *cur, struct proc_trust *p, bool gov,
                                           struct inode *inode);
static __always_inline int mem_ctl_pending(struct task_struct *t, struct proc_trust *p, __u32 trusted);

/* ── TR-1: fork (both tiers) ─────────────────────────────────────────── */

SEC("tp_btf/sched_process_fork")
int BPF_PROG(taint_fork, struct task_struct *parent, struct task_struct *child)
{
    if (!active_for(parent))
        return 0;
    /* An orphan creating a thread or a child is killed first (audit M6). */
    if (orphan_kill(parent))
        return 0;
    if (BPF_CORE_READ(child, tgid) == BPF_CORE_READ(parent, tgid))
        return 0; /* CLONE_THREAD: the leader's entry already covers it */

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
    if (governed(copy))
        count_member(ct);
    return 0;
}

/* ── Tier 1: fork refusal for a missing entry, CLONE_INTO_CGROUP (1.4, 1.10) ── */

static __always_inline int t1_task_alloc(struct task_struct *task, unsigned long clone_flags)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct proc_trust *pt = trust_of_group(cur);
    if (!pt || !governed(pt->flags))
        return 0;
    /* Before the thread check: clone3 accepts CLONE_THREAD | CLONE_INTO_CGROUP (audit S3). */
    if ((__u64)clone_flags & CLONE_INTO_CGROUP)
        return -EPERM;
    if (clone_flags & CLONE_THREAD)
        return 0;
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

/* No entry where one is needed during exec: abort the exec at once (audit M6). */
static __always_inline void exec_fail_closed(void)
{
    cnt_add(CNT_FAIL_CLOSED, 1);
    bpf_send_signal(SIGKILL);
}

/*
 * Before de_thread: with task storage, a non-leader thread copies the
 * leader's entry onto its own (an optimisation since revision 5;
 * release_task merges anyway). The exec target's pending flag is cleared so
 * a failed exec leaves none (R5-2). With the fallback hash the exec target is
 * always the leader's key (audit M4).
 */
SEC("fentry/security_bprm_creds_for_exec")
int BPF_PROG(taint_bprm_creds, struct linux_binprm *bprm)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct task_struct *l = leader_of(cur);
    if (!l)
        return 0;

    if (use_task_storage && cur != l) {
        struct proc_trust *lt = trust_get(l, false);
        struct proc_trust *ct = trust_get(cur, lt != NULL);
        if (lt && !ct) {
            if (governed(lt->flags))
                exec_fail_closed();
            return 0;
        }
        if (ct) {
            if (lt) {
                ct->tree_id = lt->tree_id;
                ct->root_ident_slot = lt->root_ident_slot;
                ct->cwd_ino = lt->cwd_ino;
                __builtin_memcpy(ct->operand_chain, lt->operand_chain, sizeof(ct->operand_chain));
                ct->flags = lt->flags & ~PT_EXEC_PENDING_MASK;
            } else {
                /* A stale own entry left by an earlier failed exec. */
                ct->tree_id = 0;
                ct->flags = 0;
            }
        }
        return 0;
    }

    struct proc_trust *p = trust_get(l, false);
    if (p)
        __sync_fetch_and_and(&p->flags, ~PT_EXEC_PENDING_MASK);
    return 0;
}

/* Every binfmt level: the script, a binfmt_misc target, then each interpreter (KC-9). */
SEC("fentry/security_bprm_check")
int BPF_PROG(taint_bprm_check, struct linux_binprm *bprm)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct taint_cfg *c = active_for(cur);
    if (!c)
        return 0;
    struct file *file = bprm->file;
    if (!file)
        return 0;
    bool untrusted = !file_trusted(file, task_uid(cur));

    if (c->flags & CFG_TRACE_BPRM) {
        struct obj_key k = {};
        struct inode *inode = BPF_CORE_READ(file, f_inode);
        if (inode)
            obj_key_of(inode, &k, NULL);
        emit(EV_BPRM_LEVEL, cur, 0, 0, untrusted ? 1 : 0, &k);
    }
    if (!untrusted)
        return 0;

    /* Exec-window writes: the exec'ing thread's own entry with task storage (N1),
     * the leader's key with the fallback hash (audit M4). */
    struct task_struct *l = leader_of(cur);
    if (!l)
        return 0;
    struct task_struct *target = (use_task_storage && cur != l) ? cur : l;
    struct proc_trust *p = trust_get(target, true);
    if (!p) {
        exec_fail_closed();
        return 0;
    }
    /* A memory-only level waits for its content hash (L1-6, B0-L2M). */
    __sync_fetch_and_or(&p->flags, mem_exec_pending_bit(file));
    return 0;
}

/*
 * Task storage only. Inside de_thread, for the old leader, after every other
 * thread is dead and while its storage still exists: OR its flags into the
 * new leader (`current`) and take its tree when current has none (N1, R5-1).
 * A stale PT_EXEC_UNTRUSTED of the old leader is not carried (audit S10).
 */
SEC("fentry/release_task")
int BPF_PROG(taint_release_task, struct task_struct *p)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    if (p == cur)
        return 0;
    if (p->signal != cur->signal)
        return 0;
    if (bpf_core_field_exists(cur->in_execve) && !BPF_CORE_READ_BITFIELD_PROBED(cur, in_execve))
        return 0;

    struct proc_trust *old = bpf_task_storage_get(&proc_trust, p, 0, 0);
    if (!old)
        return 0;
    __u32 oflags = old->flags & ~PT_EXEC_PENDING_MASK;
    struct proc_trust *nw = bpf_task_storage_get(&proc_trust, cur, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
    if (!nw) {
        if (governed(oflags))
            exec_fail_closed();
        return 0;
    }
    if (!nw->tree_id && old->tree_id) {
        __sync_val_compare_and_swap(&nw->tree_id, 0, old->tree_id);
        nw->root_ident_slot = old->root_ident_slot;
    }
    __sync_fetch_and_or(&nw->flags, oflags);
    return 0;
}

/* B0-L2E entry-point taint: its maps and programs, and entry_exec(). */
#include "entry.bpf.h"

/* TR-2, TR-3, TR-4 (d), TR-8 for the new image; false when the exec is not followed. */
static __always_inline bool taint_exec_base(struct task_struct *p, struct linux_binprm *bprm)
{
    if (!active_for(p))
        return false;
    if (orphan_kill(p))
        return false;

    struct proc_trust *t = trust_get(p, false);
    struct file *file = bprm->file;
    __u32 pend = t ? (t->flags & PT_EXEC_PENDING_MASK) : 0;
    if (!(pend & PT_EXEC_UNTRUSTED) && file && !file_trusted(file, task_uid(p)))
        pend |= mem_exec_pending_bit(file);
    if (!t && !pend)
        return true;
    if (!t) {
        t = trust_get(p, true);
        if (!t) {
            /* No entry for an untrusted image: fail closed (M15). */
            exec_fail_closed();
            return false;
        }
    }

    __u32 flags = t->flags;
    /*
     * A memory-only image whose hash was still pending execs something else:
     * the result can no longer be bound to the image that set the flag, so the
     * process is untrusted from now on (B0-L2M audit MF-2).
     */
    if (flags & PT_PENDING_HASH)
        add_governed(p, t, PT_UNTRUSTED);
    if (pend)
        __sync_fetch_and_and(&t->flags, ~PT_EXEC_PENDING_MASK);
    if (pend & PT_EXEC_UNTRUSTED)
        add_governed(p, t, PT_UNTRUSTED);
    else if (pend & PT_EXEC_MEMONLY)
        mem_exec_memonly(p, t, governed(flags));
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
    return true;
}

/*
 * A governed process that execs a listed command (command_patterns: snapshot and backup destruction, mount
 * helpers; design 3.3, A2 and A3) is held stopped before its first instruction, so the service can read the new
 * argv and kill or resume it (PT_STOP_CMDPAT). The stop is in place before the record goes out; a record that
 * cannot go out would leave nothing to resume it, so the process is killed (M15).
 */
static __always_inline void cmdpat_hold(struct task_struct *p, struct linux_binprm *bprm)
{
    struct proc_trust *t = trust_get(p, false);
    if (!t || !governed(t->flags))
        return;
    struct file *file = bprm->file;
    if (!file || !file_trusted(file, task_uid(p)))
        return;
    struct obj_key k = {};
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode || !obj_key_of(inode, &k, NULL))
        return;
    struct trusted_val *tv = bpf_map_lookup_elem(&trusted_inode, &k);
    if (!tv || !(tv->id_bits & ID_CMDPAT))
        return;
    __sync_fetch_and_or(&t->flags, PT_SD_STOPPED | PT_STOP_CMDPAT);
    bpf_send_signal(SIGSTOP);
    if (!emit(EV_CMDPAT, p, t->tree_id, t->flags, 0, &k))
        bpf_send_signal(SIGKILL);
}

/*
 * A command held at exec that opens or writes a file was resumed by someone
 * other than the service, which clears PT_STOP_CMDPAT before it resumes one.
 * The stop program refuses a SIGCONT sent to it, but the SIGCONT the kernel
 * sends an orphaned stopped process group never passes security_task_kill:
 * the command is killed at its first file access instead.
 */
static __always_inline bool held_resumed(struct proc_trust *p)
{
    if (!p || !(p->flags & PT_STOP_CMDPAT))
        return false;
    bpf_send_signal(SIGKILL);
    return true;
}

/* After the new image is committed and before its first instruction (KC-4). */
SEC("tp_btf/sched_process_exec")
int BPF_PROG(taint_exec, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
{
    (void)taint_exec_base(p, bprm);
    return 0;
}

/*
 * The entry-point rules (B0-L2E) and the listed commands (3.3) at exec, each in a program of its own on the same
 * tracepoint: inlined into taint_exec together they took it past the verifier's budget of one million processed
 * instructions (E2BIG at load). They are attached after taint_exec in this order, so the entry-point rules run
 * after TR-4 (d) cleared the previous image's operand, and the hold sees the flags exec set. A process taint_exec
 * killed (orphan, no entry for an untrusted image) dies at its first return to user space whatever these do.
 */
SEC("tp_btf/sched_process_exec")
int BPF_PROG(taint_exec_entry, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
{
    if (active_for(p))
        entry_exec(p, bprm);
    return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(taint_exec_cmdpat, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
{
    if (active_for(p))
        cmdpat_hold(p, bprm);
    return 0;
}

/* ── TR-10: exit ─────────────────────────────────────────────────────── */

SEC("tp_btf/sched_process_exit")
int BPF_PROG(taint_exit, struct task_struct *p)
{
    if (!active_for(p))
        return 0;
    struct signal_struct *sig = p->signal;
    if (BPF_CORE_READ(sig, live.counter) != 0)
        return 0; /* other threads live: the group's entry stays */
    struct task_struct *l = leader_of(p);
    if (!l)
        return 0;

    /* The group is gone: its orphan record, keyed by the leader (audit M6). */
    if (cnt_get(CNT_ORPHANS) > 0) {
        __u32 tgid = BPF_CORE_READ(l, pid);
        __u64 *start = bpf_map_lookup_elem(&orphan, &tgid);
        if (start && *start == BPF_CORE_READ(l, start_boottime)) {
            if (bpf_map_delete_elem(&orphan, &tgid) == 0)
                cnt_add(CNT_ORPHANS, -1);
        }
    }

    struct proc_trust *t = trust_get(l, false);
    if (t && t->tree_id) {
        /* Two threads may both see live == 0; only the one that clears the bit counts down (S1). */
        __u32 before = __sync_fetch_and_and(&t->flags, ~PT_COUNTED);
        if (before & PT_COUNTED) {
            __u64 tree = t->tree_id;
            __s64 *m = bpf_map_lookup_elem(&tree_members, &tree);
            if (m && __sync_fetch_and_add(m, -1) <= 1) {
                bpf_map_delete_elem(&tree_members, &tree);
                emit(EV_TREE_END, p, tree, before, 0, NULL);
            }
        }
    }
    trust_delete_fb(l);
    return 0;
}

/* ── TR-7: gov_written with the fail-safe branch (1.10, audit M10) ────── */

/*
 * Records a governed write to `inode`. When the critical ring cannot take the
 * record: with `refuse` (tier 1 file_open and file_permission programs) the
 * caller refuses the write (returns -EPERM); otherwise the object is parked
 * in gov_lost and the writer is stopped (PT_SD_STOPPED) until the service has
 * recorded it and resumes it. When gov_lost is full too, nothing would ever
 * record the write, so the writer is killed (M15).
 */
static __always_inline int gov_written(struct task_struct *cur, struct proc_trust *p, struct inode *inode,
                                       bool refuse)
{
    struct obj_key k = {};
    if (!inode || !obj_key_of(inode, &k, NULL))
        return 0;
    __u64 tree = p->tree_id;
    __u64 *seen = bpf_map_lookup_elem(&gov_seen, &k);
    if (seen && *seen == tree)
        return 0;
    bpf_map_update_elem(&gov_seen, &k, &tree, BPF_ANY);
    if (emit(EV_GOV_WRITTEN, cur, tree, p->flags, 0, &k))
        return 0;
    bpf_map_delete_elem(&gov_seen, &k); /* not recorded: the next write tries again */
    cnt_add(CNT_GOV_FAILSAFE, 1);
    if (refuse)
        return -EPERM;
    struct gov_lost_key lk = {};
    lk.obj = k;
    lk.tree_id = tree;
    struct gov_lost_val v = {};
    v.tgid = BPF_CORE_READ(cur, tgid);
    v.tid = BPF_CORE_READ(cur, pid);
    /* The first record of a (object, tree) is kept; a later writer of the same tree adds nothing new. */
    if (bpf_map_update_elem(&gov_lost, &lk, &v, BPF_NOEXIST) != 0 && !bpf_map_lookup_elem(&gov_lost, &lk)) {
        cnt_add(CNT_FAIL_CLOSED, 1);
        bpf_send_signal(SIGKILL);
        return 0;
    }
    cnt_add(CNT_GOV_LOST, 1);
    /* Signal first, then the flag: the service resumes only after it sees the flag. */
    bpf_send_signal(SIGSTOP);
    __sync_fetch_and_or(&p->flags, PT_SD_STOPPED | PT_STOP_GOVLOST);
    return 0;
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

/* O_RDONLY | O_TRUNC truncates without FMODE_WRITE: it counts as a write (audit S6). */
static __always_inline bool open_writes(struct file *file)
{
    __u32 fmode = BPF_CORE_READ(file, f_mode);
    __u32 fflags = BPF_CORE_READ(file, f_flags);
    return (fmode & FMODE_WRITE) || (fflags & O_TRUNC);
}

/* TR-7 for any writer: the trusted entry ends and the write generation moves. */
static __always_inline void end_trust(struct inode *inode)
{
    struct obj_key k = {};
    if (!is_reg(inode) || !obj_key_of(inode, &k, NULL))
        return;
    wgen_bump(inode); /* first: it creates the entry only while the trusted entry exists (R2-M1) */
    bpf_map_delete_elem(&trusted_inode, &k);
}

SEC("fentry/security_file_open")
int BPF_PROG(taint_file_open, struct file *file)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    if (orphan_kill(cur))
        return 0;
    struct proc_trust *p = trust_of_group(cur);
    if (held_resumed(p))
        return 0;

    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode)
        return 0;
    bool write = open_writes(file);
    bool gov = p && governed(p->flags);

    /*
     * TR-7: a write-open by anyone ends trust at once and moves the write
     * generation. In tier 1 a governed writer's write-open is decided by the
     * refusal program, which ends trust only when it allows the open, so a
     * refused write never costs a trusted object its trust (G2).
     */
    bool keep = false;
    if (write) {
        /* Revision 6.1 G2 (B0-L2M): a refused marking write keeps the trust; tier 2 stops the writer. */
        keep = mem_t1_keeps_trust(cur, p, gov, inode);
        if (!keep)
            mem_write_open(cur, p, gov, inode);
    }
    if (write && !(gov && tier1_progs) && !keep)
        end_trust(inode);

    if (!gov)
        return 0;
    struct obj_key k = {};
    if (!obj_key_of(inode, &k, NULL))
        return 0;
    __u32 fmode = BPF_CORE_READ(file, f_mode);
    __u32 bits = fmode & (FMODE_READ | FMODE_WRITE);
    if (BPF_CORE_READ(file, f_flags) & O_TRUNC)
        bits |= INTENT_TRUNC;
    intent_record(BPF_CORE_READ(cur, tgid), &k, bits);

    if (write && !tier1_progs)
        gov_written(cur, p, inode, false);
    return 0;
}

SEC("fentry/security_file_permission")
int BPF_PROG(taint_file_permission, struct file *file, int mask)
{
    if (!(mask & MAY_WRITE))
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    if (orphan_kill(cur))
        return 0;
    struct proc_trust *p = trust_of_group(cur);
    if (held_resumed(p))
        return 0;
    if (tier1_progs)
        return 0; /* the tier 1 program records it and refuses when it cannot */
    if (!p || !governed(p->flags))
        return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (inode && is_reg(inode))
        gov_written(cur, p, inode, false);
    return 0;
}

SEC("fentry/security_inode_rename")
int BPF_PROG(taint_inode_rename, struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir,
             struct dentry *new_dentry)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    if (orphan_kill(cur))
        return 0;
    struct proc_trust *p = trust_of_group(cur);
    if (!p || !governed(p->flags))
        return 0;
    gov_written(cur, p, BPF_CORE_READ(old_dentry, d_inode), false);
    return 0;
}

SEC("fentry/security_inode_link")
int BPF_PROG(taint_inode_link, struct dentry *old_dentry, struct inode *dir, struct dentry *new_dentry)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    if (orphan_kill(cur))
        return 0;
    struct proc_trust *p = trust_of_group(cur);
    if (!p || !governed(p->flags))
        return 0;
    gov_written(cur, p, BPF_CORE_READ(old_dentry, d_inode), false);
    return 0;
}

static __always_inline int truncate_common(struct inode *inode)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    if (orphan_kill(cur))
        return 0;
    struct proc_trust *p = trust_of_group(cur);
    bool gov = p && governed(p->flags);
    /* A refused tier 1 truncation keeps the write generation (the refusal program moves it). */
    if (!(gov && tier1_progs))
        wgen_bump(inode);
    if (gov)
        gov_written(cur, p, inode, false);
    return 0;
}

/* truncate(2) by path, and ftruncate before 6.2; loaded only with CONFIG_SECURITY_PATH. */
SEC("fentry/security_path_truncate")
int BPF_PROG(taint_path_truncate, const struct path *path)
{
    return truncate_common(BPF_CORE_READ(path, dentry, d_inode));
}

/* ftruncate from 6.2; loaded only when present. */
SEC("fentry/security_file_truncate")
int BPF_PROG(taint_file_truncate, struct file *file)
{
    return truncate_common(BPF_CORE_READ(file, f_inode));
}

/* Final release of a file opened for writing (G1): a writer that opened before
 * the indexer hashed and closes after its insert is seen. */
static __always_inline int release_common(struct file *file)
{
    if (!(BPF_CORE_READ(file, f_mode) & FMODE_WRITE))
        return 0;
    if (!active())
        return 0;
    wgen_bump(BPF_CORE_READ(file, f_inode));
    return 0;
}

SEC("fentry/__fput")
int BPF_PROG(taint_fput, struct file *file)
{
    return release_common(file);
}

/* Used where __fput cannot be traced: called from the same final release. */
SEC("fentry/security_file_free")
int BPF_PROG(taint_file_free, struct file *file)
{
    return release_common(file);
}

/* An evicted inode drops its write generation (G1); its trusted entry then no longer matches. */
SEC("fentry/security_inode_free")
int BPF_PROG(taint_inode_free, struct inode *inode)
{
    if (!active_global())
        return 0;
    struct obj_key k = {};
    if (!is_reg(inode) || !obj_key_of(inode, &k, NULL))
        return 0;
    bpf_map_delete_elem(&wgen, &k);
    return 0;
}

/* A superblock is torn down: its fs number is retired at once (1.2, audit M8, G4). */
SEC("fentry/generic_shutdown_super")
int BPF_PROG(taint_sb_shutdown, struct super_block *sb)
{
    __u32 dev = BPF_CORE_READ(sb, s_dev);
    /* Before the activity check: a reused device must never find the mark. */
    bpf_map_delete_elem(&img_sb, &dev);
    if (!active_global())
        return 0;
    struct fs_entry *fe = bpf_map_lookup_elem(&fs_index, &dev);
    if (!fe)
        return 0;
    __u32 fs = fe->fs;
    bpf_map_delete_elem(&fs_index, &dev);
    __u64 now = bpf_ktime_get_boot_ns();
    bpf_map_update_elem(&fs_retired, &fs, &now, BPF_ANY);
    return 0;
}

/* ── AppImage images (Lead decision 2026-12-15) ───────────────────────── */

/*
 * Whether `t` is a trusted, not governed process running a trusted AppImage
 * runtime; `v` then holds its uid, its runtime file and that file's write
 * generation.
 */
static __always_inline bool img_server(struct task_struct *t, struct img_sb_val *v)
{
    if (!t || governed(group_flags(t)))
        return false;
    struct file *exe = BPF_CORE_READ(t, mm, exe_file);
    if (!exe)
        return false;
    struct inode *inode = BPF_CORE_READ(exe, f_inode);
    struct obj_key k = {};
    if (!inode || !obj_key_of(inode, &k, NULL))
        return false;
    if (!bpf_map_lookup_elem(&appimage_rt, &k))
        return false;
    __u32 u = task_uid(t);
    if (!file_trusted(exe, u))
        return false;
    v->uid = u;
    v->rt = k;
    v->wgen = wgen_current(&k);
    return true;
}

/*
 * A FUSE superblock is set up. The type-2 AppImage runtime mounts its own
 * image through fusermount3 (or itself, when it runs as root): the mounter
 * or its parent is the server. When that is a trusted AppImage runtime,
 * the superblock is marked for its uid (img_sb). A governed caller never
 * marks one: running the runtime, or fusermount3, from a governed tree
 * makes the server governed.
 */
SEC("fexit/vfs_get_tree")
int BPF_PROG(img_fuse_mount, struct fs_context *fc, int ret)
{
    if (ret != 0 || !active_global())
        return 0;
    char ty[8] = {};
    if (bpf_probe_read_kernel_str(ty, sizeof(ty), BPF_CORE_READ(fc, fs_type, name)) != 5)
        return 0;
    if (ty[0] != 'f' || ty[1] != 'u' || ty[2] != 's' || ty[3] != 'e')
        return 0;
    struct dentry *root = BPF_CORE_READ(fc, root);
    if (!root)
        return 0;
    __u32 dev = BPF_CORE_READ(root, d_sb, s_dev);
    struct task_struct *cur = bpf_get_current_task_btf();
    struct img_sb_val v = {};
    if (!img_server(cur, &v) && !img_server(cur->real_parent, &v))
        return 0;
    bpf_map_update_elem(&img_sb, &dev, &v, BPF_ANY);
    return 0;
}

/* ── Tier 1 refusal programs (1.10, R2-3, audit S3, M10; TR-7 G2) ─────── */

static __always_inline bool name_is(const char *buf, const char *want, int len)
{
    for (int i = 0; i < len; i++) {
        if (buf[i] != want[i])
            return false;
    }
    return true;
}

/* cgroup.procs, cgroup.threads, cgroup.subtree_control, cgroup.kill, cgroup.freeze, cgroup.type on cgroup2. */
static __always_inline bool cgroup_control_file(struct file *file, struct inode *inode, bool *unreadable)
{
    *unreadable = false;
    if (BPF_CORE_READ(inode, i_sb, s_magic) != CGROUP2_SUPER_MAGIC)
        return false;
    char name[32] = {};
    const unsigned char *n = BPF_CORE_READ(file, f_path.dentry, d_name.name);
    if (bpf_probe_read_kernel_str(name, sizeof(name), n) < 0) {
        *unreadable = true;
        return true;
    }
    return name_is(name, "cgroup.procs", 13) || name_is(name, "cgroup.threads", 15) ||
           name_is(name, "cgroup.subtree_control", 23) || name_is(name, "cgroup.kill", 12) ||
           name_is(name, "cgroup.freeze", 14) || name_is(name, "cgroup.type", 12);
}

/* The governed entry of current when the tier 1 programs act for it, else NULL. */
static __always_inline struct proc_trust *t1_governed(struct task_struct *cur)
{
    if (!active_for(cur))
        return NULL;
    struct proc_trust *p = trust_of_group(cur);
    if (!p || !governed(p->flags))
        return NULL;
    return p;
}

static __always_inline int t1_file_open(struct file *file)
{
    if (!open_writes(file))
        return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode)
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = t1_governed(cur);
    if (!p)
        return 0;
    bool unreadable = false;
    if (cgroup_control_file(file, inode, &unreadable))
        return -EPERM; /* an unreadable name fails closed too */
    if (!is_reg(inode))
        return 0;
    struct obj_key k = {};
    __u32 fs_flags = 0;
    if (obj_key_of(inode, &k, &fs_flags) && trusted_current(inode, &k, fs_flags))
        return -EPERM; /* G2: no governed write over a current trusted object */
    int r = gov_written(cur, p, inode, true);
    if (r)
        return r; /* M10: the record was lost, so the write does not happen */
    end_trust(inode);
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

/* Writes through a descriptor: inherited or received cgroupfs descriptors (S3), lost records (M10). */
static __always_inline int t1_file_permission(struct file *file, int mask)
{
    if (!(mask & MAY_WRITE))
        return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode)
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = t1_governed(cur);
    if (!p)
        return 0;
    bool unreadable = false;
    if (cgroup_control_file(file, inode, &unreadable))
        return -EPERM;
    if (!is_reg(inode))
        return 0;
    return gov_written(cur, p, inode, true);
}

SEC("lsm/file_permission")
int BPF_PROG(taint_t1_file_permission_lsm, struct file *file, int mask, int ret)
{
    if (ret)
        return ret;
    return t1_file_permission(file, mask);
}

SEC("fmod_ret/security_file_permission")
int BPF_PROG(taint_t1_file_permission_fmod, struct file *file, int mask, int ret)
{
    if (ret)
        return ret;
    return t1_file_permission(file, mask);
}

/* G2: a governed truncation of a current trusted object is refused; an allowed one moves the generation. */
static __always_inline int t1_truncate(struct inode *inode)
{
    if (!inode || !is_reg(inode))
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!t1_governed(cur))
        return 0;
    struct obj_key k = {};
    __u32 fs_flags = 0;
    if (obj_key_of(inode, &k, &fs_flags) && trusted_current(inode, &k, fs_flags))
        return -EPERM;
    wgen_bump(inode);
    return 0;
}

SEC("lsm/path_truncate")
int BPF_PROG(taint_t1_path_truncate_lsm, const struct path *path, int ret)
{
    if (ret)
        return ret;
    return t1_truncate(BPF_CORE_READ(path, dentry, d_inode));
}

SEC("fmod_ret/security_path_truncate")
int BPF_PROG(taint_t1_path_truncate_fmod, const struct path *path, int ret)
{
    if (ret)
        return ret;
    return t1_truncate(BPF_CORE_READ(path, dentry, d_inode));
}

SEC("lsm/file_truncate")
int BPF_PROG(taint_t1_file_truncate_lsm, struct file *file, int ret)
{
    if (ret)
        return ret;
    return t1_truncate(BPF_CORE_READ(file, f_inode));
}

SEC("fmod_ret/security_file_truncate")
int BPF_PROG(taint_t1_file_truncate_fmod, struct file *file, int ret)
{
    if (ret)
        return ret;
    return t1_truncate(BPF_CORE_READ(file, f_inode));
}

/* G2: a governed rename over a current trusted object is refused. */
static __always_inline int t1_rename(struct dentry *new_dentry)
{
    struct inode *target = BPF_CORE_READ(new_dentry, d_inode);
    if (!target || !is_reg(target))
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!t1_governed(cur))
        return 0;
    struct obj_key k = {};
    __u32 fs_flags = 0;
    if (obj_key_of(target, &k, &fs_flags) && trusted_current(target, &k, fs_flags))
        return -EPERM;
    return 0;
}

SEC("lsm/inode_rename")
int BPF_PROG(taint_t1_inode_rename_lsm, struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir,
             struct dentry *new_dentry, int ret)
{
    if (ret)
        return ret;
    return t1_rename(new_dentry);
}

SEC("fmod_ret/security_inode_rename")
int BPF_PROG(taint_t1_inode_rename_fmod, struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir,
             struct dentry *new_dentry, unsigned int flags, int ret)
{
    if (ret)
        return ret;
    return t1_rename(new_dentry);
}

/* ── Service control: flag changes applied in the kernel (audit M2) ───── */

static __always_inline void ctl_tree(struct ctl_req *r)
{
    __u64 tree = r->tree_id;
    struct tree_state *ts = bpf_map_lookup_elem(&tree_state, &tree);
    if (!ts) {
        r->result = -ENOENT; /* a missing state stays missing (M15, audit M5) */
        return;
    }
    if (r->op == CTL_TREE_OR)
        __sync_fetch_and_or(&ts->flags, r->bits);
    else
        __sync_fetch_and_and(&ts->flags, ~r->bits);
    r->out_flags = ts->flags;
    r->result = 0;
}

/*
 * Clears stop reason `reason`; clears PT_SD_STOPPED as well when no other
 * reason is left, in one compare-and-swap (G-R2-3). Returns 1 when the
 * reason was set and the process is no longer stopped by anyone, 0 when
 * there is nothing for this caller to resume, -EAGAIN under contention.
 */
static __always_inline int ctl_unstop(struct proc_trust *p, __u32 reason)
{
    if (!reason)
        return -EINVAL;
    for (int i = 0; i < 8; i++) {
        __u32 old = p->flags;
        if (!(old & reason))
            return 0;
        __u32 new = old & ~reason;
        bool last = !(new & PT_STOP_REASONS);
        if (last)
            new &= ~PT_SD_STOPPED;
        if (__sync_val_compare_and_swap(&p->flags, old, new) == old)
            return last ? 1 : 0;
    }
    return -EAGAIN;
}

/* `t` is the process's leader thread. */
static __always_inline void ctl_proc(struct task_struct *t, struct ctl_req *r)
{
    if (BPF_CORE_READ(t, pid) != BPF_CORE_READ(t, tgid)) {
        r->result = -ESRCH;
        return;
    }
    struct taint_cfg *c = cfg();
    if (!c || !task_in_scope(t, c)) {
        r->result = -EPERM; /* never a process outside the test scope (audit M1) */
        return;
    }
    if (r->start_boottime && r->start_boottime != BPF_CORE_READ(t, start_boottime)) {
        r->result = -ESTALE;
        return;
    }
    struct proc_trust *p = trust_get(t, r->op == CTL_PROC_OR);
    if (!p) {
        r->result = r->op == CTL_PROC_OR ? -ENOMEM : -ENOENT;
        return;
    }
    r->result = 0;
    if (r->op == CTL_PROC_OR) {
        add_governed(t, p, r->bits & ~PT_COUNTED);
    } else if (r->op == CTL_PROC_PENDING) {
        r->result = mem_ctl_pending(t, p, r->bits);
    } else if (r->op == CTL_PROC_AND) {
        /* Governed flags are never cleared from userspace; stops only through CTL_PROC_UNSTOP. */
        __sync_fetch_and_and(&p->flags,
                             ~(r->bits & ~(PT_GOVERNED_MASK | PT_COUNTED | PT_SD_STOPPED | PT_STOP_REASONS)));
    } else {
        r->result = ctl_unstop(p, r->bits & PT_STOP_REASONS);
    }
    r->out_flags = p->flags;
    r->out_tree = p->tree_id;
}

static __always_inline bool ctl_tree_op(__u32 op)
{
    return op == CTL_TREE_OR || op == CTL_TREE_AND;
}

static __always_inline bool ctl_proc_op(__u32 op)
{
    return op == CTL_PROC_OR || op == CTL_PROC_AND || op == CTL_PROC_UNSTOP || op == CTL_PROC_PENDING;
}

/* bpf_task_from_pid variant, run with BPF_PROG_RUN; loaded where the kfunc is available. */
SEC("syscall")
int taint_ctl_syscall(struct ctl_req *r)
{
    __u32 op = r->op;
    r->done = 1;
    if (ctl_tree_op(op)) {
        ctl_tree(r);
        return 0;
    }
    if (!ctl_proc_op(op) || !bpf_ksym_exists(bpf_task_from_pid)) {
        r->result = -EINVAL;
        return 0;
    }
    struct task_struct *t = bpf_task_from_pid(r->tgid);
    if (!t) {
        r->result = -ESRCH;
        return 0;
    }
    ctl_proc(t, r);
    bpf_task_release(t);
    return 0;
}

/* Iterator variant for kernels without the kfunc (5.14, 6.1): reads the request from ctl_req. */
SEC("iter/task")
int taint_ctl_iter(struct bpf_iter__task *ctx)
{
    struct task_struct *task = ctx->task;
    if (!task)
        return 0;
    __u32 zero = 0;
    struct ctl_req *r = bpf_map_lookup_elem(&ctl_req, &zero);
    if (!r || r->done)
        return 0;
    __u32 op = r->op;
    if (ctl_tree_op(op)) {
        r->done = 1;
        ctl_tree(r);
        return 0;
    }
    if (!ctl_proc_op(op)) {
        r->done = 1;
        r->result = -EINVAL;
        return 0;
    }
    if (BPF_CORE_READ(task, pid) != r->tgid)
        return 0;
    r->done = 1;
    ctl_proc(task, r);
    return 0;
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
    struct taint_cfg *c = cfg();
    if (!c || !task_in_scope(task, c))
        return 0; /* the service never sees a process outside the test scope (audit M1) */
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
 * programs, so userspace derives keys without a second code path; also the
 * kernel's trust answer for the file.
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
    __u32 fs_flags = 0;
    r.has_key = obj_key_of(inode, &r.key, &fs_flags) ? 1 : 0;
    r.fs_flags = fs_flags;
    r.trusted = file_trusted(file, task_uid(task)) ? 1 : 0;
    int writers = BPF_CORE_READ(inode, i_writecount.counter);
    r.writers = writers > 0 ? (__u32)writers : 0;
    BPF_CORE_READ_INTO(&r.uuid, inode, i_sb, s_uuid.b);
    bpf_seq_write(seq, &r, sizeof(r));
    return 0;
}

/* ── Memory layer (B0-L2M): its own source unit in the same skeleton ─── */

#include "memory.bpf.c"

/* ── Origin capture (B0-L6): its own source unit in the same skeleton ── */

#include "origin.bpf.h"
