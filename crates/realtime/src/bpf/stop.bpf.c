// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//
// prx-sd B0 tree stop (batch B0-L4): the tier 1 refusals for members of a
// tree that rule M or rule K is stopping, and the KC-11 trace program.
//
// Design: docs/plans/P000-B0-default-protection-design.md, revision 6.1:
//   3.7 step 1 (M14): from the moment the service sets TS_STOPPING in the
//       tree's tree_state, the kernel refuses every write-open, unlink,
//       rename, connect and fork by members, every signal from a member to a
//       process outside the tree, every SIGCONT from a member, and every
//       ptrace by a member. Writes through descriptors a member already holds
//       and truncation are refused as well: they are the writes the
//       write-open refusal would otherwise let through until the freeze.
//   1.8 KC-11: a write to cgroup.kill signals the members without
//       check_kill_permission, so security_task_kill never runs for them.
//
// This unit is loaded beside taint.bpf.c and shares its pinned maps
// (proc_trust or proc_trust_fb, tree_state, taint_cfg); the declarations
// below must stay identical to taint.bpf.c's, or the loader's map reuse
// fails. It writes none of the shared maps. Its programs carry no
// generation check: two generations of the stop unit attached at once
// refuse the same things. The test-scope filter of taint_cfg applies (1.10,
// audit M1).
//
// Tier 1 only (BPF LSM or fmod_ret on the security_* functions, claim KC-1).
// In tier 2 nothing here is attached except the KC-11 trace in tests; the
// stop then rests on the freeze and the kill (stop.rs).

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "taint.h"
#include "stop.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define EPERM 1
#define SIGCONT 18
#define FMODE_WRITE 0x2
#define O_TRUNC 00001000
#define MAY_WRITE 0x2
#define MAY_APPEND 0x8
#define SCOPE_MAX_DEPTH 32

/* 1: proc_trust is BPF task storage; 0: the fallback hash (set by the loader, as for taint). */
const volatile __u32 use_task_storage = 1;

/* ── Maps shared with taint.bpf.c (reused from their pins) ───────────── */

struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct proc_trust);
} proc_trust SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1); /* set by the loader to the pinned capacity */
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
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct taint_cfg);
} taint_cfg SEC(".maps");

/* ── The stop unit's own maps (not pinned) ───────────────────────────── */

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, STOP_CNT_MAX);
    __type(key, __u32);
    __type(value, __s64);
} stop_counters SEC(".maps");

/* KC-11 trace target: the tgid whose security_task_kill calls are counted; 0 = none. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} stop_trace SEC(".maps");

/* ── Helpers (read-only copies of taint.bpf.c's) ─────────────────────── */

static __always_inline void stop_count(__u32 idx)
{
    __s64 *c = bpf_map_lookup_elem(&stop_counters, &idx);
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

/* The entry of thread-group leader `l`, never created here. */
static __always_inline struct proc_trust *leader_trust(struct task_struct *l)
{
    if (use_task_storage)
        return bpf_task_storage_get(&proc_trust, l, 0, 0);
    __u32 tid = BPF_CORE_READ(l, pid);
    struct proc_trust_fb *fb = bpf_map_lookup_elem(&proc_trust_fb, &tid);
    if (!fb || fb->start_boottime != BPF_CORE_READ(l, start_boottime))
        return NULL; /* a stale entry of a reused id */
    return &fb->t;
}

/* The tree id of `t`'s thread group, 0 without one. */
static __always_inline __u64 tree_of(struct task_struct *t)
{
    if (!t)
        return 0;
    /* A BTF walk, as taint.bpf.c's leader_of: task storage needs a BTF task pointer. */
    struct task_struct *l = t->group_leader;
    if (!l)
        return 0;
    struct proc_trust *p = leader_trust(l);
    return p ? p->tree_id : 0;
}

/* The tree of `t` when that tree is stopping (TS_STOPPING) and `t` is in the test scope, else 0. */
static __always_inline __u64 stopping_tree(struct task_struct *t)
{
    struct taint_cfg *c = cfg();
    if (!c || !task_in_scope(t, c))
        return 0;
    __u64 tree = tree_of(t);
    if (!tree)
        return 0;
    struct tree_state *ts = bpf_map_lookup_elem(&tree_state, &tree);
    if (!ts || !(ts->flags & TS_STOPPING))
        return 0;
    return tree;
}

static __always_inline bool current_stopping(void)
{
    return stopping_tree(bpf_get_current_task_btf()) != 0;
}

/* Refuses for a member of a stopping tree and counts the refusal under `idx`. */
static __always_inline int refuse_if_stopping(__u32 idx)
{
    if (!current_stopping())
        return 0;
    stop_count(idx);
    return -EPERM;
}

/* ── Decisions shared by the LSM and fmod_ret variants ───────────────── */

static __always_inline int stop_file_open(struct file *file)
{
    __u32 fmode = BPF_CORE_READ(file, f_mode);
    __u32 fflags = BPF_CORE_READ(file, f_flags);
    /* O_RDONLY | O_TRUNC truncates without FMODE_WRITE (as in taint.bpf.c). */
    if (!(fmode & FMODE_WRITE) && !(fflags & O_TRUNC))
        return 0;
    return refuse_if_stopping(STOP_CNT_WRITE);
}

static __always_inline int stop_file_permission(int mask)
{
    if (!(mask & (MAY_WRITE | MAY_APPEND)))
        return 0;
    return refuse_if_stopping(STOP_CNT_WRITE);
}

/*
 * A member of a stopping tree may signal members of its own tree, except
 * with SIGCONT, which could resume what the stop froze with SIGSTOP; every
 * signal to a process outside the tree is refused (M14).
 */
static __always_inline int stop_task_kill(struct task_struct *target, int sig)
{
    __u64 tree = stopping_tree(bpf_get_current_task_btf());
    if (!tree)
        return 0;
    if (sig == SIGCONT) {
        stop_count(STOP_CNT_SIGCONT);
        return -EPERM;
    }
    if (tree_of(target) != tree) {
        stop_count(STOP_CNT_SIGNAL);
        return -EPERM;
    }
    return 0;
}

/* ── Write-opens, writes through descriptors, truncation ─────────────── */

SEC("lsm/file_open")
int BPF_PROG(stop_file_open_lsm, struct file *file, int ret)
{
    if (ret)
        return ret;
    return stop_file_open(file);
}

SEC("fmod_ret/security_file_open")
int BPF_PROG(stop_file_open_fmod, struct file *file, int ret)
{
    if (ret)
        return ret;
    return stop_file_open(file);
}

SEC("lsm/file_permission")
int BPF_PROG(stop_file_permission_lsm, struct file *file, int mask, int ret)
{
    if (ret)
        return ret;
    return stop_file_permission(mask);
}

SEC("fmod_ret/security_file_permission")
int BPF_PROG(stop_file_permission_fmod, struct file *file, int mask, int ret)
{
    if (ret)
        return ret;
    return stop_file_permission(mask);
}

SEC("lsm/path_truncate")
int BPF_PROG(stop_path_truncate_lsm, const struct path *path, int ret)
{
    if (ret)
        return ret;
    return refuse_if_stopping(STOP_CNT_WRITE);
}

SEC("fmod_ret/security_path_truncate")
int BPF_PROG(stop_path_truncate_fmod, const struct path *path, int ret)
{
    if (ret)
        return ret;
    return refuse_if_stopping(STOP_CNT_WRITE);
}

SEC("lsm/file_truncate")
int BPF_PROG(stop_file_truncate_lsm, struct file *file, int ret)
{
    if (ret)
        return ret;
    return refuse_if_stopping(STOP_CNT_WRITE);
}

SEC("fmod_ret/security_file_truncate")
int BPF_PROG(stop_file_truncate_fmod, struct file *file, int ret)
{
    if (ret)
        return ret;
    return refuse_if_stopping(STOP_CNT_WRITE);
}

/* ── Unlink and rename ───────────────────────────────────────────────── */

SEC("lsm/inode_unlink")
int BPF_PROG(stop_inode_unlink_lsm, struct inode *dir, struct dentry *dentry, int ret)
{
    if (ret)
        return ret;
    return refuse_if_stopping(STOP_CNT_UNLINK);
}

SEC("fmod_ret/security_inode_unlink")
int BPF_PROG(stop_inode_unlink_fmod, struct inode *dir, struct dentry *dentry, int ret)
{
    if (ret)
        return ret;
    return refuse_if_stopping(STOP_CNT_UNLINK);
}

SEC("lsm/inode_rename")
int BPF_PROG(stop_inode_rename_lsm, struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir,
             struct dentry *new_dentry, int ret)
{
    if (ret)
        return ret;
    return refuse_if_stopping(STOP_CNT_RENAME);
}

SEC("fmod_ret/security_inode_rename")
int BPF_PROG(stop_inode_rename_fmod, struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir,
             struct dentry *new_dentry, unsigned int flags, int ret)
{
    if (ret)
        return ret;
    return refuse_if_stopping(STOP_CNT_RENAME);
}

/* ── Connect ─────────────────────────────────────────────────────────── */

SEC("lsm/socket_connect")
int BPF_PROG(stop_socket_connect_lsm, struct socket *sock, struct sockaddr *address, int addrlen, int ret)
{
    if (ret)
        return ret;
    return refuse_if_stopping(STOP_CNT_CONNECT);
}

SEC("fmod_ret/security_socket_connect")
int BPF_PROG(stop_socket_connect_fmod, struct socket *sock, struct sockaddr *address, int addrlen, int ret)
{
    if (ret)
        return ret;
    return refuse_if_stopping(STOP_CNT_CONNECT);
}

/* ── Fork (task_alloc: every clone, threads included) ────────────────── */

SEC("lsm/task_alloc")
int BPF_PROG(stop_task_alloc_lsm, struct task_struct *task, unsigned long clone_flags, int ret)
{
    if (ret)
        return ret;
    return refuse_if_stopping(STOP_CNT_FORK);
}

SEC("fmod_ret/security_task_alloc")
int BPF_PROG(stop_task_alloc_fmod, struct task_struct *task, unsigned long clone_flags, int ret)
{
    if (ret)
        return ret;
    return refuse_if_stopping(STOP_CNT_FORK);
}

/* ── Signals ─────────────────────────────────────────────────────────── */

SEC("lsm/task_kill")
int BPF_PROG(stop_task_kill_lsm, struct task_struct *p, struct kernel_siginfo *info, int sig,
             const struct cred *cred, int ret)
{
    if (ret)
        return ret;
    return stop_task_kill(p, sig);
}

SEC("fmod_ret/security_task_kill")
int BPF_PROG(stop_task_kill_fmod, struct task_struct *p, struct kernel_siginfo *info, int sig,
             const struct cred *cred, int ret)
{
    if (ret)
        return ret;
    return stop_task_kill(p, sig);
}

/* ── ptrace by a member, as tracer or as PTRACE_TRACEME tracee ───────── */

SEC("lsm/ptrace_access_check")
int BPF_PROG(stop_ptrace_access_lsm, struct task_struct *child, unsigned int mode, int ret)
{
    if (ret)
        return ret;
    return refuse_if_stopping(STOP_CNT_PTRACE);
}

SEC("fmod_ret/security_ptrace_access_check")
int BPF_PROG(stop_ptrace_access_fmod, struct task_struct *child, unsigned int mode, int ret)
{
    if (ret)
        return ret;
    return refuse_if_stopping(STOP_CNT_PTRACE);
}

SEC("lsm/ptrace_traceme")
int BPF_PROG(stop_ptrace_traceme_lsm, struct task_struct *parent, int ret)
{
    if (ret)
        return ret;
    return refuse_if_stopping(STOP_CNT_PTRACE);
}

SEC("fmod_ret/security_ptrace_traceme")
int BPF_PROG(stop_ptrace_traceme_fmod, struct task_struct *parent, int ret)
{
    if (ret)
        return ret;
    return refuse_if_stopping(STOP_CNT_PTRACE);
}

/* ── KC-11 trace (tests only; never attached by the service) ─────────── */

SEC("fentry/security_task_kill")
int BPF_PROG(stop_kc11_trace, struct task_struct *p, struct kernel_siginfo *info, int sig, const struct cred *cred)
{
    __u32 zero = 0;
    __u32 *want = bpf_map_lookup_elem(&stop_trace, &zero);
    if (!want || !*want || !p)
        return 0;
    if (BPF_CORE_READ(p, tgid) == *want)
        stop_count(STOP_CNT_KC11);
    return 0;
}
