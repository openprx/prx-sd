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
//       ptrace by a member. Writes through descriptors a member already holds,
//       truncation and new writable shared file mappings are refused as well:
//       they are the writes the write-open refusal would otherwise let
//       through until the freeze. SIGCONT to a member is refused from anyone
//       but the service (a SIGSTOP freeze cannot be undone by another
//       process), and so is the SIGIO path around security_task_kill:
//       members cannot arm it (F_SETOWN, F_SETSIG, O_ASYNC, FIOSETOWN,
//       SIOCSPGRP, FIOASYNC), and a delivery armed before t0 neither sends
//       SIGCONT to a member nor reaches out of the tree from a member's I/O.
//       Residual: writes through a shared mapping made before t0 pass no
//       hook; the freeze ends them.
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
#define F_SETFL 4
#define F_SETOWN 8
#define F_SETSIG 10
#define F_SETOWN_EX 15
#define FASYNC 020000
#define FIOASYNC 0x5452
#define FIOSETOWN 0x8901
#define SIOCSPGRP 0x8902
#define PROT_WRITE 0x2
#define MAP_SHARED 0x01 /* MAP_SHARED_VALIDATE (0x03) has the bit too */
#define VM_SHARED 0x00000008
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

/* Whether `t` is a command held at exec for the service's decision (PT_STOP_CMDPAT). */
static __always_inline bool held_command(struct task_struct *t)
{
    if (!t)
        return false;
    struct task_struct *l = t->group_leader;
    if (!l)
        return false;
    struct proc_trust *p = leader_trust(l);
    return p && (p->flags & PT_STOP_CMDPAT);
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

/* Whether the current task is the service (taint_cfg.sd_tgid). */
static __always_inline bool current_is_sd(void)
{
    struct taint_cfg *c = cfg();
    return c && c->sd_tgid && (__u32)(bpf_get_current_pid_tgid() >> 32) == c->sd_tgid;
}

/*
 * A member of a stopping tree may signal members of its own tree, except
 * with SIGCONT, which could resume what the stop froze with SIGSTOP; every
 * signal to a process outside the tree is refused (M14). SIGCONT to a member
 * of a stopping tree, or to a command held at exec, is refused from anyone
 * but the service.
 */
static __always_inline int stop_task_kill(struct task_struct *target, int sig)
{
    __u64 tree = stopping_tree(bpf_get_current_task_btf());
    if (tree) {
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
    if (sig == SIGCONT && (stopping_tree(target) || held_command(target)) && !current_is_sd()) {
        stop_count(STOP_CNT_SIGCONT);
        return -EPERM;
    }
    return 0;
}

/*
 * SIGIO delivery (send_sigio), which never passes security_task_kill: no
 * SIGCONT to a member of a stopping tree, and no signal out of a stopping
 * tree from I/O a member triggers. `sig` 0 is SIGIO.
 */
static __always_inline int stop_sigiotask(struct task_struct *tsk, int sig)
{
    if (sig == SIGCONT && (stopping_tree(tsk) || held_command(tsk))) {
        stop_count(STOP_CNT_SIGCONT);
        return -EPERM;
    }
    __u64 tree = stopping_tree(bpf_get_current_task_btf());
    if (tree && tree_of(tsk) != tree) {
        stop_count(STOP_CNT_SIGIO);
        return -EPERM;
    }
    return 0;
}

/* Arming SIGIO by a member: owner, signal number, O_ASYNC. */
static __always_inline int stop_fcntl(unsigned int cmd, unsigned long arg)
{
    if (cmd == F_SETOWN || cmd == F_SETOWN_EX || cmd == F_SETSIG || (cmd == F_SETFL && (arg & FASYNC)))
        return refuse_if_stopping(STOP_CNT_SIGIO);
    return 0;
}

static __always_inline int stop_ioctl(unsigned int cmd)
{
    if (cmd == FIOSETOWN || cmd == SIOCSPGRP || cmd == FIOASYNC)
        return refuse_if_stopping(STOP_CNT_SIGIO);
    return 0;
}

/* A new writable shared mapping of a file. */
static __always_inline int stop_mmap(struct file *file, unsigned long prot, unsigned long flags)
{
    if (!file || !(prot & PROT_WRITE) || !(flags & MAP_SHARED))
        return 0;
    return refuse_if_stopping(STOP_CNT_MMAP);
}

/* Write access added to a shared file mapping. */
static __always_inline int stop_mprotect(struct vm_area_struct *vma, unsigned long prot)
{
    if (!(prot & PROT_WRITE) || !vma)
        return 0;
    if (!BPF_CORE_READ(vma, vm_file) || !(BPF_CORE_READ(vma, vm_flags) & VM_SHARED))
        return 0;
    return refuse_if_stopping(STOP_CNT_MMAP);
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

/* ── SIGIO: arming by members, and delivery ──────────────────────────── */

SEC("lsm/file_send_sigiotask")
int BPF_PROG(stop_sigiotask_lsm, struct task_struct *tsk, struct fown_struct *fown, int sig, int ret)
{
    if (ret)
        return ret;
    return stop_sigiotask(tsk, sig);
}

SEC("fmod_ret/security_file_send_sigiotask")
int BPF_PROG(stop_sigiotask_fmod, struct task_struct *tsk, struct fown_struct *fown, int sig, int ret)
{
    if (ret)
        return ret;
    return stop_sigiotask(tsk, sig);
}

SEC("lsm/file_fcntl")
int BPF_PROG(stop_fcntl_lsm, struct file *file, unsigned int cmd, unsigned long arg, int ret)
{
    if (ret)
        return ret;
    return stop_fcntl(cmd, arg);
}

SEC("fmod_ret/security_file_fcntl")
int BPF_PROG(stop_fcntl_fmod, struct file *file, unsigned int cmd, unsigned long arg, int ret)
{
    if (ret)
        return ret;
    return stop_fcntl(cmd, arg);
}

SEC("lsm/file_ioctl")
int BPF_PROG(stop_ioctl_lsm, struct file *file, unsigned int cmd, unsigned long arg, int ret)
{
    if (ret)
        return ret;
    return stop_ioctl(cmd);
}

SEC("fmod_ret/security_file_ioctl")
int BPF_PROG(stop_ioctl_fmod, struct file *file, unsigned int cmd, unsigned long arg, int ret)
{
    if (ret)
        return ret;
    return stop_ioctl(cmd);
}

/* The 32-bit ioctl(2) on Linux 6.8+ (before, it went through file_ioctl). */
SEC("lsm/file_ioctl_compat")
int BPF_PROG(stop_ioctl_compat_lsm, struct file *file, unsigned int cmd, unsigned long arg, int ret)
{
    if (ret)
        return ret;
    return stop_ioctl(cmd);
}

SEC("fmod_ret/security_file_ioctl_compat")
int BPF_PROG(stop_ioctl_compat_fmod, struct file *file, unsigned int cmd, unsigned long arg, int ret)
{
    if (ret)
        return ret;
    return stop_ioctl(cmd);
}

/* ── Writable shared mappings ────────────────────────────────────────── */

SEC("lsm/mmap_file")
int BPF_PROG(stop_mmap_lsm, struct file *file, unsigned long reqprot, unsigned long prot, unsigned long flags, int ret)
{
    if (ret)
        return ret;
    return stop_mmap(file, prot, flags);
}

SEC("fmod_ret/security_mmap_file")
int BPF_PROG(stop_mmap_fmod, struct file *file, unsigned long prot, unsigned long flags, int ret)
{
    if (ret)
        return ret;
    return stop_mmap(file, prot, flags);
}

SEC("lsm/file_mprotect")
int BPF_PROG(stop_mprotect_lsm, struct vm_area_struct *vma, unsigned long reqprot, unsigned long prot, int ret)
{
    if (ret)
        return ret;
    return stop_mprotect(vma, prot);
}

SEC("fmod_ret/security_file_mprotect")
int BPF_PROG(stop_mprotect_fmod, struct vm_area_struct *vma, unsigned long reqprot, unsigned long prot, int ret)
{
    if (ret)
        return ret;
    return stop_mprotect(vma, prot);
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
