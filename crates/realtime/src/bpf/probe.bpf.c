// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//
// prx-sd B0 kernel feature probes (design 1.8) and the kernel-claim test
// programs of batch B0-L2 (KC-1).
//
// The loader opens this object once per probe with only the program under
// test set to autoload, so a program the kernel refuses does not hide the
// others. Every refusing program acts only on the thread `target_tid`, so
// a probe never refuses anything for any other task.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* The thread a refusing program acts on; 0 = none. */
__u32 target_tid = 0;
/* The error a refusing program returns (positive errno). */
__s32 refuse_errno = 1;
/* Calls seen by probe programs for target_tid. */
__u64 hits = 0;

struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, __u64);
} probe_storage SEC(".maps");

static __always_inline bool is_target(void)
{
    __u32 tid = (__u32)bpf_get_current_pid_tgid();
    return target_tid != 0 && tid == target_tid;
}

/* fmod_ret programs: the KC-1 checks choose the error through refuse_errno. */
static __always_inline int refuse(void)
{
    if (!is_target())
        return 0;
    __sync_fetch_and_add(&hits, 1);
    return -refuse_errno;
}

#define EPERM 1

/*
 * LSM programs: the verifier requires a return value in [-MAX_ERRNO, 0]
 * (enforced since 6.12) and loses the bounds of a negated variable, so the
 * error is a constant. The tier 1 self-tests expect EPERM.
 */
static __always_inline int refuse_lsm(void)
{
    if (!is_target())
        return 0;
    __sync_fetch_and_add(&hits, 1);
    return -EPERM;
}

/* ── Feature probes ──────────────────────────────────────────────────── */

SEC("lsm/file_open")
int BPF_PROG(probe_lsm_file_open, struct file *file, int ret)
{
    if (ret)
        return ret;
    return refuse_lsm();
}

SEC("fentry/security_file_open")
int BPF_PROG(probe_fentry, struct file *file)
{
    if (is_target())
        __sync_fetch_and_add(&hits, 1);
    return 0;
}

/* Superblock teardown is traceable, so filesystem numbers retire at once (design 1.2, G4). */
SEC("fentry/generic_shutdown_super")
int BPF_PROG(probe_sb_shutdown, struct super_block *sb)
{
    return 0;
}

/* ── Tier 1 self-tests (audit S5): each refuses the target thread's operation ── */

#define MAY_WRITE 0x2

SEC("lsm/task_alloc")
int BPF_PROG(probe_lsm_task_alloc, struct task_struct *task, unsigned long clone_flags, int ret)
{
    if (ret)
        return ret;
    return refuse_lsm();
}

SEC("fmod_ret/security_task_alloc")
int BPF_PROG(probe_fmod_task_alloc, struct task_struct *task, unsigned long clone_flags, int ret)
{
    if (ret)
        return ret;
    return refuse();
}

SEC("lsm/file_permission")
int BPF_PROG(probe_lsm_file_permission, struct file *file, int mask, int ret)
{
    if (ret)
        return ret;
    if (!(mask & MAY_WRITE))
        return 0;
    return refuse_lsm();
}

SEC("fmod_ret/security_file_permission")
int BPF_PROG(probe_fmod_file_permission, struct file *file, int mask, int ret)
{
    if (ret)
        return ret;
    if (!(mask & MAY_WRITE))
        return 0;
    return refuse();
}

/* Task storage written from a tracing program; userspace reads it by pidfd. */
SEC("fentry/security_file_open")
int BPF_PROG(probe_task_storage, struct file *file)
{
    if (!is_target())
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    __u64 *v = bpf_task_storage_get(&probe_storage, cur->group_leader, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
    if (v)
        *v = 0x5d5d5d5d;
    return 0;
}

/* Uses bpf_probe_read_kernel, which lockdown `confidentiality` refuses at load. */
SEC("fentry/security_file_open")
int BPF_PROG(probe_read_kernel, struct file *file)
{
    __u64 ino = 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    bpf_probe_read_kernel(&ino, sizeof(ino), &inode->i_ino);
    if (is_target() && ino)
        __sync_fetch_and_add(&hits, 1);
    return 0;
}

/* ── KC-1: fmod_ret on security_* refuses without the BPF LSM ───────── */

SEC("fmod_ret/security_file_open")
int BPF_PROG(kc1_file_open, struct file *file, int ret)
{
    if (ret)
        return ret;
    return refuse();
}

SEC("fmod_ret/security_path_unlink")
int BPF_PROG(kc1_path_unlink, const struct path *dir, struct dentry *dentry, int ret)
{
    if (ret)
        return ret;
    return refuse();
}

SEC("fmod_ret/security_ptrace_access_check")
int BPF_PROG(kc1_ptrace_access_check, struct task_struct *child, unsigned int mode, int ret)
{
    if (ret)
        return ret;
    return refuse();
}

SEC("fmod_ret/security_task_kill")
int BPF_PROG(kc1_task_kill, struct task_struct *p, struct kernel_siginfo *info, int sig, const struct cred *cred,
             int ret)
{
    if (ret)
        return ret;
    return refuse();
}

SEC("fmod_ret/security_kernel_read_file")
int BPF_PROG(kc1_kernel_read_file, struct file *file, int id, bool contents, int ret)
{
    if (ret)
        return ret;
    return refuse();
}

/* security_bpf gained a `bool kernel` argument in 6.14; only the first is read. */
SEC("fmod_ret/security_bpf")
int BPF_PROG(kc1_bpf, int cmd)
{
    return refuse();
}

SEC("fmod_ret/security_locked_down")
int BPF_PROG(kc1_locked_down, int what, int ret)
{
    if (ret)
        return ret;
    return refuse();
}

SEC("fmod_ret/security_socket_connect")
int BPF_PROG(kc1_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen, int ret)
{
    if (ret)
        return ret;
    return refuse();
}
