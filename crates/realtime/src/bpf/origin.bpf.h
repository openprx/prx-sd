// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//
// prx-sd B0 origin capture (batch B0-L6, design 3.9), part of the taint
// object (included at the end of taint.bpf.c, after entry.bpf.h):
//
//   - a regular file created by a governed process, a process running
//     network code (PT_NETPIPE) or a process with an origin role (browser,
//     mail client, archive tool, toolchain; identity bits 10..13) goes on
//     origin_ring with the creator's executable identity;
//   - every change of user.xdg.origin.url (set or removed, by anyone) goes
//     on origin_ring with the setter, so the journal keeps the host only
//     when the creating program set it (deviations 2 and 3 of the L6
//     handoff: invalidation by a change of the attribute itself, setter
//     matched by executable identity).
//
// Capture is in the kernel because a short-lived creator (curl) has exited
// before any notification could name it. The programs are optional: the
// loader retries without them and reports origin capture off.

#ifndef PRXSD_ORIGIN_BPF_H
#define PRXSD_ORIGIN_BPF_H

#include "origin.h"

#define ORIGIN_XATTR_NAME_LEN 20 /* "user.xdg.origin.url" plus NUL */

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1024 * 1024);
} origin_ring SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, OC_MAX);
    __type(key, __u32);
    __type(value, __u64);
} origin_counters SEC(".maps");

static __always_inline void oc_add(__u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(&origin_counters, &idx);
    if (v)
        __sync_fetch_and_add(v, 1);
}

/* The actor of the current task; false when it has no thread-group leader. */
static __always_inline bool origin_actor_of(struct task_struct *cur, struct origin_actor *a)
{
    struct task_struct *l = leader_of(cur);
    if (!l)
        return false;
    struct proc_trust *p = trust_get(l, false);
    struct entry_proc *ep = ep_get(l, false);
    a->tgid = BPF_CORE_READ(cur, tgid);
    a->start_boottime = BPF_CORE_READ(l, start_boottime);
    a->flags = p ? p->flags : 0;
    a->tree_id = p && governed(p->flags) ? p->tree_id : 0;
    a->id_word = ep ? ep->id_bits : 0;
    struct file *exe = BPF_CORE_READ(cur, mm, exe_file);
    struct inode *ei = exe ? BPF_CORE_READ(exe, f_inode) : NULL;
    if (ei && obj_key_of(ei, &a->exe, NULL)) {
        a->exe_ok = 1;
        a->exe_ctime_ns = inode_ctime_ns(ei);
        a->exe_size = BPF_CORE_READ(ei, i_size);
    }
    return true;
}

static __always_inline bool origin_worth(const struct origin_actor *a)
{
    return governed(a->flags) || (a->flags & PT_NETPIPE) || (a->id_word & ID_ORIGIN_ROLES);
}

SEC("fexit/security_file_open")
int BPF_PROG(origin_file_open, struct file *file, int ret)
{
    if (ret != 0 || !file)
        return 0;
    if (!(BPF_CORE_READ(file, f_mode) & FMODE_CREATED))
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct origin_actor a = {};
    if (!origin_actor_of(cur, &a) || !origin_worth(&a))
        return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    struct obj_key k = {};
    if (!inode || !obj_key_of(inode, &k, NULL)) {
        oc_add(OC_NO_KEY);
        return 0;
    }
    struct origin_event *e = bpf_ringbuf_reserve(&origin_ring, sizeof(*e), 0);
    if (!e) {
        oc_add(OC_RING_FULL);
        return 0;
    }
    e->ts_ns = bpf_ktime_get_boot_ns();
    e->kind = ORIGIN_CREATED;
    e->val_len = 0;
    e->obj = k;
    e->actor = a;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

static __always_inline bool origin_name(const char *name)
{
    char buf[ORIGIN_XATTR_NAME_LEN] = {};
    if (!name || bpf_probe_read_kernel_str(buf, sizeof(buf), name) != ORIGIN_XATTR_NAME_LEN)
        return false;
    const char want[ORIGIN_XATTR_NAME_LEN] = "user.xdg.origin.url";
#pragma unroll
    for (int i = 0; i < ORIGIN_XATTR_NAME_LEN; i++) {
        if (buf[i] != want[i])
            return false;
    }
    return true;
}

static __always_inline int origin_xattr(struct dentry *dentry, const char *name, const void *value, __u64 size,
                                        __u32 kind)
{
    if (!dentry || !origin_name(name))
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct inode *inode = BPF_CORE_READ(dentry, d_inode);
    struct obj_key k = {};
    if (!inode || !obj_key_of(inode, &k, NULL))
        return 0;
    struct origin_event *e = bpf_ringbuf_reserve(&origin_ring, sizeof(*e), 0);
    if (!e) {
        oc_add(OC_RING_FULL);
        return 0;
    }
    e->ts_ns = bpf_ktime_get_boot_ns();
    e->kind = kind;
    e->obj = k;
    __builtin_memset(&e->actor, 0, sizeof(e->actor));
    origin_actor_of(cur, &e->actor);
    __u32 n = 0;
    if (kind == ORIGIN_XATTR_SET && value) {
        n = size < ORIGIN_VAL_MAX - 1 ? (__u32)size : ORIGIN_VAL_MAX - 1;
        if (bpf_probe_read_kernel(e->val, n & (ORIGIN_VAL_MAX - 1), value) < 0)
            n = 0;
    }
    e->val_len = n;
    bpf_ringbuf_submit(e, 0);
    return 0;
}

/*
 * vfs_setxattr(idmap or userns, dentry, name, value, size, flags): six
 * arguments since 5.12. `value` is a `const void *`, which the verifier
 * refuses to read as a typed argument ("type UNKNOWN is not a struct" on
 * 6.12): it, the size and the result are read with the helpers instead.
 */
SEC("fexit/vfs_setxattr")
int BPF_PROG(origin_setxattr, void *idmap, struct dentry *dentry, const char *name)
{
    __u64 ret = 0;
    __u64 value = 0;
    __u64 size = 0;
    if (bpf_get_func_ret(ctx, &ret) || (int)ret != 0)
        return 0;
    if (bpf_get_func_arg(ctx, 3, &value) || bpf_get_func_arg(ctx, 4, &size))
        return 0;
    return origin_xattr(dentry, name, (const void *)value, (size_t)size, ORIGIN_XATTR_SET);
}

/* vfs_removexattr(idmap or userns, dentry, name). */
SEC("fexit/vfs_removexattr")
int BPF_PROG(origin_removexattr, void *idmap, struct dentry *dentry, const char *name, int ret)
{
    if (ret != 0)
        return 0;
    return origin_xattr(dentry, name, NULL, 0, ORIGIN_XATTR_REMOVED);
}

#endif /* PRXSD_ORIGIN_BPF_H */
