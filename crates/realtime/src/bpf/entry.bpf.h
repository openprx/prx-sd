// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//
// prx-sd B0 entry-point taint (batch B0-L2E), included by taint.bpf.c after
// the shared helpers (proc_trust access, add_governed, the object key and
// the trust lookup), so it shares their maps and code. Its own programs are
// all named entry_*; the loader attaches them from its own list.
//
// It is included just before taint_exec, which calls entry_exec().
//
// Design: docs/plans/P000-B0-default-protection-design.md, revision 6.1:
//   TR-4   interpreter rule by identity: argv read from the new mm at
//          sched_process_exec, the per-interpreter grammar (interp_opts),
//          busybox and toybox applets, the operand bound at every open by its
//          dentry chain (security_file_open) or its literal name
//          (do_filp_open), implicit operands, fd 0 at exec
//   TR-5   network data: PT_NETIO and PT_NETDATA at inet I/O, writer bits on
//          every pipe and Unix socket fill path, PT_NETREAD, marking
//          processes, NET_DERIVED object marks, the reader rules
//   TR-5b  inline interpreters and shells at their first inet I/O
//   TR-11  package managers by identity and location (PT_PKGFILE)
//   TR-12  PKGMGR_WRITTEN marks (decided by the group B hold)
//   H-6    code read as data by a non-governed interpreter
//   M1, N3 the manager family and sd's own processes neither mark nor pass on
//          network data
//
// Every flag change is a monotonic OR (or a clear of a pending flag), so the
// separate programs on one hook may run in any order.

#include "entry.h"

/* Set by the loader: bpf_loop is available (5.17+). Without it the argv
 * grammar is not applied (degraded row, reported by the loader). */
const volatile __u32 has_bpf_loop = 0;

#define AF_UNIX 1
#define AF_INET 2
#define AF_INET6 10
#define AT_FDCWD -100
#define S_IFIFO 0010000
#define S_IFSOCK 0140000
#define MAX_ERRNO 4095
#define FNV_OFF 0xcbf29ce484222325ULL
#define FNV_PRIME 0x100000001b3ULL
#define ARGV_MASK (2 * ARGV_MAX - 1)
#define NAME_MASK (2 * LIT_MAX - 1)
#define PKG_WALK_MAX 16
#define FMODE_CREATED 0x100000
#define MNT_HOPS 4

/* Pseudo filesystems no package is read from (TR-11). */
#define PROC_SUPER_MAGIC 0x9fa0
#define SYSFS_MAGIC 0x62656572
#define DEVPTS_SUPER_MAGIC 0x1cd1
#define CGROUP_SUPER_MAGIC 0x27e0eb
#define SECURITYFS_MAGIC 0x73636673
#define DEBUGFS_MAGIC 0x64626720
#define TRACEFS_MAGIC 0x74726163
#define BPF_FS_MAGIC 0xcafe4a11
#define CONFIGFS_MAGIC 0x62656570
#define EFIVARFS_MAGIC 0xde5e81e4
#define PSTOREFS_MAGIC 0x6165676C
#define MQUEUE_MAGIC 0x19800202

/* entry_cfg flags (set by the service) */
#define ECFG_PKG_VERIFY (1u << 0) /* the group B verification hold is live: cache paths are deferred, not exempt */

/* ── Maps ────────────────────────────────────────────────────────────── */

struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct entry_proc);
} entry_proc SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1); /* resized by the loader like proc_trust_fb */
    __type(key, __u32);
    __type(value, struct entry_proc_fb);
} entry_proc_fb SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct opt_key);
    __type(value, __u32);
} interp_opts SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, GRAMMARS_MAX);
    __type(key, __u32);
    __type(value, __u32);
} interp_grammar SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, __u32);
} interp_names SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, GRAMMARS_MAX);
    __type(key, __u32);
    __type(value, struct implicit_row);
} implicit_tool SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct opt_key);
    __type(value, __u32);
} implicit_sub SEC(".maps");

/* Writer bits of pipes that carried network, governed or marking data. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, __u64); /* struct pipe_inode_info * */
    __type(value, __u32);
} pipe_mark SEC(".maps");

/*
 * The source a splice moves into a pipe, keyed by the pipe: another pipe, or
 * a Unix socket (bit 0 set). Recorded before the move, so a reader of the
 * pipe sees the source's bits even when it wakes before the mover returns.
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, __u64);   /* struct pipe_inode_info * */
    __type(value, __u64); /* struct pipe_inode_info *, or struct sock * | 1 */
} pipe_src SEC(".maps");

/* Writer bits of Unix sockets, on the receiving socket. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, __u64); /* struct sock * */
    __type(value, __u32);
} sock_mark SEC(".maps");

/* NET_DERIVED, PKGMGR_WRITTEN and PKGFILE_OK by object (TR-5, TR-11, TR-12). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 262144);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct obj_key);
    __type(value, __u32);
} obj_mark SEC(".maps");

/* The managers' locations (TR-11), filled by the service at start. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct obj_key);
    __type(value, __u32);
} pkg_dirs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} entry_cfg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, ECNT_MAX);
    __type(key, __u32);
    __type(value, __s64);
} entry_counters SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct argv_scratch);
} argv_scratch SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct name_scratch);
} name_scratch SEC(".maps");

/* A zero entry_proc_fb: the source of a new fallback entry, so no 128-byte initialiser sits on the stack. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct entry_proc_fb);
} ep_zero SEC(".maps");

/* Deferred open decisions by thread (audit MF-12: one slot per process raced between threads). */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32); /* tid */
    __type(value, struct entry_defer);
} entry_defer SEC(".maps");

/* Persistence directories whose code files H-6 does not apply to (audit MF-8; filled by the service). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct obj_key);
    __type(value, __u32); /* H6_SKIP_* */
} h6_skip SEC(".maps");

/* ── Small helpers ───────────────────────────────────────────────────── */

static __always_inline void ecnt_add(__u32 idx, __s64 v)
{
    __s64 *c = bpf_map_lookup_elem(&entry_counters, &idx);
    if (c)
        __sync_fetch_and_add(c, v);
}

static __always_inline __s64 ecnt_get(__u32 idx)
{
    __s64 *c = bpf_map_lookup_elem(&entry_counters, &idx);
    return c ? *c : 0;
}

static __always_inline __u32 entry_flags(void)
{
    __u32 zero = 0;
    __u32 *v = bpf_map_lookup_elem(&entry_cfg, &zero);
    return v ? *v : 0;
}

static __always_inline __u64 fnv_step(__u64 h, __u8 b)
{
    return (h ^ b) * FNV_PRIME;
}

/*
 * All ones when a < b (both below 2^63), else 0, without a branch. A loop
 * that stops at an unknown length refines the length's bounds at every
 * step and the verifier keeps each way out as a state of its own; masks
 * keep one path (E2BIG on 6.12). The barriers keep clang from turning the
 * mask back into a comparison.
 */
static __always_inline __u64 lt_mask(__u64 a, __u64 b)
{
    __u64 d = a - b;
    barrier_var(d);
    __u64 m = (__u64)0 - (d >> 63);
    barrier_var(m);
    return m;
}

/* All ones when byte `c` is `want`, else 0, without a branch. */
static __always_inline __u64 eq_mask(__u8 c, __u8 want)
{
    __u64 x = (__u64)(__u8)(c ^ want);
    barrier_var(x);
    __u64 m = (__u64)0 - ((x - 1) >> 63);
    barrier_var(m);
    return m;
}

static __always_inline bool is_err_ptr(const void *p)
{
    return (unsigned long)p >= (unsigned long)-MAX_ERRNO;
}

static __always_inline __u32 inode_type(struct inode *inode)
{
    return BPF_CORE_READ(inode, i_mode) & S_IFMT;
}

static __always_inline bool entry_open_writes(struct file *file)
{
    __u32 fmode = BPF_CORE_READ(file, f_mode);
    __u32 fflags = BPF_CORE_READ(file, f_flags);
    return (fmode & FMODE_WRITE) || (fflags & O_TRUNC);
}

static __always_inline bool entry_open_reads(struct file *file)
{
    return (BPF_CORE_READ(file, f_mode) & FMODE_READ) != 0;
}

/* sd's own service process (N3, R5-5: keyed to the recorded service tgid). */
static __always_inline bool is_sd(struct task_struct *t, struct taint_cfg *c)
{
    return c && c->sd_tgid && BPF_CORE_READ(t, tgid) == c->sd_tgid;
}

/* ── entry_proc access (on the leader, like proc_trust) ──────────────── */

static __always_inline struct entry_proc *ep_get(struct task_struct *t, bool create)
{
    if (use_task_storage)
        return bpf_task_storage_get(&entry_proc, t, 0, create ? BPF_LOCAL_STORAGE_GET_F_CREATE : 0);

    __u32 tid = BPF_CORE_READ(t, pid);
    __u64 start = BPF_CORE_READ(t, start_boottime);
    struct entry_proc_fb *fb = bpf_map_lookup_elem(&entry_proc_fb, &tid);
    if (fb) {
        if (fb->start_boottime == start)
            return &fb->e;
        if (!create)
            return NULL;
        __builtin_memset(&fb->e, 0, sizeof(fb->e));
        fb->start_boottime = start;
        return &fb->e;
    }
    if (!create)
        return NULL;
    __u32 zero = 0;
    struct entry_proc_fb *init = bpf_map_lookup_elem(&ep_zero, &zero);
    if (!init)
        return NULL;
    if (bpf_map_update_elem(&entry_proc_fb, &tid, init, BPF_NOEXIST) != 0)
        return NULL;
    fb = bpf_map_lookup_elem(&entry_proc_fb, &tid);
    if (!fb)
        return NULL;
    fb->start_boottime = start;
    return &fb->e;
}

static __always_inline void ep_delete(struct task_struct *t)
{
    if (use_task_storage) {
        bpf_task_storage_delete(&entry_proc, t);
        return;
    }
    __u32 tid = BPF_CORE_READ(t, pid);
    struct entry_proc_fb *fb = bpf_map_lookup_elem(&entry_proc_fb, &tid);
    if (fb && fb->start_boottime == BPF_CORE_READ(t, start_boottime))
        bpf_map_delete_elem(&entry_proc_fb, &tid);
}

static __always_inline struct entry_proc *ep_of_group(struct task_struct *t)
{
    struct task_struct *l = leader_of(t);
    return l ? ep_get(l, false) : NULL;
}

/* The exec-window entry: the exec'ing thread's own with task storage (it is
 * the leader after de_thread), the leader's key with the fallback hash. */
static __always_inline struct task_struct *ep_exec_target(struct task_struct *cur)
{
    struct task_struct *l = leader_of(cur);
    if (use_task_storage || !l)
        return cur;
    return l;
}

/* ── Process facts (TR-5, M1, N3) ────────────────────────────────────── */

/* A non-governed member of the manager family, or sd itself: neither marks nor passes on network data. */
static __always_inline bool net_exempt(struct task_struct *cur, struct taint_cfg *c, __u32 flags,
                                       struct entry_proc *ep)
{
    if (is_sd(cur, c))
        return true;
    return ep && (ep->eflags & EP_FAMILY) && !governed(flags);
}

/* Marks the regular files it writes (TR-5 as refined by X-15). */
static __always_inline bool marking(__u32 flags, struct entry_proc *ep)
{
    if (flags & PT_NETREAD)
        return true;
    return ep && (ep->id_bits & (ID_NETFETCH | ID_INTERP | ID_SHELL)) && (flags & PT_NETIO);
}

static __always_inline __u32 writer_bits(struct task_struct *cur, struct taint_cfg *c, struct proc_trust *p,
                                         struct entry_proc *ep)
{
    __u32 flags = p ? p->flags : 0;
    if (net_exempt(cur, c, flags, ep))
        return 0;
    __u32 w = 0;
    if (flags & PT_NETDATA)
        w |= W_NETDATA;
    if (governed(flags))
        w |= W_GOV;
    if (marking(flags, ep))
        w |= W_MARKING;
    return w;
}

/* ORs flags that do not govern (PT_NETIO, PT_NETDATA, PT_NETREAD) into the leader's entry. */
static __always_inline void proc_or(struct task_struct *l, __u32 bits)
{
    struct proc_trust *p = trust_get(l, true);
    if (!p) {
        ecnt_add(ECNT_EP_FAIL, 1);
        return;
    }
    if ((p->flags & bits) != bits)
        __sync_fetch_and_or(&p->flags, bits);
}

/* ORs governed flags into the leader's entry; no entry for a governed fact fails closed. */
static __always_inline void gov_or(struct task_struct *l, __u32 bits)
{
    struct proc_trust *p = trust_get(l, true);
    if (!p) {
        cnt_add(CNT_FAIL_CLOSED, 1);
        bpf_send_signal(SIGKILL);
        return;
    }
    if ((p->flags & bits) != bits)
        add_governed(l, p, bits);
}

/*
 * The reader side of TR-5: a read from a pipe or Unix socket whose writers
 * left `bits`. `obj` is the pipe or socket, for the code-stream rule: an
 * interpreter whose code comes from its fd 0 gets PT_NETPIPE before the
 * bytes reach it (the exec-time fd 0 check alone races with the writer).
 */
static __always_inline void reader_take(struct task_struct *cur, struct taint_cfg *c, __u32 bits, __u64 obj)
{
    if (!bits)
        return;
    struct task_struct *l = leader_of(cur);
    if (!l)
        return;
    struct proc_trust *p = trust_get(l, false);
    struct entry_proc *ep = ep_get(l, false);
    __u32 flags = p ? p->flags : 0;
    if (net_exempt(cur, c, flags, ep))
        return;
    /*
     * Bytes a marking writer passed on (`cat` of a download) are network data
     * for the reader as well (audit MF-7, R3-4): `cat x | sh` and
     * `sh -c "$(cat x)"` must see them.
     */
    __u32 add = 0;
    if (bits & (W_NETDATA | W_GOV | W_MARKING))
        add |= PT_NETDATA;
    if (bits & W_MARKING)
        add |= PT_NETREAD;
    if (add)
        proc_or(l, add);
    if (ep && (ep->eflags & EP_CODE_STREAM) && ep->code_obj == obj && (bits & (W_NETDATA | W_GOV | W_MARKING)))
        gov_or(l, PT_NETPIPE);
}

/* ── Network I/O (TR-5, TR-5b) ───────────────────────────────────────── */

static __always_inline void net_io(void)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct taint_cfg *c = active_for(cur);
    if (!c)
        return;
    struct task_struct *l = leader_of(cur);
    if (!l)
        return;
    struct proc_trust *p = trust_get(l, false);
    struct entry_proc *ep = ep_get(l, false);
    __u32 flags = p ? p->flags : 0;
    bool exempt = net_exempt(cur, c, flags, ep);
    __u32 add = exempt ? PT_NETIO : (PT_NETIO | PT_NETDATA);
    if ((flags & add) != add)
        proc_or(l, add);
    if (exempt || !ep)
        return;
    /* TR-5b: a shell, or an interpreter running inline code, at its own inet I/O. */
    bool shell = ep->id_bits & ID_SHELL;
    bool inline_interp = (ep->id_bits & ID_INTERP) && (ep->eflags & EP_INLINE);
    if ((shell || inline_interp) && !(flags & PT_NETPIPE))
        gov_or(l, PT_NETPIPE);
}

static __always_inline bool sock_inet(struct socket *sock)
{
    if (!sock)
        return false;
    struct sock *sk = BPF_CORE_READ(sock, sk);
    if (!sk)
        return false;
    __u16 fam = BPF_CORE_READ(sk, __sk_common.skc_family);
    return fam == AF_INET || fam == AF_INET6;
}

SEC("fentry/security_socket_connect")
int BPF_PROG(entry_sock_connect, struct socket *sock, struct sockaddr *address, int addrlen)
{
    if (sock_inet(sock))
        net_io();
    return 0;
}

SEC("fentry/security_socket_accept")
int BPF_PROG(entry_sock_accept, struct socket *sock, struct socket *newsock)
{
    if (sock_inet(sock))
        net_io();
    return 0;
}

SEC("fentry/inet_recvmsg")
int BPF_PROG(entry_inet_recv, struct socket *sock)
{
    net_io();
    return 0;
}

SEC("fentry/inet6_recvmsg")
int BPF_PROG(entry_inet6_recv, struct socket *sock)
{
    net_io();
    return 0;
}

/* ── Pipes (TR-5, KC-16) ─────────────────────────────────────────────── */

static __always_inline void mark_obj_bits(void *map, __u64 key, __u32 w, __u32 lost_idx)
{
    __u32 *v = bpf_map_lookup_elem(map, &key);
    if (v) {
        if ((*v & w) != w)
            __sync_fetch_and_or(v, w);
        return;
    }
    if (bpf_map_update_elem(map, &key, &w, BPF_NOEXIST) == 0)
        return;
    v = bpf_map_lookup_elem(map, &key);
    if (v)
        __sync_fetch_and_or(v, w);
    else
        ecnt_add(lost_idx, 1);
}

/* Records the current writer's bits (and `extra`) on pipe `pipe`. */
static __always_inline void pipe_written(void *pipe, __u32 extra)
{
    if (!pipe)
        return;
    struct task_struct *cur = bpf_get_current_task_btf();
    struct taint_cfg *c = active_for(cur);
    if (!c)
        return;
    struct task_struct *l = leader_of(cur);
    if (!l)
        return;
    __u32 w = writer_bits(cur, c, trust_get(l, false), ep_get(l, false)) | extra;
    if (w)
        mark_obj_bits(&pipe_mark, (__u64)pipe, w, ECNT_PIPE_LOST);
}

/* The bits of a pipe; an unrecorded pipe counts as network data once records were lost (KC-16 fall-back). */
static __always_inline __u32 pipe_bits(void *pipe)
{
    __u64 key = (__u64)pipe;
    __u32 *v = bpf_map_lookup_elem(&pipe_mark, &key);
    if (v)
        return *v;
    return ecnt_get(ECNT_PIPE_LOST) > 0 ? W_NETDATA : 0;
}

#define PIPE_SRC_SOCK  1ULL
#define PIPE_SRC_DEPTH 3

/* The recorded bits of a Unix socket (no fall-back). */
static __always_inline __u32 sock_bits_raw(__u64 sk)
{
    __u32 *v = bpf_map_lookup_elem(&sock_mark, &sk);
    return v ? *v : 0;
}

/* The bits of the sources splices moved into `pipe`, up to PIPE_SRC_DEPTH links back. */
static __always_inline __u32 pipe_src_bits(__u64 pipe)
{
    __u32 bits = 0;
    __u64 at = pipe;
#pragma unroll
    for (int i = 0; i < PIPE_SRC_DEPTH; i++) {
        __u64 *s = bpf_map_lookup_elem(&pipe_src, &at);
        if (!s)
            break;
        __u64 src = *s;
        if (src & PIPE_SRC_SOCK) {
            bits |= sock_bits_raw(src & ~PIPE_SRC_SOCK);
            break;
        }
        __u32 *v = bpf_map_lookup_elem(&pipe_mark, &src);
        if (v)
            bits |= *v;
        at = src;
    }
    return bits;
}

static __always_inline void pipe_src_set(void *pipe, __u64 src)
{
    if (!pipe || !src)
        return;
    __u64 key = (__u64)pipe;
    bpf_map_update_elem(&pipe_src, &key, &src, BPF_ANY);
}

static __always_inline void pipe_read_by_current(void *pipe)
{
    if (!pipe)
        return;
    struct task_struct *cur = bpf_get_current_task_btf();
    struct taint_cfg *c = active_for(cur);
    if (!c)
        return;
    reader_take(cur, c, pipe_bits(pipe) | pipe_src_bits((__u64)pipe), (__u64)pipe);
}

static __always_inline void *pipe_of_kiocb(struct kiocb *iocb)
{
    struct file *f = BPF_CORE_READ(iocb, ki_filp);
    return f ? BPF_CORE_READ(f, private_data) : NULL;
}

SEC("fentry/pipe_write")
int BPF_PROG(entry_pipe_write, struct kiocb *iocb)
{
    pipe_written(pipe_of_kiocb(iocb), 0);
    return 0;
}

/*
 * At exit: a reader that blocked on an empty pipe takes the bits its writer
 * recorded while it waited (taken at entry, they would be missed).
 */
SEC("fexit/pipe_read")
int BPF_PROG(entry_pipe_read, struct kiocb *iocb, struct iov_iter *to, ssize_t ret)
{
    if (ret > 0)
        pipe_read_by_current(pipe_of_kiocb(iocb));
    return 0;
}

SEC("fentry/add_to_pipe")
int BPF_PROG(entry_add_to_pipe, struct pipe_inode_info *pipe)
{
    pipe_written(pipe, 0);
    return 0;
}

/*
 * splice and tee between pipes: the mover takes the input's bits, the output
 * gets them and the mover's. Run at entry (the link to the input is recorded
 * before anything moves) and again at exit (bits the input's writer recorded
 * while the mover waited).
 */
static __always_inline void pipe_to_pipe(struct pipe_inode_info *ipipe, struct pipe_inode_info *opipe)
{
    if (ipipe && opipe)
        pipe_src_set(opipe, (__u64)ipipe);
    pipe_read_by_current(ipipe);
    __u32 carried = 0;
    if (ipipe) {
        __u64 k = (__u64)ipipe;
        __u32 *v = bpf_map_lookup_elem(&pipe_mark, &k);
        carried = (v ? *v : 0) | pipe_src_bits(k);
    }
    pipe_written(opipe, carried);
}

SEC("fentry/splice_pipe_to_pipe")
int BPF_PROG(entry_splice_p2p, struct pipe_inode_info *ipipe, struct pipe_inode_info *opipe)
{
    pipe_to_pipe(ipipe, opipe);
    return 0;
}

SEC("fexit/splice_pipe_to_pipe")
int BPF_PROG(entry_splice_p2p_x, struct pipe_inode_info *ipipe, struct pipe_inode_info *opipe)
{
    pipe_to_pipe(ipipe, opipe);
    return 0;
}

SEC("fentry/link_pipe")
int BPF_PROG(entry_link_pipe, struct pipe_inode_info *ipipe, struct pipe_inode_info *opipe)
{
    pipe_to_pipe(ipipe, opipe);
    return 0;
}

SEC("fexit/link_pipe")
int BPF_PROG(entry_link_pipe_x, struct pipe_inode_info *ipipe, struct pipe_inode_info *opipe)
{
    pipe_to_pipe(ipipe, opipe);
    return 0;
}

/*
 * Reads out of a pipe by splice (to a file, a socket or user memory): at
 * entry, so what the mover passes on during the call carries the bits
 * already there, and at exit, for bits recorded while it waited.
 */
SEC("fentry/__splice_from_pipe")
int BPF_PROG(entry_splice_from_pipe, struct pipe_inode_info *pipe)
{
    pipe_read_by_current(pipe);
    return 0;
}

SEC("fexit/__splice_from_pipe")
int BPF_PROG(entry_splice_from_pipe_x, struct pipe_inode_info *pipe)
{
    pipe_read_by_current(pipe);
    return 0;
}

/*
 * splice(2) into a pipe fills it outside add_to_pipe on newer kernels, and
 * kernels that inline splice_pipe_to_pipe also go through do_splice without
 * hitting entry_splice_p2p. A socket read by splice passes neither
 * inet_recvmsg nor the Unix recvmsg hooks: an inet socket is network I/O of
 * the mover here, and a Unix socket is linked as the pipe's source. A pipe
 * spliced into a pipe carries the source pipe's marks at entry and at exit
 * (for marks recorded while waiting).
 */
SEC("fentry/do_splice")
int BPF_PROG(entry_do_splice, struct file *in, loff_t *off_in, struct file *out)
{
    if (!out)
        return 0;
    struct inode *inode = BPF_CORE_READ(out, f_inode);
    if (!inode || inode_type(inode) != S_IFIFO)
        return 0;
    void *pipe = BPF_CORE_READ(out, private_data);
    struct inode *iin = in ? BPF_CORE_READ(in, f_inode) : NULL;
    if (iin && inode_type(iin) == S_IFIFO) {
        pipe_to_pipe(BPF_CORE_READ(in, private_data), pipe);
        return 0;
    }
    if (iin && inode_type(iin) == S_IFSOCK) {
        struct socket *sock = BPF_CORE_READ(in, private_data);
        if (sock_inet(sock)) {
            net_io();
        } else if (sock) {
            struct sock *sk = BPF_CORE_READ(sock, sk);
            if (sk && BPF_CORE_READ(sk, __sk_common.skc_family) == AF_UNIX)
                pipe_src_set(pipe, (__u64)sk | PIPE_SRC_SOCK);
        }
    }
    pipe_written(pipe, 0);
    return 0;
}

SEC("fexit/do_splice")
int BPF_PROG(entry_do_splice_x, struct file *in, loff_t *off_in, struct file *out)
{
    if (!in || !out)
        return 0;
    struct inode *oin = BPF_CORE_READ(out, f_inode);
    struct inode *iin = BPF_CORE_READ(in, f_inode);
    if (!oin || !iin || inode_type(oin) != S_IFIFO || inode_type(iin) != S_IFIFO)
        return 0;
    pipe_to_pipe(BPF_CORE_READ(in, private_data), BPF_CORE_READ(out, private_data));
    return 0;
}

SEC("fentry/free_pipe_info")
int BPF_PROG(entry_free_pipe, struct pipe_inode_info *pipe)
{
    if (!active_global())
        return 0;
    __u64 key = (__u64)pipe;
    bpf_map_delete_elem(&pipe_mark, &key);
    bpf_map_delete_elem(&pipe_src, &key);
    return 0;
}

/* ── Unix sockets (TR-5, KC-16, S3-11) ───────────────────────────────── */

static __always_inline struct sock *unix_peer_of(struct socket *sock)
{
    if (!sock)
        return NULL;
    struct sock *sk = BPF_CORE_READ(sock, sk);
    if (!sk)
        return NULL;
    struct unix_sock *u = (struct unix_sock *)sk;
    return BPF_CORE_READ(u, peer);
}

static __always_inline void sock_written(struct sock *peer)
{
    if (!peer)
        return;
    struct task_struct *cur = bpf_get_current_task_btf();
    struct taint_cfg *c = active_for(cur);
    if (!c)
        return;
    struct task_struct *l = leader_of(cur);
    if (!l)
        return;
    __u32 w = writer_bits(cur, c, trust_get(l, false), ep_get(l, false));
    if (w)
        mark_obj_bits(&sock_mark, (__u64)peer, w, ECNT_SOCK_LOST);
}

static __always_inline void sock_read(struct socket *sock)
{
    if (!sock)
        return;
    struct sock *sk = BPF_CORE_READ(sock, sk);
    if (!sk)
        return;
    struct task_struct *cur = bpf_get_current_task_btf();
    struct taint_cfg *c = active_for(cur);
    if (!c)
        return;
    __u64 key = (__u64)sk;
    __u32 *v = bpf_map_lookup_elem(&sock_mark, &key);
    __u32 bits = v ? *v : (ecnt_get(ECNT_SOCK_LOST) > 0 ? W_NETDATA : 0);
    reader_take(cur, c, bits, key);
}

SEC("fentry/unix_stream_sendmsg")
int BPF_PROG(entry_unix_stream_send, struct socket *sock)
{
    sock_written(unix_peer_of(sock));
    return 0;
}

/* Before 6.5: splice into a Unix stream socket (S3-11); loaded where present. */
SEC("fentry/unix_stream_sendpage")
int BPF_PROG(entry_unix_stream_sendpage, struct socket *sock)
{
    sock_written(unix_peer_of(sock));
    return 0;
}

/* Connected datagram and seqpacket sends. */
SEC("fentry/unix_dgram_sendmsg")
int BPF_PROG(entry_unix_dgram_send, struct socket *sock)
{
    sock_written(unix_peer_of(sock));
    return 0;
}

/* Every datagram send names the receiver here, connected or not. */
SEC("fentry/security_unix_may_send")
int BPF_PROG(entry_unix_may_send, struct socket *sock, struct socket *other)
{
    if (other)
        sock_written(BPF_CORE_READ(other, sk));
    return 0;
}

/* At exit, as pipe_read: a receiver that blocked takes what the sender recorded meanwhile. */
SEC("fexit/unix_stream_recvmsg")
int BPF_PROG(entry_unix_stream_recv, struct socket *sock, struct msghdr *msg, size_t size, int flags, int ret)
{
    if (ret > 0)
        sock_read(sock);
    return 0;
}

SEC("fexit/unix_dgram_recvmsg")
int BPF_PROG(entry_unix_dgram_recv, struct socket *sock, struct msghdr *msg, size_t size, int flags, int ret)
{
    if (ret >= 0)
        sock_read(sock);
    return 0;
}

SEC("fentry/security_sk_free")
int BPF_PROG(entry_sk_free, struct sock *sk)
{
    if (!active_global())
        return 0;
    __u64 key = (__u64)sk;
    bpf_map_delete_elem(&sock_mark, &key);
    return 0;
}

/* ── Object marks (TR-5, TR-11, TR-12) ───────────────────────────────── */

static __always_inline __u32 obj_mark_of(struct obj_key *k)
{
    __u32 *v = bpf_map_lookup_elem(&obj_mark, k);
    return v ? *v : 0;
}

static __always_inline void obj_mark_set(struct obj_key *k, __u32 bits)
{
    __u32 *v = bpf_map_lookup_elem(&obj_mark, k);
    if (v) {
        if ((*v & bits) != bits)
            __sync_fetch_and_or(v, bits);
        return;
    }
    if (bpf_map_update_elem(&obj_mark, k, &bits, BPF_NOEXIST) == 0)
        return;
    v = bpf_map_lookup_elem(&obj_mark, k);
    if (v)
        __sync_fetch_and_or(v, bits);
    else
        ecnt_add(ECNT_OBJMARK_FULL, 1);
}

static __always_inline void obj_mark_clear(struct obj_key *k, __u32 bits)
{
    __u32 *v = bpf_map_lookup_elem(&obj_mark, k);
    if (v && (*v & bits))
        __sync_fetch_and_and(v, ~bits);
}

/* A NET_DERIVED object, unless verified or trusted (N3). */
static __always_inline bool net_derived(struct inode *inode, struct obj_key *k, __u32 fs_flags, __u32 m)
{
    if (!(m & OM_NET_DERIVED) || (m & OM_PKGFILE_OK))
        return false;
    return !trusted_current(inode, k, fs_flags);
}

/* ── Paths without a path walk in userspace: the dentry chain ────────── */

/* At a mount root, moves to the mountpoint in the parent mount (bounded). */
static __always_inline void ascend_mounts(struct dentry **d, struct vfsmount **mnt)
{
    for (int i = 0; i < MNT_HOPS; i++) {
        struct vfsmount *vm = *mnt;
        if (!vm || *d != BPF_CORE_READ(vm, mnt_root))
            return;
        struct mount *m = (struct mount *)((void *)vm - bpf_core_field_offset(struct mount, mnt));
        struct mount *parent = BPF_CORE_READ(m, mnt_parent);
        if (!parent || parent == m)
            return;
        *d = BPF_CORE_READ(m, mnt_mountpoint);
        *mnt = (struct vfsmount *)((void *)parent + bpf_core_field_offset(struct mount, mnt));
    }
}

/* FNV-1a of the first NAME_HASH_MAX bytes of a dentry name (interp::component_hash). */
static __always_inline __u64 dname_hash(struct dentry *d)
{
    __u32 zero = 0;
    struct name_scratch *s = bpf_map_lookup_elem(&name_scratch, &zero);
    if (!s || !d)
        return 0;
    const unsigned char *nm = BPF_CORE_READ(d, d_name.name);
    __u32 len = BPF_CORE_READ(d, d_name.len);
    if (len > NAME_HASH_MAX)
        len = NAME_HASH_MAX;
    if (!nm || bpf_probe_read_kernel(s->buf, len & (2 * NAME_HASH_MAX - 1), nm) < 0)
        return 0;
    __u64 h = FNV_OFF;
    for (__u32 j = 0; j < NAME_HASH_MAX; j++) {
        if (j >= len)
            break;
        h = fnv_step(h, s->buf[j & NAME_MASK]);
    }
    return h;
}

/* The object key of the current working directory. */
static __always_inline bool cwd_key(struct task_struct *t, struct obj_key *k)
{
    struct dentry *d = BPF_CORE_READ(t, fs, pwd.dentry);
    if (!d)
        return false;
    struct inode *inode = BPF_CORE_READ(d, d_inode);
    return inode && obj_key_of(inode, k, NULL);
}

static __always_inline bool key_eq(const struct obj_key *a, const struct obj_key *b)
{
    return a->fs == b->fs && a->generation == b->generation && a->subvol == b->subvol && a->ino == b->ino;
}

/* TR-4 (b): the opened file's dentry chain equals the stored components, anchored like the operand. */
static __always_inline bool chain_match(struct task_struct *cur, struct file *file, struct proc_trust *p,
                                        struct entry_proc *ep)
{
    __u32 n = ep->chain_len;
    if (!n || n > CHAIN_MAX)
        return false;
    struct dentry *d = BPF_CORE_READ(file, f_path.dentry);
    struct vfsmount *mnt = BPF_CORE_READ(file, f_path.mnt);
    for (__u32 i = 0; i < CHAIN_MAX; i++) {
        if (i >= n)
            break;
        ascend_mounts(&d, &mnt);
        if (!d || dname_hash(d) != p->operand_chain[i & (CHAIN_MAX - 1)])
            return false;
        d = BPF_CORE_READ(d, d_parent);
    }
    if (!d)
        return false;
    /*
     * A relative operand: the cwd captured at exec is the directory itself,
     * also when it is the root of a mount, so it is compared before the
     * crossing below turns a mount root into its mount point.
     */
    if ((ep->eflags & EP_CWD) && !(ep->eflags & EP_CHAIN_ABS)) {
        struct obj_key k = {};
        struct inode *inode = BPF_CORE_READ(d, d_inode);
        if (inode && obj_key_of(inode, &k, NULL) && key_eq(&k, &ep->cwd))
            return true;
    }
    ascend_mounts(&d, &mnt);
    if (!d)
        return false;
    if (ep->eflags & EP_CHAIN_ABS)
        return d == BPF_CORE_READ(cur, fs, root.dentry) || d == BPF_CORE_READ(d, d_parent);
    if (!(ep->eflags & EP_CWD))
        return false;
    struct obj_key k = {};
    struct inode *inode = BPF_CORE_READ(d, d_inode);
    return inode && obj_key_of(inode, &k, NULL) && key_eq(&k, &ep->cwd);
}

/* TR-4 (f): a file named by the implicit table, directly in the cwd captured at exec. */
static __always_inline bool implicit_match(struct file *file, struct entry_proc *ep)
{
    if (!(ep->eflags & EP_IMPLICIT) || !(ep->eflags & EP_CWD))
        return false;
    struct dentry *d = BPF_CORE_READ(file, f_path.dentry);
    if (!d)
        return false;
    struct dentry *par = BPF_CORE_READ(d, d_parent);
    struct inode *pi = par ? BPF_CORE_READ(par, d_inode) : NULL;
    struct obj_key k = {};
    if (!pi || !obj_key_of(pi, &k, NULL) || !key_eq(&k, &ep->cwd))
        return false;
    __u64 h = dname_hash(d);
    for (int i = 0; i < IMPLICIT_NAMES_MAX; i++) {
        if (ep->impl_names[i] && ep->impl_names[i] == h)
            return true;
    }
    return false;
}

/*
 * Turns on the implicit files of `tool` (subcommand checked, unless the
 * arguments cannot be read: then any subcommand counts, MF-4); false when
 * they do not apply.
 */
static __always_inline bool implicit_activate(struct entry_proc *ep, __u32 tool)
{
    __u32 key = tool & 0xff;
    struct implicit_row *row = bpf_map_lookup_elem(&implicit_tool, &key);
    if (!row || !(row->flags & IMPL_PRESENT) || !row->count)
        return false;
    if ((row->flags & IMPL_NEEDS_SUB) && has_bpf_loop) {
        struct opt_key sk = {};
        sk.id = key;
        sk.hash = ep->sub_hash;
        if (!ep->sub_hash || !bpf_map_lookup_elem(&implicit_sub, &sk))
            return false;
    }
    for (int i = 0; i < IMPLICIT_NAMES_MAX; i++)
        ep->impl_names[i] = row->names[i];
    __sync_fetch_and_or(&ep->eflags, EP_IMPLICIT);
    return true;
}

/*
 * A pending tree whose operand bound trusted is released (design 1.4): only
 * when this process started it and is its only member, so a child forked
 * while pending (which became PT_INTERP, TR-4 (d)) keeps the tree.
 */
static __always_inline void tree_release(struct task_struct *l, struct proc_trust *p)
{
    __u64 tree = p->tree_id;
    if (!tree || tree != tree_id_of(l))
        return;
    __s64 *m = bpf_map_lookup_elem(&tree_members, &tree);
    if (!m || *m != 1)
        return;
    __u32 b = __sync_fetch_and_and(&p->flags, ~PT_COUNTED);
    if (!(b & PT_COUNTED))
        return;
    bpf_map_delete_elem(&tree_members, &tree);
    bpf_map_delete_elem(&tree_state, &tree);
    __sync_val_compare_and_swap(&p->tree_id, tree, 0);
    ecnt_add(ECNT_RELEASED, 1);
    emit(EV_TREE_RELEASED, l, tree, p->flags, 0, NULL);
}

/*
 * TR-4: an open that binds. Untrusted always wins and governs (PT_INTERP);
 * the first trusted binding replaces PT_INTERP_PENDING by PT_OPERAND_BOUND,
 * unless the bound script is an implicit tool whose files must bind too.
 * A non-regular object never binds: the process stays pending (c).
 */
static __always_inline void bind_decide(struct task_struct *cur, struct task_struct *l, struct proc_trust *p,
                                        struct entry_proc *ep, struct file *file, bool implicit_hit)
{
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode || !is_reg(inode))
        return;
    if (!file_trusted(file, task_uid(cur))) {
        add_governed(l, p, PT_INTERP);
        __sync_fetch_and_and(&p->flags, ~PT_INTERP_PENDING);
        ecnt_add(ECNT_BOUND_UNTRUSTED, 1);
        return;
    }
    __u32 before = p->flags;
    if (!(before & PT_INTERP_PENDING))
        return;
    if (!implicit_hit && !(ep->eflags & EP_IMPLICIT)) {
        struct obj_key k = {};
        __u32 tool = 0;
        if (obj_key_of(inode, &k, NULL)) {
            struct trusted_val *tv = bpf_map_lookup_elem(&trusted_inode, &k);
            tool = tv ? tv->id_bits >> ID_TOOL_SHIFT : 0;
        }
        if (tool && implicit_activate(ep, tool)) {
            __sync_fetch_and_or(&p->flags, PT_OPERAND_BOUND);
            return; /* still pending, now for the implicit files */
        }
    }
    __sync_fetch_and_or(&p->flags, PT_OPERAND_BOUND);
    ecnt_add(ECNT_BOUND_TRUSTED, 1);
    /* More code than the operand was named (MF-6c): bound, but still governed. */
    if (ep->eflags & EP_NORELEASE)
        return;
    __sync_fetch_and_and(&p->flags, ~PT_INTERP_PENDING);
    if (pending_only(before))
        tree_release(l, p);
}

/* ── Exec (TR-4, TR-5 at exec, M1 family membership) ──────────────────── */

SEC("fentry/security_bprm_creds_for_exec")
int BPF_PROG(entry_bprm_creds, struct linux_binprm *bprm)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct entry_proc *x = ep_get(ep_exec_target(cur), false);
    if (x) {
        x->x_levels = 0;
        x->x_l1_bits = 0;
        __sync_fetch_and_and(&x->eflags, ~EP_X_MASK);
    }
    return 0;
}

/* Each binfmt level: the first level's identity word (a #! script's), and whether any level is untrusted. */
SEC("fentry/security_bprm_check")
int BPF_PROG(entry_bprm_check, struct linux_binprm *bprm)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct file *file = bprm->file;
    if (!file)
        return 0;
    struct task_struct *target = ep_exec_target(cur);
    struct entry_proc *x = ep_get(target, false);
    __u32 level = x ? x->x_levels + 1 : 1;
    bool trusted = file_trusted(file, task_uid(cur));
    __u32 word = 0;
    if (trusted) {
        struct obj_key k = {};
        struct inode *inode = BPF_CORE_READ(file, f_inode);
        if (inode && obj_key_of(inode, &k, NULL)) {
            struct trusted_val *tv = bpf_map_lookup_elem(&trusted_inode, &k);
            word = tv ? tv->id_bits : 0;
        }
    }
    /* Created at the first level even with nothing to remember, so a #!
     * start counts its levels; entry_exec deletes an entry that holds nothing. */
    if (!x) {
        x = ep_get(target, true);
        if (!x) {
            ecnt_add(ECNT_EP_FAIL, 1);
            return 0;
        }
    }
    x->x_levels = level;
    if (level == 1)
        x->x_l1_bits = word;
    if (!trusted)
        __sync_fetch_and_or(&x->eflags, EP_X_UNTRUSTED);
    return 0;
}

struct parse_res {
    __u32 outcome;
    __u32 grammar;
    __u32 op_start;
    __u32 op_len;
    __u64 sub_hash;
    __u32 norelease;
    __u32 op_abs;  /* parse_fallback: the operand is absolute */
    __u64 fb_lit;  /* parse_fallback: the operand's literal hash */
};

static __always_inline __u32 opt_of(__u32 g, __u64 h)
{
    struct opt_key k = {};
    k.id = g;
    k.hash = h;
    __u32 *v = bpf_map_lookup_elem(&interp_opts, &k);
    return v ? *v : 0;
}

static __always_inline __u32 gflags_of(__u32 g)
{
    __u32 k = g & 0xff;
    __u32 *v = bpf_map_lookup_elem(&interp_grammar, &k);
    return v ? *v : 0;
}

static __always_inline __u32 name_grammar(__u64 h)
{
    __u32 *v = bpf_map_lookup_elem(&interp_names, &h);
    return v ? *v : 0;
}

/*
 * The argv loops run under bpf_loop (5.17+): their state (token count, token
 * start, component count) is precise, so as open loops the verifier could not
 * prune them. Each callback looks the per-CPU scratch up again rather than
 * carry a map pointer through the caller's stack.
 */
struct tok_ctx {
    __u32 sz;
    __u32 nt;
    __u32 start;
    __u32 trunc;
    __u64 h;
    __u64 b;
    __u64 eqh;
    __u32 bstart;
    __u32 eq;
};

static long tok_step(__u64 index, void *data)
{
    struct tok_ctx *c = data;
    __u32 zero = 0;
    struct argv_scratch *s = bpf_map_lookup_elem(&argv_scratch, &zero);
    if (!s)
        return 1;
    __u32 i = (__u32)index;
    if (i >= c->sz)
        return 1;
    __u8 ch = s->buf[i & ARGV_MASK];
    if (ch) {
        if (ch == '=' && !c->eq) {
            c->eq = i - c->start + 1;
            c->eqh = c->h;
        }
        c->h = fnv_step(c->h, ch);
        if (ch == '/') {
            c->b = FNV_OFF;
            c->bstart = i - c->start + 1;
        } else {
            c->b = fnv_step(c->b, ch);
        }
        return 0;
    }
    if (c->nt >= TOKENS_MAX) {
        c->trunc = 1;
        return 1;
    }
    struct argv_tok *tk = &s->tok[c->nt & (TOKENS_MAX - 1)];
    tk->start = c->start;
    tk->len = i - c->start;
    tk->hash = c->h;
    tk->base = c->b;
    tk->bstart = c->bstart;
    tk->eq = c->eq;
    tk->eqhash = c->eqh;
    c->nt++;
    c->start = i + 1;
    c->h = FNV_OFF;
    c->b = FNV_OFF;
    c->bstart = 0;
    c->eq = 0;
    c->eqh = 0;
    return 0;
}

/* Reads the argument area of the new mm (race-free, M13); returns its token count. */
static __always_inline __u32 read_argv(struct task_struct *p, struct argv_scratch *s, bool *trunc)
{
    struct mm_struct *mm = BPF_CORE_READ(p, mm);
    *trunc = false;
    if (!mm)
        return 0;
    unsigned long as = BPF_CORE_READ(mm, arg_start);
    unsigned long ae = BPF_CORE_READ(mm, arg_end);
    if (ae <= as)
        return 0;
    __u64 n = ae - as;
    if (n > ARGV_MAX) {
        n = ARGV_MAX;
        *trunc = true;
    }
    __u32 sz = (__u32)n & ARGV_MASK;
    if (bpf_probe_read_user(s->buf, sz, (const void *)as) < 0) {
        ecnt_add(ECNT_ARGV_FAULT, 1);
        *trunc = true;
        return 0;
    }
    struct tok_ctx c = {};
    c.sz = sz;
    c.h = FNV_OFF;
    c.b = FNV_OFF;
    bpf_loop(ARGV_MAX, tok_step, &c, 0);
    if (c.trunc || c.start < sz)
        *trunc = true;
    return c.nt;
}

static __always_inline long parse_end(struct parse_ctx *c, __u32 outcome)
{
    c->outcome = outcome;
    c->fin = 1;
    return 1;
}

/* Code other than the operand ends the parse: with an operand the process is never released (MF-6c). */
static __always_inline long parse_code(struct parse_ctx *c, __u32 outcome)
{
    if (c->have_op) {
        c->norelease = 1;
        return parse_end(c, OUT_OPERAND);
    }
    return parse_end(c, outcome);
}

static __always_inline void parse_record(struct parse_ctx *c, struct argv_scratch *s, __u32 st, __u32 len)
{
    c->op_start = st;
    c->op_len = len;
    c->sub_hash = c->i < c->nt ? s->tok[c->i & (TOKENS_MAX - 1)].hash : 0;
    c->have_op = 1;
}

/* An operand named by an option (-f x, -fx, --file=x): the options go on, a second one is more code. */
static __always_inline long parse_opt_operand(struct parse_ctx *c, struct argv_scratch *s, __u32 st, __u32 len)
{
    if (c->have_op)
        c->norelease = 1;
    else
        parse_record(c, s, st, len);
    return 0;
}

/* The first non-option as the operand; after an option-named operand it is data and ends the parse. */
static __always_inline long parse_operand(struct parse_ctx *c, struct argv_scratch *s, __u32 st, __u32 len)
{
    if (!c->have_op)
        parse_record(c, s, st, len);
    return parse_end(c, OUT_OPERAND);
}

static __always_inline __u32 out_of(__u32 kind)
{
    return kind == OPT_INLINE ? OUT_INLINE : (kind == OPT_STDIN ? OUT_STDIN : OUT_MODULE);
}

static __always_inline bool ends_code(__u32 kind)
{
    return kind == OPT_INLINE || kind == OPT_STDIN || kind == OPT_MODULE;
}

/* The token ends in ".java" (GF_JAVA_SOURCE). */
static __always_inline bool java_source(struct argv_scratch *s, __u32 st, __u32 len)
{
    if (len < 6)
        return false;
    __u32 e = st + len;
    return s->buf[(e - 5) & ARGV_MASK] == '.' && s->buf[(e - 4) & ARGV_MASK] == 'j' &&
           s->buf[(e - 3) & ARGV_MASK] == 'a' && s->buf[(e - 2) & ARGV_MASK] == 'v' &&
           s->buf[(e - 1) & ARGV_MASK] == 'a';
}

/* One argument; mirrors the loop body of prx_sd_trust::interp::GrammarTable::parse. */
static long parse_step(__u64 index, void *data)
{
    (void)index;
    (void)data;
    __u32 zero = 0;
    struct argv_scratch *s = bpf_map_lookup_elem(&argv_scratch, &zero);
    if (!s)
        return 1;
    struct parse_ctx *c = &s->pc;
    if (c->i >= c->nt)
        return 1;
    struct argv_tok *t = &s->tok[c->i & (TOKENS_MAX - 1)];
    c->i++;
    __u32 st = t->start;
    __u32 len = t->len;
    if (c->expect == OPT_VALUE || c->expect == OPT_CODEVALUE) {
        c->expect = 0;
        return 0;
    }
    if (c->expect == OPT_OPERAND) {
        c->expect = 0;
        return parse_opt_operand(c, s, st, len);
    }
    __u8 c0 = len > 0 ? s->buf[st & ARGV_MASK] : 0;
    __u8 c1 = len > 1 ? s->buf[(st + 1) & ARGV_MASK] : 0;
    if (!c->done) {
        if (len == 2 && c0 == '-' && c1 == '-') {
            c->done = 1;
            return 0;
        }
        if (len == 1 && c0 == '-')
            return parse_code(c, OUT_STDIN);
        /* An argument file before the operand is undecided; after it (java -jar x @a) it is the program's. */
        if (c0 == '@' && (c->gfl & GF_ATFILE))
            return parse_end(c, c->have_op ? OUT_OPERAND : OUT_TRUNCATED);
        if (len > 1 && (c0 == '-' || (c0 == '+' && (c->gfl & GF_SHELL)))) {
            __u32 kd = opt_of(c->g, t->hash);
            if (kd && kd != OPT_SKIP) {
                if (ends_code(kd))
                    return parse_code(c, out_of(kd));
                if (kd == OPT_CODEVALUE)
                    c->norelease = 1;
                c->expect = kd;
                return 0;
            }
            /* --opt=value (MF-6a): the option is the part before '='. */
            __u32 eq = t->eq;
            if (c0 == '-' && c1 == '-' && eq > 2 && eq <= len) {
                __u32 ek = opt_of(c->g, t->eqhash);
                if (ends_code(ek))
                    return parse_code(c, out_of(ek));
                if (ek == OPT_CODEVALUE)
                    c->norelease = 1;
                if (ek == OPT_OPERAND)
                    return parse_opt_operand(c, s, st + eq, len - eq);
                return 0;
            }
            if (c0 == '-' && c1 != '-' && len > 2) {
                for (__u32 j = 1; j <= CLUSTER_MAX; j++) {
                    if (j >= len)
                        break;
                    __u8 letter = s->buf[(st + j) & ARGV_MASK];
                    __u32 lk = opt_of(c->g, fnv_step(fnv_step(FNV_OFF, '-'), letter));
                    if (!lk || lk == OPT_SKIP)
                        continue;
                    bool last = j == len - 1;
                    if (lk == OPT_VALUE || lk == OPT_CODEVALUE) {
                        if (lk == OPT_CODEVALUE)
                            c->norelease = 1;
                        if (last)
                            c->expect = lk;
                        break;
                    }
                    if (ends_code(lk))
                        return parse_code(c, out_of(lk));
                    if (last) {
                        c->expect = OPT_OPERAND;
                        break;
                    }
                    return parse_opt_operand(c, s, st + j + 1, len - j - 1);
                }
            }
            return 0;
        }
        /* Words listed in the grammar (deno run, deno eval). */
        __u32 wk = opt_of(c->g, t->hash);
        if (wk == OPT_SKIP)
            return 0;
        if (wk == OPT_INLINE)
            return parse_code(c, OUT_INLINE);
    }
    if (c->have_op)
        return parse_end(c, OUT_OPERAND); /* data after an option-named operand */
    __u32 nonopt = c->gfl & GF_NONOPT_MASK;
    if (nonopt == GF_NONOPT_OPERAND)
        return parse_operand(c, s, st, len);
    if (nonopt == GF_NONOPT_INLINE)
        return parse_end(c, OUT_INLINE);
    if (nonopt == GF_NONOPT_SKIP)
        return 0;
    if ((c->gfl & GF_JAVA_SOURCE) && java_source(s, st, len))
        return parse_operand(c, s, st, len);
    return parse_end(c, OUT_STOP);
}

/* A basename starting with "busybox" or "toybox": the multiplexer under another name (MF-6d). */
static __always_inline bool multiplexer_name(struct argv_scratch *s, struct argv_tok *t)
{
    __u32 b = t->start + t->bstart;
    __u32 n = t->len > t->bstart ? t->len - t->bstart : 0;
    if (n >= 7 && s->buf[b & ARGV_MASK] == 'b' && s->buf[(b + 1) & ARGV_MASK] == 'u' &&
        s->buf[(b + 2) & ARGV_MASK] == 's' && s->buf[(b + 3) & ARGV_MASK] == 'y' &&
        s->buf[(b + 4) & ARGV_MASK] == 'b' && s->buf[(b + 5) & ARGV_MASK] == 'o' && s->buf[(b + 6) & ARGV_MASK] == 'x')
        return true;
    return n >= 6 && s->buf[b & ARGV_MASK] == 't' && s->buf[(b + 1) & ARGV_MASK] == 'o' &&
           s->buf[(b + 2) & ARGV_MASK] == 'y' && s->buf[(b + 3) & ARGV_MASK] == 'b' &&
           s->buf[(b + 4) & ARGV_MASK] == 'o' && s->buf[(b + 5) & ARGV_MASK] == 'x';
}

/* The grammar parse; mirrors prx_sd_trust::interp::GrammarTable::parse. */
static __always_inline void parse_argv(struct argv_scratch *s, __u32 nt, bool trunc, __u32 g0, struct parse_res *r)
{
    r->outcome = OUT_STOP;
    r->grammar = g0;
    r->sub_hash = 0;
    r->norelease = 0;
    if (!g0)
        return;
    __u32 gfl = gflags_of(g0);
    if (!(gfl & GF_PRESENT)) {
        /* The table is not loaded (or failed to): no rule would be fail-open (MF-5). */
        ecnt_add(ECNT_GRAMMAR_ABSENT, 1);
        r->outcome = OUT_TRUNCATED;
        return;
    }
    __u32 g = g0;
    __u32 i = 1;
    if (gfl & GF_APPLET) {
        if (nt == 0) {
            r->outcome = trunc ? OUT_TRUNCATED : OUT_STOP;
            return;
        }
        __u32 a = name_grammar(s->tok[0].base);
        if (a == g || (!a && multiplexer_name(s, &s->tok[0]))) {
            if (nt < 2) {
                r->outcome = trunc ? OUT_TRUNCATED : OUT_STOP;
                return;
            }
            a = name_grammar(s->tok[1].base);
            i = 2;
        }
        __u32 af = gflags_of(a);
        if (!a || (af & GF_APPLET))
            return;
        if (!(af & GF_PRESENT)) {
            ecnt_add(ECNT_GRAMMAR_ABSENT, 1);
            r->outcome = OUT_TRUNCATED;
            return;
        }
        g = a;
        gfl = af;
        r->grammar = a;
    }
    struct parse_ctx *c = &s->pc;
    __builtin_memset(c, 0, sizeof(*c));
    c->g = g;
    c->gfl = gfl;
    c->i = i;
    c->nt = nt;
    bpf_loop(TOKENS_MAX, parse_step, NULL, 0);
    if (!c->fin) {
        if (c->have_op) {
            c->outcome = OUT_OPERAND;
            if (trunc)
                c->norelease = 1; /* the cut-off rest may name more code */
        } else {
            r->outcome = trunc ? OUT_TRUNCATED : OUT_NONE;
            return;
        }
    }
    r->outcome = c->outcome;
    r->op_start = c->op_start;
    r->op_len = c->op_len;
    r->sub_hash = c->sub_hash;
    r->norelease = c->norelease;
}

/*
 * Without bpf_loop (before 5.17) the grammar parse cannot run (MF-4,
 * D-ARGV). argv[1] alone decides, with bounded loops: none is code from
 * stdin (the fd 0 rules apply); "-", an inline, stdin or module option, or
 * an inline word ends as in the full parse; a first non-option of an operand
 * grammar is the operand, bound by its literal form only (the dentry form
 * needs the loop). Anything else leaves the process pending and governed. A
 * multi-call binary is an interpreter or shell by its argv[0]; the
 * multiplexer itself is undecided. Mirrors interp::GrammarTable::parse_fallback.
 */
#define FB_ARG0_MAX 128
#define FB_ARG1_OFF 128

static __always_inline void parse_fallback(struct task_struct *p, struct linux_binprm *bprm, __u32 grammar,
                                           struct parse_res *r)
{
    int argc = BPF_CORE_READ(bprm, argc);
    r->grammar = grammar;
    r->outcome = OUT_TRUNCATED;
    __u32 gfl = gflags_of(grammar);
    if (!(gfl & GF_PRESENT)) {
        ecnt_add(ECNT_GRAMMAR_ABSENT, 1);
        return;
    }
    __u32 zero = 0;
    struct argv_scratch *s = bpf_map_lookup_elem(&argv_scratch, &zero);
    struct mm_struct *mm = BPF_CORE_READ(p, mm);
    if (!s || !mm)
        return;
    unsigned long as = BPF_CORE_READ(mm, arg_start);
    long n0 = bpf_probe_read_user_str(s->buf, FB_ARG0_MAX, (const void *)as);
    if (n0 <= 0)
        return;
    __u32 g = grammar;
    if (gfl & GF_APPLET) {
        if (n0 <= 1)
            return;
        /* The basename's hash and start, every byte visited (lt_mask). */
        __u64 b = FNV_OFF;
        __u64 bst = 0;
        __u64 last = (__u64)(n0 - 1);
        for (__u32 j = 0; j < FB_ARG0_MAX - 1; j++) {
            __u64 in = lt_mask(j, last);
            __u8 ch = s->buf[j & ARGV_MASK];
            __u64 sl = eq_mask(ch, '/') & in;
            __u64 keep = in & ~sl;
            b = (FNV_OFF & sl) | (fnv_step(b, ch) & keep) | (b & ~in);
            bst = ((__u64)(j + 1) & sl) | (bst & ~sl);
        }
        __u32 a = name_grammar(b);
        struct argv_tok t0 = {};
        t0.len = (__u16)(n0 - 1);
        t0.bstart = (__u16)bst;
        if (a == grammar || (!a && multiplexer_name(s, &t0)))
            return; /* the applet is argv[1]: undecided */
        __u32 af = gflags_of(a);
        if (!a || (af & GF_APPLET)) {
            r->outcome = OUT_STOP;
            return;
        }
        g = a;
        gfl = af;
        r->grammar = a;
    }
    if (argc <= 1) {
        r->outcome = OUT_NONE;
        return;
    }
    if (n0 >= FB_ARG0_MAX)
        return; /* argv[1] cannot be found */
    long n1 = bpf_probe_read_user_str(s->buf + FB_ARG1_OFF, LIT_MAX + 2, (const void *)(as + n0));
    if (n1 <= 1 || n1 > LIT_MAX + 1)
        return;
    __u64 h = FNV_OFF;
    __u64 last1 = (__u64)(n1 - 1);
    for (__u32 j = 0; j < LIT_MAX; j++) {
        __u64 in = lt_mask(j, last1);
        __u64 step = fnv_step(h, s->buf[(FB_ARG1_OFF + j) & ARGV_MASK]);
        h = (step & in) | (h & ~in);
    }
    __u32 len = (__u32)n1 - 1;
    __u8 c0 = s->buf[FB_ARG1_OFF];
    if (len == 1 && c0 == '-') {
        r->outcome = OUT_STDIN;
        return;
    }
    if (c0 == '@' && (gfl & GF_ATFILE))
        return;
    __u32 kd = opt_of(g, h);
    if (len > 1 && (c0 == '-' || (c0 == '+' && (gfl & GF_SHELL)))) {
        if (ends_code(kd))
            r->outcome = out_of(kd);
        return;
    }
    if (kd == OPT_INLINE) {
        r->outcome = OUT_INLINE;
        return;
    }
    if (kd == OPT_SKIP)
        return;
    __u32 nonopt = gfl & GF_NONOPT_MASK;
    if (nonopt == GF_NONOPT_OPERAND) {
        r->outcome = OUT_OPERAND;
        r->fb_lit = h;
        r->op_len = len;
        r->op_abs = c0 == '/';
    } else if (nonopt == GF_NONOPT_INLINE) {
        r->outcome = OUT_INLINE;
    } else if (nonopt == GF_NONOPT_STOP && !((gfl & GF_JAVA_SOURCE) && java_source(s, FB_ARG1_OFF, len))) {
        r->outcome = OUT_STOP;
    }
}

/* The fall-back operand: the literal form only (record_operand without the loop). */
static __always_inline void record_literal(struct parse_res *r, struct entry_proc *ep)
{
    if (!r->op_abs && !(ep->eflags & EP_CWD))
        return; /* no anchor for a relative operand */
    ep->lit_hash = r->fb_lit;
    __u32 fl = EP_BIND | EP_LIT;
    if (r->op_abs)
        fl |= EP_LIT_ABS;
    __sync_fetch_and_or(&ep->eflags, fl);
}

/* The argument after the one equal to bprm->filename (a #! start's subcommand). */
static __always_inline __u64 shebang_sub(struct argv_scratch *s, __u32 nt, struct linux_binprm *bprm)
{
    __u32 zero = 0;
    struct name_scratch *ns = bpf_map_lookup_elem(&name_scratch, &zero);
    if (!ns)
        return 0;
    const char *fname = BPF_CORE_READ(bprm, filename);
    long n = bpf_probe_read_kernel_str(ns->buf, LIT_MAX + 2, fname);
    if (n <= 1 || n > LIT_MAX + 1)
        return 0; /* empty, or longer than LIT_MAX (the read stopped at the bound; audit S-2) */
    __u64 h = FNV_OFF;
    for (__u32 j = 0; j < LIT_MAX; j++) {
        if (j >= (__u32)n - 1)
            break;
        h = fnv_step(h, ns->buf[j & NAME_MASK]);
    }
    for (__u32 k = 1; k < TOKENS_MAX; k++) {
        if (k >= nt)
            break;
        if (s->tok[k & (TOKENS_MAX - 1)].hash == h)
            return k + 1 < nt ? s->tok[(k + 1) & (TOKENS_MAX - 1)].hash : 0;
    }
    return 0;
}

/* The operand's place in the argument area; constant over the walk. */
struct opnd_ctx {
    __u32 st;
    __u32 len;
};

/* One byte of the operand, a '/' appended at the end (interp::operand_key). */
static long opnd_step(__u64 index, void *data)
{
    struct opnd_ctx *c = data;
    __u32 zero = 0;
    struct argv_scratch *s = bpf_map_lookup_elem(&argv_scratch, &zero);
    if (!s)
        return 1;
    struct opnd_state *o = &s->op;
    __u32 j = (__u32)index;
    if (j > c->len)
        return 1;
    __u8 b = j < c->len ? s->buf[(c->st + j) & ARGV_MASK] : '/';
    if (j < c->len)
        o->lit = fnv_step(o->lit, b);
    __u32 clen = o->clen;
    if (b == '/') {
        bool dot = clen == 1 && o->first == '.';
        bool dotdot = clen == 2 && o->first == '.' && o->second == '.';
        if (dotdot) {
            o->usable = 0;
        } else if (clen && !dot) {
            __u32 count = o->count;
            if (count < CHAIN_MAX)
                s->comps[count & (CHAIN_MAX - 1)] = o->ch;
            if (count <= CHAIN_MAX)
                o->count = count + 1; /* CHAIN_MAX + 1: too many components */
        }
        o->ch = FNV_OFF;
        o->clen = 0;
        return 0;
    }
    if (clen == 0)
        o->first = b;
    else if (clen == 1)
        o->second = b;
    if (clen < NAME_HASH_MAX) {
        o->ch = fnv_step(o->ch, b);
        o->clen = clen + 1;
    } else {
        o->clen = NAME_HASH_MAX; /* only 0, 1, 2 and "some" are told apart past the hashed bytes */
    }
    return 0;
}

/* TR-4 (b): the operand's literal hash and its components, last first (interp::operand_key). */
static __always_inline void record_operand(struct argv_scratch *s, struct parse_res *r, struct proc_trust *t,
                                           struct entry_proc *ep)
{
    __u32 st = r->op_start;
    __u32 len = r->op_len;
    if (!len || len > LIT_MAX)
        return; /* neither form binds: pending for good */
    bool abs = s->buf[st & ARGV_MASK] == '/';
    if (!abs && !(ep->eflags & EP_CWD))
        return; /* no anchor for a relative operand */
    struct opnd_ctx c = {};
    c.st = st;
    c.len = len;
    struct opnd_state *o = &s->op;
    __builtin_memset(o, 0, sizeof(*o));
    o->usable = 1;
    o->lit = FNV_OFF;
    o->ch = FNV_OFF;
    bpf_loop(LIT_MAX + 1, opnd_step, &c, 0);
    ep->lit_hash = o->lit;
    __u32 fl = EP_BIND | EP_LIT;
    if (abs)
        fl |= EP_LIT_ABS | EP_CHAIN_ABS;
    __u32 count = o->count;
    if (o->usable && count >= 1 && count <= CHAIN_MAX) {
        for (__u32 i = 0; i < CHAIN_MAX; i++) {
            if (i >= count)
                break;
            t->operand_chain[i & (CHAIN_MAX - 1)] = s->comps[(count - 1 - i) & (CHAIN_MAX - 1)];
        }
        ep->chain_len = count;
        t->cwd_ino = ep->cwd.ino;
    }
    __sync_fetch_and_or(&ep->eflags, fl);
}

/* fd 0 at exec: its file, or NULL. */
static __always_inline struct file *fd0_of(struct task_struct *p)
{
    struct files_struct *files = BPF_CORE_READ(p, files);
    if (!files)
        return NULL;
    struct fdtable *fdt = BPF_CORE_READ(files, fdt);
    if (!fdt || BPF_CORE_READ(fdt, max_fds) < 1)
        return NULL;
    struct file **fds = BPF_CORE_READ(fdt, fd);
    struct file *f = NULL;
    if (!fds || bpf_probe_read_kernel(&f, sizeof(f), fds) < 0)
        return NULL;
    return f;
}

/*
 * TR-4 (e) and TR-5 at exec for an interpreter: fd 0 a regular untrusted file
 * with no operand governs it (PT_INTERP); fd 0 a pipe or Unix socket whose
 * writers carried network or governed data, or an inet socket, gives
 * PT_NETPIPE; with code coming from fd 0 the pipe or socket is remembered so
 * the read rule catches a writer that starts later.
 */
static __always_inline void fd0_rules(struct task_struct *p, struct entry_proc *ep, bool code_from_stdin, bool exempt)
{
    struct file *f = fd0_of(p);
    if (!f)
        return;
    struct inode *inode = BPF_CORE_READ(f, f_inode);
    if (!inode)
        return;
    __u32 type = inode_type(inode);
    if (type == S_IFREG) {
        if (code_from_stdin && !file_trusted(f, task_uid(p)))
            gov_or(p, PT_INTERP);
        return;
    }
    if (exempt)
        return;
    __u32 bits = 0;
    __u64 obj = 0;
    if (type == S_IFIFO) {
        void *pipe = BPF_CORE_READ(f, private_data);
        obj = (__u64)pipe;
        bits = pipe ? pipe_bits(pipe) : 0;
    } else if (type == S_IFSOCK) {
        struct socket *sock = BPF_CORE_READ(f, private_data);
        struct sock *sk = sock ? BPF_CORE_READ(sock, sk) : NULL;
        if (!sk)
            return;
        __u16 fam = BPF_CORE_READ(sk, __sk_common.skc_family);
        if (fam == AF_INET || fam == AF_INET6) {
            gov_or(p, PT_NETPIPE);
            return;
        }
        if (fam != AF_UNIX)
            return;
        obj = (__u64)sk;
        __u32 *v = bpf_map_lookup_elem(&sock_mark, &obj);
        bits = v ? *v : 0;
    } else {
        return;
    }
    if (bits & (W_NETDATA | W_GOV | W_MARKING))
        gov_or(p, PT_NETPIPE);
    if (code_from_stdin && obj) {
        ep->code_obj = obj;
        __sync_fetch_and_or(&ep->eflags, EP_CODE_STREAM);
    }
}

/*
 * Called by taint_exec after TR-2, TR-3 and TR-4 (d) for the previous image,
 * so a pending flag set here is never taken for an unbound operand of the
 * old image. `p` is current, the new image's leader.
 */
static __always_inline void entry_exec(struct task_struct *p, struct linux_binprm *bprm)
{
    struct taint_cfg *c = cfg();
    struct file *file = bprm->file;
    __u32 uid = task_uid(p);
    __u32 word = 0;
    bool exe_trusted = false;
    if (file && file_trusted(file, uid)) {
        exe_trusted = true;
        struct obj_key k = {};
        struct inode *inode = BPF_CORE_READ(file, f_inode);
        if (inode && obj_key_of(inode, &k, NULL)) {
            struct trusted_val *tv = bpf_map_lookup_elem(&trusted_inode, &k);
            word = tv ? tv->id_bits : 0;
        }
    }
    struct entry_proc *x = ep_get(p, false);
    __u32 levels = x ? x->x_levels : 1;
    __u32 l1 = x ? x->x_l1_bits : 0;
    bool chain_untrusted = x && (x->eflags & EP_X_UNTRUSTED);
    bool shebang = levels > 1;
    bool sd = is_sd(p, c);
    __u32 idb = word & ID_BITS_MASK;
    __u32 l1b = shebang ? (l1 & ID_BITS_MASK) : 0;
    bool member = !sd && exe_trusted && !chain_untrusted && ((idb | l1b) & (ID_PKGMGR | ID_PKGHELPER));
    __u32 grammar = (word >> ID_GRAMMAR_SHIFT) & 0xff;
    __u32 tool = (shebang ? l1 : word) >> ID_TOOL_SHIFT;

    struct proc_trust *t = trust_get(p, false);
    __u32 flags = t ? t->flags : 0;
    /* M1, N3: the family and sd neither set nor pass on network data. */
    if (t && (sd || (member && !governed(flags))) && (flags & (PT_NETDATA | PT_NETREAD)))
        __sync_fetch_and_and(&t->flags, ~(PT_NETDATA | PT_NETREAD));

    if (!word && !l1b && !tool && !member) {
        if (x)
            ep_delete(p);
        return;
    }
    struct entry_proc *ep = x ? x : ep_get(p, true);
    if (!ep) {
        ecnt_add(ECNT_EP_FAIL, 1);
        /* No state for an interpreter: its operand cannot be tracked, so it is governed. */
        if (idb & ID_INTERP)
            gov_or(p, PT_INTERP);
        return;
    }
    __builtin_memset(ep, 0, sizeof(*ep));
    ep->id_bits = word;
    __u32 ef = 0;
    if (member)
        ef |= EP_FAMILY;
    if (member && ((idb | l1b) & ID_PKGMGR))
        ef |= EP_PKGMGR;
    if (shebang)
        ef |= EP_SHEBANG;
    if (cwd_key(p, &ep->cwd))
        ef |= EP_CWD;
    ep->eflags = ef;

    bool interp = idb & ID_INTERP;
    /*
     * dpkg-deb (EP_PKGMGR, PT_PKGFILE) extracts control.tar into /var/lib/dpkg/tmp.ci
     * via trusted /usr/bin/tar. Keep PT_PKGFILE strictly off shells/scripts/untrusted
     * children (PT_FORK_NOCOPY), and grant it only to a trusted non-interpreter "tar"
     * whose direct parent is a PT_PKGFILE package manager.
     */
    if (!sd && exe_trusted && !chain_untrusted && !interp && !(idb & ID_SHELL) && t &&
        governed(flags) && !(flags & PT_PKGFILE)) {
        char comm[8] = {};
        BPF_CORE_READ_STR_INTO(&comm, p, comm);
        if (comm[0] == 't' && comm[1] == 'a' && comm[2] == 'r' && comm[3] == '\0') {
            struct task_struct *pp = p->real_parent;
            struct task_struct *pl = pp ? leader_of(pp) : NULL;
            if (pl) {
                struct entry_proc *pe = ep_get(pl, false);
                struct proc_trust *pt = trust_get(pl, false);
                if (pe && (pe->eflags & EP_PKGMGR) && pt && (pt->flags & PT_PKGFILE))
                    __sync_fetch_and_or(&t->flags, PT_PKGFILE);
            }
        }
    }
    bool need_argv = has_bpf_loop && ((!shebang && interp && grammar) || (shebang && tool));
    struct parse_res r = {};
    r.outcome = OUT_STOP;
    __u32 zero = 0;
    struct argv_scratch *s = need_argv ? bpf_map_lookup_elem(&argv_scratch, &zero) : NULL;
    __u32 nt = 0;
    bool trunc = false;
    if (s)
        nt = read_argv(p, s, &trunc);
    else if (need_argv)
        trunc = true;

    if (!shebang && interp && grammar) {
        r.grammar = grammar;
        if (s)
            parse_argv(s, nt, trunc, grammar, &r);
        else if (has_bpf_loop)
            r.outcome = OUT_TRUNCATED;
        else
            parse_fallback(p, bprm, grammar, &r);
        /* A multi-call binary is an interpreter or a shell only through its applet. */
        __u32 gf_eff = gflags_of(r.grammar);
        if (gflags_of(grammar) & GF_APPLET) {
            __u32 eff = word & ~(ID_INTERP | ID_SHELL);
            if (r.grammar != grammar) {
                if (gf_eff & GF_INTERP)
                    eff |= ID_INTERP;
                if (gf_eff & GF_SHELL)
                    eff |= ID_SHELL;
            }
            ep->id_bits = eff;
            interp = eff & ID_INTERP;
        }
    }
    if (shebang && tool && s)
        ep->sub_hash = shebang_sub(s, nt, bprm);

    bool exempt = sd || (member && !governed(flags));
    bool netdata = (flags & PT_NETDATA) && !exempt;
    if (r.outcome == OUT_OPERAND || r.outcome == OUT_TRUNCATED) {
        if (!t)
            t = trust_get(p, true);
        if (!t) {
            exec_fail_closed();
            return;
        }
        if (r.outcome == OUT_OPERAND && s) {
            ep->sub_hash = r.sub_hash;
            record_operand(s, &r, t, ep);
        } else if (r.outcome == OUT_OPERAND && r.op_len) {
            record_literal(&r, ep);
        }
        if (r.norelease)
            __sync_fetch_and_or(&ep->eflags, EP_NORELEASE);
        add_governed(p, t, PT_INTERP_PENDING);
    } else if (r.outcome == OUT_INLINE) {
        __sync_fetch_and_or(&ep->eflags, EP_INLINE);
        if (netdata)
            gov_or(p, PT_NETPIPE);
    } else if (r.outcome == OUT_STDIN && netdata) {
        gov_or(p, PT_NETPIPE);
    }

    /* TR-4 (f): implicit files of the identity itself, or of a #! script. */
    if (tool && r.outcome != OUT_OPERAND && r.outcome != OUT_TRUNCATED && implicit_activate(ep, tool))
        gov_or(p, PT_INTERP_PENDING);

    if (interp && !shebang) {
        /* No operand means code on stdin, except for a grammar that skips its
         * non-options (make: the implicit Makefile, TR-4 (f)). */
        bool skips = (gflags_of(r.grammar) & GF_NONOPT_MASK) == GF_NONOPT_SKIP;
        bool code_from_stdin = (r.outcome == OUT_NONE && !skips) || r.outcome == OUT_STDIN;
        fd0_rules(p, ep, code_from_stdin, exempt);
    }
}

/* ── Fork: the entry follows the image (TR-1 for the entry-point facts) ── */

SEC("tp_btf/sched_process_fork")
int BPF_PROG(entry_fork, struct task_struct *parent, struct task_struct *child)
{
    if (!active_for(parent))
        return 0;
    if (BPF_CORE_READ(child, tgid) == BPF_CORE_READ(parent, tgid))
        return 0;
    struct entry_proc *pe = ep_of_group(parent);
    if (!pe)
        return 0;
    struct entry_proc *ce = ep_get(child, true);
    if (!ce) {
        ecnt_add(ECNT_EP_FAIL, 1);
        return 0;
    }
    ce->id_bits = pe->id_bits;
    ce->eflags = pe->eflags & EP_FORK_COPY;
    ce->code_obj = pe->code_obj;
    return 0;
}

/* ── Opens ───────────────────────────────────────────────────────────── */

/*
 * TR-5 marks at write-open, the NET_DERIVED read rule at read-open, and the
 * manager family's PKGMGR_WRITTEN marks (TR-11, TR-12).
 */
static __always_inline __u32 pkg_dir_bits(struct file *file);

SEC("fentry/security_file_open")
int BPF_PROG(entry_open_marks, struct file *file)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct taint_cfg *c = active_for(cur);
    if (!c)
        return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode || !is_reg(inode))
        return 0;
    struct obj_key k = {};
    __u32 fs_flags = 0;
    if (!obj_key_of(inode, &k, &fs_flags))
        return 0;
    struct task_struct *l = leader_of(cur);
    if (!l)
        return 0;
    struct proc_trust *p = trust_get(l, false);
    struct entry_proc *ep = ep_get(l, false);
    __u32 flags = p ? p->flags : 0;
    bool exempt = net_exempt(cur, c, flags, ep);
    __u32 m = obj_mark_of(&k);

    if (entry_open_writes(file)) {
        /*
         * This program runs before the LSM hooks: in tier 1, entry_t1_file_open
         * refuses a governed write-open of these objects, and it must still
         * find their marks.
         */
        if (c->tier == TIER_1 && governed(flags) && (m & (OM_PKGMGR_WRITTEN | OM_PKGFILE_OK)))
            return 0;
        bool fam = ep && (ep->eflags & EP_FAMILY) && !governed(flags);
        /* A write ends a verification and a family creation's standing (pkgfile: removed on any write). */
        if (m & (OM_PKGFILE_OK | OM_PKGMGR_WRITTEN))
            obj_mark_clear(&k, OM_PKGFILE_OK | (fam ? 0 : OM_PKGMGR_WRITTEN));
        /* Creations only, in the listed mark locations: installed files are
         * package-verified, and marking them all would fill obj_mark. */
        bool created = BPF_CORE_READ(file, f_mode) & FMODE_CREATED;
        if (fam && created && !is_sd(cur, c) && (pkg_dir_bits(file) & PKGDIR_MARK))
            obj_mark_set(&k, OM_PKGMGR_WRITTEN);
        if (!exempt && marking(flags, ep))
            obj_mark_set(&k, OM_NET_DERIVED);
        else if ((m & OM_NET_DERIVED) && !governed(flags) && (BPF_CORE_READ(file, f_flags) & O_TRUNC))
            obj_mark_clear(&k, OM_NET_DERIVED); /* a trusted rewrite (an editor saving it) */
        /* O_RDWR reads as well (S-1): the read rules below apply to the mark it had. */
        if (BPF_CORE_READ(file, f_flags) & O_TRUNC)
            return 0;
    }
    if (exempt || !entry_open_reads(file))
        return 0;
    bool full = ecnt_get(ECNT_OBJMARK_FULL) > 0;
    bool nd = net_derived(inode, &k, fs_flags, m);
    if (nd)
        proc_or(l, PT_NETREAD);
    bool shell_or_interp = ep && (ep->id_bits & (ID_SHELL | ID_INTERP));
    if (shell_or_interp && (nd || (full && !(m & OM_PKGFILE_OK) && !file_trusted(file, task_uid(cur)))))
        gov_or(l, PT_NETPIPE);
    return 0;
}

/* A marking process writing through a descriptor (TR-5). */
SEC("fentry/security_file_permission")
int BPF_PROG(entry_file_write, struct file *file, int mask)
{
    if (!(mask & MAY_WRITE))
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    struct taint_cfg *c = active_for(cur);
    if (!c)
        return 0;
    struct task_struct *l = leader_of(cur);
    if (!l)
        return 0;
    struct proc_trust *p = trust_get(l, false);
    if (!p || !(p->flags & (PT_NETIO | PT_NETREAD)))
        return 0;
    struct entry_proc *ep = ep_get(l, false);
    if (net_exempt(cur, c, p->flags, ep) || !marking(p->flags, ep))
        return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    struct obj_key k = {};
    if (inode && is_reg(inode) && obj_key_of(inode, &k, NULL))
        obj_mark_set(&k, OM_NET_DERIVED);
    return 0;
}

/* Reading by mapping a NET_DERIVED object makes the reader marking (R3-4). */
SEC("fentry/security_mmap_file")
int BPF_PROG(entry_mmap_file, struct file *file, unsigned long prot, unsigned long flags)
{
    if (!file)
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    struct taint_cfg *c = active_for(cur);
    if (!c)
        return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    struct obj_key k = {};
    __u32 fs_flags = 0;
    if (!inode || !is_reg(inode) || !obj_key_of(inode, &k, &fs_flags))
        return 0;
    __u32 m = obj_mark_of(&k);
    if (!net_derived(inode, &k, fs_flags, m))
        return 0;
    struct task_struct *l = leader_of(cur);
    if (!l)
        return 0;
    struct proc_trust *p = trust_get(l, false);
    if (net_exempt(cur, c, p ? p->flags : 0, ep_get(l, false)))
        return 0;
    proc_or(l, PT_NETREAD);
    return 0;
}

SEC("fentry/security_inode_free")
int BPF_PROG(entry_inode_free, struct inode *inode)
{
    if (!active_global())
        return 0;
    struct obj_key k = {};
    if (!is_reg(inode) || !obj_key_of(inode, &k, NULL))
        return 0;
    bpf_map_delete_elem(&obj_mark, &k);
    return 0;
}

/* The current thread's deferral record (MF-12); `create` makes it. */
static __always_inline struct entry_defer *defer_of(struct task_struct *cur, bool create)
{
    __u32 tid = BPF_CORE_READ(cur, pid);
    struct entry_defer *d = bpf_map_lookup_elem(&entry_defer, &tid);
    if (d || !create)
        return d;
    struct entry_defer z = {};
    if (bpf_map_update_elem(&entry_defer, &tid, &z, BPF_NOEXIST) != 0 && !bpf_map_lookup_elem(&entry_defer, &tid))
        return NULL;
    return bpf_map_lookup_elem(&entry_defer, &tid);
}

/* TR-4 (b), (f): every open of a process with a recorded operand is checked. */
SEC("fentry/security_file_open")
int BPF_PROG(entry_open_bind, struct file *file)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct task_struct *l = leader_of(cur);
    if (!l)
        return 0;
    struct proc_trust *p = trust_get(l, false);
    if (!p || !(p->flags & (PT_INTERP_PENDING | PT_OPERAND_BOUND)))
        return 0;
    struct entry_proc *ep = ep_get(l, false);
    if (!ep || !(ep->eflags & (EP_BIND | EP_IMPLICIT)))
        return 0;
    bool imp = implicit_match(file, ep);
    if (!imp && !((ep->eflags & EP_BIND) && chain_match(cur, file, p, ep)))
        return 0;
    /* A family creation is decided by the group B hold of this open (TR-12): after it, at do_filp_open's return. */
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    struct obj_key k = {};
    if (inode && obj_key_of(inode, &k, NULL) && (obj_mark_of(&k) & OM_PKGMGR_WRITTEN)) {
        struct entry_defer *d = defer_of(cur, true);
        if (d) {
            d->bind = (__u64)file;
            return 0;
        }
        /* No record: decided now, before the hold (the untrusted outcome still governs). */
    }
    bind_decide(cur, l, p, ep, file, imp);
    return 0;
}

/*
 * A persistence file: the object, or a child of a listed persistence
 * directory (MF-8). Its writes are A3's; a shell sourcing ~/.bashrc.d/x.sh
 * is the user's own start-up, not H-6. `self` is the file's own key.
 */
static __always_inline bool h6_persistence(struct dentry *d, const struct obj_key *self)
{
    __u32 *sv = bpf_map_lookup_elem(&h6_skip, self);
    if (sv && (*sv & H6_SKIP_SELF))
        return true;
    for (int i = 0; i < H6_SKIP_DEPTH; i++) {
        struct dentry *par = d ? BPF_CORE_READ(d, d_parent) : NULL;
        if (!par || par == d)
            return false;
        d = par;
        struct inode *inode = BPF_CORE_READ(d, d_inode);
        struct obj_key k = {};
        if (!inode || !obj_key_of(inode, &k, NULL))
            continue;
        __u32 *v = bpf_map_lookup_elem(&h6_skip, &k);
        if (!v)
            continue;
        if ((*v & H6_SKIP_SUBTREE) || (i == 0 && (*v & H6_SKIP_CHILDREN)))
            return true;
    }
    return false;
}

/* H-6: a non-governed interpreter reading untrusted code as data is hijacked. */
static __always_inline bool code_ext(struct dentry *d)
{
    __u32 zero = 0;
    struct name_scratch *s = bpf_map_lookup_elem(&name_scratch, &zero);
    if (!s || !d)
        return false;
    const unsigned char *nm = BPF_CORE_READ(d, d_name.name);
    __u32 len = BPF_CORE_READ(d, d_name.len);
    if (!nm || len < 3)
        return false;
    __u32 tail = len < 8 ? len : 8;
    if (bpf_probe_read_kernel(s->buf, tail & 15, nm + (len - tail)) < 0)
        return false;
    /* The last '.', at most seven bytes from the end (the longest extensions, "coffee", "groovy", have six). */
    int dot = -1;
    for (int k = 1; k <= 7; k++) {
        int idx = (int)tail - k;
        if (idx < 1)
            break;
        if (s->buf[idx & 15] == '.') {
            dot = idx;
            break;
        }
    }
    if (dot < 0)
        return false;
    __u64 v = 0;
    for (int k = 0; k < 6; k++) {
        int idx = dot + 1 + k;
        if (idx >= (int)tail)
            break;
        v |= (__u64)(__u8)s->buf[idx & 15] << (8 * k);
    }
#define E1(a) ((__u64)(a))
#define E2(a, b) ((__u64)(a) | ((__u64)(b) << 8))
#define E3(a, b, c) (E2(a, b) | ((__u64)(c) << 16))
#define E4(a, b, c, d) (E3(a, b, c) | ((__u64)(d) << 24))
#define E5(a, b, c, d, e) (E4(a, b, c, d) | ((__u64)(e) << 32))
#define E6(a, b, c, d, e, f) (E5(a, b, c, d, e) | ((__u64)(f) << 40))
    switch (v) {
    case E2('p', 'y'):
    case E3('p', 'y', 'c'):
    case E3('p', 't', 'h'):
    case E2('j', 's'):
    case E3('m', 'j', 's'):
    case E3('c', 'j', 's'):
    case E2('r', 'b'):
    case E2('p', 'l'):
    case E2('p', 'm'):
    case E3('l', 'u', 'a'):
    case E3('p', 'h', 'p'):
    case E2('s', 'h'):
    case E4('b', 'a', 's', 'h'):
    case E3('z', 's', 'h'):
    case E3('t', 'c', 'l'):
    case E3('j', 'a', 'r'):
    case E5('c', 'l', 'a', 's', 's'):
    case E3('p', 'y', 'z'):
    /* audit S-4 */
    case E2('t', 's'):
    case E3('m', 't', 's'):
    case E3('c', 't', 's'):
    case E3('t', 's', 'x'):
    case E3('j', 's', 'x'):
    case E4('j', 'a', 'v', 'a'):
    case E3('a', 'w', 'k'):
    case E3('p', 's', '1'):
    case E4('p', 's', 'm', '1'):
    case E4('p', 'h', 'a', 'r'):
    case E1('R'):
    case E2('j', 'l'):
    case E2('e', 'l'):
    case E6('g', 'r', 'o', 'o', 'v', 'y'):
    case E3('k', 't', 's'):
    case E6('c', 'o', 'f', 'f', 'e', 'e'):
    case E3('p', 'y', 'w'):
        return true;
    default:
        return false;
    }
#undef E1
#undef E2
#undef E3
#undef E4
#undef E5
#undef E6
}

SEC("fentry/security_file_open")
int BPF_PROG(entry_open_h6, struct file *file)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    if (!entry_open_reads(file))
        return 0;
    /* do_open_execat sets FMODE_EXEC (0x20) in f_flags before bprm_execve;
     * executing a #! script from a shell is not an H-6 source/import. */
    if (BPF_CORE_READ(file, f_flags) & 0x20)
        return 0;
    struct task_struct *l = leader_of(cur);
    if (!l)
        return 0;
    struct entry_proc *ep = ep_get(l, false);
    /* Named interpreters only: an editor that only links a runtime (vim with libpython) has no grammar (D-3). */
    if (!ep || !(ep->id_bits & ID_INTERP) || !((ep->id_bits >> ID_GRAMMAR_SHIFT) & 0xff))
        return 0;
    struct proc_trust *p = trust_get(l, false);
    __u32 flags = p ? p->flags : 0;
    /* Non-governed, or governed only while its operand is pending (a .pth read at start-up). */
    if (flags & PT_GOVERNED_MASK & ~PT_INTERP_PENDING)
        return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode || !is_reg(inode))
        return 0;
    if (!code_ext(BPF_CORE_READ(file, f_path.dentry)))
        return 0;
    if (file_trusted(file, task_uid(cur)))
        return 0;
    struct obj_key k = {};
    __u32 m = obj_key_of(inode, &k, NULL) ? obj_mark_of(&k) : 0;
    if (m & OM_PKGMGR_WRITTEN)
        return 0; /* written by the trusted manager family (byte-compiled modules of a package) */
    /* Persistence the user's start-up reads, unless network data was written into it. */
    if (k.ino && !(m & OM_NET_DERIVED) && h6_persistence(BPF_CORE_READ(file, f_path.dentry), &k))
        return 0;
    gov_or(l, PT_HIJACKED);
    return 0;
}

/* ── TR-11: package managers by identity and location ────────────────── */

static __always_inline bool pseudo_fs(struct inode *inode)
{
    __u32 magic = BPF_CORE_READ(inode, i_sb, s_magic);
    switch (magic) {
    case PROC_SUPER_MAGIC:
    case SYSFS_MAGIC:
    case DEVPTS_SUPER_MAGIC:
    case CGROUP_SUPER_MAGIC:
    case CGROUP2_SUPER_MAGIC:
    case SECURITYFS_MAGIC:
    case DEBUGFS_MAGIC:
    case TRACEFS_MAGIC:
    case BPF_FS_MAGIC:
    case CONFIGFS_MAGIC:
    case EFIVARFS_MAGIC:
    case PSTOREFS_MAGIC:
    case MQUEUE_MAGIC:
        return true;
    default:
        return false;
    }
}

/* A directory someone other than root can plant files in: not root-owned, other-writable, or group-writable by a non-root group. */
static __always_inline bool dir_user_writable(struct inode *inode)
{
    __u32 mode = BPF_CORE_READ(inode, i_mode);
    if (BPF_CORE_READ(inode, i_uid.val) != 0 || (mode & 0002))
        return true;
    return (mode & 0020) && BPF_CORE_READ(inode, i_gid.val) != 0;
}

/*
 * The pkg_dirs bits of the nearest listed ancestor directory, crossing
 * mounts; 0 when none is listed. The exemption does not reach through a
 * directory on the way up that a user can write (MF-3: $XDG_RUNTIME_DIR and
 * /run/lock below an exempt /run).
 */
static __always_inline __u32 pkg_dir_bits(struct file *file)
{
    struct dentry *d = BPF_CORE_READ(file, f_path.dentry);
    struct vfsmount *mnt = BPF_CORE_READ(file, f_path.mnt);
    bool user_dir = false;
    for (int i = 0; i < PKG_WALK_MAX; i++) {
        if (!d)
            return 0;
        ascend_mounts(&d, &mnt);
        struct dentry *par = BPF_CORE_READ(d, d_parent);
        if (!par || par == d)
            return 0;
        d = par;
        struct inode *inode = BPF_CORE_READ(d, d_inode);
        struct obj_key k = {};
        if (inode && obj_key_of(inode, &k, NULL)) {
            if (dir_user_writable(inode))
                user_dir = true;
            __u32 *v = bpf_map_lookup_elem(&pkg_dirs, &k);
            if (v)
                return user_dir ? (*v & ~PKGDIR_EXEMPT) : *v;
        }
    }
    return 0;
}

/*
 * PT_PKGFILE on the manager, and on the manager that started this family
 * member (MF-1): dpkg runs dpkg-deb on the archive and then writes the
 * database and runs the scripts itself, as does rpm under zypper.
 */
static __always_inline void pkgfile_govern(struct task_struct *l)
{
    gov_or(l, PT_INTERP | PT_PKGFILE);
    struct task_struct *pp = l->real_parent;
    struct task_struct *pl = pp ? leader_of(pp) : NULL;
    if (!pl)
        return;
    struct entry_proc *pe = ep_get(pl, false);
    if (pe && (pe->eflags & EP_PKGMGR)) {
        struct proc_trust *pt = trust_get(pl, false);
        if (!pt || (pt->flags & (PT_INTERP | PT_PKGFILE)) != (PT_INTERP | PT_PKGFILE))
            gov_or(pl, PT_INTERP | PT_PKGFILE);
    }
}

SEC("fentry/security_file_open")
int BPF_PROG(entry_open_pkg, struct file *file)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    if (!entry_open_reads(file))
        return 0;
    struct task_struct *l = leader_of(cur);
    if (!l)
        return 0;
    struct entry_proc *ep = ep_get(l, false);
    if (!ep || !(ep->eflags & EP_PKGMGR))
        return 0;
    struct proc_trust *p = trust_get(l, false);
    if (p && (p->flags & PT_PKGFILE))
        return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode)
        return 0;
    __u32 type = inode_type(inode);
    if (type == S_IFIFO || type == S_IFSOCK) {
        pkgfile_govern(l); /* (ii): /dev/stdin, <(curl ...), a FIFO, a socket */
        return 0;
    }
    if (type != S_IFREG || pseudo_fs(inode))
        return 0;
    if (file_trusted(file, task_uid(cur)))
        return 0;
    struct obj_key k = {};
    __u32 m = obj_key_of(inode, &k, NULL) ? obj_mark_of(&k) : 0;
    if (m & OM_PKGFILE_OK)
        return 0;
    __u32 bits = pkg_dir_bits(file);
    /* Configuration and the managers' own state first (MF-2): dpkg reading its info/ files is not TR-11. */
    if (bits & PKGDIR_EXEMPT)
        return 0;
    bool verify = entry_flags() & ECFG_PKG_VERIFY;
    if ((bits & PKGDIR_CACHE) || (m & OM_PKGMGR_WRITTEN)) {
        if (!verify)
            return 0; /* no verification hold yet: cache paths are not decided here (degraded, reported) */
        struct entry_defer *d = defer_of(cur, true);
        if (d) {
            d->pkg = (__u64)file;
            return 0;
        }
        /* No record for the deferral: govern now (fail closed). */
    }
    pkgfile_govern(l); /* (i): an untrusted, unverified regular file outside the managers' paths */
    return 0;
}

/* After the open (and after the group B hold inside it): deferred decisions and the literal binding. */
SEC("fexit/do_filp_open")
int BPF_PROG(entry_filp_exit, int dfd, struct filename *pathname, const struct open_flags *op, struct file *ret)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct task_struct *l = leader_of(cur);
    if (!l)
        return 0;
    struct entry_proc *ep = ep_get(l, false);
    if (!ep)
        return 0;
    bool failed = !ret || is_err_ptr(ret);
    struct proc_trust *p = trust_get(l, false);

    struct entry_defer *d = defer_of(cur, false);
    if (d) {
        __u64 dpkg = d->pkg;
        __u64 dbind = d->bind;
        __u32 tid = BPF_CORE_READ(cur, pid);
        bpf_map_delete_elem(&entry_defer, &tid);
        if (dpkg && !failed && dpkg == (__u64)ret) {
            struct inode *inode = BPF_CORE_READ(ret, f_inode);
            struct obj_key k = {};
            __u32 m = inode && obj_key_of(inode, &k, NULL) ? obj_mark_of(&k) : 0;
            if (!(m & OM_PKGFILE_OK) && !file_trusted(ret, task_uid(cur)))
                pkgfile_govern(l);
        }
        if (dbind && !failed && dbind == (__u64)ret && p)
            bind_decide(cur, l, p, ep, ret, implicit_match(ret, ep));
    }
    if (failed || !p || !(p->flags & (PT_INTERP_PENDING | PT_OPERAND_BOUND)) || !(ep->eflags & EP_LIT))
        return 0;
    /* The literal form: the name passed to the open with the operand's anchor. */
    __u32 zero = 0;
    struct name_scratch *s = bpf_map_lookup_elem(&name_scratch, &zero);
    if (!s)
        return 0;
    const char *name = BPF_CORE_READ(pathname, name);
    long n = bpf_probe_read_kernel_str(s->buf, LIT_MAX + 2, name);
    if (n <= 1 || n > LIT_MAX + 1)
        return 0;
    __u64 h = FNV_OFF;
    for (__u32 j = 0; j < LIT_MAX; j++) {
        if (j >= (__u32)n - 1)
            break;
        h = fnv_step(h, s->buf[j & NAME_MASK]);
    }
    if (h != ep->lit_hash)
        return 0;
    if (!(ep->eflags & EP_LIT_ABS)) {
        struct obj_key k = {};
        if (dfd != AT_FDCWD || !(ep->eflags & EP_CWD) || !cwd_key(cur, &k) || !key_eq(&k, &ep->cwd))
            return 0;
    }
    bind_decide(cur, l, p, ep, ret, false);
    return 0;
}

/* ── Tier 1: governed writes to family creations and verified package files (TR-11) ── */

static __always_inline int entry_t1_file_open(struct file *file)
{
    if (!entry_open_writes(file))
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct proc_trust *p = trust_of_group(cur);
    if (!p || !governed(p->flags))
        return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    struct obj_key k = {};
    if (!inode || !is_reg(inode) || !obj_key_of(inode, &k, NULL))
        return 0;
    if (obj_mark_of(&k) & (OM_PKGMGR_WRITTEN | OM_PKGFILE_OK))
        return -EPERM;
    return 0;
}

SEC("lsm/file_open")
int BPF_PROG(entry_t1_file_open_lsm, struct file *file, int ret)
{
    if (ret)
        return ret;
    return entry_t1_file_open(file);
}

SEC("fmod_ret/security_file_open")
int BPF_PROG(entry_t1_file_open_fmod, struct file *file, int ret)
{
    if (ret)
        return ret;
    return entry_t1_file_open(file);
}
