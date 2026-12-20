// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
//
// prx-sd B0 layer 1: memory-level behaviour, leading into files (batch B0-L2M).
//
// Not a separate object: taint.bpf.c includes this file at its end, so these
// programs share the taint maps (proc_trust, trusted_inode, fs_index, the
// critical ring) and helpers (active_for, trust_get, add_governed,
// file_trusted, obj_key_of, emit) and land in the taint skeleton.
//
// Design: docs/plans/P000-B0-default-protection-design.md, revision 6.1:
//   2.2/2.3  A4: every PTRACE_MODE_ATTACH check and the listed PTRACE_MODE_READ
//            checks (S16) outside the caller's tree, PTRACE_TRACEME towards a
//            governed tracer of another tree, core-dumping signals to
//            processes outside the tree (M21), cross-process resource limits
//            (prlimit: the kernel's own SIGXCPU and SIGKILL, audit MF-4)
//            A5: kernel_read_file, kernel_load_data, locked_down (every
//            reason, integrity and confidentiality, audit MF-8), CPU-wide and
//            kernel perf events, userfaultfd; the bpf() refusal is B0-L2S's
//            (selfprot.bpf.c, design 1.11)
//            A6 (signal part): signals to sd, the per-user agent, the
//            security-processes set, PID 1 and the per-user service manager,
//            nice, scheduler and I/O priority changes of those
//   1.12     credential agents, command servers matched by listener identity
//            and by bound socket object (R3-2), privileged control sockets
//            (X-2), the per-user runtime directory in the bind call (N2,
//            R5-3), command-server directory squatting (F-6), TIOCSTI and
//            TIOCLINUX, kernel keyrings (S15)
//   3.4.1    governed mounts (M7): only on a directory the caller's tree
//            created under /tmp
//   2.4      H-1 (executable mapping of an untrusted object, refused instead
//            for credential processes and with the refuse option), H-2
//            (foreign attach let through by a degraded row), the ld.so
//            operand (L1-4)
//   2.6      memory events for the scanner (L1-6, L1-7, H-1, H-2)
//   1.5      TR-7 G2 tier 2: writers of mapped trusted objects stopped for
//            the service's mapper sweep; marking writers refused in tier 1
//
// Tier 1 programs come in pairs (lsm/<hook> and fmod_ret/security_<hook>);
// the loader loads one of each pair. They do not read the `ret` argument: a
// non-zero return of an earlier program in the same trampoline skips the
// later ones, so `ret` is always 0 when they run.

#ifndef __PRXSD_MEMORY_BPF_C
#define __PRXSD_MEMORY_BPF_C

#define PTRACE_MODE_READ     0x01
#define PTRACE_MODE_ATTACH   0x02
#define PTRACE_MODE_NOAUDIT  0x04
#define PROT_WRITE           0x2
#define PROT_EXEC            0x4
#define VM_WRITE             0x2UL
#define VM_EXEC              0x4UL
#define TIOCSTI              0x5412
#define TIOCLINUX            0x541C
#define AF_UNIX_FAMILY       1
#define FNV_PRIME            0x100000001b3ULL
#define RUNTIME_MAX_DEPTH    4
#define TMP_MAX_DEPTH        16
#define SUN_FAMILY_LEN       2
/* SIGQUIT SIGILL SIGTRAP SIGABRT SIGBUS SIGFPE SIGSEGV SIGXCPU SIGXFSZ SIGSYS (M21) */
#define SIG_CORE_MASK                                                                                         \
    ((1u << 3) | (1u << 4) | (1u << 5) | (1u << 6) | (1u << 7) | (1u << 8) | (1u << 11) | (1u << 24) |        \
     (1u << 25) | (1u << 31))
#define RR_TRUSTED 7 /* governed or marking write over a mapped trusted object (G2) */
/* Signal owners (A6, SIGIO path): fcntl commands and ioctls that set or change a file's signal owner. */
#define FCNTL_SETFL     4
#define FCNTL_SETOWN    8
#define FCNTL_SETSIG    10
#define FCNTL_SETOWN_EX 15
#define FIOSETOWN_CMD   0x8901
#define SIOCSPGRP_CMD   0x8902
#define FIOASYNC_CMD    0x5452
#define O_ASYNC_FLAG    020000 /* FASYNC: a tty then signals its foreground process group (audit MF-3) */
/* Memory-only objects live on internal (kernel) mounts: memfd, shared anonymous memory (audit MF-7). */
#define SB_KERNMOUNT_FLAG (1UL << 22)
/* Cross-process resource-limit writes (prlimit, audit MF-4). */
#define LSM_PRLIMIT_WRITE_FLAG 2
/* perf_event.attach_state: a per-task event (anything else is CPU-wide, audit MF-8). */
#define PERF_ATTACH_TASK_FLAG 0x04
/* /dev/uinput (char 10:223): synthetic input devices (Lead addition). */
#define UINPUT_RDEV ((10u << 20) | 223u)
#define S_IFMT_MASK  00170000
#define S_IFSOCK_VAL 0140000
#define S_IFCHR_VAL  0020000
/* A governed mkdir's mark is valid only within the call that set it (MF-10). */
#define MKDIR_MARK_NS 100000000ULL
/* f_owner_ex.type values that name one task or one process (groups are decided at delivery). */
#define OWNER_TID 0
#define OWNER_PID 1

/* ── Maps (pinned by the loader with the taint maps) ─────────────────── */

/* sd, the agent, security and credential processes, by tgid (2.3). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, struct prot_proc);
} protected_proc SEC(".maps");

/* Class and owner of Unix sockets, written at bind, listen and by the start walk. */
struct {
    __uint(type, BPF_MAP_TYPE_SK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct sock_tag);
} sock_tags SEC(".maps");

/* socket-objects, runtime-directory set entries and command-server directories, by name. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, struct sockname_key);
    __type(value, __u32);
} socket_names SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct mem_cfg);
} mem_cfg SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct mem_scratch);
} mem_scratch SEC(".maps");

/* The tree that created a kernel key, by key address (S15); dropped at key_free. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, struct key_owner);
} key_tree SEC(".maps");

/*
 * Directories a governed tree created, by the created directory's object
 * (M7 mount exemption under /tmp; audit MF-10: a refused or failed mkdir
 * leaves nothing, and a directory someone else created later is a new object).
 */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct obj_key);
    __type(value, __u64);
} tree_dirs SEC(".maps");

/* A governed mkdir in progress, by thread id (MF-10). */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);
    __type(value, struct mkdir_mark);
} mkdir_mark SEC(".maps");

/*
 * The socket tags again, by socket address, for the fmod_ret programs, which
 * may not call bpf_sk_storage_get (audit MF-1); dropped at sk free.
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, struct sock_tag);
} sock_tag_addr SEC(".maps");

/* Writers stopped for the tier 2 sweep and the object each one opened (G2); the service deletes them. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct sweep_pending);
} sweep_pending SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MCNT_MAX);
    __type(key, __u32);
    __type(value, __s64);
} mem_counters SEC(".maps");

/* The object the iter/task_vma sweep looks for (G2). */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct obj_key);
} mem_sweep_obj SEC(".maps");

/*
 * Files whose signal owner or signal a governed tree set (A6, SIGIO path), by
 * file address, with that tree; dropped at file free and when a process that
 * is not governed sets the owner again. Preallocated and never evicted: when
 * a record cannot be added the governed change is refused (audit MF-3).
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, __u64);
} fown_tree SEC(".maps");

/* The bulk ring of design 1.10: memory events and this layer's audit records. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} mem_ring SEC(".maps");

/* ── Small helpers ───────────────────────────────────────────────────── */

static __always_inline void mcnt_add(__u32 idx, __s64 v)
{
    __s64 *c = bpf_map_lookup_elem(&mem_counters, &idx);
    if (c)
        __sync_fetch_and_add(c, v);
}

static __always_inline struct mem_cfg *mcfg(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&mem_cfg, &zero);
}

static __always_inline bool keys_eq(const struct obj_key *a, const struct obj_key *b)
{
    return a->fs == b->fs && a->generation == b->generation && a->subvol == b->subvol && a->ino == b->ino;
}

static __always_inline bool mem_name_is(const char *buf, const char *want, int len)
{
    for (int i = 0; i < len; i++) {
        if (buf[i] != want[i])
            return false;
    }
    return true;
}

/*
 * Memory-only file (L1-6): an unlinked inode on an internal mount (memfd,
 * shared anonymous memory). A deleted file of a real filesystem is not: it
 * goes through file_trusted like any other file (audit MF-7, an untrusted
 * library unlinked just before the trusted process maps it).
 */
static __always_inline bool mem_file_memonly(struct file *file)
{
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode || BPF_CORE_READ(inode, i_nlink) != 0)
        return false;
    unsigned long sbf = BPF_CORE_READ(inode, i_sb, s_flags);
    return (sbf & SB_KERNMOUNT_FLAG) != 0;
}

/* Trusted identity bits of `file` for `uid`; false when the file is not a trusted identity. */
static __always_inline bool file_trusted_bits(struct file *file, __u32 uid, __u32 *bits)
{
    if (!file || !file_trusted(file, uid))
        return false;
    struct obj_key k = {};
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode || !obj_key_of(inode, &k, NULL))
        return false;
    struct trusted_val *tv = bpf_map_lookup_elem(&trusted_inode, &k);
    if (!tv)
        return false;
    *bits = tv->id_bits;
    return true;
}

/* Trusted identity bits of `t`'s executable. */
static __always_inline bool exe_trusted_bits(struct task_struct *t, __u32 *bits)
{
    struct file *exe = BPF_CORE_READ(t, mm, exe_file);
    return file_trusted_bits(exe, task_uid(t), bits);
}

static __always_inline void mem_emit(__u32 kind, struct task_struct *t, struct proc_trust *p, __u32 aux,
                                     __u32 target, __u32 detail, __u64 start, __u64 end, __u32 prot,
                                     const struct obj_key *obj)
{
    struct mem_event *e = bpf_ringbuf_reserve(&mem_ring, sizeof(*e), 0);
    if (!e) {
        mcnt_add(MCNT_BULK_DROPS, 1);
        return;
    }
    e->ts_ns = bpf_ktime_get_boot_ns();
    e->tree_id = p ? p->tree_id : 0;
    e->start = start;
    e->end = end;
    e->kind = kind;
    e->tgid = BPF_CORE_READ(t, tgid);
    e->tid = BPF_CORE_READ(t, pid);
    e->flags = p ? p->flags : 0;
    e->prot = prot;
    e->aux = aux;
    e->target = target;
    e->detail = detail;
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

/* Every refusal of this layer: counted and one audit record (design 1.10 budgets apply in userspace). */
static __always_inline int mem_refuse(struct task_struct *cur, struct proc_trust *p, __u32 rule, __u32 target,
                                      __u32 detail)
{
    mcnt_add(MCNT_REFUSED, 1);
    mem_emit(MEV_REFUSED, cur, p, rule, target, detail, 0, 0, 0, NULL);
    return -EPERM;
}

/* `target` belongs to the tree of the governed entry `p` (2.3: own tree only, tree id never 0). */
static __always_inline bool same_tree(struct proc_trust *p, struct task_struct *target)
{
    if (!p || !p->tree_id)
        return false;
    struct task_struct *tl = leader_of(target);
    if (!tl)
        return false;
    struct proc_trust *tp = trust_get(tl, false);
    return tp && tp->tree_id == p->tree_id;
}

/* PP_* bits of `t`'s process: sd's recorded tgid and the protected_proc entry. */
static __always_inline __u32 protected_bits(struct task_struct *t)
{
    struct task_struct *l = leader_of(t);
    if (!l)
        return 0;
    __u32 tgid = BPF_CORE_READ(l, pid);
    __u32 bits = 0;
    struct taint_cfg *c = cfg();
    if (c && c->sd_tgid && c->sd_tgid == tgid)
        bits |= PP_SD;
    struct prot_proc *pp = bpf_map_lookup_elem(&protected_proc, &tgid);
    if (pp && (!pp->start_boottime || pp->start_boottime == BPF_CORE_READ(l, start_boottime)))
        bits |= pp->bits;
    return bits;
}

/*
 * Marks `t`'s process with `bits` (PT_HIJACKED, or PT_UNTRUSTED for the
 * ld.so operand) and gives it a tree rooted at it when it has none (2.4:
 * add_governed). A process whose entry cannot be created is recorded as an
 * orphan and killed at its next hooked operation (M15).
 */
static __always_inline void mark_hijacked(struct task_struct *t, __u32 how, const struct obj_key *obj, __u32 bits)
{
    struct task_struct *l = leader_of(t);
    if (!l)
        return;
    struct proc_trust *tp = trust_get(l, true);
    if (!tp) {
        orphan_add(l);
        return;
    }
    __u32 before = tp->flags;
    add_governed(l, tp, bits);
    if (before & bits)
        return;
    mcnt_add(MCNT_HIJACKED, 1);
    emit(EV_HIJACK, l, tp->tree_id, tp->flags, how, obj);
    mem_emit(MEV_HIJACK, l, tp, how, 0, 0, 0, 0, 0, obj);
}

/* ── TR-5 marking (revision 6.1, G2): the predicate as B0-L2E defines it ─ */

/*
 * A marking process (TR-5): one that received network data itself, i.e.
 * PT_NETREAD, or a NETFETCH, INTERP or SHELL identity with PT_NETIO. The
 * manager family and sd's own processes never mark (N3).
 */
static __always_inline bool mem_marking(struct task_struct *cur, struct proc_trust *p)
{
    if (!p)
        return false;
    __u32 f = p->flags;
    if (!(f & (PT_NETREAD | PT_NETIO)))
        return false;
    struct taint_cfg *c = cfg();
    if (c && c->sd_tgid == BPF_CORE_READ(cur, tgid))
        return false;
    __u32 bits = 0;
    bool trusted = exe_trusted_bits(cur, &bits);
    if (trusted && (bits & (ID_PKGMGR | ID_PKGHELPER)))
        return false;
    if (f & PT_NETREAD)
        return true;
    return trusted && (bits & (ID_NETFETCH | ID_INTERP | ID_SHELL));
}

static __always_inline bool mapping_mapped(struct inode *inode)
{
    return BPF_CORE_READ(inode, i_mapping, i_mmap.rb_root.rb_node) != NULL;
}

/* A current trusted object that is mapped somewhere. */
static __always_inline bool mapped_trusted(struct inode *inode, struct obj_key *k)
{
    __u32 fs_flags = 0;
    if (!is_reg(inode) || !mapping_mapped(inode))
        return false;
    if (!obj_key_of(inode, k, &fs_flags))
        return false;
    return trusted_current(inode, k, fs_flags);
}

/* Call-in from taint_file_open (before end_trust): tier 1 keeps the trust of an object the marking-writer refusal refuses. */
static __always_inline bool mem_t1_keeps_trust(struct task_struct *cur, struct proc_trust *p, bool gov,
                                               struct inode *inode)
{
    if (!tier1_progs || gov)
        return false;
    if (!mem_marking(cur, p))
        return false;
    struct obj_key k = {};
    return mapped_trusted(inode, &k);
}

/*
 * Call-in from taint_file_open (before end_trust), tier 2 only (G2): a
 * governed writer, or a marking writer, of a mapped trusted object is stopped
 * before its first write; the service sweeps the processes that map the
 * object executable, marks them PT_HIJACKED and resumes the writer. When the
 * sweep record cannot be queued the writer is killed (fail closed).
 */
static __always_inline void mem_write_open(struct task_struct *cur, struct proc_trust *p, bool gov,
                                           struct inode *inode)
{
    if (tier1_progs)
        return;
    if (!gov && !mem_marking(cur, p))
        return;
    struct obj_key k = {};
    if (!mapped_trusted(inode, &k))
        return;
    /* Both kinds of writer hold an entry: governed flags or the marking flags. */
    struct task_struct *l = leader_of(cur);
    if (!l || !p)
        return;
    struct sweep_pending sp = {};
    sp.start_boottime = BPF_CORE_READ(l, start_boottime);
    sp.obj = k;
    __u32 tgid = BPF_CORE_READ(l, pid);
    if (bpf_map_update_elem(&sweep_pending, &tgid, &sp, BPF_ANY) != 0) {
        /* Nothing would ever resume or sweep for it: fail closed. */
        mcnt_add(MCNT_SWEEP_KILLS, 1);
        if (bpf_send_signal(SIGKILL) != 0)
            mcnt_add(MCNT_SIGNAL_FAIL, 1);
        return;
    }
    /*
     * Signal first, then the flag: the service resumes only after it sees the
     * flag. A stop that cannot be sent becomes a kill (audit S-6); a kill that
     * cannot be sent is counted and the record stays for the service's poll.
     */
    if (bpf_send_signal(SIGSTOP) != 0) {
        mcnt_add(MCNT_SIGNAL_FAIL, 1);
        if (bpf_send_signal(SIGKILL) != 0)
            mcnt_add(MCNT_SIGNAL_FAIL, 1);
    }
    __sync_fetch_and_or(&p->flags, PT_SD_STOPPED | PT_STOP_MAPSWEEP);
    mcnt_add(MCNT_SWEEP_STOPS, 1);
    /* The prompt path; a lost record is found by the service's poll of sweep_pending. */
    emit(EV_MAP_SWEEP, cur, p->tree_id, p->flags, 0, &k);
}

/* ── L1-6: memory-only exec (call-ins from the exec programs) ────────── */

/* The pending bit security_bprm_check sets for an untrusted level. */
static __always_inline __u32 mem_exec_pending_bit(struct file *file)
{
    return mem_file_memonly(file) ? PT_EXEC_MEMONLY : PT_EXEC_UNTRUSTED;
}

/*
 * At sched_process_exec, for an exec whose only untrusted levels are
 * memory-only: a process that was not governed gets PT_PENDING_HASH and the
 * service hashes the image (EV_PENDING_HASH; a lost record falls back to
 * PT_UNTRUSTED); a governed one gets PT_UNTRUSTED. Either way the memory
 * scanner is triggered (2.6).
 */
static __always_inline void mem_exec_memonly(struct task_struct *p, struct proc_trust *t, bool was_gov)
{
    if (was_gov) {
        add_governed(p, t, PT_UNTRUSTED);
    } else {
        add_governed(p, t, PT_PENDING_HASH);
        if (emit(EV_PENDING_HASH, p, t->tree_id, t->flags, 0, NULL))
            mcnt_add(MCNT_PENDING, 1);
        else
            add_governed(p, t, PT_UNTRUSTED);
    }
    mem_emit(MEV_MEMEXEC, p, t, 0, 0, 0, 0, 0, 0, NULL);
}

/*
 * CTL_PROC_PENDING (service control): the content-hash result for a process
 * with PT_PENDING_HASH (L1-6, S20). Untrusted: PT_UNTRUSTED replaces it (and
 * a pending-only tree is placed now). Trusted: the flag is cleared, but only
 * while the process still runs a memory-only image; an exec since the flag
 * was set already made it PT_UNTRUSTED (taint_exec_base), and any other image
 * is treated as untrusted here (audit MF-2: the service hashes whatever
 * /proc/<pid>/exe is when it gets to the job). Returns 1 when the process
 * holds no governed flag afterwards (the service then releases the tree), 0
 * when it is still governed, 2 when it was not pending.
 */
static __always_inline int mem_ctl_pending(struct task_struct *t, struct proc_trust *p, __u32 trusted)
{
    if (!(p->flags & PT_PENDING_HASH))
        return 2;
    if (trusted) {
        struct file *exe = BPF_CORE_READ(t, mm, exe_file);
        if (!exe || !mem_file_memonly(exe))
            trusted = 0;
    }
    if (!trusted)
        add_governed(t, p, PT_UNTRUSTED);
    __sync_fetch_and_and(&p->flags, ~PT_PENDING_HASH);
    return governed(p->flags) ? 0 : 1;
}

/* ── Process identity at exec: protected_proc (2.3) ──────────────────── */

SEC("tp_btf/sched_process_exec")
int BPF_PROG(mem_exec_ident, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
{
    if (!active_for(p))
        return 0;
    __u32 tgid = BPF_CORE_READ(p, tgid);
    __u32 ib = 0;
    __u32 bits = 0;
    if (file_trusted_bits(bprm->file, task_uid(p), &ib)) {
        if (ib & ID_SECPROC)
            bits |= PP_SECPROC;
        /* Browsers keep the credential severity but not the refusal (Lead ruling 2026-12-11). */
        if (ib & ID_CREDPROC)
            bits |= (ib & ID_BROWSER) ? PP_CREDAUDIT : PP_CREDPROC;
    }
    struct prot_proc *pp = bpf_map_lookup_elem(&protected_proc, &tgid);
    if (bits) {
        struct prot_proc v = {};
        v.start_boottime = BPF_CORE_READ(p, start_boottime);
        v.bits = bits | PP_KERNEL | (pp ? (pp->bits & (PP_SD | PP_AGENT)) : 0);
        bpf_map_update_elem(&protected_proc, &tgid, &v, BPF_ANY);
    } else if (pp && (pp->bits & PP_KERNEL) && !(pp->bits & (PP_SD | PP_AGENT))) {
        /* A new image without the identity. */
        bpf_map_delete_elem(&protected_proc, &tgid);
    }
    return 0;
}

/* ── A4: ptrace, process_vm_*, /proc/<pid>/mem and the listed reads, pidfd_getfd ── */

static __always_inline int mem_ptrace_check(struct task_struct *child, unsigned int mode)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = t1_governed(cur);
    if (!p)
        return 0;
    if (same_tree(p, child))
        return 0;
    /* S16: every ATTACH check; READ checks except the NOAUDIT ones (/proc/<pid>/stat). */
    bool refuse = (mode & PTRACE_MODE_ATTACH) || ((mode & PTRACE_MODE_READ) && !(mode & PTRACE_MODE_NOAUDIT));
    if (!refuse)
        return 0;
    return mem_refuse(cur, p, RR_A4, BPF_CORE_READ(child, tgid), mode);
}

SEC("lsm/ptrace_access_check")
int BPF_PROG(mem_t1_ptrace_lsm, struct task_struct *child, unsigned int mode)
{
    return mem_ptrace_check(child, mode);
}

SEC("fmod_ret/security_ptrace_access_check")
int BPF_PROG(mem_t1_ptrace_fmod, struct task_struct *child, unsigned int mode)
{
    return mem_ptrace_check(child, mode);
}

/* PTRACE_TRACEME: current asks `parent` to trace it; refused when the tracer is governed in another tree. */
static __always_inline int mem_traceme_check(struct task_struct *parent)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct task_struct *pl = leader_of(parent);
    if (!pl)
        return 0;
    struct proc_trust *pp = trust_get(pl, false);
    if (!pp || !governed(pp->flags))
        return 0;
    struct proc_trust *cp = trust_of_group(cur);
    if (cp && pp->tree_id && cp->tree_id == pp->tree_id)
        return 0;
    return mem_refuse(cur, cp, RR_A4, BPF_CORE_READ(parent, tgid), 0);
}

SEC("lsm/ptrace_traceme")
int BPF_PROG(mem_t1_traceme_lsm, struct task_struct *parent)
{
    return mem_traceme_check(parent);
}

SEC("fmod_ret/security_ptrace_traceme")
int BPF_PROG(mem_t1_traceme_fmod, struct task_struct *parent)
{
    return mem_traceme_check(parent);
}

/* H-2 (both tiers): an ATTACH access that a degraded row let through marks the target hijacked. */
SEC("fexit/security_ptrace_access_check")
int BPF_PROG(mem_ptrace_exit, struct task_struct *child, unsigned int mode, int ret)
{
    if (ret || !(mode & PTRACE_MODE_ATTACH))
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct proc_trust *p = trust_of_group(cur);
    if (!p || !governed(p->flags) || same_tree(p, child))
        return 0;
    mark_hijacked(child, HJ_ATTACH, NULL, PT_HIJACKED);
    return 0;
}

SEC("fexit/security_ptrace_traceme")
int BPF_PROG(mem_traceme_exit, struct task_struct *parent, int ret)
{
    if (ret)
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct task_struct *pl = leader_of(parent);
    if (!pl)
        return 0;
    struct proc_trust *pp = trust_get(pl, false);
    if (!pp || !governed(pp->flags))
        return 0;
    struct proc_trust *cp = trust_of_group(cur);
    if (cp && pp->tree_id && cp->tree_id == pp->tree_id)
        return 0;
    mark_hijacked(cur, HJ_TRACEME, NULL, PT_HIJACKED);
    return 0;
}

/* ── A6 signal part and core-dumping signals (2.3, M21) ──────────────── */

/*
 * The service managers: PID 1 (tgid 1 in the initial namespace) and a
 * per-user `systemd --user` (its comm). A governed tree naming itself
 * "systemd" only gains protection for itself.
 */
static __always_inline bool service_manager(struct task_struct *t)
{
    if (BPF_CORE_READ(t, tgid) == 1)
        return true;
    struct task_struct *l = leader_of(t);
    if (!l)
        return false;
    char comm[16] = {};
    BPF_CORE_READ_STR_INTO(&comm, l, comm);
    return mem_name_is(comm, "systemd", 8);
}

/* sd, the agent, security processes and the service managers (A6, Lead additions). */
static __always_inline bool signal_protected(struct task_struct *t)
{
    return (protected_bits(t) & (PP_SD | PP_AGENT | PP_SECPROC)) || service_manager(t);
}

/*
 * A governed caller (entry `p`) acting on `t` by signal, nice, scheduler or
 * I/O priority: sd, the agent and security processes always; a service
 * manager unless it is a member of the caller's own tree.
 */
static __always_inline bool signal_target_refused(struct proc_trust *p, struct task_struct *t)
{
    if (protected_bits(t) & (PP_SD | PP_AGENT | PP_SECPROC))
        return true;
    return service_manager(t) && !same_tree(p, t);
}

static __always_inline int mem_task_kill(struct task_struct *target, int sig)
{
    if (sig <= 0)
        return 0; /* signal 0 only tests for existence */
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = t1_governed(cur);
    if (!p)
        return 0;
    __u32 tgt = BPF_CORE_READ(target, tgid);
    if (signal_target_refused(p, target))
        return mem_refuse(cur, p, RR_A6, tgt, sig);
    if (sig < 32 && (SIG_CORE_MASK & (1u << sig)) && !same_tree(p, target))
        return mem_refuse(cur, p, RR_A4, tgt, sig);
    return 0;
}

SEC("lsm/task_kill")
int BPF_PROG(mem_t1_kill_lsm, struct task_struct *p, struct kernel_siginfo *info, int sig)
{
    return mem_task_kill(p, sig);
}

SEC("fmod_ret/security_task_kill")
int BPF_PROG(mem_t1_kill_fmod, struct task_struct *p, struct kernel_siginfo *info, int sig)
{
    return mem_task_kill(p, sig);
}

/*
 * prlimit on another process (the hook runs only when the target is not the
 * caller): a lower RLIMIT_CPU makes the kernel itself send SIGXCPU and
 * SIGKILL, and RLIMIT_NOFILE 0 starves sd's fanotify reads, with no
 * task_kill check on the way (audit MF-4). The hook names no task, so every
 * cross-process write by a governed caller is refused; reads are allowed.
 */
static __always_inline int mem_prlimit(unsigned int flags)
{
    if (!(flags & LSM_PRLIMIT_WRITE_FLAG))
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = t1_governed(cur);
    if (!p)
        return 0;
    return mem_refuse(cur, p, RR_A6, 0, 0xb00 | flags);
}

SEC("lsm/task_prlimit")
int BPF_PROG(mem_t1_prlimit_lsm, const struct cred *cred, const struct cred *tcred, unsigned int flags)
{
    return mem_prlimit(flags);
}

SEC("fmod_ret/security_task_prlimit")
int BPF_PROG(mem_t1_prlimit_fmod, const struct cred *cred, const struct cred *tcred, unsigned int flags)
{
    return mem_prlimit(flags);
}

/* Nice, scheduler and I/O priority of a protected process (audit MF-4 follow-up). */
static __always_inline int mem_sched(struct task_struct *target, __u32 detail)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = t1_governed(cur);
    if (!p || !target || !signal_target_refused(p, target))
        return 0;
    return mem_refuse(cur, p, RR_A6, BPF_CORE_READ(target, tgid), detail);
}

SEC("lsm/task_setnice")
int BPF_PROG(mem_t1_setnice_lsm, struct task_struct *t, int nice)
{
    return mem_sched(t, 0xb10);
}

SEC("fmod_ret/security_task_setnice")
int BPF_PROG(mem_t1_setnice_fmod, struct task_struct *t, int nice)
{
    return mem_sched(t, 0xb10);
}

SEC("lsm/task_setscheduler")
int BPF_PROG(mem_t1_setsched_lsm, struct task_struct *t)
{
    return mem_sched(t, 0xb11);
}

SEC("fmod_ret/security_task_setscheduler")
int BPF_PROG(mem_t1_setsched_fmod, struct task_struct *t)
{
    return mem_sched(t, 0xb11);
}

SEC("lsm/task_setioprio")
int BPF_PROG(mem_t1_setioprio_lsm, struct task_struct *t, int ioprio)
{
    return mem_sched(t, 0xb12);
}

SEC("fmod_ret/security_task_setioprio")
int BPF_PROG(mem_t1_setioprio_fmod, struct task_struct *t, int ioprio)
{
    return mem_sched(t, 0xb12);
}

/* ── A5: kernel code (2.3, L1-8, L1-11) ──────────────────────────────── */

static __always_inline int mem_kernel_reach(__u32 rule, __u32 detail)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = t1_governed(cur);
    if (!p)
        return 0;
    return mem_refuse(cur, p, rule, 0, detail);
}

/* Modules, kexec images, firmware, policies and certificates; READING_UNKNOWN is not kernel code. */
SEC("lsm/kernel_read_file")
int BPF_PROG(mem_t1_kread_lsm, struct file *file, int id)
{
    return id ? mem_kernel_reach(RR_A5, 0x100 | (__u32)id) : 0;
}

SEC("fmod_ret/security_kernel_read_file")
int BPF_PROG(mem_t1_kread_fmod, struct file *file, int id)
{
    return id ? mem_kernel_reach(RR_A5, 0x100 | (__u32)id) : 0;
}

/* init_module from memory, kexec_load, firmware and policy blobs; LOADING_UNKNOWN is not kernel code. */
SEC("lsm/kernel_load_data")
int BPF_PROG(mem_t1_kload_lsm, int id)
{
    return id ? mem_kernel_reach(RR_A5, 0x200 | (__u32)id) : 0;
}

SEC("fmod_ret/security_kernel_load_data")
int BPF_PROG(mem_t1_kload_fmod, int id)
{
    return id ? mem_kernel_reach(RR_A5, 0x200 | (__u32)id) : 0;
}

/*
 * Every lockdown reason (L1-11 and audit MF-8): the integrity group (/dev/mem,
 * kexec, ioperm, MSR, ...) and the confidentiality group (/proc/kcore,
 * kprobes and tracefs, kernel reads by perf and bpf, IPsec keys). The two
 * group markers are not reasons.
 */
static __always_inline int mem_lockdown(int what)
{
    int none = bpf_core_enum_value(enum lockdown_reason, LOCKDOWN_NONE);
    int imax = bpf_core_enum_value(enum lockdown_reason, LOCKDOWN_INTEGRITY_MAX);
    int cmax = bpf_core_enum_value(enum lockdown_reason, LOCKDOWN_CONFIDENTIALITY_MAX);
    if (what == none || what == imax || what >= cmax)
        return 0;
    return mem_kernel_reach(RR_A5, 0x400 | (__u32)what);
}

SEC("lsm/locked_down")
int BPF_PROG(mem_t1_lockdown_lsm, int what)
{
    return mem_lockdown(what);
}

SEC("fmod_ret/security_locked_down")
int BPF_PROG(mem_t1_lockdown_fmod, int what)
{
    return mem_lockdown(what);
}

/*
 * perf events by a governed caller that reach past its own processes: a
 * CPU-wide event (no task attached: every process's user stacks with
 * PERF_SAMPLE_STACK_USER, no ptrace check) or one that samples the kernel
 * (audit MF-8). Checked at allocation, whose signature is the same on every
 * supported kernel.
 */
static __always_inline int mem_perf(struct perf_event *event)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = t1_governed(cur);
    if (!p || !event)
        return 0;
    bool task_event = BPF_CORE_READ(event, attach_state) & PERF_ATTACH_TASK_FLAG;
    struct perf_event_attr *attr = &event->attr;
    bool kernel = !BPF_CORE_READ_BITFIELD_PROBED(attr, exclude_kernel);
    if (task_event && !kernel)
        return 0;
    return mem_kernel_reach(RR_A5, 0xc00 | (task_event ? 0 : 1) | (kernel ? 2 : 0));
}

SEC("lsm/perf_event_alloc")
int BPF_PROG(mem_t1_perf_lsm, struct perf_event *event)
{
    return mem_perf(event);
}

SEC("fmod_ret/security_perf_event_alloc")
int BPF_PROG(mem_t1_perf_fmod, struct perf_event *event)
{
    return mem_perf(event);
}

/* userfaultfd (L1-8): the anonymous inode "[userfaultfd]" (5.12+). */
static __always_inline int mem_anon_inode(const struct qstr *name)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = t1_governed(cur);
    if (!p)
        return 0;
    char buf[16] = {};
    const unsigned char *n = BPF_CORE_READ(name, name);
    if (bpf_probe_read_kernel_str(buf, sizeof(buf), n) < 0)
        return mem_refuse(cur, p, RR_A5, 0, 0x500); /* unreadable name: fail closed */
    if (mem_name_is(buf, "[userfaultfd]", 14))
        return mem_refuse(cur, p, RR_A5, 0, 0x501);
    return 0;
}

SEC("lsm/inode_init_security_anon")
int BPF_PROG(mem_t1_anon_lsm, struct inode *inode, const struct qstr *name)
{
    return mem_anon_inode(name);
}

SEC("fmod_ret/security_inode_init_security_anon")
int BPF_PROG(mem_t1_anon_fmod, struct inode *inode, const struct qstr *name)
{
    return mem_anon_inode(name);
}

/* ── Signals by SIGIO (A6): file signal owners ───────────────────────── */

/*
 * The fown_struct layout: embedded in struct file before 6.12, allocated on
 * demand and pointed to (with a back pointer to the file) from 6.12.
 */
struct fown_struct___hasfile {
    struct file *file;
} __attribute__((preserve_access_index));

struct file___fownptr {
    struct fown_struct *f_owner;
} __attribute__((preserve_access_index));

struct file___fownemb {
    struct fown_struct f_owner;
} __attribute__((preserve_access_index));

static __always_inline struct fown_struct *fown_of(struct file *file)
{
    if (bpf_core_field_exists(struct fown_struct___hasfile, file))
        return BPF_CORE_READ((struct file___fownptr *)file, f_owner);
    return (struct fown_struct *)((char *)file + bpf_core_field_offset(struct file___fownemb, f_owner));
}

static __always_inline __u64 file_of_fown(struct fown_struct *fown)
{
    if (bpf_core_field_exists(struct fown_struct___hasfile, file))
        return (__u64)BPF_CORE_READ((struct fown_struct___hasfile *)fown, file);
    return (__u64)fown - bpf_core_field_offset(struct file___fownemb, f_owner);
}

/* `tgid` (global) is sd, a protected process or PID 1 (A6); pid reuse only ever refuses a governed caller. */
static __always_inline bool tgid_protected(__u32 tgid)
{
    if (!tgid)
        return false;
    if (tgid == 1)
        return true;
    struct taint_cfg *c = cfg();
    if (c && c->sd_tgid == tgid)
        return true;
    struct prot_proc *pp = bpf_map_lookup_elem(&protected_proc, &tgid);
    return pp && (pp->bits & (PP_SD | PP_AGENT | PP_SECPROC));
}

/* The global id of a file's current single-process owner, 0 for none or a group. */
static __always_inline __u32 fown_owner_tgid(struct file *file)
{
    struct fown_struct *fown = fown_of(file);
    if (!fown)
        return 0;
    int type = BPF_CORE_READ(fown, pid_type);
    if (type != bpf_core_enum_value(enum pid_type, PIDTYPE_PID) &&
        type != bpf_core_enum_value(enum pid_type, PIDTYPE_TGID))
        return 0;
    struct pid *pid = BPF_CORE_READ(fown, pid);
    if (!pid)
        return 0;
    return (__u32)BPF_CORE_READ(pid, numbers[0].nr);
}

/*
 * F_SETOWN, F_SETOWN_EX and F_SETSIG (and the FIOSETOWN and SIOCSPGRP
 * ioctls): a governed caller is refused when the owner it names (or, for
 * F_SETSIG, the file's current owner) is sd or a protected process, and the
 * file is recorded with its tree for the check at delivery. The owner pid of
 * F_SETOWN is the caller's view; the delivery check covers namespaces and
 * groups. A caller that is not governed setting the owner clears the record.
 * Arming with F_SETFL O_ASYNC or FIOASYNC changes no owner (a tty signals its
 * foreground process group) but is recorded the same way. A governed change
 * whose record cannot be kept is refused (audit MF-3).
 */
static __always_inline int mem_set_owner(struct file *file, unsigned int cmd, unsigned long arg, bool ioctl)
{
    bool arm = ioctl ? cmd == FIOASYNC_CMD : (cmd == FCNTL_SETFL && (arg & O_ASYNC_FLAG));
    bool own_cmd = ioctl ? (cmd == FIOSETOWN_CMD || cmd == SIOCSPGRP_CMD)
                         : (cmd == FCNTL_SETOWN || cmd == FCNTL_SETOWN_EX || cmd == FCNTL_SETSIG);
    if ((!own_cmd && !arm) || !file)
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    __u64 key = (__u64)file;
    struct proc_trust *p = t1_governed(cur);
    if (!p) {
        if (own_cmd && (ioctl || cmd != FCNTL_SETSIG))
            bpf_map_delete_elem(&fown_tree, &key);
        return 0;
    }
    if (arm) {
        if (ioctl) {
            int on = 0;
            if (bpf_probe_read_user(&on, sizeof(on), (const void *)arg) < 0)
                return mem_refuse(cur, p, RR_A6, 0, 0x900 | cmd);
            if (!on)
                return 0;
        }
        __u64 t = p->tree_id;
        if (bpf_map_update_elem(&fown_tree, &key, &t, BPF_ANY) != 0) {
            mcnt_add(MCNT_FOWN_FULL, 1);
            return mem_refuse(cur, p, RR_A6, 0, 0x900 | cmd);
        }
        return 0;
    }
    int target = 0;
    if (ioctl) {
        if (bpf_probe_read_user(&target, sizeof(target), (const void *)arg) < 0)
            return mem_refuse(cur, p, RR_A6, 0, 0x900 | cmd); /* unreadable owner: fail closed */
    } else if (cmd == FCNTL_SETOWN) {
        target = (int)arg;
    } else if (cmd == FCNTL_SETOWN_EX) {
        int ex[2] = {};
        if (bpf_probe_read_user(ex, sizeof(ex), (const void *)arg) < 0)
            return mem_refuse(cur, p, RR_A6, 0, 0x900 | cmd);
        target = (ex[0] == OWNER_TID || ex[0] == OWNER_PID) ? ex[1] : 0;
    } else {
        target = (int)fown_owner_tgid(file);
    }
    if (target > 0 && tgid_protected((__u32)target))
        return mem_refuse(cur, p, RR_A6, (__u32)target, 0x900 | cmd);
    __u64 tree = p->tree_id;
    if (bpf_map_update_elem(&fown_tree, &key, &tree, BPF_ANY) != 0) {
        mcnt_add(MCNT_FOWN_FULL, 1);
        return mem_refuse(cur, p, RR_A6, (__u32)target, 0x900 | cmd);
    }
    return 0;
}

SEC("lsm/file_fcntl")
int BPF_PROG(mem_t1_fcntl_lsm, struct file *file, unsigned int cmd, unsigned long arg)
{
    return mem_set_owner(file, cmd, arg, false);
}

SEC("fmod_ret/security_file_fcntl")
int BPF_PROG(mem_t1_fcntl_fmod, struct file *file, unsigned int cmd, unsigned long arg)
{
    return mem_set_owner(file, cmd, arg, false);
}

/*
 * Delivery (send_sigio and send_sigurg; task_kill is not called on this
 * path): a signal from a file a governed tree set up is refused to sd and
 * protected processes and to every process outside that tree. The context is
 * whoever caused the I/O (possibly an interrupt), so the scope is the target's.
 */
static __always_inline int mem_sigio(struct task_struct *tsk, struct fown_struct *fown, int sig)
{
    if (!tsk || !fown || !active_for(tsk))
        return 0;
    __u64 f = file_of_fown(fown);
    __u64 *tree = bpf_map_lookup_elem(&fown_tree, &f);
    if (!tree)
        return 0;
    __u64 owner_tree = *tree;
    bool protected = signal_protected(tsk);
    bool inside = false;
    struct task_struct *tl = leader_of(tsk);
    if (tl && owner_tree) {
        struct proc_trust *tp = trust_get(tl, false);
        inside = tp && tp->tree_id == owner_tree;
    }
    if (!protected && inside)
        return 0;
    mcnt_add(MCNT_REFUSED, 1);
    mem_emit(MEV_REFUSED, tsk, NULL, RR_A6, BPF_CORE_READ(tsk, tgid), 0xa00 | (__u32)(sig & 0xff), 0, 0, 0,
             NULL);
    return -EPERM;
}

SEC("lsm/file_send_sigiotask")
int BPF_PROG(mem_t1_sigio_lsm, struct task_struct *tsk, struct fown_struct *fown, int sig)
{
    return mem_sigio(tsk, fown, sig);
}

SEC("fmod_ret/security_file_send_sigiotask")
int BPF_PROG(mem_t1_sigio_fmod, struct task_struct *tsk, struct fown_struct *fown, int sig)
{
    return mem_sigio(tsk, fown, sig);
}

SEC("fentry/security_file_free")
int BPF_PROG(mem_file_free, struct file *file)
{
    __u64 key = (__u64)file;
    bpf_map_delete_elem(&fown_tree, &key);
    return 0;
}

/* ── Terminal injection (1.12) ───────────────────────────────────────── */

static __always_inline int mem_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    if (cmd == FIOSETOWN_CMD || cmd == SIOCSPGRP_CMD || cmd == FIOASYNC_CMD)
        return mem_set_owner(file, cmd, arg, true);
    if (cmd != TIOCSTI && cmd != TIOCLINUX)
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = t1_governed(cur);
    if (!p)
        return 0;
    return mem_refuse(cur, p, RR_A1, 0, cmd);
}

SEC("lsm/file_ioctl")
int BPF_PROG(mem_t1_ioctl_lsm, struct file *file, unsigned int cmd, unsigned long arg)
{
    return mem_ioctl(file, cmd, arg);
}

SEC("fmod_ret/security_file_ioctl")
int BPF_PROG(mem_t1_ioctl_fmod, struct file *file, unsigned int cmd, unsigned long arg)
{
    return mem_ioctl(file, cmd, arg);
}

SEC("lsm/file_ioctl_compat")
int BPF_PROG(mem_t1_ioctlc_lsm, struct file *file, unsigned int cmd, unsigned long arg)
{
    return mem_ioctl(file, cmd, arg);
}

SEC("fmod_ret/security_file_ioctl_compat")
int BPF_PROG(mem_t1_ioctlc_fmod, struct file *file, unsigned int cmd, unsigned long arg)
{
    return mem_ioctl(file, cmd, arg);
}

/* ── Kernel keyrings (S15) ───────────────────────────────────────────── */

SEC("fentry/security_key_alloc")
int BPF_PROG(mem_key_alloc, struct key *key)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct proc_trust *p = trust_of_group(cur);
    if (!p || !governed(p->flags) || !p->tree_id)
        return 0;
    __u64 addr = (__u64)key;
    struct key_owner o = {};
    o.tree_id = p->tree_id;
    bpf_map_update_elem(&key_tree, &addr, &o, BPF_ANY);
    return 0;
}

SEC("fentry/security_key_free")
int BPF_PROG(mem_key_free, struct key *key)
{
    __u64 addr = (__u64)key;
    bpf_map_delete_elem(&key_tree, &addr);
    return 0;
}

/* A keyring (searched to find keys), as opposed to a key that holds material. */
static __always_inline bool key_is_keyring(struct key *k)
{
    char name[8] = {};
    const char *n = BPF_CORE_READ(k, type, name);
    if (!n || bpf_probe_read_kernel_str(name, sizeof(name), n) < 0)
        return false;
    return mem_name_is(name, "keyring", 8);
}

/*
 * A governed use of a key its own tree did not create is refused: reading
 * or writing it, and searching a key that is not a keyring, which is the
 * permission the public-key operations (keyctl_pkey_*: sign, decrypt) need
 * (S15, audit S-4). Searching keyrings stays allowed.
 */
static __always_inline int mem_key_perm(void *key_ref, int need)
{
    bool rw = need == bpf_core_enum_value(enum key_need_perm, KEY_NEED_READ) ||
              need == bpf_core_enum_value(enum key_need_perm, KEY_NEED_WRITE);
    bool search = need == bpf_core_enum_value(enum key_need_perm, KEY_NEED_SEARCH);
    if (!rw && !search)
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = t1_governed(cur);
    if (!p)
        return 0;
    __u64 addr = (__u64)key_ref & ~1ULL; /* key_ref_to_ptr: the low bit is the possession mark */
    struct key_owner *o = bpf_map_lookup_elem(&key_tree, &addr);
    if (o && p->tree_id && o->tree_id == p->tree_id)
        return 0;
    if (search && key_is_keyring((struct key *)addr))
        return 0;
    return mem_refuse(cur, p, RR_A1, 0, 0x600 | (__u32)need);
}

/*
 * key_ref_t points to a struct the kernel only declares, and the verifier
 * refuses a typed read of such an argument ("type FWD is not a struct"):
 * the arguments are read through bpf_get_func_arg (5.17+) instead. The
 * loader drops this pair where the kernel refuses it (degraded A1 keys).
 */
static __always_inline int mem_key_perm_args(void *ctx)
{
    __u64 key_ref = 0;
    __u64 need = 0;
    if (bpf_get_func_arg(ctx, 0, &key_ref) || bpf_get_func_arg(ctx, 2, &need))
        return 0;
    return mem_key_perm((void *)key_ref, (int)need);
}

SEC("lsm/key_permission")
int BPF_PROG(mem_t1_keyperm_lsm)
{
    return mem_key_perm_args(ctx);
}

SEC("fmod_ret/security_key_permission")
int BPF_PROG(mem_t1_keyperm_fmod)
{
    return mem_key_perm_args(ctx);
}

/* ── Names: socket-objects, runtime-directory entries, command-server directories ── */

/*
 * FNV-1a 64 of buf[0..n): the exact hash and the prefix hash at each
 * configured length (0: unused). `full` is false when buf holds only the
 * first bytes of a longer name: its prefix hashes still match, its exact hash
 * is 0 and matches nothing (audit MF-5).
 */
/*
 * The FNV-1a 64 hash of buf[0..n) from `seed`; buf holds NAME_MAX_HASHED
 * bytes. Without a branch: every byte is hashed and the result kept only
 * below n. A loop that stopped at n refined n's bounds once per byte, and
 * each of the 64 ways out went on through the rest of the program as a
 * state of its own (E2BIG on 6.12). The barriers keep the compiler from
 * turning the mask back into a comparison.
 */
static __always_inline __u64 hash_bytes(const char *buf, __u32 n, __u64 seed)
{
    __u64 h = seed;
    __u64 len = n;
    for (int i = 0; i < NAME_MAX_HASHED; i++) {
        __u64 d = (__u64)i - len;
        barrier_var(d);
        /* All ones while i < len (d wrapped), else zero. */
        __u64 keep = (__u64)0 - (d >> 63);
        barrier_var(keep);
        __u64 next = (h ^ (__u8)buf[i]) * FNV_PRIME;
        h = (next & keep) | (h & ~keep);
    }
    return h;
}

/* The exact FNV-1a 64 hash of buf[0..n) alone: no prefix table on the stack (audit MF-11 a). */
static __always_inline __u64 hash_exact(const char *buf, __u32 n)
{
    return hash_bytes(buf, n, NAME_SEED_EXACT);
}

/*
 * One branch-free walk per configured prefix length: a single walk that
 * compared every length with every position let the compiler keep the
 * lengths in registers, and the verifier then carried each comparison's
 * outcome as a state of its own through all 64 bytes (E2BIG on the kernel).
 */
static __always_inline void hash_name(const char *buf, __u32 n, bool full, const __u32 *lens, __u32 nlens,
                                      struct name_hashes *h)
{
    h->exact = full ? hash_exact(buf, n) : 0;
#pragma unroll
    for (int j = 0; j < SOCKNAME_PREFIX_LENS; j++) {
        __u32 l = (j < (int)nlens && lens) ? lens[j] : NAME_MAX_HASHED + 1;
        /* A zero length is a bare `*`: hash_bytes of no bytes is the seed. */
        h->prefix[j] = l <= n ? hash_bytes(buf, l, NAME_SEED_PREFIX) : 0;
    }
}

/*
 * Reads a dentry name into buf: the whole name when it is shorter than
 * NAME_MAX_HASHED, else its first NAME_MAX_HASHED - 1 bytes with *full set to
 * false (audit MF-5: a long name still matches prefix entries and still has
 * its parent components checked). 0 when empty or unreadable.
 */
static __always_inline __u32 read_dname(struct dentry *d, char *buf, bool *full)
{
    __u32 len = BPF_CORE_READ(d, d_name.len);
    if (len == 0)
        return 0;
    *full = len < NAME_MAX_HASHED;
    __u32 n = *full ? len : NAME_MAX_HASHED - 1;
    const unsigned char *s = BPF_CORE_READ(d, d_name.name);
    if (bpf_probe_read_kernel(buf, n & (NAME_MAX_HASHED - 1), s) < 0)
        return 0;
    return n;
}

/* The exact hash of a dentry's name; 0 when it cannot match any entry (empty, unreadable or too long). */
static __always_inline __u64 dname_exact(struct dentry *d)
{
    char buf[NAME_MAX_HASHED] = {};
    bool full = false;
    __u32 n = read_dname(d, buf, &full);
    if (!n || !full)
        return 0;
    return hash_exact(buf, n);
}

/* An exact name at (anchor, level, parent): the component checks of the runtime walk. */
static __always_inline __u32 names_lookup_exact(const struct obj_key *anchor, __u32 level, __u64 parent_hash,
                                                __u64 exact)
{
    struct sockname_key k = {};
    k.anchor = *anchor;
    k.level = level;
    k.parent_hash = parent_hash;
    k.name_hash = exact;
    __u32 *c = bpf_map_lookup_elem(&socket_names, &k);
    return c ? *c : SC_NONE;
}

static __always_inline __u32 names_lookup(const struct obj_key *anchor, __u32 level, __u64 parent_hash,
                                          const struct name_hashes *h, __u32 nlens)
{
    struct sockname_key k = {};
    k.anchor = *anchor;
    k.level = level;
    k.parent_hash = parent_hash;
    k.name_hash = h->exact;
    __u32 *c = bpf_map_lookup_elem(&socket_names, &k);
    if (c)
        return *c;
#pragma unroll
    for (int j = 0; j < SOCKNAME_PREFIX_LENS; j++) {
        if (j >= (int)nlens || !h->prefix[j])
            continue;
        k.name_hash = h->prefix[j];
        c = bpf_map_lookup_elem(&socket_names, &k);
        if (c)
            return *c;
    }
    return SC_NONE;
}

static __always_inline struct mount *mount_of(struct vfsmount *mnt)
{
    return (struct mount *)((char *)mnt - bpf_core_field_offset(struct mount, mnt));
}

/* The first mount of a superblock (inode hooks have no vfsmount). */
static __always_inline struct mount *first_mount(struct super_block *sb)
{
    if (!bpf_core_field_exists(sb->s_mounts))
        return NULL;
    struct list_head *n = BPF_CORE_READ(sb, s_mounts.next);
    char *head = (char *)sb + bpf_core_field_offset(struct super_block, s_mounts);
    if (!n || (char *)n == head)
        return NULL;
    return (struct mount *)((char *)n - bpf_core_field_offset(struct mount, mnt_instance));
}

static __always_inline bool dentry_is_obj(struct dentry *d, const struct obj_key *want)
{
    struct inode *i = BPF_CORE_READ(d, d_inode);
    struct obj_key k = {};
    return i && obj_key_of(i, &k, NULL) && keys_eq(&k, want);
}

/*
 * A per-user runtime directory (N2, R5-3): a directory whose parent is the
 * /run/user object, or the root of a mount whose mountpoint's parent is it.
 */
static __always_inline bool runtime_root(struct dentry *d, struct vfsmount *mnt, struct mem_cfg *mc)
{
    if (!mc->run_user_set)
        return false;
    struct dentry *up = BPF_CORE_READ(d, d_parent);
    if (up && up != d)
        return dentry_is_obj(up, &mc->run_user);
    struct mount *m = NULL;
    if (mnt && BPF_CORE_READ(mnt, mnt_root) == d)
        m = mount_of(mnt);
    else
        m = first_mount(BPF_CORE_READ(d, d_sb));
    if (!m)
        return false;
    struct dentry *mp = BPF_CORE_READ(m, mnt_mountpoint);
    if (!mp)
        return false;
    struct dentry *mpp = BPF_CORE_READ(mp, d_parent);
    return mpp && dentry_is_obj(mpp, &mc->run_user);
}

/*
 * The class of a name `buf[0..n)` created or bound in directory `parent`
 * (mount `mnt` when known). Object anchors first (level 0: the parent;
 * level 1: the grandparent with the parent's name), then the runtime
 * directory (levels 0 to RUNTIME_MAX_DEPTH - 1 below it). A directory on the
 * way down that is a persistence set directory makes the name SC_SET_PERSIST,
 * whatever the name's length (`full` false: buf holds only its first bytes).
 */
static __always_inline __u32 name_class(struct dentry *parent, const char *buf, __u32 n, bool full,
                                        struct vfsmount *mnt)
{
    struct mem_cfg *mc = mcfg();
    if (!mc || !n)
        return SC_NONE;
    __u32 zero = 0;
    struct mem_scratch *ms = bpf_map_lookup_elem(&mem_scratch, &zero);
    if (!ms)
        return SC_NONE;
    struct name_hashes *h = &ms->name;
    hash_name(buf, n, full, mc->name_prefix_lens, mc->n_name_lens, h);
    __u32 nl = mc->n_name_lens;

    struct obj_key ak = {};
    struct inode *pi = BPF_CORE_READ(parent, d_inode);
    if (pi && obj_key_of(pi, &ak, NULL)) {
        __u32 c = names_lookup(&ak, 0, 0, h, nl);
        if (c)
            return c;
    }
    struct dentry *gp = BPF_CORE_READ(parent, d_parent);
    if (gp && gp != parent) {
        struct inode *gi = BPF_CORE_READ(gp, d_inode);
        if (gi && obj_key_of(gi, &ak, NULL)) {
            char pb[NAME_MAX_HASHED] = {};
            bool pfull = false;
            __u32 pn = read_dname(parent, pb, &pfull);
            if (pn) {
                struct name_hashes *ph = &ms->parent;
                hash_name(pb, pn, pfull, mc->parent_prefix_lens, mc->n_parent_lens, ph);
                __u32 c = ph->exact ? names_lookup(&ak, 1, mix64(ph->exact), h, nl) : SC_NONE;
                if (c)
                    return c;
#pragma unroll
                for (int j = 0; j < SOCKNAME_PREFIX_LENS; j++) {
                    if (j >= (int)mc->n_parent_lens || !ph->prefix[j])
                        continue;
                    c = names_lookup(&ak, 1, mix64(ph->prefix[j]), h, nl);
                    if (c)
                        return c;
                }
            }
        }
    }

    /* Runtime directory: parent at depth k below a runtime root (d0 = parent). */
    struct dentry *d0 = parent;
    struct dentry *d1 = NULL;
    struct dentry *d2 = NULL;
    struct dentry *d3 = NULL;
    int k = -1;
    if (runtime_root(d0, mnt, mc)) {
        k = 0;
    } else {
        d1 = BPF_CORE_READ(d0, d_parent);
        if (d1 && d1 != d0 && runtime_root(d1, mnt, mc)) {
            k = 1;
        } else if (d1 && d1 != d0) {
            d2 = BPF_CORE_READ(d1, d_parent);
            if (d2 && d2 != d1 && runtime_root(d2, mnt, mc)) {
                k = 2;
            } else if (d2 && d2 != d1) {
                d3 = BPF_CORE_READ(d2, d_parent);
                if (d3 && d3 != d2 && runtime_root(d3, mnt, mc))
                    k = 3;
            }
        }
    }
    if (k < 0)
        return SC_NONE;
    struct obj_key rk = {};
    rk.fs = ANCHOR_RUNTIME;
    /* Components below the root, top first: d(k-1) ... d0; each checked as a set directory. */
    __u64 path = 0;
    __u64 ce = 0;
    if (k >= 3) {
        ce = dname_exact(d2);
        if (!ce)
            return SC_NONE;
        if (names_lookup_exact(&rk, 0, path, ce) == SC_SET_PERSIST)
            return SC_SET_PERSIST;
        path = mix64(path ^ ce);
    }
    if (k >= 2) {
        ce = dname_exact(d1);
        if (!ce)
            return SC_NONE;
        if (names_lookup_exact(&rk, (__u32)(k - 2), path, ce) == SC_SET_PERSIST)
            return SC_SET_PERSIST;
        path = mix64(path ^ ce);
    }
    if (k >= 1) {
        ce = dname_exact(d0);
        if (!ce)
            return SC_NONE;
        if (names_lookup_exact(&rk, (__u32)(k - 1), path, ce) == SC_SET_PERSIST)
            return SC_SET_PERSIST;
        path = mix64(path ^ ce);
    }
    return names_lookup(&rk, (__u32)k, path, h, nl);
}

/* The class of a new dentry (inode hooks: the parent is d_parent, no vfsmount). */
static __always_inline __u32 dentry_class(struct dentry *dentry)
{
    char buf[NAME_MAX_HASHED] = {};
    bool full = false;
    __u32 n = read_dname(dentry, buf, &full);
    if (!n)
        return SC_NONE;
    struct dentry *parent = BPF_CORE_READ(dentry, d_parent);
    if (!parent || parent == dentry)
        return SC_NONE;
    return name_class(parent, buf, n, full, NULL);
}

/* The class of a Unix socket by its bound address (path or abstract, R3-2). */
static __always_inline __u32 sock_object_class(struct sock *sk)
{
    struct unix_sock *u = (struct unix_sock *)sk;
    struct unix_address *addr = BPF_CORE_READ(u, addr);
    if (!addr)
        return SC_NONE;
    struct dentry *d = BPF_CORE_READ(u, path.dentry);
    char buf[NAME_MAX_HASHED] = {};
    if (d) {
        bool full = false;
        __u32 n = read_dname(d, buf, &full);
        struct dentry *parent = BPF_CORE_READ(d, d_parent);
        if (!n || !parent || parent == d)
            return SC_NONE;
        return name_class(parent, buf, n, full, BPF_CORE_READ(u, path.mnt));
    }
    /* Abstract: sun_path[0] is NUL, the name is the rest of the address (a long one by its prefix, MF-5). */
    int alen = BPF_CORE_READ(addr, len);
    int nlen = alen - SUN_FAMILY_LEN - 1;
    if (nlen <= 0)
        return SC_NONE;
    bool full = nlen < NAME_MAX_HASHED;
    __u32 sz = full ? (__u32)nlen : NAME_MAX_HASHED - 1;
    const char *src = (const char *)addr + bpf_core_field_offset(struct unix_address, name) + SUN_FAMILY_LEN + 1;
    if (bpf_probe_read_kernel(buf, sz & (NAME_MAX_HASHED - 1), src) < 0)
        return SC_NONE;
    struct mem_cfg *mc = mcfg();
    if (!mc)
        return SC_NONE;
    __u32 zero = 0;
    struct mem_scratch *ms = bpf_map_lookup_elem(&mem_scratch, &zero);
    if (!ms)
        return SC_NONE;
    hash_name(buf, sz, full, mc->name_prefix_lens, mc->n_name_lens, &ms->name);
    struct obj_key ak = {};
    ak.fs = ANCHOR_ABSTRACT;
    return names_lookup(&ak, 0, 0, &ms->name, mc->n_name_lens);
}

static __always_inline bool comm_is_systemd(void)
{
    char comm[16] = {};
    bpf_get_current_comm(comm, sizeof(comm));
    return mem_name_is(comm, "systemd", 8);
}

/* Tree of the governed caller, 0 otherwise. */
static __always_inline __u64 governed_tree(struct task_struct *t)
{
    struct proc_trust *p = trust_of_group(t);
    return (p && governed(p->flags)) ? p->tree_id : 0;
}

/* Copies a socket's tag into the address-keyed map the fmod_ret programs read (audit MF-1). */
static __always_inline void tag_copy(struct sock *sk, struct sock_tag *t)
{
    __u64 addr = (__u64)sk;
    if (bpf_map_update_elem(&sock_tag_addr, &addr, t, BPF_ANY) != 0)
        mcnt_add(MCNT_TAG_FULL, 1);
}

SEC("fentry/security_sk_free")
int BPF_PROG(mem_sk_free, struct sock *sk)
{
    __u64 addr = (__u64)sk;
    bpf_map_delete_elem(&sock_tag_addr, &addr);
    return 0;
}

/* Bound socket object (R3-2, N2): the class is written inside the bind call, whoever binds. */
SEC("fexit/unix_bind")
int BPF_PROG(mem_unix_bind, struct socket *sock, struct sockaddr *uaddr, int addr_len, int ret)
{
    if (ret)
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct sock *sk = sock->sk;
    if (!sk)
        return 0;
    __u32 cls = sock_object_class(sk);
    __u64 tree = governed_tree(cur);
    if (cls == SC_NONE && !tree)
        return 0;
    struct sock_tag *t = bpf_sk_storage_get(&sock_tags, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
    if (!t)
        return 0;
    if (cls != SC_NONE) {
        t->class = cls;
        t->flags |= STAG_OBJECT;
    }
    t->tree_id = tree;
    t->uid = task_uid(cur);
    tag_copy(sk, t);
    return 0;
}

/* Listener identity (1.12): a trusted command server, and the tree of a governed listener. */
SEC("fentry/security_socket_listen")
int BPF_PROG(mem_listen, struct socket *sock, int backlog)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct sock *sk = sock->sk;
    if (!sk || BPF_CORE_READ(sk, __sk_common.skc_family) != AF_UNIX_FAMILY)
        return 0;
    __u32 bits = 0;
    bool trusted = exe_trusted_bits(cur, &bits);
    /* systemd binds for socket-activated daemons: those are tagged by object only (R3-2). */
    bool idtag = trusted && (bits & ID_CMDSRV) && !comm_is_systemd();
    __u64 tree = governed_tree(cur);
    struct sock_tag *t = bpf_sk_storage_get(&sock_tags, sk, 0, 0);
    /* Kernels where unix_bind cannot be traced: the object class is taken here for listeners. */
    __u32 cls = (t && (t->flags & STAG_OBJECT)) ? t->class : sock_object_class(sk);
    if (!t && (idtag || tree || cls != SC_NONE))
        t = bpf_sk_storage_get(&sock_tags, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
    if (!t)
        return 0;
    if (cls != SC_NONE) {
        t->class = cls;
        t->flags |= STAG_OBJECT;
    }
    t->tree_id = tree;
    t->id_bits = trusted ? bits : 0;
    t->uid = task_uid(cur);
    if (idtag) {
        t->flags |= STAG_IDENTITY;
        if (t->class == SC_NONE)
            t->class = SC_CMDSRV;
    }
    tag_copy(sk, t);
    return 0;
}

/*
 * A governed connect or send to a credential agent, command server or
 * privileged control socket outside its tree. The LSM programs read the
 * socket storage; the fmod_ret programs, which may not call
 * bpf_sk_storage_get, read the address-keyed copy (audit MF-1).
 */
static __always_inline int mem_unix_peer(struct sock *other, bool by_addr)
{
    if (!other)
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = t1_governed(cur);
    if (!p)
        return 0;
    struct sock_tag *t = NULL;
    if (by_addr) {
        __u64 addr = (__u64)other;
        t = bpf_map_lookup_elem(&sock_tag_addr, &addr);
    } else {
        t = bpf_sk_storage_get(&sock_tags, other, 0, 0);
    }
    if (!t)
        return 0;
    __u32 cls = t->class;
    if (cls != SC_CRED_AGENT && cls != SC_PRIV_CONTROL && cls != SC_CMDSRV)
        return 0;
    if (t->tree_id && t->tree_id == p->tree_id)
        return 0; /* a server started inside the tree serves the tree */
    return mem_refuse(cur, p, RR_A1, 0, cls);
}

SEC("lsm/unix_stream_connect")
int BPF_PROG(mem_t1_ustream_lsm, struct sock *sock, struct sock *other, struct sock *newsk)
{
    return mem_unix_peer(other, false);
}

SEC("fmod_ret/security_unix_stream_connect")
int BPF_PROG(mem_t1_ustream_fmod, struct sock *sock, struct sock *other, struct sock *newsk)
{
    return mem_unix_peer(other, true);
}

SEC("lsm/unix_may_send")
int BPF_PROG(mem_t1_umaysend_lsm, struct socket *sock, struct socket *other)
{
    return mem_unix_peer(other->sk, false);
}

SEC("fmod_ret/security_unix_may_send")
int BPF_PROG(mem_t1_umaysend_fmod, struct socket *sock, struct socket *other)
{
    return mem_unix_peer((struct sock *)BPF_CORE_READ(other, sk), true);
}

/*
 * Start walk (F3, R3-2): every bound Unix socket that existed before the
 * programs, tagged by its bound object and, with `ident`, listeners also by
 * the identity of the process that listened (sk_peer_pid and the
 * bpf_task_from_pid kfunc, 6.2+). Kernels without the kfunc load the
 * object-only variant.
 */
static __always_inline int unix_walk(struct bpf_iter__unix *ctx, bool ident)
{
    struct unix_sock *u = ctx->unix_sk;
    if (!u)
        return 0;
    struct sock *sk = (struct sock *)u;
    __u32 cls = sock_object_class(sk);
    __u32 bits = 0;
    bool idtag = false;
    __u64 tree = 0;
    __u32 uid = ctx->uid;
    if (ident && BPF_CORE_READ(sk, __sk_common.skc_state) == TCP_LISTEN && bpf_ksym_exists(bpf_task_from_pid)) {
        struct pid *pp = BPF_CORE_READ(sk, sk_peer_pid);
        int nr = pp ? BPF_CORE_READ(pp, numbers[0].nr) : 0;
        struct task_struct *t = nr > 0 ? bpf_task_from_pid(nr) : NULL;
        if (t) {
            bool trusted = exe_trusted_bits(t, &bits);
            char comm[16] = {};
            BPF_CORE_READ_STR_INTO(&comm, t, comm);
            idtag = trusted && (bits & ID_CMDSRV) && !mem_name_is(comm, "systemd", 8);
            if (!trusted)
                bits = 0;
            tree = governed_tree(t);
            bpf_task_release(t);
        }
    }
    if (cls == SC_NONE && !idtag && !tree)
        return 0;
    struct sock_tag *tg = bpf_sk_storage_get(&sock_tags, sk, 0, BPF_SK_STORAGE_GET_F_CREATE);
    if (!tg)
        return 0;
    if (cls != SC_NONE) {
        tg->class = cls;
        tg->flags |= STAG_OBJECT;
    } else if (idtag && tg->class == SC_NONE) {
        tg->class = SC_CMDSRV;
    }
    if (idtag)
        tg->flags |= STAG_IDENTITY;
    tg->flags |= STAG_WALK;
    if (ident) {
        tg->id_bits = bits;
        tg->tree_id = tree;
    }
    tg->uid = uid;
    tag_copy(sk, tg);
    return 0;
}

SEC("iter/unix")
int mem_unix_walk(struct bpf_iter__unix *ctx)
{
    return unix_walk(ctx, true);
}

SEC("iter/unix")
int mem_unix_walk_obj(struct bpf_iter__unix *ctx)
{
    return unix_walk(ctx, false);
}

/* ── Runtime-directory set entries and command-server directories (N2, F-6, M2) ── */

/* The refusal for a governed name operation; `dir_op` is true for mkdir, symlink and the rename target. */
static __always_inline int mem_name_op(struct dentry *dentry, bool dir_op)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = t1_governed(cur);
    if (!p)
        return 0;
    __u32 cls = dentry_class(dentry);
    if (cls == SC_SET_PERSIST || cls == SC_SET_ANCESTOR)
        return mem_refuse(cur, p, RR_A3, 0, cls);
    if (cls == SC_CMDSRV_DIR && dir_op)
        return mem_refuse(cur, p, RR_A1, 0, cls);
    return 0;
}

SEC("lsm/inode_create")
int BPF_PROG(mem_t1_icreate_lsm, struct inode *dir, struct dentry *dentry)
{
    return mem_name_op(dentry, false);
}

SEC("fmod_ret/security_inode_create")
int BPF_PROG(mem_t1_icreate_fmod, struct inode *dir, struct dentry *dentry)
{
    return mem_name_op(dentry, false);
}

SEC("lsm/inode_mkdir")
int BPF_PROG(mem_t1_imkdir_lsm, struct inode *dir, struct dentry *dentry)
{
    return mem_name_op(dentry, true);
}

SEC("fmod_ret/security_inode_mkdir")
int BPF_PROG(mem_t1_imkdir_fmod, struct inode *dir, struct dentry *dentry)
{
    return mem_name_op(dentry, true);
}

SEC("lsm/inode_symlink")
int BPF_PROG(mem_t1_isymlink_lsm, struct inode *dir, struct dentry *dentry)
{
    return mem_name_op(dentry, true);
}

SEC("fmod_ret/security_inode_symlink")
int BPF_PROG(mem_t1_isymlink_fmod, struct inode *dir, struct dentry *dentry)
{
    return mem_name_op(dentry, true);
}

SEC("lsm/inode_link")
int BPF_PROG(mem_t1_ilink_lsm, struct dentry *old_dentry, struct inode *dir, struct dentry *new_dentry)
{
    return mem_name_op(new_dentry, false);
}

SEC("fmod_ret/security_inode_link")
int BPF_PROG(mem_t1_ilink_fmod, struct dentry *old_dentry, struct inode *dir, struct dentry *new_dentry)
{
    return mem_name_op(new_dentry, false);
}

/*
 * A governed socket created under a listed socket name or inside a
 * command-server directory (audit MF-9: with /tmp/tmux-<uid> already there
 * and no server running, a governed process binding its `default` socket
 * would receive the user's next tmux and its terminal). Other node types go
 * through the ordinary name rules.
 */
static __always_inline int mem_mknod(struct dentry *dentry, umode_t mode)
{
    if ((mode & S_IFMT_MASK) != S_IFSOCK_VAL)
        return mem_name_op(dentry, false);
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = t1_governed(cur);
    if (!p)
        return 0;
    __u32 cls = dentry_class(dentry);
    if (cls == SC_NONE || cls == SC_ROOT_ALLOWED)
        return 0;
    if (cls == SC_SET_PERSIST || cls == SC_SET_ANCESTOR)
        return mem_refuse(cur, p, RR_A3, 0, cls);
    return mem_refuse(cur, p, RR_A1, 0, 0xd00 | cls);
}

SEC("lsm/inode_mknod")
int BPF_PROG(mem_t1_imknod_lsm, struct inode *dir, struct dentry *dentry, umode_t mode, unsigned int dev)
{
    return mem_mknod(dentry, mode);
}

SEC("fmod_ret/security_inode_mknod")
int BPF_PROG(mem_t1_imknod_fmod, struct inode *dir, struct dentry *dentry, umode_t mode, unsigned int dev)
{
    return mem_mknod(dentry, mode);
}

SEC("lsm/inode_rename")
int BPF_PROG(mem_t1_irename_lsm, struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir,
             struct dentry *new_dentry)
{
    int rc = mem_name_op(old_dentry, true);
    return rc ? rc : mem_name_op(new_dentry, true);
}

SEC("fmod_ret/security_inode_rename")
int BPF_PROG(mem_t1_irename_fmod, struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir,
             struct dentry *new_dentry)
{
    int rc = mem_name_op(old_dentry, true);
    return rc ? rc : mem_name_op(new_dentry, true);
}

/* ── Mounts (M7, 3.4.1) ──────────────────────────────────────────────── */

/*
 * Directories a governed tree creates: the only mount points it may use
 * (below /tmp). The mkdir marks its dentry (vfs_mkdir's signature changed in
 * 5.12, 6.3 and 6.15, so it is not traced); when that dentry gets its inode
 * in the same call, the created directory's object is recorded with the tree
 * (audit MF-10: a refused or failed mkdir records nothing, and a directory
 * created later by someone else is another object).
 */
SEC("fentry/security_inode_mkdir")
int BPF_PROG(mem_inode_mkdir, struct inode *dir, struct dentry *dentry)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    __u64 tree = governed_tree(cur);
    if (!tree)
        return 0;
    __u32 tid = BPF_CORE_READ(cur, pid);
    struct mkdir_mark m = {};
    m.dentry = (__u64)dentry;
    m.tree_id = tree;
    m.ts_ns = bpf_ktime_get_ns();
    bpf_map_update_elem(&mkdir_mark, &tid, &m, BPF_ANY);
    return 0;
}

SEC("fentry/security_d_instantiate")
int BPF_PROG(mem_d_instantiate, struct dentry *dentry, struct inode *inode)
{
    if (!inode)
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    __u32 tid = BPF_CORE_READ(cur, pid);
    struct mkdir_mark *m = bpf_map_lookup_elem(&mkdir_mark, &tid);
    if (!m || m->dentry != (__u64)dentry)
        return 0;
    __u64 tree = m->tree_id;
    bool fresh = bpf_ktime_get_ns() - m->ts_ns < MKDIR_MARK_NS;
    bpf_map_delete_elem(&mkdir_mark, &tid);
    if (!fresh || (BPF_CORE_READ(inode, i_mode) & S_IFMT_MASK) != 0040000)
        return 0;
    struct obj_key k = {};
    if (!obj_key_of(inode, &k, NULL))
        return 0;
    bpf_map_update_elem(&tree_dirs, &k, &tree, BPF_ANY);
    return 0;
}

/* `d` is a directory the tree created, below /tmp. */
static __always_inline bool own_tmp_dir(struct dentry *d, struct proc_trust *p)
{
    struct mem_cfg *mc = mcfg();
    if (!mc || !mc->tmp_set || !d)
        return false;
    struct inode *di = BPF_CORE_READ(d, d_inode);
    struct obj_key k = {};
    if (!di || !obj_key_of(di, &k, NULL))
        return false;
    __u64 *owner = bpf_map_lookup_elem(&tree_dirs, &k);
    if (!owner || !p->tree_id || *owner != p->tree_id)
        return false;
    struct dentry *c = d;
    for (int i = 0; i < TMP_MAX_DEPTH; i++) {
        struct dentry *up = BPF_CORE_READ(c, d_parent);
        if (!up || up == c)
            return false;
        if (dentry_is_obj(up, &mc->tmp))
            return true;
        c = up;
    }
    return false;
}

static __always_inline int mem_mount(const struct path *target)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    struct proc_trust *p = t1_governed(cur);
    if (!p)
        return 0;
    if (target && own_tmp_dir(BPF_CORE_READ(target, dentry), p))
        return 0;
    return mem_refuse(cur, p, RR_A3, 0, 0x700);
}

SEC("lsm/sb_mount")
int BPF_PROG(mem_t1_sbmount_lsm, const char *dev_name, const struct path *path)
{
    return mem_mount(path);
}

SEC("fmod_ret/security_sb_mount")
int BPF_PROG(mem_t1_sbmount_fmod, const char *dev_name, const struct path *path)
{
    return mem_mount(path);
}

SEC("lsm/move_mount")
int BPF_PROG(mem_t1_movemount_lsm, const struct path *from_path, const struct path *to_path)
{
    return mem_mount(to_path);
}

SEC("fmod_ret/security_move_mount")
int BPF_PROG(mem_t1_movemount_fmod, const struct path *from_path, const struct path *to_path)
{
    return mem_mount(to_path);
}

/* ── H-1: executable mappings (2.4, L1-5), L1-7 memory events ─────────── */

static __always_inline bool is_own_exe(struct task_struct *cur, struct file *file)
{
    struct file *exe = BPF_CORE_READ(cur, mm, exe_file);
    if (!exe)
        return false;
    return BPF_CORE_READ(exe, f_inode) == BPF_CORE_READ(file, f_inode);
}

/* The dynamic loader run as a program (`ld-linux*.so ./x`, `ld.so`, `ld-musl*`; L1-4). */
static __always_inline bool exe_is_loader(struct task_struct *cur)
{
    char n[8] = {};
    const unsigned char *s = BPF_CORE_READ(cur, mm, exe_file, f_path.dentry, d_name.name);
    if (bpf_probe_read_kernel_str(n, sizeof(n), s) < 0)
        return false;
    return n[0] == 'l' && n[1] == 'd' && (n[2] == '-' || (n[2] == '.' && n[3] == 's' && n[4] == 'o'));
}

/*
 * A file mapping that is untrusted code for a non-governed process: not its
 * own image (TR-3 decides that), not memory-only (a JIT or libffi double
 * mapping of its own memfd is L1-7, not H-1), and not a trusted identity.
 */
static __always_inline bool untrusted_code_file(struct task_struct *cur, struct file *file)
{
    if (!file || is_own_exe(cur, file) || mem_file_memonly(file))
        return false;
    return !file_trusted(file, task_uid(cur));
}

/* MCFG_SCOPE_NO_MAP_HIJACK, honoured only inside a test scope. */
static __always_inline bool scope_no_map_hijack(void)
{
    struct mem_cfg *mc = mcfg();
    struct taint_cfg *c = cfg();
    return mc && (mc->flags & MCFG_SCOPE_NO_MAP_HIJACK) && c && c->scope_cgroup;
}

/* Tier 1: H-1 refused instead of flagged for credential processes, or for everyone with the option (X-6). */
static __always_inline int mem_map_refusal(struct file *file, unsigned long prot)
{
    if (!(prot & PROT_EXEC) || !file)
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur) || scope_no_map_hijack())
        return 0;
    struct proc_trust *p = trust_of_group(cur);
    if (p && governed(p->flags))
        return 0; /* the program's own code (N1) */
    struct mem_cfg *mc = mcfg();
    bool option = mc && (mc->flags & MCFG_REFUSE_UNTRUSTED_MAP);
    if (!option && !(protected_bits(cur) & PP_CREDPROC))
        return 0;
    if (!untrusted_code_file(cur, file))
        return 0;
    return mem_refuse(cur, p, RR_A4, 0, (__u32)prot);
}

SEC("lsm/mmap_file")
int BPF_PROG(mem_t1_mmap_lsm, struct file *file, unsigned long reqprot, unsigned long prot, unsigned long flags)
{
    return mem_map_refusal(file, prot);
}

SEC("fmod_ret/security_mmap_file")
int BPF_PROG(mem_t1_mmap_fmod, struct file *file, unsigned long prot, unsigned long flags)
{
    return mem_map_refusal(file, prot);
}

static __always_inline int mem_mprotect_refusal(struct vm_area_struct *vma, unsigned long prot)
{
    if (!(prot & PROT_EXEC))
        return 0;
    if (BPF_CORE_READ(vma, vm_flags) & VM_EXEC)
        return 0;
    return mem_map_refusal(BPF_CORE_READ(vma, vm_file), prot);
}

SEC("lsm/file_mprotect")
int BPF_PROG(mem_t1_mprotect_lsm, struct vm_area_struct *vma, unsigned long reqprot, unsigned long prot)
{
    return mem_mprotect_refusal(vma, prot);
}

SEC("fmod_ret/security_file_mprotect")
int BPF_PROG(mem_t1_mprotect_fmod, struct vm_area_struct *vma, unsigned long reqprot, unsigned long prot)
{
    return mem_mprotect_refusal(vma, prot);
}

/*
 * The loader run as a program mapping a memory-only object executable:
 * `ld-linux.so /proc/self/fd/N` on a memfd runs that payload (design 2.1.3).
 * The process becomes untrusted (audit MF-6).
 */
static __always_inline void map_exec_memonly(struct task_struct *cur, struct file *file)
{
    if (!file || is_own_exe(cur, file) || !exe_is_loader(cur))
        return;
    mark_hijacked(cur, HJ_MAP, NULL, PT_UNTRUSTED);
}

/* H-1 for a non-governed process; the loader run as a program takes the operand's identity (L1-4). */
static __always_inline void map_exec_file(struct task_struct *cur, struct file *file)
{
    if (scope_no_map_hijack() || !untrusted_code_file(cur, file))
        return;
    struct obj_key k = {};
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (inode)
        obj_key_of(inode, &k, NULL);
    mark_hijacked(cur, HJ_MAP, &k, exe_is_loader(cur) ? PT_UNTRUSTED : PT_HIJACKED);
}

/* An anonymous (or memory-only) region gaining PROT_EXEC: a scan trigger for governed processes (L1-7). */
static __always_inline void anon_exec(struct task_struct *cur, struct proc_trust *p, bool gov, __u32 kind,
                                      __u64 start, __u64 end, __u32 prot)
{
    if (gov)
        mem_emit(kind, cur, p, 0, 0, 0, start, end, prot, NULL);
    else
        mcnt_add(MCNT_NONGOV_WX, 1);
}

SEC("fexit/security_mmap_file")
int BPF_PROG(mem_mmap_exit, struct file *file, unsigned long prot, unsigned long flags, int ret)
{
    if (ret || !(prot & PROT_EXEC))
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct proc_trust *p = trust_of_group(cur);
    bool gov = p && governed(p->flags);
    if (!file || mem_file_memonly(file)) {
        if (file && !gov)
            map_exec_memonly(cur, file);
        if (prot & PROT_WRITE)
            anon_exec(cur, p, gov, MEV_RWX, 0, 0, (__u32)prot);
        return 0;
    }
    if (!gov)
        map_exec_file(cur, file);
    return 0;
}

SEC("fexit/security_file_mprotect")
int BPF_PROG(mem_mprotect_exit, struct vm_area_struct *vma, unsigned long reqprot, unsigned long prot, int ret)
{
    if (ret || !(prot & PROT_EXEC))
        return 0;
    unsigned long vm_flags = BPF_CORE_READ(vma, vm_flags);
    if (vm_flags & VM_EXEC)
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct proc_trust *p = trust_of_group(cur);
    bool gov = p && governed(p->flags);
    struct file *file = BPF_CORE_READ(vma, vm_file);
    if (!file || mem_file_memonly(file)) {
        if (file && !gov)
            map_exec_memonly(cur, file);
        __u32 kind = (prot & PROT_WRITE) ? MEV_RWX : MEV_WX;
        anon_exec(cur, p, gov, kind, BPF_CORE_READ(vma, vm_start), BPF_CORE_READ(vma, vm_end), (__u32)prot);
        return 0;
    }
    if (!gov)
        map_exec_file(cur, file);
    return 0;
}

/* ── TR-7 G2: marking writers of mapped trusted objects, tier 1 ──────── */

/* /dev/uinput: a governed process creating input devices types into every window (Lead addition, A1). */
static __always_inline bool is_uinput(struct inode *inode)
{
    if ((BPF_CORE_READ(inode, i_mode) & S_IFMT_MASK) != S_IFCHR_VAL)
        return false;
    return (__u32)BPF_CORE_READ(inode, i_rdev) == UINPUT_RDEV;
}

static __always_inline int mem_marking_write(struct file *file)
{
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode)
        return 0;
    if (is_uinput(inode)) {
        struct task_struct *ucur = bpf_get_current_task_btf();
        struct proc_trust *up = t1_governed(ucur);
        if (up)
            return mem_refuse(ucur, up, RR_A1, 0, 0xe00);
    }
    if (!open_writes(file))
        return 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return 0;
    struct proc_trust *p = trust_of_group(cur);
    if (p && governed(p->flags))
        return 0; /* governed writers: B0-L2's refusal (G2) */
    if (!mem_t1_keeps_trust(cur, p, false, inode))
        return 0;
    return mem_refuse(cur, p, RR_TRUSTED, 0, 0x800);
}

SEC("lsm/file_open")
int BPF_PROG(mem_t1_fopen_lsm, struct file *file)
{
    return mem_marking_write(file);
}

SEC("fmod_ret/security_file_open")
int BPF_PROG(mem_t1_fopen_fmod, struct file *file)
{
    return mem_marking_write(file);
}

/*
 * A writer stopped for the tier 2 sweep that someone resumed early (a tree
 * member's SIGCONT; tier 2 refuses nothing) and writes before the sweep: it
 * is killed, as in absent mode, before the data moves (audit S-2). Writes
 * queued through io_uring before the stop are a stated residual (D-MAP).
 */
static __always_inline void sweep_writer_kill(void)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!active_for(cur))
        return;
    struct proc_trust *p = trust_of_group(cur);
    if (!p || !(p->flags & PT_STOP_MAPSWEEP))
        return;
    mcnt_add(MCNT_SWEEP_KILLS, 1);
    if (bpf_send_signal(SIGKILL) != 0)
        mcnt_add(MCNT_SIGNAL_FAIL, 1);
}

SEC("fentry/security_file_permission")
int BPF_PROG(mem_sweep_write, struct file *file, int mask)
{
    if (mask & MAY_WRITE)
        sweep_writer_kill();
    return 0;
}

/* ── Iterator: processes mapping mem_sweep_obj executable (G2 tier 2 sweep) ── */

SEC("iter/task_vma")
int mem_sweep_vma(struct bpf_iter__task_vma *ctx)
{
    struct vm_area_struct *vma = ctx->vma;
    struct task_struct *task = ctx->task;
    if (!vma || !task)
        return 0;
    if (!(BPF_CORE_READ(vma, vm_flags) & VM_EXEC))
        return 0;
    struct file *f = BPF_CORE_READ(vma, vm_file);
    if (!f)
        return 0;
    struct inode *inode = BPF_CORE_READ(f, f_inode);
    struct obj_key k = {};
    if (!inode || !obj_key_of(inode, &k, NULL))
        return 0;
    __u32 zero = 0;
    struct obj_key *want = bpf_map_lookup_elem(&mem_sweep_obj, &zero);
    if (!want || !keys_eq(&k, want))
        return 0;
    struct task_struct *l = leader_of(task);
    if (!l)
        return 0;
    struct sweep_rec r = {};
    r.tgid = BPF_CORE_READ(l, pid);
    r.start_boottime = BPF_CORE_READ(l, start_boottime);
    bpf_seq_write(ctx->meta->seq, &r, sizeof(r));
    return 0;
}

#endif /* __PRXSD_MEMORY_BPF_C */
