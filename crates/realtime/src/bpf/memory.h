/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * prx-sd B0 layer 1 (memory, batch B0-L2M): the kernel/userspace ABI.
 *
 * Included by memory.bpf.c, which taint.bpf.c includes, so these programs
 * share the taint maps and helpers and land in the same skeleton. Every
 * struct here has a byte-exact mirror in `crates/realtime/src/memory.rs`
 * (sizes are checked by unit tests there). No implicit padding.
 *
 * Design reference: docs/plans/P000-B0-default-protection-design.md
 * (revision 6.1), sections 1.4, 1.7, 1.9, 1.12, 2.2 to 2.6.
 */

#ifndef __PRXSD_MEMORY_H
#define __PRXSD_MEMORY_H

/*
 * PT_EXEC_MEMONLY (taint.h, bit 14) is this layer's exec-window bit (L1-6).
 * The identity bits ID_SECPROC and ID_CREDPROC, the stop reason
 * PT_STOP_MAPSWEEP, the ring kinds EV_PENDING_HASH, EV_HIJACK and
 * EV_MAP_SWEEP and the control op CTL_PROC_PENDING are registered in taint.h
 * with every other lane's numbers (audit S-9).
 */
/* Both exec-window pending bits; cleared together wherever one is. */
#define PT_EXEC_PENDING_MASK (PT_EXEC_UNTRUSTED | PT_EXEC_MEMONLY)

/* EV_HIJACK aux: the trigger. */
#define HJ_MAP       1 /* H-1: executable mapping of an untrusted object */
#define HJ_ATTACH    2 /* H-2: foreign attach let through by a degraded row */
#define HJ_TRACEME   3 /* H-2: PTRACE_TRACEME towards a governed tracer of another tree */
#define HJ_SCAN      5 /* H-5: memory scan verdict (set by the service) */

/* protected_proc bits (2.3, A6; credential processes for H-1 refusal and audit). */
#define PP_SD       (1u << 0) /* sd's service and its workers */
#define PP_AGENT    (1u << 1) /* the per-user sd agent */
#define PP_SECPROC  (1u << 2) /* security-processes set */
#define PP_CREDPROC (1u << 3) /* credential-processes set */
#define PP_KERNEL   (1u << 4) /* set by the exec program from the identity (not by the service) */
/*
 * A browser in the credential-processes set: its untrusted mappings are
 * flagged with credential severity but not refused (Lead ruling 2026-12-11:
 * the CDM and codec plugins the browsers download themselves must load).
 */
#define PP_CREDAUDIT (1u << 5)

/* Socket classes (design 1.6 socket-objects, 1.12). */
#define SC_NONE           0
#define SC_BUS_SYSTEM     1
#define SC_BUS_SESSION    2
#define SC_CRED_AGENT     3
#define SC_PRIV_CONTROL   4
#define SC_ROOT_DAEMON    5
#define SC_ROOT_ALLOWED   6
#define SC_CMDSRV         7
/* Classes of runtime-directory and command-server directory entries. */
#define SC_SET_PERSIST    16 /* a persistence set directory in a runtime directory and everything below it */
#define SC_SET_ANCESTOR   17 /* an intermediate component of a set entry (M2) */
#define SC_CMDSRV_DIR     18 /* a command-server socket directory (F-6) */

/* sock_tag.flags */
#define STAG_OBJECT    (1u << 0) /* class from the bound object (R3-2) */
#define STAG_IDENTITY  (1u << 1) /* tagged at listen by the listener's identity */
#define STAG_WALK      (1u << 2) /* tagged by the start walk (F3) */

/* Anchors of sockname keys that are not objects. */
#define ANCHOR_RUNTIME  0xffffffffu /* a per-user runtime directory (N2) */
#define ANCHOR_ABSTRACT 0xfffffffeu /* an abstract socket name */

/* Seeds of the name hashes (FNV-1a 64 with distinct offset bases). */
#define NAME_SEED_EXACT  0xcbf29ce484222325ULL
#define NAME_SEED_PREFIX 0x84222325cbf29ce4ULL
#define NAME_MAX_HASHED  64 /* longer names never match (no entry is that long) */

#define SOCKNAME_PREFIX_LENS 8

/* The hashes of one name: exact, and the prefix hash at each configured length. */
struct name_hashes {
    __u64 exact;
    __u64 prefix[SOCKNAME_PREFIX_LENS];
};

/*
 * The name hashes of one class lookup, in the per-CPU `mem_scratch` value
 * rather than on the stack: hash_name sets each prefix slot on a branch the
 * verifier cannot decide, and on the stack every combination of set and
 * unset slots was a state of its own at each of the NAME_MAX_HASHED bytes,
 * past the instruction limit; the verifier does not track a map value's
 * contents.
 */
struct mem_scratch {
    struct name_hashes name;
    struct name_hashes parent;
};

/* Bulk (memory) ring kinds (2.6). */
#define MEV_WX        1 /* anonymous region that was writable gained PROT_EXEC (L1-7) */
#define MEV_RWX       2 /* anonymous mapping with PROT_WRITE and PROT_EXEC (L1-7) */
#define MEV_MEMEXEC   3 /* memory-only exec (L1-6) */
#define MEV_HIJACK    4 /* H-1 or H-2: scan the image's anonymous executable regions */
#define MEV_REFUSED   5 /* a refusal of this layer (audit record); aux: RR_* */

/* Refusal rules (design 1.7 RefuseRule) in MEV_REFUSED.aux. */
#define RR_A1  1
#define RR_A3  3
#define RR_A4  4
#define RR_A5  5
#define RR_A6  6

/* mem_cfg.flags */
#define MCFG_REFUSE_UNTRUSTED_MAP (1u << 0) /* option of 2.4 / X-6: refuse every H-1 mapping in T1 */
/*
 * Test scope only (honoured only while taint_cfg.scope_cgroup is set): no
 * H-1 for file mappings. A test lane cannot trust the shared libraries of its
 * tools (a container's overlay root is not trust-eligible), so every trusted
 * tool would be hijacked by its own libc; the H-1 tests clear it.
 */
#define MCFG_SCOPE_NO_MAP_HIJACK (1u << 1)

/* Counter indices in `mem_counters`. */
#define MCNT_REFUSED        0 /* refusals by this layer */
#define MCNT_HIJACKED       1 /* processes marked PT_HIJACKED by this layer */
#define MCNT_NONGOV_WX      2 /* W->X and RWX by non-governed, non-hijacked processes (counted only) */
#define MCNT_BULK_DROPS     3 /* failed reservations on mem_ring */
#define MCNT_PENDING        4 /* memory-only execs set PT_PENDING_HASH */
#define MCNT_SWEEP_STOPS    5 /* tier 2 writers stopped for the mapping sweep */
#define MCNT_SWEEP_KILLS    6 /* writers killed because the sweep record could not be queued, or resumed and writing (S-2) */
#define MCNT_TAG_FULL       7 /* socket tags the address-keyed copy could not hold (fmod_ret path, MF-1) */
#define MCNT_FOWN_FULL      8 /* signal-owner changes refused because the record could not be kept (MF-3) */
#define MCNT_SIGNAL_FAIL    9 /* bpf_send_signal failures (S-6) */
#define MCNT_MAX           10

/* Value of protected_proc[tgid]. */
struct prot_proc {
    __u64 start_boottime; /* 0: any process with this tgid (set by the service with a pidfd check) */
    __u32 bits;           /* PP_* */
    __u32 pad;
};

/* Socket storage: the class and owner of a listening or bound Unix socket. */
struct sock_tag {
    __u64 tree_id;  /* tree of the listener at listen (0: not governed) */
    __u32 class;    /* SC_* */
    __u32 id_bits;  /* identity bits of the listener's trusted executable at listen */
    __u32 uid;      /* owner uid at listen or bind */
    __u32 flags;    /* STAG_* */
};

/*
 * Key of socket_names: (anchor, level, parent name, name).
 *   level 0: the socket's parent directory is `anchor`;
 *   level 1: the socket's grandparent is `anchor`, the parent's name hashes to parent_hash;
 *   anchor.fs == ANCHOR_RUNTIME: the anchor is a per-user runtime directory (N2);
 *   anchor.fs == ANCHOR_ABSTRACT: an abstract name, level 0.
 * Hashes are exact (NAME_SEED_EXACT over the whole name) or prefix
 * (NAME_SEED_PREFIX over the first L bytes, L one of the configured lengths).
 */
struct sockname_key {
    struct obj_key anchor;
    __u32 level;
    __u32 pad;
    __u64 parent_hash;
    __u64 name_hash;
};

/* The single entry of `mem_cfg`. */
struct mem_cfg {
    __u32 flags;                                    /* MCFG_* */
    __u32 n_name_lens;                              /* used entries of name_prefix_lens */
    __u32 name_prefix_lens[SOCKNAME_PREFIX_LENS];   /* prefix lengths of socket names */
    __u32 parent_prefix_lens[SOCKNAME_PREFIX_LENS]; /* prefix lengths of parent directory names */
    __u32 n_parent_lens;                            /* used entries of parent_prefix_lens */
    __u32 run_user_set;                             /* 1 when run_user holds the /run/user object */
    struct obj_key run_user;                        /* the /run/user directory (N2, R5-3) */
    __u32 tmp_set;                                  /* 1 when tmp holds the /tmp object */
    __u32 pad;
    struct obj_key tmp;                             /* /tmp: governed mounts only below it (M7) */
};

/* Bulk ring record (2.6, audit). */
struct mem_event {
    __u64 ts_ns;
    __u64 tree_id;
    __u64 start;    /* region start (MEV_WX, MEV_RWX: 0 when the address is not known yet) */
    __u64 end;      /* region end */
    __u32 kind;     /* MEV_* */
    __u32 tgid;
    __u32 tid;
    __u32 flags;    /* proc_trust flags */
    __u32 prot;     /* requested protection */
    __u32 aux;      /* MEV_REFUSED: RR_*; MEV_HIJACK: HJ_* */
    __u32 target;   /* MEV_REFUSED: target tgid (attach, signal), 0 otherwise */
    __u32 detail;   /* MEV_REFUSED: hook detail (ptrace mode, signal, bpf cmd, lockdown reason, ioctl) */
    struct obj_key obj;
};

/* Value of key_tree[key address]: the tree that created a kernel key (S15). */
struct key_owner {
    __u64 tree_id;
};

/*
 * Value of mkdir_mark[tid]: the dentry a governed mkdir is about to
 * instantiate (MF-10). tree_dirs is keyed by the created directory's object,
 * written when that dentry gets its inode in the same call.
 */
struct mkdir_mark {
    __u64 dentry;
    __u64 tree_id;
    __u64 ts_ns;
};

/* Value of sweep_pending[tgid]: a writer stopped for the tier 2 sweep and the object it opened. */
struct sweep_pending {
    __u64 start_boottime;
    struct obj_key obj;
};

/* One record per process with an executable mapping of mem_sweep_obj, written by iter/task_vma. */
struct sweep_rec {
    __u32 tgid;
    __u32 pad;
    __u64 start_boottime;
};

#endif /* __PRXSD_MEMORY_H */
