/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * prx-sd B0 in-kernel taint: the kernel/userspace ABI.
 *
 * Every struct here has a byte-exact mirror in `crates/realtime/src/taint.rs`
 * (sizes are checked by unit tests there). No implicit padding: every struct
 * is laid out so that the compiler adds none, because map keys are compared
 * byte by byte.
 *
 * Design reference: docs/plans/P000-B0-default-protection-design.md
 * (revision 6), sections 1.2 (object key), 1.4 (process trust state),
 * 1.5 (taint rules), 1.8 (tiers), 1.10 (per-tree cgroups), 1.11 (pinning).
 */

#ifndef __PRXSD_TAINT_H
#define __PRXSD_TAINT_H

/* ── Process trust flags (design 1.4) ─────────────────────────────────── */

#define PT_UNTRUSTED       (1u << 0)
#define PT_HIJACKED        (1u << 1)
#define PT_INTERP          (1u << 2)
#define PT_NETPIPE         (1u << 3)
#define PT_PENDING_HASH    (1u << 4)
#define PT_NETIO           (1u << 5)
#define PT_ROOTCRED        (1u << 6)
#define PT_NETDATA         (1u << 7)
#define PT_INTERP_PENDING  (1u << 8)
#define PT_EXEC_UNTRUSTED  (1u << 9)
#define PT_SD_STOPPED      (1u << 10)
#define PT_PKGFILE         (1u << 11)
#define PT_OPERAND_BOUND   (1u << 12)
#define PT_NETREAD         (1u << 13)
/*
 * Internal pending bit, not a design flag (B0-L2M, L1-6): an exec level was
 * untrusted only because its file is memory-only (memfd, deleted file). Set
 * at security_bprm_check like PT_EXEC_UNTRUSTED and applied and cleared at
 * sched_process_exec: a process that was not governed gets PT_PENDING_HASH,
 * a governed one PT_UNTRUSTED. Never copied at fork.
 */
#define PT_EXEC_MEMONLY    (1u << 14)
/*
 * Internal, not a design flag: the process is counted in tree_members.
 * Set and cleared with atomic operations so only one exiting thread
 * decrements the count (audit S1). Never copied at fork.
 */
#define PT_COUNTED         (1u << 31)
/*
 * Internal, not design flags: why PT_SD_STOPPED is set (audit round 2,
 * G-R2-3). Each stopper sets its own reason bit with PT_SD_STOPPED and
 * clears only its own reason (CTL_PROC_UNSTOP); PT_SD_STOPPED is cleared,
 * and the process resumed, only when no reason is left. PT_STOP_GOVLOST is
 * the lost-GOV_WRITTEN fail-safe (1.10, audit M10). Bits 24 to 29 are
 * reserved for further reasons (B0-L2S absent mode takes one of them).
 */
#define PT_STOP_GOVLOST    (1u << 30)
/* Registered reasons of other units: B0-L2S absent mode (selfprot.h) and the B0-L2M sweep. */
/* PT_STOP_ABSENT (1u << 24) is defined in selfprot.h. */
#define PT_STOP_MAPSWEEP   (1u << 29) /* tier 2 mapped-trusted-object sweep (B0-L2M, revision 6.1 G2) */
#define PT_STOP_CMDPAT     (1u << 25) /* a listed command held at exec until its argv is decided (3.3) */
#define PT_STOP_REASONS    (0x7fu << 24)

/* governed(p) (design 1.4, revision 3) */
#define PT_GOVERNED_MASK (PT_UNTRUSTED | PT_HIJACKED | PT_INTERP | PT_NETPIPE | PT_PENDING_HASH | PT_INTERP_PENDING)

/* Flags TR-1 does not copy into a child (design 1.5 TR-1). */
#define PT_FORK_NOCOPY                                                                                   \
    (PT_NETIO | PT_NETREAD | PT_INTERP_PENDING | PT_OPERAND_BOUND | PT_EXEC_UNTRUSTED | PT_PKGFILE | PT_COUNTED | \
     PT_SD_STOPPED | PT_STOP_REASONS | PT_EXEC_MEMONLY)

/* ── Tree state flags (design 1.4) ────────────────────────────────────── */

#define TS_DOC_READ          (1u << 0)
#define TS_NET_CONNECTED     (1u << 1)
#define TS_FROZEN            (1u << 2)
#define TS_DOC_SEND_ALLOWED  (1u << 3)
#define TS_STOPPING          (1u << 4)

/* ── Identity bits carried by a trusted identity (design 1.1) ─────────── */

#define ID_INTERP     (1u << 0)
#define ID_PKGMGR     (1u << 1)
#define ID_SHELL      (1u << 2)
#define ID_CMDSRV     (1u << 3)
#define ID_FWD        (1u << 4)
#define ID_CMDPAT     (1u << 5)
#define ID_NETFETCH   (1u << 6)
#define ID_PKGHELPER  (1u << 7) /* manager-family helper identity (TR-11) */
#define ID_SECPROC    (1u << 8)  /* security-processes set (B0-L2M, 2.3) */
#define ID_CREDPROC   (1u << 9)  /* credential-processes set (B0-L2M, 2.3) */
#define ID_BROWSER    (1u << 10) /* browsers origin set (B0-L6, 3.9) */
#define ID_MAIL       (1u << 11) /* mail-clients origin set (B0-L6, 3.9) */
#define ID_ARCHIVER   (1u << 12) /* archive-tools origin set (B0-L6, 3.9) */
#define ID_TOOLCHAIN  (1u << 13) /* toolchains origin set (B0-L6, 3.9) */
#define ID_RESOLVER   (1u << 14) /* a local name resolver (B0-L7N, D-3) */
#define ID_LOCALADMIN (1u << 15) /* a privileged daemon with a loopback control listener (B0-L7N) */

/* ── Trust classes as stored in trusted_inode (design 1.1, 1.3) ───────── */

#define TC_UNTRUSTED         0 /* never stored */
#define TC_PLATFORM          1
#define TC_PACKAGE_VERIFIED  2
#define TC_PACKAGE_SCRIPT    3
#define TC_NOTARIZED         4
#define TC_SIGNED_ALLOWLIST  5
#define TC_LEARNED           6
#define TC_USER_ALLOWED      7

/* trusted_val.uid for a grant that applies to every uid */
#define TRUST_ANY_UID 0xffffffffu

/* ── Filesystem table flags (design 1.2) ──────────────────────────────── */

#define FS_HAS_GEN     (1u << 0)
#define FS_VERSIONED   (1u << 1)
/*
 * Content can change without a local write-open of the inode (overlayfs keyed
 * by the overlay inode, FUSE, network filesystems): nothing on it is trusted
 * (audit M9).
 */
#define FS_NOTRUST     (1u << 2)

/* ── Open intent bits (design 1.5, deviation 2) ───────────────────────── */

#define INTENT_READ   (1u << 0) /* FMODE_READ */
#define INTENT_WRITE  (1u << 1) /* FMODE_WRITE */
#define INTENT_TRUNC  (1u << 2) /* O_TRUNC in f_flags */

/* ── Tier values in taint_cfg.tier (design 1.8) ───────────────────────── */

#define TIER_OFF 0
#define TIER_2   1
#define TIER_1   2

/* taint_cfg.flags */
#define CFG_TRACE_BPRM (1u << 0) /* emit one EV_BPRM_LEVEL per binfmt level (KC-9 test) */

/* taint_cfg.storage_mode: which proc_trust map the pinned state lives in */
#define STORAGE_TASK 1
#define STORAGE_FB   2

/* ── Counter indices in the `counters` array ──────────────────────────── */

#define CNT_FB_USED          0 /* entries in the fallback proc_trust hash */
#define CNT_ORPHANS          1 /* live entries in `orphan` */
#define CNT_CRIT_DROPS       2 /* failed reservations on the critical ring */
#define CNT_FAIL_CLOSED      3 /* entries that could not be created (M15) */
#define CNT_FORK_REFUSED     4 /* T1 forks refused for a missing entry */
#define CNT_ORPHAN_OVERFLOW  5 /* orphan records that did not fit (audit S2) */
#define CNT_GOV_LOST         6 /* gov_written records parked in gov_lost (ring full) */
#define CNT_GOV_FAILSAFE     7 /* writes refused (T1) or writers stopped (T2) for a lost record */
#define CNT_MAX              8

/* ── Critical ring event kinds ────────────────────────────────────────── */

#define EV_TREE_NEW      1 /* a process became governed without a governed parent */
#define EV_TREE_END      2 /* the last member of a tree exited */
#define EV_GOV_WRITTEN   3 /* governed write, truncate, rename-over or link (TR-7) */
#define EV_PLACE_NOW     4 /* a pending-only tree gained another governed flag (S3-1) */
#define EV_FAIL_CLOSED   5 /* a child whose entry could not be created (M15) */
#define EV_TREE_RELEASED 6 /* reserved for B0-L2E: a pending tree bound a trusted operand */
#define EV_BPRM_LEVEL    7 /* test trace: one binfmt level seen by security_bprm_check */
/* B0-L2M (memory.h): */
#define EV_PENDING_HASH  8  /* a memory-only exec by a non-governed process (L1-6) */
#define EV_HIJACK        9  /* a trusted process became PT_HIJACKED (2.4); aux: HJ_* */
#define EV_MAP_SWEEP    10  /* tier 2: a writer of a mapped trusted object was stopped (G2) */
#define EV_CMDPAT       11  /* a governed process execed a listed command; held stopped for the service (3.3) */
/* B0-L2S (selfprot.h): EV_SP_ABSENT 64, EV_SP_ENTERED 65, EV_SP_REFUSED 66. */

/* ── Structures ───────────────────────────────────────────────────────── */

/*
 * Object key (design 1.2). The design's Rust order is fs, subvol, ino, gen;
 * the kernel layout puts the two u32 fields first so the 24 bytes carry no
 * padding. Userspace converts field by field. The generation field is named
 * `generation`, not `gen`: libbpf-cargo copies C field names into the Rust
 * skeleton unescaped, and `gen` is a reserved keyword in Rust 2024.
 */
struct obj_key {
    __u32 fs;
    __u32 generation;
    __u64 subvol;
    __u64 ino;
};

/* Value of trusted_inode[obj_key]: the identity and its bits (design 1.1, 1.2). */
struct trusted_val {
    __s64 ctime_ns;
    __u64 size;
    __u32 id_bits;  /* ID_* */
    __u32 uid;      /* TC_USER_ALLOWED: the granting uid, or TRUST_ANY_UID */
    __u32 class;    /* TC_* */
    __u32 pad;
    __u64 wgen;     /* write generation the indexer read before hashing (TR-7, revision 6.1 G1) */
};

/* Single entry of `wgen_state` (TR-7, revision 6.1 G1). */
struct wgen_state {
    __u64 counter; /* global monotonic write generation */
    __u64 floor;   /* trusted entries recorded below it read untrusted (table full) */
};

/* Design 1.4, verbatim. */
struct proc_trust {
    __u64 tree_id;
    __u32 flags;
    __u32 root_ident_slot;
    __u64 operand_chain[8];
    __u64 cwd_ino;
};

/* Fallback (no task storage for tracing programs): keyed by thread id. */
struct proc_trust_fb {
    struct proc_trust t;
    __u64 start_boottime;
};

/* Design 1.4, verbatim. */
struct tree_state {
    __u32 flags;
    __u32 destructive_30s;
    __u64 cgroup_id;
    __u32 uid;
    __u32 pad;
};

struct fs_entry {
    __u32 fs;
    __u32 flags; /* FS_* */
    __u32 magic; /* superblock magic of the filesystem type */
    __u32 pad;
};

/* A FUSE superblock a trusted AppImage runtime mounted (img_sb). */
struct img_sb_val {
    __u32 uid;         /* the runtime's uid: its processes trust the image's files */
    __u32 pad;
    struct obj_key rt; /* the runtime file, which holds the image */
    __u64 wgen;        /* its write generation at the mount */
};

struct open_intent_key {
    __u32 tgid;
    __u32 pad;
    struct obj_key obj;
};

struct taint_cfg {
    __u32 tier;         /* TIER_* */
    __u32 flags;        /* CFG_* */
    __u32 sd_tgid;      /* the service's tgid */
    __u32 calib_tgid;   /* the task whose descriptors key_calib reports */
    __u64 boot_id;      /* hash of /proc/sys/kernel/random/boot_id */
    __u64 scope_cgroup; /* 0: every task (production); else only tasks in this cgroup or below (tests, audit M1) */
    __u32 generation;   /* generation of the programs that act; others return at once (audit S4) */
    __u32 storage_mode; /* STORAGE_*: fixed by the first start, kept by every restart */
    __u32 fs_next;      /* next fs_index number; numbers are never reused (audit M8, G4) */
    __u32 scope_level;  /* informational: cgroup level of scope_cgroup */
};

/*
 * Key of gov_lost: one record per (object, writer tree), so a second tree
 * writing the same object never overwrites the first tree's record (audit
 * M10; round 2 should-fix).
 */
struct gov_lost_key {
    struct obj_key obj;
    __u64 tree_id;
};

/* Value of gov_lost: the first writer of the tree that the ring could not record. */
struct gov_lost_val {
    __u32 tgid;
    __u32 tid;
};

/*
 * A service request applied in the kernel (audit M2): flag changes on a
 * process entry or a tree state are atomic operations there, never a
 * userspace read-modify-write or element replacement.
 */
#define CTL_PROC_OR   1 /* OR bits into the process entry (created if needed); may start a tree */
#define CTL_PROC_AND  2 /* clear bits; governed bits and PT_COUNTED cannot be cleared */
#define CTL_TREE_OR   3 /* OR bits into tree_state; a missing state stays missing (M15) */
#define CTL_TREE_AND  4 /* clear bits in tree_state */
/*
 * Clear one stop reason (bits: a PT_STOP_* bit); PT_SD_STOPPED goes too when
 * no reason is left. result 1: the reason was set and the process is no
 * longer stopped by anyone, so the caller resumes it; 0: nothing to resume.
 */
#define CTL_PROC_UNSTOP 5
/* Resolve PT_PENDING_HASH (bits 1: trusted, 0: untrusted; B0-L2M, L1-6). */
#define CTL_PROC_PENDING 6

struct ctl_req {
    __u32 op;             /* CTL_* */
    __u32 tgid;           /* CTL_PROC_*: the process (its leader's id) */
    __u64 start_boottime; /* CTL_PROC_*: 0, or the leader's start time in ns (pid reuse check) */
    __u64 tree_id;        /* CTL_TREE_*: the tree */
    __u32 bits;
    __s32 result;         /* out: 0, -ESRCH, -ESTALE, -ENOENT, -ENOMEM, -EINVAL */
    __u32 out_flags;      /* out: flags after the change */
    __u32 done;           /* out: 1 when a program handled the request */
    __u64 out_tree;       /* out: CTL_PROC_*: tree id after the change */
};

struct taint_event {
    __u64 ts_ns;
    __u64 tree_id;
    __u32 kind;  /* EV_* */
    __u32 tgid;
    __u32 tid;
    __u32 uid;
    __u32 flags; /* proc_trust flags after the change */
    __u32 aux;   /* EV_BPRM_LEVEL: 1 when the level's file is untrusted */
    struct obj_key obj;
};

/* One record per process with an entry, written by the iter/task program. */
struct trust_rec {
    __u32 tgid;
    __u32 flags;
    __u64 tree_id;
    __u64 start_boottime;
    __u64 cgroup_id;
    __u32 uid;
    __u32 root_ident_slot;
};

/* One record per descriptor of calib_tgid, written by the iter/task_file program. */
struct calib_rec {
    __u32 fd;
    __u32 dev;      /* sb->s_dev, kernel encoding */
    __u32 magic;    /* sb->s_magic */
    __u32 mode;     /* i_mode */
    __s64 ctime_ns;
    __u64 size;
    struct obj_key key;
    __u32 has_key;  /* 0 when s_dev is not in fs_index */
    __u32 trusted;  /* 1 when the kernel trust lookup (file_trusted) answers trusted */
    __u32 writers;  /* i_writecount, clamped at 0 (B0-L1 WriteGenSource::writers_open) */
    __u32 fs_flags; /* FS_* of the superblock's fs_index entry, 0 without one */
    __u8 uuid[16];  /* sb->s_uuid (B0-L1 stable filesystem identity, G4) */
};

#endif /* __PRXSD_TAINT_H */
