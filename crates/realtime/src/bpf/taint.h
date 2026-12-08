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

/* governed(p) (design 1.4, revision 3) */
#define PT_GOVERNED_MASK (PT_UNTRUSTED | PT_HIJACKED | PT_INTERP | PT_NETPIPE | PT_PENDING_HASH | PT_INTERP_PENDING)

/* Flags TR-1 does not copy into a child (design 1.5 TR-1). */
#define PT_FORK_NOCOPY (PT_NETIO | PT_NETREAD | PT_INTERP_PENDING | PT_OPERAND_BOUND | PT_EXEC_UNTRUSTED | PT_PKGFILE)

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

/* ── Counter indices in the `counters` array ──────────────────────────── */

#define CNT_FB_USED          0 /* entries in the fallback proc_trust hash */
#define CNT_ORPHANS          1 /* live entries in `orphan` */
#define CNT_CRIT_DROPS       2 /* failed reservations on the critical ring */
#define CNT_FAIL_CLOSED      3 /* entries that could not be created (M15) */
#define CNT_FORK_REFUSED     4 /* T1 forks refused for a missing entry */
#define CNT_MAX              8

/* ── Critical ring event kinds ────────────────────────────────────────── */

#define EV_TREE_NEW      1 /* a process became governed without a governed parent */
#define EV_TREE_END      2 /* the last member of a tree exited */
#define EV_GOV_WRITTEN   3 /* governed write, truncate, rename-over or link (TR-7) */
#define EV_PLACE_NOW     4 /* a pending-only tree gained another governed flag (S3-1) */
#define EV_FAIL_CLOSED   5 /* a child whose entry could not be created (M15) */
#define EV_TREE_RELEASED 6 /* reserved for B0-L2E: a pending tree bound a trusted operand */
#define EV_BPRM_LEVEL    7 /* test trace: one binfmt level seen by security_bprm_check */

/* ── Structures ───────────────────────────────────────────────────────── */

/*
 * Object key (design 1.2). The design's Rust order is fs, subvol, ino, gen;
 * the kernel layout puts the two u32 fields first so the 24 bytes carry no
 * padding. Userspace converts field by field.
 */
struct obj_key {
    __u32 fs;
    __u32 gen;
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

struct open_intent_key {
    __u32 tgid;
    __u32 pad;
    struct obj_key obj;
};

struct taint_cfg {
    __u32 tier;       /* TIER_* */
    __u32 flags;      /* CFG_* */
    __u32 sd_tgid;    /* the service's tgid */
    __u32 calib_tgid; /* the task whose descriptors key_calib reports */
    __u64 boot_id;    /* hash of /proc/sys/kernel/random/boot_id */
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
    __u32 pad;
};

#endif /* __PRXSD_TAINT_H */
