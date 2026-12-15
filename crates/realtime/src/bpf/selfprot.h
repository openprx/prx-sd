/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * prx-sd B0 self-protection (batch B0-L2S): the kernel/userspace ABI of
 * `selfprot.bpf.c`, on top of `taint.h`.
 *
 * Every struct here has a byte-exact mirror in `crates/realtime/src/selfprot.rs`
 * (sizes are checked by unit tests there). No implicit padding.
 *
 * Design reference: docs/plans/P000-B0-default-protection-design.md
 * (revision 6.1), sections 1.8 (tiers), 1.9 (D-SVC, D-KCTL, D-ROOT),
 * 1.10 (service architecture) and 1.11 (self-protection and service absence).
 */

#ifndef __PRXSD_SELFPROT_H
#define __PRXSD_SELFPROT_H

#include "taint.h"

/*
 * Stop reason of absent mode (design 1.11): the first of the reason bits
 * that taint.h reserves (PT_STOP_REASONS, bits 24 to 29) for B0-L2S. Set with
 * PT_SD_STOPPED; cleared by the service with CTL_PROC_UNSTOP at restart.
 */
#define PT_STOP_ABSENT (1u << 24)

/* sd_state.absent: why absent mode is in force (0: present, subject to the heartbeat). */
#define ABSENT_NONE       0
#define ABSENT_EXIT       1 /* the last thread of the service exited (sched_process_exit, KC-15) */
#define ABSENT_DELIBERATE 2 /* the service wrote it before a deliberate exit */
#define ABSENT_STARTING   3 /* a service started and is not yet ready (marks not in place, C1) */
#define ABSENT_EXEC       4 /* the recorded service called execve (sched_process_exec, S-8) */

/*
 * A heartbeat older than this puts absent mode in force (design 1.11); so
 * does one more than this in the future (a forged or corrupted value, S-2).
 */
#define HEARTBEAT_STALE_NS 1000000000ULL

/*
 * Single entry of `sd_state`: heartbeat and service identity (design 1.11).
 * The whole struct is a frozen prefix (migration design, Part A): a later
 * layout only appends, and a successor service writes `heartbeat_ns`,
 * `start_boottime`, `tgid` and `absent` of an older layout.
 */
struct sd_state {
    __u64 heartbeat_ns;    /* CLOCK_MONOTONIC of the last heartbeat (suspend does not age it); 0: none */
    __u64 absent_since_ns; /* CLOCK_MONOTONIC when an exit or a deliberate stop set `absent`; 0: not set */
    __u64 start_boottime;  /* the service leader's start time (pid reuse check of the exit hook) */
    __u32 tgid;            /* the service's tgid; 0: no service recorded */
    __u32 absent;          /* ABSENT_* */
    __u64 absences;        /* times the exit hook put absent mode in force */
};

/* Single entry of `sp_cfg`. */
struct sp_cfg {
    __u32 sys_uid_max; /* highest system uid (SYS_UID_MAX); listeners created by these uids are root daemons (R3-6) */
    __u32 flags;       /* SPCF_* */
};

/* sp_cfg.flags */
#define SPCF_ENFORCE_SOCKETS (1u << 0) /* the governed-root socket allow list is resolved and in force */

/*
 * Key of `kctl_path` (design 1.6 `kernel-control`, M12): a pseudo-filesystem
 * object named by its path from the root of its filesystem, because proc and
 * sysfs inode numbers are not stable. `hash` folds the FNV-1a 64 hash of each
 * component from the leaf to the root through mix64; `depth` is the number of
 * components. depth 0 and hash 0 name every object of the filesystem type
 * (binfmt_misc).
 */
struct kctl_key {
    __u32 magic;
    __u32 depth;
    __u64 hash;
};

/* kcode_obj values (design 1.6 `kernel-code`, the system manager control objects of 1.11). */
#define KC_EXACT   (1u << 0) /* the object itself */
#define KC_SUBTREE (1u << 1) /* a directory: the object and everything below it */
#define KC_SYSMGR  (1u << 2) /* /run/initctl: refused to governed root only (Lead decision 3) */

/*
 * Key of `sock_allow` (R3-6): a path socket named by its directory's object
 * key and the FNV-1a 64 hash of its name, so a daemon that binds again keeps
 * its entry.
 */
struct sock_key {
    struct obj_key dir;
    __u64 name_hash;
};

/* scope_obj values (design 1.11, 3.6.3; written by the mirror service) */
#define SCOPE_UNMIRRORED 1

/* One record per thread-group leader, written by sp_recon_dump (conservative reconstruction, 1.11). */
struct recon_rec {
    __u32 tgid;
    __u32 ppid;           /* real_parent's tgid */
    __u64 start_boottime;
    __u64 tree_id;        /* existing entry's tree, 0 without */
    __u32 flags;          /* existing entry's flags, 0 without */
    __u32 has_entry;
    __u32 uid;
    __u32 kthread;        /* PF_KTHREAD */
    __u32 exe_has_key;    /* 0: no executable, or its superblock is not in fs_index */
    __u32 exe_writers;    /* i_writecount of the executable, clamped at 0 */
    struct obj_key exe;
    __s64 exe_ctime_ns;
    __u64 exe_size;
    __u32 exe_fs_flags;
    __u32 exe_reg;        /* the executable is a regular file */
    __u32 exe_nlink;      /* links of the executable: 0 when it was deleted or replaced (S-3) */
    __u32 exe_uid;        /* owner of the executable */
};

/* Value of `recon_plan[tgid]`: what sp_recon_apply writes into the process entry. */
struct recon_ent {
    __u64 start_boottime;
    __u64 tree_id;
    __u32 bits;   /* PT_* to OR in */
    __u32 root;   /* 1: the process starts its tree (EV_TREE_NEW with aux RECON_AUX) */
    __s32 result; /* out: 0 applied, 1 already governed, -ENOMEM no entry */
    __u32 done;   /* out */
};

/* aux of an EV_TREE_NEW raised by the reconstruction */
#define RECON_AUX 1

/*
 * protected_proc of memory.bpf.c, declared identically here so the pin is
 * shared (the bits are memory.h's PP_*).
 */
struct prot_proc {
    __u64 start_boottime; /* 0: any process with this tgid */
    __u32 bits;
    __u32 pad;
};
#ifndef PP_SD
#define PP_SD      (1u << 0)
#define PP_AGENT   (1u << 1)
#define PP_SECPROC (1u << 2)
#endif

/*
 * Critical ring kinds of this unit (design 1.10: absent-mode records go on the
 * critical ring). A range of its own, so other batches' kinds never collide.
 */
#define EV_SP_ABSENT   64 /* a governed operation while absent; aux: ABS_* */
#define EV_SP_ENTERED  65 /* the exit hook put absent mode in force */
#define EV_SP_REFUSED  66 /* a self-protection refusal (tier 1); aux: SPR_* */
#define EV_SET_REFUSED 67 /* an object-set refusal (tier 1, B0-L3); aux: rule | SOP_* << 8 | set bits << 16 */

/* aux of EV_SP_ABSENT */
#define ABS_CREATE         1 /* create on a versioned filesystem (allowed, recorded) */
#define ABS_STOP_WRITE     2 /* T2: write-open or O_TRUNC of a pre-existing file; stopped */
#define ABS_STOP_UNLINK    3 /* T2: unlink of a pre-existing object; stopped */
#define ABS_STOP_RENAME    4 /* T2: rename or rename-over of a pre-existing object; stopped */
#define ABS_KILL_SET       5 /* T2: access to a set object; killed */
#define ABS_KILL_DOC       6 /* T2: document read after a connect; killed */
#define ABS_KILL_RESUMED   7 /* a stopped process resumed by someone else wrote or mapped writable; killed */
#define ABS_REFUSE_WRITE   8 /* T1: write-open or O_TRUNC refused */
#define ABS_REFUSE_UNLINK  9 /* T1 */
#define ABS_REFUSE_RENAME 10 /* T1 */
#define ABS_REFUSE_SET    11 /* T1 */
#define ABS_REFUSE_DOC    12 /* T1 */
#define ABS_REFUSE_TRUNC  13 /* T1: truncate(2) or ftruncate(2) of a pre-existing file refused (S-1) */
#define ABS_STOP_TRUNC    14 /* T2: truncate of a pre-existing file; stopped (the data is gone: D-SVC) */
#define ABS_KILL_PARKED   15 /* a process stopped by absent mode was resumed by someone else: killed on its way back to user mode (S-1) */

/* aux of EV_SP_REFUSED */
#define SPR_BPF       1 /* bpf() */
#define SPR_BPFFS     2 /* an open, unlink or rename under the prx-sd node of bpffs */
#define SPR_MOUNT     3 /* mount, umount or move_mount over a kernel filesystem */
#define SPR_KCTL      4 /* kernel-control write */
#define SPR_KCODE     5 /* kernel-code write, create, rename, link or unlink */
#define SPR_CGROUP_V1 6 /* cgroup v1 control file write */
#define SPR_SOCKET    7 /* governed root connect or send to a root daemon not on the allow list */
#define SPR_SYSMGR    8 /* governed root write-open of /run/initctl */
#define SPR_MIRROR    9 /* unlink or rename of an object inside the mirror lag (3.6.3) */
#define SPR_CGROUP   10 /* write to a cgroup v2 file (MF-5) */
#define SPR_PROCFS   11 /* write to a per-process proc file of sd, the agent, a security process or PID 1 (MF-6) */
#define SPR_PIVOT    12 /* pivot_root, a mount move or move_mount (MF-2) */
#define SPR_REMOUNT  13 /* remount of a kernel filesystem (S-4) */

/* Counter indices of `sp_counters` */
#define SPC_ABSENT_STOPS     0
#define SPC_ABSENT_KILLS     1
#define SPC_ABSENT_REFUSALS  2
#define SPC_ABSENT_ENTERED   3
#define SPC_SELF_REFUSALS    4
#define SPC_CREATED_FULL     5 /* tree_created inserts that failed: such objects read as pre-existing */
#define SPC_LISTEN_FULL      6 /* listen_tree inserts that failed: such listeners are not the tree's own (refused) */
#define SPC_PARK_FULL        7 /* absent_parked inserts that failed: the stopped process is killed instead */
#define SPC_SET_REFUSALS     8 /* object-set refusals (B0-L3) */
#define SPC_MAX              12

/* ── Object sets (B0-L3, design 1.6 and 3.2 to 3.5) ─────────────────────── */

/* Set bits (prx-sd-trust objsets.rs SetMask) */
#define SM_CRED      (1u << 0)
#define SM_BACKUPS   (1u << 2)
#define SM_PERSIST   (1u << 3)
#define SM_SECTOOLS  (1u << 4)
#define SM_ANCHORS   (1u << 5)
#define SM_KCODE     (1u << 6)
#define SM_KCTL      (1u << 7)
#define SM_HOLDING   (1u << 11)
#define SM_INITCTL   (1u << 12)
#define SM_REPOMETA  (1u << 13)
#define SM_ANCHOR_UP (1u << 14)
#define SM_PKGDB     (1u << 15)
#define SM_RAWDEV    (1u << 16)
#define SM_BITS      ((1u << 24) - 1)

/* Name entry bits (setmap.rs NM_*) */
#define NM_PREFIX  (1u << 29)
#define NM_SUBTREE (1u << 30)
#define NM_NOT     (1u << 31)

/* protected_dir flags (setmap.rs PD_*) */
#define PD_ANCESTOR        (1u << 0)
#define PD_HOLDING         (1u << 1)
#define PD_SYNC_ROOT       (1u << 2)
#define PD_SET_DIR         (1u << 3)
#define PD_ANCHOR_ANCESTOR (1u << 4)

#define SETS_LENS  4  /* prefix or suffix lengths hashed (setmap.rs MAX_LENS) */
#define SETS_WALK  16 /* ancestors checked for subtree directories */

/* File operations of the set rules (aux of EV_SET_REFUSED) */
#define SOP_READ      0 /* open for reading */
#define SOP_WRITE     1 /* open for writing, O_TRUNC, truncate */
#define SOP_CREATE    2 /* create, mkdir, mknod, symlink */
#define SOP_LINK      3 /* the object a hard link names */
#define SOP_LINK_INTO 4 /* the new name of a hard link */
#define SOP_UNLINK    5
#define SOP_RMDIR     6
#define SOP_RENAME    7 /* the object renamed */
#define SOP_INTO      8 /* the name renamed into or over */
#define SOP_IOCTL     9 /* a snapshot destruction ioctl */

/* Value of protected_dir[obj_key] */
struct set_dir_val {
    __u32 subtree; /* set bits of the directory and everything below it */
    __u32 flags;   /* PD_* */
};

/* Key of set_names: a name `depth` components below the anchor directory. */
struct set_name_key {
    struct obj_key anchor;
    __u32 depth;
    __u32 pad;
    __u64 chain; /* chain hash of the components between the anchor and the name */
    __u64 name;  /* exact, prefix, suffix or wildcard hash of the name */
};

/* The single entry of sets_cfg. */
struct sets_cfg {
    __u32 loaded;                   /* 1 once the service loaded the sets */
    __u32 names;                    /* 1 when set_names holds entries */
    __u32 n_prefix;                 /* used entries of prefix_lens */
    __u32 n_suffix;                 /* used entries of suffix_lens */
    __u32 prefix_lens[SETS_LENS];
    __u32 suffix_lens[SETS_LENS];
};

/* The hashes of one name (sets.bpf.h sname_of). */
struct sname {
    __u64 exact;
    __u64 prefix[SETS_LENS];
    __u64 suffix[SETS_LENS];
    __u32 ok;
    __u32 pad;
};

#endif /* __PRXSD_SELFPROT_H */
