/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
/*
 * prx-sd B0 origin capture (batch B0-L6, design 3.9): the records the taint
 * object puts on `origin_ring` for the creation journal. The Rust mirror is
 * `src/origin_capture.rs`; its tests pin these sizes and offsets.
 */
#ifndef __PRXSD_ORIGIN_H
#define __PRXSD_ORIGIN_H

/* Origin roles in the identity word (taint.h ID_*, prx-sd-trust provenance::bits). */
#define ID_ORIGIN_ROLES (ID_BROWSER | ID_MAIL | ID_ARCHIVER | ID_TOOLCHAIN)

#define ORIGIN_CREATED     1 /* a regular file created (FMODE_CREATED) */
#define ORIGIN_XATTR_SET   2 /* user.xdg.origin.url set */
#define ORIGIN_XATTR_REMOVED 3 /* user.xdg.origin.url removed */

#define ORIGIN_VAL_MAX 512 /* value bytes carried (511 read) */

/* The process behind a record. */
struct origin_actor {
    __u64 tree_id;        /* 0 when not governed */
    __u64 start_boottime; /* of the thread-group leader */
    __u32 tgid;
    __u32 flags;          /* PT_* */
    __u32 id_word;        /* entry_proc.id_bits */
    __u32 exe_ok;         /* 1 when exe and exe_ctime_ns, exe_size are set */
    struct obj_key exe;   /* its executable */
    __s64 exe_ctime_ns;
    __u64 exe_size;
};

/* A record of origin_ring. */
struct origin_event {
    __u64 ts_ns;
    __u32 kind;           /* ORIGIN_* */
    __u32 val_len;        /* bytes of val (ORIGIN_XATTR_SET) */
    struct obj_key obj;   /* the object created or changed */
    struct origin_actor actor;
    char val[ORIGIN_VAL_MAX];
};

/* Indices of origin_counters */
#define OC_RING_FULL  0 /* records dropped: the ring was full */
#define OC_NO_KEY     1 /* objects without a key (not recorded) */
#define OC_MAX        4

#endif /* __PRXSD_ORIGIN_H */
