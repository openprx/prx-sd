/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * prx-sd B0 tree stop (batch B0-L4): the kernel/userspace ABI of the stop
 * unit, mirrored in `crates/realtime/src/ebpf/stop.rs`.
 *
 * The stop unit shares `proc_trust`, `proc_trust_fb`, `tree_state` and
 * `taint_cfg` with the taint unit (taint.h, pinned by the taint loader); the
 * maps below are the stop unit's own.
 *
 * Design reference: docs/plans/P000-B0-default-protection-design.md
 * (revision 6.1), section 3.7 step 1 (M14) and claim KC-11 (1.8).
 */

#ifndef __PRXSD_STOP_H
#define __PRXSD_STOP_H

/* Indices of `stop_counters`: tier 1 refusals of members of a stopping tree. */
#define STOP_CNT_WRITE    0  /* write-open, write through a descriptor, truncate */
#define STOP_CNT_UNLINK   1
#define STOP_CNT_RENAME   2
#define STOP_CNT_CONNECT  3
#define STOP_CNT_FORK     4  /* task_alloc: fork, clone, thread creation */
#define STOP_CNT_SIGNAL   5  /* a signal to a process outside the tree */
#define STOP_CNT_SIGCONT  6  /* SIGCONT from a member, or to a member or a held command from anyone but the service */
#define STOP_CNT_PTRACE   7  /* ptrace attach or access check, PTRACE_TRACEME */
#define STOP_CNT_KC11     8  /* KC-11 trace: security_task_kill calls aimed at stop_trace's tgid */
#define STOP_CNT_SIGIO    9  /* SIGIO arming (F_SETOWN, F_SETSIG, O_ASYNC) or delivery out of the tree */
#define STOP_CNT_MMAP     10 /* a new writable shared file mapping (mmap or mprotect) */
#define STOP_CNT_MAX      11

#endif /* __PRXSD_STOP_H */
