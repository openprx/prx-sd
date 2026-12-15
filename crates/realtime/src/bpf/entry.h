/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/*
 * prx-sd B0 entry-point taint (batch B0-L2E): the kernel/userspace ABI.
 *
 * Every struct here has a byte-exact mirror in
 * `crates/realtime/src/taint_entry.rs` (sizes checked by unit tests there),
 * and every bound and code below is mirrored by `prx_sd_trust::interp`.
 * No implicit padding: map keys are compared byte by byte.
 *
 * Design reference: docs/plans/P000-B0-default-protection-design.md
 * (revision 6.1), 1.1 (identity bits), 1.5 TR-4, TR-5, TR-5b, TR-11, TR-12,
 * 2.4 H-6.
 */

#ifndef __PRXSD_ENTRY_H
#define __PRXSD_ENTRY_H

/* ── The identity word (trusted_val.id_bits) ──────────────────────────── */

#define ID_BITS_MASK     0xffffu
#define ID_GRAMMAR_SHIFT 16 /* bits 16..23: interpreter grammar id, 0 none */
#define ID_TOOL_SHIFT    24 /* bits 24..31: implicit tool id, 0 none */

/* ── Bounds (prx_sd_trust::interp) ────────────────────────────────────── */

#define ARGV_MAX           1024
#define TOKENS_MAX         32
#define CLUSTER_MAX        8
#define NAME_HASH_MAX      64
#define LIT_MAX            256
#define CHAIN_MAX          8
#define IMPLICIT_NAMES_MAX 4
#define GRAMMARS_MAX       256

/* ── Option kinds (interp_opts values) ────────────────────────────────── */

#define OPT_VALUE   1
#define OPT_INLINE  2
#define OPT_STDIN   3
#define OPT_MODULE  4
#define OPT_OPERAND 5
#define OPT_SKIP    6
#define OPT_CODEVALUE 7 /* takes a value that is code (node -r, perl -M): the process is never released (MF-6c) */

/* ── Grammar flags (interp_grammar values) ────────────────────────────── */

#define GF_NONOPT_MASK    0x3u
#define GF_NONOPT_OPERAND 0u
#define GF_NONOPT_INLINE  1u
#define GF_NONOPT_SKIP    2u
#define GF_NONOPT_STOP    3u
#define GF_APPLET         (1u << 4)
#define GF_SHELL          (1u << 5)
#define GF_INTERP         (1u << 6)
#define GF_ATFILE         (1u << 7)  /* an argument starting with '@' names an argument file: undecided */
#define GF_JAVA_SOURCE    (1u << 8)  /* a first non-option ending in ".java" is the operand (source-file mode) */
#define GF_PRESENT        (1u << 31) /* set by the loader on every filled row */

/* implicit_tool flags */
#define IMPL_NEEDS_SUB (1u << 0)
#define IMPL_PRESENT   (1u << 31)

/* ── Parse outcomes ───────────────────────────────────────────────────── */

#define OUT_NONE      0
#define OUT_OPERAND   1
#define OUT_INLINE    2
#define OUT_STDIN     3
#define OUT_MODULE    4
#define OUT_STOP      5
#define OUT_TRUNCATED 6

/* ── entry_proc.eflags ────────────────────────────────────────────────── */

#define EP_FAMILY      (1u << 0)  /* manager family member (TR-11, M1): set at exec, kept across fork */
#define EP_PKGMGR      (1u << 1)  /* the executable or first-level #! script is a PKGMGR identity */
#define EP_INLINE      (1u << 2)  /* started with inline code (TR-5b) */
#define EP_CODE_STREAM (1u << 3)  /* code read from code_obj, its fd 0 at exec (TR-5) */
#define EP_BIND        (1u << 4)  /* an operand is recorded; every open is checked (TR-4 (b)) */
#define EP_LIT         (1u << 5)  /* the literal form can bind */
#define EP_LIT_ABS     (1u << 6)  /* the literal is absolute */
#define EP_CHAIN_ABS   (1u << 7)  /* the component chain is anchored at the root */
#define EP_IMPLICIT    (1u << 8)  /* implicit operand names in impl_names (TR-4 (f)) */
#define EP_SHEBANG     (1u << 9)  /* started through #! (TR-4 (a)) */
#define EP_CWD         (1u << 10) /* cwd holds the anchor object captured at exec */
#define EP_NORELEASE   (1u << 11) /* more code than the operand (a second operand, a code-loading option): never released */
#define EP_X_UNTRUSTED (1u << 16) /* exec window: a file of this exec's binfmt chain was untrusted */
#define EP_X_MASK      (0xffu << 16)

/* Kept across fork (the child runs the same image and the same descriptors). */
#define EP_FORK_COPY (EP_FAMILY | EP_PKGMGR | EP_INLINE | EP_CODE_STREAM | EP_SHEBANG)

/* ── Writer bits on pipes and Unix sockets (TR-5) ─────────────────────── */

#define W_NETDATA (1u << 0) /* a writer had PT_NETDATA */
#define W_GOV     (1u << 1) /* a writer was governed */
#define W_MARKING (1u << 2) /* a writer was a marking process */

/* ── Object marks (obj_mark values; T2 form, used in both tiers) ──────── */

#define OM_NET_DERIVED    (1u << 0) /* written by a marking process (TR-5) */
#define OM_PKGMGR_WRITTEN (1u << 1) /* created by a non-governed manager-family process (TR-11, TR-12) */
#define OM_PKGFILE_OK     (1u << 2) /* verified package file (set by the service) */

/* ── pkg_dirs values (TR-11 location rule; nearest listed ancestor wins) ─ */

#define PKGDIR_LISTED (1u << 0) /* always set: the walk stops here */
#define PKGDIR_EXEMPT (1u << 1) /* configuration, database and system paths: no TR-11 */
#define PKGDIR_CACHE  (1u << 2) /* cache and download paths: decided after the group B hold */
#define PKGDIR_MARK   (1u << 3) /* family creations here carry OM_PKGMGR_WRITTEN */

/* ── entry_counters indices ───────────────────────────────────────────── */

#define ECNT_PIPE_LOST     0 /* pipe writer records that did not fit (KC-16 fall-back engaged) */
#define ECNT_SOCK_LOST     1 /* Unix socket writer records that did not fit */
#define ECNT_OBJMARK_FULL  2 /* object marks that did not fit (read rule fall-back engaged) */
#define ECNT_EP_FAIL       3 /* entry_proc entries that could not be created */
#define ECNT_ARGV_FAULT    4 /* argument areas that could not be read (pending, unbindable) */
#define ECNT_BOUND_TRUSTED 5 /* operands bound to a trusted object */
#define ECNT_BOUND_UNTRUSTED 6
#define ECNT_RELEASED      7 /* pending trees released after a trusted binding */
#define ECNT_GRAMMAR_ABSENT 8 /* interpreters whose grammar row was not loaded (pending, governed) */
#define ECNT_MAX           9

/* ── Structures ───────────────────────────────────────────────────────── */

/* Key of interp_opts (grammar, option hash) and implicit_sub (tool, word hash). */
struct opt_key {
    __u32 id;
    __u32 pad;
    __u64 hash;
};

/* Value of implicit_tool[tool]. */
struct implicit_row {
    __u32 flags; /* IMPL_* */
    __u32 count;
    __u64 names[IMPLICIT_NAMES_MAX]; /* component hashes of the implicit files */
};

/* Per-process entry-point state, on the thread-group leader like proc_trust. */
struct entry_proc {
    __u32 id_bits;   /* effective identity word of the executable (applet-adjusted) */
    __u32 eflags;    /* EP_* */
    __u64 lit_hash;  /* TR-4 (b): hash of the literal operand */
    struct obj_key cwd; /* anchor of a relative operand and of implicit files */
    __u64 code_obj;  /* EP_CODE_STREAM: pipe_inode_info or sock of fd 0 at exec */
    __u64 sub_hash;  /* hash of the argument after the operand (implicit subcommand) */
    __u64 impl_names[IMPLICIT_NAMES_MAX];
    __u64 unused0;    /* was defer_bind: deferrals are per thread now (entry_defer, audit MF-12) */
    __u64 unused1;    /* was defer_pkg */
    __u32 chain_len;  /* components in proc_trust.operand_chain; 0: the dentry form cannot bind */
    __u32 x_levels;   /* exec window: binfmt levels seen */
    __u32 x_l1_bits;  /* exec window: identity word of the first-level file when trusted */
    __u32 pad;
};

struct entry_proc_fb {
    struct entry_proc e;
    __u64 start_boottime;
};

/* Deferred decisions of one thread's open (entry_defer, keyed by tid; audit MF-12). */
struct entry_defer {
    __u64 bind; /* struct file * whose binding waits for do_filp_open's return */
    __u64 pkg;  /* struct file * whose TR-11 decision waits for it */
};

/* h6_skip values: persistence directories whose code files H-6 leaves to A3 (audit MF-8). */
#define H6_SKIP_CHILDREN (1u << 0) /* direct children */
#define H6_SKIP_SUBTREE  (1u << 1) /* any depth (up to H6_SKIP_DEPTH) */
#define H6_SKIP_SELF     (1u << 2) /* the object itself (a listed file, a file an rc file sources) */
#define H6_SKIP_DEPTH    6

/* Per-CPU scratch of the exec parser. */
struct argv_tok {
    __u16 start;
    __u16 len;
    __u16 bstart;  /* offset of the basename within the token */
    __u16 eq;      /* 1 + offset of the first '=', 0 when none */
    __u64 hash;
    __u64 base;
    __u64 eqhash;  /* hash of the bytes before the first '=' (--opt=value, MF-6a) */
};

/*
 * The running state of the operand walk (opnd_step). It is kept in the map
 * value, which the verifier does not track, not on the stack: there its
 * counters were exact constants that changed with every byte, so no two
 * iterations of the callback were the same state and the verifier walked
 * every byte on every path (E2BIG at load).
 */
struct opnd_state {
    __u32 clen;
    __u32 count;
    __u32 usable;
    __u32 first;
    __u32 second;
    __u32 pad;
    __u64 lit;
    __u64 ch;
};

/*
 * The running state of the grammar parse (parse_step), in the map value for
 * the same reason as opnd_state: its token index and its flags (an option
 * expecting a value, "--" seen, an operand recorded) were exact constants on
 * the stack, and their combinations multiplied at every argument.
 */
struct parse_ctx {
    __u32 g;
    __u32 gfl;
    __u32 i;
    __u32 nt;
    __u32 expect;
    __u32 done;
    __u32 fin;
    __u32 outcome;
    __u32 op_start;
    __u32 op_len;
    __u32 have_op;
    __u32 norelease;
    __u64 sub_hash;
};

struct argv_scratch {
    char buf[2 * ARGV_MAX]; /* every index is masked with 2 * ARGV_MAX - 1 */
    struct argv_tok tok[TOKENS_MAX];
    __u64 comps[CHAIN_MAX]; /* operand components, first first */
    struct opnd_state op;
    struct parse_ctx pc;
};

/* Per-CPU scratch for a name read from the kernel. */
struct name_scratch {
    char buf[LIT_MAX * 2];
};

#endif /* __PRXSD_ENTRY_H */
