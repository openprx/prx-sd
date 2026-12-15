//! B0 entry-point taint (batch B0-L2E): the userspace side of `src/bpf/entry.h`.
//!
//! Also the tables the service loads into the kernel, and the pure rules the
//! kernel programs in `src/bpf/entry.bpf.h` apply (design
//! `P000-B0-default-protection-design.md`, revision 6.1: 1.5 TR-4, TR-5,
//! TR-5b, TR-11, TR-12 and 2.4 H-6).
//!
//! Every struct here is a byte-exact mirror of one in `entry.h`, in native
//! byte order. The bounds and codes mirror `prx_sd_trust::interp`, which
//! compiles the interpreter grammars; this crate does not depend on the trust
//! crate, so the service hands the compiled rows over as [`EntryTables`].
//! Nothing here touches the kernel; the map access is in
//! `crate::ebpf::loader` (Linux, feature `ebpf`).

use crate::taint::{
    ID_INTERP, ID_NETFETCH, ID_SHELL, ObjKey, PT_INTERP, PT_INTERP_PENDING, PT_NETDATA, PT_NETIO, PT_NETPIPE,
    PT_NETREAD, governed,
};

// ── The identity word (`trusted_val.id_bits`) ───────────────────────────────

/// Bits 0..15: the identity bits (`ID_*`).
pub const ID_BITS_MASK: u32 = 0xffff;
/// Bits 16..23: the interpreter grammar id, 0 for none.
pub const ID_GRAMMAR_SHIFT: u32 = 16;
/// Bits 24..31: the implicit-operand tool id, 0 for none.
pub const ID_TOOL_SHIFT: u32 = 24;

/// The identity word stored in `trusted_inode` for an identity.
pub const fn id_word(bits: u16, grammar: u8, tool: u8) -> u32 {
    (bits as u32) | ((grammar as u32) << ID_GRAMMAR_SHIFT) | ((tool as u32) << ID_TOOL_SHIFT)
}

/// The grammar id of an identity word.
pub const fn word_grammar(word: u32) -> u8 {
    ((word >> ID_GRAMMAR_SHIFT) & 0xff) as u8
}

/// The implicit tool id of an identity word.
pub const fn word_tool(word: u32) -> u8 {
    (word >> ID_TOOL_SHIFT) as u8
}

// ── Bounds and codes (mirrors of `prx_sd_trust::interp`) ────────────────────

/// Bytes of the argument area the kernel reads.
pub const ARGV_MAX: usize = 1024;
/// Arguments the kernel tokenises.
pub const TOKENS_MAX: usize = 32;
/// Letters of a short-option cluster the kernel scans.
pub const CLUSTER_MAX: usize = 8;
/// Bytes of a path component that are hashed.
pub const NAME_HASH_MAX: usize = 64;
/// Longest operand the literal form binds.
pub const LIT_MAX: usize = 256;
/// Most components of an operand's chain form.
pub const CHAIN_MAX: usize = 8;
/// Implicit file names per tool.
pub const IMPLICIT_NAMES_MAX: usize = 4;
/// Rows of `interp_grammar` and `implicit_tool` (ids are 1..=255).
pub const GRAMMARS_MAX: usize = 256;

/// `interp_grammar` flag set by the loader on every filled row.
pub const GF_PRESENT: u32 = 1 << 31;
/// `implicit_tool` flag: the files apply only after a listed subcommand.
pub const IMPL_NEEDS_SUB: u32 = 1 << 0;
/// `implicit_tool` flag set by the loader on every filled row.
pub const IMPL_PRESENT: u32 = 1 << 31;

// ── Writer bits on pipes and Unix sockets (TR-5) ────────────────────────────

/// A writer had `PT_NETDATA`.
pub const W_NETDATA: u32 = 1 << 0;
/// A writer was governed.
pub const W_GOV: u32 = 1 << 1;
/// A writer was a marking process.
pub const W_MARKING: u32 = 1 << 2;

// ── Object marks (`obj_mark` values) ────────────────────────────────────────

/// Written by a marking process (TR-5).
pub const OM_NET_DERIVED: u32 = 1 << 0;
/// Created by a non-governed manager-family process (TR-11, TR-12).
pub const OM_PKGMGR_WRITTEN: u32 = 1 << 1;
/// A verified package file (set by the indexer after verification).
pub const OM_PKGFILE_OK: u32 = 1 << 2;

// ── `pkg_dirs` values (TR-11 location rule) ─────────────────────────────────

/// Always set: the kernel's upward walk stops at the nearest listed directory.
pub const PKGDIR_LISTED: u32 = 1 << 0;
/// Configuration, database and system paths: TR-11 does not apply below.
pub const PKGDIR_EXEMPT: u32 = 1 << 1;
/// Cache and download paths: decided after the group B verification hold.
pub const PKGDIR_CACHE: u32 = 1 << 2;
/// Files the manager family creates here carry `OM_PKGMGR_WRITTEN`.
pub const PKGDIR_MARK: u32 = 1 << 3;

/// `entry_cfg` flag: the group B verification hold is live, so reads of
/// cache paths and family creations wait for it and are decided after it.
pub const ECFG_PKG_VERIFY: u32 = 1 << 0;

/// The managers' locations (TR-11, TR-12, design 1.5), by directory.
///
/// The kernel takes the nearest listed ancestor of an opened file, so a nested
/// entry overrides its parent (`/var/cache/apt/archives` under
/// `/var/cache/apt`). Directories absent on the host are skipped by the
/// loader.
pub const PKG_DIRS: &[(&str, u32)] = &[
    // Configuration, including the files every process reads through NSS
    // and the dynamic loader (generated, so never package-verified).
    ("/etc", PKGDIR_EXEMPT),
    // The managers' databases and state.
    ("/var/lib/dpkg", PKGDIR_EXEMPT),
    ("/var/lib/dpkg/info", PKGDIR_EXEMPT | PKGDIR_MARK),
    ("/var/lib/apt", PKGDIR_EXEMPT),
    ("/var/lib/rpm", PKGDIR_EXEMPT),
    ("/usr/lib/sysimage/rpm", PKGDIR_EXEMPT),
    ("/var/lib/dnf", PKGDIR_EXEMPT),
    ("/var/lib/yum", PKGDIR_EXEMPT),
    ("/var/lib/zypp", PKGDIR_EXEMPT),
    ("/var/lib/pacman", PKGDIR_EXEMPT),
    ("/lib/apk/db", PKGDIR_EXEMPT),
    ("/var/lib/PackageKit", PKGDIR_EXEMPT),
    ("/var/lib/snapd", PKGDIR_EXEMPT),
    ("/var/cache/apt", PKGDIR_EXEMPT),
    ("/var/cache/debconf", PKGDIR_EXEMPT),
    ("/var/cache/ldconfig", PKGDIR_EXEMPT),
    ("/usr/lib/locale", PKGDIR_EXEMPT),
    ("/var/log", PKGDIR_EXEMPT),
    ("/run", PKGDIR_EXEMPT),
    // Cache and download paths (verification before use, R3-5).
    ("/var/cache/apt/archives", PKGDIR_CACHE | PKGDIR_MARK),
    ("/var/cache/dnf", PKGDIR_CACHE | PKGDIR_MARK),
    ("/var/cache/yum", PKGDIR_CACHE | PKGDIR_MARK),
    ("/var/cache/zypp", PKGDIR_CACHE | PKGDIR_MARK),
    ("/var/cache/pacman/pkg", PKGDIR_CACHE | PKGDIR_MARK),
    ("/var/cache/apk", PKGDIR_CACHE | PKGDIR_MARK),
    ("/etc/apk/cache", PKGDIR_CACHE | PKGDIR_MARK),
    ("/var/lib/snapd/snaps", PKGDIR_CACHE | PKGDIR_MARK),
    ("/var/lib/flatpak/repo", PKGDIR_CACHE | PKGDIR_MARK),
    ("/var/cache/PackageKit", PKGDIR_CACHE | PKGDIR_MARK),
    // rpm writes its scriptlets and URL downloads to rpm-tmp files here.
    ("/var/tmp", PKGDIR_MARK),
    ("/tmp", PKGDIR_MARK),
];

// ── `entry_counters` indices ────────────────────────────────────────────────

/// Pipe writer records that did not fit (the KC-16 fall-back engaged).
pub const ECNT_PIPE_LOST: u32 = 0;
/// Unix socket writer records that did not fit.
pub const ECNT_SOCK_LOST: u32 = 1;
/// Object marks that did not fit (the read-rule fall-back engaged).
pub const ECNT_OBJMARK_FULL: u32 = 2;
/// `entry_proc` entries that could not be created.
pub const ECNT_EP_FAIL: u32 = 3;
/// Argument areas that could not be read.
pub const ECNT_ARGV_FAULT: u32 = 4;
/// Operands bound to a trusted object.
pub const ECNT_BOUND_TRUSTED: u32 = 5;
/// Operands bound to an untrusted object.
pub const ECNT_BOUND_UNTRUSTED: u32 = 6;
/// Pending trees released after a trusted binding.
pub const ECNT_RELEASED: u32 = 7;
/// Interpreters whose grammar row was not loaded (left pending and governed, audit MF-5).
pub const ECNT_GRAMMAR_ABSENT: u32 = 8;
/// Number of counters.
pub const ECNT_MAX: u32 = 9;

// ── `entry_proc.eflags` ─────────────────────────────────────────────────────

/// A member of the manager family (M1).
pub const EP_FAMILY: u32 = 1 << 0;
/// The executable or first-level `#!` script is a `PKGMGR` identity.
pub const EP_PKGMGR: u32 = 1 << 1;
/// Started with inline code (TR-5b).
pub const EP_INLINE: u32 = 1 << 2;
/// Code is read from `code_obj`, its fd 0 at exec.
pub const EP_CODE_STREAM: u32 = 1 << 3;
/// An operand is recorded.
pub const EP_BIND: u32 = 1 << 4;
/// The literal form can bind.
pub const EP_LIT: u32 = 1 << 5;
/// The literal is absolute.
pub const EP_LIT_ABS: u32 = 1 << 6;
/// The chain is anchored at the root.
pub const EP_CHAIN_ABS: u32 = 1 << 7;
/// Implicit operand names are recorded.
pub const EP_IMPLICIT: u32 = 1 << 8;
/// Started through `#!`.
pub const EP_SHEBANG: u32 = 1 << 9;
/// `cwd` holds the anchor captured at exec.
pub const EP_CWD: u32 = 1 << 10;
/// More code than the operand was named (a second operand, a code-loading
/// option): a trusted binding does not release the process (audit MF-6c).
pub const EP_NORELEASE: u32 = 1 << 11;

// ── `h6_skip` values (audit MF-8) ───────────────────────────────────────────

/// The directory's direct children are persistence files H-6 leaves to A3.
pub const H6_SKIP_CHILDREN: u32 = 1 << 0;
/// Every file below the directory (up to [`H6_SKIP_DEPTH`] levels).
pub const H6_SKIP_SUBTREE: u32 = 1 << 1;
/// The object itself (a listed file, a file an rc file sources).
pub const H6_SKIP_SELF: u32 = 1 << 2;
/// Levels the kernel walks up from an opened file.
pub const H6_SKIP_DEPTH: usize = 6;

// ── Structures ──────────────────────────────────────────────────────────────

/// `struct opt_key`: key of `interp_opts` and `implicit_sub`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct OptKey {
    /// Grammar or tool id.
    pub id: u32,
    /// FNV-1a 64 of the option or word.
    pub hash: u64,
}

impl OptKey {
    /// Size of `struct opt_key`.
    pub const KERNEL_SIZE: usize = 16;

    /// Encodes the key.
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut b = [0u8; Self::KERNEL_SIZE];
        put(&mut b, 0, &self.id.to_ne_bytes());
        put(&mut b, 8, &self.hash.to_ne_bytes());
        b
    }
}

/// `struct implicit_row`: the value of `implicit_tool[tool]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ImplicitRow {
    /// `IMPL_*` flags.
    pub flags: u32,
    /// Names in use.
    pub count: u32,
    /// Component hashes of the implicit file names.
    pub names: [u64; IMPLICIT_NAMES_MAX],
}

impl ImplicitRow {
    /// Size of `struct implicit_row`.
    pub const KERNEL_SIZE: usize = 40;

    /// Encodes the value.
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut b = [0u8; Self::KERNEL_SIZE];
        put(&mut b, 0, &self.flags.to_ne_bytes());
        put(&mut b, 4, &self.count.to_ne_bytes());
        for (i, n) in self.names.iter().enumerate() {
            put(&mut b, 8 + 8 * i, &n.to_ne_bytes());
        }
        b
    }
}

/// `struct entry_proc`: per-process entry-point state (tests and audit read it).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EntryProc {
    /// Effective identity word of the executable.
    pub id_bits: u32,
    /// `EP_*` flags.
    pub eflags: u32,
    /// Hash of the literal operand.
    pub lit_hash: u64,
    /// The anchor of a relative operand and of implicit files.
    pub cwd: ObjKey,
    /// The pipe or socket of fd 0 at exec (`EP_CODE_STREAM`).
    pub code_obj: u64,
    /// Hash of the argument after the operand.
    pub sub_hash: u64,
    /// Implicit file names.
    pub impl_names: [u64; IMPLICIT_NAMES_MAX],
    /// Components in `proc_trust.operand_chain`.
    pub chain_len: u32,
}

impl EntryProc {
    /// Size of `struct entry_proc`.
    pub const KERNEL_SIZE: usize = 120;
    /// Size of `struct entry_proc_fb`.
    pub const FB_KERNEL_SIZE: usize = 128;

    /// Decodes a value (or the leading part of a fallback-hash value).
    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < Self::KERNEL_SIZE {
            return None;
        }
        let u32_at = |o: usize| b.get(o..o + 4).and_then(|s| s.try_into().ok()).map(u32::from_ne_bytes);
        let u64_at = |o: usize| b.get(o..o + 8).and_then(|s| s.try_into().ok()).map(u64::from_ne_bytes);
        let mut impl_names = [0u64; IMPLICIT_NAMES_MAX];
        for (i, n) in impl_names.iter_mut().enumerate() {
            *n = u64_at(64 + 8 * i)?;
        }
        Some(Self {
            id_bits: u32_at(0)?,
            eflags: u32_at(4)?,
            lit_hash: u64_at(8)?,
            cwd: ObjKey::from_kernel_bytes(b.get(16..40)?)?,
            code_obj: u64_at(40)?,
            sub_hash: u64_at(48)?,
            impl_names,
            chain_len: u32_at(104)?,
        })
    }
}

fn put(buf: &mut [u8], at: usize, v: &[u8]) {
    if let Some(d) = buf.get_mut(at..at + v.len()) {
        d.copy_from_slice(v);
    }
}

// ── The tables the service loads ────────────────────────────────────────────

/// One `implicit_tool` row before encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImplicitSpec {
    /// Tool id (1..=255).
    pub tool: u8,
    /// `IMPL_NEEDS_SUB` or 0.
    pub flags: u32,
    /// Component hashes of the file names, at most [`IMPLICIT_NAMES_MAX`].
    pub names: Vec<u64>,
}

/// The compiled grammar and implicit-operand tables, as rows
/// (`prx_sd_trust::interp::GrammarTable::kernel_*`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EntryTables {
    /// `(grammar, option hash, OPT_* kind)`.
    pub opts: Vec<(u8, u64, u32)>,
    /// `(grammar, GF_* flags)`.
    pub grammars: Vec<(u8, u32)>,
    /// `(basename hash, grammar)`: exact applet names.
    pub names: Vec<(u64, u8)>,
    /// The implicit tools.
    pub implicit: Vec<ImplicitSpec>,
    /// `(tool, subcommand hash)`.
    pub subs: Vec<(u8, u64)>,
}

/// An encoding error of [`EntryTables`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TableError {
    /// Id 0 is "none".
    ZeroId,
    /// More names than the kernel row holds.
    TooManyNames(u8),
}

impl std::fmt::Display for TableError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroId => f.write_str("grammar or tool id 0 is reserved"),
            Self::TooManyNames(t) => write!(f, "implicit tool {t} names more than {IMPLICIT_NAMES_MAX} files"),
        }
    }
}

impl std::error::Error for TableError {}

/// Encoded map contents: `(key bytes, value bytes)` per map.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EncodedTables {
    /// `interp_opts`.
    pub opts: Vec<([u8; OptKey::KERNEL_SIZE], [u8; 4])>,
    /// `interp_grammar` (array index, value).
    pub grammars: Vec<(u32, [u8; 4])>,
    /// `interp_names`.
    pub names: Vec<([u8; 8], [u8; 4])>,
    /// `implicit_tool` (array index, value).
    pub implicit: Vec<(u32, [u8; ImplicitRow::KERNEL_SIZE])>,
    /// `implicit_sub`.
    pub subs: Vec<([u8; OptKey::KERNEL_SIZE], [u8; 4])>,
}

impl EntryTables {
    /// Encodes every row as its map key and value; the loader writes them.
    ///
    /// # Errors
    ///
    /// A zero id or an implicit row with too many names.
    pub fn encode(&self) -> Result<EncodedTables, TableError> {
        let one = 1u32.to_ne_bytes();
        let mut out = EncodedTables::default();
        for &(g, h, kind) in &self.opts {
            if g == 0 {
                return Err(TableError::ZeroId);
            }
            let k = OptKey {
                id: u32::from(g),
                hash: h,
            };
            out.opts.push((k.to_kernel_bytes(), kind.to_ne_bytes()));
        }
        for &(g, flags) in &self.grammars {
            if g == 0 {
                return Err(TableError::ZeroId);
            }
            out.grammars.push((u32::from(g), (flags | GF_PRESENT).to_ne_bytes()));
        }
        for &(h, g) in &self.names {
            if g == 0 {
                return Err(TableError::ZeroId);
            }
            out.names.push((h.to_ne_bytes(), u32::from(g).to_ne_bytes()));
        }
        for spec in &self.implicit {
            if spec.tool == 0 {
                return Err(TableError::ZeroId);
            }
            if spec.names.len() > IMPLICIT_NAMES_MAX {
                return Err(TableError::TooManyNames(spec.tool));
            }
            let mut row = ImplicitRow {
                flags: spec.flags | IMPL_PRESENT,
                count: u32::try_from(spec.names.len()).unwrap_or(0),
                names: [0; IMPLICIT_NAMES_MAX],
            };
            for (slot, n) in row.names.iter_mut().zip(&spec.names) {
                *slot = *n;
            }
            out.implicit.push((u32::from(spec.tool), row.to_kernel_bytes()));
        }
        for &(t, h) in &self.subs {
            if t == 0 {
                return Err(TableError::ZeroId);
            }
            let k = OptKey {
                id: u32::from(t),
                hash: h,
            };
            out.subs.push((k.to_kernel_bytes(), one));
        }
        Ok(out)
    }
}

// ── The rules (reference for `entry.bpf.h`) ─────────────────────────────────

/// What the kernel knows about a process for the network-data rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProcFacts {
    /// `proc_trust.flags`.
    pub flags: u32,
    /// The effective identity word.
    pub id_word: u32,
    /// A member of the manager family (M1).
    pub family: bool,
    /// sd's own service process (N3).
    pub sd: bool,
}

impl ProcFacts {
    /// A non-governed family member or sd: neither marks nor passes on network data (N3).
    pub const fn net_exempt(&self) -> bool {
        self.sd || (self.family && !governed(self.flags))
    }

    /// Marks the regular files it writes (TR-5 as refined by X-15).
    pub const fn marking(&self) -> bool {
        if self.flags & PT_NETREAD != 0 {
            return true;
        }
        self.id_word & (ID_NETFETCH | ID_INTERP | ID_SHELL) != 0 && self.flags & PT_NETIO != 0
    }

    /// The bits a write of this process leaves on a pipe or Unix socket.
    pub const fn writer_bits(&self) -> u32 {
        if self.net_exempt() {
            return 0;
        }
        let mut w = 0;
        if self.flags & PT_NETDATA != 0 {
            w |= W_NETDATA;
        }
        if governed(self.flags) {
            w |= W_GOV;
        }
        if self.marking() {
            w |= W_MARKING;
        }
        w
    }

    /// The flags a read of a pipe or socket carrying `bits` adds; `code_stream`
    /// when the reader's code comes from that pipe or socket.
    pub const fn reader_flags(&self, bits: u32, code_stream: bool) -> u32 {
        if self.net_exempt() {
            return 0;
        }
        // Bytes a marking writer passed on are network data too (audit MF-7, R3-4).
        let mut add = 0;
        if bits & (W_NETDATA | W_GOV | W_MARKING) != 0 {
            add |= PT_NETDATA;
            if code_stream {
                add |= PT_NETPIPE;
            }
        }
        if bits & W_MARKING != 0 {
            add |= PT_NETREAD;
        }
        add
    }

    /// The flags its own inet I/O adds (TR-5, TR-5b).
    pub const fn net_io_flags(&self, inline_code: bool) -> u32 {
        if self.net_exempt() {
            return PT_NETIO;
        }
        let mut add = PT_NETIO | PT_NETDATA;
        let shell = self.id_word & ID_SHELL != 0;
        let inline_interp = self.id_word & ID_INTERP != 0 && inline_code;
        if shell || inline_interp {
            add |= PT_NETPIPE;
        }
        add
    }

    /// The flags a read-open of a `NET_DERIVED` object adds.
    pub const fn net_derived_read_flags(&self) -> u32 {
        if self.net_exempt() {
            return 0;
        }
        if self.id_word & (ID_SHELL | ID_INTERP) != 0 {
            PT_NETREAD | PT_NETPIPE
        } else {
            PT_NETREAD
        }
    }
}

/// H-6 applies: a non-governed (or only pending) named interpreter.
///
/// An identity that is `INTERP` only by linking a runtime (vim with
/// libpython) has no grammar and is left out (D-3).
pub const fn h6_applies(flags: u32, id_word: u32) -> bool {
    id_word & ID_INTERP != 0
        && word_grammar(id_word) != 0
        && (flags & crate::taint::PT_GOVERNED_MASK & !PT_INTERP_PENDING) == 0
}

/// The extensions H-6 treats as code (design 2.4; `interp::CODE_EXTENSIONS`).
pub const CODE_EXTENSIONS: &[&str] = &[
    "py", "pyc", "pth", "js", "mjs", "cjs", "rb", "pl", "pm", "lua", "php", "sh", "bash", "zsh", "tcl", "jar", "class",
    "pyz", "ts", "mts", "cts", "tsx", "jsx", "java", "awk", "ps1", "psm1", "phar", "R", "jl", "el", "groovy", "kts",
    "coffee", "pyw",
];

/// Whether a file name has an H-6 code extension.
pub fn code_extension(name: &[u8]) -> bool {
    let Some(dot) = name.iter().rposition(|&b| b == b'.') else {
        return false;
    };
    if dot == 0 {
        return false;
    }
    name.get(dot + 1..)
        .is_some_and(|ext| CODE_EXTENSIONS.iter().any(|e| e.as_bytes() == ext))
}

/// The TR-11 decision for a read-open by a manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkgDecision {
    /// Not a package file for TR-11.
    Allow,
    /// `PT_INTERP | PT_PKGFILE`.
    Govern,
    /// Decided after the group B verification hold.
    AfterHold,
}

/// The `pkg_dirs` value the kernel uses for a file.
///
/// It is the nearest listed ancestor's, without the exemption when a
/// directory on the way up is one a user can write (audit MF-3:
/// `$XDG_RUNTIME_DIR`, `/run/lock` below an exempt `/run`).
pub const fn pkg_dir_effective(listed: u32, user_writable_on_way: bool) -> u32 {
    if user_writable_on_way {
        listed & !PKGDIR_EXEMPT
    } else {
        listed
    }
}

/// TR-11 for a read-open of a regular file (`trusted`: a trusted identity;
/// `mark`: its `obj_mark`; `dir`: the effective `pkg_dirs` value).
///
/// The exemption is decided first (audit MF-2): a trusted dpkg reading the
/// `info/` files it created is not reading a package.
pub const fn pkg_decision(trusted: bool, mark: u32, dir: u32, verify_hold: bool) -> PkgDecision {
    if trusted || mark & OM_PKGFILE_OK != 0 {
        return PkgDecision::Allow;
    }
    if dir & PKGDIR_EXEMPT != 0 {
        return PkgDecision::Allow;
    }
    if dir & PKGDIR_CACHE != 0 || mark & OM_PKGMGR_WRITTEN != 0 {
        return if verify_hold {
            PkgDecision::AfterHold
        } else {
            PkgDecision::Allow
        };
    }
    PkgDecision::Govern
}

/// The flags a binding adds and clears: untrusted governs; trusted clears
/// pending unless more code than the operand was named (`norelease`).
pub const fn bind_flags(trusted: bool, norelease: bool) -> (u32, u32) {
    if !trusted {
        (PT_INTERP, PT_INTERP_PENDING)
    } else if norelease {
        (crate::taint::PT_OPERAND_BOUND, 0)
    } else {
        (crate::taint::PT_OPERAND_BOUND, PT_INTERP_PENDING)
    }
}

#[cfg(test)]
mod tests;
