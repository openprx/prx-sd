//! B0 in-kernel taint: the userspace side of the kernel ABI, and the pure
//! rules around it (design `P000-B0-default-protection-design.md`, revision 6,
//! sections 1.2, 1.4, 1.5, 1.8 and 1.10).
//!
//! The kernel programs live in `src/bpf/taint.bpf.c`; every struct here is a
//! byte-exact mirror of one in `src/bpf/taint.h`, encoded in native byte order
//! as the kernel stores it. Nothing in this module touches the kernel, so it
//! builds and is tested on every platform; the map access is in
//! [`crate::ebpf::loader`] (Linux, feature `ebpf`).
//!
//! The rules encoded here that the answering paths depend on:
//!
//! - an absent process entry means "not governed" (design 1.4);
//! - a missing `tree_state` reads as `TS_DOC_READ` set and no allow (M15);
//! - a missing open intent reads as read plus write (M15);
//! - an identity absent from `trusted_inode` is untrusted (1.1).

use std::fmt;

// ── Process trust flags (design 1.4) ────────────────────────────────────────

/// Executable identity untrusted, or sticky inheritance.
pub const PT_UNTRUSTED: u32 = 1 << 0;
/// Trusted image whose memory was altered by, or loaded from, an untrusted source (2.4).
pub const PT_HIJACKED: u32 = 1 << 1;
/// Interpreter or package manager running untrusted code or an untrusted package.
pub const PT_INTERP: u32 = 1 << 2;
/// Code arrived through network data (TR-5, TR-5b).
pub const PT_NETPIPE: u32 = 1 << 3;
/// Memory-only image awaiting a content-hash match; governed as untrusted.
pub const PT_PENDING_HASH: u32 = 1 << 4;
/// Has done inet socket I/O (not a taint).
pub const PT_NETIO: u32 = 1 << 5;
/// Effective uid 0 or any effective capability (selects degraded rows).
pub const PT_ROOTCRED: u32 = 1 << 6;
/// Has done inet I/O or read network data; makes its own pipes network-data pipes.
pub const PT_NETDATA: u32 = 1 << 7;
/// Interpreter-class exec with a named operand not yet bound to an inode (TR-4).
pub const PT_INTERP_PENDING: u32 = 1 << 8;
/// Pending flag set at `security_bprm_check`, applied and cleared at exec (TR-3).
pub const PT_EXEC_UNTRUSTED: u32 = 1 << 9;
/// Stopped by sd (1.10 lost-record fail-safe, 1.11 absent mode); the
/// `PT_STOP_*` reason bits say who stopped it.
pub const PT_SD_STOPPED: u32 = 1 << 10;
/// This package-manager process opened an untrusted package file (TR-11); never inherited.
pub const PT_PKGFILE: u32 = 1 << 11;
/// Interpreter operand bound to a trusted object; later opens still checked (TR-4).
pub const PT_OPERAND_BOUND: u32 = 1 << 12;
/// Has itself read from a network-data pipe or Unix socket; not inherited (TR-5).
pub const PT_NETREAD: u32 = 1 << 13;
/// Internal, not a design flag: an exec level was untrusted only because its file is memory-only.
///
/// B0-L2M, L1-6 (memfd, deleted file); applied at exec as
/// [`PT_PENDING_HASH`] (not governed before) or [`PT_UNTRUSTED`].
pub const PT_EXEC_MEMONLY: u32 = 1 << 14;
/// Internal, not a design flag: the process is counted in `tree_members`
/// (only the exiting thread that clears it counts down, audit S1).
pub const PT_COUNTED: u32 = 1 << 31;
/// Internal stop reason: stopped by the lost `GOV_WRITTEN` fail-safe.
///
/// Audit round 2, G-R2-3; design 1.10, audit M10. Each stopper sets its own
/// reason with [`PT_SD_STOPPED`] and clears only its own reason
/// ([`CTL_PROC_UNSTOP`]); the process resumes only when no reason is left.
pub const PT_STOP_GOVLOST: u32 = 1 << 30;
/// Stop reason: a listed command held at exec until the service has read
/// its argv (design 3.3, A2 and A3).
pub const PT_STOP_CMDPAT: u32 = 1 << 25;
/// Every stop reason bit (bits 24 to 30); bits 24 to 29 are free for further
/// reasons (B0-L2S absent mode takes one).
pub const PT_STOP_REASONS: u32 = 0x7f << 24;

/// The flags that make a process governed (design 1.4, revision 3).
pub const PT_GOVERNED_MASK: u32 =
    PT_UNTRUSTED | PT_HIJACKED | PT_INTERP | PT_NETPIPE | PT_PENDING_HASH | PT_INTERP_PENDING;

/// The flags TR-1 does not copy from a parent into its child.
pub const PT_FORK_NOCOPY: u32 = PT_NETIO
    | PT_NETREAD
    | PT_INTERP_PENDING
    | PT_OPERAND_BOUND
    | PT_EXEC_UNTRUSTED
    | PT_PKGFILE
    | PT_COUNTED
    | PT_SD_STOPPED
    | PT_STOP_REASONS
    | PT_EXEC_MEMONLY;

/// `governed(p)` of design 1.4.
pub const fn governed(flags: u32) -> bool {
    flags & PT_GOVERNED_MASK != 0
}

/// Governed only through `PT_INTERP_PENDING` or `PT_PENDING_HASH`.
///
/// The tree cgroup placement waits until the operand binds or the content
/// hash resolves, another governed flag arrives, or 1 s has passed (B0-L2M
/// adds the hash, which resolves within the same delay).
pub const fn pending_only(flags: u32) -> bool {
    let g = flags & PT_GOVERNED_MASK;
    g != 0 && g & !(PT_INTERP_PENDING | PT_PENDING_HASH) == 0
}

/// The flags a child receives from its parent at fork (TR-1), before the
/// TR-4 (d) promotion of an unbound operand.
pub const fn fork_copy(parent_flags: u32) -> u32 {
    let mut copy = parent_flags & !PT_FORK_NOCOPY;
    if parent_flags & PT_INTERP_PENDING != 0 {
        copy |= PT_INTERP;
    }
    copy
}

// ── Tree state flags (design 1.4) ───────────────────────────────────────────

/// A document was read by the tree.
pub const TS_DOC_READ: u32 = 1 << 0;
/// The tree made a non-loopback connection.
pub const TS_NET_CONNECTED: u32 = 1 << 1;
/// The tree is frozen (rule M).
pub const TS_FROZEN: u32 = 1 << 2;
/// A remembered document-send allow applies to the tree.
pub const TS_DOC_SEND_ALLOWED: u32 = 1 << 3;
/// The tree is being stopped.
pub const TS_STOPPING: u32 = 1 << 4;

// ── Identity bits (design 1.1) ──────────────────────────────────────────────

/// Interpreter class.
pub const ID_INTERP: u32 = 1 << 0;
/// Package manager (TR-11).
pub const ID_PKGMGR: u32 = 1 << 1;
/// Shell (TR-5b).
pub const ID_SHELL: u32 = 1 << 2;
/// Listed command-server binary (1.12).
pub const ID_CMDSRV: u32 = 1 << 3;
/// Listed forwarder (4.5).
pub const ID_FWD: u32 = 1 << 4;
/// Named by `command_patterns` (3.3).
pub const ID_CMDPAT: u32 = 1 << 5;
/// Network fetcher (R2-5).
pub const ID_NETFETCH: u32 = 1 << 6;
/// Helper identity of the package-manager family (TR-11).
pub const ID_PKGHELPER: u32 = 1 << 7;
/// A local name resolver (`resolvers` set, B0-L7N D-3).
pub const ID_RESOLVER: u32 = 1 << 14;
/// A privileged daemon with a loopback control listener (`local-admin` set, B0-L7N).
pub const ID_LOCALADMIN: u32 = 1 << 15;

/// `TrustedVal::uid` of a grant that applies to every uid.
pub const TRUST_ANY_UID: u32 = u32::MAX;

// ── Filesystem table, open intents, configuration ───────────────────────────

/// The filesystem supports `FS_IOC_GETVERSION`; the key carries `i_generation`.
pub const FS_HAS_GEN: u32 = 1 << 0;
/// The filesystem holds a version store.
pub const FS_VERSIONED: u32 = 1 << 1;
/// Nothing on this filesystem is trusted: its content can change without a
/// local write-open, or its metadata can be forged offline (design 1.2,
/// revision 6.1, audit M9 and G3).
pub const FS_NOTRUST: u32 = 1 << 2;

/// `taint_cfg.storage_mode`: the pinned state is in task storage.
pub const STORAGE_TASK: u32 = 1;
/// `taint_cfg.storage_mode`: the pinned state is in the fallback hash.
pub const STORAGE_FB: u32 = 2;

/// Open intent: opened for reading (`FMODE_READ`).
pub const INTENT_READ: u32 = 1 << 0;
/// Open intent: opened for writing (`FMODE_WRITE`).
pub const INTENT_WRITE: u32 = 1 << 1;
/// Open intent: `O_TRUNC`.
pub const INTENT_TRUNC: u32 = 1 << 2;

/// Configuration flag: one `BprmLevel` event per binfmt level (KC-9 test).
pub const CFG_TRACE_BPRM: u32 = 1 << 0;

/// Counter index: entries in the fallback hash.
pub const CNT_FB_USED: u32 = 0;
/// Counter index: live orphan records.
pub const CNT_ORPHANS: u32 = 1;
/// Counter index: failed reservations on the critical ring.
pub const CNT_CRIT_DROPS: u32 = 2;
/// Counter index: entries that could not be created (M15).
pub const CNT_FAIL_CLOSED: u32 = 3;
/// Counter index: tier 1 forks refused for a missing entry.
pub const CNT_FORK_REFUSED: u32 = 4;
/// Counter index: orphan records that did not fit (audit S2).
pub const CNT_ORPHAN_OVERFLOW: u32 = 5;
/// Counter index: `gov_written` records parked in `gov_lost` (ring full).
pub const CNT_GOV_LOST: u32 = 6;
/// Counter index: writes refused (tier 1) or writers stopped (tier 2) for a lost record.
pub const CNT_GOV_FAILSAFE: u32 = 7;
/// Number of counters in the `counters` array.
pub const CNT_MAX: u32 = 8;

/// Superblock magic of btrfs.
pub const BTRFS_SUPER_MAGIC: u32 = 0x9123_683E;
/// Superblock magic of cgroup v2.
pub const CGROUP2_SUPER_MAGIC: u32 = 0x6367_7270;

/// The intent the answering thread uses: a missing record reads as read
/// plus write (design 1.4, M15), so the open is versioned and a document
/// read counts.
pub const fn intent_or_default(found: Option<u32>) -> u32 {
    match found {
        Some(bits) => bits,
        None => INTENT_READ | INTENT_WRITE,
    }
}

/// The tree flags the answering paths use: a missing `tree_state` of a
/// governed process reads as `TS_DOC_READ` set and no allow (design 1.4, M15).
pub const fn tree_flags_or_default(found: Option<&TreeState>) -> u32 {
    match found {
        Some(ts) => ts.flags,
        None => TS_DOC_READ,
    }
}

// ── Byte encoding ───────────────────────────────────────────────────────────

pub(crate) struct Rd<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Rd<'a> {
    pub(crate) const fn new(b: &'a [u8]) -> Self {
        Self { b, at: 0 }
    }

    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let end = self.at.checked_add(N)?;
        let s = self.b.get(self.at..end)?;
        self.at = end;
        s.try_into().ok()
    }

    pub(crate) fn u32(&mut self) -> Option<u32> {
        self.take::<4>().map(u32::from_ne_bytes)
    }

    pub(crate) fn u64(&mut self) -> Option<u64> {
        self.take::<8>().map(u64::from_ne_bytes)
    }

    fn i64(&mut self) -> Option<i64> {
        self.take::<8>().map(i64::from_ne_bytes)
    }
}

pub(crate) struct Wr<const N: usize> {
    buf: [u8; N],
    at: usize,
}

impl<const N: usize> Wr<N> {
    pub(crate) const fn new() -> Self {
        Self { buf: [0; N], at: 0 }
    }

    pub(crate) fn put(&mut self, b: &[u8]) {
        let end = self.at.saturating_add(b.len());
        if let Some(d) = self.buf.get_mut(self.at..end) {
            d.copy_from_slice(b);
        }
        self.at = end;
    }

    pub(crate) fn u32(&mut self, v: u32) {
        self.put(&v.to_ne_bytes());
    }

    pub(crate) fn u64(&mut self, v: u64) {
        self.put(&v.to_ne_bytes());
    }

    fn i64(&mut self, v: i64) {
        self.put(&v.to_ne_bytes());
    }

    pub(crate) const fn done(self) -> [u8; N] {
        self.buf
    }
}

// ── Object key (design 1.2) ─────────────────────────────────────────────────

/// The object key every kernel map and record uses to name a filesystem
/// object (design 1.2, M5).
///
/// Same fields as the design's `ObjKey`, with its `gen` named `generation`
/// as in `taint.h` (`gen` is reserved in Rust 2024 and libbpf-cargo does not
/// escape it in the generated skeleton); the kernel layout
/// (`struct obj_key`) orders them `fs, generation, subvol, ino` so that the
/// 24 bytes carry no padding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ObjKey {
    /// Index into the service's filesystem table (one entry per superblock).
    pub fs: u32,
    /// btrfs subvolume root id; 0 on every other filesystem.
    pub subvol: u64,
    /// `i_ino`.
    pub ino: u64,
    /// `i_generation` where the filesystem has it, else 0.
    pub generation: u32,
}

impl ObjKey {
    /// Size of `struct obj_key`.
    pub const KERNEL_SIZE: usize = 24;

    /// Encodes the key as the kernel map key.
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut w = Wr::<{ Self::KERNEL_SIZE }>::new();
        w.u32(self.fs);
        w.u32(self.generation);
        w.u64(self.subvol);
        w.u64(self.ino);
        w.done()
    }

    /// Decodes a kernel map key.
    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        let fs = r.u32()?;
        let generation = r.u32()?;
        let subvol = r.u64()?;
        let ino = r.u64()?;
        Some(Self {
            fs,
            subvol,
            ino,
            generation,
        })
    }
}

impl fmt::Display for ObjKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}:{}", self.fs, self.subvol, self.ino, self.generation)
    }
}

// ── Trusted identities (design 1.1, 1.2) ────────────────────────────────────

/// Trust class of an identity as stored in `trusted_inode` (design 1.1, 1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum TrustClass {
    /// Never stored; an absent identity is untrusted.
    Untrusted = 0,
    /// macOS platform binary (not used on Linux).
    Platform = 1,
    /// File owned by a package with a signed-repository origin.
    PackageVerified = 2,
    /// Maintainer script of a package with a signed-repository origin.
    PackageScript = 3,
    /// macOS notarised (not used on Linux).
    Notarized = 4,
    /// SHA-256 in a verified `trust-data` set.
    SignedAllowlist = 5,
    /// Present and not detected at the first-run baseline.
    Learned = 6,
    /// Granted by a user for that user's processes (root: every uid).
    UserAllowed = 7,
}

impl TrustClass {
    /// Decodes the stored value; anything unknown is untrusted (fail-safe).
    pub const fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::Platform,
            2 => Self::PackageVerified,
            3 => Self::PackageScript,
            4 => Self::Notarized,
            5 => Self::SignedAllowlist,
            6 => Self::Learned,
            7 => Self::UserAllowed,
            _ => Self::Untrusted,
        }
    }
}

/// Value of `trusted_inode[ObjKey]`: the identity (`ctime`, size) the trust
/// was established for, its identity bits and its class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustedVal {
    /// `ctime` in nanoseconds when the identity was verified.
    pub ctime_ns: i64,
    /// Size in bytes when the identity was verified.
    pub size: u64,
    /// `ID_*` bits.
    pub id_bits: u32,
    /// For `UserAllowed`: the granting uid, or [`TRUST_ANY_UID`].
    pub uid: u32,
    /// The class.
    pub class: TrustClass,
    /// The write generation read before hashing (TR-7, revision 6.1 G1).
    pub wgen: u64,
}

impl TrustedVal {
    /// Size of `struct trusted_val`.
    pub const KERNEL_SIZE: usize = 40;

    /// Encodes the value.
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut w = Wr::<{ Self::KERNEL_SIZE }>::new();
        w.i64(self.ctime_ns);
        w.u64(self.size);
        w.u32(self.id_bits);
        w.u32(self.uid);
        w.u32(self.class as u32);
        w.u32(0);
        w.u64(self.wgen);
        w.done()
    }

    /// Decodes a value.
    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        let ctime_ns = r.i64()?;
        let size = r.u64()?;
        let id_bits = r.u32()?;
        let uid = r.u32()?;
        let class = TrustClass::from_u32(r.u32()?);
        let _pad = r.u32()?;
        let wgen = r.u64()?;
        Some(Self {
            ctime_ns,
            size,
            id_bits,
            uid,
            class,
            wgen,
        })
    }

    /// The kernel's check (`file_trusted` in `taint.bpf.c`), for the same
    /// inputs: same `ctime`, size and write generation, at or above the
    /// floor, a trusted class, and for a user grant the process's uid. (The
    /// kernel also refuses while a writer has the file open and on
    /// `FS_NOTRUST` filesystems.)
    pub const fn trusts(&self, ctime_ns: i64, size: u64, uid: u32, wgen: WgenState, current_wgen: u64) -> bool {
        if self.ctime_ns != ctime_ns || self.size != size {
            return false;
        }
        if self.wgen < wgen.floor || self.wgen != current_wgen {
            return false;
        }
        match self.class {
            TrustClass::Untrusted => false,
            TrustClass::UserAllowed => self.uid == TRUST_ANY_UID || self.uid == uid,
            _ => true,
        }
    }
}

/// Value of `img_sb[s_dev]`: a FUSE superblock a trusted `AppImage`
/// runtime mounted. Its files are trusted for `uid` while the runtime file
/// keeps a trusted entry with the write generation it had at the mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageMark {
    /// The runtime's uid.
    pub uid: u32,
    /// The runtime file.
    pub runtime: ObjKey,
    /// Its write generation at the mount.
    pub wgen: u64,
}

impl ImageMark {
    /// Size of the kernel value (`struct img_sb_val`).
    pub const KERNEL_SIZE: usize = 8 + ObjKey::KERNEL_SIZE + 8;

    /// Encodes the value.
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut w = Wr::<{ Self::KERNEL_SIZE }>::new();
        w.u32(self.uid);
        w.u32(0);
        w.put(&self.runtime.to_kernel_bytes());
        w.u64(self.wgen);
        w.done()
    }

    /// Decodes a value.
    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let uid = Rd::new(b).u32()?;
        let runtime = ObjKey::from_kernel_bytes(b.get(8..8 + ObjKey::KERNEL_SIZE)?)?;
        let wgen = Rd::new(b.get(8 + ObjKey::KERNEL_SIZE..)?).u64()?;
        Some(Self { uid, runtime, wgen })
    }

    /// The kernel's check (`img_current` in `taint.bpf.c`): the uid, and the
    /// runtime's trusted entry `tv` at the mount's write generation, which
    /// is still the current one.
    pub fn trusts(&self, uid: u32, tv: Option<&TrustedVal>, current_wgen: u64) -> bool {
        self.uid == uid
            && tv.is_some_and(|tv| tv.class != TrustClass::Untrusted && tv.wgen == self.wgen)
            && current_wgen == self.wgen
    }
}

/// What the indexer read before hashing an object (TR-7, G1; audit round 3,
/// R3-M1).
///
/// Its kernel key, the write generation it reserved, and the ctime and size
/// of the descriptor it hashes. The trusted entry is inserted with
/// exactly these values, never with values read after the hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WriteSnapshot {
    /// The object's kernel key.
    pub key: ObjKey,
    /// The reserved write generation.
    pub wgen: u64,
    /// `st_ctime` in nanoseconds.
    pub ctime_ns: i64,
    /// `st_size`.
    pub size: u64,
}

impl WriteSnapshot {
    /// Whether a later fstat still shows the snapshot's identity.
    pub const fn identity_matches(&self, ctime_ns: i64, size: u64) -> bool {
        self.ctime_ns == ctime_ns && self.size == size
    }
}

/// `struct wgen_state`: the global write generation and the floor (TR-7, G1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WgenState {
    /// The global monotonic counter.
    pub counter: u64,
    /// Trusted entries recorded below it read untrusted.
    pub floor: u64,
}

impl WgenState {
    /// Size of `struct wgen_state`.
    pub const KERNEL_SIZE: usize = 16;

    /// Decodes a value.
    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        Some(Self {
            counter: r.u64()?,
            floor: r.u64()?,
        })
    }

    /// Encodes the value.
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut w = Wr::<{ Self::KERNEL_SIZE }>::new();
        w.u64(self.counter);
        w.u64(self.floor);
        w.done()
    }
}

/// Key of `gov_lost` (`struct gov_lost_key`): one record per object and
/// writer tree, so a second tree never overwrites the first tree's record
/// (design 1.10, audit M10, round 2 should-fix).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GovLostKey {
    /// The object written.
    pub obj: ObjKey,
    /// The writer's tree.
    pub tree_id: u64,
}

impl GovLostKey {
    /// Size of `struct gov_lost_key`.
    pub const KERNEL_SIZE: usize = 32;

    /// Encodes the key.
    pub fn to_kernel_bytes(&self) -> Vec<u8> {
        let mut b = self.obj.to_kernel_bytes().to_vec();
        b.extend_from_slice(&self.tree_id.to_ne_bytes());
        b
    }

    /// Decodes a key.
    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let obj = ObjKey::from_kernel_bytes(b.get(..24)?)?;
        let mut r = Rd::new(b.get(24..32)?);
        Some(Self { obj, tree_id: r.u64()? })
    }
}

/// Value of `gov_lost`: the first writer of the tree whose record the ring
/// could not take.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GovLostVal {
    /// The writer's tgid.
    pub tgid: u32,
    /// The writing thread.
    pub tid: u32,
}

impl GovLostVal {
    /// Size of `struct gov_lost_val`.
    pub const KERNEL_SIZE: usize = 8;

    /// Decodes a value.
    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        Some(Self {
            tgid: r.u32()?,
            tid: r.u32()?,
        })
    }
}

// ── Service control (audit M2) ──────────────────────────────────────────────

/// `CTL_PROC_OR`: OR bits into a process entry (created if needed); may start a tree.
pub const CTL_PROC_OR: u32 = 1;
/// `CTL_PROC_AND`: clear bits of a process entry; governed bits are never cleared.
pub const CTL_PROC_AND: u32 = 2;
/// `CTL_TREE_OR`: OR bits into a tree state; a missing state stays missing.
pub const CTL_TREE_OR: u32 = 3;
/// `CTL_TREE_AND`: clear bits of a tree state.
pub const CTL_TREE_AND: u32 = 4;
/// `CTL_PROC_UNSTOP`: clear one stop reason, and [`PT_SD_STOPPED`] when no
/// reason is left; result 1 means the caller resumes the process.
pub const CTL_PROC_UNSTOP: u32 = 5;
/// The content-hash result for a `PT_PENDING_HASH` process (B0-L2M, L1-6).
///
/// `bits` 1 trusted (the flag is cleared), 0 untrusted (it becomes
/// `PT_UNTRUSTED`). `result` 1: no governed flag is left; 0: still governed;
/// 2: the process was not pending.
pub const CTL_PROC_PENDING: u32 = 6;

/// `struct ctl_req`: one flag change the kernel applies atomically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CtlReq {
    /// `CTL_*`.
    pub op: u32,
    /// Process operations: the process (its leader's id, kernel pid namespace).
    pub tgid: u32,
    /// Process operations: 0, or the leader's exact start time (pid reuse check).
    pub start_boottime: u64,
    /// Tree operations: the tree.
    pub tree_id: u64,
    /// The bits.
    pub bits: u32,
    /// Out: 0, or a negative errno.
    pub result: i32,
    /// Out: the flags after the change.
    pub out_flags: u32,
    /// Out: whether a program handled the request.
    pub done: bool,
    /// Out, process operations: the tree id after the change.
    pub out_tree: u64,
}

impl CtlReq {
    /// Size of `struct ctl_req`.
    pub const KERNEL_SIZE: usize = 48;

    /// Encodes the request.
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut w = Wr::<{ Self::KERNEL_SIZE }>::new();
        w.u32(self.op);
        w.u32(self.tgid);
        w.u64(self.start_boottime);
        w.u64(self.tree_id);
        w.u32(self.bits);
        w.put(&self.result.to_ne_bytes());
        w.u32(self.out_flags);
        w.u32(u32::from(self.done));
        w.u64(self.out_tree);
        w.done()
    }

    /// Decodes a request after the kernel answered.
    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        Some(Self {
            op: r.u32()?,
            tgid: r.u32()?,
            start_boottime: r.u64()?,
            tree_id: r.u64()?,
            bits: r.u32()?,
            result: i32::from_ne_bytes(r.u32()?.to_ne_bytes()),
            out_flags: r.u32()?,
            done: r.u32()? != 0,
            out_tree: r.u64()?,
        })
    }
}

// ── Process trust state (design 1.4) ────────────────────────────────────────

/// `struct proc_trust` (design 1.4), the authoritative per-process state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProcTrust {
    /// Never 0 for a governed process.
    pub tree_id: u64,
    /// `PT_*` flags.
    pub flags: u32,
    /// Index into the identity table of the tree root, for audit records.
    pub root_ident_slot: u32,
    /// `PT_INTERP_PENDING`: hashes of the normalised operand components, last first.
    pub operand_chain: [u64; 8],
    /// `PT_INTERP_PENDING`: object of the cwd captured at exec.
    pub cwd_ino: u64,
}

impl ProcTrust {
    /// Size of `struct proc_trust`.
    pub const KERNEL_SIZE: usize = 88;

    /// `governed(p)`.
    pub const fn governed(&self) -> bool {
        governed(self.flags)
    }

    /// Encodes the value.
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut w = Wr::<{ Self::KERNEL_SIZE }>::new();
        w.u64(self.tree_id);
        w.u32(self.flags);
        w.u32(self.root_ident_slot);
        for h in self.operand_chain {
            w.u64(h);
        }
        w.u64(self.cwd_ino);
        w.done()
    }

    /// Decodes a value.
    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        let tree_id = r.u64()?;
        let flags = r.u32()?;
        let root_ident_slot = r.u32()?;
        let mut operand_chain = [0u64; 8];
        for h in &mut operand_chain {
            *h = r.u64()?;
        }
        let cwd_ino = r.u64()?;
        Some(Self {
            tree_id,
            flags,
            root_ident_slot,
            operand_chain,
            cwd_ino,
        })
    }
}

/// `struct proc_trust_fb`: the fallback hash value (no task storage for
/// tracing programs, design 1.4), keyed by thread id and checked against the
/// task's `start_boottime`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProcTrustFb {
    /// The state.
    pub trust: ProcTrust,
    /// `task->start_boottime` in nanoseconds.
    pub start_boottime: u64,
}

impl ProcTrustFb {
    /// Size of `struct proc_trust_fb`.
    pub const KERNEL_SIZE: usize = 96;

    /// Encodes the value.
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut w = Wr::<{ Self::KERNEL_SIZE }>::new();
        w.put(&self.trust.to_kernel_bytes());
        w.u64(self.start_boottime);
        w.done()
    }

    /// Decodes a value.
    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let trust = ProcTrust::from_kernel_bytes(b.get(..ProcTrust::KERNEL_SIZE)?)?;
        let mut r = Rd::new(b.get(ProcTrust::KERNEL_SIZE..)?);
        Some(Self {
            trust,
            start_boottime: r.u64()?,
        })
    }

    /// Whether the entry belongs to the process whose `/proc/<pid>/stat`
    /// field 22 (start time in clock ticks) is `start_ticks`: the
    /// `start_boottime` check of the fallback (stale entries after pid reuse
    /// are rejected).
    pub const fn matches_start_ticks(&self, start_ticks: u64, ticks_per_sec: u64) -> bool {
        if ticks_per_sec == 0 {
            return false;
        }
        let ns_per_tick = 1_000_000_000 / ticks_per_sec;
        ns_per_tick != 0 && self.start_boottime / ns_per_tick == start_ticks
    }
}

/// `struct tree_state` (design 1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TreeState {
    /// `TS_*` flags.
    pub flags: u32,
    /// Mirror of the rule M counter, for status only.
    pub destructive_30s: u32,
    /// The tree's cgroup once placed (1.10), 0 before.
    pub cgroup_id: u64,
    /// Uid of the tree root at its creation (prompt routing, answers).
    pub uid: u32,
}

impl TreeState {
    /// Size of `struct tree_state`.
    pub const KERNEL_SIZE: usize = 24;

    /// Encodes the value.
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut w = Wr::<{ Self::KERNEL_SIZE }>::new();
        w.u32(self.flags);
        w.u32(self.destructive_30s);
        w.u64(self.cgroup_id);
        w.u32(self.uid);
        w.u32(0);
        w.done()
    }

    /// Decodes a value.
    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        let flags = r.u32()?;
        let destructive_30s = r.u32()?;
        let cgroup_id = r.u64()?;
        let uid = r.u32()?;
        Some(Self {
            flags,
            destructive_30s,
            cgroup_id,
            uid,
        })
    }
}

/// `struct fs_entry`: one per superblock, keyed by `s_dev` in `fs_index`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FsEntry {
    /// The `fs` field of every object key on this superblock.
    pub fs: u32,
    /// `FS_*` flags.
    pub flags: u32,
    /// Superblock magic of the filesystem type (0 when unknown).
    pub magic: u32,
}

impl FsEntry {
    /// Size of `struct fs_entry`.
    pub const KERNEL_SIZE: usize = 16;

    /// Encodes the value.
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut w = Wr::<{ Self::KERNEL_SIZE }>::new();
        w.u32(self.fs);
        w.u32(self.flags);
        w.u32(self.magic);
        w.u32(0);
        w.done()
    }

    /// Decodes a value.
    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        Some(Self {
            fs: r.u32()?,
            flags: r.u32()?,
            magic: r.u32()?,
        })
    }
}

/// `struct open_intent_key`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OpenIntentKey {
    /// The opener's tgid.
    pub tgid: u32,
    /// The object.
    pub obj: ObjKey,
}

impl OpenIntentKey {
    /// Size of `struct open_intent_key`.
    pub const KERNEL_SIZE: usize = 32;

    /// Encodes the key.
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut w = Wr::<{ Self::KERNEL_SIZE }>::new();
        w.u32(self.tgid);
        w.u32(0);
        w.put(&self.obj.to_kernel_bytes());
        w.done()
    }
}

/// `struct taint_cfg`, the single entry of the `taint_cfg` array.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TaintCfg {
    /// Tier the service runs in.
    pub tier: Tier,
    /// `CFG_*` flags.
    pub flags: u32,
    /// The service's tgid.
    pub sd_tgid: u32,
    /// The task whose descriptors the calibration iterator reports.
    pub calib_tgid: u32,
    /// Hash of the boot id, part of every tree id.
    pub boot_id: u64,
    /// 0: every task (production); else only tasks in this cgroup or below
    /// (the test scope, audit M1).
    pub scope_cgroup: u64,
    /// Generation of the programs that act (restart replacement, audit S4).
    pub generation: u32,
    /// `STORAGE_*`: fixed by the first start, kept by every restart.
    pub storage_mode: u32,
    /// The next `fs_index` number; numbers are never reused (G4).
    pub fs_next: u32,
    /// Informational: the cgroup level of `scope_cgroup`.
    pub scope_level: u32,
}

impl TaintCfg {
    /// Size of `struct taint_cfg`.
    pub const KERNEL_SIZE: usize = 48;

    /// Encodes the value.
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut w = Wr::<{ Self::KERNEL_SIZE }>::new();
        w.u32(self.tier.as_u32());
        w.u32(self.flags);
        w.u32(self.sd_tgid);
        w.u32(self.calib_tgid);
        w.u64(self.boot_id);
        w.u64(self.scope_cgroup);
        w.u32(self.generation);
        w.u32(self.storage_mode);
        w.u32(self.fs_next);
        w.u32(self.scope_level);
        w.done()
    }

    /// Decodes a value.
    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        Some(Self {
            tier: Tier::from_u32(r.u32()?),
            flags: r.u32()?,
            sd_tgid: r.u32()?,
            calib_tgid: r.u32()?,
            boot_id: r.u64()?,
            scope_cgroup: r.u64()?,
            generation: r.u32()?,
            storage_mode: r.u32()?,
            fs_next: r.u32()?,
            scope_level: r.u32()?,
        })
    }
}

// ── Events of the critical ring ─────────────────────────────────────────────

/// Kind of a critical-ring event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventKind {
    /// A process became governed without a governed parent; a tree starts.
    TreeNew,
    /// The last member of a tree exited.
    TreeEnd,
    /// A governed write-open, write, truncate, rename-over or link (TR-7).
    GovWritten,
    /// A pending-only tree gained another governed flag; place it now (S3-1).
    PlaceNow,
    /// A child whose entry could not be created; it is killed (M15).
    FailClosed,
    /// A pending tree bound a trusted operand; its tree id is released (B0-L2E).
    TreeReleased,
    /// Test trace: one binfmt level seen by `security_bprm_check` (KC-9).
    BprmLevel,
    /// A memory-only exec by a process that was not governed: hash its image (B0-L2M, L1-6).
    PendingHash,
    /// A trusted process became `PT_HIJACKED` (B0-L2M, 2.4); `aux` is the trigger.
    Hijack,
    /// Tier 2: a writer of a mapped trusted object was stopped for the mapper sweep (G2).
    MapSweep,
    /// A governed process execed a listed command and is held stopped (3.3).
    ListedCommand,
    /// A kind this build does not know.
    Unknown(u32),
}

impl EventKind {
    /// Decodes `taint_event.kind`.
    pub const fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::TreeNew,
            2 => Self::TreeEnd,
            3 => Self::GovWritten,
            4 => Self::PlaceNow,
            5 => Self::FailClosed,
            6 => Self::TreeReleased,
            7 => Self::BprmLevel,
            8 => Self::PendingHash,
            9 => Self::Hijack,
            10 => Self::MapSweep,
            11 => Self::ListedCommand,
            other => Self::Unknown(other),
        }
    }
}

/// `struct taint_event`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaintEvent {
    /// `CLOCK_BOOTTIME` in nanoseconds.
    pub ts_ns: u64,
    /// The tree the event belongs to (0 when none).
    pub tree_id: u64,
    /// What happened.
    pub kind: EventKind,
    /// The process.
    pub tgid: u32,
    /// The thread.
    pub tid: u32,
    /// Real uid of the process.
    pub uid: u32,
    /// `PT_*` flags after the change.
    pub flags: u32,
    /// `BprmLevel`: 1 when the level's file is untrusted.
    pub aux: u32,
    /// The object (`GovWritten`, `BprmLevel`), else all zero.
    pub obj: ObjKey,
}

impl TaintEvent {
    /// Size of `struct taint_event`.
    pub const KERNEL_SIZE: usize = 64;

    /// Decodes one ring record.
    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        let ts_ns = r.u64()?;
        let tree_id = r.u64()?;
        let kind = EventKind::from_u32(r.u32()?);
        let tgid = r.u32()?;
        let thread = r.u32()?;
        let uid = r.u32()?;
        let flags = r.u32()?;
        let aux = r.u32()?;
        let obj = ObjKey::from_kernel_bytes(b.get(40..64)?)?;
        Some(Self {
            ts_ns,
            tree_id,
            kind,
            tgid,
            tid: thread,
            uid,
            flags,
            aux,
            obj,
        })
    }

    /// Encodes the record (tests and replay).
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let kind = match self.kind {
            EventKind::TreeNew => 1,
            EventKind::TreeEnd => 2,
            EventKind::GovWritten => 3,
            EventKind::PlaceNow => 4,
            EventKind::FailClosed => 5,
            EventKind::TreeReleased => 6,
            EventKind::BprmLevel => 7,
            EventKind::PendingHash => 8,
            EventKind::Hijack => 9,
            EventKind::MapSweep => 10,
            EventKind::ListedCommand => 11,
            EventKind::Unknown(v) => v,
        };
        let mut w = Wr::<{ Self::KERNEL_SIZE }>::new();
        w.u64(self.ts_ns);
        w.u64(self.tree_id);
        w.u32(kind);
        w.u32(self.tgid);
        w.u32(self.tid);
        w.u32(self.uid);
        w.u32(self.flags);
        w.u32(self.aux);
        w.put(&self.obj.to_kernel_bytes());
        w.done()
    }
}

/// `struct trust_rec`: one process with an entry, from the task iterator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustRec {
    /// The process.
    pub tgid: u32,
    /// `PT_*` flags.
    pub flags: u32,
    /// Its tree (0 when not governed).
    pub tree_id: u64,
    /// `start_boottime` of the leader, nanoseconds.
    pub start_boottime: u64,
    /// Its cgroup v2 id.
    pub cgroup_id: u64,
    /// Real uid.
    pub uid: u32,
    /// Root identity slot.
    pub root_ident_slot: u32,
}

impl TrustRec {
    /// Size of `struct trust_rec`.
    pub const KERNEL_SIZE: usize = 40;

    /// Decodes one record.
    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        Some(Self {
            tgid: r.u32()?,
            flags: r.u32()?,
            tree_id: r.u64()?,
            start_boottime: r.u64()?,
            cgroup_id: r.u64()?,
            uid: r.u32()?,
            root_ident_slot: r.u32()?,
        })
    }

    /// Decodes a whole iterator output; a trailing partial record is ignored.
    pub fn parse_all(b: &[u8]) -> Vec<Self> {
        b.as_chunks::<{ Self::KERNEL_SIZE }>()
            .0
            .iter()
            .filter_map(|c| Self::from_kernel_bytes(c))
            .collect()
    }
}

/// `struct calib_rec`: one descriptor of the calibrated task, keyed by the
/// kernel's own code (design 1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CalibRec {
    /// The descriptor.
    pub fd: u32,
    /// `sb->s_dev`, kernel encoding.
    pub dev: u32,
    /// `sb->s_magic`.
    pub magic: u32,
    /// `i_mode`.
    pub mode: u32,
    /// `ctime` in nanoseconds, as the kernel reads it.
    pub ctime_ns: i64,
    /// `i_size`.
    pub size: u64,
    /// The key, when the superblock is in `fs_index`.
    pub key: Option<ObjKey>,
    /// The kernel trust lookup's answer for the file (`file_trusted`).
    pub trusted: bool,
    /// `i_writecount` (0 when negative): writers that have the file open now.
    pub writers: u32,
    /// `FS_*` of the superblock's `fs_index` entry (0 without one).
    pub fs_flags: u32,
    /// The superblock's `s_uuid`; `None` when it is all zero (no stable identity).
    pub uuid: Option<[u8; 16]>,
}

impl CalibRec {
    /// Size of `struct calib_rec`.
    pub const KERNEL_SIZE: usize = 88;

    /// Whether an `fstat` of the descriptor number, read after the
    /// calibration, still shows the file the kernel calibrated: same inode
    /// number, ctime and size. A descriptor closed and reused in between for
    /// a file on another filesystem with the same inode number (a root inode,
    /// btrfs 256) must not map that filesystem's `st_dev` to this record's
    /// filesystem number.
    pub fn matches_fstat(&self, ino: u64, ctime_ns: i64, size: u64) -> bool {
        self.key.is_some_and(|k| k.ino == ino) && self.ctime_ns == ctime_ns && self.size == size
    }

    /// Decodes one record.
    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        let fd = r.u32()?;
        let dev = r.u32()?;
        let magic = r.u32()?;
        let mode = r.u32()?;
        let ctime_ns = r.i64()?;
        let size = r.u64()?;
        let key = ObjKey::from_kernel_bytes(b.get(32..56)?)?;
        let mut tail = Rd::new(b.get(56..72)?);
        let has_key = tail.u32()? != 0;
        let trusted = tail.u32()? != 0;
        let writers = tail.u32()?;
        let fs_flags = tail.u32()?;
        let raw_uuid: [u8; 16] = b.get(72..88)?.try_into().ok()?;
        let uuid = (raw_uuid != [0u8; 16]).then_some(raw_uuid);
        Some(Self {
            fd,
            dev,
            magic,
            mode,
            ctime_ns,
            size,
            key: has_key.then_some(key),
            trusted,
            writers,
            fs_flags,
            uuid,
        })
    }

    /// Decodes a whole iterator output.
    pub fn parse_all(b: &[u8]) -> Vec<Self> {
        b.as_chunks::<{ Self::KERNEL_SIZE }>()
            .0
            .iter()
            .filter_map(|c| Self::from_kernel_bytes(c))
            .collect()
    }
}

// ── Tiers and probes (design 1.8) ───────────────────────────────────────────

/// The B0 tier (design 1.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Tier {
    /// B0 does not enforce (`detect_only`, reason `default_protection_off`).
    #[default]
    Off,
    /// Tracing taint; refusals through fanotify, Yama and file ownership.
    Tier2,
    /// Tracing taint and in-kernel refusal (BPF LSM or `fmod_ret`).
    Tier1,
}

impl Tier {
    /// `taint_cfg.tier`.
    pub const fn as_u32(self) -> u32 {
        match self {
            Self::Off => 0,
            Self::Tier2 => 1,
            Self::Tier1 => 2,
        }
    }

    /// Decodes `taint_cfg.tier`.
    pub const fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::Tier2,
            2 => Self::Tier1,
            _ => Self::Off,
        }
    }

    /// The name `sd status --json` reports.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Tier2 => "tier2",
            Self::Tier1 => "tier1",
        }
    }
}

/// How tier 1 refuses in the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Refusal {
    /// BPF LSM programs (`lsm=…,bpf`).
    Lsm,
    /// `fmod_ret` programs on `security_*` (claim KC-1).
    FmodRet,
}

/// The lockdown mode of `/sys/kernel/security/lockdown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Lockdown {
    /// `none`, or no lockdown file.
    #[default]
    None,
    /// `integrity`.
    Integrity,
    /// `confidentiality`: refuses `bpf_probe_read_kernel`, so B0 is off.
    Confidentiality,
}

impl Lockdown {
    /// Parses the file's content: the selected mode is in brackets.
    pub fn parse(content: &str) -> Self {
        if content.contains("[confidentiality]") {
            Self::Confidentiality
        } else if content.contains("[integrity]") {
            Self::Integrity
        } else {
            Self::None
        }
    }
}

/// Why B0 is off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OffReason {
    /// No `/sys/kernel/btf/vmlinux`.
    NoBtf,
    /// No trampolines (`fentry`) or no tracing program loads.
    NoTrampolines,
    /// No fanotify permission events (`CONFIG_FANOTIFY_ACCESS_PERMISSIONS`).
    NoFanotifyPerm,
    /// Lockdown `confidentiality`.
    LockdownConfidentiality,
    /// `generic_shutdown_super` cannot be traced: a torn-down superblock's
    /// `fs_index` entry would stay live until the next refresh, so a new
    /// superblock on the same device number could match the old one's trust
    /// in either tier (design 1.2, G4). Fails closed: no tier, no trust.
    NoSuperblockTeardown,
}

/// Raw results of the kernel feature probes of design 1.8 that this batch
/// runs (the network, terminal and sysctl probes belong to later batches).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[allow(clippy::struct_excessive_bools)] // one flag per probe of design 1.8
pub struct ProbeReport {
    /// `/sys/kernel/btf/vmlinux` present and loadable.
    pub btf: bool,
    /// `/sys/kernel/security/lsm` names `bpf`.
    pub lsm_active: bool,
    /// Test LSM programs on `file_open`, `file_permission` and `task_alloc`
    /// attach and each refuses the calling thread's operation (audit S5).
    pub lsm_prog: bool,
    /// The same self-test with `fmod_ret` programs on the `security_*`
    /// functions (KC-1).
    pub fmod_ret: bool,
    /// BTF has `security_path_unlink` and `bpf_lsm_path_unlink`.
    pub security_path: bool,
    /// A test `fentry` program loads and attaches.
    pub trampolines: bool,
    /// A test `fentry/generic_shutdown_super` program loads and attaches, so
    /// filesystem numbers retire at superblock teardown (design 1.2, G4).
    pub sb_shutdown: bool,
    /// Task storage used from a tracing program and looked up by pidfd.
    pub task_storage: bool,
    /// The kernel has the 6.2 task-storage semantics (`bpf_task_storage_get_recur`):
    /// a busy lookup never fails spuriously (audit M7).
    pub task_storage_recur: bool,
    /// bpffs mounted at `/sys/fs/bpf`.
    pub bpffs: bool,
    /// A pinned link stays attached after its descriptor is closed.
    pub link_pinning: bool,
    /// A btrfs filesystem is mounted.
    pub btrfs_mounted: bool,
    /// btrfs BTF is available for the subvolume key (KC-14).
    pub btrfs_btf: bool,
    /// Unified cgroup hierarchy at `/sys/fs/cgroup`.
    pub cgroup_v2: bool,
    /// `cgroup.freeze` present.
    pub cgroup_freeze: bool,
    /// `fanotify_init(FAN_CLASS_CONTENT)` succeeds.
    pub fanotify_perm: bool,
    /// `fanotify_init(FAN_REPORT_PIDFD)` succeeds.
    pub fanotify_pidfd: bool,
    /// Lockdown mode.
    pub lockdown: Lockdown,
}

/// What the service runs with, decided from a [`ProbeReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // one selection per probe row of design 1.8
pub struct TierDecision {
    /// The tier.
    pub tier: Tier,
    /// Tier 1 only: how it refuses.
    pub refusal: Option<Refusal>,
    /// Off only: why.
    pub off_reason: Option<OffReason>,
    /// Task storage is authoritative; false selects the fallback hash (also
    /// on kernels before the 6.2 task-storage semantics, audit M7).
    pub task_storage: bool,
    /// Pinned state works; false raises ATTENTION NEEDED `taint_not_persistent`.
    pub persistent: bool,
    /// Tier 1 path rows (`CONFIG_SECURITY_PATH`); false selects D-A2a and D-V1.
    pub path_rows: bool,
    /// btrfs BTF is present at load, so the kernel computes btrfs subvolume
    /// ids; false keys every btrfs object with subvolume 0 (status line; a
    /// restart after btrfs appears re-attaches with the key, audit S5).
    pub btrfs_key: bool,
    /// cgroup v2 freezer for rule M; false selects `SIGSTOP` top-down.
    pub cgroup_freeze: bool,
}

/// The tier selection of design 1.8 (and P000-D9: tier 2 where tier 1 is
/// unavailable). `disable_fmod_ret` is the test switch that runs tier 2 on a
/// kernel where KC-1 holds.
pub const fn decide_tier(r: &ProbeReport, disable_fmod_ret: bool) -> TierDecision {
    let off_reason = if !r.btf {
        Some(OffReason::NoBtf)
    } else if matches!(r.lockdown, Lockdown::Confidentiality) {
        Some(OffReason::LockdownConfidentiality)
    } else if !r.trampolines {
        Some(OffReason::NoTrampolines)
    } else if !r.sb_shutdown {
        Some(OffReason::NoSuperblockTeardown)
    } else if !r.fanotify_perm {
        Some(OffReason::NoFanotifyPerm)
    } else {
        None
    };
    let (tier, refusal) = if off_reason.is_some() {
        (Tier::Off, None)
    } else if r.lsm_active && r.lsm_prog {
        (Tier::Tier1, Some(Refusal::Lsm))
    } else if r.fmod_ret && !disable_fmod_ret {
        (Tier::Tier1, Some(Refusal::FmodRet))
    } else {
        (Tier::Tier2, None)
    };
    TierDecision {
        tier,
        refusal,
        off_reason,
        task_storage: r.task_storage && r.task_storage_recur,
        persistent: r.bpffs && r.link_pinning,
        path_rows: r.security_path && matches!(tier, Tier::Tier1),
        btrfs_key: r.btrfs_btf,
        cgroup_freeze: r.cgroup_v2 && r.cgroup_freeze,
    }
}

// ── Filesystem table (design 1.2) ───────────────────────────────────────────

/// The kernel's internal `dev_t` (`MKDEV`: major in the top 12 bits, minor
/// in the low 20), which is what `sb->s_dev` holds and `/proc/self/mountinfo`
/// prints as `major:minor`.
pub const fn kernel_dev(major: u32, minor: u32) -> u32 {
    (major << 20) | (minor & 0x000f_ffff)
}

/// Superblock magic for a filesystem type name, 0 when not known.
pub fn fs_magic(fstype: &str) -> u32 {
    match fstype {
        "ext2" | "ext3" | "ext4" => 0xEF53,
        "xfs" => 0x5846_5342,
        "btrfs" => BTRFS_SUPER_MAGIC,
        "tmpfs" => 0x0102_1994,
        "overlay" => 0x794C_7630,
        "f2fs" => 0xF2F5_2010,
        "cgroup2" => CGROUP2_SUPER_MAGIC,
        "proc" => 0x9FA0,
        "sysfs" => 0x6265_6572,
        "bpf" => 0xCAFE_4A11,
        "vfat" | "msdos" => 0x4D44,
        "fuse" | "fuseblk" => 0x6573_5546,
        "nfs" | "nfs4" => 0x6969,
        "zfs" => 0x2FC1_2FC1,
        _ => 0,
    }
}

/// Whether userspace can read `i_generation` (`FS_IOC_GETVERSION`) on a
/// filesystem type; both sides use the same answer, so keys agree.
pub fn fs_has_gen(fstype: &str) -> bool {
    matches!(fstype, "ext2" | "ext3" | "ext4" | "xfs" | "btrfs" | "f2fs")
}

/// `(major, minor)` of a kernel release string such as `6.1.0-18-amd64`.
pub fn parse_kernel_release(r: &str) -> Option<(u32, u32)> {
    let mut it = r.trim().split(|c: char| !c.is_ascii_digit());
    let major = it.next()?.parse().ok()?;
    let minor = it.next()?.parse().ok()?;
    Some((major, minor))
}

/// Filesystem types eligible for trust (audit round 2: an allowlist, not a
/// denylist).
///
/// They are the local disk filesystems (ext2, ext3, ext4, xfs, btrfs,
/// f2fs; design 1.2 and the Lead decision of round 4) and tmpfs, whose
/// content changes only through local writes the programs see. Every other
/// type is `FS_NOTRUST`: overlay and other stacking filesystems (ecryptfs,
/// aufs, shiftfs), FUSE, network and cluster filesystems, zfs (until its
/// pool devices are walked), and any type not listed here.
pub const TRUST_ELIGIBLE_FS: [&str; 7] = ["ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "tmpfs"];

/// A verified snap image in the filesystem table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedImage {
    /// Its filesystem number.
    pub fs: u32,
    /// `sb->s_dev` (kernel encoding).
    pub kdev: u32,
    /// Where it is mounted.
    pub mount: std::path::PathBuf,
}

/// Whether `file` is a type-2 `AppImage` runtime: an ELF file with `AI` and
/// the type byte 2 at offsets 8 to 10 of its identification bytes (the
/// `AppImage` specification's magic).
#[cfg(unix)]
pub fn is_appimage_runtime(file: &std::fs::File) -> bool {
    use std::os::unix::fs::FileExt as _;
    let mut head = [0u8; 11];
    file.read_exact_at(&mut head, 0).is_ok() && appimage_magic(&head)
}

/// The `AppImage` type-2 magic in the first 11 bytes of a file.
pub fn appimage_magic(head: &[u8]) -> bool {
    head.get(..4) == Some(b"\x7fELF".as_slice()) && head.get(8..11) == Some(b"AI\x02".as_slice())
}

/// The image file under `/var/lib/snapd/snaps` that a snap revision mounted
/// at `mount_point` comes from.
///
/// `/snap/<name>/<revision>` gives `<name>_<revision>.snap`. Only a store
/// revision (digits) qualifies; a
/// sideloaded one (`x1`, `snap install --dangerous`) was never checked
/// against the store's assertions (design 1.1 `package-verified`, Lead
/// decision 2026-12-15).
pub fn snap_image_file(mount_point: &str) -> Option<String> {
    let rest = mount_point.strip_prefix("/snap/")?;
    let (name, rev) = rest.split_once('/')?;
    let name_ok = name.len() <= 64
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    let rev_ok = !rev.is_empty() && rev.len() <= 12 && rev.bytes().all(|b| b.is_ascii_digit());
    (name_ok && rev_ok).then(|| format!("{name}_{rev}.snap"))
}

/// Whether nothing on a filesystem of this type may be trusted: every type
/// outside [`TRUST_ELIGIBLE_FS`] (design 1.2, revision 6.1, audit M9 and
/// round 2).
pub fn fs_type_notrust(fstype: &str) -> bool {
    !TRUST_ELIGIBLE_FS.contains(&fstype)
}

/// Whether an eligible filesystem type sits on a block device, so its
/// device stack must be inspected for offline forgery (G3).
pub fn fs_type_block_backed(fstype: &str) -> bool {
    matches!(fstype, "ext2" | "ext3" | "ext4" | "xfs" | "btrfs" | "f2fs")
}

/// Why a filesystem holds no trust (`FS_NOTRUST`, design 1.2), as logs and
/// status report it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotrustReason {
    /// A type outside [`TRUST_ELIGIBLE_FS`]: overlayfs, FUSE, the network
    /// filesystems, squashfs and every other type.
    FsType,
    /// A loop device somewhere in the stack: the mounted device, the whole
    /// disk of a partition, or a device under dm, LVM, md or dm-crypt. The
    /// backing file is never looked up from the service, because that path
    /// walk can enter a user's FUSE mount and hang (P010 rule F-1), and the
    /// `backing_file` text can name a file other than the one the loop reads.
    /// Until a separate probe verifies loops that root attached (P010 L0
    /// 12.14.1, 12.15.2), every loop-backed filesystem is untrusted.
    ///
    /// The one reason a later batch may lift, on a verified probe result only
    /// (P010 L0 re-check 3, F-S1); in this batch it means untrusted, like the
    /// rest. It is reported only when no final reason applies.
    LoopBackedUnverified,
    /// Removable or hot-pluggable media in the stack.
    Removable,
    /// A network-backed block device in the stack (nbd, rbd, `AoE`, iSCSI,
    /// `NVMe` over fabrics).
    NetworkBlock,
    /// A device node in the stack carries an ACL or is writable by a non-root
    /// user.
    NodeWritable,
    /// Part of the stack cannot be inspected, for good: a stack deeper than
    /// the walk follows, an anonymous device that is not btrfs, a btrfs source
    /// that does not name its device by the kernel's own name, or a transient
    /// failure that did not clear within [`TRANSIENT_RETRIES`] refreshes.
    Uninspectable,
    /// A lookup failed this time (a sysfs entry or device node missing, as
    /// while udev sets a device up, or a mount source that no longer names
    /// the mounted device): untrusted now and inspected again at the next
    /// refresh, at most [`TRANSIENT_RETRIES`] times, after which it is
    /// [`Self::Uninspectable`] (audit F-F of the B0-L2 M9 spot check).
    UninspectableTransient,
}

impl NotrustReason {
    /// Whether this is the pending-verification state that a verified probe
    /// may lift (a later batch). Every other reason is final: `FS_NOTRUST`
    /// set for it is never cleared for the superblock.
    pub const fn lifted_by_verification(self) -> bool {
        matches!(self, Self::LoopBackedUnverified)
    }

    /// Whether this is the transient state that the next refresh inspects
    /// again ([`Self::UninspectableTransient`]).
    pub const fn transient(self) -> bool {
        matches!(self, Self::UninspectableTransient)
    }

    /// Whether the reason is final: the entry is not classified again for the
    /// superblock's lifetime.
    pub const fn settled(self) -> bool {
        !self.lifted_by_verification() && !self.transient()
    }

    /// The stable reason code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::FsType => "fs_type_not_eligible",
            Self::LoopBackedUnverified => "loop_backed_unverified",
            Self::Removable => "removable_media",
            Self::NetworkBlock => "network_block_device",
            Self::NodeWritable => "device_node_writable",
            Self::Uninspectable => "stack_uninspectable",
            Self::UninspectableTransient => "stack_uninspectable_transient",
        }
    }
}

/// Refreshes that inspect a transient-uninspectable entry again after the first failure.
///
/// That is about 10 s at the service's 1 s refresh. When the last of them
/// fails too, the entry is final [`NotrustReason::Uninspectable`].
pub const TRANSIENT_RETRIES: u32 = 10;

/// What the service recorded for an entry that carries `FS_NOTRUST`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotrustState {
    /// Why the entry holds no trust.
    pub reason: NotrustReason,
    /// Consecutive transient verdicts, the first included (0 for any other reason).
    pub failures: u32,
}

impl NotrustState {
    /// A state for `reason` found for the first time.
    pub const fn first(reason: NotrustReason) -> Self {
        Self {
            reason,
            failures: if reason.transient() { 1 } else { 0 },
        }
    }
}

/// What a refresh does with an entry after classifying its mount again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reclass {
    /// Nothing changes.
    Keep,
    /// The entry holds `FS_NOTRUST` (set now when it is not yet) with this state.
    Mark(NotrustState),
    /// `FS_NOTRUST` is cleared and the state forgotten: the service set it for
    /// a transient state only, and the mount now classifies clean.
    Lift,
}

/// The next state of an entry (audit F-F): `flagged` when it carries
/// `FS_NOTRUST`, `recorded` what this service recorded for it, `verdict` the
/// classification just made (`None`: nothing found that may be forged).
///
/// - A final reason is never classified again or replaced.
/// - A final verdict replaces the loop state and the transient state.
/// - The loop state replaces the transient state and is replaced only by a
///   final reason; neither a clean nor a transient verdict changes it.
/// - A transient verdict counts a failure; after [`TRANSIENT_RETRIES`]
///   retries it becomes final [`NotrustReason::Uninspectable`]. On an entry
///   that an earlier service generation marked (flagged, nothing recorded) it
///   is final at once, because only a mark this service made for a transient
///   state may be lifted.
/// - A clean verdict lifts only the transient state. It never clears the mark
///   of an entry that holds any other state or none.
pub const fn reclassify(flagged: bool, recorded: Option<NotrustState>, verdict: Option<NotrustReason>) -> Reclass {
    let rec_reason = match recorded {
        Some(s) => Some(s.reason),
        None => None,
    };
    if let Some(r) = rec_reason
        && r.settled()
    {
        return Reclass::Keep;
    }
    let rec_transient = matches!(rec_reason, Some(NotrustReason::UninspectableTransient));
    let rec_loop = matches!(rec_reason, Some(NotrustReason::LoopBackedUnverified));
    match verdict {
        None if rec_transient => Reclass::Lift,
        None => Reclass::Keep,
        Some(NotrustReason::UninspectableTransient) => {
            if rec_loop {
                return Reclass::Keep;
            }
            let failures = match recorded {
                Some(s) if rec_transient => s.failures.saturating_add(1),
                _ if flagged => u32::MAX, // marked by an earlier generation: never lifted
                _ => 1,
            };
            if failures > TRANSIENT_RETRIES {
                Reclass::Mark(NotrustState::first(NotrustReason::Uninspectable))
            } else {
                Reclass::Mark(NotrustState {
                    reason: NotrustReason::UninspectableTransient,
                    failures,
                })
            }
        }
        Some(r) => Reclass::Mark(NotrustState::first(r)),
    }
}

/// Owner and mode of a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileFacts {
    /// Owner uid.
    pub uid: u32,
    /// Owner gid.
    pub gid: u32,
    /// `st_mode` permission bits.
    pub mode: u32,
}

/// What a refresh does with each numbered entry ([`reclassify`]), for the
/// devices in `verdicts` only.
///
/// A device without a verdict (its mount records changed between two reads,
/// it is settled, or a lookup gave no answer: audit MF-1 of the B0-L2F audit)
/// is left out: its entry keeps its flags and state, and no transient
/// failure is counted for it.
pub fn reclass_plan<S1, S2, S3>(
    entries: &std::collections::HashMap<u32, FsEntry, S1>,
    recorded: &std::collections::HashMap<u32, NotrustState, S2>,
    verdicts: &std::collections::HashMap<u32, Option<NotrustReason>, S3>,
) -> Vec<(u32, Reclass)>
where
    S1: std::hash::BuildHasher,
    S2: std::hash::BuildHasher,
    S3: std::hash::BuildHasher,
{
    verdicts
        .iter()
        .filter_map(|(kdev, verdict)| {
            let e = entries.get(kdev)?;
            let r = reclassify(e.flags & FS_NOTRUST != 0, recorded.get(kdev).copied(), *verdict);
            (r != Reclass::Keep).then_some((*kdev, r))
        })
        .collect()
}

/// One line of `/proc/self/mountinfo`, reduced to what the filesystem table needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountRec {
    /// The mount id (the first field).
    pub mount_id: u32,
    /// `sb->s_dev` (kernel encoding).
    pub kdev: u32,
    /// Filesystem type.
    pub fstype: String,
    /// Mount point as printed (octal escapes kept).
    pub mount_point: String,
    /// Mount source as printed (a device path for block filesystems).
    pub source: String,
}

/// Parses one `/proc/self/mountinfo` line.
pub fn parse_mountinfo_line(line: &str) -> Option<MountRec> {
    let mut fields = line.split_whitespace();
    let mount_id = fields.next()?.parse().ok()?;
    let _parent = fields.next()?;
    let devs = fields.next()?;
    let _root = fields.next()?;
    let mount_point = fields.next()?.to_owned();
    // Options, then optional fields up to the "-" separator.
    for f in fields.by_ref() {
        if f == "-" {
            break;
        }
    }
    let fstype = fields.next()?.to_owned();
    let source = fields.next().unwrap_or_default().to_owned();
    let (maj, min) = devs.split_once(':')?;
    let kdev = kernel_dev(maj.parse().ok()?, min.parse().ok()?);
    Some(MountRec {
        mount_id,
        kdev,
        fstype,
        mount_point,
        source,
    })
}

/// The devices whose records are the same in two reads of the mount table.
///
/// Same means the same mount ids, types and sources (audit F-D of the B0-L2
/// M9 spot check). A device missing from either read is not in the set.
///
/// A verdict computed from the first read is applied only to these: a
/// superblock torn down in between, whose anonymous device number a new mount
/// took (a user's FUSE mount on the number of a trusted tmpfs), shows a new
/// mount id, type or source.
pub fn stable_kdevs(before: &[MountRec], after: &[MountRec]) -> std::collections::HashSet<u32> {
    fn group(mounts: &[MountRec]) -> std::collections::HashMap<u32, Vec<(u32, &str, &str)>> {
        let mut by: std::collections::HashMap<u32, Vec<(u32, &str, &str)>> = std::collections::HashMap::new();
        for m in mounts {
            by.entry(m.kdev)
                .or_default()
                .push((m.mount_id, m.fstype.as_str(), m.source.as_str()));
        }
        for v in by.values_mut() {
            v.sort_unstable();
        }
        by
    }
    let (a, b) = (group(before), group(after));
    a.iter()
        .filter(|(k, v)| b.get(*k).is_some_and(|w| w == *v))
        .map(|(k, _)| *k)
        .collect()
}

/// Which names below `/dev` the filesystem classifier may look up, decided
/// from the mount table text alone (P010 rule F-1; audit M9).
///
/// A lookup is allowed only when the topmost mount on `/dev` is a
/// `devtmpfs` and the name lies in it: not at or below any other mount
/// under `/dev` (`/dev/shm`, `/dev/mqueue`, `/dev/pts`, `/dev/hugepages`
/// and the rest), where a user may create files or mount FUSE.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DevMounts {
    /// The topmost mount on `/dev` is a `devtmpfs`.
    pub devtmpfs: bool,
    /// The device of that `devtmpfs` (kernel encoding); the `/dev` descriptor
    /// must be on it (audit F-C).
    pub kdev: Option<u32>,
    /// Mount points below `/dev`, as printed in mountinfo.
    pub sub: Vec<String>,
}

impl DevMounts {
    /// Reads the `/dev` mounts out of the parsed mount table (in mountinfo
    /// order, so the last mount on `/dev` is the topmost).
    pub fn from_mounts(mounts: &[MountRec]) -> Self {
        let top = mounts
            .iter()
            .rev()
            .find(|m| m.mount_point == "/dev")
            .filter(|m| m.fstype == "devtmpfs");
        Self {
            devtmpfs: top.is_some(),
            kdev: top.map(|m| m.kdev),
            sub: mounts
                .iter()
                .filter(|m| m.mount_point.starts_with("/dev/"))
                .map(|m| m.mount_point.clone())
                .collect(),
        }
    }

    /// Whether a descriptor whose `st_dev` is `st_dev` lies on the topmost
    /// `devtmpfs` the mount table names (audit F-C): the table is read first
    /// and `/dev` opened by path afterwards, so a mount placed on `/dev` in
    /// between would otherwise be searched.
    pub fn same_dev(&self, st_dev: u64) -> bool {
        let (major, minor) = dev_major_minor(st_dev);
        self.devtmpfs && self.kdev == Some(kernel_dev(major, minor))
    }

    /// Whether `rel` (a name relative to `/dev`) may be looked up: plain
    /// components only (no `.`, `..`, empty component or mountinfo escape),
    /// and not at or below a mount under `/dev`.
    pub fn allows(&self, rel: &str) -> bool {
        if !self.devtmpfs
            || rel.is_empty()
            || rel.contains('\\')
            || rel.split('/').any(|c| c.is_empty() || c == "." || c == "..")
        {
            return false;
        }
        let full = format!("/dev/{rel}");
        !self
            .sub
            .iter()
            .any(|mp| full == *mp || full.strip_prefix(mp.as_str()).is_some_and(|r| r.starts_with('/')))
    }
}

/// `(major, minor)` of a userspace `dev_t` (`st_dev`, `st_rdev`; glibc encoding).
pub const fn dev_major_minor(dev: u64) -> (u32, u32) {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    #[allow(clippy::cast_possible_truncation)] // both fit in 32 bits by construction
    (major as u32, minor as u32)
}

/// The userspace `dev_t` (`st_dev`, glibc encoding) of `(major, minor)`;
/// the inverse of [`dev_major_minor`].
pub const fn user_dev(major: u32, minor: u32) -> u64 {
    let (major, minor) = (major as u64, minor as u64);
    ((major & 0xffff_f000) << 32) | ((major & 0xfff) << 8) | ((minor & 0xffff_ff00) << 12) | (minor & 0xff)
}

/// Numbers the superblocks of `mounts` that `known` (the kernel-encoded
/// devices already in `fs_index`) lacks, starting after `next`.
///
/// Returns the new entries and the new `next`. Numbers only grow, so a number is
/// never given to a second superblock, even across restarts when `next` is
/// persisted (design 1.2, audit M8, G4). `notrust` classifies a mount.
pub fn assign_fs_numbers<S: std::hash::BuildHasher>(
    known: &std::collections::HashSet<u32, S>,
    mounts: &[MountRec],
    mut next: u32,
    notrust: impl Fn(&MountRec) -> bool,
) -> (Vec<(u32, FsEntry)>, u32) {
    let mut seen: std::collections::HashSet<u32> = known.iter().copied().collect();
    let mut added = Vec::new();
    for m in mounts {
        if !seen.insert(m.kdev) {
            continue;
        }
        next = next.saturating_add(1);
        let mut flags = if fs_has_gen(&m.fstype) { FS_HAS_GEN } else { 0 };
        if notrust(m) {
            flags |= FS_NOTRUST;
        }
        added.push((
            m.kdev,
            FsEntry {
                fs: next,
                flags,
                magic: fs_magic(&m.fstype),
            },
        ));
    }
    (added, next)
}

/// Drops every cached `st_dev` to `(fs, subvol)` mapping whose filesystem
/// number is no longer live (not in `live`, the numbers `fs_index` holds
/// after a refresh).
///
/// A device number outlives its superblock: a loop device mounted again, or
/// a loop partition node handed to the next image, has the same `st_dev`
/// under a new superblock and a new number (design 1.2, G4). A cached
/// mapping would keep deriving keys under the retired number, so the
/// userspace key would no longer be the kernel's.
pub fn prune_dev_map<S: std::hash::BuildHasher, T: std::hash::BuildHasher>(
    dev_map: &mut std::collections::HashMap<u64, (u32, u64), S>,
    live: &std::collections::HashSet<u32, T>,
) {
    dev_map.retain(|_, (fs, _)| live.contains(fs));
}

/// Hash of the boot id (64-bit FNV-1a), part of every tree id.
pub fn boot_id_hash(boot_id: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in boot_id.trim().bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

const fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    x
}

/// `tree_id = hash(root tgid, root start_boottime, boot id)`, never 0; the
/// same function as `tree_id_of` in `taint.bpf.c`.
pub fn tree_id_for(tgid: u32, start_boottime_ns: u64, boot_id: u64) -> u64 {
    let id = mix64(mix64(u64::from(tgid) ^ boot_id) ^ start_boottime_ns);
    if id == 0 { 1 } else { id }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_marks_round_trip_and_follow_the_runtime() {
        let runtime = ObjKey {
            fs: 3,
            generation: 7,
            subvol: 0,
            ino: 99,
        };
        let m = ImageMark {
            uid: 1000,
            runtime,
            wgen: 5,
        };
        assert_eq!(ImageMark::from_kernel_bytes(&m.to_kernel_bytes()), Some(m));
        let tv = TrustedVal {
            ctime_ns: 1,
            size: 2,
            id_bits: 0,
            uid: 1000,
            class: TrustClass::UserAllowed,
            wgen: 5,
        };
        assert!(m.trusts(1000, Some(&tv), 5));
        assert!(!m.trusts(0, Some(&tv), 5), "another uid");
        assert!(!m.trusts(1000, None, 5), "the runtime lost its trust");
        assert!(!m.trusts(1000, Some(&tv), 6), "the runtime was written since the mount");
        let later = TrustedVal { wgen: 6, ..tv };
        assert!(
            !m.trusts(1000, Some(&later), 6),
            "trusted again later, not the image that was mounted"
        );
    }

    #[test]
    fn appimage_runtimes_by_their_magic() {
        let mut head = *b"\x7fELF\x02\x01\x01\x00AI\x02";
        assert!(appimage_magic(&head));
        head[10] = 1;
        assert!(!appimage_magic(&head), "type 1 runtimes are not served images");
        assert!(!appimage_magic(b"\x7fELF\x02\x01\x01\x00\x00\x00\x00"));
        assert!(!appimage_magic(b"#!/bin/sh\nAI\x02"));
        assert!(!appimage_magic(b"\x7fELF"));
    }

    #[test]
    fn snap_images_only_for_store_revisions() {
        assert_eq!(
            snap_image_file("/snap/firefox/5091").as_deref(),
            Some("firefox_5091.snap")
        );
        assert_eq!(
            snap_image_file("/snap/core22/1722").as_deref(),
            Some("core22_1722.snap")
        );
        assert_eq!(
            snap_image_file("/snap/code_insiders/9").as_deref(),
            Some("code_insiders_9.snap")
        );
        for bad in [
            "/snap/firefox/x1",
            "/snap/firefox/current",
            "/snap/firefox/5091/usr",
            "/snap/Firefox/1",
            "/snap/../etc/1",
            "/snap/a b/1",
            "/media/snap/firefox/1",
            "/snap/firefox/",
            "/snap//1",
        ] {
            assert_eq!(snap_image_file(bad), None, "{bad}");
        }
    }

    #[test]
    fn struct_sizes_match_taint_h() {
        assert_eq!(ObjKey::default().to_kernel_bytes().len(), 24);
        let tv = TrustedVal {
            ctime_ns: 1,
            size: 2,
            id_bits: 3,
            uid: 4,
            class: TrustClass::Learned,
            wgen: 5,
        };
        assert_eq!(tv.to_kernel_bytes().len(), 40);
        assert_eq!(TrustedVal::from_kernel_bytes(&tv.to_kernel_bytes()), Some(tv));
        assert_eq!(WgenState::default().to_kernel_bytes().len(), 16);
        assert_eq!(CtlReq::default().to_kernel_bytes().len(), 48);
        assert_eq!(ProcTrust::default().to_kernel_bytes().len(), 88);
        assert_eq!(ProcTrustFb::default().to_kernel_bytes().len(), 96);
        assert_eq!(TreeState::default().to_kernel_bytes().len(), 24);
        assert_eq!(FsEntry::default().to_kernel_bytes().len(), 16);
        let ik = OpenIntentKey {
            tgid: 1,
            obj: ObjKey::default(),
        };
        assert_eq!(ik.to_kernel_bytes().len(), 32);
        assert_eq!(TaintCfg::default().to_kernel_bytes().len(), 48);
        let cfg = TaintCfg {
            tier: Tier::Tier1,
            flags: CFG_TRACE_BPRM,
            sd_tgid: 1,
            calib_tgid: 2,
            boot_id: 3,
            scope_cgroup: 4,
            generation: 5,
            storage_mode: STORAGE_FB,
            fs_next: 6,
            scope_level: 7,
        };
        assert_eq!(TaintCfg::from_kernel_bytes(&cfg.to_kernel_bytes()), Some(cfg));
    }

    #[test]
    fn ctl_request_round_trips() {
        let r = CtlReq {
            op: CTL_PROC_OR,
            tgid: 42,
            start_boottime: 9,
            tree_id: 0,
            bits: PT_HIJACKED,
            result: -116,
            out_flags: PT_HIJACKED | PT_COUNTED,
            done: true,
            out_tree: 77,
        };
        assert_eq!(CtlReq::from_kernel_bytes(&r.to_kernel_bytes()), Some(r));
        let mut lost = Vec::new();
        lost.extend_from_slice(&6u32.to_ne_bytes());
        lost.extend_from_slice(&7u32.to_ne_bytes());
        assert_eq!(lost.len(), GovLostVal::KERNEL_SIZE);
        assert_eq!(
            GovLostVal::from_kernel_bytes(&lost),
            Some(GovLostVal { tgid: 6, tid: 7 })
        );
        let key = GovLostKey {
            obj: ObjKey {
                fs: 3,
                subvol: 5,
                ino: 6,
                generation: 4,
            },
            tree_id: 0xfeed,
        };
        assert_eq!(key.to_kernel_bytes().len(), GovLostKey::KERNEL_SIZE);
        assert_eq!(GovLostKey::from_kernel_bytes(&key.to_kernel_bytes()), Some(key));
    }

    #[test]
    fn obj_key_kernel_layout_round_trips() {
        let k = ObjKey {
            fs: 3,
            subvol: 257,
            ino: 0x1122_3344_5566,
            generation: 9,
        };
        let b = k.to_kernel_bytes();
        assert_eq!(b.get(..4), Some(&3u32.to_ne_bytes()[..]));
        assert_eq!(b.get(4..8), Some(&9u32.to_ne_bytes()[..]));
        assert_eq!(b.get(8..16), Some(&257u64.to_ne_bytes()[..]));
        assert_eq!(ObjKey::from_kernel_bytes(&b), Some(k));
        assert_eq!(ObjKey::from_kernel_bytes(b.get(..23).unwrap()), None);
    }

    #[test]
    fn proc_trust_round_trips() {
        let mut p = ProcTrust {
            tree_id: 77,
            flags: PT_UNTRUSTED | PT_NETDATA,
            root_ident_slot: 5,
            ..Default::default()
        };
        p.operand_chain[7] = 0xdead;
        p.cwd_ino = 12;
        assert_eq!(ProcTrust::from_kernel_bytes(&p.to_kernel_bytes()), Some(p));
        let fb = ProcTrustFb {
            trust: p,
            start_boottime: 1_234_000_000,
        };
        assert_eq!(ProcTrustFb::from_kernel_bytes(&fb.to_kernel_bytes()), Some(fb));
    }

    #[test]
    fn governed_matches_design_mask() {
        for bit in [
            PT_UNTRUSTED,
            PT_HIJACKED,
            PT_INTERP,
            PT_NETPIPE,
            PT_PENDING_HASH,
            PT_INTERP_PENDING,
        ] {
            assert!(governed(bit), "{bit:#x}");
        }
        for bit in [
            PT_NETIO,
            PT_ROOTCRED,
            PT_NETDATA,
            PT_EXEC_UNTRUSTED,
            PT_SD_STOPPED,
            PT_PKGFILE,
            PT_OPERAND_BOUND,
            PT_NETREAD,
            PT_COUNTED,
        ] {
            assert!(!governed(bit), "{bit:#x}");
        }
        assert!(pending_only(PT_INTERP_PENDING | PT_NETDATA));
        assert!(!pending_only(PT_INTERP_PENDING | PT_UNTRUSTED));
        // B0-L2M: a memory-only image waits for its hash like an unbound operand.
        assert!(pending_only(PT_PENDING_HASH));
        assert!(pending_only(PT_PENDING_HASH | PT_INTERP_PENDING | PT_NETIO));
        assert!(!pending_only(PT_PENDING_HASH | PT_HIJACKED));
        assert!(!pending_only(PT_NETIO));
        assert!(!governed(PT_EXEC_MEMONLY));
    }

    #[test]
    fn fork_copy_follows_tr1() {
        let parent = PT_UNTRUSTED | PT_NETIO | PT_NETDATA | PT_NETREAD | PT_PKGFILE | PT_EXEC_UNTRUSTED | PT_ROOTCRED;
        assert_eq!(fork_copy(parent), PT_UNTRUSTED | PT_NETDATA | PT_ROOTCRED);
        // TR-4 (d): an unbound operand at fork governs the child.
        assert_eq!(fork_copy(PT_INTERP_PENDING), PT_INTERP);
        assert_eq!(fork_copy(PT_OPERAND_BOUND), 0);
        assert_eq!(fork_copy(PT_EXEC_MEMONLY | PT_PENDING_HASH), PT_PENDING_HASH);
        // Internal and stop markers are never inherited.
        assert_eq!(fork_copy(PT_UNTRUSTED | PT_COUNTED | PT_SD_STOPPED), PT_UNTRUSTED);
        assert_eq!(
            fork_copy(PT_UNTRUSTED | PT_SD_STOPPED | PT_STOP_GOVLOST),
            PT_UNTRUSTED,
            "a child is never born stopped"
        );
        assert_eq!(
            PT_STOP_REASONS & (PT_GOVERNED_MASK | PT_COUNTED | PT_SD_STOPPED | PT_NETREAD),
            0
        );
        assert_ne!(PT_STOP_REASONS & PT_STOP_GOVLOST, 0);
    }

    #[test]
    fn tree_state_missing_treated_as_doc_read() {
        assert_eq!(tree_flags_or_default(None), TS_DOC_READ);
        let ts = TreeState {
            flags: TS_NET_CONNECTED,
            ..Default::default()
        };
        assert_eq!(tree_flags_or_default(Some(&ts)), TS_NET_CONNECTED);
        let rt = TreeState {
            flags: TS_FROZEN,
            destructive_30s: 4,
            cgroup_id: 99,
            uid: 1000,
        };
        assert_eq!(TreeState::from_kernel_bytes(&rt.to_kernel_bytes()), Some(rt));
    }

    #[test]
    fn missing_open_intent_treated_as_read_write() {
        assert_eq!(intent_or_default(None), INTENT_READ | INTENT_WRITE);
        assert_eq!(intent_or_default(Some(INTENT_READ)), INTENT_READ);
    }

    #[test]
    fn trusted_val_checks_identity_and_grant_uid() {
        let w = WgenState { counter: 9, floor: 0 };
        let tv = TrustedVal {
            ctime_ns: 10,
            size: 20,
            id_bits: ID_INTERP,
            uid: 0,
            class: TrustClass::PackageVerified,
            wgen: 4,
        };
        assert!(tv.trusts(10, 20, 1000, w, 4));
        assert!(!tv.trusts(11, 20, 1000, w, 4), "ctime change ends the identity");
        assert!(!tv.trusts(10, 21, 1000, w, 4), "size change ends the identity");
        assert!(
            !tv.trusts(10, 20, 1000, w, 5),
            "a moved write generation ends the identity (G1)"
        );
        assert!(
            !tv.trusts(10, 20, 1000, WgenState { counter: 9, floor: 5 }, 4),
            "entries below the floor read untrusted"
        );
        let grant = TrustedVal {
            class: TrustClass::UserAllowed,
            uid: 1000,
            ..tv
        };
        assert!(grant.trusts(10, 20, 1000, w, 4));
        assert!(
            !grant.trusts(10, 20, 1001, w, 4),
            "a user grant applies to its uid only"
        );
        let root_grant = TrustedVal {
            uid: TRUST_ANY_UID,
            ..grant
        };
        assert!(root_grant.trusts(10, 20, 1001, w, 4));
        assert_eq!(TrustClass::from_u32(99), TrustClass::Untrusted);
        assert_eq!(TrustedVal::from_kernel_bytes(&grant.to_kernel_bytes()), Some(grant));
    }

    #[test]
    fn fallback_start_check_rejects_reused_pid() {
        let fb = ProcTrustFb {
            trust: ProcTrust::default(),
            start_boottime: 5_000_000_000,
        };
        assert!(fb.matches_start_ticks(500, 100));
        assert!(!fb.matches_start_ticks(501, 100));
        assert!(!fb.matches_start_ticks(500, 0));
    }

    #[test]
    fn event_decodes() {
        let ev = TaintEvent {
            ts_ns: 1,
            tree_id: 2,
            kind: EventKind::GovWritten,
            tgid: 3,
            tid: 4,
            uid: 5,
            flags: PT_UNTRUSTED,
            aux: 0,
            obj: ObjKey {
                fs: 1,
                subvol: 0,
                ino: 42,
                generation: 7,
            },
        };
        assert_eq!(TaintEvent::from_kernel_bytes(&ev.to_kernel_bytes()), Some(ev));
        assert_eq!(EventKind::from_u32(42), EventKind::Unknown(42));
        assert_eq!(TaintEvent::from_kernel_bytes(&[0u8; 10]), None);
    }

    #[test]
    fn iterator_records_decode() {
        let mut b = Vec::new();
        for (tgid, tree) in [(10u32, 0xaau64), (11, 0xbb)] {
            b.extend_from_slice(&tgid.to_ne_bytes());
            b.extend_from_slice(&PT_UNTRUSTED.to_ne_bytes());
            b.extend_from_slice(&tree.to_ne_bytes());
            b.extend_from_slice(&7u64.to_ne_bytes());
            b.extend_from_slice(&8u64.to_ne_bytes());
            b.extend_from_slice(&1000u32.to_ne_bytes());
            b.extend_from_slice(&0u32.to_ne_bytes());
        }
        b.push(0); // partial trailing record
        let recs = TrustRec::parse_all(&b);
        assert_eq!(recs.len(), 2);
        assert_eq!(recs.get(1).map(|r| (r.tgid, r.tree_id, r.uid)), Some((11, 0xbb, 1000)));

        let mut c = Vec::new();
        for v in [3u32, kernel_dev(8, 1), 0xEF53, 0o100_644] {
            c.extend_from_slice(&v.to_ne_bytes());
        }
        c.extend_from_slice(&5i64.to_ne_bytes());
        c.extend_from_slice(&6u64.to_ne_bytes());
        c.extend_from_slice(
            &ObjKey {
                fs: 2,
                subvol: 0,
                ino: 9,
                generation: 1,
            }
            .to_kernel_bytes(),
        );
        c.extend_from_slice(&1u32.to_ne_bytes());
        c.extend_from_slice(&1u32.to_ne_bytes());
        c.extend_from_slice(&2u32.to_ne_bytes());
        c.extend_from_slice(&FS_NOTRUST.to_ne_bytes());
        c.extend_from_slice(&[7u8; 16]);
        let cal = CalibRec::parse_all(&c);
        assert_eq!(cal.len(), 1);
        let r = cal.first().unwrap();
        assert_eq!(r.key.map(|k| k.ino), Some(9));
        assert!(r.trusted);
        assert_eq!((r.writers, r.fs_flags, r.uuid), (2, FS_NOTRUST, Some([7u8; 16])));
        let mut z = c.clone();
        if let Some(u) = z.get_mut(72..88) {
            u.fill(0);
        }
        assert_eq!(
            CalibRec::parse_all(&z).first().and_then(|r| r.uuid),
            None,
            "a zero UUID is no identity"
        );
    }

    #[test]
    fn no_superblock_teardown_hook_is_no_tier() {
        // Without fentry/generic_shutdown_super a stale fs_index entry could
        // match old trust in either tier: neither tier is reported, B0 is off
        // with the reason, whatever refusal the kernel would offer.
        let full = ProbeReport {
            btf: true,
            trampolines: true,
            sb_shutdown: true,
            fanotify_perm: true,
            lsm_active: true,
            lsm_prog: true,
            fmod_ret: true,
            security_path: true,
            task_storage: true,
            task_storage_recur: true,
            bpffs: true,
            link_pinning: true,
            ..Default::default()
        };
        assert_eq!(decide_tier(&full, false).tier, Tier::Tier1);
        let no_hook = ProbeReport {
            sb_shutdown: false,
            ..full
        };
        for disable_fmod_ret in [false, true] {
            let d = decide_tier(&no_hook, disable_fmod_ret);
            assert_eq!(d.tier, Tier::Off);
            assert_eq!(d.refusal, None);
            assert_eq!(d.off_reason, Some(OffReason::NoSuperblockTeardown));
            assert!(!d.path_rows, "no tier 1 path rows without tier 1");
        }
        // A kernel without trampolines reports that first: the hook probe is an fentry program too.
        let no_tramp = ProbeReport {
            trampolines: false,
            ..no_hook
        };
        assert_eq!(decide_tier(&no_tramp, false).off_reason, Some(OffReason::NoTrampolines));
    }

    #[test]
    fn tier_reported_with_and_without_lsm_bpf() {
        let base = ProbeReport {
            btf: true,
            trampolines: true,
            sb_shutdown: true,
            fanotify_perm: true,
            task_storage: true,
            task_storage_recur: true,
            bpffs: true,
            link_pinning: true,
            ..Default::default()
        };
        let lsm = ProbeReport {
            lsm_active: true,
            lsm_prog: true,
            fmod_ret: true,
            ..base
        };
        let d = decide_tier(&lsm, false);
        assert_eq!((d.tier, d.refusal), (Tier::Tier1, Some(Refusal::Lsm)));

        let fmod = ProbeReport { fmod_ret: true, ..base };
        let d = decide_tier(&fmod, false);
        assert_eq!((d.tier, d.refusal), (Tier::Tier1, Some(Refusal::FmodRet)));
        // The test switch that runs tier 2 where KC-1 holds.
        assert_eq!(decide_tier(&fmod, true).tier, Tier::Tier2);
        assert_eq!(decide_tier(&base, false).tier, Tier::Tier2);

        // LSM listed but the program does not load: not LSM tier 1.
        let broken = ProbeReport {
            lsm_active: true,
            ..base
        };
        assert_eq!(decide_tier(&broken, false).tier, Tier::Tier2);

        let no_btf = ProbeReport { btf: false, ..lsm };
        assert_eq!(decide_tier(&no_btf, false).off_reason, Some(OffReason::NoBtf));
        let no_perm = ProbeReport {
            fanotify_perm: false,
            ..lsm
        };
        assert_eq!(decide_tier(&no_perm, false).tier, Tier::Off);
        let locked = ProbeReport {
            lockdown: Lockdown::Confidentiality,
            ..lsm
        };
        assert_eq!(
            decide_tier(&locked, false).off_reason,
            Some(OffReason::LockdownConfidentiality)
        );

        let no_pin = ProbeReport {
            link_pinning: false,
            ..base
        };
        assert!(!decide_tier(&no_pin, false).persistent);
        let no_ts = ProbeReport {
            task_storage: false,
            ..base
        };
        assert!(!decide_tier(&no_ts, false).task_storage);
        // Before the 6.2 semantics a busy lookup can fail: the fallback hash (audit M7).
        let pre62 = ProbeReport {
            task_storage_recur: false,
            ..base
        };
        assert!(!decide_tier(&pre62, false).task_storage);
        let btrfs = ProbeReport {
            btrfs_mounted: true,
            ..base
        };
        assert!(!decide_tier(&btrfs, false).btrfs_key);
        // Honest status: no btrfs BTF, no kernel subvolume key, mounted or not (audit S5).
        assert!(!decide_tier(&base, false).btrfs_key);
        let btf = ProbeReport {
            btrfs_btf: true,
            ..base
        };
        assert!(decide_tier(&btf, false).btrfs_key);
    }

    #[test]
    fn lockdown_parses_selected_mode() {
        assert_eq!(
            Lockdown::parse("none [integrity] confidentiality\n"),
            Lockdown::Integrity
        );
        assert_eq!(
            Lockdown::parse("none integrity [confidentiality]\n"),
            Lockdown::Confidentiality
        );
        assert_eq!(Lockdown::parse("[none] integrity confidentiality\n"), Lockdown::None);
    }

    #[test]
    fn mountinfo_line_parses() {
        let l = "36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw,errors=continue";
        let m = parse_mountinfo_line(l);
        assert_eq!(
            m,
            Some(MountRec {
                mount_id: 36,
                kdev: kernel_dev(98, 0),
                fstype: "ext3".into(),
                mount_point: "/mnt2".into(),
                source: "/dev/root".into()
            })
        );
        let b = "50 1 0:45 / /home rw,relatime shared:2 - btrfs /dev/vda3 rw,subvol=/home";
        assert_eq!(parse_mountinfo_line(b).map(|m| m.fstype), Some("btrfs".to_owned()));
        assert_eq!(parse_mountinfo_line("garbage"), None);
        assert_eq!(kernel_dev(8, 1), (8 << 20) | 1);
        assert!(fs_has_gen("btrfs") && !fs_has_gen("tmpfs"));
        assert_eq!(fs_magic("btrfs"), BTRFS_SUPER_MAGIC);
    }

    #[test]
    fn fs_numbers_never_reused_assignment() {
        let mount = |kdev, fstype: &str| MountRec {
            mount_id: 40,
            kdev,
            fstype: fstype.into(),
            mount_point: "/m".into(),
            source: "none".into(),
        };
        let known = std::collections::HashSet::new();
        let (a, next) = assign_fs_numbers(
            &known,
            &[mount(10, "ext4"), mount(11, "overlay"), mount(10, "ext4")],
            0,
            |m| fs_type_notrust(&m.fstype),
        );
        assert_eq!(next, 2);
        assert_eq!(a.len(), 2, "one number per superblock");
        assert_eq!(a.first().map(|(_, e)| (e.fs, e.flags)), Some((1, FS_HAS_GEN)));
        assert_eq!(a.get(1).map(|(_, e)| (e.fs, e.flags)), Some((2, FS_NOTRUST)));
        // Device 10 was torn down (gone from fs_index) and a new superblock got the
        // same device: it gets a new number, never the old one.
        let known: std::collections::HashSet<u32> = std::iter::once(11).collect();
        let (b, next) = assign_fs_numbers(&known, &[mount(10, "ext4")], next, |_| false);
        assert_eq!(b.first().map(|(_, e)| e.fs), Some(3));
        assert_eq!(next, 3);
        assert_eq!(dev_major_minor(0x0803), (8, 3));
        assert_eq!(dev_major_minor((259u64 << 8) | 1), (259, 1));
    }

    #[test]
    fn calibration_matches_only_the_same_file() {
        let rec = CalibRec {
            fd: 7,
            dev: kernel_dev(8, 1),
            magic: 0xEF53,
            mode: 0o100_755,
            ctime_ns: 1_700_000_000_123_456_789,
            size: 4096,
            key: Some(ObjKey {
                fs: 3,
                subvol: 0,
                ino: 256,
                generation: 9,
            }),
            trusted: false,
            writers: 0,
            fs_flags: 0,
            uuid: None,
        };
        assert!(rec.matches_fstat(256, 1_700_000_000_123_456_789, 4096));
        // The descriptor number was reused for another file with the same inode number.
        assert!(
            !rec.matches_fstat(256, 1_700_000_000_123_456_790, 4096),
            "ctime differs"
        );
        assert!(!rec.matches_fstat(256, 1_700_000_000_123_456_789, 4097), "size differs");
        assert!(
            !rec.matches_fstat(257, 1_700_000_000_123_456_789, 4096),
            "inode differs"
        );
        let keyless = CalibRec { key: None, ..rec };
        assert!(!keyless.matches_fstat(256, 1_700_000_000_123_456_789, 4096));
    }

    #[test]
    fn dev_map_drops_numbers_no_longer_live() {
        // st_dev 0x700 (a loop device) was number 3; it was unmounted and mounted
        // again, and the refresh numbered the new superblock 5. st_dev 0x801 keeps 4.
        let mut dev_map: std::collections::HashMap<u64, (u32, u64)> =
            [(0x700, (3, 0)), (0x801, (4, 0)), (0x2a, (4, 256))]
                .into_iter()
                .collect();
        let live: std::collections::HashSet<u32> = [4, 5].into_iter().collect();
        prune_dev_map(&mut dev_map, &live);
        assert_eq!(dev_map.get(&0x700), None, "the retired number is never derived again");
        assert_eq!(dev_map.get(&0x801), Some(&(4, 0)));
        assert_eq!(
            dev_map.get(&0x2a),
            Some(&(4, 256)),
            "a subvolume of a live superblock stays"
        );
    }

    #[test]
    fn kernel_release_parses() {
        assert_eq!(parse_kernel_release("6.1.0-18-amd64\n"), Some((6, 1)));
        assert_eq!(parse_kernel_release("5.14.0-427.el9.x86_64"), Some((5, 14)));
        assert_eq!(parse_kernel_release("6.12"), Some((6, 12)));
        assert_eq!(parse_kernel_release("garbage"), None);
    }

    #[test]
    fn fuse_and_network_fs_never_trusted_classification() {
        for t in [
            "overlay",
            "fuse",
            "fuseblk",
            "fuse.sshfs",
            "nfs",
            "nfs4",
            "cifs",
            "smb3",
            "9p",
            "ceph",
            "afs",
            "virtiofs",
            "ecryptfs",
            "aufs",
            "shiftfs",
            "vfat",
            "squashfs",
            "zfs",
            "something-new",
        ] {
            assert!(fs_type_notrust(t), "{t}");
        }
        for t in TRUST_ELIGIBLE_FS {
            assert!(!fs_type_notrust(t), "{t}");
            // Every eligible type but tmpfs has a device stack to inspect.
            assert_eq!(fs_type_block_backed(t), t != "tmpfs", "{t}");
        }
        let snap = WriteSnapshot {
            key: ObjKey::default(),
            wgen: 3,
            ctime_ns: 10,
            size: 20,
        };
        assert!(snap.identity_matches(10, 20));
        assert!(!snap.identity_matches(11, 20) && !snap.identity_matches(10, 21));
    }

    #[test]
    fn dev_lookups_stay_in_devtmpfs() {
        let rec = |mp: &str, fstype: &str| MountRec {
            mount_id: 40,
            kdev: 1,
            fstype: fstype.to_owned(),
            mount_point: mp.to_owned(),
            source: "none".to_owned(),
        };
        let mounts = [
            rec("/", "ext4"),
            rec("/dev", "devtmpfs"),
            rec("/dev/shm", "tmpfs"),
            rec("/dev/pts", "devpts"),
            rec("/dev/mqueue", "mqueue"),
            rec("/dev/hugepages", "hugetlbfs"),
            rec("/dev/shm/u/f", "fuse"),
        ];
        let d = DevMounts::from_mounts(&mounts);
        assert!(d.devtmpfs);
        for ok in ["loop0", "loop0p1", "dm-3", "mapper/luks-1", "vda", "shmx", "ptsx/y"] {
            assert!(d.allows(ok), "{ok}");
        }
        for bad in [
            "shm",
            "shm/img",
            "shm/u/f/img",
            "pts/0",
            "mqueue/q",
            "hugepages/x",
            "",
            "a//b",
            "./loop0",
            "mapper/../shm/x",
            "a\\040b",
        ] {
            assert!(!d.allows(bad), "{bad:?}");
        }
        // /dev not a devtmpfs (a container's tmpfs), or overmounted: nothing.
        let tmpfs_dev = DevMounts::from_mounts(&[rec("/", "ext4"), rec("/dev", "tmpfs")]);
        assert!(!tmpfs_dev.allows("loop0"));
        let over = DevMounts::from_mounts(&[rec("/dev", "devtmpfs"), rec("/dev", "fuse")]);
        assert!(!over.allows("loop0"));
        assert!(
            !DevMounts::from_mounts(&[rec("/", "ext4")]).allows("loop0"),
            "no /dev mount"
        );
    }

    #[test]
    fn dev_descriptor_must_be_on_the_topmost_devtmpfs() {
        // Audit F-C: the `/dev` descriptor is opened after the table is read; it
        // must be on the device of the devtmpfs record the table names.
        let rec = |mp: &str, fstype: &str, kdev: u32| MountRec {
            mount_id: 40,
            kdev,
            fstype: fstype.to_owned(),
            mount_point: mp.to_owned(),
            source: "none".to_owned(),
        };
        let devtmpfs = kernel_dev(0, 5);
        let d = DevMounts::from_mounts(&[rec("/", "ext4", kernel_dev(8, 1)), rec("/dev", "devtmpfs", devtmpfs)]);
        assert_eq!(d.kdev, Some(devtmpfs));
        assert!(d.same_dev(user_dev(0, 5)), "the descriptor is on the devtmpfs");
        assert!(!d.same_dev(user_dev(0, 77)), "a mount placed on /dev after the read");
        assert!(!d.same_dev(user_dev(8, 1)));
        // The last record on /dev is the topmost: an older devtmpfs below a newer one.
        let stacked = DevMounts::from_mounts(&[
            rec("/dev", "devtmpfs", kernel_dev(0, 5)),
            rec("/dev", "devtmpfs", kernel_dev(0, 6)),
        ]);
        assert!(stacked.same_dev(user_dev(0, 6)) && !stacked.same_dev(user_dev(0, 5)));
        let tmpfs = DevMounts::from_mounts(&[rec("/dev", "tmpfs", kernel_dev(0, 5))]);
        assert_eq!(tmpfs.kdev, None);
        assert!(!tmpfs.same_dev(user_dev(0, 5)), "not a devtmpfs: nothing matches");
        // user_dev inverts dev_major_minor, large numbers included.
        for (ma, mi) in [(0, 5), (8, 1), (259, 3), (253, 300), (4095, 0xf_ffff), (511, 70_000)] {
            assert_eq!(dev_major_minor(user_dev(ma, mi)), (ma, mi));
        }
        assert_eq!(user_dev(8, 3), 0x0803);
    }

    #[test]
    fn stale_mount_records_are_not_numbered() {
        // Audit F-D: a trusted tmpfs on anonymous device 0:50 is torn down and a
        // user's FUSE mount takes the number between the two reads.
        let rec = |id: u32, kdev: u32, fstype: &str, source: &str| MountRec {
            mount_id: id,
            kdev,
            fstype: fstype.to_owned(),
            mount_point: "/run/user/1001".to_owned(),
            source: source.to_owned(),
        };
        let root = rec(20, kernel_dev(8, 1), "ext4", "/dev/sda1");
        let tmp = rec(70, kernel_dev(0, 50), "tmpfs", "tmpfs");
        let before = [root.clone(), tmp.clone()];
        assert_eq!(
            stable_kdevs(&before, &before),
            [kernel_dev(8, 1), kernel_dev(0, 50)].into_iter().collect()
        );
        let fuse = rec(71, kernel_dev(0, 50), "fuse.sshfs", "u@h:");
        let after = [root.clone(), fuse];
        assert_eq!(
            stable_kdevs(&before, &after),
            std::iter::once(kernel_dev(8, 1)).collect()
        );
        // A reused mount id with another type, and the same type from another source.
        let same_id = [root.clone(), rec(70, kernel_dev(0, 50), "fuse", "u")];
        assert!(!stable_kdevs(&before, &same_id).contains(&kernel_dev(0, 50)));
        let other_source = [root.clone(), rec(70, kernel_dev(0, 50), "tmpfs", "none")];
        assert!(!stable_kdevs(&before, &other_source).contains(&kernel_dev(0, 50)));
        // Gone in the second read; and a second mount of the same superblock.
        assert!(!stable_kdevs(&before, std::slice::from_ref(&root)).contains(&kernel_dev(0, 50)));
        let bind = [root.clone(), tmp.clone(), rec(72, kernel_dev(0, 50), "tmpfs", "tmpfs")];
        assert!(!stable_kdevs(&before, &bind).contains(&kernel_dev(0, 50)));
        // Order does not matter.
        let reordered = [tmp, root];
        assert_eq!(stable_kdevs(&before, &reordered).len(), 2);
        assert_eq!(
            parse_mountinfo_line("x 35 98:0 / /m rw - ext4 /dev/sda1 rw"),
            None,
            "a mount id that is no number"
        );
    }

    #[test]
    fn transient_uninspectable_retries_then_final() {
        use NotrustReason::{
            FsType, LoopBackedUnverified as Loop, Removable, Uninspectable, UninspectableTransient as Transient,
        };
        let st = |reason, failures| NotrustState { reason, failures };
        // A clean entry that fails a lookup: untrusted, transient, one failure.
        assert_eq!(
            reclassify(false, None, Some(Transient)),
            Reclass::Mark(st(Transient, 1))
        );
        // Retried at every refresh; a clean verdict lifts only this state.
        assert_eq!(
            reclassify(true, Some(st(Transient, 1)), Some(Transient)),
            Reclass::Mark(st(Transient, 2))
        );
        assert_eq!(reclassify(true, Some(st(Transient, 4)), None), Reclass::Lift);
        // The bound: after TRANSIENT_RETRIES retries it is final.
        let mut state = match reclassify(false, None, Some(Transient)) {
            Reclass::Mark(s) => s,
            other => panic!("{other:?}"),
        };
        for _ in 0..TRANSIENT_RETRIES {
            assert_eq!(state.reason, Transient);
            state = match reclassify(true, Some(state), Some(Transient)) {
                Reclass::Mark(s) => s,
                other => panic!("{other:?}"),
            };
        }
        assert_eq!(state, st(Uninspectable, 0), "final after the last retry");
        assert_eq!(
            reclassify(true, Some(state), None),
            Reclass::Keep,
            "final: never lifted"
        );
        assert_eq!(reclassify(true, Some(state), Some(Transient)), Reclass::Keep);
        // Other verdicts replace the transient state.
        assert_eq!(
            reclassify(true, Some(st(Transient, 2)), Some(Removable)),
            Reclass::Mark(st(Removable, 0))
        );
        assert_eq!(
            reclassify(true, Some(st(Transient, 2)), Some(Loop)),
            Reclass::Mark(st(Loop, 0))
        );
        // The loop state is replaced only by a final reason, never lifted by a refresh.
        assert_eq!(reclassify(true, Some(st(Loop, 0)), Some(Transient)), Reclass::Keep);
        assert_eq!(reclassify(true, Some(st(Loop, 0)), None), Reclass::Keep);
        assert_eq!(
            reclassify(true, Some(st(Loop, 0)), Some(FsType)),
            Reclass::Mark(st(FsType, 0))
        );
        // A mark an earlier generation made (nothing recorded) is never lifted.
        assert_eq!(reclassify(true, None, None), Reclass::Keep);
        assert_eq!(
            reclassify(true, None, Some(Transient)),
            Reclass::Mark(st(Uninspectable, 0))
        );
        assert_eq!(reclassify(true, None, Some(Loop)), Reclass::Mark(st(Loop, 0)));
        // A clean entry stays clean; a new verdict marks it.
        assert_eq!(reclassify(false, None, None), Reclass::Keep);
        assert_eq!(reclassify(false, None, Some(Loop)), Reclass::Mark(st(Loop, 0)));
        // Final reasons stay whatever the verdict.
        for v in [None, Some(Transient), Some(Loop), Some(Removable)] {
            assert_eq!(reclassify(true, Some(st(FsType, 0)), v), Reclass::Keep, "{v:?}");
        }
        // No verdict lifts anything but the transient state.
        for r in [FsType, Loop, Removable, Uninspectable] {
            assert_ne!(
                reclassify(true, Some(NotrustState::first(r)), None),
                Reclass::Lift,
                "{r:?}"
            );
        }
    }

    #[test]
    fn device_without_a_verdict_keeps_its_entry_and_count() {
        // Audit MF-1: a lookup that gave no answer (an openat2 EAGAIN a user
        // forced) leaves the device out of the verdicts. A clean entry stays
        // unflagged, and a transient entry's failure count does not move.
        let entry = |fs: u32, flags: u32| FsEntry { fs, flags, magic: 0 };
        let entries: std::collections::HashMap<u32, FsEntry> = [
            (1, entry(1, FS_HAS_GEN)),
            (2, entry(2, FS_HAS_GEN | FS_NOTRUST)),
            (3, entry(3, FS_HAS_GEN)),
        ]
        .into_iter()
        .collect();
        let transient = NotrustState {
            reason: NotrustReason::UninspectableTransient,
            failures: 3,
        };
        let recorded: std::collections::HashMap<u32, NotrustState> = std::iter::once((2, transient)).collect();
        // Device 3 classifies transient; 1 and 2 have no verdict.
        let verdicts: std::collections::HashMap<u32, Option<NotrustReason>> =
            std::iter::once((3, Some(NotrustReason::UninspectableTransient))).collect();
        let plan = reclass_plan(&entries, &recorded, &verdicts);
        assert_eq!(
            plan,
            [(
                3,
                Reclass::Mark(NotrustState::first(NotrustReason::UninspectableTransient))
            )],
            "only the device with a verdict changes"
        );
        assert_eq!(reclass_plan(&entries, &recorded, &std::collections::HashMap::new()), []);
        // With a transient verdict, device 2 counts one more failure; without one it would not.
        let verdicts: std::collections::HashMap<u32, Option<NotrustReason>> =
            std::iter::once((2, Some(NotrustReason::UninspectableTransient))).collect();
        assert_eq!(
            reclass_plan(&entries, &recorded, &verdicts),
            [(
                2,
                Reclass::Mark(NotrustState {
                    reason: NotrustReason::UninspectableTransient,
                    failures: 4
                })
            )]
        );
    }

    #[test]
    fn notrust_reason_codes_are_distinct() {
        let all = [
            NotrustReason::FsType,
            NotrustReason::LoopBackedUnverified,
            NotrustReason::Removable,
            NotrustReason::NetworkBlock,
            NotrustReason::NodeWritable,
            NotrustReason::Uninspectable,
            NotrustReason::UninspectableTransient,
        ];
        let codes: std::collections::HashSet<&str> = all.iter().map(|r| r.code()).collect();
        assert_eq!(codes.len(), all.len());
        assert_eq!(NotrustReason::LoopBackedUnverified.code(), "loop_backed_unverified");
        let liftable: Vec<NotrustReason> = all.into_iter().filter(|r| r.lifted_by_verification()).collect();
        assert_eq!(
            liftable,
            [NotrustReason::LoopBackedUnverified],
            "only the loop state is liftable"
        );
        let unsettled: Vec<NotrustReason> = all.into_iter().filter(|r| !r.settled()).collect();
        assert_eq!(
            unsettled,
            [
                NotrustReason::LoopBackedUnverified,
                NotrustReason::UninspectableTransient
            ],
            "only the loop and transient states are classified again"
        );
    }

    #[test]
    fn tree_ids_are_stable_and_nonzero() {
        let boot = boot_id_hash("1b4e28ba-2fa1-11d2-883f-0016d3cca427\n");
        assert_eq!(boot, boot_id_hash("1b4e28ba-2fa1-11d2-883f-0016d3cca427"));
        let a = tree_id_for(100, 5, boot);
        assert_ne!(a, 0);
        assert_eq!(a, tree_id_for(100, 5, boot));
        assert_ne!(a, tree_id_for(100, 6, boot), "pid reuse gives a new tree id");
        assert_ne!(a, tree_id_for(101, 5, boot));
    }
}
