//! B0 self-protection and service absence (batch B0-L2S): the kernel ABI of
//! `src/bpf/selfprot.bpf.c` and the logic that needs no privilege.
//!
//! Design `P000-B0-default-protection-design.md`, revision 6.1, section 1.11
//! (pinned state, layout migration, conservative reconstruction, heartbeat
//! and absent mode, the refusals that protect sd from tainted root, the
//! `kernel-control` and `kernel-code` sets, sysctl drift in tier 2), 1.9
//! (D-SVC, D-KCTL, D-ROOT) and 1.6 (the set data).
//!
//! The kernel side, the pinned-state executor and the service threads are in
//! `ebpf::pin` (Linux, feature `ebpf`); everything here is plain data and
//! functions, so it is tested on every platform.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::path::{Component, Path, PathBuf};

use crate::taint::{self, ObjKey, TrustedVal, WgenState};

// ── Constants of selfprot.h ─────────────────────────────────────────────────

/// Stop reason of absent mode: bit 24 of the reason bits `taint.h` reserves.
pub const PT_STOP_ABSENT: u32 = 1 << 24;

/// `sd_state.absent`: present, subject to the heartbeat.
pub const ABSENT_NONE: u32 = 0;
/// The last thread of the service exited (KC-15).
pub const ABSENT_EXIT: u32 = 1;
/// The service set it before a deliberate exit.
pub const ABSENT_DELIBERATE: u32 = 2;
/// A service started and is not ready yet (marks not in place, C1).
pub const ABSENT_STARTING: u32 = 3;
/// The recorded service called execve (S-8).
pub const ABSENT_EXEC: u32 = 4;

/// A heartbeat older than this puts absent mode in force (1 s); so does one
/// more than this in the future (S-2).
pub const HEARTBEAT_STALE_NS: u64 = 1_000_000_000;
/// How often the control thread writes the heartbeat (100 ms).
pub const HEARTBEAT_EVERY_NS: u64 = 100_000_000;

/// `sp_cfg.flags`: the governed-root socket allow list is in force.
pub const SPCF_ENFORCE_SOCKETS: u32 = 1 << 0;

/// `kcode_obj` value: the object itself.
pub const KC_EXACT: u32 = 1 << 0;
/// `kcode_obj` value: a directory and everything below it.
pub const KC_SUBTREE: u32 = 1 << 1;
/// `kcode_obj` value: `/run/initctl`, refused to governed root only.
pub const KC_SYSMGR: u32 = 1 << 2;

/// `scope_obj` value: in scope, mirror link not yet made (3.6.3).
pub const SCOPE_UNMIRRORED: u32 = 1;

/// `aux` of an `EV_TREE_NEW` raised by the reconstruction.
pub const RECON_AUX: u32 = 1;

/// Critical ring kind: a governed operation while absent (`aux`: [`AbsentOp`]).
pub const EV_SP_ABSENT: u32 = 64;
/// Critical ring kind: the exit hook put absent mode in force.
pub const EV_SP_ENTERED: u32 = 65;
/// Critical ring kind: a self-protection refusal (`aux`: [`SelfRefusal`]).
pub const EV_SP_REFUSED: u32 = 66;
/// An object-set refusal (tier 1, B0-L3); `aux` is a [`SetRefusal`].
pub const EV_SET_REFUSED: u32 = 67;

/// `sp_counters` index: processes stopped by absent mode.
pub const SPC_ABSENT_STOPS: u32 = 0;
/// `sp_counters` index: processes killed by absent mode.
pub const SPC_ABSENT_KILLS: u32 = 1;
/// `sp_counters` index: tier 1 refusals while absent.
pub const SPC_ABSENT_REFUSALS: u32 = 2;
/// `sp_counters` index: times the exit hook put absent mode in force.
pub const SPC_ABSENT_ENTERED: u32 = 3;
/// `sp_counters` index: self-protection refusals.
pub const SPC_SELF_REFUSALS: u32 = 4;
/// `sp_counters` index: `tree_created` inserts that failed.
pub const SPC_CREATED_FULL: u32 = 5;
/// `sp_counters` index: `listen_tree` inserts that failed (gap 8).
pub const SPC_LISTEN_FULL: u32 = 6;
/// `sp_counters` index: `absent_parked` inserts that failed; the process was killed instead (gap 9).
pub const SPC_PARK_FULL: u32 = 7;
/// `sp_counters` index: object-set refusals (B0-L3).
pub const SPC_SET_REFUSALS: u32 = 8;
/// Size of `sp_counters`.
pub const SPC_MAX: u32 = 12;

/// Superblock magics of the pseudo filesystems `kctl_path` names objects on.
pub const PROC_SUPER_MAGIC: u32 = 0x9fa0;
/// `sysfs`.
pub const SYSFS_MAGIC: u32 = 0x6265_6572;
/// `securityfs`.
pub const SECURITYFS_MAGIC: u32 = 0x7363_6673;
/// `binfmt_misc`.
pub const BINFMTFS_MAGIC: u32 = 0x4249_4e4d;
/// `selinuxfs`.
pub const SELINUX_MAGIC: u32 = 0xf97c_ff8c;
/// `debugfs` (S-5).
pub const DEBUGFS_MAGIC: u32 = 0x6462_6720;
/// `tracefs` (S-5).
pub const TRACEFS_MAGIC: u32 = 0x7472_6163;

/// Magic of a pseudo filesystem type `kctl_path` can name objects on.
pub fn pseudo_fs_magic(fstype: &str) -> Option<u32> {
    match fstype {
        "proc" => Some(PROC_SUPER_MAGIC),
        "sysfs" => Some(SYSFS_MAGIC),
        "securityfs" => Some(SECURITYFS_MAGIC),
        "binfmt_misc" => Some(BINFMTFS_MAGIC),
        "selinuxfs" => Some(SELINUX_MAGIC),
        "debugfs" => Some(DEBUGFS_MAGIC),
        "tracefs" => Some(TRACEFS_MAGIC),
        _ => None,
    }
}

/// `aux` of an [`EV_SP_ABSENT`] record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbsentOp {
    /// A create on a versioned filesystem (allowed, recorded).
    Create,
    /// Tier 2: write-open or `O_TRUNC` of a pre-existing file; stopped.
    StopWrite,
    /// Tier 2: unlink of a pre-existing object; stopped.
    StopUnlink,
    /// Tier 2: rename or rename-over of a pre-existing object; stopped.
    StopRename,
    /// Tier 2: access to a set object; killed.
    KillSet,
    /// Tier 2: document read after a connect; killed.
    KillDoc,
    /// A stopped process resumed by someone else wrote; killed.
    KillResumed,
    /// Tier 1 refusals.
    RefuseWrite,
    /// Tier 1.
    RefuseUnlink,
    /// Tier 1.
    RefuseRename,
    /// Tier 1.
    RefuseSet,
    /// Tier 1.
    RefuseDoc,
    /// Tier 1: `truncate(2)` or `ftruncate(2)` of a pre-existing file refused (S-1).
    RefuseTruncate,
    /// Tier 2: truncate of a pre-existing file; stopped (the cut data is not recoverable).
    StopTruncate,
    /// A process absent mode stopped was resumed by someone else; killed before it ran (S-1).
    KillParked,
    /// A value this build does not know.
    Unknown(u32),
}

impl AbsentOp {
    /// Decodes the `aux` field.
    pub const fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::Create,
            2 => Self::StopWrite,
            3 => Self::StopUnlink,
            4 => Self::StopRename,
            5 => Self::KillSet,
            6 => Self::KillDoc,
            7 => Self::KillResumed,
            8 => Self::RefuseWrite,
            9 => Self::RefuseUnlink,
            10 => Self::RefuseRename,
            11 => Self::RefuseSet,
            12 => Self::RefuseDoc,
            13 => Self::RefuseTruncate,
            14 => Self::StopTruncate,
            15 => Self::KillParked,
            other => Self::Unknown(other),
        }
    }
}

/// `aux` of an [`EV_SP_REFUSED`] record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelfRefusal {
    /// `bpf()`.
    Bpf,
    /// The prx-sd node of bpffs.
    Bpffs,
    /// A mount over a kernel filesystem.
    Mount,
    /// A `kernel-control` write.
    KernelControl,
    /// A `kernel-code` change.
    KernelCode,
    /// A cgroup v1 control file write.
    CgroupV1,
    /// Governed root to a root daemon not on the allow list.
    Socket,
    /// Governed root write-open of `/run/initctl`.
    SystemManager,
    /// Unlink or rename inside the mirror lag.
    MirrorLag,
    /// A write to a cgroup v2 file (MF-5).
    Cgroup,
    /// A write to a per-process proc file of a protected process (MF-6).
    ProcFile,
    /// `pivot_root`, a mount move or `move_mount` (MF-2).
    MountMove,
    /// A remount of a kernel filesystem (S-4).
    Remount,
    /// A value this build does not know.
    Unknown(u32),
}

impl SelfRefusal {
    /// Decodes the `aux` field.
    pub const fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::Bpf,
            2 => Self::Bpffs,
            3 => Self::Mount,
            4 => Self::KernelControl,
            5 => Self::KernelCode,
            6 => Self::CgroupV1,
            7 => Self::Socket,
            8 => Self::SystemManager,
            9 => Self::MirrorLag,
            10 => Self::Cgroup,
            11 => Self::ProcFile,
            12 => Self::MountMove,
            13 => Self::Remount,
            other => Self::Unknown(other),
        }
    }
}

// ── Byte encoding ───────────────────────────────────────────────────────────

fn rd_u32(b: &[u8], at: usize) -> Option<u32> {
    let s = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_ne_bytes(s.try_into().ok()?))
}

fn rd_u64(b: &[u8], at: usize) -> Option<u64> {
    let s = b.get(at..at.checked_add(8)?)?;
    Some(u64::from_ne_bytes(s.try_into().ok()?))
}

fn rd_i64(b: &[u8], at: usize) -> Option<i64> {
    let s = b.get(at..at.checked_add(8)?)?;
    Some(i64::from_ne_bytes(s.try_into().ok()?))
}

fn put(buf: &mut [u8], at: usize, v: &[u8]) {
    if let Some(d) = at.checked_add(v.len()).and_then(|end| buf.get_mut(at..end)) {
        d.copy_from_slice(v);
    }
}

// ── Structures of selfprot.h ────────────────────────────────────────────────

/// `struct sd_state`: heartbeat and service identity (design 1.11).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SdState {
    /// `CLOCK_MONOTONIC` of the last heartbeat; 0: none.
    pub heartbeat_ns: u64,
    /// `CLOCK_MONOTONIC` when an exit or a deliberate stop set `absent`.
    pub absent_since_ns: u64,
    /// The service leader's start time.
    pub start_boottime: u64,
    /// The service's tgid; 0: none recorded.
    pub tgid: u32,
    /// `ABSENT_*`.
    pub absent: u32,
    /// Times the exit hook put absent mode in force.
    pub absences: u64,
}

impl SdState {
    /// Size of `struct sd_state`.
    pub const KERNEL_SIZE: usize = 40;

    /// Kernel layout.
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut b = [0u8; Self::KERNEL_SIZE];
        put(&mut b, 0, &self.heartbeat_ns.to_ne_bytes());
        put(&mut b, 8, &self.absent_since_ns.to_ne_bytes());
        put(&mut b, 16, &self.start_boottime.to_ne_bytes());
        put(&mut b, 24, &self.tgid.to_ne_bytes());
        put(&mut b, 28, &self.absent.to_ne_bytes());
        put(&mut b, 32, &self.absences.to_ne_bytes());
        b
    }

    /// Parses the kernel layout.
    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        Some(Self {
            heartbeat_ns: rd_u64(b, 0)?,
            absent_since_ns: rd_u64(b, 8)?,
            start_boottime: rd_u64(b, 16)?,
            tgid: rd_u32(b, 24)?,
            absent: rd_u32(b, 28)?,
            absences: rd_u64(b, 32)?,
        })
    }
}

/// `struct sp_cfg`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpCfg {
    /// Highest system uid: listeners created by these uids are root daemons (R3-6).
    pub sys_uid_max: u32,
    /// `SPCF_*`.
    pub flags: u32,
}

impl SpCfg {
    /// Size of `struct sp_cfg`.
    pub const KERNEL_SIZE: usize = 8;

    /// Kernel layout.
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut b = [0u8; Self::KERNEL_SIZE];
        put(&mut b, 0, &self.sys_uid_max.to_ne_bytes());
        put(&mut b, 4, &self.flags.to_ne_bytes());
        b
    }
}

/// `struct kctl_key`: a pseudo-filesystem object by its path from the root of
/// its filesystem.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KctlKey {
    /// Superblock magic.
    pub magic: u32,
    /// Number of path components (0 with `hash` 0: every object of the filesystem).
    pub depth: u32,
    /// The components folded from the leaf to the root ([`fold_components`]).
    pub hash: u64,
}

impl KctlKey {
    /// Size of `struct kctl_key`.
    pub const KERNEL_SIZE: usize = 16;

    /// Kernel layout.
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut b = [0u8; Self::KERNEL_SIZE];
        put(&mut b, 0, &self.magic.to_ne_bytes());
        put(&mut b, 4, &self.depth.to_ne_bytes());
        put(&mut b, 8, &self.hash.to_ne_bytes());
        b
    }

    /// Every object of a filesystem type.
    pub const fn whole_fs(magic: u32) -> Self {
        Self {
            magic,
            depth: 0,
            hash: 0,
        }
    }
}

/// `struct sock_key`: a path socket by its directory's object key and the
/// hash of its name (R3-6).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct SockKey {
    /// The directory's object key.
    pub dir: ObjKey,
    /// [`name_hash`] of the socket's name.
    pub name_hash: u64,
}

impl SockKey {
    /// Size of `struct sock_key`.
    pub const KERNEL_SIZE: usize = 32;

    /// Kernel layout.
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut b = [0u8; Self::KERNEL_SIZE];
        put(&mut b, 0, &self.dir.to_kernel_bytes());
        put(&mut b, 24, &self.name_hash.to_ne_bytes());
        b
    }
}

/// `struct recon_rec`: one thread-group leader as `sp_recon_dump` saw it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one field per 0/1 word of struct recon_rec"
)]
pub struct ReconRec {
    /// The process.
    pub tgid: u32,
    /// Its real parent's tgid.
    pub ppid: u32,
    /// Leader start time, nanoseconds since boot.
    pub start_boottime: u64,
    /// The existing entry's tree (0 without).
    pub tree_id: u64,
    /// The existing entry's flags (0 without).
    pub flags: u32,
    /// It has an entry.
    pub has_entry: bool,
    /// Real uid.
    pub uid: u32,
    /// A kernel thread.
    pub kthread: bool,
    /// The executable has an object key.
    pub exe_has_key: bool,
    /// Writers of the executable.
    pub exe_writers: u32,
    /// The executable's object key.
    pub exe: ObjKey,
    /// The executable's ctime.
    pub exe_ctime_ns: i64,
    /// The executable's size.
    pub exe_size: u64,
    /// `FS_*` of the executable's filesystem.
    pub exe_fs_flags: u32,
    /// The executable is a regular file.
    pub exe_reg: bool,
    /// Links of the executable: 0 when it was deleted or replaced (S-3).
    pub exe_nlink: u32,
    /// Owner of the executable.
    pub exe_uid: u32,
}

impl ReconRec {
    /// Size of `struct recon_rec`.
    pub const KERNEL_SIZE: usize = 104;

    /// Parses one record.
    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        Some(Self {
            tgid: rd_u32(b, 0)?,
            ppid: rd_u32(b, 4)?,
            start_boottime: rd_u64(b, 8)?,
            tree_id: rd_u64(b, 16)?,
            flags: rd_u32(b, 24)?,
            has_entry: rd_u32(b, 28)? != 0,
            uid: rd_u32(b, 32)?,
            kthread: rd_u32(b, 36)? != 0,
            exe_has_key: rd_u32(b, 40)? != 0,
            exe_writers: rd_u32(b, 44)?,
            exe: ObjKey::from_kernel_bytes(b.get(48..72)?)?,
            exe_ctime_ns: rd_i64(b, 72)?,
            exe_size: rd_u64(b, 80)?,
            exe_fs_flags: rd_u32(b, 88)?,
            exe_reg: rd_u32(b, 92)? != 0,
            exe_nlink: rd_u32(b, 96)?,
            exe_uid: rd_u32(b, 100)?,
        })
    }

    /// Parses the iterator output.
    pub fn parse_all(b: &[u8]) -> Vec<Self> {
        b.as_chunks::<{ Self::KERNEL_SIZE }>()
            .0
            .iter()
            .filter_map(|c| Self::from_kernel_bytes(c))
            .collect()
    }
}

/// `struct recon_ent`: what `sp_recon_apply` writes into one process entry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReconEnt {
    /// Leader start time (pid reuse check).
    pub start_boottime: u64,
    /// The tree.
    pub tree_id: u64,
    /// `PT_*` bits to OR in.
    pub bits: u32,
    /// The process starts its tree.
    pub root: bool,
    /// Out: 0 applied, 1 already governed, negative errno.
    pub result: i32,
    /// Out: a program handled it.
    pub done: bool,
}

impl ReconEnt {
    /// Size of `struct recon_ent`.
    pub const KERNEL_SIZE: usize = 32;

    /// Kernel layout.
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut b = [0u8; Self::KERNEL_SIZE];
        put(&mut b, 0, &self.start_boottime.to_ne_bytes());
        put(&mut b, 8, &self.tree_id.to_ne_bytes());
        put(&mut b, 16, &self.bits.to_ne_bytes());
        put(&mut b, 20, &u32::from(self.root).to_ne_bytes());
        put(&mut b, 24, &self.result.to_ne_bytes());
        put(&mut b, 28, &u32::from(self.done).to_ne_bytes());
        b
    }

    /// Parses the kernel layout.
    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        Some(Self {
            start_boottime: rd_u64(b, 0)?,
            tree_id: rd_u64(b, 8)?,
            bits: rd_u32(b, 16)?,
            root: rd_u32(b, 20)? != 0,
            result: i32::from_ne_bytes(b.get(24..28)?.try_into().ok()?),
            done: rd_u32(b, 28)? != 0,
        })
    }
}

// ── Object sets in the kernel (B0-L3, design 1.6 and 3.2 to 3.5) ────────────

/// Set bits as the kernel keeps them (prx-sd-trust `SetMask`).
pub mod set_bits {
    /// `credential-stores` (A1).
    pub const CRED: u32 = 1 << 0;
    /// `backups` (A2).
    pub const BACKUPS: u32 = 1 << 2;
    /// `persistence` (A3).
    pub const PERSIST: u32 = 1 << 3;
    /// `security-tools` (A6).
    pub const SECTOOLS: u32 = 1 << 4;
    /// `trust-anchors` (A6).
    pub const ANCHORS: u32 = 1 << 5;
    /// `kernel-code` (A5).
    pub const KCODE: u32 = 1 << 6;
    /// `kernel-control` (A5).
    pub const KCTL: u32 = 1 << 7;
    /// A holding directory of credential stores.
    pub const HOLDING: u32 = 1 << 11;
    /// The system manager's control FIFO.
    pub const INITCTL: u32 = 1 << 12;
    /// Repository metadata (part of `trust-anchors`).
    pub const REPOMETA: u32 = 1 << 13;
    /// A directory above a `trust-anchors` member.
    pub const ANCHOR_UP: u32 = 1 << 14;
    /// A package manager's own database.
    pub const PKGDB: u32 = 1 << 15;
    /// A raw device.
    pub const RAWDEV: u32 = 1 << 16;
    /// Every set bit.
    pub const MASK: u32 = (1 << 24) - 1;
}

/// File operations of the set rules (`SOP_*`).
pub mod set_op {
    /// Open for reading.
    pub const READ: u32 = 0;
    /// Open for writing, `O_TRUNC`, truncate.
    pub const WRITE: u32 = 1;
    /// Create, mkdir, mknod, symlink.
    pub const CREATE: u32 = 2;
    /// The object a hard link names.
    pub const LINK: u32 = 3;
    /// The new name of a hard link.
    pub const LINK_INTO: u32 = 4;
    /// Unlink.
    pub const UNLINK: u32 = 5;
    /// Rmdir.
    pub const RMDIR: u32 = 6;
    /// The object renamed.
    pub const RENAME: u32 = 7;
    /// The name renamed into or over.
    pub const INTO: u32 = 8;
    /// A snapshot destruction ioctl.
    pub const IOCTL: u32 = 9;
}

/// The refusal rule of a set operation, 1 to 6 for A1 to A6 (0: none).
///
/// The copy of `set_rule` in `sets.bpf.h`, which mirrors prx-sd-trust
/// `decide.rs` (checked row by row in the tests). Precedence A1 > A6 > A5 >
/// A2 > A3.
#[allow(clippy::fn_params_excessive_bools)] // the kernel function's arguments, one each
pub const fn set_rule(s: u32, op: u32, own_created: bool, pkgfile: bool, root: bool, blockdev: bool) -> u32 {
    use set_bits as b;
    let write = op == set_op::WRITE;
    let create = op == set_op::CREATE;
    let unlink = op == set_op::UNLINK;
    let rmdir = op == set_op::RMDIR;
    let rename = op == set_op::RENAME || op == set_op::INTO;
    let link = op == set_op::LINK || op == set_op::LINK_INTO;
    let into = op == set_op::INTO || op == set_op::LINK_INTO;
    let modifies = write || create || unlink || rename || link || rmdir;
    if s & b::CRED != 0 && !own_created {
        return 1;
    }
    if s & b::HOLDING != 0 && (rename || rmdir) {
        return 1;
    }
    let own_db = pkgfile && s & b::PKGDB != 0 && s & b::REPOMETA == 0;
    if (s & b::SECTOOLS != 0 || (s & b::ANCHORS != 0 && !own_db)) && modifies {
        return 6;
    }
    if s & b::ANCHOR_UP != 0 && (rename || rmdir) {
        return 6;
    }
    if s & (b::KCODE | b::KCTL) != 0 && (write || create || rename || link) {
        return 5;
    }
    if s & b::BACKUPS != 0 && (write || unlink || rename || rmdir || link) {
        return 2;
    }
    // A raw device: any open (a read bypasses the credential set; root's
    // SG_IO writes through a read-only descriptor).
    if (blockdev || s & b::RAWDEV != 0) && (write || op == set_op::READ) {
        return 2;
    }
    if s & b::PERSIST != 0 && (write || create || into) {
        return 3;
    }
    if root && s & b::INITCTL != 0 && write {
        return 6;
    }
    0
}

/// `aux` of an [`EV_SET_REFUSED`] record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetRefusal {
    /// 1 to 6: A1 to A6.
    pub rule: u32,
    /// `set_op::*`.
    pub op: u32,
    /// The object's set bits (the low 16).
    pub bits: u32,
}

impl SetRefusal {
    /// Splits an `aux` value.
    pub const fn from_aux(aux: u32) -> Self {
        Self {
            rule: aux & 0xff,
            op: (aux >> 8) & 0xff,
            bits: aux >> 16,
        }
    }
}

/// Value of `protected_dir[obj_key]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SetDirVal {
    /// Set bits of the directory and everything below it.
    pub subtree: u32,
    /// `PD_*` flags (prx-sd-trust `setmap.rs`).
    pub flags: u32,
}

impl SetDirVal {
    /// Size of `struct set_dir_val`.
    pub const KERNEL_SIZE: usize = 8;

    /// Kernel layout.
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut b = [0u8; Self::KERNEL_SIZE];
        put(&mut b, 0, &self.subtree.to_ne_bytes());
        put(&mut b, 4, &self.flags.to_ne_bytes());
        b
    }
}

/// Key of `set_names`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetNameKey {
    /// The anchor directory.
    pub anchor: ObjKey,
    /// Components between the anchor and the name (0 to 2).
    pub depth: u32,
    /// Chain hash of those components.
    pub chain: u64,
    /// Exact, prefix, suffix or wildcard hash of the name.
    pub name: u64,
}

impl SetNameKey {
    /// Size of `struct set_name_key`.
    pub const KERNEL_SIZE: usize = 48;

    /// Kernel layout.
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut b = [0u8; Self::KERNEL_SIZE];
        put(&mut b, 0, &self.anchor.to_kernel_bytes());
        put(&mut b, 24, &self.depth.to_ne_bytes());
        put(&mut b, 32, &self.chain.to_ne_bytes());
        put(&mut b, 40, &self.name.to_ne_bytes());
        b
    }
}

/// Prefix or suffix lengths the kernel hashes (`SETS_LENS`).
pub const SETS_LENS: usize = 4;

/// The single entry of `sets_cfg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SetsCfg {
    /// 1 once the sets are loaded.
    pub loaded: u32,
    /// 1 when `set_names` holds entries.
    pub names: u32,
    /// Used entries of `prefix_lens`.
    pub n_prefix: u32,
    /// Used entries of `suffix_lens`.
    pub n_suffix: u32,
    /// Prefix lengths.
    pub prefix_lens: [u32; SETS_LENS],
    /// Suffix lengths.
    pub suffix_lens: [u32; SETS_LENS],
}

impl SetsCfg {
    /// Size of `struct sets_cfg`.
    pub const KERNEL_SIZE: usize = 48;

    /// A loaded configuration with the plan's lengths (at most [`SETS_LENS`] each).
    pub fn new(names: bool, prefix: &[u8], suffix: &[u8]) -> Self {
        let mut c = Self {
            loaded: 1,
            names: u32::from(names),
            ..Self::default()
        };
        for (slot, l) in c.prefix_lens.iter_mut().zip(prefix) {
            *slot = u32::from(*l);
            c.n_prefix += 1;
        }
        for (slot, l) in c.suffix_lens.iter_mut().zip(suffix) {
            *slot = u32::from(*l);
            c.n_suffix += 1;
        }
        c
    }

    /// Kernel layout.
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut b = [0u8; Self::KERNEL_SIZE];
        put(&mut b, 0, &self.loaded.to_ne_bytes());
        put(&mut b, 4, &self.names.to_ne_bytes());
        put(&mut b, 8, &self.n_prefix.to_ne_bytes());
        put(&mut b, 12, &self.n_suffix.to_ne_bytes());
        for (i, l) in self.prefix_lens.iter().enumerate() {
            put(&mut b, 16 + 4 * i, &l.to_ne_bytes());
        }
        for (i, l) in self.suffix_lens.iter().enumerate() {
            put(&mut b, 32 + 4 * i, &l.to_ne_bytes());
        }
        b
    }
}

/// One `set_names` entry by anchor path (prx-sd-trust `setmap::NameEntryKey`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetName {
    /// The anchor directory (a host path).
    pub anchor: PathBuf,
    /// Components between the anchor and the name.
    pub depth: u8,
    /// Chain hash of those components.
    pub chain: u64,
    /// The name's key hash.
    pub name: u64,
    /// Set bits and `NM_*` flags.
    pub value: u32,
}

/// The kernel form of the object sets with host paths (prx-sd-trust
/// `setmap::KernelPlan`; the service converts it, so this crate does not
/// depend on the trust crate).
#[derive(Debug, Clone, Default)]
pub struct SetPlan {
    /// Existing set objects and their set bits.
    pub members: Vec<(PathBuf, u32)>,
    /// `protected_dir`: `(path, subtree bits, PD_* flags)`.
    pub dirs: Vec<(PathBuf, u32, u32)>,
    /// `set_names`.
    pub names: Vec<SetName>,
    /// Prefix lengths hashed.
    pub prefix_lens: Vec<u8>,
    /// Suffix lengths hashed.
    pub suffix_lens: Vec<u8>,
    /// A limit of the resolution was reached.
    pub truncated: bool,
}

/// What a set load wrote, and what it could not name.
#[derive(Debug, Clone, Default)]
pub struct SetLoadReport {
    /// `protected_inode` entries.
    pub members: usize,
    /// `protected_dir` entries.
    pub dirs: usize,
    /// `set_names` entries.
    pub names: usize,
    /// Anchor directories.
    pub anchors: usize,
    /// Paths whose object could not be named (`partial_coverage`).
    pub unresolved: Vec<PathBuf>,
    /// The plan was truncated (`partial_coverage`).
    pub truncated: bool,
}

impl SetLoadReport {
    /// Coverage is partial (design 3.2: reported as `partial_coverage`).
    pub const fn partial(&self) -> bool {
        self.truncated || !self.unresolved.is_empty()
    }
}

// ── Heartbeat and absent mode (design 1.11) ─────────────────────────────────

/// Why absent mode is in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbsentReason {
    /// The last thread of the service exited.
    Exit,
    /// The service stopped deliberately.
    Deliberate,
    /// A service started and is not ready yet.
    Starting,
    /// The service replaced its image with execve (S-8).
    Exec,
    /// No heartbeat was ever written.
    NoHeartbeat,
    /// The heartbeat is older than [`HEARTBEAT_STALE_NS`].
    Stale,
    /// The heartbeat lies more than [`HEARTBEAT_STALE_NS`] in the future (S-2).
    Future,
    /// An `absent` value this build does not know (treated as absent).
    Unknown(u32),
}

impl fmt::Display for AbsentReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exit => f.write_str("service exited"),
            Self::Deliberate => f.write_str("service stopped"),
            Self::Starting => f.write_str("service starting"),
            Self::Exec => f.write_str("service replaced by exec"),
            Self::NoHeartbeat => f.write_str("no heartbeat"),
            Self::Stale => f.write_str("heartbeat stale"),
            Self::Future => f.write_str("heartbeat in the future"),
            Self::Unknown(v) => write!(f, "absent ({v})"),
        }
    }
}

/// The decision `sd_absent()` in `selfprot.bpf.c` takes, for `now_ns` on
/// `CLOCK_MONOTONIC`. `None`: the service is present.
pub const fn absent_reason(st: &SdState, now_ns: u64) -> Option<AbsentReason> {
    match st.absent {
        ABSENT_NONE => {}
        ABSENT_EXIT => return Some(AbsentReason::Exit),
        ABSENT_DELIBERATE => return Some(AbsentReason::Deliberate),
        ABSENT_STARTING => return Some(AbsentReason::Starting),
        ABSENT_EXEC => return Some(AbsentReason::Exec),
        other => return Some(AbsentReason::Unknown(other)),
    }
    if st.heartbeat_ns == 0 {
        return Some(AbsentReason::NoHeartbeat);
    }
    if st.heartbeat_ns > now_ns.saturating_add(HEARTBEAT_STALE_NS) {
        return Some(AbsentReason::Future);
    }
    if now_ns > st.heartbeat_ns && now_ns - st.heartbeat_ns > HEARTBEAT_STALE_NS {
        return Some(AbsentReason::Stale);
    }
    None
}

/// The phase of the service's heartbeat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeartbeatPhase {
    /// Started; absent mode stays in force until [`Heartbeat::arm`].
    Starting,
    /// Marks in place; the heartbeat runs and absent mode is clear.
    Armed,
    /// Deliberately stopped; absent mode in force.
    Exited,
}

/// The absence a start ends (for the mirror's restore points, R2-11, and status).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Absence {
    /// Why absent mode was in force when the service armed.
    pub reason: AbsentReason,
    /// `CLOCK_MONOTONIC` when it began, when the kernel or the old service recorded it.
    pub since_ns: Option<u64>,
    /// `CLOCK_MONOTONIC` when it ended.
    pub until_ns: u64,
}

/// The heartbeat state machine of the control thread (design 1.11).
///
/// Every transition returns the `sd_state` value to write; the kernel side
/// reads it (`sd_absent`) and the exit hook writes `absent` when the last
/// thread exits. Only the service writes `sd_state` while it runs; the exit
/// hook writes it only after the service's last thread is gone, so the two
/// never race.
#[derive(Debug, Clone)]
pub struct Heartbeat {
    phase: HeartbeatPhase,
    state: SdState,
    found: SdState,
}

impl Heartbeat {
    /// A starting service `tgid` (leader start time `start_boottime`) over the
    /// pinned value `found`: absent mode is (or stays) in force until
    /// [`Self::arm`]. An absence already recorded keeps its start time.
    pub const fn starting(tgid: u32, start_boottime: u64, found: SdState, now_ns: u64) -> (Self, SdState) {
        let already = absent_reason(&found, now_ns).is_some();
        let state = SdState {
            heartbeat_ns: found.heartbeat_ns,
            absent_since_ns: if already && found.absent_since_ns != 0 {
                found.absent_since_ns
            } else {
                now_ns
            },
            start_boottime,
            tgid,
            absent: ABSENT_STARTING,
            absences: found.absences,
        };
        (
            Self {
                phase: HeartbeatPhase::Starting,
                state,
                found,
            },
            state,
        )
    }

    /// The phase.
    pub const fn phase(&self) -> HeartbeatPhase {
        self.phase
    }

    /// Marks are in place: clear absent mode with the first heartbeat. Returns
    /// the value to write and the absence that ends (from the value found at
    /// start).
    pub fn arm(&mut self, now_ns: u64) -> (SdState, Absence) {
        let reason = absent_reason(&self.found, now_ns).unwrap_or(AbsentReason::Stale);
        let since = match self.found.absent {
            ABSENT_EXIT | ABSENT_DELIBERATE | ABSENT_EXEC if self.found.absent_since_ns != 0 => {
                Some(self.found.absent_since_ns)
            }
            _ if self.found.heartbeat_ns != 0 => Some(self.found.heartbeat_ns.saturating_add(HEARTBEAT_STALE_NS)),
            _ => None,
        };
        self.phase = HeartbeatPhase::Armed;
        self.state.absent = ABSENT_NONE;
        self.state.absent_since_ns = 0;
        self.state.heartbeat_ns = now_ns;
        (
            self.state,
            Absence {
                reason,
                since_ns: since,
                until_ns: now_ns,
            },
        )
    }

    /// The value one heartbeat writes; `None` unless armed.
    pub fn beat(&mut self, now_ns: u64) -> Option<SdState> {
        if self.phase != HeartbeatPhase::Armed {
            return None;
        }
        self.state.heartbeat_ns = now_ns;
        Some(self.state)
    }

    /// A deliberate exit: absent mode at once, before the fanotify groups go.
    pub const fn deliberate_exit(&mut self, now_ns: u64) -> SdState {
        self.phase = HeartbeatPhase::Exited;
        self.state.absent = ABSENT_DELIBERATE;
        self.state.absent_since_ns = now_ns;
        self.state
    }
}

// ── Path names of pseudo-filesystem objects (kernel-control) ────────────────

/// 64-bit FNV-1a over at most the first 64 bytes, as `name_hash` in
/// `selfprot.bpf.c` (a dentry name is read into a 64-byte buffer there).
pub fn name_hash(name: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    // The kernel reads the name with its terminating NUL into 64 bytes, so at
    // most 63 bytes of it are hashed.
    for &b in name.iter().take(63) {
        if b == 0 {
            break;
        }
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

/// Most path components `kctl_match` walks.
pub const KCTL_MAX_DEPTH: usize = 8;

/// Folds path components from the leaf to the root as `kctl_match` does;
/// `components` are root first. `None` when deeper than the kernel walks.
pub fn fold_components<S: AsRef<[u8]>>(components: &[S]) -> Option<(u32, u64)> {
    if components.len() > KCTL_MAX_DEPTH {
        return None;
    }
    let mut h = 0u64;
    for c in components.iter().rev() {
        h = mix64(h ^ name_hash(c.as_ref()));
    }
    Some((u32::try_from(components.len()).ok()?, h))
}

/// One path of an object set: the object, or a directory and everything below it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum SetPath {
    /// The object at this path.
    Exact(PathBuf),
    /// The directory at this path and everything below it (`dir/**`).
    Subtree(PathBuf),
}

impl SetPath {
    /// The path.
    pub fn path(&self) -> &Path {
        match self {
            Self::Exact(p) | Self::Subtree(p) => p,
        }
    }
}

/// Expands `{a,b}` alternatives (not nested), as the object-set patterns do.
pub fn expand_braces(pattern: &str) -> Option<Vec<String>> {
    let mut out = vec![String::new()];
    let mut rest = pattern;
    while let Some(open) = rest.find('{') {
        let (before, after) = rest.split_at(open);
        let after = after.get(1..)?;
        let close = after.find('}')?;
        let (inner, tail) = after.split_at(close);
        if inner.contains('{') {
            return None;
        }
        let mut next = Vec::new();
        for prefix in &out {
            for alt in inner.split(',') {
                next.push(format!("{prefix}{before}{alt}"));
            }
        }
        out = next;
        rest = tail.get(1..)?;
    }
    if rest.contains('}') {
        return None;
    }
    for s in &mut out {
        s.push_str(rest);
    }
    Some(out)
}

/// The set paths of absolute patterns: `{a,b}` expanded, a trailing `/**`
/// a subtree. Patterns with any other wildcard are returned in the second
/// list: the kernel sets name objects, not globs.
pub fn set_paths<S: AsRef<str>>(patterns: &[S]) -> (Vec<SetPath>, Vec<String>) {
    let mut out = BTreeSet::new();
    let mut skipped = Vec::new();
    for p in patterns {
        let p = p.as_ref();
        let Some(alts) = expand_braces(p) else {
            skipped.push(p.to_owned());
            continue;
        };
        for a in alts {
            let (base, subtree) = a.strip_suffix("/**").map_or((a.as_str(), false), |b| (b, true));
            if !base.starts_with('/') || base.contains(['*', '?', '[']) {
                skipped.push(a.clone());
                continue;
            }
            let path = PathBuf::from(base);
            out.insert(if subtree {
                SetPath::Subtree(path)
            } else {
                SetPath::Exact(path)
            });
        }
    }
    (out.into_iter().collect(), skipped)
}

/// One mount, as the `kernel-control` resolution needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountRoot {
    /// Where it is mounted.
    pub mount_point: PathBuf,
    /// The directory of its filesystem that is mounted there.
    pub root: PathBuf,
    /// Filesystem type.
    pub fstype: String,
}

/// Undoes the octal escapes of `/proc/self/mountinfo` (`\040` and the like).
fn unescape_mountinfo(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if c == b'\\'
            && let Some(oct) = b.get(i + 1..i + 4)
            && oct.iter().all(|d| (b'0'..=b'7').contains(d))
        {
            let v = oct.iter().fold(0u32, |acc, d| acc * 8 + u32::from(d - b'0'));
            out.push(u8::try_from(v).unwrap_or(b'?'));
            i += 4;
            continue;
        }
        out.push(c);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses `/proc/self/mountinfo` into mount points, roots and types.
pub fn parse_mount_roots(text: &str) -> Vec<MountRoot> {
    text.lines()
        .filter_map(|line| {
            let mut f = line.split_whitespace();
            let _id = f.next()?;
            let _parent = f.next()?;
            let _dev = f.next()?;
            let root = unescape_mountinfo(f.next()?);
            let mount_point = unescape_mountinfo(f.next()?);
            for x in f.by_ref() {
                if x == "-" {
                    break;
                }
            }
            let fstype = f.next()?.to_owned();
            Some(MountRoot {
                mount_point: PathBuf::from(mount_point),
                root: PathBuf::from(root),
                fstype,
            })
        })
        .collect()
}

/// Where the pseudo filesystems are mounted when the table does not say
/// (not mounted yet at sd's start; the kernel matches by type, so the entry
/// holds once they are).
const KNOWN_PSEUDO: [(&str, &str); 8] = [
    ("/proc", "proc"),
    ("/sys", "sysfs"),
    ("/sys/kernel/security", "securityfs"),
    ("/sys/fs/selinux", "selinuxfs"),
    ("/proc/sys/fs/binfmt_misc", "binfmt_misc"),
    ("/sys/kernel/debug", "debugfs"),
    ("/sys/kernel/tracing", "tracefs"),
    ("/sys/kernel/debug/tracing", "tracefs"),
];

fn components(p: &Path) -> Vec<String> {
    p.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect()
}

/// The mount that holds `path`: the longest mount point that is a prefix of
/// it; on a tie a pseudo filesystem of the mount table wins over
/// [`KNOWN_PSEUDO`], which wins over any other filesystem of the table.
fn containing_mount(path: &Path, mounts: &[MountRoot]) -> Option<MountRoot> {
    let known = KNOWN_PSEUDO.iter().map(|(mp, t)| {
        (
            1u8,
            MountRoot {
                mount_point: PathBuf::from(mp),
                root: PathBuf::from("/"),
                fstype: (*t).to_owned(),
            },
        )
    });
    let table = mounts.iter().map(|m| {
        let rank = if pseudo_fs_magic(&m.fstype).is_some() { 2u8 } else { 0 };
        (rank, m.clone())
    });
    table
        .chain(known)
        .filter(|(_, m)| path.starts_with(&m.mount_point))
        .max_by_key(|(rank, m)| (m.mount_point.components().count(), *rank))
        .map(|(_, m)| m)
}

/// The `kctl_path` keys of the `kernel-control` set (design 1.6, M12).
///
/// Exact paths are named by their path from the root of their filesystem,
/// and a subtree at the root of a pseudo filesystem as every object of that
/// type. The second list holds paths that cannot be named (not on a pseudo
/// filesystem, deeper than the kernel walks, a subtree below a filesystem
/// root).
pub fn kctl_keys(paths: &[SetPath], mounts: &[MountRoot]) -> (Vec<KctlKey>, Vec<PathBuf>) {
    let mut keys = BTreeSet::new();
    let mut unresolved = Vec::new();
    for sp in paths {
        let path = sp.path();
        let Some(m) = containing_mount(path, mounts) else {
            unresolved.push(path.to_owned());
            continue;
        };
        let Some(magic) = pseudo_fs_magic(&m.fstype) else {
            unresolved.push(path.to_owned());
            continue;
        };
        let rest = path.strip_prefix(&m.mount_point).unwrap_or(path);
        let mut comps = components(&m.root);
        comps.extend(components(rest));
        match sp {
            SetPath::Subtree(_) if comps.is_empty() => {
                keys.insert(KctlKey::whole_fs(magic));
            }
            SetPath::Subtree(_) => unresolved.push(path.to_owned()),
            SetPath::Exact(_) => match fold_components(&comps) {
                Some((depth, hash)) if depth > 0 => {
                    keys.insert(KctlKey { magic, depth, hash });
                }
                _ => unresolved.push(path.to_owned()),
            },
        }
    }
    (keys.into_iter().collect(), unresolved)
}

/// The compiled floor of the `kernel-control` set (`prx-sd-trust`,
/// `data/object-sets/kernel-control.toml`); the service passes the effective
/// set, this is the default and the test reference.
pub const KERNEL_CONTROL_FLOOR: [&str; 15] = [
    "/proc/sys/kernel/{core_pattern,modprobe,yama/ptrace_scope,kexec_load_disabled,modules_disabled,unprivileged_bpf_disabled,sysrq}",
    "/proc/sys/kernel/{poweroff_cmd,hotplug}",
    "/proc/sys/dev/tty/legacy_tiocsti",
    "/proc/sys/vm/unprivileged_userfaultfd",
    "/proc/sys/fs/binfmt_misc/**",
    "/sys/kernel/uevent_helper",
    "/sys/kernel/security/apparmor/{.load,.replace,.remove}",
    "/sys/kernel/security/ima/policy",
    "/sys/fs/selinux/{load,enforce}",
    "/proc/sysrq-trigger",
    "/proc/sys/kernel/{kptr_restrict,dmesg_restrict,perf_event_paranoid,randomize_va_space,io_uring_disabled}",
    "/proc/sys/fs/{protected_symlinks,protected_hardlinks,protected_fifos,protected_regular,suid_dumpable}",
    "/proc/sys/net/core/bpf_jit_harden",
    "/sys/kernel/debug/**",
    "/sys/kernel/tracing/**",
];

/// The compiled floor of the `kernel-code` set (`prx-sd-trust`,
/// `data/object-sets/kernel-code.toml`).
pub const KERNEL_CODE_FLOOR: [&str; 16] = [
    "/{lib,usr/lib}/modules/**",
    "/{lib,usr/lib}/firmware/**",
    "/etc/modprobe.d/**",
    "/{lib,usr/lib}/modprobe.d/**",
    "/etc/modules-load.d/**",
    "/{lib,usr/lib}/modules-load.d/**",
    "/etc/modules",
    "/etc/sysctl.conf",
    "/etc/sysctl.d/**",
    "/{lib,usr/lib}/sysctl.d/**",
    "/run/sysctl.d/**",
    "/etc/binfmt.d/**",
    "/{lib,usr/lib}/binfmt.d/**",
    "/run/binfmt.d/**",
    "/etc/request-key.conf",
    "/etc/request-key.d/**",
];

/// The governed-root allow list, the `root-allowed` class of the compiled
/// `socket-objects` set (design 1.6, 1.11, R3-6, F-5).
pub const ROOT_ALLOWED_FLOOR: [&str; 9] = [
    "/run/systemd/journal/stdout",
    "/run/systemd/journal/socket",
    "/run/systemd/journal/dev-log",
    "/dev/log",
    "/run/systemd/notify",
    "/run/nscd/socket",
    "/run/systemd/resolve/io.systemd.Resolve",
    "/run/systemd/userdb/io.systemd.UserDatabase",
    "/run/systemd/userdb/io.systemd.Multiplexer",
];

/// The system manager's control FIFO (Lead decision 3).
pub const INITCTL: &str = "/run/initctl";

/// Default highest system uid (`SYS_UID_MAX` of login.defs).
pub const SYS_UID_MAX_DEFAULT: u32 = 999;

/// `SYS_UID_MAX` from the text of `/etc/login.defs`, or the default.
pub fn sys_uid_max(login_defs: Option<&str>) -> u32 {
    login_defs
        .and_then(|t| {
            t.lines().find_map(|l| {
                let mut f = l.split_whitespace();
                (f.next() == Some("SYS_UID_MAX"))
                    .then(|| f.next())
                    .flatten()
                    .and_then(|v| v.parse().ok())
            })
        })
        .unwrap_or(SYS_UID_MAX_DEFAULT)
}

// ── Conservative reconstruction (design 1.11) ───────────────────────────────

/// Whether the executable a reconstruction record names is untrusted.
///
/// Untrusted: no key, not a regular file, open for writing, deleted or
/// replaced (no link left, S-3: the package databases keep no hash of the
/// old version, so an upgrade cannot be told from a swap), on an
/// `FS_NOTRUST` filesystem, or no current trusted entry (the kernel's
/// `file_trusted`).
pub fn exe_untrusted(rec: &ReconRec, tv: Option<&TrustedVal>, wgen: WgenState, current_wgen: u64) -> bool {
    if !rec.exe_has_key
        || !rec.exe_reg
        || rec.exe_writers > 0
        || rec.exe_nlink == 0
        || rec.exe_fs_flags & taint::FS_NOTRUST != 0
    {
        return true;
    }
    !tv.is_some_and(|tv| tv.trusts(rec.exe_ctime_ns, rec.exe_size, rec.uid, wgen, current_wgen))
}

/// One process as the reconstruction sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconProc {
    /// The process.
    pub tgid: u32,
    /// Its parent.
    pub ppid: u32,
    /// Leader start time.
    pub start_boottime: u64,
    /// A kernel thread.
    pub kthread: bool,
    /// Its executable identity is untrusted.
    pub exe_untrusted: bool,
    /// The tree of an existing governed entry.
    pub governed_tree: Option<u64>,
}

/// One process the reconstruction governs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconPlanEntry {
    /// The process.
    pub tgid: u32,
    /// Leader start time.
    pub start_boottime: u64,
    /// Its tree.
    pub tree_id: u64,
    /// It starts its tree.
    pub root: bool,
}

/// The reconstruction rule (design 1.11).
///
/// A process whose executable identity is untrusted, and every descendant of
/// it, becomes governed. A process joins its parent's tree, as a fork does (TR-1), so a tree
/// starts at each untrusted process with no governed ancestor, with the tree
/// id the kernel would have given it (`tree_id_for`). Existing governed
/// entries keep their trees and pass them down. PID 1, kernel threads and the
/// service (`exempt`) are never governed and pass nothing down. Processes
/// whose parent is gone were reparented and lost that lineage; only their
/// own identity counts.
pub fn plan_reconstruction(procs: &[ReconProc], boot_id: u64, exempt: &[u32]) -> Vec<ReconPlanEntry> {
    let by_tgid: HashMap<u32, &ReconProc> = procs.iter().map(|p| (p.tgid, p)).collect();
    let is_exempt = |p: &ReconProc| p.tgid <= 1 || p.kthread || exempt.contains(&p.tgid);
    // tree of each process after reconstruction: Some((tree, root)) or None.
    let mut memo: HashMap<u32, Option<(u64, bool)>> = HashMap::new();
    for start in procs {
        // The chain from `start` up to the first ancestor already decided.
        let mut chain = Vec::new();
        let mut cur = Some(start);
        while let Some(p) = cur {
            if memo.contains_key(&p.tgid) || chain.len() > procs.len() || chain.contains(&p.tgid) {
                break;
            }
            chain.push(p.tgid);
            cur = by_tgid.get(&p.ppid).copied().filter(|q| q.tgid != p.tgid);
        }
        // Decide top-down.
        for tgid in chain.into_iter().rev() {
            let Some(p) = by_tgid.get(&tgid).copied() else { continue };
            let decided = if is_exempt(p) {
                None
            } else if let Some(t) = p.governed_tree {
                Some((t, false))
            } else {
                let parent = by_tgid
                    .get(&p.ppid)
                    .copied()
                    .filter(|q| q.tgid != p.tgid && !is_exempt(q))
                    .and_then(|q| memo.get(&q.tgid).copied().flatten());
                match parent {
                    Some((t, _)) => Some((t, false)),
                    None if p.exe_untrusted => Some((taint::tree_id_for(p.tgid, p.start_boottime, boot_id), true)),
                    None => None,
                }
            };
            memo.insert(tgid, decided);
        }
    }
    let mut out: Vec<ReconPlanEntry> = procs
        .iter()
        .filter(|p| p.governed_tree.is_none())
        .filter_map(|p| {
            let (tree_id, root) = memo.get(&p.tgid).copied().flatten()?;
            Some(ReconPlanEntry {
                tgid: p.tgid,
                start_boottime: p.start_boottime,
                tree_id,
                root,
            })
        })
        .collect();
    out.sort_by_key(|e| e.tgid);
    out
}

// ── Layout migration (design 1.11) ──────────────────────────────────────────

/// `BPF_MAP_TYPE_RINGBUF`.
pub const MAP_TYPE_RINGBUF: u32 = 27;
/// `BPF_MAP_TYPE_SK_STORAGE`.
pub const MAP_TYPE_SK_STORAGE: u32 = 24;
/// `BPF_MAP_TYPE_TASK_STORAGE`.
pub const MAP_TYPE_TASK_STORAGE: u32 = 29;
/// `BPF_MAP_TYPE_INODE_STORAGE`.
pub const MAP_TYPE_INODE_STORAGE: u32 = 28;

/// The definition of a map, as the kernel reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MapSpec {
    /// `BPF_MAP_TYPE_*`.
    pub map_type: u32,
    /// Key size.
    pub key_size: u32,
    /// Value size.
    pub value_size: u32,
    /// Capacity.
    pub max_entries: u32,
    /// `BPF_F_*`.
    pub map_flags: u32,
}

/// How one map of the new layout is obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapAction {
    /// The old map object is pinned under the new layout and used as is.
    Reuse,
    /// The map is new: created empty.
    Create,
    /// Created anew; every entry copied, values converted.
    Copy(ValueConversion),
    /// Created anew; the old content cannot be copied and is drained or
    /// rebuilt (ring buffers, socket storage).
    Recreate,
}

/// How an old value becomes a new one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueConversion {
    /// Byte for byte.
    Same,
    /// The struct grew at its end: the old bytes, then zeros (the ABI only
    /// ever appends fields).
    Extend {
        /// Old value size.
        from: u32,
        /// New value size.
        to: u32,
    },
}

/// Why a migration cannot run (the old programs and maps stay in force).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MigrateError {
    /// The map type changed.
    TypeChanged(String),
    /// The key changed size.
    KeyChanged(String),
    /// The value shrank.
    ValueShrank(String),
}

impl fmt::Display for MigrateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TypeChanged(m) => write!(f, "map {m}: type changed"),
            Self::KeyChanged(m) => write!(f, "map {m}: key size changed"),
            Self::ValueShrank(m) => write!(f, "map {m}: value shrank"),
        }
    }
}

impl std::error::Error for MigrateError {}

/// The action for map `name`, from its old definition (if pinned) and the
/// new one (design 1.11, upgrade with a new map layout).
pub fn plan_map(name: &str, old: Option<&MapSpec>, new: &MapSpec) -> Result<MapAction, MigrateError> {
    let Some(old) = old else {
        return Ok(MapAction::Create);
    };
    if LAYOUT_CONFIG.contains(&name) {
        return Ok(MapAction::Create);
    }
    if old == new && !NEVER_REUSED.contains(&name) {
        return Ok(MapAction::Reuse);
    }
    if old.map_type != new.map_type {
        return Err(MigrateError::TypeChanged(name.to_owned()));
    }
    if matches!(new.map_type, MAP_TYPE_RINGBUF | MAP_TYPE_SK_STORAGE) {
        return Ok(MapAction::Recreate);
    }
    if old.key_size != new.key_size {
        return Err(MigrateError::KeyChanged(name.to_owned()));
    }
    match old.value_size.cmp(&new.value_size) {
        std::cmp::Ordering::Equal => Ok(MapAction::Copy(ValueConversion::Same)),
        std::cmp::Ordering::Less => Ok(MapAction::Copy(ValueConversion::Extend {
            from: old.value_size,
            to: new.value_size,
        })),
        std::cmp::Ordering::Greater => Err(MigrateError::ValueShrank(name.to_owned())),
    }
}

/// Version of the pinned map layout; its maps and structs are recorded in
/// `src/bpf/layouts/v<L>.toml` and checked by `tests/layout_abi.rs`
/// (migration design Part A: append-only).
///
/// 2: write generation, `gov_lost`, `tree_cgroup`, `fs_retired`, the 48-byte
/// `taint_cfg` (fix round 2). 3: `gov_lost` keyed by object and tree, the
/// write-generation table sized from `trusted_inode` (fix round 3); the
/// self-protection, memory and network maps of B0-L2S, L2M and L7N.
pub const LAYOUT_VERSION: u32 = 3;

/// Maps a layout never shares with another, even with an identical definition.
///
/// Migration design section 1, Part A: each layout gates on its own
/// configuration, keeps its own service record and rings, and counts its own
/// tree members, so attaching a new layout never switches the old one off
/// and a double-applied count never reaches the other.
pub const NEVER_REUSED: [&str; 9] = [
    "taint_cfg",
    "sp_cfg",
    "sd_state",
    "crit_ring",
    "mem_ring",
    "net_ring",
    "counters",
    "sp_counters",
    "tree_members",
];

/// The configuration and service record of a layout: written by the start
/// of that layout, never copied from another (a copy would bring the old
/// generation number and service record along).
pub const LAYOUT_CONFIG: [&str; 3] = ["taint_cfg", "sp_cfg", "sd_state"];

/// Offsets of the frozen prefix of `struct taint_cfg` (Part A): a later
/// layout appends only, so a successor service writes `sd_tgid` into an older
/// layout and sets `generation` to 0 to turn it off.
pub const TAINT_CFG_SD_TGID_AT: usize = 8;
/// See [`TAINT_CFG_SD_TGID_AT`].
pub const TAINT_CFG_GENERATION_AT: usize = 32;

/// `value` with its first bytes replaced by `prefix`: a write of a frozen
/// prefix into another layout's (equal or larger) value. `None` when the
/// value is shorter than the prefix.
pub fn with_prefix(value: &[u8], prefix: &[u8]) -> Option<Vec<u8>> {
    let mut out = value.to_vec();
    out.get_mut(..prefix.len())?.copy_from_slice(prefix);
    Some(out)
}

/// The layout directories newer than `current` that hold pinned maps (a
/// downgrade: never migrated or unpinned, migration design section 5).
pub fn newer_layouts<S: AsRef<str>>(entries: &[S], current: u32, with_maps: impl Fn(&str) -> bool) -> Vec<u32> {
    let mut out: Vec<u32> = entries
        .iter()
        .filter_map(|e| {
            let name = e.as_ref();
            let v: u32 = name.strip_prefix('v')?.parse().ok()?;
            (v > current && with_maps(name)).then_some(v)
        })
        .collect();
    out.sort_unstable();
    out
}

/// Degraded row D-KCTL (bit 14 of A29d).
pub const D_KCTL: u32 = 1 << 14;
/// Degraded row D-ROOT (bit 16): tier 1 refusals that protect sd from
/// governed root are missing.
pub const D_ROOT: u32 = 1 << 16;
/// Degraded row D-SVC (bit 17): self-protection did not load; absent mode
/// and the heartbeat are not enforced.
pub const D_SVC: u32 = 1 << 17;
/// Degraded row D-MIGRATE (bit 24): another map layout was found; this start
/// did not carry its state (fresh start with reconstruction), or a newer
/// layout is left attached (downgrade).
pub const D_MIGRATE: u32 = 1 << 24;

/// What a start found about self-protection and the layouts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpDegraded {
    /// The self-protection object is loaded and attached.
    pub loaded: bool,
    /// The runtime runs at tier 1.
    pub tier1: bool,
    /// Tier 1 links of the object that are not attached.
    pub missing_tier1: Vec<&'static str>,
    /// The older layout this start did not migrate.
    pub migrate_from: Option<u32>,
    /// Newer layouts left attached.
    pub newer: Vec<u32>,
    /// Tier 2 drift that could not be restored.
    pub drift_unrestored: bool,
}

impl SpDegraded {
    /// The A29d rows (`D_*` bits).
    pub const fn rows(&self) -> u32 {
        let mut r = 0;
        if !self.loaded {
            r |= D_SVC;
            if self.tier1 {
                r |= D_ROOT;
            }
        } else if self.tier1 && !self.missing_tier1.is_empty() {
            r |= D_ROOT;
        }
        if self.migrate_from.is_some() || !self.newer.is_empty() {
            r |= D_MIGRATE;
        }
        if self.drift_unrestored {
            r |= D_KCTL;
        }
        r
    }
}

/// Plans every map of the new layout; any error aborts the whole migration.
pub fn plan_layout<S: std::hash::BuildHasher, T: std::hash::BuildHasher>(
    old: &HashMap<String, MapSpec, S>,
    new: &HashMap<String, MapSpec, T>,
) -> Result<Vec<(String, MapAction)>, MigrateError> {
    let mut out = Vec::with_capacity(new.len());
    let mut names: Vec<&String> = new.keys().collect();
    names.sort();
    for name in names {
        let Some(spec) = new.get(name) else { continue };
        out.push((name.clone(), plan_map(name, old.get(name), spec)?));
    }
    Ok(out)
}

/// Converts one value.
pub fn convert_value(old: &[u8], conv: ValueConversion) -> Option<Vec<u8>> {
    match conv {
        ValueConversion::Same => Some(old.to_vec()),
        ValueConversion::Extend { from, to } => {
            if old.len() != usize::try_from(from).ok()? {
                return None;
            }
            let mut v = old.to_vec();
            v.resize(usize::try_from(to).ok()?, 0);
            Some(v)
        }
    }
}

/// The layout directory to migrate from: the highest `v<k>` below `current`
/// that holds pinned maps (`with_maps`).
pub fn migration_source<S: AsRef<str>>(entries: &[S], current: u32, with_maps: impl Fn(&str) -> bool) -> Option<u32> {
    entries
        .iter()
        .filter_map(|e| {
            let name = e.as_ref();
            let v: u32 = name.strip_prefix('v')?.parse().ok()?;
            (v < current && with_maps(name)).then_some(v)
        })
        .max()
}

/// Merges a copied process entry into the entry the new programs may already
/// have made after the flip: flags united, the new tree kept when set.
pub const fn merge_proc_trust(old: taint::ProcTrust, new: Option<taint::ProcTrust>) -> taint::ProcTrust {
    match new {
        None => old,
        Some(mut n) => {
            n.flags |= old.flags;
            if n.tree_id == 0 {
                n.tree_id = old.tree_id;
                n.root_ident_slot = old.root_ident_slot;
            }
            n
        }
    }
}

// ── Tree stops across a restart (B0-L4 interface) ──────────────────────────

/// The trees a tree stop (B0-L4, `TS_STOPPING`) was in progress for.
///
/// From `(tree_id, flags)` pairs: after a restart or a reconstruction each is
/// queued for stopping again, since the stopper that marked it is gone.
pub fn stopping_trees(states: &[(u64, u32)]) -> Vec<u64> {
    let mut out: Vec<u64> = states
        .iter()
        .filter(|(_, flags)| flags & taint::TS_STOPPING != 0)
        .map(|(tree, _)| *tree)
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// How a start found its pinned state (design 1.11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartKind {
    /// Pinned state of the same layout: no taint lost.
    Restarted,
    /// Pinned state of an older layout, migrated.
    Migrated {
        /// The old layout.
        from: u32,
    },
    /// No pinned state: conservative reconstruction is due.
    Fresh,
}

// ── Sysctl drift in tier 2 (design 1.11, D-KCTL) ────────────────────────────

/// The `kernel-control` members whose value the tier 2 drift check records
/// and restores.
///
/// These are the writable values of the set; `binfmt_misc` entries are
/// checked by name, and the action files of the security modules (`.load`,
/// `policy`, `enforce`) have no value to restore.
pub const DRIFT_FILES: [&str; 12] = [
    "/proc/sys/kernel/core_pattern",
    "/proc/sys/kernel/modprobe",
    "/proc/sys/kernel/yama/ptrace_scope",
    "/proc/sys/kernel/kexec_load_disabled",
    "/proc/sys/kernel/modules_disabled",
    "/proc/sys/kernel/unprivileged_bpf_disabled",
    "/proc/sys/kernel/sysrq",
    "/proc/sys/kernel/poweroff_cmd",
    "/proc/sys/kernel/hotplug",
    "/proc/sys/dev/tty/legacy_tiocsti",
    "/proc/sys/vm/unprivileged_userfaultfd",
    "/sys/kernel/uevent_helper",
];

/// `binfmt_misc` control files that are not registered formats.
pub const BINFMT_CONTROL: [&str; 2] = ["register", "status"];

/// The tier 2 drift check (design 1.11): every 10 s and at each tier probe.
pub const DRIFT_EVERY_SECS: u64 = 10;

/// The values recorded at start.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DriftBaseline {
    /// File and its value (trimmed).
    pub values: Vec<(PathBuf, String)>,
    /// Registered `binfmt_misc` formats.
    pub binfmt: BTreeSet<String>,
}

/// One change the drift check found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Drift {
    /// A value changed.
    Value {
        /// The file.
        path: PathBuf,
        /// The recorded value.
        was: String,
        /// The value found.
        now: String,
    },
    /// A `binfmt_misc` format registered after the start.
    Binfmt(String),
}

/// The changes between the baseline and what is found now. A file that can
/// no longer be read is not a change (the check reports it separately).
pub fn diff_drift(
    base: &DriftBaseline,
    now_values: &[(PathBuf, Option<String>)],
    now_binfmt: &BTreeSet<String>,
) -> Vec<Drift> {
    let mut out = Vec::new();
    for (path, was) in &base.values {
        let Some((_, Some(now))) = now_values.iter().find(|(p, _)| p == path) else {
            continue;
        };
        if now != was {
            out.push(Drift::Value {
                path: path.clone(),
                was: was.clone(),
                now: now.clone(),
            });
        }
    }
    for name in now_binfmt.difference(&base.binfmt) {
        out.push(Drift::Binfmt(name.clone()));
    }
    out
}

/// Registered `binfmt_misc` formats among directory entry names.
pub fn binfmt_formats<S: AsRef<str>>(names: &[S]) -> BTreeSet<String> {
    names
        .iter()
        .map(AsRef::as_ref)
        .filter(|n| !BINFMT_CONTROL.contains(n))
        .map(str::to_owned)
        .collect()
}

#[cfg(target_os = "linux")]
mod io {
    //! The drift check's file access (plain reads and writes of `/proc/sys`,
    //! `/sys/kernel` and `binfmt_misc`).

    use super::{BTreeSet, DRIFT_FILES, Drift, DriftBaseline, PathBuf, binfmt_formats, diff_drift};
    use std::path::Path;

    /// Where `binfmt_misc` is mounted.
    pub const BINFMT_DIR: &str = "/proc/sys/fs/binfmt_misc";

    fn read_value(p: &Path) -> Option<String> {
        std::fs::read_to_string(p).ok().map(|s| s.trim().to_owned())
    }

    fn read_binfmt(dir: &Path) -> BTreeSet<String> {
        let names: Vec<String> = std::fs::read_dir(dir).map_or_else(
            |_| Vec::new(),
            |rd| {
                rd.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            },
        );
        binfmt_formats(&names)
    }

    /// Records the current values (at start).
    pub fn record_baseline() -> DriftBaseline {
        DriftBaseline {
            values: DRIFT_FILES
                .iter()
                .filter_map(|f| {
                    let p = PathBuf::from(f);
                    read_value(&p).map(|v| (p, v))
                })
                .collect(),
            binfmt: read_binfmt(Path::new(BINFMT_DIR)),
        }
    }

    /// The result of one drift check.
    #[derive(Debug, Default)]
    pub struct DriftCheck {
        /// Changes found.
        pub found: Vec<Drift>,
        /// Changes that could not be undone, with the error.
        pub failed: Vec<(Drift, String)>,
    }

    /// Checks every recorded value and restores what changed.
    ///
    /// A changed value is written back, a format registered since the start is removed
    /// (`-1`). One-way switches (`modules_disabled`, `kexec_load_disabled`)
    /// only move towards the safe value, so their restore fails and is
    /// reported (design 1.11, D-KCTL).
    pub fn check_and_restore(base: &DriftBaseline) -> DriftCheck {
        let now_values: Vec<(PathBuf, Option<String>)> =
            base.values.iter().map(|(p, _)| (p.clone(), read_value(p))).collect();
        let found = diff_drift(base, &now_values, &read_binfmt(Path::new(BINFMT_DIR)));
        let mut failed = Vec::new();
        for d in &found {
            let r = match d {
                Drift::Value { path, was, .. } => std::fs::write(path, format!("{was}\n")),
                Drift::Binfmt(name) => std::fs::write(Path::new(BINFMT_DIR).join(name), "-1"),
            };
            if let Err(e) = r {
                failed.push((d.clone(), e.to_string()));
            }
        }
        DriftCheck { found, failed }
    }
}

#[cfg(target_os = "linux")]
pub use io::{BINFMT_DIR, DriftCheck, check_and_restore, record_baseline};

// ── Unpinning without following symlinks (MF-1) ─────────────────────────────

#[cfg(unix)]
pub mod unpin {
    //! Removal of a pinned tree that never follows a symlink.
    //!
    //! A path walk (`read_dir`, `remove_file` on joined paths) follows a
    //! symlink planted inside the tree, so an unpin could remove files
    //! anywhere sd can write. Here the root is reached one component at a
    //! time with `O_NOFOLLOW`, every entry is classified with
    //! `fstatat(AT_SYMLINK_NOFOLLOW)` relative to its directory's descriptor,
    //! a non-directory (a pin, or a symlink) is removed by name with
    //! `unlinkat`, and a directory is entered only through `openat` with
    //! `O_NOFOLLOW`. On Linux each directory of the tree must be on bpffs
    //! when `bpffs_only` is set.

    use nix::dir::Dir;
    use nix::errno::Errno;
    use nix::fcntl::{AtFlags, OFlag, openat};
    use nix::sys::stat::{Mode, SFlag, fstatat};
    use nix::unistd::{UnlinkatFlags, unlinkat};
    use std::ffi::{CStr, OsStr};
    use std::os::fd::{AsFd as _, AsRawFd as _, FromRawFd as _, OwnedFd};
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::{Component, Path};

    /// Deepest directory level below the root that is entered.
    pub const MAX_DEPTH: u32 = 16;

    fn dir_flags() -> OFlag {
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC
    }

    fn open_dir(at: Option<&OwnedFd>, name: &OsStr) -> nix::Result<OwnedFd> {
        let fd = openat(
            at.map(std::os::fd::AsRawFd::as_raw_fd),
            name,
            dir_flags(),
            Mode::empty(),
        )?;
        // SAFETY: openat returned a new descriptor that nothing else owns.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    #[cfg(target_os = "linux")]
    fn check_fs(fd: &OwnedFd, bpffs_only: bool) -> nix::Result<()> {
        if !bpffs_only {
            return Ok(());
        }
        let st = nix::sys::statfs::fstatfs(fd.as_fd())?;
        if st.filesystem_type() == nix::sys::statfs::BPF_FS_MAGIC {
            Ok(())
        } else {
            Err(Errno::EXDEV)
        }
    }

    #[cfg(not(target_os = "linux"))]
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the same signature as the Linux check, which fails off bpffs"
    )]
    fn check_fs(fd: &OwnedFd, bpffs_only: bool) -> nix::Result<()> {
        let _ = (fd.as_fd(), bpffs_only);
        Ok(())
    }

    fn is_dir(at: &OwnedFd, name: &CStr) -> nix::Result<bool> {
        let st = fstatat(Some(at.as_raw_fd()), name, AtFlags::AT_SYMLINK_NOFOLLOW)?;
        Ok(SFlag::from_bits_truncate(st.st_mode) & SFlag::S_IFMT == SFlag::S_IFDIR)
    }

    /// Removes the entry `name` of the directory `at`, and below it.
    fn remove_at(at: &OwnedFd, name: &CStr, depth: u32, bpffs_only: bool) -> nix::Result<()> {
        if !is_dir(at, name)? {
            return unlinkat(Some(at.as_raw_fd()), name, UnlinkatFlags::NoRemoveDir);
        }
        if depth >= MAX_DEPTH {
            return Err(Errno::ELOOP);
        }
        let dir = open_dir(Some(at), OsStr::from_bytes(name.to_bytes()))?;
        check_fs(&dir, bpffs_only)?;
        empty_dir(&dir, depth.saturating_add(1), bpffs_only)?;
        unlinkat(Some(at.as_raw_fd()), name, UnlinkatFlags::RemoveDir)
    }

    fn empty_dir(dir: &OwnedFd, depth: u32, bpffs_only: bool) -> nix::Result<()> {
        let names: Vec<std::ffi::CString> = {
            let dup = dir
                .try_clone()
                .map_err(|e| Errno::from_raw(e.raw_os_error().unwrap_or(0)))?;
            let mut d = Dir::from_fd(std::os::fd::IntoRawFd::into_raw_fd(dup))?;
            d.iter()
                .filter_map(Result::ok)
                .map(|e| e.file_name().to_owned())
                .filter(|n| n.to_bytes() != b"." && n.to_bytes() != b"..")
                .collect()
        };
        for n in names {
            match remove_at(dir, &n, depth, bpffs_only) {
                Ok(()) | Err(Errno::ENOENT) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Unpins `path` and everything below it (a pin, or a directory of pins
    /// and directories) without following any symlink, its own components
    /// included. A missing `path` is not an error.
    ///
    /// # Errors
    ///
    /// A component of `path` that is a symlink (`ELOOP`), a directory of the
    /// tree that is not on bpffs with `bpffs_only` (`EXDEV`, Linux), a tree
    /// deeper than [`MAX_DEPTH`], or a failed removal.
    pub fn unpin_tree(path: &Path, bpffs_only: bool) -> std::io::Result<()> {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(std::io::Error::from_raw_os_error(Errno::EINVAL as i32));
        };
        let mut at = open_dir(None, OsStr::new("/")).map_err(std::io::Error::from)?;
        for c in parent.components() {
            match c {
                Component::RootDir => {}
                Component::Normal(n) => match open_dir(Some(&at), n) {
                    Ok(fd) => at = fd,
                    Err(Errno::ENOENT) => return Ok(()),
                    Err(e) => return Err(e.into()),
                },
                _ => return Err(std::io::Error::from_raw_os_error(Errno::EINVAL as i32)),
            }
        }
        let name = std::ffi::CString::new(name.as_bytes())
            .map_err(|_| std::io::Error::from_raw_os_error(Errno::EINVAL as i32))?;
        if is_dir(&at, &name).is_ok_and(|d| d) {
            let dir = open_dir(Some(&at), OsStr::from_bytes(name.to_bytes())).map_err(std::io::Error::from)?;
            check_fs(&dir, bpffs_only).map_err(std::io::Error::from)?;
        }
        match remove_at(&at, &name, 0, bpffs_only) {
            Ok(()) | Err(Errno::ENOENT) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::taint::{ProcTrust, TrustClass};

    #[test]
    fn struct_sizes_match_selfprot_h() {
        assert_eq!(SdState::default().to_kernel_bytes().len(), 40);
        assert_eq!(SpCfg::default().to_kernel_bytes().len(), 8);
        assert_eq!(KctlKey::default().to_kernel_bytes().len(), 16);
        assert_eq!(SockKey::default().to_kernel_bytes().len(), 32);
        assert_eq!(ReconEnt::default().to_kernel_bytes().len(), 32);
        assert_eq!(ReconRec::KERNEL_SIZE, 104);
        assert_eq!(PT_STOP_ABSENT & taint::PT_STOP_REASONS, PT_STOP_ABSENT);
        assert_eq!(PT_STOP_ABSENT & taint::PT_STOP_GOVLOST, 0);
        assert_eq!(
            PT_STOP_ABSENT & taint::PT_FORK_NOCOPY,
            PT_STOP_ABSENT,
            "never inherited at fork"
        );
    }

    #[test]
    fn sd_state_round_trips() {
        let s = SdState {
            heartbeat_ns: 1,
            absent_since_ns: 2,
            start_boottime: 3,
            tgid: 4,
            absent: ABSENT_EXIT,
            absences: 6,
        };
        assert_eq!(SdState::from_kernel_bytes(&s.to_kernel_bytes()), Some(s));
        assert_eq!(SdState::from_kernel_bytes(&[0; 39]), None);
        let e = ReconEnt {
            start_boottime: 9,
            tree_id: 8,
            bits: taint::PT_UNTRUSTED,
            root: true,
            result: -12,
            done: true,
        };
        assert_eq!(ReconEnt::from_kernel_bytes(&e.to_kernel_bytes()), Some(e));
    }

    #[test]
    fn recon_records_parse() {
        let mut b = vec![0u8; ReconRec::KERNEL_SIZE * 2];
        b[0..4].copy_from_slice(&42u32.to_ne_bytes());
        b[4..8].copy_from_slice(&7u32.to_ne_bytes());
        b[28..32].copy_from_slice(&1u32.to_ne_bytes());
        b[56..64].copy_from_slice(&99u64.to_ne_bytes()); // exe.subvol
        b[88..92].copy_from_slice(&taint::FS_NOTRUST.to_ne_bytes());
        b[96..100].copy_from_slice(&2u32.to_ne_bytes());
        b[100..104].copy_from_slice(&1000u32.to_ne_bytes());
        let recs = ReconRec::parse_all(&b);
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].tgid, 42);
        assert_eq!(recs[0].ppid, 7);
        assert!(recs[0].has_entry);
        assert_eq!(recs[0].exe.subvol, 99);
        assert_eq!(recs[0].exe_fs_flags, taint::FS_NOTRUST);
        assert_eq!((recs[0].exe_nlink, recs[0].exe_uid), (2, 1000));
        assert_eq!(ReconRec::parse_all(&b[..150]).len(), 1, "a partial record is dropped");
    }

    // ── Heartbeat ──

    #[test]
    fn absent_reasons_follow_the_kernel_rule() {
        let present = SdState {
            heartbeat_ns: 10_000_000_000,
            tgid: 5,
            ..SdState::default()
        };
        assert_eq!(absent_reason(&present, 10_000_000_000), None);
        assert_eq!(absent_reason(&present, 10_999_999_999), None);
        assert_eq!(
            absent_reason(&present, 11_000_000_000),
            None,
            "exactly 1 s is not stale"
        );
        assert_eq!(absent_reason(&present, 11_000_000_001), Some(AbsentReason::Stale));
        assert_eq!(absent_reason(&SdState::default(), 5), Some(AbsentReason::NoHeartbeat));
        for (v, r) in [
            (ABSENT_EXIT, AbsentReason::Exit),
            (ABSENT_DELIBERATE, AbsentReason::Deliberate),
            (ABSENT_STARTING, AbsentReason::Starting),
            (ABSENT_EXEC, AbsentReason::Exec),
            (77, AbsentReason::Unknown(77)),
        ] {
            let s = SdState { absent: v, ..present };
            assert_eq!(absent_reason(&s, 10_000_000_000), Some(r));
        }
        // A heartbeat up to 1 s ahead is not stale; further ahead it was not
        // written by a running service (S-2).
        assert_eq!(absent_reason(&present, 9_000_000_000), None);
        assert_eq!(absent_reason(&present, 8_999_999_999), Some(AbsentReason::Future));
        assert_eq!(absent_reason(&present, 1), Some(AbsentReason::Future));
    }

    #[test]
    fn heartbeat_not_stale_after_suspend() {
        // CLOCK_MONOTONIC does not advance during suspend: a heartbeat written
        // just before a suspend of any length is as fresh after it as the
        // monotonic distance says.
        let mut hb = Heartbeat::starting(10, 20, SdState::default(), 1_000).0;
        let (armed, _) = hb.arm(5_000_000_000);
        let before_suspend = hb.beat(5_050_000_000).unwrap();
        assert_eq!(armed.absent, ABSENT_NONE);
        // After resume the monotonic clock reads 30 ms later, whatever the wall clock did.
        assert_eq!(absent_reason(&before_suspend, 5_080_000_000), None);
    }

    #[test]
    fn heartbeat_state_machine() {
        let found = SdState {
            heartbeat_ns: 100,
            absent_since_ns: 200,
            start_boottime: 1,
            tgid: 2,
            absent: ABSENT_EXIT,
            absences: 3,
        };
        let (mut hb, start) = Heartbeat::starting(50, 60, found, 1_000);
        assert_eq!(hb.phase(), HeartbeatPhase::Starting);
        assert_eq!(start.absent, ABSENT_STARTING, "absent until the marks are in place");
        assert_eq!(start.tgid, 50);
        assert_eq!(start.start_boottime, 60);
        assert_eq!(start.absent_since_ns, 200, "the recorded absence keeps its start");
        assert_eq!(start.absences, 3);
        assert_eq!(absent_reason(&start, 1_000), Some(AbsentReason::Starting));
        assert_eq!(hb.beat(1_100), None, "no heartbeat before arm");

        let (armed, absence) = hb.arm(2_000);
        assert_eq!(hb.phase(), HeartbeatPhase::Armed);
        assert_eq!(armed.absent, ABSENT_NONE);
        assert_eq!(armed.heartbeat_ns, 2_000);
        assert_eq!(absent_reason(&armed, 2_000), None);
        assert_eq!(
            absence,
            Absence {
                reason: AbsentReason::Exit,
                since_ns: Some(200),
                until_ns: 2_000
            }
        );
        assert_eq!(hb.beat(2_100).map(|s| s.heartbeat_ns), Some(2_100));

        let gone = hb.deliberate_exit(3_000);
        assert_eq!(hb.phase(), HeartbeatPhase::Exited);
        assert_eq!(gone.absent, ABSENT_DELIBERATE);
        assert_eq!(gone.absent_since_ns, 3_000);
        assert_eq!(hb.beat(3_100), None, "no heartbeat after the exit");
        assert_eq!(absent_reason(&gone, 3_000), Some(AbsentReason::Deliberate));
    }

    #[test]
    fn heartbeat_absence_from_a_stale_or_missing_heartbeat() {
        // A crash the exit hook did not see (state written by an older
        // build): the absence began when the heartbeat went stale.
        let found = SdState {
            heartbeat_ns: 10 * HEARTBEAT_STALE_NS,
            tgid: 2,
            ..SdState::default()
        };
        let (mut hb, start) = Heartbeat::starting(3, 4, found, 20 * HEARTBEAT_STALE_NS);
        assert_eq!(start.absent_since_ns, 20 * HEARTBEAT_STALE_NS);
        let (_, a) = hb.arm(21 * HEARTBEAT_STALE_NS);
        assert_eq!(a.reason, AbsentReason::Stale);
        assert_eq!(a.since_ns, Some(11 * HEARTBEAT_STALE_NS));
        // First start ever: nothing known about the past.
        let (mut hb, _) = Heartbeat::starting(3, 4, SdState::default(), 5);
        let (_, a) = hb.arm(6);
        assert_eq!(a.reason, AbsentReason::NoHeartbeat);
        assert_eq!(a.since_ns, None);
    }

    // ── kernel-control names ──

    #[test]
    fn name_hash_matches_the_kernel_buffer() {
        assert_eq!(name_hash(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(name_hash(b"a"), 0xaf63_dc4c_8601_ec8c);
        let long = [b'x'; 100];
        assert_eq!(
            name_hash(&long),
            name_hash(&long[..63]),
            "63 bytes fit the 64-byte buffer"
        );
        assert_ne!(name_hash(&long[..62]), name_hash(&long[..63]));
        assert_eq!(name_hash(b"ab\0cd"), name_hash(b"ab"));
    }

    #[test]
    fn fold_is_order_dependent_and_bounded() {
        let a = fold_components(&["sys", "kernel", "core_pattern"]).unwrap();
        let b = fold_components(&["kernel", "sys", "core_pattern"]).unwrap();
        assert_eq!(a.0, 3);
        assert_ne!(a.1, b.1);
        // Leaf first: the leaf's hash is mixed in first.
        let leaf = mix64(name_hash(b"core_pattern"));
        let k = mix64(leaf ^ name_hash(b"kernel"));
        assert_eq!(a.1, mix64(k ^ name_hash(b"sys")));
        let deep: Vec<&str> = vec!["a"; KCTL_MAX_DEPTH + 1];
        assert_eq!(fold_components(&deep), None);
    }

    #[test]
    fn braces_and_set_paths() {
        assert_eq!(
            expand_braces("/{lib,usr/lib}/modules/**").unwrap(),
            vec!["/lib/modules/**", "/usr/lib/modules/**"]
        );
        assert_eq!(expand_braces("/a/{b").as_deref(), None);
        assert_eq!(expand_braces("/a/{b{c}}").as_deref(), None);
        let (paths, skipped) = set_paths(&["/etc/modules", "/etc/modprobe.d/**", "/tmp/ssh-*/agent.*"]);
        assert_eq!(
            paths,
            vec![
                SetPath::Exact(PathBuf::from("/etc/modules")),
                SetPath::Subtree(PathBuf::from("/etc/modprobe.d")),
            ]
        );
        assert_eq!(skipped, vec!["/tmp/ssh-*/agent.*".to_owned()]);
        let (code, skipped) = set_paths(&KERNEL_CODE_FLOOR);
        assert!(skipped.is_empty(), "{skipped:?}");
        assert!(code.contains(&SetPath::Subtree(PathBuf::from("/usr/lib/modules"))));
        assert!(code.contains(&SetPath::Exact(PathBuf::from("/etc/request-key.conf"))));
        assert_eq!(code.len(), 22);
    }

    const MOUNTINFO: &str = "\
22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
23 22 0:21 / /proc rw,nosuid shared:12 - proc proc rw
24 22 0:22 / /sys rw,nosuid shared:2 - sysfs sysfs rw
25 24 0:6 / /sys/kernel/security rw shared:3 - securityfs securityfs rw
40 23 0:45 / /proc/sys/fs/binfmt_misc rw,relatime shared:30 - binfmt_misc binfmt_misc rw
41 22 0:50 /sub /mnt/my\\040dir rw - tmpfs tmpfs rw
";

    #[test]
    fn mountinfo_roots_parse() {
        let m = parse_mount_roots(MOUNTINFO);
        assert_eq!(m.len(), 6);
        assert_eq!(m[5].mount_point, PathBuf::from("/mnt/my dir"));
        assert_eq!(m[5].root, PathBuf::from("/sub"));
        assert_eq!(m[4].fstype, "binfmt_misc");
    }

    #[test]
    fn kctl_keys_name_objects_from_their_filesystem_root() {
        let mounts = parse_mount_roots(MOUNTINFO);
        let (paths, _) = set_paths(&KERNEL_CONTROL_FLOOR);
        let (keys, unresolved) = kctl_keys(&paths, &mounts);
        assert!(unresolved.is_empty(), "{unresolved:?}");
        let core = fold_components(&["sys", "kernel", "core_pattern"]).unwrap();
        assert!(keys.contains(&KctlKey {
            magic: PROC_SUPER_MAGIC,
            depth: core.0,
            hash: core.1
        }));
        let ptrace = fold_components(&["sys", "kernel", "yama", "ptrace_scope"]).unwrap();
        assert!(keys.contains(&KctlKey {
            magic: PROC_SUPER_MAGIC,
            depth: 4,
            hash: ptrace.1
        }));
        let sysrq = fold_components(&["sysrq-trigger"]).unwrap();
        assert!(keys.contains(&KctlKey {
            magic: PROC_SUPER_MAGIC,
            depth: 1,
            hash: sysrq.1
        }));
        // securityfs is mounted: names are relative to its root.
        let load = fold_components(&["apparmor", ".load"]).unwrap();
        assert!(keys.contains(&KctlKey {
            magic: SECURITYFS_MAGIC,
            depth: 2,
            hash: load.1
        }));
        // selinuxfs is not mounted: the known mount point names it.
        let enforce = fold_components(&["enforce"]).unwrap();
        assert!(keys.contains(&KctlKey {
            magic: SELINUX_MAGIC,
            depth: 1,
            hash: enforce.1
        }));
        let helper = fold_components(&["kernel", "uevent_helper"]).unwrap();
        assert!(keys.contains(&KctlKey {
            magic: SYSFS_MAGIC,
            depth: 2,
            hash: helper.1
        }));
        assert!(keys.contains(&KctlKey::whole_fs(BINFMTFS_MAGIC)));
        assert!(keys.contains(&KctlKey::whole_fs(DEBUGFS_MAGIC)));
        assert!(keys.contains(&KctlKey::whole_fs(TRACEFS_MAGIC)));
        // 9 kernel values, legacy_tiocsti, userfaultfd, binfmt_misc, uevent_helper,
        // 3 AppArmor files, the IMA policy, 2 SELinux files, sysrq-trigger;
        // 11 security sysctls (S-5), debugfs and tracefs.
        assert_eq!(keys.len(), 33);
    }

    #[test]
    fn kctl_keys_without_a_mount_table_and_unnameable_paths() {
        let (paths, _) = set_paths(&["/proc/sys/kernel/modprobe", "/etc/passwd", "/proc/sys/kernel/**"]);
        let (keys, unresolved) = kctl_keys(&paths, &[]);
        let m = fold_components(&["sys", "kernel", "modprobe"]).unwrap();
        assert_eq!(
            keys,
            vec![KctlKey {
                magic: PROC_SUPER_MAGIC,
                depth: 3,
                hash: m.1
            }]
        );
        assert_eq!(
            unresolved,
            vec![PathBuf::from("/etc/passwd"), PathBuf::from("/proc/sys/kernel")]
        );
        // A bind mount of a sub-directory: the mount's root is part of the name.
        let mounts = vec![MountRoot {
            mount_point: PathBuf::from("/srv/k"),
            root: PathBuf::from("/sys/kernel"),
            fstype: "proc".to_owned(),
        }];
        let (keys, _) = kctl_keys(&[SetPath::Exact(PathBuf::from("/srv/k/modprobe"))], &mounts);
        assert_eq!(keys[0].hash, m.1);
    }

    #[test]
    fn sys_uid_max_from_login_defs() {
        assert_eq!(sys_uid_max(None), 999);
        assert_eq!(sys_uid_max(Some("# c\nSYS_UID_MAX\t\t499\nUID_MIN 500\n")), 499);
        assert_eq!(sys_uid_max(Some("SYS_UID_MAX x\n")), 999);
    }

    // ── Reconstruction ──

    fn proc(tgid: u32, ppid: u32, untrusted: bool) -> ReconProc {
        ReconProc {
            tgid,
            ppid,
            start_boottime: u64::from(tgid) * 1000,
            kthread: false,
            exe_untrusted: untrusted,
            governed_tree: None,
        }
    }

    #[test]
    fn start_without_pins_governs_untrusted_running_processes() {
        // init(1) -> sshd(100) -> shell(200) -> dropper(300, untrusted) -> sh(400) -> sleep(500)
        //                                  \-> editor(250)
        // init(1) -> payload(600, untrusted) -> child(700, untrusted)
        // kthreadd(2) -> kworker(3, kthread)
        let mut procs = vec![
            proc(1, 0, false),
            proc(100, 1, false),
            proc(200, 100, false),
            proc(250, 200, false),
            proc(300, 200, true),
            proc(400, 300, false),
            proc(500, 400, false),
            proc(600, 1, true),
            proc(700, 600, true),
            proc(2, 0, false),
            ReconProc {
                kthread: true,
                exe_untrusted: true,
                ..proc(3, 2, true)
            },
        ];
        procs.reverse(); // order must not matter
        let boot = 0x1234;
        let plan = plan_reconstruction(&procs, boot, &[]);
        let t300 = taint::tree_id_for(300, 300_000, boot);
        let t600 = taint::tree_id_for(600, 600_000, boot);
        let got: Vec<(u32, u64, bool)> = plan.iter().map(|e| (e.tgid, e.tree_id, e.root)).collect();
        assert_eq!(
            got,
            vec![
                (300, t300, true),
                (400, t300, false),
                (500, t300, false),
                (600, t600, true),
                (700, t600, false), // nested untrusted joins the outer tree (TR-2)
            ]
        );
        assert!(plan.iter().all(|e| e.start_boottime == u64::from(e.tgid) * 1000));
    }

    #[test]
    fn reconstruction_keeps_existing_trees_and_exempts_the_service() {
        // 300 already governed (became so after the programs attached) with tree 77:
        // its children without an entry join 77. The service (900) and its child are exempt.
        let procs = vec![
            proc(1, 0, true), // even an untrusted init is never governed
            ReconProc {
                governed_tree: Some(77),
                ..proc(300, 1, false)
            },
            proc(310, 300, false),
            proc(900, 1, true),
            proc(910, 900, true),
            proc(950, 4242, true), // parent gone (reparented, lineage lost)
        ];
        let plan = plan_reconstruction(&procs, 1, &[900]);
        let got: Vec<(u32, u64, bool)> = plan.iter().map(|e| (e.tgid, e.tree_id, e.root)).collect();
        assert_eq!(
            got,
            vec![
                (310, 77, false),
                (910, taint::tree_id_for(910, 910_000, 1), true),
                (950, taint::tree_id_for(950, 950_000, 1), true),
            ]
        );
    }

    #[test]
    fn reconstruction_survives_a_parent_cycle() {
        let procs = vec![proc(10, 11, true), proc(11, 10, false)];
        let plan = plan_reconstruction(&procs, 1, &[]);
        assert!(plan.iter().any(|e| e.tgid == 10));
        assert!(plan.len() <= 2);
    }

    #[test]
    fn exe_trust_follows_the_kernel_lookup() {
        let rec = ReconRec {
            uid: 1000,
            exe_has_key: true,
            exe_reg: true,
            exe_ctime_ns: 5,
            exe_size: 6,
            exe_nlink: 1,
            ..ReconRec::default()
        };
        let tv = TrustedVal {
            ctime_ns: 5,
            size: 6,
            id_bits: 0,
            uid: taint::TRUST_ANY_UID,
            class: TrustClass::PackageVerified,
            wgen: 3,
        };
        let st = WgenState { counter: 9, floor: 1 };
        assert!(!exe_untrusted(&rec, Some(&tv), st, 3));
        assert!(exe_untrusted(&rec, Some(&tv), st, 4), "written since");
        assert!(exe_untrusted(&rec, None, st, 3), "no entry");
        assert!(exe_untrusted(&ReconRec { exe_writers: 1, ..rec }, Some(&tv), st, 3));
        assert!(
            exe_untrusted(&ReconRec { exe_nlink: 0, ..rec }, Some(&tv), st, 3),
            "deleted or replaced since it started (S-3)"
        );
        assert!(exe_untrusted(
            &ReconRec {
                exe_fs_flags: taint::FS_NOTRUST,
                ..rec
            },
            Some(&tv),
            st,
            3
        ));
        assert!(exe_untrusted(
            &ReconRec {
                exe_has_key: false,
                ..rec
            },
            Some(&tv),
            st,
            3
        ));
        assert!(exe_untrusted(&ReconRec { exe_reg: false, ..rec }, Some(&tv), st, 3));
    }

    // ── Migration ──

    const fn spec(t: u32, k: u32, v: u32, n: u32) -> MapSpec {
        MapSpec {
            map_type: t,
            key_size: k,
            value_size: v,
            max_entries: n,
            map_flags: 0,
        }
    }

    #[test]
    fn taint_survives_upgrade_with_layout_change_plan() {
        let hash = 1;
        let old: HashMap<String, MapSpec> = [
            ("tree_state".to_owned(), spec(hash, 8, 24, 100)),
            ("trusted_inode".to_owned(), spec(hash, 24, 40, 100)),
            ("proc_trust".to_owned(), spec(MAP_TYPE_TASK_STORAGE, 4, 88, 0)),
            ("crit_ring".to_owned(), spec(MAP_TYPE_RINGBUF, 0, 0, 4096)),
            ("gone".to_owned(), spec(hash, 4, 4, 1)),
        ]
        .into_iter()
        .collect();
        let new: HashMap<String, MapSpec> = [
            ("tree_state".to_owned(), spec(hash, 8, 24, 100)),
            ("trusted_inode".to_owned(), spec(hash, 24, 48, 100)),
            ("proc_trust".to_owned(), spec(MAP_TYPE_TASK_STORAGE, 4, 96, 0)),
            ("crit_ring".to_owned(), spec(MAP_TYPE_RINGBUF, 0, 0, 8192)),
            ("sd_state".to_owned(), spec(2, 4, 40, 1)),
        ]
        .into_iter()
        .collect();
        let plan = plan_layout(&old, &new).unwrap();
        assert_eq!(
            plan,
            vec![
                ("crit_ring".to_owned(), MapAction::Recreate),
                (
                    "proc_trust".to_owned(),
                    MapAction::Copy(ValueConversion::Extend { from: 88, to: 96 })
                ),
                ("sd_state".to_owned(), MapAction::Create),
                ("tree_state".to_owned(), MapAction::Reuse),
                (
                    "trusted_inode".to_owned(),
                    MapAction::Copy(ValueConversion::Extend { from: 40, to: 48 })
                ),
            ]
        );
        // Capacity alone: copied as is.
        assert_eq!(
            plan_map("x", Some(&spec(hash, 8, 8, 10)), &spec(hash, 8, 8, 20)),
            Ok(MapAction::Copy(ValueConversion::Same))
        );
    }

    #[test]
    fn unconvertible_layouts_abort_the_migration() {
        let hash = 1;
        assert_eq!(
            plan_map("m", Some(&spec(hash, 8, 8, 1)), &spec(2, 8, 8, 1)),
            Err(MigrateError::TypeChanged("m".to_owned()))
        );
        assert_eq!(
            plan_map("m", Some(&spec(hash, 8, 8, 1)), &spec(hash, 16, 8, 1)),
            Err(MigrateError::KeyChanged("m".to_owned()))
        );
        assert_eq!(
            plan_map("m", Some(&spec(hash, 8, 16, 1)), &spec(hash, 8, 8, 1)),
            Err(MigrateError::ValueShrank("m".to_owned()))
        );
        assert_eq!(
            plan_map(
                "s",
                Some(&spec(MAP_TYPE_SK_STORAGE, 4, 8, 0)),
                &spec(MAP_TYPE_SK_STORAGE, 4, 16, 0)
            ),
            Ok(MapAction::Recreate)
        );
        let old: HashMap<String, MapSpec> = std::iter::once(("m".to_owned(), spec(hash, 8, 16, 1))).collect();
        let new: HashMap<String, MapSpec> = std::iter::once(("m".to_owned(), spec(hash, 8, 8, 1))).collect();
        assert!(plan_layout(&old, &new).is_err());
    }

    #[test]
    fn values_convert_by_appending_zeros() {
        assert_eq!(convert_value(&[1, 2], ValueConversion::Same), Some(vec![1, 2]));
        assert_eq!(
            convert_value(&[1, 2], ValueConversion::Extend { from: 2, to: 4 }),
            Some(vec![1, 2, 0, 0])
        );
        assert_eq!(
            convert_value(&[1, 2, 3], ValueConversion::Extend { from: 2, to: 4 }),
            None
        );
    }

    #[test]
    fn migration_source_is_the_newest_older_layout() {
        let entries = ["v1", "v2", "v3", "v4", "junk", "v10x", ".migrate"];
        assert_eq!(migration_source(&entries, 4, |_| true), Some(3));
        assert_eq!(migration_source(&entries, 4, |n| n != "v3"), Some(2));
        assert_eq!(migration_source(&entries, 1, |_| true), None);
        assert_eq!(migration_source::<&str>(&[], 4, |_| true), None);
    }

    #[test]
    fn copied_entries_merge_with_entries_made_after_the_flip() {
        let old = ProcTrust {
            tree_id: 5,
            flags: taint::PT_UNTRUSTED | taint::PT_NETIO,
            root_ident_slot: 2,
            ..ProcTrust::default()
        };
        assert_eq!(merge_proc_trust(old, None), old);
        let newer = ProcTrust {
            tree_id: 0,
            flags: taint::PT_HIJACKED,
            ..ProcTrust::default()
        };
        let m = merge_proc_trust(old, Some(newer));
        assert_eq!(m.tree_id, 5);
        assert_eq!(m.root_ident_slot, 2);
        assert_eq!(m.flags, taint::PT_UNTRUSTED | taint::PT_NETIO | taint::PT_HIJACKED);
        let with_tree = ProcTrust { tree_id: 9, ..newer };
        assert_eq!(
            merge_proc_trust(old, Some(with_tree)).tree_id,
            9,
            "the new tree is kept"
        );
    }

    // ── Drift ──

    #[test]
    fn sysctl_drift_detected() {
        let base = DriftBaseline {
            values: vec![
                (PathBuf::from("/proc/sys/kernel/core_pattern"), "core".to_owned()),
                (PathBuf::from("/proc/sys/kernel/modprobe"), "/sbin/modprobe".to_owned()),
                (PathBuf::from("/proc/sys/kernel/sysrq"), "176".to_owned()),
            ],
            binfmt: std::iter::once("python3.12".to_owned()).collect(),
        };
        let now = vec![
            (
                PathBuf::from("/proc/sys/kernel/core_pattern"),
                Some("|/tmp/x %p".to_owned()),
            ),
            (
                PathBuf::from("/proc/sys/kernel/modprobe"),
                Some("/sbin/modprobe".to_owned()),
            ),
            (PathBuf::from("/proc/sys/kernel/sysrq"), None),
        ];
        let binfmt = binfmt_formats(&["register", "status", "python3.12", "prxsdt-evil"]);
        assert_eq!(
            diff_drift(&base, &now, &binfmt),
            vec![
                Drift::Value {
                    path: PathBuf::from("/proc/sys/kernel/core_pattern"),
                    was: "core".to_owned(),
                    now: "|/tmp/x %p".to_owned(),
                },
                Drift::Binfmt("prxsdt-evil".to_owned()),
            ]
        );
        assert_eq!(diff_drift(&base, &[], &base.binfmt), Vec::new());
    }

    #[cfg(unix)]
    #[test]
    fn unpin_never_follows_a_planted_symlink() {
        let base = tempfile::tempdir().unwrap();
        // macOS: /var and /tmp are symlinks; the walk refuses a symlinked component.
        let base = std::fs::canonicalize(base.path()).unwrap();
        let canary = base.join("canary");
        std::fs::create_dir(&canary).unwrap();
        std::fs::write(canary.join("keep"), b"x").unwrap();
        let pins = base.join("pins");
        std::fs::create_dir_all(pins.join("maps/sub")).unwrap();
        std::fs::write(pins.join("maps/a"), b"").unwrap();
        std::fs::write(pins.join("maps/sub/b"), b"").unwrap();
        std::os::unix::fs::symlink(&canary, pins.join("maps/evil")).unwrap();
        std::os::unix::fs::symlink(canary.join("keep"), pins.join("maps/sub/evil2")).unwrap();
        unpin::unpin_tree(&pins, false).unwrap();
        assert!(!pins.exists(), "the tree is gone");
        assert!(canary.join("keep").exists(), "the symlink target survived");

        // A symlinked root itself is refused, not followed.
        let link = base.join("link");
        std::os::unix::fs::symlink(&canary, &link).unwrap();
        unpin::unpin_tree(&link.join("keep"), false).unwrap_err();
        assert!(canary.join("keep").exists());
        // The root being a symlink: the name is removed, the target stays.
        unpin::unpin_tree(&link, false).unwrap();
        assert!(!link.exists() && canary.join("keep").exists());
        // Missing paths are not an error.
        unpin::unpin_tree(&base.join("nothing/here"), false).unwrap();
    }

    #[test]
    fn configuration_rings_and_counts_are_never_shared_across_layouts() {
        let spec = MapSpec {
            map_type: 2,
            key_size: 4,
            value_size: 48,
            max_entries: 1,
            map_flags: 0,
        };
        for name in NEVER_REUSED {
            assert_ne!(plan_map(name, Some(&spec), &spec).unwrap(), MapAction::Reuse, "{name}");
        }
        for name in LAYOUT_CONFIG {
            assert_eq!(plan_map(name, Some(&spec), &spec).unwrap(), MapAction::Create, "{name}");
        }
        assert_eq!(plan_map("tree_state", Some(&spec), &spec).unwrap(), MapAction::Reuse);
        // The frozen prefix of taint_cfg sits where the successor writes it.
        let c = taint::TaintCfg {
            sd_tgid: 0x1122_3344,
            generation: 0x5566_7788,
            ..taint::TaintCfg::default()
        }
        .to_kernel_bytes();
        assert_eq!(
            c[TAINT_CFG_SD_TGID_AT..TAINT_CFG_SD_TGID_AT + 4],
            0x1122_3344u32.to_ne_bytes()
        );
        assert_eq!(
            c[TAINT_CFG_GENERATION_AT..TAINT_CFG_GENERATION_AT + 4],
            0x5566_7788u32.to_ne_bytes()
        );
        assert_eq!(with_prefix(&[9; 6], &[1, 2]), Some(vec![1, 2, 9, 9, 9, 9]));
        assert_eq!(with_prefix(&[9; 1], &[1, 2]), None);
    }

    #[test]
    fn newer_layouts_are_listed_and_left_alone() {
        let entries = ["v1", "v3", "v4", "v6", "probe", ".probe-v3"];
        assert_eq!(newer_layouts(&entries, 3, |n| n != "v6"), vec![4]);
        assert_eq!(newer_layouts(&entries, 3, |_| true), vec![4, 6]);
        assert_eq!(migration_source(&entries, 3, |_| true), Some(1));
    }

    #[test]
    fn self_protection_rows() {
        let ok = SpDegraded {
            loaded: true,
            tier1: true,
            ..SpDegraded::default()
        };
        assert_eq!(ok.rows(), 0);
        assert_eq!(
            SpDegraded {
                loaded: false,
                ..ok.clone()
            }
            .rows(),
            D_SVC | D_ROOT
        );
        assert_eq!(
            SpDegraded {
                loaded: false,
                tier1: false,
                ..ok.clone()
            }
            .rows(),
            D_SVC
        );
        assert_eq!(
            SpDegraded {
                missing_tier1: vec!["sp_t1_path_chmod"],
                ..ok.clone()
            }
            .rows(),
            D_ROOT
        );
        assert_eq!(
            SpDegraded {
                migrate_from: Some(2),
                ..ok.clone()
            }
            .rows(),
            D_MIGRATE
        );
        assert_eq!(
            SpDegraded {
                newer: vec![5],
                ..ok.clone()
            }
            .rows(),
            D_MIGRATE
        );
        assert_eq!(
            SpDegraded {
                drift_unrestored: true,
                ..ok
            }
            .rows(),
            D_KCTL
        );
    }

    /// The kernel's set rules (`set_rule`) give the decision table's answer
    /// for every combination of set bits, operation and subject.
    #[test]
    fn set_rules_mirror_the_decision_table() {
        use prx_sd_trust::decide::{Access, Decision, ObjectView, ProcFlags, RefuseRule, TreeView};
        use prx_sd_trust::{SetMask, decide};
        let bits = [
            set_bits::CRED,
            set_bits::BACKUPS,
            set_bits::PERSIST,
            set_bits::SECTOOLS,
            set_bits::ANCHORS,
            set_bits::KCODE,
            set_bits::KCTL,
            set_bits::HOLDING,
            set_bits::INITCTL,
            set_bits::REPOMETA,
            set_bits::ANCHOR_UP,
            set_bits::PKGDB,
            set_bits::RAWDEV,
        ];
        let ops = [
            (
                set_op::READ,
                Access::Open {
                    read: true,
                    write: false,
                    trunc: false,
                },
            ),
            (
                set_op::WRITE,
                Access::Open {
                    read: false,
                    write: true,
                    trunc: false,
                },
            ),
            (set_op::CREATE, Access::Create),
            (set_op::LINK_INTO, Access::Link),
            (set_op::UNLINK, Access::Unlink),
            (set_op::RMDIR, Access::Rmdir),
            (
                set_op::RENAME,
                Access::Rename {
                    over_existing: false,
                    source_member: true,
                },
            ),
            (
                set_op::INTO,
                Access::Rename {
                    over_existing: false,
                    source_member: false,
                },
            ),
        ];
        let mut checked = 0u32;
        for combo in 0u32..(1 << bits.len()) {
            let s = bits
                .iter()
                .enumerate()
                .filter(|(i, _)| combo & (1 << i) != 0)
                .fold(0, |acc, (_, b)| acc | b);
            for (op, access) in ops {
                for subject in 0u32..16 {
                    let (own, pkgfile, root, blockdev) =
                        (subject & 1 != 0, subject & 2 != 0, subject & 4 != 0, subject & 8 != 0);
                    let mut flags = ProcFlags::UNTRUSTED;
                    if pkgfile {
                        flags |= ProcFlags::PKGFILE;
                    }
                    if root {
                        flags |= ProcFlags::ROOTCRED;
                    }
                    let tree = TreeView::from_flags(ProcFlags(flags), None);
                    let object = ObjectView {
                        sets: SetMask(s),
                        own_tree_created: own,
                        block_dev: blockdev,
                        ..ObjectView::default()
                    };
                    let want = match decide(&tree, &object, access) {
                        Decision::Refuse(RefuseRule::A1) => 1,
                        Decision::Refuse(RefuseRule::A2) => 2,
                        Decision::Refuse(RefuseRule::A3) => 3,
                        Decision::Refuse(RefuseRule::A5) => 5,
                        Decision::Refuse(RefuseRule::A6) => 6,
                        other => {
                            assert!(matches!(other, Decision::Allow), "{other:?}");
                            0
                        }
                    };
                    assert_eq!(
                        set_rule(s, op, own, pkgfile, root, blockdev),
                        want,
                        "bits {s:#x} op {op} own {own} pkgfile {pkgfile} root {root} blockdev {blockdev}"
                    );
                    checked += 1;
                }
            }
        }
        assert_eq!(checked, (1 << 13) * 8 * 16);
        // The linked object itself: as a link without the `into` part.
        assert_eq!(set_rule(set_bits::PERSIST, set_op::LINK, false, false, false, false), 0);
        assert_eq!(set_rule(set_bits::BACKUPS, set_op::LINK, false, false, false, false), 2);
        assert_eq!(
            SetRefusal::from_aux(3 | (8 << 8) | (0x18 << 16)),
            SetRefusal {
                rule: 3,
                op: set_op::INTO,
                bits: 0x18
            }
        );
    }

    #[test]
    fn set_abi_layouts() {
        use prx_sd_trust::SetMask;
        let key = ObjKey {
            fs: 1,
            generation: 2,
            subvol: 3,
            ino: 4,
        };
        let k = SetNameKey {
            anchor: key,
            depth: 2,
            chain: 5,
            name: 6,
        }
        .to_kernel_bytes();
        assert_eq!(k[..24], key.to_kernel_bytes());
        assert_eq!(rd_u32(&k, 24), Some(2));
        assert_eq!(rd_u64(&k, 32), Some(5));
        assert_eq!(rd_u64(&k, 40), Some(6));
        let c = SetsCfg::new(true, &[3, 7, 9, 11, 13], &[4]);
        assert_eq!((c.n_prefix, c.n_suffix), (4, 1));
        let b = c.to_kernel_bytes();
        assert_eq!(rd_u32(&b, 16), Some(3));
        assert_eq!(rd_u32(&b, 28), Some(11));
        assert_eq!(rd_u32(&b, 32), Some(4));
        let d = SetDirVal { subtree: 9, flags: 2 }.to_kernel_bytes();
        assert_eq!((rd_u32(&d, 0), rd_u32(&d, 4)), (Some(9), Some(2)));
        // The set bits are prx-sd-trust's.
        assert_eq!(set_bits::CRED, SetMask::CREDENTIAL_STORES);
        assert_eq!(set_bits::BACKUPS, SetMask::BACKUPS);
        assert_eq!(set_bits::PERSIST, SetMask::PERSISTENCE);
        assert_eq!(set_bits::SECTOOLS, SetMask::SECURITY_TOOLS);
        assert_eq!(set_bits::ANCHORS, SetMask::TRUST_ANCHORS);
        assert_eq!(set_bits::KCODE, SetMask::KERNEL_CODE);
        assert_eq!(set_bits::KCTL, SetMask::KERNEL_CONTROL);
        assert_eq!(set_bits::HOLDING, SetMask::HOLDING);
        assert_eq!(set_bits::INITCTL, SetMask::INITCTL);
        assert_eq!(set_bits::REPOMETA, SetMask::REPOSITORY_METADATA);
        assert_eq!(set_bits::ANCHOR_UP, SetMask::ANCHOR_ANCESTOR);
        assert_eq!(set_bits::PKGDB, SetMask::PKGDB);
        assert_eq!(set_bits::RAWDEV, SetMask::RAW_DEVICE);
        assert_eq!(set_bits::MASK, prx_sd_trust::setmap::SET_BITS_MASK);
        assert_eq!(SETS_LENS, prx_sd_trust::setmap::MAX_LENS);
    }

    #[test]
    fn floors_equal_the_compiled_object_sets() {
        use prx_sd_trust::objsets::{COMPILED_FILES, SetFile, SetId};
        let mut seen = 0;
        for (file, text) in COMPILED_FILES {
            let (id, set) = SetFile::parse(file, text).unwrap();
            match id {
                SetId::KernelControl => {
                    assert_eq!(set.paths, KERNEL_CONTROL_FLOOR.map(str::to_owned).to_vec());
                    seen += 1;
                }
                SetId::KernelCode => {
                    assert_eq!(set.paths, KERNEL_CODE_FLOOR.map(str::to_owned).to_vec());
                    seen += 1;
                }
                SetId::SocketObjects => {
                    let allowed: Vec<String> = set
                        .socket
                        .iter()
                        .filter(|s| s.class == "root-allowed")
                        .flat_map(|s| s.paths.iter().cloned())
                        .collect();
                    assert_eq!(allowed, ROOT_ALLOWED_FLOOR.map(str::to_owned).to_vec());
                    seen += 1;
                }
                _ => {}
            }
        }
        assert_eq!(seen, 3);
    }

    #[test]
    fn stopping_trees_are_requeued() {
        let states = [
            (7, taint::TS_STOPPING | taint::TS_NET_CONNECTED),
            (3, taint::TS_FROZEN),
            (5, taint::TS_STOPPING),
            (7, taint::TS_STOPPING),
        ];
        assert_eq!(stopping_trees(&states), vec![5, 7]);
        assert_eq!(stopping_trees(&[]), Vec::<u64>::new());
    }

    #[test]
    fn event_aux_codes_decode() {
        assert_eq!(AbsentOp::from_u32(2), AbsentOp::StopWrite);
        assert_eq!(AbsentOp::from_u32(12), AbsentOp::RefuseDoc);
        assert_eq!(AbsentOp::from_u32(99), AbsentOp::Unknown(99));
        assert_eq!(SelfRefusal::from_u32(7), SelfRefusal::Socket);
        assert_eq!(SelfRefusal::from_u32(0), SelfRefusal::Unknown(0));
        assert_eq!(AbsentReason::Stale.to_string(), "heartbeat stale");
    }
}
