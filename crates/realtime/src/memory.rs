//! B0 layer 1, memory (batch B0-L2M): the userspace side of `src/bpf/memory.h`.
//!
//! The pure rules around it follow design `P000-B0-default-protection-design.md`,
//! revision 6.1, sections 1.9, 1.12, 2.2 to 2.6, and TR-7 G2. Every struct here is a byte-exact mirror of one in `memory.h`, encoded in
//! native byte order. Nothing in this module touches the kernel, so it builds
//! and is tested on every platform; the map access and the service side are
//! in `crate::ebpf::loader` (Linux, feature `ebpf`).
//!
//! What lives here:
//!
//! - the refusal predicates the kernel programs implement (A4, A5, A6 and the
//!   terminal and keyring rules), stated once so tests pin them;
//! - the socket-name compiler: `socket-objects` and `credential-agents`
//!   patterns, runtime-directory set entries and command-server directories
//!   into the `socket_names` keys the bind, listen and inode programs look up;
//! - the degraded rows of this layer (1.9);
//! - the memory-scan trigger budget (2.6) and the scan sink interface (H-5).

use crate::taint::{self, ObjKey, Rd, Tier, Wr};
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

// ── Flags shared with taint.h ───────────────────────────────────────────────

/// Stop reason of the tier 2 mapped-trusted-object sweep (revision 6.1, G2).
pub const PT_STOP_MAPSWEEP: u32 = 1 << 29;
/// Both exec-window pending bits.
pub const PT_EXEC_PENDING_MASK: u32 = taint::PT_EXEC_UNTRUSTED | taint::PT_EXEC_MEMONLY;

/// Identity bit of the `security-processes` set (2.3).
pub const ID_SECPROC: u32 = 1 << 8;
/// Identity bit of the `credential-processes` set (2.3, 2.4).
pub const ID_CREDPROC: u32 = 1 << 9;
/// Identity bit of the `browsers` origin set (B0-L6): a browser keeps credential severity, not the refusal.
pub const ID_BROWSER: u32 = 1 << 10;

/// `EV_HIJACK` aux: H-1, an executable mapping of an untrusted object.
pub const HJ_MAP: u32 = 1;
/// `EV_HIJACK` aux: H-2, a foreign attach let through by a degraded row.
pub const HJ_ATTACH: u32 = 2;
/// `EV_HIJACK` aux: H-2, `PTRACE_TRACEME` towards a governed tracer of another tree.
pub const HJ_TRACEME: u32 = 3;
/// H-5: a memory-scan verdict (set by the service).
pub const HJ_SCAN: u32 = 5;

/// `CTL_PROC_PENDING` result: no governed flag is left (the tree is released).
pub const PENDING_RELEASED: i32 = 1;
/// `CTL_PROC_PENDING` result: the process is still governed.
pub const PENDING_GOVERNED: i32 = 0;
/// `CTL_PROC_PENDING` result: the process was not pending.
pub const PENDING_NOT_PENDING: i32 = 2;

// ── protected_proc ──────────────────────────────────────────────────────────

/// sd's service and its workers.
pub const PP_SD: u32 = 1 << 0;
/// The per-user sd agent.
pub const PP_AGENT: u32 = 1 << 1;
/// A `security-processes` identity.
pub const PP_SECPROC: u32 = 1 << 2;
/// A `credential-processes` identity.
pub const PP_CREDPROC: u32 = 1 << 3;
/// Written by the exec program from the identity.
pub const PP_KERNEL: u32 = 1 << 4;
/// A browser in the `credential-processes` set: flagged with credential severity, never refused (Lead ruling).
pub const PP_CREDAUDIT: u32 = 1 << 5;

/// The `protected_proc` bits the exec program writes for a trusted identity's bits (2.3).
pub const fn exec_protection(id_bits: u32) -> u32 {
    let mut bits = 0;
    if id_bits & ID_SECPROC != 0 {
        bits |= PP_SECPROC;
    }
    if id_bits & ID_CREDPROC != 0 {
        bits |= if id_bits & ID_BROWSER != 0 {
            PP_CREDAUDIT
        } else {
            PP_CREDPROC
        };
    }
    bits
}

// ── Socket classes ──────────────────────────────────────────────────────────

/// No class.
pub const SC_NONE: u32 = 0;
/// `bus-system`.
pub const SC_BUS_SYSTEM: u32 = 1;
/// `bus-session`.
pub const SC_BUS_SESSION: u32 = 2;
/// `credential-agent`.
pub const SC_CRED_AGENT: u32 = 3;
/// `privileged-control`.
pub const SC_PRIV_CONTROL: u32 = 4;
/// `root-daemon`.
pub const SC_ROOT_DAEMON: u32 = 5;
/// `root-allowed`.
pub const SC_ROOT_ALLOWED: u32 = 6;
/// `command-server`.
pub const SC_CMDSRV: u32 = 7;
/// A persistence set entry in a runtime directory (N2): the directory and everything below.
pub const SC_SET_PERSIST: u32 = 16;
/// An intermediate component of such an entry (M2).
pub const SC_SET_ANCESTOR: u32 = 17;
/// A command-server socket directory (F-6).
pub const SC_CMDSRV_DIR: u32 = 18;

/// The kernel code of a `socket-objects` class name (`SOCKET_CLASSES` of the trust crate).
pub fn socket_class_code(name: &str) -> Option<u32> {
    Some(match name {
        "bus-system" => SC_BUS_SYSTEM,
        "bus-session" => SC_BUS_SESSION,
        "credential-agent" => SC_CRED_AGENT,
        "privileged-control" => SC_PRIV_CONTROL,
        "root-daemon" => SC_ROOT_DAEMON,
        "root-allowed" => SC_ROOT_ALLOWED,
        "command-server" => SC_CMDSRV,
        _ => return None,
    })
}

/// Classes a governed connect or send is refused for outside its own tree (1.12, X-2, S15).
pub const fn connect_refused_class(class: u32) -> bool {
    matches!(class, SC_CRED_AGENT | SC_PRIV_CONTROL | SC_CMDSRV)
}

/// `sock_tag.flags`: the class comes from the bound object (R3-2).
pub const STAG_OBJECT: u32 = 1 << 0;
/// `sock_tag.flags`: tagged at listen by the listener's identity.
pub const STAG_IDENTITY: u32 = 1 << 1;
/// `sock_tag.flags`: tagged by the start walk (F3).
pub const STAG_WALK: u32 = 1 << 2;

/// Anchor of a per-user runtime directory (N2).
pub const ANCHOR_RUNTIME: u32 = 0xffff_ffff;
/// Anchor of abstract socket names.
pub const ANCHOR_ABSTRACT: u32 = 0xffff_fffe;

/// Offset basis of the exact name hash.
pub const NAME_SEED_EXACT: u64 = 0xcbf2_9ce4_8422_2325;
/// Offset basis of the prefix name hash.
pub const NAME_SEED_PREFIX: u64 = 0x8422_2325_cbf2_9ce4;
/// Names this long or longer are never matched by the kernel.
pub const NAME_MAX_HASHED: usize = 64;
/// Distinct prefix lengths the kernel tries, for names and for parents.
pub const SOCKNAME_PREFIX_LENS: usize = 8;
/// Depth of a parent directory below a runtime directory that the kernel follows.
pub const RUNTIME_MAX_DEPTH: usize = 4;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

// ── Bulk ring and audit ─────────────────────────────────────────────────────

/// An anonymous region that was writable gained `PROT_EXEC` (L1-7).
pub const MEV_WX: u32 = 1;
/// An anonymous mapping with `PROT_WRITE | PROT_EXEC` (L1-7).
pub const MEV_RWX: u32 = 2;
/// A memory-only exec (L1-6).
pub const MEV_MEMEXEC: u32 = 3;
/// H-1 or H-2.
pub const MEV_HIJACK: u32 = 4;
/// A refusal of this layer (audit).
pub const MEV_REFUSED: u32 = 5;

/// Refusal rule A1 (secrets: agents, keyrings, terminals, command servers).
pub const RR_A1: u32 = 1;
/// Refusal rule A3 (persistence: runtime-directory entries, mounts).
pub const RR_A3: u32 = 3;
/// Refusal rule A4 (other processes' memory).
pub const RR_A4: u32 = 4;
/// Refusal rule A5 (kernel code).
pub const RR_A5: u32 = 5;
/// Refusal rule A6 (sd and the security processes).
pub const RR_A6: u32 = 6;
/// `trusted-object` (G2): a marking write over a mapped trusted object.
pub const RR_TRUSTED: u32 = 7;

/// `mem_cfg.flags`: refuse every H-1 mapping into a trusted process in tier 1 (X-6 host option).
pub const MCFG_REFUSE_UNTRUSTED_MAP: u32 = 1 << 0;
/// Test scope only: no H-1 for file mappings.
///
/// Ignored by the kernel side without a test scope. Needed because a test lane cannot trust its tools' shared
/// libraries. Set at every scoped start; the H-1 tests clear it.
pub const MCFG_SCOPE_NO_MAP_HIJACK: u32 = 1 << 1;

/// Counter: refusals by this layer.
pub const MCNT_REFUSED: u32 = 0;
/// Counter: processes marked `PT_HIJACKED` in the kernel.
pub const MCNT_HIJACKED: u32 = 1;
/// Counter: W→X and RWX by non-governed processes (counted only).
pub const MCNT_NONGOV_WX: u32 = 2;
/// Counter: failed reservations on the bulk ring.
pub const MCNT_BULK_DROPS: u32 = 3;
/// Counter: memory-only execs set `PT_PENDING_HASH`.
pub const MCNT_PENDING: u32 = 4;
/// Counter: tier 2 writers stopped for the mapper sweep.
pub const MCNT_SWEEP_STOPS: u32 = 5;
/// Counter: writers killed because no sweep record could be kept, or resumed early and writing (S-2).
pub const MCNT_SWEEP_KILLS: u32 = 6;
/// Counter: socket tags the address-keyed copy could not hold (`fmod_ret` path).
pub const MCNT_TAG_FULL: u32 = 7;
/// Counter: signal-owner changes refused because their record could not be kept.
pub const MCNT_FOWN_FULL: u32 = 8;
/// Counter: `bpf_send_signal` failures.
pub const MCNT_SIGNAL_FAIL: u32 = 9;
/// Number of counters.
pub const MCNT_MAX: u32 = 10;

// ── Refusal predicates (what the tier 1 programs implement) ─────────────────

/// `PTRACE_MODE_READ`.
pub const PTRACE_MODE_READ: u32 = 0x01;
/// `PTRACE_MODE_ATTACH`.
pub const PTRACE_MODE_ATTACH: u32 = 0x02;
/// `PTRACE_MODE_NOAUDIT`.
pub const PTRACE_MODE_NOAUDIT: u32 = 0x04;
/// `PTRACE_MODE_FSCREDS`.
pub const PTRACE_MODE_FSCREDS: u32 = 0x08;
/// `PTRACE_MODE_REALCREDS`.
pub const PTRACE_MODE_REALCREDS: u32 = 0x10;

/// A4 (S16): a governed caller's access check on a process outside its tree.
///
/// Every `ATTACH` check (ptrace attach, `process_vm_readv` and `_writev`,
/// `/proc/<pid>/mem`, `pidfd_getfd`) and every `READ` check except the
/// `NOAUDIT` ones (`/proc/<pid>/stat` shows fields with that mode) is refused;
/// `environ`, `maps`, `fd`, `pagemap`, `kcmp` and `process_madvise` use
/// audited read modes. The kernel never asks for the caller's own thread group.
pub const fn ptrace_refused(mode: u32, same_tree: bool) -> bool {
    if same_tree {
        return false;
    }
    mode & PTRACE_MODE_ATTACH != 0 || (mode & PTRACE_MODE_READ != 0 && mode & PTRACE_MODE_NOAUDIT == 0)
}

/// The core-dumping signals (M21).
pub const SIG_CORE_MASK: u32 =
    (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 11) | (1 << 24) | (1 << 25) | (1 << 31);

/// Whether a governed caller may not signal, renice or reschedule a target.
///
/// `protected` holds the target's `PP_*` bits; `service_manager`: the
/// target is PID 1 or a `systemd --user` manager. sd, the agent and the
/// security processes are always refused; a service manager unless it is in
/// the caller's own tree (Lead additions to A6).
pub const fn signal_target_refused(protected: u32, service_manager: bool, same_tree: bool) -> bool {
    protected & (PP_SD | PP_AGENT | PP_SECPROC) != 0 || (service_manager && !same_tree)
}

/// The rule that refuses signal `sig` from a governed process, or `None`.
///
/// `protected` holds the target's `PP_*` bits. Every signal to sd, the agent
/// and the security processes is refused, and to a service manager outside
/// the tree (A6); a core-dumping signal to a process outside the tree too
/// (A4, M21). Signal 0 only tests existence.
pub const fn signal_refused(sig: i32, protected: u32, service_manager: bool, same_tree: bool) -> Option<u32> {
    if sig <= 0 {
        return None;
    }
    if signal_target_refused(protected, service_manager, same_tree) {
        return Some(RR_A6);
    }
    if sig < 32 && SIG_CORE_MASK & (1 << sig) != 0 && !same_tree {
        return Some(RR_A4);
    }
    None
}

/// `F_SETFL`.
pub const F_SETFL: u32 = 4;
/// `O_ASYNC` (`FASYNC`).
pub const O_ASYNC: u64 = 0o20000;
/// `FIOASYNC` (ioctl).
pub const FIOASYNC: u32 = 0x5452;
/// `F_SETOWN`.
pub const F_SETOWN: u32 = 8;
/// `F_SETSIG`.
pub const F_SETSIG: u32 = 10;
/// `F_SETOWN_EX`.
pub const F_SETOWN_EX: u32 = 15;
/// `FIOSETOWN` (ioctl).
pub const FIOSETOWN: u32 = 0x8901;
/// `SIOCSPGRP` (ioctl).
pub const SIOCSPGRP: u32 = 0x8902;

/// A command that sets or changes a file's signal owner or signal (A6, SIGIO path).
pub const fn sets_signal_owner(cmd: u32, ioctl: bool) -> bool {
    if ioctl {
        cmd == FIOSETOWN || cmd == SIOCSPGRP
    } else {
        cmd == F_SETOWN || cmd == F_SETOWN_EX || cmd == F_SETSIG
    }
}

/// A command that arms SIGIO without naming an owner (audit MF-3).
///
/// `F_SETFL` with `O_ASYNC`, or `FIOASYNC` with a non-zero argument (`arg` is the value the ioctl points
/// to). A tty then signals its foreground process group, so the file is recorded like an owner change.
pub const fn arms_sigio(cmd: u32, arg: u64, ioctl: bool) -> bool {
    if ioctl {
        cmd == FIOASYNC && arg != 0
    } else {
        cmd == F_SETFL && arg & O_ASYNC != 0
    }
}

/// Whether a governed caller setting a signal owner is refused.
///
/// Refused when the owner is a single process (`target` > 0; groups are decided at delivery) that is sd
/// or protected; for `F_SETSIG` the target is the file's current owner.
pub const fn set_owner_refused(target: i32, target_protected: bool) -> bool {
    target > 0 && target_protected
}

/// Whether a signal from a file whose owner a governed tree set is refused at delivery.
///
/// Refused to sd, protected processes and service managers (`protected`:
/// the target's `PP_*` bits) and to every process outside that tree.
/// `security_task_kill` is not called on this path, so without it SIGIO
/// with `F_SETSIG` = SIGKILL gets round A6.
pub const fn sigio_refused(protected: u32, service_manager: bool, inside_tree: bool) -> bool {
    protected & (PP_SD | PP_AGENT | PP_SECPROC) != 0 || service_manager || !inside_tree
}

/// `LSM_PRLIMIT_WRITE`.
pub const LSM_PRLIMIT_WRITE: u32 = 2;

/// A governed caller changing another process's resource limits (audit MF-4).
///
/// The kernel's own SIGXCPU and SIGKILL after a lowered `RLIMIT_CPU` never pass `task_kill`; the hook
/// names no task, so every cross-process write is refused. The kernel calls the hook only across
/// processes.
pub const fn prlimit_refused(flags: u32) -> bool {
    flags & LSM_PRLIMIT_WRITE != 0
}

/// A governed perf event that reaches past its own processes (audit MF-8): CPU-wide (no task), or
/// sampling the kernel.
pub const fn perf_refused(task_event: bool, exclude_kernel: bool) -> bool {
    !task_event || !exclude_kernel
}

/// `TIOCSTI`.
pub const TIOCSTI: u32 = 0x5412;
/// `TIOCLINUX`.
pub const TIOCLINUX: u32 = 0x541C;

/// Terminal injection (1.12): refused for a governed caller.
pub const fn ioctl_refused(cmd: u32) -> bool {
    cmd == TIOCSTI || cmd == TIOCLINUX
}

/// `LOCKDOWN_INTEGRITY_MAX` of the 6.x kernels (the programs use the running kernel's value).
pub const LOCKDOWN_INTEGRITY_MAX: u32 = 20;
/// `LOCKDOWN_CONFIDENTIALITY_MAX` of the 6.x kernels.
pub const LOCKDOWN_CONFIDENTIALITY_MAX: u32 = 29;

/// A5 (L1-11, audit MF-8): every lockdown reason, integrity and confidentiality; the two group markers
/// are not reasons.
pub const fn lockdown_refused(what: u32, integrity_max: u32, confidentiality_max: u32) -> bool {
    what > 0 && what != integrity_max && what < confidentiality_max
}

/// A5: `kernel_read_file` and `kernel_load_data`; id 0 (unknown) is not kernel code.
pub const fn kernel_load_refused(id: u32) -> bool {
    id != 0
}

/// `KEY_NEED_READ`.
pub const KEY_NEED_READ: u32 = 2;
/// `KEY_NEED_WRITE`.
pub const KEY_NEED_WRITE: u32 = 3;
/// `KEY_NEED_SEARCH`.
pub const KEY_NEED_SEARCH: u32 = 4;

/// S15 and audit S-4: a governed read, write or (for a key that is not a keyring) search of a key its
/// own tree did not create. Searching a key is the permission the asymmetric-key operations use.
pub const fn key_use_refused(need: u32, keyring: bool, creator_tree: Option<u64>, own_tree: u64) -> bool {
    let checked = need == KEY_NEED_READ || need == KEY_NEED_WRITE || (need == KEY_NEED_SEARCH && !keyring);
    if !checked {
        return false;
    }
    match creator_tree {
        Some(t) => own_tree == 0 || t != own_tree,
        None => true,
    }
}

/// The kernel normalises a `key_ref_t` to the key's address.
pub const fn key_ref_to_addr(key_ref: u64) -> u64 {
    key_ref & !1
}

/// Connects and sends to a tagged Unix socket (1.12, X-2, S15).
pub const fn unix_peer_refused(tag: Option<&SockTag>, own_tree: u64) -> bool {
    let Some(t) = tag else { return false };
    if !connect_refused_class(t.class) {
        return false;
    }
    !(t.tree_id != 0 && t.tree_id == own_tree)
}

/// A listener's identity tags its socket as a command server unless the
/// listener is systemd, which binds for socket-activated daemons (those are
/// tagged by object only, R3-2).
pub fn listener_identity_tags(trusted_bits: Option<u32>, comm: &str) -> bool {
    trusted_bits.is_some_and(|b| b & taint::ID_CMDSRV != 0) && comm != "systemd"
}

/// Names the dynamic loader runs under (L1-4): its operand takes the place of the program.
pub fn is_loader_name(name: &str) -> bool {
    name.starts_with("ld-") || name.starts_with("ld.so")
}

// ── Byte layouts ────────────────────────────────────────────────────────────

/// `struct prot_proc`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProtProc {
    /// The process's exact `start_boottime`; 0 matches any process with the tgid.
    pub start_boottime: u64,
    /// `PP_*`.
    pub bits: u32,
}

impl ProtProc {
    /// Size of `struct prot_proc`.
    pub const KERNEL_SIZE: usize = 16;

    /// Encodes the value.
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut w = Wr::<{ Self::KERNEL_SIZE }>::new();
        w.u64(self.start_boottime);
        w.u32(self.bits);
        w.u32(0);
        w.done()
    }

    /// Decodes the value.
    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        Some(Self {
            start_boottime: r.u64()?,
            bits: r.u32()?,
        })
    }
}

/// `struct sock_tag`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SockTag {
    /// Tree of the listener at listen (0: not governed).
    pub tree_id: u64,
    /// `SC_*`.
    pub class: u32,
    /// Identity bits of the listener's trusted executable.
    pub id_bits: u32,
    /// Owner uid at listen or bind.
    pub uid: u32,
    /// `STAG_*`.
    pub flags: u32,
}

impl SockTag {
    /// Size of `struct sock_tag`.
    pub const KERNEL_SIZE: usize = 24;

    /// Encodes the value.
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut w = Wr::<{ Self::KERNEL_SIZE }>::new();
        w.u64(self.tree_id);
        w.u32(self.class);
        w.u32(self.id_bits);
        w.u32(self.uid);
        w.u32(self.flags);
        w.done()
    }

    /// Decodes the value.
    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        Some(Self {
            tree_id: r.u64()?,
            class: r.u32()?,
            id_bits: r.u32()?,
            uid: r.u32()?,
            flags: r.u32()?,
        })
    }
}

/// `struct sockname_key`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SocknameKey {
    /// The anchor object, or `ANCHOR_RUNTIME` / `ANCHOR_ABSTRACT` in `fs`.
    pub anchor: ObjKey,
    /// Depth of the name's parent below the anchor.
    pub level: u32,
    /// Hash of the components between the anchor and the name.
    pub parent_hash: u64,
    /// Exact or prefix hash of the name.
    pub name_hash: u64,
}

impl SocknameKey {
    /// Size of `struct sockname_key`.
    pub const KERNEL_SIZE: usize = 48;

    /// Encodes the key.
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut w = Wr::<{ Self::KERNEL_SIZE }>::new();
        w.put(&self.anchor.to_kernel_bytes());
        w.u32(self.level);
        w.u32(0);
        w.u64(self.parent_hash);
        w.u64(self.name_hash);
        w.done()
    }

    /// Decodes the key.
    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let anchor = ObjKey::from_kernel_bytes(b.get(..ObjKey::KERNEL_SIZE)?)?;
        let mut r = Rd::new(b.get(ObjKey::KERNEL_SIZE..)?);
        let level = r.u32()?;
        let _pad = r.u32()?;
        Some(Self {
            anchor,
            level,
            parent_hash: r.u64()?,
            name_hash: r.u64()?,
        })
    }
}

/// `struct mem_cfg`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MemCfg {
    /// `MCFG_*`.
    pub flags: u32,
    /// Prefix lengths of socket names (at most [`SOCKNAME_PREFIX_LENS`]).
    pub name_prefix_lens: Vec<u32>,
    /// Prefix lengths of parent directory names (at most [`SOCKNAME_PREFIX_LENS`]).
    pub parent_prefix_lens: Vec<u32>,
    /// The `/run/user` directory (N2, R5-3).
    pub run_user: Option<ObjKey>,
    /// `/tmp` (M7: governed mounts only on directories the tree created below it).
    pub tmp: Option<ObjKey>,
}

impl MemCfg {
    /// Size of `struct mem_cfg`.
    pub const KERNEL_SIZE: usize = 136;

    /// Encodes the value; lengths beyond [`SOCKNAME_PREFIX_LENS`] are dropped.
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let lens = |v: &[u32]| {
            let mut out = [0u32; SOCKNAME_PREFIX_LENS];
            for (d, s) in out.iter_mut().zip(v) {
                *d = *s;
            }
            (out, u32::try_from(v.len().min(SOCKNAME_PREFIX_LENS)).unwrap_or(0))
        };
        let (names, n_names) = lens(&self.name_prefix_lens);
        let (parents, n_parents) = lens(&self.parent_prefix_lens);
        let mut w = Wr::<{ Self::KERNEL_SIZE }>::new();
        w.u32(self.flags);
        w.u32(n_names);
        for l in names {
            w.u32(l);
        }
        for l in parents {
            w.u32(l);
        }
        w.u32(n_parents);
        w.u32(u32::from(self.run_user.is_some()));
        w.put(&self.run_user.unwrap_or_default().to_kernel_bytes());
        w.u32(u32::from(self.tmp.is_some()));
        w.u32(0);
        w.put(&self.tmp.unwrap_or_default().to_kernel_bytes());
        w.done()
    }

    /// Decodes the value.
    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < Self::KERNEL_SIZE {
            return None;
        }
        let mut r = Rd::new(b);
        let flags = r.u32()?;
        let n_names = r.u32()? as usize;
        let mut names = Vec::new();
        for i in 0..SOCKNAME_PREFIX_LENS {
            let l = r.u32()?;
            if i < n_names {
                names.push(l);
            }
        }
        let mut parents_raw = Vec::new();
        for _ in 0..SOCKNAME_PREFIX_LENS {
            parents_raw.push(r.u32()?);
        }
        let n_parents = r.u32()? as usize;
        parents_raw.truncate(n_parents);
        let run_user_set = r.u32()? != 0;
        let run_user = ObjKey::from_kernel_bytes(b.get(80..104)?)?;
        let mut r = Rd::new(b.get(104..)?);
        let tmp_set = r.u32()? != 0;
        let tmp = ObjKey::from_kernel_bytes(b.get(112..136)?)?;
        Some(Self {
            flags,
            name_prefix_lens: names,
            parent_prefix_lens: parents_raw,
            run_user: run_user_set.then_some(run_user),
            tmp: tmp_set.then_some(tmp),
        })
    }
}

/// `struct mem_event` (bulk ring).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemEvent {
    /// `CLOCK_BOOTTIME` in nanoseconds.
    pub ts_ns: u64,
    /// The tree of the process (0 when none).
    pub tree_id: u64,
    /// Region start (W→X; 0 when the address was not known yet).
    pub start: u64,
    /// Region end.
    pub end: u64,
    /// `MEV_*`.
    pub kind: u32,
    /// The process.
    pub tgid: u32,
    /// The thread.
    pub tid: u32,
    /// `PT_*` flags at the time.
    pub flags: u32,
    /// Requested protection.
    pub prot: u32,
    /// `MEV_REFUSED`: `RR_*`; `MEV_HIJACK`: `HJ_*`.
    pub aux: u32,
    /// `MEV_REFUSED`: the target process (attach, signal), else 0.
    pub target: u32,
    /// `MEV_REFUSED`: the hook detail (mode, signal, command, reason, ioctl).
    pub detail: u32,
    /// The object (H-1), else all zero.
    pub obj: ObjKey,
}

impl MemEvent {
    /// Size of `struct mem_event`.
    pub const KERNEL_SIZE: usize = 88;

    /// Decodes a ring record.
    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        Some(Self {
            ts_ns: r.u64()?,
            tree_id: r.u64()?,
            start: r.u64()?,
            end: r.u64()?,
            kind: r.u32()?,
            tgid: r.u32()?,
            tid: r.u32()?,
            flags: r.u32()?,
            prot: r.u32()?,
            aux: r.u32()?,
            target: r.u32()?,
            detail: r.u32()?,
            obj: ObjKey::from_kernel_bytes(b.get(64..Self::KERNEL_SIZE)?)?,
        })
    }

    /// Encodes the record (tests and replay).
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut w = Wr::<{ Self::KERNEL_SIZE }>::new();
        w.u64(self.ts_ns);
        w.u64(self.tree_id);
        w.u64(self.start);
        w.u64(self.end);
        for v in [
            self.kind,
            self.tgid,
            self.tid,
            self.flags,
            self.prot,
            self.aux,
            self.target,
            self.detail,
        ] {
            w.u32(v);
        }
        w.put(&self.obj.to_kernel_bytes());
        w.done()
    }

    /// What the record asks of the memory scanner, if anything (2.6).
    pub const fn trigger(&self) -> Option<MemTrigger> {
        match self.kind {
            MEV_WX => Some(MemTrigger::WriteExec),
            MEV_RWX => Some(MemTrigger::ReadWriteExec),
            MEV_MEMEXEC => Some(MemTrigger::MemoryOnlyExec),
            MEV_HIJACK => Some(MemTrigger::Hijack),
            _ => None,
        }
    }

    /// The triggering region, when the kernel knew it.
    pub const fn region(&self) -> Option<(u64, u64)> {
        if self.start != 0 && self.end > self.start {
            Some((self.start, self.end))
        } else {
            None
        }
    }
}

/// `struct sweep_pending`: a tier 2 writer stopped for the mapper sweep (G2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SweepPending {
    /// The writer's exact `start_boottime`.
    pub start_boottime: u64,
    /// The trusted object it opened for writing.
    pub obj: ObjKey,
}

impl SweepPending {
    /// Size of `struct sweep_pending`.
    pub const KERNEL_SIZE: usize = 32;

    /// Decodes the value.
    pub fn from_kernel_bytes(b: &[u8]) -> Option<Self> {
        let mut r = Rd::new(b);
        let start_boottime = r.u64()?;
        let obj = ObjKey::from_kernel_bytes(b.get(8..Self::KERNEL_SIZE)?)?;
        Some(Self { start_boottime, obj })
    }

    /// Encodes the value (tests).
    pub fn to_kernel_bytes(&self) -> [u8; Self::KERNEL_SIZE] {
        let mut w = Wr::<{ Self::KERNEL_SIZE }>::new();
        w.u64(self.start_boottime);
        w.put(&self.obj.to_kernel_bytes());
        w.done()
    }
}

/// One record of the `iter/task_vma` sweep: a process mapping the object executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SweepRec {
    /// The process.
    pub tgid: u32,
    /// Its exact `start_boottime`.
    pub start_boottime: u64,
}

impl SweepRec {
    /// Size of `struct sweep_rec`.
    pub const KERNEL_SIZE: usize = 16;

    /// Decodes an iterator's output; one record per executable mapping, deduplicated by process.
    pub fn parse_all(b: &[u8]) -> Vec<Self> {
        let set: BTreeSet<Self> = b
            .as_chunks::<{ Self::KERNEL_SIZE }>()
            .0
            .iter()
            .filter_map(|c| {
                let mut r = Rd::new(c);
                let tgid = r.u32()?;
                let _pad = r.u32()?;
                Some(Self {
                    tgid,
                    start_boottime: r.u64()?,
                })
            })
            .collect();
        set.into_iter().collect()
    }
}

// ── Name hashes ─────────────────────────────────────────────────────────────

/// FNV-1a 64 of `bytes` from `seed`, as `hash_name` in `memory.bpf.c`.
pub fn fnv1a(seed: u64, bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(seed, |h, &c| (h ^ u64::from(c)).wrapping_mul(FNV_PRIME))
}

/// The exact hash of a name.
pub fn exact_hash(name: &[u8]) -> u64 {
    fnv1a(NAME_SEED_EXACT, name)
}

/// The prefix hash of a name's first bytes.
pub fn prefix_hash(prefix: &[u8]) -> u64 {
    fnv1a(NAME_SEED_PREFIX, prefix)
}

/// `mix64` of `taint.bpf.c`.
pub const fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    x
}

/// The parent hash of a runtime-directory path made of `components` (top first).
pub fn runtime_path_hash<'a>(components: impl IntoIterator<Item = &'a str>) -> u64 {
    components
        .into_iter()
        .fold(0, |path, c| mix64(path ^ exact_hash(c.as_bytes())))
}

// ── Socket-name compiler ────────────────────────────────────────────────────

/// Where a compiled name is anchored.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Anchor {
    /// A directory, resolved to its object key at load.
    Path(PathBuf),
    /// Every per-user runtime directory (`$XDG_RUNTIME_DIR`).
    Runtime,
    /// Abstract socket names.
    Abstract,
}

/// One compiled entry of `socket_names`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameRule {
    /// The anchor.
    pub anchor: Anchor,
    /// The key's level.
    pub level: u32,
    /// The key's parent hash.
    pub parent_hash: u64,
    /// The key's name hash.
    pub name_hash: u64,
    /// `SC_*`.
    pub class: u32,
    /// The pattern it came from.
    pub source: String,
}

impl NameRule {
    /// The map key once the anchor is resolved (`anchor_key` is ignored for the pseudo anchors).
    pub fn key(&self, anchor_key: Option<ObjKey>) -> Option<SocknameKey> {
        let anchor = match self.anchor {
            Anchor::Path(_) => anchor_key?,
            Anchor::Runtime => ObjKey {
                fs: ANCHOR_RUNTIME,
                ..ObjKey::default()
            },
            Anchor::Abstract => ObjKey {
                fs: ANCHOR_ABSTRACT,
                ..ObjKey::default()
            },
        };
        Some(SocknameKey {
            anchor,
            level: self.level,
            parent_hash: self.parent_hash,
            name_hash: self.name_hash,
        })
    }
}

/// Why a pattern is not compiled into `socket_names`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameError {
    /// Not absolute, not `$XDG_RUNTIME_DIR/...`, `~/...` or `@...`.
    NotAnchored,
    /// A glob the kernel cannot match (`?`, `[`, `**` outside a set directory, or in a directory component).
    Unsupported(String),
    /// A component of [`NAME_MAX_HASHED`] bytes or more.
    TooLong,
    /// Deeper below a runtime directory than the kernel follows.
    TooDeep,
    /// More distinct prefix lengths than the kernel tries.
    TooManyPrefixLengths,
}

impl std::fmt::Display for NameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAnchored => f.write_str("not an absolute, home, runtime-directory or abstract pattern"),
            Self::Unsupported(c) => write!(f, "glob form not supported by the kernel matcher: {c}"),
            Self::TooLong => f.write_str("component longer than the kernel matches"),
            Self::TooDeep => f.write_str("deeper below the runtime directory than the kernel follows"),
            Self::TooManyPrefixLengths => write!(f, "more than {SOCKNAME_PREFIX_LENS} distinct prefix lengths"),
        }
    }
}

impl std::error::Error for NameError {}

/// A name or parent matcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Matcher<'a> {
    Exact(&'a str),
    /// `prefix*`; `widened` when the pattern had more after the star (`kwallet*.socket`).
    Prefix {
        prefix: &'a str,
        widened: bool,
    },
}

fn matcher(component: &str) -> Result<Matcher<'_>, NameError> {
    if component.contains(['?', '[', ']']) || component == "**" {
        return Err(NameError::Unsupported(component.to_owned()));
    }
    if component.len() >= NAME_MAX_HASHED || component.is_empty() {
        return Err(NameError::TooLong);
    }
    Ok(match component.split_once('*') {
        None => Matcher::Exact(component),
        Some((prefix, rest)) => Matcher::Prefix {
            prefix,
            widened: !rest.is_empty(),
        },
    })
}

/// The compiled socket names and runtime-directory entries (1.12, R3-2, N2, F-6).
#[derive(Debug, Clone, Default)]
pub struct CompiledNames {
    /// Rules, one per map key; on a key collision `root-allowed` wins, then the first rule.
    pub rules: Vec<NameRule>,
    /// Name prefix lengths for `mem_cfg`.
    pub name_prefix_lens: Vec<u32>,
    /// Parent prefix lengths for `mem_cfg`.
    pub parent_prefix_lens: Vec<u32>,
    /// Patterns not compiled, with the reason (reported in status; the
    /// userspace matcher of the trust crate still covers their file opens).
    pub rejected: Vec<(String, NameError)>,
    /// Patterns compiled wider than written (`a*b` as `a*`).
    pub widened: Vec<String>,
    index: HashMap<(Anchor, u32, u64, u64), usize>,
}

impl CompiledNames {
    /// Compiles `(class, pattern)` pairs. `~/` expands to each of `homes`.
    pub fn compile<'a>(entries: impl IntoIterator<Item = (u32, &'a str)>, homes: &[PathBuf]) -> Self {
        let mut out = Self::default();
        for (class, pattern) in entries {
            out.add(class, pattern, homes);
        }
        out
    }

    /// Adds one pattern.
    ///
    /// A command-server directory also adds every name inside it as a
    /// command-server socket, so a governed process cannot bind the server's
    /// socket in a directory the real server left behind (audit MF-9). The
    /// kernel can follow that only when at most the directory's own name is
    /// globbed; for a globbed runtime-directory entry it stays a residual.
    pub fn add(&mut self, class: u32, pattern: &str, homes: &[PathBuf]) {
        self.add_one(class, pattern, homes);
        if class == SC_CMDSRV_DIR {
            let inside = format!("{}/*", pattern.trim_end_matches('/'));
            let before = self.rejected.len();
            self.add_one(SC_CMDSRV, &inside, homes);
            // The directory itself compiled; a socket pattern the kernel cannot follow is not an error.
            self.rejected.truncate(before);
        }
    }

    fn add_one(&mut self, class: u32, pattern: &str, homes: &[PathBuf]) {
        if let Some(rest) = pattern.strip_prefix("~/") {
            for h in homes {
                let p = h.join(rest);
                let s = p.to_string_lossy().into_owned();
                self.add_absolute(class, &s, pattern);
            }
            return;
        }
        let res = if let Some(rest) = pattern.strip_prefix("$XDG_RUNTIME_DIR/") {
            self.add_runtime(class, rest, pattern)
        } else if let Some(name) = pattern.strip_prefix('@') {
            self.add_name(Anchor::Abstract, 0, 0, class, name, pattern)
        } else if pattern.starts_with('/') {
            self.add_absolute(class, pattern, pattern);
            Ok(())
        } else {
            Err(NameError::NotAnchored)
        };
        if let Err(e) = res {
            self.rejected.push((pattern.to_owned(), e));
        }
    }

    fn add_absolute(&mut self, class: u32, path: &str, source: &str) {
        if let Err(e) = self.try_absolute(class, path, source) {
            self.rejected.push((source.to_owned(), e));
        }
    }

    fn try_absolute(&mut self, class: u32, path: &str, source: &str) -> Result<(), NameError> {
        let p = Path::new(path);
        let name = p.file_name().and_then(|n| n.to_str()).ok_or(NameError::NotAnchored)?;
        let parent = p.parent().ok_or(NameError::NotAnchored)?;
        let parent_str = parent.to_str().ok_or(NameError::NotAnchored)?;
        if !parent_str.contains(['*', '?', '[']) {
            return self.add_name(Anchor::Path(parent.to_path_buf()), 0, 0, class, name, source);
        }
        // One globbed directory directly above the name: anchor on the grandparent (level 1).
        let pname = parent
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(NameError::NotAnchored)?;
        let grand = parent.parent().ok_or(NameError::NotAnchored)?;
        if grand.to_str().is_none_or(|g| g.contains(['*', '?', '['])) {
            return Err(NameError::Unsupported(parent_str.to_owned()));
        }
        let parent_hash = match matcher(pname)? {
            Matcher::Exact(e) => mix64(exact_hash(e.as_bytes())),
            Matcher::Prefix { prefix, widened } => {
                if widened {
                    self.widened.push(source.to_owned());
                }
                Self::note_len(&mut self.parent_prefix_lens, prefix.len())?;
                mix64(prefix_hash(prefix.as_bytes()))
            }
        };
        self.add_name(Anchor::Path(grand.to_path_buf()), 1, parent_hash, class, name, source)
    }

    fn add_runtime(&mut self, class: u32, rest: &str, source: &str) -> Result<(), NameError> {
        let comps: Vec<&str> = rest.split('/').filter(|c| !c.is_empty()).collect();
        let Some((last, dirs)) = comps.split_last() else {
            return Err(NameError::NotAnchored);
        };
        if *last == "**" {
            // A set directory: the directory is SET_PERSIST, its ancestors SET_ANCESTOR (M2).
            if class != SC_SET_PERSIST {
                return Err(NameError::Unsupported((*last).to_owned()));
            }
            let Some((dir, above)) = dirs.split_last() else {
                return Err(NameError::Unsupported(rest.to_owned()));
            };
            for (i, a) in above.iter().enumerate() {
                let parent = above.get(..i).unwrap_or_default();
                self.runtime_component(parent, a, SC_SET_ANCESTOR, source)?;
            }
            return self.runtime_component(above, dir, SC_SET_PERSIST, source);
        }
        if dirs.len() >= RUNTIME_MAX_DEPTH {
            return Err(NameError::TooDeep);
        }
        for d in dirs {
            if !matches!(matcher(d)?, Matcher::Exact(_)) {
                return Err(NameError::Unsupported((*d).to_owned()));
            }
        }
        let level = u32::try_from(dirs.len()).map_err(|_| NameError::TooDeep)?;
        let parent_hash = runtime_path_hash(dirs.iter().copied());
        self.add_name(Anchor::Runtime, level, parent_hash, class, last, source)
    }

    /// An exact component `name` below the runtime directory at `parent` (top first).
    fn runtime_component(&mut self, parent: &[&str], name: &str, class: u32, source: &str) -> Result<(), NameError> {
        if parent.len() >= RUNTIME_MAX_DEPTH {
            return Err(NameError::TooDeep);
        }
        for c in parent.iter().chain(std::iter::once(&name)) {
            if !matches!(matcher(c)?, Matcher::Exact(_)) {
                return Err(NameError::Unsupported((*c).to_owned()));
            }
        }
        let level = u32::try_from(parent.len()).map_err(|_| NameError::TooDeep)?;
        let parent_hash = runtime_path_hash(parent.iter().copied());
        self.insert(NameRule {
            anchor: Anchor::Runtime,
            level,
            parent_hash,
            name_hash: exact_hash(name.as_bytes()),
            class,
            source: source.to_owned(),
        });
        Ok(())
    }

    fn note_len(lens: &mut Vec<u32>, len: usize) -> Result<(), NameError> {
        let l = u32::try_from(len).map_err(|_| NameError::TooLong)?;
        if lens.contains(&l) {
            return Ok(());
        }
        if lens.len() >= SOCKNAME_PREFIX_LENS {
            return Err(NameError::TooManyPrefixLengths);
        }
        lens.push(l);
        Ok(())
    }

    fn add_name(
        &mut self,
        anchor: Anchor,
        level: u32,
        parent_hash: u64,
        class: u32,
        name: &str,
        source: &str,
    ) -> Result<(), NameError> {
        let name_hash = match matcher(name)? {
            Matcher::Exact(e) => exact_hash(e.as_bytes()),
            Matcher::Prefix { prefix, widened } => {
                if widened {
                    self.widened.push(source.to_owned());
                }
                Self::note_len(&mut self.name_prefix_lens, prefix.len())?;
                prefix_hash(prefix.as_bytes())
            }
        };
        self.insert(NameRule {
            anchor,
            level,
            parent_hash,
            name_hash,
            class,
            source: source.to_owned(),
        });
        Ok(())
    }

    fn insert(&mut self, rule: NameRule) {
        let k = (rule.anchor.clone(), rule.level, rule.parent_hash, rule.name_hash);
        if let Some(&i) = self.index.get(&k) {
            if rule.class == SC_ROOT_ALLOWED
                && let Some(existing) = self.rules.get_mut(i)
            {
                *existing = rule;
            }
            return;
        }
        self.index.insert(k, self.rules.len());
        self.rules.push(rule);
    }

    /// The directories to resolve to object keys at load.
    pub fn anchor_paths(&self) -> BTreeSet<PathBuf> {
        self.rules
            .iter()
            .filter_map(|r| match &r.anchor {
                Anchor::Path(p) => Some(p.clone()),
                _ => None,
            })
            .collect()
    }

    /// What the kernel answers for a name, computed the way `name_class` does
    /// for an object anchor at level 0 (tests and status).
    pub fn class_at(&self, anchor: &Anchor, level: u32, parent_hash: u64, name: &str) -> u32 {
        let find = |h: u64| self.index.get(&(anchor.clone(), level, parent_hash, h)).copied();
        let by_exact = find(exact_hash(name.as_bytes()));
        let hit = by_exact.or_else(|| {
            self.name_prefix_lens.iter().find_map(|&l| {
                let prefix = name.as_bytes().get(..l as usize)?;
                find(prefix_hash(prefix))
            })
        });
        hit.and_then(|i| self.rules.get(i)).map_or(SC_NONE, |r| r.class)
    }
}

// ── Degraded rows of this layer (1.9) ───────────────────────────────────────

/// D-A4.
pub const D_A4: u32 = 1 << 3;
/// D-A5.
pub const D_A5: u32 = 1 << 4;
/// D-A6.
pub const D_A6: u32 = 1 << 5;
/// D-AG.
pub const D_AG: u32 = 1 << 8;
/// D-CS.
pub const D_CS: u32 = 1 << 11;
/// D-TTY.
pub const D_TTY: u32 = 1 << 12;
/// D-MAP.
pub const D_MAP: u32 = 1 << 19;

/// `dev.tty.legacy_tiocsti` (6.2+).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tiocsti {
    /// Set to 0: `TIOCSTI` is refused for everyone without `CAP_SYS_ADMIN`.
    Disabled,
    /// 1, and could not be set to 0.
    Enabled,
    /// No such sysctl (kernel before 6.2).
    Absent,
}

impl Tiocsti {
    /// Parses the sysctl file's content (`None`: the file does not exist).
    pub fn parse(content: Option<&str>) -> Self {
        match content.map(str::trim) {
            None => Self::Absent,
            Some("0") => Self::Disabled,
            Some(_) => Self::Enabled,
        }
    }
}

/// What this layer's degraded rows depend on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemFacts {
    /// The tier.
    pub tier: Tier,
    /// `kernel.yama.ptrace_scope`, when Yama is present.
    pub yama_scope: Option<u8>,
    /// The terminal-injection sysctl after sd tried to set it (tier 2).
    pub tiocsti: Tiocsti,
    /// Tier 1: the `inode_init_security_anon` hook (5.12+) refuses userfaultfd.
    pub anon_inode_hook: bool,
    /// Tier 1: the `perf_event_alloc` hook refuses CPU-wide and kernel perf events (absent without
    /// `CONFIG_PERF_EVENTS`, where there is nothing to refuse).
    pub perf_hook: bool,
}

/// The degraded rows this layer contributes (`b0_degraded` bits).
///
/// Tier 2 always has D-A5, D-A6, D-AG, D-CS and D-MAP. D-A4 is set in tier 2
/// as well: even with Yama scope 1 or 2 a target that set
/// `PR_SET_PTRACER_ANY`, or a tainted root caller, is not refused; the rows
/// text names Yama scope 0 as the widest case. D-TTY is set in tier 2 when
/// the sysctl is absent or stays 1. In tier 1 a kernel without the anonymous
/// inode hook leaves `userfaultfd` open (D-A5).
pub const fn degraded_rows(f: &MemFacts) -> u32 {
    match f.tier {
        Tier::Off => 0,
        Tier::Tier1 => {
            if f.anon_inode_hook {
                0
            } else {
                D_A5
            }
        }
        Tier::Tier2 => {
            let mut rows = D_A4 | D_A5 | D_A6 | D_AG | D_CS | D_MAP;
            if !matches!(f.tiocsti, Tiocsti::Disabled) {
                rows |= D_TTY;
            }
            rows
        }
    }
}

/// Whether sd sets `legacy_tiocsti` to 0: tier 2 production only (a test
/// scope never changes a host-wide sysctl), and only when it is not 0 already.
pub const fn should_disable_tiocsti(tier: Tier, test_scope: bool, now: Tiocsti) -> bool {
    matches!(tier, Tier::Tier2) && !test_scope && matches!(now, Tiocsti::Enabled)
}

// ── Memory scan trigger (2.6, H-5) ──────────────────────────────────────────

/// Why a memory scan was triggered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MemTrigger {
    /// L1-7: W→X.
    WriteExec,
    /// L1-7: RWX.
    ReadWriteExec,
    /// L1-6: memory-only exec.
    MemoryOnlyExec,
    /// H-1 or H-2.
    Hijack,
}

/// One scan the service asks of the scanner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanRequest {
    /// The process.
    pub tgid: u32,
    /// Its tree (0 when none).
    pub tree_id: u64,
    /// Its `PT_*` flags when the trigger fired.
    pub flags: u32,
    /// The trigger.
    pub trigger: MemTrigger,
    /// The triggering region, when known; the scanner adds the image's
    /// anonymous executable regions (2.6).
    pub region: Option<(u64, u64)>,
}

/// The scanner's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScanVerdict {
    /// A High or Critical rule matched an anonymous executable region (H-5).
    pub high_or_critical_in_anon_exec: bool,
}

/// The memory scanner, as the service sees it. The implementation (the
/// confined worker pool, or until it exists a dedicated thread) runs rule K
/// itself (B0-L4); the service applies H-5 from the verdict.
pub trait MemScanSink: Send + Sync {
    /// Scans one trigger; called on the service's scan thread, never on an answering thread.
    fn scan(&self, req: &ScanRequest) -> ScanVerdict;
}

/// H-5: a verdict marks the process hijacked when it is not governed yet (a trusted image).
pub const fn scan_hijacks(verdict: ScanVerdict, flags: u32) -> bool {
    verdict.high_or_critical_in_anon_exec && !taint::governed(flags)
}

/// Per-process interval of the scan budget.
pub const SCAN_PER_PROCESS: Duration = Duration::from_secs(2);
/// Service-wide scans per second.
pub const SCANS_PER_SECOND: usize = 16;

/// The scan budget of 2.6: one scan per process per 2 s and 16 per second
/// for the service; dropped triggers are counted (`memscan_dropped`).
#[derive(Debug, Default)]
pub struct ScanBudget {
    last: HashMap<u32, Instant>,
    window: VecDeque<Instant>,
    dropped: u64,
}

impl ScanBudget {
    /// A new budget.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether a trigger for `tgid` at `now` may scan; counts it when not.
    pub fn admit(&mut self, tgid: u32, now: Instant) -> bool {
        while let Some(&t) = self.window.front() {
            if now.duration_since(t) >= Duration::from_secs(1) {
                self.window.pop_front();
            } else {
                break;
            }
        }
        let recent = self
            .last
            .get(&tgid)
            .is_some_and(|&t| now.duration_since(t) < SCAN_PER_PROCESS);
        if recent || self.window.len() >= SCANS_PER_SECOND {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        self.window.push_back(now);
        self.last.insert(tgid, now);
        if self.last.len() > 4096 {
            self.last.retain(|_, t| now.duration_since(*t) < SCAN_PER_PROCESS);
        }
        true
    }

    /// Triggers dropped so far.
    pub const fn dropped(&self) -> u64 {
        self.dropped
    }
}

/// The trust of a memory-only image's content (L1-6): the service hashes
/// `/proc/<pid>/exe` and asks whether the SHA-256 is a trusted identity.
pub trait ContentTrust: Send + Sync {
    /// Whether `sha256` is a trusted identity (`by_sha` of the trust index).
    fn trusted_sha256(&self, sha256: &[u8; 32]) -> bool;
}

/// The identity facts of an open image compared before and after hashing (S20).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImageFacts {
    /// Device.
    pub dev: u64,
    /// Inode.
    pub ino: u64,
    /// Size.
    pub size: u64,
    /// Change time in nanoseconds.
    pub ctime_ns: i64,
    /// Whether anyone holds it open for writing.
    pub writers: bool,
}

/// Whether a hashed memory-only image counts as trusted (S20).
///
/// Only when the content's hash is a trusted identity, the image did not
/// change while it was hashed, and nobody had it open for writing.
pub fn pending_verdict(before: &ImageFacts, after: &ImageFacts, hash_trusted: bool) -> bool {
    hash_trusted && before == after && !before.writers
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layouts_match_memory_h() {
        assert_eq!(ProtProc::default().to_kernel_bytes().len(), 16);
        assert_eq!(SockTag::default().to_kernel_bytes().len(), 24);
        assert_eq!(SocknameKey::default().to_kernel_bytes().len(), 48);
        assert_eq!(MemCfg::default().to_kernel_bytes().len(), 136);
        assert_eq!(MemEvent::default().to_kernel_bytes().len(), 88);
        assert_eq!(SweepPending::default().to_kernel_bytes().len(), 32);
    }

    #[test]
    fn records_round_trip() {
        let k = ObjKey {
            fs: 3,
            subvol: 5,
            ino: 77,
            generation: 9,
        };
        let pp = ProtProc {
            start_boottime: 42,
            bits: PP_SD | PP_AGENT,
        };
        assert_eq!(ProtProc::from_kernel_bytes(&pp.to_kernel_bytes()), Some(pp));
        let st = SockTag {
            tree_id: 1,
            class: SC_CMDSRV,
            id_bits: 8,
            uid: 1000,
            flags: STAG_IDENTITY,
        };
        assert_eq!(SockTag::from_kernel_bytes(&st.to_kernel_bytes()), Some(st));
        let sk = SocknameKey {
            anchor: k,
            level: 1,
            parent_hash: 11,
            name_hash: 12,
        };
        assert_eq!(SocknameKey::from_kernel_bytes(&sk.to_kernel_bytes()), Some(sk));
        let cfg = MemCfg {
            flags: MCFG_REFUSE_UNTRUSTED_MAP,
            name_prefix_lens: vec![0, 5, 11],
            parent_prefix_lens: vec![4],
            run_user: Some(k),
            tmp: None,
        };
        assert_eq!(MemCfg::from_kernel_bytes(&cfg.to_kernel_bytes()), Some(cfg));
        let ev = MemEvent {
            ts_ns: 1,
            tree_id: 2,
            start: 0x1000,
            end: 0x3000,
            kind: MEV_WX,
            tgid: 10,
            tid: 11,
            flags: taint::PT_UNTRUSTED,
            prot: 5,
            aux: 0,
            target: 0,
            detail: 0,
            obj: k,
        };
        assert_eq!(MemEvent::from_kernel_bytes(&ev.to_kernel_bytes()), Some(ev));
        assert_eq!(ev.trigger(), Some(MemTrigger::WriteExec));
        assert_eq!(ev.region(), Some((0x1000, 0x3000)));
        let sp = SweepPending {
            start_boottime: 7,
            obj: k,
        };
        assert_eq!(SweepPending::from_kernel_bytes(&sp.to_kernel_bytes()), Some(sp));
    }

    #[test]
    fn refused_events_do_not_trigger_scans() {
        let ev = MemEvent {
            kind: MEV_REFUSED,
            ..MemEvent::default()
        };
        assert_eq!(ev.trigger(), None);
        let rwx = MemEvent {
            kind: MEV_RWX,
            ..MemEvent::default()
        };
        assert_eq!(rwx.trigger(), Some(MemTrigger::ReadWriteExec));
        assert_eq!(rwx.region(), None, "an mmap's address is not known in the hook");
    }

    #[test]
    fn sweep_records_dedup_by_process() {
        let mut b = Vec::new();
        for (tgid, start) in [(5u32, 50u64), (5, 50), (6, 60)] {
            b.extend_from_slice(&tgid.to_ne_bytes());
            b.extend_from_slice(&0u32.to_ne_bytes());
            b.extend_from_slice(&start.to_ne_bytes());
        }
        b.extend_from_slice(&[1, 2, 3]);
        let recs = SweepRec::parse_all(&b);
        assert_eq!(
            recs,
            vec![
                SweepRec {
                    tgid: 5,
                    start_boottime: 50
                },
                SweepRec {
                    tgid: 6,
                    start_boottime: 60
                }
            ]
        );
    }

    #[test]
    fn flags_do_not_collide() {
        assert_ne!(PT_STOP_MAPSWEEP & taint::PT_STOP_REASONS, 0, "a stop reason");
        assert_eq!(PT_STOP_MAPSWEEP & taint::PT_STOP_GOVLOST, 0);
        assert_eq!(taint::PT_EXEC_MEMONLY & taint::PT_GOVERNED_MASK, 0);
        assert_eq!(taint::PT_EXEC_MEMONLY & taint::PT_FORK_NOCOPY, taint::PT_EXEC_MEMONLY);
        let ids = [
            taint::ID_INTERP,
            taint::ID_PKGMGR,
            taint::ID_SHELL,
            taint::ID_CMDSRV,
            taint::ID_FWD,
            taint::ID_CMDPAT,
            taint::ID_NETFETCH,
            taint::ID_PKGHELPER,
        ];
        for id in ids {
            assert_eq!(id & (ID_SECPROC | ID_CREDPROC), 0);
        }
    }

    #[test]
    fn a4_refuses_attach_and_audited_reads_outside_tree() {
        // ptrace attach, process_vm_*, /proc/<pid>/mem, pidfd_getfd.
        assert!(ptrace_refused(PTRACE_MODE_ATTACH | PTRACE_MODE_REALCREDS, false));
        assert!(ptrace_refused(PTRACE_MODE_ATTACH | PTRACE_MODE_FSCREDS, false));
        // environ, maps, fd, pagemap, kcmp.
        assert!(ptrace_refused(PTRACE_MODE_READ | PTRACE_MODE_FSCREDS, false));
        assert!(ptrace_refused(PTRACE_MODE_READ | PTRACE_MODE_REALCREDS, false));
        // /proc/<pid>/stat: NOAUDIT reads stay allowed (ps keeps working).
        assert!(!ptrace_refused(
            PTRACE_MODE_READ | PTRACE_MODE_FSCREDS | PTRACE_MODE_NOAUDIT,
            false
        ));
        // Own tree: allowed (debuggers of the program's own children).
        assert!(!ptrace_refused(PTRACE_MODE_ATTACH | PTRACE_MODE_REALCREDS, true));
    }

    #[test]
    fn a6_and_core_signals() {
        assert_eq!(
            signal_refused(9, PP_SD, false, true),
            Some(RR_A6),
            "sd even inside a tree"
        );
        assert_eq!(signal_refused(15, PP_AGENT, false, false), Some(RR_A6));
        assert_eq!(signal_refused(19, PP_SECPROC, false, false), Some(RR_A6));
        assert_eq!(signal_refused(0, PP_SD, false, false), None, "existence test");
        // PID 1 and systemd --user (Lead additions): refused unless in the caller's own tree.
        assert_eq!(signal_refused(15, 0, true, false), Some(RR_A6));
        assert_eq!(
            signal_refused(10, 0, true, false),
            Some(RR_A6),
            "SIGUSR1 to the manager"
        );
        assert_eq!(
            signal_refused(15, 0, true, true),
            None,
            "a tree member that calls itself systemd"
        );
        // Core-dumping signals to processes outside the tree (M21).
        for sig in [3, 4, 5, 6, 7, 8, 11, 24, 25, 31] {
            assert_eq!(signal_refused(sig, 0, false, false), Some(RR_A4), "{sig}");
            assert_eq!(signal_refused(sig, 0, false, true), None, "{sig} own tree");
        }
        assert_eq!(signal_refused(15, 0, false, false), None, "plain TERM is not A4");
        assert_eq!(
            signal_refused(9, PP_CREDPROC, false, false),
            None,
            "credential processes: A4 is for memory"
        );
        assert_eq!(signal_refused(40, 0, false, false), None, "real-time signals");
        assert!(
            signal_target_refused(PP_AGENT, false, true),
            "nice of the agent, even in a tree"
        );
        assert!(!signal_target_refused(0, false, false), "nice of an ordinary process");
    }

    #[test]
    fn a6_prlimit_and_a5_perf() {
        assert!(
            prlimit_refused(LSM_PRLIMIT_WRITE),
            "RLIMIT_CPU or RLIMIT_NOFILE of another process"
        );
        assert!(prlimit_refused(LSM_PRLIMIT_WRITE | 1));
        assert!(!prlimit_refused(1), "reading another process's limits");
        assert!(perf_refused(false, true), "CPU-wide event");
        assert!(perf_refused(true, false), "kernel sampling");
        assert!(!perf_refused(true, true), "profiling its own processes");
    }

    #[test]
    fn browsers_keep_credential_severity_without_refusal() {
        assert_eq!(exec_protection(ID_CREDPROC), PP_CREDPROC);
        assert_eq!(exec_protection(ID_CREDPROC | ID_BROWSER), PP_CREDAUDIT);
        assert_eq!(exec_protection(ID_BROWSER), 0, "a browser outside the set");
        assert_eq!(exec_protection(ID_SECPROC), PP_SECPROC);
        assert_eq!(ID_BROWSER, u32::from(prx_sd_trust::provenance::bits::BROWSER));
        assert_eq!(
            PP_CREDAUDIT & (PP_SD | PP_AGENT | PP_SECPROC | PP_CREDPROC | PP_KERNEL),
            0
        );
    }

    #[test]
    fn a6_sigio_owner_and_delivery() {
        for cmd in [F_SETOWN, F_SETOWN_EX, F_SETSIG] {
            assert!(sets_signal_owner(cmd, false), "{cmd}");
            assert!(!sets_signal_owner(cmd, true), "{cmd} is not an ioctl");
        }
        assert!(sets_signal_owner(FIOSETOWN, true) && sets_signal_owner(SIOCSPGRP, true));
        assert!(!sets_signal_owner(1, false), "F_GETFD");
        assert!(!sets_signal_owner(9, false), "F_GETOWN");
        assert!(!sets_signal_owner(TIOCSTI, true));
        // Arming without an owner: a tty then signals its foreground process group (MF-3).
        assert!(arms_sigio(F_SETFL, O_ASYNC, false));
        assert!(arms_sigio(F_SETFL, O_ASYNC | 0o4000, false));
        assert!(!arms_sigio(F_SETFL, 0o4000, false), "O_NONBLOCK alone");
        assert!(arms_sigio(FIOASYNC, 1, true));
        assert!(!arms_sigio(FIOASYNC, 0, true), "turning it off");
        assert!(!arms_sigio(F_SETFL, O_ASYNC, true), "F_SETFL is not an ioctl");
        assert!(set_owner_refused(4242, true), "owner sd or a protected process");
        assert!(!set_owner_refused(4242, false));
        assert!(!set_owner_refused(-4242, true), "process groups: decided at delivery");
        assert!(!set_owner_refused(0, true), "owner cleared");
        assert!(sigio_refused(PP_SD, false, true), "sd, even named from inside a tree");
        assert!(sigio_refused(PP_AGENT, false, false));
        assert!(sigio_refused(PP_SECPROC, false, true));
        assert!(sigio_refused(0, true, true), "PID 1 or systemd --user");
        assert!(
            sigio_refused(0, false, false),
            "any signal outside the tree, SIGKILL included"
        );
        assert!(!sigio_refused(0, false, true), "async I/O inside the own tree");
        assert!(
            !sigio_refused(PP_CREDPROC, false, true),
            "credential processes: A4 is for memory"
        );
    }

    #[test]
    fn a5_and_terminal_and_keys() {
        let (imax, cmax) = (LOCKDOWN_INTEGRITY_MAX, LOCKDOWN_CONFIDENTIALITY_MAX);
        assert!(lockdown_refused(1, imax, cmax));
        assert!(!lockdown_refused(0, imax, cmax));
        assert!(!lockdown_refused(imax, imax, cmax), "the integrity group marker");
        // /proc/kcore, kprobes, tracefs, IPsec keys (MF-8).
        assert!(lockdown_refused(imax + 1, imax, cmax), "confidentiality reasons");
        assert!(lockdown_refused(cmax - 1, imax, cmax));
        assert!(!lockdown_refused(cmax, imax, cmax), "the confidentiality group marker");
        assert!(kernel_load_refused(2));
        assert!(!kernel_load_refused(0));
        assert!(ioctl_refused(TIOCSTI));
        assert!(ioctl_refused(TIOCLINUX));
        assert!(!ioctl_refused(0x5401), "TCGETS");
        assert!(key_use_refused(KEY_NEED_READ, false, None, 7));
        assert!(key_use_refused(KEY_NEED_READ, false, Some(8), 7));
        assert!(!key_use_refused(KEY_NEED_READ, false, Some(7), 7));
        assert!(
            key_use_refused(KEY_NEED_READ, false, Some(0), 0),
            "tree 0 is never a match"
        );
        assert!(!key_use_refused(1, false, None, 7), "view only");
        // S-4: writes, and the search an asymmetric-key operation needs.
        assert!(key_use_refused(KEY_NEED_WRITE, false, None, 7));
        assert!(
            key_use_refused(KEY_NEED_SEARCH, false, None, 7),
            "keyctl_pkey_sign of the user's key"
        );
        assert!(!key_use_refused(KEY_NEED_SEARCH, true, None, 7), "searching a keyring");
        assert!(!key_use_refused(KEY_NEED_SEARCH, false, Some(7), 7), "its own key");
        assert_eq!(key_ref_to_addr(0xffff_8880_1234_5671), 0xffff_8880_1234_5670);
    }

    #[test]
    fn unix_peers_by_class_and_tree() {
        let tag = |class, tree_id| SockTag {
            tree_id,
            class,
            ..SockTag::default()
        };
        assert!(unix_peer_refused(Some(&tag(SC_CRED_AGENT, 0)), 5));
        assert!(unix_peer_refused(Some(&tag(SC_PRIV_CONTROL, 0)), 5));
        assert!(unix_peer_refused(Some(&tag(SC_CMDSRV, 9)), 5));
        assert!(!unix_peer_refused(Some(&tag(SC_CMDSRV, 5)), 5), "own tree's server");
        assert!(!unix_peer_refused(Some(&tag(SC_BUS_SESSION, 0)), 5), "bus: B0-L7");
        assert!(!unix_peer_refused(Some(&tag(SC_ROOT_DAEMON, 0)), 5), "root: B0-L2S");
        assert!(!unix_peer_refused(None, 5));
        assert!(listener_identity_tags(Some(taint::ID_CMDSRV), "tmux: server"));
        assert!(!listener_identity_tags(Some(taint::ID_CMDSRV), "systemd"));
        assert!(!listener_identity_tags(None, "tmux"));
        assert!(!listener_identity_tags(Some(taint::ID_SHELL), "bash"));
    }

    #[test]
    fn loader_names() {
        assert!(is_loader_name("ld-linux-x86-64.so.2"));
        assert!(is_loader_name("ld-musl-x86_64.so.1"));
        assert!(is_loader_name("ld.so"));
        assert!(!is_loader_name("ldconfig"));
        assert!(!is_loader_name("bash"));
    }

    #[test]
    fn class_codes_cover_trust_socket_classes() {
        for (name, code) in [
            ("bus-system", SC_BUS_SYSTEM),
            ("bus-session", SC_BUS_SESSION),
            ("credential-agent", SC_CRED_AGENT),
            ("privileged-control", SC_PRIV_CONTROL),
            ("root-daemon", SC_ROOT_DAEMON),
            ("root-allowed", SC_ROOT_ALLOWED),
            ("command-server", SC_CMDSRV),
        ] {
            assert_eq!(socket_class_code(name), Some(code));
        }
        assert_eq!(socket_class_code("other"), None);
    }

    #[test]
    fn hashes_are_fnv1a_with_distinct_seeds() {
        assert_eq!(fnv1a(NAME_SEED_EXACT, b""), NAME_SEED_EXACT);
        // The FNV-1a 64 test vector for "a".
        assert_eq!(exact_hash(b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_ne!(exact_hash(b"bus"), prefix_hash(b"bus"));
        assert_eq!(prefix_hash(b""), NAME_SEED_PREFIX);
        assert_eq!(mix64(0), 0);
        assert_eq!(runtime_path_hash([]), 0);
        assert_eq!(
            runtime_path_hash(["gnupg"]),
            mix64(exact_hash(b"gnupg")),
            "one component: what name_class computes for a parent at depth 1"
        );
    }

    fn homes() -> Vec<PathBuf> {
        vec![PathBuf::from("/home/alice")]
    }

    #[test]
    fn socket_objects_compile_to_kernel_keys() {
        let entries = [
            (SC_BUS_SYSTEM, "/run/dbus/system_bus_socket"),
            (SC_BUS_SESSION, "$XDG_RUNTIME_DIR/bus"),
            (SC_CRED_AGENT, "$XDG_RUNTIME_DIR/gnupg/S.gpg-agent*"),
            (SC_CRED_AGENT, "$XDG_RUNTIME_DIR/keyring/*"),
            (SC_CRED_AGENT, "/tmp/ssh-*/agent.*"),
            (SC_CRED_AGENT, "~/.gnupg/S.gpg-agent*"),
            (SC_CRED_AGENT, "$XDG_RUNTIME_DIR/kwallet*.socket"),
            (SC_ROOT_DAEMON, "/run/systemd/io.systemd.*"),
            (SC_ROOT_ALLOWED, "/run/systemd/notify"),
            (SC_PRIV_CONTROL, "/run/docker.sock"),
            (SC_CMDSRV, "@/tmp/.X11-unix/X0"),
        ];
        let c = CompiledNames::compile(entries, &homes());
        assert!(c.rejected.is_empty(), "{:?}", c.rejected);
        assert_eq!(c.widened, vec!["$XDG_RUNTIME_DIR/kwallet*.socket".to_owned()]);
        let run = Anchor::Runtime;
        assert_eq!(c.class_at(&run, 0, 0, "bus"), SC_BUS_SESSION);
        assert_eq!(c.class_at(&run, 0, 0, "busy"), SC_NONE);
        assert_eq!(c.class_at(&run, 0, 0, "kwalletd6.socket"), SC_CRED_AGENT);
        let gnupg = runtime_path_hash(["gnupg"]);
        assert_eq!(c.class_at(&run, 1, gnupg, "S.gpg-agent.ssh"), SC_CRED_AGENT);
        assert_eq!(c.class_at(&run, 1, gnupg, "S.dirmngr"), SC_NONE);
        let keyring = runtime_path_hash(["keyring"]);
        assert_eq!(c.class_at(&run, 1, keyring, "control"), SC_CRED_AGENT, "bare star");
        let systemd = Anchor::Path(PathBuf::from("/run/systemd"));
        assert_eq!(c.class_at(&systemd, 0, 0, "io.systemd.Machine"), SC_ROOT_DAEMON);
        assert_eq!(c.class_at(&systemd, 0, 0, "notify"), SC_ROOT_ALLOWED);
        let home = Anchor::Path(PathBuf::from("/home/alice/.gnupg"));
        assert_eq!(c.class_at(&home, 0, 0, "S.gpg-agent"), SC_CRED_AGENT);
        // `/tmp/ssh-*/agent.*`: grandparent /tmp, parent prefix `ssh-`.
        let tmp = Anchor::Path(PathBuf::from("/tmp"));
        let ssh = mix64(prefix_hash(b"ssh-"));
        assert_eq!(c.class_at(&tmp, 1, ssh, "agent.1234"), SC_CRED_AGENT);
        assert_eq!(c.parent_prefix_lens, vec![4]);
        assert_eq!(c.class_at(&Anchor::Abstract, 0, 0, "/tmp/.X11-unix/X0"), SC_CMDSRV);
        let anchors = c.anchor_paths();
        assert!(anchors.contains(Path::new("/run/dbus")));
        assert!(anchors.contains(Path::new("/tmp")));
        assert!(anchors.contains(Path::new("/home/alice/.gnupg")));
        // Every prefix length the rules use is in the configuration.
        for l in [11u32, 0, 6, 7, 11] {
            assert!(c.name_prefix_lens.contains(&l), "{l}");
        }
    }

    #[test]
    fn root_allowed_wins_a_key_collision() {
        let c = CompiledNames::compile(
            [
                (SC_ROOT_DAEMON, "/run/systemd/notify"),
                (SC_ROOT_ALLOWED, "/run/systemd/notify"),
                (SC_CRED_AGENT, "/run/systemd/notify"),
            ],
            &homes(),
        );
        assert_eq!(c.rules.len(), 1);
        let systemd = Anchor::Path(PathBuf::from("/run/systemd"));
        assert_eq!(c.class_at(&systemd, 0, 0, "notify"), SC_ROOT_ALLOWED);
    }

    #[test]
    fn runtime_set_directories_and_ancestors() {
        let c = CompiledNames::compile(
            [
                (SC_SET_PERSIST, "$XDG_RUNTIME_DIR/systemd/user/**"),
                (SC_CMDSRV_DIR, "$XDG_RUNTIME_DIR/tmux-1000"),
            ],
            &homes(),
        );
        assert!(c.rejected.is_empty(), "{:?}", c.rejected);
        let run = Anchor::Runtime;
        assert_eq!(c.class_at(&run, 0, 0, "systemd"), SC_SET_ANCESTOR);
        assert_eq!(
            c.class_at(&run, 1, runtime_path_hash(["systemd"]), "user"),
            SC_SET_PERSIST
        );
        assert_eq!(c.class_at(&run, 0, 0, "tmux-1000"), SC_CMDSRV_DIR);
        // MF-9: a socket bound inside the server's directory is the server's socket.
        assert_eq!(
            c.class_at(&run, 1, runtime_path_hash(["tmux-1000"]), "default"),
            SC_CMDSRV
        );
    }

    #[test]
    fn sockets_inside_command_server_directories_are_servers() {
        let c = CompiledNames::compile(
            [
                (SC_CMDSRV_DIR, "/tmp/tmux-*"),
                (SC_CMDSRV_DIR, "$XDG_RUNTIME_DIR/kitty-*"),
            ],
            &homes(),
        );
        assert!(
            c.rejected.is_empty(),
            "the kernel-unfollowable inside pattern is not an error: {:?}",
            c.rejected
        );
        let tmp = Anchor::Path(PathBuf::from("/tmp"));
        assert_eq!(c.class_at(&tmp, 0, 0, "tmux-1000"), SC_CMDSRV_DIR);
        let tmux = mix64(prefix_hash(b"tmux-"));
        assert_eq!(c.class_at(&tmp, 1, tmux, "default"), SC_CMDSRV, "squatted socket");
        assert_eq!(c.class_at(&tmp, 1, tmux, "anything"), SC_CMDSRV);
        assert_eq!(c.class_at(&tmp, 0, 0, "default"), SC_NONE, "not inside the directory");
        assert!(c.name_prefix_lens.contains(&0), "the bare star");
    }

    #[test]
    fn unsupported_patterns_are_reported() {
        let c = CompiledNames::compile(
            [
                (SC_CRED_AGENT, "relative/sock"),
                (SC_CRED_AGENT, "/a/*/b/c"),
                (SC_CRED_AGENT, "$XDG_RUNTIME_DIR/x?/y"),
                (SC_CRED_AGENT, "$XDG_RUNTIME_DIR/a/b/c/d/e"),
                (SC_CRED_AGENT, "$XDG_RUNTIME_DIR/a/**"),
                (SC_CRED_AGENT, "$XDG_RUNTIME_DIR/*/sock"),
            ],
            &homes(),
        );
        assert!(c.rules.is_empty(), "{:?}", c.rules);
        assert_eq!(c.rejected.len(), 6, "{:?}", c.rejected);
        assert!(matches!(c.rejected.first(), Some((_, NameError::NotAnchored))));
        assert!(c.rejected.iter().any(|(_, e)| *e == NameError::TooDeep));
        let long = format!("/run/{}", "x".repeat(NAME_MAX_HASHED));
        let c = CompiledNames::compile([(SC_CRED_AGENT, long.as_str())], &homes());
        assert_eq!(c.rejected.first().map(|(_, e)| e.clone()), Some(NameError::TooLong));
    }

    #[test]
    fn prefix_lengths_are_bounded() {
        let pats: Vec<String> = (1..=SOCKNAME_PREFIX_LENS + 1)
            .map(|n| format!("/run/{}*", "p".repeat(n)))
            .collect();
        let c = CompiledNames::compile(pats.iter().map(|p| (SC_CRED_AGENT, p.as_str())), &homes());
        assert_eq!(c.name_prefix_lens.len(), SOCKNAME_PREFIX_LENS);
        assert_eq!(c.rejected.len(), 1);
        assert_eq!(
            c.rejected.first().map(|(_, e)| e.clone()),
            Some(NameError::TooManyPrefixLengths)
        );
    }

    #[test]
    fn rule_keys_use_pseudo_anchors() {
        let c = CompiledNames::compile([(SC_BUS_SESSION, "$XDG_RUNTIME_DIR/bus")], &homes());
        let key = c.rules.first().and_then(|r| r.key(None));
        assert_eq!(key.map(|k| k.anchor.fs), Some(ANCHOR_RUNTIME));
        let c = CompiledNames::compile([(SC_BUS_SYSTEM, "/run/dbus/system_bus_socket")], &homes());
        assert_eq!(c.rules.first().and_then(|r| r.key(None)), None, "unresolved anchor");
        let k = ObjKey {
            fs: 2,
            ino: 9,
            ..ObjKey::default()
        };
        assert_eq!(c.rules.first().and_then(|r| r.key(Some(k))).map(|x| x.anchor), Some(k));
    }

    #[test]
    fn degraded_rows_by_tier() {
        let facts = |tier, tiocsti, anon| MemFacts {
            tier,
            yama_scope: Some(1),
            tiocsti,
            anon_inode_hook: anon,
            perf_hook: true,
        };
        assert_eq!(degraded_rows(&facts(Tier::Off, Tiocsti::Absent, false)), 0);
        assert_eq!(degraded_rows(&facts(Tier::Tier1, Tiocsti::Absent, true)), 0);
        assert_eq!(degraded_rows(&facts(Tier::Tier1, Tiocsti::Enabled, false)), D_A5);
        let t2 = degraded_rows(&facts(Tier::Tier2, Tiocsti::Disabled, true));
        assert_eq!(t2, D_A4 | D_A5 | D_A6 | D_AG | D_CS | D_MAP);
        assert_eq!(degraded_rows(&facts(Tier::Tier2, Tiocsti::Absent, true)), t2 | D_TTY);
        assert_eq!(degraded_rows(&facts(Tier::Tier2, Tiocsti::Enabled, true)), t2 | D_TTY);
    }

    #[test]
    fn tiocsti_sysctl() {
        assert_eq!(Tiocsti::parse(None), Tiocsti::Absent);
        assert_eq!(Tiocsti::parse(Some("0\n")), Tiocsti::Disabled);
        assert_eq!(Tiocsti::parse(Some("1\n")), Tiocsti::Enabled);
        assert!(should_disable_tiocsti(Tier::Tier2, false, Tiocsti::Enabled));
        assert!(
            !should_disable_tiocsti(Tier::Tier2, true, Tiocsti::Enabled),
            "test scope"
        );
        assert!(!should_disable_tiocsti(Tier::Tier1, false, Tiocsti::Enabled));
        assert!(!should_disable_tiocsti(Tier::Tier2, false, Tiocsti::Absent));
    }

    #[test]
    fn scan_budget_per_process_and_global() {
        let t0 = Instant::now();
        let mut b = ScanBudget::new();
        assert!(b.admit(1, t0));
        assert!(!b.admit(1, t0 + Duration::from_millis(500)), "2 s per process");
        assert!(b.admit(1, t0 + Duration::from_millis(2_000)));
        let t1 = t0 + Duration::from_secs(10);
        for pid in 100..116 {
            assert!(b.admit(pid, t1), "{pid}");
        }
        assert!(!b.admit(200, t1), "16 per second");
        assert!(b.admit(200, t1 + Duration::from_secs(1)));
        assert_eq!(b.dropped(), 2);
    }

    #[test]
    fn h5_marks_only_trusted_processes() {
        let hit = ScanVerdict {
            high_or_critical_in_anon_exec: true,
        };
        assert!(scan_hijacks(hit, 0));
        assert!(scan_hijacks(hit, taint::PT_NETIO));
        assert!(!scan_hijacks(hit, taint::PT_UNTRUSTED), "already governed: rule K only");
        assert!(!scan_hijacks(ScanVerdict::default(), 0));
    }

    #[test]
    fn pending_hash_needs_unchanged_image() {
        let f = ImageFacts {
            dev: 1,
            ino: 2,
            size: 3,
            ctime_ns: 4,
            writers: false,
        };
        assert!(pending_verdict(&f, &f, true));
        assert!(!pending_verdict(&f, &f, false));
        let changed = ImageFacts { size: 9, ..f };
        assert!(!pending_verdict(&f, &changed, true), "changed while hashed");
        let open = ImageFacts { writers: true, ..f };
        assert!(!pending_verdict(&open, &open, true), "open for writing (S20)");
    }
}
