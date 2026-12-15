//! The memory layer's part of the taint loader and service (batch B0-L2M,
//! design revision 6.1 sections 1.12, 2.2 to 2.6 and TR-7 G2).
//!
//! A child module of the loader: it loads with the taint object (the BPF
//! unit `memory.bpf.c` is included by `taint.bpf.c`), pins its maps next to
//! the taint maps, and adds its programs to the generation's attach list. It
//! also owns two service threads:
//!
//! - `b0-mem-ctl`: resolves `PT_PENDING_HASH` by hashing `/proc/<pid>/exe`
//!   (L1-6, S20) and runs the tier 2 mapper sweep for stopped writers of
//!   mapped trusted objects (G2): every process with an executable mapping of
//!   the object becomes `PT_HIJACKED`, then the writer resumes;
//! - `b0-mem-scan`: consumes the bulk ring, forwards audit records, and runs
//!   the memory-scan triggers through the scan budget into a [`MemScanSink`]
//!   (2.6); a High or Critical verdict on a trusted process sets
//!   `PT_HIJACKED` (H-5).

use super::taint_skel::{OpenTaintMaps, OpenTaintProgs, TaintSkel};
use super::{LoadPlan, TaintMaps, delete_key, handle, pidfd_open, prog_fd, run_iter};
use crate::liveness::{SourceLiveness, spawn_reader};
use crate::memory::{
    self, CompiledNames, ContentTrust, ImageFacts, MemCfg, MemEvent, MemFacts, MemScanSink, ProtProc, SockTag,
    SweepPending, SweepRec, Tiocsti,
};
use crate::taint::{self, CtlReq, EventKind, ObjKey, TaintEvent, Tier};
use anyhow::{Context, Result};
use libbpf_rs::{MapCore as _, MapFlags, MapHandle};
use sha2::Digest as _;
use std::collections::BTreeSet;
use std::io::Read as _;
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;

/// The tier 2 terminal-injection sysctl (6.2+).
const TIOCSTI_SYSCTL: &str = "/proc/sys/dev/tty/legacy_tiocsti";
/// Yama's ptrace scope.
const YAMA_SCOPE: &str = "/proc/sys/kernel/yama/ptrace_scope";

/// Optional kernel functions this layer's programs need.
#[derive(Debug, Clone, Copy, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one independent availability flag per probed kernel function"
)]
pub(super) struct MemFuncs {
    /// `bpf_lsm_inode_init_security_anon` (5.12+): userfaultfd refusal with LSM programs.
    anon_lsm: bool,
    /// `security_inode_init_security_anon` (5.12+): the same with `fmod_ret`.
    anon_fn: bool,
    /// `bpf_lsm_file_ioctl_compat` (6.7+; before, compat ioctls go through `file_ioctl`).
    ioctl_compat_lsm: bool,
    /// `security_file_ioctl_compat` (6.7+).
    ioctl_compat_fn: bool,
    /// `unix_bind`, traceable (object class written in the bind call).
    unix_bind: bool,
    /// The Unix socket iterator (5.17+): the start walk.
    iter_unix: bool,
    /// The task VMA iterator (5.12+): the tier 2 mapper sweep.
    iter_task_vma: bool,
    /// `bpf_lsm_perf_event_alloc`: perf refusal with LSM programs (audit MF-8).
    perf_lsm: bool,
    /// `security_perf_event_alloc`: the same with `fmod_ret` (absent without `CONFIG_PERF_EVENTS`).
    perf_fn: bool,
    /// `bpf_lsm_key_permission` (absent without `CONFIG_KEYS`): kernel key refusal with LSM programs.
    keyperm_lsm: bool,
    /// `security_key_permission`: the same with `fmod_ret`.
    keyperm_fn: bool,
}

impl MemFuncs {
    pub(super) fn probe() -> Self {
        let has = super::super::probe::kernel_has_func;
        Self {
            anon_lsm: has("bpf_lsm_inode_init_security_anon"),
            anon_fn: has("security_inode_init_security_anon"),
            ioctl_compat_lsm: has("bpf_lsm_file_ioctl_compat"),
            ioctl_compat_fn: has("security_file_ioctl_compat"),
            unix_bind: has("unix_bind"),
            iter_unix: has("bpf_iter_unix"),
            iter_task_vma: has("bpf_iter_task_vma"),
            perf_lsm: has("bpf_lsm_perf_event_alloc"),
            perf_fn: has("security_perf_event_alloc"),
            keyperm_lsm: has("bpf_lsm_key_permission"),
            keyperm_fn: has("security_key_permission"),
        }
    }

    /// Whether tier 1 refuses userfaultfd with the selected refusal kind.
    const fn anon_hook(self, lsm: bool) -> bool {
        if lsm { self.anon_lsm } else { self.anon_fn }
    }

    const fn perf_hook(self, lsm: bool) -> bool {
        if lsm { self.perf_lsm } else { self.perf_fn }
    }
}

/// Whether the load may leave program `name` out when the kernel refuses
/// it: the memory layer's refusal and tracing programs, each of which
/// guards one row (the taint core, the entry points and self-protection
/// may not be left out).
pub(super) fn optional(name: &str) -> bool {
    name.starts_with("mem_")
}

/// The maps this layer pins, by pin name.
const PINS: [&str; 13] = [
    "protected_proc",
    "sock_tags",
    "socket_names",
    "mem_cfg",
    "key_tree",
    "tree_dirs",
    "mem_counters",
    "mem_sweep_obj",
    "sweep_pending",
    "mem_ring",
    "fown_tree",
    "mkdir_mark",
    "sock_tag_addr",
];

/// Pins this layer's maps under the maps directory (pinned maps are reused,
/// so tags, protected processes and key owners survive a restart, 1.11).
pub(super) fn pin_maps(m: &mut OpenTaintMaps<'_>, dir: &Path) -> Result<()> {
    let maps = [
        &mut m.protected_proc,
        &mut m.sock_tags,
        &mut m.socket_names,
        &mut m.mem_cfg,
        &mut m.key_tree,
        &mut m.tree_dirs,
        &mut m.mem_counters,
        &mut m.mem_sweep_obj,
        &mut m.sweep_pending,
        &mut m.mem_ring,
        &mut m.fown_tree,
        &mut m.mkdir_mark,
        &mut m.sock_tag_addr,
    ];
    for (name, map) in PINS.into_iter().zip(maps) {
        map.set_pin_path(dir.join(name))
            .with_context(|| format!("pin {name}"))?;
    }
    Ok(())
}

/// The tier 1 program pairs: `(link name, lsm, fmod_ret, lsm available, fmod_ret available)`.
macro_rules! t1_pairs {
    ($p:expr, $f:expr) => {
        [
            (
                "mem_t1_ptrace",
                &$p.mem_t1_ptrace_lsm,
                &$p.mem_t1_ptrace_fmod,
                true,
                true,
            ),
            (
                "mem_t1_traceme",
                &$p.mem_t1_traceme_lsm,
                &$p.mem_t1_traceme_fmod,
                true,
                true,
            ),
            ("mem_t1_kill", &$p.mem_t1_kill_lsm, &$p.mem_t1_kill_fmod, true, true),
            (
                "mem_t1_prlimit",
                &$p.mem_t1_prlimit_lsm,
                &$p.mem_t1_prlimit_fmod,
                true,
                true,
            ),
            (
                "mem_t1_setnice",
                &$p.mem_t1_setnice_lsm,
                &$p.mem_t1_setnice_fmod,
                true,
                true,
            ),
            (
                "mem_t1_setsched",
                &$p.mem_t1_setsched_lsm,
                &$p.mem_t1_setsched_fmod,
                true,
                true,
            ),
            (
                "mem_t1_setioprio",
                &$p.mem_t1_setioprio_lsm,
                &$p.mem_t1_setioprio_fmod,
                true,
                true,
            ),
            ("mem_t1_fcntl", &$p.mem_t1_fcntl_lsm, &$p.mem_t1_fcntl_fmod, true, true),
            ("mem_t1_sigio", &$p.mem_t1_sigio_lsm, &$p.mem_t1_sigio_fmod, true, true),
            ("mem_t1_kread", &$p.mem_t1_kread_lsm, &$p.mem_t1_kread_fmod, true, true),
            ("mem_t1_kload", &$p.mem_t1_kload_lsm, &$p.mem_t1_kload_fmod, true, true),
            (
                "mem_t1_lockdown",
                &$p.mem_t1_lockdown_lsm,
                &$p.mem_t1_lockdown_fmod,
                true,
                true,
            ),
            (
                "mem_t1_perf",
                &$p.mem_t1_perf_lsm,
                &$p.mem_t1_perf_fmod,
                $f.perf_lsm,
                $f.perf_fn,
            ),
            (
                "mem_t1_anon",
                &$p.mem_t1_anon_lsm,
                &$p.mem_t1_anon_fmod,
                $f.anon_lsm,
                $f.anon_fn,
            ),
            ("mem_t1_ioctl", &$p.mem_t1_ioctl_lsm, &$p.mem_t1_ioctl_fmod, true, true),
            (
                "mem_t1_ioctlc",
                &$p.mem_t1_ioctlc_lsm,
                &$p.mem_t1_ioctlc_fmod,
                $f.ioctl_compat_lsm,
                $f.ioctl_compat_fn,
            ),
            (
                "mem_t1_keyperm",
                &$p.mem_t1_keyperm_lsm,
                &$p.mem_t1_keyperm_fmod,
                $f.keyperm_lsm,
                $f.keyperm_fn,
            ),
            (
                "mem_t1_ustream",
                &$p.mem_t1_ustream_lsm,
                &$p.mem_t1_ustream_fmod,
                true,
                true,
            ),
            (
                "mem_t1_umaysend",
                &$p.mem_t1_umaysend_lsm,
                &$p.mem_t1_umaysend_fmod,
                true,
                true,
            ),
            (
                "mem_t1_icreate",
                &$p.mem_t1_icreate_lsm,
                &$p.mem_t1_icreate_fmod,
                true,
                true,
            ),
            (
                "mem_t1_imkdir",
                &$p.mem_t1_imkdir_lsm,
                &$p.mem_t1_imkdir_fmod,
                true,
                true,
            ),
            (
                "mem_t1_isymlink",
                &$p.mem_t1_isymlink_lsm,
                &$p.mem_t1_isymlink_fmod,
                true,
                true,
            ),
            ("mem_t1_ilink", &$p.mem_t1_ilink_lsm, &$p.mem_t1_ilink_fmod, true, true),
            (
                "mem_t1_imknod",
                &$p.mem_t1_imknod_lsm,
                &$p.mem_t1_imknod_fmod,
                true,
                true,
            ),
            (
                "mem_t1_irename",
                &$p.mem_t1_irename_lsm,
                &$p.mem_t1_irename_fmod,
                true,
                true,
            ),
            (
                "mem_t1_sbmount",
                &$p.mem_t1_sbmount_lsm,
                &$p.mem_t1_sbmount_fmod,
                true,
                true,
            ),
            (
                "mem_t1_movemount",
                &$p.mem_t1_movemount_lsm,
                &$p.mem_t1_movemount_fmod,
                true,
                true,
            ),
            ("mem_t1_mmap", &$p.mem_t1_mmap_lsm, &$p.mem_t1_mmap_fmod, true, true),
            (
                "mem_t1_mprotect",
                &$p.mem_t1_mprotect_lsm,
                &$p.mem_t1_mprotect_fmod,
                true,
                true,
            ),
            ("mem_t1_fopen", &$p.mem_t1_fopen_lsm, &$p.mem_t1_fopen_fmod, true, true),
        ]
    };
}

/// The tracing programs: `(link name, program, enabled)`.
macro_rules! tracing_progs {
    ($p:expr, $f:expr) => {
        [
            ("mem_exec_ident", &$p.mem_exec_ident, true),
            ("mem_ptrace_exit", &$p.mem_ptrace_exit, true),
            ("mem_traceme_exit", &$p.mem_traceme_exit, true),
            ("mem_key_alloc", &$p.mem_key_alloc, true),
            ("mem_key_free", &$p.mem_key_free, true),
            ("mem_file_free", &$p.mem_file_free, true),
            ("mem_listen", &$p.mem_listen, true),
            ("mem_unix_bind", &$p.mem_unix_bind, $f.unix_bind),
            ("mem_inode_mkdir", &$p.mem_inode_mkdir, true),
            ("mem_d_instantiate", &$p.mem_d_instantiate, true),
            ("mem_sk_free", &$p.mem_sk_free, true),
            ("mem_sweep_write", &$p.mem_sweep_write, true),
            ("mem_mmap_exit", &$p.mem_mmap_exit, true),
            ("mem_mprotect_exit", &$p.mem_mprotect_exit, true),
        ]
    };
}

/// Sets which of this layer's programs load (`with_syscall`: the kfunc
/// control program loads, so the identity variant of the start walk does).
pub(super) fn set_autoload(p: &mut OpenTaintProgs<'_>, plan: &LoadPlan, with_syscall: bool) {
    let f = plan.funcs.mem;
    let (lsm, fmod) = (plan.lsm, plan.fmod);
    // One autoload decision per program; `&mut` access through the pair list is not possible, so
    // the pairs are listed by name here, mirroring `t1_pairs!`; the root test
    // `every_memory_program_attached` checks that each pair's link is pinned.
    let pairs: [(&mut libbpf_rs::OpenProgramMut<'_>, bool); 60] = [
        (&mut p.mem_t1_ptrace_lsm, lsm),
        (&mut p.mem_t1_ptrace_fmod, fmod),
        (&mut p.mem_t1_traceme_lsm, lsm),
        (&mut p.mem_t1_traceme_fmod, fmod),
        (&mut p.mem_t1_kill_lsm, lsm),
        (&mut p.mem_t1_kill_fmod, fmod),
        (&mut p.mem_t1_prlimit_lsm, lsm),
        (&mut p.mem_t1_prlimit_fmod, fmod),
        (&mut p.mem_t1_setnice_lsm, lsm),
        (&mut p.mem_t1_setnice_fmod, fmod),
        (&mut p.mem_t1_setsched_lsm, lsm),
        (&mut p.mem_t1_setsched_fmod, fmod),
        (&mut p.mem_t1_setioprio_lsm, lsm),
        (&mut p.mem_t1_setioprio_fmod, fmod),
        (&mut p.mem_t1_fcntl_lsm, lsm),
        (&mut p.mem_t1_fcntl_fmod, fmod),
        (&mut p.mem_t1_sigio_lsm, lsm),
        (&mut p.mem_t1_sigio_fmod, fmod),
        (&mut p.mem_t1_kread_lsm, lsm),
        (&mut p.mem_t1_kread_fmod, fmod),
        (&mut p.mem_t1_kload_lsm, lsm),
        (&mut p.mem_t1_kload_fmod, fmod),
        (&mut p.mem_t1_lockdown_lsm, lsm),
        (&mut p.mem_t1_lockdown_fmod, fmod),
        (&mut p.mem_t1_perf_lsm, lsm && f.perf_lsm),
        (&mut p.mem_t1_perf_fmod, fmod && f.perf_fn),
        (&mut p.mem_t1_anon_lsm, lsm && f.anon_lsm),
        (&mut p.mem_t1_anon_fmod, fmod && f.anon_fn),
        (&mut p.mem_t1_ioctl_lsm, lsm),
        (&mut p.mem_t1_ioctl_fmod, fmod),
        (&mut p.mem_t1_ioctlc_lsm, lsm && f.ioctl_compat_lsm),
        (&mut p.mem_t1_ioctlc_fmod, fmod && f.ioctl_compat_fn),
        (&mut p.mem_t1_keyperm_lsm, lsm && f.keyperm_lsm),
        (&mut p.mem_t1_keyperm_fmod, fmod && f.keyperm_fn),
        (&mut p.mem_t1_ustream_lsm, lsm),
        (&mut p.mem_t1_ustream_fmod, fmod),
        (&mut p.mem_t1_umaysend_lsm, lsm),
        (&mut p.mem_t1_umaysend_fmod, fmod),
        (&mut p.mem_t1_icreate_lsm, lsm),
        (&mut p.mem_t1_icreate_fmod, fmod),
        (&mut p.mem_t1_imkdir_lsm, lsm),
        (&mut p.mem_t1_imkdir_fmod, fmod),
        (&mut p.mem_t1_isymlink_lsm, lsm),
        (&mut p.mem_t1_isymlink_fmod, fmod),
        (&mut p.mem_t1_ilink_lsm, lsm),
        (&mut p.mem_t1_ilink_fmod, fmod),
        (&mut p.mem_t1_imknod_lsm, lsm),
        (&mut p.mem_t1_imknod_fmod, fmod),
        (&mut p.mem_t1_irename_lsm, lsm),
        (&mut p.mem_t1_irename_fmod, fmod),
        (&mut p.mem_t1_sbmount_lsm, lsm),
        (&mut p.mem_t1_sbmount_fmod, fmod),
        (&mut p.mem_t1_movemount_lsm, lsm),
        (&mut p.mem_t1_movemount_fmod, fmod),
        (&mut p.mem_t1_mmap_lsm, lsm),
        (&mut p.mem_t1_mmap_fmod, fmod),
        (&mut p.mem_t1_mprotect_lsm, lsm),
        (&mut p.mem_t1_mprotect_fmod, fmod),
        (&mut p.mem_t1_fopen_lsm, lsm),
        (&mut p.mem_t1_fopen_fmod, fmod),
    ];
    for (prog, on) in pairs {
        prog.set_autoload(on);
    }
    p.mem_unix_bind.set_autoload(f.unix_bind);
    p.mem_unix_walk.set_autoload(f.iter_unix && with_syscall);
    p.mem_unix_walk_obj.set_autoload(f.iter_unix && !with_syscall);
    p.mem_sweep_vma.set_autoload(f.iter_task_vma);
}

/// This layer's entries of the generation's attach list.
pub(super) fn attach_list<'a, 'obj>(
    skel: &'a TaintSkel<'obj>,
    plan: &LoadPlan,
) -> Vec<(&'static str, &'a libbpf_rs::ProgramMut<'obj>, bool)> {
    let p = &skel.progs;
    let f = plan.funcs.mem;
    let (lsm, fmod) = (plan.lsm, plan.fmod);
    let mut out: Vec<(&'static str, &'a libbpf_rs::ProgramMut<'obj>, bool)> =
        tracing_progs!(p, f).into_iter().collect();
    for (name, l, m, l_ok, m_ok) in t1_pairs!(p, f) {
        let (prog, on) = if lsm { (l, l_ok) } else { (m, fmod && m_ok) };
        out.push((name, prog, (lsm || fmod) && on));
    }
    out
}

/// This layer's map handles and iterator programs.
pub(super) struct MemMaps {
    protected_proc: MapHandle,
    sock_tags: MapHandle,
    socket_names: MapHandle,
    mem_cfg: MapHandle,
    mem_counters: MapHandle,
    mem_sweep_obj: MapHandle,
    sweep_pending: MapHandle,
    mem_ring: MapHandle,
    sweep_prog: Option<OwnedFd>,
    unix_walk_prog: Option<OwnedFd>,
    funcs: MemFuncs,
    lsm: bool,
    /// One mapper sweep at a time (`mem_sweep_obj` has one slot).
    sweep: parking_lot::Mutex<()>,
}

impl MemMaps {
    pub(super) fn new(skel: &TaintSkel<'_>, plan: &LoadPlan, with_syscall: bool) -> Result<Self> {
        let f = plan.funcs.mem;
        let m = &skel.maps;
        let p = &skel.progs;
        // A program the kernel refused is not loaded: its walk is not run.
        let loaded = |name: &str| !plan.refused.contains(name);
        let unix_walk_prog = match (f.iter_unix, with_syscall) {
            (true, true) if loaded("mem_unix_walk") => Some(prog_fd(&p.mem_unix_walk, "mem_unix_walk")?),
            (true, false) if loaded("mem_unix_walk_obj") => Some(prog_fd(&p.mem_unix_walk_obj, "mem_unix_walk_obj")?),
            _ => None,
        };
        Ok(Self {
            protected_proc: handle(&m.protected_proc, "protected_proc")?,
            sock_tags: handle(&m.sock_tags, "sock_tags")?,
            socket_names: handle(&m.socket_names, "socket_names")?,
            mem_cfg: handle(&m.mem_cfg, "mem_cfg")?,
            mem_counters: handle(&m.mem_counters, "mem_counters")?,
            mem_sweep_obj: handle(&m.mem_sweep_obj, "mem_sweep_obj")?,
            sweep_pending: handle(&m.sweep_pending, "sweep_pending")?,
            mem_ring: handle(&m.mem_ring, "mem_ring")?,
            sweep_prog: if f.iter_task_vma && loaded("mem_sweep_vma") {
                Some(prog_fd(&p.mem_sweep_vma, "mem_sweep_vma")?)
            } else {
                None
            },
            unix_walk_prog,
            funcs: f,
            lsm: plan.lsm,
            sweep: parking_lot::Mutex::new(()),
        })
    }
}

/// What [`TaintMaps::load_socket_names`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NameLoad {
    /// Keys written.
    pub written: usize,
    /// Stale keys removed.
    pub removed: usize,
    /// Anchor directories that do not exist or are not in the filesystem table (retried at the next load).
    pub unresolved: Vec<std::path::PathBuf>,
}

/// The object key of a directory, from an `O_RDONLY | O_DIRECTORY` open.
fn dir_key(maps: &TaintMaps, path: &Path) -> Result<Option<ObjKey>> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR | libc::ELOOP)) => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("open {}", path.display())),
    };
    maps.object_key(&file)
}

fn read_i64(b: &[u8]) -> Option<i64> {
    b.get(..8).and_then(|s| s.try_into().ok()).map(i64::from_ne_bytes)
}

impl TaintMaps {
    fn mem(&self) -> &MemMaps {
        &self.inner.mem
    }

    /// Records a protected process (2.3, A6): `PP_SD` for sd's own processes
    /// (scan workers included), `PP_AGENT` for the per-user agent. `start`:
    /// the exact `start_boottime` when known, so a reused pid is not protected.
    pub fn protect_process(&self, tgid: u32, start: Option<u64>, bits: u32) -> Result<()> {
        let key = tgid.to_ne_bytes();
        let old = self.protected_process(tgid)?.map_or(0, |p| p.bits);
        let v = ProtProc {
            start_boottime: start.unwrap_or(0),
            bits: old | bits,
        };
        self.mem()
            .protected_proc
            .update(&key, &v.to_kernel_bytes(), MapFlags::ANY)
            .context("protected_proc update")
    }

    /// Removes a protected process record (the process exited).
    pub fn unprotect_process(&self, tgid: u32) -> Result<()> {
        delete_key(&self.mem().protected_proc, &tgid.to_ne_bytes(), "protected_proc")
    }

    /// The protected-process record of `tgid`.
    pub fn protected_process(&self, tgid: u32) -> Result<Option<ProtProc>> {
        let v = self
            .mem()
            .protected_proc
            .lookup(&tgid.to_ne_bytes(), MapFlags::ANY)
            .context("protected_proc lookup")?;
        Ok(v.and_then(|b| ProtProc::from_kernel_bytes(&b)))
    }

    /// The memory layer's configuration.
    pub fn mem_cfg(&self) -> Result<MemCfg> {
        let v = self
            .mem()
            .mem_cfg
            .lookup(&0u32.to_ne_bytes(), MapFlags::ANY)
            .context("mem_cfg lookup")?;
        Ok(v.and_then(|b| MemCfg::from_kernel_bytes(&b)).unwrap_or_default())
    }

    fn update_mem_cfg(&self, f: impl FnOnce(&mut MemCfg)) -> Result<MemCfg> {
        let _guard = self.inner.cfg_lock.lock();
        let mut c = self.mem_cfg()?;
        f(&mut c);
        self.mem()
            .mem_cfg
            .update(&0u32.to_ne_bytes(), &c.to_kernel_bytes(), MapFlags::ANY)
            .context("mem_cfg update")?;
        Ok(c)
    }

    /// Sets `MCFG_*` (the X-6 host option `MCFG_REFUSE_UNTRUSTED_MAP`).
    pub fn set_mem_flags(&self, flags: u32) -> Result<()> {
        self.update_mem_cfg(|c| c.flags = flags).map(|_| ())
    }

    /// Resolves `/run/user` (runtime directories, N2) and `/tmp` (governed
    /// mounts, M7) to object keys in the configuration.
    pub fn refresh_mem_anchors(&self) -> Result<()> {
        let run_user = dir_key(self, Path::new("/run/user"))?;
        let tmp = dir_key(self, Path::new("/tmp"))?;
        self.update_mem_cfg(|c| {
            c.run_user = run_user;
            c.tmp = tmp;
        })
        .map(|_| ())
    }

    /// Writes the compiled socket names (1.12, R3-2, N2, F-6) into
    /// `socket_names` and their prefix lengths into the configuration, and
    /// removes keys no longer compiled. Anchors are resolved to object keys
    /// now; a directory created later is picked up at the next load (the
    /// service reloads on its refresh tick).
    pub fn load_socket_names(&self, names: &CompiledNames) -> Result<NameLoad> {
        let mut out = NameLoad::default();
        let mut anchors = std::collections::HashMap::new();
        for p in names.anchor_paths() {
            match dir_key(self, &p)? {
                Some(k) => {
                    anchors.insert(p, k);
                }
                None => out.unresolved.push(p),
            }
        }
        let mut keep = BTreeSet::new();
        for rule in &names.rules {
            let anchor = match &rule.anchor {
                memory::Anchor::Path(p) => anchors.get(p).copied(),
                _ => None,
            };
            let Some(key) = rule.key(anchor) else { continue };
            let kb = key.to_kernel_bytes();
            self.mem()
                .socket_names
                .update(&kb, &rule.class.to_ne_bytes(), MapFlags::ANY)
                .context("socket_names update")?;
            keep.insert(kb.to_vec());
            out.written += 1;
        }
        let stale: Vec<Vec<u8>> = self.mem().socket_names.keys().filter(|k| !keep.contains(k)).collect();
        for k in stale {
            if self.mem().socket_names.delete(&k).is_ok() {
                out.removed += 1;
            }
        }
        self.update_mem_cfg(|c| {
            c.name_prefix_lens.clone_from(&names.name_prefix_lens);
            c.parent_prefix_lens.clone_from(&names.parent_prefix_lens);
        })?;
        Ok(out)
    }

    /// The tag of a Unix socket held by this process (`sock_tags`, looked up by descriptor).
    pub fn socket_tag(&self, sock: std::os::fd::BorrowedFd<'_>) -> Result<Option<SockTag>> {
        let key = sock.as_raw_fd().to_ne_bytes();
        let v = self
            .mem()
            .sock_tags
            .lookup(&key, MapFlags::ANY)
            .context("sock_tags lookup")?;
        Ok(v.and_then(|b| SockTag::from_kernel_bytes(&b)))
    }

    /// Runs the start walk over every bound Unix socket (F3, R3-2); `false`
    /// when the kernel has no Unix socket iterator (5.17+).
    pub fn walk_unix_sockets(&self) -> Result<bool> {
        let Some(prog) = &self.mem().unix_walk_prog else {
            return Ok(false);
        };
        run_iter(prog.as_fd(), None).context("unix socket walk")?;
        Ok(true)
    }

    /// Every process with an executable mapping of `obj` (`iter/task_vma`, G2).
    pub fn sweep_mappers(&self, obj: &ObjKey) -> Result<Vec<SweepRec>> {
        let Some(prog) = &self.mem().sweep_prog else {
            anyhow::bail!("no task VMA iterator: the mapper sweep is unavailable");
        };
        let _one = self.mem().sweep.lock();
        self.mem()
            .mem_sweep_obj
            .update(&0u32.to_ne_bytes(), &obj.to_kernel_bytes(), MapFlags::ANY)
            .context("mem_sweep_obj update")?;
        let out = run_iter(prog.as_fd(), None).context("mapper sweep")?;
        Ok(SweepRec::parse_all(&out))
    }

    /// The writers stopped for a mapper sweep (G2).
    pub fn sweep_pending(&self) -> Result<Vec<(u32, SweepPending)>> {
        let map = &self.mem().sweep_pending;
        let mut out = Vec::new();
        for k in map.keys() {
            let Some(tgid) = k.get(..4).and_then(|b| b.try_into().ok()).map(u32::from_ne_bytes) else {
                continue;
            };
            if let Some(v) = map.lookup(&k, MapFlags::ANY).context("sweep_pending lookup")?
                && let Some(sp) = SweepPending::from_kernel_bytes(&v)
            {
                out.push((tgid, sp));
            }
        }
        Ok(out)
    }

    /// Ends a writer's sweep: drops its record and clears its stop reason;
    /// `true` when nobody else keeps it stopped, so the caller resumes it.
    pub fn finish_sweep(&self, tgid: u32, start: u64) -> Result<bool> {
        delete_key(&self.mem().sweep_pending, &tgid.to_ne_bytes(), "sweep_pending")?;
        self.unstop(tgid, Some(start), memory::PT_STOP_MAPSWEEP)
    }

    /// The content-hash result for a `PT_PENDING_HASH` process (L1-6):
    /// [`memory::PENDING_RELEASED`], [`memory::PENDING_GOVERNED`] or
    /// [`memory::PENDING_NOT_PENDING`].
    pub fn resolve_pending(&self, tgid: u32, start: Option<u64>, trusted: bool) -> Result<i32> {
        let r = self.ctl(CtlReq {
            op: taint::CTL_PROC_PENDING,
            tgid,
            start_boottime: start.unwrap_or(0),
            bits: u32::from(trusted),
            ..CtlReq::default()
        })?;
        if r.result < 0 {
            return Err(std::io::Error::from_raw_os_error(-r.result)).context("resolve pending hash");
        }
        Ok(r.result)
    }

    /// One counter of this layer (`MCNT_*`).
    pub fn mem_counter(&self, idx: u32) -> Result<i64> {
        let v = self
            .mem()
            .mem_counters
            .lookup(&idx.to_ne_bytes(), MapFlags::ANY)
            .context("mem_counters")?;
        Ok(v.and_then(|b| read_i64(&b)).unwrap_or(0))
    }

    /// A handle on the bulk (memory and audit) ring.
    pub fn mem_ring(&self) -> Result<MapHandle> {
        MapHandle::try_from(&self.mem().mem_ring).context("mem_ring handle")
    }

    /// The facts this layer's degraded rows depend on (1.9).
    pub fn memory_facts(&self, tier: Tier) -> MemFacts {
        let read = |p: &str| std::fs::read_to_string(p).ok();
        MemFacts {
            tier,
            yama_scope: read(YAMA_SCOPE).and_then(|s| s.trim().parse().ok()),
            tiocsti: Tiocsti::parse(read(TIOCSTI_SYSCTL).as_deref()),
            anon_inode_hook: self.mem().funcs.anon_hook(self.mem().lsm),
            perf_hook: self.mem().funcs.perf_hook(self.mem().lsm),
        }
    }
}

/// Start-time setup after the configuration is written: anchors of the
/// runtime directories and `/tmp`.
pub(super) fn configure(maps: &TaintMaps, test_scope: bool) -> Result<()> {
    if test_scope {
        maps.update_mem_cfg(|c| c.flags |= memory::MCFG_SCOPE_NO_MAP_HIJACK)?;
    }
    maps.refresh_mem_anchors()
}

/// After the generation flip: the start walk, and in tier 2 production the
/// terminal-injection sysctl (D-TTY otherwise).
pub(super) fn after_attach(maps: &TaintMaps, tier: Tier, test_scope: bool) {
    match maps.walk_unix_sockets() {
        Ok(true) => {}
        Ok(false) => tracing::warn!("no Unix socket iterator: listeners from before the start are untagged (F3)"),
        Err(e) => tracing::warn!("Unix socket start walk failed: {e:#}"),
    }
    let now = Tiocsti::parse(std::fs::read_to_string(TIOCSTI_SYSCTL).ok().as_deref());
    if memory::should_disable_tiocsti(tier, test_scope, now)
        && let Err(e) = std::fs::write(TIOCSTI_SYSCTL, "0")
    {
        tracing::warn!("legacy_tiocsti not set to 0 (D-TTY): {e}");
    }
}

// ── Service threads ─────────────────────────────────────────────────────────

/// Work for the control thread.
enum Job {
    /// A memory-only exec by a process that was not governed (L1-6).
    PendingHash { tgid: u32 },
    /// Sweep every stopped writer of `sweep_pending` (G2).
    Sweep,
}

/// The link between the taint service loop and this layer's threads.
pub struct MemLink {
    jobs: mpsc::Sender<Job>,
    released: mpsc::Receiver<TaintEvent>,
}

impl MemLink {
    /// Called by the service for every critical-ring event.
    pub(super) fn on_crit_event(&self, ev: &TaintEvent) {
        let job = match ev.kind {
            EventKind::PendingHash => Job::PendingHash { tgid: ev.tgid },
            EventKind::MapSweep => Job::Sweep,
            _ => return,
        };
        let _ = self.jobs.send(job);
    }

    /// Called by the service on its sweep tick: stopped writers whose ring
    /// record was lost or arrived before a restart are swept too.
    pub(super) fn tick(&self) {
        let _ = self.jobs.send(Job::Sweep);
    }

    /// Trees released by a trusted content hash, as `TreeReleased` events for the tree table.
    pub(super) fn released(&self) -> Vec<TaintEvent> {
        self.released.try_iter().collect()
    }
}

/// The memory layer's service threads.
pub struct MemService {
    running: Arc<AtomicBool>,
    handles: Vec<std::thread::JoinHandle<()>>,
    liveness: Vec<SourceLiveness>,
}

/// What the memory service needs besides the maps.
#[derive(Clone, Default)]
pub struct MemServiceConfig {
    /// The content-hash trust of memory-only images; without it every such image is untrusted.
    pub content_trust: Option<Arc<dyn ContentTrust>>,
    /// The memory scanner; without it triggers are only counted.
    pub scanner: Option<Arc<dyn MemScanSink>>,
    /// Receives every bulk-ring record (audit, status, tests).
    pub audit: Option<mpsc::Sender<MemEvent>>,
}

impl MemService {
    /// Starts the control and scan threads; the returned link goes to
    /// [`super::TaintService::start_with_memory`].
    pub fn start(maps: TaintMaps, cfg: MemServiceConfig) -> Result<(Self, MemLink)> {
        let running = Arc::new(AtomicBool::new(true));
        let (jobs, jobs_rx) = mpsc::channel();
        let (released_tx, released) = mpsc::channel();
        let mut handles = Vec::new();
        let mut liveness = Vec::new();

        let r = Arc::clone(&running);
        let m = maps.clone();
        let trust = cfg.content_trust.clone();
        let (h, l) = spawn_reader("b0-mem-ctl", true, move |stamp| {
            stamp.ready();
            while r.load(Ordering::Acquire) {
                stamp.stamp();
                match jobs_rx.recv_timeout(std::time::Duration::from_millis(200)) {
                    Ok(Job::PendingHash { tgid }) => match resolve_pending_tree(&m, trust.as_deref(), tgid) {
                        Ok(Some(ev)) => {
                            let _ = released_tx.send(ev);
                        }
                        Ok(None) => {}
                        Err(e) => tracing::warn!(tgid, "pending hash not resolved: {e:#}"),
                    },
                    Ok(Job::Sweep) => {
                        if let Err(e) = run_sweeps(&m) {
                            tracing::warn!("mapper sweep failed: {e:#}");
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        })
        .context("spawn memory control thread")?;
        handles.push(h);
        liveness.push(l);

        let r = Arc::clone(&running);
        let (h, l) = spawn_reader("b0-mem-scan", true, move |stamp| {
            if let Err(e) = run_scan_loop(&r, &maps, &cfg, &stamp) {
                tracing::error!("memory scan thread exited with error: {e:#}");
            }
        })
        .context("spawn memory scan thread")?;
        handles.push(h);
        liveness.push(l);

        Ok((
            Self {
                running,
                handles,
                liveness,
            },
            MemLink { jobs, released },
        ))
    }

    /// Liveness of the threads.
    pub fn liveness(&self) -> Vec<SourceLiveness> {
        self.liveness.clone()
    }

    /// Stops the threads and waits for them.
    pub fn stop(&mut self) {
        self.running.store(false, Ordering::Release);
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

impl Drop for MemService {
    fn drop(&mut self) {
        self.stop();
    }
}

/// `pidfd_send_signal(SIGCONT)`: the pidfd was opened before the start-time check.
fn send_sigcont(pidfd: &OwnedFd) {
    // SAFETY: pidfd_send_signal with a valid pidfd, a signal number, no siginfo and no flags.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            libc::SIGCONT,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if rc != 0 {
        tracing::debug!("SIGCONT: {}", std::io::Error::last_os_error());
    }
}

/// G2: for every stopped writer, marks every executable mapper of its object
/// `PT_HIJACKED`, then resumes the writer.
fn run_sweeps(maps: &TaintMaps) -> Result<()> {
    for (tgid, sp) in maps.sweep_pending()? {
        let mappers = match maps.sweep_mappers(&sp.obj) {
            Ok(m) => m,
            Err(e) => {
                // The writer stays stopped: no sweep, no resume (fail closed, D-MAP).
                tracing::warn!(tgid, "mapper sweep unavailable; writer stays stopped: {e:#}");
                continue;
            }
        };
        for m in &mappers {
            if let Err(e) = maps.or_flags(m.tgid, Some(m.start_boottime), taint::PT_HIJACKED) {
                tracing::debug!(tgid = m.tgid, "mapper not marked: {e:#}");
            }
        }
        tracing::info!(tgid, mappers = mappers.len(), obj = %sp.obj, "mapped trusted object: mappers hijacked");
        let Ok(pidfd) = pidfd_open(tgid) else {
            let _ = maps.finish_sweep(tgid, sp.start_boottime);
            continue;
        };
        match maps.finish_sweep(tgid, sp.start_boottime) {
            Ok(true) => send_sigcont(&pidfd),
            Ok(false) => {}
            Err(e) => tracing::debug!(tgid, "stopped writer not resumed: {e:#}"),
        }
    }
    Ok(())
}

fn image_facts(maps: &TaintMaps, file: &std::fs::File) -> Result<ImageFacts> {
    let md = file.metadata().context("fstat image")?;
    let ctime_ns = md.ctime().saturating_mul(1_000_000_000).saturating_add(md.ctime_nsec());
    Ok(ImageFacts {
        dev: md.dev(),
        ino: md.ino(),
        size: md.size(),
        ctime_ns,
        writers: maps.writers_open(file).unwrap_or(true),
    })
}

/// Hashes the image of `tgid` (S20: compared before and after, refused while writable).
fn image_trusted(maps: &TaintMaps, trust: Option<&dyn ContentTrust>, tgid: u32) -> bool {
    let Some(trust) = trust else { return false };
    let Ok(mut file) = std::fs::File::open(format!("/proc/{tgid}/exe")) else {
        return false;
    };
    let Ok(before) = image_facts(maps, &file) else {
        return false;
    };
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(buf.get(..n).unwrap_or_default()),
            Err(_) => return false,
        }
    }
    let Ok(after) = image_facts(maps, &file) else {
        return false;
    };
    let sha: [u8; 32] = h.finalize().into();
    memory::pending_verdict(&before, &after, trust.trusted_sha256(&sha))
}

/// L1-6: resolves `PT_PENDING_HASH` for the process and every member of its
/// tree that holds it (S20: children that inherited only that flag are
/// cleared with it). Returns a `TreeReleased` event when a trusted hash left
/// no governed member in the tree.
fn resolve_pending_tree(maps: &TaintMaps, trust: Option<&dyn ContentTrust>, tgid: u32) -> Result<Option<TaintEvent>> {
    let recs = maps.members()?;
    let Some(root) = recs
        .iter()
        .find(|r| r.tgid == tgid && r.flags & taint::PT_PENDING_HASH != 0)
        .copied()
    else {
        return Ok(None);
    };
    let trusted = image_trusted(maps, trust, tgid);
    let mut all_released = true;
    for r in recs.iter().filter(|r| {
        r.flags & taint::PT_PENDING_HASH != 0 && (r.tgid == tgid || (root.tree_id != 0 && r.tree_id == root.tree_id))
    }) {
        match maps.resolve_pending(r.tgid, Some(r.start_boottime), trusted) {
            Ok(memory::PENDING_RELEASED) => {}
            Ok(_) => all_released = false,
            Err(e) => {
                all_released = false;
                tracing::debug!(tgid = r.tgid, "pending hash result not applied: {e:#}");
            }
        }
    }
    tracing::info!(tgid, trusted, tree = root.tree_id, "memory-only image resolved");
    if !trusted || !all_released || root.tree_id == 0 {
        return Ok(None);
    }
    let still = maps
        .members()?
        .iter()
        .any(|r| r.tree_id == root.tree_id && taint::governed(r.flags));
    if still {
        return Ok(None);
    }
    Ok(Some(TaintEvent {
        ts_ns: super::boottime_ns(),
        tree_id: root.tree_id,
        kind: EventKind::TreeReleased,
        tgid,
        tid: tgid,
        uid: root.uid,
        flags: 0,
        aux: 0,
        obj: ObjKey::default(),
    }))
}

fn run_scan_loop(
    running: &AtomicBool,
    maps: &TaintMaps,
    cfg: &MemServiceConfig,
    stamp: &crate::liveness::SourceStamp,
) -> Result<()> {
    use std::cell::RefCell;
    use std::rc::Rc;
    let ring_map = maps.mem_ring()?;
    let queue: Rc<RefCell<Vec<MemEvent>>> = Rc::new(RefCell::new(Vec::new()));
    let q = Rc::clone(&queue);
    let mut builder = libbpf_rs::RingBufferBuilder::new();
    builder
        .add(&ring_map, move |data: &[u8]| {
            if let Some(ev) = MemEvent::from_kernel_bytes(data) {
                q.borrow_mut().push(ev);
            }
            0
        })
        .context("mem_ring callback")?;
    let ring = builder.build().context("mem_ring consumer")?;
    let mut budget = memory::ScanBudget::new();
    stamp.ready();
    while running.load(Ordering::Acquire) {
        stamp.stamp();
        if let Err(e) = ring.poll(std::time::Duration::from_millis(100))
            && e.kind() != libbpf_rs::ErrorKind::Interrupted
        {
            tracing::warn!("mem_ring poll: {e}");
        }
        let events: Vec<MemEvent> = queue.borrow_mut().drain(..).collect();
        for ev in events {
            if let Some(tx) = &cfg.audit {
                let _ = tx.send(ev);
            }
            if ev.kind == memory::MEV_REFUSED {
                tracing::info!(
                    tgid = ev.tgid,
                    tree = ev.tree_id,
                    rule = ev.aux,
                    target = ev.target,
                    detail = ev.detail,
                    "B0 memory-layer refusal"
                );
            }
            let Some(trigger) = ev.trigger() else { continue };
            let Some(scanner) = &cfg.scanner else { continue };
            if !budget.admit(ev.tgid, std::time::Instant::now()) {
                continue;
            }
            let req = memory::ScanRequest {
                tgid: ev.tgid,
                tree_id: ev.tree_id,
                flags: ev.flags,
                trigger,
                region: ev.region(),
            };
            let verdict = scanner.scan(&req);
            let flags = maps.lookup_pid(ev.tgid).ok().flatten().map_or(0, |p| p.flags);
            if memory::scan_hijacks(verdict, flags) {
                match maps.or_flags(ev.tgid, None, taint::PT_HIJACKED) {
                    Ok(_) => tracing::warn!(tgid = ev.tgid, "memory scan: trusted process hijacked (H-5)"),
                    Err(e) => tracing::warn!(tgid = ev.tgid, "H-5 mark failed: {e:#}"),
                }
            }
        }
    }
    drop(ring);
    Ok(())
}
