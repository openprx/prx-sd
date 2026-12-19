//! Loader side of the B0-L2E entry-point taint (`src/bpf/entry.bpf.h`):
//! which of its programs the running kernel can carry, the pins of its maps,
//! the attach list, and the service's writes into its tables.
//!
//! Additive to the loader: `load_taint`, `attach_list` and
//! `TaintRuntime::start` each call one function here.

use super::taint_skel::{OpenTaintSkel, TaintSkel};
use super::{LoadPlan, TaintMaps};
use crate::taint::ObjKey;
use crate::taint_entry::{
    ECFG_PKG_VERIFY, ECNT_MAX, ECNT_PIPE_LOST, ECNT_SOCK_LOST, EntryProc, EntryTables, GRAMMARS_MAX, ImplicitRow,
    OM_PKGFILE_OK, PKG_DIRS, PKGDIR_LISTED,
};
use anyhow::{Context, Result};
use libbpf_rs::{MapCore as _, MapFlags, MapHandle};
use std::collections::HashSet;
use std::path::Path;

/// Kernel functions the optional entry programs attach to.
#[derive(Debug, Clone, Copy, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one independent availability flag per probed kernel function"
)]
pub(super) struct EntryFuncs {
    /// `bpf_loop` (5.17+): without it the argv grammar is not applied.
    pub(super) bpf_loop: bool,
    pipe_read: bool,
    pipe_write: bool,
    free_pipe: bool,
    unix_stream_send: bool,
    unix_stream_recv: bool,
    unix_dgram_send: bool,
    unix_dgram_recv: bool,
    inet_recv: bool,
    add_to_pipe: bool,
    splice_p2p: bool,
    link_pipe: bool,
    splice_from_pipe: bool,
    do_splice: bool,
    unix_stream_sendpage: bool,
    unix_may_send: bool,
    inet6_recv: bool,
    sk_free: bool,
}

impl EntryFuncs {
    /// One BTF parse for all of them.
    pub(super) fn probe() -> Self {
        let Ok(btf) = libbpf_rs::Btf::from_vmlinux() else {
            return Self::default();
        };
        let has = |name: &str| btf.type_by_name::<libbpf_rs::btf::types::Func<'_>>(name).is_some();
        Self {
            bpf_loop: has("bpf_loop"),
            pipe_read: has("pipe_read"),
            pipe_write: has("pipe_write"),
            free_pipe: has("free_pipe_info"),
            unix_stream_send: has("unix_stream_sendmsg"),
            unix_stream_recv: has("unix_stream_recvmsg"),
            unix_dgram_send: has("unix_dgram_sendmsg"),
            unix_dgram_recv: has("unix_dgram_recvmsg"),
            inet_recv: has("inet_recvmsg"),
            add_to_pipe: has("add_to_pipe"),
            splice_p2p: has("splice_pipe_to_pipe"),
            link_pipe: has("link_pipe"),
            splice_from_pipe: has("__splice_from_pipe"),
            do_splice: has("do_splice"),
            unix_stream_sendpage: has("unix_stream_sendpage"),
            unix_may_send: has("security_unix_may_send"),
            inet6_recv: has("inet6_recvmsg"),
            sk_free: has("security_sk_free"),
        }
    }

    /// Paths the splice family can fill a pipe through that no loaded program
    /// records (KC-16): reported, and the pipe fall-back covers them.
    pub(super) fn unrecorded_pipe_fills(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        if !self.pipe_write {
            v.push("pipe_write");
        }
        if !self.unix_stream_send {
            v.push("unix_stream_sendmsg");
        }
        if !self.unix_dgram_send {
            v.push("unix_dgram_sendmsg");
        }
        if !self.add_to_pipe {
            v.push("add_to_pipe");
        }
        if !self.splice_p2p && !self.do_splice {
            v.push("splice_pipe_to_pipe");
        }
        if !self.link_pipe {
            v.push("link_pipe");
        }
        if !self.do_splice {
            v.push("do_splice");
        }
        v
    }
}

/// Pins the entry maps next to the taint maps and selects the optional programs.
pub(super) fn configure(open: &mut OpenTaintSkel<'_>, plan: &LoadPlan) -> Result<()> {
    let dir = &plan.maps_dir;
    let m = &mut open.maps;
    if plan.task_storage {
        m.entry_proc_fb
            .set_autocreate(false)
            .context("entry_proc_fb autocreate")?;
        m.entry_proc
            .set_pin_path(dir.join("entry_proc"))
            .context("pin entry_proc")?;
    } else {
        m.entry_proc.set_autocreate(false).context("entry_proc autocreate")?;
        m.entry_proc_fb
            .set_max_entries(plan.fb_cap)
            .context("entry_proc_fb size")?;
        m.entry_proc_fb
            .set_pin_path(dir.join("entry_proc_fb"))
            .context("pin entry_proc_fb")?;
    }
    let pins = [
        ("interp_opts", &mut m.interp_opts),
        ("interp_grammar", &mut m.interp_grammar),
        ("interp_names", &mut m.interp_names),
        ("implicit_tool", &mut m.implicit_tool),
        ("implicit_sub", &mut m.implicit_sub),
        ("pipe_mark", &mut m.pipe_mark),
        ("pipe_src", &mut m.pipe_src),
        ("sock_mark", &mut m.sock_mark),
        ("obj_mark", &mut m.obj_mark),
        ("pkg_dirs", &mut m.pkg_dirs),
        ("h6_skip", &mut m.h6_skip),
        ("entry_cfg", &mut m.entry_cfg),
        ("entry_counters", &mut m.entry_counters),
    ];
    for (name, map) in pins {
        map.set_pin_path(dir.join(name))
            .with_context(|| format!("pin {name}"))?;
    }

    let f = plan.entry;
    open.maps.rodata_data.has_bpf_loop = u32::from(f.bpf_loop);
    let p = &mut open.progs;
    p.entry_pipe_read.set_autoload(f.pipe_read);
    p.entry_pipe_write.set_autoload(f.pipe_write);
    p.entry_free_pipe.set_autoload(f.free_pipe);
    p.entry_unix_stream_send.set_autoload(f.unix_stream_send);
    p.entry_unix_stream_recv.set_autoload(f.unix_stream_recv);
    p.entry_unix_dgram_send.set_autoload(f.unix_dgram_send);
    p.entry_unix_dgram_recv.set_autoload(f.unix_dgram_recv);
    p.entry_inet_recv.set_autoload(f.inet_recv);
    p.entry_add_to_pipe.set_autoload(f.add_to_pipe);
    p.entry_splice_p2p.set_autoload(f.splice_p2p);
    p.entry_splice_p2p_x.set_autoload(f.splice_p2p);
    p.entry_link_pipe.set_autoload(f.link_pipe);
    p.entry_link_pipe_x.set_autoload(f.link_pipe);
    p.entry_splice_from_pipe.set_autoload(f.splice_from_pipe);
    p.entry_splice_from_pipe_x.set_autoload(f.splice_from_pipe);
    p.entry_do_splice.set_autoload(f.do_splice);
    p.entry_do_splice_x.set_autoload(f.do_splice);
    p.entry_unix_stream_sendpage.set_autoload(f.unix_stream_sendpage);
    p.entry_unix_may_send.set_autoload(f.unix_may_send);
    p.entry_inet6_recv.set_autoload(f.inet6_recv);
    p.entry_sk_free.set_autoload(f.sk_free);
    p.entry_t1_file_open_lsm.set_autoload(plan.lsm);
    p.entry_t1_file_open_fmod.set_autoload(plan.fmod);
    Ok(())
}

/// The entry programs to attach: `(link name, program, enabled)`.
pub(super) fn attach_list<'a, 'obj>(
    skel: &'a TaintSkel<'obj>,
    plan: &LoadPlan,
) -> Vec<(&'static str, &'a libbpf_rs::ProgramMut<'obj>, bool)> {
    let p = &skel.progs;
    let f = plan.entry;
    let (lsm, fmod) = (plan.lsm, plan.fmod);
    vec![
        ("entry_bprm_creds", &p.entry_bprm_creds, true),
        ("entry_bprm_check", &p.entry_bprm_check, true),
        ("entry_fork", &p.entry_fork, true),
        ("entry_sock_connect", &p.entry_sock_connect, true),
        ("entry_sock_accept", &p.entry_sock_accept, true),
        ("entry_inet_recv", &p.entry_inet_recv, f.inet_recv),
        ("entry_inet6_recv", &p.entry_inet6_recv, f.inet6_recv),
        ("entry_pipe_write", &p.entry_pipe_write, f.pipe_write),
        ("entry_pipe_read", &p.entry_pipe_read, f.pipe_read),
        ("entry_add_to_pipe", &p.entry_add_to_pipe, f.add_to_pipe),
        ("entry_splice_p2p", &p.entry_splice_p2p, f.splice_p2p),
        ("entry_splice_p2p_x", &p.entry_splice_p2p_x, f.splice_p2p),
        ("entry_link_pipe", &p.entry_link_pipe, f.link_pipe),
        ("entry_link_pipe_x", &p.entry_link_pipe_x, f.link_pipe),
        ("entry_splice_from_pipe", &p.entry_splice_from_pipe, f.splice_from_pipe),
        (
            "entry_splice_from_pipe_x",
            &p.entry_splice_from_pipe_x,
            f.splice_from_pipe,
        ),
        ("entry_do_splice", &p.entry_do_splice, f.do_splice),
        ("entry_do_splice_x", &p.entry_do_splice_x, f.do_splice),
        ("entry_free_pipe", &p.entry_free_pipe, f.free_pipe),
        ("entry_unix_stream_send", &p.entry_unix_stream_send, f.unix_stream_send),
        (
            "entry_unix_stream_sendpage",
            &p.entry_unix_stream_sendpage,
            f.unix_stream_sendpage,
        ),
        ("entry_unix_dgram_send", &p.entry_unix_dgram_send, f.unix_dgram_send),
        ("entry_unix_may_send", &p.entry_unix_may_send, f.unix_may_send),
        ("entry_unix_stream_recv", &p.entry_unix_stream_recv, f.unix_stream_recv),
        ("entry_unix_dgram_recv", &p.entry_unix_dgram_recv, f.unix_dgram_recv),
        ("entry_sk_free", &p.entry_sk_free, f.sk_free),
        ("entry_open_marks", &p.entry_open_marks, true),
        ("entry_file_write", &p.entry_file_write, true),
        ("entry_mmap_file", &p.entry_mmap_file, true),
        ("entry_inode_free", &p.entry_inode_free, true),
        ("entry_open_bind", &p.entry_open_bind, true),
        ("entry_open_h6", &p.entry_open_h6, true),
        ("entry_open_pkg", &p.entry_open_pkg, true),
        ("entry_filp_exit", &p.entry_filp_exit, true),
        (
            "entry_t1_file_open",
            if lsm {
                &p.entry_t1_file_open_lsm
            } else {
                &p.entry_t1_file_open_fmod
            },
            lsm || fmod,
        ),
    ]
}

/// Programs whose function the BTF lists but that may still fail to attach
/// (a static function the compiler inlined or cloned, `notrace`): their
/// failure is a degraded row, not a failed start (audit MF-10).
const OPTIONAL: [&str; 21] = [
    "entry_inet_recv",
    "entry_inet6_recv",
    "entry_pipe_write",
    "entry_pipe_read",
    "entry_add_to_pipe",
    "entry_splice_p2p",
    "entry_link_pipe",
    "entry_splice_from_pipe",
    "entry_splice_from_pipe_x",
    "entry_splice_p2p_x",
    "entry_link_pipe_x",
    "entry_do_splice",
    "entry_do_splice_x",
    "entry_free_pipe",
    "entry_unix_stream_send",
    "entry_unix_stream_sendpage",
    "entry_unix_dgram_send",
    "entry_unix_may_send",
    "entry_unix_stream_recv",
    "entry_unix_dgram_recv",
    "entry_sk_free",
];

/// Pipe and socket fill paths: when one of them is not traced, writes through
/// it leave no record, so the KC-16 fall-back must count every unrecorded
/// pipe or socket as network data.
const PIPE_FILLS: [&str; 5] = [
    "entry_pipe_write",
    "entry_add_to_pipe",
    "entry_splice_p2p",
    "entry_link_pipe",
    "entry_do_splice",
];
const SOCK_FILLS: [&str; 4] = [
    "entry_unix_stream_send",
    "entry_unix_stream_sendpage",
    "entry_unix_dgram_send",
    "entry_unix_may_send",
];

/// Whether `name` is an optional entry program.
pub(super) fn optional(name: &str) -> bool {
    OPTIONAL.contains(&name)
}

/// After an optional program failed to attach: a fill path engages the
/// fall-back (fail closed); the others are logged only.
pub(super) fn attach_failed(maps: &TaintMaps, name: &str) {
    let idx = if PIPE_FILLS.contains(&name) {
        ECNT_PIPE_LOST
    } else if SOCK_FILLS.contains(&name) {
        ECNT_SOCK_LOST
    } else {
        return;
    };
    if let Err(e) = maps.entry_counter_add(idx, 1) {
        tracing::warn!("entry fall-back counter: {e:#}");
    }
}

/// Handles on the entry maps the service writes.
pub(super) struct EntryMaps {
    interp_opts: MapHandle,
    interp_grammar: MapHandle,
    interp_names: MapHandle,
    implicit_tool: MapHandle,
    implicit_sub: MapHandle,
    obj_mark: MapHandle,
    pkg_dirs: MapHandle,
    h6_skip: MapHandle,
    entry_cfg: MapHandle,
    entry_counters: MapHandle,
    entry_proc: Option<MapHandle>,
}

impl EntryMaps {
    pub(super) fn new(skel: &TaintSkel<'_>, task_storage: bool) -> Result<Self> {
        let h = super::handle;
        let m = &skel.maps;
        Ok(Self {
            interp_opts: h(&m.interp_opts, "interp_opts")?,
            interp_grammar: h(&m.interp_grammar, "interp_grammar")?,
            interp_names: h(&m.interp_names, "interp_names")?,
            implicit_tool: h(&m.implicit_tool, "implicit_tool")?,
            implicit_sub: h(&m.implicit_sub, "implicit_sub")?,
            obj_mark: h(&m.obj_mark, "obj_mark")?,
            pkg_dirs: h(&m.pkg_dirs, "pkg_dirs")?,
            h6_skip: h(&m.h6_skip, "h6_skip")?,
            entry_cfg: h(&m.entry_cfg, "entry_cfg")?,
            entry_counters: h(&m.entry_counters, "entry_counters")?,
            entry_proc: if task_storage {
                Some(h(&m.entry_proc, "entry_proc")?)
            } else {
                None
            },
        })
    }
}

/// Writes `rows` into a hash map and deletes every other key (a restarted
/// service reuses the pinned map, so rows of an older table must go).
fn replace_hash(map: &MapHandle, name: &str, rows: &[(Vec<u8>, Vec<u8>)]) -> Result<()> {
    let keep: HashSet<&[u8]> = rows.iter().map(|(k, _)| k.as_slice()).collect();
    for (k, v) in rows {
        map.update(k, v, MapFlags::ANY)
            .with_context(|| format!("{name} update"))?;
    }
    let stale: Vec<Vec<u8>> = map.keys().filter(|k| !keep.contains(k.as_slice())).collect();
    for k in stale {
        // A concurrent delete is fine: the key is gone either way.
        let _ = map.delete(&k);
    }
    Ok(())
}

/// Writes `rows` into an array map indexed `0..GRAMMARS_MAX` and zeroes every other index.
fn replace_array(map: &MapHandle, name: &str, rows: &[(u32, Vec<u8>)], width: usize) -> Result<()> {
    let zero = vec![0u8; width];
    for idx in 0..u32::try_from(GRAMMARS_MAX).unwrap_or(u32::MAX) {
        let v = rows
            .iter()
            .find(|(i, _)| *i == idx)
            .map_or(zero.as_slice(), |(_, v)| v.as_slice());
        map.update(&idx.to_ne_bytes(), v, MapFlags::ANY)
            .with_context(|| format!("{name}[{idx}] update"))?;
    }
    Ok(())
}

impl TaintMaps {
    fn entry(&self) -> &EntryMaps {
        &self.inner.entry
    }

    /// Loads the interpreter grammars and implicit operands (TR-4), replacing
    /// any earlier table. Rows of a grammar are written before its flags, so
    /// the kernel never sees a grammar marked present with missing options.
    pub fn load_entry_tables(&self, tables: &EntryTables) -> Result<()> {
        let e = self.entry();
        let enc = tables.encode().context("entry tables")?;
        let opts: Vec<_> = enc.opts.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
        replace_hash(&e.interp_opts, "interp_opts", &opts)?;
        let names: Vec<_> = enc.names.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
        replace_hash(&e.interp_names, "interp_names", &names)?;
        let subs: Vec<_> = enc.subs.iter().map(|(k, v)| (k.to_vec(), v.to_vec())).collect();
        replace_hash(&e.implicit_sub, "implicit_sub", &subs)?;
        let rows: Vec<_> = enc.implicit.iter().map(|(i, v)| (*i, v.to_vec())).collect();
        replace_array(&e.implicit_tool, "implicit_tool", &rows, ImplicitRow::KERNEL_SIZE)?;
        let rows: Vec<_> = enc.grammars.iter().map(|(i, v)| (*i, v.to_vec())).collect();
        replace_array(&e.interp_grammar, "interp_grammar", &rows, 4)
    }

    /// Fills `pkg_dirs` from [`PKG_DIRS`] under `root` (`/` on a host);
    /// returns the directories that exist and were written.
    pub fn load_pkg_dirs(&self, root: &Path) -> Result<Vec<String>> {
        self.load_pkg_dir_list(root, PKG_DIRS)
    }

    /// Fills `pkg_dirs` from `dirs` under `root`, replacing every earlier row.
    pub fn load_pkg_dir_list(&self, root: &Path, dirs: &[(&str, u32)]) -> Result<Vec<String>> {
        let e = self.entry();
        let mut rows = Vec::new();
        let mut written = Vec::new();
        for (dir, bits) in dirs {
            let path = root.join(dir.trim_start_matches('/'));
            let Ok(file) = std::fs::File::open(&path) else { continue };
            if !file.metadata().is_ok_and(|m| m.is_dir()) {
                continue;
            }
            let Some(key) = self.object_key(&file)? else { continue };
            rows.push((
                key.to_kernel_bytes().to_vec(),
                (bits | PKGDIR_LISTED).to_ne_bytes().to_vec(),
            ));
            written.push((*dir).to_owned());
        }
        replace_hash(&e.pkg_dirs, "pkg_dirs", &rows)?;
        Ok(written)
    }

    /// Fills `h6_skip` with the persistence directories H-6 leaves to A3
    /// (audit MF-8), replacing every earlier row: `(directory, H6_SKIP_*)`.
    /// Returns the directories that exist and were written.
    pub fn load_h6_skip(&self, dirs: &[(std::path::PathBuf, u32)]) -> Result<Vec<std::path::PathBuf>> {
        let e = self.entry();
        let mut rows = Vec::new();
        let mut written = Vec::new();
        for (dir, bits) in dirs {
            let Ok(file) = std::fs::File::open(dir) else { continue };
            if !file.metadata().is_ok_and(|m| m.is_dir()) {
                continue;
            }
            let Some(key) = self.object_key(&file)? else { continue };
            rows.push((key.to_kernel_bytes().to_vec(), bits.to_ne_bytes().to_vec()));
            written.push(dir.clone());
        }
        replace_hash(&e.h6_skip, "h6_skip", &rows)?;
        Ok(written)
    }

    /// Adds `v` to entry counter `idx` (the fall-back counters are sticky).
    pub(super) fn entry_counter_add(&self, idx: u32, v: i64) -> Result<()> {
        let e = self.entry();
        let k = idx.to_ne_bytes();
        let cur = e
            .entry_counters
            .lookup(&k, MapFlags::ANY)
            .context("entry_counters lookup")?
            .and_then(|b| b.get(0..8).and_then(|s| s.try_into().ok()).map(i64::from_ne_bytes))
            .unwrap_or(0);
        e.entry_counters
            .update(&k, &(cur + v).to_ne_bytes(), MapFlags::ANY)
            .context("entry_counters update")
    }

    /// Records a verified package file (TR-11): the indexer calls this after
    /// the signature check and the S20 identity check.
    pub fn mark_pkgfile_ok(&self, obj: &ObjKey) -> Result<()> {
        let e = self.entry();
        let k = obj.to_kernel_bytes();
        let cur = e
            .obj_mark
            .lookup(&k, MapFlags::ANY)
            .context("obj_mark lookup")?
            .and_then(|b| b.get(0..4).and_then(|s| s.try_into().ok()).map(u32::from_ne_bytes))
            .unwrap_or(0);
        // A verified file is never network-derived (N3).
        let v = (cur & !crate::taint_entry::OM_NET_DERIVED) | OM_PKGFILE_OK;
        e.obj_mark
            .update(&k, &v.to_ne_bytes(), MapFlags::ANY)
            .context("obj_mark update")
    }

    /// The `obj_mark` bits of an object (0 when unmarked).
    pub fn obj_mark(&self, obj: &ObjKey) -> Result<u32> {
        let e = self.entry();
        Ok(e.obj_mark
            .lookup(&obj.to_kernel_bytes(), MapFlags::ANY)
            .context("obj_mark lookup")?
            .and_then(|b| b.get(0..4).and_then(|s| s.try_into().ok()).map(u32::from_ne_bytes))
            .unwrap_or(0))
    }

    /// Turns the group B verification hold's deferral on or off (`ECFG_PKG_VERIFY`).
    pub fn set_pkg_verify_hold(&self, on: bool) -> Result<()> {
        let e = self.entry();
        let v: u32 = if on { ECFG_PKG_VERIFY } else { 0 };
        e.entry_cfg
            .update(&0u32.to_ne_bytes(), &v.to_ne_bytes(), MapFlags::ANY)
            .context("entry_cfg update")
    }

    /// The entry counters (`ECNT_*`).
    pub fn entry_counters(&self) -> Result<Vec<i64>> {
        let e = self.entry();
        (0..ECNT_MAX)
            .map(|i| {
                let v = e
                    .entry_counters
                    .lookup(&i.to_ne_bytes(), MapFlags::ANY)
                    .context("entry_counters lookup")?;
                Ok(
                    v.and_then(|b| b.get(0..8).and_then(|s| s.try_into().ok()).map(i64::from_ne_bytes))
                        .unwrap_or(0),
                )
            })
            .collect()
    }

    /// The entry-point state of the process behind `pidfd` (task storage only).
    pub fn entry_proc_pidfd(&self, pidfd: std::os::fd::BorrowedFd<'_>) -> Result<Option<EntryProc>> {
        use std::os::fd::AsRawFd as _;
        let e = self.entry();
        let map = e
            .entry_proc
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no task storage"))?;
        let v = map
            .lookup(&pidfd.as_raw_fd().to_ne_bytes(), MapFlags::ANY)
            .context("entry_proc lookup")?;
        Ok(v.and_then(|b| EntryProc::from_kernel_bytes(&b)))
    }
}
