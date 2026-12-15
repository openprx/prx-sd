//! Silent versioning and rule M in the service (design 3.6, 3.7; batch
//! B0-L5 stage 1).
//!
//! Group B holds every open on the filesystems with homes or user-mounted
//! volumes. A governed write-open of a pre-existing file in the versioning
//! scope is answered only once the file's content is in the version store
//! (V1); a file too large to copy, or a filesystem nearly full, refuses the
//! open (3.6.4). The FID notification group reports what governed trees
//! create, delete and rename (recorded for the restore), and keeps a mirror
//! link of every in-scope file created outside governed trees, so a later
//! governed deletion leaves its content in the store. A background walk
//! mirrors the files that were there before the service started.
//!
//! Rule M counts destructive changes per tree (a rewrite into random content
//! of another type, a truncation below a tenth, the deletion of a kept file,
//! a rename to an unknown extension) and stops the tree when a window
//! crosses. Once the stop is done, the tree's changes are restored and the
//! untrusted executables it ran from the user's files are quarantined.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::File;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use parking_lot::Mutex;
use prx_sd_realtime::ebpf::TaintMaps;
use prx_sd_realtime::groupb::{
    self, ChangeKind, FsChange, Handle, HeldOpen, NotifyGroup, OpenAnswer, OpenPolicy, PermGroup,
};
use prx_sd_realtime::stop::{StopCause, StopHandle, StopReport};
use prx_sd_realtime::taint::{INTENT_TRUNC, INTENT_WRITE};
use prx_sd_trust::objsets::{ObjectSets, SetMask};
use prx_sd_trust::pattern::Homes;
use prx_sd_trust::tuning::{COMPILED_RULE_M, RuleM};

use super::component::{B0Component, StopKind};
use super::linux::B0Context;
use super::model::{ComponentReport, CoreRule};
use super::rule_m::{self, Windows};
use super::versions::{self, Facts, Kind, Location, Record, Store};

/// Pool threads that take the copies.
const COPY_WORKERS: usize = 4;
/// How far into a rewritten file rule M looks.
const HEAD: usize = 65_536;
/// A deletion or move is paired with the attribute change or the move-out
/// of the same process seen this recently.
const PAIR_WITHIN: Duration = Duration::from_secs(2);
/// Bounds of the bookkeeping maps (cleared past them; the store is right
/// either way, a cleared map costs a second copy).
const MAP_MAX: usize = 262_144;
/// Mirror entries of files their owners deleted are dropped after this.
const MIRROR_KEEP: Duration = Duration::from_secs(3600);
/// The mirror prune and the check for newly mounted volumes.
const MAINTAIN_EVERY: Duration = Duration::from_secs(3600);
/// New user volumes are looked for this often.
const VOLUMES_EVERY: Duration = Duration::from_secs(30);
/// How long the restore waits for the last changes of a stopped tree.
const SETTLE: Duration = Duration::from_millis(500);
/// Largest executable a rule M stop quarantines.
const QUARANTINE_MAX: u64 = 512 << 20;

/// Set bits a restore never writes into (3.6.6 check 3).
const NEVER_INTO: u32 = SetMask::CREDENTIAL_STORES
    | SetMask::CREDENTIAL_AGENTS
    | SetMask::BACKUPS
    | SetMask::PERSISTENCE
    | SetMask::SECURITY_TOOLS
    | SetMask::TRUST_ANCHORS
    | SetMask::KERNEL_CODE
    | SetMask::KERNEL_CONTROL
    | SetMask::HOLDING
    | SetMask::RAW_DEVICE;

/// Content type and size of a file before the first governed write, by
/// `(dev, ino)`.
type Before = HashMap<(u64, u64), (&'static str, u64)>;

/// What every thread of the component shares.
struct State {
    maps: TaintMaps,
    homes: Vec<PathBuf>,
    mounts: Mutex<Vec<PathBuf>>,
    /// Stores by the `st_dev` of the files they keep.
    by_dev: Mutex<HashMap<u64, Option<Arc<Store>>>>,
    /// `(tree, dev, ino)` already copied, or created by the tree.
    copied: Mutex<HashSet<(u64, u64, u64)>>,
    /// `(dev, ino)` → content type and size before the first governed write.
    before: Mutex<Before>,
    /// `(tree, dev, ino)` rule M has counted.
    counted: Mutex<HashSet<(u64, u64, u64)>>,
    /// Governed openers: `pid` → tree (the notification side's answer once
    /// the process has exited).
    pids: Mutex<HashMap<u32, (u64, Instant)>>,
    windows: Mutex<Windows>,
    stopped: Mutex<HashSet<u64>>,
    rule: RuleM,
    stop: Option<StopHandle>,
    running: AtomicBool,
}

impl State {
    fn tree_of(&self, pid: u32) -> Option<u64> {
        if let Ok(Some(p)) = self.maps.lookup_pid(pid)
            && p.governed()
            && p.tree_id != 0
        {
            self.note_pid(pid, p.tree_id);
            return Some(p.tree_id);
        }
        self.pids.lock().get(&pid).map(|(t, _)| *t)
    }

    fn note_pid(&self, pid: u32, tree: u64) {
        let mut pids = self.pids.lock();
        if pids.len() >= MAP_MAX {
            let cutoff = Instant::now().checked_sub(Duration::from_secs(600));
            pids.retain(|_, (_, at)| cutoff.is_none_or(|c| *at >= c));
        }
        pids.insert(pid, (tree, Instant::now()));
    }

    /// The store keeping files of `dev` (the file at `path`), created on the
    /// mount at first use; `None` where no store can be kept.
    fn store_for(&self, dev: u64, path: &Path) -> Option<Arc<Store>> {
        if let Some(s) = self.by_dev.lock().get(&dev) {
            return s.clone();
        }
        let mount = versions::mount_of(path, &self.mounts.lock());
        let store = mount.and_then(|m| match Store::open_or_create(&m) {
            Ok(s) => Some(Arc::new(s)),
            Err(e) => {
                tracing::warn!(mount = %m.display(), "no version store on this filesystem: {e:#}");
                None
            }
        });
        let mut by = self.by_dev.lock();
        if let Some(s) = &store
            && let Some((_, same)) = by.iter().find(|(_, o)| o.as_ref().is_some_and(|o| o.dev == s.dev))
        {
            let same = same.clone();
            by.insert(dev, same.clone());
            return same;
        }
        by.insert(dev, store.clone());
        drop(by);
        store
    }

    fn stores(&self) -> Vec<Arc<Store>> {
        let mut out: Vec<Arc<Store>> = Vec::new();
        for s in self.by_dev.lock().values().flatten() {
            if !out.iter().any(|o| Arc::ptr_eq(o, s)) {
                out.push(Arc::clone(s));
            }
        }
        out
    }

    fn insert_bounded<T: std::hash::Hash + Eq>(set: &Mutex<HashSet<T>>, v: T) -> bool {
        let mut s = set.lock();
        if s.len() >= MAP_MAX {
            s.clear();
        }
        s.insert(v)
    }

    // ── V1: the held write-open ────────────────────────────────────────────

    fn version_open(&self, open: &HeldOpen) -> Result<OpenAnswer> {
        let Some(tree) = self.tree_of(open.pid) else {
            return Ok(OpenAnswer::Allow);
        };
        let Some(key) = self.maps.object_key(&open.file)? else {
            return Ok(OpenAnswer::Allow);
        };
        let intent = self.maps.open_intent(open.pid, &key)?;
        if intent & (INTENT_WRITE | INTENT_TRUNC) == 0 {
            return Ok(OpenAnswer::Allow);
        }
        let md = open.file.metadata().context("fstat")?;
        if self.copied.lock().contains(&(tree, md.dev(), md.ino())) {
            return Ok(OpenAnswer::Allow);
        }
        if md.size() > versions::COPY_MAX {
            tracing::warn!(
                pid = open.pid,
                tree,
                size = md.size(),
                "governed write-open refused: too large to version"
            );
            return Ok(OpenAnswer::Deny);
        }
        let path = fd_path(&open.file).context("the opened file's path")?;
        let Some(store) = self.store_for(md.dev(), &path) else {
            return Ok(OpenAnswer::Allow);
        };
        if store.free_percent().is_some_and(|p| p < versions::FREE_MIN_PERCENT) {
            tracing::warn!(
                pid = open.pid,
                tree,
                "governed write-open refused: the filesystem is nearly full"
            );
            return Ok(OpenAnswer::Deny);
        }
        let loc = Location::of(&path).context("no parent")?;
        let facts = Facts::of(&md, groupb::generation(&open.file));
        let head = read_head(&open.file, HEAD);
        {
            let mut before = self.before.lock();
            if before.len() >= MAP_MAX {
                before.clear();
            }
            before
                .entry((md.dev(), md.ino()))
                .or_insert_with(|| (rule_m::type_id(&head), md.size()));
        }
        store.copy_content(tree, &open.file, &facts, &loc)?;
        Self::insert_bounded(&self.copied, (tree, md.dev(), md.ino()));
        Ok(OpenAnswer::Allow)
    }

    // ── Rule M ─────────────────────────────────────────────────────────────

    fn destructive(&self, tree: u64, dev: u64, ino: u64, what: &str, path: &Path) {
        if !Self::insert_bounded(&self.counted, (tree, dev, ino)) {
            return;
        }
        let crossed = self.windows.lock().add(&self.rule, tree, Instant::now());
        tracing::debug!(tree, what, path = %path.display(), "rule M: destructive change");
        if crossed && self.stopped.lock().insert(tree) {
            tracing::warn!(tree, "rule M: mass destruction of user files; stopping the tree");
            if let Some(h) = &self.stop
                && !h.request(tree, StopCause::RuleM)
            {
                tracing::error!(tree, "rule M: the stop could not be queued");
            }
        }
    }

    // ── The notification side ──────────────────────────────────────────────

    fn on_change(&self, c: FsChange, pend: &mut Pending) {
        if c.pid == std::process::id() {
            return;
        }
        let tree = self.tree_of(c.pid);
        match c.kind {
            ChangeKind::Attrib => {
                if tree.is_some()
                    && let Some(obj) = c.obj
                {
                    pend.attrib.insert(c.pid, (obj, Instant::now()));
                }
            }
            ChangeKind::Create => self.created(tree, &c),
            ChangeKind::Delete => {
                if let Some(tree) = tree {
                    let obj = c.obj.clone().or_else(|| pend.take_attrib(c.pid));
                    self.deleted(tree, &c, obj.as_ref());
                }
            }
            ChangeKind::MovedFrom => {
                pend.moved.insert(c.pid, (c, Instant::now()));
            }
            ChangeKind::MovedTo => {
                let from = pend.take_moved(c.pid);
                self.moved(tree, from.as_ref(), &c);
            }
            ChangeKind::CloseWrite => {
                if let Some(tree) = tree {
                    self.closed_after_write(tree, &c);
                }
            }
        }
    }

    fn created(&self, tree: Option<u64>, c: &FsChange) {
        let Some(path) = entry_path(c) else { return };
        if !versions::in_scope(&path, &self.homes) {
            return;
        }
        let Some((file, md)) = c
            .obj
            .as_ref()
            .and_then(open_regular)
            .or_else(|| open_path_regular(&path))
        else {
            return;
        };
        let Some(store) = self.store_for(md.dev(), &path) else {
            return;
        };
        if let Some(tree) = tree {
            let Some(loc) = Location::of(&path) else { return };
            let facts = Facts::of(&md, 0);
            if let Err(e) = store.append(Record::new(Kind::Created, tree, &facts, &loc)) {
                tracing::warn!("version record: {e:#}");
            }
            Self::insert_bounded(&self.copied, (tree, md.dev(), md.ino()));
        } else {
            mirror(&store, &file, &md);
        }
    }

    fn deleted(&self, tree: u64, c: &FsChange, obj: Option<&Handle>) {
        let Some(path) = entry_path(c) else { return };
        if !versions::in_scope(&path, &self.homes) {
            return;
        }
        // The object outlives its last name only through the mirror: one
        // link left (the mirror's) is what tells a deletion from another
        // object's attribute change paired by mistake.
        let Some((_, md)) = obj.and_then(open_regular) else {
            return;
        };
        if md.nlink() != 1 {
            return;
        }
        let Some(store) = self.store_for(md.dev(), &path) else {
            return;
        };
        let Some(loc) = Location::of(&path) else { return };
        let facts = Facts::of(&md, 0);
        let mut rec = Record::new(Kind::Deleted, tree, &facts, &loc);
        let mirrored = store.mirror_links(md.dev(), md.ino()).is_some();
        if mirrored {
            rec.blob = Some(versions::mirror_rel(md.dev(), md.ino()));
        }
        if let Err(e) = store.append(rec) {
            tracing::warn!("version record: {e:#}");
        }
        let versioned = self.copied.lock().contains(&(tree, md.dev(), md.ino()));
        if mirrored || versioned {
            self.destructive(tree, md.dev(), md.ino(), "delete", &path);
        }
    }

    fn moved(&self, tree: Option<u64>, from: Option<&FsChange>, to: &FsChange) {
        let Some(to_path) = entry_path(to) else { return };
        let from_path = from.and_then(entry_path);
        let obj = to.obj.as_ref().or_else(|| from.and_then(|f| f.obj.as_ref()));
        let Some((file, md)) = obj.and_then(open_regular).or_else(|| open_path_regular(&to_path)) else {
            return;
        };
        let to_scope = versions::in_scope(&to_path, &self.homes);
        let from_scope = from_path.as_deref().is_some_and(|p| versions::in_scope(p, &self.homes));
        let Some(tree) = tree else {
            if to_scope && let Some(store) = self.store_for(md.dev(), &to_path) {
                mirror(&store, &file, &md);
            }
            return;
        };
        if !to_scope && !from_scope {
            return;
        }
        let Some(store) = self.store_for(md.dev(), &to_path) else {
            return;
        };
        let (Some(loc), Some(from_path)) = (Location::of(&to_path), from_path) else {
            return;
        };
        let key = (tree, md.dev(), md.ino());
        let facts = Facts::of(&md, 0);
        let from_loc = Location::of(&from_path);
        if !self.copied.lock().contains(&key)
            && let Some(fl) = &from_loc
        {
            // The content is still the original: nothing of the tree wrote it.
            if let Err(e) = store.copy_content(tree, &file, &facts, fl) {
                tracing::warn!("version copy at rename: {e:#}");
            } else {
                Self::insert_bounded(&self.copied, key);
            }
        }
        let mut rec = Record::new(Kind::Renamed, tree, &facts, &loc);
        rec.from_path = Some(from_path.to_string_lossy().into_owned());
        if let Some(fl) = &from_loc {
            rec.from_parent_dev = fl.parent_dev;
            rec.from_parent_ino = fl.parent_ino;
        }
        if let Err(e) = store.append(rec) {
            tracing::warn!("version record: {e:#}");
        }
        let from_name = from_path.file_name().map_or_default(OsStr::to_string_lossy);
        let to_name = to_path.file_name().map_or_default(OsStr::to_string_lossy);
        if rule_m::unknown_extension_rename(&from_name, &to_name) {
            self.destructive(tree, md.dev(), md.ino(), "rename", &to_path);
        }
    }

    fn closed_after_write(&self, tree: u64, c: &FsChange) {
        let Some((file, md)) = c.obj.as_ref().and_then(open_regular) else {
            return;
        };
        let Some((before_type, before_size)) = self.before.lock().get(&(md.dev(), md.ino())).copied() else {
            return;
        };
        let head = read_head(&file, HEAD);
        if rule_m::destructive_rewrite(&self.rule, before_type, before_size, &head, md.size()) {
            let path = fd_path(&file).unwrap_or_default();
            self.destructive(tree, md.dev(), md.ino(), "rewrite", &path);
        }
    }

    // ── After the stop: restore and quarantine (3.7 steps 4 to 6) ──────────

    fn after_stop(&self, r: &StopReport<OwnedFd>, sets: &ObjectSets, follow: &crate::commands::rule_k::KFollowUp) {
        let tree = r.tree_id;
        // Changes the tree made just before the stop are still in the
        // notification queue: let them land in the records first.
        std::thread::sleep(SETTLE);
        let never_into = |p: &Path| sets.sets_of(p).0 & NEVER_INTO != 0;
        match versions::apply(&self.stores(), tree, &never_into) {
            Ok(done) => tracing::warn!(
                tree,
                restored = done.restored.len(),
                removed = done.removed.len(),
                failed = done.failed.len(),
                "rule M: the tree's changes were restored"
            ),
            Err(e) => tracing::error!(tree, "rule M: restore failed: {e:#}"),
        }
        let mut seen = HashSet::new();
        for m in &r.members {
            let Some(exe) = &m.exe else { continue };
            let Ok(path) = std::fs::read_link(format!("/proc/self/fd/{}", exe.as_raw_fd())) else {
                continue;
            };
            let Ok(md) = std::fs::metadata(format!("/proc/self/fd/{}", exe.as_raw_fd())) else {
                continue;
            };
            // Only programs among the user's files: an interpreter or a
            // system program the tree ran is left alone.
            if !versions::in_scope(&path, &self.homes) || !seen.insert((md.dev(), md.ino())) {
                continue;
            }
            follow.tree_stopped(&path, "B0.RuleM.MassDestruction", m.member.tgid, tree, true);
            follow.quarantine(
                &path,
                "B0.RuleM.MassDestruction",
                Some(&crate::commands::rule_k::ScanEvidence {
                    stamp: prx_sd_safefs::stamp::FileStamp::of(&md),
                    detection_type: "behaviour".into(),
                }),
            );
        }
    }

    // ── Policy for the held opens ──────────────────────────────────────────

    fn quick_answer(&self, open: &HeldOpen) -> Option<OpenAnswer> {
        let Ok(md) = open.file.metadata() else {
            return Some(OpenAnswer::Allow);
        };
        if !md.is_file() {
            return Some(OpenAnswer::AllowIgnore);
        }
        let Some(path) = fd_path(&open.file) else {
            return Some(OpenAnswer::Allow);
        };
        if !versions::in_scope(&path, &self.homes) {
            return Some(OpenAnswer::AllowIgnore);
        }
        match self.maps.lookup_pid(open.pid) {
            Ok(Some(p)) if p.governed() && p.tree_id != 0 => {
                self.note_pid(open.pid, p.tree_id);
                None
            }
            _ => Some(OpenAnswer::Allow),
        }
    }
}

struct Policy(Arc<State>);

impl OpenPolicy for Policy {
    fn quick(&self, open: &HeldOpen) -> Option<OpenAnswer> {
        self.0.quick_answer(open)
    }

    fn decide(&self, open: &HeldOpen) -> OpenAnswer {
        match self.0.version_open(open) {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!(
                    pid = open.pid,
                    "governed write-open refused: no version could be taken: {e:#}"
                );
                OpenAnswer::Deny
            }
        }
    }
}

/// Unpaired halves of deletions and moves.
#[derive(Default)]
struct Pending {
    attrib: HashMap<u32, (Handle, Instant)>,
    moved: HashMap<u32, (FsChange, Instant)>,
}

impl Pending {
    fn take_attrib(&mut self, pid: u32) -> Option<Handle> {
        self.attrib
            .remove(&pid)
            .filter(|(_, at)| at.elapsed() <= PAIR_WITHIN)
            .map(|(h, _)| h)
    }

    fn take_moved(&mut self, pid: u32) -> Option<FsChange> {
        self.moved
            .remove(&pid)
            .filter(|(_, at)| at.elapsed() <= PAIR_WITHIN)
            .map(|(c, _)| c)
    }

    fn expire(&mut self) {
        self.attrib.retain(|_, (_, at)| at.elapsed() <= PAIR_WITHIN);
        self.moved.retain(|_, (_, at)| at.elapsed() <= PAIR_WITHIN);
    }
}

fn fd_path(file: &File) -> Option<PathBuf> {
    let p = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok()?;
    // A deleted file reads as "<path> (deleted)": no longer at a name.
    (!p.as_os_str().to_string_lossy().ends_with(" (deleted)")).then_some(p)
}

fn entry_path(c: &FsChange) -> Option<PathBuf> {
    let dir = c.dir.as_ref()?.open().ok()?;
    let name = c.name.as_ref()?;
    if !groupb::plain_name(name) {
        return None;
    }
    let d = std::fs::read_link(format!("/proc/self/fd/{}", dir.as_raw_fd())).ok()?;
    Some(d.join(name))
}

/// The file at `path` opened for reading, when it is a regular file.
fn open_path_regular(path: &Path) -> Option<(File, std::fs::Metadata)> {
    let file = groupb::open_nofollow_for_read(path).ok()?;
    let md = file.metadata().ok()?;
    md.is_file().then_some((file, md))
}

/// The object behind `h` opened for reading, when it is a regular file.
fn open_regular(h: &Handle) -> Option<(File, std::fs::Metadata)> {
    let fd = h.open().ok()?;
    let file = groupb::reopen_for_read(&fd).ok()?;
    let md = file.metadata().ok()?;
    md.is_file().then_some((file, md))
}

fn read_head(file: &File, n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    let mut got = 0;
    while got < n {
        match file.read_at(buf.get_mut(got..).unwrap_or_default(), got as u64) {
            Ok(0) | Err(_) => break,
            Ok(k) => got += k,
        }
    }
    buf.truncate(got);
    buf
}

fn mirror(store: &Store, file: &File, md: &std::fs::Metadata) {
    if let Err(e) = store.mirror(file, &Facts::of(md, 0)) {
        tracing::debug!("mirror link: {e:#}");
    }
}

/// The mount points that hold homes and user volumes now.
fn marked_mounts(homes: &[PathBuf], mounts: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for h in homes {
        if let Some(m) = versions::mount_of(h, mounts)
            && !out.contains(&m)
        {
            out.push(m);
        }
    }
    for m in mounts {
        if (m.starts_with("/media") || m.starts_with("/run/media")) && m.components().count() > 2 && !out.contains(m) {
            out.push(m.clone());
        }
    }
    out
}

/// The background walk that mirrors the files present before the start.
fn mirror_walk(st: &State, roots: &[PathBuf]) -> usize {
    let mut n = 0;
    for root in roots {
        let walker = walkdir::WalkDir::new(root)
            .follow_links(false)
            .same_file_system(true)
            .into_iter()
            .filter_entry(|e| {
                e.depth() == 0 || !e.file_type().is_dir() || {
                    let b = e.file_name().as_encoded_bytes();
                    b.first() != Some(&b'.') && b != b"node_modules" && b != b"target"
                }
            });
        for e in walker.flatten() {
            if !st.running.load(Ordering::Acquire) {
                return n;
            }
            if !e.file_type().is_file() || !versions::in_scope(e.path(), &st.homes) {
                continue;
            }
            let Ok(file) = groupb::open_nofollow_for_read(e.path()) else {
                continue;
            };
            let Ok(md) = file.metadata() else { continue };
            if !md.is_file() {
                continue;
            }
            if let Some(store) = st.store_for(md.dev(), e.path()) {
                let facts = Facts::of(&md, 0);
                if matches!(store.mirror(&file, &facts), Ok(true)) {
                    n += 1;
                }
            }
        }
    }
    n
}

fn maintain_loop(st: &State, roots: &[PathBuf]) {
    let n = mirror_walk(st, roots);
    tracing::info!(files = n, "versioning: files present at start mirrored");
    let mut last = Instant::now();
    while st.running.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(500));
        if last.elapsed() < MAINTAIN_EVERY {
            continue;
        }
        last = Instant::now();
        for s in st.stores() {
            match s.prune_mirror(MIRROR_KEEP) {
                Ok(0) => {}
                Ok(k) => tracing::info!(mount = %s.mount.display(), removed = k, "versioning: mirror pruned"),
                Err(e) => tracing::warn!(mount = %s.mount.display(), "mirror prune: {e:#}"),
            }
        }
    }
}

fn change_loop(st: &State, rx: &mpsc::Receiver<FsChange>) {
    let mut pend = Pending::default();
    while st.running.load(Ordering::Acquire) {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(c) => st.on_change(c, &mut pend),
            Err(mpsc::RecvTimeoutError::Timeout) => pend.expire(),
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}

fn report_loop(st: &State, rx: &mpsc::Receiver<StopReport<OwnedFd>>, follow: &crate::commands::rule_k::KFollowUp) {
    let sets = crate::commands::trust::effective_sets();
    while st.running.load(Ordering::Acquire) {
        match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(r) if r.cause == StopCause::RuleM => {
                st.after_stop(&r, &sets, follow);
                st.windows.lock().forget(r.tree_id);
            }
            Ok(_) | Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}

/// V1 and rule M.
#[derive(Default)]
pub(super) struct VersioningComponent {
    state: Option<Arc<State>>,
    perm: Option<PermGroup>,
    notify: Option<NotifyGroup>,
    threads: Vec<JoinHandle<()>>,
    marked: Vec<PathBuf>,
    last_volumes: Option<Instant>,
    failed: bool,
}

impl VersioningComponent {
    fn mark_new_volumes(&mut self) {
        let Some(st) = &self.state else { return };
        let mounts = versions::mount_points();
        st.mounts.lock().clone_from(&mounts);
        for m in marked_mounts(&st.homes, &mounts) {
            if self.marked.contains(&m) {
                continue;
            }
            let perm = self.perm.as_ref().map(|p| p.mark_filesystem(&m));
            let notify = self.notify.as_ref().map(|n| n.mark_filesystem(&m));
            match (perm, notify) {
                (Some(Ok(())), Some(Ok(()))) => tracing::info!(mount = %m.display(), "versioning on"),
                (p, n) => tracing::warn!(mount = %m.display(), ?p, ?n, "versioning not on this filesystem"),
            }
            self.marked.push(m);
        }
    }
}

impl B0Component<B0Context> for VersioningComponent {
    fn name(&self) -> &'static str {
        "versioning"
    }

    fn attach(&mut self, ctx: &mut B0Context) -> Result<()> {
        let homes: Vec<PathBuf> = Homes::system()
            .homes
            .iter()
            .map(|h| ctx.root.join(h.trim_start_matches('/')))
            .filter(|h| h.is_dir())
            .collect();
        let state = Arc::new(State {
            maps: ctx.runtime.maps().clone(),
            homes,
            mounts: Mutex::new(versions::mount_points()),
            by_dev: Mutex::new(HashMap::new()),
            copied: Mutex::new(HashSet::new()),
            before: Mutex::new(HashMap::new()),
            counted: Mutex::new(HashSet::new()),
            pids: Mutex::new(HashMap::new()),
            windows: Mutex::new(Windows::default()),
            stopped: Mutex::new(HashSet::new()),
            rule: COMPILED_RULE_M,
            stop: ctx.stop.clone(),
            running: AtomicBool::new(true),
        });
        let perm = PermGroup::start(Arc::new(Policy(Arc::clone(&state))), COPY_WORKERS)?;
        let (notify, changes) = NotifyGroup::start()?;
        self.perm = Some(perm);
        self.notify = Some(notify);
        self.state = Some(Arc::clone(&state));

        let s = Arc::clone(&state);
        self.threads.push(
            std::thread::Builder::new()
                .name("b0-versions".into())
                .spawn(move || change_loop(&s, &changes))
                .context("spawn the versioning thread")?,
        );
        if let Some(reports) = ctx.stop_reports.take() {
            let s = Arc::clone(&state);
            let follow = crate::commands::rule_k::KFollowUp {
                data_dir: Some(ctx.data_dir.clone()),
                max_file_size: QUARANTINE_MAX,
            };
            self.threads.push(
                std::thread::Builder::new()
                    .name("b0-recover".into())
                    .spawn(move || report_loop(&s, &reports, &follow))
                    .context("spawn the restore thread")?,
            );
        }
        Ok(())
    }

    fn ready(&mut self, _ctx: &mut B0Context) -> Result<()> {
        self.mark_new_volumes();
        self.last_volumes = Some(Instant::now());
        if let Some(st) = &self.state {
            let s = Arc::clone(st);
            let roots = self.marked.clone();
            let roots: Vec<PathBuf> = s
                .homes
                .iter()
                .cloned()
                .chain(
                    roots
                        .into_iter()
                        .filter(|m| m.starts_with("/media") || m.starts_with("/run/media")),
                )
                .collect();
            self.threads.push(
                std::thread::Builder::new()
                    .name("b0-mirror".into())
                    .spawn(move || maintain_loop(&s, &roots))
                    .context("spawn the mirror thread")?,
            );
        }
        Ok(())
    }

    fn tick(&mut self, _ctx: &mut B0Context) {
        // A permission group nobody reads would hold every open on the
        // filesystem: close it the moment its reader is gone.
        if self.perm.as_ref().is_some_and(|p| p.liveness().is_dead()) {
            tracing::error!("versioning: the group B reader ended; versioning off");
            drop(self.perm.take());
            self.failed = true;
        }
        if self.notify.as_ref().is_some_and(|n| n.liveness().is_dead()) {
            tracing::error!("versioning: the notification reader ended");
            drop(self.notify.take());
            self.failed = true;
        }
        if self.last_volumes.is_some_and(|t| t.elapsed() >= VOLUMES_EVERY) {
            self.last_volumes = Some(Instant::now());
            self.mark_new_volumes();
        }
    }

    fn report(&self) -> ComponentReport {
        if self.failed || self.perm.is_none() || self.notify.is_none() {
            return ComponentReport::default();
        }
        let mut enforcing = vec![CoreRule::V1];
        if self.state.as_ref().is_some_and(|s| s.stop.is_some()) {
            enforcing.push(CoreRule::M);
        }
        ComponentReport {
            enforcing,
            degraded: 0,
            failed: false,
        }
    }

    fn stop(&mut self, _ctx: &mut B0Context, _kind: StopKind) {
        // The held opens are answered first: closing the group allows them.
        drop(self.perm.take());
        drop(self.notify.take());
        if let Some(st) = &self.state {
            st.running.store(false, Ordering::Release);
        }
        for h in self.threads.drain(..) {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_volumes_and_home_mounts_are_marked() {
        let homes = vec![PathBuf::from("/home/a"), PathBuf::from("/root")];
        let mounts = vec![
            PathBuf::from("/run/media/a/usb"),
            PathBuf::from("/home"),
            PathBuf::from("/boot"),
            PathBuf::from("/"),
        ];
        let m = marked_mounts(&homes, &mounts);
        assert_eq!(
            m,
            vec![
                PathBuf::from("/home"),
                PathBuf::from("/"),
                PathBuf::from("/run/media/a/usb")
            ]
        );
    }
}
