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
//! In tier 2 (no refusal in the kernel) the same permission group answers
//! the set accesses of governed processes (3.2 to 3.5): an open of a
//! credential store, a write-open of a persistence, backup, security-tool or
//! trust-anchor object, with the kernel's own decision table
//! (`selfprot::set_rule`); membership is by object first (the resolved set
//! members) with the path matcher as an add-only second layer. A file a
//! governed process created under a refused name is removed once it is
//! known to be empty and the same object.
//!
//! A rename, hard link, symlink or directory a governed process puts at a
//! protected name cannot be refused by fanotify (D-A3r): the notification
//! side moves the new entry into the store's trash, links the replaced
//! original back from the mirror (every regular member of those sets keeps
//! a mirror link, refreshed when a trusted process replaces it), and stops
//! the tree.
//!
//! Network data a trusted writer puts into a persistence object (R2-5:
//! `curl u >> ~/.bashrc`, `curl -o ~/.config/autostart/u.desktop u`) is
//! reverted in tier 2: every trusted open of a small persistence member
//! keeps its content in memory (never once the object carries the kernel's
//! network-derived mark), and a close after writing of an object with that
//! mark puts the content back, or moves a file the writer created into the
//! trash. The writer is trusted, so nothing is stopped.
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
use std::os::unix::fs::{FileExt as _, FileTypeExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use parking_lot::Mutex;
use prx_sd_realtime::ebpf::TaintMaps;
use prx_sd_realtime::groupb::{
    self, ChangeKind, FsChange, Handle, HeldOpen, NotifyGroup, OpenAnswer, OpenPolicy, PermGroup,
};
use prx_sd_realtime::stop::{StopCause, StopHandle, StopReport};
use prx_sd_realtime::taint::{EventKind, INTENT_TRUNC, INTENT_WRITE, PT_PKGFILE, TaintEvent};
use prx_sd_realtime::taint_entry::OM_NET_DERIVED;
use prx_sd_safefs::fsat;
use prx_sd_sdk::{B0Tier, DegradedRow};
use prx_sd_trust::objsets::{ObjectSets, SetMask};
use prx_sd_trust::pattern::Homes;
use prx_sd_trust::setmap::KernelPlan;
use prx_sd_trust::tuning::{COMPILED_RULE_M, RuleM};

use super::component::{B0Component, StopKind};
use super::docmarks::DocMarks;
use super::linux::B0Context;
use super::linux::KernelWriteGen;
use super::model::{self, ComponentReport, CoreRule};
use super::notices::{self, Notice};
use super::rule_m::{self, Windows};
use super::setview::{self, SetsView, Snapshots, set_mounts};
use super::successor::Successors;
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
/// Persistence members larger than this keep no content in memory (R2-5).
const SNAP_FILE_MAX: u64 = 256 << 10;
/// How long a trusted creation of a persistence name counts as new.
const FRESH_FOR: Duration = Duration::from_secs(600);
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
    /// The homes, and the people's data folders outside them
    /// ([`super::docmarks::data_roots`]): the versioned scope. A data
    /// folder found later is added (never removed while the service runs).
    homes: parking_lot::RwLock<Vec<PathBuf>>,
    /// The homes alone (their XDG user directories mark documents).
    people: Vec<PathBuf>,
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
    /// Tier 2: set accesses are answered here.
    enforce_sets: bool,
    sets: parking_lot::RwLock<Option<Arc<SetsView>>>,
    /// Governed creations and refused creating opens, by object, so the one
    /// that comes second removes the empty file.
    creates: Mutex<HashMap<(u64, u64), CreateMark>>,
    /// Last refusal record per `(tree, dev, ino)` (one per second).
    refusals: Mutex<HashMap<(u64, u64, u64), Instant>>,
    /// Protected names → the object mirrored for them (D-A3r).
    protected: Mutex<HashMap<PathBuf, (u64, u64)>>,
    /// A new plan's members are still to be mirrored.
    protect_dirty: AtomicBool,
    /// A store is full: governed writes there are refused (D-VSTORE).
    store_full: AtomicBool,
    /// Content of persistence members at their last trusted open (R2-5).
    snapshots: Mutex<Snapshots>,
    /// Persistence names a trusted process created, by object.
    fresh: Mutex<HashMap<(u64, u64), (PathBuf, Instant)>>,
    /// Kept persistence members a governed process wrote through a held
    /// descriptor, and when: put back again at the descriptor's close.
    gov_held: Mutex<HashMap<(u64, u64), Instant>>,
    /// Checks of reported governed writes still to run.
    held_checks: Mutex<Vec<HeldCheck>>,
    /// New code of self-updating applications in the homes.
    successors: Option<Arc<Successors>>,
    /// Document marks for P1 (set once the network layer is up).
    docs: OnceLock<Arc<DocMarks>>,
}

/// One check of a persistence member after a governed write was reported.
#[derive(Debug, Clone)]
struct HeldCheck {
    due: Instant,
    obj: (u64, u64),
    path: PathBuf,
    tree: u64,
    tgid: u32,
}

/// When a reported governed write is checked again (it lands after the
/// report).
const HELD_RECHECK: [Duration; 2] = [Duration::from_millis(300), Duration::from_millis(1500)];
/// How long a held write is put back again at the descriptor's close.
const HELD_FOR: Duration = Duration::from_secs(60);

/// Where a governed creation stands.
#[derive(Debug, Clone)]
enum CreateMark {
    /// Group B refused the creating open; the creation not seen yet.
    Refused(PathBuf),
    /// The creation was seen; no refusal yet.
    Created(PathBuf),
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

    /// Set bits of an object, when tier 2 answers set accesses here.
    fn set_bits(&self, md: &std::fs::Metadata, path: Option<&Path>) -> u32 {
        if !self.enforce_sets {
            return 0;
        }
        self.sets
            .read()
            .as_ref()
            .map_or(0, |v| v.bits(md.dev(), md.ino(), path))
    }

    /// A refused set access: the record (one per tree, object and second),
    /// and the removal of an empty file the refused open created.
    fn refused(&self, tree: u64, pid: u32, rule: u32, md: &std::fs::Metadata, path: Option<&Path>, write: bool) {
        let key = (tree, md.dev(), md.ino());
        let now = Instant::now();
        let log = {
            let mut r = self.refusals.lock();
            if r.len() >= MAP_MAX {
                r.clear();
            }
            let fresh = r
                .get(&key)
                .is_none_or(|t| now.duration_since(*t) >= Duration::from_secs(1));
            if fresh {
                r.insert(key, now);
            }
            fresh
        };
        if log {
            tracing::warn!(
                tree,
                pid,
                rule = format!("A{rule}"),
                path = %path.map_or_default(|p| p.display().to_string()),
                "default protection refused a governed open (group B)"
            );
            tell(
                pid,
                Notice::new(notices::Kind::Refused, tree)
                    .path(path.unwrap_or_else(|| Path::new("")))
                    .rule(&format!("A{rule}")),
            );
        }
        if write
            && md.size() == 0
            && let Some(path) = path
        {
            let obj = (md.dev(), md.ino());
            let seen = {
                let mut c = self.creates.lock();
                match c.remove(&obj) {
                    Some(CreateMark::Created(p)) if p == path => true,
                    _ => {
                        if c.len() >= MAP_MAX {
                            c.clear();
                        }
                        c.insert(obj, CreateMark::Refused(path.to_path_buf()));
                        false
                    }
                }
            };
            if seen {
                remove_if_empty(path, obj);
            }
        }
    }

    /// A governed creation (notification side): removes it when its open was
    /// refused already, else remembers it for the refusal.
    fn governed_created(&self, path: &Path, md: &std::fs::Metadata) {
        if md.size() != 0 || self.set_bits(md, Some(path)) == 0 {
            return;
        }
        let obj = (md.dev(), md.ino());
        let refused = {
            let mut c = self.creates.lock();
            match c.remove(&obj) {
                Some(CreateMark::Refused(p)) if p == path => true,
                _ => {
                    if c.len() >= MAP_MAX {
                        c.clear();
                    }
                    c.insert(obj, CreateMark::Created(path.to_path_buf()));
                    false
                }
            }
        };
        if refused {
            remove_if_empty(path, obj);
        }
    }

    /// Tier 2 set decision for a governed open: `Some(Deny)` when refused.
    fn set_decision(&self, tree: u64, open: &HeldOpen, md: &std::fs::Metadata, write: bool) -> Option<OpenAnswer> {
        if !self.enforce_sets {
            return None;
        }
        let path = fd_path(&open.file);
        let bits = self.set_bits(md, path.as_deref());
        if bits == 0 {
            return None;
        }
        let flags = self.maps.lookup_pid(open.pid).ok().flatten().map_or(0, |p| p.flags);
        let pkgfile = flags & PT_PKGFILE != 0;
        let root = effective_uid_of(open.pid) == Some(0);
        let blockdev = md.file_type().is_block_device();
        let rule = setview::refusal(bits, write, pkgfile, root, blockdev);
        if rule == 0 {
            return None;
        }
        self.refused(tree, open.pid, rule, md, path.as_deref(), write);
        Some(OpenAnswer::Deny)
    }

    /// Tier 2, A2: a governed open of a guarded disk is refused, whatever
    /// its intent (the kernel keeps no intent for device nodes; a governed
    /// process has no need to read a raw disk either, which would bypass the
    /// credential set).
    fn disk_decision(&self, tree: u64, open: &HeldOpen) -> Result<Option<OpenAnswer>> {
        if !self.enforce_sets {
            return Ok(None);
        }
        let md = open.file.metadata().context("fstat")?;
        let path = fd_path(&open.file);
        let raw = md.file_type().is_char_device() && self.set_bits(&md, path.as_deref()) & SetMask::RAW_DEVICE != 0;
        if !md.file_type().is_block_device() && !raw {
            return Ok(None);
        }
        self.refused(tree, open.pid, 2, &md, path.as_deref(), false);
        Ok(Some(OpenAnswer::Deny))
    }

    // ── D-A3r: changes into protected names ────────────────────────────────

    /// The rule a governed rename, link or symlink into `path` breaks
    /// (0: none).
    fn rule_for_into(&self, pid: u32, path: &Path) -> u32 {
        if !self.enforce_sets {
            return 0;
        }
        let Some(view) = self.sets.read().clone() else {
            return 0;
        };
        let (dev, ino) = self.protected.lock().get(path).copied().unwrap_or((0, 0));
        let bits = view.bits(dev, ino, Some(path));
        let flags = self.maps.lookup_pid(pid).ok().flatten().map_or(0, |p| p.flags);
        setview::into_rule(bits, flags & PT_PKGFILE != 0, effective_uid_of(pid) == Some(0))
    }

    /// Whether `path` is a protected name (whoever changes it).
    fn protects(&self, path: &Path) -> bool {
        self.enforce_sets
            && self.sets.read().as_ref().is_some_and(|v| {
                let (dev, ino) = self.protected.lock().get(path).copied().unwrap_or((0, 0));
                setview::into_rule(v.bits(dev, ino, Some(path)), false, false) != 0
            })
    }

    /// Whether `file` holds a trusted entry in the kernel map: hardlinking
    /// such a file would bump its `ctime` and invalidate its trust identity.
    fn is_trusted_object(&self, file: &File) -> bool {
        matches!(
            self.maps.object_key(file),
            Ok(Some(k)) if self.maps.trusted(&k).ok().flatten().is_some()
        )
    }

    /// Whether `path` lives inside a home application location where
    /// baseline-learned and self-updated executables reside (not user
    /// documents); hardlinking files there bumps `ctime` and races with
    /// self-update learning.
    fn in_home_app_location(&self, path: &Path) -> bool {
        let homes = self.homes.read();
        homes.iter().any(|h| {
            path.strip_prefix(h).is_ok_and(|rel| {
                prx_sd_trust::baseline::HOME_LOCATIONS
                    .iter()
                    .any(|loc| rel.starts_with(loc))
            })
        })
    }

    /// Mirrors the object now at the protected name `path`.
    fn keep_protected(&self, path: &Path, file: &File, md: &std::fs::Metadata) {
        let Some(store) = self.store_for(md.dev(), path) else {
            return;
        };
        if store.dev != md.dev() {
            return;
        }
        let facts = Facts::of(md, 0);
        let res = if self.is_trusted_object(file) {
            store.mirror_copy(file, &facts)
        } else {
            store.mirror(file, &facts)
        };
        match res {
            Ok(_) => {
                let mut p = self.protected.lock();
                if p.len() < 2 * setview::PROTECTED_MAX || p.contains_key(path) {
                    p.insert(path.to_path_buf(), (md.dev(), md.ino()));
                }
            }
            Err(e) => tracing::debug!(path = %path.display(), "protected mirror: {e:#}"),
        }
    }

    /// Mirrors every regular member of the current plan.
    fn mirror_protected(&self) -> usize {
        let Some(view) = self.sets.read().clone() else {
            return 0;
        };
        let mut n = 0;
        for (path, _, _) in view.protected() {
            if let Some((file, md)) = open_path_regular(path) {
                self.keep_protected(path, &file, &md);
                n += 1;
            }
        }
        n
    }

    /// A governed change put the entry of `c` at `path`: revert it when the
    /// name is protected. True when it was (the change is handled).
    fn governed_into(&self, tree: u64, c: &FsChange, path: &Path, created: bool) -> bool {
        let rule = self.rule_for_into(c.pid, path);
        if rule == 0 {
            return false;
        }
        if created && !c.is_dir {
            // A creating open is refused and leaves an empty file with one
            // name (removed elsewhere); anything else got there by a link.
            let facts = path
                .parent()
                .zip(path.file_name())
                .and_then(|(d, n)| open_dir(d).ok().map(|d| (d, n.to_os_string())))
                .and_then(|(d, n)| fsat::entry_facts(&d, &n).ok().flatten());
            if let Some(f) = facts
                && f.kind == fsat::EntryKind::RegularFile
                && f.nlink == 1
                && f.stamp.size == 0
            {
                return false;
            }
        }
        if self.stopped.lock().insert(tree) {
            tracing::warn!(
                tree,
                rule = format!("A{rule}"),
                path = %path.display(),
                "a governed change into a protected location; stopping the tree"
            );
            if let Some(h) = &self.stop
                && !h.request(tree, StopCause::Persistence)
            {
                tracing::error!(tree, "the stop could not be queued");
            }
        }
        match self.undo_into(c, path) {
            Ok(Some((moved, restored))) => {
                tracing::warn!(
                    tree,
                    path = %path.display(),
                    trash = %moved,
                    restored,
                    "the change into a protected location was reverted"
                );
                tell(c.pid, Notice::new(notices::Kind::Reverted, tree).path(path));
            }
            Ok(None) => {}
            Err(e) => tracing::error!(
                tree,
                path = %path.display(),
                "the change into a protected location was not reverted: {e:#}"
            ),
        }
        true
    }

    /// Moves the entry at `path` into the trash and links the mirrored
    /// original back; `None` when the original is in place already.
    fn undo_into(&self, c: &FsChange, path: &Path) -> Result<Option<(String, bool)>> {
        let name = path.file_name().context("no name")?;
        let dir = open_dir(path.parent().context("no parent")?)?;
        let id = dir.id();
        if let Some(h) = &c.dir {
            let held = File::from(h.open().context("the event's directory")?).metadata()?;
            anyhow::ensure!((id.dev, id.ino) == (held.dev(), held.ino()), "the directory was moved");
        }
        let original = self.protected.lock().get(path).copied();
        let Some(now) = fsat::entry_facts(&dir, name)? else {
            return Ok(None);
        };
        if original == Some((now.stamp.dev, now.stamp.ino)) {
            return Ok(None);
        }
        let store = self
            .store_for(id.dev, path)
            .context("no version store on this filesystem")?;
        let moved = store.move_to_trash(&dir, name)?;
        let restored = match original {
            Some((d, i)) => store.relink_mirror(d, i, &dir, name)?,
            None => false,
        };
        Ok(Some((moved, restored)))
    }

    // ── R2-5: network data into persistence by a trusted writer ────────────

    fn snapshot_wanted(&self, md: &std::fs::Metadata, path: &Path) -> bool {
        self.enforce_sets
            && md.size() <= SNAP_FILE_MAX
            && setview::reverts_network_writes(self.set_bits(md, Some(path)))
    }

    /// Whether the kernel marked the object as written by a process that
    /// handled network data.
    fn network_derived(&self, file: &File) -> bool {
        matches!(self.maps.object_key(file), Ok(Some(k)) if self.maps.obj_mark(&k).is_ok_and(|m| m & OM_NET_DERIVED != 0))
    }

    /// Keeps the content of a persistence member a trusted process opens.
    fn snapshot(&self, open: &HeldOpen) {
        let Ok(md) = open.file.metadata() else { return };
        let Some(path) = fd_path(&open.file) else { return };
        if !self.snapshot_wanted(&md, &path) || self.network_derived(&open.file) {
            return;
        }
        let content = read_head(&open.file, usize::try_from(md.size()).unwrap_or(0));
        self.snapshots.lock().put((md.dev(), md.ino()), content);
    }

    /// A trusted creation of a persistence name (the revert removes it).
    fn trusted_created(&self, path: &Path, md: &std::fs::Metadata) {
        if !self.enforce_sets || !setview::reverts_network_writes(self.set_bits(md, Some(path))) {
            return;
        }
        let mut f = self.fresh.lock();
        if f.len() >= MAP_MAX {
            f.retain(|_, (_, at)| at.elapsed() < FRESH_FOR);
        }
        f.insert((md.dev(), md.ino()), (path.to_path_buf(), Instant::now()));
    }

    /// A trusted writer closed a file: a persistence member that now
    /// carries network data is reverted.
    fn trusted_closed(&self, c: &FsChange) {
        if !self.enforce_sets {
            return;
        }
        // Every close after writing on the marked filesystems arrives here:
        // only objects whose content was kept, or that were created at a
        // persistence name, are opened (an O_PATH descriptor is enough to
        // tell).
        let Some(fd) = c.obj.as_ref().and_then(|h| h.open().ok()) else {
            return;
        };
        let pathfd = File::from(fd);
        let Ok(id) = pathfd.metadata() else { return };
        let key = (id.dev(), id.ino());
        if !self.snapshots.lock().contains(key) && !self.fresh.lock().contains_key(&key) {
            return;
        }
        let Ok(file) = groupb::reopen_for_read(&OwnedFd::from(pathfd)) else {
            return;
        };
        let Ok(md) = file.metadata() else { return };
        if !md.is_file() {
            return;
        }
        let Some(path) = fd_path(&file) else { return };
        let held = self
            .gov_held
            .lock()
            .remove(&(md.dev(), md.ino()))
            .is_some_and(|at| at.elapsed() < HELD_FOR);
        if !setview::reverts_network_writes(self.set_bits(&md, Some(&path))) {
            return;
        }
        if !held && !self.network_derived(&file) {
            // A trusted change: what a later governed write is compared with.
            if self.snapshots.lock().contains((md.dev(), md.ino())) && md.size() <= SNAP_FILE_MAX {
                let content = read_head(&file, usize::try_from(md.size()).unwrap_or(0));
                self.snapshots.lock().put((md.dev(), md.ino()), content);
            }
            if self.protects(&path) {
                self.keep_protected(&path, &file, &md);
            }
            return;
        }
        let writer = std::fs::read_link(format!("/proc/{}/exe", c.pid)).unwrap_or_default();
        let obj = (md.dev(), md.ino());
        let fresh = self
            .fresh
            .lock()
            .remove(&obj)
            .filter(|(p, at)| *p == path && at.elapsed() < FRESH_FOR);
        let done = if fresh.is_some() {
            self.trash_if_same(&path, obj)
                .map(|t| format!("moved into the trash as {t}"))
        } else {
            let kept = self.snapshots.lock().get(obj).map(<[u8]>::to_vec);
            kept.context("no earlier content was kept").and_then(|content| {
                rewrite(&file, &content)?;
                Ok("earlier content put back".to_owned())
            })
        };
        match done {
            Ok(how) => {
                tracing::warn!(
                    pid = c.pid,
                    writer = %writer.display(),
                    path = %path.display(),
                    how,
                    "network data written into a startup location was reverted"
                );
                tell(c.pid, Notice::new(notices::Kind::Reverted, 0).path(&path));
            }
            Err(e) => tracing::error!(
                pid = c.pid,
                writer = %writer.display(),
                path = %path.display(),
                "network data written into a startup location was not reverted: {e:#}"
            ),
        }
    }

    /// A governed write through a descriptor the process did not open itself
    /// (a trusted shell's `prog >> ~/.bashrc`, or one opened before the
    /// process was governed), as the kernel reports it: tier 2 refuses only
    /// opens. The kernel reports a refused write-open the same way, so the
    /// content of the persistence member is compared with what was kept at
    /// its last trusted open or close, now and twice more shortly after
    /// (the write lands after the report); only a change is put back, and
    /// then the writer's tree is stopped.
    fn held_write(&self, ev: &TaintEvent) {
        if !self.enforce_sets || ev.obj.ino == 0 {
            return;
        }
        let candidates: Vec<(PathBuf, (u64, u64))> = self
            .protected
            .lock()
            .iter()
            .filter(|(_, (_, ino))| *ino == ev.obj.ino)
            .map(|(p, o)| (p.clone(), *o))
            .collect();
        for (path, obj) in candidates {
            let Some((file, md)) = open_path_regular(&path) else {
                continue;
            };
            if (md.dev(), md.ino()) != obj || !matches!(self.maps.object_key(&file), Ok(Some(k)) if k == ev.obj) {
                continue;
            }
            if !setview::reverts_network_writes(self.set_bits(&md, Some(&path))) {
                return;
            }
            if !self.snapshots.lock().contains(obj) {
                tracing::debug!(
                    tree = ev.tree_id,
                    path = %path.display(),
                    "a governed write into a startup location; no earlier content was kept"
                );
                return;
            }
            let check = HeldCheck {
                due: Instant::now(),
                obj,
                path,
                tree: ev.tree_id,
                tgid: ev.tgid,
            };
            self.held_check(&check);
            let later = HELD_RECHECK.iter().map(|d| HeldCheck {
                due: check.due + *d,
                ..check.clone()
            });
            {
                let mut q = self.held_checks.lock();
                if q.len() < MAP_MAX {
                    q.extend(later);
                }
            }
            return;
        }
    }

    /// Runs the checks of [`Self::held_write`] that are due.
    fn held_checks_due(&self) {
        let now = Instant::now();
        let due: Vec<HeldCheck> = {
            let mut q = self.held_checks.lock();
            if q.is_empty() {
                return;
            }
            let (due, later): (Vec<HeldCheck>, Vec<HeldCheck>) = q.drain(..).partition(|c| c.due <= now);
            *q = later;
            due
        };
        for c in &due {
            self.held_check(c);
        }
    }

    /// Puts the kept content of a persistence member back when it changed
    /// after a governed write was reported, and stops the writer's tree.
    fn held_check(&self, c: &HeldCheck) {
        let Some((file, md)) = open_path_regular(&c.path) else {
            return;
        };
        if (md.dev(), md.ino()) != c.obj {
            return;
        }
        let Some(content) = self.snapshots.lock().get(c.obj).map(<[u8]>::to_vec) else {
            return;
        };
        let size = usize::try_from(md.size()).unwrap_or(usize::MAX);
        if size == content.len() && read_head(&file, size) == content {
            return;
        }
        self.gov_held.lock().insert(c.obj, Instant::now());
        if c.tree != 0 && self.stopped.lock().insert(c.tree) {
            tracing::warn!(
                tree = c.tree,
                path = %c.path.display(),
                "a governed write through a held descriptor into a startup location; stopping the tree"
            );
            if let Some(h) = &self.stop
                && !h.request(c.tree, StopCause::Persistence)
            {
                tracing::error!(tree = c.tree, "the stop could not be queued");
            }
        }
        match rewrite(&file, &content) {
            Ok(()) => {
                tracing::warn!(
                    tree = c.tree,
                    path = %c.path.display(),
                    "the governed write into a startup location was reverted"
                );
                tell(c.tgid, Notice::new(notices::Kind::Reverted, c.tree).path(&c.path));
            }
            Err(e) => tracing::error!(
                tree = c.tree,
                path = %c.path.display(),
                "the governed write into a startup location was not reverted: {e:#}"
            ),
        }
    }

    /// Moves the entry at `path` into the trash when it is still `obj`.
    fn trash_if_same(&self, path: &Path, obj: (u64, u64)) -> Result<String> {
        let name = path.file_name().context("no name")?;
        let dir = open_dir(path.parent().context("no parent")?)?;
        let now = fsat::entry_facts(&dir, name)?.context("gone")?;
        anyhow::ensure!((now.stamp.dev, now.stamp.ino) == obj, "replaced in the meantime");
        let store = self
            .store_for(obj.0, path)
            .context("no version store on this filesystem")?;
        let t = store.move_to_trash(&dir, name)?;
        self.protected.lock().remove(path);
        Ok(t)
    }

    // ── V1: the held write-open ────────────────────────────────────────────

    fn version_open(&self, open: &HeldOpen) -> Result<OpenAnswer> {
        if let Some(s) = &self.successors
            && let Ok(md) = open.file.metadata()
        {
            s.before_open(&md);
        }
        let Some(tree) = self.tree_of(open.pid) else {
            self.snapshot(open);
            return Ok(OpenAnswer::Allow);
        };
        if let Some(answer) = self.disk_decision(tree, open)? {
            return Ok(answer);
        }
        // Without the opener's intent the open counts as a read: a set
        // refusal of reads still applies, versioning does not.
        let intent = match self.maps.object_key(&open.file)? {
            Some(key) => self.maps.open_intent(open.pid, &key)?,
            None => 0,
        };
        let write = intent & (INTENT_WRITE | INTENT_TRUNC) != 0;
        let md = open.file.metadata().context("fstat")?;
        if let Some(answer) = self.set_decision(tree, open, &md, write) {
            return Ok(answer);
        }
        if !write {
            return Ok(OpenAnswer::Allow);
        }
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
        if !versions::in_scope(&path, &self.homes.read()) {
            return Ok(OpenAnswer::Allow);
        }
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
        match store.admit(tree, md.size()) {
            versions::Admit::Yes => {}
            versions::Admit::TreeQuota => {
                tracing::warn!(
                    pid = open.pid,
                    tree,
                    "governed write-open refused: the tree's share of the version store is used up"
                );
                return Ok(OpenAnswer::Deny);
            }
            versions::Admit::Full => {
                self.store_full.store(true, Ordering::Release);
                tracing::warn!(
                    pid = open.pid,
                    tree,
                    "governed write-open refused: the version store is full"
                );
                return Ok(OpenAnswer::Deny);
            }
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
        if tree.is_none()
            && let Some(s) = &self.successors
        {
            s.on_change(&c);
        }
        // A name created or moved in, or the user directories file rewritten
        // in place (by a program that is not governed).
        if tree.is_none()
            && (matches!(c.kind, ChangeKind::Create | ChangeKind::MovedTo)
                || (matches!(c.kind, ChangeKind::CloseWrite)
                    && c.name.as_deref().is_some_and(|n| n == OsStr::new("user-dirs.dirs"))))
            && let Some(d) = self.docs.get()
            && let Some(path) = entry_path(&c)
        {
            d.changed(path, c.is_dir);
        }
        match c.kind {
            ChangeKind::Attrib => {
                if tree.is_some()
                    && !c.is_dir
                    && let Some(obj) = c.obj
                {
                    pend.attrib.insert(c.pid, (obj, Instant::now()));
                }
            }
            ChangeKind::Create => {
                if let Some(t) = tree
                    && let Some(path) = entry_path(&c)
                    && self.governed_into(t, &c, &path, true)
                {
                    return;
                }
                if !c.is_dir {
                    self.created(tree, &c);
                }
            }
            ChangeKind::Delete => {
                if let Some(tree) = tree
                    && !c.is_dir
                {
                    let obj = c.obj.clone().or_else(|| pend.take_attrib(c.pid));
                    self.deleted(tree, &c, obj.as_ref());
                }
            }
            ChangeKind::MovedFrom => {
                if !c.is_dir {
                    pend.moved.insert(c.pid, (c, Instant::now()));
                }
            }
            ChangeKind::MovedTo => {
                if let Some(t) = tree
                    && let Some(path) = entry_path(&c)
                    && self.governed_into(t, &c, &path, false)
                {
                    pend.take_moved(c.pid);
                    return;
                }
                if !c.is_dir {
                    let from = pend.take_moved(c.pid);
                    self.moved(tree, from.as_ref(), &c);
                }
            }
            ChangeKind::CloseWrite => {
                if let Some(tree) = tree {
                    self.closed_after_write(tree, &c);
                } else if !c.is_dir {
                    self.trusted_closed(&c);
                }
            }
        }
    }

    fn created(&self, tree: Option<u64>, c: &FsChange) {
        let Some(path) = entry_path(c) else { return };
        if tree.is_some()
            && self.enforce_sets
            && let Some((_, md)) = c
                .obj
                .as_ref()
                .and_then(open_regular)
                .or_else(|| open_path_regular(&path))
        {
            self.governed_created(&path, &md);
        }
        if tree.is_none() && self.protects(&path) {
            if let Some((_, md)) = c
                .obj
                .as_ref()
                .and_then(open_regular)
                .or_else(|| open_path_regular(&path))
            {
                self.trusted_created(&path, &md);
            }
            // Do not hardlink a freshly-created protected file before
            // `trusted_closed` runs: `linkat()` bumps `ctime` and breaks
            // `network_derived` lookup for R2-5 reversion. Clean files are
            // mirrored in `trusted_closed` after the check passes.
            return;
        }
        if !versions::in_scope(&path, &self.homes.read()) {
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
        } else if !self.is_trusted_object(&file) && !self.in_home_app_location(&path) {
            mirror(&store, &file, &md);
        }
    }

    fn deleted(&self, tree: u64, c: &FsChange, obj: Option<&Handle>) {
        let Some(path) = entry_path(c) else { return };
        if !versions::in_scope(&path, &self.homes.read()) {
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
        let to_scope = versions::in_scope(&to_path, &self.homes.read());
        let from_scope = from_path
            .as_deref()
            .is_some_and(|p| versions::in_scope(p, &self.homes.read()));
        let Some(tree) = tree else {
            if self.protects(&to_path) && self.network_derived(&file) {
                match self.undo_into(to, &to_path) {
                    Ok(_) => {
                        tracing::warn!(
                            pid = to.pid,
                            path = %to_path.display(),
                            "a network-derived file moved into a protected location was reverted"
                        );
                        tell(to.pid, Notice::new(notices::Kind::Reverted, 0).path(&to_path));
                    }
                    Err(e) => tracing::error!(
                        pid = to.pid,
                        path = %to_path.display(),
                        "a network-derived file moved into a protected location was not reverted: {e:#}"
                    ),
                }
            } else if self.protects(&to_path) {
                self.keep_protected(&to_path, &file, &md);
            } else if to_scope
                && !self.is_trusted_object(&file)
                && !self.in_home_app_location(&to_path)
                && let Some(store) = self.store_for(md.dev(), &to_path)
            {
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
            Ok(done) => {
                tracing::warn!(
                    tree,
                    restored = done.restored.len(),
                    removed = done.removed.len(),
                    failed = done.failed.len(),
                    "rule M: the tree's changes were restored"
                );
                let n = u64::try_from(done.restored.len() + done.removed.len()).unwrap_or(u64::MAX);
                if n > 0 {
                    let notice = Notice::new(notices::Kind::Restored, tree).count(n);
                    let notice = match stop_program(r) {
                        Some(p) => notice.program(&p),
                        None => notice,
                    };
                    for uid in stop_uids(r) {
                        notices::post(uid, &notice);
                    }
                }
            }
            Err(e) => tracing::error!(tree, "rule M: restore failed: {e:#}"),
        }
        let mut seen = HashSet::new();
        // Each member's executable and, for an interpreter, the script it ran.
        let files = r.members.iter().flat_map(|m| {
            [m.exe.as_ref(), m.script.as_ref()]
                .into_iter()
                .flatten()
                .map(move |f| (m, f))
        });
        for (m, file) in files {
            let Ok(path) = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())) else {
                continue;
            };
            let Ok(md) = std::fs::metadata(format!("/proc/self/fd/{}", file.as_raw_fd())) else {
                continue;
            };
            // Only programs among the user's files: an interpreter or a
            // system program the tree ran is left alone.
            if !md.is_file() || !versions::in_scope(&path, &self.homes.read()) || !seen.insert((md.dev(), md.ino())) {
                continue;
            }
            follow.tree_stopped(&path, "B0.RuleM.MassDestruction", m.member.tgid, tree, true);
            // Drop Sylvode SD's own version-store mirror link before quarantine so
            // it does not refuse our mirror as `hard_linked`; genuine external
            // hard links keep nlink > 1 and remain refused.
            if let Some(store) = self.store_for(md.dev(), &path) {
                let _ = store.drop_mirror(md.dev(), md.ino());
            }
            let stamp_md = std::fs::metadata(format!("/proc/self/fd/{}", file.as_raw_fd())).unwrap_or(md);
            follow.quarantine(
                &path,
                "B0.RuleM.MassDestruction",
                Some(&crate::commands::rule_k::ScanEvidence {
                    stamp: prx_sd_safefs::stamp::FileStamp::of(&stamp_md),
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
        if self.enforce_sets && (md.file_type().is_block_device() || md.file_type().is_char_device()) {
            // A guarded disk or raw device: its own inode mark must never be
            // ignored.
            return match self.maps.lookup_pid(open.pid) {
                Ok(Some(p)) if p.governed() && p.tree_id != 0 => {
                    self.note_pid(open.pid, p.tree_id);
                    None
                }
                _ => Some(OpenAnswer::Allow),
            };
        }
        if !md.is_file() {
            return Some(OpenAnswer::AllowIgnore);
        }
        if self.successors.as_ref().is_some_and(|s| s.waiting(&md)) {
            // New code of a self-updating application: learned first.
            return None;
        }
        let Some(path) = fd_path(&open.file) else {
            return Some(OpenAnswer::Allow);
        };
        // An inode may be ignored (for every opener, until it is modified)
        // only when neither versioning nor a set covers it.
        let watched = versions::in_scope(&path, &self.homes.read()) || self.set_bits(&md, Some(&path)) != 0;
        match self.maps.lookup_pid(open.pid) {
            Ok(Some(p)) if p.governed() && p.tree_id != 0 => {
                self.note_pid(open.pid, p.tree_id);
                if watched { None } else { Some(OpenAnswer::AllowIgnore) }
            }
            _ if watched && self.snapshot_wanted(&md, &path) => None,
            _ if watched => Some(OpenAnswer::Allow),
            _ => Some(OpenAnswer::AllowIgnore),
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
                tracing::warn!(pid = open.pid, "governed open refused: it could not be answered: {e:#}");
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

/// Removes the empty file `obj` at `path` (a creation group B refused),
/// relative to a walked parent and only when it is still that object.
fn remove_if_empty(path: &Path, obj: (u64, u64)) {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return;
    };
    let Ok(dir) = open_dir(parent) else {
        return;
    };
    let Ok(f) = fsat::open_file_nofollow(&dir, name) else {
        return;
    };
    let same = f
        .metadata()
        .is_ok_and(|m| m.is_file() && (m.dev(), m.ino()) == obj && m.size() == 0);
    if same {
        match fsat::unlink_if_same(&dir, name, &f) {
            Ok(true) => tracing::info!(path = %path.display(), "refused creation removed"),
            Ok(false) => {}
            Err(e) => tracing::warn!(path = %path.display(), "refused creation not removed: {e}"),
        }
    }
}

/// Puts `content` back into the object `file` holds (opened again for
/// writing through its descriptor, so the same object whatever its name).
/// The truncating open by sd also clears the kernel's network-derived mark.
fn rewrite(file: &File, content: &[u8]) -> Result<()> {
    use std::io::Write as _;
    let mut w = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .context("open for writing")?;
    w.write_all(content).context("write")?;
    w.sync_data().context("sync")?;
    Ok(())
}

/// The existing directory at `path`, walked with descriptors.
fn open_dir(path: &Path) -> Result<fsat::Dir> {
    let w = fsat::walk(path, fsat::effective_uid()).map_err(|e| anyhow::anyhow!("walk {}: {e:?}", path.display()))?;
    anyhow::ensure!(w.missing.is_empty(), "{} does not exist", path.display());
    Ok(w.deepest)
}

/// The effective uid of `pid` (`/proc/<pid>/status`).
/// Posts `n` for the user of `pid`, naming its program.
fn tell(pid: u32, n: Notice) {
    let Some(uid) = effective_uid_of(pid) else { return };
    let n = match std::fs::read_link(format!("/proc/{pid}/exe")) {
        Ok(p) => n.program(&p),
        Err(_) => n,
    };
    notices::post(uid, &n);
}

/// The users of a stopped tree's members.
pub(super) fn stop_uids(r: &StopReport<OwnedFd>) -> Vec<u32> {
    let mut uids: Vec<u32> = r.members.iter().map(|m| m.member.uid).collect();
    uids.sort_unstable();
    uids.dedup();
    uids
}

/// The program of a stopped tree: the first member's script when it ran
/// one (a script the user can recognise, not its interpreter), else its
/// executable.
pub(super) fn stop_program(r: &StopReport<OwnedFd>) -> Option<PathBuf> {
    r.members
        .iter()
        .filter_map(|m| m.script.as_ref().or(m.exe.as_ref()))
        .find_map(|e| std::fs::read_link(format!("/proc/self/fd/{}", e.as_raw_fd())).ok())
}

fn effective_uid_of(pid: u32) -> Option<u32> {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let line = s.lines().find(|l| l.starts_with("Uid:"))?;
    line.split_whitespace().nth(2)?.parse().ok()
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
            if !e.file_type().is_file() || !versions::in_scope(e.path(), &st.homes.read()) {
                continue;
            }
            let Ok(file) = groupb::open_nofollow_for_read(e.path()) else {
                continue;
            };
            let Ok(md) = file.metadata() else { continue };
            if !md.is_file() {
                continue;
            }
            if let Some(d) = st.docs.get()
                && d.is_document(e.path())
            {
                d.mark_file(&file);
            }
            if !st.is_trusted_object(&file)
                && !st.in_home_app_location(e.path())
                && let Some(store) = st.store_for(md.dev(), e.path())
            {
                let facts = Facts::of(&md, 0);
                if matches!(store.mirror(&file, &facts), Ok(true)) {
                    n += 1;
                }
            }
        }
    }
    n
}

impl State {
    /// Adds the people's data folders outside the homes that are not in the
    /// scope yet (at the start, and when a Documents folder is moved to
    /// another disk later) and returns them. On the mirror thread only.
    fn find_data_roots(&self) -> Vec<PathBuf> {
        let found = super::docmarks::data_roots(&self.people);
        let mut homes = self.homes.write();
        let new: Vec<PathBuf> = found
            .into_iter()
            .filter(|r| !homes.iter().any(|h| r.starts_with(h)))
            .collect();
        for r in &new {
            tracing::info!(
                folders = homes.len() + 1,
                "a data folder outside the homes is versioned too"
            );
            homes.push(r.clone());
        }
        new
    }
}

/// How often the data folders outside the homes are looked for again.
const DATA_ROOTS_EVERY: Duration = Duration::from_secs(30);

fn maintain_loop(st: &State, roots: &[PathBuf]) {
    let protect = |st: &State| {
        if st.protect_dirty.swap(false, Ordering::AcqRel) {
            let n = st.mirror_protected();
            tracing::info!(files = n, "protected locations mirrored");
        }
    };
    protect(st);
    if let Some(d) = st.docs.get() {
        d.load();
    }
    let mut roots = roots.to_vec();
    roots.extend(st.find_data_roots());
    let n = mirror_walk(st, &roots);
    tracing::info!(files = n, "versioning: files present at start mirrored");
    if let Some(d) = st.docs.get() {
        tracing::info!(documents = d.marked(), "documents present at start marked");
    }
    let mut last = Instant::now();
    let mut last_roots = Instant::now();
    while st.running.load(Ordering::Acquire) {
        std::thread::sleep(Duration::from_millis(500));
        protect(st);
        if last_roots.elapsed() >= DATA_ROOTS_EVERY {
            last_roots = Instant::now();
            let added = st.find_data_roots();
            if !added.is_empty() {
                let n = mirror_walk(st, &added);
                tracing::info!(files = n, "versioning: files of a new data folder mirrored");
            }
        }
        if last.elapsed() < MAINTAIN_EVERY {
            continue;
        }
        last = Instant::now();
        let mut full = false;
        for s in st.stores() {
            match s.expire(versions::RETENTION) {
                Ok(t) if t.is_empty() => {}
                Ok(t) => {
                    tracing::info!(mount = %s.mount.display(), trees = t.len(), "versioning: expired restore points removed");
                }
                Err(e) => tracing::warn!(mount = %s.mount.display(), "version store expiry: {e:#}"),
            }
            match s.prune_mirror(MIRROR_KEEP) {
                Ok(0) => {}
                Ok(k) => tracing::info!(mount = %s.mount.display(), removed = k, "versioning: mirror pruned"),
                Err(e) => tracing::warn!(mount = %s.mount.display(), "mirror prune: {e:#}"),
            }
            if let Err(e) = s.measure() {
                tracing::warn!(mount = %s.mount.display(), "version store usage: {e:#}");
            }
            let u = s.usage();
            full |= s.cap().is_some_and(|cap| u.total() >= cap)
                || s.free_percent().is_some_and(|p| p < versions::FREE_MIN_PERCENT);
            tracing::info!(
                mount = %s.mount.display(),
                bytes = u.total(),
                trees = u.by_tree.len(),
                cap = s.cap().unwrap_or(0),
                "version store usage"
            );
        }
        if st.store_full.swap(full, Ordering::AcqRel) != full {
            if full {
                tracing::warn!("a version store is full: governed writes to existing files there are refused");
            } else {
                tracing::info!("the version stores have room again");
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
    /// Inodes marked one by one (disk nodes, kernel-control files), by path
    /// and inode: a node made again is marked again.
    disks: HashSet<(PathBuf, u64)>,
    last_volumes: Option<Instant>,
    failed: bool,
    /// The set plan the sets view was built from (tier 2).
    set_plan: Option<Arc<KernelPlan>>,
}

impl VersioningComponent {
    fn mark_new_volumes(&mut self) {
        let Some(st) = &self.state else { return };
        let mounts = versions::mount_points();
        st.mounts.lock().clone_from(&mounts);
        let versioned = marked_mounts(&st.homes.read(), &mounts);
        let sets = self.set_plan.as_deref().map_or_default(|p| set_mounts(p, &mounts));
        for m in versioned.iter().chain(&sets) {
            if self.marked.contains(m) {
                continue;
            }
            let perm = self.perm.as_ref().map(|p| p.mark_filesystem(m));
            let notify = self.notify.as_ref().map(|n| n.mark_filesystem(m));
            match (perm, notify, versioned.contains(m)) {
                (Some(Ok(())), Some(Ok(())), true) => tracing::info!(mount = %m.display(), "versioning on"),
                (Some(Ok(())), Some(Ok(())), false) => {
                    tracing::info!(mount = %m.display(), "object sets answered on this filesystem");
                }
                (p, n, _) => tracing::warn!(mount = %m.display(), ?p, ?n, "group B not on this filesystem"),
            }
            self.marked.push(m.clone());
        }
        if st.enforce_sets {
            self.guard_disks();
            self.guard_kernel_control();
        }
    }

    /// Tier 2: inode marks on the `kernel-control` files of procfs, sysfs
    /// and securityfs (no filesystem mark covers them), and child marks on
    /// its subtrees; a governed write-open there is then refused (A5) by the
    /// set decision, instead of only being restored by the drift check.
    fn guard_kernel_control(&mut self) {
        let Some(perm) = &self.perm else { return };
        let (paths, _) = prx_sd_realtime::selfprot::set_paths(&prx_sd_realtime::selfprot::KERNEL_CONTROL_FLOOR);
        let mut marked = 0usize;
        for sp in paths {
            let (p, children) = match sp {
                prx_sd_realtime::selfprot::SetPath::Exact(p) => (p, false),
                prx_sd_realtime::selfprot::SetPath::Subtree(p) => (p, true),
            };
            let Ok(md) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if (children && !md.is_dir()) || self.disks.contains(&(p.clone(), md.ino())) {
                continue;
            }
            let r = if children {
                perm.mark_children(&p)
            } else {
                perm.mark_inode(&p)
            };
            match r {
                Ok(()) => marked += 1,
                Err(e) => tracing::debug!(path = %p.display(), "kernel-control file not marked: {e:#}"),
            }
            self.disks.insert((p, md.ino()));
        }
        if marked > 0 {
            tracing::info!(marked, "kernel-control files answered through group B");
        }
    }

    /// Tier 2: an inode mark on each fixed disk and partition node.
    fn guard_disks(&mut self) {
        self.guard_devices(setview::raw_disks(Path::new("/sys/block"), Path::new("/dev")));
    }

    /// Inode marks on device nodes (disks, partitions, raw devices), each
    /// once.
    fn guard_devices(&mut self, nodes: Vec<PathBuf>) {
        let Some(perm) = &self.perm else { return };
        for p in nodes {
            let Ok(md) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            let device = md.file_type().is_block_device() || md.file_type().is_char_device();
            if !device || self.disks.contains(&(p.clone(), md.ino())) {
                continue;
            }
            match perm.mark_inode(&p) {
                Ok(()) => tracing::info!(device = %p.display(), "disk guarded against governed opens"),
                Err(e) => tracing::warn!(device = %p.display(), "disk not guarded: {e:#}"),
            }
            self.disks.insert((p, md.ino()));
        }
    }

    /// Tier 2: takes up a new set plan (the sets component publishes one at
    /// every load).
    fn take_set_plan(&mut self, ctx: &B0Context) {
        let Some(st) = &self.state else { return };
        if !st.enforce_sets {
            return;
        }
        let Some(plan) = &ctx.set_plan else { return };
        if self.set_plan.as_ref().is_some_and(|p| Arc::ptr_eq(p, plan)) {
            return;
        }
        let view = SetsView::build(plan, crate::commands::trust::effective_sets());
        tracing::info!(
            objects = view.objects(),
            dirs = view.dirs(),
            "tier 2: object sets answered through group B"
        );
        *st.sets.write() = Some(Arc::new(view));
        st.protect_dirty.store(true, Ordering::Release);
        self.set_plan = Some(Arc::clone(plan));
        let raw: Vec<PathBuf> = plan
            .members
            .iter()
            .filter(|(_, bits)| *bits & SetMask::RAW_DEVICE != 0)
            .map(|(p, _)| p.clone())
            .collect();
        self.guard_devices(raw);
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
        let maps = ctx.runtime.maps().clone();
        let (successors, bell) = Successors::new(
            Arc::clone(&ctx.store),
            Arc::clone(&ctx.table),
            maps.clone(),
            Arc::new(KernelWriteGen(maps)),
            ctx.grammar.clone(),
            &homes,
            Arc::clone(&ctx.shared),
        );
        // The data folders outside the homes are found on the mirror thread
        // (find_data_roots): resolving them reads paths the user controls.
        let roots = homes.clone();
        let state = Arc::new(State {
            maps: ctx.runtime.maps().clone(),
            homes: parking_lot::RwLock::new(roots),
            people: homes,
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
            enforce_sets: model::wire_tier(ctx.decision) == B0Tier::T2,
            sets: parking_lot::RwLock::new(None),
            creates: Mutex::new(HashMap::new()),
            refusals: Mutex::new(HashMap::new()),
            protected: Mutex::new(HashMap::new()),
            protect_dirty: AtomicBool::new(false),
            store_full: AtomicBool::new(false),
            snapshots: Mutex::new(Snapshots::new(32 << 20)),
            fresh: Mutex::new(HashMap::new()),
            gov_held: Mutex::new(HashMap::new()),
            held_checks: Mutex::new(Vec::new()),
            successors: Some(Arc::clone(&successors)),
            docs: OnceLock::new(),
        });
        let perm = PermGroup::start(Arc::new(Policy(Arc::clone(&state))), COPY_WORKERS)?;
        let (notify, changes) = NotifyGroup::start()?;
        self.perm = Some(perm);
        self.notify = Some(notify);
        self.state = Some(Arc::clone(&state));
        self.take_set_plan(ctx);

        let s = Arc::clone(&state);
        self.threads.push(
            std::thread::Builder::new()
                .name("b0-selfupdate".into())
                .spawn(move || successors.run(&bell, &s.running))
                .context("spawn the self-update thread")?,
        );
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

    fn ready(&mut self, ctx: &mut B0Context) -> Result<()> {
        self.mark_new_volumes();
        self.last_volumes = Some(Instant::now());
        if let Some(st) = &self.state
            && let Some(net) = &ctx.net
        {
            let (docs, rx) = DocMarks::new(net.maps().clone(), Arc::clone(&ctx.table), &st.people);
            if st.docs.set(Arc::clone(&docs)).is_ok() {
                let s = Arc::clone(st);
                self.threads.push(
                    std::thread::Builder::new()
                        .name("b0-docs".into())
                        .spawn(move || docs.run(&rx, &s.running))
                        .context("spawn the document thread")?,
                );
            }
        }
        if let Some(st) = &self.state {
            let s = Arc::clone(st);
            let roots = self.marked.clone();
            let roots: Vec<PathBuf> = s
                .homes
                .read()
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

    fn on_taint_event(&mut self, _ctx: &mut B0Context, event: &TaintEvent) {
        if event.kind == EventKind::GovWritten
            && let Some(st) = &self.state
        {
            st.held_write(event);
        }
    }

    fn tick(&mut self, ctx: &mut B0Context) {
        if let Some(st) = &self.state {
            st.held_checks_due();
        }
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
        let had = self.set_plan.clone();
        self.take_set_plan(ctx);
        let new_plan = !matches!((&had, &self.set_plan), (Some(a), Some(b)) if Arc::ptr_eq(a, b));
        if new_plan || self.last_volumes.is_some_and(|t| t.elapsed() >= VOLUMES_EVERY) {
            self.last_volumes = Some(Instant::now());
            self.mark_new_volumes();
        }
    }

    fn report(&self) -> ComponentReport {
        if self.failed || self.perm.is_none() || self.notify.is_none() {
            return ComponentReport::default();
        }
        let mut enforcing = vec![CoreRule::V1];
        let mut degraded = 0;
        if self.state.as_ref().is_some_and(|s| s.stop.is_some()) {
            enforcing.push(CoreRule::M);
        }
        if self
            .state
            .as_ref()
            .is_some_and(|s| s.enforce_sets && s.sets.read().is_some())
        {
            // Tier 2 refuses the opens; a rename, link or symlink into a
            // persistence location is not refused (D-A3r).
            enforcing.extend([CoreRule::A1, CoreRule::A3, CoreRule::A6]);
            degraded |= DegradedRow::A3RenameInto.mask();
        }
        if self
            .state
            .as_ref()
            .is_some_and(|s| s.store_full.load(Ordering::Acquire))
        {
            degraded |= DegradedRow::VersionStoreFull.mask();
        }
        ComponentReport {
            enforcing,
            degraded,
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
