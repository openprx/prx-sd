//! Self-updating applications in the homes, the service side
//! ([`prx_sd_trust::selfupdate`]).
//!
//! The versioning component's notification reader hands over every
//! creation, close after writing, move and attribute change in a home by a
//! process that is not governed. Those of a writer whose executable lies in
//! an application folder, is trusted and may update it, and that land
//! inside that folder, wait here; a worker thread learns them and loads
//! them into the kernel. An open of an object that still waits is answered
//! only after it was learned (the permission group), so the application
//! that starts right after its update maps trusted code.

use std::collections::HashMap;
use std::fs::File;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use parking_lot::Mutex;
use prx_sd_realtime::ebpf::TaintMaps;
use prx_sd_realtime::groupb::{self, ChangeKind, FsChange, Handle};
use prx_sd_realtime::taint::TRUST_ANY_UID;
use prx_sd_trust::bounded::Sha256;
use prx_sd_trust::index::{ActiveAllowlist, TrustIndex};
use prx_sd_trust::interp::GrammarTable;
use prx_sd_trust::objsets::ObjectSets;
use prx_sd_trust::selfupdate::{self, Folder, Learn};
use prx_sd_trust::{FsTable, IdentityKey, TrustClass, TrustStore};

use super::events::kernel_form;
use super::notices::{self, Notice};
use super::sync::kernel_class;

/// How long a process's executable is remembered for its events.
const WRITER_TTL: Duration = Duration::from_secs(2);
/// Most processes remembered.
const WRITERS_MAX: usize = 1024;
/// Most objects waiting; later ones stay untrusted.
const PENDING_MAX: usize = 65_536;
/// How often a learned folder is logged.
const LOG_EVERY: Duration = Duration::from_secs(60);

/// A process that may update its application folder.
struct Writer {
    root: PathBuf,
    home: PathBuf,
    owner: u32,
    /// The digest of its executable, from its record.
    updater: Option<Sha256>,
}

/// Where a waiting object is.
enum Target {
    Object(Handle),
    Path(PathBuf),
}

struct Job {
    writer: Arc<Writer>,
    target: Target,
}

/// Processes by pid: the writer, or `None` when it may update no folder,
/// and when that was found.
type Writers = HashMap<u32, (Option<Arc<Writer>>, Instant)>;

pub(super) struct Successors {
    store: Arc<TrustStore>,
    table: Arc<FsTable>,
    maps: TaintMaps,
    write_gen: Arc<dyn prx_sd_trust::writegen::WriteGenSource + Send + Sync>,
    sets: ObjectSets,
    grammar: Option<Arc<GrammarTable>>,
    /// Homes and their owners.
    homes: Vec<(PathBuf, u32)>,
    writers: Mutex<Writers>,
    pending: Mutex<HashMap<(u64, u64), Job>>,
    bell: SyncSender<()>,
    /// Learned files per folder since its last log line.
    learned: Mutex<HashMap<PathBuf, (u64, Instant)>>,
    /// The monitor's engine: an update it flags or cannot finish is not
    /// learned.
    scanner: Arc<super::Shared>,
}

impl Successors {
    /// The successors of the applications in `homes`, and the receiver its
    /// worker ([`Self::run`]) waits on.
    pub(super) fn new(
        store: Arc<TrustStore>,
        table: Arc<FsTable>,
        maps: TaintMaps,
        write_gen: Arc<dyn prx_sd_trust::writegen::WriteGenSource + Send + Sync>,
        grammar: Option<Arc<GrammarTable>>,
        homes: &[PathBuf],
        scanner: Arc<super::Shared>,
    ) -> (Arc<Self>, Receiver<()>) {
        let (bell, rx) = mpsc::sync_channel(1);
        let homes = homes
            .iter()
            .filter_map(|h| std::fs::symlink_metadata(h).ok().map(|m| (h.clone(), m.uid())))
            .collect();
        let s = Self {
            store,
            table,
            maps,
            write_gen,
            sets: crate::commands::trust::effective_sets(),
            grammar,
            homes,
            writers: Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            bell,
            learned: Mutex::new(HashMap::new()),
            scanner,
        };
        (Arc::new(s), rx)
    }

    /// On the notification reader: a change by a process that is not
    /// governed. It opens nothing unless the writer may update a folder.
    pub(super) fn on_change(&self, c: &FsChange) {
        if c.is_dir || matches!(c.kind, ChangeKind::Delete | ChangeKind::MovedFrom) {
            return;
        }
        let Some(writer) = self.writer(c.pid) else {
            return;
        };
        let target = match c.kind {
            ChangeKind::CloseWrite | ChangeKind::Attrib => match &c.obj {
                Some(h) => Target::Object(h.clone()),
                None => return,
            },
            ChangeKind::Create | ChangeKind::MovedTo => match entry_path(c) {
                Some(p) => Target::Path(p),
                None => return,
            },
            ChangeKind::Delete | ChangeKind::MovedFrom => return,
        };
        if let Target::Path(p) = &target
            && !inside(p, &writer.root)
        {
            return;
        }
        let Some(file) = open_target(&target) else {
            return;
        };
        let Ok(md) = file.metadata() else { return };
        if !md.is_file() || fd_path(&file).is_none_or(|p| !inside(&p, &writer.root)) {
            return;
        }
        {
            let mut pending = self.pending.lock();
            let key = (md.dev(), md.ino());
            if pending.len() >= PENDING_MAX && !pending.contains_key(&key) {
                tracing::debug!("self-update: too many files waiting; one stays untrusted");
                return;
            }
            pending.insert(key, Job { writer, target });
        }
        let _ = self.bell.try_send(());
    }

    /// Whether the object waits (the permission reader: no I/O).
    pub(super) fn waiting(&self, md: &std::fs::Metadata) -> bool {
        self.pending.lock().contains_key(&(md.dev(), md.ino()))
    }

    /// On a permission worker, before an open of `md`'s object is
    /// answered: learns it first when it waits.
    pub(super) fn before_open(&self, md: &std::fs::Metadata) {
        let job = self.pending.lock().remove(&(md.dev(), md.ino()));
        if let Some(job) = job {
            self.process(&job);
        }
    }

    /// The worker: learns waiting objects until `running` turns false.
    pub(super) fn run(&self, bell: &Receiver<()>, running: &AtomicBool) {
        while running.load(Ordering::Acquire) {
            match bell.recv_timeout(Duration::from_millis(500)) {
                Ok(()) | Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
            }
            loop {
                let job = self.take_any();
                let Some(job) = job else { break };
                self.process(&job);
                if !running.load(Ordering::Acquire) {
                    return;
                }
            }
        }
    }

    /// Any waiting job, taken out.
    fn take_any(&self) -> Option<Job> {
        let mut pending = self.pending.lock();
        let key = pending.keys().next().copied()?;
        pending.remove(&key)
    }

    /// The writer behind `pid`, when it may update a folder.
    fn writer(&self, pid: u32) -> Option<Arc<Writer>> {
        let mut writers = self.writers.lock();
        if let Some((w, at)) = writers.get(&pid)
            && at.elapsed() < WRITER_TTL
        {
            return w.clone();
        }
        if writers.len() >= WRITERS_MAX {
            writers.retain(|_, (_, at)| at.elapsed() < WRITER_TTL);
            if writers.len() >= WRITERS_MAX {
                writers.clear();
            }
        }
        let w = self.new_writer(pid).map(Arc::new);
        writers.insert(pid, (w.clone(), Instant::now()));
        w
    }

    fn new_writer(&self, pid: u32) -> Option<Writer> {
        let link = format!("/proc/{pid}/exe");
        let exe = std::fs::read_link(&link).ok()?;
        let exe = PathBuf::from(exe.to_string_lossy().trim_end_matches(" (deleted)"));
        let (home, owner, root) = self
            .homes
            .iter()
            .find_map(|(h, o)| selfupdate::app_root(&exe, h).map(|r| (h.clone(), *o, r)))?;
        // Its executable as it runs (also when replaced since), trusted for
        // the home's owner and allowed to update a folder.
        let file = File::open(&link).ok()?;
        let id = self.table.identity(&file).ok()?;
        let class = TrustIndex::new(&self.store, ActiveAllowlist::default())
            .classify(&id, owner)
            .ok()?;
        if !class.class.is_trusted() {
            return None;
        }
        let record_bits = class.provenance.as_ref().map_or(0, |p| p.bits);
        if !selfupdate::writer_eligible(record_bits | self.sets.identity_bits(&exe, &[])) {
            return None;
        }
        Some(Writer {
            root,
            home,
            owner,
            updater: class.provenance.and_then(|p| p.sha256),
        })
    }

    fn process(&self, job: &Job) {
        let Some(file) = open_target(&job.target).and_then(|f| {
            let fd = std::os::fd::OwnedFd::from(f);
            groupb::reopen_for_read(&fd).ok()
        }) else {
            return;
        };
        let Some(path) = fd_path(&file) else { return };
        let w = &job.writer;
        let folder = Folder {
            home: &w.home,
            root: &w.root,
            owner: w.owner,
            updater: w.updater,
        };
        let scan = |f: &File, p: &Path| self.scanner.scan_file(f, p);
        match selfupdate::learn(
            &self.store,
            &self.table,
            &self.sets,
            &*self.write_gen,
            &file,
            &path,
            &folder,
            &scan,
        ) {
            Ok(Learn::Learned(id, bits)) => {
                let word = self
                    .grammar
                    .as_ref()
                    .map_or_else(|| u32::from(bits), |g| g.kernel_word(&path, bits));
                if let Err(e) = self.load(&file, id, word) {
                    tracing::debug!(path = %path.display(), "self-update learned; the kernel loads it at the next resync: {e:#}");
                }
                self.note(&w.root, &path);
            }
            Ok(Learn::Detected) => {
                tracing::warn!(
                    path = %path.display(),
                    folder = %w.root.display(),
                    "an application's update was flagged by the scanner; it stays untrusted"
                );
                let n = Notice::new(notices::Kind::Refused, 0)
                    .rule("UPDATE")
                    .program(&w.root)
                    .path(&path);
                notices::post(w.owner, &n);
            }
            Ok(Learn::No) => {}
            Err(e) => tracing::debug!(path = %path.display(), "self-update not learned: {e:#}"),
        }
    }

    /// Loads a learned identity into the kernel as the resync would.
    fn load(&self, file: &File, id: IdentityKey, word: u32) -> Result<()> {
        let snap = self.maps.write_snapshot(file)?;
        let same =
            self.table.stored_key(kernel_form(snap.key)) == Some(id.obj) && snap.identity_matches(id.ctime_ns, id.size);
        if !same {
            let _ = self.maps.release_reservation(&snap);
            anyhow::bail!("changed since it was learned");
        }
        if let Err(e) = self
            .maps
            .trust_file(file, &snap, kernel_class(TrustClass::Learned), word, TRUST_ANY_UID)
        {
            let _ = self.maps.release_reservation(&snap);
            return Err(e);
        }
        self.store
            .set_write_generations(vec![(id, snap.wgen)])
            .context("record the write generation")?;
        Ok(())
    }

    fn note(&self, root: &Path, path: &Path) {
        tracing::debug!(path = %path.display(), "self-update: new code of the application learned");
        let due = count_learned(&mut self.learned.lock(), root);
        if let Some(files) = due {
            tracing::info!(
                folder = %root.display(),
                files,
                "an application updated itself; its new code is trusted"
            );
        }
    }
}

/// Counts one learned file of `root`; the count when its log line is due.
fn count_learned(learned: &mut HashMap<PathBuf, (u64, Instant)>, root: &Path) -> Option<u64> {
    if learned.len() >= WRITERS_MAX {
        learned.clear();
    }
    let e = learned
        .entry(root.to_path_buf())
        .or_insert_with(|| (0, Instant::now().checked_sub(LOG_EVERY).unwrap_or_else(Instant::now)));
    e.0 += 1;
    if e.1.elapsed() < LOG_EVERY {
        return None;
    }
    let files = e.0;
    *e = (0, Instant::now());
    Some(files)
}

/// Whether `path` lies strictly inside `root`.
fn inside(path: &Path, root: &Path) -> bool {
    path != root && path.starts_with(root)
}

fn open_target(t: &Target) -> Option<File> {
    match t {
        Target::Object(h) => h.open().ok().map(File::from),
        Target::Path(p) => groupb::open_nofollow_for_read(p).ok(),
    }
}

/// The path of an open file; `None` once it has no name.
fn fd_path(file: &File) -> Option<PathBuf> {
    let p = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok()?;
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
