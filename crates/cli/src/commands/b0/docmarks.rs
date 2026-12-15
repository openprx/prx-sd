//! Documents marked for P1 (design 4.3): the kernel refuses a governed tree
//! that read a document and then sends, but it knows documents only by
//! object (`doc_inode`). This fills that map from the path rules of
//! [`prx_sd_trust::documents`]: every document present at the start (the
//! versioning walk of the homes), and every file a program that is not
//! governed creates or moves into a document location afterwards (a folder
//! moved in is walked). Marks only add (M4); the map is pinned, so marks
//! survive a restart of the service.
//!
//! What a governed tree writes after a document read is marked by the
//! kernel itself (`DOC_DERIVED`, 4.5); what a governed tree writes before
//! is its own file and is not marked.
//!
//! A user directory that is a link (a Documents folder on a second disk) is
//! a document location at its target too; [`data_roots`] gives those
//! targets to versioning, so they are versioned like the homes.
//!
//! Nothing here reads a person's files on the service's main thread: a
//! path the user controls can lead into a FUSE file system whose server
//! never answers, which would hold the service. The directories are loaded
//! on the document or mirror thread ([`DocMarks::load`]), and [`data_roots`]
//! runs on the mirror thread.
//!
//! A home's `~/.config/user-dirs.dirs` that a program that is not governed
//! writes anew (created, moved into place or rewritten, as
//! `xdg-user-dirs-update` and file managers do) is read again: the directories it names are added
//! to the home's (paths only add, M4) and walked, so a Documents folder
//! moved elsewhere stays protected. A governed rewrite is never read.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use prx_sd_realtime::ebpf::NetMaps;
use prx_sd_realtime::groupb;
use prx_sd_realtime::net::abi::DOC_DOC;
use prx_sd_realtime::taint;
use prx_sd_trust::FsTable;
use prx_sd_trust::decide::DocClass;
use prx_sd_trust::documents::{UserDirs, classify};

/// Paths queued for the marking thread; more are dropped (counted).
const QUEUE: usize = 16_384;
/// Files of one folder moved into a document location that are walked.
const FOLDER_FILES_MAX: usize = 100_000;

/// Largest `user-dirs.dirs` read.
const USER_DIRS_MAX: u64 = 64 << 10;
/// The file of the XDG user directories, below a home.
const USER_DIRS_FILE: &str = ".config/user-dirs.dirs";
/// Directory sets kept per home (the start one and later changes).
const USER_DIRS_SETS_MAX: usize = 16;

/// The text of a home's `~/.config/user-dirs.dirs`: a regular file, not
/// followed through a link (the user owns it: a FIFO or a link to another
/// file must not hold or mislead the service).
fn user_dirs_text(home: &Path) -> Option<String> {
    use std::io::Read as _;
    let file = groupb::open_nofollow_for_read(&home.join(USER_DIRS_FILE)).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    file.take(USER_DIRS_MAX).read_to_string(&mut text).ok()?;
    Some(text)
}

/// The XDG user directories of `home`: its `user-dirs.dirs`, or the
/// defaults.
fn user_dirs_of(home: &Path) -> UserDirs {
    user_dirs_text(home).map_or_else(|| UserDirs::defaults(home), |text| UserDirs::parse(home, &text))
}

/// `dirs` and, when one of its directories is a link, the same set with
/// the link targets.
fn with_targets(dirs: UserDirs) -> Vec<UserDirs> {
    let resolved = dirs.resolved(|p| std::fs::canonicalize(p).ok());
    std::iter::once(dirs).chain(resolved).collect()
}

/// Top-level directories that never hold a person's data folder.
const SYSTEM_TOP: [&str; 17] = [
    "/etc", "/usr", "/var", "/opt", "/boot", "/proc", "/sys", "/dev", "/run", "/tmp", "/bin", "/sbin", "/lib",
    "/lib32", "/lib64", "/snap", "/root",
];

/// Whether `real` (a canonical directory) may be a person's data folder:
/// at least two levels deep and not in a system location.
fn data_root_allowed(real: &Path) -> bool {
    real.components()
        .filter(|c| matches!(c, std::path::Component::Normal(_)))
        .count()
        >= 2
        && !SYSTEM_TOP.iter().any(|s| real.starts_with(s))
}

/// The folders of the people's XDG user directories outside every home (a
/// Documents folder linked to, or named on, a second disk): directories the
/// home's owner (not root) owns, outside system locations. Versioning
/// treats them as it treats the homes.
pub fn data_roots(homes: &[PathBuf]) -> Vec<PathBuf> {
    use std::os::unix::fs::MetadataExt as _;
    let mut out: Vec<PathBuf> = Vec::new();
    for home in homes {
        let Ok(owner) = std::fs::metadata(home).map(|m| m.uid()) else {
            continue;
        };
        if owner == 0 {
            continue;
        }
        for (_, dir) in user_dirs_of(home).iter() {
            let Ok(real) = std::fs::canonicalize(dir) else {
                continue;
            };
            if homes.iter().any(|h| real.starts_with(h))
                || out.iter().any(|o| real.starts_with(o))
                || !data_root_allowed(&real)
            {
                continue;
            }
            if std::fs::metadata(&real).is_ok_and(|m| m.is_dir() && m.uid() == owner) {
                out.retain(|o| !o.starts_with(&real));
                out.push(real);
            }
        }
    }
    out
}

/// The document marks of the homes.
pub struct DocMarks {
    maps: NetMaps,
    table: Arc<FsTable>,
    /// Each home's XDG user directories: those read at the start, and
    /// those of each later change of its `user-dirs.dirs` (only added).
    dirs: RwLock<Vec<UserDirs>>,
    /// The homes, and whether their directories were loaded.
    homes: Vec<PathBuf>,
    loaded: Mutex<bool>,
    tx: SyncSender<PathBuf>,
    marked: AtomicU64,
    dropped: AtomicU64,
}

impl DocMarks {
    /// Reads nothing: the directories are loaded by [`Self::load`].
    pub fn new(maps: NetMaps, table: Arc<FsTable>, homes: &[PathBuf]) -> (Arc<Self>, Receiver<PathBuf>) {
        let (tx, rx) = std::sync::mpsc::sync_channel(QUEUE);
        let marks = Arc::new(Self {
            maps,
            table,
            dirs: RwLock::new(Vec::new()),
            homes: homes.to_vec(),
            loaded: Mutex::new(false),
            tx,
            marked: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
        });
        (marks, rx)
    }

    /// Loads the homes' directories, links resolved, once (the first
    /// caller does it; another waits for it). Never on the main thread.
    pub fn load(&self) {
        let mut loaded = self.loaded.lock();
        if *loaded {
            return;
        }
        let dirs: Vec<UserDirs> = self.homes.iter().flat_map(|h| with_targets(user_dirs_of(h))).collect();
        self.dirs.write().extend(dirs);
        *loaded = true;
    }

    /// Whether `path` is a document of one of the homes.
    pub fn is_document(&self, path: &Path) -> bool {
        self.dirs
            .read()
            .iter()
            .filter(|d| d.covers(path))
            .any(|d| classify(path, d, false) == DocClass::Doc)
    }

    fn in_a_home(&self, path: &Path) -> bool {
        self.dirs.read().iter().any(|d| d.covers(path) && path != d.home())
    }

    /// The home whose `user-dirs.dirs` is `path`.
    fn user_dirs_home(&self, path: &Path) -> Option<PathBuf> {
        self.dirs
            .read()
            .iter()
            .map(UserDirs::home)
            .find(|h| path == h.join(USER_DIRS_FILE))
            .map(Path::to_path_buf)
    }

    /// Adds the directories of `home`'s current `user-dirs.dirs` and
    /// returns those that are new, to be walked.
    fn reread_user_dirs(&self, home: &Path) -> Vec<PathBuf> {
        let Some(text) = user_dirs_text(home) else {
            return Vec::new();
        };
        let next = UserDirs::parse(home, &text);
        let mut dirs = self.dirs.write();
        let known: Vec<&UserDirs> = dirs.iter().filter(|d| d.home() == home).collect();
        let new = next.dirs_not_in(&known);
        if new.is_empty() || known.len() >= USER_DIRS_SETS_MAX {
            return Vec::new();
        }
        tracing::info!(home = %home.display(), added = new.len(), "user directories changed; documents in the new ones are protected too");
        dirs.extend(with_targets(next));
        new
    }

    /// Marks the open `file` as a document; false when it has no key here.
    pub fn mark_file(&self, file: &File) -> bool {
        let Some(k) = self
            .table
            .obj_key(file)
            .ok()
            .and_then(|stored| self.table.kernel_key(stored))
        else {
            return false;
        };
        let key = taint::ObjKey {
            fs: k.fs,
            subvol: k.subvol,
            ino: k.ino,
            generation: k.generation,
        };
        match self.maps.mark_document(&key, DOC_DOC) {
            Ok(()) => {
                self.marked.fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(e) => {
                tracing::debug!("document not marked: {e:#}");
                false
            }
        }
    }

    /// A file or folder a program that is not governed created or moved
    /// to `path` (the notification reader; never blocks).
    pub fn changed(&self, path: PathBuf, is_dir: bool) {
        let wanted = if !is_dir && path.ends_with(USER_DIRS_FILE) {
            self.user_dirs_home(&path).is_some()
        } else if is_dir {
            self.in_a_home(&path)
        } else {
            self.is_document(&path)
        };
        if !wanted {
            return;
        }
        if let Err(TrySendError::Full(_)) = self.tx.try_send(path) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The marking thread: marks what [`Self::changed`] queued until
    /// `running` is cleared.
    pub fn run(&self, rx: &Receiver<PathBuf>, running: &AtomicBool) {
        self.load();
        let mut dropped = 0;
        while running.load(Ordering::Acquire) {
            match rx.recv_timeout(Duration::from_millis(500)) {
                Ok(path) => self.mark_path(&path, running),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            let now = self.dropped.load(Ordering::Relaxed);
            if now != dropped {
                tracing::warn!(
                    dropped = now,
                    "document marks fell behind; some new documents are not marked"
                );
                dropped = now;
            }
        }
    }

    fn mark_path(&self, path: &Path, running: &AtomicBool) {
        if let Some(home) = self.user_dirs_home(path) {
            for dir in self.reread_user_dirs(&home) {
                self.mark_path(&dir, running);
            }
            return;
        }
        let Ok(md) = std::fs::symlink_metadata(path) else {
            return;
        };
        if md.is_file() {
            if let Ok(file) = groupb::open_nofollow_for_read(path) {
                self.mark_file(&file);
            }
            return;
        }
        if !md.is_dir() {
            return;
        }
        let walker = walkdir::WalkDir::new(path)
            .follow_links(false)
            .same_file_system(true)
            .into_iter()
            .filter_map(Result::ok)
            .filter(|e| e.file_type().is_file())
            .take(FOLDER_FILES_MAX);
        for e in walker {
            if !running.load(Ordering::Acquire) {
                return;
            }
            if self.is_document(e.path())
                && let Ok(file) = groupb::open_nofollow_for_read(e.path())
            {
                self.mark_file(&file);
            }
        }
    }

    /// Documents marked so far.
    pub fn marked(&self) -> u64 {
        self.marked.load(Ordering::Relaxed)
    }
}
