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

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::time::Duration;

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

/// The text of a home's `~/.config/user-dirs.dirs`: a regular file, not
/// followed through a link (the user owns it: a FIFO or a link to another
/// file must not hold or mislead the service).
fn user_dirs_text(home: &Path) -> Option<String> {
    use std::io::Read as _;
    let file = groupb::open_nofollow_for_read(&home.join(".config/user-dirs.dirs")).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    file.take(USER_DIRS_MAX).read_to_string(&mut text).ok()?;
    Some(text)
}

/// The document marks of the homes.
pub struct DocMarks {
    maps: NetMaps,
    table: Arc<FsTable>,
    /// Each home and its XDG user directories, read at the start.
    dirs: Vec<UserDirs>,
    tx: SyncSender<PathBuf>,
    marked: AtomicU64,
    dropped: AtomicU64,
}

impl DocMarks {
    pub fn new(maps: NetMaps, table: Arc<FsTable>, homes: &[PathBuf]) -> (Arc<Self>, Receiver<PathBuf>) {
        let dirs = homes
            .iter()
            .map(|h| user_dirs_text(h).map_or_else(|| UserDirs::defaults(h), |text| UserDirs::parse(h, &text)))
            .collect();
        let (tx, rx) = std::sync::mpsc::sync_channel(QUEUE);
        let marks = Arc::new(Self {
            maps,
            table,
            dirs,
            tx,
            marked: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
        });
        (marks, rx)
    }

    /// Whether `path` is a document of one of the homes.
    pub fn is_document(&self, path: &Path) -> bool {
        self.dirs
            .iter()
            .filter(|d| path.starts_with(d.home()))
            .any(|d| classify(path, d, false) == DocClass::Doc)
    }

    fn in_a_home(&self, path: &Path) -> bool {
        self.dirs.iter().any(|d| path.starts_with(d.home()) && path != d.home())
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
        let wanted = if is_dir {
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
