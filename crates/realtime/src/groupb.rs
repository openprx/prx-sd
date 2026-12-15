//! B0 fanotify group B (design 1.10, 3.6).
//!
//! The permission group holds opens on the filesystems holding user files,
//! so a governed write-open is answered only after the file's content is
//! copied (V1). The FID notification group reports creations, deletions,
//! renames, link count changes and closes after writing with the actor's
//! pid (V2, mirror, rule M).
//!
//! Both groups only report and answer; what to do is the caller's
//! ([`OpenPolicy`], the receiver of [`FsChange`]). The reader threads never
//! open a file: an open by sd itself is answered at once, so the copy
//! workers, which do open files, can never wait on their own group.

use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::{Context as _, Result};

use crate::liveness::{SourceLiveness, spawn_reader};

// ── fanotify ABI ────────────────────────────────────────────────────────────

const FAN_CLOEXEC: libc::c_uint = 0x01;
const FAN_NONBLOCK: libc::c_uint = 0x02;
const FAN_CLASS_CONTENT: libc::c_uint = 0x04;
const FAN_UNLIMITED_QUEUE: libc::c_uint = 0x10;
const FAN_REPORT_FID: libc::c_uint = 0x200;
const FAN_REPORT_DIR_FID: libc::c_uint = 0x400;
const FAN_REPORT_NAME: libc::c_uint = 0x800;

const FAN_MARK_ADD: libc::c_uint = 0x01;
const FAN_MARK_DONT_FOLLOW: libc::c_uint = 0x04;
const FAN_MARK_IGNORED_MASK: libc::c_uint = 0x20;
const FAN_MARK_FILESYSTEM: libc::c_uint = 0x100;
const FAN_MARK_EVICTABLE: libc::c_uint = 0x200;

const FAN_ATTRIB: u64 = 0x04;
const FAN_CLOSE_WRITE: u64 = 0x08;
const FAN_MOVED_FROM: u64 = 0x40;
const FAN_MOVED_TO: u64 = 0x80;
const FAN_CREATE: u64 = 0x100;
const FAN_DELETE: u64 = 0x200;
const FAN_Q_OVERFLOW: u64 = 0x4000;
const FAN_OPEN_PERM: u64 = 0x0001_0000;
const FAN_EVENT_ON_CHILD: u64 = 0x0800_0000;
const FAN_ONDIR: u64 = 0x4000_0000;

const FAN_ALLOW: u32 = 0x01;
const FAN_DENY: u32 = 0x02;

const FAN_EVENT_INFO_TYPE_FID: u8 = 1;
const FAN_EVENT_INFO_TYPE_DFID_NAME: u8 = 2;

const METADATA_VERSION: u8 = 3;
const AT_FDCWD: libc::c_int = -100;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
#[expect(clippy::struct_field_names, reason = "the kernel's field names")]
struct Metadata {
    event_len: u32,
    vers: u8,
    reserved: u8,
    metadata_len: u16,
    mask: u64,
    fd: i32,
    pid: i32,
}

const METADATA_LEN: usize = std::mem::size_of::<Metadata>();

#[repr(C)]
struct Response {
    fd: i32,
    response: u32,
}

/// Ignore marks kept when the kernel cannot evict them (before 5.19); past
/// this, inodes are not ignore-marked (each open stays held).
const PINNED_IGNORE_MAX: usize = 65_536;
/// Held opens waiting for a copy worker; a full queue denies (S11).
const POOL_QUEUE: usize = 1024;
/// Notification records waiting for the consumer; past this they are dropped and counted.
const CHANGE_QUEUE: usize = 16_384;
/// How long a reader waits for events before it looks at its stop flag.
const POLL_MS: libc::c_int = 200;

fn init(flags: libc::c_uint, event_f_flags: libc::c_uint) -> Result<OwnedFd> {
    // SAFETY: fanotify_init takes two scalar arguments.
    let fd = unsafe { libc::syscall(libc::SYS_fanotify_init, flags, event_f_flags) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("fanotify_init");
    }
    let fd = RawFd::try_from(fd).context("fanotify descriptor out of range")?;
    // SAFETY: the kernel just returned this descriptor to this process; it is owned from here on.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn mark(group: RawFd, flags: libc::c_uint, mask: u64, dirfd: RawFd, path: Option<&Path>) -> std::io::Result<()> {
    let c = path.map(|p| CString::new(p.as_os_str().as_bytes())).transpose()?;
    let ptr = c.as_ref().map_or(std::ptr::null(), |c| c.as_ptr());
    // SAFETY: `group` and `dirfd` are descriptors of this process; `ptr` is
    // null or a NUL-terminated string that outlives the call.
    let rc = unsafe { libc::syscall(libc::SYS_fanotify_mark, group, flags, mask, dirfd, ptr) };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn respond(group: RawFd, event_fd: RawFd, allow: bool) {
    let r = Response {
        fd: event_fd,
        response: if allow { FAN_ALLOW } else { FAN_DENY },
    };
    let len = std::mem::size_of::<Response>();
    for _ in 0..2 {
        // SAFETY: `group` is a fanotify descriptor; `r` is a repr(C) value of `len` bytes.
        let n = unsafe { libc::write(group, (&raw const r).cast::<libc::c_void>(), len) };
        if usize::try_from(n).is_ok_and(|n| n == len) {
            return;
        }
        let e = std::io::Error::last_os_error();
        match e.raw_os_error() {
            Some(libc::EINTR) => {}
            Some(libc::ENOENT) => return,
            _ => {
                tracing::error!(event_fd, "group B response not written: {e}");
                return;
            }
        }
    }
}

/// Waits up to [`POLL_MS`] for the group to become readable, then reads.
/// `Ok(0)`: nothing to read.
fn read_batch(group: RawFd, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut p = libc::pollfd {
        fd: group,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd for the call's duration.
    let rc = unsafe { libc::poll(&raw mut p, 1, POLL_MS) };
    if rc <= 0 {
        let e = std::io::Error::last_os_error();
        return if rc == 0 || e.raw_os_error() == Some(libc::EINTR) {
            Ok(0)
        } else {
            Err(e)
        };
    }
    // SAFETY: `buf` is writable for `buf.len()` bytes.
    let n = unsafe { libc::read(group, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
    if n < 0 {
        let e = std::io::Error::last_os_error();
        return match read_error(e.raw_os_error()) {
            ReadError::Retry => Ok(0),
            ReadError::Dropped => {
                dropped_event(&e);
                Ok(0)
            }
            ReadError::Fatal => Err(e),
        };
    }
    Ok(usize::try_from(n).unwrap_or(0))
}

/// What a failed read of a group means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadError {
    /// Nothing to read now.
    Retry,
    /// The first queued event could not be reported (its descriptor could
    /// not be made: descriptor limits, a device that refuses to open). The
    /// kernel has answered it (a permission event: denied) and dropped it;
    /// the queue goes on, so the reader must too: a reader that stopped
    /// would leave every later open on a marked filesystem waiting.
    Dropped,
    /// The group itself is unusable.
    Fatal,
}

const fn read_error(errno: Option<i32>) -> ReadError {
    match errno {
        Some(libc::EAGAIN | libc::EINTR) => ReadError::Retry,
        // EINVAL is not here: the open of the event's file can fail with it,
        // and the buffer is always large enough for a record.
        Some(libc::EBADF | libc::EFAULT) | None => ReadError::Fatal,
        Some(_) => ReadError::Dropped,
    }
}

/// Logs a dropped event at most every ten seconds, and backs off briefly
/// when the process is out of descriptors.
fn dropped_event(e: &std::io::Error) {
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if now.saturating_sub(LAST.swap(now, Ordering::Relaxed)) >= 10 {
        tracing::warn!("an open could not be reported to sd and was refused by the kernel: {e}");
    }
    if matches!(e.raw_os_error(), Some(libc::EMFILE | libc::ENFILE)) {
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The event records of one batch: `(metadata, the bytes after it)`.
fn records(buf: &[u8]) -> impl Iterator<Item = (Metadata, &[u8])> + '_ {
    let mut off = 0usize;
    std::iter::from_fn(move || {
        let head = buf.get(off..off.checked_add(METADATA_LEN)?)?;
        // SAFETY: `head` holds METADATA_LEN bytes; unaligned read of a repr(C) value.
        let m = unsafe { std::ptr::read_unaligned(head.as_ptr().cast::<Metadata>()) };
        let len = m.event_len as usize;
        if m.vers != METADATA_VERSION || len < METADATA_LEN {
            return None;
        }
        let body = buf.get(off.checked_add(usize::from(m.metadata_len))?..off.checked_add(len)?)?;
        off = off.checked_add(len)?;
        Some((m, body))
    })
}

// ── Permission group ────────────────────────────────────────────────────────

/// The answer to a held open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenAnswer {
    Allow,
    /// Allow, and never hold this inode again until it is modified (or the
    /// mark is evicted): outside every set and outside the versioning scope.
    AllowIgnore,
    Deny,
}

/// One held open: the opener and a read-only descriptor of the file
/// (`FMODE_NONOTIFY`: reading it raises no event).
#[derive(Debug)]
pub struct HeldOpen {
    pub pid: u32,
    pub file: File,
}

/// What group B does with each held open.
pub trait OpenPolicy: Send + Sync {
    /// On the reader thread: it must not open a file or block. `None` hands
    /// the open to a pool thread ([`Self::decide`]).
    fn quick(&self, open: &HeldOpen) -> Option<OpenAnswer>;
    /// On a pool thread (copies happen here).
    fn decide(&self, open: &HeldOpen) -> OpenAnswer;
}

struct Shared {
    group: OwnedFd,
    running: AtomicBool,
    evictable: AtomicBool,
    pinned: AtomicUsize,
    denied_full: AtomicU64,
}

impl Shared {
    fn finish(&self, open: HeldOpen, answer: OpenAnswer) {
        let fd = open.file.as_raw_fd();
        if answer == OpenAnswer::AllowIgnore {
            self.ignore(fd);
        }
        respond(self.group.as_raw_fd(), fd, answer != OpenAnswer::Deny);
        drop(open);
    }

    fn ignore(&self, fd: RawFd) {
        let base = FAN_MARK_ADD | FAN_MARK_IGNORED_MASK;
        if self.evictable.load(Ordering::Relaxed) {
            let r = mark(
                self.group.as_raw_fd(),
                base | FAN_MARK_EVICTABLE,
                FAN_OPEN_PERM,
                fd,
                None,
            );
            if !r.as_ref().is_err_and(|e| e.raw_os_error() == Some(libc::EINVAL)) {
                return;
            }
            self.evictable.store(false, Ordering::Relaxed);
        }
        if self.pinned.load(Ordering::Relaxed) < PINNED_IGNORE_MAX
            && mark(self.group.as_raw_fd(), base, FAN_OPEN_PERM, fd, None).is_ok()
        {
            self.pinned.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// The permission group.
pub struct PermGroup {
    shared: Arc<Shared>,
    handles: Vec<JoinHandle<()>>,
    liveness: SourceLiveness,
}

impl PermGroup {
    /// Starts the group, its reader and `workers` pool threads. No open is
    /// held before [`Self::mark_filesystem`].
    pub fn start(policy: Arc<dyn OpenPolicy>, workers: usize) -> Result<Self> {
        let flags = FAN_CLASS_CONTENT | FAN_CLOEXEC | FAN_NONBLOCK | FAN_UNLIMITED_QUEUE;
        let event_flags = (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC).cast_unsigned();
        let group = init(flags, event_flags)
            .context("group B permission group (CAP_SYS_ADMIN and fanotify permissions needed)")?;
        let shared = Arc::new(Shared {
            group,
            running: AtomicBool::new(true),
            evictable: AtomicBool::new(true),
            pinned: AtomicUsize::new(0),
            denied_full: AtomicU64::new(0),
        });
        let (tx, rx) = sync_channel::<HeldOpen>(POOL_QUEUE);
        let rx = Arc::new(parking_lot::Mutex::new(rx));
        let mut handles = Vec::new();
        for i in 0..workers.max(1) {
            let s = Arc::clone(&shared);
            let p = Arc::clone(&policy);
            let r = Arc::clone(&rx);
            handles.push(
                std::thread::Builder::new()
                    .name(format!("b0-groupb-{i}"))
                    .spawn(move || pool_loop(&s, p.as_ref(), &r))
                    .context("spawn a group B worker")?,
            );
        }
        let s = Arc::clone(&shared);
        let (h, liveness) = spawn_reader("b0-groupb", true, move |stamp| {
            stamp.ready();
            perm_loop(&s, policy.as_ref(), &tx, &stamp);
        })
        .context("spawn the group B reader")?;
        handles.push(h);
        Ok(Self {
            shared,
            handles,
            liveness,
        })
    }

    /// Holds every open on the filesystem of `path`.
    pub fn mark_filesystem(&self, path: &Path) -> Result<()> {
        mark(
            self.shared.group.as_raw_fd(),
            FAN_MARK_ADD | FAN_MARK_FILESYSTEM,
            FAN_OPEN_PERM,
            AT_FDCWD,
            Some(path),
        )
        .with_context(|| format!("group B mark on {}", path.display()))
    }

    /// Holds every open of the entries directly in the directory `path`
    /// (a pseudo filesystem directory no filesystem mark covers).
    pub fn mark_children(&self, path: &Path) -> Result<()> {
        mark(
            self.shared.group.as_raw_fd(),
            FAN_MARK_ADD | FAN_MARK_DONT_FOLLOW,
            FAN_OPEN_PERM | FAN_EVENT_ON_CHILD,
            AT_FDCWD,
            Some(path),
        )
        .with_context(|| format!("group B mark on {}", path.display()))
    }

    /// Holds every open of the inode at `path` (a device node, which no
    /// filesystem mark covers). The mark ends with the inode.
    pub fn mark_inode(&self, path: &Path) -> Result<()> {
        mark(
            self.shared.group.as_raw_fd(),
            FAN_MARK_ADD | FAN_MARK_DONT_FOLLOW,
            FAN_OPEN_PERM,
            AT_FDCWD,
            Some(path),
        )
        .with_context(|| format!("group B mark on {}", path.display()))
    }

    pub fn liveness(&self) -> SourceLiveness {
        self.liveness.clone()
    }

    /// Opens denied because the copy queue was full.
    pub fn denied_full(&self) -> u64 {
        self.shared.denied_full.load(Ordering::Relaxed)
    }

    /// Stops the threads; the kernel allows every open still held once the
    /// group is closed.
    pub fn stop(&mut self) {
        self.shared.running.store(false, Ordering::Release);
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

impl Drop for PermGroup {
    fn drop(&mut self) {
        self.stop();
    }
}

fn perm_loop(s: &Shared, policy: &dyn OpenPolicy, tx: &SyncSender<HeldOpen>, stamp: &crate::liveness::SourceStamp) {
    let own = std::process::id();
    let mut buf = vec![0u8; 4096 * METADATA_LEN];
    while s.running.load(Ordering::Acquire) {
        stamp.stamp();
        let n = match read_batch(s.group.as_raw_fd(), &mut buf) {
            Ok(n) => n,
            Err(e) => {
                tracing::error!("group B read: {e}");
                break;
            }
        };
        for (m, _) in records(buf.get(..n).unwrap_or_default()) {
            if m.fd < 0 {
                if m.mask & FAN_Q_OVERFLOW != 0 {
                    tracing::warn!("group B queue overflow");
                }
                continue;
            }
            // SAFETY: the kernel opened `m.fd` for this event and passed it to this process.
            let file = unsafe { File::from_raw_fd(m.fd) };
            let open = HeldOpen {
                pid: u32::try_from(m.pid).unwrap_or(0),
                file,
            };
            if m.mask & FAN_OPEN_PERM == 0 {
                continue;
            }
            if open.pid == own {
                s.finish(open, OpenAnswer::Allow);
                continue;
            }
            if let Some(a) = policy.quick(&open) {
                s.finish(open, a);
                continue;
            }
            match tx.try_send(open) {
                Ok(()) => {}
                Err(TrySendError::Full(open) | TrySendError::Disconnected(open)) => {
                    s.denied_full.fetch_add(1, Ordering::Relaxed);
                    s.finish(open, OpenAnswer::Deny);
                }
            }
        }
    }
}

fn pool_loop(s: &Shared, policy: &dyn OpenPolicy, rx: &parking_lot::Mutex<Receiver<HeldOpen>>) {
    loop {
        let next = rx.lock().recv_timeout(Duration::from_millis(250));
        match next {
            Ok(open) => {
                let a = policy.decide(&open);
                s.finish(open, a);
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if !s.running.load(Ordering::Acquire) {
                    break;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}

// ── Notification group with file identifiers ────────────────────────────────

/// What changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    /// A name was created in `dir`.
    Create,
    /// A name was removed from `dir`.
    Delete,
    /// A name was moved out of `dir`.
    MovedFrom,
    /// A name was moved into `dir`.
    MovedTo,
    /// The object's attributes changed (its link count included).
    Attrib,
    /// The object was closed after writing.
    CloseWrite,
}

/// A file handle of an object on a marked filesystem.
#[derive(Clone)]
pub struct Handle {
    mount: Arc<OwnedFd>,
    /// `struct file_handle` (header and bytes).
    raw: Vec<u8>,
}

impl std::fmt::Debug for Handle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Handle")
            .field("len", &self.raw.len())
            .finish_non_exhaustive()
    }
}

impl Handle {
    /// An `O_PATH` descriptor of the object (`open_by_handle_at`); fails when
    /// the object is gone.
    pub fn open(&self) -> std::io::Result<OwnedFd> {
        // SAFETY: `raw` is a complete `struct file_handle` copied from the
        // event (its header gives its own length, checked at parse); the
        // mount descriptor is open for the call's duration.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_open_by_handle_at,
                self.mount.as_raw_fd(),
                self.raw.as_ptr(),
                libc::O_PATH | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = RawFd::try_from(fd).map_err(|_| std::io::Error::from_raw_os_error(libc::EBADF))?;
        // SAFETY: a new descriptor the kernel returned to this process.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }
}

/// One change reported by the notification group.
#[derive(Debug, Clone)]
pub struct FsChange {
    pub kind: ChangeKind,
    pub pid: u32,
    /// The directory and name (creations, deletions, moves).
    pub dir: Option<Handle>,
    pub name: Option<OsString>,
    /// The object (attribute changes, closes after writing).
    pub obj: Option<Handle>,
    /// The entry is a directory (creations, deletions and moves only).
    pub is_dir: bool,
}

struct Mounts {
    by_fsid: parking_lot::RwLock<Vec<([i32; 2], Arc<OwnedFd>)>>,
}

impl Mounts {
    fn find(&self, fsid: [i32; 2]) -> Option<Arc<OwnedFd>> {
        self.by_fsid
            .read()
            .iter()
            .find(|(f, _)| *f == fsid)
            .map(|(_, m)| Arc::clone(m))
    }
}

fn fsid_of(path: &Path) -> Result<[i32; 2]> {
    let c = CString::new(path.as_os_str().as_bytes())?;
    let mut st = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: `c` is NUL-terminated; `st` is writable for one statfs.
    let rc = unsafe { libc::statfs(c.as_ptr(), st.as_mut_ptr()) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("statfs {}", path.display()));
    }
    // SAFETY: statfs succeeded, so it filled the whole struct.
    let st = unsafe { st.assume_init() };
    // SAFETY: `fsid_t` is two C ints (`__val`), private in the libc crate.
    Ok(unsafe { std::mem::transmute::<libc::fsid_t, [i32; 2]>(st.f_fsid) })
}

/// The notification group.
pub struct NotifyGroup {
    group: Arc<OwnedFd>,
    mounts: Arc<Mounts>,
    running: Arc<AtomicBool>,
    dropped: Arc<AtomicU64>,
    handle: Option<JoinHandle<()>>,
    liveness: SourceLiveness,
}

impl NotifyGroup {
    /// Starts the group and its reader; changes go to `tx` (dropped and
    /// counted when it is full).
    pub fn start() -> Result<(Self, Receiver<FsChange>)> {
        let flags =
            FAN_CLOEXEC | FAN_NONBLOCK | FAN_UNLIMITED_QUEUE | FAN_REPORT_FID | FAN_REPORT_DIR_FID | FAN_REPORT_NAME;
        let group = Arc::new(
            init(flags, (libc::O_RDONLY | libc::O_CLOEXEC).cast_unsigned())
                .context("group B notification group (Linux 5.9 or later)")?,
        );
        let mounts = Arc::new(Mounts {
            by_fsid: parking_lot::RwLock::new(Vec::new()),
        });
        let running = Arc::new(AtomicBool::new(true));
        let dropped = Arc::new(AtomicU64::new(0));
        let (tx, rx) = sync_channel(CHANGE_QUEUE);
        let (g, m, r, d) = (
            Arc::clone(&group),
            Arc::clone(&mounts),
            Arc::clone(&running),
            Arc::clone(&dropped),
        );
        let (handle, liveness) = spawn_reader("b0-fid", true, move |stamp| {
            stamp.ready();
            notify_loop(&g, &m, &r, &d, &tx, &stamp);
        })
        .context("spawn the notification reader")?;
        Ok((
            Self {
                group,
                mounts,
                running,
                dropped,
                handle: Some(handle),
                liveness,
            },
            rx,
        ))
    }

    /// Reports the changes on the filesystem of `path` (its mount root).
    pub fn mark_filesystem(&self, path: &Path) -> Result<()> {
        let fsid = fsid_of(path)?;
        let dir = File::open(path).with_context(|| format!("open {}", path.display()))?;
        mark(
            self.group.as_raw_fd(),
            FAN_MARK_ADD | FAN_MARK_FILESYSTEM,
            FAN_CREATE | FAN_DELETE | FAN_MOVED_FROM | FAN_MOVED_TO | FAN_ATTRIB | FAN_CLOSE_WRITE | FAN_ONDIR,
            AT_FDCWD,
            Some(path),
        )
        .with_context(|| format!("notification mark on {}", path.display()))?;
        let mut by = self.mounts.by_fsid.write();
        if !by.iter().any(|(f, _)| *f == fsid) {
            by.push((fsid, Arc::new(OwnedFd::from(dir))));
        }
        drop(by);
        Ok(())
    }

    pub fn liveness(&self) -> SourceLiveness {
        self.liveness.clone()
    }

    /// Changes dropped because the consumer fell behind.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn stop(&mut self) {
        self.running.store(false, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for NotifyGroup {
    fn drop(&mut self) {
        self.stop();
    }
}

/// One info record of an event.
struct InfoRecord {
    ty: u8,
    fsid: [i32; 2],
    /// `struct file_handle` (header and bytes).
    handle: Vec<u8>,
    /// The entry name (`DFID_NAME` records).
    name: Option<OsString>,
}

fn info_records(mut body: &[u8]) -> Vec<InfoRecord> {
    let mut out = Vec::new();
    while body.len() >= 4 {
        let ty = body.first().copied().unwrap_or(0);
        let len = usize::from(u16::from_ne_bytes([
            body.get(2).copied().unwrap_or(0),
            body.get(3).copied().unwrap_or(0),
        ]));
        let Some(rec) = body.get(..len).filter(|_| len >= 4 + 8 + 8) else {
            break;
        };
        body = body.get(len..).unwrap_or_default();
        let int = |o: usize| {
            rec.get(o..o + 4)
                .and_then(|b| b.try_into().ok())
                .map_or(0, i32::from_ne_bytes)
        };
        let fsid = [int(4), int(8)];
        let handle_bytes = usize::try_from(int(12)).unwrap_or(0);
        let Some(handle) = rec.get(12..20 + handle_bytes) else {
            continue;
        };
        let name = if ty == FAN_EVENT_INFO_TYPE_DFID_NAME {
            rec.get(20 + handle_bytes..).map(|n| {
                let end = n.iter().position(|b| *b == 0).unwrap_or(n.len());
                OsString::from_vec(n.get(..end).unwrap_or_default().to_vec())
            })
        } else {
            None
        };
        out.push(InfoRecord {
            ty,
            fsid,
            handle: handle.to_vec(),
            name,
        });
    }
    out
}

/// The change a mask reports; a directory's only by name (creation,
/// deletion, move).
const fn kind_of(mask: u64) -> Option<ChangeKind> {
    let names = FAN_CREATE | FAN_DELETE | FAN_MOVED_FROM | FAN_MOVED_TO;
    if mask & FAN_ONDIR != 0 && mask & names == 0 {
        return None;
    }
    Some(if mask & FAN_CREATE != 0 {
        ChangeKind::Create
    } else if mask & FAN_DELETE != 0 {
        ChangeKind::Delete
    } else if mask & FAN_MOVED_FROM != 0 {
        ChangeKind::MovedFrom
    } else if mask & FAN_MOVED_TO != 0 {
        ChangeKind::MovedTo
    } else if mask & FAN_CLOSE_WRITE != 0 {
        ChangeKind::CloseWrite
    } else if mask & FAN_ATTRIB != 0 {
        ChangeKind::Attrib
    } else {
        return None;
    })
}

fn notify_loop(
    group: &OwnedFd,
    mounts: &Mounts,
    running: &AtomicBool,
    dropped: &AtomicU64,
    tx: &SyncSender<FsChange>,
    stamp: &crate::liveness::SourceStamp,
) {
    let own = std::process::id();
    let mut buf = vec![0u8; 256 * 1024];
    while running.load(Ordering::Acquire) {
        stamp.stamp();
        let n = match read_batch(group.as_raw_fd(), &mut buf) {
            Ok(n) => n,
            Err(e) => {
                tracing::error!("notification group read: {e}");
                break;
            }
        };
        for (m, body) in records(buf.get(..n).unwrap_or_default()) {
            if m.mask & FAN_Q_OVERFLOW != 0 {
                dropped.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let pid = u32::try_from(m.pid).unwrap_or(0);
            if pid == own {
                continue;
            }
            let Some(kind) = kind_of(m.mask) else { continue };
            let mut change = FsChange {
                kind,
                pid,
                dir: None,
                name: None,
                obj: None,
                is_dir: m.mask & FAN_ONDIR != 0,
            };
            for rec in info_records(body) {
                let Some(mount) = mounts.find(rec.fsid) else { continue };
                let h = Handle { mount, raw: rec.handle };
                match rec.ty {
                    FAN_EVENT_INFO_TYPE_DFID_NAME => {
                        change.dir = Some(h);
                        change.name = rec.name;
                    }
                    FAN_EVENT_INFO_TYPE_FID => change.obj = Some(h),
                    _ => {}
                }
            }
            if tx.try_send(change).is_err() {
                dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// Opens the object behind `fd` (an `O_PATH` descriptor) again, for
/// reading, without waiting on a FIFO or taking a terminal.
pub fn reopen_for_read(fd: &OwnedFd) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

/// Opens `path` for reading without following a final link, waiting on a
/// FIFO or taking a terminal.
pub fn open_nofollow_for_read(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
}

/// `FICLONE` of `src` into `dst` (same filesystem, reflink support).
pub fn reflink(src: &File, dst: &File) -> std::io::Result<()> {
    const FICLONE: libc::c_ulong = 0x4004_9409;
    // SAFETY: both descriptors are open for the call; FICLONE takes the source descriptor as its argument.
    let rc = unsafe { libc::ioctl(dst.as_raw_fd(), FICLONE as _, src.as_raw_fd()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// The generation of an inode (`FS_IOC_GETVERSION`); 0 where unsupported.
pub fn generation(file: &File) -> u32 {
    const FS_IOC_GETVERSION: libc::c_ulong = 0x8008_7601;
    let mut v: libc::c_long = 0;
    // SAFETY: FS_IOC_GETVERSION writes one long into `v`.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), FS_IOC_GETVERSION as _, &raw mut v) };
    if rc == 0 {
        u32::try_from(v & 0xffff_ffff).unwrap_or(0)
    } else {
        0
    }
}

/// Whether `name` is a plain component (no `/`, not `.` or `..`).
pub fn plain_name(name: &OsStr) -> bool {
    let b = name.as_bytes();
    !b.is_empty() && b != b"." && b != b".." && !b.contains(&b'/')
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One event that cannot be reported never stops a reader; only an
    /// unusable group does.
    #[test]
    fn a_dropped_event_keeps_the_reader_going() {
        assert_eq!(read_error(Some(libc::EAGAIN)), ReadError::Retry);
        assert_eq!(read_error(Some(libc::EINTR)), ReadError::Retry);
        for e in [
            libc::EMFILE,
            libc::ENFILE,
            libc::ENOMEDIUM,
            libc::ENXIO,
            libc::EACCES,
            libc::EPERM,
            libc::EINVAL,
        ] {
            assert_eq!(read_error(Some(e)), ReadError::Dropped, "errno {e}");
        }
        for e in [libc::EBADF, libc::EFAULT] {
            assert_eq!(read_error(Some(e)), ReadError::Fatal, "errno {e}");
        }
        assert_eq!(read_error(None), ReadError::Fatal);
    }
}
