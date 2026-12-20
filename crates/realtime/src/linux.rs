use std::ffi::CStr;
use std::os::fd::{AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt as _};
use std::os::unix::fs::FileExt as _;
use std::path::PathBuf;
#[cfg(feature = "test-hooks")]
use std::sync::atomic::AtomicU8;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use anyhow::{Context, Result};
use async_trait::async_trait;
use parking_lot::Mutex;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use crate::coverage::{CoverageRecord, EventMount, MarkMode, RootScope, ScopeMap};
use crate::event::{EventFile, FileEvent};
use crate::liveness::{SourceLiveness, SourceStamp, spawn_reader};
use crate::monitor::FileSystemMonitor;
use crate::own_processes::{Origin, OwnProcesses, SelfBinary, SelfMatch};
use crate::rule_k::{ExecEvents, RuleKGate};

mod marks;

// ── fanotify constants ──────────────────────────────────────────────────────

const FAN_CLASS_CONTENT: libc::c_uint = 0x04;
const FAN_CLOEXEC: libc::c_uint = 0x01;
const FAN_NONBLOCK: libc::c_uint = 0x02;

const FAN_MARK_ADD: libc::c_uint = 0x01;
const FAN_MARK_MOUNT: libc::c_uint = 0x10;

const FAN_OPEN_PERM: u64 = 0x0001_0000;
const FAN_CLOSE_WRITE: u64 = 0x0000_0008;
const FAN_ACCESS_PERM: u64 = 0x0002_0000;
const FAN_OPEN_EXEC_PERM: u64 = 0x0004_0000;
/// The events every mark carries: program starts (answered) and closes after
/// a write (L0 2.2: no `FAN_OPEN_PERM` anywhere; L2-M security check M2). An
/// open no longer waits for the reader.
const MARK_MASK: u64 = FAN_CLOSE_WRITE | FAN_OPEN_EXEC_PERM;
/// The kernel's event queue overflowed; such an event carries `FAN_NOFD`.
const FAN_Q_OVERFLOW: u64 = 0x0000_4000;

const FAN_ALLOW: u32 = 0x01;
const FAN_DENY: u32 = 0x02;

const FAN_EVENT_METADATA_LEN: usize = std::mem::size_of::<FanotifyEventMetadata>();
const FANOTIFY_METADATA_VERSION: u8 = 3;
/// `event_f_flags` of `fanotify_init`: read-only, close-on-exec descriptors.
///
/// P010 L0 2.2, amendment L1-A1 11.3: no event descriptor leaks into a child
/// process.
const EVENT_F_FLAGS: libc::c_uint = (libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC).cast_unsigned();
/// Longest `start` waits for the control thread's first mark set.
const CONTROL_START_BOUND: std::time::Duration = std::time::Duration::from_secs(10);
/// Most event files ([`EventFile`]) posted events hold at once (L2-M
/// security re-check N2): a burst of events with unreadable paths cannot use
/// up the descriptors the kernel needs for new events.
const MAX_HELD_FILES: usize = 64;

/// Most events one `read` can return: the read buffer holds this many
/// metadata records, and every event is at least one record long.
const BATCH_EVENTS: usize = 4096;

const AT_FDCWD: libc::c_int = -100;

/// Raw fanotify event metadata structure matching the kernel ABI.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct FanotifyEventMetadata {
    event_len: u32,
    vers: u8,
    reserved: u8,
    metadata_len: u16,
    mask: u64,
    fd: i32,
    pid: i32,
}

/// Response structure for fanotify permission events.
#[repr(C)]
struct FanotifyResponse {
    fd: i32,
    response: u32,
}

// ── syscall wrappers ────────────────────────────────────────────────────────

fn fanotify_init(flags: libc::c_uint, event_f_flags: libc::c_uint) -> Result<i32> {
    // SAFETY: fanotify_init takes two scalar arguments; no pointers are involved.
    let fd = unsafe { libc::syscall(libc::SYS_fanotify_init, flags, event_f_flags) };
    if fd < 0 {
        Err(std::io::Error::last_os_error()).context("fanotify_init failed")
    } else {
        #[allow(clippy::cast_possible_truncation)] // fanotify fd fits in i32
        Ok(fd as i32)
    }
}

/// `fanotify_mark(2)`. Called only by the control thread ([`marks`]), never
/// by the reader.
fn fanotify_mark_raw(
    fanotify_fd: i32,
    flags: libc::c_uint,
    mask: u64,
    dirfd: libc::c_int,
    path: Option<&CStr>,
) -> std::io::Result<()> {
    let pathname = path.map_or(std::ptr::null(), CStr::as_ptr);

    // SAFETY: the path pointer is either null or points to a NUL-terminated
    // string borrowed for the whole call. fanotify_fd is an fd from
    // fanotify_init. Scalar args are passed by value.
    let ret = unsafe { libc::syscall(libc::SYS_fanotify_mark, fanotify_fd, flags, mask, dirfd, pathname) };
    if ret < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Read the path for a file descriptor via /proc/self/fd/<fd>.
fn fd_to_path(fd: i32) -> Option<PathBuf> {
    let link = format!("/proc/self/fd/{fd}");
    std::fs::read_link(&link).ok()
}

/// The mount the open file `fd` is on (`statx` with `STATX_MNT_ID`, Linux
/// 5.8) and the device of the file; `None` when the kernel cannot name the
/// mount. An fstat-class call on the event fd, within the reader's rule S1;
/// `AT_STATX_DONT_SYNC` keeps a network file system from asking its server.
fn event_mount(fd: i32) -> Option<EventMount> {
    // SAFETY: statx is plain integer data, for which all zeroes is a valid
    // value.
    let mut buf: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: fd is the event fd, open for the whole call; the path is an
    // empty NUL-terminated string borrowed for the call (AT_EMPTY_PATH: the
    // fd itself is asked); buf is a valid, writable statx that outlives the
    // call.
    let ret = unsafe {
        libc::statx(
            fd,
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_STATX_DONT_SYNC,
            libc::STATX_MNT_ID,
            &raw mut buf,
        )
    };
    if ret != 0 || buf.stx_mask & libc::STATX_MNT_ID == 0 {
        return None;
    }
    Some(EventMount {
        id: u32::try_from(buf.stx_mnt_id).ok()?,
        device: (buf.stx_dev_major, buf.stx_dev_minor),
    })
}

/// At most one log line per interval for a repeated condition, with a count
/// of the lines left out. Lock-free; a process-wide monotonic base.
struct LogLimiter {
    /// Milliseconds since `log_base()` of the last line written, plus one
    /// (0: never).
    last_ms: AtomicU64,
    suppressed: AtomicU64,
}

/// Interval of [`LogLimiter`].
const LOG_INTERVAL_MS: u64 = 10_000;

fn log_base() -> Instant {
    static BASE: OnceLock<Instant> = OnceLock::new();
    *BASE.get_or_init(Instant::now)
}

impl LogLimiter {
    const fn new() -> Self {
        Self {
            last_ms: AtomicU64::new(0),
            suppressed: AtomicU64::new(0),
        }
    }

    /// `Some(lines left out since the last one)` when a line may be written
    /// now, else `None` (and the line is counted as left out).
    fn allow(&self) -> Option<u64> {
        let now = u64::try_from(log_base().elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let last = self.last_ms.load(Ordering::Relaxed);
        if last != 0 && now.saturating_sub(last) < LOG_INTERVAL_MS {
            self.suppressed.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if self
            .last_ms
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            self.suppressed.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        Some(self.suppressed.swap(0, Ordering::Relaxed))
    }
}

static RESPONSE_ERRORS: LogLimiter = LogLimiter::new();

/// Send a permission response (allow/deny) for a fanotify event.
///
/// One `write`, no poll (P002 batch 4g-F1 round 2, M3): a fanotify fd never
/// reports `POLLOUT`, and a response write does not block. `EINTR` is retried
/// once; `ENOENT` (the event was already answered, or its waiter was killed)
/// is logged at debug; any other error at error level, at most once per 10 s.
fn write_response(fanotify_fd: i32, event_fd: i32, allow: bool) {
    let resp = FanotifyResponse {
        fd: event_fd,
        response: if allow { FAN_ALLOW } else { FAN_DENY },
    };
    let len = std::mem::size_of::<FanotifyResponse>();
    let mut retried = false;
    loop {
        // SAFETY: fanotify_fd is a valid fanotify fd. resp is a valid repr(C)
        // struct and the pointer and size are correct for the duration of the
        // write call.
        let written = unsafe { libc::write(fanotify_fd, (&raw const resp).cast::<libc::c_void>(), len) };
        if usize::try_from(written).is_ok_and(|n| n == len) {
            return;
        }
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) if !retried => retried = true,
            Some(libc::ENOENT) => {
                tracing::debug!(event_fd, "fanotify response: event no longer pending");
                return;
            }
            _ => {
                if let Some(suppressed) = RESPONSE_ERRORS.allow() {
                    tracing::error!(event_fd, error = %err, suppressed, "fanotify response write failed");
                }
                return;
            }
        }
    }
}

/// What the reader passes on for an event of another process.
///
/// P010 L0 amendment L1-A1, 11.2: an exec and a close-write, the two events the
/// monitor scans. `FAN_OPEN_PERM` is not in the mask (L2-M); one that still
/// arrives is answered and nothing is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Emit {
    Execute,
    CloseWrite,
    Nothing,
}

const fn emit_kind(mask: u64) -> Emit {
    if mask & FAN_OPEN_EXEC_PERM != 0 {
        Emit::Execute
    } else if mask & FAN_CLOSE_WRITE != 0 {
        Emit::CloseWrite
    } else {
        Emit::Nothing
    }
}

static POST_DROPS: LogLimiter = LogLimiter::new();

/// Send `event` without blocking; a full (or closed) channel counts it in
/// `post_dropped` (L0 2.5) and logs the count at most once per 10 s.
fn send_post_event(tx: &mpsc::Sender<FileEvent>, event: FileEvent, post_dropped: &AtomicU64) {
    if tx.try_send(event).is_err() {
        let total = post_dropped.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        if let Some(suppressed) = POST_DROPS.allow() {
            tracing::warn!(
                post_dropped = total,
                suppressed,
                "fanotify event channel full: a written or started file was not passed on for scanning"
            );
        }
    }
}

/// The rule K gate of the reader and the answer side of its held events.
type RuleKLink = (Arc<RuleKGate>, Arc<dyn ExecEvents>);

/// Where the reader passes events on.
struct Post<'a> {
    tx: &'a mpsc::Sender<FileEvent>,
    /// Exec and close-write events the channel could not take (L0 2.5).
    dropped: &'a AtomicU64,
    /// The event files posted events hold, at most [`MAX_HELD_FILES`].
    held_files: &'a Arc<AtomicUsize>,
}

impl Post<'_> {
    fn send(&self, event: FileEvent) {
        send_post_event(self.tx, event, self.dropped);
    }
}

static UNRESOLVED_PATHS: LogLimiter = LogLimiter::new();

/// Process a single fanotify event of another process (the second pass).
/// Returns true when the event descriptor was taken (an exec held for rule
/// K): the caller must not close it.
///
/// A filesystem mark reports every event of its superblock (P010 L0 2.2), so
/// the event's mount and path are looked up in `scope_map` (L2-M security
/// check Q1; `scope` without a mount id): an event known to be outside every
/// root is answered ALLOW at once when it is a permission event, and neither
/// hashed nor passed on. An unknown mount is in scope.
///
/// An event whose path cannot be read (longer than `PATH_MAX`, for one) is in
/// scope too (M4): a program start is still hashed and answered by the
/// checker, never allowed unchecked. It is passed on with an empty path and a
/// duplicate of its descriptor (N2), so the file is still scanned and a
/// write still counts for the ransomware detector; a warning says so.
fn process_fanotify_event(
    fanotify_fd: i32,
    meta: &FanotifyEventMetadata,
    filter: (&ScopeMap, &RootScope),
    hash_checker: Option<&HashChecker>,
    rule_k: Option<(&RuleKLink, &mut usize)>,
    post: &Post<'_>,
) -> bool {
    if emit_kind(meta.mask) == Emit::Nothing {
        // FAN_OPEN_PERM (no longer in the mask): allowed, not passed on.
        if is_permission(meta.mask) {
            write_response(fanotify_fd, meta.fd, true);
        }
        return false;
    }
    let resolved = Resolved {
        path: fd_to_path(meta.fd),
        mount: event_mount(meta.fd),
    };
    process_resolved(fanotify_fd, meta, resolved, filter, hash_checker, rule_k, post)
}

/// What the reader found out about an event's file: its path and its mount,
/// each `None` when it cannot be read.
struct Resolved {
    path: Option<PathBuf>,
    mount: Option<EventMount>,
}

/// [`process_fanotify_event`] once the path and the mount are known.
fn process_resolved(
    fanotify_fd: i32,
    meta: &FanotifyEventMetadata,
    resolved: Resolved,
    filter: (&ScopeMap, &RootScope),
    hash_checker: Option<&HashChecker>,
    rule_k: Option<(&RuleKLink, &mut usize)>,
    post: &Post<'_>,
) -> bool {
    let pid = meta.pid.cast_unsigned();
    let emit = emit_kind(meta.mask);
    let is_perm = is_permission(meta.mask);
    let Resolved { path, mount } = resolved;
    let (scope_map, scope) = filter;
    if !scope_map.wants(mount, path.as_deref().map(|p| p.as_os_str().as_bytes()), scope) {
        if is_perm {
            write_response(fanotify_fd, meta.fd, true);
        }
        return false;
    }

    if emit == Emit::Execute
        && let Some(((gate, events), in_batch)) = rule_k
    {
        // Rule K (B0-L10): the gate answers within the exec budget; the
        // reader reads on at once and never hashes (rule S1).
        let (path, held_file) = path_or_file(path, meta.fd, post, "program start", pid, mount);
        // SAFETY: `meta.fd` is this event's descriptor, valid and owned by
        // the event; the `File` takes it over and the caller does not close
        // it (the return value below).
        let file = unsafe { std::fs::File::from_raw_fd(meta.fd) };
        gate.submit(events, file, pid, *in_batch);
        *in_batch += 1;
        post.send(FileEvent::Execute {
            path,
            pid,
            file: held_file,
        });
        return true;
    }

    if emit == Emit::Execute {
        // FAN_OPEN_EXEC_PERM: pre-execution blocking path.
        // Perform synchronous hash check if a checker is available.
        let allow =
            hash_checker.is_none_or(|checker| !hash_file_from_fd(meta.fd).is_some_and(|digest| checker(&digest)));

        // Answer first: a stalled journal must not delay the response.
        write_response(fanotify_fd, meta.fd, allow);
        if !allow {
            // Every denial has its own line, a path or not (re-check 2c).
            let shown = path
                .as_deref()
                .map_or_else(|| "(path could not be read)".to_owned(), |p| p.display().to_string());
            tracing::warn!("BLOCKED execution of malicious file: {} (pid={})", shown, pid);
        }
        let (path, file) = path_or_file(path, meta.fd, post, "program start", pid, mount);
        post.send(FileEvent::Execute { path, pid, file });
    } else {
        // Not a permission event in this mask; answered if it ever is one.
        if is_perm {
            write_response(fanotify_fd, meta.fd, true);
        }
        // The writer's thread-group id: the ransomware detector counts per
        // process (P010 L1).
        let (path, file) = path_or_file(path, meta.fd, post, "close after a write", pid, mount);
        post.send(FileEvent::CloseWrite { path, pid, file });
    }
    false
}

/// The answer side of the execs held for rule K: a duplicate of the group
/// descriptor, so an answer never lands on a closed or reused descriptor
/// number. [`Self::close`] drops it when the monitor stops; answers after
/// that are skipped (the kernel allows every held event of a closed group).
struct FanotifyEvents {
    group: parking_lot::RwLock<Option<OwnedFd>>,
}

impl FanotifyEvents {
    fn dup_of(fanotify_fd: i32) -> Result<Self> {
        // SAFETY: fcntl(F_DUPFD_CLOEXEC) on a descriptor this monitor owns; the
        // result is a new descriptor or -1.
        let fd = unsafe { libc::fcntl(fanotify_fd, libc::F_DUPFD_CLOEXEC, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).context("duplicate the fanotify descriptor");
        }
        // SAFETY: `fd` was just returned by fcntl and is owned by nothing else.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        Ok(Self {
            group: parking_lot::RwLock::new(Some(owned)),
        })
    }

    fn close(&self) {
        drop(self.group.write().take());
    }
}

impl ExecEvents for FanotifyEvents {
    fn respond(&self, event: &std::fs::File, allow: bool) {
        if let Some(group) = self.group.read().as_ref() {
            write_response(group.as_raw_fd(), event.as_raw_fd(), allow);
        }
    }

    fn path(&self, event: &std::fs::File) -> Option<PathBuf> {
        fd_to_path(event.as_raw_fd())
    }
}

// ── descriptor limit ────────────────────────────────────────────────────────

/// The soft limit on open descriptors the monitor asks for.
const FD_SOFT_WANTED: libc::rlim_t = 65_536;

/// Raises this process's soft limit on open descriptors to the hard limit,
/// at most [`FD_SOFT_WANTED`], and returns the soft limit in force.
///
/// Default protection holds a descriptor for every program, link and map of
/// its objects (several hundred), and one fanotify read can return
/// [`BATCH_EVENTS`] events with a descriptor each. A monitor started from a
/// shell, whose soft limit is 1024, ran out (EMFILE on the fanotify read)
/// within two minutes of its start. The shipped unit sets `LimitNOFILE`
/// itself.
///
/// # Errors
///
/// The `getrlimit` or `setrlimit` error.
pub fn raise_fd_limit() -> std::io::Result<u64> {
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes the rlimit it is given, which lives on this stack.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut lim) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let wanted = lim.rlim_max.min(FD_SOFT_WANTED);
    if lim.rlim_cur >= wanted {
        return Ok(lim.rlim_cur);
    }
    lim.rlim_cur = wanted;
    // SAFETY: setrlimit reads the rlimit it is given, which lives on this stack.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const lim) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(wanted)
}

/// The path of an in-scope event to pass on, or, when it could not be read,
/// an empty path and the file itself (N2), with a rate-limited warning.
///
/// Called after the event is answered (rule S1): a duplicate of the event
/// descriptor, as the hash already takes, and an allocation. `None` for the
/// file when [`MAX_HELD_FILES`] are held or the duplicate fails; the event is
/// still passed on, so a write still counts for the ransomware detector.
fn path_or_file(
    path: Option<PathBuf>,
    fd: i32,
    post: &Post<'_>,
    kind: &'static str,
    pid: u32,
    mount: Option<EventMount>,
) -> (PathBuf, Option<EventFile>) {
    if let Some(path) = path {
        return (path, None);
    }
    let file = if fd < 0 {
        None
    } else {
        // SAFETY: fd is the event fd the kernel handed over for this event
        // (not -1); the reader closes it only after the event is processed,
        // which outlives this borrow. try_hold duplicates it
        // (F_DUPFD_CLOEXEC), so the event fd itself is not closed here.
        EventFile::try_hold(unsafe { BorrowedFd::borrow_raw(fd) }, post.held_files, MAX_HELD_FILES)
    };
    warn_unresolved(kind, pid, mount, file.is_some());
    (PathBuf::new(), file)
}

/// An in-scope event whose path could not be read, after it was answered.
fn warn_unresolved(kind: &'static str, pid: u32, mount: Option<EventMount>, scanned: bool) {
    if let Some(suppressed) = UNRESOLVED_PATHS.allow() {
        tracing::warn!(
            kind,
            pid,
            mount_id = ?mount.map(|m| m.id),
            scanned,
            suppressed,
            "fanotify: the path of an event could not be read; a program start was still checked by hash, and \
             the file is passed on to be scanned through its descriptor unless too many are held (scanned = \
             false)"
        );
    }
}

// ── FanotifyMonitor ─────────────────────────────────────────────────────────

/// Callback that receives a SHA-256 hash and returns `true` when the file is
/// known-malicious.
///
/// Used by the fanotify event loop to perform a synchronous
/// fast-path check before allowing an execution to proceed.
///
/// Contract (P002 batch 4g-F1 round 2, rule S1): it runs on the fanotify
/// reader thread, the only thread that answers permission events, so it must
/// not open or execute files and must not wait on other service threads. An
/// open would raise a permission event that only this thread can answer. Open
/// what it reads (the signature database) before the monitor starts.
pub type HashChecker = Arc<dyn Fn(&[u8]) -> bool + Send + Sync>;

/// Fault the reader loop acts on at its next iteration. Tests only (feature
/// `test-hooks`).
#[cfg(feature = "test-hooks")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReaderFault {
    /// Behave as on a read error other than `EAGAIN`/`EINTR`: leave the loop.
    ReadError,
    /// Panic inside the reader thread.
    Panic,
    /// At the next permission event, of any process, sleep forever: do not
    /// answer it and keep the stamp (a wedge, not a death). Since L2-M the
    /// only permission event is a program start, so a test raises one with an
    /// exec on a marked file system. The `sd` binary of a test build arms it
    /// with `PRX_SD_TEST_READER_FAULT=hang`.
    Hang,
}

#[cfg(feature = "test-hooks")]
impl ReaderFault {
    const NONE: u8 = 0;
    const READ_ERROR: u8 = 1;
    const PANIC: u8 = 2;
    const HANG: u8 = 3;

    const fn code(self) -> u8 {
        match self {
            Self::ReadError => Self::READ_ERROR,
            Self::Panic => Self::PANIC,
            Self::Hang => Self::HANG,
        }
    }
}

/// What the reader thread shares besides the fd and the channel.
struct ReaderContext {
    running: Arc<AtomicBool>,
    hash_checker: Option<HashChecker>,
    /// Rule K (B0-L10): every foreign exec goes to the gate.
    rule_k: Option<RuleKLink>,
    /// The service's thread group and the published spawner and workers.
    own: Arc<OwnProcesses>,
    /// The `sd` binary worker spawns exec, when it passed the install trust
    /// boundary.
    self_binary: Option<Arc<SelfBinary>>,
    /// Exec and close-write events the channel could not take (L0 2.5).
    post_dropped: Arc<AtomicU64>,
    /// The configured roots: the event filter when the kernel cannot name an
    /// event's mount.
    scope: Arc<RootScope>,
    /// The event filter by mount id, replaced by the control thread on every
    /// mount table; the reader takes one snapshot per batch.
    scope_map: Arc<Mutex<Arc<ScopeMap>>>,
    /// The event files posted events hold (N2).
    held_files: Arc<AtomicUsize>,
    #[cfg(feature = "test-hooks")]
    fault: Arc<AtomicU8>,
}

/// Act on an injected fault: `true` means leave the loop as on a read error.
#[cfg(feature = "test-hooks")]
fn take_injected_fault(fault: &AtomicU8) -> bool {
    let code = fault.load(Ordering::Acquire);
    if !matches!(code, ReaderFault::READ_ERROR | ReaderFault::PANIC)
        || fault
            .compare_exchange(code, ReaderFault::NONE, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return false;
    }
    if code == ReaderFault::READ_ERROR {
        tracing::error!("fanotify read error: injected fault");
        return true;
    }
    // A test asked for a panic in the reader thread.
    #[allow(clippy::panic)]
    {
        panic!("fanotify reader: injected panic")
    }
}

/// The `Hang` fault: never returns, never drops the stamp.
#[cfg(feature = "test-hooks")]
fn hang_if_injected(fault: &AtomicU8) {
    if fault.load(Ordering::Acquire) == ReaderFault::HANG {
        tracing::error!("fanotify reader: injected hang");
        loop {
            std::thread::sleep(std::time::Duration::from_secs(3600));
        }
    }
}

/// Linux-specific file system monitor using the fanotify API.
///
/// Requires `CAP_SYS_ADMIN` capability or root privileges. Program starts are
/// permission events, so the monitor can deny one before it runs; writes are
/// reported when the file is closed.
///
/// Coverage (P010 L0 2.2, batch L2-M): every file system mounted at or below
/// each path given to `start` is marked, one filesystem mark per superblock,
/// minus a skip list and FUSE; a control thread marks file systems mounted
/// later, marks the others again and forgets unmounted ones. Events outside
/// the given paths are not passed on.
pub struct FanotifyMonitor {
    fanotify_fd: Option<i32>,
    tx: mpsc::Sender<FileEvent>,
    rx: mpsc::Receiver<FileEvent>,
    running: Arc<AtomicBool>,
    event_loop_handle: Option<std::thread::JoinHandle<()>>,
    hash_checker: Option<HashChecker>,
    /// Rule K (B0-L10), set before `start`.
    rule_k: Option<Arc<RuleKGate>>,
    /// The answer side of held execs, while running.
    exec_events: Option<Arc<FanotifyEvents>>,
    /// Liveness of the reader thread, after `start`.
    liveness: Option<SourceLiveness>,
    /// The processes whose events the pre-pass handles (P010 L0 section 4).
    own: Arc<OwnProcesses>,
    /// The `sd` binary whose exec the pre-pass allows; set before `start`.
    self_binary: Option<Arc<SelfBinary>>,
    /// Exec and close-write events the channel could not take.
    post_dropped: Arc<AtomicU64>,
    /// Mark network file systems too (`realtime.network_fs`).
    network_fs: bool,
    /// Where the control thread writes the coverage record; shared with it,
    /// so it can be set after `start`.
    coverage_file: Arc<Mutex<Option<PathBuf>>>,
    /// The current coverage record, kept by the control thread.
    coverage: Arc<Mutex<Option<CoverageRecord>>>,
    /// The reader's event filter, kept by the control thread.
    scope_map: Arc<Mutex<Arc<ScopeMap>>>,
    /// The control thread, after `start`.
    control: Option<marks::ControlHandle>,
    /// Liveness of the control thread, after `start`.
    control_liveness: Option<SourceLiveness>,
    /// Tells the control thread to end.
    control_stop: Arc<AtomicBool>,
    #[cfg(feature = "test-hooks")]
    fault: Arc<AtomicU8>,
    /// Makes the control thread hang (tests).
    #[cfg(feature = "test-hooks")]
    control_hang: Arc<AtomicBool>,
}

impl FanotifyMonitor {
    /// Create a new `FanotifyMonitor`.
    pub fn new(channel_capacity: usize) -> Self {
        Self::build(channel_capacity, None)
    }

    fn build(channel_capacity: usize, hash_checker: Option<HashChecker>) -> Self {
        let (tx, rx) = mpsc::channel(channel_capacity);
        Self {
            fanotify_fd: None,
            tx,
            rx,
            running: Arc::new(AtomicBool::new(false)),
            event_loop_handle: None,
            hash_checker,
            rule_k: None,
            exec_events: None,
            liveness: None,
            own: Arc::new(OwnProcesses::new()),
            self_binary: None,
            post_dropped: Arc::new(AtomicU64::new(0)),
            network_fs: false,
            coverage_file: Arc::new(Mutex::new(None)),
            coverage: Arc::new(Mutex::new(None)),
            scope_map: Arc::new(Mutex::new(Arc::new(ScopeMap::default()))),
            control: None,
            control_liveness: None,
            control_stop: Arc::new(AtomicBool::new(false)),
            #[cfg(feature = "test-hooks")]
            fault: Arc::new(AtomicU8::new(ReaderFault::NONE)),
            #[cfg(feature = "test-hooks")]
            control_hang: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Create a new `FanotifyMonitor` with a synchronous hash-check callback.
    ///
    /// The `checker` receives a SHA-256 digest (32 bytes) and must return
    /// `true` when the hash matches a known-malicious file.  It is invoked
    /// inside the fanotify event loop for every `FAN_OPEN_EXEC_PERM` event
    /// **before** the kernel is told to allow or deny the execution.
    pub fn with_hash_checker(channel_capacity: usize, checker: HashChecker) -> Self {
        Self::build(channel_capacity, Some(checker))
    }

    /// Mark network file systems (`nfs`, `cifs`, ...) too, before `start`
    /// (`realtime.network_fs`, L0 2.2). Off by default: they are skipped and
    /// reported as skipped.
    pub fn set_network_fs(&mut self, network_fs: bool) -> Result<()> {
        if self.running.load(Ordering::Acquire) {
            anyhow::bail!("realtime.network_fs is set before the fanotify monitor starts");
        }
        self.network_fs = network_fs;
        Ok(())
    }

    /// Write the coverage record to `path`, before or after `start`. Only
    /// the service instance gives one: the root monitor that holds the
    /// status socket, with [`crate::coverage::COVERAGE_FILE`] (L2-M security
    /// check F6). The control thread writes the file within a poll interval,
    /// replaces it by rename (mode 0644) after every change of the marks and
    /// every [`crate::coverage::HEARTBEAT_INTERVAL_SECS`], and `stop` removes
    /// it when this process wrote it. Its directory is created (mode 0755)
    /// when absent and must belong to this process's user, closed to group
    /// and others. `None` (the default): the record is kept in memory only
    /// ([`Self::coverage`]).
    pub fn set_coverage_file(&self, path: Option<PathBuf>) {
        *self.coverage_file.lock() = path;
    }

    /// The current coverage record: the file systems marked, skipped and
    /// excluded (with the rule) and failed. `None` before `start`.
    pub fn coverage(&self) -> Option<CoverageRecord> {
        self.coverage.lock().clone()
    }

    /// Liveness of the control thread, after `start`: stamped on every loop,
    /// dead when the thread ends. The service guard watches it next to the
    /// reader's ([`FileSystemMonitor::liveness`]).
    pub fn control_liveness(&self) -> Option<SourceLiveness> {
        self.control_liveness.clone()
    }

    /// Return a mutable reference to the event receiver for draining events.
    pub const fn event_receiver_mut(&mut self) -> &mut mpsc::Receiver<FileEvent> {
        &mut self.rx
    }

    /// Exec and close-write events dropped because the channel was full.
    ///
    /// `post_dropped`, L0 2.5: files written or started that the monitor did
    /// not get to scan.
    pub fn post_dropped(&self) -> u64 {
        self.post_dropped.load(Ordering::Relaxed)
    }

    /// The set the worker pool publishes the spawner and its workers in
    /// (P010 L0 section 4); the reader's pre-pass reads it.
    pub fn own_processes(&self) -> Arc<OwnProcesses> {
        Arc::clone(&self.own)
    }

    /// Record the `sd` binary that worker spawns exec, before `start` (before
    /// `fanotify_init`).
    ///
    /// An exec whose event fd has its identity is allowed by the pre-pass and
    /// never cached, so workers can always be re-spawned. The caller checks the
    /// install trust boundary first.
    pub fn set_self_binary(&mut self, binary: SelfBinary) -> Result<()> {
        if self.running.load(Ordering::Acquire) {
            anyhow::bail!("the sd binary identity is recorded before the fanotify monitor starts");
        }
        self.self_binary = Some(Arc::new(binary));
        Ok(())
    }

    /// Hand every exec of another process to the rule K gate (B0-L10)
    /// instead of answering it on the reader; set before `start`. The hash
    /// checker, if any, is then unused: the gate's scan includes the full hash
    /// lookup.
    pub fn set_rule_k(&mut self, gate: Arc<RuleKGate>) -> Result<()> {
        if self.running.load(Ordering::Acquire) {
            anyhow::bail!("the rule K gate is installed before the fanotify monitor starts");
        }
        self.rule_k = Some(gate);
        Ok(())
    }

    /// Make the reader loop act on `fault` at its next iteration. Tests only
    /// (feature `test-hooks`).
    #[cfg(feature = "test-hooks")]
    pub fn inject_reader_fault(&self, fault: ReaderFault) {
        self.fault.store(fault.code(), Ordering::Release);
    }

    /// Make the control thread hang, before its first mark set when called
    /// before `start`, else at its next loop: it stops stamping, marking and
    /// writing until the monitor stops. Tests only (feature `test-hooks`).
    #[cfg(feature = "test-hooks")]
    pub fn inject_control_hang(&self) {
        self.control_hang.store(true, Ordering::Release);
    }

    /// Start the event processing loop in a background thread that owns the
    /// source stamp: any exit of the loop (read error, panic, stop) marks the
    /// source dead.
    fn spawn_event_loop(
        fanotify_fd: i32,
        tx: mpsc::Sender<FileEvent>,
        context: ReaderContext,
    ) -> Result<(std::thread::JoinHandle<()>, SourceLiveness)> {
        spawn_reader("fanotify-loop", true, move |stamp| {
            run_event_loop(fanotify_fd, &tx, &context, &stamp);
            tracing::debug!("fanotify event loop exiting");
        })
        .context("failed to spawn fanotify event loop thread")
    }

    /// Stop the control thread first (the reader still answers the events
    /// its last record write raises), then the reader: clear the running
    /// flag, close the group fd and, with `join_reader`, join the reader.
    /// Then remove the coverage record this process wrote; with the group
    /// closed, that raises no event.
    fn halt(&mut self, join_reader: bool) {
        self.control_stop.store(true, Ordering::Release);
        if let Some(control) = self.control.take()
            && !control.join_bounded(marks::CONTROL_JOIN_BOUND)
        {
            tracing::warn!("fanotify control thread did not stop in time; closing the group without it");
        }
        self.running.store(false, Ordering::Release);
        // The duplicate first: with every descriptor of the group closed the
        // kernel allows the execs still held.
        if let Some(events) = self.exec_events.take() {
            events.close();
        }
        if let Some(fd) = self.fanotify_fd.take() {
            // SAFETY: fd is a valid fanotify fd obtained from fanotify_init.
            // We take() it to ensure it is closed exactly once.
            unsafe {
                libc::close(fd);
            }
        }
        if join_reader && let Some(handle) = self.event_loop_handle.take() {
            let _ = handle.join();
        }
        let coverage_file = self.coverage_file.lock().clone();
        if let Some(path) = coverage_file {
            marks::remove_record(&path);
        }
    }
}

/// One event of a batch read from the fanotify fd.
fn event_at(buf: &[u8], offset: usize, total: usize) -> Option<FanotifyEventMetadata> {
    if offset + FAN_EVENT_METADATA_LEN > total || total > buf.len() {
        return None;
    }
    // SAFETY: offset + FAN_EVENT_METADATA_LEN <= total <= buf.len(), so the
    // read stays inside buf. read_unaligned because the byte buffer's natural
    // alignment is 1 while FanotifyEventMetadata contains u64 fields.
    let meta = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<FanotifyEventMetadata>()) };
    if meta.vers != FANOTIFY_METADATA_VERSION {
        tracing::warn!("unexpected fanotify metadata version: {}", meta.vers);
        return None;
    }
    let event_len = meta.event_len as usize;
    if event_len < FAN_EVENT_METADATA_LEN || offset + event_len > total {
        return None;
    }
    Some(meta)
}

/// The events of one batch, in order.
fn events(buf: &[u8], total: usize) -> impl Iterator<Item = FanotifyEventMetadata> + '_ {
    let mut offset = 0usize;
    std::iter::from_fn(move || {
        let meta = event_at(buf, offset, total)?;
        offset += meta.event_len as usize;
        Some(meta)
    })
}

const fn is_permission(mask: u64) -> bool {
    mask & (FAN_OPEN_PERM | FAN_ACCESS_PERM | FAN_OPEN_EXEC_PERM) != 0
}

/// Close the fd of an event exactly once.
fn close_event_fd(fd: i32) {
    // SAFETY: fd is a valid fd provided by the kernel via fanotify for this
    // event, and every caller closes it exactly once.
    unsafe {
        libc::close(fd);
    }
}

static OVERFLOW_WARNINGS: LogLimiter = LogLimiter::new();
static WORKER_EXEC_DENIALS: LogLimiter = LogLimiter::new();

/// What the pre-pass does with one event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrePass {
    /// Answer ALLOW when it is a permission event, close its fd, emit
    /// nothing.
    Allow,
    /// Answer DENY, close its fd, emit nothing, log: an exec by a published
    /// worker.
    DenyWorkerExec,
    /// Leave it for the second pass.
    Pass,
}

/// The pre-pass rules, in their order (P010 L0 2.3 and section 4):
///
/// 1. the service's own thread group: ALLOW, not emitted (4g-F1 rule S2);
/// 2. a published worker's `FAN_OPEN_EXEC_PERM`: DENY (a worker never execs
///    after `Ready`); any other event of a published worker or the spawner
///    (`CLOSE_WRITE` of spill files, their opens): ALLOW, not emitted;
/// 3. a `FAN_OPEN_EXEC_PERM` whose event fd is the recorded `sd` binary:
///    ALLOW, not cached, not emitted.
///
/// `is_self_binary` (an `fstat` of the event fd) is asked only for rule 3.
fn pre_pass(origin: Origin, mask: u64, is_self_binary: impl FnOnce() -> bool) -> PrePass {
    let exec = mask & FAN_OPEN_EXEC_PERM != 0;
    match (origin, exec) {
        (Origin::Service, _) | (Origin::Worker | Origin::Spawner, false) => PrePass::Allow,
        (Origin::Worker, true) => PrePass::DenyWorkerExec,
        (Origin::Spawner | Origin::Other, true) => {
            if is_self_binary() {
                PrePass::Allow
            } else {
                PrePass::Pass
            }
        }
        (Origin::Other, false) => PrePass::Pass,
    }
}

static SELF_BINARY_MODIFIED: LogLimiter = LogLimiter::new();

/// Pre-pass rule 3: how the event fd compares with the recorded `sd` binary.
///
/// P010 L0 amendment L1-A1, 11.1. Only [`SelfMatch::Same`] is allowed. The
/// recorded inode written in place (size or modification time changed) goes to
/// the second pass like any other exec, which answers it and then says so
/// ([`warn_self_binary_modified`]).
fn self_binary_match(binary: Option<&SelfBinary>, fd: i32) -> SelfMatch {
    binary.map_or(SelfMatch::Other, |b| b.check_fd(fd))
}

/// The warning for an exec of the recorded `sd` binary written in place.
///
/// At most once per 10 s. Called by the second pass only after that event has
/// been answered: a log line takes a lock, allocates and can block, so it never
/// runs before an answer (audit F3, rule S1).
fn warn_self_binary_modified() {
    if let Some(suppressed) = SELF_BINARY_MODIFIED.allow() {
        tracing::warn!(
            suppressed,
            "the running sd binary was modified in place; its program starts are checked like any other \
             until the service restarts"
        );
    }
}

/// One event of the current batch, with what the pre-pass found.
///
/// `done`: the pre-pass answered and closed it. `self_modified`: an exec of the
/// recorded `sd` binary written in place, warned about after the second pass
/// answers it.
#[derive(Clone, Copy)]
struct Pending {
    meta: FanotifyEventMetadata,
    done: bool,
    self_modified: bool,
}

impl Pending {
    const fn new(meta: FanotifyEventMetadata) -> Self {
        Self {
            meta,
            done: false,
            self_modified: false,
        }
    }
}

/// The pre-pass over one batch.
///
/// Every event its rules cover is answered, closed and marked done. Loads of
/// atomics and, for exec events only, one `fstat` of the event fd: no lock, no
/// allocation, no open, no log line before an answer (rule S1). An exec of the
/// recorded binary written in place is only marked; the second pass warns after
/// answering it.
fn run_pre_pass(fanotify_fd: i32, batch: &mut [Pending], context: &ReaderContext) {
    for pending in batch.iter_mut().filter(|p| p.meta.fd >= 0) {
        let meta = pending.meta;
        let origin = context.own.classify(meta.pid.cast_unsigned());
        let mut matched = SelfMatch::Other;
        let decision = pre_pass(origin, meta.mask, || {
            matched = self_binary_match(context.self_binary.as_deref(), meta.fd);
            matched == SelfMatch::Same
        });
        match decision {
            PrePass::Pass => {
                pending.self_modified = matched == SelfMatch::ModifiedInPlace;
                continue;
            }
            PrePass::Allow => {
                if is_permission(meta.mask) {
                    #[cfg(feature = "test-hooks")]
                    hang_if_injected(&context.fault);
                    write_response(fanotify_fd, meta.fd, true);
                }
            }
            PrePass::DenyWorkerExec => {
                write_response(fanotify_fd, meta.fd, false);
                if let Some(suppressed) = WORKER_EXEC_DENIALS.allow() {
                    tracing::warn!(
                        pid = meta.pid,
                        suppressed,
                        "denied a program start by a published scan worker (workers never exec after Ready)"
                    );
                }
            }
        }
        close_event_fd(meta.fd);
        pending.done = true;
    }
}

/// The reader loop.
///
/// After each `read` (P002 batch 4g-F1 round 2, P010 L0 section 4):
/// - a pre-pass ([`run_pre_pass`]) answers the events of the service, its
///   spawner and its workers, and the exec of the recorded `sd` binary,
///   before anything else: they never wait behind other events, and none is
///   emitted, so the service never scans its own work again;
/// - a second pass handles the other events in order and stamps the source
///   before each one (M4), so the largest healthy gap is one exec hash plus
///   one response. Queue overflows are counted and warned about at most once
///   per 10 s; they are not a liveness failure.
///
/// Every permission event of a batch is answered exactly once, by one of
/// the two passes. The source is also stamped on every iteration, the idle
/// `EAGAIN` path included. The reader opens no file (rule S1).
fn run_event_loop(fanotify_fd: i32, tx: &mpsc::Sender<FileEvent>, context: &ReaderContext, stamp: &SourceStamp) {
    let mut buf = vec![0u8; BATCH_EVENTS * FAN_EVENT_METADATA_LEN];
    let mut batch: Vec<Pending> = Vec::with_capacity(BATCH_EVENTS);
    let mut overflows: u64 = 0;
    let post = Post {
        tx,
        dropped: &context.post_dropped,
        held_files: &context.held_files,
    };

    while context.running.load(Ordering::Relaxed) {
        stamp.stamp();
        #[cfg(feature = "test-hooks")]
        if take_injected_fault(&context.fault) {
            break;
        }

        // SAFETY: fanotify_fd is a valid fd. buf is a valid mutable buffer
        // and buf.len() is its exact capacity.
        let bytes_read = unsafe { libc::read(fanotify_fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };

        if bytes_read <= 0 {
            if !context.running.load(Ordering::Relaxed) {
                break;
            }
            // EAGAIN from non-blocking read — wait on poll(2) so incoming
            // permission events wake the reader immediately while keeping
            // liveness stamps fresh at most every 100 ms when idle.
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if errno == libc::EAGAIN || errno == libc::EINTR {
                let mut pfd = libc::pollfd {
                    fd: fanotify_fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: `pfd` is a valid single-element pollfd pointing to `fanotify_fd`.
                let _ = unsafe { libc::poll(&raw mut pfd, 1, 100) };
                continue;
            }
            tracing::error!("fanotify read error: {}", std::io::Error::last_os_error());
            break;
        }
        let total = bytes_read.cast_unsigned();

        // At most BATCH_EVENTS events fit in buf: no reallocation here.
        batch.clear();
        let mut held_in_batch = 0usize;
        batch.extend(events(&buf, total).map(Pending::new));

        run_pre_pass(fanotify_fd, &mut batch, context);

        // One snapshot of the filter for the batch: the control thread
        // replaces it, never changes it in place.
        let scope_map = Arc::clone(&*context.scope_map.lock());

        // Second pass: everything else, one stamp per event.
        for pending in &batch {
            stamp.stamp();
            let meta = pending.meta;
            if meta.mask & FAN_Q_OVERFLOW != 0 {
                overflows = overflows.saturating_add(1);
                if let Some(suppressed) = OVERFLOW_WARNINGS.allow() {
                    tracing::warn!(
                        overflows,
                        suppressed,
                        "fanotify event queue overflowed; the kernel allowed events it could not queue"
                    );
                }
            }
            if pending.done || meta.fd < 0 {
                continue;
            }
            #[cfg(feature = "test-hooks")]
            if is_permission(meta.mask) {
                hang_if_injected(&context.fault);
            }
            let taken = process_fanotify_event(
                fanotify_fd,
                &meta,
                (scope_map.as_ref(), context.scope.as_ref()),
                context.hash_checker.as_ref(),
                context.rule_k.as_ref().map(|link| (link, &mut held_in_batch)),
                &post,
            );
            if !taken {
                close_event_fd(meta.fd);
            }
            if pending.self_modified {
                warn_self_binary_modified();
            }
        }
    }
}

#[async_trait]
impl FileSystemMonitor for FanotifyMonitor {
    async fn start(&mut self, paths: &[PathBuf]) -> Result<()> {
        if self.running.load(Ordering::Acquire) {
            anyhow::bail!("fanotify monitor is already running");
        }

        // The roots as mountinfo and the event paths name them: absolute,
        // links resolved. Before fanotify_init, so no mark exists yet.
        let mut roots = Vec::with_capacity(paths.len());
        for path in paths {
            let root =
                std::fs::canonicalize(path).with_context(|| format!("failed to mark path: {}", path.display()))?;
            roots.push(root.into_os_string().into_vec());
        }
        let scope = Arc::new(RootScope::new(roots));

        // Initialize fanotify with content class (for permission events) and non-blocking.
        let flags = FAN_CLASS_CONTENT | FAN_CLOEXEC | FAN_NONBLOCK;
        let fd =
            fanotify_init(flags, EVENT_F_FLAGS).context("failed to initialize fanotify (requires CAP_SYS_ADMIN)")?;
        let mode = marks::probe_mark_mode(fd);
        if mode == MarkMode::Mount {
            tracing::warn!(
                "fanotify: the kernel has no FAN_MARK_FILESYSTEM (before Linux 4.20); marking each mount instead"
            );
        }

        self.fanotify_fd = Some(fd);
        self.running.store(true, Ordering::Release);
        self.control_stop = Arc::new(AtomicBool::new(false));
        // Single start (L2-M security re-check N5): the product starts each
        // monitor once. `coverage` and `scope_map` are shared across starts,
        // so a control thread of an earlier start that is still blocked in a
        // mark could, when it wakes, publish its map and record into this
        // start's before it sees its stop flag. A monitor that is restarted
        // needs a fresh pair per start, as `control_stop` already is.
        *self.coverage.lock() = None;
        *self.scope_map.lock() = Arc::new(ScopeMap::default());

        #[cfg(feature = "test-hooks")]
        if std::env::var_os("PRX_SD_TEST_READER_FAULT").is_some_and(|v| v == "hang") {
            self.fault.store(ReaderFault::HANG, Ordering::Release);
            tracing::warn!("fanotify reader: test hook armed (hang)");
        }

        let rule_k = match &self.rule_k {
            Some(gate) => {
                let events = Arc::new(FanotifyEvents::dup_of(fd)?);
                self.exec_events = Some(Arc::clone(&events));
                let events: Arc<dyn ExecEvents> = events;
                Some((Arc::clone(gate), events))
            }
            None => None,
        };
        let context = ReaderContext {
            running: self.running.clone(),
            hash_checker: self.hash_checker.clone(),
            rule_k,
            own: Arc::clone(&self.own),
            self_binary: self.self_binary.clone(),
            post_dropped: Arc::clone(&self.post_dropped),
            scope: Arc::clone(&scope),
            scope_map: Arc::clone(&self.scope_map),
            held_files: Arc::new(AtomicUsize::new(0)),
            #[cfg(feature = "test-hooks")]
            fault: Arc::clone(&self.fault),
        };
        let (handle, liveness) = match Self::spawn_event_loop(fd, self.tx.clone(), context) {
            Ok(spawned) => spawned,
            Err(e) => {
                self.halt(false);
                return Err(e);
            }
        };
        self.event_loop_handle = Some(handle);
        self.liveness = Some(liveness);

        // The control thread places every mark (L0 2.2); the reader, already
        // running, answers the events its record writes raise.
        let (initial_tx, initial_rx) = tokio::sync::oneshot::channel();
        let config = marks::ControlConfig {
            group_fd: fd,
            scope: Arc::clone(&scope),
            network_fs: self.network_fs,
            mask: MARK_MASK,
            mode,
            coverage_file: Arc::clone(&self.coverage_file),
            stop: Arc::clone(&self.control_stop),
            coverage: Arc::clone(&self.coverage),
            scope_map: Arc::clone(&self.scope_map),
            #[cfg(feature = "test-hooks")]
            hang: Arc::clone(&self.control_hang),
        };
        match marks::spawn_control(config, initial_tx) {
            Ok((control, liveness)) => {
                self.control = Some(control);
                self.control_liveness = Some(liveness);
            }
            Err(e) => {
                self.halt(true);
                return Err(e).context("failed to spawn fanotify control thread");
            }
        }
        // Bounded (L2-M security check M3): a control thread that hangs on
        // its first mark set fails the start, so the service manager
        // restarts the service instead of waiting for ever.
        let initial = tokio::time::timeout(CONTROL_START_BOUND, initial_rx).await.map_or_else(
            |_| {
                Err(format!(
                    "the fanotify control thread did not finish marking within {} s",
                    CONTROL_START_BOUND.as_secs()
                ))
            },
            |answer| answer.unwrap_or_else(|_| Err("the fanotify control thread ended before marking".to_owned())),
        );
        if let Err(reason) = initial {
            self.halt(true);
            anyhow::bail!("fanotify: {reason}");
        }

        let (marked, skipped, failed) = self
            .coverage()
            .map_or((0, 0, 0), |c| (c.marked.len(), c.skipped.len(), c.failed.len()));
        tracing::info!(paths = paths.len(), marked, skipped, failed, "fanotify monitor started");

        Ok(())
    }

    async fn stop(&mut self) -> Result<()> {
        self.halt(true);
        tracing::info!("fanotify monitor stopped");
        Ok(())
    }

    fn event_receiver(&self) -> &mpsc::Receiver<FileEvent> {
        &self.rx
    }

    fn supports_blocking(&self) -> bool {
        true
    }

    fn respond(&self, event_fd: i32, allow: bool) {
        if let Some(fd) = self.fanotify_fd {
            write_response(fd, event_fd, allow);
        }
    }

    fn liveness(&self) -> Option<SourceLiveness> {
        self.liveness.clone()
    }
}

impl Default for FanotifyMonitor {
    fn default() -> Self {
        Self::new(4096)
    }
}

/// Compute the SHA-256 hash of the file behind an event fd.
///
/// Reads the event fd itself through a `dup` with `pread` from offset 0, and
/// never reopens the file (P002 batch 4g-F1 round 2, M2): a reopen through
/// `/proc/self/fd` raises a permission event that only the calling reader
/// thread could answer. The event fd carries `FMODE_NONOTIFY`, so its reads
/// raise nothing. Returns `None` if the file cannot be read, exceeds
/// 128 MiB, or takes longer than 5 seconds (e.g. a stalled network mount).
fn hash_file_from_fd(fd: i32) -> Option<[u8; 32]> {
    const MAX_HASH_BYTES: u64 = 128 * 1024 * 1024; // 128 MiB
    const HASH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

    // SAFETY: fd is the event fd the kernel handed over for this event; the
    // caller keeps it open until the event is processed, which outlives this
    // borrow. try_clone_to_owned duplicates it (F_DUPFD_CLOEXEC), so the
    // event fd itself is never closed here.
    let file = std::fs::File::from(unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned().ok()?);
    let mut hasher = Sha256::new();
    let mut read_buf = [0u8; 8192];
    let deadline = Instant::now() + HASH_TIMEOUT;
    let mut total_read: u64 = 0;

    loop {
        if Instant::now() > deadline {
            tracing::warn!(fd, "hash_file_from_fd: timed out after 5s");
            return None;
        }
        if total_read > MAX_HASH_BYTES {
            tracing::warn!(fd, total_read, "hash_file_from_fd: exceeded 128 MiB limit");
            return None;
        }
        let n = file.read_at(&mut read_buf, total_read).ok()?;
        if n == 0 {
            break;
        }
        total_read += n as u64;
        // n is bounded by read_buf.len() (8192) from the read_at() call above.
        if let Some(slice) = read_buf.get(..n) {
            hasher.update(slice);
        }
    }
    let result = hasher.finalize();
    Some(result.into())
}

impl Drop for FanotifyMonitor {
    fn drop(&mut self) {
        // The reader is not joined here: a wedged reader must not hold the
        // dropping thread.
        self.halt(false);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    const OPEN_PERM: u64 = FAN_OPEN_PERM;
    /// A program start as the kernel reports it with the L2-M mask (no
    /// `FAN_OPEN_PERM`).
    const EXEC_PERM: u64 = FAN_OPEN_EXEC_PERM;

    /// P010 L0 2.3 pre-pass, rules 1 to 3 in their order.
    #[test]
    fn pre_pass_rules_follow_design_order() {
        let never = || panic!("identity asked outside rule 3");
        // Rule 1: the service, whatever the event.
        for mask in [OPEN_PERM, EXEC_PERM, FAN_CLOSE_WRITE] {
            assert_eq!(pre_pass(Origin::Service, mask, never), PrePass::Allow, "{mask:#x}");
        }
        // Rule 2: a worker's exec is denied, even of the sd binary.
        assert_eq!(pre_pass(Origin::Worker, EXEC_PERM, never), PrePass::DenyWorkerExec);
        for mask in [OPEN_PERM, FAN_CLOSE_WRITE] {
            assert_eq!(pre_pass(Origin::Worker, mask, never), PrePass::Allow, "{mask:#x}");
            assert_eq!(pre_pass(Origin::Spawner, mask, never), PrePass::Allow, "{mask:#x}");
        }
        // Rule 3: the recorded binary's exec, by anyone but a worker.
        assert_eq!(pre_pass(Origin::Other, EXEC_PERM, || true), PrePass::Allow);
        assert_eq!(pre_pass(Origin::Spawner, EXEC_PERM, || true), PrePass::Allow);
        assert_eq!(pre_pass(Origin::Other, EXEC_PERM, || false), PrePass::Pass);
        assert_eq!(pre_pass(Origin::Spawner, EXEC_PERM, || false), PrePass::Pass);
        // Everything else goes to the second pass.
        for mask in [OPEN_PERM, FAN_CLOSE_WRITE] {
            assert_eq!(pre_pass(Origin::Other, mask, never), PrePass::Pass, "{mask:#x}");
        }
    }

    fn record(mask: u64, fd: i32, pid: i32) -> Vec<u8> {
        let meta = FanotifyEventMetadata {
            event_len: u32::try_from(FAN_EVENT_METADATA_LEN).unwrap(),
            vers: FANOTIFY_METADATA_VERSION,
            reserved: 0,
            metadata_len: u16::try_from(FAN_EVENT_METADATA_LEN).unwrap(),
            mask,
            fd,
            pid,
        };
        // SAFETY: FanotifyEventMetadata is repr(C) plain data; the slice
        // covers exactly its bytes and lives as long as `meta`.
        let bytes = unsafe { std::slice::from_raw_parts((&raw const meta).cast::<u8>(), FAN_EVENT_METADATA_LEN) };
        bytes.to_vec()
    }

    /// The pre-pass marks exactly the events it closed.
    ///
    /// Those are the service's and a published worker's; a foreign event and an
    /// overflow record (no fd) are left to the second pass. `CLOSE_WRITE` needs
    /// no response, so the records carry dup'd descriptors of a scratch file
    /// and no group fd.
    #[test]
    fn pre_pass_marks_only_events_it_answers() {
        use std::os::fd::IntoRawFd as _;
        let own = Arc::new(OwnProcesses::new());
        own.publish_worker(0, 4242).unwrap();
        let context = ReaderContext {
            running: Arc::new(AtomicBool::new(true)),
            hash_checker: None,
            rule_k: None,
            own,
            self_binary: None,
            post_dropped: Arc::new(AtomicU64::new(0)),
            scope: Arc::new(RootScope::new([b"/".to_vec()])),
            scope_map: Arc::new(Mutex::new(Arc::new(ScopeMap::default()))),
            held_files: Arc::new(AtomicUsize::new(0)),
            #[cfg(feature = "test-hooks")]
            fault: Arc::new(AtomicU8::new(ReaderFault::NONE)),
        };
        let me = i32::try_from(std::process::id()).unwrap();
        let scratch = tempfile::tempfile().unwrap();
        let dup = || scratch.try_clone().unwrap().into_raw_fd();
        let foreign_fd = dup();
        let mut buf = Vec::new();
        buf.extend(record(FAN_Q_OVERFLOW, -1, 0));
        buf.extend(record(FAN_CLOSE_WRITE, dup(), me));
        buf.extend(record(FAN_CLOSE_WRITE, dup(), 4242));
        buf.extend(record(FAN_CLOSE_WRITE, foreign_fd, 4243));
        let mut batch: Vec<Pending> = events(&buf, buf.len()).map(Pending::new).collect();
        run_pre_pass(-1, &mut batch, &context);
        let done: Vec<bool> = batch.iter().map(|p| p.done).collect();
        assert_eq!(done, [false, true, true, false]);
        close_event_fd(foreign_fd);
    }

    /// L1-A1 11.2: an open permission event is answered and nothing is
    /// passed on; an exec and a close-write are. L2-M no longer asks for
    /// open permission events; one that still arrives is answered.
    #[test]
    fn fanotify_open_perm_is_answered_and_not_emitted() {
        use std::os::fd::IntoRawFd as _;
        assert_eq!(emit_kind(OPEN_PERM), Emit::Nothing);
        assert!(is_permission(OPEN_PERM), "an open permission event needs an answer");
        assert_eq!(emit_kind(EXEC_PERM), Emit::Execute);
        assert_eq!(emit_kind(FAN_CLOSE_WRITE), Emit::CloseWrite);

        // Through the second pass: no group fd (the ALLOW write to -1 fails
        // and is only logged), a real event fd, a channel with room.
        let (tx, mut rx) = mpsc::channel(8);
        let dropped = AtomicU64::new(0);
        let held = Arc::new(AtomicUsize::new(0));
        let post = Post {
            tx: &tx,
            dropped: &dropped,
            held_files: &held,
        };
        let scratch = tempfile::tempfile().unwrap();
        let fd = scratch.try_clone().unwrap().into_raw_fd();
        let meta = |mask| FanotifyEventMetadata {
            event_len: u32::try_from(FAN_EVENT_METADATA_LEN).unwrap(),
            vers: FANOTIFY_METADATA_VERSION,
            reserved: 0,
            metadata_len: u16::try_from(FAN_EVENT_METADATA_LEN).unwrap(),
            mask,
            fd,
            pid: 4321,
        };
        let everything = RootScope::new([b"/".to_vec()]);
        let filter = (&ScopeMap::default(), &everything);
        process_fanotify_event(-1, &meta(OPEN_PERM), filter, None, None, &post);
        assert!(rx.try_recv().is_err(), "an open was passed on");
        process_fanotify_event(-1, &meta(FAN_CLOSE_WRITE), filter, None, None, &post);
        assert!(matches!(rx.try_recv(), Ok(FileEvent::CloseWrite { pid: 4321, .. })));
        assert_eq!(dropped.load(Ordering::Relaxed), 0);
        close_event_fd(fd);
    }

    /// L2-M (L0 2.2): a filesystem mark reports the whole superblock, so an
    /// exec or close-write outside every configured root is not passed on,
    /// and an exec there is answered without a hash. The filter is the scope
    /// map of this process's real mount table: the temporary directory's
    /// mount holds the root, so only its part below the root is in scope.
    #[test]
    fn events_outside_the_roots_are_dropped_without_a_scan() {
        use std::os::fd::IntoRawFd as _;
        use std::os::unix::ffi::OsStringExt as _;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let inside = root.join("watched");
        let outside = root.join("outside");
        std::fs::create_dir(&inside).unwrap();
        std::fs::create_dir(&outside).unwrap();
        let scope = RootScope::new([inside.clone().into_os_string().into_vec()]);
        let table = crate::coverage::parse_mountinfo(&std::fs::read("/proc/self/mountinfo").unwrap()).0;
        let map = ScopeMap::build(&table, &scope);
        let hashed = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&hashed);
        let checker: HashChecker = Arc::new(move |_: &[u8]| {
            counter.fetch_add(1, Ordering::Relaxed);
            false
        });
        let (tx, mut rx) = mpsc::channel(8);
        let dropped = AtomicU64::new(0);
        let held = Arc::new(AtomicUsize::new(0));
        let post = Post {
            tx: &tx,
            dropped: &dropped,
            held_files: &held,
        };
        let meta = |mask, fd| FanotifyEventMetadata {
            event_len: u32::try_from(FAN_EVENT_METADATA_LEN).unwrap(),
            vers: FANOTIFY_METADATA_VERSION,
            reserved: 0,
            metadata_len: u16::try_from(FAN_EVENT_METADATA_LEN).unwrap(),
            mask,
            fd,
            pid: 4321,
        };
        for (place, expect_event) in [(&outside, false), (&inside, true)] {
            let file = place.join("f");
            std::fs::write(&file, b"inert").unwrap();
            for mask in [EXEC_PERM, FAN_CLOSE_WRITE] {
                let fd = std::fs::File::open(&file).unwrap().into_raw_fd();
                process_fanotify_event(-1, &meta(mask, fd), (&map, &scope), Some(&checker), None, &post);
                close_event_fd(fd);
                let got = rx.try_recv();
                if expect_event {
                    let event = got.expect("an event inside the root was not passed on");
                    assert_eq!(event.path(), &file, "{mask:#x}");
                    assert!(event.file().is_none(), "an event with a path holds its file: {mask:#x}");
                } else {
                    assert!(got.is_err(), "an event outside the roots was passed on: {mask:#x}");
                }
            }
        }
        assert_eq!(
            hashed.load(Ordering::Relaxed),
            1,
            "only the exec inside the root is hashed"
        );
        assert_eq!(dropped.load(Ordering::Relaxed), 0);
    }

    /// L2-M security check M4 and re-check N2: an event whose path cannot be
    /// read is in scope. An exec is hashed (and would be denied on a match);
    /// both an exec and a close-write are passed on with an empty path and
    /// the file itself, which reads the same bytes; past the cap of held
    /// files the event is still passed on, without its file. Also with a
    /// mount known to hold only part of a root, an unknown mount, a mount id
    /// reused by another device, and no mount id.
    #[test]
    fn events_with_an_unreadable_path_are_passed_on_with_their_file() {
        use std::io::Write as _;
        use std::os::fd::IntoRawFd as _;
        let table = vec![crate::coverage::MountEntry {
            mount_id: 7,
            parent_id: 1,
            major: 8,
            minor: 1,
            root: b"/".to_vec(),
            mount_point: b"/".to_vec(),
            fs_type: "ext4".to_owned(),
            source: "/dev/sda1".to_owned(),
        }];
        let scope = RootScope::new([b"/home".to_vec()]);
        let map = ScopeMap::build(&table, &scope);
        let hashed = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&hashed);
        let checker: HashChecker = Arc::new(move |_: &[u8]| {
            counter.fetch_add(1, Ordering::Relaxed);
            true
        });
        let (tx, mut rx) = mpsc::channel(8);
        let dropped = AtomicU64::new(0);
        let held = Arc::new(AtomicUsize::new(0));
        let post = Post {
            tx: &tx,
            dropped: &dropped,
            held_files: &held,
        };
        let mut scratch = tempfile::tempfile().unwrap();
        scratch.write_all(b"inert").unwrap();
        let meta = |mask, fd| FanotifyEventMetadata {
            event_len: u32::try_from(FAN_EVENT_METADATA_LEN).unwrap(),
            vers: FANOTIFY_METADATA_VERSION,
            reserved: 0,
            metadata_len: u16::try_from(FAN_EVENT_METADATA_LEN).unwrap(),
            mask,
            fd,
            pid: 4321,
        };
        let mounts = [
            Some(EventMount { id: 7, device: (8, 1) }),
            Some(EventMount { id: 99, device: (8, 1) }),
            Some(EventMount { id: 7, device: (0, 31) }),
            None,
        ];
        for mount in mounts {
            for mask in [EXEC_PERM, FAN_CLOSE_WRITE] {
                let fd = scratch.try_clone().unwrap().into_raw_fd();
                let resolved = Resolved { path: None, mount };
                process_resolved(
                    -1,
                    &meta(mask, fd),
                    resolved,
                    (&map, &scope),
                    Some(&checker),
                    None,
                    &post,
                );
                close_event_fd(fd);
                let event = rx.try_recv().expect("an event without a path was not passed on");
                assert!(event.path().as_os_str().is_empty(), "{event:?}");
                assert_eq!(event.pid(), Some(4321));
                let file = event.file().expect("an event without a path came without its file");
                assert_eq!(
                    std::fs::read(file.proc_path()).unwrap(),
                    b"inert",
                    "{mount:?} {mask:#x}"
                );
                drop(event);
                assert_eq!(held.load(Ordering::Acquire), 0, "a received file was not released");
            }
        }
        assert_eq!(
            hashed.load(Ordering::Relaxed),
            4,
            "an exec without a path was not hashed"
        );

        // At the cap: passed on (the write still counts), without a file.
        held.store(MAX_HELD_FILES, Ordering::Release);
        let fd = scratch.try_clone().unwrap().into_raw_fd();
        let resolved = Resolved {
            path: None,
            mount: None,
        };
        process_resolved(
            -1,
            &meta(FAN_CLOSE_WRITE, fd),
            resolved,
            (&map, &scope),
            Some(&checker),
            None,
            &post,
        );
        close_event_fd(fd);
        let event = rx.try_recv().expect("an event past the cap was not passed on");
        assert!(
            matches!(
                event,
                FileEvent::CloseWrite {
                    pid: 4321,
                    file: None,
                    ..
                }
            ),
            "{event:?}"
        );
        assert_eq!(held.load(Ordering::Acquire), MAX_HELD_FILES);
        assert_eq!(dropped.load(Ordering::Relaxed), 0);
    }

    /// Q1, N3: the reader's `statx` names the same mount as fdinfo and the
    /// same device as `fstat`, on a kernel that has `STATX_MNT_ID` (Linux
    /// 5.8).
    #[test]
    fn event_mount_matches_fdinfo_and_fstat() {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::fs::MetadataExt as _;
        let file = tempfile::tempfile().unwrap();
        let fd = file.as_raw_fd();
        let fdinfo = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).unwrap();
        let expected = crate::coverage::parse_fdinfo_mnt_id(&fdinfo);
        let dev = file.metadata().unwrap().dev();
        if let Some(mount) = event_mount(fd) {
            assert_eq!(Some(mount.id), expected);
            assert_eq!(mount.device, (libc::major(dev), libc::minor(dev)));
        }
        assert_eq!(event_mount(-1), None);
    }

    /// L1-A1 11.2 rule 3: a close-write the channel cannot take is counted.
    #[test]
    fn fanotify_dropped_close_write_is_counted() {
        let (tx, mut rx) = mpsc::channel(1);
        let dropped = AtomicU64::new(0);
        let close_write = |n: u32| FileEvent::CloseWrite {
            path: std::path::PathBuf::from(format!("/watched/f{n}")),
            pid: 77,
            file: None,
        };
        send_post_event(&tx, close_write(1), &dropped);
        assert_eq!(dropped.load(Ordering::Relaxed), 0);
        send_post_event(&tx, close_write(2), &dropped);
        send_post_event(
            &tx,
            FileEvent::Execute {
                path: "/watched/x".into(),
                pid: 77,
                file: None,
            },
            &dropped,
        );
        assert_eq!(dropped.load(Ordering::Relaxed), 2);
        assert!(matches!(rx.try_recv(), Ok(FileEvent::CloseWrite { .. })));
        assert!(rx.try_recv().is_err());
    }

    /// L1-A1 11.3: event descriptors are close-on-exec and read-only.
    #[test]
    fn event_fds_are_close_on_exec() {
        assert_ne!(EVENT_F_FLAGS & libc::O_CLOEXEC.cast_unsigned(), 0);
        assert_eq!(
            EVENT_F_FLAGS & libc::O_ACCMODE.cast_unsigned(),
            libc::O_RDONLY.cast_unsigned()
        );
    }

    /// L1-A1 11.1: rule 3 allows only the unchanged recorded binary.
    #[test]
    fn rule_3_refuses_a_binary_modified_in_place() {
        use std::os::fd::AsRawFd as _;
        let dir = tempfile::tempdir().unwrap();
        let sd = dir.path().join("sd");
        std::fs::write(&sd, b"inert binary stand-in").unwrap();
        let binary = SelfBinary::from_file(std::fs::File::open(&sd).unwrap()).unwrap();
        let event = std::fs::File::open(&sd).unwrap();
        assert_eq!(self_binary_match(Some(&binary), event.as_raw_fd()), SelfMatch::Same);
        assert_eq!(self_binary_match(None, event.as_raw_fd()), SelfMatch::Other);
        std::fs::write(&sd, b"inert binary stand-in, rewritten").unwrap();
        assert_eq!(
            self_binary_match(Some(&binary), event.as_raw_fd()),
            SelfMatch::ModifiedInPlace
        );
    }

    /// Audit F3: the pre-pass neither answers nor warns about a modified
    /// binary's exec.
    ///
    /// An exec of the recorded binary written in place is only marked, and the
    /// second pass answers it first and warns after. An unchanged binary's exec
    /// is answered in the pre-pass and not marked.
    #[test]
    fn modified_self_binary_is_marked_for_a_warning_after_its_answer() {
        use std::os::fd::IntoRawFd as _;
        let dir = tempfile::tempdir().unwrap();
        let sd = dir.path().join("sd");
        std::fs::write(&sd, b"inert binary stand-in").unwrap();
        let binary = SelfBinary::from_file(std::fs::File::open(&sd).unwrap()).unwrap();
        let context = ReaderContext {
            running: Arc::new(AtomicBool::new(true)),
            hash_checker: None,
            rule_k: None,
            own: Arc::new(OwnProcesses::new()),
            self_binary: Some(Arc::new(binary)),
            post_dropped: Arc::new(AtomicU64::new(0)),
            scope: Arc::new(RootScope::new([b"/".to_vec()])),
            scope_map: Arc::new(Mutex::new(Arc::new(ScopeMap::default()))),
            held_files: Arc::new(AtomicUsize::new(0)),
            #[cfg(feature = "test-hooks")]
            fault: Arc::new(AtomicU8::new(ReaderFault::NONE)),
        };
        let foreign = 4243;
        let unchanged_fd = std::fs::File::open(&sd).unwrap().into_raw_fd();
        let mut buf = record(EXEC_PERM, unchanged_fd, foreign);
        let mut batch: Vec<Pending> = events(&buf, buf.len()).map(Pending::new).collect();
        run_pre_pass(-1, &mut batch, &context);
        assert!(batch.iter().all(|p| p.done && !p.self_modified));

        std::fs::write(&sd, b"inert binary stand-in, rewritten").unwrap();
        let modified_fd = std::fs::File::open(&sd).unwrap().into_raw_fd();
        buf = record(EXEC_PERM, modified_fd, foreign);
        batch = events(&buf, buf.len()).map(Pending::new).collect();
        run_pre_pass(-1, &mut batch, &context);
        assert!(batch.iter().all(|p| !p.done && p.self_modified));
        close_event_fd(modified_fd);
    }
}
