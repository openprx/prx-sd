//! The control thread of the fanotify monitor (P010 L0 2.2, batch L2-M).
//!
//! It owns every `fanotify_mark` of the group; the reader thread never marks.
//! At start it marks every file system at or below the configured roots (the
//! mark set of [`crate::coverage`]), then waits on `POLLPRI` of
//! `/proc/self/mountinfo`, which the kernel raises on every change of this
//! mount namespace's table, re-reads the table and brings the marks in line:
//! every in-scope file system is marked again, removed ones are forgotten,
//! refused ones retried. Each table also gives the reader a new [`ScopeMap`].
//!
//! It stamps a liveness pair on every loop, waits included, which the
//! service guard and its watchdog watch like the reader's, and writes the
//! coverage record after each change and every
//! [`HEARTBEAT_INTERVAL_SECS`], when the service gave it a path.
//!
//! Residuals (stated in `sd status --verbose` and docs/CLI.md): mounts in
//! other mount namespaces are not in this table, and a program started in the
//! moment between a mount and its mark is not checked. `FAN_MNT_ATTACH`
//! (Linux 6.15) is not used: the `POLLPRI` wake-up is raised by the same
//! mount operation, so it would not shorten that moment by much and would
//! need a second fanotify group.

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use prx_sd_safefs::ops::{ModeRule, OwnerRule, WriteAttrs, write_file_atomically};

use super::{AT_FDCWD, FAN_CLOSE_WRITE, FAN_MARK_ADD, FAN_MARK_MOUNT, LogLimiter, fanotify_mark_raw};
use crate::coverage::{
    COVERED_MOUNT_POINT, CoverageRecord, FALLBACK_NO_FILESYSTEM_MARKS, HEARTBEAT_INTERVAL_SECS,
    MAX_COVERAGE_FILE_BYTES, MarkKey, MarkMode, MarkState, Marker, MountEntry, RecordHeader, RootScope, ScopeMap,
    parse_fdinfo_mnt_id, parse_mountinfo, plan,
};
use crate::liveness::{SourceLiveness, SourceStamp, spawn_reader};

const FAN_MARK_REMOVE: libc::c_uint = 0x0000_0002;
const FAN_MARK_FILESYSTEM: libc::c_uint = 0x0000_0100;

const MOUNTINFO: &str = "/proc/self/mountinfo";

/// How long one wait on mountinfo lasts before the stop flag is checked and
/// the liveness stamped.
const POLL_INTERVAL_MS: libc::c_int = 200;

/// Why `start` fails when no file system at all is marked.
const NOTHING_TO_WATCH: &str = "nothing to watch: every file system under the given paths is skipped or excluded \
                                by rule (a network file system needs realtime.network_fs = true; FUSE is not \
                                watched)";

/// Why a mark is not placed once the monitor stops: the group may be closed
/// and its descriptor number reused.
const STOPPING: &str = "the monitor is stopping";

/// Longest a stop waits for the control thread before it goes on without it.
pub(super) const CONTROL_JOIN_BOUND: Duration = Duration::from_secs(2);

static RECORD_WRITE_ERRORS: LogLimiter = LogLimiter::new();
static MOUNTINFO_ERRORS: LogLimiter = LogLimiter::new();
static MARK_FAILURES: LogLimiter = LogLimiter::new();
static UNPARSED_LINES: LogLimiter = LogLimiter::new();

/// Whether the kernel has `FAN_MARK_FILESYSTEM` (Linux 4.20).
///
/// Asked without side effect: removing a filesystem mark the group does not
/// have fails with `ENOENT` on a kernel that knows the flag, and with
/// `EINVAL` (unknown flag) on one that does not. Any other answer is taken as
/// support; marks that then fail are recorded one by one.
pub(super) fn probe_mark_mode(group_fd: i32) -> MarkMode {
    let unknown_flag = fanotify_mark_raw(
        group_fd,
        FAN_MARK_REMOVE | FAN_MARK_FILESYSTEM,
        FAN_CLOSE_WRITE,
        AT_FDCWD,
        Some(c"/"),
    )
    .is_err_and(|e| e.raw_os_error() == Some(libc::EINVAL));
    if unknown_flag {
        MarkMode::Mount
    } else {
        MarkMode::Filesystem
    }
}

/// Places marks through mount points with `fanotify_mark`.
struct KernelMarker {
    group_fd: i32,
    mode: MarkMode,
    mask: u64,
    /// Checked before each mark (L2-M security check F5): after a stop the
    /// group is closed and its number may name another descriptor.
    stop: Arc<AtomicBool>,
    /// The control thread's liveness, stamped before each mark.
    stamp: SourceStamp,
}

impl Marker for KernelMarker {
    fn mark(&mut self, mount: &MountEntry) -> Result<(), String> {
        if self.stop.load(Ordering::Acquire) {
            return Err(STOPPING.to_owned());
        }
        self.stamp.stamp();
        let kind = match self.mode {
            MarkMode::Filesystem => FAN_MARK_FILESYSTEM,
            MarkMode::Mount => FAN_MARK_MOUNT,
        };
        mark_through(self.group_fd, FAN_MARK_ADD | kind, self.mask, mount).map_err(|e| e.to_string())
    }
}

/// Open the absolute `path` with `O_PATH` (no permission event, no read of
/// the file) without following a symbolic link in any component (L2-M
/// security re-check N1): `openat2` with `RESOLVE_NO_SYMLINKS |
/// RESOLVE_NO_MAGICLINKS` (Linux 5.6), or, where the kernel or a seccomp
/// filter refuses that call, [`open_path_walk`]. A link planted in place of a
/// directory of the path is refused instead of followed.
fn open_path(path: &[u8], directory: bool) -> io::Result<File> {
    if !path.starts_with(b"/") {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    let mut flags = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    if directory {
        flags |= libc::O_DIRECTORY;
    }
    let full = CString::new(path).map_err(io::Error::other)?;
    match openat2_no_links(&full, flags) {
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) => open_path_walk(path, flags),
        opened => opened.map(File::from),
    }
}

/// The fallback of [`open_path`]: one `openat` per component of the absolute
/// `path`, each with `O_NOFOLLOW`, each one but the last with
/// `O_DIRECTORY`; the last with `flags`. `.`, `..` and empty components are
/// refused. A final link is opened itself, not followed.
fn open_path_walk(path: &[u8], flags: libc::c_int) -> io::Result<File> {
    let rest = path
        .strip_prefix(b"/")
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EINVAL))?;
    let mut current = open_at(libc::AT_FDCWD, c"/", libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC)?;
    if rest.is_empty() {
        return Ok(File::from(current));
    }
    let mut components = rest.split(|byte| *byte == b'/').peekable();
    while let Some(component) = components.next() {
        if component.is_empty() || component == b"." || component == b".." {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let name = CString::new(component).map_err(io::Error::other)?;
        let step = if components.peek().is_some() {
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC
        } else {
            flags
        };
        current = open_at(current.as_raw_fd(), &name, step)?;
    }
    Ok(File::from(current))
}

/// `openat2(AT_FDCWD, path, {flags, resolve: RESOLVE_NO_SYMLINKS |
/// RESOLVE_NO_MAGICLINKS})`.
fn openat2_no_links(path: &CStr, flags: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: open_how is plain integer data, for which all zeroes is a valid
    // value (and the value the kernel expects in every field not set here).
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = u64::try_from(flags).map_err(io::Error::other)?;
    how.resolve = libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
    // SAFETY: path is a NUL-terminated string and how a valid open_how, both
    // borrowed for the whole call; the size passed is the size of how.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            path.as_ptr(),
            &raw const how,
            std::mem::size_of::<libc::open_how>(),
        )
    };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = libc::c_int::try_from(ret).map_err(io::Error::other)?;
    // SAFETY: the kernel returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// `openat(dirfd, name, flags)`.
fn open_at(dirfd: libc::c_int, name: &CStr, flags: libc::c_int) -> io::Result<OwnedFd> {
    // SAFETY: name is a NUL-terminated string borrowed for the whole call;
    // dirfd is AT_FDCWD or a descriptor the caller holds open for the call.
    let fd = unsafe { libc::openat(dirfd, name.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel returned a new descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Mark the file system (or mount) of `mount` through its mount point.
///
/// The mount point is opened first, without following links
/// ([`open_path`]), and its mount id compared with the table's, so a mount
/// point covered by a later mount (or replaced since the table was read) is
/// refused instead of marking the file system on top; when
/// the kernel does not say which mount it is on, the mark is refused too
/// (fail closed, L2-M security check F4). The mark then goes through the held
/// descriptor: a directory as `"."` relative to it, a file bind mount as
/// `/proc/self/fd/<held>`, which names the held file and is not resolved
/// again from the mount point.
fn mark_through(group_fd: i32, flags: libc::c_uint, mask: u64, mount: &MountEntry) -> io::Result<()> {
    let path = mount.mount_point.as_slice();
    let (directory, held) = match open_path(path, true) {
        Ok(held) => (true, held),
        Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => (false, open_path(path, false)?),
        Err(e) => return Err(e),
    };
    // The per-component walk opens a final link itself (O_PATH|O_NOFOLLOW).
    if !directory && held.metadata()?.file_type().is_symlink() {
        return Err(io::Error::from_raw_os_error(libc::ELOOP));
    }
    let fdinfo = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", held.as_raw_fd()))?;
    match parse_fdinfo_mnt_id(&fdinfo) {
        Some(id) if id == mount.mount_id => {}
        Some(_) => return Err(io::Error::other(COVERED_MOUNT_POINT)),
        None => {
            return Err(io::Error::other(
                "the kernel does not say which mount the mount point is on",
            ));
        }
    }
    if directory {
        fanotify_mark_raw(group_fd, flags, mask, held.as_raw_fd(), Some(c"."))
    } else {
        let held_path = CString::new(format!("/proc/self/fd/{}", held.as_raw_fd())).map_err(io::Error::other)?;
        fanotify_mark_raw(group_fd, flags, mask, AT_FDCWD, Some(held_path.as_c_str()))
    }
}

/// What the control thread is given.
pub(super) struct ControlConfig {
    pub group_fd: i32,
    pub scope: Arc<RootScope>,
    pub network_fs: bool,
    /// The mask of every mark.
    pub mask: u64,
    pub mode: MarkMode,
    /// Where the record is written; `None`: kept in memory only. The service
    /// sets it once it holds the status socket, possibly after start.
    pub coverage_file: Arc<Mutex<Option<PathBuf>>>,
    pub stop: Arc<AtomicBool>,
    /// The current record, for [`super::FanotifyMonitor::coverage`].
    pub coverage: Arc<Mutex<Option<CoverageRecord>>>,
    /// The reader's event filter, replaced on every table.
    pub scope_map: Arc<Mutex<Arc<ScopeMap>>>,
    /// Set by a test: the thread stops stamping and working until the stop.
    #[cfg(feature = "test-hooks")]
    pub hang: Arc<AtomicBool>,
}

/// The injected hang of a test: no stamp, no mark, no write, until the stop.
#[cfg(feature = "test-hooks")]
fn hang_if_injected(hang: &AtomicBool, stop: &AtomicBool) {
    if hang.load(Ordering::Acquire) {
        tracing::error!("fanotify control thread: injected hang");
        while !stop.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// The control thread, with a bounded join.
pub(super) struct ControlHandle {
    handle: std::thread::JoinHandle<()>,
    /// Disconnected when the thread ends (its sender is dropped). Behind a
    /// lock only because an mpsc receiver is not `Sync`, and the monitor that
    /// holds this handle must be.
    done: parking_lot::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl ControlHandle {
    /// Join within `bound`; `false` when the thread is still running then
    /// (it is left to end on its own).
    pub(super) fn join_bounded(self, bound: Duration) -> bool {
        if matches!(
            self.done.into_inner().recv_timeout(bound),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ) {
            return false;
        }
        let _ = self.handle.join();
        true
    }
}

/// Start the control thread, with its liveness. It answers `initial` once
/// the first mark set is in place: `Err` with the reason when the table
/// cannot be read, when the file system holding a root was refused, or when
/// nothing is marked. The liveness goes dead when the thread ends, by return
/// or panic.
pub(super) fn spawn_control(
    config: ControlConfig,
    initial: tokio::sync::oneshot::Sender<Result<(), String>>,
) -> io::Result<(ControlHandle, SourceLiveness)> {
    let (done_tx, done) = std::sync::mpsc::sync_channel::<()>(0);
    let (handle, liveness) = spawn_reader("fanotify-control", true, move |stamp| {
        run_control(config, stamp, initial);
        // Also dropped when run_control panics: join_bounded never waits
        // on a thread that has ended.
        drop(done_tx);
    })?;
    Ok((
        ControlHandle {
            handle,
            done: parking_lot::Mutex::new(done),
        },
        liveness,
    ))
}

struct Control {
    config: ControlConfig,
    marker: KernelMarker,
    state: MarkState,
    root_keys: Vec<Option<MarkKey>>,
    /// The record last written, and where.
    written: Option<(PathBuf, CoverageRecord)>,
    /// When the record was last written: the heartbeat.
    last_write: Option<Instant>,
    /// Whether the last refresh read the table. While it cannot, the
    /// heartbeat is not written, so the record goes out of date.
    table_read: bool,
}

impl Control {
    fn new(config: ControlConfig, stamp: SourceStamp) -> Self {
        Self {
            marker: KernelMarker {
                group_fd: config.group_fd,
                mode: config.mode,
                mask: config.mask,
                stop: Arc::clone(&config.stop),
                stamp,
            },
            config,
            state: MarkState::default(),
            root_keys: Vec::new(),
            written: None,
            last_write: None,
            table_read: false,
        }
    }

    fn stopping(&self) -> bool {
        self.config.stop.load(Ordering::Acquire)
    }
}

fn run_control(config: ControlConfig, stamp: SourceStamp, initial: tokio::sync::oneshot::Sender<Result<(), String>>) {
    let mut mountinfo = match File::open(MOUNTINFO) {
        Ok(file) => file,
        Err(e) => {
            let _ = initial.send(Err(format!("cannot read {MOUNTINFO}: {e}")));
            return;
        }
    };
    #[cfg(feature = "test-hooks")]
    {
        hang_if_injected(&config.hang, &config.stop);
        if config.stop.load(Ordering::Acquire) {
            return;
        }
    }
    let mut control = Control::new(config, stamp);
    let first = control.refresh(&mut mountinfo).and_then(|()| control.check_roots());
    let started = first.is_ok();
    // The record is in memory before start returns; the file follows.
    let _ = initial.send(first);
    if !started {
        return;
    }
    control.publish();

    while !control.stopping() {
        #[cfg(feature = "test-hooks")]
        hang_if_injected(&control.config.hang, &control.config.stop);
        control.marker.stamp.stamp();
        match wait_for_change(mountinfo.as_raw_fd()) {
            Ok(false) => {}
            Ok(true) => {
                if control.stopping() {
                    break;
                }
                if let Err(e) = control.refresh(&mut mountinfo) {
                    warn_mountinfo(&e);
                }
            }
            Err(e) => {
                warn_mountinfo(&format!("waiting on {MOUNTINFO}: {e}"));
                std::thread::sleep(Duration::from_millis(POLL_INTERVAL_MS.unsigned_abs().into()));
            }
        }
        control.publish();
    }
    tracing::debug!("fanotify control thread exiting");
}

fn warn_mountinfo(error: &str) {
    if let Some(suppressed) = MOUNTINFO_ERRORS.allow() {
        tracing::warn!(
            error,
            suppressed,
            "fanotify: the mount table could not be read; marks not refreshed"
        );
    }
}

/// Wait up to [`POLL_INTERVAL_MS`] for a change of the mount table open at
/// `fd`.
fn wait_for_change(fd: i32) -> io::Result<bool> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLPRI,
        revents: 0,
    };
    // SAFETY: pfd is a valid, initialised pollfd that lives for the whole
    // call, and nfds is 1, the number of entries it points to.
    let ready = unsafe { libc::poll(&raw mut pfd, 1, POLL_INTERVAL_MS) };
    if ready < 0 {
        let err = io::Error::last_os_error();
        return if err.kind() == io::ErrorKind::Interrupted {
            Ok(false)
        } else {
            Err(err)
        };
    }
    if pfd.revents & libc::POLLNVAL != 0 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    Ok(ready > 0 && pfd.revents & (libc::POLLPRI | libc::POLLERR) != 0)
}

/// The whole table, read again from its start.
fn read_table(source: &mut (impl Read + Seek)) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    source
        .seek(SeekFrom::Start(0))
        .and_then(|_| source.read_to_end(&mut bytes))
        .map_err(|e| format!("cannot read {MOUNTINFO}: {e}"))?;
    Ok(bytes)
}

impl Control {
    fn header(&self) -> RecordHeader {
        RecordHeader {
            pid: std::process::id(),
            updated_at: chrono::Utc::now(),
            mark_mode: self.config.mode,
            fallback: (self.config.mode == MarkMode::Mount).then(|| FALLBACK_NO_FILESYSTEM_MARKS.to_owned()),
            roots: self
                .config
                .scope
                .roots()
                .iter()
                .map(|r| String::from_utf8_lossy(r).into_owned())
                .collect(),
            network_fs: self.config.network_fs,
        }
    }

    /// Re-read the table, give the reader its new filter, and bring the
    /// marks in line.
    fn refresh(&mut self, mountinfo: &mut (impl Read + Seek)) -> Result<(), String> {
        let bytes = read_table(mountinfo).inspect_err(|_| self.table_read = false)?;
        self.table_read = true;
        let (table, unparsed) = parse_mountinfo(&bytes);
        if unparsed > 0
            && let Some(suppressed) = UNPARSED_LINES.allow()
        {
            tracing::warn!(
                unparsed,
                suppressed,
                "fanotify: lines of the mount table did not parse; those mounts are not in scope"
            );
        }
        // Before marking: an event of a new mark finds its mount.
        *self.config.scope_map.lock() = Arc::new(ScopeMap::build(&table, &self.config.scope));
        let plan = plan(&table, &self.config.scope, self.config.network_fs, self.config.mode);
        let changes = self.state.refresh(&plan, &mut self.marker);
        for mount_point in &changes.marked {
            tracing::info!(mount_point = ?mount_point, "fanotify: file system marked");
        }
        for mount_point in &changes.forgotten {
            tracing::info!(mount_point = ?mount_point, "fanotify: file system no longer in scope");
        }
        for (mount_point, error) in &changes.failed {
            if let Some(suppressed) = MARK_FAILURES.allow() {
                tracing::warn!(
                    mount_point = ?mount_point,
                    error = ?error,
                    suppressed,
                    "fanotify: file system in scope could not be marked; it is not watched (coverage gap)"
                );
            }
        }
        self.root_keys = plan.root_keys;
        let record = self.state.record(self.header());
        let mut current = self.config.coverage.lock();
        if current.as_ref().is_none_or(|c| !c.same_content(&record)) {
            *current = Some(record);
        }
        drop(current);
        Ok(())
    }

    /// The first mark set must hold every root's own file system, unless that
    /// file system is skipped or excluded by rule, and must not be empty.
    fn check_roots(&self) -> Result<(), String> {
        for (root, key) in self.config.scope.roots().iter().zip(&self.root_keys) {
            let shown = String::from_utf8_lossy(root);
            let Some(key) = key else {
                return Err(format!("no mount holds {shown:?}"));
            };
            if self.state.is_marked(key) {
                continue;
            }
            if let Some(error) = self.state.failure(key) {
                return Err(format!("failed to mark the file system of {shown:?}: {error}"));
            }
            tracing::warn!(
                root = ?shown,
                "fanotify: the file system holding this path is skipped or excluded by rule (skip list, FUSE, \
                 below a FUSE mount, or a network file system without realtime.network_fs); only file systems \
                 mounted below it are watched"
            );
        }
        if self.state.nothing_marked() {
            return Err(NOTHING_TO_WATCH.to_owned());
        }
        Ok(())
    }

    /// Write the current record when the service gave a path and its
    /// content changed since the last write, or when the heartbeat is due
    /// (and the last refresh read the table). Nothing once the monitor stops
    /// (F5): a record removed at stop must not come back.
    fn publish(&mut self) {
        if self.stopping() {
            return;
        }
        let Some(path) = self.config.coverage_file.lock().clone() else {
            return;
        };
        let heartbeat_due = self.table_read
            && self
                .last_write
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(HEARTBEAT_INTERVAL_SECS.unsigned_abs()));
        // Cloned only when it is written: the loop runs every poll interval.
        let current = self.config.coverage.lock();
        let Some(latest) = current.as_ref() else {
            return;
        };
        let changed = self
            .written
            .as_ref()
            .is_none_or(|(at, w)| *at != path || !w.same_content(latest));
        if !changed && !heartbeat_due {
            return;
        }
        let mut record = latest.clone();
        drop(current);
        record.heartbeat_at = chrono::Utc::now();
        if self.stopping() {
            return;
        }
        match write_record(&path, &record) {
            Ok(()) => {
                self.written = Some((path, record));
                self.last_write = Some(Instant::now());
            }
            Err(e) => {
                if let Some(suppressed) = RECORD_WRITE_ERRORS.allow() {
                    tracing::warn!(
                        path = ?path,
                        error = ?e,
                        suppressed,
                        "fanotify: coverage record not written"
                    );
                }
            }
        }
    }
}

/// Create `dir` (mode 0755) when absent; it must then be a directory owned
/// by this process's user and not writable by group or others.
fn prepare_dir(dir: &Path) -> Result<(), String> {
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => match std::fs::DirBuilder::new().mode(0o755).create(dir) {
            // The mode passed to mkdir is narrowed by the umask.
            Ok(()) => std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("{}: {e}", dir.display()))?,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("{}: {e}", dir.display())),
        },
        Err(e) => return Err(format!("{}: {e}", dir.display())),
        Ok(_) => {}
    }
    let meta = std::fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if meta.is_dir() && meta.uid() == prx_sd_safefs::fsat::effective_uid() && meta.mode() & 0o022 == 0 {
        Ok(())
    } else {
        Err(format!(
            "{} is not a directory of this user closed to group and others",
            dir.display()
        ))
    }
}

/// Write `record` to `path` (mode 0644, replaced by rename).
fn write_record(path: &Path, record: &CoverageRecord) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        prepare_dir(dir)?;
    }
    let bytes = record.to_json().map_err(|e| e.to_string())?;
    write_file_atomically(
        path,
        &bytes,
        WriteAttrs {
            mode: ModeRule::Fixed(0o644),
            owner: OwnerRule::Process,
        },
    )
    .map_err(|e| e.to_string())
}

/// Remove the record at `path` when this process wrote it. Called after the
/// group is closed, so the read raises no event.
pub(super) fn remove_record(path: &Path) {
    let ours = prx_sd_safefs::ops::read_regular_file(path, MAX_COVERAGE_FILE_BYTES)
        .ok()
        .flatten()
        .and_then(|file| CoverageRecord::from_json(&file.bytes).ok())
        .is_some_and(|record| record.pid == std::process::id());
    if ours && let Err(e) = std::fs::remove_file(path) {
        tracing::debug!(path = ?path, error = %e, "coverage record not removed");
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
    use super::*;
    use crate::liveness::source_liveness;

    fn config(coverage_file: Option<PathBuf>, roots: &[&str]) -> ControlConfig {
        ControlConfig {
            // No group: every mark that gets as far as fanotify_mark fails.
            group_fd: -1,
            scope: Arc::new(RootScope::new(roots.iter().map(|r| r.as_bytes().to_vec()))),
            network_fs: false,
            mask: FAN_CLOSE_WRITE,
            mode: MarkMode::Filesystem,
            coverage_file: Arc::new(Mutex::new(coverage_file)),
            stop: Arc::new(AtomicBool::new(false)),
            coverage: Arc::new(Mutex::new(None)),
            scope_map: Arc::new(Mutex::new(Arc::new(ScopeMap::default()))),
            #[cfg(feature = "test-hooks")]
            hang: Arc::new(AtomicBool::new(false)),
        }
    }

    fn control(config: ControlConfig) -> (Control, SourceLiveness) {
        let (stamp, liveness) = source_liveness(true);
        (Control::new(config, stamp), liveness)
    }

    /// F11: `prepare_dir` creates a missing directory 0755 and refuses a
    /// link, a directory writable by group or others, and one of another
    /// user.
    #[test]
    fn prepare_dir_creates_and_refuses() {
        let tmp = tempfile::tempdir().unwrap();
        let fresh = tmp.path().join("fresh");
        prepare_dir(&fresh).unwrap();
        assert_eq!(std::fs::metadata(&fresh).unwrap().mode() & 0o7777, 0o755);
        prepare_dir(&fresh).unwrap();

        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&fresh, &link).unwrap();
        assert!(prepare_dir(&link).is_err(), "a link was accepted");

        let open = tmp.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(prepare_dir(&open).is_err(), "a world-writable directory was accepted");
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(prepare_dir(&open).is_err(), "a group-writable directory was accepted");

        if prx_sd_safefs::fsat::effective_uid() == 0 {
            let other = tmp.path().join("other");
            std::fs::create_dir(&other).unwrap();
            std::os::unix::fs::chown(&other, Some(65534), Some(65534)).unwrap();
            assert!(prepare_dir(&other).is_err(), "a directory of another user was accepted");
        } else {
            // `/` is root's.
            assert!(prepare_dir(Path::new("/")).is_err(), "root's directory was accepted");
        }
    }

    /// N1: a mount point is opened without following a link in any
    /// component, by `openat2` and by the walk alike.
    #[test]
    fn open_path_follows_no_link() {
        use std::os::unix::ffi::OsStrExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let real = root.join("real");
        std::fs::create_dir_all(real.join("sub")).unwrap();
        std::fs::write(real.join("file"), b"inert").unwrap();
        std::os::unix::fs::symlink(&real, root.join("link")).unwrap();
        std::os::unix::fs::symlink(real.join("file"), root.join("file-link")).unwrap();
        let bytes = |p: &Path| p.as_os_str().as_bytes().to_vec();
        let dir = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_DIRECTORY;
        let file = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;

        assert!(open_path(&bytes(&real.join("sub")), true).is_ok());
        assert!(open_path(&bytes(&real.join("file")), false).is_ok());
        assert_eq!(
            open_path(&bytes(&real.join("file")), true).unwrap_err().raw_os_error(),
            Some(libc::ENOTDIR)
        );
        assert!(
            open_path(&bytes(&root.join("link").join("sub")), true).is_err(),
            "a link was followed"
        );
        assert!(
            open_path(&bytes(&root.join("link")), true).is_err(),
            "a final link was followed"
        );
        assert_eq!(
            open_path(b"relative", true).unwrap_err().raw_os_error(),
            Some(libc::EINVAL)
        );

        assert!(open_path_walk(&bytes(&real.join("sub")), dir).is_ok());
        assert!(open_path_walk(b"/", dir).is_ok());
        assert_eq!(
            open_path_walk(&bytes(&root.join("link").join("sub")), dir)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOTDIR),
            "the walk followed a link"
        );
        assert_eq!(
            open_path_walk(&bytes(&root.join("link")), dir)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::ENOTDIR)
        );
        // A final link with the file flags is opened itself, which
        // mark_through refuses.
        let opened = open_path_walk(&bytes(&root.join("file-link")), file).unwrap();
        assert!(opened.metadata().unwrap().file_type().is_symlink());
        let dotted = [bytes(&root), b"/real/../real/sub".to_vec()].concat();
        assert_eq!(
            open_path_walk(&dotted, dir).unwrap_err().raw_os_error(),
            Some(libc::EINVAL)
        );
        assert!(open_path_walk(b"relative", dir).is_err());
    }

    /// F11: `wait_for_change` times out without a change, and reports a
    /// descriptor that is not open.
    #[test]
    fn wait_for_change_times_out_and_reports_a_bad_descriptor() {
        let mountinfo = File::open(MOUNTINFO).unwrap();
        // A table read once is not changed until the next mount.
        let _ = read_table(&mut &mountinfo).unwrap();
        let started = Instant::now();
        let changed = wait_for_change(mountinfo.as_raw_fd()).unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
        // Another test may mount; a change is allowed, an error is not.
        let _ = changed;
        let err = wait_for_change(1_000_000).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EBADF));
    }

    /// F11: a table that cannot be read is an error, and the heartbeat of the
    /// record stops until it can be read again.
    #[test]
    fn refresh_error_stops_the_heartbeat() {
        let tmp = tempfile::tempdir().unwrap();
        let record = tmp.path().join("coverage.json");
        let (mut control, _liveness) = control(config(Some(record.clone()), &["/"]));
        let mut table = std::io::Cursor::new(b"1 0 8:1 / / rw - proc proc rw\n".to_vec());
        control.refresh(&mut table).unwrap();
        control.publish();
        assert!(record.exists(), "the first record was not written");

        let mut dir = File::open(tmp.path()).unwrap();
        let err = control.refresh(&mut dir).unwrap_err();
        assert!(err.starts_with("cannot read"), "{err}");
        assert!(!control.table_read);
        // Unchanged content and no table: no heartbeat write.
        control.last_write = Instant::now().checked_sub(Duration::from_secs(60));
        std::fs::remove_file(&record).unwrap();
        control.publish();
        assert!(!record.exists(), "a heartbeat was written without a table");
    }

    /// M3: with the table read and the content unchanged, the record is
    /// not written again before the heartbeat is due, and is written again,
    /// with a newer heartbeat and the same content, once the last write is
    /// 10 s old.
    #[test]
    fn heartbeat_rewrites_the_record_after_ten_seconds() {
        let tmp = tempfile::tempdir().unwrap();
        let record = tmp.path().join("coverage.json");
        let read = || CoverageRecord::from_json(&std::fs::read(&record).unwrap()).unwrap();
        let (mut control, _liveness) = control(config(Some(record.clone()), &["/"]));
        let mut table = std::io::Cursor::new(b"1 0 8:1 / / rw - proc proc rw\n".to_vec());
        control.refresh(&mut table).unwrap();
        control.publish();
        let first = read();

        std::fs::remove_file(&record).unwrap();
        control.publish();
        assert!(
            !record.exists(),
            "the record was written again before the heartbeat was due"
        );

        std::thread::sleep(Duration::from_millis(20));
        control.last_write = Instant::now().checked_sub(Duration::from_secs(
            HEARTBEAT_INTERVAL_SECS.unsigned_abs().saturating_add(1),
        ));
        control.publish();
        let second = read();
        assert!(
            second.heartbeat_at > first.heartbeat_at,
            "heartbeat {} not after {}",
            second.heartbeat_at,
            first.heartbeat_at
        );
        assert!(second.same_content(&first), "the heartbeat changed the content");
        assert_eq!(second.updated_at, first.updated_at);
        let since = control
            .last_write
            .expect("the heartbeat write was not recorded")
            .elapsed();
        assert!(since < Duration::from_secs(5), "{since:?}");
    }

    /// F4, F11: a mark the kernel refuses is a failure; the root's own file
    /// system failing fails the start.
    #[test]
    fn refresh_records_refused_marks_and_check_roots_fails() {
        let (mut control, _liveness) = control(config(None, &["/"]));
        // Mount id 1 at `/`: the real mount of `/` has another id, or the
        // mark on the missing group fails.
        let mut table = std::io::Cursor::new(b"1 0 8:1 / / rw - ext4 /dev/sda1 rw\n".to_vec());
        control.refresh(&mut table).unwrap();
        let key = MarkKey::Superblock { major: 8, minor: 1 };
        assert!(control.state.failure(&key).is_some());
        let err = control.check_roots().unwrap_err();
        assert!(err.starts_with("failed to mark the file system of \"/\""), "{err}");
        let map = Arc::clone(&control.config.scope_map.lock());
        assert!(map.get(1).is_some(), "the filter was not published");
    }

    /// Only skipped file systems: nothing to watch.
    #[test]
    fn check_roots_fails_when_nothing_is_marked() {
        let (mut control, _liveness) = control(config(None, &["/"]));
        let mut table = std::io::Cursor::new(b"1 0 0:5 / / rw - proc proc rw\n".to_vec());
        control.refresh(&mut table).unwrap();
        assert_eq!(control.check_roots().unwrap_err(), NOTHING_TO_WATCH);
    }

    /// F5: after a stop, nothing is marked and nothing is written.
    #[test]
    fn stopped_control_marks_and_writes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let record = tmp.path().join("coverage.json");
        let (mut control, _liveness) = control(config(Some(record.clone()), &["/"]));
        control.config.stop.store(true, Ordering::Release);
        let mut table = std::io::Cursor::new(b"1 0 8:1 / / rw - ext4 /dev/sda1 rw\n".to_vec());
        control.refresh(&mut table).unwrap();
        let key = MarkKey::Superblock { major: 8, minor: 1 };
        assert_eq!(control.state.failure(&key), Some(format!("/: {STOPPING}").as_str()));
        control.publish();
        assert!(!record.exists(), "a stopped control thread wrote the record");
    }

    /// F6: the record is written only once a path is given, and removed at
    /// stop only when this process wrote it.
    #[test]
    fn record_is_written_once_given_a_path_and_removed_only_when_ours() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("run").join("coverage.json");
        let (mut control, _liveness) = control(config(None, &["/"]));
        let mut table = std::io::Cursor::new(b"1 0 0:5 / / rw - proc proc rw\n".to_vec());
        control.refresh(&mut table).unwrap();
        control.publish();
        assert!(!path.exists());

        *control.config.coverage_file.lock() = Some(path.clone());
        control.publish();
        let file = prx_sd_safefs::ops::read_regular_file(&path, MAX_COVERAGE_FILE_BYTES)
            .unwrap()
            .unwrap();
        assert_eq!(file.metadata.mode() & 0o7777, 0o644);
        let written = CoverageRecord::from_json(&file.bytes).unwrap();
        assert_eq!(written.pid, std::process::id());
        assert_eq!(written.skipped.len(), 1);

        // Another writer's record stays.
        let mut theirs = written.clone();
        theirs.pid = std::process::id().wrapping_add(1);
        std::fs::write(&path, theirs.to_json().unwrap()).unwrap();
        remove_record(&path);
        assert!(path.exists(), "another process's record was removed");
        std::fs::write(&path, written.to_json().unwrap()).unwrap();
        remove_record(&path);
        assert!(!path.exists(), "our record was not removed");
    }
}
