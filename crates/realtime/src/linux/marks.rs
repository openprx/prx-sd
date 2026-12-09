//! The control thread of the fanotify monitor (P010 L0 2.2, batch L2-M).
//!
//! It owns every `fanotify_mark` of the group; the reader thread never marks.
//! At start it marks every file system at or below the configured roots (the
//! mark set of [`crate::coverage`]), then waits on `POLLPRI` of
//! `/proc/self/mountinfo`, which the kernel raises on every change of this
//! mount namespace's table, re-reads the table and brings the marks in line:
//! new in-scope file systems are marked, removed ones forgotten, refused ones
//! retried. After each change it publishes the coverage record.
//!
//! Residuals (stated in `sd status --verbose` and docs/CLI.md): mounts in
//! other mount namespaces are not in this table, and a program started in the
//! moment between a mount and its mark is not checked. `FAN_MNT_ATTACH`
//! (Linux 6.15) is not used: the `POLLPRI` wake-up is raised by the same
//! mount operation, so it would not shorten that moment by much and would
//! need a second fanotify group.

use std::ffi::{CString, OsStr};
use std::fs::File;
use std::io::{self, Read as _, Seek as _, SeekFrom};
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use prx_sd_safefs::ops::{ModeRule, OwnerRule, WriteAttrs, write_file_atomically};

use super::{
    AT_FDCWD, FAN_CLOSE_WRITE, FAN_MARK_ADD, FAN_MARK_MOUNT, FAN_OPEN_EXEC_PERM, LogLimiter, fanotify_mark_raw,
};
use crate::coverage::{
    CoverageRecord, FALLBACK_NO_FILESYSTEM_MARKS, MAX_COVERAGE_FILE_BYTES, MarkEvents, MarkKey, MarkMode, MarkState,
    Marker, MountEntry, RecordHeader, RootScope, parse_fdinfo_mnt_id, parse_mountinfo, plan,
};

const FAN_MARK_REMOVE: libc::c_uint = 0x0000_0002;
const FAN_MARK_FILESYSTEM: libc::c_uint = 0x0000_0100;

const MOUNTINFO: &str = "/proc/self/mountinfo";

/// How long one wait on mountinfo lasts before the stop flag is checked.
const POLL_INTERVAL_MS: libc::c_int = 200;

/// Why `start` fails when no file system at all is marked.
const NOTHING_TO_WATCH: &str = "nothing to watch: every file system under the given paths is skipped (a network file \
                                system needs realtime.network_fs = true)";

/// Longest a stop waits for the control thread before it goes on without it.
pub(super) const CONTROL_JOIN_BOUND: Duration = Duration::from_secs(2);

static RECORD_WRITE_ERRORS: LogLimiter = LogLimiter::new();
static MOUNTINFO_ERRORS: LogLimiter = LogLimiter::new();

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
    /// The monitor's mask, for [`MarkEvents::Full`].
    full_mask: u64,
}

impl Marker for KernelMarker {
    fn mark(&mut self, mount: &MountEntry, events: MarkEvents) -> Result<(), String> {
        let mask = match events {
            MarkEvents::Full => self.full_mask,
            // FUSE: program starts only, when the monitor's mask has them.
            MarkEvents::ExecOnly => self.full_mask & FAN_OPEN_EXEC_PERM,
        };
        if mask == 0 {
            return Err("the monitor's mask has no program-start event".to_owned());
        }
        let kind = match self.mode {
            MarkMode::Filesystem => FAN_MARK_FILESYSTEM,
            MarkMode::Mount => FAN_MARK_MOUNT,
        };
        mark_through(self.group_fd, FAN_MARK_ADD | kind, mask, mount).map_err(|e| e.to_string())
    }
}

/// Open `path` with `O_PATH`: no permission event, no read of the file
/// system, and no call into a FUSE daemon.
fn open_path(path: &Path, directory: bool) -> io::Result<File> {
    let mut flags = libc::O_PATH | libc::O_NOFOLLOW;
    if directory {
        flags |= libc::O_DIRECTORY;
    }
    std::fs::OpenOptions::new().read(true).custom_flags(flags).open(path)
}

/// Mark the file system (or mount) of `mount` through its mount point.
///
/// The mount point is opened first and its mount id compared with the
/// table's, so a mount point covered by a later mount (or replaced since the
/// table was read) is refused instead of marking the file system on top. A
/// directory is then marked through the held descriptor (`"."` relative to
/// it); a file bind mount through its path.
fn mark_through(group_fd: i32, flags: libc::c_uint, mask: u64, mount: &MountEntry) -> io::Result<()> {
    let path = Path::new(OsStr::from_bytes(&mount.mount_point));
    let (directory, held) = match open_path(path, true) {
        Ok(held) => (true, held),
        Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => (false, open_path(path, false)?),
        Err(e) => return Err(e),
    };
    let fdinfo = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", held.as_raw_fd()))?;
    if let Some(id) = parse_fdinfo_mnt_id(&fdinfo)
        && id != mount.mount_id
    {
        return Err(io::Error::other("the mount point is covered by a later mount"));
    }
    if directory {
        fanotify_mark_raw(group_fd, flags, mask, held.as_raw_fd(), Some(c"."))
    } else {
        let c_path = CString::new(mount.mount_point.clone()).map_err(io::Error::other)?;
        fanotify_mark_raw(group_fd, flags, mask, AT_FDCWD, Some(c_path.as_c_str()))
    }
}

/// What the control thread is given.
pub(super) struct ControlConfig {
    pub group_fd: i32,
    pub scope: Arc<RootScope>,
    pub network_fs: bool,
    pub full_mask: u64,
    pub mode: MarkMode,
    /// Where the record is written; `None`: kept in memory only.
    pub coverage_file: Option<PathBuf>,
    pub stop: Arc<AtomicBool>,
    /// The current record, for [`super::FanotifyMonitor::coverage`].
    pub coverage: Arc<Mutex<Option<CoverageRecord>>>,
}

/// The control thread, with a bounded join.
pub(super) struct ControlHandle {
    handle: std::thread::JoinHandle<()>,
    /// Disconnected when the thread ends (its sender is dropped).
    done: std::sync::mpsc::Receiver<()>,
}

impl ControlHandle {
    /// Join within `bound`; `false` when the thread is still running then
    /// (it is left to end on its own).
    pub(super) fn join_bounded(self, bound: Duration) -> bool {
        if matches!(
            self.done.recv_timeout(bound),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ) {
            return false;
        }
        let _ = self.handle.join();
        true
    }
}

/// Start the control thread. It answers `initial` once the first mark set is
/// in place: `Err` with the reason when the table cannot be read, when the
/// file system holding a root was refused, or when nothing is marked.
pub(super) fn spawn_control(
    config: ControlConfig,
    initial: tokio::sync::oneshot::Sender<Result<(), String>>,
) -> io::Result<ControlHandle> {
    let (done_tx, done) = std::sync::mpsc::sync_channel::<()>(0);
    let handle = std::thread::Builder::new()
        .name("fanotify-control".to_owned())
        .spawn(move || {
            run_control(config, initial);
            // Also dropped when run_control panics: join_bounded never waits
            // on a thread that has ended.
            drop(done_tx);
        })?;
    Ok(ControlHandle { handle, done })
}

struct Control {
    config: ControlConfig,
    marker: KernelMarker,
    state: MarkState,
    root_keys: Vec<Option<MarkKey>>,
    /// The record last written to the file.
    written: Option<CoverageRecord>,
}

fn run_control(config: ControlConfig, initial: tokio::sync::oneshot::Sender<Result<(), String>>) {
    let mut mountinfo = match File::open(MOUNTINFO) {
        Ok(file) => file,
        Err(e) => {
            let _ = initial.send(Err(format!("cannot read {MOUNTINFO}: {e}")));
            return;
        }
    };
    let mut control = Control {
        marker: KernelMarker {
            group_fd: config.group_fd,
            mode: config.mode,
            full_mask: config.full_mask,
        },
        config,
        state: MarkState::default(),
        root_keys: Vec::new(),
        written: None,
    };
    let first = control.refresh(&mut mountinfo).and_then(|()| control.check_roots());
    let started = first.is_ok();
    // The record is in memory before start returns; the file follows.
    let _ = initial.send(first);
    if !started {
        return;
    }
    control.publish();

    while !control.config.stop.load(Ordering::Acquire) {
        match wait_for_change(&mountinfo) {
            Ok(false) => {}
            Ok(true) => {
                if control.config.stop.load(Ordering::Acquire) {
                    break;
                }
                match control.refresh(&mut mountinfo) {
                    Ok(()) => control.publish(),
                    Err(e) => warn_mountinfo(&e),
                }
            }
            Err(e) => {
                warn_mountinfo(&format!("waiting on {MOUNTINFO}: {e}"));
                std::thread::sleep(Duration::from_millis(POLL_INTERVAL_MS.unsigned_abs().into()));
            }
        }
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

/// Wait up to [`POLL_INTERVAL_MS`] for a change of the mount table.
fn wait_for_change(mountinfo: &File) -> io::Result<bool> {
    let mut pfd = libc::pollfd {
        fd: mountinfo.as_raw_fd(),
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

    /// Re-read the table from its start and bring the marks in line.
    fn refresh(&mut self, mountinfo: &mut File) -> Result<(), String> {
        let mut bytes = Vec::new();
        mountinfo
            .seek(SeekFrom::Start(0))
            .and_then(|_| mountinfo.read_to_end(&mut bytes))
            .map_err(|e| format!("cannot read {MOUNTINFO}: {e}"))?;
        let table = parse_mountinfo(&bytes);
        let plan = plan(&table, &self.config.scope, self.config.network_fs, self.config.mode);
        let changes = self.state.refresh(&plan, &mut self.marker);
        for mount_point in &changes.marked {
            tracing::info!(mount_point = %mount_point, "fanotify: file system marked");
        }
        for mount_point in &changes.forgotten {
            tracing::info!(mount_point = %mount_point, "fanotify: file system no longer in scope");
        }
        for (mount_point, error) in &changes.failed {
            tracing::warn!(
                mount_point = %mount_point,
                error = %error,
                "fanotify: file system in scope could not be marked; it is not watched (coverage gap)"
            );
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
    /// file system is skipped by rule, and must not be empty.
    fn check_roots(&self) -> Result<(), String> {
        for (root, key) in self.config.scope.roots().iter().zip(&self.root_keys) {
            let shown = String::from_utf8_lossy(root);
            let Some(key) = key else {
                return Err(format!("no mount holds {shown}"));
            };
            if self.state.is_marked(key) {
                continue;
            }
            if let Some(error) = self.state.failure(key) {
                return Err(format!("failed to mark the file system of {shown}: {error}"));
            }
            tracing::warn!(
                root = %shown,
                "fanotify: the file system holding this path is skipped (skip list, or a network file system \
                 without realtime.network_fs); only file systems mounted below it are watched"
            );
        }
        if self.state.nothing_marked() {
            return Err(NOTHING_TO_WATCH.to_owned());
        }
        Ok(())
    }

    /// Write the current record when its content changed since the last
    /// write.
    fn publish(&mut self) {
        let Some(path) = self.config.coverage_file.as_deref() else {
            return;
        };
        let current = self.config.coverage.lock().clone();
        let Some(record) = current else {
            return;
        };
        if self.written.as_ref().is_some_and(|w| w.same_content(&record)) {
            return;
        }
        match write_record(path, &record) {
            Ok(()) => self.written = Some(record),
            Err(e) => {
                if let Some(suppressed) = RECORD_WRITE_ERRORS.allow() {
                    tracing::warn!(
                        path = %path.display(),
                        error = %e,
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
        tracing::debug!(path = %path.display(), error = %e, "coverage record not removed");
    }
}
