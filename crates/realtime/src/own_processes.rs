//! The service's own processes as the fanotify reader sees them (P010 L0
//! section 4).
//!
//! - [`OwnProcesses`]: the service's thread group and the published set of
//!   the spawner and the scan workers, in fixed atomic slots the reader reads
//!   without a lock, an allocation or an open (P002 batch 4g-F1 round 2,
//!   rule S1).
//! - [`ExitAck`] and [`HeldExit`]: a worker's PID stays reserved until its
//!   slot is cleared. The spawner holds an exited worker as a zombie
//!   (`waitid(.., WEXITED | WNOWAIT)`), the host clears the slot and sends
//!   the acknowledgement, and only then does the spawner reap. A PID in a
//!   slot therefore always names a live worker or an unreaped zombie, never
//!   an unrelated process that reused it.
//! - [`SelfBinary`] and [`BinaryIdentity`]: the `sd` binary that worker
//!   spawns exec, held open and recorded before `fanotify_init`. Its exec is
//!   allowed by the reader's pre-pass, so workers can always be re-spawned,
//!   also after an upgrade replaced the path (L0 amendment L1-A1, 11.1).

use std::fs::File;
use std::os::fd::{AsRawFd as _, FromRawFd as _, RawFd};
use std::os::unix::fs::MetadataExt as _;
use std::sync::atomic::{AtomicU32, Ordering};

/// Most scan workers one service runs at a time.
pub const MAX_WORKERS: usize = 16;

/// Slot of the spawner; workers use the slots after it.
const SPAWNER_SLOT: usize = 0;

/// Who raised a fanotify event, as far as the service is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The service's own thread group.
    Service,
    /// The published spawner.
    Spawner,
    /// A published scan worker.
    Worker,
    /// Any other process.
    Other,
}

/// Why a worker could not be published.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishError {
    /// The slot index is not below [`MAX_WORKERS`].
    NoSuchSlot,
    /// PID 0 names no process.
    NoPid,
    /// The slot still holds a worker whose exit was not acknowledged.
    Occupied { pid: u32 },
}

impl std::fmt::Display for PublishError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoSuchSlot => write!(f, "worker slot index is not below {MAX_WORKERS}"),
            Self::NoPid => f.write_str("PID 0 names no process"),
            Self::Occupied { pid } => write!(f, "worker slot still holds PID {pid}, whose exit was not acknowledged"),
        }
    }
}

impl std::error::Error for PublishError {}

/// The service's own thread group plus the published spawner and workers.
///
/// Slots hold a PID (a thread-group id) or 0 for empty. Writes use Release
/// and the reader's loads Acquire. The clear of a slot is followed by a
/// syscall (the `ExitAck` written to the spawner) before the PID can be
/// reaped and reused, and the reader learns of any event of a new process
/// only through its own `read` of the group fd, so a cleared slot is never
/// seen as set for a process created after the reap.
#[derive(Debug)]
pub struct OwnProcesses {
    tgid: u32,
    slots: [AtomicU32; MAX_WORKERS + 1],
}

impl Default for OwnProcesses {
    fn default() -> Self {
        Self::new()
    }
}

impl OwnProcesses {
    /// The set of this process, with no spawner and no worker published.
    pub fn new() -> Self {
        Self {
            tgid: std::process::id(),
            slots: std::array::from_fn(|_| AtomicU32::new(0)),
        }
    }

    /// Who `pid` (`fanotify_event_metadata.pid`, a thread-group id) is.
    pub fn classify(&self, pid: u32) -> Origin {
        if pid == 0 {
            return Origin::Other;
        }
        if pid == self.tgid {
            return Origin::Service;
        }
        for (index, slot) in self.slots.iter().enumerate() {
            if slot.load(Ordering::Acquire) == pid {
                return if index == SPAWNER_SLOT {
                    Origin::Spawner
                } else {
                    Origin::Worker
                };
            }
        }
        Origin::Other
    }

    /// Publish the spawner, started before `fanotify_init`.
    pub fn publish_spawner(&self, pid: u32) {
        if let Some(slot) = self.slots.get(SPAWNER_SLOT) {
            slot.store(pid, Ordering::Release);
        }
    }

    /// Publish the worker in slot `index` (`SpawnWorker { index }`) when its
    /// `Ready` arrives, after its own exec.
    pub fn publish_worker(&self, index: usize, pid: u32) -> Result<(), PublishError> {
        if pid == 0 {
            return Err(PublishError::NoPid);
        }
        // Slot 0 is the spawner's; the array has MAX_WORKERS more.
        let slot = index
            .checked_add(SPAWNER_SLOT + 1)
            .and_then(|i| self.slots.get(i))
            .ok_or(PublishError::NoSuchSlot)?;
        slot.compare_exchange(0, pid, Ordering::Release, Ordering::Relaxed)
            .map(|_| ())
            .map_err(|held| PublishError::Occupied { pid: held })
    }

    /// The spawner reported `WorkerExited { pid }`: clear the worker's slot.
    ///
    /// Returns the acknowledgement to send back. A worker that died before
    /// `Ready` holds no slot; it is acknowledged all the same.
    pub fn worker_exited(&self, pid: u32) -> ExitAck {
        if pid != 0 {
            for slot in self.slots.iter().skip(SPAWNER_SLOT + 1) {
                if slot
                    .compare_exchange(pid, 0, Ordering::Release, Ordering::Relaxed)
                    .is_ok()
                {
                    break;
                }
            }
        }
        ExitAck { pid }
    }
}

/// The host's acknowledgement that the slot of an exited worker is clear.
///
/// `ToSpawner::ExitAck { pid }`. Only [`OwnProcesses::worker_exited`] makes
/// one.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "the spawner reaps the worker only after it receives the acknowledgement"]
pub struct ExitAck {
    pid: u32,
}

impl ExitAck {
    /// The PID the acknowledgement is for.
    pub const fn pid(&self) -> u32 {
        self.pid
    }
}

/// Why [`HeldExit::reap`] refused or failed.
#[derive(Debug)]
pub enum ReapError {
    /// The acknowledgement names another PID; the zombie stays held.
    NotAcknowledged { held: u32, acked: u32 },
    /// `waitid` failed.
    Io(std::io::Error),
}

impl std::fmt::Display for ReapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAcknowledged { held, acked } => {
                write!(
                    f,
                    "exit of PID {held} not acknowledged (acknowledgement for PID {acked})"
                )
            }
            Self::Io(e) => write!(f, "waitid failed: {e}"),
        }
    }
}

impl std::error::Error for ReapError {}

/// An exited child held as a zombie (spawner side): its PID stays reserved
/// until [`HeldExit::reap`].
#[derive(Debug)]
#[must_use = "a held zombie is reaped only after the host's acknowledgement"]
pub struct HeldExit {
    pid: u32,
    status: i32,
}

/// `waitid(P_PID, pid, flags)`, retried on `EINTR`; the child's status.
fn waitid_pid(pid: u32, flags: libc::c_int) -> std::io::Result<i32> {
    loop {
        let mut info = std::mem::MaybeUninit::<libc::siginfo_t>::zeroed();
        // SAFETY: info points to writable memory of the size of siginfo_t;
        // waitid writes at most that much. pid is passed by value.
        let rc = unsafe { libc::waitid(libc::P_PID, pid, info.as_mut_ptr(), flags) };
        if rc == 0 {
            // SAFETY: waitid returned 0, so it filled info (zeroed before the
            // call, so every field is initialised in any case); si_status
            // reads the status field of the SIGCHLD layout waitid fills.
            return Ok(unsafe { info.assume_init().si_status() });
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINTR) {
            return Err(err);
        }
    }
}

impl HeldExit {
    /// Wait until the child `pid` of this process has exited, and leave it a
    /// zombie (`WEXITED | WNOWAIT`).
    pub fn wait(pid: u32) -> std::io::Result<Self> {
        let status = waitid_pid(pid, libc::WEXITED | libc::WNOWAIT)?;
        Ok(Self { pid, status })
    }

    /// The held child's PID (`FromSpawner::WorkerExited { pid }`).
    pub const fn pid(&self) -> u32 {
        self.pid
    }

    /// Its exit status or the signal that ended it (`si_status`).
    pub const fn status(&self) -> i32 {
        self.status
    }

    /// Reap the zombie once the host acknowledged its exit with `acked`
    /// (`ToSpawner::ExitAck { pid }`). A mismatch refuses and keeps it held.
    pub fn reap(self, acked: u32) -> Result<i32, (Self, ReapError)> {
        if acked != self.pid {
            let held = self.pid;
            return Err((self, ReapError::NotAcknowledged { held, acked }));
        }
        match waitid_pid(self.pid, libc::WEXITED) {
            Ok(_) => Ok(self.status),
            Err(e) => Err((self, ReapError::Io(e))),
        }
    }
}

/// Identity of the `sd` binary as the pre-pass compares it.
///
/// P010 L0 amendment L1-A1, 11.1: `(dev, ino)` names the inode, which the
/// held descriptor pins for the life of the service; `(size, mtime_ns)` is
/// the tripwire for a write into that inode. `ctime` is not part of it: it
/// changes on a rename over the path, a hard link, `chmod`, `chown` and
/// `setxattr`, none of which changes the content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BinaryIdentity {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_ns: i128,
}

/// How an open file compares with the recorded `sd` binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelfMatch {
    /// The recorded inode, unchanged.
    Same,
    /// The recorded inode, but its size or modification time changed: it
    /// was written in place.
    ModifiedInPlace,
    /// Another file, or `fstat` failed.
    Other,
}

impl BinaryIdentity {
    /// The identity of the open file `fd`, from `fstat` alone (no open,
    /// rule S1). `None` when `fstat` fails.
    pub(crate) fn of_fd(fd: RawFd) -> Option<Self> {
        // SAFETY: fd is open for the duration of this call: the caller holds
        // it (an event fd before its close, or a held File). ManuallyDrop
        // keeps the File from closing it.
        let file = std::mem::ManuallyDrop::new(unsafe { File::from_raw_fd(fd) });
        let meta = file.metadata().ok()?;
        Some(Self {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            mtime_ns: i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()),
        })
    }

    /// Compare `self` (an `fstat` of a file) with the `recorded` identity.
    pub const fn compare(&self, recorded: &Self) -> SelfMatch {
        if self.dev != recorded.dev || self.ino != recorded.ino {
            SelfMatch::Other
        } else if self.size != recorded.size || self.mtime_ns != recorded.mtime_ns {
            SelfMatch::ModifiedInPlace
        } else {
            SelfMatch::Same
        }
    }
}

/// The `sd` binary that worker spawns exec, held open from before
/// `fanotify_init` for the life of the service.
///
/// The caller checks the install trust boundary first (P010 B8: owner root,
/// no group or other write, trusted directory chain, and the file is the
/// running image). Holding the file keeps its inode from being freed and its
/// number reused, so no other file can take its `(dev, ino)` while the
/// service lives; workers keep spawning from it until the service restarts.
#[derive(Debug)]
pub struct SelfBinary {
    file: File,
    identity: BinaryIdentity,
}

impl SelfBinary {
    /// Record the identity of `file`, an open regular file.
    pub fn from_file(file: File) -> std::io::Result<Self> {
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "the sd binary is not a regular file",
            ));
        }
        let identity = BinaryIdentity::of_fd(file.as_raw_fd()).ok_or_else(std::io::Error::last_os_error)?;
        Ok(Self { file, identity })
    }

    /// The recorded identity.
    pub const fn identity(&self) -> BinaryIdentity {
        self.identity
    }

    /// How the open file `fd` (an event fd) compares with the recorded
    /// binary: one `fstat`, no open (rule S1).
    pub(crate) fn check_fd(&self, fd: RawFd) -> SelfMatch {
        BinaryIdentity::of_fd(fd).map_or(SelfMatch::Other, |id| id.compare(&self.identity))
    }

    /// The held descriptor.
    pub const fn as_file(&self) -> &File {
        &self.file
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    #[test]
    fn own_tgid_is_service_and_empty_slots_match_nothing() {
        let own = OwnProcesses::new();
        assert_eq!(own.classify(std::process::id()), Origin::Service);
        assert_eq!(own.classify(0), Origin::Other);
        assert_eq!(own.classify(u32::MAX), Origin::Other);
    }

    #[test]
    fn published_spawner_and_workers_are_classified() {
        let own = OwnProcesses::new();
        own.publish_spawner(4000);
        own.publish_worker(0, 4001).unwrap();
        own.publish_worker(MAX_WORKERS - 1, 4016).unwrap();
        assert_eq!(own.classify(4000), Origin::Spawner);
        assert_eq!(own.classify(4001), Origin::Worker);
        assert_eq!(own.classify(4016), Origin::Worker);
        assert_eq!(own.classify(4002), Origin::Other);
    }

    #[test]
    fn publish_refuses_bad_index_pid_zero_and_occupied_slot() {
        let own = OwnProcesses::new();
        assert_eq!(own.publish_worker(MAX_WORKERS, 5), Err(PublishError::NoSuchSlot));
        assert_eq!(own.publish_worker(0, 0), Err(PublishError::NoPid));
        own.publish_worker(3, 77).unwrap();
        assert_eq!(own.publish_worker(3, 78), Err(PublishError::Occupied { pid: 77 }));
        assert_eq!(own.classify(78), Origin::Other);
    }

    /// P010 L0 section 4: `WorkerExited` clears the slot; the PID is then
    /// any other process to the reader, and the slot can take a new worker.
    #[test]
    fn worker_pid_slot_cleared_on_exit() {
        let own = OwnProcesses::new();
        own.publish_worker(2, 6000).unwrap();
        assert_eq!(own.classify(6000), Origin::Worker);
        let ack = own.worker_exited(6000);
        assert_eq!(ack.pid(), 6000);
        assert_eq!(own.classify(6000), Origin::Other);
        own.publish_worker(2, 6001).unwrap();
        assert_eq!(own.classify(6001), Origin::Worker);
        // A worker that died before Ready held no slot: acknowledged, and
        // nothing else is cleared.
        assert_eq!(own.worker_exited(6999).pid(), 6999);
        assert_eq!(own.classify(6001), Origin::Worker);
    }

    /// An exited worker is reaped only after the host has cleared its slot.
    ///
    /// P010 L0 section 4 (no PID-reuse window): the exited worker stays a
    /// zombie, still published, until the host clears its slot; only the
    /// acknowledgement for its PID lets the spawner reap it.
    #[test]
    fn slot_cleared_before_reap() {
        let child = std::process::Command::new("/bin/sh")
            .args(["-c", "exit 7"])
            .spawn()
            .unwrap();
        let pid = child.id();
        let own = OwnProcesses::new();
        own.publish_worker(0, pid).unwrap();

        let held = HeldExit::wait(pid).unwrap();
        assert_eq!(held.pid(), pid);
        assert_eq!(held.status(), 7);
        // Held: the PID is still reserved by the zombie and still published.
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        assert!(stat.contains(") Z "), "not a zombie: {stat}");
        assert_eq!(own.classify(pid), Origin::Worker);

        // An acknowledgement for another PID does not reap it.
        let (held, err) = held.reap(pid.wrapping_add(1)).unwrap_err();
        assert!(matches!(err, ReapError::NotAcknowledged { .. }), "{err}");
        assert!(std::path::Path::new(&format!("/proc/{pid}")).exists());

        let ack = own.worker_exited(pid);
        assert_eq!(own.classify(pid), Origin::Other, "slot cleared before the reap");
        assert_eq!(held.reap(ack.pid()).unwrap(), 7);
        drop(child);
    }

    #[test]
    fn self_binary_identity_matches_its_own_fd_and_not_a_copy() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        std::fs::write(&a, b"inert binary stand-in").unwrap();
        std::fs::write(&b, b"inert binary stand-in").unwrap();
        let binary = SelfBinary::from_file(File::open(&a).unwrap()).unwrap();
        let again = File::open(&a).unwrap();
        let copy = File::open(&b).unwrap();
        assert_eq!(binary.check_fd(again.as_raw_fd()), SelfMatch::Same);
        assert_eq!(binary.check_fd(copy.as_raw_fd()), SelfMatch::Other);
        assert_eq!(
            binary.identity(),
            BinaryIdentity::of_fd(binary.as_file().as_raw_fd()).unwrap()
        );
        // A write that changes the size trips the tripwire.
        std::fs::write(&a, b"inert binary stand-in, rewritten").unwrap();
        assert_eq!(binary.check_fd(again.as_raw_fd()), SelfMatch::ModifiedInPlace);
    }

    /// An upgrade or a `chmod` does not change the held binary's identity.
    ///
    /// L1-A1 11.1: an upgrade (a hard link, then a new file renamed over the
    /// path) and a `chmod` of the held inode change its ctime, not its
    /// identity; the new file at the path is another file.
    #[test]
    fn self_binary_identity_survives_link_rename_and_chmod() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let sd = dir.path().join("sd");
        std::fs::write(&sd, b"inert binary stand-in").unwrap();
        let held = File::open(&sd).unwrap();
        let binary = SelfBinary::from_file(held.try_clone().unwrap()).unwrap();

        std::fs::hard_link(&sd, dir.path().join("sd.dpkg-tmp")).unwrap();
        let staged = dir.path().join("sd.new");
        std::fs::write(&staged, b"inert binary stand-in").unwrap();
        std::fs::rename(&staged, &sd).unwrap();
        held.set_permissions(std::fs::Permissions::from_mode(0o750)).unwrap();

        let clone = held.try_clone().unwrap();
        assert_eq!(binary.check_fd(clone.as_raw_fd()), SelfMatch::Same);
        let new = File::open(&sd).unwrap();
        assert_eq!(binary.check_fd(new.as_raw_fd()), SelfMatch::Other);
    }

    /// L1-A1 11.1: a write of the same length into the held inode is caught
    /// by its modification time.
    #[test]
    fn self_binary_identity_detects_in_place_write() {
        use std::io::Write as _;
        let dir = tempfile::tempdir().unwrap();
        let sd = dir.path().join("sd");
        std::fs::write(&sd, b"inert binary stand-in").unwrap();
        let past = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000);
        File::options()
            .write(true)
            .open(&sd)
            .unwrap()
            .set_modified(past)
            .unwrap();
        let binary = SelfBinary::from_file(File::open(&sd).unwrap()).unwrap();
        let held = binary.as_file().try_clone().unwrap();
        assert_eq!(binary.check_fd(held.as_raw_fd()), SelfMatch::Same);

        let mut writer = File::options().write(true).open(&sd).unwrap();
        writer.write_all(b"INERT BINARY STAND-IN").unwrap();
        drop(writer);
        assert_eq!(std::fs::metadata(&sd).unwrap().len(), 21, "same length");
        assert_eq!(binary.check_fd(held.as_raw_fd()), SelfMatch::ModifiedInPlace);
    }

    #[test]
    fn self_binary_refuses_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        assert!(SelfBinary::from_file(File::open(dir.path()).unwrap()).is_err());
    }
}
