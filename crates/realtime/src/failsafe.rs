//! Exit-path primitives of the protection service (P002 batch 4g-F1 round 2).
//!
//! The service's watchdog thread ends the process when the monitoring source
//! or the event loop stops (`sd monitor`, `sd daemon`). That thread must not
//! open files (an open on a marked mount waits for a fanotify reader that may
//! be the very thing that stopped), must not allocate or take locks, and must
//! not run `atexit` handlers or flush stdio. Everything it needs is prepared
//! here at start-up: a directory fd and a file name for each file to remove,
//! a bounded write to stderr, and `_exit`.
//!
//! Unix only.

use std::ffi::CString;
use std::fs::OpenOptions;
use std::io;
use std::os::fd::{AsRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;
use std::time::Duration;

use nix::libc;

/// Prepared, allocation-free removal of one file, for the exit path.
#[derive(Debug)]
pub struct ExitUnlink {
    /// The parent directory, opened at preparation (`O_PATH` on Linux).
    dir: OwnedFd,
    /// File name inside `dir`.
    name: CString,
    /// `(st_dev, st_ino)` the file must still have to be removed.
    identity: (u64, u64),
}

impl ExitUnlink {
    /// Record `path`'s parent directory fd, file name and current
    /// `(dev, ino)` (`lstat`, links are not followed).
    pub fn new(path: &Path) -> io::Result<Self> {
        let meta = std::fs::symlink_metadata(path)?;
        Self::with_identity(path, (meta.dev(), meta.ino()))
    }

    /// Same, with an identity the caller already holds (the beacon's bound
    /// socket).
    pub fn with_identity(path: &Path, identity: (u64, u64)) -> io::Result<Self> {
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
        let name = CString::new(name.as_bytes()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let dir = open_dir(parent)?;
        Ok(Self { dir, name, identity })
    }

    /// Remove the file if it still has the recorded identity. Never opens,
    /// never allocates; a missing file is `Ok`. A file of another identity
    /// at the name is left in place (`Ok` as well: it is not ours).
    pub fn unlink(&self) -> io::Result<()> {
        // SAFETY: `libc::stat` is plain old data; an all-zero value is valid
        // and `fstatat` overwrites it on success.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `self.dir` is an open directory fd owned by `self`, `name`
        // is a NUL-terminated string owned by `self`, and `st` is a valid,
        // writable `stat` for the duration of the call.
        let rc = unsafe {
            libc::fstatat(
                self.dir.as_raw_fd(),
                self.name.as_ptr(),
                &raw mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            return if err.kind() == io::ErrorKind::NotFound {
                Ok(())
            } else {
                Err(err)
            };
        }
        // The same widening `std::os::unix::fs::MetadataExt` applies, so the
        // values compare equal to an identity recorded through std.
        #[allow(clippy::cast_sign_loss, clippy::cast_lossless, clippy::unnecessary_cast)]
        let found = (st.st_dev as u64, st.st_ino as u64);
        if found != self.identity {
            return Ok(());
        }
        // SAFETY: as above; `unlinkat` only reads `name`.
        let rc = unsafe { libc::unlinkat(self.dir.as_raw_fd(), self.name.as_ptr(), 0) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            return if err.kind() == io::ErrorKind::NotFound {
                Ok(())
            } else {
                Err(err)
            };
        }
        Ok(())
    }
}

/// Open `dir` for use as the base of `*at` calls only.
fn open_dir(dir: &Path) -> io::Result<OwnedFd> {
    #[cfg(target_os = "linux")]
    let flags = libc::O_PATH | libc::O_DIRECTORY;
    #[cfg(not(target_os = "linux"))]
    let flags = libc::O_DIRECTORY;
    // std adds `O_CLOEXEC`.
    let file = OpenOptions::new().read(true).custom_flags(flags).open(dir)?;
    Ok(OwnedFd::from(file))
}

/// `poll(fd 2, POLLOUT, grace)`, then one `write` of `line` if fd 2 is
/// writable; every error is ignored. Never blocks longer than `grace` in the
/// poll, never changes the flags of fd 2, never panics.
pub fn write_stderr_bounded(line: &[u8], grace: Duration) {
    let timeout = libc::c_int::try_from(grace.as_millis()).unwrap_or(libc::c_int::MAX);
    let mut pfd = libc::pollfd {
        fd: libc::STDERR_FILENO,
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: `pfd` is a valid `pollfd` on the stack and the count is 1.
    let ready = unsafe { libc::poll(&raw mut pfd, 1, timeout) };
    if ready <= 0 || pfd.revents & libc::POLLOUT == 0 {
        return;
    }
    // SAFETY: `line` is a valid, readable buffer of `line.len()` bytes for
    // the duration of the call; the result is ignored on purpose.
    let _ = unsafe { libc::write(libc::STDERR_FILENO, line.as_ptr().cast::<libc::c_void>(), line.len()) };
}

/// `_exit(2)`: ends the whole process at once, with no `atexit` handlers, no
/// stdio flush and no unwinding.
pub fn exit_now(code: i32) -> ! {
    // SAFETY: `_exit` is async-signal-safe and takes no lock; it never
    // returns. Skipping destructors and flushes is the intent.
    unsafe { libc::_exit(code) }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn exit_unlink_removes_own_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("prx-sd.pid");
        std::fs::write(&path, b"1").unwrap();
        let unlink = ExitUnlink::new(&path).unwrap();
        unlink.unlink().unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn exit_unlink_leaves_replaced_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("status.sock");
        std::fs::write(&path, b"old").unwrap();
        let unlink = ExitUnlink::new(&path).unwrap();
        // Same name, another inode (the replacement is created before the
        // old file goes, so the inode number cannot be reused).
        let other = dir.path().join("other");
        std::fs::write(&other, b"new").unwrap();
        std::fs::rename(&other, &path).unwrap();
        unlink.unlink().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
    }

    #[test]
    fn exit_unlink_missing_file_is_ok() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gone");
        std::fs::write(&path, b"x").unwrap();
        let unlink = ExitUnlink::new(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        unlink.unlink().unwrap();
        // With an identity the caller holds.
        let unlink = ExitUnlink::with_identity(&path, (1, 2)).unwrap();
        unlink.unlink().unwrap();
    }

    #[test]
    fn write_stderr_bounded_returns() {
        write_stderr_bounded(b"", Duration::from_millis(10));
    }
}
