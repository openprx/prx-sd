use serde::{Deserialize, Serialize};
#[cfg(unix)]
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicUsize, Ordering};

/// Represents a file system event captured by the monitor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FileEvent {
    /// A file was opened by a process.
    Open { path: PathBuf, pid: u32 },
    /// A new file was created.
    Create { path: PathBuf },
    /// A file was modified.
    Modify { path: PathBuf },
    /// A file was deleted.
    Delete { path: PathBuf },
    /// A file was executed by a process.
    ///
    /// `path` is empty when the source could not read it; `file` is then the
    /// open file itself, when the source holds one ([`EventFile`]).
    Execute {
        path: PathBuf,
        pid: u32,
        #[serde(skip)]
        file: Option<EventFile>,
    },
    /// A file was closed after being written to.
    ///
    /// `pid` is the thread-group id of the process that closed it (fanotify), 0
    /// when the source does not report one (`notify`, `FSEvents`,
    /// `ReadDirectoryChangesW`). `path` and `file` as for `Execute`.
    CloseWrite {
        path: PathBuf,
        pid: u32,
        #[serde(skip)]
        file: Option<EventFile>,
    },
    /// A file was renamed.
    Rename { from: PathBuf, to: PathBuf, pid: u32 },
}

/// The open file an event is about: a duplicate of the monitor's event
/// descriptor, closed when the last clone is dropped (L2-M security re-check
/// N2).
///
/// The fanotify monitor sets it only when the path of an event cannot be read
/// (deeper than `PATH_MAX`, for one), so that the file is still scanned through
/// [`EventFile::proc_path`]. Never serialised.
#[derive(Debug, Clone)]
pub struct EventFile {
    #[cfg(unix)]
    held: Arc<HeldFile>,
}

/// The descriptor of an [`EventFile`] and the count it is part of.
#[cfg(unix)]
#[derive(Debug)]
struct HeldFile {
    fd: OwnedFd,
    /// Released by one when this file is dropped.
    count: Arc<AtomicUsize>,
}

#[cfg(unix)]
impl Drop for HeldFile {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(unix)]
impl EventFile {
    /// A duplicate of `fd` (`F_DUPFD_CLOEXEC`), counted in `count` until the
    /// last clone is dropped.
    ///
    /// `None` when `count` already holds `cap` files, so a burst of events
    /// cannot use up the process's descriptors, or when the duplicate fails.
    pub fn try_hold(fd: BorrowedFd<'_>, count: &Arc<AtomicUsize>, cap: usize) -> Option<Self> {
        if count.fetch_add(1, Ordering::AcqRel) >= cap {
            count.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        let Ok(fd) = fd.try_clone_to_owned() else {
            count.fetch_sub(1, Ordering::AcqRel);
            return None;
        };
        Some(Self {
            held: Arc::new(HeldFile {
                fd,
                count: Arc::clone(count),
            }),
        })
    }

    /// The held descriptor.
    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.held.fd.as_fd()
    }

    /// `/proc/self/fd/<n>`: on Linux, a path that opens this very file for
    /// as long as the event is held, whatever its name and however deep it
    /// lies.
    pub fn proc_path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.held.fd.as_raw_fd()))
    }
}

/// Action to take in response to a file event (for blocking monitors).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileEventAction {
    /// Allow the file operation to proceed.
    Allow,
    /// Deny the file operation.
    Deny,
}

impl FileEvent {
    /// Returns the path associated with this event.
    pub const fn path(&self) -> &PathBuf {
        match self {
            Self::Open { path, .. }
            | Self::Create { path }
            | Self::Modify { path }
            | Self::Delete { path }
            | Self::Execute { path, .. }
            | Self::CloseWrite { path, .. } => path,
            Self::Rename { to, .. } => to,
        }
    }

    /// The open file of the event, when the source holds one ([`EventFile`]).
    pub const fn file(&self) -> Option<&EventFile> {
        match self {
            Self::Execute { file, .. } | Self::CloseWrite { file, .. } => file.as_ref(),
            _ => None,
        }
    }

    /// Returns the PID associated with this event, if any. A `CloseWrite`
    /// from a source that reports no PID (0) has none.
    pub const fn pid(&self) -> Option<u32> {
        match self {
            Self::Open { pid, .. } | Self::Execute { pid, .. } | Self::Rename { pid, .. } => Some(*pid),
            Self::CloseWrite { pid, .. } if *pid != 0 => Some(*pid),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_path_returns_correct_path_for_open() {
        let event = FileEvent::Open {
            path: PathBuf::from("/tmp/test.txt"),
            pid: 42,
        };
        assert_eq!(event.path(), &PathBuf::from("/tmp/test.txt"));
    }

    #[test]
    fn test_path_returns_correct_path_for_create() {
        let event = FileEvent::Create {
            path: PathBuf::from("/home/user/new_file"),
        };
        assert_eq!(event.path(), &PathBuf::from("/home/user/new_file"));
    }

    #[test]
    fn test_path_returns_correct_path_for_modify() {
        let event = FileEvent::Modify {
            path: PathBuf::from("/var/log/syslog"),
        };
        assert_eq!(event.path(), &PathBuf::from("/var/log/syslog"));
    }

    #[test]
    fn test_path_returns_correct_path_for_delete() {
        let event = FileEvent::Delete {
            path: PathBuf::from("/tmp/old_file"),
        };
        assert_eq!(event.path(), &PathBuf::from("/tmp/old_file"));
    }

    #[test]
    fn test_path_returns_correct_path_for_execute() {
        let event = FileEvent::Execute {
            path: PathBuf::from("/usr/bin/malware"),
            pid: 1234,
            file: None,
        };
        assert_eq!(event.path(), &PathBuf::from("/usr/bin/malware"));
    }

    #[test]
    fn test_path_returns_correct_path_for_close_write() {
        let event = FileEvent::CloseWrite {
            path: PathBuf::from("/tmp/written"),
            pid: 0,
            file: None,
        };
        assert_eq!(event.path(), &PathBuf::from("/tmp/written"));
    }

    #[test]
    fn test_path_returns_to_path_for_rename() {
        let event = FileEvent::Rename {
            from: PathBuf::from("/tmp/old_name"),
            to: PathBuf::from("/tmp/new_name"),
            pid: 99,
        };
        assert_eq!(event.path(), &PathBuf::from("/tmp/new_name"));
    }

    #[test]
    fn test_pid_returns_some_for_open() {
        let event = FileEvent::Open {
            path: PathBuf::from("/tmp/f"),
            pid: 42,
        };
        assert_eq!(event.pid(), Some(42));
    }

    #[test]
    fn test_pid_returns_some_for_execute() {
        let event = FileEvent::Execute {
            path: PathBuf::from("/tmp/f"),
            pid: 1000,
            file: None,
        };
        assert_eq!(event.pid(), Some(1000));
    }

    #[test]
    fn test_pid_returns_some_for_rename() {
        let event = FileEvent::Rename {
            from: PathBuf::from("/tmp/a"),
            to: PathBuf::from("/tmp/b"),
            pid: 555,
        };
        assert_eq!(event.pid(), Some(555));
    }

    #[test]
    fn test_pid_returns_none_for_create() {
        let event = FileEvent::Create {
            path: PathBuf::from("/tmp/f"),
        };
        assert_eq!(event.pid(), None);
    }

    #[test]
    fn test_pid_returns_none_for_modify() {
        let event = FileEvent::Modify {
            path: PathBuf::from("/tmp/f"),
        };
        assert_eq!(event.pid(), None);
    }

    #[test]
    fn test_pid_returns_none_for_delete() {
        let event = FileEvent::Delete {
            path: PathBuf::from("/tmp/f"),
        };
        assert_eq!(event.pid(), None);
    }

    #[test]
    fn test_pid_returns_none_for_close_write() {
        let event = FileEvent::CloseWrite {
            path: PathBuf::from("/tmp/f"),
            pid: 0,
            file: None,
        };
        assert_eq!(event.pid(), None);
    }

    /// P010 L1: fanotify reports the writer of a `CloseWrite`.
    #[test]
    fn test_pid_returns_some_for_close_write_with_writer() {
        let event = FileEvent::CloseWrite {
            path: PathBuf::from("/tmp/f"),
            pid: 4321,
            file: None,
        };
        assert_eq!(event.pid(), Some(4321));
    }

    #[test]
    fn test_file_event_action_allow_deny_are_distinct() {
        assert_ne!(FileEventAction::Allow, FileEventAction::Deny);
    }

    #[test]
    fn test_file_event_action_equality() {
        assert_eq!(FileEventAction::Allow, FileEventAction::Allow);
        assert_eq!(FileEventAction::Deny, FileEventAction::Deny);
    }

    #[test]
    fn file_is_none_unless_set() {
        let event = FileEvent::CloseWrite {
            path: PathBuf::from("/tmp/f"),
            pid: 1,
            file: None,
        };
        assert!(event.file().is_none());
        assert!(
            FileEvent::Delete {
                path: PathBuf::from("/tmp/f")
            }
            .file()
            .is_none()
        );
    }

    /// N2: an event file is a duplicate that reads the same file, held up
    /// to the cap (clones share one), released when the last clone is
    /// dropped, and never serialised.
    #[cfg(unix)]
    #[test]
    fn event_file_is_held_up_to_the_cap_and_released_on_drop() {
        use std::io::Write as _;
        use std::os::unix::fs::FileExt as _;
        let mut scratch = tempfile::tempfile().unwrap();
        scratch.write_all(b"inert").unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let first = EventFile::try_hold(scratch.as_fd(), &count, 2).expect("first file");
        let clone = first.clone();
        assert_eq!(count.load(Ordering::Acquire), 1, "a clone took a second slot");
        assert_ne!(first.as_fd().as_raw_fd(), scratch.as_raw_fd(), "not a duplicate");
        let dup = std::fs::File::from(first.as_fd().try_clone_to_owned().unwrap());
        let mut bytes = [0u8; 5];
        dup.read_exact_at(&mut bytes, 0).unwrap();
        assert_eq!(&bytes, b"inert");
        assert!(
            first.proc_path().starts_with("/proc/self/fd/"),
            "{}",
            first.proc_path().display()
        );
        #[cfg(target_os = "linux")]
        assert_eq!(std::fs::read(first.proc_path()).unwrap(), b"inert");

        let second = EventFile::try_hold(scratch.as_fd(), &count, 2).expect("second file");
        assert!(
            EventFile::try_hold(scratch.as_fd(), &count, 2).is_none(),
            "held past the cap"
        );
        assert_eq!(count.load(Ordering::Acquire), 2);

        let event = FileEvent::Execute {
            path: PathBuf::new(),
            pid: 7,
            file: Some(second),
        };
        let json = serde_json::to_string(&event).unwrap();
        assert!(!json.contains("file"), "{json}");
        drop(event);
        drop(first);
        assert_eq!(count.load(Ordering::Acquire), 1, "the clone still holds its file");
        drop(clone);
        assert_eq!(count.load(Ordering::Acquire), 0);
    }
}
