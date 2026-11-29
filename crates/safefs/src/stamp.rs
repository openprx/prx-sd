//! The identity and change stamp of a file (all platforms; P002 batch 1e
//! design 14.2 item 1).
//!
//! A destructive call that acts on a scan verdict compares the entry it is
//! about to act on with the stamp of the descriptor that was scanned, and
//! refuses when they differ, so a file put at the name after the scan is
//! never the one removed or moved.
//!
//! - `dev` and `ino` change on an atomic replacement (editor save, package
//!   manager, `mv`).
//! - `size` and `ctime` change on an in-place rewrite. An unprivileged
//!   process cannot set `ctime`, so a writer cannot roll it back; `ctime`
//!   also changes on `chmod`, `chown`, extended attribute and link-count
//!   changes, each of which then refuses the call (fails safe).
//!
//! Not detected: a rewrite with the same size inside the file system's
//! `ctime` granularity (1 s on FAT and HFS+; nanoseconds on ext4, XFS, btrfs
//! and APFS).

/// Device, inode, size and change time of a file, as `std` reports them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct FileStamp {
    /// Device (`st_dev`).
    pub dev: u64,
    /// Inode (`st_ino`).
    pub ino: u64,
    /// Size in bytes (`st_size`).
    pub size: u64,
    /// Change time, seconds (`st_ctime`).
    pub ctime_sec: i64,
    /// Change time, nanoseconds (`st_ctime_nsec`).
    pub ctime_nsec: i64,
}

impl FileStamp {
    /// The stamp in `metadata` (Unix: `MetadataExt`). Other platforms have no
    /// stable file index or change time in `std`: `None`.
    #[cfg(unix)]
    pub fn of(metadata: &std::fs::Metadata) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        Some(Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
            size: metadata.size(),
            ctime_sec: metadata.ctime(),
            ctime_nsec: metadata.ctime_nsec(),
        })
    }

    /// The stamp in `metadata` (Unix: `MetadataExt`). Other platforms have no
    /// stable file index or change time in `std`: `None`.
    #[cfg(not(unix))]
    pub const fn of(_metadata: &std::fs::Metadata) -> Option<Self> {
        None
    }

    /// `Some(after)` only when `before == after` (both `Some`): the file did
    /// not change while it was read.
    pub fn stable(before: Option<Self>, after: Option<Self>) -> Option<Self> {
        match (before, after) {
            (Some(b), Some(a)) if b == a => Some(a),
            _ => None,
        }
    }

    /// Whether `other` is the same file (device and inode), whatever its
    /// size and change time.
    pub const fn same_file(&self, other: &Self) -> bool {
        self.dev == other.dev && self.ino == other.ino
    }
}

#[cfg(test)]
mod tests {
    use super::FileStamp;

    #[test]
    fn stamp_stable_requires_equal_before_and_after() {
        let s = FileStamp {
            dev: 1,
            ino: 2,
            size: 3,
            ctime_sec: 4,
            ctime_nsec: 5,
        };
        assert_eq!(FileStamp::stable(Some(s), Some(s)), Some(s));
        for changed in [
            FileStamp { dev: 9, ..s },
            FileStamp { ino: 9, ..s },
            FileStamp { size: 9, ..s },
            FileStamp { ctime_sec: 9, ..s },
            FileStamp { ctime_nsec: 9, ..s },
        ] {
            assert_eq!(FileStamp::stable(Some(s), Some(changed)), None, "{changed:?}");
        }
        assert_eq!(FileStamp::stable(None, Some(s)), None);
        assert_eq!(FileStamp::stable(Some(s), None), None);
        assert_eq!(FileStamp::stable(None, None), None);
    }

    #[test]
    fn same_file_compares_device_and_inode_only() {
        let s = FileStamp {
            dev: 1,
            ino: 2,
            size: 3,
            ctime_sec: 4,
            ctime_nsec: 5,
        };
        assert!(s.same_file(&FileStamp {
            size: 9,
            ctime_sec: 9,
            ctime_nsec: 9,
            ..s
        }));
        assert!(!s.same_file(&FileStamp { dev: 9, ..s }));
        assert!(!s.same_file(&FileStamp { ino: 9, ..s }));
    }
}
