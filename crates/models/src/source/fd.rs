//! [`FdSource`]: positional reads from an open descriptor, with the file's
//! stamp taken at open and compared again on request.

use std::fs::File;
use std::sync::Arc;
use std::time::SystemTime;

use prx_sd_safefs::stamp::FileStamp;

use super::{IDENTITY_LABEL_MAX, ModelSource, SourceError, SourceIdentity, available};
use crate::budget::Budget;
use crate::finding::{LengthCap, sanitise};

/// What `fstat` said at open. Unix carries the full [`FileStamp`] (device,
/// inode, size, change time); other platforms have no stable file index or
/// change time in `std`, so size and modification time stand in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct OpenStamp {
    stamp: Option<FileStamp>,
    size: u64,
    modified: Option<SystemTime>,
}

impl OpenStamp {
    fn of(file: &File) -> Result<Self, SourceError> {
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(SourceError::io("not a regular file"));
        }
        Ok(Self {
            stamp: FileStamp::of(&meta),
            size: meta.len(),
            modified: meta.modified().ok(),
        })
    }
}

/// An open regular file.
///
/// Reads never go past the size recorded at open, and
/// [`FdSource::verify_unchanged`] tells the caller whether the file changed
/// while it was analysed (callers then report the analysis as incomplete).
#[derive(Debug)]
pub struct FdSource {
    file: File,
    opened: OpenStamp,
    identity: SourceIdentity,
    budget: Arc<Budget>,
}

impl FdSource {
    /// Takes an open descriptor; `fstat`: regular file; records the stamp.
    pub fn new(file: File, display: &str, budget: Arc<Budget>) -> Result<Self, SourceError> {
        let opened = OpenStamp::of(&file)?;
        let display = sanitise(display, LengthCap::Bytes(IDENTITY_LABEL_MAX));
        // Without a stamp there is no file index: a weak identity, never
        // (0, 0) shared by every file (audit F-3 (b)).
        let size = opened.size;
        let identity = opened.stamp.map_or_else(
            || SourceIdentity::WeakFile {
                display: display.clone(),
                size,
            },
            |s| SourceIdentity::File {
                display: display.clone(),
                dev: s.dev,
                ino: s.ino,
                size,
            },
        );
        Ok(Self {
            file,
            opened,
            identity,
            budget,
        })
    }

    /// Re-`fstat`; a changed stamp is `SourceError::Changed` (callers report Incomplete).
    pub fn verify_unchanged(&self) -> Result<(), SourceError> {
        let now = OpenStamp::of(&self.file).map_err(|_| SourceError::Changed)?;
        let same = match (self.opened.stamp, now.stamp) {
            (Some(before), Some(after)) => before == after,
            (None, None) => self.opened.size == now.size && self.opened.modified == now.modified,
            _ => false,
        };
        if same { Ok(()) } else { Err(SourceError::Changed) }
    }

    /// The stamp taken at open (Unix only; `None` elsewhere).
    pub const fn stamp(&self) -> Option<FileStamp> {
        self.opened.stamp
    }

    #[cfg(unix)]
    fn pread(&self, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
        use std::os::unix::fs::FileExt;
        self.file.read_at(buf, offset)
    }

    #[cfg(windows)]
    fn pread(&self, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
        use std::os::windows::fs::FileExt;
        self.file.seek_read(buf, offset)
    }
}

impl ModelSource for FdSource {
    fn len(&self) -> u64 {
        self.opened.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, SourceError> {
        let n = available(self.opened.size, offset, buf.len());
        if n == 0 {
            return Ok(0);
        }
        self.budget.read(u64::try_from(n).unwrap_or(u64::MAX))?;
        let dst = buf.get_mut(..n).ok_or_else(|| SourceError::io("short read"))?;
        let mut done = 0usize;
        while done < n {
            let pos = offset
                .checked_add(u64::try_from(done).unwrap_or(u64::MAX))
                .ok_or_else(|| SourceError::io("short read"))?;
            let rest = dst.get_mut(done..).ok_or_else(|| SourceError::io("short read"))?;
            match self.pread(rest, pos) {
                // The file shrank below the size recorded at open.
                Ok(0) => return Err(SourceError::Changed),
                Ok(k) => done = done.saturating_add(k),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(n)
    }

    fn identity(&self) -> &SourceIdentity {
        &self.identity
    }

    fn verify_unchanged(&self) -> Result<(), SourceError> {
        Self::verify_unchanged(self)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::budget::{BudgetLimits, Limit, StepCaps};

    fn budget(input: u64) -> Arc<Budget> {
        Budget::new(BudgetLimits::from_engine_limits(
            Instant::now() + Duration::from_secs(60),
            1 << 20,
            input,
            StepCaps::DEFAULT,
        ))
    }

    fn temp_file(content: &[u8]) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("model.bin");
        std::fs::write(&path, content).unwrap();
        (dir, path)
    }

    #[test]
    fn fd_source_reads_within_stamp_size_and_charges_budget() {
        let (_dir, path) = temp_file(b"GGUF\x03\x00\x00\x00rest");
        let b = budget(0);
        let src = FdSource::new(File::open(&path).unwrap(), "model.bin", Arc::clone(&b)).unwrap();
        assert_eq!(src.len(), 12);
        let mut buf = [0u8; 8];
        src.read_exact_at(0, &mut buf).unwrap();
        assert_eq!(&buf, b"GGUF\x03\x00\x00\x00");
        assert_eq!(src.read_at(10, &mut buf).unwrap(), 2);
        assert_eq!(src.read_at(12, &mut buf).unwrap(), 0);
        assert_eq!(b.bytes_read(), 10);
        #[cfg(unix)]
        {
            assert!(matches!(src.identity(), SourceIdentity::File { size: 12, .. }));
            let stamp = src.stamp().unwrap();
            assert_eq!(src.identity().stable_file_key(), Some((stamp.dev, stamp.ino, 12)));
        }
        #[cfg(not(unix))]
        {
            assert!(matches!(src.identity(), SourceIdentity::WeakFile { size: 12, .. }));
            assert_eq!(src.identity().stable_file_key(), None);
        }
        src.verify_unchanged().unwrap();
    }

    #[test]
    fn weak_and_derived_identities_are_never_cache_keys() {
        let weak = SourceIdentity::WeakFile {
            display: "a.gguf".into(),
            size: 1,
        };
        assert_eq!(weak.stable_file_key(), None);
        let buffer = SourceIdentity::Buffer {
            label: "b".into(),
            size: 1,
        };
        assert_eq!(buffer.stable_file_key(), None);
        let file = SourceIdentity::File {
            display: "a.gguf".into(),
            dev: 3,
            ino: 9,
            size: 1,
        };
        assert_eq!(file.stable_file_key(), Some((3, 9, 1)));
    }

    #[test]
    fn fd_source_input_cap_refuses_read() {
        let (_dir, path) = temp_file(&[0u8; 64]);
        let src = FdSource::new(File::open(&path).unwrap(), "m", budget(16)).unwrap();
        let mut buf = [0u8; 32];
        assert_eq!(
            src.read_at(0, &mut buf).unwrap_err(),
            SourceError::Limit(Limit::InputBytes { limit_bytes: 16 })
        );
    }

    #[test]
    fn fd_source_rejects_changed_stamp() {
        let (_dir, path) = temp_file(b"0123456789");
        let src = FdSource::new(File::open(&path).unwrap(), "m", budget(0)).unwrap();
        src.verify_unchanged().unwrap();
        // Rewrite in place with a different size: size and change time move.
        let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(b"appended").unwrap();
        f.sync_all().unwrap();
        assert_eq!(src.verify_unchanged().unwrap_err(), SourceError::Changed);
        // Reads stay within the size recorded at open.
        assert_eq!(src.len(), 10);
        let mut buf = [0u8; 32];
        assert_eq!(src.read_at(0, &mut buf).unwrap(), 10);
    }

    #[test]
    fn fd_source_shrunk_file_is_changed_not_short() {
        let (_dir, path) = temp_file(b"0123456789");
        let src = FdSource::new(File::open(&path).unwrap(), "m", budget(0)).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(4)
            .unwrap();
        let mut buf = [0u8; 10];
        assert_eq!(src.read_at(0, &mut buf).unwrap_err(), SourceError::Changed);
    }

    #[cfg(unix)]
    #[test]
    fn fd_source_refuses_non_regular_file() {
        let dir = tempfile::tempdir().unwrap();
        let err = FdSource::new(File::open(dir.path()).unwrap(), "dir", budget(0)).unwrap_err();
        assert_eq!(err, SourceError::io("not a regular file"));
    }
}
