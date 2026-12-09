//! Random-access readers over model objects (design P011 MF0 3).
//!
//! Every parser reads through [`ModelSource`]: positional reads only, short
//! reads only at end of file, never a memory map (FUSE and network files can
//! raise `SIGBUS` on a mapping). Reads are charged to the [`Budget`] the
//! source was built with.
//!
//! - [`FdSource`]: an open descriptor, with the stamp taken at open.
//! - [`SliceSource`]: an owned buffer (children, tests).
//! - [`WindowSource`]: a range of a parent source (for example a GGUF inside
//!   a llamafile).
//! - [`PageCache`]: 16 pages of 1 MiB in front of a source, for header
//!   parsing that jumps between areas.
//!
//! [`read_declared`] is the one way to read a byte string whose length comes
//! from the file: the length is checked against the remaining file size and
//! its cap before the memory is reserved and before anything is allocated.

mod fd;
mod page_cache;

use std::sync::Arc;

pub use fd::FdSource;
pub use page_cache::{PAGE_COUNT, PAGE_SIZE, PageCache};

use crate::budget::{Budget, Limit, Reservation};
use crate::finding::{LengthCap, sanitise};

/// Longest message kept in [`SourceError::Io`].
pub const IO_MESSAGE_MAX: usize = 256;
/// Longest lineage component or label kept in a [`SourceIdentity`].
pub const IDENTITY_LABEL_MAX: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SourceError {
    /// Capped at 256 bytes, see [`SourceError::io`].
    #[error("i/o error: {0}")]
    Io(String),
    /// Budget refusal on the read.
    #[error(transparent)]
    Limit(#[from] Limit),
    #[error("source changed during analysis")]
    Changed,
    /// Range hole of the bench's `RangeSource` (MF15 only).
    #[error("range not available")]
    Unavailable,
}

impl SourceError {
    /// `Io` with the message sanitised and capped at 256 bytes.
    pub fn io(message: &str) -> Self {
        Self::Io(sanitise(message, LengthCap::Bytes(IO_MESSAGE_MAX)))
    }

    fn short_read() -> Self {
        Self::io("short read")
    }
}

impl From<std::io::Error> for SourceError {
    fn from(e: std::io::Error) -> Self {
        Self::io(&e.to_string())
    }
}

/// Identity for reports and caches. Never a path that is opened again.
///
/// Only [`SourceIdentity::stable_file_key`] may key a cache across objects:
/// a file without a stable file index ([`SourceIdentity::WeakFile`]) has none,
/// so two such files can never share a cache entry (audit F-3 (b)).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SourceIdentity {
    /// A file whose device and inode were read at open (Unix).
    File {
        display: String,
        dev: u64,
        ino: u64,
        size: u64,
    },
    /// A file whose platform gives no stable file index through `std`
    /// (Windows: volume serial and file index are not stable API). Fails
    /// closed: never a cache key.
    WeakFile {
        display: String,
        size: u64,
    },
    Child {
        lineage: Vec<String>,
        size: u64,
    },
    Buffer {
        label: String,
        size: u64,
    },
}

impl SourceIdentity {
    /// `(dev, ino, size)` of a file with a stable index; `None` for every
    /// other identity, which a cache keyed across objects must not use.
    pub const fn stable_file_key(&self) -> Option<(u64, u64, u64)> {
        match self {
            Self::File { dev, ino, size, .. } => Some((*dev, *ino, *size)),
            Self::WeakFile { .. } | Self::Child { .. } | Self::Buffer { .. } => None,
        }
    }

    /// Lineage of a child at `component` inside the object with this identity.
    fn child(&self, component: &str, size: u64) -> Self {
        let mut lineage = match self {
            Self::File { display, .. } | Self::WeakFile { display, .. } => vec![display.clone()],
            Self::Child { lineage, .. } => lineage.clone(),
            Self::Buffer { label, .. } => vec![label.clone()],
        };
        lineage.push(sanitise(component, LengthCap::Bytes(IDENTITY_LABEL_MAX)));
        Self::Child { lineage, size }
    }
}

pub trait ModelSource: Send + Sync {
    fn len(&self) -> u64;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// pread-style; short reads only at end of file; never mmap (FUSE and network files
    /// can SIGBUS a mapping). Every call is charged to the budget the source was built with.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, SourceError>;

    fn identity(&self) -> &SourceIdentity;

    /// Checks that the object has not changed since the source was opened;
    /// a change is [`SourceError::Changed`].
    ///
    /// Required, with no default: a wrapper source must forward it to the
    /// source it reads from (as [`WindowSource`] does), or change detection
    /// would silently stop. Only a source over immutable memory may return
    /// `Ok(())` unconditionally.
    fn verify_unchanged(&self) -> Result<(), SourceError>;

    /// Reads exactly `buf.len()` bytes or fails (`Io("short read")` before end of file).
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), SourceError> {
        let mut done = 0usize;
        while done < buf.len() {
            let pos = offset
                .checked_add(u64::try_from(done).map_err(|_| SourceError::short_read())?)
                .ok_or_else(SourceError::short_read)?;
            let rest = buf.get_mut(done..).ok_or_else(SourceError::short_read)?;
            match self.read_at(pos, rest)? {
                0 => return Err(SourceError::short_read()),
                n => done = done.saturating_add(n),
            }
        }
        Ok(())
    }
}

/// Bytes available at `offset` for a request of `want` bytes in a source of `len` bytes.
fn available(len: u64, offset: u64, want: usize) -> usize {
    let remaining = len.saturating_sub(offset);
    usize::try_from(remaining).map_or(want, |r| r.min(want))
}

/// An owned buffer: children, test inputs.
#[derive(Debug, Clone)]
pub struct SliceSource {
    bytes: Arc<[u8]>,
    identity: SourceIdentity,
    budget: Option<Arc<Budget>>,
}

impl SliceSource {
    /// A buffer whose reads are not charged (its bytes were charged when produced).
    pub fn new(bytes: impl Into<Arc<[u8]>>, label: &str) -> Self {
        let bytes = bytes.into();
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        Self {
            bytes,
            identity: SourceIdentity::Buffer {
                label: sanitise(label, LengthCap::Bytes(IDENTITY_LABEL_MAX)),
                size,
            },
            budget: None,
        }
    }

    /// Charges every read to `budget`, like a descriptor source.
    #[must_use]
    pub fn with_budget(mut self, budget: Arc<Budget>) -> Self {
        self.budget = Some(budget);
        self
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl ModelSource for SliceSource {
    fn len(&self) -> u64 {
        u64::try_from(self.bytes.len()).unwrap_or(u64::MAX)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, SourceError> {
        let n = available(self.len(), offset, buf.len());
        if n == 0 {
            return Ok(0);
        }
        if let Some(budget) = &self.budget {
            budget.read(u64::try_from(n).unwrap_or(u64::MAX))?;
        }
        let start = usize::try_from(offset).map_err(|_| SourceError::short_read())?;
        let end = start.checked_add(n).ok_or_else(SourceError::short_read)?;
        let src = self.bytes.get(start..end).ok_or_else(SourceError::short_read)?;
        let dst = buf.get_mut(..n).ok_or_else(SourceError::short_read)?;
        dst.copy_from_slice(src);
        Ok(n)
    }

    fn identity(&self) -> &SourceIdentity {
        &self.identity
    }

    fn verify_unchanged(&self) -> Result<(), SourceError> {
        // The bytes are owned and immutable.
        Ok(())
    }
}

/// A range `[offset, offset + len)` of a parent source. Reads are charged by the parent.
pub struct WindowSource<'a> {
    parent: &'a dyn ModelSource,
    offset: u64,
    len: u64,
    identity: SourceIdentity,
}

impl std::fmt::Debug for WindowSource<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WindowSource")
            .field("offset", &self.offset)
            .field("len", &self.len)
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

impl<'a> WindowSource<'a> {
    /// Refuses a window that does not lie inside the parent.
    pub fn new(parent: &'a dyn ModelSource, offset: u64, len: u64, component: &str) -> Result<Self, SourceError> {
        let end = offset
            .checked_add(len)
            .ok_or_else(|| SourceError::io("window outside its parent"))?;
        if end > parent.len() {
            return Err(SourceError::io("window outside its parent"));
        }
        Ok(Self {
            parent,
            offset,
            len,
            identity: parent.identity().child(component, len),
        })
    }

    /// Offset of the window in its parent.
    pub const fn parent_offset(&self) -> u64 {
        self.offset
    }
}

impl ModelSource for WindowSource<'_> {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, SourceError> {
        let n = available(self.len, offset, buf.len());
        if n == 0 {
            return Ok(0);
        }
        let pos = self.offset.checked_add(offset).ok_or_else(SourceError::short_read)?;
        let dst = buf.get_mut(..n).ok_or_else(SourceError::short_read)?;
        self.parent.read_at(pos, dst)
    }

    fn identity(&self) -> &SourceIdentity {
        &self.identity
    }

    fn verify_unchanged(&self) -> Result<(), SourceError> {
        self.parent.verify_unchanged()
    }
}

/// A length or count read from a file failed its checks before allocation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DeclaredLenError {
    /// `offset + declared` overflows.
    #[error("declared length overflows")]
    Overflow,
    /// The declared range runs past the end of the source (structure finding).
    #[error("declared length runs past the end of the file")]
    PastEnd { declared: u64, available: u64 },
    /// The declared length exceeds a cap that a real loader also enforces (structure finding).
    #[error("declared length exceeds its cap")]
    OverCap { declared: u64, cap: u64 },
}

/// Checks a length read from a file before anything is allocated.
///
/// The length is checked against the bytes remaining after `offset` in a
/// source of `file_len` bytes and against `cap`, with checked arithmetic. Call it before [`Budget::alloc`] and before any allocation.
pub const fn check_declared_len(declared: u64, offset: u64, file_len: u64, cap: u64) -> Result<u64, DeclaredLenError> {
    if declared > cap {
        return Err(DeclaredLenError::OverCap { declared, cap });
    }
    let Some(end) = offset.checked_add(declared) else {
        return Err(DeclaredLenError::Overflow);
    };
    if end > file_len {
        return Err(DeclaredLenError::PastEnd {
            declared,
            available: file_len.saturating_sub(offset),
        });
    }
    Ok(declared)
}

/// Failure of [`read_declared`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ReadDeclaredError {
    /// The length failed its structural checks: a finding for the parser, not a limit.
    #[error(transparent)]
    Declared(#[from] DeclaredLenError),
    /// Budget refusal or i/o failure: the analysis is incomplete.
    #[error(transparent)]
    Source(#[from] SourceError),
}

impl From<Limit> for ReadDeclaredError {
    fn from(l: Limit) -> Self {
        Self::Source(SourceError::Limit(l))
    }
}

/// Bytes read by [`read_declared`], with the memory reservation that pays for them.
#[derive(Debug)]
pub struct DeclaredBytes<'b> {
    bytes: Vec<u8>,
    reservation: Reservation<'b>,
}

impl DeclaredBytes<'_> {
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    /// Bytes reserved in the budget for this buffer.
    pub const fn reserved(&self) -> u64 {
        self.reservation.bytes()
    }
}

/// Reads a byte string of `declared` bytes at `offset`.
///
/// `declared` comes from file data. Order (design 3 rules): checked arithmetic against the
/// remaining size and `cap`, then [`Budget::alloc`], then the allocation, then
/// the read. A hostile length therefore allocates nothing.
pub fn read_declared<'b>(
    src: &dyn ModelSource,
    budget: &'b Budget,
    offset: u64,
    declared: u64,
    cap: u64,
) -> Result<DeclaredBytes<'b>, ReadDeclaredError> {
    let len = check_declared_len(declared, offset, src.len(), cap)?;
    let size = usize::try_from(len).map_err(|_| DeclaredLenError::OverCap {
        declared,
        cap: u64::try_from(usize::MAX).unwrap_or(u64::MAX),
    })?;
    let reservation = budget.alloc(len)?;
    let mut bytes = vec![0u8; size];
    src.read_exact_at(offset, &mut bytes)?;
    Ok(DeclaredBytes { bytes, reservation })
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::budget::{BudgetLimits, StepCaps};

    fn budget(memory: u64, input: u64) -> Arc<Budget> {
        Budget::new(BudgetLimits::from_engine_limits(
            Instant::now() + Duration::from_secs(60),
            memory,
            input,
            StepCaps::DEFAULT,
        ))
    }

    #[test]
    fn slice_source_reads_and_short_reads_only_at_end() {
        let s = SliceSource::new(b"0123456789".to_vec(), "buf");
        let mut buf = [0u8; 4];
        assert_eq!(s.read_at(0, &mut buf).unwrap(), 4);
        assert_eq!(&buf, b"0123");
        assert_eq!(s.read_at(8, &mut buf).unwrap(), 2);
        assert_eq!(s.read_at(10, &mut buf).unwrap(), 0);
        assert_eq!(s.read_at(u64::MAX, &mut buf).unwrap(), 0);
        assert_eq!(s.read_exact_at(8, &mut buf).unwrap_err(), SourceError::io("short read"));
        s.read_exact_at(6, &mut buf).unwrap();
        assert_eq!(&buf, b"6789");
        assert_eq!(
            s.identity(),
            &SourceIdentity::Buffer {
                label: "buf".into(),
                size: 10
            }
        );
    }

    #[test]
    fn slice_source_with_budget_charges_reads() {
        let b = budget(1 << 20, 6);
        let s = SliceSource::new(b"0123456789".to_vec(), "buf").with_budget(Arc::clone(&b));
        let mut buf = [0u8; 4];
        s.read_exact_at(0, &mut buf).unwrap();
        assert_eq!(b.bytes_read(), 4);
        // Only the bytes that exist are charged: 2 at offset 8.
        assert_eq!(s.read_at(8, &mut buf).unwrap(), 2);
        assert_eq!(b.bytes_read(), 6);
        assert_eq!(
            s.read_at(0, &mut buf).unwrap_err(),
            SourceError::Limit(Limit::InputBytes { limit_bytes: 6 })
        );
    }

    #[test]
    fn window_source_bounds_and_lineage() {
        let parent = SliceSource::new(b"headPAYLOADtail".to_vec(), "model.gguf");
        let w = WindowSource::new(&parent, 4, 7, "overlay\u{1b}").unwrap();
        assert_eq!(w.len(), 7);
        let mut buf = [0u8; 16];
        assert_eq!(w.read_at(0, &mut buf).unwrap(), 7);
        assert_eq!(buf.get(..7).unwrap(), b"PAYLOAD");
        assert_eq!(w.read_at(5, &mut buf).unwrap(), 2);
        assert_eq!(w.read_at(7, &mut buf).unwrap(), 0);
        assert_eq!(
            w.identity(),
            &SourceIdentity::Child {
                lineage: vec!["model.gguf".into(), "overlay\\u{001B}".into()],
                size: 7
            }
        );
        assert!(WindowSource::new(&parent, 10, 6, "x").is_err());
        assert!(WindowSource::new(&parent, u64::MAX, 2, "x").is_err());
        // A window of a window extends the lineage.
        let inner = WindowSource::new(&w, 1, 2, "inner").unwrap();
        let mut two = [0u8; 2];
        inner.read_exact_at(0, &mut two).unwrap();
        assert_eq!(&two, b"AY");
        assert!(matches!(inner.identity(), SourceIdentity::Child { lineage, .. } if lineage.len() == 3));
    }

    #[test]
    fn length_checked_before_allocation() {
        // A synthetic header: 8-byte little-endian length claiming 2^62 bytes, then 8 bytes.
        let mut file = (1u64 << 62).to_le_bytes().to_vec();
        file.extend_from_slice(b"{\"a\":1}x");
        let src = SliceSource::new(file, "header");
        let b = budget(u64::MAX, 0);
        let declared = u64::from_le_bytes(*src.bytes().first_chunk::<8>().unwrap());
        let err = read_declared(&src, &b, 8, declared, u64::MAX).unwrap_err();
        assert_eq!(
            err,
            ReadDeclaredError::Declared(DeclaredLenError::PastEnd {
                declared: 1 << 62,
                available: 8
            })
        );
        // Nothing was reserved, so nothing was allocated, and nothing was read.
        assert_eq!(b.memory_peak(), 0);
        assert_eq!(b.memory_in_use(), 0);

        // Over a loader cap: refused before the size check.
        assert_eq!(
            read_declared(&src, &b, 8, 8, 4).unwrap_err(),
            ReadDeclaredError::Declared(DeclaredLenError::OverCap { declared: 8, cap: 4 })
        );
        // Overflowing offset arithmetic.
        assert_eq!(
            check_declared_len(2, u64::MAX, u64::MAX, u64::MAX),
            Err(DeclaredLenError::Overflow)
        );
        assert_eq!(b.memory_peak(), 0);

        // Within the file but over the memory budget: a limit, still before allocation.
        let small = budget(4, 0);
        assert_eq!(
            read_declared(&src, &small, 8, 8, u64::MAX).unwrap_err(),
            ReadDeclaredError::Source(SourceError::Limit(Limit::Memory { limit_bytes: 4 }))
        );
        assert_eq!(small.memory_peak(), 0);

        // A valid length reads and holds its reservation until dropped.
        let got = read_declared(&src, &b, 8, 8, 1024).unwrap();
        assert_eq!(got.as_slice(), b"{\"a\":1}x");
        assert_eq!(got.reserved(), 8);
        assert_eq!(b.memory_in_use(), 8);
        drop(got);
        assert_eq!(b.memory_in_use(), 0);
    }

    #[test]
    fn io_message_is_capped_and_sanitised() {
        let SourceError::Io(m) = SourceError::io(&"\u{1b}".repeat(100)) else {
            panic!("variant");
        };
        assert!(m.len() <= IO_MESSAGE_MAX);
        assert!(!m.contains('\u{1b}'));
    }
}
