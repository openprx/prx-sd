//! The object an engine examines (P010 E0 contract section 3.4).
//!
//! A file is opened once by the caller and wrapped with
//! [`ScanObject::from_file`]: one `fstat`, the stamp, and the first 64 KiB
//! read with a positional read. Engines read further through
//! [`ScanObject::read_at`], [`ScanObject::reader`] or, for `Buffer` engines,
//! the shared [`ScanObject::buffer`]. Reads are positional (`pread` on Unix,
//! `seek_read` on Windows) and never map the file: a FUSE or network file can
//! fault a mapping.

use std::fs::File;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use prx_sd_safefs::FileStamp;
use serde::{Deserialize, Serialize};

use crate::ctx::{EngineCtx, Limit};
use crate::descriptor::FileKind;

/// Bytes of the object always held in memory (`prefix()`).
pub const PREFIX_LEN: usize = 64 * 1024;

/// Size of one read of [`ScanObject::buffer`] and of the reader's chunks.
const READ_CHUNK: usize = 1024 * 1024;

/// Who the object is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ObjectIdentity {
    /// The path as given for a top-level file; synthetic for buffers.
    pub display_path: PathBuf,
    /// Lineage below the top-level object; empty at top. Labels only: never
    /// joined to a path and never opened.
    pub lineage: Vec<String>,
    /// Stamp of the descriptor (top-level files on Unix); `None` for children
    /// and buffers.
    pub stamp: Option<FileStamp>,
    pub size: u64,
}

impl ObjectIdentity {
    /// The identity of a top-level object.
    pub fn new(display_path: impl Into<PathBuf>, stamp: Option<FileStamp>, size: u64) -> Self {
        Self {
            display_path: display_path.into(),
            lineage: Vec::new(),
            stamp,
            size,
        }
    }
}

/// Where the object's bytes come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SourceKind {
    File,
    Buffer,
    Child,
}

#[derive(Debug)]
enum Source {
    File(File),
    Buffer(Arc<[u8]>),
}

/// The whole object as read once for `Buffer` engines.
#[derive(Debug, Clone)]
enum BufferRead {
    /// The content, at most the first caller's limit.
    Data(Arc<[u8]>),
    /// The object held more than `limit` bytes when it was read.
    Larger { seen: u64, limit: u64 },
    /// The read failed.
    Failed(Limit),
}

/// One object under scan.
#[derive(Debug)]
pub struct ScanObject {
    identity: ObjectIdentity,
    source: Source,
    prefix: Vec<u8>,
    kind: FileKind,
    buffer: OnceLock<BufferRead>,
}

impl ScanObject {
    /// Wrap an already open descriptor. Refuses anything but a regular file;
    /// takes the stamp and reads the prefix, nothing more.
    pub fn from_file(file: File, display_path: PathBuf) -> io::Result<Self> {
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file"));
        }
        let size = metadata.len();
        let want = usize::try_from(size).map_or(PREFIX_LEN, |s| s.min(PREFIX_LEN));
        let mut prefix = vec![0u8; want];
        let mut filled = 0;
        while let Some(rest) = prefix.get_mut(filled..).filter(|r| !r.is_empty()) {
            let n = pread(&file, rest, filled as u64)?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        prefix.truncate(filled);
        Ok(Self {
            identity: ObjectIdentity::new(display_path, FileStamp::of(&metadata), size),
            source: Source::File(file),
            prefix,
            kind: FileKind::Unknown,
            buffer: OnceLock::new(),
        })
    }

    /// Wrap bytes already in memory (a real-time buffer, an in-memory scan).
    pub fn from_buffer(bytes: Arc<[u8]>, display_path: PathBuf) -> Self {
        let prefix = bytes.get(..bytes.len().min(PREFIX_LEN)).unwrap_or_default().to_vec();
        let size = bytes.len() as u64;
        Self {
            identity: ObjectIdentity::new(display_path, None, size),
            source: Source::Buffer(bytes),
            prefix,
            kind: FileKind::Unknown,
            buffer: OnceLock::new(),
        }
    }

    /// Who the object is.
    pub const fn identity(&self) -> &ObjectIdentity {
        &self.identity
    }

    /// Where its bytes come from.
    pub const fn source_kind(&self) -> SourceKind {
        match self.source {
            Source::File(_) => SourceKind::File,
            Source::Buffer(_) => SourceKind::Buffer,
        }
    }

    /// Nesting depth: 0 for a top-level object.
    pub const fn depth(&self) -> u32 {
        0
    }

    /// The base name of the display path, if it is valid UTF-8.
    pub fn name(&self) -> Option<&str> {
        self.identity.display_path.file_name().and_then(|n| n.to_str())
    }

    /// The first `min(size, 64 KiB)` bytes.
    pub fn prefix(&self) -> &[u8] {
        &self.prefix
    }

    /// The kind decided by the orchestrator ([`ScanObject::classify`]);
    /// `Unknown` before.
    pub const fn file_kind(&self) -> FileKind {
        self.kind
    }

    /// Record the kind decided from the prefix (orchestrator only: engines
    /// get the object by shared reference).
    pub const fn classify(&mut self, kind: FileKind) {
        self.kind = kind;
    }

    /// The stamp of the descriptor now; `None` for buffers and where the
    /// platform has none. Compared with [`ObjectIdentity::stamp`] after the
    /// scan to tell whether the file changed while it was read.
    pub fn current_stamp(&self) -> Option<FileStamp> {
        match &self.source {
            Source::File(file) => file.metadata().ok().and_then(|m| FileStamp::of(&m)),
            Source::Buffer(_) => None,
        }
    }

    /// Positional read at `offset`; never moves a shared cursor; counts
    /// against the input account of `ctx`. Returns 0 at the end.
    pub fn read_at(&self, ctx: &mut EngineCtx<'_>, offset: u64, buf: &mut [u8]) -> Result<usize, Limit> {
        let allowed = ctx.input_allowance(buf.len())?;
        let Some(target) = buf.get_mut(..allowed) else {
            return Ok(0);
        };
        let n = self.raw_read_at(offset, target)?;
        ctx.charge(n);
        Ok(n)
    }

    /// Sequential reader starting at 0, accounted like
    /// [`ScanObject::read_at`].
    pub const fn reader<'a, 'b>(&'a self, ctx: &'a mut EngineCtx<'b>) -> ObjectReader<'a, 'b> {
        ObjectReader {
            object: self,
            ctx,
            offset: 0,
        }
    }

    /// The whole object in memory for a `Buffer` engine whose limit is
    /// `max_bytes`; refused with [`Limit::Size`] above it. Read once per
    /// object and shared between engines; the memory is charged to the
    /// object, the bytes to each engine's input count.
    pub fn buffer(&self, ctx: &mut EngineCtx<'_>, max_bytes: u64) -> Result<Arc<[u8]>, Limit> {
        let too_large = |size: u64| Limit::Size { size, limit: max_bytes };
        if self.identity.size > max_bytes {
            return Err(too_large(self.identity.size));
        }
        let read = self.buffer.get_or_init(|| self.read_whole(max_bytes));
        let data = match read {
            BufferRead::Data(data) if data.len() as u64 <= max_bytes => Arc::clone(data),
            BufferRead::Data(data) => return Err(too_large(data.len() as u64)),
            BufferRead::Larger { seen, limit } if *limit >= max_bytes => {
                return Err(too_large(*seen));
            }
            // A smaller limit read first: read again under this one.
            BufferRead::Larger { .. } => match self.read_whole(max_bytes) {
                BufferRead::Data(data) => data,
                BufferRead::Larger { seen, .. } => return Err(too_large(seen)),
                BufferRead::Failed(limit) => return Err(limit),
            },
            BufferRead::Failed(limit) => return Err(limit.clone()),
        };
        ctx.charge(data.len());
        Ok(data)
    }

    /// Read the object from offset 0 to its end, at most `max_bytes + 1`
    /// bytes so that growth past the limit is seen.
    fn read_whole(&self, max_bytes: u64) -> BufferRead {
        let file = match &self.source {
            Source::Buffer(bytes) => return BufferRead::Data(Arc::clone(bytes)),
            Source::File(file) => file,
        };
        let cap = max_bytes.saturating_add(1);
        let expected = usize::try_from(self.identity.size.min(cap)).unwrap_or(0);
        let mut data = Vec::with_capacity(expected);
        let mut chunk = vec![0u8; READ_CHUNK];
        loop {
            let read_so_far = data.len() as u64;
            if read_so_far >= cap {
                break;
            }
            let want = usize::try_from(cap - read_so_far).map_or(READ_CHUNK, |left| left.min(READ_CHUNK));
            let Some(target) = chunk.get_mut(..want) else {
                break;
            };
            let n = match pread(file, target, read_so_far) {
                Ok(n) => n,
                Err(err) => return BufferRead::Failed(io_limit(&err)),
            };
            if n == 0 {
                break;
            }
            data.extend_from_slice(target.get(..n).unwrap_or_default());
        }
        if data.len() as u64 > max_bytes {
            return BufferRead::Larger {
                seen: data.len() as u64,
                limit: max_bytes,
            };
        }
        BufferRead::Data(data.into())
    }

    /// One positional read without accounting. Once the whole object is in
    /// memory ([`ScanObject::buffer`]), reads are served from it, so every
    /// engine sees the same bytes and the file is read once.
    fn raw_read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Limit> {
        let bytes = match (&self.source, self.buffer.get()) {
            (Source::Buffer(bytes), _) | (Source::File(_), Some(BufferRead::Data(bytes))) => bytes,
            (Source::File(file), _) => return pread(file, buf, offset).map_err(|e| io_limit(&e)),
        };
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let available = bytes.get(start..).unwrap_or_default();
        let n = available.len().min(buf.len());
        if let (Some(dst), Some(src)) = (buf.get_mut(..n), available.get(..n)) {
            dst.copy_from_slice(src);
        }
        Ok(n)
    }
}

/// Sequential reader over a [`ScanObject`], accounted against one run.
#[derive(Debug)]
pub struct ObjectReader<'a, 'b> {
    object: &'a ScanObject,
    ctx: &'a mut EngineCtx<'b>,
    offset: u64,
}

impl ObjectReader<'_, '_> {
    /// Read the next bytes into `buf`; 0 at the end. Calls
    /// [`EngineCtx::check`] first, so a long read stops at the deadline.
    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize, Limit> {
        self.ctx.check()?;
        let n = self.object.read_at(self.ctx, self.offset, buf)?;
        self.offset = self.offset.saturating_add(n as u64);
        Ok(n)
    }
}

/// The limit of a failed read.
fn io_limit(err: &io::Error) -> Limit {
    Limit::Io {
        errno: err.raw_os_error().unwrap_or(0),
    }
}

/// One positional read, retried on `EINTR`.
fn pread(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    loop {
        match positional_read(file, buf, offset) {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            other => return other,
        }
    }
}

#[cfg(unix)]
fn positional_read(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::unix::fs::FileExt as _;
    file.read_at(buf, offset)
}

#[cfg(windows)]
fn positional_read(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    use std::os::windows::fs::FileExt as _;
    file.seek_read(buf, offset)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn ctx(max_input: u64) -> EngineCtx<'static> {
        EngineCtx::new(Duration::from_secs(60), max_input, None)
    }

    fn file_object(content: &[u8]) -> (tempfile::TempDir, ScanObject) {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("obj.bin");
        std::fs::write(&path, content).expect("write");
        let file = File::open(&path).expect("open");
        (dir, ScanObject::from_file(file, path).expect("object"))
    }

    #[test]
    fn from_file_reads_only_the_prefix_and_refuses_directories() {
        let big = vec![7u8; PREFIX_LEN + 10];
        let (_dir, obj) = file_object(&big);
        assert_eq!(obj.prefix().len(), PREFIX_LEN);
        assert_eq!(obj.identity().size, big.len() as u64);
        assert_eq!(obj.source_kind(), SourceKind::File);
        #[cfg(unix)]
        assert!(obj.identity().stamp.is_some());

        let dir = tempfile::tempdir().expect("dir");
        let file = File::open(dir.path()).expect("open dir");
        let err = ScanObject::from_file(file, dir.path().to_path_buf()).expect_err("directory");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn read_at_is_positional_and_accounted() {
        let (_dir, obj) = file_object(b"0123456789");
        let mut c = ctx(0);
        let mut buf = [0u8; 4];
        assert_eq!(obj.read_at(&mut c, 3, &mut buf), Ok(4));
        assert_eq!(&buf, b"3456");
        assert_eq!(obj.read_at(&mut c, 8, &mut buf), Ok(2));
        assert_eq!(obj.read_at(&mut c, 10, &mut buf), Ok(0));
        assert_eq!(c.bytes_read(), 6);

        let mut capped = ctx(5);
        assert_eq!(obj.read_at(&mut capped, 0, &mut buf), Ok(4));
        assert_eq!(obj.read_at(&mut capped, 4, &mut buf), Ok(1));
        assert_eq!(
            obj.read_at(&mut capped, 5, &mut buf),
            Err(Limit::InputBytes { limit_bytes: 5 })
        );
    }

    #[test]
    fn reader_streams_the_whole_object() {
        let content: Vec<u8> = (0..=255u8).cycle().take(3 * 1024 * 1024 + 17).collect();
        for obj in [
            file_object(&content).1,
            ScanObject::from_buffer(content.clone().into(), PathBuf::from("mem")),
        ] {
            let mut c = ctx(0);
            let mut reader = obj.reader(&mut c);
            let mut out = Vec::new();
            let mut chunk = vec![0u8; 100_000];
            loop {
                let n = reader.read(&mut chunk).expect("read");
                if n == 0 {
                    break;
                }
                out.extend_from_slice(chunk.get(..n).expect("n"));
            }
            assert_eq!(out, content);
            assert_eq!(c.bytes_read(), content.len() as u64);
        }
    }

    #[test]
    fn buffer_is_shared_and_refused_above_the_limit() {
        let (_dir, obj) = file_object(b"hello world");
        let mut c = ctx(0);
        let a = obj.buffer(&mut c, 100).expect("buffer");
        let b = obj.buffer(&mut c, 11).expect("buffer");
        assert!(Arc::ptr_eq(&a, &b), "read once");
        assert_eq!(a.as_ref(), b"hello world");
        assert_eq!(obj.buffer(&mut c, 10), Err(Limit::Size { size: 11, limit: 10 }));

        let mem = ScanObject::from_buffer(Arc::from(&b"abc"[..]), PathBuf::from("mem"));
        assert_eq!(mem.buffer(&mut c, 2), Err(Limit::Size { size: 3, limit: 2 }));
        assert_eq!(mem.buffer(&mut c, 3).map(|b| b.to_vec()), Ok(b"abc".to_vec()));
        assert_eq!(mem.current_stamp(), None);
        assert_eq!(mem.identity().stamp, None);
    }

    #[test]
    fn reads_after_the_buffer_come_from_memory() {
        let (dir, obj) = file_object(b"0123456789");
        let mut c = ctx(0);
        assert_eq!(obj.buffer(&mut c, 100).map(|b| b.to_vec()), Ok(b"0123456789".to_vec()));
        // Rewritten in place: a positional read of the file would see it.
        std::fs::write(dir.path().join("obj.bin"), b"abcdefghij").expect("rewrite");
        let mut buf = [0u8; 4];
        assert_eq!(obj.read_at(&mut c, 2, &mut buf), Ok(4));
        assert_eq!(&buf, b"2345");
    }

    #[test]
    fn buffer_sees_growth_past_the_limit() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("grow.bin");
        std::fs::write(&path, b"1234").expect("write");
        let obj = ScanObject::from_file(File::open(&path).expect("open"), path.clone()).expect("object");
        std::fs::write(&path, b"123456789").expect("grow");
        let mut c = ctx(0);
        assert_eq!(obj.buffer(&mut c, 5), Err(Limit::Size { size: 6, limit: 5 }));
        // A larger limit reads again.
        assert_eq!(obj.buffer(&mut c, 100).map(|b| b.len()), Ok(9));
    }
}
