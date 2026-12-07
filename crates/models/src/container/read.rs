//! Bounded access to container bytes: positional readers over a source, member
//! data streams (stored or deflate) with the inflation guards of design 4.4,
//! and child emission.

use std::io::{self, Read, Seek, SeekFrom};

use flate2::Crc;
use flate2::read::DeflateDecoder;

use super::{CHILD_INLINE_MAX, ChildHint, ChildSink};
use crate::budget::{Budget, Limit, StepKind};
use crate::detect::zip_tail::RangeReader;
use crate::source::{ModelSource, ReadDeclaredError, SourceError, read_declared};

/// Inflated bytes allowed per member (design 4.4, inflated per pickle member).
pub const MEMBER_INFLATE_CAP: u64 = 256 * 1024 * 1024;
/// Inflation ratio above which a member is a bomb (design 4.4), once it is past [`RATIO_FLOOR`].
pub const RATIO_CAP: u64 = 200;
/// Output below this size is never judged by ratio (small members compress well).
const RATIO_FLOOR: u64 = 1024 * 1024;
/// Bytes moved per read.
const CHUNK: usize = 64 * 1024;

/// Positional reads over a source for the shared zip walkers.
pub struct SourceRange<'a> {
    pub src: &'a dyn ModelSource,
}

impl RangeReader for SourceRange<'_> {
    fn total_len(&self) -> u64 {
        self.src.len()
    }

    fn fill(&mut self, offset: u64, buf: &mut [u8]) -> Result<bool, SourceError> {
        self.src.read_exact_at(offset, buf).map(|()| true)
    }
}

/// The limit a failed source read stands for.
pub fn source_limit(e: SourceError) -> Limit {
    match e {
        SourceError::Limit(l) => l,
        _ => Limit::unsupported("container bytes could not be read"),
    }
}

/// The limit a failed declared read stands for.
pub fn declared_limit(e: ReadDeclaredError) -> Limit {
    match e {
        ReadDeclaredError::Source(s) => source_limit(s),
        ReadDeclaredError::Declared(_) => Limit::unsupported("declared length runs past the container"),
    }
}

/// Reads `len` bytes at `offset`, at most `cap`, charged to the budget.
pub fn read_bytes(src: &dyn ModelSource, b: &Budget, offset: u64, len: u64, cap: u64) -> Result<Vec<u8>, Limit> {
    read_declared(src, b, offset, len, cap)
        .map(|d| d.as_slice().to_vec())
        .map_err(declared_limit)
}

/// Up to `len` bytes at `offset` (fewer at the end of the source).
pub fn read_head(src: &dyn ModelSource, offset: u64, len: usize) -> Result<Vec<u8>, Limit> {
    let available = src.len().saturating_sub(offset);
    let n = usize::try_from(available).map_or(len, |a| a.min(len));
    let mut buf = vec![0u8; n];
    src.read_exact_at(offset, &mut buf).map_err(source_limit)?;
    Ok(buf)
}

/// A window of a source as `Read`.
pub struct SourceRead<'a> {
    src: &'a dyn ModelSource,
    pos: u64,
    end: u64,
}

impl<'a> SourceRead<'a> {
    pub const fn new(src: &'a dyn ModelSource, offset: u64, len: u64) -> Self {
        Self {
            src,
            pos: offset,
            end: offset.saturating_add(len),
        }
    }
}

fn io_error(e: SourceError) -> io::Error {
    io::Error::other(e)
}

impl Read for SourceRead<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.end.saturating_sub(self.pos);
        let n = usize::try_from(left).map_or(buf.len(), |l| l.min(buf.len()));
        let Some(dst) = buf.get_mut(..n) else {
            return Ok(0);
        };
        if dst.is_empty() {
            return Ok(0);
        }
        let got = self.src.read_at(self.pos, dst).map_err(io_error)?;
        self.pos = self.pos.saturating_add(u64::try_from(got).unwrap_or(u64::MAX));
        Ok(got)
    }
}

/// A whole source as `Read + Seek` (7z).
pub struct SourceCursor<'a> {
    src: &'a dyn ModelSource,
    pos: u64,
}

impl<'a> SourceCursor<'a> {
    pub const fn new(src: &'a dyn ModelSource) -> Self {
        Self { src, pos: 0 }
    }
}

impl Read for SourceCursor<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let got = self.src.read_at(self.pos, buf).map_err(io_error)?;
        self.pos = self.pos.saturating_add(u64::try_from(got).unwrap_or(u64::MAX));
        Ok(got)
    }
}

impl Seek for SourceCursor<'_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let target = match to {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(d) => self.src.len().checked_add_signed(d),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        };
        let pos = target.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek out of range"))?;
        self.pos = pos;
        Ok(pos)
    }
}

/// How member data is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Stored,
    Deflate,
    Other(u16),
}

impl Method {
    pub const fn from_zip(m: u16) -> Self {
        match m {
            0 => Self::Stored,
            8 => Self::Deflate,
            other => Self::Other(other),
        }
    }
}

/// Where member data lies and how it is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DataRef {
    pub offset: u64,
    pub compressed: u64,
    pub method: Method,
}

/// Why member data could not be read in full.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamError {
    /// Per-member cap, ratio guard or total inflate budget (PM-CTR-008).
    Bomb(Limit),
    /// Compression method other than stored or deflate.
    Method(u16),
    /// Corrupt deflate data.
    Corrupt,
    /// Budget or source refusal.
    Limit(Limit),
}

impl StreamError {
    /// The limit this error makes the analysis incomplete with.
    pub fn limit(&self) -> Limit {
        match self {
            Self::Bomb(l) | Self::Limit(l) => l.clone(),
            Self::Method(_) => Limit::unsupported("member compression method"),
            Self::Corrupt => Limit::unsupported("member data does not inflate"),
        }
    }
}

/// Bytes produced and their CRC-32.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Streamed {
    pub len: u64,
    pub crc: u32,
}

/// The stream error an i/o error of a source-backed reader stands for.
pub fn stream_error_of(e: &io::Error) -> StreamError {
    e.get_ref()
        .and_then(|inner| inner.downcast_ref::<SourceError>())
        .cloned()
        .map_or(StreamError::Corrupt, |s| StreamError::Limit(source_limit(s)))
}

/// Streams the data of a member through `out` in chunks, at most `max_out`
/// bytes (fewer when the caller needs only a head), with the inflation guards.
/// Returns what was produced. `out` returning an error stops the stream.
pub fn stream_member(
    src: &dyn ModelSource,
    b: &Budget,
    data: DataRef,
    max_out: u64,
    mut out: impl FnMut(&[u8]) -> Result<(), Limit>,
) -> Result<Streamed, StreamError> {
    let raw = SourceRead::new(src, data.offset, data.compressed);
    let mut reader: Box<dyn Read + '_> = match data.method {
        Method::Stored => Box::new(raw),
        Method::Deflate => Box::new(DeflateDecoder::new(raw)),
        Method::Other(m) => return Err(StreamError::Method(m)),
    };
    let inflating = data.method == Method::Deflate;
    let mut crc = Crc::new();
    let mut total = 0u64;
    let mut buf = vec![0u8; CHUNK];
    while total < max_out {
        let want = usize::try_from(max_out.saturating_sub(total)).map_or(CHUNK, |w| w.min(CHUNK));
        let Some(slot) = buf.get_mut(..want) else {
            break;
        };
        let n = match reader.read(slot) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(stream_error_of(&e)),
        };
        let chunk = slot.get(..n).unwrap_or_default();
        let n64 = u64::try_from(n).unwrap_or(u64::MAX);
        total = total.saturating_add(n64);
        if inflating {
            b.step(StepKind::Inflate, n64).map_err(StreamError::Bomb)?;
            if total > MEMBER_INFLATE_CAP {
                return Err(StreamError::Bomb(Limit::Steps {
                    what: StepKind::Inflate,
                    limit: MEMBER_INFLATE_CAP,
                }));
            }
            if total > RATIO_FLOOR && total > data.compressed.saturating_mul(RATIO_CAP) {
                return Err(StreamError::Bomb(Limit::unsupported("inflation ratio above 200:1")));
            }
        }
        crc.update(chunk);
        out(chunk).map_err(StreamError::Limit)?;
    }
    Ok(Streamed {
        len: total,
        crc: crc.sum(),
    })
}

/// The data of a member in memory, at most `cap` bytes. The memory is
/// charged while the bytes are collected; the caller holds them briefly.
pub fn member_bytes(
    src: &dyn ModelSource,
    b: &Budget,
    data: DataRef,
    cap: u64,
) -> Result<(Vec<u8>, Streamed), StreamError> {
    let mut bytes = Vec::new();
    let mut reserved = Vec::new();
    let streamed = stream_member(src, b, data, cap, |chunk| {
        reserved.push(b.alloc(len64(chunk.len()))?);
        bytes.extend_from_slice(chunk);
        Ok(())
    })?;
    drop(reserved);
    Ok((bytes, streamed))
}

fn len64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// One child about to be handed to a sink.
pub struct ChildSpec<'n> {
    pub name: &'n str,
    pub hint: Option<ChildHint>,
    pub declared: Option<u64>,
    /// Bytes handed out at most.
    pub cap: u64,
}

/// A child on its way to a sink: held inline while it fits in
/// [`CHILD_INLINE_MAX`] bytes, streamed through `begin`, `write` and `end`
/// from the first byte past it (decided on the bytes produced, never on a
/// declared size).
struct Feed {
    buf: Vec<u8>,
    streaming: bool,
}

impl Feed {
    const fn new() -> Self {
        Self {
            buf: Vec::new(),
            streaming: false,
        }
    }

    fn push(&mut self, sink: &mut dyn ChildSink, spec: &ChildSpec<'_>, chunk: &[u8]) -> Result<(), Limit> {
        if self.streaming {
            return sink.write(chunk);
        }
        if self.buf.len().saturating_add(chunk.len()) <= CHILD_INLINE_MAX {
            self.buf.extend_from_slice(chunk);
            return Ok(());
        }
        sink.begin(spec.name, spec.hint, spec.declared)?;
        self.streaming = true;
        sink.write(&std::mem::take(&mut self.buf))?;
        sink.write(chunk)
    }

    /// Hands over an inline child or ends a streamed one. A streamed child
    /// cut short is still ended, so the sink stays consistent; the run is
    /// incomplete with the error.
    fn finish(
        self,
        sink: &mut dyn ChildSink,
        spec: &ChildSpec<'_>,
        result: Result<Streamed, StreamError>,
    ) -> Result<Streamed, StreamError> {
        let closed = if self.streaming {
            sink.end()
        } else if result.is_ok() {
            sink.child(spec.name, spec.hint, spec.declared, &self.buf)
        } else {
            Ok(())
        };
        let streamed = result?;
        closed.map_err(StreamError::Limit)?;
        Ok(streamed)
    }
}

/// Streams member data to `sink` as one child, at most `spec.cap` bytes.
pub fn emit(
    sink: &mut dyn ChildSink,
    b: &Budget,
    src: &dyn ModelSource,
    spec: &ChildSpec<'_>,
    data: DataRef,
) -> Result<Streamed, StreamError> {
    let _held = b.alloc(len64(CHILD_INLINE_MAX)).map_err(StreamError::Limit)?;
    let mut feed = Feed::new();
    let result = stream_member(src, b, data, spec.cap, |chunk| feed.push(sink, spec, chunk));
    feed.finish(sink, spec, result)
}

/// Reads `first` and then `reader` to its end through `out`, charging every
/// byte as inflated output, at most `cap` bytes.
fn read_all(
    b: &Budget,
    reader: &mut dyn Read,
    cap: u64,
    first: &[u8],
    mut out: impl FnMut(&[u8]) -> Result<(), Limit>,
) -> Result<Streamed, StreamError> {
    let mut crc = Crc::new();
    let mut total = 0u64;
    let mut take = |piece: &[u8]| -> Result<(), StreamError> {
        let n = len64(piece.len());
        total = total.saturating_add(n);
        if total > cap {
            return Err(StreamError::Limit(Limit::InputBytes { limit_bytes: cap }));
        }
        b.step(StepKind::Inflate, n).map_err(StreamError::Bomb)?;
        crc.update(piece);
        out(piece).map_err(StreamError::Limit)
    };
    take(first)?;
    let mut chunk = vec![0u8; CHUNK];
    loop {
        let n = match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(stream_error_of(&e)),
        };
        take(chunk.get(..n).unwrap_or_default())?;
    }
    Ok(Streamed {
        len: total,
        crc: crc.sum(),
    })
}

/// Like [`emit`] for bytes that arrive through a reader (7z entries), whose
/// first bytes the caller has already read.
pub fn emit_reader(
    sink: &mut dyn ChildSink,
    b: &Budget,
    reader: &mut dyn Read,
    spec: &ChildSpec<'_>,
    first: &[u8],
) -> Result<Streamed, StreamError> {
    let _held = b.alloc(len64(CHILD_INLINE_MAX)).map_err(StreamError::Limit)?;
    let mut feed = Feed::new();
    let result = read_all(b, reader, spec.cap, first, |piece| feed.push(sink, spec, piece));
    feed.finish(sink, spec, result)
}
