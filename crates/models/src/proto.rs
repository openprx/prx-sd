//! The protobuf wire reader shared by the ONNX and TensorFlow walkers.
//!
//! A
//! windowed positional reader with bounds-checked varints, length-delimited
//! payloads and skips, and the memory ledger of what a walk keeps.
//!
//! Every length is checked against the end of its enclosing message before it
//! is used, and a field of an unexpected wire type is skipped, as a protobuf
//! parser treats an unknown field. Bulk payloads are never read: a walker
//! records their extent and moves on.

use crate::budget::{Budget, Limit, Reservation};
use crate::source::{ModelSource, SourceError};

/// Read window.
const WINDOW: usize = 64 * 1024;
/// Bytes of a string kept.
pub const TEXT_KEEP: u64 = 4096;
/// Memory charged in steps of this size.
const CHUNK: u64 = 1024 * 1024;
/// Fields between two budget polls.
const POLL_EVERY: u64 = 4096;

/// Why a walk stopped.
#[derive(Debug)]
pub enum Stop {
    Limit(Limit),
    Source(SourceError),
    /// The bytes are not well-formed protobuf of the expected shape.
    Malformed(&'static str),
}

impl From<Limit> for Stop {
    fn from(l: Limit) -> Self {
        Self::Limit(l)
    }
}

impl From<SourceError> for Stop {
    fn from(e: SourceError) -> Self {
        match e {
            SourceError::Limit(l) => Self::Limit(l),
            other => Self::Source(other),
        }
    }
}

/// The windowed reader and its memory ledger.
pub struct Reader<'a> {
    pub src: &'a dyn ModelSource,
    pub b: &'a Budget,
    buf: Vec<u8>,
    base: u64,
    held: usize,
    guards: Vec<Reservation<'a>>,
    charged: u64,
    used: u64,
    ticks: u64,
}

impl<'a> Reader<'a> {
    pub fn new(src: &'a dyn ModelSource, b: &'a Budget) -> Result<Self, Limit> {
        let window = b.alloc(u64::try_from(WINDOW).unwrap_or(0))?;
        Ok(Self {
            src,
            b,
            buf: vec![0u8; WINDOW],
            base: 0,
            held: 0,
            guards: vec![window],
            charged: 0,
            used: 0,
            ticks: 0,
        })
    }

    /// Charges `bytes` of kept facts to the budget, a chunk at a time.
    pub fn charge(&mut self, bytes: u64) -> Result<(), Stop> {
        self.used = self.used.saturating_add(bytes);
        while self.used > self.charged {
            self.guards.push(self.b.alloc(CHUNK)?);
            self.charged = self.charged.saturating_add(CHUNK);
        }
        Ok(())
    }

    /// Counts one field; polls the budget every 4,096.
    pub fn tick(&mut self) -> Result<(), Stop> {
        self.ticks = self.ticks.wrapping_add(1);
        if self.ticks.is_multiple_of(POLL_EVERY) {
            self.b.check()?;
        }
        Ok(())
    }

    fn byte(&mut self, pos: u64) -> Result<u8, Stop> {
        let held = u64::try_from(self.held).unwrap_or(0);
        if pos < self.base || pos >= self.base.saturating_add(held) {
            let n = self.src.read_at(pos, &mut self.buf)?;
            self.base = pos;
            self.held = n;
        }
        let at = usize::try_from(pos.saturating_sub(self.base)).unwrap_or(usize::MAX);
        match self.buf.get(at) {
            Some(b) if at < self.held => Ok(*b),
            _ => Err(Stop::Malformed("truncated message")),
        }
    }

    pub fn varint(&mut self, pos: &mut u64, end: u64) -> Result<u64, Stop> {
        let mut value = 0u64;
        for shift in (0..70).step_by(7) {
            if *pos >= end {
                return Err(Stop::Malformed("varint runs past its message"));
            }
            let byte = self.byte(*pos)?;
            *pos = pos.saturating_add(1);
            if shift < 64 {
                value |= u64::from(byte & 0x7F) << shift;
            }
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(Stop::Malformed("varint longer than 10 bytes"))
    }

    /// A length-delimited field's payload range, checked against `end`.
    pub fn payload(&mut self, pos: &mut u64, end: u64) -> Result<(u64, u64), Stop> {
        let len = self.varint(pos, end)?;
        let start = *pos;
        let stop = start
            .checked_add(len)
            .filter(|s| *s <= end)
            .ok_or(Stop::Malformed("length runs past its message"))?;
        *pos = stop;
        Ok((start, stop))
    }

    /// Text of a payload: at most [`TEXT_KEEP`] bytes, lossy.
    pub fn text(&mut self, start: u64, stop: u64) -> Result<String, Stop> {
        self.text_up_to(start, stop, TEXT_KEEP)
    }

    /// Text of a payload, at most `cap` bytes, lossy.
    pub fn text_up_to(&mut self, start: u64, stop: u64, cap: u64) -> Result<String, Stop> {
        let want = stop.saturating_sub(start).min(cap);
        let bytes = self.bytes(start, want)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// `len` bytes at `start`, reserved in the budget while they are read.
    pub fn bytes(&self, start: u64, len: u64) -> Result<Vec<u8>, Stop> {
        let _held = self.b.alloc(len)?;
        let mut bytes = vec![0u8; usize::try_from(len).unwrap_or(0)];
        self.src.read_exact_at(start, &mut bytes)?;
        Ok(bytes)
    }

    pub fn skip(&mut self, wire: u64, pos: &mut u64, end: u64) -> Result<(), Stop> {
        match wire {
            0 => self.varint(pos, end).map(|_| ()),
            1 => advance(pos, 8, end),
            5 => advance(pos, 4, end),
            2 => self.payload(pos, end).map(|_| ()),
            _ => Err(Stop::Malformed("group or unknown wire type")),
        }
    }
}

fn advance(pos: &mut u64, by: u64, end: u64) -> Result<(), Stop> {
    let next = pos
        .checked_add(by)
        .filter(|n| *n <= end)
        .ok_or(Stop::Malformed("fixed field runs past its message"))?;
    *pos = next;
    Ok(())
}
