//! Positional, endian-aware reads of the GGUF header through the page cache.

use crate::budget::{Budget, Limit};
use crate::source::{ModelSource, PageCache, SourceError};

/// Why an analysis step stopped early.
#[derive(Debug)]
pub(super) enum Stop {
    /// A budget refusal: the analysis is incomplete, findings so far stay.
    Limit(Limit),
    /// An i/o error or a changed source: returned to the caller.
    Source(SourceError),
}

impl From<SourceError> for Stop {
    fn from(e: SourceError) -> Self {
        match e {
            SourceError::Limit(l) => Self::Limit(l),
            other => Self::Source(other),
        }
    }
}

impl From<Limit> for Stop {
    fn from(l: Limit) -> Self {
        Self::Limit(l)
    }
}

/// A header read failed.
#[derive(Debug)]
pub(super) enum ReadErr {
    /// The structure runs past the end of the object at this offset.
    Truncated {
        at: u64,
    },
    Stop(Stop),
}

impl From<SourceError> for ReadErr {
    fn from(e: SourceError) -> Self {
        Self::Stop(e.into())
    }
}

impl From<Limit> for ReadErr {
    fn from(l: Limit) -> Self {
        Self::Stop(Stop::Limit(l))
    }
}

/// A cursor over the object, reading through a [`PageCache`].
pub(super) struct Cursor<'a> {
    cache: PageCache<'a>,
    len: u64,
    pos: u64,
    big_endian: bool,
}

impl<'a> Cursor<'a> {
    /// A cursor at offset 0; reserves the page cache in `budget`.
    pub(super) fn new(src: &'a dyn ModelSource, budget: &'a Budget) -> Result<Self, Limit> {
        Ok(Self {
            cache: PageCache::new(src, budget)?,
            len: src.len(),
            pos: 0,
            big_endian: false,
        })
    }

    pub(super) const fn pos(&self) -> u64 {
        self.pos
    }

    pub(super) const fn seek(&mut self, pos: u64) {
        self.pos = pos;
    }

    pub(super) const fn set_big_endian(&mut self, yes: bool) {
        self.big_endian = yes;
    }

    /// Bytes left after the cursor.
    pub(super) const fn remaining(&self) -> u64 {
        self.len.saturating_sub(self.pos)
    }

    /// Fails with [`ReadErr::Truncated`] unless `n` bytes follow the cursor.
    const fn need(&self, n: u64) -> Result<(), ReadErr> {
        match self.pos.checked_add(n) {
            Some(end) if end <= self.len => Ok(()),
            _ => Err(ReadErr::Truncated { at: self.pos }),
        }
    }

    /// Fills `buf` from the cursor and advances.
    pub(super) fn read_into(&mut self, buf: &mut [u8]) -> Result<(), ReadErr> {
        let n = u64::try_from(buf.len()).map_err(|_| ReadErr::Truncated { at: self.pos })?;
        self.need(n)?;
        self.cache.read(self.pos, buf)?;
        self.pos = self.pos.saturating_add(n);
        Ok(())
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], ReadErr> {
        let mut b = [0u8; N];
        self.read_into(&mut b)?;
        Ok(b)
    }

    /// Advances by `n` bytes, which must lie inside the object.
    pub(super) fn skip(&mut self, n: u64) -> Result<(), ReadErr> {
        self.need(n)?;
        self.pos = self.pos.saturating_add(n);
        Ok(())
    }

    pub(super) fn u8(&mut self) -> Result<u8, ReadErr> {
        let [b] = self.array::<1>()?;
        Ok(b)
    }

    pub(super) fn u16(&mut self) -> Result<u16, ReadErr> {
        let b = self.array::<2>()?;
        Ok(if self.big_endian {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        })
    }

    pub(super) fn u32(&mut self) -> Result<u32, ReadErr> {
        let b = self.array::<4>()?;
        Ok(if self.big_endian {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        })
    }

    pub(super) fn u64(&mut self) -> Result<u64, ReadErr> {
        let b = self.array::<8>()?;
        Ok(if self.big_endian {
            u64::from_be_bytes(b)
        } else {
            u64::from_le_bytes(b)
        })
    }

    /// A count or length field: `u32` in GGUF v1, `u64` from v2 on.
    pub(super) fn count(&mut self, v1: bool) -> Result<u64, ReadErr> {
        if v1 { self.u32().map(u64::from) } else { self.u64() }
    }
}
