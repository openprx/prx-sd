//! [`PageCache`]: 16 pages of 1 MiB, least recently used first out, in front
//! of a [`ModelSource`], for header parsing that jumps between the KV area and
//! the tensor table. The 16 MiB are reserved in the budget when the cache is
//! built; every miss goes through [`ModelSource::read_at`], which charges the
//! input account.

use super::{ModelSource, SourceError};
use crate::budget::{Budget, Limit, Reservation};

/// Bytes per page.
pub const PAGE_SIZE: usize = 1 << 20;
/// Pages held at most.
pub const PAGE_COUNT: usize = 16;

const PAGE_SIZE_U64: u64 = 1 << 20;
const PAGE_COUNT_U64: u64 = 16;

#[derive(Debug)]
struct Page {
    index: u64,
    data: Vec<u8>,
    last_use: u64,
}

/// 16 pages of 1 MiB, LRU; every miss goes through `ModelSource::read_at`.
pub struct PageCache<'a> {
    src: &'a dyn ModelSource,
    pages: Vec<Page>,
    tick: u64,
    _reservation: Reservation<'a>,
}

impl std::fmt::Debug for PageCache<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PageCache")
            .field("pages", &self.pages.iter().map(|p| p.index).collect::<Vec<_>>())
            .field("tick", &self.tick)
            .finish_non_exhaustive()
    }
}

fn short_read() -> SourceError {
    SourceError::io("short read")
}

impl<'a> PageCache<'a> {
    /// Reserves 16 MiB in `budget` for the pages.
    pub fn new(src: &'a dyn ModelSource, budget: &'a Budget) -> Result<Self, Limit> {
        let reservation = budget.alloc(PAGE_SIZE_U64 * PAGE_COUNT_U64)?;
        Ok(Self {
            src,
            pages: Vec::with_capacity(PAGE_COUNT),
            tick: 0,
            _reservation: reservation,
        })
    }

    /// Slot of the page with `index`, loading it on a miss.
    fn page(&mut self, index: u64) -> Result<usize, SourceError> {
        self.tick = self.tick.wrapping_add(1);
        let tick = self.tick;
        if let Some(pos) = self.pages.iter().position(|p| p.index == index) {
            if let Some(p) = self.pages.get_mut(pos) {
                p.last_use = tick;
            }
            return Ok(pos);
        }
        let start = index.checked_mul(PAGE_SIZE_U64).ok_or_else(short_read)?;
        let want =
            usize::try_from(self.src.len().saturating_sub(start).min(PAGE_SIZE_U64)).map_err(|_| short_read())?;
        // Reuse the least recently used page's buffer when the cache is full.
        let (slot, mut data) = if self.pages.len() < PAGE_COUNT {
            (None, Vec::with_capacity(PAGE_SIZE))
        } else {
            let lru = self
                .pages
                .iter()
                .enumerate()
                .min_by_key(|(_, p)| p.last_use)
                .map(|(i, _)| i)
                .ok_or_else(short_read)?;
            let old = self.pages.get_mut(lru).ok_or_else(short_read)?;
            (Some(lru), std::mem::take(&mut old.data))
        };
        data.clear();
        data.resize(want, 0);
        // A failed load leaves no page behind.
        if let Err(e) = self.src.read_exact_at(start, &mut data) {
            if let Some(lru) = slot {
                self.pages.swap_remove(lru);
            }
            return Err(e);
        }
        let page = Page {
            index,
            data,
            last_use: tick,
        };
        match slot {
            Some(lru) => {
                let p = self.pages.get_mut(lru).ok_or_else(short_read)?;
                *p = page;
                Ok(lru)
            }
            None => {
                self.pages.push(page);
                Ok(self.pages.len().saturating_sub(1))
            }
        }
    }

    /// Reads exactly `buf.len()` bytes at `offset`, or fails (`Io("short read")`
    /// when the range runs past the end of the source).
    pub fn read(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), SourceError> {
        let len = u64::try_from(buf.len()).map_err(|_| short_read())?;
        let end = offset.checked_add(len).ok_or_else(short_read)?;
        if end > self.src.len() {
            return Err(short_read());
        }
        let mut done = 0usize;
        while done < buf.len() {
            let pos = offset
                .checked_add(u64::try_from(done).map_err(|_| short_read())?)
                .ok_or_else(short_read)?;
            let index = pos / PAGE_SIZE_U64;
            let within = usize::try_from(pos % PAGE_SIZE_U64).map_err(|_| short_read())?;
            let slot = self.page(index)?;
            let page = self.pages.get(slot).ok_or_else(short_read)?;
            let from = page.data.get(within..).ok_or_else(short_read)?;
            let to = buf.get_mut(done..).ok_or_else(short_read)?;
            let n = from.len().min(to.len());
            if n == 0 {
                return Err(short_read());
            }
            to.get_mut(..n)
                .ok_or_else(short_read)?
                .copy_from_slice(from.get(..n).ok_or_else(short_read)?);
            done = done.saturating_add(n);
        }
        Ok(())
    }

    pub fn u8(&mut self, off: u64) -> Result<u8, SourceError> {
        let mut b = [0u8; 1];
        self.read(off, &mut b)?;
        let [v] = b;
        Ok(v)
    }

    pub fn u32_le(&mut self, off: u64) -> Result<u32, SourceError> {
        let mut b = [0u8; 4];
        self.read(off, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    pub fn u64_le(&mut self, off: u64) -> Result<u64, SourceError> {
        let mut b = [0u8; 8];
        self.read(off, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::budget::{BudgetLimits, StepCaps};
    use crate::source::SliceSource;

    fn budget(memory: u64, input: u64) -> Arc<Budget> {
        Budget::new(BudgetLimits::from_engine_limits(
            Instant::now() + Duration::from_secs(60),
            memory,
            input,
            StepCaps::DEFAULT,
        ))
    }

    /// Byte at `i` of the synthetic source: position-derived, so every read is checkable.
    fn byte_at(i: usize) -> u8 {
        u8::try_from(i % 251).unwrap()
    }

    fn source(len: usize, b: &Arc<Budget>) -> SliceSource {
        let bytes: Vec<u8> = (0..len).map(byte_at).collect();
        SliceSource::new(bytes, "pages").with_budget(Arc::clone(b))
    }

    const MIB: u64 = 1 << 20;

    #[test]
    fn page_cache_reads_are_budgeted() {
        let b = budget(64 * MIB, 0);
        let src = source(3 * PAGE_SIZE + 100, &b);
        let mut cache = PageCache::new(&src, &b).unwrap();
        // The 16 pages are reserved up front.
        assert_eq!(b.memory_in_use(), 16 * MIB);
        assert_eq!(b.bytes_read(), 0);

        // A miss reads one whole page through the source.
        assert_eq!(cache.u8(5).unwrap(), byte_at(5));
        assert_eq!(b.bytes_read(), MIB);
        // A hit reads nothing more.
        assert_eq!(
            cache.u32_le(8).unwrap(),
            u32::from_le_bytes([byte_at(8), byte_at(9), byte_at(10), byte_at(11)])
        );
        assert_eq!(b.bytes_read(), MIB);

        // A read across a page boundary loads the next page.
        let mut buf = [0u8; 8];
        cache.read(MIB - 4, &mut buf).unwrap();
        let want: Vec<u8> = (PAGE_SIZE - 4..PAGE_SIZE + 4).map(byte_at).collect();
        assert_eq!(buf.as_slice(), want.as_slice());
        assert_eq!(b.bytes_read(), 2 * MIB);

        // The last page is short (100 bytes) and charged as such.
        let off = 3 * MIB + 92;
        let v = cache.u64_le(off).unwrap();
        let want: Vec<u8> = (3 * PAGE_SIZE + 92..3 * PAGE_SIZE + 100).map(byte_at).collect();
        assert_eq!(v.to_le_bytes().as_slice(), want.as_slice());
        assert_eq!(b.bytes_read(), 2 * MIB + 100);

        // Past the end: refused without a read.
        assert_eq!(cache.u64_le(3 * MIB + 93).unwrap_err(), SourceError::io("short read"));
        assert_eq!(cache.u8(u64::MAX).unwrap_err(), SourceError::io("short read"));
        assert_eq!(b.bytes_read(), 2 * MIB + 100);

        drop(cache);
        assert_eq!(b.memory_in_use(), 0);
    }

    #[test]
    fn page_cache_refuses_without_memory() {
        let b = budget(16 * MIB - 1, 0);
        let src = source(16, &b);
        assert_eq!(
            PageCache::new(&src, &b).unwrap_err(),
            Limit::Memory {
                limit_bytes: 16 * MIB - 1
            }
        );
    }

    #[test]
    fn page_cache_miss_respects_input_cap() {
        let b = budget(64 * MIB, MIB + 10);
        let src = source(2 * PAGE_SIZE, &b);
        let mut cache = PageCache::new(&src, &b).unwrap();
        cache.u8(0).unwrap();
        assert_eq!(
            cache.u8(MIB).unwrap_err(),
            SourceError::Limit(Limit::InputBytes { limit_bytes: MIB + 10 })
        );
        // The failed page is not kept; the first page still serves hits.
        assert_eq!(cache.u8(1).unwrap(), byte_at(1));
    }

    #[test]
    fn page_cache_evicts_least_recently_used() {
        let b = budget(64 * MIB, 0);
        let src = source(18 * PAGE_SIZE, &b);
        let mut cache = PageCache::new(&src, &b).unwrap();
        for page in 0..16u64 {
            cache.u8(page * MIB).unwrap();
        }
        assert_eq!(b.bytes_read(), 16 * MIB);
        // Touch page 0 so that page 1 is now the least recently used.
        cache.u8(0).unwrap();
        cache.u8(16 * MIB).unwrap();
        assert_eq!(b.bytes_read(), 17 * MIB);
        // Page 0 is still cached, page 1 was evicted.
        cache.u8(1).unwrap();
        assert_eq!(b.bytes_read(), 17 * MIB);
        assert_eq!(cache.u8(MIB + 3).unwrap(), byte_at(PAGE_SIZE + 3));
        assert_eq!(b.bytes_read(), 18 * MIB);
        assert!(cache.pages.len() <= PAGE_COUNT);
    }
}
