//! One pass over the file.
//!
//! The plain SHA-256 of the whole file, the content
//! tree of every tensor, and whether any byte outside the header and the
//! tensors is non-zero (design MF0 4.5.1, 4.5.5).
//!
//! The file is read once, front to back, in windows charged to the budget.
//! Tensors are started in offset order and finished as soon as their last byte
//! is fed, so only tensors whose bytes overlap run at the same time. Each
//! running tensor holds one content tree (at most one chunk buffered), so
//! memory stays bounded whatever the file size.

use prx_sd_crypto::{CHUNK_SIZE, ContentDigest, Crypto, Hasher, TreeHasher};

use super::FingerprintError;
use crate::budget::{Budget, Limit, Reservation};
use crate::source::ModelSource;

const MIB: u64 = 1024 * 1024;
/// Bytes read per window.
const WINDOW: u64 = 4 * MIB;
/// Tensors whose extents overlap one another at the same time; more is
/// unsupported (a validated layout has none).
const ACTIVE_MAX: usize = 16;

/// Where a tensor's bytes are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Extent {
    pub offset: u64,
    pub len: u64,
}

/// What the pass found.
#[derive(Debug)]
pub(super) struct Swept {
    pub file_sha256: [u8; 32],
    /// Per extent, in the order given.
    pub digests: Vec<ContentDigest>,
    /// A byte after the header and outside every tensor is non-zero.
    pub outside_nonzero: bool,
}

/// A tensor being hashed.
struct Running<'c, 'b> {
    index: usize,
    end: u64,
    tree: TreeHasher<'c>,
    _reservation: Reservation<'b>,
}

fn unsupported(what: &str) -> FingerprintError {
    FingerprintError::Limit(Limit::unsupported(what))
}

/// `bytes[from - base .. to - base]`, both inside the window at `base`.
fn part(bytes: &[u8], base: u64, from: u64, to: u64) -> Result<&[u8], FingerprintError> {
    let lo = usize::try_from(from.saturating_sub(base)).map_err(|_| unsupported("window offset"))?;
    let hi = usize::try_from(to.saturating_sub(base)).map_err(|_| unsupported("window offset"))?;
    bytes.get(lo..hi).ok_or_else(|| unsupported("window range"))
}

/// The state of the pass.
struct Pass<'c, 'b, 'e> {
    crypto: &'c Crypto,
    budget: &'b Budget,
    extents: &'e [Extent],
    /// Extent indices sorted by offset.
    order: Vec<usize>,
    next: usize,
    running: Vec<Running<'c, 'b>>,
    digests: Vec<Option<ContentDigest>>,
    header_end: u64,
    outside_nonzero: bool,
}

impl Pass<'_, '_, '_> {
    /// Offset of the next tensor to start.
    fn next_offset(&self) -> Option<u64> {
        self.order
            .get(self.next)
            .and_then(|&i| self.extents.get(i))
            .map(|e| e.offset)
    }

    /// Starts the next tensor in offset order. Only tensors whose bytes
    /// overlap it are still running, so the cap counts real overlaps.
    fn start_next(&mut self) -> Result<(), FingerprintError> {
        let Some((index, e)) = self
            .order
            .get(self.next)
            .and_then(|&i| self.extents.get(i).map(|e| (i, *e)))
        else {
            return Ok(());
        };
        self.next = self.next.saturating_add(1);
        if e.len == 0 {
            // An empty tensor needs no bytes: its tree is the empty tree.
            let digest = TreeHasher::new(self.crypto)
                .finish()
                .map_err(FingerprintError::Crypto)?;
            if let Some(slot) = self.digests.get_mut(index) {
                *slot = Some(digest);
            }
            return Ok(());
        }
        if self.running.len() >= ACTIVE_MAX {
            return Err(unsupported("more than 16 tensors overlap"));
        }
        let reservation = self.budget.alloc(u64::from(CHUNK_SIZE).saturating_add(1))?;
        self.running.push(Running {
            index,
            end: e.offset.saturating_add(e.len),
            tree: TreeHasher::new(self.crypto),
            _reservation: reservation,
        });
        Ok(())
    }

    /// Feeds the bytes `[from, to)` of the window at `base` to the running
    /// tensors (all of which start at or before `from`), checks the bytes
    /// outside them, and finishes the tensors that end by `to`.
    fn advance(&mut self, bytes: &[u8], base: u64, from: u64, to: u64) -> Result<(), FingerprintError> {
        if from < to {
            let mut covered = from;
            for r in &mut self.running {
                let until = r.end.min(to);
                if from < until {
                    r.tree
                        .update(part(bytes, base, from, until)?)
                        .map_err(FingerprintError::Crypto)?;
                }
                covered = covered.max(until);
            }
            let outside_from = covered.max(self.header_end);
            if !self.outside_nonzero && outside_from < to {
                self.outside_nonzero = part(bytes, base, outside_from, to)?.iter().any(|&b| b != 0);
            }
        }
        self.retire(to)
    }

    /// One window: tensors are started at their offsets in order, with the
    /// bytes before each start fed and the finished tensors retired first.
    fn window(&mut self, bytes: &[u8], base: u64) -> Result<(), FingerprintError> {
        let end = base.saturating_add(bytes.len() as u64);
        let mut at = base;
        while let Some(offset) = self.next_offset()
            && offset < end
        {
            let start = offset.max(at);
            self.advance(bytes, base, at, start)?;
            at = start;
            self.start_next()?;
        }
        self.advance(bytes, base, at, end)
    }

    /// Finishes the running tensors that end at or before `until`.
    fn retire(&mut self, until: u64) -> Result<(), FingerprintError> {
        let mut keep = Vec::with_capacity(self.running.len());
        for r in self.running.drain(..) {
            if r.end <= until {
                let digest = r.tree.finish().map_err(FingerprintError::Crypto)?;
                if let Some(slot) = self.digests.get_mut(r.index) {
                    *slot = Some(digest);
                }
            } else {
                keep.push(r);
            }
        }
        self.running = keep;
        Ok(())
    }
}

/// Reads `src` once and returns the file digest, the tensor digests and the
/// outside-bytes flag. Every extent must lie inside the file.
pub(super) fn sweep(
    crypto: &Crypto,
    src: &dyn ModelSource,
    budget: &Budget,
    extents: &[Extent],
    header_end: u64,
) -> Result<Swept, FingerprintError> {
    let size = src.len();
    for e in extents {
        if e.offset.checked_add(e.len).is_none_or(|end| end > size) {
            return Err(unsupported("tensor extent outside the file"));
        }
    }
    let mut order: Vec<usize> = (0..extents.len()).collect();
    order.sort_by_key(|&i| (extents.get(i).map_or(u64::MAX, |e| e.offset), i));
    let mut pass = Pass {
        crypto,
        budget,
        extents,
        order,
        next: 0,
        running: Vec::new(),
        digests: vec![None; extents.len()],
        header_end,
        outside_nonzero: false,
    };
    let mut file = Hasher::new();
    let _window = budget.alloc(WINDOW)?;
    let mut buf = vec![0u8; usize::try_from(WINDOW).map_err(|_| unsupported("window size"))?];
    let mut pos = 0u64;
    while pos < size {
        budget.check()?;
        let len = (size - pos).min(WINDOW);
        let window = buf
            .get_mut(..usize::try_from(len).map_err(|_| unsupported("window size"))?)
            .ok_or_else(|| unsupported("window size"))?;
        src.read_exact_at(pos, window)?;
        let end = pos.saturating_add(len);
        file.update(window);
        pass.window(window, pos)?;
        pos = end;
    }
    // Empty tensors at the end of the file, and every tensor of an empty file.
    while pass.next_offset().is_some() {
        pass.start_next()?;
    }
    pass.retire(u64::MAX)?;
    let digests = pass
        .digests
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| unsupported("tensor not hashed"))?;
    Ok(Swept {
        file_sha256: file.finish().map_err(FingerprintError::Crypto)?,
        digests,
        outside_nonzero: pass.outside_nonzero,
    })
}
