//! One pass over the file: the plain SHA-256 of the whole file, the content
//! tree of every tensor, and whether any byte outside the header and the
//! tensors is non-zero (design MF0 4.5.1, 4.5.5).
//!
//! The file is read once, front to back, in windows charged to the budget.
//! Tensors are started in offset order; each running tensor holds one content
//! tree (at most one chunk buffered), so memory stays bounded whatever the
//! file size.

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
    start: u64,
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
    /// Starts every tensor that begins before `until`.
    fn start_before(&mut self, until: u64) -> Result<(), FingerprintError> {
        let extents = self.extents;
        while let Some(&index) = self.order.get(self.next)
            && let Some(&e) = extents.get(index)
            && e.offset < until
        {
            self.next = self.next.saturating_add(1);
            if e.len == 0 {
                // An empty tensor needs no window: its tree is the empty tree.
                let digest = TreeHasher::new(self.crypto)
                    .finish()
                    .map_err(FingerprintError::Crypto)?;
                if let Some(slot) = self.digests.get_mut(index) {
                    *slot = Some(digest);
                }
                continue;
            }
            if self.running.len() >= ACTIVE_MAX {
                return Err(unsupported("more than 16 tensors overlap"));
            }
            let reservation = self.budget.alloc(u64::from(CHUNK_SIZE).saturating_add(1))?;
            self.running.push(Running {
                index,
                start: e.offset,
                end: e.offset.saturating_add(e.len),
                tree: TreeHasher::new(self.crypto),
                _reservation: reservation,
            });
        }
        Ok(())
    }

    /// Feeds the window at `base` to the running tensors and checks the bytes
    /// outside them.
    fn feed(&mut self, bytes: &[u8], base: u64) -> Result<(), FingerprintError> {
        let end = base.saturating_add(bytes.len() as u64);
        let mut outside_from = base.max(self.header_end);
        for r in &mut self.running {
            let from = r.start.max(base);
            let to = r.end.min(end);
            if from < to {
                r.tree
                    .update(part(bytes, base, from, to)?)
                    .map_err(FingerprintError::Crypto)?;
            }
            let gap_end = r.start.min(end);
            if !self.outside_nonzero && outside_from < gap_end {
                self.outside_nonzero = part(bytes, base, outside_from, gap_end)?.iter().any(|&b| b != 0);
            }
            outside_from = outside_from.max(r.end);
        }
        if !self.outside_nonzero && outside_from < end {
            self.outside_nonzero = part(bytes, base, outside_from, end)?.iter().any(|&b| b != 0);
        }
        Ok(())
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
        pass.start_before(end)?;
        pass.feed(window, pos)?;
        pass.retire(end)?;
        pos = end;
    }
    // Empty tensors at the end of the file, and every tensor of an empty file.
    pass.start_before(u64::MAX)?;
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
