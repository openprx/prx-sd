//! The content tree (design 2.3): the RFC 6962 section 2.1 Merkle Tree Hash
//! over 1 MiB chunks with the suite hash.
//!
//! - The content is split from offset 0 into chunks of exactly [`CHUNK_SIZE`]
//!   bytes; the last chunk is shorter. Content of length 0 has no chunks.
//! - `MTH({}) = H("")`, `MTH({d}) = H(0x00 || d)`,
//!   `MTH(D[n]) = H(0x01 || MTH(D[0:k]) || MTH(D[k:n]))` with `k` the largest
//!   power of two strictly below `n`. No odd-node duplication.
//!
//! Every hash input is at most `CHUNK_SIZE + 1` bytes (a leaf) or 65 bytes (a
//! node), and goes through the provider's one-shot [`Crypto::hash`].

use crate::error::CryptoError;
use crate::provider::Crypto;

/// The fixed chunk size of the content tree, bound into every content record.
pub const CHUNK_SIZE: u32 = 1_048_576;

/// Leaf buffer length: the `0x00` prefix and one chunk.
const LEAF_BUF_LEN: usize = 1_048_577;

/// A finished content tree: the content length and the Merkle root of its chunks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContentDigest {
    /// Content length in bytes.
    pub length: u64,
    /// `MTH` over the chunks of the content.
    pub root: [u8; 32],
}

impl ContentDigest {
    /// The 44-byte `ContentRecord`:
    /// `uint64 length || uint32 chunk_size || opaque tree_root[32]`.
    pub(crate) fn record(&self) -> [u8; 44] {
        let mut out = [0u8; 44];
        let length = self.length.to_be_bytes();
        let chunk = CHUNK_SIZE.to_be_bytes();
        for (dst, src) in out
            .iter_mut()
            .zip(length.iter().chain(chunk.iter()).chain(self.root.iter()))
        {
            *dst = *src;
        }
        out
    }
}

/// `H(0x01 || left || right)`.
fn node_hash(crypto: &Crypto, left: &[u8; 32], right: &[u8; 32]) -> Result<[u8; 32], CryptoError> {
    let mut input = [0u8; 65];
    for (dst, src) in input
        .iter_mut()
        .zip(std::iter::once(&0x01u8).chain(left.iter()).chain(right.iter()))
    {
        *dst = *src;
    }
    crypto.hash(&input)
}

/// The stack of perfect subtrees, kept like a binary counter of completed
/// leaves. Heights strictly decrease from the bottom, so a `u64` content length
/// (at most 2^44 chunks) never needs more than 45 entries.
#[derive(Default)]
pub struct SubtreeStack {
    entries: Vec<(u32, [u8; 32])>,
}

impl SubtreeStack {
    pub const fn new() -> Self {
        Self { entries: Vec::new() }
    }

    /// Adds the hash of the next leaf, merging equal-height subtrees.
    pub fn push_leaf(&mut self, crypto: &Crypto, leaf: [u8; 32]) -> Result<(), CryptoError> {
        let mut height = 0u32;
        let mut hash = leaf;
        while let Some((_, top_hash)) = self.entries.pop_if(|entry| entry.0 == height) {
            hash = node_hash(crypto, &top_hash, &hash)?;
            height = height.saturating_add(1);
        }
        self.entries.push((height, hash));
        Ok(())
    }

    /// Folds the stack from the right:
    /// `MTH = H(0x01 || P_1 || H(0x01 || P_2 || ...))`; `H("")` when empty.
    pub fn fold(&self, crypto: &Crypto) -> Result<[u8; 32], CryptoError> {
        let mut iter = self.entries.iter().rev();
        let Some(&(_, mut acc)) = iter.next() else {
            return crypto.hash(&[]);
        };
        for (_, left) in iter {
            acc = node_hash(crypto, left, &acc)?;
        }
        Ok(acc)
    }
}

/// Streaming content tree (design 2.3).
///
/// Memory: one chunk buffer plus at most 64 subtree hashes. Incoming bytes are written straight after the `0x00`
/// prefix of the leaf buffer, so a leaf costs no extra copy.
///
/// After an error the hasher is spent: every later call returns the first error.
pub struct TreeHasher<'a> {
    crypto: &'a Crypto,
    leaf: Vec<u8>,
    length: u64,
    stack: SubtreeStack,
    failed: Option<CryptoError>,
}

impl<'a> TreeHasher<'a> {
    /// A content tree over the empty content.
    pub const fn new(crypto: &'a Crypto) -> Self {
        Self {
            crypto,
            leaf: Vec::new(),
            length: 0,
            stack: SubtreeStack::new(),
            failed: None,
        }
    }

    /// Feeds content bytes. `TooLong` (with no state change) past 2^64 - 1 bytes.
    pub fn update(&mut self, b: &[u8]) -> Result<(), CryptoError> {
        if let Some(err) = self.failed {
            return Err(err);
        }
        let added = u64::try_from(b.len()).map_err(|_| CryptoError::TooLong)?;
        let new_length = self.length.checked_add(added).ok_or(CryptoError::TooLong)?;
        let result = self.absorb(b);
        if let Err(err) = result {
            self.failed = Some(err);
            return Err(err);
        }
        self.length = new_length;
        Ok(())
    }

    fn absorb(&mut self, mut b: &[u8]) -> Result<(), CryptoError> {
        while !b.is_empty() {
            if self.leaf.is_empty() {
                self.leaf.push(0x00);
            }
            let room = LEAF_BUF_LEN.saturating_sub(self.leaf.len());
            let (head, rest) = b.split_at_checked(room.min(b.len())).ok_or(CryptoError::Provider)?;
            self.reserve_leaf(head.len());
            self.leaf.extend_from_slice(head);
            b = rest;
            if self.leaf.len() == LEAF_BUF_LEN {
                self.flush_leaf()?;
            }
        }
        Ok(())
    }

    /// Grows the leaf buffer geometrically, never beyond one leaf.
    fn reserve_leaf(&mut self, additional: usize) {
        let needed = self.leaf.len().saturating_add(additional);
        if needed > self.leaf.capacity() {
            let target = needed.max(self.leaf.capacity().saturating_mul(2)).min(LEAF_BUF_LEN);
            self.leaf.reserve_exact(target.saturating_sub(self.leaf.len()));
        }
    }

    /// Hashes the buffered leaf and adds it to the stack.
    fn flush_leaf(&mut self) -> Result<(), CryptoError> {
        let hash = self.crypto.hash(&self.leaf)?;
        self.leaf.truncate(1);
        self.stack.push_leaf(self.crypto, hash)
    }

    /// Test seam: pretends the content length is `length`.
    #[cfg(test)]
    pub(crate) const fn set_length_for_test(&mut self, length: u64) {
        self.length = length;
    }

    /// The content digest.
    pub fn finish(mut self) -> Result<ContentDigest, CryptoError> {
        if let Some(err) = self.failed {
            return Err(err);
        }
        if self.leaf.len() > 1 {
            self.flush_leaf()?;
        }
        let root = self.stack.fold(self.crypto)?;
        Ok(ContentDigest {
            length: self.length,
            root,
        })
    }
}
