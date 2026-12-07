//! Streaming plain SHA-256 for external identifiers (design 2.4, C0-D3).

use sha2::{Digest, Sha256};

use crate::error::CryptoError;

/// SHA-256 accepts messages below 2^64 bits, that is below 2^61 bytes.
const SHA256_MAX_BYTES: u64 = 1 << 61;

/// Streaming plain SHA-256, for identifiers that must equal an external value.
///
/// Only for P007 asset `sha256`, P011 `file_sha256` and the vault entry
/// `sha256`. Integrity digests use [`crate::TreeHasher`] and the labelled hash
/// instead.
///
/// It wraps `sha2::Sha256`, the `RustCrypto` implementation the provider uses;
/// tests check it equals [`crate::Crypto::hash`].
#[derive(Clone)]
pub struct Hasher {
    inner: Sha256,
    fed: u64,
}

impl Hasher {
    /// A hasher over the empty message.
    pub fn new() -> Self {
        Self {
            inner: Sha256::new(),
            fed: 0,
        }
    }

    /// Feeds bytes.
    ///
    /// Once 2^61 bytes or more were fed, further bytes are counted but not
    /// hashed, and [`Hasher::finish`] returns `TooLong`.
    pub fn update(&mut self, b: &[u8]) {
        if self.fed >= SHA256_MAX_BYTES {
            return;
        }
        self.fed = self.fed.saturating_add(u64::try_from(b.len()).unwrap_or(u64::MAX));
        if self.fed < SHA256_MAX_BYTES {
            self.inner.update(b);
        }
    }

    /// The digest; `TooLong` when 2^61 bytes or more were fed (the SHA-256
    /// message limit).
    pub fn finish(self) -> Result<[u8; 32], CryptoError> {
        if self.fed >= SHA256_MAX_BYTES {
            return Err(CryptoError::TooLong);
        }
        Ok(self.inner.finalize().into())
    }

    /// Test seam: pretends `n` bytes were already fed.
    #[cfg(test)]
    pub(crate) const fn set_fed_for_test(&mut self, n: u64) {
        self.fed = n;
    }
}

impl Default for Hasher {
    fn default() -> Self {
        Self::new()
    }
}
