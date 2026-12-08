//! Decrypt-only path of crypto-v1 entries, kept for one release (P010 C0 design 4.5).
//!
//! Metadata formats 1 and 2: AES-256-GCM under `.key`, the record's random nonce, empty AAD, one
//! buffer of the whole file.
//!
//! Removal: release N+1 deletes this module and the `aes-gcm` dependency;
//! a crypto-v1 entry is then reported as `UnsupportedFormat` with the
//! recovery text "restore or migrate it with release N" (P010 C2 status
//! line).

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result};
use prx_sd_crypto::{CryptoError, Hasher};

use crate::key::KEY_LEN;

/// Length of the AES-GCM tag of a crypto-v1 ciphertext.
pub const TAG_LEN: u64 = 16;

/// Decrypt the crypto-v1 ciphertext `data` in place and check that the
/// plaintext's SHA-256 equals the record's `sha256` (lower-case hex); the
/// check is new with C2 (design 4.5). Every failure carries
/// [`CryptoError::Decrypt`], and no plaintext is returned.
pub fn decrypt(key: &[u8; KEY_LEN], nonce: &[u8; 12], mut data: Vec<u8>, sha256: &str) -> Result<Vec<u8>> {
    let refused = |what: &str| anyhow::Error::new(CryptoError::Decrypt).context(format!("vault entry refused: {what}"));
    let cipher = Aes256Gcm::new_from_slice(key).context("failed to create AES-256-GCM cipher")?;
    let nonce = Nonce::from(*nonce);
    if cipher.decrypt_in_place(&nonce, b"", &mut data).is_err() {
        return Err(refused("authentication failed"));
    }
    let mut hasher = Hasher::new();
    hasher.update(&data);
    let digest = hasher.finish().map_err(|_| refused("content too long"))?;
    if !crate::crypto_v2::to_hex(&digest).eq_ignore_ascii_case(sha256) {
        return Err(refused("content SHA-256 differs from the record"));
    }
    Ok(data)
}

/// Encrypt `data` exactly as the vault wrote crypto-v1 entries before C2.
/// Test helper only: it builds legacy entries for the migration tests.
#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used)] // clippy does not treat the `cfg(all(test, unix))` gate as a test context
pub fn encrypt_for_test(key: &[u8; KEY_LEN], nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    use aes_gcm::aead::Aead;
    let cipher = Aes256Gcm::new_from_slice(key).unwrap();
    cipher.encrypt(&Nonce::from(*nonce), data).unwrap()
}
