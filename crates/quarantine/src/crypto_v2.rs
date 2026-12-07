//! Crypto v2 of the vault: the entries of metadata format 3 (P010 C0 design
//! 4.2 to 4.4), on the product suite of `prx-sd-crypto` (AES-128-GCM,
//! HKDF-SHA256, `ExpandWithLabel`).
//!
//! - Keys: `prk = Extract("PRX-SD 1.0 vault", .key)` once per vault; per
//!   entry a fresh 32-byte `entry_salt` on every seal and
//!   `ExpandWithLabel(prk, "vault entry key" | "vault entry nonce",
//!   entry_id || entry_salt)`.
//! - Segmented AEAD (STREAM): 1 MiB plaintext segments, nonce
//!   `base_nonce XOR i`, AAD `BoundMeta || uint64(i) || uint8(last)`.
//! - [`bound_meta`]: the canonical binary encoding of the fields that decide
//!   what a restore does, so swapping ciphertexts between entries, editing
//!   the record or moving an entry into another vault fails authentication.

use std::io::{self, Read, Write};
use std::path::Path;

use anyhow::{Context, Result};
use prx_sd_crypto::{AeadKey, CryptoError, Hasher, KdfLabel, Prk, SUITE_ID};
use uuid::Uuid;

use crate::vault::QuarantineMeta;

/// Plaintext bytes per segment (design 4.3).
pub const SEGMENT_SIZE: u64 = 1 << 20;

/// [`SEGMENT_SIZE`] as a buffer length.
const SEGMENT_LEN: usize = 1 << 20;

/// Length of the AES-GCM tag after every segment.
pub const TAG_LEN: u64 = 16;

/// The metadata format of crypto-v2 entries.
pub const FORMAT: u16 = 3;

/// HKDF-Extract salt of the vault key.
const VAULT_SALT: &[u8] = b"PRX-SD 1.0 vault";

/// First field of [`bound_meta`].
const MAGIC: &[u8; 8] = b"PRXSDVLT";

/// Most segments of one entry: segment indices stay below 2^32 (design 4.3).
const MAX_SEGMENTS: u64 = 1 << 32;

/// The decryption error of every crypto-v2 reader rule, with what failed.
fn decrypt_error(what: &str) -> anyhow::Error {
    anyhow::Error::new(CryptoError::Decrypt).context(format!("vault entry refused: {what}"))
}

/// The vault-wide pseudorandom key, derived once per open vault and
/// zeroised on drop.
#[derive(Debug)]
pub struct VaultKeys {
    prk: Prk,
}

/// The AEAD key and base nonce of one seal of one entry.
#[derive(Debug)]
pub struct EntryKeys {
    key: AeadKey,
    base_nonce: [u8; 12],
}

impl VaultKeys {
    /// `prk = Extract(salt = "PRX-SD 1.0 vault", ikm = key)`.
    pub fn derive(key: &[u8; 32]) -> Result<Self> {
        let prk = prx_sd_crypto::crypto()
            .and_then(|c| c.extract(VAULT_SALT, key))
            .context("failed to derive the vault key")?;
        Ok(Self { prk })
    }

    /// The keys of the seal of entry `id` with `entry_salt` (design 4.2).
    pub fn entry(&self, id: &Uuid, entry_salt: &[u8; 32]) -> Result<EntryKeys> {
        let derive = || -> Result<EntryKeys, CryptoError> {
            let crypto = prx_sd_crypto::crypto()?;
            let mut context = Vec::with_capacity(48);
            context.extend_from_slice(id.as_bytes());
            context.extend_from_slice(entry_salt);
            let key = crypto.expand_with_label(&self.prk, KdfLabel::VaultEntryKey, &context, 16)?;
            let nonce = crypto.expand_with_label(&self.prk, KdfLabel::VaultEntryNonce, &context, 12)?;
            Ok(EntryKeys {
                key: AeadKey::from_secret(&key)?,
                base_nonce: <[u8; 12]>::try_from(nonce.as_bytes()).map_err(|_| CryptoError::Provider)?,
            })
        };
        derive().context("failed to derive the vault entry key")
    }
}

/// A fresh 32-byte entry salt from the provider (design 4.2, F-C3).
pub fn fresh_salt() -> Result<[u8; 32]> {
    prx_sd_crypto::crypto()
        .and_then(prx_sd_crypto::Crypto::random::<32>)
        .context("failed to draw a vault entry salt")
}

/// Number of segments of content of `file_size` bytes:
/// `max(1, ceil(file_size / S))` (reader rule 1).
pub const fn segment_count(file_size: u64) -> u64 {
    let n = file_size.div_ceil(SEGMENT_SIZE);
    if n == 0 { 1 } else { n }
}

/// Length of the sealed file of content of `file_size` bytes:
/// `file_size + 16 * n` (reader rule 2); `None` when it does not fit.
pub fn sealed_len(file_size: u64) -> Option<u64> {
    file_size.checked_add(segment_count(file_size).checked_mul(TAG_LEN)?)
}

/// `nonce_i = base_nonce XOR (i as 96-bit big-endian)`.
fn segment_nonce(base: &[u8; 12], index: u64) -> [u8; 12] {
    let mut nonce = *base;
    let wide = u128::from(index).to_be_bytes();
    for (n, i) in nonce.iter_mut().zip(wide.iter().skip(4)) {
        *n ^= *i;
    }
    nonce
}

/// `aad_i = BoundMeta || uint64(i) || uint8(last)`.
fn segment_aad(bound: &[u8], index: u64, last: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(bound.len() + 9);
    aad.extend_from_slice(bound);
    aad.extend_from_slice(&index.to_be_bytes());
    aad.push(u8::from(last));
    aad
}

/// Seal `plaintext` as the segments of one entry and write them to `out`;
/// an empty plaintext is one segment of 0 bytes (16 bytes of tag).
pub fn seal_into(out: &mut impl Write, keys: &EntryKeys, bound: &[u8], plaintext: &[u8]) -> Result<()> {
    let crypto = prx_sd_crypto::crypto().context("crypto provider unavailable")?;
    let segments: Vec<&[u8]> = if plaintext.is_empty() {
        vec![&[]]
    } else {
        plaintext.chunks(SEGMENT_LEN).collect()
    };
    let last = segments.len().saturating_sub(1);
    for (i, segment) in segments.into_iter().enumerate() {
        let index = i as u64;
        if index >= MAX_SEGMENTS {
            anyhow::bail!("vault entry too large to seal");
        }
        let nonce = segment_nonce(&keys.base_nonce, index);
        let aad = segment_aad(bound, index, i == last);
        let sealed = crypto
            .seal(&keys.key, &nonce, &aad, segment)
            .context("failed to encrypt a vault segment")?;
        out.write_all(&sealed).context("failed to write a vault segment")?;
    }
    Ok(())
}

/// Read exactly `buf.len()` bytes; a short file is a decryption failure.
fn read_segment(reader: &mut impl Read, buf: &mut [u8]) -> Result<()> {
    match reader.read_exact(buf) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Err(decrypt_error("ciphertext shorter than recorded")),
        Err(e) => Err(anyhow::Error::new(e).context("failed to read vault file")),
    }
}

/// Open the sealed entry read from `reader` under the reader rules of design
/// 4.3. `on_disk_len` is the `fstat` size of the descriptor `reader` reads.
///
/// 1. The segment count comes from the bound `file_size` alone.
/// 2. `on_disk_len` must equal `file_size + 16 n` exactly, before any read.
/// 3. Segment lengths and the last flag come from `file_size`, never from
///    reaching the end of the file.
/// 4. After the last segment the file must end.
/// 5. The plaintext is returned only after every segment opened and its
///    SHA-256 equals `sha256`.
///
/// Every refusal carries [`CryptoError::Decrypt`].
pub fn open_from(
    mut reader: impl Read,
    on_disk_len: u64,
    keys: &EntryKeys,
    bound: &[u8],
    file_size: u64,
    sha256: &[u8; 32],
) -> Result<Vec<u8>> {
    let Some(expected) = sealed_len(file_size) else {
        return Err(decrypt_error("recorded size out of range"));
    };
    if on_disk_len != expected {
        return Err(decrypt_error("ciphertext length differs from the recorded size"));
    }
    let n = segment_count(file_size);
    if n > MAX_SEGMENTS {
        return Err(decrypt_error("recorded size out of range"));
    }
    let crypto = prx_sd_crypto::crypto().context("crypto provider unavailable")?;
    let mut plaintext = Vec::new();
    let total = usize::try_from(file_size).ok();
    if total.and_then(|len| plaintext.try_reserve_exact(len).ok()).is_none() {
        anyhow::bail!("not enough memory to restore {file_size} bytes");
    }
    let mut segment = Vec::new();
    for index in 0..n {
        let last = index + 1 == n;
        let plain_len = if last {
            file_size - SEGMENT_SIZE * (n - 1)
        } else {
            SEGMENT_SIZE
        };
        let sealed_len = usize::try_from(plain_len + TAG_LEN).context("vault segment too large")?;
        segment.resize(sealed_len, 0);
        read_segment(&mut reader, &mut segment)?;
        let nonce = segment_nonce(&keys.base_nonce, index);
        let aad = segment_aad(bound, index, last);
        let opened = crypto
            .open(&keys.key, &nonce, &aad, &segment)
            .map_err(|_| decrypt_error("authentication failed"))?;
        plaintext.extend_from_slice(&opened);
    }
    let mut probe = [0u8; 1];
    loop {
        match reader.read(&mut probe) {
            Ok(0) => break,
            Ok(_) => return Err(decrypt_error("trailing bytes after the last segment")),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(anyhow::Error::new(e).context("failed to read vault file")),
        }
    }
    let mut hasher = Hasher::new();
    hasher.update(&plaintext);
    let digest = hasher.finish().map_err(|_| decrypt_error("content too long"))?;
    if &digest != sha256 {
        return Err(decrypt_error("content SHA-256 differs from the record"));
    }
    Ok(plaintext)
}

/// Lower-case hex of `bytes`.
pub fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// `N` bytes from `2 N` hex digits (either case); `None` otherwise.
pub fn parse_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let digits = text.as_bytes();
    if digits.len() != N * 2 {
        return None;
    }
    let nibble = |d: u8| char::from(d).to_digit(16).and_then(|v| u8::try_from(v).ok());
    let mut out = [0u8; N];
    for (byte, pair) in out.iter_mut().zip(digits.chunks_exact(2)) {
        let mut value = 0u8;
        for &digit in pair {
            value = (value << 4) | nibble(digit)?;
        }
        *byte = value;
    }
    Some(out)
}

/// Serde of fixed-size byte arrays as lower-case hex strings.
pub mod hex_array {
    use serde::{Deserialize, Deserializer, Serializer};

    /// Serialize as `2 N` lower-case hex digits.
    pub fn serialize<S: Serializer, const N: usize>(bytes: &[u8; N], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&super::to_hex(bytes))
    }

    /// Deserialize from exactly `2 N` hex digits.
    pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(deserializer: D) -> Result<[u8; N], D::Error> {
        let text = String::deserialize(deserializer)?;
        super::parse_hex(&text)
            .ok_or_else(|| serde::de::Error::custom(format!("expected {N} bytes as {} hex digits", N * 2)))
    }
}

/// Append `V(bytes)`: the RFC 9420 variable-length vector (1, 2 or 4 byte
/// length prefix, values up to 2^30 - 1).
fn put_vector(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let len = bytes.len();
    if let Ok(short) = u8::try_from(len)
        && short < 64
    {
        out.push(short);
    } else if let Ok(medium) = u16::try_from(len)
        && medium < (1 << 14)
    {
        out.extend_from_slice(&(0x4000 | medium).to_be_bytes());
    } else if let Ok(long) = u32::try_from(len)
        && long < (1 << 30)
    {
        out.extend_from_slice(&(0x8000_0000 | long).to_be_bytes());
    } else {
        anyhow::bail!("field too long for the vault record encoding ({len} bytes)");
    }
    out.extend_from_slice(bytes);
    Ok(())
}

/// The recorded path in its bound encoding: `(0, OS bytes)` on Unix.
#[cfg(unix)]
fn path_encoding(path: &Path) -> (u8, Vec<u8>) {
    use std::os::unix::ffi::OsStrExt;
    (0, path.as_os_str().as_bytes().to_vec())
}

/// The recorded path in its bound encoding: `(1, UTF-16LE code units)` on
/// Windows (`encode_wide`, never the unspecified WTF-8 form).
#[cfg(windows)]
fn path_encoding(path: &Path) -> (u8, Vec<u8>) {
    use std::os::windows::ffi::OsStrExt;
    (1, path.as_os_str().encode_wide().flat_map(u16::to_le_bytes).collect())
}

/// `BoundMeta` of entry `id` from its format-3 record (design 4.4):
///
/// ```text
/// opaque magic[8] = "PRXSDVLT"; uint16 format = 3; uint16 suite = 0x0001;
/// opaque entry_id[16]; opaque entry_salt[32]; opaque sha256[32];
/// uint64 file_size; uint8 path_encoding; opaque original_path<V>;
/// uint8 has_source; uint32 uid; uint32 gid; uint32 mode;
/// int64 quarantine_time_unix_s; uint32 quarantine_time_nanos;
/// opaque threat_name<V>;
/// ```
///
/// Callers build it from the record as parsed back from its JSON, at seal
/// time and at open time alike (F-C9). `mtime` and `migrated_from` are not
/// bound.
pub fn bound_meta(id: &Uuid, meta: &QuarantineMeta) -> Result<Vec<u8>> {
    let crypto = meta.crypto.as_ref().context("vault record has no crypto section")?;
    let sha256 = parse_hex::<32>(&meta.sha256).context("vault record has no valid SHA-256")?;
    let (encoding, path) = path_encoding(&meta.original_path);
    let mut out = Vec::with_capacity(160 + path.len() + meta.threat_name.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&FORMAT.to_be_bytes());
    out.extend_from_slice(&SUITE_ID.to_be_bytes());
    out.extend_from_slice(id.as_bytes());
    out.extend_from_slice(&crypto.entry_salt);
    out.extend_from_slice(&sha256);
    out.extend_from_slice(&meta.file_size.to_be_bytes());
    out.push(encoding);
    put_vector(&mut out, &path)?;
    match &meta.source {
        Some(source) => {
            out.push(1);
            out.extend_from_slice(&source.uid.to_be_bytes());
            out.extend_from_slice(&source.gid.to_be_bytes());
            out.extend_from_slice(&source.mode.to_be_bytes());
        }
        None => {
            out.push(0);
            out.extend_from_slice(&[0u8; 12]);
        }
    }
    out.extend_from_slice(&meta.quarantine_time.timestamp().to_be_bytes());
    out.extend_from_slice(&meta.quarantine_time.timestamp_subsec_nanos().to_be_bytes());
    put_vector(&mut out, meta.threat_name.as_bytes())?;
    Ok(out)
}

#[cfg(test)]
#[path = "crypto_v2_tests.rs"]
mod tests;
