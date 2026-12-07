//! The detached signature file `prx-sd-sig/1` and its verification order
//! (design C0 2.3; C1 audit F1-2, MF9 audit R2-1).
//!
//! One entry point, [`PinnedKeys::verify_signed_file`], runs the whole order
//! so that no caller (P007 sets and releases, P006 plugins, P011 model
//! manifests) repeats it:
//!
//! 1. size caps before any parse: the signed content at most 64 MiB
//!    ([`CryptoError::TooLong`]), the signature file at most [`SIG_FILE_MAX`];
//! 2. parse: one JSON object, unknown fields refused;
//! 3. `format` is [`SIG_FORMAT`] and `suite` is [`SUITE_ID`], exactly;
//! 4. `label` is the label the caller expects ([`CryptoError::LabelMismatch`]);
//!    the file never chooses it;
//! 5. `key_id` is 64 lower-case hex characters and `signature` strict base64
//!    of 64 bytes;
//! 6. [`PinnedKeys::verify_pinned`]: the key is pinned, its pinned role is the
//!    role bound to the label, and the labelled signature verifies over the
//!    exact content bytes.
//!
//! Every malformed file is [`CryptoError::SigFileMalformed`], without saying
//! which field failed.

use serde::Deserialize;

use crate::wire::MAX_BOUNDED_INPUT;
use crate::{Crypto, CryptoError, KeyId, Label, PinnedKeys, SUITE_ID, Signature};

/// Largest signature file read.
pub const SIG_FILE_MAX: usize = 4096;
/// The `format` value of a signature file.
pub const SIG_FORMAT: &str = "prx-sd-sig/1";

/// The signature file (C0 2.3).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SigFile {
    format: String,
    suite: u64,
    label: String,
    key_id: String,
    signature: String,
}

impl PinnedKeys {
    /// Verifies `content` against its detached signature file `sig_file`
    /// under the label the caller expects for this artefact.
    ///
    /// Runs the C0 2.3 order of the module documentation and returns the key
    /// id of the pinned key that signed. The caller reads the signed file
    /// once, under its own cap, verifies it here, and parses that same buffer.
    pub fn verify_signed_file(
        &self,
        crypto: &Crypto,
        label: Label,
        content: &[u8],
        sig_file: &[u8],
    ) -> Result<KeyId, CryptoError> {
        if content.len() > MAX_BOUNDED_INPUT {
            return Err(CryptoError::TooLong);
        }
        if sig_file.len() > SIG_FILE_MAX {
            return Err(CryptoError::SigFileMalformed);
        }
        let file: SigFile = serde_json::from_slice(sig_file).map_err(|_| CryptoError::SigFileMalformed)?;
        if file.format != SIG_FORMAT || file.suite != u64::from(SUITE_ID) {
            return Err(CryptoError::SigFileMalformed);
        }
        if file.label != label.as_str() {
            return Err(CryptoError::LabelMismatch);
        }
        let key_id = hex32(&file.key_id).ok_or(CryptoError::SigFileMalformed)?;
        let raw = base64_decode(&file.signature).ok_or(CryptoError::SigFileMalformed)?;
        let signature = Signature::from_slice(&raw).map_err(|_| CryptoError::SigFileMalformed)?;
        self.verify_pinned(crypto, label, &key_id, content, &signature)
    }
}

const fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

/// Exactly 64 lower-case hex characters.
pub(super) fn hex32(s: &str) -> Option<[u8; 32]> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (dst, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        let [hi, lo] = <[u8; 2]>::try_from(pair).ok()?;
        *dst = (nibble(hi)? << 4) | nibble(lo)?;
    }
    Some(out)
}

/// The value of one standard base64 character.
const fn b64_value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strict standard base64 with padding (RFC 4648 section 4): the length is a
/// multiple of four, padding only at the end, unused bits zero.
pub(super) fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let quads = bytes.len() / 4;
    let mut out = Vec::with_capacity(quads.saturating_mul(3));
    for (i, quad) in bytes.chunks_exact(4).enumerate() {
        let [c0, c1, c2, c3] = <[u8; 4]>::try_from(quad).ok()?;
        let last = i.saturating_add(1) == quads;
        let v0 = b64_value(c0)?;
        let v1 = b64_value(c1)?;
        match (c2, c3) {
            (b'=', b'=') if last => {
                if v1 & 15 != 0 {
                    return None;
                }
                out.push((v0 << 2) | (v1 >> 4));
            }
            (_, b'=') if last => {
                let v2 = b64_value(c2)?;
                if v2 & 3 != 0 {
                    return None;
                }
                out.push((v0 << 2) | (v1 >> 4));
                out.push((v1 << 4) | (v2 >> 2));
            }
            _ => {
                let v2 = b64_value(c2)?;
                let v3 = b64_value(c3)?;
                out.push((v0 << 2) | (v1 >> 4));
                out.push((v1 << 4) | (v2 >> 2));
                out.push((v2 << 6) | v3);
            }
        }
    }
    Some(out)
}
