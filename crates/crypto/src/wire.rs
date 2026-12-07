//! The RFC 9420 presentation-language encodings used by the labelled
//! constructions (design 2.3).
//!
//! `V(x)` is the variable-length vector of RFC 9420 section 2.1.2: a 1, 2 or 4
//! byte length prefix whose top two bits are 00, 01 or 10, then the bytes. It is
//! applied only to fields the API bounds far below 2^30 - 1: labels, 32-byte
//! keys, the 44-byte content record, KDF contexts and signed content of at most
//! 64 MiB.

use crate::error::CryptoError;
use crate::{HashLabel, LABEL_PREFIX, Label};

/// Largest length `V()` can encode (RFC 9420 section 2.1.2).
const V_MAX: usize = (1 << 30) - 1;

/// Bound on signed content, hashed buffers and KDF contexts: 64 MiB.
pub const MAX_BOUNDED_INPUT: usize = 64 * 1024 * 1024;

/// Appends `V(bytes)` to `out`.
pub fn push_v(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), CryptoError> {
    if bytes.len() > V_MAX {
        return Err(CryptoError::TooLong);
    }
    let [b3, b2, b1, b0] = u32::try_from(bytes.len())
        .map_err(|_| CryptoError::TooLong)?
        .to_be_bytes();
    if bytes.len() < 0x40 {
        out.push(b0);
    } else if bytes.len() < 0x4000 {
        out.extend_from_slice(&[0x40 | b1, b0]);
    } else {
        out.extend_from_slice(&[0x80 | b3, b2, b1, b0]);
    }
    out.extend_from_slice(bytes);
    Ok(())
}

/// Appends `V("PRX-SD 1.0 " + label)` to `out`.
pub fn push_label(out: &mut Vec<u8>, label: &str) -> Result<(), CryptoError> {
    let mut full = Vec::with_capacity(LABEL_PREFIX.len() + label.len());
    full.extend_from_slice(LABEL_PREFIX.as_bytes());
    full.extend_from_slice(label.as_bytes());
    push_v(out, &full)
}

/// `SignContent = V("PRX-SD 1.0 " + label) || V(content)` (mirrors RFC 9420
/// `SignWithLabel`). Content above 64 MiB is `TooLong` before any encoding.
pub fn sign_content(label: Label, content: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if content.len() > MAX_BOUNDED_INPUT {
        return Err(CryptoError::TooLong);
    }
    let mut out = Vec::with_capacity(content.len() + 80);
    push_label(&mut out, label.as_str())?;
    push_v(&mut out, content)?;
    Ok(out)
}

/// The hash input of a key ID: `V("PRX-SD 1.0 key id") || V(public key)`.
pub fn key_id_input(public_key: &[u8; 32]) -> Result<Vec<u8>, CryptoError> {
    let mut out = Vec::with_capacity(64);
    push_label(&mut out, "key id")?;
    push_v(&mut out, public_key)?;
    Ok(out)
}

/// The hash input of a labelled hash:
/// `V("PRX-SD 1.0 " + label) || V(ContentRecord)`.
pub fn labeled_hash_input(label: HashLabel, record: &[u8; 44]) -> Result<Vec<u8>, CryptoError> {
    let mut out = Vec::with_capacity(96);
    push_label(&mut out, label.as_str())?;
    push_v(&mut out, record)?;
    Ok(out)
}

/// `KDFLabel = uint16(len) || V("PRX-SD 1.0 " + label) || V(context)` (RFC 9420
/// section 8). The context is bounded at 64 MiB.
pub fn kdf_label(len: u16, label: &str, context: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if context.len() > MAX_BOUNDED_INPUT {
        return Err(CryptoError::TooLong);
    }
    let mut out = Vec::with_capacity(context.len() + 80);
    out.extend_from_slice(&len.to_be_bytes());
    push_label(&mut out, label)?;
    push_v(&mut out, context)?;
    Ok(out)
}
