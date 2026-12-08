//! Reference manifests: the labelled signature of Sylvode manifests and the
//! local (pinned) ones (design MF0 4.5.2).
//!
//! A Sylvode manifest is signed by a detached `prx-sd-sig/1` file over its
//! exact bytes, label `model-manifest`, key role `Signatures`. Verification
//! follows C0 2.3: size caps, parse of the signature file, `format` and
//! `suite`, the label the caller expects (never taken from the file), then
//! [`PinnedKeys::verify_pinned`]: the key id must be pinned, its pinned role
//! must be the one bound to `model-manifest`, and the labelled signature must
//! verify over the exact manifest bytes. Only then is that same buffer parsed.
//! Each key's role is fixed when the caller builds the [`PinnedKeys`] from the
//! trusted pin table; nothing at verify time can change it, and no setting
//! can add a key.
//!
//! Local manifests (`sd model fingerprint --pin`) are unsigned local trust:
//! they count only from a trusted data directory and never as signed.

use prx_sd_crypto::{Crypto, CryptoError, KeyId, Label, PinnedKeys, SUITE_ID, Signature};
use serde::Deserialize;

use super::manifest::{Hex32, MANIFEST_MAX, Manifest};
use crate::finding::{LengthCap, sanitise};

/// Largest signature file read.
pub const SIG_FILE_MAX: usize = 4096;
/// The `format` value of a signature file.
pub const SIG_FORMAT: &str = "prx-sd-sig/1";
/// Longest reference name kept.
const NAME_MAX_BYTES: usize = 256;

/// Why a manifest was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ManifestError {
    /// Above [`MANIFEST_MAX`]; refused before any parse.
    #[error("manifest of {len} bytes is above the 32 MiB cap")]
    TooLarge { len: u64 },
    /// Not a `prx-model-manifest/1` document.
    #[error("manifest is malformed")]
    Malformed,
    /// The root or the layout does not follow from the tensor entries.
    #[error("manifest root does not follow from its entries")]
    Inconsistent,
    /// The signature file is over its cap, malformed, or not `prx-sd-sig/1`
    /// for suite 1.
    #[error("signature file is malformed")]
    SignatureFile,
    /// The signature file names another label than `model-manifest`.
    #[error("signature label is not model-manifest")]
    WrongLabel,
    /// The signing key is pinned for another role than the one bound to
    /// `model-manifest`.
    #[error("signing key is pinned for another role")]
    WrongRole,
    /// The key id is not among the pinned keys.
    #[error("signing key is not pinned")]
    UnknownKey,
    /// The signature does not verify over the manifest bytes.
    #[error("signature verification failed")]
    BadSignature,
    /// The crypto provider failed.
    #[error("crypto provider: {0}")]
    Crypto(CryptoError),
}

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

/// A manifest whose signature verified, parsed from the verified bytes.
///
/// Only [`verify_reference`] builds one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedManifest {
    key_id: KeyId,
    manifest: Manifest,
}

impl VerifiedManifest {
    /// The key id of the pinned `Signatures` key that signed the manifest.
    pub const fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    /// The manifest, parsed from the bytes the signature covers.
    pub const fn manifest(&self) -> &Manifest {
        &self.manifest
    }
}

/// Verifies a Sylvode reference manifest and its detached signature file.
///
/// `manifest_bytes` is read once by the caller under [`MANIFEST_MAX`]; the
/// signature is checked over exactly these bytes and the returned manifest is
/// parsed from the same buffer. `pins` is the trusted pin table, in which
/// every key carries the role it was pinned for; only a key pinned for the
/// role bound to `model-manifest` (`Signatures`) is accepted, so a valid
/// signature by a key of another role is refused whatever the caller passes.
pub fn verify_reference(
    crypto: &Crypto,
    pins: &PinnedKeys,
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
) -> Result<VerifiedManifest, ManifestError> {
    if manifest_bytes.len() > MANIFEST_MAX {
        return Err(ManifestError::TooLarge {
            len: manifest_bytes.len() as u64,
        });
    }
    if sig_bytes.len() > SIG_FILE_MAX {
        return Err(ManifestError::SignatureFile);
    }
    let sig: SigFile = serde_json::from_slice(sig_bytes).map_err(|_| ManifestError::SignatureFile)?;
    if sig.format != SIG_FORMAT || sig.suite != u64::from(SUITE_ID) {
        return Err(ManifestError::SignatureFile);
    }
    let label = Label::ModelManifest;
    if sig.label != label.as_str() {
        return Err(ManifestError::WrongLabel);
    }
    let id = Hex32::parse(&sig.key_id).ok_or(ManifestError::SignatureFile)?;
    let raw = base64_decode(&sig.signature).ok_or(ManifestError::SignatureFile)?;
    let signature = Signature::from_slice(&raw).map_err(|_| ManifestError::SignatureFile)?;
    let key_id = pins
        .verify_pinned(crypto, label, &id.0, manifest_bytes, &signature)
        .map_err(|e| match e {
            CryptoError::KeyNotPinned => ManifestError::UnknownKey,
            CryptoError::RoleMismatch => ManifestError::WrongRole,
            CryptoError::BadSignature => ManifestError::BadSignature,
            other => ManifestError::Crypto(other),
        })?;
    let manifest = Manifest::parse(manifest_bytes)?;
    manifest.check(crypto)?;
    Ok(VerifiedManifest { key_id, manifest })
}

/// Whether a data directory may supply local references (A28 trust rules,
/// decided by the caller).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataDirTrust {
    Trusted,
    Untrusted,
}

/// Where a reference comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReferenceOrigin {
    /// A Sylvode manifest whose `model-manifest` signature verified.
    Sylvode { key_id: KeyId },
    /// A manifest pinned by the user in a trusted data directory; unsigned.
    Local,
}

/// A reference a fingerprint is compared with.
///
/// Built only by [`Reference::sylvode`] (from a [`VerifiedManifest`]) and
/// [`Reference::local`]; the fields are private, so a signed origin cannot be
/// set by hand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference {
    name: String,
    origin: ReferenceOrigin,
    require_match: bool,
    manifest: Manifest,
}

impl Reference {
    /// The reference name: sanitised, at most 256 bytes.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Where the reference comes from.
    pub const fn origin(&self) -> ReferenceOrigin {
        self.origin
    }

    /// A mismatch is PM-FP-004 instead of PM-FP-001 to 003 (decision O-7),
    /// and so is a fingerprint that ends `Unsupported` (fail closed).
    pub const fn require_match(&self) -> bool {
        self.require_match
    }

    /// The reference manifest.
    pub const fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// A verified Sylvode manifest.
    pub fn sylvode(name: &str, verified: VerifiedManifest) -> Self {
        Self {
            name: sanitise(name, LengthCap::Bytes(NAME_MAX_BYTES)),
            origin: ReferenceOrigin::Sylvode {
                key_id: verified.key_id,
            },
            require_match: false,
            manifest: verified.manifest,
        }
    }

    /// A local pinned manifest. `None` when the data directory is untrusted:
    /// the bytes are then not even parsed.
    pub fn local(
        crypto: &Crypto,
        name: &str,
        manifest_bytes: &[u8],
        trust: DataDirTrust,
    ) -> Result<Option<Self>, ManifestError> {
        if trust == DataDirTrust::Untrusted {
            return Ok(None);
        }
        let manifest = Manifest::parse(manifest_bytes)?;
        manifest.check(crypto)?;
        Ok(Some(Self {
            name: sanitise(name, LengthCap::Bytes(NAME_MAX_BYTES)),
            origin: ReferenceOrigin::Local,
            require_match: false,
            manifest,
        }))
    }

    /// Sets `require_match` (a pin policy of the caller).
    #[must_use]
    pub const fn requiring_match(mut self, yes: bool) -> Self {
        self.require_match = yes;
        self
    }

    /// Only a verified Sylvode manifest counts as signed.
    pub const fn is_signed(&self) -> bool {
        matches!(self.origin, ReferenceOrigin::Sylvode { .. })
    }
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
