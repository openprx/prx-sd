//! Reference manifests: the labelled signature of Sylvode manifests and the
//! local (pinned) ones (design MF0 4.5.2).
//!
//! A Sylvode manifest is signed by a detached `prx-sd-sig/1` file over its
//! exact bytes, label `model-manifest`, key role `Signatures`. The manifest
//! cap (32 MiB) is checked here; the rest of the C0 2.3 order (the signature
//! file cap, its parse, `format` and `suite`, the label the caller expects,
//! the pinned key and its role, the labelled signature over the exact
//! manifest bytes) is [`PinnedKeys::verify_signed_file`] in prx-sd-crypto,
//! the one implementation every signed artefact shares. Only then is that
//! same buffer parsed.
//! Each key's role is fixed when the caller builds the [`PinnedKeys`] from the
//! trusted pin table; nothing at verify time can change it, and no setting
//! can add a key.
//!
//! Local manifests (`sd model fingerprint --pin`) are unsigned local trust:
//! they count only from a trusted data directory and never as signed.

use prx_sd_crypto::{Crypto, CryptoError, KeyId, Label, PinnedKeys};
pub use prx_sd_crypto::{SIG_FILE_MAX, SIG_FORMAT};

use super::manifest::{MANIFEST_MAX, Manifest};
use crate::finding::{LengthCap, sanitise};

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
    let key_id = pins
        .verify_signed_file(crypto, Label::ModelManifest, manifest_bytes, sig_bytes)
        .map_err(|e| match e {
            CryptoError::SigFileMalformed => ManifestError::SignatureFile,
            CryptoError::LabelMismatch => ManifestError::WrongLabel,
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
    /// and so is a missing fingerprint for any reason (fail closed, see
    /// [`super::check`]).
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
    ///
    /// Fail closed: under `require_match`, a file without a fingerprint
    /// raises PM-FP-004 (High) with the reason, whatever the reason. That
    /// includes facts cut at a cap: a large legitimate model whose analysis
    /// hits a cap (tensor or key count, metadata size) has no fingerprint,
    /// so pinning it with `require_match` reports PM-FP-004 until the caps
    /// allow its full analysis.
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
