//! Signed release manifest verification and 5-target release asset matrix (U3).
//!
//! Enforces role separation (`Label::Releases` / `Role::Releases`), fail-closed
//! verification against the compiled keyring, and completeness across all five
//! shipped binary targets (`sd-linux-x86_64`, `sd-linux-aarch64`,
//! `sd-macos-x86_64`, `sd-macos-aarch64`, `sd-windows-x86_64.exe`).

use std::collections::BTreeSet;

use prx_sd_crypto::{CryptoError, Label};
use serde::{Deserialize, Serialize};

use crate::error::{SigRefusal, UpdateError};
use crate::keys::Keyring;

/// The five canonical release targets and their published binary asset names.
///
/// Must stay aligned across `.github/workflows/release.yml`, `install.sh`, and
/// `crates/cli/src/commands/self_update.rs`.
pub const RELEASE_TARGETS: [(&str, &str); 5] = [
    ("x86_64-unknown-linux-gnu", "sd-linux-x86_64"),
    ("aarch64-unknown-linux-gnu", "sd-linux-aarch64"),
    ("x86_64-apple-darwin", "sd-macos-x86_64"),
    ("aarch64-apple-darwin", "sd-macos-aarch64"),
    ("x86_64-pc-windows-msvc", "sd-windows-x86_64.exe"),
];

/// Schema tag of a signed release manifest.
pub const RELEASE_MANIFEST_SCHEMA: &str = "prx-sd-release/1";

/// One target binary entry in a [`ReleaseManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAsset {
    pub target: String,
    pub name: String,
    pub size: u64,
    /// Lowercase 64-character hex SHA-256 digest of the asset bytes.
    pub sha256: String,
}

/// Signed release manifest binding a release version/tag to all five target
/// binaries and their SHA-256 digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    pub schema: String,
    pub product: String,
    pub version: String,
    pub tag: String,
    pub assets: Vec<ReleaseAsset>,
}

impl ReleaseManifest {
    /// Validate that the manifest schema is `prx-sd-release/1`, product is
    /// `prx-sd`, every asset has a well-formed 64-hex SHA-256 and non-zero
    /// size, and all five canonical release targets are present with zero
    /// duplicates.
    pub fn validate_complete_five_targets(&self) -> Result<(), String> {
        if self.schema != RELEASE_MANIFEST_SCHEMA {
            return Err(format!("unexpected release manifest schema '{}'", self.schema));
        }
        if self.product != "prx-sd" {
            return Err(format!("unexpected product '{}'", self.product));
        }
        if self.version.trim().is_empty() || self.tag.trim().is_empty() {
            return Err("release manifest missing version or tag".to_string());
        }
        let mut seen_targets = BTreeSet::new();
        for asset in &self.assets {
            if asset.size == 0 {
                return Err(format!("asset '{}' has zero size", asset.name));
            }
            if asset.sha256.len() != 64 || !asset.sha256.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return Err(format!("asset '{}' has invalid sha256", asset.name));
            }
            if !seen_targets.insert((asset.target.as_str(), asset.name.as_str())) {
                return Err(format!("duplicate release target '{}'", asset.target));
            }
        }
        for &(target, name) in &RELEASE_TARGETS {
            if !seen_targets.contains(&(target, name)) {
                return Err(format!("missing required release target {target} ({name})"));
            }
        }
        Ok(())
    }
}

/// Verify a signed release manifest using `Label::ReleasesChecksums` against `keys`.
///
/// Fails closed when `keys` contains no pinned `Role::Releases` key (including
/// the empty compiled pin table before the production signing ceremony) or when
/// signed by any other role (`Signatures`, `Trust`).
pub fn verify_signed_release_manifest(
    manifest_bytes: &[u8],
    sig_bytes: &[u8],
    keys: &Keyring,
) -> Result<ReleaseManifest, UpdateError> {
    let crypto = prx_sd_crypto::crypto().map_err(|_| UpdateError::CryptoUnavailable)?;
    let _key_id = keys
        .pinned()
        .verify_signed_file(crypto, Label::ReleasesChecksums, manifest_bytes, sig_bytes)
        .map_err(|e| match e {
            CryptoError::KeyNotPinned => UpdateError::SignatureRefused {
                reason: SigRefusal::KeyNotPinned,
            },
            other => UpdateError::SignatureRefused {
                reason: SigRefusal::from_crypto(other),
            },
        })?;
    let manifest: ReleaseManifest =
        serde_json::from_slice(manifest_bytes).map_err(|_| UpdateError::ManifestInvalid {
            detail: "malformed release manifest JSON",
        })?;
    manifest
        .validate_complete_five_targets()
        .map_err(|_| UpdateError::ManifestInvalid {
            detail: "incomplete or invalid release target set",
        })?;
    Ok(manifest)
}
