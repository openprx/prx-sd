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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::disallowed_methods, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::PinEpoch;
    use prx_sd_crypto::{Role, SigningKey};

    fn base64(bytes: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = *chunk.first().unwrap_or(&0);
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
            out.push(T[((n >> 18) & 63) as usize] as char);
            out.push(T[((n >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 {
                T[((n >> 6) & 63) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                T[(n & 63) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write;
        bytes.iter().fold(String::new(), |mut acc, b| {
            let _ = write!(acc, "{b:02x}");
            acc
        })
    }

    fn sign(key: &SigningKey, label: Label, content: &[u8]) -> Vec<u8> {
        let c = prx_sd_crypto::crypto().unwrap();
        let sig = c.sign_labeled(key, label, content).unwrap();
        let key_id = c.key_id(&key.public_key()).unwrap();
        serde_json::to_vec(&serde_json::json!({
            "format": "prx-sd-sig/1",
            "suite": 1,
            "label": label.as_str(),
            "key_id": hex(key_id.as_bytes()),
            "signature": base64(sig.as_bytes()),
        }))
        .unwrap()
    }

    fn complete_manifest() -> ReleaseManifest {
        ReleaseManifest {
            schema: RELEASE_MANIFEST_SCHEMA.to_string(),
            product: "prx-sd".to_string(),
            version: "0.2.3".to_string(),
            tag: "v0.2.3".to_string(),
            assets: RELEASE_TARGETS
                .iter()
                .map(|(target, name)| ReleaseAsset {
                    target: (*target).to_string(),
                    name: (*name).to_string(),
                    size: 12_345,
                    sha256: "a".repeat(64),
                })
                .collect(),
        }
    }

    #[test]
    fn release_manifest_requires_all_five_targets_and_role_separation() {
        let crypto = prx_sd_crypto::crypto().unwrap();
        let rel_key = crypto.generate_signing_key().unwrap();
        let sig_key = crypto.generate_signing_key().unwrap();
        let table: &'static [PinEpoch] = Box::leak(
            vec![
                PinEpoch {
                    key: *rel_key.public_key().as_bytes(),
                    role: Role::Releases,
                    epoch: 1,
                },
                PinEpoch {
                    key: *sig_key.public_key().as_bytes(),
                    role: Role::Signatures,
                    epoch: 1,
                },
            ]
            .into_boxed_slice(),
        );
        let keyring = Keyring::from_table(crypto, table).unwrap();

        let ok_manifest = complete_manifest();
        let bytes = serde_json::to_vec(&ok_manifest).unwrap();
        let good_sig = sign(&rel_key, Label::ReleasesChecksums, &bytes);
        let verified = verify_signed_release_manifest(&bytes, &good_sig, &keyring).unwrap();
        assert_eq!(verified.assets.len(), 5);

        // Signatures-role key MUST NOT sign releases (role separation).
        let wrong_role_sig = sign(&sig_key, Label::ReleasesChecksums, &bytes);
        assert!(matches!(
            verify_signed_release_manifest(&bytes, &wrong_role_sig, &keyring),
            Err(UpdateError::SignatureRefused { .. })
        ));

        // Compiled (empty) keyring fails closed.
        let compiled = crate::keys::compiled(crypto).unwrap();
        assert!(matches!(
            verify_signed_release_manifest(&bytes, &good_sig, &compiled),
            Err(UpdateError::SignatureRefused {
                reason: SigRefusal::KeyNotPinned
            })
        ));

        // Missing any one of the 5 targets fails validation.
        let mut partial = ok_manifest;
        partial.assets.pop();
        let partial_bytes = serde_json::to_vec(&partial).unwrap();
        let partial_sig = sign(&rel_key, Label::ReleasesChecksums, &partial_bytes);
        assert!(matches!(
            verify_signed_release_manifest(&partial_bytes, &partial_sig, &keyring),
            Err(UpdateError::ManifestInvalid { .. })
        ));
    }
}
