#![allow(clippy::unwrap_used, clippy::disallowed_methods, clippy::indexing_slicing)]

use prx_sd_crypto::{Label, Role, SigningKey};
use prx_sd_updater::{
    Keyring, PinEpoch, RELEASE_MANIFEST_SCHEMA, RELEASE_TARGETS, ReleaseAsset, ReleaseManifest, SigRefusal,
    UpdateError, verify_signed_release_manifest,
};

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

    // Signatures-role key must not sign releases (role separation).
    let wrong_role_sig = sign(&sig_key, Label::ReleasesChecksums, &bytes);
    assert!(matches!(
        verify_signed_release_manifest(&bytes, &wrong_role_sig, &keyring),
        Err(UpdateError::SignatureRefused { .. })
    ));

    // Compiled (empty) keyring fails closed.
    let compiled = prx_sd_updater::keys::compiled_default().unwrap();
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
