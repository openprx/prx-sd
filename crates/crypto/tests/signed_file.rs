//! The detached signature file as its users (P007, P006, P011 MF9) verify it:
//! [`PinnedKeys::verify_signed_file`] runs the whole C0 2.3 order, and
//! operator plugin keys are pinned for `Plugins` only. The `signing` feature
//! is on for these tests (dev-dependency on the crate itself).
#![allow(clippy::disallowed_methods)] // test pin sets (P007-update-format 3.3 item 1)
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use prx_sd_crypto::{Crypto, CryptoError, Label, Pin, PinnedKeys, Role, SIG_FILE_MAX, SIG_FORMAT, SigningKey, crypto};

fn c() -> &'static Crypto {
    crypto().unwrap()
}

const ALL_LABELS: [Label; 5] = [
    Label::SignaturesManifest,
    Label::ReleasesChecksums,
    Label::PluginsManifest,
    Label::ModelManifest,
    Label::TrustData,
];

const CONTENT: &[u8] = b"{\"format\":\"prx-sd-manifest/1\",\"note\":\"prx-sd-test-marker\"}";

fn key() -> SigningKey {
    c().generate_signing_key().unwrap()
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_char(v: u32) -> char {
    char::from(B64[usize::try_from(v & 63).unwrap()])
}

/// Standard base64 with padding.
fn base64(bytes: &[u8]) -> String {
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(b64_char((n >> 18) & 63));
        out.push(b64_char((n >> 12) & 63));
        out.push(if chunk.len() > 1 { b64_char((n >> 6) & 63) } else { '=' });
        out.push(if chunk.len() > 2 { b64_char(n & 63) } else { '=' });
    }
    out
}

/// A signature file by `signer`, signed under `sign_as`, naming `file_label`.
fn sig_file(signer: &SigningKey, sign_as: Label, file_label: &str, content: &[u8]) -> String {
    let sig = c().sign_labeled(signer, sign_as, content).unwrap();
    let id = c().key_id(&signer.public_key()).unwrap();
    format!(
        r#"{{"format":"{SIG_FORMAT}","suite":1,"label":"{file_label}","key_id":"{id}","signature":"{}"}}"#,
        base64(sig.as_bytes())
    )
}

fn pinned(signer: &SigningKey, role: Role) -> PinnedKeys {
    PinnedKeys::new(
        c(),
        &[Pin {
            role,
            key: signer.public_key(),
        }],
    )
    .unwrap()
}

#[test]
fn signed_file_verifies_for_the_role_of_each_label() {
    for label in ALL_LABELS {
        let signer = key();
        let pins = pinned(&signer, label.role());
        let file = sig_file(&signer, label, label.as_str(), CONTENT);
        let id = pins.verify_signed_file(c(), label, CONTENT, file.as_bytes()).unwrap();
        assert_eq!(id, c().key_id(&signer.public_key()).unwrap());
        // One changed content byte is a bad signature.
        let mut edited = CONTENT.to_vec();
        edited[2] ^= 1;
        assert_eq!(
            pins.verify_signed_file(c(), label, &edited, file.as_bytes()),
            Err(CryptoError::BadSignature),
            "{label:?}"
        );
    }
}

#[test]
fn signed_file_label_comes_from_the_caller() {
    let signer = key();
    let pins = pinned(&signer, Role::Signatures);
    // The file names another label than the caller expects: refused before
    // the signature is looked at.
    let named = sig_file(&signer, Label::SignaturesManifest, "signatures-manifest", CONTENT);
    assert_eq!(
        pins.verify_signed_file(c(), Label::ModelManifest, CONTENT, named.as_bytes()),
        Err(CryptoError::LabelMismatch)
    );
    // Signed under one label but naming the expected one: the label is part
    // of the signed content, so it does not verify.
    let relabelled = sig_file(&signer, Label::SignaturesManifest, "model-manifest", CONTENT);
    assert_eq!(
        pins.verify_signed_file(c(), Label::ModelManifest, CONTENT, relabelled.as_bytes()),
        Err(CryptoError::BadSignature)
    );
}

#[test]
fn signed_file_key_must_be_pinned_for_the_label_role() {
    let signer = key();
    let file = sig_file(&signer, Label::ModelManifest, "model-manifest", CONTENT);
    for role in [Role::Releases, Role::Plugins, Role::Trust] {
        assert_eq!(
            pinned(&signer, role).verify_signed_file(c(), Label::ModelManifest, CONTENT, file.as_bytes()),
            Err(CryptoError::RoleMismatch),
            "{role:?}"
        );
    }
    let other = key();
    assert_eq!(
        pinned(&other, Role::Signatures).verify_signed_file(c(), Label::ModelManifest, CONTENT, file.as_bytes()),
        Err(CryptoError::KeyNotPinned)
    );
    let empty = PinnedKeys::new(c(), &[]).unwrap();
    assert_eq!(
        empty.verify_signed_file(c(), Label::ModelManifest, CONTENT, file.as_bytes()),
        Err(CryptoError::KeyNotPinned)
    );
}

#[test]
fn signed_file_fields_are_strict() {
    let signer = key();
    let pins = pinned(&signer, Role::Signatures);
    let good = sig_file(&signer, Label::ModelManifest, "model-manifest", CONTENT);
    let id = c().key_id(&signer.public_key()).unwrap().to_string();
    let cases = [
        good.replace("prx-sd-sig/1", "prx-sd-sig/2"),
        good.replace("\"suite\":1", "\"suite\":2"),
        good.replace('}', ",\"extra\":1}"),
        good.replace("\"signature\":\"", "\"signature\":\"AAAA"),
        good.replace(&id, &id.to_uppercase()),
        good.replace(&id, &id[..62]),
        good.replace("\"suite\":1,", ""),
        "[]".to_owned(),
        String::new(),
        format!("{good}{}", " ".repeat(SIG_FILE_MAX)),
    ];
    for case in cases {
        assert_eq!(
            pins.verify_signed_file(c(), Label::ModelManifest, CONTENT, case.as_bytes()),
            Err(CryptoError::SigFileMalformed),
            "{case}"
        );
    }
}

#[test]
fn signed_file_caps_come_before_any_parse() {
    let signer = key();
    let pins = pinned(&signer, Role::Signatures);
    // A signature file over the cap is refused even though it would parse.
    let good = sig_file(&signer, Label::ModelManifest, "model-manifest", CONTENT);
    let padded = format!("{}{good}", " ".repeat(SIG_FILE_MAX + 1 - good.len()));
    assert_eq!(padded.len(), SIG_FILE_MAX + 1);
    assert_eq!(
        pins.verify_signed_file(c(), Label::ModelManifest, CONTENT, padded.as_bytes()),
        Err(CryptoError::SigFileMalformed)
    );
    let at_cap = &padded[1..];
    pins.verify_signed_file(c(), Label::ModelManifest, CONTENT, at_cap.as_bytes())
        .unwrap();
    // Content over 64 MiB is refused before the (unparsable) file is read.
    let big = vec![0u8; 64 * 1024 * 1024 + 1];
    assert_eq!(
        pins.verify_signed_file(c(), Label::ModelManifest, &big, b"not json"),
        Err(CryptoError::TooLong)
    );
}

#[test]
fn plugin_operator_keys_are_pinned_for_plugins_only() {
    let operator = key();
    let sylvode = key();
    let pins = pinned(&sylvode, Role::Signatures)
        .with_plugin_operators(c(), &[operator.public_key()])
        .unwrap();
    assert_eq!(
        pins.role_of(c().key_id(&operator.public_key()).unwrap().as_bytes()),
        Some(Role::Plugins)
    );
    let plugin = sig_file(&operator, Label::PluginsManifest, "plugins-manifest", CONTENT);
    pins.verify_signed_file(c(), Label::PluginsManifest, CONTENT, plugin.as_bytes())
        .unwrap();
    // The operator key verifies no label bound to another role.
    for label in [
        Label::SignaturesManifest,
        Label::ReleasesChecksums,
        Label::ModelManifest,
    ] {
        let file = sig_file(&operator, label, label.as_str(), CONTENT);
        assert_eq!(
            pins.verify_signed_file(c(), label, CONTENT, file.as_bytes()),
            Err(CryptoError::RoleMismatch),
            "{label:?}"
        );
    }
    // An operator key that is already pinned, under any role, is refused.
    assert_eq!(
        pinned(&sylvode, Role::Signatures)
            .with_plugin_operators(c(), &[sylvode.public_key()])
            .unwrap_err(),
        CryptoError::PinConflict
    );
    assert_eq!(
        PinnedKeys::new(c(), &[])
            .unwrap()
            .with_plugin_operators(c(), &[operator.public_key(), operator.public_key()])
            .unwrap_err(),
        CryptoError::PinConflict
    );
}

#[test]
fn trust_data_label_bound_to_trust_role() {
    assert_eq!(Label::TrustData.as_str(), "trust-data");
    assert_eq!(Label::TrustData.role(), Role::Trust);
    let signer = key();
    let file = sig_file(&signer, Label::TrustData, "trust-data", CONTENT);
    let id = pinned(&signer, Role::Trust)
        .verify_signed_file(c(), Label::TrustData, CONTENT, file.as_bytes())
        .unwrap();
    assert_eq!(id, c().key_id(&signer.public_key()).unwrap());
}

#[test]
fn trust_data_signature_refused_with_signatures_key() {
    // A Signatures key never verifies trust data, whatever it signed under.
    let signer = key();
    for sign_as in [Label::TrustData, Label::SignaturesManifest] {
        let file = sig_file(&signer, sign_as, "trust-data", CONTENT);
        assert_eq!(
            pinned(&signer, Role::Signatures).verify_signed_file(c(), Label::TrustData, CONTENT, file.as_bytes()),
            Err(CryptoError::RoleMismatch),
            "signed as {sign_as:?}"
        );
    }
}

#[test]
fn signatures_manifest_signature_refused_as_trust_data() {
    // A signature made under another label does not verify as trust data,
    // even by a key pinned for the Trust role.
    let signer = key();
    let relabelled = sig_file(&signer, Label::SignaturesManifest, "trust-data", CONTENT);
    assert_eq!(
        pinned(&signer, Role::Trust).verify_signed_file(c(), Label::TrustData, CONTENT, relabelled.as_bytes()),
        Err(CryptoError::BadSignature)
    );
    let named = sig_file(&signer, Label::SignaturesManifest, "signatures-manifest", CONTENT);
    assert_eq!(
        pinned(&signer, Role::Trust).verify_signed_file(c(), Label::TrustData, CONTENT, named.as_bytes()),
        Err(CryptoError::LabelMismatch)
    );
}
