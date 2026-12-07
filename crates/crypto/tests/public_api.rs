//! The public API as its users (P007, P006, P011 MF9) call it: labelled
//! signatures with role binding, key IDs, and the streamed labelled hash.
//! The `signing` feature is on for these tests (dev-dependency on the crate
//! itself), so the gated code runs.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::HashSet;

use prx_sd_crypto::{
    Crypto, CryptoError, HashLabel, KeyId, Label, PublicKey, Role, Signature, SigningKey, TreeHasher, crypto,
};

fn c() -> &'static Crypto {
    crypto().unwrap()
}

const ALL_LABELS: [Label; 4] = [
    Label::SignaturesManifest,
    Label::ReleasesChecksums,
    Label::PluginsManifest,
    Label::ModelManifest,
];

/// A pinned key, as the updater crate pins them per role.
struct Pin {
    role: Role,
    key: PublicKey,
}

/// The `.sig` verification order of design 2.3 after parsing: the expected
/// label comes from the call site, the key must be pinned for the role bound to
/// that label, then the labelled signature must verify.
fn verify_pinned(
    pins: &[Pin],
    key_id: &KeyId,
    expected: Label,
    content: &[u8],
    sig: &Signature,
) -> Result<(), CryptoError> {
    let pinned = pins
        .iter()
        .filter(|candidate| candidate.role == expected.role())
        .find(|candidate| c().key_id(&candidate.key).as_ref() == Ok(key_id))
        .ok_or(CryptoError::BadSignature)?;
    c().verify_labeled(&pinned.key, expected, content, sig)
}

fn key() -> SigningKey {
    c().generate_signing_key().unwrap()
}

#[test]
fn labeled_signature_roundtrip() {
    let signer = key();
    let public = signer.public_key();
    for label in ALL_LABELS {
        for content in [
            &b""[..],
            b"x",
            b"{\"format\":\"prx-sd-manifest/1\"}",
            &[0u8; 70_000][..],
        ] {
            let sig = c().sign_labeled(&signer, label, content).unwrap();
            c().verify_labeled(&public, label, content, &sig).unwrap();
            let round = Signature::from_slice(sig.as_bytes()).unwrap();
            c().verify_labeled(&public, label, content, &round).unwrap();
        }
    }
    // One flipped bit anywhere in the signature is refused.
    let sig = c()
        .sign_labeled(&signer, Label::SignaturesManifest, b"manifest")
        .unwrap();
    for index in [0usize, 31, 32, 63] {
        let mut bytes = *sig.as_bytes();
        bytes[index] ^= 0x01;
        let bad = Signature::from_slice(&bytes).unwrap();
        assert_eq!(
            c().verify_labeled(&public, Label::SignaturesManifest, b"manifest", &bad),
            Err(CryptoError::BadSignature)
        );
    }
    // A changed content is refused.
    assert_eq!(
        c().verify_labeled(&public, Label::SignaturesManifest, b"manifesT", &sig),
        Err(CryptoError::BadSignature)
    );
}

#[test]
fn label_mismatch_refused() {
    let signer = key();
    let public = signer.public_key();
    for signed in ALL_LABELS {
        let sig = c().sign_labeled(&signer, signed, b"same bytes").unwrap();
        for presented in ALL_LABELS {
            let result = c().verify_labeled(&public, presented, b"same bytes", &sig);
            if presented == signed {
                assert!(result.is_ok());
            } else {
                assert_eq!(
                    result,
                    Err(CryptoError::BadSignature),
                    "{signed:?} presented as {presented:?}"
                );
            }
        }
    }
}

#[test]
fn wrong_key_refused() {
    let signer = key();
    let other = key();
    let sig = c()
        .sign_labeled(&signer, Label::PluginsManifest, b"plugin.toml")
        .unwrap();
    assert_eq!(
        c().verify_labeled(&other.public_key(), Label::PluginsManifest, b"plugin.toml", &sig),
        Err(CryptoError::BadSignature)
    );
    c().verify_labeled(&signer.public_key(), Label::PluginsManifest, b"plugin.toml", &sig)
        .unwrap();
}

#[test]
fn model_manifest_label_bound_to_signatures_role() {
    assert_eq!(Label::ModelManifest.role(), Role::Signatures);
    assert_eq!(Label::ModelManifest.as_str(), "model-manifest");

    let signatures = key();
    let releases = key();
    let plugins = key();
    let pins = [
        Pin {
            role: Role::Signatures,
            key: signatures.public_key(),
        },
        Pin {
            role: Role::Releases,
            key: releases.public_key(),
        },
        Pin {
            role: Role::Plugins,
            key: plugins.public_key(),
        },
    ];
    let manifest = b"{\"format\":\"prx-model-manifest/1\"}";

    // A model-manifest signature by the pinned Signatures key verifies.
    let sig = c().sign_labeled(&signatures, Label::ModelManifest, manifest).unwrap();
    let id = c().key_id(&signatures.public_key()).unwrap();
    verify_pinned(&pins, &id, Label::ModelManifest, manifest, &sig).unwrap();

    // A valid model-manifest signature by a Releases or Plugins key is refused,
    // although the signature itself verifies under that key.
    for other in [&releases, &plugins] {
        let sig = c().sign_labeled(other, Label::ModelManifest, manifest).unwrap();
        c().verify_labeled(&other.public_key(), Label::ModelManifest, manifest, &sig)
            .unwrap();
        let id = c().key_id(&other.public_key()).unwrap();
        assert_eq!(
            verify_pinned(&pins, &id, Label::ModelManifest, manifest, &sig),
            Err(CryptoError::BadSignature)
        );
    }
}

#[test]
fn signatures_manifest_signature_refused_as_model_manifest() {
    let signatures = key();
    let pins = [Pin {
        role: Role::Signatures,
        key: signatures.public_key(),
    }];
    let id = c().key_id(&signatures.public_key()).unwrap();
    let bytes = b"{\"format\":\"prx-sd-manifest/1\"}";

    // Same key, same bytes: a signatures-manifest signature is not a
    // model-manifest signature, and the reverse holds too.
    let set_sig = c().sign_labeled(&signatures, Label::SignaturesManifest, bytes).unwrap();
    verify_pinned(&pins, &id, Label::SignaturesManifest, bytes, &set_sig).unwrap();
    assert_eq!(
        verify_pinned(&pins, &id, Label::ModelManifest, bytes, &set_sig),
        Err(CryptoError::BadSignature)
    );

    let model_sig = c().sign_labeled(&signatures, Label::ModelManifest, bytes).unwrap();
    assert_eq!(
        verify_pinned(&pins, &id, Label::SignaturesManifest, bytes, &model_sig),
        Err(CryptoError::BadSignature)
    );
}

#[test]
fn key_id_unique_per_key() {
    let mut ids = HashSet::new();
    let mut texts = HashSet::new();
    for _ in 0..64 {
        let public = key().public_key();
        let id = c().key_id(&public).unwrap();
        assert_eq!(c().key_id(&public).unwrap(), id, "key ID is a function of the key");
        let printed_id = id.to_string();
        assert_eq!(printed_id.len(), 64);
        assert!(
            printed_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert!(ids.insert(id));
        assert!(texts.insert(printed_id));
        // The key round-trips through its one encoding.
        assert_eq!(PublicKey::from_bytes(public.as_bytes()).unwrap(), public);
    }
}

/// `SplitMix64`, for reproducible random lengths and splits.
struct Rng(u64);

impl Rng {
    const fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap()).unwrap()
    }
}

#[test]
fn labeled_hash_in_memory_equals_streamed() {
    let mut rng = Rng(0x1abe_1ed0);
    let mut lengths = vec![0usize, 1, 1_048_575, 1_048_576, 1_048_577, 8 * 1_048_576];
    lengths.extend((0..10).map(|_| rng.below(8 * 1_048_576 + 1)));
    for len in lengths {
        let data: Vec<u8> = (0..len).map(|_| u8::try_from(rng.next() & 0xff).unwrap()).collect();
        let mut tree = TreeHasher::new(c());
        let mut rest = data.as_slice();
        while !rest.is_empty() {
            let (head, tail) = rest.split_at(rng.below(rest.len().min(2_500_000)) + 1);
            tree.update(head).unwrap();
            rest = tail;
        }
        let digest = tree.finish().unwrap();
        assert_eq!(digest.length, u64::try_from(len).unwrap());
        for label in [HashLabel::AuditRecord, HashLabel::Index, HashLabel::ModelFingerprint] {
            assert_eq!(
                c().hash_labeled(label, &data).unwrap(),
                c().hash_labeled_digest(label, &digest).unwrap(),
                "{label:?} at length {len}"
            );
        }
    }
}
