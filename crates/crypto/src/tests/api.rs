//! Behaviour of the API: suite pinning, key rules, refusals, AEAD and HPKE,
//! error hygiene, seed handling.

use openmls_traits::types::{AeadType, HashType, HpkeAeadType, HpkeKdfType, HpkeKemType, SignatureScheme};
use zeroize::Zeroizing;

use super::kat::{RFC8032, rfc_signing_key};
use super::{hex_array, to_hex};
use crate::keys::{AeadKey, HpkePrivateKey};
use crate::provider::signing_key_from_generated;
use crate::recording::{Call, Recording};
use crate::{
    Crypto, CryptoError, HashLabel, HpkeInfo, KdfLabel, LABEL_PREFIX, Label, PublicKey, Role, SUITE, SUITE_ID,
    Signature, TreeHasher, crypto,
};

fn c() -> &'static Crypto {
    crypto().unwrap()
}

const RFC1_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const RFC1_PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

const ALL_LABELS: [Label; 5] = [
    Label::SignaturesManifest,
    Label::ReleasesChecksums,
    Label::PluginsManifest,
    Label::ModelManifest,
    Label::TrustData,
];
const ALL_HASH_LABELS: [HashLabel; 3] = [HashLabel::AuditRecord, HashLabel::Index, HashLabel::ModelFingerprint];

/// A 16-byte AEAD key derived through the API, as C2 derives entry keys.
fn derived_aead_key(crypto: &Crypto, ikm: &[u8]) -> AeadKey {
    let prk = crypto.extract(b"PRX-SD 1.0 vault", ikm).unwrap();
    let secret = crypto
        .expand_with_label(&prk, KdfLabel::VaultEntryKey, &[7u8; 48], 16)
        .unwrap();
    AeadKey::from_secret(&secret).unwrap()
}

/// An HPKE key pair of the suite configuration, derived through the provider.
fn hpke_key_pair(crypto: &Crypto, ikm: &[u8]) -> (HpkePrivateKey, [u8; 32]) {
    let pair = crypto.provider().derive_hpke_keypair(SUITE.hpke_config(), ikm).unwrap();
    let public = <[u8; 32]>::try_from(pair.public.as_slice()).unwrap();
    (HpkePrivateKey(Zeroizing::new(pair.private.to_vec())), public)
}

#[test]
fn provider_supports_product_suite() {
    let crypto = c();
    crypto.provider().supports(SUITE).unwrap();
    assert_eq!(u16::from(SUITE), SUITE_ID);
    assert_eq!(SUITE_ID, 0x0001);
    assert_eq!(LABEL_PREFIX, "PRX-SD 1.0 ");
    // The process-wide instance is created once.
    assert!(std::ptr::eq(crypto, c()));
    // A provider that refuses the suite fails closed.
    assert_eq!(
        Crypto::with_recording(Recording::refusing_suite()).err(),
        Some(CryptoError::SuiteUnsupported)
    );
    let recording = Crypto::with_recording(Recording::new()).unwrap();
    assert_eq!(recording.recording().unwrap().calls(), vec![Call::Supports(SUITE)]);
}

#[test]
fn label_strings_and_roles_are_fixed() {
    let expected = [
        ("signatures-manifest", Role::Signatures),
        ("releases-checksums", Role::Releases),
        ("plugins-manifest", Role::Plugins),
        ("model-manifest", Role::Signatures),
        ("trust-data", Role::Trust),
    ];
    for (label, (text, role)) in ALL_LABELS.iter().zip(expected) {
        assert_eq!(label.as_str(), text);
        assert_eq!(label.role(), role);
        assert!(LABEL_PREFIX.len() + label.as_str().len() <= 64);
    }
    let hash_texts = ["audit record", "index", "model fingerprint"];
    for (label, text) in ALL_HASH_LABELS.iter().zip(hash_texts) {
        assert_eq!(label.as_str(), text);
        assert!(LABEL_PREFIX.len() + label.as_str().len() <= 64);
    }
    assert_eq!(KdfLabel::VaultEntryKey.as_str(), "vault entry key");
    assert_eq!(KdfLabel::VaultEntryNonce.as_str(), "vault entry nonce");
    assert_eq!(HpkeInfo::CommunityReport.as_str(), "community report");
}

#[test]
fn small_order_public_key_refused() {
    let small_order = [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    ];
    for encoding in small_order {
        assert_eq!(
            PublicKey::from_bytes(&hex_array(encoding)),
            Err(CryptoError::BadPublicKey),
            "{encoding}"
        );
    }
    // Ordinary keys pass.
    for (_, public, _, _) in RFC8032 {
        assert!(PublicKey::from_bytes(&hex_array(public)).is_ok());
    }
}

#[test]
fn non_canonical_public_key_refused() {
    let refused = [
        // y = p
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        // y = 2^255 - 1
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        // negative zero: y = 1 with the sign bit set
        "0100000000000000000000000000000000000000000000000000000000000080",
        // negative zero: y = p - 1 with the sign bit set
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ];
    for encoding in refused {
        assert_eq!(
            PublicKey::from_bytes(&hex_array(encoding)),
            Err(CryptoError::BadPublicKey),
            "{encoding}"
        );
    }
    // Every alias y + p of a small y (0 to 18), with either sign, is refused, so
    // no point has a second encoding and with it a second key ID.
    for v in 0u8..19 {
        for sign in [0x7fu8, 0xff] {
            let mut alias = [0xffu8; 32];
            alias[0] = 0xed + v;
            alias[31] = sign;
            assert_eq!(
                PublicKey::from_bytes(&alias),
                Err(CryptoError::BadPublicKey),
                "alias of {v}"
            );
        }
    }
}

#[test]
fn signature_wrong_length_refused() {
    for len in [0usize, 1, 63, 65, 128] {
        assert_eq!(
            Signature::from_slice(&vec![0u8; len]),
            Err(CryptoError::BadSignature),
            "length {len}"
        );
    }
    assert!(Signature::from_slice(&[0u8; 64]).is_ok());
}

#[test]
fn sign_content_over_64_mib_is_too_long() {
    let key = rfc_signing_key(0);
    let limit = 64 * 1024 * 1024;
    let over = vec![0u8; limit + 1];
    let sig = c().sign_labeled(&key, Label::SignaturesManifest, b"short").unwrap();
    assert_eq!(
        c().sign_labeled(&key, Label::SignaturesManifest, &over).unwrap_err(),
        CryptoError::TooLong
    );
    assert_eq!(
        c().verify_labeled(&key.public_key(), Label::SignaturesManifest, &over, &sig)
            .unwrap_err(),
        CryptoError::TooLong
    );
    // Exactly 64 MiB is encodable and signable.
    let at_limit = vec![0u8; limit];
    let sig = c().sign_labeled(&key, Label::SignaturesManifest, &at_limit).unwrap();
    c().verify_labeled(&key.public_key(), Label::SignaturesManifest, &at_limit, &sig)
        .unwrap();
}

#[test]
fn seal_open_roundtrip_with_aad() {
    let key = derived_aead_key(c(), &[1u8; 32]);
    let nonce: [u8; 12] = c().random().unwrap();
    for len in [0usize, 1, 15, 16, 17, 4096, 1_048_576] {
        let plaintext: Vec<u8> = (0..len).map(|i| u8::try_from(i % 256).unwrap()).collect();
        let aad = b"bound metadata";
        let sealed = c().seal(&key, &nonce, aad, &plaintext).unwrap();
        assert_eq!(sealed.len(), len + 16);
        assert_eq!(c().open(&key, &nonce, aad, &sealed).unwrap(), plaintext);
    }
}

#[test]
fn aad_mismatch_refused() {
    let key = derived_aead_key(c(), &[2u8; 32]);
    let other_key = derived_aead_key(c(), &[3u8; 32]);
    let nonce = [9u8; 12];
    let sealed = c().seal(&key, &nonce, b"aad one", b"plaintext").unwrap();
    assert_eq!(
        c().open(&key, &nonce, b"aad two", &sealed).unwrap_err(),
        CryptoError::Decrypt
    );
    assert_eq!(c().open(&key, &nonce, b"", &sealed).unwrap_err(), CryptoError::Decrypt);
    assert_eq!(
        c().open(&key, &[8u8; 12], b"aad one", &sealed).unwrap_err(),
        CryptoError::Decrypt
    );
    assert_eq!(
        c().open(&other_key, &nonce, b"aad one", &sealed).unwrap_err(),
        CryptoError::Decrypt
    );
    let mut flipped = sealed.clone();
    if let Some(byte) = flipped.first_mut() {
        *byte ^= 1;
    }
    assert_eq!(
        c().open(&key, &nonce, b"aad one", &flipped).unwrap_err(),
        CryptoError::Decrypt
    );
    let truncated = sealed.get(..sealed.len() - 1).unwrap();
    assert_eq!(
        c().open(&key, &nonce, b"aad one", truncated).unwrap_err(),
        CryptoError::Decrypt
    );
    assert_eq!(
        c().open(&key, &nonce, b"aad one", &[]).unwrap_err(),
        CryptoError::Decrypt
    );
    assert_eq!(c().open(&key, &nonce, b"aad one", &sealed).unwrap(), b"plaintext");
}

#[test]
fn hpke_roundtrip_suite_config() {
    let crypto = Crypto::with_recording(Recording::new()).unwrap();
    let (private, public) = hpke_key_pair(&crypto, &[0x42u8; 32]);
    let sealed = crypto
        .hpke_seal(
            &public,
            HpkeInfo::CommunityReport,
            b"report aad",
            b"community report body",
        )
        .unwrap();
    assert_eq!(sealed.ciphertext.len(), b"community report body".len() + 16);
    let opened = crypto
        .hpke_open(&private, HpkeInfo::CommunityReport, b"report aad", &sealed)
        .unwrap();
    assert_eq!(opened, b"community report body");

    assert_eq!(
        crypto
            .hpke_open(&private, HpkeInfo::CommunityReport, b"other aad", &sealed)
            .unwrap_err(),
        CryptoError::Decrypt
    );
    let mut tampered = sealed.clone();
    tampered.enc[0] ^= 1;
    assert_eq!(
        crypto
            .hpke_open(&private, HpkeInfo::CommunityReport, b"report aad", &tampered)
            .unwrap_err(),
        CryptoError::Decrypt
    );
    let (other_private, _) = hpke_key_pair(&crypto, &[0x43u8; 32]);
    assert_eq!(
        crypto
            .hpke_open(&other_private, HpkeInfo::CommunityReport, b"report aad", &sealed)
            .unwrap_err(),
        CryptoError::Decrypt
    );

    let suite = (
        HpkeKemType::DhKem25519,
        HpkeKdfType::HkdfSha256,
        HpkeAeadType::AesGcm128,
    );
    let calls = crypto.recording().unwrap().calls();
    assert!(calls.contains(&Call::HpkeSeal(suite.0, suite.1, suite.2)));
    assert!(calls.contains(&Call::HpkeOpen(suite.0, suite.1, suite.2)));
}

/// Whether a recorded call names only the algorithms of suite 0x0001.
fn is_suite_call(call: &Call) -> bool {
    let hpke = |kem: HpkeKemType, kdf: HpkeKdfType, aead: HpkeAeadType| {
        kem == HpkeKemType::DhKem25519 && kdf == HpkeKdfType::HkdfSha256 && aead == HpkeAeadType::AesGcm128
    };
    match *call {
        Call::Supports(suite) => suite == SUITE,
        Call::HkdfExtract(hash) | Call::HkdfExpand(hash) | Call::Hash(hash) => hash == HashType::Sha2_256,
        Call::AeadEncrypt(aead) | Call::AeadDecrypt(aead) => aead == AeadType::Aes128Gcm,
        Call::SignatureKeyGen(scheme) | Call::VerifySignature(scheme) | Call::Sign(scheme) => {
            scheme == SignatureScheme::ED25519
        }
        Call::HpkeSeal(kem, kdf, aead)
        | Call::HpkeOpen(kem, kdf, aead)
        | Call::HpkeSenderExport(kem, kdf, aead)
        | Call::HpkeReceiverExport(kem, kdf, aead)
        | Call::DeriveHpkeKeypair(kem, kdf, aead) => hpke(kem, kdf, aead),
        Call::RandomArray(_) => true,
        // Never used by the crate.
        Call::SupportedCiphersuites | Call::Hmac(_) | Call::RandomVec(_) => false,
    }
}

#[test]
fn only_suite_algorithms_reach_the_provider() {
    let crypto = Crypto::with_recording(Recording::new()).unwrap();

    // Every public operation once, including the failure paths.
    let key = crypto.generate_signing_key().unwrap();
    let public = key.public_key();
    crypto.key_id(&public).unwrap();
    for label in ALL_LABELS {
        let sig = crypto.sign_labeled(&key, label, b"content").unwrap();
        crypto.verify_labeled(&public, label, b"content", &sig).unwrap();
        assert!(crypto.verify_labeled(&public, label, b"other", &sig).is_err());
    }
    crypto.hash(b"abc").unwrap();
    for label in ALL_HASH_LABELS {
        crypto.hash_labeled(label, &[5u8; 100]).unwrap();
    }
    let mut tree = TreeHasher::new(&crypto);
    tree.update(&vec![6u8; 2 * 1_048_576 + 1]).unwrap();
    let digest = tree.finish().unwrap();
    crypto.hash_labeled_digest(HashLabel::Index, &digest).unwrap();
    let aead_key = derived_aead_key(&crypto, &[4u8; 32]);
    let sealed = crypto.seal(&aead_key, &[0u8; 12], b"aad", b"pt").unwrap();
    crypto.open(&aead_key, &[0u8; 12], b"aad", &sealed).unwrap();
    assert!(crypto.open(&aead_key, &[0u8; 12], b"bad", &sealed).is_err());
    let (private, hpke_public) = hpke_key_pair(&crypto, &[0x11u8; 32]);
    let hpke_sealed = crypto
        .hpke_seal(&hpke_public, HpkeInfo::CommunityReport, b"", b"pt")
        .unwrap();
    crypto
        .hpke_open(&private, HpkeInfo::CommunityReport, b"", &hpke_sealed)
        .unwrap();
    crypto.random::<32>().unwrap();

    let calls = crypto.recording().unwrap().calls();
    for recorded in &calls {
        assert!(
            is_suite_call(recorded),
            "a non-suite algorithm reached the provider: {recorded:?}"
        );
    }
    // The test exercised every kind of call the crate makes.
    let kinds: [fn(&Call) -> bool; 12] = [
        |c: &Call| matches!(c, Call::Supports(_)),
        |c: &Call| matches!(c, Call::Hash(_)),
        |c: &Call| matches!(c, Call::HkdfExtract(_)),
        |c: &Call| matches!(c, Call::HkdfExpand(_)),
        |c: &Call| matches!(c, Call::AeadEncrypt(_)),
        |c: &Call| matches!(c, Call::AeadDecrypt(_)),
        |c: &Call| matches!(c, Call::SignatureKeyGen(_)),
        |c: &Call| matches!(c, Call::Sign(_)),
        |c: &Call| matches!(c, Call::VerifySignature(_)),
        |c: &Call| matches!(c, Call::HpkeSeal(..)),
        |c: &Call| matches!(c, Call::HpkeOpen(..)),
        |c: &Call| matches!(c, Call::RandomArray(32)),
    ];
    for (index, exercised) in kinds.iter().enumerate() {
        assert!(calls.iter().any(exercised), "call kind {index} was not exercised");
    }
}

#[test]
fn generated_seed_vec_is_zeroised() {
    let seed = hex_array::<32>(RFC1_SEED);
    let public = hex_array::<32>(RFC1_PUBLIC);
    let crypto = Crypto::with_recording(Recording::with_fixed_key(seed, public)).unwrap();

    // The provider's Vec is zeroised in place once the seed is copied.
    let (mut provider_seed, provider_public) = crypto.provider().signature_key_gen(SignatureScheme::ED25519).unwrap();
    assert_eq!(provider_seed, seed);
    let key = signing_key_from_generated(&mut provider_seed, &provider_public).unwrap();
    assert_eq!(provider_seed.len(), 32);
    assert!(provider_seed.iter().all(|b| *b == 0), "provider seed Vec not zeroised");
    assert_eq!(*key.seed, seed);
    assert_eq!(key.public_key().as_bytes(), &public);

    // Malformed provider output is refused, and the Vec is still zeroised.
    let mut short = vec![0x55u8; 31];
    assert_eq!(
        signing_key_from_generated(&mut short, &public).unwrap_err(),
        CryptoError::Provider
    );
    assert!(short.iter().all(|b| *b == 0));

    // The public path takes the same route.
    let generated = crypto.generate_signing_key().unwrap();
    assert_eq!(*generated.seed, seed);
    let sig = crypto
        .sign_labeled(&generated, Label::ReleasesChecksums, b"sums")
        .unwrap();
    crypto
        .verify_labeled(&generated.public_key(), Label::ReleasesChecksums, b"sums", &sig)
        .unwrap();
}

#[test]
fn errors_carry_no_key_material() {
    let all = [
        (
            CryptoError::SuiteUnsupported,
            "SuiteUnsupported",
            "the product ciphersuite 0x0001 is not supported by the crypto provider",
        ),
        (
            CryptoError::BadSignature,
            "BadSignature",
            "signature verification failed",
        ),
        (CryptoError::BadPublicKey, "BadPublicKey", "public key refused"),
        (CryptoError::Decrypt, "Decrypt", "decryption failed"),
        (CryptoError::TooLong, "TooLong", "input too long"),
        (CryptoError::Random, "Random", "randomness unavailable"),
        (CryptoError::Provider, "Provider", "crypto provider error"),
    ];
    for (err, debug, display) in all {
        assert_eq!(format!("{err:?}"), debug);
        assert_eq!(err.to_string(), display);
    }

    // Secret types print no bytes.
    let key = rfc_signing_key(0);
    let printed = format!("{key:?}");
    assert!(printed.starts_with("SigningKey { public: PublicKey(["), "{printed}");
    assert!(!printed.contains(RFC1_SEED.get(..8).unwrap()), "{printed}");
    assert!(!printed.contains("157, 97, 177, 157"), "{printed}");
    let ikm = [0xabu8; 32];
    let prk = c().extract(b"salt", &ikm).unwrap();
    let secret = c()
        .expand_with_label(&prk, KdfLabel::VaultEntryKey, b"ctx", 16)
        .unwrap();
    let aead = AeadKey::from_secret(&secret).unwrap();
    let (hpke_private, _) = hpke_key_pair(c(), &ikm);
    assert_eq!(format!("{prk:?}"), "Prk { .. }");
    assert_eq!(format!("{secret:?}"), "SecretBytes { len: 16, .. }");
    assert_eq!(format!("{aead:?}"), "AeadKey { .. }");
    assert_eq!(format!("{hpke_private:?}"), "HpkePrivateKey { .. }");

    // Errors from operations under known keys carry nothing of them.
    let sealed = c().seal(&aead, &[0u8; 12], b"", b"x").unwrap();
    let err = c().open(&aead, &[1u8; 12], b"", &sealed).unwrap_err();
    for text in [format!("{err:?}"), err.to_string()] {
        assert!(!text.contains(&to_hex(aead.0.get(..4).unwrap())));
    }
}

#[test]
fn rng_refused_in_forked_child() {
    // The process-wide instance belongs to this process.
    c().random::<8>().unwrap();

    let mut crypto = Crypto::with_recording(Recording::new()).unwrap();
    crypto.random::<16>().unwrap();
    crypto.generate_signing_key().unwrap();
    let before = crypto.recording().unwrap().calls();

    // As seen from a child forked without exec: the creating pid differs.
    crypto.set_creator_pid_for_test(std::process::id().wrapping_add(1));
    assert_eq!(crypto.random::<32>(), Err(CryptoError::Random));
    assert_eq!(crypto.random::<16>(), Err(CryptoError::Random));
    assert_eq!(crypto.generate_signing_key().unwrap_err(), CryptoError::Random);
    // Refused before the provider's RNG is touched: nothing reached it.
    assert_eq!(crypto.recording().unwrap().calls(), before);
    // Operations that draw nothing from the provider's RNG still work.
    crypto.hash(b"abc").unwrap();

    // In the creating process the RNG is available again.
    crypto.set_creator_pid_for_test(std::process::id());
    let first: [u8; 32] = crypto.random().unwrap();
    let second: [u8; 32] = crypto.random().unwrap();
    assert_ne!(first, second);
}
