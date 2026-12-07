//! Known-answer vectors: RFC 8032, NIST GCM, RFC 5869, FIPS 180-4, and the
//! frozen PRX-SD vectors (key ID, `SignContent`, `ExpandWithLabel`, labelled
//! signature).

use openmls_traits::types::SignatureScheme;
use zeroize::Zeroizing;

use super::{TestRng, hex, hex_array, to_hex};
use crate::keys::{AeadKey, SigningKey};
use crate::{Crypto, Hasher, KdfLabel, Label, PublicKey, crypto, wire};

fn c() -> &'static Crypto {
    crypto().unwrap()
}

const RFC8032_1024_MESSAGE: &str = concat!(
    "08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98fa6e264bf09efe12ee50f8f54e9f77b1",
    "e355f6c50544e23fb1433ddf73be84d879de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d",
    "658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc1a858efcb8550ee3a5e1998bd177e93a",
    "7363c344fe6b199ee5d02e82d522c4feba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e",
    "06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbefefd75499da96bd68a8a97b928a8bbc10",
    "3b6621fcde2beca1231d206be6cd9ec7aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed1",
    "85ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2d17ba70eb6248e594e1a2297acbbb39d",
    "502f1a8c6eb6f1ce22b3de1a1f40cc24554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f270",
    "88d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc2732e69485bbc9c90bfbd62481d9089b",
    "eccf80cfe2df16a2cf65bd92dd597b0707e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128ba",
    "b27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51addd3b75a2b1ae0784504df543af8969b",
    "e3ea7082ff7fc9888c144da2af58429ec96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb7",
    "51fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c42f58c30c04aafdb038dda0847dd988d",
    "cda6f3bfd15c4b4c4525004aa06eeff8ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34df",
    "f7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08d78ff4ef5d63653a65040cf9bfd4aca7",
    "984a74d37145986780fc0b16ac451649de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e4",
    "88acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d5011fd2dcc5600a32ef5b52a1ecc820e308aa342721aac09",
    "43bf6686b64b2579376504ccc493d97e6aed3fb0f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5f",
    "b93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b50d334ba77c225bc307ba537152f3f161",
    "0e4eafe595f6d9d90d11faa933a15ef1369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380d",
    "b2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c0618983f8741c5ef68d3a101e8a3b8ca",
    "c60c905c15fc910840b94c00a0b9d0",
);

/// RFC 8032 section 7.1: (secret key, public key, message, signature).
pub const RFC8032: [(&str, &str, &str, &str); 4] = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
         18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
    (
        "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
        "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
        RFC8032_1024_MESSAGE,
        "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350\
         aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03",
    ),
];

/// A signing key from an RFC 8032 seed and its public key (test only; the
/// public API has no seed import, F-C6).
pub fn rfc_signing_key(index: usize) -> SigningKey {
    let (seed, public, _, _) = *RFC8032.get(index).unwrap();
    SigningKey {
        seed: Zeroizing::new(hex_array(seed)),
        public: PublicKey::from_bytes(&hex_array(public)).unwrap(),
    }
}

#[test]
fn ed25519_rfc8032_vectors() {
    for (seed, public, message, signature) in RFC8032 {
        let seed = hex(seed);
        let public = hex_array::<32>(public);
        let message = hex(message);
        let signature = hex(signature);
        let provider = c().provider();
        let produced = provider.sign(SignatureScheme::ED25519, &message, &seed).unwrap();
        assert_eq!(produced, signature);
        provider
            .verify_signature(SignatureScheme::ED25519, &message, &public, &signature)
            .unwrap();
        let mut wrong = message;
        wrong.push(0);
        assert!(
            provider
                .verify_signature(SignatureScheme::ED25519, &wrong, &public, &signature)
                .is_err()
        );
        assert!(PublicKey::from_bytes(&public).is_ok());
    }
    assert_eq!(hex(RFC8032_1024_MESSAGE).len(), 1023);
}

#[test]
fn labeled_signature_matches_vector() {
    // RFC 8032 test 1 seed, label "signatures-manifest", content "prx-sd";
    // the expected value is the reference implementation's Ed25519 over
    // SignContent (Ed25519 is deterministic).
    let key = rfc_signing_key(0);
    let sig = c().sign_labeled(&key, Label::SignaturesManifest, b"prx-sd").unwrap();
    assert_eq!(
        to_hex(sig.as_bytes()),
        "4ee201642a57ebcfb14dc5651112a369afe8e2afc8867dea7308b9aad11e7a2b\
         ed545e05df1970e3d9bceb96603560b3e957ded6117815651a4158817bb02b08"
    );
    c().verify_labeled(&key.public_key(), Label::SignaturesManifest, b"prx-sd", &sig)
        .unwrap();
}

/// NIST CAVS `gcmEncryptExtIV128.rsp` vectors (key, nonce, plaintext, aad,
/// ciphertext, tag), as carried by the `aes-gcm` crate's test suite.
const GCM_VECTORS: [(&str, &str, &str, &str, &str, &str); 4] = [
    (
        "11754cd72aec309bf52f7687212e8957",
        "3c819d9a9bed087615030b65",
        "",
        "",
        "",
        "250327c674aaf477aef2675748cf6971",
    ),
    (
        "c939cc13397c1d37de6ae0e1cb7c423c",
        "b3d8cc017cbb89b39e0f67e2",
        "c3b3c41f113a31b73d9a5cd432103069",
        "24825602bd12a984e0092d3e448eda5f",
        "93fe7d9e9bfd10348a5606e5cafa7354",
        "0032a1dc85f1c9786925a2e71d8272dd",
    ),
    (
        "599eb65e6b2a2a7fcc40e51c4f6e3257",
        "d407301cfa29af8525981c17",
        "a6c9e0f248f07a3046ece12125666921",
        "10e72efe048648d40139477a2016f8ce",
        "1be9359a543fd7ec3c4bc6f3c9395e89",
        "e2e9c07d4c3c10a6137ca433da42f9a8",
    ),
    (
        "55c8bcb0021090e4b2c785c79cb966b8",
        "5e9f1313282f73d7ffb92837",
        "2d7c1b689189bbfa2be26ad5c1f296dee4c0f61456ffc94cf8e70aad0f09d0608c4115aa6ed5eba93ed5820b3f3426bbf4d64a",
        "f7e14a57e3bb6b99866b90573d7bc355baeb7ac347e43d0b65d97ecc2eb9c772401a8e3c7e9e2871c2b79579d44c139e62c33b42\
         a9e0c87686960009d659d5e3874e168c334b6650c6d36168633757a7c20764232ce94a0de1a5",
        "ba59002df3394c5b80983519dc163eca5c44df80f8c4c4e15d3ff73f13c170c80a59d87a2165a7b450be01031a8e41c505c89f",
        "28418c564731bddf3d504d8ed32e66ee",
    ),
];

#[test]
fn aes128gcm_nist_vectors() {
    for (key, nonce, plaintext, aad, ciphertext, tag) in GCM_VECTORS {
        let key = AeadKey(Zeroizing::new(hex_array(key)));
        let nonce = hex_array::<12>(nonce);
        let plaintext = hex(plaintext);
        let aad = hex(aad);
        let mut expected = hex(ciphertext);
        expected.extend_from_slice(&hex(tag));
        let sealed = c().seal(&key, &nonce, &aad, &plaintext).unwrap();
        assert_eq!(sealed, expected);
        assert_eq!(c().open(&key, &nonce, &aad, &sealed).unwrap(), plaintext);
    }
}

/// RFC 5869 appendix A.1 to A.3 (SHA-256): (IKM, salt, info, L, PRK, OKM).
const HKDF_VECTORS: [(&str, &str, &str, u16, &str, &str); 3] = [
    (
        "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
        "000102030405060708090a0b0c",
        "f0f1f2f3f4f5f6f7f8f9",
        42,
        "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    ),
    (
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
         202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
         404142434445464748494a4b4c4d4e4f",
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f\
         808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f\
         a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
        "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf\
         d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef\
         f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        82,
        "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
        "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c\
         59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71\
         cc30c58179ec3e87c14c01d5c1f3434f1d87",
    ),
    (
        "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
        "",
        "",
        42,
        "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
    ),
];

#[test]
fn hkdf_rfc5869_vectors() {
    for (input_key, salt, info, len, expected_prk, expected_output) in HKDF_VECTORS {
        let extracted = c().extract(&hex(salt), &hex(input_key)).unwrap();
        assert_eq!(to_hex(extracted.0.as_slice()), expected_prk);
        let expanded = c().hkdf_expand(extracted.0.as_slice(), &hex(info), len).unwrap();
        assert_eq!(to_hex(expanded.as_bytes()), expected_output);
    }
}

#[test]
fn expand_with_label_vector() {
    let ikm: Vec<u8> = (0u8..32).collect();
    let context: Vec<u8> = (0x40u8..0x50).chain(0x80u8..0xa0).collect();
    let prk = c().extract(b"PRX-SD 1.0 vault", &ikm).unwrap();
    assert_eq!(
        to_hex(prk.0.as_slice()),
        "3b598be8b967ecb32076046a24e7b0de451a75b62cf1f86f0c9df699e5fe78ae"
    );

    // KDFLabel = uint16(len) || V("PRX-SD 1.0 " + label) || V(context)
    assert_eq!(
        to_hex(&wire::kdf_label(16, KdfLabel::VaultEntryKey.as_str(), &context).unwrap()),
        "00101a5052582d534420312e30207661756c7420656e747279206b6579\
         30404142434445464748494a4b4c4d4e4f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
    );
    let key = c()
        .expand_with_label(&prk, KdfLabel::VaultEntryKey, &context, 16)
        .unwrap();
    assert_eq!(to_hex(key.as_bytes()), "921eb9596c844b765044f56d02145b07");
    assert!(AeadKey::from_secret(&key).is_ok());

    assert_eq!(
        to_hex(&wire::kdf_label(12, KdfLabel::VaultEntryNonce.as_str(), &context).unwrap()),
        "000c1c5052582d534420312e30207661756c7420656e747279206e6f6e6365\
         30404142434445464748494a4b4c4d4e4f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
    );
    let nonce = c()
        .expand_with_label(&prk, KdfLabel::VaultEntryNonce, &context, 12)
        .unwrap();
    assert_eq!(to_hex(nonce.as_bytes()), "8ee00f1601a5880f0cf6f2c5");
    assert!(AeadKey::from_secret(&nonce).is_err());

    assert_eq!(
        c().expand_with_label(&prk, KdfLabel::VaultEntryKey, &context, 8161)
            .unwrap_err(),
        crate::CryptoError::TooLong
    );
}

#[test]
fn key_id_matches_vector() {
    // Frozen once: the key IDs of the RFC 8032 test public keys.
    let expected = [
        "4145dfbd6e1ccc78b733a84350e4ea1033d3c879f1ed0352ff3e4654810e244c",
        "a57083a3e7002b142c73a5b876fa2da0fe1b2ccfa74d557dd804129061187d03",
        "e337d17e343ce2a0e6ff57e7b723baf0db66c2a51203d1ebab8e3972dc040c5e",
        "9526e35d5a9be67e6b771f4dbcc6375a77ce34b0fd9be53b933806e70fabbcce",
    ];
    for ((_, public, _, _), want) in RFC8032.iter().zip(expected) {
        let pk = PublicKey::from_bytes(&hex_array(public)).unwrap();
        let id = c().key_id(&pk).unwrap();
        assert_eq!(id.to_string(), want);
        assert_eq!(to_hex(id.as_bytes()), want);
    }
}

#[test]
fn sign_content_encoding_matches_vector() {
    // V() boundaries: 63 and 64 bytes (1 to 2 byte prefix), 16383 and 16384
    // bytes (2 to 4 byte prefix). Content is 0xa5 repeated.
    let cases = [
        (
            63usize,
            "1e5052582d534420312e30207369676e6174757265732d6d616e69666573743fa5a5a5a5a5a5a5a5",
            "d204cac0e35192b9b41695b910010b7770ab652a49d9ce8c14b8cd2c3bb75218",
        ),
        (
            64,
            "1e5052582d534420312e30207369676e6174757265732d6d616e69666573744040a5a5a5a5a5a5a5",
            "39d0cc7d0664901efced00e7583f8e311130a3dfdfc3cc261472c6aa6ba7192a",
        ),
        (
            16_383,
            "1e5052582d534420312e30207369676e6174757265732d6d616e69666573747fffa5a5a5a5a5a5a5",
            "0a43800e2b43178e605352441071a89dcf818a8ee3e83276baeee66f7095485a",
        ),
        (
            16_384,
            "1e5052582d534420312e30207369676e6174757265732d6d616e696665737480004000a5a5a5a5a5",
            "24480e7bbf6a1681959f8ae4da12c7ae2ceb28c3d6df3fb2aa69bb4f0ae2bf08",
        ),
    ];
    for (len, head, digest) in cases {
        let content = vec![0xa5u8; len];
        let encoded = wire::sign_content(Label::SignaturesManifest, &content).unwrap();
        assert_eq!(
            to_hex(encoded.get(..40).unwrap()),
            head,
            "head of SignContent for {len} bytes"
        );
        assert_eq!(
            to_hex(&c().hash(&encoded).unwrap()),
            digest,
            "SignContent digest for {len} bytes"
        );
    }
    // The label vector alone: "PRX-SD 1.0 model-manifest" is 25 bytes.
    let encoded = wire::sign_content(Label::ModelManifest, b"").unwrap();
    assert_eq!(encoded.first(), Some(&0x19));
    assert_eq!(encoded.get(1..26), Some(&b"PRX-SD 1.0 model-manifest"[..]));
    assert_eq!(encoded.get(26..), Some(&[0u8][..]));
}

/// FIPS 180-4 example vectors for SHA-256.
const FIPS_VECTORS: [(&[u8], &str); 3] = [
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (
        b"abc",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    ),
    (
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    ),
];

#[test]
fn streaming_hash_equals_provider_hash() {
    for (message, digest) in FIPS_VECTORS {
        let mut hasher = Hasher::new();
        hasher.update(message);
        assert_eq!(to_hex(&hasher.finish().unwrap()), digest);
        assert_eq!(to_hex(&c().hash(message).unwrap()), digest);
    }
    // One million 'a' in uneven pieces.
    let million = vec![b'a'; 1_000_000];
    let mut hasher = Hasher::new();
    for piece in million.chunks(999) {
        hasher.update(piece);
    }
    let expected = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";
    assert_eq!(to_hex(&hasher.finish().unwrap()), expected);
    assert_eq!(to_hex(&c().hash(&million).unwrap()), expected);

    // Random buffers of 0 to 1 MiB, fed in random splits.
    let mut rng = TestRng::new(0x5eed_0001);
    for round in 0..24 {
        let len = if round == 0 { 0 } else { rng.below(1_048_577) };
        let data = rng.bytes(len);
        let mut hasher = Hasher::default();
        let mut rest = data.as_slice();
        while !rest.is_empty() {
            let (head, tail) = rest.split_at(rng.below(rest.len()) + 1);
            hasher.update(head);
            rest = tail;
        }
        assert_eq!(hasher.finish().unwrap(), c().hash(&data).unwrap(), "length {len}");
    }
}

#[test]
fn hasher_refuses_2_pow_61_bytes() {
    let limit = 1u64 << 61;
    let mut at_limit = Hasher::new();
    at_limit.set_fed_for_test(limit - 1);
    at_limit.update(b"x");
    assert_eq!(at_limit.finish(), Err(crate::CryptoError::TooLong));

    let mut below = Hasher::new();
    below.set_fed_for_test(limit - 2);
    below.update(b"x");
    assert!(below.finish().is_ok());

    let mut past = Hasher::new();
    past.set_fed_for_test(limit);
    past.update(b"");
    assert_eq!(past.finish(), Err(crate::CryptoError::TooLong));
}

/// The order L of the edwards25519 base point, little-endian.
const ED25519_L: &str = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010";

/// The eight small-order encodings (the canonical 8-torsion points).
const SMALL_ORDER_POINTS: [&str; 8] = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
];

/// Little-endian addition of two 256-bit values (no overflow expected).
fn add_le(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry = 0u16;
    for ((dst, x), y) in out.iter_mut().zip(a).zip(b) {
        let sum = u16::from(*x) + u16::from(*y) + carry;
        *dst = u8::try_from(sum & 0xff).unwrap();
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    out
}

/// `R || S` as one 64-byte signature.
fn join(r: &[u8; 32], s: &[u8; 32]) -> [u8; 64] {
    let mut out = [0u8; 64];
    for (dst, src) in out.iter_mut().zip(r.iter().chain(s.iter())) {
        *dst = *src;
    }
    out
}

/// Variants of a valid signature that a strict (RFC 8032 section 5.1.7 with
/// canonical `S`, `verify_strict`) verifier must refuse (audit F1-1). The same
/// vectors serve `libcrux_verify_matches_rust_crypto_on_edge_vectors` later.
pub fn strict_edge_signatures(sig: &[u8; 64]) -> Vec<(String, [u8; 64])> {
    let r = <[u8; 32]>::try_from(sig.get(..32).unwrap()).unwrap();
    let s = <[u8; 32]>::try_from(sig.get(32..).unwrap()).unwrap();
    let order = hex_array::<32>(ED25519_L);
    let mut out = vec![
        // Malleated: S + L is the same scalar modulo L.
        ("S + L".to_owned(), join(&r, &add_le(&s, &order))),
        // S = L: the smallest non-canonical scalar.
        ("S = L".to_owned(), join(&r, &order)),
    ];
    let mut top_bit = s;
    *top_bit.last_mut().unwrap() |= 0x80;
    out.push(("S with the top bit set".to_owned(), join(&r, &top_bit)));
    let mut high_bits = s;
    *high_bits.last_mut().unwrap() |= 0xe0;
    out.push(("S with the top three bits set".to_owned(), join(&r, &high_bits)));
    // Non-canonical R: y + p for every y that has a 255-bit alias (0 to 18),
    // with either sign bit.
    for v in 0u8..19 {
        for sign in [0x7fu8, 0xff] {
            let mut alias = [0xffu8; 32];
            *alias.first_mut().unwrap() = 0xed + v;
            *alias.last_mut().unwrap() = sign;
            out.push((format!("R = alias of y = {v}, top byte {sign:02x}"), join(&alias, &s)));
        }
    }
    // Small-order R.
    for point in SMALL_ORDER_POINTS {
        out.push((format!("R small order {point}"), join(&hex_array(point), &s)));
    }
    out
}

#[test]
fn ed25519_verify_strict_edge_vectors() {
    let key = rfc_signing_key(0);
    let public = key.public_key();
    let content = b"prx-sd";
    let sig = c().sign_labeled(&key, Label::SignaturesManifest, content).unwrap();
    c().verify_labeled(&public, Label::SignaturesManifest, content, &sig)
        .unwrap();
    let signed = wire::sign_content(Label::SignaturesManifest, content).unwrap();

    let edges = strict_edge_signatures(sig.as_bytes());
    assert_eq!(edges.len(), 4 + 38 + 8);
    for (name, bytes) in edges {
        assert_ne!(&bytes, sig.as_bytes(), "{name}");
        let candidate = crate::Signature::from_slice(&bytes).unwrap();
        assert_eq!(
            c().verify_labeled(&public, Label::SignaturesManifest, content, &candidate),
            Err(crate::CryptoError::BadSignature),
            "{name}"
        );
        assert!(
            c().provider()
                .verify_signature(SignatureScheme::ED25519, &signed, public.as_bytes(), &bytes)
                .is_err(),
            "{name}"
        );
    }

    // The same holds for a raw RFC 8032 vector: S + L over the test 2 message.
    let (_, raw_public, raw_message, raw_sig) = RFC8032[1];
    let raw_sig = hex_array::<64>(raw_sig);
    let (raw_public, raw_message) = (hex(raw_public), hex(raw_message));
    let provider = c().provider();
    provider
        .verify_signature(SignatureScheme::ED25519, &raw_message, &raw_public, &raw_sig)
        .unwrap();
    for (name, bytes) in strict_edge_signatures(&raw_sig) {
        assert!(
            provider
                .verify_signature(SignatureScheme::ED25519, &raw_message, &raw_public, &bytes)
                .is_err(),
            "RFC 8032 test 2: {name}"
        );
    }
}
