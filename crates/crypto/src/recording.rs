//! A recording test provider: forwards every call to `RustCrypto` and records
//! the algorithm each call names, so tests can show which algorithms reach the
//! provider. Test builds only.

use openmls_rust_crypto::{RandError, RustCrypto};
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::random::OpenMlsRand;
use openmls_traits::types::{
    AeadType, Ciphersuite, CryptoError, ExporterSecret, HashType, HpkeAeadType, HpkeCiphertext, HpkeConfig,
    HpkeKdfType, HpkeKemType, HpkeKeyPair, KemOutput, SignatureScheme,
};
use parking_lot::Mutex;
use tls_codec::SecretVLBytes;

/// One provider call and the algorithm it named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Call {
    Supports(Ciphersuite),
    SupportedCiphersuites,
    HkdfExtract(HashType),
    Hmac(HashType),
    HkdfExpand(HashType),
    Hash(HashType),
    AeadEncrypt(AeadType),
    AeadDecrypt(AeadType),
    SignatureKeyGen(SignatureScheme),
    VerifySignature(SignatureScheme),
    Sign(SignatureScheme),
    HpkeSeal(HpkeKemType, HpkeKdfType, HpkeAeadType),
    HpkeOpen(HpkeKemType, HpkeKdfType, HpkeAeadType),
    HpkeSenderExport(HpkeKemType, HpkeKdfType, HpkeAeadType),
    HpkeReceiverExport(HpkeKemType, HpkeKdfType, HpkeAeadType),
    DeriveHpkeKeypair(HpkeKemType, HpkeKdfType, HpkeAeadType),
    RandomArray(usize),
    RandomVec(usize),
}

/// The recording provider.
pub struct Recording {
    inner: RustCrypto,
    calls: Mutex<Vec<Call>>,
    supports_suite: bool,
    fixed_key: Option<([u8; 32], [u8; 32])>,
}

impl Recording {
    /// A recording provider that supports the product suite.
    pub fn new() -> Self {
        Self {
            inner: RustCrypto::default(),
            calls: Mutex::new(Vec::new()),
            supports_suite: true,
            fixed_key: None,
        }
    }

    /// A recording provider whose `supports` refuses every suite.
    pub fn refusing_suite() -> Self {
        Self {
            supports_suite: false,
            ..Self::new()
        }
    }

    /// A recording provider whose Ed25519 key generation returns this seed and
    /// public key.
    pub fn with_fixed_key(seed: [u8; 32], public: [u8; 32]) -> Self {
        Self {
            fixed_key: Some((seed, public)),
            ..Self::new()
        }
    }

    /// The calls recorded so far.
    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().clone()
    }

    fn record(&self, call: Call) {
        self.calls.lock().push(call);
    }
}

const fn hpke_parts(config: &HpkeConfig) -> (HpkeKemType, HpkeKdfType, HpkeAeadType) {
    (config.0, config.1, config.2)
}

impl OpenMlsCrypto for Recording {
    fn supports(&self, ciphersuite: Ciphersuite) -> Result<(), CryptoError> {
        self.record(Call::Supports(ciphersuite));
        if self.supports_suite {
            self.inner.supports(ciphersuite)
        } else {
            Err(CryptoError::UnsupportedCiphersuite)
        }
    }

    fn supported_ciphersuites(&self) -> Vec<Ciphersuite> {
        self.record(Call::SupportedCiphersuites);
        self.inner.supported_ciphersuites()
    }

    fn hkdf_extract(&self, hash_type: HashType, salt: &[u8], ikm: &[u8]) -> Result<SecretVLBytes, CryptoError> {
        self.record(Call::HkdfExtract(hash_type));
        self.inner.hkdf_extract(hash_type, salt, ikm)
    }

    fn hmac(&self, hash_type: HashType, key: &[u8], message: &[u8]) -> Result<SecretVLBytes, CryptoError> {
        self.record(Call::Hmac(hash_type));
        self.inner.hmac(hash_type, key, message)
    }

    fn hkdf_expand(
        &self,
        hash_type: HashType,
        prk: &[u8],
        info: &[u8],
        okm_len: usize,
    ) -> Result<SecretVLBytes, CryptoError> {
        self.record(Call::HkdfExpand(hash_type));
        self.inner.hkdf_expand(hash_type, prk, info, okm_len)
    }

    fn hash(&self, hash_type: HashType, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.record(Call::Hash(hash_type));
        self.inner.hash(hash_type, data)
    }

    fn aead_encrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        data: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.record(Call::AeadEncrypt(alg));
        self.inner.aead_encrypt(alg, key, data, nonce, aad)
    }

    fn aead_decrypt(
        &self,
        alg: AeadType,
        key: &[u8],
        ct_tag: &[u8],
        nonce: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.record(Call::AeadDecrypt(alg));
        self.inner.aead_decrypt(alg, key, ct_tag, nonce, aad)
    }

    fn signature_key_gen(&self, alg: SignatureScheme) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
        self.record(Call::SignatureKeyGen(alg));
        if alg == SignatureScheme::ED25519
            && let Some((seed, public)) = self.fixed_key
        {
            return Ok((seed.to_vec(), public.to_vec()));
        }
        self.inner.signature_key_gen(alg)
    }

    fn verify_signature(
        &self,
        alg: SignatureScheme,
        data: &[u8],
        pk: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        self.record(Call::VerifySignature(alg));
        self.inner.verify_signature(alg, data, pk, signature)
    }

    fn sign(&self, alg: SignatureScheme, data: &[u8], key: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.record(Call::Sign(alg));
        self.inner.sign(alg, data, key)
    }

    fn hpke_seal(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        aad: &[u8],
        ptxt: &[u8],
    ) -> Result<HpkeCiphertext, CryptoError> {
        let (kem, kdf, aead_id) = hpke_parts(&config);
        self.record(Call::HpkeSeal(kem, kdf, aead_id));
        self.inner.hpke_seal(config, pk_r, info, aad, ptxt)
    }

    fn hpke_open(
        &self,
        config: HpkeConfig,
        input: &HpkeCiphertext,
        sk_r: &[u8],
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let (kem, kdf, aead_id) = hpke_parts(&config);
        self.record(Call::HpkeOpen(kem, kdf, aead_id));
        self.inner.hpke_open(config, input, sk_r, info, aad)
    }

    fn hpke_setup_sender_and_export(
        &self,
        config: HpkeConfig,
        pk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<(KemOutput, ExporterSecret), CryptoError> {
        let (kem, kdf, aead) = hpke_parts(&config);
        self.record(Call::HpkeSenderExport(kem, kdf, aead));
        self.inner
            .hpke_setup_sender_and_export(config, pk_r, info, exporter_context, exporter_length)
    }

    fn hpke_setup_receiver_and_export(
        &self,
        config: HpkeConfig,
        enc: &[u8],
        sk_r: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        exporter_length: usize,
    ) -> Result<ExporterSecret, CryptoError> {
        let (kem, kdf, aead) = hpke_parts(&config);
        self.record(Call::HpkeReceiverExport(kem, kdf, aead));
        self.inner
            .hpke_setup_receiver_and_export(config, enc, sk_r, info, exporter_context, exporter_length)
    }

    fn derive_hpke_keypair(&self, config: HpkeConfig, ikm: &[u8]) -> Result<HpkeKeyPair, CryptoError> {
        let (kem, kdf, aead) = hpke_parts(&config);
        self.record(Call::DeriveHpkeKeypair(kem, kdf, aead));
        self.inner.derive_hpke_keypair(config, ikm)
    }
}

impl OpenMlsRand for Recording {
    type Error = RandError;

    fn random_array<const N: usize>(&self) -> Result<[u8; N], Self::Error> {
        self.record(Call::RandomArray(N));
        self.inner.random_array::<N>()
    }

    fn random_vec(&self, len: usize) -> Result<Vec<u8>, Self::Error> {
        self.record(Call::RandomVec(len));
        self.inner.random_vec(len)
    }
}
