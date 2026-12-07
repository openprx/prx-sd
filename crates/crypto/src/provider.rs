//! The process-wide provider and every operation of the product suite.

use std::sync::OnceLock;

use openmls_rust_crypto::{RandError, RustCrypto};
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::random::OpenMlsRand;
use openmls_traits::types::{AeadType, HashType, HpkeCiphertext, HpkeConfig, SignatureScheme};
use zeroize::Zeroizing;

use crate::SUITE;
use crate::error::CryptoError;
#[cfg(feature = "signing")]
use crate::keys::SigningKey;
use crate::keys::{AeadKey, HpkePrivateKey, HpkeSealed, KeyId, Prk, PublicKey, SecretBytes, Signature};
use crate::labels::{HashLabel, HpkeInfo, KdfLabel, Label};
use crate::tree::{ContentDigest, TreeHasher};
use crate::wire;

/// The suite's signature scheme, hash and AEAD (E-19). The only values ever
/// passed to the provider.
const SIGNATURE_SCHEME: SignatureScheme = SUITE.signature_algorithm();
const HASH: HashType = SUITE.hash_algorithm();
const AEAD: AeadType = SUITE.aead_algorithm();

/// HKDF-SHA256 can expand at most 255 blocks of 32 bytes.
const HKDF_MAX_OUTPUT: usize = 255 * 32;

/// The suite's HPKE configuration (DHKEM-X25519, HKDF-SHA256, AES-128-GCM).
const fn hpke_config() -> HpkeConfig {
    SUITE.hpke_config()
}

/// The provider behind a [`Crypto`].
enum Backend {
    RustCrypto(RustCrypto),
    #[cfg(test)]
    Recording(crate::recording::Recording),
}

/// Logs a provider error at debug level and returns the opaque variant.
fn provider_error(err: openmls_traits::types::CryptoError) -> CryptoError {
    tracing::debug!(error = ?err, "crypto provider error");
    CryptoError::Provider
}

/// Logs a provider randomness error at debug level.
fn random_error(err: RandError) -> CryptoError {
    tracing::debug!(error = ?err, "provider randomness failed");
    CryptoError::Random
}

/// The cryptography of the product suite on one provider instance.
pub struct Crypto {
    backend: Backend,
    /// Process that created the provider. Its RNG is a userspace `ChaCha20`
    /// stream seeded once, so a child forked without `exec` would repeat the
    /// parent's output; draws from the RNG are refused in any other process.
    creator_pid: u32,
}

static CRYPTO: OnceLock<Result<Crypto, CryptoError>> = OnceLock::new();

/// The process-wide provider.
///
/// The first call creates it and checks `supports(SUITE)`; if the suite is
/// unsupported every call fails closed with [`CryptoError::SuiteUnsupported`].
pub fn crypto() -> Result<&'static Crypto, CryptoError> {
    CRYPTO
        .get_or_init(|| Crypto::from_backend(Backend::RustCrypto(RustCrypto::default())))
        .as_ref()
        .map_err(|e| *e)
}

impl Crypto {
    /// Wraps a provider after checking that it supports the product suite.
    fn from_backend(backend: Backend) -> Result<Self, CryptoError> {
        let crypto = Self {
            backend,
            creator_pid: std::process::id(),
        };
        crypto.provider().supports(SUITE).map_err(|err| {
            tracing::debug!(error = ?err, "provider refuses suite 0x0001");
            CryptoError::SuiteUnsupported
        })?;
        Ok(crypto)
    }

    /// Fails closed when called in a process other than the one that created
    /// the provider (a `fork` without `exec`), before the provider's RNG is
    /// touched, so no random output is ever repeated in a child (audit F1-3).
    fn check_rng_process(&self) -> Result<(), CryptoError> {
        if std::process::id() == self.creator_pid {
            Ok(())
        } else {
            tracing::warn!("crypto provider RNG used in a forked child without exec; refused");
            Err(CryptoError::Random)
        }
    }

    /// Test seam: pretends the provider was created by process `pid`.
    #[cfg(test)]
    pub(crate) const fn set_creator_pid_for_test(&mut self, pid: u32) {
        self.creator_pid = pid;
    }

    /// A `Crypto` on a recording test provider.
    #[cfg(test)]
    pub(crate) fn with_recording(recording: crate::recording::Recording) -> Result<Self, CryptoError> {
        Self::from_backend(Backend::Recording(recording))
    }

    /// The recording provider, when this `Crypto` runs on one.
    #[cfg(test)]
    pub(crate) const fn recording(&self) -> Option<&crate::recording::Recording> {
        match &self.backend {
            Backend::Recording(recording) => Some(recording),
            Backend::RustCrypto(_) => None,
        }
    }

    pub(crate) const fn provider(&self) -> &dyn OpenMlsCrypto {
        match &self.backend {
            Backend::RustCrypto(provider) => provider,
            #[cfg(test)]
            Backend::Recording(provider) => provider,
        }
    }

    /// The key ID of a public key:
    /// `SHA-256(V("PRX-SD 1.0 key id") || V(public key))`.
    pub fn key_id(&self, pk: &PublicKey) -> Result<KeyId, CryptoError> {
        let input = wire::key_id_input(pk.as_bytes())?;
        self.hash(&input).map(KeyId)
    }

    /// Verifies a labelled signature (mirrors RFC 9420 `SignWithLabel`).
    ///
    /// Pure Ed25519 over `V("PRX-SD 1.0 " + label) || V(content)`. Content
    /// above 64 MiB is `TooLong`; every verification failure is `BadSignature`.
    pub fn verify_labeled(
        &self,
        pk: &PublicKey,
        label: Label,
        content: &[u8],
        sig: &Signature,
    ) -> Result<(), CryptoError> {
        let data = wire::sign_content(label, content)?;
        self.provider()
            .verify_signature(SIGNATURE_SCHEME, &data, pk.as_bytes(), sig.as_bytes())
            .map_err(|err| {
                tracing::debug!(error = ?err, "labelled signature refused");
                CryptoError::BadSignature
            })
    }

    /// Signs `content` under `label` (the counterpart of
    /// [`Crypto::verify_labeled`]).
    #[cfg(feature = "signing")]
    pub fn sign_labeled(&self, key: &SigningKey, label: Label, content: &[u8]) -> Result<Signature, CryptoError> {
        let data = wire::sign_content(label, content)?;
        let sig = self
            .provider()
            .sign(SIGNATURE_SCHEME, &data, key.seed.as_slice())
            .map_err(provider_error)?;
        Signature::from_slice(&sig).map_err(|_| CryptoError::Provider)
    }

    /// Generates a new Ed25519 signing key through the provider.
    ///
    /// Uses `signature_key_gen(ED25519)`. The provider returns the seed in a
    /// plain `Vec`; it is copied into a zeroising buffer and the `Vec` is
    /// zeroised before it is dropped (F-C8a). Refused with
    /// [`CryptoError::Random`] in a forked child (audit F1-3).
    #[cfg(feature = "signing")]
    pub fn generate_signing_key(&self) -> Result<SigningKey, CryptoError> {
        self.check_rng_process()?;
        let (seed, public) = self
            .provider()
            .signature_key_gen(SIGNATURE_SCHEME)
            .map_err(provider_error)?;
        let mut seed = Zeroizing::new(seed);
        signing_key_from_generated(seed.as_mut_slice(), &public)
    }

    /// Suite hash (SHA-256) through the provider, for buffers up to 64 MiB
    /// (`TooLong` above).
    pub fn hash(&self, data: &[u8]) -> Result<[u8; 32], CryptoError> {
        if data.len() > wire::MAX_BOUNDED_INPUT {
            return Err(CryptoError::TooLong);
        }
        let digest = self.provider().hash(HASH, data).map_err(provider_error)?;
        <[u8; 32]>::try_from(digest.as_slice()).map_err(|_| CryptoError::Provider)
    }

    /// Labelled hash of in-memory content up to 64 MiB; equal to
    /// `hash_labeled_digest(label, &TreeHasher over content)`.
    pub fn hash_labeled(&self, label: HashLabel, content: &[u8]) -> Result<[u8; 32], CryptoError> {
        if content.len() > wire::MAX_BOUNDED_INPUT {
            return Err(CryptoError::TooLong);
        }
        let mut tree = TreeHasher::new(self);
        tree.update(content)?;
        let digest = tree.finish()?;
        self.hash_labeled_digest(label, &digest)
    }

    /// Labelled hash from a finished content tree.
    ///
    /// Covers content of any length up to 2^64 - 1 bytes:
    /// `SHA-256(V("PRX-SD 1.0 " + label) || V(ContentRecord))`.
    pub fn hash_labeled_digest(&self, label: HashLabel, digest: &ContentDigest) -> Result<[u8; 32], CryptoError> {
        let input = wire::labeled_hash_input(label, &digest.record())?;
        self.hash(&input)
    }

    /// HKDF-Extract with the suite KDF (HKDF-SHA256).
    pub fn extract(&self, salt: &[u8], ikm: &[u8]) -> Result<Prk, CryptoError> {
        let prk = self.provider().hkdf_extract(HASH, salt, ikm).map_err(provider_error)?;
        let mut out = Zeroizing::new([0u8; 32]);
        if prk.as_slice().len() != out.len() {
            return Err(CryptoError::Provider);
        }
        out.copy_from_slice(prk.as_slice());
        Ok(Prk(out))
    }

    /// RFC 9420 section 8 `ExpandWithLabel` over HKDF-SHA256.
    ///
    /// `HKDF-Expand(prk, uint16(len) || V("PRX-SD 1.0 " + label) || V(context), len)`.
    /// `len` above 8160 (255 hash lengths) or a context above 64 MiB is `TooLong`.
    pub fn expand_with_label(
        &self,
        prk: &Prk,
        label: KdfLabel,
        context: &[u8],
        len: u16,
    ) -> Result<SecretBytes, CryptoError> {
        if usize::from(len) > HKDF_MAX_OUTPUT {
            return Err(CryptoError::TooLong);
        }
        let info = wire::kdf_label(len, label.as_str(), context)?;
        self.hkdf_expand(prk.0.as_slice(), &info, len)
    }

    /// Plain HKDF-Expand through the provider.
    pub(crate) fn hkdf_expand(&self, prk: &[u8], info: &[u8], len: u16) -> Result<SecretBytes, CryptoError> {
        let okm = self
            .provider()
            .hkdf_expand(HASH, prk, info, usize::from(len))
            .map_err(provider_error)?;
        Ok(SecretBytes(Zeroizing::new(okm.as_slice().to_vec())))
    }

    /// Suite AEAD (AES-128-GCM) seal. Returns ciphertext || tag.
    pub fn seal(&self, key: &AeadKey, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.provider()
            .aead_encrypt(AEAD, key.0.as_slice(), plaintext, nonce, aad)
            .map_err(provider_error)
    }

    /// Suite AEAD (AES-128-GCM) open of ciphertext || tag. Any failure is
    /// [`CryptoError::Decrypt`].
    pub fn open(&self, key: &AeadKey, nonce: &[u8; 12], aad: &[u8], ct_tag: &[u8]) -> Result<Vec<u8>, CryptoError> {
        self.provider()
            .aead_decrypt(AEAD, key.0.as_slice(), ct_tag, nonce, aad)
            .map_err(|err| {
                tracing::debug!(error = ?err, "AEAD open failed");
                CryptoError::Decrypt
            })
    }

    /// HPKE base mode of the suite (DHKEM-X25519, HKDF-SHA256, AES-128-GCM).
    pub fn hpke_seal(&self, pk_r: &[u8; 32], info: HpkeInfo, aad: &[u8], pt: &[u8]) -> Result<HpkeSealed, CryptoError> {
        let info = hpke_info(info);
        let sealed = self
            .provider()
            .hpke_seal(hpke_config(), pk_r, &info, aad, pt)
            .map_err(provider_error)?;
        let enc = <[u8; 32]>::try_from(sealed.kem_output.as_slice()).map_err(|_| CryptoError::Provider)?;
        Ok(HpkeSealed {
            enc,
            ciphertext: sealed.ciphertext.as_slice().to_vec(),
        })
    }

    /// HPKE base mode open. Any failure is [`CryptoError::Decrypt`].
    pub fn hpke_open(
        &self,
        sk_r: &HpkePrivateKey,
        info: HpkeInfo,
        aad: &[u8],
        sealed: &HpkeSealed,
    ) -> Result<Vec<u8>, CryptoError> {
        let info = hpke_info(info);
        let input = HpkeCiphertext {
            kem_output: sealed.enc.to_vec().into(),
            ciphertext: sealed.ciphertext.clone().into(),
        };
        self.provider()
            .hpke_open(hpke_config(), &input, sk_r.0.as_slice(), &info, aad)
            .map_err(|err| {
                tracing::debug!(error = ?err, "HPKE open failed");
                CryptoError::Decrypt
            })
    }

    /// `N` random bytes from the provider (`OpenMlsRand::random_array`).
    ///
    /// Refused with [`CryptoError::Random`] in a process other than the one
    /// that created the provider (a `fork` without `exec`, audit F1-3).
    pub fn random<const N: usize>(&self) -> Result<[u8; N], CryptoError> {
        self.check_rng_process()?;
        match &self.backend {
            Backend::RustCrypto(provider) => provider.random_array::<N>().map_err(random_error),
            #[cfg(test)]
            Backend::Recording(provider) => provider.random_array::<N>().map_err(random_error),
        }
    }
}

/// The HPKE `info` bytes: `"PRX-SD 1.0 " + label`.
fn hpke_info(info: HpkeInfo) -> Vec<u8> {
    let mut out = Vec::with_capacity(crate::LABEL_PREFIX.len() + info.as_str().len());
    out.extend_from_slice(crate::LABEL_PREFIX.as_bytes());
    out.extend_from_slice(info.as_str().as_bytes());
    out
}

/// Builds a [`SigningKey`] from the provider's key generation output. The seed
/// is copied into a zeroising buffer and the provider's `Vec` is zeroised in
/// place, whether or not the output is usable.
#[cfg(feature = "signing")]
pub fn signing_key_from_generated(seed: &mut [u8], public: &[u8]) -> Result<SigningKey, CryptoError> {
    use zeroize::Zeroize as _;

    let mut copy = Zeroizing::new([0u8; 32]);
    let seed_ok = seed.len() == copy.len();
    if seed_ok {
        copy.copy_from_slice(seed);
    }
    seed.zeroize();
    if !seed_ok {
        return Err(CryptoError::Provider);
    }
    let public = <[u8; 32]>::try_from(public).map_err(|_| CryptoError::Provider)?;
    let public = PublicKey::from_bytes(&public).map_err(|_| CryptoError::Provider)?;
    Ok(SigningKey { seed: copy, public })
}
