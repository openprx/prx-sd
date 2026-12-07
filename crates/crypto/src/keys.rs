//! Key, signature and secret types.
//!
//! Secret types hold their bytes in `Zeroizing` buffers, are not `Clone`, and
//! print no bytes in `Debug`.

use std::fmt;

use zeroize::Zeroizing;

use crate::error::CryptoError;

/// p = 2^255 - 19, little-endian.
const P: [u8; 32] = [
    0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];
/// y = 1, little-endian.
const Y_ONE: [u8; 32] = [
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
/// y = p - 1, little-endian.
const Y_MINUS_ONE: [u8; 32] = [
    0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
];

/// The canonical encodings of the eight points of small order (the 8-torsion
/// subgroup of edwards25519). After the canonical-encoding rules every point has
/// exactly one encoding, so this table is complete.
const SMALL_ORDER: [[u8; 32]; 8] = [
    // y = 1 (the identity, order 1)
    Y_ONE,
    // y = p - 1 (order 2)
    Y_MINUS_ONE,
    // y = 0, x positive and negative (order 4)
    [0; 32],
    [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80,
    ],
    // order 8, both signs
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf,
        0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0, 0xd5, 0xdf,
        0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x85,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20,
        0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f, 0x2a, 0x20,
        0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0xfa,
    ],
];

/// Byte-wise equality of two slices, usable in a `const fn`.
const fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    let (mut a, mut b) = (a, b);
    loop {
        match (a, b) {
            ([x, left @ ..], [y, right @ ..]) => {
                if *x != *y {
                    return false;
                }
                a = left;
                b = right;
            }
            ([], []) => return true,
            _ => return false,
        }
    }
}

/// `a < b` for two little-endian integers of the same width, usable in a
/// `const fn`. Public keys are public, so this need not be constant-time.
const fn less_than_le(a: &[u8], b: &[u8]) -> bool {
    let (mut a, mut b) = (a, b);
    loop {
        match (a, b) {
            ([left @ .., x], [right @ .., y]) => {
                if *x != *y {
                    return *x < *y;
                }
                a = left;
                b = right;
            }
            _ => return false,
        }
    }
}

/// Whether `bytes` is one of the eight small-order encodings.
const fn is_small_order(bytes: &[u8; 32]) -> bool {
    let mut rest: &[[u8; 32]] = &SMALL_ORDER;
    while let [first, tail @ ..] = rest {
        if bytes_eq(bytes, first) {
            return true;
        }
        rest = tail;
    }
    false
}

/// An Ed25519 public key in its one canonical 32-byte encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicKey([u8; 32]);

impl PublicKey {
    /// The only constructor (design 2.2, F-C5). Refuses, in this order:
    ///
    /// 1. a non-canonical encoding: `y` (little-endian, sign bit cleared) is not
    ///    below p = 2^255 - 19;
    /// 2. `y = 1` or `y = p - 1` with the sign bit set (x = 0, the non-canonical
    ///    "negative zero");
    /// 3. the canonical encodings of the eight small-order points.
    ///
    /// These are byte comparisons; a `y` with no curve point passes them, and the
    /// provider then fails every verification under that key (fail closed).
    pub const fn from_bytes(bytes: &[u8; 32]) -> Result<Self, CryptoError> {
        let mut y = *bytes;
        let sign = y[31] & 0x80;
        y[31] &= 0x7f;
        if !less_than_le(&y, &P) {
            return Err(CryptoError::BadPublicKey);
        }
        if sign != 0 && (bytes_eq(&y, &Y_ONE) || bytes_eq(&y, &Y_MINUS_ONE)) {
            return Err(CryptoError::BadPublicKey);
        }
        if is_small_order(bytes) {
            return Err(CryptoError::BadPublicKey);
        }
        Ok(Self(*bytes))
    }

    /// The 32-byte encoding.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The key ID: labelled hash of the canonical public key (design 2.3).
///
/// Its `Display` form is 64 lower-case hex characters, the fingerprint the key
/// ceremony prints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyId(pub(crate) [u8; 32]);

impl KeyId {
    /// The 32 bytes of the key ID.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for KeyId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// An Ed25519 signature (64 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Signature([u8; 64]);

impl Signature {
    /// Takes a signature from bytes.
    ///
    /// Anything but exactly 64 bytes is refused with
    /// [`CryptoError::BadSignature`] before the provider is called.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        <[u8; 64]>::try_from(bytes)
            .map(Self)
            .map_err(|_| CryptoError::BadSignature)
    }

    /// The 64 bytes of the signature.
    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

/// A private signing key: the 32-byte Ed25519 seed and its public key.
///
/// Zeroised on drop. Only in the `signing` feature, which `sd` does not enable.
#[cfg(feature = "signing")]
pub struct SigningKey {
    pub(crate) seed: Zeroizing<[u8; 32]>,
    pub(crate) public: PublicKey,
}

#[cfg(feature = "signing")]
impl SigningKey {
    /// The public key of this signing key.
    pub const fn public_key(&self) -> PublicKey {
        self.public
    }
}

#[cfg(feature = "signing")]
impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

/// An HKDF pseudorandom key (HKDF-SHA256 output of [`crate::Crypto::extract`]).
pub struct Prk(pub(crate) Zeroizing<[u8; 32]>);

impl fmt::Debug for Prk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Prk").finish_non_exhaustive()
    }
}

/// Secret output of [`crate::Crypto::expand_with_label`].
pub struct SecretBytes(pub(crate) Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// The secret bytes.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretBytes")
            .field("len", &self.0.len())
            .finish_non_exhaustive()
    }
}

/// A key of the suite AEAD (AES-128-GCM, 16 bytes).
pub struct AeadKey(pub(crate) Zeroizing<[u8; 16]>);

impl AeadKey {
    /// Takes the key from a derived secret.
    ///
    /// The secret must be exactly 16 bytes (`expand_with_label(.., 16)`); any
    /// other length is [`CryptoError::Provider`].
    pub fn from_secret(secret: &SecretBytes) -> Result<Self, CryptoError> {
        let mut key = Zeroizing::new([0u8; 16]);
        if secret.as_bytes().len() != key.len() {
            return Err(CryptoError::Provider);
        }
        key.copy_from_slice(secret.as_bytes());
        Ok(Self(key))
    }
}

impl fmt::Debug for AeadKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AeadKey").finish_non_exhaustive()
    }
}

/// An HPKE (DHKEM-X25519) private key.
///
/// Its key management is designed with B6.4 (T5); this crate only opens with it.
pub struct HpkePrivateKey(pub(crate) Zeroizing<Vec<u8>>);

impl fmt::Debug for HpkePrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HpkePrivateKey").finish_non_exhaustive()
    }
}

/// Output of [`crate::Crypto::hpke_seal`]: the KEM encapsulation and the
/// ciphertext with its tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HpkeSealed {
    /// The DHKEM-X25519 encapsulated key (32 bytes).
    pub enc: [u8; 32],
    /// AES-128-GCM ciphertext followed by the 16-byte tag.
    pub ciphertext: Vec<u8>,
}
