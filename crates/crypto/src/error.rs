//! The error type of every fallible operation.

/// Errors of `prx-sd-crypto`.
///
/// No variant carries key material or provider detail: the provider's own error
/// goes to `tracing::debug!` only, and every verification failure is reported as
/// [`CryptoError::BadSignature`] without saying why.
#[derive(Debug, Clone, Copy, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptoError {
    /// The provider does not support suite 0x0001 (checked once, fail closed).
    #[error("the product ciphersuite 0x0001 is not supported by the crypto provider")]
    SuiteUnsupported,
    /// A signature did not verify, or was malformed.
    #[error("signature verification failed")]
    BadSignature,
    /// A public key encoding was refused by [`crate::PublicKey::from_bytes`]
    /// (non-canonical or small order).
    #[error("public key refused")]
    BadPublicKey,
    /// AEAD or HPKE decryption failed.
    #[error("decryption failed")]
    Decrypt,
    /// An input exceeds the bound the API places on it.
    #[error("input too long")]
    TooLong,
    /// The provider's random generator failed.
    #[error("randomness unavailable")]
    Random,
    /// Any other provider failure (opaque).
    #[error("crypto provider error")]
    Provider,
}
