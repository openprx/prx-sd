//! Cryptography of PRX-SD on the `OpenMLS` provider traits (P010 C0 design, batch C1).
//!
//! Every operation uses the algorithms of one MLS ciphersuite, [`SUITE`]
//! (`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`, 0x0001), implemented by the
//! `openmls_rust_crypto` provider through the `openmls_traits` interfaces. No
//! public function takes an algorithm, scheme or KEM as a parameter.
//!
//! The constructions mirror RFC 9420 with the label prefix [`LABEL_PREFIX`]
//! (`"PRX-SD 1.0 "` instead of `"MLS 1.0 "`):
//!
//! - labelled signatures ([`Crypto::verify_labeled`], `SignWithLabel`), and
//!   [`PinnedKeys::verify_pinned`], which accepts a key only for the label
//!   its pinned role is bound to, and [`PinnedKeys::verify_signed_file`], the
//!   whole verification order of a detached `prx-sd-sig/1` signature file,
//! - key IDs ([`Crypto::key_id`], `RefHash` over the canonical public key),
//! - the labelled hash ([`Crypto::hash_labeled`], [`Crypto::hash_labeled_digest`]):
//!   `RefHash` over a 44-byte content record that carries the content length and
//!   the RFC 6962 Merkle root of the content over 1 MiB chunks ([`TreeHasher`]),
//! - `ExpandWithLabel` ([`Crypto::expand_with_label`]),
//! - the suite AEAD ([`Crypto::seal`], [`Crypto::open`]) and HPKE base mode
//!   ([`Crypto::hpke_seal`], [`Crypto::hpke_open`]).
//!
//! [`Hasher`] is a streaming plain SHA-256 for identifiers that must equal an
//! external value (asset digests, model file identity); it is not a labelled
//! construction.
//!
//! Private keys exist only with the `signing` feature, which the `sd` binary
//! never enables.

mod error;
mod hasher;
mod keys;
mod labels;
mod pinned;
mod provider;
mod sigfile;
mod tree;
mod wire;

pub use error::CryptoError;
pub use hasher::Hasher;
#[cfg(feature = "signing")]
pub use keys::SigningKey;
pub use keys::{AeadKey, HpkePrivateKey, HpkeSealed, KeyId, Prk, PublicKey, SecretBytes, Signature};
pub use labels::{HashLabel, HpkeInfo, KdfLabel, Label, Role};
pub use pinned::{Pin, PinnedKeys};
pub use provider::{Crypto, crypto};
pub use sigfile::{SIG_FILE_MAX, SIG_FORMAT};
pub use tree::{CHUNK_SIZE, ContentDigest, TreeHasher};

use openmls_traits::types::Ciphersuite;

/// The one product suite (E-19). Never a parameter of any public function.
pub const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
/// Wire value of [`SUITE`].
pub const SUITE_ID: u16 = 0x0001;
/// Domain-separation prefix of every label, mirroring RFC 9420's `"MLS 1.0 "`.
pub const LABEL_PREFIX: &str = "PRX-SD 1.0 ";

#[cfg(test)]
mod recording;
#[cfg(test)]
mod tests;
