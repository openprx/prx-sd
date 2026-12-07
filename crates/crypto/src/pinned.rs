//! Pinned keys with their roles, and the one verifier that binds a label to
//! the role of the key (design 2.3, F-C4; C1 audit follow-up F1-2).
//!
//! A key's role is fixed when the set is built from the trusted pin table
//! (the per-role keys compiled into the updater crate); operator plugin keys
//! are added only through [`PinnedKeys::with_plugin_operators`], which pins
//! them for `Plugins`. A verify call names
//! only the label it expects; the key named by the signature file must be
//! pinned for the role bound to that label, so no input at verify time can
//! make a key of one role count for another.

use crate::{Crypto, CryptoError, KeyId, Label, PublicKey, Role, Signature};

/// One entry of a trusted pin table: a public key and the one role it is
/// pinned for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pin {
    pub role: Role,
    pub key: PublicKey,
}

/// A set of pinned public keys, each bound to one role.
#[derive(Debug, Clone)]
pub struct PinnedKeys {
    pins: Vec<(KeyId, Pin)>,
}

impl PinnedKeys {
    /// Builds the set from a trusted pin table.
    ///
    /// A key listed twice, under the same or another role, is refused with
    /// [`CryptoError::PinConflict`]: a key has exactly one role.
    pub fn new(crypto: &Crypto, pins: &[Pin]) -> Result<Self, CryptoError> {
        let mut out: Vec<(KeyId, Pin)> = Vec::with_capacity(pins.len());
        for pin in pins {
            let id = crypto.key_id(&pin.key)?;
            if out.iter().any(|(known, _)| *known == id) {
                return Err(CryptoError::PinConflict);
            }
            out.push((id, *pin));
        }
        Ok(Self { pins: out })
    }

    /// Adds operator plugin keys (P006), each pinned for [`Role::Plugins`].
    ///
    /// The one way to add keys that come from an operator's key file rather
    /// than the compiled pin table: the role is fixed here, so such a key can
    /// never verify a label bound to `Signatures` or `Releases`. A key that is
    /// already pinned, under any role, is [`CryptoError::PinConflict`].
    pub fn with_plugin_operators(mut self, crypto: &Crypto, keys: &[PublicKey]) -> Result<Self, CryptoError> {
        for key in keys {
            let id = crypto.key_id(key)?;
            if self.pins.iter().any(|(known, _)| *known == id) {
                return Err(CryptoError::PinConflict);
            }
            self.pins.push((
                id,
                Pin {
                    role: Role::Plugins,
                    key: *key,
                },
            ));
        }
        Ok(self)
    }

    /// The role a key id is pinned for, if it is pinned.
    pub fn role_of(&self, key_id: &[u8; 32]) -> Option<Role> {
        self.find(key_id).map(|(_, pin)| pin.role)
    }

    fn find(&self, key_id: &[u8; 32]) -> Option<&(KeyId, Pin)> {
        self.pins.iter().find(|(id, _)| id.as_bytes() == key_id)
    }

    /// Verifies a labelled signature by the pinned key `key_id` (the key id
    /// a signature file names) over `content`.
    ///
    /// Refuses, in this order: a key id that is not pinned
    /// ([`CryptoError::KeyNotPinned`]); a key pinned for another role than
    /// the one bound to `label` ([`CryptoError::RoleMismatch`]); a signature
    /// that does not verify under `label` ([`CryptoError::BadSignature`]).
    /// Returns the key id of the key that verified.
    pub fn verify_pinned(
        &self,
        crypto: &Crypto,
        label: Label,
        key_id: &[u8; 32],
        content: &[u8],
        sig: &Signature,
    ) -> Result<KeyId, CryptoError> {
        let (id, pin) = self.find(key_id).ok_or(CryptoError::KeyNotPinned)?;
        if pin.role != label.role() {
            return Err(CryptoError::RoleMismatch);
        }
        crypto.verify_labeled(&pin.key, label, content, sig)?;
        Ok(*id)
    }
}
