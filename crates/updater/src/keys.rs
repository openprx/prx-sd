//! The pinned keys compiled into the binary, with their roles and epochs
//! (P007-update-format section 3 and 8.1).
//!
//! The table below is the only production source of trusted keys: no
//! environment variable, configuration key, flag or file adds one. Every
//! other consumer receives a [`Keyring`] (or its [`PinnedKeys`]) from the
//! composition root and never builds one; [`Keyring::from_table`] is a
//! disallowed method outside this file (`clippy.toml`), and tests that call
//! it allow that at file level.
//!
//! Until the P007 batch 2 ceremony records the keys the table is empty and
//! every signature is refused (fail closed).
//!
//! The crypto crate still takes `&[Pin]` with decoded keys; P007-0c changes
//! that to `PinnedKeys::new(&'static [Pin])` and `PinnedKeys::without`, after
//! which [`Keyring::from_table`] and [`Keyring::for_use`] build on those.

use prx_sd_crypto::{Crypto, CryptoError, KeyId, Pin, PinnedKeys, PublicKey, Role};

/// One pinned key: its raw public key bytes, its role and its epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PinEpoch {
    pub key: [u8; 32],
    pub role: Role,
    pub epoch: u32,
}

/// The compiled pin table (P007-2 record; empty until the ceremony).
static EPOCHS: [PinEpoch; 0] = [];

/// The key ids of the P007-2 record, as hex, in table order. The reviewer
/// and the owner (OA-5) compare them with the record.
#[cfg(test)]
const RECORDED_KEY_IDS: [&str; 0] = [];

/// The lowest epoch still accepted per role, for consumers (6.2, 8.1).
/// `None`: no floor for that role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RoleFloors {
    /// Minimum of the `signatures` and `models` epoch floors among kinds
    /// with an installed set.
    pub signatures: Option<u32>,
    /// The `trust-data` epoch floor.
    pub trust: Option<u32>,
    /// `releases_epoch_floor` (batch 9).
    pub releases: Option<u32>,
}

impl RoleFloors {
    const fn floor(&self, role: Role) -> Option<u32> {
        match role {
            Role::Signatures => self.signatures,
            Role::Trust => self.trust,
            Role::Releases => self.releases,
            Role::Plugins => None,
        }
    }
}

/// Pinned keys with the epoch of each key.
#[derive(Debug, Clone)]
pub struct Keyring {
    pinned: PinnedKeys,
    epochs: Vec<([u8; 32], Role, u32)>,
    table: &'static [PinEpoch],
}

impl Keyring {
    /// Builds a keyring from a pin table.
    ///
    /// Production code uses [`compiled`]; tests pass a `static` or leaked
    /// table of test keys. A key listed twice, two keys of one role with one
    /// epoch, or epoch 0 is [`CryptoError::PinConflict`]; a key that does not
    /// decode is [`CryptoError::BadPublicKey`].
    pub fn from_table(crypto: &Crypto, table: &'static [PinEpoch]) -> Result<Self, CryptoError> {
        Self::build(crypto, table, |_| true)
    }

    fn build(
        crypto: &Crypto,
        table: &'static [PinEpoch],
        keep: impl Fn(&PinEpoch) -> bool,
    ) -> Result<Self, CryptoError> {
        let mut pins = Vec::with_capacity(table.len());
        let mut epochs = Vec::with_capacity(table.len());
        for (i, entry) in table.iter().enumerate() {
            if entry.epoch == 0
                || table
                    .iter()
                    .take(i)
                    .any(|e| e.role == entry.role && e.epoch == entry.epoch)
            {
                return Err(CryptoError::PinConflict);
            }
            let key = PublicKey::from_bytes(&entry.key)?;
            if !keep(entry) {
                continue;
            }
            let id = crypto.key_id(&key)?;
            pins.push(Pin { role: entry.role, key });
            epochs.push((*id.as_bytes(), entry.role, entry.epoch));
        }
        #[allow(clippy::disallowed_methods)] // the pin table above is the only input (P007-update-format 3.1)
        let pinned = PinnedKeys::new(crypto, &pins)?;
        Ok(Self { pinned, epochs, table })
    }

    /// The pinned keys, for `verify_signed_file`.
    pub const fn pinned(&self) -> &PinnedKeys {
        &self.pinned
    }

    /// The role and epoch of a pinned key id.
    pub fn epoch_of(&self, key_id: &KeyId) -> Option<(Role, u32)> {
        self.epochs
            .iter()
            .find(|(id, _, _)| id == key_id.as_bytes())
            .map(|&(_, role, epoch)| (role, epoch))
    }

    /// The keys for consumers: every key whose epoch is below its role's
    /// floor removed (8.1). Only narrows; never adds or re-roles a key.
    pub fn for_use(&self, crypto: &Crypto, floors: &RoleFloors) -> Result<Self, CryptoError> {
        let retained: Vec<[u8; 32]> = self.epochs.iter().map(|(id, _, _)| *id).collect();
        Self::build(crypto, self.table, |entry| {
            let kept_before = PublicKey::from_bytes(&entry.key)
                .ok()
                .and_then(|k| crypto.key_id(&k).ok())
                .is_some_and(|id| retained.contains(id.as_bytes()));
            kept_before && floors.floor(entry.role).is_none_or(|floor| entry.epoch >= floor)
        })
    }

    /// Number of pinned keys.
    pub const fn len(&self) -> usize {
        self.epochs.len()
    }

    /// Whether no key is pinned.
    pub const fn is_empty(&self) -> bool {
        self.epochs.is_empty()
    }
}

/// The keyring of the compiled table. The only production construction.
pub fn compiled(crypto: &Crypto) -> Result<Keyring, CryptoError> {
    #[allow(clippy::disallowed_methods)] // the compiled pin table; the only allowed construction (3.3)
    Keyring::from_table(crypto, &EPOCHS)
}

/// The compiled keyring using the workspace's default cryptographic provider.
pub fn compiled_default() -> Result<Keyring, crate::UpdateError> {
    let crypto = prx_sd_crypto::crypto().map_err(|_| crate::UpdateError::CryptoUnavailable)?;
    compiled(crypto).map_err(|_| crate::UpdateError::CryptoUnavailable)
}

/// The pinned keys of the compiled table (3.2 `pinned_keys`).
pub fn pinned_keys(crypto: &Crypto) -> Result<PinnedKeys, CryptoError> {
    Ok(compiled(crypto)?.pinned)
}

/// The compiled keys minus retired ones (3.2 `pinned_keys_for_use`).
pub fn pinned_keys_for_use(crypto: &Crypto, floors: &RoleFloors) -> Result<PinnedKeys, CryptoError> {
    Ok(compiled(crypto)?.for_use(crypto, floors)?.pinned)
}

/// The role and epoch of a key id in the compiled table (3.2 `epoch_of`).
pub fn epoch_of(crypto: &Crypto, key_id: &KeyId) -> Option<(Role, u32)> {
    compiled(crypto).ok()?.epoch_of(key_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grammar::hex;

    // The three pin-table tests run over the empty table until the key
    // ceremony (P007-2); they stay as they are until then.
    #[test]
    fn compiled_pin_table_loads() {
        let crypto = prx_sd_crypto::crypto().unwrap();
        let keys = compiled(crypto).unwrap();
        assert_eq!(keys.len(), EPOCHS.len());
    }

    #[test]
    fn pins_and_epochs_tables_agree() {
        let crypto = prx_sd_crypto::crypto().unwrap();
        let keys = compiled(crypto).unwrap();
        for entry in &EPOCHS {
            let id = crypto.key_id(&PublicKey::from_bytes(&entry.key).unwrap()).unwrap();
            assert_eq!(keys.pinned().role_of(id.as_bytes()), Some(entry.role));
            assert_eq!(keys.epoch_of(&id), Some((entry.role, entry.epoch)));
            assert_eq!(epoch_of(crypto, &id), Some((entry.role, entry.epoch)));
        }
    }

    #[test]
    fn compiled_pins_have_recorded_key_ids() {
        let crypto = prx_sd_crypto::crypto().unwrap();
        let ids: Vec<String> = EPOCHS
            .iter()
            .map(|e| {
                hex(crypto
                    .key_id(&PublicKey::from_bytes(&e.key).unwrap())
                    .unwrap()
                    .as_bytes())
            })
            .collect();
        assert_eq!(ids, RECORDED_KEY_IDS);
    }
}
