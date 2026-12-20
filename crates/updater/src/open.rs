//! Opening the current set at start-up and reload (P007-update-format 6.9)
//! and its freshness (6.10.2).
//!
//! Readers take no lock: an installed set changes only by 7a's signature
//! file rename and is deleted only after it leaves `kept`. The opened set
//! directory is held by descriptor for the life of the [`SignedSet`].

use std::path::PathBuf;

use chrono::{DateTime, Duration, Utc};

use crate::fsx::Dir;
use crate::grammar::Serial;
use crate::keys::Keyring;
use crate::state::{KindState, Op, State};
use crate::store::{DataDir, Store, TREE, VerifiedSet, check_set, fallback_candidates, read_pointer};
use crate::{Clock, SetKind, UpdateError, Warning};

/// A signed set that passed 6.9.
#[derive(Debug)]
pub struct SignedSet {
    pub kind: SetKind,
    pub serial: Serial,
    pub created: DateTime<Utc>,
    pub expires: DateTime<Utc>,
    pub key_id: [u8; 32],
    pub epoch: u32,
    /// The set identity.
    pub digest: [u8; 32],
    /// Staleness, expiry, clock skew, and `SetUnverified` when this is a
    /// fallback from the set the pointer named.
    pub warnings: Vec<Warning>,
    path: PathBuf,
    dir: Dir,
}

impl SignedSet {
    /// The set's `tree/` directory, for the engine's loaders.
    pub fn tree_path(&self) -> PathBuf {
        self.path.join(TREE)
    }

    /// The per-generation derived hash database (`db/`), kept strictly outside
    /// the verified `tree/` directory so index verification never sees derived
    /// files.
    pub fn db_path(&self) -> PathBuf {
        self.path.join("db")
    }

    /// The set directory (`manifest.json`, `index.json`, `tree/`, `db/`).
    pub fn set_path(&self) -> &std::path::Path {
        &self.path
    }

    /// Whether the held set directory still exists under its name.
    pub fn is_held(&self) -> bool {
        self.dir.entry(TREE).is_ok_and(|e| e == crate::fsx::Entry::Dir)
    }
}

/// What the engine runs on for a kind.
#[derive(Debug)]
pub enum OpenSet {
    /// A verified signed set.
    Signed(Box<SignedSet>),
    /// The kind's built-in tier, never unsigned data: `signatures` → the
    /// embedded rules and the local database; `trust-data` → compiled
    /// defaults; `models` → ML off. The warning is `NoSignedSet` (none
    /// installed) or `SetUnverified` (an installed set was refused).
    /// `NoSignedSet` is silent (`None`) for `trust-data` and `models` until
    /// a set of the kind was once accepted (section 11).
    Builtin { kind: SetKind, warning: Option<Warning> },
}

/// Opens the current set of `kind` (6.9): the pointer's set, else the
/// `kept` sets newest first, else the built-in tier. Writes nothing.
pub fn open_current(
    data_dir: &DataDir,
    keys: &Keyring,
    kind: SetKind,
    clock: &dyn Clock,
) -> Result<OpenSet, UpdateError> {
    let crypto = prx_sd_crypto::crypto().map_err(|_| UpdateError::CryptoUnavailable)?;
    let no_signed_set = |once_accepted: bool| OpenSet::Builtin {
        kind,
        warning: (kind == SetKind::Signatures || once_accepted).then_some(Warning::NoSignedSet { kind }),
    };
    let Some(store) = Store::open_existing(data_dir)? else {
        return Ok(no_signed_set(false));
    };
    let wall = clock.now();
    let (state, _) = store.load(crypto, keys, wall)?;
    let ks = state.kind(kind);
    let none = no_signed_set(ks.highest_accepted.is_some());
    let Some(dir) = store.kind_dir_existing(kind)? else {
        return Ok(none);
    };
    let pointer = read_pointer(&dir);
    let mut unverified = false;
    if let Ok(Some(serial)) = pointer {
        match check_set(&dir, kind, serial, crypto, keys, ks.epoch_floor, None) {
            Ok(set) => {
                return Ok(OpenSet::Signed(Box::new(signed(
                    &data_dir_path(data_dir, kind, serial),
                    set,
                    &state,
                    wall,
                    false,
                ))));
            }
            Err(fail) => {
                tracing::warn!(kind = %kind, serial = %serial, reason = ?fail, "current set refused at open");
                unverified = true;
            }
        }
    } else if pointer.is_err() || ks.current.is_some() {
        unverified = true;
    }
    if !unverified {
        return Ok(none);
    }
    if let Some(set) = first_fallback(&dir, kind, &ks, crypto, keys, pointer.ok().flatten()) {
        let serial = set.serial;
        return Ok(OpenSet::Signed(Box::new(signed(
            &data_dir_path(data_dir, kind, serial),
            set,
            &state,
            wall,
            true,
        ))));
    }
    Ok(OpenSet::Builtin {
        kind,
        warning: Some(Warning::SetUnverified { kind }),
    })
}

fn data_dir_path(data_dir: &DataDir, kind: SetKind, serial: Serial) -> PathBuf {
    data_dir.set_path(kind, serial)
}

/// The first fallback candidate that passes 6.9 (read-only twin of the
/// recovery fallback). Blocked serials are never candidates (audit M1). With
/// a pending rollback (a crash mid-rollback) its target comes first and the
/// set rolled back from is never offered.
fn first_fallback(
    dir: &Dir,
    kind: SetKind,
    ks: &KindState,
    crypto: &prx_sd_crypto::Crypto,
    keys: &Keyring,
    pointer: Option<Serial>,
) -> Option<VerifiedSet> {
    let mut skip: Vec<Serial> = pointer.into_iter().collect();
    let (first, forced) = match &ks.pending {
        Some(p) if p.op == Op::Rollback => {
            skip.extend(p.previous_current.filter(|prev| *prev != p.serial));
            (Some(p.serial), p.force.then_some(p.serial))
        }
        _ => (None, None),
    };
    fallback_candidates(ks, first, &skip, forced)
        .into_iter()
        .find_map(|s| check_set(dir, kind, s, crypto, keys, ks.epoch_floor, None).ok())
}

fn signed(path: &std::path::Path, set: VerifiedSet, state: &State, wall: DateTime<Utc>, fallback: bool) -> SignedSet {
    let kind = set.manifest.kind;
    let mut warnings = Vec::new();
    if fallback {
        warnings.push(Warning::SetUnverified { kind });
    }
    warnings.extend(freshness(kind, set.manifest.created, set.manifest.expires, state, wall));
    SignedSet {
        kind,
        serial: set.serial,
        created: set.manifest.created,
        expires: set.manifest.expires,
        key_id: *set.key_id.as_bytes(),
        epoch: set.epoch,
        digest: set.digest,
        warnings,
        path: path.to_path_buf(),
        dir: set.dir,
    }
}

/// Staleness and expiry against `effective_now = max(wall, time_floor)`,
/// and clock skew when the wall clock is more than 24 h below the time
/// floor (6.10).
pub fn freshness(
    kind: SetKind,
    created: DateTime<Utc>,
    expires: DateTime<Utc>,
    state: &State,
    wall: DateTime<Utc>,
) -> Vec<Warning> {
    let floor = state.global_time_floor();
    let effective_now = floor.map_or(wall, |f| f.max(wall));
    let mut out = Vec::new();
    if effective_now > created + Duration::days(kind.limits().stale_after_days) {
        out.push(Warning::SetStale { kind });
    }
    if effective_now > expires {
        out.push(Warning::SetExpired { kind });
    }
    if floor.is_some_and(|f| wall + Duration::hours(24) < f) {
        out.push(Warning::ClockSkew);
    }
    out
}

/// The role floors of the installed sets (6.2), for
/// `Keyring::for_use` at the composition root. Writes nothing.
pub fn role_floors(data_dir: &DataDir, keys: &Keyring, clock: &dyn Clock) -> Result<crate::RoleFloors, UpdateError> {
    let crypto = prx_sd_crypto::crypto().map_err(|_| UpdateError::CryptoUnavailable)?;
    let Some(store) = Store::open_existing(data_dir)? else {
        return Ok(crate::RoleFloors::default());
    };
    let (state, _) = store.load(crypto, keys, clock.now())?;
    Ok(state.role_floors())
}
