//! The set store under `<data_dir>/sets/` (P007-update-format 6.1 to 6.3,
//! 6.6 and 6.9): the lock, the state, the pointer files, the check of an
//! installed set, crash recovery, commits and pruning.

use std::fs::File;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use prx_sd_crypto::{Crypto, HashLabel, Hasher, KeyId};

use crate::error::UpdateError;
use crate::fsx::{self, Dir, Entry};
use crate::grammar::Serial;
use crate::index::Index;
use crate::keys::Keyring;
use crate::manifest::Manifest;
use crate::state::{Floors, KindState, MAX_KEPT, Op, Pending, STATE_MAX, State};
use crate::{SetKind, Warning};

pub const SETS: &str = "sets";
const LOCK: &str = ".lock";
const STATE: &str = "state.json";
const FLOOR: &str = "floor.json";
pub const POINTER: &str = "current";
pub const MANIFEST: &str = "manifest.json";
pub const SIGNATURE: &str = "manifest.json.sig";
pub const INDEX: &str = "index.json";
pub const TREE: &str = "tree";
pub const STAGING_PREFIX: &str = ".staging-";

/// A data directory opened for the update client.
#[derive(Debug)]
pub struct DataDir {
    pub(crate) root: Dir,
}

impl DataDir {
    /// Opens `path`. On Unix it is reached by a walk from `/` that follows
    /// links only in trusted directories, and it must itself be owned by
    /// root or the effective user and not writable by group or others;
    /// otherwise [`UpdateError::DataDirUntrusted`]. (The ancestor rules of
    /// `prx_sd_core::datadir` stay with the caller.)
    pub fn open(path: &Path) -> Result<Self, UpdateError> {
        fsx::open_data_dir(path)
            .map(|root| Self { root })
            .ok_or(UpdateError::DataDirUntrusted)
    }

    /// The physical path of the data directory.
    pub fn path(&self) -> &Path {
        self.root.path()
    }

    /// The path of an installed set's directory (for the engine's
    /// path-taking loaders; the set was checked by [`crate::open_current`]).
    pub fn set_path(&self, kind: SetKind, serial: Serial) -> PathBuf {
        self.root.path().join(SETS).join(kind.as_str()).join(serial.dir_name())
    }
}

/// `sets/` and its lock.
pub struct Store {
    pub sets: Dir,
}

impl Store {
    /// Opens `sets/`, creating it when missing.
    pub fn open(data_dir: &DataDir) -> Result<Self, UpdateError> {
        let sets = data_dir.root.ensure_dir(SETS)?;
        sets.set_public(true)?;
        Ok(Self { sets })
    }

    /// Opens `sets/` for reading; `None` when it does not exist.
    pub fn open_existing(data_dir: &DataDir) -> Result<Option<Self>, UpdateError> {
        Ok(data_dir.root.open_dir(SETS)?.map(|sets| Self { sets }))
    }

    /// Takes the exclusive lock `sets/.lock` without waiting
    /// ([`UpdateError::Busy`] when another process or thread holds it).
    pub fn lock(&self) -> Result<File, UpdateError> {
        let file = self.sets.open_lock(LOCK)?;
        match file.try_lock() {
            Ok(()) => Ok(file),
            Err(std::fs::TryLockError::WouldBlock) => Err(UpdateError::Busy),
            Err(std::fs::TryLockError::Error(e)) => Err(UpdateError::io(&e)),
        }
    }

    pub fn kind_dir(&self, kind: SetKind) -> Result<Dir, UpdateError> {
        let dir = self.sets.ensure_dir(kind.as_str())?;
        dir.set_public(true)?;
        Ok(dir)
    }

    pub fn kind_dir_existing(&self, kind: SetKind) -> Result<Option<Dir>, UpdateError> {
        Ok(self.sets.open_dir(kind.as_str())?)
    }

    /// Writes `state.json` and every kind's `floor.json`.
    pub fn save(&self, state: &State) -> Result<(), UpdateError> {
        self.sets.write_atomic(STATE, &state.to_json())?;
        for (kind, ks) in &state.kinds {
            self.kind_dir(*kind)?.write_atomic(FLOOR, &Floors::of(ks).to_json())?;
        }
        Ok(())
    }

    /// Reads the state, rebuilding it from `floor.json` and the sets on
    /// disk when it is missing or unreadable (6.2). Writes nothing.
    pub fn load(&self, crypto: &Crypto, keys: &Keyring, wall: DateTime<Utc>) -> Result<(State, bool), UpdateError> {
        match self.sets.read_capped(STATE, STATE_MAX) {
            Ok(Some(bytes)) => {
                if let Some(state) = State::from_json(&bytes) {
                    return Ok((state, false));
                }
                tracing::warn!("update state unreadable; rebuilding it from the sets on disk");
            }
            Ok(None) => {}
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                tracing::warn!("update state over its cap or not a file; rebuilding it");
            }
            Err(e) => return Err(UpdateError::io(&e)),
        }
        let mut state = State::default();
        let mut rebuilt = false;
        for kind in SetKind::RUN_ORDER {
            let Some(dir) = self.kind_dir_existing(kind)? else {
                continue;
            };
            rebuilt = true;
            state.kinds.insert(kind, rebuild_kind(&dir, kind, crypto, keys, wall)?);
        }
        Ok((state, rebuilt))
    }
}

fn rebuild_kind(
    dir: &Dir,
    kind: SetKind,
    crypto: &Crypto,
    keys: &Keyring,
    wall: DateTime<Utc>,
) -> Result<KindState, UpdateError> {
    let floors = dir
        .read_capped(FLOOR, STATE_MAX)
        .ok()
        .flatten()
        .and_then(|b| Floors::from_json(&b))
        .unwrap_or_default();
    let mut verified: Vec<VerifiedSet> = list_serials(dir)?
        .into_iter()
        .filter_map(|s| check_set(dir, kind, s, crypto, keys, None, None).ok())
        .collect();
    verified.sort_by_key(|v| std::cmp::Reverse(v.serial));
    let epoch_floor = floors
        .epoch_floor
        .into_iter()
        .chain(verified.iter().map(|v| v.epoch))
        .max();
    verified.retain(|v| epoch_floor.is_none_or(|f| v.epoch >= f));
    let mut ks = KindState {
        epoch_floor,
        blocked: floors.blocked.clone(),
        time_floor: floors.time_floor,
        ..KindState::default()
    };
    let newest = verified.first();
    ks.highest_accepted = floors.highest_accepted;
    ks.highest_digest = floors.highest_digest;
    if let Some(v) = newest
        && ks.highest_accepted.is_none_or(|h| v.serial > h)
    {
        ks.highest_accepted = Some(v.serial);
        ks.highest_digest = Some(v.digest);
    }
    if ks.time_floor.is_none()
        && let Some(v) = newest
    {
        ks.raise_time_floor(v.manifest.created, wall, v.epoch, true);
    }
    let pointer = read_pointer(dir).ok().flatten();
    if let Some(p) = pointer
        && let Some(v) = verified.iter().find(|v| v.serial == p)
    {
        ks.current = Some(v.serial);
        ks.current_epoch = Some(v.epoch);
    }
    ks.kept = verified
        .iter()
        .map(|v| v.serial)
        .filter(|s| Some(*s) != ks.current)
        .take(MAX_KEPT)
        .collect();
    Ok(ks)
}

/// The serials of the set directories of a kind.
pub fn list_serials(dir: &Dir) -> Result<Vec<Serial>, UpdateError> {
    Ok(dir.list()?.iter().filter_map(|n| Serial::parse_dir_name(n)).collect())
}

/// Why the pointer file was not usable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PointerInvalid;

/// Reads `sets/<kind>/current`: exactly 14 digits and LF naming a valid
/// serial. `Ok(None)` when absent.
pub fn read_pointer(dir: &Dir) -> Result<Option<Serial>, PointerInvalid> {
    let bytes = match dir.read_capped(POINTER, 16) {
        Ok(Some(b)) => b,
        Ok(None) => return Ok(None),
        Err(_) => return Err(PointerInvalid),
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| PointerInvalid)?;
    let digits = text.strip_suffix('\n').ok_or(PointerInvalid)?;
    Serial::parse_dir_name(digits).map(Some).ok_or(PointerInvalid)
}

/// Writes the pointer by temporary file, `fsync`, rename, `fsync` (6.3).
pub fn write_pointer(dir: &Dir, serial: Serial) -> Result<(), UpdateError> {
    Ok(dir.write_atomic(POINTER, format!("{}\n", serial.dir_name()).as_bytes())?)
}

/// Removes the pointer (no set installed).
pub fn remove_pointer(dir: &Dir) -> Result<(), UpdateError> {
    if dir.entry(POINTER)? == Entry::Missing {
        return Ok(());
    }
    dir.remove_file(POINTER)?;
    Ok(dir.sync()?)
}

/// An installed set that passed the checks of 6.9.
#[derive(Debug)]
pub struct VerifiedSet {
    pub serial: Serial,
    pub manifest: Manifest,
    pub manifest_bytes: Vec<u8>,
    pub key_id: KeyId,
    pub epoch: u32,
    pub digest: [u8; 32],
    pub dir: Dir,
}

/// Why an installed set failed 6.9.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckFail {
    Missing,
    Unreadable,
    Signature,
    Retired,
    Manifest,
    Index,
    Files,
    Digest,
}

/// Checks the installed set `<serial>/` of `kind` (6.9): signature with
/// today's keys, epoch at or above `epoch_floor`, manifest kind and serial,
/// index digest and parse, every file present as a regular file with its
/// size, and for `trust-data` and `models/model-rules/` its SHA-256. With
/// `expect_digest`, the set identity must equal it.
pub fn check_set(
    kind_dir: &Dir,
    kind: SetKind,
    serial: Serial,
    crypto: &Crypto,
    keys: &Keyring,
    epoch_floor: Option<u32>,
    expect_digest: Option<[u8; 32]>,
) -> Result<VerifiedSet, CheckFail> {
    let limits = kind.limits();
    let dir = kind_dir
        .open_dir(&serial.dir_name())
        .map_err(|_| CheckFail::Unreadable)?
        .ok_or(CheckFail::Missing)?;
    let manifest_bytes = dir
        .read_capped(MANIFEST, limits.manifest)
        .ok()
        .flatten()
        .ok_or(CheckFail::Unreadable)?;
    let sig = dir
        .read_capped(SIGNATURE, limits.signature)
        .ok()
        .flatten()
        .ok_or(CheckFail::Signature)?;
    let key_id = keys
        .pinned()
        .verify_signed_file(crypto, kind.label(), &manifest_bytes, &sig)
        .map_err(|_| CheckFail::Signature)?;
    let (_, epoch) = keys.epoch_of(&key_id).ok_or(CheckFail::Signature)?;
    if epoch_floor.is_some_and(|f| epoch < f) {
        return Err(CheckFail::Retired);
    }
    let manifest = Manifest::parse(&manifest_bytes, kind).map_err(|_| CheckFail::Manifest)?;
    if manifest.serial != serial {
        return Err(CheckFail::Manifest);
    }
    let index_bytes = dir
        .read_capped(INDEX, limits.index_decompressed)
        .ok()
        .flatten()
        .ok_or(CheckFail::Index)?;
    let digest = crypto
        .hash_labeled(HashLabel::Index, &index_bytes)
        .map_err(|_| CheckFail::Index)?;
    if digest != manifest.index.digest || expect_digest.is_some_and(|d| d != digest) {
        return Err(CheckFail::Digest);
    }
    let index = Index::parse(&index_bytes, &manifest).map_err(|_| CheckFail::Index)?;
    let tree = dir
        .open_dir(TREE)
        .map_err(|_| CheckFail::Files)?
        .ok_or(CheckFail::Files)?;
    check_files(&tree, kind, &index)?;
    Ok(VerifiedSet {
        serial,
        manifest,
        manifest_bytes,
        key_id,
        epoch,
        digest,
        dir,
    })
}

fn check_files(tree: &Dir, kind: SetKind, index: &Index) -> Result<(), CheckFail> {
    let mut cached: Option<(String, Dir)> = None;
    for (path, entry) in &index.files {
        let (parent, name) = path.rsplit_once('/').ok_or(CheckFail::Files)?;
        let reuse = cached.as_ref().is_some_and(|(p, _)| p == parent);
        if !reuse {
            let dir = tree.open_path(parent).ok().flatten().ok_or(CheckFail::Files)?;
            cached = Some((parent.to_string(), dir));
        }
        let Some((_, dir)) = cached.as_ref() else {
            return Err(CheckFail::Files);
        };
        match dir.entry(name) {
            Ok(Entry::File { size }) if size == entry.size => {}
            _ => return Err(CheckFail::Files),
        }
        if kind.rehash_at_open(path) {
            let file = dir.open_read(name).ok().flatten().ok_or(CheckFail::Files)?;
            if hash_file(file).ok_or(CheckFail::Files)? != entry.sha256 {
                return Err(CheckFail::Files);
            }
        }
    }
    Ok(())
}

/// Plain SHA-256 of a whole file.
pub fn hash_file(mut file: File) -> Option<[u8; 32]> {
    use std::io::Read as _;
    let mut hasher = Hasher::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(buf.get(..n)?);
    }
    hasher.finish().ok()
}

/// Commits an `update` or `reinstall` (6.4 step 18).
pub fn commit_install(ks: &mut KindState, p: &Pending, created: DateTime<Utc>, wall: DateTime<Utc>) {
    let advance = ks.epoch_floor.is_some_and(|f| p.epoch > f);
    if let Some(prev) = p.previous_current
        && prev != p.serial
    {
        ks.kept.retain(|k| *k != prev);
        ks.kept.insert(0, prev);
    }
    ks.kept.retain(|k| *k != p.serial);
    ks.kept.truncate(MAX_KEPT);
    ks.blocked.retain(|b| *b != p.serial);
    ks.current = Some(p.serial);
    ks.current_epoch = Some(p.epoch);
    if advance || ks.highest_accepted.is_none_or(|h| p.serial >= h) {
        ks.highest_accepted = Some(p.serial);
        ks.highest_digest = Some(p.digest);
    }
    ks.epoch_floor = Some(ks.epoch_floor.map_or(p.epoch, |f| f.max(p.epoch)));
    ks.raise_time_floor(created, wall, p.epoch, advance);
    ks.pending = None;
    ks.last_success = Some(wall);
}

/// Commits a rollback (6.7): floors and the time floor unchanged.
pub fn commit_rollback(ks: &mut KindState, p: &Pending) {
    ks.current = Some(p.serial);
    ks.current_epoch = Some(p.epoch);
    ks.kept.retain(|k| *k != p.serial);
    if p.force {
        ks.blocked.retain(|b| *b != p.serial);
    }
    if let Some(prev) = p.previous_current
        && prev != p.serial
    {
        ks.block(prev);
        ks.kept.retain(|k| *k != prev);
        ks.kept.insert(0, prev);
    }
    ks.kept.truncate(MAX_KEPT);
    ks.pending = None;
}

/// Crash recovery and the open fallback for every kind (6.6), under the
/// lock. Completes or abandons a pending operation; a pointer that names
/// anything but the state's current set, or a current set that fails 6.9,
/// goes to the fallback (previous set, then `kept`, newest first, else no
/// set) and raises [`Warning::SetUnverified`]. Never deletes a directory
/// named by `current`, `kept`, `previous_current`, or by `pending.serial`
/// unless the abandoned operation is an `update`.
pub fn recover(
    store: &Store,
    state: &mut State,
    crypto: &Crypto,
    keys: &Keyring,
    wall: DateTime<Utc>,
) -> Result<Vec<Warning>, UpdateError> {
    let mut warnings = Vec::new();
    let mut changed = false;
    for kind in SetKind::RUN_ORDER {
        let Some(dir) = store.kind_dir_existing(kind)? else {
            continue;
        };
        let pointer = read_pointer(&dir);
        let mut ks = state.kind(kind);
        if let Some(p) = ks.pending.clone() {
            changed = true;
            let named = if pointer == Ok(Some(p.serial)) {
                check_set(&dir, kind, p.serial, crypto, keys, ks.epoch_floor, Some(p.digest)).ok()
            } else {
                None
            };
            if let Some(set) = named {
                match p.op {
                    Op::Update | Op::Reinstall => commit_install(&mut ks, &p, set.manifest.created, wall),
                    Op::Rollback => commit_rollback(&mut ks, &p),
                }
                tracing::info!(kind = %kind, serial = %p.serial, "recovery completed an interrupted switch");
                state.kinds.insert(kind, ks);
                continue;
            }
            if pointer == Ok(p.previous_current) {
                if p.op == Op::Update
                    && !ks.kept.contains(&p.serial)
                    && !ks.blocked.contains(&p.serial)
                    && p.previous_current != Some(p.serial)
                    && let Err(e) = dir.remove_tree(&p.serial.dir_name())
                {
                    tracing::warn!(kind = %kind, error = %e, "recovery could not remove an abandoned set");
                }
                ks.pending = None;
                tracing::info!(kind = %kind, serial = %p.serial, "recovery abandoned an interrupted switch");
                state.kinds.insert(kind, ks);
                continue;
            }
            ks.pending = None;
            if p.op == Op::Rollback {
                // The pointer names neither set. The rollback's target is
                // the user's choice and completes when it verifies; the set
                // rolled back from is blocked and never offered (audit M1).
                let target = check_set(&dir, kind, p.serial, crypto, keys, ks.epoch_floor, Some(p.digest));
                if target.is_ok() && (p.force || !ks.blocked.contains(&p.serial)) {
                    write_pointer(&dir, p.serial)?;
                    commit_rollback(&mut ks, &p);
                    tracing::info!(kind = %kind, serial = %p.serial, "recovery completed an interrupted rollback");
                    state.kinds.insert(kind, ks);
                    continue;
                }
                if let Some(prev) = p.previous_current
                    && prev != p.serial
                {
                    ks.block(prev);
                }
            }
            let first = if p.op == Op::Rollback { None } else { p.previous_current };
            fallback(&dir, kind, &mut ks, first, crypto, keys)?;
            warnings.push(Warning::SetUnverified { kind });
            state.kinds.insert(kind, ks);
            continue;
        }
        let current_ok = match (pointer, ks.current) {
            (Ok(None), None) => true,
            (Ok(Some(p)), Some(c)) if p == c => check_set(&dir, kind, c, crypto, keys, ks.epoch_floor, None).is_ok(),
            _ => false,
        };
        if !current_ok {
            changed = true;
            let previous = ks.current;
            fallback(&dir, kind, &mut ks, previous, crypto, keys)?;
            warnings.push(Warning::SetUnverified { kind });
            state.kinds.insert(kind, ks);
        }
    }
    if changed {
        store.save(state)?;
    }
    Ok(warnings)
}

/// The fallback candidates of 6.9 in order: `first`, then the `kept` sets
/// newest first. A serial in `blocked` is never a candidate (6.7: a set
/// rolled back from comes back only with `--force`; audit M1) unless it is
/// `forced`; `skip` and duplicates are left out.
pub fn fallback_candidates(
    ks: &KindState,
    first: Option<Serial>,
    skip: &[Serial],
    forced: Option<Serial>,
) -> Vec<Serial> {
    let mut kept = ks.kept.clone();
    kept.sort_by(|a, b| b.cmp(a));
    let mut out: Vec<Serial> = Vec::new();
    for serial in first.into_iter().chain(kept) {
        let blocked = ks.blocked.contains(&serial) && forced != Some(serial);
        if blocked || skip.contains(&serial) || out.contains(&serial) {
            continue;
        }
        out.push(serial);
    }
    out
}

/// The open fallback of 6.9 for a store: the first of
/// [`fallback_candidates`] that passes 6.9 becomes current, and the pointer
/// is rewritten to it; with none, the pointer is removed and the kind runs
/// on the built-in tier.
fn fallback(
    dir: &Dir,
    kind: SetKind,
    ks: &mut KindState,
    first: Option<Serial>,
    crypto: &Crypto,
    keys: &Keyring,
) -> Result<(), UpdateError> {
    for serial in fallback_candidates(ks, first, &[], None) {
        if let Ok(set) = check_set(dir, kind, serial, crypto, keys, ks.epoch_floor, None) {
            write_pointer(dir, serial)?;
            ks.current = Some(serial);
            ks.current_epoch = Some(set.epoch);
            ks.kept.retain(|k| *k != serial);
            tracing::warn!(kind = %kind, serial = %serial, "installed set unverified; fell back to an earlier set");
            return Ok(());
        }
    }
    remove_pointer(dir)?;
    ks.current = None;
    ks.current_epoch = None;
    tracing::warn!(kind = %kind, "installed set unverified; running on the built-in tier");
    Ok(())
}

/// Deletes set directories other than `current` and `kept` (6.4 step 19).
/// Failures are logged; they never fail the update.
pub fn prune(dir: &Dir, ks: &KindState) {
    let Ok(serials) = list_serials(dir) else {
        return;
    };
    for serial in serials {
        if Some(serial) == ks.current || ks.kept.contains(&serial) {
            continue;
        }
        if let Err(e) = dir.remove_tree(&serial.dir_name()) {
            tracing::warn!(serial = %serial, error = %e, "could not prune an old set");
        }
    }
}

/// Removes leftover staging directories owned by this user (6.4, before
/// step 1), under the lock.
pub fn remove_staging_leftovers(store: &Store) {
    for kind in SetKind::RUN_ORDER {
        let Ok(Some(dir)) = store.kind_dir_existing(kind) else {
            continue;
        };
        let Ok(names) = dir.list() else { continue };
        for name in names.iter().filter(|n| n.starts_with(STAGING_PREFIX)) {
            // `open_dir` refuses a link, a non-directory and a directory not
            // owned by this user (or root).
            if let Ok(Some(_)) = dir.open_dir(name)
                && let Err(e) = dir.remove_tree(name)
            {
                tracing::warn!(error = %e, "could not remove a leftover staging directory");
            }
        }
    }
}
