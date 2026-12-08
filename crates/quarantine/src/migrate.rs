//! Migration of crypto-v1 entries (metadata formats 1 and 2) to format 3
//! (P010 C0 design 4.5), one entry at a time under the vault lock.
//!
//! Invariants:
//!
//! - I1: `<id>.enc` is unlinked only after `<id>.e3` was written and synced,
//!   its directory entry made durable, and the file decrypted completely
//!   under the reader rules with the bound SHA-256.
//! - I2: from the record switch until the removal of `<id>.enc` is durable,
//!   the record carries `migrated_from.nonce`, so whenever a `.enc` exists
//!   some record holds the nonce that decrypts it.
//! - I3: a step that depends on a write in the other directory waits for
//!   that directory's durable sync first.
//! - I4: a failure before the record switch removes this run's `.e3` and
//!   leaves the entry as it was; a failure after it stops in a state of the
//!   recovery table, never repairing forward without verification.
//!
//! Every step ends at a test hook ([`Hook::Migrate`]); an error injected
//! there stops the run without any cleanup, as a crash would.

use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use prx_sd_safefs::hook::{Hook, MigrateStep, hook};

#[cfg(not(unix))]
use crate::path_fallback::{Area, Opened, lock_unavailable};
#[cfg(unix)]
use crate::store::{Area, Opened, lock_unavailable};
use crate::vault::{
    CryptoSection, MAX_ENCRYPTED_LEN, MAX_META_LEN, META_FORMAT_VERSION, MigratedFrom, Quarantine, QuarantineId,
    QuarantineMeta, RecordCrypto, decrypt_failed_or_missing, e3_name, enc_name, meta_name, record_crypto,
};
use crate::{crypto_v2, legacy_v1};

/// Options of [`Quarantine::migrate_with`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct MigrateOptions {
    /// The root service's background run: it does not run at all when the
    /// vault lock is unavailable (a foreground run proceeds with a warning).
    pub background: bool,
    /// Pause after an entry the run worked on (any outcome but
    /// [`EntryOutcome::Current`]), with the lock released; an entry that
    /// is already current costs no pause.
    pub pause: Duration,
}

impl MigrateOptions {
    /// A foreground run (`sd quarantine migrate`): no pause, and without a
    /// lock on file systems that offer none.
    pub const fn new() -> Self {
        Self {
            background: false,
            pause: Duration::ZERO,
        }
    }

    /// The root service's background run: the lock is required, and at
    /// most one entry is migrated per second.
    pub const fn background() -> Self {
        Self {
            background: true,
            pause: Duration::from_secs(1),
        }
    }
}

/// What a migration did with one entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EntryOutcome {
    /// The entry was resealed, or its migration finished: now a format-3
    /// entry without a legacy file (state R7).
    Migrated,
    /// Already a format-3 entry without a legacy file; nothing to do.
    Current,
    /// A format-3 entry whose `.e3` verified; a stray legacy `.enc` next to
    /// it was removed (state R6).
    StrayLegacyRemoved,
    /// The entry was left as it is, in a state every reader handles.
    Kept(KeptReason),
}

/// Why a migration left an entry as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeptReason {
    /// A durable directory sync failed (some FUSE and network file
    /// systems refuse it); the entry stays a crypto-v1 entry or an
    /// incomplete migration, restorable by this release.
    Durability,
    /// The legacy ciphertext did not decrypt to the recorded SHA-256, or
    /// the new ciphertext did not verify; nothing was removed.
    Corrupt,
    /// The ciphertext the record needs is missing, or the `.e3` of a
    /// format-3 record with a stray legacy file does not verify (the legacy
    /// file is kept).
    Damaged,
    /// A file changed while the entry was migrated; the next run converges
    /// it.
    Changed,
    /// The record is in a format this version does not read.
    Unsupported,
    /// Another I/O error; the next run converges the entry.
    Io,
    /// A background run found the vault lock held by another process for
    /// the whole bounded retry; the entry was not looked at and the next
    /// run takes it up (P010 C0 design 4.5, Amendment C2-MF1).
    Locked,
}

/// The result of a migration run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct MigrateReport {
    /// Every entry the run looked at, in the order it did.
    pub entries: Vec<(QuarantineId, EntryOutcome)>,
    /// A background run did not start, or stopped, because the vault lock
    /// is unavailable on this file system.
    pub lock_unavailable: bool,
    /// The run was cancelled between two entries; the entries not listed
    /// were not looked at and are left as they were.
    pub cancelled: bool,
}

/// Progress of a migration run, reported after each entry
/// ([`Quarantine::migrate_observed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MigrateProgress {
    /// Entries looked at so far, this one included.
    pub done: usize,
    /// Records the run found when it started.
    pub total: usize,
    /// The entry just looked at.
    pub id: QuarantineId,
    /// What the run did with it.
    pub outcome: EntryOutcome,
}

/// A migration refused before any entry was looked at.
///
/// Returned inside the [`anyhow::Error`] of [`Quarantine::migrate_with`];
/// callers recover it with `err.downcast_ref::<MigrateDenied>()`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MigrateDenied {
    /// The process with effective uid `euid` is not the vault's owner:
    /// root migrates only a vault it trusts as a whole, any other process
    /// only a vault whose single owner it is (P002 1e rules, P010 C0 design
    /// 4.5 with Amendment C2-MF1). `owner` is the vault directory's owner;
    /// `path` the vault directory.
    NotOwner { path: PathBuf, owner: u32, euid: u32 },
}

impl fmt::Display for MigrateDenied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotOwner { path, owner, euid } => write!(
                f,
                "not migrated: only the vault's owner (uid {owner}, with the vault, its metadata directory and key owned by it and writable by nobody else) migrates it, this process runs as uid {euid}: {}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for MigrateDenied {}

/// Granularity of the pause between two entries, so that a cancellation
/// is seen within it.
const PAUSE_SLICE: Duration = Duration::from_millis(50);

/// Sleep for `pause` unless `cancel` is set first; true when cancelled.
fn pause_unless_cancelled(pause: Duration, cancel: &AtomicBool) -> bool {
    let end = Instant::now() + pause;
    loop {
        if cancel.load(Ordering::SeqCst) {
            return true;
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        std::thread::sleep(left.min(PAUSE_SLICE));
    }
}

impl MigrateReport {
    /// Entries resealed or finished in this run.
    pub fn migrated(&self) -> usize {
        self.count(|o| o == EntryOutcome::Migrated)
    }

    /// Entries left as they are.
    pub fn kept(&self) -> usize {
        self.count(|o| matches!(o, EntryOutcome::Kept(_)))
    }

    fn count(&self, f: impl Fn(EntryOutcome) -> bool) -> usize {
        self.entries.iter().filter(|(_, o)| f(*o)).count()
    }
}

/// Why the migration of one entry stopped early.
enum Stop {
    /// A test hook simulated a crash: the whole run stops at once.
    Crash(anyhow::Error),
    /// The entry is left in a recoverable state.
    Kept(KeptReason),
}

type Step<T> = std::result::Result<T, Stop>;

/// The hook after `step`; an error simulates a crash there.
fn after(step: MigrateStep) -> Step<()> {
    hook(Hook::Migrate(step))
        .map_err(|e| Stop::Crash(anyhow::Error::new(e).context(format!("vault migration stopped after step {step:?}"))))
}

/// Log `err` for entry `id` and keep the entry for `reason`.
fn kept(id: QuarantineId, reason: KeptReason, what: &'static str) -> impl FnOnce(anyhow::Error) -> Stop {
    move |err| {
        tracing::warn!(id = %id, reason = ?reason, error = %format!("{err:#}"), "vault migration: {what}");
        Stop::Kept(reason)
    }
}

/// Keep entry `id` for `reason` without an underlying error.
fn keep(id: QuarantineId, reason: KeptReason, what: &'static str) -> Stop {
    tracing::warn!(id = %id, reason = ?reason, "vault migration: {what}");
    Stop::Kept(reason)
}

impl Quarantine {
    /// Reseal every crypto-v1 entry as a format-3 entry and converge every
    /// incomplete migration ([`MigrateOptions::new`]; P010 C0 design 4.5).
    ///
    /// Only the vault's owner migrates it (as root, only a root-owned vault).
    /// An entry is never lost and never left half-written as valid: see the
    /// module documentation for the invariants. The result lists what
    /// happened to each entry.
    pub fn migrate(&self) -> Result<MigrateReport> {
        self.migrate_with(MigrateOptions::new())
    }

    /// [`Self::migrate`] with `options`.
    pub fn migrate_with(&self, options: MigrateOptions) -> Result<MigrateReport> {
        self.migrate_observed(options, &AtomicBool::new(false), &mut |_| {})
    }

    /// [`Self::migrate_with`], calling `progress` after each entry and
    /// stopping between two entries once `cancel` is set (an entry in
    /// progress is always finished or left in a recoverable state first;
    /// a pause between entries ends early). A cancelled run returns its
    /// report with `cancelled` set. A refusal by the owner rule is a
    /// [`MigrateDenied`] in the error.
    pub fn migrate_observed(
        &self,
        options: MigrateOptions,
        cancel: &AtomicBool,
        progress: &mut dyn FnMut(&MigrateProgress),
    ) -> Result<MigrateReport> {
        self.check_migrate_owner()?;
        let mut report = MigrateReport::default();
        let mut warned = false;
        let ids = self.record_ids()?;
        let total = ids.len();
        let mut worked = false;
        for (n, id) in ids.into_iter().enumerate() {
            let cancelled = if worked && !options.pause.is_zero() {
                pause_unless_cancelled(options.pause, cancel)
            } else {
                cancel.load(Ordering::SeqCst)
            };
            if cancelled {
                tracing::info!(vault = ?self.store.path(), done = n, total, "vault migration cancelled");
                report.cancelled = true;
                return Ok(report);
            }
            // A background run never waits for the lock: the bounded
            // non-blocking retry (Amendment C2-MF1, Lead decision for the
            // root service); a foreground run waits.
            let attempt = if options.background {
                self.lock_without_waiting()
            } else {
                self.lock()
            };
            let lock = match attempt {
                Ok(lock) => Some(lock),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    tracing::info!(id = %id, error = %e, "vault migration: entry skipped, the vault lock is held");
                    let outcome = EntryOutcome::Kept(KeptReason::Locked);
                    worked = true;
                    report.entries.push((id, outcome));
                    progress(&MigrateProgress {
                        done: n + 1,
                        total,
                        id,
                        outcome,
                    });
                    continue;
                }
                Err(e) if lock_unavailable(&e) && options.background => {
                    tracing::warn!(vault = ?self.store.path(), error = %e, "vault lock unavailable; background migration not run");
                    report.lock_unavailable = true;
                    return Ok(report);
                }
                Err(e) if lock_unavailable(&e) => {
                    if !warned {
                        tracing::warn!(vault = ?self.store.path(), error = %e, "vault lock unavailable on this file system; migrating without it");
                        warned = true;
                    }
                    None
                }
                Err(e) => {
                    return Err(
                        anyhow::Error::new(e).context(format!("failed to lock vault: {}", self.store.path().display()))
                    );
                }
            };
            let outcome = match self.migrate_entry(id) {
                Ok(outcome) => outcome,
                Err(Stop::Kept(reason)) => EntryOutcome::Kept(reason),
                Err(Stop::Crash(e)) => return Err(e),
            };
            drop(lock);
            worked = outcome != EntryOutcome::Current;
            report.entries.push((id, outcome));
            progress(&MigrateProgress {
                done: n + 1,
                total,
                id,
                outcome,
            });
        }
        tracing::info!(
            vault = ?self.store.path(),
            migrated = report.migrated(),
            kept = report.kept(),
            "vault migration finished"
        );
        Ok(report)
    }

    /// Only the vault's owner migrates it (P002 1e rules, P010 C0 design
    /// 4.5 with Amendment C2-MF1): root only a vault it trusts as a whole,
    /// `meta/` and the key included; any other process only a vault whose
    /// single owner it is ([`crate::store::migrate_permitted`]).
    fn check_migrate_owner(&self) -> Result<()> {
        #[cfg(unix)]
        {
            let euid = crate::vault::rule_euid();
            let facts = self.store.owner_facts();
            if !crate::store::migrate_permitted(euid, facts) {
                return Err(anyhow::Error::new(MigrateDenied::NotOwner {
                    path: self.store.path().to_path_buf(),
                    owner: facts.vault.uid,
                    euid,
                }));
            }
        }
        Ok(())
    }

    /// The ids of the records in `meta/` (canonical `<uuid>.json` names).
    fn record_ids(&self) -> Result<Vec<QuarantineId>> {
        let (names, _) = self.store.names(Area::Meta, usize::MAX)?;
        let mut ids: Vec<QuarantineId> = names
            .iter()
            .filter_map(|name| {
                let stem = name.strip_suffix(".json")?;
                let id = stem.parse::<QuarantineId>().ok()?;
                (id.hyphenated().to_string() == stem).then_some(id)
            })
            .collect();
        ids.sort_unstable();
        Ok(ids)
    }

    /// M0: classify entry `id` by the recovery table and act on it.
    fn migrate_entry(&self, id: QuarantineId) -> Step<EntryOutcome> {
        let meta = self
            .load_meta(id, MAX_META_LEN)
            .map_err(kept(id, KeptReason::Unsupported, "record unreadable"))?;
        let Ok(rules) = record_crypto(&meta) else {
            return Err(keep(
                id,
                KeptReason::Unsupported,
                "record format not read by this version",
            ));
        };
        let enc = self.store.open_regular(Area::Vault, &enc_name(id)).map_err(kept(
            id,
            KeptReason::Damaged,
            "legacy ciphertext unusable",
        ))?;
        let e3_present = self
            .store
            .regular_len(Area::Vault, &e3_name(id))
            .map_err(kept(id, KeptReason::Io, "failed to inspect the ciphertext"))?
            .is_some();
        after(MigrateStep::Classified)?;
        match (rules, enc) {
            // R1, R2.
            (RecordCrypto::V1 { nonce }, Some(enc)) => {
                let from = MigratedFrom {
                    format_version: meta.format_version,
                    nonce,
                };
                self.reseal(id, &meta, from, &enc, e3_present)
            }
            (RecordCrypto::V1 { .. }, None) => Err(keep(id, KeptReason::Damaged, "legacy ciphertext missing")),
            // R3, R4.
            (
                RecordCrypto::V3 {
                    entry_salt,
                    legacy: Some(from),
                },
                Some(enc),
            ) => {
                if e3_present && let Some(e3) = self.verified_e3(id, &meta, &entry_salt)? {
                    return self.finish(id, &meta, &enc, &e3.file);
                }
                self.reseal(id, &meta, from, &enc, e3_present)
            }
            // R5.
            (RecordCrypto::V3 { legacy: Some(_), .. }, None) => self.drop_migrated_from(id, &meta),
            // R6.
            (
                RecordCrypto::V3 {
                    entry_salt,
                    legacy: None,
                },
                Some(enc),
            ) => {
                if self.verified_e3(id, &meta, &entry_salt)?.is_none() {
                    return Err(keep(
                        id,
                        KeptReason::Damaged,
                        "ciphertext invalid; stray legacy file kept",
                    ));
                }
                // I3a: the format-3 record is durable before the legacy
                // file goes (Amendment C2-MF1).
                self.sync_meta(id)?;
                self.remove_legacy(id, &enc)?;
                Ok(EntryOutcome::StrayLegacyRemoved)
            }
            // R7, R8.
            (RecordCrypto::V3 { legacy: None, .. }, None) if e3_present => Ok(EntryOutcome::Current),
            (RecordCrypto::V3 { legacy: None, .. }, None) => Err(keep(id, KeptReason::Damaged, "ciphertext missing")),
        }
    }

    /// `<id>.e3` opened by name when it decrypts completely under the
    /// reader rules with the record's SHA-256; `None` when it is missing or
    /// refused.
    fn verified_e3(&self, id: QuarantineId, meta: &QuarantineMeta, entry_salt: &[u8; 32]) -> Step<Option<Opened>> {
        let Some(opened) = self.store.open_regular(Area::Vault, &e3_name(id)).map_err(kept(
            id,
            KeptReason::Damaged,
            "ciphertext unusable",
        ))?
        else {
            return Ok(None);
        };
        match self.open_v3_from(id, meta, entry_salt, &opened.file, opened.len) {
            Ok(_) => Ok(Some(opened)),
            Err(e) if decrypt_failed_or_missing(&e) => {
                tracing::warn!(id = %id, error = %format!("{e:#}"), "vault migration: ciphertext does not verify");
                Ok(None)
            }
            Err(e) => Err(kept(id, KeptReason::Io, "failed to verify the ciphertext")(e)),
        }
    }

    /// M1 to M5 from the legacy ciphertext `enc` with the parameters `from`,
    /// then M6 to M8. `base` is the current record (format 1, 2, or 3 with
    /// `migrated_from`); `e3_present` says a stray `<id>.e3` is removed in
    /// M2.
    fn reseal(
        &self,
        id: QuarantineId,
        base: &QuarantineMeta,
        from: MigratedFrom,
        enc: &Opened,
        e3_present: bool,
    ) -> Step<EntryOutcome> {
        // M1: the legacy ciphertext from the held descriptor.
        let data =
            read_legacy(enc, base.file_size).map_err(kept(id, KeptReason::Corrupt, "legacy ciphertext unreadable"))?;
        let plaintext = legacy_v1::decrypt(self.store.key(), &from.nonce, data, &base.sha256).map_err(kept(
            id,
            KeptReason::Corrupt,
            "legacy ciphertext does not decrypt to the recorded content",
        ))?;
        after(MigrateStep::LegacyVerified)?;

        // M2: remove a stray `.e3`, then write the new one with a fresh salt.
        if e3_present {
            self.remove_stray_e3(id)?;
        }
        let salt = crypto_v2::fresh_salt().map_err(kept(id, KeptReason::Io, "no entry salt"))?;
        let record = QuarantineMeta {
            nonce: None,
            format_version: META_FORMAT_VERSION,
            crypto: Some(CryptoSection::new(salt)),
            migrated_from: Some(from),
            ..base.clone()
        };
        let (json, params) =
            self.seal_record(id, &record)
                .map_err(kept(id, KeptReason::Io, "failed to build the new record"))?;
        let e3 = self
            .store
            .create_with(Area::Vault, &e3_name(id), |file| {
                let mut out = file;
                crypto_v2::seal_into(&mut out, &params.entry, &params.bound, &plaintext)
            })
            .map_err(kept(id, KeptReason::Io, "failed to write the new ciphertext"))?;
        drop(plaintext);
        after(MigrateStep::CiphertextWritten)?;

        // M3: the new name is durable before anything depends on it (I1, I3).
        if let Err(e) = self.store.sync_durable(Area::Vault) {
            self.store.discard(&e3);
            return Err(kept(id, KeptReason::Durability, "vault directory sync failed")(
                e.into(),
            ));
        }
        after(MigrateStep::VaultSynced)?;

        // M4: open by name, same file as written, decrypts completely.
        let parsed: QuarantineMeta = match serde_json::from_slice(&json) {
            Ok(parsed) => parsed,
            Err(e) => {
                self.store.discard(&e3);
                return Err(kept(id, KeptReason::Io, "new record does not parse")(e.into()));
            }
        };
        if let Err(e) = self.verify_written(id, &parsed, &salt, e3.file()) {
            self.store.discard(&e3);
            return Err(kept(id, KeptReason::Corrupt, "new ciphertext does not verify")(e));
        }
        after(MigrateStep::CiphertextVerified)?;

        // M5: the atomic record switch; the new record keeps the legacy
        // nonce until the legacy file is gone (I2).
        if let Err(e) = self.store.replace_record(&meta_name(id), &json) {
            self.store.discard(&e3);
            return Err(kept(id, KeptReason::Io, "failed to switch the record")(e));
        }
        self.store
            .sync_durable(Area::Meta)
            .map_err(|e| kept(id, KeptReason::Durability, "metadata directory sync failed")(e.into()))?;
        after(MigrateStep::RecordSwitched)?;

        self.finish(id, &parsed, enc, e3.file())
    }

    /// M2: remove a stray `<id>.e3` while it is the file that was opened.
    fn remove_stray_e3(&self, id: QuarantineId) -> Step<()> {
        let stray = self.store.open_regular(Area::Vault, &e3_name(id)).map_err(kept(
            id,
            KeptReason::Damaged,
            "stray ciphertext unusable",
        ))?;
        if let Some(stray) = stray {
            self.store
                .unlink_if_same(Area::Vault, &e3_name(id), &stray.file)
                .map_err(kept(id, KeptReason::Io, "failed to remove the stray ciphertext"))?;
        }
        Ok(())
    }

    /// M4: `<id>.e3` opened again by name is the written file (compared on a
    /// fresh `fstat` of both, P002 1e 15.4a step 5) and decrypts completely.
    fn verify_written(&self, id: QuarantineId, parsed: &QuarantineMeta, salt: &[u8; 32], written: &File) -> Result<()> {
        let opened = self
            .store
            .open_regular(Area::Vault, &e3_name(id))?
            .context("new ciphertext missing")?;
        if !self.store.same_file(&opened.file, written)? {
            anyhow::bail!("new ciphertext was replaced");
        }
        self.open_v3_from(id, parsed, salt, &opened.file, opened.len)
            .map(|_| ())
    }

    /// M6 to M8 for the switched record `meta`, whose verified ciphertext is
    /// `e3` and whose legacy ciphertext is `enc`.
    fn finish(&self, id: QuarantineId, meta: &QuarantineMeta, enc: &Opened, e3: &File) -> Step<EntryOutcome> {
        // M6, I3a (Amendment C2-MF1): the format-3 record is durable before
        // anything relies on it. Redundant right after a fresh M5; required
        // when a resumed run read the record from disk (R3), where it may be
        // a rename whose meta sync failed or never ran.
        self.sync_meta(id)?;
        // M6: the verified ciphertext is still at its name, at its length.
        //
        // Accepted risk on Windows (P010 C0 design 4.6, Amendment C2-MF1,
        // under 2.8): there the `same_file` checks of M4, M6 and M7 compare
        // size only, so a same-size swap of `<id>.e3` or `<id>.enc` between
        // M4 and M7 by someone who can write the vault is not detected and
        // can lose that entry. Restore is refused on Windows, and that actor
        // already holds the vault and its key.
        let len = self.store.len_if_same(Area::Vault, &e3_name(id), e3).map_err(kept(
            id,
            KeptReason::Io,
            "failed to inspect the ciphertext",
        ))?;
        if len.is_none() || len != crypto_v2::sealed_len(meta.file_size) {
            return Err(keep(
                id,
                KeptReason::Changed,
                "ciphertext changed before the legacy file was removed",
            ));
        }
        after(MigrateStep::PreDeleteChecked)?;

        // M7.
        self.remove_legacy(id, enc)?;
        after(MigrateStep::LegacyRemoved)?;

        // M8.
        self.drop_migrated_from(id, meta)
    }

    /// A durable sync of `meta/`; its failure keeps the entry
    /// (`Kept(Durability)`, I3a).
    fn sync_meta(&self, id: QuarantineId) -> Step<()> {
        self.store
            .sync_durable(Area::Meta)
            .map_err(|e| kept(id, KeptReason::Durability, "metadata directory sync failed")(e.into()))
    }

    /// Unlink `<id>.enc` while it is `enc`, then sync the vault directory.
    fn remove_legacy(&self, id: QuarantineId, enc: &Opened) -> Step<()> {
        let removed = self
            .store
            .unlink_if_same(Area::Vault, &enc_name(id), &enc.file)
            .map_err(kept(id, KeptReason::Io, "failed to remove the legacy ciphertext"))?;
        if !removed {
            return Err(keep(id, KeptReason::Changed, "legacy ciphertext changed; left"));
        }
        self.store
            .sync_durable(Area::Vault)
            .map_err(|e| kept(id, KeptReason::Durability, "vault directory sync failed")(e.into()))
    }

    /// M8: rewrite the record without `migrated_from`.
    fn drop_migrated_from(&self, id: QuarantineId, meta: &QuarantineMeta) -> Step<EntryOutcome> {
        let record = QuarantineMeta {
            migrated_from: None,
            ..meta.clone()
        };
        let json = serde_json::to_vec_pretty(&record)
            .map_err(|e| kept(id, KeptReason::Io, "failed to serialize the record")(e.into()))?;
        self.store.replace_record(&meta_name(id), &json).map_err(kept(
            id,
            KeptReason::Io,
            "failed to rewrite the record",
        ))?;
        self.store
            .sync_durable(Area::Meta)
            .map_err(|e| kept(id, KeptReason::Durability, "metadata directory sync failed")(e.into()))?;
        after(MigrateStep::Finished)?;
        Ok(EntryOutcome::Migrated)
    }
}

/// The whole legacy ciphertext from the held descriptor, at most
/// `file_size + 16` bytes.
fn read_legacy(enc: &Opened, file_size: u64) -> Result<Vec<u8>> {
    let cap = file_size.saturating_add(legacy_v1::TAG_LEN).min(MAX_ENCRYPTED_LEN);
    if enc.len > cap {
        anyhow::bail!(
            "legacy ciphertext larger than recorded ({} bytes, at most {cap})",
            enc.len
        );
    }
    let mut data = Vec::new();
    (&enc.file)
        .take(cap.saturating_add(1))
        .read_to_end(&mut data)
        .context("failed to read the legacy ciphertext")?;
    if data.len() as u64 > cap {
        anyhow::bail!("legacy ciphertext grew beyond {cap} bytes while it was read");
    }
    Ok(data)
}

#[cfg(test)]
#[cfg(unix)]
#[path = "migrate_tests.rs"]
mod tests;
