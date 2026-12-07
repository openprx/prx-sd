//! Migration of quarantine entries written by earlier versions to the
//! current vault format, as a job (P010 C0 design 4.5, batch C2-F).
//!
//! The job reseals one entry at a time under the vault lock
//! ([`prx_sd_quarantine::Quarantine::migrate_observed`]); it reports each
//! entry as a [`MigrationEvent::Entry`] and ends with
//! [`MigrationEvent::Finished`]. A cancellation is honoured between two
//! entries, never inside one, so every entry stays restorable.

use std::path::Path;

use prx_sd_core::DataDirTrust;
use prx_sd_quarantine::{EntryOutcome, KeptReason, MigrateDenied, MigrateOptions, MigrateProgress, MigrateReport};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::error::{Operation, Refusal, SdkError};
use crate::job::{CancelToken, Job, JobKind};
use crate::path::SdkPath;
use crate::quarantine::{QuarantineId, open_existing};
use crate::{Sdk, blocking};

/// A running quarantine migration.
pub type MigrationJob = Job<MigrationEvent, MigrationSummary>;

/// Options of [`Sdk::start_quarantine_migration`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct MigrationRequest {
    /// A background run (the root service): it does not run when the vault
    /// lock is unavailable on the vault's file system, and pauses one second
    /// after each entry it worked on. A foreground run proceeds without the
    /// lock on such a file system and does not pause.
    #[serde(default)]
    pub background: bool,
}

impl MigrationRequest {
    /// A foreground run (`sd quarantine migrate`).
    pub const fn new() -> Self {
        Self { background: false }
    }

    /// A background run.
    pub const fn background() -> Self {
        Self { background: true }
    }

    const fn options(self) -> MigrateOptions {
        if self.background {
            MigrateOptions::background()
        } else {
            MigrateOptions::new()
        }
    }
}

/// Why a migration left an entry as it is; the entry restores either way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum MigrationKeptReason {
    /// The file system refused a durable directory sync (some FUSE and
    /// network mounts).
    Durability,
    /// An encrypted file did not decrypt to the recorded content; nothing
    /// was removed.
    Corrupt,
    /// The encrypted file the record needs is missing or invalid; nothing
    /// was removed.
    Damaged,
    /// A file changed while the entry was migrated; a later run finishes it.
    Changed,
    /// The record is in a format this version does not read.
    Unsupported,
    /// Another I/O error; a later run finishes it.
    Io,
    /// A background run found the vault lock held by another process
    /// throughout its bounded retry; a later run takes the entry up.
    Locked,
}

impl From<KeptReason> for MigrationKeptReason {
    fn from(reason: KeptReason) -> Self {
        match reason {
            KeptReason::Durability => Self::Durability,
            KeptReason::Corrupt => Self::Corrupt,
            KeptReason::Damaged => Self::Damaged,
            KeptReason::Changed => Self::Changed,
            KeptReason::Unsupported => Self::Unsupported,
            KeptReason::Locked => Self::Locked,
            _ => Self::Io,
        }
    }
}

/// What a migration did with one entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
#[non_exhaustive]
pub enum MigrationOutcome {
    /// Resealed in the current format, or its unfinished migration finished.
    Migrated,
    /// Already in the current format; nothing to do.
    Current,
    /// In the current format; a leftover encrypted file of the earlier
    /// format was removed.
    StrayLegacyRemoved,
    /// Left as it is.
    Kept { reason: MigrationKeptReason },
}

impl From<EntryOutcome> for MigrationOutcome {
    fn from(outcome: EntryOutcome) -> Self {
        match outcome {
            EntryOutcome::Migrated => Self::Migrated,
            EntryOutcome::Current => Self::Current,
            EntryOutcome::StrayLegacyRemoved => Self::StrayLegacyRemoved,
            EntryOutcome::Kept(reason) => Self::Kept { reason: reason.into() },
            _ => Self::Kept {
                reason: MigrationKeptReason::Io,
            },
        }
    }
}

/// The result of a migration job.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct MigrationSummary {
    /// Entries resealed or finished.
    pub migrated: u64,
    /// Entries already in the current format.
    pub current: u64,
    /// Entries whose leftover encrypted file of the earlier format was
    /// removed.
    pub stray_legacy_removed: u64,
    /// Entries left as they are, with the reason.
    pub kept: Vec<(QuarantineId, MigrationKeptReason)>,
    /// A background run did not run because the vault lock is unavailable
    /// on the vault's file system.
    pub lock_unavailable: bool,
}

impl From<&MigrateReport> for MigrationSummary {
    fn from(report: &MigrateReport) -> Self {
        let mut summary = Self {
            lock_unavailable: report.lock_unavailable,
            ..Self::default()
        };
        for (id, outcome) in &report.entries {
            match MigrationOutcome::from(*outcome) {
                MigrationOutcome::Migrated => summary.migrated += 1,
                MigrationOutcome::Current => summary.current += 1,
                MigrationOutcome::StrayLegacyRemoved => summary.stray_legacy_removed += 1,
                MigrationOutcome::Kept { reason } => summary.kept.push((QuarantineId::from(*id), reason)),
            }
        }
        summary
    }
}

/// An event of a [`MigrationJob`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum MigrationEvent {
    /// One entry was looked at: `done` of `total` records so far.
    Entry {
        done: u64,
        total: u64,
        id: QuarantineId,
        outcome: MigrationOutcome,
    },
    /// The final event; carries what [`Job::wait`] returns.
    Finished(MigrationSummary),
}

impl From<&MigrateProgress> for MigrationEvent {
    fn from(p: &MigrateProgress) -> Self {
        Self::Entry {
            done: u64::try_from(p.done).unwrap_or(u64::MAX),
            total: u64::try_from(p.total).unwrap_or(u64::MAX),
            id: QuarantineId::from(p.id),
            outcome: p.outcome.into(),
        }
    }
}

/// Map an error of the vault's migration.
fn map_migrate_error(err: &anyhow::Error, vault_dir: &Path) -> SdkError {
    match err.downcast_ref::<MigrateDenied>() {
        Some(MigrateDenied::NotOwner { path, .. }) => SdkError::Refused {
            reason: Refusal::UntrustedVault,
            path: Some(SdkPath::from(path.as_path())),
            detail: None,
        },
        _ => SdkError::engine(
            "failed to migrate the quarantine vault",
            err,
            Operation::WriteQuarantine,
            Some(vault_dir),
        ),
    }
}

/// The job body, on a blocking thread.
fn migrate_blocking(
    data_dir: &Path,
    vault_dir: &Path,
    req: MigrationRequest,
    events: &mpsc::Sender<MigrationEvent>,
    cancel: &CancelToken,
) -> Result<MigrationSummary, SdkError> {
    if !DataDirTrust::assess(data_dir).is_trusted() {
        return Err(SdkError::Refused {
            reason: Refusal::DataDirNotTrusted,
            path: Some(SdkPath::from(data_dir)),
            detail: None,
        });
    }
    if cancel.is_cancelled() {
        return Err(SdkError::Cancelled);
    }
    let Some(vault) = open_existing(vault_dir)? else {
        return Ok(MigrationSummary::default());
    };
    let report = vault
        .migrate_observed(req.options(), cancel.flag(), &mut |progress| {
            // The receiver may be gone (job dropped, and so cancelled).
            let _ = events.blocking_send(MigrationEvent::from(progress));
        })
        .map_err(|e| map_migrate_error(&e, vault_dir))?;
    if report.cancelled {
        return Err(SdkError::Cancelled);
    }
    Ok(MigrationSummary::from(&report))
}

impl Sdk {
    /// Start resealing the quarantine entries of earlier versions in the
    /// current vault format (P010 C0 design 4.5, batch C2-F).
    ///
    /// Returns at once; the job reports each entry as a
    /// [`MigrationEvent::Entry`] and ends with [`MigrationEvent::Finished`].
    /// One migration runs at a time: a second call while one runs returns
    /// [`SdkError::Busy`]. Must be called within a tokio runtime.
    ///
    /// An entry is never lost: an interrupted or cancelled run leaves every
    /// entry restorable, and the next run finishes what was started.
    /// Cancellation is honoured between two entries ([`SdkError::Cancelled`];
    /// the entries already reported stay migrated). A vault that does not
    /// exist is not created: the summary is empty.
    ///
    /// Errors of the job: [`Refusal::DataDirNotTrusted`] for a data
    /// directory that is not trusted, before the vault is opened;
    /// [`Refusal::UntrustedVault`] when the process does not own the vault
    /// (only its owner migrates it; as root, a vault that is not root's),
    /// before any entry is looked at. With [`MigrationRequest::background`]
    /// and no vault lock on the file system, the job ends with
    /// `lock_unavailable` set and nothing migrated.
    pub fn start_quarantine_migration(&self, req: MigrationRequest) -> Result<MigrationJob, SdkError> {
        let data_dir = self.data_dir();
        let vault_dir = self.quarantine_dir();
        self.inner.jobs.start(
            JobKind::QuarantineMigration,
            move |ctx| async move {
                blocking(move || migrate_blocking(&data_dir, &vault_dir, req, &ctx.events, &ctx.cancel)).await
            },
            MigrationEvent::Finished,
        )
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn not_owner_maps_to_untrusted_vault_refusal() {
        let vault = PathBuf::from("/home/u/.prx-sd/quarantine");
        let err = anyhow::Error::new(MigrateDenied::NotOwner {
            path: vault.clone(),
            owner: 1000,
            euid: 0,
        });
        match map_migrate_error(&err, &vault) {
            SdkError::Refused {
                reason: Refusal::UntrustedVault,
                path,
                detail: None,
            } => assert_eq!(path, Some(SdkPath::from(vault.as_path()))),
            other => panic!("{other:?}"),
        }
        let other = anyhow::anyhow!("disk on fire");
        assert!(matches!(
            map_migrate_error(&other, &vault),
            SdkError::Engine { .. } | SdkError::Io { .. }
        ));
    }

    #[test]
    fn summary_counts_each_outcome() {
        let ids: Vec<uuid::Uuid> = (0..4).map(|_| uuid::Uuid::new_v4()).collect();
        let mut report = MigrateReport::default();
        let outcomes = [
            EntryOutcome::Migrated,
            EntryOutcome::Current,
            EntryOutcome::StrayLegacyRemoved,
            EntryOutcome::Kept(KeptReason::Durability),
        ];
        report.entries = ids.iter().copied().zip(outcomes).collect();
        let summary = MigrationSummary::from(&report);
        assert_eq!(
            (summary.migrated, summary.current, summary.stray_legacy_removed),
            (1, 1, 1)
        );
        let kept_id = ids.last().copied().map(QuarantineId::from);
        assert_eq!(
            summary.kept.first().copied(),
            kept_id.map(|id| (id, MigrationKeptReason::Durability))
        );
        assert!(!summary.lock_unavailable);
    }

    #[test]
    fn events_and_outcomes_serialise_in_snake_case() {
        let event = MigrationEvent::Entry {
            done: 1,
            total: 2,
            id: QuarantineId::from(uuid::Uuid::nil()),
            outcome: MigrationOutcome::Kept {
                reason: MigrationKeptReason::Damaged,
            },
        };
        assert_eq!(
            serde_json::to_value(&event).unwrap(),
            serde_json::json!({
                "type": "entry",
                "done": 1,
                "total": 2,
                "id": "00000000-0000-0000-0000-000000000000",
                "outcome": {"state": "kept", "reason": "damaged"}
            })
        );
        let finished = serde_json::to_value(MigrationEvent::Finished(MigrationSummary::default())).unwrap();
        assert_eq!(finished.get("type"), Some(&serde_json::json!("finished")));
        assert_eq!(
            serde_json::to_value(JobKind::QuarantineMigration).unwrap(),
            "quarantine_migration"
        );
        let request: MigrationRequest = serde_json::from_str("{}").unwrap();
        assert_eq!(request, MigrationRequest::new());
    }
}
