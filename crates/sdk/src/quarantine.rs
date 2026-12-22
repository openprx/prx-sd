//! Quarantine vault operations.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use chrono::{DateTime, Utc};
use prx_sd_core::DataDirTrust;
use prx_sd_quarantine::{
    AddOptions, AddReport, AddStage, ListLimits, Quarantine, QuarantineDenied, QuarantineMeta, RestoreDenied,
    RestoreStage, RestoreTo,
};
use prx_sd_remediation::audit::AuditLogger;
use prx_sd_remediation::{RemediationAction, RemediationResult, ThreatAuditRecord};
use prx_sd_safefs::error::{Denied, OpError};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{
    Confirmation, DirConfirmation, ErrorDto, Operation, OwnerChangeConfirmation, Refusal, RefusalDetail, SdkError,
};
use crate::path::SdkPath;
use crate::scan::Finding;
use crate::settings::load_scan_config;
use crate::status::Verdict;
use crate::{Sdk, blocking};

/// Identifier of a quarantine entry (a UUID).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct QuarantineId(Uuid);

impl QuarantineId {
    /// The UUID.
    pub const fn as_uuid(&self) -> &Uuid {
        &self.0
    }
}

impl From<Uuid> for QuarantineId {
    fn from(id: Uuid) -> Self {
        Self(id)
    }
}

impl fmt::Display for QuarantineId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.hyphenated().fmt(f)
    }
}

impl FromStr for QuarantineId {
    type Err = SdkError;

    /// Parse a full UUID. Use [`Sdk::quarantine_resolve`] for prefixes.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Uuid::parse_str(s)
            .map(Self)
            .map_err(|e| SdkError::invalid("quarantine id", e.to_string()))
    }
}

/// One quarantined file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct QuarantineEntry {
    pub id: QuarantineId,
    /// Untrusted text: sanitise before display.
    pub original_path: SdkPath,
    /// Untrusted text: sanitise before display.
    pub threat_name: String,
    pub quarantined_at: DateTime<Utc>,
    /// SHA-256 of the original contents, lowercase hex.
    pub sha256: String,
    /// Size of the original file in bytes.
    pub size: u64,
    /// Owner of the original file; `None` for entries quarantined before
    /// batch 1e-2 and on Windows.
    #[serde(default)]
    pub original_uid: Option<u32>,
    /// Group of the original file; `None` as for `original_uid`.
    #[serde(default)]
    pub original_gid: Option<u32>,
    /// `st_mode & 0o7777` of the original file; `None` as for `original_uid`.
    #[serde(default)]
    pub original_mode: Option<u32>,
}

/// Count and total original size of the quarantined files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct QuarantineStats {
    pub count: u64,
    pub total_size: u64,
    /// Encrypted files in the vault without metadata, left by a crash
    /// between the two writes of an add; [`Sdk::quarantine_delete_all`]
    /// removes them (contract A26).
    #[serde(default)]
    pub orphaned_files: u64,
    /// A bound of the listing of a vault in a data directory that is not
    /// trusted was reached: the vault holds more than was read, and the
    /// figures above are lower bounds (contract A32). False on a trusted
    /// data directory.
    #[serde(default)]
    pub truncated: bool,
    /// Records read but skipped in that listing: a link, a FIFO, larger
    /// than the bound, or unparsable (contract A32).
    #[serde(default)]
    pub skipped: u64,
    /// Entries in the vault format of an earlier version (metadata format
    /// 1 or 2) or with an unfinished migration; they restore, and
    /// [`Sdk::start_quarantine_migration`] reseals them (P010 C2-F).
    #[serde(default)]
    pub legacy_entries: u64,
    /// Entries whose encrypted file is missing or does not have the length
    /// the record needs; never removed by a migration (P010 C2-F).
    #[serde(default)]
    pub damaged_entries: u64,
}

/// Options of [`Sdk::quarantine_restore`] (contract A2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RestoreOptions {
    /// Replace an existing regular file at the target.
    #[serde(default)]
    pub overwrite: bool,
    /// The token of a [`Confirmation::RootOwnedDirectory`], unchanged.
    #[serde(default)]
    pub root_owned_directory: Option<DirConfirmation>,
    /// The token of a [`Confirmation::OwnerChange`], unchanged.
    #[serde(default)]
    pub owner_change: Option<OwnerChangeConfirmation>,
}

impl RestoreOptions {
    /// Refuse an existing target, no confirmation.
    pub const fn new() -> Self {
        Self {
            overwrite: false,
            root_owned_directory: None,
            owner_change: None,
        }
    }

    /// Replace an existing regular file at the target when `yes`.
    #[must_use]
    pub const fn overwrite(mut self, yes: bool) -> Self {
        self.overwrite = yes;
        self
    }

    /// Pass back the token of a [`Confirmation::RootOwnedDirectory`].
    #[must_use]
    pub const fn confirm_root_owned_directory(mut self, token: DirConfirmation) -> Self {
        self.root_owned_directory = Some(token);
        self
    }

    /// Pass back the token of a [`Confirmation::OwnerChange`].
    #[must_use]
    pub const fn confirm_owner_change(mut self, token: OwnerChangeConfirmation) -> Self {
        self.owner_change = Some(token);
        self
    }

    const fn to_vault(self) -> prx_sd_quarantine::RestoreOptions {
        let mut options = prx_sd_quarantine::RestoreOptions::new().overwrite(self.overwrite);
        if let Some(token) = self.root_owned_directory {
            options = options.confirm_root_owned_directory(token);
        }
        if let Some(token) = self.owner_change {
            options = options.confirm_owner_change(token);
        }
        options
    }
}

/// What a successful restore wrote (contract A2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RestoreReport {
    /// Physical path of the restored file.
    pub path: SdkPath,
    /// Owner of the restored file.
    pub uid: Option<u32>,
    /// Group of the restored file.
    pub gid: Option<u32>,
    /// Permission bits of the restored file (`st_mode & 0o7777`).
    pub mode: Option<u32>,
    /// Directories the restore created, outermost first.
    pub created_dirs: Vec<SdkPath>,
}

impl From<prx_sd_quarantine::RestoreReport> for RestoreReport {
    fn from(r: prx_sd_quarantine::RestoreReport) -> Self {
        Self {
            path: SdkPath::from(r.path),
            uid: r.uid,
            gid: r.gid,
            mode: r.mode,
            created_dirs: r.created_dirs.into_iter().map(SdkPath::from).collect(),
        }
    }
}

/// Where a restore writes the file.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestoreTarget {
    /// The path the file was quarantined from.
    #[default]
    Original,
    /// Another path.
    Path(#[serde(with = "crate::path::as_sdk_path")] PathBuf),
}

/// Outcome of [`Sdk::quarantine_delete_all`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DeleteAllReport {
    pub deleted: u64,
    pub failed: Vec<(QuarantineId, ErrorDto)>,
}

fn entry_from(id: Uuid, meta: QuarantineMeta) -> QuarantineEntry {
    QuarantineEntry {
        id: QuarantineId(id),
        original_path: SdkPath::from(meta.original_path),
        threat_name: meta.threat_name,
        quarantined_at: meta.quarantine_time,
        sha256: meta.sha256,
        size: meta.file_size,
        original_uid: meta.source.map(|s| s.uid),
        original_gid: meta.source.map(|s| s.gid),
        original_mode: meta.source.map(|s| s.mode),
    }
}

fn not_found(id: impl fmt::Display) -> SdkError {
    SdkError::NotFound {
        what: "quarantine entry",
        id: id.to_string(),
    }
}

/// `lstat` that reports absence as `None` and permission errors as
/// [`SdkError::PermissionDenied`].
fn probe(path: &Path, operation: Operation) -> Result<Option<fs::Metadata>, SdkError> {
    match fs::symlink_metadata(path) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(SdkError::io(
            format!("failed to inspect {}", path.display()),
            e,
            operation,
            Some(path),
        )),
    }
}

/// Open an existing vault without creating anything: `None` when the vault
/// directory, its key or its metadata directory does not exist.
pub fn open_existing(dir: &Path) -> Result<Option<Quarantine>, SdkError> {
    let op = Operation::ReadQuarantine;
    let key = dir.join(".key");
    let meta = dir.join("meta");
    if probe(dir, op)?.is_none() || probe(&key, op)?.is_none() || probe(&meta, op)?.is_none() {
        return Ok(None);
    }
    open_vault_no_create(dir)
}

/// `Quarantine::open_existing` (P002 batch 1e design 15.6, 1e-2b-1 audit
/// open question 11): the vault, `meta/` and the key are opened as
/// `Quarantine::new` opens them (the key without following a link and
/// without blocking), but nothing is created even when an entry vanished
/// since the probes. The I/O error stays in the chain, so a permission
/// problem maps to `PermissionDenied`.
fn open_vault_no_create(dir: &Path) -> Result<Option<Quarantine>, SdkError> {
    Quarantine::open_existing(dir).map_err(|e| {
        SdkError::engine(
            "failed to open quarantine vault",
            &e,
            Operation::ReadQuarantine,
            Some(dir),
        )
    })
}

/// The bounds of a listing of the vault of `data_dir` (contract A32): one
/// trust decision on the data directory, then
/// [`ListLimits::for_data_dir`], the choice `sd quarantine list` makes.
fn listing_limits(data_dir: &Path) -> ListLimits {
    ListLimits::for_data_dir(DataDirTrust::assess(data_dir).is_trusted())
}

/// The entries of an existing vault read within `limits`, newest first;
/// none when the vault does not exist.
fn list_existing(dir: &Path, limits: ListLimits) -> Result<Vec<(Uuid, QuarantineMeta)>, SdkError> {
    open_existing(dir)?.map_or_else(
        || Ok(Vec::new()),
        |vault| {
            vault
                .list_limited(limits)
                .map(|listing| listing.entries)
                .map_err(|e| SdkError::engine("failed to list quarantine", &e, Operation::ReadQuarantine, Some(dir)))
        },
    )
}

/// Open the vault for an operation on an existing entry `id`.
fn open_with_entry(dir: &Path, id: QuarantineId) -> Result<(Quarantine, QuarantineMeta), SdkError> {
    let vault = open_existing(dir)?.ok_or_else(|| not_found(id))?;
    let meta = vault
        .list()
        .map_err(|e| SdkError::engine("failed to list quarantine", &e, Operation::ReadQuarantine, Some(dir)))?
        .into_iter()
        .find(|(entry, _)| *entry == id.0)
        .map(|(_, meta)| meta)
        .ok_or_else(|| not_found(id))?;
    Ok((vault, meta))
}

fn resolve_in(entries: &[(Uuid, QuarantineMeta)], input: &str) -> Result<QuarantineId, SdkError> {
    if let Ok(full) = Uuid::parse_str(input) {
        return entries
            .iter()
            .find(|(id, _)| *id == full)
            .map(|(id, _)| QuarantineId(*id))
            .ok_or_else(|| not_found(input));
    }
    if !input.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
        return Err(SdkError::invalid(
            "quarantine id",
            "expected a UUID or a prefix of hexadecimal digits",
        ));
    }
    if input.chars().filter(char::is_ascii_hexdigit).count() < 4 {
        return Err(SdkError::invalid(
            "quarantine id",
            "a prefix needs at least 4 hexadecimal digits",
        ));
    }
    let prefix = input.to_ascii_lowercase();
    let hyphenated = prefix.contains('-');
    let matches: Vec<Uuid> = entries
        .iter()
        .map(|(id, _)| *id)
        .filter(|id| {
            if hyphenated {
                id.hyphenated().to_string().starts_with(&prefix)
            } else {
                id.simple().to_string().starts_with(&prefix)
            }
        })
        .collect();
    match matches.as_slice() {
        [] => Err(not_found(input)),
        [one] => Ok(QuarantineId(*one)),
        many => Err(SdkError::Ambiguous {
            what: "quarantine",
            prefix: input.to_string(),
            matches: u64::try_from(many.len()).unwrap_or(u64::MAX),
        }),
    }
}

fn map_restore_error(err: &anyhow::Error, requested: &Path) -> SdkError {
    let Some(denied) = err.downcast_ref::<RestoreDenied>() else {
        // A permission error names the directory it happened in (design 7.3,
        // 13.7 rows 3 and 4a; contract A14).
        return match err.downcast_ref::<RestoreStage>() {
            Some(RestoreStage::ReplaceFile { dir }) => {
                SdkError::engine("failed to restore", err, Operation::ReplaceFile, Some(dir))
            }
            Some(RestoreStage::Resolve { dir }) => {
                SdkError::engine("failed to restore", err, Operation::RestoreFile, Some(dir))
            }
            _ => SdkError::engine("failed to restore", err, Operation::RestoreFile, Some(requested)),
        };
    };
    let path = Some(SdkPath::from(denied.path()));
    let refused = |reason| SdkError::refused(reason, path.clone());
    match denied {
        RestoreDenied::ParentDirComponent { .. } => refused(Refusal::ParentDirComponent),
        RestoreDenied::SystemDirectory { .. } => refused(Refusal::SystemDirectory),
        RestoreDenied::Symlink {
            reason,
            link_owner,
            link_target,
            suggested,
            ..
        } => SdkError::Refused {
            reason: Refusal::Symlink,
            path: path.clone(),
            detail: Some(RefusalDetail::Symlink {
                reason: (*reason).into(),
                link_owner: *link_owner,
                link_target: link_target.as_deref().map(SdkPath::from),
                suggested_path: suggested.as_deref().map(SdkPath::from),
            }),
        },
        RestoreDenied::TargetChanged { .. } => refused(Refusal::TargetChanged),
        RestoreDenied::NotARegularFile { .. } => refused(Refusal::NotARegularFile),
        RestoreDenied::UntrustedVault { .. } => refused(Refusal::UntrustedVault),
        RestoreDenied::OwnershipNotApplied { .. } => refused(Refusal::OwnershipNotApplied),
        RestoreDenied::RootOwnedDirectory { path, confirm } => SdkError::NeedsConfirmation {
            confirmation: Confirmation::RootOwnedDirectory { token: *confirm },
            path: SdkPath::from(path.as_path()),
        },
        RestoreDenied::OwnerChange {
            path,
            from,
            to,
            recorded_mode,
            reason,
            confirm,
        } => SdkError::NeedsConfirmation {
            confirmation: Confirmation::OwnerChange {
                from: *from,
                to: *to,
                recorded_mode: *recorded_mode,
                reason: *reason,
                token: *confirm,
            },
            path: SdkPath::from(path.as_path()),
        },
        RestoreDenied::AlreadyExists { path } => SdkError::AlreadyExists {
            path: SdkPath::from(path.as_path()),
        },
        RestoreDenied::NoFileName { .. } | RestoreDenied::RelativePath { .. } => {
            SdkError::invalid("restore target", denied.to_string())
        }
        RestoreDenied::UnsupportedPlatform { .. } => SdkError::NotSupported {
            what: "quarantine restore",
            hint: "restore is not available on Windows in this version; the file stays in the vault".to_string(),
        },
        RestoreDenied::UnsupportedFormat { .. } => SdkError::NotSupported {
            what: "quarantine entry format",
            hint: "written by a newer version; restore it with that version".to_string(),
        },
        _ => SdkError::Engine {
            context: "failed to restore".to_string(),
            message: denied.to_string(),
        },
    }
}

/// Map an error of `Quarantine::add` (design 7.3, 15.5; contract A4, A26).
fn map_add_error(err: &anyhow::Error, requested: &Path, vault_dir: &Path) -> SdkError {
    if let Some(denied) = err.downcast_ref::<QuarantineDenied>() {
        let reason = match denied {
            QuarantineDenied::ParentDirComponent { .. } => Refusal::ParentDirComponent,
            QuarantineDenied::Symlink { .. } => Refusal::Symlink,
            QuarantineDenied::NotARegularFile { .. } => Refusal::NotARegularFile,
            QuarantineDenied::HardLinked { .. } => Refusal::HardLinked,
            QuarantineDenied::SourceChanged { .. } => Refusal::TargetChanged,
            QuarantineDenied::VaultFull { .. } => Refusal::VaultFull,
            QuarantineDenied::SourceTooLarge { .. } => Refusal::TooLarge,
            QuarantineDenied::UntrustedVault { .. } => Refusal::UntrustedVault,
            _ => {
                return SdkError::Engine {
                    context: "failed to quarantine file".to_string(),
                    message: denied.to_string(),
                };
            }
        };
        let detail = match denied {
            QuarantineDenied::SourceTooLarge { size, limit, .. } => Some(RefusalDetail::TooLarge {
                size: *size,
                limit: *limit,
            }),
            _ => None,
        };
        return SdkError::Refused {
            reason,
            path: Some(SdkPath::from(denied.path())),
            detail,
        };
    }
    let not_found = err
        .chain()
        .filter_map(|cause| cause.downcast_ref::<io::Error>())
        .any(|e| e.kind() == io::ErrorKind::NotFound);
    if not_found {
        return SdkError::NotFound {
            what: "file",
            id: requested.to_string_lossy().into_owned(),
        };
    }
    let (operation, path) = match err.downcast_ref::<AddStage>() {
        Some(AddStage::WriteVault) => (Operation::WriteQuarantine, vault_dir),
        Some(AddStage::RemoveOriginal) => (Operation::RemoveFile, requested),
        _ => (Operation::ReadFile, requested),
    };
    SdkError::engine("failed to quarantine file", err, operation, Some(path))
}

pub fn add_blocking(dir: &Path, path: &Path, threat_name: &str, options: AddOptions) -> Result<QuarantineId, SdkError> {
    add_report(dir, path, threat_name, options)
        .map(|report| QuarantineId(report.id))
        .map_err(|failure| failure.error)
}

/// A failed add: the error for the caller and the text its audit record
/// carries. Boxed in `add_report`'s result, as the error is large.
struct AddFailure {
    error: SdkError,
    text: String,
}

/// The text the audit record of a failed quarantine carries, as `sd daemon`
/// writes it: the refusal's own words, otherwise "quarantine failed: ...".
fn failure_text(err: &anyhow::Error) -> String {
    err.downcast_ref::<QuarantineDenied>()
        .map_or_else(|| format!("quarantine failed: {err:#}"), ToString::to_string)
}

fn add_report(dir: &Path, path: &Path, threat_name: &str, options: AddOptions) -> Result<AddReport, Box<AddFailure>> {
    // Absolute against the current directory now, without resolving links,
    // so the stored original path never depends on a later process's current
    // directory. Every other check runs in the vault on descriptors (contract
    // A4); a refused add never falls back to a path-based operation.
    // `ops::make_absolute` keeps a trailing separator refused and pops only
    // leading `..` against the physical current directory (audit 1e-2b-2
    // F-1); its refusals map like the vault's.
    let absolute = prx_sd_safefs::ops::make_absolute(path).map_err(|e| {
        let text = format!("quarantine failed: {e}");
        let error = match e {
            OpError::Denied(Denied::NotARegularFile { .. }) => {
                SdkError::refused(Refusal::NotARegularFile, Some(SdkPath::from(path)))
            }
            other => SdkError::engine(
                "failed to make path absolute",
                &anyhow::Error::new(other),
                Operation::ReadFile,
                Some(path),
            ),
        };
        Box::new(AddFailure { error, text })
    })?;
    let vault = Quarantine::new(dir.to_path_buf()).map_err(|e| {
        Box::new(AddFailure {
            error: SdkError::engine(
                "failed to open quarantine vault",
                &e,
                Operation::WriteQuarantine,
                Some(dir),
            ),
            text: failure_text(&e),
        })
    })?;
    vault.add(&absolute, threat_name, options).map_err(|e| {
        Box::new(AddFailure {
            error: map_add_error(&e, &absolute, dir),
            text: failure_text(&e),
        })
    })
}

/// What the audit record of a quarantine says about the threat: the level
/// and detection type `sd daemon` records.
#[derive(Debug, Clone)]
pub struct AuditThreat {
    /// `malicious`, `suspicious` or `clean`.
    pub level: &'static str,
    /// The detection type's name (`Hash`, `YaraRule`, ...), or `Unknown`.
    pub detection_type: String,
}

impl AuditThreat {
    /// The words of a verdict and detection kind.
    pub fn of(verdict: Verdict, detection: Option<impl fmt::Debug>) -> Self {
        Self {
            level: match verdict {
                Verdict::Malicious => "malicious",
                Verdict::Suspicious => "suspicious",
                Verdict::Clean => "clean",
            },
            detection_type: detection.map_or_else(|| "Unknown".to_string(), |d| format!("{d:?}")),
        }
    }
}

/// [`add_blocking`] that also writes an audit record of the attempt into
/// `audit_dir`, with the fields `sd daemon` writes: the path, threat name,
/// level and detection type, and one `Quarantined` action (its entry id and
/// other names on success, the failure text otherwise). The record goes
/// through the audit writer's no-follow append; a record that cannot be
/// written is logged and does not change the quarantine's result.
pub fn add_audited(
    dir: &Path,
    audit_dir: &Path,
    path: &Path,
    threat_name: &str,
    options: AddOptions,
    threat: &AuditThreat,
) -> Result<QuarantineId, SdkError> {
    let outcome = add_report(dir, path, threat_name, options);
    let action = match &outcome {
        Ok(report) => RemediationResult::success(RemediationAction::Quarantined {
            quarantine_id: report.id.to_string(),
        })
        .with_other_links(Some(report.other_links)),
        Err(failure) => RemediationResult::failure(
            RemediationAction::Quarantined {
                quarantine_id: String::new(),
            },
            failure.text.clone(),
        ),
    };
    let record = ThreatAuditRecord::new(path, threat_name, threat.level, &threat.detection_type, vec![action]);
    let logged = AuditLogger::new(audit_dir.to_path_buf()).and_then(|logger| logger.log(&record));
    if let Err(e) = logged {
        tracing::error!(error = %format!("{e:#}"), "failed to write the audit record of a quarantine");
    }
    outcome
        .map(|report| QuarantineId(report.id))
        .map_err(|failure| failure.error)
}

fn restore_blocking(
    dir: &Path,
    id: QuarantineId,
    target: &RestoreTarget,
    options: RestoreOptions,
) -> Result<RestoreReport, SdkError> {
    let (vault, meta) = open_with_entry(dir, id)?;
    // The vault reads the recorded original path itself, so that as root it
    // can refuse it from a vault that is not root's (design 4.3 rule 1).
    let (to, requested) = match target {
        RestoreTarget::Original => (RestoreTo::Original, meta.original_path),
        RestoreTarget::Path(path) => (RestoreTo::Path(path), path.clone()),
    };
    let report = vault
        .restore_with_options(id.0, to, options.to_vault())
        .map_err(|e| map_restore_error(&e, &requested))?;
    vault.delete(id.0).map_err(|e| SdkError::Io {
        context: format!(
            "restored to {} but failed to remove quarantine entry {id}; a copy is still in the vault",
            report.path.display()
        ),
        source: io::Error::other(format!("{e:#}")),
    })?;
    Ok(RestoreReport::from(report))
}

impl Sdk {
    pub(crate) fn quarantine_dir(&self) -> PathBuf {
        self.inner.paths.quarantine.as_path().to_path_buf()
    }

    pub(crate) fn data_dir(&self) -> PathBuf {
        self.inner.paths.data_dir.as_path().to_path_buf()
    }

    /// Quarantined files, newest first. Empty when the vault does not exist;
    /// never creates it. When the data directory is not trusted, only the
    /// entries read within [`ListLimits::UNTRUSTED`] (contract A32);
    /// [`Self::quarantine_stats`] says whether that was all of them.
    pub async fn quarantine_list(&self) -> Result<Vec<QuarantineEntry>, SdkError> {
        let dir = self.quarantine_dir();
        let data_dir = self.data_dir();
        blocking(move || {
            Ok(list_existing(&dir, listing_limits(&data_dir))?
                .into_iter()
                .map(|(id, meta)| entry_from(id, meta))
                .collect())
        })
        .await
    }

    /// Count and total size of the quarantined files; on a data directory
    /// that is not trusted, of those read within [`ListLimits::UNTRUSTED`],
    /// with `truncated` and `skipped` (contract A32).
    pub async fn quarantine_stats(&self) -> Result<QuarantineStats, SdkError> {
        let dir = self.quarantine_dir();
        let data_dir = self.data_dir();
        blocking(move || Ok(stats_if_exists(&dir, listing_limits(&data_dir))?.unwrap_or_default())).await
    }

    /// Resolve a full UUID or a prefix of at least four hexadecimal digits
    /// among the entries [`Self::quarantine_list`] reads (contract A32: on a
    /// data directory that is not trusted, only those read within its
    /// bounds).
    pub async fn quarantine_resolve(&self, id_or_prefix: &str) -> Result<QuarantineId, SdkError> {
        let dir = self.quarantine_dir();
        let data_dir = self.data_dir();
        let input = id_or_prefix.to_string();
        blocking(move || resolve_in(&list_existing(&dir, listing_limits(&data_dir))?, &input)).await
    }

    /// Move a regular file into the vault (contract A4).
    ///
    /// A relative `path` is made absolute against the current directory at
    /// call time, and that absolute path is recorded as the original path.
    /// The parent is walked from `/` with directory descriptors and the file
    /// is opened without following a link and without blocking. Refusals:
    /// [`Refusal::ParentDirComponent`], [`Refusal::Symlink`] (the file is a
    /// link, or a link on its path is in a directory that is not trusted),
    /// [`Refusal::NotARegularFile`], [`Refusal::HardLinked`] (as root, a file
    /// with other links whose owner does not own the parent or whose parent
    /// others can write), [`Refusal::VaultFull`], [`Refusal::TooLarge`] (larger than a restore can read back), and
    /// [`Refusal::TargetChanged`] when the name no longer refers to the file
    /// that was read (the new entry is removed again and the file left in
    /// place); a missing file is [`SdkError::NotFound`]. Owner, group, mode
    /// and modification time are recorded with the entry.
    pub async fn quarantine_add(&self, path: &Path, threat_name: &str) -> Result<QuarantineId, SdkError> {
        let dir = self.quarantine_dir();
        let audit_dir = self.inner.paths.audit.as_path().to_path_buf();
        let path = path.to_path_buf();
        let threat_name = threat_name.to_string();
        blocking(move || {
            let res = add_blocking(&dir, &path, &threat_name, AddOptions::new());
            match &res {
                Ok(id) => record_sdk_quarantine_receipt(
                    &audit_dir,
                    prx_sd_remediation::QuarantineOpKind::Quarantine,
                    prx_sd_remediation::ActionState::Succeeded,
                    Some(id.to_string()),
                    Some(path.display().to_string()),
                    true,
                    None,
                ),
                Err(err) => record_sdk_quarantine_receipt(
                    &audit_dir,
                    prx_sd_remediation::QuarantineOpKind::Quarantine,
                    sdk_error_action_state(err),
                    None,
                    Some(path.display().to_string()),
                    false,
                    Some(err.to_string()),
                ),
            }
            res
        })
        .await
    }

    /// Quarantine the file of a scan finding (contract A15, A25).
    ///
    /// Like [`Self::quarantine_add`] for `finding.path` with
    /// `finding.threat_name` (or `"Unknown"`), with two bounds. When
    /// `finding.file_token` is present, only the file that was scanned is
    /// quarantined: the opened file and the entry checked before the original
    /// is unlinked must both carry the token, otherwise
    /// [`Refusal::TargetChanged`] and the file is left in place. A file larger
    /// than the `max_file_size` of the SDK's scan configuration has grown
    /// since it was scanned: [`Refusal::TooLarge`], nothing read. Without a
    /// token it behaves like `quarantine_add` with that size limit. As root,
    /// into a vault that is not root's, only a file owned by the vault's
    /// single owner is accepted ([`Refusal::UntrustedVault`] otherwise).
    /// Every attempt, successful or not, is recorded in the audit log with
    /// the fields `sd daemon` writes.
    pub async fn quarantine_finding(&self, finding: &Finding) -> Result<QuarantineId, SdkError> {
        let dir = self.quarantine_dir();
        let data_dir = self.inner.paths.data_dir.as_path().to_path_buf();
        let config_file = self.inner.paths.config_file.as_path().to_path_buf();
        let path = finding.path.as_path().to_path_buf();
        let threat_name = finding.threat_name.clone().unwrap_or_else(|| "Unknown".to_string());
        let stamp = finding.file_token.map(prx_sd_core::FileStamp::from);
        let audit_dir = self.inner.paths.audit.as_path().to_path_buf();
        let threat = AuditThreat::of(finding.verdict, finding.detection);
        blocking(move || {
            let max_len = load_scan_config(&data_dir, &config_file)?.max_file_size;
            let options = AddOptions::new().expect_if(stamp).max_len(max_len);
            let res = add_audited(&dir, &audit_dir, &path, &threat_name, options, &threat);
            match &res {
                Ok(id) => record_sdk_quarantine_receipt(
                    &audit_dir,
                    prx_sd_remediation::QuarantineOpKind::Quarantine,
                    prx_sd_remediation::ActionState::Succeeded,
                    Some(id.to_string()),
                    Some(path.display().to_string()),
                    true,
                    None,
                ),
                Err(err) => record_sdk_quarantine_receipt(
                    &audit_dir,
                    prx_sd_remediation::QuarantineOpKind::Quarantine,
                    sdk_error_action_state(err),
                    None,
                    Some(path.display().to_string()),
                    false,
                    Some(err.to_string()),
                ),
            }
            res
        })
        .await
    }

    /// Restore an entry and remove it from the vault (contract A2, A3).
    ///
    /// The target is resolved once, component by component from `/` with
    /// directory descriptors; a symbolic link is followed only in a trusted
    /// directory ([`Refusal::Symlink`], with [`RefusalDetail::Symlink`]).
    /// Refuses a relative target, including a relative original path from
    /// old metadata ([`SdkError::InvalidInput`]), a target with a `..`
    /// component, a target in a system directory, a symbolic link or
    /// non-regular file at the target, and an existing file unless
    /// `options.overwrite` is set ([`SdkError::AlreadyExists`]), all before
    /// anything is decrypted or created. As root: the original path from a
    /// vault that is not root's is [`Refusal::UntrustedVault`] (retry with an
    /// explicit path; never prefill the recorded one), and a root-owned
    /// directory or an owner change is [`SdkError::NeedsConfirmation`] until
    /// its token is passed back in `options`. Missing parent directories are
    /// created with mode `0700`, the file `0600` and then (as root) given the
    /// deepest existing directory's owner and group and its final mode:
    /// the recorded mode masked with `0o775` or `0o755`, `0600` without a
    /// record. A race detected while writing returns
    /// [`Refusal::TargetChanged`]; only what this call created is removed and
    /// the entry stays in the vault. On Windows every restore returns
    /// [`SdkError::NotSupported`]. If the entry cannot be removed after the
    /// restore, returns [`SdkError::Io`] naming the restored path.
    pub async fn quarantine_restore(
        &self,
        id: QuarantineId,
        target: RestoreTarget,
        options: RestoreOptions,
    ) -> Result<RestoreReport, SdkError> {
        let dir = self.quarantine_dir();
        let audit_dir = self.inner.paths.audit.as_path().to_path_buf();
        blocking(move || {
            let target_label = match &target {
                RestoreTarget::Original => None,
                RestoreTarget::Path(p) => Some(p.display().to_string()),
            };
            let res = restore_blocking(&dir, id, &target, options);
            match &res {
                Ok(report) => record_sdk_quarantine_receipt(
                    &audit_dir,
                    prx_sd_remediation::QuarantineOpKind::Restore,
                    prx_sd_remediation::ActionState::Succeeded,
                    Some(id.to_string()),
                    Some(report.path.as_path().display().to_string()),
                    false,
                    None,
                ),
                Err(err) => {
                    // Check whether the entry is still preserved in the vault.
                    let preserved = open_with_entry(&dir, id).is_ok();
                    record_sdk_quarantine_receipt(
                        &audit_dir,
                        prx_sd_remediation::QuarantineOpKind::Restore,
                        sdk_error_action_state(err),
                        Some(id.to_string()),
                        target_label,
                        preserved,
                        Some(err.to_string()),
                    );
                }
            }
            res
        })
        .await
    }

    /// Permanently delete one entry.
    pub async fn quarantine_delete(&self, id: QuarantineId) -> Result<(), SdkError> {
        let dir = self.quarantine_dir();
        let audit_dir = self.inner.paths.audit.as_path().to_path_buf();
        blocking(move || {
            let res = (|| {
                let (vault, _) = open_with_entry(&dir, id)?;
                vault
                    .delete(id.0)
                    .map_err(|e| SdkError::engine("failed to delete entry", &e, Operation::WriteQuarantine, Some(&dir)))
            })();
            match &res {
                Ok(()) => record_sdk_quarantine_receipt(
                    &audit_dir,
                    prx_sd_remediation::QuarantineOpKind::Delete,
                    prx_sd_remediation::ActionState::Succeeded,
                    Some(id.to_string()),
                    None,
                    false,
                    None,
                ),
                Err(err) => {
                    let preserved = open_with_entry(&dir, id).is_ok();
                    record_sdk_quarantine_receipt(
                        &audit_dir,
                        prx_sd_remediation::QuarantineOpKind::Delete,
                        sdk_error_action_state(err),
                        Some(id.to_string()),
                        None,
                        preserved,
                        Some(err.to_string()),
                    );
                }
            }
            res
        })
        .await
    }

    /// Permanently delete every entry, continuing past individual failures,
    /// and the encrypted files without metadata (counted in `deleted`,
    /// contract A26).
    pub async fn quarantine_delete_all(&self) -> Result<DeleteAllReport, SdkError> {
        let dir = self.quarantine_dir();
        let audit_dir = self.inner.paths.audit.as_path().to_path_buf();
        blocking(move || {
            let mut report = DeleteAllReport::default();
            let Some(vault) = open_existing(&dir)? else {
                return Ok(report);
            };
            let entries = vault.list().map_err(|e| {
                SdkError::engine("failed to list quarantine", &e, Operation::ReadQuarantine, Some(&dir))
            })?;
            for (id, _) in entries {
                match vault.delete(id) {
                    Ok(()) => {
                        report.deleted += 1;
                        record_sdk_quarantine_receipt(
                            &audit_dir,
                            prx_sd_remediation::QuarantineOpKind::DeleteAll,
                            prx_sd_remediation::ActionState::Succeeded,
                            Some(id.to_string()),
                            None,
                            false,
                            None,
                        );
                    }
                    Err(e) => {
                        let err =
                            SdkError::engine("failed to delete entry", &e, Operation::WriteQuarantine, Some(&dir));
                        record_sdk_quarantine_receipt(
                            &audit_dir,
                            prx_sd_remediation::QuarantineOpKind::DeleteAll,
                            prx_sd_remediation::ActionState::Failed,
                            Some(id.to_string()),
                            None,
                            true,
                            Some(err.to_string()),
                        );
                        report.failed.push((QuarantineId(id), err.to_dto()));
                    }
                }
            }
            report.deleted += vault.delete_orphaned_files().map_err(|e| {
                SdkError::engine(
                    "failed to remove orphaned quarantine files",
                    &e,
                    Operation::WriteQuarantine,
                    Some(&dir),
                )
            })?;
            Ok(report)
        })
        .await
    }
}

const fn sdk_error_action_state(err: &SdkError) -> prx_sd_remediation::ActionState {
    match err {
        SdkError::AlreadyExists { .. }
        | SdkError::Refused { .. }
        | SdkError::NeedsConfirmation { .. }
        | SdkError::InvalidInput { .. }
        | SdkError::NotSupported { .. } => prx_sd_remediation::ActionState::Refused,
        _ => prx_sd_remediation::ActionState::Failed,
    }
}

fn record_sdk_quarantine_receipt(
    audit_dir: &Path,
    operation: prx_sd_remediation::QuarantineOpKind,
    state: prx_sd_remediation::ActionState,
    quarantine_id: Option<String>,
    target_path: Option<String>,
    vault_preserved: bool,
    reason: Option<String>,
) {
    let receipt_path = audit_dir.join("quarantine_receipts.jsonl");
    let receipt = prx_sd_remediation::QuarantineReceipt::new(
        operation,
        state,
        quarantine_id,
        target_path,
        "sdk",
        vault_preserved,
        reason,
    );
    if let Err(e) = receipt.append_jsonl(&receipt_path) {
        tracing::warn!(error = %e, path = %receipt_path.display(), "failed to persist SDK quarantine receipt");
    }
}

/// Stats of an existing vault without creating it, read within `limits`
/// ([`listing_limits`], contract A32); `None` when absent.
pub fn stats_if_exists(dir: &Path, limits: ListLimits) -> Result<Option<QuarantineStats>, SdkError> {
    match open_existing(dir)? {
        None if probe(dir, Operation::ReadQuarantine)?.is_none() => Ok(None),
        None => Ok(Some(QuarantineStats::default())),
        Some(vault) => stats_of(&vault, dir, limits).map(Some),
    }
}

/// Stats of an opened vault, read within `limits`.
fn stats_of(vault: &Quarantine, dir: &Path, limits: ListLimits) -> Result<QuarantineStats, SdkError> {
    let read =
        |e: anyhow::Error| SdkError::engine("failed to list quarantine", &e, Operation::ReadQuarantine, Some(dir));
    let (stats, listing) = vault.stats_limited(limits).map_err(read)?;
    Ok(QuarantineStats {
        count: u64::try_from(stats.count).unwrap_or(u64::MAX),
        total_size: stats.total_size,
        orphaned_files: stats.orphaned_files,
        truncated: listing.truncated,
        skipped: listing.skipped,
        legacy_entries: stats.legacy_entries,
        damaged_entries: stats.damaged_entries,
    })
}

/// What a read-only look at the vault found, for the status calls
/// (contract A10, P002 batch 1e design 6).
pub struct VaultProbe {
    /// The stats (`None` without a vault), or why they could not be read.
    pub(crate) stats: Result<Option<QuarantineStats>, SdkError>,
    /// The vault exists, but opening it failed
    /// ([`crate::HealthWarning::QuarantineUnavailable`]).
    pub(crate) unavailable: bool,
    /// The vault was opened by root and is not trusted
    /// ([`crate::HealthWarning::QuarantineVaultUntrusted`]).
    pub(crate) untrusted: bool,
}

/// Whether a vault counts as untrusted for the effective uid `euid`: only
/// root is at risk from a vault another user can change (design 2.7).
pub const fn vault_untrusted_for(euid: u32, trusted: bool) -> bool {
    euid == 0 && !trusted
}

/// The effective uid; never root on platforms without one.
#[cfg(unix)]
fn effective_uid() -> u32 {
    prx_sd_safefs::fsat::effective_uid()
}

#[cfg(not(unix))]
const fn effective_uid() -> u32 {
    u32::MAX
}

/// Look at the vault `dir` without creating anything: its stats, and
/// whether it is unavailable or, for root, untrusted.
pub fn probe_vault(dir: &Path, limits: ListLimits) -> VaultProbe {
    let op = Operation::ReadQuarantine;
    let present = |path: &Path| probe(path, op).map(|m| m.is_some());
    let complete = match (present(dir), present(&dir.join(".key")), present(&dir.join("meta"))) {
        (Ok(false), _, _) => {
            return VaultProbe {
                stats: Ok(None),
                unavailable: false,
                untrusted: false,
            };
        }
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
            return VaultProbe {
                stats: Err(e),
                unavailable: false,
                untrusted: false,
            };
        }
        (Ok(true), Ok(key), Ok(meta)) => key && meta,
    };
    if !complete {
        // A vault directory without its key or `meta/` holds nothing yet.
        return VaultProbe {
            stats: Ok(Some(QuarantineStats::default())),
            unavailable: false,
            untrusted: false,
        };
    }
    match open_vault_no_create(dir) {
        Ok(Some(vault)) => VaultProbe {
            untrusted: vault_untrusted_for(effective_uid(), vault.is_trusted()),
            stats: stats_of(&vault, dir, limits).map(Some),
            unavailable: false,
        },
        Ok(None) => VaultProbe {
            stats: Ok(None),
            unavailable: false,
            untrusted: false,
        },
        Err(e) => VaultProbe {
            stats: Err(e),
            unavailable: true,
            untrusted: false,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> QuarantineMeta {
        QuarantineMeta {
            original_path: PathBuf::from("/x"),
            threat_name: "T".to_string(),
            quarantine_time: Utc::now(),
            sha256: String::new(),
            file_size: 1,
            nonce: None,
            format_version: prx_sd_quarantine::META_FORMAT_VERSION,
            source: None,
            crypto: None,
            migrated_from: None,
        }
    }

    #[test]
    fn resolve_rejects_short_and_non_hex_prefixes() {
        let entries = vec![(Uuid::new_v4(), meta())];
        assert!(matches!(
            resolve_in(&entries, "abc"),
            Err(SdkError::InvalidInput { .. })
        ));
        assert!(matches!(
            resolve_in(&entries, "zzzz"),
            Err(SdkError::InvalidInput { .. })
        ));
        assert!(matches!(
            resolve_in(&entries, "../x"),
            Err(SdkError::InvalidInput { .. })
        ));
    }

    #[test]
    fn resolve_matches_hyphenated_and_simple_prefixes() {
        let id = Uuid::parse_str("12345678-9abc-def0-1234-56789abcdef0").unwrap();
        let entries = vec![(id, meta())];
        assert_eq!(resolve_in(&entries, "12345678-9a").unwrap().as_uuid(), &id);
        assert_eq!(resolve_in(&entries, "123456789ABC").unwrap().as_uuid(), &id);
        assert!(matches!(resolve_in(&entries, "9abc"), Err(SdkError::NotFound { .. })));
    }

    #[test]
    fn restore_error_maps_target_changed() {
        let requested = Path::new("/home/u/x");
        let raced = anyhow::Error::new(RestoreDenied::TargetChanged {
            path: PathBuf::from("/home/u/new"),
        });
        match map_restore_error(&raced, requested) {
            SdkError::Refused {
                reason: Refusal::TargetChanged,
                path,
                detail: None,
            } => assert_eq!(path, Some(SdkPath::from(Path::new("/home/u/new")))),
            other => panic!("{other:?}"),
        }
        let link = anyhow::Error::new(RestoreDenied::Symlink {
            path: PathBuf::from("/tmp/l"),
            reason: prx_sd_safefs::error::SymlinkReason::Dangling,
            link_owner: None,
            link_target: None,
            suggested: None,
        });
        assert!(matches!(
            map_restore_error(&link, requested),
            SdkError::Refused {
                reason: Refusal::Symlink,
                ..
            }
        ));
        let windows = anyhow::Error::new(RestoreDenied::UnsupportedPlatform {
            path: requested.to_path_buf(),
        });
        match map_restore_error(&windows, requested) {
            SdkError::NotSupported { what, hint } => {
                assert_eq!(what, "quarantine restore");
                assert!(hint.contains("Windows"), "{hint}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn add_error_maps_source_changed_and_hard_linked() {
        let requested = Path::new("/home/u/x");
        let cases = [
            (
                QuarantineDenied::SourceChanged {
                    path: PathBuf::from("/home/u/x"),
                },
                Refusal::TargetChanged,
            ),
            (
                QuarantineDenied::HardLinked {
                    path: PathBuf::from("/tmp/x"),
                    links: 2,
                },
                Refusal::HardLinked,
            ),
            (
                QuarantineDenied::VaultFull {
                    path: PathBuf::from("/v"),
                    available: 1,
                    needed: 2,
                },
                Refusal::VaultFull,
            ),
            (
                QuarantineDenied::Symlink {
                    path: PathBuf::from("/tmp/l"),
                },
                Refusal::Symlink,
            ),
            (
                QuarantineDenied::NotARegularFile {
                    path: PathBuf::from("/tmp/f"),
                },
                Refusal::NotARegularFile,
            ),
            (
                QuarantineDenied::ParentDirComponent {
                    path: PathBuf::from("/a/../b"),
                },
                Refusal::ParentDirComponent,
            ),
            (
                QuarantineDenied::SourceTooLarge {
                    path: PathBuf::from("/big"),
                    size: 5,
                    limit: 4,
                },
                Refusal::TooLarge,
            ),
        ];
        for (denied, expected) in cases {
            let path = SdkPath::from(denied.path());
            match map_add_error(&anyhow::Error::new(denied), requested, Path::new("/v")) {
                SdkError::Refused { reason, path: got, .. } => {
                    assert_eq!(reason, expected);
                    assert_eq!(got, Some(path));
                }
                other => panic!("{other:?}"),
            }
        }
        let missing = anyhow::Error::new(io::Error::from(io::ErrorKind::NotFound)).context("not found: /home/u/x");
        assert!(matches!(
            map_add_error(&missing, requested, Path::new("/v")),
            SdkError::NotFound { what: "file", .. }
        ));
        let denied_io =
            anyhow::Error::new(io::Error::from(io::ErrorKind::PermissionDenied)).context("failed to open file");
        assert!(matches!(
            map_add_error(&denied_io, requested, Path::new("/v")),
            SdkError::PermissionDenied {
                operation: Operation::ReadFile,
                ..
            }
        ));
    }

    #[test]
    fn add_error_maps_untrusted_vault() {
        let denied = QuarantineDenied::UntrustedVault {
            path: PathBuf::from("/home/u/.prx-sd/quarantine"),
            file: PathBuf::from("/root/x"),
            source_uid: 0,
            vault_uid: Some(1000),
        };
        match map_add_error(&anyhow::Error::new(denied), Path::new("/root/x"), Path::new("/v")) {
            SdkError::Refused { reason, path, .. } => {
                assert_eq!(reason, Refusal::UntrustedVault);
                assert_eq!(path, Some(SdkPath::from(Path::new("/home/u/.prx-sd/quarantine"))));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn restore_error_maps_unsupported_format() {
        let newer = anyhow::Error::new(RestoreDenied::UnsupportedFormat {
            path: PathBuf::from("/v/meta/x.json"),
            version: 3,
        });
        assert!(matches!(
            map_restore_error(&newer, Path::new("/x")),
            SdkError::NotSupported {
                what: "quarantine entry format",
                ..
            }
        ));
    }

    #[test]
    fn entry_carries_recorded_source_attributes() {
        let mut m = meta();
        assert_eq!(entry_from(Uuid::new_v4(), m.clone()).original_uid, None);
        m.source = Some(prx_sd_quarantine::SourceAttributes {
            uid: 501,
            gid: 20,
            mode: 0o640,
            mtime: None,
        });
        let entry = entry_from(Uuid::new_v4(), m);
        assert_eq!(entry.original_uid, Some(501));
        assert_eq!(entry.original_gid, Some(20));
        assert_eq!(entry.original_mode, Some(0o640));
    }

    #[test]
    fn restore_target_serialises_non_utf8_path() {
        let t = RestoreTarget::Path(PathBuf::from("/tmp/x"));
        assert_eq!(serde_json::to_string(&t).unwrap(), r#"{"path":"/tmp/x"}"#);
        assert_eq!(
            serde_json::to_string(&RestoreTarget::Original).unwrap(),
            r#""original""#
        );
    }

    #[test]
    fn restore_options_serde_roundtrip() {
        let options = RestoreOptions::new()
            .overwrite(true)
            .confirm_root_owned_directory(DirConfirmation { dev: 1, ino: 2 })
            .confirm_owner_change(OwnerChangeConfirmation {
                dev: 1,
                ino: 2,
                to_uid: 1000,
            });
        let json = serde_json::to_value(options).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "overwrite": true,
                "root_owned_directory": {"dev": 1, "ino": 2},
                "owner_change": {"dev": 1, "ino": 2, "to_uid": 1000},
            })
        );
        assert_eq!(serde_json::from_value::<RestoreOptions>(json).unwrap(), options);
        // Missing fields take their defaults.
        assert_eq!(
            serde_json::from_str::<RestoreOptions>("{}").unwrap(),
            RestoreOptions::default()
        );
        // The vault options carry every field.
        let vault = options.to_vault();
        assert!(vault.overwrite);
        assert_eq!(vault.root_owned_directory, options.root_owned_directory);
        assert_eq!(vault.owner_change, options.owner_change);
        // A confirmation serialises with its type tag.
        let c = Confirmation::OwnerChange {
            from: Some(0),
            to: 1000,
            recorded_mode: Some(0o600),
            reason: crate::error::OwnerChangeReason::NotReadable,
            token: OwnerChangeConfirmation {
                dev: 1,
                ino: 2,
                to_uid: 1000,
            },
        };
        let json = serde_json::to_value(&c).unwrap();
        assert_eq!(json.get("type"), Some(&serde_json::json!("owner_change")));
        assert_eq!(json.get("reason"), Some(&serde_json::json!("not_readable")));
        assert_eq!(serde_json::from_value::<Confirmation>(json).unwrap(), c);
    }

    #[cfg(unix)] // a real restore; refused on other platforms
    #[test]
    fn restore_report_carries_mode() {
        let mut vault = prx_sd_quarantine::RestoreReport::clone(&sample_vault_report());
        vault.mode = Some(0o640);
        let report = RestoreReport::from(vault);
        assert_eq!(report.mode, Some(0o640));
        assert_eq!((report.uid, report.gid), (Some(1000), Some(20)));
        assert_eq!(report.path, SdkPath::from(Path::new("/home/u/x")));
        assert_eq!(report.created_dirs, vec![SdkPath::from(Path::new("/home/u/d"))]);
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json.get("mode"), Some(&serde_json::json!(0o640)));
    }

    #[cfg(unix)] // a real restore; refused on other platforms
    fn sample_vault_report() -> prx_sd_quarantine::RestoreReport {
        // Built through a real restore: the type is non-exhaustive.
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().canonicalize().unwrap();
        let vault = Quarantine::new(base.join("vault")).unwrap();
        let file = base.join("x");
        fs::write(&file, b"inert").unwrap();
        let id = vault.quarantine(&file, "Test").unwrap();
        let to = base.join("d").join("x");
        let options = prx_sd_quarantine::RestoreOptions::new();
        // Run as root, a restore into the temporary directory (owned by
        // root) first asks the root-owned-directory question (design 4.3);
        // it is answered with its token, as a client does after asking,
        // because only the report's shape matters here.
        let mut report = match vault.restore_with_options(id, RestoreTo::Path(&to), options) {
            Ok(report) => report,
            Err(e) => match e.downcast_ref::<RestoreDenied>() {
                Some(RestoreDenied::RootOwnedDirectory { confirm, .. })
                    if prx_sd_safefs::fsat::effective_uid() == 0 =>
                {
                    vault
                        .restore_with_options(id, RestoreTo::Path(&to), options.confirm_root_owned_directory(*confirm))
                        .unwrap()
                }
                _ => panic!("restore refused: {e:#}"),
            },
        };
        report.path = PathBuf::from("/home/u/x");
        report.uid = Some(1000);
        report.gid = Some(20);
        report.created_dirs = vec![PathBuf::from("/home/u/d")];
        report
    }

    #[test]
    fn restore_symlink_refusal_carries_detail() {
        let err = anyhow::Error::new(RestoreDenied::Symlink {
            path: PathBuf::from("/tmp/shared/l"),
            reason: prx_sd_safefs::error::SymlinkReason::WritableByOthers,
            link_owner: Some(1000),
            link_target: Some(PathBuf::from("../real")),
            suggested: Some(PathBuf::from("/tmp/real")),
        });
        let mapped = map_restore_error(&err, Path::new("/tmp/shared/l/x"));
        let dto = mapped.to_dto();
        let SdkError::Refused {
            reason: Refusal::Symlink,
            path,
            detail: Some(detail),
        } = mapped
        else {
            panic!("expected a symlink refusal with detail");
        };
        assert_eq!(path, Some(SdkPath::from(Path::new("/tmp/shared/l"))));
        assert_eq!(
            detail,
            RefusalDetail::Symlink {
                reason: crate::error::SymlinkReason::WritableByOthers,
                link_owner: Some(1000),
                link_target: Some(SdkPath::from(Path::new("../real"))),
                suggested_path: Some(SdkPath::from(Path::new("/tmp/real"))),
            }
        );
        assert_eq!(dto.detail, Some(detail));
        let json = serde_json::to_value(&dto).unwrap();
        assert_eq!(json.pointer("/detail/type"), Some(&serde_json::json!("symlink")));
        assert_eq!(
            json.pointer("/detail/reason"),
            Some(&serde_json::json!("writable_by_others"))
        );
        // The message carries neither the target nor the suggestion.
        assert!(!dto.message.contains("real"), "{}", dto.message);
    }

    #[test]
    fn restore_error_maps_ownership_not_applied() {
        let err = anyhow::Error::new(RestoreDenied::OwnershipNotApplied {
            path: PathBuf::from("/nfs/home/u"),
        });
        let mapped = map_restore_error(&err, Path::new("/nfs/home/u/x"));
        assert!(matches!(
            &mapped,
            SdkError::Refused { reason: Refusal::OwnershipNotApplied, path: Some(p), detail: None }
                if *p == SdkPath::from(Path::new("/nfs/home/u"))
        ));
        assert_eq!(
            serde_json::to_value(Refusal::OwnershipNotApplied).unwrap(),
            "ownership_not_applied"
        );
        // Confirmations become `NeedsConfirmation` with the token.
        let token = DirConfirmation { dev: 3, ino: 4 };
        let root = anyhow::Error::new(RestoreDenied::RootOwnedDirectory {
            path: PathBuf::from("/etc/app"),
            confirm: token,
        });
        let mapped = map_restore_error(&root, Path::new("/etc/app/x"));
        assert_eq!(mapped.code(), crate::ErrorCode::NeedsConfirmation);
        assert_eq!(
            mapped.to_dto().confirmation,
            Some(Confirmation::RootOwnedDirectory { token })
        );
        let vault = anyhow::Error::new(RestoreDenied::UntrustedVault {
            path: PathBuf::from("/home/u/.prx-sd/quarantine"),
        });
        assert!(matches!(
            map_restore_error(&vault, Path::new("/etc/passwd")),
            SdkError::Refused {
                reason: Refusal::UntrustedVault,
                ..
            }
        ));
    }

    #[test]
    fn replace_permission_denied_maps_to_replace_file() {
        let err =
            anyhow::Error::new(io::Error::from(io::ErrorKind::PermissionDenied)).context(RestoreStage::ReplaceFile {
                dir: PathBuf::from("/srv/shared"),
            });
        match map_restore_error(&err, Path::new("/srv/shared/x")) {
            SdkError::PermissionDenied { operation, path, hint } => {
                assert_eq!(operation, Operation::ReplaceFile);
                assert_eq!(path, Some(SdkPath::from(Path::new("/srv/shared"))));
                assert!(hint.contains("write access to its directory"), "{hint}");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(serde_json::to_value(Operation::ReplaceFile).unwrap(), "replace_file");
        // Without a stage it stays `RestoreFile` on the requested path.
        let plain = anyhow::Error::new(io::Error::from(io::ErrorKind::PermissionDenied));
        assert!(matches!(
            map_restore_error(&plain, Path::new("/x")),
            SdkError::PermissionDenied {
                operation: Operation::RestoreFile,
                ..
            }
        ));
    }

    fn denied_at(stage: AddStage) -> anyhow::Error {
        anyhow::Error::new(io::Error::from(io::ErrorKind::PermissionDenied)).context(stage)
    }

    #[test]
    fn add_permission_error_in_vault_maps_to_write_quarantine() {
        match map_add_error(
            &denied_at(AddStage::WriteVault),
            Path::new("/home/u/x"),
            Path::new("/v"),
        ) {
            SdkError::PermissionDenied { operation, path, .. } => {
                assert_eq!(operation, Operation::WriteQuarantine);
                assert_eq!(path, Some(SdkPath::from(Path::new("/v"))));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn add_permission_error_on_source_maps_to_read_file() {
        match map_add_error(
            &denied_at(AddStage::ReadSource),
            Path::new("/home/u/x"),
            Path::new("/v"),
        ) {
            SdkError::PermissionDenied { operation, path, .. } => {
                assert_eq!(operation, Operation::ReadFile);
                assert_eq!(path, Some(SdkPath::from(Path::new("/home/u/x"))));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn add_permission_error_on_unlink_maps_to_remove_file() {
        match map_add_error(
            &denied_at(AddStage::RemoveOriginal),
            Path::new("/home/u/x"),
            Path::new("/v"),
        ) {
            SdkError::PermissionDenied { operation, path, hint } => {
                assert_eq!(operation, Operation::RemoveFile);
                assert_eq!(path, Some(SdkPath::from(Path::new("/home/u/x"))));
                assert_eq!(
                    hint,
                    "the file's directory is not writable by this user; the file was not quarantined"
                );
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(serde_json::to_value(Operation::RemoveFile).unwrap(), "remove_file");
    }

    #[test]
    fn too_large_refusal_carries_size_and_limit() {
        let denied = QuarantineDenied::SourceTooLarge {
            path: PathBuf::from("/big"),
            size: 5_000,
            limit: 4_096,
        };
        let mapped = map_add_error(&anyhow::Error::new(denied), Path::new("/big"), Path::new("/v"));
        assert_eq!(
            mapped.to_dto().detail,
            Some(RefusalDetail::TooLarge {
                size: 5_000,
                limit: 4_096
            })
        );
        let json = serde_json::to_value(mapped.to_dto()).unwrap();
        assert_eq!(
            json.get("detail"),
            Some(&serde_json::json!({"type": "too_large", "size": 5000, "limit": 4096}))
        );
    }
}
