//! Quarantine vault operations.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use chrono::{DateTime, Utc};
use prx_sd_quarantine::{AddOptions, Quarantine, QuarantineDenied, QuarantineMeta, RestoreDenied, RestoreOptions};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{ErrorDto, Operation, Refusal, SdkError};
use crate::path::SdkPath;
use crate::scan::Finding;
use crate::settings::load_scan_config;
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
fn open_existing(dir: &Path) -> Result<Option<Quarantine>, SdkError> {
    let op = Operation::ReadQuarantine;
    let key = dir.join(".key");
    let meta = dir.join("meta");
    if probe(dir, op)?.is_none() || probe(&key, op)?.is_none() || probe(&meta, op)?.is_none() {
        return Ok(None);
    }
    // `Quarantine::new` opens the key without following a link and without
    // blocking (a FIFO planted at `.key` cannot hang this call) and keeps the
    // I/O error in its chain, so a permission problem maps to
    // `PermissionDenied`.
    Quarantine::new(dir.to_path_buf())
        .map(Some)
        .map_err(|e| SdkError::engine("failed to open quarantine vault", &e, op, Some(dir)))
}

fn list_existing(dir: &Path) -> Result<Vec<(Uuid, QuarantineMeta)>, SdkError> {
    open_existing(dir)?.map_or_else(
        || Ok(Vec::new()),
        |vault| {
            vault
                .list()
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
        return SdkError::engine("failed to restore", err, Operation::RestoreFile, Some(requested));
    };
    let path = Some(SdkPath::from(denied.path()));
    let refused = |reason| SdkError::Refused {
        reason,
        path: path.clone(),
    };
    match denied {
        RestoreDenied::ParentDirComponent { .. } => refused(Refusal::ParentDirComponent),
        RestoreDenied::SystemDirectory { .. } => refused(Refusal::SystemDirectory),
        RestoreDenied::Symlink { .. } => refused(Refusal::Symlink),
        RestoreDenied::TargetChanged { .. } => refused(Refusal::TargetChanged),
        RestoreDenied::NotARegularFile { .. } => refused(Refusal::NotARegularFile),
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

/// Map an error of `Quarantine::add` (design 7.3, contract A4).
fn map_add_error(err: &anyhow::Error, requested: &Path) -> SdkError {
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
        return SdkError::Refused {
            reason,
            path: Some(SdkPath::from(denied.path())),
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
    SdkError::engine("failed to quarantine file", err, Operation::ReadFile, Some(requested))
}

fn add_blocking(dir: &Path, path: &Path, threat_name: &str, options: AddOptions) -> Result<QuarantineId, SdkError> {
    // Absolute against the current directory now, without resolving links,
    // so the stored original path never depends on a later process's current
    // directory. Every other check runs in the vault on descriptors (contract
    // A4); a refused add never falls back to a path-based operation.
    let absolute = std::path::absolute(path)
        .map_err(|e| SdkError::io("failed to make path absolute", e, Operation::ReadFile, Some(path)))?;
    let vault = Quarantine::new(dir.to_path_buf()).map_err(|e| {
        SdkError::engine(
            "failed to open quarantine vault",
            &e,
            Operation::WriteQuarantine,
            Some(dir),
        )
    })?;
    vault
        .add(&absolute, threat_name, options)
        .map(|report| QuarantineId(report.id))
        .map_err(|e| map_add_error(&e, &absolute))
}

fn restore_blocking(dir: &Path, id: QuarantineId, target: RestoreTarget, overwrite: bool) -> Result<SdkPath, SdkError> {
    let (vault, meta) = open_with_entry(dir, id)?;
    let requested = match target {
        RestoreTarget::Original => meta.original_path,
        RestoreTarget::Path(path) => path,
    };
    let restored = vault
        .restore_with_options(id.0, &requested, RestoreOptions::new().overwrite(overwrite))
        .map_err(|e| map_restore_error(&e, &requested))?
        .path;
    vault.delete(id.0).map_err(|e| SdkError::Io {
        context: format!(
            "restored to {} but failed to remove quarantine entry {id}; a copy is still in the vault",
            restored.display()
        ),
        source: io::Error::other(format!("{e:#}")),
    })?;
    Ok(SdkPath::from(restored))
}

impl Sdk {
    fn quarantine_dir(&self) -> PathBuf {
        self.inner.paths.quarantine.as_path().to_path_buf()
    }

    /// Quarantined files, newest first. Empty when the vault does not exist;
    /// never creates it.
    pub async fn quarantine_list(&self) -> Result<Vec<QuarantineEntry>, SdkError> {
        let dir = self.quarantine_dir();
        blocking(move || {
            Ok(list_existing(&dir)?
                .into_iter()
                .map(|(id, meta)| entry_from(id, meta))
                .collect())
        })
        .await
    }

    /// Count and total size of the quarantined files.
    pub async fn quarantine_stats(&self) -> Result<QuarantineStats, SdkError> {
        let dir = self.quarantine_dir();
        blocking(move || Ok(stats_of(&list_existing(&dir)?))).await
    }

    /// Resolve a full UUID or a prefix of at least four hexadecimal digits.
    pub async fn quarantine_resolve(&self, id_or_prefix: &str) -> Result<QuarantineId, SdkError> {
        let dir = self.quarantine_dir();
        let input = id_or_prefix.to_string();
        blocking(move || resolve_in(&list_existing(&dir)?, &input)).await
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
        let path = path.to_path_buf();
        let threat_name = threat_name.to_string();
        blocking(move || add_blocking(&dir, &path, &threat_name, AddOptions::new())).await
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
    pub async fn quarantine_finding(&self, finding: &Finding) -> Result<QuarantineId, SdkError> {
        let dir = self.quarantine_dir();
        let data_dir = self.inner.paths.data_dir.as_path().to_path_buf();
        let config_file = self.inner.paths.config_file.as_path().to_path_buf();
        let path = finding.path.as_path().to_path_buf();
        let threat_name = finding.threat_name.clone().unwrap_or_else(|| "Unknown".to_string());
        let stamp = finding.file_token.map(prx_sd_core::FileStamp::from);
        blocking(move || {
            let max_len = load_scan_config(&data_dir, &config_file)?.max_file_size;
            let options = AddOptions::new().expect_if(stamp).max_len(max_len);
            add_blocking(&dir, &path, &threat_name, options)
        })
        .await
    }

    /// Restore an entry and remove it from the vault. Returns the physical
    /// path the file was written to.
    ///
    /// The target is resolved once, component by component from `/` with
    /// directory descriptors; a symbolic link is followed only in a trusted
    /// directory ([`Refusal::Symlink`]). Refuses a relative target, including
    /// a relative original path from old metadata ([`SdkError::InvalidInput`]),
    /// a target with a `..` component, a target in a system directory, a
    /// symbolic link or non-regular file at the target, and an existing file
    /// unless `overwrite` is set ([`SdkError::AlreadyExists`]), all before
    /// anything is decrypted or created. Creates missing parent directories
    /// with mode `0700` and the file with mode `0600`. A race detected while
    /// writing returns [`Refusal::TargetChanged`]; only what this call created
    /// is removed and the entry stays in the vault. On Windows every restore
    /// returns [`SdkError::NotSupported`]. If the entry cannot be removed
    /// after the restore, returns [`SdkError::Io`] naming the restored path.
    pub async fn quarantine_restore(
        &self,
        id: QuarantineId,
        target: RestoreTarget,
        overwrite: bool,
    ) -> Result<SdkPath, SdkError> {
        let dir = self.quarantine_dir();
        blocking(move || restore_blocking(&dir, id, target, overwrite)).await
    }

    /// Permanently delete one entry.
    pub async fn quarantine_delete(&self, id: QuarantineId) -> Result<(), SdkError> {
        let dir = self.quarantine_dir();
        blocking(move || {
            let (vault, _) = open_with_entry(&dir, id)?;
            vault
                .delete(id.0)
                .map_err(|e| SdkError::engine("failed to delete entry", &e, Operation::WriteQuarantine, Some(&dir)))
        })
        .await
    }

    /// Permanently delete every entry, continuing past individual failures.
    pub async fn quarantine_delete_all(&self) -> Result<DeleteAllReport, SdkError> {
        let dir = self.quarantine_dir();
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
                    Ok(()) => report.deleted += 1,
                    Err(e) => {
                        let err =
                            SdkError::engine("failed to delete entry", &e, Operation::WriteQuarantine, Some(&dir));
                        report.failed.push((QuarantineId(id), err.to_dto()));
                    }
                }
            }
            Ok(report)
        })
        .await
    }
}

pub fn stats_of(entries: &[(Uuid, QuarantineMeta)]) -> QuarantineStats {
    QuarantineStats {
        count: u64::try_from(entries.len()).unwrap_or(u64::MAX),
        total_size: entries.iter().map(|(_, m)| m.file_size).sum(),
    }
}

/// Stats of an existing vault without creating it; `None` when absent.
pub fn stats_if_exists(dir: &Path) -> Result<Option<QuarantineStats>, SdkError> {
    match open_existing(dir)? {
        None if probe(dir, Operation::ReadQuarantine)?.is_none() => Ok(None),
        None => Ok(Some(QuarantineStats::default())),
        Some(vault) => vault
            .list()
            .map(|entries| Some(stats_of(&entries)))
            .map_err(|e| SdkError::engine("failed to list quarantine", &e, Operation::ReadQuarantine, Some(dir))),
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
            nonce: [0; 12],
            format_version: prx_sd_quarantine::META_FORMAT_VERSION,
            source: None,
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
            } => assert_eq!(path, Some(SdkPath::from(Path::new("/home/u/new")))),
            other => panic!("{other:?}"),
        }
        let link = anyhow::Error::new(RestoreDenied::Symlink {
            path: PathBuf::from("/tmp/l"),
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
            match map_add_error(&anyhow::Error::new(denied), requested) {
                SdkError::Refused { reason, path: got } => {
                    assert_eq!(reason, expected);
                    assert_eq!(got, Some(path));
                }
                other => panic!("{other:?}"),
            }
        }
        let missing = anyhow::Error::new(io::Error::from(io::ErrorKind::NotFound)).context("not found: /home/u/x");
        assert!(matches!(
            map_add_error(&missing, requested),
            SdkError::NotFound { what: "file", .. }
        ));
        let denied_io =
            anyhow::Error::new(io::Error::from(io::ErrorKind::PermissionDenied)).context("failed to open file");
        assert!(matches!(
            map_add_error(&denied_io, requested),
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
        match map_add_error(&anyhow::Error::new(denied), Path::new("/root/x")) {
            SdkError::Refused { reason, path } => {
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
}
