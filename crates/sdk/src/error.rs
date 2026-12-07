//! Error type of the SDK and its serialisable form.

use std::fmt;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

pub use prx_sd_quarantine::{DirConfirmation, OwnerChangeConfirmation, OwnerChangeReason};

use crate::job::JobKind;
use crate::path::SdkPath;

/// Why the SDK refused an operation on a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Refusal {
    /// The path lies in a protected system location.
    SystemDirectory,
    /// The path contains a `..` component.
    ParentDirComponent,
    /// The path is, or resolves through, a symbolic link that is not
    /// followed: in a directory that is not trusted (writable by someone other
    /// than its owner, owned by someone other than root or the caller, or on a
    /// `nosuid`, FUSE or ownership-ignoring file system), dangling, or the
    /// target itself.
    Symlink,
    /// The path is not a regular file.
    NotARegularFile,
    /// An archive entry would be written outside the extraction directory.
    ArchiveEntryEscapes,
    /// An archive entry is a link or device.
    ArchiveEntryLink,
    /// An archive is larger than allowed.
    ArchiveTooLarge,
    /// A path component or the target changed during the operation; nothing
    /// was written or removed outside the walked directories.
    TargetChanged,
    /// Running as root, the file to quarantine has other links, and either
    /// its owner does not own the parent directory or the parent is writable
    /// by group or others.
    HardLinked,
    /// The vault's file system would fall below the free-space floor.
    VaultFull,
    /// The file is larger than this add accepts (the vault's restore limit,
    /// or for `quarantine_finding` the scan size limit); nothing was read and
    /// it was left in place.
    TooLarge,
    /// The quarantine vault is not root's (owned by another user, writable
    /// by others, or on a `nosuid`, FUSE or ownership-ignoring file system).
    /// Running as root, a restore to the recorded original path from such a
    /// vault is refused, and an add into it is accepted only for a file owned
    /// by the vault's single non-root owner (contract A1, A25); `path` is the
    /// vault directory.
    UntrustedVault,
    /// Running as root, an entry the signature update relies on is not
    /// root's alone (contract A28): a directory of the data directory's
    /// physical path (from `/` down to it, or to its nearest existing
    /// ancestor), `signatures/`, `yara/` or `ioc/` is on an untrusted mount,
    /// owned by another user or writable by group or others (no sticky
    /// exception), or `signatures/data.mdb` or `signatures/lock.mdb` is owned
    /// by another user, writable by group or others, or has other hard
    /// links. `owner` is that entry's `st_uid` as reported; the error's path
    /// is the entry's physical path.
    UntrustedDataDir { cause: DataDirCause, owner: u32 },
    /// Running as root, the file system did not apply the owner or mode a
    /// restore set (for example NFS with `root_squash`); nothing was
    /// restored and an empty directory may be left; `path` is the directory
    /// (contract A14).
    OwnershipNotApplied,
    /// The data directory is not trusted for this user (another user can
    /// change it, see `prx_sd_core::DataDirTrust`), and the operation would
    /// write into it, download what it names, change the hosts file from
    /// what it holds, or act on lists another user could have planted; `path`
    /// is the data directory (P008 batch 2b-F2).
    DataDirNotTrusted,
    /// Not running as root, the signature database of a trusted data
    /// directory was not opened: the entry the error's `path` names
    /// (`signatures`, `signatures/data.mdb`, `signatures/lock.mdb`, or the
    /// data directory itself for [`SignatureDbCause::DataDirChanged`])
    /// failed the entry check of P008 design 16.4 (contract A33). `owner` is
    /// that entry's `st_uid` when it was read. Root's signature update keeps
    /// [`Refusal::UntrustedDataDir`] (A28).
    SignatureDbUntrusted {
        cause: SignatureDbCause,
        owner: Option<u32>,
    },
}

/// What failed the entry check of the signature database
/// ([`Refusal::SignatureDbUntrusted`], contract A33).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SignatureDbCause {
    /// A symbolic link (or, on Windows, a reparse point).
    Symlink,
    /// `signatures` is not a directory (for example a plain file).
    NotADirectory,
    /// `data.mdb` or `lock.mdb` is not a regular file.
    NotARegularFile,
    /// Owned by neither root nor the caller.
    ForeignOwner,
    /// Writable by group or others.
    WritableByOthers,
    /// On a file system whose ownership claims are not believed.
    UntrustedMount,
    /// A database file with other hard links (checked for root only).
    HardLinked,
    /// The data directory is gone, was replaced, or it or a directory
    /// above it can now be changed by another user.
    DataDirChanged,
}

/// Why a symbolic link was not followed (contract A14).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SymlinkReason {
    /// The link's directory is on a file system whose ownership is not
    /// trusted.
    UntrustedMount,
    /// The link's directory is owned by someone other than root or the
    /// caller.
    UntrustedOwner,
    /// The link's directory is writable by someone other than its owner.
    WritableByOthers,
    /// The link points to nothing.
    Dangling,
    /// Too many links, or a loop.
    TooManyLinks,
    /// The target itself is a link.
    TargetIsLink,
}

impl From<prx_sd_safefs::error::SymlinkReason> for SymlinkReason {
    fn from(r: prx_sd_safefs::error::SymlinkReason) -> Self {
        use prx_sd_safefs::error::SymlinkReason as S;
        match r {
            S::UntrustedMount => Self::UntrustedMount,
            S::WritableByOthers => Self::WritableByOthers,
            S::Dangling => Self::Dangling,
            S::TooManyLinks => Self::TooManyLinks,
            S::TargetIsLink => Self::TargetIsLink,
            // `UntrustedOwner`, and any reason added to safefs later: the
            // link is not followed because its directory is not trusted.
            _ => Self::UntrustedOwner,
        }
    }
}

/// Facts that come with some refusals (contract A14, A26); `None` for
/// every other refusal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum RefusalDetail {
    /// A symbolic link that was not followed.
    Symlink {
        reason: SymlinkReason,
        /// Uid owning the link, when it could be read consistently.
        link_owner: Option<u32>,
        /// Raw link content. Untrusted text: sanitise before display.
        link_target: Option<SdkPath>,
        /// Lexical resolution, present only when the link is owned by the
        /// caller's effective uid. A display aid: offer it as an explicit
        /// action, never prefill it.
        suggested_path: Option<SdkPath>,
    },
    /// The file is larger than the add accepts (bytes).
    TooLarge { size: u64, limit: u64 },
}

/// What a restore needs confirmed before it goes ahead (contract A1).
///
/// The token is opaque: pass it back unchanged in the matching
/// [`crate::RestoreOptions`] field; one that no longer matches is ignored
/// and the same refusal returns with a fresh token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Confirmation {
    /// Running as root, the target's deepest existing directory is owned by
    /// root (sticky world-writable directories excepted).
    RootOwnedDirectory { token: DirConfirmation },
    /// Running as root, the restored file would belong to a user who could
    /// not read it before, or the directory's ownership is not trusted.
    OwnerChange {
        from: Option<u32>,
        to: u32,
        recorded_mode: Option<u32>,
        reason: OwnerChangeReason,
        token: OwnerChangeConfirmation,
    },
}

impl fmt::Display for Confirmation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootOwnedDirectory { .. } => f.write_str("the directory is owned by root"),
            Self::OwnerChange { to, reason, .. } => match reason {
                OwnerChangeReason::NotReadable => write!(f, "the file would belong to uid {to}, who could not read it"),
                OwnerChangeReason::NoRecord => write!(f, "the file would belong to uid {to}; no owner was recorded"),
                OwnerChangeReason::UntrustedMount => {
                    f.write_str("the directory is on a file system whose ownership is not trusted")
                }
            },
        }
    }
}

/// Why an entry of the data directory is not trusted for a signature update
/// as root ([`Refusal::UntrustedDataDir`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DataDirCause {
    /// On a `nosuid`, FUSE or ownership-ignoring file system, whose ownership
    /// claims are not believed.
    UntrustedMount,
    /// Owned by a user other than root.
    ForeignOwner,
    /// Writable by group or others (sticky directories included).
    WritableByOthers,
    /// A signature database file with more than one link.
    HardLinked,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SystemDirectory => "system directory",
            Self::ParentDirComponent => "path contains '..'",
            Self::Symlink => "symbolic link",
            Self::NotARegularFile => "not a regular file",
            Self::ArchiveEntryEscapes => "archive entry escapes the target",
            Self::ArchiveEntryLink => "archive entry is a link",
            Self::ArchiveTooLarge => "archive too large",
            Self::TargetChanged => "the target changed during the operation",
            Self::HardLinked => "the file has other hard links",
            Self::VaultFull => "the quarantine vault's file system is full",
            Self::TooLarge => "the file is too large to quarantine",
            Self::UntrustedVault => "the quarantine vault is not root's",
            Self::UntrustedDataDir { cause, owner } => match cause {
                DataDirCause::ForeignOwner => {
                    return write!(
                        f,
                        "running as root on a data directory path that belongs to uid {owner}"
                    );
                }
                DataDirCause::WritableByOthers => "running as root on a data directory path that other users can write",
                DataDirCause::UntrustedMount => {
                    "running as root on a data directory on a file system whose ownership is not trusted"
                }
                DataDirCause::HardLinked => "running as root, a signature database file has other hard links",
            },
            Self::OwnershipNotApplied => "the file system did not apply the owner or mode",
            Self::DataDirNotTrusted => "the data directory is not trusted for this user",
            Self::SignatureDbUntrusted { cause, owner } => {
                f.write_str("the signature database was not opened: ")?;
                return match (cause, owner) {
                    (SignatureDbCause::ForeignOwner, Some(owner)) => write!(f, "the entry belongs to uid {owner}"),
                    _ => f.write_str(match cause {
                        SignatureDbCause::Symlink => "the entry is a symbolic link",
                        SignatureDbCause::NotADirectory => "the entry is not a directory",
                        SignatureDbCause::NotARegularFile => "the entry is not a regular file",
                        SignatureDbCause::ForeignOwner => "the entry belongs to another user",
                        SignatureDbCause::WritableByOthers => "the entry is writable by group or others",
                        SignatureDbCause::UntrustedMount => {
                            "the entry is on a file system whose ownership is not trusted"
                        }
                        SignatureDbCause::HardLinked => "the entry has other hard links",
                        SignatureDbCause::DataDirChanged => {
                            "the data directory is gone, was replaced, or can now be changed by another user"
                        }
                    }),
                };
            }
        })
    }
}

/// The operation that hit a permission error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Operation {
    ModifyHostsFile,
    ReadDataDir,
    WriteDataDir,
    ReadQuarantine,
    WriteQuarantine,
    RestoreFile,
    ReadFile,
    WatchPath,
    /// An overwrite could not create its replacement file: the caller cannot
    /// write the target's directory; `path` is the directory (contract A14).
    ReplaceFile,
    /// An add could not remove the original from its directory; the new entry
    /// was removed again and nothing was quarantined; `path` is the file
    /// (contract A26).
    RemoveFile,
}

impl Operation {
    /// A hint that names the usual fix.
    pub(crate) fn hint(self) -> String {
        match self {
            Self::ModifyHostsFile => "changing the hosts file needs root; run `sudo sd tui`",
            Self::ReadDataDir | Self::WriteDataDir | Self::ReadQuarantine | Self::WriteQuarantine => {
                "the data directory belongs to another user; run as that user, or `sudo sd tui --data-dir <dir>`"
            }
            Self::RestoreFile => "the target is not writable for this user; choose another target or run `sudo sd tui`",
            Self::ReadFile => "the file is not readable for this user; run `sudo sd tui` to act on it",
            Self::WatchPath => "the path is not readable for this user",
            Self::ReplaceFile => {
                "replacing a file needs write access to its directory, not only to the file; choose another target or \
                 run `sudo sd tui`"
            }
            Self::RemoveFile => "the file's directory is not writable by this user; the file was not quarantined",
        }
        .to_string()
    }
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ModifyHostsFile => "modify the hosts file",
            Self::ReadDataDir => "read the data directory",
            Self::WriteDataDir => "write the data directory",
            Self::ReadQuarantine => "read the quarantine vault",
            Self::WriteQuarantine => "write the quarantine vault",
            Self::RestoreFile => "restore the file",
            Self::ReadFile => "read the file",
            Self::WatchPath => "watch the path",
            Self::ReplaceFile => "replace the file",
            Self::RemoveFile => "remove the file",
        })
    }
}

/// Every error the SDK returns.
///
/// Messages can contain untrusted text (paths, engine messages): sanitise
/// before display.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SdkError {
    #[error("invalid {field}: {reason}")]
    InvalidInput { field: &'static str, reason: String },
    #[error("{what} not found: {id}")]
    NotFound { what: &'static str, id: String },
    #[error("{prefix:?} matches {matches} {what} entries")]
    Ambiguous {
        what: &'static str,
        prefix: String,
        matches: u64,
    },
    #[error("already exists: {}", path.to_string_lossy())]
    AlreadyExists { path: SdkPath },
    #[error("permission denied: cannot {operation}{}", fmt_path(path.as_ref()))]
    PermissionDenied {
        operation: Operation,
        path: Option<SdkPath>,
        hint: String,
    },
    #[error("refused ({reason}){}", fmt_path(path.as_ref()))]
    Refused {
        reason: Refusal,
        path: Option<SdkPath>,
        detail: Option<RefusalDetail>,
    },
    #[error("needs confirmation ({confirmation}): {}", path.to_string_lossy())]
    NeedsConfirmation { confirmation: Confirmation, path: SdkPath },
    #[error("{what} is not supported: {hint}")]
    NotSupported { what: &'static str, hint: String },
    #[error("a {job} job is already running")]
    Busy { job: JobKind },
    #[error("cancelled")]
    Cancelled,
    #[error("{context}: {message}")]
    Network { context: String, message: String },
    #[error("{what} integrity check failed: expected {expected}, got {actual}")]
    Integrity {
        what: &'static str,
        expected: String,
        actual: String,
    },
    #[error("{what} is corrupt: {detail}")]
    Corrupt { what: &'static str, detail: String },
    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: io::Error,
    },
    #[error("{context}: {message}")]
    Engine { context: String, message: String },
}

fn fmt_path(path: Option<&SdkPath>) -> String {
    path.map_or_else(String::new, |p| format!(": {}", p.to_string_lossy()))
}

/// Closed list of error codes, one per [`SdkError`] variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ErrorCode {
    InvalidInput,
    NotFound,
    Ambiguous,
    AlreadyExists,
    PermissionDenied,
    Refused,
    NeedsConfirmation,
    NotSupported,
    Busy,
    Cancelled,
    Network,
    Integrity,
    Corrupt,
    Io,
    Engine,
}

/// Serialisable form of an [`SdkError`].
///
/// Untrusted text: sanitise before display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ErrorDto {
    pub code: ErrorCode,
    pub message: String,
    pub path: Option<SdkPath>,
    pub hint: Option<String>,
    /// The confirmation a [`SdkError::NeedsConfirmation`] asks for.
    pub confirmation: Option<Confirmation>,
    /// The detail of a [`SdkError::Refused`].
    pub detail: Option<RefusalDetail>,
}

impl SdkError {
    /// The error code of this error.
    pub const fn code(&self) -> ErrorCode {
        match self {
            Self::InvalidInput { .. } => ErrorCode::InvalidInput,
            Self::NotFound { .. } => ErrorCode::NotFound,
            Self::Ambiguous { .. } => ErrorCode::Ambiguous,
            Self::AlreadyExists { .. } => ErrorCode::AlreadyExists,
            Self::PermissionDenied { .. } => ErrorCode::PermissionDenied,
            Self::Refused { .. } => ErrorCode::Refused,
            Self::NeedsConfirmation { .. } => ErrorCode::NeedsConfirmation,
            Self::NotSupported { .. } => ErrorCode::NotSupported,
            Self::Busy { .. } => ErrorCode::Busy,
            Self::Cancelled => ErrorCode::Cancelled,
            Self::Network { .. } => ErrorCode::Network,
            Self::Integrity { .. } => ErrorCode::Integrity,
            Self::Corrupt { .. } => ErrorCode::Corrupt,
            Self::Io { .. } => ErrorCode::Io,
            Self::Engine { .. } => ErrorCode::Engine,
        }
    }

    /// The serialisable form of this error.
    pub fn to_dto(&self) -> ErrorDto {
        let (path, hint) = match self {
            Self::AlreadyExists { path } | Self::NeedsConfirmation { path, .. } => (Some(path.clone()), None),
            Self::PermissionDenied { path, hint, .. } => (path.clone(), Some(hint.clone())),
            Self::Refused { path, .. } => (path.clone(), None),
            Self::NotSupported { hint, .. } => (None, Some(hint.clone())),
            _ => (None, None),
        };
        let confirmation = match self {
            Self::NeedsConfirmation { confirmation, .. } => Some(confirmation.clone()),
            _ => None,
        };
        let detail = match self {
            Self::Refused { detail, .. } => detail.clone(),
            _ => None,
        };
        ErrorDto {
            code: self.code(),
            message: self.to_string(),
            path,
            hint,
            confirmation,
            detail,
        }
    }

    /// A refusal without detail.
    pub(crate) const fn refused(reason: Refusal, path: Option<SdkPath>) -> Self {
        Self::Refused {
            reason,
            path,
            detail: None,
        }
    }

    pub(crate) fn invalid(field: &'static str, reason: impl Into<String>) -> Self {
        Self::InvalidInput {
            field,
            reason: reason.into(),
        }
    }

    pub(crate) fn permission(operation: Operation, path: Option<&Path>) -> Self {
        Self::PermissionDenied {
            operation,
            path: path.map(SdkPath::from),
            hint: operation.hint(),
        }
    }

    /// Map an I/O error; `PermissionDenied` becomes [`SdkError::PermissionDenied`].
    pub(crate) fn io(context: impl Into<String>, source: io::Error, operation: Operation, path: Option<&Path>) -> Self {
        if source.kind() == io::ErrorKind::PermissionDenied {
            Self::permission(operation, path)
        } else {
            Self::Io {
                context: context.into(),
                source,
            }
        }
    }

    /// Map an error of a `prx_sd_safefs::ops` helper on a file the SDK
    /// calls `what` (P002 batch 1e design 12.1): a symbolic link or another
    /// type at the name is [`SdkError::Refused`], a file over the helper's
    /// size limit is [`SdkError::Corrupt`], an I/O error maps as in
    /// [`SdkError::io`].
    pub(crate) fn from_op(
        context: &str,
        err: prx_sd_safefs::error::OpError,
        operation: Operation,
        what: &'static str,
    ) -> Self {
        use prx_sd_safefs::error::{Denied, OpError};
        let refused = |reason, path: &Path| Self::refused(reason, Some(SdkPath::from(path)));
        match err {
            OpError::Denied(Denied::Symlink { path, .. }) => refused(Refusal::Symlink, &path),
            OpError::Denied(Denied::NotARegularFile { path }) => refused(Refusal::NotARegularFile, &path),
            OpError::Denied(Denied::HardLinked { path, .. }) => refused(Refusal::HardLinked, &path),
            OpError::Denied(Denied::Changed { path } | Denied::FileChanged { path }) => {
                refused(Refusal::TargetChanged, &path)
            }
            OpError::Denied(Denied::TooLarge { len, max, .. }) => Self::Corrupt {
                what,
                detail: format!("larger than {max} bytes ({len} bytes); not read"),
            },
            OpError::Denied(denied) => Self::invalid("path", denied.to_string()),
            OpError::NotFound { path } => Self::io(
                context.to_string(),
                io::Error::new(io::ErrorKind::NotFound, format!("not found: {}", path.display())),
                operation,
                Some(&path),
            ),
            OpError::Io { path, source } => Self::io(context.to_string(), source, operation, Some(&path)),
            other => Self::Engine {
                context: context.to_string(),
                message: other.to_string(),
            },
        }
    }

    /// Flatten an engine error. A permission error anywhere in the chain
    /// becomes [`SdkError::PermissionDenied`]; another I/O error becomes
    /// [`SdkError::Io`]; anything else [`SdkError::Engine`].
    pub(crate) fn engine(
        context: impl Into<String>,
        err: &anyhow::Error,
        operation: Operation,
        path: Option<&Path>,
    ) -> Self {
        let io_kind = err
            .chain()
            .find_map(|cause| cause.downcast_ref::<io::Error>())
            .map(io::Error::kind);
        match io_kind {
            Some(io::ErrorKind::PermissionDenied) => Self::permission(operation, path),
            Some(kind) => Self::Io {
                context: context.into(),
                source: io::Error::new(kind, format!("{err:#}")),
            },
            None => Self::Engine {
                context: context.into(),
                message: format!("{err:#}"),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn dto_carries_code_path_and_hint() {
        let err = SdkError::permission(Operation::RestoreFile, Some(Path::new("/x")));
        let dto = err.to_dto();
        assert_eq!(dto.code, ErrorCode::PermissionDenied);
        assert_eq!(dto.path, Some(SdkPath::from(PathBuf::from("/x"))));
        assert!(dto.hint.is_some());
        let json = serde_json::to_value(&dto).unwrap();
        assert_eq!(json.get("code"), Some(&serde_json::json!("permission_denied")));
    }

    #[test]
    fn engine_error_with_permission_cause_maps_to_permission_denied() {
        let io = io::Error::new(io::ErrorKind::PermissionDenied, "nope");
        let err = anyhow::Error::new(io).context("outer");
        let mapped = SdkError::engine("ctx", &err, Operation::ReadQuarantine, None);
        assert_eq!(mapped.code(), ErrorCode::PermissionDenied);

        let plain = anyhow::anyhow!("boom");
        assert_eq!(
            SdkError::engine("ctx", &plain, Operation::ReadQuarantine, None).code(),
            ErrorCode::Engine
        );
    }

    #[test]
    fn refusal_and_operation_serialise_snake_case() {
        assert_eq!(
            serde_json::to_value(Refusal::SystemDirectory).unwrap(),
            "system_directory"
        );
        assert_eq!(serde_json::to_value(Refusal::TargetChanged).unwrap(), "target_changed");
        assert_eq!(serde_json::to_value(Refusal::HardLinked).unwrap(), "hard_linked");
        assert_eq!(serde_json::to_value(Refusal::VaultFull).unwrap(), "vault_full");
        assert_eq!(serde_json::to_value(Refusal::TooLarge).unwrap(), "too_large");
        for (cause, name, owner) in [
            (DataDirCause::UntrustedMount, "untrusted_mount", 1000),
            (DataDirCause::ForeignOwner, "foreign_owner", 1000),
            (DataDirCause::WritableByOthers, "writable_by_others", 0),
            (DataDirCause::HardLinked, "hard_linked", 0),
        ] {
            let refusal = Refusal::UntrustedDataDir { cause, owner };
            let json = serde_json::to_value(refusal).unwrap();
            assert_eq!(
                json,
                serde_json::json!({"untrusted_data_dir": {"cause": name, "owner": owner}})
            );
            assert_eq!(serde_json::from_value::<Refusal>(json).unwrap(), refusal);
        }
        assert_eq!(
            serde_json::to_value(Refusal::UntrustedVault).unwrap(),
            "untrusted_vault"
        );
        assert_eq!(
            serde_json::to_value(Refusal::DataDirNotTrusted).unwrap(),
            "data_dir_not_trusted"
        );
        assert_eq!(
            serde_json::to_value(Operation::ModifyHostsFile).unwrap(),
            "modify_hosts_file"
        );
    }

    /// Contract A33: the refusal of a signature database that failed the
    /// entry check for a non-root caller, its wire form and its text, which
    /// does not claim root.
    #[test]
    fn signature_db_untrusted_serialises_and_names_the_owner() {
        let refusal = Refusal::SignatureDbUntrusted {
            cause: SignatureDbCause::WritableByOthers,
            owner: Some(0),
        };
        let json = serde_json::to_value(refusal).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"signature_db_untrusted": {"cause": "writable_by_others", "owner": 0}})
        );
        assert_eq!(serde_json::from_value::<Refusal>(json).unwrap(), refusal);
        let text = |cause, owner| Refusal::SignatureDbUntrusted { cause, owner }.to_string();
        assert_eq!(
            text(SignatureDbCause::ForeignOwner, Some(1001)),
            "the signature database was not opened: the entry belongs to uid 1001"
        );
        assert_eq!(
            text(SignatureDbCause::NotADirectory, Some(501)),
            "the signature database was not opened: the entry is not a directory"
        );
        for cause in [
            SignatureDbCause::Symlink,
            SignatureDbCause::NotADirectory,
            SignatureDbCause::NotARegularFile,
            SignatureDbCause::ForeignOwner,
            SignatureDbCause::WritableByOthers,
            SignatureDbCause::UntrustedMount,
            SignatureDbCause::HardLinked,
            SignatureDbCause::DataDirChanged,
        ] {
            assert!(!text(cause, None).contains("root"), "{cause:?}");
        }
    }

    #[test]
    fn untrusted_data_dir_display_names_each_cause() {
        let text = |cause, owner| Refusal::UntrustedDataDir { cause, owner }.to_string();
        assert_eq!(
            text(DataDirCause::ForeignOwner, 1000),
            "running as root on a data directory path that belongs to uid 1000"
        );
        assert_eq!(
            text(DataDirCause::WritableByOthers, 0),
            "running as root on a data directory path that other users can write"
        );
        assert_eq!(
            text(DataDirCause::UntrustedMount, 0),
            "running as root on a data directory on a file system whose ownership is not trusted"
        );
        assert_eq!(
            text(DataDirCause::HardLinked, 0),
            "running as root, a signature database file has other hard links"
        );
    }
}
