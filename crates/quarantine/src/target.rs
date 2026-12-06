//! Restore targets: the refusal type and, on Unix, the two-phase restore.
//!
//! A restore writes a file that was detected as malicious back to disk, often
//! from a process running as root. On Unix it runs in two phases on top of
//! the descriptor walk of `prx_sd_safefs::fsat` (P002 batch 1e design 2.4):
//!
//! - [`resolve`] creates nothing and runs before anything is decrypted:
//!   lexical checks (`..`, relative path, file name), the deny list by name
//!   on the path as requested, the walk of the parent from `/` (a symbolic
//!   link is followed only in a trusted directory), the deny list by
//!   identity on every directory the walk opened and by name on the physical
//!   path, and the check of an existing entry at the target.
//! - [`write`] acts only relative to the deepest directory descriptor the
//!   walk returned: missing directories are created with `mkdirat` mode
//!   `0700` and verified to be the ones this call made, or, when another
//!   process created one first, accepted only when it is indistinguishable
//!   from the one this call would have made (same device, not a deny-list
//!   identity, owned by the restoring user, not writable by group or others;
//!   `prx_sd_safefs::fsat::create_missing_dirs`); the file is created
//!   exclusively with mode `0600` (an overwrite goes through an exclusively
//!   created temporary file renamed over the target in the same directory);
//!   nothing is written into a file that has more than one link.
//!
//! Owner, group and mode follow design 4.2 and the root policy of 4.3: the
//! file is written into an exclusively created `0600` file owned by the
//! restoring process, then (as root) given the owner and group of the
//! deepest pre-existing directory with `fchown`, then its final mode with
//! `fchmod` (the recorded mode masked with `0o775` when the group is the
//! recorded one, `0o755` otherwise, `0600` without a record; setuid, setgid,
//! sticky and other-write are never restored), then the recorded
//! modification time and, on macOS, `com.apple.quarantine`. As root, a
//! root-owned deepest directory (sticky world-writable ones excepted) and an
//! owner change that hands content to a user who could not read it need a
//! confirmation token bound to that directory's identity, and a restore to
//! the recorded original path from a vault that is not root's is refused.
//!
//! No path is resolved twice. After a failure, cleanup removes only what this
//! restore created, each entry only while it is still the object this call
//! holds a descriptor for, and only relative to a parent reached by an
//! identity-checked `..`; anything else is left in place and logged. The
//! number of descriptors held does not depend on the depth of the path.
//!
//! On other platforms restore is refused
//! ([`RestoreDenied::UnsupportedPlatform`]).

#![deny(clippy::disallowed_methods)]

use std::fmt;
use std::path::{Path, PathBuf};

use prx_sd_safefs::error::SymlinkReason;
use serde::{Deserialize, Serialize};

#[cfg(unix)]
use std::ffi::{OsStr, OsString};
#[cfg(unix)]
use std::fs::{File, FileTimes, Permissions};
#[cfg(unix)]
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
#[cfg(unix)]
use std::path::Component;

#[cfg(unix)]
use anyhow::{Context, Result};
#[cfg(unix)]
use prx_sd_safefs::FileStamp;
#[cfg(unix)]
use prx_sd_safefs::error::LinkInfo;
#[cfg(unix)]
use prx_sd_safefs::fsat::{self, CreateError, CreatePolicy, Created, Dir, DirInfo, EntryKind, WalkError};
#[cfg(unix)]
use prx_sd_safefs::hook::{Hook, hook};

#[cfg(unix)]
use crate::deny::DenyList;
use crate::vault::SourceAttributes;

/// Confirmation that a restore may write into a root-owned directory
/// (design 4.3 rule 2).
///
/// The token of a [`RestoreDenied::RootOwnedDirectory`]
/// refusal, passed back unchanged; it binds the directory's identity, so a
/// token for a directory that was replaced or re-created since is ignored.
/// Front ends never construct it themselves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DirConfirmation {
    /// Device of the directory.
    pub dev: u64,
    /// Inode of the directory.
    pub ino: u64,
}

/// Confirmation of an owner change (design 4.3 rule 4, audit P1-3). The
/// token of a [`RestoreDenied::OwnerChange`] refusal, passed back unchanged;
/// it binds the directory's identity and the new owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OwnerChangeConfirmation {
    /// Device of the directory.
    pub dev: u64,
    /// Inode of the directory.
    pub ino: u64,
    /// The uid the restored file would belong to.
    pub to_uid: u32,
}

/// Why a restore as root needs an owner change confirmed (design 4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerChangeReason {
    /// The file was recorded with another owner and without other-read, so
    /// the new owner could not read it before.
    NotReadable,
    /// No owner was recorded (entries quarantined before format 2).
    NoRecord,
    /// The directory is on a file system whose ownership is not trusted
    /// (removable, FUSE, `nosuid`); anyone with access to it may read the
    /// file.
    UntrustedMount,
}

/// Options for [`crate::Quarantine::restore_with_options`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RestoreOptions {
    /// Replace an existing regular file at the target. Symbolic links and
    /// non-regular files are refused even when this is set.
    pub overwrite: bool,
    /// Token from [`RestoreDenied::RootOwnedDirectory`].
    pub root_owned_directory: Option<DirConfirmation>,
    /// Token from [`RestoreDenied::OwnerChange`].
    pub owner_change: Option<OwnerChangeConfirmation>,
}

impl RestoreOptions {
    /// Default options: refuse an existing target, no confirmation.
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

    /// Pass back the token of a [`RestoreDenied::RootOwnedDirectory`] refusal.
    #[must_use]
    pub const fn confirm_root_owned_directory(mut self, confirmation: DirConfirmation) -> Self {
        self.root_owned_directory = Some(confirmation);
        self
    }

    /// Pass back the token of a [`RestoreDenied::OwnerChange`] refusal.
    #[must_use]
    pub const fn confirm_owner_change(mut self, confirmation: OwnerChangeConfirmation) -> Self {
        self.owner_change = Some(confirmation);
        self
    }
}

/// Where a restore writes the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreTo<'a> {
    /// The path recorded in the entry's metadata. As root, refused from a
    /// vault that is not root's ([`RestoreDenied::UntrustedVault`]).
    Original,
    /// A path the caller chose.
    Path(&'a Path),
}

/// What a successful restore wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RestoreReport {
    /// Physical path of the restored file (symbolic links resolved, as seen
    /// when the target was resolved).
    pub path: PathBuf,
    /// Owner of the restored file, when known.
    pub uid: Option<u32>,
    /// Group of the restored file, when known.
    pub gid: Option<u32>,
    /// Permission bits of the restored file, when known.
    pub mode: Option<u32>,
    /// Directories this restore created, outermost first.
    pub created_dirs: Vec<PathBuf>,
}

/// A restore refused by the vault's own checks, before or instead of a write.
///
/// Returned inside the [`anyhow::Error`] of
/// [`crate::Quarantine::restore_with_options`]; callers recover it with
/// `err.downcast_ref::<RestoreDenied>()`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RestoreDenied {
    /// The requested path contains a `..` component.
    ParentDirComponent { path: PathBuf },
    /// The requested path has no final file name component (for example `/`).
    NoFileName { path: PathBuf },
    /// The requested path is relative; it would depend on the current
    /// directory of the restoring process.
    RelativePath { path: PathBuf },
    /// The path lies in a protected system location.
    SystemDirectory { path: PathBuf },
    /// The target, or a component of its path, is a symbolic link that is not
    /// followed (design 13.7): in a directory someone other than root or the
    /// caller can change (or on a file system whose ownership is not
    /// trusted), dangling, part of a loop, or the target itself. `path` is
    /// the link's physical path; `link_owner` and `link_target` are the
    /// link's owner and raw content when they could be read consistently
    /// (untrusted data: sanitise before display); `suggested` is a lexical
    /// resolution, present only when the link belongs to the effective user
    /// (for root: to root). A retry with it is a new request checked from
    /// scratch.
    Symlink {
        path: PathBuf,
        reason: SymlinkReason,
        link_owner: Option<u32>,
        link_target: Option<PathBuf>,
        suggested: Option<PathBuf>,
    },
    /// The target, or a component that must be a directory, exists and is not
    /// of the required type.
    NotARegularFile { path: PathBuf },
    /// The target exists and overwriting was not requested.
    AlreadyExists { path: PathBuf },
    /// A path component or the target changed while restoring; nothing was
    /// written outside the walked directories, and the entry stays in the
    /// vault.
    TargetChanged { path: PathBuf },
    /// Running as root, the deepest existing directory on the target's path
    /// (`path`, physical) is owned by root and is not sticky and
    /// world-writable; retry with `confirm` in
    /// [`RestoreOptions::confirm_root_owned_directory`] (design 4.3 rule 2).
    RootOwnedDirectory { path: PathBuf, confirm: DirConfirmation },
    /// Running as root, the restored file would belong to uid `to`, who
    /// could not read it before (`reason`); `from` and `recorded_mode` are the
    /// recorded owner and mode, `None` without a record. `path` is the
    /// deepest existing directory. Retry with `confirm` in
    /// [`RestoreOptions::confirm_owner_change`] (design 4.3 rule 4).
    OwnerChange {
        path: PathBuf,
        from: Option<u32>,
        to: u32,
        recorded_mode: Option<u32>,
        reason: OwnerChangeReason,
        confirm: OwnerChangeConfirmation,
    },
    /// Running as root, a restore to the recorded original path from a vault
    /// that is not root's (`path` is the vault directory): its owner could
    /// have forged that path. An explicit path is allowed (design 4.3 rule 1).
    UntrustedVault { path: PathBuf },
    /// Running as root, the file system did not apply the owner or mode the
    /// restore set (for example NFS with `root_squash`); nothing was
    /// restored, and an empty directory may be left. `path` is the directory
    /// (design 13.7 row 6).
    OwnershipNotApplied { path: PathBuf },
    /// Restore is not available on this platform (Windows) in this version;
    /// the entry stays in the vault.
    UnsupportedPlatform { path: PathBuf },
    /// The entry was written in a metadata format newer than this version
    /// knows (`path` is its metadata file); restore it with that version.
    UnsupportedFormat { path: PathBuf, version: u32 },
}

impl RestoreDenied {
    /// The path the refusal is about.
    pub fn path(&self) -> &Path {
        match self {
            Self::ParentDirComponent { path }
            | Self::NoFileName { path }
            | Self::RelativePath { path }
            | Self::SystemDirectory { path }
            | Self::Symlink { path, .. }
            | Self::NotARegularFile { path }
            | Self::AlreadyExists { path }
            | Self::TargetChanged { path }
            | Self::RootOwnedDirectory { path, .. }
            | Self::OwnerChange { path, .. }
            | Self::UntrustedVault { path }
            | Self::OwnershipNotApplied { path }
            | Self::UnsupportedPlatform { path }
            | Self::UnsupportedFormat { path, .. } => path,
        }
    }
}

impl fmt::Display for RestoreDenied {
    // Never contains a link's target or a suggested path (design 14.4): log
    // lines and error strings carry the physical path and the reason only.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ParentDirComponent { path } => write!(
                f,
                "restore path contains '..' component, which is not allowed: {}",
                path.display()
            ),
            Self::NoFileName { path } => write!(f, "restore path has no file name: {}", path.display()),
            Self::RelativePath { path } => write!(f, "restore path is not absolute: {}", path.display()),
            Self::SystemDirectory { path } => {
                write!(f, "restoring to system directory is denied: {}", path.display())
            }
            Self::Symlink { path, reason, .. } => write!(
                f,
                "symbolic link not followed ({}); restore to the real path instead: {}",
                reason.describe(),
                path.display()
            ),
            Self::NotARegularFile { path } => {
                write!(f, "restore target exists and is not a regular file: {}", path.display())
            }
            Self::AlreadyExists { path } => write!(f, "restore target already exists: {}", path.display()),
            Self::TargetChanged { path } => write!(
                f,
                "the target changed while restoring (another process modified it); nothing was restored and \
                 the file is still in quarantine: {}",
                path.display()
            ),
            Self::RootOwnedDirectory { path, .. } => write!(
                f,
                "the directory is owned by root; restoring a file detected as malicious there needs a \
                 confirmation for that directory: {}",
                path.display()
            ),
            Self::OwnerChange { path, to, reason, .. } => {
                let why = match reason {
                    OwnerChangeReason::NotReadable => "who could not read it before",
                    OwnerChangeReason::NoRecord => "and no owner was recorded for this entry",
                    OwnerChangeReason::UntrustedMount => "on a file system whose ownership cannot be trusted",
                };
                write!(
                    f,
                    "the restored file would belong to uid {to}, {why}; this needs a confirmation: {}",
                    path.display()
                )
            }
            Self::UntrustedVault { path } => write!(
                f,
                "this vault is not owned by root, so its recorded original path cannot be trusted; restore to an \
                 explicit path you have checked: {}",
                path.display()
            ),
            Self::OwnershipNotApplied { path } => write!(
                f,
                "the file system did not apply the owner root asked for (for example NFS with root_squash); \
                 nothing was restored and an empty directory may be left: {}",
                path.display()
            ),
            Self::UnsupportedPlatform { path } => write!(
                f,
                "restore is not available on this platform in this version; the file stays in the vault: {}",
                path.display()
            ),
            Self::UnsupportedFormat { path, version } => write!(
                f,
                "the entry was written in metadata format {version}, which this version does not know; restore \
                 it with the version that wrote it: {}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for RestoreDenied {}

/// Where a restore hit an I/O error, attached as context to it so that a
/// front end can name the directory (design 13.7 rows 3 and 4a). Recover it
/// with `err.downcast_ref::<RestoreStage>()`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RestoreStage {
    /// Walking the target's path failed at `dir` (for example permission
    /// denied on a directory the caller cannot enter or list).
    Resolve { dir: PathBuf },
    /// An overwrite could not create its replacement file in `dir`: replacing
    /// a file needs write access to its directory, not only to the file.
    ReplaceFile { dir: PathBuf },
}

impl fmt::Display for RestoreStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Resolve { dir } => write!(f, "failed to resolve restore path: {}", dir.display()),
            Self::ReplaceFile { dir } => write!(
                f,
                "failed to create the replacement file (replacing a file needs write access to its directory): {}",
                dir.display()
            ),
        }
    }
}

/// Whether a refusal may show the lexical resolution of a refused link.
///
/// Only when the link belongs to the effective user (for root: to root), so that
/// another user's link can never steer the caller (design 13.7).
pub const fn suggestion_allowed(euid: u32, link_owner: u32) -> bool {
    link_owner == euid
}

/// The [`RestoreDenied::Symlink`] refusal for a link at `path` with the facts
/// `link`, as seen by a process with effective uid `euid` (design 13.7).
#[cfg(unix)]
pub fn symlink_refusal(path: PathBuf, reason: SymlinkReason, link: Option<LinkInfo>, euid: u32) -> RestoreDenied {
    let (link_owner, link_target, suggested) = match link {
        Some(l) => {
            let suggested = l.resolved.filter(|_| suggestion_allowed(euid, l.owner));
            (Some(l.owner), Some(l.target), suggested)
        }
        None => (None, None, None),
    };
    RestoreDenied::Symlink {
        path,
        reason,
        link_owner,
        link_target,
        suggested,
    }
}

#[cfg(unix)]
fn denied(reason: RestoreDenied) -> anyhow::Error {
    anyhow::Error::new(reason)
}

/// The final mode of a restored file (design 4.2, audit P2-2).
///
/// The recorded mode masked with `0o775` when the file's final group is the recorded
/// group, `0o755` otherwise; `0o600` without a record. Setuid, setgid,
/// sticky and other-write are never kept, and there is no option to keep
/// them.
pub const fn final_mode(record: Option<&SourceAttributes>, final_gid: u32) -> u32 {
    match record {
        None => 0o600,
        Some(r) => r.mode & if final_gid == r.gid { 0o775 } else { 0o755 },
    }
}

/// What phase 2 does about ownership, decided in phase 1 (design 4.2, 4.3).
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerPlan {
    /// The owner every directory this restore creates ends up with, which is
    /// also the owner a directory found at a missing name must have (design
    /// 13.4 check 3).
    pub dir_owner: u32,
    /// Owner and group given to the file and to created directories with
    /// `fchown`; `None` for a non-root restore and, as root, when the deepest
    /// directory is on a file system whose ownership is not trusted.
    pub chown: Option<(u32, u32)>,
}

/// The facts the root policy decides on (design 4.3, 8.1: a pure function so
/// that tests inject `euid = 0` and ownership without root).
#[cfg(unix)]
#[derive(Debug, Clone, Copy)]
pub struct PolicyInput<'a> {
    /// Effective uid of the restoring process.
    pub euid: u32,
    /// The deepest existing directory on the target's path.
    pub deepest: &'a DirInfo,
    /// Its physical path.
    pub deepest_path: &'a Path,
    /// Whether the vault can be trusted by this process (design 2.7).
    pub vault_trusted: bool,
    /// The vault directory.
    pub vault_path: &'a Path,
    /// Owner, group and mode recorded with the entry.
    pub record: Option<&'a SourceAttributes>,
    /// The request is [`RestoreTo::Original`].
    pub original: bool,
    /// The caller's options (tokens).
    pub options: &'a RestoreOptions,
}

/// Rule 1 of the root policy (design 4.3): running as root, the recorded
/// original path from a vault that is not root's is refused with
/// [`RestoreDenied::UntrustedVault`], which names only the vault. It depends
/// on the request type and the vault's trust alone, so [`resolve`] applies it
/// before anything reads or walks that path (audit 1e-3 M-1).
#[cfg(unix)]
pub fn untrusted_vault(euid: u32, original: bool, vault_trusted: bool, vault_path: &Path) -> Result<(), RestoreDenied> {
    if euid == 0 && original && !vault_trusted {
        return Err(RestoreDenied::UntrustedVault {
            path: vault_path.to_path_buf(),
        });
    }
    Ok(())
}

/// The root policy of design 4.3 and the owner plan of 4.2.
///
/// Non-root: no owner change, directories owned by the caller. Root:
/// 1. `UntrustedVault` for the original path from a vault that is not root's;
/// 2. `RootOwnedDirectory` for a mount-trusted root-owned deepest directory
///    that is not sticky and world-writable, unless its token is passed;
/// 3. owner U and group G: the deepest directory's (root for a root-owned
///    one), with `fchown` only on a mount-trusted directory;
/// 4. `OwnerChange` (`UntrustedMount`, `NoRecord`, `NotReadable`) unless its
///    token, which binds the directory and U, is passed.
#[cfg(unix)]
pub fn plan_owner(input: &PolicyInput<'_>) -> Result<OwnerPlan, RestoreDenied> {
    let euid = input.euid;
    if euid != 0 {
        return Ok(OwnerPlan {
            dir_owner: euid,
            chown: None,
        });
    }
    // Second guard: `resolve` has already applied rule 1 before the walk.
    untrusted_vault(euid, input.original, input.vault_trusted, input.vault_path)?;
    let d = input.deepest;
    let (dev, ino) = (d.id.dev, d.id.ino);
    let sticky_world_writable = d.mode & 0o1002 == 0o1002;
    if d.mount_trusted && d.uid == 0 && !sticky_world_writable {
        let confirm = DirConfirmation { dev, ino };
        if input.options.root_owned_directory != Some(confirm) {
            return Err(RestoreDenied::RootOwnedDirectory {
                path: input.deepest_path.to_path_buf(),
                confirm,
            });
        }
    }
    let to = d.uid;
    let chown = d.mount_trusted.then_some((d.uid, d.gid));
    let record = input.record;
    let world_readable = record.is_some_and(|r| r.mode & 0o004 != 0);
    let reason = if !d.mount_trusted && !world_readable {
        Some(OwnerChangeReason::UntrustedMount)
    } else if to != 0 {
        match record {
            None => Some(OwnerChangeReason::NoRecord),
            Some(r) if r.uid != to && r.mode & 0o004 == 0 => Some(OwnerChangeReason::NotReadable),
            Some(_) => None,
        }
    } else {
        None
    };
    if let Some(reason) = reason {
        let confirm = OwnerChangeConfirmation { dev, ino, to_uid: to };
        if input.options.owner_change != Some(confirm) {
            return Err(RestoreDenied::OwnerChange {
                path: input.deepest_path.to_path_buf(),
                from: record.map(|r| r.uid),
                to,
                recorded_mode: record.map(|r| r.mode),
                reason,
                confirm,
            });
        }
    }
    Ok(OwnerPlan {
        dir_owner: chown.map_or(euid, |(uid, _)| uid),
        chown,
    })
}

/// Inputs of [`resolve`] that do not come from the request path.
#[cfg(unix)]
pub struct Request<'a> {
    /// Effective uid of the restoring process.
    pub euid: u32,
    /// Deny list to apply.
    pub deny: &'a DenyList,
    /// The caller's options.
    pub options: RestoreOptions,
    /// The request is [`RestoreTo::Original`].
    pub original: bool,
    /// Whether the vault can be trusted by this process.
    pub vault_trusted: bool,
    /// The vault directory.
    pub vault_path: &'a Path,
    /// Owner, group, mode and modification time recorded with the entry.
    pub record: Option<SourceAttributes>,
}

/// A validated restore target. Nothing has been created yet. Holds the
/// deepest existing directory's descriptor; not `Clone`.
#[cfg(unix)]
#[derive(Debug)]
pub struct ResolvedTarget<'a> {
    /// Deepest existing directory on the parent's path.
    dir: Dir,
    /// Physical path of `dir`.
    physical: PathBuf,
    /// Components below `dir` that do not exist yet, outermost first.
    missing: Vec<OsString>,
    /// Final file name.
    file_name: OsString,
    /// Physical path of the target.
    path: PathBuf,
    /// The target exists as a regular file and will be replaced.
    replaces_existing: bool,
    /// Effective uid the walk ran with.
    euid: u32,
    /// Deny list, for directories found at a missing name in phase 2.
    deny: &'a DenyList,
    /// Owner plan from the root policy.
    plan: OwnerPlan,
    /// Recorded attributes, for the final mode and modification time.
    record: Option<SourceAttributes>,
}

#[cfg(unix)]
impl ResolvedTarget<'_> {
    /// The physical path the file will be written to.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Map an error of the walk of the target's parent. The lexical resolution
/// of a refused link covers the parent's remaining components; the final
/// file name is appended so that the suggestion is the file's path.
#[cfg(unix)]
fn map_walk_error(err: WalkError, euid: u32, file_name: &OsStr) -> anyhow::Error {
    match err {
        WalkError::Symlink { at, reason, link } => {
            let link = link.map(|mut l| {
                l.resolved = l.resolved.map(|r| r.join(file_name));
                l
            });
            denied(symlink_refusal(at, reason, link, euid))
        }
        WalkError::TooManyLinks { at } => denied(symlink_refusal(at, SymlinkReason::TooManyLinks, None, euid)),
        WalkError::NotADirectory { at } => denied(RestoreDenied::NotARegularFile { path: at }),
        WalkError::Changed { at } => denied(RestoreDenied::TargetChanged { path: at }),
        WalkError::Io { at, source } => anyhow::Error::new(source).context(RestoreStage::Resolve { dir: at }),
        other => anyhow::Error::new(other),
    }
}

/// The [`RestoreDenied::Symlink`] refusal for a link at the final name
/// `name` in `dir` (physical path `dir_path`): reason `TargetIsLink`.
#[cfg(unix)]
fn target_is_link(dir: &Dir, dir_path: &Path, name: &OsStr, euid: u32) -> RestoreDenied {
    let link = fsat::link_info_at(dir, dir_path, name);
    symlink_refusal(dir_path.join(name), SymlinkReason::TargetIsLink, link, euid)
}

/// Phase 1: validate `to` and resolve it without creating or writing
/// anything; apply the deny list and the root policy.
#[cfg(unix)]
pub fn resolve<'a>(to: &Path, req: &Request<'a>) -> Result<ResolvedTarget<'a>> {
    // Rule 1 first: a forged original path is neither checked, matched
    // against the deny list nor walked, so no refusal can name it.
    untrusted_vault(req.euid, req.original, req.vault_trusted, req.vault_path).map_err(denied)?;
    if to.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(denied(RestoreDenied::ParentDirComponent { path: to.to_path_buf() }));
    }
    if !to.is_absolute() {
        return Err(denied(RestoreDenied::RelativePath { path: to.to_path_buf() }));
    }
    // Normalises `.` components only (lexical; the path is already absolute).
    let absolute =
        std::path::absolute(to).with_context(|| format!("failed to normalise restore path: {}", to.display()))?;

    // Refuse obviously protected paths before touching the file system, so a
    // denial never depends on what an unprivileged `statat` may see.
    if req.deny.denies_by_name(&absolute) {
        return Err(denied(RestoreDenied::SystemDirectory { path: absolute }));
    }

    let file_name = absolute
        .file_name()
        .map(OsStr::to_os_string)
        .ok_or_else(|| denied(RestoreDenied::NoFileName { path: to.to_path_buf() }))?;
    let requested_parent = absolute
        .parent()
        .ok_or_else(|| denied(RestoreDenied::NoFileName { path: to.to_path_buf() }))?;

    let walked = fsat::walk(requested_parent, req.euid).map_err(|e| map_walk_error(e, req.euid, &file_name))?;

    let mut path = walked.physical.clone();
    path.extend(&walked.missing);
    path.push(&file_name);
    if req.deny.denies_by_identity(walked.chain.iter().map(|d| d.id)) || req.deny.denies_by_name(&path) {
        return Err(denied(RestoreDenied::SystemDirectory { path }));
    }

    let fsat::Walked {
        deepest: dir,
        physical,
        missing,
        ..
    } = walked;

    let deepest = dir.info();
    let plan = plan_owner(&PolicyInput {
        euid: req.euid,
        deepest: &deepest,
        deepest_path: &physical,
        vault_trusted: req.vault_trusted,
        vault_path: req.vault_path,
        record: req.record.as_ref(),
        original: req.original,
        options: &req.options,
    })
    .map_err(denied)?;

    let mut replaces_existing = false;
    if missing.is_empty() {
        let kind = fsat::entry_kind(&dir, &file_name)
            .with_context(|| format!("failed to inspect restore target: {}", path.display()))?;
        match kind {
            EntryKind::Missing => {}
            EntryKind::Symlink => return Err(denied(target_is_link(&dir, &physical, &file_name, req.euid))),
            EntryKind::Directory | EntryKind::Other => return Err(denied(RestoreDenied::NotARegularFile { path })),
            EntryKind::RegularFile if !req.options.overwrite => {
                return Err(denied(RestoreDenied::AlreadyExists { path }));
            }
            EntryKind::RegularFile => replaces_existing = true,
        }
    }

    Ok(ResolvedTarget {
        dir,
        physical,
        missing,
        file_name,
        path,
        replaces_existing,
        euid: req.euid,
        deny: req.deny,
        plan,
        record: req.record,
    })
}

/// The name of the temporary file of an overwrite: `.prx-sd-restore-` and 32
/// hexadecimal digits, 48 bytes whatever the target's name (audit 1e-1
/// round 1 P2-2, design 13.7 row 4b).
#[cfg(unix)]
fn temp_name() -> OsString {
    OsString::from(format!(".prx-sd-restore-{}", uuid::Uuid::new_v4().simple()))
}

/// Phase 2: create the missing directories and write `data`.
#[cfg(unix)]
pub fn write(target: ResolvedTarget<'_>, data: &[u8]) -> Result<RestoreReport> {
    hook(Hook::AfterResolve).context("restore interrupted after resolving the target")?;
    let ResolvedTarget {
        dir,
        physical,
        missing,
        file_name,
        path,
        replaces_existing,
        euid,
        deny,
        plan,
        record,
    } = target;

    // 1. Missing directories (design 2.4 phase 2 step 1, 13.3, 13.4, 13.6):
    // each one created and verified to be ours and given the planned owner,
    // or found at the name and accepted only when it matches what this call
    // would have created (owned by the planned owner).
    let denies_identity = |id| deny.denies_identity(id);
    let mut policy = CreatePolicy::new(euid, &denies_identity);
    if let Some((uid, gid)) = plan.chown {
        policy = policy.with_owner(uid, gid);
    }
    let created = fsat::create_missing_dirs(dir, &physical, &missing, &policy).map_err(|e| match e {
        CreateError::Changed { at } => denied(RestoreDenied::TargetChanged { path: at }),
        CreateError::OwnershipNotApplied { at } => denied(RestoreDenied::OwnershipNotApplied { path: at }),
        CreateError::Io { at, source } => {
            anyhow::Error::new(source).context(format!("failed to create directory: {}", at.display()))
        }
        other => anyhow::Error::new(other),
    })?;

    let mut file: Option<(OsString, File)> = None;
    let target = FileTarget {
        file_name: &file_name,
        path: &path,
        replaces_existing,
        plan,
        record: record.as_ref(),
        euid,
    };
    let result = write_file(&created, &mut file, &target, data);
    if result.is_err() {
        created.cleanup(file.as_ref().map(|(name, f)| (name.as_os_str(), f)));
    }
    result
}

/// What [`write_file`] needs besides the directories.
#[cfg(unix)]
struct FileTarget<'a> {
    file_name: &'a OsStr,
    path: &'a Path,
    replaces_existing: bool,
    plan: OwnerPlan,
    record: Option<&'a SourceAttributes>,
    euid: u32,
}

/// The value of `com.apple.quarantine` on a restored file (design 4.2):
/// `0081;<unix time, lowercase hex>;prx-sd;`.
#[cfg(target_os = "macos")]
fn quarantine_xattr_value(now: std::time::SystemTime) -> String {
    let secs = now.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    format!("0081;{secs:x};prx-sd;")
}

/// Owner, mode, time and (macOS) quarantine attribute of the written file,
/// in the binding order of design 4.2: `fchown` (root only), `fchmod`,
/// `futimens` (warning on failure), `fsetxattr` (warning on failure),
/// `fsync`. A refused `fchown` or `fchmod` (`EPERM`, `EINVAL`) is
/// [`RestoreDenied::OwnershipNotApplied`] for `dir`.
#[cfg(unix)]
fn apply_attributes(out: &File, t: &FileTarget<'_>, dir: &Path) -> Result<()> {
    let refused = |e: io::Error, what: &str| -> anyhow::Error {
        if fsat::ownership_refused(&e) {
            tracing::warn!(path = ?t.path, error = %e, "restore: the file system refused the {what}");
            denied(RestoreDenied::OwnershipNotApplied {
                path: dir.to_path_buf(),
            })
        } else {
            anyhow::Error::new(e).context(format!(
                "failed to set the {what} of the restored file: {}",
                t.path.display()
            ))
        }
    };
    let created = out.metadata().context("failed to stat restored file")?;
    if let Some((uid, gid)) = t.plan.chown {
        std::os::unix::fs::fchown(out, Some(uid), Some(gid)).map_err(|e| refused(e, "owner"))?;
    }
    let final_gid = t.plan.chown.map_or_else(|| created.gid(), |(_, gid)| gid);
    let mode = final_mode(t.record, final_gid);
    out.set_permissions(Permissions::from_mode(mode))
        .map_err(|e| refused(e, "mode"))?;
    if let Some(mtime) = t.record.and_then(|r| r.mtime) {
        let times = FileTimes::new()
            .set_accessed(std::time::SystemTime::now())
            .set_modified(mtime.into());
        if let Err(e) = out.set_times(times) {
            tracing::warn!(path = ?t.path, error = %e, "restore: could not set the recorded modification time");
        }
    }
    #[cfg(target_os = "macos")]
    {
        let value = quarantine_xattr_value(std::time::SystemTime::now());
        if let Err(e) = fsat::set_xattr(out, "com.apple.quarantine", value.as_bytes()) {
            tracing::warn!(path = ?t.path, error = %e, "restore: could not set com.apple.quarantine");
        }
    }
    out.sync_all()
        .with_context(|| format!("failed to write restored file: {}", t.path.display()))
}

/// Steps 2 to 7 of phase 2, in the final directory of `created`. The file,
/// once created, is put into `file` so that the caller can remove it after
/// a failure.
#[cfg(unix)]
fn write_file(
    created: &Created,
    file: &mut Option<(OsString, File)>,
    t: &FileTarget<'_>,
    data: &[u8],
) -> Result<RestoreReport> {
    let path = t.path;
    let changed = |at: &Path| denied(RestoreDenied::TargetChanged { path: at.to_path_buf() });
    let final_dir = created.dir();

    // 2. The output file, created exclusively in the final directory.
    let create_name = if t.replaces_existing {
        temp_name()
    } else {
        t.file_name.to_os_string()
    };
    let created_file = match fsat::create_file_exclusive(final_dir, &create_name) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && !t.replaces_existing => {
            return Err(denied(RestoreDenied::AlreadyExists {
                path: path.to_path_buf(),
            }));
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(changed(path)),
        Err(e) if t.replaces_existing => {
            return Err(anyhow::Error::new(e).context(RestoreStage::ReplaceFile {
                dir: created.physical().to_path_buf(),
            }));
        }
        Err(e) => {
            return Err(anyhow::Error::new(e).context(format!("failed to create restored file: {}", path.display())));
        }
    };
    let out = &file.insert((create_name.clone(), created_file)).1;
    hook(Hook::AfterCreate).with_context(|| format!("failed to write restored file: {}", path.display()))?;

    // 3. A second link now means someone is racing; write nothing.
    let links = fsat::link_count(out).context("failed to stat restored file")?;
    if links != 1 {
        tracing::warn!(path = ?path, links, "restore: created file gained a link before the write; refused");
        return Err(changed(path));
    }

    // 4. Content, then owner, mode, time and attribute.
    let mut writer = out;
    writer
        .write_all(data)
        .and_then(|()| out.sync_all())
        .with_context(|| format!("failed to write restored file: {}", path.display()))?;
    apply_attributes(out, t, created.physical())?;
    let meta = out.metadata().context("failed to stat restored file")?;

    // 5. Overwrite: re-check the entry being replaced, rename, then check
    // that the name holds the file this call wrote.
    if t.replaces_existing {
        hook(Hook::BeforeRename).with_context(|| format!("failed to replace restore target: {}", path.display()))?;
        let kind = fsat::entry_kind(final_dir, t.file_name)
            .with_context(|| format!("failed to inspect restore target: {}", path.display()))?;
        match kind {
            EntryKind::Symlink => {
                return Err(denied(target_is_link(
                    final_dir,
                    created.physical(),
                    t.file_name,
                    t.euid,
                )));
            }
            EntryKind::Directory | EntryKind::Other => {
                return Err(denied(RestoreDenied::NotARegularFile {
                    path: path.to_path_buf(),
                }));
            }
            EntryKind::Missing | EntryKind::RegularFile => {}
        }
        fsat::rename_within(final_dir, &create_name, t.file_name)
            .with_context(|| format!("failed to replace restore target: {}", path.display()))?;
        hook(Hook::AfterRename).with_context(|| format!("failed to replace restore target: {}", path.display()))?;
        let held = FileStamp::of(&meta);
        let at_name = fsat::entry_facts(final_dir, t.file_name)
            .with_context(|| format!("failed to inspect restore target: {}", path.display()))?;
        let ours = matches!(
            (at_name, held),
            (Some(facts), Some(held)) if facts.kind == EntryKind::RegularFile && facts.stamp.same_file(&held)
        );
        if !ours {
            tracing::warn!(path = ?path, "restore: the entry at the target is not the file just written; left in place");
            return Err(changed(path));
        }
    }

    // 6. Directory sync, best effort.
    if let Err(e) = fsat::sync_dir(final_dir) {
        tracing::warn!(path = ?path, error = %e, "restore: directory sync failed");
    }

    // 7. Success: nothing left for cleanup.
    *file = None;
    Ok(RestoreReport {
        path: path.to_path_buf(),
        uid: Some(meta.uid()),
        gid: Some(meta.gid()),
        mode: Some(meta.mode() & 0o7777),
        created_dirs: created
            .levels()
            .iter()
            .filter(|l| l.ours)
            .map(|l| l.physical.clone())
            .collect(),
    })
}

#[cfg(test)]
#[cfg(unix)]
#[path = "target_tests.rs"]
mod tests;
