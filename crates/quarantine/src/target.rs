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
//! No path is resolved twice. After a failure, cleanup removes only what this
//! restore created, each entry only while it is still the object this call
//! holds a descriptor for, and only relative to a parent reached by an
//! identity-checked `..`; anything else is left in place and logged. The
//! number of descriptors held does not depend on the depth of the path.
//!
//! Files are owned by the restoring process; owner, group and mode policy
//! for root follow in batch 1e-3. On other platforms restore is refused
//! ([`RestoreDenied::UnsupportedPlatform`]).

#![deny(clippy::disallowed_methods)]

use std::fmt;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::ffi::{OsStr, OsString};
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(unix)]
use std::path::Component;

#[cfg(unix)]
use anyhow::{Context, Result};
#[cfg(unix)]
use prx_sd_safefs::fsat::{self, CreateError, CreatePolicy, Created, Dir, EntryKind, WalkError};
#[cfg(unix)]
use prx_sd_safefs::hook::{Hook, hook};

#[cfg(unix)]
use crate::deny::DenyList;

/// Options for [`crate::Quarantine::restore_with_options`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RestoreOptions {
    /// Replace an existing regular file at the target. Symbolic links and
    /// non-regular files are refused even when this is set.
    pub overwrite: bool,
}

impl RestoreOptions {
    /// Default options: refuse an existing target.
    pub const fn new() -> Self {
        Self { overwrite: false }
    }

    /// Replace an existing regular file at the target when `yes`.
    #[must_use]
    pub const fn overwrite(mut self, yes: bool) -> Self {
        self.overwrite = yes;
        self
    }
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
    /// followed: in a directory someone other than root or the caller can
    /// change (or on a file system whose ownership is not trusted), dangling,
    /// part of a loop, or the target itself.
    Symlink { path: PathBuf },
    /// The target, or a component that must be a directory, exists and is not
    /// of the required type.
    NotARegularFile { path: PathBuf },
    /// The target exists and overwriting was not requested.
    AlreadyExists { path: PathBuf },
    /// A path component or the target changed while restoring; nothing was
    /// written outside the walked directories, and the entry stays in the
    /// vault.
    TargetChanged { path: PathBuf },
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
            | Self::Symlink { path }
            | Self::NotARegularFile { path }
            | Self::AlreadyExists { path }
            | Self::TargetChanged { path }
            | Self::UnsupportedPlatform { path }
            | Self::UnsupportedFormat { path, .. } => path,
        }
    }
}

impl fmt::Display for RestoreDenied {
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
            Self::Symlink { path } => write!(
                f,
                "symbolic link not followed (in a directory others can change, dangling, or the target \
                 itself); pass the resolved path instead: {}",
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

#[cfg(unix)]
fn denied(reason: RestoreDenied) -> anyhow::Error {
    anyhow::Error::new(reason)
}

/// Inputs of [`resolve`] that do not come from the request path.
#[cfg(unix)]
pub struct Request<'a> {
    /// Effective uid of the restoring process.
    pub euid: u32,
    /// Deny list to apply.
    pub deny: &'a DenyList,
    /// Replace an existing regular file.
    pub overwrite: bool,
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
}

#[cfg(unix)]
impl ResolvedTarget<'_> {
    /// The physical path the file will be written to.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(unix)]
fn map_walk_error(err: WalkError) -> anyhow::Error {
    match err {
        WalkError::Symlink { at, .. } | WalkError::TooManyLinks { at } => denied(RestoreDenied::Symlink { path: at }),
        WalkError::NotADirectory { at } => denied(RestoreDenied::NotARegularFile { path: at }),
        WalkError::Changed { at } => denied(RestoreDenied::TargetChanged { path: at }),
        WalkError::Io { at, source } => {
            anyhow::Error::new(source).context(format!("failed to resolve restore path: {}", at.display()))
        }
        other => anyhow::Error::new(other),
    }
}

/// Phase 1: validate `to` and resolve it without creating or writing
/// anything.
#[cfg(unix)]
pub fn resolve<'a>(to: &Path, req: &Request<'a>) -> Result<ResolvedTarget<'a>> {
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

    let walked = fsat::walk(requested_parent, req.euid).map_err(map_walk_error)?;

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

    let mut replaces_existing = false;
    if missing.is_empty() {
        let kind = fsat::entry_kind(&dir, &file_name)
            .with_context(|| format!("failed to inspect restore target: {}", path.display()))?;
        match kind {
            EntryKind::Missing => {}
            EntryKind::Symlink => return Err(denied(RestoreDenied::Symlink { path })),
            EntryKind::Directory | EntryKind::Other => return Err(denied(RestoreDenied::NotARegularFile { path })),
            EntryKind::RegularFile if !req.overwrite => return Err(denied(RestoreDenied::AlreadyExists { path })),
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
    })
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
    } = target;

    // 1. Missing directories (design 2.4 phase 2 step 1, 13.3, 13.4, 13.6):
    // each one created and verified to be ours, or found at the name and
    // accepted only when it matches what this call would have created.
    let denies_identity = |id| deny.denies_identity(id);
    let policy = CreatePolicy::new(euid, &denies_identity);
    let created = fsat::create_missing_dirs(dir, &physical, &missing, &policy).map_err(|e| match e {
        CreateError::Changed { at } => denied(RestoreDenied::TargetChanged { path: at }),
        CreateError::Io { at, source } => {
            anyhow::Error::new(source).context(format!("failed to create directory: {}", at.display()))
        }
        other => anyhow::Error::new(other),
    })?;

    let mut file: Option<(OsString, File)> = None;
    let result = write_file(&created, &mut file, &file_name, &path, replaces_existing, data);
    if result.is_err() {
        created.cleanup(file.as_ref().map(|(name, f)| (name.as_os_str(), f)));
    }
    result
}

/// Steps 2 to 7 of phase 2, in the final directory of `created`. The file,
/// once created, is put into `file` so that the caller can remove it after
/// a failure.
#[cfg(unix)]
fn write_file(
    created: &Created,
    file: &mut Option<(OsString, File)>,
    file_name: &OsStr,
    path: &Path,
    replaces_existing: bool,
    data: &[u8],
) -> Result<RestoreReport> {
    let changed = |at: &Path| denied(RestoreDenied::TargetChanged { path: at.to_path_buf() });
    let final_dir = created.dir();

    // 2. The output file, created exclusively in the final directory.
    let temp_name;
    let create_name: &OsStr = if replaces_existing {
        let mut t = OsString::from(".");
        t.push(file_name);
        t.push(format!(".prx-sd-restore-{}", uuid::Uuid::new_v4().simple()));
        temp_name = t;
        &temp_name
    } else {
        file_name
    };
    let created_file = match fsat::create_file_exclusive(final_dir, create_name) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && !replaces_existing => {
            return Err(denied(RestoreDenied::AlreadyExists {
                path: path.to_path_buf(),
            }));
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(changed(path)),
        Err(e) => {
            return Err(anyhow::Error::new(e).context(format!("failed to create restored file: {}", path.display())));
        }
    };
    let out = &file.insert((create_name.to_os_string(), created_file)).1;
    hook(Hook::AfterCreate).with_context(|| format!("failed to write restored file: {}", path.display()))?;

    // 3. A second link now means someone is racing; write nothing.
    let links = fsat::link_count(out).context("failed to stat restored file")?;
    if links != 1 {
        tracing::warn!(path = %path.display(), links, "restore: created file gained a link before the write; refused");
        return Err(changed(path));
    }

    // 4. Content.
    let mut writer = out;
    writer
        .write_all(data)
        .and_then(|()| out.sync_all())
        .with_context(|| format!("failed to write restored file: {}", path.display()))?;
    let meta = out.metadata().context("failed to stat restored file")?;

    // 5. Overwrite: re-check the entry being replaced, then rename.
    if replaces_existing {
        hook(Hook::BeforeRename).with_context(|| format!("failed to replace restore target: {}", path.display()))?;
        let kind = fsat::entry_kind(final_dir, file_name)
            .with_context(|| format!("failed to inspect restore target: {}", path.display()))?;
        match kind {
            EntryKind::Symlink => {
                return Err(denied(RestoreDenied::Symlink {
                    path: path.to_path_buf(),
                }));
            }
            EntryKind::Directory | EntryKind::Other => {
                return Err(denied(RestoreDenied::NotARegularFile {
                    path: path.to_path_buf(),
                }));
            }
            EntryKind::Missing | EntryKind::RegularFile => {}
        }
        fsat::rename_within(final_dir, create_name, file_name)
            .with_context(|| format!("failed to replace restore target: {}", path.display()))?;
    }

    // 6. Directory sync, best effort.
    if let Err(e) = fsat::sync_dir(final_dir) {
        tracing::warn!(path = %path.display(), error = %e, "restore: directory sync failed");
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
