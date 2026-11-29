//! File operations other crates call instead of path-based `std::fs`
//! functions (all platforms; P002 batch 1e design 13.2).
//!
//! On Unix every helper walks the parent from `/` with directory
//! descriptors ([`crate::fsat::walk`]) and acts relative to the walked
//! directory, so a component swapped by another user can never redirect it.
//! On other platforms the same signatures are implemented with path-based
//! calls (`ops_fallback.rs`) and are not hardened against junction or
//! reparse-point swaps (design 2.8); callers need no `cfg`.
//!
//! Every helper refuses a relative path and a path with a `..` component
//! before touching the file system.

use std::ffi::OsStr;
use std::path::{Component, Path};

use crate::error::{Denied, OpError};

#[cfg(not(unix))]
#[path = "ops_fallback.rs"]
mod imp;

/// Remove the regular file at `path` (design 2.6).
///
/// On Unix: the parent is walked from `/`; the entry is inspected without
/// following a link (a symbolic link is refused with
/// [`crate::error::SymlinkReason::TargetIsLink`], anything but a regular file
/// with [`Denied::NotARegularFile`]); then the name is unlinked relative to
/// the walked directory. A swap between the inspection and the unlink can
/// only make it unlink a name in that directory; unlinking a link or a hard
/// link name never touches another file's data.
///
/// Refusals carry the physical path (links on the way resolved), except the
/// checks of the input, which carry `path` as given. A missing entry or
/// parent is [`OpError::NotFound`].
pub fn remove_regular_file(path: &Path) -> Result<(), OpError> {
    let (parent, name) = split(path)?;
    imp::remove_regular_file(path, parent, name)
}

/// The checks every helper runs on its input: no `..`, absolute, with a
/// final name. Returns the parent and the name.
fn split(path: &Path) -> Result<(&Path, &OsStr), OpError> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(Denied::ParentDirComponent {
            path: path.to_path_buf(),
        }
        .into());
    }
    if !path.is_absolute() {
        return Err(Denied::RelativePath {
            path: path.to_path_buf(),
        }
        .into());
    }
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => Ok((parent, name)),
        _ => Err(Denied::NotARegularFile {
            path: path.to_path_buf(),
        }
        .into()),
    }
}

#[cfg(unix)]
mod imp {
    use std::ffi::OsStr;
    use std::path::Path;

    use rustix::fs::AtFlags;
    use rustix::io::Errno;

    use crate::error::{Denied, OpError, SymlinkReason};
    use crate::fsat::{self, EntryKind, WalkError};
    use crate::hook::{Hook, hook};

    pub(super) fn from_walk(err: WalkError) -> OpError {
        match err {
            WalkError::Symlink { at, reason, link } => Denied::Symlink { path: at, reason, link }.into(),
            WalkError::TooManyLinks { at } => Denied::Symlink {
                path: at,
                reason: SymlinkReason::TooManyLinks,
                link: None,
            }
            .into(),
            WalkError::NotADirectory { at } => Denied::NotARegularFile { path: at }.into(),
            WalkError::Changed { at } => Denied::Changed { path: at }.into(),
            WalkError::Io { at, source } => OpError::Io { path: at, source },
        }
    }

    pub(super) fn remove_regular_file(_path: &Path, parent: &Path, name: &OsStr) -> Result<(), OpError> {
        let walked = fsat::walk(parent, fsat::effective_uid()).map_err(from_walk)?;
        if !walked.missing.is_empty() {
            let mut path = walked.physical;
            path.extend(&walked.missing);
            path.push(name);
            return Err(OpError::NotFound { path });
        }
        let dir = walked.deepest;
        let shown = walked.physical.join(name);
        match fsat::entry_kind(&dir, name) {
            Ok(EntryKind::RegularFile) => {}
            Ok(EntryKind::Missing) => return Err(OpError::NotFound { path: shown }),
            Ok(EntryKind::Symlink) => {
                let link = fsat::link_info_at(&dir, &walked.physical, name);
                return Err(Denied::Symlink {
                    path: shown,
                    reason: SymlinkReason::TargetIsLink,
                    link,
                }
                .into());
            }
            Ok(EntryKind::Directory | EntryKind::Other) => {
                return Err(Denied::NotARegularFile { path: shown }.into());
            }
            Err(source) => return Err(OpError::Io { path: shown, source }),
        }
        hook(Hook::RemoveBeforeUnlink).map_err(|source| OpError::Io {
            path: shown.clone(),
            source,
        })?;
        match rustix::fs::unlinkat(&dir, name, AtFlags::empty()) {
            Ok(()) => {
                tracing::debug!(path = %shown.display(), "removed regular file");
                Ok(())
            }
            Err(Errno::NOENT) => Err(OpError::NotFound { path: shown }),
            Err(e) => Err(OpError::Io {
                path: shown,
                source: e.into(),
            }),
        }
    }
}

#[cfg(test)]
#[cfg(unix)]
#[path = "ops_tests.rs"]
mod tests;
