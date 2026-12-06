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
use std::path::{Component, Path, PathBuf};

use crate::error::{Denied, OpError};
use crate::stamp::FileStamp;

#[cfg(not(unix))]
#[path = "ops_fallback.rs"]
mod imp;

/// Which file a destructive helper may act on (design 14.2 item 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    /// Whatever regular file holds the name. Production code uses it only on
    /// platforms without a [`FileStamp`] (the non-Unix branch of the two
    /// delete callers, design 14.2 item 5).
    AnyRegularFile,
    /// Only the file that still carries this stamp: same device, inode, size
    /// and change time; otherwise [`Denied::FileChanged`]. On platforms
    /// without a stamp only the size is compared.
    Stamp(FileStamp),
}

/// What [`remove_regular_file`] removed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Removed {
    /// The physical path of the removed name (links on the way resolved).
    pub path: PathBuf,
    /// How many other names the file still has (its content stays on disk
    /// under them, design 14.3); `None` on platforms without link counts.
    pub other_links: Option<u64>,
}

/// Remove the regular file at `path` (design 2.6, 14.2 item 4, 14.3).
///
/// On Unix: the parent is walked from `/`; the entry is inspected once
/// without following a link (a symbolic link is refused with
/// [`crate::error::SymlinkReason::TargetIsLink`], anything but a regular file
/// with [`Denied::NotARegularFile`]); with [`Expect::Stamp`] the entry must
/// carry that stamp ([`Denied::FileChanged`] otherwise); then the name is
/// unlinked relative to the walked directory. A swap between the inspection
/// and the unlink can only make it unlink a name in that directory; unlinking
/// a link or a hard link name never touches another file's data.
///
/// Refusals carry the physical path (links on the way resolved), except the
/// checks of the input, which carry `path` as given. A missing entry or
/// parent is [`OpError::NotFound`].
pub fn remove_regular_file(path: &Path, expect: Expect) -> Result<Removed, OpError> {
    let (parent, name) = split(path)?;
    imp::remove_regular_file(path, parent, name, expect)
}

/// `path` made absolute for the helpers of this module (design 14.6).
///
/// An absolute path is returned unchanged. A relative one is joined to the
/// physical working directory (`std::env::current_dir`) after popping only
/// its leading `..` components against that directory, which is correct
/// because the kernel's `..` of a physical directory is its physical parent.
/// A `..` after a normal component is kept, so the helpers then refuse it:
/// that component may be a symbolic link and cannot be popped lexically.
///
/// A path whose raw bytes end in a separator or in a separator followed by
/// `.` ([`ends_in_separator`]) is refused with [`Denied::NotARegularFile`]
/// as given, relative or absolute: it names a directory, and rebuilding a
/// relative path from its components would drop that ending (audit 1e-2b-2
/// F-1, design 14.6).
pub fn make_absolute(path: &Path) -> Result<PathBuf, OpError> {
    if ends_in_separator(path) {
        return Err(Denied::NotARegularFile {
            path: path.to_path_buf(),
        }
        .into());
    }
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    let cwd = std::env::current_dir().map_err(|source| OpError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(make_absolute_from(path, &cwd))
}

/// [`make_absolute`] against the given working directory `cwd` (absolute,
/// physical).
///
/// The path is rebuilt from its components, so a trailing
/// separator or `/.` is not kept: callers check [`ends_in_separator`] first,
/// as [`make_absolute`] does.
pub fn make_absolute_from(path: &Path, cwd: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    let mut base = cwd.to_path_buf();
    let mut components = path.components().peekable();
    while let Some(c) = components.peek() {
        match c {
            Component::ParentDir => {
                base.pop();
            }
            Component::CurDir => {}
            _ => break,
        }
        components.next();
    }
    base.extend(components);
    base
}

/// Whether the raw bytes of `path` end in a separator or in a separator
/// followed by `.` (design 14.6): such a path names a directory, not the
/// file `std` would reduce it to.
pub fn ends_in_separator(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    let is_sep = |b: u8| b == b'/' || (cfg!(windows) && b == b'\\');
    match bytes {
        [.., last] if is_sep(*last) => true,
        [.., sep, b'.'] => is_sep(*sep),
        _ => false,
    }
}

/// The checks every helper runs on its input: no `..`, absolute, no trailing
/// separator or `/.`, with a final name. Returns the parent and the name.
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
    if ends_in_separator(path) {
        return Err(Denied::NotARegularFile {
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

    use super::{Expect, Removed};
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

    pub(super) fn remove_regular_file(
        _path: &Path,
        parent: &Path,
        name: &OsStr,
        expect: Expect,
    ) -> Result<Removed, OpError> {
        let walked = fsat::walk(parent, fsat::effective_uid()).map_err(from_walk)?;
        if !walked.missing.is_empty() {
            let mut path = walked.physical;
            path.extend(&walked.missing);
            path.push(name);
            return Err(OpError::NotFound { path });
        }
        let dir = walked.deepest;
        let shown = walked.physical.join(name);
        hook(Hook::RemoveBeforeCheck).map_err(|source| OpError::Io {
            path: shown.clone(),
            source,
        })?;
        let facts = match fsat::entry_facts(&dir, name) {
            Ok(Some(facts)) => facts,
            Ok(None) => return Err(OpError::NotFound { path: shown }),
            Err(source) => return Err(OpError::Io { path: shown, source }),
        };
        match facts.kind {
            EntryKind::RegularFile => {}
            EntryKind::Missing => return Err(OpError::NotFound { path: shown }),
            EntryKind::Symlink => {
                let link = fsat::link_info_at(&dir, &walked.physical, name);
                return Err(Denied::Symlink {
                    path: shown,
                    reason: SymlinkReason::TargetIsLink,
                    link,
                }
                .into());
            }
            EntryKind::Directory | EntryKind::Other => {
                return Err(Denied::NotARegularFile { path: shown }.into());
            }
        }
        if let Expect::Stamp(expected) = expect
            && facts.stamp != expected
        {
            return Err(Denied::FileChanged { path: shown }.into());
        }
        hook(Hook::RemoveBeforeUnlink).map_err(|source| OpError::Io {
            path: shown.clone(),
            source,
        })?;
        match rustix::fs::unlinkat(&dir, name, AtFlags::empty()) {
            Ok(()) => {
                tracing::debug!(path = ?shown, "removed regular file");
                Ok(Removed {
                    path: shown,
                    other_links: Some(facts.nlink.saturating_sub(1)),
                })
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

#[cfg(test)]
#[cfg(windows)]
#[path = "ops_fallback_tests.rs"]
mod fallback_tests;
