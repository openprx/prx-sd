//! Refusals and errors of the public helpers in [`crate::ops`] (all
//! platforms; P002 batch 1e design 13.2).
//!
//! A refusal ([`Denied`]) means a check of this crate decided not to act; an
//! I/O error ([`OpError::Io`]) means the operating system refused or failed.
//! Every variant names the path it is about. Paths are physical (symbolic
//! links on the way resolved) wherever a walk produced them, and as given
//! for the checks that run before the walk.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

/// Why a symbolic link was not followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SymlinkReason {
    /// The directory holding the link is on a file system whose ownership
    /// claims are not believed (`nosuid`, FUSE, ownership ignored).
    UntrustedMount,
    /// The directory holding the link belongs to neither root nor the
    /// effective user.
    UntrustedOwner,
    /// The directory holding the link is writable by group or others (sticky
    /// world-writable directories such as `/tmp` included).
    WritableByOthers,
    /// The link was followed, but its target, or a component of it, does not
    /// exist: nothing is ever created through a link.
    Dangling,
    /// More than the allowed number of links on one path, or a loop.
    TooManyLinks,
    /// The final name itself is a link; an operation on that name never acts
    /// through it.
    TargetIsLink,
}

impl SymlinkReason {
    /// A short English description.
    pub const fn describe(self) -> &'static str {
        match self {
            Self::UntrustedMount => "on a file system whose ownership is not trusted",
            Self::UntrustedOwner => "in a directory owned by another user",
            Self::WritableByOthers => "in a directory other users can write to",
            Self::Dangling => "pointing to something that does not exist",
            Self::TooManyLinks => "too many levels of symbolic links",
            Self::TargetIsLink => "at the target name itself",
        }
    }
}

/// Facts about a refused symbolic link, read consistently (owner and
/// identity unchanged across the read of its content).
///
/// `target` is the raw link content and `resolved` a lexical resolution for
/// display only: both are untrusted data, and nothing in this crate acts on
/// them. A retry with `resolved` is a new request that is walked and checked
/// from scratch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkInfo {
    /// Owner (`st_uid`) of the link.
    pub owner: u32,
    /// The link's content, as written.
    pub target: PathBuf,
    /// The physical path of the directory holding the link joined with the
    /// target (`.` dropped, `..` popped, never above `/`), followed by the
    /// remaining components of the request; `None` when a remaining
    /// component came from another link.
    pub resolved: Option<PathBuf>,
}

/// A refusal by a check of this crate. Nothing was changed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Denied {
    /// The path is relative; it would depend on the current directory.
    RelativePath { path: PathBuf },
    /// The path contains a `..` component.
    ParentDirComponent { path: PathBuf },
    /// A symbolic link on the path, or at the final name, is not followed.
    Symlink {
        path: PathBuf,
        reason: SymlinkReason,
        link: Option<LinkInfo>,
    },
    /// The entry, or a component that must be a directory, is of another
    /// type.
    NotARegularFile { path: PathBuf },
    /// A component changed while it was being opened.
    Changed { path: PathBuf },
    /// The entry is not the file the caller expected: it was replaced or
    /// modified since its stamp was taken (P002 batch 1e design 14.2 item 4).
    FileChanged { path: PathBuf },
    /// The file has more than one name (P002 batch 1e design 13.2). The
    /// helpers of batch 1e-4 report a hard-linked file they skip through
    /// [`crate::ops::AppendOutcome`]; the variant is for callers that refuse.
    HardLinked { path: PathBuf, links: u64 },
    /// The file belongs to a user the operation does not act for (design
    /// 13.2; reported by the helpers through [`crate::ops::AppendOutcome`]).
    ForeignOwner { path: PathBuf, uid: u32 },
    /// The file is larger than the caller's limit; nothing was read
    /// ([`crate::ops::read_regular_file`]).
    TooLarge { path: PathBuf, len: u64, max: u64 },
}

impl Denied {
    /// The path the refusal is about.
    pub fn path(&self) -> &Path {
        match self {
            Self::RelativePath { path }
            | Self::ParentDirComponent { path }
            | Self::Symlink { path, .. }
            | Self::NotARegularFile { path }
            | Self::Changed { path }
            | Self::FileChanged { path }
            | Self::HardLinked { path, .. }
            | Self::ForeignOwner { path, .. }
            | Self::TooLarge { path, .. } => path,
        }
    }
}

impl fmt::Display for Denied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RelativePath { path } => write!(f, "path is not absolute: {}", path.display()),
            Self::ParentDirComponent { path } => {
                write!(
                    f,
                    "path contains a '..' component, which is not allowed: {}",
                    path.display()
                )
            }
            Self::Symlink { path, reason, .. } => {
                write!(
                    f,
                    "symbolic link not followed ({}): {}",
                    reason.describe(),
                    path.display()
                )
            }
            Self::NotARegularFile { path } => write!(f, "not a regular file: {}", path.display()),
            Self::Changed { path } => write!(f, "path changed while it was being opened: {}", path.display()),
            Self::FileChanged { path } => write!(
                f,
                "the file at {} is not the one that was scanned (replaced or modified since); not changed",
                path.display()
            ),
            Self::HardLinked { path, links } => write!(f, "the file has {links} names: {}", path.display()),
            Self::ForeignOwner { path, uid } => write!(f, "owned by another user (uid {uid}): {}", path.display()),
            Self::TooLarge { path, len, max } => {
                write!(f, "larger than {max} bytes ({len} bytes): {}", path.display())
            }
        }
    }
}

impl std::error::Error for Denied {}

/// Error of a helper in [`crate::ops`].
#[derive(Debug)]
#[non_exhaustive]
pub enum OpError {
    /// Refused by a check; nothing was changed.
    Denied(Denied),
    /// The entry, or a directory on its path, does not exist.
    NotFound { path: PathBuf },
    /// Any other error from the operating system.
    Io { path: PathBuf, source: io::Error },
}

impl OpError {
    /// The path the error is about.
    pub fn path(&self) -> &Path {
        match self {
            Self::Denied(d) => d.path(),
            Self::NotFound { path } | Self::Io { path, .. } => path,
        }
    }
}

impl fmt::Display for OpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Denied(d) => d.fmt(f),
            Self::NotFound { path } => write!(f, "not found: {}", path.display()),
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
        }
    }
}

impl std::error::Error for OpError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Denied(d) => Some(d),
            Self::Io { source, .. } => Some(source),
            Self::NotFound { .. } => None,
        }
    }
}

impl From<Denied> for OpError {
    fn from(d: Denied) -> Self {
        Self::Denied(d)
    }
}
