//! Why a symbolic link was not followed, and what is known about it (all
//! platforms; P002 batch 1e design 13.2 and 13.5).

use std::path::PathBuf;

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
