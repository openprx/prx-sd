//! Path-based implementation of [`crate::ops`] for platforms without the
//! descriptor walk (Windows).
//!
//! Not hardened against junction or reparse-point swaps between the check
//! and the operation (P002 batch 1e design 2.8 and 13.12); the Windows
//! hardening batch replaces it. The path-call check of design 13.9 runs on
//! Unix hosts only, where this file is not compiled.
#![allow(clippy::disallowed_methods)] // path-based by design on this platform (design 2.8)

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::Path;

use super::{Expect, Removed};
use crate::error::{Denied, OpError, SymlinkReason};

fn from_io(path: &Path, source: io::Error) -> OpError {
    if source.kind() == io::ErrorKind::NotFound {
        OpError::NotFound {
            path: path.to_path_buf(),
        }
    } else {
        OpError::Io {
            path: path.to_path_buf(),
            source,
        }
    }
}

/// `std` on this platform has no stable file index or change time, so
/// [`Expect::Stamp`] compares the size only (design 14.2 item 4) and no link
/// count is reported.
pub(super) fn remove_regular_file(
    path: &Path,
    _parent: &Path,
    _name: &OsStr,
    expect: Expect,
) -> Result<Removed, OpError> {
    let meta = fs::symlink_metadata(path).map_err(|e| from_io(path, e))?;
    if meta.file_type().is_symlink() {
        return Err(Denied::Symlink {
            path: path.to_path_buf(),
            reason: SymlinkReason::TargetIsLink,
            link: None,
        }
        .into());
    }
    if !meta.is_file() {
        return Err(Denied::NotARegularFile {
            path: path.to_path_buf(),
        }
        .into());
    }
    if let Expect::Stamp(expected) = expect
        && expected.size != meta.len()
    {
        return Err(Denied::FileChanged {
            path: path.to_path_buf(),
        }
        .into());
    }
    fs::remove_file(path).map_err(|e| from_io(path, e))?;
    Ok(Removed {
        path: path.to_path_buf(),
        other_links: None,
    })
}
