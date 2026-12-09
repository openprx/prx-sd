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
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};

use super::{AppendOutcome, Expect, RegularFile, Removed, TEMP_ATTEMPTS, WriteAttrs};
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

fn link_refused(path: &Path) -> OpError {
    Denied::Symlink {
        path: path.to_path_buf(),
        reason: SymlinkReason::TargetIsLink,
        link: None,
    }
    .into()
}

/// Temporary file in the same directory (create-new), written, synced and
/// renamed over the name. No mode or owner on this platform.
pub(super) fn write_file_atomically(
    parent: &Path,
    name: &OsStr,
    bytes: &[u8],
    _attrs: WriteAttrs,
) -> Result<(), OpError> {
    let target = parent.join(name);
    let mut created = None;
    for _ in 0..TEMP_ATTEMPTS {
        let temp = parent.join(super::temp_name());
        match fs::OpenOptions::new().write(true).create_new(true).open(&temp) {
            Ok(file) => {
                created = Some((temp, file));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(from_io(&temp, e)),
        }
    }
    let Some((temp, mut file)) = created else {
        return Err(OpError::Io {
            path: parent.to_path_buf(),
            source: io::Error::new(io::ErrorKind::AlreadyExists, "no free name for a temporary file"),
        });
    };
    let written = file.write_all(bytes).and_then(|()| file.sync_all()).and_then(|()| {
        drop(file);
        fs::rename(&temp, &target)
    });
    if let Err(e) = written {
        let _ = fs::remove_file(&temp);
        return Err(from_io(&target, e));
    }
    Ok(())
}

/// Append through a path-based open; a link or a non-regular file is
/// refused. No link count or owner on this platform.
pub(super) fn append_line_no_follow(
    parent: &Path,
    name: &OsStr,
    line: &str,
    _create_mode: u32,
) -> Result<AppendOutcome, OpError> {
    let path = parent.join(name);
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => return Err(link_refused(&path)),
        Ok(meta) if !meta.is_file() => return Err(Denied::NotARegularFile { path }.into()),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(from_io(&path, e)),
    }
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| from_io(&path, e))?;
    let mut buf = Vec::with_capacity(line.len() + 1);
    buf.extend_from_slice(line.as_bytes());
    buf.push(b'\n');
    file.write_all(&buf).map_err(|e| from_io(&path, e))?;
    Ok(AppendOutcome::Appended)
}

/// `symlink_metadata` first, then the open and the same checks on the
/// opened file.
pub(super) fn read_regular_file(parent: &Path, name: &OsStr, max_len: u64) -> Result<Option<RegularFile>, OpError> {
    let path = parent.join(name);
    let too_large = |len: u64| -> OpError {
        Denied::TooLarge {
            path: path.clone(),
            len,
            max: max_len,
        }
        .into()
    };
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => return Err(link_refused(&path)),
        Ok(meta) if !meta.is_file() => return Err(Denied::NotARegularFile { path: path.clone() }.into()),
        Ok(meta) if meta.len() > max_len => return Err(too_large(meta.len())),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(from_io(&path, e)),
    }
    let file = match fs::File::open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(from_io(&path, e)),
    };
    let metadata = file.metadata().map_err(|e| from_io(&path, e))?;
    if !metadata.is_file() {
        return Err(Denied::NotARegularFile { path: path.clone() }.into());
    }
    if metadata.len() > max_len {
        return Err(too_large(metadata.len()));
    }
    let mut bytes = Vec::new();
    file.take(max_len.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| from_io(&path, e))?;
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if len > max_len {
        return Err(too_large(len));
    }
    Ok(Some(RegularFile { bytes, metadata }))
}

pub(super) fn create_dir_all(path: &Path) -> Result<PathBuf, OpError> {
    fs::create_dir_all(path).map_err(|e| from_io(path, e))?;
    Ok(path.to_path_buf())
}
