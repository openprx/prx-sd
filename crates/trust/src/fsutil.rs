//! Opening files without following links (audit M8, S2).

use std::fs::File;
use std::path::Path;

/// Opens `path` read-only without following a symbolic link at the last
/// component and without blocking on a FIFO or device:
/// `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
///
/// Callers take type, owner, mode
/// and size from the returned descriptor, never from the path.
#[cfg(unix)]
pub fn open_nofollow(path: &Path) -> std::io::Result<File> {
    use rustix::fs::{Mode, OFlags};
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    Ok(File::from(fd))
}

/// Opens `path` read-only (no link refusal on this platform).
#[cfg(not(unix))]
pub fn open_nofollow(path: &Path) -> std::io::Result<File> {
    File::open(path)
}

/// Opens a regular file with [`open_nofollow`]; anything else is refused.
pub fn open_regular(path: &Path) -> std::io::Result<(File, std::fs::Metadata)> {
    let file = open_nofollow(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    Ok((file, meta))
}

/// Whether a path has a `..` component.
pub fn has_parent_component(path: &Path) -> bool {
    path.components().any(|c| matches!(c, std::path::Component::ParentDir))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn links_and_fifos_are_not_opened_as_files() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, b"x").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(open_regular(&target).is_ok());
        assert!(open_nofollow(&link).is_err());
        assert!(open_regular(dir.path()).is_err());
        assert!(has_parent_component(Path::new("/usr/../etc/x")));
        assert!(!has_parent_component(Path::new("/usr/bin/x")));
    }
}
