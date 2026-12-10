//! The file operations of the set store.
//!
//! On Unix every operation is relative to an open directory descriptor and
//! never follows a symbolic link (`prx_sd_safefs::fsat`): the data
//! directory is opened once by a walk from `/` that follows links only in
//! trusted directories, and everything below it is reached one component at
//! a time. Elsewhere the same operations are path-based (not hardened; the
//! Windows pointer switch needs a Windows CI job to be trusted, P007 plan
//! section 9).

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// What an entry of a directory is, without following a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    Missing,
    File { size: u64 },
    Dir,
    Link,
    Other,
}

fn invalid_data(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Random lower-case hex for temporary names.
pub fn random_hex16() -> io::Result<String> {
    let crypto = prx_sd_crypto::crypto().map_err(|_| io::Error::other("randomness unavailable"))?;
    let bytes: [u8; 8] = crypto
        .random()
        .map_err(|_| io::Error::other("randomness unavailable"))?;
    Ok(crate::grammar::hex(&bytes))
}

#[cfg(unix)]
mod imp {
    use std::ffi::{OsStr, OsString};
    use std::fs::File;
    use std::io;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};

    use prx_sd_safefs::fsat;

    use super::{Entry, invalid_data};

    /// An open directory and its path (the path only for APIs that take
    /// one: the YARA loader and the LMDB environment of a staging set).
    #[derive(Debug)]
    pub struct Dir {
        fd: fsat::Dir,
        path: PathBuf,
    }

    fn euid() -> u32 {
        fsat::effective_uid()
    }

    fn open_err(e: fsat::OpenError) -> io::Error {
        match e {
            fsat::OpenError::Changed => invalid_data("not a directory or changed"),
            fsat::OpenError::Io(e) => e,
        }
    }

    impl Dir {
        /// Opens `path` by a walk from `/`; `None` when it is missing, not
        /// reachable without an untrusted link, or not trusted itself
        /// (owner root or the effective user, not writable by group or
        /// others, on a mount whose ownership is believed).
        pub fn open_trusted(path: &Path) -> Option<Self> {
            let walked = fsat::walk(path, euid()).ok()?;
            if !walked.missing.is_empty() || !walked.deepest.trusted() {
                return None;
            }
            Some(Self {
                fd: walked.deepest,
                path: walked.physical,
            })
        }

        pub fn path(&self) -> &Path {
            &self.path
        }

        pub fn entry(&self, name: &str) -> io::Result<Entry> {
            Ok(
                fsat::entry_facts(&self.fd, OsStr::new(name))?.map_or(Entry::Missing, |f| match f.kind {
                    fsat::EntryKind::Missing => Entry::Missing,
                    fsat::EntryKind::RegularFile => Entry::File { size: f.stamp.size },
                    fsat::EntryKind::Directory => Entry::Dir,
                    fsat::EntryKind::Symlink => Entry::Link,
                    fsat::EntryKind::Other => Entry::Other,
                }),
            )
        }

        /// Opens the directory `name`; `None` when missing; an error for a
        /// link, a non-directory or a directory not trusted for this user.
        pub fn open_dir(&self, name: &str) -> io::Result<Option<Self>> {
            match self.entry(name)? {
                Entry::Missing => return Ok(None),
                Entry::Dir => {}
                _ => return Err(invalid_data("not a directory")),
            }
            let fd = fsat::open_existing_dir(&self.fd, OsStr::new(name), euid()).map_err(open_err)?;
            if !fd.trusted() {
                return Err(invalid_data("directory not trusted"));
            }
            Ok(Some(Self {
                fd,
                path: self.path.join(name),
            }))
        }

        /// Opens the directory `name`, creating it (`0700`) when missing.
        pub fn ensure_dir(&self, name: &str) -> io::Result<Self> {
            fsat::make_dir(&self.fd, OsStr::new(name))?;
            self.open_dir(name)?.ok_or_else(|| invalid_data("directory vanished"))
        }

        /// Creates the directory `name` (`0700`); fails when it exists.
        pub fn make_new_dir(&self, name: &str) -> io::Result<Self> {
            if !fsat::make_dir(&self.fd, OsStr::new(name))? {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, "directory exists"));
            }
            let fd = fsat::open_made_dir(&self.fd, OsStr::new(name), euid()).map_err(open_err)?;
            Ok(Self {
                fd,
                path: self.path.join(name),
            })
        }

        /// Mode `0755` when `public`, else `0700`.
        pub fn set_public(&self, public: bool) -> io::Result<()> {
            use rustix::fs::Mode;
            let mode = if public {
                Mode::RWXU | Mode::RGRP | Mode::XGRP | Mode::ROTH | Mode::XOTH
            } else {
                Mode::RWXU
            };
            rustix::fs::fchmod(&self.fd, mode).map_err(io::Error::from)
        }

        /// Creates the file `name` exclusively, never following a link,
        /// mode `0644`.
        pub fn create_new(&self, name: &str) -> io::Result<File> {
            let file = fsat::create_file_exclusive(&self.fd, OsStr::new(name))?;
            file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
            Ok(file)
        }

        /// Opens the regular file `name` for reading; `None` when missing;
        /// an error for a link or anything but a regular file.
        pub fn open_read(&self, name: &str) -> io::Result<Option<File>> {
            match fsat::open_file_nofollow(&self.fd, OsStr::new(name)) {
                Ok(file) => {
                    if file.metadata()?.is_file() {
                        Ok(Some(file))
                    } else {
                        Err(invalid_data("not a regular file"))
                    }
                }
                Err(fsat::OpenFileError::Missing) => Ok(None),
                Err(fsat::OpenFileError::Symlink) => Err(invalid_data("symbolic link")),
                Err(fsat::OpenFileError::Io(e)) => Err(e),
            }
        }

        /// Opens the lock file `name`, creating it when missing.
        pub fn open_lock(&self, name: &str) -> io::Result<File> {
            match fsat::create_file_exclusive(&self.fd, OsStr::new(name)) {
                Ok(file) => Ok(file),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    self.open_read(name)?.ok_or_else(|| invalid_data("lock file vanished"))
                }
                Err(e) => Err(e),
            }
        }

        pub fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            fsat::rename_within(&self.fd, OsStr::new(from), OsStr::new(to))
        }

        /// Renames `from` in this directory to `to` in `target` (same file
        /// system), never replacing an existing `to`.
        pub fn rename_to(&self, from: &str, target: &Self, to: &str) -> io::Result<()> {
            if target.entry(to)? != Entry::Missing {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, "target exists"));
            }
            rustix::fs::renameat(&self.fd, OsStr::new(from), &target.fd, OsStr::new(to)).map_err(io::Error::from)
        }

        pub fn sync(&self) -> io::Result<()> {
            fsat::sync_dir(&self.fd)
        }

        /// Names in the directory that are valid UTF-8.
        pub fn list(&self) -> io::Result<Vec<String>> {
            Ok(fsat::list_names(&self.fd)?
                .into_iter()
                .filter_map(|n| n.into_string().ok())
                .collect())
        }

        pub fn remove_file(&self, name: &str) -> io::Result<()> {
            fsat::unlink_file(&self.fd, OsStr::new(name))
        }

        /// Removes `name` and everything below it, never following a link
        /// (a link is removed as a name).
        pub fn remove_tree(&self, name: &str) -> io::Result<()> {
            remove_tree_os(&self.fd, OsStr::new(name), 0)
        }

        pub fn free_space(&self) -> Option<u64> {
            fsat::free_space(&self.fd).ok().map(|f| f.available)
        }
    }

    /// Deepest directory nesting removed (the path rules allow 16).
    const MAX_DEPTH: usize = 64;

    fn remove_tree_os(parent: &fsat::Dir, name: &OsStr, depth: usize) -> io::Result<()> {
        match fsat::entry_kind(parent, name)? {
            fsat::EntryKind::Missing => Ok(()),
            fsat::EntryKind::Directory => {
                if depth > MAX_DEPTH {
                    return Err(invalid_data("directory tree too deep"));
                }
                let dir = fsat::open_existing_dir(parent, name, euid()).map_err(open_err)?;
                let children: Vec<OsString> = fsat::list_names(&dir)?;
                for child in children {
                    remove_tree_os(&dir, &child, depth + 1)?;
                }
                if fsat::remove_dir_if_same(parent, name, &dir)? {
                    Ok(())
                } else {
                    Err(invalid_data("directory changed during removal"))
                }
            }
            _ => fsat::unlink_file(parent, name),
        }
    }
}

#[cfg(not(unix))]
mod imp {
    use std::fs::{self, File, OpenOptions};
    use std::io;
    use std::path::{Path, PathBuf};

    use super::{Entry, invalid_data};

    /// A directory by path (not hardened on this platform).
    #[derive(Debug)]
    pub struct Dir {
        path: PathBuf,
    }

    impl Dir {
        pub fn open_trusted(path: &Path) -> Option<Self> {
            let meta = fs::symlink_metadata(path).ok()?;
            if !meta.is_dir() {
                return None;
            }
            Some(Self {
                path: fs::canonicalize(path).ok()?,
            })
        }

        pub fn path(&self) -> &Path {
            &self.path
        }

        pub fn entry(&self, name: &str) -> io::Result<Entry> {
            match fs::symlink_metadata(self.path.join(name)) {
                Ok(m) if m.file_type().is_symlink() => Ok(Entry::Link),
                Ok(m) if m.is_file() => Ok(Entry::File { size: m.len() }),
                Ok(m) if m.is_dir() => Ok(Entry::Dir),
                Ok(_) => Ok(Entry::Other),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Entry::Missing),
                Err(e) => Err(e),
            }
        }

        pub fn open_dir(&self, name: &str) -> io::Result<Option<Self>> {
            match self.entry(name)? {
                Entry::Missing => Ok(None),
                Entry::Dir => Ok(Some(Self {
                    path: self.path.join(name),
                })),
                _ => Err(invalid_data("not a directory")),
            }
        }

        pub fn ensure_dir(&self, name: &str) -> io::Result<Self> {
            match fs::create_dir(self.path.join(name)) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
            self.open_dir(name)?.ok_or_else(|| invalid_data("directory vanished"))
        }

        pub fn make_new_dir(&self, name: &str) -> io::Result<Self> {
            fs::create_dir(self.path.join(name))?;
            Ok(Self {
                path: self.path.join(name),
            })
        }

        pub fn set_public(&self, _public: bool) -> io::Result<()> {
            Ok(())
        }

        pub fn create_new(&self, name: &str) -> io::Result<File> {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(self.path.join(name))
        }

        pub fn open_read(&self, name: &str) -> io::Result<Option<File>> {
            match self.entry(name)? {
                Entry::Missing => Ok(None),
                Entry::File { .. } => File::open(self.path.join(name)).map(Some),
                _ => Err(invalid_data("not a regular file")),
            }
        }

        pub fn open_lock(&self, name: &str) -> io::Result<File> {
            if matches!(self.entry(name)?, Entry::Link | Entry::Dir | Entry::Other) {
                return Err(invalid_data("not a regular file"));
            }
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(self.path.join(name))
        }

        pub fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            fs::rename(self.path.join(from), self.path.join(to))
        }

        pub fn rename_to(&self, from: &str, target: &Self, to: &str) -> io::Result<()> {
            if target.entry(to)? != Entry::Missing {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, "target exists"));
            }
            fs::rename(self.path.join(from), target.path.join(to))
        }

        pub fn sync(&self) -> io::Result<()> {
            Ok(())
        }

        pub fn list(&self) -> io::Result<Vec<String>> {
            let mut names = Vec::new();
            for entry in fs::read_dir(&self.path)? {
                if let Ok(name) = entry?.file_name().into_string() {
                    names.push(name);
                }
            }
            Ok(names)
        }

        pub fn remove_file(&self, name: &str) -> io::Result<()> {
            fs::remove_file(self.path.join(name))
        }

        pub fn remove_tree(&self, name: &str) -> io::Result<()> {
            match self.entry(name)? {
                Entry::Missing => Ok(()),
                Entry::Dir => fs::remove_dir_all(self.path.join(name)),
                _ => fs::remove_file(self.path.join(name)),
            }
        }

        pub fn free_space(&self) -> Option<u64> {
            None
        }
    }
}

pub use imp::Dir;

impl Dir {
    /// Reads the regular file `name` whole, refusing more than `cap` bytes
    /// (`InvalidData`); `None` when missing.
    pub fn read_capped(&self, name: &str, cap: u64) -> io::Result<Option<Vec<u8>>> {
        let Some(file) = self.open_read(name)? else {
            return Ok(None);
        };
        let mut buf = Vec::new();
        file.take(cap.saturating_add(1)).read_to_end(&mut buf)?;
        if u64::try_from(buf.len()).unwrap_or(u64::MAX) > cap {
            return Err(invalid_data("file over its cap"));
        }
        Ok(Some(buf))
    }

    /// Writes `name` by temporary file, `fsync`, rename and `fsync` of the
    /// directory.
    pub fn write_atomic(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let tmp = format!(".{name}.tmp-{}", random_hex16()?);
        let result = (|| {
            let mut file = self.create_new(&tmp)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            self.rename(&tmp, name)?;
            self.sync()
        })();
        if result.is_err() {
            let _ = self.remove_file(&tmp);
        }
        result
    }

    /// Opens a directory below this one by a relative `/`-separated path.
    pub fn open_path(&self, rel: &str) -> io::Result<Option<Self>> {
        let mut parts = rel.split('/');
        let Some(first) = parts.next() else {
            return Ok(None);
        };
        let Some(mut dir) = self.open_dir(first)? else {
            return Ok(None);
        };
        for part in parts {
            match dir.open_dir(part)? {
                Some(next) => dir = next,
                None => return Ok(None),
            }
        }
        Ok(Some(dir))
    }

    /// The path of a name in this directory, for path-taking APIs.
    pub fn child_path(&self, name: &str) -> PathBuf {
        self.path().join(name)
    }
}

/// Opens the data directory.
pub fn open_data_dir(path: &Path) -> Option<Dir> {
    Dir::open_trusted(path)
}
