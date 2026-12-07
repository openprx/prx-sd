//! Content-addressed writer for `/work` (design 9.2 step 2, 9.3).
//!
//! Every file the scan step writes is named by the SHA-256 of its content,
//! never by a member name from an archive. Content is streamed into a
//! temporary file whose name the harness chooses (`.part-<n>`), hashed on the
//! way, and renamed to `<64 hex>` once complete. Identical content is stored
//! once. All operations are relative to an open directory descriptor, with
//! `O_CREAT|O_EXCL|O_NOFOLLOW`, so nothing in the directory can redirect a
//! write.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{AtFlags, Mode, OFlags};
use sha2::{Digest, Sha256};

/// Hex SHA-256 of a byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    detection_bench_schema::canonical::hex_lower(&Sha256::digest(bytes))
}

/// True if `s` is 64 lower-case hex digits (the `id` form of design 11.1).
pub fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Outcome of storing one stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stored {
    /// Stored (or already present) under `sha256`.
    File { sha256: String, size: u64, new: bool },
    /// The stream was longer than the limit; nothing was kept.
    Oversize,
}

/// A directory of hash-named files.
pub struct HashStore {
    dir: OwnedFd,
    counter: u64,
    present: BTreeSet<String>,
    /// Bytes written into new files so far.
    pub bytes_written: u64,
}

impl HashStore {
    /// Opens `path`, which must be an existing directory (not a link).
    pub fn open(path: &Path) -> io::Result<Self> {
        let dir = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(Self {
            dir,
            counter: 0,
            present: BTreeSet::new(),
            bytes_written: 0,
        })
    }

    /// Stores at most `limit` bytes from `reader`. A longer stream is drained
    /// up to `limit + 1` bytes, discarded, and reported as [`Stored::Oversize`].
    pub fn store<R: Read + ?Sized>(&mut self, reader: &mut R, limit: u64) -> io::Result<Stored> {
        self.counter += 1;
        let tmp_name = format!(".part-{}", self.counter);
        let fd = rustix::fs::openat(
            &self.dir,
            tmp_name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?;
        let mut file = File::from(fd);
        let result = copy_hashed(reader, &mut file, limit);
        drop(file);
        let (digest, size) = match result {
            Ok(Some(v)) => v,
            Ok(None) => {
                rustix::fs::unlinkat(&self.dir, tmp_name.as_str(), AtFlags::empty())?;
                return Ok(Stored::Oversize);
            }
            Err(e) => {
                let _ = rustix::fs::unlinkat(&self.dir, tmp_name.as_str(), AtFlags::empty());
                return Err(e);
            }
        };
        let sha256 = detection_bench_schema::canonical::hex_lower(&digest);
        if self.present.contains(&sha256) {
            rustix::fs::unlinkat(&self.dir, tmp_name.as_str(), AtFlags::empty())?;
            return Ok(Stored::File {
                sha256,
                size,
                new: false,
            });
        }
        rustix::fs::renameat(&self.dir, tmp_name.as_str(), &self.dir, sha256.as_str())?;
        self.bytes_written += size;
        self.present.insert(sha256.clone());
        Ok(Stored::File {
            sha256,
            size,
            new: true,
        })
    }

    /// Opens a stored file for reading.
    pub fn open_stored(&self, sha256: &str) -> io::Result<File> {
        if !is_hex64(sha256) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a hash name"));
        }
        let fd = rustix::fs::openat(
            &self.dir,
            sha256,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        Ok(File::from(fd))
    }

    /// Hash names currently stored.
    pub fn names(&self) -> impl Iterator<Item = &String> {
        self.present.iter()
    }

    /// Removes one stored file.
    pub fn remove(&mut self, sha256: &str) -> io::Result<()> {
        if self.present.remove(sha256) {
            rustix::fs::unlinkat(&self.dir, sha256, AtFlags::empty())?;
        }
        Ok(())
    }

    /// Removes every stored file (end of a batch, design 9.2 step 7).
    pub fn clear(&mut self) -> io::Result<()> {
        let names: Vec<String> = self.present.iter().cloned().collect();
        for name in names {
            self.remove(&name)?;
        }
        self.bytes_written = 0;
        Ok(())
    }
}

/// Copies at most `limit` bytes, hashing them. Returns `None` if the stream
/// holds more than `limit` bytes.
fn copy_hashed<R: Read + ?Sized, W: Write>(
    reader: &mut R,
    out: &mut W,
    limit: u64,
) -> io::Result<Option<([u8; 32], u64)>> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        total += n as u64;
        if total > limit {
            return Ok(None);
        }
        let chunk = buf.get(..n).unwrap_or_default();
        hasher.update(chunk);
        out.write_all(chunk)?;
    }
    out.flush()?;
    Ok(Some((hasher.finalize().into(), total)))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn stores_by_hash_and_dedups() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = HashStore::open(dir.path()).unwrap();
        let a = store.store(&mut &b"hello"[..], 100).unwrap();
        let b = store.store(&mut &b"hello"[..], 100).unwrap();
        let Stored::File { sha256, size, new } = a else {
            panic!()
        };
        assert!(new);
        assert_eq!(size, 5);
        assert_eq!(sha256, sha256_hex(b"hello"));
        assert_eq!(
            b,
            Stored::File {
                sha256: sha256.clone(),
                size: 5,
                new: false
            }
        );
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1);
        assert_eq!(names[0].to_str().unwrap(), sha256);
    }

    #[test]
    fn oversize_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = HashStore::open(dir.path()).unwrap();
        assert_eq!(store.store(&mut &[0u8; 11][..], 10).unwrap(), Stored::Oversize);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn clear_empties_the_directory() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = HashStore::open(dir.path()).unwrap();
        store.store(&mut &b"a"[..], 10).unwrap();
        store.store(&mut &b"b"[..], 10).unwrap();
        store.clear().unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
