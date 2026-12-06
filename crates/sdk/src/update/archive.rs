//! Checked extraction of the signature tarball into the staging directories.
//!
//! Every entry is checked before anything is written for it, on the name the
//! tar reader resolves for the entry (a GNU long name or a pax `path`
//! overrides the header name):
//!
//! - an absolute name, or one with a `..` component, is refused with
//!   [`Refusal::ArchiveEntryEscapes`];
//! - anything but a regular file or a directory (symbolic link, hard link,
//!   character or block device, FIFO, any other type) is refused with
//!   [`Refusal::ArchiveEntryLink`]; pax global headers carry no file and are
//!   skipped;
//! - the declared sizes, and the decompressed stream itself, are capped
//!   ([`Refusal::ArchiveTooLarge`]).
//!
//! After the last entry the rest of the gzip stream is read, so a truncated
//! download or a damaged trailer (CRC, length) is reported as
//! [`SdkError::Corrupt`] even when the tar end marker was complete.
//!
//! Files are created exclusively (`O_CREAT | O_EXCL | O_NOFOLLOW`) relative
//! to directory descriptors in the staging directories, which this process
//! created with mode `0700`; directories get mode `0755`, files `0644`.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::{Component, Path};
use std::rc::Rc;

use prx_sd_safefs::fsat::{self, Dir};
use sha2::{Digest, Sha256};

use super::install::{self, MAX_DEPTH};
use crate::error::{Refusal, SdkError};
use crate::job::CancelToken;
use crate::path::SdkPath;

/// Bytes charged per extracted entry on top of its size, so that an archive
/// of many empty entries (inodes, directory entries, the install record) is
/// bounded by the unpacked cap. Two tar blocks: more than the one header
/// block each entry occupies in the stream, so this charge, not the stream
/// cap, is the bound on the number of entries, and it refuses naming the
/// entry before the stream cap is reached.
const ENTRY_OVERHEAD: u64 = 1024;

/// The staging directories the three installed trees are extracted into.
pub(super) struct Targets<'a> {
    pub yara: &'a Dir,
    pub ioc: &'a Dir,
    pub hashes: &'a Dir,
}

/// What the extraction found.
#[derive(Debug, Default)]
pub(super) struct Extracted {
    /// Files extracted into the `yara` tree: relative path (`/`-separated,
    /// UTF-8 names only) to lowercase SHA-256.
    pub yara_installed: BTreeMap<String, String>,
    /// The archive has a `yara/` directory.
    pub has_yara: bool,
    /// The archive has an `ioc/` directory.
    pub has_ioc: bool,
    /// The archive has a `hashes/` directory.
    pub has_hashes: bool,
}

/// A reader that fails once more than `cap` bytes went through it, and
/// records that it did.
struct Capped<R> {
    inner: R,
    left: u64,
    exceeded: Rc<Cell<bool>>,
}

impl<R: Read> Read for Capped<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        let n64 = u64::try_from(n).unwrap_or(u64::MAX);
        if n64 > self.left {
            self.exceeded.set(true);
            return Err(io::Error::other("unpacked size cap exceeded"));
        }
        self.left -= n64;
        Ok(n)
    }
}

fn corrupt(detail: impl Into<String>) -> SdkError {
    SdkError::Corrupt {
        what: "signature archive",
        detail: detail.into(),
    }
}

fn refused(reason: Refusal, name: &Path) -> SdkError {
    SdkError::Refused {
        reason,
        path: Some(SdkPath::from(name)),
        detail: None,
    }
}

/// The normal components of an entry name; refuses an absolute name and a
/// `..` component. `.` components are dropped.
fn checked_components(name: &Path) -> Result<Vec<OsString>, SdkError> {
    let mut parts = Vec::new();
    for component in name.components() {
        match component {
            Component::Normal(part) => parts.push(part.to_os_string()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(refused(Refusal::ArchiveEntryEscapes, name));
            }
        }
    }
    if parts.is_empty() {
        return Err(corrupt("an entry has an empty name"));
    }
    if name.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(corrupt("an entry name contains a NUL byte"));
    }
    Ok(parts)
}

/// Whether an entry type is extracted; refuses every type but regular files
/// and directories.
fn checked_kind(kind: tar::EntryType, name: &Path) -> Result<bool, SdkError> {
    match kind {
        tar::EntryType::Regular => Ok(false),
        tar::EntryType::Directory => Ok(true),
        _ => Err(refused(Refusal::ArchiveEntryLink, name)),
    }
}

/// `/`-joined relative path when every component is UTF-8.
pub(super) fn joined(parts: &[OsString]) -> Option<String> {
    let mut out = String::new();
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(part.to_str()?);
    }
    Some(out)
}

pub(super) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Extract the gzip-compressed tarball `archive` into `targets`.
pub(super) fn extract(
    archive: File,
    targets: &Targets<'_>,
    max_unpacked: u64,
    cancel: &CancelToken,
) -> Result<Extracted, SdkError> {
    let exceeded = Rc::new(Cell::new(false));
    let stream = Capped {
        inner: flate2::read::GzDecoder::new(BufReader::new(archive)),
        left: max_unpacked,
        exceeded: Rc::clone(&exceeded),
    };
    let read_error = |e: &io::Error| {
        if exceeded.get() {
            SdkError::Refused {
                reason: Refusal::ArchiveTooLarge,
                path: None,
                detail: None,
            }
        } else {
            corrupt(e.to_string())
        }
    };

    let mut tar = tar::Archive::new(stream);
    let mut extracted = Extracted::default();
    let mut root: Option<OsString> = None;
    let mut declared: u64 = 0;
    for entry in tar.entries().map_err(|e| read_error(&e))? {
        if cancel.is_cancelled() {
            return Err(SdkError::Cancelled);
        }
        let mut entry = entry.map_err(|e| read_error(&e))?;
        let kind = entry.header().entry_type();
        if kind.is_pax_global_extensions() {
            continue;
        }
        let name = entry.path().map_err(|e| read_error(&e))?.into_owned();
        let parts = checked_components(&name)?;
        let is_dir = checked_kind(kind, &name)?;
        declared = declared.saturating_add(entry.size()).saturating_add(ENTRY_OVERHEAD);
        if declared > max_unpacked {
            return Err(SdkError::Refused {
                reason: Refusal::ArchiveTooLarge,
                path: Some(SdkPath::from(name.as_path())),
                detail: None,
            });
        }

        let Some((first, rest)) = parts.split_first() else {
            continue;
        };
        match &root {
            None => root = Some(first.clone()),
            Some(r) if r != first => return Err(corrupt("the archive has more than one top-level directory")),
            Some(_) => {}
        }
        let Some((top, below)) = rest.split_first() else {
            if is_dir {
                continue;
            }
            return Err(corrupt("the archive has a file at the top level"));
        };
        let (target, flag, hash) = match top.to_str() {
            Some("yara") => (targets.yara, &mut extracted.has_yara, true),
            Some("ioc") => (targets.ioc, &mut extracted.has_ioc, false),
            Some("hashes") => (targets.hashes, &mut extracted.has_hashes, false),
            _ => continue,
        };
        if below.is_empty() && !is_dir {
            return Err(corrupt("yara, ioc or hashes in the archive is not a directory"));
        }
        *flag = true;
        if below.len() > MAX_DEPTH {
            return Err(corrupt("an entry is nested too deeply"));
        }
        if is_dir {
            install::ensure_dirs(target, below)?;
            continue;
        }
        let Some((file_name, parents)) = below.split_last() else {
            continue;
        };
        let dir = install::ensure_dirs(target, parents)?;
        let size = entry.size();
        let digest = write_file(&dir, file_name, &mut entry, size, hash, &read_error)?;
        if let (Some(digest), Some(rel)) = (digest, joined(below)) {
            extracted.yara_installed.insert(rel, digest);
        }
    }

    // Read the rest of the stream: the gzip trailer (CRC and length) is
    // checked only when the decoder reaches it.
    let mut rest = tar.into_inner();
    io::copy(&mut rest, &mut io::sink()).map_err(|e| read_error(&e))?;
    Ok(extracted)
}

/// Create `name` in `dir` exclusively and copy `size` bytes of `entry` into
/// it; mode `0644`. Returns the SHA-256 when `hash` is set.
fn write_file(
    dir: &Dir,
    name: &OsString,
    entry: &mut impl Read,
    size: u64,
    hash: bool,
    read_error: &dyn Fn(&io::Error) -> SdkError,
) -> Result<Option<String>, SdkError> {
    let mut file = match fsat::create_file_exclusive(dir, name) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            return Err(corrupt("the archive has two entries with the same name"));
        }
        Err(e) => return Err(install::write_error(e)),
    };
    let mut hasher = hash.then(Sha256::new);
    let mut buf = vec![0_u8; 64 * 1024];
    let mut copied: u64 = 0;
    loop {
        let n = entry.read(&mut buf).map_err(|e| read_error(&e))?;
        if n == 0 {
            break;
        }
        let chunk = buf.get(..n).unwrap_or_default();
        if let Some(h) = hasher.as_mut() {
            h.update(chunk);
        }
        file.write_all(chunk).map_err(install::write_error)?;
        copied = copied.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
    }
    if copied != size {
        return Err(corrupt("an entry is shorter than its header says"));
    }
    install::set_file_mode(&file, 0o644)?;
    Ok(hasher.map(|h| hex(&h.finalize())))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn names_with_root_or_parent_components_escape() {
        for bad in ["/etc/passwd", "a/../../b", "..", "a/.."] {
            let err = checked_components(Path::new(bad)).unwrap_err();
            assert!(
                matches!(
                    err,
                    SdkError::Refused {
                        reason: Refusal::ArchiveEntryEscapes,
                        ..
                    }
                ),
                "{bad}"
            );
        }
        assert_eq!(
            checked_components(Path::new("./root/yara/x.yar")).unwrap(),
            vec![OsString::from("root"), OsString::from("yara"), OsString::from("x.yar")]
        );
        assert!(matches!(
            checked_components(Path::new(".")),
            Err(SdkError::Corrupt { .. })
        ));
        // NUL is reported as a corrupt archive, not as an I/O error; `..`
        // still escapes first.
        assert!(matches!(
            checked_components(Path::new("root/yara/a\0b.yar")),
            Err(SdkError::Corrupt { .. })
        ));
        assert!(matches!(
            checked_components(Path::new("root/../a\0b")),
            Err(SdkError::Refused {
                reason: Refusal::ArchiveEntryEscapes,
                ..
            })
        ));
    }

    #[test]
    fn only_regular_files_and_directories_are_extracted() {
        let name = PathBuf::from("r/yara/x");
        assert!(!checked_kind(tar::EntryType::Regular, &name).unwrap());
        assert!(checked_kind(tar::EntryType::Directory, &name).unwrap());
        for kind in [
            tar::EntryType::Symlink,
            tar::EntryType::Link,
            tar::EntryType::Char,
            tar::EntryType::Block,
            tar::EntryType::Fifo,
            tar::EntryType::Continuous,
            tar::EntryType::GNUSparse,
            tar::EntryType::GNULongName,
            tar::EntryType::XHeader,
            tar::EntryType::new(b'Z'),
        ] {
            assert!(
                matches!(
                    checked_kind(kind, &name),
                    Err(SdkError::Refused {
                        reason: Refusal::ArchiveEntryLink,
                        ..
                    })
                ),
                "{kind:?}"
            );
        }
    }

    #[test]
    fn capped_reader_fails_past_the_cap_and_records_it() {
        let flag = Rc::new(Cell::new(false));
        let mut capped = Capped {
            inner: &b"0123456789"[..],
            left: 4,
            exceeded: Rc::clone(&flag),
        };
        let mut out = Vec::new();
        assert!(capped.read_to_end(&mut out).is_err());
        assert!(flag.get());
    }

    #[test]
    fn write_file_refuses_an_entry_shorter_than_its_header() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = fsat::walk(&tmp.path().canonicalize().unwrap(), fsat::effective_uid())
            .unwrap()
            .deepest;
        let no_read_error = |e: &io::Error| corrupt(e.to_string());
        let mut short = &b"abc"[..];
        let result = write_file(&dir, &OsString::from("f"), &mut short, 10, false, &no_read_error);
        assert!(matches!(result, Err(SdkError::Corrupt { .. })), "{result:?}");
        let mut exact = &b"abc"[..];
        let digest = write_file(&dir, &OsString::from("g"), &mut exact, 3, true, &no_read_error).unwrap();
        assert_eq!(
            digest.as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        // A second entry with the same name is refused, not overwritten.
        let mut again = &b"abc"[..];
        let result = write_file(&dir, &OsString::from("g"), &mut again, 3, false, &no_read_error);
        assert!(matches!(result, Err(SdkError::Corrupt { .. })), "{result:?}");
    }

    #[test]
    fn hex_is_lowercase() {
        assert_eq!(hex(&[0x00, 0xab, 0xff]), "00abff");
    }
}
