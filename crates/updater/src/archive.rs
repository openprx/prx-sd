//! Downloads bound to the manifest, and the unpacking of a confirmed full
//! bundle into staging (P007-update-format 5.4, 5.5, 6.4 steps 9 to 12).

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, BufReader, Read, Write};

use prx_sd_crypto::Hasher;

use crate::fsx::Dir;
use crate::grammar::check_path;
use crate::index::Index;
use crate::net::{FetchError, Fetcher};
use crate::{SetKind, UpdateError};

/// Largest zstd window accepted (`window_log_max(27)`, 128 MiB).
pub const WINDOW_LOG_MAX: u32 = 27;
const COPY_BUF: usize = 64 * 1024;
/// Cap of a GNU long-name payload (5.5 allows 512-byte paths).
pub const LONG_NAME_MAX: u64 = 4 * 1024;
/// Cap of one pax extended header's records.
pub const PAX_HEADER_MAX: u64 = 8 * 1024;

struct HashingWriter<'a> {
    file: &'a mut File,
    hasher: Hasher,
}

impl Write for HashingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.file.write(buf)?;
        self.hasher.update(buf.get(..n).unwrap_or_default());
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// Downloads an asset into `dir/file_name` under the cap `size` and
/// requires exactly `size` bytes with the SHA-256 `sha256`
/// ([`UpdateError::AssetMismatch`] otherwise); returns the file opened for
/// reading. Nothing parses the bytes before this returns.
#[allow(clippy::too_many_arguments)] // one call site per asset kind; a struct would only rename the arguments
pub fn download_verified(
    fetcher: &Fetcher,
    tag: &str,
    name: &str,
    size: u64,
    sha256: &[u8; 32],
    dir: &Dir,
    file_name: &str,
    progress: &mut dyn FnMut(u64),
) -> Result<File, UpdateError> {
    let mut file = dir.create_new(file_name)?;
    let mut writer = HashingWriter {
        file: &mut file,
        hasher: Hasher::new(),
    };
    let received = match fetcher.asset(tag, name, size, &mut writer, progress) {
        Ok(n) => n,
        Err(FetchError::TooLarge) => return Err(UpdateError::AssetMismatch),
        Err(e) => return Err(e.into_update_error()),
    };
    let digest = writer.hasher.finish().map_err(|_| UpdateError::AssetMismatch)?;
    if received != size || &digest != sha256 {
        return Err(UpdateError::AssetMismatch);
    }
    file.sync_all()?;
    drop(file);
    dir.open_read(file_name)?
        .ok_or_else(|| UpdateError::io_msg("downloaded file vanished"))
}

/// Decompresses a zstd stream with the window limit, refusing more than
/// `cap` bytes of output. `None` on any failure.
pub fn decompress_capped(file: File, cap: u64) -> Option<Vec<u8>> {
    let mut decoder = zstd::stream::read::Decoder::new(file).ok()?;
    decoder.window_log_max(WINDOW_LOG_MAX).ok()?;
    let mut out = Vec::new();
    decoder.take(cap.saturating_add(1)).read_to_end(&mut out).ok()?;
    if u64::try_from(out.len()).unwrap_or(u64::MAX) > cap {
        return None;
    }
    Some(out)
}

fn refused(reason: &str) -> UpdateError {
    UpdateError::ArchiveEntryRefused {
        reason: reason.to_string(),
    }
}

fn malformed<E>(_: E) -> UpdateError {
    refused("malformed archive")
}

fn type_refusal(t: tar::EntryType) -> &'static str {
    if t.is_symlink() || t.is_hard_link() {
        "link entry"
    } else if t.is_block_special() || t.is_character_special() {
        "device entry"
    } else if t.is_fifo() {
        "fifo entry"
    } else if t.is_gnu_sparse() {
        "sparse entry"
    } else if t.is_pax_global_extensions() {
        "pax global header"
    } else {
        "entry type not allowed"
    }
}

/// Creates the parent directories of `path` below `tree` (mode `0755`)
/// and returns the innermost one.
fn ensure_parents(tree: &Dir, path: &str) -> io::Result<Option<Dir>> {
    let Some((parents, _)) = path.rsplit_once('/') else {
        return Ok(None);
    };
    let mut parts = parents.split('/');
    let Some(first) = parts.next() else {
        return Ok(None);
    };
    let mut dir = tree.ensure_dir(first)?;
    dir.set_public(true)?;
    for part in parts {
        let next = dir.ensure_dir(part)?;
        next.set_public(true)?;
        dir = next;
    }
    Ok(Some(dir))
}

/// Unpacks a confirmed full bundle into `tree`. Each entry is checked by
/// 5.4 and 5.5 before anything is written; every file is created
/// exclusively, hashed while written and compared with its index entry;
/// afterwards the written files equal the index exactly.
pub fn unpack(bundle: File, tree: &Dir, kind: SetKind, index: &Index, unpacked_size: u64) -> Result<(), UpdateError> {
    let mut decoder = zstd::stream::read::Decoder::new(BufReader::new(bundle)).map_err(malformed)?;
    decoder.window_log_max(WINDOW_LOG_MAX).map_err(malformed)?;
    let mut archive = tar::Archive::new(decoder);
    let mut written: HashSet<String> = HashSet::with_capacity(index.files.len());
    let mut total: u64 = 0;
    let mut buf = vec![0u8; COPY_BUF];
    // Raw iteration: the extension headers (GNU long name, pax `x`) come
    // back as entries, so their payloads are read here under a cap instead
    // of whole into memory by the tar crate (audit F8).
    let mut long_name: Option<Vec<u8>> = None;
    let mut pax: Option<Vec<u8>> = None;
    for entry in archive.entries().map_err(malformed)?.raw(true) {
        let mut entry = entry.map_err(malformed)?;
        let header = entry.header();
        if header.as_ustar().is_none() && header.as_gnu().is_none() {
            return Err(refused("unrecognised tar header"));
        }
        let entry_type = header.entry_type();
        if entry_type.is_gnu_longname() {
            if long_name.is_some() {
                return Err(refused("two long names for one entry"));
            }
            let mut name = read_extension(&mut entry, LONG_NAME_MAX, "long name over the cap")?;
            while name.last() == Some(&0) {
                name.pop();
            }
            long_name = Some(name);
            continue;
        }
        if entry_type.is_pax_local_extensions() {
            if pax.is_some() {
                return Err(refused("two pax headers for one entry"));
            }
            pax = Some(read_extension(&mut entry, PAX_HEADER_MAX, "pax header over the cap")?);
            continue;
        }
        let entry_long_name = long_name.take();
        let entry_pax = pax.take();
        if entry_type.is_dir() {
            continue;
        }
        if !entry_type.is_file() {
            return Err(refused(type_refusal(entry_type)));
        }
        let mut pax_path: Option<Vec<u8>> = None;
        if let Some(records) = entry_pax.as_deref() {
            for ext in tar::PaxExtensions::new(records) {
                let ext = ext.map_err(malformed)?;
                let key = ext.key_bytes();
                if key.starts_with(b"GNU.sparse") {
                    return Err(refused("sparse entry"));
                }
                if key == b"path" {
                    pax_path = Some(ext.value_bytes().to_vec());
                } else if key == b"size" {
                    // Raw iteration reads the header size; a pax size that
                    // disagrees would make parsers see different archives.
                    let pax_size = std::str::from_utf8(ext.value_bytes())
                        .ok()
                        .and_then(|v| v.parse::<u64>().ok());
                    if pax_size != Some(entry.size()) {
                        return Err(refused("pax size differs from the header"));
                    }
                }
            }
        }
        let path_bytes = pax_path
            .or(entry_long_name)
            .unwrap_or_else(|| entry.header().path_bytes().into_owned());
        let path = std::str::from_utf8(&path_bytes)
            .map_err(|_| refused("path not UTF-8"))?
            .to_string();
        check_path(kind, &path).map_err(|e| refused(e.describe()))?;
        let Some(expected) = index.files.get(&path) else {
            return Err(refused("entry not in the index"));
        };
        if written.contains(&path) {
            return Err(refused("duplicate entry"));
        }
        let size = entry.size();
        if size != expected.size {
            return Err(UpdateError::IndexMismatch);
        }
        // Defence in depth: with every size equal to its index entry and no
        // duplicates, the total cannot pass the index total, which the
        // manifest checks against the kind cap before any download.
        total = total.checked_add(size).ok_or(UpdateError::IndexMismatch)?;
        if total > unpacked_size {
            return Err(UpdateError::IndexMismatch);
        }
        let parent = ensure_parents(tree, &path)?;
        let file_name = path.rsplit('/').next().unwrap_or(path.as_str());
        let mut file = parent.as_ref().unwrap_or(tree).create_new(file_name)?;
        written.insert(path.clone());
        let mut hasher = Hasher::new();
        let mut copied: u64 = 0;
        loop {
            let n = entry.read(&mut buf).map_err(malformed)?;
            if n == 0 {
                break;
            }
            let chunk = buf.get(..n).unwrap_or_default();
            copied = copied.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            if copied > size {
                return Err(UpdateError::IndexMismatch);
            }
            hasher.update(chunk);
            file.write_all(chunk)?;
        }
        file.sync_all()?;
        let digest = hasher.finish().map_err(|_| UpdateError::IndexMismatch)?;
        if copied != size || digest != expected.sha256 {
            return Err(UpdateError::IndexMismatch);
        }
    }
    if long_name.is_some() || pax.is_some() {
        return Err(refused("extension header without an entry"));
    }
    if written.len() != index.files.len() {
        return Err(UpdateError::IndexMismatch);
    }
    Ok(())
}

/// Reads the payload of an extension header, refusing one above `cap`
/// before reading any of it.
fn read_extension<R: Read>(entry: &mut tar::Entry<'_, R>, cap: u64, reason: &str) -> Result<Vec<u8>, UpdateError> {
    let size = entry.size();
    if size > cap {
        return Err(refused(reason));
    }
    let mut out = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
    entry
        .take(cap.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(malformed)?;
    if u64::try_from(out.len()).unwrap_or(u64::MAX) != size {
        return Err(refused("malformed archive"));
    }
    Ok(out)
}
