//! Safe editing of the system hosts file.
//!
//! The product owns only the lines it wrote: `0.0.0.0 <domain> # prx-sd-dns-filter`.
//! Every other byte of the file is kept as it is. A change is written to a
//! temporary file in the same directory, given the owner and mode of the
//! original, and renamed over it, so a reader never sees a half-written file.

use std::fs::{File, Metadata};
use std::io::{Read, Write};
use std::path::Path;

use prx_sd_realtime::dns_filter::{HOSTS_MARKER, is_valid_block_domain};

use crate::error::{Operation, Refusal, SdkError};
use crate::privilege::can_write;

/// Largest hosts file the SDK edits.
const MAX_HOSTS_BYTES: u64 = 128 * 1024 * 1024;

const OPERATION: Operation = Operation::ModifyHostsFile;

/// Whether a segment (a line with its terminator) is one the product wrote.
fn is_product_line(segment: &[u8]) -> bool {
    let end = segment
        .iter()
        .rposition(|b| !matches!(b, b'\n' | b'\r' | b' ' | b'\t'))
        .map_or(0, |i| i + 1);
    let Some(body) = segment.get(..end) else {
        return false;
    };
    body.starts_with(b"0.0.0.0 ") && body.ends_with(HOSTS_MARKER.as_bytes())
}

/// The file without the product's lines.
///
/// When the last product line has no line terminator, the install appended
/// the block after adding a terminator to a file that had none; that
/// terminator is taken off again, so removing restores the exact original.
pub(super) fn remove_block(original: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(original.len());
    let mut strip_separator = false;
    for segment in original.split_inclusive(|b| *b == b'\n') {
        if is_product_line(segment) {
            strip_separator = !segment.ends_with(b"\n");
        } else {
            out.extend_from_slice(segment);
        }
    }
    if strip_separator {
        if out.ends_with(b"\r\n") {
            out.truncate(out.len() - 2);
        } else if out.ends_with(b"\n") {
            out.truncate(out.len() - 1);
        }
    }
    out
}

/// The file with the product's block replaced by `domains`.
///
/// Domains are validated again here, so nothing but a plain host name can
/// reach the file. Installing twice gives the same bytes as installing once.
pub(super) fn install_block(original: &[u8], domains: &[&str]) -> Vec<u8> {
    let mut out = remove_block(original);
    let eol: &[u8] = if original.windows(2).any(|w| w == b"\r\n") {
        b"\r\n"
    } else {
        b"\n"
    };
    let valid: Vec<&str> = domains.iter().copied().filter(|d| is_valid_block_domain(d)).collect();
    if valid.is_empty() {
        return out;
    }
    let separator = !out.is_empty() && !out.ends_with(b"\n");
    if separator {
        out.extend_from_slice(eol);
    }
    for (i, domain) in valid.iter().enumerate() {
        out.extend_from_slice(format!("0.0.0.0 {domain} {HOSTS_MARKER}").as_bytes());
        // The last line of a file that had no final terminator stays without one.
        if !(separator && i + 1 == valid.len()) {
            out.extend_from_slice(eol);
        }
    }
    out
}

/// Look at the path without following a final symbolic link.
fn inspect(path: &Path) -> Result<Metadata, SdkError> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            SdkError::NotFound {
                what: "hosts file",
                id: path.display().to_string(),
            }
        } else {
            SdkError::io("inspect the hosts file", e, OPERATION, Some(path))
        }
    })?;
    if meta.file_type().is_symlink() {
        return Err(SdkError::Refused {
            reason: Refusal::Symlink,
            path: Some(path.into()),
            detail: None,
        });
    }
    if !meta.is_file() {
        return Err(SdkError::Refused {
            reason: Refusal::NotARegularFile,
            path: Some(path.into()),
            detail: None,
        });
    }
    Ok(meta)
}

fn parent_of(path: &Path) -> Result<&Path, SdkError> {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| SdkError::invalid("hosts_file", "has no parent directory"))
}

/// Refuse before any change when the hosts file cannot be replaced: it must
/// be a regular file (not a link), writable, in a writable directory.
pub(super) fn ensure_writable(path: &Path) -> Result<(), SdkError> {
    inspect(path)?;
    if !can_write(path) || !can_write(parent_of(path)?) {
        return Err(SdkError::permission(OPERATION, Some(path)));
    }
    Ok(())
}

#[cfg(unix)]
fn same_file(a: &Metadata, b: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    a.dev() == b.dev() && a.ino() == b.ino()
}

#[cfg(not(unix))]
fn same_file(_a: &Metadata, _b: &Metadata) -> bool {
    true
}

fn open_for_read(path: &Path) -> std::io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(nix::fcntl::OFlag::O_NOFOLLOW.bits());
    }
    options.open(path)
}

/// Give the temporary file the mode and owner of the original.
#[cfg(unix)]
fn copy_attributes(tmp: &File, original: &Metadata, path: &Path) -> Result<(), SdkError> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let io = |context: &str, e: std::io::Error| SdkError::io(context, e, OPERATION, Some(path));
    let tmp_meta = tmp.metadata().map_err(|e| io("inspect the temporary hosts file", e))?;
    if tmp_meta.uid() != original.uid() || tmp_meta.gid() != original.gid() {
        nix::unistd::fchown(
            tmp.as_raw_fd(),
            Some(nix::unistd::Uid::from_raw(original.uid())),
            Some(nix::unistd::Gid::from_raw(original.gid())),
        )
        .map_err(|e| io("keep the owner of the hosts file", e.into()))?;
    }
    // chown can clear set-id bits, so the mode is applied after it.
    tmp.set_permissions(std::fs::Permissions::from_mode(original.mode() & 0o7777))
        .map_err(|e| io("keep the mode of the hosts file", e))
}

#[cfg(not(unix))]
fn copy_attributes(tmp: &File, original: &Metadata, path: &Path) -> Result<(), SdkError> {
    tmp.set_permissions(original.permissions())
        .map_err(|e| SdkError::io("keep the attributes of the hosts file", e, OPERATION, Some(path)))
}

/// Replace the hosts file with `transform(current content)`.
///
/// Returns whether the file was rewritten: nothing is written when the
/// result equals the current content.
pub(super) fn apply(path: &Path, transform: impl FnOnce(&[u8]) -> Vec<u8>) -> Result<bool, SdkError> {
    let io = |context: &str, e: std::io::Error| SdkError::io(context, e, OPERATION, Some(path));

    let before = inspect(path)?;
    let file = open_for_read(path).map_err(|e| io("open the hosts file", e))?;
    let opened = file.metadata().map_err(|e| io("inspect the hosts file", e))?;
    if !opened.is_file() || !same_file(&before, &opened) {
        return Err(SdkError::Refused {
            reason: Refusal::NotARegularFile,
            path: Some(path.into()),
            detail: None,
        });
    }
    let mut original = Vec::new();
    file.take(MAX_HOSTS_BYTES + 1)
        .read_to_end(&mut original)
        .map_err(|e| io("read the hosts file", e))?;
    if original.len() as u64 > MAX_HOSTS_BYTES {
        return Err(SdkError::Corrupt {
            what: "hosts file",
            detail: format!("larger than {MAX_HOSTS_BYTES} bytes"),
        });
    }

    let updated = transform(&original);
    if updated == original {
        return Ok(false);
    }

    let parent = parent_of(path)?;
    let mut tmp = tempfile::Builder::new()
        .prefix(".hosts.prx-sd-")
        .tempfile_in(parent)
        .map_err(|e| io("create a temporary file next to the hosts file", e))?;
    tmp.write_all(&updated)
        .map_err(|e| io("write the temporary hosts file", e))?;
    copy_attributes(tmp.as_file(), &opened, path)?;
    tmp.as_file()
        .sync_all()
        .map_err(|e| io("flush the temporary hosts file", e))?;

    // The file must still be the one that was read.
    let now = inspect(path)?;
    if !same_file(&now, &opened) {
        return Err(SdkError::Io {
            context: "the hosts file changed while it was being edited".to_string(),
            source: std::io::Error::other("hosts file replaced concurrently"),
        });
    }
    tmp.persist(path).map_err(|e| io("replace the hosts file", e.error))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: [&str; 2] = ["a.example.com", "b.example.org"];

    fn line(d: &str) -> String {
        format!("0.0.0.0 {d} {HOSTS_MARKER}")
    }

    #[test]
    fn install_appends_and_remove_restores_exactly() {
        let originals: [&[u8]; 8] = [
            b"",
            b"127.0.0.1 localhost\n",
            b"127.0.0.1 localhost",
            b"127.0.0.1 localhost\r\n::1 localhost\r\n",
            b"127.0.0.1 localhost\r\n::1 localhost",
            b"\n\n# c\n127.0.0.1 localhost\n\n",
            b"\xff\xfe not utf8\n10.0.0.1 x # prx-sd-dns-filter but not ours\n",
            b"0.0.0.0 mine.example # my own entry\n",
        ];
        for original in originals {
            let installed = install_block(original, &D);
            assert!(installed.windows(line(D[0]).len()).any(|w| w == line(D[0]).as_bytes()));
            assert_eq!(install_block(&installed, &D), installed, "idempotent: {original:?}");
            assert_eq!(remove_block(&installed), original, "restores: {original:?}");
            assert_eq!(remove_block(original), original, "no block, no change: {original:?}");
        }
    }

    #[test]
    fn crlf_files_get_crlf_lines() {
        let installed = install_block(b"127.0.0.1 localhost\r\n", &D);
        assert_eq!(
            installed,
            format!("127.0.0.1 localhost\r\n{}\r\n{}\r\n", line(D[0]), line(D[1])).into_bytes()
        );
    }

    #[test]
    fn install_replaces_a_previous_block() {
        let first = install_block(b"x\n", &D);
        let second = install_block(&first, &["c.example.net"]);
        assert_eq!(second, format!("x\n{}\n", line("c.example.net")).into_bytes());
    }

    #[test]
    fn install_drops_anything_but_a_plain_domain() {
        let installed = install_block(
            b"x\n",
            &[
                "ok.example.com",
                "bad.example.com 1.2.3.4",
                "evil.com\n0.0.0.0 inject.com",
                "tab.com\t# c",
                "esc\u{1b}[31m.com",
                "localhost",
            ],
        );
        assert_eq!(installed, format!("x\n{}\n", line("ok.example.com")).into_bytes());
    }

    #[test]
    fn product_line_detection_is_strict() {
        assert!(is_product_line(format!("{}\n", line("a.com")).as_bytes()));
        assert!(is_product_line(format!("{}\r\n", line("a.com")).as_bytes()));
        assert!(is_product_line(line("a.com").as_bytes()));
        assert!(!is_product_line(b"127.0.0.1 a.com # prx-sd-dns-filter\n"));
        assert!(!is_product_line(b"0.0.0.0 a.com # prx-sd-dns-filter and more\n"));
        assert!(!is_product_line(b"# 0.0.0.0 a.com # prx-sd-dns-filter\n"));
    }

    #[test]
    fn apply_keeps_mode_and_skips_a_no_op_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts");
        std::fs::write(&path, "127.0.0.1 localhost\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        }
        assert!(apply(&path, |o| install_block(o, &D)).unwrap());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777, 0o640);
        }
        assert!(!apply(&path, |o| install_block(o, &D)).unwrap());
        assert!(apply(&path, remove_block).unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), b"127.0.0.1 localhost\n");
        assert!(!apply(&path, remove_block).unwrap());
        // No temporary file is left behind.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
