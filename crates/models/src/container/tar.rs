//! Minimal ustar walker for the legacy `PyTorch` 0.1.1 tar and OCI layouts.
//!
//! Only headers are read: names (ustar prefix and GNU long names applied),
//! sizes (octal or base-256) and type flags. Member data stays in the source
//! and is read by the caller through its range. Entries are capped.

use super::read::read_bytes;
use crate::budget::{Budget, Limit, StepKind};
use crate::source::ModelSource;

const BLOCK: u64 = 512;
/// Longest GNU long name read.
const LONG_NAME_CAP: u64 = 4096;

/// One tar member: name and data range.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TarEntry {
    pub name: Vec<u8>,
    pub header: u64,
    pub offset: u64,
    pub len: u64,
    pub typeflag: u8,
}

impl TarEntry {
    /// A regular file.
    pub const fn is_file(&self) -> bool {
        matches!(self.typeflag, b'0' | 0)
    }

    /// A symbolic or hard link.
    pub const fn is_link(&self) -> bool {
        matches!(self.typeflag, b'1' | b'2')
    }

    /// The name without a leading `./`.
    pub fn clean_name(&self) -> &[u8] {
        self.name.strip_prefix(b"./").unwrap_or(&self.name)
    }
}

/// Whether the 512-byte block at the start of `head` is a ustar header.
pub fn is_tar(head: &[u8]) -> bool {
    head.get(257..262) == Some(b"ustar".as_slice())
}

fn field_text(field: &[u8]) -> &[u8] {
    let end = field.iter().position(|&c| c == 0).unwrap_or(field.len());
    field.get(..end).unwrap_or_default()
}

fn size_field(field: &[u8]) -> Option<u64> {
    let (&first, rest) = field.split_first()?;
    if first & 0x80 != 0 {
        // Base-256: the high bit of the first byte set.
        return rest.iter().try_fold(u64::from(first & 0x7F), |v, &c| {
            v.checked_mul(256)?.checked_add(u64::from(c))
        });
    }
    let digits = std::str::from_utf8(field_text(field))
        .ok()?
        .trim_matches(|c: char| c == ' ' || c == '\0');
    if digits.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(digits, 8).ok()
}

/// Every member header of the tar in `src`, at most the zip entry cap.
pub fn entries(src: &dyn ModelSource, b: &Budget) -> Result<Vec<TarEntry>, Limit> {
    let size = src.len();
    let mut out = Vec::new();
    let mut pos = 0u64;
    let mut long_name: Option<Vec<u8>> = None;
    while pos.checked_add(BLOCK).is_some_and(|end| end <= size) {
        b.step(StepKind::ZipEntries, 1)?;
        let h = read_bytes(src, b, pos, BLOCK, BLOCK)?;
        if h.iter().all(|&c| c == 0) {
            break;
        }
        if !is_tar(&h) {
            return Err(Limit::unsupported("tar header without ustar magic"));
        }
        let len = h
            .get(124..136)
            .and_then(size_field)
            .ok_or_else(|| Limit::unsupported("tar size field"))?;
        let typeflag = h.get(156).copied().unwrap_or(0);
        let offset = pos.saturating_add(BLOCK);
        if offset.checked_add(len).is_none_or(|end| end > size) {
            return Err(Limit::unsupported("tar member runs past the end"));
        }
        let padded = len.div_ceil(BLOCK).saturating_mul(BLOCK);
        let next = offset.saturating_add(padded);
        if typeflag == b'L' {
            let name = read_bytes(src, b, offset, len.min(LONG_NAME_CAP), LONG_NAME_CAP)?;
            long_name = Some(field_text(&name).to_vec());
            pos = next;
            continue;
        }
        let name = long_name.take().unwrap_or_else(|| {
            let base = field_text(h.get(..100).unwrap_or_default());
            let prefix = field_text(h.get(345..500).unwrap_or_default());
            if prefix.is_empty() {
                base.to_vec()
            } else {
                [prefix, b"/".as_slice(), base].concat()
            }
        });
        out.push(TarEntry {
            name,
            header: pos,
            offset,
            len,
            typeflag,
        });
        pos = next;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_fields_octal_and_base256() {
        assert_eq!(size_field(b"00000000017\0"), Some(15));
        assert_eq!(size_field(b"          \0\0"), Some(0));
        assert_eq!(size_field(&[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]), Some(256));
        assert_eq!(size_field(b"9\0"), None);
    }
}
