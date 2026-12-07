//! Lineage strings for expanded clean objects (design 9.3).
//!
//! A lineage names where a scanned file came from, for example
//! `distro-debian@sha256:…!/usr/bin/ls`. The whole string is percent-encoded
//! outside `[A-Za-z0-9._/@:+-]` (the `lineage` form of the schema crate), so
//! the `!/` separator is stored as `%21/`. Member names come from the archive
//! and are untrusted; they are only ever text in this side table, never a
//! path.

use std::fmt::Write as _;

/// Maximum length of a lineage string (design 11.1, form `lineage`).
pub const MAX_LINEAGE_BYTES: usize = 1024;

/// True for the bytes that stay unencoded in a lineage segment.
const fn is_plain(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'@' | b':' | b'+' | b'-')
}

/// Percent-encodes one member name (any bytes) for use in a lineage.
pub fn encode_segment(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw {
        if is_plain(b) {
            out.push(char::from(b));
        } else {
            // Writing to a String cannot fail.
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Decodes a segment produced by [`encode_segment`]. Returns `None` on a
/// malformed escape or a byte that [`encode_segment`] would have encoded.
pub fn decode_segment(encoded: &str) -> Option<Vec<u8>> {
    let bytes = encoded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let hi = bytes.get(i + 1).and_then(|c| char::from(*c).to_digit(16))?;
            let lo = bytes.get(i + 2).and_then(|c| char::from(*c).to_digit(16))?;
            out.push(u8::try_from(hi * 16 + lo).ok()?);
            i += 3;
        } else if is_plain(b) {
            out.push(b);
            i += 1;
        } else {
            return None;
        }
    }
    Some(out)
}

/// Appends one nesting level: `<parent>%21/<encoded member name>`.
///
/// A leading `/` or `./` of the member name is dropped first, so the
/// separator is always exactly `!/`.
pub fn child(parent: &str, member: &[u8]) -> String {
    let trimmed = member.strip_prefix(b"./").unwrap_or(member);
    let trimmed = trimmed.strip_prefix(b"/").unwrap_or(trimmed);
    format!("{parent}%21/{}", encode_segment(trimmed))
}

/// Shortens an over-long lineage so it fits [`MAX_LINEAGE_BYTES`] while
/// staying unique: the tail is replaced by `~` and the SHA-256 prefix of the
/// full string (`~` is stored encoded, as `%7E`).
pub fn bounded(lineage: String) -> String {
    if lineage.len() <= MAX_LINEAGE_BYTES {
        return lineage;
    }
    let digest = crate::hashstore::sha256_hex(lineage.as_bytes());
    let mut keep = MAX_LINEAGE_BYTES - 3 - 16;
    // Never cut inside a `%XX` escape. Every byte is ASCII, so any index is a
    // char boundary.
    let bytes = lineage.as_bytes();
    for back in 1..=2 {
        if keep >= back && bytes.get(keep - back) == Some(&b'%') {
            keep -= back;
            break;
        }
    }
    let head = lineage.get(..keep).unwrap_or_default();
    format!("{head}%7E{}", digest.get(..16).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segments_roundtrip_and_escape_separators() {
        let raw = b"usr/bin/l s!/../\x00\xff";
        let enc = encode_segment(raw);
        assert!(!enc.contains('!'));
        assert!(!enc.contains(' '));
        assert!(enc.bytes().all(|b| b.is_ascii_graphic()));
        assert_eq!(decode_segment(&enc).as_deref(), Some(&raw[..]));
    }

    #[test]
    fn child_uses_one_separator() {
        assert_eq!(
            child("distro-debian@sha256:ab", b"./usr/bin/ls"),
            "distro-debian@sha256:ab%21/usr/bin/ls"
        );
        assert_eq!(child("x", b"/etc/passwd"), "x%21/etc/passwd");
        let l = child("distro-debian@sha256:ab", b"usr/bin/l s!x");
        let parsed = detection_bench_schema::forms::Lineage::new(l).unwrap();
        assert_eq!(parsed.decode(), b"distro-debian@sha256:ab!/usr/bin/l s!x");
    }

    #[test]
    fn bounded_keeps_length_and_uniqueness() {
        let a = bounded(format!("x%21/{}", "a".repeat(2000)));
        let b = bounded(format!("x%21/{}b", "a".repeat(2000)));
        assert_eq!(a.len(), MAX_LINEAGE_BYTES);
        assert_ne!(a, b);
        assert!(detection_bench_schema::forms::Lineage::new(a).is_ok());
        let c = bounded("%20".repeat(400));
        assert!(detection_bench_schema::forms::Lineage::new(c).is_ok());
    }

    #[test]
    fn decode_rejects_bad_escapes() {
        assert!(decode_segment("%G0").is_none());
        assert!(decode_segment("a b").is_none());
        assert!(decode_segment("%4").is_none());
    }
}
