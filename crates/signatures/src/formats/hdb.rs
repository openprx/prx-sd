//! Parser for `ClamAV` `.hdb` (MD5 hash) and `.hsb` (SHA-1/SHA-256 hash) signature files.
//!
//! HDB format (one per line):
//! ```text
//! MD5Hash:FileSize:MalwareName
//! ```
//!
//! HSB format (one per line, SHA-1 and SHA-256 lines may be mixed):
//! ```text
//! SHA1orSHA256Hash:FileSize:MalwareName
//! ```
//!
//! `FileSize` may be `*` (match any size) or a decimal byte count. Each entry
//! is routed by its hex length (32 MD5, 40 SHA-1, 64 SHA-256); a length the
//! file type does not allow is skipped and counted.

use anyhow::Result;

pub use crate::hash::HashKind;

/// A parsed hash-based signature entry.
#[derive(Debug, Clone)]
pub struct HashSignature {
    /// The hex-encoded hash string, lowercase (MD5 = 32 chars, SHA-1 = 40,
    /// SHA-256 = 64).
    pub hash_hex: String,
    /// The hash kind, from the length of `hash_hex`.
    pub kind: HashKind,
    /// File size constraint (`None` means any size).
    pub file_size: Option<u64>,
    /// Malware family/variant name.
    pub name: String,
}

/// Result of parsing an HDB or HSB file.
#[derive(Debug)]
pub struct HashSignatureSet {
    /// The parsed entries.
    pub entries: Vec<HashSignature>,
    /// Number of lines that were skipped due to parse errors.
    pub skipped: usize,
}

/// Parse the content of an `.hdb` file (MD5 hash signatures).
pub fn parse_hdb(content: &str) -> Result<HashSignatureSet> {
    Ok(parse_hash_file(content, &[HashKind::Md5]))
}

/// Parse the content of an `.hsb` file (SHA-1 or SHA-256 hash signatures).
pub fn parse_hsb(content: &str) -> Result<HashSignatureSet> {
    Ok(parse_hash_file(content, &[HashKind::Sha1, HashKind::Sha256]))
}

/// Generic parser for hash-based signature files: every entry is routed by
/// its own hex length, and a kind not in `allowed` is skipped.
fn parse_hash_file(content: &str, allowed: &[HashKind]) -> HashSignatureSet {
    let mut entries = Vec::new();
    let mut skipped = 0usize;

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let mut parts = line.splitn(3, ':').map(str::trim);
        let (Some(hash_hex), Some(size_str), Some(name)) = (parts.next(), parts.next(), parts.next()) else {
            skipped += 1;
            continue;
        };

        // Validate hex characters and route by length.
        if !hash_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            skipped += 1;
            continue;
        }
        let Some(kind) = HashKind::from_hex_len(hash_hex.len()).filter(|k| allowed.contains(k)) else {
            skipped += 1;
            continue;
        };

        let file_size = if size_str == "*" {
            None
        } else if let Ok(n) = size_str.parse::<u64>() {
            Some(n)
        } else {
            skipped += 1;
            continue;
        };

        entries.push(HashSignature {
            hash_hex: hash_hex.to_ascii_lowercase(),
            kind,
            file_size,
            name: name.to_string(),
        });
    }

    HashSignatureSet { entries, skipped }
}

/// Decode a hex string into raw bytes.
pub fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        let pair = hex.get(i..i + 2)?;
        let byte = u8::from_str_radix(pair, 16).ok()?;
        bytes.push(byte);
    }
    Some(bytes)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_hdb() {
        let content = "\
# ClamAV HDB file
abc123def456abc123def456abc123de:1024:Win.Trojan.Test-1
aabbccddaabbccddaabbccddaabbccdd:*:Win.Malware.Generic
";
        let result = parse_hdb(content).unwrap();
        assert!(result.entries.iter().all(|e| e.kind == HashKind::Md5));
        assert_eq!(result.entries.len(), 2);
        assert_eq!(result.entries[0].name, "Win.Trojan.Test-1");
        assert_eq!(result.entries[0].file_size, Some(1024));
        assert_eq!(result.entries[1].file_size, None);
        assert_eq!(result.skipped, 0);
    }

    #[test]
    fn test_parse_hsb_sha256() {
        let hash = "a".repeat(64);
        let content = format!("{hash}:2048:Win.Ransom.Test-1\n");
        let result = parse_hsb(&content).unwrap();
        assert_eq!(result.entries.len(), 1);
        assert_eq!(result.entries[0].kind, HashKind::Sha256);
        assert_eq!(result.entries[0].name, "Win.Ransom.Test-1");
        assert_eq!(result.entries[0].file_size, Some(2048));
    }

    #[test]
    fn test_skip_malformed_lines() {
        let content = "\
badline
abc123def456abc123def456abc123de:1024:Ok.Sig
too:few
:empty:hash
";
        let result = parse_hdb(content).unwrap();
        assert_eq!(result.entries.len(), 1);
        assert!(result.skipped >= 2);
    }

    #[test]
    fn hsb_routes_each_entry_by_length() {
        let sha1 = "b".repeat(40);
        let sha256 = "c".repeat(64);
        let md5 = "d".repeat(32);
        let content = format!("{sha1}:68:Sha1.Sig\n{sha256}:*:Sha256.Sig\n{md5}:68:Md5.In.Hsb\n");
        let result = parse_hsb(&content).unwrap();
        let kinds: Vec<HashKind> = result.entries.iter().map(|e| e.kind).collect();
        assert_eq!(kinds, [HashKind::Sha1, HashKind::Sha256]);
        assert_eq!(result.entries[0].file_size, Some(68));
        // An MD5 line in an `.hsb` file is not an HSB entry.
        assert_eq!(result.skipped, 1);
    }

    #[test]
    fn hdb_skips_entries_that_are_not_md5() {
        let sha1 = "b".repeat(40);
        let content = format!("{sha1}:68:Sha1.In.Hdb\nabc123def456abc123def456abc123de:68:Ok.Sig\n");
        let result = parse_hdb(&content).unwrap();
        assert_eq!(result.entries.len(), 1);
        assert_eq!(result.entries[0].name, "Ok.Sig");
        assert_eq!(result.skipped, 1);
    }

    #[test]
    fn test_decode_hex() {
        assert_eq!(decode_hex("4d5a"), Some(vec![0x4d, 0x5a]));
        assert_eq!(decode_hex(""), Some(vec![]));
        assert!(decode_hex("4d5").is_none());
        assert!(decode_hex("zzzz").is_none());
    }
}
