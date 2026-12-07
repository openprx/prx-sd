//! Built-in YARA rules compiled into the binary (P008 batch 2 design 5.1).
//!
//! The rule files of `signatures-db/yara` listed here are part of every
//! build. [`crate::yara::YaraEngine::load`] compiles them from memory as
//! their own rule set (set 1, source `builtin`); nothing is written to disk,
//! so an upgrade of the binary is the refresh of these rules.

use sha2::{Digest, Sha256};

use crate::yara::SOURCE_BUILTIN;

/// One built-in rule file.
#[derive(Debug, Clone, Copy)]
pub struct EmbeddedRuleFile {
    /// Path relative to `signatures-db/yara`, `/`-separated. Also the
    /// path at which first-run setup used to write the file into the data
    /// directory's `yara/` (a legacy copy, design 5.2).
    pub rel_path: &'static str,
    /// Source reported for its rules.
    pub source: &'static str,
    /// Path, relative to `yara/`, of the copy of this file in the signatures
    /// repository that this file supersedes (design 5.3).
    pub supersedes: &'static str,
    /// The rule source.
    pub content: &'static str,
}

/// Every built-in rule file, in load order. The supersede column is the
/// table of design 5.3: one row per embedded file, and no other file is
/// superseded.
pub const EMBEDDED_RULE_FILES: &[EmbeddedRuleFile] = &[
    EmbeddedRuleFile {
        rel_path: "test/eicar.yar",
        source: SOURCE_BUILTIN,
        supersedes: "builtin/eicar.yar",
        content: include_str!("../../../signatures-db/yara/test/eicar.yar"),
    },
    EmbeddedRuleFile {
        rel_path: "malware/ransomware.yar",
        source: SOURCE_BUILTIN,
        supersedes: "builtin/windows/ransomware.yar",
        content: include_str!("../../../signatures-db/yara/malware/ransomware.yar"),
    },
    EmbeddedRuleFile {
        rel_path: "malware/linux_malware.yar",
        source: SOURCE_BUILTIN,
        supersedes: "builtin/linux/linux_malware.yar",
        content: include_str!("../../../signatures-db/yara/malware/linux_malware.yar"),
    },
    EmbeddedRuleFile {
        rel_path: "malware/cross_platform.yar",
        source: SOURCE_BUILTIN,
        supersedes: "builtin/cross-platform/cross_platform.yar",
        content: include_str!("../../../signatures-db/yara/malware/cross_platform.yar"),
    },
    EmbeddedRuleFile {
        rel_path: "packer/common_packers.yar",
        source: SOURCE_BUILTIN,
        supersedes: "builtin/common_packers.yar",
        content: include_str!("../../../signatures-db/yara/packer/common_packers.yar"),
    },
];

/// SHA-256 over every embedded file of `files`: for each, the length and
/// bytes of its relative path, then of its content (summary fingerprint,
/// design 6.3).
pub fn embedded_sources_digest(files: &[EmbeddedRuleFile]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for file in files {
        for part in [file.rel_path.as_bytes(), file.content.as_bytes()] {
            hasher.update((part.len() as u64).to_le_bytes());
            hasher.update(part);
        }
    }
    hasher.finalize().into()
}

/// The built-in SHA-256 blocklist compiled into the binary.
///
/// Moved here from the CLI (P008 batch 2 design 16.4): `<hex_hash>
/// <malware_name>` per line, `#` for comments. First-run setup imports it into an empty signature
/// database, and [`crate::HashSignatures::built_in`] looks it up in memory
/// when no database is opened.
pub const EMBEDDED_HASHES: &str = include_str!("../../../signatures-db/hashes/sha256_blocklist.txt");

/// The entries of [`EMBEDDED_HASHES`]: `(hash bytes, name)`, in file order.
///
/// Parsed as the first-run import parsed them before the move (design 16.8
/// f3-7: the same count): every `<hex> <name>` line whose hex decodes. A
/// line that is empty, a comment, without a name or with invalid hex is
/// skipped. The list also carries one 32-digit (MD5) EICAR line, which the
/// import has always put into the SHA-256 table, where a SHA-256 lookup
/// never matches it.
pub fn embedded_sha256_entries() -> Vec<(Vec<u8>, String)> {
    EMBEDDED_HASHES
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| {
            let (hex, name) = line.split_once(char::is_whitespace)?;
            let name = name.trim();
            let bytes = decode_hex(hex.trim())?;
            (!bytes.is_empty() && !name.is_empty()).then(|| (bytes, name.to_string()))
        })
        .collect()
}

/// The bytes of the hexadecimal string `s`; `None` for an odd length or a
/// character that is not a hex digit.
fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| s.get(i..i + 2).and_then(|pair| u8::from_str_radix(pair, 16).ok()))
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn decode_hex_rejects_odd_and_non_hex() {
        assert_eq!(decode_hex("4d5a"), Some(vec![0x4d, 0x5a]));
        assert_eq!(decode_hex("4d5"), None);
        assert_eq!(decode_hex("zz"), None);
    }

    #[test]
    fn embedded_rules_are_non_empty() {
        assert_eq!(EMBEDDED_RULE_FILES.len(), 5);
        for file in EMBEDDED_RULE_FILES {
            assert!(!file.content.trim().is_empty(), "{}", file.rel_path);
            assert_eq!(file.source, SOURCE_BUILTIN);
        }
    }

    #[test]
    fn supersede_table_covers_every_embedded_file() {
        // The design 5.3 table, row by row: every embedded file has exactly
        // one row, and no repository path is named twice.
        let table = [
            ("builtin/eicar.yar", "test/eicar.yar"),
            ("builtin/windows/ransomware.yar", "malware/ransomware.yar"),
            ("builtin/linux/linux_malware.yar", "malware/linux_malware.yar"),
            (
                "builtin/cross-platform/cross_platform.yar",
                "malware/cross_platform.yar",
            ),
            ("builtin/common_packers.yar", "packer/common_packers.yar"),
        ];
        assert_eq!(EMBEDDED_RULE_FILES.len(), table.len());
        for file in EMBEDDED_RULE_FILES {
            let rows: Vec<_> = table.iter().filter(|(_, e)| *e == file.rel_path).collect();
            assert_eq!(rows.len(), 1, "{}", file.rel_path);
            assert_eq!(rows[0].0, file.supersedes, "{}", file.rel_path);
            assert_eq!(
                EMBEDDED_RULE_FILES
                    .iter()
                    .filter(|f| f.supersedes == file.supersedes)
                    .count(),
                1,
                "{}",
                file.supersedes
            );
        }
    }

    #[test]
    fn embedded_sources_digest_changes_with_content_and_path() {
        let base = embedded_sources_digest(EMBEDDED_RULE_FILES);
        assert_eq!(base, embedded_sources_digest(EMBEDDED_RULE_FILES));
        let mut files = EMBEDDED_RULE_FILES.to_vec();
        files[0].content = "rule X { condition: false }";
        assert_ne!(base, embedded_sources_digest(&files));
        let mut files = EMBEDDED_RULE_FILES.to_vec();
        files[0].rel_path = "test/other.yar";
        assert_ne!(base, embedded_sources_digest(&files));
        assert_ne!(base, embedded_sources_digest(&[]));
    }
}
