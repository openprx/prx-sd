//! Embedded hash signatures that ship with the binary.
//!
//! The built-in YARA rules are compiled from the binary by the engine
//! (`prx_sd_signatures::embedded`, P008 batch 2 design 5.1); no rule file is
//! written to the data directory. This module keeps the embedded SHA-256
//! blocklist, imported into an empty signature database on first run.

use anyhow::{Context, Result};

/// Embedded SHA-256 hash blocklist (compiled into binary).
/// Format: `hex_hash` `malware_name` per line.
pub const EMBEDDED_HASHES: &str = include_str!("../../../signatures-db/hashes/sha256_blocklist.txt");

/// Import embedded hashes into the signature database at `signatures_dir`.
/// Skips if the database already has entries (avoids re-importing on every run).
pub fn import_embedded_hashes(signatures_dir: &std::path::Path) -> Result<usize> {
    let db = prx_sd_signatures::SignatureDatabase::open(signatures_dir)
        .context("failed to open signature database for embedded hash import")?;

    // Skip if database already has hashes (user already ran import or update).
    let stats = db.get_stats().context("failed to read database stats")?;
    if stats.hash_count > 0 {
        return Ok(0);
    }

    let mut entries: Vec<(Vec<u8>, String)> = Vec::new();
    for line in EMBEDDED_HASHES.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((hex_str, name_str)) = line.split_once(' ') else {
            continue;
        };
        let hex = hex_str.trim();
        let name = name_str.trim().to_string();
        if let Ok(bytes) = decode_hex(hex) {
            entries.push((bytes, name));
        }
    }

    if entries.is_empty() {
        return Ok(0);
    }

    let count = db.import_hashes(&entries).context("failed to import embedded hashes")?;
    Ok(count)
}

fn decode_hex(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        anyhow::bail!("odd length");
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            let pair = s.get(i..i + 2).ok_or_else(|| anyhow::anyhow!("index out of bounds"))?;
            u8::from_str_radix(pair, 16).map_err(|e| anyhow::anyhow!("{e}"))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn embedded_hashes_import_once() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let imported = import_embedded_hashes(tmp.path()).expect("import");
        assert!(imported > 0);
        assert_eq!(import_embedded_hashes(tmp.path()).expect("import again"), 0);
    }

    #[test]
    fn decode_hex_rejects_odd_and_non_hex() {
        assert_eq!(decode_hex("4d5a").expect("hex"), vec![0x4d, 0x5a]);
        assert!(decode_hex("4d5").is_err());
        assert!(decode_hex("zz").is_err());
    }
}
