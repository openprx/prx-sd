//! `ClamAV` signature importer.
//!
//! Extracts hash-based signatures from `.cvd` container files and imports
//! them into the LMDB signature database. Supports:
//!
//! - `.hdb` — MD5 hash signatures
//! - `.hsb` — SHA-256/SHA-1 hash signatures
//!
//! Each entry goes into the table of its hash kind. For MD5 and SHA-1 a
//! numeric size field is stored with the digest, so the entry matches only a
//! file of that size. SHA-256 entries are stored by digest alone, as before:
//! the size adds nothing to a SHA-256 match, and the pre-execution hash check
//! of real-time protection looks up the plain SHA-256.
//!
//! NDB/LDB pattern signatures are counted but not imported (requires a
//! pattern-matching engine; see YARA-X integration task 1.1.2).

use std::io::{Cursor, Read};
use std::path::Path;

use crate::database::{HashImportCounts, SignatureDatabase};
use crate::formats::cvd::parse_cvd;
use crate::formats::hdb::{self, HashSignatureSet};
use crate::hash::{HashEntry, HashKind};
use anyhow::{Context, Result};
use flate2::read::GzDecoder;

/// Statistics returned after a `ClamAV` import operation.
#[derive(Debug, Clone)]
pub struct ClamavImportStats {
    /// CVD version number.
    pub cvd_version: u32,
    /// Total signatures declared in the CVD header.
    pub header_sig_count: u32,
    /// SHA-256 hash entries imported.
    pub sha256_imported: usize,
    /// MD5 hash entries imported.
    pub md5_imported: usize,
    /// SHA-1 hash entries imported.
    pub sha1_imported: usize,
    /// NDB pattern signatures found (not imported).
    pub ndb_count: usize,
    /// LDB logical signatures found (not imported).
    pub ldb_count: usize,
    /// Lines/entries skipped due to parse errors.
    pub parse_errors: usize,
}

/// Import hash signatures from a `ClamAV` `.cvd` file into the database.
///
/// Reads the CVD file, decompresses the tar.gz payload, scans for `.hdb`
/// and `.hsb` files, and batch-imports their entries into LMDB.
pub fn import_cvd(cvd_path: impl AsRef<Path>, db: &SignatureDatabase) -> Result<ClamavImportStats> {
    let cvd_path = cvd_path.as_ref();
    let raw = std::fs::read(cvd_path).with_context(|| format!("failed to read CVD file: {}", cvd_path.display()))?;

    import_cvd_bytes(&raw, db)
}

/// Import hash signatures from raw CVD bytes into the database.
pub fn import_cvd_bytes(data: &[u8], db: &SignatureDatabase) -> Result<ClamavImportStats> {
    const BATCH_SIZE: usize = 50_000;

    let cvd = parse_cvd(data).context("failed to parse CVD header")?;

    tracing::info!(
        version = cvd.header.version,
        sigs = cvd.header.num_signatures,
        "parsed CVD header"
    );

    let mut stats = ClamavImportStats {
        cvd_version: cvd.header.version,
        header_sig_count: cvd.header.num_signatures,
        sha256_imported: 0,
        md5_imported: 0,
        sha1_imported: 0,
        ndb_count: 0,
        ldb_count: 0,
        parse_errors: 0,
    };

    // Decompress tar.gz payload.
    let gz = GzDecoder::new(Cursor::new(&cvd.data));
    let mut archive = tar::Archive::new(gz);

    let entries = archive
        .entries()
        .context("failed to read tar entries from CVD payload")?;

    // Batch buffer to reduce LMDB write transactions.
    let mut batch: Vec<HashEntry> = Vec::new();

    for entry_result in entries {
        let mut entry = match entry_result {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!("skipping corrupt tar entry: {e}");
                stats.parse_errors += 1;
                continue;
            }
        };

        let path = match entry.path() {
            Ok(p) => p.to_path_buf(),
            Err(_) => continue,
        };

        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();

        match ext.as_str() {
            "hdb" | "hsb" => {
                let mut content = String::new();
                if let Err(e) = entry.read_to_string(&mut content) {
                    tracing::warn!(file = %path.display(), "failed to read entry: {e}");
                    stats.parse_errors += 1;
                    continue;
                }

                let parse_result = if ext == "hdb" {
                    hdb::parse_hdb(&content)
                } else {
                    hdb::parse_hsb(&content)
                };

                let sig_set = match parse_result {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(file = %path.display(), "failed to parse: {e}");
                        stats.parse_errors += 1;
                        continue;
                    }
                };

                let count = sig_set.entries.len();
                for entry in to_entries(sig_set, &mut stats) {
                    batch.push(entry);
                    if batch.len() >= BATCH_SIZE {
                        stats.add(db.import_entries(&batch)?);
                        batch.clear();
                    }
                }

                tracing::info!(
                    file = %path.display(),
                    count,
                    "processed hash file"
                );
            }
            "ndb" => {
                // Count NDB signatures but don't import (needs pattern engine).
                let mut content = String::new();
                if entry.read_to_string(&mut content).is_ok() {
                    stats.ndb_count += content
                        .lines()
                        .filter(|l| {
                            let l = l.trim();
                            !l.is_empty() && !l.starts_with('#')
                        })
                        .count();
                }
            }
            "ldb" => {
                // Count LDB signatures but don't import (needs pattern engine).
                let mut content = String::new();
                if entry.read_to_string(&mut content).is_ok() {
                    stats.ldb_count += content
                        .lines()
                        .filter(|l| {
                            let l = l.trim();
                            !l.is_empty() && !l.starts_with('#')
                        })
                        .count();
                }
            }
            _ => {
                // Skip other file types (.fp, .sfp, .info, etc.).
            }
        }
    }

    // Flush the remaining batch.
    if !batch.is_empty() {
        stats.add(db.import_entries(&batch)?);
    }

    tracing::info!(
        sha256 = stats.sha256_imported,
        sha1 = stats.sha1_imported,
        md5 = stats.md5_imported,
        ndb = stats.ndb_count,
        ldb = stats.ldb_count,
        "ClamAV import complete"
    );

    Ok(stats)
}

/// Import hash signatures from a standalone `.hdb` or `.hsb` file
/// (not wrapped in a CVD container).
pub fn import_hash_file(path: impl AsRef<Path>, db: &SignatureDatabase) -> Result<ClamavImportStats> {
    let path = path.as_ref();
    let content = std::fs::read_to_string(path).with_context(|| format!("failed to read: {}", path.display()))?;

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let sig_set = match ext.as_str() {
        "hdb" => hdb::parse_hdb(&content)?,
        // .hsb and anything else: SHA-1 or SHA-256 entries, by hash length
        _ => hdb::parse_hsb(&content)?,
    };

    let mut stats = ClamavImportStats {
        cvd_version: 0,
        header_sig_count: 0,
        sha256_imported: 0,
        md5_imported: 0,
        sha1_imported: 0,
        ndb_count: 0,
        ldb_count: 0,
        parse_errors: 0,
    };

    let entries = to_entries(sig_set, &mut stats);
    if !entries.is_empty() {
        stats.add(db.import_entries(&entries)?);
    }

    Ok(stats)
}

impl ClamavImportStats {
    /// Add the counts of one database import.
    const fn add(&mut self, counts: HashImportCounts) {
        self.sha256_imported += counts.sha256;
        self.sha1_imported += counts.sha1;
        self.md5_imported += counts.md5;
        self.parse_errors += counts.rejected;
    }
}

/// Turn parsed `.hdb`/`.hsb` entries into database entries, each keeping its
/// hash kind, and its size field unless it is SHA-256 (see the module
/// documentation). The parser's skipped lines and undecodable hashes count as
/// parse errors.
fn to_entries(sig_set: HashSignatureSet, stats: &mut ClamavImportStats) -> Vec<HashEntry> {
    stats.parse_errors += sig_set.skipped;
    let mut entries = Vec::with_capacity(sig_set.entries.len());
    for sig in sig_set.entries {
        let Some(digest) = hdb::decode_hex(&sig.hash_hex) else {
            stats.parse_errors += 1;
            continue;
        };
        entries.push(HashEntry {
            kind: sig.kind,
            digest,
            size: if sig.kind == HashKind::Sha256 {
                None
            } else {
                sig.file_size
            },
            name: sig.name,
        });
    }
    entries
}

#[cfg(test)]
// Test fixtures build signature databases directly; shipped code goes through prx_sd_core::open_signature_db.
#[allow(clippy::disallowed_methods)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::database::SignatureDatabase;

    fn make_test_db() -> (tempfile::TempDir, SignatureDatabase) {
        let dir = tempfile::tempdir().unwrap();
        let db = SignatureDatabase::open(dir.path()).unwrap();
        (dir, db)
    }

    #[test]
    fn test_import_cvd_bytes_empty_payload() {
        // Create a minimal CVD with an empty gzipped tar as payload.
        let header_str = "ClamAV-VDB:01 Jan 2025:100:0:90:abc123:builder:0";
        let mut header = vec![0u8; 512];
        header[..header_str.len()].copy_from_slice(header_str.as_bytes());

        // Create an empty tar.gz.
        let mut tar_buf = Vec::new();
        {
            let gz = flate2::write::GzEncoder::new(&mut tar_buf, flate2::Compression::fast());
            let mut tar_builder = tar::Builder::new(gz);
            tar_builder.finish().unwrap();
        }

        header.extend_from_slice(&tar_buf);

        let (_dir, db) = make_test_db();
        let stats = import_cvd_bytes(&header, &db).unwrap();
        assert_eq!(stats.cvd_version, 100);
        assert_eq!(stats.sha256_imported, 0);
        assert_eq!(stats.md5_imported, 0);
    }

    #[test]
    fn test_import_cvd_with_hdb() {
        let hdb_content = "\
aabbccddaabbccddaabbccddaabbccdd:1024:Win.Test.Malware-1
11223344112233441122334411223344:*:Win.Test.Malware-2
";
        // Build a tar.gz containing a .hdb file.
        let mut tar_buf = Vec::new();
        {
            let gz = flate2::write::GzEncoder::new(&mut tar_buf, flate2::Compression::fast());
            let mut tar_builder = tar::Builder::new(gz);

            let data = hdb_content.as_bytes();
            let mut header = tar::Header::new_gnu();
            header.set_path("main.hdb").unwrap();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar_builder.append(&header, data).unwrap();
            tar_builder.finish().unwrap();
        }

        // Build CVD.
        let header_str = "ClamAV-VDB:01 Jan 2025:200:2:90:md5hash:builder:0";
        let mut cvd_data = vec![0u8; 512];
        cvd_data[..header_str.len()].copy_from_slice(header_str.as_bytes());
        cvd_data.extend_from_slice(&tar_buf);

        let (_dir, db) = make_test_db();
        let stats = import_cvd_bytes(&cvd_data, &db).unwrap();
        assert_eq!(stats.md5_imported, 2);
        assert_eq!(stats.sha256_imported, 0);

        // Verify entries are in the database.
        let db_stats = db.get_stats().unwrap();
        assert_eq!(db_stats.md5_count, 2);
    }

    #[test]
    fn hash_file_imports_hsb_sha1_and_keeps_hdb_size() {
        let (dir, db) = make_test_db();
        let sample = b"synthetic clamav sample";
        let size = sample.len();

        let hsb = dir.path().join("custom.hsb");
        let sha1 = crate::hash::sha1_hex(sample);
        let sha256 = crate::hash::sha256_hex(sample);
        std::fs::write(&hsb, format!("{sha1}:{size}:Test.Sha1\n{sha256}:{size}:Test.Sha256\n")).unwrap();
        let stats = import_hash_file(&hsb, &db).unwrap();
        assert_eq!(
            (stats.sha1_imported, stats.sha256_imported, stats.md5_imported),
            (1, 1, 0)
        );

        let hdb = dir.path().join("custom.hdb");
        let md5 = crate::hash::md5_hex(sample);
        std::fs::write(&hdb, format!("{md5}:{size}:Test.Md5\n")).unwrap();
        let stats = import_hash_file(&hdb, &db).unwrap();
        assert_eq!(stats.md5_imported, 1);
        assert_eq!(stats.parse_errors, 0);

        // The sized MD5 and SHA-1 entries are not any-size entries; the
        // SHA-256 entry is stored by digest alone.
        assert!(db.md5_lookup_raw(&crate::hash::md5_hash(sample)).unwrap().is_none());
        assert!(db.sha1_lookup_raw(&crate::hash::sha1_hash(sample)).unwrap().is_none());
        assert_eq!(
            db.sha256_lookup_raw(&crate::hash::sha256_hash(sample))
                .unwrap()
                .as_deref(),
            Some("Test.Sha256")
        );
        let stats = db.get_stats().unwrap();
        assert_eq!((stats.sha1_count, stats.hash_count, stats.md5_count), (1, 1, 1));
    }

    #[test]
    fn test_import_cvd_with_hsb() {
        let hash = "a".repeat(64);
        let hsb_content = format!("{hash}:2048:Win.Test.SHA256-1\n");

        let mut tar_buf = Vec::new();
        {
            let gz = flate2::write::GzEncoder::new(&mut tar_buf, flate2::Compression::fast());
            let mut tar_builder = tar::Builder::new(gz);

            let data = hsb_content.as_bytes();
            let mut header = tar::Header::new_gnu();
            header.set_path("main.hsb").unwrap();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar_builder.append(&header, data).unwrap();
            tar_builder.finish().unwrap();
        }

        let header_str = "ClamAV-VDB:01 Jan 2025:300:1:90:md5hash:builder:0";
        let mut cvd_data = vec![0u8; 512];
        cvd_data[..header_str.len()].copy_from_slice(header_str.as_bytes());
        cvd_data.extend_from_slice(&tar_buf);

        let (_dir, db) = make_test_db();
        let stats = import_cvd_bytes(&cvd_data, &db).unwrap();
        assert_eq!(stats.sha256_imported, 1);
        assert_eq!(stats.md5_imported, 0);

        let db_stats = db.get_stats().unwrap();
        assert_eq!(db_stats.hash_count, 1);
    }
}
