//! Compatibility: an LMDB environment written before P004 batch 5a (heed with
//! its default `serde-bincode` feature) must stay readable and writable.
//!
//! The fixture under `tests/fixtures/lmdb_pre_p004_5a/` was written by the
//! pre-batch code with `import_hashes`, `import_md5_hashes` and `set_version`.
// Test fixtures build signature databases directly; shipped code goes through prx_sd_core::open_signature_db.
#![allow(clippy::disallowed_methods)]

use std::path::Path;

use anyhow::Result;
use prx_sd_signatures::{FileDigests, SignatureDatabase};

const FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/lmdb_pre_p004_5a");

fn sha(byte: u8) -> Vec<u8> {
    vec![byte; 32]
}

fn md5(byte: u8) -> Vec<u8> {
    vec![byte; 16]
}

fn copy_dir(from: &Path, to: &Path) -> Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        // The lock file is runtime state, not part of the data.
        if entry.file_name() == "lock.mdb" {
            continue;
        }
        std::fs::copy(entry.path(), to.join(entry.file_name()))?;
    }
    Ok(())
}

#[test]
fn opens_environment_written_before_batch_5a() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("db");
    copy_dir(Path::new(FIXTURE), &path)?;

    let db = SignatureDatabase::open(&path)?;

    assert_eq!(db.sha256_lookup_raw(&sha(0xAA))?, Some("Fixture.Sha.A".to_string()));
    assert_eq!(db.sha256_lookup_raw(&sha(0xBB))?, Some("Fixture.Sha.B".to_string()));
    assert_eq!(db.sha256_lookup_raw(&sha(0xCC))?, None);
    assert_eq!(db.md5_lookup_raw(&md5(0x11))?, Some("Fixture.Md5.One".to_string()));
    assert_eq!(db.get_version()?, 42);

    let stats = db.get_stats()?;
    assert_eq!(stats.hash_count, 2);
    assert_eq!(stats.md5_count, 1);
    assert_eq!(stats.version, 42);
    assert!(stats.last_update.is_some());

    // Still writable after the read path.
    db.import_hashes(&[(sha(0xCC), "Fixture.Sha.C".to_string())])?;
    assert_eq!(db.sha256_lookup_raw(&sha(0xCC))?, Some("Fixture.Sha.C".to_string()));
    Ok(())
}

/// P007 batch 3: a database written before the SHA-1 table existed opens
/// with its SHA-256 and MD5 entries, counts and version unchanged, gains an
/// empty SHA-1 table, and its entries are found by the three-digest lookup.
#[test]
fn existing_sha256_database_opens_unchanged() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("db");
    copy_dir(Path::new(FIXTURE), &path)?;

    let db = SignatureDatabase::open(&path)?;
    let before = db.get_stats()?;
    assert_eq!(
        (before.hash_count, before.md5_count, before.sha1_count, before.version),
        (2, 1, 0, 42)
    );
    assert_eq!(db.sha256_lookup_raw(&sha(0xAA))?, Some("Fixture.Sha.A".to_string()));
    assert_eq!(db.sha256_lookup_raw(&sha(0xBB))?, Some("Fixture.Sha.B".to_string()));
    assert_eq!(db.md5_lookup_raw(&md5(0x11))?, Some("Fixture.Md5.One".to_string()));

    // The old plain-digest entries are what the scanner's lookup finds.
    let digests = |sha256: u8, md5: u8| FileDigests {
        md5: [md5; 16],
        sha1: [0x00; 20],
        sha256: [sha256; 32],
    };
    assert_eq!(
        db.lookup_digests(&digests(0xAA, 0x00), 1)?,
        Some("Fixture.Sha.A".to_string())
    );
    assert_eq!(
        db.lookup_digests(&digests(0xCC, 0x11), 1)?,
        Some("Fixture.Md5.One".to_string())
    );
    assert_eq!(db.lookup_digests(&digests(0xCC, 0x22), 1)?, None);
    drop(db);

    // Opening again (the SHA-1 table now exists) changes nothing either.
    let db = SignatureDatabase::open(&path)?;
    let after = db.get_stats()?;
    assert_eq!(
        (
            after.hash_count,
            after.md5_count,
            after.sha1_count,
            after.version,
            after.last_update
        ),
        (2, 1, 0, 42, before.last_update)
    );
    Ok(())
}
