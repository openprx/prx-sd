//! Compatibility: an LMDB environment written before P004 batch 5a (heed with
//! its default `serde-bincode` feature) must stay readable and writable.
//!
//! The fixture under `tests/fixtures/lmdb_pre_p004_5a/` was written by the
//! pre-batch code with `import_hashes`, `import_md5_hashes` and `set_version`.
// Test fixtures build signature databases directly; shipped code goes through prx_sd_core::open_signature_db.
#![allow(clippy::disallowed_methods)]

use std::path::Path;

use anyhow::Result;
use prx_sd_signatures::SignatureDatabase;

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
