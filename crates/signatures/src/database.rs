//! LMDB-backed signature database for fast hash lookups.
//!
//! Stores SHA-256, SHA-1 and MD5 hashes mapped to malware family/signature
//! names, one table per hash kind. Uses the `heed` crate (a safe LMDB wrapper)
//! for memory-mapped, zero-copy reads.
//!
//! The key of an entry is the raw digest. An entry that requires an exact file
//! size (the size field of a `ClamAV` MD5 or SHA-1 line) has the size
//! appended to the digest as 8 little-endian bytes, so the plain-digest keys
//! of databases written before the SHA-1 table keep their meaning unchanged.

use std::path::Path;

use anyhow::{Context, Result};
use heed::types::{Bytes, Str};
use heed::{Database, Env, EnvOpenOptions};
use serde::{Deserialize, Serialize};
use tracing::instrument;

use crate::hash::{FileDigests, HashEntry, HashKind};

/// Statistics about the signature database.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbStats {
    /// Number of SHA-256 hash entries.
    pub hash_count: u64,
    /// Number of MD5 hash entries.
    pub md5_count: u64,
    /// Number of SHA-1 hash entries.
    #[serde(default)]
    pub sha1_count: u64,
    /// Database version number.
    pub version: u64,
    /// Timestamp of the last update (Unix epoch seconds), if set.
    pub last_update: Option<i64>,
}

/// Entries written per hash kind by [`SignatureDatabase::import_entries`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HashImportCounts {
    /// SHA-256 entries written.
    pub sha256: usize,
    /// SHA-1 entries written.
    pub sha1: usize,
    /// MD5 entries written.
    pub md5: usize,
    /// Entries whose digest length does not match their kind; not written.
    pub rejected: usize,
}

impl HashImportCounts {
    /// Total entries written.
    #[must_use]
    pub const fn total(self) -> usize {
        self.sha256 + self.sha1 + self.md5
    }
}

/// The LMDB key of a hash entry: the digest, followed by the required file
/// size as 8 little-endian bytes when the entry has one.
fn entry_key(digest: &[u8], size: Option<u64>) -> Vec<u8> {
    let mut key = Vec::with_capacity(digest.len() + 8);
    key.extend_from_slice(digest);
    if let Some(size) = size {
        key.extend_from_slice(&size.to_le_bytes());
    }
    key
}

/// An LMDB-backed signature database storing hash-to-name mappings.
pub struct SignatureDatabase {
    env: Env,
    /// SHA-256 hash bytes → signature name.
    sha256_db: Database<Bytes, Str>,
    /// MD5 hash bytes → signature name.
    md5_db: Database<Bytes, Str>,
    /// SHA-1 hash bytes → signature name.
    sha1_db: Database<Bytes, Str>,
    /// Metadata key-value store (version, timestamps, etc.).
    meta_db: Database<Str, Bytes>,
}

const META_KEY_VERSION: &str = "version";
const META_KEY_LAST_UPDATE: &str = "last_update";

impl SignatureDatabase {
    /// Open (or create) the signature database at the given directory path.
    ///
    /// Configures LMDB with a 1 GB map size and up to 10 named databases.
    #[instrument(skip_all, fields(path = %path.display()))]
    pub fn open(path: &Path) -> Result<Self> {
        std::fs::create_dir_all(path)
            .with_context(|| format!("failed to create database directory: {}", path.display()))?;

        // SAFETY: The LMDB environment is opened on a directory we just ensured
        // exists. The `open` call is unsafe because LMDB requires that no other
        // process opens the same data file with an incompatible configuration,
        // and that the map size does not exceed available address space. We
        // control both: this is the only opener and 1 GB is well within limits.
        let env = unsafe {
            EnvOpenOptions::new()
                .map_size(1024 * 1024 * 1024) // 1 GB
                .max_dbs(10)
                .open(path)
                .with_context(|| format!("failed to open LMDB env at {}", path.display()))?
        };

        let mut wtxn = env.write_txn()?;
        let sha256_db = env
            .create_database::<Bytes, Str>(&mut wtxn, Some("sha256"))
            .context("failed to create sha256 database")?;
        let md5_db = env
            .create_database::<Bytes, Str>(&mut wtxn, Some("md5"))
            .context("failed to create md5 database")?;
        let sha1_db = env
            .create_database::<Bytes, Str>(&mut wtxn, Some("sha1"))
            .context("failed to create sha1 database")?;
        let meta_db = env
            .create_database::<Str, Bytes>(&mut wtxn, Some("meta"))
            .context("failed to create meta database")?;
        wtxn.commit()?;

        tracing::info!("signature database opened at {}", path.display());

        Ok(Self {
            env,
            sha256_db,
            md5_db,
            sha1_db,
            meta_db,
        })
    }

    /// Look up the hashes of `data` in the database.
    ///
    /// Computes the MD5, SHA-1 and SHA-256 of the provided data in one pass
    /// and checks them as [`Self::lookup_digests`] does, with the length of
    /// `data` as the file size. Returns the signature name if found, or an
    /// error if the database cannot be read (preventing silent signature
    /// bypass).
    #[instrument(skip_all)]
    pub fn hash_lookup(&self, data: &[u8]) -> Result<Option<String>> {
        let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
        self.lookup_digests(&crate::hash::file_digests(data), size)
    }

    /// Look up the three digests of a file of `size` bytes, SHA-256 first,
    /// then SHA-1, then MD5, in one read transaction. In each table an entry
    /// for any size is checked before an entry for exactly `size` bytes.
    ///
    /// Returns the signature name of the first match, or an error if the
    /// database cannot be read (preventing silent signature bypass).
    #[instrument(skip_all, fields(size))]
    pub fn lookup_digests(&self, digests: &FileDigests, size: u64) -> Result<Option<String>> {
        let rtxn = self
            .env
            .read_txn()
            .context("failed to create LMDB read transaction for hash lookup")?;
        let tables: [(HashKind, &Database<Bytes, Str>, &[u8]); 3] = [
            (HashKind::Sha256, &self.sha256_db, &digests.sha256),
            (HashKind::Sha1, &self.sha1_db, &digests.sha1),
            (HashKind::Md5, &self.md5_db, &digests.md5),
        ];
        for (kind, table, digest) in tables {
            for size_field in [None, Some(size)] {
                let found = table
                    .get(&rtxn, &entry_key(digest, size_field))
                    .with_context(|| format!("failed to look up {kind:?} hash in LMDB"))?;
                if let Some(name) = found {
                    tracing::debug!(?kind, sized = size_field.is_some(), "hash signature matched");
                    return Ok(Some(name.to_owned()));
                }
            }
        }
        Ok(None)
    }

    /// Look up a raw SHA-256 hash (already computed) in the database.
    pub fn sha256_lookup_raw(&self, hash: &[u8]) -> Result<Option<String>> {
        let rtxn = self
            .env
            .read_txn()
            .context("failed to create LMDB read transaction for SHA-256 lookup")?;
        let result = self
            .sha256_db
            .get(&rtxn, hash)
            .context("failed to look up SHA-256 hash in LMDB")?
            .map(std::borrow::ToOwned::to_owned);
        Ok(result)
    }

    /// Look up an MD5 hash of `data` in the database.
    ///
    /// Computes the MD5 of the provided data and checks the database.
    /// Returns the signature name if found, or an error if the database
    /// cannot be read.
    #[instrument(skip_all)]
    pub fn md5_lookup(&self, data: &[u8]) -> Result<Option<String>> {
        let hash = crate::hash::md5_hash(data);
        self.md5_lookup_raw(&hash)
    }

    /// Look up a raw MD5 hash (already computed) in the database.
    pub fn md5_lookup_raw(&self, hash: &[u8]) -> Result<Option<String>> {
        let rtxn = self
            .env
            .read_txn()
            .context("failed to create LMDB read transaction for MD5 lookup")?;
        let result = self
            .md5_db
            .get(&rtxn, hash)
            .context("failed to look up MD5 hash in LMDB")?
            .map(std::borrow::ToOwned::to_owned);
        Ok(result)
    }

    /// Look up a raw SHA-1 hash (already computed) in the database.
    pub fn sha1_lookup_raw(&self, hash: &[u8]) -> Result<Option<String>> {
        let rtxn = self
            .env
            .read_txn()
            .context("failed to create LMDB read transaction for SHA-1 lookup")?;
        let result = self
            .sha1_db
            .get(&rtxn, hash)
            .context("failed to look up SHA-1 hash in LMDB")?
            .map(std::borrow::ToOwned::to_owned);
        Ok(result)
    }

    /// Import routed hash entries, each into the table of its kind, in one
    /// write transaction. An entry with a size is stored under the digest
    /// followed by the size (see the module documentation). An entry whose
    /// digest length does not match its kind is not written and is counted
    /// as rejected. Existing entries with the same key are overwritten.
    #[instrument(skip_all, fields(count = entries.len()))]
    pub fn import_entries(&self, entries: &[HashEntry]) -> Result<HashImportCounts> {
        let mut wtxn = self.env.write_txn()?;
        let mut counts = HashImportCounts::default();

        for entry in entries {
            if entry.digest.len() != entry.kind.digest_len() {
                counts.rejected += 1;
                continue;
            }
            let (table, count) = match entry.kind {
                HashKind::Sha256 => (&self.sha256_db, &mut counts.sha256),
                HashKind::Sha1 => (&self.sha1_db, &mut counts.sha1),
                HashKind::Md5 => (&self.md5_db, &mut counts.md5),
            };
            table.put(&mut wtxn, &entry_key(&entry.digest, entry.size), &entry.name)?;
            *count += 1;
        }

        let now = chrono::Utc::now().timestamp();
        self.meta_db.put(&mut wtxn, META_KEY_LAST_UPDATE, &now.to_le_bytes())?;

        wtxn.commit()?;
        tracing::info!(
            sha256 = counts.sha256,
            sha1 = counts.sha1,
            md5 = counts.md5,
            rejected = counts.rejected,
            "imported hash entries"
        );
        Ok(counts)
    }

    /// Import SHA-256 hash entries into the database.
    ///
    /// Each entry is a `(hash_bytes, signature_name)` pair. Existing entries
    /// with the same hash are overwritten. Returns the number of entries imported.
    #[instrument(skip_all, fields(count = entries.len()))]
    pub fn import_hashes(&self, entries: &[(Vec<u8>, String)]) -> Result<usize> {
        let mut wtxn = self.env.write_txn()?;
        let mut imported = 0usize;

        for (hash, name) in entries {
            self.sha256_db.put(&mut wtxn, hash, name)?;
            imported += 1;
        }

        // Update last_update timestamp.
        let now = chrono::Utc::now().timestamp();
        self.meta_db.put(&mut wtxn, META_KEY_LAST_UPDATE, &now.to_le_bytes())?;

        wtxn.commit()?;
        tracing::info!(imported, "imported SHA-256 hash entries");
        Ok(imported)
    }

    /// Remove SHA-256 hash entries from the database.
    ///
    /// Returns the number of entries actually removed (i.e., that existed).
    #[instrument(skip_all, fields(count = hashes.len()))]
    pub fn remove_hashes(&self, hashes: &[Vec<u8>]) -> Result<usize> {
        let mut wtxn = self.env.write_txn()?;
        let mut removed = 0usize;

        for hash in hashes {
            if self.sha256_db.delete(&mut wtxn, hash)? {
                removed += 1;
            }
        }

        wtxn.commit()?;
        tracing::info!(removed, "removed SHA-256 hash entries");
        Ok(removed)
    }

    /// Get the database version number.
    #[instrument(skip_all)]
    pub fn get_version(&self) -> Result<u64> {
        let rtxn = self.env.read_txn()?;
        let version = self.meta_db.get(&rtxn, META_KEY_VERSION)?.map_or(0, |bytes| {
            let arr: [u8; 8] = bytes.try_into().unwrap_or([0u8; 8]);
            u64::from_le_bytes(arr)
        });
        Ok(version)
    }

    /// Set the database version number.
    #[instrument(skip_all, fields(version))]
    pub fn set_version(&self, version: u64) -> Result<()> {
        let mut wtxn = self.env.write_txn()?;
        self.meta_db.put(&mut wtxn, META_KEY_VERSION, &version.to_le_bytes())?;
        wtxn.commit()?;
        Ok(())
    }

    /// Gather statistics about the database.
    #[instrument(skip_all)]
    pub fn get_stats(&self) -> Result<DbStats> {
        let rtxn = self.env.read_txn()?;

        let hash_count = self.sha256_db.len(&rtxn)?;
        let md5_count = self.md5_db.len(&rtxn)?;
        let sha1_count = self.sha1_db.len(&rtxn)?;

        let version = self.meta_db.get(&rtxn, META_KEY_VERSION)?.map_or(0, |bytes| {
            let arr: [u8; 8] = bytes.try_into().unwrap_or([0u8; 8]);
            u64::from_le_bytes(arr)
        });

        let last_update = self.meta_db.get(&rtxn, META_KEY_LAST_UPDATE)?.map(|bytes| {
            let arr: [u8; 8] = bytes.try_into().unwrap_or([0u8; 8]);
            i64::from_le_bytes(arr)
        });

        Ok(DbStats {
            hash_count,
            md5_count,
            sha1_count,
            version,
            last_update,
        })
    }

    /// Import MD5 hash entries into the database.
    ///
    /// Each entry is a `(hash_bytes, signature_name)` pair.
    /// Returns the number of entries imported.
    #[instrument(skip_all, fields(count = entries.len()))]
    pub fn import_md5_hashes(&self, entries: &[(Vec<u8>, String)]) -> Result<usize> {
        let mut wtxn = self.env.write_txn()?;
        let mut imported = 0usize;

        for (hash, name) in entries {
            self.md5_db.put(&mut wtxn, hash, name)?;
            imported += 1;
        }

        let now = chrono::Utc::now().timestamp();
        self.meta_db.put(&mut wtxn, META_KEY_LAST_UPDATE, &now.to_le_bytes())?;

        wtxn.commit()?;
        tracing::info!(imported, "imported MD5 hash entries");
        Ok(imported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_temp_db() -> (tempfile::TempDir, SignatureDatabase) {
        let dir = tempfile::tempdir().unwrap();
        let db = SignatureDatabase::open(dir.path()).unwrap();
        (dir, db)
    }

    #[test]
    fn test_open_and_stats() {
        let (_dir, db) = open_temp_db();
        let stats = db.get_stats().unwrap();
        assert_eq!(stats.hash_count, 0);
        assert_eq!(stats.md5_count, 0);
        assert_eq!(stats.sha1_count, 0);
        assert_eq!(stats.version, 0);
        assert!(stats.last_update.is_none());
    }

    #[test]
    fn test_version_roundtrip() {
        let (_dir, db) = open_temp_db();
        assert_eq!(db.get_version().unwrap(), 0);
        db.set_version(42).unwrap();
        assert_eq!(db.get_version().unwrap(), 42);
    }

    #[test]
    fn test_import_and_lookup() {
        let (_dir, db) = open_temp_db();

        let hash = crate::hash::sha256_hash(b"malware_sample");
        let entries = vec![(hash.clone(), "Win.Trojan.Test-1".to_string())];

        let count = db.import_hashes(&entries).unwrap();
        assert_eq!(count, 1);

        // Lookup by data should find it.
        let result = db.hash_lookup(b"malware_sample").unwrap();
        assert_eq!(result, Some("Win.Trojan.Test-1".to_string()));

        // Lookup by raw hash should also work.
        let result = db.sha256_lookup_raw(&hash).unwrap();
        assert_eq!(result, Some("Win.Trojan.Test-1".to_string()));

        // Unknown data should return None.
        assert!(db.hash_lookup(b"benign_file").unwrap().is_none());
    }

    #[test]
    fn test_remove_hashes() {
        let (_dir, db) = open_temp_db();

        let hash = crate::hash::sha256_hash(b"removable");
        db.import_hashes(&[(hash.clone(), "Test.Sig".to_string())]).unwrap();
        assert!(db.sha256_lookup_raw(&hash).unwrap().is_some());

        let removed = db.remove_hashes(std::slice::from_ref(&hash)).unwrap();
        assert_eq!(removed, 1);
        assert!(db.sha256_lookup_raw(&hash).unwrap().is_none());

        // Removing again should return 0.
        let removed = db.remove_hashes(&[hash]).unwrap();
        assert_eq!(removed, 0);
    }

    #[test]
    fn test_md5_import_and_lookup() {
        let (_dir, db) = open_temp_db();

        let hash = crate::hash::md5_hash(b"md5_sample");
        db.import_md5_hashes(&[(hash, "MD5.Test-1".to_string())]).unwrap();

        let result = db.md5_lookup(b"md5_sample").unwrap();
        assert_eq!(result, Some("MD5.Test-1".to_string()));

        assert!(db.md5_lookup(b"other").unwrap().is_none());
    }

    #[test]
    fn test_stats_after_imports() {
        let (_dir, db) = open_temp_db();

        db.import_hashes(&[
            (crate::hash::sha256_hash(b"a"), "Sig.A".into()),
            (crate::hash::sha256_hash(b"b"), "Sig.B".into()),
        ])
        .unwrap();
        db.import_md5_hashes(&[(crate::hash::md5_hash(b"c"), "Sig.C".into())])
            .unwrap();

        let stats = db.get_stats().unwrap();
        assert_eq!(stats.hash_count, 2);
        assert_eq!(stats.md5_count, 1);
        assert!(stats.last_update.is_some());
    }

    fn routed(text: &str) -> Vec<HashEntry> {
        crate::hash::parse_hash_list(text).entries
    }

    #[test]
    fn import_routes_md5_sha1_sha256_by_length() {
        let (_dir, db) = open_temp_db();
        let data = b"synthetic routed sample";
        let text = format!(
            "# one of each\n{} Routed.Md5\n{}\tRouted.Sha1\n{},Routed.Sha256\n",
            crate::hash::md5_hex(data),
            crate::hash::sha1_hex(data),
            crate::hash::sha256_hex(data),
        );
        let parsed = crate::hash::parse_hash_list(&text);
        assert_eq!(parsed.rejected, 0);

        let counts = db.import_entries(&parsed.entries).unwrap();
        assert_eq!(
            counts,
            HashImportCounts {
                sha256: 1,
                sha1: 1,
                md5: 1,
                rejected: 0
            }
        );
        assert_eq!(
            db.md5_lookup_raw(&crate::hash::md5_hash(data)).unwrap().as_deref(),
            Some("Routed.Md5")
        );
        assert_eq!(
            db.sha1_lookup_raw(&crate::hash::sha1_hash(data)).unwrap().as_deref(),
            Some("Routed.Sha1")
        );
        assert_eq!(
            db.sha256_lookup_raw(&crate::hash::sha256_hash(data))
                .unwrap()
                .as_deref(),
            Some("Routed.Sha256")
        );
        // Nothing leaked into another table.
        assert!(db.sha256_lookup_raw(&crate::hash::md5_hash(data)).unwrap().is_none());
        assert!(db.sha256_lookup_raw(&crate::hash::sha1_hash(data)).unwrap().is_none());
        let stats = db.get_stats().unwrap();
        assert_eq!((stats.hash_count, stats.sha1_count, stats.md5_count), (1, 1, 1));
    }

    #[test]
    fn import_rejects_other_lengths() {
        let (_dir, db) = open_temp_db();
        let text = format!(
            "{} Short.Odd\n{} Short.Even\n{} Between\n{} TooLong\n{} NotHex\n+{} Signed\n{} Ok\n",
            "a".repeat(31),
            "a".repeat(30),
            "a".repeat(48),
            "a".repeat(128),
            "g".repeat(64),
            "a".repeat(31),
            "a".repeat(64),
        );
        let parsed = crate::hash::parse_hash_list(&text);
        assert_eq!(parsed.rejected, 6);
        assert_eq!(parsed.entries.len(), 1);
        let counts = db.import_entries(&parsed.entries).unwrap();
        assert_eq!(counts.total(), 1);
        let stats = db.get_stats().unwrap();
        assert_eq!((stats.hash_count, stats.sha1_count, stats.md5_count), (1, 0, 0));

        // An entry built by hand with the wrong digest length is not written.
        let bad = HashEntry {
            kind: HashKind::Sha1,
            digest: vec![0xAB; 16],
            size: None,
            name: "Bad.Length".to_string(),
        };
        let counts = db.import_entries(&[bad]).unwrap();
        assert_eq!((counts.total(), counts.rejected), (0, 1));
        assert_eq!(db.get_stats().unwrap().sha1_count, 0);
    }

    #[test]
    fn lookup_digests_checks_sha256_then_sha1_then_md5() {
        let (_dir, db) = open_temp_db();
        let data = b"synthetic precedence sample";
        let size = u64::try_from(data.len()).unwrap();
        let text = format!(
            "{} Hit.Md5\n{} Hit.Sha1\n",
            crate::hash::md5_hex(data),
            crate::hash::sha1_hex(data)
        );
        db.import_entries(&routed(&text)).unwrap();
        let digests = crate::hash::file_digests(data);
        assert_eq!(db.lookup_digests(&digests, size).unwrap().as_deref(), Some("Hit.Sha1"));

        db.import_entries(&routed(&format!("{} Hit.Sha256", crate::hash::sha256_hex(data))))
            .unwrap();
        assert_eq!(
            db.lookup_digests(&digests, size).unwrap().as_deref(),
            Some("Hit.Sha256")
        );
        assert_eq!(db.hash_lookup(data).unwrap().as_deref(), Some("Hit.Sha256"));
        assert!(db.hash_lookup(b"other").unwrap().is_none());
    }

    #[test]
    fn sized_entry_matches_only_its_size() {
        let (_dir, db) = open_temp_db();
        let data = b"synthetic sized sample";
        let size = u64::try_from(data.len()).unwrap();
        let entry = HashEntry {
            kind: HashKind::Md5,
            digest: crate::hash::md5_hash(data),
            size: Some(size),
            name: "Sized.Md5".to_string(),
        };
        db.import_entries(&[entry]).unwrap();
        let digests = crate::hash::file_digests(data);
        assert_eq!(db.lookup_digests(&digests, size).unwrap().as_deref(), Some("Sized.Md5"));
        assert!(db.lookup_digests(&digests, size + 1).unwrap().is_none());
        assert!(db.md5_lookup_raw(&digests.md5).unwrap().is_none());
        assert_eq!(db.hash_lookup(data).unwrap().as_deref(), Some("Sized.Md5"));
    }
}
