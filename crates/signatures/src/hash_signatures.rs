//! The hash signatures a scan engine looks up.
//!
//! P008 batch 2 design 16.4: the signature database of a data directory
//! the engine may use, or, when it may not open one, the built-in SHA-256
//! list held in memory.

use std::collections::HashMap;

use anyhow::Result;

use crate::database::{DbStats, SignatureDatabase};
use crate::embedded::embedded_sha256_entries;
use crate::hash::FileDigests;

/// Where the hashes come from.
enum Source {
    /// An opened signature database.
    Database(SignatureDatabase),
    /// The built-in SHA-256 list ([`crate::EMBEDDED_HASHES`]): SHA-256 bytes
    /// to name. It has no MD5 or SHA-1 entries.
    BuiltIn(HashMap<Vec<u8>, String>),
}

/// The hash signatures of a scan engine.
///
/// An opened [`SignatureDatabase`], or the built-in SHA-256 list when the database of the data directory is
/// not used (its directory is not trusted, or it failed the entry check).
/// The lookups behave alike; the built-in list answers no MD5 or SHA-1
/// lookup.
pub struct HashSignatures {
    source: Source,
}

impl HashSignatures {
    /// Lookups in an opened signature database.
    pub const fn from_database(db: SignatureDatabase) -> Self {
        Self {
            source: Source::Database(db),
        }
    }

    /// Lookups in the built-in SHA-256 list, parsed into memory; nothing is
    /// read from disk.
    pub fn built_in() -> Self {
        Self {
            source: Source::BuiltIn(embedded_sha256_entries().into_iter().collect()),
        }
    }

    /// The opened database; `None` for the built-in list.
    pub const fn as_database(&self) -> Option<&SignatureDatabase> {
        match &self.source {
            Source::Database(db) => Some(db),
            Source::BuiltIn(_) => None,
        }
    }

    /// The name of `data`, as [`SignatureDatabase::hash_lookup`]; the
    /// built-in list looks up only its SHA-256.
    pub fn hash_lookup(&self, data: &[u8]) -> Result<Option<String>> {
        match &self.source {
            Source::Database(db) => db.hash_lookup(data),
            Source::BuiltIn(set) => Ok(set.get(crate::hash::sha256_hash(data).as_slice()).cloned()),
        }
    }

    /// The name of the three digests of a file of `size` bytes, as
    /// [`SignatureDatabase::lookup_digests`]; the built-in list looks up
    /// only the SHA-256.
    pub fn lookup_digests(&self, digests: &FileDigests, size: u64) -> Result<Option<String>> {
        match &self.source {
            Source::Database(db) => db.lookup_digests(digests, size),
            Source::BuiltIn(set) => Ok(set.get(digests.sha256.as_slice()).cloned()),
        }
    }

    /// The name of the SHA-256 `hash` (already computed), as
    /// [`SignatureDatabase::sha256_lookup_raw`].
    pub fn sha256_lookup_raw(&self, hash: &[u8]) -> Result<Option<String>> {
        match &self.source {
            Source::Database(db) => db.sha256_lookup_raw(hash),
            Source::BuiltIn(set) => Ok(set.get(hash).cloned()),
        }
    }

    /// The name of the MD5 of `data`; always `None` for the built-in list.
    pub fn md5_lookup(&self, data: &[u8]) -> Result<Option<String>> {
        match &self.source {
            Source::Database(db) => db.md5_lookup(data),
            Source::BuiltIn(_) => Ok(None),
        }
    }

    /// The name of the MD5 `hash`; always `None` for the built-in list.
    pub fn md5_lookup_raw(&self, hash: &[u8]) -> Result<Option<String>> {
        match &self.source {
            Source::Database(db) => db.md5_lookup_raw(hash),
            Source::BuiltIn(_) => Ok(None),
        }
    }

    /// Statistics: those of the database, or for the built-in list its
    /// SHA-256 count, no MD5 or SHA-1 entry, version 0 and no update time.
    pub fn stats(&self) -> Result<DbStats> {
        match &self.source {
            Source::Database(db) => db.get_stats(),
            Source::BuiltIn(set) => Ok(DbStats {
                hash_count: set.len() as u64,
                md5_count: 0,
                sha1_count: 0,
                version: 0,
                last_update: None,
            }),
        }
    }
}

impl std::fmt::Debug for HashSignatures {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.source {
            Source::Database(_) => "HashSignatures::Database",
            Source::BuiltIn(_) => "HashSignatures::BuiltIn",
        })
    }
}

#[cfg(test)]
// Test fixtures build signature databases directly; shipped code goes through prx_sd_core::open_signature_db.
#[allow(clippy::disallowed_methods)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::EMBEDDED_HASHES;

    /// f3-7: every line of the embedded list is found in the built-in set,
    /// MD5 finds nothing, and importing the list into a database imports
    /// the same count as before the move.
    #[test]
    fn builtin_hash_set_matches_embedded_list() {
        let set = HashSignatures::built_in();
        assert!(set.as_database().is_none());
        let mut lines = 0u64;
        for line in EMBEDDED_HASHES.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            lines += 1;
            let (hex, name) = line.split_once(' ').unwrap();
            let bytes: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(hex.get(i..i + 2).unwrap(), 16).unwrap())
                .collect();
            assert_eq!(
                set.sha256_lookup_raw(&bytes).unwrap().as_deref(),
                Some(name.trim()),
                "{line}"
            );
            assert_eq!(set.md5_lookup_raw(&bytes).unwrap(), None);
        }
        assert!(lines > 0);
        assert_eq!(set.stats().unwrap().hash_count, lines);
        assert_eq!(set.stats().unwrap().md5_count, 0);

        // EICAR is in the list and found by content.
        let eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        assert!(set.hash_lookup(eicar).unwrap().is_some());
        assert_eq!(set.md5_lookup(eicar).unwrap(), None);
        assert_eq!(set.hash_lookup(b"not in the list").unwrap(), None);

        // The first-run import of the moved list imports every line.
        let dir = tempfile::tempdir().unwrap();
        let db = SignatureDatabase::open(dir.path()).unwrap();
        let imported = db.import_hashes(&embedded_sha256_entries()).unwrap();
        assert_eq!(imported as u64, lines);
        let wrapped = HashSignatures::from_database(db);
        assert!(wrapped.as_database().is_some());
        assert!(wrapped.hash_lookup(eicar).unwrap().is_some());
        assert_eq!(wrapped.stats().unwrap().hash_count, lines);
    }

    /// P007 batch 3 on the 2b-F3 hash signatures: an opened database answers
    /// SHA-1 and MD5 entries through `lookup_digests` and counts SHA-1; the
    /// built-in list answers only its SHA-256 and counts no SHA-1.
    #[test]
    fn lookup_digests_routes_by_source() {
        let data = b"synthetic hash signatures sample";
        let size = u64::try_from(data.len()).unwrap();
        let digests = crate::hash::file_digests(data);

        let dir = tempfile::tempdir().unwrap();
        let db = SignatureDatabase::open(dir.path()).unwrap();
        let text = format!(
            "{} Only.Sha1\n{} Only.Md5\n",
            crate::hash::sha1_hex(data),
            crate::hash::md5_hex(b"other synthetic sample")
        );
        db.import_entries(&crate::hash::parse_hash_list(&text).entries).unwrap();
        let wrapped = HashSignatures::from_database(db);
        assert_eq!(
            wrapped.lookup_digests(&digests, size).unwrap().as_deref(),
            Some("Only.Sha1")
        );
        assert_eq!(wrapped.hash_lookup(data).unwrap().as_deref(), Some("Only.Sha1"));
        let other = crate::hash::file_digests(b"other synthetic sample");
        assert_eq!(
            wrapped.lookup_digests(&other, 22).unwrap().as_deref(),
            Some("Only.Md5")
        );
        assert_eq!(wrapped.stats().unwrap().sha1_count, 1);

        let built_in = HashSignatures::built_in();
        assert_eq!(built_in.lookup_digests(&digests, size).unwrap(), None);
        assert_eq!(built_in.stats().unwrap().sha1_count, 0);
        let eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let eicar_digests = crate::hash::file_digests(eicar);
        let eicar_size = u64::try_from(eicar.len()).unwrap();
        assert_eq!(
            built_in.lookup_digests(&eicar_digests, eicar_size).unwrap(),
            built_in.hash_lookup(eicar).unwrap()
        );
        assert!(built_in.hash_lookup(eicar).unwrap().is_some());
    }
}
