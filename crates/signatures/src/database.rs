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
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use heed::types::{Bytes, Str};
use heed::{Database, Env, EnvClosingEvent, EnvFlags, EnvOpenOptions, RoTxn};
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

/// Map size of the read-write environment.
const MAP_SIZE: usize = 1024 * 1024 * 1024;
/// Named databases an environment may hold.
const MAX_DBS: u32 = 10;
/// How long [`read_stats_read_only`] waits for its read-only environment
/// to close, and the overall deadline of one open ([`read_stats_read_only`]
/// or [`SignatureDatabase::open`]) that waits for other environments of the
/// same directory in this process to close (audit R2-F2).
const READ_ONLY_CLOSE_WAIT: Duration = Duration::from_secs(5);

/// The options of the read-write environment [`SignatureDatabase::open`]
/// opens.
fn read_write_options() -> EnvOpenOptions {
    let mut options = EnvOpenOptions::new();
    options.map_size(MAP_SIZE).max_dbs(MAX_DBS);
    // SAFETY: `NO_TLS` (`MDB_NOTLS`) ties reader lock-table slots to each
    // transaction instead of thread-local storage while keeping LMDB's lock
    // table and full durability. Without `NO_TLS`, fanotify closing `lock.mdb`
    // in the daemon drops the POSIX lock and a concurrent CLI reader can clear
    // the cached TLS slot (`MDB_BAD_RSLOT`).
    unsafe {
        options.flags(EnvFlags::NO_TLS);
    }
    options
}

/// The options of the read-only environment [`read_stats_read_only`]
/// opens: `MDB_RDONLY`, no map size (LMDB takes the one recorded in the
/// file).
fn read_only_options() -> EnvOpenOptions {
    let mut options = EnvOpenOptions::new();
    options.max_dbs(MAX_DBS);
    // SAFETY: `READ_ONLY` (`MDB_RDONLY`) and `NO_TLS` (`MDB_NOTLS`) keep
    // LMDB's reader lock table and durability while avoiding TLS slot reuse
    // (`MDB_BAD_RSLOT`). `flags` is an `unsafe fn` for every flag.
    unsafe {
        options.flags(EnvFlags::READ_ONLY | EnvFlags::NO_TLS);
    }
    options
}

/// Statistics read in `rtxn` from the named databases of `env`; a database
/// that does not exist counts 0.
fn stats_in(env: &Env, rtxn: &RoTxn<'_>) -> Result<DbStats> {
    let count = |name: &str| -> Result<u64> {
        let db: Option<Database<Bytes, Str>> = env
            .open_database(rtxn, Some(name))
            .with_context(|| format!("failed to open the {name} database"))?;
        Ok(match db {
            Some(db) => db.len(rtxn)?,
            None => 0,
        })
    };
    let hash_count = count("sha256")?;
    let md5_count = count("md5")?;
    let sha1_count = count("sha1")?;
    let meta: Option<Database<Str, Bytes>> = env
        .open_database(rtxn, Some("meta"))
        .context("failed to open the meta database")?;
    let (version, last_update) = match meta {
        Some(meta) => (
            meta.get(rtxn, META_KEY_VERSION)?.map_or(0, |bytes| {
                let arr: [u8; 8] = bytes.try_into().unwrap_or([0u8; 8]);
                u64::from_le_bytes(arr)
            }),
            meta.get(rtxn, META_KEY_LAST_UPDATE)?.map(|bytes| {
                let arr: [u8; 8] = bytes.try_into().unwrap_or([0u8; 8]);
                i64::from_le_bytes(arr)
            }),
        ),
        None => (0, None),
    };
    Ok(DbStats {
        hash_count,
        md5_count,
        sha1_count,
        version,
        last_update,
    })
}

/// Whether `name` in `dir` exists as a regular file (inspected without
/// following a link); `false` when it does not exist. Anything else at the
/// name is an error, so a link is never handed to LMDB.
fn regular_file_present(dir: &Path, name: &str) -> Result<bool> {
    let path = dir.join(name);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_file() => Ok(true),
        Ok(_) => anyhow::bail!("not a regular file: {}", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(anyhow::Error::new(e).context(format!("failed to inspect {}", path.display()))),
    }
}

/// Statistics of the signature database in `dir`, read without creating or
/// writing anything (P002 batch 1e design 6, contract A6).
///
/// `Ok(None)` unless both `data.mdb` and `lock.mdb` exist as regular files
/// (inspected without following a link): LMDB opens `lock.mdb` with
/// `O_CREAT` even read-only, so a missing lock file must not reach it.
/// Otherwise the environment is opened with `MDB_RDONLY` (`data.mdb` is
/// opened read-only; readers never block on a writer) and the named
/// databases are opened in a read transaction; a missing one counts 0.
///
/// heed keeps every environment it opens in a process-wide registry, and so
/// open, until `Env::prepare_for_closing` (heed 0.20.5): dropping the handle
/// closes nothing. The read-only environment this call opens is therefore
/// handed to `prepare_for_closing` after the read, and the call waits (at
/// most [`READ_ONLY_CLOSE_WAIT`]) for LMDB to close it, so it is gone
/// before the caller releases the SDK's engine-cache lock (design 6, audit
/// MF-1). When this process already holds an environment of the same
/// directory with other options (the read-write one of an engine, or of an
/// update install), that environment is read instead (heed refuses a second
/// open with other flags) and is left open: it is not this call's.
///
/// Shipped binaries call this only through `prx_sd_core`'s gate
/// (`read_signature_stats`), which applies the trust decision and the entry
/// check of P008 design 16.4 first. A read-write open that overlaps this
/// call in the same process waits for the read-only environment to close
/// ([`SignatureDatabase::open`]).
// The read-only LMDB primitive; shipped code reaches it only through
// prx_sd_core::read_signature_stats, the gate's read-only twin.
#[allow(clippy::disallowed_methods)]
pub fn read_stats_read_only(dir: &Path) -> Result<Option<DbStats>> {
    if !regular_file_present(dir, "data.mdb")? || !regular_file_present(dir, "lock.mdb")? {
        return Ok(None);
    }
    let open = || {
        // SAFETY: `open` is unsafe because LMDB maps the data file into
        // memory and assumes no other opener uses an incompatible
        // configuration. The environment is opened read-only (`MDB_RDONLY`),
        // so this process never writes the map; a writer in another process
        // coordinates through LMDB's lock file, which this open keeps (no
        // `MDB_NOLOCK`). A second open in this process with other flags is
        // refused by heed (`BadOpenOptions`) and handled below by reading
        // the environment that is already open.
        unsafe { read_only_options().open(dir) }
    };
    // Another read-only environment of this directory is closing: wait for
    // it and open again, as often as it takes within one overall deadline
    // (audit R2-F2: a further read may close one in the window).
    let deadline = Instant::now() + READ_ONLY_CLOSE_WAIT;
    let opened = loop {
        match open() {
            Err(heed::Error::DatabaseClosing) => {
                if !wait_for_close(closing_event(dir), deadline) {
                    break Err(heed::Error::DatabaseClosing);
                }
                #[cfg(test)]
                after_close_wait();
            }
            other => break other,
        }
    };
    let (env, ours) = match opened {
        Ok(env) => (env, true),
        Err(heed::Error::BadOpenOptions { env, .. }) => (env, false),
        Err(e) => {
            return Err(anyhow::Error::new(e).context(format!("failed to open LMDB env at {}", dir.display())));
        }
    };
    let stats = read_stats(&env);
    if ours {
        close_read_only(env);
    }
    stats.map(Some)
}

/// The statistics of `env` in a read transaction that ends before the
/// caller can close the environment.
fn read_stats(env: &Env) -> Result<DbStats> {
    let rtxn = env.read_txn().context("failed to create LMDB read transaction")?;
    stats_in(env, &rtxn)
}

/// Take the read-only environment out of heed's registry and wait, at most
/// [`READ_ONLY_CLOSE_WAIT`], for LMDB to close it. Another concurrent
/// read-only read of the same directory may still hold a copy; it then
/// closes with that copy, and only a warning is logged here.
fn close_read_only(env: Env) {
    let path = env.path().to_path_buf();
    let closing = env.prepare_for_closing();
    if !closing.wait_timeout(READ_ONLY_CLOSE_WAIT) {
        tracing::warn!(path = %path.display(), "read-only signature database handle still in use; it closes with its last user");
    }
}

/// The closing event of the environment of `dir` in heed's registry, which
/// is keyed by the canonical path; `None` when there is none.
fn closing_event(dir: &Path) -> Option<EnvClosingEvent> {
    dir.canonicalize().ok().and_then(heed::env_closing_event)
}

/// Wait until `closing` (of an environment heed would not open again) has
/// fired or `deadline` has passed. `false` once the deadline has passed;
/// `true` at once without an event (the environment closed already), so
/// the caller opens again.
fn wait_for_close(closing: Option<EnvClosingEvent>, deadline: Instant) -> bool {
    let left = deadline.saturating_duration_since(Instant::now());
    !left.is_zero() && closing.is_none_or(|closing| closing.wait_timeout(left))
}

#[cfg(test)]
thread_local! {
    /// Test seam (audit R2-F2): run on the opening thread after each wait of
    /// an open for another environment of the same directory, before it
    /// opens again, so a test can put a new environment into that window.
    static AFTER_CLOSE_WAIT: std::cell::RefCell<Option<Box<dyn FnMut()>>> = const { std::cell::RefCell::new(None) };
}

/// Run the [`AFTER_CLOSE_WAIT`] seam, if a test set one.
#[cfg(test)]
fn after_close_wait() {
    AFTER_CLOSE_WAIT.with_borrow_mut(|hook| {
        if let Some(hook) = hook.as_mut() {
            hook();
        }
    });
}

/// Open the read-write environment at `path`.
///
/// While a read-only environment of [`read_stats_read_only`] is open, or closing, for the same
/// directory in this process, wait for it to close and open again, as often as it takes within one
/// overall deadline of [`READ_ONLY_CLOSE_WAIT`]: a status read that opens a new read-only
/// environment in the window between the wait and the next open then delays the open instead of
/// failing it (audit R2-F2).
///
/// The read-write environment itself stays in heed's registry, and open,
/// for the life of the process (heed 0.20.5; nothing calls
/// `prepare_for_closing` on it): dropping a [`SignatureDatabase`] closes
/// nothing, and a later open of the same directory with the same options
/// gets the same environment back.
// Part of the LMDB primitive SignatureDatabase::open; callers go through prx_sd_core's gate.
#[allow(clippy::disallowed_methods)]
fn open_read_write_env(path: &Path) -> Result<Env> {
    let open = || {
        // SAFETY: The LMDB environment is opened on a directory the caller
        // ensured exists. The `open` call is unsafe because LMDB requires
        // that no other process opens the same data file with an
        // incompatible configuration, and that the map size does not exceed
        // available address space. We control both: every opener in this
        // product uses these options (or `MDB_RDONLY`, which LMDB supports
        // alongside a writer), and 1 GB is well within limits.
        unsafe { read_write_options().open(path) }
    };
    let context = || format!("failed to open LMDB env at {}", path.display());
    let deadline = Instant::now() + READ_ONLY_CLOSE_WAIT;
    loop {
        let closing = match open() {
            Err(heed::Error::BadOpenOptions { env, options }) if options == read_only_options() => {
                // A read-only read is in flight; it closes its environment
                // when it is done. This copy must be gone before the wait.
                let closing = heed::env_closing_event(env.path());
                drop(env);
                closing
            }
            Err(heed::Error::DatabaseClosing) => closing_event(path),
            other => return other.with_context(context),
        };
        if !wait_for_close(closing, deadline) {
            anyhow::bail!(
                "read-only handles of {} stayed open for {} s",
                path.display(),
                READ_ONLY_CLOSE_WAIT.as_secs()
            );
        }
        #[cfg(test)]
        after_close_wait();
    }
}

impl SignatureDatabase {
    /// Open (or create) the signature database at the given directory path.
    ///
    /// Configures LMDB with a 1 GB map size and up to 10 named databases.
    #[instrument(skip_all, fields(path = %path.display()))]
    #[allow(clippy::disallowed_methods)] // the LMDB primitive itself; callers go through prx_sd_core's gate
    pub fn open(path: &Path) -> Result<Self> {
        std::fs::create_dir_all(path)
            .with_context(|| format!("failed to create database directory: {}", path.display()))?;

        let env = open_read_write_env(path)?;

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

    /// Look up the three digests of a file of `size` bytes in one read transaction.
    ///
    /// The order is SHA-256 first, then SHA-1, then MD5. In each table an entry for any size is
    /// checked before an entry for exactly `size` bytes.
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

    /// Close the database now.
    ///
    /// Take its environment out of heed's
    /// process-wide registry and wait, at most [`READ_ONLY_CLOSE_WAIT`], for
    /// LMDB to close it. Dropping a `SignatureDatabase` closes nothing (heed
    /// 0.20.5 keeps a registered environment open for the life of the
    /// process). `false` when another handle of the same directory in this
    /// process still holds the environment; it then closes with that
    /// handle.
    ///
    /// Test fixtures only (audit R2-F1): compiled for this crate's
    /// tests and behind the `test-hooks` feature, which only
    /// `[dev-dependencies]` entries enable. Shipped code never closes the
    /// read-write environment, so no other handle of it can be cut off.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn close(self) -> bool {
        self.env.prepare_for_closing().wait_timeout(READ_ONLY_CLOSE_WAIT)
    }

    /// Gather statistics about the database.
    #[instrument(skip_all)]
    pub fn get_stats(&self) -> Result<DbStats> {
        let rtxn = self.env.read_txn()?;
        stats_in(&self.env, &rtxn)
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
// Test fixtures build signature databases directly; shipped code goes through prx_sd_core::open_signature_db.
#[allow(clippy::disallowed_methods)]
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

    // -----------------------------------------------------------------------
    // read_stats_read_only (P002 batch 1e-4, design 6; audit MF-1)
    // -----------------------------------------------------------------------

    fn listing(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// Whether heed still has an environment of `dir` registered (and so
    /// open) in this process.
    fn registered(dir: &Path) -> bool {
        heed::env_closing_event(dir.canonicalize().unwrap()).is_some()
    }

    /// Close an environment for real: heed keeps every environment open
    /// until `prepare_for_closing` (dropping the handle closes nothing).
    fn close(env: Env) {
        assert!(
            env.prepare_for_closing().wait_timeout(Duration::from_secs(5)),
            "environment did not close"
        );
    }

    /// A database in `dir` holding `hashes`, closed again, so that nothing
    /// of it is open in this process (as for a database an update in
    /// another process wrote).
    fn create_closed(dir: &Path, hashes: &[&[u8]]) {
        let db = SignatureDatabase::open(dir).unwrap();
        let entries: Vec<_> = hashes
            .iter()
            .map(|h| (crate::hash::sha256_hash(h), "Sig.Test".to_string()))
            .collect();
        db.import_hashes(&entries).unwrap();
        assert!(db.close(), "environment did not close");
        assert!(!registered(dir));
    }

    #[test]
    fn read_stats_read_only_creates_nothing_in_empty_dir() {
        let tmp = tempfile::tempdir().unwrap();
        // An empty directory: no database, nothing created.
        assert!(read_stats_read_only(tmp.path()).unwrap().is_none());
        assert_eq!(listing(tmp.path()), Vec::<String>::new());
        // A missing directory is not created.
        let missing = tmp.path().join("signatures");
        assert!(read_stats_read_only(&missing).unwrap().is_none());
        assert!(!missing.exists());
        // `data.mdb` without `lock.mdb`: the lock file is not created.
        std::fs::write(tmp.path().join("data.mdb"), b"").unwrap();
        assert!(read_stats_read_only(tmp.path()).unwrap().is_none());
        assert_eq!(listing(tmp.path()), vec!["data.mdb".to_string()]);
    }

    /// Audit MF-1: the read-only environment of a status read is closed
    /// before the call returns (heed's registry holds nothing for the
    /// directory afterwards), so a read-write open right after it succeeds
    /// at once instead of waiting for a handle that never closes.
    #[test]
    fn read_stats_read_only_closes_its_environment() {
        let tmp = tempfile::tempdir().unwrap();
        create_closed(tmp.path(), &[b"a", b"b"]);
        let stats = read_stats_read_only(tmp.path()).unwrap().unwrap();
        assert_eq!((stats.hash_count, stats.md5_count), (2, 0));
        assert!(stats.last_update.is_some());
        assert!(!registered(tmp.path()), "the read-only environment stayed open");
        // Again: a second read opens and closes its own environment too.
        assert_eq!(read_stats_read_only(tmp.path()).unwrap().unwrap().hash_count, 2);
        assert!(!registered(tmp.path()));
        let started = std::time::Instant::now();
        let db = SignatureDatabase::open(tmp.path()).unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the read-write open waited for a read-only handle"
        );
        assert_eq!(db.get_stats().unwrap().hash_count, 2);
        assert_eq!(
            listing(tmp.path()),
            vec!["data.mdb".to_string(), "lock.mdb".to_string()]
        );
    }

    #[test]
    fn read_stats_read_only_reuses_open_env() {
        let tmp = tempfile::tempdir().unwrap();
        let db = SignatureDatabase::open(tmp.path()).unwrap();
        db.import_hashes(&[
            (crate::hash::sha256_hash(b"a"), "Sig.A".into()),
            (crate::hash::sha256_hash(b"b"), "Sig.B".into()),
        ])
        .unwrap();
        db.set_version(7).unwrap();
        // The read-write environment is open in this process: it is read,
        // not refused, and not closed by the reader (it is not its own).
        let stats = read_stats_read_only(tmp.path()).unwrap().unwrap();
        assert_eq!((stats.hash_count, stats.md5_count, stats.version), (2, 0, 7));
        assert!(stats.last_update.is_some());
        assert!(registered(tmp.path()), "the reader closed the read-write environment");
        // The database is still usable for writing.
        db.import_md5_hashes(&[(crate::hash::md5_hash(b"c"), "Sig.C".into())])
            .unwrap();
        // Dropping the handle closes nothing: the next read still reads the
        // read-write environment.
        let SignatureDatabase { env, .. } = db;
        let stats = read_stats_read_only(tmp.path()).unwrap().unwrap();
        assert_eq!((stats.hash_count, stats.md5_count, stats.version), (2, 1, 7));
        assert!(registered(tmp.path()));
        // Closed for real: a read-only open of its own sees the same data
        // and closes again.
        close(env);
        let stats = read_stats_read_only(tmp.path()).unwrap().unwrap();
        assert_eq!((stats.hash_count, stats.md5_count, stats.version), (2, 1, 7));
        assert!(!registered(tmp.path()));
        assert_eq!(
            listing(tmp.path()),
            vec!["data.mdb".to_string(), "lock.mdb".to_string()]
        );
    }

    #[test]
    fn read_stats_read_only_counts_missing_database_as_zero() {
        let tmp = tempfile::tempdir().unwrap();
        {
            // SAFETY: a fresh temporary directory that only this test opens,
            // with the product's own options.
            let env = unsafe { read_write_options().open(tmp.path()).unwrap() };
            let mut wtxn = env.write_txn().unwrap();
            let sha: Database<Bytes, Str> = env.create_database(&mut wtxn, Some("sha256")).unwrap();
            sha.put(&mut wtxn, &crate::hash::sha256_hash(b"x"), "Sig.X").unwrap();
            wtxn.commit().unwrap();
            close(env);
        }
        let stats = read_stats_read_only(tmp.path()).unwrap().unwrap();
        assert_eq!((stats.hash_count, stats.md5_count, stats.version), (1, 0, 0));
        assert!(stats.last_update.is_none());
        assert!(!registered(tmp.path()));
    }

    #[cfg(unix)]
    #[test]
    fn read_stats_read_only_refuses_linked_database_files() {
        let tmp = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        create_closed(elsewhere.path(), &[]);
        let dir = tmp.path().join("signatures");
        std::fs::create_dir(&dir).unwrap();
        std::os::unix::fs::symlink(elsewhere.path().join("data.mdb"), dir.join("data.mdb")).unwrap();
        std::os::unix::fs::symlink(elsewhere.path().join("lock.mdb"), dir.join("lock.mdb")).unwrap();
        assert!(read_stats_read_only(&dir).is_err());
        assert!(!registered(elsewhere.path()), "the linked database was opened");
    }

    /// A read-write open that overlaps a read-only read in this process
    /// waits for the reader to close its environment, then opens.
    #[test]
    fn open_waits_for_read_only_env_to_close() {
        let tmp = tempfile::tempdir().unwrap();
        create_closed(tmp.path(), &[b"a"]);
        // SAFETY: a temporary database of this test, opened read-only, with
        // nothing else of it open in this process.
        let env = unsafe { read_only_options().open(tmp.path()).unwrap() };
        let holder = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            // What `read_stats_read_only` does when its read is done.
            close_read_only(env);
        });
        let db = SignatureDatabase::open(tmp.path()).unwrap();
        assert_eq!(db.get_stats().unwrap().hash_count, 1);
        holder.join().unwrap();
    }

    /// Install `hook` as the [`AFTER_CLOSE_WAIT`] seam of this thread, and
    /// remove it again when the returned guard drops.
    fn set_after_close_wait(hook: impl FnMut() + 'static) -> impl Drop {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                AFTER_CLOSE_WAIT.set(None);
            }
        }
        AFTER_CLOSE_WAIT.set(Some(Box::new(hook)));
        Reset
    }

    /// Audit R2-F2: a status read that opens a new read-only environment in
    /// the window between the read-write open's wait and its next open
    /// delays that open; it does not fail it (an update install racing
    /// status reads).
    #[test]
    fn open_waits_for_read_only_env_opened_in_the_window() {
        use std::cell::{Cell, RefCell};
        use std::rc::Rc;

        let tmp = tempfile::tempdir().unwrap();
        create_closed(tmp.path(), &[b"a"]);
        // SAFETY: a temporary database of this test, opened read-only, with
        // nothing else of it open in this process.
        let first = unsafe { read_only_options().open(tmp.path()).unwrap() };
        let holders = Rc::new(RefCell::new(vec![std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            close_read_only(first);
        })]));
        let waits = Rc::new(Cell::new(0_u32));
        let _seam = {
            let (holders, waits, dir) = (Rc::clone(&holders), Rc::clone(&waits), tmp.path().to_path_buf());
            set_after_close_wait(move || {
                waits.set(waits.get() + 1);
                if waits.get() == 1 {
                    // The first environment has closed; a second read
                    // opens one before the read-write open tries again.
                    // SAFETY: as above; the first environment is closed.
                    let second = unsafe { read_only_options().open(&dir).unwrap() };
                    holders.borrow_mut().push(std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(300));
                        close_read_only(second);
                    }));
                }
            })
        };
        let db = SignatureDatabase::open(tmp.path()).unwrap();
        assert_eq!(db.get_stats().unwrap().hash_count, 1);
        assert_eq!(
            waits.get(),
            2,
            "the open did not wait for the second read-only environment"
        );
        for holder in holders.take() {
            holder.join().unwrap();
        }
        assert!(db.close());
    }

    /// Audit R2-F2: the read-only path keeps waiting while environments of
    /// the directory are closing, within its one deadline, instead of
    /// failing on the second `DatabaseClosing`.
    #[test]
    fn read_stats_read_only_waits_for_env_closing_in_the_window() {
        use std::cell::{Cell, RefCell};
        use std::rc::Rc;

        /// A read-only environment of `dir` that heed reports as closing
        /// (taken out of its registry) and that closes after 300 ms, when
        /// the returned thread drops the last copy.
        fn closing_env(dir: &Path) -> std::thread::JoinHandle<()> {
            // SAFETY: a temporary database of this test, opened read-only,
            // with no other environment of it open in this process.
            let env = unsafe { read_only_options().open(dir).unwrap() };
            let last = env.clone();
            drop(env.prepare_for_closing());
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(300));
                drop(last);
            })
        }

        let tmp = tempfile::tempdir().unwrap();
        create_closed(tmp.path(), &[b"a", b"b"]);
        let holders = Rc::new(RefCell::new(vec![closing_env(tmp.path())]));
        let waits = Rc::new(Cell::new(0_u32));
        let _seam = {
            let (holders, waits, dir) = (Rc::clone(&holders), Rc::clone(&waits), tmp.path().to_path_buf());
            set_after_close_wait(move || {
                waits.set(waits.get() + 1);
                if waits.get() == 1 {
                    holders.borrow_mut().push(closing_env(&dir));
                }
            })
        };
        let stats = read_stats_read_only(tmp.path()).unwrap().unwrap();
        assert_eq!(stats.hash_count, 2);
        assert_eq!(
            waits.get(),
            2,
            "the read did not wait for the second closing environment"
        );
        for holder in holders.take() {
            holder.join().unwrap();
        }
        assert!(!registered(tmp.path()), "the read left its environment open");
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
