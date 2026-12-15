//! The LMDB trust store (design 1.3): environment at `<data_dir>/trust/`,
//! one writer thread fed by a bounded channel, readers that never wait for
//! the writer.

use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::thread::JoinHandle;

use heed::types::Bytes;
use heed::{Env, MdbError, RoTxn, RwTxn};
use parking_lot::RwLock;

use crate::bounded::{BoundedPath, Sha256};
use crate::key::{IDENTITY_KEY_LEN, IdentityKey, ObjKey};
use crate::origin::CreationRecord;
use crate::provenance::Provenance;
use crate::records::{
    self, AllowGrant, BaselineRecord, ByShaRecord, GovWritten, PkgFileRecord, PkgRecord, PkgScriptRecord, Prevalence,
    Verdict,
};

type Db = heed::Database<Bytes, Bytes>;

/// Initial map size (1 GiB, design 1.3).
pub const INITIAL_MAP_SIZE: usize = 1 << 30;
/// The writer grows the map by doubling up to this size.
pub const MAX_MAP_SIZE: usize = 1 << 36;
/// Major schema of the environment (`meta` `schema`). It changes only for a
/// layout change of an existing table; adding a table does not change it.
pub const STORE_SCHEMA: u32 = 1;
/// The named tables of this layout with their per-table layout versions,
/// recorded in `meta` under `layout/<name>`.
///
/// A later layout (the macOS
/// design, 15.3) appends tables here: [`TrustStore::open`] creates the
/// missing ones and leaves tables it does not know untouched, so no existing
/// table is migrated.
pub const TABLES: [(&str, u32); 10] = [
    ("meta", 1),
    ("prov", 1),
    ("by_sha", 1),
    ("pkg", 1),
    ("pkgfile", 1),
    ("pkg_script", 1),
    ("gov_written", 1),
    ("prev", 1),
    ("allow", 1),
    ("created", 1),
];
const META_FS_NEXT: &[u8] = b"fs_stable_next";
const META_FS_STABLE_PREFIX: &str = "fs_stable/";

fn stable_fs_key(uuid: [u8; 16], subvol: u64, device: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut key = String::from(META_FS_STABLE_PREFIX);
    for b in uuid {
        let _ = write!(key, "{b:02x}");
    }
    let _ = write!(key, "/{subvol}/");
    for b in device {
        let _ = write!(key, "{b:02x}");
    }
    key
}

/// The saved filesystem table with the boot it belongs to (audit S14).
#[derive(Debug, Default, serde::Serialize, serde::Deserialize)]
struct FsTableRecord {
    boot_id: Option<String>,
    entries: Vec<(u64, crate::key::FsEntry)>,
    retired: Vec<u32>,
}

/// The current boot id (`/proc/sys/kernel/random/boot_id` on Linux; `None`
/// elsewhere).
fn boot_id() -> Option<String> {
    if cfg!(target_os = "linux") {
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .ok()
            .map(|s| s.trim().to_owned())
    } else {
        None
    }
}

/// The tree id reported for a `gov_written` value that does not decode.
pub const GOV_WRITTEN_UNKNOWN_TREE: u64 = u64::MAX;
/// Room for tables added by later layouts.
const MAX_DBS: u32 = 64;
const WRITE_QUEUE: usize = 64;
const DAY_MS: i64 = 86_400_000;
/// Journal records untouched for this long are pruned (design 1.3 `created`).
pub const CREATED_RETENTION_MS: i64 = 30 * DAY_MS;

const META_SCHEMA: &[u8] = b"schema";
const META_BASELINE: &[u8] = b"baseline";
const META_SET_VERSION: &[u8] = b"set_version";
const META_FS_TABLE: &[u8] = b"fs_table";
const META_LAYOUT_PREFIX: &str = "layout/";

/// Capacities of the bounded databases (design 1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreLimits {
    pub prov: u64,
    pub gov_written: u64,
    pub prev: u64,
    /// The creation journal (design 3.9).
    pub created: u64,
}

impl Default for StoreLimits {
    fn default() -> Self {
        Self {
            prov: 2_000_000,
            gov_written: 4_000_000,
            prev: 1_000_000,
            created: 1_000_000,
        }
    }
}

/// The databases of the environment.
#[derive(Debug, Clone, Copy)]
pub struct Dbs {
    pub meta: Db,
    pub prov: Db,
    pub by_sha: Db,
    pub pkg: Db,
    pub pkgfile: Db,
    pub pkg_script: Db,
    pub gov_written: Db,
    pub prev: Db,
    pub allow: Db,
    pub created: Db,
}

/// A store failure.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("trust store: {0}")]
    Heed(#[from] heed::Error),
    #[error("trust store directory: {0}")]
    Io(#[from] std::io::Error),
    #[error("a trust record could not be encoded")]
    Encode,
    #[error("the trust store writer has stopped")]
    Closed,
    #[error("the trust store map cannot grow further")]
    MapLimit,
    /// The store directory or its LMDB files belong to another user or are
    /// writable by others; nothing is read (audit M2).
    #[error("the trust store is not private to this user: {detail}")]
    Ownership { detail: String },
    /// The saved filesystem table belongs to another boot (audit S14).
    #[error("the saved filesystem table is from another boot; the service must calibrate again")]
    FsTableOtherBoot,
    /// The schema value is malformed, or missing from a store that holds
    /// records; nothing is read (audit M4).
    #[error("the trust store schema is missing or malformed")]
    BadSchema,
    /// The store was written by a newer layout of an existing table; it is
    /// not read (every identity stays `untrusted`, fail-safe).
    #[error("the trust store has schema {found}, newer than {STORE_SCHEMA}")]
    NewerSchema { found: u32 },
}

impl StoreError {
    /// The kind of the underlying I/O error, if any.
    pub fn io_kind(&self) -> Option<std::io::ErrorKind> {
        match self {
            Self::Io(e) | Self::Heed(heed::Error::Io(e)) => Some(e.kind()),
            _ => None,
        }
    }
}

impl From<crate::provenance::RecordError> for StoreError {
    fn from(_: crate::provenance::RecordError) -> Self {
        Self::Encode
    }
}

/// Outcome of recording a governed write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GovWrittenInsert {
    Recorded,
    /// The table is full: re-admission by digest stops for every object and
    /// ATTENTION NEEDED is raised (fail-safe, M9).
    Full,
}

type Job = Box<dyn FnOnce(&Env, &Dbs, &RwLock<()>) + Send>;

/// The trust store.
pub struct TrustStore {
    env: Env,
    dbs: Dbs,
    limits: StoreLimits,
    /// Held shared by every read transaction and exclusively by the writer
    /// while it grows the map (LMDB forbids a resize with live transactions).
    gate: Arc<RwLock<()>>,
    jobs: Option<SyncSender<Job>>,
    writer: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for TrustStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustStore")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl TrustStore {
    /// Opens (creating when absent) the store in `dir` with the design
    /// capacities. The directory is created with mode 0700.
    pub fn open(dir: &Path) -> Result<Self, StoreError> {
        Self::open_with_limits(dir, StoreLimits::default())
    }

    /// Opens the store with other capacities (tests).
    pub fn open_with_limits(dir: &Path, limits: StoreLimits) -> Result<Self, StoreError> {
        create_private_dir(dir)?;
        let env = crate::sys::open_env(dir, INITIAL_MAP_SIZE, MAX_DBS)?;
        let mut wtxn = env.write_txn()?;
        let mut create = |name: &str| env.create_database::<Bytes, Bytes>(&mut wtxn, Some(name));
        let dbs = Dbs {
            meta: create("meta")?,
            prov: create("prov")?,
            by_sha: create("by_sha")?,
            pkg: create("pkg")?,
            pkgfile: create("pkgfile")?,
            pkg_script: create("pkg_script")?,
            gov_written: create("gov_written")?,
            prev: create("prev")?,
            allow: create("allow")?,
            created: create("created")?,
        };
        // A fresh environment gets the schema; a malformed value, or a store
        // that holds records but no schema, is refused (audit M4).
        let schema = dbs.meta.get(&wtxn, META_SCHEMA)?.map(<[u8]>::to_vec);
        match schema {
            None => {
                let tables = [
                    dbs.prov,
                    dbs.by_sha,
                    dbs.pkg,
                    dbs.pkgfile,
                    dbs.pkg_script,
                    dbs.gov_written,
                    dbs.prev,
                    dbs.allow,
                    dbs.created,
                ];
                for table in tables {
                    if table.len(&wtxn)? != 0 {
                        return Err(StoreError::BadSchema);
                    }
                }
                dbs.meta.put(&mut wtxn, META_SCHEMA, &STORE_SCHEMA.to_be_bytes())?;
            }
            Some(bytes) => {
                let found = <[u8; 4]>::try_from(bytes.as_slice())
                    .map(u32::from_be_bytes)
                    .map_err(|_| StoreError::BadSchema)?;
                if found == 0 {
                    return Err(StoreError::BadSchema);
                }
                if found > STORE_SCHEMA {
                    return Err(StoreError::NewerSchema { found });
                }
            }
        }
        for (name, version) in TABLES {
            let key = format!("{META_LAYOUT_PREFIX}{name}");
            if dbs.meta.get(&wtxn, key.as_bytes())?.is_none() {
                dbs.meta.put(&mut wtxn, key.as_bytes(), &version.to_be_bytes())?;
            }
        }
        wtxn.commit()?;

        let gate = Arc::new(RwLock::new(()));
        let (tx, rx) = sync_channel::<Job>(WRITE_QUEUE);
        let writer_env = env.clone();
        let writer_gate = Arc::clone(&gate);
        let writer = std::thread::Builder::new()
            .name("prx-sd-trust-writer".into())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    job(&writer_env, &dbs, &writer_gate);
                }
            })?;
        Ok(Self {
            env,
            dbs,
            limits,
            gate,
            jobs: Some(tx),
            writer: Some(writer),
        })
    }

    pub const fn limits(&self) -> StoreLimits {
        self.limits
    }

    /// Runs `f` in a read transaction. Readers never wait for the writer.
    pub fn read<R>(&self, f: impl FnOnce(&RoTxn<'_>, &Dbs) -> Result<R, StoreError>) -> Result<R, StoreError> {
        {
            let _gate = self.gate.read();
            match self.env.read_txn() {
                Ok(rtxn) => return f(&rtxn, &self.dbs),
                Err(err) if !is_map_resized(&err) => return Err(err.into()),
                Err(_) => {}
            }
        }
        // Another process grew the map (audit S11): adopt its size on the
        // writer thread, where no transaction of this process is active, and
        // retry once.
        self.write(|_, _| Ok(()))?;
        let _gate = self.gate.read();
        let rtxn = self.env.read_txn()?;
        f(&rtxn, &self.dbs)
    }

    /// Runs `f` in a write transaction on the writer thread and waits for
    /// its result. When the map is full the writer grows it and runs `f`
    /// again, so `f` must be repeatable.
    pub fn write<R, F>(&self, f: F) -> Result<R, StoreError>
    where
        R: Send + 'static,
        F: FnMut(&mut RwTxn<'_>, &Dbs) -> Result<R, StoreError> + Send + 'static,
    {
        let (tx, rx) = sync_channel(1);
        let mut f = f;
        let job: Job = Box::new(move |env, dbs, gate| {
            let result = run_write(env, dbs, gate, &mut f);
            let _ = tx.send(result);
        });
        self.jobs
            .as_ref()
            .ok_or(StoreError::Closed)?
            .send(job)
            .map_err(|_| StoreError::Closed)?;
        rx.recv().map_err(|_| StoreError::Closed)?
    }

    // ---- prov ----------------------------------------------------------

    /// The provenance record of `id`; `None` when absent or unreadable
    /// (unknown schema), which makes the identity untrusted.
    pub fn provenance(&self, id: &IdentityKey) -> Result<Option<Provenance>, StoreError> {
        self.read(|r, d| Ok(d.prov.get(r, &id.to_bytes())?.and_then(Provenance::decode)))
    }

    /// Stores the record of `id`, then evicts when `prov` is over capacity.
    pub fn put_provenance(&self, id: IdentityKey, prov: &Provenance) -> Result<(), StoreError> {
        let bytes = prov.encode()?;
        let cap = self.limits.prov;
        let now = crate::now_ms();
        self.write(move |w, d| {
            d.prov.put(w, &id.to_bytes(), &bytes)?;
            evict_prov(w, d, cap, now)
        })
    }

    /// Stores many records in one transaction (the baseline, the package
    /// indexer).
    pub fn put_provenance_batch(&self, items: &[(IdentityKey, Provenance)]) -> Result<(), StoreError> {
        let mut encoded = Vec::with_capacity(items.len());
        for (id, prov) in items {
            encoded.push((id.to_bytes(), prov.encode()?));
        }
        let cap = self.limits.prov;
        let now = crate::now_ms();
        self.write(move |w, d| {
            for (key, value) in &encoded {
                d.prov.put(w, key, value)?;
            }
            evict_prov(w, d, cap, now)
        })
    }

    /// Changes the record of `id` in one transaction; `f` gets the current
    /// record and returns the new one (`None` deletes).
    pub fn update_provenance<F>(&self, id: IdentityKey, f: F) -> Result<Option<Provenance>, StoreError>
    where
        F: Fn(Option<Provenance>) -> Option<Provenance> + Send + 'static,
    {
        self.write(move |w, d| {
            let key = id.to_bytes();
            let current = d.prov.get(w, &key)?.and_then(Provenance::decode);
            let next = f(current);
            match &next {
                Some(prov) => d.prov.put(w, &key, &prov.encode()?)?,
                None => {
                    d.prov.delete(w, &key)?;
                }
            }
            Ok(next)
        })
    }

    /// Sets the write generation of existing records in one transaction:
    /// the service's kernel fill (TR-7, G1), whose kernel entry for an
    /// identity loaded again (after a reboot, or after the entry was gone)
    /// carries the generation of that load, so later lookups compare with
    /// it. A record that is gone or no longer decodes is skipped. Returns
    /// how many records changed.
    pub fn set_write_generations(&self, items: Vec<(IdentityKey, u64)>) -> Result<u64, StoreError> {
        self.write(move |w, d| {
            let mut changed = 0;
            for (id, generation) in &items {
                let key = id.to_bytes();
                let Some(mut prov) = d.prov.get(w, &key)?.and_then(Provenance::decode) else {
                    continue;
                };
                if prov.write_gen == Some(*generation) {
                    continue;
                }
                prov.write_gen = Some(*generation);
                d.prov.put(w, &key, &prov.encode()?)?;
                changed += 1;
            }
            Ok(changed)
        })
    }

    /// Every readable record, in key order, up to `limit`.
    pub fn provenance_records(&self, limit: usize) -> Result<Vec<(IdentityKey, Provenance)>, StoreError> {
        self.read(|r, d| {
            let mut out = Vec::new();
            for entry in d.prov.iter(r)? {
                if out.len() >= limit {
                    break;
                }
                let (key, value) = entry?;
                if let (Some(id), Some(prov)) = (IdentityKey::from_bytes(key), Provenance::decode(value)) {
                    out.push((id, prov));
                }
            }
            Ok(out)
        })
    }

    /// Calls `f` with every readable record, in key order, inside one read
    /// transaction (the service's kernel fill, design 1.10). `f` must not
    /// use the store: a second transaction on the same thread fails.
    pub fn for_each_provenance(&self, mut f: impl FnMut(IdentityKey, Provenance)) -> Result<(), StoreError> {
        self.read(|r, d| {
            for entry in d.prov.iter(r)? {
                let (key, value) = entry?;
                if let (Some(id), Some(prov)) = (IdentityKey::from_bytes(key), Provenance::decode(value)) {
                    f(id, prov);
                }
            }
            Ok(())
        })
    }

    /// Records of identities of `obj` (any change time and size).
    pub fn provenance_of_object(&self, obj: ObjKey) -> Result<Vec<(IdentityKey, Provenance)>, StoreError> {
        self.read(|r, d| {
            let mut out = Vec::new();
            let prefix = obj.to_bytes();
            for entry in d.prov.prefix_iter(r, &prefix)? {
                let (key, value) = entry?;
                if let (Some(id), Some(prov)) = (IdentityKey::from_bytes(key), Provenance::decode(value)) {
                    out.push((id, prov));
                }
            }
            Ok(out)
        })
    }

    pub fn provenance_count(&self) -> Result<u64, StoreError> {
        self.read(|r, d| Ok(d.prov.len(r)?))
    }

    // ---- gov_written -----------------------------------------------------

    /// The governed write recorded for `obj`. Decided by the presence of the
    /// key (audit M3): a value that does not decode (another schema, a later
    /// layout, corruption) still counts as governed-written, by an unknown
    /// tree ([`GOV_WRITTEN_UNKNOWN_TREE`]) at time 0.
    pub fn gov_written(&self, obj: ObjKey) -> Result<Option<GovWritten>, StoreError> {
        self.read(|r, d| {
            Ok(d.gov_written.get(r, &obj.to_bytes())?.map(|v| {
                records::decode(v).unwrap_or(GovWritten {
                    tree_id: GOV_WRITTEN_UNKNOWN_TREE,
                    at_ms: 0,
                })
            }))
        })
    }

    /// Records a governed write of `obj` (TR-7). Never evicts.
    pub fn record_gov_written(&self, obj: ObjKey, rec: GovWritten) -> Result<GovWrittenInsert, StoreError> {
        let value = records::encode(&rec).ok_or(StoreError::Encode)?;
        let cap = self.limits.gov_written;
        self.write(move |w, d| {
            let key = obj.to_bytes();
            if d.gov_written.get(w, &key)?.is_none() && d.gov_written.len(w)? >= cap {
                return Ok(GovWrittenInsert::Full);
            }
            d.gov_written.put(w, &key, &value)?;
            Ok(GovWrittenInsert::Recorded)
        })
    }

    /// Drops the record of an object whose last link is gone (`nlink == 0`).
    pub fn remove_gov_written(&self, obj: ObjKey) -> Result<(), StoreError> {
        self.write(move |w, d| {
            d.gov_written.delete(w, &obj.to_bytes())?;
            Ok(())
        })
    }

    /// The table is at capacity: no object is re-admitted by digest.
    pub fn gov_written_full(&self) -> Result<bool, StoreError> {
        let cap = self.limits.gov_written;
        self.read(|r, d| Ok(d.gov_written.len(r)? >= cap))
    }

    // ---- pkg, pkgfile, pkg_script ------------------------------------

    pub fn pkg(&self, obj: ObjKey) -> Result<Option<PkgRecord>, StoreError> {
        self.read(|r, d| Ok(d.pkg.get(r, &obj.to_bytes())?.and_then(records::decode)))
    }

    pub fn put_pkg_batch(&self, items: &[(ObjKey, PkgRecord)]) -> Result<(), StoreError> {
        let mut encoded = Vec::with_capacity(items.len());
        for (obj, rec) in items {
            encoded.push((obj.to_bytes(), records::encode(rec).ok_or(StoreError::Encode)?));
        }
        self.write(move |w, d| {
            for (key, value) in &encoded {
                d.pkg.put(w, key, value)?;
            }
            Ok(())
        })
    }

    /// Every (package, version, architecture) the `pkg` table holds with a
    /// signed origin that was established (a package recorded without one
    /// must establish it again on every change).
    pub fn package_versions(&self) -> Result<std::collections::HashSet<(String, String, String)>, StoreError> {
        self.read(|r, d| {
            let mut out = std::collections::HashSet::new();
            for entry in d.pkg.iter(r)? {
                let (_, value) = entry?;
                if let Some(rec) = records::decode::<PkgRecord>(value)
                    && rec.signed_origin
                {
                    out.insert((
                        rec.package.as_str().to_owned(),
                        rec.version.as_str().to_owned(),
                        rec.arch.as_str().to_owned(),
                    ));
                }
            }
            Ok(out)
        })
    }

    pub fn pkgfile(&self, obj: ObjKey) -> Result<Option<PkgFileRecord>, StoreError> {
        self.read(|r, d| Ok(d.pkgfile.get(r, &obj.to_bytes())?.and_then(records::decode)))
    }

    pub fn put_pkgfile(&self, obj: ObjKey, rec: &PkgFileRecord) -> Result<(), StoreError> {
        let value = records::encode(rec).ok_or(StoreError::Encode)?;
        self.write(move |w, d| {
            d.pkgfile.put(w, &obj.to_bytes(), &value)?;
            Ok(())
        })
    }

    /// The `pkgfile` record of `id`, only while the object still has the
    /// verified identity (audit S5).
    pub fn pkgfile_for(&self, id: IdentityKey) -> Result<Option<PkgFileRecord>, StoreError> {
        Ok(self
            .pkgfile(id.obj)?
            .filter(|r| r.ctime_ns == id.ctime_ns && r.size == id.size))
    }

    /// Removes `pkg` rows of `managers` whose (manager, package, version,
    /// architecture) is not in `installed`, so that only installed packages
    /// count as known (audit M6). Returns how many rows were removed.
    pub fn prune_pkg(
        &self,
        managers: std::collections::HashSet<crate::provenance::PkgManager>,
        installed: std::collections::HashSet<(crate::provenance::PkgManager, String, String, String)>,
    ) -> Result<u64, StoreError> {
        self.write(move |w, d| {
            let mut stale = Vec::new();
            for entry in d.pkg.iter(w)? {
                let (key, value) = entry?;
                let Some(rec) = records::decode::<PkgRecord>(value) else {
                    // Unreadable rows never count as known; drop them.
                    stale.push(key.to_vec());
                    continue;
                };
                let id = (
                    rec.manager,
                    rec.package.as_str().to_owned(),
                    rec.version.as_str().to_owned(),
                    rec.arch.as_str().to_owned(),
                );
                if managers.contains(&rec.manager) && !installed.contains(&id) {
                    stale.push(key.to_vec());
                }
            }
            let mut removed = 0;
            for key in stale {
                if d.pkg.delete(w, &key)? {
                    removed += 1;
                }
            }
            Ok(removed)
        })
    }

    /// Removes a package file record (any write to the object, R2-7).
    pub fn remove_pkgfile(&self, obj: ObjKey) -> Result<(), StoreError> {
        self.write(move |w, d| {
            d.pkgfile.delete(w, &obj.to_bytes())?;
            Ok(())
        })
    }

    pub fn pkg_script(&self, sha: Sha256) -> Result<Option<PkgScriptRecord>, StoreError> {
        self.read(|r, d| Ok(d.pkg_script.get(r, &sha.0)?.and_then(records::decode)))
    }

    /// Records script hashes. An `untrusted` record is never replaced by a
    /// signed one for the same hash (X-12).
    pub fn put_pkg_scripts(&self, items: Vec<(Sha256, PkgScriptRecord)>) -> Result<(), StoreError> {
        self.write(move |w, d| {
            for (sha, rec) in &items {
                // An existing record that does not decode counts as
                // `untrusted` (audit M3): never replaced by a signed one.
                let current_untrusted = d
                    .pkg_script
                    .get(w, &sha.0)?
                    .is_some_and(|v| records::decode::<PkgScriptRecord>(v).is_none_or(|c| !c.signed_origin));
                if current_untrusted && rec.signed_origin {
                    continue;
                }
                d.pkg_script
                    .put(w, &sha.0, &records::encode(rec).ok_or(StoreError::Encode)?)?;
            }
            Ok(())
        })
    }

    // ---- prev -------------------------------------------------------------

    pub fn prevalence(&self, sha: Sha256) -> Result<Option<Prevalence>, StoreError> {
        self.read(|r, d| Ok(d.prev.get(r, &sha.0)?.and_then(records::decode)))
    }

    /// Records one sighting of content `sha` at `path`.
    pub fn record_sighting(
        &self,
        sha: Sha256,
        path: &Path,
        verdict: Option<Verdict>,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let shown: BoundedPath<512> = BoundedPath::sanitised(path);
        let cap = self.limits.prev;
        self.write(move |w, d| {
            let mut rec: Prevalence = d
                .prev
                .get(w, &sha.0)?
                .and_then(records::decode)
                .unwrap_or_else(|| Prevalence {
                    first_seen_ms: now_ms,
                    last_seen_ms: now_ms,
                    count: 0,
                    paths: crate::bounded::BoundedVec::new(),
                    last_verdict: None,
                });
            rec.last_seen_ms = now_ms;
            rec.count = rec.count.saturating_add(1);
            if !rec.paths.iter().any(|p| p == &shown) {
                rec.paths.push_evicting_oldest(shown.clone());
            }
            if verdict.is_some() {
                rec.last_verdict = verdict;
            }
            d.prev
                .put(w, &sha.0, &records::encode(&rec).ok_or(StoreError::Encode)?)?;
            evict_prev(w, d, cap)
        })
    }

    // ---- by_sha -----------------------------------------------------------

    pub fn by_sha(&self, sha: Sha256) -> Result<Option<ByShaRecord>, StoreError> {
        self.read(|r, d| Ok(d.by_sha.get(r, &sha.0)?.and_then(records::decode)))
    }

    /// Replaces `by_sha` with the trusted classes of `prov` records that
    /// carry a digest.
    pub fn rebuild_by_sha(&self) -> Result<u64, StoreError> {
        self.write(|w, d| {
            d.by_sha.clear(w)?;
            let mut entries = Vec::new();
            for entry in d.prov.iter(w)? {
                let (_, value) = entry?;
                let Some(prov) = Provenance::decode(value) else {
                    continue;
                };
                let (Some(sha), true) = (prov.sha256, prov.trust.is_trusted()) else {
                    continue;
                };
                let list_version = match prov.signer {
                    crate::provenance::Signer::SignedAllowlist { list_version, .. } => list_version,
                    _ => 0,
                };
                entries.push((
                    sha,
                    ByShaRecord {
                        class: prov.trust,
                        list_version,
                    },
                ));
            }
            let count = entries.len() as u64;
            for (sha, rec) in entries {
                d.by_sha
                    .put(w, &sha.0, &records::encode(&rec).ok_or(StoreError::Encode)?)?;
            }
            Ok(count)
        })
    }

    // ---- created (creation journal, design 3.9) ----------------------------

    /// The creation record of `obj`; `None` when absent or unreadable.
    pub fn created(&self, obj: ObjKey) -> Result<Option<CreationRecord>, StoreError> {
        self.read(|r, d| Ok(d.created.get(r, &obj.to_bytes())?.and_then(records::decode)))
    }

    /// Changes the creation record of `obj` in one transaction; `f` gets the
    /// current record and returns the new one (`None` deletes, or keeps
    /// nothing when there was none). Evicts the least recently touched
    /// records when the journal is over capacity.
    pub fn update_created<F, R>(&self, obj: ObjKey, f: F) -> Result<R, StoreError>
    where
        F: Fn(Option<CreationRecord>) -> (Option<CreationRecord>, R) + Send + 'static,
        R: Send + 'static,
    {
        let cap = self.limits.created;
        self.write(move |w, d| {
            let key = obj.to_bytes();
            let current = d.created.get(w, &key)?.and_then(records::decode::<CreationRecord>);
            let had = current.is_some();
            let (next, out) = f(current);
            match next {
                Some(rec) => {
                    d.created
                        .put(w, &key, &records::encode(&rec).ok_or(StoreError::Encode)?)?;
                    if !had {
                        evict_created(w, d, cap)?;
                    }
                }
                None if had => {
                    d.created.delete(w, &key)?;
                }
                None => {}
            }
            Ok(out)
        })
    }

    /// Removes journal records not touched for [`CREATED_RETENTION_MS`]
    /// (30 days) and records that do not decode; returns how many.
    pub fn prune_created(&self, now_ms: i64) -> Result<u64, StoreError> {
        self.write(move |w, d| {
            let mut stale = Vec::new();
            for entry in d.created.iter(w)? {
                let (key, value) = entry?;
                let expired = records::decode::<CreationRecord>(value)
                    .is_none_or(|r| now_ms.saturating_sub(r.touched_ms) >= CREATED_RETENTION_MS);
                if expired {
                    stale.push(key.to_vec());
                }
            }
            for key in &stale {
                d.created.delete(w, key)?;
            }
            Ok(stale.len() as u64)
        })
    }

    pub fn created_count(&self) -> Result<u64, StoreError> {
        self.read(|r, d| Ok(d.created.len(r)?))
    }

    // ---- allow ------------------------------------------------------------

    pub fn allow(&self, id: &IdentityKey, uid: u32) -> Result<Option<AllowGrant>, StoreError> {
        self.read(|r, d| Ok(d.allow.get(r, &allow_key(id, uid))?.and_then(records::decode)))
    }

    pub fn put_allow(&self, id: IdentityKey, uid: u32, grant: &AllowGrant) -> Result<(), StoreError> {
        let value = records::encode(grant).ok_or(StoreError::Encode)?;
        self.write(move |w, d| {
            d.allow.put(w, &allow_key(&id, uid), &value)?;
            Ok(())
        })
    }

    /// Removes the grant of `uid` for `id`, or every grant for `id` when
    /// `uid` is `None`. Returns how many were removed.
    pub fn remove_allow(&self, id: IdentityKey, uid: Option<u32>) -> Result<u64, StoreError> {
        self.write(move |w, d| {
            let keys: Vec<Vec<u8>> = if let Some(uid) = uid {
                vec![allow_key(&id, uid).to_vec()]
            } else {
                let mut keys = Vec::new();
                for entry in d.allow.prefix_iter(w, &id.to_bytes())? {
                    keys.push(entry?.0.to_vec());
                }
                keys
            };
            let mut removed = 0;
            for key in keys {
                if d.allow.delete(w, &key)? {
                    removed += 1;
                }
            }
            Ok(removed)
        })
    }

    /// Every grant, up to `limit`.
    pub fn grants(&self, limit: usize) -> Result<Vec<(IdentityKey, u32, AllowGrant)>, StoreError> {
        self.read(|r, d| {
            let mut out = Vec::new();
            for entry in d.allow.iter(r)? {
                if out.len() >= limit {
                    break;
                }
                let (key, value) = entry?;
                let Some((id_bytes, uid_bytes)) = key.split_at_checked(IDENTITY_KEY_LEN) else {
                    continue;
                };
                let (Some(id), Ok(uid), Some(grant)) = (
                    IdentityKey::from_bytes(id_bytes),
                    <[u8; 4]>::try_from(uid_bytes),
                    records::decode::<AllowGrant>(value),
                ) else {
                    continue;
                };
                out.push((id, u32::from_be_bytes(uid), grant));
            }
            Ok(out)
        })
    }

    // ---- meta -------------------------------------------------------------

    pub fn schema(&self) -> Result<Option<u32>, StoreError> {
        self.read(|r, d| {
            Ok(d.meta
                .get(r, META_SCHEMA)?
                .and_then(|b| <[u8; 4]>::try_from(b).ok())
                .map(u32::from_be_bytes))
        })
    }

    /// The filesystem table the service saved from the kernel calibration
    /// in this boot (B0-L2); empty when the service has not calibrated yet.
    /// A table saved in another boot is refused (audit S14): device and
    /// runtime filesystem numbers do not survive a reboot.
    pub fn fs_table(&self) -> Result<crate::key::FsTable, StoreError> {
        let record: Option<FsTableRecord> =
            self.read(|r, d| Ok(d.meta.get(r, META_FS_TABLE)?.and_then(records::decode)))?;
        let Some(record) = record else {
            return Ok(crate::key::FsTable::new());
        };
        if record.boot_id != boot_id() {
            return Err(StoreError::FsTableOtherBoot);
        }
        Ok(crate::key::FsTable::with_entries(&record.entries, &record.retired))
    }

    /// Saves the calibrated filesystem table with the current boot id (the
    /// service, after each calibration and each retirement).
    pub fn put_fs_table(&self, table: &crate::key::FsTable) -> Result<(), StoreError> {
        let record = FsTableRecord {
            boot_id: boot_id(),
            entries: table.entries(),
            retired: table.retired(),
        };
        let value = records::encode(&record).ok_or(StoreError::Encode)?;
        self.write(move |w, d| {
            d.meta.put(w, META_FS_TABLE, &value)?;
            Ok(())
        })
    }

    /// The persistent number of filesystem `uuid` (and btrfs `subvol`) on
    /// the device with identity `device` ([`crate::devid`]), assigned on
    /// first sight from a counter that never goes back, so a number never
    /// names two filesystems (revision 6.1, G4). The device identity is
    /// recorded with the UUID in the key: the same UUID on another device
    /// (a clone, a snapshot) gets another number, so trust recorded on one
    /// device is never applied on another (B0-L2 re-audit G-R2-2).
    pub fn stable_fs_id(&self, uuid: [u8; 16], subvol: u64, device: &[u8; 32]) -> Result<u32, StoreError> {
        let key = stable_fs_key(uuid, subvol, device);
        if let Some(found) = self.read(|r, d| Ok(d.meta.get(r, key.as_bytes())?.map(<[u8]>::to_vec)))? {
            return <[u8; 4]>::try_from(found.as_slice())
                .map(u32::from_be_bytes)
                .map_err(|_| StoreError::BadSchema);
        }
        self.write(move |w, d| {
            if let Some(found) = d.meta.get(w, key.as_bytes())? {
                return <[u8; 4]>::try_from(found)
                    .map(u32::from_be_bytes)
                    .map_err(|_| StoreError::BadSchema);
            }
            let next = match d.meta.get(w, META_FS_NEXT)? {
                Some(b) => <[u8; 4]>::try_from(b)
                    .map(u32::from_be_bytes)
                    .map_err(|_| StoreError::BadSchema)?,
                None => 1,
            };
            let after = next.checked_add(1).ok_or(StoreError::MapLimit)?;
            d.meta.put(w, key.as_bytes(), &next.to_be_bytes())?;
            d.meta.put(w, META_FS_NEXT, &after.to_be_bytes())?;
            Ok(next)
        })
    }

    /// The layout version recorded for table `name`.
    pub fn table_layout(&self, name: &str) -> Result<Option<u32>, StoreError> {
        let key = format!("{META_LAYOUT_PREFIX}{name}");
        self.read(|r, d| {
            Ok(d.meta
                .get(r, key.as_bytes())?
                .and_then(|b| <[u8; 4]>::try_from(b).ok())
                .map(u32::from_be_bytes))
        })
    }

    pub fn baseline(&self) -> Result<Option<BaselineRecord>, StoreError> {
        self.read(|r, d| Ok(d.meta.get(r, META_BASELINE)?.and_then(records::decode)))
    }

    pub fn put_baseline(&self, rec: BaselineRecord) -> Result<(), StoreError> {
        let value = records::encode(&rec).ok_or(StoreError::Encode)?;
        self.write(move |w, d| {
            d.meta.put(w, META_BASELINE, &value)?;
            Ok(())
        })
    }

    /// The serial of the last accepted `trust-data` set (anti-rollback).
    pub fn set_version(&self) -> Result<Option<u64>, StoreError> {
        self.read(|r, d| {
            Ok(d.meta
                .get(r, META_SET_VERSION)?
                .and_then(|b| <[u8; 8]>::try_from(b).ok())
                .map(u64::from_be_bytes))
        })
    }

    /// Raises the recorded set serial; never lowers it.
    pub fn raise_set_version(&self, serial: u64) -> Result<u64, StoreError> {
        self.write(move |w, d| {
            let current = d
                .meta
                .get(w, META_SET_VERSION)?
                .and_then(|b| <[u8; 8]>::try_from(b).ok())
                .map_or(0, u64::from_be_bytes);
            let next = current.max(serial);
            d.meta.put(w, META_SET_VERSION, &next.to_be_bytes())?;
            Ok(next)
        })
    }
}

impl Drop for TrustStore {
    fn drop(&mut self) {
        drop(self.jobs.take());
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
    }
}

fn allow_key(id: &IdentityKey, uid: u32) -> [u8; IDENTITY_KEY_LEN + 4] {
    let mut out = [0u8; IDENTITY_KEY_LEN + 4];
    for (dst, src) in out.iter_mut().zip(id.to_bytes().iter().chain(uid.to_be_bytes().iter())) {
        *dst = *src;
    }
    out
}

const fn is_map_full(err: &StoreError) -> bool {
    matches!(err, StoreError::Heed(heed::Error::Mdb(MdbError::MapFull)))
}

fn run_write<R>(
    env: &Env,
    dbs: &Dbs,
    gate: &RwLock<()>,
    f: &mut dyn FnMut(&mut RwTxn<'_>, &Dbs) -> Result<R, StoreError>,
) -> Result<R, StoreError> {
    let mut adopted = false;
    loop {
        let mut wtxn = match env.write_txn() {
            Ok(wtxn) => wtxn,
            Err(err) if is_map_resized(&err) && !adopted => {
                // Another process grew the map: adopt the new size (0 keeps
                // the size LMDB found in the file) and retry once.
                adopted = true;
                let _exclusive = gate.write();
                crate::sys::resize(env, 0)?;
                continue;
            }
            Err(err) => return Err(err.into()),
        };
        let outcome = f(&mut wtxn, dbs).and_then(|r| wtxn.commit().map(|()| r).map_err(StoreError::from));
        match outcome {
            Err(err) if is_map_full(&err) => grow(env, gate)?,
            other => return other,
        }
    }
}

const fn is_map_resized(err: &heed::Error) -> bool {
    matches!(err, heed::Error::Mdb(MdbError::MapResized))
}

fn grow(env: &Env, gate: &RwLock<()>) -> Result<(), StoreError> {
    let current = env.info().map_size;
    let next = current.saturating_mul(2);
    if next > MAX_MAP_SIZE {
        return Err(StoreError::MapLimit);
    }
    let _exclusive = gate.write();
    crate::sys::resize(env, next)?;
    Ok(())
}

/// Evicts `prov` records down to 95% of `cap` when it is over `cap`
/// (design 1.3): unreadable records first, then identities gone for 30 days
/// and never executed, then other gone identities, oldest first; live
/// identities without answers last, oldest first seen first. A live identity
/// with remembered answers is never evicted.
fn evict_prov(w: &mut RwTxn<'_>, d: &Dbs, cap: u64, now_ms: i64) -> Result<(), StoreError> {
    let len = d.prov.len(w)?;
    if len <= cap {
        return Ok(());
    }
    let target = cap.saturating_sub(cap / 20);
    let mut need = usize::try_from(len.saturating_sub(target)).unwrap_or(usize::MAX);
    // (rank, age key, record key): lower rank goes first.
    let mut candidates: Vec<(u8, i64, Vec<u8>)> = Vec::new();
    for entry in d.prov.iter(w)? {
        let (key, value) = entry?;
        let candidate = Provenance::decode(value).map_or(Some((0, i64::MIN)), |p| match p.gone_since_ms {
            Some(gone) if !p.executed && now_ms.saturating_sub(gone) >= 30 * DAY_MS => Some((1, gone)),
            Some(gone) => Some((2, gone)),
            None if p.answers.is_empty() => Some((3, p.first_seen_ms)),
            None => None,
        });
        if let Some((rank, age)) = candidate {
            candidates.push((rank, age, key.to_vec()));
        }
    }
    candidates.sort_unstable_by_key(|a| (a.0, a.1));
    for (_, _, key) in candidates {
        if need == 0 {
            break;
        }
        if d.prov.delete(w, &key)? {
            need -= 1;
        }
    }
    Ok(())
}

/// Evicts the least recently seen `prev` records down to 95% of `cap`.
/// Evicts the least recently touched journal records down to 95 % of `cap`
/// (design 1.3 `created`: LRU). Losing a record only makes the object's
/// origin `Unknown`; the trust facts live in `gov_written`.
fn evict_created(w: &mut RwTxn<'_>, d: &Dbs, cap: u64) -> Result<(), StoreError> {
    let len = d.created.len(w)?;
    if len <= cap {
        return Ok(());
    }
    let target = cap.saturating_sub(cap / 20);
    let need = usize::try_from(len.saturating_sub(target)).unwrap_or(usize::MAX);
    let mut by_age: Vec<(i64, Vec<u8>)> = Vec::new();
    for entry in d.created.iter(w)? {
        let (key, value) = entry?;
        let touched = records::decode::<CreationRecord>(value).map_or(i64::MIN, |r| r.touched_ms);
        by_age.push((touched, key.to_vec()));
    }
    by_age.sort_unstable_by_key(|(touched, _)| *touched);
    for (_, key) in by_age.into_iter().take(need) {
        d.created.delete(w, &key)?;
    }
    Ok(())
}

fn evict_prev(w: &mut RwTxn<'_>, d: &Dbs, cap: u64) -> Result<(), StoreError> {
    let len = d.prev.len(w)?;
    if len <= cap {
        return Ok(());
    }
    let target = cap.saturating_sub(cap / 20);
    let need = usize::try_from(len.saturating_sub(target)).unwrap_or(usize::MAX);
    let mut by_age: Vec<(i64, Vec<u8>)> = Vec::new();
    for entry in d.prev.iter(w)? {
        let (key, value) = entry?;
        let seen = records::decode::<Prevalence>(value).map_or(i64::MIN, |p| p.last_seen_ms);
        by_age.push((seen, key.to_vec()));
    }
    by_age.sort_unstable_by_key(|(seen, _)| *seen);
    for (_, key) in by_age.into_iter().take(need) {
        d.prev.delete(w, &key)?;
    }
    Ok(())
}

/// Creates the store directory (0700) or checks the existing one: it must be
/// a directory owned by the effective user, and `data.mdb` and `lock.mdb`,
/// when present, regular files owned by the effective user and not writable
/// by group or other. A directory of another user is refused and never
/// changed (audit M2); the LMDB files are mapped only after this check, and
/// nobody else can replace them in a directory only its owner can write.
fn create_private_dir(dir: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        let refuse = |detail: &str| StoreError::Ownership {
            detail: format!("{}: {detail}", dir.display()),
        };
        if std::fs::symlink_metadata(dir).is_err() {
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        }
        let euid = rustix::process::geteuid().as_raw();
        let meta = std::fs::symlink_metadata(dir)?;
        if !meta.is_dir() {
            return Err(refuse("not a directory"));
        }
        if meta.uid() != euid {
            return Err(refuse("owned by another user"));
        }
        // The parent directory: a parent another user can write lets the
        // store directory be swapped between this check and the open
        // (audit R2-S5). It must be owned by the effective uid or root and
        // not writable by group or other.
        let parent = match dir.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let parent_meta = std::fs::metadata(parent)?;
        if parent_meta.uid() != euid && parent_meta.uid() != 0 {
            return Err(refuse("the parent directory is owned by another user"));
        }
        if parent_meta.mode() & 0o022 != 0 {
            return Err(refuse("the parent directory is writable by group or other"));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        for name in ["data.mdb", "lock.mdb"] {
            let file = match std::fs::symlink_metadata(dir.join(name)) {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            if !file.is_file() {
                return Err(refuse(&format!("{name} is not a regular file")));
            }
            if file.uid() != euid {
                return Err(refuse(&format!("{name} is owned by another user")));
            }
            if file.mode() & 0o022 != 0 {
                return Err(refuse(&format!("{name} is writable by group or other")));
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bounded::BoundedStr;
    use crate::provenance::{Answer, Origin, PromptTrigger, TrustClass};

    fn id(ino: u64) -> IdentityKey {
        IdentityKey {
            obj: ObjKey {
                fs: 1,
                subvol: 0,
                ino,
                generation: 1,
            },
            ctime_ns: 10,
            size: 20,
        }
    }

    fn record(first_seen: i64) -> Provenance {
        let mut p = Provenance::untrusted(Origin::Unknown, first_seen, Path::new("/opt/x"));
        p.trust = TrustClass::Learned;
        p
    }

    #[test]
    fn unknown_identity_reads_absent() {
        let dir = tempfile::tempdir().unwrap();
        let store = TrustStore::open(&dir.path().join("trust")).unwrap();
        assert_eq!(store.provenance(&id(1)).unwrap(), None);
        assert_eq!(store.schema().unwrap(), Some(STORE_SCHEMA));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join("trust"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700);
        }
    }

    /// The service's fill walks every record in key order, the same set
    /// `provenance_records` returns.
    #[test]
    fn for_each_provenance_walks_every_record_in_key_order() {
        let dir = tempfile::tempdir().unwrap();
        let store = TrustStore::open(&dir.path().join("trust")).unwrap();
        for ino in [5, 1, 3] {
            store.put_provenance(id(ino), &record(1)).unwrap();
        }
        let mut seen = Vec::new();
        store.for_each_provenance(|id, p| seen.push((id, p))).unwrap();
        assert_eq!(seen, store.provenance_records(usize::MAX).unwrap());
        let inos: Vec<u64> = seen.iter().map(|(id, _)| id.obj.ino).collect();
        assert_eq!(inos, vec![1, 3, 5]);
    }

    /// The fill's generation update changes only records that exist and
    /// differ, in one transaction.
    #[test]
    fn set_write_generations_updates_existing_records() {
        let dir = tempfile::tempdir().unwrap();
        let store = TrustStore::open(&dir.path().join("trust")).unwrap();
        let mut same = record(1);
        same.write_gen = Some(7);
        store.put_provenance(id(1), &same).unwrap();
        store.put_provenance(id(2), &record(1)).unwrap();
        let changed = store
            .set_write_generations(vec![(id(1), 7), (id(2), 9), (id(3), 4)])
            .unwrap();
        assert_eq!(changed, 1);
        assert_eq!(store.provenance(&id(1)).unwrap().unwrap().write_gen, Some(7));
        assert_eq!(store.provenance(&id(2)).unwrap().unwrap().write_gen, Some(9));
        assert_eq!(store.provenance(&id(3)).unwrap(), None);
    }

    #[test]
    fn answers_survive_eviction() {
        let dir = tempfile::tempdir().unwrap();
        let limits = StoreLimits {
            prov: 20,
            ..StoreLimits::default()
        };
        let store = TrustStore::open_with_limits(&dir.path().join("trust"), limits).unwrap();
        let now = crate::now_ms();
        // Ten live identities with a remembered answer, inserted first and
        // therefore oldest.
        for ino in 0..10 {
            let mut p = record(1 + i64::try_from(ino).unwrap());
            p.remember(Answer {
                trigger: PromptTrigger::DocumentSend,
                allow: true,
                at_ms: now,
                uid: 1000,
            });
            store.put_provenance(id(ino), &p).unwrap();
        }
        // An identity gone for 40 days and never executed, and one gone as
        // long but executed.
        let mut gone = record(100);
        gone.gone_since_ms = Some(now - 40 * DAY_MS);
        store.put_provenance(id(100), &gone).unwrap();
        let mut gone_exec = gone;
        gone_exec.executed = true;
        store.put_provenance(id(101), &gone_exec).unwrap();
        // Then enough live identities without answers to overflow twice.
        for ino in 200..240 {
            store
                .put_provenance(id(ino), &record(1000 + i64::try_from(ino).unwrap()))
                .unwrap();
        }
        assert!(store.provenance_count().unwrap() <= 20);
        for ino in 0..10 {
            let kept = store.provenance(&id(ino)).unwrap().expect("record with answers kept");
            assert_eq!(kept.answers.len(), 1);
        }
        assert_eq!(store.provenance(&id(100)).unwrap(), None);
        assert_eq!(store.provenance(&id(101)).unwrap(), None);
        // The newest records survive; the oldest answerless ones went first.
        assert!(store.provenance(&id(239)).unwrap().is_some());
        assert_eq!(store.provenance(&id(200)).unwrap(), None);
    }

    #[test]
    fn gov_written_full_stops_recording() {
        let dir = tempfile::tempdir().unwrap();
        let limits = StoreLimits {
            gov_written: 2,
            ..StoreLimits::default()
        };
        let store = TrustStore::open_with_limits(&dir.path().join("trust"), limits).unwrap();
        let rec = GovWritten { tree_id: 7, at_ms: 1 };
        assert_eq!(
            store.record_gov_written(id(1).obj, rec).unwrap(),
            GovWrittenInsert::Recorded
        );
        assert!(!store.gov_written_full().unwrap());
        assert_eq!(
            store.record_gov_written(id(2).obj, rec).unwrap(),
            GovWrittenInsert::Recorded
        );
        assert!(store.gov_written_full().unwrap());
        assert_eq!(
            store.record_gov_written(id(3).obj, rec).unwrap(),
            GovWrittenInsert::Full
        );
        // An object already recorded is updated, never dropped.
        assert_eq!(
            store.record_gov_written(id(1).obj, rec).unwrap(),
            GovWrittenInsert::Recorded
        );
        store.remove_gov_written(id(2).obj).unwrap();
        assert!(!store.gov_written_full().unwrap());
    }

    #[test]
    fn prevalence_counts_sightings_and_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        let limits = StoreLimits {
            prev: 3,
            ..StoreLimits::default()
        };
        let store = TrustStore::open_with_limits(&dir.path().join("trust"), limits).unwrap();
        let a = Sha256::digest(b"a");
        store.record_sighting(a, Path::new("/a"), None, 1).unwrap();
        store
            .record_sighting(a, Path::new("/b"), Some(Verdict::Clean), 2)
            .unwrap();
        let rec = store.prevalence(a).unwrap().unwrap();
        assert_eq!((rec.count, rec.first_seen_ms, rec.last_seen_ms), (2, 1, 2));
        assert_eq!(rec.paths.len(), 2);
        for (i, data) in [b"b", b"c", b"d", b"e"].iter().enumerate() {
            store
                .record_sighting(
                    Sha256::digest(*data),
                    Path::new("/x"),
                    None,
                    10 + i64::try_from(i).unwrap(),
                )
                .unwrap();
        }
        assert_eq!(store.prevalence(a).unwrap(), None);
    }

    #[test]
    fn set_version_never_lowers() {
        let dir = tempfile::tempdir().unwrap();
        let store = TrustStore::open(&dir.path().join("trust")).unwrap();
        assert_eq!(store.set_version().unwrap(), None);
        assert_eq!(store.raise_set_version(20_261_208_120_000).unwrap(), 20_261_208_120_000);
        assert_eq!(store.raise_set_version(20_261_201_000_000).unwrap(), 20_261_208_120_000);
    }

    #[test]
    fn tables_added_by_a_later_layout_need_no_migration() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trust");
        let ident = id(3);
        {
            let store = TrustStore::open(&path).unwrap();
            for (name, version) in TABLES {
                assert_eq!(store.table_layout(name).unwrap(), Some(version));
            }
            let mut p = Provenance::untrusted(Origin::Unknown, 1, Path::new("/x"));
            p.trust = TrustClass::Learned;
            store.put_provenance(ident, &p).unwrap();
        }
        // A later layout adds a table and records its version.
        {
            let env = crate::sys::open_env(&path, INITIAL_MAP_SIZE, MAX_DBS).unwrap();
            let mut w = env.write_txn().unwrap();
            let future: Db = env.create_database(&mut w, Some("es_future")).unwrap();
            future.put(&mut w, b"k", b"v").unwrap();
            let meta: Db = env.create_database(&mut w, Some("meta")).unwrap();
            meta.put(&mut w, b"layout/es_future", &1u32.to_be_bytes()).unwrap();
            w.commit().unwrap();
            env.prepare_for_closing().wait();
        }
        // This layout opens it unchanged: its own tables intact, the unknown
        // table left alone.
        {
            let store = TrustStore::open(&path).unwrap();
            assert_eq!(
                store.provenance(&ident).unwrap().map(|p| p.trust),
                Some(TrustClass::Learned)
            );
            assert_eq!(store.table_layout("es_future").unwrap(), Some(1));
            assert_eq!(store.schema().unwrap(), Some(STORE_SCHEMA));
        }
        // A newer major schema is refused, never misread.
        {
            let env = crate::sys::open_env(&path, INITIAL_MAP_SIZE, MAX_DBS).unwrap();
            let mut w = env.write_txn().unwrap();
            let meta: Db = env.create_database(&mut w, Some("meta")).unwrap();
            meta.put(&mut w, META_SCHEMA, &(STORE_SCHEMA + 1).to_be_bytes())
                .unwrap();
            w.commit().unwrap();
            env.prepare_for_closing().wait();
        }
        assert!(matches!(TrustStore::open(&path), Err(StoreError::NewerSchema { .. })));
    }

    #[cfg(unix)]
    #[test]
    fn fs_table_round_trips_between_processes() {
        let dir = tempfile::tempdir().unwrap();
        let store = TrustStore::open(&dir.path().join("trust")).unwrap();
        assert!(store.fs_table().unwrap().is_empty());
        let file = dir.path().join("f");
        std::fs::write(&file, b"x").unwrap();
        let first = crate::key::FsTable::new();
        {
            use std::os::unix::fs::MetadataExt;
            let dev = std::fs::metadata(&file).unwrap().dev();
            first
                .bind_persistent(
                    &store,
                    dev,
                    crate::key::FsEntry::from_calibration(5, 0, 0, Some([5; 16])).with_device([5; 32]),
                )
                .unwrap();
        }
        let key = first.obj_key(&std::fs::File::open(&file).unwrap()).unwrap();
        store.put_fs_table(&first).unwrap();
        let second = store.fs_table().unwrap();
        assert_eq!(second.obj_key(&std::fs::File::open(&file).unwrap()).unwrap(), key);
    }

    /// Audit M2: a store whose LMDB files are writable by group or other, or
    /// are not regular files, is refused before anything is mapped; a
    /// directory that is a symbolic link is refused too.
    #[cfg(unix)]
    #[test]
    fn store_refuses_files_others_can_write() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trust");
        drop(TrustStore::open(&path).unwrap());
        let data = path.join("data.mdb");
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(matches!(TrustStore::open(&path), Err(StoreError::Ownership { .. })));
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o600)).unwrap();
        drop(TrustStore::open(&path).unwrap());
        // A lock file replaced by a link.
        let lock = path.join("lock.mdb");
        std::fs::remove_file(&lock).unwrap();
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), &lock).unwrap();
        assert!(matches!(TrustStore::open(&path), Err(StoreError::Ownership { .. })));
        // A store directory that is a link.
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        let linked = dir.path().join("linked");
        std::os::unix::fs::symlink(&real, &linked).unwrap();
        assert!(matches!(TrustStore::open(&linked), Err(StoreError::Ownership { .. })));
    }

    /// Audit R2-S5: a store whose parent directory group or other can write
    /// is refused, since the store directory could be swapped there.
    #[cfg(unix)]
    #[test]
    fn store_refuses_parent_others_can_write() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("data");
        std::fs::create_dir(&parent).unwrap();
        let path = parent.join("trust");
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(TrustStore::open(&path), Err(StoreError::Ownership { .. })));
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(matches!(TrustStore::open(&path), Err(StoreError::Ownership { .. })));
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        drop(TrustStore::open(&path).unwrap());
    }

    /// Audit M4: a malformed schema value, or a missing one in a store that
    /// holds records, refuses the open; nothing is read as fresh.
    #[test]
    fn malformed_or_missing_schema_refuses_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trust");
        {
            let store = TrustStore::open(&path).unwrap();
            let mut p = Provenance::untrusted(Origin::Unknown, 1, Path::new("/x"));
            p.trust = TrustClass::Learned;
            store.put_provenance(id(1), &p).unwrap();
        }
        let set_schema = |value: Option<&[u8]>| {
            let env = crate::sys::open_env(&path, INITIAL_MAP_SIZE, MAX_DBS).unwrap();
            let mut w = env.write_txn().unwrap();
            let meta: Db = env.create_database(&mut w, Some("meta")).unwrap();
            match value {
                Some(v) => meta.put(&mut w, META_SCHEMA, v).unwrap(),
                None => {
                    meta.delete(&mut w, META_SCHEMA).unwrap();
                }
            }
            w.commit().unwrap();
            env.prepare_for_closing().wait();
        };
        set_schema(Some(b"\x01\x02\x03"));
        assert!(matches!(TrustStore::open(&path), Err(StoreError::BadSchema)));
        set_schema(Some(&0u32.to_be_bytes()));
        assert!(matches!(TrustStore::open(&path), Err(StoreError::BadSchema)));
        set_schema(None);
        assert!(matches!(TrustStore::open(&path), Err(StoreError::BadSchema)));
        set_schema(Some(&STORE_SCHEMA.to_be_bytes()));
        assert!(TrustStore::open(&path).is_ok());
    }

    /// Audit M3: a `gov_written` value that does not decode still counts:
    /// the key decides, not the value.
    #[test]
    fn undecodable_gov_written_still_counts() {
        let dir = tempfile::tempdir().unwrap();
        let store = TrustStore::open(&dir.path().join("trust")).unwrap();
        let obj = id(4).obj;
        store
            .write(move |w, d| {
                d.gov_written.put(w, &obj.to_bytes(), &[0xee, 1, 2])?;
                Ok(())
            })
            .unwrap();
        let g = store.gov_written(obj).unwrap().unwrap();
        assert_eq!(g.tree_id, GOV_WRITTEN_UNKNOWN_TREE);
        // An undecodable package-script record is never upgraded to signed.
        let sha = Sha256::digest(b"script");
        store
            .write(move |w, d| {
                d.pkg_script.put(w, &sha.0, &[0xee])?;
                Ok(())
            })
            .unwrap();
        store
            .put_pkg_scripts(vec![(
                sha,
                PkgScriptRecord {
                    package: BoundedStr::truncated("p"),
                    signed_origin: true,
                    kind: crate::records::ScriptKind::Maintainer,
                    removed_since_ms: None,
                },
            )])
            .unwrap();
        assert!(store.pkg_script(sha).unwrap().is_none_or(|r| !r.signed_origin));
    }

    /// Audit S14: a filesystem table saved in another boot is refused.
    #[test]
    fn fs_table_from_another_boot_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let store = TrustStore::open(&dir.path().join("trust")).unwrap();
        let table = crate::key::FsTable::new();
        table
            .bind(
                7,
                crate::key::FsEntry {
                    stable: Some(1),
                    ..crate::key::FsEntry::from_calibration(1, 0, 0, Some([1; 16]))
                },
            )
            .unwrap();
        store.put_fs_table(&table).unwrap();
        assert_eq!(store.fs_table().unwrap().entries(), table.entries());
        let stale = FsTableRecord {
            boot_id: Some("another-boot".to_owned()),
            entries: table.entries(),
            retired: Vec::new(),
        };
        let bytes = records::encode(&stale).unwrap();
        store
            .write(move |w, d| {
                d.meta.put(w, META_FS_TABLE, &bytes)?;
                Ok(())
            })
            .unwrap();
        assert!(matches!(store.fs_table(), Err(StoreError::FsTableOtherBoot)));
    }

    /// Revision 6.1, G4: persistent filesystem numbers are assigned once per
    /// (UUID, subvolume) and never reused.
    #[test]
    fn stable_filesystem_numbers_are_never_reused() {
        let dir = tempfile::tempdir().unwrap();
        let store = TrustStore::open(&dir.path().join("trust")).unwrap();
        let dev = [9; 32];
        let a = store.stable_fs_id([1; 16], 0, &dev).unwrap();
        let b = store.stable_fs_id([2; 16], 0, &dev).unwrap();
        let a_sub = store.stable_fs_id([1; 16], 256, &dev).unwrap();
        let a_other_device = store.stable_fs_id([1; 16], 0, &[8; 32]).unwrap();
        assert_eq!(store.stable_fs_id([1; 16], 0, &dev).unwrap(), a);
        let all = [a, b, a_sub, a_other_device];
        assert!(all.iter().all(|n| all.iter().filter(|m| *m == n).count() == 1));
    }

    /// Audit M6: rows of packages that are no longer installed are pruned.
    #[test]
    fn pkg_rows_of_removed_packages_are_pruned() {
        use crate::provenance::PkgManager;
        let dir = tempfile::tempdir().unwrap();
        let store = TrustStore::open(&dir.path().join("trust")).unwrap();
        let row = |name: &str| PkgRecord {
            manager: PkgManager::Dpkg,
            package: BoundedStr::truncated(name),
            version: BoundedStr::truncated("1"),
            arch: BoundedStr::truncated("amd64"),
            digest: None,
            signed_origin: true,
            last_writer: crate::records::DbWriter::Trusted,
            record_ctime_ns: None,
        };
        store
            .put_pkg_batch(&[(id(1).obj, row("kept")), (id(2).obj, row("gone"))])
            .unwrap();
        let installed =
            std::iter::once((PkgManager::Dpkg, "kept".to_owned(), "1".to_owned(), "amd64".to_owned())).collect();
        let managers = std::iter::once(PkgManager::Dpkg).collect();
        assert_eq!(store.prune_pkg(managers, installed).unwrap(), 1);
        assert!(store.pkg(id(1).obj).unwrap().is_some());
        assert!(store.pkg(id(2).obj).unwrap().is_none());
    }
}
