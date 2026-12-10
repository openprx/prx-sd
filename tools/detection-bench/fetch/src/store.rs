//! Content-addressed object storage, per-source fetch state, inbox reads and snapshot sealing (4.1, 6.2, 7).
//!
//! Layout of the volumes the fetch container mounts:
//! - corpus root (`/corpus` or `/clean`): `objects/<aa>/<sha256>[.zip]`;
//! - meta root (`/meta`): `state/<source>-<snapshot>.json`, `snapshots/<id>/{manifest.jsonl,SEALED}`,
//!   `inbox/` (written only by `prx-bench-tool import`), `logs/`.
//!
//! Every file is created with `O_CREAT|O_EXCL|O_NOFOLLOW` and renamed into place; files are read with
//! `O_NOFOLLOW`, so a planted symbolic link is refused.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use detection_bench_schema::canonical::{sha256_hex, to_canonical_pretty};
use detection_bench_schema::enums::Platform;
use detection_bench_schema::forms::{Date, Id, Label, Name, Timestamp};
use detection_bench_schema::manifest::{Delivery, ManifestRecord, parse_manifest, seal, write_manifest};
use detection_bench_schema::resolved::{INBOX_FILE as RESOLVED_INBOX_FILE, parse_resolved};
use detection_bench_schema::sources::SourcesFile;
use serde::{Deserialize, Serialize};

/// A storage failure; the text names the operation, never file content.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("io during {0}")]
    Io(&'static str),
    #[error("invalid {0}")]
    Invalid(&'static str),
    #[error("snapshot already sealed")]
    Sealed,
}

const fn nofollow() -> i32 {
    rustix::fs::OFlags::NOFOLLOW.bits().cast_signed()
}

/// Reads a whole regular file without following a symbolic link, up to `cap` bytes.
pub fn read_file(path: &Path, cap: u64) -> Result<Vec<u8>, StoreError> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(nofollow())
        .open(path)
        .map_err(|_| StoreError::Io("open"))?;
    let meta = f.metadata().map_err(|_| StoreError::Io("stat"))?;
    if !meta.is_file() || meta.len() > cap {
        return Err(StoreError::Invalid("file type or size"));
    }
    let mut buf = Vec::new();
    Read::by_ref(&mut f)
        .take(cap + 1)
        .read_to_end(&mut buf)
        .map_err(|_| StoreError::Io("read"))?;
    if buf.len() as u64 > cap {
        return Err(StoreError::Invalid("file size"));
    }
    Ok(buf)
}

/// Writes `bytes` to `path` atomically: a new temporary file, then a rename. Refuses to replace a file
/// unless `replace` is set.
pub fn write_file(path: &Path, bytes: &[u8], replace: bool) -> Result<(), StoreError> {
    let dir = path.parent().ok_or(StoreError::Invalid("path"))?;
    fs::create_dir_all(dir).map_err(|_| StoreError::Io("mkdir"))?;
    if !replace && fs::symlink_metadata(path).is_ok() {
        return Err(StoreError::Invalid("target exists"));
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(StoreError::Invalid("path"))?;
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(nofollow())
        .open(&tmp)
        .map_err(|_| StoreError::Io("create"))?;
    f.write_all(bytes).map_err(|_| StoreError::Io("write"))?;
    f.sync_all().map_err(|_| StoreError::Io("sync"))?;
    drop(f);
    fs::rename(&tmp, path).map_err(|_| StoreError::Io("rename"))
}

/// The content-addressed object store under a corpus root.
#[derive(Debug, Clone)]
pub struct ObjectStore {
    root: PathBuf,
}

impl ObjectStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Absolute path of a stored object.
    pub fn path(&self, id: &Id, zip: bool) -> PathBuf {
        self.root.join(Delivery::path_for(id, zip))
    }

    /// Stores bytes under their SHA-256 and returns the hash. An existing object with the same name is kept.
    pub fn put(&self, bytes: &[u8], zip: bool) -> Result<Id, StoreError> {
        let id = Id::new(sha256_hex(bytes)).map_err(|_| StoreError::Invalid("hash"))?;
        let path = self.path(&id, zip);
        if fs::symlink_metadata(&path).is_err() {
            write_file(&path, bytes, false)?;
        }
        Ok(id)
    }

    /// Writes a sparse file of `size` bytes holding only `pieces` (offset, bytes), under the pinned `id`.
    pub fn put_sparse(&self, id: &Id, size: u64, pieces: &[(u64, Vec<u8>)]) -> Result<(), StoreError> {
        use std::os::unix::fs::FileExt;
        let path = self.path(id, false);
        if fs::symlink_metadata(&path).is_ok() {
            return Ok(());
        }
        let dir = path.parent().ok_or(StoreError::Invalid("path"))?;
        fs::create_dir_all(dir).map_err(|_| StoreError::Io("mkdir"))?;
        let tmp = dir.join(format!(".{id}.tmp-{}", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(nofollow())
            .open(&tmp)
            .map_err(|_| StoreError::Io("create"))?;
        f.set_len(size).map_err(|_| StoreError::Io("truncate"))?;
        for (off, bytes) in pieces {
            f.write_all_at(bytes, *off).map_err(|_| StoreError::Io("write"))?;
        }
        f.sync_all().map_err(|_| StoreError::Io("sync"))?;
        drop(f);
        fs::rename(&tmp, &path).map_err(|_| StoreError::Io("rename"))
    }

    /// Removes an object (`clean-fetch --remove`, 12.3). Returns whether it existed.
    pub fn remove(&self, id: &Id) -> Result<bool, StoreError> {
        let mut removed = false;
        for zip in [false, true] {
            let p = self.path(id, zip);
            if fs::symlink_metadata(&p).is_ok() {
                fs::remove_file(&p).map_err(|_| StoreError::Io("remove"))?;
                removed = true;
            }
        }
        Ok(removed)
    }
}

/// One refused download (6.2 step 3, 6.4), recorded by reason; no names of members, no bodies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchErrorRecord {
    pub source_ref: String,
    pub reason: String,
}

/// One selected object, with its source metadata already mapped to the string forms (11.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selected {
    /// The object's reference at its source (a SHA-256 for `mb`, the archive path for `os`).
    pub source_ref: String,
    pub file_type: Option<Label>,
    pub signature: Option<Name>,
    pub tags: Vec<Label>,
    pub first_seen: Option<Timestamp>,
    pub family: Label,
    pub platform: Platform,
}

/// The resumable state of one source's fetch into one snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchState {
    pub source: String,
    pub snapshot: String,
    /// The selected objects, in download order.
    pub selection: Vec<Selected>,
    /// Source references finished (stored or refused).
    pub done: Vec<String>,
    /// Records of stored objects.
    pub records: Vec<ManifestRecord>,
    pub errors: Vec<FetchErrorRecord>,
    /// Requests counted against the daily cap, per UTC date.
    pub requests_per_day: BTreeMap<String, u64>,
    /// True once the selection is exhausted.
    pub complete: bool,
}

impl FetchState {
    /// Counts one request on `date`.
    pub fn count_request(&mut self, date: &Date) {
        *self.requests_per_day.entry(date.as_str().to_owned()).or_insert(0) += 1;
    }

    /// Requests made on `date`.
    pub fn requests_on(&self, date: &Date) -> u64 {
        self.requests_per_day.get(date.as_str()).copied().unwrap_or(0)
    }

    pub fn is_done(&self, source_ref: &str) -> bool {
        self.done.iter().any(|d| d == source_ref)
    }
}

/// The meta volume.
#[derive(Debug, Clone)]
pub struct Meta {
    root: PathBuf,
}

/// Size caps for files read from the meta volume.
const STATE_CAP: u64 = 512 << 20;
const INBOX_CAP: u64 = 16 << 20;
const MANIFEST_CAP: u64 = 512 << 20;

impl Meta {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn state_path(&self, source: &Label, snapshot: &Label) -> PathBuf {
        self.root.join("state").join(format!("{source}-{snapshot}.json"))
    }

    fn snapshot_dir(&self, snapshot: &Label) -> PathBuf {
        self.root.join("snapshots").join(snapshot.as_str())
    }

    /// True when the snapshot is sealed.
    pub fn is_sealed(&self, snapshot: &Label) -> bool {
        fs::symlink_metadata(self.snapshot_dir(snapshot).join("SEALED")).is_ok()
    }

    /// Loads the state of a source's fetch, or a fresh one.
    pub fn load_state(&self, source: &Label, snapshot: &Label) -> Result<FetchState, StoreError> {
        let p = self.state_path(source, snapshot);
        if fs::symlink_metadata(&p).is_err() {
            return Ok(FetchState {
                source: source.to_string(),
                snapshot: snapshot.to_string(),
                ..FetchState::default()
            });
        }
        let bytes = read_file(&p, STATE_CAP)?;
        let st: FetchState = serde_json::from_slice(&bytes).map_err(|_| StoreError::Invalid("state file"))?;
        if st.source != source.as_str() || st.snapshot != snapshot.as_str() {
            return Err(StoreError::Invalid("state file identity"));
        }
        Ok(st)
    }

    /// Saves the state atomically.
    pub fn save_state(&self, st: &FetchState) -> Result<(), StoreError> {
        let source = Label::new(st.source.as_str()).map_err(|_| StoreError::Invalid("source"))?;
        let snapshot = Label::new(st.snapshot.as_str()).map_err(|_| StoreError::Invalid("snapshot"))?;
        let bytes = to_canonical_pretty(st).map_err(|_| StoreError::Invalid("state encoding"))?;
        write_file(&self.state_path(&source, &snapshot), &bytes, true)
    }

    /// The validated sources front matter, from `inbox/sources.toml` (5).
    pub fn sources(&self) -> Result<SourcesFile, StoreError> {
        let bytes = read_file(&self.root.join("inbox").join("sources.toml"), INBOX_CAP)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| StoreError::Invalid("sources encoding"))?;
        SourcesFile::parse(text).map_err(|_| StoreError::Invalid("sources.toml"))
    }

    /// A file of the inbox by validated name (`[a-z0-9-]{1,32}` plus the extension).
    pub fn inbox_file(&self, name: &str, ext: &str) -> Result<Vec<u8>, StoreError> {
        let ok = !name.is_empty()
            && name.len() <= 32
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok {
            return Err(StoreError::Invalid("inbox name"));
        }
        read_file(&self.root.join("inbox").join(format!("{name}.{ext}")), INBOX_CAP)
    }

    /// The records of a sealed snapshot, after checking `SEALED` (7).
    pub fn sealed_records(&self, snapshot: &Label) -> Result<Vec<ManifestRecord>, StoreError> {
        let dir = self.snapshot_dir(snapshot);
        let manifest = read_file(&dir.join("manifest.jsonl"), MANIFEST_CAP)?;
        let sealed = read_file(&dir.join("SEALED"), 128)?;
        if sealed != seal(&manifest).as_bytes() {
            return Err(StoreError::Invalid("SEALED does not match the manifest"));
        }
        parse_manifest(&manifest).map_err(|_| StoreError::Invalid("manifest"))
    }

    /// Applies `inbox/resolved.jsonl` ([`RESOLVED_INBOX_FILE`], the file `prx-bench-tool import --kind resolved`
    /// writes) to `records` (6.3). The fetcher reads resolved hashes from the inbox only,
    /// never from a run volume. Every line must validate and name a delivery of `records`; one bad line refuses
    /// the whole file. Corrupt members are dropped. Returns how many records were resolved.
    pub fn apply_resolved(&self, records: &mut Vec<ManifestRecord>) -> Result<usize, StoreError> {
        let path = self.root.join("inbox").join(RESOLVED_INBOX_FILE);
        if fs::symlink_metadata(&path).is_err() {
            return Ok(0);
        }
        let lines = parse_resolved(&read_file(&path, INBOX_CAP)?).map_err(|_| StoreError::Invalid("resolved.jsonl"))?;
        let known = |d: &Id| {
            records
                .iter()
                .any(|r| r.deliveries.iter().any(|x| &x.delivered_sha256 == d))
        };
        if lines.iter().any(|l| !known(&l.delivered_sha256)) {
            return Err(StoreError::Invalid("resolved line names no manifest delivery"));
        }
        let mut out = Vec::with_capacity(records.len());
        let mut resolved = 0usize;
        for rec in records.drain(..) {
            let first = rec.deliveries.first().map(|d| d.delivered_sha256.clone());
            let members: Vec<_> = lines
                .iter()
                .filter(|l| Some(&l.delivered_sha256) == first.as_ref())
                .collect();
            if rec.object_sha256.is_some() || members.is_empty() {
                out.push(rec);
                continue;
            }
            for m in members.into_iter().filter(|m| !m.corrupt) {
                let mut r = rec.clone();
                r.object_sha256 = Some(m.object_sha256.clone());
                r.size = Some(m.size);
                for d in &mut r.deliveries {
                    d.member = Some(m.member);
                }
                out.push(r);
                resolved += 1;
            }
        }
        *records = out;
        Ok(resolved)
    }

    /// Seals a snapshot from the complete states of every source that fetched into it, plus an optional base.
    pub fn seal_snapshot(&self, snapshot: &Label, states: &[FetchState]) -> Result<(usize, String), StoreError> {
        if self.is_sealed(snapshot) {
            return Err(StoreError::Sealed);
        }
        if states.is_empty() || states.iter().any(|s| !s.complete || s.snapshot != snapshot.as_str()) {
            return Err(StoreError::Invalid("a source fetch is not complete"));
        }
        let mut merged: BTreeMap<(String, Option<u32>), ManifestRecord> = BTreeMap::new();
        for st in states {
            for r in &st.records {
                let Some(first) = r.deliveries.first() else { continue };
                let key = (first.delivered_sha256.to_string(), first.member);
                let entry = merged.entry(key).or_insert_with(|| ManifestRecord {
                    deliveries: Vec::new(),
                    ..r.clone()
                });
                let fresh: Vec<Delivery> = r
                    .deliveries
                    .iter()
                    .filter(|d| !entry.deliveries.contains(d))
                    .cloned()
                    .collect();
                entry.deliveries.extend(fresh);
            }
        }
        let mut records: Vec<ManifestRecord> = merged.into_values().collect();
        let manifest = write_manifest(&mut records).map_err(|_| StoreError::Invalid("manifest"))?;
        let dir = self.snapshot_dir(snapshot);
        write_file(&dir.join("manifest.jsonl"), &manifest, false)?;
        let sealed = seal(&manifest);
        write_file(&dir.join("SEALED"), sealed.as_bytes(), false)?;
        Ok((records.len(), sealed.trim_end().to_owned()))
    }

    /// Every state file of a snapshot.
    pub fn states_of(&self, snapshot: &Label) -> Result<Vec<FetchState>, StoreError> {
        let dir = self.root.join("state");
        let mut out = Vec::new();
        let Ok(entries) = fs::read_dir(&dir) else {
            return Ok(out);
        };
        let suffix = format!("-{snapshot}.json");
        for e in entries {
            let e = e.map_err(|_| StoreError::Io("readdir"))?;
            let name = e.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(source) = name.strip_suffix(suffix.as_str()) else {
                continue;
            };
            let Ok(source) = Label::new(source) else { continue };
            out.push(self.load_state(&source, snapshot)?);
        }
        Ok(out)
    }
}

/// Opens (creating) the fetch log `logs/fetch-<date>.log` for appending (6.1).
pub fn open_log(meta: &Path, date: &Date) -> Result<File, StoreError> {
    let dir = meta.join("logs");
    fs::create_dir_all(&dir).map_err(|_| StoreError::Io("mkdir"))?;
    OpenOptions::new()
        .append(true)
        .create(true)
        .custom_flags(nofollow())
        .open(dir.join(format!("fetch-{date}.log")))
        .map_err(|_| StoreError::Io("open log"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mb::record_for;
    use crate::mb::tests::{selection, terms};
    use detection_bench_schema::canonical::write_line;
    use detection_bench_schema::forms::Lineage;
    use detection_bench_schema::resolved::{ResolvedRecord, SCHEMA as RESOLVED_SCHEMA};

    fn resolved_line(delivered: &Id, member: u32, object: char) -> Vec<u8> {
        let mut r = ResolvedRecord {
            schema: RESOLVED_SCHEMA.to_owned(),
            delivered_sha256: delivered.clone(),
            member,
            object_sha256: Id::new(object.to_string().repeat(64)).unwrap(),
            size: 68,
            file_type: detection_bench_schema::enums::FileType::Other,
            corrupt: false,
        };
        write_line(&mut r).unwrap()
    }

    #[test]
    fn fetch_rejects_unvalidated_resolved() {
        let dir = tempfile::tempdir().unwrap();
        let meta = Meta::new(dir.path().join("meta"));
        let sel = selection(1).remove(0);
        let delivered = Id::new("d".repeat(64)).unwrap();
        let src = Label::new("mb").unwrap();
        let rec = record_for(
            &sel,
            &delivered,
            &src,
            &terms(),
            Lineage::new(sel.source_ref.as_str()).unwrap(),
            0,
        );
        let inbox = dir.path().join("meta/inbox");
        fs::create_dir_all(&inbox).unwrap();
        // A resolved file anywhere but the inbox is never read (fetch never mounts a run volume).
        fs::write(
            dir.path().join("meta/resolved.jsonl"),
            resolved_line(&delivered, 0, 'e'),
        )
        .unwrap();
        let mut records = vec![rec.clone()];
        assert_eq!(meta.apply_resolved(&mut records).unwrap(), 0);
        // A line naming a delivery that is not in the manifest refuses the whole file.
        let mut both = resolved_line(&delivered, 0, 'e');
        both.extend(resolved_line(&Id::new("f".repeat(64)).unwrap(), 0, 'e'));
        fs::write(inbox.join("resolved.jsonl"), &both).unwrap();
        assert!(meta.apply_resolved(&mut records).is_err());
        // A line outside the schema (an extra field) refuses the whole file.
        let bad =
            String::from_utf8(resolved_line(&delivered, 0, 'e'))
                .unwrap()
                .replacen('{', "{\"path\":\"/etc/x\",", 1);
        fs::write(inbox.join("resolved.jsonl"), bad).unwrap();
        assert!(meta.apply_resolved(&mut records).is_err());
        // A symbolic link in place of the inbox file is refused.
        fs::remove_file(inbox.join("resolved.jsonl")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("meta/resolved.jsonl"), inbox.join("resolved.jsonl")).unwrap();
        assert!(meta.apply_resolved(&mut records).is_err());
        assert_eq!(records, vec![rec]);
        // A valid file resolves each member into its own record.
        fs::remove_file(inbox.join("resolved.jsonl")).unwrap();
        let mut ok = resolved_line(&delivered, 0, 'e');
        ok.extend(resolved_line(&delivered, 1, 'a'));
        fs::write(inbox.join("resolved.jsonl"), ok).unwrap();
        assert_eq!(meta.apply_resolved(&mut records).unwrap(), 2);
        assert_eq!(records.len(), 2);
        assert!(records.iter().all(|r| r.object_sha256.is_some() && r.size == Some(68)));
    }

    #[test]
    fn seal_merges_states_and_refuses_resealing() {
        let dir = tempfile::tempdir().unwrap();
        let meta = Meta::new(dir.path().join("meta"));
        let snap = Label::new("corpus-20261208").unwrap();
        let src = Label::new("mb").unwrap();
        let sel = selection(2);
        let mut st = FetchState {
            source: "mb".into(),
            snapshot: snap.to_string(),
            complete: true,
            ..FetchState::default()
        };
        for (i, s) in sel.iter().enumerate() {
            let d = Id::new(format!("{i:064x}")).unwrap();
            st.records.push(record_for(
                s,
                &d,
                &src,
                &terms(),
                Lineage::new(s.source_ref.as_str()).unwrap(),
                0,
            ));
        }
        let incomplete = FetchState {
            complete: false,
            ..st.clone()
        };
        assert!(meta.seal_snapshot(&snap, &[incomplete]).is_err());
        let (n, sha) = meta.seal_snapshot(&snap, &[st.clone()]).unwrap();
        assert_eq!(n, 2);
        assert_eq!(sha.len(), 64);
        assert_eq!(meta.sealed_records(&snap).unwrap().len(), 2);
        assert!(matches!(meta.seal_snapshot(&snap, &[st]), Err(StoreError::Sealed)));
        // A changed manifest no longer matches SEALED.
        let m = dir.path().join("meta/snapshots/corpus-20261208/manifest.jsonl");
        let mut bytes = fs::read(&m).unwrap();
        bytes.extend_from_slice(b"\n");
        fs::write(&m, bytes).unwrap();
        assert!(meta.sealed_records(&snap).is_err());
    }
}
