//! `prx-bench-tool retain` (design 7, E-2: keep 3).
//!
//! Runs with `prx-corpus-enc` read-write at `/corpus` and `prx-corpus-meta`
//! read-only at `/meta`. Keeps the last three sealed `corpus-*` snapshots by
//! `(date, n)`, and deletes every object under `/corpus/objects/` that no
//! kept manifest references. Snapshot directories in meta are read-only
//! here, so expired ones are only counted (`snapshots_expired`); their
//! manifests stay on the host. Objects referenced by an unsealed snapshot
//! (an interrupted fetch) are kept too. A manifest whose seal does not match
//! aborts the run before anything is deleted. The output is counts only.

use std::collections::BTreeSet;
use std::io;
use std::path::Path;

use detection_bench_schema::manifest::{parse_manifest, seal};

pub const KEEP: usize = 3;

/// The `(date, n)` of a `corpus-<yyyymmdd>[-n]` snapshot name.
pub fn snapshot_key(name: &str) -> Option<(u32, u32)> {
    let rest = name.strip_prefix("corpus-")?;
    let (date, n) = match rest.split_once('-') {
        Some((d, n)) => (d, n.parse::<u32>().ok().filter(|&n| n >= 2)?),
        None => (rest, 1),
    };
    if date.len() != 8 || !date.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((date.parse().ok()?, n))
}

/// The counts `retain` prints.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RetainCounts {
    pub snapshots_kept: u64,
    pub snapshots_expired: u64,
    pub snapshots_unsealed: u64,
    pub objects_kept: u64,
    pub objects_deleted: u64,
    pub foreign_entries: u64,
}

impl RetainCounts {
    pub fn render(&self) -> String {
        format!(
            "snapshots_kept={} snapshots_expired={} snapshots_unsealed={} objects_kept={} objects_deleted={} foreign_entries={}\n",
            self.snapshots_kept,
            self.snapshots_expired,
            self.snapshots_unsealed,
            self.objects_kept,
            self.objects_deleted,
            self.foreign_entries
        )
    }
}

fn invalid(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

fn is_object_name(name: &str, prefix: &str) -> bool {
    let hex = name.strip_suffix(".zip").unwrap_or(name);
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) && hex.starts_with(prefix)
}

/// Runs the retention. With `dry_run`, nothing is deleted.
pub fn retain(corpus: &Path, meta: &Path, dry_run: bool) -> io::Result<RetainCounts> {
    let mut c = RetainCounts::default();
    let mut sealed: Vec<((u32, u32), String)> = Vec::new();
    let mut unsealed: Vec<String> = Vec::new();
    for e in std::fs::read_dir(meta.join("snapshots"))? {
        let e = e?;
        let Some(name) = e.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Some(key) = snapshot_key(&name) else { continue };
        if !e.file_type()?.is_dir() {
            continue;
        }
        if e.path().join("SEALED").exists() {
            sealed.push((key, name));
        } else {
            unsealed.push(name);
        }
    }
    sealed.sort();
    let split = sealed.len().saturating_sub(KEEP);
    let (expired, kept) = sealed.split_at(split);
    c.snapshots_expired = expired.len() as u64;
    c.snapshots_kept = kept.len() as u64;
    c.snapshots_unsealed = unsealed.len() as u64;

    let mut keep_paths: BTreeSet<String> = BTreeSet::new();
    let names = kept
        .iter()
        .map(|(_, n)| (n, true))
        .chain(unsealed.iter().map(|n| (n, false)));
    for (name, is_sealed) in names {
        let dir = meta.join("snapshots").join(name);
        let m = match std::fs::read(dir.join("manifest.jsonl")) {
            Ok(m) => m,
            Err(_) if !is_sealed => continue,
            Err(e) => return Err(e),
        };
        if is_sealed && std::fs::read_to_string(dir.join("SEALED"))? != seal(&m) {
            return Err(invalid("seal mismatch"));
        }
        let records = match parse_manifest(&m) {
            Ok(r) => r,
            Err(_) if !is_sealed => return Err(invalid("unsealed manifest does not parse")),
            Err(_) => return Err(invalid("manifest does not parse")),
        };
        for r in records {
            for d in r.deliveries {
                keep_paths.insert(d.delivered_path);
            }
        }
    }
    if kept.is_empty() {
        // Nothing sealed to keep: deleting everything would be a mistake.
        return Err(invalid("no sealed snapshot"));
    }

    let objects = corpus.join("objects");
    for p in std::fs::read_dir(&objects)? {
        let p = p?;
        let prefix = p.file_name().to_str().map(str::to_owned).unwrap_or_default();
        let pt = p.file_type()?;
        if !pt.is_dir() || prefix.len() != 2 {
            c.foreign_entries += 1;
            continue;
        }
        for o in std::fs::read_dir(p.path())? {
            let o = o?;
            let name = o.file_name().to_str().map(str::to_owned).unwrap_or_default();
            // file_type() does not follow links.
            if !o.file_type()?.is_file() || !is_object_name(&name, &prefix) {
                c.foreign_entries += 1;
                continue;
            }
            if keep_paths.contains(&format!("objects/{prefix}/{name}")) {
                c.objects_kept += 1;
            } else {
                if !dry_run {
                    std::fs::remove_file(o.path())?;
                }
                c.objects_deleted += 1;
            }
        }
    }
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;
    use detection_bench_schema::enums::{CorpusKind, HashPublication, MlUse, Platform};
    use detection_bench_schema::forms::{Id, Label, Lineage, Timestamp};
    use detection_bench_schema::manifest::{Delivery, ManifestRecord, SCHEMA, Terms, write_manifest};

    fn record(hex: &str) -> ManifestRecord {
        let id = Id::new(hex).unwrap();
        ManifestRecord {
            schema: SCHEMA.to_owned(),
            object_sha256: None,
            deliveries: vec![Delivery {
                delivered_path: Delivery::path_for(&id, true),
                delivered_sha256: id,
                member: None,
                source: Label::new("mb").unwrap(),
                source_ref: Lineage::new("mb:x").unwrap(),
                fetched_at: Timestamp::new("2026-12-01T00:00:00Z").unwrap(),
                terms: Terms {
                    benchmark: true,
                    ml_use: MlUse::Forbidden,
                    consent_ref: None,
                    hash_publication: HashPublication::Allowed,
                },
            }],
            first_seen: None,
            source_signature: None,
            source_tags: vec![],
            source_file_type: None,
            family: Label::new("unknown").unwrap(),
            platform: Platform::Linux,
            corpus_kind: CorpusKind::Malware,
            size: None,
            partial: false,
            ranges: vec![],
        }
    }

    fn snapshot(meta: &Path, name: &str, hexes: &[String], sealed: bool) {
        let dir = meta.join("snapshots").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let mut recs: Vec<ManifestRecord> = hexes.iter().map(|h| record(h)).collect();
        let bytes = write_manifest(&mut recs).unwrap();
        std::fs::write(dir.join("manifest.jsonl"), &bytes).unwrap();
        if sealed {
            std::fs::write(dir.join("SEALED"), seal(&bytes)).unwrap();
        }
    }

    fn object(corpus: &Path, hex: &str) {
        let dir = corpus.join("objects").join(&hex[..2]);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("{hex}.zip")), b"ciphertext").unwrap();
    }

    #[test]
    fn retain_keeps_last_three() {
        let d = tempfile::tempdir().unwrap();
        let (corpus, meta) = (d.path().join("corpus"), d.path().join("meta"));
        let h = |n: u8| format!("{n:02x}{}", "0".repeat(62));
        for n in 1..=7 {
            object(&corpus, &h(n));
        }
        snapshot(&meta, "corpus-20261201", &[h(1), h(2)], true);
        snapshot(&meta, "corpus-20261202", &[h(2), h(3)], true);
        snapshot(&meta, "corpus-20261203-2", &[h(4)], true);
        snapshot(&meta, "corpus-20261203", &[h(3)], true);
        snapshot(&meta, "corpus-20261205", &[h(5)], true);
        snapshot(&meta, "corpus-20261206", &[h(6)], false);
        std::fs::create_dir_all(meta.join("snapshots/clean-20261201")).unwrap();
        std::fs::write(corpus.join("objects/stray"), b"x").unwrap();
        let dry = retain(&corpus, &meta, true).unwrap();
        assert_eq!(dry.objects_deleted, 3);
        assert!(
            corpus.join(format!("objects/01/{}.zip", h(1))).exists(),
            "dry run deletes nothing"
        );
        let c = retain(&corpus, &meta, false).unwrap();
        assert_eq!(c.snapshots_kept, 3);
        assert_eq!(c.snapshots_expired, 2);
        assert_eq!(c.snapshots_unsealed, 1);
        // Kept: 3 (corpus-20261203), 4 (-2), 5, and 6 of the unsealed one.
        assert_eq!((c.objects_kept, c.objects_deleted, c.foreign_entries), (4, 3, 1));
        for n in [1, 2, 7] {
            assert!(!corpus.join(format!("objects/{:02x}/{}.zip", n, h(n))).exists());
        }
        for n in [3, 4, 5, 6] {
            assert!(corpus.join(format!("objects/{:02x}/{}.zip", n, h(n))).exists());
        }
        assert!(c.render().starts_with("snapshots_kept=3 snapshots_expired=2"));
        // A tampered seal stops the run before any deletion.
        std::fs::write(meta.join("snapshots/corpus-20261205/SEALED"), "0\n").unwrap();
        assert!(retain(&corpus, &meta, false).is_err());
        assert!(corpus.join(format!("objects/05/{}.zip", h(5))).exists());
    }

    #[test]
    fn snapshot_keys_order() {
        assert_eq!(snapshot_key("corpus-20261203"), Some((20_261_203, 1)));
        assert_eq!(snapshot_key("corpus-20261203-2"), Some((20_261_203, 2)));
        assert_eq!(snapshot_key("corpus-20261203-1"), None);
        assert_eq!(snapshot_key("clean-20261203"), None);
        assert_eq!(snapshot_key("corpus-2026120"), None);
    }
}
