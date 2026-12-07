//! Fat clean images in a clean snapshot (design 3.4 `clean-snapshot`, 5.2).
//!
//! `prx-bench-tool snapshot-rootfs` writes a rootfs tar to `/clean/objects/<aa>/<sha256>` and its record to
//! `/clean/rootfs/<sha256>.json` (`prx-bench-rootfs/1`, schema crate). `seal --clean /clean --fat-image <ref>`
//! puts each named image into the clean manifest, and refuses to seal when:
//!
//! - any file in `rootfs/` is not a valid record named `<sha256>.json` of its own `sha256` (fail closed);
//! - a named image has no record, or more than one;
//! - the tar is missing, not a regular file, or not of the recorded size.
//!
//! The records become deliveries of source `fat`, whose terms come from the sources front matter; the image
//! reference is the lineage root (`fat-<name>@sha256:…`). The tar's bytes are checked against `sha256` by the
//! scan step's integrity check, like every delivery (7).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use detection_bench_schema::canonical::parse_document;
use detection_bench_schema::enums::{CorpusKind, Platform};
use detection_bench_schema::forms::{Label, Lineage};
use detection_bench_schema::manifest::{Delivery, ManifestRecord, SCHEMA as MANIFEST_SCHEMA};
use detection_bench_schema::rootfs::{MAX_UNREADABLE_PATHS, RootfsRecord, valid_fat_image_ref};
use detection_bench_schema::sources::SourcesFile;

use crate::store::{FetchState, StoreError, read_file};
use crate::terms;

/// The source label of fat-image deliveries.
pub const FAT_SOURCE: &str = "fat";

/// The most records `rootfs/` may hold.
const MAX_RECORDS: usize = 1024;

/// A record holds at most [`MAX_UNREADABLE_PATHS`] paths of at most 1 KiB each, plus the fixed fields.
const RECORD_CAP: u64 = (MAX_UNREADABLE_PATHS as u64 + 8) * 1100;

/// Reads and validates every record of `<clean>/rootfs/`, keyed by image reference.
pub fn read_records(clean: &Path) -> Result<BTreeMap<String, Vec<RootfsRecord>>, StoreError> {
    let dir = clean.join("rootfs");
    let meta = fs::symlink_metadata(&dir).map_err(|_| StoreError::Invalid("rootfs record missing"))?;
    if !meta.is_dir() {
        return Err(StoreError::Invalid("rootfs directory"));
    }
    let mut out: BTreeMap<String, Vec<RootfsRecord>> = BTreeMap::new();
    let mut n = 0usize;
    for e in fs::read_dir(&dir).map_err(|_| StoreError::Io("readdir rootfs"))? {
        let e = e.map_err(|_| StoreError::Io("readdir rootfs"))?;
        n += 1;
        if n > MAX_RECORDS {
            return Err(StoreError::Invalid("too many rootfs records"));
        }
        let name = e.file_name();
        let stem = name
            .to_str()
            .and_then(|s| s.strip_suffix(".json"))
            .ok_or(StoreError::Invalid("rootfs record name"))?;
        let rec: RootfsRecord =
            parse_document(&read_file(&e.path(), RECORD_CAP)?).map_err(|_| StoreError::Invalid("rootfs record"))?;
        if rec.sha256.as_str() != stem {
            return Err(StoreError::Invalid("rootfs record name"));
        }
        out.entry(rec.image_ref.as_str().to_owned()).or_default().push(rec);
    }
    Ok(out)
}

/// The fetch state of source `fat` for `snapshot`: one record per named image.
pub fn fat_state(
    clean: &Path,
    snapshot: &Label,
    images: &[String],
    sources: &SourcesFile,
) -> Result<FetchState, StoreError> {
    if images.is_empty() {
        return Err(StoreError::Invalid("no fat image named"));
    }
    if images.iter().any(|i| !valid_fat_image_ref(i)) {
        return Err(StoreError::Invalid("fat image reference"));
    }
    let entry = terms::entry(sources, FAT_SOURCE).map_err(|_| StoreError::Invalid("fat source terms"))?;
    let terms = terms::effective_terms(entry).map_err(|_| StoreError::Invalid("fat source terms"))?;
    let source = Label::new(FAT_SOURCE).map_err(|_| StoreError::Invalid("fat source"))?;
    let records = read_records(clean)?;
    let mut state = FetchState {
        source: FAT_SOURCE.to_owned(),
        snapshot: snapshot.to_string(),
        complete: true,
        ..FetchState::default()
    };
    for image in images {
        let rec = match records.get(image).map(Vec::as_slice) {
            Some([one]) => one,
            Some([]) | None => return Err(StoreError::Invalid("rootfs record missing")),
            Some(_) => return Err(StoreError::Invalid("rootfs record ambiguous")),
        };
        let tar = clean.join(Delivery::path_for(&rec.sha256, false));
        let m = fs::symlink_metadata(&tar).map_err(|_| StoreError::Invalid("rootfs tar missing"))?;
        if !m.is_file() || m.len() != rec.size {
            return Err(StoreError::Invalid("rootfs tar type or size"));
        }
        let source_ref = Lineage::new(image.as_str()).map_err(|_| StoreError::Invalid("fat image reference"))?;
        state.done.push(image.clone());
        state.records.push(ManifestRecord {
            schema: MANIFEST_SCHEMA.to_owned(),
            object_sha256: Some(rec.sha256.clone()),
            deliveries: vec![Delivery {
                delivered_sha256: rec.sha256.clone(),
                delivered_path: Delivery::path_for(&rec.sha256, false),
                member: None,
                source: source.clone(),
                source_ref,
                fetched_at: rec.created_at.clone(),
                terms: terms.clone(),
            }],
            first_seen: None,
            source_signature: None,
            source_tags: Vec::new(),
            source_file_type: None,
            family: Label::from_source("clean"),
            platform: Platform::Linux,
            corpus_kind: CorpusKind::Clean,
            size: Some(rec.size),
            partial: false,
            ranges: Vec::new(),
        });
    }
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Meta;
    use detection_bench_schema::canonical::write_document;
    use detection_bench_schema::forms::{Id, Timestamp};
    use detection_bench_schema::manifest::parse_manifest;
    use detection_bench_schema::rootfs::SCHEMA;

    fn sources() -> SourcesFile {
        let fat = "\n[[source]]\nid = \"fat\"\nenabled = true\nterms_url = \"https://www.debian.org/legal/licenses/\"\n\
                   terms_read = \"2026-12-07\"\naccepted_by = \"owner\"\nbenchmark = true\n";
        SourcesFile::parse(&format!("{}{fat}", crate::terms::tests::sources_toml(""))).unwrap()
    }

    fn image(c: char) -> String {
        format!("fat-debian@sha256:{}", c.to_string().repeat(64))
    }

    /// Writes a tar of `size` bytes and its record; returns the record path.
    fn put(clean: &Path, img: &str, sha: char, size: u64) -> std::path::PathBuf {
        let sha = Id::new(sha.to_string().repeat(64)).unwrap();
        let tar = clean.join(Delivery::path_for(&sha, false));
        fs::create_dir_all(tar.parent().unwrap()).unwrap();
        fs::write(&tar, vec![0u8; usize::try_from(size).unwrap()]).unwrap();
        let mut rec = RootfsRecord {
            schema: SCHEMA.to_owned(),
            image_ref: Lineage::new(img).unwrap(),
            sha256: sha.clone(),
            size,
            created_at: Timestamp::new("2026-12-08T03:00:00Z").unwrap(),
            files: 1,
            dirs: 1,
            links: 0,
            skipped_specials: 0,
            unreadable: 1,
            unreadable_paths: vec![Lineage::encode(b"/etc/shadow").unwrap()],
        };
        fs::create_dir_all(clean.join("rootfs")).unwrap();
        let p = clean.join("rootfs").join(format!("{sha}.json"));
        fs::write(&p, write_document(&mut rec).unwrap()).unwrap();
        p
    }

    #[test]
    fn seal_puts_fat_image_from_valid_rootfs_record() {
        let d = tempfile::tempdir().unwrap();
        let clean = d.path().join("clean");
        put(&clean, &image('1'), 'b', 1024);
        put(&clean, &image('2'), 'c', 512);
        let snap = Label::new("clean-20261208").unwrap();
        let st = fat_state(&clean, &snap, &[image('1')], &sources()).unwrap();
        let meta = Meta::new(d.path().join("meta"));
        let (n, _) = meta.seal_snapshot(&snap, &[st]).unwrap();
        assert_eq!(n, 1, "only the named image");
        let recs =
            parse_manifest(&fs::read(d.path().join("meta/snapshots/clean-20261208/manifest.jsonl")).unwrap()).unwrap();
        let r = recs.first().unwrap();
        assert_eq!(r.object_sha256.as_ref().unwrap().as_str(), "b".repeat(64));
        assert_eq!(r.corpus_kind, CorpusKind::Clean);
        let dl = r.deliveries.first().unwrap();
        assert_eq!(dl.source_ref.as_str(), image('1'));
        assert_eq!(dl.source.as_str(), FAT_SOURCE);
    }

    #[test]
    fn seal_refuses_missing_or_invalid_rootfs_record() {
        let snap = Label::new("clean-20261208").unwrap();
        let refused = |setup: &dyn Fn(&Path), images: &[String]| {
            let d = tempfile::tempdir().unwrap();
            let clean = d.path().join("clean");
            fs::create_dir_all(&clean).unwrap();
            setup(&clean);
            fat_state(&clean, &snap, images, &sources()).is_err()
        };
        let one = [image('1')];
        // No rootfs directory, or no record for the named image.
        assert!(refused(&|_| {}, &one));
        assert!(refused(&|c| drop(put(c, &image('2'), 'c', 8)), &one));
        // Invalid record: wrong schema, name not its sha256, unknown field, a link.
        assert!(refused(
            &|c| {
                let p = put(c, &image('1'), 'b', 8);
                let t = fs::read_to_string(&p)
                    .unwrap()
                    .replace("prx-bench-rootfs/1", "prx-bench-rootfs/2");
                fs::write(p, t).unwrap();
            },
            &one
        ));
        assert!(refused(
            &|c| {
                let p = put(c, &image('1'), 'b', 8);
                fs::rename(&p, c.join("rootfs").join(format!("{}.json", "d".repeat(64)))).unwrap();
            },
            &one
        ));
        assert!(refused(
            &|c| {
                let p = put(c, &image('1'), 'b', 8);
                let t = fs::read_to_string(&p).unwrap().replacen('{', "{\"extra\": 1,", 1);
                fs::write(p, t).unwrap();
            },
            &one
        ));
        assert!(refused(
            &|c| {
                let p = put(c, &image('1'), 'b', 8);
                let real = c.join("real.json");
                fs::rename(&p, &real).unwrap();
                std::os::unix::fs::symlink(&real, &p).unwrap();
            },
            &one
        ));
        // An unrelated invalid file also refuses (fail closed).
        assert!(refused(
            &|c| {
                put(c, &image('1'), 'b', 8);
                fs::write(c.join("rootfs/notes.txt"), b"x").unwrap();
            },
            &one
        ));
        // Tar missing or of another size.
        assert!(refused(
            &|c| {
                put(c, &image('1'), 'b', 8);
                fs::remove_file(c.join(Delivery::path_for(&Id::new("b".repeat(64)).unwrap(), false))).unwrap();
            },
            &one
        ));
        assert!(refused(
            &|c| {
                put(c, &image('1'), 'b', 8);
                fs::write(
                    c.join(Delivery::path_for(&Id::new("b".repeat(64)).unwrap(), false)),
                    b"short",
                )
                .unwrap();
            },
            &one
        ));
        // Two records for one image; a bad reference; no image named.
        assert!(refused(
            &|c| {
                put(c, &image('1'), 'b', 8);
                put(c, &image('1'), 'c', 8);
            },
            &one
        ));
        assert!(refused(
            &|c| drop(put(c, &image('1'), 'b', 8)),
            &["debian:latest".to_owned()]
        ));
        assert!(refused(&|c| drop(put(c, &image('1'), 'b', 8)), &[]));
        // The fat source must be in the sources front matter.
        let d = tempfile::tempdir().unwrap();
        let clean = d.path().join("clean");
        put(&clean, &image('1'), 'b', 8);
        let no_fat = SourcesFile::parse(&crate::terms::tests::sources_toml("")).unwrap();
        assert!(fat_state(&clean, &snap, &one, &no_fat).is_err());
        // Nothing is sealed after a refusal: the caller never reaches seal_snapshot.
        assert!(!Meta::new(d.path().join("meta")).is_sealed(&snap));
    }
}
