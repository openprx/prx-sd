//! `prx-bench-scan synth-corpus` (design 3.4, R2-F2, 18.3 dry run).
//!
//! Writes a synthetic malicious snapshot for dry runs: AES ZIPs of EICAR
//! variants, a few harmless files, one archive with a wrong password (a
//! `corrupt` member), and allow-listed generated models from
//! [`crate::gen_models`]. Everything is inert and nothing is executed.
//! Objects go to `/corpus-synth/objects/<aa>/<sha256>.zip`; the sealed
//! manifest to `/meta/snapshots/corpus-synth-<yyyymmdd>/`. The step never
//! mounts `prx-corpus-enc`.

use std::io::{Cursor, Write};
use std::path::Path;

use anyhow::{Context, Result, bail};
use detection_bench_schema::canonical::sha256_hex;
use detection_bench_schema::enums::{CorpusKind, HashPublication, MlUse, Platform};
use detection_bench_schema::forms::{Date, Id, Label, Lineage, Name, Timestamp};
use detection_bench_schema::manifest::{Delivery, ManifestRecord, SCHEMA, Terms, seal, write_manifest};

use crate::gen_models;

/// The EICAR test string (inert by definition).
pub const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

/// The archive password of the synthetic source (`decrypt::password_for`).
const PASSWORD: &str = "infected";

fn aes_zip(members: &[(String, Vec<u8>)], password: &str) -> Result<Vec<u8>> {
    let mut buf = Cursor::new(Vec::new());
    {
        let mut w = zip::ZipWriter::new(&mut buf);
        let o = zip::write::SimpleFileOptions::default().with_aes_encryption(zip::AesMode::Aes256, password);
        for (name, data) in members {
            w.start_file(name.as_str(), o)?;
            w.write_all(data)?;
        }
        w.finish()?;
    }
    Ok(buf.into_inner())
}

/// One synthetic object before it is written.
struct Planned {
    members: Vec<(String, Vec<u8>)>,
    password: &'static str,
    kind: CorpusKind,
    signature: &'static str,
    platform: Platform,
}

fn plan(count: u32, seed: u64) -> Vec<Planned> {
    let families = ["synth-alpha", "synth-beta", "synth-gamma", "synth-delta"];
    let mut out = Vec::new();
    for i in 0..count {
        let fam = families.get((i % 4) as usize).copied().unwrap_or("synth-alpha");
        // EICAR variants: the string itself, then the string with a suffix.
        let mut bytes = EICAR.to_vec();
        if i % 3 != 0 {
            bytes.extend_from_slice(format!("\nsynthetic variant {i}\n").as_bytes());
        }
        out.push(Planned {
            members: vec![(format!("sample-{i}"), bytes)],
            password: PASSWORD,
            kind: CorpusKind::Malware,
            signature: fam,
            platform: Platform::Any,
        });
    }
    // Harmless files labelled malicious: detection misses for the report.
    for i in 0..4u32 {
        out.push(Planned {
            members: vec![(format!("plain-{i}"), format!("synthetic plain text {i}\n").into_bytes())],
            password: PASSWORD,
            kind: CorpusKind::Malware,
            signature: "synth-miss",
            platform: Platform::Linux,
        });
    }
    // A two-member archive.
    out.push(Planned {
        members: vec![("a".into(), EICAR.to_vec()), ("b".into(), b"second member\n".to_vec())],
        password: PASSWORD,
        kind: CorpusKind::Malware,
        signature: "synth-multi",
        platform: Platform::Any,
    });
    // A wrong password: every member is corrupt.
    out.push(Planned {
        members: vec![("x".into(), b"never readable\n".to_vec())],
        password: "not-the-password",
        kind: CorpusKind::Malware,
        signature: "synth-corrupt",
        platform: Platform::Any,
    });
    // Generated models from the allow-listed recipes only.
    for g in gen_models::generate(seed, 4) {
        out.push(Planned {
            members: vec![(format!("model.{}", g.bucket), g.bytes)],
            password: PASSWORD,
            kind: CorpusKind::ModelMalicious,
            signature: "synth-model",
            platform: Platform::Any,
        });
    }
    out
}

fn ensure_dir(p: &Path) -> Result<()> {
    std::fs::create_dir_all(p).with_context(|| format!("create {}", p.display()))
}

/// Writes the synthetic snapshot. Returns its name and manifest hash.
pub fn synth(corpus: &Path, meta: &Path, date: &Date, count: u32, seed: u64) -> Result<(String, Id)> {
    if count == 0 || count > 100_000 {
        bail!("--count must be 1 to 100000");
    }
    for g in gen_models::generate(seed, 4) {
        gen_models::check_generated(&g)
            .map_err(|e| anyhow::anyhow!("generated model outside the allow-list: {e:?}"))?;
    }
    let name = format!("corpus-synth-{}", date.as_str().replace('-', ""));
    let snap = meta.join("snapshots").join(&name);
    if snap.exists() {
        bail!("snapshot {name} exists");
    }
    let fetched = Timestamp::new(format!("{}T00:00:00Z", date.as_str()))?;
    let mut records = Vec::new();
    for (i, p) in plan(count, seed).into_iter().enumerate() {
        let zip = aes_zip(&p.members, p.password)?;
        let id = Id::new(sha256_hex(&zip))?;
        let delivered_path = Delivery::path_for(&id, true);
        let dst = corpus.join(&delivered_path);
        ensure_dir(dst.parent().context("object path")?)?;
        if !dst.exists() {
            std::fs::write(&dst, &zip)?;
        }
        let object_sha256 = match p.members.as_slice() {
            [(_, only)] if p.password == PASSWORD => Some(Id::new(sha256_hex(only))?),
            _ => None,
        };
        records.push(ManifestRecord {
            schema: SCHEMA.to_owned(),
            object_sha256,
            deliveries: vec![Delivery {
                delivered_sha256: id,
                delivered_path,
                member: None,
                source: Label::new("synth")?,
                source_ref: Lineage::new(format!("synth:{i}"))?,
                fetched_at: fetched.clone(),
                terms: Terms {
                    benchmark: true,
                    ml_use: MlUse::Forbidden,
                    consent_ref: None,
                    hash_publication: HashPublication::Forbidden,
                },
            }],
            first_seen: Some(fetched.clone()),
            source_signature: Some(Name::new(p.signature)?),
            source_tags: vec![],
            source_file_type: None,
            family: Label::new(p.signature)?,
            platform: p.platform,
            corpus_kind: p.kind,
            size: None,
            partial: false,
            ranges: vec![],
        });
    }
    let bytes = write_manifest(&mut records)?;
    ensure_dir(&snap)?;
    std::fs::write(snap.join("manifest.jsonl"), &bytes)?;
    std::fs::write(snap.join("SEALED"), seal(&bytes))?;
    Ok((name, Id::new(sha256_hex(&bytes))?))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::decrypt::{self, tests::sources};
    use crate::hashstore::HashStore;
    use detection_bench_schema::enums::Purpose;
    use detection_bench_schema::manifest::parse_manifest;

    #[test]
    fn synth_corpus_writes_sealed_inert_snapshot() {
        let d = tempfile::tempdir().unwrap();
        let (corpus, meta) = (d.path().join("corpus"), d.path().join("meta"));
        let date = Date::new("2026-12-08").unwrap();
        let (name, sha) = synth(&corpus, &meta, &date, 12, 7).unwrap();
        assert_eq!(name, "corpus-synth-20261208");
        let m = std::fs::read(meta.join("snapshots").join(&name).join("manifest.jsonl")).unwrap();
        assert_eq!(sha256_hex(&m), sha.as_str());
        let recs = parse_manifest(&m).unwrap();
        assert_eq!(recs.len(), 12 + 4 + 1 + 1 + gen_models::generate(7, 4).len());
        // Every object decrypts with the synth password except the corrupt one.
        let src = sources(&[]);
        let work = tempfile::tempdir().unwrap();
        let mut store = HashStore::open(work.path()).unwrap();
        let mut corrupt = 0;
        for r in &recs {
            let dl = &r.deliveries[0];
            let bytes = std::fs::read(corpus.join(&dl.delivered_path)).unwrap();
            let out = decrypt::decrypt(Purpose::Benchmark, dl, &src, &bytes, &mut store).unwrap();
            corrupt += out.corrupt.len();
            assert_eq!(out.unencrypted, 0);
        }
        assert_eq!(corrupt, 1);
        assert!(
            synth(&corpus, &meta, &date, 12, 7).is_err(),
            "an existing snapshot is never rewritten"
        );
    }
}
