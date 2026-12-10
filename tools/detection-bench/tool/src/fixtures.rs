//! Test fixtures: a small `results.json` built in memory (inert data only).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use detection_bench_schema::enums::{Arch, CorpusKind, FileType, Level, ObjectStatus, Platform, Purpose};
use detection_bench_schema::forms::{Commit, Date, Digest, Id, Label, Lineage, Name, Timestamp};
use detection_bench_schema::results::{
    ClamavIdentity, ClamavVerdict, CorpusIdentity, Counters, Detection, Identity, ObjectRecord, ResultsFile, RunInfo,
    SignaturesIdentity, SplitId, SplitInfo, SplitMechanism, SplitVerdict, Verdicts, VmIdentity,
};

use crate::waivers::{Scope, Waiver};

pub fn id(n: u32) -> Id {
    Id::new(format!("{n:064x}")).unwrap()
}

pub fn identity() -> Identity {
    Identity {
        sd_commit: Commit::new("8d108070".repeat(5)).unwrap(),
        sd_sha256: id(900),
        bench_binaries: BTreeMap::from([(Label::new("prx-bench-scan").unwrap(), id(901))]),
        arch: Arch::Aarch64,
        signatures: SignaturesIdentity {
            prxsd_commit: Commit::new("a".repeat(40)).unwrap(),
            builtin_digest: id(902),
            retro_commit: None,
            retro_cutoff: None,
        },
        clamav: ClamavIdentity {
            engine: Name::new("1.4.3").unwrap(),
            db_version: Name::new("27000").unwrap(),
        },
        images: BTreeMap::from([(
            Label::new("scan").unwrap(),
            Digest::new(format!("sha256:{}", "c".repeat(64))).unwrap(),
        )]),
        vm: VmIdentity {
            name: Label::new("prx-bench").unwrap(),
            cpus: 8,
            memory_bytes: 34_359_738_368,
            kernel: Name::new("6.12.0").unwrap(),
            cpu_model: None,
        },
        threads: 6,
        aliases_sha256: id(903),
        types_sha256: id(904),
        waivers_sha256: id(905),
    }
}

fn det(name: &str) -> Detection {
    Detection {
        layer: Label::new("yara").unwrap(),
        name: Name::new(name).unwrap(),
        severity: Label::new("high").unwrap(),
        source: Label::new("builtin").unwrap(),
        level_source: Label::new("rule_severity").unwrap(),
    }
}

fn verdicts(splits: &[&str], level: Level, names: &[&str], clam: Option<Level>) -> Verdicts {
    let mut v = Verdicts::default();
    for s in splits {
        v.splits.insert(
            SplitId::new(*s).unwrap(),
            SplitVerdict {
                level,
                ml_engine_enabled: false,
                detections: names.iter().map(|n| det(n)).collect(),
                elapsed_us: 1000,
            },
        );
    }
    v.clamav = clam.map(|level| ClamavVerdict { level, name: None });
    v
}

pub fn object(n: u32, kind: CorpusKind, family: &str, lineage: &str, v: Verdicts) -> ObjectRecord {
    ObjectRecord {
        id: id(n),
        kind,
        lineage: Lineage::new(lineage).unwrap(),
        family: Label::new(family).unwrap(),
        file_type: FileType::Elf,
        source_file_type: Some(Label::new("elf").unwrap()),
        platform: Platform::Linux,
        source: Label::new(if matches!(kind, CorpusKind::Clean) {
            "distro-debian"
        } else {
            "mb"
        })
        .unwrap(),
        size: 100,
        status: ObjectStatus::Ok,
        verdicts: v,
        model: None,
    }
}

/// Six `mirai` objects (five strict detections), two of family `rare`, and
/// four clean hits: one object at two lineages and one more Malicious, one
/// Suspicious.
pub fn results_fixture() -> ResultsFile {
    let splits = ["all", "builtin", "nohash"];
    let mut objects = Vec::new();
    for n in 0..6u32 {
        let level = if n < 5 { Level::Malicious } else { Level::Clean };
        objects.push(object(
            n + 1,
            CorpusKind::Malware,
            "mirai",
            &format!("mb:{n}"),
            verdicts(
                &splits,
                level,
                if n < 5 { &["Mirai_A"] } else { &[] },
                Some(Level::Malicious),
            ),
        ));
    }
    for n in 0..2u32 {
        objects.push(object(
            n + 20,
            CorpusKind::Malware,
            "rare",
            &format!("mb:r{n}"),
            verdicts(&splits, Level::Malicious, &["Rare_A"], None),
        ));
    }
    objects.push(object(
        100,
        CorpusKind::Clean,
        "unknown",
        "c%21/dup-a",
        verdicts(&["all"], Level::Malicious, &["Clean.Hit"], None),
    ));
    objects.push(object(
        100,
        CorpusKind::Clean,
        "unknown",
        "c%21/dup-b",
        verdicts(&["all"], Level::Malicious, &["Clean.Hit"], None),
    ));
    objects.push(object(
        101,
        CorpusKind::Clean,
        "unknown",
        "c%21/other",
        verdicts(&["all"], Level::Malicious, &["Other.Hit"], None),
    ));
    objects.push(object(
        102,
        CorpusKind::Clean,
        "unknown",
        "c%21/susp",
        verdicts(&["all"], Level::Suspicious, &["Susp.Hit"], None),
    ));
    ResultsFile {
        schema: detection_bench_schema::results::SCHEMA.to_owned(),
        run: RunInfo {
            id: Name::new("20261208T030000Z-p010-h2").unwrap(),
            started: Timestamp::new("2026-12-08T03:00:00Z").unwrap(),
            finished: Timestamp::new("2026-12-08T04:00:00Z").unwrap(),
            purpose: Purpose::Benchmark,
        },
        identity: identity(),
        corpus: CorpusIdentity {
            mal_snapshot: Some(Label::new("corpus-20261208").unwrap()),
            mal_manifest_sha256: Some(id(950)),
            clean_snapshot: Some(Label::new("clean-20261208").unwrap()),
            clean_manifest_sha256: Some(id(951)),
        },
        splits: vec![
            SplitInfo {
                id: SplitId::new("all").unwrap(),
                mechanism: SplitMechanism::Default,
                cutoff: None,
            },
            SplitInfo {
                id: SplitId::new("builtin").unwrap(),
                mechanism: SplitMechanism::EmbeddedOnly,
                cutoff: None,
            },
            SplitInfo {
                id: SplitId::new("nohash").unwrap(),
                mechanism: SplitMechanism::EmptyLmdb,
                cutoff: None,
            },
        ],
        objects,
        clean_totals: None,
        perf: None,
        counters: Counters::default(),
    }
}

pub fn waiver_for(id: &Id, finding: &str) -> Vec<Waiver> {
    vec![Waiver {
        scope: Scope::Sha256(id.clone()),
        finding: Name::new(finding).unwrap(),
        expires: Date::new("2027-06-30").unwrap(),
    }]
}

/// One malicious manifest record whose only delivery is `hex` (inert data).
pub fn manifest_record(hex: &str) -> detection_bench_schema::manifest::ManifestRecord {
    use detection_bench_schema::enums::{HashPublication, MlUse};
    use detection_bench_schema::manifest::{Delivery, ManifestRecord, SCHEMA, Terms};
    let id = Id::new(hex).unwrap();
    ManifestRecord {
        schema: SCHEMA.to_owned(),
        object_sha256: None,
        deliveries: vec![Delivery {
            delivered_path: Delivery::path_for(&id, true),
            delivered_sha256: id,
            member: None,
            source: Label::new("mb").unwrap(),
            source_ref: Lineage::new(hex).unwrap(),
            fetched_at: Timestamp::new("2026-12-08T03:00:00Z").unwrap(),
            terms: Terms {
                benchmark: true,
                ml_use: MlUse::Forbidden,
                consent_ref: None,
                hash_publication: HashPublication::Allowed,
            },
        }],
        first_seen: None,
        source_signature: Some(Name::new("Mirai").unwrap()),
        source_tags: vec![Label::new("elf").unwrap()],
        source_file_type: Some(Label::new("elf").unwrap()),
        family: Label::new("mirai").unwrap(),
        platform: Platform::Linux,
        corpus_kind: CorpusKind::Malware,
        size: None,
        partial: false,
        ranges: vec![],
    }
}

/// Writes a sealed snapshot `meta/snapshots/<name>/{manifest.jsonl,SEALED}`
/// with one record per delivered hash; returns the manifest bytes.
pub fn sealed_snapshot(meta: &std::path::Path, name: &str, hexes: &[String]) -> Vec<u8> {
    use detection_bench_schema::manifest::{seal, write_manifest};
    let dir = meta.join("snapshots").join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let mut recs: Vec<_> = hexes.iter().map(|h| manifest_record(h)).collect();
    let bytes = write_manifest(&mut recs).unwrap();
    std::fs::write(dir.join("manifest.jsonl"), &bytes).unwrap();
    std::fs::write(dir.join("SEALED"), seal(&bytes)).unwrap();
    bytes
}
