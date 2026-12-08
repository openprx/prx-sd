//! Tests of the orchestrator (P010 E1): the hash short-circuit policy, the
//! oversized object, failed engines, the gate, and merge row 17.

#![allow(clippy::indexing_slicing, clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use prx_sd_engine::{
    Authority, CostClass, DetectOutcome, Detector, EngineCore, EngineCtx, EngineDescriptor, EngineId, EngineKind,
    EngineState, Gate, InputMode, Limit, Limits, OutcomeKind, RunStatus, ScanObject,
};

use crate::config::ScanConfig;
use crate::engine::ScanEngine;
use crate::engines::HashEngine;
use crate::orchestrator::{Orchestrator, ScanOptions};
use crate::result::{
    Detection, DetectionType, EvidenceOrigin, Incomplete, LevelSource, ScanResult, Severity, SkipReason, ThreatLevel,
};

/// A test detector: records whether it ran and returns `finding`, or
/// panics when `panics` is set.
struct Probe {
    descriptor: EngineDescriptor,
    finding: Option<Detection>,
    panics: bool,
    ran: AtomicBool,
}

impl Probe {
    fn new(id: &str, cost: CostClass, authority: Authority) -> Self {
        Self {
            descriptor: EngineDescriptor::new(
                EngineId::new(id).expect("id"),
                EngineKind::Detector,
                semver::Version::new(0, 1, 0),
                InputMode::Stream,
                cost,
                authority,
                Limits::new(1000, 0, 1024 * 1024, 0),
            ),
            finding: None,
            panics: false,
            ran: AtomicBool::new(false),
        }
    }

    fn finding(mut self, severity: Severity) -> Self {
        self.finding = Some(Detection::new(
            DetectionType::Plugin,
            severity,
            LevelSource::PluginScore,
            format!("{}.Finding", self.descriptor.id),
        ));
        self
    }

    fn gated(mut self) -> Self {
        self.descriptor = self.descriptor.with_gate(Gate::OnlyIfNoFinding);
        self
    }

    fn ran(&self) -> bool {
        self.ran.load(Ordering::SeqCst)
    }
}

impl EngineCore for Probe {
    fn descriptor(&self) -> &EngineDescriptor {
        &self.descriptor
    }

    fn state(&self) -> EngineState {
        EngineState::Ready
    }

    fn content_version(&self) -> Option<String> {
        None
    }
}

impl Detector for Probe {
    fn detect(&self, _obj: &ScanObject, _ctx: &mut EngineCtx<'_>) -> DetectOutcome {
        self.ran.store(true, Ordering::SeqCst);
        assert!(!self.panics, "probe asked to panic");
        DetectOutcome::new(self.finding.iter().cloned().collect(), Vec::new(), RunStatus::Complete)
    }
}

fn engine_with(config: impl FnOnce(ScanConfig) -> ScanConfig) -> (tempfile::TempDir, ScanEngine) {
    let dir = tempfile::tempdir().expect("temp dir");
    let sig_dir = dir.path().join("signatures");
    let yara_dir = dir.path().join("yara");
    std::fs::create_dir_all(&sig_dir).expect("create sig dir");
    std::fs::create_dir_all(&yara_dir).expect("create yara dir");
    let base = ScanConfig::default()
        .with_signatures_dir(sig_dir)
        .with_yara_rules_dir(yara_dir)
        .with_quarantine_dir(dir.path().join("quarantine"));
    (dir, ScanEngine::new(config(base)).expect("engine init"))
}

fn object(data: &[u8]) -> ScanObject {
    ScanObject::from_buffer(Arc::from(data), PathBuf::from("object.bin"))
}

fn run_of<'a>(result: &'a ScanResult, id: &str) -> &'a prx_sd_engine::EngineRun {
    result
        .engines
        .iter()
        .find(|r| r.id.as_str() == id)
        .unwrap_or_else(|| panic!("no run of {id}: {:#?}", result.engines))
}

#[test]
fn hash_short_circuit_policy() {
    let (_dir, engine) = engine_with(|c| c);
    let bad = b"short-circuit known bad".to_vec();
    engine
        .signatures
        .as_database()
        .expect("database opened")
        .import_hashes(&[(prx_sd_signatures::hash::sha256_hash(&bad), "Test.Known.Bad".to_string())])
        .expect("import");
    let hash: Arc<dyn Detector> = Arc::new(HashEngine::new(Arc::clone(&engine.signatures)).expect("hash"));

    for short_circuit in [true, false] {
        let moderate = Arc::new(Probe::new(
            "plugin-moderate",
            CostClass::Moderate,
            Authority::new(Severity::High, false),
        ));
        let expensive = Arc::new(Probe::new(
            "plugin-expensive",
            CostClass::Expensive,
            Authority::new(Severity::High, false),
        ));
        // Registered first, planned last: cheap before moderate before
        // expensive.
        let orchestrator = Orchestrator::new(vec![
            Arc::clone(&expensive) as Arc<dyn Detector>,
            Arc::clone(&moderate) as Arc<dyn Detector>,
            Arc::clone(&hash),
        ]);
        let r = orchestrator.scan(&mut object(&bad), ScanOptions { short_circuit });
        assert_eq!(r.threat_level, ThreatLevel::Malicious);
        assert_eq!(r.threat_name.as_deref(), Some("Test.Known.Bad"));
        // The merged record lists the runs in canonical order (the built-in
        // engines, then by id), whatever the run order was.
        let order: Vec<&str> = r.engines.iter().map(|run| run.id.as_str()).collect();
        assert_eq!(order, ["hash", "plugin-expensive", "plugin-moderate"]);
        // E0-D1: a hash hit never stops the cheap and moderate engines.
        assert!(moderate.ran());
        assert_eq!(expensive.ran(), !short_circuit, "short_circuit {short_circuit}");
        let expected = if short_circuit {
            OutcomeKind::Skipped
        } else {
            OutcomeKind::Findings
        };
        assert_eq!(run_of(&r, "plugin-expensive").outcome, expected);
        assert_eq!(run_of(&r, "plugin-expensive").status, RunStatus::Complete);
        assert_eq!(r.incomplete, Vec::new());
    }

    // Without a decisive finding the expensive engine runs.
    let expensive = Arc::new(Probe::new(
        "plugin-expensive",
        CostClass::Expensive,
        Authority::new(Severity::High, false),
    ));
    let orchestrator = Orchestrator::new(vec![hash, Arc::clone(&expensive) as Arc<dyn Detector>]);
    let r = orchestrator.scan(&mut object(b"not in the database"), ScanOptions::default());
    assert!(expensive.ran());
    assert_eq!(r.threat_level, ThreatLevel::Clean);
}

#[test]
fn raise_only_or_medium_findings_never_short_circuit() {
    for (authority, severity) in [
        (Authority::new(Severity::Critical, true), Severity::High),
        (Authority::new(Severity::High, false), Severity::Medium),
    ] {
        let cheap = Arc::new(Probe::new("plugin-cheap", CostClass::Cheap, authority).finding(severity));
        let expensive = Arc::new(Probe::new(
            "plugin-expensive",
            CostClass::Expensive,
            Authority::new(Severity::High, false),
        ));
        let orchestrator = Orchestrator::new(vec![
            Arc::clone(&cheap) as Arc<dyn Detector>,
            Arc::clone(&expensive) as Arc<dyn Detector>,
        ]);
        let r = orchestrator.scan(&mut object(b"payload"), ScanOptions::default());
        assert!(expensive.ran(), "{authority:?} {severity:?}");
        assert_eq!(r.detections.len(), 1);
        assert_eq!(
            r.detections[0].engine.as_ref().map(EngineId::as_str),
            Some("plugin-cheap")
        );
        assert_eq!(r.detections[0].origin, EvidenceOrigin::Host);
    }
}

#[test]
fn oversized_object_is_incomplete_size_never_clean() {
    let (_dir, engine) = engine_with(|c| c.with_max_file_size(10));
    let data = b"this content is longer than ten bytes";
    let r = engine.orchestrator.scan(&mut object(data), ScanOptions::default());
    assert_ne!(r.threat_level, ThreatLevel::Clean, "{r:#?}");
    assert_eq!(r.threat_level, ThreatLevel::Suspicious);
    let size = data.len() as u64;
    assert!(
        r.incomplete.contains(&Incomplete::Object {
            limit: Limit::Size { size, limit: 10 }
        }),
        "{:#?}",
        r.incomplete
    );
    assert_eq!(r.threat_name.as_deref(), Some("Scan.Incomplete.Size"));
    assert_eq!(r.detection_type, Some(DetectionType::Limit));
    assert!(!r.permits_automatic_action());
    // The stream engine still ran; the buffer engines were skipped for size.
    assert_eq!(run_of(&r, "hash").status, RunStatus::Complete);
    assert_eq!(run_of(&r, "hash").bytes_read, size);
    for id in ["yara-x", "heuristic"] {
        let run = run_of(&r, id);
        assert_eq!(run.outcome, OutcomeKind::Skipped, "{id}");
        assert_eq!(
            run.status,
            RunStatus::Incomplete {
                limit: Limit::Size { size, limit: 10 }
            },
            "{id}"
        );
    }
}

#[test]
fn object_grown_past_the_limit_while_read_is_incomplete_size() {
    // Audit M1: 4 bytes when opened, 20 when the engines read it.
    let (dir, engine) = engine_with(|c| c.with_max_file_size(10));
    let path = dir.path().join("growing.txt");
    std::fs::write(&path, b"tiny").expect("write");
    let file = std::fs::File::open(&path).expect("open");
    let mut obj = ScanObject::from_file(file, path.clone()).expect("object");
    assert_eq!(obj.identity().size, 4);
    std::fs::write(&path, b"grown to twenty byte").expect("grow");

    let r = engine.orchestrator.scan(&mut obj, ScanOptions::default());
    assert_eq!(r.threat_level, ThreatLevel::Suspicious, "{r:#?}");
    assert_eq!(r.threat_name.as_deref(), Some("Scan.Incomplete.Size"));
    // The buffer read stops at the limit plus one byte.
    let seen = Limit::Size { size: 11, limit: 10 };
    assert!(
        r.incomplete.contains(&Incomplete::Object { limit: seen.clone() }),
        "{:#?}",
        r.incomplete
    );
    assert!(
        r.details
            .iter()
            .any(|d| d == "scan incomplete: object of 11 bytes is larger than the limit of 10 bytes"),
        "{:#?}",
        r.details
    );
    for id in ["yara-x", "heuristic"] {
        let run = run_of(&r, id);
        assert_eq!(run.status, RunStatus::Incomplete { limit: seen.clone() }, "{id}");
        assert_eq!(run.outcome, OutcomeKind::Findings, "{id} ran and stopped");
    }
    assert_eq!(run_of(&r, "hash").status, RunStatus::Complete);
    assert_eq!(r.file_stamp, None, "a file that changed records no identity");
    assert!(!r.permits_automatic_action());
}

#[test]
fn oversized_known_bad_object_is_malicious() {
    let (_dir, engine) = engine_with(|c| c.with_max_file_size(10));
    let data = b"this known-bad content is longer than ten bytes";
    engine
        .signatures
        .as_database()
        .expect("database opened")
        .import_hashes(&[(prx_sd_signatures::hash::sha256_hash(data), "Test.Big.Bad".to_string())])
        .expect("import");
    let r = engine.orchestrator.scan(&mut object(data), ScanOptions::default());
    assert_eq!(r.threat_level, ThreatLevel::Malicious, "{r:#?}");
    assert_eq!(r.threat_name.as_deref(), Some("Test.Big.Bad"));
    assert_eq!(r.detection_type, Some(DetectionType::Hash));
    assert!(r.incomplete.contains(&Incomplete::Object {
        limit: Limit::Size {
            size: data.len() as u64,
            limit: 10
        }
    }));
}

#[test]
fn panicking_engine_is_a_failed_run_never_clean() {
    let mut probe = Probe::new("plugin-broken", CostClass::Cheap, Authority::new(Severity::High, false));
    probe.panics = true;
    let probe = Arc::new(probe);
    let orchestrator = Orchestrator::new(vec![Arc::clone(&probe) as Arc<dyn Detector>]);
    let r = orchestrator.scan(&mut object(b"payload"), ScanOptions::default());
    assert!(probe.ran());
    assert_ne!(r.threat_level, ThreatLevel::Clean, "{r:#?}");
    assert!(matches!(run_of(&r, "plugin-broken").status, RunStatus::Failed { .. }));
    let id = EngineId::new("plugin-broken").expect("id");
    assert!(
        r.incomplete.contains(&Incomplete::Engine {
            engine: id.clone(),
            limit: Limit::EngineUnavailable { engine: id }
        }),
        "{:#?}",
        r.incomplete
    );
}

#[test]
fn gated_engine_runs_only_without_a_finding() {
    for (severity, gated_runs) in [(None, true), (Some(Severity::Info), true), (Some(Severity::Low), false)] {
        let mut first = Probe::new(
            "plugin-first",
            CostClass::Expensive,
            Authority::new(Severity::High, false),
        );
        if let Some(severity) = severity {
            first = first.finding(severity);
        }
        let first = Arc::new(first);
        let gated =
            Arc::new(Probe::new("plugin-gated", CostClass::Cheap, Authority::new(Severity::High, false)).gated());
        let orchestrator = Orchestrator::new(vec![
            Arc::clone(&gated) as Arc<dyn Detector>,
            Arc::clone(&first) as Arc<dyn Detector>,
        ]);
        let r = orchestrator.scan(&mut object(b"payload"), ScanOptions::default());
        assert!(first.ran());
        assert_eq!(gated.ran(), gated_runs, "{severity:?}");
        // The cheap gated engine saw the expensive engine's finding: it ran
        // after it.
        assert_eq!(r.engines.len(), 2);
    }
}

#[tokio::test]
async fn merge_row_17_excluded_path_is_clean_and_skipped() {
    // Contract 6.5 row 17: a user exclusion is decided before any engine
    // runs; the result is Clean, skipped, and names no engine.
    let (dir, engine) = engine_with(|mut c| {
        c.exclude_paths = vec!["/excluded_dir".to_string()];
        c
    });
    let excluded = dir.path().join("excluded_dir");
    std::fs::create_dir_all(&excluded).expect("create excluded dir");
    let file = excluded.join("test.bin");
    std::fs::write(
        &file,
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
    )
    .expect("write");
    let r = engine.scan_file(&file).await.expect("scan");
    assert_eq!(r.threat_level, ThreatLevel::Clean);
    assert_eq!(r.skipped, Some(SkipReason::UserExclusion));
    assert_eq!(r.engines, Vec::new());
    assert_eq!(r.incomplete, Vec::new());
}

/// Merge train: the engine `hash` looks up MD5 and SHA-1 entries (P007
/// batch 3) besides SHA-256, and a sized entry only at its size.
#[test]
fn hash_engine_finds_sha1_and_sized_md5_entries() {
    let (_dir, engine) = engine_with(|c| c);
    let sha1_data = b"synthetic object known by its sha-1".to_vec();
    let md5_data = b"synthetic object known by its md5 and size".to_vec();
    let md5_size = u64::try_from(md5_data.len()).expect("size");
    let md5_entry = |size: u64, name: &str| prx_sd_signatures::HashEntry {
        kind: prx_sd_signatures::HashKind::Md5,
        digest: prx_sd_signatures::hash::md5_hash(&md5_data),
        size: Some(size),
        name: name.to_string(),
    };
    let hash_names = |r: &ScanResult| -> Vec<String> {
        r.detections
            .iter()
            .filter(|d| d.layer == DetectionType::Hash)
            .map(|d| d.name.clone())
            .collect()
    };
    let db = engine.signatures.as_database().expect("database opened");
    db.import_entries(&[
        prx_sd_signatures::HashEntry {
            kind: prx_sd_signatures::HashKind::Sha1,
            digest: prx_sd_signatures::hash::sha1_hash(&sha1_data),
            size: None,
            name: "Test.Sha1.Bad".to_string(),
        },
        md5_entry(md5_size + 1, "Test.Md5.WrongSize"),
    ])
    .expect("import");
    let r = engine
        .orchestrator
        .scan(&mut object(&sha1_data), ScanOptions::default());
    assert_eq!(r.threat_level, ThreatLevel::Malicious, "{r:#?}");
    assert_eq!(r.threat_name.as_deref(), Some("Test.Sha1.Bad"));

    // The digest of `md5_data` under another size does not match it.
    let r = engine.orchestrator.scan(&mut object(&md5_data), ScanOptions::default());
    assert_eq!(hash_names(&r), Vec::<String>::new(), "{r:#?}");
    assert_eq!(r.threat_level, ThreatLevel::Clean, "{r:#?}");

    // The same digest at the right size does, and the wrongly sized entry
    // still does not.
    db.import_entries(&[md5_entry(md5_size, "Test.Md5.Sized")])
        .expect("import");
    let r = engine.orchestrator.scan(&mut object(&md5_data), ScanOptions::default());
    assert_eq!(r.threat_name.as_deref(), Some("Test.Md5.Sized"), "{r:#?}");
    assert_eq!(hash_names(&r), vec!["Test.Md5.Sized".to_string()], "{r:#?}");
}

/// Merge train: the engine `heuristic` scores a Mach-O it cannot parse as a
/// partial Mach-O (`scanner::heuristic_input`), never Clean.
#[test]
fn heuristic_engine_scores_an_unparsable_macho_as_partial() {
    let (_dir, engine) = engine_with(|c| c);
    let mut data = vec![0u8; 256];
    data[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
    data[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes());
    data[12..16].copy_from_slice(&2u32.to_le_bytes());
    data[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    let r = engine.orchestrator.scan(&mut object(&data), ScanOptions::default());
    assert_ne!(r.threat_level, ThreatLevel::Clean, "{r:#?}");
    assert_eq!(run_of(&r, "heuristic").status, RunStatus::Complete);
}

/// Spot check MT-1: a fat Mach-O with 45 entries whose slices all start at
/// 0x10000 or later is a Mach-O only by its slice offsets, which lie past the
/// prefix the orchestrator classifies. The engine `heuristic` decides the
/// type from the whole buffer, as the pre-E1 scanner did, so the file is
/// scored as a Mach-O (the junk slices make it partial) and is not Clean.
#[test]
fn heuristic_engine_recognises_a_fat_macho_past_the_prefix() {
    let (_dir, engine) = engine_with(|c| c);
    let data = crate::engine_port_tests::fat_macho(45, 0x1_0000);
    let mut obj = object(&data);
    assert_eq!(obj.prefix().len(), prx_sd_engine::PREFIX_LEN);
    assert_eq!(
        crate::magic::detect_magic(obj.prefix()),
        crate::magic::FileType::Unknown
    );
    assert_eq!(crate::magic::detect_magic(&data), crate::magic::FileType::MachO);
    let r = engine.orchestrator.scan(&mut obj, ScanOptions::default());
    assert_ne!(r.threat_level, ThreatLevel::Clean, "{r:#?}");
    let run = run_of(&r, "heuristic");
    assert_eq!(run.status, RunStatus::Complete);
    assert_eq!(run.outcome, OutcomeKind::Findings, "{r:#?}");
}
