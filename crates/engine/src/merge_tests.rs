//! The merge truth table of P010 E0 section 6.4, one test per row (row 17,
//! a user exclusion, never reaches the merge and is tested in
//! `prx-sd-core`), and the merge's order independence.

#![allow(clippy::indexing_slicing)]

use chrono::TimeZone as _;

use crate::annotation::{Annotation, TrustClass};
use crate::ctx::Limit;
use crate::id::{Authority, EngineId};
use crate::merge::{EngineNotes, MergeInputs, MergePolicy, merge};
use crate::object::ObjectIdentity;
use crate::outcome::{EngineError, EngineRun, OutcomeKind, RunStatus};
use crate::result::{
    ChildResult, Detection, DetectionType, INCOMPLETE_TIME_LIMIT_NAME, Incomplete, LevelSource, RuleTier, ScanResult,
    Severity, ThreatLevel,
};

fn id(s: &str) -> EngineId {
    EngineId::new(s).expect("engine id")
}

fn object() -> ObjectIdentity {
    ObjectIdentity::new("/scan/object.bin", None, 1024)
}

fn run(engine: &str, status: RunStatus) -> EngineRun {
    EngineRun::new(id(engine), "1.0.0".into(), None, OutcomeKind::Findings, status, 0, 0)
}

fn complete(engine: &str) -> EngineRun {
    run(engine, RunStatus::Complete)
}

fn finding(engine: &str, layer: DetectionType, severity: Severity, source: LevelSource, name: &str) -> Detection {
    let mut d = Detection::new(layer, severity, source, name);
    d.engine = Some(id(engine));
    d
}

fn hash(severity: Severity) -> Detection {
    finding(
        "hash",
        DetectionType::Hash,
        severity,
        LevelSource::HashMatch,
        "Test.Hash.Bad",
    )
}

fn heuristic(severity: Severity) -> Detection {
    finding(
        "heuristic",
        DetectionType::Heuristic,
        severity,
        LevelSource::HeuristicScore,
        "Heuristic.Score.40",
    )
}

fn yara(severity: Severity, name: &str) -> Detection {
    let mut d = finding(
        "yara-x",
        DetectionType::YaraRule,
        severity,
        LevelSource::RuleSeverity,
        name,
    );
    d.source = Some("builtin".into());
    d
}

fn trust(class: TrustClass) -> Annotation {
    Annotation::Trust { class }
}

fn prevalence() -> Annotation {
    Annotation::Prevalence {
        first_seen: chrono::Utc.timestamp_opt(1_800_000_000, 0).single().expect("time"),
        sightings: 1,
    }
}

/// Authorities as the compiled descriptors give them, plus a raise-only
/// plugin capped at High and a raise-only ML engine capped at Medium.
fn policy() -> MergePolicy {
    MergePolicy::new()
        .with_engine(id("hash"), Authority::new(Severity::Critical, false))
        .with_engine(id("yara-x"), Authority::new(Severity::Critical, false))
        .with_engine(id("heuristic"), Authority::new(Severity::High, false))
        .with_engine(id("plugin-x"), Authority::new(Severity::High, true))
        .with_engine(id("ml-elf"), Authority::new(Severity::Medium, true))
}

/// One merge with the given inputs and no notes.
struct Case {
    runs: Vec<EngineRun>,
    findings: Vec<Detection>,
    annotations: Vec<Annotation>,
    incompletes: Vec<Incomplete>,
    children: Vec<ChildResult>,
    policy: MergePolicy,
}

impl Case {
    fn new(runs: Vec<EngineRun>, findings: Vec<Detection>) -> Self {
        Self {
            runs,
            findings,
            annotations: Vec::new(),
            incompletes: Vec::new(),
            children: Vec::new(),
            policy: policy(),
        }
    }

    fn merge(&self) -> ScanResult {
        let object = object();
        merge(
            &MergeInputs {
                object: &object,
                runs: &self.runs,
                findings: &self.findings,
                notes: &[],
                annotations: &self.annotations,
                incompletes: &self.incompletes,
                children: &self.children,
                scan_time_ms: 7,
            },
            &self.policy,
        )
    }
}

/// The three engines of today's pipeline, all complete.
fn today() -> Vec<EngineRun> {
    vec![complete("hash"), complete("yara-x"), complete("heuristic")]
}

#[test]
fn merge_row_01_clean() {
    let r = Case::new(today(), Vec::new()).merge();
    assert_eq!(r.threat_level, ThreatLevel::Clean);
    assert_eq!(r.detection_type, None);
    assert_eq!(r.threat_name, None);
    assert_eq!(r.incomplete, Vec::new());
    assert_eq!(r.detections, Vec::new());
    assert_eq!(r.engines.len(), 3);
    assert_eq!(r.scan_time_ms, 7);
}

#[test]
fn merge_row_02_hash_high_malicious() {
    let r = Case::new(today(), vec![hash(Severity::High)]).merge();
    assert_eq!(r.threat_level, ThreatLevel::Malicious);
    assert_eq!(r.detection_type, Some(DetectionType::Hash));
    assert_eq!(r.threat_name.as_deref(), Some("Test.Hash.Bad"));
    assert!(r.permits_automatic_action());
}

#[test]
fn merge_row_03_heuristic_medium_suspicious() {
    let r = Case::new(today(), vec![heuristic(Severity::Medium)]).merge();
    assert_eq!(r.threat_level, ThreatLevel::Suspicious);
    assert_eq!(r.detection_type, Some(DetectionType::Heuristic));
    assert_eq!(r.threat_name.as_deref(), Some("Heuristic.Score.40"));
}

#[test]
fn merge_row_04_trust_platform_lowers_heuristic() {
    let mut case = Case::new(today(), vec![heuristic(Severity::Medium)]);
    case.annotations = vec![trust(TrustClass::Platform)];
    let r = case.merge();
    assert_eq!(r.threat_level, ThreatLevel::Clean);
    assert_eq!(r.detection_type, None);
    assert_eq!(r.detections[0].severity, Severity::Info);
    assert_eq!(r.detections[0].lowered_from, Some(Severity::Medium));
}

#[test]
fn merge_row_05_trust_never_lowers_high_yara() {
    let mut case = Case::new(today(), vec![yara(Severity::High, "Uncapped_High")]);
    case.annotations = vec![trust(TrustClass::Platform)];
    let r = case.merge();
    assert_eq!(r.threat_level, ThreatLevel::Malicious);
    assert_eq!(r.threat_name.as_deref(), Some("Uncapped_High"));
    assert_eq!(r.detections[0].lowered_from, None);
}

#[test]
fn merge_row_06_trust_never_lowers_hash() {
    let mut case = Case::new(today(), vec![hash(Severity::High)]);
    case.annotations = vec![trust(TrustClass::PackageVerified)];
    let r = case.merge();
    assert_eq!(r.threat_level, ThreatLevel::Malicious);
    assert_eq!(r.detections[0].severity, Severity::High);
    assert_eq!(r.detections[0].lowered_from, None);
}

fn disk_time_limit() -> Incomplete {
    Incomplete::YaraTimeLimit {
        tier: RuleTier::Disk,
        limit_ms: 2000,
    }
}

fn yara_timed_out() -> EngineRun {
    run(
        "yara-x",
        RunStatus::Incomplete {
            limit: Limit::Time { limit_ms: 2000 },
        },
    )
}

#[test]
fn merge_row_07_yara_time_limit_is_suspicious() {
    let mut case = Case::new(
        vec![complete("hash"), yara_timed_out(), complete("heuristic")],
        Vec::new(),
    );
    case.incompletes = vec![disk_time_limit()];
    let r = case.merge();
    assert_eq!(r.threat_level, ThreatLevel::Suspicious);
    assert_eq!(r.threat_name.as_deref(), Some(INCOMPLETE_TIME_LIMIT_NAME));
    // The tier entry stands for the run's own status: no second entry.
    assert_eq!(r.incomplete, [disk_time_limit()]);
    assert!(!r.permits_automatic_action());
}

#[test]
fn merge_row_08_builtin_high_survives_disk_time_limit() {
    let mut case = Case::new(
        vec![complete("hash"), yara_timed_out(), complete("heuristic")],
        vec![yara(Severity::High, "Builtin_High")],
    );
    case.incompletes = vec![disk_time_limit()];
    let r = case.merge();
    assert_eq!(r.threat_level, ThreatLevel::Malicious);
    assert_eq!(r.threat_name.as_deref(), Some("Builtin_High"));
    assert_eq!(r.incomplete, [disk_time_limit()]);
    assert!(r.permits_automatic_action(), "P008 N7: acts on the tier-1 verdict");
}

const OVERSIZE: Limit = Limit::Size {
    size: 150 * 1024 * 1024,
    limit: 100 * 1024 * 1024,
};

/// Hash ran over the stream; the two Buffer engines were skipped for size.
fn oversized_runs() -> Vec<EngineRun> {
    vec![
        complete("hash"),
        run("yara-x", RunStatus::Incomplete { limit: OVERSIZE }),
        run("heuristic", RunStatus::Incomplete { limit: OVERSIZE }),
    ]
}

#[test]
fn merge_row_09_oversized_is_incomplete_size() {
    let mut case = Case::new(oversized_runs(), Vec::new());
    case.incompletes = vec![Incomplete::Object { limit: OVERSIZE }];
    let r = case.merge();
    assert_eq!(r.threat_level, ThreatLevel::Suspicious);
    assert_eq!(r.threat_name.as_deref(), Some("Scan.Incomplete.Size"));
    assert_eq!(r.detection_type, Some(DetectionType::Limit));
    assert_eq!(
        r.incomplete,
        [
            Incomplete::Engine {
                engine: id("yara-x"),
                limit: OVERSIZE
            },
            Incomplete::Engine {
                engine: id("heuristic"),
                limit: OVERSIZE
            },
            Incomplete::Object { limit: OVERSIZE },
        ]
    );
    assert_eq!(r.engines[0].status, RunStatus::Complete, "hash ran");
    assert!(!r.permits_automatic_action(), "row 9 does not act");
}

#[test]
fn merge_row_10_oversized_known_bad_is_malicious() {
    let mut case = Case::new(oversized_runs(), vec![hash(Severity::High)]);
    case.incompletes = vec![Incomplete::Object { limit: OVERSIZE }];
    let r = case.merge();
    assert_eq!(r.threat_level, ThreatLevel::Malicious);
    assert_eq!(r.detection_type, Some(DetectionType::Hash));
    assert_eq!(r.incomplete.len(), 3);
    assert!(r.permits_automatic_action(), "row 10 acts on the completed hash engine");
}

#[test]
fn merge_row_11_raise_only_plugin_capped_at_authority() {
    let mut runs = today();
    runs.push(complete("plugin-x"));
    let r = Case::new(
        runs,
        vec![finding(
            "plugin-x",
            DetectionType::Plugin,
            Severity::Critical,
            LevelSource::PluginScore,
            "Plugin.x.Bad",
        )],
    )
    .merge();
    assert_eq!(r.threat_level, ThreatLevel::Malicious);
    let d = &r.detections[0];
    assert_eq!(d.severity, Severity::High);
    assert!(d.capped);
    assert_eq!(d.uncapped_severity, Some(Severity::Critical));
}

fn ml(severity: Severity) -> Detection {
    finding(
        "ml-elf",
        DetectionType::Ml,
        severity,
        LevelSource::MlScore,
        "Ml.Elf.Score",
    )
}

fn with_ml() -> Vec<EngineRun> {
    let mut runs = today();
    runs.push(complete("ml-elf"));
    runs
}

#[test]
fn merge_row_12_ml_capped_at_medium() {
    let r = Case::new(with_ml(), vec![ml(Severity::High)]).merge();
    assert_eq!(r.threat_level, ThreatLevel::Suspicious, "E-9");
    assert_eq!(r.detections[0].severity, Severity::Medium);
    assert!(r.detections[0].capped);
    assert!(!r.permits_automatic_action());
}

#[test]
fn merge_row_13_trust_notarized_lowers_ml() {
    let mut case = Case::new(with_ml(), vec![ml(Severity::Medium)]);
    case.annotations = vec![trust(TrustClass::DeveloperIdNotarized)];
    let r = case.merge();
    assert_eq!(r.threat_level, ThreatLevel::Clean);
    assert_eq!(r.detections[0].lowered_from, Some(Severity::Medium));
}

#[test]
fn merge_row_14_child_folds_into_parent() {
    let mut case = Case::new(today(), vec![heuristic(Severity::Medium)]);
    let mut child_hit = hash(Severity::High);
    child_hit.name = "Test.Child.Bad".into();
    case.children = vec![
        ChildResult::new(
            vec!["a.zip".into(), "x".into()],
            ThreatLevel::Malicious,
            vec![child_hit],
            Vec::new(),
        ),
        ChildResult::new(
            vec!["a.zip".into(), "clean.txt".into()],
            ThreatLevel::Clean,
            Vec::new(),
            Vec::new(),
        ),
    ];
    let r = case.merge();
    assert_eq!(r.threat_level, ThreatLevel::Malicious);
    assert_eq!(r.threat_name.as_deref(), Some("Test.Child.Bad"));
    assert_eq!(r.detection_type, Some(DetectionType::Hash));
    assert_eq!(r.children.len(), 1, "only children with a finding are listed");
    assert_eq!(r.children[0].lineage, ["a.zip", "x"]);
}

/// A Malicious child keeps its weight when another child is incomplete:
/// the incomplete marker never carries a verdict above Suspicious, so it
/// never takes the action away from the child's detection.
#[test]
fn merge_row_14_malicious_child_beside_incomplete_child_still_acts() {
    let mut case = Case::new(today(), vec![heuristic(Severity::Medium)]);
    let mut child_hit = hash(Severity::High);
    child_hit.name = "Test.Child.Bad".into();
    case.children = vec![
        ChildResult::new(
            vec!["a.zip".into(), "x".into()],
            ThreatLevel::Malicious,
            vec![child_hit],
            Vec::new(),
        ),
        ChildResult::new(
            vec!["a.zip".into(), "slow.bin".into()],
            ThreatLevel::Clean,
            Vec::new(),
            vec![disk_time_limit()],
        ),
    ];
    let r = case.merge();
    assert_eq!(r.threat_level, ThreatLevel::Malicious);
    assert_eq!(r.incomplete, [disk_time_limit()]);
    assert!(r.detections.iter().any(|d| d.level_source == LevelSource::ScanLimit));
    let basis = r.action_basis();
    assert_eq!(basis.level, ThreatLevel::Malicious);
    assert_eq!(basis.threat_name, Some("Test.Child.Bad"));
    assert!(r.permits_automatic_action());
}

#[test]
fn merge_row_15_disabled_mandatory_engine_is_incomplete() {
    let mut case = Case::new(vec![complete("hash"), complete("heuristic")], Vec::new());
    case.policy = policy().with_unavailable(id("yara-x"));
    let r = case.merge();
    assert_eq!(r.threat_level, ThreatLevel::Suspicious);
    assert_eq!(r.threat_name.as_deref(), Some("Scan.Incomplete.EngineUnavailable"));
    assert_eq!(
        r.incomplete,
        [Incomplete::Object {
            limit: Limit::EngineUnavailable { engine: id("yara-x") }
        }]
    );
}

#[test]
fn merge_row_16_worker_killed_heuristic_low() {
    let killed = Limit::WorkerKilled {
        engine: id("heuristic"),
        after_ms: 5000,
    };
    let r = Case::new(
        vec![
            complete("hash"),
            complete("yara-x"),
            run("heuristic", RunStatus::Incomplete { limit: killed.clone() }),
        ],
        vec![heuristic(Severity::Low)],
    )
    .merge();
    assert_eq!(r.threat_level, ThreatLevel::Suspicious);
    assert_eq!(
        r.threat_name.as_deref(),
        Some("Heuristic.Score.40"),
        "the finding names it"
    );
    assert_eq!(
        r.incomplete,
        [Incomplete::Engine {
            engine: id("heuristic"),
            limit: killed
        }]
    );
}

#[test]
fn merge_row_18_prevalence_raise_capped() {
    let mut case = Case::new(today(), vec![heuristic(Severity::Low)]);
    case.annotations = vec![prevalence()];
    let r = case.merge();
    assert_eq!(r.threat_level, ThreatLevel::Suspicious);
    assert_eq!(r.detections[0].severity, Severity::Medium, "raised one step");
    // Never above Medium: Medium stays, High is not touched.
    for (before, after) in [(Severity::Medium, Severity::Medium), (Severity::High, Severity::High)] {
        let mut case = Case::new(today(), vec![heuristic(before)]);
        case.annotations = vec![prevalence()];
        assert_eq!(case.merge().detections[0].severity, after, "{before}");
    }
    // A raised finding is still lowered by trust.
    let mut case = Case::new(today(), vec![heuristic(Severity::Low)]);
    case.annotations = vec![prevalence(), trust(TrustClass::Platform)];
    assert_eq!(case.merge().threat_level, ThreatLevel::Clean);
}

#[test]
fn findings_outside_the_mapping_or_the_plan_are_dropped() {
    let forged = finding(
        "heuristic",
        DetectionType::Heuristic,
        Severity::High,
        LevelSource::RuleSeverity,
        "Forged",
    );
    let stranger = finding(
        "ml-other",
        DetectionType::Ml,
        Severity::Medium,
        LevelSource::MlScore,
        "Stranger",
    );
    let mut unnamed = hash(Severity::High);
    unnamed.engine = None;
    let r = Case::new(today(), vec![forged, stranger, unnamed]).merge();
    assert_eq!(r.threat_level, ThreatLevel::Clean);
    assert_eq!(r.detections, Vec::new());
    assert_eq!(r.details.len(), 3, "{:?}", r.details);
    assert!(r.details[0].contains("outside the output mapping"), "{:?}", r.details);
}

#[test]
fn failed_run_is_incomplete_never_clean() {
    let r = Case::new(
        vec![
            complete("hash"),
            complete("yara-x"),
            run(
                "heuristic",
                RunStatus::Failed {
                    error: EngineError::Internal {
                        detail: "engine panicked".into(),
                    },
                },
            ),
        ],
        Vec::new(),
    )
    .merge();
    assert_eq!(r.threat_level, ThreatLevel::Suspicious);
    assert_eq!(
        r.incomplete,
        [Incomplete::Engine {
            engine: id("heuristic"),
            limit: Limit::EngineUnavailable {
                engine: id("heuristic")
            }
        }]
    );
    assert!(
        r.details
            .iter()
            .any(|d| d == "engine heuristic failed: internal error: engine panicked")
    );
}

#[test]
fn notes_give_details_and_counters_in_engine_order() {
    let object = object();
    let notes = [
        EngineNotes::new(id("heuristic"), vec!["heuristic: x".into()], 0, 0),
        EngineNotes::new(id("yara-x"), vec!["yara rule: R (info)".into()], 1, 5),
        EngineNotes::new(id("hash"), Vec::new(), 0, 0),
    ];
    let runs = today();
    let r = merge(
        &MergeInputs {
            object: &object,
            runs: &runs,
            findings: &[],
            notes: &notes,
            annotations: &[],
            incompletes: &[],
            children: &[],
            scan_time_ms: 0,
        },
        &policy(),
    );
    assert_eq!(r.details, ["yara rule: R (info)", "heuristic: x"]);
    assert_eq!((r.self_match_rescans, r.self_match_rescan_ms), (1, 5));
}

/// A YARA detection lowered by the self-match cap (P008 batch 2 design 4.7).
fn self_matched_yara() -> Detection {
    let mut d = yara(Severity::Medium, "Own_Rule");
    d.capped = true;
    d.uncapped_severity = Some(Severity::Critical);
    d.self_match = true;
    d
}

#[test]
fn self_match_alone_is_a_signature_source() {
    let r = Case::new(today(), vec![self_matched_yara()]).merge();
    assert_eq!(r.threat_level, ThreatLevel::Suspicious);
    assert!(r.signature_source);
    assert!(!r.permits_automatic_action());
}

/// A known-bad copy of a rule file: the hash match decides the result, as it
/// did before E0-D1 let the YARA layer run after a hash hit.
#[test]
fn hash_match_beside_self_match_is_not_a_signature_source() {
    let r = Case::new(today(), vec![hash(Severity::High), self_matched_yara()]).merge();
    assert_eq!(r.threat_level, ThreatLevel::Malicious);
    assert_eq!(r.detection_type, Some(DetectionType::Hash));
    assert!(!r.signature_source);
    assert!(r.detections.iter().any(|d| d.self_match));
    assert!(r.permits_automatic_action());
    // Only a hash match decides it that way: beside a high heuristic
    // detection the self-match is still reported, and the heuristic one is
    // acted on (audit MF-2).
    let r = Case::new(today(), vec![heuristic(Severity::High), self_matched_yara()]).merge();
    assert!(r.signature_source);
    assert!(r.permits_automatic_action());
}

/// Every permutation of three items, by index.
const PERMUTATIONS: [[usize; 3]; 6] = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];

#[test]
fn merge_is_order_independent() {
    // Three engines' outputs, each block in the engine's own order.
    let mut capped = yara(Severity::Medium, "Capped_Medium");
    capped.capped = true;
    let blocks: [(EngineRun, Vec<Detection>, EngineNotes); 3] = [
        (
            complete("hash"),
            vec![hash(Severity::High)],
            EngineNotes::new(id("hash"), vec!["hash match: Test.Hash.Bad".into()], 0, 0),
        ),
        (
            yara_timed_out(),
            vec![
                yara(Severity::Critical, "B_Rule"),
                capped,
                yara(Severity::Info, "A_Info"),
            ],
            EngineNotes::new(id("yara-x"), vec!["yara rule: B_Rule (critical)".into()], 1, 3),
        ),
        (
            complete("heuristic"),
            vec![heuristic(Severity::Medium)],
            EngineNotes::new(id("heuristic"), vec!["heuristic: y".into()], 0, 0),
        ),
    ];
    let incompletes = vec![
        Incomplete::Object { limit: OVERSIZE },
        disk_time_limit(),
        Incomplete::YaraError {
            tier: RuleTier::Builtin,
        },
    ];
    let annotations = vec![trust(TrustClass::Platform), prevalence()];
    let object = object();
    let mut reference: Option<serde_json::Value> = None;
    for order in PERMUTATIONS {
        for reversed in [false, true] {
            let mut runs = Vec::new();
            let mut findings = Vec::new();
            let mut notes = Vec::new();
            for i in order {
                let (r, f, n) = &blocks[i];
                runs.push(r.clone());
                findings.extend(f.iter().cloned());
                notes.push(n.clone());
            }
            let mut inc = incompletes.clone();
            let mut ann = annotations.clone();
            if reversed {
                inc.reverse();
                ann.reverse();
            }
            let result = merge(
                &MergeInputs {
                    object: &object,
                    runs: &runs,
                    findings: &findings,
                    notes: &notes,
                    annotations: &ann,
                    incompletes: &inc,
                    children: &[],
                    scan_time_ms: 1,
                },
                &policy(),
            );
            let value = serde_json::to_value(&result).expect("json");
            match &reference {
                None => reference = Some(value),
                Some(first) => assert_eq!(&value, first, "order {order:?}, reversed {reversed}"),
            }
        }
    }
    let reference = reference.expect("merged");
    assert_eq!(reference["threat_name"], "Test.Hash.Bad");
    assert_eq!(reference["detections"][0]["layer"], "Hash");
    assert_eq!(reference["detections"][1]["name"], "B_Rule");
    assert_eq!(
        reference["incomplete"][0]["reason"], "yara_error",
        "built-in tier first"
    );
}

#[test]
fn merge_caps_listed_children_at_64_and_preserves_exact_child_summary() {
    let mut children = Vec::with_capacity(65);
    for idx in 0..65 {
        let mut incomplete = Vec::new();
        if idx == 64 {
            incomplete.push(Incomplete::Object { limit: OVERSIZE });
        }
        children.push(ChildResult::new(
            vec!["archive.zip".to_string(), format!("member-{idx:02}.bin")],
            ThreatLevel::Malicious,
            vec![hash(Severity::High)],
            incomplete,
        ));
    }
    let mut case = Case::new(today(), Vec::new());
    case.children = children;
    let r = case.merge();
    assert_eq!(r.threat_level, ThreatLevel::Malicious);
    assert_eq!(r.children.len(), crate::MAX_LISTED_CHILDREN);
    let summary = r.child_summary.expect("child_summary populated");
    assert_eq!(summary.children_seen, 65);
    assert_eq!(summary.children_finished, 64);
    assert_eq!(summary.children_incomplete, 1);
    assert_eq!(summary.children_omitted, 1);
}
