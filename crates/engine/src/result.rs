//! Result types of a scan (moved unchanged from `prx-sd-core::result` in
//! P010 batch E1, with the additions of the E0 contract section 3.8).

use prx_sd_safefs::FileStamp;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::ctx::Limit;
use crate::id::EngineId;
use crate::outcome::EngineRun;

/// The two compiled YARA rule sets.
///
/// P008 batch 2 design 7.2. Moved here from `prx-sd-signatures`, which re-exports it, so that [`Incomplete`] can name
/// a tier without this crate depending on the YARA engine. Exhaustive: the
/// design has exactly two sets, and the YARA engine matches on both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleTier {
    /// Set 1: the built-in rules compiled from the binary.
    Builtin,
    /// Set 2: everything loaded from `yara/` and `yara-local/`.
    Disk,
}

/// The category of detection that flagged a file.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DetectionType {
    /// Matched a known-bad hash (SHA-256 / MD5).
    Hash,
    /// Matched a YARA rule.
    YaraRule,
    /// Exceeded the heuristic scoring threshold.
    Heuristic,
    /// Flagged by behavioral analysis (sandbox / runtime monitor).
    Behavioral,
    /// A WASM plugin engine (P006).
    Plugin,
    /// A machine-learning engine.
    Ml,
    /// A reputation source (`VirusTotal`, local prevalence).
    Reputation,
    /// The scan did not cover everything (merge step 7).
    Limit,
}

/// Threat severity derived from a numeric score or explicit classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ThreatLevel {
    /// No threat detected.
    Clean,
    /// Indicators present but below the malicious threshold.
    Suspicious,
    /// Confirmed malicious.
    Malicious,
}

impl ThreatLevel {
    /// Map a heuristic / aggregate score to a threat level.
    ///
    /// * 0 ..= 29  → `Clean`
    /// * 30 ..= 59 → `Suspicious`
    /// * 60 ..     → `Malicious`
    pub const fn from_score(score: u32) -> Self {
        match score {
            0..=29 => Self::Clean,
            30..=59 => Self::Suspicious,
            _ => Self::Malicious,
        }
    }
}

impl std::fmt::Display for ThreatLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Clean => write!(f, "Clean"),
            Self::Suspicious => write!(f, "Suspicious"),
            Self::Malicious => write!(f, "Malicious"),
        }
    }
}

/// Severity of a single detection (a matching rule, a hash hit, a heuristic
/// score) on a five-step scale. The file verdict stays three-valued: see
/// [`Severity::verdict`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// An observation: recorded, never changes the verdict.
    Info,
    /// Suspicious.
    Low,
    /// Suspicious.
    Medium,
    /// Malicious.
    High,
    /// Malicious.
    Critical,
}

impl Severity {
    /// The verdict a detection of this severity gives on its own:
    /// info is `Clean`, low and medium are `Suspicious`, high and critical
    /// are `Malicious`.
    pub const fn verdict(self) -> ThreatLevel {
        match self {
            Self::Info => ThreatLevel::Clean,
            Self::Low | Self::Medium => ThreatLevel::Suspicious,
            Self::High | Self::Critical => ThreatLevel::Malicious,
        }
    }

    /// The lower-case word (`"info"` ... `"critical"`), the same as the serde
    /// form.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// How the severity of a detection was decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LevelSource {
    /// The rule's `severity` meta (word, or a number as a score).
    RuleSeverity,
    /// The rule's `score` meta.
    RuleScore,
    /// The rule's `threat_level` meta.
    RuleThreatLevel,
    /// The rule's `category` meta is informational.
    RuleCategory,
    /// One of the rule's tags is informational.
    RuleTag,
    /// The default of the rule's source (no usable metadata).
    SourceDefault,
    /// The override table compiled into the binary.
    ShippedOverride,
    /// The user's `yara_levels` in `config.json`.
    UserOverride,
    /// A known-bad hash.
    HashMatch,
    /// The heuristic score.
    HeuristicScore,
    /// A `VirusTotal` lookup.
    VirusTotal,
    /// A YARA scan stopped at its time limit or failed (P008 batch 2 design
    /// 7.3), or another engine or the object hit a limit: the result is never
    /// Clean.
    ScanLimit,
    /// A WASM plugin's score.
    PluginScore,
    /// A machine-learning score.
    MlScore,
    /// Local prevalence (first seen, sightings).
    Prevalence,
    /// Runtime behaviour.
    Behaviour,
}

/// Where the evidence of a detection was computed (contract section 3.8).
/// Written by the orchestrator, never taken from a worker.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum EvidenceOrigin {
    /// In the host process, on bytes the host read itself (every engine of
    /// an in-process scan). The default for results written before workers.
    #[default]
    Host,
    /// Produced or derived by a scan worker.
    Worker,
}

/// One detection of one layer on a scanned file, including informational
/// observations that do not change the verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detection {
    /// The layer that produced it.
    pub layer: DetectionType,
    /// Its severity.
    pub severity: Severity,
    /// How the severity was decided.
    pub level_source: LevelSource,
    /// Rule identifier, hash signature name, `"Heuristic.Score.N"`, `"VT:..."`.
    pub name: String,
    /// YARA source directory; `"virustotal"`; `None` for hash and heuristic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// YARA namespace.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Heuristic score.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<u32>,
    /// The `author` metadata of a third-party YARA rule, control characters
    /// replaced; kept because some rule licences require detection messages
    /// to carry it. Absent for built-in rules and other layers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// A cap (low `confidence` meta, the shipped cap of a low-trust source, or
    /// the user's per-source `max`) lowered the severity.
    #[serde(default)]
    pub capped: bool,
    /// The severity the rule's metadata or source default gave before a cap
    /// lowered it; set exactly when `capped` is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uncapped_severity: Option<Severity>,
    /// The self-match cap (P008 batch 2 design 4.7) lowered this detection:
    /// the file carries the rule's own text. Such a detection never leads to
    /// an action or an audit record ([`ScanResult::action_basis`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub self_match: bool,
    /// Engine that produced it, written by the orchestrator; `None` in
    /// results written before P010 batch E1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine: Option<EngineId>,
    /// Severity before a context annotation lowered it (contract 6.3); set
    /// exactly when lowered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lowered_from: Option<Severity>,
    /// Where the evidence was computed.
    #[serde(default)]
    pub origin: EvidenceOrigin,
}

impl Detection {
    /// A detection with no source, namespace or score, not capped.
    pub fn new(layer: DetectionType, severity: Severity, level_source: LevelSource, name: impl Into<String>) -> Self {
        Self {
            layer,
            severity,
            level_source,
            name: name.into(),
            source: None,
            namespace: None,
            score: None,
            author: None,
            capped: false,
            uncapped_severity: None,
            self_match: false,
            engine: None,
            lowered_from: None,
            origin: EvidenceOrigin::Host,
        }
    }
}

impl std::fmt::Display for DetectionType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Hash => write!(f, "Hash"),
            Self::YaraRule => write!(f, "YaraRule"),
            Self::Heuristic => write!(f, "Heuristic"),
            Self::Behavioral => write!(f, "Behavioral"),
            Self::Plugin => write!(f, "Plugin"),
            Self::Ml => write!(f, "Ml"),
            Self::Reputation => write!(f, "Reputation"),
            Self::Limit => write!(f, "Limit"),
        }
    }
}

/// A product area excluded by default (P008 batch 2 design 4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ExclusionArea {
    /// `yara/` and `yara-local/` of the data directory: rule files.
    Rules,
    /// A fresh `.update-staging-*` directory of the data directory.
    UpdateStaging,
    /// `audit/` of the data directory: the audit log.
    AuditLog,
    /// Apple's root-owned `XProtect.bundle` rule text (macOS only).
    AppleRuleStore,
}

impl ExclusionArea {
    /// The serde word (`"rules"`, `"update_staging"`, `"audit_log"`,
    /// `"apple_rule_store"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rules => "rules",
            Self::UpdateStaging => "update_staging",
            Self::AuditLog => "audit_log",
            Self::AppleRuleStore => "apple_rule_store",
        }
    }
}

impl std::fmt::Display for ExclusionArea {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a file was not scanned (design 4.9). A skipped file is never a Clean
/// verdict on its content: it is counted and reported as skipped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
#[non_exhaustive]
pub enum SkipReason {
    /// A default exclusion: product data in an excluded area.
    DefaultExclusion { area: ExclusionArea },
    /// Matched `exclude_paths`.
    UserExclusion,
    /// Larger than `max_file_size`.
    TooLarge { limit: u64 },
}

/// Why the scan of a file or process did not cover everything.
///
/// P008 batch 2 design 7.3, contract P008-A17 and A23. A result with an entry is never
/// Clean ([`ScanResult::mark_incomplete`]), and an entry alone never permits
/// an automatic action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Incomplete {
    /// A YARA tier hit its time limit; its matches are lost.
    YaraTimeLimit { tier: RuleTier, limit_ms: u64 },
    /// A YARA tier failed; its matches are lost.
    YaraError { tier: RuleTier },
    /// A memory scan's per-process budget ran out before every region was
    /// scanned.
    ProcessBudget { limit_ms: u64 },
    /// An engine hit a limit, failed or was unavailable (P010 E0 3.8).
    Engine { engine: EngineId, limit: Limit },
    /// A limit of the whole object: size, source changed, worker killed,
    /// depth, a mandatory engine unavailable (P010 E0 3.8).
    Object { limit: Limit },
}

impl Incomplete {
    /// Whether this entry is a time limit (a tier's, the process budget, or
    /// an engine's or object's time limit).
    pub const fn is_time_limit(&self) -> bool {
        match self {
            Self::YaraTimeLimit { .. } | Self::ProcessBudget { .. } => true,
            Self::Engine { limit, .. } | Self::Object { limit } => limit.is_time(),
            Self::YaraError { .. } => false,
        }
    }

    /// Whether this is one of the P008 entries (YARA tiers, memory scan
    /// budget), which keep their own names.
    const fn is_p008(&self) -> bool {
        matches!(
            self,
            Self::YaraTimeLimit { .. } | Self::YaraError { .. } | Self::ProcessBudget { .. }
        )
    }

    /// The detail line of this entry.
    pub fn describe(&self) -> String {
        match self {
            Self::YaraTimeLimit { tier, limit_ms } => format!(
                "YARA scan incomplete ({}): time limit of {} s reached",
                tier_word(*tier),
                limit_ms / 1000
            ),
            Self::YaraError { tier } => format!("YARA scan incomplete ({}): the scan failed", tier_word(*tier)),
            Self::ProcessBudget { limit_ms } => format!(
                "memory scan incomplete: process time budget of {} s reached before every region was scanned",
                limit_ms / 1000
            ),
            Self::Engine { engine, limit } => format!("scan incomplete ({engine}): {}", limit.describe()),
            Self::Object { limit } => format!("scan incomplete: {}", limit.describe()),
        }
    }
}

/// The serde word of a tier.
const fn tier_word(tier: RuleTier) -> &'static str {
    match tier {
        RuleTier::Builtin => "builtin",
        RuleTier::Disk => "disk",
    }
}

/// Threat and detection name of a result made Suspicious by a YARA time
/// limit (design 7.3).
pub const INCOMPLETE_TIME_LIMIT_NAME: &str = "Scan.Incomplete.YaraTimeLimit";

/// Threat and detection name of a result made Suspicious by a failed YARA
/// scan (design 7.3).
pub const INCOMPLETE_ERROR_NAME: &str = "Scan.Incomplete.YaraError";

/// The name for a set of incomplete entries.
///
/// With a P008 entry (YARA tier,
/// memory scan budget) among them, P008's names: the time-limit name when
/// any P008 entry is a time limit, else the error name. Otherwise
/// `Scan.Incomplete.<Reason>` of the first entry (merge step 7).
pub fn incomplete_name(entries: &[Incomplete]) -> &'static str {
    let p008: Vec<&Incomplete> = entries.iter().filter(|e| e.is_p008()).collect();
    if !p008.is_empty() {
        return if p008.iter().any(|e| e.is_time_limit()) {
            INCOMPLETE_TIME_LIMIT_NAME
        } else {
            INCOMPLETE_ERROR_NAME
        };
    }
    entries
        .iter()
        .find_map(|e| match e {
            Incomplete::Engine { limit, .. } | Incomplete::Object { limit } => Some(limit_incomplete_name(limit)),
            _ => None,
        })
        .unwrap_or(INCOMPLETE_ERROR_NAME)
}

/// `Scan.Incomplete.<Reason>` for `limit`.
pub const fn limit_incomplete_name(limit: &Limit) -> &'static str {
    match limit {
        Limit::Time { .. } => "Scan.Incomplete.Time",
        Limit::Memory { .. } => "Scan.Incomplete.Memory",
        Limit::InputBytes { .. } => "Scan.Incomplete.InputBytes",
        Limit::Size { .. } => "Scan.Incomplete.Size",
        Limit::Depth { .. } => "Scan.Incomplete.Depth",
        Limit::ChildCount { .. } => "Scan.Incomplete.ChildCount",
        Limit::ChildBytes { .. } => "Scan.Incomplete.ChildBytes",
        Limit::Ratio { .. } => "Scan.Incomplete.Ratio",
        Limit::WorkerKilled { .. } => "Scan.Incomplete.WorkerKilled",
        Limit::WorkerCrashed { .. } => "Scan.Incomplete.WorkerCrashed",
        Limit::SourceChanged => "Scan.Incomplete.SourceChanged",
        Limit::Io { .. } => "Scan.Incomplete.Io",
        Limit::Findings { .. } => "Scan.Incomplete.Findings",
        Limit::ProtocolViolation => "Scan.Incomplete.ProtocolViolation",
        Limit::EngineUnavailable { .. } => "Scan.Incomplete.EngineUnavailable",
        Limit::Cancelled => "Scan.Incomplete.Cancelled",
    }
}

/// The detail of a result whose YARA verdict the self-match cap lowered
/// (design 4.7).
pub const SELF_MATCH_DETAIL: &str =
    "self-match: file contains Sylvode SD's own rule text; YARA verdict capped at Suspicious";

/// The outcome of scanning a single file (or byte buffer).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    /// Absolute path of the scanned file (may be synthetic for in-memory scans).
    pub path: PathBuf,
    /// Overall threat classification.
    pub threat_level: ThreatLevel,
    /// Which detection method(s) triggered, if any.
    pub detection_type: Option<DetectionType>,
    /// Human-readable threat name, e.g. `"Trojan.GenericKD.12345"`.
    pub threat_name: Option<String>,
    /// Detailed notes from each scanning phase.
    pub details: Vec<String>,
    /// Wall-clock time spent scanning this file, in milliseconds.
    pub scan_time_ms: u64,
    /// Every detection of every layer, including informational observations
    /// that do not change the verdict.
    #[serde(default)]
    pub detections: Vec<Detection>,
    /// Identity of the scanned file (device, inode, size and change time of
    /// the descriptor that was read, taken before and after the read). A
    /// delete or quarantine acting on this result refuses when the file at
    /// the path no longer carries it (P002 batch 1e design 14.2). `None` for
    /// in-memory scans and archive members, on platforms without a stamp, and
    /// when the file changed while it was read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_stamp: Option<FileStamp>,
    /// Produced by a report-only engine, whose data directory is not trusted
    /// for the running user (P008 batch 2 design 5.5): the verdict is
    /// reported, but no automatic action may follow from it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub report_only: bool,
    /// The file was not scanned, and why (design 4.9). Its verdict is Clean
    /// only because nothing was looked at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<SkipReason>,
    /// A YARA detection was capped at Suspicious because the file holds a
    /// byte-identical copy of the loaded rule and every match lies inside
    /// verified rule text (the self-match cap, design 4.7).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub signature_source: bool,
    /// Masked re-scans the self-match check ran on this file (design 15.1),
    /// at most one per YARA tier.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub self_match_rescans: u32,
    /// Wall-clock time of those re-scans, in milliseconds (design 15.1).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub self_match_rescan_ms: u64,
    /// What the scan did not cover (design 7.3). Not empty means the
    /// verdict is never Clean.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incomplete: Vec<Incomplete>,
    /// The engine runs behind this result (P010 E0 3.8): version, content
    /// version, status, time and bytes read of each.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub engines: Vec<EngineRun>,
    /// Children with a non-Clean verdict or an incomplete entry, at most 64
    /// (P010 E0 3.8).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<ChildResult>,
    /// Exact counts across all child objects evaluated for this container,
    /// including any omitted from `children` due to the 64-item display cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_summary: Option<ChildSummary>,
}

/// Exact child accounting preserved independently of `ScanResult::children`
/// display truncation (`MAX_LISTED_CHILDREN = 64`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChildSummary {
    pub children_seen: u32,
    pub children_finished: u32,
    pub children_incomplete: u32,
    pub children_skipped: u32,
    pub children_omitted: u32,
}

/// The verdict of one child object (an archive member), folded into its
/// parent by the merge (P010 E0 3.8 and 6.4 row 14).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ChildResult {
    /// Lineage below the top-level object; labels only, never paths.
    pub lineage: Vec<String>,
    pub threat_level: ThreatLevel,
    pub detections: Vec<Detection>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incomplete: Vec<Incomplete>,
}

impl ChildResult {
    /// A child's result.
    pub const fn new(
        lineage: Vec<String>,
        threat_level: ThreatLevel,
        detections: Vec<Detection>,
        incomplete: Vec<Incomplete>,
    ) -> Self {
        Self {
            lineage,
            threat_level,
            detections,
            incomplete,
        }
    }
}

/// Serde helper: leave a zero count out.
#[allow(clippy::trivially_copy_pass_by_ref)] // serde passes a reference
const fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// Serde helper: leave a zero duration out.
#[allow(clippy::trivially_copy_pass_by_ref)] // serde passes a reference
const fn is_zero_u64(n: &u64) -> bool {
    *n == 0
}

impl ScanResult {
    /// Produce a clean (no-threat) result for the given path.
    pub fn clean(path: impl AsRef<Path>, scan_time_ms: u64) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            threat_level: ThreatLevel::Clean,
            detection_type: None,
            threat_name: None,
            details: Vec::new(),
            scan_time_ms,
            detections: Vec::new(),
            file_stamp: None,
            report_only: false,
            skipped: None,
            signature_source: false,
            self_match_rescans: 0,
            self_match_rescan_ms: 0,
            incomplete: Vec::new(),
            engines: Vec::new(),
            children: Vec::new(),
            child_summary: None,
        }
    }

    /// A result for a file that was not scanned: verdict Clean, `skipped`
    /// set.
    pub fn skipped(path: impl AsRef<Path>, reason: SkipReason) -> Self {
        let mut result = Self::clean(path, 0);
        result.skipped = Some(reason);
        result
    }

    /// Produce a result that records a positive detection.
    pub fn detected(
        path: impl AsRef<Path>,
        threat_level: ThreatLevel,
        detection_type: DetectionType,
        threat_name: impl Into<String>,
        details: Vec<String>,
        scan_time_ms: u64,
    ) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            threat_level,
            detection_type: Some(detection_type),
            threat_name: Some(threat_name.into()),
            details,
            scan_time_ms,
            detections: Vec::new(),
            file_stamp: None,
            report_only: false,
            skipped: None,
            signature_source: false,
            self_match_rescans: 0,
            self_match_rescan_ms: 0,
            incomplete: Vec::new(),
            engines: Vec::new(),
            children: Vec::new(),
            child_summary: None,
        }
    }

    /// Builder: append one detection.
    #[must_use]
    pub fn with_detection(mut self, detection: Detection) -> Self {
        self.detections.push(detection);
        self
    }

    /// Merge multiple results for the same path (e.g. different engines) into
    /// one, keeping the highest threat level and collecting all details.
    pub fn aggregate(path: impl AsRef<Path>, results: &[Self]) -> Self {
        let threat_level = results
            .iter()
            .map(|r| r.threat_level)
            .max()
            .unwrap_or(ThreatLevel::Clean);

        // Pick the detection type from the highest-severity sub-result,
        // using explicit priority: Hash(0) > YaraRule(1) > Heuristic(2) > Behavioral(3).
        let detection_type = results
            .iter()
            .filter(|r| r.threat_level == threat_level)
            .filter_map(|r| r.detection_type.clone())
            .min_by_key(|dt| match dt {
                DetectionType::Hash => 0,
                DetectionType::YaraRule => 1,
                DetectionType::Heuristic => 2,
                DetectionType::Behavioral => 3,
                DetectionType::Plugin => 4,
                DetectionType::Ml => 5,
                DetectionType::Reputation => 6,
                DetectionType::Limit => 7,
            });

        // Pick the threat name from the sub-result that matches the chosen detection type.
        let threat_name = results
            .iter()
            .filter(|r| r.threat_level == threat_level)
            .filter(|r| r.detection_type == detection_type)
            .find_map(|r| r.threat_name.clone());

        let details: Vec<String> = results.iter().flat_map(|r| r.details.iter().cloned()).collect();

        let scan_time_ms = results.iter().map(|r| r.scan_time_ms).sum();

        let detections: Vec<Detection> = results.iter().flat_map(|r| r.detections.iter().cloned()).collect();

        Self {
            path: path.as_ref().to_path_buf(),
            threat_level,
            detection_type,
            threat_name,
            details,
            scan_time_ms,
            detections,
            file_stamp: None,
            report_only: results.iter().any(|r| r.report_only),
            skipped: None,
            signature_source: results.iter().any(|r| r.signature_source),
            self_match_rescans: results.iter().map(|r| r.self_match_rescans).sum(),
            self_match_rescan_ms: results.iter().map(|r| r.self_match_rescan_ms).sum(),
            incomplete: results.iter().flat_map(|r| r.incomplete.iter().cloned()).collect(),
            engines: results.iter().flat_map(|r| r.engines.iter().cloned()).collect(),
            children: results.iter().flat_map(|r| r.children.iter().cloned()).collect(),
            child_summary: None,
        }
    }

    /// Record what the scan did not cover (design 7.3).
    ///
    /// Each entry adds its detail line. When there is an entry, a `Detection` with level source
    /// [`LevelSource::ScanLimit`] (medium) is added, and a Clean verdict becomes Suspicious with
    /// the name of [`incomplete_name`]. A Suspicious or Malicious verdict from the layers that
    /// completed stands: an incomplete scan never raises a verdict above Suspicious, so on its own
    /// it never permits an automatic action ([`Self::permits_automatic_action`]).
    ///
    /// The marker keeps P008's layer `YaraRule` when a P008 entry names it;
    /// for the other entries (P010 E0 merge step 7) its layer is `Limit` and
    /// it names the engine of the first engine entry.
    pub fn mark_incomplete(&mut self, entries: Vec<Incomplete>) {
        if entries.is_empty() {
            return;
        }
        let name = incomplete_name(&entries);
        let layer = if entries.iter().any(Incomplete::is_p008) {
            DetectionType::YaraRule
        } else {
            DetectionType::Limit
        };
        self.details.extend(entries.iter().map(Incomplete::describe));
        let mut marker = Detection::new(layer.clone(), Severity::Medium, LevelSource::ScanLimit, name);
        if layer == DetectionType::Limit {
            marker.engine = entries.iter().find_map(|e| match e {
                Incomplete::Engine { engine, .. } => Some(engine.clone()),
                _ => None,
            });
        }
        self.detections.push(marker);
        if self.threat_level == ThreatLevel::Clean {
            self.threat_level = ThreatLevel::Suspicious;
            self.detection_type = Some(layer);
            self.threat_name = Some(name.to_string());
        }
        self.incomplete.extend(entries);
    }

    /// Returns `true` when the file is not clean.
    pub fn is_threat(&self) -> bool {
        self.threat_level != ThreatLevel::Clean
    }

    /// True when an automatic action (quarantine, block, delete) may run for
    /// this result without asking the user.
    ///
    /// Today it holds for `Malicious` only, so info rules (Clean) and low or
    /// medium rules (Suspicious) never act on their own.
    ///
    /// Used by `sd scan` and `sd scan-usb` `--auto-quarantine`, the daemon's
    /// auto-quarantine and the `sd monitor --block` deletion on the notify
    /// path. Not used by `sd scan --remediate`: it passes the verdict word to
    /// the remediation policy (`remediation_policy.json`), whose default runs
    /// kill, quarantine, persistence clean-up and blocklisting on Malicious and
    /// only reports Suspicious. Not used by eBPF policy actions or fanotify
    /// pre-execution blocking, which do not act on scan verdicts.
    ///
    /// Never true for a result of a report-only engine
    /// ([`ScanResult::report_only`]). Decided on [`ScanResult::action_basis`]:
    /// a self-match detection is never the reason for an action, an
    /// independent detection beside it keeps its full weight. Other caps
    /// (P008 1s) do not change what is acted on.
    ///
    /// An incomplete scan ([`ScanResult::incomplete`]) never permits an
    /// action on its own: it makes a result at most Suspicious. A Malicious
    /// verdict of a tier that completed, for example the built-in rules
    /// beside a disk-tier timeout, still does (design 7.3, audit N7).
    pub fn permits_automatic_action(&self) -> bool {
        self.action_basis().level == ThreatLevel::Malicious && !self.report_only
    }

    /// What this result may be acted on and audited as (design 4.7, audit
    /// MF-2).
    ///
    /// Its own verdict, detection type and threat name, unless a
    /// detection is a self-match ([`Detection::self_match`]) or the verdict
    /// comes only from the incomplete-scan marker; then those of the
    /// strongest detection that is neither, so an independent detection
    /// keeps its full weight and the capped one never counts.
    ///
    /// An incomplete scan is reported, never remediated (P008 audit N7,
    /// extended to every incomplete entry in P010 E1): the marker
    /// ([`LevelSource::ScanLimit`]) never counts, so a result that is
    /// Suspicious only because the scan stopped or an engine failed gives a
    /// Clean basis, whatever the remediation policy does on Suspicious. A
    /// real detection beside it keeps its full weight, and so does a verdict
    /// above the marker's own (the marker never raises above Suspicious,
    /// P010 engine contract 6.2 step 7), such as a Malicious verdict from
    /// a child.
    pub fn action_basis(&self) -> ActionBasis<'_> {
        let is_marker = |d: &Detection| d.level_source == LevelSource::ScanLimit;
        // The verdict stands on its own unless only the marker carries it:
        // a marker can carry only a verdict equal to its own.
        let own_verdict_stands = !self
            .detections
            .iter()
            .any(|d| is_marker(d) && d.severity.verdict() == self.threat_level)
            || self
                .detections
                .iter()
                .any(|d| !is_marker(d) && !d.self_match && d.severity.verdict() == self.threat_level);
        if !self.signature_source && own_verdict_stands {
            return ActionBasis {
                level: self.threat_level,
                detection_type: self.detection_type.clone(),
                threat_name: self.threat_name.as_deref(),
            };
        }
        let strongest = self
            .detections
            .iter()
            .filter(|d| !d.self_match && !is_marker(d) && d.severity.verdict() != ThreatLevel::Clean)
            .reduce(|best, d| if d.severity > best.severity { d } else { best });
        ActionBasis {
            level: strongest.map_or(ThreatLevel::Clean, |d| d.severity.verdict()),
            detection_type: strongest.map(|d| d.layer.clone()),
            threat_name: strongest.map(|d| d.name.as_str()),
        }
    }
}

/// The verdict, detection type and threat name a result is acted on and
/// audited as ([`ScanResult::action_basis`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionBasis<'a> {
    pub level: ThreatLevel,
    pub detection_type: Option<DetectionType>,
    pub threat_name: Option<&'a str>,
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn threat_level_from_score() {
        assert_eq!(ThreatLevel::from_score(0), ThreatLevel::Clean);
        assert_eq!(ThreatLevel::from_score(29), ThreatLevel::Clean);
        assert_eq!(ThreatLevel::from_score(30), ThreatLevel::Suspicious);
        assert_eq!(ThreatLevel::from_score(59), ThreatLevel::Suspicious);
        assert_eq!(ThreatLevel::from_score(60), ThreatLevel::Malicious);
        assert_eq!(ThreatLevel::from_score(100), ThreatLevel::Malicious);
    }

    #[test]
    fn clean_result() {
        let r = ScanResult::clean("/tmp/safe.txt", 5);
        assert!(!r.is_threat());
        assert_eq!(r.threat_level, ThreatLevel::Clean);
    }

    #[test]
    fn aggregate_picks_highest() {
        let a = ScanResult::clean("/tmp/x", 2);
        let b = ScanResult::detected(
            "/tmp/x",
            ThreatLevel::Malicious,
            DetectionType::YaraRule,
            "Trojan.Test",
            vec!["matched rule X".into()],
            3,
        );
        let agg = ScanResult::aggregate("/tmp/x", &[a, b]);
        assert_eq!(agg.threat_level, ThreatLevel::Malicious);
        assert_eq!(agg.scan_time_ms, 5);
        assert_eq!(agg.details.len(), 1);
    }

    fn yara_detection(name: &str, severity: Severity) -> Detection {
        let mut d = Detection::new(DetectionType::YaraRule, severity, LevelSource::RuleSeverity, name);
        d.source = Some("builtin".into());
        d.namespace = Some("ns".into());
        d
    }

    #[test]
    fn action_basis_ignores_self_match_detections_only() {
        // Audit MF-2: the capped self-match never counts, an independent
        // detection beside it keeps its full weight.
        let mut own = yara_detection("Own_Rule", Severity::Medium);
        own.capped = true;
        own.uncapped_severity = Some(Severity::Critical);
        own.self_match = true;
        let mut r = ScanResult::detected(
            "/x",
            ThreatLevel::Suspicious,
            DetectionType::YaraRule,
            "Own_Rule",
            vec![],
            0,
        )
        .with_detection(own.clone());
        r.signature_source = true;
        assert_eq!(r.action_basis().level, ThreatLevel::Clean);
        assert_eq!(r.action_basis().threat_name, None);
        r.detections.push(yara_detection("Independent", Severity::Medium));
        r.detections.push(yara_detection("Observation", Severity::Info));
        let basis = r.action_basis();
        assert_eq!(basis.level, ThreatLevel::Suspicious);
        assert_eq!(basis.threat_name, Some("Independent"));
        assert_eq!(basis.detection_type, Some(DetectionType::YaraRule));
        assert!(!r.permits_automatic_action());
        // A high heuristic beside it: Malicious, acted on.
        r.threat_level = ThreatLevel::Malicious;
        r.detections.push(Detection::new(
            DetectionType::Heuristic,
            Severity::High,
            LevelSource::HeuristicScore,
            "Heuristic.Score.80",
        ));
        let basis = r.action_basis();
        assert_eq!(basis.level, ThreatLevel::Malicious);
        assert_eq!(basis.threat_name, Some("Heuristic.Score.80"));
        assert_eq!(basis.detection_type, Some(DetectionType::Heuristic));
        assert!(r.permits_automatic_action());
        // Without a self-match the result's own fields are the basis.
        let plain = ScanResult::detected("/y", ThreatLevel::Suspicious, DetectionType::Heuristic, "H", vec![], 0);
        assert_eq!(
            plain.action_basis(),
            ActionBasis {
                level: ThreatLevel::Suspicious,
                detection_type: Some(DetectionType::Heuristic),
                threat_name: Some("H"),
            }
        );
        // The flag serialises only when set.
        assert_eq!(serde_json::to_value(&own).unwrap()["self_match"], true);
        assert!(
            serde_json::to_value(yara_detection("P", Severity::Low))
                .unwrap()
                .get("self_match")
                .is_none()
        );
    }

    #[test]
    fn severity_maps_to_verdict() {
        assert_eq!(Severity::Info.verdict(), ThreatLevel::Clean);
        assert_eq!(Severity::Low.verdict(), ThreatLevel::Suspicious);
        assert_eq!(Severity::Medium.verdict(), ThreatLevel::Suspicious);
        assert_eq!(Severity::High.verdict(), ThreatLevel::Malicious);
        assert_eq!(Severity::Critical.verdict(), ThreatLevel::Malicious);
        assert!(Severity::Info < Severity::Low && Severity::High < Severity::Critical);
        assert_eq!(Severity::Medium.to_string(), "medium");
    }

    #[test]
    fn aggregate_concatenates_detections() {
        let a = ScanResult::detected(
            "/tmp/x",
            ThreatLevel::Suspicious,
            DetectionType::YaraRule,
            "R1",
            vec!["yara rule: R1 (low)".into(), "yara rule: R0 (info)".into()],
            1,
        )
        .with_detection(yara_detection("R1", Severity::Low))
        .with_detection(yara_detection("R0", Severity::Info));
        let mut h = Detection::new(
            DetectionType::Heuristic,
            Severity::High,
            LevelSource::HeuristicScore,
            "Heuristic.Score.70",
        );
        h.score = Some(70);
        let b = ScanResult::detected(
            "/tmp/x",
            ThreatLevel::Malicious,
            DetectionType::Heuristic,
            "Heuristic.Score.70",
            vec![],
            1,
        )
        .with_detection(h.clone());
        let agg = ScanResult::aggregate("/tmp/x", &[a, b]);
        assert_eq!(agg.threat_level, ThreatLevel::Malicious);
        let names: Vec<&str> = agg.detections.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["R1", "R0", "Heuristic.Score.70"]);
        assert_eq!(agg.detections[2], h);
        assert_eq!(ScanResult::aggregate("/tmp/x", &[]).detections.len(), 0);
    }

    #[test]
    fn permits_automatic_action_only_for_malicious() {
        let clean = ScanResult::clean("/tmp/x", 0).with_detection(yara_detection("R0", Severity::Info));
        assert!(!clean.permits_automatic_action());
        for (level, expected) in [
            (ThreatLevel::Clean, false),
            (ThreatLevel::Suspicious, false),
            (ThreatLevel::Malicious, true),
        ] {
            let r = ScanResult::detected("/tmp/x", level, DetectionType::YaraRule, "R", vec![], 0);
            assert_eq!(r.permits_automatic_action(), expected, "{level}");
        }
    }

    #[test]
    fn old_scan_result_json_without_detections_deserialises() {
        let old = r#"{
            "path": "/tmp/x",
            "threat_level": "Malicious",
            "detection_type": "YaraRule",
            "threat_name": "EICAR_Test_File",
            "details": ["yara rule: EICAR_Test_File"],
            "scan_time_ms": 3
        }"#;
        let r: ScanResult = serde_json::from_str(old).expect("old JSON");
        assert_eq!(r.threat_level, ThreatLevel::Malicious);
        assert_eq!(r.detections.len(), 0);
    }

    #[test]
    fn scan_result_json_without_file_stamp_still_parses() {
        let old = r#"{
            "path": "/tmp/x",
            "threat_level": "Clean",
            "detection_type": null,
            "threat_name": null,
            "details": [],
            "scan_time_ms": 1,
            "detections": []
        }"#;
        let r: ScanResult = serde_json::from_str(old).expect("old JSON");
        assert_eq!(r.file_stamp, None);
        // Without a stamp the field is not written; with one it round-trips.
        let json = serde_json::to_value(&r).expect("serialise");
        assert!(json.get("file_stamp").is_none(), "{json}");
        let stamp = FileStamp {
            dev: 1,
            ino: 2,
            size: 3,
            ctime_sec: 4,
            ctime_nsec: 5,
        };
        let mut with = r;
        with.file_stamp = Some(stamp);
        let json = serde_json::to_value(&with).expect("serialise");
        assert_eq!(
            json.get("file_stamp"),
            Some(&serde_json::json!({"dev": 1, "ino": 2, "size": 3, "ctime_sec": 4, "ctime_nsec": 5}))
        );
        let back: ScanResult = serde_json::from_value(json).expect("parse");
        assert_eq!(back.file_stamp, Some(stamp));
    }

    #[test]
    fn detection_serde_form() {
        let mut d = yara_detection("PECompact_Packed", Severity::Info);
        d.namespace = Some("common_packers".into());
        let v = serde_json::to_value(&d).expect("serialise");
        assert_eq!(
            v,
            serde_json::json!({
                "layer": "YaraRule",
                "severity": "info",
                "level_source": "rule_severity",
                "name": "PECompact_Packed",
                "source": "builtin",
                "namespace": "common_packers",
                "capped": false,
                "origin": "host"
            })
        );
        let vt = Detection::new(DetectionType::Hash, Severity::High, LevelSource::VirusTotal, "VT:x");
        assert_eq!(
            serde_json::to_value(&vt).expect("serialise")["level_source"],
            "virus_total"
        );
        // `capped` and the optional fields may be absent.
        let back: Detection =
            serde_json::from_str(r#"{"layer":"Hash","severity":"high","level_source":"hash_match","name":"H"}"#)
                .expect("deserialise");
        assert!(!back.capped);
        assert_eq!(back.source, None);
    }

    #[test]
    fn capped_detection_json_carries_uncapped_severity() {
        let mut d = yara_detection("Community_Critical", Severity::Medium);
        d.source = Some("yara-rules".into());
        d.level_source = LevelSource::ShippedOverride;
        d.capped = true;
        d.uncapped_severity = Some(Severity::Critical);
        let v = serde_json::to_value(&d).expect("serialise");
        assert_eq!(
            v,
            serde_json::json!({
                "layer": "YaraRule",
                "severity": "medium",
                "level_source": "shipped_override",
                "name": "Community_Critical",
                "source": "yara-rules",
                "namespace": "ns",
                "capped": true,
                "uncapped_severity": "critical",
                "origin": "host"
            })
        );
        let back: Detection = serde_json::from_value(v).expect("deserialise");
        assert_eq!(back, d);
        // Not capped: the field is left out.
        let plain = serde_json::to_value(yara_detection("R", Severity::High)).expect("serialise");
        assert!(plain.get("uncapped_severity").is_none(), "{plain}");
    }

    #[test]
    fn old_detection_json_without_uncapped_severity_deserialises() {
        // As written by 1s-1: `capped` present, no `uncapped_severity`.
        let old = r#"{"layer":"YaraRule","severity":"low","level_source":"user_override",
            "name":"R","source":"eset","namespace":"f","capped":true}"#;
        let d: Detection = serde_json::from_str(old).expect("old detection JSON");
        assert!(d.capped);
        assert_eq!(d.uncapped_severity, None);
        assert_eq!(d.severity, Severity::Low);
        // And inside a scan result.
        let result = format!(
            r#"{{"path":"/tmp/x","threat_level":"Suspicious","detection_type":"YaraRule",
            "threat_name":"R","details":[],"scan_time_ms":1,"detections":[{old}]}}"#
        );
        let r: ScanResult = serde_json::from_str(&result).expect("old result JSON");
        assert_eq!(r.detections.len(), 1);
        assert_eq!(r.detections[0].uncapped_severity, None);
    }

    fn disk_timeout() -> Incomplete {
        Incomplete::YaraTimeLimit {
            tier: RuleTier::Disk,
            limit_ms: 2000,
        }
    }

    #[test]
    fn incomplete_never_permits_automatic_action() {
        // Design 7.3, audit N7: an incomplete scan makes a Clean result
        // Suspicious and never permits an action by itself ...
        let mut clean = ScanResult::clean("/c", 0);
        clean.mark_incomplete(vec![disk_timeout()]);
        assert_eq!(clean.threat_level, ThreatLevel::Suspicious);
        assert!(!clean.permits_automatic_action());
        let mut suspicious =
            ScanResult::detected("/s", ThreatLevel::Suspicious, DetectionType::Heuristic, "H", vec![], 0);
        suspicious.mark_incomplete(vec![disk_timeout()]);
        assert_eq!(suspicious.threat_level, ThreatLevel::Suspicious);
        assert_eq!(suspicious.threat_name.as_deref(), Some("H"));
        assert!(!suspicious.permits_automatic_action());
        // ... beyond the verdict of a tier that completed: a built-in
        // Malicious match still acts.
        let mut malicious = ScanResult::detected("/m", ThreatLevel::Malicious, DetectionType::YaraRule, "E", vec![], 0);
        malicious.mark_incomplete(vec![disk_timeout()]);
        assert_eq!(malicious.threat_level, ThreatLevel::Malicious);
        assert_eq!(malicious.threat_name.as_deref(), Some("E"));
        assert!(malicious.permits_automatic_action());
        // A report-only engine's result never acts.
        malicious.report_only = true;
        assert!(!malicious.permits_automatic_action());
        // The promotion only goes to Suspicious, through the aggregate too.
        let agg = ScanResult::aggregate("/c", &[clean]);
        assert_eq!(agg.threat_level, ThreatLevel::Suspicious);
        assert_eq!(agg.incomplete, [disk_timeout()]);
        assert!(!agg.permits_automatic_action());
    }

    #[test]
    fn mark_incomplete_names_and_details() {
        let mut r = ScanResult::clean("/c", 0);
        r.mark_incomplete(Vec::new());
        assert_eq!(r.threat_level, ThreatLevel::Clean);
        assert!(r.detections.is_empty() && r.details.is_empty());
        r.mark_incomplete(vec![Incomplete::YaraError {
            tier: RuleTier::Builtin,
        }]);
        assert_eq!(r.threat_name.as_deref(), Some(INCOMPLETE_ERROR_NAME));
        assert_eq!(r.detection_type, Some(DetectionType::YaraRule));
        assert_eq!(r.details, ["YARA scan incomplete (builtin): the scan failed"]);
        let d = &r.detections[0];
        assert_eq!(
            (d.layer.clone(), d.severity, d.level_source, d.name.as_str()),
            (
                DetectionType::YaraRule,
                Severity::Medium,
                LevelSource::ScanLimit,
                INCOMPLETE_ERROR_NAME
            )
        );
        let mut r = ScanResult::clean("/c", 0);
        r.mark_incomplete(vec![
            Incomplete::YaraError {
                tier: RuleTier::Builtin,
            },
            disk_timeout(),
        ]);
        assert_eq!(r.threat_name.as_deref(), Some(INCOMPLETE_TIME_LIMIT_NAME));
        assert_eq!(r.details[1], "YARA scan incomplete (disk): time limit of 2 s reached");
        assert_eq!(
            Incomplete::ProcessBudget { limit_ms: 120_000 }.describe(),
            "memory scan incomplete: process time budget of 120 s reached before every region was scanned"
        );
    }

    #[test]
    fn old_json_without_incomplete_deserialises() {
        let old = r#"{"path":"/x","threat_level":"Clean","detection_type":null,"threat_name":null,
            "details":[],"scan_time_ms":1}"#;
        let r: ScanResult = serde_json::from_str(old).expect("old result JSON");
        assert_eq!(r.incomplete, Vec::new());
        assert_eq!(r.self_match_rescan_ms, 0);
        let json = serde_json::to_value(&r).expect("serialise");
        assert!(json.get("incomplete").is_none());
        assert!(json.get("self_match_rescan_ms").is_none());
        let mut r = ScanResult::clean("/x", 0);
        r.mark_incomplete(vec![disk_timeout(), Incomplete::ProcessBudget { limit_ms: 8000 }]);
        let json = serde_json::to_value(&r).expect("serialise");
        assert_eq!(
            json["incomplete"],
            serde_json::json!([
                {"reason": "yara_time_limit", "tier": "disk", "limit_ms": 2000},
                {"reason": "process_budget", "limit_ms": 8000}
            ])
        );
        assert_eq!(json["detections"][0]["level_source"], "scan_limit");
        let back: ScanResult = serde_json::from_value(json).expect("round trip");
        assert_eq!(back.incomplete, r.incomplete);
    }

    /// P010 E0 section 12: results and detections written before E1 (no
    /// `engine`, `lowered_from`, `origin`, `engines`, `children`) parse,
    /// with origin `Host`; the new fields round-trip.
    #[test]
    fn old_scan_result_json_deserialises() {
        let old = r#"{"path":"/x","threat_level":"Malicious","detection_type":"Hash",
            "threat_name":"H","details":["hash match: H"],"scan_time_ms":1,
            "detections":[{"layer":"Hash","severity":"high","level_source":"hash_match","name":"H","capped":false}]}"#;
        let r: ScanResult = serde_json::from_str(old).expect("old result JSON");
        assert_eq!(r.engines, Vec::new());
        assert_eq!(r.children, Vec::new());
        let d = &r.detections[0];
        assert_eq!(
            (d.engine.clone(), d.lowered_from, d.origin),
            (None, None, EvidenceOrigin::Host)
        );
        let json = serde_json::to_value(&r).expect("serialise");
        assert!(
            json.get("engines").is_none() && json.get("children").is_none(),
            "{json}"
        );

        let mut d = Detection::new(
            DetectionType::Heuristic,
            Severity::Info,
            LevelSource::HeuristicScore,
            "H",
        );
        d.engine = Some(EngineId::new("heuristic").expect("id"));
        d.lowered_from = Some(Severity::Medium);
        d.origin = EvidenceOrigin::Worker;
        let v = serde_json::to_value(&d).expect("serialise");
        assert_eq!(v["engine"], "heuristic");
        assert_eq!(v["lowered_from"], "medium");
        assert_eq!(v["origin"], "worker");
        assert_eq!(serde_json::from_value::<Detection>(v).expect("parse"), d);
        // New layers and level sources have snake_case or variant names.
        assert_eq!(serde_json::to_value(DetectionType::Limit).expect("json"), "Limit");
        assert_eq!(serde_json::to_value(LevelSource::MlScore).expect("json"), "ml_score");
    }

    #[test]
    fn action_basis_ignores_the_incomplete_marker() {
        let hash = EngineId::new("hash").expect("id");
        let failed = Incomplete::Engine {
            engine: hash.clone(),
            limit: Limit::EngineUnavailable { engine: hash },
        };
        let clean_basis = ActionBasis {
            level: ThreatLevel::Clean,
            detection_type: None,
            threat_name: None,
        };
        // Incomplete only (an engine failure, a time limit, both, beside an
        // info observation): reported as Suspicious, never acted on.
        for entries in [
            vec![failed.clone()],
            vec![disk_timeout()],
            vec![failed.clone(), disk_timeout()],
        ] {
            let mut r = ScanResult::clean("/c", 0).with_detection(Detection::new(
                DetectionType::YaraRule,
                Severity::Info,
                LevelSource::RuleSeverity,
                "Info_Rule",
            ));
            r.mark_incomplete(entries);
            assert_eq!(r.threat_level, ThreatLevel::Suspicious);
            assert_eq!(r.action_basis(), clean_basis, "{r:?}");
            assert!(!r.permits_automatic_action());
        }
        // A real Suspicious detection beside the marker keeps its weight.
        let mut r = ScanResult::detected(
            "/s",
            ThreatLevel::Suspicious,
            DetectionType::YaraRule,
            "Low_Rule",
            vec![],
            0,
        )
        .with_detection(Detection::new(
            DetectionType::YaraRule,
            Severity::Low,
            LevelSource::RuleSeverity,
            "Low_Rule",
        ));
        r.mark_incomplete(vec![failed.clone()]);
        assert_eq!(
            r.action_basis(),
            ActionBasis {
                level: ThreatLevel::Suspicious,
                detection_type: Some(DetectionType::YaraRule),
                threat_name: Some("Low_Rule"),
            }
        );
        // And a Malicious one still permits the automatic action.
        let mut r =
            ScanResult::detected("/m", ThreatLevel::Malicious, DetectionType::Hash, "Bad", vec![], 0).with_detection(
                Detection::new(DetectionType::Hash, Severity::High, LevelSource::HashMatch, "Bad"),
            );
        r.mark_incomplete(vec![failed]);
        assert_eq!(r.action_basis().level, ThreatLevel::Malicious);
        assert!(r.permits_automatic_action());
    }

    #[test]
    fn mark_incomplete_with_engine_and_object_entries() {
        let heuristic = EngineId::new("heuristic").expect("id");
        let mut r = ScanResult::clean("/c", 0);
        r.mark_incomplete(vec![
            Incomplete::Engine {
                engine: heuristic.clone(),
                limit: Limit::Size { size: 20, limit: 10 },
            },
            Incomplete::Object {
                limit: Limit::Size { size: 20, limit: 10 },
            },
        ]);
        assert_eq!(r.threat_level, ThreatLevel::Suspicious);
        assert_eq!(r.threat_name.as_deref(), Some("Scan.Incomplete.Size"));
        assert_eq!(r.detection_type, Some(DetectionType::Limit));
        let marker = r.detections.last().expect("marker");
        assert_eq!(marker.layer, DetectionType::Limit);
        assert_eq!(marker.level_source, LevelSource::ScanLimit);
        assert_eq!(marker.severity, Severity::Medium);
        assert_eq!(marker.engine, Some(heuristic));
        assert_eq!(
            r.details,
            [
                "scan incomplete (heuristic): object of 20 bytes is larger than the limit of 10 bytes",
                "scan incomplete: object of 20 bytes is larger than the limit of 10 bytes",
            ]
        );
        // A P008 entry keeps P008's name and layer.
        let mut r = ScanResult::clean("/c", 0);
        r.mark_incomplete(vec![
            Incomplete::Object {
                limit: Limit::Size { size: 20, limit: 10 },
            },
            disk_timeout(),
        ]);
        assert_eq!(r.threat_name.as_deref(), Some(INCOMPLETE_TIME_LIMIT_NAME));
        assert_eq!(r.detection_type, Some(DetectionType::YaraRule));
        assert!(
            Incomplete::Engine {
                engine: EngineId::new("yara-x").expect("id"),
                limit: Limit::Time { limit_ms: 5 }
            }
            .is_time_limit()
        );
        assert_eq!(
            serde_json::to_value(Incomplete::Object {
                limit: Limit::SourceChanged
            })
            .expect("json"),
            serde_json::json!({"reason": "object", "limit": {"reason": "source_changed"}})
        );
    }
}
