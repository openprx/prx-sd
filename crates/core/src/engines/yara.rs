//! Engine `yara-x`: the two YARA rule tiers with their time limits, the
//! severity classification and the self-match cap (P008 batches 2a to 2c,
//! ported unchanged as an engine in P010 E1).

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use prx_sd_engine::{
    Authority, CostClass, DetectOutcome, Detector, EngineCore, EngineCtx, EngineDescriptor, EngineError, EngineId,
    EngineIdError, EngineKind, EngineState, InputMode, Limit, Limits, RunStatus, ScanObject,
};
use prx_sd_signatures::yara::{RuleTier, YaraScan};
use prx_sd_signatures::{ScanLimits, YaraEngine, YaraMatch, YaraScanStatus};
use tracing::warn;

use crate::result::{Detection, Incomplete, SELF_MATCH_DETAIL, Severity, ThreatLevel, incomplete_of_tier};
use crate::selfmatch;
use crate::yara_levels::{self, LevelPolicy};

/// The YARA layer. Mandatory; reads the object as one buffer of at most
/// `max_file_size` bytes.
pub struct YaraXEngine {
    descriptor: EngineDescriptor,
    yara: Arc<YaraEngine>,
    level_policy: Arc<LevelPolicy>,
    timeout_per_file_ms: u64,
    max_file_size: u64,
    content_version: Option<String>,
}

impl YaraXEngine {
    /// The engine over the compiled `yara` rules, classified by
    /// `level_policy`. `content_version` is the rule summary fingerprint,
    /// when there is one.
    pub fn new(
        yara: Arc<YaraEngine>,
        level_policy: Arc<LevelPolicy>,
        timeout_per_file_ms: u64,
        max_file_size: u64,
        content_version: Option<String>,
    ) -> Result<Self, EngineIdError> {
        let descriptor = EngineDescriptor::new(
            EngineId::new("yara-x")?,
            EngineKind::Detector,
            semver::Version::new(1, 0, 0),
            InputMode::Buffer {
                max_bytes: max_file_size,
            },
            CostClass::Moderate,
            Authority::new(Severity::Critical, false),
            Limits::new(
                timeout_per_file_ms,
                0,
                max_file_size.saturating_mul(2).saturating_add(64 * 1024 * 1024),
                max_file_size,
            ),
        )
        .mandatory();
        Ok(Self {
            descriptor,
            yara,
            level_policy,
            timeout_per_file_ms,
            max_file_size,
            content_version,
        })
    }
}

impl EngineCore for YaraXEngine {
    fn descriptor(&self) -> &EngineDescriptor {
        &self.descriptor
    }

    fn state(&self) -> EngineState {
        EngineState::Ready
    }

    fn content_version(&self) -> Option<String> {
        self.content_version.clone()
    }
}

impl Detector for YaraXEngine {
    fn detect(&self, obj: &ScanObject, ctx: &mut EngineCtx<'_>) -> DetectOutcome {
        let data = match obj.buffer(ctx, self.max_file_size) {
            Ok(data) => data,
            Err(limit) => return DetectOutcome::stopped(limit),
        };
        let path = &obj.identity().display_path;
        // Each tier has its own scanner and time limit (P008 design 7.2): a
        // tier-2 timeout loses only tier 2's matches, and the tier that
        // stopped is recorded as incomplete.
        let limits = ScanLimits::for_scan(data.len() as u64, self.timeout_per_file_ms);
        let scan = self.yara.scan(&data, &limits);
        let budget = selfmatch::CheckBudget {
            limits,
            tier2_started: tier2_started(disk_elapsed(&scan), Instant::now()),
        };
        for tier in scan.tiers.iter().filter(|t| t.status != YaraScanStatus::Complete) {
            warn!(path = %path.display(), tier = ?tier.tier, status = ?tier.status, "YARA rule set scan incomplete");
        }
        let incomplete: Vec<Incomplete> = scan
            .tiers
            .iter()
            .filter_map(|t| incomplete_of_tier(t.tier, &t.status))
            .collect();
        let status = run_status(&scan);

        let mut details = Vec::new();
        let mut detections = Vec::new();
        let mut rescans = RescanCost::default();
        if scan.tiers.iter().any(|t| !t.matches.is_empty()) {
            let (outcome, self_match, cost) = yara_outcome(&self.yara, &self.level_policy, &scan, &data, &budget);
            rescans = cost;
            details = outcome.details;
            if self_match && outcome.level != ThreatLevel::Clean && outcome.threat_name.is_some() {
                details.push(SELF_MATCH_DETAIL.to_string());
            }
            detections = outcome.detections;
        }
        DetectOutcome::new(detections, details, status)
            .with_incomplete(incomplete)
            .with_self_match_rescans(
                rescans.count,
                u64::try_from(rescans.time.as_millis()).unwrap_or(u64::MAX),
            )
    }
}

/// The run status of a scan: complete, stopped at the longest tier time
/// limit, or failed.
fn run_status(scan: &YaraScan) -> RunStatus {
    let timed_out = scan
        .tiers
        .iter()
        .filter_map(|t| match t.status {
            YaraScanStatus::TimedOut { limit_secs } => Some(limit_secs.saturating_mul(1000)),
            _ => None,
        })
        .max();
    if let Some(limit_ms) = timed_out {
        return RunStatus::Incomplete {
            limit: Limit::Time { limit_ms },
        };
    }
    scan.tiers
        .iter()
        .find(|t| t.status != YaraScanStatus::Complete)
        .map_or(RunStatus::Complete, |tier| RunStatus::Failed {
            error: EngineError::Internal {
                detail: format!("YARA scan of the {:?} tier failed", tier.tier),
            },
        })
}

/// The masked re-scans of one file's self-match check.
#[derive(Debug, Default, Clone, Copy)]
struct RescanCost {
    count: u32,
    time: Duration,
}

/// The classified YARA layer of `scan` with the self-match cap of P008
/// design 4.7 (amendment N10). The cap is decided per tier, then a disk
/// match with the (source, rule) of a built-in match is dropped only when
/// that built-in match was not capped, so a capped built-in rule never hides
/// a disk detection. The self-match check runs within `budget` (design 4.7
/// step 3, 15.1). Returns the outcome, whether a detection was lowered, and
/// the masked re-scans run with their time.
fn yara_outcome(
    yara: &YaraEngine,
    level_policy: &LevelPolicy,
    scan: &YaraScan,
    data: &[u8],
    budget: &selfmatch::CheckBudget,
) -> (yara_levels::YaraOutcome, bool, RescanCost) {
    let scan_complete = scan.tiers.iter().all(|t| t.status == YaraScanStatus::Complete);
    let mut capped: HashSet<(RuleTier, selfmatch::RuleKey)> = HashSet::new();
    let mut rescans = RescanCost::default();
    let mut definitions = selfmatch::DefinitionCache::default();
    let mut classified = Vec::new();
    for tier in &scan.tiers {
        let detections: Vec<(&YaraMatch, Detection)> =
            tier.matches.iter().map(|m| (m, level_policy.detection(m))).collect();
        let candidates: Vec<&YaraMatch> = detections
            .iter()
            .filter(|(_, d)| d.severity > Severity::Medium)
            .map(|(m, _)| *m)
            .collect();
        if !candidates.is_empty() {
            let check = selfmatch::self_matches(
                yara,
                tier.tier,
                data,
                &candidates,
                scan_complete,
                budget,
                &mut definitions,
            );
            rescans.count += check.rescans;
            rescans.time += check.rescan_time;
            capped.extend(check.found.into_iter().map(|key| (tier.tier, key)));
        }
        classified.extend(detections.into_iter().map(|(m, d)| (tier.tier, m, d)));
    }
    let key = |m: &YaraMatch| (m.source.clone(), m.namespace.clone(), m.name.clone());
    let builtin_reported: HashSet<(String, String)> = classified
        .iter()
        .filter(|(tier, m, _)| *tier == RuleTier::Builtin && !capped.contains(&(RuleTier::Builtin, key(m))))
        .map(|(_, m, _)| (m.source.clone(), m.name.clone()))
        .collect();
    let mut lowered = false;
    let mut detections = Vec::with_capacity(classified.len());
    for (tier, m, mut d) in classified {
        if tier != RuleTier::Builtin && builtin_reported.contains(&(m.source.clone(), m.name.clone())) {
            continue;
        }
        if capped.contains(&(tier, key(m))) {
            lowered |= yara_levels::cap_self_match(&mut d);
        }
        detections.push(d);
    }
    (yara_levels::YaraOutcome::from_detections(detections), lowered, rescans)
}

/// How long tier 2's scan in `scan` took; `None` without a tier 2.
pub fn disk_elapsed(scan: &YaraScan) -> Option<Duration> {
    scan.tiers.iter().find(|t| t.tier == RuleTier::Disk).map(|t| t.elapsed)
}

/// When tier 2's scan started, given that it took `disk_elapsed` and the
/// scan returned at `returned`; `returned` itself when there is no tier 2,
/// so the self-match check still gets tier 2's whole limit.
pub fn tier2_started(disk_elapsed: Option<Duration>, returned: Instant) -> Instant {
    disk_elapsed
        .and_then(|elapsed| returned.checked_sub(elapsed))
        .unwrap_or(returned)
}
