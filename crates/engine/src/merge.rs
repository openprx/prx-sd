//! The verdict merge: one pure function from the outputs of every engine run
//! on one object to its [`ScanResult`] (P010 E0 contract section 6).

use std::collections::{BTreeMap, BTreeSet};

use crate::annotation::Annotation;
use crate::ctx::Limit;
use crate::id::{Authority, EngineId};
use crate::object::ObjectIdentity;
use crate::outcome::{EngineRun, RunStatus};
use crate::result::{
    ChildResult, ChildSummary, Detection, DetectionType, Incomplete, LevelSource, ScanResult, Severity, ThreatLevel,
};

/// Most children listed in [`ScanResult::children`].
pub const MAX_LISTED_CHILDREN: usize = 64;

/// What one engine run contributes to the result besides its findings:
/// detail lines and the self-match counters (an E1 addition that carries
/// today's `ScanResult` fields through the merge).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EngineNotes {
    pub engine: EngineId,
    pub details: Vec<String>,
    pub self_match_rescans: u32,
    pub self_match_rescan_ms: u64,
}

impl EngineNotes {
    /// The notes of one run of `engine`.
    pub const fn new(
        engine: EngineId,
        details: Vec<String>,
        self_match_rescans: u32,
        self_match_rescan_ms: u64,
    ) -> Self {
        Self {
            engine,
            details,
            self_match_rescans,
            self_match_rescan_ms,
        }
    }
}

/// What the merge needs to know about the engines beyond their runs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct MergePolicy {
    /// The authority of every engine that may appear in a plan; a finding of
    /// an engine without one is dropped.
    pub authorities: BTreeMap<EngineId, Authority>,
    /// Mandatory engines that are disabled or failed: each one makes every
    /// result incomplete (`EngineUnavailable`, row 15).
    pub unavailable_mandatory: BTreeSet<EngineId>,
}

impl MergePolicy {
    /// A policy with no engines.
    pub fn new() -> Self {
        Self::default()
    }

    /// Builder: the authority of `engine`.
    #[must_use]
    pub fn with_engine(mut self, engine: EngineId, authority: Authority) -> Self {
        self.authorities.insert(engine, authority);
        self
    }

    /// Builder: a mandatory engine that is disabled or failed.
    #[must_use]
    pub fn with_unavailable(mut self, engine: EngineId) -> Self {
        self.unavailable_mandatory.insert(engine);
        self
    }
}

/// The inputs of [`merge`] for one object.
///
/// The contract's positional inputs (`object`, `runs`, `findings`,
/// `annotations`, `incompletes`, `children`) plus `notes` and the object's
/// wall time, grouped in one struct.
#[derive(Debug, Clone, Copy)]
pub struct MergeInputs<'a> {
    pub object: &'a ObjectIdentity,
    /// One record per planned engine.
    pub runs: &'a [EngineRun],
    /// Every finding, each naming its engine.
    pub findings: &'a [Detection],
    pub notes: &'a [EngineNotes],
    pub annotations: &'a [Annotation],
    /// Engine-specific entries (the P008 YARA tier entries) and object
    /// entries. Engine runs that ended `Incomplete` or `Failed` without such
    /// an entry get a generic [`Incomplete::Engine`] from the merge.
    pub incompletes: &'a [Incomplete],
    pub children: &'a [ChildResult],
    /// Wall time of the object, not the sum of the runs.
    pub scan_time_ms: u64,
}

/// Merge the outputs of every engine run on one object (contract 6.2).
///
/// Pure and deterministic. Findings, runs, notes and incompletes are put in
/// a canonical order first (by engine: `hash`, `yara-x`, `heuristic`, then
/// the others by id; each engine's own order is kept), so the result does
/// not depend on the order in which engines ran or reported.
pub fn merge(inputs: &MergeInputs<'_>, policy: &MergePolicy) -> ScanResult {
    let mut runs: Vec<EngineRun> = inputs.runs.to_vec();
    runs.sort_by(|a, b| engine_key(Some(&a.id)).cmp(&engine_key(Some(&b.id))));
    let plan: BTreeSet<&EngineId> = inputs.runs.iter().map(|r| &r.id).collect();

    // Step 1: validate against the plan, the output mapping and authority.
    let mut ordered: Vec<&Detection> = inputs.findings.iter().collect();
    ordered.sort_by(|a, b| engine_key(a.engine.as_ref()).cmp(&engine_key(b.engine.as_ref())));
    let mut merge_details = Vec::new();
    let mut findings: Vec<Detection> = Vec::with_capacity(ordered.len());
    for finding in ordered {
        match validate(finding, &plan, policy) {
            Ok(d) => findings.push(d),
            Err(reason) => merge_details.push(format!("finding {} dropped: {reason}", finding.name)),
        }
    }

    // Steps 3 and 4: raise-only engines have no lowering input by type;
    // prevalence raises, then trust lowers.
    apply_prevalence(&mut findings, inputs.annotations);
    apply_trust(&mut findings, inputs.annotations);

    // Step 5: verdict, the maximum with every child.
    let mut children: Vec<&ChildResult> = inputs.children.iter().collect();
    children.sort_by(|a, b| a.lineage.cmp(&b.lineage));
    let own = findings
        .iter()
        .map(|d| d.severity.verdict())
        .max()
        .unwrap_or(ThreatLevel::Clean);
    let from_children = children
        .iter()
        .map(|c| c.threat_level)
        .max()
        .unwrap_or(ThreatLevel::Clean);
    let verdict = own.max(from_children);

    // Step 8: threat name and detection type.
    let top = top_finding(&findings, verdict).or_else(|| {
        children
            .iter()
            .filter(|c| c.threat_level == verdict)
            .find_map(|c| top_finding(&c.detections, verdict))
    });

    // Step 6: incomplete.
    let incomplete = collect_incomplete(inputs, &runs, policy, &children, &mut merge_details);

    let mut notes: Vec<&EngineNotes> = inputs.notes.iter().collect();
    notes.sort_by(|a, b| engine_key(Some(&a.engine)).cmp(&engine_key(Some(&b.engine))));
    let mut details: Vec<String> = notes.iter().flat_map(|n| n.details.iter().cloned()).collect();
    details.append(&mut merge_details);

    let listed: Vec<ChildResult> = children
        .iter()
        .filter(|c| c.threat_level != ThreatLevel::Clean || !c.incomplete.is_empty())
        .map(|c| (*c).clone())
        .collect();
    let unlisted = listed.len().saturating_sub(MAX_LISTED_CHILDREN);
    if unlisted > 0 {
        details.push(format!(
            "{unlisted} more children with findings or incomplete scans not listed"
        ));
    }
    let child_summary = if children.is_empty() {
        None
    } else {
        let incomplete_children = children.iter().filter(|c| !c.incomplete.is_empty()).count();
        let finished_children = children.len().saturating_sub(incomplete_children);
        Some(ChildSummary {
            children_seen: u32::try_from(children.len()).unwrap_or(u32::MAX),
            children_finished: u32::try_from(finished_children).unwrap_or(u32::MAX),
            children_incomplete: u32::try_from(incomplete_children).unwrap_or(u32::MAX),
            children_skipped: 0,
            children_omitted: u32::try_from(unlisted).unwrap_or(u32::MAX),
        })
    };

    let mut result = match (verdict, top) {
        (ThreatLevel::Clean, _) | (_, None) => {
            let mut r = ScanResult::clean(&inputs.object.display_path, inputs.scan_time_ms);
            r.threat_level = verdict;
            r.details = details;
            r
        }
        (level, Some(top)) => ScanResult::detected(
            &inputs.object.display_path,
            level,
            top.layer.clone(),
            top.name.clone(),
            details,
            inputs.scan_time_ms,
        ),
    };
    result.signature_source = signature_source(&findings);
    result.self_match_rescans = notes.iter().map(|n| n.self_match_rescans).sum();
    result.self_match_rescan_ms = notes.iter().map(|n| n.self_match_rescan_ms).sum();
    result.detections = findings;
    result.file_stamp = inputs.object.stamp;
    result.engines = runs;
    result.children = listed.into_iter().take(MAX_LISTED_CHILDREN).collect();
    result.child_summary = child_summary;
    // Step 7: never Clean when incomplete.
    result.mark_incomplete(incomplete);
    result
}

/// Whether the result is a signature source (P008 batch 2 design 4.7): a
/// detection was lowered by the self-match cap and no hash match decides the
/// result.
///
/// Since E0-D1 the YARA layer still runs after a hash hit, so a known-bad
/// copy of a rule file carries both the hash detection and the capped YARA
/// one; the hash match decides it, as it did when the YARA layer was skipped.
fn signature_source(findings: &[Detection]) -> bool {
    let hash_decides = findings
        .iter()
        .any(|d| d.level_source == LevelSource::HashMatch && d.severity >= Severity::High);
    !hash_decides && findings.iter().any(|d| d.self_match)
}

/// Canonical engine order: the three engines of today's pipeline first, in
/// their layer order, then every other engine by id; `None` last.
fn engine_key(engine: Option<&EngineId>) -> (u8, &str) {
    match engine.map(EngineId::as_str) {
        Some("hash") => (0, "hash"),
        Some("yara-x") => (1, "yara-x"),
        Some("heuristic") => (2, "heuristic"),
        Some(other) => (3, other),
        None => (4, ""),
    }
}

/// Step 1 for one finding: the engine must be in the plan and allowed to
/// emit this layer and level source; the severity is clamped to the
/// engine's authority.
fn validate(finding: &Detection, plan: &BTreeSet<&EngineId>, policy: &MergePolicy) -> Result<Detection, String> {
    let Some(engine) = finding.engine.as_ref().filter(|e| plan.contains(e)) else {
        return Err("its engine is not in the object's plan".to_owned());
    };
    if !mapped(engine.as_str(), &finding.layer, finding.level_source) {
        return Err(format!("outside the output mapping of engine {engine}"));
    }
    let Some(authority) = policy.authorities.get(engine) else {
        return Err(format!("engine {engine} has no authority"));
    };
    let mut d = finding.clone();
    if d.severity > authority.max_severity {
        d.uncapped_severity = d.uncapped_severity.or(Some(d.severity));
        d.severity = authority.max_severity;
        d.capped = true;
    }
    Ok(d)
}

/// The engine-to-output mapping (contract 6.2 step 1).
fn mapped(engine: &str, layer: &DetectionType, source: LevelSource) -> bool {
    match engine {
        "hash" => *layer == DetectionType::Hash && source == LevelSource::HashMatch,
        "yara-x" => *layer == DetectionType::YaraRule && (is_yara_source(source) || source == LevelSource::ScanLimit),
        "heuristic" => *layer == DetectionType::Heuristic && source == LevelSource::HeuristicScore,
        "virustotal" => *layer == DetectionType::Reputation && source == LevelSource::VirusTotal,
        "prevalence" => *layer == DetectionType::Reputation && source == LevelSource::Prevalence,
        e if e.starts_with("ml-") => *layer == DetectionType::Ml && source == LevelSource::MlScore,
        e if e.starts_with("plugin-") => *layer == DetectionType::Plugin && source == LevelSource::PluginScore,
        _ => false,
    }
}

/// The level sources of the YARA classification (P008 1s).
const fn is_yara_source(source: LevelSource) -> bool {
    matches!(
        source,
        LevelSource::RuleSeverity
            | LevelSource::RuleScore
            | LevelSource::RuleThreatLevel
            | LevelSource::RuleCategory
            | LevelSource::RuleTag
            | LevelSource::SourceDefault
            | LevelSource::ShippedOverride
            | LevelSource::UserOverride
    )
}

/// A prevalence annotation raises every heuristic finding by one step, never
/// above Medium (contract 6.3, P010 B6.1).
fn apply_prevalence(findings: &mut [Detection], annotations: &[Annotation]) {
    if !annotations.iter().any(|a| matches!(a, Annotation::Prevalence { .. })) {
        return;
    }
    for d in findings
        .iter_mut()
        .filter(|d| d.level_source == LevelSource::HeuristicScore)
    {
        d.severity = match d.severity {
            Severity::Info => Severity::Low,
            Severity::Low | Severity::Medium => Severity::Medium,
            other => other,
        };
    }
}

/// A trust annotation of a lowering class lowers to Info exactly the
/// findings contract 6.3 names, recording the severity before.
fn apply_trust(findings: &mut [Detection], annotations: &[Annotation]) {
    let trusted = annotations
        .iter()
        .any(|a| matches!(a, Annotation::Trust { class } if class.lowers()));
    if !trusted {
        return;
    }
    for d in findings
        .iter_mut()
        .filter(|d| lowerable(d) && d.severity > Severity::Info)
    {
        d.lowered_from = Some(d.severity);
        d.severity = Severity::Info;
    }
}

/// Whether trust may lower `d`: heuristic, ML and prevalence scores, and a
/// capped YARA finding at Medium or below. Never a hash match, `VirusTotal`,
/// YARA at High or above, behaviour, a plugin score or a scan limit.
const fn lowerable(d: &Detection) -> bool {
    match d.level_source {
        LevelSource::HeuristicScore | LevelSource::MlScore | LevelSource::Prevalence => true,
        source => {
            is_yara_source(source)
                && d.capped
                && matches!(d.severity, Severity::Info | Severity::Low | Severity::Medium)
        }
    }
}

/// Layer priority for the threat name (contract 6.2 step 8).
const fn layer_priority(layer: &DetectionType) -> u8 {
    match layer {
        DetectionType::Hash => 0,
        DetectionType::YaraRule => 1,
        DetectionType::Behavioral => 2,
        DetectionType::Plugin => 3,
        DetectionType::Heuristic => 4,
        DetectionType::Ml => 5,
        DetectionType::Reputation => 6,
        DetectionType::Limit => 7,
    }
}

/// The finding that names a result of `verdict`: among the findings of that
/// verdict, the best layer, then the highest severity, then the first in
/// canonical order (for YARA, the classification order of P008 1s, which is
/// today's threat name).
fn top_finding(findings: &[Detection], verdict: ThreatLevel) -> Option<&Detection> {
    if verdict == ThreatLevel::Clean {
        return None;
    }
    findings
        .iter()
        .enumerate()
        .filter(|(_, d)| d.severity.verdict() == verdict)
        .min_by_key(|(i, d)| (layer_priority(&d.layer), std::cmp::Reverse(d.severity), *i))
        .map(|(_, d)| d)
}

/// Step 6: the input entries, a generic entry for every run that ended
/// incomplete or failed without its own entry, one entry per unavailable
/// mandatory engine, and the children's entries; canonical order, no
/// duplicates.
fn collect_incomplete(
    inputs: &MergeInputs<'_>,
    runs: &[EngineRun],
    policy: &MergePolicy,
    children: &[&ChildResult],
    details: &mut Vec<String>,
) -> Vec<Incomplete> {
    let mut entries: Vec<Incomplete> = inputs.incompletes.to_vec();
    for run in runs {
        let has_own = inputs.incompletes.iter().any(|e| owner(e) == Some(run.id.as_str()));
        let limit = match &run.status {
            RunStatus::Incomplete { limit } => limit.clone(),
            // An engine's own entry already describes how it failed (the
            // P008 tier entries of yara-x).
            RunStatus::Failed { error } => {
                if !has_own {
                    details.push(format!("engine {} failed: {error}", run.id));
                }
                Limit::EngineUnavailable { engine: run.id.clone() }
            }
            RunStatus::Complete | RunStatus::NotApplicable => continue,
        };
        if !has_own {
            entries.push(Incomplete::Engine {
                engine: run.id.clone(),
                limit,
            });
        }
    }
    entries.extend(policy.unavailable_mandatory.iter().map(|engine| Incomplete::Object {
        limit: Limit::EngineUnavailable { engine: engine.clone() },
    }));
    entries.extend(children.iter().flat_map(|c| c.incomplete.iter().cloned()));
    entries.sort_by(|a, b| incomplete_key(a).cmp(&incomplete_key(b)));
    entries.dedup();
    entries
}

/// The engine an entry belongs to, by id.
fn owner(entry: &Incomplete) -> Option<&str> {
    match entry {
        Incomplete::YaraTimeLimit { .. } | Incomplete::YaraError { .. } => Some("yara-x"),
        Incomplete::Engine { engine, .. } => Some(engine.as_str()),
        _ => None,
    }
}

/// Canonical order of incomplete entries: engine entries by engine (the
/// P008 YARA entries with `yara-x`, built-in tier first), then object
/// entries, then the memory scan budget; ties by their text.
fn incomplete_key(entry: &Incomplete) -> (u8, (u8, &str), u8, String) {
    let tier = |t: crate::result::RuleTier| u8::from(t != crate::result::RuleTier::Builtin);
    match entry {
        Incomplete::YaraTimeLimit { tier: t, .. } | Incomplete::YaraError { tier: t } => {
            (0, (1, "yara-x"), tier(*t), format!("{entry:?}"))
        }
        Incomplete::Engine { engine, .. } => (0, engine_key(Some(engine)), 2, format!("{entry:?}")),
        Incomplete::Object { .. } => (1, (0, ""), 0, format!("{entry:?}")),
        _ => (2, (0, ""), 0, format!("{entry:?}")),
    }
}
