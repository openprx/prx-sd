//! The scan pipeline as it was before P010 batch E1, frozen as the
//! reference of the golden equivalence test (`engine_port_preserves_verdicts`).
//! Test-only: copied from `scanner.rs` at `next` 7a0a5b5 (`scan_layers` and
//! `yara_outcome`, with `self` made a parameter); never changed with the
//! engines. Two later changes of the pre-E1 pipeline on `next` are carried
//! in: the MD5, SHA-1 and SHA-256 lookup of P007 batch 3 and the partial
//! Mach-O parse of `scanner::heuristic_input`.

use std::collections::HashSet;
use std::path::Path;
use std::time::Instant;

use anyhow::Result;
use prx_sd_signatures::YaraScanStatus;

use crate::engine::ScanEngine;
use crate::result::{
    Detection, DetectionType, Incomplete, LevelSource, SELF_MATCH_DETAIL, ScanResult, Severity, ThreatLevel,
    incomplete_of_tier,
};
use crate::selfmatch;
use crate::yara_levels;

/// The masked re-scans of one file's self-match check.
#[derive(Debug, Default, Clone, Copy)]
struct RescanCost {
    count: u32,
    time: std::time::Duration,
}

/// The pre-E1 `scan_data_inner`: the layers, then the report-only mark.
pub fn scan_data(engine: &ScanEngine, data: &[u8], path: &Path) -> Result<ScanResult> {
    let start = Instant::now();
    let mut result = scan_layers(engine, data, path, &start)?;
    result.report_only = engine.report_only();
    Ok(result)
}

fn yara_outcome(
    engine: &ScanEngine,
    scan: &prx_sd_signatures::yara::YaraScan,
    data: &[u8],
    budget: &selfmatch::CheckBudget,
) -> (yara_levels::YaraOutcome, bool, RescanCost) {
    use prx_sd_signatures::yara::RuleTier;
    let scan_complete = scan.tiers.iter().all(|t| t.status == YaraScanStatus::Complete);
    let mut capped: HashSet<(RuleTier, selfmatch::RuleKey)> = HashSet::new();
    let mut rescans = RescanCost::default();
    let mut definitions = selfmatch::DefinitionCache::default();
    let mut classified = Vec::new();
    for tier in &scan.tiers {
        let detections: Vec<(&prx_sd_signatures::YaraMatch, Detection)> = tier
            .matches
            .iter()
            .map(|m| (m, engine.level_policy.detection(m)))
            .collect();
        let candidates: Vec<&prx_sd_signatures::YaraMatch> = detections
            .iter()
            .filter(|(_, d)| d.severity > Severity::Medium)
            .map(|(m, _)| *m)
            .collect();
        if !candidates.is_empty() {
            let check = selfmatch::self_matches(
                &engine.yara,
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
    let key = |m: &prx_sd_signatures::YaraMatch| (m.source.clone(), m.namespace.clone(), m.name.clone());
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

fn scan_layers(engine: &ScanEngine, data: &[u8], path: &Path, start: &Instant) -> Result<ScanResult> {
    let mut sub_results: Vec<ScanResult> = Vec::with_capacity(3);

    // -- 1. Hash lookup (fast path) -------------------------------------------
    // MD5, SHA-1 and SHA-256 in one pass, looked up SHA-256 first.
    let digests = prx_sd_signatures::file_digests(data);
    let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
    if let Some(threat_name) = engine.signatures.lookup_digests(&digests, size)? {
        let detection = Detection::new(
            DetectionType::Hash,
            Severity::High,
            LevelSource::HashMatch,
            &threat_name,
        );
        return Ok(ScanResult::detected(
            path,
            ThreatLevel::Malicious,
            DetectionType::Hash,
            &threat_name,
            vec![format!("hash match: {threat_name}")],
            elapsed_ms(start),
        )
        .with_detection(detection));
    }

    // -- 2. File-type detection and 3. format-specific parsing ----------------
    let (_, parsed_file) = crate::scanner::heuristic_input(data);

    // -- 4a. YARA matching ----------------------------------------------------
    let mut observations: Option<(Vec<String>, Vec<Detection>)> = None;
    let mut rescans = RescanCost::default();
    let incomplete: Vec<Incomplete>;
    {
        let yara_start = Instant::now();
        let limits = engine.scan_limits(data.len());
        let scan = engine.yara.scan(data, &limits);
        let budget = selfmatch::CheckBudget {
            limits,
            tier2_started: crate::engines::tier2_started(crate::engines::disk_elapsed(&scan), Instant::now()),
        };
        incomplete = scan
            .tiers
            .iter()
            .filter_map(|t| incomplete_of_tier(t.tier, &t.status))
            .collect();
        if scan.tiers.iter().any(|t| !t.matches.is_empty()) {
            let (outcome, self_match, cost) = yara_outcome(engine, &scan, data, &budget);
            rescans = cost;
            match outcome.threat_name {
                Some(threat) if outcome.level != ThreatLevel::Clean => {
                    let mut details = outcome.details;
                    if self_match {
                        details.push(SELF_MATCH_DETAIL.to_string());
                    }
                    let mut sub = ScanResult::detected(
                        path,
                        outcome.level,
                        DetectionType::YaraRule,
                        threat,
                        details,
                        elapsed_ms(&yara_start),
                    );
                    sub.detections = outcome.detections;
                    sub.signature_source = self_match;
                    sub_results.push(sub);
                }
                _ => observations = Some((outcome.details, outcome.detections)),
            }
        }
    }

    // -- 4b. Heuristic scoring ------------------------------------------------
    {
        let heur_start = Instant::now();
        let heur_result = engine.heuristic.analyze(data, &parsed_file);

        let level = ThreatLevel::from_score(heur_result.score);
        if level != ThreatLevel::Clean {
            let details: Vec<String> = heur_result.findings.iter().map(|f| format!("heuristic: {f}")).collect();
            let name = format!("Heuristic.Score.{}", heur_result.score);
            let severity = if level == ThreatLevel::Malicious {
                Severity::High
            } else {
                Severity::Medium
            };
            let mut detection = Detection::new(DetectionType::Heuristic, severity, LevelSource::HeuristicScore, &name);
            detection.score = Some(heur_result.score);
            sub_results.push(
                ScanResult::detected(
                    path,
                    level,
                    DetectionType::Heuristic,
                    name,
                    details,
                    elapsed_ms(&heur_start),
                )
                .with_detection(detection),
            );
        }
    }

    // -- 5. Aggregate ---------------------------------------------------------
    let mut result = if sub_results.is_empty() {
        ScanResult::clean(path, elapsed_ms(start))
    } else {
        let mut agg = ScanResult::aggregate(path, &sub_results);
        agg.scan_time_ms = elapsed_ms(start);
        agg
    };
    if let Some((mut details, mut detections)) = observations {
        details.append(&mut result.details);
        result.details = details;
        detections.append(&mut result.detections);
        result.detections = detections;
    }
    result.self_match_rescans = rescans.count;
    result.self_match_rescan_ms = u64::try_from(rescans.time.as_millis()).unwrap_or(u64::MAX);
    result.mark_incomplete(incomplete);
    Ok(result)
}

fn elapsed_ms(start: &Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}
