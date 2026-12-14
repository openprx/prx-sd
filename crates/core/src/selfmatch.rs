//! The self-match cap (P008 batch 2 design 4.7, audit N1 and N8).
//!
//! A YARA detection by rule R is a *self-match* only when the scanned file
//! carries a byte-identical copy of the loaded rule R and every match of R
//! lies inside verified rule text:
//!
//! 1. Fast path: the file's SHA-256 is that of a compiled rule file, and R
//!    (source, namespace and identifier, never the bare identifier) is a
//!    rule compiled from that file.
//! 2. Definition check: the file is at most 4 MiB of UTF-8 without NUL; it
//!    is parsed (no compile, no include resolution); a definition in it is
//!    *verified* when its digest is the definition digest of a loaded rule;
//!    the verified region is the union of the covered spans of the verified
//!    definitions. R is a self-match when the file has a verified definition
//!    of R with R's own source and namespace, R matched at least one
//!    pattern, every pattern's match list is complete (no limit reached),
//!    every match lies inside the verified region, and (amendment N10, audit
//!    MF-3) R no longer fires when the tier that reported it scans the file
//!    with the verified region overwritten by spaces. A re-scan that times
//!    out or fails, or a missing tier, caps nothing.
//!
//! The definition check and the re-scan count against tier 2's time budget
//! (design 4.7 step 3, 15.1, audit F11): the re-scan's limit is the whole
//! seconds left of tier 2's limit since tier 2's scan started, and at most
//! tier 1's limit for a tier-1 re-scan. With less than one second left there
//! is no definition check or re-scan, and so no cap.
//!
//! Only YARA detections are capped, at medium; every other detection keeps
//! its full severity.

use std::collections::HashSet;
use std::ops::Range;
use std::time::{Duration, Instant};

use prx_sd_signatures::rule_digest::{RuleDefinition, parse_rule_source};
use prx_sd_signatures::yara::{RuleTier, TierScan, YaraScanStatus};
use prx_sd_signatures::{ScanLimits, YaraEngine, YaraMatch};

/// Largest file the definition check parses (design 4.7 step 2).
pub const MAX_SELF_MATCH_SIZE: usize = 4 * 1024 * 1024;

/// (source, namespace, rule identifier) of a detection.
pub type RuleKey = (String, String, String);

fn key_of(m: &YaraMatch) -> RuleKey {
    (m.source.clone(), m.namespace.clone(), m.name.clone())
}

/// Sorted, disjoint union of `spans` (adjacent spans merge: no uncovered
/// byte lies between them).
pub fn merge_spans(mut spans: Vec<Range<usize>>) -> Vec<Range<usize>> {
    spans.sort_by_key(|r| (r.start, r.end));
    let mut merged: Vec<Range<usize>> = Vec::with_capacity(spans.len());
    for span in spans {
        match merged.last_mut() {
            Some(last) if span.start <= last.end => last.end = last.end.max(span.end),
            _ => merged.push(span),
        }
    }
    merged
}

/// Whether `range` lies entirely inside one interval of the merged
/// `region`.
fn inside(region: &[Range<usize>], range: &Range<usize>) -> bool {
    let idx = region.partition_point(|r| r.end < range.end);
    region
        .get(idx)
        .is_some_and(|r| r.start <= range.start && range.end <= r.end)
}

/// Conditions (b) and (c) of design 4.7 step 2 for the matches of one rule:
/// at least one pattern matched, no pattern reached a match limit (audit
/// N8), and every match lies inside the verified `region`.
pub fn matches_inside_region(m: &YaraMatch, region: &[Range<usize>]) -> bool {
    let mut any = false;
    for pattern in &m.patterns {
        if pattern.limit_reached {
            return false;
        }
        for range in &pattern.ranges {
            if !inside(region, range) {
                return false;
            }
            any = true;
        }
    }
    any
}

/// `data` with every byte of the merged `region` replaced by a space: the
/// same length, every byte outside the region unchanged (design 15.1 M).
pub fn mask_region(data: &[u8], region: &[Range<usize>]) -> Vec<u8> {
    let mut masked = data.to_vec();
    for span in region {
        if let Some(bytes) = masked.get_mut(span.clone()) {
            bytes.fill(b' ');
        }
    }
    masked
}

/// How the self-match re-scan of one tier ended.
#[derive(Debug, Clone, Copy)]
pub enum Rescan<'a> {
    /// The re-scan finished with these matches.
    Complete(&'a [YaraMatch]),
    /// It hit its time limit.
    TimedOut,
    /// It failed.
    Failed,
    /// The engine has no set for the tier.
    NoTier,
}

impl<'a> Rescan<'a> {
    /// The outcome of [`YaraEngine::scan_tier`].
    pub fn of(scan: Option<&'a TierScan>) -> Self {
        scan.map_or(Self::NoTier, |scan| match scan.status {
            YaraScanStatus::Complete => Self::Complete(&scan.matches),
            YaraScanStatus::TimedOut { .. } => Self::TimedOut,
            _ => Self::Failed,
        })
    }

    /// Condition (d) of design 4.7 step 2 (amendment N10): rule `key` is
    /// capped only when the re-scan completed and `key` did not fire.
    pub fn caps(&self, key: &RuleKey) -> bool {
        match self {
            Self::Complete(matches) => !matches.iter().any(|m| key_of(m) == *key),
            Self::TimedOut | Self::Failed | Self::NoTier => false,
        }
    }
}

/// The time limit a self-match re-scan may use (design 15.1, 2c).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RescanLimit {
    /// The original scan had no limit.
    Unlimited,
    /// Whole seconds, at least one.
    Within(Duration),
    /// Less than one second left: no definition check, no re-scan, no cap.
    Exhausted,
}

/// The limit of a re-scan by `tier` once `spent` has passed since tier 2's
/// scan started (design 15.1, audit F11): the whole seconds left of tier
/// 2's limit, and for tier 1 at most tier 1's own limit. Under one second is
/// [`RescanLimit::Exhausted`].
pub fn rescan_limit(tier: RuleTier, limits: &ScanLimits, spent: Duration) -> RescanLimit {
    let remaining = limits.disk.map(|l| l.saturating_sub(spent));
    let limit = match tier {
        RuleTier::Builtin => match (limits.builtin, remaining) {
            (Some(own), Some(left)) => Some(own.min(left)),
            (own, left) => own.or(left),
        },
        RuleTier::Disk => remaining,
    };
    match limit.map(|l| l.as_secs()) {
        None => RescanLimit::Unlimited,
        Some(0) => RescanLimit::Exhausted,
        Some(secs) => RescanLimit::Within(Duration::from_secs(secs)),
    }
}

/// What a self-match check asks, before its definition check and again
/// before its re-scan: the limit it may still use for `tier`.
pub trait Budget {
    /// The limit for a re-scan by `tier` at this moment.
    fn limit(&self, tier: RuleTier) -> RescanLimit;
}

/// The time budget of a self-match check: the limits of the original scan
/// and the moment tier 2's scan started (design 4.7 step 3).
#[derive(Debug, Clone, Copy)]
pub struct CheckBudget {
    pub limits: ScanLimits,
    pub tier2_started: Instant,
}

impl Budget for CheckBudget {
    /// [`rescan_limit`] for `tier` now.
    fn limit(&self, tier: RuleTier) -> RescanLimit {
        rescan_limit(tier, &self.limits, self.tier2_started.elapsed())
    }
}

/// The verified rule text of one scanned file: the verified definitions
/// and their merged region. Whether a definition is verified depends only
/// on the engine's loaded digests, not on the tier, so one file is parsed
/// at most once and both tiers share the result (audit F3).
#[derive(Debug, Default)]
pub struct DefinitionCache {
    verified: Option<(Vec<RuleDefinition>, Vec<Range<usize>>)>,
}

impl DefinitionCache {
    /// The verified definitions and region of `data`, parsing it on the
    /// first call; the second value is whether this call parsed.
    fn get_or_parse(&mut self, yara: &YaraEngine, data: &[u8]) -> (&[RuleDefinition], &[Range<usize>], bool) {
        let parsed_now = self.verified.is_none();
        let (definitions, region) = self.verified.get_or_insert_with(|| {
            let definitions: Vec<RuleDefinition> = parse_rule_source(data)
                .definitions
                .into_iter()
                .filter(|d| yara.is_loaded_definition_digest(&d.digest))
                .collect();
            let region = merge_spans(definitions.iter().flat_map(|d| d.spans.iter().cloned()).collect());
            (definitions, region)
        });
        (definitions, region, parsed_now)
    }
}

/// What the self-match check of one tier found.
#[derive(Debug, Default)]
pub struct SelfMatches {
    /// The rules whose detection is a self-match.
    pub found: HashSet<RuleKey>,
    /// Whether the budget allowed the definition check (design 4.7 step 3).
    pub definition_checked: bool,
    /// Parses of the file this call ran (0 or 1; 0 when another tier's
    /// check already parsed it).
    pub parses: u32,
    /// Re-scans of the masked buffer run (0 or 1).
    pub rescans: u32,
    /// Wall-clock time of the re-scan.
    pub rescan_time: Duration,
}

/// The rules among `matches`, all reported by `tier`, whose detection is a
/// self-match on `data`.
///
/// `scan_complete` is false when a YARA tier did not finish: the definition
/// check is then not run (design 4.7 step 3). The definition check runs only
/// with at least one second of `budget` left, and the re-scan of the masked
/// buffer gets the whole seconds left then ([`rescan_limit`]); otherwise
/// nothing beyond the fast path is capped. `cache` holds the file's parse
/// for the other tier's check.
pub fn self_matches(
    yara: &YaraEngine,
    tier: RuleTier,
    data: &[u8],
    matches: &[&YaraMatch],
    scan_complete: bool,
    budget: &impl Budget,
    cache: &mut DefinitionCache,
) -> SelfMatches {
    let mut out = SelfMatches::default();
    let found = &mut out.found;
    let sha256 = prx_sd_signatures::hash::sha256_hash(data);
    let mut remaining: Vec<&YaraMatch> = Vec::new();
    match <[u8; 32]>::try_from(sha256.as_slice())
        .ok()
        .and_then(|sha| yara.compiled_file_by_sha256(&sha))
    {
        Some(defined) => {
            for m in matches {
                // The match's rule identifier is `name`.
                #[allow(clippy::suspicious_operation_groupings)]
                let from_this_file = defined
                    .iter()
                    .any(|id| id.source == m.source && id.namespace == m.namespace && id.rule == m.name);
                if from_this_file {
                    found.insert(key_of(m));
                } else {
                    remaining.push(m);
                }
            }
        }
        None => remaining.extend_from_slice(matches),
    }
    if remaining.is_empty() || !scan_complete || data.len() > MAX_SELF_MATCH_SIZE || data.contains(&0) {
        return out;
    }
    if std::str::from_utf8(data).is_err() {
        return out;
    }
    if budget.limit(tier) == RescanLimit::Exhausted {
        tracing::debug!(?tier, "tier-2 budget spent before the definition check; no cap");
        return out;
    }
    out.definition_checked = true;
    let (verified, region, parsed_now) = cache.get_or_parse(yara, data);
    out.parses = u32::from(parsed_now);
    if verified.is_empty() {
        return out;
    }
    let mut pending: Vec<&YaraMatch> = Vec::new();
    for m in remaining {
        // Audit N1: the verified definition must be R's own, with R's
        // source and namespace.
        let Some(own) = yara.rule_definition_digest(&m.source, &m.namespace, &m.name) else {
            continue;
        };
        let has_definition = verified.iter().any(|d| d.identifier == m.name && d.digest == own);
        if has_definition && matches_inside_region(m, region) {
            pending.push(m);
        }
    }
    if pending.is_empty() {
        return out;
    }
    // Condition (d): one re-scan of the masked buffer by the reporting tier,
    // within what is left of the budget.
    let limit = match budget.limit(tier) {
        RescanLimit::Unlimited => None,
        RescanLimit::Within(limit) => Some(limit),
        RescanLimit::Exhausted => {
            tracing::debug!(?tier, "tier-2 budget spent before the self-match re-scan; no cap");
            return out;
        }
    };
    let masked = mask_region(data, region);
    let started = Instant::now();
    let rescan = yara.scan_tier(tier, &masked, limit);
    if rescan.is_some() {
        out.rescans = 1;
        out.rescan_time = started.elapsed();
    }
    let outcome = Rescan::of(rescan.as_ref());
    if matches!(outcome, Rescan::TimedOut | Rescan::Failed) {
        tracing::debug!(?tier, ?outcome, "self-match re-scan incomplete; no cap");
    }
    for m in pending {
        let key = key_of(m);
        if outcome.caps(&key) {
            out.found.insert(key);
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::single_range_in_vec_init)]
mod tests {
    use super::*;
    use prx_sd_signatures::PatternMatches;

    fn with_patterns(patterns: Vec<PatternMatches>) -> YaraMatch {
        YaraMatch {
            name: "R".into(),
            namespace: "ns".into(),
            tags: Vec::new(),
            source: "builtin".into(),
            file_stem: "ns".into(),
            meta: Vec::new(),
            author: None,
            patterns,
        }
    }

    #[test]
    fn masked_buffer_keeps_length_and_outside_bytes() {
        let data = "head rule R { strings: $a = \"é\" condition: $a } tail".as_bytes();
        let start = 5;
        let end = data.len() - 5;
        let masked = mask_region(data, &[start..end]);
        assert_eq!(masked.len(), data.len());
        assert_eq!(&masked[..start], &data[..start]);
        assert_eq!(&masked[end..], &data[end..]);
        assert!(masked[start..end].iter().all(|b| *b == b' '));
        assert!(std::str::from_utf8(&masked).is_ok());
        // Several intervals; a span past the end changes nothing.
        let masked = mask_region(b"abcdef", &[0..1, 3..5, 4..100]);
        assert_eq!(masked, b" bc  f");
    }

    #[test]
    fn rescan_outcome_caps_only_when_rule_absent() {
        let key: RuleKey = ("builtin".into(), "ns".into(), "R".into());
        let other = YaraMatch {
            name: "Other".into(),
            ..with_patterns(Vec::new())
        };
        let same = with_patterns(Vec::new());
        assert!(Rescan::Complete(&[]).caps(&key));
        assert!(Rescan::Complete(std::slice::from_ref(&other)).caps(&key));
        assert!(!Rescan::Complete(&[other, same]).caps(&key), "still fires");
        assert!(!Rescan::TimedOut.caps(&key));
        assert!(!Rescan::Failed.caps(&key));
        assert!(!Rescan::NoTier.caps(&key));
        assert!(matches!(Rescan::of(None), Rescan::NoTier));
    }

    #[test]
    fn rescan_limit_is_remaining_tier2_budget() {
        // Design 15.1 (a41): the whole seconds left of L since tier 2
        // started; min(T1, that) for tier 1; under one second, no re-scan.
        let limits = ScanLimits::for_scan(0, 30_000); // T1 5 s, L 30 s
        let secs = Duration::from_secs;
        let ms = Duration::from_millis;
        assert_eq!(
            rescan_limit(RuleTier::Disk, &limits, Duration::ZERO),
            RescanLimit::Within(secs(30))
        );
        assert_eq!(
            rescan_limit(RuleTier::Disk, &limits, ms(12_300)),
            RescanLimit::Within(secs(17))
        );
        assert_eq!(
            rescan_limit(RuleTier::Disk, &limits, ms(28_999)),
            RescanLimit::Within(secs(1))
        );
        assert_eq!(
            rescan_limit(RuleTier::Disk, &limits, ms(29_001)),
            RescanLimit::Exhausted
        );
        assert_eq!(rescan_limit(RuleTier::Disk, &limits, secs(31)), RescanLimit::Exhausted);
        assert_eq!(
            rescan_limit(RuleTier::Builtin, &limits, Duration::ZERO),
            RescanLimit::Within(secs(5))
        );
        assert_eq!(
            rescan_limit(RuleTier::Builtin, &limits, ms(27_500)),
            RescanLimit::Within(secs(2))
        );
        assert_eq!(
            rescan_limit(RuleTier::Builtin, &limits, ms(29_500)),
            RescanLimit::Exhausted
        );
        // Without limits (unit tests, ScanLimits::default()) nothing is cut.
        let none = ScanLimits::default();
        assert_eq!(rescan_limit(RuleTier::Disk, &none, secs(1000)), RescanLimit::Unlimited);
    }

    #[test]
    fn spans_merge_and_containment_is_within_one_interval() {
        let region = merge_spans(vec![10..20, 0..5, 20..25, 30..40, 32..35]);
        assert_eq!(region, [0..5, 10..25, 30..40]);
        assert!(inside(&region, &(12..24)));
        assert!(inside(&region, &(30..40)));
        assert!(!inside(&region, &(3..12)), "straddles an uncovered gap");
        assert!(!inside(&region, &(25..26)));
        assert!(!inside(&region, &(39..41)));
    }

    #[test]
    fn pattern_at_match_limit_is_not_capped() {
        // Audit N8: where the other matches lie is unknown.
        let region = [0..100];
        let complete = with_patterns(vec![PatternMatches::new("$a", vec![1..5], 1)]);
        assert!(matches_inside_region(&complete, &region));
        let limited = with_patterns(vec![PatternMatches::new(
            "$a",
            vec![1..5],
            prx_sd_signatures::yara::MAX_MATCHES_PER_PATTERN,
        )]);
        assert!(!matches_inside_region(&limited, &region));
        let truncated = with_patterns(vec![PatternMatches::new("$a", vec![1..5], 2)]);
        assert!(!matches_inside_region(&truncated, &region));
    }

    #[test]
    fn condition_only_and_outside_matches_are_not_inside() {
        let region = [0..100];
        assert!(!matches_inside_region(&with_patterns(Vec::new()), &region));
        assert!(!matches_inside_region(
            &with_patterns(vec![PatternMatches::new("$a", Vec::new(), 0)]),
            &region
        ));
        let outside = with_patterns(vec![
            PatternMatches::new("$a", vec![1..5], 1),
            PatternMatches::new("$b", vec![99..101], 1),
        ]);
        assert!(!matches_inside_region(&outside, &region));
    }
}
