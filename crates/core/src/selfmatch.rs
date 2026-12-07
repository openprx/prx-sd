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
//!    and every match lies inside the verified region.
//!
//! Only YARA detections are capped, at medium; every other detection keeps
//! its full severity.

use std::collections::HashSet;
use std::ops::Range;

use prx_sd_signatures::rule_digest::parse_rule_source;
use prx_sd_signatures::{YaraEngine, YaraMatch};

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

/// The rules among `matches` whose detection is a self-match on `data`.
///
/// `scan_complete` is false when a YARA tier did not finish: the definition
/// check is then not run (design 4.7 step 3).
pub fn self_matches(yara: &YaraEngine, data: &[u8], matches: &[&YaraMatch], scan_complete: bool) -> HashSet<RuleKey> {
    let mut found = HashSet::new();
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
        return found;
    }
    if std::str::from_utf8(data).is_err() {
        return found;
    }
    let parsed = parse_rule_source(data);
    let verified: Vec<_> = parsed
        .definitions
        .iter()
        .filter(|d| yara.is_loaded_definition_digest(&d.digest))
        .collect();
    if verified.is_empty() {
        return found;
    }
    let region = merge_spans(verified.iter().flat_map(|d| d.spans.iter().cloned()).collect());
    for m in remaining {
        // Audit N1: the verified definition must be R's own, with R's
        // source and namespace.
        let Some(own) = yara.rule_definition_digest(&m.source, &m.namespace, &m.name) else {
            continue;
        };
        let has_definition = verified.iter().any(|d| d.identifier == m.name && d.digest == own);
        if has_definition && matches_inside_region(m, &region) {
            found.insert(key_of(m));
        }
    }
    found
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
            patterns,
        }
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
