//! `prx-bench-tool rules`: the per-rule table (design 11.5, 12.3 triage).
//!
//! For each detection name in one split: the distinct malicious objects it
//! fired on, the distinct clean objects it fired on (FPs, before waivers),
//! the layers, and the families it covers. Rendered from validated
//! `results.json` only.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use detection_bench_schema::results::{ResultsFile, SplitId};

use crate::baseline::is_malicious_kind;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RuleRow {
    pub malicious: u64,
    pub clean: u64,
    pub layers: BTreeSet<String>,
    pub families: BTreeSet<String>,
}

/// The rows of one split, by detection name.
pub fn rows(results: &ResultsFile, split: &SplitId) -> BTreeMap<String, RuleRow> {
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut out: BTreeMap<String, RuleRow> = BTreeMap::new();
    for o in &results.objects {
        let Some(v) = o.verdicts.splits.get(split) else {
            continue;
        };
        for d in &v.detections {
            let row = out.entry(d.name.as_str().to_owned()).or_default();
            row.layers.insert(d.layer.as_str().to_owned());
            if !seen.insert((d.name.as_str().to_owned(), o.id.as_str().to_owned())) {
                continue;
            }
            if is_malicious_kind(o.kind) {
                row.malicious += 1;
                row.families.insert(o.family.as_str().to_owned());
            } else {
                row.clean += 1;
            }
        }
    }
    out
}

/// The Markdown table, sorted by clean hits, then malicious hits.
pub fn render(results: &ResultsFile, split: &SplitId) -> String {
    let rows = rows(results, split);
    let mut v: Vec<_> = rows.iter().collect();
    v.sort_by(|a, b| {
        b.1.clean
            .cmp(&a.1.clean)
            .then(b.1.malicious.cmp(&a.1.malicious))
            .then(a.0.cmp(b.0))
    });
    let mut out = format!(
        "# Rules, split {}\n\n| rule | malicious objects | clean objects | layers | families |\n|---|---:|---:|---|---:|\n",
        split.as_str()
    );
    for (name, r) in v {
        let layers: Vec<&str> = r.layers.iter().map(String::as_str).collect();
        let _ = writeln!(
            out,
            "| {name} | {} | {} | {} | {} |",
            r.malicious,
            r.clean,
            layers.join(", "),
            r.families.len()
        );
    }
    out
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::fixtures::results_fixture;

    #[test]
    fn rules_table_counts_distinct_objects() {
        let r = results_fixture();
        let all = SplitId::new("all").unwrap();
        let rows = rows(&r, &all);
        assert_eq!(rows["Mirai_A"].malicious, 5);
        assert_eq!(rows["Clean.Hit"].clean, 1, "two lineages of one object count once");
        let md = render(&r, &all);
        assert!(md.lines().nth(4).unwrap().starts_with("| Clean.Hit |"));
    }
}
