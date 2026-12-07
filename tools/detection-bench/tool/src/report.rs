//! `prx-bench-tool report`: `summary.md` (design 11.5) and `delta.md`
//! (11.4), rendered only from validated JSON. Rates exist only here (11.1).
//!
//! Every string written comes from a schema form (`id`, `name`, `label`,
//! `lineage`, enums), so the Markdown cannot carry anything the JSON did not.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use detection_bench_schema::baseline::{BaselineFile, Dim};
use detection_bench_schema::delta::{DeltaFile, DeltaSide};
use detection_bench_schema::enums::{Level, ObjectStatus};
use detection_bench_schema::results::ResultsFile;

use crate::baseline::is_malicious_kind;

/// Wilson 95 % interval for `k` successes in `n` trials (design 10), as
/// `(low, high)` fractions.
#[allow(clippy::cast_precision_loss)]
pub fn wilson(k: u64, n: u64) -> Option<(f64, f64)> {
    if n == 0 || k > n {
        return None;
    }
    let z = 1.96_f64;
    let nf = n as f64;
    let p = k as f64 / nf;
    let z2 = z * z;
    let denom = 1.0 + z2 / nf;
    let centre = (p + z2 / (2.0 * nf)) / denom;
    let half = z * (p * (1.0 - p) / nf + z2 / (4.0 * nf * nf)).sqrt() / denom;
    Some(((centre - half).max(0.0), (centre + half).min(1.0)))
}

#[allow(clippy::cast_precision_loss)]
fn rate(k: u64, n: u64) -> String {
    match wilson(k, n) {
        Some((lo, hi)) => format!(
            "{:.1} % [{:.1}, {:.1}]",
            k as f64 * 100.0 / n as f64,
            lo * 100.0,
            hi * 100.0
        ),
        None => "n/a".to_owned(),
    }
}

/// Points of `a/an − b/bn` in tenths, for the hash-carried rule.
fn diff_tenths(a: u64, an: u64, b: u64, bn: u64) -> Option<i128> {
    if an == 0 || bn == 0 {
        return None;
    }
    let (a, an, b, bn) = (i128::from(a), i128::from(an), i128::from(b), i128::from(bn));
    Some((a * 1000 * bn - b * 1000 * an) / (an * bn))
}

fn table_rows(out: &mut String, b: &BaselineFile, split: &str, dim: Dim, limit: usize) {
    let mut rows: Vec<_> = b
        .counts
        .iter()
        .filter(|r| r.split.as_str() == split && r.dim == dim)
        .collect();
    rows.sort_by(|x, y| y.eligible.cmp(&x.eligible).then(x.bucket.cmp(&y.bucket)));
    out.push_str("| bucket | eligible | strict | loose | ClamAV |\n|---|---:|---|---|---|\n");
    for r in rows.into_iter().take(limit) {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            r.bucket,
            r.eligible,
            rate(r.detected_strict, r.eligible),
            rate(r.detected_loose, r.eligible),
            r.clamav_detected
                .map_or_else(|| "n/a".to_owned(), |c| rate(c, r.eligible))
        );
    }
    out.push('\n');
}

/// Renders `summary.md` from a results file and its baseline.
pub fn summary(results: &ResultsFile, b: &BaselineFile) -> String {
    let mut out = String::new();
    let id = &results.identity;
    let _ = writeln!(out, "# Detection-quality run {}\n", results.run.id);
    out.push_str("## Identity\n\n");
    let _ = writeln!(out, "- sd commit: {} (sha256 {})", id.sd_commit, id.sd_sha256);
    let _ = writeln!(out, "- signatures: {}", id.signatures.prxsd_commit);
    let _ = writeln!(
        out,
        "- ClamAV: engine {} database {}",
        id.clamav.engine, id.clamav.db_version
    );
    let _ = writeln!(out, "- VM: {} cpus {} kernel {}", id.vm.name, id.vm.cpus, id.vm.kernel);
    if let Some(s) = &results.corpus.mal_snapshot {
        let _ = writeln!(out, "- malicious snapshot: {s}");
    }
    if let Some(s) = &results.corpus.clean_snapshot {
        let _ = writeln!(out, "- clean snapshot: {s}");
    }
    let _ = writeln!(out, "- baseline self_sha256: {}\n", b.self_sha256);

    out.push_str("## Totals\n\n| split | eligible | strict | loose |\n|---|---:|---|---|\n");
    for s in &results.splits {
        let objs: Vec<_> = results.objects.iter().filter(|o| is_malicious_kind(o.kind)).collect();
        let eligible: Vec<_> = objs
            .iter()
            .filter(|o| !matches!(o.status, ObjectStatus::Corrupt | ObjectStatus::OversizeMember))
            .collect();
        let level = |min: Level| {
            eligible
                .iter()
                .filter(|o| {
                    o.status == ObjectStatus::Ok && o.verdicts.splits.get(&s.id).is_some_and(|v| v.level >= min)
                })
                .count() as u64
        };
        let n = eligible.len() as u64;
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} |",
            s.id.as_str(),
            n,
            rate(level(Level::Malicious), n),
            rate(level(Level::Suspicious), n)
        );
    }
    out.push('\n');
    out.push_str("## File types (split all)\n\n");
    table_rows(&mut out, b, "all", Dim::FileType, usize::MAX);
    out.push_str("## Platforms (split all)\n\n");
    table_rows(&mut out, b, "all", Dim::Platform, usize::MAX);
    out.push_str("## Top 30 families (split all)\n\n");
    table_rows(&mut out, b, "all", Dim::Family, 30);

    out.push_str("## False positives\n\n| split | FP-M files | FP-M distinct | FP-S files | FP-S distinct |\n|---|---:|---:|---:|---:|\n");
    for t in &b.fp_totals {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            t.split.as_str(),
            t.fp_m_files,
            t.fp_m_distinct,
            t.fp_s_files,
            t.fp_s_distinct
        );
    }
    out.push('\n');
    for f in &b.fp {
        let names: Vec<&str> = f
            .names
            .iter()
            .map(detection_bench_schema::forms::Name::as_str)
            .collect();
        let _ = writeln!(
            out,
            "- {} {:?} {} {} [{}]{}",
            f.split.as_str(),
            f.level,
            f.id,
            f.lineage,
            names.join(", "),
            f.waived_by
                .as_ref()
                .map_or_else(String::new, |w| format!(" waived by {w}"))
        );
    }
    out.push_str("\n## Robustness\n\n");
    let c = &results.counters;
    let _ = writeln!(
        out,
        "corrupt {} oversize_member {} crash {} timeout {} missing {} unexpected_path {} clamav_unparsed {} skipped_links {} skipped_specials {} unencrypted_member {}\n",
        c.corrupt,
        c.oversize_member,
        c.crash,
        c.timeout,
        c.missing,
        c.unexpected_path,
        c.clamav_unparsed,
        c.skipped_links,
        c.skipped_specials,
        c.unencrypted_member
    );
    out.push_str("## Throughput\n\n");
    match &results.perf {
        Some(p) => {
            for r in &p.runs {
                let _ = writeln!(
                    out,
                    "- {:?}: files {} bytes {} wall_us {} rss_peak_bytes {}",
                    r.binary, r.files, r.bytes, r.wall_us, r.rss_peak_bytes
                );
            }
        }
        None => out.push_str("not measured in this run\n"),
    }
    out.push_str("\n## ClamAV\n\nThe ClamAV column of the tables above is the reference (split all).\n\n");
    out.push_str("## Hash-carried buckets\n\n");
    let mut flagged = Vec::new();
    let rows = |s: &str| -> BTreeMap<(Dim, String), (u64, u64)> {
        b.counts
            .iter()
            .filter(|r| r.split.as_str() == s)
            .map(|r| ((r.dim, r.bucket.as_str().to_owned()), (r.detected_strict, r.eligible)))
            .collect()
    };
    let (all, nohash) = (rows("all"), rows("nohash"));
    for (k, (a, an)) in &all {
        if let Some((n, nn)) = nohash.get(k)
            && diff_tenths(*a, *an, *n, *nn).is_some_and(|d| d > 200)
        {
            flagged.push(format!("- {:?} {}", k.0, k.1));
        }
    }
    if flagged.is_empty() {
        out.push_str("none\n");
    } else {
        out.push_str(&flagged.join("\n"));
        out.push('\n');
    }
    out
}

/// Renders `delta.md` with its ten fixed sections.
pub fn delta_md(d: &DeltaFile) -> String {
    let mut out = String::from("# Detection-quality delta\n\n");
    out.push_str("## 1. Identity\n\n");
    let commit = |s: Option<&DeltaSide>| s.map_or_else(|| "unknown".to_owned(), |s| s.sd_commit.to_string());
    let _ = writeln!(
        out,
        "- base: sd {} baseline {}",
        commit(d.base.as_ref()),
        d.base_self_sha256
    );
    let _ = writeln!(
        out,
        "- candidate: sd {} baseline {}",
        commit(d.candidate.as_ref()),
        d.candidate_self_sha256
    );
    if !d.not_comparable.is_empty() {
        let _ = writeln!(out, "- informational: not comparable ({:?})", d.not_comparable);
    }
    out.push_str("\n## 2. Gates\n\n| gate | status | count |\n|---|---|---:|\n");
    for g in &d.gates {
        let _ = writeln!(out, "| {:?} | {:?} | {} |", g.gate, g.status, g.count);
    }
    out.push_str("\n## 3. Totals per split\n\n| split | dim | bucket | base strict | candidate strict |\n|---|---|---|---|---|\n");
    let section = |out: &mut String, dim: Dim| {
        for c in d.counts_changed.iter().filter(|c| c.base.dim == dim) {
            let _ = writeln!(
                out,
                "| {} | {:?} | {} | {} | {} |",
                c.base.split.as_str(),
                dim,
                c.base.bucket,
                rate(c.base.detected_strict, c.base.eligible),
                rate(c.candidate.detected_strict, c.candidate.eligible)
            );
        }
    };
    section(&mut out, Dim::Source);
    out.push_str(
        "\n## 4. File types\n\n| split | dim | bucket | base strict | candidate strict |\n|---|---|---|---|---|\n",
    );
    section(&mut out, Dim::FileType);
    out.push_str("\n## 5. Changed families\n\n| split | dim | bucket | base strict | candidate strict |\n|---|---|---|---|---|\n");
    section(&mut out, Dim::Family);
    out.push_str("\n## 6. FPs added and removed\n\n");
    for (tag, list) in [("added", &d.fp_added), ("removed", &d.fp_removed)] {
        for f in list {
            let _ = writeln!(out, "- {tag} {} {:?} {} {}", f.split.as_str(), f.level, f.id, f.lineage);
        }
    }
    out.push_str("\n## 7. Detections lost, then gained\n\n");
    for (tag, list) in [("lost", &d.detections_lost), ("gained", &d.detections_gained)] {
        for c in list {
            let _ = writeln!(out, "- {tag} {} {} {}", c.split.as_str(), c.id, c.name);
        }
    }
    out.push_str("\n## 8. Robustness (split all)\n\n");
    for (tag, s) in [("base", &d.base), ("candidate", &d.candidate)] {
        match s {
            Some(s) => {
                let _ = writeln!(
                    out,
                    "- {tag}: crash {} timeout {} missing {}",
                    s.crash, s.timeout, s.missing
                );
            }
            None => {
                let _ = writeln!(out, "- {tag}: not recorded");
            }
        }
    }
    out.push_str("\n## 9. Throughput and RSS\n\n");
    match &d.throughput {
        Some(t) => {
            let _ = writeln!(
                out,
                "- base median {} milli-files/s, candidate median {}",
                t.base_median_milli, t.candidate_median_milli
            );
        }
        None => out.push_str("not measured\n"),
    }
    out.push_str("\n## 10. ClamAV\n\n");
    for c in d
        .counts_changed
        .iter()
        .filter(|c| c.base.split.as_str() == "all" && c.base.dim == Dim::FileType)
    {
        let _ = writeln!(
            out,
            "- {}: ClamAV {} / {}",
            c.base.bucket,
            c.base.clamav_detected.unwrap_or(0),
            c.candidate.clamav_detected.unwrap_or(0)
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::baseline::derive;
    use crate::fixtures::results_fixture;
    use detection_bench_schema::forms::Date;

    fn close(a: f64, b: f64) -> bool {
        (a - b).abs() < 5e-5
    }

    #[test]
    fn wilson_interval_known_values() {
        let (lo, hi) = wilson(0, 10).unwrap();
        assert!(close(lo, 0.0) && close(hi, 0.2775), "{lo} {hi}");
        let (lo, hi) = wilson(10, 10).unwrap();
        assert!(close(lo, 0.7225) && close(hi, 1.0), "{lo} {hi}");
        let (lo, hi) = wilson(5, 10).unwrap();
        assert!(close(lo, 0.2366) && close(hi, 0.7634), "{lo} {hi}");
        let (lo, hi) = wilson(81, 263).unwrap();
        assert!(close(lo, 0.2553) && close(hi, 0.3662), "{lo} {hi}");
        assert!(wilson(1, 0).is_none());
        assert!(wilson(2, 1).is_none());
    }

    #[test]
    #[allow(clippy::many_single_char_names)]
    fn summary_and_delta_render_fixed_sections() {
        let r = results_fixture();
        let b = derive(&r, &[], &Date::new("2026-12-09").unwrap()).unwrap();
        let s = summary(&r, &b);
        for h in [
            "## Identity",
            "## Totals",
            "## File types",
            "## Platforms",
            "## Top 30 families",
            "## False positives",
            "## Robustness",
            "## Throughput",
            "## ClamAV",
            "## Hash-carried",
        ] {
            assert!(s.contains(h), "{h}");
        }
        let d = crate::compare::compare(&b, &b);
        let m = delta_md(&d);
        for n in 1..=10 {
            assert!(m.contains(&format!("## {n}. ")), "section {n}");
        }
    }
}
