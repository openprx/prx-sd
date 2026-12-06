//! `prx-bench-tool compare`: gates G1 to G4 and the delta (design 11.4, 12.1).
//!
//! The comparator refuses to gate when the snapshots, the signature commit,
//! the alias table, the type table, the split mechanism or `arch` differ:
//! the delta is then "informational: not comparable" and every gate is
//! `not_applicable`.

use std::collections::{BTreeMap, BTreeSet};

use detection_bench_schema::baseline::{BaselineFile, CountRow, Dim, FpEntry};
use detection_bench_schema::delta::{
    CountChange, DeltaFile, DeltaSide, DetectionChange, Gate, GateResult, GateStatus, NotComparable,
    SCHEMA as DELTA_SCHEMA, Throughput,
};
use detection_bench_schema::enums::Level;

/// G2: families with at least this many eligible objects in both runs.
pub const G2_MIN_ELIGIBLE: u64 = 20;
/// G2b: small families from this size.
pub const G2B_MIN_ELIGIBLE: u64 = 5;
/// G2: allowed drop in percentage points.
pub const G2_MAX_DROP_POINTS: i128 = 2;
/// G3: candidate median ≥ 9/10 of the base median.
pub const G3_NUM: u64 = 9;
pub const G3_DEN: u64 = 10;

/// Reasons the two baselines are not comparable.
pub fn not_comparable(base: &BaselineFile, cand: &BaselineFile) -> Vec<NotComparable> {
    let mut out = Vec::new();
    let (b, c) = (&base.corpus, &cand.corpus);
    if b.mal_snapshot != c.mal_snapshot
        || b.clean_snapshot != c.clean_snapshot
        || b.mal_manifest_sha256 != c.mal_manifest_sha256
        || b.clean_manifest_sha256 != c.clean_manifest_sha256
    {
        out.push(NotComparable::Snapshot);
    }
    let (bi, ci) = (&base.identity, &cand.identity);
    if bi.signatures.prxsd_commit != ci.signatures.prxsd_commit
        || bi.signatures.retro_commit != ci.signatures.retro_commit
    {
        out.push(NotComparable::SignatureCommit);
    }
    if bi.aliases_sha256 != ci.aliases_sha256 {
        out.push(NotComparable::AliasTable);
    }
    if bi.types_sha256 != ci.types_sha256 {
        out.push(NotComparable::TypeTable);
    }
    let mech = |f: &BaselineFile| -> BTreeMap<String, String> {
        f.splits
            .iter()
            .map(|s| (s.id.as_str().to_owned(), format!("{:?}/{:?}", s.mechanism, s.cutoff)))
            .collect()
    };
    if mech(base) != mech(cand) {
        out.push(NotComparable::SplitMechanism);
    }
    if bi.arch != ci.arch {
        out.push(NotComparable::Arch);
    }
    if base.schema != cand.schema {
        out.push(NotComparable::SchemaVersion);
    }
    out
}

fn key(r: &CountRow) -> (String, Dim, String) {
    (r.split.as_str().to_owned(), r.dim, r.bucket.as_str().to_owned())
}

/// G1: no Malicious FP (distinct SHA-256, after waivers) in `all` and `builtin`.
pub fn g1(cand: &BaselineFile) -> GateResult {
    if cand.corpus.clean_snapshot.is_none() {
        return GateResult {
            gate: Gate::G1,
            status: GateStatus::NotApplicable,
            count: 0,
        };
    }
    let n: u64 = cand
        .fp_totals
        .iter()
        .filter(|t| matches!(t.split.as_str(), "all" | "builtin"))
        .map(|t| t.fp_m_distinct)
        .sum();
    GateResult {
        gate: Gate::G1,
        status: if n == 0 { GateStatus::Pass } else { GateStatus::Fail },
        count: n,
    }
}

/// G2: per-family strict rate in `all`, for families with `eligible ≥ 20` in
/// both runs: candidate ≥ base − 2.0 points. Returns the result and the
/// failing families.
pub fn g2(base: &BaselineFile, cand: &BaselineFile) -> (GateResult, Vec<String>) {
    let rows = |f: &BaselineFile| -> BTreeMap<String, (u64, u64)> {
        f.counts
            .iter()
            .filter(|r| r.dim == Dim::Family && r.split.as_str() == "all")
            .map(|r| (r.bucket.as_str().to_owned(), (r.detected_strict, r.eligible)))
            .collect()
    };
    let (b, c) = (rows(base), rows(cand));
    let mut checked = 0u64;
    let mut failing = Vec::new();
    for (fam, &(bd, be)) in &b {
        let Some(&(cd, ce)) = c.get(fam) else { continue };
        if be < G2_MIN_ELIGIBLE || ce < G2_MIN_ELIGIBLE {
            continue;
        }
        checked += 1;
        // cd/ce*100 >= bd/be*100 - 2  <=>  100*cd*be >= 100*bd*ce - 2*be*ce
        let (cd, ce, bd, be) = (i128::from(cd), i128::from(ce), i128::from(bd), i128::from(be));
        if 100 * cd * be < 100 * bd * ce - G2_MAX_DROP_POINTS * be * ce {
            failing.push(fam.clone());
        }
    }
    let status = if checked == 0 {
        GateStatus::NotApplicable
    } else if failing.is_empty() {
        GateStatus::Pass
    } else {
        GateStatus::Fail
    };
    (
        GateResult {
            gate: Gate::G2,
            status,
            count: failing.len() as u64,
        },
        failing,
    )
}

/// G2b: objects of families with 5 to 19 eligible objects that lost their
/// strict detection in `all`; listed for the Lead's acknowledgement.
pub fn g2b(base: &BaselineFile, cand: &BaselineFile) -> (GateResult, Vec<DetectionChange>) {
    let small: BTreeSet<String> = base
        .counts
        .iter()
        .filter(|r| r.dim == Dim::Family && r.split.as_str() == "all")
        .filter(|r| (G2B_MIN_ELIGIBLE..G2_MIN_ELIGIBLE).contains(&r.eligible))
        .map(|r| r.bucket.as_str().to_owned())
        .collect();
    let cand_level: BTreeMap<(&str, &str), Level> = cand
        .verdicts
        .iter()
        .map(|v| ((v.split.as_str(), v.id.as_str()), v.level))
        .collect();
    let mut lost = Vec::new();
    for v in base
        .verdicts
        .iter()
        .filter(|v| v.split.as_str() == "all" && v.level == Level::Malicious)
    {
        let fam = v.family.as_ref().map_or("", |f| f.as_str());
        if !small.contains(fam) {
            continue;
        }
        if cand_level.get(&(v.split.as_str(), v.id.as_str())) != Some(&Level::Malicious) {
            for n in &v.names {
                lost.push(DetectionChange {
                    split: v.split.clone(),
                    id: v.id.clone(),
                    name: n.clone(),
                });
            }
        }
    }
    let status = if lost.is_empty() {
        GateStatus::Pass
    } else {
        GateStatus::Acknowledge
    };
    (
        GateResult {
            gate: Gate::G2b,
            status,
            count: lost.len() as u64,
        },
        lost,
    )
}

/// The median of a list (lower median for an even count).
pub fn median(v: &[u64]) -> Option<u64> {
    let mut s = v.to_vec();
    s.sort_unstable();
    if s.is_empty() {
        return None;
    }
    s.get((s.len() - 1) / 2).copied()
}

/// G3: candidate median files/s ≥ 0.90 × base median, from the interleaved
/// runs.
pub fn g3(base: &BaselineFile, cand: &BaselineFile) -> (GateResult, Option<Throughput>) {
    let (Some(bp), Some(cp)) = (&base.perf, &cand.perf) else {
        return (
            GateResult {
                gate: Gate::G3,
                status: GateStatus::NotApplicable,
                count: 0,
            },
            None,
        );
    };
    let (Some(bm), Some(cm)) = (median(&bp.files_per_s_milli), median(&cp.files_per_s_milli)) else {
        return (
            GateResult {
                gate: Gate::G3,
                status: GateStatus::NotApplicable,
                count: 0,
            },
            None,
        );
    };
    let pass = u128::from(cm) * u128::from(G3_DEN) >= u128::from(bm) * u128::from(G3_NUM);
    let t = Throughput {
        base_files_per_s_milli: bp.files_per_s_milli.clone(),
        candidate_files_per_s_milli: cp.files_per_s_milli.clone(),
        base_median_milli: bm,
        candidate_median_milli: cm,
    };
    (
        GateResult {
            gate: Gate::G3,
            status: if pass { GateStatus::Pass } else { GateStatus::Fail },
            count: 1,
        },
        Some(t),
    )
}

/// The `sd` commit and the `crash`, `timeout` and `missing` totals of the
/// malicious corpus in split `all`.
pub fn side(f: &BaselineFile) -> DeltaSide {
    let (crash, timeout, missing) = f
        .counts
        .iter()
        .filter(|r| r.dim == Dim::FileType && r.split.as_str() == "all")
        .fold((0, 0, 0), |a, r| (a.0 + r.crash, a.1 + r.timeout, a.2 + r.missing));
    DeltaSide {
        sd_commit: f.identity.sd_commit.clone(),
        crash,
        timeout,
        missing,
    }
}

fn robustness(f: &BaselineFile) -> u64 {
    let s = side(f);
    s.crash + s.timeout + s.missing
}

/// G4: candidate `crash + timeout + missing` ≤ base.
pub fn g4(base: &BaselineFile, cand: &BaselineFile) -> GateResult {
    let (b, c) = (robustness(base), robustness(cand));
    GateResult {
        gate: Gate::G4,
        status: if c <= b { GateStatus::Pass } else { GateStatus::Fail },
        count: c,
    }
}

fn fp_key(f: &FpEntry) -> (String, String, String) {
    (
        f.split.as_str().to_owned(),
        f.id.as_str().to_owned(),
        f.lineage.as_str().to_owned(),
    )
}

/// Builds the delta of two baselines.
pub fn compare(base: &BaselineFile, cand: &BaselineFile) -> DeltaFile {
    let nc = not_comparable(base, cand);
    let mut gates = vec![g1(cand)];
    let (g2r, _) = g2(base, cand);
    let (small_losses, _) = g2b(base, cand);
    let (g3r, throughput) = g3(base, cand);
    gates.extend([g2r, small_losses, g3r, g4(base, cand)]);
    if !nc.is_empty() {
        for g in &mut gates {
            g.status = GateStatus::NotApplicable;
        }
    }
    let base_rows: BTreeMap<_, &CountRow> = base.counts.iter().map(|r| (key(r), r)).collect();
    let counts_changed = cand
        .counts
        .iter()
        .filter_map(|c| {
            let b = base_rows.get(&key(c))?;
            (*b != c).then(|| CountChange {
                base: (*b).clone(),
                candidate: c.clone(),
            })
        })
        .collect();
    let bfp: BTreeMap<_, &FpEntry> = base.fp.iter().map(|f| (fp_key(f), f)).collect();
    let cfp: BTreeMap<_, &FpEntry> = cand.fp.iter().map(|f| (fp_key(f), f)).collect();
    let fp_added = cfp
        .iter()
        .filter(|(k, _)| !bfp.contains_key(*k))
        .map(|(_, f)| (*f).clone())
        .collect();
    let fp_removed = bfp
        .iter()
        .filter(|(k, _)| !cfp.contains_key(*k))
        .map(|(_, f)| (*f).clone())
        .collect();
    let names = |f: &BaselineFile| -> BTreeSet<DetectionChange> {
        f.verdicts
            .iter()
            .flat_map(|v| {
                v.names.iter().map(|n| DetectionChange {
                    split: v.split.clone(),
                    id: v.id.clone(),
                    name: n.clone(),
                })
            })
            .collect()
    };
    let (bn, cn) = (names(base), names(cand));
    DeltaFile {
        schema: DELTA_SCHEMA.to_owned(),
        base_self_sha256: base.self_sha256.clone(),
        candidate_self_sha256: cand.self_sha256.clone(),
        not_comparable: nc,
        gates,
        counts_changed,
        fp_added,
        fp_removed,
        detections_gained: cn.difference(&bn).cloned().collect(),
        detections_lost: bn.difference(&cn).cloned().collect(),
        throughput,
        base: Some(side(base)),
        candidate: Some(side(cand)),
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::baseline::derive;
    use crate::fixtures::{id, object, results_fixture};
    use detection_bench_schema::baseline::BaselinePerf;
    use detection_bench_schema::enums::{Arch, CorpusKind, ObjectStatus};
    use detection_bench_schema::forms::{Date, Label};
    use detection_bench_schema::results::ResultsFile;

    fn base() -> BaselineFile {
        derive(&results_fixture(), &[], &Date::new("2026-12-09").unwrap()).unwrap()
    }

    fn gate(d: &DeltaFile, g: Gate) -> GateStatus {
        d.gates.iter().find(|r| r.gate == g).unwrap().status
    }

    #[test]
    fn compare_refuses_different_snapshots() {
        let b = base();
        let mut c = b.clone();
        c.corpus.mal_snapshot = Some(Label::new("corpus-20261209").unwrap());
        let d = compare(&b, &c);
        assert_eq!(d.not_comparable, vec![NotComparable::Snapshot]);
        assert!(d.gates.iter().all(|g| g.status == GateStatus::NotApplicable));
        let mut d = d;
        assert!(detection_bench_schema::canonical::write_document(&mut d).is_ok());
    }

    #[test]
    fn compare_refuses_different_arch() {
        // Only one arch exists in the schema; a different value cannot even
        // parse, so the check is exercised through the serialised form.
        let b = base();
        let mut v = serde_json::to_value(&b).unwrap();
        v["identity"]["arch"] = serde_json::json!("x86_64");
        assert!(serde_json::from_value::<BaselineFile>(v).is_err());
        assert_eq!(b.identity.arch, Arch::Aarch64);
        let mut c = b.clone();
        c.identity.types_sha256 = id(77);
        assert_eq!(not_comparable(&b, &c), vec![NotComparable::TypeTable]);
        let mut c = b.clone();
        c.splits[0].mechanism = detection_bench_schema::results::SplitMechanism::EmptyLmdb;
        assert_eq!(not_comparable(&b, &c), vec![NotComparable::SplitMechanism]);
    }

    fn with_family(mut r: ResultsFile, fam: &str, n: u32, detected: u32, start: u32) -> ResultsFile {
        for i in 0..n {
            let level = if i < detected { Level::Malicious } else { Level::Clean };
            let mut o = object(
                start + i,
                CorpusKind::Malware,
                fam,
                &format!("mb:{fam}{i}"),
                detection_bench_schema::results::Verdicts::default(),
            );
            o.verdicts = results_fixture().objects[0].verdicts.clone();
            let mut v = detection_bench_schema::results::Verdicts::default();
            v.splits.insert(
                detection_bench_schema::results::SplitId::new("all").unwrap(),
                detection_bench_schema::results::SplitVerdict {
                    level,
                    ml_engine_enabled: false,
                    detections: if i < detected {
                        o.verdicts
                            .splits
                            .values()
                            .next()
                            .map_or_else(Vec::new, |s| s.detections.clone())
                    } else {
                        vec![]
                    },
                    elapsed_us: 1,
                },
            );
            o.verdicts = v;
            r.objects.push(o);
        }
        r
    }

    #[test]
    fn g2_ignores_buckets_below_20_and_lists_small_losses() {
        let today = Date::new("2026-12-09").unwrap();
        // Big family: 40 objects, base 30 detected; small family: 10 objects.
        let r = with_family(
            with_family(results_fixture(), "big", 40, 30, 1000),
            "small",
            10,
            10,
            2000,
        );
        let b = derive(&r, &[], &today).unwrap();
        // Candidate: big loses 1 (72.5 % vs 75 % = 2.5 points: fail);
        let r2 = with_family(
            with_family(results_fixture(), "big", 40, 29, 1000),
            "small",
            10,
            7,
            2000,
        );
        let c = derive(&r2, &[], &today).unwrap();
        let (g, failing) = g2(&b, &c);
        assert_eq!(g.status, GateStatus::Fail);
        assert_eq!(failing, vec!["big".to_owned()]);
        // Small family losses never fail G2, but are listed under G2b.
        let (g2b_r, lost) = g2b(&b, &c);
        assert_eq!(g2b_r.status, GateStatus::Acknowledge);
        assert_eq!(lost.len(), 3);
        // A drop of exactly 2 points passes: 50 objects, 40 -> 39 detected.
        let r = with_family(results_fixture(), "fifty", 50, 40, 3000);
        let r2 = with_family(results_fixture(), "fifty", 50, 39, 3000);
        let (g, _) = g2(&derive(&r, &[], &today).unwrap(), &derive(&r2, &[], &today).unwrap());
        assert_eq!(g.status, GateStatus::Pass);
    }

    #[test]
    fn g3_uses_interleaved_medians() {
        let mut b = base();
        let mut c = b.clone();
        let perf = |v: Vec<u64>| BaselinePerf {
            files_per_s_milli: v,
            mib_per_s_milli: vec![],
            latency_p50_us: 0,
            latency_p95_us: 0,
            latency_p99_us: 0,
            latency_max_us: 0,
            rss_peak_bytes: 0,
        };
        b.perf = Some(perf(vec![1000, 5000, 1000]));
        // One fast outlier does not lift the candidate: median 850 < 900.
        c.perf = Some(perf(vec![850, 850, 9000]));
        let (g, t) = g3(&b, &c);
        assert_eq!(g.status, GateStatus::Fail);
        assert_eq!(t.unwrap().base_median_milli, 1000);
        c.perf = Some(perf(vec![900, 100, 950]));
        assert_eq!(g3(&b, &c).0.status, GateStatus::Pass);
        c.perf = None;
        assert_eq!(g3(&b, &c).0.status, GateStatus::NotApplicable);
    }

    #[test]
    fn g4_crash_increase_fails() {
        let today = Date::new("2026-12-09").unwrap();
        let b = base();
        let mut r = results_fixture();
        r.objects[0].status = ObjectStatus::Crash;
        let c = derive(&r, &[], &today).unwrap();
        let d = compare(&b, &c);
        assert_eq!(gate(&d, Gate::G4), GateStatus::Fail);
        assert_eq!(gate(&compare(&c, &b), Gate::G4), GateStatus::Pass);
        assert_eq!(
            gate(&d, Gate::G1),
            GateStatus::Fail,
            "the fixture carries Malicious clean hits"
        );
    }
}
