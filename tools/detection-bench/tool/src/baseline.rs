//! `prx-bench-tool baseline`: derives `baseline.json` from `results.json`
//! (design 11.3, 10, 12.3).

use std::collections::{BTreeMap, BTreeSet};

use detection_bench_schema::baseline::{
    BaselineFile, BaselineVerdict, CountRow, Dim, FpEntry, FpTotals, SCHEMA as BASELINE_SCHEMA,
};
use detection_bench_schema::canonical::write_document;
use detection_bench_schema::enums::{CorpusKind, Level, ObjectStatus};
use detection_bench_schema::forms::{Date, Id, Label, Name};
use detection_bench_schema::results::{ObjectRecord, ResultsFile, SplitId, SplitMechanism};

use crate::waivers::{Waiver, waived_by};

/// Families with fewer objects are reported as `other` (design 8.1).
pub const MIN_FAMILY: u64 = 5;

pub const fn is_malicious_kind(kind: CorpusKind) -> bool {
    matches!(kind, CorpusKind::Malware | CorpusKind::ModelMalicious)
}

fn label(s: &str) -> Label {
    Label::from_source(s)
}

fn enum_label<T: serde::Serialize>(v: &T) -> Label {
    serde_json::to_value(v)
        .ok()
        .and_then(|j| j.as_str().map(label))
        .unwrap_or_else(|| label("invalid"))
}

#[derive(Default)]
struct Acc {
    eligible: u64,
    strict: u64,
    loose: u64,
    corrupt: u64,
    oversize: u64,
    crash: u64,
    timeout: u64,
    missing: u64,
    incomplete: u64,
    error: u64,
    clamav: Option<u64>,
}

impl Acc {
    fn add(&mut self, o: &ObjectRecord, split: &SplitId, all: bool) {
        match o.status {
            ObjectStatus::Corrupt => self.corrupt += 1,
            ObjectStatus::OversizeMember => self.oversize += 1,
            status => {
                self.eligible += 1;
                match status {
                    ObjectStatus::Crash => self.crash += 1,
                    ObjectStatus::Timeout => self.timeout += 1,
                    ObjectStatus::Missing => self.missing += 1,
                    ObjectStatus::Incomplete => self.incomplete += 1,
                    ObjectStatus::Error => self.error += 1,
                    _ => {}
                }
                if status == ObjectStatus::Ok
                    && let Some(v) = o.verdicts.splits.get(split)
                {
                    if v.level == Level::Malicious {
                        self.strict += 1;
                    }
                    if v.level >= Level::Suspicious {
                        self.loose += 1;
                    }
                }
                if all {
                    let c = self.clamav.get_or_insert(0);
                    if o.verdicts.clamav.as_ref().is_some_and(|c| c.level == Level::Malicious) {
                        *c += 1;
                    }
                }
            }
        }
    }

    const fn row(&self, split: SplitId, dim: Dim, bucket: Label) -> CountRow {
        CountRow {
            split,
            dim,
            bucket,
            eligible: self.eligible,
            detected_strict: self.strict,
            detected_loose: self.loose,
            corrupt: self.corrupt,
            oversize_member: self.oversize,
            crash: self.crash,
            timeout: self.timeout,
            missing: self.missing,
            incomplete: self.incomplete,
            error: self.error,
            clamav_detected: self.clamav,
        }
    }
}

/// Derives the baseline. `today` decides waiver expiry (the run's date).
pub fn derive(results: &ResultsFile, waivers: &[Waiver], today: &Date) -> Result<BaselineFile, String> {
    let malicious: Vec<&ObjectRecord> = results.objects.iter().filter(|o| is_malicious_kind(o.kind)).collect();
    // Family sizes over distinct objects.
    let mut family_size: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for o in &malicious {
        family_size.entry(o.family.as_str()).or_default().insert(o.id.as_str());
    }
    let family_bucket = |o: &ObjectRecord| -> Label {
        let n = family_size.get(o.family.as_str()).map_or(0, |s| s.len() as u64);
        if n < MIN_FAMILY {
            label("other")
        } else {
            o.family.clone()
        }
    };

    let mut acc: BTreeMap<(SplitId, Dim, Label), Acc> = BTreeMap::new();
    for split in &results.splits {
        let all = split.id.as_str() == "all";
        // The retro split counts only the objects first seen after its
        // cut-off, which are exactly those scanned in it (design 9.2).
        let only_scanned = split.mechanism == SplitMechanism::SignaturesCommit;
        for o in &malicious {
            if only_scanned && !o.verdicts.splits.contains_key(&split.id) {
                continue;
            }
            let mut buckets = vec![
                (Dim::Family, family_bucket(o)),
                (Dim::FileType, enum_label(&o.file_type)),
                (Dim::Platform, enum_label(&o.platform)),
                (Dim::Source, o.source.clone()),
            ];
            if let Some(v) = o.verdicts.splits.get(&split.id) {
                let layers: BTreeSet<&Label> = v.detections.iter().map(|d| &d.layer).collect();
                for l in layers {
                    buckets.push((Dim::Engine, l.clone()));
                }
            }
            for (dim, bucket) in buckets {
                acc.entry((split.id.clone(), dim, bucket))
                    .or_default()
                    .add(o, &split.id, all);
            }
        }
    }
    let counts = acc.into_iter().map(|((s, d, b), a)| a.row(s, d, b)).collect();

    let mut fp = Vec::new();
    let mut verdicts = Vec::new();
    for o in &results.objects {
        let mal = is_malicious_kind(o.kind);
        for (split, v) in &o.verdicts.splits {
            let names: Vec<Name> = v
                .detections
                .iter()
                .map(|d| d.name.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            if mal || v.level != Level::Clean {
                verdicts.push(BaselineVerdict {
                    id: o.id.clone(),
                    split: split.clone(),
                    level: v.level,
                    names: names.clone(),
                    family: mal.then(|| family_bucket(o)),
                });
            }
            if !mal && v.level != Level::Clean {
                let layers = v
                    .detections
                    .iter()
                    .map(|d| d.layer.clone())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                let sources = v
                    .detections
                    .iter()
                    .map(|d| d.source.clone())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                fp.push(FpEntry {
                    id: o.id.clone(),
                    lineage: o.lineage.clone(),
                    split: split.clone(),
                    level: v.level,
                    waived_by: waived_by(waivers, o.kind, &o.id, &o.lineage, &names, today),
                    names,
                    layers,
                    sources,
                    platform: o.platform,
                });
            }
        }
    }
    let fp_totals = fp_totals(&results.splits.iter().map(|s| s.id.clone()).collect::<Vec<_>>(), &fp);
    let mut b = BaselineFile {
        schema: BASELINE_SCHEMA.to_owned(),
        identity: results.identity.clone(),
        corpus: results.corpus.clone(),
        splits: {
            let mut s = results.splits.clone();
            s.sort_by(|a, b| a.id.cmp(&b.id));
            s
        },
        counts,
        fp,
        fp_totals,
        verdicts,
        perf: None,
        self_sha256: Id::new("0".repeat(64)).map_err(|e| e.to_string())?,
    };
    b.seal().map_err(|e| e.to_string())?;
    Ok(b)
}

/// FP totals per split, after waivers.
pub fn fp_totals(splits: &[SplitId], fp: &[FpEntry]) -> Vec<FpTotals> {
    splits
        .iter()
        .map(|s| {
            let live: Vec<&FpEntry> = fp.iter().filter(|f| &f.split == s && f.waived_by.is_none()).collect();
            let count = |lvl: Level| -> (u64, u64) {
                let hits: Vec<&&FpEntry> = live.iter().filter(|f| f.level == lvl).collect();
                let distinct: BTreeSet<&str> = hits.iter().map(|f| f.id.as_str()).collect();
                (hits.len() as u64, distinct.len() as u64)
            };
            let (m_files, m_distinct) = count(Level::Malicious);
            let (s_files, s_distinct) = count(Level::Suspicious);
            FpTotals {
                split: s.clone(),
                fp_m_files: m_files,
                fp_m_distinct: m_distinct,
                fp_s_files: s_files,
                fp_s_distinct: s_distinct,
            }
        })
        .collect()
}

/// Derives and writes the canonical baseline bytes.
pub fn derive_bytes(results: &ResultsFile, waivers: &[Waiver], today: &Date) -> Result<Vec<u8>, String> {
    let mut b = derive(results, waivers, today)?;
    write_document(&mut b).map_err(|e| e.to_string())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
pub(crate) mod tests {
    use super::*;
    use crate::fixtures::{results_fixture, waiver_for};
    use detection_bench_schema::canonical::parse_document;

    #[test]
    fn baseline_from_results_is_byte_stable() {
        let r = results_fixture();
        let today = Date::new("2026-12-09").unwrap();
        let a = derive_bytes(&r, &[], &today).unwrap();
        let mut shuffled = r;
        shuffled.objects.reverse();
        shuffled.splits.reverse();
        let b = derive_bytes(&shuffled, &[], &today).unwrap();
        assert_eq!(a, b);
        let parsed: BaselineFile = parse_document(&a).unwrap();
        assert_eq!(parsed.compute_self_sha256().unwrap(), parsed.self_sha256);
        assert!(a.ends_with(b"\n"));
    }

    #[test]
    fn g1_counts_distinct_sha256_after_waivers() {
        let r = results_fixture();
        let today = Date::new("2026-12-09").unwrap();
        let b = derive(&r, &[], &today).unwrap();
        let all = b.fp_totals.iter().find(|t| t.split.as_str() == "all").unwrap();
        // Two lineages of one clean object and one other object hit Malicious.
        assert_eq!((all.fp_m_files, all.fp_m_distinct), (3, 2));
        assert_eq!((all.fp_s_files, all.fp_s_distinct), (1, 1));
        let w = waiver_for(
            &r.objects
                .iter()
                .find(|o| o.lineage.as_str().ends_with("dup-a"))
                .unwrap()
                .id,
            "Clean.Hit",
        );
        let b = derive(&r, &w, &today).unwrap();
        let all = b.fp_totals.iter().find(|t| t.split.as_str() == "all").unwrap();
        assert_eq!((all.fp_m_files, all.fp_m_distinct), (1, 1));
        assert!(b.fp.iter().any(|f| f.waived_by.is_some()));
    }

    #[test]
    fn retro_split_counts_only_scanned_objects() {
        let mut r = results_fixture();
        r.splits.push(detection_bench_schema::results::SplitInfo {
            id: SplitId::new("retro").unwrap(),
            mechanism: SplitMechanism::SignaturesCommit,
            cutoff: Some(Date::new("2026-11-08").unwrap()),
        });
        let first = r.objects[0].verdicts.splits.values().next().unwrap().clone();
        r.objects[0]
            .verdicts
            .splits
            .insert(SplitId::new("retro").unwrap(), first);
        let b = derive(&r, &[], &Date::new("2026-12-09").unwrap()).unwrap();
        let fam = b
            .counts
            .iter()
            .find(|c| c.split.as_str() == "retro" && c.dim == Dim::Family && c.bucket.as_str() == "mirai")
            .unwrap();
        assert_eq!((fam.eligible, fam.detected_strict), (1, 1));
    }

    #[test]
    fn families_below_five_are_other() {
        let r = results_fixture();
        let b = derive(&r, &[], &Date::new("2026-12-09").unwrap()).unwrap();
        let fam: BTreeSet<&str> = b
            .counts
            .iter()
            .filter(|c| c.dim == Dim::Family)
            .map(|c| c.bucket.as_str())
            .collect();
        assert!(fam.contains("mirai"));
        assert!(fam.contains("other"));
        assert!(!fam.contains("rare"));
    }
}
