//! `baseline.json`, schema `prx-bench-baseline/1` (design 11.3): the stable comparison file derived from
//! `results.json`, carrying its own `self_sha256` (F10).

use serde::{Deserialize, Serialize};

use crate::SchemaError;
use crate::canonical::{Document, check_schema, self_sha256};
use crate::enums::{Level, Platform};
use crate::forms::{Id, Label, Lineage, Name};
use crate::results::{CorpusIdentity, Identity, SplitId, SplitInfo};

/// The schema string of `baseline.json`.
pub const SCHEMA: &str = "prx-bench-baseline/1";

/// The field excluded from the self hash.
pub const SELF_FIELD: &str = "self_sha256";

/// A bucket dimension (10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Dim {
    Family,
    FileType,
    Platform,
    Source,
    Engine,
}

/// Counts per `(split, dim, bucket)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CountRow {
    pub split: SplitId,
    pub dim: Dim,
    pub bucket: Label,
    pub eligible: u64,
    pub detected_strict: u64,
    pub detected_loose: u64,
    pub corrupt: u64,
    pub oversize_member: u64,
    pub crash: u64,
    pub timeout: u64,
    pub missing: u64,
    pub incomplete: u64,
    pub error: u64,
    /// The `ClamAV` strict count on the same bucket, in the `all` split only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clamav_detected: Option<u64>,
}

/// A clean object that was not clean in a split (10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FpEntry {
    pub id: Id,
    pub lineage: Lineage,
    pub split: SplitId,
    pub level: Level,
    pub names: Vec<Name>,
    pub layers: Vec<Label>,
    pub sources: Vec<Label>,
    pub platform: Platform,
    /// The waiver that covers it, by finding name, if any (12.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waived_by: Option<Name>,
}

/// FP totals per split, per file and per distinct SHA-256; gates use distinct (10, 12.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FpTotals {
    pub split: SplitId,
    pub fp_m_files: u64,
    pub fp_m_distinct: u64,
    pub fp_s_files: u64,
    pub fp_s_distinct: u64,
}

/// The verdict of one object in one split.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineVerdict {
    pub id: Id,
    pub split: SplitId,
    pub level: Level,
    pub names: Vec<Name>,
    /// The object's family bucket, for the small-family list of G2b (additive, H1 lane B).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<Label>,
}

/// Throughput summary; rates as integer thousandths (11.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselinePerf {
    /// Files per second in thousandths, one entry per measured run, in run order.
    pub files_per_s_milli: Vec<u64>,
    pub mib_per_s_milli: Vec<u64>,
    pub latency_p50_us: u64,
    pub latency_p95_us: u64,
    pub latency_p99_us: u64,
    pub latency_max_us: u64,
    pub rss_peak_bytes: u64,
}

/// The whole `baseline.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineFile {
    pub schema: String,
    pub identity: Identity,
    pub corpus: CorpusIdentity,
    /// The splits of the run and their mechanisms, so `compare` can refuse a
    /// split-mechanism change (11.4; additive, H1 lane B).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub splits: Vec<SplitInfo>,
    pub counts: Vec<CountRow>,
    pub fp: Vec<FpEntry>,
    pub fp_totals: Vec<FpTotals>,
    pub verdicts: Vec<BaselineVerdict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perf: Option<BaselinePerf>,
    pub self_sha256: Id,
}

impl BaselineFile {
    /// Computes the self hash of the document as it is now.
    pub fn compute_self_sha256(&self) -> Result<Id, SchemaError> {
        self_sha256(self, SELF_FIELD)
    }

    /// Canonicalises and sets `self_sha256`.
    pub fn seal(&mut self) -> Result<(), SchemaError> {
        self.canonicalize();
        self.self_sha256 = self.compute_self_sha256()?;
        Ok(())
    }
}

impl Document for BaselineFile {
    const SCHEMA: &'static str = SCHEMA;

    fn canonicalize(&mut self) {
        self.counts
            .sort_by(|a, b| (&a.split, a.dim, &a.bucket).cmp(&(&b.split, b.dim, &b.bucket)));
        for f in &mut self.fp {
            f.names.sort();
            f.layers.sort();
            f.sources.sort();
        }
        self.fp
            .sort_by(|a, b| (&a.split, &a.id, &a.lineage).cmp(&(&b.split, &b.id, &b.lineage)));
        self.fp_totals.sort_by(|a, b| a.split.cmp(&b.split));
        for v in &mut self.verdicts {
            v.names.sort();
        }
        self.verdicts.sort_by(|a, b| (&a.split, &a.id).cmp(&(&b.split, &b.id)));
    }

    /// Checks the schema and that `self_sha256` matches the content (F10).
    fn validate(&self) -> Result<(), SchemaError> {
        check_schema(&self.schema, SCHEMA)?;
        if self.compute_self_sha256()? != self.self_sha256 {
            return Err(SchemaError::Invalid("self_sha256 does not match the content"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical::{parse_document, write_document};
    use crate::results::tests::sample_identity;

    fn sample() -> BaselineFile {
        let all = SplitId::new("all").unwrap();
        BaselineFile {
            schema: SCHEMA.to_owned(),
            identity: sample_identity(),
            corpus: CorpusIdentity {
                mal_snapshot: Some(Label::new("corpus-20261208").unwrap()),
                mal_manifest_sha256: None,
                clean_snapshot: None,
                clean_manifest_sha256: None,
            },
            splits: vec![],
            counts: vec![CountRow {
                split: all.clone(),
                dim: Dim::Family,
                bucket: Label::new("mirai").unwrap(),
                eligible: 40,
                detected_strict: 30,
                detected_loose: 35,
                corrupt: 0,
                oversize_member: 0,
                crash: 0,
                timeout: 0,
                missing: 0,
                incomplete: 0,
                error: 0,
                clamav_detected: Some(38),
            }],
            fp: vec![],
            fp_totals: vec![FpTotals {
                split: all,
                fp_m_files: 0,
                fp_m_distinct: 0,
                fp_s_files: 0,
                fp_s_distinct: 0,
            }],
            verdicts: vec![],
            perf: None,
            self_sha256: Id::new("0".repeat(64)).unwrap(),
        }
    }

    #[test]
    fn baseline_self_sha256_checked() {
        let mut b = sample();
        // An unsealed document is refused, a sealed one round-trips byte for byte.
        assert!(write_document(&mut b.clone()).is_err());
        b.seal().unwrap();
        let bytes = write_document(&mut b).unwrap();
        let back: BaselineFile = parse_document(&bytes).unwrap();
        assert_eq!(back, b);
        // Any content change without a new seal is refused.
        let text = std::str::from_utf8(&bytes).unwrap();
        let tampered = text.replace("\"detected_strict\": 30", "\"detected_strict\": 31");
        assert_ne!(tampered, text);
        assert!(parse_document::<BaselineFile>(tampered.as_bytes()).is_err());
    }
}
