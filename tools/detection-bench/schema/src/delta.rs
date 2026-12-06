//! `delta.json`, schema `prx-bench-delta/1` (design 11.4), written by `prx-bench-tool compare`.

use serde::{Deserialize, Serialize};

use crate::SchemaError;
use crate::baseline::{CountRow, FpEntry};
use crate::canonical::{Document, check_schema};
use crate::forms::{Commit, Id, Name};
use crate::results::SplitId;

/// The schema string of `delta.json`.
pub const SCHEMA: &str = "prx-bench-delta/1";

/// The gates of 12.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Gate {
    G1,
    G2,
    G2b,
    G3,
    G4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateStatus {
    Pass,
    Fail,
    /// G2b: lost detections listed for the Lead's acknowledgement.
    Acknowledge,
    NotApplicable,
}

/// Why two baselines are not comparable (11.4); any reason makes the report informational.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotComparable {
    Snapshot,
    SignatureCommit,
    AliasTable,
    TypeTable,
    SplitMechanism,
    Arch,
    SchemaVersion,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateResult {
    pub gate: Gate,
    pub status: GateStatus,
    /// The number of buckets, objects or runs behind the status.
    pub count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CountChange {
    pub base: CountRow,
    pub candidate: CountRow,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetectionChange {
    pub split: SplitId,
    pub id: Id,
    pub name: Name,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Throughput {
    pub base_files_per_s_milli: Vec<u64>,
    pub candidate_files_per_s_milli: Vec<u64>,
    pub base_median_milli: u64,
    pub candidate_median_milli: u64,
}

/// The whole `delta.json`.
/// One side of a delta: the `sd` commit and the robustness totals, so that
/// `delta.md` renders from the delta alone (additive, P010 H1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaSide {
    pub sd_commit: Commit,
    pub crash: u64,
    pub timeout: u64,
    pub missing: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaFile {
    pub schema: String,
    pub base_self_sha256: Id,
    pub candidate_self_sha256: Id,
    pub not_comparable: Vec<NotComparable>,
    pub gates: Vec<GateResult>,
    pub counts_changed: Vec<CountChange>,
    pub fp_added: Vec<FpEntry>,
    pub fp_removed: Vec<FpEntry>,
    pub detections_gained: Vec<DetectionChange>,
    pub detections_lost: Vec<DetectionChange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub throughput: Option<Throughput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<DeltaSide>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate: Option<DeltaSide>,
}

impl Document for DeltaFile {
    const SCHEMA: &'static str = SCHEMA;

    fn canonicalize(&mut self) {
        self.not_comparable.sort();
        self.not_comparable.dedup();
        self.gates.sort_by_key(|g| g.gate);
        self.counts_changed.sort_by(|a, b| {
            (&a.base.split, a.base.dim, &a.base.bucket).cmp(&(&b.base.split, b.base.dim, &b.base.bucket))
        });
        for v in [&mut self.fp_added, &mut self.fp_removed] {
            v.sort_by(|a, b| (&a.split, &a.id, &a.lineage).cmp(&(&b.split, &b.id, &b.lineage)));
        }
        self.detections_gained.sort();
        self.detections_lost.sort();
    }

    /// When the baselines are not comparable, no gate may claim a pass or a fail (11.4).
    fn validate(&self) -> Result<(), SchemaError> {
        check_schema(&self.schema, SCHEMA)?;
        if !self.not_comparable.is_empty()
            && self
                .gates
                .iter()
                .any(|g| matches!(g.status, GateStatus::Pass | GateStatus::Fail))
        {
            return Err(SchemaError::Invalid("gate result on a non-comparable delta"));
        }
        Ok(())
    }
}
