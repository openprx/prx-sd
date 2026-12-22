//! PRX review bridge and TV lifecycle lineage contracts (M3: B08).
//!
//! Connects download, import, transform, cache, and pre-load checks to a
//! sanitized review interface. PRX receives only sanitized review events and
//! explicit manual decisions (never raw weights or unsanitized host paths).
//! Observe-only mode never auto-authorizes or auto-blocks model loads, and any
//! content change, policy revision change, expiration, or revocation forces
//! re-evaluation.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::report::ModelReport;

/// Stages of the TV model lifecycle tracked for end-to-end provenance (T-56).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TvLifecycleStage {
    Download,
    Import,
    Split,
    Quantize,
    Repackage,
    Reimport,
    Cache,
    PreLoadCheck,
}

/// One provenance hop in a TV model transformation chain (T-56).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TvLineageHop {
    pub stage: TvLifecycleStage,
    pub parent_sha256: Option<String>,
    pub output_sha256: String,
    pub format_fingerprint: String,
    pub transform_name: String,
    pub recorded_at_unix: u64,
}

/// Ordered parent-child lineage ledger for a TV-managed model artifact.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TvArtifactLineage {
    pub correlation_id: String,
    pub hops: Vec<TvLineageHop>,
}

impl TvArtifactLineage {
    /// Start a new lineage chain bound to `correlation_id`.
    #[must_use]
    pub fn new(correlation_id: impl Into<String>) -> Self {
        Self {
            correlation_id: correlation_id.into(),
            hops: Vec::new(),
        }
    }

    /// Record a new lifecycle hop. Every hop after the first must link to the
    /// immediately preceding hop's `output_sha256` unless it is a root import.
    pub fn record_hop(&mut self, hop: TvLineageHop) -> Result<(), String> {
        if let Some(last) = self.hops.last()
            && hop.parent_sha256.as_deref() != Some(last.output_sha256.as_str())
        {
            return Err(format!(
                "lineage discontinuity: expected parent {} got {:?}",
                last.output_sha256, hop.parent_sha256
            ));
        }
        self.hops.push(hop);
        Ok(())
    }

    /// Verify that the final read-only digest presented at load time matches
    /// the last checked hop digest.
    #[must_use]
    pub fn matches_final_readonly_digest(&self, load_sha256: &str) -> bool {
        self.hops.last().is_some_and(|last| last.output_sha256 == load_sha256)
    }
}

/// Sanitized event delivered from Sylvode SD to PRX for review (B08).
///
/// Contains only digests, rule IDs, coverage state, and mode flags; host paths
/// and raw model bytes are omitted by construction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrxReviewEvent {
    pub event_id: String,
    pub correlation_id: String,
    pub model_sha256: String,
    pub format_fingerprint: String,
    pub finding_rule_ids: Vec<String>,
    pub coverage_complete: bool,
    pub observe_only: bool,
    pub policy_version: u64,
}

/// Explicit manual reviewer decision returned by PRX.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrxManualDecision {
    Approve { expires_at_unix: u64 },
    Deny { reason: String },
    RequireRescan,
}

/// Stored manual decision bound to exact content digest and policy version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrxDecisionRecord {
    pub decision_id: String,
    pub event_id: String,
    pub model_sha256: String,
    pub policy_version: u64,
    pub reviewer: String,
    pub decided_at_unix: u64,
    pub decision: PrxManualDecision,
    pub revoked: bool,
}

/// Result of pre-load admission evaluation (T-57, T-58).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrxAdmissionOutcome {
    /// Observe-only mode records events without issuing automatic load grants.
    ObserveOnlyReviewRequired,
    /// Valid, unexpired, unrevoked manual approval matching exact digest & policy.
    ManuallyApproved { decision_id: String },
    /// Explicitly denied by manual review.
    Denied { reason: String },
    /// Re-scan / re-evaluation required (digest changed, policy changed, expired, or revoked).
    ReevaluationRequired { reason: String },
}

/// In-memory protocol bridge enforcing PRX/TV pre-load admission invariants.
#[derive(Debug, Clone, Default)]
pub struct PrxReviewBridge {
    events: BTreeMap<String, PrxReviewEvent>,
    decisions: BTreeMap<String, PrxDecisionRecord>,
}

impl PrxReviewBridge {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Submit a sanitized review event.
    pub fn submit_event(&mut self, event: PrxReviewEvent) {
        self.events.insert(event.event_id.clone(), event);
    }

    /// Record a manual reviewer decision for a previously submitted event.
    pub fn record_decision(&mut self, record: PrxDecisionRecord) -> Result<(), String> {
        let Some(ev) = self.events.get(&record.event_id) else {
            return Err(format!("unknown review event: {}", record.event_id));
        };
        if ev.model_sha256 != record.model_sha256 {
            return Err("decision digest does not match reviewed event".to_string());
        }
        self.decisions.insert(record.decision_id.clone(), record);
        Ok(())
    }

    /// Revoke an existing decision immediately.
    pub fn revoke_decision(&mut self, decision_id: &str) -> bool {
        if let Some(rec) = self.decisions.get_mut(decision_id) {
            rec.revoked = true;
            true
        } else {
            false
        }
    }

    /// Evaluate whether `model_sha256` under `active_policy_version` at
    /// `now_unix` is admitted by a prior decision (T-57, T-58).
    #[must_use]
    pub fn evaluate_admission(
        &self,
        event_id: &str,
        model_sha256: &str,
        active_policy_version: u64,
        now_unix: u64,
    ) -> PrxAdmissionOutcome {
        let Some(ev) = self.events.get(event_id) else {
            return PrxAdmissionOutcome::ReevaluationRequired {
                reason: "no review event recorded".to_string(),
            };
        };
        if ev.model_sha256 != model_sha256 {
            return PrxAdmissionOutcome::ReevaluationRequired {
                reason: "model digest changed since review (same-name replacement)".to_string(),
            };
        }
        if ev.observe_only {
            return PrxAdmissionOutcome::ObserveOnlyReviewRequired;
        }
        let matching = self
            .decisions
            .values()
            .filter(|d| d.event_id == event_id)
            .max_by_key(|d| d.decided_at_unix);

        let Some(rec) = matching else {
            return PrxAdmissionOutcome::ReevaluationRequired {
                reason: "pending manual decision".to_string(),
            };
        };
        if rec.revoked {
            return PrxAdmissionOutcome::ReevaluationRequired {
                reason: "prior approval revoked".to_string(),
            };
        }
        if rec.policy_version != active_policy_version {
            return PrxAdmissionOutcome::ReevaluationRequired {
                reason: format!(
                    "policy version changed (approved under v{}, active v{active_policy_version})",
                    rec.policy_version
                ),
            };
        }
        match &rec.decision {
            PrxManualDecision::Approve { expires_at_unix } => {
                if now_unix >= *expires_at_unix {
                    PrxAdmissionOutcome::ReevaluationRequired {
                        reason: "manual approval expired".to_string(),
                    }
                } else {
                    PrxAdmissionOutcome::ManuallyApproved {
                        decision_id: rec.decision_id.clone(),
                    }
                }
            }
            PrxManualDecision::Deny { reason } => PrxAdmissionOutcome::Denied { reason: reason.clone() },
            PrxManualDecision::RequireRescan => PrxAdmissionOutcome::ReevaluationRequired {
                reason: "reviewer requested rescan".to_string(),
            },
        }
    }
}

/// One shard entry in Tensvode's live `GET /v1/tensvode/receipt` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TvShardReceiptWire {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}

/// Wire-compatible model identity receipt returned by Tensvode `tv serve`
/// (`GET /v1/tensvode/receipt`, J1 contract).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TvIdentityReceiptWire {
    pub model_id: String,
    pub model_source: String,
    #[serde(default)]
    pub is_demo: bool,
    #[serde(default)]
    pub is_demo_model: bool,
    pub backend: String,
    pub quantization: String,
    pub base_sha256: String,
    #[serde(default)]
    pub adapter_sha256: String,
    #[serde(default)]
    pub tokenizer_sha256: String,
    #[serde(default)]
    pub template_sha256: String,
    #[serde(default)]
    pub run_id: String,
    #[serde(default)]
    pub shards: Vec<TvShardReceiptWire>,
}

/// Proof that a static `sd.model-report/1` scan matches a live Tensvode
/// runtime identity receipt down to every shard and composite `base_sha256`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossRepoDigestProof {
    pub model_id: String,
    pub run_id: String,
    pub tv_base_sha256: String,
    pub recomputed_base_sha256: String,
    pub verified_shards: usize,
}

/// Fail-closed mismatch between an `sd` static model report and a `tv` receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrossRepoMismatch {
    DemoModelRejected,
    IncompleteScan(String),
    EmptyShards,
    ShardMissing(String),
    ShardSizeMismatch {
        name: String,
        sd_bytes: u64,
        tv_bytes: u64,
    },
    ShardDigestMismatch {
        name: String,
        sd_sha256: String,
        tv_sha256: String,
    },
    BaseDigestMismatch {
        recomputed: String,
        tv_reported: String,
    },
    InvalidHexDigest(String),
}

impl std::fmt::Display for CrossRepoMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DemoModelRejected => write!(f, "tensvode demo/tier0 fallback model rejected"),
            Self::IncompleteScan(reason) => write!(f, "sd model scan incomplete: {reason}"),
            Self::EmptyShards => write!(f, "tensvode identity receipt contains zero shards"),
            Self::ShardMissing(name) => write!(f, "shard missing from sd verified report: {name}"),
            Self::ShardSizeMismatch {
                name,
                sd_bytes,
                tv_bytes,
            } => write!(f, "shard {name} byte size mismatch (sd={sd_bytes}, tv={tv_bytes})"),
            Self::ShardDigestMismatch {
                name,
                sd_sha256,
                tv_sha256,
            } => write!(f, "shard {name} sha256 mismatch (sd={sd_sha256}, tv={tv_sha256})"),
            Self::BaseDigestMismatch {
                recomputed,
                tv_reported,
            } => write!(
                f,
                "composite base_sha256 mismatch (recomputed={recomputed}, tv={tv_reported})"
            ),
            Self::InvalidHexDigest(name) => write!(f, "invalid 64-hex sha256 digest for {name}"),
        }
    }
}

impl std::error::Error for CrossRepoMismatch {}

fn decode_hex_32(hex_str: &str) -> Option<[u8; 32]> {
    if hex_str.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let start = idx * 2;
        let pair = hex_str.get(start..start + 2)?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Cross-verify an `sd.model-report/1` report (with `--verify-content`) against
/// a live Tensvode `ModelIdentityReceipt` JSON (T-57 / T-58).
///
/// Recomputes Tensvode's exact composite `base_sha256` from `sd`'s independently
/// hashed files (`model_source\0` + optional `config.json` + lexicographically
/// ordered shards) and fails closed on demo fallback, incomplete coverage,
/// missing shard, byte-length drift, or single-byte digest mismatch.
pub fn verify_sd_report_against_tv_receipt(
    report: &ModelReport,
    tv_receipt: &TvIdentityReceiptWire,
) -> Result<CrossRepoDigestProof, CrossRepoMismatch> {
    if tv_receipt.is_demo || tv_receipt.is_demo_model {
        return Err(CrossRepoMismatch::DemoModelRejected);
    }
    if report.coverage != "complete"
        || !report.content_verified
        || !report.unchanged_verified
        || !report.missing.is_empty()
        || !report.changed.is_empty()
        || !report.partial.is_empty()
    {
        return Err(CrossRepoMismatch::IncompleteScan(format!(
            "coverage={} content_verified={} unchanged={}",
            report.coverage, report.content_verified, report.unchanged_verified
        )));
    }
    if tv_receipt.shards.is_empty() {
        return Err(CrossRepoMismatch::EmptyShards);
    }

    let mut base_hasher = Sha256::new();
    base_hasher.update(tv_receipt.model_source.as_bytes());
    base_hasher.update([0u8]);

    if let (Some(cfg_hex), Some(cfg_bytes)) = (
        report.shard_sha256.get("config.json"),
        report.shard_bytes.get("config.json"),
    ) {
        let cfg_raw =
            decode_hex_32(cfg_hex).ok_or_else(|| CrossRepoMismatch::InvalidHexDigest("config.json".into()))?;
        base_hasher.update(b"config.json\0");
        base_hasher.update(cfg_bytes.to_le_bytes());
        base_hasher.update(cfg_raw);
    }

    for shard in &tv_receipt.shards {
        let Some(sd_hex) = report.shard_sha256.get(&shard.name) else {
            return Err(CrossRepoMismatch::ShardMissing(shard.name.clone()));
        };
        let Some(&sd_bytes) = report.shard_bytes.get(&shard.name) else {
            return Err(CrossRepoMismatch::ShardMissing(shard.name.clone()));
        };
        if sd_bytes != shard.bytes {
            return Err(CrossRepoMismatch::ShardSizeMismatch {
                name: shard.name.clone(),
                sd_bytes,
                tv_bytes: shard.bytes,
            });
        }
        if !sd_hex.eq_ignore_ascii_case(&shard.sha256) {
            return Err(CrossRepoMismatch::ShardDigestMismatch {
                name: shard.name.clone(),
                sd_sha256: sd_hex.clone(),
                tv_sha256: shard.sha256.clone(),
            });
        }
        let raw_dig = decode_hex_32(sd_hex).ok_or_else(|| CrossRepoMismatch::InvalidHexDigest(shard.name.clone()))?;
        base_hasher.update(shard.name.as_bytes());
        base_hasher.update([0u8]);
        base_hasher.update(sd_bytes.to_le_bytes());
        base_hasher.update(raw_dig);
    }

    let recomputed = encode_hex(&base_hasher.finalize());
    if !recomputed.eq_ignore_ascii_case(&tv_receipt.base_sha256) {
        return Err(CrossRepoMismatch::BaseDigestMismatch {
            recomputed,
            tv_reported: tv_receipt.base_sha256.clone(),
        });
    }

    Ok(CrossRepoDigestProof {
        model_id: tv_receipt.model_id.clone(),
        run_id: tv_receipt.run_id.clone(),
        tv_base_sha256: tv_receipt.base_sha256.clone(),
        recomputed_base_sha256: recomputed,
        verified_shards: tv_receipt.shards.len(),
    })
}

/// Sanitized PRX audit incident creation payload matching PRX's
/// `prx audit incident-create --input <FILE>` (`CreateIncidentInput`) schema.
///
/// Carries only digests, rule IDs, correlation ID, and policy version; host
/// paths and raw weights are excluded by construction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrxSanitizedIncidentWire {
    pub incident_id: String,
    pub system_reference: String,
    pub awareness_at: String,
    pub causal_link: String,
    pub severity: String,
    pub jurisdiction: String,
    pub responsible_owner: String,
    pub initial_report: String,
}

impl PrxSanitizedIncidentWire {
    /// Construct a sanitized PRX incident payload directly from a
    /// [`PrxReviewEvent`], omitting any host paths or raw payload bytes.
    #[must_use]
    pub fn from_review_event(event: &PrxReviewEvent, awareness_at_rfc3339: &str, owner: &str) -> Self {
        let rules = if event.finding_rule_ids.is_empty() {
            "none".to_string()
        } else {
            event.finding_rule_ids.join(",")
        };
        Self {
            incident_id: format!("sd-model-{}", event.event_id),
            system_reference: format!(
                "prx-sd:model-sha256={}:policy=v{}",
                event.model_sha256, event.policy_version
            ),
            awareness_at: awareness_at_rfc3339.to_string(),
            causal_link: "suspected".to_string(),
            severity: "general".to_string(),
            jurisdiction: "local-verification".to_string(),
            responsible_owner: owner.to_string(),
            initial_report: format!(
                "correlation_id={} model_sha256={} format_fingerprint={} coverage_complete={} observe_only={} rules={}",
                event.correlation_id,
                event.model_sha256,
                event.format_fingerprint,
                event.coverage_complete,
                event.observe_only,
                rules
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t56_tv_lineage_chain_tracks_transforms_and_rejects_mismatched_preload_digest() {
        let mut chain = TvArtifactLineage::new("corr-001");
        chain
            .record_hop(TvLineageHop {
                stage: TvLifecycleStage::Import,
                parent_sha256: None,
                output_sha256: "sha-import".to_string(),
                format_fingerprint: "fp-1".to_string(),
                transform_name: "import".to_string(),
                recorded_at_unix: 10,
            })
            .expect("import");
        chain
            .record_hop(TvLineageHop {
                stage: TvLifecycleStage::Quantize,
                parent_sha256: Some("sha-import".to_string()),
                output_sha256: "sha-q4".to_string(),
                format_fingerprint: "fp-2".to_string(),
                transform_name: "quantize-q4".to_string(),
                recorded_at_unix: 20,
            })
            .expect("quantize");
        chain
            .record_hop(TvLineageHop {
                stage: TvLifecycleStage::Repackage,
                parent_sha256: Some("sha-q4".to_string()),
                output_sha256: "sha-repack".to_string(),
                format_fingerprint: "fp-2".to_string(),
                transform_name: "repack-gguf".to_string(),
                recorded_at_unix: 30,
            })
            .expect("repackage");

        assert!(chain.matches_final_readonly_digest("sha-repack"));
        assert!(!chain.matches_final_readonly_digest("sha-tampered"));
    }

    #[test]
    fn t57_t58_observe_only_replacement_policy_change_expiry_and_revoke_force_recheck() {
        let mut bridge = PrxReviewBridge::new();

        // Observe-only never auto-authorizes.
        bridge.submit_event(PrxReviewEvent {
            event_id: "ev-obs".to_string(),
            correlation_id: "corr-obs".to_string(),
            model_sha256: "digest-obs".to_string(),
            format_fingerprint: "fp-obs".to_string(),
            finding_rule_ids: vec!["PM-PKL-002".to_string()],
            coverage_complete: true,
            observe_only: true,
            policy_version: 1,
        });
        assert_eq!(
            bridge.evaluate_admission("ev-obs", "digest-obs", 1, 100),
            PrxAdmissionOutcome::ObserveOnlyReviewRequired
        );

        // Enforced review event with manual approval.
        bridge.submit_event(PrxReviewEvent {
            event_id: "ev-1".to_string(),
            correlation_id: "corr-1".to_string(),
            model_sha256: "digest-v1".to_string(),
            format_fingerprint: "fp-v1".to_string(),
            finding_rule_ids: vec!["PM-ST-010".to_string()],
            coverage_complete: true,
            observe_only: false,
            policy_version: 5,
        });
        bridge
            .record_decision(PrxDecisionRecord {
                decision_id: "dec-1".to_string(),
                event_id: "ev-1".to_string(),
                model_sha256: "digest-v1".to_string(),
                policy_version: 5,
                reviewer: "sec-reviewer".to_string(),
                decided_at_unix: 100,
                decision: PrxManualDecision::Approve { expires_at_unix: 500 },
                revoked: false,
            })
            .expect("approve");

        // Exact match before expiry -> approved.
        assert_eq!(
            bridge.evaluate_admission("ev-1", "digest-v1", 5, 200),
            PrxAdmissionOutcome::ManuallyApproved {
                decision_id: "dec-1".to_string()
            }
        );

        // Same-name content replacement -> must re-evaluate.
        assert!(matches!(
            bridge.evaluate_admission("ev-1", "digest-replaced", 5, 200),
            PrxAdmissionOutcome::ReevaluationRequired { .. }
        ));

        // Policy version change -> must re-evaluate.
        assert!(matches!(
            bridge.evaluate_admission("ev-1", "digest-v1", 6, 200),
            PrxAdmissionOutcome::ReevaluationRequired { .. }
        ));

        // Expiry -> must re-evaluate.
        assert!(matches!(
            bridge.evaluate_admission("ev-1", "digest-v1", 5, 500),
            PrxAdmissionOutcome::ReevaluationRequired { .. }
        ));

        // Revocation -> must re-evaluate.
        assert!(bridge.revoke_decision("dec-1"));
        assert!(matches!(
            bridge.evaluate_admission("ev-1", "digest-v1", 5, 200),
            PrxAdmissionOutcome::ReevaluationRequired { .. }
        ));
    }

    #[test]
    fn t57_t58_cross_repo_tv_receipt_verifier_and_sanitized_prx_incident_negative_controls() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = br#"{"model_type":"qwen2","hidden_size":8}"#;
        std::fs::write(dir.path().join("config.json"), cfg).expect("write config");
        let header = br#"{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}"#;
        let mut st = Vec::new();
        st.extend_from_slice(&(header.len() as u64).to_le_bytes());
        st.extend_from_slice(header);
        st.extend_from_slice(&1.0f32.to_le_bytes());
        std::fs::write(dir.path().join("model.safetensors"), &st).expect("write safetensors");

        let opts = crate::report::ModelScanOptions {
            compute_full_sha256: true,
            ..crate::report::ModelScanOptions::default()
        };
        let report = crate::report::scan_model_path(dir.path(), &opts).expect("scan hf dir");
        assert!(report.content_verified);
        let cfg_sha = report.shard_sha256.get("config.json").expect("cfg sha").clone();
        let st_sha = report.shard_sha256.get("model.safetensors").expect("st sha").clone();

        // Build matching Tensvode composite base_sha256.
        let mut h = Sha256::new();
        h.update(b"hf-safetensors\0");
        h.update(b"config.json\0");
        h.update((cfg.len() as u64).to_le_bytes());
        h.update(decode_hex_32(&cfg_sha).expect("hex"));
        h.update(b"model.safetensors\0");
        h.update((st.len() as u64).to_le_bytes());
        h.update(decode_hex_32(&st_sha).expect("hex"));
        let base_sha = encode_hex(&h.finalize());

        let receipt = TvIdentityReceiptWire {
            model_id: "tiny-qwen2".to_string(),
            model_source: "hf-safetensors".to_string(),
            is_demo: false,
            is_demo_model: false,
            backend: "cpu".to_string(),
            quantization: "f32".to_string(),
            base_sha256: base_sha.clone(),
            adapter_sha256: String::new(),
            tokenizer_sha256: String::new(),
            template_sha256: String::new(),
            run_id: "corr-v08-1".to_string(),
            shards: vec![TvShardReceiptWire {
                name: "model.safetensors".to_string(),
                bytes: st.len() as u64,
                sha256: st_sha,
            }],
        };

        let proof = verify_sd_report_against_tv_receipt(&report, &receipt).expect("exact match");
        assert_eq!(proof.recomputed_base_sha256, base_sha);
        assert_eq!(proof.verified_shards, 1);

        // Negative control 1: demo fallback rejected.
        let mut demo = receipt.clone();
        demo.is_demo_model = true;
        assert_eq!(
            verify_sd_report_against_tv_receipt(&report, &demo),
            Err(CrossRepoMismatch::DemoModelRejected)
        );

        // Negative control 2: 1-byte shard digest mutation fails closed.
        let mut tampered_shard = receipt.clone();
        if let Some(first) = tampered_shard.shards.first_mut() {
            first.sha256 = "f".repeat(64);
        }
        assert!(matches!(
            verify_sd_report_against_tv_receipt(&report, &tampered_shard),
            Err(CrossRepoMismatch::ShardDigestMismatch { .. })
        ));

        // Negative control 3: base_sha256 tamper fails closed.
        let mut tampered_base = receipt;
        tampered_base.base_sha256 = "0".repeat(64);
        assert!(matches!(
            verify_sd_report_against_tv_receipt(&report, &tampered_base),
            Err(CrossRepoMismatch::BaseDigestMismatch { .. })
        ));

        // Sanitized PRX incident wire omits host directory paths.
        let ev = PrxReviewEvent {
            event_id: "ev-v08".to_string(),
            correlation_id: "corr-v08-1".to_string(),
            model_sha256: base_sha,
            format_fingerprint: "safetensors".to_string(),
            finding_rule_ids: vec!["PM-ST-010".to_string()],
            coverage_complete: true,
            observe_only: true,
            policy_version: 3,
        };
        let wire = PrxSanitizedIncidentWire::from_review_event(&ev, "2026-12-21T14:00:00Z", "sec-ops");
        let wire_json = serde_json::to_string(&wire).expect("json");
        assert!(!wire_json.contains(dir.path().to_str().unwrap_or("/tmp")));
        assert!(wire_json.contains("corr-v08-1"));
    }
}
