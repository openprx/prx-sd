//! PRX review bridge and TV lifecycle lineage contracts (M3: B08).
//!
//! Connects download, import, transform, cache, and pre-load checks to a
//! sanitized review interface. PRX receives only sanitized review events and
//! explicit manual decisions (never raw weights or unsanitized host paths).
//! Observe-only mode never auto-authorizes or auto-blocks model loads, and any
//! content change, policy revision change, expiration, or revocation forces
//! re-evaluation.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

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

/// Sanitized event delivered from PRX-SD to PRX for review (B08).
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
}
