//! Trust-baseline runtime evaluation and bound approval state machine (R5).
//!
//! Integrates local trust baselines and revocations into runtime action
//! decisions, and binds every manual approval strictly to
//! `(event_id, object_id, policy_version, expires_at)` so expiry, object
//! modification, or policy revocation forces re-evaluation.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Entry in a local trust baseline (SHA-256 hex digest + provenance label).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustEntry {
    pub sha256: String,
    pub label: String,
    pub added_at: DateTime<Utc>,
    pub revoked: bool,
}

/// Local trust baseline consulted during runtime action evaluation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustBaseline {
    entries: BTreeMap<String, TrustEntry>,
}

/// Runtime decision produced when evaluating an object against a baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BaselineDecision {
    /// Active (non-revoked) baseline entry suppresses automatic destructive action.
    TrustedBaseline,
    /// Previously trusted entry was revoked; must re-evaluate under full policy.
    RevokedReevaluate,
    /// Not in baseline; proceed under standard policy or approval gate.
    NotInBaseline,
}

impl TrustBaseline {
    /// Insert or update an active trust entry for `sha256`.
    pub fn trust(&mut self, sha256: &str, label: impl Into<String>, now: DateTime<Utc>) {
        let key = sha256.to_ascii_lowercase();
        self.entries.insert(
            key.clone(),
            TrustEntry {
                sha256: key,
                label: label.into(),
                added_at: now,
                revoked: false,
            },
        );
    }

    /// Revoke an existing trust entry so future evaluations immediately fall
    /// back to full policy evaluation.
    pub fn revoke(&mut self, sha256: &str) -> bool {
        let key = sha256.to_ascii_lowercase();
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.revoked = true;
            true
        } else {
            false
        }
    }

    /// Evaluate `sha256` against the baseline.
    #[must_use]
    pub fn evaluate(&self, sha256: &str) -> BaselineDecision {
        let key = sha256.to_ascii_lowercase();
        match self.entries.get(&key) {
            Some(entry) if !entry.revoked => BaselineDecision::TrustedBaseline,
            Some(_) => BaselineDecision::RevokedReevaluate,
            None => BaselineDecision::NotInBaseline,
        }
    }
}

/// Lifecycle state of a manual approval request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalState {
    Pending,
    Approved,
    Denied,
    Expired,
    Revoked,
    Consumed,
}

/// Reason a bound approval token cannot authorize execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalRefusal {
    NotApproved(ApprovalState),
    Expired,
    ObjectChanged { expected: String, actual: String },
    PolicyVersionMismatch { expected: String, actual: String },
    PolicyRevoked { policy_version: String },
}

/// Manual approval record bound to `(event_id, object_id, policy_version, expires_at)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub approval_id: String,
    pub event_id: String,
    pub object_id: String,
    pub policy_version: String,
    pub state: ApprovalState,
    pub approver: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
}

impl ApprovalRecord {
    /// Create a new pending approval bound to `(event_id, object_id, policy_version, expires_at)`.
    #[must_use]
    pub fn request(
        event_id: impl Into<String>,
        object_id: impl Into<String>,
        policy_version: impl Into<String>,
        now: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Self {
        Self {
            approval_id: uuid::Uuid::new_v4().to_string(),
            event_id: event_id.into(),
            object_id: object_id.into(),
            policy_version: policy_version.into(),
            state: ApprovalState::Pending,
            approver: None,
            created_at: now,
            expires_at,
            decided_at: None,
        }
    }

    /// Approve a pending request before expiry.
    pub fn approve(&mut self, approver: impl Into<String>, now: DateTime<Utc>) -> Result<(), ApprovalRefusal> {
        if self.state != ApprovalState::Pending {
            return Err(ApprovalRefusal::NotApproved(self.state));
        }
        if now >= self.expires_at {
            self.state = ApprovalState::Expired;
            return Err(ApprovalRefusal::Expired);
        }
        self.state = ApprovalState::Approved;
        self.approver = Some(approver.into());
        self.decided_at = Some(now);
        Ok(())
    }

    /// Deny a pending request.
    pub fn deny(&mut self, approver: impl Into<String>, now: DateTime<Utc>) {
        if self.state == ApprovalState::Pending {
            self.state = ApprovalState::Denied;
            self.approver = Some(approver.into());
            self.decided_at = Some(now);
        }
    }

    /// Revoke an approved or pending request.
    pub const fn revoke(&mut self, now: DateTime<Utc>) {
        if matches!(self.state, ApprovalState::Pending | ApprovalState::Approved) {
            self.state = ApprovalState::Revoked;
            self.decided_at = Some(now);
        }
    }

    /// Verify and consume this approval right before action execution.
    ///
    /// Refuses if not `Approved`, expired, target object changed, policy
    /// version drifted, or policy version was revoked.
    pub fn authorize_and_consume(
        &mut self,
        now: DateTime<Utc>,
        actual_object_id: &str,
        actual_policy_version: &str,
        revoked_policies: &BTreeSet<String>,
    ) -> Result<(), ApprovalRefusal> {
        if self.state != ApprovalState::Approved {
            return Err(ApprovalRefusal::NotApproved(self.state));
        }
        if now >= self.expires_at {
            self.state = ApprovalState::Expired;
            return Err(ApprovalRefusal::Expired);
        }
        if actual_object_id != self.object_id {
            return Err(ApprovalRefusal::ObjectChanged {
                expected: self.object_id.clone(),
                actual: actual_object_id.to_string(),
            });
        }
        if revoked_policies.contains(&self.policy_version) {
            self.state = ApprovalState::Revoked;
            return Err(ApprovalRefusal::PolicyRevoked {
                policy_version: self.policy_version.clone(),
            });
        }
        if actual_policy_version != self.policy_version {
            return Err(ApprovalRefusal::PolicyVersionMismatch {
                expected: self.policy_version.clone(),
                actual: actual_policy_version.to_string(),
            });
        }
        self.state = ApprovalState::Consumed;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn trust_baseline_revocation_forces_reevaluation() {
        let now = Utc::now();
        let mut baseline = TrustBaseline::default();
        let digest = "a".repeat(64);
        assert_eq!(baseline.evaluate(&digest), BaselineDecision::NotInBaseline);

        baseline.trust(&digest, "signed-system-bin", now);
        assert_eq!(baseline.evaluate(&digest), BaselineDecision::TrustedBaseline);

        assert!(baseline.revoke(&digest));
        assert_eq!(baseline.evaluate(&digest), BaselineDecision::RevokedReevaluate);
    }

    #[test]
    fn approval_rejects_expiry_object_change_policy_revocation_and_replay() {
        let t0 = Utc::now();
        let exp = t0 + Duration::minutes(5);
        let empty_revoked = BTreeSet::new();

        // 1. Expired approval is refused.
        let mut expired = ApprovalRecord::request("ev-1", "sha256:aaa", "pol-v1", t0, exp);
        expired.approve("admin", t0 + Duration::seconds(10)).unwrap();
        assert_eq!(
            expired.authorize_and_consume(exp + Duration::seconds(1), "sha256:aaa", "pol-v1", &empty_revoked),
            Err(ApprovalRefusal::Expired)
        );

        // 2. Object changed between approval and execution is refused.
        let mut obj_changed = ApprovalRecord::request("ev-2", "sha256:aaa", "pol-v1", t0, exp);
        obj_changed.approve("admin", t0 + Duration::seconds(10)).unwrap();
        assert!(matches!(
            obj_changed.authorize_and_consume(t0 + Duration::seconds(20), "sha256:bbb", "pol-v1", &empty_revoked),
            Err(ApprovalRefusal::ObjectChanged { .. })
        ));

        // 3. Revoked policy refuses approval.
        let mut pol_rev = ApprovalRecord::request("ev-3", "sha256:aaa", "pol-v1", t0, exp);
        pol_rev.approve("admin", t0 + Duration::seconds(10)).unwrap();
        let mut revoked = BTreeSet::new();
        revoked.insert("pol-v1".to_string());
        assert_eq!(
            pol_rev.authorize_and_consume(t0 + Duration::seconds(20), "sha256:aaa", "pol-v1", &revoked),
            Err(ApprovalRefusal::PolicyRevoked {
                policy_version: "pol-v1".to_string()
            })
        );

        // 4. Valid approval succeeds once and refuses replay (Consumed).
        let mut valid = ApprovalRecord::request("ev-4", "sha256:aaa", "pol-v2", t0, exp);
        valid.approve("admin", t0 + Duration::seconds(10)).unwrap();
        assert_eq!(
            valid.authorize_and_consume(t0 + Duration::seconds(20), "sha256:aaa", "pol-v2", &empty_revoked),
            Ok(())
        );
        assert_eq!(
            valid.authorize_and_consume(t0 + Duration::seconds(21), "sha256:aaa", "pol-v2", &empty_revoked),
            Err(ApprovalRefusal::NotApproved(ApprovalState::Consumed))
        );
    }
}
