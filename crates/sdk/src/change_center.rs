//! Authoritative local Change Center for Agent & Skill governance (`UX02`, `AG01`–`AG06`).
//!
//! Tracks immutable observed skill/config revisions separately from explicit user
//! approvals and revocations, enforces stale-review guards on digest/declared-version/
//! revision/policy changes, maintains per-channel notification delivery cursors, and
//! emits versioned PRX read/execute verification envelopes (`sd.prx-skill-check/1`).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::skill_audit::{SkillBundleSnapshot, SkillVersionDiff, WriterAttribution};

/// Schema identifier for the persisted Change Center store.
pub const CHANGE_CENTER_SCHEMA: &str = "sd.change-center/1";
/// Schema identifier for the PRX read/execute consumption verification envelope.
pub const PRX_SKILL_CHECK_SCHEMA: &str = "sd.prx-skill-check/1";

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Lifecycle state of an observed change item (`UX02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeReviewState {
    /// Observed on an unintegrated third-party tool; no runtime enforcement claimed.
    ObservedOnly,
    /// Awaiting explicit user review/approval.
    PendingReview,
    /// Explicitly approved for the exact observed bundle digest & declared version.
    Approved,
    /// Prior approval explicitly revoked.
    Revoked,
    /// Superseded by a newer observed revision of the same object.
    Superseded,
}

/// Coverage gap recorded when file monitoring drops events or restarts (`UX02-08` / `AG02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageGapRecord {
    pub gap_started_at_unix: u64,
    pub gap_ended_at_unix: u64,
    pub dropped_events: u64,
    pub reason: String,
}

/// Lifecycle selection status for an observed skill bundle (`AG01` / `UX02-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkillSelectionState {
    InstalledAndEffective,
    InstalledDisabled,
    InstalledOverridden,
    CandidateOnly,
}

/// Immutable observed change record stored in [`ChangeCenterStore`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeRecord {
    pub change_id: String,
    pub scope_id: String,
    pub object_id: String,
    pub consumer: String,
    pub consumer_integrated: bool,
    pub source_root_kind: String,
    pub revision: u64,
    pub observed_seq: u64,
    pub bundle_sha256: String,
    pub declared_version: Option<String>,
    pub policy_generation: u64,
    pub selection_state: SkillSelectionState,
    pub state: ChangeReviewState,
    pub reminder_dismissed: bool,
    pub version_only_change: bool,
    pub previous_declared_version: Option<String>,
    pub diff: Option<SkillVersionDiff>,
    pub writer: Option<WriterAttribution>,
    pub coverage_gap: Option<CoverageGapRecord>,
    pub observed_at_unix: u64,
    pub snapshot: SkillBundleSnapshot,
}

/// Immutable explicit approval record (`UX02-01`..`UX02-10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeApproval {
    pub approval_id: String,
    pub approval_generation: u64,
    pub request_id: String,
    pub change_id: String,
    pub scope_id: String,
    pub object_id: String,
    pub bundle_sha256: String,
    pub declared_version: Option<String>,
    pub revision: u64,
    pub policy_generation: u64,
    pub approved_by: String,
    pub approved_at_unix: u64,
    pub expires_at_unix: Option<u64>,
    pub revoked_at_unix: Option<u64>,
    pub revoked_by: Option<String>,
    pub revoke_reason: Option<String>,
}

/// Per-channel delivery cursor for one `change_id` (`UX02-07` / `R5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelDelivery {
    pub change_id: String,
    pub channel: String,
    pub delivered: bool,
    pub attempts: u32,
    pub last_attempt_unix: u64,
    pub last_error: Option<String>,
}

/// Conditional approval outcome (`UX02-01` / `UX02-02` / `UX02-06`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ApproveOutcome {
    Approved {
        approval: Box<ChangeApproval>,
        replayed: bool,
    },
    StaleReview {
        requested_change_id: String,
        current_change_id: String,
        reason: String,
    },
    RequestIdConflict {
        request_id: String,
        reason: String,
    },
}

/// PRX skill consumption phase (`UX02-03`..`UX02-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrxConsumePhase {
    Catalog,
    Read,
    Execute,
}

/// PRX execution transport (`UX02-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrxExecutionKind {
    CatalogList,
    ReadBody,
    ReadResource,
    ManagedScript,
    ManagedShell,
    ManagedHttp,
    DirectScript,
    DirectShell,
    DirectHttp,
}

/// Request from PRX before catalog exposure, body/resource read, or tool invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrxConsumeRequest {
    pub task_id: String,
    pub request_id: String,
    pub phase: PrxConsumePhase,
    pub execution_kind: PrxExecutionKind,
    pub scope_id: String,
    pub object_id: String,
    pub selected_revision: u64,
    pub selected_bundle_sha256: String,
    pub selected_declared_version: Option<String>,
    pub pinned_approval_id: Option<String>,
    pub strict_mode: bool,
    pub authority_online: bool,
    pub now_unix: u64,
}

/// Decision returned to PRX (`UX02-03`..`UX02-05` / `UX02-10` / `K5-01`..`K5-04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrxConsumeVerdict {
    Eligible,
    StaleReview,
    Revoked,
    Expired,
    NotApproved,
    PausedAuthorityUnavailable,
    UnverifiedObserveOnly,
}

/// Versioned envelope recorded for every PRX read/execute verification (`sd.prx-skill-check/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrxConsumptionEnvelope {
    pub schema: String,
    pub task_id: String,
    pub request_id: String,
    pub phase: PrxConsumePhase,
    pub execution_kind: PrxExecutionKind,
    pub scope_id: String,
    pub object_id: String,
    pub selected_revision: u64,
    pub selected_bundle_sha256: String,
    pub selected_declared_version: Option<String>,
    pub approval_id: Option<String>,
    pub approval_generation: Option<u64>,
    pub policy_generation: Option<u64>,
    pub verdict: PrxConsumeVerdict,
    pub allow_delivery: bool,
    pub reason: String,
    pub checked_at_unix: u64,
}

/// Durable authoritative Change Center store persisted atomically in `data_dir/change-center.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeCenterStore {
    pub schema: String,
    pub next_observed_seq: u64,
    pub next_approval_generation: u64,
    pub changes: BTreeMap<String, ChangeRecord>,
    /// Latest observed `change_id` per `(scope_id, object_id)`.
    pub latest_observed: BTreeMap<String, String>,
    /// Latest approval `approval_id` per `(scope_id, object_id)`.
    pub latest_approved: BTreeMap<String, String>,
    pub approvals: BTreeMap<String, ChangeApproval>,
    /// Request-id deduplication map (`request_id -> (fingerprint, approval_id)`).
    pub approval_requests: BTreeMap<String, (String, String)>,
    /// Per-`(change_id, channel)` delivery states (`UX02-07`).
    pub deliveries: BTreeMap<String, ChannelDelivery>,
    /// Immutable PRX consumption verification log (`UX02-03`..`UX02-05`).
    pub prx_consumptions: Vec<PrxConsumptionEnvelope>,
}

impl Default for ChangeCenterStore {
    fn default() -> Self {
        Self {
            schema: CHANGE_CENTER_SCHEMA.to_string(),
            next_observed_seq: 0,
            next_approval_generation: 0,
            changes: BTreeMap::new(),
            latest_observed: BTreeMap::new(),
            latest_approved: BTreeMap::new(),
            approvals: BTreeMap::new(),
            approval_requests: BTreeMap::new(),
            deliveries: BTreeMap::new(),
            prx_consumptions: Vec::new(),
        }
    }
}

impl ChangeCenterStore {
    fn scope_object_key(scope_id: &str, object_id: &str) -> String {
        format!("{scope_id}::{object_id}")
    }

    fn delivery_key(change_id: &str, channel: &str) -> String {
        format!("{change_id}::{channel}")
    }

    /// Record a new observed snapshot of a skill or agent config bundle.
    ///
    /// Produces a fresh immutable `change_id` whenever file contents, declared
    /// version, policy generation, or selection metadata change (`UX02-01`, `UX02-02`).
    #[allow(clippy::too_many_arguments)]
    pub fn observe_snapshot(
        &mut self,
        scope_id: &str,
        object_id: &str,
        consumer: &str,
        consumer_integrated: bool,
        source_root_kind: &str,
        policy_generation: u64,
        selection_state: SkillSelectionState,
        snapshot: SkillBundleSnapshot,
        writer: Option<WriterAttribution>,
        coverage_gap: Option<CoverageGapRecord>,
        now_unix: u64,
    ) -> ChangeRecord {
        let key = Self::scope_object_key(scope_id, object_id);
        let prev_change = self
            .latest_observed
            .get(&key)
            .and_then(|cid| self.changes.get(cid))
            .cloned();

        let revision = prev_change.as_ref().map_or(1, |p| p.revision.saturating_add(1));
        self.next_observed_seq = self.next_observed_seq.saturating_add(1);
        let observed_seq = self.next_observed_seq;

        let diff = prev_change
            .as_ref()
            .map(|prev| crate::skill_audit::diff_snapshots(&prev.snapshot, &snapshot));
        let declared_version = (!snapshot.version.is_empty()).then(|| snapshot.version.clone());
        let version_only_change = prev_change.as_ref().is_some_and(|prev| {
            prev.bundle_sha256 == snapshot.bundle_sha256 && prev.declared_version != declared_version
        });

        // Mark superseded prior pending change without touching any existing approval.
        if let Some(ref prev) = prev_change
            && let Some(prev_mut) = self.changes.get_mut(&prev.change_id)
            && prev_mut.state == ChangeReviewState::PendingReview
        {
            prev_mut.state = ChangeReviewState::Superseded;
        }

        let id_seed = format!(
            "{scope_id}|{object_id}|{revision}|{observed_seq}|{}|{}",
            snapshot.bundle_sha256,
            declared_version.as_deref().unwrap_or("")
        );
        let short_hash = sha256_hex(id_seed.as_bytes());
        let prefix = short_hash.get(..8).unwrap_or(&short_hash);
        let change_id = format!("chg-{observed_seq:06}-{prefix}");
        let state = if consumer_integrated {
            ChangeReviewState::PendingReview
        } else {
            ChangeReviewState::ObservedOnly
        };

        let record = ChangeRecord {
            change_id: change_id.clone(),
            scope_id: scope_id.to_string(),
            object_id: object_id.to_string(),
            consumer: consumer.to_string(),
            consumer_integrated,
            source_root_kind: source_root_kind.to_string(),
            revision,
            observed_seq,
            bundle_sha256: snapshot.bundle_sha256.clone(),
            declared_version,
            policy_generation,
            selection_state,
            state,
            reminder_dismissed: false,
            version_only_change,
            previous_declared_version: prev_change.and_then(|p| p.declared_version),
            diff,
            writer,
            coverage_gap,
            observed_at_unix: now_unix,
            snapshot,
        };
        self.latest_observed.insert(key, change_id.clone());
        self.changes.insert(change_id, record.clone());
        record
    }

    /// List changes ordered by `observed_seq`, optionally filtered to pending reviews only.
    #[must_use]
    pub fn list_changes(&self, pending_only: bool) -> Vec<&ChangeRecord> {
        let mut items: Vec<&ChangeRecord> = self
            .changes
            .values()
            .filter(|c| !pending_only || c.state == ChangeReviewState::PendingReview)
            .collect();
        items.sort_by_key(|c| c.observed_seq);
        items
    }

    /// Fetch one change record by `change_id`.
    #[must_use]
    pub fn get_change(&self, change_id: &str) -> Option<&ChangeRecord> {
        self.changes.get(change_id)
    }

    /// Conditionally approve `change_id` (`UX02-01`, `UX02-02`, `UX02-06`).
    ///
    /// Returns `StaleReview` if the latest observed change for `(scope_id, object_id)`
    /// moved on (different `change_id`, digest, declared version, revision, or policy
    /// generation). Idempotent on `(request_id, canonical_args)`.
    #[allow(clippy::too_many_arguments)]
    pub fn approve_change(
        &mut self,
        request_id: &str,
        change_id: &str,
        expected_digest: &str,
        expected_declared_version: Option<&str>,
        expected_revision: Option<u64>,
        approver: &str,
        current_policy_generation: u64,
        now_unix: u64,
        expires_at_unix: Option<u64>,
    ) -> Result<ApproveOutcome> {
        let req_fp = sha256_hex(
            format!(
                "{change_id}|{expected_digest}|{}|{}|{current_policy_generation}",
                expected_declared_version.unwrap_or(""),
                expected_revision.map_or_else(|| "any".to_string(), |r| r.to_string())
            )
            .as_bytes(),
        );
        if let Some((stored_fp, existing_approval_id)) = self.approval_requests.get(request_id) {
            if stored_fp == &req_fp
                && let Some(existing) = self.approvals.get(existing_approval_id).cloned()
            {
                return Ok(ApproveOutcome::Approved {
                    approval: Box::new(existing),
                    replayed: true,
                });
            }
            return Ok(ApproveOutcome::RequestIdConflict {
                request_id: request_id.to_string(),
                reason: "request_id already used with different approval parameters".to_string(),
            });
        }

        let target = self
            .changes
            .get(change_id)
            .cloned()
            .with_context(|| format!("change not found: {change_id}"))?;
        let key = Self::scope_object_key(&target.scope_id, &target.object_id);
        let latest_id = self
            .latest_observed
            .get(&key)
            .cloned()
            .unwrap_or_else(|| change_id.to_string());
        let latest = self.changes.get(&latest_id).cloned().unwrap_or_else(|| target.clone());

        // Stale-review guard: digest, declared version, revision, latest change_id, and policy generation must all match.
        if latest.change_id != change_id {
            return Ok(ApproveOutcome::StaleReview {
                requested_change_id: change_id.to_string(),
                current_change_id: latest.change_id,
                reason: "a newer observed change supersedes the reviewed item".to_string(),
            });
        }
        if latest.bundle_sha256 != expected_digest {
            return Ok(ApproveOutcome::StaleReview {
                requested_change_id: change_id.to_string(),
                current_change_id: latest.change_id,
                reason: "bundle digest mismatch against current observed revision".to_string(),
            });
        }
        if let Some(exp_ver) = expected_declared_version
            && latest.declared_version.as_deref() != Some(exp_ver)
        {
            return Ok(ApproveOutcome::StaleReview {
                requested_change_id: change_id.to_string(),
                current_change_id: latest.change_id,
                reason: "declared version changed since review details were read".to_string(),
            });
        }
        if let Some(exp_rev) = expected_revision
            && latest.revision != exp_rev
        {
            return Ok(ApproveOutcome::StaleReview {
                requested_change_id: change_id.to_string(),
                current_change_id: latest.change_id,
                reason: "revision number changed since review details were read".to_string(),
            });
        }
        if latest.policy_generation != current_policy_generation {
            return Ok(ApproveOutcome::StaleReview {
                requested_change_id: change_id.to_string(),
                current_change_id: latest.change_id,
                reason: "policy generation changed since review details were read".to_string(),
            });
        }

        self.next_approval_generation = self.next_approval_generation.saturating_add(1);
        let approval_generation = self.next_approval_generation;
        let approval_id = format!("apr-{approval_generation:06}");
        let approval = ChangeApproval {
            approval_id: approval_id.clone(),
            approval_generation,
            request_id: request_id.to_string(),
            change_id: latest.change_id.clone(),
            scope_id: latest.scope_id.clone(),
            object_id: latest.object_id.clone(),
            bundle_sha256: latest.bundle_sha256.clone(),
            declared_version: latest.declared_version.clone(),
            revision: latest.revision,
            policy_generation: current_policy_generation,
            approved_by: approver.to_string(),
            approved_at_unix: now_unix,
            expires_at_unix,
            revoked_at_unix: None,
            revoked_by: None,
            revoke_reason: None,
        };
        if let Some(ch) = self.changes.get_mut(&latest.change_id) {
            ch.state = ChangeReviewState::Approved;
        }
        self.approvals.insert(approval_id.clone(), approval.clone());
        self.latest_approved.insert(key, approval_id.clone());
        self.approval_requests
            .insert(request_id.to_string(), (req_fp, approval_id));
        Ok(ApproveOutcome::Approved {
            approval: Box::new(approval),
            replayed: false,
        })
    }

    /// Revoke an explicit approval idempotently without advancing `approval_generation` on replay (`UX02-06`).
    pub fn revoke_approval(
        &mut self,
        approval_id_or_change_id: &str,
        revoker: &str,
        reason: &str,
        now_unix: u64,
    ) -> Result<ChangeApproval> {
        let resolved_id = if self.approvals.contains_key(approval_id_or_change_id) {
            approval_id_or_change_id.to_string()
        } else {
            self.approvals
                .values()
                .rev()
                .find(|a| a.change_id == approval_id_or_change_id)
                .map(|a| a.approval_id.clone())
                .with_context(|| format!("approval not found: {approval_id_or_change_id}"))?
        };
        let entry = self
            .approvals
            .get_mut(&resolved_id)
            .with_context(|| format!("approval not found: {resolved_id}"))?;
        if entry.revoked_at_unix.is_some() {
            // Idempotent repeat revoke: zero generation advance.
            return Ok(entry.clone());
        }
        entry.revoked_at_unix = Some(now_unix);
        entry.revoked_by = Some(revoker.to_string());
        entry.revoke_reason = Some(reason.to_string());
        let change_id = entry.change_id.clone();
        let out = entry.clone();
        if let Some(ch) = self.changes.get_mut(&change_id) {
            ch.state = ChangeReviewState::Revoked;
        }
        Ok(out)
    }

    /// Dismiss a notification reminder without altering pending review or approval state (`UX02-07`).
    pub fn dismiss_reminder(&mut self, change_id: &str) -> Result<()> {
        let ch = self
            .changes
            .get_mut(change_id)
            .with_context(|| format!("change not found: {change_id}"))?;
        ch.reminder_dismissed = true;
        Ok(())
    }

    /// Record per-channel notification delivery result (`UX02-07`).
    pub fn record_channel_delivery(
        &mut self,
        change_id: &str,
        channel: &str,
        delivered: bool,
        error: Option<String>,
        now_unix: u64,
    ) {
        let key = Self::delivery_key(change_id, channel);
        let entry = self.deliveries.entry(key).or_insert_with(|| ChannelDelivery {
            change_id: change_id.to_string(),
            channel: channel.to_string(),
            delivered: false,
            attempts: 0,
            last_attempt_unix: now_unix,
            last_error: None,
        });
        entry.attempts = entry.attempts.saturating_add(1);
        entry.last_attempt_unix = now_unix;
        if delivered {
            entry.delivered = true;
            entry.last_error = None;
        } else {
            entry.last_error = error;
        }
    }

    /// Return channels that still need delivery retry for `change_id` (`UX02-07`).
    #[must_use]
    pub fn pending_channels(&self, change_id: &str, expected_channels: &[&str]) -> Vec<String> {
        let mut out = Vec::new();
        for ch in expected_channels {
            let key = Self::delivery_key(change_id, ch);
            let done = self.deliveries.get(&key).is_some_and(|d| d.delivered);
            if !done {
                out.push((*ch).to_string());
            }
        }
        out
    }

    /// Verify a PRX catalog/read/execute consumption against authoritative approvals (`UX02-03`..`UX02-05`, `UX02-10`).
    pub fn verify_prx_consumption(&mut self, req: &PrxConsumeRequest) -> PrxConsumptionEnvelope {
        if !req.authority_online {
            let (verdict, allow_delivery, reason) = if req.strict_mode {
                (
                    PrxConsumeVerdict::PausedAuthorityUnavailable,
                    false,
                    "strict mode: approval authority unavailable; execution paused".to_string(),
                )
            } else {
                (
                    PrxConsumeVerdict::UnverifiedObserveOnly,
                    true,
                    "observe mode: approval authority unavailable; marked unverified".to_string(),
                )
            };
            let env = PrxConsumptionEnvelope {
                schema: PRX_SKILL_CHECK_SCHEMA.to_string(),
                task_id: req.task_id.clone(),
                request_id: req.request_id.clone(),
                phase: req.phase,
                execution_kind: req.execution_kind,
                scope_id: req.scope_id.clone(),
                object_id: req.object_id.clone(),
                selected_revision: req.selected_revision,
                selected_bundle_sha256: req.selected_bundle_sha256.clone(),
                selected_declared_version: req.selected_declared_version.clone(),
                approval_id: req.pinned_approval_id.clone(),
                approval_generation: None,
                policy_generation: None,
                verdict,
                allow_delivery,
                reason,
                checked_at_unix: req.now_unix,
            };
            self.prx_consumptions.push(env.clone());
            return env;
        }

        // Resolve pinned approval first (for in-flight tasks pinned to revision A, UX02-04),
        // falling back to latest approved record in the SAME `(scope_id, object_id)` (never cross-workspace!).
        let candidate = if let Some(ref pinned_id) = req.pinned_approval_id {
            self.approvals
                .get(pinned_id)
                .filter(|a| a.scope_id == req.scope_id && a.object_id == req.object_id)
                .cloned()
        } else {
            let key = Self::scope_object_key(&req.scope_id, &req.object_id);
            self.latest_approved
                .get(&key)
                .and_then(|aid| self.approvals.get(aid))
                .cloned()
        };

        let (verdict, allow_delivery, reason, approval_id, approval_generation, policy_generation) = match candidate {
            None => (
                PrxConsumeVerdict::NotApproved,
                false,
                "no approval exists in this scope for the selected skill".to_string(),
                None,
                None,
                None,
            ),
            Some(apr) => {
                if apr.bundle_sha256 != req.selected_bundle_sha256
                    || apr.declared_version != req.selected_declared_version
                    || apr.revision != req.selected_revision
                {
                    (
                        PrxConsumeVerdict::StaleReview,
                        false,
                        "selected revision, digest, or declared version differs from approved snapshot".to_string(),
                        Some(apr.approval_id),
                        Some(apr.approval_generation),
                        Some(apr.policy_generation),
                    )
                } else if apr.revoked_at_unix.is_some() {
                    (
                        PrxConsumeVerdict::Revoked,
                        false,
                        "pinned approval has been revoked; subsequent consumption denied".to_string(),
                        Some(apr.approval_id),
                        Some(apr.approval_generation),
                        Some(apr.policy_generation),
                    )
                } else if apr.expires_at_unix.is_some_and(|exp| req.now_unix >= exp) {
                    // UX02-10 / K5-02: exact equality `now >= expires_at` is expired.
                    (
                        PrxConsumeVerdict::Expired,
                        false,
                        "approval has expired at or before verification timestamp".to_string(),
                        Some(apr.approval_id),
                        Some(apr.approval_generation),
                        Some(apr.policy_generation),
                    )
                } else {
                    (
                        PrxConsumeVerdict::Eligible,
                        true,
                        "selected skill matches active non-expired approval".to_string(),
                        Some(apr.approval_id),
                        Some(apr.approval_generation),
                        Some(apr.policy_generation),
                    )
                }
            }
        };

        let env = PrxConsumptionEnvelope {
            schema: PRX_SKILL_CHECK_SCHEMA.to_string(),
            task_id: req.task_id.clone(),
            request_id: req.request_id.clone(),
            phase: req.phase,
            execution_kind: req.execution_kind,
            scope_id: req.scope_id.clone(),
            object_id: req.object_id.clone(),
            selected_revision: req.selected_revision,
            selected_bundle_sha256: req.selected_bundle_sha256.clone(),
            selected_declared_version: req.selected_declared_version.clone(),
            approval_id,
            approval_generation,
            policy_generation,
            verdict,
            allow_delivery,
            reason,
            checked_at_unix: req.now_unix,
        };
        self.prx_consumptions.push(env.clone());
        env
    }

    /// Atomically persist the authoritative store to `path`.
    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create directory {}", parent.display()))?;
        }
        let payload = serde_json::to_vec_pretty(self).context("failed to serialize change center store")?;
        let tmp_name = format!(
            ".{}.tmp-{}",
            path.file_name().and_then(|n| n.to_str()).unwrap_or("change-center"),
            std::process::id()
        );
        let tmp_path = path.with_file_name(tmp_name);
        {
            let mut f = std::fs::File::create(&tmp_path)
                .with_context(|| format!("failed to create temp file {}", tmp_path.display()))?;
            f.write_all(&payload)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp_path, path).with_context(|| format!("failed to replace {}", path.display()))?;
        Ok(())
    }

    /// Load the authoritative store from `path` (returns empty store if absent).
    pub fn load_or_default(path: &Path) -> Result<Self> {
        match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("failed to parse change center store {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("failed to read change center store {}", path.display())),
        }
    }

    /// Return distinct scopes tracked in this store (for cross-workspace isolation audits).
    #[must_use]
    pub fn tracked_scopes(&self) -> BTreeSet<String> {
        self.changes.values().map(|c| c.scope_id.clone()).collect()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use chrono::DateTime;

    use super::*;
    use crate::skill_audit::{SkillBundleSnapshot, SkillFileDigest};

    fn make_snap(name: &str, version: &str, content: &str) -> SkillBundleSnapshot {
        let h = sha256_hex(content.as_bytes());
        let mut files = BTreeMap::new();
        files.insert(
            "SKILL.md".to_string(),
            SkillFileDigest {
                relative_path: "SKILL.md".to_string(),
                sha256: h.clone(),
                size_bytes: content.len() as u64,
            },
        );
        SkillBundleSnapshot {
            skill_id: name.to_string(),
            version: version.to_string(),
            source: "local".to_string(),
            files,
            bundle_sha256: h,
            captured_at: DateTime::from_timestamp(1_700_000_000, 0).unwrap(),
        }
    }

    #[test]
    fn ux02_01_to_10_full_change_center_lifecycle_and_prx_checks() {
        let mut store = ChangeCenterStore::default();
        let snap_a = make_snap("demo", "1.0.0", "body-v1");
        let chg_a = store.observe_snapshot(
            "ws-1",
            "demo",
            "prx",
            true,
            "skill_package",
            1,
            SkillSelectionState::InstalledAndEffective,
            snap_a,
            None,
            None,
            100,
        );
        let ApproveOutcome::Approved {
            approval: apr_a,
            replayed,
        } = store
            .approve_change(
                "req-1",
                &chg_a.change_id,
                &chg_a.bundle_sha256,
                Some("1.0.0"),
                Some(1),
                "alice",
                1,
                101,
                Some(200),
            )
            .unwrap()
        else {
            panic!("expected Approved");
        };
        assert!(!replayed);

        // UX02-06: identical request_id replays without advancing approval_generation.
        let gen_before = store.next_approval_generation;
        let ApproveOutcome::Approved { replayed: r2, .. } = store
            .approve_change(
                "req-1",
                &chg_a.change_id,
                &chg_a.bundle_sha256,
                Some("1.0.0"),
                Some(1),
                "alice",
                1,
                102,
                Some(200),
            )
            .unwrap()
        else {
            panic!("expected replayed approval");
        };
        assert!(r2);
        assert_eq!(store.next_approval_generation, gen_before);

        // UX02-01 (K5-01): change ONLY declared version (1.0.0 -> 2.0.0) with identical bytes.
        let snap_v2 = make_snap("demo", "2.0.0", "body-v1");
        let chg_v2 = store.observe_snapshot(
            "ws-1",
            "demo",
            "prx",
            true,
            "skill_package",
            1,
            SkillSelectionState::InstalledAndEffective,
            snap_v2,
            None,
            None,
            110,
        );
        assert!(chg_v2.version_only_change);
        assert_eq!(chg_v2.bundle_sha256, chg_a.bundle_sha256);
        let stale = store
            .approve_change(
                "req-2",
                &chg_a.change_id,
                &chg_a.bundle_sha256,
                Some("1.0.0"),
                Some(1),
                "alice",
                1,
                111,
                Some(300),
            )
            .unwrap();
        assert!(matches!(stale, ApproveOutcome::StaleReview { .. }));

        // UX02-04 (K5-04): in-flight task pinned to A remains Eligible while A is valid.
        let env_ok = store.verify_prx_consumption(&PrxConsumeRequest {
            task_id: "task-1".into(),
            request_id: "r-read-1".into(),
            phase: PrxConsumePhase::Read,
            execution_kind: PrxExecutionKind::ReadBody,
            scope_id: "ws-1".into(),
            object_id: "demo".into(),
            selected_revision: 1,
            selected_bundle_sha256: chg_a.bundle_sha256.clone(),
            selected_declared_version: Some("1.0.0".into()),
            pinned_approval_id: Some(apr_a.approval_id.clone()),
            strict_mode: true,
            authority_online: true,
            now_unix: 150,
        });
        assert_eq!(env_ok.verdict, PrxConsumeVerdict::Eligible);
        assert!(env_ok.allow_delivery);

        // UX02-10 (K5-02): exact boundary `now == expires_at` (200 == 200) -> Expired!
        let env_exp = store.verify_prx_consumption(&PrxConsumeRequest {
            task_id: "task-1".into(),
            request_id: "r-exec-exp".into(),
            phase: PrxConsumePhase::Execute,
            execution_kind: PrxExecutionKind::ManagedScript,
            scope_id: "ws-1".into(),
            object_id: "demo".into(),
            selected_revision: 1,
            selected_bundle_sha256: chg_a.bundle_sha256.clone(),
            selected_declared_version: Some("1.0.0".into()),
            pinned_approval_id: Some(apr_a.approval_id.clone()),
            strict_mode: true,
            authority_online: true,
            now_unix: 200,
        });
        assert_eq!(env_exp.verdict, PrxConsumeVerdict::Expired);
        assert!(!env_exp.allow_delivery);

        // UX02-04 (K5-03) & UX02-06: revoke A idempotently -> subsequent pinned calls denied.
        let rev1 = store
            .revoke_approval(&apr_a.approval_id, "alice", "audit", 160)
            .unwrap();
        assert!(rev1.revoked_at_unix.is_some());
        let gen_after_rev1 = store.next_approval_generation;
        let rev2 = store
            .revoke_approval(&apr_a.approval_id, "alice", "audit", 161)
            .unwrap();
        assert_eq!(rev1.revoked_at_unix, rev2.revoked_at_unix);
        assert_eq!(store.next_approval_generation, gen_after_rev1);

        let env_rev = store.verify_prx_consumption(&PrxConsumeRequest {
            task_id: "task-1".into(),
            request_id: "r-exec-rev".into(),
            phase: PrxConsumePhase::Execute,
            execution_kind: PrxExecutionKind::DirectHttp,
            scope_id: "ws-1".into(),
            object_id: "demo".into(),
            selected_revision: 1,
            selected_bundle_sha256: chg_a.bundle_sha256.clone(),
            selected_declared_version: Some("1.0.0".into()),
            pinned_approval_id: Some(apr_a.approval_id.clone()),
            strict_mode: true,
            authority_online: true,
            now_unix: 162,
        });
        assert_eq!(env_rev.verdict, PrxConsumeVerdict::Revoked);
        assert!(!env_rev.allow_delivery);

        // UX02-07: per-channel delivery retry tracks only unconfirmed channels; dismiss does not approve.
        store.record_channel_delivery(&chg_v2.change_id, "tui", true, None, 170);
        store.record_channel_delivery(&chg_v2.change_id, "desktop", false, Some("dbus down".into()), 170);
        assert_eq!(
            store.pending_channels(&chg_v2.change_id, &["tui", "desktop"]),
            vec!["desktop".to_string()]
        );
        store.dismiss_reminder(&chg_v2.change_id).unwrap();
        assert_eq!(
            store.get_change(&chg_v2.change_id).unwrap().state,
            ChangeReviewState::PendingReview
        );

        // UX02-08: cross-workspace approval is never inherited.
        let env_other_ws = store.verify_prx_consumption(&PrxConsumeRequest {
            task_id: "task-2".into(),
            request_id: "r-ws2".into(),
            phase: PrxConsumePhase::Execute,
            execution_kind: PrxExecutionKind::ManagedShell,
            scope_id: "ws-2".into(),
            object_id: "demo".into(),
            selected_revision: 1,
            selected_bundle_sha256: chg_a.bundle_sha256,
            selected_declared_version: Some("1.0.0".into()),
            pinned_approval_id: None,
            strict_mode: true,
            authority_online: true,
            now_unix: 163,
        });
        assert_eq!(env_other_ws.verdict, PrxConsumeVerdict::NotApproved);
        assert!(!env_other_ws.allow_delivery);

        // UX02-10: offline authority -> strict pauses, observe marks unverified.
        let env_strict_off = store.verify_prx_consumption(&PrxConsumeRequest {
            task_id: "task-3".into(),
            request_id: "r-off-1".into(),
            phase: PrxConsumePhase::Execute,
            execution_kind: PrxExecutionKind::DirectScript,
            scope_id: "ws-1".into(),
            object_id: "demo".into(),
            selected_revision: 2,
            selected_bundle_sha256: chg_v2.bundle_sha256.clone(),
            selected_declared_version: Some("2.0.0".into()),
            pinned_approval_id: None,
            strict_mode: true,
            authority_online: false,
            now_unix: 165,
        });
        assert_eq!(env_strict_off.verdict, PrxConsumeVerdict::PausedAuthorityUnavailable);
        assert!(!env_strict_off.allow_delivery);

        let env_obs_off = store.verify_prx_consumption(&PrxConsumeRequest {
            task_id: "task-3".into(),
            request_id: "r-off-2".into(),
            phase: PrxConsumePhase::Execute,
            execution_kind: PrxExecutionKind::DirectScript,
            scope_id: "ws-1".into(),
            object_id: "demo".into(),
            selected_revision: 2,
            selected_bundle_sha256: chg_v2.bundle_sha256,
            selected_declared_version: Some("2.0.0".into()),
            pinned_approval_id: None,
            strict_mode: false,
            authority_online: false,
            now_unix: 165,
        });
        assert_eq!(env_obs_off.verdict, PrxConsumeVerdict::UnverifiedObserveOnly);

        // Atomic persistence round-trip across restart.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("change-center.json");
        store.save_atomic(&path).unwrap();
        let reloaded = ChangeCenterStore::load_or_default(&path).unwrap();
        assert_eq!(reloaded, store);
    }
}
