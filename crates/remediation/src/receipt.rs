//! Action state machine, execution proof, and receipts for remediation.
//!
//! Separates action intent, authorization, execution proof, and final receipt
//! so that unsupported or refused actions never emit synthetic success.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

use anyhow::Context;
use serde::{Deserialize, Serialize};

use crate::policy::ActionType;

/// Lifecycle state of a single remediation action.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionState {
    /// Action has been queued or requested by policy or operator.
    Requested,
    /// Action requires explicit approval before execution.
    PendingApproval,
    /// Action is currently executing.
    Running,
    /// Action completed and its effect was verified.
    Succeeded,
    /// Action attempted execution and encountered a runtime error.
    Failed,
    /// Action was refused by a safety gate, trust boundary, or identity check.
    Refused,
    /// Current backend or platform does not support enforcing this action.
    Unsupported,
    /// Approval or pre-action token expired before execution.
    Expired,
    /// Legacy or indeterminate outcome whose final state is unknown.
    #[default]
    Unknown,
}

impl ActionState {
    /// Whether no further state transition is expected for this attempt.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded | Self::Failed | Self::Refused | Self::Unsupported | Self::Expired | Self::Unknown
        )
    }

    /// Whether the action completed and its effect was verified.
    #[must_use]
    pub const fn is_succeeded(self) -> bool {
        matches!(self, Self::Succeeded)
    }
}

/// Cryptographic or kernel-backed execution proof for a `Block` action.
///
/// Only an execution-authorizing backend (such as Linux `fanotify` permission
/// decisions) may construct a `BlockProof`. Notification-only watchers must
/// never fabricate one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockProof {
    /// Backend that enforced the block (for example `"fanotify"`).
    pub backend: String,
    /// Enforced verdict string (for example `"FAN_DENY"`).
    pub verdict: String,
    /// Reference linking this receipt to the backend decision record.
    pub proof_ref: String,
}

impl BlockProof {
    /// Create a new execution-authorizing block proof.
    #[must_use]
    pub fn new(backend: impl Into<String>, verdict: impl Into<String>, proof_ref: impl Into<String>) -> Self {
        Self {
            backend: backend.into(),
            verdict: verdict.into(),
            proof_ref: proof_ref.into(),
        }
    }

    /// Whether the proof carries non-empty backend, verdict, and reference.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        !self.backend.trim().is_empty() && !self.verdict.trim().is_empty() && !self.proof_ref.trim().is_empty()
    }
}

/// Structured receipt emitted for each remediation step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionReceipt {
    /// Unique identifier for this action receipt.
    pub action_id: String,
    /// Identifier of the remediation run containing this step.
    pub run_id: String,
    /// Stable identifier of the target object (SHA-256 digest when known,
    /// otherwise a path-scoped identifier).
    pub object_id: String,
    /// One-based attempt counter for this step.
    pub attempt: u32,
    /// Intended policy action.
    pub intent: ActionType,
    /// Final or current lifecycle state.
    pub state: ActionState,
    /// Human-readable reason for failure, refusal, or unsupported status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Component or identity executing the action (e.g. `"policy-engine"`, `"cli"`).
    pub actor: String,
    /// Reference to the execution artifact or proof (quarantine ID, kernel
    /// decision token, blocklist digest, etc.).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_ref: Option<String>,
    /// UTC timestamp when this receipt was produced.
    pub timestamp: chrono::DateTime<chrono::Utc>,
}

/// Execution context passed into [`crate::actions::RemediationEngine::handle_threat_with_context`].
#[derive(Debug, Clone)]
pub struct ThreatContext {
    /// Identifier for this remediation run.
    pub run_id: String,
    /// Actor executing the remediation (`"policy-engine"`, `"fanotify"`, `"cli"`, ...).
    pub actor: String,
    /// One-based attempt number.
    pub attempt: u32,
    /// Pre-verified SHA-256 digest of the target object, if already captured.
    pub captured_sha256: Option<String>,
    /// Execution-authorizing backend proof for `ActionType::Block`, if any.
    pub block_proof: Option<BlockProof>,
}

impl Default for ThreatContext {
    fn default() -> Self {
        Self {
            run_id: uuid::Uuid::new_v4().to_string(),
            actor: "policy-engine".to_string(),
            attempt: 1,
            captured_sha256: None,
            block_proof: None,
        }
    }
}

impl ThreatContext {
    /// Attach an execution-authorizing block proof.
    #[must_use]
    pub fn with_block_proof(mut self, proof: BlockProof) -> Self {
        self.block_proof = Some(proof);
        self
    }

    /// Attach a pre-verified SHA-256 hex digest of the target object.
    #[must_use]
    pub fn with_captured_sha256(mut self, sha256: impl Into<String>) -> Self {
        self.captured_sha256 = Some(sha256.into());
        self
    }

    /// Override the actor name recorded in receipts.
    #[must_use]
    pub fn with_actor(mut self, actor: impl Into<String>) -> Self {
        self.actor = actor.into();
        self
    }
}

/// Kind of quarantine or restore operation recorded in a [`QuarantineReceipt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineOpKind {
    Quarantine,
    Restore,
    Delete,
    DeleteAll,
}

/// Structured, durable receipt for quarantine, restore, and vault deletion
/// operations aligned with [`ActionState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineReceipt {
    /// Unique identifier for this receipt.
    pub receipt_id: String,
    /// Which quarantine lifecycle operation was requested.
    pub operation: QuarantineOpKind,
    /// Terminal lifecycle state (`succeeded`, `failed`, `refused`, ...).
    pub state: ActionState,
    /// Quarantine vault entry UUID when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_id: Option<String>,
    /// Target filesystem path involved in the operation, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_path: Option<String>,
    /// Component or identity executing the operation (e.g. `"cli"`, `"sdk"`).
    pub actor: String,
    /// True when the encrypted vault copy remains intact (mandatory on failed
    /// or refused restores, or when post-restore vault cleanup fails).
    pub vault_preserved: bool,
    /// Human-readable reason for refusal, failure, or partial cleanup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// UTC timestamp when this receipt was produced.
    pub timestamp: chrono::DateTime<chrono::Utc>,
}

impl QuarantineReceipt {
    /// Construct a new quarantine lifecycle receipt.
    #[must_use]
    pub fn new(
        operation: QuarantineOpKind,
        state: ActionState,
        quarantine_id: Option<String>,
        target_path: Option<String>,
        actor: impl Into<String>,
        vault_preserved: bool,
        reason: Option<String>,
    ) -> Self {
        Self {
            receipt_id: uuid::Uuid::new_v4().to_string(),
            operation,
            state,
            quarantine_id,
            target_path,
            actor: actor.into(),
            vault_preserved,
            reason,
            timestamp: chrono::Utc::now(),
        }
    }

    /// Append this receipt as a single JSONL line to `path`, creating parent
    /// directories if needed and flushing to disk.
    pub fn append_jsonl(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create receipt directory {}", parent.display()))?;
        }
        let mut line = serde_json::to_string(self).context("failed to serialize quarantine receipt")?;
        line.push('\n');
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("failed to open receipt log {}", path.display()))?;
        file.write_all(line.as_bytes())
            .with_context(|| format!("failed to write receipt log {}", path.display()))?;
        file.flush()
            .with_context(|| format!("failed to flush receipt log {}", path.display()))?;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn quarantine_receipt_jsonl_preserves_state_and_vault_flag() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("audit").join("quarantine_receipts.jsonl");

        let refused = QuarantineReceipt::new(
            QuarantineOpKind::Restore,
            ActionState::Refused,
            Some("entry-1".to_string()),
            Some("/tmp/target".to_string()),
            "cli",
            true,
            Some("destination exists".to_string()),
        );
        let succeeded = QuarantineReceipt::new(
            QuarantineOpKind::Restore,
            ActionState::Succeeded,
            Some("entry-1".to_string()),
            Some("/tmp/target".to_string()),
            "cli",
            false,
            None,
        );
        refused.append_jsonl(&log).unwrap();
        succeeded.append_jsonl(&log).unwrap();

        let text = std::fs::read_to_string(&log).unwrap();
        let parsed: Vec<QuarantineReceipt> = text.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].state, ActionState::Refused);
        assert!(parsed[0].vault_preserved);
        assert_eq!(parsed[1].state, ActionState::Succeeded);
        assert!(!parsed[1].vault_preserved);
    }
}
