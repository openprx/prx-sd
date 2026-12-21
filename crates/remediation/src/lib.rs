//! Remediation crate for the prx-sd antivirus engine.
//!
//! Handles all post-detection threat response actions including quarantine,
//! process termination, persistence cleaning, network isolation, and audit
//! logging. Provides platform-specific implementations for Linux, macOS,
//! and Windows.

pub mod actions;
pub mod approval;
pub mod audit;
pub mod common;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
pub mod outbox;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod persistence;
pub mod policy;
pub mod receipt;
#[cfg(target_os = "windows")]
pub mod windows;

pub use approval::{ApprovalRecord, ApprovalRefusal, ApprovalState, BaselineDecision, TrustBaseline, TrustEntry};
pub use outbox::{DeliveryOutbox, OutboxConfig, OutboxDeliveryReceipt, OutboxEntry};
pub use receipt::{ActionReceipt, ActionState, BlockProof, QuarantineOpKind, QuarantineReceipt, ThreatContext};

use serde::{Deserialize, Serialize};

/// What action was taken on a threat.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RemediationAction {
    /// Only logged, no action taken.
    ReportOnly,
    /// File moved to encrypted quarantine.
    Quarantined { quarantine_id: String },
    /// File access blocked (realtime).
    Blocked,
    /// Malicious process killed.
    ProcessKilled { pid: u32, name: String },
    /// Persistence entry removed.
    PersistenceCleaned {
        persistence_type: PersistenceType,
        detail: String,
    },
    /// File permanently deleted.
    Deleted,
    /// Network isolated (iptables/pf).
    NetworkIsolated,
    /// Hash added to local blocklist.
    AddedToBlocklist,
    /// Whitelisted (false positive).
    Whitelisted,
}

/// Type of persistence mechanism found and cleaned.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum PersistenceType {
    // Linux
    Crontab,
    SystemdService,
    SystemdTimer,
    BashProfile,
    InitScript,
    AuthorizedKeys,
    LdPreload,
    // macOS
    LaunchAgent,
    LaunchDaemon,
    LoginItem,
    // Windows
    RegistryRun,
    ScheduledTask,
    Service,
    StartupFolder,
    // Cross-platform
    CronJob,
    ShellRc,
}

/// Result of a remediation attempt.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemediationResult {
    pub action: RemediationAction,
    /// Legacy boolean derived strictly from `state == ActionState::Succeeded`.
    pub success: bool,
    /// Structured lifecycle state of the action.
    #[serde(default)]
    pub state: ActionState,
    pub error: Option<String>,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub requires_reboot: bool,
    /// On a successful `Deleted` or `Quarantined` action: how many other
    /// names the file still has, when there are any (P002 batch 1e design
    /// 14.3). The action succeeded, but the content is still on disk under
    /// those names. `None` otherwise and in records written before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other_links: Option<u64>,
    /// Structured execution receipt carrying action ID, object ID, proof
    /// reference, and actor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<ActionReceipt>,
}

impl RemediationResult {
    /// Create a remediation result in a specific [`ActionState`].
    ///
    /// Legacy `success` is strictly derived from `state.is_succeeded()`.
    pub fn with_state(action: RemediationAction, state: ActionState, reason: Option<String>) -> Self {
        Self {
            action,
            success: state.is_succeeded(),
            state,
            error: reason,
            timestamp: chrono::Utc::now(),
            requires_reboot: false,
            other_links: None,
            receipt: None,
        }
    }

    /// Create a successful remediation result.
    pub fn success(action: RemediationAction) -> Self {
        Self::with_state(action, ActionState::Succeeded, None)
    }

    /// Create a failed remediation result.
    pub fn failure(action: RemediationAction, error: String) -> Self {
        Self::with_state(action, ActionState::Failed, Some(error))
    }

    /// Create a refused remediation result (safety gate, trust boundary, or
    /// file identity mismatch).
    pub fn refused(action: RemediationAction, reason: String) -> Self {
        Self::with_state(action, ActionState::Refused, Some(reason))
    }

    /// Create an unsupported remediation result (backend lacks authority or
    /// capability to enforce the action).
    pub fn unsupported(action: RemediationAction, reason: String) -> Self {
        Self::with_state(action, ActionState::Unsupported, Some(reason))
    }

    /// Attach a structured [`ActionReceipt`] to this result.
    #[must_use]
    pub fn with_receipt(mut self, receipt: ActionReceipt) -> Self {
        self.state = receipt.state;
        self.success = receipt.state.is_succeeded();
        if self.error.is_none() {
            self.error.clone_from(&receipt.reason);
        }
        self.receipt = Some(receipt);
        self
    }

    /// Builder: record `other_links` other names of the file, when there are
    /// any (`Some(n)` with `n > 0` only).
    #[must_use]
    pub fn with_other_links(mut self, other_links: Option<u64>) -> Self {
        self.other_links = other_links.filter(|&n| n > 0);
        self
    }
}

/// Full audit record for one threat handling.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatAuditRecord {
    pub id: String,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub file_path: String,
    pub threat_name: String,
    pub threat_level: String,
    pub detection_type: String,
    pub actions_taken: Vec<RemediationResult>,
    pub platform: String,
    pub hostname: String,
}

impl ThreatAuditRecord {
    /// A record, timestamped now on this host, of one threat at `file_path`
    /// and the actions taken on it.
    pub fn new(
        file_path: &std::path::Path,
        threat_name: &str,
        threat_level: &str,
        detection_type: &str,
        actions_taken: Vec<RemediationResult>,
    ) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp: chrono::Utc::now(),
            file_path: file_path.to_string_lossy().into_owned(),
            threat_name: threat_name.to_string(),
            threat_level: threat_level.to_string(),
            detection_type: detection_type.to_string(),
            actions_taken,
            platform: actions::get_platform(),
            hostname: actions::get_hostname(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn remediation_result_success_creates_correct_struct() {
        let result = RemediationResult::success(RemediationAction::Blocked);
        assert!(result.success);
        assert!(result.error.is_none());
        assert!(!result.requires_reboot);
        assert!(matches!(result.action, RemediationAction::Blocked));
    }

    #[test]
    fn remediation_result_failure_has_error_field_set() {
        let result = RemediationResult::failure(RemediationAction::Deleted, "permission denied".to_string());
        assert!(!result.success);
        assert_eq!(result.error.as_deref(), Some("permission denied"));
        assert!(!result.requires_reboot);
        assert!(matches!(result.action, RemediationAction::Deleted));
    }

    #[test]
    fn remediation_result_success_with_quarantined_variant() {
        let result = RemediationResult::success(RemediationAction::Quarantined {
            quarantine_id: "abc-123".to_string(),
        });
        assert!(result.success);
        if let RemediationAction::Quarantined { quarantine_id } = &result.action {
            assert_eq!(quarantine_id, "abc-123");
        } else {
            panic!("expected Quarantined variant");
        }
    }

    #[test]
    fn remediation_result_success_with_process_killed_variant() {
        let result = RemediationResult::success(RemediationAction::ProcessKilled {
            pid: 42,
            name: "evil_proc".to_string(),
        });
        assert!(result.success);
        if let RemediationAction::ProcessKilled { pid, name } = &result.action {
            assert_eq!(*pid, 42);
            assert_eq!(name, "evil_proc");
        } else {
            panic!("expected ProcessKilled variant");
        }
    }

    #[test]
    fn threat_audit_record_serialization_roundtrip() {
        let record = ThreatAuditRecord {
            id: "test-id-001".to_string(),
            timestamp: chrono::Utc::now(),
            file_path: "/tmp/malware.exe".to_string(),
            threat_name: "Trojan.GenericKD".to_string(),
            threat_level: "malicious".to_string(),
            detection_type: "yara".to_string(),
            actions_taken: vec![
                RemediationResult::success(RemediationAction::Quarantined {
                    quarantine_id: "q-1".to_string(),
                }),
                RemediationResult::failure(
                    RemediationAction::ProcessKilled {
                        pid: 100,
                        name: "malproc".to_string(),
                    },
                    "no such process".to_string(),
                ),
            ],
            platform: "linux".to_string(),
            hostname: "testhost".to_string(),
        };

        let json = serde_json::to_string(&record).expect("serialize");
        let deserialized: ThreatAuditRecord = serde_json::from_str(&json).expect("deserialize");

        assert_eq!(deserialized.id, record.id);
        assert_eq!(deserialized.file_path, record.file_path);
        assert_eq!(deserialized.threat_name, record.threat_name);
        assert_eq!(deserialized.threat_level, record.threat_level);
        assert_eq!(deserialized.detection_type, record.detection_type);
        assert_eq!(deserialized.platform, record.platform);
        assert_eq!(deserialized.hostname, record.hostname);
        assert_eq!(deserialized.actions_taken.len(), 2);
        assert!(deserialized.actions_taken[0].success);
        assert!(!deserialized.actions_taken[1].success);
        assert_eq!(deserialized.actions_taken[1].error.as_deref(), Some("no such process"));
    }

    #[test]
    fn remediation_result_other_links_is_additive_json() {
        let plain = RemediationResult::success(RemediationAction::Deleted);
        let json = serde_json::to_value(&plain).expect("serialize");
        assert!(json.get("other_links").is_none(), "{json}");
        let old = r#"{"action":"Deleted","success":true,"error":null,
            "timestamp":"2026-01-01T00:00:00Z","requires_reboot":false}"#;
        let parsed: RemediationResult = serde_json::from_str(old).expect("old record");
        assert_eq!(parsed.other_links, None);
        let linked = RemediationResult::success(RemediationAction::Deleted).with_other_links(Some(2));
        let back: RemediationResult =
            serde_json::from_value(serde_json::to_value(&linked).expect("serialize")).expect("parse");
        assert_eq!(back.other_links, Some(2));
        assert_eq!(
            RemediationResult::success(RemediationAction::Deleted)
                .with_other_links(Some(0))
                .other_links,
            None
        );
    }

    #[test]
    fn persistence_type_variants_serialize() {
        let types = vec![
            PersistenceType::Crontab,
            PersistenceType::SystemdService,
            PersistenceType::LaunchAgent,
            PersistenceType::RegistryRun,
            PersistenceType::ShellRc,
        ];
        for pt in &types {
            let json = serde_json::to_string(pt).expect("serialize");
            let deserialized: PersistenceType = serde_json::from_str(&json).expect("deserialize");
            // Just verify roundtrip doesn't fail
            let json2 = serde_json::to_string(&deserialized).expect("re-serialize");
            assert_eq!(json, json2);
        }
    }
}
