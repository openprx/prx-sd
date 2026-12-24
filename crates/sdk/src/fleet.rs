//! Central fleet management protocol and local-autonomy client state (L1: C05–C08).
//!
//! Endpoints default to [`FleetConnectionMode::LocalAutonomous`]. Connecting to
//! a central control plane is strictly opt-in, outbound-only, tenant-isolated,
//! and enforces fail-closed identity, revocation, policy expiry, and RBAC rules.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Default-off endpoint operating mode.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FleetConnectionMode {
    /// Default: endpoint operates autonomously with local policy only.
    #[default]
    LocalAutonomous,
    /// Opt-in outbound management mode bound to one tenant and device identity.
    Managed {
        tenant_id: String,
        device_id: String,
        control_plane_url: String,
    },
}

/// Role-based access control roles for management operations (C08).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FleetRole {
    Viewer,
    PolicyEditor,
    Approver,
    Auditor,
    TenantAdmin,
}

/// Authenticated management actor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetActor {
    pub actor_id: String,
    pub tenant_id: String,
    pub role: FleetRole,
}

/// Action categories gated by RBAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FleetPermission {
    ReadDevices,
    ManageDevices,
    EditPolicy,
    ApproveRollout,
    ExportInvestigation,
    ManageRetentionAndBackup,
}

impl FleetRole {
    /// Whether this role is permitted to perform `perm`.
    #[must_use]
    pub const fn allows(self, perm: FleetPermission) -> bool {
        match self {
            Self::Viewer => matches!(perm, FleetPermission::ReadDevices),
            Self::PolicyEditor => matches!(perm, FleetPermission::ReadDevices | FleetPermission::EditPolicy),
            Self::Approver => matches!(perm, FleetPermission::ReadDevices | FleetPermission::ApproveRollout),
            Self::Auditor => matches!(
                perm,
                FleetPermission::ReadDevices | FleetPermission::ExportInvestigation
            ),
            Self::TenantAdmin => true,
        }
    }
}

/// Errors returned by [`FleetRegistry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FleetError {
    CrossTenantDenied {
        actor_tenant: String,
        target_tenant: String,
    },
    PermissionDenied {
        actor_id: String,
        role: FleetRole,
        permission: FleetPermission,
    },
    DeviceNotFound(String),
    DeviceRevoked(String),
    PolicyNotFound(u64),
    BatchNotFound(String),
    BatchIdConflict {
        batch_id: String,
        detail: String,
    },
    InvalidPolicy(String),
    BackupCorrupted(String),
}

impl std::fmt::Display for FleetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CrossTenantDenied {
                actor_tenant,
                target_tenant,
            } => write!(
                f,
                "cross-tenant access denied (actor tenant '{actor_tenant}', target tenant '{target_tenant}')"
            ),
            Self::PermissionDenied {
                actor_id,
                role,
                permission,
            } => write!(
                f,
                "permission denied for actor '{actor_id}' ({role:?}) on {permission:?}"
            ),
            Self::DeviceNotFound(id) => write!(f, "device not found: {id}"),
            Self::DeviceRevoked(id) => write!(f, "device is revoked: {id}"),
            Self::PolicyNotFound(v) => write!(f, "policy version not found: {v}"),
            Self::BatchNotFound(id) => write!(f, "rollout batch not found: {id}"),
            Self::BatchIdConflict { batch_id, detail } => {
                write!(f, "rollout batch id conflict for '{batch_id}': {detail}")
            }
            Self::InvalidPolicy(msg) => write!(f, "invalid policy: {msg}"),
            Self::BackupCorrupted(msg) => write!(f, "backup integrity check failed: {msg}"),
        }
    }
}

impl std::error::Error for FleetError {}

/// Lifecycle state of an enrolled endpoint (C05).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceStatus {
    Active,
    Revoked,
}

/// Pending explicit rollback assignment awaiting endpoint confirmation (R4-03).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRollbackAssignment {
    pub batch_id: String,
    pub assignment_id: String,
    pub target_version: u64,
    pub policy_epoch: u64,
    pub dispatched_at_unix: u64,
}

/// Reason a device was skipped during rollout expansion or rollback (R4-03).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceSkipReason {
    Superseded,
    OwnershipMismatch,
    AlreadyTerminal,
}

/// Per-device skip record attached to a rollout or rollback operation (R4-03).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedDevice {
    pub device_id: String,
    pub reason: DeviceSkipReason,
    pub current_batch_id: Option<String>,
    pub current_epoch: u64,
}

/// Snapshot of an eligible group device's ownership when a batch is created (R4-03).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaselineOwnership {
    pub active_batch_id: Option<String>,
    pub policy_epoch: u64,
}

/// Immutable creation fingerprint for idempotent batch creation (R4-02).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchCreationRequest {
    pub target_group: String,
    pub policy_version: u64,
    pub rollback_version: Option<u64>,
    pub max_failure_ratio_bps: u32,
    pub initial_canary_devices: BTreeSet<String>,
}

/// Outcome classification for an append-only ack timeline record (J5-02 / J5-03).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AckTimelineOutcome {
    Confirmed,
    HistoricalIgnored,
    DuplicateIgnored,
    Rejected,
}

/// Immutable timeline entry recording every device ack attempt without losing history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AckTimelineEntry {
    pub service_seq: u64,
    pub tenant_id: String,
    pub device_id: String,
    pub batch_id: String,
    pub assignment_id: Option<String>,
    pub policy_version: u64,
    pub policy_epoch: u64,
    pub seq: u64,
    pub state: AckState,
    pub outcome: AckTimelineOutcome,
    pub projection_written: bool,
    pub received_at_unix: u64,
    pub detail: Option<String>,
}

/// Endpoint identity and group membership record (C05).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub tenant_id: String,
    pub device_id: String,
    pub hostname: String,
    pub group_id: String,
    pub group_version: u64,
    pub status: DeviceStatus,
    pub enrolled_at_unix: u64,
    pub revoked_at_unix: Option<u64>,
    pub revocation_reason: Option<String>,
    pub effective_policy_version: Option<u64>,
    pub target_policy_version: Option<u64>,
    #[serde(default)]
    pub active_batch_id: Option<String>,
    #[serde(default)]
    pub active_assignment_id: Option<String>,
    #[serde(default)]
    pub policy_epoch: u64,
    #[serde(default)]
    pub pending_rollback: Option<PendingRollbackAssignment>,
}

/// Structured policy payload restricted to validated engine settings (C06).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredPolicy {
    pub max_file_size_bytes: u64,
    pub heuristic_threshold: u32,
    pub observe_only: bool,
    pub allowed_actions: Vec<String>,
}

impl StructuredPolicy {
    /// Validate policy bounds before accepting a revision.
    pub fn validate(&self) -> Result<(), FleetError> {
        if self.max_file_size_bytes == 0 {
            return Err(FleetError::InvalidPolicy("max_file_size_bytes must be > 0".to_string()));
        }
        if self.heuristic_threshold == 0 || self.heuristic_threshold > 100 {
            return Err(FleetError::InvalidPolicy(
                "heuristic_threshold must be in 1..=100".to_string(),
            ));
        }
        Ok(())
    }
}

/// Immutable versioned policy revision (C06).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRevision {
    pub tenant_id: String,
    pub version: u64,
    pub target_group: String,
    pub expected_prev_version: Option<u64>,
    pub rollback_version: Option<u64>,
    pub expires_at_unix: u64,
    pub created_by: String,
    pub created_at_unix: u64,
    pub policy: StructuredPolicy,
}

/// Per-device policy acknowledgement state (C06).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AckState {
    Dispatched,
    Received,
    Applied,
    Refused,
    TimedOut,
    RolledBack,
}

/// Receipt recorded for one `(tenant, device, batch, policy_version)` (C06).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevicePolicyAck {
    pub tenant_id: String,
    pub device_id: String,
    pub batch_id: String,
    pub policy_version: u64,
    pub seq: u64,
    pub state: AckState,
    pub updated_at_unix: u64,
    pub detail: Option<String>,
}

/// Rollout stage for a versioned policy batch (C06).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutStage {
    Canary,
    Expanded,
    PausedOnFailureThreshold,
    Completed,
    RolledBack,
}

/// Canary-to-fleet rollout batch with automatic failure-threshold pause (C06).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RolloutBatch {
    pub batch_id: String,
    pub tenant_id: String,
    pub target_group: String,
    pub policy_version: u64,
    pub rollback_version: Option<u64>,
    pub stage: RolloutStage,
    /// Failure threshold in basis points (e.g. `2000` = 20%).
    pub max_failure_ratio_bps: u32,
    pub canary_devices: BTreeSet<String>,
    pub target_devices: BTreeSet<String>,
    pub created_at_unix: u64,
    #[serde(default)]
    pub created_order: u64,
    #[serde(default)]
    pub creation_request: Option<BatchCreationRequest>,
    #[serde(default)]
    pub creation_fingerprint_sha256: Option<String>,
    /// Per-device policy epoch assigned when the device entered this batch.
    #[serde(default)]
    pub assigned_epochs: BTreeMap<String, u64>,
    /// Eligible non-canary group members' baseline ownership snapshotted at batch creation.
    #[serde(default)]
    pub eligible_baselines: BTreeMap<String, BaselineOwnership>,
    /// Devices explicitly skipped during expansion or rollback (e.g. superseded by a newer batch).
    #[serde(default)]
    pub skipped_devices: Vec<SkippedDevice>,
}

/// Outcome of computing an endpoint's effective policy during offline operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectivePolicyOutcome {
    Active(PolicyRevision),
    ExpiredFallbackToLocal { expired_version: u64 },
    RevokedFallbackToLocal,
    NoAssignedPolicy,
}

/// Endpoint telemetry or action event stored in the deduplicated timeline (C07).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetEvent {
    pub tenant_id: String,
    pub device_id: String,
    pub event_id: String,
    pub seq: u64,
    pub event_time_unix: u64,
    pub received_time_unix: u64,
    pub policy_version: Option<u64>,
    pub action: String,
    pub summary: String,
}

/// Result of ingesting an endpoint event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestOutcome {
    Accepted,
    DuplicateIgnored,
}

/// Query filter for investigation exports (C07).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigationQuery {
    pub device_id: Option<String>,
    pub policy_version: Option<u64>,
    pub action: Option<String>,
    pub from_event_time_unix: Option<u64>,
    pub to_event_time_unix: Option<u64>,
}

/// Exported investigation bundle with deterministic integrity digest (C07).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvestigationExport {
    pub tenant_id: String,
    pub exporter: String,
    pub exported_at_unix: u64,
    pub filters: InvestigationQuery,
    pub event_count: usize,
    pub events: Vec<FleetEvent>,
    pub change_history: Vec<AuditEntry>,
    pub digest_sha256: String,
}

/// Outcome of an audited management operation (C08).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Allowed,
    Denied,
}

/// Immutable management audit log entry (C05–C08).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_unix: u64,
    pub actor_id: String,
    pub actor_tenant: String,
    pub target_tenant: String,
    pub action: String,
    pub outcome: AuditOutcome,
    pub detail: String,
}

/// Data retention configuration (C08).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    pub event_ttl_secs: u64,
}

/// Serializable backup envelope with SHA-256 verification (C08).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetBackup {
    pub schema: String,
    pub created_at_unix: u64,
    pub payload_sha256: String,
    pub state_json: String,
}

/// Multi-tenant central management state machine covering C05, C06, C07, and C08.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FleetRegistry {
    next_device_seq: u64,
    next_audit_seq: u64,
    next_batch_seq: u64,
    next_service_seq: u64,
    devices: BTreeMap<(String, String), DeviceRecord>,
    policies: BTreeMap<(String, u64), PolicyRevision>,
    batches: BTreeMap<(String, String), RolloutBatch>,
    acks: BTreeMap<(String, String, String), DevicePolicyAck>,
    /// Deduplicated by `(tenant_id, device_id, event_id)`.
    events: BTreeMap<(String, String, String), FleetEvent>,
    audit_log: Vec<AuditEntry>,
    ack_history: Vec<AckTimelineEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FleetSnapshot {
    next_device_seq: u64,
    next_audit_seq: u64,
    #[serde(default)]
    next_batch_seq: u64,
    #[serde(default)]
    next_service_seq: u64,
    devices: Vec<DeviceRecord>,
    policies: Vec<PolicyRevision>,
    batches: Vec<RolloutBatch>,
    acks: Vec<DevicePolicyAck>,
    events: Vec<FleetEvent>,
    audit_log: Vec<AuditEntry>,
    #[serde(default)]
    ack_history: Vec<AckTimelineEntry>,
}

impl FleetRegistry {
    /// Create a fresh empty fleet registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn record_audit(
        &mut self,
        actor: &FleetActor,
        target_tenant: &str,
        action: &str,
        outcome: AuditOutcome,
        detail: String,
        now_unix: u64,
    ) {
        self.next_audit_seq = self.next_audit_seq.saturating_add(1);
        self.audit_log.push(AuditEntry {
            seq: self.next_audit_seq,
            timestamp_unix: now_unix,
            actor_id: actor.actor_id.clone(),
            actor_tenant: actor.tenant_id.clone(),
            target_tenant: target_tenant.to_string(),
            action: action.to_string(),
            outcome,
            detail,
        });
    }

    fn authorize(
        &mut self,
        actor: &FleetActor,
        target_tenant: &str,
        perm: FleetPermission,
        action: &str,
        now_unix: u64,
    ) -> Result<(), FleetError> {
        if actor.tenant_id != target_tenant {
            self.record_audit(
                actor,
                target_tenant,
                action,
                AuditOutcome::Denied,
                format!("cross-tenant access denied for {}", actor.tenant_id),
                now_unix,
            );
            return Err(FleetError::CrossTenantDenied {
                actor_tenant: actor.tenant_id.clone(),
                target_tenant: target_tenant.to_string(),
            });
        }
        if !actor.role.allows(perm) {
            self.record_audit(
                actor,
                target_tenant,
                action,
                AuditOutcome::Denied,
                format!("role {:?} lacks {:?}", actor.role, perm),
                now_unix,
            );
            return Err(FleetError::PermissionDenied {
                actor_id: actor.actor_id.clone(),
                role: actor.role,
                permission: perm,
            });
        }
        Ok(())
    }

    /// Enroll an endpoint under `tenant_id` and `group_id`. Every enrollment
    /// (including reinstalls) issues a fresh unique `device_id` (C05).
    pub fn enroll_device(
        &mut self,
        actor: &FleetActor,
        tenant_id: &str,
        group_id: &str,
        hostname: &str,
        now_unix: u64,
    ) -> Result<DeviceRecord, FleetError> {
        self.authorize(
            actor,
            tenant_id,
            FleetPermission::ManageDevices,
            "enroll_device",
            now_unix,
        )?;
        self.next_device_seq = self.next_device_seq.saturating_add(1);
        let device_id = format!("dev-{tenant_id}-{:06}", self.next_device_seq);
        let rec = DeviceRecord {
            tenant_id: tenant_id.to_string(),
            device_id: device_id.clone(),
            hostname: hostname.to_string(),
            group_id: group_id.to_string(),
            group_version: 1,
            status: DeviceStatus::Active,
            enrolled_at_unix: now_unix,
            revoked_at_unix: None,
            revocation_reason: None,
            effective_policy_version: None,
            target_policy_version: None,
            active_batch_id: None,
            active_assignment_id: None,
            policy_epoch: 0,
            pending_rollback: None,
        };
        self.devices
            .insert((tenant_id.to_string(), device_id.clone()), rec.clone());
        self.record_audit(
            actor,
            tenant_id,
            "enroll_device",
            AuditOutcome::Allowed,
            format!("enrolled {device_id} in group {group_id}"),
            now_unix,
        );
        Ok(rec)
    }

    /// Move an active device to another group, bumping `group_version` (C05).
    pub fn reassign_group(
        &mut self,
        actor: &FleetActor,
        tenant_id: &str,
        device_id: &str,
        new_group_id: &str,
        now_unix: u64,
    ) -> Result<DeviceRecord, FleetError> {
        self.authorize(
            actor,
            tenant_id,
            FleetPermission::ManageDevices,
            "reassign_group",
            now_unix,
        )?;
        let key = (tenant_id.to_string(), device_id.to_string());
        let rec = self
            .devices
            .get_mut(&key)
            .ok_or_else(|| FleetError::DeviceNotFound(device_id.to_string()))?;
        if rec.status == DeviceStatus::Revoked {
            return Err(FleetError::DeviceRevoked(device_id.to_string()));
        }
        rec.group_id = new_group_id.to_string();
        rec.group_version = rec.group_version.saturating_add(1);
        let updated = rec.clone();
        self.record_audit(
            actor,
            tenant_id,
            "reassign_group",
            AuditOutcome::Allowed,
            format!(
                "moved {device_id} to {new_group_id} (group_version={})",
                updated.group_version
            ),
            now_unix,
        );
        Ok(updated)
    }

    /// Revoke a device identity immediately so reconnects and new dispatches fail (C05).
    pub fn revoke_device(
        &mut self,
        actor: &FleetActor,
        tenant_id: &str,
        device_id: &str,
        reason: &str,
        now_unix: u64,
    ) -> Result<DeviceRecord, FleetError> {
        self.authorize(
            actor,
            tenant_id,
            FleetPermission::ManageDevices,
            "revoke_device",
            now_unix,
        )?;
        let key = (tenant_id.to_string(), device_id.to_string());
        let rec = self
            .devices
            .get_mut(&key)
            .ok_or_else(|| FleetError::DeviceNotFound(device_id.to_string()))?;
        rec.status = DeviceStatus::Revoked;
        rec.revoked_at_unix = Some(now_unix);
        rec.revocation_reason = Some(reason.to_string());
        let updated = rec.clone();
        self.record_audit(
            actor,
            tenant_id,
            "revoke_device",
            AuditOutcome::Allowed,
            format!("revoked {device_id}: {reason}"),
            now_unix,
        );
        Ok(updated)
    }

    /// List devices belonging strictly to `tenant_id` (C05).
    pub fn list_devices(
        &mut self,
        actor: &FleetActor,
        tenant_id: &str,
        now_unix: u64,
    ) -> Result<Vec<DeviceRecord>, FleetError> {
        self.authorize(actor, tenant_id, FleetPermission::ReadDevices, "list_devices", now_unix)?;
        Ok(self
            .devices
            .iter()
            .filter(|((t, _), _)| t == tenant_id)
            .map(|(_, d)| d.clone())
            .collect())
    }

    /// Verify device identity and revocation state on reconnect before accepting
    /// queued events or issuing policy updates (C05/C06).
    pub fn verify_reconnect(&self, tenant_id: &str, device_id: &str) -> Result<&DeviceRecord, FleetError> {
        let rec = self
            .devices
            .get(&(tenant_id.to_string(), device_id.to_string()))
            .ok_or_else(|| FleetError::DeviceNotFound(device_id.to_string()))?;
        if rec.status == DeviceStatus::Revoked {
            return Err(FleetError::DeviceRevoked(device_id.to_string()));
        }
        Ok(rec)
    }

    /// Publish an immutable structured policy revision (C06).
    #[allow(clippy::too_many_arguments)]
    pub fn create_policy_revision(
        &mut self,
        actor: &FleetActor,
        tenant_id: &str,
        version: u64,
        target_group: &str,
        expected_prev_version: Option<u64>,
        rollback_version: Option<u64>,
        expires_at_unix: u64,
        policy: StructuredPolicy,
        now_unix: u64,
    ) -> Result<PolicyRevision, FleetError> {
        self.authorize(
            actor,
            tenant_id,
            FleetPermission::EditPolicy,
            "create_policy_revision",
            now_unix,
        )?;
        policy.validate()?;
        if expires_at_unix <= now_unix {
            return Err(FleetError::InvalidPolicy(
                "expires_at_unix must be in the future".to_string(),
            ));
        }
        let key = (tenant_id.to_string(), version);
        if self.policies.contains_key(&key) {
            return Err(FleetError::InvalidPolicy(format!(
                "policy version {version} already exists (revisions are immutable)"
            )));
        }
        let rev = PolicyRevision {
            tenant_id: tenant_id.to_string(),
            version,
            target_group: target_group.to_string(),
            expected_prev_version,
            rollback_version,
            expires_at_unix,
            created_by: actor.actor_id.clone(),
            created_at_unix: now_unix,
            policy,
        };
        self.policies.insert(key, rev.clone());
        self.record_audit(
            actor,
            tenant_id,
            "create_policy_revision",
            AuditOutcome::Allowed,
            format!("published policy v{version} for group {target_group}"),
            now_unix,
        );
        Ok(rev)
    }

    fn batch_creation_fingerprint(tenant_id: &str, batch_id: &str, req: &BatchCreationRequest) -> String {
        let mut payload = format!(
            "v1|{tenant_id}|{batch_id}|{}|{}|{}|{}|",
            req.target_group,
            req.policy_version,
            req.rollback_version
                .map_or_else(|| "none".to_string(), |v| v.to_string()),
            req.max_failure_ratio_bps,
        );
        for dev in &req.initial_canary_devices {
            payload.push_str(dev);
            payload.push(',');
        }
        sha256_hex(payload.as_bytes())
    }

    fn effective_creation_request(batch: &RolloutBatch) -> BatchCreationRequest {
        batch.creation_request.clone().unwrap_or_else(|| BatchCreationRequest {
            target_group: batch.target_group.clone(),
            policy_version: batch.policy_version,
            rollback_version: batch.rollback_version,
            max_failure_ratio_bps: batch.max_failure_ratio_bps,
            initial_canary_devices: batch.canary_devices.clone(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn push_ack_history(
        &mut self,
        tenant_id: &str,
        device_id: &str,
        batch_id: &str,
        assignment_id: Option<String>,
        policy_version: u64,
        policy_epoch: u64,
        seq: u64,
        state: AckState,
        outcome: AckTimelineOutcome,
        projection_written: bool,
        received_at_unix: u64,
        detail: Option<String>,
    ) {
        self.next_service_seq = self.next_service_seq.saturating_add(1);
        self.ack_history.push(AckTimelineEntry {
            service_seq: self.next_service_seq,
            tenant_id: tenant_id.to_string(),
            device_id: device_id.to_string(),
            batch_id: batch_id.to_string(),
            assignment_id,
            policy_version,
            policy_epoch,
            seq,
            state,
            outcome,
            projection_written,
            received_at_unix,
            detail,
        });
    }

    /// Start a canary rollout batch for an existing policy revision (C06 / R4-02).
    ///
    /// Creation is idempotent per `(tenant_id, batch_id)`: an identical canonical
    /// request replays the stored batch without mutating devices, epochs, or acks,
    /// while a conflicting request for an existing `batch_id` is rejected atomically.
    #[allow(clippy::too_many_arguments)]
    pub fn start_canary_rollout(
        &mut self,
        actor: &FleetActor,
        tenant_id: &str,
        batch_id: &str,
        policy_version: u64,
        canary_devices: &[String],
        max_failure_ratio_bps: u32,
        now_unix: u64,
    ) -> Result<RolloutBatch, FleetError> {
        self.authorize(
            actor,
            tenant_id,
            FleetPermission::ApproveRollout,
            "start_canary_rollout",
            now_unix,
        )?;
        let rev = self
            .policies
            .get(&(tenant_id.to_string(), policy_version))
            .cloned()
            .ok_or(FleetError::PolicyNotFound(policy_version))?;

        // Validate every requested device before checking or mutating any state.
        let mut canary_set = BTreeSet::new();
        for dev_id in canary_devices {
            let dev = self.verify_reconnect(tenant_id, dev_id)?;
            if dev.group_id == rev.target_group {
                canary_set.insert(dev_id.clone());
            }
        }

        let creation_request = BatchCreationRequest {
            target_group: rev.target_group.clone(),
            policy_version,
            rollback_version: rev.rollback_version,
            max_failure_ratio_bps,
            initial_canary_devices: canary_set.clone(),
        };
        let fingerprint = Self::batch_creation_fingerprint(tenant_id, batch_id, &creation_request);

        // R4-02: check immutable creation record BEFORE writing any device.
        let batch_key = (tenant_id.to_string(), batch_id.to_string());
        if let Some(existing) = self.batches.get(&batch_key).cloned() {
            let stored_req = Self::effective_creation_request(&existing);
            let stored_fp = existing
                .creation_fingerprint_sha256
                .clone()
                .unwrap_or_else(|| Self::batch_creation_fingerprint(tenant_id, batch_id, &stored_req));
            if stored_req == creation_request && stored_fp == fingerprint {
                return Ok(existing);
            }
            self.record_audit(
                actor,
                tenant_id,
                "start_canary_rollout",
                AuditOutcome::Denied,
                format!("batch id conflict on {batch_id}: creation parameters differ from immutable record"),
                now_unix,
            );
            return Err(FleetError::BatchIdConflict {
                batch_id: batch_id.to_string(),
                detail: "existing batch_id has different immutable creation parameters".to_string(),
            });
        }

        // Snapshot eligible non-canary group members' baseline ownership at creation
        // time so subsequent expansion skips devices superseded by successor batches.
        let mut eligible_baselines = BTreeMap::new();
        let target_group = rev.target_group.as_str();
        for ((t, dev_id), dev) in &self.devices {
            if t == tenant_id
                && dev.group_id == target_group
                && dev.status == DeviceStatus::Active
                && !canary_set.contains(dev_id)
            {
                eligible_baselines.insert(
                    dev_id.clone(),
                    BaselineOwnership {
                        active_batch_id: dev.active_batch_id.clone(),
                        policy_epoch: dev.policy_epoch,
                    },
                );
            }
        }

        self.next_batch_seq = self.next_batch_seq.saturating_add(1);
        let created_order = self.next_batch_seq;
        let mut assigned_epochs = BTreeMap::new();

        for dev_id in &canary_set {
            if let Some(dev) = self.devices.get_mut(&(tenant_id.to_string(), dev_id.clone())) {
                dev.target_policy_version = Some(policy_version);
                dev.active_batch_id = Some(batch_id.to_string());
                dev.policy_epoch = dev.policy_epoch.saturating_add(1);
                dev.active_assignment_id = Some(format!("asgn-{tenant_id}-{batch_id}-e{}", dev.policy_epoch));
                dev.pending_rollback = None;
                assigned_epochs.insert(dev_id.clone(), dev.policy_epoch);
            }
            self.acks.insert(
                (tenant_id.to_string(), batch_id.to_string(), dev_id.clone()),
                DevicePolicyAck {
                    tenant_id: tenant_id.to_string(),
                    device_id: dev_id.clone(),
                    batch_id: batch_id.to_string(),
                    policy_version,
                    seq: 1,
                    state: AckState::Dispatched,
                    updated_at_unix: now_unix,
                    detail: None,
                },
            );
        }
        let batch = RolloutBatch {
            batch_id: batch_id.to_string(),
            tenant_id: tenant_id.to_string(),
            target_group: rev.target_group,
            policy_version,
            rollback_version: rev.rollback_version,
            stage: RolloutStage::Canary,
            max_failure_ratio_bps,
            canary_devices: canary_set.clone(),
            target_devices: canary_set,
            created_at_unix: now_unix,
            created_order,
            creation_request: Some(creation_request),
            creation_fingerprint_sha256: Some(fingerprint),
            assigned_epochs,
            eligible_baselines,
            skipped_devices: Vec::new(),
        };
        self.batches.insert(batch_key, batch.clone());
        self.record_audit(
            actor,
            tenant_id,
            "start_canary_rollout",
            AuditOutcome::Allowed,
            format!("started canary batch {batch_id} for policy v{policy_version}"),
            now_unix,
        );
        Ok(batch)
    }

    fn is_superseded_for_expansion(&self, tenant_id: &str, batch: &RolloutBatch, dev: &DeviceRecord) -> bool {
        if let Some(baseline) = batch.eligible_baselines.get(&dev.device_id) {
            if dev.active_batch_id != baseline.active_batch_id || dev.policy_epoch != baseline.policy_epoch {
                return true;
            }
        } else if let Some(active_id) = dev.active_batch_id.as_deref()
            && active_id != batch.batch_id
        {
            // Device was enrolled after batch creation or restored without baselines:
            // treat any successor batch (or any other active batch when created_order > 0)
            // as superseding.
            let active_order = self
                .batches
                .get(&(tenant_id.to_string(), active_id.to_string()))
                .map_or(u64::MAX, |b| b.created_order);
            if active_order >= batch.created_order {
                return true;
            }
        }
        if let Some(active_id) = dev.active_batch_id.as_deref()
            && active_id != batch.batch_id
            && let Some(active_batch) = self.batches.get(&(tenant_id.to_string(), active_id.to_string()))
            && active_batch.created_order > batch.created_order
        {
            return true;
        }
        false
    }

    /// Expand a healthy canary batch to all eligible active devices in the target group (C06 / R4-03).
    ///
    /// Devices that already transitioned to a successor rollout batch are skipped
    /// and recorded under `skipped_devices` with `DeviceSkipReason::Superseded`.
    pub fn expand_rollout(
        &mut self,
        actor: &FleetActor,
        tenant_id: &str,
        batch_id: &str,
        now_unix: u64,
    ) -> Result<RolloutBatch, FleetError> {
        self.authorize(
            actor,
            tenant_id,
            FleetPermission::ApproveRollout,
            "expand_rollout",
            now_unix,
        )?;
        let key = (tenant_id.to_string(), batch_id.to_string());
        let batch = self
            .batches
            .get(&key)
            .cloned()
            .ok_or_else(|| FleetError::BatchNotFound(batch_id.to_string()))?;
        match batch.stage {
            RolloutStage::PausedOnFailureThreshold => {
                return Err(FleetError::InvalidPolicy(
                    "cannot expand a rollout paused on failure threshold".to_string(),
                ));
            }
            RolloutStage::RolledBack => {
                return Err(FleetError::InvalidPolicy(
                    "cannot expand a rolled-back rollout batch; create a new batch instead".to_string(),
                ));
            }
            RolloutStage::Completed => {
                return Err(FleetError::InvalidPolicy(
                    "cannot expand an already completed rollout batch".to_string(),
                ));
            }
            RolloutStage::Canary | RolloutStage::Expanded => {}
        }
        let target_group = batch.target_group.as_str();
        let group_devices: Vec<DeviceRecord> = self
            .devices
            .iter()
            .filter(|((t, _), d)| t == tenant_id && d.group_id == target_group && d.status == DeviceStatus::Active)
            .map(|(_, d)| d.clone())
            .collect();

        let mut updated_batch = batch;
        let mut eligible_new = Vec::new();
        let mut skipped_now = Vec::new();
        for dev in group_devices {
            if updated_batch.target_devices.contains(&dev.device_id) {
                continue;
            }
            if self.is_superseded_for_expansion(tenant_id, &updated_batch, &dev) {
                skipped_now.push(SkippedDevice {
                    device_id: dev.device_id,
                    reason: DeviceSkipReason::Superseded,
                    current_batch_id: dev.active_batch_id,
                    current_epoch: dev.policy_epoch,
                });
                continue;
            }
            eligible_new.push(dev.device_id);
        }

        for dev_id in eligible_new {
            if updated_batch.target_devices.insert(dev_id.clone()) {
                if let Some(dev) = self.devices.get_mut(&(tenant_id.to_string(), dev_id.clone())) {
                    dev.target_policy_version = Some(updated_batch.policy_version);
                    dev.active_batch_id = Some(batch_id.to_string());
                    dev.policy_epoch = dev.policy_epoch.saturating_add(1);
                    dev.active_assignment_id = Some(format!("asgn-{tenant_id}-{batch_id}-e{}", dev.policy_epoch));
                    dev.pending_rollback = None;
                    updated_batch.assigned_epochs.insert(dev_id.clone(), dev.policy_epoch);
                }
                self.acks.insert(
                    (tenant_id.to_string(), batch_id.to_string(), dev_id.clone()),
                    DevicePolicyAck {
                        tenant_id: tenant_id.to_string(),
                        device_id: dev_id,
                        batch_id: batch_id.to_string(),
                        policy_version: updated_batch.policy_version,
                        seq: 1,
                        state: AckState::Dispatched,
                        updated_at_unix: now_unix,
                        detail: None,
                    },
                );
            }
        }
        for skip in skipped_now {
            if !updated_batch
                .skipped_devices
                .iter()
                .any(|s| s.device_id == skip.device_id && s.reason == skip.reason)
            {
                updated_batch.skipped_devices.push(skip);
            }
        }

        // Recompute completion immediately on expand (R2-06): if every target
        // device in this batch already confirmed Applied, finish directly in
        // Completed instead of stalling in Expanded.
        let all_applied = !updated_batch.target_devices.is_empty()
            && updated_batch.target_devices.iter().all(|dev_id| {
                self.acks
                    .get(&(tenant_id.to_string(), batch_id.to_string(), dev_id.clone()))
                    .is_some_and(|a| a.state == AckState::Applied)
            });
        updated_batch.stage = if all_applied {
            RolloutStage::Completed
        } else {
            RolloutStage::Expanded
        };
        self.batches.insert(key, updated_batch.clone());
        self.record_audit(
            actor,
            tenant_id,
            "expand_rollout",
            AuditOutcome::Allowed,
            format!(
                "expanded batch {batch_id} to {} active devices (skipped={})",
                updated_batch.target_devices.len(),
                updated_batch.skipped_devices.len(),
            ),
            now_unix,
        );
        Ok(updated_batch)
    }

    /// Record a per-device policy acknowledgement (C06 / R4-03 / J5-02 / J5-03).
    ///
    /// Stale versions, superseded batches, or duplicate/out-of-order sequence
    /// numbers are preserved in the append-only ack history without mutating
    /// current device projections. Explicit rollback assignments allow confirming
    /// the declared rollback policy version while preserving normal downgrade protection.
    #[allow(clippy::too_many_arguments)]
    pub fn record_device_ack(
        &mut self,
        tenant_id: &str,
        device_id: &str,
        batch_id: &str,
        policy_version: u64,
        seq: u64,
        state: AckState,
        detail: Option<String>,
        now_unix: u64,
    ) -> Result<bool, FleetError> {
        let dev_snapshot = self.verify_reconnect(tenant_id, device_id)?.clone();
        let batch_key = (tenant_id.to_string(), batch_id.to_string());
        let Some(batch_snapshot) = self.batches.get(&batch_key).cloned() else {
            return Err(FleetError::BatchNotFound(batch_id.to_string()));
        };

        let matching_pending_rollback = dev_snapshot
            .pending_rollback
            .as_ref()
            .filter(|rb| rb.batch_id == batch_id && rb.target_version == policy_version)
            .cloned();

        if !batch_snapshot.target_devices.contains(device_id) {
            self.push_ack_history(
                tenant_id,
                device_id,
                batch_id,
                dev_snapshot.active_assignment_id.clone(),
                policy_version,
                dev_snapshot.policy_epoch,
                seq,
                state,
                AckTimelineOutcome::Rejected,
                false,
                now_unix,
                Some("device is not a target of batch".to_string()),
            );
            return Ok(false);
        }

        // A rolled-back batch only accepts confirmation for its explicit pending
        // rollback assignment (never late forward Applied/Received receipts).
        let is_valid_rollback_confirmation =
            matching_pending_rollback.is_some() && matches!(state, AckState::RolledBack | AckState::Applied);
        if batch_snapshot.stage == RolloutStage::RolledBack && !is_valid_rollback_confirmation {
            self.push_ack_history(
                tenant_id,
                device_id,
                batch_id,
                dev_snapshot.active_assignment_id.clone(),
                policy_version,
                dev_snapshot.policy_epoch,
                seq,
                state,
                AckTimelineOutcome::HistoricalIgnored,
                false,
                now_unix,
                Some("batch is rolled back; forward or mismatched receipt ignored".to_string()),
            );
            return Ok(false);
        }

        let ack_key = (tenant_id.to_string(), batch_id.to_string(), device_id.to_string());
        if let Some(existing) = self.acks.get(&ack_key) {
            if existing.state == AckState::RolledBack {
                self.push_ack_history(
                    tenant_id,
                    device_id,
                    batch_id,
                    dev_snapshot.active_assignment_id.clone(),
                    policy_version,
                    dev_snapshot.policy_epoch,
                    seq,
                    state,
                    AckTimelineOutcome::HistoricalIgnored,
                    false,
                    now_unix,
                    Some("rollback already confirmed".to_string()),
                );
                return Ok(false);
            }
            if (!is_valid_rollback_confirmation && policy_version < existing.policy_version)
                || (policy_version == existing.policy_version && seq <= existing.seq)
                || (is_valid_rollback_confirmation && seq <= existing.seq)
            {
                let outcome = if policy_version == existing.policy_version && seq == existing.seq {
                    AckTimelineOutcome::DuplicateIgnored
                } else {
                    AckTimelineOutcome::HistoricalIgnored
                };
                self.push_ack_history(
                    tenant_id,
                    device_id,
                    batch_id,
                    dev_snapshot.active_assignment_id.clone(),
                    policy_version,
                    dev_snapshot.policy_epoch,
                    seq,
                    state,
                    outcome,
                    false,
                    now_unix,
                    Some("stale or duplicate ack sequence".to_string()),
                );
                return Ok(false);
            }
        }

        // Ownership & target version checks (R3-02 / R4-03).
        if dev_snapshot.active_batch_id.as_deref() != Some(batch_id) {
            self.push_ack_history(
                tenant_id,
                device_id,
                batch_id,
                dev_snapshot.active_assignment_id.clone(),
                policy_version,
                dev_snapshot.policy_epoch,
                seq,
                state,
                AckTimelineOutcome::HistoricalIgnored,
                false,
                now_unix,
                Some("receipt belongs to non-active batch".to_string()),
            );
            return Ok(false);
        }
        if let Some(target) = dev_snapshot.target_policy_version
            && policy_version != target
            && matches!(state, AckState::Applied | AckState::RolledBack)
        {
            self.push_ack_history(
                tenant_id,
                device_id,
                batch_id,
                dev_snapshot.active_assignment_id.clone(),
                policy_version,
                dev_snapshot.policy_epoch,
                seq,
                state,
                AckTimelineOutcome::HistoricalIgnored,
                false,
                now_unix,
                Some("policy version does not match current target".to_string()),
            );
            return Ok(false);
        }
        if !is_valid_rollback_confirmation
            && let Some(eff) = dev_snapshot.effective_policy_version
            && policy_version < eff
        {
            self.push_ack_history(
                tenant_id,
                device_id,
                batch_id,
                dev_snapshot.active_assignment_id.clone(),
                policy_version,
                dev_snapshot.policy_epoch,
                seq,
                state,
                AckTimelineOutcome::Rejected,
                false,
                now_unix,
                Some("downgrade rejected outside explicit rollback assignment".to_string()),
            );
            return Ok(false);
        }

        let effective_state = if is_valid_rollback_confirmation {
            AckState::RolledBack
        } else {
            state
        };

        let assignment_id = matching_pending_rollback
            .as_ref()
            .map(|rb| rb.assignment_id.clone())
            .or_else(|| dev_snapshot.active_assignment_id.clone());

        if let Some(dev) = self.devices.get_mut(&(tenant_id.to_string(), device_id.to_string())) {
            if is_valid_rollback_confirmation {
                dev.effective_policy_version = Some(policy_version);
                dev.pending_rollback = None;
                dev.active_batch_id = None;
                dev.active_assignment_id = None;
            } else if effective_state == AckState::Applied {
                dev.effective_policy_version = Some(policy_version);
            }
        }

        self.acks.insert(
            ack_key,
            DevicePolicyAck {
                tenant_id: tenant_id.to_string(),
                device_id: device_id.to_string(),
                batch_id: batch_id.to_string(),
                policy_version,
                seq,
                state: effective_state,
                updated_at_unix: now_unix,
                detail: detail.clone(),
            },
        );
        self.push_ack_history(
            tenant_id,
            device_id,
            batch_id,
            assignment_id,
            policy_version,
            dev_snapshot.policy_epoch,
            seq,
            effective_state,
            AckTimelineOutcome::Confirmed,
            true,
            now_unix,
            detail,
        );

        // Evaluate auto-pause failure threshold on non-rolled-back batches.
        if let Some(batch) = self.batches.get_mut(&batch_key)
            && batch.stage != RolloutStage::RolledBack
        {
            let total = batch.target_devices.len();
            let failures = batch
                .target_devices
                .iter()
                .filter(|dev_id| {
                    self.acks
                        .get(&(tenant_id.to_string(), batch_id.to_string(), (*dev_id).clone()))
                        .is_some_and(|a| matches!(a.state, AckState::Refused | AckState::TimedOut))
                })
                .count();
            if let Some(ratio_bps) = failures.saturating_mul(10_000).checked_div(total) {
                if ratio_bps > usize::try_from(batch.max_failure_ratio_bps).unwrap_or(usize::MAX) {
                    batch.stage = RolloutStage::PausedOnFailureThreshold;
                } else {
                    let all_applied = batch.target_devices.iter().all(|dev_id| {
                        self.acks
                            .get(&(tenant_id.to_string(), batch_id.to_string(), (*dev_id).clone()))
                            .is_some_and(|a| a.state == AckState::Applied)
                    });
                    if all_applied && batch.stage == RolloutStage::Expanded {
                        batch.stage = RolloutStage::Completed;
                    }
                }
            }
        }
        Ok(true)
    }

    /// Roll back a rollout batch to its declared rollback policy version (C06 / R4-03).
    ///
    /// - Re-running rollback on an already `RolledBack` batch is an idempotent
    ///   terminal readback with zero device/epoch/ack mutations.
    /// - Devices that already moved to a successor batch are skipped with
    ///   `DeviceSkipReason::Superseded` and remain untouched.
    /// - Devices still owned by this batch receive a new rollback assignment
    ///   (`target_policy_version = rollback_ver`, `policy_epoch += 1`, pending ack)
    ///   while preserving `effective_policy_version` until the endpoint confirms.
    pub fn rollback_batch(
        &mut self,
        actor: &FleetActor,
        tenant_id: &str,
        batch_id: &str,
        now_unix: u64,
    ) -> Result<RolloutBatch, FleetError> {
        self.authorize(
            actor,
            tenant_id,
            FleetPermission::ApproveRollout,
            "rollback_batch",
            now_unix,
        )?;
        let key = (tenant_id.to_string(), batch_id.to_string());
        let existing = self
            .batches
            .get(&key)
            .cloned()
            .ok_or_else(|| FleetError::BatchNotFound(batch_id.to_string()))?;

        // F5-05: closed/terminal rollback retry produces zero mutations.
        if existing.stage == RolloutStage::RolledBack {
            return Ok(existing);
        }

        let rollback_ver = existing
            .rollback_version
            .ok_or_else(|| FleetError::InvalidPolicy(format!("batch {batch_id} has no rollback_version")))?;

        let mut updated = existing;
        updated.stage = RolloutStage::RolledBack;
        let targets: Vec<String> = updated.target_devices.iter().cloned().collect();
        let mut rolled_count = 0usize;
        let mut skipped_count = 0usize;

        for dev_id in targets {
            let dev_key = (tenant_id.to_string(), dev_id.clone());
            let Some(dev) = self.devices.get_mut(&dev_key) else {
                continue;
            };
            let expected_epoch = updated.assigned_epochs.get(&dev_id).copied();
            let owned_by_batch = dev.active_batch_id.as_deref() == Some(batch_id)
                && expected_epoch.is_none_or(|ep| dev.policy_epoch == ep);
            if !owned_by_batch {
                skipped_count = skipped_count.saturating_add(1);
                let skip = SkippedDevice {
                    device_id: dev_id,
                    reason: DeviceSkipReason::Superseded,
                    current_batch_id: dev.active_batch_id.clone(),
                    current_epoch: dev.policy_epoch,
                };
                if !updated
                    .skipped_devices
                    .iter()
                    .any(|s| s.device_id == skip.device_id && s.reason == skip.reason)
                {
                    updated.skipped_devices.push(skip);
                }
                continue;
            }

            rolled_count = rolled_count.saturating_add(1);
            dev.policy_epoch = dev.policy_epoch.saturating_add(1);
            let rb_assignment_id = format!("rb-{tenant_id}-{batch_id}-e{}", dev.policy_epoch);
            dev.target_policy_version = Some(rollback_ver);
            // F5-04: preserve last confirmed `effective_policy_version` until device
            // confirms this explicit rollback assignment.
            dev.active_batch_id = Some(batch_id.to_string());
            dev.active_assignment_id = Some(rb_assignment_id.clone());
            dev.pending_rollback = Some(PendingRollbackAssignment {
                batch_id: batch_id.to_string(),
                assignment_id: rb_assignment_id,
                target_version: rollback_ver,
                policy_epoch: dev.policy_epoch,
                dispatched_at_unix: now_unix,
            });

            let ack_key = (tenant_id.to_string(), batch_id.to_string(), dev_id.clone());
            let next_seq = self.acks.get(&ack_key).map_or(1, |a| a.seq.saturating_add(1));
            self.acks.insert(
                ack_key,
                DevicePolicyAck {
                    tenant_id: tenant_id.to_string(),
                    device_id: dev_id,
                    batch_id: batch_id.to_string(),
                    policy_version: rollback_ver,
                    seq: next_seq,
                    state: AckState::Dispatched,
                    updated_at_unix: now_unix,
                    detail: Some("rollback dispatched; pending device ack".to_string()),
                },
            );
        }

        self.batches.insert(key, updated.clone());
        self.record_audit(
            actor,
            tenant_id,
            "rollback_batch",
            AuditOutcome::Allowed,
            format!(
                "rolled back batch {batch_id} to policy v{rollback_ver} (dispatched={rolled_count}, skipped={skipped_count})"
            ),
            now_unix,
        );
        Ok(updated)
    }

    /// Evaluate the active policy for an endpoint while offline, enforcing
    /// revocation and policy expiration (C06).
    #[must_use]
    pub fn effective_policy_for_device(
        &self,
        tenant_id: &str,
        device_id: &str,
        now_unix: u64,
    ) -> EffectivePolicyOutcome {
        let Some(dev) = self.devices.get(&(tenant_id.to_string(), device_id.to_string())) else {
            return EffectivePolicyOutcome::NoAssignedPolicy;
        };
        if dev.status == DeviceStatus::Revoked {
            return EffectivePolicyOutcome::RevokedFallbackToLocal;
        }
        let Some(ver) = dev.effective_policy_version else {
            return EffectivePolicyOutcome::NoAssignedPolicy;
        };
        let Some(rev) = self.policies.get(&(tenant_id.to_string(), ver)) else {
            return EffectivePolicyOutcome::NoAssignedPolicy;
        };
        if now_unix >= rev.expires_at_unix {
            return EffectivePolicyOutcome::ExpiredFallbackToLocal { expired_version: ver };
        }
        EffectivePolicyOutcome::Active(rev.clone())
    }

    /// Ingest an endpoint event with deduplication by `(tenant_id, device_id, event_id)` (C07).
    pub fn ingest_event(&mut self, event: FleetEvent) -> Result<IngestOutcome, FleetError> {
        let _ = self.verify_reconnect(&event.tenant_id, &event.device_id)?;
        let key = (event.tenant_id.clone(), event.device_id.clone(), event.event_id.clone());
        if self.events.contains_key(&key) {
            return Ok(IngestOutcome::DuplicateIgnored);
        }
        self.events.insert(key, event);
        Ok(IngestOutcome::Accepted)
    }

    /// Query deduplicated events and export a verifiable investigation bundle (C07).
    pub fn export_investigation(
        &mut self,
        actor: &FleetActor,
        tenant_id: &str,
        query: &InvestigationQuery,
        now_unix: u64,
    ) -> Result<InvestigationExport, FleetError> {
        self.authorize(
            actor,
            tenant_id,
            FleetPermission::ExportInvestigation,
            "export_investigation",
            now_unix,
        )?;
        let mut events: Vec<FleetEvent> = self
            .events
            .iter()
            .filter(|((t, _, _), ev)| {
                if t != tenant_id {
                    return false;
                }
                if let Some(ref dev) = query.device_id
                    && ev.device_id != *dev
                {
                    return false;
                }
                if let Some(pv) = query.policy_version
                    && ev.policy_version != Some(pv)
                {
                    return false;
                }
                if let Some(ref act) = query.action
                    && ev.action != *act
                {
                    return false;
                }
                if let Some(from) = query.from_event_time_unix
                    && ev.event_time_unix < from
                {
                    return false;
                }
                if let Some(to) = query.to_event_time_unix
                    && ev.event_time_unix > to
                {
                    return false;
                }
                true
            })
            .map(|(_, ev)| ev.clone())
            .collect();
        events.sort_by_key(|e| (e.event_time_unix, e.received_time_unix, e.seq, e.event_id.clone()));

        let change_history: Vec<AuditEntry> = self
            .audit_log
            .iter()
            .filter(|a| a.target_tenant == tenant_id)
            .cloned()
            .collect();

        let digest_input = serde_json::to_vec(&(&events, &change_history, query))
            .map_err(|e| FleetError::BackupCorrupted(format!("investigation serialization failed: {e}")))?;
        let digest_sha256 = sha256_hex(&digest_input);

        self.record_audit(
            actor,
            tenant_id,
            "export_investigation",
            AuditOutcome::Allowed,
            format!("exported {} events (digest={digest_sha256})", events.len()),
            now_unix,
        );

        Ok(InvestigationExport {
            tenant_id: tenant_id.to_string(),
            exporter: actor.actor_id.clone(),
            exported_at_unix: now_unix,
            filters: query.clone(),
            event_count: events.len(),
            events,
            change_history,
            digest_sha256,
        })
    }

    /// Enforce event retention TTL for one tenant (C08).
    pub fn apply_retention(
        &mut self,
        actor: &FleetActor,
        tenant_id: &str,
        policy: RetentionPolicy,
        now_unix: u64,
    ) -> Result<usize, FleetError> {
        self.authorize(
            actor,
            tenant_id,
            FleetPermission::ManageRetentionAndBackup,
            "apply_retention",
            now_unix,
        )?;
        let cutoff = now_unix.saturating_sub(policy.event_ttl_secs);
        let before = self.events.len();
        self.events
            .retain(|(t, _, _), ev| t != tenant_id || ev.received_time_unix >= cutoff);
        let removed = before.saturating_sub(self.events.len());
        self.record_audit(
            actor,
            tenant_id,
            "apply_retention",
            AuditOutcome::Allowed,
            format!("pruned {removed} expired events older than {cutoff}"),
            now_unix,
        );
        Ok(removed)
    }

    /// Export a full SHA-256-verified backup of the fleet registry (C08).
    pub fn export_backup(
        &mut self,
        actor: &FleetActor,
        tenant_id: &str,
        now_unix: u64,
    ) -> Result<FleetBackup, FleetError> {
        self.authorize(
            actor,
            tenant_id,
            FleetPermission::ManageRetentionAndBackup,
            "export_backup",
            now_unix,
        )?;
        let snapshot = FleetSnapshot {
            next_device_seq: self.next_device_seq,
            next_audit_seq: self.next_audit_seq,
            next_batch_seq: self.next_batch_seq,
            next_service_seq: self.next_service_seq,
            devices: self.devices.values().cloned().collect(),
            policies: self.policies.values().cloned().collect(),
            batches: self.batches.values().cloned().collect(),
            acks: self.acks.values().cloned().collect(),
            events: self.events.values().cloned().collect(),
            audit_log: self.audit_log.clone(),
            ack_history: self.ack_history.clone(),
        };
        let state_json = serde_json::to_string(&snapshot).map_err(|e| FleetError::BackupCorrupted(e.to_string()))?;
        let payload_sha256 = sha256_hex(state_json.as_bytes());
        Ok(FleetBackup {
            schema: "sd.fleet-backup/1".to_string(),
            created_at_unix: now_unix,
            payload_sha256,
            state_json,
        })
    }

    /// Restore a [`FleetRegistry`] from a [`FleetBackup`], failing closed on any
    /// digest mismatch or schema error (C08).
    pub fn restore_backup(backup: &FleetBackup) -> Result<Self, FleetError> {
        if backup.schema != "sd.fleet-backup/1" {
            return Err(FleetError::BackupCorrupted(format!(
                "unsupported schema: {}",
                backup.schema
            )));
        }
        let actual = sha256_hex(backup.state_json.as_bytes());
        if actual != backup.payload_sha256 {
            return Err(FleetError::BackupCorrupted(format!(
                "sha256 mismatch (expected {}, got {actual})",
                backup.payload_sha256
            )));
        }
        let snapshot: FleetSnapshot =
            serde_json::from_str(&backup.state_json).map_err(|e| FleetError::BackupCorrupted(e.to_string()))?;
        let mut reg = Self {
            next_device_seq: snapshot.next_device_seq,
            next_audit_seq: snapshot.next_audit_seq,
            next_batch_seq: snapshot.next_batch_seq,
            next_service_seq: snapshot.next_service_seq,
            devices: BTreeMap::new(),
            policies: BTreeMap::new(),
            batches: BTreeMap::new(),
            acks: BTreeMap::new(),
            events: BTreeMap::new(),
            audit_log: snapshot.audit_log,
            ack_history: snapshot.ack_history,
        };
        for d in snapshot.devices {
            reg.devices.insert((d.tenant_id.clone(), d.device_id.clone()), d);
        }
        for p in snapshot.policies {
            reg.policies.insert((p.tenant_id.clone(), p.version), p);
        }
        for b in snapshot.batches {
            reg.batches.insert((b.tenant_id.clone(), b.batch_id.clone()), b);
        }
        for a in snapshot.acks {
            reg.acks
                .insert((a.tenant_id.clone(), a.batch_id.clone(), a.device_id.clone()), a);
        }
        for e in snapshot.events {
            reg.events
                .insert((e.tenant_id.clone(), e.device_id.clone(), e.event_id.clone()), e);
        }
        Ok(reg)
    }

    /// Read-only view of a rollout batch for inspection.
    #[must_use]
    pub fn batch(&self, tenant_id: &str, batch_id: &str) -> Option<&RolloutBatch> {
        self.batches.get(&(tenant_id.to_string(), batch_id.to_string()))
    }

    /// Read-only view of all recorded audit entries.
    #[must_use]
    pub fn audit_log(&self) -> &[AuditEntry] {
        &self.audit_log
    }

    /// Read-only tenant-isolated operation history for a rollout batch or device (UX04 / J5-01..J5-03).
    ///
    /// Performs zero state mutations; cross-tenant callers receive `CrossTenantDenied`
    /// with no foreign data exposed.
    pub fn operation_history(
        &self,
        actor: &FleetActor,
        tenant_id: &str,
        operation_id: &str,
        after_service_seq: Option<u64>,
        limit: Option<usize>,
    ) -> Result<Vec<AckTimelineEntry>, FleetError> {
        if actor.tenant_id != tenant_id {
            return Err(FleetError::CrossTenantDenied {
                actor_tenant: actor.tenant_id.clone(),
                target_tenant: tenant_id.to_string(),
            });
        }
        if !actor.role.allows(FleetPermission::ReadDevices) {
            return Err(FleetError::PermissionDenied {
                actor_id: actor.actor_id.clone(),
                role: actor.role,
                permission: FleetPermission::ReadDevices,
            });
        }
        let cursor = after_service_seq.unwrap_or(0);
        let mut rows: Vec<AckTimelineEntry> = self
            .ack_history
            .iter()
            .filter(|e| {
                e.tenant_id == tenant_id
                    && e.service_seq > cursor
                    && (e.batch_id == operation_id || e.device_id == operation_id)
            })
            .cloned()
            .collect();
        rows.sort_by_key(|e| e.service_seq);
        if let Some(max) = limit {
            rows.truncate(max);
        }
        Ok(rows)
    }

    /// Read-only view of all recorded ack timeline entries for a tenant.
    #[must_use]
    pub fn ack_history_for_tenant(&self, tenant_id: &str) -> Vec<&AckTimelineEntry> {
        self.ack_history.iter().filter(|e| e.tenant_id == tenant_id).collect()
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn admin(tenant: &str) -> FleetActor {
        FleetActor {
            actor_id: format!("admin-{tenant}"),
            tenant_id: tenant.to_string(),
            role: FleetRole::TenantAdmin,
        }
    }

    fn sample_policy(max_bytes: u64) -> StructuredPolicy {
        StructuredPolicy {
            max_file_size_bytes: max_bytes,
            heuristic_threshold: 60,
            observe_only: false,
            allowed_actions: vec!["quarantine".to_string(), "alert".to_string()],
        }
    }

    #[test]
    fn c05_enrollment_revocation_reinstall_and_cross_tenant_isolation() {
        let mut reg = FleetRegistry::new();
        assert_eq!(FleetConnectionMode::default(), FleetConnectionMode::LocalAutonomous);

        let a_admin = admin("tenant-a");
        let b_admin = admin("tenant-b");

        let d1 = reg
            .enroll_device(&a_admin, "tenant-a", "prod", "host-1", 100)
            .expect("enroll d1");
        let d1_reinstall = reg
            .enroll_device(&a_admin, "tenant-a", "prod", "host-1", 101)
            .expect("reinstall gets new device id");
        assert_ne!(d1.device_id, d1_reinstall.device_id);

        let moved = reg
            .reassign_group(&a_admin, "tenant-a", &d1.device_id, "canary", 102)
            .expect("reassign group");
        assert_eq!(moved.group_version, 2);

        // Cross-tenant read and write must both fail and leave an audit trail.
        let cross_list = reg.list_devices(&b_admin, "tenant-a", 103);
        assert!(matches!(cross_list, Err(FleetError::CrossTenantDenied { .. })));
        let cross_revoke = reg.revoke_device(&b_admin, "tenant-a", &d1.device_id, "nope", 104);
        assert!(matches!(cross_revoke, Err(FleetError::CrossTenantDenied { .. })));
        assert!(
            reg.audit_log()
                .iter()
                .filter(|a| a.outcome == AuditOutcome::Denied)
                .count()
                >= 2
        );

        // Revocation immediately blocks reconnect.
        reg.revoke_device(&a_admin, "tenant-a", &d1.device_id, "retired", 105)
            .expect("revoke");
        assert!(matches!(
            reg.verify_reconnect("tenant-a", &d1.device_id),
            Err(FleetError::DeviceRevoked(_))
        ));
    }

    #[test]
    fn c06_canary_rollout_stale_ack_rejection_offline_expiry_and_rollback() {
        let mut reg = FleetRegistry::new();
        let a_admin = admin("tenant-a");
        let d1 = reg.enroll_device(&a_admin, "tenant-a", "srv", "h1", 10).expect("d1");
        let d2 = reg.enroll_device(&a_admin, "tenant-a", "srv", "h2", 10).expect("d2");

        reg.create_policy_revision(
            &a_admin,
            "tenant-a",
            1,
            "srv",
            None,
            None,
            1000,
            sample_policy(1024),
            20,
        )
        .expect("v1");
        reg.create_policy_revision(
            &a_admin,
            "tenant-a",
            2,
            "srv",
            Some(1),
            Some(1),
            500,
            sample_policy(2048),
            30,
        )
        .expect("v2");

        // Start canary on d1 with 20% failure threshold.
        reg.start_canary_rollout(
            &a_admin,
            "tenant-a",
            "b1",
            2,
            std::slice::from_ref(&d1.device_id),
            2000,
            35,
        )
        .expect("canary");
        assert!(
            reg.record_device_ack("tenant-a", &d1.device_id, "b1", 2, 2, AckState::Applied, None, 36)
                .expect("apply")
        );

        // Stale ack (lower seq or lower version) must be rejected without overwriting state.
        assert!(
            !reg.record_device_ack("tenant-a", &d1.device_id, "b1", 2, 1, AckState::Refused, None, 37)
                .expect("stale seq ignored")
        );
        assert!(
            !reg.record_device_ack("tenant-a", &d1.device_id, "b1", 1, 99, AckState::Applied, None, 38)
                .expect("stale version ignored")
        );

        // Offline active before expiry, falls back to local after expiry.
        assert!(matches!(
            reg.effective_policy_for_device("tenant-a", &d1.device_id, 400),
            EffectivePolicyOutcome::Active(rev) if rev.version == 2
        ));
        assert_eq!(
            reg.effective_policy_for_device("tenant-a", &d1.device_id, 500),
            EffectivePolicyOutcome::ExpiredFallbackToLocal { expired_version: 2 }
        );

        // Expand to d2; d2 refuses -> 50% failure > 20% threshold -> auto-pause.
        reg.expand_rollout(&a_admin, "tenant-a", "b1", 40).expect("expand");
        reg.record_device_ack(
            "tenant-a",
            &d2.device_id,
            "b1",
            2,
            2,
            AckState::Refused,
            Some("unsupported".to_string()),
            41,
        )
        .expect("refuse");
        assert_eq!(
            reg.batch("tenant-a", "b1").expect("batch").stage,
            RolloutStage::PausedOnFailureThreshold
        );

        // Rollback dispatches v1 target while preserving last confirmed v2 until device ack (F5-04).
        let rolled = reg.rollback_batch(&a_admin, "tenant-a", "b1", 42).expect("rollback");
        assert_eq!(rolled.stage, RolloutStage::RolledBack);
        assert_eq!(
            reg.verify_reconnect("tenant-a", &d1.device_id)
                .expect("d1")
                .target_policy_version,
            Some(1)
        );
        assert!(matches!(
            reg.effective_policy_for_device("tenant-a", &d1.device_id, 45),
            EffectivePolicyOutcome::Active(rev) if rev.version == 2
        ));
        // Once d1 confirms the explicit rollback assignment, effective policy moves to v1.
        assert!(
            reg.record_device_ack("tenant-a", &d1.device_id, "b1", 1, 4, AckState::RolledBack, None, 46)
                .expect("confirm rollback")
        );
        assert!(matches!(
            reg.effective_policy_for_device("tenant-a", &d1.device_id, 47),
            EffectivePolicyOutcome::Active(rev) if rev.version == 1
        ));
    }

    #[test]
    fn c07_and_c08_100_endpoint_pilot_rbac_dedup_retention_and_backup_restore() {
        let mut reg = FleetRegistry::new();
        let a_admin = admin("tenant-a");
        let b_admin = admin("tenant-b");
        let a_viewer = FleetActor {
            actor_id: "viewer-a".to_string(),
            tenant_id: "tenant-a".to_string(),
            role: FleetRole::Viewer,
        };
        let a_auditor = FleetActor {
            actor_id: "auditor-a".to_string(),
            tenant_id: "tenant-a".to_string(),
            role: FleetRole::Auditor,
        };

        // Viewer cannot edit policy or enroll devices.
        assert!(matches!(
            reg.enroll_device(&a_viewer, "tenant-a", "g1", "denied", 1),
            Err(FleetError::PermissionDenied { .. })
        ));

        // Enroll 100 endpoints across 2 tenants (80 in tenant-a, 20 in tenant-b).
        let mut tenant_a_ids = Vec::new();
        for i in 0..80 {
            let dev = reg
                .enroll_device(&a_admin, "tenant-a", "fleet-prod", &format!("a-node-{i:03}"), 100)
                .expect("enroll a");
            tenant_a_ids.push(dev.device_id);
        }
        for i in 0..20 {
            reg.enroll_device(&b_admin, "tenant-b", "fleet-prod", &format!("b-node-{i:03}"), 100)
                .expect("enroll b");
        }
        assert_eq!(reg.list_devices(&a_viewer, "tenant-a", 101).expect("list a").len(), 80);
        assert_eq!(reg.list_devices(&b_admin, "tenant-b", 101).expect("list b").len(), 20);

        // Canary rollout to 5 devices, then expand to all 80 in tenant-a.
        reg.create_policy_revision(
            &a_admin,
            "tenant-a",
            10,
            "fleet-prod",
            None,
            None,
            10_000,
            sample_policy(4096),
            110,
        )
        .expect("v10");
        let canary = &tenant_a_ids[0..5];
        reg.start_canary_rollout(&a_admin, "tenant-a", "pilot-10", 10, canary, 500, 120)
            .expect("canary");
        for id in canary {
            reg.record_device_ack("tenant-a", id, "pilot-10", 10, 2, AckState::Applied, None, 125)
                .expect("canary ack");
        }
        let expanded = reg
            .expand_rollout(&a_admin, "tenant-a", "pilot-10", 130)
            .expect("expand");
        assert_eq!(expanded.target_devices.len(), 80);
        for id in &tenant_a_ids[5..] {
            reg.record_device_ack("tenant-a", id, "pilot-10", 10, 2, AckState::Applied, None, 135)
                .expect("expanded ack");
        }
        assert_eq!(
            reg.batch("tenant-a", "pilot-10").expect("batch").stage,
            RolloutStage::Completed
        );

        // Ingest events including late arrival and duplicate replay.
        let ev1 = FleetEvent {
            tenant_id: "tenant-a".to_string(),
            device_id: tenant_a_ids[0].clone(),
            event_id: "ev-001".to_string(),
            seq: 1,
            event_time_unix: 140,
            received_time_unix: 160,
            policy_version: Some(10),
            action: "quarantine".to_string(),
            summary: "quarantined eicar".to_string(),
        };
        assert_eq!(reg.ingest_event(ev1.clone()).expect("ingest"), IngestOutcome::Accepted);
        assert_eq!(reg.ingest_event(ev1).expect("dup"), IngestOutcome::DuplicateIgnored);

        let old_ev = FleetEvent {
            tenant_id: "tenant-a".to_string(),
            device_id: tenant_a_ids[1].clone(),
            event_id: "ev-old".to_string(),
            seq: 1,
            event_time_unix: 10,
            received_time_unix: 15,
            policy_version: Some(10),
            action: "alert".to_string(),
            summary: "expired event".to_string(),
        };
        assert_eq!(reg.ingest_event(old_ev).expect("old"), IngestOutcome::Accepted);

        // Investigation export by Auditor succeeds with non-empty digest.
        let export = reg
            .export_investigation(
                &a_auditor,
                "tenant-a",
                &InvestigationQuery {
                    action: Some("quarantine".to_string()),
                    ..InvestigationQuery::default()
                },
                170,
            )
            .expect("export");
        assert_eq!(export.event_count, 1);
        assert_eq!(export.events[0].event_time_unix, 140);
        assert_eq!(export.events[0].received_time_unix, 160);
        assert_eq!(export.digest_sha256.len(), 64);

        // Retention prunes ev-old (received=15) while preserving ev-001 (received=160).
        let pruned = reg
            .apply_retention(&a_admin, "tenant-a", RetentionPolicy { event_ttl_secs: 100 }, 200)
            .expect("retention");
        assert_eq!(pruned, 1);

        // Backup, corrupted-backup negative control, and clean restore.
        let backup = reg.export_backup(&a_admin, "tenant-a", 210).expect("backup");
        let mut corrupted = backup.clone();
        corrupted.state_json.push(' ');
        assert!(matches!(
            FleetRegistry::restore_backup(&corrupted),
            Err(FleetError::BackupCorrupted(_))
        ));

        let restored = FleetRegistry::restore_backup(&backup).expect("restore");
        assert_eq!(restored, reg);
    }

    #[test]
    fn r2_01_stale_receipts_never_overwrite_effective_or_rolled_back_policy() {
        let mut reg = FleetRegistry::default();
        let admin = FleetActor {
            actor_id: "admin-1".to_string(),
            tenant_id: "t1".to_string(),
            role: FleetRole::TenantAdmin,
        };
        let dev = reg.enroll_device(&admin, "t1", "prod", "host-01", 100).expect("enroll");
        let base_policy = StructuredPolicy {
            max_file_size_bytes: 64 * 1024 * 1024,
            heuristic_threshold: 60,
            observe_only: false,
            allowed_actions: vec!["quarantine".to_string()],
        };
        reg.create_policy_revision(&admin, "t1", 1, "prod", None, None, 500, base_policy.clone(), 101)
            .expect("v1");
        reg.create_policy_revision(&admin, "t1", 2, "prod", Some(1), Some(1), 500, base_policy.clone(), 102)
            .expect("v2");
        reg.create_policy_revision(&admin, "t1", 3, "prod", Some(2), Some(2), 500, base_policy, 103)
            .expect("v3");

        // Roll out v1 and apply.
        reg.start_canary_rollout(&admin, "t1", "b1", 1, std::slice::from_ref(&dev.device_id), 2000, 110)
            .expect("b1");
        assert!(
            reg.record_device_ack("t1", &dev.device_id, "b1", 1, 2, AckState::Applied, None, 111)
                .expect("ack v1")
        );
        assert_eq!(
            reg.devices
                .get(&("t1".to_string(), dev.device_id.clone()))
                .expect("dev")
                .effective_policy_version,
            Some(1)
        );

        // Roll out v2, then immediately roll back b2 -> v1 before a delayed Applied(v2) arrives.
        reg.start_canary_rollout(&admin, "t1", "b2", 2, std::slice::from_ref(&dev.device_id), 2000, 120)
            .expect("b2");
        reg.rollback_batch(&admin, "t1", "b2", 121).expect("rollback b2");
        assert_eq!(
            reg.devices
                .get(&("t1".to_string(), dev.device_id.clone()))
                .expect("dev")
                .effective_policy_version,
            Some(1)
        );

        // Stale Applied(v2) arriving after rollback MUST be ignored and MUST NOT revive v2.
        assert!(
            !reg.record_device_ack("t1", &dev.device_id, "b2", 2, 99, AckState::Applied, None, 122)
                .expect("stale applied after rollback")
        );
        assert_eq!(
            reg.devices
                .get(&("t1".to_string(), dev.device_id.clone()))
                .expect("dev")
                .effective_policy_version,
            Some(1)
        );

        // Advance cleanly to v3.
        reg.start_canary_rollout(&admin, "t1", "b3", 3, std::slice::from_ref(&dev.device_id), 2000, 130)
            .expect("b3");
        assert!(
            reg.record_device_ack("t1", &dev.device_id, "b3", 3, 2, AckState::Applied, None, 131)
                .expect("ack v3")
        );
        assert_eq!(
            reg.devices
                .get(&("t1".to_string(), dev.device_id.clone()))
                .expect("dev")
                .effective_policy_version,
            Some(3)
        );

        // Stale RolledBack(v1) from old batch b2 MUST NOT downgrade active v3.
        assert_eq!(
            reg.devices
                .get(&("t1".to_string(), dev.device_id.clone()))
                .expect("dev")
                .target_policy_version,
            Some(3)
        );
        assert!(
            !reg.record_device_ack("t1", &dev.device_id, "b2", 1, 100, AckState::RolledBack, None, 132)
                .expect("stale rollback from old batch")
        );
        assert_eq!(
            reg.devices
                .get(&("t1".to_string(), dev.device_id.clone()))
                .expect("dev")
                .effective_policy_version,
            Some(3)
        );
        // Stale Applied(v1) from old batch b1 MUST NOT downgrade active v3.
        assert!(
            !reg.record_device_ack("t1", &dev.device_id, "b1", 1, 100, AckState::Applied, None, 133)
                .expect("stale applied from old batch")
        );
        assert_eq!(
            reg.devices
                .get(&("t1".to_string(), dev.device_id.clone()))
                .expect("dev")
                .effective_policy_version,
            Some(3)
        );
    }

    #[test]
    #[allow(clippy::expect_used)]
    fn r3_01_r3_02_r2_06_terminal_rollback_same_version_batches_and_expand_completion() {
        let mut reg = FleetRegistry::new();
        let admin = FleetActor {
            actor_id: "operator".to_string(),
            tenant_id: "demo".to_string(),
            role: FleetRole::TenantAdmin,
        };
        let policy = StructuredPolicy {
            max_file_size_bytes: 1_048_576,
            heuristic_threshold: 60,
            observe_only: true,
            allowed_actions: vec!["alert".to_string()],
        };
        let d1 = reg
            .enroll_device(&admin, "demo", "pilot", "device-1", 1)
            .expect("d1")
            .device_id;
        let d2 = reg
            .enroll_device(&admin, "demo", "pilot", "device-2", 1)
            .expect("d2")
            .device_id;
        reg.create_policy_revision(&admin, "demo", 1, "pilot", None, None, 1000, policy.clone(), 2)
            .expect("v1");
        reg.create_policy_revision(&admin, "demo", 2, "pilot", Some(1), Some(1), 1000, policy, 3)
            .expect("v2");
        reg.start_canary_rollout(&admin, "demo", "b1", 1, &[d1.clone(), d2.clone()], 1000, 4)
            .expect("b1");
        assert!(
            reg.record_device_ack("demo", &d1, "b1", 1, 2, AckState::Applied, None, 5)
                .expect("ack d1")
        );
        assert!(
            reg.record_device_ack("demo", &d2, "b1", 1, 2, AckState::Applied, None, 5)
                .expect("ack d2")
        );

        // R2-06: expanding a batch when every device in the group already confirmed Applied
        // must transition immediately to Completed without stalling in Expanded.
        let b1_expanded = reg.expand_rollout(&admin, "demo", "b1", 6).expect("expand b1");
        assert_eq!(b1_expanded.stage, RolloutStage::Completed);
        assert!(reg.expand_rollout(&admin, "demo", "b1", 7).is_err());

        // R3-01: rolled-back batch MUST remain terminal and refuse expand_rollout,
        // leaving untouched group devices on v1.
        reg.start_canary_rollout(&admin, "demo", "b2", 2, std::slice::from_ref(&d1), 1000, 8)
            .expect("b2");
        assert!(
            reg.record_device_ack("demo", &d1, "b2", 2, 2, AckState::Applied, None, 9)
                .expect("ack d1 v2")
        );
        reg.rollback_batch(&admin, "demo", "b2", 10).expect("rb b2");
        assert_eq!(reg.batch("demo", "b2").expect("b2").stage, RolloutStage::RolledBack);
        // F5-04: effective policy stays at v2 until device explicitly confirms rollback to v1.
        assert_eq!(
            reg.verify_reconnect("demo", &d1).expect("d1").effective_policy_version,
            Some(2)
        );
        assert!(
            reg.record_device_ack("demo", &d1, "b2", 1, 4, AckState::RolledBack, None, 10)
                .expect("confirm rb b2")
        );
        assert_eq!(
            reg.verify_reconnect("demo", &d1).expect("d1").effective_policy_version,
            Some(1)
        );
        assert_eq!(
            reg.verify_reconnect("demo", &d2).expect("d2").target_policy_version,
            Some(1)
        );
        assert!(reg.expand_rollout(&admin, "demo", "b2", 11).is_err());
        assert_eq!(reg.batch("demo", "b2").expect("b2").stage, RolloutStage::RolledBack);
        assert_eq!(
            reg.verify_reconnect("demo", &d2).expect("d2").target_policy_version,
            Some(1)
        );

        // R3-02: two consecutive rollouts of the SAME version (v2) to the same device
        // bind confirmation strictly to the current active batch.
        reg.start_canary_rollout(&admin, "demo", "b3", 2, std::slice::from_ref(&d1), 1000, 12)
            .expect("b3");
        let epoch_a = reg.verify_reconnect("demo", &d1).expect("d1").policy_epoch;
        reg.start_canary_rollout(&admin, "demo", "b4", 2, std::slice::from_ref(&d1), 1000, 13)
            .expect("b4");
        let epoch_b = reg.verify_reconnect("demo", &d1).expect("d1").policy_epoch;
        assert!(epoch_b > epoch_a);
        assert!(
            !reg.record_device_ack("demo", &d1, "b3", 2, 2, AckState::Applied, None, 14)
                .expect("stale earlier same-version batch ack")
        );
        assert_eq!(
            reg.verify_reconnect("demo", &d1).expect("d1").effective_policy_version,
            Some(1)
        );
        assert!(
            reg.record_device_ack("demo", &d1, "b4", 2, 2, AckState::Applied, None, 15)
                .expect("current batch ack")
        );
        assert_eq!(
            reg.verify_reconnect("demo", &d1).expect("d1").effective_policy_version,
            Some(2)
        );
    }

    #[test]
    #[allow(clippy::expect_used)]
    fn r4_02_r4_03_f5_j5_idempotent_creation_overlapping_rollback_expand_and_history() {
        for restore in [false, true] {
            let mut reg = FleetRegistry::new();
            let a = admin("demo");
            let b_admin = admin("other-tenant");
            let dev_a = reg.enroll_device(&a, "demo", "pilot", "A", 1).expect("A").device_id;
            let dev_b = reg.enroll_device(&a, "demo", "pilot", "B", 1).expect("B").device_id;
            let dev_c = reg.enroll_device(&a, "demo", "pilot", "C", 1).expect("C").device_id;
            let all = [dev_a.clone(), dev_b.clone(), dev_c.clone()];
            for v in 1..=3 {
                let prev = (v > 1).then_some(v - 1);
                reg.create_policy_revision(&a, "demo", v, "pilot", prev, prev, 1000, sample_policy(v * 1024), v + 1)
                    .expect("policy");
            }
            reg.start_canary_rollout(&a, "demo", "base", 1, &all, 1000, 5)
                .expect("base");
            for d in &all {
                assert!(
                    reg.record_device_ack("demo", d, "base", 1, 2, AckState::Applied, None, 6)
                        .expect("base ack")
                );
            }
            reg.start_canary_rollout(&a, "demo", "old", 2, &[dev_a.clone(), dev_b.clone()], 1000, 7)
                .expect("old");
            for d in [&dev_a, &dev_b] {
                assert!(
                    reg.record_device_ack("demo", d, "old", 2, 2, AckState::Applied, None, 8)
                        .expect("old ack")
                );
            }
            if restore {
                let bk = reg.export_backup(&a, "demo", 9).expect("backup");
                reg = FleetRegistry::restore_backup(&bk).expect("restore");
            }

            // F5-01: identical start replay returns stored batch with zero mutation.
            let epoch_before = reg.verify_reconnect("demo", &dev_a).expect("A").policy_epoch;
            let replay = reg
                .start_canary_rollout(&a, "demo", "old", 2, &[dev_b.clone(), dev_a.clone()], 1000, 10)
                .expect("idempotent replay");
            assert_eq!(replay.target_devices.len(), 2);
            assert_eq!(
                reg.verify_reconnect("demo", &dev_a).expect("A").policy_epoch,
                epoch_before
            );
            assert!(
                !reg.record_device_ack("demo", &dev_a, "old", 2, 2, AckState::Applied, None, 11)
                    .expect("dup #2 rejected")
            );

            // F5-02: shrunk member set with same batch_id returns BatchIdConflict atomically.
            let err = reg
                .start_canary_rollout(&a, "demo", "old", 2, std::slice::from_ref(&dev_a), 1000, 12)
                .expect_err("conflict");
            assert!(matches!(err, FleetError::BatchIdConflict { .. }));
            assert!(reg.batch("demo", "old").expect("old").target_devices.contains(&dev_b));

            // Move A to successor batch `new` v3, then roll back `old`.
            reg.start_canary_rollout(&a, "demo", "new", 3, std::slice::from_ref(&dev_a), 1000, 13)
                .expect("new");
            assert!(
                reg.record_device_ack("demo", &dev_a, "new", 3, 2, AckState::Applied, None, 14)
                    .expect("A v3")
            );
            let a_before = reg.verify_reconnect("demo", &dev_a).expect("A").clone();
            let b_before = reg.verify_reconnect("demo", &dev_b).expect("B").clone();
            let c_before = reg.verify_reconnect("demo", &dev_c).expect("C").clone();

            let rb = reg.rollback_batch(&a, "demo", "old", 15).expect("rb old");
            // F5-03: A stays on new 3/3 and is recorded as skipped (superseded).
            assert_eq!(reg.verify_reconnect("demo", &dev_a).expect("A"), &a_before);
            assert!(
                rb.skipped_devices
                    .iter()
                    .any(|s| s.device_id == dev_a && s.reason == DeviceSkipReason::Superseded)
            );
            // F5-04: B gets target=1, epoch+1, keeps last confirmed effective=2 until device ack; C untouched.
            let b_after = reg.verify_reconnect("demo", &dev_b).expect("B");
            assert_eq!(b_after.target_policy_version, Some(1));
            assert_eq!(b_after.effective_policy_version, Some(2));
            assert_eq!(b_after.policy_epoch, b_before.policy_epoch + 1);
            assert_eq!(reg.verify_reconnect("demo", &dev_c).expect("C"), &c_before);

            // F5-05: retrying rollback on terminal batch is a zero-mutation no-op.
            let b_mid = b_after.clone();
            let _ = reg.rollback_batch(&a, "demo", "old", 16).expect("rb retry");
            assert_eq!(reg.verify_reconnect("demo", &dev_b).expect("B"), &b_mid);
            assert_eq!(reg.verify_reconnect("demo", &dev_a).expect("A"), &a_before);

            // B confirms explicit rollback assignment -> effective transitions 2 -> 1.
            assert!(
                reg.record_device_ack("demo", &dev_b, "old", 1, 4, AckState::RolledBack, None, 17)
                    .expect("B confirm rb")
            );
            assert_eq!(
                reg.verify_reconnect("demo", &dev_b)
                    .expect("B")
                    .effective_policy_version,
                Some(1)
            );
            // A can still confirm seq #3 on successor batch `new`.
            assert!(
                reg.record_device_ack("demo", &dev_a, "new", 3, 3, AckState::Applied, None, 18)
                    .expect("A new #3")
            );

            // J5-01: cross-tenant operation_history denied with zero mutation.
            assert!(matches!(
                reg.operation_history(&b_admin, "demo", "old", None, None),
                Err(FleetError::CrossTenantDenied { .. })
            ));
            // J5-02 / J5-03: timeline preserves historical ignored acks and confirmed acks separately.
            let hist = reg.operation_history(&a, "demo", "old", None, None).expect("history");
            assert!(hist.iter().any(|e| !e.projection_written));
            assert!(
                hist.iter()
                    .any(|e| e.projection_written && e.state == AckState::RolledBack)
            );
        }

        // F5-06: expanding `old` skips C after C moved to successor batch `new`.
        let mut reg = FleetRegistry::new();
        let a = admin("demo");
        let dev_a = reg.enroll_device(&a, "demo", "pilot", "A", 1).expect("A").device_id;
        let dev_b = reg.enroll_device(&a, "demo", "pilot", "B", 1).expect("B").device_id;
        let dev_c = reg.enroll_device(&a, "demo", "pilot", "C", 1).expect("C").device_id;
        let all = [dev_a.clone(), dev_b.clone(), dev_c.clone()];
        for v in 1..=3 {
            let prev = (v > 1).then_some(v - 1);
            reg.create_policy_revision(&a, "demo", v, "pilot", prev, prev, 1000, sample_policy(v * 1024), v + 1)
                .expect("policy");
        }
        reg.start_canary_rollout(&a, "demo", "base", 1, &all, 1000, 5)
            .expect("base");
        for d in &all {
            assert!(
                reg.record_device_ack("demo", d, "base", 1, 2, AckState::Applied, None, 6)
                    .expect("base ack")
            );
        }
        reg.start_canary_rollout(&a, "demo", "old", 2, &[dev_a.clone(), dev_b.clone()], 1000, 7)
            .expect("old");
        for d in [&dev_a, &dev_b] {
            assert!(
                reg.record_device_ack("demo", d, "old", 2, 2, AckState::Applied, None, 8)
                    .expect("old ack")
            );
        }
        reg.start_canary_rollout(&a, "demo", "new", 3, std::slice::from_ref(&dev_c), 1000, 9)
            .expect("new");
        assert!(
            reg.record_device_ack("demo", &dev_c, "new", 3, 2, AckState::Applied, None, 10)
                .expect("C v3")
        );
        let c_before = reg.verify_reconnect("demo", &dev_c).expect("C").clone();
        let exp = reg.expand_rollout(&a, "demo", "old", 11).expect("expand old");
        assert!(
            exp.skipped_devices
                .iter()
                .any(|s| s.device_id == dev_c && s.reason == DeviceSkipReason::Superseded)
        );
        assert_eq!(reg.verify_reconnect("demo", &dev_c).expect("C"), &c_before);
        assert!(
            reg.record_device_ack("demo", &dev_c, "new", 3, 3, AckState::Applied, None, 12)
                .expect("C new #3")
        );
        assert!(
            !reg.record_device_ack("demo", &dev_c, "old", 2, 2, AckState::Applied, None, 13)
                .expect("C old #2 rejected")
        );
    }
}
