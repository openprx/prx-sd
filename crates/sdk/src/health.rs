//! Unified read-only health and configuration adoption snapshot (`UX01` / `sd doctor` / `H5-01`..`H5-04`).
//!
//! Combines data-directory trust, per-field settings adoption, engine & signature
//! info, service proof, and durable update/reload ledger state into one snapshot
//! shared by CLI, SDK, and TUI. Never writes to disk and never emits secret values.

use std::path::Path;

use prx_sd_core::DataDirTrust;
use prx_sd_updater::{ReloadLedger, ReloadState, UpdatePipelineReceipt};
use serde::{Deserialize, Serialize};

use crate::error::SdkError;
use crate::settings::{FieldAdoptionStatus, Settings, evaluate_per_field_adoption, load_scan_config};
use crate::status::{EngineInfo, HealthWarning, ProtectionStatusNotice, ServiceState, ServiceStatus, SystemService};
use crate::{Sdk, blocking};

/// Schema identifier for [`HealthSnapshot`].
pub const HEALTH_SNAPSHOT_SCHEMA: &str = "sd.health-snapshot/1";

/// Coarse adoption status aligned with `H5-01`..`H5-04` and R5 contract projections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum OverallAdoptionStatus {
    /// Data directory is untrusted; disk config and rules are ignored.
    Untrusted,
    /// Config saved and locally adopted, but a running service or reload consumer has not confirmed yet.
    Pending,
    /// One or more scan settings differ between saved config and engine-loaded config.
    Partial,
    /// All applicable settings are adopted in the same generation and confirmed.
    Adopted,
}

/// Read-only view of persisted update receipt and reload ledger state (`R4-04` / `R4-10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ReloadStatusSnapshot {
    pub ledger_present: bool,
    pub receipt_present: bool,
    pub overall_state: Option<ReloadState>,
    pub desired_generation: Option<String>,
    pub installed_generation: Option<String>,
    pub consumer_count: usize,
    pub latest_receipt: Option<UpdatePipelineReceipt>,
    pub ledger: Option<ReloadLedger>,
}

/// Complete read-only runtime health snapshot shared by `sd doctor`, SDK, and TUI (`UX01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct HealthSnapshot {
    pub schema: String,
    pub observed_at_unix: u64,
    pub instance_id: String,
    pub data_dir_trusted: bool,
    pub adoption_status: OverallAdoptionStatus,
    pub settings: Settings,
    pub per_field_adoption: Vec<FieldAdoptionStatus>,
    pub mismatched_fields: Vec<String>,
    pub engine: EngineInfo,
    pub service: ServiceStatus,
    pub protection_notice: ProtectionStatusNotice,
    pub reload: ReloadStatusSnapshot,
    pub warnings: Vec<HealthWarning>,
    pub recommended_actions: Vec<String>,
}

fn read_reload_snapshot(data_dir: &Path) -> ReloadStatusSnapshot {
    let ledger_path = data_dir.join("reload-ledger.json");
    let receipt_path = data_dir.join("update-receipt.json");
    let ledger = ReloadLedger::load(&ledger_path).ok();
    let latest_receipt = UpdatePipelineReceipt::load(&receipt_path).ok();
    let (overall_state, desired_generation, installed_generation, consumer_count) =
        ledger.as_ref().map_or((None, None, None, 0), |l| {
            (
                Some(l.overall_state()),
                l.desired_generation.clone(),
                l.installed_generation.clone(),
                l.consumers.len(),
            )
        });
    ReloadStatusSnapshot {
        ledger_present: ledger.is_some(),
        receipt_present: latest_receipt.is_some(),
        overall_state,
        desired_generation,
        installed_generation,
        consumer_count,
        latest_receipt,
        ledger,
    }
}

impl Sdk {
    /// Collect a complete read-only [`HealthSnapshot`] (`UX01` / `sd doctor`).
    ///
    /// Never mutates disk state and never returns secret values (`vt_api_key` is
    /// reported strictly as presence + consumer usage).
    pub async fn health_snapshot(&self) -> Result<HealthSnapshot, SdkError> {
        let settings = self.settings().await?;
        let dashboard = self.dashboard().await?;
        let protection_notice = ProtectionStatusNotice::from_system_service(&dashboard.service.system_service);

        let data_dir = self.inner.paths.data_dir.as_path().to_path_buf();
        let config_file = self.inner.paths.config_file.as_path().to_path_buf();
        let (dir_trusted, loaded_cfg, reload) = blocking(move || {
            let trust = DataDirTrust::assess(&data_dir);
            let trusted = trust.trusted_dir().is_some();
            let cfg = load_scan_config(&data_dir, &config_file)?;
            let reload = trust.trusted_dir().map_or_else(
                || ReloadStatusSnapshot {
                    ledger_present: false,
                    receipt_present: false,
                    overall_state: None,
                    desired_generation: None,
                    installed_generation: None,
                    consumer_count: 0,
                    latest_receipt: None,
                    ledger: None,
                },
                read_reload_snapshot,
            );
            Ok((trusted, cfg, reload))
        })
        .await?;

        let service_running = matches!(dashboard.service.system_service, SystemService::Verified(_))
            || matches!(dashboard.service.state, ServiceState::Running { .. });
        let (per_field_adoption, mismatched_fields) =
            evaluate_per_field_adoption(&settings, &loaded_cfg, dir_trusted, service_running);

        let reload_pending = reload.overall_state.is_some_and(|st| st != ReloadState::Current);
        let adoption_status = if !dir_trusted {
            OverallAdoptionStatus::Untrusted
        } else if !mismatched_fields.is_empty() {
            OverallAdoptionStatus::Partial
        } else if service_running || reload_pending {
            OverallAdoptionStatus::Pending
        } else {
            OverallAdoptionStatus::Adopted
        };

        let mut recommended_actions = Vec::new();
        if !dir_trusted {
            recommended_actions.push(
                "Move or configure --data-dir on a trusted, owner-private filesystem without nosuid to adopt disk config and signatures."
                    .to_string(),
            );
        }
        if !mismatched_fields.is_empty() && dir_trusted {
            recommended_actions.push(format!(
                "Inspect config.json for fields not adopted by the engine: {}.",
                mismatched_fields.join(", ")
            ));
        }
        if settings
            .update_server_url
            .as_deref()
            .is_some_and(|u| !u.trim().is_empty())
        {
            recommended_actions.push(
                "Clear custom update_server_url in config.json (both SDK and CLI reject legacy self-hosted URLs) or use `sd update --from-dir <dir>`."
                    .to_string(),
            );
        }
        if reload_pending {
            recommended_actions.push(
                "One or more resident consumers have not confirmed the latest installed signature generation; check daemon/monitor status."
                    .to_string(),
            );
        }

        let observed_at_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());

        Ok(HealthSnapshot {
            schema: HEALTH_SNAPSHOT_SCHEMA.to_string(),
            observed_at_unix,
            instance_id: format!("sdk-pid-{}", std::process::id()),
            data_dir_trusted: dir_trusted,
            adoption_status,
            settings,
            per_field_adoption,
            mismatched_fields,
            engine: dashboard.engine,
            service: dashboard.service,
            protection_notice,
            reload,
            warnings: dashboard.health,
            recommended_actions,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SdkOptions;
    use crate::settings::{FieldAdoptionState, SecretUpdate, SettingsPatch};

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn health_snapshot_reports_all_fields_and_redacts_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let sdk = Sdk::open(SdkOptions::new(dir.path().to_path_buf())).unwrap();
        let secret = "vt-super-secret-token-987654";
        let patch = SettingsPatch {
            scan_threads: Some(2),
            heuristic_threshold: Some(72),
            scan_archives: Some(false),
            vt_api_key: Some(SecretUpdate::Set(secret.to_string())),
            ..SettingsPatch::default()
        };
        let receipt = sdk.save_settings_with_receipt(patch).await.unwrap();
        assert!(receipt.saved_to_disk);
        assert!(receipt.per_field_adoption.len() >= 10);

        let snap = sdk.health_snapshot().await.unwrap();
        assert_eq!(snap.schema, HEALTH_SNAPSHOT_SCHEMA);
        let serialized = serde_json::to_string(&snap).unwrap();
        assert!(
            !serialized.contains(secret),
            "secret must never appear in health snapshot"
        );

        let vt = snap
            .per_field_adoption
            .iter()
            .find(|f| f.field == "vt_api_key")
            .unwrap();
        assert_eq!(vt.state, FieldAdoptionState::RedactedConfigured);
        assert_eq!(vt.saved.as_deref(), Some("set"));

        let depth = snap
            .per_field_adoption
            .iter()
            .find(|f| f.field == "max_archive_depth")
            .unwrap();
        assert_eq!(depth.state, FieldAdoptionState::DisabledByDependency);
    }
}
