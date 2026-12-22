//! Where the event loop gets its data: the SDK in the real TUI, fakes in
//! tests. A PID file is never evidence that the service runs: same-user
//! code can write any PID file; only the root service's status socket
//! verifies it (batch 4g).

use std::future::Future;

use prx_sd_sdk::{
    Capabilities, Dashboard, ScanRequest, Sdk, SdkError, ServiceState, ServiceStatus, SystemService, UpdateRequest,
};
use tokio::sync::mpsc;

use crate::app::ServiceView;
use crate::requests::{Call, QuarantineData, Reply, ScanItem, ScanRun, UpdateItem, UpdateRun};

/// Items of a scan buffered between the job's forwarder and the loop.
const SCAN_ITEMS: usize = 256;

/// The calls the loop makes; each runs in a task of its own.
pub trait Source: Clone + Send + Sync + 'static {
    /// The service state as the header and the verdict see it.
    fn service(&self) -> impl Future<Output = Result<ServiceView, SdkError>> + Send;
    /// The Status screen's data. Called only when the poll gate allows it.
    fn dashboard(&self) -> impl Future<Output = Result<Dashboard, SdkError>> + Send;
    /// What the process can do; writes nothing.
    fn capabilities(&self) -> impl Future<Output = Capabilities> + Send;
    /// Start a scan job; returns at once. Must run inside the runtime.
    fn start_scan(&self, request: ScanRequest) -> Result<ScanRun, SdkError>;
    /// Start a signature update job (or its check); returns at once. Must run
    /// inside the runtime.
    fn start_update(&self, request: UpdateRequest) -> Result<UpdateRun, SdkError>;
    /// A one-shot call of a screen.
    fn call(&self, call: Call) -> impl Future<Output = Reply> + Send;
}

/// The SDK as a [`Source`].
#[derive(Clone)]
pub struct SdkSource {
    sdk: Sdk,
}

impl SdkSource {
    pub(crate) const fn new(sdk: Sdk) -> Self {
        Self { sdk }
    }
}

impl Source for SdkSource {
    async fn service(&self) -> Result<ServiceView, SdkError> {
        let status = self.sdk.service_status().await?;
        Ok(service_view(&status))
    }

    async fn dashboard(&self) -> Result<Dashboard, SdkError> {
        self.sdk.dashboard().await
    }

    async fn capabilities(&self) -> Capabilities {
        self.sdk.capabilities().await
    }

    fn start_scan(&self, request: ScanRequest) -> Result<ScanRun, SdkError> {
        let mut job = self.sdk.start_scan(request)?;
        let cancel = job.cancel_token();
        let (tx, items) = mpsc::channel(SCAN_ITEMS);
        // Dropping the job (the loop ended and the receiver went away)
        // cancels it.
        tokio::spawn(async move {
            while let Some(event) = job.next_event().await {
                if tx.send(ScanItem::Event(event)).await.is_err() {
                    return;
                }
            }
            let _ = tx.send(ScanItem::Ended(job.wait().await)).await;
        });
        Ok(ScanRun { cancel, items })
    }

    fn start_update(&self, request: UpdateRequest) -> Result<UpdateRun, SdkError> {
        let mut job = self.sdk.start_signature_update(request)?;
        let cancel = job.cancel_token();
        let (tx, items) = mpsc::channel(SCAN_ITEMS);
        tokio::spawn(async move {
            while let Some(event) = job.next_event().await {
                if tx.send(UpdateItem::Event(event)).await.is_err() {
                    return;
                }
            }
            let _ = tx.send(UpdateItem::Ended(job.wait().await)).await;
        });
        Ok(UpdateRun { cancel, items })
    }

    async fn call(&self, call: Call) -> Reply {
        match call {
            Call::QuarantineFinding(finding) => {
                let result = self.sdk.quarantine_finding(&finding).await;
                Reply::QuarantineFinding { finding, result }
            }
            Call::QuarantineLoad => Reply::QuarantineLoaded(self.load_quarantine().await.map(Box::new)),
            Call::QuarantineRestore { entry, target, options } => {
                let result = self.sdk.quarantine_restore(entry.id, target.clone(), options).await;
                Reply::QuarantineRestored {
                    entry,
                    target,
                    options,
                    result,
                }
            }
            Call::QuarantineDelete(entry) => {
                let result = self.sdk.quarantine_delete(entry.id).await;
                Reply::QuarantineDeleted { entry, result }
            }
            Call::QuarantineDeleteAll => Reply::QuarantineDeletedAll(self.sdk.quarantine_delete_all().await),
            Call::EngineInfo => Reply::EngineInfoLoaded(self.sdk.engine_info().await.map(Box::new)),
            Call::SettingsLoad => Reply::SettingsLoaded(self.sdk.settings().await.map(Box::new)),
            Call::SaveSettings(patch) => {
                let result = self
                    .sdk
                    .save_settings_with_receipt(*patch)
                    .await
                    .and_then(prx_sd_sdk::SettingsApplyReceipt::into_adopted_settings)
                    .map(Box::new);
                Reply::SettingsSaved(result)
            }
            Call::AdblockLoad => Reply::AdblockLoaded {
                status: self.sdk.adblock_status().await.map(Box::new),
                log: self.sdk.adblock_log(crate::screens::network::LOG_LIMIT).await,
            },
            Call::AdblockEnable => Reply::AdblockEnabled(self.sdk.adblock_enable().await),
            Call::AdblockDisable => Reply::AdblockDisabled(self.sdk.adblock_disable().await),
            Call::AdblockSync => Reply::AdblockSynced(self.sdk.adblock_sync().await),
            Call::AdblockCheck(input) => {
                let result = self.sdk.adblock_check(&input).await;
                Reply::AdblockChecked { input, result }
            }
        }
    }
}

impl SdkSource {
    /// The entries and the totals of the quarantine.
    async fn load_quarantine(&self) -> Result<QuarantineData, SdkError> {
        let entries = self.sdk.quarantine_list().await?;
        let stats = self.sdk.quarantine_stats().await?;
        Ok(QuarantineData { entries, stats })
    }
}

/// The view of a service status (plan batch 4g TUI part, "Service view"):
/// [`ServiceView::Verified`] only from a verified status socket, whatever
/// the PID file says; otherwise the PID file adds its pid when it names a
/// live process, which is never evidence.
pub fn service_view(status: &ServiceStatus) -> ServiceView {
    let running = match status.state {
        ServiceState::Running { pid, .. } => Some(pid),
        _ => None,
    };
    match &status.system_service {
        SystemService::Verified(proof) => ServiceView::Verified(proof.clone()),
        SystemService::Untrusted { reason } => ServiceView::Untrusted {
            reason: *reason,
            pid: running,
        },
        SystemService::Unsupported => ServiceView::Unsupported { pid: running },
        // Absent, or a kind this version does not know: the PID file alone.
        _ => running.map_or_else(
            || ServiceView::Known(status.state.clone()),
            |pid| ServiceView::Unverified { pid },
        ),
    }
}

#[cfg(test)]
pub mod tests {
    use prx_sd_sdk::SdkOptions;

    use super::*;

    /// A data directory with a PID file holding `pid`, mode `mode`, read
    /// through the real SDK.
    #[cfg(unix)]
    pub fn sdk_with_pid_file(dir: &std::path::Path, pid: u32, mode: u32) -> SdkSource {
        use std::os::unix::fs::PermissionsExt;
        let sdk = Sdk::open(SdkOptions::new(dir.to_path_buf())).unwrap();
        let pid_file = sdk.data_paths().pid_file.as_path().to_path_buf();
        std::fs::write(&pid_file, pid.to_string()).unwrap();
        std::fs::set_permissions(&pid_file, std::fs::Permissions::from_mode(mode)).unwrap();
        SdkSource::new(sdk)
    }

    /// Every live PID file is "running, not verified": others-writable,
    /// group-writable, and the trusted-looking ones (owned by the caller,
    /// 0644 or 0600, naming a live process) alike (batch 3a audit R3-2;
    /// service verification, interim rule I4).
    #[cfg(unix)]
    #[tokio::test]
    async fn service_state_unverified_for_foreign_pid() {
        let me = std::process::id();
        for mode in [0o666, 0o620, 0o644, 0o600] {
            let dir = tempfile::tempdir().unwrap();
            let source = sdk_with_pid_file(dir.path(), me, mode);
            assert_eq!(
                source.service().await.unwrap(),
                ServiceView::Unverified { pid: me },
                "mode {mode:o}"
            );
        }
    }
}
