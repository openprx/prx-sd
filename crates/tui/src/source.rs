//! Where the event loop gets its data: the SDK in the real TUI, fakes in
//! tests. The service state is verified here before it is shown as running
//! (batch 3a audit R3-2).

use std::future::Future;
use std::path::{Path, PathBuf};

use prx_sd_sdk::{Capabilities, Dashboard, Sdk, SdkError, ServiceState};

use crate::app::ServiceView;

/// The calls the loop makes; each runs in a task of its own.
pub trait Source: Clone + Send + Sync + 'static {
    /// The service state, verified ([`verify_service`]).
    fn service(&self) -> impl Future<Output = Result<ServiceView, SdkError>> + Send;
    /// The Status screen's data. Called only when the poll gate allows it.
    fn dashboard(&self) -> impl Future<Output = Result<Dashboard, SdkError>> + Send;
    /// What the process can do; writes nothing.
    fn capabilities(&self) -> impl Future<Output = Capabilities> + Send;
}

/// The SDK as a [`Source`].
#[derive(Clone)]
pub struct SdkSource {
    sdk: Sdk,
    pid_file: PathBuf,
}

impl SdkSource {
    pub(crate) fn new(sdk: Sdk) -> Self {
        let pid_file = sdk.data_paths().pid_file.as_path().to_path_buf();
        Self { sdk, pid_file }
    }
}

impl Source for SdkSource {
    async fn service(&self) -> Result<ServiceView, SdkError> {
        let status = self.sdk.service_status().await?;
        Ok(verify_service(status.state, &self.pid_file))
    }

    async fn dashboard(&self) -> Result<Dashboard, SdkError> {
        self.sdk.dashboard().await
    }

    async fn capabilities(&self) -> Capabilities {
        self.sdk.capabilities().await
    }
}

/// Show a running service only when its PID file is trustworthy: a regular
/// file (not followed) owned by the effective user or root and writable by
/// nobody else, and, on Linux, a process whose executable is named `sd`.
/// Anyone who can write the data directory could otherwise make the TUI
/// show "running (PID 1)". Anything else is shown as unverified and not
/// counted as running.
pub fn verify_service(state: ServiceState, pid_file: &Path) -> ServiceView {
    match state {
        ServiceState::Running { pid, .. } if !pid_file_trusted(pid_file) || !process_is_sd(pid) => {
            ServiceView::Unverified { pid }
        }
        state => ServiceView::Known(state),
    }
}

#[cfg(unix)]
fn pid_file_trusted(path: &Path) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    let euid = nix::unistd::geteuid().as_raw();
    meta.file_type().is_file() && (meta.uid() == euid || meta.uid() == 0) && meta.permissions().mode() & 0o022 == 0
}

#[cfg(not(unix))]
const fn pid_file_trusted(_: &Path) -> bool {
    false
}

/// On Linux, the process's executable must be `sd` (or a renamed copy whose
/// name starts with `sd`); elsewhere the PID-file checks stand alone.
#[cfg(target_os = "linux")]
fn process_is_sd(pid: u32) -> bool {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .and_then(|exe| exe.file_name().map(|n| n.to_string_lossy().starts_with("sd")))
        .unwrap_or(false)
}

#[cfg(not(target_os = "linux"))]
const fn process_is_sd(_: u32) -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A PID file that others can write, or that is a symbolic link, never
    /// shows the service as running (batch 3a audit R3-2).
    #[cfg(unix)]
    #[test]
    fn service_state_unverified_for_foreign_pid() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("prx-sd.pid");
        let me = std::process::id();
        std::fs::write(&pid_file, me.to_string()).unwrap();
        let running = || ServiceState::Running { pid: me, since: None };

        std::fs::set_permissions(&pid_file, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(
            verify_service(running(), &pid_file),
            ServiceView::Unverified { pid: me }
        );
        std::fs::set_permissions(&pid_file, std::fs::Permissions::from_mode(0o620)).unwrap();
        assert_eq!(
            verify_service(running(), &pid_file),
            ServiceView::Unverified { pid: me }
        );

        std::fs::set_permissions(&pid_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        // The test binary is not `sd`: unverified on Linux; elsewhere the
        // PID-file checks pass.
        let expected = if cfg!(target_os = "linux") {
            ServiceView::Unverified { pid: me }
        } else {
            ServiceView::Known(running())
        };
        assert_eq!(verify_service(running(), &pid_file), expected);

        let link = dir.path().join("link.pid");
        std::os::unix::fs::symlink(&pid_file, &link).unwrap();
        assert_eq!(verify_service(running(), &link), ServiceView::Unverified { pid: me });
        assert_eq!(
            verify_service(running(), &dir.path().join("absent.pid")),
            ServiceView::Unverified { pid: me }
        );
        // Other states pass through.
        assert_eq!(
            verify_service(ServiceState::NotDetected, &link),
            ServiceView::Known(ServiceState::NotDetected)
        );
    }
}
