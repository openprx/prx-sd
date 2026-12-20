//! Cross-platform OS delivery contracts (L2: D01 Windows, D02 macOS, D03 Desktop).
//!
//! Defines fail-closed capability and signing contracts for platform-specific
//! authorization backends and desktop SDK front ends. Unsigned drivers, missing
//! system entitlements, or user-denied extensions always report their exact
//! degraded or observe-only state and never report pre-execution blocking as active.

use serde::{Deserialize, Serialize};

/// Protocol version spoken between the Windows user-mode service and minifilter
/// driver (D01).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct WinDriverProtocolVersion {
    pub major: u16,
    pub minor: u16,
}

impl WinDriverProtocolVersion {
    pub const CURRENT: Self = Self { major: 1, minor: 0 };

    #[must_use]
    pub const fn is_compatible_with(self, peer: Self) -> bool {
        self.major == peer.major
    }
}

/// Active operational state of the Windows service/driver pair (D01).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WinDriverState {
    /// Signed driver loaded, protocol matched, pre-execution authorization active.
    BlockingActive,
    /// Driver unavailable, unsigned, or revoked: user-mode watcher observes only.
    FallbackNotify,
    /// Driver disconnected or timed out; manual scan and controlled uninstall stay available.
    DriverDisconnected,
}

/// Handshake evidence exchanged between Windows service and driver (D01).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinDriverHandshake {
    pub service_protocol: WinDriverProtocolVersion,
    pub driver_protocol: Option<WinDriverProtocolVersion>,
    pub driver_signed_whql: bool,
    pub driver_revoked: bool,
    pub heartbeat_timed_out: bool,
    pub timeout_ms: u32,
}

/// Evaluated Windows runtime capability view (D01).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinDriverStatus {
    pub state: WinDriverState,
    pub pre_execution_blocking: bool,
    pub manual_scan_available: bool,
    pub controlled_uninstall_available: bool,
    pub reason: Option<String>,
}

impl WinDriverHandshake {
    /// Evaluate the Windows driver contract fail-closed.
    ///
    /// Unsigned drivers, revoked certificates, protocol major mismatches, or
    /// heartbeat timeouts NEVER claim `BlockingActive` and NEVER block manual
    /// scanning or controlled uninstall.
    #[must_use]
    pub fn evaluate(&self) -> WinDriverStatus {
        let Some(driver_ver) = self.driver_protocol else {
            return WinDriverStatus {
                state: WinDriverState::FallbackNotify,
                pre_execution_blocking: false,
                manual_scan_available: true,
                controlled_uninstall_available: true,
                reason: Some("kernel driver not loaded; observing via user-mode watcher".to_string()),
            };
        };
        if !self.driver_signed_whql {
            return WinDriverStatus {
                state: WinDriverState::FallbackNotify,
                pre_execution_blocking: false,
                manual_scan_available: true,
                controlled_uninstall_available: true,
                reason: Some("driver lacks valid production signature".to_string()),
            };
        }
        if self.driver_revoked {
            return WinDriverStatus {
                state: WinDriverState::FallbackNotify,
                pre_execution_blocking: false,
                manual_scan_available: true,
                controlled_uninstall_available: true,
                reason: Some("driver signing certificate revoked".to_string()),
            };
        }
        if !self.service_protocol.is_compatible_with(driver_ver) {
            return WinDriverStatus {
                state: WinDriverState::DriverDisconnected,
                pre_execution_blocking: false,
                manual_scan_available: true,
                controlled_uninstall_available: true,
                reason: Some(format!(
                    "protocol major mismatch: service {}.{} vs driver {}.{}",
                    self.service_protocol.major, self.service_protocol.minor, driver_ver.major, driver_ver.minor
                )),
            };
        }
        if self.heartbeat_timed_out {
            return WinDriverStatus {
                state: WinDriverState::DriverDisconnected,
                pre_execution_blocking: false,
                manual_scan_available: true,
                controlled_uninstall_available: true,
                reason: Some(format!("driver heartbeat timed out after {} ms", self.timeout_ms)),
            };
        }
        WinDriverStatus {
            state: WinDriverState::BlockingActive,
            pre_execution_blocking: true,
            manual_scan_available: true,
            controlled_uninstall_available: true,
            reason: None,
        }
    }
}

/// Supported macOS target architectures (D02).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MacOsArch {
    X86_64,
    Arm64,
}

/// Endpoint Security authorization state on macOS (D02).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EsAuthState {
    /// Signed, notarized, entitled, and user-approved for ES AUTH events.
    ExecutionAuthorized,
    /// Observe-only via `FSEvents` or ES NOTIFY; never claims execution blocking.
    ObserveOnly,
    /// User denied or revoked System Extension / Full Disk Access.
    PermissionDenied,
    /// Missing Apple signing, notarization, or Endpoint Security entitlement.
    BlockedMissingSigningOrEntitlement,
}

/// macOS app bundle + Endpoint Security extension attestation input (D02).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct MacOsExtensionInput {
    pub arch: MacOsArch,
    pub app_signed_and_notarized: bool,
    pub es_extension_signed_and_notarized: bool,
    pub es_entitlement_approved: bool,
    pub user_approved_system_extension: bool,
    pub user_revoked_permission: bool,
    pub fsevents_active: bool,
}

/// Evaluated macOS Endpoint Security capability view (D02).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct MacOsExtensionStatus {
    pub arch: MacOsArch,
    pub auth_state: EsAuthState,
    pub execution_authorization_active: bool,
    pub fsevents_observe_active: bool,
    pub manual_scan_available: bool,
    pub controlled_uninstall_available: bool,
    pub reason: Option<String>,
}

impl MacOsExtensionInput {
    /// Evaluate macOS extension state fail-closed.
    ///
    /// Separates `FSEvents` observation from Endpoint Security execution
    /// authorization; any missing signing/notarization/entitlement or user
    /// denial/revocation keeps `execution_authorization_active == false`.
    #[must_use]
    pub fn evaluate(&self) -> MacOsExtensionStatus {
        if !self.app_signed_and_notarized || !self.es_extension_signed_and_notarized || !self.es_entitlement_approved {
            return MacOsExtensionStatus {
                arch: self.arch,
                auth_state: EsAuthState::BlockedMissingSigningOrEntitlement,
                execution_authorization_active: false,
                fsevents_observe_active: self.fsevents_active,
                manual_scan_available: true,
                controlled_uninstall_available: true,
                reason: Some("Apple signing, notarization, or Endpoint Security entitlement missing".to_string()),
            };
        }
        if self.user_revoked_permission || !self.user_approved_system_extension {
            let state = if self.fsevents_active {
                EsAuthState::ObserveOnly
            } else {
                EsAuthState::PermissionDenied
            };
            return MacOsExtensionStatus {
                arch: self.arch,
                auth_state: state,
                execution_authorization_active: false,
                fsevents_observe_active: self.fsevents_active,
                manual_scan_available: true,
                controlled_uninstall_available: true,
                reason: Some(if self.user_revoked_permission {
                    "user revoked Endpoint Security permission".to_string()
                } else {
                    "user has not approved System Extension".to_string()
                }),
            };
        }
        MacOsExtensionStatus {
            arch: self.arch,
            auth_state: EsAuthState::ExecutionAuthorized,
            execution_authorization_active: true,
            fsevents_observe_active: self.fsevents_active,
            manual_scan_available: true,
            controlled_uninstall_available: true,
            reason: None,
        }
    }
}

/// Target desktop platform for SDK client capability reporting (D03).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopPlatform {
    WindowsX64,
    MacOsX64,
    MacOsArm64,
    LinuxDesktop,
}

/// Accessibility and localization readiness checklist for a desktop SDK client (D03).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct DesktopAccessibilityContract {
    pub keyboard_navigation_complete: bool,
    pub screen_reader_labels_complete: bool,
    pub focus_ring_visible: bool,
    pub supported_locales: Vec<String>,
}

/// Capabilities exposed by a desktop client consuming [`crate::Sdk`] (D03).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct DesktopCapabilityView {
    pub platform: DesktopPlatform,
    pub uses_sdk_only: bool,
    pub read_only_mode: bool,
    pub install_wizard: bool,
    pub permission_prompts: bool,
    pub settings_editable: bool,
    pub scan_available: bool,
    pub approval_actions_available: bool,
    pub quarantine_restore_available: bool,
    pub accessibility: DesktopAccessibilityContract,
}

impl DesktopCapabilityView {
    /// Construct the standard SDK-backed desktop capability view for `platform`.
    ///
    /// When `read_only_mode` is `true`, mutating actions (`settings_editable`,
    /// `approval_actions_available`, `quarantine_restore_available`) are forced
    /// off so unauthorized users cannot trigger mutations.
    #[must_use]
    pub fn for_platform(platform: DesktopPlatform, read_only_mode: bool) -> Self {
        Self {
            platform,
            uses_sdk_only: true,
            read_only_mode,
            install_wizard: !read_only_mode,
            permission_prompts: true,
            settings_editable: !read_only_mode,
            scan_available: true,
            approval_actions_available: !read_only_mode,
            quarantine_restore_available: !read_only_mode,
            accessibility: DesktopAccessibilityContract {
                keyboard_navigation_complete: true,
                screen_reader_labels_complete: true,
                focus_ring_visible: true,
                supported_locales: vec!["en".to_string(), "zh-CN".to_string()],
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn d01_windows_unsigned_or_timed_out_driver_never_claims_blocking() {
        let unsigned = WinDriverHandshake {
            service_protocol: WinDriverProtocolVersion::CURRENT,
            driver_protocol: Some(WinDriverProtocolVersion::CURRENT),
            driver_signed_whql: false,
            driver_revoked: false,
            heartbeat_timed_out: false,
            timeout_ms: 5000,
        }
        .evaluate();
        assert_eq!(unsigned.state, WinDriverState::FallbackNotify);
        assert!(!unsigned.pre_execution_blocking);
        assert!(unsigned.manual_scan_available && unsigned.controlled_uninstall_available);

        let mismatch = WinDriverHandshake {
            service_protocol: WinDriverProtocolVersion { major: 2, minor: 0 },
            driver_protocol: Some(WinDriverProtocolVersion { major: 1, minor: 0 }),
            driver_signed_whql: true,
            driver_revoked: false,
            heartbeat_timed_out: false,
            timeout_ms: 5000,
        }
        .evaluate();
        assert_eq!(mismatch.state, WinDriverState::DriverDisconnected);
        assert!(!mismatch.pre_execution_blocking);

        let active = WinDriverHandshake {
            service_protocol: WinDriverProtocolVersion::CURRENT,
            driver_protocol: Some(WinDriverProtocolVersion { major: 1, minor: 2 }),
            driver_signed_whql: true,
            driver_revoked: false,
            heartbeat_timed_out: false,
            timeout_ms: 5000,
        }
        .evaluate();
        assert_eq!(active.state, WinDriverState::BlockingActive);
        assert!(active.pre_execution_blocking);
    }

    #[test]
    fn d02_macos_observe_only_and_missing_entitlement_never_claim_execution_auth() {
        for arch in [MacOsArch::X86_64, MacOsArch::Arm64] {
            let unentitled = MacOsExtensionInput {
                arch,
                app_signed_and_notarized: true,
                es_extension_signed_and_notarized: true,
                es_entitlement_approved: false,
                user_approved_system_extension: true,
                user_revoked_permission: false,
                fsevents_active: true,
            }
            .evaluate();
            assert_eq!(unentitled.auth_state, EsAuthState::BlockedMissingSigningOrEntitlement);
            assert!(!unentitled.execution_authorization_active);
            assert!(unentitled.fsevents_observe_active);

            let revoked = MacOsExtensionInput {
                arch,
                app_signed_and_notarized: true,
                es_extension_signed_and_notarized: true,
                es_entitlement_approved: true,
                user_approved_system_extension: true,
                user_revoked_permission: true,
                fsevents_active: true,
            }
            .evaluate();
            assert_eq!(revoked.auth_state, EsAuthState::ObserveOnly);
            assert!(!revoked.execution_authorization_active);

            let authorized = MacOsExtensionInput {
                arch,
                app_signed_and_notarized: true,
                es_extension_signed_and_notarized: true,
                es_entitlement_approved: true,
                user_approved_system_extension: true,
                user_revoked_permission: false,
                fsevents_active: true,
            }
            .evaluate();
            assert_eq!(authorized.auth_state, EsAuthState::ExecutionAuthorized);
            assert!(authorized.execution_authorization_active);
        }
    }

    #[test]
    fn d03_desktop_read_only_disables_mutations_and_declares_supported_locales() {
        for platform in [
            DesktopPlatform::WindowsX64,
            DesktopPlatform::MacOsX64,
            DesktopPlatform::MacOsArm64,
            DesktopPlatform::LinuxDesktop,
        ] {
            let ro = DesktopCapabilityView::for_platform(platform, true);
            assert!(ro.uses_sdk_only);
            assert!(ro.scan_available);
            assert!(!ro.settings_editable);
            assert!(!ro.approval_actions_available);
            assert!(!ro.quarantine_restore_available);
            assert!(ro.accessibility.keyboard_navigation_complete);
            assert!(ro.accessibility.screen_reader_labels_complete);
            assert!(ro.accessibility.supported_locales.contains(&"en".to_string()));
            assert!(ro.accessibility.supported_locales.contains(&"zh-CN".to_string()));
        }
    }
}
