//! Messages for the typed values of the SDK (plan 6.10, "SDK values").
//!
//! The TUI never shows the SDK's English `Display` text or hints as the
//! message. Each typed value maps to a catalogue message; free text from the
//! SDK (paths, engine and I/O details, reasons) is passed as a sanitised,
//! untranslated argument. The SDK enums are `#[non_exhaustive]`: a variant
//! this version does not know renders a generic message and logs a warning.

use prx_sd_sdk::{
    ActionTaken, AdblockCategory, ConfigLayout, DataDirCause, DetectOnlyReason, DetectionKind, Enforcement, ErrorCode,
    HashDbOffReason, HealthWarning, JobKind, Operation, Privilege, Refusal, SdkError, ServiceProofFailure,
    ServiceState, Verdict,
};

use super::{Msg, msg};
use crate::cli_commands;
use crate::owner::{HintContext, sudo_tui_command};
use crate::sanitize::SafeText;

/// A typed value with a message of its own.
pub trait Localize {
    fn msg(&self) -> Msg;
}

/// Generic message for a variant added by a newer SDK.
fn unknown(kind: &'static str) -> Msg {
    tracing::warn!(kind, "SDK value without a message in this version");
    msg::errors_unknown_value()
}

/// What to do about a permission problem in the data directory (batch 3b
/// `sudo` rule, from the batch 3a audit R2-2): run the TUI as the
/// directory's owner; `sudo sd tui --data-dir <dir>` only when that owner
/// is root.
pub fn owner_hint(ctx: &HintContext) -> Msg {
    let tui = SafeText::new(cli_commands::TUI);
    match ctx.owner {
        Some(0) => msg::errors_hint_root_owned(&sudo_tui_command(&ctx.data_dir)),
        Some(uid) => msg::errors_hint_owner(&tui, u64::from(uid)),
        None => msg::errors_hint_owner_unknown(&tui),
    }
}

/// The message of a permission-denied operation and, where one applies,
/// what to do about it. `sudo` is suggested only for the hosts file.
pub fn operation_parts(operation: Operation, ctx: &HintContext) -> Vec<Msg> {
    match operation {
        Operation::ModifyHostsFile => {
            vec![msg::errors_operation_modify_hosts_file(&SafeText::new(
                cli_commands::SUDO_TUI,
            ))]
        }
        Operation::ReadDataDir => vec![msg::errors_operation_read_data_dir(), owner_hint(ctx)],
        Operation::WriteDataDir => vec![msg::errors_operation_write_data_dir(), owner_hint(ctx)],
        Operation::ReadQuarantine => vec![msg::errors_operation_read_quarantine(), owner_hint(ctx)],
        Operation::WriteQuarantine => vec![msg::errors_operation_write_quarantine(), owner_hint(ctx)],
        Operation::RestoreFile => vec![msg::errors_operation_restore_file(), owner_hint(ctx)],
        Operation::ReadFile => vec![msg::errors_operation_read_file()],
        Operation::WatchPath => vec![msg::errors_operation_watch_path()],
        Operation::ReplaceFile => vec![msg::errors_operation_replace_file()],
        Operation::RemoveFile => vec![msg::errors_operation_remove_file()],
        _ => vec![unknown("Operation")],
    }
}

impl Localize for ErrorCode {
    fn msg(&self) -> Msg {
        match self {
            Self::InvalidInput => msg::errors_error_code_invalid_input(),
            Self::NotFound => msg::errors_error_code_not_found(),
            Self::Ambiguous => msg::errors_error_code_ambiguous(),
            Self::AlreadyExists => msg::errors_error_code_already_exists(),
            Self::PermissionDenied => msg::errors_error_code_permission_denied(),
            Self::Refused => msg::errors_error_code_refused(),
            Self::NeedsConfirmation => msg::errors_error_code_needs_confirmation(),
            Self::NotSupported => msg::errors_error_code_not_supported(),
            Self::Busy => msg::errors_error_code_busy(),
            Self::Cancelled => msg::errors_error_code_cancelled(),
            Self::Network => msg::errors_error_code_network(),
            Self::Integrity => msg::errors_error_code_integrity(),
            Self::Corrupt => msg::errors_error_code_corrupt(),
            Self::Io => msg::errors_error_code_io(),
            Self::Engine => msg::errors_error_code_engine(),
            _ => {
                tracing::warn!(code = ?self, "SDK error code without a message in this version");
                msg::errors_error_code_unknown()
            }
        }
    }
}

impl Localize for Refusal {
    fn msg(&self) -> Msg {
        match self {
            Self::SystemDirectory => msg::errors_refusal_system_directory(),
            Self::ParentDirComponent => msg::errors_refusal_parent_dir_component(),
            Self::Symlink => msg::errors_refusal_symlink(),
            Self::NotARegularFile => msg::errors_refusal_not_a_regular_file(),
            Self::ArchiveEntryEscapes => msg::errors_refusal_archive_entry_escapes(),
            Self::ArchiveEntryLink => msg::errors_refusal_archive_entry_link(),
            Self::ArchiveTooLarge => msg::errors_refusal_archive_too_large(),
            Self::DataDirNotTrusted => msg::errors_refusal_data_dir_not_trusted(),
            // Contract A33; the path the error carries names the entry.
            Self::SignatureDbUntrusted { .. } => msg::errors_refusal_signature_db_untrusted(),
            Self::TargetChanged => msg::errors_refusal_target_changed(),
            Self::HardLinked => msg::errors_refusal_hard_linked(),
            Self::VaultFull => msg::errors_refusal_vault_full(),
            Self::TooLarge => msg::errors_refusal_too_large(),
            Self::UntrustedVault => msg::errors_refusal_untrusted_vault(),
            Self::OwnershipNotApplied => msg::errors_refusal_ownership_not_applied(),
            // Without the path the cause still reads; `error_parts` gives it.
            Self::UntrustedDataDir { cause, owner } => untrusted_data_dir(*cause, *owner, &SafeText::default()),
            _ => unknown("Refusal"),
        }
    }
}

/// The message of a refusal because the data directory is not trusted
/// (contract A28): one key per cause. As root, updates run only on a data
/// directory whose whole path is root's; the text says to run as the
/// directory's owner and never suggests `sudo`.
fn untrusted_data_dir(cause: DataDirCause, owner: u32, path: &SafeText) -> Msg {
    match cause {
        DataDirCause::ForeignOwner => msg::errors_refusal_untrusted_data_dir_foreign_owner(u64::from(owner), path),
        DataDirCause::WritableByOthers => msg::errors_refusal_untrusted_data_dir_writable_by_others(path),
        DataDirCause::UntrustedMount => msg::errors_refusal_untrusted_data_dir_untrusted_mount(path),
        DataDirCause::HardLinked => msg::errors_refusal_untrusted_data_dir_hard_linked(path),
        _ => unknown("DataDirCause"),
    }
}

impl Localize for AdblockCategory {
    fn msg(&self) -> Msg {
        match self {
            Self::Ads => msg::network_category_ads(),
            Self::Tracking => msg::network_category_tracking(),
            Self::Malware => msg::network_category_malware(),
            Self::Social => msg::network_category_social(),
            Self::Annoyances => msg::network_category_annoyances(),
            Self::Unknown => msg::network_category_unknown(),
            _ => unknown("AdblockCategory"),
        }
    }
}

impl Localize for DetectionKind {
    fn msg(&self) -> Msg {
        match self {
            Self::Hash => msg::errors_detection_kind_hash(),
            Self::YaraRule => msg::errors_detection_kind_yara_rule(),
            Self::Heuristic => msg::errors_detection_kind_heuristic(),
            Self::Behavioral => msg::errors_detection_kind_behavioral(),
            _ => unknown("DetectionKind"),
        }
    }
}

impl Localize for JobKind {
    fn msg(&self) -> Msg {
        match self {
            Self::Scan => msg::errors_job_kind_scan(),
            Self::SignatureUpdate => msg::errors_job_kind_signature_update(),
            Self::AdblockSync => msg::errors_job_kind_adblock_sync(),
            Self::SessionMonitor => msg::errors_job_kind_session_monitor(),
            _ => unknown("JobKind"),
        }
    }
}

impl Localize for Privilege {
    fn msg(&self) -> Msg {
        match self {
            Self::Root => msg::errors_privilege_root(),
            Self::User { .. } => msg::errors_privilege_user(),
            Self::Unknown => msg::errors_privilege_unknown(),
            _ => unknown("Privilege"),
        }
    }
}

impl Localize for ServiceState {
    fn msg(&self) -> Msg {
        match self {
            Self::Running { pid, .. } => msg::errors_service_state_running(u64::from(*pid)),
            Self::StalePidFile { pid } => msg::errors_service_state_stale_pid_file(u64::from(*pid)),
            Self::NotDetected => msg::errors_service_state_not_detected(),
            _ => {
                tracing::warn!("SDK service state without a message in this version");
                msg::common_header_service_unknown()
            }
        }
    }
}

impl Localize for Verdict {
    fn msg(&self) -> Msg {
        match self {
            Self::Malicious => msg::common_verdict_malicious(),
            Self::Suspicious => msg::common_verdict_suspicious(),
            Self::Clean => msg::common_verdict_clean(),
        }
    }
}

impl Localize for HealthWarning {
    fn msg(&self) -> Msg {
        match self {
            Self::SignaturesNeverUpdated => msg::errors_health_warning_signatures_never_updated(),
            Self::SignaturesStale { days } => msg::errors_health_warning_signatures_stale(*days),
            Self::NoYaraRules => msg::errors_health_warning_no_yara_rules(),
            Self::SignatureDbUnreadable => msg::errors_health_warning_signature_db_unreadable(),
            // Contract A33, message M2 of P008 design 16.7.
            Self::SignatureDbUntrusted => {
                msg::errors_health_warning_signature_db_untrusted(&SafeText::new(UPDATE_COMMAND))
            }
            Self::ServiceNotDetected => msg::errors_health_warning_service_not_detected(),
            Self::StalePidFile { pid } => msg::errors_health_warning_stale_pid_file(u64::from(*pid)),
            Self::DataDirNotWritable => msg::errors_health_warning_data_dir_not_writable(),
            Self::QuarantineUnreadable => msg::errors_health_warning_quarantine_unreadable(),
            Self::ServiceNotVerified { pid: Some(pid) } => {
                msg::errors_health_warning_service_not_verified(u64::from(*pid))
            }
            Self::ServiceNotVerified { pid: None } => msg::errors_health_warning_service_not_verified_no_pid(),
            Self::ServiceUsesOtherDataDir { data_dir } => {
                msg::errors_health_warning_service_uses_other_data_dir(&SafeText::from_path(data_dir.as_path()))
            }
            Self::ServiceWatchesNothing => msg::errors_health_warning_service_watches_nothing(),
            Self::ServiceDetectOnly { reason } => reason.msg(),
            Self::YaraRuleFilesFailed { count } => msg::errors_health_warning_yara_rule_files_failed(*count),
            Self::YaraCountsStale => msg::errors_health_warning_yara_counts_stale(),
            Self::YaraCountsMissing => msg::errors_health_warning_yara_counts_missing(),
            Self::DataDirUntrusted => msg::errors_health_warning_data_dir_untrusted(),
            _ => unknown("HealthWarning"),
        }
    }
}

/// The update command named in a message. Never translated (plan 6.10).
const UPDATE_COMMAND: &str = "sd update";

/// Why a scan did not use the signature database of the data directory
/// (contract A33): message M1 of P008 design 16.7, shown under a scan result
/// whose `ScanSummary::hash_db` is `not_used`.
impl Localize for HashDbOffReason {
    fn msg(&self) -> Msg {
        match self {
            Self::DataDirUntrusted => msg::scan_hash_db_not_used_untrusted_dir(),
            Self::DatabaseUntrusted => msg::scan_hash_db_not_used_untrusted_db(),
            _ => unknown("HashDbOffReason"),
        }
    }
}

/// The health line of a service that only detects, for its reason (the
/// reason has no message of its own).
impl Localize for DetectOnlyReason {
    fn msg(&self) -> Msg {
        match self {
            Self::NoAuthSource => msg::errors_health_warning_service_detect_only_no_auth_source(),
            Self::BlockOff => msg::errors_health_warning_service_detect_only_block_off(),
            Self::VerdictUnavailable => msg::errors_health_warning_service_detect_only_verdict_unavailable(),
            Self::PartialCoverage => msg::errors_health_warning_service_detect_only_partial_coverage(),
            Self::UnconfinedWorkers => msg::errors_health_warning_service_detect_only_unconfined_workers(),
            Self::DefaultProtectionOff => msg::errors_health_warning_service_detect_only_default_protection_off(),
            Self::BaselinePending => msg::errors_health_warning_service_detect_only_baseline_pending(),
            Self::NotReported => msg::errors_health_warning_service_detect_only_not_reported(),
            // `Unspecified`, and a reason a newer SDK adds: the generic line,
            // which still says the service does not block.
            _ => msg::errors_health_warning_service_detect_only_unspecified(),
        }
    }
}

impl Localize for Enforcement {
    fn msg(&self) -> Msg {
        match self {
            Self::Blocking => msg::errors_enforcement_blocking(),
            Self::DetectOnly => msg::errors_enforcement_detect_only(),
            // `Unknown`, and a value a newer SDK adds: never "blocking".
            _ => msg::errors_enforcement_unknown(),
        }
    }
}

impl Localize for ServiceProofFailure {
    fn msg(&self) -> Msg {
        match self {
            Self::DirectoryNotTrusted => msg::errors_service_proof_failure_directory_not_trusted(),
            Self::SocketNotTrusted => msg::errors_service_proof_failure_socket_not_trusted(),
            Self::ConnectFailed => msg::errors_service_proof_failure_connect_failed(),
            Self::PeerNotRoot => msg::errors_service_proof_failure_peer_not_root(),
            Self::PeerPidMismatch => msg::errors_service_proof_failure_peer_pid_mismatch(),
            Self::Timeout => msg::errors_service_proof_failure_timeout(),
            Self::BadReply => msg::errors_service_proof_failure_bad_reply(),
            Self::Stalled => msg::errors_service_proof_failure_stalled(),
            _ => unknown("ServiceProofFailure"),
        }
    }
}

impl Localize for ConfigLayout {
    fn msg(&self) -> Msg {
        match self {
            Self::Flat => msg::errors_config_layout_flat(),
            Self::Nested => msg::errors_config_layout_nested(),
            Self::Mixed => msg::errors_config_layout_mixed(),
            Self::Absent => msg::errors_config_layout_absent(),
            _ => unknown("ConfigLayout"),
        }
    }
}

impl Localize for ActionTaken {
    fn msg(&self) -> Msg {
        match self {
            Self::ReportOnly => msg::errors_action_taken_report_only(),
            Self::Quarantined { quarantine_id } => msg::errors_action_taken_quarantined(&SafeText::new(quarantine_id)),
            Self::Blocked => msg::errors_action_taken_blocked(),
            Self::ProcessKilled { pid, name } => {
                msg::errors_action_taken_process_killed(u64::from(*pid), &SafeText::new(name))
            }
            Self::PersistenceCleaned {
                persistence_type,
                detail,
            } => msg::errors_action_taken_persistence_cleaned(&SafeText::new(persistence_type), &SafeText::new(detail)),
            Self::Deleted => msg::errors_action_taken_deleted(),
            Self::NetworkIsolated => msg::errors_action_taken_network_isolated(),
            Self::AddedToBlocklist => msg::errors_action_taken_added_to_blocklist(),
            Self::Whitelisted => msg::errors_action_taken_whitelisted(),
            _ => unknown("ActionTaken"),
        }
    }
}

/// Details for the `what` identifiers of `SdkError` (stable identifiers,
/// plan 6.10); an unknown one is shown untranslated.
fn subject(what: &'static str, detail: &str) -> Msg {
    let detail = SafeText::new_capped(detail);
    match what {
        "config.json" => msg::errors_subject_config(&detail),
        "file" => msg::errors_subject_file(&detail),
        "quarantine entry" => msg::errors_subject_quarantine_entry(&detail),
        "quarantine" => msg::errors_subject_quarantine(&detail),
        "signature database" => msg::errors_subject_signature_database(&detail),
        "hosts file" => msg::errors_subject_hosts_file(&detail),
        "blocklist domains" => msg::errors_subject_blocklist_domains(&detail),
        other => msg::errors_subject(&SafeText::new(other), &detail),
    }
}

/// Details for the `field` identifiers of `SdkError::InvalidInput`.
fn invalid_field(field: &'static str, reason: &str) -> Msg {
    let reason = SafeText::new_capped(reason);
    match field {
        "targets" => msg::errors_invalid_targets(&reason),
        "data_dir" => msg::errors_invalid_data_dir(&reason),
        "exclude_paths" => msg::errors_invalid_exclude_paths(&reason),
        "quarantine id" => msg::errors_invalid_quarantine_id(&reason),
        "restore target" => msg::errors_invalid_restore_target(&reason),
        other => msg::errors_invalid_field(&SafeText::new(other), &reason),
    }
}

fn path_detail(path: &prx_sd_sdk::SdkPath) -> Msg {
    msg::errors_path(&SafeText::from_path(path.as_path()))
}

/// An SDK error as a headline (its code) followed by details, each its own
/// message; the caller joins them. Free text from the SDK is cut to
/// `sanitize::MAX_RAW_BYTES` before it is sanitised.
pub fn error_parts(err: &SdkError, ctx: &HintContext) -> Vec<Msg> {
    let mut parts = vec![err.code().msg()];
    match err {
        SdkError::InvalidInput { field, reason } => parts.push(invalid_field(field, reason)),
        SdkError::NotFound { what, id } => parts.push(subject(what, id)),
        SdkError::Ambiguous { prefix, matches, .. } => {
            parts.push(msg::errors_ambiguous(&SafeText::new_capped(prefix), *matches));
        }
        SdkError::AlreadyExists { path } => parts.push(path_detail(path)),
        SdkError::PermissionDenied { operation, path, .. } => {
            parts.extend(operation_parts(*operation, ctx));
            parts.extend(path.as_ref().map(path_detail));
        }
        SdkError::Refused {
            reason: Refusal::UntrustedDataDir { cause, owner },
            path,
            ..
        } => {
            let path = path
                .as_ref()
                .map_or_else(SafeText::default, |p| SafeText::from_path(p.as_path()));
            parts.push(untrusted_data_dir(*cause, *owner, &path));
        }
        SdkError::Refused { reason, path, .. } => {
            parts.push(reason.msg());
            parts.extend(path.as_ref().map(path_detail));
        }
        SdkError::NotSupported { what, hint } => parts.push(subject(what, hint)),
        SdkError::Busy { job } => parts.push(job.msg()),
        SdkError::Integrity { what, expected, actual } => parts.push(msg::errors_integrity(
            &SafeText::new(what),
            &SafeText::new_capped(expected),
            &SafeText::new_capped(actual),
        )),
        SdkError::Corrupt { what, detail } => parts.push(subject(what, detail)),
        SdkError::Network { .. } | SdkError::Io { .. } | SdkError::Engine { .. } => {
            // Free text: "context: message", untranslated, as a log line.
            parts.push(msg::errors_details(&SafeText::new_capped(&err.to_string())));
        }
        _ => parts.push(msg::errors_details(&SafeText::new_capped(&err.to_string()))),
    }
    parts
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use prx_sd_sdk::SdkPath;

    use super::*;
    use crate::i18n::{Catalog, Locale, Part};

    fn ctx(owner: Option<u32>) -> HintContext {
        HintContext {
            data_dir: "/srv/prx-sd".into(),
            owner,
        }
    }

    /// Every variant of every SDK enum that exists in this version. The SDK
    /// enums carry no `ALL` constant yet (plan L8), so the list is by hand;
    /// a batch that adds a variant extends it.
    fn every_value() -> Vec<(String, Msg)> {
        let mut out: Vec<(String, Msg)> = Vec::new();
        let mut add = |name: String, m: Msg| out.push((name, m));
        for v in [
            ErrorCode::InvalidInput,
            ErrorCode::NotFound,
            ErrorCode::Ambiguous,
            ErrorCode::AlreadyExists,
            ErrorCode::PermissionDenied,
            ErrorCode::Refused,
            ErrorCode::NeedsConfirmation,
            ErrorCode::NotSupported,
            ErrorCode::Busy,
            ErrorCode::Cancelled,
            ErrorCode::Network,
            ErrorCode::Integrity,
            ErrorCode::Corrupt,
            ErrorCode::Io,
            ErrorCode::Engine,
        ] {
            add(format!("{v:?}"), v.msg());
        }
        for v in [
            Refusal::SystemDirectory,
            Refusal::ParentDirComponent,
            Refusal::Symlink,
            Refusal::NotARegularFile,
            Refusal::ArchiveEntryEscapes,
            Refusal::ArchiveEntryLink,
            Refusal::ArchiveTooLarge,
            Refusal::DataDirNotTrusted,
            Refusal::SignatureDbUntrusted {
                cause: prx_sd_sdk::SignatureDbCause::WritableByOthers,
                owner: Some(0),
            },
            Refusal::TargetChanged,
            Refusal::HardLinked,
            Refusal::VaultFull,
            Refusal::TooLarge,
            Refusal::UntrustedVault,
            Refusal::OwnershipNotApplied,
            Refusal::UntrustedDataDir {
                cause: DataDirCause::ForeignOwner,
                owner: 1000,
            },
            Refusal::UntrustedDataDir {
                cause: DataDirCause::WritableByOthers,
                owner: 0,
            },
            Refusal::UntrustedDataDir {
                cause: DataDirCause::UntrustedMount,
                owner: 0,
            },
            Refusal::UntrustedDataDir {
                cause: DataDirCause::HardLinked,
                owner: 0,
            },
        ] {
            add(format!("{v:?}"), v.msg());
        }
        for v in [
            DetectionKind::Hash,
            DetectionKind::YaraRule,
            DetectionKind::Heuristic,
            DetectionKind::Behavioral,
        ] {
            add(format!("{v:?}"), v.msg());
        }
        for v in [
            Operation::ModifyHostsFile,
            Operation::ReadDataDir,
            Operation::WriteDataDir,
            Operation::ReadQuarantine,
            Operation::WriteQuarantine,
            Operation::RestoreFile,
            Operation::ReadFile,
            Operation::WatchPath,
            Operation::ReplaceFile,
            Operation::RemoveFile,
        ] {
            add(format!("{v:?}"), operation_parts(v, &ctx(Some(1000))).remove(0));
        }
        for v in [
            JobKind::Scan,
            JobKind::SignatureUpdate,
            JobKind::AdblockSync,
            JobKind::SessionMonitor,
        ] {
            add(format!("{v:?}"), v.msg());
        }
        for v in [
            AdblockCategory::Ads,
            AdblockCategory::Tracking,
            AdblockCategory::Malware,
            AdblockCategory::Social,
            AdblockCategory::Annoyances,
            AdblockCategory::Unknown,
        ] {
            add(format!("{v:?}"), v.msg());
        }
        for v in [Privilege::Root, Privilege::User { uid: 1000 }, Privilege::Unknown] {
            add(format!("{v:?}"), v.msg());
        }
        for v in [
            ServiceState::Running { pid: 42, since: None },
            ServiceState::StalePidFile { pid: 42 },
            ServiceState::NotDetected,
        ] {
            add(format!("{v:?}"), v.msg());
        }
        for v in [Verdict::Malicious, Verdict::Suspicious, Verdict::Clean] {
            add(format!("{v:?}"), v.msg());
        }
        for v in [
            HealthWarning::SignaturesNeverUpdated,
            HealthWarning::SignaturesStale { days: 12 },
            HealthWarning::NoYaraRules,
            HealthWarning::SignatureDbUnreadable,
            HealthWarning::ServiceNotDetected,
            HealthWarning::StalePidFile { pid: 7 },
            HealthWarning::DataDirNotWritable,
            HealthWarning::QuarantineUnreadable,
            HealthWarning::ServiceNotVerified { pid: Some(7) },
            HealthWarning::ServiceNotVerified { pid: None },
            HealthWarning::ServiceUsesOtherDataDir {
                data_dir: SdkPath::from(PathBuf::from("/etc/prx-sd")),
            },
            HealthWarning::ServiceWatchesNothing,
            HealthWarning::YaraRuleFilesFailed { count: 3 },
            HealthWarning::YaraCountsStale,
            HealthWarning::YaraCountsMissing,
            HealthWarning::DataDirUntrusted,
            HealthWarning::SignatureDbUntrusted,
        ] {
            add(format!("{v:?}"), v.msg());
        }
        for v in [HashDbOffReason::DataDirUntrusted, HashDbOffReason::DatabaseUntrusted] {
            add(format!("{v:?}"), v.msg());
        }
        // Every reason, as the health line it gives: the seven wire values
        // (A29c and A29d included) and the two the client derives.
        for reason in ALL_REASONS {
            add(format!("{reason:?}"), HealthWarning::ServiceDetectOnly { reason }.msg());
        }
        for v in [
            ServiceProofFailure::DirectoryNotTrusted,
            ServiceProofFailure::SocketNotTrusted,
            ServiceProofFailure::ConnectFailed,
            ServiceProofFailure::PeerNotRoot,
            ServiceProofFailure::PeerPidMismatch,
            ServiceProofFailure::Timeout,
            ServiceProofFailure::BadReply,
            ServiceProofFailure::Stalled,
        ] {
            add(format!("{v:?}"), v.msg());
        }
        for v in [Enforcement::Blocking, Enforcement::DetectOnly, Enforcement::Unknown] {
            add(format!("{v:?}"), v.msg());
        }
        for v in [
            ConfigLayout::Flat,
            ConfigLayout::Nested,
            ConfigLayout::Mixed,
            ConfigLayout::Absent,
        ] {
            add(format!("{v:?}"), v.msg());
        }
        for v in [
            ActionTaken::ReportOnly,
            ActionTaken::Quarantined {
                quarantine_id: "q".into(),
            },
            ActionTaken::Blocked,
            ActionTaken::ProcessKilled {
                pid: 9,
                name: "n".into(),
            },
            ActionTaken::PersistenceCleaned {
                persistence_type: "cron".into(),
                detail: "d".into(),
            },
            ActionTaken::Deleted,
            ActionTaken::NetworkIsolated,
            ActionTaken::AddedToBlocklist,
            ActionTaken::Whitelisted,
        ] {
            add(format!("{v:?}"), v.msg());
        }
        out
    }

    /// Every `DetectOnlyReason` of this version.
    const ALL_REASONS: [DetectOnlyReason; 9] = [
        DetectOnlyReason::NoAuthSource,
        DetectOnlyReason::BlockOff,
        DetectOnlyReason::VerdictUnavailable,
        DetectOnlyReason::PartialCoverage,
        DetectOnlyReason::UnconfinedWorkers,
        DetectOnlyReason::DefaultProtectionOff,
        DetectOnlyReason::BaselinePending,
        DetectOnlyReason::Unspecified,
        DetectOnlyReason::NotReported,
    ];

    #[test]
    fn every_sdk_value_has_a_message() {
        let values = every_value();
        // The three terms before the last (contract A33):
        // `HealthWarning::SignatureDbUntrusted`, the two `HashDbOffReason`
        // values and `Refusal::SignatureDbUntrusted`; the last, the six
        // `AdblockCategory` values (batch 4d).
        assert_eq!(
            values.len(),
            15 + 18 + 4 + 10 + 4 + 3 + 3 + 3 + 12 + 9 + 8 + 3 + 4 + 4 + 9 + 1 + 2 + 1 + 6
        );
        // A reason's own message is its health line.
        for reason in ALL_REASONS {
            assert_eq!(
                reason.msg(),
                HealthWarning::ServiceDetectOnly { reason }.msg(),
                "{reason:?}"
            );
        }
        // The service's data directory is drawn safely.
        let catalog = Catalog::new();
        let hostile = HealthWarning::ServiceUsesOtherDataDir {
            data_dir: SdkPath::from(PathBuf::from("/etc/\u{1b}]0;x\u{7}")),
        };
        for locale in Locale::ALL {
            assert!(!catalog.plain(locale, &hostile.msg()).contains('\u{1b}'), "{locale:?}");
        }
        let fallback = msg::errors_unknown_value();
        let mut ids: Vec<&str> = Vec::new();
        for (name, m) in &values {
            assert_ne!(m.id(), fallback.id(), "{name} maps to the fallback");
            assert_ne!(m.id(), msg::errors_error_code_unknown().id(), "{name}");
            assert_ne!(m.id(), msg::common_header_service_unknown().id(), "{name}");
            for locale in Locale::ALL {
                let parts = catalog.format(locale, m);
                assert!(
                    !parts.iter().any(|p| matches!(p, Part::MissingKey(_))),
                    "{name} {locale:?}"
                );
                assert!(!catalog.plain(locale, m).trim().is_empty(), "{name} {locale:?}");
            }
            ids.push(m.id());
        }
        // One message per variant: no two variants of one enum share a key.
        let mut unique = ids.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), ids.len());

        // Every error variant has a headline and details in every locale.
        let errors = [
            SdkError::InvalidInput {
                field: "data_dir",
                reason: "empty".into(),
            },
            SdkError::InvalidInput {
                field: "\u{1b}[2Jodd",
                reason: "r".into(),
            },
            SdkError::NotFound {
                what: "quarantine entry",
                id: "abc".into(),
            },
            SdkError::Ambiguous {
                what: "quarantine entry",
                prefix: "ab".into(),
                matches: 2,
            },
            SdkError::AlreadyExists {
                path: SdkPath::from(PathBuf::from("/x\u{1b}")),
            },
            SdkError::PermissionDenied {
                operation: Operation::ModifyHostsFile,
                path: None,
                hint: "ignored".into(),
            },
            SdkError::Refused {
                reason: Refusal::Symlink,
                path: Some(SdkPath::from(PathBuf::from("/l"))),
                detail: None,
            },
            SdkError::NotSupported {
                what: "x",
                hint: "h".into(),
            },
            SdkError::Busy { job: JobKind::Scan },
            SdkError::Cancelled,
            SdkError::Network {
                context: "c".into(),
                message: "m".into(),
            },
            SdkError::Integrity {
                what: "w",
                expected: "e".into(),
                actual: "a".into(),
            },
            SdkError::Corrupt {
                what: "config.json",
                detail: "d".into(),
            },
            SdkError::Io {
                context: "c".into(),
                source: std::io::Error::other("boom\u{1b}"),
            },
            SdkError::Engine {
                context: "c".into(),
                message: "m".into(),
            },
        ];
        for err in &errors {
            let parts = error_parts(err, &ctx(Some(1000)));
            assert_eq!(parts.first().map(Msg::id), Some(err.code().msg().id()));
            for locale in Locale::ALL {
                for m in &parts {
                    let shown = catalog.plain(locale, m);
                    assert!(!shown.is_empty(), "{err:?} {locale:?}");
                    assert!(!shown.contains('\u{1b}'), "{shown:?}");
                }
            }
        }
        // The hint of the SDK is never the message; the TUI's own text is.
        let denied = error_parts(&errors[5], &ctx(Some(1000)));
        let text = catalog.plain(Locale::En, denied.get(1).unwrap());
        assert!(text.contains("sudo sd tui") && !text.contains("ignored"), "{text}");
    }

    /// The refusal of an adblock call on an untrusted data directory (P008
    /// batch 2b-F2) is shown from the catalogues: the refused headline, the
    /// reason in plain words with what to do, and the escaped directory.
    #[test]
    fn untrusted_data_dir_refusal_is_plain_catalogue_text() {
        let catalog = Catalog::new();
        let err = SdkError::Refused {
            reason: Refusal::DataDirNotTrusted,
            path: Some(SdkPath::from(PathBuf::from("/home/u/.prx-sd\u{1b}[2J"))),
            detail: None,
        };
        let shown = |locale: Locale| -> Vec<String> {
            error_parts(&err, &ctx(Some(1000)))
                .iter()
                .map(|m| catalog.plain(locale, m))
                .collect()
        };
        let en = shown(Locale::En);
        assert_eq!(en.len(), 3, "{en:?}");
        assert_eq!(
            en.get(1).map(String::as_str),
            Some(
                "The data directory is not trusted for this user: another user can change it, so nothing in it is \
                 used or changed. Run as its owner, or use a data directory only you can change"
            )
        );
        let zh = shown(Locale::ZhCn);
        assert!(
            zh.get(1).is_some_and(|t| t.starts_with("数据目录对当前用户不可信")),
            "{zh:?}"
        );
        for text in en.iter().chain(&zh) {
            assert!(!text.contains('\u{1b}'), "{text:?}");
            assert!(!text.contains("sudo"), "{text:?}");
            assert!(
                !text.contains("refused ("),
                "the SDK's English text is never shown: {text:?}"
            );
        }
    }

    /// `sudo` appears only for the hosts file, and `sudo sd tui --data-dir`
    /// only when root owns the data directory; otherwise the hint names the
    /// owner. Reading a file never suggests `sudo` (batch 3b `sudo` rule).
    #[test]
    fn sudo_hint_only_for_root_owned_data_dir() {
        let catalog = Catalog::new();
        let shown = |op: &Operation, owner: Option<u32>, locale: Locale| -> String {
            operation_parts(*op, &ctx(owner))
                .iter()
                .map(|m| catalog.plain(locale, m))
                .collect::<Vec<_>>()
                .join(" | ")
        };
        let data_dir_ops = [
            Operation::ReadDataDir,
            Operation::WriteDataDir,
            Operation::ReadQuarantine,
            Operation::WriteQuarantine,
            Operation::RestoreFile,
        ];
        for locale in Locale::ALL {
            for op in &data_dir_ops {
                let root = shown(op, Some(0), locale);
                assert!(
                    root.contains("sudo sd tui --data-dir /srv/prx-sd"),
                    "{op:?} {locale:?}: {root}"
                );
                let user = shown(op, Some(1000), locale);
                assert!(!user.contains("sudo"), "{op:?} {locale:?}: {user}");
                assert!(
                    user.contains("1000") && user.contains("sd tui"),
                    "{op:?} {locale:?}: {user}"
                );
                let unknown = shown(op, None, locale);
                assert!(!unknown.contains("sudo") && unknown.contains("sd tui"), "{unknown}");
            }
            for owner in [Some(0), Some(1000), None] {
                let hosts = shown(&Operation::ModifyHostsFile, owner, locale);
                assert!(
                    hosts.contains("sudo sd tui") && !hosts.contains("--data-dir"),
                    "{hosts}"
                );
                for op in [Operation::ReadFile, Operation::WatchPath] {
                    assert!(!shown(&op, owner, locale).contains("sudo"), "{op:?}");
                }
            }
        }
        // No message of any catalogue suggests `sudo` with another command.
        for (_, _, text) in crate::i18n::catalog::SOURCES {
            for line in text.lines().filter(|l| !l.trim_start().starts_with('#')) {
                assert!(!line.contains("sudo"), "commands belong in arguments: {line}");
            }
        }
    }

    /// Audit MF-5 (contract A28): every cause of an untrusted data
    /// directory has a message of its own in every locale, with the path,
    /// the owner where the cause has one, and no `sudo`.
    #[test]
    fn untrusted_data_dir_refusal_has_a_message_per_cause() {
        let catalog = Catalog::new();
        let unknown = msg::errors_unknown_value();
        let mut ids: Vec<&str> = Vec::new();
        for cause in [
            DataDirCause::ForeignOwner,
            DataDirCause::WritableByOthers,
            DataDirCause::UntrustedMount,
            DataDirCause::HardLinked,
        ] {
            let err = SdkError::Refused {
                reason: Refusal::UntrustedDataDir { cause, owner: 1234 },
                path: Some(SdkPath::from(PathBuf::from("/home/u/.prx-sd"))),
                detail: None,
            };
            let parts = error_parts(&err, &ctx(Some(1000)));
            let detail = parts.last().unwrap();
            assert_ne!(detail.id(), unknown.id(), "{cause:?}");
            ids.push(detail.id());
            for locale in Locale::ALL {
                let text = catalog.plain(locale, detail);
                assert!(text.contains("/home/u/.prx-sd"), "{cause:?} {locale:?}: {text}");
                assert!(!text.contains("sudo"), "{cause:?} {locale:?}: {text}");
                // The pseudo-locale accents the words; the commands stay as
                // they are only in the real languages.
                if locale != Locale::EnXa {
                    assert!(text.contains("sd update"), "{cause:?} {locale:?}: {text}");
                }
                assert_eq!(text.contains("1234"), cause == DataDirCause::ForeignOwner, "{cause:?}");
                assert!(
                    !catalog
                        .format(locale, detail)
                        .iter()
                        .any(|p| matches!(p, Part::MissingKey(_)))
                );
            }
        }
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 4, "one key per cause");
    }
}
