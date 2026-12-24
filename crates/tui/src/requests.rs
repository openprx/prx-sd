//! What the screens ask the event loop to do, and what comes back.
//!
//! Input handling never awaits an SDK call (plan 6.8): a key changes the
//! state and puts a [`Call`] (or a job request) in the app's outbox; the
//! loop runs it in a task of its own and sends the [`Reply`] back as a
//! message. A call that changes state on disk is "in flight" while it runs
//! ([`Call::changes_state`]), so that the watchdog and the quit path wait
//! for it (plan batch 4b).

use prx_sd_sdk::{
    AdblockEnableReport, AdblockLogEntry, AdblockStatus, AdblockSyncReport, AdblockVerdict, CancelToken,
    DeleteAllReport, EngineInfo, Finding, QuarantineEntry, QuarantineId, QuarantineStats, RestoreOptions,
    RestoreReport, RestoreTarget, ScanEvent, ScanRequest, ScanSummary, SdkError, Settings, SettingsPatch, UpdateEvent,
    UpdateOutcome, UpdateRequest,
};
use tokio::sync::mpsc;

/// A one-shot SDK call.
#[derive(Debug, Clone)]
pub enum Call {
    /// Move the file of a finding into the vault.
    QuarantineFinding(Box<Finding>),
    /// Read the quarantine: its entries and its totals.
    QuarantineLoad,
    /// Restore an entry (and remove it from the vault).
    QuarantineRestore {
        entry: Box<QuarantineEntry>,
        target: RestoreTarget,
        options: RestoreOptions,
    },
    /// Delete one entry for good.
    QuarantineDelete(Box<QuarantineEntry>),
    /// Delete every entry.
    QuarantineDeleteAll,
    /// Read the engine and signature summary.
    EngineInfo,
    /// Read the settings.
    SettingsLoad,
    /// Apply a change to `config.json`. The patch can carry the API key: its
    /// `Debug` is redacted, and it is never logged.
    SaveSettings(Box<SettingsPatch>),
    /// Read the ad-blocking state (local cache only) and the newest entries
    /// of the block log.
    AdblockLoad,
    /// Turn ad blocking on: writes the hosts file. Only after a confirmation.
    AdblockEnable,
    /// Turn ad blocking off: edits the hosts file. Only after a confirmation.
    AdblockDisable,
    /// Download the filter lists again.
    AdblockSync,
    /// Check a domain or URL against the cached lists.
    AdblockCheck(String),
}

impl Call {
    /// Whether the call changes state on disk (quarantine, settings, the
    /// hosts file and the ad-block cache): it counts as in flight while it
    /// runs.
    pub const fn changes_state(&self) -> bool {
        match self {
            Self::QuarantineFinding(_)
            | Self::QuarantineRestore { .. }
            | Self::QuarantineDelete(_)
            | Self::QuarantineDeleteAll
            | Self::SaveSettings(_)
            | Self::AdblockEnable
            | Self::AdblockDisable
            | Self::AdblockSync => true,
            Self::QuarantineLoad
            | Self::EngineInfo
            | Self::SettingsLoad
            | Self::AdblockLoad
            | Self::AdblockCheck(_) => false,
        }
    }
}

/// What the Quarantine screen shows.
#[derive(Debug, Clone)]
pub struct QuarantineData {
    /// Newest first.
    pub entries: Vec<QuarantineEntry>,
    pub stats: QuarantineStats,
}

/// The result of a [`Call`], with what the screen needs to show it.
#[derive(Debug)]
pub enum Reply {
    /// `quarantine_finding`: the finding (to mark its row) and the result.
    QuarantineFinding {
        finding: Box<Finding>,
        result: Result<QuarantineId, SdkError>,
    },
    /// `quarantine_list` and `quarantine_stats`.
    QuarantineLoaded(Result<Box<QuarantineData>, SdkError>),
    /// `quarantine_restore`, with the step that was tried: a refusal that
    /// needs another answer continues from it.
    QuarantineRestored {
        entry: Box<QuarantineEntry>,
        target: RestoreTarget,
        options: RestoreOptions,
        result: Result<RestoreReport, SdkError>,
    },
    /// `quarantine_delete`.
    QuarantineDeleted {
        entry: Box<QuarantineEntry>,
        result: Result<(), SdkError>,
    },
    /// `quarantine_delete_all`.
    QuarantineDeletedAll(Result<DeleteAllReport, SdkError>),
    /// `engine_info`.
    EngineInfoLoaded(Result<Box<EngineInfo>, SdkError>),
    /// `settings`.
    SettingsLoaded(Result<Box<Settings>, SdkError>),
    /// `save_settings_with_receipt`: full adoption receipt preserving disk save vs engine adoption (R5-01 / W5-01).
    SettingsSaved(Result<Box<prx_sd_sdk::SettingsApplyReceipt>, SdkError>),
    /// `adblock_status` and `adblock_log`, each with its own result.
    AdblockLoaded {
        status: Result<Box<AdblockStatus>, SdkError>,
        log: Result<Vec<AdblockLogEntry>, SdkError>,
    },
    /// `adblock_enable`.
    AdblockEnabled(Result<AdblockEnableReport, SdkError>),
    /// `adblock_disable`.
    AdblockDisabled(Result<(), SdkError>),
    /// `adblock_sync`.
    AdblockSynced(Result<AdblockSyncReport, SdkError>),
    /// `adblock_check`, with the input as it was sent.
    AdblockChecked {
        input: String,
        result: Result<AdblockVerdict, SdkError>,
    },
}

/// A request the loop carries out.
#[derive(Debug, Clone)]
pub enum Request {
    /// Start a scan job.
    StartScan(ScanRequest),
    /// Start a signature update (or its check).
    StartUpdate(UpdateRequest),
    /// A one-shot call.
    Call(Call),
}

/// An item of a running scan, in order.
#[derive(Debug)]
pub enum ScanItem {
    /// An event of the job (the last one is `Finished`).
    Event(ScanEvent),
    /// The job ended: its result. An error here is a failure; a cancelled
    /// scan ends with `Finished` and `Ok`.
    Ended(Result<ScanSummary, SdkError>),
}

/// An item of a running signature update, in order.
#[derive(Debug)]
pub enum UpdateItem {
    /// An event of the job (the last one is `Finished`).
    Event(UpdateEvent),
    /// The job ended: its result.
    Ended(Result<UpdateOutcome, SdkError>),
}

/// A running signature update: the way to cancel it and its items.
#[derive(Debug)]
pub struct UpdateRun {
    pub cancel: CancelToken,
    pub items: mpsc::Receiver<UpdateItem>,
}

/// A running scan: the way to cancel it and its items.
#[derive(Debug)]
pub struct ScanRun {
    pub cancel: CancelToken,
    pub items: mpsc::Receiver<ScanItem>,
}
