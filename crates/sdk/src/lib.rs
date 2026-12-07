//! Front-end API of the PRX-SD antivirus engine.
//!
//! [`Sdk`] is the single entry point for the terminal UI and any later front
//! end. It wraps the engine crates behind an async API on tokio: every call
//! that touches the disk or the engine runs off the calling runtime thread,
//! errors are typed ([`SdkError`]), and every public data type is
//! serialisable with paths as [`SdkPath`].
//!
//! The SDK returns raw data. File names, threat names, audit records and
//! error messages are attacker-influenced and can contain control characters,
//! escape sequences and bidi overrides; every front end must sanitise them
//! before display. Types that carry such text say so in their documentation.

mod adblock;
mod error;
mod job;
mod path;
mod privilege;
mod quarantine;
mod scan;
mod service_link;
mod settings;
mod status;
mod test_pause;
mod update;

use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

pub use adblock::{
    AdblockCategory, AdblockEnableReport, AdblockLogEntry, AdblockStatus, AdblockSyncReport, AdblockVerdict, FilterList,
};
pub use error::{
    Confirmation, DataDirCause, DirConfirmation, ErrorCode, ErrorDto, Operation, OwnerChangeConfirmation,
    OwnerChangeReason, Refusal, RefusalDetail, SdkError, SignatureDbCause, SymlinkReason,
};
pub use job::{CancelToken, EVENT_CAPACITY, Job, JobId, JobKind};
pub use path::SdkPath;
pub use privilege::{Capabilities, Privilege};
/// Whether a scan used the signature database of the data directory
/// (contract A33).
pub use prx_sd_core::{HashDbOffReason, HashDbState};
pub use quarantine::{
    DeleteAllReport, QuarantineEntry, QuarantineId, QuarantineStats, RestoreOptions, RestoreReport, RestoreTarget,
};
pub use scan::{DetectionKind, FileToken, Finding, ScanEvent, ScanJob, ScanRequest, ScanSummary};
pub use service_link::{
    BeaconBackend, BeaconInfo, EnforcementCell, Heartbeat, ServiceBeacon, ServiceLink, SourceLiveness,
};
pub use settings::{ConfigLayout, SecretUpdate, Settings, SettingsPatch, SettingsSource};
pub use status::{
    ActionTaken, AlertAction, AlertQuery, AlertRecord, Dashboard, DayCount, DetectOnlyReason, Enforcement, EngineInfo,
    FailedRuleFileInfo, HealthWarning, MAX_FAILED_RULE_FILES_INFO, Platform, ServiceProof, ServiceProofFailure,
    ServiceState, ServiceStatus, SignatureDbInfo, SystemService, Verdict, YaraRulesInfo, yara_rules_info,
};
pub use test_pause::pause_point;
pub use update::{InstallStage, SignatureSource, UpdateEvent, UpdateJob, UpdateLimits, UpdateOutcome, UpdateRequest};

/// Options for [`Sdk::open`]; build with [`SdkOptions::new`], or field by
/// field over [`SdkOptions::default`]. Non-exhaustive because later batches
/// add options.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SdkOptions {
    /// Data directory, resolved by the caller (`--data-dir` or `~/.prx-sd`).
    /// Must be absolute.
    #[serde(with = "path::as_sdk_path")]
    pub data_dir: PathBuf,
    /// Hosts file that adblock enable and disable edit; `None` for the
    /// system file (`/etc/hosts`, or the Windows equivalent). Set it to keep
    /// tests away from the real file. Must be absolute. Never read from
    /// serialised input: a file or a request cannot redirect the edit.
    #[serde(skip)]
    pub hosts_file: Option<SdkPath>,
    /// Where signature updates come from. Front ends keep the default (the
    /// public signatures repository); tests point it at a local server.
    /// Never read from serialised input.
    #[serde(skip)]
    pub signature_source: SignatureSource,
    /// Size limits of a signature update; they can only be lowered below the
    /// defaults (tests). Never read from serialised input.
    #[serde(skip)]
    pub update_limits: UpdateLimits,
    /// Where the status socket of the root service is probed: always the
    /// fixed system location served by root, except in the SDK's own tests
    /// (feature `test-hooks`). Private, and never read from serialised input.
    #[serde(skip)]
    service_link: ServiceLink,
}

impl SdkOptions {
    /// Options for the given data directory.
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
            hosts_file: None,
            signature_source: SignatureSource::default(),
            update_limits: UpdateLimits::default(),
            service_link: ServiceLink::system(),
        }
    }

    /// Use another hosts file than the system one.
    #[must_use]
    pub fn with_hosts_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.hosts_file = Some(SdkPath::from(path.into()));
        self
    }

    /// Take signature updates from another source than the public
    /// repository.
    #[must_use]
    pub fn with_signature_source(mut self, source: SignatureSource) -> Self {
        self.signature_source = source;
        self
    }

    /// Lower the size limits of a signature update.
    #[must_use]
    pub const fn with_update_limits(mut self, limits: UpdateLimits) -> Self {
        self.update_limits = limits;
        self
    }

    /// Probe the status socket at another location than the system one.
    /// Tests only (feature `test-hooks`).
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn with_service_link(mut self, link: ServiceLink) -> Self {
        self.service_link = link;
        self
    }
}

/// Locations inside the data directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DataPaths {
    pub data_dir: SdkPath,
    pub signatures: SdkPath,
    pub yara: SdkPath,
    pub quarantine: SdkPath,
    pub audit: SdkPath,
    pub adblock: SdkPath,
    pub config_file: SdkPath,
    pub pid_file: SdkPath,
}

impl DataPaths {
    fn new(data_dir: &std::path::Path) -> Self {
        let at = |name: &str| SdkPath::from(data_dir.join(name));
        Self {
            data_dir: SdkPath::from(data_dir),
            signatures: at("signatures"),
            yara: at("yara"),
            quarantine: at("quarantine"),
            audit: at("audit"),
            adblock: at("adblock"),
            config_file: at("config.json"),
            pid_file: at("prx-sd.pid"),
        }
    }
}

/// Handle to the engine for one data directory. Cheap to clone; `Send` and
/// `Sync`.
#[derive(Clone)]
pub struct Sdk {
    inner: Arc<Inner>,
}

struct Inner {
    paths: DataPaths,
    jobs: job::JobRegistry,
    /// Cached scan engine with the generation it was built for.
    engine: tokio::sync::Mutex<Option<(u64, prx_sd_core::ScanEngine)>>,
    /// Bumped by `invalidate_engine`; a cached engine of an older
    /// generation is rebuilt.
    engine_generation: std::sync::atomic::AtomicU64,
    /// Serialises `save_settings`.
    config_lock: tokio::sync::Mutex<()>,
    /// Serialises adblock enable, disable and sync.
    adblock_lock: tokio::sync::Mutex<()>,
    /// Hosts file edited by adblock enable and disable.
    hosts_file: PathBuf,
    /// Source of signature updates.
    signature_source: SignatureSource,
    /// Size limits of a signature update (the job is Unix-only).
    #[cfg(unix)]
    update_limits: UpdateLimits,
    /// Where the status socket of the root service is probed.
    service_link: ServiceLink,
    /// Effective uid the root guard of a signature update decides on, in
    /// place of the real one (unit tests drive the root rule without root).
    #[cfg(all(test, unix))]
    guard_euid: parking_lot::Mutex<Option<u32>>,
}

impl std::fmt::Debug for Sdk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sdk")
            .field("data_dir", &self.inner.paths.data_dir)
            .finish_non_exhaustive()
    }
}

impl Sdk {
    /// Open the SDK on a data directory.
    ///
    /// Synchronous and cheap: no engine load, no network, nothing created on
    /// disk. Fails with [`SdkError::InvalidInput`] only when `data_dir` is
    /// empty or not absolute; a missing directory is reported by the methods
    /// that need it.
    pub fn open(opts: SdkOptions) -> Result<Self, SdkError> {
        let SdkOptions {
            data_dir,
            hosts_file,
            signature_source,
            update_limits,
            service_link,
        } = opts;
        // The signature update job is Unix-only; nothing reads the limits elsewhere.
        #[cfg(not(unix))]
        let _ = update_limits;
        if data_dir.as_os_str().is_empty() {
            return Err(SdkError::invalid("data_dir", "empty"));
        }
        if !data_dir.is_absolute() {
            return Err(SdkError::invalid("data_dir", "not an absolute path"));
        }
        if hosts_file.as_ref().is_some_and(|h| !h.as_path().is_absolute()) {
            return Err(SdkError::invalid("hosts_file", "not an absolute path"));
        }
        Ok(Self {
            inner: Arc::new(Inner {
                paths: DataPaths::new(&data_dir),
                jobs: job::JobRegistry::default(),
                engine: tokio::sync::Mutex::new(None),
                engine_generation: std::sync::atomic::AtomicU64::new(0),
                config_lock: tokio::sync::Mutex::new(()),
                adblock_lock: tokio::sync::Mutex::new(()),
                hosts_file: hosts_file.map_or_else(|| privilege::hosts_file().to_path_buf(), SdkPath::into_path_buf),
                signature_source,
                #[cfg(unix)]
                update_limits: update_limits.clamped(),
                service_link,
                #[cfg(all(test, unix))]
                guard_euid: parking_lot::Mutex::new(None),
            }),
        })
    }

    /// Locations inside the data directory.
    pub fn data_paths(&self) -> &DataPaths {
        &self.inner.paths
    }

    /// Privilege of the current process. Synchronous and cheap.
    pub fn privilege(&self) -> Privilege {
        privilege::current()
    }
}

/// Run blocking work off the runtime thread.
async fn blocking<T, F>(f: F) -> Result<T, SdkError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, SdkError> + Send + 'static,
{
    tokio::task::spawn_blocking(f).await.map_err(|e| SdkError::Engine {
        context: "blocking task".to_string(),
        message: e.to_string(),
    })?
}
