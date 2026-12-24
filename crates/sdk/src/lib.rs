//! Front-end API of the Sylvode SD antivirus engine.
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
pub mod change_center;
mod error;
pub mod fleet;
pub mod health;
pub mod history;
mod job;
mod model_scan;
mod monitor;
mod path;
pub mod platform_contract;
mod privilege;
mod protection;
mod quarantine;
mod scan;
mod service_link;
mod settings;
pub mod skill_audit;
mod status;
mod test_pause;
mod update;
mod vault_migration;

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
pub use health::{HEALTH_SNAPSHOT_SCHEMA, HealthSnapshot, OverallAdoptionStatus, ReloadStatusSnapshot};
pub use job::{CancelToken, EVENT_CAPACITY, Job, JobId, JobKind};
pub use model_scan::{ModelScanProfile, ModelScanReport, ModelScanRequest};
pub use monitor::{MonitorEvent, MonitorJob, MonitorRequest, MonitorSummary};
pub use path::SdkPath;
pub use privilege::{Capabilities, Privilege};
pub use protection::{OriginView, TRUST_LIST_MAX, TrustClassView, TrustEntry, TrustExplanation, TrustFilter};
/// Whether a scan used the signature database of the data directory
/// (contract A33).
pub use prx_sd_core::{HashDbOffReason, HashDbState};
pub use prx_sd_models::report::{LoadPlanComparison, LoadPlanEntry, ModelLoadPlan, compare_load_plan};
pub use quarantine::{
    DeleteAllReport, QuarantineEntry, QuarantineId, QuarantineStats, RestoreOptions, RestoreReport, RestoreTarget,
};
pub use scan::{DetectionKind, FileToken, Finding, ScanCoverage, ScanEvent, ScanJob, ScanRequest, ScanSummary};
pub use service_link::{
    B0Cell, BeaconBackend, BeaconInfo, EnforcementCell, Heartbeat, ServiceBeacon, ServiceLink, SourceLiveness,
};
pub use settings::{
    ConfigLayout, FieldAdoptionState, FieldAdoptionStatus, SecretUpdate, Settings, SettingsApplyReceipt,
    SettingsApplyState, SettingsPatch, SettingsSource,
};
pub use status::{
    ActionTaken, AlertAction, AlertQuery, AlertRecord, B0Tier, Dashboard, DayCount, DegradedRow, DetectOnlyReason,
    Enforcement, EngineInfo, FailedRuleFileInfo, HealthWarning, MAX_FAILED_RULE_FILES_INFO, Platform,
    ProtectionAlertState, ProtectionStatusNotice, ServiceProof, ServiceProofFailure, ServiceState, ServiceStatus,
    SignatureDbInfo, SystemService, Verdict, YaraRulesInfo, yara_rules_info,
};
pub use test_pause::pause_point;
pub use update::{InstallStage, SignatureSource, UpdateEvent, UpdateJob, UpdateLimits, UpdateOutcome, UpdateRequest};
pub use vault_migration::{
    MigrationEvent, MigrationJob, MigrationKeptReason, MigrationOutcome, MigrationRequest, MigrationSummary,
};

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
    /// The engine cache (P002 batch 1e design 6): one lock over the cached
    /// engine and, through it, the open signature database. Taken with
    /// `lock_owned()` and held by the blocking task that builds the engine
    /// or reads the database statistics, so neither outlives the lock when
    /// a caller stops waiting.
    cache: Arc<tokio::sync::Mutex<CacheState>>,
    /// Bumped by `invalidate_engine`; a cached engine of an older
    /// generation is rebuilt.
    engine_generation: std::sync::atomic::AtomicU64,
    /// Serialises `save_settings`; taken with `lock_owned()` and held by the
    /// blocking write until it ends (batch 1d audit P2-1).
    config_lock: Arc<tokio::sync::Mutex<()>>,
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
    /// Counters and gates of the unit tests of the engine cache and the
    /// settings lock.
    #[cfg(test)]
    test_hooks: test_hooks::TestHooks,
}

/// What the engine cache holds (P002 batch 1e design 6).
///
/// The design's two slots, the signature database and the engine, are one
/// here: since P008 design 16 the engine owns the database it opened
/// through the gate, and [`prx_sd_core::ScanEngine::signature_db`] hands out
/// that handle, so the database slot is filled and cleared with the engine
/// slot by construction. While an engine is cached a status read takes its
/// statistics from that handle and never opens the database a second time.
///
/// heed 0.20.5 keeps every LMDB environment it opened in a process-wide
/// registry, and so open, until `prepare_for_closing`: a read-write
/// environment stays open for the life of the process once an engine (or an
/// update install) opened it, whether or not an engine is cached. Only the
/// read-only environment of a status read is closed again, by
/// `prx_sd_signatures::read_stats_read_only` itself, before the cache lock
/// is released.
#[derive(Default)]
struct CacheState {
    /// The cached engine with the generation it was built for.
    engine: Option<(u64, prx_sd_core::ScanEngine)>,
}

impl CacheState {
    /// The cached engine when it was built for `generation`; a stale one is
    /// dropped from the cache (its YARA rules and caches are freed once no
    /// running scan holds a clone; its LMDB environment stays registered and
    /// open in heed, and the next build of the same directory gets it back).
    fn current(&mut self, generation: u64) -> Option<&prx_sd_core::ScanEngine> {
        if self.engine.as_ref().is_some_and(|(built, _)| *built != generation) {
            self.engine = None;
        }
        self.engine.as_ref().map(|(_, engine)| engine)
    }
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
                cache: Arc::new(tokio::sync::Mutex::new(CacheState::default())),
                engine_generation: std::sync::atomic::AtomicU64::new(0),
                config_lock: Arc::new(tokio::sync::Mutex::new(())),
                adblock_lock: tokio::sync::Mutex::new(()),
                hosts_file: hosts_file.map_or_else(|| privilege::hosts_file().to_path_buf(), SdkPath::into_path_buf),
                signature_source,
                #[cfg(unix)]
                update_limits: update_limits.clamped(),
                service_link,
                #[cfg(all(test, unix))]
                guard_euid: parking_lot::Mutex::new(None),
                #[cfg(test)]
                test_hooks: test_hooks::TestHooks::default(),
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

/// Counters and gates for the unit tests of the engine cache and the
/// settings lock.
#[cfg(test)]
mod test_hooks {
    use std::sync::atomic::AtomicU64;
    use std::time::Duration;

    use parking_lot::{Condvar, Mutex};

    #[derive(Default)]
    pub struct TestHooks {
        /// Engine builds started.
        pub(crate) builds: AtomicU64,
        /// Read-only database reads (`read_signature_stats`) started.
        pub(crate) read_only_reads: AtomicU64,
        /// Held at the start of an engine build.
        pub(crate) build_gate: Gate,
        /// Held inside the blocking part of `save_settings`, before the
        /// write.
        pub(crate) save_gate: Gate,
    }

    /// A point that blocking work passes only while the gate is open.
    #[derive(Default)]
    pub struct Gate {
        state: Mutex<GateState>,
        changed: Condvar,
    }

    #[derive(Default)]
    struct GateState {
        closed: bool,
        waiting: u32,
    }

    impl Gate {
        pub(crate) fn close(&self) {
            self.state.lock().closed = true;
        }

        pub(crate) fn open(&self) {
            self.state.lock().closed = false;
            self.changed.notify_all();
        }

        /// Wait here while the gate is closed.
        pub(crate) fn pass(&self) {
            let mut state = self.state.lock();
            state.waiting += 1;
            self.changed.notify_all();
            while state.closed {
                self.changed.wait(&mut state);
            }
            state.waiting -= 1;
        }

        /// Whether some work waits at the gate within `timeout`.
        pub(crate) fn wait_for_waiter(&self, timeout: Duration) -> bool {
            let deadline = std::time::Instant::now() + timeout;
            let mut state = self.state.lock();
            while state.waiting == 0 {
                if self.changed.wait_until(&mut state, deadline).timed_out() {
                    break;
                }
            }
            let waiting = state.waiting > 0;
            drop(state);
            waiting
        }
    }
}
