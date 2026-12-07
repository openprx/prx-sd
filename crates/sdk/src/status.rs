//! Engine information, service status, alert history and the dashboard.

use std::fs;
use std::io;
use std::path::Path;

use chrono::{DateTime, Duration, NaiveDate, Utc};
use prx_sd_core::{DataDirTrust, HashDbOffReason, HashDbState, SignatureDbOpen};
use prx_sd_quarantine::ListLimits;
use prx_sd_remediation::audit::AuditLogger;
use prx_sd_remediation::{PersistenceType, RemediationAction, RemediationResult, ThreatAuditRecord};
use prx_sd_signatures::YaraLoadReport;
use prx_sd_signatures::embedded::EMBEDDED_RULE_FILES;
use prx_sd_signatures::summary::{self, PRODUCT_VERSION, SummaryStatus};
use serde::{Deserialize, Serialize};

use crate::error::{Operation, Refusal, SdkError};
use crate::path::SdkPath;
use crate::privilege::{Privilege, can_write};
use crate::quarantine::{QuarantineStats, stats_if_exists};
use crate::{DataPaths, Sdk, blocking};

/// Signatures older than this many days raise [`HealthWarning::SignaturesStale`].
const STALE_AFTER_DAYS: u64 = 7;
/// Default and maximum number of records from [`Sdk::alert_history`].
const ALERT_LIMIT_DEFAULT: u32 = 500;
const ALERT_LIMIT_MAX: u32 = 5_000;
/// Default window of [`Sdk::alert_history`] and the dashboard, in days.
const ALERT_WINDOW_DAYS: i64 = 30;
const RECENT_THREATS: usize = 10;
const DAYS_IN_CHART: i64 = 7;

/// Verdict of a scan or a threat record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Clean,
    Suspicious,
    Malicious,
}

impl Verdict {
    /// Map the free-text level of an audit record. Records exist only for
    /// threats, so an unknown level counts as suspicious.
    fn from_audit_level(level: &str) -> Self {
        match level.to_ascii_lowercase().as_str() {
            "malicious" => Self::Malicious,
            "clean" => Self::Clean,
            _ => Self::Suspicious,
        }
    }
}

/// Operating system and architecture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Platform {
    pub os: String,
    pub arch: String,
}

/// Summary of the hash signature database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct SignatureDbInfo {
    pub version: u64,
    pub sha256_count: u64,
    pub md5_count: u64,
    pub last_update: Option<DateTime<Utc>>,
}

/// Engine and data directory summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EngineInfo {
    pub version: String,
    pub data_dir: SdkPath,
    /// `None` when `signatures/` does not exist, or when the database is not
    /// opened ([`EngineInfo::hash_db`]).
    pub signature_db: Option<SignatureDbInfo>,
    /// Whether a scan would use the signature database of the data
    /// directory, or only the built-in hashes (contract A33): not opened
    /// when the data directory is not trusted for this user, or when the
    /// entry check of `signatures/` fails.
    #[serde(default)]
    pub hash_db: HashDbState,
    /// Commit of the installed signature set (`signatures/commit_sha`),
    /// read without following a link and at most 256 bytes long.
    /// Untrusted text: sanitise before display.
    pub signatures_commit: Option<String>,
    /// `.yar` and `.yara` files under `yara/`; 0 when the data directory is
    /// not trusted (its rule files are not counted).
    pub yara_rule_files: u64,
    /// What the last engine build loaded, from the advisory summary
    /// `yara-summary.json` (P008 batch 2 design 6.3); `None` when it has not
    /// been counted yet. For an untrusted data directory: the built-in rules
    /// only, with `untrusted_data_dir` set.
    pub yara: Option<YaraRulesInfo>,
    /// `None` when the vault directory does not exist.
    pub quarantine: Option<QuarantineStats>,
    pub platform: Platform,
    pub privilege: Privilege,
}

/// Most failed rule files [`YaraRulesInfo::failed_files`] lists.
pub const MAX_FAILED_RULE_FILES_INFO: usize = 20;

/// A rule file that failed to load. Untrusted text: sanitise before
/// display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FailedRuleFileInfo {
    /// Root label and relative path (`yara/elastic/x.yar`).
    pub path: String,
    /// First line of the error.
    pub error: String,
}

/// YARA rule counts of the last engine build (P008 batch 2 design 6.4).
///
/// The numbers come from `yara-summary.json`, an **advisory** file in a
/// directory its owner can write: they are hints for display, never a basis
/// for a decision, and every string in them is untrusted text that must be
/// sanitised before display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct YaraRulesInfo {
    pub compiled_rules: u64,
    pub compiled_files: u64,
    pub embedded_files: u64,
    pub failed_count: u64,
    /// The first [`MAX_FAILED_RULE_FILES_INFO`] failed files. Untrusted text.
    pub failed_files: Vec<FailedRuleFileInfo>,
    /// Repository copies of built-in files that were not compiled. Untrusted
    /// text.
    pub superseded_files: Vec<String>,
    /// Ignored copies first-run setup used to write ("safe to delete").
    /// Untrusted text.
    pub legacy_files_ignored: Vec<String>,
    pub legacy_files_modified: u64,
    pub index_files_skipped: u64,
    pub symlinks_skipped: u64,
    pub untrusted_dirs_skipped: u64,
    /// Rules from the data directory were not loaded: it is not trusted for
    /// this user.
    pub untrusted_data_dir: bool,
    /// When the numbers were taken.
    pub counted_at: DateTime<Utc>,
    /// Rule files or the product version changed since the numbers were
    /// taken.
    pub stale: bool,
}

impl YaraRulesInfo {
    /// The counts of `report`, taken at `counted_at`.
    pub fn from_report(report: &YaraLoadReport, counted_at: DateTime<Utc>, stale: bool) -> Self {
        Self {
            compiled_rules: report.compiled_rules,
            compiled_files: report.compiled_files,
            embedded_files: report.embedded_files,
            failed_count: report.failed_count,
            failed_files: report
                .failed_files
                .iter()
                .take(MAX_FAILED_RULE_FILES_INFO)
                .map(|f| FailedRuleFileInfo {
                    path: f.path.clone(),
                    error: f.error.clone(),
                })
                .collect(),
            superseded_files: report.superseded_files.clone(),
            legacy_files_ignored: report.legacy_files_ignored.clone(),
            legacy_files_modified: report.legacy_files_modified,
            index_files_skipped: report.index_files_skipped,
            symlinks_skipped: report.symlinks_skipped,
            untrusted_dirs_skipped: report.untrusted_dirs_skipped,
            untrusted_data_dir: report.untrusted_data_dir,
            counted_at,
            stale,
        }
    }
}

/// The YARA counts of the data directory `trust` judged, as the SDK shows
/// them, without compiling and without writing (design 6.4).
///
/// For a trusted directory, the advisory summary judged against the
/// fingerprint of the rule files as they are now (`None` when not yet
/// counted), both read below the directory the decision judged (audit M1);
/// for an untrusted one, the built-in rules only, which is all an engine
/// there loads.
pub fn yara_rules_info(trust: &DataDirTrust) -> Option<YaraRulesInfo> {
    let Some(data_dir) = trust.trusted_dir() else {
        let report = summary::builtin_only_report(EMBEDDED_RULE_FILES);
        return Some(YaraRulesInfo::from_report(&report, Utc::now(), false));
    };
    let fingerprint = summary::fingerprint(
        PRODUCT_VERSION,
        EMBEDDED_RULE_FILES,
        Some(&data_dir.join("yara")),
        Some(&data_dir.join("yara-local")),
    );
    match summary::summary_status(data_dir, &fingerprint, PRODUCT_VERSION) {
        SummaryStatus::Current(s) => Some(YaraRulesInfo::from_report(&s.report, s.written_at, false)),
        SummaryStatus::Stale(s) => Some(YaraRulesInfo::from_report(&s.report, s.written_at, true)),
        _ => None,
    }
}

/// Condition the status screen should point out.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum HealthWarning {
    /// No signature update has been installed (`signatures/commit_sha` absent).
    SignaturesNeverUpdated,
    /// The installed signature set is older than seven days.
    SignaturesStale {
        days: u64,
    },
    /// No YARA rule would be compiled: the last engine build compiled none
    /// in either rule set (built-in and disk). Before any engine build the
    /// built-in rule set, which every build compiles, is counted.
    NoYaraRules,
    SignatureDbUnreadable,
    /// The signature database was not opened: `signatures/`, `data.mdb` or
    /// `lock.mdb` of a trusted data directory can be changed by another
    /// user or is linked elsewhere (contract A33, P008 design 16.4). Scans
    /// use the built-in hashes.
    SignatureDbUntrusted,
    ServiceNotDetected,
    StalePidFile {
        pid: u32,
    },
    DataDirNotWritable,
    QuarantineUnreadable,
    /// No root service has proved itself through the status socket, and the
    /// PID file reports a running process (`pid: Some`), or the socket is
    /// untrusted or cannot be checked on this platform (`pid` from the PID
    /// file if it reports a running process). A PID file alone never clears
    /// the service health.
    ServiceNotVerified {
        pid: Option<u32>,
    },
    /// A root service has proved itself, but for another data directory.
    ServiceUsesOtherDataDir {
        data_dir: SdkPath,
    },
    /// A root service has proved itself, but watches nothing (`watching:
    /// 0`; for example eBPF without a loaded policy). Contract A29a: such a
    /// service never clears the service health. Added in addition to
    /// [`HealthWarning::ServiceUsesOtherDataDir`] when both apply.
    ServiceWatchesNothing,
    /// A root service has proved itself, but does not block threats
    /// (`enforcement` is not [`Enforcement::Blocking`]; contract A29b). Added
    /// in addition to [`HealthWarning::ServiceUsesOtherDataDir`] and
    /// [`HealthWarning::ServiceWatchesNothing`] when they apply. `reason` is
    /// the service's [`ServiceProof::detect_only_reason`], or
    /// [`DetectOnlyReason::NotReported`] when the service does not report
    /// its enforcement.
    ServiceDetectOnly {
        reason: DetectOnlyReason,
    },
    /// Rule files failed to load in the last engine build (advisory count).
    YaraRuleFilesFailed {
        count: u64,
    },
    /// The YARA counts were taken before the rule files or the product
    /// version last changed.
    YaraCountsStale,
    /// The YARA counts have not been taken yet (no engine build since
    /// install, or the summary is unreadable).
    YaraCountsMissing,
    /// The data directory is not trusted for this user: only the built-in
    /// rules load, `config.json` is not read and automatic actions are off.
    DataDirUntrusted,
}

/// The system service as its status socket shows it (contract A29).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum SystemService {
    /// A root service answered on the root-owned status socket.
    Verified(ServiceProof),
    /// No socket, or the socket refuses connections (a crashed service).
    Absent,
    /// The socket is there, but one of the checks failed.
    Untrusted { reason: ServiceProofFailure },
    /// Not Unix: there is no status socket in this version.
    Unsupported,
}

/// What a verified service reported about itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ServiceProof {
    pub pid: u32,
    pub started_at: DateTime<Utc>,
    /// Untrusted text: sanitise before display.
    pub version: String,
    /// The service's canonical data directory.
    pub data_dir: SdkPath,
    /// Whether `data_dir` equals, byte for byte, the canonical form of this
    /// SDK's data directory.
    pub data_dir_matches: bool,
    /// Number of paths the service watches.
    pub watching: u32,
    /// Untrusted text: sanitise before display.
    pub backend: String,
    /// Whether the service blocks threats or only detects them (contract
    /// A29b). [`Enforcement::Unknown`] when the reply does not say (an older
    /// service).
    pub enforcement: Enforcement,
    /// Why the service only detects: `Some` exactly when `enforcement` is
    /// [`Enforcement::DetectOnly`], never [`DetectOnlyReason::NotReported`].
    pub detect_only_reason: Option<DetectOnlyReason>,
}

/// Whether a verified service blocks threats or only detects them (contract
/// A29b). Set by the service; the SDK never derives it from the back end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Enforcement {
    /// The service authorises program starts and blocks known threats.
    Blocking,
    /// The service detects threats but does not block them.
    DetectOnly,
    /// The service does not say (an older service, or a value this version
    /// does not know).
    #[serde(other)]
    Unknown,
}

/// Why a verified service only detects (contracts A29b C2 and A29c).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DetectOnlyReason {
    /// The monitoring back end has no authorisation of program starts.
    NoAuthSource,
    /// Blocking is switched off (`--block` absent).
    BlockOff,
    /// No scan worker, or a mandatory engine not loaded, on the
    /// authorisation path.
    VerdictUnavailable,
    /// An in-scope file system could not be watched for program starts.
    PartialCoverage,
    /// The scan workers are not confined (scan user or system-call filter
    /// missing).
    UnconfinedWorkers,
    /// Client only: `detect_only` without a reason this version knows.
    Unspecified,
    /// Client only: the service does not report its enforcement.
    NotReported,
}

impl DetectOnlyReason {
    /// The reasons a service sends on the wire, in no particular order.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) const WIRE: [Self; 5] = [
        Self::NoAuthSource,
        Self::BlockOff,
        Self::VerdictUnavailable,
        Self::PartialCoverage,
        Self::UnconfinedWorkers,
    ];

    /// The wire value; `None` for the client-only reasons.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) const fn wire(self) -> Option<&'static str> {
        match self {
            Self::NoAuthSource => Some("no_auth_source"),
            Self::BlockOff => Some("block_off"),
            Self::VerdictUnavailable => Some("verdict_unavailable"),
            Self::PartialCoverage => Some("partial_coverage"),
            Self::UnconfinedWorkers => Some("unconfined_workers"),
            Self::Unspecified | Self::NotReported => None,
        }
    }

    /// The reason with this wire value; `None` for anything else, the
    /// client-only names included.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn from_wire(value: &str) -> Option<Self> {
        Self::WIRE.into_iter().find(|reason| reason.wire() == Some(value))
    }
}

/// Why the status socket was not trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ServiceProofFailure {
    /// The socket directory is not a directory owned by root and closed to
    /// writes by group and others.
    DirectoryNotTrusted,
    /// The socket path is not a socket owned by root.
    SocketNotTrusted,
    ConnectFailed,
    /// The process serving the socket is not root.
    PeerNotRoot,
    /// The pid in the reply is not the pid the kernel reports for the peer.
    PeerPidMismatch,
    /// No reply within the deadline.
    Timeout,
    /// Oversize, not JSON, or another protocol.
    BadReply,
    /// The service's event loop has not stamped its heartbeat for over 30 s.
    Stalled,
}

/// State of the background service, from its PID file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum ServiceState {
    Running { pid: u32, since: Option<DateTime<Utc>> },
    StalePidFile { pid: u32 },
    NotDetected,
}

/// Service status.
///
/// `state` is the evidence of the PID file, which any process of the
/// file's owner can write: it is never verified. Only `sd daemon` writes the
/// PID file; a running `sd monitor` shows there as
/// [`ServiceState::NotDetected`]. `system_service` is what the root
/// service's status socket proves, for `sd daemon` and `sd monitor` alike.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ServiceStatus {
    pub pid_file: SdkPath,
    pub state: ServiceState,
    pub system_service: SystemService,
}

/// Query for [`Sdk::alert_history`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertQuery {
    /// First day (UTC), inclusive; default 30 days before `until`.
    pub since: Option<NaiveDate>,
    /// Last day (UTC), inclusive; default today.
    pub until: Option<NaiveDate>,
    /// Maximum records (1 to 5 000; default 500).
    pub limit: u32,
}

impl Default for AlertQuery {
    fn default() -> Self {
        Self {
            since: None,
            until: None,
            limit: ALERT_LIMIT_DEFAULT,
        }
    }
}

/// What was done about a threat.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum ActionTaken {
    ReportOnly,
    Quarantined { quarantine_id: String },
    Blocked,
    ProcessKilled { pid: u32, name: String },
    PersistenceCleaned { persistence_type: String, detail: String },
    Deleted,
    NetworkIsolated,
    AddedToBlocklist,
    Whitelisted,
}

/// One remediation step of an [`AlertRecord`].
///
/// Untrusted text: sanitise before display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AlertAction {
    pub action: ActionTaken,
    pub success: bool,
    pub error: Option<String>,
    pub timestamp: DateTime<Utc>,
    pub requires_reboot: bool,
    /// Set (greater than 0) on a successful `Deleted` or `Quarantined`
    /// action when the file had other hard links, which still hold the same
    /// content; the action itself succeeded (contract A15).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other_links: Option<u64>,
}

/// A threat record from the audit log.
///
/// Untrusted text: sanitise before display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AlertRecord {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub file_path: SdkPath,
    pub threat_name: String,
    pub verdict: Verdict,
    pub detection: String,
    pub actions: Vec<AlertAction>,
    pub hostname: String,
}

/// Threat records on one day (UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct DayCount {
    pub date: NaiveDate,
    pub count: u64,
}

/// Everything the status screen shows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Dashboard {
    pub engine: EngineInfo,
    pub service: ServiceStatus,
    /// Newest ten threat records of the last 30 days.
    pub recent_threats: Vec<AlertRecord>,
    /// Threat records per day for the last seven days, oldest first,
    /// zero-filled.
    pub threat_records_by_day: Vec<DayCount>,
    pub adblock_enabled: bool,
    pub health: Vec<HealthWarning>,
}

// ---------------------------------------------------------------------------
// Engine info
// ---------------------------------------------------------------------------

/// Engine info plus the errors that `engine_info` reports and the dashboard
/// turns into warnings.
struct EngineProbe {
    info: EngineInfo,
    signature_error: Option<SdkError>,
    quarantine_error: Option<SdkError>,
    /// Modification time of `signatures/commit_sha`.
    commit_written: Option<DateTime<Utc>>,
    /// The data directory is trusted for this user (design 4.4).
    data_dir_trusted: bool,
}

/// The signature database of the trusted data directory `trust` judged,
/// opened through the gate of P008 design 16.4 (contract A33): `None`
/// without `signatures/`, which is not created; the state a scan would see.
fn signature_db_info(trust: &DataDirTrust) -> (Result<Option<SignatureDbInfo>, SdkError>, HashDbState) {
    let Some(work) = trust.trusted_dir() else {
        return (
            Ok(None),
            HashDbState::NotUsed {
                reason: HashDbOffReason::DataDirUntrusted,
            },
        );
    };
    let dir = work.join("signatures");
    match fs::symlink_metadata(&dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return (Ok(None), HashDbState::Used),
        Err(e) => {
            return (
                Err(SdkError::io(
                    "failed to inspect signatures",
                    e,
                    Operation::ReadDataDir,
                    Some(&dir),
                )),
                HashDbState::Used,
            );
        }
        Ok(_) => {}
    }
    let corrupt =
        |e: &anyhow::Error| match SdkError::engine("signature database", e, Operation::ReadDataDir, Some(&dir)) {
            denied @ SdkError::PermissionDenied { .. } => denied,
            _ => SdkError::Corrupt {
                what: "signature database",
                detail: format!("{e:#}"),
            },
        };
    let db = match prx_sd_core::open_signature_db(trust) {
        Ok(SignatureDbOpen::Opened(db)) => db,
        Ok(opened @ SignatureDbOpen::NotUsed { .. }) => return (Ok(None), opened.state()),
        Err(e) => return (Err(corrupt(&e)), HashDbState::Used),
    };
    let info = db.get_stats().map_err(|e| corrupt(&e)).map(|stats| {
        Some(SignatureDbInfo {
            version: stats.version,
            sha256_count: stats.hash_count,
            md5_count: stats.md5_count,
            last_update: stats.last_update.and_then(|ts| DateTime::from_timestamp(ts, 0)),
        })
    });
    (info, HashDbState::Used)
}

/// Most bytes of `signatures/commit_sha` that are read (contract A33).
const COMMIT_CAP: u64 = 256;

/// The installed signature commit and when it was written, from
/// `signatures/commit_sha` of the directory `trust` judged: opened without
/// following a link, only a regular file, at most [`COMMIT_CAP`] bytes, as
/// for a directory that is not trusted whatever the decision (P008 design
/// 16.5). `None` for anything else.
fn read_commit(trust: &DataDirTrust) -> (Option<String>, Option<DateTime<Utc>>) {
    use std::io::Read as _;
    let Ok(Some(file)) = trust.open_file_nofollow("signatures/commit_sha") else {
        return (None, None);
    };
    let written = file.metadata().ok().and_then(|m| m.modified().ok());
    let mut bytes = Vec::new();
    if file.take(COMMIT_CAP + 1).read_to_end(&mut bytes).is_err() || bytes.len() as u64 > COMMIT_CAP {
        return (None, None);
    }
    let commit = String::from_utf8(bytes)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let written = commit.as_ref().and(written).map(DateTime::<Utc>::from);
    (commit, written)
}

fn count_yara_files(dir: &Path) -> u64 {
    let count = walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_type().is_file()
                && e.path()
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("yar") || ext.eq_ignore_ascii_case("yara"))
        })
        .count();
    u64::try_from(count).unwrap_or(u64::MAX)
}

/// Contract A33: trust is decided before any access, and only the judged
/// directory is read, never `paths.signatures`.
fn probe_engine(paths: &DataPaths, privilege: Privilege) -> EngineProbe {
    let trust = DataDirTrust::assess(paths.data_dir.as_path());
    let (signature_db, hash_db) = signature_db_info(&trust);
    let (signature_db, signature_error) = match signature_db {
        Ok(info) => (info, None),
        Err(e) => (None, Some(e)),
    };
    // Contract A32: the vault of an untrusted data directory is read within bounds.
    let limits = ListLimits::for_data_dir(trust.is_trusted());
    let (quarantine, quarantine_error) = match stats_if_exists(paths.quarantine.as_path(), limits) {
        Ok(stats) => (stats, None),
        Err(e) => (None, Some(e)),
    };
    let (signatures_commit, commit_written) = read_commit(&trust);
    let yara = yara_rules_info(&trust);
    // An untrusted data directory's rule files are not counted.
    let yara_rule_files = trust
        .trusted_dir()
        .map_or(0, |work| count_yara_files(&work.join("yara")));
    EngineProbe {
        info: EngineInfo {
            version: env!("CARGO_PKG_VERSION").to_string(),
            data_dir: paths.data_dir.clone(),
            signature_db,
            hash_db,
            signatures_commit,
            yara_rule_files,
            yara,
            quarantine,
            platform: Platform {
                os: std::env::consts::OS.to_string(),
                arch: std::env::consts::ARCH.to_string(),
            },
            privilege,
        },
        signature_error,
        quarantine_error,
        commit_written,
        data_dir_trusted: trust.is_trusted(),
    }
}

// ---------------------------------------------------------------------------
// Service status
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn process_alive(pid: u32) -> bool {
    Path::new("/proc").join(pid.to_string()).exists()
}

#[cfg(all(unix, not(target_os = "linux")))]
fn process_alive(pid: u32) -> bool {
    use nix::errno::Errno;
    use nix::sys::signal::kill;
    use nix::unistd::Pid;
    let Ok(raw) = i32::try_from(pid) else {
        return false;
    };
    // Signal 0 checks existence; EPERM means it exists under another user.
    matches!(kill(Pid::from_raw(raw), None), Ok(()) | Err(Errno::EPERM))
}

/// Largest PID file accepted. A PID is at most ten decimal digits; 64 bytes
/// leaves room for a newline and surrounding whitespace, and anything longer
/// is not a PID file this crate understands.
const PID_FILE_MAX: u64 = 64;

/// Read a small regular file in the data directory, which a user other than
/// the caller may control (the TUI polls the PID file every 5 s, possibly as
/// root). The last component is never followed if it is a symbolic link,
/// nothing but a regular file is opened in a way that can block or have a
/// side effect (FIFO, device, terminal), and type and size are checked on
/// the opened descriptor before any read. `Ok(None)` when the file does not
/// exist. Returns the bytes and the descriptor's metadata.
///
/// Local stand-in for `prx_sd_safefs::ops::read_regular_file` (plan batch
/// 1e-4), which replaces it and the TUI's `prefs::read_bounded`.
fn read_small_regular_file(
    path: &Path,
    max: u64,
    what: &'static str,
) -> Result<Option<(Vec<u8>, fs::Metadata)>, SdkError> {
    // Look before opening, so that a FIFO or device already in place is
    // never opened at all.
    match fs::symlink_metadata(path) {
        Ok(meta) => check_small_regular(path, &meta, max, what)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(read_error(path, e)),
    }
    // The name may have been replaced since: the open and the descriptor
    // checks hold on their own.
    read_opened_small_regular(path, max, what)
}

fn read_error(path: &Path, e: io::Error) -> SdkError {
    SdkError::io("failed to read file", e, Operation::ReadDataDir, Some(path))
}

/// Reject anything but a regular file of at most `max` bytes.
fn check_small_regular(path: &Path, meta: &fs::Metadata, max: u64, what: &'static str) -> Result<(), SdkError> {
    let refused = |reason| SdkError::Refused {
        reason,
        path: Some(SdkPath::from(path)),
        detail: None,
    };
    let kind = meta.file_type();
    if kind.is_symlink() {
        Err(refused(Refusal::Symlink))
    } else if !kind.is_file() {
        Err(refused(Refusal::NotARegularFile))
    } else if meta.len() > max {
        Err(too_large(max, what))
    } else {
        Ok(())
    }
}

fn too_large(max: u64, what: &'static str) -> SdkError {
    SdkError::Corrupt {
        what,
        detail: format!("larger than {max} bytes"),
    }
}

/// Open with `O_NOFOLLOW | O_NONBLOCK | O_NOCTTY` (Unix), check type and
/// size with `fstat`, then read at most `max + 1` bytes.
fn read_opened_small_regular(
    path: &Path,
    max: u64,
    what: &'static str,
) -> Result<Option<(Vec<u8>, fs::Metadata)>, SdkError> {
    use std::io::Read as _;

    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use nix::fcntl::OFlag;
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags((OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_NOCTTY).bits());
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(nix::errno::Errno::ELOOP as i32) => {
            return Err(SdkError::Refused {
                reason: Refusal::Symlink,
                path: Some(SdkPath::from(path)),
                detail: None,
            });
        }
        Err(e) => return Err(read_error(path, e)),
    };
    let meta = file.metadata().map_err(|e| read_error(path, e))?;
    check_small_regular(path, &meta, max, what)?;
    let mut bytes = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| read_error(path, e))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max {
        return Err(too_large(max, what));
    }
    Ok(Some((bytes, meta)))
}

/// The service state the PID file claims; never verified.
fn read_service_state(pid_file: &Path) -> Result<ServiceState, SdkError> {
    let Some((bytes, meta)) = read_small_regular_file(pid_file, PID_FILE_MAX, "PID file")? else {
        return Ok(ServiceState::NotDetected);
    };
    let text = String::from_utf8_lossy(&bytes);
    // PID 0 and values beyond i32 would address process groups or nothing.
    let pid = match text.trim().parse::<u32>() {
        Ok(pid) if pid > 0 && i32::try_from(pid).is_ok() => pid,
        _ => {
            tracing::warn!(path = %pid_file.display(), "PID file does not hold a valid PID");
            return Ok(ServiceState::NotDetected);
        }
    };
    #[cfg(unix)]
    {
        if process_alive(pid) {
            let since = meta.modified().ok().map(DateTime::<Utc>::from);
            Ok(ServiceState::Running { pid, since })
        } else {
            Ok(ServiceState::StalePidFile { pid })
        }
    }
    #[cfg(not(unix))]
    {
        // No liveness check on this platform in this version.
        let _ = (pid, meta);
        Ok(ServiceState::NotDetected)
    }
}

// ---------------------------------------------------------------------------
// Alerts
// ---------------------------------------------------------------------------

fn action_from(result: RemediationResult) -> AlertAction {
    let action = match result.action {
        RemediationAction::ReportOnly => ActionTaken::ReportOnly,
        RemediationAction::Quarantined { quarantine_id } => ActionTaken::Quarantined { quarantine_id },
        RemediationAction::Blocked => ActionTaken::Blocked,
        RemediationAction::ProcessKilled { pid, name } => ActionTaken::ProcessKilled { pid, name },
        RemediationAction::PersistenceCleaned {
            persistence_type,
            detail,
        } => ActionTaken::PersistenceCleaned {
            persistence_type: persistence_name(&persistence_type).to_string(),
            detail,
        },
        RemediationAction::Deleted => ActionTaken::Deleted,
        RemediationAction::NetworkIsolated => ActionTaken::NetworkIsolated,
        RemediationAction::AddedToBlocklist => ActionTaken::AddedToBlocklist,
        RemediationAction::Whitelisted => ActionTaken::Whitelisted,
    };
    AlertAction {
        action,
        success: result.success,
        error: result.error,
        timestamp: result.timestamp,
        requires_reboot: result.requires_reboot,
        other_links: result.other_links.filter(|&n| n > 0),
    }
}

const fn persistence_name(kind: &PersistenceType) -> &'static str {
    match kind {
        PersistenceType::Crontab => "crontab",
        PersistenceType::SystemdService => "systemd_service",
        PersistenceType::SystemdTimer => "systemd_timer",
        PersistenceType::BashProfile => "bash_profile",
        PersistenceType::InitScript => "init_script",
        PersistenceType::AuthorizedKeys => "authorized_keys",
        PersistenceType::LdPreload => "ld_preload",
        PersistenceType::LaunchAgent => "launch_agent",
        PersistenceType::LaunchDaemon => "launch_daemon",
        PersistenceType::LoginItem => "login_item",
        PersistenceType::RegistryRun => "registry_run",
        PersistenceType::ScheduledTask => "scheduled_task",
        PersistenceType::Service => "service",
        PersistenceType::StartupFolder => "startup_folder",
        PersistenceType::CronJob => "cron_job",
        PersistenceType::ShellRc => "shell_rc",
    }
}

fn record_from(r: ThreatAuditRecord) -> AlertRecord {
    AlertRecord {
        id: r.id,
        timestamp: r.timestamp,
        file_path: SdkPath::from(std::path::PathBuf::from(r.file_path)),
        threat_name: r.threat_name,
        verdict: Verdict::from_audit_level(&r.threat_level),
        detection: r.detection_type,
        actions: r.actions_taken.into_iter().map(action_from).collect(),
        hostname: r.hostname,
    }
}

/// Earliest day that has an `audit-YYYY-MM-DD.jsonl` file.
fn earliest_audit_day(dir: &Path) -> Result<Option<NaiveDate>, SdkError> {
    let entries = fs::read_dir(dir)
        .map_err(|e| SdkError::io("failed to read audit log", e, Operation::ReadDataDir, Some(dir)))?;
    Ok(entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name();
            let name = name.to_str()?;
            let day = name.strip_prefix("audit-")?.strip_suffix(".jsonl")?;
            NaiveDate::parse_from_str(day, "%Y-%m-%d").ok()
        })
        .min())
}

/// Threat records between two days (inclusive), newest first, unbounded.
fn read_alerts(dir: &Path, since: NaiveDate, until: NaiveDate) -> Result<Vec<AlertRecord>, SdkError> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(SdkError::io(
                "failed to inspect audit log",
                e,
                Operation::ReadDataDir,
                Some(dir),
            ));
        }
        Ok(_) => {}
    }
    // Start at the first day that has a file, so an old `since` does not
    // walk through days that cannot have records.
    let Some(first) = earliest_audit_day(dir)? else {
        return Ok(Vec::new());
    };
    let since = since.max(first);
    if since > until {
        return Ok(Vec::new());
    }
    let logger = AuditLogger::new(dir.to_path_buf())
        .map_err(|e| SdkError::engine("failed to open audit log", &e, Operation::ReadDataDir, Some(dir)))?;
    let records = logger
        .query(since, until)
        .map_err(|e| SdkError::engine("failed to read audit log", &e, Operation::ReadDataDir, Some(dir)))?;
    let mut alerts: Vec<AlertRecord> = records.into_iter().map(record_from).collect();
    alerts.sort_by_key(|a| std::cmp::Reverse(a.timestamp));
    Ok(alerts)
}

fn alert_window(q: &AlertQuery, today: NaiveDate) -> Result<(NaiveDate, NaiveDate, usize), SdkError> {
    if q.limit == 0 {
        return Err(SdkError::invalid("limit", "must be at least 1"));
    }
    let until = q.until.unwrap_or(today);
    let since = q.since.unwrap_or_else(|| {
        until
            .checked_sub_signed(Duration::days(ALERT_WINDOW_DAYS))
            .unwrap_or(NaiveDate::MIN)
    });
    if since > until {
        return Err(SdkError::invalid("since", "after until"));
    }
    let limit = usize::try_from(q.limit.min(ALERT_LIMIT_MAX)).unwrap_or(usize::MAX);
    Ok((since, until, limit))
}

fn count_by_day(alerts: &[AlertRecord], today: NaiveDate) -> Vec<DayCount> {
    (0..DAYS_IN_CHART)
        .rev()
        .filter_map(|back| today.checked_sub_signed(Duration::days(back)))
        .map(|date| DayCount {
            date,
            count: u64::try_from(alerts.iter().filter(|a| a.timestamp.date_naive() == date).count())
                .unwrap_or(u64::MAX),
        })
        .collect()
}

fn health_of(
    probe: &EngineProbe,
    service: &ServiceStatus,
    data_dir_writable: bool,
    now: DateTime<Utc>,
) -> Vec<HealthWarning> {
    let mut health = Vec::new();
    if probe.signature_error.is_some() {
        health.push(HealthWarning::SignatureDbUnreadable);
    }
    // Contract A33: a database refused by the entry check of a trusted data
    // directory (an untrusted one is told by `DataDirUntrusted`).
    if probe.info.hash_db
        == (HashDbState::NotUsed {
            reason: HashDbOffReason::DatabaseUntrusted,
        })
    {
        health.push(HealthWarning::SignatureDbUntrusted);
    }
    if probe.info.signatures_commit.is_none() {
        health.push(HealthWarning::SignaturesNeverUpdated);
    } else if let Some(written) = probe.commit_written {
        let days = u64::try_from((now - written).num_days()).unwrap_or(0);
        if days > STALE_AFTER_DAYS {
            health.push(HealthWarning::SignaturesStale { days });
        }
    }
    yara_health(probe, &mut health);
    service_health(service, &mut health);
    if !data_dir_writable {
        health.push(HealthWarning::DataDirNotWritable);
    }
    if probe.quarantine_error.is_some() {
        health.push(HealthWarning::QuarantineUnreadable);
    }
    health
}

/// YARA part of the health (P008 batch 2 design 6.4): no compiled rules,
/// failed rule files, stale or missing counts, an untrusted data directory.
fn yara_health(probe: &EngineProbe, health: &mut Vec<HealthWarning>) {
    // Compiled rules of both sets, from the loader's report in the summary;
    // without a summary, the built-in set every engine build compiles.
    let compiled_rules = probe.info.yara.as_ref().map_or_else(
        || summary::builtin_only_report(EMBEDDED_RULE_FILES).compiled_rules,
        |info| info.compiled_rules,
    );
    if compiled_rules == 0 {
        health.push(HealthWarning::NoYaraRules);
    }
    if !probe.data_dir_trusted {
        health.push(HealthWarning::DataDirUntrusted);
    }
    match &probe.info.yara {
        None => health.push(HealthWarning::YaraCountsMissing),
        Some(info) => {
            if info.failed_count > 0 {
                health.push(HealthWarning::YaraRuleFilesFailed {
                    count: info.failed_count,
                });
            }
            if info.stale {
                health.push(HealthWarning::YaraCountsStale);
            }
        }
    }
}

/// Service part of the health (contracts A29, A29a and A29b): nothing only
/// when a root service has proved itself for this data directory, watches at
/// least one scope and blocks threats, whatever the PID file says. Order
/// (A29b C4): other data directory, watches nothing, detect only.
fn service_health(service: &ServiceStatus, health: &mut Vec<HealthWarning>) {
    let untrusted = match &service.system_service {
        SystemService::Verified(proof) => {
            if !proof.data_dir_matches {
                health.push(HealthWarning::ServiceUsesOtherDataDir {
                    data_dir: proof.data_dir.clone(),
                });
            }
            if proof.watching == 0 {
                health.push(HealthWarning::ServiceWatchesNothing);
            }
            if let Some(reason) = detect_only_reason(proof) {
                health.push(HealthWarning::ServiceDetectOnly { reason });
            }
            return;
        }
        SystemService::Absent => false,
        SystemService::Untrusted { .. } | SystemService::Unsupported => true,
    };
    match service.state {
        ServiceState::Running { pid, .. } => health.push(HealthWarning::ServiceNotVerified { pid: Some(pid) }),
        ServiceState::StalePidFile { pid } => {
            health.push(HealthWarning::StalePidFile { pid });
            if untrusted {
                health.push(HealthWarning::ServiceNotVerified { pid: None });
            }
        }
        ServiceState::NotDetected if untrusted => health.push(HealthWarning::ServiceNotVerified { pid: None }),
        ServiceState::NotDetected => health.push(HealthWarning::ServiceNotDetected),
    }
}

/// Why a verified service does not block (contract A29b C4): `None` when it
/// blocks; its reason, or [`DetectOnlyReason::Unspecified`] without one,
/// when it only detects; [`DetectOnlyReason::NotReported`] when it does not
/// say.
fn detect_only_reason(proof: &ServiceProof) -> Option<DetectOnlyReason> {
    match proof.enforcement {
        Enforcement::Blocking => None,
        Enforcement::DetectOnly => Some(proof.detect_only_reason.unwrap_or(DetectOnlyReason::Unspecified)),
        Enforcement::Unknown => Some(DetectOnlyReason::NotReported),
    }
}

impl Sdk {
    /// What the status socket of the root service proves for this data
    /// directory; at most 500 ms.
    async fn system_service(&self) -> SystemService {
        crate::service_link::probe(&self.inner.service_link, self.inner.paths.data_dir.as_path()).await
    }

    /// Engine version, signature database, rule files and the advisory YARA
    /// counts, quarantine summary. Never creates the vault, never compiles
    /// rules and never writes the YARA summary.
    pub async fn engine_info(&self) -> Result<EngineInfo, SdkError> {
        let paths = self.inner.paths.clone();
        let privilege = self.privilege();
        blocking(move || {
            let probe = probe_engine(&paths, privilege);
            match (probe.signature_error, probe.quarantine_error) {
                (Some(e), _) | (None, Some(e)) => Err(e),
                (None, None) => Ok(probe.info),
            }
        })
        .await
    }

    /// State of the background service: the claim of its PID file and the
    /// proof of the root service's status socket (at most 500 ms). Fails
    /// when the PID file cannot be read, unless the service is verified: a
    /// verified service makes the PID file irrelevant, and an unreadable one
    /// (a root `sd daemon` writes it with mode 0600) then shows as
    /// [`ServiceState::NotDetected`] (contract A29b C7).
    pub async fn service_status(&self) -> Result<ServiceStatus, SdkError> {
        let system_service = self.system_service().await;
        let pid_file = self.inner.paths.pid_file.clone();
        let path = pid_file.as_path().to_path_buf();
        let verified = matches!(system_service, SystemService::Verified(_));
        let state = match blocking(move || read_service_state(&path)).await {
            Ok(state) => state,
            Err(e) if verified => {
                tracing::warn!(error = %e, "PID file unreadable; the service is verified through its status socket");
                ServiceState::NotDetected
            }
            Err(e) => return Err(e),
        };
        Ok(ServiceStatus {
            pid_file,
            state,
            system_service,
        })
    }

    /// Threat records from the audit log, newest first.
    pub async fn alert_history(&self, q: AlertQuery) -> Result<Vec<AlertRecord>, SdkError> {
        let dir = self.inner.paths.audit.as_path().to_path_buf();
        let (since, until, limit) = alert_window(&q, Utc::now().date_naive())?;
        blocking(move || {
            let mut alerts = read_alerts(&dir, since, until)?;
            alerts.truncate(limit);
            Ok(alerts)
        })
        .await
    }

    /// Everything the status screen shows. Problems that `engine_info` would
    /// report as errors appear here as health warnings instead, and an
    /// unreadable PID file (the daemon writes it with mode 0600) shows as
    /// [`ServiceState::NotDetected`]; [`Sdk::service_status`] reports it.
    pub async fn dashboard(&self) -> Result<Dashboard, SdkError> {
        let paths = self.inner.paths.clone();
        let privilege = self.privilege();
        let system_service = self.system_service().await;
        blocking(move || {
            let now = Utc::now();
            let today = now.date_naive();
            let probe = probe_engine(&paths, privilege);
            let state = read_service_state(paths.pid_file.as_path()).unwrap_or_else(|e| {
                tracing::warn!(error = %e, "service status unavailable");
                ServiceState::NotDetected
            });
            let service = ServiceStatus {
                pid_file: paths.pid_file.clone(),
                state,
                system_service,
            };
            let since = today
                .checked_sub_signed(Duration::days(ALERT_WINDOW_DAYS))
                .unwrap_or(NaiveDate::MIN);
            let alerts = read_alerts(paths.audit.as_path(), since, today)?;
            let threat_records_by_day = count_by_day(&alerts, today);
            let recent_threats = alerts.into_iter().take(RECENT_THREATS).collect();
            let health = health_of(&probe, &service, can_write(paths.data_dir.as_path()), now);
            Ok(Dashboard {
                engine: probe.info,
                service,
                recent_threats,
                threat_records_by_day,
                adblock_enabled: paths.adblock.as_path().join("enabled").exists(),
                health,
            })
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alert_action_maps_other_links() {
        let linked = RemediationResult::success(RemediationAction::Deleted).with_other_links(Some(2));
        let action = action_from(linked);
        assert_eq!(action.action, ActionTaken::Deleted);
        assert_eq!(action.other_links, Some(2));
        let json = serde_json::to_value(&action).unwrap();
        assert_eq!(json.get("other_links"), Some(&serde_json::json!(2)));

        let plain = action_from(RemediationResult::success(RemediationAction::Quarantined {
            quarantine_id: "q".to_string(),
        }));
        assert_eq!(plain.other_links, None);
        let json = serde_json::to_value(&plain).unwrap();
        assert!(json.get("other_links").is_none(), "{json}");
        // Records written before the field existed parse with `None`.
        let old = r#"{"action":{"type":"deleted"},"success":true,"error":null,
            "timestamp":"2026-01-01T00:00:00Z","requires_reboot":false}"#;
        assert_eq!(serde_json::from_str::<AlertAction>(old).unwrap().other_links, None);
    }

    /// Run `f` on a thread; fail if it does not return within 5 s.
    #[cfg(unix)]
    fn within_timeout<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(std::time::Duration::from_secs(5))
            .expect("did not return in time (blocked)")
    }

    /// The open never follows a symbolic link (the name may be swapped for a
    /// link after the `lstat`).
    #[cfg(unix)]
    #[test]
    fn small_regular_open_refuses_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, b"123").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = read_opened_small_regular(&link, PID_FILE_MAX, "PID file").unwrap_err();
        assert!(
            matches!(
                err,
                SdkError::Refused {
                    reason: Refusal::Symlink,
                    ..
                }
            ),
            "{err:?}"
        );
    }

    /// The open does not block on a FIFO, and the descriptor check rejects
    /// it, and a directory, before any read.
    #[cfg(unix)]
    #[test]
    fn small_regular_open_rejects_fifo_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR).unwrap();
        let result = within_timeout(move || read_opened_small_regular(&fifo, PID_FILE_MAX, "PID file"));
        assert!(
            matches!(
                result,
                Err(SdkError::Refused {
                    reason: Refusal::NotARegularFile,
                    ..
                })
            ),
            "{result:?}"
        );
        let result = read_opened_small_regular(dir.path(), PID_FILE_MAX, "PID file");
        assert!(
            matches!(
                result,
                Err(SdkError::Refused {
                    reason: Refusal::NotARegularFile,
                    ..
                })
            ),
            "{result:?}"
        );
    }

    /// A FIFO already in place is never opened, not even non-blocking: a
    /// writer thread blocked opening it stays blocked across the read.
    #[cfg(unix)]
    #[test]
    fn small_regular_fifo_is_not_opened() {
        use std::os::unix::fs::OpenOptionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("prx-sd.pid");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let writer_path = fifo.clone();
        let writer = std::thread::spawn(move || {
            let file = fs::OpenOptions::new().write(true).open(&writer_path);
            let _ = tx.send(());
            drop(file);
        });
        std::thread::sleep(std::time::Duration::from_millis(100));
        let result = read_small_regular_file(&fifo, PID_FILE_MAX, "PID file");
        assert!(
            matches!(
                result,
                Err(SdkError::Refused {
                    reason: Refusal::NotARegularFile,
                    ..
                })
            ),
            "{result:?}"
        );
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(200)).is_err(),
            "the read end of the FIFO was opened"
        );
        let reader = fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::fcntl::OFlag::O_NONBLOCK.bits())
            .open(&fifo)
            .unwrap();
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        drop(reader);
        writer.join().unwrap();
    }

    /// The size is checked on the metadata, before anything is read.
    #[test]
    fn small_regular_size_checked_before_reading() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pid");
        let file = fs::File::create(&path).unwrap();
        file.set_len(PID_FILE_MAX + 1).unwrap();
        let meta = fs::metadata(&path).unwrap();
        assert!(matches!(
            check_small_regular(&path, &meta, PID_FILE_MAX, "PID file"),
            Err(SdkError::Corrupt { .. })
        ));
        file.set_len(PID_FILE_MAX).unwrap();
        let meta = fs::metadata(&path).unwrap();
        assert!(check_small_regular(&path, &meta, PID_FILE_MAX, "PID file").is_ok());
    }

    #[test]
    fn verdict_from_audit_level_is_case_insensitive() {
        assert_eq!(Verdict::from_audit_level("Malicious"), Verdict::Malicious);
        assert_eq!(Verdict::from_audit_level("suspicious"), Verdict::Suspicious);
        assert_eq!(Verdict::from_audit_level("CLEAN"), Verdict::Clean);
        assert_eq!(Verdict::from_audit_level("weird"), Verdict::Suspicious);
    }

    #[test]
    fn alert_window_defaults_and_limits() {
        let today = NaiveDate::from_ymd_opt(2026, 3, 31).unwrap();
        let (since, until, limit) = alert_window(&AlertQuery::default(), today).unwrap();
        assert_eq!(until, today);
        assert_eq!(since, NaiveDate::from_ymd_opt(2026, 3, 1).unwrap());
        assert_eq!(limit, 500);

        let q = AlertQuery {
            limit: 1_000_000,
            ..AlertQuery::default()
        };
        assert_eq!(alert_window(&q, today).unwrap().2, 5_000);

        let q = AlertQuery {
            limit: 0,
            ..AlertQuery::default()
        };
        assert!(matches!(alert_window(&q, today), Err(SdkError::InvalidInput { .. })));

        let q = AlertQuery {
            since: Some(today),
            until: today.pred_opt(),
            limit: 1,
        };
        assert!(matches!(alert_window(&q, today), Err(SdkError::InvalidInput { .. })));
    }

    /// The service part of the health for every combination of socket proof
    /// and PID file (contract A29): empty only for a verified, matching
    /// service.
    #[test]
    fn service_health_needs_verified_matching_service() {
        let watching_proof = |data_dir_matches, watching| ServiceProof {
            pid: 1,
            started_at: Utc::now(),
            version: String::new(),
            data_dir: SdkPath::from(Path::new("/srv")),
            data_dir_matches,
            watching,
            backend: "notify".to_string(),
            enforcement: Enforcement::Blocking,
            detect_only_reason: None,
        };
        let proof = |data_dir_matches| watching_proof(data_dir_matches, 1);
        let running = ServiceState::Running { pid: 7, since: None };
        let stale = ServiceState::StalePidFile { pid: 8 };
        let untrusted = SystemService::Untrusted {
            reason: ServiceProofFailure::PeerNotRoot,
        };
        let other = HealthWarning::ServiceUsesOtherDataDir {
            data_dir: SdkPath::from(Path::new("/srv")),
        };
        let not_verified = |pid| HealthWarning::ServiceNotVerified { pid };
        let cases = [
            (SystemService::Verified(proof(true)), running.clone(), vec![]),
            (SystemService::Verified(proof(true)), stale.clone(), vec![]),
            (SystemService::Verified(proof(true)), ServiceState::NotDetected, vec![]),
            (
                SystemService::Verified(proof(false)),
                running.clone(),
                vec![other.clone()],
            ),
            (
                SystemService::Verified(proof(false)),
                ServiceState::NotDetected,
                vec![other.clone()],
            ),
            // Contract A29a: a service that watches nothing never clears it.
            (
                SystemService::Verified(watching_proof(true, 0)),
                running.clone(),
                vec![HealthWarning::ServiceWatchesNothing],
            ),
            (
                SystemService::Verified(watching_proof(false, 0)),
                ServiceState::NotDetected,
                vec![other, HealthWarning::ServiceWatchesNothing],
            ),
            (SystemService::Absent, running.clone(), vec![not_verified(Some(7))]),
            (
                SystemService::Absent,
                stale.clone(),
                vec![HealthWarning::StalePidFile { pid: 8 }],
            ),
            (
                SystemService::Absent,
                ServiceState::NotDetected,
                vec![HealthWarning::ServiceNotDetected],
            ),
            (untrusted.clone(), running.clone(), vec![not_verified(Some(7))]),
            (
                untrusted.clone(),
                stale,
                vec![HealthWarning::StalePidFile { pid: 8 }, not_verified(None)],
            ),
            (untrusted, ServiceState::NotDetected, vec![not_verified(None)]),
            (SystemService::Unsupported, running, vec![not_verified(Some(7))]),
            (
                SystemService::Unsupported,
                ServiceState::NotDetected,
                vec![not_verified(None)],
            ),
        ];
        for (system_service, state, expected) in cases {
            let service = ServiceStatus {
                pid_file: SdkPath::from(Path::new("/d/prx-sd.pid")),
                state: state.clone(),
                system_service: system_service.clone(),
            };
            let mut health = Vec::new();
            service_health(&service, &mut health);
            assert_eq!(health, expected, "{system_service:?} / {state:?}");
        }
    }

    /// A verified proof with the given facts.
    fn proof_with(
        data_dir_matches: bool,
        watching: u32,
        enforcement: Enforcement,
        detect_only_reason: Option<DetectOnlyReason>,
    ) -> ServiceProof {
        ServiceProof {
            pid: 812,
            started_at: Utc::now(),
            version: "0.0.0".to_string(),
            data_dir: SdkPath::from(Path::new("/etc/prx-sd")),
            data_dir_matches,
            watching,
            backend: "fanotify".to_string(),
            enforcement,
            detect_only_reason,
        }
    }

    /// Contract A29b C4, rows V1 to V8 of the plan's matrix: a verified
    /// service that does not block gets `ServiceDetectOnly` with its reason
    /// (`NotReported` when it does not say), whatever its data directory and
    /// scope, after the other service warnings. The whole `health` list is
    /// compared, with a warning before and one after the service part, so
    /// the order is asserted too.
    #[test]
    fn health_warns_detect_only_for_verified_service() {
        use DetectOnlyReason as R;
        use HealthWarning as W;
        type Row = (&'static str, bool, u32, (Enforcement, Option<R>), Vec<W>);
        let other = || W::ServiceUsesOtherDataDir {
            data_dir: SdkPath::from(Path::new("/etc/prx-sd")),
        };
        let detect = |reason| W::ServiceDetectOnly { reason };
        let blocking = (Enforcement::Blocking, None);
        let unknown = (Enforcement::Unknown, None);
        let block_off = (Enforcement::DetectOnly, Some(R::BlockOff));
        let mut rows: Vec<Row> = vec![
            ("V1", true, 2, blocking, vec![]),
            ("V2", true, 2, block_off, vec![detect(R::BlockOff)]),
            ("V3", true, 2, unknown, vec![detect(R::NotReported)]),
            ("V4", true, 0, blocking, vec![W::ServiceWatchesNothing]),
            (
                "V5",
                true,
                0,
                block_off,
                vec![W::ServiceWatchesNothing, detect(R::BlockOff)],
            ),
            (
                "V5 unknown",
                true,
                0,
                unknown,
                vec![W::ServiceWatchesNothing, detect(R::NotReported)],
            ),
            ("V6", false, 2, blocking, vec![other()]),
            ("V7", false, 2, block_off, vec![other(), detect(R::BlockOff)]),
            ("V7 unknown", false, 2, unknown, vec![other(), detect(R::NotReported)]),
            (
                "V8 blocking",
                false,
                0,
                blocking,
                vec![other(), W::ServiceWatchesNothing],
            ),
            (
                "V8 detect only",
                false,
                0,
                (Enforcement::DetectOnly, Some(R::VerdictUnavailable)),
                vec![other(), W::ServiceWatchesNothing, detect(R::VerdictUnavailable)],
            ),
            // `detect_only` without a reason (a proof built by hand; the
            // probe never gives one).
            (
                "V2 no reason",
                true,
                2,
                (Enforcement::DetectOnly, None),
                vec![detect(R::Unspecified)],
            ),
        ];
        // Every wire reason (A29c included) reaches the warning as is.
        for reason in DetectOnlyReason::WIRE {
            rows.push((
                "V2 wire",
                true,
                1,
                (Enforcement::DetectOnly, Some(reason)),
                vec![detect(reason)],
            ));
        }
        let probe = EngineProbe {
            info: EngineInfo {
                version: String::new(),
                data_dir: SdkPath::from(Path::new("/etc/prx-sd")),
                signature_db: None,
                hash_db: HashDbState::Used,
                signatures_commit: Some("abc".to_string()),
                yara_rule_files: 0,
                quarantine: None,
                platform: Platform {
                    os: String::new(),
                    arch: String::new(),
                },
                privilege: Privilege::Root,
                yara: Some(YaraRulesInfo::from_report(
                    &YaraLoadReport::default(),
                    Utc::now(),
                    false,
                )),
            },
            signature_error: None,
            quarantine_error: None,
            commit_written: Some(Utc::now()),
            data_dir_trusted: true,
        };
        for (name, matches, watching, (enforcement, reason), service_part) in rows {
            let service = ServiceStatus {
                pid_file: SdkPath::from(Path::new("/etc/prx-sd/prx-sd.pid")),
                // The PID file is ignored for a verified service.
                state: ServiceState::StalePidFile { pid: 9 },
                system_service: SystemService::Verified(proof_with(matches, watching, enforcement, reason)),
            };
            let mut expected = vec![W::NoYaraRules];
            expected.extend(service_part);
            expected.push(W::DataDirNotWritable);
            assert_eq!(health_of(&probe, &service, false, Utc::now()), expected, "{name}");
        }
    }

    #[test]
    fn system_service_serialises_tagged() {
        let json = serde_json::to_value(SystemService::Untrusted {
            reason: ServiceProofFailure::PeerNotRoot,
        })
        .unwrap();
        assert_eq!(
            json,
            serde_json::json!({"type": "untrusted", "reason": "peer_not_root"})
        );
        assert_eq!(
            serde_json::to_value(SystemService::Absent).unwrap(),
            serde_json::json!({"type": "absent"})
        );
    }

    #[test]
    fn health_warning_serialises_tagged() {
        let json = serde_json::to_value(HealthWarning::SignaturesStale { days: 9 }).unwrap();
        assert_eq!(json, serde_json::json!({"type": "signatures_stale", "days": 9}));
        let json = serde_json::to_value(HealthWarning::ServiceDetectOnly {
            reason: DetectOnlyReason::PartialCoverage,
        })
        .unwrap();
        assert_eq!(
            json,
            serde_json::json!({"type": "service_detect_only", "reason": "partial_coverage"})
        );
    }

    /// The wire values of the reasons are their serde names, and only the
    /// five wire reasons have one.
    #[test]
    fn detect_only_reason_wire_values() {
        for reason in DetectOnlyReason::WIRE {
            let wire = reason.wire().unwrap();
            assert_eq!(serde_json::to_value(reason).unwrap(), serde_json::json!(wire));
            assert_eq!(DetectOnlyReason::from_wire(wire), Some(reason));
        }
        for reason in [DetectOnlyReason::Unspecified, DetectOnlyReason::NotReported] {
            assert_eq!(reason.wire(), None);
        }
        for value in ["unspecified", "not_reported", "other", "", "BLOCK_OFF"] {
            assert_eq!(DetectOnlyReason::from_wire(value), None, "{value}");
        }
    }
}
