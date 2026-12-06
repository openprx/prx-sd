//! Engine information, service status, alert history and the dashboard.

use std::fs;
use std::io;
use std::path::Path;

use chrono::{DateTime, Duration, NaiveDate, Utc};
use prx_sd_remediation::audit::AuditLogger;
use prx_sd_remediation::{PersistenceType, RemediationAction, RemediationResult, ThreatAuditRecord};
use prx_sd_signatures::SignatureDatabase;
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
    /// `None` when `signatures/` does not exist.
    pub signature_db: Option<SignatureDbInfo>,
    /// Commit of the installed signature set (`signatures/commit_sha`).
    /// Untrusted text: sanitise before display.
    pub signatures_commit: Option<String>,
    /// `.yar` and `.yara` files under `yara/`.
    pub yara_rule_files: u64,
    /// `None` when the vault directory does not exist.
    pub quarantine: Option<QuarantineStats>,
    pub platform: Platform,
    pub privilege: Privilege,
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
    NoYaraRules,
    SignatureDbUnreadable,
    ServiceNotDetected,
    StalePidFile {
        pid: u32,
    },
    DataDirNotWritable,
    QuarantineUnreadable,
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

/// Service status. Only `sd daemon` writes the PID file; a running
/// `sd monitor` shows as [`ServiceState::NotDetected`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ServiceStatus {
    pub pid_file: SdkPath,
    pub state: ServiceState,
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
}

fn signature_db_info(dir: &Path) -> Result<Option<SignatureDbInfo>, SdkError> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(SdkError::io(
                "failed to inspect signatures",
                e,
                Operation::ReadDataDir,
                Some(dir),
            ));
        }
        Ok(_) => {}
    }
    let corrupt = |e: &anyhow::Error| match SdkError::engine("signature database", e, Operation::ReadDataDir, Some(dir))
    {
        denied @ SdkError::PermissionDenied { .. } => denied,
        _ => SdkError::Corrupt {
            what: "signature database",
            detail: format!("{e:#}"),
        },
    };
    let db = SignatureDatabase::open(dir).map_err(|e| corrupt(&e))?;
    let stats = db.get_stats().map_err(|e| corrupt(&e))?;
    Ok(Some(SignatureDbInfo {
        version: stats.version,
        sha256_count: stats.hash_count,
        md5_count: stats.md5_count,
        last_update: stats.last_update.and_then(|ts| DateTime::from_timestamp(ts, 0)),
    }))
}

fn read_commit(dir: &Path) -> (Option<String>, Option<DateTime<Utc>>) {
    let file = dir.join("commit_sha");
    let commit = fs::read_to_string(&file)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let written = commit
        .as_ref()
        .and_then(|_| fs::metadata(&file).ok())
        .and_then(|m| m.modified().ok())
        .map(DateTime::<Utc>::from);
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

fn probe_engine(paths: &DataPaths, privilege: Privilege) -> EngineProbe {
    let (signature_db, signature_error) = match signature_db_info(paths.signatures.as_path()) {
        Ok(info) => (info, None),
        Err(e) => (None, Some(e)),
    };
    let (quarantine, quarantine_error) = match stats_if_exists(paths.quarantine.as_path()) {
        Ok(stats) => (stats, None),
        Err(e) => (None, Some(e)),
    };
    let (signatures_commit, commit_written) = read_commit(paths.signatures.as_path());
    EngineProbe {
        info: EngineInfo {
            version: env!("CARGO_PKG_VERSION").to_string(),
            data_dir: paths.data_dir.clone(),
            signature_db,
            signatures_commit,
            yara_rule_files: count_yara_files(paths.yara.as_path()),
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

fn read_service_status(pid_file: &Path) -> Result<ServiceStatus, SdkError> {
    let status = |state| ServiceStatus {
        pid_file: SdkPath::from(pid_file),
        state,
    };
    let Some((bytes, meta)) = read_small_regular_file(pid_file, PID_FILE_MAX, "PID file")? else {
        return Ok(status(ServiceState::NotDetected));
    };
    let text = String::from_utf8_lossy(&bytes);
    // PID 0 and values beyond i32 would address process groups or nothing.
    let pid = match text.trim().parse::<u32>() {
        Ok(pid) if pid > 0 && i32::try_from(pid).is_ok() => pid,
        _ => {
            tracing::warn!(path = %pid_file.display(), "PID file does not hold a valid PID");
            return Ok(status(ServiceState::NotDetected));
        }
    };
    #[cfg(unix)]
    {
        if process_alive(pid) {
            let since = meta.modified().ok().map(DateTime::<Utc>::from);
            Ok(status(ServiceState::Running { pid, since }))
        } else {
            Ok(status(ServiceState::StalePidFile { pid }))
        }
    }
    #[cfg(not(unix))]
    {
        // No liveness check on this platform in this version.
        let _ = (pid, meta);
        Ok(status(ServiceState::NotDetected))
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
    if probe.info.signatures_commit.is_none() {
        health.push(HealthWarning::SignaturesNeverUpdated);
    } else if let Some(written) = probe.commit_written {
        let days = u64::try_from((now - written).num_days()).unwrap_or(0);
        if days > STALE_AFTER_DAYS {
            health.push(HealthWarning::SignaturesStale { days });
        }
    }
    if probe.info.yara_rule_files == 0 {
        health.push(HealthWarning::NoYaraRules);
    }
    match service.state {
        ServiceState::NotDetected => health.push(HealthWarning::ServiceNotDetected),
        ServiceState::StalePidFile { pid } => health.push(HealthWarning::StalePidFile { pid }),
        ServiceState::Running { .. } => {}
    }
    if !data_dir_writable {
        health.push(HealthWarning::DataDirNotWritable);
    }
    if probe.quarantine_error.is_some() {
        health.push(HealthWarning::QuarantineUnreadable);
    }
    health
}

impl Sdk {
    /// Engine version, signature database, rule files, quarantine summary.
    /// Never creates the vault.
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

    /// State of the background service from its PID file.
    pub async fn service_status(&self) -> Result<ServiceStatus, SdkError> {
        let pid_file = self.inner.paths.pid_file.as_path().to_path_buf();
        blocking(move || read_service_status(&pid_file)).await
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
        blocking(move || {
            let now = Utc::now();
            let today = now.date_naive();
            let probe = probe_engine(&paths, privilege);
            let service = read_service_status(paths.pid_file.as_path()).unwrap_or_else(|e| {
                tracing::warn!(error = %e, "service status unavailable");
                ServiceStatus {
                    pid_file: paths.pid_file.clone(),
                    state: ServiceState::NotDetected,
                }
            });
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

    #[test]
    fn health_warning_serialises_tagged() {
        let json = serde_json::to_value(HealthWarning::SignaturesStale { days: 9 }).unwrap();
        assert_eq!(json, serde_json::json!({"type": "signatures_stale", "days": 9}));
    }
}
