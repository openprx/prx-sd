//! Engine information, service status, alert history and the dashboard.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::Arc;

use chrono::{DateTime, Duration, NaiveDate, Utc};
use prx_sd_core::{DataDirTrust, HashDbOffReason, HashDbState, ScanEngine, SignatureStatsRead};
use prx_sd_quarantine::ListLimits;
use prx_sd_remediation::audit::AuditReader;
use prx_sd_remediation::{PersistenceType, RemediationAction, RemediationResult, ThreatAuditRecord};
use prx_sd_signatures::DbStats;
use prx_sd_signatures::YaraLoadReport;
use prx_sd_signatures::embedded::EMBEDDED_RULE_FILES;
use prx_sd_signatures::summary::{self, PRODUCT_VERSION, SummaryStatus};
use serde::{Deserialize, Serialize};

use crate::error::{Operation, SdkError};
use crate::path::SdkPath;
use crate::privilege::{Privilege, can_write};
use crate::quarantine::{QuarantineStats, probe_vault};
use crate::{CacheState, Sdk, blocking};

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
    /// No signature update has been installed: `signatures/commit_sha` is
    /// absent and the signature database records no update time either
    /// (contract A6).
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
    /// The vault exists but could not be opened, for example a key of the
    /// wrong size or a data-directory path through an untrusted link
    /// (contract A10).
    QuarantineUnavailable,
    /// The process runs as root and the vault is not trusted: detected files
    /// would go to a vault its owner can wipe or forge (contract A10).
    QuarantineVaultUntrusted,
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
    /// The B0 tier the service runs default protection at (contract A29d);
    /// [`B0Tier::Unknown`] when the reply does not say (an older service).
    #[serde(default)]
    pub b0_tier: B0Tier,
    /// The degraded rows the service reports, one fixed bit per row
    /// ([`DegradedRow`]). Degraded rows outside the B0 core do not change
    /// `enforcement` and are not health warnings: they are shown as lines
    /// under the verdict (A29d).
    #[serde(default)]
    pub b0_degraded: u32,
    /// The reply carried no readable `b0_degraded` (absent or malformed);
    /// `b0_degraded` is then 0.
    #[serde(default)]
    pub b0_degraded_unknown: bool,
}

/// The tier a verified service runs default protection (B0) at (contract
/// A29d, design 1.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum B0Tier {
    /// Tier 1 with in-kernel refusal through the BPF LSM.
    T1Lsm,
    /// Tier 1 with in-kernel refusal through `fmod_ret` programs.
    T1FmodRet,
    /// Tier 2: tracing taint, refusals through fanotify, Yama and file
    /// ownership.
    T2,
    /// Default protection does not run (no BTF, no permission events, not
    /// built with eBPF, not started).
    Off,
    /// Client only: the reply does not say, or says something this version
    /// does not know.
    #[default]
    #[serde(other)]
    Unknown,
}

impl B0Tier {
    /// The tiers a service sends on the wire.
    pub const WIRE: [Self; 4] = [Self::T1Lsm, Self::T1FmodRet, Self::T2, Self::Off];

    /// The wire value; `None` for [`Self::Unknown`].
    pub const fn wire(self) -> Option<&'static str> {
        match self {
            Self::T1Lsm => Some("t1_lsm"),
            Self::T1FmodRet => Some("t1_fmod_ret"),
            Self::T2 => Some("t2"),
            Self::Off => Some("off"),
            Self::Unknown => None,
        }
    }

    /// The tier with this wire value; `None` for anything else.
    pub fn from_wire(value: &str) -> Option<Self> {
        Self::WIRE.into_iter().find(|tier| tier.wire() == Some(value))
    }
}

/// A degraded row of design 1.9 with its fixed bit in `b0_degraded`
/// (contract A29d): new rows take new bits, bits are never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DegradedRow {
    /// D-A2a, bit 0.
    A2RootUnlink,
    /// D-A2b, bit 1.
    A2SnapshotIoctl,
    /// D-A3r, bit 2.
    A3RenameInto,
    /// D-A4, bit 3.
    A4Yama,
    /// D-A5, bit 4.
    A5RootLoad,
    /// D-A6, bit 5.
    A6RootSignal,
    /// D-V1, bit 6.
    V1PathTruncate,
    /// D-P1, bit 7.
    P1CgroupFallback,
    /// D-AG, bit 8.
    AgentSockets,
    /// D-NS, bit 9.
    OtherNamespaces,
    /// D-MNT, bit 10.
    Mounts,
    /// D-CS, bit 11.
    CommandServers,
    /// D-TTY, bit 12.
    LegacyTiocsti,
    /// D-DBUS, bit 13.
    SessionBus,
    /// D-KCTL, bit 14.
    KernelControl,
    /// D-X11, bit 15.
    X11Session,
    /// D-ROOT, bit 16.
    TaintedRootT2,
    /// D-SVC, bit 17.
    ServiceAbsentT2,
    /// D-SYNC, bit 18.
    SyncRootRename,
    /// D-MAP, bit 19 (design revision 6.1, G2).
    MappedTrustedWrite,
    /// D-NETPROG, bit 20: network programs missing (B0-L7N, S-13).
    NetPrograms,
    /// D-DNS, bit 21: governed DNS not proxied (B0-L7N, S-9).
    DnsUnproxied,
    /// D-SOCK, bit 22: refused socket families kill the creator (B0-L7N, S-2).
    SocketFamilies,
    /// D-UCONN, bit 23: Unix connects to resolvers and forwarders not refused (B0-L7N).
    UnixConnects,
    /// D-MIGRATE, bit 24: another map layout was found and its state not
    /// carried over (fresh start with reconstruction), or a newer layout is
    /// left attached after a downgrade (B0-L2S, migration design Part A).
    LayoutMigration,
    /// D-VSTORE, bit 25: a version store is full (its cap, or under 5 %
    /// free on its filesystem), so governed writes to existing files there
    /// are refused rather than versioned (design 3.6.4).
    VersionStoreFull,
    /// D-PROG, bit 26: protection programs the kernel refused to load run
    /// without them; what each would refuse is not refused (the service log
    /// names them).
    ProgramsRefused,
}

impl DegradedRow {
    /// Every row, in bit order.
    pub const ALL: [Self; 27] = [
        Self::A2RootUnlink,
        Self::A2SnapshotIoctl,
        Self::A3RenameInto,
        Self::A4Yama,
        Self::A5RootLoad,
        Self::A6RootSignal,
        Self::V1PathTruncate,
        Self::P1CgroupFallback,
        Self::AgentSockets,
        Self::OtherNamespaces,
        Self::Mounts,
        Self::CommandServers,
        Self::LegacyTiocsti,
        Self::SessionBus,
        Self::KernelControl,
        Self::X11Session,
        Self::TaintedRootT2,
        Self::ServiceAbsentT2,
        Self::SyncRootRename,
        Self::MappedTrustedWrite,
        Self::NetPrograms,
        Self::DnsUnproxied,
        Self::SocketFamilies,
        Self::UnixConnects,
        Self::LayoutMigration,
        Self::VersionStoreFull,
        Self::ProgramsRefused,
    ];

    /// The fixed bit number of the row.
    pub const fn bit(self) -> u32 {
        match self {
            Self::A2RootUnlink => 0,
            Self::A2SnapshotIoctl => 1,
            Self::A3RenameInto => 2,
            Self::A4Yama => 3,
            Self::A5RootLoad => 4,
            Self::A6RootSignal => 5,
            Self::V1PathTruncate => 6,
            Self::P1CgroupFallback => 7,
            Self::AgentSockets => 8,
            Self::OtherNamespaces => 9,
            Self::Mounts => 10,
            Self::CommandServers => 11,
            Self::LegacyTiocsti => 12,
            Self::SessionBus => 13,
            Self::KernelControl => 14,
            Self::X11Session => 15,
            Self::TaintedRootT2 => 16,
            Self::ServiceAbsentT2 => 17,
            Self::SyncRootRename => 18,
            Self::MappedTrustedWrite => 19,
            Self::NetPrograms => 20,
            Self::DnsUnproxied => 21,
            Self::SocketFamilies => 22,
            Self::UnixConnects => 23,
            Self::LayoutMigration => 24,
            Self::VersionStoreFull => 25,
            Self::ProgramsRefused => 26,
        }
    }

    /// The row's bit in a `b0_degraded` set.
    pub const fn mask(self) -> u32 {
        1 << self.bit()
    }

    /// The rows of a `b0_degraded` set this version knows, D-ROOT first in
    /// tier 2 (design 1.9: shown first), then in bit order. Unknown bits
    /// are ignored.
    pub fn from_bits(bits: u32) -> Vec<Self> {
        let mut rows: Vec<Self> = Self::ALL.into_iter().filter(|row| bits & row.mask() != 0).collect();
        rows.sort_by_key(|row| (*row != Self::TaintedRootT2, row.bit()));
        rows
    }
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
    /// Default protection (B0) does not enforce its core: tier `off`, or one
    /// of the core rows A1, A3, A6, V1 and rule M not enforcing (A29d).
    DefaultProtectionOff,
    /// The first-run baseline is still running; default protection governs
    /// from its end (A29d, P000-D8).
    BaselinePending,
    /// Client only: `detect_only` without a reason this version knows.
    Unspecified,
    /// Client only: the service does not report its enforcement.
    NotReported,
}

impl DetectOnlyReason {
    /// The reasons a service sends on the wire, in no particular order.
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) const WIRE: [Self; 7] = [
        Self::NoAuthSource,
        Self::BlockOff,
        Self::VerdictUnavailable,
        Self::PartialCoverage,
        Self::UnconfinedWorkers,
        Self::DefaultProtectionOff,
        Self::BaselinePending,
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
            Self::DefaultProtectionOff => Some("default_protection_off"),
            Self::BaselinePending => Some("baseline_pending"),
            Self::Unspecified | Self::NotReported => None,
        }
    }

    /// Rank in the precedence of contract A29d, 0 first: one reason per
    /// reply, the first of `no_auth_source`, `block_off`,
    /// `default_protection_off`, `baseline_pending`, `partial_coverage`,
    /// `verdict_unavailable`, `unconfined_workers`. The client-only reasons
    /// come last.
    pub const fn precedence(self) -> u8 {
        match self {
            Self::NoAuthSource => 0,
            Self::BlockOff => 1,
            Self::DefaultProtectionOff => 2,
            Self::BaselinePending => 3,
            Self::PartialCoverage => 4,
            Self::VerdictUnavailable => 5,
            Self::UnconfinedWorkers => 6,
            Self::Unspecified => 7,
            Self::NotReported => 8,
        }
    }

    /// The reason a service reports when its parts give `a` and `b` (`None`:
    /// that part blocks): the one first in precedence; `None` only when both
    /// block.
    pub const fn first_of(a: Option<Self>, b: Option<Self>) -> Option<Self> {
        match (a, b) {
            (Some(a), Some(b)) => Some(if b.precedence() < a.precedence() { b } else { a }),
            (one, None) | (None, one) => one,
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

/// High-level protection status notice strictly synchronized with the actual
/// local service probe (R2-05 / R2 / R5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ProtectionAlertState {
    /// Verified local service is reachable, watching paths for this `data_dir`,
    /// and enforcing blocking mode.
    ActiveBlocking,
    /// Verified local service is reachable and watching, but running detect-only.
    ActiveDetectOnly,
    /// Local service is stopped or absent.
    Stopped,
    /// Local service is unreachable, stalled, timed out, or watching zero paths.
    Disconnected,
    /// Status socket exists but failed trust/peer verification.
    UntrustedService,
    /// Platform has no root status socket backend.
    UnsupportedPlatform,
}

/// Structured protection alert notice derived solely from [`SystemService`] so
/// UI/CLI banners never claim active protection when the service is off or
/// disconnected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ProtectionStatusNotice {
    pub state: ProtectionAlertState,
    pub protection_active: bool,
    pub service_reachable: bool,
    pub enforcement: Enforcement,
    pub b0_tier: B0Tier,
    pub reason: String,
}

impl ProtectionStatusNotice {
    /// Derive an honest protection notice directly from a live [`SystemService`]
    /// probe result.
    #[must_use]
    pub fn from_system_service(service: &SystemService) -> Self {
        match service {
            SystemService::Absent => Self {
                state: ProtectionAlertState::Stopped,
                protection_active: false,
                service_reachable: false,
                enforcement: Enforcement::Unknown,
                b0_tier: B0Tier::Off,
                reason: "local protection service is stopped or not running".to_string(),
            },
            SystemService::Unsupported => Self {
                state: ProtectionAlertState::UnsupportedPlatform,
                protection_active: false,
                service_reachable: false,
                enforcement: Enforcement::Unknown,
                b0_tier: B0Tier::Off,
                reason: "status socket verification is unsupported on this platform".to_string(),
            },
            SystemService::Untrusted { reason } => {
                let disconnected = matches!(
                    reason,
                    ServiceProofFailure::ConnectFailed | ServiceProofFailure::Timeout | ServiceProofFailure::Stalled
                );
                Self {
                    state: if disconnected {
                        ProtectionAlertState::Disconnected
                    } else {
                        ProtectionAlertState::UntrustedService
                    },
                    protection_active: false,
                    service_reachable: false,
                    enforcement: Enforcement::Unknown,
                    b0_tier: B0Tier::Off,
                    reason: format!("service verification failed: {reason:?}"),
                }
            }
            SystemService::Verified(proof) => {
                if !proof.data_dir_matches {
                    return Self {
                        state: ProtectionAlertState::Disconnected,
                        protection_active: false,
                        service_reachable: true,
                        enforcement: proof.enforcement,
                        b0_tier: proof.b0_tier,
                        reason: "verified service belongs to a different data directory".to_string(),
                    };
                }
                if proof.watching == 0 {
                    return Self {
                        state: ProtectionAlertState::Disconnected,
                        protection_active: false,
                        service_reachable: true,
                        enforcement: proof.enforcement,
                        b0_tier: proof.b0_tier,
                        reason: "verified service is watching 0 paths".to_string(),
                    };
                }
                if proof.enforcement == Enforcement::Blocking {
                    Self {
                        state: ProtectionAlertState::ActiveBlocking,
                        protection_active: true,
                        service_reachable: true,
                        enforcement: proof.enforcement,
                        b0_tier: proof.b0_tier,
                        reason: format!("blocking protection active ({})", proof.backend),
                    }
                } else {
                    Self {
                        state: ProtectionAlertState::ActiveDetectOnly,
                        protection_active: false,
                        service_reachable: true,
                        enforcement: proof.enforcement,
                        b0_tier: proof.b0_tier,
                        reason: format!(
                            "service is detect-only ({:?})",
                            proof.detect_only_reason.unwrap_or(DetectOnlyReason::NotReported)
                        ),
                    }
                }
            }
        }
    }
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
    /// The vault exists but could not be opened.
    vault_unavailable: bool,
    /// Root, and the vault is not trusted.
    vault_untrusted: bool,
    /// Modification time of `signatures/commit_sha`.
    commit_written: Option<DateTime<Utc>>,
    /// The data directory is trusted for this user (design 4.4).
    data_dir_trusted: bool,
}

/// The statistics of the signature database of the judged data directory, and the state a scan
/// would see.
///
/// The directory is the one `trust` judged (contract A6, P002 batch 1e design 6). Nothing is
/// created or written:
///
/// - an untrusted data directory: nothing below it is touched;
/// - an engine is cached (`cached`) and holds the open database: the
///   statistics are read through its handle, without a second open;
/// - otherwise the read-only gate, `prx_sd_core::read_signature_stats` (the
///   trust decision, the re-check of the judged directory and the entry
///   check of P008 design 16.4, then an `MDB_RDONLY` open that creates no
///   file and that `read_stats_read_only` closes, through heed's
///   `prepare_for_closing`, before the caller releases the cache lock).
///   `None` without `signatures/`, `data.mdb` or `lock.mdb`.
fn signature_db_info(
    sdk: &Sdk,
    trust: &DataDirTrust,
    cached: Option<&ScanEngine>,
) -> (Result<Option<SignatureDbInfo>, SdkError>, HashDbState) {
    let Some(work) = trust.trusted_dir() else {
        return (
            Ok(None),
            HashDbState::NotUsed {
                reason: HashDbOffReason::DataDirUntrusted,
            },
        );
    };
    let dir = work.join("signatures");
    let corrupt =
        |e: &anyhow::Error| match SdkError::engine("signature database", e, Operation::ReadDataDir, Some(&dir)) {
            denied @ SdkError::PermissionDenied { .. } => denied,
            _ => SdkError::Corrupt {
                what: "signature database",
                detail: format!("{e:#}"),
            },
        };
    if let Some(db) = cached.and_then(ScanEngine::signature_db) {
        let info = db
            .get_stats()
            .map(|stats| Some(info_of(&stats)))
            .map_err(|e| corrupt(&e));
        return (info, HashDbState::Used);
    }
    #[cfg(test)]
    sdk.inner
        .test_hooks
        .read_only_reads
        .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    #[cfg(not(test))]
    let _ = sdk;
    match prx_sd_core::read_signature_stats(trust) {
        Ok(SignatureStatsRead::Read(stats)) => (Ok(stats.as_ref().map(info_of)), HashDbState::Used),
        Ok(read @ SignatureStatsRead::NotUsed { .. }) => (Ok(None), read.state()),
        Err(e) => (Err(corrupt(&e)), HashDbState::Used),
    }
}

fn info_of(stats: &DbStats) -> SignatureDbInfo {
    SignatureDbInfo {
        version: stats.version,
        sha256_count: stats.hash_count,
        md5_count: stats.md5_count,
        last_update: stats.last_update.and_then(|ts| DateTime::from_timestamp(ts, 0)),
    }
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
///
/// `cache` is the engine-cache lock (P002 batch 1e design 6), held while the
/// signature database is read (through the cached engine's handle, or the
/// read-only open, which so never overlaps an engine build) and released
/// before the rest of the probe.
fn probe_engine(
    sdk: &Sdk,
    mut cache: tokio::sync::OwnedMutexGuard<CacheState>,
    generation: u64,
    privilege: Privilege,
) -> EngineProbe {
    let paths = &sdk.inner.paths;
    let trust = DataDirTrust::assess(paths.data_dir.as_path());
    let (signature_db, hash_db) = signature_db_info(sdk, &trust, cache.current(generation));
    drop(cache);
    let (signature_db, signature_error) = match signature_db {
        Ok(info) => (info, None),
        Err(e) => (None, Some(e)),
    };
    // Contract A32: the vault of an untrusted data directory is read within bounds.
    let limits = ListLimits::for_data_dir(trust.is_trusted());
    let vault = probe_vault(paths.quarantine.as_path(), limits);
    let (quarantine, quarantine_error) = match vault.stats {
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
        vault_unavailable: vault.unavailable,
        vault_untrusted: vault.untrusted,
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

/// The service state the PID file claims; never verified.
fn read_service_state(pid_file: &Path) -> Result<ServiceState, SdkError> {
    // A user other than the caller may control the data directory (the TUI
    // polls the PID file every 5 s, possibly as root): a link at the name is
    // never followed, a FIFO or device is never opened, and type and size
    // are checked again on the descriptor before anything is read (design
    // 12.1).
    let read = prx_sd_safefs::ops::read_regular_file(pid_file, PID_FILE_MAX)
        .map_err(|e| SdkError::from_op("failed to read file", e, Operation::ReadDataDir, "PID file"))?;
    let Some(read) = read else {
        return Ok(ServiceState::NotDetected);
    };
    let meta = read.metadata;
    let text = String::from_utf8_lossy(&read.bytes);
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

/// The hint of a permission error on `audit/` (P002 batch 1e design 15.6):
/// a root service on this data directory created it root-owned `0700`.
const AUDIT_DENIED_HINT: &str = "the audit log was written by a root service; run with sudo to read it";

fn audit_error(dir: &Path, e: &anyhow::Error) -> SdkError {
    match SdkError::engine("failed to read audit log", e, Operation::ReadDataDir, Some(dir)) {
        SdkError::PermissionDenied { operation, path, .. } => SdkError::PermissionDenied {
            operation,
            path,
            hint: AUDIT_DENIED_HINT.to_string(),
        },
        other => other,
    }
}

/// The newest records of one day, at most `room` of them (contract A7):
/// kept in timestamp order, so a record older than all of a full collector
/// is dropped at once and memory stays O(`room`).
struct DayCollector {
    room: usize,
    records: VecDeque<AlertRecord>,
}

impl DayCollector {
    const fn new(room: usize) -> Self {
        Self {
            room,
            records: VecDeque::new(),
        }
    }

    fn push(&mut self, record: AlertRecord) {
        if self.room == 0 {
            return;
        }
        let at = self.records.partition_point(|r| r.timestamp <= record.timestamp);
        if self.records.len() < self.room {
            self.records.insert(at, record);
        } else if at > 0 {
            // Full: the oldest goes, the new record takes its place in order.
            self.records.pop_front();
            self.records.insert(at - 1, record);
        }
    }

    /// The records kept, newest first.
    fn newest_first(self) -> impl Iterator<Item = AlertRecord> {
        self.records.into_iter().rev()
    }
}

/// Threat records between two days (inclusive), newest first, at most
/// `limit` (contract A7, design 6): the day files are taken from the
/// directory listing and read newest day first through
/// [`AuditReader`] (no link followed, no FIFO opened, lines over 64 KiB
/// skipped), each day through a [`DayCollector`] holding at most the room
/// left; reading stops at `limit`. Days from `read_all_from` on are read to
/// their end even when the limit is reached, and `seen` gets every record
/// of the days read (the dashboard counts the last days with it).
fn read_alerts(
    dir: &Path,
    since: NaiveDate,
    until: NaiveDate,
    limit: usize,
    read_all_from: Option<NaiveDate>,
    seen: &mut dyn FnMut(&AlertRecord),
) -> Result<Vec<AlertRecord>, SdkError> {
    let reader = match AuditReader::open(dir) {
        Ok(Some(reader)) => reader,
        Ok(None) => return Ok(Vec::new()),
        Err(e) => return Err(audit_error(dir, &e)),
    };
    let days = reader.days().map_err(|e| audit_error(dir, &e))?;
    let mut alerts = Vec::new();
    for day in days.into_iter().rev().filter(|d| (since..=until).contains(d)) {
        let room = limit.saturating_sub(alerts.len());
        if room == 0 && read_all_from.is_none_or(|from| day < from) {
            break;
        }
        let mut collector = DayCollector::new(room);
        reader
            .for_each_line(day, |line| match serde_json::from_str::<ThreatAuditRecord>(line) {
                Ok(record) => {
                    let record = record_from(record);
                    seen(&record);
                    collector.push(record);
                }
                Err(e) => tracing::warn!(day = %day, error = %e, "failed to parse audit record"),
            })
            .map_err(|e| audit_error(dir, &e))?;
        alerts.extend(collector.newest_first());
    }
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

/// The days of the chart, oldest first, with no records counted yet.
fn chart_days(today: NaiveDate) -> Vec<DayCount> {
    (0..DAYS_IN_CHART)
        .rev()
        .filter_map(|back| today.checked_sub_signed(Duration::days(back)))
        .map(|date| DayCount { date, count: 0 })
        .collect()
}

/// Count `record` on its day of the chart, if it has one.
fn count_on_day(chart: &mut [DayCount], record: &AlertRecord) {
    let date = record.timestamp.date_naive();
    if let Some(day) = chart.iter_mut().find(|d| d.date == date) {
        day.count = day.count.saturating_add(1);
    }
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
    let db_updated = probe
        .info
        .signature_db
        .as_ref()
        .is_some_and(|db| db.last_update.is_some());
    if probe.info.signatures_commit.is_none() {
        // Contract A6: an update recorded in the database counts too.
        if !db_updated {
            health.push(HealthWarning::SignaturesNeverUpdated);
        }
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
    if probe.vault_unavailable {
        health.push(HealthWarning::QuarantineUnavailable);
    } else if probe.quarantine_error.is_some() {
        health.push(HealthWarning::QuarantineUnreadable);
    }
    if probe.vault_untrusted {
        health.push(HealthWarning::QuarantineVaultUntrusted);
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
    /// directory; at most 500 ms. Reads nothing in the data directory.
    pub async fn system_service(&self) -> SystemService {
        crate::service_link::probe(&self.inner.service_link, self.inner.paths.data_dir.as_path()).await
    }

    /// Engine version, signature database, rule files, advisory YARA counts and quarantine summary.
    ///
    /// Never creates the vault, never compiles rules and never writes the YARA summary.
    ///
    /// Opens nothing for writing and creates nothing (contract A6): the
    /// signature statistics come from the cached engine's database handle,
    /// or from a read-only open under the engine-cache lock.
    pub async fn engine_info(&self) -> Result<EngineInfo, SdkError> {
        let privilege = self.privilege();
        let (cache, generation) = self.lock_cache().await;
        let sdk = self.clone();
        blocking(move || {
            let probe = probe_engine(&sdk, cache, generation, privilege);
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

    /// Threat records from the audit log, newest first, at most
    /// `q.limit` (contract A7): memory stays bounded by the limit whatever
    /// the size of the log. An `audit/` this user cannot read (a root
    /// service created it) is [`SdkError::PermissionDenied`] with a hint.
    pub async fn alert_history(&self, q: AlertQuery) -> Result<Vec<AlertRecord>, SdkError> {
        let dir = self.inner.paths.audit.as_path().to_path_buf();
        let (since, until, limit) = alert_window(&q, Utc::now().date_naive())?;
        blocking(move || read_alerts(&dir, since, until, limit, None, &mut |_| {})).await
    }

    /// The engine-cache lock, owned, and the current generation (read after
    /// the lock is taken).
    async fn lock_cache(&self) -> (tokio::sync::OwnedMutexGuard<CacheState>, u64) {
        let cache = Arc::clone(&self.inner.cache).lock_owned().await;
        let generation = self.inner.engine_generation.load(std::sync::atomic::Ordering::SeqCst);
        (cache, generation)
    }

    /// Everything the status screen shows. Problems that `engine_info` would
    /// report as errors appear here as health warnings instead, and an
    /// unreadable PID file (the daemon writes it with mode 0600) shows as
    /// [`ServiceState::NotDetected`]; [`Sdk::service_status`] reports it.
    pub async fn dashboard(&self) -> Result<Dashboard, SdkError> {
        let paths = self.inner.paths.clone();
        let privilege = self.privilege();
        let system_service = self.system_service().await;
        let (cache, generation) = self.lock_cache().await;
        let sdk = self.clone();
        blocking(move || {
            let now = Utc::now();
            let today = now.date_naive();
            let probe = probe_engine(&sdk, cache, generation, privilege);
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
            let mut threat_records_by_day = chart_days(today);
            let chart_from = threat_records_by_day.first().map(|d| d.date);
            let recent_threats = read_alerts(
                paths.audit.as_path(),
                since,
                today,
                RECENT_THREATS,
                chart_from,
                &mut |record| count_on_day(&mut threat_records_by_day, record),
            )?;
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
    use std::fs;

    use super::*;
    use crate::error::Refusal;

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

    fn refusal_of(result: &Result<ServiceState, SdkError>) -> Option<Refusal> {
        match result {
            Err(SdkError::Refused { reason, .. }) => Some(*reason),
            _ => None,
        }
    }

    /// The PID file read (`ops::read_regular_file`, design 12.1) refuses a
    /// symbolic link at the name and a directory, and a file over
    /// `PID_FILE_MAX` is corrupt; a missing file is no service.
    #[cfg(unix)]
    #[test]
    fn pid_file_refuses_symlink_directory_and_oversize() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().canonicalize().unwrap();
        assert_eq!(
            read_service_state(&dir.join("missing.pid")).unwrap(),
            ServiceState::NotDetected
        );
        let target = dir.join("target");
        fs::write(&target, b"123").unwrap();
        let link = dir.join("link.pid");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert_eq!(refusal_of(&read_service_state(&link)), Some(Refusal::Symlink));
        fs::create_dir(dir.join("dir.pid")).unwrap();
        assert_eq!(
            refusal_of(&read_service_state(&dir.join("dir.pid"))),
            Some(Refusal::NotARegularFile)
        );
        let big = dir.join("big.pid");
        let file = fs::File::create(&big).unwrap();
        file.set_len(PID_FILE_MAX + 1).unwrap();
        assert!(matches!(
            read_service_state(&big),
            Err(SdkError::Corrupt { what: "PID file", .. })
        ));
        file.set_len(PID_FILE_MAX).unwrap();
        assert_eq!(read_service_state(&big).unwrap(), ServiceState::NotDetected);
    }

    /// A FIFO already in place is never opened, not even non-blocking: a
    /// writer thread blocked opening it stays blocked across the read.
    #[cfg(unix)]
    #[test]
    fn pid_file_fifo_is_not_opened() {
        use std::os::unix::fs::OpenOptionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let fifo = tmp.path().canonicalize().unwrap().join("prx-sd.pid");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let writer_path = fifo.clone();
        let writer = std::thread::spawn(move || {
            let file = fs::OpenOptions::new().write(true).open(&writer_path);
            let _ = tx.send(());
            drop(file);
        });
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert_eq!(refusal_of(&read_service_state(&fifo)), Some(Refusal::NotARegularFile));
        assert!(
            rx.recv_timeout(std::time::Duration::from_millis(200)).is_err(),
            "the read end of the FIFO was opened"
        );
        let reader = fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NONBLOCK)
            .open(&fifo)
            .unwrap();
        rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
        drop(reader);
        writer.join().unwrap();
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
            b0_tier: B0Tier::T1Lsm,
            b0_degraded: 0,
            b0_degraded_unknown: false,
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
            b0_tier: B0Tier::T2,
            b0_degraded: DegradedRow::TaintedRootT2.mask(),
            b0_degraded_unknown: false,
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
            vault_unavailable: false,
            vault_untrusted: false,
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
    /// seven wire reasons have one.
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

    /// Contract A29d: one reason per reply, in the order `no_auth_source`,
    /// `block_off`, `default_protection_off`, `baseline_pending`,
    /// `partial_coverage`, `verdict_unavailable`, `unconfined_workers`; a
    /// part that blocks gives no reason; both blocking gives none.
    #[test]
    fn enforcement_reason_follows_precedence() {
        use DetectOnlyReason as R;
        let order = [
            R::NoAuthSource,
            R::BlockOff,
            R::DefaultProtectionOff,
            R::BaselinePending,
            R::PartialCoverage,
            R::VerdictUnavailable,
            R::UnconfinedWorkers,
            R::Unspecified,
            R::NotReported,
        ];
        for (i, a) in order.iter().enumerate() {
            assert_eq!(usize::from(a.precedence()), i, "{a:?}");
            for b in order.iter().skip(i) {
                assert_eq!(R::first_of(Some(*a), Some(*b)), Some(*a), "{a:?} {b:?}");
                assert_eq!(R::first_of(Some(*b), Some(*a)), Some(*a), "{b:?} {a:?}");
            }
            assert_eq!(R::first_of(Some(*a), None), Some(*a));
            assert_eq!(R::first_of(None, Some(*a)), Some(*a));
        }
        assert_eq!(R::first_of(None, None), None);
        assert_eq!(order.len(), R::WIRE.len() + 2);
    }

    /// Contract A29d: the tiers' wire values are their serde names; anything
    /// else reads `Unknown`.
    #[test]
    fn b0_tier_wire_values() {
        for tier in B0Tier::WIRE {
            let wire = tier.wire().unwrap();
            assert_eq!(serde_json::to_value(tier).unwrap(), serde_json::json!(wire));
            assert_eq!(B0Tier::from_wire(wire), Some(tier));
            assert_eq!(serde_json::from_value::<B0Tier>(serde_json::json!(wire)).unwrap(), tier);
        }
        assert_eq!(B0Tier::Unknown.wire(), None);
        assert_eq!(B0Tier::from_wire("unknown"), None);
        assert_eq!(
            serde_json::from_value::<B0Tier>(serde_json::json!("t3")).unwrap(),
            B0Tier::Unknown
        );
        assert_eq!(B0Tier::default(), B0Tier::Unknown);
    }

    /// Contract A29d and design 1.9: every row keeps its fixed bit (bits 10
    /// to 19 included), no two rows share one, a set of bits reads back as
    /// its rows with D-ROOT first, and bits this version does not know are
    /// ignored.
    #[test]
    fn degraded_bits_10_to_18_round_trip() {
        let mut seen = 0_u32;
        for (i, row) in DegradedRow::ALL.into_iter().enumerate() {
            assert_eq!(usize::try_from(row.bit()).unwrap(), i, "{row:?}");
            assert_eq!(seen & row.mask(), 0, "{row:?} reuses a bit");
            seen |= row.mask();
        }
        let high: Vec<DegradedRow> = DegradedRow::ALL.into_iter().skip(10).collect();
        let bits = high.iter().fold(0, |acc, row| acc | row.mask());
        let back = DegradedRow::from_bits(bits | (1 << 31));
        assert_eq!(back.first(), Some(&DegradedRow::TaintedRootT2));
        let mut sorted = back;
        sorted.sort_by_key(|row| row.bit());
        assert_eq!(sorted, high);
        assert_eq!(DegradedRow::from_bits(0), Vec::new());
        // The network layer's bits (prx-sd-realtime net::policy).
        {
            use prx_sd_realtime::net::policy::{D_DNS, D_NETPROG, D_P1, D_SOCK, D_UCONN};
            assert_eq!(D_P1, DegradedRow::P1CgroupFallback.mask());
            assert_eq!(D_NETPROG, DegradedRow::NetPrograms.mask());
            assert_eq!(D_DNS, DegradedRow::DnsUnproxied.mask());
            assert_eq!(D_SOCK, DegradedRow::SocketFamilies.mask());
            assert_eq!(D_UCONN, DegradedRow::UnixConnects.mask());
            assert_eq!(prx_sd_realtime::memory::D_MAP, DegradedRow::MappedTrustedWrite.mask());
        }
        {
            use prx_sd_realtime::selfprot::{D_KCTL, D_MIGRATE, D_ROOT, D_SVC};
            assert_eq!(D_KCTL, DegradedRow::KernelControl.mask());
            assert_eq!(D_ROOT, DegradedRow::TaintedRootT2.mask());
            assert_eq!(D_SVC, DegradedRow::ServiceAbsentT2.mask());
            assert_eq!(D_MIGRATE, DegradedRow::LayoutMigration.mask());
        }
        assert_eq!(
            DegradedRow::from_bits(DegradedRow::A2RootUnlink.mask() | DegradedRow::TaintedRootT2.mask()),
            vec![DegradedRow::TaintedRootT2, DegradedRow::A2RootUnlink]
        );
    }

    // ── P002 batch 1e-4 ─────────────────────────────────────────────────────

    /// A probe of a healthy engine: a commit, rules compiled, nothing wrong.
    fn healthy_probe() -> EngineProbe {
        EngineProbe {
            info: EngineInfo {
                version: String::new(),
                data_dir: SdkPath::from(Path::new("/var/lib/prx-sd")),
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
                    &summary::builtin_only_report(EMBEDDED_RULE_FILES),
                    Utc::now(),
                    false,
                )),
            },
            signature_error: None,
            quarantine_error: None,
            vault_unavailable: false,
            vault_untrusted: false,
            commit_written: Some(Utc::now()),
            data_dir_trusted: true,
        }
    }

    fn health(probe: &EngineProbe) -> Vec<HealthWarning> {
        let service = ServiceStatus {
            pid_file: SdkPath::from(Path::new("/var/lib/prx-sd/prx-sd.pid")),
            state: ServiceState::NotDetected,
            system_service: SystemService::Absent,
        };
        health_of(probe, &service, true, Utc::now())
    }

    /// Contract A10: root with a vault that is not trusted gets
    /// `QuarantineVaultUntrusted`; another user, or a trusted vault, does
    /// not.
    #[test]
    fn health_warns_untrusted_vault_as_root() {
        use crate::quarantine::vault_untrusted_for;
        assert!(vault_untrusted_for(0, false));
        assert!(!vault_untrusted_for(0, true));
        assert!(!vault_untrusted_for(1000, false));
        assert!(!vault_untrusted_for(1000, true));
        let mut probe = healthy_probe();
        assert!(!health(&probe).contains(&HealthWarning::QuarantineVaultUntrusted));
        probe.vault_untrusted = vault_untrusted_for(0, false);
        assert!(health(&probe).contains(&HealthWarning::QuarantineVaultUntrusted));
        assert_eq!(
            serde_json::to_value(HealthWarning::QuarantineVaultUntrusted).unwrap(),
            serde_json::json!({"type": "quarantine_vault_untrusted"})
        );
    }

    /// Contract A10: a vault that cannot be opened is `QuarantineUnavailable`
    /// (and not also `QuarantineUnreadable`); a listing error alone is
    /// `QuarantineUnreadable`. On disk: a key of the wrong size.
    #[cfg(unix)]
    #[test]
    fn vault_probe_reports_unavailable_and_unreadable() {
        let mut probe = healthy_probe();
        probe.vault_unavailable = true;
        probe.quarantine_error = Some(SdkError::invalid("x", "y"));
        let warnings = health(&probe);
        assert!(warnings.contains(&HealthWarning::QuarantineUnavailable));
        assert!(!warnings.contains(&HealthWarning::QuarantineUnreadable));
        probe.vault_unavailable = false;
        let warnings = health(&probe);
        assert!(warnings.contains(&HealthWarning::QuarantineUnreadable));
        assert!(!warnings.contains(&HealthWarning::QuarantineUnavailable));

        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path().canonicalize().unwrap().join("quarantine");
        let limits = ListLimits::for_data_dir(true);
        let absent = probe_vault(&vault, limits);
        assert!(matches!(absent.stats, Ok(None)) && !absent.unavailable);
        assert!(!vault.exists(), "the probe created the vault");
        fs::create_dir_all(vault.join("meta")).unwrap();
        let no_key = probe_vault(&vault, limits);
        assert!(matches!(no_key.stats, Ok(Some(_))) && !no_key.unavailable);
        assert!(!vault.join(".key").exists(), "the probe created a key");
        fs::write(vault.join(".key"), b"short").unwrap();
        let broken = probe_vault(&vault, limits);
        assert!(broken.unavailable && broken.stats.is_err());
        assert_eq!(fs::read(vault.join(".key")).unwrap(), b"short");
    }

    /// Contract A6: without `commit_sha`, `SignaturesNeverUpdated` only when
    /// the database records no update either.
    #[test]
    fn never_updated_needs_no_commit_and_no_db_update() {
        let mut probe = healthy_probe();
        probe.info.signatures_commit = None;
        probe.commit_written = None;
        assert!(health(&probe).contains(&HealthWarning::SignaturesNeverUpdated));
        probe.info.signature_db = Some(SignatureDbInfo {
            version: 1,
            sha256_count: 1,
            md5_count: 0,
            last_update: None,
        });
        assert!(health(&probe).contains(&HealthWarning::SignaturesNeverUpdated));
        probe.info.signature_db = Some(SignatureDbInfo {
            version: 1,
            sha256_count: 1,
            md5_count: 0,
            last_update: Some(Utc::now()),
        });
        assert!(!health(&probe).contains(&HealthWarning::SignaturesNeverUpdated));
    }

    fn alert(name: &str, hour: u32) -> AlertRecord {
        AlertRecord {
            id: name.to_string(),
            timestamp: NaiveDate::from_ymd_opt(2026, 3, 1)
                .unwrap()
                .and_hms_opt(hour, 0, 0)
                .unwrap()
                .and_utc(),
            file_path: SdkPath::from(Path::new("/tmp/x")),
            threat_name: name.to_string(),
            verdict: Verdict::Malicious,
            detection: "hash".to_string(),
            actions: Vec::new(),
            hostname: String::new(),
        }
    }

    /// Contract A7: the day collector never holds more than its room and
    /// keeps the newest records of the day, whatever order the file has.
    #[test]
    fn alert_history_day_collector_holds_at_most_limit() {
        let mut collector = DayCollector::new(3);
        for (i, hour) in [5, 1, 9, 3, 7, 0, 8, 2].into_iter().enumerate() {
            collector.push(alert(&format!("h{hour}"), hour));
            assert!(collector.records.len() <= 3, "after {i} pushes");
        }
        let names: Vec<String> = collector.newest_first().map(|a| a.threat_name).collect();
        assert_eq!(names, ["h9", "h8", "h7"]);
        let mut empty = DayCollector::new(0);
        empty.push(alert("x", 1));
        assert!(empty.records.is_empty());
        // In file order (oldest first), the oldest leaves each time.
        let mut ordered = DayCollector::new(2);
        for hour in 0..10 {
            ordered.push(alert(&format!("h{hour}"), hour));
        }
        let names: Vec<String> = ordered.newest_first().map(|a| a.threat_name).collect();
        assert_eq!(names, ["h9", "h8"]);
    }

    #[test]
    fn r2_05_protection_notice_matches_service_state_when_stopped_disconnected_or_detect_only() {
        let stopped = ProtectionStatusNotice::from_system_service(&SystemService::Absent);
        assert_eq!(stopped.state, ProtectionAlertState::Stopped);
        assert!(!stopped.protection_active);
        assert!(!stopped.service_reachable);

        let stalled = ProtectionStatusNotice::from_system_service(&SystemService::Untrusted {
            reason: ServiceProofFailure::Stalled,
        });
        assert_eq!(stalled.state, ProtectionAlertState::Disconnected);
        assert!(!stalled.protection_active);
        assert!(!stalled.service_reachable);

        let untrusted = ProtectionStatusNotice::from_system_service(&SystemService::Untrusted {
            reason: ServiceProofFailure::PeerNotRoot,
        });
        assert_eq!(untrusted.state, ProtectionAlertState::UntrustedService);
        assert!(!untrusted.protection_active);

        let base_proof = ServiceProof {
            pid: 42,
            started_at: Utc::now(),
            version: "0.2.3".to_string(),
            data_dir: SdkPath::from(Path::new("/var/lib/prx-sd")),
            data_dir_matches: true,
            watching: 3,
            backend: "fanotify+ebpf".to_string(),
            enforcement: Enforcement::Blocking,
            detect_only_reason: None,
            b0_tier: B0Tier::T1Lsm,
            b0_degraded: 0,
            b0_degraded_unknown: false,
        };
        let active = ProtectionStatusNotice::from_system_service(&SystemService::Verified(base_proof.clone()));
        assert_eq!(active.state, ProtectionAlertState::ActiveBlocking);
        assert!(active.protection_active);
        assert!(active.service_reachable);

        // Watching 0 paths -> NOT active.
        let mut idle = base_proof.clone();
        idle.watching = 0;
        let idle_notice = ProtectionStatusNotice::from_system_service(&SystemService::Verified(idle));
        assert_eq!(idle_notice.state, ProtectionAlertState::Disconnected);
        assert!(!idle_notice.protection_active);

        // Detect-only -> truthfully labeled detect-only, blocking protection_active=false.
        let mut detect_only = base_proof;
        detect_only.enforcement = Enforcement::DetectOnly;
        detect_only.detect_only_reason = Some(DetectOnlyReason::BlockOff);
        let det_notice = ProtectionStatusNotice::from_system_service(&SystemService::Verified(detect_only));
        assert_eq!(det_notice.state, ProtectionAlertState::ActiveDetectOnly);
        assert!(!det_notice.protection_active);
        assert!(det_notice.service_reachable);
    }
}
