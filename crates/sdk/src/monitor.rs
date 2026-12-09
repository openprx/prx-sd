//! Session monitor: [`Sdk::start_session_monitor`] (contract 4.8, A13,
//! P008-A17 and the untrusted data directory rule of A23).
//!
//! The monitor watches paths with the portable `notify` watcher for as long
//! as its job lives, with the caller's privileges and no pre-execution
//! blocking. It is lifted from the `notify` path of `sd monitor`: created,
//! modified and written-and-closed files are scanned, and the same events
//! feed the ransomware detector and the protected-directory check.
//!
//! Flow and back-pressure. The watcher's thread hands raw events to a bounded
//! channel with `blocking_send`: when the monitor falls behind, the watcher
//! waits and the kernel queues (past its own limit the kernel drops events
//! and says so, which becomes a `Warning`). The monitor task moves the paths
//! of those events into a queue of distinct paths, bounded by
//! [`MAX_PENDING`]; while it is full the monitor takes no raw events. One file
//! is scanned at a time on a blocking thread, never on a runtime thread.
//! Events that must not be lost (`Threat`, `Quarantined`, `FileScanned` of a
//! suspicious or malicious file, `Ransomware`, `ProtectedDirBlocked`,
//! `Warning`) wait for room in the job's channel, which holds the whole
//! pipeline back while the consumer is slow. `FileScanned` of a clean file
//! never waits: at most [`CLEAN_EVENTS_PER_SECOND`] are sent in any one
//! second, and those over the rate, or that find the channel full, are only
//! counted.
//!
//! Lost events. When the watcher says it lost or coalesced events (`FSEvents`
//! `MustScanSubDirs`, an inotify queue overflow: [`notify::Event::need_rescan`]),
//! the monitor rescans the directory the notice names, or every watched path
//! when the notice names none it can place. The rescan is a bounded walk on a
//! blocking thread (at most [`RESCAN_VISITS`] entries and [`MAX_PENDING`]
//! files found) with the engine's `exclude_paths` and size limit, as a
//! directory scan applies them; links are not followed. It queues the regular
//! files that changed since the monitor last scanned them, oldest change
//! first, so a file a burst hid from the watcher still gets a verdict and an
//! unchanged file is not reported again. While a rescan is due or walking the
//! monitor takes no raw events, so the files it finds are queued before any
//! change the watcher reports after the notice, as their own events would
//! have been. A notice whose rescan cannot cover its scope (a limit is
//! reached, part of the tree cannot be read, or the monitor stops before the
//! rescan starts) is a `Warning` and is counted in
//! [`MonitorSummary::events_lost`]; every other notice is counted in
//! [`MonitorSummary::rescans`].
//!
//! Shutdown. Cancelling (or dropping) the job stops intake. A scan in
//! progress finishes and its events are sent, so a threat already found is
//! never lost; so does a rescan walk in progress. Queued paths, those a
//! rescan found included, are not scanned and are counted. The raw channel
//! is closed before the watcher is dropped, so a watcher thread waiting on it
//! is released at once and the drop (which joins that thread with `FSEvents`)
//! cannot hang; the monitor then waits until the watcher's event handler is
//! gone before it sends `Stopped`.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use notify::{RecursiveMode, Watcher};
use prx_sd_core::{ScanEngine, ScanResult, ThreatLevel};
use prx_sd_quarantine::AddOptions;
use prx_sd_realtime::{
    FileEvent, ProtectedDirsConfig, ProtectedDirsEnforcer, ProtectionVerdict, RansomwareConfig, RansomwareDetector,
    RansomwareVerdict,
};
use prx_sd_safefs::FileStamp;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;

use crate::error::{Operation, SdkError};
use crate::job::{CancelToken, Job, JobKind};
use crate::path::SdkPath;
use crate::quarantine::{AuditThreat, QuarantineId, add_audited};
use crate::scan::{Finding, sdk_paths, verdict_of};
use crate::status::Verdict;
use crate::{Sdk, blocking};

/// Raw watcher events buffered between the watcher's thread and the monitor.
const RAW_CAPACITY: usize = 1024;

/// Distinct paths waiting to be scanned; while this many are queued the
/// monitor takes no raw events.
const MAX_PENDING: usize = 16_384;

/// Most directory entries one rescan visits; a scope larger than this is
/// not covered.
const RESCAN_VISITS: usize = 262_144;

/// Files whose stamps the monitor remembers for rescans; past this it
/// starts over.
const MAX_SEEN: usize = 65_536;

/// Most `FileScanned` events of clean files sent in any one second.
const CLEAN_EVENTS_PER_SECOND: usize = 20;

/// Window of [`CLEAN_EVENTS_PER_SECOND`].
const CLEAN_EVENT_WINDOW: Duration = Duration::from_secs(1);

/// How long the monitor waits for the watcher's event handler to be gone
/// after dropping the watcher.
const WATCHER_STOP_TIMEOUT: Duration = Duration::from_secs(5);

/// A ransomware verdict of the same level for the same process is sent again
/// only after this long (the detector's window); a higher level at once.
const RANSOMWARE_REPEAT: Duration = Duration::from_secs(10);

/// Processes whose last ransomware alert is remembered.
const MAX_ALERT_PIDS: usize = 4096;

/// The `backend` of [`MonitorEvent::Watching`].
const BACKEND: &str = "notify";

/// What to watch.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MonitorRequest {
    /// Directories (watched recursively) or files.
    #[serde(with = "sdk_paths")]
    pub paths: Vec<PathBuf>,
    /// Quarantine a detected file when its result permits an automatic
    /// action (contract A13; Malicious only). Default `false`. Does nothing
    /// when the data directory is not trusted; the monitor then says so in a
    /// `Warning`.
    pub auto_quarantine: bool,
}

/// A running session monitor.
pub type MonitorJob = Job<MonitorEvent, MonitorSummary>;

/// Event of a session monitor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum MonitorEvent {
    /// The watcher is set up: changes under `paths` are seen from now on.
    /// Sent first. Files that change before the engine is ready are queued
    /// and scanned once it is.
    Watching { paths: Vec<SdkPath>, backend: String },
    /// A file was scanned. Clean results.
    ///
    /// At most 20 per second, the rest
    /// counted in [`MonitorSummary::clean_unreported`]. Suspicious and
    /// malicious results are never dropped and are followed by `Threat`.
    ///
    /// Untrusted text: sanitise before display.
    FileScanned { path: SdkPath, verdict: Verdict },
    /// A suspicious or malicious file. Never dropped.
    Threat(Finding),
    /// A detected file was moved into the quarantine (with
    /// [`MonitorRequest::auto_quarantine`]).
    ///
    /// Untrusted text: sanitise before display.
    Quarantined { path: SdkPath, id: QuarantineId },
    /// Ransomware-like behaviour.
    ///
    /// `score` is set for a suspicious verdict, `None` for a definitive one. The `notify` watcher
    /// reports no process, so `pid` and `process` describe the detector's placeholder.
    ///
    /// Untrusted text: sanitise before display.
    Ransomware {
        pid: u32,
        process: String,
        reason: String,
        score: Option<u32>,
    },
    /// A change in a protected directory by a process that is not allowed
    /// to change it. Reported only: the session monitor blocks nothing.
    ///
    /// Untrusted text: sanitise before display.
    ProtectedDirBlocked {
        pid: u32,
        process: String,
        path: SdkPath,
        reason: String,
    },
    /// Something the user should know: lost watcher events that a rescan
    /// could not recover, a watcher error, a failed quarantine, automatic
    /// quarantine being off.
    ///
    /// Untrusted text: sanitise before display.
    Warning { message: String },
    /// The final event; the same value [`Job::wait`] returns.
    Stopped(MonitorSummary),
}

/// Result of a session monitor.
///
/// `scanned` counts every file the monitor finished, so it equals
/// `clean + suspicious + malicious + errors`; a file changed several times is
/// scanned (and counted) each time. `clean` equals
/// `clean_reported + clean_unreported`: the clean results sent as
/// `FileScanned` and those only counted. `incomplete` counts results whose
/// YARA scan stopped at a time limit or failed; each is also counted in
/// `suspicious` or `malicious`. `skipped` counts files the engine did not
/// scan (exclusions, size limit). Each time the watcher reported lost or
/// coalesced events is counted once, in `rescans` when the rescan of the
/// affected scope covered it and in `events_lost` when it did not.
/// `unscanned_at_stop` counts the paths still queued when the monitor
/// stopped, files a rescan found included.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct MonitorSummary {
    pub paths: Vec<SdkPath>,
    pub scanned: u64,
    pub clean: u64,
    pub suspicious: u64,
    pub malicious: u64,
    pub errors: u64,
    pub incomplete: u64,
    pub skipped: u64,
    pub clean_reported: u64,
    pub clean_unreported: u64,
    pub quarantined: u64,
    pub quarantine_failed: u64,
    pub ransomware_alerts: u64,
    /// Ransomware verdicts not sent because the same level was sent for the
    /// same process less than 10 s before.
    pub ransomware_repeats: u64,
    pub protected_dir_alerts: u64,
    pub warnings: u64,
    /// Times the watcher reported lost or coalesced events and the rescan
    /// of the directory it named (or of every watched path, when it named
    /// none) walked the whole scope: every file that changed meanwhile was
    /// queued. Those files count in `scanned` once scanned, or in
    /// `unscanned_at_stop`.
    #[serde(default)]
    pub rescans: u64,
    /// Times the watcher reported lost or coalesced events that the monitor
    /// could not recover, each also sent as a `Warning`: the rescan stopped
    /// at its limit, could not read part of the scope, or never started
    /// because the monitor stopped first. Files changed meanwhile may not
    /// have been scanned. Zero means every file the watcher missed was
    /// queued.
    pub events_lost: u64,
    pub unscanned_at_stop: u64,
    pub elapsed_ms: u64,
}

/// What the watcher's thread hands to the monitor.
#[derive(Debug)]
enum Raw {
    Event(notify::Event),
    Error(String),
}

/// A started watcher with its raw event channel.
struct WatchSetup {
    watcher: notify::RecommendedWatcher,
    raw: mpsc::Receiver<Raw>,
    /// Completes (with an error) once the watcher's event handler is
    /// dropped: the only sender lives in the handler.
    handler_gone: oneshot::Receiver<()>,
}

/// Map a `notify` error of setting up a watch.
fn watch_error(err: notify::Error, path: Option<&Path>) -> SdkError {
    let message = err.to_string();
    let path = path.map(Path::to_path_buf).or_else(|| err.paths.first().cloned());
    match err.kind {
        notify::ErrorKind::Io(source) => {
            SdkError::io("failed to watch path", source, Operation::WatchPath, path.as_deref())
        }
        notify::ErrorKind::PathNotFound => SdkError::invalid(
            "paths",
            format!(
                "{} does not exist",
                path.as_deref()
                    .map_or_else(String::new, |p| p.to_string_lossy().into_owned())
            ),
        ),
        notify::ErrorKind::MaxFilesWatch => SdkError::NotSupported {
            what: "watching more files",
            hint: "the system limit of watched files is reached; on Linux raise fs.inotify.max_user_watches"
                .to_string(),
        },
        _ => SdkError::Engine {
            context: "failed to watch path".to_string(),
            message,
        },
    }
}

/// Start a `notify` watcher on `paths` (blocking: a recursive watch walks the
/// tree on some platforms).
fn start_watcher(paths: &[PathBuf]) -> Result<WatchSetup, SdkError> {
    let (tx, raw) = mpsc::channel(RAW_CAPACITY);
    let (alive, handler_gone) = oneshot::channel::<()>();
    let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
        // Owned by the handler alone; dropped when the watcher drops it.
        let _alive = &alive;
        let raw = match res {
            Ok(event) => Raw::Event(event),
            Err(e) => Raw::Error(e.to_string()),
        };
        // Waits while the monitor is behind; fails only once the monitor
        // has closed the channel to stop.
        let _ = tx.blocking_send(raw);
    })
    .map_err(|e| watch_error(e, None))?;
    for path in paths {
        watcher
            .watch(path, RecursiveMode::Recursive)
            .map_err(|e| watch_error(e, Some(path)))?;
    }
    Ok(WatchSetup {
        watcher,
        raw,
        handler_gone,
    })
}

/// Stop a watcher; returns whether its event handler was gone in time.
///
/// The raw channel is dropped first, so a watcher thread waiting in
/// `blocking_send` returns at once; dropping the watcher joins that thread on
/// some platforms (`FSEvents`), so the drop runs on a blocking thread.
async fn stop_watcher(
    watcher: notify::RecommendedWatcher,
    raw: mpsc::Receiver<Raw>,
    gone: oneshot::Receiver<()>,
) -> bool {
    drop(raw);
    if tokio::task::spawn_blocking(move || drop(watcher)).await.is_err() {
        return false;
    }
    // The handler never sends; the receiver completes when it is dropped.
    tokio::time::timeout(WATCHER_STOP_TIMEOUT, gone).await.is_ok()
}

/// Whether a `notify` event is one the monitor acts on: creation,
/// modification, or a close after writing (as `sd monitor`).
const fn triggers_scan(kind: notify::EventKind) -> bool {
    matches!(
        kind,
        notify::EventKind::Create(_)
            | notify::EventKind::Modify(_)
            | notify::EventKind::Access(notify::event::AccessKind::Close(notify::event::AccessMode::Write))
    )
}

/// Convert a `notify` event into the detector's file events, as `sd monitor`
/// does. `notify` reports no PIDs: a rename carries PID 0, and the other
/// PID-dependent variants (`Open`, `Execute`) are not produced.
fn notify_to_file_events(event: &notify::Event) -> Vec<FileEvent> {
    let mut out = Vec::with_capacity(event.paths.len());
    for p in &event.paths {
        let fe = match event.kind {
            notify::EventKind::Create(_) => FileEvent::Create { path: p.clone() },
            notify::EventKind::Modify(notify::event::ModifyKind::Name(_)) => {
                // A rename carries (from, to); with both, one Rename; with
                // one path, a plain Modify so the detector still sees it.
                if let (Some(from), Some(to)) = (event.paths.first(), event.paths.get(1)) {
                    if p == from {
                        return vec![FileEvent::Rename {
                            from: from.clone(),
                            to: to.clone(),
                            pid: 0,
                        }];
                    }
                    return out;
                }
                FileEvent::Modify { path: p.clone() }
            }
            notify::EventKind::Modify(_) => FileEvent::Modify { path: p.clone() },
            notify::EventKind::Access(notify::event::AccessKind::Close(notify::event::AccessMode::Write)) => {
                FileEvent::CloseWrite {
                    path: p.clone(),
                    pid: 0,
                    file: None,
                }
            }
            notify::EventKind::Remove(_) => FileEvent::Delete { path: p.clone() },
            _ => continue,
        };
        out.push(fe);
    }
    out
}

/// What scanning one queued path gave.
#[derive(Debug)]
enum Outcome {
    /// Gone, or not a regular file (a link is not followed): not counted.
    NotAFile,
    /// The engine did not scan it (exclusion, size limit).
    Skipped,
    /// The scan failed. Untrusted text.
    Failed(String),
    /// Scanned; with the quarantine attempt when one was permitted.
    Scanned {
        result: Box<ScanResult>,
        quarantine: Option<Result<QuarantineId, SdkError>>,
    },
}

/// Scans one path on a blocking thread.
type ScanFn = Arc<dyn Fn(&Path) -> Outcome + Send + Sync>;

/// Whether a rescan queues the regular file at a path with this metadata:
/// the engine's `exclude_paths` and size limit, as a directory scan applies
/// them. Runs on a blocking thread.
type WalkFilter = Arc<dyn Fn(&Path, &fs::Metadata) -> bool + Send + Sync>;

/// The engine, ready to scan.
struct Ready {
    scan: ScanFn,
    filter: WalkFilter,
    /// Set when the engine is report-only: why automatic quarantine does
    /// nothing.
    report_only: Option<String>,
}

/// Whether the monitor quarantines a file with this result: only on request
/// and only when the result permits an automatic action (contract A13), so
/// a report-only engine, a Suspicious result and an incomplete scan alone
/// never act (P008-A17, A23).
fn permits_quarantine(auto_quarantine: bool, result: &ScanResult) -> bool {
    auto_quarantine && result.permits_automatic_action()
}

/// Where automatic quarantine writes: the vault and the audit log.
#[derive(Debug, Clone)]
struct Vault {
    dir: PathBuf,
    audit: PathBuf,
}

/// Quarantine the scanned file, bound to the identity the engine read
/// (contract A15), under the name, level and detection type the result is
/// acted on as, and record the attempt in the audit log as `sd daemon`
/// does (4e-F1).
fn quarantine(vault: &Vault, result: &ScanResult, max_len: u64) -> Result<QuarantineId, SdkError> {
    let fallback = result.threat_name.as_deref().unwrap_or("Unknown");
    let basis = result.action_basis();
    let name = if result.signature_source {
        basis.threat_name.unwrap_or(fallback)
    } else {
        fallback
    };
    let threat = AuditThreat::of(verdict_of(basis.level), basis.detection_type.as_ref());
    let options = AddOptions::new().expect_if(result.file_stamp).max_len(max_len);
    add_audited(&vault.dir, &vault.audit, &result.path, name, options, &threat)
}

/// Whether an engine error says the file is gone.
fn is_not_found(err: &anyhow::Error) -> bool {
    err.chain()
        .filter_map(|cause| cause.downcast_ref::<io::Error>())
        .any(|e| e.kind() == io::ErrorKind::NotFound)
}

/// Scan one path; runs on a blocking thread.
fn scan_one(engine: &ScanEngine, runtime: &tokio::runtime::Handle, path: &Path, vault: Option<&Vault>) -> Outcome {
    // `sd monitor` scans what `is_file` accepts; a link is not followed
    // here, so a watched tree never makes the monitor read outside it.
    if !fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
        return Outcome::NotAFile;
    }
    // The SDK engine has no VirusTotal client (contract A20): the future
    // does local work only and is driven to its end on this thread.
    let result = match runtime.block_on(engine.scan_file(path)) {
        Ok(result) => result,
        Err(e) if is_not_found(&e) => return Outcome::NotAFile,
        Err(e) => return Outcome::Failed(format!("{e:#}")),
    };
    if result.skipped.is_some() {
        return Outcome::Skipped;
    }
    let quarantine = if permits_quarantine(vault.is_some(), &result) {
        vault.map(|vault| quarantine(vault, &result, engine.config.max_file_size))
    } else {
        None
    };
    Outcome::Scanned {
        result: Box::new(result),
        quarantine,
    }
}

/// The engine's scanner; quarantines into `vault` when it is given.
fn engine_scanner(engine: ScanEngine, vault: Option<Vault>) -> Result<Ready, SdkError> {
    let runtime = tokio::runtime::Handle::try_current().map_err(|_| SdkError::NotSupported {
        what: "a session monitor outside a tokio runtime",
        hint: "call from within a tokio runtime".to_string(),
    })?;
    let report_only = engine.data_dir_trust().filter(|t| !t.is_trusted()).map(|t| {
        format!(
            "automatic quarantine is off: the data directory is not trusted ({}), so the engine only reports",
            t.reason()
                .map_or("unknown reason", prx_sd_core::UntrustedReason::describe)
        )
    });
    let engine = Arc::new(engine);
    let rules = Arc::clone(&engine);
    let filter: WalkFilter = Arc::new(move |path: &Path, metadata: &fs::Metadata| {
        !rules.config.is_excluded(path) && metadata.len() <= rules.config.max_file_size
    });
    let scan: ScanFn = Arc::new(move |path: &Path| scan_one(&engine, &runtime, path, vault.as_ref()));
    Ok(Ready {
        scan,
        filter,
        report_only,
    })
}

/// At most `max` admissions in any `window`.
#[derive(Debug)]
struct RateLimit {
    admitted: VecDeque<Instant>,
    max: usize,
    window: Duration,
}

impl RateLimit {
    const fn new(max: usize, window: Duration) -> Self {
        Self {
            admitted: VecDeque::new(),
            max,
            window,
        }
    }

    /// Admit one at `now` if fewer than `max` were admitted in the window
    /// that ends at `now`.
    fn try_admit(&mut self, now: Instant) -> bool {
        while self
            .admitted
            .front()
            .is_some_and(|&t| now.saturating_duration_since(t) >= self.window)
        {
            self.admitted.pop_front();
        }
        if self.admitted.len() < self.max {
            self.admitted.push_back(now);
            true
        } else {
            false
        }
    }
}

/// The last ransomware alert per process: a verdict is sent when it is the
/// first for the process, higher than the last one sent, or the same level
/// [`RANSOMWARE_REPEAT`] after it. The detector returns a verdict for every
/// event once a threshold is reached; without this, a burst of writes would
/// fill the channel with copies and hold back every other event.
#[derive(Debug, Default)]
struct AlertRepeat {
    last: HashMap<u32, (u8, Instant)>,
}

impl AlertRepeat {
    fn is_news(&mut self, pid: u32, level: u8, now: Instant) -> bool {
        let news = self
            .last
            .get(&pid)
            .is_none_or(|&(last, at)| level > last || now.saturating_duration_since(at) >= RANSOMWARE_REPEAT);
        if news {
            if self.last.len() >= MAX_ALERT_PIDS && !self.last.contains_key(&pid) {
                self.last.clear();
            }
            self.last.insert(pid, (level, now));
        }
        news
    }
}

/// What a regular file looked like when it was read: enough for a rescan to
/// tell that it has not changed since.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    len: u64,
    modified: Option<SystemTime>,
    /// Device, inode and change time, where the platform reports them.
    file: Option<FileStamp>,
}

impl Stamp {
    fn of(metadata: &fs::Metadata) -> Self {
        Self {
            len: metadata.len(),
            modified: metadata.modified().ok(),
            file: FileStamp::of(metadata),
        }
    }

    /// The stamp of `path` if it is a regular file (a link is not followed).
    fn of_file(path: &Path) -> Option<Self> {
        fs::symlink_metadata(path)
            .ok()
            .filter(fs::Metadata::is_file)
            .map(|m| Self::of(&m))
    }
}

/// The stamps of the files the monitor scanned (or the engine skipped), read
/// just before the scan, so that a rescan queues only files that changed
/// since. Bounded by [`MAX_SEEN`]: past it the record starts over, and a
/// later rescan may then queue an unchanged file again.
#[derive(Debug, Default)]
struct Seen {
    stamps: HashMap<PathBuf, Stamp>,
}

impl Seen {
    fn record(&mut self, path: &Path, stamp: Stamp) {
        if self.stamps.len() >= MAX_SEEN && !self.stamps.contains_key(path) {
            self.stamps.clear();
        }
        self.stamps.insert(path.to_path_buf(), stamp);
    }

    fn forget(&mut self, path: &Path) {
        self.stamps.remove(path);
    }

    fn unchanged(&self, path: &Path, stamp: &Stamp) -> bool {
        self.stamps.get(path) == Some(stamp)
    }
}

/// Distinct paths waiting to be scanned, oldest first.
///
/// A path a rescan found carries the stamp the rescan saw and is skipped
/// when popped if the monitor has scanned it with that stamp in the meantime
/// (its own event was queued earlier). A path a watcher event names is
/// always scanned.
#[derive(Debug, Default)]
struct Pending {
    queue: VecDeque<PathBuf>,
    queued: HashMap<PathBuf, Option<Stamp>>,
}

impl Pending {
    /// Queue `path` for a watcher event unless it is queued already; a path
    /// a rescan queued is then always scanned. A path being scanned is not
    /// queued, so a change during its scan queues it again.
    fn push(&mut self, path: PathBuf) {
        match self.queued.entry(path) {
            Entry::Occupied(mut queued) => *queued.get_mut() = None,
            Entry::Vacant(slot) => {
                self.queue.push_back(slot.key().clone());
                slot.insert(None);
            }
        }
    }

    /// Queue `path`, found by a rescan with `stamp`, unless it is queued.
    fn push_found(&mut self, path: PathBuf, stamp: Stamp) {
        if let Entry::Vacant(slot) = self.queued.entry(path) {
            self.queue.push_back(slot.key().clone());
            slot.insert(Some(stamp));
        }
    }

    /// The oldest path, with the stamp a rescan saw when a rescan alone
    /// queued it.
    fn pop(&mut self) -> Option<(PathBuf, Option<Stamp>)> {
        let path = self.queue.pop_front()?;
        let found = self.queued.remove(&path).flatten();
        Some((path, found))
    }
}

/// What a rescan may visit and find.
#[derive(Debug, Clone, Copy)]
struct RescanLimits {
    /// Directory entries visited.
    visits: usize,
    /// Files found to queue.
    found: usize,
}

const RESCAN_LIMITS: RescanLimits = RescanLimits {
    visits: RESCAN_VISITS,
    found: MAX_PENDING,
};

/// A rescan that is due: its scope and the loss notices it answers.
#[derive(Debug)]
struct RescanRequest {
    scope: Vec<PathBuf>,
    notices: u64,
}

/// What a rescan walk gave.
#[derive(Debug)]
struct Found {
    scope: Vec<PathBuf>,
    notices: u64,
    /// The files to queue, oldest change first.
    files: Vec<(PathBuf, Stamp)>,
    /// Why the walk did not cover its whole scope. Untrusted text.
    gap: Option<String>,
}

/// Ancestors before descendants, without duplicates or paths inside another.
fn normalise_scope(mut scope: Vec<PathBuf>) -> Vec<PathBuf> {
    scope.sort();
    scope.dedup();
    let mut out: Vec<PathBuf> = Vec::with_capacity(scope.len());
    for path in scope {
        if !out.iter().any(|kept| path.starts_with(kept)) {
            out.push(path);
        }
    }
    out
}

/// The paths to rescan for a loss notice that names `reported`: a reported
/// path inside a watched root as it is, the watched roots below a reported
/// ancestor (`FSEvents` may name `/` or a common parent), and every root
/// when the notice names nothing or a path the monitor cannot place.
fn rescan_scope(reported: &[PathBuf], roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut scope = Vec::new();
    for path in reported {
        if roots.iter().any(|root| path.starts_with(root)) {
            scope.push(path.clone());
            continue;
        }
        let below: Vec<PathBuf> = roots.iter().filter(|root| root.starts_with(path)).cloned().collect();
        if below.is_empty() {
            return normalise_scope(roots.to_vec());
        }
        scope.extend(below);
    }
    if scope.is_empty() {
        return normalise_scope(roots.to_vec());
    }
    normalise_scope(scope)
}

/// Whether a walk error says the entry is gone: nothing there needs a
/// verdict.
fn is_gone(err: &walkdir::Error) -> bool {
    err.io_error().is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
}

/// Walk `request`'s scope (blocking): the regular files `filter` accepts
/// whose stamp differs from the one recorded in `seen`, oldest change first.
/// Links are not followed. Stops at `limits`, which leaves a gap.
fn rescan_walk(
    request: RescanRequest,
    filter: &WalkFilter,
    seen: &parking_lot::Mutex<Seen>,
    limits: RescanLimits,
) -> Found {
    let mut files: Vec<(PathBuf, Stamp)> = Vec::new();
    let mut gap = None;
    let mut visits = 0_usize;
    'scope: for root in &request.scope {
        for entry in walkdir::WalkDir::new(root).follow_links(false) {
            visits += 1;
            if visits > limits.visits {
                gap = Some(format!("it stopped after {} entries", limits.visits));
                break 'scope;
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) if is_gone(&e) => continue,
                Err(e) => {
                    gap.get_or_insert_with(|| format!("part of it could not be read: {e}"));
                    continue;
                }
            };
            if !entry.file_type().is_file() {
                continue;
            }
            let metadata = match entry.metadata() {
                Ok(metadata) => metadata,
                Err(e) if is_gone(&e) => continue,
                Err(e) => {
                    gap.get_or_insert_with(|| format!("part of it could not be read: {e}"));
                    continue;
                }
            };
            if !filter(entry.path(), &metadata) {
                continue;
            }
            let stamp = Stamp::of(&metadata);
            if seen.lock().unchanged(entry.path(), &stamp) {
                continue;
            }
            if files.len() >= limits.found {
                gap = Some(format!("it found more than {} changed files", limits.found));
                break 'scope;
            }
            files.push((entry.into_path(), stamp));
        }
    }
    files.sort_by(|(a, a_stamp), (b, b_stamp)| a_stamp.modified.cmp(&b_stamp.modified).then_with(|| a.cmp(b)));
    Found {
        scope: request.scope,
        notices: request.notices,
        files,
        gap,
    }
}

/// The monitor's state on the job's task.
struct Monitor {
    events: mpsc::Sender<MonitorEvent>,
    summary: MonitorSummary,
    clean_rate: RateLimit,
    pending: Pending,
    /// The watched paths, as validated.
    roots: Vec<PathBuf>,
    /// Shared with the rescan walk, which reads it.
    seen: Arc<parking_lot::Mutex<Seen>>,
    /// A rescan that is due and not started yet; no raw events are taken
    /// meanwhile.
    rescan: Option<RescanRequest>,
    rescan_limits: RescanLimits,
    ransomware: RansomwareDetector,
    ransomware_repeat: AlertRepeat,
    protected: ProtectedDirsEnforcer,
    auto_quarantine: bool,
    /// The job's receiver is gone (the job was dropped).
    receiver_gone: bool,
}

impl Monitor {
    fn new(events: mpsc::Sender<MonitorEvent>, paths: &[PathBuf], auto_quarantine: bool) -> Self {
        Self {
            events,
            summary: MonitorSummary {
                paths: paths.iter().map(|p| SdkPath::from(p.as_path())).collect(),
                ..MonitorSummary::default()
            },
            clean_rate: RateLimit::new(CLEAN_EVENTS_PER_SECOND, CLEAN_EVENT_WINDOW),
            pending: Pending::default(),
            roots: paths.to_vec(),
            seen: Arc::default(),
            rescan: None,
            rescan_limits: RESCAN_LIMITS,
            ransomware: RansomwareDetector::new(RansomwareConfig::default()),
            ransomware_repeat: AlertRepeat::default(),
            protected: ProtectedDirsEnforcer::new(ProtectedDirsConfig::default()),
            auto_quarantine,
            receiver_gone: false,
        }
    }

    /// Send an event that must not be lost: waits for room in the channel.
    async fn send(&mut self, event: MonitorEvent) {
        if self.events.send(event).await.is_err() {
            self.receiver_gone = true;
        }
    }

    async fn warn(&mut self, message: String) {
        self.summary.warnings += 1;
        self.send(MonitorEvent::Warning { message }).await;
    }

    /// Offer the clean result of `path`: sent only within the rate and when
    /// the channel has room, otherwise counted. Never waits.
    fn offer_clean(&mut self, path: SdkPath, now: Instant) {
        match self.events.try_reserve() {
            Ok(permit) if self.clean_rate.try_admit(now) => {
                permit.send(MonitorEvent::FileScanned {
                    path,
                    verdict: Verdict::Clean,
                });
                self.summary.clean_reported += 1;
            }
            Ok(_) | Err(TrySendError::Full(())) => self.summary.clean_unreported += 1,
            Err(TrySendError::Closed(())) => {
                self.summary.clean_unreported += 1;
                self.receiver_gone = true;
            }
        }
    }

    async fn on_raw(&mut self, raw: Raw) {
        let event = match raw {
            Raw::Error(message) => return self.warn(format!("file watcher error: {message}")).await,
            Raw::Event(event) => event,
        };
        if event.need_rescan() {
            self.want_rescan(rescan_scope(&event.paths, &self.roots));
        }
        if !triggers_scan(event.kind) {
            return;
        }
        for fe in notify_to_file_events(&event) {
            self.observe(&fe).await;
        }
        for path in event.paths {
            self.pending.push(path);
        }
    }

    /// Make a rescan of `scope` due, merged with one already due.
    fn want_rescan(&mut self, scope: Vec<PathBuf>) {
        match &mut self.rescan {
            Some(due) => {
                due.scope.extend(scope);
                due.scope = normalise_scope(std::mem::take(&mut due.scope));
                due.notices += 1;
            }
            None => self.rescan = Some(RescanRequest { scope, notices: 1 }),
        }
    }

    /// Queue what a rescan found; count its notices as recovered, or as
    /// lost with a warning when it left a gap.
    async fn on_found(&mut self, found: Found) {
        for (path, stamp) in found.files {
            self.pending.push_found(path, stamp);
        }
        match found.gap {
            None => self.summary.rescans += found.notices,
            Some(gap) => {
                self.summary.events_lost += found.notices;
                let scope: Vec<String> = found.scope.iter().map(|p| p.to_string_lossy().into_owned()).collect();
                self.warn(format!(
                    "the file watcher lost events and the rescan of {} did not cover it ({gap}); files changed \
                     meanwhile may not have been scanned",
                    scope.join(", ")
                ))
                .await;
            }
        }
    }

    /// The next queued path to scan: a path a rescan alone queued is passed
    /// over when it was scanned with the stamp the rescan saw meanwhile.
    fn next_to_scan(&mut self) -> Option<PathBuf> {
        while let Some((path, found)) = self.pending.pop() {
            match found {
                Some(stamp) if self.seen.lock().unchanged(&path, &stamp) => {}
                _ => return Some(path),
            }
        }
        None
    }

    /// Ransomware detector and protected directories, as `sd monitor`.
    async fn observe(&mut self, fe: &FileEvent) {
        let verdict = self.ransomware.on_file_event(fe);
        if let Some(event) = self.ransomware_event(verdict, Instant::now()) {
            self.summary.ransomware_alerts += 1;
            self.send(event).await;
        }
        if let Some(pid) = fe.pid()
            && let ProtectionVerdict::Blocked {
                path,
                pid,
                process_name,
                reason,
            } = self.protected.check_access(fe.path(), pid)
        {
            self.summary.protected_dir_alerts += 1;
            self.send(MonitorEvent::ProtectedDirBlocked {
                pid,
                process: process_name,
                path: SdkPath::from(path),
                reason,
            })
            .await;
        }
    }

    fn ransomware_event(&mut self, verdict: RansomwareVerdict, now: Instant) -> Option<MonitorEvent> {
        let (pid, process, reason, score, level) = match verdict {
            RansomwareVerdict::Clean => return None,
            RansomwareVerdict::Suspicious {
                pid,
                process_name,
                reason,
                score,
            } => (pid, process_name, reason, Some(score), 1),
            RansomwareVerdict::RansomwareDetected {
                pid,
                process_name,
                reason,
            } => (pid, process_name, reason, None, 2),
        };
        if !self.ransomware_repeat.is_news(pid, level, now) {
            self.summary.ransomware_repeats += 1;
            return None;
        }
        Some(MonitorEvent::Ransomware {
            pid,
            process,
            reason,
            score,
        })
    }

    /// Count the outcome of scanning `path`, which had `stamp` just before
    /// the scan, and remember the stamp of a file the engine scanned or
    /// skipped, so that a rescan passes it over until it changes. A failed
    /// scan is not remembered: a rescan tries it again.
    async fn on_outcome(&mut self, path: &Path, stamp: Option<Stamp>, outcome: Outcome) {
        match (&outcome, stamp) {
            (Outcome::Skipped | Outcome::Scanned { .. }, Some(stamp)) => self.seen.lock().record(path, stamp),
            _ => self.seen.lock().forget(path),
        }
        match outcome {
            Outcome::NotAFile => {}
            Outcome::Skipped => self.summary.skipped += 1,
            Outcome::Failed(message) => {
                self.summary.scanned += 1;
                self.summary.errors += 1;
                tracing::debug!(path = %path.display(), error = %message, "session monitor: failed to scan file");
            }
            Outcome::Scanned { result, quarantine } => self.on_result(*result, quarantine).await,
        }
    }

    async fn on_result(&mut self, result: ScanResult, quarantine: Option<Result<QuarantineId, SdkError>>) {
        self.summary.scanned += 1;
        if !result.incomplete.is_empty() {
            self.summary.incomplete += 1;
        }
        let path = SdkPath::from(result.path.as_path());
        let level = result.threat_level;
        match level {
            ThreatLevel::Clean => {
                self.summary.clean += 1;
                self.offer_clean(path.clone(), Instant::now());
            }
            ThreatLevel::Suspicious | ThreatLevel::Malicious => {
                if level == ThreatLevel::Malicious {
                    self.summary.malicious += 1;
                } else {
                    self.summary.suspicious += 1;
                }
                self.send(MonitorEvent::FileScanned {
                    path: path.clone(),
                    verdict: verdict_of(level),
                })
                .await;
                self.send(MonitorEvent::Threat(Finding::from_result(result))).await;
            }
        }
        match quarantine {
            None => {}
            Some(Ok(id)) => {
                self.summary.quarantined += 1;
                self.send(MonitorEvent::Quarantined { path, id }).await;
            }
            Some(Err(e)) => {
                self.summary.quarantine_failed += 1;
                self.warn(format!("could not quarantine {}: {e}", path.to_string_lossy()))
                    .await;
            }
        }
    }

    /// The monitor loop: until cancelled, the receiver is gone, or the
    /// watcher stops. Fails only when the engine cannot be built.
    async fn run<F>(&mut self, raw: &mut mpsc::Receiver<Raw>, cancel: &CancelToken, engine: F) -> Result<(), SdkError>
    where
        F: Future<Output = Result<Ready, SdkError>> + Send,
    {
        tokio::pin!(engine);
        let mut scanner: Option<ScanFn> = None;
        let mut filter: Option<WalkFilter> = None;
        let mut scans: JoinSet<(PathBuf, Option<Stamp>, Outcome)> = JoinSet::new();
        // At most one walk; it answers `walking` loss notices.
        let mut walks: JoinSet<Found> = JoinSet::new();
        let mut walking = 0_u64;
        let mut stopping = false;
        loop {
            stopping |= self.receiver_gone;
            if !stopping
                && walks.is_empty()
                && let Some(filter) = &filter
                && let Some(request) = self.rescan.take()
            {
                let filter = Arc::clone(filter);
                let seen = Arc::clone(&self.seen);
                let limits = self.rescan_limits;
                walking = request.notices;
                walks.spawn_blocking(move || rescan_walk(request, &filter, &seen, limits));
            }
            if !stopping
                && scans.is_empty()
                && let Some(scan) = &scanner
                && let Some(path) = self.next_to_scan()
            {
                let scan = Arc::clone(scan);
                scans.spawn_blocking(move || {
                    let stamp = Stamp::of_file(&path);
                    let outcome = scan(&path);
                    (path, stamp, outcome)
                });
            }
            // A scan or a rescan walk in progress finishes before the stop.
            if stopping && scans.is_empty() && walks.is_empty() {
                break;
            }
            // While a rescan is due or walking, raw events wait, so the files
            // it finds are queued before changes reported after its notice.
            let intake =
                !stopping && self.pending.queue.len() < MAX_PENDING && self.rescan.is_none() && walks.is_empty();
            tokio::select! {
                biased;
                () = cancel.cancelled(), if !stopping => stopping = true,
                Some(joined) = scans.join_next(), if !scans.is_empty() => match joined {
                    Ok((path, stamp, outcome)) => self.on_outcome(&path, stamp, outcome).await,
                    Err(e) => {
                        self.summary.scanned += 1;
                        self.summary.errors += 1;
                        self.warn(format!("a scan task failed: {e}")).await;
                    }
                },
                Some(joined) = walks.join_next(), if !walks.is_empty() => match joined {
                    Ok(found) => self.on_found(found).await,
                    Err(e) => {
                        self.summary.events_lost += walking;
                        self.warn(format!(
                            "the file watcher lost events and the rescan failed ({e}); files changed meanwhile \
                             may not have been scanned"
                        ))
                        .await;
                    }
                },
                ready = &mut engine, if scanner.is_none() => {
                    let ready = ready?;
                    if self.auto_quarantine && let Some(why) = ready.report_only {
                        self.warn(why).await;
                    }
                    scanner = Some(ready.scan);
                    filter = Some(ready.filter);
                }
                next = raw.recv(), if intake => {
                    if let Some(raw) = next {
                        self.on_raw(raw).await;
                    } else {
                        self.warn("the file watcher stopped".to_string()).await;
                        stopping = true;
                    }
                }
                else => break,
            }
        }
        if let Some(due) = self.rescan.take() {
            // Stopped before the rescan could start: nothing recovered.
            self.summary.events_lost += due.notices;
            self.warn(
                "the file watcher lost events and the monitor stopped before it could rescan; files changed \
                 meanwhile may not have been scanned"
                    .to_string(),
            )
            .await;
        }
        self.summary.unscanned_at_stop = u64::try_from(self.pending.queue.len()).unwrap_or(u64::MAX);
        Ok(())
    }

    fn finish(mut self, elapsed: Duration) -> MonitorSummary {
        self.summary.elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        self.summary
    }
}

/// Check the request: at least one path, each existing; made absolute and
/// without duplicates.
fn validate(req: &mut MonitorRequest) -> Result<(), SdkError> {
    if req.paths.is_empty() {
        return Err(SdkError::invalid("paths", "no path given"));
    }
    let mut seen = HashSet::new();
    let mut paths = Vec::with_capacity(req.paths.len());
    for path in req.paths.drain(..) {
        if path.as_os_str().is_empty() {
            return Err(SdkError::invalid("paths", "empty path"));
        }
        match fs::metadata(&path) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(SdkError::invalid(
                    "paths",
                    format!("{} does not exist", path.to_string_lossy()),
                ));
            }
            Err(e) => {
                return Err(SdkError::io(
                    "failed to stat path to watch",
                    e,
                    Operation::WatchPath,
                    Some(&path),
                ));
            }
        }
        let absolute = std::path::absolute(&path)
            .map_err(|e| SdkError::io("failed to resolve path to watch", e, Operation::WatchPath, Some(&path)))?;
        if seen.insert(absolute.clone()) {
            paths.push(absolute);
        }
    }
    req.paths = paths;
    Ok(())
}

impl Sdk {
    /// Start a session monitor: watch `paths` for as long as the job lives
    /// and scan every file created or changed under them (contract 4.8).
    ///
    /// Uses the portable `notify` watcher with the caller's privileges;
    /// nothing is blocked before it runs. Validates the request and returns
    /// at once; the watcher is set up and the engine built inside the job (a
    /// path that cannot be watched makes [`Job::wait`] fail). One session
    /// monitor runs per [`Sdk`]: a second call while one runs returns
    /// [`SdkError::Busy`]. Must be called within a tokio runtime.
    ///
    /// Events other than clean `FileScanned` wait for room in the job's
    /// channel, so the caller must keep reading events, or drop the job.
    /// [`Job::cancel`] (or dropping the job) stops the watcher; a scan in
    /// progress finishes first, and the job ends with `Stopped`. The monitor
    /// keeps the engine it started with; settings saved while it runs apply
    /// to the next monitor.
    pub fn start_session_monitor(&self, mut req: MonitorRequest) -> Result<MonitorJob, SdkError> {
        validate(&mut req)?;
        let sdk = self.clone();
        self.inner.jobs.start(
            JobKind::SessionMonitor,
            move |ctx| async move {
                let started = Instant::now();
                let MonitorRequest { paths, auto_quarantine } = req;
                let watched = paths.clone();
                let WatchSetup {
                    watcher,
                    mut raw,
                    handler_gone,
                } = blocking(move || start_watcher(&watched)).await?;

                let mut monitor = Monitor::new(ctx.events, &paths, auto_quarantine);
                monitor
                    .send(MonitorEvent::Watching {
                        paths: monitor.summary.paths.clone(),
                        backend: BACKEND.to_string(),
                    })
                    .await;
                let vault = auto_quarantine.then(|| Vault {
                    dir: sdk.inner.paths.quarantine.as_path().to_path_buf(),
                    audit: sdk.inner.paths.audit.as_path().to_path_buf(),
                });
                let engine = Box::pin(async move { engine_scanner(sdk.engine().await?, vault) });
                let ran = monitor.run(&mut raw, &ctx.cancel, engine).await;

                if !stop_watcher(watcher, raw, handler_gone).await {
                    monitor
                        .warn("the file watcher did not confirm that it stopped".to_string())
                        .await;
                }
                ran?;
                Ok(monitor.finish(started.elapsed()))
            },
            MonitorEvent::Stopped,
        )
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use prx_sd_core::{DetectionType, Incomplete, RuleTier};

    use super::*;

    fn clean(path: &Path) -> Outcome {
        Outcome::Scanned {
            result: Box::new(ScanResult::clean(path, 0)),
            quarantine: None,
        }
    }

    fn malicious(path: &Path) -> Outcome {
        Outcome::Scanned {
            result: Box::new(ScanResult::detected(
                path,
                ThreatLevel::Malicious,
                DetectionType::Hash,
                "Test.Bad",
                vec![],
                0,
            )),
            quarantine: None,
        }
    }

    /// A walk filter that accepts every file.
    fn any_file() -> WalkFilter {
        Arc::new(|_: &Path, _: &fs::Metadata| true)
    }

    fn ready(scan: impl Fn(&Path) -> Outcome + Send + Sync + 'static) -> Ready {
        Ready {
            scan: Arc::new(scan),
            filter: any_file(),
            report_only: None,
        }
    }

    fn created(path: &Path) -> Raw {
        Raw::Event(
            notify::Event::new(notify::EventKind::Create(notify::event::CreateKind::File)).add_path(path.to_path_buf()),
        )
    }

    /// Run a monitor watching `/w` with a fake engine over raw events that
    /// `feed` sends, reading events until `cancel_after` says to cancel;
    /// returns the events and the summary.
    async fn run_fake<Feed, FeedFut>(
        capacity: usize,
        auto_quarantine: bool,
        engine: Ready,
        feed: Feed,
        cancel_after: impl Fn(&[MonitorEvent]) -> bool + Send,
    ) -> (Vec<MonitorEvent>, MonitorSummary)
    where
        Feed: FnOnce(mpsc::Sender<Raw>) -> FeedFut + Send,
        FeedFut: Future<Output = ()> + Send + 'static,
    {
        run_fake_on(
            Path::new("/w"),
            RESCAN_LIMITS,
            capacity,
            auto_quarantine,
            engine,
            feed,
            cancel_after,
        )
        .await
    }

    /// [`run_fake`] watching `root`, with rescans bounded by `limits`.
    async fn run_fake_on<Feed, FeedFut>(
        root: &Path,
        limits: RescanLimits,
        capacity: usize,
        auto_quarantine: bool,
        engine: Ready,
        feed: Feed,
        cancel_after: impl Fn(&[MonitorEvent]) -> bool + Send,
    ) -> (Vec<MonitorEvent>, MonitorSummary)
    where
        Feed: FnOnce(mpsc::Sender<Raw>) -> FeedFut + Send,
        FeedFut: Future<Output = ()> + Send + 'static,
    {
        let (raw_tx, mut raw_rx) = mpsc::channel(RAW_CAPACITY);
        let (tx, mut rx) = mpsc::channel(capacity);
        let cancel = CancelToken::default();
        let stop = cancel.clone();
        let root = root.to_path_buf();
        let task = tokio::spawn(async move {
            let mut monitor = Monitor::new(tx, &[root], auto_quarantine);
            monitor.rescan_limits = limits;
            monitor.run(&mut raw_rx, &stop, async { Ok(engine) }).await.unwrap();
            drop(raw_rx);
            monitor.finish(Duration::ZERO)
        });
        // The test keeps a sender: a closed raw channel means a dead watcher.
        let feeder = tokio::spawn(feed(raw_tx.clone()));
        let mut events = Vec::new();
        while let Some(ev) = tokio::time::timeout(Duration::from_secs(60), rx.recv()).await.unwrap() {
            events.push(ev);
            if cancel_after(&events) {
                cancel.cancel();
            }
        }
        feeder.await.unwrap();
        drop(raw_tx);
        let summary = tokio::time::timeout(Duration::from_secs(60), task)
            .await
            .unwrap()
            .unwrap();
        (events, summary)
    }

    #[test]
    fn rate_limit_admits_at_most_max_in_any_window() {
        let mut limit = RateLimit::new(3, Duration::from_secs(1));
        let t0 = Instant::now();
        let at = |ms: u64| t0 + Duration::from_millis(ms);
        assert!(limit.try_admit(at(0)));
        assert!(limit.try_admit(at(100)));
        assert!(limit.try_admit(at(200)));
        assert!(!limit.try_admit(at(300)));
        assert!(!limit.try_admit(at(999)));
        // The first admission leaves the window at 1000 ms.
        assert!(limit.try_admit(at(1000)));
        assert!(!limit.try_admit(at(1050)));
        assert!(limit.try_admit(at(1100)));
        assert!(limit.try_admit(at(1200)));
        assert!(!limit.try_admit(at(1999)));
        // Sliding: never more than 3 in [t, t + 1 s).
        let mut admitted = Vec::new();
        let mut limit = RateLimit::new(3, Duration::from_secs(1));
        for ms in (0..5000).step_by(7) {
            if limit.try_admit(at(ms)) {
                admitted.push(ms);
            }
        }
        for (first, fourth) in admitted.iter().zip(admitted.iter().skip(3)) {
            assert!(fourth - first >= 1000, "{first} and {fourth}");
        }
    }

    #[test]
    fn ransomware_alerts_repeat_only_on_a_rise_or_after_the_window() {
        let mut repeat = AlertRepeat::default();
        let t0 = Instant::now();
        assert!(repeat.is_news(7, 1, t0));
        assert!(!repeat.is_news(7, 1, t0 + Duration::from_secs(1)));
        assert!(repeat.is_news(8, 1, t0), "another process");
        assert!(repeat.is_news(7, 2, t0 + Duration::from_secs(2)), "a rise");
        assert!(!repeat.is_news(7, 1, t0 + Duration::from_secs(3)), "a fall is no news");
        assert!(repeat.is_news(7, 2, t0 + Duration::from_secs(12)), "after the window");
    }

    #[test]
    fn pending_keeps_paths_distinct_and_in_order() {
        let mut pending = Pending::default();
        for p in ["/a", "/b", "/a", "/c", "/b"] {
            pending.push(PathBuf::from(p));
        }
        assert_eq!(pending.queue.len(), 3);
        assert_eq!(pending.pop(), Some((PathBuf::from("/a"), None)));
        // Popped (being scanned): a new change queues it again.
        pending.push(PathBuf::from("/a"));
        assert_eq!(pending.pop(), Some((PathBuf::from("/b"), None)));
        assert_eq!(pending.pop(), Some((PathBuf::from("/c"), None)));
        assert_eq!(pending.pop(), Some((PathBuf::from("/a"), None)));
        assert_eq!(pending.pop(), None);
    }

    /// A rescan queues a path with the stamp it saw, behind what is queued
    /// and without moving a queued path; a watcher event for a path a rescan
    /// queued makes it unconditional, in place.
    #[test]
    fn pending_keeps_rescan_stamps_until_an_event_names_the_path() {
        let stamp = Stamp {
            len: 1,
            modified: None,
            file: None,
        };
        let mut pending = Pending::default();
        pending.push(PathBuf::from("/a"));
        pending.push_found(PathBuf::from("/a"), stamp);
        pending.push_found(PathBuf::from("/b"), stamp);
        pending.push_found(PathBuf::from("/c"), stamp);
        pending.push(PathBuf::from("/c"));
        assert_eq!(pending.queue.len(), 3);
        assert_eq!(pending.pop(), Some((PathBuf::from("/a"), None)));
        assert_eq!(pending.pop(), Some((PathBuf::from("/b"), Some(stamp))));
        assert_eq!(pending.pop(), Some((PathBuf::from("/c"), None)));
        assert_eq!(pending.pop(), None);
    }

    #[test]
    fn rescan_scope_places_the_reported_path() {
        let roots = [PathBuf::from("/w/a"), PathBuf::from("/w/b"), PathBuf::from("/x")];
        let paths = |ps: &[&str]| ps.iter().map(PathBuf::from).collect::<Vec<_>>();
        // Nothing reported (inotify overflow): every root.
        assert_eq!(rescan_scope(&[], &roots), paths(&["/w/a", "/w/b", "/x"]));
        // Inside a root: that directory only.
        assert_eq!(rescan_scope(&paths(&["/w/a/sub"]), &roots), paths(&["/w/a/sub"]));
        // An ancestor of roots (FSEvents may name `/`): the roots below it.
        assert_eq!(rescan_scope(&paths(&["/w"]), &roots), paths(&["/w/a", "/w/b"]));
        assert_eq!(rescan_scope(&paths(&["/"]), &roots), paths(&["/w/a", "/w/b", "/x"]));
        // A path the monitor cannot place: every root.
        assert_eq!(
            rescan_scope(&paths(&["/elsewhere"]), &roots),
            paths(&["/w/a", "/w/b", "/x"])
        );
        // Nested and repeated paths are walked once.
        assert_eq!(
            rescan_scope(&paths(&["/w/a/sub/deeper", "/w/a/sub", "/w/a/sub"]), &roots),
            paths(&["/w/a/sub"])
        );
    }

    /// A temporary watched directory (canonical) with files written in the
    /// order given, each one second older than the next.
    fn tree(names: &[&str]) -> (tempfile::TempDir, PathBuf, Vec<PathBuf>) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let base = SystemTime::now() - Duration::from_secs(3600);
        let mut files = Vec::new();
        for (i, name) in names.iter().enumerate() {
            let path = root.join(name);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&path, name.as_bytes()).unwrap();
            let at = base + Duration::from_secs(u64::try_from(i).unwrap());
            fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(at)
                .unwrap();
            files.push(path);
        }
        (tmp, root, files)
    }

    fn whole(root: &Path) -> RescanRequest {
        RescanRequest {
            scope: vec![root.to_path_buf()],
            notices: 1,
        }
    }

    fn found_paths(found: &Found) -> Vec<PathBuf> {
        found.files.iter().map(|(p, _)| p.clone()).collect()
    }

    /// The walk finds regular files the filter accepts whose stamp differs
    /// from the recorded one, oldest change first, and sees a rewrite.
    #[test]
    fn rescan_walk_finds_changed_files_oldest_first_within_the_filter() {
        // Written in this order: `sub/c` is the oldest change.
        let (_tmp, root, files) = tree(&["sub/c", "z-a", "b", "excluded.skip"]);
        let (c, a, b) = (files.first().unwrap(), files.get(1).unwrap(), files.get(2).unwrap());
        let filter: WalkFilter = Arc::new(|path: &Path, _: &fs::Metadata| !path.to_string_lossy().ends_with(".skip"));
        let seen = parking_lot::Mutex::new(Seen::default());
        seen.lock().record(b, Stamp::of_file(b).unwrap());
        let found = rescan_walk(whole(&root), &filter, &seen, RESCAN_LIMITS);
        assert_eq!(found.gap, None);
        assert_eq!(found_paths(&found), vec![c.clone(), a.clone()]);

        // A rewrite of `b` changes its stamp: found again, as the newest.
        fs::write(b, b"rewritten, longer").unwrap();
        let found = rescan_walk(whole(&root), &filter, &seen, RESCAN_LIMITS);
        assert_eq!(found_paths(&found), vec![c.clone(), a.clone(), b.clone()]);

        // A scope that is gone has nothing to recover and leaves no gap.
        let gone = rescan_walk(whole(&root.join("gone")), &filter, &seen, RESCAN_LIMITS);
        assert_eq!((gone.files.len(), gone.gap), (0, None));
    }

    /// A link in the tree is not followed, to a file or to a directory.
    #[cfg(unix)]
    #[test]
    fn rescan_walk_does_not_follow_links() {
        let (_tmp, root, files) = tree(&["inside"]);
        let (_out_tmp, outside, _) = tree(&["secret"]);
        std::os::unix::fs::symlink(outside.join("secret"), root.join("file-link")).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("dir-link")).unwrap();
        let seen = parking_lot::Mutex::new(Seen::default());
        let found = rescan_walk(whole(&root), &any_file(), &seen, RESCAN_LIMITS);
        assert_eq!(found_paths(&found), files);
    }

    #[test]
    fn rescan_walk_leaves_a_gap_at_its_limits() {
        let (_tmp, root, _) = tree(&["a", "b", "c"]);
        let seen = parking_lot::Mutex::new(Seen::default());
        let found = rescan_walk(whole(&root), &any_file(), &seen, RescanLimits { visits: 100, found: 2 });
        assert_eq!(found.files.len(), 2);
        assert!(
            found.gap.as_deref().is_some_and(|g| g.contains("more than 2")),
            "{found:?}"
        );
        // The directory itself is the first entry visited.
        let found = rescan_walk(whole(&root), &any_file(), &seen, RescanLimits { visits: 2, found: 100 });
        assert_eq!(found.files.len(), 1);
        assert!(found.gap.as_deref().is_some_and(|g| g.contains("after 2")), "{found:?}");
    }

    #[test]
    fn seen_starts_over_past_its_bound() {
        let stamp = Stamp {
            len: 1,
            modified: None,
            file: None,
        };
        let mut seen = Seen::default();
        for i in 0..MAX_SEEN {
            seen.record(Path::new(&format!("/w/{i}")), stamp);
        }
        assert!(seen.unchanged(Path::new("/w/0"), &stamp));
        seen.record(Path::new("/w/0"), stamp);
        assert_eq!(seen.stamps.len(), MAX_SEEN, "an update does not start over");
        seen.record(Path::new("/w/new"), stamp);
        assert_eq!(seen.stamps.len(), 1);
        assert!(!seen.unchanged(Path::new("/w/0"), &stamp));
        let changed = Stamp { len: 2, ..stamp };
        assert!(!seen.unchanged(Path::new("/w/new"), &changed));
    }

    #[test]
    fn notify_events_convert_like_sd_monitor() {
        let rename = notify::Event::new(notify::EventKind::Modify(notify::event::ModifyKind::Name(
            notify::event::RenameMode::Both,
        )))
        .add_path(PathBuf::from("/w/a"))
        .add_path(PathBuf::from("/w/a.locked"));
        let converted = notify_to_file_events(&rename);
        assert_eq!(converted.len(), 1);
        assert!(
            matches!(converted.first(), Some(FileEvent::Rename { from, to, pid: 0 })
                if from == Path::new("/w/a") && to == Path::new("/w/a.locked")),
            "{converted:?}"
        );
        let close = notify::Event::new(notify::EventKind::Access(notify::event::AccessKind::Close(
            notify::event::AccessMode::Write,
        )))
        .add_path(PathBuf::from("/w/b"));
        assert!(triggers_scan(close.kind));
        let converted = notify_to_file_events(&close);
        assert_eq!(converted.len(), 1);
        assert!(
            matches!(converted.first(), Some(FileEvent::CloseWrite { path, pid: 0, .. }) if path == Path::new("/w/b")),
            "{converted:?}"
        );
        let open = notify::Event::new(notify::EventKind::Access(notify::event::AccessKind::Open(
            notify::event::AccessMode::Read,
        )));
        assert!(!triggers_scan(open.kind));
        let remove = notify::EventKind::Remove(notify::event::RemoveKind::File);
        assert!(!triggers_scan(remove));
    }

    #[test]
    fn quarantine_only_when_requested_and_the_result_permits_an_action() {
        let bad = ScanResult::detected("/w/x", ThreatLevel::Malicious, DetectionType::Hash, "Bad", vec![], 0);
        assert!(permits_quarantine(true, &bad));
        assert!(!permits_quarantine(false, &bad));

        let suspicious = ScanResult::detected(
            "/w/x",
            ThreatLevel::Suspicious,
            DetectionType::Heuristic,
            "S",
            vec![],
            0,
        );
        assert!(!permits_quarantine(true, &suspicious));

        // An incomplete scan alone never acts (P008-A17).
        let mut incomplete = ScanResult::clean("/w/x", 0);
        incomplete.mark_incomplete(vec![Incomplete::YaraTimeLimit {
            tier: RuleTier::Disk,
            limit_ms: 2000,
        }]);
        assert_eq!(incomplete.threat_level, ThreatLevel::Suspicious);
        assert!(!permits_quarantine(true, &incomplete));

        // A report-only engine never acts (A23).
        let mut report_only = bad;
        report_only.report_only = true;
        assert!(!permits_quarantine(true, &report_only));
    }

    /// Threats are never dropped while clean `FileScanned` events are
    /// throttled, and the summary's counts match the events.
    #[tokio::test]
    async fn threats_are_never_dropped_while_clean_events_are_throttled() {
        const FILES: usize = 600;
        let engine = ready(|path: &Path| {
            if path.to_string_lossy().ends_with("/bad") {
                malicious(path)
            } else {
                clean(path)
            }
        });
        let (events, summary) = run_fake(
            crate::job::EVENT_CAPACITY,
            false,
            engine,
            |raw| async move {
                for i in 0..FILES {
                    // The last file is bad, so its threat comes after every
                    // other file was scanned.
                    let name = if i % 100 == 99 {
                        format!("/w/{i}/bad")
                    } else {
                        format!("/w/{i}")
                    };
                    raw.send(created(Path::new(&name))).await.unwrap();
                }
            },
            |events| events.iter().filter(|e| matches!(e, MonitorEvent::Threat(_))).count() == FILES / 100,
        )
        .await;
        let threats = events.iter().filter(|e| matches!(e, MonitorEvent::Threat(_))).count();
        let clean_events = events
            .iter()
            .filter(|e| {
                matches!(
                    e,
                    MonitorEvent::FileScanned {
                        verdict: Verdict::Clean,
                        ..
                    }
                )
            })
            .count();
        assert_eq!(threats, FILES / 100);
        assert_eq!(summary.malicious, u64::try_from(FILES / 100).unwrap());
        assert_eq!(summary.clean_reported, u64::try_from(clean_events).unwrap());
        assert_eq!(summary.clean, summary.clean_reported + summary.clean_unreported);
        assert_eq!(
            summary.scanned,
            summary.clean + summary.suspicious + summary.malicious + summary.errors
        );
        // Every path was queued before the last threat, so all were scanned.
        assert_eq!(summary.scanned, u64::try_from(FILES).unwrap());
        assert!(summary.clean_unreported > 0, "nothing throttled: {summary:?}");
    }

    /// A consumer that does not read holds the monitor back: it takes no
    /// more raw events while a threat waits, and every threat arrives once
    /// the consumer reads.
    #[tokio::test]
    async fn back_pressure_holds_intake_while_a_threat_waits() {
        const FILES: usize = RAW_CAPACITY * 2;
        let scanned = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&scanned);
        let engine = ready(move |path: &Path| {
            counter.fetch_add(1, Ordering::SeqCst);
            malicious(path)
        });
        let (raw_tx, mut raw_rx) = mpsc::channel(RAW_CAPACITY);
        let (tx, mut rx) = mpsc::channel(2);
        let cancel = CancelToken::default();
        let stop = cancel.clone();
        let task = tokio::spawn(async move {
            let mut monitor = Monitor::new(tx, &[PathBuf::from("/w")], false);
            monitor.run(&mut raw_rx, &stop, async { Ok(engine) }).await.unwrap();
            monitor.finish(Duration::ZERO)
        });
        for i in 0..RAW_CAPACITY {
            raw_tx.send(created(Path::new(&format!("/w/{i}")))).await.unwrap();
        }
        // Nobody reads: the monitor stalls on the first threat it sends.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            scanned.load(Ordering::SeqCst) <= 3,
            "scans went on: {}",
            scanned.load(Ordering::SeqCst)
        );
        // Fill the raw channel behind it: intake stopped, so it fills up.
        let mut queued = 0;
        while raw_tx.try_send(created(Path::new(&format!("/w/x{queued}")))).is_ok() {
            queued += 1;
            assert!(queued <= FILES, "the monitor kept taking raw events");
        }
        // Now read everything: every file's threat arrives.
        let expected = RAW_CAPACITY + queued;
        let mut threats = 0;
        while threats < expected {
            match tokio::time::timeout(Duration::from_secs(60), rx.recv()).await.unwrap() {
                Some(MonitorEvent::Threat(_)) => threats += 1,
                Some(_) => {}
                None => break,
            }
        }
        assert_eq!(threats, expected);
        cancel.cancel();
        while rx.recv().await.is_some() {}
        let summary = task.await.unwrap();
        assert_eq!(summary.malicious, u64::try_from(expected).unwrap());
        assert_eq!(summary.scanned, summary.malicious);
    }

    /// Cancelling during a scan lets that scan finish and report its threat;
    /// queued paths are counted, not scanned.
    #[tokio::test]
    async fn cancel_waits_for_the_scan_in_progress_and_reports_its_threat() {
        let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = parking_lot::Mutex::new(release_rx);
        let started_tx = parking_lot::Mutex::new(started_tx);
        let engine = ready(move |path: &Path| {
            started_tx.lock().send(()).ok();
            release_rx.lock().recv().ok();
            malicious(path)
        });
        let (raw_tx, mut raw_rx) = mpsc::channel(RAW_CAPACITY);
        let (tx, mut rx) = mpsc::channel(crate::job::EVENT_CAPACITY);
        let cancel = CancelToken::default();
        let stop = cancel.clone();
        let task = tokio::spawn(async move {
            let mut monitor = Monitor::new(tx, &[PathBuf::from("/w")], false);
            monitor.run(&mut raw_rx, &stop, async { Ok(engine) }).await.unwrap();
            monitor.finish(Duration::ZERO)
        });
        for name in ["/w/a", "/w/b", "/w/c"] {
            raw_tx.send(created(Path::new(name))).await.unwrap();
        }
        tokio::task::spawn_blocking(move || started_rx.recv_timeout(Duration::from_secs(30)))
            .await
            .unwrap()
            .unwrap();
        // Give the monitor time to queue the other two, then cancel.
        tokio::time::sleep(Duration::from_millis(200)).await;
        cancel.cancel();
        tokio::time::sleep(Duration::from_millis(100)).await;
        release_tx.send(()).unwrap();
        let mut threats = Vec::new();
        while let Some(ev) = tokio::time::timeout(Duration::from_secs(30), rx.recv()).await.unwrap() {
            if let MonitorEvent::Threat(f) = ev {
                threats.push(f.path.as_path().to_path_buf());
            }
        }
        assert_eq!(threats, vec![PathBuf::from("/w/a")]);
        let summary = task.await.unwrap();
        assert_eq!(summary.malicious, 1);
        assert_eq!(summary.unscanned_at_stop, 2);
    }

    #[tokio::test]
    async fn auto_quarantine_on_a_report_only_engine_says_why() {
        let engine = Ready {
            scan: Arc::new(clean),
            filter: any_file(),
            report_only: Some("automatic quarantine is off: test".to_string()),
        };
        let (events, summary) = run_fake(
            16,
            true,
            engine,
            |_raw| async {},
            |events| events.iter().any(|e| matches!(e, MonitorEvent::Warning { .. })),
        )
        .await;
        assert_eq!(
            events,
            vec![MonitorEvent::Warning {
                message: "automatic quarantine is off: test".to_string()
            }]
        );
        assert_eq!(summary.warnings, 1);

        // Without auto-quarantine there is nothing to say.
        let engine = Ready {
            scan: Arc::new(clean),
            filter: any_file(),
            report_only: Some("automatic quarantine is off: test".to_string()),
        };
        let (events, _) = run_fake(
            16,
            false,
            engine,
            |raw| async move {
                raw.send(created(Path::new("/w/a"))).await.unwrap();
            },
            |events| !events.is_empty(),
        )
        .await;
        assert!(
            events.iter().all(|e| !matches!(e, MonitorEvent::Warning { .. })),
            "{events:?}"
        );
    }

    fn lost(paths: &[&Path]) -> Raw {
        let mut event = notify::Event::new(notify::EventKind::Other).set_flag(notify::event::Flag::Rescan);
        for path in paths {
            event = event.add_path(path.to_path_buf());
        }
        Raw::Event(event)
    }

    /// A fake clean engine that records every path it scans.
    fn recording() -> (Ready, Arc<parking_lot::Mutex<Vec<PathBuf>>>) {
        let scanned = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let log = Arc::clone(&scanned);
        let engine = ready(move |path: &Path| {
            log.lock().push(path.to_path_buf());
            clean(path)
        });
        (engine, scanned)
    }

    fn clean_scans(events: &[MonitorEvent]) -> usize {
        events
            .iter()
            .filter(|e| {
                matches!(
                    e,
                    MonitorEvent::FileScanned {
                        verdict: Verdict::Clean,
                        ..
                    }
                )
            })
            .count()
    }

    /// Lost watcher events are recovered: the rescan queues every file the
    /// watcher missed, passes over a file already scanned and unchanged, and
    /// the notice counts as a rescan, with no warning.
    #[tokio::test]
    async fn lost_watcher_events_are_recovered_by_a_rescan() {
        let (_tmp, root, files) = tree(&["a", "b", "c"]);
        let a = files.first().unwrap();
        let (engine, scanned) = recording();
        let seen_a = a.clone();
        let (events, summary) = run_fake_on(
            &root,
            RESCAN_LIMITS,
            16,
            false,
            engine,
            |raw| async move {
                // `a` is seen; the events of `b` and `c` were lost.
                raw.send(created(&seen_a)).await.unwrap();
                raw.send(lost(&[])).await.unwrap();
            },
            |events| clean_scans(events) == 3,
        )
        .await;
        assert_eq!(*scanned.lock(), files, "each file scanned once, oldest first");
        assert!(
            events.iter().all(|e| !matches!(e, MonitorEvent::Warning { .. })),
            "{events:?}"
        );
        assert_eq!(summary.rescans, 1, "{summary:?}");
        assert_eq!(summary.events_lost, 0, "{summary:?}");
        assert_eq!(summary.warnings, 0, "{summary:?}");
        assert_eq!(summary.scanned, 3, "{summary:?}");
        assert_eq!(summary.unscanned_at_stop, 0, "{summary:?}");
    }

    /// A loss whose rescan cannot cover its scope is a warning and counted
    /// in `events_lost`; the files the rescan did find are still scanned.
    #[tokio::test]
    async fn lost_events_a_rescan_cannot_cover_are_a_warning_and_counted() {
        let (_tmp, root, files) = tree(&["a", "b", "c"]);
        let (engine, scanned) = recording();
        let reported = root.clone();
        let (events, summary) = run_fake_on(
            &root,
            RescanLimits { visits: 100, found: 1 },
            16,
            false,
            engine,
            |raw| async move {
                raw.send(lost(&[&reported])).await.unwrap();
            },
            |events| clean_scans(events) == 1,
        )
        .await;
        assert!(
            matches!(events.first(), Some(MonitorEvent::Warning { message }) if message.contains("lost events")),
            "{events:?}"
        );
        assert_eq!(summary.events_lost, 1, "{summary:?}");
        assert_eq!(summary.rescans, 0, "{summary:?}");
        assert_eq!(summary.warnings, 1, "{summary:?}");
        assert_eq!(scanned.lock().len(), 1);
        assert!(scanned.lock().first().is_some_and(|p| files.contains(p)));
    }

    /// A loss reported before the engine is ready is rescanned once it is,
    /// and the files the rescan finds are scanned before a change the
    /// watcher reported after the notice.
    #[tokio::test]
    async fn a_rescan_waits_for_the_engine_and_its_files_come_before_later_events() {
        let (_tmp, root, files) = tree(&["a", "b"]);
        let later = root.join("later");
        let (engine, scanned) = recording();
        let (engine_tx, engine_rx) = oneshot::channel::<Ready>();
        let (raw_tx, mut raw_rx) = mpsc::channel(RAW_CAPACITY);
        let (tx, mut rx) = mpsc::channel(16);
        let cancel = CancelToken::default();
        let stop = cancel.clone();
        let watched = root.clone();
        let task = tokio::spawn(async move {
            let mut monitor = Monitor::new(tx, &[watched], false);
            let engine = async move { engine_rx.await.map_err(|_| SdkError::invalid("engine", "gone")) };
            monitor.run(&mut raw_rx, &stop, engine).await.unwrap();
            monitor.finish(Duration::ZERO)
        });
        raw_tx.send(lost(&[])).await.unwrap();
        raw_tx.send(created(&later)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        // Intake waits for the rescan: the second raw event is still queued.
        assert_eq!(raw_tx.capacity(), RAW_CAPACITY - 1);
        assert!(engine_tx.send(engine).is_ok(), "the monitor dropped the engine future");
        let mut events = Vec::new();
        while clean_scans(&events) < 3 {
            events.push(
                tokio::time::timeout(Duration::from_secs(30), rx.recv())
                    .await
                    .unwrap()
                    .unwrap(),
            );
        }
        cancel.cancel();
        while rx.recv().await.is_some() {}
        let summary = task.await.unwrap();
        let mut expected = files;
        expected.push(later);
        assert_eq!(*scanned.lock(), expected);
        assert_eq!(summary.rescans, 1, "{summary:?}");
        assert_eq!(summary.events_lost, 0, "{summary:?}");
    }

    /// A loss whose rescan never started because the monitor stopped first
    /// (the engine was never ready) is a warning and counted as lost.
    #[tokio::test]
    async fn a_loss_the_monitor_stops_before_rescanning_is_counted_as_lost() {
        let (raw_tx, mut raw_rx) = mpsc::channel(RAW_CAPACITY);
        let (tx, mut rx) = mpsc::channel(16);
        let cancel = CancelToken::default();
        let stop = cancel.clone();
        let task = tokio::spawn(async move {
            let mut monitor = Monitor::new(tx, &[PathBuf::from("/w")], false);
            let engine = std::future::pending::<Result<Ready, SdkError>>();
            monitor.run(&mut raw_rx, &stop, engine).await.unwrap();
            monitor.finish(Duration::ZERO)
        });
        raw_tx.send(lost(&[])).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        cancel.cancel();
        let mut events = Vec::new();
        while let Some(ev) = tokio::time::timeout(Duration::from_secs(30), rx.recv()).await.unwrap() {
            events.push(ev);
        }
        let summary = task.await.unwrap();
        assert!(
            matches!(events.as_slice(), [MonitorEvent::Warning { .. }]),
            "{events:?}"
        );
        assert_eq!(summary.events_lost, 1, "{summary:?}");
        assert_eq!(summary.rescans, 0, "{summary:?}");
    }

    /// A real watcher stops: its handler is gone after `stop_watcher`, also
    /// when its thread was waiting on a full raw channel.
    #[tokio::test]
    async fn watcher_handler_is_gone_after_stop_even_when_blocked() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().canonicalize().unwrap();
        let watch = blocking({
            let dir = dir.clone();
            move || start_watcher(&[dir])
        })
        .await
        .unwrap();
        // Nobody reads the raw channel: more events than it holds leave the
        // watcher's thread waiting in `blocking_send`.
        let writer = dir.clone();
        tokio::task::spawn_blocking(move || {
            for i in 0..(RAW_CAPACITY * 2) {
                std::fs::write(writer.join(format!("f{i}")), b"x").unwrap();
            }
        })
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
        let stopped = tokio::time::timeout(
            Duration::from_secs(30),
            stop_watcher(watch.watcher, watch.raw, watch.handler_gone),
        )
        .await
        .unwrap();
        assert!(stopped, "the watcher's event handler is still alive");
    }

    #[test]
    fn request_and_events_serialise() {
        let req: MonitorRequest = serde_json::from_str(r#"{"paths": ["/w"]}"#).unwrap();
        assert_eq!(req.paths, vec![PathBuf::from("/w")]);
        assert!(!req.auto_quarantine);
        let ev = MonitorEvent::FileScanned {
            path: SdkPath::from(PathBuf::from("/w/a")),
            verdict: Verdict::Clean,
        };
        let json = serde_json::to_value(&ev).unwrap();
        assert_eq!(json.get("type"), Some(&serde_json::json!("file_scanned")));
        assert_eq!(json.get("verdict"), Some(&serde_json::json!("clean")));
        assert_eq!(serde_json::from_value::<MonitorEvent>(json).unwrap(), ev);
        let stopped = MonitorEvent::Stopped(MonitorSummary {
            scanned: 3,
            ..MonitorSummary::default()
        });
        let json = serde_json::to_value(&stopped).unwrap();
        assert_eq!(json.get("type"), Some(&serde_json::json!("stopped")));
        assert_eq!(serde_json::from_value::<MonitorEvent>(json).unwrap(), stopped);
    }

    #[tokio::test]
    async fn invalid_requests_are_refused_synchronously() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().canonicalize().unwrap().join("data");
        std::fs::create_dir(&data_dir).unwrap();
        let sdk = Sdk::open(crate::SdkOptions::new(data_dir)).unwrap();
        assert!(matches!(
            sdk.start_session_monitor(MonitorRequest::default()),
            Err(SdkError::InvalidInput { field: "paths", .. })
        ));
        let missing = MonitorRequest {
            paths: vec![tmp.path().join("nope")],
            ..MonitorRequest::default()
        };
        assert!(matches!(
            sdk.start_session_monitor(missing),
            Err(SdkError::InvalidInput { field: "paths", .. })
        ));
        assert!(!sdk.inner.jobs.is_running(JobKind::SessionMonitor));

        let mut dup = MonitorRequest {
            paths: vec![tmp.path().to_path_buf(), tmp.path().to_path_buf()],
            ..MonitorRequest::default()
        };
        validate(&mut dup).unwrap();
        assert_eq!(dup.paths.len(), 1);
    }
}
