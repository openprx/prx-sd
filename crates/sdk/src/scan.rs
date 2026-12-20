//! Scanning: the cached engine, [`Sdk::warm_up`] and [`Sdk::start_scan`].
//!
//! A scan job walks its targets with `ScanEngine::scan_directory_with` on a
//! blocking thread. The engine's rayon threads hand every result to a sink
//! that sends `Finding`, `Clean` and `FileError` events with `blocking_send`:
//! when the consumer falls behind, the bounded channel fills and the rayon
//! threads wait, so nothing that must be delivered is dropped. Those threads
//! are never tokio worker threads, so the runtime keeps running and the
//! consumer can drain. Dropping the job closes the channel, which turns a
//! waiting send into an error at once, so a scan never outlives its job
//! blocked on a full channel. Progress is not sent per file: the sink only
//! updates atomic counters, and a timer task sends `Progress` when something
//! changed, with at least 100 ms between two sends.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use prx_sd_core::{
    DetectionType, FileStamp, HashDbState, ScanEngine, ScanResult, ScannedFile, SkipReason, ThreatLevel, WalkPlan,
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::Sdk;
use crate::error::{Operation, SdkError};
use crate::job::{CancelToken, Job, JobKind};
use crate::path::SdkPath;
use crate::settings::{load_scan_config, validate_excludes};
use crate::status::Verdict;

/// Minimum interval between two `Progress` events.
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);

/// What to scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanRequest {
    /// Files or directories, scanned in order.
    #[serde(with = "sdk_paths")]
    pub targets: Vec<PathBuf>,
    /// Descend into subdirectories (default `true`).
    pub recursive: bool,
    /// Exclusion patterns added to the settings' `exclude_paths` for this
    /// job; same matching rules (substring, or `*`/`?` glob).
    pub extra_excludes: Vec<String>,
    /// Stream a `Clean` event per clean file (default `false`: clean files
    /// are only counted).
    pub report_clean: bool,
}

impl Default for ScanRequest {
    fn default() -> Self {
        Self {
            targets: Vec::new(),
            recursive: true,
            extra_excludes: Vec::new(),
            report_clean: false,
        }
    }
}

/// A running scan.
pub type ScanJob = Job<ScanEvent, ScanSummary>;

/// Event of a scan job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum ScanEvent {
    /// A target was walked; `files` will be scanned. Sent once per target,
    /// before its files.
    Planned { target: SdkPath, files: u64 },
    /// Counters so far, at most one per 100 ms and only when they changed.
    /// `Finished` carries the final counts. `planned` is the sum over the
    /// targets walked so far.
    Progress {
        scanned: u64,
        planned: u64,
        bytes: u64,
        threats: u64,
        errors: u64,
        current: Option<SdkPath>,
    },
    /// A suspicious or malicious file. Never dropped.
    Finding(Finding),
    /// A clean file; only with [`ScanRequest::report_clean`].
    Clean { path: SdkPath },
    /// A file that could not be scanned. Never dropped.
    ///
    /// Untrusted text: sanitise before display.
    FileError { path: SdkPath, message: String },
    /// A directory or entry that could not be traversed during the walk. Never
    /// dropped.
    ///
    /// Untrusted text: sanitise before display.
    WalkError { path: Option<SdkPath>, message: String },
    /// The final event; the same value [`Job::wait`] returns.
    Finished(ScanSummary),
}

/// Coverage classification of a scan job over its requested scope.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ScanCoverage {
    /// Every file in the requested scope was scanned completely.
    Complete,
    /// At least one file error, walk error, incomplete analysis, or size-limit
    /// skip prevented full coverage.
    Partial,
    /// The job stopped early due to cancellation.
    Cancelled,
    /// Coverage could not be determined (for example from a legacy summary).
    #[default]
    Unknown,
}

/// How a file was detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DetectionKind {
    /// Known-bad hash (SHA-256 or MD5).
    Hash,
    /// YARA rule.
    YaraRule,
    /// Heuristic score over the threshold.
    Heuristic,
    /// Behavioural analysis.
    Behavioral,
    /// A WASM plugin engine (P010 E1).
    Plugin,
    /// A machine-learning engine (P010 E1).
    Ml,
    /// A reputation source (P010 E1).
    Reputation,
    /// The scan did not cover everything: an engine or the object hit a
    /// limit (P010 E1).
    Limit,
}

impl From<&DetectionType> for DetectionKind {
    fn from(d: &DetectionType) -> Self {
        match d {
            DetectionType::Hash => Self::Hash,
            DetectionType::YaraRule => Self::YaraRule,
            DetectionType::Heuristic => Self::Heuristic,
            DetectionType::Behavioral => Self::Behavioral,
            DetectionType::Plugin => Self::Plugin,
            DetectionType::Ml => Self::Ml,
            DetectionType::Reputation => Self::Reputation,
            DetectionType::Limit => Self::Limit,
        }
    }
}

/// The identity of the file the engine read for a [`Finding`].
///
/// Device,
/// inode, size and change time of the scanned descriptor, taken before and
/// after the read (contract A15).
///
/// Opaque: front ends pass it back unchanged ([`Sdk::quarantine_finding`])
/// and never display or edit it. A stale or forged token can only make that
/// call refuse; it never makes it act on anything other than the regular
/// file at the walked name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FileToken {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
}

impl From<FileStamp> for FileToken {
    fn from(s: FileStamp) -> Self {
        Self {
            dev: s.dev,
            ino: s.ino,
            size: s.size,
            ctime_sec: s.ctime_sec,
            ctime_nsec: s.ctime_nsec,
        }
    }
}

impl From<FileToken> for FileStamp {
    fn from(t: FileToken) -> Self {
        Self {
            dev: t.dev,
            ino: t.ino,
            size: t.size,
            ctime_sec: t.ctime_sec,
            ctime_nsec: t.ctime_nsec,
        }
    }
}

/// A suspicious or malicious file.
///
/// Untrusted text: sanitise before display (path, threat name, details).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Finding {
    pub path: SdkPath,
    pub verdict: Verdict,
    pub detection: Option<DetectionKind>,
    pub threat_name: Option<String>,
    pub details: Vec<String>,
    pub scan_time_ms: u64,
    /// The identity of the scanned file; `None` on Windows, for in-memory
    /// scans and archive members, and when the file changed while it was
    /// read (contract A15).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_token: Option<FileToken>,
}

/// Result of a scan job.
///
/// `scanned` counts every file the job finished, so it equals
/// `clean + suspicious + malicious + errors`. `bytes` is the size of the
/// files that were read. Skipped files are not part of `scanned`; they are
/// counted by reason (contract P008-A15, A23): product data under a default
/// exclusion, files matching `exclude_paths`, files over `max_file_size`.
/// `incomplete` counts the scanned files whose scan did not cover
/// everything: a time limit, the size limit, or an engine that failed
/// (contract P008-A17, A23; P010 E1); each of them is also counted in
/// `suspicious` or `malicious`, never in `clean`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ScanSummary {
    pub targets: Vec<SdkPath>,
    pub scanned: u64,
    pub clean: u64,
    pub suspicious: u64,
    pub malicious: u64,
    pub errors: u64,
    #[serde(default)]
    pub walk_errors: u64,
    pub bytes: u64,
    pub elapsed_ms: u64,
    pub cancelled: bool,
    #[serde(default)]
    pub skipped_default_exclusion: u64,
    #[serde(default)]
    pub skipped_user_exclusion: u64,
    #[serde(default)]
    pub skipped_too_large: u64,
    #[serde(default)]
    pub incomplete: u64,
    #[serde(default)]
    pub coverage: ScanCoverage,
    /// Whether the signature database of the data directory was used, or
    /// only the built-in hashes (contract A33); `"used"` when absent, and
    /// for a job cancelled before its engine was built.
    #[serde(default)]
    pub hash_db: HashDbState,
}

pub const fn verdict_of(level: ThreatLevel) -> Verdict {
    match level {
        ThreatLevel::Clean => Verdict::Clean,
        ThreatLevel::Suspicious => Verdict::Suspicious,
        ThreatLevel::Malicious => Verdict::Malicious,
    }
}

impl Finding {
    pub(crate) fn from_result(r: ScanResult) -> Self {
        Self {
            verdict: verdict_of(r.threat_level),
            detection: r.detection_type.as_ref().map(DetectionKind::from),
            path: SdkPath::from(r.path),
            threat_name: r.threat_name,
            details: r.details,
            scan_time_ms: r.scan_time_ms,
            file_token: r.file_stamp.map(FileToken::from),
        }
    }
}

/// Counters shared by the sink (rayon threads) and the progress timer.
#[derive(Debug, Default)]
struct Counters {
    planned: AtomicU64,
    clean: AtomicU64,
    suspicious: AtomicU64,
    malicious: AtomicU64,
    errors: AtomicU64,
    walk_errors: AtomicU64,
    bytes: AtomicU64,
    skipped_default_exclusion: AtomicU64,
    skipped_user_exclusion: AtomicU64,
    skipped_too_large: AtomicU64,
    incomplete: AtomicU64,
    current: parking_lot::Mutex<Option<PathBuf>>,
}

/// One `Progress` worth of counters, compared to skip unchanged ticks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Snapshot {
    scanned: u64,
    planned: u64,
    bytes: u64,
    threats: u64,
    errors: u64,
}

impl Counters {
    fn snapshot(&self) -> Snapshot {
        let clean = self.clean.load(Ordering::Relaxed);
        let suspicious = self.suspicious.load(Ordering::Relaxed);
        let malicious = self.malicious.load(Ordering::Relaxed);
        let errors = self.errors.load(Ordering::Relaxed);
        Snapshot {
            scanned: clean + suspicious + malicious + errors,
            planned: self.planned.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
            threats: suspicious + malicious,
            errors,
        }
    }

    fn progress(&self, s: Snapshot) -> ScanEvent {
        ScanEvent::Progress {
            scanned: s.scanned,
            planned: s.planned,
            bytes: s.bytes,
            threats: s.threats,
            errors: s.errors,
            current: self.current.lock().clone().map(SdkPath::from),
        }
    }

    fn summary(&self, targets: &[PathBuf], elapsed: Duration, cancelled: bool, hash_db: HashDbState) -> ScanSummary {
        let s = self.snapshot();
        let walk_errors = self.walk_errors.load(Ordering::Relaxed);
        let skipped_too_large = self.skipped_too_large.load(Ordering::Relaxed);
        let incomplete = self.incomplete.load(Ordering::Relaxed);
        let coverage = if cancelled {
            ScanCoverage::Cancelled
        } else if s.errors > 0 || walk_errors > 0 || incomplete > 0 || skipped_too_large > 0 {
            ScanCoverage::Partial
        } else {
            ScanCoverage::Complete
        };
        ScanSummary {
            targets: targets.iter().map(|t| SdkPath::from(t.as_path())).collect(),
            scanned: s.scanned,
            clean: self.clean.load(Ordering::Relaxed),
            suspicious: self.suspicious.load(Ordering::Relaxed),
            malicious: self.malicious.load(Ordering::Relaxed),
            errors: s.errors,
            walk_errors,
            bytes: s.bytes,
            elapsed_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
            cancelled,
            skipped_default_exclusion: self.skipped_default_exclusion.load(Ordering::Relaxed),
            skipped_user_exclusion: self.skipped_user_exclusion.load(Ordering::Relaxed),
            skipped_too_large,
            incomplete,
            coverage,
            hash_db,
        }
    }

    /// Count the skips and walk errors of one walk.
    fn add_skips(&self, plan: &WalkPlan) {
        let add = |counter: &AtomicU64, n: usize| {
            counter.fetch_add(u64::try_from(n).unwrap_or(u64::MAX), Ordering::Relaxed);
        };
        add(&self.skipped_default_exclusion, plan.skipped_default_exclusion);
        add(&self.skipped_user_exclusion, plan.skipped_user_exclusion);
        add(&self.skipped_too_large, plan.skipped_too_large);
        add(&self.walk_errors, plan.walk_errors);
    }

    /// Count one file the scan skipped after the walk (it grew over the
    /// size limit).
    fn add_skipped(&self, reason: &SkipReason) {
        let counter = match reason {
            SkipReason::DefaultExclusion { .. } => &self.skipped_default_exclusion,
            SkipReason::UserExclusion => &self.skipped_user_exclusion,
            _ => &self.skipped_too_large,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

/// Everything the blocking scan needs.
struct ScanWork {
    engine: ScanEngine,
    targets: Vec<PathBuf>,
    recursive: bool,
    report_clean: bool,
    events: mpsc::Sender<ScanEvent>,
    cancel: CancelToken,
    counters: Arc<Counters>,
}

impl ScanWork {
    /// Walk and scan every target in order, on the calling (blocking) thread.
    fn run(&self) {
        let max_depth = if self.recursive { None } else { Some(1) };
        for target in &self.targets {
            if self.cancel.is_cancelled() {
                break;
            }
            self.engine.scan_directory_with_errors(
                target,
                max_depth,
                self.cancel.flag(),
                |plan: WalkPlan, walk_errors: &[prx_sd_core::WalkError]| {
                    self.counters.add_skips(&plan);
                    let files = u64::try_from(plan.files).unwrap_or(u64::MAX);
                    self.counters.planned.fetch_add(files, Ordering::Relaxed);
                    self.send(ScanEvent::Planned {
                        target: SdkPath::from(target.as_path()),
                        files,
                    });
                    for err in walk_errors {
                        self.send(ScanEvent::WalkError {
                            path: err.path.as_deref().map(SdkPath::from),
                            message: err.message.clone(),
                        });
                    }
                },
                |file| self.on_file(file),
            );
        }
    }

    /// Sink for one scanned file; runs on a rayon thread.
    fn on_file(&self, file: ScannedFile<'_>) {
        *self.counters.current.lock() = Some(file.path.to_path_buf());
        match file.outcome {
            Ok(result) if result.skipped.is_some() => {
                if let Some(reason) = &result.skipped {
                    self.counters.add_skipped(reason);
                }
                // Planned as a file to scan, then skipped: not scanned.
                self.counters.planned.fetch_sub(1, Ordering::Relaxed);
            }
            Ok(result) => {
                if let Ok(meta) = fs::metadata(file.path)
                    && meta.len() <= self.engine.config.max_file_size
                {
                    self.counters.bytes.fetch_add(meta.len(), Ordering::Relaxed);
                }
                if !result.incomplete.is_empty() {
                    self.counters.incomplete.fetch_add(1, Ordering::Relaxed);
                }
                match result.threat_level {
                    ThreatLevel::Clean => {
                        self.counters.clean.fetch_add(1, Ordering::Relaxed);
                        if self.report_clean {
                            self.send(ScanEvent::Clean {
                                path: SdkPath::from(result.path),
                            });
                        }
                    }
                    ThreatLevel::Suspicious => {
                        self.counters.suspicious.fetch_add(1, Ordering::Relaxed);
                        self.send(ScanEvent::Finding(Finding::from_result(result)));
                    }
                    ThreatLevel::Malicious => {
                        self.counters.malicious.fetch_add(1, Ordering::Relaxed);
                        self.send(ScanEvent::Finding(Finding::from_result(result)));
                    }
                }
            }
            Err(err) => {
                self.counters.errors.fetch_add(1, Ordering::Relaxed);
                self.send(ScanEvent::FileError {
                    path: SdkPath::from(file.path),
                    message: format!("{err:#}"),
                });
            }
        }
    }

    /// Send with back-pressure. Never called on a tokio worker thread (the
    /// sink runs on rayon threads, `on_planned` on the blocking thread). An
    /// error means the receiver is gone, i.e. the job was dropped and is
    /// being cancelled; the event has no reader left.
    fn send(&self, event: ScanEvent) {
        if self.events.blocking_send(event).is_err() {
            self.cancel.cancel();
        }
    }
}

/// Send `Progress` while something changed, with at least
/// [`PROGRESS_INTERVAL`] between two sends, until `stop` is cancelled.
///
/// The slot is reserved before the counters are read, so the event is fresh
/// when it is queued. Reserving waits in the channel's FIFO queue together
/// with the scan threads' blocking sends, so a consumer that is behind still
/// gets `Progress` in turn instead of never; it never blocks a thread, and
/// `stop` ends the wait.
async fn progress_loop(counters: Arc<Counters>, events: mpsc::Sender<ScanEvent>, stop: CancelToken) {
    // Start from the current (all-zero) reading, so the first `Progress`
    // comes only after a counter moved and never before `Planned`.
    let mut last = counters.snapshot();
    loop {
        tokio::select! {
            () = tokio::time::sleep(PROGRESS_INTERVAL) => {}
            () = stop.cancelled() => return,
        }
        if last == counters.snapshot() {
            continue;
        }
        let permit = tokio::select! {
            permit = events.reserve() => match permit {
                Ok(permit) => permit,
                Err(_) => return, // receiver gone
            },
            () = stop.cancelled() => return,
        };
        let now = counters.snapshot();
        permit.send(counters.progress(now));
        last = now;
    }
}

/// Serde adapter for `Vec<PathBuf>` in the [`SdkPath`] wire form.
pub mod sdk_paths {
    use std::path::PathBuf;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use crate::path::SdkPath;

    pub fn serialize<S: Serializer>(paths: &[PathBuf], serializer: S) -> Result<S::Ok, S::Error> {
        paths
            .iter()
            .map(|p| SdkPath::from(p.as_path()))
            .collect::<Vec<_>>()
            .serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<PathBuf>, D::Error> {
        Ok(Vec::<SdkPath>::deserialize(deserializer)?
            .into_iter()
            .map(SdkPath::into_path_buf)
            .collect())
    }
}

/// Check the request and make its targets absolute.
fn validate(req: &mut ScanRequest) -> Result<(), SdkError> {
    if req.targets.is_empty() {
        return Err(SdkError::invalid("targets", "no target given"));
    }
    validate_excludes(&req.extra_excludes).map_err(|e| match e {
        SdkError::InvalidInput { reason, .. } => SdkError::invalid("extra_excludes", reason),
        other => other,
    })?;
    for target in &mut req.targets {
        if target.as_os_str().is_empty() {
            return Err(SdkError::invalid("targets", "empty path"));
        }
        match fs::symlink_metadata(&*target) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(SdkError::invalid(
                    "targets",
                    format!("{} does not exist", target.to_string_lossy()),
                ));
            }
            Err(e) => {
                return Err(SdkError::io(
                    "failed to stat scan target",
                    e,
                    Operation::ReadFile,
                    Some(target),
                ));
            }
        }
        *target = std::path::absolute(&*target)
            .map_err(|e| SdkError::io("failed to resolve scan target", e, Operation::ReadFile, Some(target)))?;
    }
    Ok(())
}

impl Sdk {
    /// Mark the cached engine stale; the next scan builds a new one.
    pub(crate) fn invalidate_engine(&self) {
        self.inner.engine_generation.fetch_add(1, Ordering::SeqCst);
    }

    /// The cached engine, built when missing or stale (P002 batch 1e design
    /// 6).
    ///
    /// The cache lock is taken with `lock_owned()` and, for a build, moved
    /// into the blocking task that builds the engine: that task is not
    /// cancelled when the caller drops this future, keeps the lock until the
    /// build ends and stores the engine itself. Concurrent callers wait on
    /// the lock and find the engine built once; a caller that gave up leaves
    /// a build that still completes, so no second build and no read-only
    /// open of the database can overlap it.
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the cache guard is moved into the build task, which drops it after storing the engine; \
                  the lint does not follow the closure capture"
    )]
    pub(crate) async fn engine(&self) -> Result<ScanEngine, SdkError> {
        let mut cache = Arc::clone(&self.inner.cache).lock_owned().await;
        // Read the generation before the settings: a save that lands in
        // between leaves this engine marked stale, never the reverse.
        let generation = self.inner.engine_generation.load(Ordering::SeqCst);
        if let Some(engine) = cache.current(generation) {
            return Ok(engine.clone());
        }
        let sdk = self.clone();
        let build = tokio::task::spawn_blocking(move || {
            let engine = sdk.build_engine()?;
            cache.engine = Some((generation, engine.clone()));
            drop(cache);
            Ok(engine)
        });
        build.await.map_err(|e| SdkError::Engine {
            context: "engine build task".to_string(),
            message: e.to_string(),
        })?
    }

    /// Build a scan engine from the settings (blocking; the caller holds the
    /// cache lock).
    fn build_engine(&self) -> Result<ScanEngine, SdkError> {
        #[cfg(test)]
        {
            self.inner.test_hooks.builds.fetch_add(1, Ordering::SeqCst);
            self.inner.test_hooks.build_gate.pass();
        }
        let data_dir = self.inner.paths.data_dir.as_path();
        let config = load_scan_config(data_dir, self.inner.paths.config_file.as_path())?;
        let engine = ScanEngine::new(config).map_err(|e| {
            SdkError::engine(
                "failed to load the scan engine",
                &e,
                Operation::ReadDataDir,
                Some(data_dir),
            )
        })?;
        // The advisory YARA summary of this build (P008 batch 2 design 6.2);
        // written only into a trusted data directory this user owns.
        if let Err(e) = engine.write_yara_summary() {
            tracing::warn!(error = %e, "failed to write the YARA summary");
        }
        Ok(engine)
    }

    /// Build and cache the scan engine (loads signatures and compiles the
    /// YARA rules; can take seconds). Optional: a scan builds the engine
    /// itself when needed.
    pub async fn warm_up(&self) -> Result<(), SdkError> {
        self.engine().await.map(|_| ())
    }

    /// Start a scan of files and directories with the settings from
    /// `config.json`.
    ///
    /// Validates the request and returns at once; the engine is built inside
    /// the job if [`Sdk::warm_up`] has not run. One scan runs at a time: a
    /// second call while one runs returns [`SdkError::Busy`]. Must be called
    /// within a tokio runtime.
    ///
    /// Findings and file errors wait for room in the job's channel, so the
    /// caller must keep reading events (or call [`Job::wait`]), or drop the
    /// job, which cancels it. A cancelled scan ends with `Finished` where
    /// `cancelled` is `true`, and [`Job::wait`] returns `Ok`.
    ///
    /// SDK scans do not consult `VirusTotal`: the key in `config.json` is not
    /// passed to the engine and no hash leaves the machine.
    pub fn start_scan(&self, mut req: ScanRequest) -> Result<ScanJob, SdkError> {
        validate(&mut req)?;
        let sdk = self.clone();
        self.inner.jobs.start(
            JobKind::Scan,
            move |ctx| async move {
                let started = Instant::now();
                let counters = Arc::new(Counters::default());
                let ScanRequest {
                    targets,
                    recursive,
                    extra_excludes,
                    report_clean,
                } = req;

                let mut engine = tokio::select! {
                    engine = sdk.engine() => engine?,
                    () = ctx.cancel.cancelled() => {
                        return Ok(counters.summary(&targets, started.elapsed(), true, HashDbState::Used));
                    }
                };
                engine.config.exclude_paths.extend(extra_excludes);
                let hash_db = engine.hash_db_state();

                let stop = CancelToken::default();
                let ticker = tokio::spawn(progress_loop(Arc::clone(&counters), ctx.events.clone(), stop.clone()));
                let work = ScanWork {
                    engine,
                    targets: targets.clone(),
                    recursive,
                    report_clean,
                    events: ctx.events,
                    cancel: ctx.cancel.clone(),
                    counters: Arc::clone(&counters),
                };
                let scanned = tokio::task::spawn_blocking(move || work.run()).await;
                // Stop the timer before returning, so no `Progress` follows
                // `Finished`.
                stop.cancel();
                let _ = ticker.await;
                scanned.map_err(|e| SdkError::Engine {
                    context: "scan task".to_string(),
                    message: e.to_string(),
                })?;
                Ok(counters.summary(&targets, started.elapsed(), ctx.cancel.is_cancelled(), hash_db))
            },
            ScanEvent::Finished,
        )
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::{SdkOptions, SettingsPatch};

    fn sdk() -> (tempfile::TempDir, Sdk) {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().canonicalize().unwrap().join("data");
        fs::create_dir_all(data_dir.join("signatures")).unwrap();
        fs::create_dir_all(data_dir.join("yara")).unwrap();
        (tmp, Sdk::open(SdkOptions::new(data_dir)).unwrap())
    }

    #[tokio::test]
    async fn engine_is_cached_and_save_settings_invalidates_it() {
        let (_tmp, sdk) = sdk();
        let first = sdk.engine().await.unwrap();
        let again = sdk.engine().await.unwrap();
        assert!(Arc::ptr_eq(&first.yara, &again.yara), "engine rebuilt without a change");
        assert!(Arc::ptr_eq(&first.signatures, &again.signatures));

        let patch = SettingsPatch {
            max_file_size: Some(4096),
            ..SettingsPatch::default()
        };
        sdk.save_settings(patch).await.unwrap();
        let rebuilt = sdk.engine().await.unwrap();
        assert!(
            !Arc::ptr_eq(&first.yara, &rebuilt.yara),
            "save_settings kept the old engine"
        );
        assert_eq!(rebuilt.config.max_file_size, 4096);
        // The engine a running job holds is not changed.
        assert_ne!(first.config.max_file_size, 4096);

        // A failed save does not invalidate.
        let bad = SettingsPatch {
            heuristic_threshold: Some(500),
            ..SettingsPatch::default()
        };
        assert!(sdk.save_settings(bad).await.is_err());
        let still = sdk.engine().await.unwrap();
        assert!(Arc::ptr_eq(&rebuilt.yara, &still.yara));
    }

    /// Design 6 (batch 1b spot check P2-1): a caller that gives up while
    /// the engine is built leaves the build running with the cache lock;
    /// the next caller finds that engine, and exactly one build happened.
    // The test thread blocks on the gate while the spawned caller runs: a
    // current-thread runtime would never poll that caller.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn engine_build_survives_cancelled_caller() {
        let (_tmp, sdk) = sdk();
        let hooks = &sdk.inner.test_hooks;
        hooks.build_gate.close();
        let caller = tokio::spawn({
            let sdk = sdk.clone();
            async move { sdk.warm_up().await }
        });
        assert!(
            hooks.build_gate.wait_for_waiter(Duration::from_secs(30)),
            "the build did not start"
        );
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        // The build still owns the cache lock: no read-only open and no
        // second build can start meanwhile.
        assert!(
            sdk.inner.cache.try_lock().is_err(),
            "the cancelled caller released the lock"
        );
        hooks.build_gate.open();
        sdk.warm_up().await.unwrap();
        assert_eq!(hooks.builds.load(Ordering::SeqCst), 1, "built twice");
        sdk.warm_up().await.unwrap();
        assert_eq!(hooks.builds.load(Ordering::SeqCst), 1);
    }

    /// Design 6 (batch 1b spot check P2-2): with an engine cached, the
    /// status reads take the statistics from its database handle and never
    /// open the database read-only (heed would refuse the second open with
    /// other flags); after an invalidation the read-only gate is used.
    #[tokio::test]
    async fn engine_info_uses_cached_database_handle() {
        let (_tmp, sdk) = sdk();
        let reads = || sdk.inner.test_hooks.read_only_reads.load(Ordering::SeqCst);
        let engine = sdk.engine().await.unwrap();
        if engine.hash_db_state() != HashDbState::Used {
            // The temporary directory is not trusted on this host; nothing
            // to read either way.
            return;
        }
        drop(engine);
        let info = sdk.engine_info().await.unwrap();
        assert_eq!(info.hash_db, HashDbState::Used);
        assert!(info.signature_db.is_some(), "no statistics from the cached engine");
        sdk.dashboard().await.unwrap();
        assert_eq!(reads(), 0, "a read-only open happened with an engine cached");
        // Stale: the cached engine is dropped, the read-only gate reads.
        sdk.invalidate_engine();
        let info = sdk.engine_info().await.unwrap();
        assert!(info.signature_db.is_some());
        assert_eq!(reads(), 1);
        // A rebuild after the read-only read opens read-write without
        // waiting on a read-only environment.
        let rebuilt = tokio::time::timeout(Duration::from_secs(30), sdk.engine())
            .await
            .unwrap()
            .unwrap();
        assert!(rebuilt.signature_db().is_some());
    }

    /// Audit MF-1: with a database on disk and nothing of it open in this
    /// process (as at a TUI start), a status read opens it read-only and
    /// closes it again, so the engine build right after opens it read-write
    /// at once (heed would otherwise refuse the second open, and the build
    /// would wait for a handle that never closes and fail). The status read
    /// after the build uses the engine's handle.
    #[tokio::test]
    #[allow(clippy::disallowed_methods)] // test fixture: builds the database directly
    async fn status_read_then_engine_build_in_one_process() {
        let (_tmp, sdk) = sdk();
        let sig = sdk.inner.paths.signatures.as_path().to_path_buf();
        let db = prx_sd_signatures::SignatureDatabase::open(&sig).unwrap();
        db.import_hashes(&[(prx_sd_signatures::hash::sha256_hash(b"inert"), "Test.Inert".into())])
            .unwrap();
        assert!(db.close(), "the fixture's database did not close");
        let reads = || sdk.inner.test_hooks.read_only_reads.load(Ordering::SeqCst);

        let dash = sdk.dashboard().await.unwrap();
        if dash.engine.hash_db != HashDbState::Used {
            // The temporary directory is not trusted on this host.
            return;
        }
        assert_eq!(dash.engine.signature_db.map(|d| d.sha256_count), Some(1));
        assert_eq!(reads(), 1);
        let engine = tokio::time::timeout(Duration::from_secs(3), sdk.engine())
            .await
            .expect("the engine build waited for the read-only handle")
            .unwrap();
        assert_eq!(engine.signature_db().unwrap().get_stats().unwrap().hash_count, 1);
        let info = sdk.engine_info().await.unwrap();
        assert_eq!(info.signature_db.map(|d| d.sha256_count), Some(1));
        assert_eq!(reads(), 1, "the status read after the build opened the database again");
    }

    #[tokio::test]
    async fn progress_loop_sends_nothing_until_a_counter_moves() {
        let counters = Arc::new(Counters::default());
        let (tx, mut rx) = mpsc::channel(8);
        let stop = CancelToken::default();
        let ticker = tokio::spawn(progress_loop(Arc::clone(&counters), tx, stop.clone()));

        // Several intervals with unchanged (all-zero) counters: nothing.
        tokio::time::sleep(PROGRESS_INTERVAL * 4).await;
        assert!(rx.try_recv().is_err(), "progress sent although nothing changed");

        // A counter moves: exactly that reading is sent.
        counters.planned.fetch_add(7, Ordering::Relaxed);
        let ev = tokio::time::timeout(Duration::from_secs(30), rx.recv()).await.unwrap();
        match ev {
            Some(ScanEvent::Progress { planned, scanned, .. }) => assert_eq!((planned, scanned), (7, 0)),
            other => panic!("unexpected event: {other:?}"),
        }
        // Unchanged again: nothing more.
        tokio::time::sleep(PROGRESS_INTERVAL * 3).await;
        assert!(rx.try_recv().is_err());

        stop.cancel();
        tokio::time::timeout(Duration::from_secs(30), ticker)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn engine_config_carries_no_virustotal_key() {
        let (_tmp, sdk) = sdk();
        fs::write(
            sdk.data_paths().config_file.as_path(),
            r#"{"vt_api_key": "abc123", "scan": {"vt_api_key": "nested456"}}"#,
        )
        .unwrap();
        assert!(sdk.settings().await.unwrap().vt_api_key_set);
        let engine = sdk.engine().await.unwrap();
        assert_eq!(engine.config.vt_api_key, "");
        assert!(engine.vt_client.is_none());
        assert!(!format!("{:?}", engine.config).contains("abc123"));
    }

    #[test]
    fn request_default_is_recursive_and_serialises() {
        let req = ScanRequest::default();
        assert!(req.recursive);
        assert!(!req.report_clean);
        let req = ScanRequest {
            targets: vec![PathBuf::from("/tmp/a")],
            ..ScanRequest::default()
        };
        let json = serde_json::to_value(&req).unwrap();
        assert_eq!(json.get("targets"), Some(&serde_json::json!(["/tmp/a"])));
        let back: ScanRequest = serde_json::from_value(json).unwrap();
        assert_eq!(back, req);
        let partial: ScanRequest = serde_json::from_str(r#"{"targets": ["/x"]}"#).unwrap();
        assert!(partial.recursive);
    }

    #[test]
    fn events_serialise_tagged() {
        let ev = ScanEvent::Planned {
            target: SdkPath::from(PathBuf::from("/t")),
            files: 3,
        };
        let json = serde_json::to_value(&ev).unwrap();
        assert_eq!(json.get("type"), Some(&serde_json::json!("planned")));
        assert_eq!(json.get("files"), Some(&serde_json::json!(3)));
        let finding = ScanEvent::Finding(Finding {
            path: SdkPath::from(PathBuf::from("/f")),
            verdict: Verdict::Malicious,
            detection: Some(DetectionKind::YaraRule),
            threat_name: Some("T".to_string()),
            details: vec![],
            scan_time_ms: 1,
            file_token: None,
        });
        let json = serde_json::to_value(&finding).unwrap();
        assert_eq!(json.get("type"), Some(&serde_json::json!("finding")));
        assert_eq!(json.get("detection"), Some(&serde_json::json!("yara_rule")));
        assert_eq!(serde_json::from_value::<ScanEvent>(json).unwrap(), finding);
    }

    #[tokio::test]
    async fn invalid_requests_are_refused_synchronously() {
        let (tmp, sdk) = sdk();
        assert!(matches!(
            sdk.start_scan(ScanRequest::default()),
            Err(SdkError::InvalidInput { field: "targets", .. })
        ));
        let missing = ScanRequest {
            targets: vec![tmp.path().join("nope")],
            ..ScanRequest::default()
        };
        assert!(matches!(
            sdk.start_scan(missing),
            Err(SdkError::InvalidInput { field: "targets", .. })
        ));
        let bad_exclude = ScanRequest {
            targets: vec![tmp.path().to_path_buf()],
            extra_excludes: vec![String::new()],
            ..ScanRequest::default()
        };
        assert!(matches!(
            sdk.start_scan(bad_exclude),
            Err(SdkError::InvalidInput {
                field: "extra_excludes",
                ..
            })
        ));
        // Nothing was started.
        assert!(!sdk.inner.jobs.is_running(JobKind::Scan));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn scan_unreadable_file_and_subdir_report_walk_error_and_partial_coverage() {
        use std::os::unix::fs::PermissionsExt;

        struct RestoreMode(PathBuf, u32);
        impl Drop for RestoreMode {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
            }
        }

        let (_tmp, sdk) = sdk();
        let target = tempfile::tempdir().unwrap();
        fs::write(target.path().join("clean.txt"), b"benign").unwrap();
        let unreadable = target.path().join("unreadable.bin");
        fs::write(&unreadable, b"blocked").unwrap();
        fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
        let _file_guard = RestoreMode(unreadable.clone(), 0o600);
        let locked = target.path().join("locked");
        fs::create_dir(&locked).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let _dir_guard = RestoreMode(locked.clone(), 0o700);
        if fs::File::open(&unreadable).is_ok() || fs::read_dir(&locked).is_ok() {
            return;
        }

        let mut handle = sdk
            .start_scan(ScanRequest {
                targets: vec![target.path().to_path_buf()],
                recursive: true,
                report_clean: false,
                extra_excludes: vec![],
            })
            .unwrap();
        let mut saw_file_error = 0usize;
        let mut saw_walk_error = 0usize;
        let mut finished = None;
        while let Some(ev) = handle.next_event().await {
            match ev {
                ScanEvent::FileError { .. } => saw_file_error += 1,
                ScanEvent::WalkError { .. } => saw_walk_error += 1,
                ScanEvent::Finished(summary) => finished = Some(summary),
                _ => {}
            }
        }
        let summary = finished.expect("finished summary");
        assert_eq!(saw_file_error, 1);
        assert_eq!(saw_walk_error, 1);
        assert_eq!(summary.clean, 1);
        assert_eq!(summary.errors, 1);
        assert_eq!(summary.walk_errors, 1);
        assert_eq!(summary.coverage, ScanCoverage::Partial);
    }
}
