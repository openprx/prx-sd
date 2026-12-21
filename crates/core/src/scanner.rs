use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use prx_sd_engine::{EngineCtx, EngineId, Limit, ScanObject};
use prx_sd_parsers::archive::{ArchiveFormat, detect_archive_format, extract_archive};
use prx_sd_safefs::FileStamp;
use prx_sd_signatures::ScanLimits;
use rayon::prelude::*;
use tracing::{debug, error, warn};
use walkdir::WalkDir;

use crate::engine::ScanEngine;
use crate::magic;
use crate::orchestrator::ScanOptions;
use crate::result::{
    ChildResult, ChildSummary, Detection, DetectionType, Incomplete, LevelSource, ScanResult, Severity, SkipReason,
    ThreatLevel,
};
use crate::scan_summary::{DirectoryScanSummary, FileScanError, WalkError};
use crate::virustotal::VtVerdict;

/// One file scanned by [`ScanEngine::scan_directory_with`].
#[derive(Debug)]
#[non_exhaustive]
pub struct ScannedFile<'a> {
    /// Position of the file in walk order, `0..planned`.
    pub index: usize,
    /// Path of the file as walked.
    pub path: &'a Path,
    /// The scan result, or why the file could not be scanned (for example it
    /// could not be read).
    pub outcome: Result<ScanResult>,
    /// Wall-clock time spent on this file, in milliseconds.
    pub elapsed_ms: u64,
}

/// What a walk found before any file was scanned (P008 batch 2 design
/// 4.9): the files that will be scanned and the files skipped, by reason.
/// Skipped files are counted here and never reach the sink.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
#[non_exhaustive]
pub struct WalkPlan {
    /// Files that will be scanned.
    pub files: usize,
    /// Product data skipped by a default exclusion.
    pub skipped_default_exclusion: usize,
    /// Files matching `exclude_paths`.
    pub skipped_user_exclusion: usize,
    /// Files larger than `max_file_size`.
    pub skipped_too_large: usize,
    /// Directories or entries that could not be traversed during the walk.
    pub walk_errors: usize,
}

/// Open `path` for scanning. A symbolic link given directly as a scan target
/// is followed (scanning its target is legitimate; the directory walk does
/// not follow links, and a destructive call at a link's name refuses with
/// `TargetIsLink` whatever the stamp says). On Unix the open is non-blocking,
/// so a FIFO put at the name after the walk cannot block a scanner thread.
fn open_for_scan(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NONBLOCK);
    }
    options.open(path)
}

#[cfg(test)]
thread_local! {
    /// Called by [`open_object`] right after the open, on this thread.
    static AFTER_OPEN: std::cell::RefCell<Option<Box<dyn FnMut()>>> = std::cell::RefCell::new(None);
}

/// Open `path` once for scanning (P002 batch 1e design 14.2 item 2): the
/// descriptor must be a regular file; its stamp is taken and its first
/// 64 KiB read, nothing more. The engines read the rest from that
/// descriptor ([`ScanObject`]), and the stamp is taken again after the scan.
fn open_object(path: &Path) -> Result<ScanObject> {
    let file = open_for_scan(path).with_context(|| format!("cannot read {}", path.display()))?;
    #[cfg(test)]
    AFTER_OPEN.with(|hook| {
        if let Some(f) = hook.borrow_mut().as_mut() {
            f();
        }
    });
    let metadata = file
        .metadata()
        .with_context(|| format!("cannot stat {}", path.display()))?;
    if !metadata.is_file() {
        anyhow::bail!("not a regular file: {}", path.display());
    }
    ScanObject::from_file(file, path.to_path_buf()).with_context(|| format!("cannot read {}", path.display()))
}

/// The stamp of `obj` if it did not change since it was opened.
fn stable_stamp(obj: &ScanObject) -> Option<FileStamp> {
    FileStamp::stable(obj.identity().stamp, obj.current_stamp())
}

impl ScanEngine {
    /// Scan a single file through the full detection pipeline.
    ///
    /// Pipeline order:
    /// 1. Open the file once and check the size limit on its descriptor,
    ///    recording its stamp ([`ScanResult::file_stamp`])
    /// 2. The orchestrator runs the engines on that descriptor: hash lookup,
    ///    then YARA rule matching and heuristic scoring on the content read
    ///    once (a hash hit no longer stops the other engines; P010 E0-D1)
    /// 3. The outputs are merged into one result
    /// 4. `VirusTotal`, when configured and the result is Clean
    pub async fn scan_file(&self, path: &Path) -> Result<ScanResult> {
        let start = Instant::now();
        let path = path.to_path_buf();

        // -- Pre-checks -----------------------------------------------------------
        if let Some(reason) = self.skip_reason(&path) {
            debug!(path = %path.display(), ?reason, "not scanned");
            let mut result = ScanResult::skipped(&path, reason);
            result.report_only = self.report_only();
            return Ok(result);
        }

        let mut obj = open_object(&path)?;
        if obj.identity().size > self.config.max_file_size {
            debug!(
                path = %path.display(),
                size = obj.identity().size,
                limit = self.config.max_file_size,
                "skipping oversized file"
            );
            let mut result = self.too_large(&path);
            result.scan_time_ms = elapsed_ms(&start);
            result.file_stamp = stable_stamp(&obj);
            return Ok(result);
        }

        let mut result = self.scan_object(&mut obj);

        // If no local detection and VT is configured, try cloud lookup.
        if result.threat_level == ThreatLevel::Clean
            && let Some(vt) = &self.vt_client
            && let Some(sha256_hex) = self.sha256_hex(&obj)
        {
            match vt.lookup_sha256(&sha256_hex).await {
                Ok(VtVerdict::Malicious {
                    threat_name,
                    detections,
                    total,
                }) => {
                    debug!(
                        path = %path.display(),
                        threat = %threat_name,
                        "{detections}/{total} VT detections"
                    );
                    let vt_name = format!("VT:{threat_name}");
                    let mut vt_detection =
                        Detection::new(DetectionType::Hash, Severity::High, LevelSource::VirusTotal, &vt_name);
                    vt_detection.source = Some("virustotal".to_string());
                    // Keep the informational observations of the local scan.
                    result.threat_level = ThreatLevel::Malicious;
                    result.detection_type = Some(DetectionType::Hash);
                    result.threat_name = Some(vt_name);
                    result.details.push(format!(
                        "VirusTotal: {detections}/{total} engines detected as {threat_name}"
                    ));
                    result.detections.push(vt_detection);
                    result.scan_time_ms = elapsed_ms(&start);
                }
                Ok(VtVerdict::RateLimited) => {
                    debug!(path = %path.display(), "VT rate-limited, skipping");
                }
                Ok(_) => {}
                Err(e) => {
                    debug!(path = %path.display(), "VT lookup error: {e}");
                }
            }
        }

        Ok(result)
    }

    /// Scan an open regular file through the local pipeline of
    /// [`ScanEngine::scan_file`] (hash lookup, YARA rules, heuristics; never
    /// `VirusTotal`), reading only from `file`: rule K scans an exec held by
    /// fanotify through its event descriptor and never opens the path (rule
    /// S5). `display_path` is what the result names.
    pub fn scan_open_file(&self, file: std::fs::File, display_path: &Path) -> Result<ScanResult> {
        let start = Instant::now();
        let metadata = file
            .metadata()
            .with_context(|| format!("cannot stat {}", display_path.display()))?;
        if !metadata.is_file() {
            anyhow::bail!("not a regular file: {}", display_path.display());
        }
        let mut obj = ScanObject::from_file(file, display_path.to_path_buf())
            .with_context(|| format!("cannot read {}", display_path.display()))?;
        if obj.identity().size > self.config.max_file_size {
            let mut result = self.too_large(display_path);
            result.scan_time_ms = elapsed_ms(&start);
            result.file_stamp = stable_stamp(&obj);
            return Ok(result);
        }
        Ok(self.scan_object(&mut obj))
    }

    /// The SHA-256 of the content the engines read, in hex; `None` when it
    /// could not be read.
    fn sha256_hex(&self, obj: &ScanObject) -> Option<String> {
        let mut ctx = EngineCtx::new(Duration::from_secs(3600), 0, None);
        let data = obj.buffer(&mut ctx, self.config.max_file_size).ok()?;
        let hash_bytes = prx_sd_signatures::hash::sha256_hash(&data);
        Some(hash_bytes.iter().fold(String::with_capacity(64), |mut acc, b| {
            let _ = write!(acc, "{b:02x}");
            acc
        }))
    }

    /// Scan a raw byte buffer (used by the real-time file monitor).
    ///
    /// `source` is an arbitrary label recorded in the result path field.
    pub fn scan_bytes(&self, data: &[u8], source: &str) -> ScanResult {
        let mut obj = ScanObject::from_buffer(Arc::from(data), PathBuf::from(source));
        self.scan_object(&mut obj)
    }

    /// Recursively scan every file under `dir`, returning results for all files
    /// (including clean ones).
    ///
    /// Legacy compatibility wrapper over [`ScanEngine::scan_directory_summary`].
    /// Prefer [`ScanEngine::scan_directory_summary`] so file errors and walk
    /// errors are reported separately from `Clean` results.
    pub fn scan_directory(&self, dir: &Path) -> Vec<ScanResult> {
        self.scan_directory_counted(dir).0
    }

    /// Legacy compatibility wrapper returning `(results, WalkPlan)`.
    ///
    /// Prefer [`ScanEngine::scan_directory_summary`]. Any file that fails to
    /// scan is marked incomplete with [`prx_sd_engine::Limit::Io`] instead of
    /// silently reporting `Clean`.
    pub fn scan_directory_counted(&self, dir: &Path) -> (Vec<ScanResult>, WalkPlan) {
        let never = AtomicBool::new(false);
        let summary = self.scan_directory_summary(dir, None, &never);
        let mut results = summary.results;
        for err in summary.file_errors {
            let mut r = ScanResult::clean(err.path, err.elapsed_ms);
            r.details.push(format!("scan error: {}", err.message));
            r.incomplete.push(crate::result::Incomplete::Object {
                limit: prx_sd_engine::Limit::Io { errno: 0 },
            });
            r.threat_level = ThreatLevel::Suspicious;
            results.push(r);
        }
        (results, summary.walk_plan)
    }

    /// Walk and scan `root` in one pass, keeping scanned results, per-file
    /// scan errors, and directory traversal errors separate.
    pub fn scan_directory_summary(
        &self,
        root: &Path,
        max_depth: Option<usize>,
        cancel: &AtomicBool,
    ) -> DirectoryScanSummary {
        self.scan_directory_summary_with_progress(root, max_depth, cancel, |_| {}, |_| {})
    }

    /// Like [`ScanEngine::scan_directory_summary`], with `on_planned` and
    /// `on_step` callbacks for live progress reporting without a pre-walk.
    pub fn scan_directory_summary_with_progress<P, F>(
        &self,
        root: &Path,
        max_depth: Option<usize>,
        cancel: &AtomicBool,
        on_planned: P,
        on_step: F,
    ) -> DirectoryScanSummary
    where
        P: FnOnce(WalkPlan),
        F: Fn(&Path) + Sync,
    {
        enum SlotItem {
            Result(Box<ScanResult>),
            Error(FileScanError),
            Skipped(Option<SkipReason>),
        }

        let slots: OnceLock<Vec<OnceLock<SlotItem>>> = OnceLock::new();
        let mut walk_plan = WalkPlan::default();
        let mut walk_errors = Vec::new();
        self.scan_directory_with_errors(
            root,
            max_depth,
            cancel,
            |plan, errs| {
                walk_plan = plan;
                walk_errors = errs.to_vec();
                let _ = slots.set((0..plan.files).map(|_| OnceLock::new()).collect());
                on_planned(plan);
            },
            |file| {
                on_step(file.path);
                let item = match file.outcome {
                    Ok(result) if result.skipped.is_some() => SlotItem::Skipped(result.skipped),
                    Ok(result) => SlotItem::Result(Box::new(result)),
                    Err(err) => SlotItem::Error(FileScanError::new(
                        file.path.to_path_buf(),
                        format!("{err:#}"),
                        file.elapsed_ms,
                    )),
                };
                if let Some(slot) = slots.get().and_then(|s| s.get(file.index)) {
                    let _ = slot.set(item);
                }
            },
        );
        let mut summary = DirectoryScanSummary {
            results: Vec::new(),
            file_errors: Vec::new(),
            walk_errors,
            walk_plan,
            cancelled: cancel.load(Ordering::Relaxed),
        };
        for item in slots
            .into_inner()
            .unwrap_or_default()
            .into_iter()
            .filter_map(OnceLock::into_inner)
        {
            match item {
                SlotItem::Result(r) => summary.results.push(*r),
                SlotItem::Error(e) => summary.file_errors.push(e),
                SlotItem::Skipped(reason) => summary.count_skip(reason.as_ref()),
            }
        }
        summary
    }

    /// Scan every file under `root` with a progress and cancellation hook.
    ///
    /// Walks like [`ScanEngine::scan_directory`]: `walkdir` without following
    /// symbolic links below the root, regular files only, the configured
    /// exclusions applied (`exclude_paths`, the default exclusions of
    /// design 4.2 classified at `canonical root + relative path`, and
    /// `max_file_size`), then a `rayon` pool sized by `scan_threads`. A
    /// `root` that is a regular file yields that one file. `max_depth` limits
    /// the walk (`Some(1)`: the directory's own entries only; `None`: no
    /// limit).
    ///
    /// `on_planned` is called once, after the walk and before any file is
    /// scanned, with the files that will be scanned and the files skipped
    /// ([`WalkPlan`]); skipped files never reach `sink`. `sink` is
    /// called once per scanned file, from the pool's threads, in no
    /// particular order; [`ScannedFile::index`] is the file's position in
    /// walk order (`0..planned`). `cancel` is checked during the walk and
    /// before each file: once it is set no further file is started, files
    /// already being scanned finish and reach `sink`, and the method returns.
    /// Files skipped by cancellation never reach `sink`.
    ///
    /// The method blocks until every started file has reached `sink`; a
    /// `sink` that blocks (for example on a bounded channel) holds back the
    /// pool accordingly.
    pub fn scan_directory_with<P, S>(
        &self,
        root: &Path,
        max_depth: Option<usize>,
        cancel: &AtomicBool,
        on_planned: P,
        sink: S,
    ) where
        P: FnOnce(WalkPlan),
        S: Fn(ScannedFile<'_>) + Sync,
    {
        self.scan_directory_with_errors(root, max_depth, cancel, |plan, _| on_planned(plan), sink);
    }

    /// Like [`ScanEngine::scan_directory_with`], also passing every traversal
    /// error encountered during the walk to `on_planned`.
    pub fn scan_directory_with_errors<P, S>(
        &self,
        root: &Path,
        max_depth: Option<usize>,
        cancel: &AtomicBool,
        on_planned: P,
        sink: S,
    ) where
        P: FnOnce(WalkPlan, &[WalkError]),
        S: Fn(ScannedFile<'_>) + Sync,
    {
        let (entries, plan, walk_errors) = self.plan_walk(root, max_depth, cancel);
        debug!(count = entries.len(), ?plan, dir = %root.display(), "scanning directory");
        on_planned(plan, &walk_errors);

        // Build a custom thread pool with the configured parallelism.
        let pool = match rayon::ThreadPoolBuilder::new()
            .num_threads(self.config.scan_threads)
            .build()
        {
            Ok(pool) => pool,
            Err(e) => {
                warn!(error = %e, "failed to build custom rayon pool, using default thread count");
                match rayon::ThreadPoolBuilder::new().build() {
                    Ok(pool) => pool,
                    Err(e2) => {
                        error!(
                            error = %e2,
                            "failed to build even a default rayon pool"
                        );
                        // Report an error for every entry instead of panicking.
                        for (index, entry) in entries.iter().enumerate() {
                            if cancel.load(Ordering::Relaxed) {
                                break;
                            }
                            sink(ScannedFile {
                                index,
                                path: entry.path(),
                                outcome: Err(anyhow::anyhow!("failed to create thread pool: {e2}")),
                                elapsed_ms: 0,
                            });
                        }
                        return;
                    }
                }
            }
        };

        pool.install(|| {
            entries.par_iter().enumerate().for_each(|(index, entry)| {
                if cancel.load(Ordering::Relaxed) {
                    return;
                }
                let path = entry.path();
                let start = Instant::now();
                let outcome = self.scan_file_sync(path);
                if let Err(err) = &outcome {
                    error!(path = %path.display(), error = %err, "scan failed");
                }
                sink(ScannedFile {
                    index,
                    path,
                    outcome,
                    elapsed_ms: elapsed_ms(&start),
                });
            });
        });
    }

    // ---- internal helpers -------------------------------------------------------

    /// The walk of [`ScanEngine::scan_directory_with_errors`]: the files to
    /// scan, in walk order, the plan with the skips, and every traversal error.
    fn plan_walk(
        &self,
        root: &Path,
        max_depth: Option<usize>,
        cancel: &AtomicBool,
    ) -> (Vec<walkdir::DirEntry>, WalkPlan, Vec<WalkError>) {
        let mut walker = WalkDir::new(root).follow_links(false);
        if let Some(depth) = max_depth {
            walker = walker.max_depth(depth);
        }
        // Design 4.4 "Matching": the root is canonicalised once; each walked
        // file is classified at the canonical root joined with its relative
        // path (the walk follows no link below the root).
        let session = self.exclusions.session(&self.yara, self.yara_built_at_ns);
        let canonical_root = session.as_ref().and_then(|_| std::fs::canonicalize(root).ok());
        let mut plan = WalkPlan::default();
        let mut entries = Vec::new();
        let mut walk_errors = Vec::new();
        for item in walker.into_iter().take_while(|_| !cancel.load(Ordering::Relaxed)) {
            let entry = match item {
                Ok(entry) => entry,
                Err(err) => {
                    let err_path = err.path().map(Path::to_path_buf);
                    let msg = err.to_string();
                    warn!(path = ?err_path, error = %msg, "directory walk error");
                    plan.walk_errors += 1;
                    walk_errors.push(WalkError::new(err_path, msg));
                    continue;
                }
            };
            if !entry.file_type().is_file() {
                continue;
            }
            if self.config.is_excluded(entry.path()) {
                plan.skipped_user_exclusion += 1;
                continue;
            }
            if let (Some(session), Some(canonical_root), Ok(rel)) =
                (&session, &canonical_root, entry.path().strip_prefix(root))
            {
                let canonical = canonical_root.join(rel);
                let seen = entry.metadata().ok().and_then(|m| crate::exclusions::dir_key(&m));
                if let Some(area) = session.classify_walked(&canonical, seen) {
                    debug!(path = %entry.path().display(), %area, "default exclusion");
                    plan.skipped_default_exclusion += 1;
                    continue;
                }
            }
            if entry.metadata().is_ok_and(|m| m.len() > self.config.max_file_size) {
                plan.skipped_too_large += 1;
                continue;
            }
            entries.push(entry);
        }
        plan.files = entries.len();
        (entries, plan, walk_errors)
    }

    /// Why the explicit target `path` (a file given directly, a monitor
    /// event, an eBPF trigger) is not scanned: it matches `exclude_paths`,
    /// or the whole path, canonicalised so that a link is classified by
    /// where it points, is product data under a default exclusion.
    fn skip_reason(&self, path: &Path) -> Option<SkipReason> {
        if self.config.is_excluded(path) {
            return Some(SkipReason::UserExclusion);
        }
        let session = self.exclusions.session(&self.yara, self.yara_built_at_ns)?;
        let canonical = std::fs::canonicalize(path).ok()?;
        session
            .classify(&canonical)
            .map(|area| SkipReason::DefaultExclusion { area })
    }

    /// The result for a file over `max_file_size`.
    fn too_large(&self, path: &Path) -> ScanResult {
        let mut result = ScanResult::skipped(
            path,
            SkipReason::TooLarge {
                limit: self.config.max_file_size,
            },
        );
        result.report_only = self.report_only();
        result
    }

    /// Synchronous version of `scan_file` used inside the rayon thread pool
    /// (avoids the need for a tokio runtime on every rayon worker). The walk
    /// has classified the file already.
    pub(crate) fn scan_file_sync(&self, path: &Path) -> Result<ScanResult> {
        let start = Instant::now();
        let mut obj = open_object(path)?;
        if obj.identity().size > self.config.max_file_size {
            let mut result = self.too_large(path);
            result.scan_time_ms = elapsed_ms(&start);
            result.file_stamp = stable_stamp(&obj);
            return Ok(result);
        }
        Ok(self.scan_object(&mut obj))
    }

    /// Every engine on `obj` through the orchestrator, plus recursive archive
    /// member scanning when `scan_archives` is enabled, then the report-only
    /// mark of an engine whose data directory is not trusted (P008 batch 2
    /// design 5.5).
    fn scan_object(&self, obj: &mut ScanObject) -> ScanResult {
        let mut result = self.orchestrator.scan(obj, ScanOptions::default());
        if self.config.scan_archives
            && let Some(format) = detect_archive_format(obj.prefix())
        {
            self.scan_archive_members(obj, format, &mut result);
        }
        result.report_only = self.report_only();
        result
    }

    /// Extract and scan members of a detected archive container, folding child
    /// verdicts and exact accounting into `result`. Any extraction failure,
    /// unsupported container format, depth limit, or skipped member marks the
    /// result incomplete so it is never reported as complete and clean.
    fn scan_archive_members(&self, obj: &ScanObject, format: ArchiveFormat, result: &mut ScanResult) {
        const MAX_LISTED_CHILDREN: usize = 64;
        const ARCHIVE_BUDGET_BYTES: u64 = 512 * 1024 * 1024;
        const ARCHIVE_MAX_ENTRIES: u32 = 10_000;
        const ARCHIVE_RATIO_CAP: u32 = 100;

        let mut summary = ChildSummary::default();
        let mut archive_incompletes: Vec<Incomplete> = Vec::new();
        let mut ctx = EngineCtx::new(
            Duration::from_millis(self.config.timeout_per_file_ms.max(1_000)),
            self.config.max_file_size,
            None,
        );
        let data = match obj.buffer(&mut ctx, self.config.max_file_size) {
            Ok(bytes) => bytes,
            Err(limit) => {
                summary.children_seen = 1;
                summary.children_skipped = 1;
                result.child_summary = Some(summary);
                result.mark_incomplete(vec![archive_incomplete(limit)]);
                return;
            }
        };

        let extracted = match extract_archive(&data, format, self.config.max_archive_depth) {
            Ok(res) => res,
            Err(err) => {
                summary.children_seen = 1;
                summary.children_skipped = 1;
                result.child_summary = Some(summary);
                let limit = if format == ArchiveFormat::SevenZip {
                    result
                        .details
                        .push(format!("archive extraction unsupported ({format:?}): {err}"));
                    EngineId::new("archive")
                        .map_or(Limit::Io { errno: 0 }, |engine| Limit::EngineUnavailable { engine })
                } else {
                    result
                        .details
                        .push(format!("archive extraction failed ({format:?}): {err}"));
                    Limit::Io { errno: 0 }
                };
                result.mark_incomplete(vec![archive_incomplete(limit)]);
                return;
            }
        };

        for (member_name, member_bytes) in extracted.files {
            summary.children_seen = summary.children_seen.saturating_add(1);
            let mut child_obj = ScanObject::from_buffer(Arc::from(member_bytes), PathBuf::from(&member_name));
            let child_res = self.orchestrator.scan(&mut child_obj, ScanOptions::default());

            if child_res.incomplete.is_empty() {
                summary.children_finished = summary.children_finished.saturating_add(1);
            } else {
                summary.children_incomplete = summary.children_incomplete.saturating_add(1);
            }

            if child_res.threat_level != ThreatLevel::Clean || !child_res.incomplete.is_empty() {
                if result.children.len() < MAX_LISTED_CHILDREN {
                    result.children.push(ChildResult::new(
                        vec![member_name.clone()],
                        child_res.threat_level,
                        child_res.detections.clone(),
                        child_res.incomplete.clone(),
                    ));
                } else {
                    summary.children_omitted = summary.children_omitted.saturating_add(1);
                }

                let label = child_res.threat_name.as_deref().unwrap_or("finding");
                result.details.push(format!(
                    "archive member '{member_name}': {} ({label})",
                    child_res.threat_level
                ));
                result.detections.extend(child_res.detections);
                if child_res.threat_level > result.threat_level {
                    result.threat_level = child_res.threat_level;
                    result.detection_type = child_res.detection_type.or_else(|| result.detection_type.take());
                    result.threat_name = child_res.threat_name.or_else(|| result.threat_name.take());
                }
                for inc in child_res.incomplete {
                    if !archive_incompletes.contains(&inc) {
                        archive_incompletes.push(inc);
                    }
                }
            }
        }

        for skipped in &extracted.skipped {
            summary.children_seen = summary.children_seen.saturating_add(1);
            summary.children_skipped = summary.children_skipped.saturating_add(1);
            result
                .details
                .push(format!("archive member '{}' skipped: {}", skipped.name, skipped.reason));
            let limit = map_archive_skip_limit(
                &skipped.reason,
                self.config.max_archive_depth,
                ARCHIVE_MAX_ENTRIES,
                ARCHIVE_BUDGET_BYTES,
                ARCHIVE_RATIO_CAP,
            );
            let entry = archive_incomplete(limit);
            if result.children.len() < MAX_LISTED_CHILDREN {
                result.children.push(ChildResult::new(
                    vec![skipped.name.clone()],
                    ThreatLevel::Suspicious,
                    Vec::new(),
                    vec![entry.clone()],
                ));
            } else {
                summary.children_omitted = summary.children_omitted.saturating_add(1);
            }
            if !archive_incompletes.contains(&entry) {
                archive_incompletes.push(entry);
            }
        }

        result.child_summary = Some(summary);
        if !archive_incompletes.is_empty() {
            result.mark_incomplete(archive_incompletes);
        }
    }

    /// The YARA time limits for a scan of `len` bytes (design 7.2): tier 1
    /// by size, tier 2 from `timeout_per_file_ms`, whole seconds.
    pub fn scan_limits(&self, len: usize) -> ScanLimits {
        ScanLimits::for_scan(u64::try_from(len).unwrap_or(u64::MAX), self.config.timeout_per_file_ms)
    }
}

/// The detected file type of `data` and the parse result the heuristic layer scores.
///
/// A parse failure normally leaves the file unparsed. A file whose magic says Mach-O is
/// the exception: it is scored as a partial Mach-O
/// ([`prx_sd_parsers::macho::MachOInfo::unreadable`], a `StructureTruncated` finding at the
/// Suspicious floor), so a malformed header cannot make executable code look like plain
/// data (P010 E1: Incomplete is never Clean). The one Mach-O failure left unparsed is a fat
/// container that holds only other formats
/// ([`prx_sd_parsers::macho::is_foreign_fat_container`]: universal static libraries and
/// Metal libraries), which is not executable.
pub fn heuristic_input(data: &[u8]) -> (magic::FileType, prx_sd_parsers::ParsedFile) {
    let file_type = magic::detect_magic(data);
    let parsed = match prx_sd_parsers::parse(data, file_type_to_parser(file_type)) {
        Ok(parsed) => parsed,
        Err(e) if file_type == magic::FileType::MachO && !prx_sd_parsers::macho::is_foreign_fat_container(data) => {
            warn!(error = %format!("{e:#}"), "Mach-O file could not be parsed; scoring it as a partial parse");
            prx_sd_parsers::ParsedFile::MachO(prx_sd_parsers::macho::MachOInfo::unreadable())
        }
        Err(e) => {
            debug!(file_type = %file_type, error = %format!("{e:#}"), "parse failed; scoring the file as unparsed");
            prx_sd_parsers::ParsedFile::Unparsed {
                file_type: prx_sd_parsers::FileType::Unknown,
                size: data.len(),
            }
        }
    };
    (file_type, parsed)
}

/// Map our magic-based `FileType` to the parser crate's `FileType` enum.
const fn file_type_to_parser(ft: magic::FileType) -> prx_sd_parsers::FileType {
    match ft {
        magic::FileType::PE => prx_sd_parsers::FileType::PE,
        magic::FileType::ELF => prx_sd_parsers::FileType::ELF,
        magic::FileType::MachO => prx_sd_parsers::FileType::MachO,
        magic::FileType::PDF => prx_sd_parsers::FileType::PDF,
        magic::FileType::Zip => prx_sd_parsers::FileType::Zip,
        magic::FileType::Gzip => prx_sd_parsers::FileType::Gzip,
        magic::FileType::Tar => prx_sd_parsers::FileType::Tar,
        magic::FileType::Office => prx_sd_parsers::FileType::OfficeLegacy,
        magic::FileType::Script => prx_sd_parsers::FileType::Script,
        magic::FileType::SevenZip => prx_sd_parsers::FileType::SevenZip,
        magic::FileType::Unknown => prx_sd_parsers::FileType::Unknown,
    }
}

/// Build an archive-scoped [`Incomplete`] marker without panicking.
fn archive_incomplete(limit: Limit) -> Incomplete {
    match EngineId::new("archive") {
        Ok(engine) => Incomplete::Engine { engine, limit },
        Err(_) => Incomplete::Object { limit },
    }
}

/// Map a parser skip reason string to a structured [`Limit`] variant.
fn map_archive_skip_limit(reason: &str, max_depth: u32, max_entries: u32, max_bytes: u64, ratio_cap: u32) -> Limit {
    if reason.contains("max depth") {
        Limit::Depth { limit: max_depth }
    } else if reason.contains("entry limit") {
        Limit::ChildCount { limit: max_entries }
    } else if reason.contains("size limit") || reason.contains("size budget") {
        Limit::ChildBytes { limit_bytes: max_bytes }
    } else if reason.contains("decompression limit") {
        Limit::Ratio { limit: ratio_cap }
    } else {
        Limit::Io { errno: 0 }
    }
}

/// Milliseconds elapsed since `start`.
#[allow(clippy::cast_possible_truncation)] // Scan durations will never exceed u64::MAX ms
fn elapsed_ms(start: &Instant) -> u64 {
    start.elapsed().as_millis() as u64
}

#[cfg(test)]
// Test fixtures build signature databases directly; shipped code goes through prx_sd_core::open_signature_db.
#[allow(clippy::disallowed_methods)]
#[allow(clippy::indexing_slicing, clippy::expect_used, clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use crate::config::ScanConfig;
    use crate::engine::ScanEngine;
    use crate::engines::{disk_elapsed, tier2_started};
    use crate::result::{Incomplete, LevelSource, Severity, ThreatLevel};

    // ── Heuristic input for Mach-O parse failures (P010 F1) ──

    fn be32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_be_bytes());
    }

    /// A fat file with one entry per slice, each slice placed at a 4 KiB boundary.
    fn fat_file(slices: &[&[u8]]) -> Vec<u8> {
        let mut b = vec![0u8; 0x1000];
        be32(&mut b, 0, 0xCAFE_BABE);
        be32(&mut b, 4, slices.len() as u32);
        for (i, slice) in slices.iter().enumerate() {
            let offset = b.len();
            let e = 8 + 20 * i;
            be32(&mut b, e, 0x0100_000C);
            be32(&mut b, e + 8, offset as u32);
            be32(&mut b, e + 12, slice.len() as u32);
            b.extend_from_slice(slice);
            b.resize(b.len().next_multiple_of(0x1000), 0);
        }
        b
    }

    /// A thin 64-bit arm64 `MH_EXECUTE` with no load commands.
    fn thin_macho() -> Vec<u8> {
        let mut b = vec![0u8; 256];
        b[0..4].copy_from_slice(&0xFEED_FACFu32.to_le_bytes());
        b[4..8].copy_from_slice(&0x0100_000Cu32.to_le_bytes());
        b[12..16].copy_from_slice(&2u32.to_le_bytes());
        b
    }

    fn heuristic_level(data: &[u8]) -> ThreatLevel {
        let (_, parsed) = heuristic_input(data);
        let result = prx_sd_heuristic::HeuristicEngine::new().analyze(data, &parsed);
        ThreatLevel::from_score(result.score)
    }

    /// A malformed fat header (entries outside the file) is a partial Mach-O, never
    /// unparsed data, and never Clean.
    #[test]
    fn heuristic_input_malformed_fat_header_is_a_partial_macho() {
        let mut data = vec![0u8; 512];
        be32(&mut data, 0, 0xCAFE_BABE);
        be32(&mut data, 4, 3);
        for i in 0..3 {
            be32(&mut data, 8 + 20 * i + 8, 0x10_0000);
            be32(&mut data, 8 + 20 * i + 12, 0x1000);
        }
        let (file_type, parsed) = heuristic_input(&data);
        assert_eq!(file_type, magic::FileType::MachO);
        assert!(parsed.as_macho().is_some_and(|m| m.truncated), "{parsed:?}");
        assert_ne!(heuristic_level(&data), ThreatLevel::Clean);
    }

    /// A thin Mach-O magic followed by garbage is a partial Mach-O, never Clean.
    #[test]
    fn heuristic_input_unparsable_thin_macho_is_not_clean() {
        let mut data = thin_macho();
        data[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        let (_, parsed) = heuristic_input(&data);
        assert!(parsed.as_macho().is_some_and(|m| m.truncated), "{parsed:?}");
        assert_ne!(heuristic_level(&data), ThreatLevel::Clean);
    }

    /// Universal static libraries and Metal libraries hold no Mach-O image: they stay
    /// unparsed and are not flagged for failing to parse as Mach-O.
    #[test]
    fn heuristic_input_fat_container_of_other_formats_stays_unparsed() {
        let mut archive = b"!<arch>\n".to_vec();
        archive.resize(128, b' ');
        let mut metallib = b"MTLB".to_vec();
        metallib.resize(128, 0);
        for data in [fat_file(&[&archive, &archive]), fat_file(&[&metallib, &metallib])] {
            let (file_type, parsed) = heuristic_input(&data);
            assert_eq!(file_type, magic::FileType::MachO);
            assert!(parsed.as_macho().is_none(), "{parsed:?}");
            assert_eq!(heuristic_level(&data), ThreatLevel::Clean);
        }
        // One slice of unknown format beside an archive makes it malformed, not foreign.
        let data = fat_file(&[&archive, &[0xAA; 64]]);
        let (_, parsed) = heuristic_input(&data);
        assert!(parsed.as_macho().is_some_and(|m| m.truncated), "{parsed:?}");
    }

    /// A fat file with 21 entries (one real slice, 20 junk slices of unused CPU types)
    /// is parsed as Mach-O and is not Clean. Before P010 F1 it was Unknown and scanned
    /// Clean.
    #[test]
    fn heuristic_input_fat_with_21_architectures_is_macho() {
        let real = thin_macho();
        let junk = [0x55u8; 64];
        let mut slices: Vec<&[u8]> = vec![&real];
        slices.extend(std::iter::repeat_n(&junk[..], 20));
        let data = fat_file(&slices);
        let (file_type, parsed) = heuristic_input(&data);
        assert_eq!(file_type, magic::FileType::MachO);
        let macho = parsed.as_macho().expect("parsed as Mach-O");
        assert_eq!(macho.slices.len(), 1);
        assert_ne!(heuristic_level(&data), ThreatLevel::Clean);
    }

    /// The audit's MF-1 case: 45 entries, one real slice, 44 junk slices of which one
    /// is empty and one lies past the end of the file. It is parsed as Mach-O and is not
    /// Clean; before the fix one junk entry made the whole file Unknown.
    #[test]
    fn heuristic_input_fat_with_45_architectures_and_junk_entries_is_not_clean() {
        let real = thin_macho();
        let junk = [0x55u8; 64];
        let mut slices: Vec<&[u8]> = vec![&real];
        slices.extend(std::iter::repeat_n(&junk[..], 44));
        let mut data = fat_file(&slices);
        be32(&mut data, 8 + 20 + 12, 0);
        be32(&mut data, 8 + 40 + 8, 0x00FF_0000);
        let (file_type, parsed) = heuristic_input(&data);
        assert_eq!(file_type, magic::FileType::MachO);
        let macho = parsed.as_macho().expect("parsed as Mach-O");
        assert_eq!(macho.slices.len(), 1);
        assert!(macho.truncated);
        assert_ne!(heuristic_level(&data), ThreatLevel::Clean);
    }

    /// A fat64 file (`FAT_MAGIC_64`), which the parser cannot read, is a partial Mach-O
    /// and not Clean (P010 audit MF-2).
    #[test]
    fn heuristic_input_fat64_is_a_partial_macho() {
        let real = thin_macho();
        let mut data = vec![0u8; 0x1000];
        be32(&mut data, 0, 0xCAFE_BABF);
        be32(&mut data, 4, 1);
        // fat_arch_64: cputype, cpusubtype, offset (u64), size (u64), align, reserved.
        be32(&mut data, 8, 0x0100_000C);
        be32(&mut data, 8 + 12, 0x1000);
        be32(&mut data, 8 + 20, real.len() as u32);
        data.extend_from_slice(&real);
        let (file_type, parsed) = heuristic_input(&data);
        assert_eq!(file_type, magic::FileType::MachO);
        assert!(parsed.as_macho().is_some_and(|m| m.truncated), "{parsed:?}");
        assert_ne!(heuristic_level(&data), ThreatLevel::Clean);
    }

    /// End to end: the scan engine does not report a malformed fat header as Clean.
    #[test]
    fn scan_bytes_malformed_fat_header_is_not_clean() {
        let (_dir, engine) = setup_test_engine();
        let mut data = vec![0u8; 512];
        be32(&mut data, 0, 0xCAFE_BABE);
        be32(&mut data, 4, 21);
        let result = engine.scan_bytes(&data, "malformed_fat");
        assert_ne!(result.threat_level, ThreatLevel::Clean, "{result:?}");
    }

    /// Create a minimal `ScanEngine` backed by a temporary directory.
    fn setup_test_engine() -> (tempfile::TempDir, ScanEngine) {
        let dir = tempfile::tempdir().expect("temp dir");
        let sig_dir = dir.path().join("signatures");
        let yara_dir = dir.path().join("yara");
        std::fs::create_dir_all(&sig_dir).expect("create sig dir");
        std::fs::create_dir_all(&yara_dir).expect("create yara dir");

        let config = ScanConfig::default()
            .with_signatures_dir(sig_dir)
            .with_yara_rules_dir(yara_dir)
            .with_quarantine_dir(dir.path().join("quarantine"));
        let engine = ScanEngine::new(config).expect("engine init");
        (dir, engine)
    }

    #[tokio::test]
    async fn scan_file_clean_text() {
        let (dir, engine) = setup_test_engine();
        let file = dir.path().join("clean.txt");
        std::fs::write(&file, "Hello, this is a perfectly safe file.").expect("write");

        let result = engine.scan_file(&file).await.expect("scan");
        assert_eq!(result.threat_level, ThreatLevel::Clean);
        assert!(!result.is_threat());
        assert!(result.detection_type.is_none());
    }

    #[tokio::test]
    async fn scan_file_with_known_hash_returns_malicious() {
        let dir = tempfile::tempdir().expect("temp dir");
        let sig_dir = dir.path().join("signatures");
        let yara_dir = dir.path().join("yara");
        std::fs::create_dir_all(&sig_dir).expect("create sig dir");
        std::fs::create_dir_all(&yara_dir).expect("create yara dir");

        // Insert a known hash into the signature database.
        let malware_data = b"this_is_fake_malware_payload_for_testing";
        let hash = prx_sd_signatures::hash::sha256_hash(malware_data);
        let db = prx_sd_signatures::SignatureDatabase::open(&sig_dir).expect("db open");
        db.import_hashes(&[(hash, "Test.Malware.FakePayload".to_string())])
            .expect("import");
        drop(db);

        let config = ScanConfig::default()
            .with_signatures_dir(&sig_dir)
            .with_yara_rules_dir(&yara_dir)
            .with_quarantine_dir(dir.path().join("quarantine"));
        let engine = ScanEngine::new(config).expect("engine init");

        let file = dir.path().join("malware.bin");
        std::fs::write(&file, malware_data).expect("write");

        let result = engine.scan_file(&file).await.expect("scan");
        assert_eq!(result.threat_level, ThreatLevel::Malicious);
        assert!(result.is_threat());
        assert_eq!(result.detection_type, Some(DetectionType::Hash));
        assert!(
            result
                .threat_name
                .as_deref()
                .unwrap_or("")
                .contains("Test.Malware.FakePayload")
        );
    }

    #[test]
    fn scan_bytes_returns_clean_for_benign_data() {
        let (_dir, engine) = setup_test_engine();
        let result = engine.scan_bytes(b"just some normal bytes", "test_source");
        assert_eq!(result.threat_level, ThreatLevel::Clean);
        assert!(!result.is_threat());
    }

    #[test]
    fn scan_bytes_with_known_hash_returns_malicious() {
        let dir = tempfile::tempdir().expect("temp dir");
        let sig_dir = dir.path().join("signatures");
        let yara_dir = dir.path().join("yara");
        std::fs::create_dir_all(&sig_dir).expect("create sig dir");
        std::fs::create_dir_all(&yara_dir).expect("create yara dir");

        let malware_data = b"scan_bytes_malware_test_data_unique";
        let hash = prx_sd_signatures::hash::sha256_hash(malware_data);
        let db = prx_sd_signatures::SignatureDatabase::open(&sig_dir).expect("db open");
        db.import_hashes(&[(hash, "Test.Trojan.ByteScan".to_string())])
            .expect("import");
        drop(db);

        let config = ScanConfig::default()
            .with_signatures_dir(&sig_dir)
            .with_yara_rules_dir(&yara_dir)
            .with_quarantine_dir(dir.path().join("quarantine"));
        let engine = ScanEngine::new(config).expect("engine init");

        let result = engine.scan_bytes(malware_data, "in_memory_test");
        assert_eq!(result.threat_level, ThreatLevel::Malicious);
        assert!(result.is_threat());
    }

    #[test]
    fn scan_directory_with_mixed_files() {
        let (dir, engine) = setup_test_engine();

        let scan_dir = dir.path().join("scan_target");
        std::fs::create_dir_all(&scan_dir).expect("create scan dir");

        // Create several clean files.
        std::fs::write(scan_dir.join("file1.txt"), "clean content one").expect("write");
        std::fs::write(scan_dir.join("file2.txt"), "clean content two").expect("write");
        std::fs::write(scan_dir.join("file3.txt"), "clean content three").expect("write");

        let results = engine.scan_directory(&scan_dir);
        assert_eq!(results.len(), 3);
        for r in &results {
            assert_eq!(r.threat_level, ThreatLevel::Clean);
        }
    }

    #[tokio::test]
    async fn scan_file_excluded_path_returns_clean() {
        let dir = tempfile::tempdir().expect("temp dir");
        let sig_dir = dir.path().join("signatures");
        let yara_dir = dir.path().join("yara");
        std::fs::create_dir_all(&sig_dir).expect("create sig dir");
        std::fs::create_dir_all(&yara_dir).expect("create yara dir");

        let mut config = ScanConfig::default()
            .with_signatures_dir(&sig_dir)
            .with_yara_rules_dir(&yara_dir)
            .with_quarantine_dir(dir.path().join("quarantine"));
        config.exclude_paths = vec!["/excluded_dir".to_string()];
        let engine = ScanEngine::new(config).expect("engine init");

        // Create a file that matches the exclusion pattern.
        let excluded_dir = dir.path().join("excluded_dir");
        std::fs::create_dir_all(&excluded_dir).expect("create excluded dir");
        let file = excluded_dir.join("test.bin");
        std::fs::write(&file, "does not matter").expect("write");

        // The config excludes paths containing "/excluded_dir", but the actual
        // tempdir path will be something like /tmp/xxx/excluded_dir/test.bin,
        // which contains "excluded_dir" and should match.
        let result = engine.scan_file(&file).await.expect("scan");
        assert_eq!(result.threat_level, ThreatLevel::Clean);
        assert_eq!(result.details, [] as [String; 0]);
        assert_eq!(result.skipped, Some(SkipReason::UserExclusion));
    }

    #[tokio::test]
    async fn scan_file_oversized_returns_clean() {
        let dir = tempfile::tempdir().expect("temp dir");
        let sig_dir = dir.path().join("signatures");
        let yara_dir = dir.path().join("yara");
        std::fs::create_dir_all(&sig_dir).expect("create sig dir");
        std::fs::create_dir_all(&yara_dir).expect("create yara dir");

        let config = ScanConfig::default()
            .with_signatures_dir(&sig_dir)
            .with_yara_rules_dir(&yara_dir)
            .with_quarantine_dir(dir.path().join("quarantine"))
            .with_max_file_size(10); // 10 bytes max
        let engine = ScanEngine::new(config).expect("engine init");

        let file = dir.path().join("big.bin");
        std::fs::write(&file, "this content is longer than ten bytes").expect("write");

        let result = engine.scan_file(&file).await.expect("scan");
        assert_eq!(result.threat_level, ThreatLevel::Clean);
    }

    fn stamp_of(path: &Path) -> Option<FileStamp> {
        FileStamp::of(&std::fs::metadata(path).expect("metadata"))
    }

    /// Removes the after-open hook of this thread when dropped.
    struct AfterOpenGuard;

    impl AfterOpenGuard {
        fn set(f: impl FnMut() + 'static) -> Self {
            AFTER_OPEN.with(|hook| *hook.borrow_mut() = Some(Box::new(f)));
            Self
        }
    }

    impl Drop for AfterOpenGuard {
        fn drop(&mut self) {
            AFTER_OPEN.with(|hook| hook.borrow_mut().take());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn scan_file_records_stamp_of_scanned_file() {
        let (dir, engine) = setup_test_engine();
        let file = dir.path().join("scanned.txt");
        std::fs::write(&file, "inert content that is scanned").expect("write");
        let result = engine.scan_file(&file).await.expect("scan");
        assert!(result.file_stamp.is_some());
        assert_eq!(result.file_stamp, stamp_of(&file));

        // The name is swapped right after the open: the stamp is the one of
        // the descriptor that was read, never of what the name holds later.
        let read_ino = stamp_of(&file).expect("stamp").ino;
        let other = dir.path().join("other.txt");
        std::fs::write(&other, "a different file put at the name").expect("write");
        let (f, o, moved) = (file.clone(), other.clone(), dir.path().join("moved.txt"));
        let guard = AfterOpenGuard::set(move || {
            std::fs::rename(&f, &moved).expect("move scanned file away");
            std::fs::rename(&o, &f).expect("put another file at the name");
        });
        let result = engine.scan_file(&file).await.expect("scan");
        drop(guard);
        let stamp = result
            .file_stamp
            .expect("the descriptor did not change while it was read");
        assert_eq!(stamp.ino, read_ino, "stamp of the descriptor that was read");
        assert_ne!(Some(stamp), stamp_of(&file), "not of the file now at the name");
    }

    #[cfg(unix)]
    #[test]
    fn scan_directory_results_carry_stamps() {
        let (dir, engine) = setup_test_engine();
        let scan_dir = dir.path().join("scan_target");
        std::fs::create_dir_all(scan_dir.join("sub")).expect("create");
        for name in ["a.txt", "sub/b.txt"] {
            std::fs::write(scan_dir.join(name), format!("inert {name}")).expect("write");
        }
        let results = engine.scan_directory(&scan_dir);
        assert_eq!(results.len(), 2);
        for r in &results {
            assert!(r.file_stamp.is_some(), "{}", r.path.display());
            assert_eq!(r.file_stamp, stamp_of(&r.path), "{}", r.path.display());
        }
    }

    #[test]
    fn scan_bytes_has_no_stamp() {
        let (_dir, engine) = setup_test_engine();
        let result = engine.scan_bytes(b"inert in-memory data", "memory");
        assert_eq!(result.file_stamp, None);
    }

    #[cfg(unix)]
    #[test]
    fn scan_file_fifo_does_not_block() {
        let (dir, engine) = setup_test_engine();
        let fifo = dir.path().join("fifo");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("mkfifo");
        assert!(made.success());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().build().expect("runtime");
            let outcome = runtime.block_on(engine.scan_file(&fifo));
            let _ = tx.send(outcome.map_err(|e| e.to_string()));
        });
        let outcome = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("scanning a FIFO blocked (opened without O_NONBLOCK?)");
        let err = outcome.expect_err("a FIFO is not scanned");
        assert!(err.starts_with("not a regular file"), "{err}");
        drop(dir);
    }

    #[tokio::test]
    async fn scan_file_nonexistent_returns_error() {
        let (_dir, engine) = setup_test_engine();
        let result = engine.scan_file(Path::new("/tmp/nonexistent_file_abc123xyz")).await;
        assert!(result.is_err());
    }

    #[test]
    fn scan_directory_excludes_paths() {
        let dir = tempfile::tempdir().expect("temp dir");
        let sig_dir = dir.path().join("signatures");
        let yara_dir = dir.path().join("yara");
        std::fs::create_dir_all(&sig_dir).expect("create sig dir");
        std::fs::create_dir_all(&yara_dir).expect("create yara dir");

        let mut config = ScanConfig::default()
            .with_signatures_dir(&sig_dir)
            .with_yara_rules_dir(&yara_dir)
            .with_quarantine_dir(dir.path().join("quarantine"));
        config.exclude_paths = vec!["skip_me".to_string()];
        let engine = ScanEngine::new(config).expect("engine init");

        let scan_dir = dir.path().join("scandir");
        let skip_dir = scan_dir.join("skip_me");
        std::fs::create_dir_all(&skip_dir).expect("create skip dir");
        std::fs::write(scan_dir.join("included.txt"), "include").expect("write");
        std::fs::write(skip_dir.join("excluded.txt"), "exclude").expect("write");

        let results = engine.scan_directory(&scan_dir);
        // Only the included file should be scanned.
        assert_eq!(results.len(), 1);
        assert!(results[0].path.to_string_lossy().contains("included.txt"));
    }

    #[test]
    fn scan_directory_respects_max_file_size() {
        let dir = tempfile::tempdir().expect("temp dir");
        let sig_dir = dir.path().join("signatures");
        let yara_dir = dir.path().join("yara");
        std::fs::create_dir_all(&sig_dir).expect("create sig dir");
        std::fs::create_dir_all(&yara_dir).expect("create yara dir");

        let config = ScanConfig::default()
            .with_signatures_dir(&sig_dir)
            .with_yara_rules_dir(&yara_dir)
            .with_quarantine_dir(dir.path().join("quarantine"))
            .with_max_file_size(5); // Very small limit
        let engine = ScanEngine::new(config).expect("engine init");

        let scan_dir = dir.path().join("scan_target");
        std::fs::create_dir_all(&scan_dir).expect("create scan dir");
        std::fs::write(scan_dir.join("small.txt"), "hi").expect("write"); // 2 bytes, under limit
        std::fs::write(scan_dir.join("big.txt"), "this is way too long").expect("write"); // over limit

        let (results, plan) = engine.scan_directory_counted(&scan_dir);
        // The oversized file is counted as skipped, not returned as Clean.
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].threat_level, ThreatLevel::Clean);
        assert!(results[0].skipped.is_none());
        assert_eq!(plan.files, 1);
        assert_eq!(plan.skipped_too_large, 1);
    }

    /// Engine with the given exclusions and thread count, plus a directory
    /// `tree` holding `n` files in nested subdirectories.
    fn hook_fixture(excludes: &[&str], threads: usize, n: usize) -> (tempfile::TempDir, ScanEngine, PathBuf) {
        let dir = tempfile::tempdir().expect("temp dir");
        let sig_dir = dir.path().join("signatures");
        let yara_dir = dir.path().join("yara");
        std::fs::create_dir_all(&sig_dir).expect("create sig dir");
        std::fs::create_dir_all(&yara_dir).expect("create yara dir");
        let mut config = ScanConfig::default()
            .with_signatures_dir(&sig_dir)
            .with_yara_rules_dir(&yara_dir)
            .with_quarantine_dir(dir.path().join("quarantine"))
            .with_scan_threads(threads);
        config.exclude_paths = excludes.iter().map(ToString::to_string).collect();
        let engine = ScanEngine::new(config).expect("engine init");
        let tree = dir.path().join("tree");
        for i in 0..n {
            let sub = tree.join(format!("d{}", i % 4)).join(format!("e{}", i % 3));
            std::fs::create_dir_all(&sub).expect("create subdir");
            std::fs::write(sub.join(format!("f{i}.txt")), format!("clean file {i}")).expect("write");
        }
        (dir, engine, tree)
    }

    /// Run the hook and collect (planned, sink calls by index).
    fn run_hook(
        engine: &ScanEngine,
        root: &Path,
        max_depth: Option<usize>,
        cancel: &AtomicBool,
        cancel_after_first: bool,
    ) -> (Option<usize>, Vec<(usize, PathBuf, bool)>) {
        let planned = std::cell::Cell::new(None);
        let (tx, rx) = std::sync::mpsc::channel();
        engine.scan_directory_with(
            root,
            max_depth,
            cancel,
            |plan: WalkPlan| planned.set(Some(plan.files)),
            |file| {
                if cancel_after_first {
                    cancel.store(true, Ordering::SeqCst);
                }
                tx.send((file.index, file.path.to_path_buf(), file.outcome.is_ok()))
                    .expect("send");
            },
        );
        drop(tx);
        (planned.get(), rx.into_iter().collect())
    }

    #[test]
    fn hook_planned_count_equals_walked_files() {
        let (_dir, engine, tree) = hook_fixture(&[], 4, 37);
        let never = AtomicBool::new(false);
        let (planned, calls) = run_hook(&engine, &tree, None, &never, false);
        assert_eq!(planned, Some(37));
        assert_eq!(calls.len(), 37);
        let mut indices: Vec<usize> = calls.iter().map(|c| c.0).collect();
        indices.sort_unstable();
        assert_eq!(indices, (0..37).collect::<Vec<_>>());
        assert!(calls.iter().all(|c| c.2));
        // The wrapper sees the same files.
        assert_eq!(engine.scan_directory(&tree).len(), 37);
    }

    #[test]
    fn hook_respects_exclusions() {
        let (_dir, engine, tree) = hook_fixture(&["/d1/", "f7.txt"], 2, 40);
        let never = AtomicBool::new(false);
        let (planned, calls) = run_hook(&engine, &tree, None, &never, false);
        // d1 holds files 1, 5, 9, ... (10 of 40); f7.txt sits in d3.
        assert_eq!(planned, Some(29));
        assert_eq!(calls.len(), 29);
        for (_, path, _) in &calls {
            let s = path.to_string_lossy();
            assert!(
                !s.contains("/d1/") && !s.ends_with("f7.txt"),
                "excluded file scanned: {s}"
            );
        }
    }

    #[test]
    fn hook_cancellation_stops_early() {
        let (_dir, engine, tree) = hook_fixture(&[], 1, 50);
        let cancel = AtomicBool::new(false);
        let (planned, calls) = run_hook(&engine, &tree, None, &cancel, true);
        assert_eq!(planned, Some(50));
        // One pool thread: the flag set by the first file stops the rest.
        assert_eq!(calls.len(), 1);

        // Cancelled before the walk: nothing planned, nothing scanned.
        let cancelled = AtomicBool::new(true);
        let (planned, calls) = run_hook(&engine, &tree, None, &cancelled, false);
        assert_eq!(planned, Some(0));
        assert_eq!(calls.len(), 0);
    }

    #[test]
    fn hook_max_depth_and_single_file_root() {
        let (_dir, engine, tree) = hook_fixture(&[], 2, 12);
        std::fs::write(tree.join("top.txt"), "top level").expect("write");
        let never = AtomicBool::new(false);
        let (planned, calls) = run_hook(&engine, &tree, Some(1), &never, false);
        assert_eq!(planned, Some(1));
        assert_eq!(calls.len(), 1);

        let (planned, calls) = run_hook(&engine, &tree.join("top.txt"), None, &never, false);
        assert_eq!(planned, Some(1));
        assert_eq!(calls.first().map(|c| c.1.clone()), Some(tree.join("top.txt")));
    }

    #[test]
    fn hook_reports_vanished_file_as_error() {
        let (_dir, engine, tree) = hook_fixture(&[], 1, 3);
        let victim = tree.join("d0").join("e0").join("f0.txt");
        let never = AtomicBool::new(false);
        let errors = std::sync::atomic::AtomicUsize::new(0);
        let calls = std::sync::atomic::AtomicUsize::new(0);
        engine.scan_directory_with(
            &tree,
            None,
            &never,
            // Remove a file between the walk and its scan.
            |_| std::fs::remove_file(&victim).expect("remove"),
            |f| {
                calls.fetch_add(1, Ordering::SeqCst);
                if f.outcome.is_err() {
                    assert_eq!(f.path, victim.as_path());
                    errors.fetch_add(1, Ordering::SeqCst);
                }
            },
        );
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(errors.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn scan_directory_keeps_walk_order() {
        let (_dir, engine, tree) = hook_fixture(&[], 8, 60);
        let walked: Vec<PathBuf> = WalkDir::new(&tree)
            .follow_links(false)
            .into_iter()
            .filter_map(std::result::Result::ok)
            .filter(|e| e.file_type().is_file())
            .map(|e| e.path().to_path_buf())
            .collect();
        let scanned: Vec<PathBuf> = engine.scan_directory(&tree).into_iter().map(|r| r.path).collect();
        assert_eq!(scanned, walked);
    }

    /// Engine whose YARA directory holds `files` (relative path, content).
    fn engine_with_rules(files: &[(&str, &str)]) -> (tempfile::TempDir, ScanEngine) {
        let dir = tempfile::tempdir().expect("temp dir");
        let sig_dir = dir.path().join("signatures");
        let yara_dir = dir.path().join("yara");
        std::fs::create_dir_all(&sig_dir).expect("create sig dir");
        for (rel, content) in files {
            let path = yara_dir.join(rel);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("create rule dir");
            std::fs::write(path, content).expect("write rule");
        }
        std::fs::create_dir_all(&yara_dir).expect("create yara dir");
        let config = ScanConfig::default()
            .with_signatures_dir(sig_dir)
            .with_yara_rules_dir(yara_dir)
            .with_quarantine_dir(dir.path().join("quarantine"));
        (dir, ScanEngine::new(config).expect("engine init"))
    }

    /// The slow regex shape of design 2.1, inert: it matches shell text
    /// writing a cgroup `release_agent`; the buffer holds only that word.
    const SLOW_RULE: &str =
        r"rule Slow_Release_Agent { strings: $r = /echo\s[^\n]{0,120}>\s*[^\s]*release_agent/ condition: $r }";

    const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    /// 2 MiB of `>release_agent`: far beyond a 2 s limit for [`SLOW_RULE`].
    fn slow_buffer() -> Vec<u8> {
        b">release_agent".repeat(2 * 1024 * 1024 / 14)
    }

    /// The built-in rules plus [`SLOW_RULE`] on disk, with
    /// `timeout_per_file_ms: 2000` (tier 2 limit 2 s).
    fn slow_rule_engine() -> (tempfile::TempDir, ScanEngine) {
        let (dir, engine) = engine_with_rules(&[("slow/slow.yar", SLOW_RULE)]);
        let config = engine.config.with_timeout(2000);
        (dir, ScanEngine::new(config).expect("engine init"))
    }

    fn disk_time_limit(limit_ms: u64) -> Incomplete {
        Incomplete::YaraTimeLimit {
            tier: prx_sd_signatures::yara::RuleTier::Disk,
            limit_ms,
        }
    }

    #[test]
    fn timed_out_clean_file_is_suspicious_and_incomplete() {
        let (_dir, engine) = slow_rule_engine();
        let start = Instant::now();
        let r = engine.scan_bytes(&slow_buffer(), "slow.txt");
        assert!(
            start.elapsed() < std::time::Duration::from_secs(10),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(r.incomplete, [disk_time_limit(2000)], "{r:#?}");
        assert_eq!(r.threat_level, ThreatLevel::Suspicious);
        assert_eq!(
            r.threat_name.as_deref(),
            Some(crate::result::INCOMPLETE_TIME_LIMIT_NAME)
        );
        assert_eq!(r.detection_type, Some(DetectionType::YaraRule));
        assert!(
            r.details
                .iter()
                .any(|d| d == "YARA scan incomplete (disk): time limit of 2 s reached")
        );
        assert!(
            r.detections
                .iter()
                .any(|d| d.level_source == LevelSource::ScanLimit && d.severity == Severity::Medium)
        );
        assert!(!r.permits_automatic_action());
    }

    #[test]
    fn builtin_malicious_survives_tier2_timeout() {
        let (_dir, engine) = slow_rule_engine();
        let mut data = EICAR.to_vec();
        data.extend_from_slice(&slow_buffer());
        let r = engine.scan_bytes(&data, "eicar_slow.txt");
        assert_eq!(r.incomplete, [disk_time_limit(2000)], "{r:#?}");
        assert_eq!(r.threat_level, ThreatLevel::Malicious);
        assert!(
            r.threat_name
                .as_deref()
                .is_some_and(|n| n.starts_with("EICAR_Test_File")),
            "{r:#?}"
        );
        assert!(r.permits_automatic_action(), "the built-in verdict still acts");
    }

    #[test]
    fn fast_file_under_limits_is_complete() {
        let (_dir, engine) = slow_rule_engine();
        let r = engine.scan_bytes(b"plain inert text", "plain.txt");
        assert_eq!(r.incomplete, Vec::new());
        assert_eq!(r.threat_level, ThreatLevel::Clean);
    }

    #[test]
    fn tier2_start_is_measured_back_from_the_disk_scan() {
        // Audit F2 (2c): the self-match budget counts from when tier 2
        // started, not from when the whole scan returned.
        let (_dir, engine) = slow_rule_engine();
        let data = slow_buffer();
        let scan = engine.yara.scan(&data, &engine.scan_limits(data.len()));
        let returned = Instant::now();
        let elapsed = disk_elapsed(&scan).expect("disk tier");
        assert!(elapsed >= std::time::Duration::from_millis(500), "{elapsed:?}");
        assert_eq!(returned.duration_since(tier2_started(Some(elapsed), returned)), elapsed);
        assert_eq!(tier2_started(None, returned), returned);
    }

    #[test]
    fn limit_is_whole_seconds_at_least_two() {
        let (_dir, engine) = setup_test_engine();
        let secs = std::time::Duration::from_secs;
        for (ms, disk) in [
            (0, 2),
            (100, 2),
            (1500, 2),
            (2000, 2),
            (2001, 3),
            (30_000, 30),
            (600_000, 600),
        ] {
            let engine = ScanEngine::new(engine.config.clone().with_timeout(ms)).expect("engine init");
            let limits = engine.scan_limits(1024);
            assert_eq!(limits.disk, Some(secs(disk)), "timeout_per_file_ms {ms}");
            assert_eq!(limits.builtin, Some(secs(5)));
        }
        // Tier 1 grows with the size, whatever tier 2's limit (audit N6).
        let engine = ScanEngine::new(engine.config.with_timeout(2000)).expect("engine init");
        let limits = engine.scan_limits(40 * 1024 * 1024);
        assert_eq!((limits.builtin, limits.disk), (Some(secs(20)), Some(secs(2))));
    }

    fn rule(name: &str, severity: Option<&str>, marker: &str) -> String {
        let meta = severity.map_or_else(String::new, |s| format!("meta: severity = \"{s}\""));
        format!("rule {name} {{ {meta} strings: $m = \"{marker}\" condition: $m }}\n")
    }

    fn levelled_rules() -> String {
        [
            rule("R_info", Some("info"), "MARK_INFO"),
            rule("R_low", Some("low"), "MARK_LOW"),
            rule("R_medium", Some("medium"), "MARK_MEDIUM"),
            rule("R_high", Some("high"), "MARK_HIGH"),
            rule("R_critical", Some("critical"), "MARK_CRITICAL"),
        ]
        .concat()
    }

    #[test]
    fn info_rule_match_leaves_file_clean_with_observation() {
        let rules = levelled_rules();
        let (_dir, engine) = engine_with_rules(&[("packer/levels.yar", &rules)]);
        let r = engine.scan_bytes(b"..MARK_INFO..", "info_only");
        assert_eq!(r.threat_level, ThreatLevel::Clean);
        assert!(!r.is_threat());
        assert!(!r.permits_automatic_action());
        assert_eq!(r.detection_type, None);
        assert_eq!(r.threat_name, None);
        assert_eq!(r.details, ["yara rule: R_info (info)"]);
        assert_eq!(r.detections.len(), 1);
        let d = &r.detections[0];
        assert_eq!(d.severity, Severity::Info);
        assert_eq!(d.level_source, LevelSource::RuleSeverity);
        assert_eq!(d.source.as_deref(), Some("builtin"));
        assert_eq!(d.namespace.as_deref(), Some("packer/levels"));
        assert!(!d.capped);
    }

    #[test]
    fn low_and_medium_rule_matches_are_suspicious() {
        let rules = levelled_rules();
        let (_dir, engine) = engine_with_rules(&[("malware/levels.yar", &rules)]);
        for (data, name) in [(&b"MARK_LOW"[..], "R_low"), (b"MARK_MEDIUM", "R_medium")] {
            let r = engine.scan_bytes(data, name);
            assert_eq!(r.threat_level, ThreatLevel::Suspicious, "{name}");
            assert_eq!(r.detection_type, Some(DetectionType::YaraRule));
            assert_eq!(r.threat_name.as_deref(), Some(name));
            assert!(!r.permits_automatic_action());
        }
        // Three suspicious matches do not add up to Malicious.
        let r = engine.scan_bytes(b"MARK_LOW MARK_MEDIUM MARK_INFO", "several");
        assert_eq!(r.threat_level, ThreatLevel::Suspicious);
        assert_eq!(r.detections.len(), 3);
    }

    #[test]
    fn high_and_critical_rule_matches_are_malicious() {
        let rules = levelled_rules();
        let (_dir, engine) = engine_with_rules(&[("malware/levels.yar", &rules)]);
        for (data, name) in [(&b"MARK_HIGH"[..], "R_high"), (b"MARK_CRITICAL", "R_critical")] {
            let r = engine.scan_bytes(data, name);
            assert_eq!(r.threat_level, ThreatLevel::Malicious, "{name}");
            assert_eq!(r.threat_name.as_deref(), Some(name));
            assert!(r.permits_automatic_action());
        }
    }

    #[test]
    fn threat_name_comes_from_highest_severity_match() {
        let rules = levelled_rules();
        let (_dir, engine) = engine_with_rules(&[("malware/levels.yar", &rules)]);
        // YARA-X reports rules in declaration order: R_info comes first.
        let r = engine.scan_bytes(b"MARK_INFO MARK_LOW MARK_CRITICAL MARK_MEDIUM", "mixed");
        assert_eq!(r.threat_level, ThreatLevel::Malicious);
        assert_eq!(r.threat_name.as_deref(), Some("R_critical"));
        assert_eq!(
            r.details,
            [
                "yara rule: R_critical (critical)",
                "yara rule: R_medium (medium)",
                "yara rule: R_low (low)",
                "yara rule: R_info (info)",
            ]
        );
        let severities: Vec<Severity> = r.detections.iter().map(|d| d.severity).collect();
        assert_eq!(
            severities,
            [Severity::Critical, Severity::Medium, Severity::Low, Severity::Info]
        );
    }

    #[test]
    fn rule_without_meta_in_unknown_source_is_suspicious() {
        let plain = rule("R_plain", None, "MARK_PLAIN");
        let (_dir, engine) = engine_with_rules(&[
            ("some-feed/plain.yar", &plain),
            ("top_level.yar", &rule("R_top", None, "MARK_TOP")),
        ]);
        for (data, source) in [(&b"MARK_PLAIN"[..], "some-feed"), (b"MARK_TOP", "local")] {
            let r = engine.scan_bytes(data, source);
            assert_eq!(r.threat_level, ThreatLevel::Suspicious, "{source}");
            assert_eq!(r.detections[0].level_source, LevelSource::SourceDefault);
            assert_eq!(r.detections[0].severity, Severity::Medium);
            assert_eq!(r.detections[0].source.as_deref(), Some(source));
        }
    }

    #[test]
    fn user_override_in_config_lowers_and_is_marked() {
        let rules = levelled_rules();
        let dir = tempfile::tempdir().expect("temp dir");
        let yara_dir = dir.path().join("yara").join("malware");
        std::fs::create_dir_all(&yara_dir).expect("create");
        std::fs::write(yara_dir.join("levels.yar"), rules).expect("write");
        let (levels, warnings) =
            crate::YaraLevels::from_config_value(&serde_json::json!({ "rules": { "R_critical": "info" } }));
        assert_eq!(warnings.len(), 0);
        let mut config = ScanConfig::default()
            .with_signatures_dir(dir.path().join("signatures"))
            .with_yara_rules_dir(dir.path().join("yara"))
            .with_quarantine_dir(dir.path().join("quarantine"));
        config.yara_levels = levels;
        let engine = ScanEngine::new(config).expect("engine");
        let r = engine.scan_bytes(b"MARK_CRITICAL", "overridden");
        assert_eq!(r.threat_level, ThreatLevel::Clean);
        assert_eq!(r.detections[0].level_source, LevelSource::UserOverride);
        assert_eq!(r.details, ["yara rule: R_critical (info)"]);
    }

    #[test]
    fn info_observation_is_kept_next_to_a_heuristic_or_hash_result() {
        let rules = levelled_rules();
        let (dir, engine) = engine_with_rules(&[("packer/levels.yar", &rules)]);
        // A hash hit no longer stops the other engines (P010 E0-D1): the
        // hash detection names the result, the YARA observation follows.
        let data = b"hash-hit MARK_INFO payload";
        let db = engine.signatures.as_database().expect("database opened");
        db.import_hashes(&[(prx_sd_signatures::hash::sha256_hash(data), "Test.Hash".to_string())])
            .expect("import");
        let r = engine.scan_bytes(data, "hash");
        assert_eq!(r.threat_level, ThreatLevel::Malicious);
        assert_eq!(r.detection_type, Some(DetectionType::Hash));
        assert_eq!(r.threat_name.as_deref(), Some("Test.Hash"));
        assert_eq!(r.detections.len(), 2);
        assert_eq!(r.detections[0].level_source, LevelSource::HashMatch);
        assert_eq!(r.detections[0].severity, Severity::High);
        assert_eq!(r.detections[1].name, "R_info");
        assert_eq!(r.detections[1].severity, Severity::Info);
        assert_eq!(r.details, ["hash match: Test.Hash", "yara rule: R_info (info)"]);
        drop(dir);
    }

    #[test]
    fn elapsed_ms_returns_nonzero_after_delay() {
        let start = Instant::now();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let ms = elapsed_ms(&start);
        assert!(ms >= 1, "expected at least 1ms elapsed, got {ms}");
    }

    // ── Archive scanning & incomplete coverage tests ──

    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                if crc & 1 != 0 {
                    crc = (crc >> 1) ^ 0xEDB8_8320;
                } else {
                    crc >>= 1;
                }
            }
        }
        !crc
    }

    /// Build a minimal valid stored-method ZIP archive in memory.
    fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for &(name, data) in entries {
            let offset = out.len() as u32;
            let name_bytes = name.as_bytes();
            let crc = crc32(data);
            let len = data.len() as u32;

            // Local file header
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // method = store
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(data);

            // Central directory header
            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&20u16.to_le_bytes()); // version made by
            central.extend_from_slice(&20u16.to_le_bytes()); // version needed
            central.extend_from_slice(&0u16.to_le_bytes()); // flags
            central.extend_from_slice(&0u16.to_le_bytes()); // method = store
            central.extend_from_slice(&0u16.to_le_bytes()); // mod time
            central.extend_from_slice(&0u16.to_le_bytes()); // mod date
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&len.to_le_bytes());
            central.extend_from_slice(&len.to_le_bytes());
            central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes()); // extra len
            central.extend_from_slice(&0u16.to_le_bytes()); // comment len
            central.extend_from_slice(&0u16.to_le_bytes()); // disk number
            central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(name_bytes);
        }

        let cd_offset = out.len() as u32;
        let cd_size = central.len() as u32;
        let count = entries.len() as u16;
        out.extend_from_slice(&central);

        // End of central directory record
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&count.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn clean_zip_archive_is_clean_with_complete_child_summary() {
        let (_dir, engine) = engine_with_rules(&[]);
        let zip = build_stored_zip(&[("notes.txt", b"harmless archive text")]);
        let r = engine.scan_bytes(&zip, "clean.zip");
        assert_eq!(r.threat_level, ThreatLevel::Clean);
        assert_eq!(r.incomplete, Vec::<Incomplete>::new());
        let summary = r.child_summary.expect("archive child_summary");
        assert_eq!(summary.children_seen, 1);
        assert_eq!(summary.children_finished, 1);
        assert_eq!(summary.children_skipped, 0);
        assert_eq!(summary.children_incomplete, 0);
    }

    #[test]
    fn zip_containing_eicar_is_detected_as_malicious() {
        let (_dir, engine) = engine_with_rules(&[]);
        let eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let zip = build_stored_zip(&[("nested/eicar.com", eicar)]);
        let r = engine.scan_bytes(&zip, "eicar.zip");
        assert_eq!(r.threat_level, ThreatLevel::Malicious);
        assert_eq!(r.incomplete, Vec::<Incomplete>::new());
        assert_eq!(r.children.len(), 1);
        assert_eq!(r.children[0].lineage, vec!["nested/eicar.com"]);
        assert_eq!(r.children[0].threat_level, ThreatLevel::Malicious);
        assert!(r.permits_automatic_action());
    }

    #[test]
    fn truncated_zip_marks_incomplete_and_never_reports_clean() {
        let (_dir, engine) = engine_with_rules(&[]);
        let valid = build_stored_zip(&[("readme.txt", b"hello world")]);
        let truncated = &valid[..16];
        let r = engine.scan_bytes(truncated, "truncated.zip");
        assert_eq!(r.threat_level, ThreatLevel::Suspicious);
        assert_ne!(r.incomplete, Vec::<Incomplete>::new());
        assert!(!r.permits_automatic_action());
        let summary = r.child_summary.expect("child_summary");
        assert_eq!(summary.children_skipped, 1);
    }

    #[test]
    fn depth_exceeded_nested_zip_marks_incomplete_depth() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut config = ScanConfig::default()
            .with_signatures_dir(dir.path().join("signatures"))
            .with_yara_rules_dir(dir.path().join("yara"))
            .with_quarantine_dir(dir.path().join("quarantine"));
        config.max_archive_depth = 1;
        let engine = ScanEngine::new(config).expect("engine");

        let inner = build_stored_zip(&[("deep.txt", b"harmless leaf")]);
        let outer = build_stored_zip(&[("inner.zip", &inner)]);
        let r = engine.scan_bytes(&outer, "nested.zip");
        assert_eq!(r.threat_level, ThreatLevel::Suspicious);
        assert!(
            r.incomplete.iter().any(|inc| matches!(
                inc,
                Incomplete::Engine {
                    limit: Limit::Depth { .. },
                    ..
                }
            )),
            "expected Limit::Depth in {:?}",
            r.incomplete
        );
        let summary = r.child_summary.expect("child_summary");
        assert!(summary.children_skipped >= 1, "{summary:?}");
    }

    #[test]
    fn unsupported_7z_archive_marks_incomplete_and_never_clean() {
        let (_dir, engine) = engine_with_rules(&[]);
        let synthetic_7z = b"7z\xBC\xAF\x27\x1C\x00\x04synthetic-header-only";
        let r = engine.scan_bytes(synthetic_7z, "archive.7z");
        assert_eq!(r.threat_level, ThreatLevel::Suspicious);
        assert!(
            r.incomplete.iter().any(|inc| matches!(
                inc,
                Incomplete::Engine {
                    limit: Limit::EngineUnavailable { .. },
                    ..
                }
            )),
            "expected EngineUnavailable in {:?}",
            r.incomplete
        );
        assert!(!r.permits_automatic_action());
    }
}
