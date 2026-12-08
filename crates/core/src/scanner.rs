use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io::Read as _;
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use anyhow::{Context, Result};
use prx_sd_safefs::FileStamp;
use prx_sd_signatures::{ScanLimits, YaraScanStatus};
use rayon::prelude::*;
use tracing::{debug, error, warn};
use walkdir::WalkDir;

use crate::engine::ScanEngine;
use crate::magic;
use crate::result::{
    Detection, DetectionType, Incomplete, LevelSource, SELF_MATCH_DETAIL, ScanResult, Severity, SkipReason, ThreatLevel,
};
use crate::selfmatch;
use crate::virustotal::VtVerdict;
use crate::yara_levels;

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
}

/// What [`read_for_scan`] got from one file.
enum FileRead {
    /// Larger than `max_file_size`, at the open or while it was read: not
    /// scanned.
    Oversized { size: u64 },
    /// The whole content.
    Data(Vec<u8>),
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
    /// Called by [`read_for_scan`] right after the open, on this thread.
    static AFTER_OPEN: std::cell::RefCell<Option<Box<dyn FnMut()>>> = std::cell::RefCell::new(None);
}

/// Open `path` once and read it from that descriptor (P002 batch 1e design
/// 14.2 item 2): the descriptor must be a regular file, the size limit is
/// checked on its metadata, at most `max_file_size + 1` bytes are read, and
/// the stamp is taken from the same descriptor before and after the read.
/// The stamp is `None` when the file changed while it was read.
fn read_for_scan(path: &Path, max_file_size: u64) -> Result<(FileRead, Option<FileStamp>)> {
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
    let before = FileStamp::of(&metadata);
    let read = if metadata.len() > max_file_size {
        FileRead::Oversized { size: metadata.len() }
    } else {
        let mut data = Vec::with_capacity(usize::try_from(metadata.len()).unwrap_or(0));
        (&file)
            .take(max_file_size.saturating_add(1))
            .read_to_end(&mut data)
            .with_context(|| format!("cannot read {}", path.display()))?;
        if data.len() as u64 > max_file_size {
            FileRead::Oversized {
                size: data.len() as u64,
            }
        } else {
            FileRead::Data(data)
        }
    };
    let after = file.metadata().ok().and_then(|m| FileStamp::of(&m));
    let stamp = FileStamp::stable(before, after);
    if stamp.is_none() && before.is_some() {
        debug!(path = ?path, "file changed while it was scanned; no identity recorded for it");
    }
    Ok((read, stamp))
}

impl ScanEngine {
    /// Scan a single file through the full detection pipeline.
    ///
    /// Pipeline order:
    /// 1. Open the file once, check size limits and read it from that
    ///    descriptor, recording its stamp ([`ScanResult::file_stamp`])
    /// 2. Hash lookup (fast-path: known malware => early return)
    /// 3. Magic-byte file-type detection
    /// 4. Format-specific parsing via `prx_sd_parsers`
    /// 5. Parallel YARA rule matching + heuristic scoring
    /// 6. Aggregate results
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

        let (read, file_stamp) = read_for_scan(&path, self.config.max_file_size)?;
        let data = match read {
            FileRead::Oversized { size } => {
                debug!(
                    path = %path.display(),
                    size,
                    limit = self.config.max_file_size,
                    "skipping oversized file"
                );
                let mut result = self.too_large(&path);
                result.scan_time_ms = elapsed_ms(&start);
                result.file_stamp = file_stamp;
                return Ok(result);
            }
            FileRead::Data(data) => data,
        };

        let mut result = self.scan_data_inner(&data, &path, &start)?;

        // If no local detection and VT is configured, try cloud lookup.
        if result.threat_level == ThreatLevel::Clean
            && let Some(vt) = &self.vt_client
        {
            let hash_bytes = prx_sd_signatures::hash::sha256_hash(&data);
            let sha256_hex = hash_bytes.iter().fold(String::with_capacity(64), |mut acc, b| {
                let _ = write!(acc, "{b:02x}");
                acc
            });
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
                    let mut vt_result = ScanResult::detected(
                        &path,
                        ThreatLevel::Malicious,
                        DetectionType::Hash,
                        vt_name,
                        vec![format!(
                            "VirusTotal: {detections}/{total} engines detected as {threat_name}"
                        )],
                        elapsed_ms(&start),
                    );
                    // Keep the informational observations of the local scan.
                    let mut details = std::mem::take(&mut result.details);
                    details.append(&mut vt_result.details);
                    vt_result.details = details;
                    let mut found = std::mem::take(&mut result.detections);
                    found.push(vt_detection);
                    vt_result.detections = found;
                    result = vt_result;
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

        result.file_stamp = file_stamp;
        result.report_only = self.report_only();
        Ok(result)
    }

    /// Scan a raw byte buffer (used by the real-time file monitor).
    ///
    /// `source` is an arbitrary label recorded in the result path field.
    pub fn scan_bytes(&self, data: &[u8], source: &str) -> ScanResult {
        let start = Instant::now();
        let path = Path::new(source).to_path_buf();

        match self.scan_data_inner(data, &path, &start) {
            Ok(result) => result,
            Err(err) => {
                error!(source = source, error = %err, "scan_bytes failed");
                let mut r = ScanResult::clean(&path, elapsed_ms(&start));
                r.details.push(format!("scan error: {err}"));
                r
            }
        }
    }

    /// Recursively scan every file under `dir`, returning results for all files
    /// (including clean ones).
    ///
    /// Uses `walkdir` for traversal and `rayon` for parallel scanning. A thin
    /// wrapper over [`ScanEngine::scan_directory_with`]: results come back in
    /// walk order, and a file that fails to scan yields a clean result whose
    /// details start with `scan error:`. Skipped files are not returned (see
    /// [`ScanEngine::scan_directory_counted`]).
    pub fn scan_directory(&self, dir: &Path) -> Vec<ScanResult> {
        self.scan_directory_counted(dir).0
    }

    /// [`ScanEngine::scan_directory`], with the walk's counts of scanned and
    /// skipped files.
    pub fn scan_directory_counted(&self, dir: &Path) -> (Vec<ScanResult>, WalkPlan) {
        let slots: OnceLock<Vec<OnceLock<ScanResult>>> = OnceLock::new();
        let never = AtomicBool::new(false);
        let mut walk_plan = WalkPlan::default();
        self.scan_directory_with(
            dir,
            None,
            &never,
            |plan| {
                walk_plan = plan;
                let _ = slots.set((0..plan.files).map(|_| OnceLock::new()).collect());
            },
            |file| {
                let result = match file.outcome {
                    Ok(result) => result,
                    Err(err) => {
                        let mut r = ScanResult::clean(file.path, file.elapsed_ms);
                        r.details.push(format!("scan error: {err}"));
                        r
                    }
                };
                if let Some(slot) = slots.get().and_then(|s| s.get(file.index)) {
                    let _ = slot.set(result);
                }
            },
        );
        let results = slots
            .into_inner()
            .unwrap_or_default()
            .into_iter()
            .filter_map(OnceLock::into_inner)
            .collect();
        (results, walk_plan)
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
        let (entries, plan) = self.plan_walk(root, max_depth, cancel);
        debug!(count = entries.len(), ?plan, dir = %root.display(), "scanning directory");
        on_planned(plan);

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

    /// The walk of [`ScanEngine::scan_directory_with`]: the files to scan,
    /// in walk order, and the plan with the skips.
    fn plan_walk(
        &self,
        root: &Path,
        max_depth: Option<usize>,
        cancel: &AtomicBool,
    ) -> (Vec<walkdir::DirEntry>, WalkPlan) {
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
        for entry in walker
            .into_iter()
            .take_while(|_| !cancel.load(Ordering::Relaxed))
            .filter_map(std::result::Result::ok)
        {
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
        (entries, plan)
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
    fn scan_file_sync(&self, path: &Path) -> Result<ScanResult> {
        let start = Instant::now();

        let (read, file_stamp) = read_for_scan(path, self.config.max_file_size)?;
        let mut result = match read {
            FileRead::Oversized { .. } => {
                let mut result = self.too_large(path);
                result.scan_time_ms = elapsed_ms(&start);
                result
            }
            FileRead::Data(data) => self.scan_data_inner(&data, path, &start)?,
        };
        result.file_stamp = file_stamp;
        Ok(result)
    }

    /// The classified YARA layer of `scan` with the self-match cap of
    /// design 4.7 (amendment N10). The cap is decided per tier, then a disk
    /// match with the (source, rule) of a built-in match is dropped only
    /// when that built-in match was not capped, so a capped built-in rule
    /// never hides a disk detection. The self-match check runs within
    /// `budget` (design 4.7 step 3, 15.1). Returns the outcome, whether a
    /// detection was lowered, and the masked re-scans run with their time.
    fn yara_outcome(
        &self,
        scan: &prx_sd_signatures::yara::YaraScan,
        data: &[u8],
        budget: &selfmatch::CheckBudget,
    ) -> (yara_levels::YaraOutcome, bool, RescanCost) {
        use prx_sd_signatures::yara::RuleTier;
        let scan_complete = scan.tiers.iter().all(|t| t.status == YaraScanStatus::Complete);
        let mut capped: HashSet<(RuleTier, selfmatch::RuleKey)> = HashSet::new();
        let mut rescans = RescanCost::default();
        let mut definitions = selfmatch::DefinitionCache::default();
        let mut classified = Vec::new();
        for tier in &scan.tiers {
            let detections: Vec<(&prx_sd_signatures::YaraMatch, Detection)> = tier
                .matches
                .iter()
                .map(|m| (m, self.level_policy.detection(m)))
                .collect();
            let candidates: Vec<&prx_sd_signatures::YaraMatch> = detections
                .iter()
                .filter(|(_, d)| d.severity > Severity::Medium)
                .map(|(m, _)| *m)
                .collect();
            if !candidates.is_empty() {
                let check = selfmatch::self_matches(
                    &self.yara,
                    tier.tier,
                    data,
                    &candidates,
                    scan_complete,
                    budget,
                    &mut definitions,
                );
                rescans.count += check.rescans;
                rescans.time += check.rescan_time;
                capped.extend(check.found.into_iter().map(|key| (tier.tier, key)));
            }
            classified.extend(detections.into_iter().map(|(m, d)| (tier.tier, m, d)));
        }
        let key = |m: &prx_sd_signatures::YaraMatch| (m.source.clone(), m.namespace.clone(), m.name.clone());
        let builtin_reported: HashSet<(String, String)> = classified
            .iter()
            .filter(|(tier, m, _)| *tier == RuleTier::Builtin && !capped.contains(&(RuleTier::Builtin, key(m))))
            .map(|(_, m, _)| (m.source.clone(), m.name.clone()))
            .collect();
        let mut lowered = false;
        let mut detections = Vec::with_capacity(classified.len());
        for (tier, m, mut d) in classified {
            if tier != RuleTier::Builtin && builtin_reported.contains(&(m.source.clone(), m.name.clone())) {
                continue;
            }
            if capped.contains(&(tier, key(m))) {
                lowered |= yara_levels::cap_self_match(&mut d);
            }
            detections.push(d);
        }
        (yara_levels::YaraOutcome::from_detections(detections), lowered, rescans)
    }

    /// Core scanning logic shared by all entry points: the detection layers,
    /// then the report-only mark of an engine whose data directory is not
    /// trusted (P008 batch 2 design 5.5).
    fn scan_data_inner(&self, data: &[u8], path: &Path, start: &Instant) -> Result<ScanResult> {
        let mut result = self.scan_layers(data, path, start)?;
        result.report_only = self.report_only();
        Ok(result)
    }

    /// The detection layers: hash, YARA, heuristics.
    fn scan_layers(&self, data: &[u8], path: &Path, start: &Instant) -> Result<ScanResult> {
        let mut sub_results: Vec<ScanResult> = Vec::with_capacity(3);

        // -- 1. Hash lookup (fast path) -------------------------------------------
        // MD5, SHA-1 and SHA-256 in one pass, looked up SHA-256 first.
        let digests = prx_sd_signatures::file_digests(data);
        let size = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if let Some(threat_name) = self.signatures.lookup_digests(&digests, size)? {
            debug!(path = %path.display(), threat = %threat_name, "hash match");
            let detection = Detection::new(
                DetectionType::Hash,
                Severity::High,
                LevelSource::HashMatch,
                &threat_name,
            );
            return Ok(ScanResult::detected(
                path,
                ThreatLevel::Malicious,
                DetectionType::Hash,
                &threat_name,
                vec![format!("hash match: {threat_name}")],
                elapsed_ms(start),
            )
            .with_detection(detection));
        }

        // -- 2. File-type detection and 3. format-specific parsing ----------------
        let (file_type, parsed_file) = heuristic_input(data);
        debug!(path = %path.display(), file_type = %file_type, "detected type");

        // -- 4a. YARA matching ----------------------------------------------------
        // Each match is classified by severity; the YARA sub-result's level is
        // the highest verdict of its matches. When every match is info, no
        // sub-result is pushed and the observations go into the final result.
        //
        // Each tier has its own scanner and time limit (design 7.2): a
        // tier-2 timeout loses only tier 2's matches, and the tier that
        // stopped is recorded in `incomplete`.
        let mut observations: Option<(Vec<String>, Vec<Detection>)> = None;
        let mut rescans = RescanCost::default();
        let incomplete: Vec<Incomplete>;
        {
            let yara_start = Instant::now();
            let limits = self.scan_limits(data.len());
            let scan = self.yara.scan(data, &limits);
            let budget = selfmatch::CheckBudget {
                limits,
                tier2_started: tier2_started(disk_elapsed(&scan), Instant::now()),
            };
            for tier in scan.tiers.iter().filter(|t| t.status != YaraScanStatus::Complete) {
                warn!(path = %path.display(), tier = ?tier.tier, status = ?tier.status, "YARA rule set scan incomplete");
            }
            incomplete = scan
                .tiers
                .iter()
                .filter_map(|t| Incomplete::of_tier(t.tier, &t.status))
                .collect();
            if scan.tiers.iter().any(|t| !t.matches.is_empty()) {
                let (outcome, self_match, cost) = self.yara_outcome(&scan, data, &budget);
                rescans = cost;
                match outcome.threat_name {
                    Some(threat) if outcome.level != ThreatLevel::Clean => {
                        let mut details = outcome.details;
                        if self_match {
                            details.push(SELF_MATCH_DETAIL.to_string());
                        }
                        let mut sub = ScanResult::detected(
                            path,
                            outcome.level,
                            DetectionType::YaraRule,
                            threat,
                            details,
                            elapsed_ms(&yara_start),
                        );
                        sub.detections = outcome.detections;
                        sub.signature_source = self_match;
                        sub_results.push(sub);
                    }
                    _ => observations = Some((outcome.details, outcome.detections)),
                }
            }
        }

        // -- 4b. Heuristic scoring ------------------------------------------------
        {
            let heur_start = Instant::now();
            let heur_result = self.heuristic.analyze(data, &parsed_file);

            let level = ThreatLevel::from_score(heur_result.score);
            if level != ThreatLevel::Clean {
                let details: Vec<String> = heur_result.findings.iter().map(|f| format!("heuristic: {f}")).collect();
                let name = format!("Heuristic.Score.{}", heur_result.score);
                let severity = if level == ThreatLevel::Malicious {
                    Severity::High
                } else {
                    Severity::Medium
                };
                let mut detection =
                    Detection::new(DetectionType::Heuristic, severity, LevelSource::HeuristicScore, &name);
                detection.score = Some(heur_result.score);
                sub_results.push(
                    ScanResult::detected(
                        path,
                        level,
                        DetectionType::Heuristic,
                        name,
                        details,
                        elapsed_ms(&heur_start),
                    )
                    .with_detection(detection),
                );
            }
        }

        // -- 5. Aggregate ---------------------------------------------------------
        let mut result = if sub_results.is_empty() {
            ScanResult::clean(path, elapsed_ms(start))
        } else {
            let mut agg = ScanResult::aggregate(path, &sub_results);
            agg.scan_time_ms = elapsed_ms(start);
            agg
        };
        // Info-only YARA observations come first, in layer order.
        if let Some((mut details, mut detections)) = observations {
            details.append(&mut result.details);
            result.details = details;
            detections.append(&mut result.detections);
            result.detections = detections;
        }
        result.self_match_rescans = rescans.count;
        result.self_match_rescan_ms = u64::try_from(rescans.time.as_millis()).unwrap_or(u64::MAX);
        // An incomplete YARA scan is never Clean (design 7.3).
        result.mark_incomplete(incomplete);
        Ok(result)
    }

    /// The YARA time limits for a scan of `len` bytes (design 7.2): tier 1
    /// by size, tier 2 from `timeout_per_file_ms`, whole seconds.
    pub fn scan_limits(&self, len: usize) -> ScanLimits {
        ScanLimits::for_scan(u64::try_from(len).unwrap_or(u64::MAX), self.config.timeout_per_file_ms)
    }
}

/// The masked re-scans of one file's self-match check.
#[derive(Debug, Default, Clone, Copy)]
struct RescanCost {
    count: u32,
    time: std::time::Duration,
}

/// How long tier 2's scan in `scan` took; `None` without a tier 2.
fn disk_elapsed(scan: &prx_sd_signatures::yara::YaraScan) -> Option<std::time::Duration> {
    scan.tiers
        .iter()
        .find(|t| t.tier == prx_sd_signatures::yara::RuleTier::Disk)
        .map(|t| t.elapsed)
}

/// When tier 2's scan started, given that it took `disk_elapsed` and the
/// scan returned at `returned`; `returned` itself when there is no tier 2,
/// so the self-match check still gets tier 2's whole limit.
fn tier2_started(disk_elapsed: Option<std::time::Duration>, returned: Instant) -> Instant {
    disk_elapsed
        .and_then(|elapsed| returned.checked_sub(elapsed))
        .unwrap_or(returned)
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
    use crate::result::{LevelSource, Severity, ThreatLevel};
    use std::path::PathBuf;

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
        // Hash hit returns early: one hash detection.
        let data = b"hash-hit MARK_INFO payload";
        let db = engine.signatures.as_database().expect("database opened");
        db.import_hashes(&[(prx_sd_signatures::hash::sha256_hash(data), "Test.Hash".to_string())])
            .expect("import");
        let r = engine.scan_bytes(data, "hash");
        assert_eq!(r.threat_level, ThreatLevel::Malicious);
        assert_eq!(r.detections.len(), 1);
        assert_eq!(r.detections[0].level_source, LevelSource::HashMatch);
        assert_eq!(r.detections[0].severity, Severity::High);
        drop(dir);
    }

    #[test]
    fn elapsed_ms_returns_nonzero_after_delay() {
        let start = Instant::now();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let ms = elapsed_ms(&start);
        assert!(ms >= 1, "expected at least 1ms elapsed, got {ms}");
    }
}
