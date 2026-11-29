use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use anyhow::{Context, Result};
use rayon::prelude::*;
use tracing::{debug, error, warn};
use walkdir::WalkDir;

use crate::engine::ScanEngine;
use crate::magic;
use crate::result::{DetectionType, ScanResult, ThreatLevel};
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

impl ScanEngine {
    /// Scan a single file through the full detection pipeline.
    ///
    /// Pipeline order:
    /// 1. Read file & check size limits
    /// 2. Hash lookup (fast-path: known malware => early return)
    /// 3. Magic-byte file-type detection
    /// 4. Format-specific parsing via `prx_sd_parsers`
    /// 5. Parallel YARA rule matching + heuristic scoring
    /// 6. Aggregate results
    pub async fn scan_file(&self, path: &Path) -> Result<ScanResult> {
        let start = Instant::now();
        let path = path.to_path_buf();

        // -- Pre-checks -----------------------------------------------------------
        if self.config.is_excluded(&path) {
            debug!(path = %path.display(), "skipping excluded path");
            return Ok(ScanResult::clean(&path, 0));
        }

        let metadata = fs::metadata(&path).with_context(|| format!("cannot stat {}", path.display()))?;

        if metadata.len() > self.config.max_file_size {
            debug!(
                path = %path.display(),
                size = metadata.len(),
                limit = self.config.max_file_size,
                "skipping oversized file"
            );
            return Ok(ScanResult::clean(&path, elapsed_ms(&start)));
        }

        let data = fs::read(&path).with_context(|| format!("cannot read {}", path.display()))?;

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
                    result = ScanResult::detected(
                        &path,
                        ThreatLevel::Malicious,
                        DetectionType::Hash,
                        format!("VT:{threat_name}"),
                        vec![format!(
                            "VirusTotal: {detections}/{total} engines detected as {threat_name}"
                        )],
                        elapsed_ms(&start),
                    );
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
    /// details start with `scan error:`.
    pub fn scan_directory(&self, dir: &Path) -> Vec<ScanResult> {
        let slots: OnceLock<Vec<OnceLock<ScanResult>>> = OnceLock::new();
        let never = AtomicBool::new(false);
        self.scan_directory_with(
            dir,
            None,
            &never,
            |count| {
                let _ = slots.set((0..count).map(|_| OnceLock::new()).collect());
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
        slots
            .into_inner()
            .unwrap_or_default()
            .into_iter()
            .filter_map(OnceLock::into_inner)
            .collect()
    }

    /// Scan every file under `root` with a progress and cancellation hook.
    ///
    /// Walks like [`ScanEngine::scan_directory`]: `walkdir` without following
    /// symbolic links below the root, regular files only, the configured
    /// exclusions applied, then a `rayon` pool sized by `scan_threads`. A
    /// `root` that is a regular file yields that one file. `max_depth` limits
    /// the walk (`Some(1)`: the directory's own entries only; `None`: no
    /// limit).
    ///
    /// `on_planned` is called once, after the walk and before any file is
    /// scanned, with the number of files that will be scanned. `sink` is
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
        P: FnOnce(usize),
        S: Fn(ScannedFile<'_>) + Sync,
    {
        let mut walker = WalkDir::new(root).follow_links(false);
        if let Some(depth) = max_depth {
            walker = walker.max_depth(depth);
        }
        let entries: Vec<_> = walker
            .into_iter()
            .take_while(|_| !cancel.load(Ordering::Relaxed))
            .filter_map(std::result::Result::ok)
            .filter(|e| e.file_type().is_file())
            .filter(|e| !self.config.is_excluded(e.path()))
            .collect();

        debug!(count = entries.len(), dir = %root.display(), "scanning directory");
        on_planned(entries.len());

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

    /// Synchronous version of `scan_file` used inside the rayon thread pool
    /// (avoids the need for a tokio runtime on every rayon worker).
    fn scan_file_sync(&self, path: &Path) -> Result<ScanResult> {
        let start = Instant::now();

        let metadata = fs::metadata(path).with_context(|| format!("cannot stat {}", path.display()))?;

        if metadata.len() > self.config.max_file_size {
            return Ok(ScanResult::clean(path, elapsed_ms(&start)));
        }

        let data = fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;

        self.scan_data_inner(&data, path, &start)
    }

    /// Core scanning logic shared by all entry points.
    fn scan_data_inner(&self, data: &[u8], path: &Path, start: &Instant) -> Result<ScanResult> {
        let mut sub_results: Vec<ScanResult> = Vec::with_capacity(3);

        // -- 1. Hash lookup (fast path) -------------------------------------------
        if let Some(threat_name) = self.signatures.hash_lookup(data)? {
            debug!(path = %path.display(), threat = %threat_name, "hash match");
            return Ok(ScanResult::detected(
                path,
                ThreatLevel::Malicious,
                DetectionType::Hash,
                &threat_name,
                vec![format!("hash match: {threat_name}")],
                elapsed_ms(start),
            ));
        }

        // -- 2. File-type detection -----------------------------------------------
        let file_type = magic::detect_magic(data);
        debug!(path = %path.display(), file_type = %file_type, "detected type");

        // -- 3. Format-specific parsing -------------------------------------------
        let parsed = prx_sd_parsers::parse(data, file_type_to_parser(file_type));
        let parsed_ref = parsed.as_ref().ok();

        // -- 4a. YARA matching ----------------------------------------------------
        {
            let yara_start = Instant::now();
            let matches = self.yara.scan(data);
            if !matches.is_empty() {
                let names: Vec<String> = matches.iter().map(|m| m.name.clone()).collect();
                let threat = names.first().cloned().unwrap_or_default();
                let details: Vec<String> = names.iter().map(|n| format!("yara rule: {n}")).collect();
                sub_results.push(ScanResult::detected(
                    path,
                    ThreatLevel::Malicious,
                    DetectionType::YaraRule,
                    threat,
                    details,
                    elapsed_ms(&yara_start),
                ));
            }
        }

        // -- 4b. Heuristic scoring ------------------------------------------------
        {
            let heur_start = Instant::now();
            // Build a minimal ParsedFile::Unparsed if parsing failed
            let default_parsed = prx_sd_parsers::ParsedFile::Unparsed {
                file_type: prx_sd_parsers::FileType::Unknown,
                size: data.len(),
            };
            let parsed_file = parsed_ref.unwrap_or(&default_parsed);
            let heur_result = self.heuristic.analyze(data, parsed_file);

            let level = ThreatLevel::from_score(heur_result.score);
            if level != ThreatLevel::Clean {
                let details: Vec<String> = heur_result.findings.iter().map(|f| format!("heuristic: {f}")).collect();
                sub_results.push(ScanResult::detected(
                    path,
                    level,
                    DetectionType::Heuristic,
                    format!("Heuristic.Score.{}", heur_result.score),
                    details,
                    elapsed_ms(&heur_start),
                ));
            }
        }

        // -- 5. Aggregate ---------------------------------------------------------
        if sub_results.is_empty() {
            Ok(ScanResult::clean(path, elapsed_ms(start)))
        } else {
            let mut agg = ScanResult::aggregate(path, &sub_results);
            agg.scan_time_ms = elapsed_ms(start);
            Ok(agg)
        }
    }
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
#[allow(clippy::indexing_slicing, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::config::ScanConfig;
    use crate::engine::ScanEngine;
    use crate::result::ThreatLevel;
    use std::path::PathBuf;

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

        let results = engine.scan_directory(&scan_dir);
        // Both files should appear in results (oversized ones just get Clean).
        assert_eq!(results.len(), 2);
        for r in &results {
            assert_eq!(r.threat_level, ThreatLevel::Clean);
        }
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
            |n| planned.set(Some(n)),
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

    #[test]
    fn elapsed_ms_returns_nonzero_after_delay() {
        let start = Instant::now();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let ms = elapsed_ms(&start);
        assert!(ms >= 1, "expected at least 1ms elapsed, got {ms}");
    }
}
