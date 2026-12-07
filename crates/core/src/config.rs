use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;

use crate::datadir::DataDirTrust;
use crate::yara_levels::YaraLevels;

/// The accepted values of `timeout_per_file_ms`, in milliseconds: the SDK's
/// settings range (P008 batch 2 design 7.2). A value read from `config.json`
/// outside it is replaced by the default.
pub const TIMEOUT_PER_FILE_MS_RANGE: std::ops::RangeInclusive<u64> = 100..=600_000;

/// Configuration for the scan engine.
///
/// Sensible defaults are provided via [`Default`]; individual fields can be
/// overridden after construction or loaded from a config file via serde.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanConfig {
    /// Maximum file size (bytes) to scan. Files larger than this are skipped.
    /// Default: 100 MiB.
    pub max_file_size: u64,

    /// Number of worker threads for parallel directory scans.
    /// Default: number of logical CPUs.
    pub scan_threads: usize,

    /// Per-file YARA time limit in milliseconds (P008 batch 2 design 7.2):
    /// the disk-rule tier stops after `max(2, ceil(ms / 1000))` whole
    /// seconds and the file is reported `incomplete`, never Clean. The
    /// built-in tier has its own limit by file size. Default: 30 000 ms.
    pub timeout_per_file_ms: u64,

    /// Glob patterns or absolute paths to exclude from scanning.
    pub exclude_paths: Vec<String>,

    /// Whether to recurse into archive files (ZIP, tar.gz, 7z, etc.).
    /// Default: `true`.
    pub scan_archives: bool,

    /// Maximum nesting depth when recursing into archives.
    /// Default: 3.
    pub max_archive_depth: u32,

    /// Minimum heuristic score (0-100) required to flag a file as suspicious.
    /// Default: 60.
    pub heuristic_threshold: u32,

    /// Directory containing signature database files.
    pub signatures_dir: PathBuf,

    /// Directory containing compiled YARA rule files (`.yar` / `.yara`).
    pub yara_rules_dir: PathBuf,

    /// Directory where quarantined files are stored.
    pub quarantine_dir: PathBuf,

    /// `VirusTotal` API key for cloud hash lookups. Empty string disables VT.
    #[serde(default)]
    pub vt_api_key: String,

    /// User overrides of YARA rule severity (`yara_levels` in `config.json`).
    /// Invalid entries are skipped with a warning; see
    /// [`YaraLevels::from_config_value`].
    #[serde(default, skip_serializing_if = "YaraLevels::is_empty")]
    pub yara_levels: YaraLevels,

    /// The data directory this configuration was built for (P008 batch 2).
    /// When set, [`crate::ScanEngine::new`] decides its trust: an untrusted
    /// data directory gets the built-in rules only and a report-only engine.
    /// Not read from or written to `config.json`.
    #[serde(skip)]
    pub product_data_dir: Option<PathBuf>,

    /// The trust decision for the data directory, when the caller already
    /// made it ([`ScanConfig::with_data_dir_trust`]); the engine then uses
    /// this decision instead of making its own, so that the command and the
    /// engine act on one decision and one directory (P008 batch 2b audit
    /// M1). Not read from or written to `config.json`.
    #[serde(skip)]
    pub data_dir_trust: Option<Arc<DataDirTrust>>,

    /// The user's own rule directory, `<data_dir>/yara-local` (P008 batch 2
    /// design 5.6). Not read from or written to `config.json`.
    #[serde(skip)]
    pub yara_local_dir: Option<PathBuf>,

    /// Compile the built-in rules (set 1). Code only, for tests; not in
    /// `config.json`; default `true`.
    #[serde(skip, default = "default_true")]
    pub builtin_rules: bool,

    /// Default exclusions: the product areas of the trusted data directory
    /// and, on macOS, Apple's rule stores (P008 batch 2 design 4.9). Off
    /// only per run (`sd scan --no-default-exclusions`). Not in
    /// `config.json`; default `true`.
    #[serde(skip, default = "default_true")]
    pub default_exclusions: bool,
}

const fn default_true() -> bool {
    true
}

impl Default for ScanConfig {
    fn default() -> Self {
        let num_cpus = std::thread::available_parallelism().map_or(4, std::num::NonZero::get);

        Self {
            max_file_size: 100 * 1024 * 1024, // 100 MiB
            scan_threads: num_cpus,
            timeout_per_file_ms: 30_000,
            exclude_paths: Vec::new(),
            scan_archives: true,
            max_archive_depth: 3,
            heuristic_threshold: 60,
            signatures_dir: PathBuf::from("/var/lib/prx-sd/signatures"),
            yara_rules_dir: PathBuf::from("/var/lib/prx-sd/yara"),
            quarantine_dir: PathBuf::from("/var/lib/prx-sd/quarantine"),
            vt_api_key: String::new(),
            yara_levels: YaraLevels::default(),
            product_data_dir: None,
            data_dir_trust: None,
            yara_local_dir: None,
            builtin_rules: true,
            default_exclusions: true,
        }
    }
}

impl ScanConfig {
    /// Create a config with default values.
    pub fn new() -> Self {
        Self::default()
    }

    /// Builder-style setter for `max_file_size`.
    #[must_use]
    pub const fn with_max_file_size(mut self, bytes: u64) -> Self {
        self.max_file_size = bytes;
        self
    }

    /// Builder-style setter for `scan_threads`.
    #[must_use]
    pub const fn with_scan_threads(mut self, n: usize) -> Self {
        self.scan_threads = n;
        self
    }

    /// Builder-style setter for `timeout_per_file_ms`.
    #[must_use]
    pub const fn with_timeout(mut self, ms: u64) -> Self {
        self.timeout_per_file_ms = ms;
        self
    }

    /// Builder-style setter for `heuristic_threshold`.
    #[must_use]
    pub const fn with_heuristic_threshold(mut self, threshold: u32) -> Self {
        self.heuristic_threshold = threshold;
        self
    }

    /// Builder-style setter for `signatures_dir`.
    #[must_use]
    pub fn with_signatures_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.signatures_dir = dir.into();
        self
    }

    /// Builder-style setter for `yara_rules_dir`.
    #[must_use]
    pub fn with_yara_rules_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.yara_rules_dir = dir.into();
        self
    }

    /// Builder-style setter for `quarantine_dir`.
    #[must_use]
    pub fn with_quarantine_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.quarantine_dir = dir.into();
        self
    }

    /// Builder-style setter for every location of a data directory:
    /// `signatures/`, `yara/`, `yara-local/` and `quarantine/` below
    /// `data_dir`, and [`ScanConfig::product_data_dir`] itself.
    #[must_use]
    pub fn with_product_data_dir(mut self, data_dir: impl Into<PathBuf>) -> Self {
        let data_dir = data_dir.into();
        self.signatures_dir = data_dir.join("signatures");
        self.yara_rules_dir = data_dir.join("yara");
        self.yara_local_dir = Some(data_dir.join("yara-local"));
        self.quarantine_dir = data_dir.join("quarantine");
        self.product_data_dir = Some(data_dir);
        self
    }

    /// [`ScanConfig::with_product_data_dir`] for a data directory whose trust
    /// the caller has decided: every location is taken from the directory
    /// the decision judged ([`DataDirTrust::work_dir`]), and the engine uses
    /// `trust` instead of deciding again. A directory that could not be
    /// resolved keeps the given path; the engine refuses to build on it.
    #[must_use]
    pub fn with_data_dir_trust(self, trust: Arc<DataDirTrust>) -> Self {
        let work = trust.work_dir().unwrap_or_else(|| trust.given()).to_path_buf();
        let mut config = self.with_product_data_dir(work);
        config.data_dir_trust = Some(trust);
        config
    }

    /// Returns `true` if `path` matches any exclude pattern.
    pub fn is_excluded(&self, path: &std::path::Path) -> bool {
        let path_str = path.to_string_lossy();
        self.exclude_paths.iter().any(|pattern| {
            // Support simple glob-style matching: if the pattern contains '*'
            // we do a basic wildcard check, otherwise we check prefix/contains.
            if pattern.contains('*') {
                glob_match(pattern, &path_str)
            } else {
                path_str.contains(pattern.as_str())
            }
        })
    }
}

/// Minimal glob matcher supporting `*` (any chars) and `?` (single char).
/// This is intentionally simple; for production use consider the `glob` crate.
fn glob_match(pattern: &str, text: &str) -> bool {
    glob_match_inner(
        &pattern.chars().collect::<Vec<_>>(),
        &text.chars().collect::<Vec<_>>(),
        0,
        0,
        0,
    )
}

#[allow(clippy::indexing_slicing)] // pi/ti are always bounds-checked before indexing
fn glob_match_inner(pattern: &[char], text: &[char], pi: usize, ti: usize, depth: usize) -> bool {
    // Guard against pathological patterns (e.g. "****...****") that would
    // otherwise cause exponential recursion / stack overflow.
    const MAX_DEPTH: usize = 100;
    if depth > MAX_DEPTH {
        return false;
    }
    if pi == pattern.len() {
        return ti == text.len();
    }
    if pattern[pi] == '*' {
        // '*' matches zero or more characters.
        // Try matching zero chars, then one, two, ...
        for skip in 0..=(text.len() - ti) {
            if glob_match_inner(pattern, text, pi + 1, ti + skip, depth + 1) {
                return true;
            }
        }
        false
    } else if ti < text.len() && (pattern[pi] == '?' || pattern[pi] == text[ti]) {
        glob_match_inner(pattern, text, pi + 1, ti + 1, depth + 1)
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_values() {
        let cfg = ScanConfig::default();
        assert_eq!(cfg.max_file_size, 100 * 1024 * 1024);
        assert_eq!(cfg.timeout_per_file_ms, 30_000);
        assert!(cfg.scan_archives);
        assert_eq!(cfg.max_archive_depth, 3);
        assert_eq!(cfg.heuristic_threshold, 60);
    }

    #[test]
    fn exclude_simple() {
        let cfg = ScanConfig {
            exclude_paths: vec!["/proc".into(), "*.log".into()],
            ..Default::default()
        };
        assert!(cfg.is_excluded(std::path::Path::new("/proc/1/maps")));
        assert!(cfg.is_excluded(std::path::Path::new("/var/log/app.log")));
        assert!(!cfg.is_excluded(std::path::Path::new("/home/user/file.txt")));
    }

    #[test]
    fn builder_chain() {
        let cfg = ScanConfig::new()
            .with_max_file_size(50 * 1024 * 1024)
            .with_scan_threads(2)
            .with_heuristic_threshold(80);
        assert_eq!(cfg.max_file_size, 50 * 1024 * 1024);
        assert_eq!(cfg.scan_threads, 2);
        assert_eq!(cfg.heuristic_threshold, 80);
    }

    #[test]
    fn data_dir_fields_are_code_only() {
        let cfg = ScanConfig::default().with_product_data_dir("/data/d");
        assert_eq!(cfg.product_data_dir.as_deref(), Some(std::path::Path::new("/data/d")));
        assert_eq!(cfg.yara_rules_dir, PathBuf::from("/data/d/yara"));
        assert_eq!(cfg.yara_local_dir, Some(PathBuf::from("/data/d/yara-local")));
        assert_eq!(cfg.signatures_dir, PathBuf::from("/data/d/signatures"));
        assert_eq!(cfg.quarantine_dir, PathBuf::from("/data/d/quarantine"));
        assert!(cfg.builtin_rules);
        let v = serde_json::to_value(&cfg).unwrap();
        assert!(cfg.default_exclusions);
        for key in [
            "product_data_dir",
            "yara_local_dir",
            "builtin_rules",
            "default_exclusions",
        ] {
            assert!(v.get(key).is_none(), "{key}");
        }
        // A config.json cannot set them.
        let mut doc = v;
        let obj = doc.as_object_mut().unwrap();
        obj.insert("product_data_dir".into(), serde_json::json!("/elsewhere"));
        obj.insert("builtin_rules".into(), serde_json::json!(false));
        obj.insert("default_exclusions".into(), serde_json::json!(false));
        let read: ScanConfig = serde_json::from_value(doc).unwrap();
        assert!(read.product_data_dir.is_none());
        assert!(read.builtin_rules);
        assert!(read.default_exclusions);
    }

    #[test]
    fn yara_levels_absent_by_default_and_read_when_present() {
        // A first-run config.json does not grow a new key.
        let v = serde_json::to_value(ScanConfig::default()).unwrap();
        assert!(v.get("yara_levels").is_none());
        let mut v = v;
        v.as_object_mut().unwrap().insert(
            "yara_levels".into(),
            serde_json::json!({ "rules": { "R": "info", "Bad": "off" } }),
        );
        let cfg: ScanConfig = serde_json::from_value(v).unwrap();
        assert_eq!(cfg.yara_levels.rules.len(), 1);
        // Old documents without the key still deserialise.
        let old: ScanConfig = serde_json::from_value(serde_json::to_value(ScanConfig::default()).unwrap()).unwrap();
        assert!(old.yara_levels.is_empty());
    }
}
