use std::sync::Arc;

use anyhow::{Context, Result};
use tracing::info;

use prx_sd_heuristic::HeuristicEngine;
use prx_sd_signatures::embedded::{EMBEDDED_RULE_FILES, EmbeddedRuleFile};
use prx_sd_signatures::summary::{self, PRODUCT_VERSION, YaraSummary};
use prx_sd_signatures::{SignatureDatabase, YaraEngine, YaraRoots};

use crate::config::ScanConfig;
use crate::datadir::DataDirTrust;
use crate::virustotal::VtClient;
use crate::yara_levels::LevelPolicy;

/// Central scan engine that owns shared handles to every detection sub-system.
///
/// Instances are cheap to clone (all inner state is `Arc`-wrapped) and safe to
/// share across threads.
#[derive(Clone)]
pub struct ScanEngine {
    /// Hash-based signature database (SHA-256 / MD5 lookups).
    pub signatures: Arc<SignatureDatabase>,
    /// Compiled YARA rule-set.
    pub yara: Arc<YaraEngine>,
    /// Heuristic / scoring engine.
    pub heuristic: Arc<HeuristicEngine>,
    /// `VirusTotal` cloud lookup client (enabled when API key is configured).
    pub vt_client: Option<Arc<VtClient>>,
    /// Active configuration snapshot.
    pub config: ScanConfig,
    /// YARA rule severity policy: shipped tables merged with
    /// `config.yara_levels`.
    pub level_policy: Arc<LevelPolicy>,
    /// Trust of `config.product_data_dir`, decided at build; `None` without
    /// a data directory.
    data_dir_trust: Option<Arc<DataDirTrust>>,
    /// Summary fingerprint of the rule files, taken before they were loaded;
    /// `None` unless the data directory is trusted.
    yara_fingerprint: Option<String>,
}

/// The YARA rules of `config`, loaded as design 5.2 and 5.5 say, and the
/// summary fingerprint taken just before (trusted data directory only).
fn load_yara(config: &ScanConfig, trust: Option<&DataDirTrust>) -> Result<(YaraEngine, Option<String>)> {
    let embedded: &[EmbeddedRuleFile] = if config.builtin_rules { EMBEDDED_RULE_FILES } else { &[] };
    let untrusted = trust.is_some_and(|t| !t.is_trusted());
    if let Some(trust) = trust {
        trust.warn_if_untrusted();
    }
    let (managed, local) = if untrusted {
        (None, None)
    } else {
        (Some(config.yara_rules_dir.as_path()), config.yara_local_dir.as_deref())
    };
    let fingerprint = trust
        .filter(|t| t.is_trusted())
        .map(|_| summary::fingerprint(PRODUCT_VERSION, embedded, managed, local));
    let yara = YaraEngine::load(&YaraRoots {
        managed,
        local,
        embedded,
        untrusted_data_dir: untrusted,
    })?;
    Ok((yara, fingerprint))
}

impl ScanEngine {
    /// Initialise the engine, loading signatures and YARA rules from the paths
    /// specified in `config`.
    ///
    /// Returns an error if any sub-engine fails to initialise (e.g. corrupt
    /// signature database, invalid YARA rules).
    pub fn new(config: ScanConfig) -> Result<Self> {
        info!(
            signatures_dir = %config.signatures_dir.display(),
            yara_rules_dir = %config.yara_rules_dir.display(),
            "initialising scan engine"
        );

        let signatures =
            SignatureDatabase::open(&config.signatures_dir).context("failed to open signature database")?;

        let data_dir_trust = config
            .product_data_dir
            .as_deref()
            .map(|dir| Arc::new(DataDirTrust::assess(dir)));
        let (yara, yara_fingerprint) =
            load_yara(&config, data_dir_trust.as_deref()).context("failed to initialise YARA engine")?;

        let heuristic = HeuristicEngine::new();

        let sig_arc = Arc::new(signatures);
        let vt_client = VtClient::new(&config.vt_api_key, Arc::clone(&sig_arc)).map(Arc::new);

        if vt_client.is_some() {
            info!("VirusTotal cloud lookup enabled");
        }

        let level_policy = Arc::new(LevelPolicy::new(&config.yara_levels));

        Ok(Self {
            signatures: sig_arc,
            yara: Arc::new(yara),
            heuristic: Arc::new(heuristic),
            vt_client,
            config,
            level_policy,
            data_dir_trust,
            yara_fingerprint,
        })
    }

    /// Whether this engine is report-only: its data directory is not trusted
    /// (design 5.5), so no result it produces permits an automatic action.
    pub fn report_only(&self) -> bool {
        self.data_dir_trust.as_deref().is_some_and(|t| !t.is_trusted())
    }

    /// The trust decision for `config.product_data_dir`; `None` without a
    /// data directory.
    pub fn data_dir_trust(&self) -> Option<&DataDirTrust> {
        self.data_dir_trust.as_deref()
    }

    /// Write the advisory YARA summary of this build to the data directory
    /// (design 6.3): only when the data directory is trusted and owned by
    /// the effective user. Returns whether it was written.
    pub fn write_yara_summary(&self) -> std::io::Result<bool> {
        let (Some(trust), Some(fingerprint)) = (self.data_dir_trust.as_deref(), &self.yara_fingerprint) else {
            return Ok(false);
        };
        let Some(dir) = trust.canonical().filter(|_| trust.is_trusted()) else {
            return Ok(false);
        };
        let summary = YaraSummary::new(self.yara.load_report().clone(), fingerprint.clone());
        summary::write_summary(dir, trust.is_trusted(), &summary)
    }

    /// Hot-reload signatures and YARA rules from disk without restarting.
    ///
    /// This acquires new `Arc` instances so in-flight scans continue using the
    /// previous data until they finish.
    pub fn reload_signatures(&mut self) -> Result<()> {
        info!("reloading signatures and YARA rules");

        let signatures =
            SignatureDatabase::open(&self.config.signatures_dir).context("failed to reload signature database")?;

        let data_dir_trust = self
            .config
            .product_data_dir
            .as_deref()
            .map(|dir| Arc::new(DataDirTrust::assess(dir)));
        let (yara, yara_fingerprint) =
            load_yara(&self.config, data_dir_trust.as_deref()).context("failed to reload YARA engine")?;

        let sig_arc = Arc::new(signatures);
        self.vt_client = VtClient::new(&self.config.vt_api_key, Arc::clone(&sig_arc)).map(Arc::new);
        self.signatures = sig_arc;
        self.yara = Arc::new(yara);
        self.data_dir_trust = data_dir_trust;
        self.yara_fingerprint = yara_fingerprint;

        info!("signature reload complete");
        Ok(())
    }

    /// Returns a reference to the current configuration.
    pub const fn config(&self) -> &ScanConfig {
        &self.config
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::expect_used)]
mod tests {
    use super::*;

    /// Helper to create a valid config backed by temp directories.
    fn temp_config() -> (tempfile::TempDir, ScanConfig) {
        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let sig_dir = dir.path().join("signatures");
        let yara_dir = dir.path().join("yara");
        std::fs::create_dir_all(&sig_dir).expect("failed to create sig dir");
        std::fs::create_dir_all(&yara_dir).expect("failed to create yara dir");

        let config = ScanConfig::default()
            .with_signatures_dir(sig_dir)
            .with_yara_rules_dir(yara_dir)
            .with_quarantine_dir(dir.path().join("quarantine"));
        (dir, config)
    }

    #[test]
    fn new_succeeds_with_valid_config() {
        let (_dir, config) = temp_config();
        let engine = ScanEngine::new(config);
        assert!(engine.is_ok());
    }

    #[test]
    fn new_with_missing_yara_dirs_loads_builtin_rules() {
        // Design 5.2: a missing `yara/` or `yara-local/` is not an error; the
        // built-in set still compiles.
        let dir = tempfile::tempdir().expect("failed to create temp dir");
        let sig_dir = dir.path().join("signatures");
        std::fs::create_dir_all(&sig_dir).expect("failed to create sig dir");
        let config = ScanConfig::default()
            .with_signatures_dir(sig_dir)
            .with_yara_rules_dir(dir.path().join("no_such_yara_dir"))
            .with_quarantine_dir(dir.path().join("quarantine"));
        let engine = ScanEngine::new(config).expect("engine init");
        assert_eq!(engine.yara.rule_count(), EMBEDDED_RULE_FILES.len());
        assert!(!engine.report_only());
        let result = engine.scan_bytes(EICAR, "eicar");
        assert!(result.is_threat(), "{result:?}");
        // Without the built-in set nothing is loaded.
        let mut config = ScanConfig::default()
            .with_signatures_dir(dir.path().join("signatures"))
            .with_yara_rules_dir(dir.path().join("no_such_yara_dir"));
        config.builtin_rules = false;
        assert_eq!(ScanEngine::new(config).expect("engine init").yara.rule_count(), 0);
    }

    const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    /// A data directory with a hash entry for `EICAR` and a disk rule, and
    /// the given mode on the directory itself.
    #[cfg(unix)]
    fn data_dir_with_mode(mode: u32) -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("temp dir");
        let sig_dir = dir.path().join("signatures");
        std::fs::create_dir_all(&sig_dir).expect("sig dir");
        let db = SignatureDatabase::open(&sig_dir).expect("db");
        db.import_hashes(&[(
            prx_sd_signatures::hash::sha256_hash(EICAR),
            "Test.Hash.Eicar".to_string(),
        )])
        .expect("import");
        drop(db);
        std::fs::create_dir_all(dir.path().join("yara/elastic")).expect("yara dir");
        std::fs::write(
            dir.path().join("yara/elastic/disk.yar"),
            "rule Disk_Only { strings: $m = \"DISK_ONLY_MARK\" condition: $m }",
        )
        .expect("rule");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).expect("chmod");
        dir
    }

    #[cfg(unix)]
    #[test]
    fn untrusted_data_dir_engine_is_report_only() {
        // Trusted: the hash hit permits an automatic action; disk rules load.
        let trusted = data_dir_with_mode(0o700);
        let engine = ScanEngine::new(ScanConfig::default().with_product_data_dir(trusted.path())).expect("engine");
        assert!(!engine.report_only());
        assert!(engine.data_dir_trust().is_some_and(DataDirTrust::is_trusted));
        let result = engine.scan_bytes(EICAR, "eicar");
        assert_eq!(result.threat_level, crate::result::ThreatLevel::Malicious);
        assert!(!result.report_only);
        assert!(result.permits_automatic_action());
        assert_eq!(engine.yara.rule_count(), EMBEDDED_RULE_FILES.len() + 1);

        // Writable by others: still reported Malicious from the same hash
        // database, but report-only, and only the built-in rules compiled.
        let untrusted = data_dir_with_mode(0o777);
        let engine = ScanEngine::new(ScanConfig::default().with_product_data_dir(untrusted.path())).expect("engine");
        assert!(engine.report_only());
        assert_eq!(engine.yara.rule_count(), EMBEDDED_RULE_FILES.len());
        assert!(engine.yara.load_report().untrusted_data_dir);
        let result = engine.scan_bytes(EICAR, "eicar");
        assert_eq!(result.threat_level, crate::result::ThreatLevel::Malicious);
        assert!(result.report_only);
        assert!(!result.permits_automatic_action());
        // Every entry point marks its results.
        let file = untrusted.path().join("eicar.txt");
        std::fs::write(&file, EICAR).expect("write");
        let rt = tokio::runtime::Builder::new_current_thread().build().expect("rt");
        let from_file = rt.block_on(engine.scan_file(&file)).expect("scan");
        assert!(from_file.report_only && !from_file.permits_automatic_action());
        let from_dir = engine.scan_directory(untrusted.path());
        assert!(!from_dir.is_empty());
        assert!(from_dir.iter().all(|r| r.report_only), "{from_dir:?}");
        assert!(from_dir.iter().all(|r| !r.permits_automatic_action()));
        // No summary is written for an untrusted data directory.
        assert!(!engine.write_yara_summary().expect("write"));
        assert!(!untrusted.path().join("yara-summary.json").exists());
    }

    #[cfg(unix)]
    #[test]
    fn untrusted_data_dir_config_json_not_read() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = data_dir_with_mode(0o777);
        std::fs::write(
            dir.path().join("config.json"),
            r#"{"yara_levels": {"rules": {"EICAR_Test_File": "info"}}, "exclude_paths": ["/"]}"#,
        )
        .expect("config");
        let trust = DataDirTrust::assess(dir.path());
        assert!(!trust.is_trusted());
        assert!(
            trust.read_config_json().is_none(),
            "config.json of an untrusted D was read"
        );
        // The same file in a trusted directory is read.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let trust = DataDirTrust::assess(dir.path());
        assert!(
            trust
                .read_config_json()
                .is_some_and(|r| r.is_ok_and(|t| t.contains("exclude_paths")))
        );
    }

    #[test]
    fn trusted_engine_writes_summary_that_is_current() {
        let dir = tempfile::tempdir().expect("temp dir");
        std::fs::create_dir_all(dir.path().join("signatures")).expect("sig dir");
        let engine = ScanEngine::new(ScanConfig::default().with_product_data_dir(dir.path())).expect("engine");
        assert!(engine.write_yara_summary().expect("write"));
        let fp = summary::fingerprint(
            PRODUCT_VERSION,
            EMBEDDED_RULE_FILES,
            Some(&dir.path().join("yara")),
            Some(&dir.path().join("yara-local")),
        );
        let canonical = std::fs::canonicalize(dir.path()).expect("canonical");
        let status = summary::summary_status(&canonical, &fp, PRODUCT_VERSION);
        let summary::SummaryStatus::Current(s) = status else {
            panic!("summary not current: {status:?}");
        };
        assert_eq!(s.report.compiled_files, 5);
        // An engine without a data directory never writes one.
        let (_d, config) = temp_config();
        assert!(
            !ScanEngine::new(config)
                .expect("engine")
                .write_yara_summary()
                .expect("write")
        );
    }

    #[test]
    fn reload_signatures_succeeds() {
        let (_dir, config) = temp_config();
        let mut engine = ScanEngine::new(config).expect("engine init");
        let result = engine.reload_signatures();
        assert!(result.is_ok());
    }

    #[test]
    fn config_returns_correct_reference() {
        let (_dir, config) = temp_config();
        let max_size = config.max_file_size;
        let threads = config.scan_threads;
        let engine = ScanEngine::new(config).expect("engine init");

        assert_eq!(engine.config().max_file_size, max_size);
        assert_eq!(engine.config().scan_threads, threads);
    }

    #[test]
    fn engine_is_clone() {
        let (_dir, config) = temp_config();
        let engine = ScanEngine::new(config).expect("engine init");
        let cloned = engine.clone();
        assert_eq!(cloned.config().max_file_size, engine.config().max_file_size);
    }

    #[test]
    fn vt_client_is_none_without_api_key() {
        let (_dir, config) = temp_config();
        let engine = ScanEngine::new(config).expect("engine init");
        assert!(engine.vt_client.is_none());
    }
}
