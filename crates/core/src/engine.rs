use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use tracing::info;

use prx_sd_heuristic::HeuristicEngine;
use prx_sd_signatures::embedded::{EMBEDDED_RULE_FILES, EmbeddedRuleFile};
use prx_sd_signatures::summary::{self, PRODUCT_VERSION, YaraSummary};
use prx_sd_signatures::{HashSignatures, YaraEngine, YaraRoots};

use crate::config::ScanConfig;
use crate::datadir::DataDirTrust;
use crate::engines::{HashEngine, HeuristicDetector, YaraXEngine};
use crate::exclusions::{ExclusionState, Exclusions};
use crate::orchestrator::Orchestrator;
use crate::sigdb::{HashDbState, SignatureDbDetail, SignatureDbOpen};
use crate::virustotal::VtClient;
use crate::yara_levels::LevelPolicy;

/// Central scan engine that owns shared handles to every detection sub-system.
///
/// Instances are cheap to clone (all inner state is `Arc`-wrapped) and safe to
/// share across threads. Every scan goes through the [`Orchestrator`] over the
/// engines `hash`, `yara-x` and `heuristic` (P010 E1), built on the same
/// handles as the public fields.
#[derive(Clone)]
pub struct ScanEngine {
    /// Hash signatures (SHA-256 / MD5 lookups): the signature database of
    /// the data directory when [`open_signature_db`](crate::open_signature_db)
    /// opened it, otherwise the built-in SHA-256 list (design 16.4).
    pub signatures: Arc<HashSignatures>,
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
    /// Default exclusions of this build (P008 batch 2 design 4).
    pub(crate) exclusions: Arc<Exclusions>,
    /// When the YARA rules of this engine started loading, in nanoseconds
    /// since the Unix epoch: a rule file changed later is skipped only when
    /// it compiles on its own (design 4.3 R1 (b)).
    pub(crate) yara_built_at_ns: i64,
    /// Whether [`Self::signatures`] is the data directory's database
    /// (design 16.5).
    hash_db: HashDbState,
    /// The entry of `signatures/` that failed the entry check, and why.
    hash_db_detail: Option<SignatureDbDetail>,
    /// The engines of this build behind one orchestrator.
    pub(crate) orchestrator: Arc<Orchestrator>,
}

/// The hash signatures of an engine with the trust decision `trust` (or,
/// without a data directory, of `config.signatures_dir`), through the gate
/// of design 16.4: the database when it may be opened, otherwise the
/// built-in list, with the state and the failed entry.
fn load_hashes(
    config: &ScanConfig,
    trust: Option<&DataDirTrust>,
) -> Result<(HashSignatures, HashDbState, Option<SignatureDbDetail>)> {
    let opened = match trust {
        Some(trust) => crate::sigdb::open_signature_db(trust)?,
        None => crate::sigdb::open_signature_db_without_data_dir(&config.signatures_dir)?,
    };
    let state = opened.state();
    Ok(match opened {
        SignatureDbOpen::Opened(db) => (HashSignatures::from_database(db), state, None),
        SignatureDbOpen::NotUsed { reason, detail, .. } => {
            // The front ends say it (notes T1 to T3, daemon lines D1 and D2).
            tracing::debug!(
                ?reason,
                ?detail,
                "signature database not opened; using the built-in hashes"
            );
            (HashSignatures::built_in(), state, detail)
        }
    })
}

/// Now, in nanoseconds since the Unix epoch (0 before the epoch).
fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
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

/// The orchestrator over the built-in engines, in plan order, sharing the
/// given handles.
fn build_orchestrator(
    config: &ScanConfig,
    signatures: &Arc<HashSignatures>,
    yara: &Arc<YaraEngine>,
    heuristic: &Arc<HeuristicEngine>,
    level_policy: &Arc<LevelPolicy>,
    yara_fingerprint: Option<String>,
) -> Result<Orchestrator> {
    let hash = HashEngine::new(Arc::clone(signatures))?;
    let yara = YaraXEngine::new(
        Arc::clone(yara),
        Arc::clone(level_policy),
        config.timeout_per_file_ms,
        config.max_file_size,
        yara_fingerprint,
    )?;
    let heuristic = HeuristicDetector::new(Arc::clone(heuristic), config.max_file_size)?;
    Ok(Orchestrator::new(vec![
        Arc::new(hash),
        Arc::new(yara),
        Arc::new(heuristic),
    ]))
}

/// Whether `rest` is a plain relative path: only normal components, so it
/// can neither climb out of a directory (`..`) nor replace it when joined
/// (an absolute path or a prefix).
fn plain_relative(rest: &Path) -> bool {
    rest.components()
        .all(|c| matches!(c, std::path::Component::Normal(_) | std::path::Component::CurDir))
}

/// `path` moved from below one of `bases` to below `work`; `None` when it is
/// below none of them, or when the part below would leave `work` (a `..`
/// component, an absolute path or a prefix; 2b audit R2-1).
fn rebase(path: &Path, bases: &[&Path], work: &Path) -> Option<PathBuf> {
    if let Ok(rest) = path.strip_prefix(work) {
        return plain_relative(rest).then(|| path.to_path_buf());
    }
    bases
        .iter()
        .filter(|base| !base.as_os_str().is_empty())
        .find_map(|base| path.strip_prefix(base).ok())
        .filter(|rest| plain_relative(rest))
        .map(|rest| work.join(rest))
}

/// The trust decision for the data directory of `config`, made before
/// anything is opened (P008 batch 2b audit M1): the caller's decision
/// ([`ScanConfig::data_dir_trust`]) or, without one, a decision made here for
/// [`ScanConfig::product_data_dir`]. Every location of the data directory in
/// `config` is then moved to the directory the decision judged, so that the
/// signature database, the rule directories and the quarantine are those of
/// that directory and not of whatever the given path names later. A location
/// outside the data directory, or a data directory that could not be
/// resolved, is an error. `Ok(None)` without a data directory.
fn decide_data_dir(config: &mut ScanConfig) -> Result<Option<Arc<DataDirTrust>>> {
    let trust = match (&config.data_dir_trust, &config.product_data_dir) {
        (Some(trust), _) => Arc::clone(trust),
        (None, Some(dir)) => Arc::new(DataDirTrust::assess(dir)),
        (None, None) => return Ok(None),
    };
    let work = trust.work_dir().map(Path::to_path_buf).with_context(|| {
        format!(
            "data directory {} does not exist or cannot be resolved; nothing is read from it",
            trust.given().display()
        )
    })?;
    let given = config
        .product_data_dir
        .clone()
        .unwrap_or_else(|| trust.given().to_path_buf());
    let bases = [given.as_path(), trust.given()];
    let moved = |what: &str, path: &Path| {
        rebase(path, &bases, &work)
            .with_context(|| format!("{what} {} is not inside the data directory", path.display()))
    };
    config.signatures_dir = moved("signature directory", &config.signatures_dir)?;
    config.yara_rules_dir = moved("YARA rule directory", &config.yara_rules_dir)?;
    config.quarantine_dir = moved("quarantine directory", &config.quarantine_dir)?;
    if let Some(local) = config.yara_local_dir.take() {
        config.yara_local_dir = Some(moved("local YARA rule directory", &local)?);
    }
    config.product_data_dir = Some(work);
    config.data_dir_trust = Some(Arc::clone(&trust));
    Ok(Some(trust))
}

impl ScanEngine {
    /// Initialise the engine, loading signatures and YARA rules from the paths
    /// specified in `config`.
    ///
    /// With a data directory, its trust is decided first and every location
    /// is taken from the directory that was judged (see
    /// [`ScanConfig::with_data_dir_trust`]).
    ///
    /// Returns an error if any sub-engine fails to initialise (e.g. corrupt
    /// signature database, invalid YARA rules).
    pub fn new(mut config: ScanConfig) -> Result<Self> {
        let data_dir_trust = decide_data_dir(&mut config)?;
        info!(
            signatures_dir = %config.signatures_dir.display(),
            yara_rules_dir = %config.yara_rules_dir.display(),
            "initialising scan engine"
        );

        let (signatures, hash_db, hash_db_detail) =
            load_hashes(&config, data_dir_trust.as_deref()).context("failed to open signature database")?;

        let yara_built_at_ns = now_ns();
        let (yara, yara_fingerprint) =
            load_yara(&config, data_dir_trust.as_deref()).context("failed to initialise YARA engine")?;
        let exclusions = Arc::new(Exclusions::new(config.default_exclusions, data_dir_trust.as_deref()));

        let heuristic = HeuristicEngine::new();

        let sig_arc = Arc::new(signatures);
        let vt_client = VtClient::new(&config.vt_api_key, &sig_arc).map(Arc::new);

        if vt_client.is_some() {
            info!("VirusTotal cloud lookup enabled");
        }

        let level_policy = Arc::new(LevelPolicy::new(&config.yara_levels));
        let yara = Arc::new(yara);
        let heuristic = Arc::new(heuristic);
        let orchestrator = build_orchestrator(
            &config,
            &sig_arc,
            &yara,
            &heuristic,
            &level_policy,
            yara_fingerprint.clone(),
        )
        .context("failed to build the scan engines")?;

        Ok(Self {
            signatures: sig_arc,
            yara,
            heuristic,
            vt_client,
            config,
            level_policy,
            data_dir_trust,
            yara_fingerprint,
            exclusions,
            yara_built_at_ns,
            hash_db,
            hash_db_detail,
            orchestrator: Arc::new(orchestrator),
        })
    }

    /// Whether this engine looks up the signature database of its data
    /// directory, or only the built-in hashes and why (design 16.5).
    pub const fn hash_db_state(&self) -> HashDbState {
        self.hash_db
    }

    /// The signature database this engine looks hashes up in, when it opened
    /// the data directory's database ([`Self::hash_db_state`] is `Used`);
    /// `None` for the built-in list. A status read takes its statistics from
    /// this handle instead of opening the database again (P002 batch 1e
    /// design 6, contract A6).
    pub fn signature_db(&self) -> Option<&prx_sd_signatures::SignatureDatabase> {
        self.signatures.as_database()
    }

    /// With [`HashDbOffReason::DatabaseUntrusted`](crate::HashDbOffReason),
    /// the entry of `signatures/` that failed the entry check and its
    /// problem; `None` otherwise.
    pub const fn hash_db_detail(&self) -> Option<SignatureDbDetail> {
        self.hash_db_detail
    }

    /// Whether the default exclusions apply now (design 4.9): the identity
    /// of the data directory is checked again.
    pub fn exclusion_state(&self) -> ExclusionState {
        self.exclusions.state()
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
    /// The trust decision of the build stands, and the locations are the
    /// ones it fixed: a reload reads the same directory again, through the
    /// same gate (design 16.4): an untrusted directory's database is never
    /// opened, and the entry check runs again.
    ///
    /// This acquires new `Arc` instances so in-flight scans continue using the
    /// previous data until they finish.
    pub fn reload_signatures(&mut self) -> Result<()> {
        info!("reloading signatures and YARA rules");

        let (signatures, hash_db, hash_db_detail) =
            load_hashes(&self.config, self.data_dir_trust.as_deref()).context("failed to reload signature database")?;

        let yara_built_at_ns = now_ns();
        let (yara, yara_fingerprint) =
            load_yara(&self.config, self.data_dir_trust.as_deref()).context("failed to reload YARA engine")?;

        let sig_arc = Arc::new(signatures);
        let yara = Arc::new(yara);
        let orchestrator = build_orchestrator(
            &self.config,
            &sig_arc,
            &yara,
            &self.heuristic,
            &self.level_policy,
            yara_fingerprint.clone(),
        )
        .context("failed to rebuild the scan engines")?;
        self.vt_client = VtClient::new(&self.config.vt_api_key, &sig_arc).map(Arc::new);
        self.signatures = sig_arc;
        self.hash_db = hash_db;
        self.hash_db_detail = hash_db_detail;
        self.yara = yara;
        self.yara_fingerprint = yara_fingerprint;
        self.yara_built_at_ns = yara_built_at_ns;
        self.orchestrator = Arc::new(orchestrator);

        info!("signature reload complete");
        Ok(())
    }

    /// Returns a reference to the current configuration.
    pub const fn config(&self) -> &ScanConfig {
        &self.config
    }
}

#[cfg(test)]
// Test fixtures build signature databases directly; shipped code goes through prx_sd_core::open_signature_db.
#[allow(clippy::disallowed_methods)]
#[allow(clippy::indexing_slicing, clippy::expect_used)]
mod tests {
    use super::*;
    use prx_sd_signatures::SignatureDatabase;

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

        // Writable by others: still reported Malicious, from the built-in
        // rules and hashes (its own hash database is never opened, design
        // 16.3), but report-only, and only the built-in rules compiled.
        let untrusted = data_dir_with_mode(0o777);
        let engine = ScanEngine::new(ScanConfig::default().with_product_data_dir(untrusted.path())).expect("engine");
        assert!(engine.report_only());
        assert_eq!(
            engine.hash_db_state(),
            HashDbState::NotUsed {
                reason: crate::sigdb::HashDbOffReason::DataDirUntrusted
            }
        );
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

    /// Inert content whose hash is planted in a signature database.
    const PLANTED: &[u8] = b"inert content planted in a hash database by its owner";

    /// A data directory whose signature database lists [`PLANTED`] when
    /// `planted` is set, with `mode` on the directory.
    #[cfg(unix)]
    fn hash_dir(mode: u32, planted: bool) -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("temp dir");
        let db = SignatureDatabase::open(&dir.path().join("signatures")).expect("db");
        if planted {
            db.import_hashes(&[(
                prx_sd_signatures::hash::sha256_hash(PLANTED),
                "Test.Planted.Hash".to_string(),
            )])
            .expect("import");
        }
        drop(db);
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).expect("chmod");
        dir
    }

    /// Point the link `link` at `target`, replacing it atomically.
    #[cfg(unix)]
    fn point(link: &Path, target: &Path) {
        let tmp = link.with_extension("new");
        let _ = std::fs::remove_file(&tmp);
        std::os::unix::fs::symlink(target, &tmp).expect("symlink");
        std::fs::rename(&tmp, link).expect("rename");
    }

    /// Audit M1: every location comes from the directory that was judged,
    /// never from the given path, which here is a link.
    #[cfg(unix)]
    #[test]
    fn engine_paths_come_from_the_judged_directory() {
        let real = hash_dir(0o700, false);
        let links = tempfile::tempdir().expect("temp dir");
        let link = links.path().join("d");
        point(&link, real.path());
        let engine = ScanEngine::new(ScanConfig::default().with_product_data_dir(&link)).expect("engine");
        let canonical = std::fs::canonicalize(real.path()).expect("canonical");
        let config = engine.config();
        assert_eq!(config.product_data_dir.as_deref(), Some(canonical.as_path()));
        assert_eq!(config.signatures_dir, canonical.join("signatures"));
        assert_eq!(config.yara_rules_dir, canonical.join("yara"));
        assert_eq!(config.yara_local_dir, Some(canonical.join("yara-local")));
        assert_eq!(config.quarantine_dir, canonical.join("quarantine"));
        assert_eq!(
            engine.data_dir_trust().and_then(DataDirTrust::work_dir),
            Some(canonical.as_path())
        );
        // The caller's decision is used as made: the same locations.
        let trust = Arc::new(DataDirTrust::assess(&link));
        let config = ScanConfig::default().with_data_dir_trust(Arc::clone(&trust));
        assert_eq!(config.signatures_dir, canonical.join("signatures"));
        let engine = ScanEngine::new(config).expect("engine");
        assert!(engine.data_dir_trust().is_some_and(|t| std::ptr::eq(t, trust.as_ref())));
    }

    /// Audit M1: after the decision, swapping the link at the given path
    /// changes nothing. A trusted decision keeps reading the trusted
    /// directory (the hash planted in the other one is not seen); an
    /// untrusted decision stays report-only even when the link now names a
    /// trusted directory.
    #[cfg(unix)]
    #[test]
    fn engine_does_not_follow_a_link_swapped_after_the_decision() {
        let trusted = hash_dir(0o700, false);
        let untrusted = hash_dir(0o777, true);
        let links = tempfile::tempdir().expect("temp dir");
        let link = links.path().join("d");

        point(&link, trusted.path());
        let trust = Arc::new(DataDirTrust::assess(&link));
        assert!(trust.is_trusted());
        point(&link, untrusted.path());
        let engine = ScanEngine::new(ScanConfig::default().with_data_dir_trust(trust)).expect("engine");
        assert!(!engine.report_only());
        let result = engine.scan_bytes(PLANTED, "planted");
        assert_eq!(result.threat_level, crate::result::ThreatLevel::Clean, "{result:?}");

        point(&link, untrusted.path());
        let trust = Arc::new(DataDirTrust::assess(&link));
        assert!(!trust.is_trusted());
        point(&link, trusted.path());
        let engine = ScanEngine::new(ScanConfig::default().with_data_dir_trust(trust)).expect("engine");
        assert!(engine.report_only());
        // The judged (untrusted) directory's database, which lists the
        // planted hash, is not opened at all (design 16.3), and the trusted
        // one the link now names is not read either.
        let result = engine.scan_bytes(PLANTED, "planted");
        assert_eq!(result.threat_level, crate::result::ThreatLevel::Clean, "{result:?}");
        assert!(result.report_only && !result.permits_automatic_action());
        assert!(engine.signatures.as_database().is_none());
    }

    #[test]
    fn rebase_rejects_parent_components_and_absolute_joins() {
        // 2b audit R2-1.
        let work = Path::new("/work/d");
        let given = Path::new("/given/d");
        let bases = [given];
        assert_eq!(
            rebase(Path::new("/given/d/signatures"), &bases, work),
            Some(PathBuf::from("/work/d/signatures"))
        );
        assert_eq!(
            rebase(Path::new("/work/d/yara"), &bases, work),
            Some(PathBuf::from("/work/d/yara"))
        );
        assert_eq!(rebase(Path::new("/given/d/../../etc"), &bases, work), None);
        assert_eq!(rebase(Path::new("/work/d/../../etc"), &bases, work), None);
        assert_eq!(rebase(Path::new("/given/d/a/../../x"), &bases, work), None);
        // An empty base would let an absolute path through as the part below.
        assert_eq!(rebase(Path::new("/etc/passwd"), &[Path::new("")], work), None);
        assert_eq!(rebase(Path::new("/elsewhere/x"), &bases, work), None);
        // The engine refuses such a location.
        let dir = tempfile::tempdir().expect("temp dir");
        let config = ScanConfig::default()
            .with_product_data_dir(dir.path())
            .with_quarantine_dir(dir.path().join("..").join("escape"));
        let err = ScanEngine::new(config).err().expect("refused");
        assert!(format!("{err:#}").contains("not inside the data directory"), "{err:#}");
    }

    #[test]
    fn engine_refuses_locations_outside_or_an_unresolvable_data_dir() {
        let dir = tempfile::tempdir().expect("temp dir");
        let elsewhere = tempfile::tempdir().expect("temp dir");
        let config = ScanConfig::default()
            .with_product_data_dir(dir.path())
            .with_signatures_dir(elsewhere.path().join("signatures"));
        let err = ScanEngine::new(config).err().expect("refused");
        assert!(format!("{err:#}").contains("not inside the data directory"), "{err:#}");
        assert!(!elsewhere.path().join("signatures").exists());

        let missing = dir.path().join("absent");
        let err = ScanEngine::new(ScanConfig::default().with_product_data_dir(&missing))
            .err()
            .expect("refused");
        assert!(format!("{err:#}").contains("cannot be resolved"), "{err:#}");
        assert!(!missing.exists(), "nothing created at the given path");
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
