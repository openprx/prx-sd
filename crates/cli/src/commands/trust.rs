//! `sd trust`: the trust index of default protection (P000 B0 design 1.1,
//! 5.4). `baseline` runs the first-run baseline; `explain` and `list` read
//! the index through the SDK; `allow` (root) records a grant bound to the
//! identity and fingerprint shown; `revoke` removes grants and remembered
//! answers. Grants from a user's own account and `prompts` come with the
//! agent channel (B0-L7).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context as _, Result, bail};
use colored::Colorize as _;
use prx_sd_core::{ScanEngine, ThreatLevel};
use prx_sd_sdk::{Privilege, Sdk, SdkOptions, TrustClassView, TrustExplanation, TrustFilter};
use prx_sd_trust::baseline::{self, BaselineOptions, ScanOutcome};
use prx_sd_trust::explain::store_dir;
use prx_sd_trust::index::{ActiveAllowlist, TrustIndex};
use prx_sd_trust::objsets::read_local_dir;
use prx_sd_trust::pattern::Homes;
use prx_sd_trust::{ObjectSets, TrustClass, TrustStore};

/// The root-owned local additions to the object sets (design 1.6, S4).
const LOCAL_SETS_DIR: &str = "/etc/prx-sd/object-sets.d";

fn safe(text: &str) -> String {
    prx_sd_tui::terminal_safe_path(Path::new(text))
}

fn sdk(data_dir: &Path) -> Result<Sdk> {
    Sdk::open(SdkOptions::new(data_dir)).context("cannot open the data directory")
}

fn is_root(data_dir: &Path) -> Result<bool> {
    Ok(sdk(data_dir)?.privilege() == Privilege::Root)
}

/// The compiled object sets plus the root-owned local additions.
pub fn effective_sets() -> ObjectSets {
    let homes = Homes::system();
    let mut sets = ObjectSets::compiled(&homes);
    let (local, skipped) = read_local_dir(Path::new(LOCAL_SETS_DIR));
    for name in skipped {
        tracing::warn!("object-set file skipped (not root-owned, or writable by others, or invalid): {name}");
    }
    for (id, file) in &local {
        sets.add(*id, file, prx_sd_trust::objsets::Source::Local, &homes);
    }
    sets
}

fn outcome_of(result: &prx_sd_core::ScanResult) -> ScanOutcome {
    if result.skipped.is_some() || !result.incomplete.is_empty() {
        ScanOutcome::Incomplete
    } else if result.threat_level == ThreatLevel::Clean {
        ScanOutcome::Clean
    } else {
        ScanOutcome::Detected
    }
}

/// `sd trust baseline`: index installed packages, verify package caches and
/// learn clean programs in application locations. Runs once per trust
/// store; the service runs it at install (B0-L8).
pub async fn run_baseline(data_dir: &Path, json: bool) -> Result<()> {
    let root = is_root(data_dir)?;
    let homes: Vec<PathBuf> = if root {
        Homes::system().homes.into_iter().map(PathBuf::from).collect()
    } else {
        std::env::var_os("HOME").map(PathBuf::from).into_iter().collect()
    };
    let engine = baseline_engine(data_dir)?;
    let dir = store_dir(data_dir);
    let trust_dir = data_dir.to_path_buf();
    let record = tokio::task::spawn_blocking(move || -> Result<prx_sd_trust::records::BaselineRecord> {
        let store = TrustStore::open(&dir).with_context(|| format!("cannot open the trust store {}", dir.display()))?;
        if let Some(done) = store.baseline()?.and_then(|b| b.finished_ms.map(|at| (b, at))) {
            bail!(
                "the baseline already ran (finished at {} ms since the epoch, {} programs learned); it runs once",
                done.1,
                done.0.learned
            );
        }
        // Filesystem numbers come only from the service's kernel calibration
        // (B0-L2), which saves the table in the store.
        let table = store.fs_table()?;
        if table.is_empty() {
            bail!(
                "the protection service has not calibrated the filesystem table yet; \
                 the baseline runs after the service has started"
            );
        }
        let mut last = 0;
        let mut progress = |rec: &prx_sd_trust::records::BaselineRecord| {
            if !json && rec.inspected >= last + 1000 {
                last = rec.inspected;
                eprintln!("  inspected {} programs, learned {}", rec.inspected, rec.learned);
            }
        };
        let job = BaselineJob {
            trust_dir,
            root,
            homes,
            write_gen: prx_sd_trust::writegen::none(),
        };
        baseline_blocking(&store, &table, &engine, &job, &mut progress)
    })
    .await
    .context("the baseline stopped unexpectedly")??;

    if json {
        println!("{}", serde_json::to_string_pretty(&record)?);
        return Ok(());
    }
    println!("{}", "Trust baseline complete".green().bold());
    println!("  package files:              {}", record.package_files);
    println!("  package-verified:           {}", record.package_verified);
    println!("  verified cached archives:   {}", record.package_archives_verified);
    if record.rpm_no_signed_origin {
        println!(
            "  {}",
            "rpm did not report verified header signatures here; installed rpm packages are not package-verified"
                .yellow()
        );
    }
    println!("  programs inspected:         {}", record.inspected);
    println!("  learned:                    {}", record.learned);
    println!("  skipped, detected:          {}", record.skipped_detected);
    println!("  skipped, scan incomplete:   {}", record.skipped_incomplete);
    println!("  skipped, not eligible:      {}", record.skipped_not_eligible);
    Ok(())
}

/// The scan engine of the baseline, configured from the data directory.
pub fn baseline_engine(data_dir: &Path) -> Result<Arc<ScanEngine>> {
    let trust = super::decide_data_dir(data_dir);
    let mut config = super::data_dir_config(&trust);
    super::apply_config_json(&mut config, &trust, super::read_config_json(&trust).as_ref(), false);
    Ok(Arc::new(
        ScanEngine::new(config).context("failed to initialise scan engine")?,
    ))
}

/// What a baseline run needs besides the store, the table and the engine.
#[derive(Debug, Clone)]
pub struct BaselineJob {
    /// The data directory (sd's private rpm keyring and home).
    pub trust_dir: PathBuf,
    /// Run as root: the system package databases are read.
    pub root: bool,
    /// The homes whose application locations are learned.
    pub homes: Vec<PathBuf>,
    /// Where write generations are read (the kernel's, in the service).
    pub write_gen: Arc<dyn prx_sd_trust::writegen::WriteGenSource>,
}

/// The first-run baseline, shared by `sd trust baseline` and the service
/// (B0-SVC): installed packages, verified package caches, and clean
/// programs in application locations. The caller checks that none ran yet.
pub fn baseline_blocking(
    store: &TrustStore,
    table: &prx_sd_trust::FsTable,
    engine: &ScanEngine,
    job: &BaselineJob,
    progress: &mut dyn FnMut(&prx_sd_trust::records::BaselineRecord),
) -> Result<prx_sd_trust::records::BaselineRecord> {
    let sets = effective_sets();
    let id = store.baseline()?.map_or(1, |b| b.id.saturating_add(1));
    // sd's private rpm keyring and empty rpm home, in the data directory
    // (security-tools); only root reads the system rpm database (design 1.1).
    let rpm_dirs = job.root.then(|| prx_sd_trust::rpm::RpmDirs::under(&job.trust_dir));
    let mut opts = BaselineOptions::system(job.homes.clone(), prx_sd_trust::now_ms(), id, rpm_dirs);
    opts.write_gen = Arc::clone(&job.write_gen);
    // The engine scans the bytes of the descriptor the baseline keyed,
    // never the file by its path again (audit M8).
    let max_file = opts.max_file;
    let scan = |file: &std::fs::File, path: &Path| -> ScanOutcome {
        read_descriptor(file, max_file).map_or(ScanOutcome::Incomplete, |bytes| {
            outcome_of(&engine.scan_bytes(&bytes, &path.to_string_lossy()))
        })
    };
    Ok(baseline::run(
        store,
        table,
        &sets,
        &opts,
        &scan,
        baseline::has_origin_url,
        progress,
    )?)
}

/// The options of a package re-import by the service: the system homes,
/// root, and the kernel's write generations.
#[cfg(all(target_os = "linux", feature = "ebpf"))]
pub fn reindex_options(job: &BaselineJob) -> BaselineOptions {
    let rpm_dirs = job.root.then(|| prx_sd_trust::rpm::RpmDirs::under(&job.trust_dir));
    let mut opts = BaselineOptions::system(job.homes.clone(), prx_sd_trust::now_ms(), 0, rpm_dirs);
    opts.write_gen = Arc::clone(&job.write_gen);
    opts
}

/// The content of `file` from offset 0, at most `max` bytes; `None` when it
/// cannot be read whole.
fn read_descriptor(file: &std::fs::File, max: u64) -> Option<Vec<u8>> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let mut f = file.try_clone().ok()?;
    f.seek(SeekFrom::Start(0)).ok()?;
    let mut bytes = Vec::new();
    f.take(max.saturating_add(1)).read_to_end(&mut bytes).ok()?;
    (bytes.len() as u64 <= max).then_some(bytes)
}

fn absolute(path: &Path) -> Result<PathBuf> {
    path.canonicalize()
        .with_context(|| format!("cannot resolve {}", prx_sd_tui::terminal_safe_path(path)))
}

fn print_explanation(path: &Path, e: &TrustExplanation) {
    println!("{}", prx_sd_tui::terminal_safe_path(path).bold());
    let class = serde_json::to_value(e.class)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    let class = if e.class == TrustClassView::Untrusted {
        class.red().to_string()
    } else {
        class.green().to_string()
    };
    println!("  class:       {class}");
    println!("  reason:      {}", e.reason);
    let origin = serde_json::to_string(&e.origin).unwrap_or_default();
    println!("  origin:      {}", safe(&origin));
    if let Some(at) = e.first_seen {
        println!("  first seen:  {}", at.to_rfc3339());
    }
    if let Some(sha) = &e.sha256 {
        println!("  sha256:      {sha}");
    }
    if !e.identity_bits.is_empty() {
        println!("  identity:    {}", e.identity_bits.join(", "));
    }
    if !e.sets.is_empty() {
        println!("  object sets: {}", e.sets.join(", "));
    }
    for uid in &e.granted_by {
        println!("  allowed by:  uid {uid}");
    }
    if e.index_missing {
        println!("  {}", "no trust index yet: run `sd trust baseline`".yellow());
    }
}

/// `sd trust explain <path>`.
pub async fn run_explain(data_dir: &Path, path: &Path, json: bool) -> Result<()> {
    let path = absolute(path)?;
    let e = sdk(data_dir)?.trust_explain(&path).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&e)?);
    } else {
        print_explanation(&path, &e);
    }
    Ok(())
}

/// Parses a class name as `sd trust list --class` takes it.
pub fn parse_class(name: &str) -> Result<TrustClassView, String> {
    TrustClass::ALL
        .into_iter()
        .find(|c| c.as_str() == name || c.as_str().replace('-', "_") == name)
        .map(TrustClassView::from)
        .ok_or_else(|| {
            let names: Vec<&str> = TrustClass::ALL.iter().map(|c| c.as_str()).collect();
            format!("unknown class `{name}`; one of {}", names.join(", "))
        })
}

/// `sd trust list`.
pub async fn run_list(data_dir: &Path, class: Option<TrustClassView>, limit: usize, json: bool) -> Result<()> {
    let mut filter = TrustFilter::default().with_limit(limit);
    if let Some(class) = class {
        filter = filter.with_class(class);
    }
    let entries = sdk(data_dir)?.trust_list(filter).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&entries)?);
        return Ok(());
    }
    if entries.is_empty() {
        println!("No entries.");
        return Ok(());
    }
    for e in &entries {
        let class = serde_json::to_value(e.class)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        let by = e.granted_by.map_or_default(|u| format!(" (uid {u})"));
        println!("{class:<18} {}{by}", safe(&e.first_path));
    }
    println!("{} entries", entries.len());
    Ok(())
}

/// Who a grant by root is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantFor {
    /// The user who ran sudo (`SUDO_UID`).
    Invoker,
    /// One uid.
    Uid(u32),
    /// Every user (stored as uid 0).
    Everyone,
}

/// The uid a grant is stored under: 0 is every user.
fn grant_uid(target: GrantFor, sudo_uid: Option<&str>) -> Result<u32> {
    match target {
        GrantFor::Everyone => Ok(0),
        GrantFor::Uid(u) => Ok(u),
        GrantFor::Invoker => match sudo_uid.and_then(|v| v.trim().parse::<u32>().ok()) {
            Some(u) => Ok(u),
            None => bail!("say whom the grant is for: run it through sudo, or pass --user <UID> or --all-users"),
        },
    }
}

/// Lower-case hex of a digest.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Whether `typed` confirms the fingerprint `sha` (hex): at least `min`
/// leading characters, case ignored.
fn confirms(typed: &str, sha: &str, min: usize) -> bool {
    let typed = typed.trim().to_ascii_lowercase();
    typed.len() >= min && typed.len() <= sha.len() && sha.starts_with(&typed)
}

/// SHA-256 of the whole content of an open file.
fn sha256_of(file: &std::fs::File) -> Result<[u8; 32]> {
    Ok(prx_sd_trust::index::hash_file(file)
        .context("cannot read the file")?
        .sha256
        .0)
}

/// `sd trust allow <path>` (root, 5.4): shows the program's record and
/// fingerprint, asks for the fingerprint back (or takes `--fingerprint`),
/// and records a `user-allowed` grant bound to the identity that was shown
/// (object, change time, size): a file changed in between is refused.
pub async fn run_allow(
    data_dir: &Path,
    path: &Path,
    reason: Option<String>,
    target: GrantFor,
    fingerprint: Option<String>,
) -> Result<()> {
    if !is_root(data_dir)? {
        bail!(
            "granting trust needs root: run `sudo sd trust allow <PATH>` (allowing from your own account comes with the protection agent)"
        );
    }
    let uid = grant_uid(target, std::env::var("SUDO_UID").ok().as_deref())?;
    if fingerprint.is_none() && !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        bail!("no terminal to confirm on: pass --fingerprint with 16 or more leading characters of the SHA-256");
    }
    let path = absolute(path)?;
    let e = sdk(data_dir)?.trust_explain(&path).await?;
    print_explanation(&path, &e);
    let dir = store_dir(data_dir);
    if !dir.is_dir() {
        bail!("no trust index yet: start the protection service, or run `sd trust baseline`");
    }
    let shown = prx_sd_tui::terminal_safe_path(&path);
    let opened = path.clone();
    let (store, file, id, sha) = tokio::task::spawn_blocking(move || -> Result<_> {
        let store = TrustStore::open(&dir).context("cannot open the trust store")?;
        let (file, _) = prx_sd_trust::fsutil::open_regular(&opened).context("cannot open the file")?;
        let id = store
            .fs_table()?
            .identity(&file)
            .context("this file's filesystem holds no trust")?;
        let sha = sha256_of(&file)?;
        Ok((store, file, id, sha))
    })
    .await
    .context("allow stopped unexpectedly")??;
    let sha_hex = hex(&sha);
    let index = TrustIndex::new(&store, ActiveAllowlist::default());
    let now = index.classify(&id, uid)?;
    let whom = if uid == 0 {
        "every user".to_owned()
    } else {
        format!("uid {uid}")
    };
    if now.class.is_trusted() {
        println!(
            "{shown} is already trusted for {whom} ({}); nothing to do",
            now.class.as_str()
        );
        return Ok(());
    }
    println!("  sha256:      {sha_hex}");
    println!("  grant for:   {whom}");
    let ok = if let Some(f) = fingerprint {
        confirms(&f, &sha_hex, 16)
    } else {
        println!("Type the first 8 characters of the SHA-256 to allow it (anything else cancels):");
        let mut line = String::new();
        std::io::stdin()
            .read_line(&mut line)
            .context("cannot read the answer")?;
        confirms(&line, &sha_hex, 8)
    };
    if !ok {
        bail!("the fingerprint did not match; nothing was granted");
    }
    // The identity bound now must be the one shown (a change rewrites the
    // change time), and the service loads grants only for known records.
    let current = store
        .fs_table()?
        .identity(&file)
        .context("cannot derive the file's identity")?;
    if store.provenance(&id)?.is_none() {
        let mut p = prx_sd_trust::provenance::Provenance::untrusted(
            prx_sd_trust::provenance::Origin::Unknown,
            prx_sd_trust::now_ms(),
            &path,
        );
        p.sha256 = Some(prx_sd_trust::Sha256(sha));
        store.put_provenance(id, &p)?;
    }
    let reason = reason.unwrap_or_else(|| "allowed by root with sd trust allow".to_owned());
    index.grant(id, current, uid, &reason, false)?;
    println!(
        "{shown}: allowed for {whom}. Default protection treats it as trusted within a minute, until its content changes."
    );
    Ok(())
}

/// `sd trust revoke <path>`: removes the caller's grant and remembered
/// answers for the file's identity; root removes every grant and answer.
pub async fn run_revoke(data_dir: &Path, path: &Path) -> Result<()> {
    let path = absolute(path)?;
    let uid = match sdk(data_dir)?.privilege() {
        Privilege::User { uid } => uid,
        _ => 0,
    };
    let dir = store_dir(data_dir);
    let shown = prx_sd_tui::terminal_safe_path(&path);
    let removed = tokio::task::spawn_blocking(move || -> Result<u64> {
        if !dir.is_dir() {
            return Ok(0);
        }
        let store = TrustStore::open(&dir).context("cannot open the trust store")?;
        let table = store.fs_table()?;
        let file = std::fs::File::open(&path).context("cannot open the file")?;
        let id = table.identity(&file).context("cannot derive the file's identity")?;
        Ok(TrustIndex::new(&store, ActiveAllowlist::default()).revoke(id, uid)?)
    })
    .await
    .context("revoke stopped unexpectedly")??;
    println!("{shown}: {removed} grant(s) removed; remembered answers cleared");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grants_by_root_go_to_the_user_who_ran_sudo() {
        assert_eq!(grant_uid(GrantFor::Invoker, Some("1000")).unwrap(), 1000);
        assert!(grant_uid(GrantFor::Invoker, None).is_err());
        assert!(grant_uid(GrantFor::Invoker, Some("x")).is_err());
        assert_eq!(grant_uid(GrantFor::Uid(1001), Some("1000")).unwrap(), 1001);
        assert_eq!(grant_uid(GrantFor::Everyone, Some("1000")).unwrap(), 0);
    }

    #[test]
    fn the_fingerprint_must_be_typed_back() {
        let sha = hex(&[0xab; 32]);
        assert!(confirms("abababab", &sha, 8));
        assert!(confirms(" ABABABAB\n", &sha, 8), "case and whitespace are ignored");
        assert!(!confirms("abababa", &sha, 8), "too short");
        assert!(!confirms("y", &sha, 8));
        assert!(!confirms("abababac", &sha, 8));
        assert!(!confirms("abababababababab", &sha, 17));
        assert!(confirms(&sha, &sha, 16));
        assert!(!confirms(&format!("{sha}00"), &sha, 16));
    }

    #[test]
    fn the_fingerprint_is_the_sha256_of_the_content() {
        let t = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(t.path(), b"abc").unwrap();
        let f = std::fs::File::open(t.path()).unwrap();
        assert_eq!(
            hex(&sha256_of(&f).unwrap()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn class_names_parse_both_spellings() {
        assert_eq!(parse_class("package-verified"), Ok(TrustClassView::PackageVerified));
        assert_eq!(parse_class("user_allowed"), Ok(TrustClassView::UserAllowed));
        assert!(parse_class("trusted").is_err());
    }
}
