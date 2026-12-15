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
use prx_sd_trust::pkgdb::PackageFiles;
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

/// Largest file `sd trust allow` scans; a larger one is allowed unscanned,
/// with a note.
const ALLOW_SCAN_MAX: u64 = 256 << 20;

/// The scan engine `sd trust allow` checks a file with before it grants:
/// `None`, with a note, when it cannot be built (the grant goes on: a
/// broken signature set must not lock a user out of their own program).
async fn allow_engine(data_dir: &Path) -> Option<Arc<ScanEngine>> {
    println!("Scanning for known malware...");
    let dir = data_dir.to_path_buf();
    match tokio::task::spawn_blocking(move || baseline_engine(&dir)).await {
        Ok(Ok(engine)) => Some(engine),
        Ok(Err(e)) => {
            println!("  note: the malware scan is not available ({e:#}); allowing without it");
            None
        }
        Err(e) => {
            println!("  note: the malware scan is not available ({e}); allowing without it");
            None
        }
    }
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
    let scan = |file: &std::fs::File, path: &Path| -> ScanOutcome { scan_descriptor(engine, file, path, max_file) };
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
/// The engine's verdict on the content of an open file (never reopened by
/// its path): files over `max` bytes are incomplete.
pub fn scan_descriptor(engine: &ScanEngine, file: &std::fs::File, path: &Path, max: u64) -> ScanOutcome {
    read_descriptor(file, max).map_or(ScanOutcome::Incomplete, |bytes| {
        outcome_of(&engine.scan_bytes(&bytes, &path.to_string_lossy()))
    })
}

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
    #[cfg(target_os = "linux")]
    if let Some(mount) = std::fs::read_to_string("/proc/self/mountinfo")
        .ok()
        .and_then(|t| snap_image_of(&t, path))
    {
        println!(
            "  image:       snap store image {}: the service trusts its programs while it is mounted, once it has verified the image (not kept in the index)",
            safe(&mount)
        );
    }
}

/// The mount point of the snap store image `path` lies on (the longest
/// matching `squashfs` mount at `/snap/<name>/<revision>`), from the text
/// of `/proc/self/mountinfo`.
#[cfg(target_os = "linux")]
fn snap_image_of(mountinfo: &str, path: &Path) -> Option<String> {
    mountinfo
        .lines()
        .filter_map(prx_sd_realtime::taint::parse_mountinfo_line)
        .filter(|m| m.fstype == "squashfs" && prx_sd_realtime::taint::snap_image_file(&m.mount_point).is_some())
        .filter(|m| path.starts_with(&m.mount_point))
        .max_by_key(|m| m.mount_point.len())
        .map(|m| m.mount_point)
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

/// What `sd trust allow` grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Allow {
    /// Trust: the program is no longer governed.
    Trust,
    /// Only the send after a document read (`--send`, a remembered Allow
    /// answer of the user, design 4.3); the program stays governed.
    Send,
}

/// `sd trust allow <path>` (root, 5.4): shows the program's record and
/// fingerprint, asks for the fingerprint back (or takes `--fingerprint`),
/// and records a `user-allowed` grant bound to the identity that was shown
/// (object, change time, size): a file changed in between is refused. With
/// `--send` it records the user's Allow answer for sending instead.
pub async fn run_allow(
    data_dir: &Path,
    path: &Path,
    reason: Option<String>,
    target: GrantFor,
    fingerprint: Option<String>,
    what: Allow,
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
    if path.is_dir() {
        if what == Allow::Send {
            bail!("--send is given to one program, not to a folder");
        }
        return run_allow_folder(data_dir, &path, reason, uid, fingerprint).await;
    }
    if what == Allow::Send && uid == 0 {
        bail!("a permission to send is given to one user: run it through sudo, or pass --user <UID>");
    }
    let e = sdk(data_dir)?.trust_explain(&path).await?;
    print_explanation(&path, &e);
    let dir = store_dir(data_dir);
    if !dir.is_dir() {
        bail!("no trust index yet: start the protection service, or run `sd trust baseline`");
    }
    let shown = prx_sd_tui::terminal_safe_path(&path);
    let opened = path.clone();
    let engine = allow_engine(data_dir).await;
    let (store, file, id, sha, scanned) = tokio::task::spawn_blocking(move || -> Result<_> {
        let store = TrustStore::open(&dir).context("cannot open the trust store")?;
        let (file, _) = prx_sd_trust::fsutil::open_regular(&opened).context("cannot open the file")?;
        let id = store
            .fs_table()?
            .identity(&file)
            .context("this file's filesystem holds no trust")?;
        let sha = sha256_of(&file)?;
        let scanned = engine.map(|e| scan_descriptor(&e, &file, &opened, ALLOW_SCAN_MAX));
        Ok((store, file, id, sha, scanned))
    })
    .await
    .context("allow stopped unexpectedly")??;
    match scanned {
        Some(ScanOutcome::Detected) => {
            bail!("the malware scanner flags this file; nothing was granted (`sd scan` shows the finding)")
        }
        Some(ScanOutcome::Incomplete) => println!("  note: the file could not be scanned whole; allowing without it"),
        Some(ScanOutcome::Clean) | None => {}
    }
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
    if what == Allow::Send {
        println!("  allows:      sending what it read (it stays restricted otherwise)");
    }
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
    if what == Allow::Send {
        if current != id {
            bail!("the file changed after it was shown; nothing was allowed");
        }
        let answer = prx_sd_trust::Answer {
            trigger: prx_sd_trust::PromptTrigger::DocumentSend,
            allow: true,
            at_ms: prx_sd_trust::now_ms(),
            uid,
        };
        if !index.remember_answer(id, answer)? {
            bail!("the program's record is gone; nothing was allowed");
        }
        println!(
            "{shown}: may send what it read, for {whom}. A run that is waiting can retry within a few seconds; it stays restricted otherwise, until its content changes."
        );
        return Ok(());
    }
    let reason = reason.unwrap_or_else(|| "allowed by root with sd trust allow".to_owned());
    index.grant(id, current, uid, &reason, false)?;
    println!(
        "{shown}: allowed for {whom}. Default protection treats it as trusted within a minute, until its content changes."
    );
    Ok(())
}

/// Most code files one folder grant covers.
#[cfg_attr(not(unix), allow(dead_code))]
const FOLDER_MAX: usize = 50_000;

/// Directories never allowed as a whole: pseudo and temporary filesystems.
const FOLDER_REFUSED: [&str; 6] = ["/proc", "/sys", "/dev", "/run", "/tmp", "/var/tmp"];

/// Why `dir` may not be allowed as one application folder, if it may not:
/// a top-level directory, a pseudo or temporary filesystem, a home, or a
/// directory of a home many programs share.
fn folder_refusal(dir: &Path, homes: &[PathBuf]) -> Option<&'static str> {
    if dir
        .components()
        .filter(|c| matches!(c, std::path::Component::Normal(_)))
        .count()
        < 2
    {
        return Some("a top-level directory is not one application");
    }
    if FOLDER_REFUSED.iter().any(|r| dir.starts_with(r)) {
        return Some("a pseudo or temporary filesystem holds no application");
    }
    for home in homes {
        if dir == home {
            return Some("a home is not one application");
        }
        if let Ok(rel) = dir.strip_prefix(home)
            && prx_sd_trust::selfupdate::SHARED_DIRS
                .iter()
                .any(|s| rel == Path::new(s))
        {
            return Some("this directory is shared by many programs");
        }
    }
    None
}

/// One code file of a folder being allowed, as shown.
#[cfg_attr(not(unix), allow(dead_code))]
struct FolderFile {
    path: PathBuf,
    id: prx_sd_trust::IdentityKey,
    sha: [u8; 32],
    bits: u16,
    size: u64,
    scan: Option<ScanOutcome>,
}

/// The code files of `dir` not yet trusted for `uid`, with their identity
/// and digest; files on other filesystems or without trust are left out.
#[cfg(unix)]
fn folder_files(
    store: &TrustStore,
    dir: &Path,
    uid: u32,
    engine: Option<&ScanEngine>,
) -> Result<(Vec<FolderFile>, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    let table = store.fs_table()?;
    let index = TrustIndex::new(store, ActiveAllowlist::default());
    let dev = prx_sd_realtime::taint::dev_major_minor(std::fs::symlink_metadata(dir)?.dev());
    let sets = effective_sets();
    let mut out = Vec::new();
    let mut trusted = 0u64;
    let mut failed: Option<anyhow::Error> = None;
    crate::commands::b0::images::code_files(dir, dev, &sets, |file, path, bits| {
        if failed.is_some() {
            return;
        }
        if out.len() >= FOLDER_MAX {
            failed = Some(anyhow::anyhow!(
                "more than {FOLDER_MAX} program files: allow a smaller folder"
            ));
            return;
        }
        let Ok(id) = table.identity(file) else { return };
        if index.classify(&id, uid).is_ok_and(|c| c.class.is_trusted()) {
            trusted += 1;
            return;
        }
        match sha256_of(file) {
            Ok(sha) => out.push(FolderFile {
                path: path.to_path_buf(),
                id,
                sha,
                bits,
                size: file.metadata().map_or(0, |m| m.len()),
                scan: engine.map(|e| scan_descriptor(e, file, path, ALLOW_SCAN_MAX)),
            }),
            Err(e) => failed = Some(e.context(prx_sd_tui::terminal_safe_path(path))),
        }
    });
    if let Some(e) = failed {
        return Err(e);
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok((out, trusted))
}

#[cfg(not(unix))]
fn folder_files(
    _store: &TrustStore,
    _dir: &Path,
    _uid: u32,
    _engine: Option<&ScanEngine>,
) -> Result<(Vec<FolderFile>, u64)> {
    bail!("allowing a folder needs Linux")
}

/// The fingerprint of a folder grant: SHA-256 over one line per file,
/// `<sha256> <path relative to the folder>`, in path order.
fn folder_fingerprint(dir: &Path, files: &[FolderFile]) -> String {
    let mut list = Vec::new();
    for f in files {
        let rel = f.path.strip_prefix(dir).unwrap_or(&f.path);
        list.extend_from_slice(hex(&f.sha).as_bytes());
        list.push(b' ');
        list.extend_from_slice(rel.as_os_str().as_encoded_bytes());
        list.push(b'\n');
    }
    hex(&prx_sd_trust::Sha256::digest(&list).0)
}

/// `sd trust allow <folder>` (root): every program file in one application
/// folder at once (a hand-installed browser or IDE), confirmed by the
/// fingerprint of the whole list; each grant is bound to its file as
/// shown. The application's own updates inside the folder keep the trust
/// ([`prx_sd_trust::selfupdate`]).
async fn run_allow_folder(
    data_dir: &Path,
    dir: &Path,
    reason: Option<String>,
    uid: u32,
    fingerprint: Option<String>,
) -> Result<()> {
    let homes: Vec<PathBuf> = Homes::system().homes.into_iter().map(PathBuf::from).collect();
    if let Some(why) = folder_refusal(dir, &homes) {
        bail!(
            "{} cannot be allowed as a whole: {why}",
            prx_sd_tui::terminal_safe_path(dir)
        );
    }
    let store_path = store_dir(data_dir);
    if !store_path.is_dir() {
        bail!("no trust index yet: start the protection service, or run `sd trust baseline`");
    }
    let shown = prx_sd_tui::terminal_safe_path(dir);
    println!("{}", shown.bold());
    let engine = allow_engine(data_dir).await;
    println!("Reading the program files of the folder...");
    let walked = dir.to_path_buf();
    let (store, files, trusted) = tokio::task::spawn_blocking(move || -> Result<_> {
        let store = TrustStore::open(&store_path).context("cannot open the trust store")?;
        let (files, trusted) = folder_files(&store, &walked, uid, engine.as_deref())?;
        Ok((store, files, trusted))
    })
    .await
    .context("allow stopped unexpectedly")??;
    let reason = reason.unwrap_or_else(|| format!("folder {shown} allowed by root with sd trust allow"));
    let grant = Listed {
        what: "folder",
        base: dir.to_path_buf(),
        shown,
        reason,
        uid,
        after: "the application's own updates inside the folder stay trusted",
    };
    grant_listed(store, files, trusted, &grant, Confirm::Fingerprint(fingerprint)).await
}

/// A list of program files about to be allowed as one grant.
struct Listed {
    /// "folder" or "package", for the messages.
    what: &'static str,
    /// What the fingerprint's paths are relative to.
    base: PathBuf,
    shown: String,
    reason: String,
    uid: u32,
    /// What the closing line adds about updates.
    after: &'static str,
}

/// How a list grant is confirmed.
enum Confirm {
    /// Typed back on the terminal, or `--fingerprint` (16 or more characters).
    Fingerprint(Option<String>),
    /// Already bound (a package grant for the installed version the caller
    /// named, after the system's password prompt).
    Bound,
}

/// Checks the scan results of `files`, shows the list, confirms it and
/// grants each file still as it was read.
async fn grant_listed(
    store: TrustStore,
    files: Vec<FolderFile>,
    trusted: u64,
    g: &Listed,
    confirm: Confirm,
) -> Result<()> {
    let uid = g.uid;
    let flagged: Vec<&FolderFile> = files.iter().filter(|f| f.scan == Some(ScanOutcome::Detected)).collect();
    if !flagged.is_empty() {
        for f in flagged.iter().take(5) {
            println!("  flagged: {}", prx_sd_tui::terminal_safe_path(&f.path));
        }
        bail!(
            "the malware scanner flags {} file(s) of this {}; nothing was granted",
            flagged.len(),
            g.what
        );
    }
    let unscanned = files.iter().filter(|f| f.scan == Some(ScanOutcome::Incomplete)).count();
    if unscanned > 0 {
        println!("  note: {unscanned} file(s) could not be scanned whole");
    }
    let whom = if uid == 0 {
        "every user".to_owned()
    } else {
        format!("uid {uid}")
    };
    if files.is_empty() {
        println!("No untrusted program files in it ({trusted} already trusted); nothing to do");
        return Ok(());
    }
    let bytes: u64 = files.iter().map(|f| f.size).sum();
    for f in files.iter().take(10) {
        println!("  {}", prx_sd_tui::terminal_safe_path(&f.path));
    }
    if files.len() > 10 {
        println!("  ... and {} more", files.len() - 10);
    }
    let fp = folder_fingerprint(&g.base, &files);
    println!(
        "  program files: {} ({} MiB), {trusted} already trusted",
        files.len(),
        bytes >> 20
    );
    println!("  fingerprint: {fp}");
    println!("  grant for:   {whom}");
    let ok = match confirm {
        Confirm::Bound => true,
        Confirm::Fingerprint(Some(f)) => confirms(&f, &fp, 16),
        Confirm::Fingerprint(None) => {
            println!("Type the first 8 characters of the fingerprint to allow all of them (anything else cancels):");
            let mut line = String::new();
            std::io::stdin()
                .read_line(&mut line)
                .context("cannot read the answer")?;
            confirms(&line, &fp, 8)
        }
    };
    if !ok {
        bail!("the fingerprint did not match; nothing was granted");
    }
    let reason = g.reason.clone();
    let (granted, changed) = tokio::task::spawn_blocking(move || -> Result<(u64, u64)> {
        let table = store.fs_table()?;
        let index = TrustIndex::new(&store, ActiveAllowlist::default());
        let (mut granted, mut changed) = (0u64, 0u64);
        for f in &files {
            // Bound to the file as shown: one changed since is left out.
            let current = prx_sd_trust::fsutil::open_regular(&f.path)
                .ok()
                .and_then(|(file, _)| table.identity(&file).ok());
            if current != Some(f.id) {
                changed += 1;
                continue;
            }
            if store.provenance(&f.id)?.is_none() {
                let mut p = prx_sd_trust::provenance::Provenance::untrusted(
                    prx_sd_trust::provenance::Origin::Unknown,
                    prx_sd_trust::now_ms(),
                    &f.path,
                );
                p.sha256 = Some(prx_sd_trust::Sha256(f.sha));
                p.bits = f.bits;
                store.put_provenance(f.id, &p)?;
            }
            match index.grant(f.id, f.id, uid, &reason, false) {
                Ok(()) => granted += 1,
                Err(_) => changed += 1,
            }
        }
        Ok((granted, changed))
    })
    .await
    .context("allow stopped unexpectedly")??;
    println!(
        "{}: {granted} program files allowed for {whom}{}. Default protection treats them as trusted within a minute, and {}.",
        g.shown,
        if changed > 0 {
            format!(" ({changed} changed since they were read and were left out)")
        } else {
            String::new()
        },
        g.after
    );
    Ok(())
}

/// Package names of dpkg, rpm, pacman and apk: letters, digits and `+-._@`.
pub fn package_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('-')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || "+-._@".contains(c))
}

/// The installed version and files of rpm package `name`, from rpm itself:
/// the absolute binary, a cleared environment and an empty home of its own,
/// so no user macro or configuration file changes the answer.
#[cfg(unix)]
fn rpm_package_files(data_dir: &Path, name: &str) -> Option<(String, PackageFiles)> {
    use prx_sd_trust::rpm::{RPM_BINARY, RPM_ENV, RPM_HOME_VARS, prepare_home};
    if !Path::new(RPM_BINARY).is_file() {
        return None;
    }
    let home = store_dir(data_dir).join("rpm-allow-home");
    prepare_home(&home).ok()?;
    let run = |args: &[&str]| {
        let mut cmd = std::process::Command::new(RPM_BINARY);
        cmd.env_clear().envs(RPM_ENV);
        for var in RPM_HOME_VARS {
            cmd.env(var, &home);
        }
        cmd.args(args)
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
    };
    let version = run(&["-q", "--qf", "%{VERSION}-%{RELEASE}", "--", name]);
    let files = run(&["-q", "--dump", "--", name]);
    let _ = std::fs::remove_dir(&home);
    Some((version?, prx_sd_trust::pkgdb::rpm_dump_files(&files?)))
}

/// The code files among `paths` not yet trusted for `uid`, and the files
/// that no longer match the digest their package recorded (left out).
#[cfg(unix)]
fn listed_files(
    store: &TrustStore,
    paths: &PackageFiles,
    uid: u32,
    engine: Option<&ScanEngine>,
) -> Result<(Vec<FolderFile>, u64, Vec<PathBuf>)> {
    let table = store.fs_table()?;
    let index = TrustIndex::new(store, ActiveAllowlist::default());
    let sets = effective_sets();
    let mut out = Vec::new();
    let mut trusted = 0u64;
    let mut altered = Vec::new();
    for (path, recorded) in paths {
        let Some((file, bits)) = crate::commands::b0::images::code_file(path, &sets) else {
            continue;
        };
        if out.len() >= FOLDER_MAX {
            bail!("more than {FOLDER_MAX} program files");
        }
        let Ok(id) = table.identity(&file) else { continue };
        if index.classify(&id, uid).is_ok_and(|c| c.class.is_trusted()) {
            trusted += 1;
            continue;
        }
        let digests = prx_sd_trust::index::hash_file(&file)
            .with_context(|| format!("cannot read {}", prx_sd_tui::terminal_safe_path(path)))?;
        if recorded.is_some_and(|d| !digests.matches(d)) {
            altered.push(path.clone());
            continue;
        }
        out.push(FolderFile {
            path: path.clone(),
            id,
            sha: digests.sha256.0,
            bits,
            size: file.metadata().map_or(0, |m| m.len()),
            scan: engine.map(|e| scan_descriptor(e, &file, path, ALLOW_SCAN_MAX)),
        });
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok((out, trusted, altered))
}

#[cfg(not(unix))]
fn listed_files(
    _store: &TrustStore,
    _paths: &PackageFiles,
    _uid: u32,
    _engine: Option<&ScanEngine>,
) -> Result<(Vec<FolderFile>, u64, Vec<PathBuf>)> {
    bail!("allowing a package needs Linux")
}

#[cfg(not(unix))]
fn rpm_package_files(_data_dir: &Path, _name: &str) -> Option<(String, PackageFiles)> {
    None
}

/// `sd trust allow --package <NAME>` (root): every program file of one
/// installed package at once (a browser or an editor installed from a
/// downloaded .deb or .rpm, whose files are never package-verified), with
/// the same scan and binding as a folder grant. Confirmed by the list's
/// fingerprint, or, without a terminal, by `--package-version` naming the
/// installed version (the button of a protection notice, after the
/// system's password prompt).
pub async fn run_allow_package(
    data_dir: &Path,
    name: &str,
    version: Option<String>,
    reason: Option<String>,
    target: GrantFor,
    fingerprint: Option<String>,
) -> Result<()> {
    if !is_root(data_dir)? {
        bail!("granting trust needs root: run `sudo sd trust allow --package <NAME>`");
    }
    if !package_name_ok(name) {
        bail!(
            "not a package name: {}",
            prx_sd_tui::terminal_safe_path(Path::new(name))
        );
    }
    let uid = grant_uid(target, std::env::var("SUDO_UID").ok().as_deref())?;
    let confirm = match (&version, fingerprint) {
        (Some(_), None) => Confirm::Bound,
        (_, f @ Some(_)) => Confirm::Fingerprint(f),
        (None, None) if std::io::IsTerminal::is_terminal(&std::io::stdin()) => Confirm::Fingerprint(None),
        (None, None) => {
            bail!("no terminal to confirm on: pass --fingerprint, or --package-version with the installed version")
        }
    };
    let found = prx_sd_trust::pkgdb::package_files(Path::new("/"), name)
        .map(|(m, v, f)| (m.as_str().to_owned(), v, f))
        .or_else(|| rpm_package_files(data_dir, name).map(|(v, f)| ("rpm".to_owned(), v, f)));
    let Some((manager, installed, paths)) = found else {
        bail!(
            "no installed package is named {}",
            prx_sd_tui::terminal_safe_path(Path::new(name))
        );
    };
    if let Some(v) = &version
        && *v != installed
    {
        bail!(
            "{} is installed at version {}, not {}; nothing was granted",
            prx_sd_tui::terminal_safe_path(Path::new(name)),
            prx_sd_tui::terminal_safe_path(Path::new(&installed)),
            prx_sd_tui::terminal_safe_path(Path::new(v))
        );
    }
    let store_path = store_dir(data_dir);
    if !store_path.is_dir() {
        bail!("no trust index yet: start the protection service, or run `sd trust baseline`");
    }
    let shown = format!(
        "package {} {} ({manager})",
        prx_sd_tui::terminal_safe_path(Path::new(name)),
        prx_sd_tui::terminal_safe_path(Path::new(&installed))
    );
    println!("{}", shown.bold());
    let engine = allow_engine(data_dir).await;
    println!("Reading the program files of the package...");
    let (store, files, trusted, altered) = tokio::task::spawn_blocking(move || -> Result<_> {
        let store = TrustStore::open(&store_path).context("cannot open the trust store")?;
        let (files, trusted, altered) = listed_files(&store, &paths, uid, engine.as_deref())?;
        Ok((store, files, trusted, altered))
    })
    .await
    .context("allow stopped unexpectedly")??;
    if !altered.is_empty() {
        for p in altered.iter().take(5) {
            println!(
                "  changed since it was installed: {}",
                prx_sd_tui::terminal_safe_path(p)
            );
        }
        println!(
            "{} file(s) no longer match what the package installed and are left out.",
            altered.len()
        );
    }
    let reason = reason.unwrap_or_else(|| format!("{shown} allowed by root with sd trust allow --package"));
    let grant = Listed {
        what: "package",
        base: PathBuf::from("/"),
        shown,
        reason,
        uid,
        after: "a new version of the package is trusted only once it comes from a signed repository or is allowed again",
    };
    grant_listed(store, files, trusted, &grant, confirm).await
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
    fn whole_homes_and_shared_directories_are_not_one_application() {
        let homes = vec![PathBuf::from("/home/a")];
        let refused = |d: &str| folder_refusal(Path::new(d), &homes).is_some();
        for d in [
            "/",
            "/opt",
            "/home",
            "/home/a",
            "/home/a/.local/share",
            "/home/a/Downloads",
            "/tmp/x",
            "/proc/1",
        ] {
            assert!(refused(d), "{d}");
        }
        for d in [
            "/opt/firefox",
            "/home/a/firefox",
            "/home/a/.local/share/JetBrains/Toolbox",
            "/home/a/Downloads/app-1.0",
        ] {
            assert!(!refused(d), "{d}");
        }
    }

    #[test]
    fn folder_fingerprint_covers_names_and_contents() {
        let file = |p: &str, b: u8| FolderFile {
            path: PathBuf::from(p),
            id: prx_sd_trust::IdentityKey {
                obj: prx_sd_trust::ObjKey {
                    fs: 1,
                    subvol: 0,
                    ino: 1,
                    generation: 0,
                },
                ctime_ns: 0,
                size: 0,
            },
            sha: [b; 32],
            bits: 0,
            size: 0,
            scan: None,
        };
        let dir = Path::new("/opt/app");
        let a = folder_fingerprint(dir, &[file("/opt/app/a", 1), file("/opt/app/b", 2)]);
        assert_eq!(a.len(), 64);
        assert_ne!(
            a,
            folder_fingerprint(dir, &[file("/opt/app/a", 1), file("/opt/app/c", 2)])
        );
        assert_ne!(
            a,
            folder_fingerprint(dir, &[file("/opt/app/a", 1), file("/opt/app/b", 3)])
        );
    }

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

    /// A package name reaches rpm's command line: only the characters
    /// package names use, never an option.
    #[cfg(target_os = "linux")]
    #[test]
    fn explain_names_the_snap_image_a_path_is_on() {
        let info = "29 1 7:3 / /snap/firefox/5091 ro,nodev,relatime shared:12 - squashfs /dev/loop3 ro\n\
                    30 1 7:4 / /snap/hello/x1 ro,nodev,relatime shared:13 - squashfs /dev/loop4 ro\n\
                    31 1 0:5 / /tmp rw - tmpfs tmpfs rw\n";
        assert_eq!(
            snap_image_of(info, Path::new("/snap/firefox/5091/usr/lib/firefox/firefox")).as_deref(),
            Some("/snap/firefox/5091")
        );
        assert_eq!(
            snap_image_of(info, Path::new("/snap/hello/x1/bin/hello")),
            None,
            "sideload"
        );
        assert_eq!(snap_image_of(info, Path::new("/tmp/a")), None);
    }

    #[test]
    fn package_names_are_plain() {
        for ok in [
            "google-chrome-stable",
            "code",
            "libstdc++6",
            "zoom_x86_64",
            "python3.12",
            "pkg@1",
        ] {
            assert!(package_name_ok(ok), "{ok}");
        }
        for bad in ["", "-qa", "a b", "x;rm", "a/b", "../x", "x\n"] {
            assert!(!package_name_ok(bad), "{bad:?}");
        }
    }
}
