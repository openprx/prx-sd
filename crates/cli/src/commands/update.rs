use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use colored::Colorize;
use indicatif::{ProgressBar, ProgressStyle};
use prx_sd_core::{DataDirTrust, ScanEngine};
use prx_sd_signatures::embedded::EMBEDDED_RULE_FILES;
use prx_sd_signatures::summary::{self, PRODUCT_VERSION, SummaryStatus};
use serde::Deserialize;

use super::update_staging;

/// GitHub repository that hosts the signature database.
const SIGNATURES_REPO: &str = "sylvode/sd-signatures";

/// GitHub API endpoint for the latest commit on main.
const GITHUB_API_COMMITS: &str = "https://api.github.com/repos/sylvode/sd-signatures/commits?per_page=1&sha=main";

/// Start of the tarball URL of one commit (`<prefix><sha>.tar.gz`).
const TARBALL_URL_PREFIX: &str = "https://github.com/sylvode/sd-signatures/archive/";

/// User-Agent header required by GitHub API.
const USER_AGENT: &str = "prx-sd-updater";

/// GitHub API commit response (minimal fields).
#[derive(Debug, Deserialize)]
struct GitHubCommit {
    sha: String,
    commit: GitHubCommitInner,
}

#[derive(Debug, Deserialize)]
struct GitHubCommitInner {
    committer: GitHubCommitter,
    message: String,
}

#[derive(Debug, Deserialize)]
struct GitHubCommitter {
    date: String,
}

/// Read the local commit SHA that was last synced.
pub(super) fn read_local_commit(data_dir: &Path) -> Option<String> {
    let version_file = data_dir.join("signatures").join("commit_sha");
    std::fs::read_to_string(version_file).ok().map(|s| s.trim().to_string())
}

/// Write the commit SHA after a successful update.
fn write_local_commit(data_dir: &Path, sha: &str) -> Result<()> {
    let sig_dir = ensure_signatures_dir(data_dir)?;
    std::fs::write(sig_dir.join("commit_sha"), sha)?;
    Ok(())
}

/// `signatures/` below `data_dir`, created with mode `0700` when it is
/// missing (Unix; a umask can only take bits away, so it never becomes
/// writable by group or others and then refused by the gate, audit F-5).
/// An existing directory is left as it is.
fn ensure_signatures_dir(data_dir: &Path) -> Result<std::path::PathBuf> {
    let sig_dir = data_dir.join("signatures");
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(&sig_dir)
        .with_context(|| format!("failed to create {}", sig_dir.display()))?;
    Ok(sig_dir)
}

/// Load config to get a potentially user-overridden server URL.
/// If a custom `update_server_url` is configured, return it; otherwise `None`
/// to use the default GitHub-based mechanism.
fn load_custom_server_url(trust: &DataDirTrust) -> Option<String> {
    let val = super::read_config_json(trust)?;
    val.get("update_server_url")
        .and_then(|v| v.as_str())
        .map(std::string::ToString::to_string)
}

/// Build an HTTP client with GitHub-compatible headers.
pub(super) fn build_client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(120))
        .user_agent(USER_AGENT)
        .build()
        .context("failed to build HTTP client")
}

/// After an update, build an engine once and write the YARA counts (P008
/// batch 2 design 6.2), unless the counts already match the rule files as
/// they are now (nothing was installed that changes them). `data_dir` is the
/// trusted directory `trust` judged.
fn refresh_yara_summary(data_dir: &Path, trust: &Arc<DataDirTrust>) {
    let fingerprint = summary::fingerprint(
        PRODUCT_VERSION,
        EMBEDDED_RULE_FILES,
        Some(&data_dir.join("yara")),
        Some(&data_dir.join("yara-local")),
    );
    if matches!(
        summary::summary_status(data_dir, &fingerprint, PRODUCT_VERSION),
        SummaryStatus::Current(_)
    ) {
        return;
    }
    println!("{} Counting YARA rules...", ">>>".cyan().bold());
    let mut config = super::data_dir_config(trust);
    super::apply_yara_levels(&mut config, super::read_config_json(trust).as_ref());
    match ScanEngine::new(config) {
        Ok(engine) => {
            super::write_yara_summary(&engine);
            let report = engine.yara.load_report();
            println!(
                "  {} rules in {} files ({} failed)",
                report.compiled_rules, report.compiled_files, report.failed_count
            );
        }
        Err(e) => eprintln!("  {} failed to count YARA rules: {e:#}", "warning:".yellow()),
    }
}

/// The refusal of the self-hosted update protocol (`--server-url`,
/// `update_server_url`): this version has no client for it. The old client
/// asked for a `/manifest.json` that `update-server` does not serve and
/// stored the payload where nothing read it, while reporting success
/// (audit 2026-12-14 F5); signed updates from a self-hosted server come with
/// the verified update path.
pub(super) fn self_hosted_refusal(url: &str) -> String {
    format!(
        "update server {} is set (--server-url or update_server_url in config.json), but this version cannot update \
         from a self-hosted server; nothing was downloaded. Remove the setting to update from \
         github.com/{SIGNATURES_REPO}",
        summary::display_text(url)
    )
}

/// The `update_server_url` of `config.json`, when set and not empty.
pub(super) fn configured_server_url(trust: &DataDirTrust) -> Option<String> {
    load_custom_server_url(trust).filter(|url| !url.trim().is_empty())
}

pub async fn run(
    check_only: bool,
    force: bool,
    server_url: Option<String>,
    from_dir: Option<PathBuf>,
    data_dir: &Path,
) -> Result<()> {
    // An untrusted data directory is never updated (audit N2): as root with a
    // user's data directory, nothing is written into it. The decision is
    // made once, and every read and write of the update goes below the
    // directory it judged, never through the path as given, which a link
    // could redirect while the download runs (audit M1).
    let trust = super::decide_data_dir(data_dir);
    super::refuse_automatic_actions_if_untrusted(&trust, true);
    let Some(work) = trust.trusted_dir() else {
        anyhow::bail!("{}", prx_sd_core::untrusted_data_dir_message(data_dir));
    };
    if let Some(offline_root) = from_dir {
        return run_signed_offline_update(work.to_path_buf(), offline_root, check_only, force).await;
    }
    // Every run, even when already current, repairs the modes of what an
    // earlier version installed (P008 2b-F): the loader skips rule files
    // writable by group or others. It runs before the gate, so that it also
    // runs when the gate refuses (audit 2b-F3 F-5); it only removes write
    // bits from `yara/` and `ioc/`.
    if !check_only {
        super::install_modes::repair(work);
    }
    // The signature database through the gate (design 16.4), before
    // anything is downloaded or installed: a database that fails the entry
    // check is refused with exit status 2. A check alone opens nothing.
    let db = if check_only {
        None
    } else {
        Some(super::require_signature_db(&trust, "update")?)
    };
    // The self-hosted protocol is refused before any request and before
    // anything is installed.
    if let Some(url) = server_url
        .filter(|u| !u.trim().is_empty())
        .or_else(|| configured_server_url(&trust))
    {
        anyhow::bail!("{}", self_hosted_refusal(&url));
    }

    let prev_gen = std::fs::read_to_string(work.join("signatures").join("commit_sha"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let result = run_github_update(check_only, force, work, db.as_ref()).await;
    // And again after the install, also a partial one: the archive's modes
    // (GitHub's are 0664) must not reach the loader (audit MF-1).
    if !check_only {
        super::install_modes::repair(work);
    }
    if !check_only {
        let now = chrono::Utc::now();
        let ledger_path = work.join("reload-ledger.json");
        let receipt_path = work.join("update-receipt.json");
        let after_gen = std::fs::read_to_string(work.join("signatures").join("commit_sha"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if result.is_ok() {
            refresh_yara_summary(work, &trust);
            if let Some(new_gen) = after_gen {
                let mut ledger = prx_sd_updater::ReloadLedger::load(&ledger_path).unwrap_or_default();
                let update_id = format!("cli-upd-{}", now.timestamp());
                ledger.record_desired(&new_gen);
                ledger.record_installed_with_id(&update_id, &new_gen);
                let _ = ledger.save_atomic(&ledger_path);
                let receipt = prx_sd_updater::UpdatePipelineReceipt::installed_atomically(&new_gen, prev_gen, now);
                let _ = receipt.save_atomic(&receipt_path);
            }
        } else if let (Err(err), Some(prev)) = (&result, prev_gen) {
            let receipt = prx_sd_updater::UpdatePipelineReceipt::rolled_back(
                after_gen.unwrap_or_else(|| "candidate".to_string()),
                prev,
                vec![prx_sd_updater::ConsumerKind::Sdk],
                err.to_string(),
                now,
            );
            let _ = receipt.save_atomic(&receipt_path);
        }
    }
    result
}

async fn run_signed_offline_update(work: PathBuf, offline_root: PathBuf, check_only: bool, force: bool) -> Result<()> {
    tokio::task::spawn_blocking(move || -> Result<()> {
        let keys = prx_sd_updater::keys::compiled_default()
            .map_err(|e| anyhow::anyhow!("signing keyring unavailable: {e}"))?;
        let version = prx_sd_updater::Semver::parse(env!("CARGO_PKG_VERSION")).unwrap_or(prx_sd_updater::Semver {
            major: 0,
            minor: 2,
            patch: 3,
        });
        let coord = prx_sd_updater::UpdateCoordinator::new(&work, version);
        let src = prx_sd_updater::UpdateSource::Directory { root: offline_root };
        let opts = prx_sd_updater::UpdateOptions {
            check_only,
            reinstall_same_serial: force,
            ..prx_sd_updater::UpdateOptions::default()
        };
        let report = coord
            .run(&keys, &src, &[prx_sd_updater::SetKind::Signatures], &opts, &|_| {})
            .map_err(|e| anyhow::anyhow!("offline signed update failed: {e}"))?;
        match report.outcome(prx_sd_updater::SetKind::Signatures) {
            Some(prx_sd_updater::KindResult::Updated { serial, .. }) => {
                let now = chrono::Utc::now();
                let gen_id = format!("signed-serial-{serial}");
                let ledger_path = work.join("reload-ledger.json");
                let mut ledger = prx_sd_updater::ReloadLedger::load(&ledger_path).unwrap_or_default();
                ledger.record_desired(&gen_id);
                ledger.record_installed_with_id(format!("offline-upd-{serial}"), &gen_id);
                let _ = ledger.save_atomic(&ledger_path);
                let receipt = prx_sd_updater::UpdatePipelineReceipt::installed_atomically(&gen_id, None, now);
                let _ = receipt.save_atomic(&work.join("update-receipt.json"));
                println!(
                    "{} Installed signed signatures generation {serial}.",
                    "OK".green().bold()
                );
                Ok(())
            }
            Some(prx_sd_updater::KindResult::UpToDate { serial }) => {
                println!(
                    "{} Signed signatures generation {serial} is up to date.",
                    "OK".green().bold()
                );
                Ok(())
            }
            Some(prx_sd_updater::KindResult::UpdateAvailable { serial, .. }) => {
                println!(
                    "{} Signed signatures update available: generation {serial}.",
                    "UPDATE".yellow().bold()
                );
                Ok(())
            }
            Some(prx_sd_updater::KindResult::Refused { error }) => {
                anyhow::bail!("offline signed update refused: {error}")
            }
            Some(prx_sd_updater::KindResult::Unavailable) | None => {
                anyhow::bail!("no signed signatures release found in offline source")
            }
            Some(prx_sd_updater::KindResult::RolledBack { serial, .. }) => {
                println!("{} Rolled back signatures to generation {serial}.", "OK".green().bold());
                Ok(())
            }
        }
    })
    .await
    .context("offline update task panicked")?
}

/// The newest commit of `main` of the signature repository.
pub(super) struct RemoteCommit {
    /// The commit id, checked ([`is_commit_id`]).
    pub sha: String,
    /// The committer date as GitHub gives it.
    pub date: String,
    /// The first line of the commit message, untrusted text.
    pub subject: String,
}

/// Whether `s` is a full commit id: 40 (SHA-1) or 64 (SHA-256) lowercase
/// hexadecimal digits, as the SDK's update job accepts.
fn is_commit_id(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The first 12 characters of a commit id for display; `s` itself when it
/// is shorter or not ASCII.
fn short(s: &str) -> &str {
    s.get(..12).unwrap_or(s)
}

/// The tarball URL of commit `sha`: the archive installed is the commit
/// read and recorded, never a later head of `main` (audit 2026-12-14 F3).
fn tarball_url(sha: &str) -> Result<String> {
    anyhow::ensure!(
        is_commit_id(sha),
        "the signature repository returned an invalid commit id"
    );
    Ok(format!("{TARBALL_URL_PREFIX}{sha}.tar.gz"))
}

/// Ask GitHub for the newest commit of `main` of the signature repository.
pub(super) async fn latest_commit(client: &reqwest::Client) -> Result<RemoteCommit> {
    let commits: Vec<GitHubCommit> = client
        .get(github_url(GITHUB_API_COMMITS))
        .send()
        .await
        .context("failed to reach GitHub API")?
        .error_for_status()
        .context("GitHub API returned an error")?
        .json()
        .await
        .context("failed to parse GitHub API response")?;
    let latest = commits
        .into_iter()
        .next()
        .context("no commits found in signatures repository")?;
    anyhow::ensure!(
        is_commit_id(&latest.sha),
        "the signature repository returned an invalid commit id"
    );
    let subject = latest
        .commit
        .message
        .lines()
        .next()
        .unwrap_or("(no message)")
        .to_string();
    Ok(RemoteCommit {
        sha: latest.sha,
        date: latest.commit.committer.date,
        subject,
    })
}

/// Download the tarball of commit `sha`.
pub(super) async fn download_commit(client: &reqwest::Client, sha: &str) -> Result<Vec<u8>> {
    let url = tarball_url(sha)?;
    let bytes = client
        .get(github_url(&url))
        .send()
        .await
        .context("failed to download signatures tarball")?
        .error_for_status()
        .context("tarball download failed")?
        .bytes()
        .await
        .context("failed to read tarball")?;
    Ok(bytes.to_vec())
}

/// What [`install_tarball`] put in place.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct Installed {
    /// Tarball entries rejected while unpacking (links, devices, unsafe
    /// paths).
    pub rejected_entries: usize,
    /// `.yar` and `.yara` files in the new `yara/`, when the tarball has one.
    pub yara_files: Option<usize>,
    /// Files in the new `ioc/`, when the tarball has one.
    pub ioc_files: Option<usize>,
    /// The hash import, when the tarball has `hashes/`.
    pub hashes: Option<HashImport>,
}

/// Install `tarball`, the archive of commit `sha`, into the trusted data
/// directory `data_dir`, hashes into `db`.
///
/// Unpacked into a staging directory inside `data_dir` (regular files and
/// directories only). The new `yara/` and `ioc/` replace the old trees as a
/// whole, so a rule withdrawn upstream is gone after the update, as with the
/// SDK's update job. Any file of `hashes/` that cannot be read or imported
/// fails the install. `signatures/commit_sha` is written last, only when
/// every step succeeded, so a failed install is retried by the next update
/// (audit 2026-12-14 F4).
pub(super) fn install_tarball(
    tarball: &[u8],
    sha: &str,
    data_dir: &Path,
    db: &prx_sd_signatures::SignatureDatabase,
) -> Result<Installed> {
    anyhow::ensure!(is_commit_id(sha), "invalid commit id");
    let decoder = flate2::read::GzDecoder::new(tarball);
    let mut archive = tar::Archive::new(decoder);

    // Inside the data directory, never the system temporary directory, and
    // normalised: regular files and directories only (P008 batch 2 design
    // 4.6). Leftovers of an interrupted update go first.
    match update_staging::cleanup_stale_staging(data_dir) {
        Ok(0) => {}
        Ok(n) => tracing::info!(removed = n, "stale update staging removed"),
        Err(e) => tracing::warn!(error = %format!("{e:#}"), "stale update staging not removed"),
    }
    let tmp_dir = update_staging::staging_dir(data_dir)?;
    let extracted = update_staging::extract_normalised(&mut archive, tmp_dir.path())
        .context("failed to extract signatures tarball")?;
    let mut installed = Installed {
        rejected_entries: extracted.rejected,
        ..Installed::default()
    };

    // GitHub tarballs extract to a directory like `prx-sd-signatures-<sha>/`.
    let extracted_root = find_extracted_root(tmp_dir.path())?;

    let yara_src = extracted_root.join("yara");
    if yara_src.is_dir() {
        update_staging::replace_tree(&tmp_dir, &yara_src, data_dir, "yara")?;
        let yara_dst = data_dir.join("yara");
        installed.yara_files = Some(count_files_with_ext(&yara_dst, "yar") + count_files_with_ext(&yara_dst, "yara"));
    }
    let ioc_src = extracted_root.join("ioc");
    if ioc_src.is_dir() {
        update_staging::replace_tree(&tmp_dir, &ioc_src, data_dir, "ioc")?;
        installed.ioc_files = Some(count_files(&data_dir.join("ioc")));
    }
    let hashes_src = extracted_root.join("hashes");
    if hashes_src.is_dir() {
        installed.hashes = Some(import_hash_directory(&hashes_src, db)?);
    }

    write_local_commit(data_dir, sha)?;
    Ok(installed)
}

/// Update signatures from the GitHub `prx-sd-signatures` repository.
/// `db` is the signature database opened through the gate (`None` for a
/// check only).
async fn run_github_update(
    check_only: bool,
    force: bool,
    data_dir: &Path,
    db: Option<&prx_sd_signatures::SignatureDatabase>,
) -> Result<()> {
    let local_sha = read_local_commit(data_dir);

    println!("{} Checking for signature updates...", ">>>".cyan().bold());
    println!("  Source: github.com/{SIGNATURES_REPO}");
    if let Some(ref sha) = local_sha {
        println!("  Local:  {}", summary::display_text(short(sha)));
    } else {
        println!("  Local:  (not yet synced)");
    }

    let client = build_client()?;
    let remote = latest_commit(&client).await?;
    println!(
        "  Remote: {} ({})",
        short(&remote.sha),
        summary::display_text(&remote.date)
    );
    println!("  Commit: {}", summary::display_text(&remote.subject));

    let up_to_date = local_sha.as_deref() == Some(remote.sha.as_str());

    if up_to_date && !force {
        println!("\n{} Signatures are up to date.", "OK".green().bold());
        return Ok(());
    }

    if check_only {
        if up_to_date {
            println!("\n{} Already up to date.", "OK".green().bold());
        } else {
            println!(
                "\n{} Update available: {} -> {}",
                "UPDATE".yellow().bold(),
                local_sha
                    .as_deref()
                    .map_or_else(|| "(none)".to_string(), |s| summary::display_text(short(s))),
                short(&remote.sha),
            );
        }
        return Ok(());
    }
    let db = db.context("signature database not opened")?;

    println!("\n{} Downloading signatures...", ">>>".cyan().bold());
    let pb = ProgressBar::new_spinner();
    pb.set_style(
        ProgressStyle::with_template("{spinner:.green} {msg}").unwrap_or_else(|_| ProgressStyle::default_spinner()),
    );
    pb.set_message(format!("downloading commit {}...", short(&remote.sha)));
    pb.enable_steady_tick(std::time::Duration::from_millis(100));
    let tarball = download_commit(&client, &remote.sha).await;
    let tarball = match tarball {
        Ok(t) => t,
        Err(e) => {
            pb.finish_and_clear();
            return Err(e);
        }
    };
    pb.set_message(format!("downloaded {} bytes, installing...", tarball.len()));
    let installed = install_tarball(&tarball, &remote.sha, data_dir, db);
    pb.finish_and_clear();
    let installed = installed?;

    if installed.rejected_entries > 0 {
        println!(
            "  {} {} tarball entries rejected (links, devices or unsafe paths)",
            "warning:".yellow(),
            installed.rejected_entries
        );
    }
    if let Some(n) = installed.yara_files {
        println!("  {} {n} YARA rule files installed", "OK".green());
    }
    if let Some(n) = installed.ioc_files {
        println!("  {} {n} IOC blocklists installed", "OK".green());
    }
    if let Some(hashes) = installed.hashes {
        if hashes.imported > 0 {
            println!("  {} {} hash entries imported", "OK".green(), hashes.imported);
        }
        if hashes.rejected_lines > 0 {
            eprintln!(
                "  {} {} hash lines rejected (not 32, 40 or 64 hex digits)",
                "warning:".yellow(),
                hashes.rejected_lines
            );
        }
    }
    println!(
        "\n{} Signatures updated to {} ({}).",
        "OK".green().bold(),
        short(&remote.sha),
        summary::display_text(&remote.date),
    );

    Ok(())
}

/// Find the top-level directory inside the extracted tarball (the staging
/// directory also holds its lock file).
pub(super) fn find_extracted_root(tmp_dir: &Path) -> Result<std::path::PathBuf> {
    for entry in std::fs::read_dir(tmp_dir).context("failed to read extracted directory")? {
        let entry = entry.context("failed to read extracted directory")?;
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            return Ok(entry.path());
        }
    }
    anyhow::bail!("extracted tarball is empty")
}

/// Count files in a directory tree with a given extension.
fn count_files_with_ext(dir: &Path, ext: &str) -> usize {
    walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file() && e.path().extension().is_some_and(|x| x.eq_ignore_ascii_case(ext)))
        .count()
}

/// Count all files in a directory tree.
fn count_files(dir: &Path) -> usize {
    walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .count()
}

/// The result of importing a `hashes/` tree.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) struct HashImport {
    /// Entries imported.
    pub imported: usize,
    /// Lines that are not 32, 40 or 64 hex digits.
    pub rejected_lines: usize,
}

/// Import all hash files (`.txt`, `.csv`) of the downloaded `hashes_dir`
/// into `db`, the signature database the gate opened (design 16.4). A file
/// that cannot be listed, read or decoded as UTF-8, or whose entries the
/// database does not take, fails the whole import (audit 2026-12-14 F4):
/// the caller then does not record the commit.
fn import_hash_directory(hashes_dir: &Path, db: &prx_sd_signatures::SignatureDatabase) -> Result<HashImport> {
    let mut counts = HashImport::default();
    for entry in walkdir::WalkDir::new(hashes_dir).follow_links(false) {
        let entry = entry.context("failed to list the downloaded hash files")?;
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext != "txt" && ext != "csv" {
            continue;
        }
        let shown = path.strip_prefix(hashes_dir).unwrap_or(path).display().to_string();
        let content =
            std::fs::read_to_string(path).with_context(|| format!("failed to read hash file hashes/{shown}"))?;

        // Routed by hex length (32 MD5, 40 SHA-1, 64 SHA-256), as `sd import`.
        let parsed = prx_sd_signatures::parse_hash_list(&content);
        counts.rejected_lines += parsed.rejected;
        if !parsed.entries.is_empty() {
            let imported = db
                .import_entries(&parsed.entries)
                .with_context(|| format!("failed to import hash file hashes/{shown}"))?;
            counts.imported += imported.total();
        }
    }
    Ok(counts)
}

/// `url` (a GitHub URL above).
#[cfg(not(test))]
const fn github_url(url: &str) -> &str {
    url
}

/// Unit tests serve GitHub from a local server: `url` with its scheme and
/// host replaced by [`TEST_GITHUB_ORIGIN`], when a test set it.
#[cfg(test)]
fn github_url(url: &str) -> String {
    TEST_GITHUB_ORIGIN.get().map_or_else(
        || url.to_string(),
        |origin| {
            let path = url.splitn(4, '/').nth(3).unwrap_or_default();
            format!("{origin}/{path}")
        },
    )
}

/// Origin (`http://127.0.0.1:port`) of the local server that stands in for
/// GitHub in unit tests.
#[cfg(test)]
static TEST_GITHUB_ORIGIN: std::sync::OnceLock<String> = std::sync::OnceLock::new();

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// Audit F-5: `signatures/` is created with mode 0700, not with the
    /// umask's mode, and an existing one is left as it is.
    #[cfg(unix)]
    #[test]
    fn signatures_dir_is_created_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let sig = ensure_signatures_dir(dir.path()).unwrap();
        assert_eq!(std::fs::metadata(&sig).unwrap().permissions().mode() & 0o777, 0o700);
        write_local_commit(dir.path(), "abc").unwrap();
        assert_eq!(std::fs::read_to_string(sig.join("commit_sha")).unwrap(), "abc");
        std::fs::set_permissions(&sig, std::fs::Permissions::from_mode(0o750)).unwrap();
        ensure_signatures_dir(dir.path()).unwrap();
        assert_eq!(std::fs::metadata(&sig).unwrap().permissions().mode() & 0o777, 0o750);
    }

    /// A tarball laid out like GitHub's, every entry with GitHub's modes
    /// (files 0664, directories 0775).
    #[cfg(unix)]
    fn github_like_tarball() -> Vec<u8> {
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast()));
        let mut dir = |path: &str| {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_mode(0o775);
            header.set_size(0);
            header.set_cksum();
            builder.append_data(&mut header, path, std::io::empty()).unwrap();
        };
        for path in [
            "prx-sd-signatures-main/",
            "prx-sd-signatures-main/yara/",
            "prx-sd-signatures-main/yara/feed/",
            "prx-sd-signatures-main/ioc/",
        ] {
            dir(path);
        }
        for (path, body) in [
            (
                "prx-sd-signatures-main/yara/feed/one.yar",
                "rule Tar_One { strings: $m = \"TAR_ONE\" condition: $m }",
            ),
            (
                "prx-sd-signatures-main/yara/feed/two.yar",
                "rule Tar_Two { strings: $m = \"TAR_TWO\" condition: $m }",
            ),
            (
                "prx-sd-signatures-main/yara/top.yar",
                "rule Tar_Top { strings: $m = \"TAR_TOP\" condition: $m }",
            ),
            ("prx-sd-signatures-main/ioc/ips.txt", "192.0.2.1\n"),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_mode(0o664);
            header.set_size(u64::try_from(body.len()).unwrap());
            header.set_cksum();
            builder.append_data(&mut header, path, body.as_bytes()).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    /// The commit the local stand-in for GitHub reports.
    const TEST_COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    /// Serve `count` requests from `listener`: the commit list for the API
    /// path, the tarball for anything else. Returns the request lines.
    #[cfg(unix)]
    fn serve_github(
        listener: std::net::TcpListener,
        tarball: Vec<u8>,
        count: usize,
    ) -> std::thread::JoinHandle<Vec<String>> {
        use std::io::{BufRead as _, Write as _};
        std::thread::spawn(move || {
            let commits = br#"[{"sha":"0123456789abcdef0123456789abcdef01234567","commit":{"committer":{"date":"2026-12-07T00:00:00Z"},"message":"sync"}}]"#;
            let mut requests = Vec::new();
            for stream in listener.incoming().take(count) {
                let mut stream = stream.unwrap();
                let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
                let mut request = String::new();
                reader.read_line(&mut request).unwrap();
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                        break;
                    }
                }
                let (kind, body): (&str, &[u8]) = if request.contains("/repos/") {
                    ("application/json", commits)
                } else {
                    ("application/gzip", &tarball)
                };
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
                .unwrap();
                stream.write_all(body).unwrap();
                requests.push(request.trim_end().to_string());
            }
            requests
        })
    }

    /// Audit MF-1: the first update of a fresh data directory, from a
    /// tarball with GitHub's 0664/0775 modes, leaves every rule file
    /// loadable.
    #[cfg(unix)]
    #[tokio::test]
    async fn first_update_from_a_0664_tarball_loads_every_rule_file() {
        use std::os::unix::fs::PermissionsExt as _;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        TEST_GITHUB_ORIGIN
            .set(format!("http://{}", listener.local_addr().unwrap()))
            .unwrap();
        let server = serve_github(listener, github_like_tarball(), 2);
        let dir = tempfile::tempdir().unwrap();
        run(false, false, None, None, dir.path()).await.unwrap();
        let requests = server.join().unwrap();
        // Audit 2026-12-14 F3: the tarball asked for is the commit read,
        // never the moving head of `main`.
        assert_eq!(
            requests.get(1).map(String::as_str),
            Some(format!("GET /sylvode/sd-signatures/archive/{TEST_COMMIT}.tar.gz HTTP/1.1").as_str()),
            "{requests:?}"
        );
        assert_eq!(read_local_commit(dir.path()).as_deref(), Some(TEST_COMMIT));
        let mode = |rel: &str| std::fs::metadata(dir.path().join(rel)).unwrap().permissions().mode() & 0o022;
        for rel in [
            "yara",
            "yara/feed",
            "yara/feed/one.yar",
            "yara/feed/two.yar",
            "yara/top.yar",
            "ioc/ips.txt",
        ] {
            assert_eq!(mode(rel), 0, "{rel} writable by group or others");
        }
        let written = summary::read_summary(dir.path()).unwrap();
        assert_eq!(written.report.failed_count, 0, "{:?}", written.report.failed_files);
        assert_eq!(
            written.report.compiled_files,
            u64::try_from(EMBEDDED_RULE_FILES.len()).unwrap() + 3
        );
    }

    #[test]
    fn update_writes_summary() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("signatures")).unwrap();
        std::fs::create_dir_all(dir.path().join("yara/elastic")).unwrap();
        std::fs::write(
            dir.path().join("yara/elastic/u.yar"),
            "rule Update_Rule { strings: $m = \"UPDATE_MARK\" condition: $m }",
        )
        .unwrap();
        let trust = super::super::decide_data_dir(dir.path());
        refresh_yara_summary(dir.path(), &trust);
        let written = summary::read_summary(dir.path()).unwrap();
        assert_eq!(written.report.compiled_files, 6);
        // Unchanged rule files: the counts are current, nothing is rebuilt.
        refresh_yara_summary(dir.path(), &trust);
        assert_eq!(
            summary::read_summary(dir.path()).unwrap().written_at,
            written.written_at
        );
        // A newly installed file makes them stale and they are rewritten.
        std::fs::write(
            dir.path().join("yara/elastic/v.yar"),
            "rule Update_Rule_2 { strings: $m = \"UPDATE_MARK_2\" condition: $m }",
        )
        .unwrap();
        refresh_yara_summary(dir.path(), &trust);
        assert_eq!(summary::read_summary(dir.path()).unwrap().report.compiled_files, 7);
    }

    /// Audit 2026-12-14 F3: the tarball URL names the commit, and only a
    /// full hexadecimal commit id is accepted.
    #[test]
    fn tarball_url_is_pinned_to_a_full_commit_id() {
        assert_eq!(
            tarball_url(TEST_COMMIT).unwrap(),
            format!("https://github.com/sylvode/sd-signatures/archive/{TEST_COMMIT}.tar.gz")
        );
        for bad in [
            "",
            "main",
            "0123456789abcdef",
            "0123456789abcdef0123456789abcdef012345678",
            "0123456789abcdef0123456789abcdef0123456g",
            "0123456789ABCDEF0123456789ABCDEF01234567",
            "../../../../../../../../../../../evil/x",
        ] {
            assert!(tarball_url(bad).is_err(), "{bad:?} accepted");
        }
        assert_eq!(short(TEST_COMMIT), "0123456789ab");
        assert_eq!(short("abc"), "abc");
        assert_eq!(short("ééééééé"), "éééééé");
    }

    /// A gzip tarball of `entries` (path, contents) below
    /// `prx-sd-signatures-<commit>/`.
    fn commit_tarball(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast()));
        for (path, body) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_mode(0o644);
            header.set_size(u64::try_from(body.len()).unwrap());
            header.set_cksum();
            builder
                .append_data(&mut header, format!("prx-sd-signatures-{TEST_COMMIT}/{path}"), *body)
                .unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    }

    /// Audit 2026-12-14 F4 and A03: a hash file that cannot be read fails
    /// the install and the commit is not recorded, so the next update tries
    /// again; a good install records it, and a rule file withdrawn upstream
    /// is gone afterwards.
    #[test]
    fn install_records_the_commit_only_after_every_step_succeeded() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().canonicalize().unwrap().join("data");
        std::fs::create_dir_all(data.join("signatures")).unwrap();
        let trust = super::super::decide_data_dir(&data);
        let prx_sd_core::SignatureDbOpen::Opened(db) = prx_sd_core::open_signature_db(&trust).unwrap() else {
            panic!("signature database not opened in {}", data.display());
        };
        let rule = b"rule Install_One { strings: $m = \"INSTALL_ONE\" condition: $m }".as_slice();
        let hash = format!("{} Test.Install.Hash\n", "ab".repeat(32));

        // Not UTF-8: the install fails and records nothing.
        let bad = commit_tarball(&[
            ("yara/feed/one.yar", rule),
            ("hashes/sha256/bad.txt", b"\xff\xfe not text\n"),
        ]);
        let err = install_tarball(&bad, TEST_COMMIT, &data, &db).unwrap_err();
        assert!(format!("{err:#}").contains("hashes/sha256/bad.txt"), "{err:#}");
        assert_eq!(read_local_commit(&data), None);

        // Every step succeeds: the commit is recorded last.
        let good = commit_tarball(&[
            ("yara/feed/one.yar", rule),
            ("yara/feed/two.yar", rule),
            ("ioc/ips.txt", b"192.0.2.1\n"),
            ("hashes/sha256/good.txt", hash.as_bytes()),
        ]);
        let installed = install_tarball(&good, TEST_COMMIT, &data, &db).unwrap();
        assert_eq!(installed.yara_files, Some(2));
        assert_eq!(installed.ioc_files, Some(1));
        assert_eq!(installed.hashes.map(|h| h.imported), Some(1));
        assert_eq!(read_local_commit(&data).as_deref(), Some(TEST_COMMIT));

        // Upstream withdraws two.yar: it is gone after the next install.
        let withdrawn = commit_tarball(&[("yara/feed/one.yar", rule)]);
        install_tarball(&withdrawn, TEST_COMMIT, &data, &db).unwrap();
        assert!(data.join("yara/feed/one.yar").exists());
        assert!(!data.join("yara/feed/two.yar").exists());

        // An invalid commit id is refused before anything is unpacked.
        assert!(install_tarball(&good, "main", &data, &db).is_err());
    }

    /// Audit 2026-12-14 F5: the self-hosted protocol is refused before
    /// anything is downloaded or written, from the flag and from
    /// `config.json`; an empty setting counts as not set.
    #[tokio::test]
    async fn self_hosted_update_server_is_refused_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().canonicalize().unwrap().join("data");
        std::fs::create_dir_all(data.join("signatures")).unwrap();
        let err = run(
            false,
            false,
            Some("https://updates.example.invalid".to_string()),
            None,
            &data,
        )
        .await
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("cannot update from a self-hosted server"),
            "{err:#}"
        );
        assert_eq!(read_local_commit(&data), None);
        assert!(!data.join("signatures/version").exists());
        assert!(!data.join("signatures/update.bin").exists());

        std::fs::write(
            data.join("config.json"),
            r#"{"update_server_url": "https://updates.example.invalid"}"#,
        )
        .unwrap();
        let err = run(true, false, None, None, &data).await.unwrap_err();
        assert!(format!("{err:#}").contains("update_server_url"), "{err:#}");
        let trust = super::super::decide_data_dir(&data);
        assert_eq!(
            configured_server_url(&trust).as_deref(),
            Some("https://updates.example.invalid")
        );
        std::fs::write(data.join("config.json"), r#"{"update_server_url": "  "}"#).unwrap();
        assert_eq!(configured_server_url(&trust), None);
    }
}
