use std::path::Path;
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
const SIGNATURES_REPO: &str = "openprx/prx-sd-signatures";

/// GitHub API endpoint for the latest commit on main.
const GITHUB_API_COMMITS: &str = "https://api.github.com/repos/openprx/prx-sd-signatures/commits?per_page=1&sha=main";

/// Tarball download URL for the main branch.
const TARBALL_URL: &str = "https://github.com/openprx/prx-sd-signatures/archive/refs/heads/main.tar.gz";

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
fn read_local_commit(data_dir: &Path) -> Option<String> {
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
fn build_client() -> Result<reqwest::Client> {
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

pub async fn run(check_only: bool, force: bool, server_url: Option<String>, data_dir: &Path) -> Result<()> {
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

    // If a custom server URL is provided (CLI flag or config), use the legacy
    // update-server protocol. Otherwise, use GitHub-based updates.
    let custom_url = server_url.or_else(|| load_custom_server_url(&trust));
    let result = if let Some(url) = custom_url {
        run_legacy_server(check_only, force, &url, work).await
    } else {
        run_github_update(check_only, force, work, db.as_ref()).await
    };
    // And again after the install, also a partial one: the archive's modes
    // (GitHub's are 0664) must not reach the loader (audit MF-1).
    if !check_only {
        super::install_modes::repair(work);
    }
    if result.is_ok() && !check_only {
        refresh_yara_summary(work, &trust);
    }
    result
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
        println!("  Local:  {}", &sha[..sha.len().min(12)]);
    } else {
        println!("  Local:  (not yet synced)");
    }

    let client = build_client()?;

    // 1. Fetch latest commit from GitHub API.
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

    let latest = commits.first().context("no commits found in signatures repository")?;

    let remote_sha = &latest.sha;
    let remote_date = &latest.commit.committer.date;
    let commit_msg = latest.commit.message.lines().next().unwrap_or("(no message)");

    println!(
        "  Remote: {} ({})",
        &remote_sha[..remote_sha.len().min(12)],
        remote_date
    );
    println!("  Commit: {commit_msg}");

    let up_to_date = local_sha.as_deref() == Some(remote_sha.as_str());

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
                local_sha.as_deref().map_or("(none)", |s| &s[..s.len().min(12)]),
                &remote_sha[..remote_sha.len().min(12)],
            );
        }
        return Ok(());
    }

    // 2. Download the tarball.
    println!("\n{} Downloading signatures...", ">>>".cyan().bold());

    let pb = ProgressBar::new_spinner();
    pb.set_style(
        ProgressStyle::with_template("{spinner:.green} {msg}").unwrap_or_else(|_| ProgressStyle::default_spinner()),
    );
    pb.set_message("downloading tarball...");
    pb.enable_steady_tick(std::time::Duration::from_millis(100));

    let response = client
        .get(github_url(TARBALL_URL))
        .send()
        .await
        .context("failed to download signatures tarball")?
        .error_for_status()
        .context("tarball download failed")?;

    let bytes = response.bytes().await.context("failed to read tarball")?;
    pb.set_message(format!("downloaded {} bytes", bytes.len()));

    // 3. Extract tarball to temporary directory.
    pb.set_message("extracting...");
    let decoder = flate2::read::GzDecoder::new(&bytes[..]);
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
    if extracted.rejected > 0 {
        pb.suspend(|| {
            println!(
                "  {} {} tarball entries rejected (links, devices or unsafe paths)",
                "warning:".yellow(),
                extracted.rejected
            );
        });
    }

    // GitHub tarballs extract to a directory like `prx-sd-signatures-main/`
    let extracted_root = find_extracted_root(tmp_dir.path())?;

    // 4. Copy YARA rules.
    let yara_src = extracted_root.join("yara");
    let yara_dst = data_dir.join("yara");
    if yara_src.exists() {
        update_staging::copy_dir_recursive(&yara_src, &yara_dst)?;
        let rule_count = count_files_with_ext(&yara_dst, "yar") + count_files_with_ext(&yara_dst, "yara");
        println!("  {} {rule_count} YARA rules synced", "OK".green());
    }

    // 5. Import IOC blocklists.
    let ioc_src = extracted_root.join("ioc");
    let ioc_dst = data_dir.join("ioc");
    if ioc_src.exists() {
        std::fs::create_dir_all(&ioc_dst)?;
        update_staging::copy_dir_recursive(&ioc_src, &ioc_dst)?;
        let ioc_count = count_files(&ioc_dst);
        println!("  {} {ioc_count} IOC blocklists synced", "OK".green());
    }

    // 6. Import hash blocklists into LMDB.
    let hashes_src = extracted_root.join("hashes");
    if hashes_src.exists() {
        let db = db.context("signature database not opened")?;
        import_hash_directory(&hashes_src, db);
    }

    // 7. Record commit SHA.
    write_local_commit(data_dir, remote_sha)?;

    pb.finish_and_clear();
    println!(
        "\n{} Signatures updated to {} ({}).",
        "OK".green().bold(),
        &remote_sha[..remote_sha.len().min(12)],
        remote_date,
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

/// Import all hash files from the downloaded hashes directory into `db`,
/// the signature database the gate opened (design 16.4).
fn import_hash_directory(hashes_dir: &Path, db: &prx_sd_signatures::SignatureDatabase) {
    let mut total_imported: usize = 0;

    for entry in walkdir::WalkDir::new(hashes_dir)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
    {
        let path = entry.path();
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");

        if ext != "txt" && ext != "csv" {
            continue;
        }

        let Ok(content) = std::fs::read_to_string(path) else {
            continue;
        };

        let mut entries: Vec<(Vec<u8>, String)> = Vec::new();

        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            // Support formats: "hex_hash name" or bare "hex_hash"
            let (hex_hash, name) = line
                .split_once([' ', '\t', ','])
                .map_or((line, "malware"), |(h, n)| (h.trim(), n.trim()));

            let name = if name.is_empty() { "malware" } else { name };

            if let Ok(hash_bytes) = decode_hex(hex_hash) {
                entries.push((hash_bytes, name.to_string()));
            }
        }

        if !entries.is_empty() {
            let count = db.import_hashes(&entries).unwrap_or(0);
            total_imported += count;
        }
    }

    if total_imported > 0 {
        println!("  {} {total_imported} hash entries imported", "OK".green());
    }
}

/// Decode a hex string to bytes.
fn decode_hex(s: &str) -> Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        anyhow::bail!("odd length hex string");
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            let pair = s.get(i..i + 2).context("index out of bounds")?;
            u8::from_str_radix(pair, 16).context("invalid hex digit")
        })
        .collect()
}

// ── Legacy update-server protocol ──────────────────────────────────────────

/// Manifest returned by the legacy update server's `/manifest.json` endpoint.
#[derive(Debug, Deserialize)]
struct UpdateManifest {
    version: u64,
    released_at: String,
    sha256: String,
    size: u64,
    payload_url: String,
}

/// Legacy: update from a self-hosted update server.
async fn run_legacy_server(check_only: bool, force: bool, base_url: &str, data_dir: &Path) -> Result<()> {
    use std::fmt::Write;

    let local_version = read_local_version(data_dir);

    println!("{} Checking for signature updates...", ">>>".cyan().bold());
    println!("  Server:        {base_url}");
    println!("  Local version: {local_version}");

    let manifest_url = format!("{}/manifest.json", base_url.trim_end_matches('/'));
    let client = build_client()?;

    let manifest: UpdateManifest = client
        .get(&manifest_url)
        .send()
        .await
        .context("failed to reach update server")?
        .error_for_status()
        .context("update server returned an error")?
        .json()
        .await
        .context("failed to parse update manifest")?;

    println!("  Remote version: {}", manifest.version);
    println!("  Released:       {}", manifest.released_at);

    let up_to_date = manifest.version <= local_version;

    if up_to_date && !force {
        println!(
            "\n{} Signatures are up to date (v{}).",
            "OK".green().bold(),
            local_version
        );
        return Ok(());
    }

    if check_only {
        if up_to_date {
            println!("\n{} Already up to date.", "OK".green().bold());
        } else {
            println!(
                "\n{} Update available: v{} -> v{} ({})",
                "UPDATE".yellow().bold(),
                local_version,
                manifest.version,
                crate::output::format_bytes(manifest.size),
            );
        }
        return Ok(());
    }

    let payload_url = if manifest.payload_url.starts_with("http") {
        manifest.payload_url.clone()
    } else {
        format!(
            "{}/{}",
            base_url.trim_end_matches('/'),
            manifest.payload_url.trim_start_matches('/')
        )
    };

    println!(
        "\n{} Downloading update ({})...",
        ">>>".cyan().bold(),
        crate::output::format_bytes(manifest.size),
    );

    let pb = ProgressBar::new(manifest.size);
    pb.set_style(
        ProgressStyle::with_template(
            "{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({bytes_per_sec})",
        )
        .map_or_else(|_| ProgressStyle::default_bar(), |style| style.progress_chars("#>-")),
    );

    let response = client
        .get(&payload_url)
        .send()
        .await
        .context("failed to download update payload")?
        .error_for_status()
        .context("update download failed")?;

    let bytes = response.bytes().await.context("failed to read update payload body")?;
    pb.set_position(bytes.len() as u64);
    pb.finish_and_clear();

    // Verify SHA-256 digest.
    {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let hash_bytes = hasher.finalize();
        let digest = hash_bytes.iter().fold(String::new(), |mut acc, b| {
            let _ = write!(acc, "{b:02x}");
            acc
        });
        if digest != manifest.sha256 {
            anyhow::bail!("SHA-256 mismatch: expected {}, got {}", manifest.sha256, digest);
        }
        println!("  {} SHA-256 verified", "OK".green());
    }

    let sig_dir = ensure_signatures_dir(data_dir)?;
    std::fs::write(sig_dir.join("update.bin"), &bytes)?;
    write_local_version(data_dir, manifest.version)?;

    println!("\n{} Signatures updated to v{}.", "OK".green().bold(), manifest.version);
    Ok(())
}

/// Read legacy version number.
fn read_local_version(data_dir: &Path) -> u64 {
    let version_file = data_dir.join("signatures").join("version");
    std::fs::read_to_string(version_file)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

/// Write legacy version number.
fn write_local_version(data_dir: &Path, version: u64) -> Result<()> {
    let sig_dir = ensure_signatures_dir(data_dir)?;
    std::fs::write(sig_dir.join("version"), version.to_string())?;
    Ok(())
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

    /// Serve `count` requests from `listener`: the commit list for the API
    /// path, the tarball for anything else.
    #[cfg(unix)]
    fn serve_github(listener: std::net::TcpListener, tarball: Vec<u8>, count: usize) -> std::thread::JoinHandle<()> {
        use std::io::{BufRead as _, Write as _};
        std::thread::spawn(move || {
            let commits = br#"[{"sha":"0123456789abcdef0123456789abcdef01234567","commit":{"committer":{"date":"2026-12-07T00:00:00Z"},"message":"sync"}}]"#;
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
            }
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
        run(false, false, None, dir.path()).await.unwrap();
        server.join().unwrap();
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
}
