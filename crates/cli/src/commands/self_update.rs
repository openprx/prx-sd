//! Self-update: check GitHub Releases for a newer `sd`.
//!
//! The check works. Installing is refused in this version: the release
//! binaries carry only a SHA-256 file published beside them, which proves
//! nothing about who built them, and an antivirus must not replace itself
//! with an unverified binary. Verified self-update (signed release
//! checksums) is P007 batch 9; until then the command names the asset and
//! the release page to install from (audit 2026-12-14 A05).

use std::path::Path;

use anyhow::{Context, Result};
use colored::Colorize;
use prx_sd_signatures::summary::display_text;

/// Return the compile-time version of this binary.
const fn current_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// The release asset of this platform, named as `.github/workflows/release.yml`
/// names it: `sd-<os>-<arch>`, with `.exe` on Windows, and no version
/// (audit 2026-12-14 F7). `None` on a platform the release does not build.
const fn platform_asset_name() -> Option<&'static str> {
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Some("sd-linux-x86_64")
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        Some("sd-linux-aarch64")
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        Some("sd-macos-x86_64")
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Some("sd-macos-aarch64")
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        Some("sd-windows-x86_64.exe")
    } else {
        None
    }
}

/// Represents a GitHub release asset.
#[derive(serde::Deserialize)]
struct Asset {
    name: String,
}

/// Represents a GitHub release.
#[derive(serde::Deserialize)]
struct Release {
    tag_name: String,
    assets: Vec<Asset>,
}

/// Strip a leading 'v' from a tag name (e.g. "v0.2.0" -> "0.2.0").
fn strip_v_prefix(tag: &str) -> &str {
    tag.strip_prefix('v').unwrap_or(tag)
}

/// Compare two semver-like version strings. Returns true if `remote` is newer
/// than `local`. Falls back to lexicographic comparison if parsing fails.
fn is_newer(local: &str, remote: &str) -> bool {
    let parse = |s: &str| -> Option<(u64, u64, u64)> {
        let mut iter = s.splitn(3, '.');
        let major = iter.next()?.parse().ok()?;
        let minor = iter.next()?.parse().ok()?;
        let patch = iter.next()?.parse().ok()?;
        Some((major, minor, patch))
    };

    match (parse(local), parse(remote)) {
        (Some(l), Some(r)) => r > l,
        _ => remote > local,
    }
}

/// The refusal to install `version`: where to get it instead.
fn install_refusal(version: &str, tag: &str, asset: &str) -> String {
    format!(
        "sd self-update does not install v{version}: release binaries are not signed yet, and sd replaces itself only \
         with a verified binary. Install it with your package manager, or download {asset} from \
         https://github.com/openprx/prx-sd/releases/tag/{tag} and compare it with {asset}.sha256"
    )
}

/// Entry point for the `self-update` command.
pub async fn run(check_only: bool, _data_dir: &Path) -> Result<()> {
    let current = current_version();
    println!("{} current version: v{}", "self-update:".cyan().bold(), current);
    println!("  Checking for updates...");

    let client = reqwest::Client::builder()
        .user_agent(format!("prx-sd/{current}"))
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .context("failed to build HTTP client")?;

    let release: Release = client
        .get("https://api.github.com/repos/openprx/prx-sd/releases/latest")
        .send()
        .await
        .context("failed to query GitHub releases")?
        .error_for_status()
        .context("GitHub API returned an error")?
        .json()
        .await
        .context("failed to parse release JSON")?;

    // Untrusted text from the network: shown only with control and bidi
    // characters replaced.
    let tag = display_text(&release.tag_name);
    let remote_version = strip_v_prefix(&tag);

    if !is_newer(current, remote_version) {
        println!("  {} already up to date (v{current})", "OK:".green().bold());
        return Ok(());
    }

    println!(
        "  {} v{current} -> v{remote_version}",
        "Update available:".yellow().bold()
    );

    let asset = platform_asset_name().context("no release binary is built for this platform")?;
    if !release.assets.iter().any(|a| a.name == asset) {
        anyhow::bail!("release {tag} has no asset {asset}");
    }

    if check_only {
        println!("  Release asset for this platform: {asset}");
        return Ok(());
    }

    eprintln!("Error: {}", install_refusal(remote_version, &tag, asset));
    std::process::exit(2);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The release workflow, whose `artifact:` names are the asset names.
    const RELEASE_WORKFLOW: &str = include_str!("../../../../.github/workflows/release.yml");

    /// Audit 2026-12-14 F7: the asset this binary looks for is one the
    /// release workflow builds and uploads, and every binary the workflow
    /// builds is one a supported platform looks for.
    #[test]
    fn asset_names_match_the_release_workflow() {
        let built: Vec<&str> = RELEASE_WORKFLOW
            .lines()
            .filter_map(|line| line.trim().strip_prefix("artifact: "))
            .filter(|name| name.starts_with("sd-"))
            .collect();
        for name in [
            "sd-linux-x86_64",
            "sd-linux-aarch64",
            "sd-macos-x86_64",
            "sd-macos-aarch64",
            "sd-windows-x86_64.exe",
        ] {
            assert!(built.contains(&name), "{name} is not built by release.yml: {built:?}");
        }
        if let Some(own) = platform_asset_name() {
            assert!(built.contains(&own), "{own} is not built by release.yml");
            assert!(!own.contains(current_version()), "release assets carry no version");
        }
    }

    #[test]
    fn newer_versions_compare_numerically() {
        assert!(is_newer("0.2.3", "0.2.10"));
        assert!(is_newer("0.2.3", "0.3.0"));
        assert!(!is_newer("0.2.3", "0.2.3"));
        assert!(!is_newer("0.10.0", "0.9.9"));
        assert_eq!(strip_v_prefix("v0.3.0"), "0.3.0");
    }

    #[test]
    fn install_refusal_names_the_asset_and_its_checksum() {
        let text = install_refusal("0.3.0", "v0.3.0", "sd-linux-x86_64");
        assert!(text.contains("releases/tag/v0.3.0"), "{text}");
        assert!(text.contains("sd-linux-x86_64.sha256"), "{text}");
        assert!(text.contains("not signed"), "{text}");
    }
}
