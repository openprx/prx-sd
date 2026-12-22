//! CLI commands for the adblock domain filter engine.
//!
//! `sd adblock enable`  — download lists + install DNS blocking (hosts file)
//! `sd adblock disable` — remove DNS blocking
//! `sd adblock sync`    — force re-download all lists
//! `sd adblock stats`   — show engine statistics
//! `sd adblock check`   — check a single URL/domain
//! `sd adblock log`     — show recent blocked entries
//! `sd adblock add/remove` — manage custom lists
//!
//! Every subcommand makes one trust decision for the data directory (P008
//! batch 2b-F2, audit FU-2). The lists, the configuration and the flag of a
//! data directory that is not trusted can be planted by another user, so
//! the subcommands that write into it, download what its configuration
//! names, or apply its lists (`enable`, `disable`, `sync`, `check`, `add`,
//! `remove`) refuse it with exit status 2; `stats` and `log` show it
//! read-only, after a notice, without loading or downloading any list.

use std::path::Path;

use anyhow::{Context, Result};
use colored::Colorize;
use prx_sd_core::DataDirTrust;
use prx_sd_realtime::AdblockConfig;
use prx_sd_realtime::adblock_filter::{AdblockCategory, AdblockFilterManager};

use crate::output::untrusted_text;

/// The block log, relative to the data directory.
const LOG_FILE: &str = "adblock/blocked_log.jsonl";

/// Returns the platform-specific hosts file path for display purposes.
const fn hosts_file_display() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        r"C:\Windows\System32\drivers\etc\hosts"
    }
    #[cfg(not(target_os = "windows"))]
    {
        "/etc/hosts"
    }
}

/// Returns the platform-specific hint for running with elevated privileges.
const fn elevate_hint() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "Try running as Administrator"
    }
    #[cfg(not(target_os = "windows"))]
    {
        "Try: sudo sd adblock enable"
    }
}

fn adblock_dir(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join("adblock")
}

fn init_manager(data_dir: &Path) -> Result<AdblockFilterManager> {
    AdblockFilterManager::init(&adblock_dir(data_dir)).context("failed to init adblock engine")
}

fn log_path(data_dir: &Path) -> std::path::PathBuf {
    adblock_dir(data_dir).join("blocked_log.jsonl")
}

/// Write a block record to the persistent log.
pub fn log_blocked(data_dir: &Path, domain: &str, url: &str, category: &str, source: &str) {
    let path = log_path(data_dir);
    let record = serde_json::json!({
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "domain": domain,
        "url": url,
        "category": category,
        "source": source,
        "action": "blocked",
    });
    if let Err(e) = prx_sd_realtime::adblock_filter::append_line_no_follow(&path, &record.to_string()) {
        tracing::warn!(path = %path.display(), "could not write the adblock log: {e}");
    }
}

/// `sd adblock enable` — download lists + install hosts file blocking.
pub fn run_enable(data_dir: &Path) -> Result<()> {
    let trust = super::decide_data_dir(data_dir);
    enable_in(super::require_writable_data_dir(&trust, "adblock enable"))
}

/// `sd adblock enable` in `work`, the judged directory of a trusted data
/// directory.
fn enable_in(work: &Path) -> Result<()> {
    println!("{} Enabling adblock protection...", ">>>".cyan().bold());

    // 1. Init and sync lists
    let mgr = init_manager(work)?;
    let stats = mgr.stats();
    println!("  Loaded {} lists ({} rules)", stats.list_count, stats.total_rules);

    // 2. Generate hosts file entries from the cached lists (shared extraction)
    let mut dns = prx_sd_realtime::DnsFilter::from_adblock_lists(&adblock_dir(work))?;

    let domain_count = dns.domain_count();

    // 3. Install to /etc/hosts (requires root)
    match dns.install_hosts_blocking() {
        Ok(()) => {
            println!(
                "{} Adblock enabled: {} domains blocked via {}",
                "success:".green().bold(),
                domain_count,
                hosts_file_display(),
            );
            println!("  Lists: {:?}", stats.list_names);
            println!("  Log: {}", log_path(work).display());

            // Write enabled flag
            let flag = adblock_dir(work).join("enabled");
            prx_sd_realtime::adblock_filter::write_replacing(&flag, b"true").ok();
        }
        Err(e) => {
            eprintln!(
                "{} Failed to write {} (insufficient privileges?): {e}",
                "error:".red().bold(),
                hosts_file_display(),
            );
            eprintln!("  {}", elevate_hint());
            return Err(e);
        }
    }

    Ok(())
}

/// Whether `sd adblock disable` only removes Sylvode SD's own marked lines from
/// the hosts file: as root (`euid` 0) on a data directory that is not
/// trusted (P008 batch 2b-F2, audit F-5; contract A32). That removal uses
/// nothing from the data directory, so root can always undo blocking that
/// an earlier version enabled there.
const fn disables_hosts_only(trusted: bool, euid: u32) -> bool {
    !trusted && euid == 0
}

/// The note of [`run_disable`] when it left an untrusted data directory as
/// it is.
fn hosts_only_note(trust: &DataDirTrust) -> String {
    format!(
        "Data directory {} is not trusted for this user ({}); sd adblock disable removed only Sylvode SD's lines from \
         the hosts file and read and changed nothing in the data directory",
        super::shown_data_dir(trust),
        super::untrusted_reason(trust)
    )
}

/// `sd adblock disable` — remove hosts file blocking entries.
///
/// On a trusted data directory it also clears the `enabled` flag there. As
/// root on one that is not trusted, only the hosts file is cleaned
/// ([`disables_hosts_only`]); the data directory is not read, and the flag
/// stays. Otherwise an untrusted data directory is refused.
pub fn run_disable(data_dir: &Path) -> Result<()> {
    let trust = super::decide_data_dir(data_dir);
    #[cfg(unix)]
    let euid = prx_sd_safefs::fsat::effective_uid();
    // No root to recognise elsewhere: refused as for any user.
    #[cfg(not(unix))]
    let euid = u32::MAX;
    if disables_hosts_only(trust.is_trusted(), euid) {
        prx_sd_realtime::DnsFilter::new().remove_hosts_blocking()?;
        eprintln!("{} {}", "note:".yellow(), hosts_only_note(&trust));
        println!("{} Adblock protection disabled", "success:".green().bold());
        return Ok(());
    }
    let work = super::require_writable_data_dir(&trust, "adblock disable");
    let mut dns = prx_sd_realtime::DnsFilter::new();
    dns.remove_hosts_blocking()?;
    let flag = adblock_dir(work).join("enabled");
    std::fs::remove_file(&flag).ok();
    println!("{} Adblock protection disabled", "success:".green().bold());
    Ok(())
}

/// `sd adblock sync` — force re-download all lists.
pub fn run_sync(data_dir: &Path) -> Result<()> {
    let trust = super::decide_data_dir(data_dir);
    let work = super::require_writable_data_dir(&trust, "adblock sync");
    println!("{} Syncing adblock filter lists...", ">>>".cyan().bold());
    let mut mgr = init_manager(work)?;
    let downloaded = mgr.sync()?;
    let stats = mgr.stats();
    println!(
        "{} Synced {} lists ({} rules total)",
        "success:".green().bold(),
        downloaded,
        stats.total_rules,
    );
    for name in &stats.list_names {
        println!("  - {name}");
    }

    // If enabled, re-apply hosts blocking with new lists
    let flag = adblock_dir(work).join("enabled");
    if flag.exists() {
        println!("  Re-applying DNS blocking with updated lists...");
        enable_in(work).ok();
    }

    Ok(())
}

/// `sd adblock stats` — show engine statistics. A data directory that is
/// not trusted is shown read-only, after the notice: its configuration and
/// flag only, without loading, downloading or writing anything.
pub fn run_stats(data_dir: &Path) -> Result<()> {
    let trust = super::decide_data_dir(data_dir);
    super::readable_data_dir(&trust)?;
    let Some(work) = trust.trusted_dir() else {
        return untrusted_stats(&trust);
    };
    let mgr = init_manager(work)?;
    let stats = mgr.stats();
    let enabled = adblock_dir(work).join("enabled").exists();

    println!("{}", "Adblock Engine Statistics".cyan().bold());
    println!("  Status:        {}", status_text(enabled));
    println!("  Lists loaded:  {}", stats.list_count);
    println!("  Total rules:   {}", stats.total_rules);
    println!("  Cache dir:     {}", stats.cache_dir);
    println!("  Last sync:     {}", stats.last_sync.as_deref().unwrap_or("never"));

    // Show log stats
    let log = log_path(work);
    if log.exists() {
        let count = std::fs::read_to_string(&log).map_or(0, |c| c.lines().count());
        println!("  Blocked log:   {count} entries");
    }

    println!();
    for name in &stats.list_names {
        println!("  - {name}");
    }
    Ok(())
}

fn status_text(enabled: bool) -> String {
    if enabled {
        "ENABLED".green().bold().to_string()
    } else {
        "DISABLED".yellow().to_string()
    }
}

/// `sd adblock stats` of a data directory that is not trusted: the
/// configuration and the flag, each read without following a link and
/// capped ([`super::read_data_dir_file`]); no list is read, loaded or
/// downloaded.
fn untrusted_stats(trust: &DataDirTrust) -> Result<()> {
    let config = super::read_data_dir_file(trust, "adblock/adblock_config.json")
        .context("failed to read adblock_config.json")?
        .map(|text| super::parse_data_dir_json::<AdblockConfig>(trust, "adblock/adblock_config.json", &text))
        .transpose()?;
    let enabled = super::read_data_dir_file(trust, "adblock/enabled").is_ok_and(|flag| flag.is_some());

    println!("{}", "Adblock Engine Statistics".cyan().bold());
    println!("  Status:        {}", status_text(enabled));
    println!("  Lists loaded:  0 (lists of an untrusted data directory are not loaded)");
    println!();
    for source in config.iter().flat_map(|c| &c.sources) {
        println!("  - {} ({})", untrusted_text(&source.name), untrusted_text(&source.url));
    }
    Ok(())
}

/// `sd adblock check <url>` — check if a URL/domain is blocked.
pub fn run_check(url: &str, data_dir: &Path) -> Result<()> {
    let trust = super::decide_data_dir(data_dir);
    let work = super::require_writable_data_dir(&trust, "adblock check");
    let mgr = init_manager(work)?;

    let full_url = if url.contains("://") {
        url.to_string()
    } else {
        format!("https://{url}/")
    };

    let result = mgr.check_url(&full_url, &full_url, "document");

    if result.blocked {
        println!("{} {} → {:?}", "BLOCKED".red().bold(), url, result.category);
        // Log it
        log_blocked(work, url, &full_url, &format!("{:?}", result.category), "manual_check");
    } else {
        println!("{} {}", "ALLOWED".green().bold(), url);
    }
    Ok(())
}

/// `sd adblock log` — show recent blocked entries. The log of a data
/// directory that is not trusted is shown read-only, after the notice, read
/// without following a link and only up to 4 MiB; its fields are shown
/// escaped.
pub fn run_log(data_dir: &Path, count: usize) -> Result<()> {
    let trust = super::decide_data_dir(data_dir);
    super::readable_data_dir(&trust)?;
    let Some(content) = super::read_data_dir_file(&trust, LOG_FILE).context("failed to read adblock log")? else {
        println!("No adblock log entries yet.");
        return Ok(());
    };

    let lines: Vec<&str> = content.lines().collect();
    let total = lines.len();
    let start = total.saturating_sub(count);

    println!(
        "{} (showing last {} of {})",
        "Adblock Block Log".cyan().bold(),
        count.min(total),
        total
    );
    println!();

    for line in lines.get(start..).unwrap_or_default() {
        if let Ok(record) = serde_json::from_str::<serde_json::Value>(line) {
            let field = |key: &str| untrusted_text(record.get(key).and_then(|v| v.as_str()).unwrap_or("?"));
            let ts = field("timestamp");
            println!(
                "  {} {} {:30} [{}] ({})",
                "🚫".red(),
                ts.get(..19.min(ts.len())).unwrap_or(&ts),
                field("domain"),
                field("category"),
                field("source"),
            );
        }
    }

    Ok(())
}

/// `sd adblock add <name> <url>` — add a custom filter list.
pub fn run_add(name: &str, url: &str, category: &str, data_dir: &Path) -> Result<()> {
    let trust = super::decide_data_dir(data_dir);
    let work = super::require_writable_data_dir(&trust, "adblock add");
    let cat = match category.to_lowercase().as_str() {
        "ads" => AdblockCategory::Ads,
        "tracking" => AdblockCategory::Tracking,
        "malware" => AdblockCategory::Malware,
        "social" => AdblockCategory::Social,
        _ => AdblockCategory::Unknown,
    };

    let mut mgr = init_manager(work)?;
    let rules = mgr.add_source(name, url, cat)?;
    println!("{} Added '{}': {} rules loaded", "success:".green().bold(), name, rules);
    Ok(())
}

/// `sd adblock remove <name>` — remove a filter list.
pub fn run_remove(name: &str, data_dir: &Path) -> Result<()> {
    let trust = super::decide_data_dir(data_dir);
    let work = super::require_writable_data_dir(&trust, "adblock remove");
    let mut mgr = init_manager(work)?;
    mgr.remove_source(name)?;
    println!("{} Removed '{}'", "success:".green().bold(), name);
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn only_root_on_an_untrusted_data_dir_disables_the_hosts_file_alone() {
        // Audit F-5, contract A32.
        assert!(disables_hosts_only(false, 0));
        assert!(
            !disables_hosts_only(true, 0),
            "root on its own directory: the full disable"
        );
        assert!(
            !disables_hosts_only(false, 501),
            "a user on an untrusted directory: refused"
        );
        assert!(!disables_hosts_only(true, 501));
    }

    #[test]
    fn the_hosts_only_note_says_the_data_dir_was_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let missing = DataDirTrust::assess(&dir.path().join("absent\u{1b}[2J"));
        let note = hosts_only_note(&missing);
        assert!(
            note.ends_with(
                "is not trusted for this user (it cannot be opened); sd adblock disable removed only Sylvode SD's lines \
                 from the hosts file and read and changed nothing in the data directory"
            ),
            "{note}"
        );
        assert!(!note.contains('\u{1b}'), "{note:?}");
    }
}
