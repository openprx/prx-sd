//! CLI handlers for the `sd community` subcommand family.
//!
//! Every subcommand makes one trust decision for the data directory (P008
//! batch 2b-F2): `community.json` of a data directory that is not trusted
//! can be planted by another user, so `enroll` (which sends to the server
//! it names and writes it) and `disable` (which writes it) refuse such a
//! directory with exit status 2, and `status` shows it read-only after the
//! notice, with its text escaped.

use std::path::Path;

use anyhow::{Context, Result};
use colored::Colorize;
use prx_sd_core::DataDirTrust;

use prx_sd_updater::community::config::CommunityConfig;
use prx_sd_updater::community::enroll;

use crate::output::untrusted_text;

/// The community configuration file in the data directory.
const CONFIG_FILE: &str = "community.json";

/// What `sd community enroll` does not do on an untrusted data directory.
const SENDS_NOTHING: &str = "sends nothing to the server its config names";

/// The community configuration of the data directory `trust` judged; the
/// default (disabled) one when the file does not exist. In a directory that
/// is not trusted the file is read without following a link and only up to
/// 4 MiB ([`super::read_data_dir_file`]).
fn load_config(trust: &DataDirTrust) -> Result<CommunityConfig> {
    let Some(text) = super::read_data_dir_file(trust, CONFIG_FILE).context("failed to read community.json")? else {
        return Ok(CommunityConfig::default());
    };
    serde_json::from_str(&text).context("failed to parse community.json")
}

/// `sd community status` -- display current community config and enrollment.
pub fn run_status(data_dir: &Path) -> Result<()> {
    let trust = super::decide_data_dir(data_dir);
    super::readable_data_dir(&trust)?;
    let cfg = load_config(&trust)?;

    println!("{}", "Community Threat Intelligence".cyan().bold());
    println!();
    println!(
        "  {:<20} {}",
        "Enabled:".bold(),
        if cfg.enabled {
            "yes".green().to_string()
        } else {
            "no".yellow().to_string()
        }
    );
    println!("  {:<20} {}", "Server URL:".bold(), untrusted_text(&cfg.server_url));

    if let Some(ref mid) = cfg.machine_id {
        println!("  {:<20} {}", "Machine ID:".bold(), untrusted_text(mid));
    } else {
        println!("  {:<20} {}", "Machine ID:".bold(), "not enrolled".dimmed());
    }

    println!(
        "  {:<20} {}",
        "API key:".bold(),
        if cfg.api_key.is_some() {
            "configured".green().to_string()
        } else {
            "none".dimmed().to_string()
        }
    );
    println!("  {:<20} {}", "Batch size:".bold(), cfg.batch_size);
    println!("  {:<20} {} s", "Flush interval:".bold(), cfg.flush_interval_secs);
    println!("  {:<20} {} s", "Sync interval:".bold(), cfg.sync_interval_secs);

    Ok(())
}

/// `sd community enroll` -- register this machine with the community API.
/// Refused, with exit status 2, for a data directory that is not trusted.
pub async fn run_enroll(data_dir: &Path) -> Result<()> {
    let trust = super::decide_data_dir(data_dir);
    let work = super::require_trusted_data_dir(&trust, "community enroll", SENDS_NOTHING);
    let mut cfg = load_config(&trust)?;

    if cfg.is_enrolled() {
        println!(
            "{} Already enrolled as machine {}",
            "OK".green().bold(),
            cfg.machine_id.as_deref().unwrap_or("?")
        );
        return Ok(());
    }

    println!(
        "{} Enrolling with community API at {}...",
        ">>>".cyan().bold(),
        cfg.server_url
    );

    let resp = enroll::enroll_machine(&cfg).await?;

    cfg.machine_id = Some(resp.machine_id.clone());
    cfg.api_key = Some(resp.api_key);
    cfg.enabled = true;
    cfg.save(work)?;

    println!(
        "{} Enrolled successfully. Machine ID: {}",
        "OK".green().bold(),
        resp.machine_id
    );
    println!("  Community sharing is now {}", "enabled".green().bold());

    Ok(())
}

/// `sd community disable` -- turn off community sharing.
/// Refused, with exit status 2, for a data directory that is not trusted.
pub fn run_disable(data_dir: &Path) -> Result<()> {
    let trust = super::decide_data_dir(data_dir);
    let work = super::require_writable_data_dir(&trust, "community disable");
    let mut cfg = load_config(&trust)?;

    if !cfg.enabled {
        println!("{} Community sharing is already disabled.", "OK".green());
        return Ok(());
    }

    cfg.enabled = false;
    cfg.save(work)?;

    println!(
        "{} Community sharing {}.",
        "OK".green().bold(),
        "disabled".yellow().bold()
    );
    println!("  Enrollment credentials are preserved. Run 'sd community enroll' to re-enable.");

    Ok(())
}
