//! Manage remediation policy configuration.

use std::path::Path;

use anyhow::{Context, Result};
use colored::Colorize;
use prx_sd_core::DataDirTrust;
use prx_sd_remediation::policy::RemediationPolicy;

/// Name of the policy file in the data directory.
const POLICY_FILE: &str = "remediation_policy.json";

/// The policy file of the data directory `trust` judged, parsed; `None`
/// when there is none.
fn load_policy(trust: &DataDirTrust) -> Result<Option<RemediationPolicy>> {
    let Some(text) =
        super::read_data_dir_file(trust, POLICY_FILE).with_context(|| format!("failed to read {POLICY_FILE}"))?
    else {
        return Ok(None);
    };
    let policy = serde_json::from_str(&text).context("failed to parse remediation policy JSON")?;
    Ok(Some(policy))
}

/// Show the current remediation policy of the directory `trust` judged,
/// with a notice when it is not trusted.
fn show_policy(trust: &DataDirTrust) -> Result<()> {
    super::readable_data_dir(trust)?;
    let policy = load_policy(trust)?.unwrap_or_else(|| {
        println!("{} no custom policy found, showing defaults", "info:".cyan().bold());
        RemediationPolicy::default()
    });

    let json = serde_json::to_string_pretty(&policy).context("failed to serialize policy")?;
    println!("{json}");
    Ok(())
}

/// Reset the policy to defaults.
fn reset_policy(data_dir: &Path) -> Result<()> {
    let policy_path = data_dir.join(POLICY_FILE);
    let policy = RemediationPolicy::default();
    policy.save(&policy_path)?;
    println!(
        "{} policy reset to defaults at {}",
        "success:".green().bold(),
        policy_path.display()
    );
    Ok(())
}

/// Set a specific policy field.
fn set_policy(trust: &DataDirTrust, data_dir: &Path, key: &str, value: &str) -> Result<()> {
    let policy_path = data_dir.join(POLICY_FILE);
    let mut policy = load_policy(trust)?.unwrap_or_default();

    match key {
        "on_malicious" | "policy.on_malicious" => {
            policy.on_malicious = parse_action_list(value)?;
        }
        "on_suspicious" | "policy.on_suspicious" => {
            policy.on_suspicious = parse_action_list(value)?;
        }
        "kill_processes" | "policy.kill_processes" => {
            policy.kill_processes = value.parse::<bool>().context("expected true or false")?;
        }
        "clean_persistence" | "policy.clean_persistence" => {
            policy.clean_persistence = value.parse::<bool>().context("expected true or false")?;
        }
        "network_isolation" | "policy.network_isolation" => {
            policy.network_isolation = value.parse::<bool>().context("expected true or false")?;
        }
        "audit_logging" | "policy.audit_logging" => {
            policy.audit_logging = value.parse::<bool>().context("expected true or false")?;
        }
        _ => {
            anyhow::bail!(
                "unknown policy key '{key}'. Valid keys: on_malicious, on_suspicious, \
                 kill_processes, clean_persistence, network_isolation, audit_logging"
            );
        }
    }

    policy.save(&policy_path)?;
    println!("{} policy updated: {} = {}", "success:".green().bold(), key, value);
    Ok(())
}

/// Parse a comma-separated action list like "kill,quarantine,clean".
fn parse_action_list(value: &str) -> Result<Vec<prx_sd_remediation::policy::ActionType>> {
    use prx_sd_remediation::policy::ActionType;

    let mut actions = Vec::new();
    for token in value.split(',') {
        let action = match token.trim().to_lowercase().as_str() {
            "report" => ActionType::Report,
            "quarantine" => ActionType::Quarantine,
            "block" => ActionType::Block,
            "kill" | "killprocess" | "kill_process" => ActionType::KillProcess,
            "clean" | "cleanpersistence" | "clean_persistence" => ActionType::CleanPersistence,
            "delete" => ActionType::Delete,
            "isolate" | "networkisolate" | "network_isolate" => ActionType::NetworkIsolate,
            "blocklist" | "addtoblocklist" | "add_to_blocklist" => ActionType::AddToBlocklist,
            other => anyhow::bail!(
                "unknown action '{other}'. Valid: report, quarantine, block, kill, clean, delete, isolate, blocklist"
            ),
        };
        actions.push(action);
    }
    Ok(actions)
}

pub fn run(action: &str, key: Option<&str>, value: Option<&str>, data_dir: &Path) -> Result<()> {
    // One trust decision (audit R2-2): `show` reads the directory it judged
    // and says when that directory is not trusted; `set` and `reset` refuse
    // an untrusted directory before anything is read or written.
    let trust = super::decide_data_dir(data_dir);
    match action {
        "show" => show_policy(&trust),
        "reset" => reset_policy(super::require_writable_data_dir(&trust, "policy reset")),
        "set" => {
            let k = key.context("missing key for 'policy set'")?;
            let v = value.context("missing value for 'policy set'")?;
            set_policy(&trust, super::require_writable_data_dir(&trust, "policy set"), k, v)
        }
        other => anyhow::bail!("unknown policy action '{other}'. Use: show, set, reset"),
    }
}
