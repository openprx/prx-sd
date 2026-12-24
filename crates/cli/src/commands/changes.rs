//! CLI Change Center commands (`sd changes`, UX02).

use std::path::Path;

use anyhow::{Result, bail};
use colored::Colorize;
use prx_sd_sdk::change_center::{ApproveOutcome, ChangeCenterStore};

fn store_path(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join("change-center.json")
}

/// `sd changes list [--pending] [--json]`.
pub fn run_list(data_dir: &Path, pending: bool, json: bool) -> Result<()> {
    let store = ChangeCenterStore::load_or_default(&store_path(data_dir))?;
    let items = store.list_changes(pending);
    if json {
        println!("{}", serde_json::to_string_pretty(&items)?);
        return Ok(());
    }
    if items.is_empty() {
        println!("No {}changes recorded.", if pending { "pending " } else { "" });
        return Ok(());
    }
    println!("{}", "Agent & Skill Changes".bold());
    for chg in items {
        println!(
            "  {}  state={:?}  object={}  scope={}  rev={}  version={:?}  digest={}",
            chg.change_id,
            chg.state,
            chg.object_id,
            chg.scope_id,
            chg.revision,
            chg.declared_version,
            &chg.bundle_sha256[..chg.bundle_sha256.len().min(12)]
        );
    }
    Ok(())
}

/// `sd changes show <CHANGE_ID> [--json]`.
pub fn run_show(data_dir: &Path, change_id: &str, json: bool) -> Result<()> {
    let store = ChangeCenterStore::load_or_default(&store_path(data_dir))?;
    let Some(chg) = store.get_change(change_id) else {
        bail!("change not found: {change_id}");
    };
    if json {
        println!("{}", serde_json::to_string_pretty(chg)?);
        return Ok(());
    }
    println!("{} {}", "Change:".bold(), chg.change_id);
    println!("  Scope:             {}", chg.scope_id);
    println!("  Object:            {}", chg.object_id);
    println!(
        "  Consumer:          {} (integrated={})",
        chg.consumer, chg.consumer_integrated
    );
    println!("  State:             {:?}", chg.state);
    println!("  Revision:          {} (seq={})", chg.revision, chg.observed_seq);
    println!("  Declared version:  {:?}", chg.declared_version);
    println!("  Bundle SHA-256:    {}", chg.bundle_sha256);
    println!("  Version-only diff: {}", chg.version_only_change);
    println!(
        "  Writer:            {}",
        chg.writer.as_ref().map_or("unknown", |w| w.process_name.as_str())
    );
    Ok(())
}

/// `sd changes approve <CHANGE_ID> --expected-digest <DIGEST> [--expected-version <VER>] [--request-id <ID>] [--json]`.
pub fn run_approve(
    data_dir: &Path,
    change_id: &str,
    expected_digest: &str,
    expected_version: Option<&str>,
    request_id: Option<&str>,
    json: bool,
) -> Result<()> {
    let path = store_path(data_dir);
    let mut store = ChangeCenterStore::load_or_default(&path)?;
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let policy_gen = store.get_change(change_id).map_or(1, |c| c.policy_generation);
    let req_id = request_id.map_or_else(|| format!("cli-approve-{change_id}-{now_unix}"), str::to_string);
    let approver = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "local-operator".to_string());

    let outcome = store.approve_change(
        &req_id,
        change_id,
        expected_digest,
        expected_version,
        None,
        &approver,
        policy_gen,
        now_unix,
        None,
    )?;
    if matches!(outcome, ApproveOutcome::Approved { .. }) {
        store.save_atomic(&path)?;
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
    }
    match outcome {
        ApproveOutcome::Approved { approval, replayed } => {
            if !json {
                println!(
                    "{} Approved {} (approval_id={}, gen={}, replayed={})",
                    "OK".green().bold(),
                    approval.change_id,
                    approval.approval_id,
                    approval.approval_generation,
                    replayed
                );
            }
            Ok(())
        }
        ApproveOutcome::StaleReview {
            current_change_id,
            reason,
            ..
        } => {
            bail!("stale_review: {reason} (latest change_id: {current_change_id})");
        }
        ApproveOutcome::RequestIdConflict { reason, .. } => {
            bail!("request_id_conflict: {reason}");
        }
    }
}

/// `sd changes revoke <ID> [--reason <REASON>] [--json]`.
pub fn run_revoke(data_dir: &Path, id: &str, reason: Option<&str>, json: bool) -> Result<()> {
    let path = store_path(data_dir);
    let mut store = ChangeCenterStore::load_or_default(&path)?;
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let actor = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "local-operator".to_string());
    let revoked = store.revoke_approval(id, &actor, reason.unwrap_or("operator revoked"), now_unix)?;
    store.save_atomic(&path)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&revoked)?);
    } else {
        println!(
            "{} Revoked approval {} (change_id={})",
            "OK".green().bold(),
            revoked.approval_id,
            revoked.change_id
        );
    }
    Ok(())
}
