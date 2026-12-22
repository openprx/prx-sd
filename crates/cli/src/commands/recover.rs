//! `sd recover` (design 3.6.6): restores what a governed program changed,
//! from the version stores of default protection.

use anyhow::{Result, bail};
use prx_sd_trust::objsets::SetMask;

use super::b0::versions::{self, Store};

/// Set bits a restore never writes into (3.6.6 check 3).
const NEVER_INTO: u32 = SetMask::CREDENTIAL_STORES
    | SetMask::CREDENTIAL_AGENTS
    | SetMask::BACKUPS
    | SetMask::PERSISTENCE
    | SetMask::SECURITY_TOOLS
    | SetMask::TRUST_ANCHORS
    | SetMask::KERNEL_CODE
    | SetMask::KERNEL_CONTROL
    | SetMask::HOLDING
    | SetMask::RAW_DEVICE;

/// What `sd recover` was asked.
#[derive(Debug, Clone, Copy)]
pub struct Request {
    pub tree: Option<u64>,
    pub list: bool,
    pub dry_run: bool,
    pub json: bool,
}

fn open_stores() -> Result<Vec<Store>> {
    if super::effective_uid() != 0 {
        bail!("sd recover reads the root-owned version stores: run it as root");
    }
    Ok(versions::stores())
}

/// Runs `sd recover`.
pub fn run(req: Request) -> Result<()> {
    let stores = open_stores()?;
    if req.list || req.tree.is_none() {
        let trees = versions::trees(&stores)?;
        if req.json {
            let rows: Vec<_> = trees
                .iter()
                .map(|(t, at, n)| serde_json::json!({ "tree": t, "first_change_ms": at, "records": n }))
                .collect();
            println!("{}", serde_json::to_string_pretty(&rows)?);
        } else if trees.is_empty() {
            println!("No recorded changes by governed programs.");
        } else {
            println!("{:>20}  {:<25}  {:>7}", "TREE", "FIRST CHANGE (UTC)", "RECORDS");
            for (t, at, n) in trees {
                let when = chrono::DateTime::from_timestamp_millis(at)
                    .map_or_else(|| at.to_string(), |d| d.format("%Y-%m-%d %H:%M:%S").to_string());
                println!("{t:>20}  {when:<25}  {n:>7}");
            }
        }
        return Ok(());
    }
    let Some(tree) = req.tree else { return Ok(()) };
    let sets = super::trust::effective_sets();
    let never_into = |p: &std::path::Path| sets.sets_of(p).0 & NEVER_INTO != 0;
    if req.dry_run {
        let plan = versions::plan(&stores, tree, &never_into)?;
        if req.json {
            println!("{}", serde_json::to_string_pretty(&plan)?);
        } else {
            for s in &plan.steps {
                println!("{:<15} {}", s.action, s.path);
            }
            for s in &plan.missing {
                println!("{:<15} {}  ({})", "MISSING", s.path, s.detail.as_deref().unwrap_or(""));
            }
        }
        return Ok(());
    }
    let done = versions::apply(&stores, tree, &never_into)?;
    if req.json {
        let outcome = if done.failed.is_empty() {
            "succeeded"
        } else if done.restored.is_empty() && done.removed.is_empty() {
            "failed"
        } else {
            "partial"
        };
        let payload = serde_json::json!({
            "outcome": outcome,
            "tree": tree,
            "restored": done.restored,
            "removed": done.removed,
            "failed": done.failed,
        });
        println!("{}", serde_json::to_string_pretty(&payload)?);
    } else {
        println!(
            "Tree {tree}: {} file(s) restored, {} removed (kept in the trash), {} not restored.",
            done.restored.len(),
            done.removed.len(),
            done.failed.len()
        );
        for s in &done.failed {
            println!("  not restored: {}  ({})", s.path, s.detail.as_deref().unwrap_or(""));
        }
    }
    if !done.failed.is_empty() {
        anyhow::bail!(
            "recovery incomplete for tree {tree}: {} file(s) not restored",
            done.failed.len()
        );
    }
    Ok(())
}
