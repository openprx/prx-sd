//! Read-only runtime health and configuration adoption diagnostics (`sd doctor`, UX01).

use std::path::Path;

use anyhow::Result;
use colored::Colorize;
use prx_sd_sdk::{Sdk, SdkOptions};

/// Run `sd doctor` against `data_dir` without creating or modifying any files.
pub async fn run(data_dir: &Path, json: bool) -> Result<()> {
    let abs_dir = if data_dir.is_absolute() {
        data_dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(data_dir)
    };
    let sdk = Sdk::open(SdkOptions::new(abs_dir))
        .map_err(|e| anyhow::anyhow!("failed to open SDK for doctor snapshot: {e}"))?;
    let snapshot = sdk
        .health_snapshot()
        .await
        .map_err(|e| anyhow::anyhow!("failed to collect health snapshot: {e}"))?;

    if json {
        println!("{}", serde_json::to_string_pretty(&snapshot)?);
        return Ok(());
    }

    println!("{}", "Sylvode SD Health & Adoption Diagnostics".bold());
    println!("  Instance:          {}", snapshot.instance_id);
    println!("  Data dir trusted:  {}", snapshot.data_dir_trusted);
    println!("  Adoption status:   {:?}", snapshot.adoption_status);
    println!("  Config layout:     {:?}", snapshot.settings.source.layout);
    println!("  Engine version:    {}", snapshot.engine.version);
    println!(
        "  Protection notice: {:?} — {}",
        snapshot.protection_notice.state, snapshot.protection_notice.reason
    );
    println!();
    println!("{}", "Per-field settings adoption:".bold());
    for field in &snapshot.per_field_adoption {
        let saved = field.saved.as_deref().unwrap_or("-");
        let loaded = field.loaded.as_deref().unwrap_or("-");
        println!(
            "  {:<22} state={:?} saved={} loaded={} ({})",
            field.field, field.state, saved, loaded, field.consumer
        );
        if let Some(ref reason) = field.reason {
            println!("      reason: {reason}");
        }
    }
    println!();
    println!(
        "{} ledger_present={} receipt_present={} state={:?} installed={:?}",
        "Reload & update:".bold(),
        snapshot.reload.ledger_present,
        snapshot.reload.receipt_present,
        snapshot.reload.overall_state,
        snapshot.reload.installed_generation
    );
    if !snapshot.recommended_actions.is_empty() {
        println!();
        println!("{}", "Recommended actions:".yellow().bold());
        for act in &snapshot.recommended_actions {
            println!("  - {act}");
        }
    }
    Ok(())
}
