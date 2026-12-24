//! Read-only operation history inspection and redacted export (`sd history`, UX04).

use std::path::Path;

use anyhow::Result;
use colored::Colorize;
use prx_sd_sdk::history::load_local_operation_history;

/// `sd history show <ID> [--json]`.
pub fn run_show(data_dir: &Path, operation_id: &str, json: bool) -> Result<()> {
    let view = load_local_operation_history(data_dir, operation_id, false)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&view)?);
        return Ok(());
    }
    println!(
        "{} {} (items={})",
        "Operation History:".bold(),
        view.operation_id,
        view.total_items
    );
    for item in &view.items {
        println!(
            "  #{} [{}] state={} outcome={} projection_written={} detail={}",
            item.service_seq,
            item.source,
            item.state,
            item.outcome,
            item.projection_written,
            item.detail.as_deref().unwrap_or("-")
        );
    }
    Ok(())
}

/// `sd history export <ID> [--redacted] [--output <PATH>]`.
pub fn run_export(data_dir: &Path, operation_id: &str, redacted: bool, output: Option<&Path>) -> Result<()> {
    let view = load_local_operation_history(data_dir, operation_id, redacted)?;
    let rendered = serde_json::to_string_pretty(&view)?;
    if let Some(out_path) = output {
        std::fs::write(out_path, format!("{rendered}\n"))?;
        eprintln!("Exported operation history to {}", out_path.display());
    } else {
        println!("{rendered}");
    }
    Ok(())
}
