//! Static AI model file and repository inspection (`sd model scan`, M1 / M2).

use std::path::Path;

use anyhow::Result;
use colored::Colorize;
use prx_sd_models::facts::Profile;
use prx_sd_models::report::{ModelScanOptions, scan_model_path};

/// Parse a CLI profile flag (`quick`, `standard`, `deep`).
pub fn parse_profile(raw: &str) -> Result<Profile> {
    match raw.to_ascii_lowercase().as_str() {
        "quick" => Ok(Profile::Quick),
        "standard" => Ok(Profile::Standard),
        "deep" => Ok(Profile::Deep),
        other => anyhow::bail!("unknown model scan profile '{other}', expected: quick, standard, deep"),
    }
}

/// Run `sd model scan <PATH>`.
pub fn run_scan(path: &Path, json_output: bool, profile_raw: &str, verify_content: bool) -> Result<()> {
    let profile = parse_profile(profile_raw)?;
    let opts = ModelScanOptions {
        profile,
        compute_full_sha256: verify_content,
        ..ModelScanOptions::default()
    };
    let report = scan_model_path(path, &opts).map_err(|msg| anyhow::anyhow!("{msg}"))?;

    if json_output {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!("{}", "Static Model Inspection (Observe Mode)".cyan().bold());
    println!("  Target:     {}", prx_sd_tui::terminal_safe_path(path));
    println!("  Format:     {}", report.format);
    println!("  Scope:      {}", report.scope);
    println!("  Analyzers:  {}", report.analyzers_run.join(", "));
    println!(
        "  Coverage:   {} (content_verified={}, source_verified={}, unchanged={})",
        report.coverage, report.content_verified, report.source_verified, report.unchanged_verified
    );
    println!(
        "  Read/Size:  {} / {} bytes (peak mem: {} bytes)",
        report.bytes_read, report.file_size, report.peak_memory_bytes
    );
    println!("  Decision:   {} ({})", report.decision, report.reason);
    if !report.findings.is_empty() {
        println!("  Findings ({}):", report.findings.len());
        for f in &report.findings {
            println!("    - [{} / {}] {}", f.severity, f.enforcement, f.message);
        }
    }
    if !report.missing.is_empty() {
        println!("  Missing shards: {}", report.missing.join(", "));
    }
    if !report.extra_files.is_empty() {
        println!("  Extra files:    {}", report.extra_files.join(", "));
    }
    if !report.unscanned_subdirs.is_empty() {
        println!(
            "  Unscanned subdirs ({}): {}",
            report.unscanned_subdirs.len(),
            report.unscanned_subdirs.join(", ")
        );
    }
    if !report.undeclared_tensors.is_empty() {
        println!(
            "  Undeclared tensors ({}): {}",
            report.undeclared_tensors.len(),
            report.undeclared_tensors.join(", ")
        );
    }
    Ok(())
}

/// Run `sd model compare <REPORT> <PLAN> [--json]` (UX03 / M5-01..M5-05).
pub fn run_compare(report_path: &Path, plan_path: &Path, json_output: bool) -> Result<()> {
    let report_raw = std::fs::read_to_string(report_path)
        .map_err(|e| anyhow::anyhow!("failed to read model report {}: {e}", report_path.display()))?;
    let report: prx_sd_models::report::ModelReport =
        serde_json::from_str(&report_raw).map_err(|e| anyhow::anyhow!("failed to parse model report JSON: {e}"))?;

    let plan_raw = std::fs::read_to_string(plan_path)
        .map_err(|e| anyhow::anyhow!("failed to read load plan {}: {e}", plan_path.display()))?;
    let plan: prx_sd_models::report::ModelLoadPlan =
        serde_json::from_str(&plan_raw).map_err(|e| anyhow::anyhow!("failed to parse load plan JSON: {e}"))?;

    let cmp = prx_sd_models::report::compare_load_plan(&report, &plan);
    if json_output {
        println!("{}", serde_json::to_string_pretty(&cmp)?);
        return Ok(());
    }
    println!("{}", "Model Load-Plan Comparison (UX03)".cyan().bold());
    println!("  Plan ID:          {}", cmp.plan_id);
    println!("  Decision:         {} ({})", cmp.decision, cmp.reason);
    println!("  Scanned objects:  {}", cmp.scanned_objects.len());
    println!("  Planned objects:  {}", cmp.planned_objects.len());
    if !cmp.missing_from_scan.is_empty() {
        println!("  Not checked by SD: {}", cmp.missing_from_scan.join(", "));
    }
    if !cmp.missing_from_plan.is_empty() {
        println!("  Not in load plan:  {}", cmp.missing_from_plan.join(", "));
    }
    if !cmp.digest_mismatches.is_empty() {
        println!("  Digest mismatches: {}", cmp.digest_mismatches.join(", "));
    }
    if !cmp.structure_warnings.is_empty() {
        println!("  Structure warnings ({}):", cmp.structure_warnings.len());
        for w in &cmp.structure_warnings {
            println!("    - {w}");
        }
    }
    Ok(())
}
