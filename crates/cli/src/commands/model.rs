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
    Ok(())
}
