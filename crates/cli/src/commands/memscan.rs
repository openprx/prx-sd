//! CLI handler for the `scan-memory` subcommand.

use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result};
use colored::Colorize;

use prx_sd_core::memscan::{self, MemScanResult};
use prx_sd_core::{DataDirTrust, ScanConfig, ScanEngine, ThreatLevel};

/// Build a `ScanConfig` rooted in the data directory `trust` judged, with
/// the YARA level overrides of `config.json`, which is read only when the
/// data directory is trusted (P008 batch 2 design 5.5).
fn build_config(trust: &Arc<DataDirTrust>) -> ScanConfig {
    let mut config = super::data_dir_config(trust);
    let doc = super::read_config_json(trust);
    super::apply_yara_levels(&mut config, doc.as_ref());
    super::apply_scan_timeout(&mut config, doc.as_ref());
    config
}

/// Run the memory scan command.
pub fn run(pid: Option<u32>, json: bool, data_dir: &Path) -> Result<()> {
    let config = build_config(&super::decide_data_dir(data_dir));
    let engine = ScanEngine::new(config).context("failed to initialise scan engine")?;
    super::write_yara_summary(&engine);
    super::print_hash_db_notes(&engine);

    let start = Instant::now();

    // Design 4.8: only this process is skipped (and counted); other `sd`
    // processes are scanned and labelled.
    let (results, skipped_own_process): (Vec<MemScanResult>, usize) = if let Some(pid) = pid {
        eprintln!("Scanning process {pid}...");
        match memscan::scan_process_unless_own(
            pid,
            &engine.yara,
            &engine.signatures,
            &engine.level_policy,
            engine.config().timeout_per_file_ms,
        ) {
            None => (Vec::new(), 1),
            Some(result) => (vec![result.with_context(|| format!("failed to scan PID {pid}"))?], 0),
        }
    } else {
        eprintln!("Scanning all processes (requires root)...");
        let summary = memscan::scan_all_processes(
            &engine.yara,
            &engine.signatures,
            &engine.level_policy,
            engine.config().timeout_per_file_ms,
        );
        (summary.results, summary.skipped_own_process)
    };

    #[allow(clippy::cast_possible_truncation)] // Scan duration won't exceed u64::MAX ms.
    let elapsed = start.elapsed().as_millis() as u64;

    if json {
        let out = serde_json::to_string_pretty(&results).context("failed to serialize results")?;
        println!("{out}");
    } else {
        print_results(&results);
        let hash_db = crate::output::hash_db_line(engine.hash_db_state(), engine.hash_db_detail());
        print_summary(&results, skipped_own_process, elapsed, hash_db.as_deref());
    }

    // Exit with non-zero status if any threats were found.
    let has_threats = results.iter().any(|r| r.threat_level != ThreatLevel::Clean);
    if has_threats {
        std::process::exit(1);
    }

    Ok(())
}

/// Print results in human-readable format.
fn print_results(results: &[MemScanResult]) {
    for r in results {
        let level_str = match r.threat_level {
            ThreatLevel::Clean => "CLEAN".green().to_string(),
            ThreatLevel::Suspicious => "SUSPICIOUS".yellow().bold().to_string(),
            ThreatLevel::Malicious => "MALICIOUS".red().bold().to_string(),
        };

        let threat = r.threat_name.as_deref().unwrap_or("-");

        println!(
            "  [{level_str}] PID {} ({}) | {threat} [{} ms]",
            r.pid, r.process_name, r.scan_time_ms,
        );

        for detail in &r.details {
            println!("         {}", detail.dimmed());
        }
        for m in &r.matched_regions {
            let severity = m.severity.map_or_else(String::new, |s| format!(" ({s})"));
            println!(
                "         0x{:x}-0x{:x} {} -> {}{}",
                m.region_start,
                m.region_end,
                m.permissions.dimmed(),
                m.rule_name.red(),
                severity,
            );
        }
    }
}

/// Print a summary of the memory scan; `hash_db` is line S1 or S2 of design
/// 16.7 when the signature database was not used.
fn print_summary(results: &[MemScanResult], skipped_own_process: usize, elapsed_ms: u64, hash_db: Option<&str>) {
    let total = results.len();
    let clean = results.iter().filter(|r| r.threat_level == ThreatLevel::Clean).count();
    let malicious = results
        .iter()
        .filter(|r| r.threat_level == ThreatLevel::Malicious)
        .count();
    let suspicious = results
        .iter()
        .filter(|r| r.threat_level == ThreatLevel::Suspicious)
        .count();

    println!();
    println!("{}", "Memory Scan Summary".cyan().bold());
    println!("  Processes scanned: {total}");
    println!("  Clean:             {}", format!("{clean}").green());
    if suspicious > 0 {
        println!("  Suspicious:        {}", format!("{suspicious}").yellow().bold());
    } else {
        println!("  Suspicious:        {suspicious}");
    }
    if malicious > 0 {
        println!("  Malicious:         {}", format!("{malicious}").red().bold());
    } else {
        println!("  Malicious:         {malicious}");
    }
    let (time_limit, error) = crate::output::incomplete_counts(results.iter().map(|r| r.incomplete.as_slice()));
    for line in crate::output::incomplete_lines(time_limit, error) {
        println!("  {line}");
    }
    if skipped_own_process > 0 {
        println!("  Skipped (own process): {skipped_own_process}");
    }
    if let Some(line) = hash_db {
        println!("  {line}");
    }
    println!("  Time elapsed:      {elapsed_ms} ms");
}
