use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result};
use colored::Colorize;
use indicatif::{ProgressBar, ProgressStyle};
use walkdir::WalkDir;

use prx_sd_core::{DataDirTrust, ScanConfig, ScanEngine, ScanResult, ThreatLevel};
use prx_sd_remediation::actions::RemediationEngine;
use prx_sd_remediation::policy::RemediationPolicy;

use crate::output;

/// Build a `ScanConfig` rooted in the data directory `trust` judged;
/// `config.json` is read only when it is trusted (P008 batch 2 design 5.5).
fn build_config(trust: &Arc<DataDirTrust>, threads: Option<usize>, exclude: Vec<String>) -> ScanConfig {
    let mut config = super::data_dir_config(trust);

    if let Some(t) = threads {
        config = config.with_scan_threads(t);
    }

    config.exclude_paths = exclude;

    // Load the VT API key and YARA level overrides from config.json if present.
    let doc = super::read_config_json(trust);
    if let Some(key) = doc.as_ref().and_then(|d| d.get("vt_api_key")).and_then(|v| v.as_str()) {
        config.vt_api_key = key.to_string();
    }
    super::apply_yara_levels(&mut config, doc.as_ref());

    config
}

/// Quarantine the scanned file of `result` using the AES-256-GCM encrypted
/// vault: only while the file at its path still carries the scan's stamp
/// (design 14.2 item 6), and at most `max_len` bytes, the scan
/// configuration's `max_file_size` (design 15.2 item 2). A refused add leaves
/// the file in place and is not retried with another method (design 2.5).
fn quarantine_file(
    result: &ScanResult,
    threat_name: &str,
    data_dir: &Path,
    max_len: u64,
) -> Result<prx_sd_quarantine::AddReport> {
    let path = result.path.as_path();
    let vault_dir = data_dir.join("quarantine");
    let quarantine = prx_sd_quarantine::Quarantine::new(vault_dir).context("failed to open quarantine vault")?;
    let options = prx_sd_quarantine::AddOptions::new()
        .expect_if(result.file_stamp)
        .max_len(max_len);
    let report = quarantine.add(path, threat_name, options)?;
    tracing::info!(id = %report.id, path = ?path, threat = threat_name, "file quarantined");
    Ok(report)
}

/// `--auto-quarantine`: quarantine the results that permit an automatic
/// action ([`ScanResult::permits_automatic_action`]) and return the paths
/// that were quarantined. `max_len` is the scan configuration's
/// `max_file_size`.
fn quarantine_permitted(results: &[ScanResult], data_dir: &Path, max_len: u64) -> Vec<PathBuf> {
    let threats: Vec<&ScanResult> = results.iter().filter(|r| r.permits_automatic_action()).collect();
    let mut quarantined = Vec::new();
    if threats.is_empty() {
        return quarantined;
    }
    println!(
        "\n{} quarantining {} malicious file(s)...",
        ">>>".yellow().bold(),
        threats.len()
    );
    for r in threats {
        let threat_name = r.threat_name.as_deref().unwrap_or("Unknown");
        match quarantine_file(r, threat_name, data_dir, max_len) {
            Ok(report) => {
                println!("  {} {}", "Quarantined:".red().bold(), r.path.display());
                if let Some(note) = super::other_links_note(report.other_links) {
                    println!("    {} {note}", "note:".yellow());
                }
                quarantined.push(r.path.clone());
            }
            Err(e) => {
                let (text, refusal) = super::quarantine_failure(&e);
                let label = if refusal.is_some() { "Refused:" } else { "Error:" };
                eprintln!("  {} {}: {text}", label.red().bold(), r.path.display());
            }
        }
    }
    quarantined
}

/// Run remediation for detected threats. Each action is bound to the scanned
/// file (`ScanResult::file_stamp`, design 14.2); a quarantine accepts at most
/// `max_len` bytes, the scan configuration's `max_file_size` (design 15.2).
async fn remediate_threats(results: &[ScanResult], data_dir: &Path, max_len: u64) -> Result<()> {
    let threats: Vec<&ScanResult> = results
        .iter()
        .filter(|r| r.threat_level == ThreatLevel::Malicious || r.threat_level == ThreatLevel::Suspicious)
        // A report-only result never leads to an action (design 5.5).
        .filter(|r| !r.report_only)
        .collect();

    if threats.is_empty() {
        return Ok(());
    }

    // Load policy from config dir, or use defaults.
    let policy_path = data_dir.join("remediation_policy.json");
    let policy = if policy_path.exists() {
        RemediationPolicy::load(&policy_path).unwrap_or_else(|e| {
            eprintln!("  {} failed to load policy: {e}, using defaults", "warning:".yellow());
            RemediationPolicy::default()
        })
    } else {
        RemediationPolicy::default()
    };

    let vault_dir = data_dir.join("quarantine");
    let quarantine =
        Arc::new(prx_sd_quarantine::Quarantine::new(vault_dir).context("failed to open quarantine vault")?);

    let audit_dir = data_dir.join("audit");
    let engine = RemediationEngine::new(policy, quarantine, audit_dir)
        .context("failed to initialise remediation engine")?
        .with_quarantine_max_len(max_len);

    println!("\n{} remediating {} threat(s)...", ">>>".yellow().bold(), threats.len());

    for r in threats {
        let threat_name = r.threat_name.as_deref().unwrap_or("Unknown");
        let threat_level = match r.threat_level {
            ThreatLevel::Malicious => "malicious",
            ThreatLevel::Suspicious => "suspicious",
            ThreatLevel::Clean => "clean",
        };
        let detection_type = r
            .detection_type
            .as_ref()
            .map_or_else(|| "Unknown".to_string(), |d| format!("{d:?}"));

        let actions = engine
            .handle_threat(&r.path, r.file_stamp, threat_name, threat_level, &detection_type)
            .await;

        // Print remediation results.
        println!("\n  {} {}", "File:".bold(), r.path.display());
        for action_result in &actions {
            let status = if action_result.success {
                "OK".green().bold()
            } else {
                "FAIL".red().bold()
            };
            match action_result.other_links.and_then(super::other_links_note) {
                Some(note) => println!("    [{}] {:?} ({note})", status, action_result.action),
                None => println!("    [{}] {:?}", status, action_result.action),
            }
            if let Some(err) = &action_result.error {
                eprintln!("      {}", err.as_str().red());
            }
        }
    }

    println!("\n{} remediation complete", "success:".green().bold());

    Ok(())
}

#[allow(
    clippy::too_many_arguments,
    clippy::fn_params_excessive_bools,
    clippy::similar_names,
    clippy::cast_precision_loss
)]
pub async fn run(
    path: PathBuf,
    recursive: bool,
    json_output: bool,
    threads: Option<usize>,
    auto_quarantine: bool,
    remediate: bool,
    exclude: Vec<String>,
    report: Option<PathBuf>,
    data_dir: &Path,
) -> Result<()> {
    // Trust of the data directory first, decided once (design 5.5, audit
    // M1): automatic actions are refused for an untrusted one, its
    // config.json is not read, and everything below works on the directory
    // this decision judged.
    let trust = super::decide_data_dir(data_dir);
    super::refuse_automatic_actions_if_untrusted(&trust, auto_quarantine || remediate);
    let config = build_config(&trust, threads, exclude);
    let engine = ScanEngine::new(config).context("failed to initialise scan engine")?;
    super::write_yara_summary(&engine);

    let start = Instant::now();

    let results: Vec<ScanResult> = if path.is_file() {
        // Single-file scan.
        if !json_output {
            println!("{} {}", "Scanning".cyan().bold(), path.display());
        }
        let result = engine.scan_file(&path).await?;
        vec![result]
    } else if path.is_dir() {
        if recursive {
            // Count files first for progress bar.
            let entries: Vec<PathBuf> = WalkDir::new(&path)
                .follow_links(false)
                .into_iter()
                .filter_map(std::result::Result::ok)
                .filter(|e| e.file_type().is_file())
                .map(walkdir::DirEntry::into_path)
                .collect();

            let total = entries.len() as u64;

            if !json_output {
                println!("{} {} ({} files)", "Scanning".cyan().bold(), path.display(), total);
            }

            let pb = if !json_output && total > 0 {
                let pb = ProgressBar::new(total);
                pb.set_style(
                    ProgressStyle::with_template(
                        "{spinner:.green} [{elapsed_precise}] [{bar:30.cyan/blue}] {pos}/{len} | {per_sec} | ETA {eta} | {msg}",
                    ).map_or_else(|_| ProgressStyle::default_bar(), |style| style.progress_chars("#>-")),
                );
                pb.set_message("scanning...");
                Some(pb)
            } else {
                None
            };

            // Use the engine's parallel directory scanner.
            let results = engine.scan_directory(&path);

            if let Some(pb) = &pb {
                pb.finish_and_clear();
            }

            results
        } else {
            // Non-recursive: scan only direct children.
            let entries: Vec<PathBuf> = std::fs::read_dir(&path)?
                .filter_map(std::result::Result::ok)
                .map(|e| e.path())
                .filter(|p| p.is_file())
                .collect();

            if !json_output {
                println!(
                    "{} {} ({} files, non-recursive)",
                    "Scanning".cyan().bold(),
                    path.display(),
                    entries.len()
                );
            }

            let mut results = Vec::with_capacity(entries.len());
            for entry in &entries {
                match engine.scan_file(entry).await {
                    Ok(r) => results.push(r),
                    Err(e) => {
                        tracing::error!(path = %entry.display(), error = %e, "scan failed");
                    }
                }
            }
            results
        }
    } else {
        anyhow::bail!("path does not exist: {}", path.display());
    };

    #[allow(clippy::cast_possible_truncation)] // Scan duration won't exceed u64::MAX ms.
    let elapsed_ms = start.elapsed().as_millis() as u64;

    // Print results.
    if json_output {
        println!("{}", serde_json::to_string_pretty(&results)?);
    } else {
        // Show individual threat/suspicious results.
        for r in &results {
            if r.is_threat() {
                output::print_scan_result(r, true);
            }
        }
        println!();
        output::print_scan_summary(&results, elapsed_ms);
        if engine.report_only() {
            println!("  {}", super::UNTRUSTED_RULES_LINE.yellow());
        }

        // Print scan speed statistics.
        if !results.is_empty() {
            let total_bytes: u64 = results
                .iter()
                .map(|r| std::fs::metadata(&r.path).map_or(0, |m| m.len()))
                .sum();
            #[allow(clippy::cast_precision_loss)] // Acceptable for display stats.
            let mb = total_bytes as f64 / (1024.0 * 1024.0);
            #[allow(clippy::cast_precision_loss)] // Acceptable for display stats.
            let secs = elapsed_ms as f64 / 1000.0;
            println!(
                "  Speed: {:.1} MB/s ({:.0} files/sec)",
                mb / secs.max(0.001),
                results.len() as f64 / secs.max(0.001)
            );
        }
    }

    // Generate HTML report if requested.
    if let Some(report_path) = &report {
        let html = super::report::generate_html_report(&results, &path.display().to_string(), elapsed_ms);
        super::report::write_report(report_path, &html)?;
        println!("Report saved to {}", report_path.display());
    }

    // Remediation (--remediate) takes precedence over --auto-quarantine
    // since remediation already includes quarantine in its default policy.
    // Both act only in the trusted directory the decision judged; an
    // untrusted one was refused above.
    let max_len = engine.config().max_file_size;
    match trust.trusted_dir() {
        Some(work) if remediate => {
            if let Err(e) = remediate_threats(&results, work, max_len).await {
                eprintln!("\n{} remediation error: {e:#}", "Error:".red().bold());
            }
        }
        Some(work) if auto_quarantine => {
            quarantine_permitted(&results, work, max_len);
        }
        _ => {}
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use prx_sd_core::{Detection, DetectionType, LevelSource, Severity, ThreatLevel};

    /// The default scan size limit (`ScanConfig::default().max_file_size`).
    const LIMIT: u64 = 100 * 1024 * 1024;

    /// Three files on disk and their results: info-only (Clean), Suspicious,
    /// Malicious.
    fn three_results(dir: &Path) -> Vec<ScanResult> {
        let mk = |name: &str| {
            let p = dir.join(name);
            std::fs::write(&p, b"inert test content").unwrap();
            p
        };
        let info = Detection::new(DetectionType::YaraRule, Severity::Info, LevelSource::RuleSeverity, "P");
        vec![
            ScanResult::clean(mk("info.bin"), 0).with_detection(info),
            ScanResult::detected(
                mk("suspicious.bin"),
                ThreatLevel::Suspicious,
                DetectionType::YaraRule,
                "S",
                vec![],
                0,
            ),
            ScanResult::detected(
                mk("malicious.bin"),
                ThreatLevel::Malicious,
                DetectionType::YaraRule,
                "M",
                vec![],
                0,
            ),
        ]
    }

    #[test]
    fn scan_auto_quarantine_quarantines_only_what_the_gate_permits() {
        let dir = tempfile::tempdir().unwrap();
        let results = three_results(dir.path());
        let done = quarantine_permitted(&results, dir.path(), LIMIT);
        assert_eq!(done, [dir.path().join("malicious.bin")]);
        assert!(dir.path().join("info.bin").exists());
        assert!(dir.path().join("suspicious.bin").exists());
        assert!(!dir.path().join("malicious.bin").exists());
    }

    #[cfg(unix)]
    #[test]
    fn scan_auto_quarantine_leaves_refused_file_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.bin");
        std::fs::write(&target, b"inert test content").unwrap();
        let link = dir.path().join("link.bin");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let results = vec![ScanResult::detected(
            link.clone(),
            ThreatLevel::Malicious,
            DetectionType::YaraRule,
            "M",
            vec![],
            0,
        )];
        assert_eq!(quarantine_permitted(&results, dir.path(), LIMIT), Vec::<PathBuf>::new());
        assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read(&target).unwrap(), b"inert test content");
    }

    /// One malicious result for a new file `name` holding `content`, with the
    /// stamp of the file as the scan saw it.
    fn stamped_result(dir: &Path, name: &str, content: &[u8]) -> ScanResult {
        let p = dir.join(name);
        std::fs::write(&p, content).unwrap();
        let mut r = ScanResult::detected(
            p.clone(),
            ThreatLevel::Malicious,
            DetectionType::YaraRule,
            "M",
            vec![],
            0,
        );
        r.file_stamp = prx_sd_core::FileStamp::of(&std::fs::symlink_metadata(&p).unwrap());
        r
    }

    // Stamps exist on Unix only (`FileStamp::of` is `None` elsewhere).
    #[cfg(unix)]
    #[test]
    fn scan_auto_quarantine_refuses_file_rewritten_after_scan() {
        let dir = tempfile::tempdir().unwrap();
        let result = stamped_result(dir.path(), "m.bin", b"inert test content");
        assert!(result.file_stamp.is_some());
        // Rewritten after the scan: another length, so the stamp differs.
        std::fs::write(&result.path, b"rewritten after the scan, longer").unwrap();
        assert_eq!(
            quarantine_permitted(std::slice::from_ref(&result), dir.path(), LIMIT),
            Vec::<PathBuf>::new()
        );
        assert_eq!(
            std::fs::read(&result.path).unwrap(),
            b"rewritten after the scan, longer"
        );
        // Control: the same result for an unchanged file is quarantined.
        let unchanged = stamped_result(dir.path(), "u.bin", b"inert test content");
        assert_eq!(
            quarantine_permitted(std::slice::from_ref(&unchanged), dir.path(), LIMIT),
            std::slice::from_ref(&unchanged.path)
        );
        assert!(!unchanged.path.exists());
    }

    /// Audit M2: `--remediate` takes no action on a report-only result
    /// (untrusted data directory, design 5.5), Malicious or Suspicious;
    /// the filter in `remediate_threats` is the only result-level guard.
    #[tokio::test]
    async fn remediate_takes_no_action_on_report_only_results() {
        let files = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        // Quarantine only, so the control acts on nothing but the vault.
        let policy = RemediationPolicy {
            on_malicious: vec![prx_sd_remediation::policy::ActionType::Quarantine],
            kill_processes: false,
            clean_persistence: false,
            ..RemediationPolicy::default()
        };
        policy.save(&data.path().join("remediation_policy.json")).unwrap();
        let mut results: Vec<ScanResult> = three_results(files.path()).into_iter().skip(1).collect();
        for r in &mut results {
            r.report_only = true;
        }
        remediate_threats(&results, data.path(), LIMIT).await.unwrap();
        assert!(files.path().join("suspicious.bin").exists());
        assert!(files.path().join("malicious.bin").exists());
        assert!(
            !data.path().join("quarantine").exists(),
            "vault opened for report-only results"
        );
        assert!(
            !data.path().join("audit").exists(),
            "audit written for report-only results"
        );

        // Control: the same results, not report-only, are remediated.
        for r in &mut results {
            r.report_only = false;
        }
        remediate_threats(&results, data.path(), LIMIT).await.unwrap();
        assert!(!files.path().join("malicious.bin").exists());
        assert!(data.path().join("quarantine").exists());
    }

    #[test]
    fn scan_auto_quarantine_max_len_refuses_larger_file() {
        let dir = tempfile::tempdir().unwrap();
        let result = stamped_result(dir.path(), "big.bin", b"inert test content");
        assert_eq!(
            quarantine_permitted(std::slice::from_ref(&result), dir.path(), 10),
            Vec::<PathBuf>::new()
        );
        assert_eq!(std::fs::read(&result.path).unwrap(), b"inert test content");
        // Control: a limit of the file's size accepts it.
        assert_eq!(
            quarantine_permitted(std::slice::from_ref(&result), dir.path(), 18),
            [result.path]
        );
    }
}
