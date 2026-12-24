use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use anyhow::{Context, Result};
use colored::Colorize;
use indicatif::{ProgressBar, ProgressStyle};

use prx_sd_core::{
    ActionBasis, DataDirTrust, DirectoryScanSummary, FileScanError, ScanConfig, ScanEngine, ScanResult, SkipReason,
    ThreatLevel, WalkError, WalkPlan,
};
use prx_sd_remediation::actions::RemediationEngine;
use prx_sd_remediation::policy::RemediationPolicy;

use crate::output;

/// Build a `ScanConfig` rooted in the data directory `trust` judged;
/// `config.json` is read only when it is trusted (P008 batch 2 design 5.5).
fn build_config(
    trust: &Arc<DataDirTrust>,
    threads: Option<usize>,
    exclude: Vec<String>,
    default_exclusions: bool,
) -> ScanConfig {
    let mut config = super::data_dir_config(trust);
    // config.json first (the scan settings, the VirusTotal key, and
    // `exclude_paths` of root's own configuration only: design 4.9, audit
    // P2-4), then the flags, which win.
    super::apply_config_json(&mut config, trust, super::read_config_json(trust).as_ref(), true);
    if let Some(t) = threads {
        config = config.with_scan_threads(t);
    }
    config.default_exclusions = default_exclusions;
    config.exclude_paths.extend(exclude);
    config
}

/// Quarantine the scanned file of `result` in the encrypted vault: only while the file at its path still carries the scan's stamp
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

/// Where `sd scan` writes its progress and status lines: standard output
/// for text, standard error with `--json` and `--json-object`, whose
/// standard output carries the JSON document and nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lines {
    Stdout,
    Stderr,
}

impl Lines {
    const fn of(output_form: ScanOutput) -> Self {
        match output_form {
            ScanOutput::Text => Self::Stdout,
            ScanOutput::Json | ScanOutput::JsonObject => Self::Stderr,
        }
    }

    fn say(self, line: impl std::fmt::Display) {
        match self {
            Self::Stdout => println!("{line}"),
            Self::Stderr => eprintln!("{line}"),
        }
    }
}

/// `--auto-quarantine`: quarantine the results that permit an automatic
/// action ([`ScanResult::permits_automatic_action`]) and return both the
/// quarantined paths and structured remediation results carrying real vault
/// UUIDs while persisting `QuarantineReceipt` rows (R3-06).
fn quarantine_permitted_with_receipts(
    results: &[ScanResult],
    data_dir: &Path,
    max_len: u64,
    lines: Lines,
) -> (Vec<PathBuf>, Vec<prx_sd_remediation::RemediationResult>) {
    let threats: Vec<&ScanResult> = results.iter().filter(|r| r.permits_automatic_action()).collect();
    let mut quarantined = Vec::new();
    let mut action_receipts = Vec::new();
    if threats.is_empty() {
        return (quarantined, action_receipts);
    }
    let receipt_path = data_dir.join("audit").join("quarantine_receipts.jsonl");
    lines.say(format_args!(
        "\n{} quarantining {} malicious file(s)...",
        ">>>".yellow().bold(),
        threats.len()
    ));
    for r in threats {
        let threat_name = r.threat_name.as_deref().unwrap_or("Unknown");
        match quarantine_file(r, threat_name, data_dir, max_len) {
            Ok(report) => {
                let qid = report.id.to_string();
                lines.say(format_args!("  {} {}", "Quarantined:".red().bold(), r.path.display()));
                if let Some(note) = super::other_links_note(report.other_links) {
                    lines.say(format_args!("    {} {note}", "note:".yellow()));
                }
                let receipt = prx_sd_remediation::QuarantineReceipt::new(
                    prx_sd_remediation::QuarantineOpKind::Quarantine,
                    prx_sd_remediation::ActionState::Succeeded,
                    Some(qid.clone()),
                    Some(r.path.display().to_string()),
                    "cli-auto-quarantine",
                    true,
                    None,
                );
                if let Err(err) = receipt.append_jsonl(&receipt_path) {
                    tracing::warn!(error = %err, "failed to persist auto-quarantine receipt");
                }
                action_receipts.push(prx_sd_remediation::RemediationResult::success(
                    prx_sd_remediation::RemediationAction::Quarantined { quarantine_id: qid },
                ));
                quarantined.push(r.path.clone());
            }
            Err(e) => {
                let (text, refusal) = super::quarantine_failure(&e);
                let label = if refusal.is_some() { "Refused:" } else { "Error:" };
                eprintln!("  {} {}: {text}", label.red().bold(), r.path.display());
                let state = if refusal.is_some() {
                    prx_sd_remediation::ActionState::Refused
                } else {
                    prx_sd_remediation::ActionState::Failed
                };
                let receipt = prx_sd_remediation::QuarantineReceipt::new(
                    prx_sd_remediation::QuarantineOpKind::Quarantine,
                    state,
                    None,
                    Some(r.path.display().to_string()),
                    "cli-auto-quarantine",
                    false,
                    Some(text.clone()),
                );
                if let Err(err) = receipt.append_jsonl(&receipt_path) {
                    tracing::warn!(error = %err, "failed to persist auto-quarantine failure receipt");
                }
                let rem = if refusal.is_some() {
                    prx_sd_remediation::RemediationResult::refused(
                        prx_sd_remediation::RemediationAction::Quarantined {
                            quarantine_id: String::new(),
                        },
                        text,
                    )
                } else {
                    prx_sd_remediation::RemediationResult::failure(
                        prx_sd_remediation::RemediationAction::Quarantined {
                            quarantine_id: String::new(),
                        },
                        text,
                    )
                };
                action_receipts.push(rem);
            }
        }
    }
    (quarantined, action_receipts)
}

#[cfg(test)]
fn quarantine_permitted(results: &[ScanResult], data_dir: &Path, max_len: u64, lines: Lines) -> Vec<PathBuf> {
    quarantine_permitted_with_receipts(results, data_dir, max_len, lines).0
}

/// Run remediation for detected threats. Each action is bound to the scanned
/// file (`ScanResult::file_stamp`, design 14.2); a quarantine accepts at most
/// `max_len` bytes, the scan configuration's `max_file_size` (design 15.2).
async fn remediate_threats(
    results: &[ScanResult],
    data_dir: &Path,
    max_len: u64,
    lines: Lines,
) -> Result<Vec<prx_sd_remediation::RemediationResult>> {
    // Each result is decided on its action basis: a self-match detection
    // (the product's own rule text, design 4.7) and the incomplete-scan
    // marker (P010 E1 audit S1) never count, any other detection keeps its
    // full weight (audit MF-2).
    let threats: Vec<(&ScanResult, ActionBasis<'_>)> = results
        .iter()
        // A report-only result never leads to an action (design 5.5).
        .filter(|r| !r.report_only)
        .map(|r| (r, r.action_basis()))
        .filter(|(_, basis)| basis.level != ThreatLevel::Clean)
        .collect();

    if threats.is_empty() {
        return Ok(Vec::new());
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

    lines.say(format_args!(
        "\n{} remediating {} threat(s)...",
        ">>>".yellow().bold(),
        threats.len()
    ));

    let mut all_actions: Vec<prx_sd_remediation::RemediationResult> = Vec::new();
    for (r, basis) in threats {
        let threat_name = basis.threat_name.unwrap_or("Unknown");
        let threat_level = match basis.level {
            ThreatLevel::Malicious => "malicious",
            ThreatLevel::Suspicious => "suspicious",
            ThreatLevel::Clean => "clean",
        };
        let detection_type = basis
            .detection_type
            .as_ref()
            .map_or_else(|| "Unknown".to_string(), |d| format!("{d:?}"));

        let actions = engine
            .handle_threat(&r.path, r.file_stamp, threat_name, threat_level, &detection_type)
            .await;

        // Print remediation results.
        lines.say(format_args!("\n  {} {}", "File:".bold(), r.path.display()));
        for action_result in &actions {
            let status = if action_result.success {
                "OK".green().bold()
            } else {
                "FAIL".red().bold()
            };
            match action_result.other_links.and_then(super::other_links_note) {
                Some(note) => lines.say(format_args!("    [{}] {:?} ({note})", status, action_result.action)),
                None => lines.say(format_args!("    [{}] {:?}", status, action_result.action)),
            }
            if let Some(err) = &action_result.error {
                eprintln!("      {}", err.as_str().red());
            }
        }
        all_actions.extend(actions);
    }

    lines.say(format_args!("\n{} remediation complete", "success:".green().bold()));

    Ok(all_actions)
}

/// Count one skipped file of a walk in `plan`.
const fn count_skip(plan: &mut WalkPlan, reason: Option<&SkipReason>) {
    match reason {
        Some(SkipReason::DefaultExclusion { .. }) => plan.skipped_default_exclusion += 1,
        Some(SkipReason::UserExclusion) => plan.skipped_user_exclusion += 1,
        Some(_) => plan.skipped_too_large += 1,
        None => {}
    }
}

/// The stderr note of `--json` when a walk skipped files or encountered
/// errors that the bare JSON array cannot represent; `None` when nothing was
/// skipped or failed.
fn walk_gap_note(plan: &WalkPlan, file_errors: usize) -> Option<String> {
    let skips = plan.skipped_default_exclusion + plan.skipped_user_exclusion + plan.skipped_too_large;
    if skips == 0 && file_errors == 0 && plan.walk_errors == 0 {
        return None;
    }
    let mut parts = Vec::new();
    if skips > 0 {
        parts.push(format!(
            "{skips} file(s) not scanned and not listed (default exclusions: {}, excluded: {}, too large: {})",
            plan.skipped_default_exclusion, plan.skipped_user_exclusion, plan.skipped_too_large
        ));
    }
    if file_errors > 0 {
        parts.push(format!("{file_errors} file scan error(s)"));
    }
    if plan.walk_errors > 0 {
        parts.push(format!("{} directory walk error(s)", plan.walk_errors));
    }
    Some(format!("note: {}; --json-object reports the counts", parts.join("; ")))
}

/// How `sd scan` prints its results.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanOutput {
    /// Human-readable text.
    Text,
    /// `--json`: the array of results.
    Json,
    /// `--json-object`: `{"results": [...], "summary": {...}}` (design 4.9).
    JsonObject,
}

/// What a scan found, as `sd scan --strict-exit` reports it in its exit
/// status (audit 2026-12-14 A06). Without `--strict-exit` the exit status is
/// 0 whatever the scan found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanOutcome {
    /// Every file the scan had to cover was scanned completely, and nothing
    /// was found.
    Clean,
    /// Nothing was found, but the scan did not cover everything: a file
    /// could not be scanned, a scan stopped at a limit or an engine failed,
    /// a file was too large, or a file named on the command line was
    /// skipped.
    Incomplete,
    /// At least one scanned file is Suspicious or Malicious on its own
    /// detections ([`ScanResult::action_basis`]: the incomplete-scan marker
    /// and self-match detections do not count).
    Threat,
}

impl ScanOutcome {
    /// The outcome of `results` (skipped results included) and their
    /// `totals`. A threat outranks an incomplete scan.
    pub fn of(results: &[ScanResult], totals: &output::ScanTotals) -> Self {
        let threat = results
            .iter()
            .filter(|r| r.skipped.is_none())
            .any(|r| r.action_basis().level != ThreatLevel::Clean);
        let named_target_skipped = results.iter().any(|r| r.skipped.is_some());
        if threat {
            Self::Threat
        } else if totals.incomplete > 0
            || totals.errors > 0
            || totals.walk_errors > 0
            || totals.skipped_too_large > 0
            || named_target_skipped
        {
            Self::Incomplete
        } else {
            Self::Clean
        }
    }

    /// The exit status of `--strict-exit`: 0 clean, 1 threat, 3 incomplete.
    /// (2 is an error or a refusal, decided before there is an outcome.)
    pub const fn exit_code(self) -> i32 {
        match self {
            Self::Clean => 0,
            Self::Threat => 1,
            Self::Incomplete => 3,
        }
    }
}

/// The `--json-object` document.
#[derive(serde::Serialize)]
struct JsonObject<'a> {
    results: &'a [ScanResult],
    summary: &'a output::ScanTotals,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    file_errors: &'a Vec<FileScanError>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    walk_errors: &'a Vec<WalkError>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    actions: &'a Vec<prx_sd_remediation::RemediationResult>,
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::fn_params_excessive_bools,
    clippy::similar_names,
    clippy::cast_precision_loss
)]
pub async fn run(
    path: PathBuf,
    recursive: bool,
    output_form: ScanOutput,
    threads: Option<usize>,
    auto_quarantine: bool,
    remediate: bool,
    exclude: Vec<String>,
    default_exclusions: bool,
    report: Option<PathBuf>,
    data_dir: &Path,
) -> Result<ScanOutcome> {
    let json_output = output_form != ScanOutput::Text;
    let lines = Lines::of(output_form);
    // Trust of the data directory first, decided once (design 5.5, audit
    // M1): automatic actions are refused for an untrusted one, its
    // config.json is not read, and everything below works on the directory
    // this decision judged.
    let trust = super::decide_data_dir(data_dir);
    super::refuse_automatic_actions_if_untrusted(&trust, auto_quarantine || remediate);
    let config = build_config(&trust, threads, exclude, default_exclusions);
    let engine = ScanEngine::new(config).context("failed to initialise scan engine")?;
    super::write_yara_summary(&engine);
    // Notes T1, T2 and T3 (design 16.5), once, before the scan, in every
    // output form.
    super::print_hash_db_notes(&engine);

    let start = Instant::now();
    // Skips and errors of the walks (design 4.9, S1); walked skipped files are
    // not returned and failed files are never turned into Clean results.
    let mut plan = WalkPlan::default();
    let mut file_errors: Vec<FileScanError> = Vec::new();
    let mut walk_errors: Vec<WalkError> = Vec::new();

    let results: Vec<ScanResult> = if path.is_file() {
        // Single-file scan. A skipped explicit target is one result with
        // `skipped` set.
        if !json_output {
            println!("{} {}", "Scanning".cyan().bold(), path.display());
        }
        let result = engine.scan_file(&path).await?;
        vec![result]
    } else if path.is_dir() {
        if recursive {
            let pb: Arc<parking_lot::Mutex<Option<ProgressBar>>> = Arc::new(parking_lot::Mutex::new(None));
            let pb_plan = Arc::clone(&pb);
            let pb_step = Arc::clone(&pb);
            let never = AtomicBool::new(false);

            // Single-pass walk + parallel scan (no duplicate pre-walk).
            let summary = engine.scan_directory_summary_with_progress(
                &path,
                None,
                &never,
                |walked| {
                    let total = walked.files as u64;
                    if !json_output {
                        println!("{} {} ({} files)", "Scanning".cyan().bold(), path.display(), total);
                        if total > 0 {
                            let bar = ProgressBar::new(total);
                            bar.set_style(
                                ProgressStyle::with_template(
                                    "{spinner:.green} [{elapsed_precise}] [{bar:30.cyan/blue}] {pos}/{len} | {per_sec} | ETA {eta} | {msg}",
                                )
                                .map_or_else(|_| ProgressStyle::default_bar(), |style| style.progress_chars("#>-")),
                            );
                            bar.set_message("scanning...");
                            *pb_plan.lock() = Some(bar);
                        }
                    }
                },
                |_file| {
                    if let Some(bar) = pb_step.lock().as_ref() {
                        bar.inc(1);
                    }
                },
            );
            let bar = pb.lock().take();
            if let Some(bar) = bar {
                bar.finish_and_clear();
            }
            plan = summary.walk_plan;
            file_errors = summary.file_errors;
            walk_errors = summary.walk_errors;
            summary.results
        } else {
            // Non-recursive: depth-1 walk through the same planner, preserving
            // optional VirusTotal lookup for Clean files on explicit `--no-recursive`.
            let never = AtomicBool::new(false);
            let mut summary = engine.scan_directory_summary_with_progress(
                &path,
                Some(1),
                &never,
                |walked| {
                    if !json_output {
                        println!(
                            "{} {} ({} files, non-recursive)",
                            "Scanning".cyan().bold(),
                            path.display(),
                            walked.files
                        );
                    }
                },
                |_| {},
            );
            if !engine.config().vt_api_key.is_empty() {
                apply_non_recursive_vt(&engine, &mut summary).await;
            }
            plan = summary.walk_plan;
            file_errors = summary.file_errors;
            walk_errors = summary.walk_errors;
            summary.results
        }
    } else {
        anyhow::bail!("path does not exist: {}", path.display());
    };

    #[allow(clippy::cast_possible_truncation)] // Scan duration won't exceed u64::MAX ms.
    let elapsed_ms = start.elapsed().as_millis() as u64;

    let totals = output::ScanTotals::new(&results, plan, file_errors.len(), engine.exclusion_state())
        .with_hash_db(engine.hash_db_state(), engine.hash_db_detail());
    let outcome = ScanOutcome::of(&results, &totals);
    // Everything below (text, report, actions) uses the scanned results; a
    // skipped target is never shown as Clean (design 4.9).
    let scanned: Vec<ScanResult> = results.iter().filter(|r| r.skipped.is_none()).cloned().collect();

    // Run automatic remediation / quarantine ONCE before emitting structured
    // JSON or direct HTML reports so `--json-object`, `--report`, and `sd report`
    // all consume the exact same final action receipts (R2-08 / S2).
    let mut action_receipts: Vec<prx_sd_remediation::RemediationResult> = Vec::new();
    let max_len = engine.config().max_file_size;
    let run_actions_before_output = output_form == ScanOutput::JsonObject || report.is_some();
    if run_actions_before_output {
        match trust.trusted_dir() {
            Some(work) if remediate => match remediate_threats(&scanned, work, max_len, lines).await {
                Ok(receipts) => action_receipts = receipts,
                Err(e) => eprintln!("\n{} remediation error: {e:#}", "Error:".red().bold()),
            },
            Some(work) if auto_quarantine => {
                let (_, receipts) = quarantine_permitted_with_receipts(&scanned, work, max_len, lines);
                action_receipts = receipts;
            }
            _ => {}
        }
    }

    // Print results.
    match output_form {
        ScanOutput::Json => {
            println!("{}", serde_json::to_string_pretty(&results)?);
            // The array lists no file skipped during a walk or error; say so on
            // stderr (audit F9, S1).
            if let Some(note) = walk_gap_note(&plan, file_errors.len()) {
                eprintln!("{note}");
            }
        }
        ScanOutput::JsonObject => {
            let doc = JsonObject {
                results: &results,
                summary: &totals,
                file_errors: &file_errors,
                walk_errors: &walk_errors,
                actions: &action_receipts,
            };
            println!("{}", serde_json::to_string_pretty(&doc)?);
        }
        ScanOutput::Text => {
            for r in &results {
                if let Some(line) = output::skipped_target_line(r) {
                    println!("{}", line.yellow());
                }
            }
            // Show individual threat/suspicious results.
            for r in &scanned {
                if r.is_threat() {
                    output::print_scan_result(r, true);
                }
            }
            println!();
            output::print_scan_summary(&scanned, &totals, elapsed_ms);
            if engine.report_only() {
                println!("  {}", super::UNTRUSTED_RULES_LINE.yellow());
            }

            // Print scan speed statistics.
            if !scanned.is_empty() {
                let total_bytes: u64 = scanned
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
                    scanned.len() as f64 / secs.max(0.001)
                );
            }
        }
    }

    // Generate HTML report if requested. Pass ALL results (including skipped
    // targets), directory totals, and real action receipts so direct HTML matches
    // `sd report` JSON-to-HTML conversion (R2-08).
    if let Some(report_path) = &report {
        let html = super::report::generate_html_report_with_summary_and_actions(
            &results,
            Some(&totals),
            &file_errors,
            &walk_errors,
            &action_receipts,
            &path.display().to_string(),
            elapsed_ms,
        );
        super::report::write_report(report_path, &html)?;
        lines.say(format_args!("Report saved to {}", report_path.display()));
    }

    // Remediation for text / bare `--json` modes without `--report` (already run above otherwise).
    if !run_actions_before_output {
        match trust.trusted_dir() {
            Some(work) if remediate => {
                if let Err(e) = remediate_threats(&scanned, work, max_len, lines).await {
                    eprintln!("\n{} remediation error: {e:#}", "Error:".red().bold());
                }
            }
            Some(work) if auto_quarantine => {
                let _ = quarantine_permitted_with_receipts(&scanned, work, max_len, lines);
            }
            _ => {}
        }
    }

    Ok(outcome)
}

async fn apply_non_recursive_vt(engine: &ScanEngine, summary: &mut DirectoryScanSummary) {
    let mut refreshed = Vec::with_capacity(summary.results.len());
    for r in std::mem::take(&mut summary.results) {
        if r.threat_level != ThreatLevel::Clean || r.skipped.is_some() || !r.incomplete.is_empty() {
            refreshed.push(r);
            continue;
        }
        match engine.scan_file(&r.path).await {
            Ok(vt_res) if vt_res.skipped.is_some() => {
                count_skip(&mut summary.walk_plan, vt_res.skipped.as_ref());
            }
            Ok(vt_res) => refreshed.push(vt_res),
            Err(e) => {
                tracing::error!(path = %r.path.display(), error = %e, "scan failed");
                summary
                    .file_errors
                    .push(FileScanError::new(r.path, format!("{e:#}"), r.scan_time_ms));
            }
        }
    }
    summary.results = refreshed;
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

    /// The `--strict-exit` outcome of `results` with `errors` files that
    /// could not be scanned.
    fn outcome(results: &[ScanResult], errors: usize) -> ScanOutcome {
        let totals = output::ScanTotals::new(
            results,
            WalkPlan::default(),
            errors,
            prx_sd_core::ExclusionState::Active,
        );
        ScanOutcome::of(results, &totals)
    }

    /// Audit 2026-12-14 A06: a detection is 1, a clean scan 0, an
    /// incomplete one 3, and a detection outranks an incomplete scan.
    #[test]
    fn strict_exit_outcome_separates_threat_incomplete_and_clean() {
        let dir = tempfile::tempdir().unwrap();
        let three = three_results(dir.path());
        // Info-only is Clean; Suspicious and Malicious are threats.
        assert_eq!(outcome(&three[..1], 0), ScanOutcome::Clean);
        assert_eq!(outcome(&three[1..2], 0), ScanOutcome::Threat);
        assert_eq!(outcome(&three, 0), ScanOutcome::Threat);
        assert_eq!(ScanOutcome::Clean.exit_code(), 0);
        assert_eq!(ScanOutcome::Threat.exit_code(), 1);
        assert_eq!(ScanOutcome::Incomplete.exit_code(), 3);

        // A file that failed to scan makes a clean scan incomplete, not a
        // threat; beside a detection the detection wins.
        assert_eq!(outcome(&three[..1], 1), ScanOutcome::Incomplete);
        assert_eq!(outcome(&three, 1), ScanOutcome::Threat);

        // The incomplete-scan marker alone is not a threat.
        let mut timed_out = ScanResult::clean(dir.path().join("info.bin"), 0);
        timed_out.mark_incomplete(vec![prx_sd_core::Incomplete::YaraTimeLimit {
            tier: prx_sd_core::RuleTier::Disk,
            limit_ms: 2000,
        }]);
        assert_eq!(timed_out.threat_level, ThreatLevel::Suspicious);
        assert_eq!(outcome(std::slice::from_ref(&timed_out), 0), ScanOutcome::Incomplete);

        // A named target that was skipped was not scanned.
        let too_large = ScanResult::skipped(dir.path().join("info.bin"), SkipReason::TooLarge { limit: 1 });
        assert_eq!(outcome(std::slice::from_ref(&too_large), 0), ScanOutcome::Incomplete);
        let excluded = ScanResult::skipped(dir.path().join("info.bin"), SkipReason::UserExclusion);
        assert_eq!(outcome(std::slice::from_ref(&excluded), 0), ScanOutcome::Incomplete);

        // Files a walk skipped on purpose (exclusions) do not count.
        let mut plan = WalkPlan::default();
        plan.skipped_default_exclusion = 2;
        plan.skipped_user_exclusion = 3;
        let totals = output::ScanTotals::new(&three[..1], plan, 0, prx_sd_core::ExclusionState::Active);
        assert_eq!(ScanOutcome::of(&three[..1], &totals), ScanOutcome::Clean);
        // A file a walk skipped as too large does.
        let mut plan = WalkPlan::default();
        plan.skipped_too_large = 1;
        let totals = output::ScanTotals::new(&three[..1], plan, 0, prx_sd_core::ExclusionState::Active);
        assert_eq!(ScanOutcome::of(&three[..1], &totals), ScanOutcome::Incomplete);
    }

    #[test]
    fn scan_auto_quarantine_quarantines_only_what_the_gate_permits() {
        let dir = tempfile::tempdir().unwrap();
        let results = three_results(dir.path());
        let done = quarantine_permitted(&results, dir.path(), LIMIT, Lines::Stdout);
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
        assert_eq!(
            quarantine_permitted(&results, dir.path(), LIMIT, Lines::Stdout),
            Vec::<PathBuf>::new()
        );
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
            quarantine_permitted(std::slice::from_ref(&result), dir.path(), LIMIT, Lines::Stdout),
            Vec::<PathBuf>::new()
        );
        assert_eq!(
            std::fs::read(&result.path).unwrap(),
            b"rewritten after the scan, longer"
        );
        // Control: the same result for an unchanged file is quarantined.
        let unchanged = stamped_result(dir.path(), "u.bin", b"inert test content");
        assert_eq!(
            quarantine_permitted(std::slice::from_ref(&unchanged), dir.path(), LIMIT, Lines::Stdout),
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
        remediate_threats(&results, data.path(), LIMIT, Lines::Stdout)
            .await
            .unwrap();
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
        remediate_threats(&results, data.path(), LIMIT, Lines::Stdout)
            .await
            .unwrap();
        assert!(!files.path().join("malicious.bin").exists());
        assert!(data.path().join("quarantine").exists());
    }

    /// P010 E1 audit S1: a result that is Suspicious only because its scan
    /// is incomplete (an engine failed, a time limit) is reported, never
    /// remediated, even when the policy acts on Suspicious results; a real
    /// Suspicious detection beside the same incomplete entry still is.
    #[tokio::test]
    async fn remediate_takes_no_action_on_incomplete_only_results() {
        let files = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let policy = RemediationPolicy {
            on_suspicious: vec![prx_sd_remediation::policy::ActionType::Quarantine],
            kill_processes: false,
            clean_persistence: false,
            ..RemediationPolicy::default()
        };
        policy.save(&data.path().join("remediation_policy.json")).unwrap();
        let hash = prx_sd_core::EngineId::new("hash").unwrap();
        let failed = prx_sd_core::Incomplete::Engine {
            engine: hash.clone(),
            limit: prx_sd_core::Limit::EngineUnavailable { engine: hash },
        };
        let time_limit = prx_sd_core::Incomplete::YaraTimeLimit {
            tier: prx_sd_core::RuleTier::Disk,
            limit_ms: 2000,
        };
        let mk = |name: &str| {
            let p = files.path().join(name);
            std::fs::write(&p, b"inert test content").unwrap();
            p
        };
        let mut incomplete_only = Vec::new();
        for (name, entries) in [
            ("failed.bin", vec![failed.clone()]),
            ("timed_out.bin", vec![time_limit.clone()]),
        ] {
            let mut r = ScanResult::clean(mk(name), 0);
            r.mark_incomplete(entries);
            assert_eq!(r.threat_level, ThreatLevel::Suspicious);
            incomplete_only.push(r);
        }
        remediate_threats(&incomplete_only, data.path(), LIMIT, Lines::Stdout)
            .await
            .unwrap();
        assert!(files.path().join("failed.bin").exists());
        assert!(files.path().join("timed_out.bin").exists());
        assert!(
            !data.path().join("quarantine").exists(),
            "vault opened for incomplete-only results"
        );

        // Control: a real Suspicious detection with the same entries acts.
        let low = Detection::new(DetectionType::YaraRule, Severity::Low, LevelSource::RuleSeverity, "S");
        let mut real = ScanResult::detected(
            mk("real.bin"),
            ThreatLevel::Suspicious,
            DetectionType::YaraRule,
            "S",
            vec![],
            0,
        )
        .with_detection(low);
        real.mark_incomplete(vec![failed, time_limit]);
        remediate_threats(std::slice::from_ref(&real), data.path(), LIMIT, Lines::Stdout)
            .await
            .unwrap();
        assert!(!files.path().join("real.bin").exists());
        assert!(data.path().join("quarantine").exists());
    }

    /// Design 4.7: a self-match (capped rule text) is kept away from
    /// remediation even when the policy acts on Suspicious results.
    #[tokio::test]
    async fn remediate_takes_no_action_on_self_match() {
        let files = tempfile::tempdir().unwrap();
        let data = tempfile::tempdir().unwrap();
        let policy = RemediationPolicy {
            on_malicious: vec![prx_sd_remediation::policy::ActionType::Quarantine],
            on_suspicious: vec![prx_sd_remediation::policy::ActionType::Quarantine],
            kill_processes: false,
            clean_persistence: false,
            ..RemediationPolicy::default()
        };
        policy.save(&data.path().join("remediation_policy.json")).unwrap();
        let mut results: Vec<ScanResult> = three_results(files.path()).into_iter().skip(1).collect();
        for r in &mut results {
            r.signature_source = true;
        }
        remediate_threats(&results, data.path(), LIMIT, Lines::Stdout)
            .await
            .unwrap();
        assert!(files.path().join("suspicious.bin").exists());
        assert!(files.path().join("malicious.bin").exists());
        // Control: the same results without the self-match mark are acted on.
        for r in &mut results {
            r.signature_source = false;
        }
        remediate_threats(&results, data.path(), LIMIT, Lines::Stdout)
            .await
            .unwrap();
        assert!(!files.path().join("suspicious.bin").exists());
        assert!(!files.path().join("malicious.bin").exists());
    }

    #[test]
    fn json_array_notes_walk_skips_and_errors_on_stderr() {
        assert_eq!(walk_gap_note(&WalkPlan::default(), 0), None);
        let mut plan = WalkPlan::default();
        plan.skipped_default_exclusion = 2;
        plan.skipped_too_large = 1;
        let note = walk_gap_note(&plan, 0).unwrap();
        assert!(note.starts_with("note: 3 file(s) not scanned"), "{note}");
        assert!(
            note.contains("default exclusions: 2, excluded: 0, too large: 1"),
            "{note}"
        );
        plan.walk_errors = 2;
        let gap = walk_gap_note(&plan, 1).unwrap();
        assert!(gap.contains("1 file scan error(s)"), "{gap}");
        assert!(gap.contains("2 directory walk error(s)"), "{gap}");
    }

    #[test]
    fn strict_exit_outcome_treats_walk_errors_as_incomplete() {
        let mut plan = WalkPlan::default();
        plan.walk_errors = 1;
        let totals = output::ScanTotals::new(&[], plan, 0, prx_sd_core::ExclusionState::Active);
        assert_eq!(totals.walk_errors, 1);
        assert_eq!(totals.coverage, prx_sd_core::ScanCoverage::Partial);
        assert_eq!(ScanOutcome::of(&[], &totals), ScanOutcome::Incomplete);
    }

    #[test]
    fn scan_auto_quarantine_max_len_refuses_larger_file() {
        let dir = tempfile::tempdir().unwrap();
        let result = stamped_result(dir.path(), "big.bin", b"inert test content");
        assert_eq!(
            quarantine_permitted(std::slice::from_ref(&result), dir.path(), 10, Lines::Stdout),
            Vec::<PathBuf>::new()
        );
        assert_eq!(std::fs::read(&result.path).unwrap(), b"inert test content");
        // Control: a limit of the file's size accepts it.
        assert_eq!(
            quarantine_permitted(std::slice::from_ref(&result), dir.path(), 18, Lines::Stdout),
            [result.path]
        );
    }
}
