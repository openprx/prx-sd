//! Scan report export — generates self-contained HTML reports from scan results.
//!
//! Accepts both the bare JSON array (`sd scan --json`) and the structured JSON
//! object (`sd scan --json-object`), projecting every entry through the shared
//! verdict classifier so skipped files are never counted as clean.

use std::fmt::Write;
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result};
use prx_sd_core::{FileScanError, ScanCoverage, ScanResult, ThreatLevel, WalkError};
use serde::Deserialize;

use crate::output::{ProjectedVerdict, ScanTotals, project_result, skip_reason_text};

/// Summary counts deserialized from `sd scan --json-object` or projected from
/// [`ScanTotals`].
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ReportSummary {
    pub scanned: usize,
    pub clean: usize,
    pub suspicious: usize,
    pub malicious: usize,
    pub errors: usize,
    pub walk_errors: usize,
    pub skipped_default_exclusion: usize,
    pub skipped_user_exclusion: usize,
    pub skipped_too_large: usize,
    pub incomplete: usize,
    pub coverage: ScanCoverage,
}

impl Default for ReportSummary {
    fn default() -> Self {
        Self {
            scanned: 0,
            clean: 0,
            suspicious: 0,
            malicious: 0,
            errors: 0,
            walk_errors: 0,
            skipped_default_exclusion: 0,
            skipped_user_exclusion: 0,
            skipped_too_large: 0,
            incomplete: 0,
            coverage: ScanCoverage::Unknown,
        }
    }
}

impl From<&ScanTotals> for ReportSummary {
    fn from(totals: &ScanTotals) -> Self {
        Self {
            scanned: totals.scanned,
            clean: totals.clean,
            suspicious: totals.suspicious,
            malicious: totals.malicious,
            errors: totals.errors,
            walk_errors: totals.walk_errors,
            skipped_default_exclusion: totals.skipped_default_exclusion,
            skipped_user_exclusion: totals.skipped_user_exclusion,
            skipped_too_large: totals.skipped_too_large,
            incomplete: totals.incomplete,
            coverage: totals.coverage,
        }
    }
}

/// Structured JSON input produced by `sd scan --json-object`.
#[derive(Debug, Deserialize)]
struct ReportJsonObject {
    results: Vec<ScanResult>,
    #[serde(default)]
    summary: Option<ReportSummary>,
    #[serde(default)]
    file_errors: Vec<FileScanError>,
    #[serde(default)]
    walk_errors: Vec<WalkError>,
    #[serde(default)]
    actions: Vec<prx_sd_remediation::RemediationResult>,
}

/// Parsed input to `sd report`: either a structured `--json-object` or a
/// legacy `--json` array.
enum ReportInput {
    Object(ReportJsonObject),
    Array(Vec<ScanResult>),
}

impl ReportInput {
    fn parse(json_str: &str) -> Result<Self> {
        let trimmed = json_str.trim_start();
        if trimmed.starts_with('{') {
            let obj: ReportJsonObject =
                serde_json::from_str(json_str).context("failed to parse JSON scan report object")?;
            Ok(Self::Object(obj))
        } else {
            let results: Vec<ScanResult> =
                serde_json::from_str(json_str).context("failed to parse JSON scan results array")?;
            Ok(Self::Array(results))
        }
    }
}

/// Generate a self-contained HTML scan report from scan results (legacy array
/// caller without directory-level summary totals).
#[cfg(test)]
pub fn generate_html_report(results: &[ScanResult], scan_path: &str, elapsed_ms: u64) -> String {
    render_html_report(results, None, &[], &[], &[], scan_path, elapsed_ms)
}

/// Generate a self-contained HTML scan report including real remediation/quarantine
/// action receipts so direct `sd scan --report` matches `sd report` conversion (R2-08).
pub fn generate_html_report_with_summary_and_actions(
    results: &[ScanResult],
    summary: Option<&ScanTotals>,
    file_errors: &[FileScanError],
    walk_errors: &[WalkError],
    actions: &[prx_sd_remediation::RemediationResult],
    scan_path: &str,
    elapsed_ms: u64,
) -> String {
    let projected = summary.map(ReportSummary::from);
    render_html_report(
        results,
        projected.as_ref(),
        file_errors,
        walk_errors,
        actions,
        scan_path,
        elapsed_ms,
    )
}

#[allow(clippy::too_many_lines)]
fn render_html_report(
    results: &[ScanResult],
    summary: Option<&ReportSummary>,
    file_errors: &[FileScanError],
    walk_errors: &[WalkError],
    actions: &[prx_sd_remediation::RemediationResult],
    scan_path: &str,
    elapsed_ms: u64,
) -> String {
    let mut array_clean = 0usize;
    let mut array_suspicious = 0usize;
    let mut array_malicious = 0usize;
    let mut array_skipped = 0usize;
    let mut array_incomplete = 0usize;
    for r in results {
        match project_result(r) {
            ProjectedVerdict::Skipped(_) => array_skipped += 1,
            ProjectedVerdict::Incomplete(level) => {
                array_incomplete += 1;
                match level {
                    ThreatLevel::Malicious => array_malicious += 1,
                    ThreatLevel::Suspicious | ThreatLevel::Clean => array_suspicious += 1,
                }
            }
            ProjectedVerdict::Clean => array_clean += 1,
            ProjectedVerdict::Suspicious => array_suspicious += 1,
            ProjectedVerdict::Malicious => array_malicious += 1,
        }
    }

    let (
        scanned_display,
        clean,
        suspicious,
        malicious,
        skipped_display,
        errors_display,
        walk_errors_display,
        incomplete_display,
        coverage_display,
    ) = summary.map_or_else(
        || {
            let scanned = array_clean + array_suspicious + array_malicious;
            (
                scanned.to_string(),
                array_clean,
                array_suspicious,
                array_malicious,
                array_skipped.to_string(),
                "Unknown".to_string(),
                "Unknown".to_string(),
                array_incomplete.to_string(),
                "unknown".to_string(),
            )
        },
        |totals| {
            let skipped_total =
                totals.skipped_default_exclusion + totals.skipped_user_exclusion + totals.skipped_too_large;
            let cov = match totals.coverage {
                ScanCoverage::Complete => "complete",
                ScanCoverage::Partial => "partial",
                ScanCoverage::Cancelled => "cancelled",
                _ => "unknown",
            };
            (
                totals.scanned.to_string(),
                totals.clean,
                totals.suspicious,
                totals.malicious,
                format!(
                    "{skipped_total} (too large: {}, excluded: {}, default: {})",
                    totals.skipped_too_large, totals.skipped_user_exclusion, totals.skipped_default_exclusion
                ),
                totals.errors.to_string(),
                totals.walk_errors.to_string(),
                totals.incomplete.to_string(),
                cov.to_string(),
            )
        },
    );

    let now = chrono::Local::now();
    let scan_date = now.format("%Y-%m-%d %H:%M:%S").to_string();
    let hostname = html_escape(&get_hostname());
    let elapsed_display = crate::output::format_duration(elapsed_ms);

    // Build findings table rows (detections, incomplete scans, and skipped targets).
    let mut finding_rows = String::new();
    for r in results {
        let (level_class, level_text, detail_text, detection_text) = match project_result(r) {
            ProjectedVerdict::Clean => continue,
            ProjectedVerdict::Skipped(reason) => (
                "skipped",
                "Skipped",
                skip_reason_text(&reason),
                "not_scanned".to_string(),
            ),
            ProjectedVerdict::Incomplete(ThreatLevel::Malicious) => (
                "malicious",
                "Malicious (Incomplete)",
                r.threat_name.clone().unwrap_or_else(|| "incomplete scan".to_string()),
                r.detection_type
                    .as_ref()
                    .map_or_else(|| "-".to_string(), |d| format!("{d}")),
            ),
            ProjectedVerdict::Incomplete(_) => (
                "suspicious",
                "Incomplete",
                r.threat_name.clone().unwrap_or_else(|| "incomplete scan".to_string()),
                r.detection_type
                    .as_ref()
                    .map_or_else(|| "-".to_string(), |d| format!("{d}")),
            ),
            ProjectedVerdict::Suspicious => (
                "suspicious",
                "Suspicious",
                r.threat_name.clone().unwrap_or_else(|| "-".to_string()),
                r.detection_type
                    .as_ref()
                    .map_or_else(|| "-".to_string(), |d| format!("{d}")),
            ),
            ProjectedVerdict::Malicious => (
                "malicious",
                "Malicious",
                r.threat_name.clone().unwrap_or_else(|| "-".to_string()),
                r.detection_type
                    .as_ref()
                    .map_or_else(|| "-".to_string(), |d| format!("{d}")),
            ),
        };
        let path_display = html_escape(&r.path.display().to_string());
        let detail_escaped = html_escape(&detail_text);
        let detection_escaped = html_escape(&detection_text);

        let _ = writeln!(
            finding_rows,
            "<tr>\
                <td title=\"{path_display}\">{path_display}</td>\
                <td class=\"{level_class}\">{level_text}</td>\
                <td>{detail_escaped}</td>\
                <td>{detection_escaped}</td>\
                <td>{} ms</td>\
            </tr>",
            r.scan_time_ms,
        );
    }

    for fe in file_errors {
        let path_display = html_escape(&fe.path.display().to_string());
        let err_escaped = html_escape(&fe.message);
        let _ = writeln!(
            finding_rows,
            "<tr>\
                <td title=\"{path_display}\">{path_display}</td>\
                <td class=\"skipped\">File Error</td>\
                <td>{err_escaped}</td>\
                <td>scan_error</td>\
                <td>{} ms</td>\
            </tr>",
            fe.elapsed_ms,
        );
    }

    for we in walk_errors {
        let path_display = html_escape(
            &we.path
                .as_ref()
                .map_or_else(|| "(unknown path)".to_string(), |p| p.display().to_string()),
        );
        let err_escaped = html_escape(&we.message);
        let _ = writeln!(
            finding_rows,
            "<tr>\
                <td title=\"{path_display}\">{path_display}</td>\
                <td class=\"skipped\">Walk Error</td>\
                <td>{err_escaped}</td>\
                <td>walk_error</td>\
                <td>-</td>\
            </tr>",
        );
    }

    let summary_has_omitted_gaps = summary.is_some_and(|totals| {
        let skipped_total = totals.skipped_default_exclusion + totals.skipped_user_exclusion + totals.skipped_too_large;
        skipped_total > 0
            || totals.incomplete > 0
            || totals.errors > 0
            || totals.walk_errors > 0
            || totals.coverage != ScanCoverage::Complete
    });

    let no_findings_row = if finding_rows.is_empty() {
        if let Some(totals) = summary
            && summary_has_omitted_gaps
        {
            let skipped_total =
                totals.skipped_default_exclusion + totals.skipped_user_exclusion + totals.skipped_too_large;
            format!(
                "<tr><td colspan=\"5\" style=\"text-align:center;color:#ffd54f;padding:20px;\">Summary reports {skipped_total} skipped, {} incomplete, {} file error(s), and {} walk error(s) (per-file detail rows omitted from input)</td></tr>",
                totals.incomplete, totals.errors, totals.walk_errors
            )
        } else {
            "<tr><td colspan=\"5\" style=\"text-align:center;color:#4caf50;padding:20px;\">No threats, skips, or errors</td></tr>".to_string()
        }
    } else {
        String::new()
    };

    // Build remediation / quarantine action receipt section (R2-08).
    let actions_section = if actions.is_empty() {
        String::new()
    } else {
        let mut rows = String::new();
        for a in actions {
            let (state_class, state_label) = match a.state {
                prx_sd_remediation::ActionState::Succeeded => ("clean", "succeeded"),
                prx_sd_remediation::ActionState::Refused => ("suspicious", "refused"),
                prx_sd_remediation::ActionState::Failed => ("malicious", "failed"),
                prx_sd_remediation::ActionState::Unsupported => ("skipped", "unsupported"),
                prx_sd_remediation::ActionState::Expired => ("skipped", "expired"),
                prx_sd_remediation::ActionState::Requested => ("skipped", "requested"),
                prx_sd_remediation::ActionState::PendingApproval => ("skipped", "pending_approval"),
                prx_sd_remediation::ActionState::Running => ("skipped", "running"),
                prx_sd_remediation::ActionState::Unknown => ("skipped", "unknown"),
            };
            let action_desc = html_escape(&format!("{:?}", a.action));
            let detail = a.error.as_deref().map_or_else(|| "-".to_string(), html_escape);
            let _ = writeln!(
                rows,
                "<tr><td class=\"{state_class}\">{state_label}</td><td>{action_desc}</td><td>{detail}</td></tr>"
            );
        }
        format!(
            "\n  <h2 style=\"color:#00d4ff;\">Actions &amp; Receipts</h2>\n  <table>\n    <thead><tr><th>State</th><th>Action</th><th>Detail</th></tr></thead>\n    <tbody>\n      {rows}    </tbody>\n  </table>\n"
        )
    };

    let scan_path_escaped = html_escape(scan_path);
    let skipped_escaped = html_escape(&skipped_display);

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Sylvode SD Scan Report</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #1a1a2e; color: #e0e0e0; margin: 0; padding: 20px; }}
  .container {{ max-width: 1200px; margin: 0 auto; }}
  .header {{ display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; margin-bottom: 24px; }}
  .header h1 {{ margin: 0; color: #00d4ff; font-size: 1.8em; }}
  .header .meta {{ text-align: right; font-size: 0.9em; color: #999; }}
  .scan-target {{ background: #16213e; border-radius: 8px; padding: 12px 16px; margin-bottom: 20px; font-size: 0.95em; }}
  .scan-target strong {{ color: #00d4ff; }}
  .summary {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 16px; margin: 20px 0; }}
  .stat {{ background: #16213e; border-radius: 8px; padding: 16px; text-align: center; }}
  .stat .label {{ font-size: 0.85em; color: #999; margin-bottom: 4px; }}
  .stat .value {{ font-size: 1.8em; font-weight: bold; }}
  .stat .sub {{ font-size: 0.95em; font-weight: 600; }}
  .clean {{ color: #4caf50; }}
  .suspicious {{ color: #ff9800; }}
  .malicious {{ color: #f44336; }}
  .skipped {{ color: #ffd54f; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 20px; }}
  th {{ background: #0f3460; padding: 12px; text-align: left; }}
  td {{ padding: 10px; border-bottom: 1px solid #16213e; word-break: break-all; }}
  tr:hover {{ background: #16213e; }}
  .footer {{ margin-top: 40px; text-align: center; color: #666; font-size: 0.9em; }}
  @media (max-width: 600px) {{
    .header {{ flex-direction: column; align-items: flex-start; }}
    .header .meta {{ text-align: left; }}
    .summary {{ grid-template-columns: 1fr 1fr; }}
    table {{ font-size: 0.85em; }}
  }}
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1>Sylvode SD Scan Report</h1>
    <div class="meta">
      <div>{scan_date}</div>
      <div>{hostname}</div>
    </div>
  </div>

  <div class="scan-target">
    <strong>Scan path:</strong> {scan_path_escaped} &nbsp;|&nbsp; <strong>Coverage:</strong> {coverage_display}
  </div>

  <div class="summary">
    <div class="stat">
      <div class="label">Total Files</div>
      <div class="value">{scanned_display}</div>
    </div>
    <div class="stat">
      <div class="label">Clean</div>
      <div class="value clean">{clean}</div>
    </div>
    <div class="stat">
      <div class="label">Suspicious</div>
      <div class="value suspicious">{suspicious}</div>
    </div>
    <div class="stat">
      <div class="label">Malicious</div>
      <div class="value malicious">{malicious}</div>
    </div>
    <div class="stat">
      <div class="label">Skipped</div>
      <div class="sub skipped">{skipped_escaped}</div>
    </div>
    <div class="stat">
      <div class="label">Incomplete</div>
      <div class="value skipped">{incomplete_display}</div>
    </div>
    <div class="stat">
      <div class="label">Errors</div>
      <div class="value skipped">{errors_display}</div>
    </div>
    <div class="stat">
      <div class="label">Walk Errors</div>
      <div class="value skipped">{walk_errors_display}</div>
    </div>
    <div class="stat">
      <div class="label">Scan Time</div>
      <div class="value" style="font-size:1.2em;">{elapsed_display}</div>
    </div>
  </div>

  <h2 style="color:#00d4ff;">Findings, Skips &amp; Errors</h2>
  <table>
    <thead>
      <tr>
        <th>File Path</th>
        <th>Status</th>
        <th>Detail</th>
        <th>Category</th>
        <th>Scan Time</th>
      </tr>
    </thead>
    <tbody>
      {finding_rows}{no_findings_row}
    </tbody>
  </table>
{actions_section}
  <div class="footer">
    Generated by Sylvode SD v{version} &mdash; open-source antivirus engine
  </div>
</div>
</body>
</html>"#,
        version = env!("CARGO_PKG_VERSION"),
    )
}

/// Retrieve the system hostname, falling back to "unknown" on error.
fn get_hostname() -> String {
    std::fs::read_to_string("/etc/hostname").map_or_else(|_| "unknown".to_string(), |s| s.trim().to_string())
}

/// Context-aware HTML entity escaping that also replaces control characters.
fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() => out.push('\u{FFFD}'),
            c => out.push(c),
        }
    }
    out
}

/// Write an HTML report to disk.
pub fn write_report(path: &Path, html: &str) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).with_context(|| format!("failed to create directory {}", parent.display()))?;
    }
    std::fs::write(path, html).with_context(|| format!("failed to write report to {}", path.display()))?;
    Ok(())
}

/// Run the standalone `sd report` command: read JSON scan results (either
/// `--json` array or `--json-object`) and produce HTML.
pub fn run(output: &Path, input: &str) -> Result<()> {
    let json_str = if input == "-" {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .context("failed to read from stdin")?;
        buf
    } else {
        std::fs::read_to_string(input).with_context(|| format!("failed to read input file: {input}"))?
    };

    let html = match ReportInput::parse(&json_str)? {
        ReportInput::Object(obj) => render_html_report(
            &obj.results,
            obj.summary.as_ref(),
            &obj.file_errors,
            &obj.walk_errors,
            &obj.actions,
            "(from JSON object input)",
            0,
        ),
        ReportInput::Array(results) => render_html_report(&results, None, &[], &[], &[], "(from JSON array input)", 0),
    };
    write_report(output, &html)?;

    eprintln!("Report saved to {}", output.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use prx_sd_core::{ExclusionState, SkipReason, WalkPlan};

    #[test]
    fn html_report_from_array_never_counts_skipped_as_clean_and_marks_unknown_summary() {
        let skipped = ScanResult::skipped("/tmp/<evil>&'\"file.bin", SkipReason::TooLarge { limit: 100 });
        let html = generate_html_report(&[skipped], "/tmp/target", 12);
        assert!(
            html.contains("<div class=\"label\">Clean</div>\n      <div class=\"value clean\">0</div>"),
            "{html}"
        );
        assert!(html.contains("<td class=\"skipped\">Skipped</td>"), "{html}");
        assert!(
            html.contains("&lt;evil&gt;&amp;&#39;&quot;file.bin"),
            "must escape HTML: {html}"
        );
        assert!(html.contains("<strong>Coverage:</strong> unknown"), "{html}");
        assert!(
            html.contains("<div class=\"label\">Walk Errors</div>\n      <div class=\"value skipped\">Unknown</div>"),
            "{html}"
        );
    }

    #[test]
    fn report_input_accepts_both_json_object_and_bare_array() {
        let skipped = ScanResult::skipped("/tmp/huge.bin", SkipReason::TooLarge { limit: 100 });
        let totals = ScanTotals::new(
            std::slice::from_ref(&skipped),
            WalkPlan::default(),
            0,
            ExclusionState::Active,
        );
        let obj_json = serde_json::json!({
            "results": [skipped],
            "summary": totals,
        })
        .to_string();
        match ReportInput::parse(&obj_json).unwrap() {
            ReportInput::Object(obj) => {
                let s = obj.summary.unwrap();
                assert_eq!(s.clean, 0);
                assert_eq!(s.skipped_too_large, 1);
                assert_eq!(s.coverage, ScanCoverage::Partial);
            }
            ReportInput::Array(_) => panic!("expected Object"),
        }

        let arr_json = serde_json::to_string(&[ScanResult::clean("/tmp/ok.txt", 1)]).unwrap();
        assert!(matches!(ReportInput::parse(&arr_json).unwrap(), ReportInput::Array(_)));
    }

    #[test]
    fn r2_08_html_report_reflects_omitted_summary_skips_and_distinct_action_states() {
        let skipped_summary = ReportSummary {
            scanned: 0,
            clean: 0,
            suspicious: 0,
            malicious: 0,
            errors: 0,
            walk_errors: 0,
            skipped_default_exclusion: 0,
            skipped_user_exclusion: 0,
            skipped_too_large: 1,
            incomplete: 0,
            coverage: ScanCoverage::Partial,
        };
        let html = render_html_report(&[], Some(&skipped_summary), &[], &[], &[], "/tmp/dir", 5);
        assert!(
            !html.contains("No threats, skips, or errors"),
            "must not claim no skips when summary reports skipped_too_large=1: {html}"
        );
        assert!(html.contains("Summary reports 1 skipped"), "{html}");

        let ok_action =
            prx_sd_remediation::RemediationResult::success(prx_sd_remediation::RemediationAction::Quarantined {
                quarantine_id: "qid-1".to_string(),
            });
        let fail_action = prx_sd_remediation::RemediationResult::failure(
            prx_sd_remediation::RemediationAction::Quarantined {
                quarantine_id: String::new(),
            },
            "disk full".to_string(),
        );
        let ref_action = prx_sd_remediation::RemediationResult::refused(
            prx_sd_remediation::RemediationAction::Quarantined {
                quarantine_id: String::new(),
            },
            "symlink refused".to_string(),
        );
        let html_ok = render_html_report(&[], None, &[], &[], &[ok_action], "/tmp/a", 1);
        let html_fail = render_html_report(&[], None, &[], &[], &[fail_action], "/tmp/a", 1);
        let html_ref = render_html_report(&[], None, &[], &[], &[ref_action], "/tmp/a", 1);
        assert_ne!(html_ok, html_fail);
        assert_ne!(html_fail, html_ref);
        assert!(html_ok.contains(">succeeded<"), "{html_ok}");
        assert!(
            html_fail.contains(">failed<") && html_fail.contains("disk full"),
            "{html_fail}"
        );
        assert!(
            html_ref.contains(">refused<") && html_ref.contains("symlink refused"),
            "{html_ref}"
        );
    }
}
