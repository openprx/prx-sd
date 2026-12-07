use std::path::Path;
use std::sync::Arc;

use anyhow::Result;
use colored::Colorize;

use prx_sd_core::yara_levels::{OTHER_SOURCES, SHIPPED_FILE_OVERRIDES, SOURCE_CAPS, SourceCap, severity_caps};
use prx_sd_core::{DataDirTrust, ScanEngine};
use prx_sd_sdk::{YaraRulesInfo, yara_rules_info};
use prx_sd_signatures::SignatureDatabase;
use prx_sd_signatures::summary::display_text;

use super::UNTRUSTED_RULES_LINE;

use crate::output;

/// Width of the label column.
const LABEL_WIDTH: usize = 22;

/// The `YARA severity caps` block (design 12.7): the shipped caps grouped by
/// level, then what `config.json` changes. Source names come from
/// `SOURCE_CAPS` or from validated `config.json` keys (`[A-Za-z0-9._-]`), so
/// they are safe to print.
fn cap_lines(caps: &[SourceCap]) -> Vec<String> {
    let name = |c: &SourceCap| {
        if c.source == OTHER_SOURCES {
            "other sources".to_string()
        } else {
            c.source.clone()
        }
    };
    let shipped_row = |c: &&SourceCap| c.source == OTHER_SOURCES || SOURCE_CAPS.iter().any(|e| e.key == c.source);

    let mut groups: Vec<(prx_sd_core::Severity, Vec<String>)> = Vec::new();
    for c in caps.iter().filter(shipped_row) {
        let Some(max) = c.shipped_max else { continue };
        match groups.iter_mut().find(|(level, _)| *level == max) {
            Some((_, names)) => names.push(name(c)),
            None => groups.push((max, vec![name(c)])),
        }
    }
    let first = if groups.is_empty() {
        "none".to_string()
    } else {
        groups
            .iter()
            .map(|(level, names)| format!("{level} for {}", names.join(", ")))
            .collect::<Vec<_>>()
            .join("; ")
    };
    let mut lines = vec![first];

    let changes = |pick: fn(&SourceCap) -> bool| -> Vec<String> {
        caps.iter()
            .filter(|c| pick(c))
            .filter_map(|c| c.user_max.map(|max| format!("{} -> {max}", name(c))))
            .collect()
    };
    let raised = changes(SourceCap::raised);
    if !raised.is_empty() {
        lines.push(format!("raised in config.json: {}", raised.join(", ")));
    }
    let lowered = changes(SourceCap::lowered);
    if !lowered.is_empty() {
        lines.push(format!("lowered in config.json: {}", lowered.join(", ")));
    }
    let defaults: Vec<String> = caps
        .iter()
        .filter(|c| c.default_capped())
        .filter_map(|c| match (c.user_default, c.effective_max) {
            (Some(default), Some(max)) => Some(format!("{} (default {default}, capped at {max})", name(c))),
            _ => None,
        })
        .collect();
    if !defaults.is_empty() {
        lines.push(format!(
            "default above cap in config.json: {}; raise max to lift",
            defaults.join(", ")
        ));
    }
    lines
}

/// Most failed rule files `sd info` lists in text form.
const MAX_FAILED_SHOWN: usize = 5;

/// The YARA counts with every string made safe to display (design 6.3).
fn sanitized(info: &YaraRulesInfo) -> YaraRulesInfo {
    let mut shown = info.clone();
    for f in &mut shown.failed_files {
        f.path = display_text(&f.path);
        f.error = display_text(&f.error);
    }
    for s in shown
        .superseded_files
        .iter_mut()
        .chain(shown.legacy_files_ignored.iter_mut())
    {
        *s = display_text(s);
    }
    shown
}

/// The YARA block of `sd info` (design 6.4): (label, text) rows; an empty
/// label continues the row above. `info` must already be sanitised.
fn yara_rows(info: Option<&YaraRulesInfo>) -> Vec<(&'static str, String)> {
    let Some(info) = info else {
        return vec![(
            "YARA rules:",
            "not yet counted; run `sd info --refresh` or any scan".to_string(),
        )];
    };
    let mut rows = vec![(
        "YARA rules:",
        format!(
            "{} rules in {} files ({} built-in)",
            info.compiled_rules, info.compiled_files, info.embedded_files
        ),
    )];
    if info.untrusted_data_dir {
        rows.push(("", UNTRUSTED_RULES_LINE.to_string()));
        return rows;
    }
    let at = info.counted_at.format("%Y-%m-%d %H:%M:%S UTC");
    let when = if info.stale {
        format!("as of {at}; rule files changed since (advisory)")
    } else {
        format!("counted {at} (advisory)")
    };
    rows.push(("", when));
    if info.failed_count > 0 {
        rows.push(("YARA rule failures:", format!("{} file(s)", info.failed_count)));
        for f in info.failed_files.iter().take(MAX_FAILED_SHOWN) {
            rows.push(("", format!("{}: {}", f.path, f.error)));
        }
        let shown = info.failed_files.len().min(MAX_FAILED_SHOWN);
        if info.failed_count > shown as u64 {
            rows.push(("", format!("... and {} more", info.failed_count - shown as u64)));
        }
    }
    if !info.superseded_files.is_empty() {
        rows.push((
            "Superseded:",
            format!(
                "{} (repository copies of built-in files, not compiled)",
                info.superseded_files.join(", ")
            ),
        ));
    }
    if !info.legacy_files_ignored.is_empty() {
        let modified = if info.legacy_files_modified > 0 {
            format!("; {} differ from the built-in rules", info.legacy_files_modified)
        } else {
            String::new()
        };
        rows.push((
            "Legacy copies:",
            format!(
                "{} (ignored, safe to delete{modified}; put your own rules in yara-local/)",
                info.legacy_files_ignored.join(", ")
            ),
        ));
    }
    let skips = [
        (info.index_files_skipped, "index file(s)"),
        (info.symlinks_skipped, "link(s)"),
        (info.untrusted_dirs_skipped, "untrusted director(ies)"),
    ];
    let skipped: Vec<String> = skips
        .iter()
        .filter(|(n, _)| *n > 0)
        .map(|(n, what)| format!("{n} {what}"))
        .collect();
    if !skipped.is_empty() {
        rows.push(("Skipped:", skipped.join(", ")));
    }
    rows
}

/// The shipped severity holds on downloaded copies of built-in files (owner
/// decision O5, audit F-d): file overrides that set a level, not caps.
fn severity_holds() -> Vec<serde_json::Value> {
    SHIPPED_FILE_OVERRIDES
        .iter()
        .filter(|o| o.key.starts_with("builtin/"))
        .map(|o| serde_json::json!({ "file": o.key, "severity": o.severity, "reason": o.reason }))
        .collect()
}

/// Statistics of the signature database, or `None` when `signatures/`
/// does not exist; an error is returned as text. `work` is the directory
/// the trust decision judged (`None`: it could not be resolved).
fn signature_stats(work: Option<&Path>) -> Option<Result<prx_sd_signatures::DbStats, String>> {
    let sig_dir = work?.join("signatures");
    if !sig_dir.exists() {
        return None;
    }
    Some(
        SignatureDatabase::open(&sig_dir)
            .and_then(|db| db.get_stats())
            .map_err(|e| format!("{e:#}")),
    )
}

/// `.yar` and `.yara` files under `yara/` (files on disk, compiled or not).
fn yara_rule_files(work: Option<&Path>) -> u64 {
    let Some(work) = work else {
        return 0;
    };
    let count = walkdir::WalkDir::new(work.join("yara"))
        .into_iter()
        .filter_map(std::result::Result::ok)
        .filter(|e| e.file_type().is_file() && e.path().extension().is_some_and(|ext| ext == "yar" || ext == "yara"))
        .count();
    u64::try_from(count).unwrap_or(u64::MAX)
}

/// Files and bytes in the quarantine vault, or `None` when it does not
/// exist.
fn quarantine_stats(work: Option<&Path>) -> Option<(u64, u64)> {
    let vault_dir = work?.join("quarantine").join("vault");
    if !vault_dir.exists() {
        return None;
    }
    let mut file_count = 0u64;
    let mut total_size = 0u64;
    if let Ok(entries) = std::fs::read_dir(&vault_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            // Count blob files (those without .meta.json extension).
            if path.is_file() && !path.to_string_lossy().ends_with(".meta.json") {
                file_count += 1;
                total_size += entry.metadata().map_or(0, |m| m.len());
            }
        }
    }
    Some((file_count, total_size))
}

/// The installed signature commit (`signatures/commit_sha`), sanitised.
fn signatures_commit(work: Option<&Path>) -> Option<String> {
    std::fs::read_to_string(work?.join("signatures").join("commit_sha"))
        .ok()
        .map(|s| display_text(s.trim()))
        .filter(|s| !s.is_empty())
}

/// The `sd info --json` object (design 6.4): `data_dir` as given, the rest
/// read from `work`, the directory the trust decision judged.
fn info_json(data_dir: &Path, work: Option<&Path>, yara: Option<&YaraRulesInfo>) -> serde_json::Value {
    let signature_db = match signature_stats(work) {
        Some(Ok(stats)) => serde_json::json!({
            "version": stats.version,
            "sha256_count": stats.hash_count,
            "sha1_count": stats.sha1_count,
            "md5_count": stats.md5_count,
            "last_update": stats.last_update.and_then(|ts| chrono::DateTime::from_timestamp(ts, 0)),
        }),
        Some(Err(e)) => {
            tracing::warn!("signature database unreadable: {e}");
            serde_json::Value::Null
        }
        None => serde_json::Value::Null,
    };
    let quarantine = quarantine_stats(work).map_or(
        serde_json::Value::Null,
        |(count, total_size)| serde_json::json!({ "count": count, "total_size": total_size }),
    );
    serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "data_dir": data_dir.display().to_string(),
        "signature_db": signature_db,
        "signatures_commit": signatures_commit(work),
        "yara_rule_files": yara_rule_files(work),
        "yara": yara,
        "yara_severity_holds": severity_holds(),
        "quarantine": quarantine,
        "platform": { "os": std::env::consts::OS, "arch": std::env::consts::ARCH },
    })
}

/// `sd info --refresh`: build an engine once and write the summary (design
/// 6.2). Only a trusted data directory owned by this user gets one; a
/// failure is reported and the exit status stays 0.
fn refresh(trust: &Arc<DataDirTrust>) {
    if !trust.is_trusted() {
        eprintln!("{} {UNTRUSTED_RULES_LINE}; no counts written", "note:".yellow());
        return;
    }
    let mut config = super::data_dir_config(trust);
    super::apply_yara_levels(&mut config, super::read_config_json(trust).as_ref());
    match ScanEngine::new(config) {
        Ok(engine) => match engine.write_yara_summary() {
            Ok(true) => {}
            Ok(false) => eprintln!(
                "{} counts not written: the data directory is not owned by this user",
                "note:".yellow()
            ),
            Err(e) => eprintln!("{} failed to write the YARA counts: {e}", "warning:".yellow()),
        },
        Err(e) => eprintln!("{} failed to build the scan engine: {e:#}", "warning:".yellow()),
    }
}

#[allow(clippy::unnecessary_wraps)]
pub fn run(data_dir: &Path, json: bool, refresh_counts: bool) -> Result<()> {
    // One trust decision (audit M1): everything shown is read from the
    // directory it judged; the path itself is shown as given.
    let trust = super::decide_data_dir(data_dir);
    if refresh_counts {
        refresh(&trust);
    }
    let work = trust.work_dir();
    let yara = yara_rules_info(&trust).map(|info| sanitized(&info));

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&info_json(data_dir, work, yara.as_ref()))?
        );
        return Ok(());
    }

    println!("{}", "PRX-SD Antivirus Engine".cyan().bold());
    println!();

    // Version.
    println!("  {:<22} {}", "Version:".bold(), env!("CARGO_PKG_VERSION"));

    // Data directory.
    println!("  {:<22} {}", "Data directory:".bold(), data_dir.display());

    // Signature database info.
    match signature_stats(work) {
        Some(Ok(stats)) => {
            println!("  {:<22} {}", "Signature DB version:".bold(), stats.version);
            println!("  {:<22} {}", "SHA-256 hash count:".bold(), stats.hash_count);
            println!("  {:<22} {}", "SHA-1 hash count:".bold(), stats.sha1_count);
            println!("  {:<22} {}", "MD5 hash count:".bold(), stats.md5_count);
            if let Some(ts) = stats.last_update {
                let dt = chrono::DateTime::from_timestamp(ts, 0)
                    .map_or_else(|| ts.to_string(), |d| d.format("%Y-%m-%d %H:%M:%S UTC").to_string());
                println!("  {:<22} {}", "Last DB update:".bold(), dt);
            } else {
                println!("  {:<22} {}", "Last DB update:".bold(), "never".dimmed());
            }
        }
        Some(Err(e)) => {
            println!("  {:<22} {} ({})", "Signature DB:".bold(), "unreadable".red(), e);
        }
        None => println!("  {:<22} {}", "Signature DB:".bold(), "not found".yellow()),
    }

    // YARA rules: the advisory counts of the last engine build.
    for (label, text) in yara_rows(yara.as_ref()) {
        println!("  {:<LABEL_WIDTH$} {text}", label.bold());
    }

    // YARA severity caps: shipped, and as config.json changes them (read
    // only for a trusted data directory, as the engine does).
    let levels = super::read_yara_levels(super::read_config_json(&trust).as_ref()).unwrap_or_default();
    for (i, line) in cap_lines(&severity_caps(&levels)).iter().enumerate() {
        let label = if i == 0 { "YARA severity caps:" } else { "" };
        println!("  {:<LABEL_WIDTH$} {line}", label.bold());
    }

    // Quarantine stats.
    match quarantine_stats(work) {
        Some((file_count, total_size)) => println!(
            "  {:<22} {} file(s), {}",
            "Quarantine:".bold(),
            file_count,
            output::format_bytes(total_size)
        ),
        None => println!("  {:<22} {}", "Quarantine:".bold(), "empty".dimmed()),
    }

    // Platform info.
    println!();
    println!("  {:<22} {}", "OS:".bold(), std::env::consts::OS);
    println!("  {:<22} {}", "Architecture:".bold(), std::env::consts::ARCH);

    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use prx_sd_core::YaraLevels;

    fn lines(config: &serde_json::Value) -> Vec<String> {
        let (levels, warnings) = YaraLevels::from_config_value(config);
        assert!(warnings.is_empty(), "{warnings:?}");
        cap_lines(&severity_caps(&levels))
    }

    #[test]
    fn cap_lines_show_the_shipped_caps() {
        assert_eq!(
            lines(&serde_json::json!({})),
            ["medium for yara-rules, icewater, signature-base, mixed, (unattributed), other sources"]
        );
    }

    #[test]
    fn cap_lines_show_raised_lowered_and_capped_defaults() {
        let out = lines(&serde_json::json!({
            "sources": {
                "yara-rules": { "max": "critical" },
                "inquest": { "max": "high" },
                "eset": { "max": "low" },
                "icewater": { "default": "high" },
                "elastic": { "max": "critical" }
            }
        }));
        assert_eq!(
            out,
            [
                "medium for yara-rules, icewater, signature-base, mixed, (unattributed), other sources",
                "raised in config.json: yara-rules -> critical, inquest -> high",
                "lowered in config.json: eset -> low",
                "default above cap in config.json: icewater (default high, capped at medium); raise max to lift",
            ]
        );
    }

    fn forged_info(stale: bool) -> YaraRulesInfo {
        serde_json::from_value(serde_json::json!({
            "compiled_rules": 40, "compiled_files": 7, "embedded_files": 5, "failed_count": 7,
            "failed_files": (0..7).map(|i| serde_json::json!({
                "path": format!("yara/\u{1b}[2Jx{i}.yar"), "error": "bad\u{1b}]0;owned\u{7} rule"
            })).collect::<Vec<_>>(),
            "superseded_files": ["builtin/eicar.yar\u{202e}"], "legacy_files_ignored": ["test/eicar.yar"],
            "legacy_files_modified": 1, "index_files_skipped": 2, "symlinks_skipped": 0,
            "untrusted_dirs_skipped": 1, "untrusted_data_dir": false,
            "counted_at": "2026-12-07T10:00:00Z", "stale": stale
        }))
        .unwrap()
    }

    #[test]
    fn yara_rows_are_sanitised_and_capped() {
        let rows = yara_rows(Some(&sanitized(&forged_info(true))));
        for (_, text) in &rows {
            assert!(!text.chars().any(char::is_control), "{text:?}");
            assert!(!text.contains('\u{202e}'), "{text:?}");
        }
        let texts: Vec<&str> = rows.iter().map(|(_, t)| t.as_str()).collect();
        assert_eq!(texts[0], "40 rules in 7 files (5 built-in)");
        assert_eq!(
            texts[1],
            "as of 2026-12-07 10:00:00 UTC; rule files changed since (advisory)"
        );
        assert_eq!(
            rows.iter().filter(|(_, t)| t.starts_with("yara/")).count(),
            MAX_FAILED_SHOWN
        );
        assert!(texts.contains(&"... and 2 more"), "{texts:?}");
        assert!(
            texts.iter().any(|t| t.contains("safe to delete; 1 differ")),
            "{texts:?}"
        );
        assert!(
            texts.contains(&"2 index file(s), 1 untrusted director(ies)"),
            "{texts:?}"
        );
        assert_eq!(
            yara_rows(None),
            [(
                "YARA rules:",
                "not yet counted; run `sd info --refresh` or any scan".to_string()
            )]
        );
        let current = yara_rows(Some(&forged_info(false)));
        assert_eq!(current[1].1, "counted 2026-12-07 10:00:00 UTC (advisory)");
    }
}
