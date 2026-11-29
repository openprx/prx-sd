use std::path::Path;

use anyhow::Result;
use colored::Colorize;

use prx_sd_core::yara_levels::{OTHER_SOURCES, SOURCE_CAPS, SourceCap, severity_caps};
use prx_sd_signatures::SignatureDatabase;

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

#[allow(clippy::unnecessary_wraps)]
pub fn run(data_dir: &Path) -> Result<()> {
    println!("{}", "PRX-SD Antivirus Engine".cyan().bold());
    println!();

    // Version.
    println!("  {:<22} {}", "Version:".bold(), env!("CARGO_PKG_VERSION"));

    // Data directory.
    println!("  {:<22} {}", "Data directory:".bold(), data_dir.display());

    // Signature database info.
    let sig_dir = data_dir.join("signatures");
    if sig_dir.exists() {
        match SignatureDatabase::open(&sig_dir) {
            Ok(db) => match db.get_stats() {
                Ok(stats) => {
                    println!("  {:<22} {}", "Signature DB version:".bold(), stats.version);
                    println!("  {:<22} {}", "SHA-256 hash count:".bold(), stats.hash_count);
                    println!("  {:<22} {}", "MD5 hash count:".bold(), stats.md5_count);
                    if let Some(ts) = stats.last_update {
                        let dt = chrono::DateTime::from_timestamp(ts, 0)
                            .map_or_else(|| ts.to_string(), |d| d.format("%Y-%m-%d %H:%M:%S UTC").to_string());
                        println!("  {:<22} {}", "Last DB update:".bold(), dt);
                    } else {
                        println!("  {:<22} {}", "Last DB update:".bold(), "never".dimmed());
                    }
                }
                Err(e) => {
                    println!(
                        "  {:<22} {} ({})",
                        "Signature DB:".bold(),
                        "error reading stats".red(),
                        e
                    );
                }
            },
            Err(e) => {
                println!(
                    "  {:<22} {} ({})",
                    "Signature DB:".bold(),
                    "not initialised".yellow(),
                    e
                );
            }
        }
    } else {
        println!("  {:<22} {}", "Signature DB:".bold(), "not found".yellow());
    }

    // YARA rules.
    let yara_dir = data_dir.join("yara");
    if yara_dir.exists() {
        let rule_count = walkdir::WalkDir::new(&yara_dir)
            .into_iter()
            .filter_map(std::result::Result::ok)
            .filter(|e| e.path().is_file() && e.path().extension().is_some_and(|ext| ext == "yar" || ext == "yara"))
            .count();
        println!("  {:<22} {} file(s)", "YARA rules:".bold(), rule_count);
    } else {
        println!("  {:<22} {}", "YARA rules:".bold(), "not found".yellow());
    }

    // YARA severity caps: shipped, and as config.json changes them.
    let levels = super::read_yara_levels(super::read_config_json(data_dir).as_ref()).unwrap_or_default();
    for (i, line) in cap_lines(&severity_caps(&levels)).iter().enumerate() {
        let label = if i == 0 { "YARA severity caps:" } else { "" };
        println!("  {:<LABEL_WIDTH$} {line}", label.bold());
    }

    // Quarantine stats.
    let vault_dir = data_dir.join("quarantine").join("vault");
    if vault_dir.exists() {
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

        println!(
            "  {:<22} {} file(s), {}",
            "Quarantine:".bold(),
            file_count,
            output::format_bytes(total_size)
        );
    } else {
        println!("  {:<22} {}", "Quarantine:".bold(), "empty".dimmed());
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
}
