use std::path::Path;

use anyhow::{Context, Result};
use colored::Colorize;
use prx_sd_core::{DataDirTrust, config_file};
use serde_json::{Map, Value};

use crate::ConfigAction;

/// Default configuration as a JSON value.
fn default_config() -> Value {
    serde_json::json!({
        "max_file_size": 104_857_600_u64,
        "scan_threads": null,
        "timeout_per_file_ms": 30_000,
        "scan_archives": true,
        "max_archive_depth": 3,
        "heuristic_threshold": 60,
        "exclude_paths": [],
        "monitor": {
            "block_mode": false,
            "channel_capacity": 4096
        },
        "realtime": {
            "network_fs": false
        },
        "update_server_url": null,
        "quarantine": {
            "auto_quarantine": false,
            "max_vault_size_mb": 1024
        }
    })
}

/// Path to the config file.
fn config_path(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join("config.json")
}

/// Load the existing config for `config set`, failing closed if `config.json`
/// exists on disk but is unreadable or malformed so corrupted files are never
/// silently overwritten.
fn load_config_for_write(trust: &DataDirTrust) -> Result<Map<String, Value>> {
    let raw = super::read_data_dir_file(trust, "config.json").context("failed to read existing config.json")?;
    let Some(contents) = raw else {
        return Ok(default_config().as_object().cloned().unwrap_or_default());
    };
    if contents.trim().is_empty() {
        return Ok(Map::new());
    }
    let parsed: Value = serde_json::from_str(&contents)
        .context("existing config.json is not valid JSON; refusing to overwrite corrupted file")?;
    parsed
        .as_object()
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("existing config.json must be a JSON object; refusing to overwrite"))
}

/// Persist config atomically with mode 0600 on Unix.
fn save_config(data_dir: &Path, config: &Map<String, Value>) -> Result<()> {
    let path = config_path(data_dir);
    std::fs::create_dir_all(data_dir)?;
    let json = serde_json::to_string_pretty(&Value::Object(config.clone()))?;
    let tmp = data_dir.join(format!(".config.json.tmp.{}", std::process::id()));
    std::fs::write(&tmp, &json).context("failed to write temporary config file")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
            .context("failed to set permissions on config file")?;
    }
    std::fs::rename(&tmp, &path).context("failed to replace config file")?;
    Ok(())
}

/// Parse a string value into the most appropriate JSON type.
fn parse_value(s: &str) -> Value {
    if s == "true" {
        return Value::Bool(true);
    }
    if s == "false" {
        return Value::Bool(false);
    }
    if s == "null" {
        return Value::Null;
    }
    if let Ok(n) = s.parse::<i64>() {
        return Value::Number(n.into());
    }
    if let Ok(n) = s.parse::<f64>()
        && let Some(num) = serde_json::Number::from_f64(n)
    {
        return Value::Number(num);
    }
    if ((s.starts_with('[') && s.ends_with(']')) || (s.starts_with('{') && s.ends_with('}')))
        && let Ok(v) = serde_json::from_str::<Value>(s)
    {
        return v;
    }
    Value::String(s.to_string())
}

pub fn run(action: ConfigAction, data_dir: &Path) -> Result<()> {
    // One trust decision (audit R2-2): `show` reads the directory it judged
    // and says when that directory is not trusted; `set` and `reset` refuse
    // an untrusted directory before anything is read or written.
    let trust = super::decide_data_dir(data_dir);
    match action {
        ConfigAction::Show => {
            let work = super::readable_data_dir(&trust)?;
            let config = super::read_data_dir_file(&trust, "config.json")
                .ok()
                .flatten()
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_else(|| default_config().as_object().cloned().unwrap_or_default());
            let path = config_path(work);
            let redacted = config_file::redact_config_for_display(&Value::Object(config.clone()));
            let is_trusted = trust.trusted_dir().is_some();
            // When the data directory is untrusted, the scan engine ignores
            // `config.json` and runs with built-in defaults (R2-04). Never
            // report stored disk values as "Effective" when not adopted.
            let effective = if is_trusted {
                config_file::effective_report(&config)
            } else {
                config_file::effective_report(&serde_json::Map::new())
            };

            println!("{}", "Current Configuration".cyan().bold());
            println!("  File: {}", path.display());
            println!();
            println!("{}", serde_json::to_string_pretty(&redacted)?);
            println!();
            if is_trusted {
                println!("{}", "Effective Scan Settings".cyan().bold());
            } else {
                println!(
                    "{}",
                    "Effective Scan Settings (data directory not trusted; config.json not adopted — built-in defaults active)"
                        .yellow()
                        .bold()
                );
            }
            for field in &effective {
                println!(
                    "  {:<22} = {} (source: {:?}, scope: {:?}{})",
                    field.key,
                    field.effective,
                    field.source,
                    field.scope,
                    if field.restart_required {
                        ", restart required"
                    } else {
                        ""
                    }
                );
            }
            Ok(())
        }
        ConfigAction::Set { key, value } => {
            let work = super::require_writable_data_dir(&trust, "config set");
            let mut config = load_config_for_write(&trust)?;
            let parsed = parse_value(&value);
            let report = config_file::apply_validated_patch(&mut config, &key, &parsed)
                .map_err(|msg| anyhow::anyhow!("{msg}"))?;

            save_config(work, &config)?;

            println!(
                "{} Set {} = {} (scope: {:?}{})",
                "OK".green().bold(),
                report.key.bold(),
                report.effective,
                report.scope,
                if report.restart_required {
                    ", restart required"
                } else {
                    ""
                }
            );
            Ok(())
        }
        ConfigAction::Reset => {
            let work = super::require_writable_data_dir(&trust, "config reset");
            let config = default_config().as_object().cloned().unwrap_or_default();
            save_config(work, &config)?;
            println!("{} Configuration reset to defaults.", "OK".green().bold());
            Ok(())
        }
    }
}
