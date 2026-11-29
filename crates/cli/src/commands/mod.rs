pub mod adblock;
pub mod community;
pub mod config;
pub mod daemon;
pub mod dns_proxy;
pub mod email_alert;
pub mod import;
pub mod import_clamav;
pub mod info;
pub mod integration;
#[cfg(target_os = "linux")]
pub mod memscan;
pub mod policy;
pub mod quarantine;
pub mod realtime;
pub mod report;
#[cfg(target_os = "linux")]
pub mod rootkit;
pub mod runtime;
pub mod scan;
pub mod scan_usb;
pub mod schedule;
pub mod self_update;
pub mod status;
pub mod tui;
pub mod update;
pub mod webhook;

use std::path::Path;

use prx_sd_core::{ScanConfig, YaraLevels};

/// Read `config.json` in `data_dir` as JSON. `None` when it is absent; also
/// `None`, with a warning in the log, when it cannot be read or parsed, so a
/// syntax slip never drops the settings (`yara_levels` included) silently.
pub fn read_config_json(data_dir: &Path) -> Option<serde_json::Value> {
    let path = data_dir.join("config.json");
    let (doc, warning) = parse_config_json(&path, std::fs::read_to_string(&path));
    if let Some(warning) = warning {
        tracing::warn!("{warning}");
    }
    doc
}

/// The document and, when it is present but unusable, the warning to log.
/// The warning names the file and the error position only; no file content
/// is echoed.
fn parse_config_json(path: &Path, read: std::io::Result<String>) -> (Option<serde_json::Value>, Option<String>) {
    // Quoted with escapes, so control characters in the path cannot forge log lines.
    let shown = path.display().to_string();
    let content = match read {
        Ok(content) => content,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (None, None),
        Err(e) => {
            return (
                None,
                Some(format!(
                    "{shown:?}: cannot be read ({:?}); its settings, yara_levels included, are not applied",
                    e.kind()
                )),
            );
        }
    };
    match serde_json::from_str(&content) {
        Ok(doc) => (Some(doc), None),
        Err(e) => (
            None,
            Some(format!(
                "{shown:?}: not valid JSON ({:?} error at line {} column {}); its settings, yara_levels included, are not applied",
                e.classify(),
                e.line(),
                e.column()
            )),
        ),
    }
}

/// The `yara_levels` key of `config.json`, or `None` when it is absent.
/// Invalid entries are skipped, each with a warning in the log.
pub fn read_yara_levels(doc: Option<&serde_json::Value>) -> Option<YaraLevels> {
    let value = doc.and_then(|d| d.get("yara_levels"))?;
    let (levels, warnings) = YaraLevels::from_config_value(value);
    for warning in &warnings {
        tracing::warn!("config.json: {warning}");
    }
    Some(levels)
}

/// Set `config.yara_levels` from the `yara_levels` key of `config.json`.
/// Invalid entries are skipped, each with a warning in the log.
pub fn apply_yara_levels(config: &mut ScanConfig, doc: Option<&serde_json::Value>) {
    if let Some(levels) = read_yara_levels(doc) {
        config.yara_levels = levels;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn unparsable_config_json_warns_with_position_and_no_content() {
        let path = Path::new("/data/config.json");
        let secret = r#"{"vt_api_key": "SECRET-KEY-123", "yara_levels": {"rules": {"R": "info",}}}"#;
        let (doc, warning) = parse_config_json(path, Ok(secret.to_string()));
        assert!(doc.is_none());
        let warning = warning.unwrap();
        assert!(warning.contains("/data/config.json"), "{warning}");
        assert!(warning.contains("line 1 column"), "{warning}");
        assert!(warning.contains("yara_levels included, are not applied"), "{warning}");
        assert!(!warning.contains("SECRET-KEY-123"), "{warning}");
        assert!(warning.len() < 300, "{warning}");

        // Unreadable (other than absent): a warning too.
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let (doc, warning) = parse_config_json(path, Err(denied));
        assert!(doc.is_none());
        assert!(warning.unwrap().contains("cannot be read"));

        // Absent: no warning. Valid: no warning.
        let absent = std::io::Error::from(std::io::ErrorKind::NotFound);
        assert_eq!(parse_config_json(path, Err(absent)), (None, None));
        let (doc, warning) = parse_config_json(path, Ok("{}".to_string()));
        assert_eq!((doc, warning), (Some(serde_json::json!({})), None));
    }

    #[test]
    fn config_path_with_control_characters_is_escaped_in_the_warning() {
        let path = Path::new("/data/\u{1b}[31mevil/config.json");
        let (_, warning) = parse_config_json(path, Ok("{".to_string()));
        assert!(!warning.unwrap().contains('\u{1b}'));
    }

    #[test]
    fn yara_levels_read_from_config_json() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("config.json"),
            r#"{"yara_levels": {"rules": {"R": "info", "Bad*": "info"}}}"#,
        )
        .unwrap();
        let doc = read_config_json(dir.path());
        let mut config = ScanConfig::default();
        apply_yara_levels(&mut config, doc.as_ref());
        assert_eq!(config.yara_levels.rules.len(), 1);

        // Absent file or key: nothing set.
        let mut config = ScanConfig::default();
        apply_yara_levels(&mut config, read_config_json(&dir.path().join("missing")).as_ref());
        assert!(config.yara_levels.is_empty());
        apply_yara_levels(&mut config, Some(&serde_json::json!({})));
        assert!(config.yara_levels.is_empty());
    }
}
