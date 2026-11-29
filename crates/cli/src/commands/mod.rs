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
pub mod update;
pub mod webhook;

use std::path::Path;

use prx_sd_core::{ScanConfig, ScanResult, YaraLevels};

/// Read `config.json` in `data_dir` as JSON. `None` when it is absent or not
/// valid JSON.
pub fn read_config_json(data_dir: &Path) -> Option<serde_json::Value> {
    let content = std::fs::read_to_string(data_dir.join("config.json")).ok()?;
    serde_json::from_str(&content).ok()
}

/// Set `config.yara_levels` from the `yara_levels` key of `config.json`.
/// Invalid entries are skipped, each with a warning in the log.
pub fn apply_yara_levels(config: &mut ScanConfig, doc: Option<&serde_json::Value>) {
    let Some(value) = doc.and_then(|d| d.get("yara_levels")) else {
        return;
    };
    let (levels, warnings) = YaraLevels::from_config_value(value);
    for warning in &warnings {
        tracing::warn!("config.json: {warning}");
    }
    config.yara_levels = levels;
}

/// The results an automatic action (quarantine, block) may act on without
/// asking: those for which [`ScanResult::permits_automatic_action`] holds.
pub fn automatic_action_targets(results: &[ScanResult]) -> Vec<&ScanResult> {
    results.iter().filter(|r| r.permits_automatic_action()).collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use prx_sd_core::{DetectionType, ThreatLevel};

    #[test]
    fn automatic_action_targets_are_malicious_only() {
        let results = vec![
            ScanResult::clean("/c", 0),
            ScanResult::detected("/s", ThreatLevel::Suspicious, DetectionType::YaraRule, "S", vec![], 0),
            ScanResult::detected("/m", ThreatLevel::Malicious, DetectionType::YaraRule, "M", vec![], 0),
        ];
        let targets = automatic_action_targets(&results);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].path, Path::new("/m"));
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
