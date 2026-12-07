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
#[cfg(unix)]
pub mod watchdog;
pub mod webhook;

use std::path::Path;
use std::sync::Arc;

use prx_sd_core::{DataDirTrust, ScanConfig, ScanEngine, YaraLevels, untrusted_data_dir_message};

/// The one trust decision of a command for its data directory (P008 batch
/// 2b audit M1). Every read and write of the command goes through the
/// directory this decision judged ([`DataDirTrust::work_dir`] and
/// [`DataDirTrust::trusted_dir`]), and its scan engine is built on the same
/// decision ([`data_dir_config`]), never on the path as given.
pub fn decide_data_dir(data_dir: &Path) -> Arc<DataDirTrust> {
    Arc::new(DataDirTrust::assess(data_dir))
}

/// Read `config.json` of the data directory as JSON, only when the data
/// directory is trusted for this user (P008 batch 2 design 5.5): the trust
/// decision comes first, so an untrusted directory's `config.json` is never
/// read for scan configuration. `None` when untrusted or absent; also
/// `None`, with a warning in the log, when it cannot be read or parsed, so a
/// syntax slip never drops the settings (`yara_levels` included) silently.
pub fn read_config_json(trust: &DataDirTrust) -> Option<serde_json::Value> {
    let read = trust.read_config_json()?;
    let path = trust.work_dir().unwrap_or_else(|| trust.given()).join("config.json");
    let (doc, warning) = parse_config_json(&path, read);
    if let Some(warning) = warning {
        tracing::warn!("{warning}");
    }
    doc
}

/// The scan configuration of the data directory `trust` judged, before
/// `config.json`: its locations, all below that directory, and the decision
/// itself, which the engine uses instead of deciding again (design 5.5,
/// audit M1).
pub fn data_dir_config(trust: &Arc<DataDirTrust>) -> ScanConfig {
    ScanConfig::default().with_data_dir_trust(Arc::clone(trust))
}

/// The refusal of the automatic actions `requested` names (for example
/// `--auto-quarantine`) when the data directory is not trusted (design
/// 5.5); `None` when nothing is refused.
pub fn automatic_action_refusal(trust: &DataDirTrust, requested: bool) -> Option<String> {
    (requested && !trust.is_trusted()).then(|| untrusted_data_dir_message(trust.given()))
}

/// Refuse up front, with exit status 2, when automatic actions are
/// requested for an untrusted data directory (design 5.5).
pub fn refuse_automatic_actions_if_untrusted(trust: &DataDirTrust, requested: bool) {
    if let Some(message) = automatic_action_refusal(trust, requested) {
        eprintln!("Error: {message}");
        std::process::exit(2);
    }
}

/// Write the advisory YARA summary of a freshly built engine (design 6.3);
/// the engine writes only into a trusted data directory it owns. A failure
/// is logged and changes nothing else.
pub fn write_yara_summary(engine: &ScanEngine) {
    match engine.write_yara_summary() {
        Ok(written) => tracing::debug!(written, "YARA summary"),
        Err(e) => tracing::warn!(error = %e, "failed to write the YARA summary"),
    }
}

/// The line shown when the data directory is not trusted (design 5.5).
pub const UNTRUSTED_RULES_LINE: &str = "Rules from untrusted data directory not loaded";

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

/// The start-up log line for a root process whose vault is not root's
/// (P002 batch 1e design 15.3): what root will still quarantine into it.
#[cfg(unix)]
pub fn untrusted_vault_message(vault: &Path, single_owner: Option<u32>) -> String {
    // Quoted with escapes, so control characters in the path cannot forge log lines.
    let shown = vault.display().to_string();
    single_owner.map_or_else(
        || {
            format!(
                "quarantine vault {shown:?} is not root's and has no single owner; as root no file will be \
                 quarantined into it"
            )
        },
        |uid| {
            format!(
                "quarantine vault {shown:?} is not root's (owner uid {uid}); as root only files owned by uid {uid} \
                 are quarantined into it, others are detected and left in place"
            )
        },
    )
}

/// Open the quarantine vault of the data directory once at start (P002
/// batch 1e design 2.7). A vault that cannot be opened is logged at `error`
/// with its path and the reason, and the caller keeps running so detection
/// continues; as root, a vault that is not root's is logged at `error` with
/// what root will still quarantine into it (design 15.3). An untrusted data
/// directory gets no automatic action, so its vault is not opened (P008
/// batch 2 design 5.5, audit M1).
/// Returns whether the vault could be opened.
pub fn check_vault_at_start(trust: &DataDirTrust) -> bool {
    let Some(data_dir) = trust.trusted_dir() else {
        tracing::debug!("data directory not trusted; quarantine vault not opened");
        return false;
    };
    let vault_dir = data_dir.join("quarantine");
    match prx_sd_quarantine::Quarantine::new(vault_dir.clone()) {
        Ok(vault) => {
            // `is_trusted` is false only for a root process (design 2.7).
            #[cfg(unix)]
            if !vault.is_trusted() {
                tracing::error!("{}", untrusted_vault_message(vault.vault_dir(), vault.single_owner()));
            }
            #[cfg(not(unix))]
            let _ = vault;
            true
        }
        Err(e) => {
            tracing::error!(
                path = ?vault_dir,
                error = %format!("{e:#}"),
                "quarantine vault cannot be opened; detection continues, but detected files cannot be quarantined"
            );
            false
        }
    }
}

/// Text for a failed quarantine of a detected file: the vault's refusal as it
/// is (it names the file and says it was left in place), or the whole error
/// chain; and the refusal class when it is a refusal.
pub fn quarantine_failure(err: &anyhow::Error) -> (String, Option<&'static str>) {
    err.downcast_ref::<prx_sd_quarantine::QuarantineDenied>().map_or_else(
        || (format!("quarantine failed: {err:#}"), None),
        |denied| (denied.to_string(), Some(denied.kind())),
    )
}

/// The note printed after a quarantine or delete that left other names of
/// the file in place (design 14.3); `None` when there are none.
pub fn other_links_note(other_links: u64) -> Option<String> {
    (other_links > 0).then(|| format!("{other_links} other names of this file remain; its content is still on disk"))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn vault_check_at_start_reports_unopenable_vault() {
        let dir = tempfile::tempdir().unwrap();
        // A regular file where the vault directory should be.
        std::fs::write(dir.path().join("quarantine"), b"not a directory").unwrap();
        assert!(!check_vault_at_start(&DataDirTrust::assess(dir.path())));
        assert!(dir.path().join("quarantine").is_file(), "left as it was");
        let ok = tempfile::tempdir().unwrap();
        assert!(check_vault_at_start(&DataDirTrust::assess(ok.path())));
        // An untrusted data directory's vault is not opened (nor created).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let open = tempfile::tempdir().unwrap();
            std::fs::set_permissions(open.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
            assert!(!check_vault_at_start(&DataDirTrust::assess(open.path())));
            assert!(!open.path().join("quarantine").exists());
        }
    }

    #[cfg(unix)]
    #[test]
    fn untrusted_vault_message_names_what_root_still_quarantines() {
        let vault = Path::new("/home/u/.prx-sd/quarantine");
        assert_eq!(
            untrusted_vault_message(vault, Some(1000)),
            "quarantine vault \"/home/u/.prx-sd/quarantine\" is not root's (owner uid 1000); as root only files \
             owned by uid 1000 are quarantined into it, others are detected and left in place"
        );
        assert_eq!(
            untrusted_vault_message(vault, None),
            "quarantine vault \"/home/u/.prx-sd/quarantine\" is not root's and has no single owner; as root no \
             file will be quarantined into it"
        );
        // Control characters in the path cannot forge log lines.
        assert!(!untrusted_vault_message(Path::new("/x/\u{1b}[31m"), None).contains('\u{1b}'));
    }

    #[test]
    fn quarantine_failure_keeps_refusal_text_and_kind() {
        let refusal = anyhow::Error::new(prx_sd_quarantine::QuarantineDenied::SourceChanged {
            path: std::path::PathBuf::from("/x"),
        })
        .context("outer context");
        let (text, kind) = quarantine_failure(&refusal);
        assert!(text.starts_with("not quarantined: the file changed"), "{text}");
        assert_eq!(kind, Some("source_changed"));
        let other = anyhow::anyhow!("disk error").context("failed to write");
        let (text, kind) = quarantine_failure(&other);
        assert_eq!(text, "quarantine failed: failed to write: disk error");
        assert_eq!(kind, None);
        assert_eq!(other_links_note(0), None);
        assert!(other_links_note(2).unwrap().starts_with("2 other names"));
    }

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
        let doc = read_config_json(&DataDirTrust::assess(dir.path()));
        let mut config = ScanConfig::default();
        apply_yara_levels(&mut config, doc.as_ref());
        assert_eq!(config.yara_levels.rules.len(), 1);

        // Absent file or key: nothing set.
        let mut config = ScanConfig::default();
        apply_yara_levels(
            &mut config,
            read_config_json(&DataDirTrust::assess(&dir.path().join("missing"))).as_ref(),
        );
        assert!(config.yara_levels.is_empty());
        apply_yara_levels(&mut config, Some(&serde_json::json!({})));
        assert!(config.yara_levels.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn untrusted_data_dir_config_json_not_read_and_actions_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("config.json"),
            r#"{"yara_levels": {"rules": {"R": "info"}}, "vt_api_key": "k"}"#,
        )
        .unwrap();
        let trusted = DataDirTrust::assess(dir.path());
        assert!(read_config_json(&trusted).is_some());
        assert_eq!(automatic_action_refusal(&trusted, true), None);

        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let untrusted = DataDirTrust::assess(dir.path());
        assert_eq!(read_config_json(&untrusted), None);
        let untrusted = Arc::new(untrusted);
        let mut config = data_dir_config(&untrusted);
        apply_yara_levels(&mut config, read_config_json(&untrusted).as_ref());
        assert!(config.yara_levels.is_empty());
        assert_eq!(automatic_action_refusal(&untrusted, false), None);
        let refusal = automatic_action_refusal(&untrusted, true).unwrap();
        assert!(refusal.starts_with("Data directory "), "{refusal}");
        assert!(
            refusal.ends_with("pass --data-dir with a directory owned by you"),
            "{refusal}"
        );
    }
}
