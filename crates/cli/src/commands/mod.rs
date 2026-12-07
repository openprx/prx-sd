pub mod adblock;
pub mod community;
pub mod config;
pub mod daemon;
pub mod dns_proxy;
pub mod email_alert;
pub mod import;
pub mod import_clamav;
pub mod info;
pub mod install_modes;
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
pub mod update_staging;
#[cfg(unix)]
pub mod watchdog;
pub mod webhook;

use std::path::Path;
use std::sync::Arc;

use prx_sd_core::config::TIMEOUT_PER_FILE_MS_RANGE;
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

/// Whether `exclude_paths` of `config.json` is read for scan exclusions
/// (P008 batch 2 design 4.9, audit P2-4): only by a root process whose data
/// directory is trusted and owned by root, so the file is root's own system
/// configuration. A user-owned `config.json` is writable by user-level
/// malware and is never read for exclusions by the CLI.
pub const fn reads_config_exclude_paths(euid: u32, data_dir_owner: Option<u32>, trusted: bool) -> bool {
    euid == 0 && trusted && matches!(data_dir_owner, Some(0))
}

/// The `exclude_paths` entries of `config.json` that apply to this process:
/// empty unless [`reads_config_exclude_paths`] holds.
pub fn config_exclude_paths(trust: &DataDirTrust, doc: Option<&serde_json::Value>) -> Vec<String> {
    #[cfg(unix)]
    let euid = prx_sd_safefs::fsat::effective_uid();
    // No root-owned system configuration is recognised elsewhere.
    #[cfg(not(unix))]
    let euid = u32::MAX;
    if !reads_config_exclude_paths(euid, trust.owner(), trust.is_trusted()) {
        return Vec::new();
    }
    doc.and_then(|d| d.get("exclude_paths"))
        .and_then(serde_json::Value::as_array)
        .map_or_else(Vec::new, |entries| {
            entries
                .iter()
                .filter_map(serde_json::Value::as_str)
                .filter(|e| !e.is_empty())
                .map(str::to_string)
                .collect()
        })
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

/// `timeout_per_file_ms` of `config.json`: the top-level key, else
/// `scan.timeout_per_file_ms`. `Ok(None)` when neither is set; `Err` with
/// the warning when the value is not an integer in
/// [`TIMEOUT_PER_FILE_MS_RANGE`] (P008 batch 2 design 7.2: the SDK range).
pub fn config_timeout_ms(doc: Option<&serde_json::Value>) -> Result<Option<u64>, String> {
    let Some(doc) = doc else {
        return Ok(None);
    };
    let flat = doc.get("timeout_per_file_ms").filter(|v| !v.is_null());
    let nested = doc
        .get("scan")
        .and_then(|scan| scan.get("timeout_per_file_ms"))
        .filter(|v| !v.is_null());
    let Some(value) = flat.or(nested) else {
        return Ok(None);
    };
    match value.as_u64() {
        Some(ms) if TIMEOUT_PER_FILE_MS_RANGE.contains(&ms) => Ok(Some(ms)),
        _ => Err(format!(
            "config.json: timeout_per_file_ms must be an integer from {} to {} (milliseconds); using the default of {} ms",
            TIMEOUT_PER_FILE_MS_RANGE.start(),
            TIMEOUT_PER_FILE_MS_RANGE.end(),
            ScanConfig::default().timeout_per_file_ms
        )),
    }
}

/// Set `config.timeout_per_file_ms` from `config.json` ([`config_timeout_ms`]);
/// an unusable value keeps the default, with one warning in the log.
pub fn apply_scan_timeout(config: &mut ScanConfig, doc: Option<&serde_json::Value>) {
    match config_timeout_ms(doc) {
        Ok(Some(ms)) => config.timeout_per_file_ms = ms,
        Ok(None) => {}
        Err(warning) => tracing::warn!("{warning}"),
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

/// The data directory as the user named it, for a message: control
/// characters shown as escapes.
fn shown_data_dir(trust: &DataDirTrust) -> String {
    trust
        .given()
        .display()
        .to_string()
        .chars()
        .map(|c| {
            if c.is_control() {
                c.escape_default().collect()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// Why the data directory is not trusted, for a message.
fn untrusted_reason(trust: &DataDirTrust) -> &'static str {
    trust
        .reason()
        .map_or("it cannot be opened", prx_sd_core::UntrustedReason::describe)
}

/// What a writing command refused on an untrusted data directory does not
/// do, as its refusal says it.
pub const WRITES_NOTHING: &str = "writes nothing into it";

/// The directory a command that writes into the data directory or acts on
/// what it holds (`command`, for example `import` or `webhook test`) uses:
/// the judged directory of a trusted data directory; otherwise the refusal,
/// which says what the command does not do (`consequence`, for example
/// [`WRITES_NOTHING`]), and nothing in the directory may be written or used
/// (P008 batch 2b-F, audit R2-2; batch 2b-F2, audit FU-2).
pub fn trusted_data_dir<'a>(trust: &'a DataDirTrust, command: &str, consequence: &str) -> Result<&'a Path, String> {
    trust.trusted_dir().ok_or_else(|| {
        format!(
            "Data directory {} is not trusted for this user ({}); sd {command} {consequence}. Run as its owner, or \
             pass --data-dir with a directory owned by you",
            shown_data_dir(trust),
            untrusted_reason(trust)
        )
    })
}

/// [`trusted_data_dir`] for a command that writes into the data directory,
/// or the refusal on standard error and exit status 2 before anything is
/// read or written, as the other refusals of an untrusted data directory
/// (design 5.5).
pub fn require_writable_data_dir<'a>(trust: &'a DataDirTrust, command: &str) -> &'a Path {
    require_trusted_data_dir(trust, command, WRITES_NOTHING)
}

/// [`trusted_data_dir`], or the refusal on standard error and exit status 2
/// before anything is read, written or sent.
pub fn require_trusted_data_dir<'a>(trust: &'a DataDirTrust, command: &str, consequence: &str) -> &'a Path {
    match trusted_data_dir(trust, command, consequence) {
        Ok(dir) => {
            // Test builds only: lets a test move the data directory link
            // after this decision (audit FU-3).
            prx_sd_sdk::pause_point("AFTER_DATA_DIR_DECISION");
            dir
        }
        Err(message) => {
            eprintln!("Error: {message}");
            std::process::exit(2);
        }
    }
}

/// The notice of a read-only command (listing, `show`) on a data directory
/// that is not trusted: what it shows comes from a directory another user
/// can change. `None` when the directory is trusted.
pub fn untrusted_listing_notice(trust: &DataDirTrust) -> Option<String> {
    (!trust.is_trusted()).then(|| {
        format!(
            "Data directory {} is not trusted for this user ({}); shown read-only, nothing in it is used or changed",
            shown_data_dir(trust),
            untrusted_reason(trust)
        )
    })
}

/// The judged directory a read-only command reads, after printing
/// [`untrusted_listing_notice`] on standard error when the directory is
/// not trusted. An error when the directory could not be resolved.
pub fn readable_data_dir(trust: &DataDirTrust) -> anyhow::Result<&Path> {
    if let Some(notice) = untrusted_listing_notice(trust) {
        eprintln!("{} {notice}", colored::Colorize::yellow("note:"));
    }
    trust.work_dir().ok_or_else(|| {
        anyhow::anyhow!(
            "data directory {} does not exist or cannot be resolved",
            shown_data_dir(trust)
        )
    })
}

/// Largest file a read-only command reads from a data directory that is not
/// trusted.
const UNTRUSTED_READ_CAP: u64 = 4 * 1024 * 1024;

/// The text of `name` in the data directory `trust` judged, for a command
/// that shows or edits it; `None` when it does not exist. `name` is a file
/// of the data directory or of one of its subdirectories, with `/` between
/// the components (for example `adblock/blocked_log.jsonl`).
///
/// A trusted directory is read by path, as the scan commands read
/// `config.json`. A directory that is not trusted can be changed by another
/// user while it is read, so on Unix it is walked with descriptors down to
/// the directory holding the file (no link is followed in a directory
/// another user can change), the file is opened without following a link
/// and without blocking, and only a regular file of at most 4 MiB is read.
pub fn read_data_dir_file(trust: &DataDirTrust, name: &str) -> std::io::Result<Option<String>> {
    let not_found = |r: std::io::Result<String>| match r {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    };
    let Some(work) = trust.work_dir() else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "the data directory cannot be resolved",
        ));
    };
    if trust.is_trusted() {
        return not_found(std::fs::read_to_string(work.join(name)));
    }
    let (subdir, file) = name.rsplit_once('/').unwrap_or(("", name));
    let dir = if subdir.is_empty() {
        work.to_path_buf()
    } else {
        work.join(subdir)
    };
    not_found(read_untrusted(&dir, std::ffi::OsStr::new(file)))
}

/// Read `name` in `dir`, a directory another user can change (see
/// [`read_data_dir_file`]).
#[cfg(unix)]
fn read_untrusted(dir: &Path, name: &std::ffi::OsStr) -> std::io::Result<String> {
    use prx_sd_safefs::fsat;

    let walked = fsat::walk(dir, fsat::effective_uid()).map_err(|e| std::io::Error::other(e.to_string()))?;
    if !walked.missing.is_empty() {
        return Err(std::io::ErrorKind::NotFound.into());
    }
    let file = fsat::open_file_nofollow(&walked.deepest, name).map_err(|e| match e {
        fsat::OpenFileError::Missing => std::io::ErrorKind::NotFound.into(),
        fsat::OpenFileError::Symlink => std::io::Error::other("a symbolic link; not followed"),
        fsat::OpenFileError::Io(e) => e,
    })?;
    read_capped_regular(file)
}

/// Read `name` in `dir`, a directory another user can change (see
/// [`read_data_dir_file`]): a link at the name is not followed.
#[cfg(windows)]
fn read_untrusted(dir: &Path, name: &std::ffi::OsStr) -> std::io::Result<String> {
    use std::os::windows::fs::OpenOptionsExt as _;
    /// `FILE_FLAG_OPEN_REPARSE_POINT`: open a link or junction itself,
    /// never its target.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    // The check is made on the handle that is read (audit FU-5).
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir.join(name))?;
    if file.metadata()?.file_type().is_symlink() {
        return Err(std::io::Error::other("a symbolic link; not followed"));
    }
    read_capped_regular(file)
}

#[cfg(not(any(unix, windows)))]
fn read_untrusted(dir: &Path, name: &std::ffi::OsStr) -> std::io::Result<String> {
    let path = dir.join(name);
    if std::fs::symlink_metadata(&path)?.file_type().is_symlink() {
        return Err(std::io::Error::other("a symbolic link; not followed"));
    }
    read_capped_regular(std::fs::File::open(path)?)
}

/// The content of `file`, a regular file of at most [`UNTRUSTED_READ_CAP`]
/// bytes, as UTF-8.
fn read_capped_regular(file: std::fs::File) -> std::io::Result<String> {
    use std::io::Read as _;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    let mut bytes = Vec::new();
    file.take(UNTRUSTED_READ_CAP + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > UNTRUSTED_READ_CAP {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "larger than 4 MiB; not read",
        ));
    }
    String::from_utf8(bytes).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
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
    fn root_reads_exclude_paths_only_from_trusted_root_config() {
        // Design 4.9, audit P2-4; mutation a32.
        assert!(reads_config_exclude_paths(0, Some(0), true));
        assert!(
            !reads_config_exclude_paths(501, Some(501), true),
            "user-owned config.json"
        );
        assert!(
            !reads_config_exclude_paths(0, Some(501), true),
            "root with a user's directory"
        );
        assert!(!reads_config_exclude_paths(0, Some(0), false), "untrusted directory");
        assert!(!reads_config_exclude_paths(0, None, true), "owner unknown");
        assert!(
            !reads_config_exclude_paths(501, Some(0), true),
            "root's directory, user process"
        );
        // A non-root process ignores the key of its own trusted config.json.
        let dir = tempfile::tempdir().unwrap();
        let trust = DataDirTrust::assess(dir.path());
        let doc = serde_json::json!({"exclude_paths": ["/home/other/.prx-sd/", ""]});
        #[cfg(unix)]
        let root = prx_sd_safefs::fsat::effective_uid() == 0;
        #[cfg(not(unix))]
        let root = false;
        let read = config_exclude_paths(&trust, Some(&doc));
        if root {
            assert_eq!(read, ["/home/other/.prx-sd/"]);
        } else {
            assert_eq!(read.len(), 0);
        }
    }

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
    fn timeout_read_from_config_json_with_range_check() {
        use serde_json::json;
        let read = |doc: serde_json::Value| config_timeout_ms(Some(&doc));
        assert_eq!(config_timeout_ms(None), Ok(None));
        assert_eq!(read(json!({})), Ok(None));
        assert_eq!(read(json!({"timeout_per_file_ms": 2000})), Ok(Some(2000)));
        assert_eq!(read(json!({"scan": {"timeout_per_file_ms": 5000}})), Ok(Some(5000)));
        // The top-level key wins over the nested one.
        assert_eq!(
            read(json!({"timeout_per_file_ms": 100, "scan": {"timeout_per_file_ms": 5000}})),
            Ok(Some(100))
        );
        assert_eq!(read(json!({"timeout_per_file_ms": 600_000})), Ok(Some(600_000)));
        for bad in [
            json!(99),
            json!(600_001),
            json!(0),
            json!(-5),
            json!("2000"),
            json!(2.5),
        ] {
            let warning = read(json!({ "timeout_per_file_ms": bad })).unwrap_err();
            assert!(warning.contains("from 100 to 600000"), "{warning}");
        }
        let mut config = ScanConfig::default();
        apply_scan_timeout(&mut config, Some(&json!({"timeout_per_file_ms": 50})));
        assert_eq!(config.timeout_per_file_ms, 30_000);
        apply_scan_timeout(&mut config, Some(&json!({"timeout_per_file_ms": 2000})));
        assert_eq!(config.timeout_per_file_ms, 2000);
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

    #[test]
    fn writes_only_into_a_trusted_judged_directory() {
        let dir = tempfile::tempdir().unwrap();
        let trust = DataDirTrust::assess(dir.path());
        assert_eq!(
            trusted_data_dir(&trust, "import", WRITES_NOTHING),
            Ok(trust.work_dir().unwrap())
        );
        assert_eq!(untrusted_listing_notice(&trust), None);
        let missing = DataDirTrust::assess(&dir.path().join("absent\u{1b}[2J"));
        let refusal = trusted_data_dir(&missing, "config set", WRITES_NOTHING).unwrap_err();
        assert!(
            refusal.ends_with(
                "is not trusted for this user (it cannot be opened); sd config set writes nothing into it. Run as \
                 its owner, or pass --data-dir with a directory owned by you"
            ),
            "{refusal}"
        );
        assert!(!refusal.chars().any(char::is_control), "{refusal:?}");
        let notice = untrusted_listing_notice(&missing).unwrap();
        assert!(
            notice.ends_with("shown read-only, nothing in it is used or changed"),
            "{notice}"
        );
        assert!(!notice.chars().any(char::is_control), "{notice:?}");
        assert!(readable_data_dir(&missing).is_err(), "nothing to read");
    }

    #[cfg(unix)]
    #[test]
    fn untrusted_files_are_read_without_following_links_and_capped() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), "secret").unwrap();
        std::fs::write(dir.path().join("plain.json"), "{}").unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret"), dir.path().join("link.json")).unwrap();
        let big = std::fs::File::create(dir.path().join("big.json")).unwrap();
        big.set_len(UNTRUSTED_READ_CAP + 1).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let trust = DataDirTrust::assess(dir.path());
        assert!(!trust.is_trusted());
        assert_eq!(read_data_dir_file(&trust, "plain.json").unwrap().as_deref(), Some("{}"));
        assert_eq!(read_data_dir_file(&trust, "absent.json").unwrap(), None);
        let link = read_data_dir_file(&trust, "link.json").unwrap_err();
        assert!(link.to_string().contains("symbolic link"), "{link}");
        let big = read_data_dir_file(&trust, "big.json").unwrap_err();
        assert!(big.to_string().contains("larger than 4 MiB"), "{big}");
        // A file in a subdirectory: the subdirectory is walked without
        // following a link too.
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/plain.json"), "[]").unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("linked")).unwrap();
        assert_eq!(
            read_data_dir_file(&trust, "sub/plain.json").unwrap().as_deref(),
            Some("[]")
        );
        assert_eq!(read_data_dir_file(&trust, "sub/absent.json").unwrap(), None);
        assert_eq!(read_data_dir_file(&trust, "absent/plain.json").unwrap(), None);
        assert!(
            read_data_dir_file(&trust, "linked/secret").is_err(),
            "linked subdirectory"
        );
        // A trusted directory is read by path, as the scan commands read it.
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let trust = DataDirTrust::assess(dir.path());
        assert_eq!(
            read_data_dir_file(&trust, "link.json").unwrap().as_deref(),
            Some("secret")
        );
        assert_eq!(
            read_data_dir_file(&trust, "linked/secret").unwrap().as_deref(),
            Some("secret")
        );
    }

    #[test]
    fn refusals_say_what_the_command_does_not_do() {
        let dir = tempfile::tempdir().unwrap();
        let trust = DataDirTrust::assess(dir.path());
        let consequence = "sends nothing to the endpoints its webhooks.json names";
        assert_eq!(
            trusted_data_dir(&trust, "webhook test", consequence),
            Ok(trust.work_dir().unwrap())
        );
        let missing = DataDirTrust::assess(&dir.path().join("absent"));
        let refusal = trusted_data_dir(&missing, "webhook test", consequence).unwrap_err();
        assert!(
            refusal.ends_with(
                "is not trusted for this user (it cannot be opened); sd webhook test sends nothing to the endpoints \
                 its webhooks.json names. Run as its owner, or pass --data-dir with a directory owned by you"
            ),
            "{refusal}"
        );
    }
}
