use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result};
use colored::Colorize;

use prx_sd_core::{DataDirTrust, ScanConfig, ScanEngine, ThreatLevel};
use prx_sd_realtime::event::FileEvent;
use prx_sd_realtime::protected_dirs::{ProtectedDirsConfig, ProtectedDirsEnforcer, ProtectionVerdict};
use prx_sd_realtime::ransomware::{RansomwareConfig, RansomwareDetector, RansomwareVerdict};

use super::realtime::{self, ServiceGuard, Step};

/// Convert a `notify::Event` into zero or more [`FileEvent`]s.
///
/// The `notify` crate does not expose PIDs, so PID-dependent variants
/// (`Open`, `Execute`, `Rename`) are not produced here.  The ransomware
/// detector and protected-dirs enforcer handle the absence of a PID
/// gracefully (returning `Clean` / `Allowed`).
fn notify_to_file_events(event: &notify::Event) -> Vec<FileEvent> {
    let mut out = Vec::with_capacity(event.paths.len());
    for p in &event.paths {
        let fe = match event.kind {
            notify::EventKind::Create(_) => FileEvent::Create { path: p.clone() },
            notify::EventKind::Modify(notify::event::ModifyKind::Name(_)) => {
                if let (Some(from), Some(to)) = (event.paths.first(), event.paths.get(1)) {
                    if p == from {
                        return vec![FileEvent::Rename {
                            from: from.clone(),
                            to: to.clone(),
                            pid: 0,
                        }];
                    }
                    return out;
                }
                FileEvent::Modify { path: p.clone() }
            }
            notify::EventKind::Modify(_) => FileEvent::Modify { path: p.clone() },
            notify::EventKind::Access(notify::event::AccessKind::Close(notify::event::AccessMode::Write)) => {
                FileEvent::CloseWrite {
                    path: p.clone(),
                    pid: 0,
                    file: None,
                }
            }
            notify::EventKind::Remove(_) => FileEvent::Delete { path: p.clone() },
            _ => continue,
        };
        out.push(fe);
    }
    out
}

/// Create a `ScanConfig` for the daemon, rooted in the data directory
/// `trust` judged, with the YARA level overrides of `config.json`, which is
/// read only when the data directory is trusted (P008 batch 2 design 5.5).
pub(super) fn build_config(trust: &Arc<DataDirTrust>) -> ScanConfig {
    let mut config = super::data_dir_config(trust);
    // `exclude_paths` only from root's own configuration (design 4.9).
    super::apply_config_json(&mut config, trust, super::read_config_json(trust).as_ref(), false);
    config
}

/// Line D1 of design 16.7: the start-up line of a daemon whose data
/// directory is not trusted (design 5.5 and 16.5).
const UNTRUSTED_DAEMON_LINE: &str = "data directory not trusted for this user: the daemon uses only the built-in \
     rules and hashes, reads no config.json and takes no automatic action";

/// The `WARN` line of the daemon about the hash database of an engine it
/// built (`at_start`) or reloaded (design 16.5): D1 at start for an
/// untrusted data directory, D2 at every build or reload whose entry check
/// failed; `None` otherwise.
fn daemon_hash_db_line(
    state: prx_sd_core::HashDbState,
    detail: Option<prx_sd_core::SignatureDbDetail>,
    at_start: bool,
) -> Option<String> {
    use prx_sd_core::{HashDbOffReason, HashDbState};
    match state {
        HashDbState::NotUsed {
            reason: HashDbOffReason::DataDirUntrusted,
        } => at_start.then(|| UNTRUSTED_DAEMON_LINE.to_string()),
        HashDbState::NotUsed { .. } => Some(format!(
            "signature database not opened: {}; using the built-in hashes",
            detail.map_or_else(|| "signatures/".to_string(), prx_sd_core::describe_detail)
        )),
        _ => None,
    }
}

/// Log [`daemon_hash_db_line`] of `engine` as a warning.
fn warn_hash_db(engine: &ScanEngine, at_start: bool) {
    if let Some(line) = daemon_hash_db_line(engine.hash_db_state(), engine.hash_db_detail(), at_start) {
        tracing::warn!("{line}");
    }
}

/// Validate `--update-hours` before starting the daemon (B-14 / U2): zero is
/// rejected up front (preventing a background `tokio::time::interval(0)` panic)
/// and positive values are checked against overflow.
pub fn validate_update_hours(hours: u32) -> Result<std::time::Duration> {
    if hours == 0 || hours > 8760 {
        anyhow::bail!("--update-hours must be between 1 and 8760 (got {hours})");
    }
    let secs = u64::from(hours)
        .checked_mul(3600)
        .context("--update-hours overflowed seconds")?;
    Ok(std::time::Duration::from_secs(secs))
}

/// Auto-quarantine step of the daemon and of the fanotify monitor.
///
/// With `--block` in the fanotify monitor (P010 L1): quarantine `path` when the
/// policy is on and the result permits an automatic action. Returns whether it
/// tried.
///
/// The add is bound to the scanned file (`result.file_stamp`, design 14.2
/// item 6) and accepts no file larger than `max_len`, the scan
/// configuration's `max_file_size` (design 15.2 item 2): a detected file
/// larger than that has grown since it was scanned.
pub(super) fn auto_quarantine_if_permitted(
    auto_quarantine: bool,
    result: &prx_sd_core::ScanResult,
    path: &Path,
    threat_name: &str,
    data_dir: &Path,
    max_len: u64,
) -> bool {
    if !(auto_quarantine && result.permits_automatic_action()) {
        return false;
    }
    // Same words as `sd scan --remediate` writes into the audit log, from
    // the detections that are not self-matches (audit MF-2).
    let basis = result.action_basis();
    let threat_level = match basis.level {
        ThreatLevel::Malicious => "malicious",
        ThreatLevel::Suspicious => "suspicious",
        ThreatLevel::Clean => "clean",
    };
    let threat_name = if result.signature_source {
        basis.threat_name.unwrap_or(threat_name)
    } else {
        threat_name
    };
    let detection_type = basis
        .detection_type
        .as_ref()
        .map_or_else(|| "Unknown".to_string(), |d| format!("{d:?}"));
    let options = prx_sd_quarantine::AddOptions::new()
        .expect_if(result.file_stamp)
        .max_len(max_len);
    let _ = quarantine_and_audit(path, threat_name, threat_level, &detection_type, data_dir, options);
    true
}

/// Path of the daemon's PID file: `prx-sd.pid` in the directory `trust`
/// judged, and only when it is trusted. As root, a write through an
/// untrusted data directory could land anywhere (audit M1), so there is no
/// PID file there.
fn pid_file_path(trust: &DataDirTrust) -> Option<PathBuf> {
    trust.trusted_dir().map(|dir| dir.join("prx-sd.pid"))
}

/// Write the PID file at `pid_path`.
fn write_pid_file(pid_path: &Path) -> Result<()> {
    let pid = std::process::id();
    std::fs::write(pid_path, pid.to_string())
        .with_context(|| format!("failed to write PID file: {}", pid_path.display()))?;

    // Restrict PID file to owner-only read/write.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(pid_path, std::fs::Permissions::from_mode(0o600));
    }

    tracing::info!(pid, path = %pid_path.display(), "wrote PID file");
    Ok(())
}

/// Remove the PID file at `pid_path` on shutdown.
fn remove_pid_file(pid_path: &Path) {
    if let Err(e) = std::fs::remove_file(pid_path) {
        tracing::debug!(error = %e, "could not remove PID file (may already be gone)");
    }
}

/// Sanitize a string for safe embedding in `AppleScript` double-quoted strings.
///
/// Escapes backslashes and double-quotes to prevent command injection when
/// interpolating user-controlled values into osascript commands.
#[cfg(target_os = "macos")]
fn escape_applescript(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Sanitize a string for safe embedding in PowerShell single-quoted strings.
///
/// In PowerShell single-quoted strings, the only special character is the
/// single quote itself, which is escaped by doubling it.
#[cfg(target_os = "windows")]
fn escape_powershell_single_quote(s: &str) -> String {
    s.replace('\'', "''")
}

/// Send a desktop notification (cross-platform, best-effort).
///
/// All user-controlled values are sanitized before interpolation into shell
/// commands to prevent command injection.
fn send_notification(title: &str, body: &str) {
    #[cfg(target_os = "linux")]
    {
        // notify-send receives title and body as separate argv entries,
        // so no shell interpolation occurs -- safe as-is.
        let _ = std::process::Command::new("notify-send")
            .args(["--urgency=critical", "--icon=dialog-warning", title, body])
            .spawn();
    }

    #[cfg(target_os = "macos")]
    {
        let safe_body = escape_applescript(body);
        let safe_title = escape_applescript(title);
        let _ = std::process::Command::new("osascript")
            .args([
                "-e",
                &format!("display notification \"{safe_body}\" with title \"{safe_title}\""),
            ])
            .spawn();
    }

    #[cfg(target_os = "windows")]
    {
        // Use PowerShell single-quoted strings to avoid backtick/variable
        // expansion. The only character that needs escaping inside single
        // quotes is the single quote itself (doubled).
        let safe_title = escape_powershell_single_quote(title);
        let safe_body = escape_powershell_single_quote(body);
        let script = format!(
            "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null; \
             $template = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02); \
             $textNodes = $template.GetElementsByTagName('text'); \
             $textNodes.Item(0).AppendChild($template.CreateTextNode('{safe_title}')) > $null; \
             $textNodes.Item(1).AppendChild($template.CreateTextNode('{safe_body}')) > $null; \
             $toast = [Windows.UI.Notifications.ToastNotification]::new($template); \
             [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('Sylvode SD').Show($toast)"
        );
        let _ = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .spawn();
    }
}

/// Check for signature updates and install them, from the same source and
/// with the same install as `sd update` (audit 2026-12-14 F6): the newest
/// commit of the signature repository, its own tarball, the trees replaced
/// whole and the hashes imported, the commit recorded last.
///
/// Returns `Ok(true)` when new signatures were installed (the caller then
/// reloads the engine), `Ok(false)` when they are current or the data
/// directory is not trusted, or an error. A configured `update_server_url`
/// is an error: this version has no client for a self-hosted server.
async fn auto_update_signatures(trust: &Arc<DataDirTrust>) -> Result<bool> {
    // An untrusted data directory is never updated (audit N2), and its
    // config.json is not read. The update writes only below the trusted
    // directory the daemon's decision judged (audit M1).
    let Some(data_dir) = trust.trusted_dir().map(Path::to_path_buf) else {
        tracing::debug!("data directory not trusted; daemon auto-update skipped");
        return Ok(false);
    };
    if let Some(url) = super::update::configured_server_url(trust) {
        anyhow::bail!("{}", super::update::self_hosted_refusal(&url));
    }

    let client = super::update::build_client()?;
    let remote = super::update::latest_commit(&client).await?;
    if super::update::read_local_commit(&data_dir).as_deref() == Some(remote.sha.as_str()) {
        tracing::debug!(commit = %remote.sha, "signatures are up to date");
        return Ok(false);
    }
    let tarball = super::update::download_commit(&client, &remote.sha).await?;

    // The signature database through the gate (design 16.4), and the
    // install, off the async workers.
    let trust = Arc::clone(trust);
    let sha = remote.sha.clone();
    let installed = tokio::task::spawn_blocking(move || -> Result<super::update::Installed> {
        let db = match prx_sd_core::open_signature_db(&trust).context("failed to open signature database")? {
            prx_sd_core::SignatureDbOpen::Opened(db) => db,
            prx_sd_core::SignatureDbOpen::NotUsed { detail, .. } => {
                anyhow::bail!("{}", super::signature_db_refusal(&trust, "update", detail))
            }
        };
        super::install_modes::repair(&data_dir);
        let installed = super::update::install_tarball(&tarball, &sha, &data_dir, &db);
        // Also after a partial install: the archive's modes must not reach
        // the loader (audit MF-1).
        super::install_modes::repair(&data_dir);
        installed
    })
    .await
    .context("signature install task failed")??;

    tracing::info!(
        commit = %remote.sha,
        yara_files = ?installed.yara_files,
        ioc_files = ?installed.ioc_files,
        hashes_imported = installed.hashes.map_or(0, |h| h.imported),
        rejected_entries = installed.rejected_entries,
        "signatures updated"
    );
    Ok(true)
}

/// Quarantine a detected threat (P002 batch 1e design 2.5).
///
/// A refused or failed add leaves the file where it is and nothing falls back
/// to another method: the refusal is logged at `warn` with the path, the
/// threat and the refusal class (other failures at `error`), and the threat
/// is recorded in the audit log with a failed `Quarantined` action, so alert
/// history shows "detected, not quarantined". Returns the add report, or the
/// text recorded for the failure.
pub(super) fn quarantine_and_audit(
    path: &Path,
    threat_name: &str,
    threat_level: &str,
    detection_type: &str,
    data_dir: &Path,
    options: prx_sd_quarantine::AddOptions,
) -> std::result::Result<prx_sd_quarantine::AddReport, String> {
    let outcome = prx_sd_quarantine::Quarantine::new(data_dir.join("quarantine"))
        .context("failed to open quarantine vault")
        .and_then(|q| q.add(path, threat_name, options));
    match outcome {
        Ok(report) => {
            tracing::info!(path = ?path, id = %report.id, threat = threat_name, "threat quarantined");
            if report.other_links > 0 {
                tracing::warn!(
                    path = ?path,
                    other_links = report.other_links,
                    "quarantined one name of a file that has other names; its content is still on disk under them"
                );
            }
            Ok(report)
        }
        Err(e) => {
            let (text, refusal) = super::quarantine_failure(&e);
            if let Some(kind) = refusal {
                tracing::warn!(
                    path = ?path,
                    threat = threat_name,
                    refusal = kind,
                    "quarantine refused; file left in place"
                );
            } else {
                tracing::error!(
                    path = ?path,
                    threat = threat_name,
                    error = %text,
                    "failed to quarantine threat; file left in place"
                );
            }
            let failed = prx_sd_remediation::RemediationResult::failure(
                prx_sd_remediation::RemediationAction::Quarantined {
                    quarantine_id: String::new(),
                },
                text.clone(),
            );
            let record = prx_sd_remediation::ThreatAuditRecord::new(
                path,
                threat_name,
                threat_level,
                detection_type,
                vec![failed],
            );
            let logged = prx_sd_remediation::audit::AuditLogger::new(data_dir.join("audit"))
                .and_then(|logger| logger.log(&record));
            if let Err(e) = logged {
                tracing::error!(error = %format!("{e:#}"), "failed to write audit record of a refused quarantine");
            }
            Err(text)
        }
    }
}

/// How the background vault migration of the service ended, for its log
/// line (P010 C2-F).
#[derive(Debug, Clone, PartialEq, Eq)]
enum MigrationLog {
    /// The run looked at every entry (or was cancelled at shutdown).
    Finished {
        migrated: usize,
        kept: usize,
        cancelled: bool,
    },
    /// The vault lock is unavailable on the vault's file system: a
    /// background run does not migrate without it.
    LockUnavailable,
    /// The service does not own the vault: only its owner migrates it.
    NotOwner(String),
    /// The run failed before or between entries.
    Failed(String),
}

impl MigrationLog {
    fn of(result: &Result<prx_sd_quarantine::MigrateReport>) -> Self {
        match result {
            Ok(report) if report.lock_unavailable => Self::LockUnavailable,
            Ok(report) => Self::Finished {
                migrated: report.migrated(),
                kept: report.kept(),
                cancelled: report.cancelled,
            },
            Err(e) if e.downcast_ref::<prx_sd_quarantine::MigrateDenied>().is_some() => {
                Self::NotOwner(format!("{e:#}"))
            }
            Err(e) => Self::Failed(format!("{e:#}")),
        }
    }

    fn emit(&self, vault_dir: &Path) {
        match self {
            Self::Finished {
                migrated,
                kept,
                cancelled,
            } => tracing::info!(
                vault = ?vault_dir,
                migrated,
                kept,
                cancelled,
                "background quarantine vault migration finished"
            ),
            Self::LockUnavailable => tracing::warn!(
                vault = ?vault_dir,
                "background quarantine vault migration not run: the vault's file system offers no lock; run `sd quarantine migrate`"
            ),
            Self::NotOwner(text) => {
                tracing::info!(vault = ?vault_dir, "background quarantine vault migration skipped: {text}");
            }
            Self::Failed(text) => {
                tracing::error!(vault = ?vault_dir, "background quarantine vault migration failed: {text}");
            }
        }
    }
}

/// Reseal the entries of earlier versions in the vault at `vault_dir` as a
/// background run ([`prx_sd_quarantine::MigrateOptions::background`]): one
/// entry at a time under the vault lock, not at all without a lock, and
/// only when this process owns the vault. Each entry is logged; `cancel`
/// ends the run between two entries. Blocking: run it off the event loop.
fn background_vault_migration(vault_dir: &Path, cancel: &AtomicBool) -> MigrationLog {
    let result = prx_sd_quarantine::Quarantine::new(vault_dir.to_path_buf())
        .context("failed to open quarantine vault")
        .and_then(|vault| {
            vault.migrate_observed(prx_sd_quarantine::MigrateOptions::background(), cancel, &mut |p| {
                tracing::info!(
                    id = %p.id,
                    done = p.done,
                    total = p.total,
                    outcome = ?p.outcome,
                    "background quarantine vault migration"
                );
            })
        });
    let log = MigrationLog::of(&result);
    log.emit(vault_dir);
    log
}

/// Sets the flag when dropped: ends the background migration when the
/// service's run ends.
struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Start the background vault migration of the trusted data directory's
/// vault on a blocking thread; none without a trusted data directory. The
/// returned guard cancels it when dropped.
fn spawn_vault_migration(trust: &DataDirTrust) -> Option<CancelOnDrop> {
    let vault_dir = trust.trusted_dir()?.join("quarantine");
    let cancel = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&cancel);
    tokio::task::spawn_blocking(move || background_vault_migration(&vault_dir, &flag));
    Some(CancelOnDrop(cancel))
}

pub async fn run(
    data_dir: &Path,
    paths: Vec<PathBuf>,
    update_interval_hours: u32,
    ebpf_enabled: bool,
    ebpf_fail_open: bool,
    ebpf_policy: Option<PathBuf>,
) -> Result<()> {
    // Silence unused-variable warnings when ebpf feature is not compiled in.
    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    let _ = &ebpf_policy;

    // Validate scheduling parameters before opening state or writing PID files (B-14 / U2).
    let update_interval = validate_update_hours(update_interval_hours)?;

    // One trust decision for the whole run (P008 batch 2 design 5.5, audit
    // M1): the PID file, the engine, the vault, the updates and the
    // auto-quarantine all use the directory it judged.
    let trust = super::decide_data_dir(data_dir);

    // 1. Write PID file, only into a trusted data directory: as root, a
    // write through an untrusted one could land anywhere.
    let pid_file = pid_file_path(&trust);
    if let Some(path) = &pid_file {
        write_pid_file(path)?;
    } else {
        tracing::warn!("data directory not trusted for this user: PID file not written");
    }

    println!(
        "{} Sylvode SD daemon starting (PID {})",
        ">>>".cyan().bold(),
        std::process::id()
    );

    // 2. Initialize scan engine.
    let config = build_config(&trust);
    let mut engine = ScanEngine::new(config).context("failed to initialise scan engine")?;
    super::write_yara_summary(&engine);
    warn_hash_db(&engine, true);

    println!("{} Scan engine initialized", ">>>".green().bold());

    // 2a. Open the quarantine vault once (design 2.7): a failure is logged and
    // the daemon keeps running so detection continues.
    super::check_vault_at_start(&trust);

    // 2b. Optionally start eBPF runtime.
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    let ebpf_handle = if ebpf_enabled {
        match start_ebpf_sidecar(ebpf_policy.as_deref(), &trust).await {
            Ok(handle) => {
                println!("{} eBPF runtime attached", ">>>".green().bold());
                Some(handle)
            }
            Err(e) => {
                if ebpf_fail_open {
                    tracing::warn!("eBPF failed to start ({e:#}), continuing without it");
                    println!("  {} eBPF unavailable: {e:#}", "WARNING:".yellow().bold());
                    None
                } else {
                    return Err(e.context("eBPF required but failed to start (use --ebpf-fail-open to degrade)"));
                }
            }
        }
    } else {
        None
    };

    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    if ebpf_enabled {
        let msg = "eBPF requested but not compiled in (need --features ebpf on Linux)";
        if ebpf_fail_open {
            println!("  {} {msg}", "WARNING:".yellow().bold());
        } else {
            anyhow::bail!("{msg}");
        }
    }

    // 3. Start file system watcher.
    let (watcher, mut rx, source) = realtime::watch_with_notify(&paths)?;
    for p in &paths {
        println!("  {} {}", "Watching:".green(), p.display());
    }

    // 3a. Status socket of the root service, now that the watcher is up
    // (P002 batch 4g): root only. The guard stamps the heartbeat from the
    // loop below and ends the daemon when the watcher dies (4g-F1); the eBPF
    // sidecar is watched as well, fatal only without --ebpf-fail-open.
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    let sidecar = ebpf_handle
        .as_ref()
        .map(|handle| ("ebpf", handle.pipeline.liveness(), !ebpf_fail_open));
    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    let sidecar = None;
    // Listen for the stop signals before the service starts and announces
    // itself, so a signal sent on the announcement takes the shutdown path
    // (and the PID file is removed).
    let shutdown = super::realtime::shutdown_signal();
    tokio::pin!(shutdown);
    let mut guard = ServiceGuard::start(
        &trust,
        realtime::watched_count(&paths),
        prx_sd_sdk::BeaconBackend::Notify,
        // No authorisation of program starts: detection only (A29b C6).
        realtime::detect_only_no_auth_source(),
        // `sd daemon` runs no default protection (B0 runs in `sd monitor`).
        prx_sd_sdk::B0Cell::off(),
        source,
        pid_file.clone(),
        sidecar,
    )
    .await
    .inspect_err(|_| {
        if let Some(path) = &pid_file {
            remove_pid_file(path);
        }
    })?;

    // 3b. Background migration of vault entries of earlier versions (P010
    // C2-F), now that the service is up: under the vault lock, skipped
    // without one or when the vault is not this process's; ended at
    // shutdown.
    let _migration = spawn_vault_migration(&trust);

    // 4. Spawn signature update task.
    let update_trust = Arc::clone(&trust);
    let (update_tx, mut update_rx) = tokio::sync::mpsc::channel::<bool>(1);

    tokio::spawn(async move {
        let mut interval = tokio::time::interval(update_interval);
        // Skip the first immediate tick (signatures were just loaded).
        interval.tick().await;

        loop {
            interval.tick().await;
            tracing::info!("checking for signature updates...");
            match auto_update_signatures(&update_trust).await {
                Ok(updated) => {
                    if updated {
                        // Notify the main loop to reload.
                        let _ = update_tx.send(true).await;
                        send_notification(
                            "Sylvode SD: Signatures Updated",
                            "Malware signatures have been updated to the latest version.",
                        );
                    }
                }
                Err(e) => {
                    tracing::error!(error = %e, "signature auto-update failed");
                }
            }
        }
    });

    // Read auto-quarantine policy from config.
    let auto_quarantine = !engine.report_only() && {
        super::read_config_json(&trust)
            .and_then(|val| {
                val.get("quarantine")
                    .and_then(|q| q.get("auto_quarantine"))
                    .and_then(serde_json::Value::as_bool)
            })
            .unwrap_or(false)
    };

    println!(
        "\n{} Daemon active (update every {}h, auto-quarantine: {}). Press {} to stop.\n",
        ">>>".green().bold(),
        update_interval_hours,
        if auto_quarantine { "on" } else { "off" },
        "Ctrl+C".bold()
    );

    // Ransomware behaviour detector (stateful, tracks per-PID sliding windows).
    let mut ransomware_detector = RansomwareDetector::new(RansomwareConfig::default());
    // Protected directory enforcer (blocks unauthorised writes to sensitive paths).
    let protected_dirs = ProtectedDirsEnforcer::new(ProtectedDirsConfig::default());

    // Quarantine and audit records go only into the trusted directory the
    // decision judged; without one there is no auto-quarantine.
    let action_dir = trust.trusted_dir().map(Path::to_path_buf);
    let auto_quarantine = auto_quarantine && action_dir.is_some();
    let action_dir = action_dir.unwrap_or_default();

    // 5. Main event loop.
    let mut updates_open = true;
    loop {
        tokio::select! {
            step = guard.next(&mut rx) => {
                let event = match step {
                    Step::Event(event) => event,
                    Step::Tick => continue,
                    Step::Failed(reason) => realtime::exit_on_source_failure(guard, reason),
                };
                let dominated = matches!(
                    event.kind,
                    notify::EventKind::Create(_)
                    | notify::EventKind::Modify(_)
                    | notify::EventKind::Access(notify::event::AccessKind::Close(
                        notify::event::AccessMode::Write,
                    ))
                );

                if !dominated {
                    continue;
                }

                // ── Ransomware + protected-dirs checks ──────────────
                let file_events = notify_to_file_events(&event);
                for fe in &file_events {
                    // 1. Ransomware behaviour analysis.
                    match ransomware_detector.on_file_event(fe) {
                        RansomwareVerdict::RansomwareDetected { pid, ref process_name, ref reason } => {
                            tracing::error!(
                                pid,
                                process = %process_name,
                                reason = %reason,
                                "ransomware behaviour detected"
                            );
                            send_notification(
                                "Sylvode SD: RANSOMWARE DETECTED",
                                &format!("{process_name} (PID {pid}) - {reason}"),
                            );
                        }
                        RansomwareVerdict::Suspicious { pid, ref process_name, ref reason, score } => {
                            tracing::warn!(
                                pid,
                                process = %process_name,
                                score,
                                reason = %reason,
                                "suspicious ransomware-like activity"
                            );
                        }
                        RansomwareVerdict::Clean => {}
                    }

                    // 2. Protected directory enforcement.
                    if let Some(pid) = fe.pid()
                        && let ProtectionVerdict::Blocked { ref path, pid: blocked_pid, ref process_name, ref reason } = protected_dirs.check_access(fe.path(), pid)
                    {
                        tracing::warn!(
                            pid = blocked_pid,
                            process = %process_name,
                            path = %path.display(),
                            reason = %reason,
                            "protected directory violation"
                        );
                        send_notification(
                            "Sylvode SD: Protected Directory Violation",
                            &format!("{} (PID {}) tried to modify {}", process_name, blocked_pid, path.display()),
                        );
                    }
                }

                for file_path in &event.paths {
                    if !file_path.is_file() {
                        continue;
                    }

                    guard.hold(realtime::SCAN_HOLD);
                    match engine.scan_file(file_path).await {
                        Ok(result) => {
                            if result.is_threat() {
                                let threat_name = result
                                    .threat_name
                                    .as_deref()
                                    .unwrap_or("Unknown Threat");

                                let level_label = match result.threat_level {
                                    ThreatLevel::Suspicious => "Suspicious",
                                    ThreatLevel::Malicious => "Malicious",
                                    ThreatLevel::Clean => "Clean",
                                };

                                tracing::warn!(
                                    path = %file_path.display(),
                                    level = level_label,
                                    threat = threat_name,
                                    "threat detected"
                                );

                                // Send desktop notification.
                                send_notification(
                                    &format!("Sylvode SD: {level_label} File Detected"),
                                    &format!("{}: {}", file_path.display(), threat_name),
                                );

                                // Auto-quarantine if policy says so and the result permits it,
                                // under a lease renewed for it (P010 L1 audit F7).
                                guard.with_action_lease(|| {
                                    auto_quarantine_if_permitted(
                                        auto_quarantine,
                                        &result,
                                        file_path,
                                        threat_name,
                                        &action_dir,
                                        engine.config().max_file_size,
                                    );
                                });
                            }
                        }
                        Err(e) => {
                            tracing::debug!(
                                path = %file_path.display(),
                                error = %e,
                                "failed to scan file event"
                            );
                        }
                    }
                }
            }
            update = update_rx.recv(), if updates_open => {
                if update.is_some() {
                    tracing::info!("reloading engine signatures after update");
                    guard.hold(realtime::RELOAD_HOLD);
                    let now = chrono::Utc::now();
                    let ledger_path = action_dir.join("reload-ledger.json");
                    let receipt_path = action_dir.join("update-receipt.json");
                    let mut ledger = if action_dir.as_os_str().is_empty() {
                        prx_sd_updater::ReloadLedger::default()
                    } else {
                        prx_sd_updater::ReloadLedger::load(&ledger_path).unwrap_or_default()
                    };
                    let disk_gen = if action_dir.as_os_str().is_empty() {
                        None
                    } else {
                        std::fs::read_to_string(action_dir.join("signatures").join("commit_sha"))
                            .ok()
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                    };
                    if let Some(ref gen_id) = disk_gen {
                        let _ = ledger.detect_external_install(gen_id);
                    }
                    ledger.register_consumer(prx_sd_updater::ConsumerKind::Daemon, None);
                    let attempt = ledger.begin_reload_attempt(prx_sd_updater::ConsumerKind::Daemon, now);
                    let update_id = ledger.current_update_id.clone();

                    if let Err(e) = engine.reload_signatures() {
                        tracing::error!(error = %e, "failed to reload signatures");
                        if let Some((ref gen_id, attempt_id)) = attempt {
                            let _ = ledger.ack_failed_for(
                                prx_sd_updater::ConsumerKind::Daemon,
                                gen_id,
                                Some(attempt_id),
                                update_id.as_deref(),
                                e.to_string(),
                                chrono::Utc::now(),
                            );
                        } else {
                            ledger.ack_failed(prx_sd_updater::ConsumerKind::Daemon, e.to_string(), chrono::Utc::now());
                        }
                        if !action_dir.as_os_str().is_empty() {
                            let _ = ledger.save_atomic(&ledger_path);
                        }
                    } else {
                        warn_hash_db(&engine, false);
                        super::write_yara_summary(&engine);
                        let done_at = chrono::Utc::now();
                        if let Some((ref gen_id, attempt_id)) = attempt {
                            let _ = ledger.ack_loaded_for(
                                prx_sd_updater::ConsumerKind::Daemon,
                                gen_id,
                                Some(attempt_id),
                                update_id.as_deref(),
                                done_at,
                            );
                            if !action_dir.as_os_str().is_empty() {
                                let _ = ledger.save_atomic(&ledger_path);
                                if let Some(loaded_receipt) = prx_sd_updater::UpdatePipelineReceipt::from_engine_loaded(
                                    gen_id,
                                    None,
                                    &ledger,
                                    done_at,
                                ) {
                                    let _ = loaded_receipt.save_atomic(&receipt_path);
                                }
                            }
                        }
                    }
                } else {
                    // The update task ended (it only ends by panicking).
                    updates_open = false;
                    tracing::error!("signature update task ended; automatic updates stop until the daemon restarts");
                }
            }
            () = &mut shutdown => {
                println!("\n{} Shutting down daemon...", ">>>".yellow().bold());
                break;
            }
        }
    }

    // 6. Graceful shutdown.
    drop(guard);
    drop(watcher);

    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    if let Some(mut handle) = ebpf_handle {
        handle.pipeline.stop();
        println!("{} eBPF pipeline detached", ">>>".green().bold());
    }

    if let Some(path) = &pid_file {
        remove_pid_file(path);
    }
    println!("{} Daemon stopped.", ">>>".green().bold());
    Ok(())
}

/// eBPF sidecar that runs alongside the daemon's file watcher.
#[cfg(all(target_os = "linux", feature = "ebpf"))]
struct EbpfHandle {
    pipeline: prx_sd_realtime::ebpf::EbpfPipeline,
}

/// Start the eBPF pipeline in a background tokio task that logs events +
/// alerts, once its programs are attached (P002 batch 4g-F1).
#[cfg(all(target_os = "linux", feature = "ebpf"))]
async fn start_ebpf_sidecar(policy_path: Option<&Path>, trust: &Arc<DataDirTrust>) -> Result<EbpfHandle> {
    use prx_sd_realtime::ebpf;

    ebpf::loader::check_capabilities().context("eBPF capability check failed")?;

    let (pipeline, mut rx) = if let Some(path) = policy_path {
        let engine = ebpf::PolicyEngine::load_from_file(path)
            .with_context(|| format!("failed to load eBPF policy: {}", path.display()))?;
        tracing::info!(
            rules = engine.rule_count(),
            path = %path.display(),
            "loaded eBPF policy"
        );

        let executor = std::sync::Arc::new(SdActionExecutor::new(trust)?);
        let config = ebpf::PolicyConfig {
            engine,
            executor: executor as std::sync::Arc<dyn ebpf::ActionExecutor>,
            dispatcher_config: ebpf::DispatcherConfig::default(),
        };

        ebpf::EbpfPipeline::start_with_policy(8192, config).context("failed to start eBPF pipeline with policy")?
    } else {
        ebpf::EbpfPipeline::start(8192).context("failed to start eBPF pipeline")?
    };
    if let Err(e) = realtime::wait_source_ready(&pipeline.liveness(), realtime::SOURCE_READY_TIMEOUT).await {
        realtime::drop_detached(pipeline);
        return Err(e);
    }

    // Spawn an async task to consume pipeline output and log it.
    tokio::spawn(async move {
        while let Some(output) = rx.recv().await {
            match output {
                ebpf::PipelineOutput::Event(event) => {
                    tracing::info!(target: "ebpf", "{event}");
                }
                ebpf::PipelineOutput::Alert(alert) => {
                    tracing::warn!(target: "ebpf_alert", "{alert}");
                    send_notification(&format!("Sylvode SD: {} Alert", alert.severity), &alert.description);
                }
                ebpf::PipelineOutput::Policy(policy_match) => {
                    tracing::warn!(target: "ebpf_policy", "{policy_match}");
                    send_notification(
                        &format!("Sylvode SD: Policy Match ({})", policy_match.severity),
                        &policy_match.description,
                    );
                }
            }
        }
        tracing::debug!("eBPF pipeline receiver closed");
    });

    Ok(EbpfHandle { pipeline })
}

/// Create a shared [`ActionExecutor`] for `sd monitor` in eBPF pipeline
/// policy mode. Its engine is the monitor's scan engine, so the notes T1 to
/// T3 about its hash database are printed here, once (design 16.5, audit
/// F-3); the daemon builds its executor itself and logs D1 and D2 instead.
#[cfg(all(target_os = "linux", feature = "ebpf"))]
pub fn create_sd_executor(
    trust: &Arc<DataDirTrust>,
) -> Result<std::sync::Arc<dyn prx_sd_realtime::ebpf::ActionExecutor>> {
    let executor = SdActionExecutor::new(trust)?;
    super::print_hash_db_notes(&executor.scan_engine);
    Ok(std::sync::Arc::new(executor))
}

/// Concrete [`ActionExecutor`] for the `sd` CLI that uses the real scan
/// engine. Kill and quarantine requests are reported, not executed.
#[cfg(all(target_os = "linux", feature = "ebpf"))]
struct SdActionExecutor {
    scan_engine: prx_sd_core::ScanEngine,
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
impl SdActionExecutor {
    fn new(trust: &Arc<DataDirTrust>) -> Result<Self> {
        let config = build_config(trust);
        let scan_engine =
            prx_sd_core::ScanEngine::new(config).context("failed to create eBPF action executor scan engine")?;
        Ok(Self { scan_engine })
    }
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
#[async_trait::async_trait]
impl prx_sd_realtime::ebpf::ActionExecutor for SdActionExecutor {
    async fn scan_file(&self, path: &Path) -> anyhow::Result<prx_sd_realtime::ebpf::ActionResult> {
        let result = self.scan_engine.scan_file(path).await?;
        let success = !result.is_threat();
        let detail = if result.is_threat() {
            format!(
                "THREAT: {} ({})",
                result.threat_name.as_deref().unwrap_or("Unknown"),
                result.threat_level,
            )
        } else {
            "clean".to_string()
        };

        Ok(prx_sd_realtime::ebpf::ActionResult {
            action: prx_sd_realtime::ebpf::PolicyAction::TriggerFileScan,
            target: path.to_string_lossy().into_owned(),
            success,
            detail,
        })
    }

    async fn scan_memory(&self, pid: u32) -> anyhow::Result<prx_sd_realtime::ebpf::ActionResult> {
        // Memory scanning requires direct YaraEngine/SignatureDatabase access
        // which is not yet exposed. Planned for Sprint D.
        tracing::info!(pid, "memory scan requested (not yet implemented, logging only)");
        Ok(prx_sd_realtime::ebpf::ActionResult {
            action: prx_sd_realtime::ebpf::PolicyAction::TriggerMemoryScan,
            target: pid.to_string(),
            success: false,
            detail: "memory scan not yet implemented (planned for Sprint D)".to_string(),
        })
    }

    /// Not executed (P010 decision L0-D1): a policy match carries no scan
    /// verdict, and a bare PID can be reused by another process. Reported
    /// only; the dispatcher does not call this either.
    async fn kill_process(&self, pid: u32) -> anyhow::Result<prx_sd_realtime::ebpf::ActionResult> {
        tracing::warn!(pid, "{}", prx_sd_realtime::ebpf::AUTOMATIC_ACTION_DISABLED);
        Ok(prx_sd_realtime::ebpf::not_executed(
            prx_sd_realtime::ebpf::PolicyAction::KillProcess,
            pid.to_string(),
        ))
    }

    /// Not executed (P010 decision L0-D1): the policy matched a path, not a
    /// scan verdict. Reported only; the dispatcher does not call this either.
    async fn quarantine_path(
        &self,
        path: &Path,
        threat_name: &str,
    ) -> anyhow::Result<prx_sd_realtime::ebpf::ActionResult> {
        tracing::warn!(path = ?path, rule = threat_name, "{}", prx_sd_realtime::ebpf::AUTOMATIC_ACTION_DISABLED);
        Ok(prx_sd_realtime::ebpf::not_executed(
            prx_sd_realtime::ebpf::PolicyAction::QuarantinePath,
            path.to_string_lossy().into_owned(),
        ))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use prx_sd_core::{Detection, DetectionType, LevelSource, ScanResult, Severity, ThreatLevel};

    #[test]
    fn daemon_lines_d1_at_start_and_d2_at_every_failed_check() {
        // Design 16.5 and 16.7.
        use prx_sd_core::{HashDbOffReason, HashDbState, SignatureDbProblem};
        let untrusted = HashDbState::NotUsed {
            reason: HashDbOffReason::DataDirUntrusted,
        };
        assert_eq!(
            daemon_hash_db_line(untrusted, None, true).as_deref(),
            Some(
                "data directory not trusted for this user: the daemon uses only the built-in rules and hashes, reads \
                 no config.json and takes no automatic action"
            )
        );
        assert_eq!(daemon_hash_db_line(untrusted, None, false), None, "D1 once, at start");
        let db = HashDbState::NotUsed {
            reason: HashDbOffReason::DatabaseUntrusted,
        };
        let detail = Some(("data.mdb", SignatureDbProblem::ForeignOwner { owner: 501 }));
        for at_start in [true, false] {
            assert_eq!(
                daemon_hash_db_line(db, detail, at_start).as_deref(),
                Some(
                    "signature database not opened: signatures/data.mdb belongs to uid 501; using the built-in hashes"
                )
            );
        }
        assert_eq!(daemon_hash_db_line(HashDbState::Used, None, true), None);
    }

    /// The PID file lies in the directory the trust decision judged, not
    /// below the given path, and there is none for an untrusted data
    /// directory (P008 batch 2b, audit M1).
    /// A copy of the v1 vault fixture of `prx-sd-quarantine` (written before
    /// P010 C2: the EICAR test file and an inert text file) at `vault`.
    #[cfg(unix)]
    fn plant_v1_vault(vault: &Path) {
        use std::os::unix::fs::PermissionsExt as _;

        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../quarantine/tests/fixtures/vault-v1");
        let private =
            |path: &Path, mode| std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        std::fs::create_dir_all(vault.join("meta")).unwrap();
        private(vault, 0o700);
        private(&vault.join("meta"), 0o700);
        std::fs::copy(fixture.join("key.bin"), vault.join(".key")).unwrap();
        private(&vault.join(".key"), 0o600);
        for id in [
            "ba72f6a4-cf2d-4a24-883f-774944d16c38",
            "c8a03a22-9971-4cba-883e-f2bed91cfedc",
        ] {
            for name in [format!("{id}.enc"), format!("meta/{id}.json")] {
                std::fs::copy(fixture.join(&name), vault.join(&name)).unwrap();
                private(&vault.join(&name), 0o600);
            }
        }
    }

    /// The service's background run reseals the entries of a vault written
    /// before P010 C2 (C2-F).
    #[cfg(unix)]
    #[test]
    fn background_vault_migration_reseals_an_earlier_vault() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path().canonicalize().unwrap().join("quarantine");
        plant_v1_vault(&vault);
        let log = background_vault_migration(&vault, &AtomicBool::new(false));
        assert_eq!(
            log,
            MigrationLog::Finished {
                migrated: 2,
                kept: 0,
                cancelled: false
            }
        );
        let stats = prx_sd_quarantine::Quarantine::new(vault).unwrap().stats().unwrap();
        assert_eq!((stats.count, stats.legacy_entries), (2, 0));
    }

    /// A cancelled run (the service stopping) migrates nothing more.
    #[cfg(unix)]
    #[test]
    fn background_vault_migration_ends_when_cancelled() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = tmp.path().canonicalize().unwrap().join("quarantine");
        plant_v1_vault(&vault);
        let log = background_vault_migration(&vault, &AtomicBool::new(true));
        assert_eq!(
            log,
            MigrationLog::Finished {
                migrated: 0,
                kept: 0,
                cancelled: true
            }
        );
        let stats = prx_sd_quarantine::Quarantine::new(vault).unwrap().stats().unwrap();
        assert_eq!(stats.legacy_entries, 2);
    }

    /// The service logs a vault it does not own as skipped, a background
    /// run without a lock as not run, and other failures as errors.
    #[test]
    fn migration_log_classifies_owner_lock_and_failure() {
        let denied: Result<prx_sd_quarantine::MigrateReport> =
            Err(anyhow::Error::new(prx_sd_quarantine::MigrateDenied::NotOwner {
                path: PathBuf::from("/home/u/.prx-sd/quarantine"),
                owner: 1000,
                euid: 0,
            }));
        assert!(
            matches!(MigrationLog::of(&denied), MigrationLog::NotOwner(text) if text.contains("only the vault's owner (uid 1000,") && text.contains("runs as uid 0"))
        );
        let mut no_lock = prx_sd_quarantine::MigrateReport::default();
        no_lock.lock_unavailable = true;
        assert_eq!(MigrationLog::of(&Ok(no_lock)), MigrationLog::LockUnavailable);
        let failed: Result<prx_sd_quarantine::MigrateReport> = Err(anyhow::anyhow!("failed to list vault"));
        assert!(matches!(MigrationLog::of(&failed), MigrationLog::Failed(text) if text == "failed to list vault"));
    }

    /// The guard ends the background run when the service's run ends.
    #[test]
    fn cancel_on_drop_sets_the_flag() {
        let flag = Arc::new(AtomicBool::new(false));
        drop(CancelOnDrop(Arc::clone(&flag)));
        assert!(flag.load(Ordering::SeqCst));
    }

    #[cfg(unix)]
    #[test]
    fn pid_file_only_in_the_judged_trusted_directory() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let data = root.join("data");
        std::fs::create_dir(&data).unwrap();
        std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).unwrap();
        let given = root.join("given");
        symlink(&data, &given).unwrap();
        let trust = super::super::decide_data_dir(&given);
        assert_eq!(pid_file_path(&trust), Some(data.join("prx-sd.pid")));

        let open = root.join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(pid_file_path(&super::super::decide_data_dir(&open)), None);
    }

    /// eBPF policy actions do not execute: a live process survives a
    /// `kill_process` request and a file stays in place on `quarantine_path`
    /// (P010 decision L0-D1).
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    #[tokio::test]
    async fn ebpf_policy_kill_and_quarantine_do_not_execute() {
        use prx_sd_realtime::ebpf::{AUTOMATIC_ACTION_DISABLED, PolicyAction};

        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("signatures")).unwrap();
        std::fs::create_dir_all(dir.path().join("yara")).unwrap();
        let executor = create_sd_executor(&super::super::decide_data_dir(dir.path())).unwrap();

        let mut child = std::process::Command::new("sleep").arg("30").spawn().unwrap();
        let result = executor.kill_process(child.id()).await.unwrap();
        assert_eq!(result.action, PolicyAction::KillProcess);
        assert!(!result.success);
        assert_eq!(result.detail, AUTOMATIC_ACTION_DISABLED);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(child.try_wait().unwrap().is_none(), "the process was killed");
        child.kill().unwrap();
        child.wait().unwrap();

        let file = dir.path().join("matched.bin");
        std::fs::write(&file, b"inert test content").unwrap();
        let result = executor.quarantine_path(&file, "rule").await.unwrap();
        assert_eq!(result.action, PolicyAction::QuarantinePath);
        assert!(!result.success);
        assert_eq!(result.detail, AUTOMATIC_ACTION_DISABLED);
        assert_eq!(std::fs::read(&file).unwrap(), b"inert test content");
        assert!(!dir.path().join("quarantine").exists());
    }

    /// The default scan size limit (`ScanConfig::default().max_file_size`).
    const LIMIT: u64 = 100 * 1024 * 1024;

    #[test]
    fn daemon_auto_quarantine_acts_only_where_the_gate_permits() {
        let dir = tempfile::tempdir().unwrap();
        let info = Detection::new(DetectionType::YaraRule, Severity::Info, LevelSource::RuleSeverity, "P");
        let cases = [
            ("info.bin", ScanResult::clean("/x", 0).with_detection(info), true, true),
            (
                "suspicious.bin",
                ScanResult::detected("/x", ThreatLevel::Suspicious, DetectionType::YaraRule, "S", vec![], 0),
                true,
                true,
            ),
            (
                "malicious_policy_off.bin",
                ScanResult::detected("/x", ThreatLevel::Malicious, DetectionType::YaraRule, "M", vec![], 0),
                false,
                true,
            ),
            (
                "malicious.bin",
                ScanResult::detected("/x", ThreatLevel::Malicious, DetectionType::YaraRule, "M", vec![], 0),
                true,
                false,
            ),
        ];
        for (name, result, policy, stays) in cases {
            let path = dir.path().join(name);
            std::fs::write(&path, b"inert test content").unwrap();
            let tried = auto_quarantine_if_permitted(policy, &result, &path, "T", dir.path(), LIMIT);
            assert_eq!(tried, !stays, "{name}");
            assert_eq!(path.exists(), stays, "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn refused_quarantine_is_audited_as_failed_action() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.bin");
        std::fs::write(&target, b"inert test content").unwrap();
        let link = dir.path().join("link.bin");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let result = ScanResult::detected(&link, ThreatLevel::Malicious, DetectionType::YaraRule, "M", vec![], 0);

        assert!(auto_quarantine_if_permitted(
            true,
            &result,
            &link,
            "Test.Refused",
            dir.path(),
            LIMIT
        ));
        // The file is left in place.
        assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read(&target).unwrap(), b"inert test content");

        // One audit record: the threat with a failed Quarantined action.
        let audit = dir.path().join("audit");
        let files: Vec<_> = std::fs::read_dir(&audit).unwrap().map(|e| e.unwrap().path()).collect();
        let [file] = files.as_slice() else {
            panic!("expected one audit file: {files:?}");
        };
        let text = std::fs::read_to_string(file).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let [json] = lines.as_slice() else {
            panic!("expected one audit record: {lines:?}");
        };
        let record: prx_sd_remediation::ThreatAuditRecord = serde_json::from_str(json).unwrap();
        assert_eq!(record.file_path, link.to_string_lossy());
        assert_eq!(record.threat_name, "Test.Refused");
        assert_eq!(record.threat_level, "malicious");
        let [action] = record.actions_taken.as_slice() else {
            panic!("expected one action: {:?}", record.actions_taken);
        };
        assert!(matches!(
            action.action,
            prx_sd_remediation::RemediationAction::Quarantined { .. }
        ));
        assert!(!action.success);
        let error = action.error.clone().unwrap_or_default();
        assert!(
            error.starts_with("not quarantined: symbolic link not followed"),
            "{error}"
        );
    }

    #[test]
    fn successful_auto_quarantine_writes_no_audit_failure() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("m.bin");
        std::fs::write(&path, b"inert test content").unwrap();
        let result = ScanResult::detected(&path, ThreatLevel::Malicious, DetectionType::YaraRule, "M", vec![], 0);
        assert!(auto_quarantine_if_permitted(
            true,
            &result,
            &path,
            "T",
            dir.path(),
            LIMIT
        ));
        assert!(!path.exists());
        assert!(!dir.path().join("audit").exists());
    }

    /// One audit record expected in `data_dir`; its single action.
    fn only_audited_action(data_dir: &Path) -> prx_sd_remediation::RemediationResult {
        let audit = data_dir.join("audit");
        let files: Vec<_> = std::fs::read_dir(&audit).unwrap().map(|e| e.unwrap().path()).collect();
        let [file] = files.as_slice() else {
            panic!("expected one audit file: {files:?}");
        };
        let text = std::fs::read_to_string(file).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let [json] = lines.as_slice() else {
            panic!("expected one audit record: {lines:?}");
        };
        let record: prx_sd_remediation::ThreatAuditRecord = serde_json::from_str(json).unwrap();
        let [action] = record.actions_taken.as_slice() else {
            panic!("expected one action: {:?}", record.actions_taken);
        };
        action.clone()
    }

    #[test]
    fn daemon_audit_names_detection_beside_self_match() {
        // Audit MF-2: the record carries the independent detection, never
        // the capped self-match. The add is refused (size limit), so the
        // file stays and one record is written.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("poly.txt");
        std::fs::write(&path, b"inert content longer than the scan limit").unwrap();
        let mut capped = Detection::new(
            DetectionType::YaraRule,
            Severity::Medium,
            LevelSource::RuleSeverity,
            "Self_Rule",
        );
        capped.capped = true;
        capped.self_match = true;
        let independent = Detection::new(
            DetectionType::Hash,
            Severity::High,
            LevelSource::HashMatch,
            "Payload.Hash",
        );
        let mut result = ScanResult::detected(
            &path,
            ThreatLevel::Malicious,
            DetectionType::YaraRule,
            "Self_Rule",
            vec![],
            0,
        )
        .with_detection(capped)
        .with_detection(independent);
        result.signature_source = true;
        assert!(auto_quarantine_if_permitted(
            true,
            &result,
            &path,
            "Self_Rule",
            dir.path(),
            10
        ));
        let audit = dir.path().join("audit");
        let file = std::fs::read_dir(&audit).unwrap().next().unwrap().unwrap().path();
        let text = std::fs::read_to_string(file).unwrap();
        let record: prx_sd_remediation::ThreatAuditRecord = serde_json::from_str(text.trim_end()).unwrap();
        assert_eq!(record.threat_name, "Payload.Hash");
        assert_eq!(record.detection_type, "Hash");
        assert_eq!(record.threat_level, "malicious");
    }

    #[test]
    fn daemon_auto_quarantine_passes_scan_size_limit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("grown.bin");
        std::fs::write(&path, b"inert content longer than the scan limit").unwrap();
        let result = ScanResult::detected(&path, ThreatLevel::Malicious, DetectionType::YaraRule, "M", vec![], 0);
        // The scan configuration's max_file_size is below the file's size.
        assert!(auto_quarantine_if_permitted(true, &result, &path, "T", dir.path(), 10));
        assert!(path.exists(), "left in place");
        let action = only_audited_action(dir.path());
        assert!(!action.success);
        let error = action.error.unwrap_or_default();
        assert!(error.contains("larger than this add accepts"), "{error}");
        assert!(error.contains("at most 10)"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn daemon_auto_quarantine_passes_scan_stamp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("m.bin");
        std::fs::write(&path, b"inert test content").unwrap();
        let mut result = ScanResult::detected(&path, ThreatLevel::Malicious, DetectionType::YaraRule, "M", vec![], 0);
        result.file_stamp = prx_sd_core::FileStamp::of(&std::fs::metadata(&path).unwrap());
        std::fs::write(&path, b"rewritten after the scan").unwrap();
        assert!(auto_quarantine_if_permitted(
            true,
            &result,
            &path,
            "T",
            dir.path(),
            LIMIT
        ));
        assert_eq!(std::fs::read(&path).unwrap(), b"rewritten after the scan");
        let error = only_audited_action(dir.path()).error.unwrap_or_default();
        assert!(error.contains("is not the one that was scanned"), "{error}");
    }
}
