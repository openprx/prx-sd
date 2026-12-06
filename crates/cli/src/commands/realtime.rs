use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use colored::Colorize;
use tokio::signal;

use prx_sd_core::{FileStamp, ScanConfig, ScanEngine, ThreatLevel};
use prx_sd_realtime::event::FileEvent;
use prx_sd_realtime::protected_dirs::{ProtectedDirsConfig, ProtectedDirsEnforcer, ProtectionVerdict};
use prx_sd_realtime::ransomware::{RansomwareConfig, RansomwareDetector, RansomwareVerdict};

use notify::{RecursiveMode, Watcher};
use prx_sd_safefs::ops::{self, Expect};
use prx_sd_sdk::{BeaconBackend, BeaconInfo, Heartbeat, ServiceBeacon};

use crate::MonitorBackend;

/// Interval at which an idle event loop still stamps its heartbeat (P002
/// batch 4g); the status socket reports a heartbeat older than 30 s as
/// stalled.
pub(super) const HEARTBEAT_TICK: std::time::Duration = std::time::Duration::from_secs(10);

/// Resolves on Ctrl+C or SIGINT, and on Unix also on SIGTERM (the signal a
/// service manager stops a service with), so that both take the same
/// shutdown path: the status socket is removed and the PID file deleted.
/// Create it once, before the event loop, so no signal between two loop
/// iterations is missed.
pub(super) async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal as unix_signal};
        match unix_signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    _ = signal::ctrl_c() => {}
                    _ = terminate.recv() => {}
                }
                return;
            }
            Err(e) => tracing::warn!(error = %e, "cannot listen for SIGTERM; only Ctrl+C stops the monitor"),
        }
    }
    if let Err(e) = signal::ctrl_c().await {
        tracing::error!(error = %e, "cannot listen for Ctrl+C");
        std::future::pending::<()>().await;
    }
}

/// Start the status socket of the root service (P002 batch 4g), once the
/// monitor watches. Binds nothing unless the effective uid is 0; a failure is
/// logged and protection continues without it. The caller stamps the
/// returned heartbeat from its event loop and drops the beacon on shutdown,
/// which removes the socket.
pub(super) async fn start_beacon(
    data_dir: &Path,
    watching: usize,
    backend: BeaconBackend,
) -> (Heartbeat, Option<ServiceBeacon>) {
    let heartbeat = Heartbeat::new();
    let watching = u32::try_from(watching).unwrap_or(u32::MAX);
    let beacon = ServiceBeacon::start(BeaconInfo::new(data_dir, watching, backend), heartbeat.clone()).await;
    (heartbeat, beacon)
}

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
                // notify rename events carry two paths (from, to).  When
                // both are present we emit a Rename; otherwise treat as a
                // plain Modify so the ransomware detector still sees it.
                if let (Some(from), Some(to)) = (event.paths.first(), event.paths.get(1)) {
                    if p == from {
                        return vec![FileEvent::Rename {
                            from: from.clone(),
                            to: to.clone(),
                            pid: 0,
                        }];
                    }
                    // Second path of the rename pair – already handled.
                    return out;
                }
                FileEvent::Modify { path: p.clone() }
            }
            notify::EventKind::Modify(_) => FileEvent::Modify { path: p.clone() },
            notify::EventKind::Access(notify::event::AccessKind::Close(notify::event::AccessMode::Write)) => {
                FileEvent::CloseWrite { path: p.clone() }
            }
            notify::EventKind::Remove(_) => FileEvent::Delete { path: p.clone() },
            _ => continue,
        };
        out.push(fe);
    }
    out
}

/// Create a `ScanConfig` for the real-time monitor, with the YARA level
/// overrides of `config.json`.
fn build_config(data_dir: &Path) -> ScanConfig {
    let mut config = ScanConfig::default()
        .with_signatures_dir(data_dir.join("signatures"))
        .with_yara_rules_dir(data_dir.join("yara"))
        .with_quarantine_dir(data_dir.join("quarantine"));
    super::apply_yara_levels(&mut config, super::read_config_json(data_dir).as_ref());
    config
}

/// What `--block` did with one detected file.
#[derive(Debug, Clone, PartialEq, Eq)]
enum BlockOutcome {
    /// Removed; how many other names of the file remain (`None` where link
    /// counts are not available).
    Removed { other_links: Option<u64> },
    /// Not removed: the file changed while it was scanned, so there is no
    /// identity to bind the delete to (Unix).
    #[cfg(unix)]
    NoIdentity,
    /// Not removed: refused or failed, with the reason as shown to the user
    /// (never a link target, design 14.4).
    NotRemoved(String),
}

/// Remove the detected file for `--block` (P002 batch 1e design 14.2 items 4
/// and 5, 14.3, 14.6): the path is made absolute against the physical working
/// directory and removed only while it still carries `stamp`, the identity of
/// the scanned file. On Unix a missing stamp refuses; a symbolic link at the
/// path is never followed.
fn block_file(path: &Path, stamp: Option<FileStamp>) -> BlockOutcome {
    #[cfg(unix)]
    let Some(stamp) = stamp else {
        return BlockOutcome::NoIdentity;
    };
    #[cfg(unix)]
    let expect = Expect::Stamp(stamp);
    // No stamp exists on this platform (path fallback, unhardened, design 2.8).
    #[cfg(not(unix))]
    let expect = stamp.map_or(Expect::AnyRegularFile, Expect::Stamp);
    match ops::make_absolute(path).and_then(|absolute| ops::remove_regular_file(&absolute, expect)) {
        Ok(removed) => BlockOutcome::Removed {
            other_links: removed.other_links,
        },
        Err(e) => BlockOutcome::NotRemoved(e.to_string()),
    }
}

/// `--block` on the notify path: remove `path` when block mode is on and the
/// result permits an automatic action, only if it is still the file that was
/// scanned ([`block_file`]). Returns whether it tried.
fn block_if_permitted(block_mode: bool, result: &prx_sd_core::ScanResult, path: &Path) -> bool {
    if !(block_mode && result.permits_automatic_action()) {
        return false;
    }
    // Best-effort removal -- true blocking requires fanotify.
    match block_file(path, result.file_stamp) {
        BlockOutcome::Removed { other_links } => {
            println!("  {} removed {}", "BLOCKED:".red().bold(), path.display());
            if let Some(n) = other_links.filter(|&n| n > 0) {
                if let Some(note) = super::other_links_note(n) {
                    println!("    {} {note}", "note:".yellow());
                }
                tracing::warn!(
                    path = ?path,
                    other_links = n,
                    "removed one name of a file that has other names; its content is still on disk under them"
                );
            }
        }
        #[cfg(unix)]
        BlockOutcome::NoIdentity => {
            let reason = "no identity for the scanned file (it changed while it was scanned); not removed";
            println!("  {} {}: {reason}", "NOT BLOCKED:".yellow().bold(), path.display());
            tracing::warn!(path = ?path, "--block: {reason}");
        }
        BlockOutcome::NotRemoved(reason) => {
            println!("  {} {}: {reason}", "NOT BLOCKED:".yellow().bold(), path.display());
            tracing::warn!(path = ?path, error = %reason, "--block: could not remove malicious file");
        }
    }
    true
}

pub async fn run(
    paths: Vec<PathBuf>,
    block_mode: bool,
    daemon: bool,
    backend: MonitorBackend,
    ebpf_policy: Option<PathBuf>,
    data_dir: &Path,
) -> Result<()> {
    // Silence unused-variable warnings when ebpf feature is not compiled in.
    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    let _ = &ebpf_policy;

    // Open the quarantine vault once (P002 batch 1e design 2.7): a failure is
    // logged with the path and the reason, and monitoring continues.
    super::check_vault_at_start(data_dir);

    // ── eBPF backend (Linux only) ─────────────────────────────────────
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    if matches!(backend, MonitorBackend::Ebpf | MonitorBackend::Auto) {
        if let Some(result) = try_ebpf_monitor(&backend, ebpf_policy.as_deref(), data_dir).await {
            return result;
        }
        // Auto mode: eBPF unavailable, fall through to fanotify backend.
    }

    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    if matches!(backend, MonitorBackend::Ebpf) {
        anyhow::bail!(
            "eBPF backend not available. Compile with --features ebpf on Linux, \
             or use --backend auto"
        );
    }

    // ── fanotify backend (Linux only, pre-execution blocking) ─────────
    #[cfg(target_os = "linux")]
    if matches!(backend, MonitorBackend::Fanotify | MonitorBackend::Auto) {
        match try_fanotify_monitor(&paths, block_mode, data_dir).await {
            Ok(()) => return Ok(()),
            Err(e) => {
                if matches!(backend, MonitorBackend::Fanotify) {
                    return Err(e.context("fanotify backend failed (requires CAP_SYS_ADMIN)"));
                }
                tracing::info!("fanotify unavailable ({e:#}), falling back to notify backend");
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    if matches!(backend, MonitorBackend::Fanotify) {
        anyhow::bail!("fanotify backend is only available on Linux");
    }

    // Warn when block mode falls through to notify (best-effort only).
    if block_mode {
        tracing::warn!(
            "--block in notify backend is best-effort (post-hoc deletion). \
             True pre-execution blocking requires fanotify or eBPF."
        );
    }

    // ── notify backend (default / fallback) ───────────────────────────
    let config = build_config(data_dir);
    let engine = ScanEngine::new(config).context("failed to initialise scan engine")?;

    println!(
        "{} Starting real-time monitor on {} path(s)",
        ">>>".cyan().bold(),
        paths.len()
    );
    for p in &paths {
        println!("  {} {}", "Watching:".green(), p.display());
    }

    if block_mode {
        println!(
            "  {} blocking mode enabled (requires root + fanotify on Linux)",
            "Mode:".yellow().bold()
        );
    }

    if daemon {
        println!(
            "  {} running in foreground (daemon fork not implemented)",
            "Note:".yellow()
        );
    }

    // Use the notify-based cross-platform watcher.
    // The prx-sd-realtime crate is a placeholder, so we use `notify` directly.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<notify::Event>(4096);

    let mut watcher =
        notify::recommended_watcher(
            move |res: std::result::Result<notify::Event, notify::Error>| match res {
                Ok(event) => {
                    let _ = tx.blocking_send(event);
                }
                Err(e) => {
                    tracing::error!("watcher error: {e}");
                }
            },
        )
        .context("failed to create file system watcher")?;

    for p in &paths {
        watcher
            .watch(p, RecursiveMode::Recursive)
            .with_context(|| format!("failed to watch: {}", p.display()))?;
    }

    // Ransomware behaviour detector (stateful, tracks per-PID sliding windows).
    let mut ransomware_detector = RansomwareDetector::new(RansomwareConfig::default());
    // Protected directory enforcer (blocks unauthorised writes to sensitive paths).
    let protected_dirs = ProtectedDirsEnforcer::new(ProtectedDirsConfig::default());

    let (heartbeat, beacon) = start_beacon(data_dir, paths.len(), BeaconBackend::Notify).await;
    let mut heartbeat_tick = tokio::time::interval(HEARTBEAT_TICK);
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    println!(
        "\n{} Monitoring active. Press {} to stop.\n",
        ">>>".green().bold(),
        "Ctrl+C".bold()
    );

    // Event processing loop.
    loop {
        heartbeat.stamp();
        tokio::select! {
            Some(event) = rx.recv() => {
                // Only scan on file creation, modification, or close-write.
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
                            println!(
                                "  {} {} (PID {}) - {}",
                                "RANSOMWARE DETECTED:".red().bold(),
                                process_name,
                                pid,
                                reason,
                            );
                            tracing::error!(
                                pid,
                                process = %process_name,
                                reason = %reason,
                                "ransomware behaviour detected"
                            );
                        }
                        RansomwareVerdict::Suspicious { pid, ref process_name, ref reason, score } => {
                            println!(
                                "  {} {} (PID {}) score={} - {}",
                                "SUSPICIOUS ACTIVITY:".yellow().bold(),
                                process_name,
                                pid,
                                score,
                                reason,
                            );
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
                        println!(
                            "  {} {} (PID {}) tried to modify {}",
                            "PROTECTED DIR VIOLATION:".red().bold(),
                            process_name,
                            blocked_pid,
                            path.display(),
                        );
                        tracing::warn!(
                            pid = blocked_pid,
                            process = %process_name,
                            path = %path.display(),
                            reason = %reason,
                            "protected directory violation"
                        );
                    }
                }

                for file_path in &event.paths {
                    if !file_path.is_file() {
                        continue;
                    }

                    let kind_label = match event.kind {
                        notify::EventKind::Create(_) => "CREATE",
                        notify::EventKind::Modify(_) => "MODIFY",
                        _ => "WRITE",
                    };

                    match engine.scan_file(file_path).await {
                        Ok(result) => {
                            let level_str = match result.threat_level {
                                ThreatLevel::Clean => format!("{}", "CLEAN".green()),
                                ThreatLevel::Suspicious => format!("{}", "SUSPICIOUS".yellow().bold()),
                                ThreatLevel::Malicious => format!("{}", "MALICIOUS".red().bold()),
                            };

                            let threat_info = result
                                .threat_name
                                .as_deref()
                                .map_or_default(|n| format!(" ({n})"));

                            println!(
                                "[{}] {} {} → {}{}",
                                kind_label.dimmed(),
                                chrono::Local::now().format("%H:%M:%S"),
                                file_path.display(),
                                level_str,
                                threat_info,
                            );

                            // In block mode, remove files whose result permits it.
                            block_if_permitted(block_mode, &result, file_path);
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
            _ = heartbeat_tick.tick() => {}
            () = &mut shutdown => {
                println!("\n{} Shutting down monitor...", ">>>".yellow().bold());
                break;
            }
        }
    }

    drop(beacon);
    drop(watcher);
    println!("{} Monitor stopped.", ">>>".green().bold());
    Ok(())
}

/// Try to start the fanotify-based monitor with pre-execution blocking support.
///
/// Returns `Ok(())` if fanotify started and ran until Ctrl+C.
/// Returns `Err` if fanotify is unavailable (no `CAP_SYS_ADMIN`, etc.).
#[cfg(target_os = "linux")]
async fn try_fanotify_monitor(paths: &[PathBuf], block_mode: bool, data_dir: &Path) -> Result<()> {
    use prx_sd_realtime::linux::FanotifyMonitor;
    use prx_sd_realtime::monitor::FileSystemMonitor;

    let config = build_config(data_dir);
    let engine = ScanEngine::new(config).context("failed to initialise scan engine")?;

    // When block_mode is enabled, set up a hash checker for pre-execution blocking.
    let mut monitor = if block_mode {
        let sigs_db = prx_sd_signatures::SignatureDatabase::open(&data_dir.join("signatures"))
            .context("failed to open signature database for fanotify blocking")?;
        let checker: prx_sd_realtime::linux::HashChecker = std::sync::Arc::new(move |hash: &[u8]| {
            match sigs_db.sha256_lookup_raw(hash) {
                Ok(Some(_)) => true,
                Ok(None) => false,
                Err(e) => {
                    // Fail-open: DB errors allow execution to proceed.
                    // This prevents a DB outage from blocking all file access.
                    tracing::warn!("signature DB lookup failed, defaulting to allow: {e:#}");
                    false
                }
            }
        });
        FanotifyMonitor::with_hash_checker(4096, checker)
    } else {
        FanotifyMonitor::new(4096)
    };

    monitor.start(paths).await.context("failed to start fanotify monitor")?;

    println!(
        "{} fanotify monitor started on {} path(s) (block={})",
        ">>>".green().bold(),
        paths.len(),
        block_mode,
    );
    for p in paths {
        println!("  {} {}", "Watching:".green(), p.display());
    }

    println!(
        "\n{} Monitoring active. Press {} to stop.\n",
        ">>>".green().bold(),
        "Ctrl+C".bold()
    );

    let (heartbeat, beacon) = start_beacon(data_dir, paths.len(), BeaconBackend::Fanotify).await;
    let mut heartbeat_tick = tokio::time::interval(HEARTBEAT_TICK);
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    // Drain events from the fanotify receiver.
    let rx = monitor.event_receiver_mut();
    loop {
        heartbeat.stamp();
        tokio::select! {
            Some(event) = rx.recv() => {
                // For fanotify, blocking is handled inside the kernel event loop.
                // Here we just log the events for visibility.
                let file_path = event.path();
                if file_path.is_file() {
                    match engine.scan_file(file_path).await {
                        Ok(result) => {
                            let level_str = match result.threat_level {
                                ThreatLevel::Clean => format!("{}", "CLEAN".green()),
                                ThreatLevel::Suspicious => {
                                    format!("{}", "SUSPICIOUS".yellow().bold())
                                }
                                ThreatLevel::Malicious => {
                                    format!("{}", "MALICIOUS".red().bold())
                                }
                            };
                            let threat_info = result
                                .threat_name
                                .as_deref()
                                .map_or_default(|n| format!(" ({n})"));
                            println!(
                                "[FANOTIFY] {} {} → {}{}",
                                chrono::Local::now().format("%H:%M:%S"),
                                file_path.display(),
                                level_str,
                                threat_info,
                            );
                        }
                        Err(e) => {
                            tracing::debug!(
                                path = %file_path.display(),
                                error = %e,
                                "failed to scan fanotify event"
                            );
                        }
                    }
                }
            }
            _ = heartbeat_tick.tick() => {}
            () = &mut shutdown => {
                println!("\n{} Shutting down fanotify monitor...", ">>>".yellow().bold());
                break;
            }
        }
    }

    drop(beacon);
    monitor.stop().await.ok();
    println!("{} fanotify monitor stopped.", ">>>".green().bold());
    Ok(())
}

/// Try to start the eBPF event monitor. Returns `Some(Result)` if eBPF was
/// explicitly requested or successfully started; `None` if auto-detect should
/// fall through to the notify backend.
#[cfg(all(target_os = "linux", feature = "ebpf"))]
async fn try_ebpf_monitor(backend: &MonitorBackend, policy_path: Option<&Path>, data_dir: &Path) -> Option<Result<()>> {
    use prx_sd_realtime::ebpf;

    // Capability pre-check.
    if let Err(e) = ebpf::loader::check_capabilities() {
        if matches!(backend, MonitorBackend::Ebpf) {
            return Some(Err(e.context("eBPF capability check failed")));
        }
        tracing::info!("eBPF unavailable ({e:#}), falling back to notify backend");
        return None;
    }

    let pipeline_result = if let Some(path) = policy_path {
        let engine = match ebpf::PolicyEngine::load_from_file(path) {
            Ok(e) => e,
            Err(e) => {
                return Some(Err(e.context(format!("failed to load eBPF policy: {}", path.display()))));
            }
        };

        println!(
            "  {} loaded {} rules from {}",
            "Policy:".cyan().bold(),
            engine.rule_count(),
            path.display(),
        );

        let executor: std::sync::Arc<dyn ebpf::ActionExecutor> = match super::daemon::create_sd_executor(data_dir) {
            Ok(e) => e,
            Err(e) => {
                return Some(Err(e.context("failed to create action executor")));
            }
        };

        let config = ebpf::PolicyConfig {
            engine,
            executor,
            dispatcher_config: ebpf::DispatcherConfig::default(),
        };

        ebpf::EbpfPipeline::start_with_policy(8192, config)
    } else {
        ebpf::EbpfPipeline::start(8192)
    };

    let (mut pipeline, mut rx) = match pipeline_result {
        Ok(pair) => pair,
        Err(e) => {
            if matches!(backend, MonitorBackend::Ebpf) {
                return Some(Err(e.context("failed to start eBPF pipeline")));
            }
            tracing::info!("eBPF start failed ({e:#}), falling back to notify backend");
            return None;
        }
    };

    println!(
        "{} eBPF pipeline started — streaming events + correlation (Ctrl+C to stop)",
        ">>>".green().bold()
    );

    // The eBPF pipeline watches the whole system, not a list of paths.
    let (heartbeat, beacon) = start_beacon(data_dir, 0, BeaconBackend::Ebpf).await;
    let mut heartbeat_tick = tokio::time::interval(HEARTBEAT_TICK);
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    // Stream events + alerts until Ctrl+C.
    let result: Result<()> = async {
        loop {
            heartbeat.stamp();
            tokio::select! {
                Some(output) = rx.recv() => {
                    match &output {
                        ebpf::PipelineOutput::Event(event) => {
                            println!(
                                "[{}] {}",
                                chrono::Local::now().format("%H:%M:%S"),
                                event,
                            );
                        }
                        ebpf::PipelineOutput::Alert(alert) => {
                            println!(
                                "[{}] {}",
                                chrono::Local::now().format("%H:%M:%S"),
                                format!("{alert}").red().bold(),
                            );
                        }
                        ebpf::PipelineOutput::Policy(policy_match) => {
                            println!(
                                "[{}] {}",
                                chrono::Local::now().format("%H:%M:%S"),
                                format!("{policy_match}").yellow().bold(),
                            );
                        }
                    }
                }
                _ = heartbeat_tick.tick() => {}
                () = &mut shutdown => {
                    println!("\n{} Shutting down eBPF monitor...", ">>>".yellow().bold());
                    break;
                }
            }
        }

        drop(beacon);
        let snap = pipeline.metrics().snapshot();
        println!();
        println!("{snap}");
        pipeline.stop();
        println!("{} eBPF monitor stopped.", ">>>".green().bold());
        Ok(())
    }
    .await;

    Some(result)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use prx_sd_core::{Detection, DetectionType, LevelSource, ScanResult, Severity, ThreatLevel};

    #[test]
    fn monitor_block_removes_only_where_the_gate_permits() {
        let dir = tempfile::tempdir().unwrap();
        let info = Detection::new(DetectionType::YaraRule, Severity::Info, LevelSource::RuleSeverity, "P");
        let malicious = || ScanResult::detected("/x", ThreatLevel::Malicious, DetectionType::YaraRule, "M", vec![], 0);
        let cases = [
            ("info.bin", ScanResult::clean("/x", 0).with_detection(info), true, true),
            (
                "suspicious.bin",
                ScanResult::detected("/x", ThreatLevel::Suspicious, DetectionType::YaraRule, "S", vec![], 0),
                true,
                true,
            ),
            ("malicious_block_off.bin", malicious(), false, true),
            ("malicious.bin", malicious(), true, false),
        ];
        for (name, mut result, block, stays) in cases {
            let path = dir.path().join(name);
            std::fs::write(&path, b"inert test content").unwrap();
            result.file_stamp = stamp_of(&path);
            assert_eq!(block_if_permitted(block, &result, &path), !stays, "{name}");
            assert_eq!(path.exists(), stays, "{name}");
        }
    }

    fn stamp_of(path: &Path) -> Option<FileStamp> {
        FileStamp::of(&std::fs::metadata(path).unwrap())
    }

    #[cfg(unix)]
    #[test]
    fn block_file_refuses_without_stamp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("detected.bin");
        std::fs::write(&path, b"inert test content").unwrap();
        assert_eq!(block_file(&path, None), BlockOutcome::NoIdentity);
        assert!(path.exists());
        // Through the gate as well: tried, the file stays.
        let result = ScanResult::detected(&path, ThreatLevel::Malicious, DetectionType::YaraRule, "M", vec![], 0);
        assert!(block_if_permitted(true, &result, &path));
        assert!(path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn block_file_refuses_replaced_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("detected.bin");
        std::fs::write(&path, b"inert test content").unwrap();
        let stamp = stamp_of(&path);
        let saved = dir.path().join("saved.tmp");
        std::fs::write(&saved, b"clean data saved after the scan").unwrap();
        std::fs::rename(&saved, &path).unwrap();
        match block_file(&path, stamp) {
            BlockOutcome::NotRemoved(reason) => {
                assert!(reason.contains("is not the one that was scanned"), "{reason}");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(std::fs::read(&path).unwrap(), b"clean data saved after the scan");
    }

    #[test]
    fn block_file_with_matching_stamp_removes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("detected.bin");
        std::fs::write(&path, b"inert test content").unwrap();
        let outcome = block_file(&path, stamp_of(&path));
        assert!(matches!(outcome, BlockOutcome::Removed { .. }), "{outcome:?}");
        #[cfg(unix)]
        assert_eq!(outcome, BlockOutcome::Removed { other_links: Some(0) });
        assert!(!path.exists());
    }

    /// A run that is not root binds no status socket, and still gets a
    /// fresh heartbeat to stamp (P002 batch 4g).
    #[cfg(unix)]
    #[tokio::test]
    async fn start_beacon_binds_nothing_without_root() {
        let dir = tempfile::tempdir().unwrap();
        let sdk = prx_sd_sdk::Sdk::open(prx_sd_sdk::SdkOptions::new(dir.path())).unwrap();
        if sdk.privilege() == prx_sd_sdk::Privilege::Root {
            // As root the beacon binds the system socket: covered by the
            // root container test of the SDK.
            return;
        }
        let (heartbeat, beacon) = start_beacon(dir.path(), 1, BeaconBackend::Notify).await;
        assert!(beacon.is_none());
        heartbeat.stamp();
    }

    #[test]
    fn notify_events_map_to_file_events() {
        use notify::EventKind;
        use notify::event::{AccessKind, AccessMode, CreateKind, ModifyKind, RemoveKind, RenameMode};
        let ev = |kind, paths: &[&str]| {
            let mut e = notify::Event::new(kind);
            for p in paths {
                e = e.add_path(std::path::PathBuf::from(p));
            }
            e
        };
        let created = notify_to_file_events(&ev(EventKind::Create(CreateKind::File), &["/a"]));
        assert!(matches!(created.as_slice(), [FileEvent::Create { .. }]));
        let modified = notify_to_file_events(&ev(EventKind::Modify(ModifyKind::Any), &["/a"]));
        assert!(matches!(modified.as_slice(), [FileEvent::Modify { .. }]));
        let renamed = notify_to_file_events(&ev(
            EventKind::Modify(ModifyKind::Name(RenameMode::Both)),
            &["/f", "/t"],
        ));
        assert!(matches!(renamed.as_slice(), [FileEvent::Rename { from, to, .. }]
            if from == &std::path::PathBuf::from("/f") && to == &std::path::PathBuf::from("/t")));
        let renamed_from = notify_to_file_events(&ev(EventKind::Modify(ModifyKind::Name(RenameMode::From)), &["/f"]));
        assert!(matches!(renamed_from.as_slice(), [FileEvent::Modify { .. }]));
        let removed = notify_to_file_events(&ev(EventKind::Remove(RemoveKind::File), &["/a"]));
        assert!(matches!(removed.as_slice(), [FileEvent::Delete { .. }]));
        let closed = notify_to_file_events(&ev(EventKind::Access(AccessKind::Close(AccessMode::Write)), &["/a"]));
        assert!(matches!(closed.as_slice(), [FileEvent::CloseWrite { .. }]));
    }
}
