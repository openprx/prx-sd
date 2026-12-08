use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{Context, Result};
use colored::Colorize;

use prx_sd_core::{DataDirTrust, ScanConfig, ScanEngine, ScanResult, WalkPlan};

use crate::output;

/// Maximum number of retries when waiting for a device to be mounted.
const MOUNT_RETRIES: u32 = 3;
/// Delay between mount-check retries.
const MOUNT_RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(1);

/// Build a `ScanConfig` rooted in the data directory `trust` judged;
/// `config.json` is read only when it is trusted (P008 batch 2 design 5.5).
fn build_config(trust: &Arc<DataDirTrust>) -> ScanConfig {
    let mut config = super::data_dir_config(trust);

    // Load the VT API key and YARA level overrides from config.json if present.
    let doc = super::read_config_json(trust);
    if let Some(key) = doc.as_ref().and_then(|d| d.get("vt_api_key")).and_then(|v| v.as_str()) {
        config.vt_api_key = key.to_string();
    }
    super::apply_yara_levels(&mut config, doc.as_ref());
    super::apply_scan_timeout(&mut config, doc.as_ref());

    config
}

/// Parse mount table and return the mount point for the given device path.
///
/// - Linux: reads `/proc/mounts`
/// - macOS: reads `/etc/mtab` or output of `mount`
/// - Windows: not supported via this path (uses drive letters)
fn find_mount_point(device: &str) -> Option<PathBuf> {
    let mount_file = mount_table_path();
    let contents = std::fs::read_to_string(mount_file).ok()?;
    for line in contents.lines() {
        let mut parts = line.split_whitespace();
        let dev = parts.next()?;
        let mount = parts.next()?;
        if dev == device {
            return Some(PathBuf::from(mount));
        }
    }
    None
}

/// Platform-specific path to the mount table file.
const fn mount_table_path() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        "/proc/mounts"
    }
    #[cfg(target_os = "macos")]
    {
        "/etc/mtab"
    }
    // Windows and other platforms: no mount table file
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        ""
    }
}

/// Find all mounted USB/removable devices.
///
/// Platform heuristics:
/// - Linux: `/dev/sd*` mounted under `/media`, `/mnt`, `/run/media`
/// - macOS: `/dev/disk*` mounted under `/Volumes`
/// - Windows: stub (returns empty)
fn find_usb_mounts() -> Vec<(String, PathBuf)> {
    let mount_file = mount_table_path();
    let Ok(contents) = std::fs::read_to_string(mount_file) else {
        return Vec::new();
    };

    let mut mounts = Vec::new();
    for line in contents.lines() {
        let mut parts = line.split_whitespace();
        let Some(dev) = parts.next() else { continue };
        let Some(mount) = parts.next() else { continue };

        if is_removable_device(dev, mount) {
            mounts.push((dev.to_string(), PathBuf::from(mount)));
        }
    }

    mounts
}

/// Platform-specific heuristic to identify removable/USB devices.
fn is_removable_device(dev: &str, mount: &str) -> bool {
    #[cfg(target_os = "linux")]
    {
        let is_usb_device = dev.starts_with("/dev/sd");
        let is_removable_mount =
            mount.starts_with("/media") || mount.starts_with("/mnt") || mount.starts_with("/run/media");
        is_usb_device && is_removable_mount
    }
    #[cfg(target_os = "macos")]
    {
        let is_disk_device = dev.starts_with("/dev/disk");
        let is_volumes = mount.starts_with("/Volumes");
        // Skip the boot volume
        let is_not_root = mount != "/Volumes/Macintosh HD";
        is_disk_device && is_volumes && is_not_root
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (dev, mount);
        false
    }
}

/// Quarantine the scanned file of `result` using the AES-256-GCM encrypted
/// vault: only while the file at its path still carries the scan's stamp
/// (design 14.2 item 6), and at most `max_len` bytes, the scan
/// configuration's `max_file_size` (design 15.2 item 2). A refused add leaves
/// the file in place and is not retried with another method (design 2.5).
fn quarantine_file(
    result: &ScanResult,
    threat_name: &str,
    data_dir: &Path,
    max_len: u64,
) -> Result<prx_sd_quarantine::AddReport> {
    let path = result.path.as_path();
    let vault_dir = data_dir.join("quarantine");
    let quarantine = prx_sd_quarantine::Quarantine::new(vault_dir).context("failed to open quarantine vault")?;
    let options = prx_sd_quarantine::AddOptions::new()
        .expect_if(result.file_stamp)
        .max_len(max_len);
    let report = quarantine.add(path, threat_name, options)?;
    tracing::info!(id = %report.id, path = ?path, threat = threat_name, "file quarantined");
    Ok(report)
}

/// `--auto-quarantine`: quarantine the results that permit an automatic
/// action ([`ScanResult::permits_automatic_action`]) and return the paths
/// that were quarantined. `max_len` is the scan configuration's
/// `max_file_size`.
fn quarantine_permitted(results: &[ScanResult], data_dir: &Path, max_len: u64) -> Vec<PathBuf> {
    let threats: Vec<&ScanResult> = results.iter().filter(|r| r.permits_automatic_action()).collect();
    let mut quarantined = Vec::new();
    if threats.is_empty() {
        return quarantined;
    }
    println!(
        "\n{} quarantining {} malicious file(s)...",
        ">>>".yellow().bold(),
        threats.len()
    );
    for r in threats {
        let threat_name = r.threat_name.as_deref().unwrap_or("Unknown");
        match quarantine_file(r, threat_name, data_dir, max_len) {
            Ok(report) => {
                println!("  {} {}", "Quarantined:".red().bold(), r.path.display());
                if let Some(note) = super::other_links_note(report.other_links) {
                    println!("    {} {note}", "note:".yellow());
                }
                quarantined.push(r.path.clone());
            }
            Err(e) => {
                let (text, refusal) = super::quarantine_failure(&e);
                let label = if refusal.is_some() { "Refused:" } else { "Error:" };
                eprintln!("  {} {}: {text}", label.red().bold(), r.path.display());
            }
        }
    }
    quarantined
}

/// Scan a single mount point and return the scan results.
fn scan_mount(mount_path: &Path, engine: &ScanEngine) -> (Vec<ScanResult>, WalkPlan) {
    println!("\n{} scanning USB mount: {}", ">>>".cyan().bold(), mount_path.display());
    engine.scan_directory_counted(mount_path)
}

/// Add the skips of one walk to `total`.
const fn add_skips(total: &mut WalkPlan, walk: &WalkPlan) {
    total.skipped_default_exclusion += walk.skipped_default_exclusion;
    total.skipped_user_exclusion += walk.skipped_user_exclusion;
    total.skipped_too_large += walk.skipped_too_large;
}

/// Entry point for the `sd scan-usb` command.
///
/// When `device` is `Some`, we locate the mount point for that specific device
/// and scan it. When `device` is `None`, we discover all mounted USB devices
/// and scan each one.
pub async fn run(device: Option<&str>, auto_quarantine: bool, data_dir: &Path) -> Result<()> {
    // One trust decision (design 5.5, audit M1); everything below works on
    // the directory it judged.
    let trust = super::decide_data_dir(data_dir);
    super::refuse_automatic_actions_if_untrusted(&trust, auto_quarantine);
    let config = build_config(&trust);
    let engine = ScanEngine::new(config).context("failed to initialise scan engine")?;
    super::write_yara_summary(&engine);
    super::print_hash_db_notes(&engine);

    let mounts: Vec<(String, PathBuf)> = if let Some(dev) = device {
        // Try to find where the specified device is mounted, retrying a few
        // times since USB devices may take a moment to be automounted.
        let mut mount_point = find_mount_point(dev);
        if mount_point.is_none() {
            for attempt in 1..=MOUNT_RETRIES {
                println!(
                    "{} device {} not yet mounted, waiting... (attempt {}/{})",
                    "info:".cyan(),
                    dev,
                    attempt,
                    MOUNT_RETRIES,
                );
                tokio::time::sleep(MOUNT_RETRY_DELAY).await;
                mount_point = find_mount_point(dev);
                if mount_point.is_some() {
                    break;
                }
            }
        }

        if let Some(mp) = mount_point {
            vec![(dev.to_string(), mp)]
        } else {
            eprintln!(
                "{} device {} is not mounted after {} retries. Skipping.",
                "warning:".yellow().bold(),
                dev,
                MOUNT_RETRIES,
            );
            return Ok(());
        }
    } else {
        let usb_mounts = find_usb_mounts();
        if usb_mounts.is_empty() {
            println!("{} no mounted USB devices found.", "info:".cyan());
            return Ok(());
        }
        usb_mounts
    };

    println!(
        "{} PRX-SD USB scan: {} device(s) detected",
        ">>>".cyan().bold(),
        mounts.len(),
    );

    for (dev, mount) in &mounts {
        println!("  {} -> {}", dev, mount.display());
    }

    let start = Instant::now();
    let mut all_results: Vec<ScanResult> = Vec::new();
    // Skipped files are counted, never reported as clean (P008 batch 2
    // design 4.9).
    let mut skips = WalkPlan::default();

    for (_dev, mount) in &mounts {
        let (results, plan) = scan_mount(mount, &engine);
        add_skips(&mut skips, &plan);
        all_results.extend(results);
    }

    #[allow(clippy::cast_possible_truncation)] // Scan duration won't exceed u64::MAX ms.
    let elapsed_ms = start.elapsed().as_millis() as u64;

    // Print individual threats.
    for r in &all_results {
        if r.is_threat() {
            output::print_scan_result(r, true);
        }
    }

    println!();
    let totals = output::ScanTotals::new(&all_results, skips, 0, engine.exclusion_state())
        .with_hash_db(engine.hash_db_state(), engine.hash_db_detail());
    output::print_scan_summary(&all_results, &totals, elapsed_ms);

    // Auto-quarantine malicious files if requested.
    if auto_quarantine && let Some(work) = trust.trusted_dir() {
        quarantine_permitted(&all_results, work, engine.config().max_file_size);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use prx_sd_core::{Detection, DetectionType, LevelSource, Severity, ThreatLevel};

    /// The default scan size limit (`ScanConfig::default().max_file_size`).
    const LIMIT: u64 = 100 * 1024 * 1024;

    /// Three files on disk and their results: info-only (Clean), Suspicious,
    /// Malicious.
    fn three_results(dir: &Path) -> Vec<ScanResult> {
        let mk = |name: &str| {
            let p = dir.join(name);
            std::fs::write(&p, b"inert test content").unwrap();
            p
        };
        let info = Detection::new(DetectionType::YaraRule, Severity::Info, LevelSource::RuleSeverity, "P");
        vec![
            ScanResult::clean(mk("info.bin"), 0).with_detection(info),
            ScanResult::detected(
                mk("suspicious.bin"),
                ThreatLevel::Suspicious,
                DetectionType::YaraRule,
                "S",
                vec![],
                0,
            ),
            ScanResult::detected(
                mk("malicious.bin"),
                ThreatLevel::Malicious,
                DetectionType::YaraRule,
                "M",
                vec![],
                0,
            ),
        ]
    }

    #[test]
    fn scan_usb_auto_quarantine_quarantines_only_what_the_gate_permits() {
        let dir = tempfile::tempdir().unwrap();
        let results = three_results(dir.path());
        let done = quarantine_permitted(&results, dir.path(), LIMIT);
        assert_eq!(done, [dir.path().join("malicious.bin")]);
        assert!(dir.path().join("info.bin").exists());
        assert!(dir.path().join("suspicious.bin").exists());
        assert!(!dir.path().join("malicious.bin").exists());
    }

    /// One malicious result for a new file `name` holding `content`, with the
    /// stamp of the file as the scan saw it.
    fn stamped_result(dir: &Path, name: &str, content: &[u8]) -> ScanResult {
        let p = dir.join(name);
        std::fs::write(&p, content).unwrap();
        let mut r = ScanResult::detected(
            p.clone(),
            ThreatLevel::Malicious,
            DetectionType::YaraRule,
            "M",
            vec![],
            0,
        );
        r.file_stamp = prx_sd_core::FileStamp::of(&std::fs::symlink_metadata(&p).unwrap());
        r
    }

    // Stamps exist on Unix only (`FileStamp::of` is `None` elsewhere).
    #[cfg(unix)]
    #[test]
    fn scan_usb_auto_quarantine_refuses_file_rewritten_after_scan() {
        let dir = tempfile::tempdir().unwrap();
        let result = stamped_result(dir.path(), "m.bin", b"inert test content");
        assert!(result.file_stamp.is_some());
        // Rewritten after the scan: another length, so the stamp differs.
        std::fs::write(&result.path, b"rewritten after the scan, longer").unwrap();
        assert_eq!(
            quarantine_permitted(std::slice::from_ref(&result), dir.path(), LIMIT),
            Vec::<PathBuf>::new()
        );
        assert_eq!(
            std::fs::read(&result.path).unwrap(),
            b"rewritten after the scan, longer"
        );
        // Control: the same result for an unchanged file is quarantined.
        let unchanged = stamped_result(dir.path(), "u.bin", b"inert test content");
        assert_eq!(
            quarantine_permitted(std::slice::from_ref(&unchanged), dir.path(), LIMIT),
            std::slice::from_ref(&unchanged.path)
        );
        assert!(!unchanged.path.exists());
    }

    #[test]
    fn scan_usb_auto_quarantine_max_len_refuses_larger_file() {
        let dir = tempfile::tempdir().unwrap();
        let result = stamped_result(dir.path(), "big.bin", b"inert test content");
        assert_eq!(
            quarantine_permitted(std::slice::from_ref(&result), dir.path(), 10),
            Vec::<PathBuf>::new()
        );
        assert_eq!(std::fs::read(&result.path).unwrap(), b"inert test content");
        // Control: a limit of the file's size accepts it.
        assert_eq!(
            quarantine_permitted(std::slice::from_ref(&result), dir.path(), 18),
            [result.path]
        );
    }
}
