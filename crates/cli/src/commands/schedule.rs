//! Scheduled scan management — register/remove systemd timers or cron jobs.

use std::path::Path;

use anyhow::{Context, Result, bail};
use colored::Colorize;

/// Legacy Windows Task Scheduler name used prior to Sylvode SD branding (R4-07).
#[cfg(target_os = "windows")]
const LEGACY_WINDOWS_TASK_NAME: &str = "PRX-SD Scheduled Scan";
/// Current Windows Task Scheduler name.
#[cfg(target_os = "windows")]
const CURRENT_WINDOWS_TASK_NAME: &str = "Sylvode SD Scheduled Scan";

/// Platform-aware path validation for scheduled scans (R4-11).
///
/// - On Windows (`is_windows = true`), accepts native drive-rooted absolute paths
///   such as `C:\Data`, `D:\Docs`, paths with spaces, and non-ASCII directory names,
///   while rejecting shell metacharacters, control bytes, and `..` traversal segments.
/// - On Unix (`is_windows = false`), requires a `/`-rooted absolute path and rejects
///   backslashes, shell metacharacters, control bytes, and `..` traversal segments.
fn sanitize_path_for_os(path: &str, is_windows: bool) -> Result<&str> {
    if path.is_empty() {
        bail!("scan path cannot be empty");
    }
    let common_forbidden = [
        ';', '&', '|', '`', '$', '(', ')', '{', '}', '<', '>', '!', '\n', '\r', '\0', '\'', '"',
    ];
    for ch in common_forbidden {
        if path.contains(ch) {
            let display = match ch {
                '\n' => "\\n".to_string(),
                '\r' => "\\r".to_string(),
                '\0' => "\\0".to_string(),
                other => other.to_string(),
            };
            bail!("scan path contains forbidden character '{display}'. Use a clean absolute path.");
        }
    }

    if is_windows {
        let bytes = path.as_bytes();
        let has_drive_root = bytes.len() >= 3
            && bytes.first().is_some_and(u8::is_ascii_alphabetic)
            && bytes.get(1) == Some(&b':')
            && matches!(bytes.get(2), Some(b'\\' | b'/'));
        if !has_drive_root {
            bail!("Windows scan path must be a drive-rooted absolute path like C:\\Data");
        }
        if path.split(['\\', '/']).any(|seg| seg == "..") {
            bail!("scan path must not contain parent-directory '..' traversal segments");
        }
    } else {
        if path.contains('\\') {
            bail!("scan path contains forbidden character '\\'. Use a simple absolute path like /home.");
        }
        if !path.starts_with('/') {
            bail!("scan path must be an absolute path");
        }
        if path.split('/').any(|seg| seg == "..") {
            bail!("scan path must not contain parent-directory '..' traversal segments");
        }
    }
    Ok(path)
}

/// Sanitize a path for safe inclusion in shell commands and config files on the current OS.
fn sanitize_path(path: &str) -> Result<&str> {
    sanitize_path_for_os(path, cfg!(target_os = "windows"))
}

/// Check whether a Windows Task Scheduler command line belongs to Sylvode SD / PRX-SD (R4-07).
#[allow(dead_code)]
fn is_owned_windows_task_command(command_line: &str) -> bool {
    let lower = command_line.to_ascii_lowercase();
    (lower.contains("sd.exe") || lower.contains("prx-sd") || lower.contains("\\sd\"")) && lower.contains(" scan ")
}

/// Which scheduler backend to use.
#[derive(Debug, Clone, Copy)]
enum Backend {
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    SystemdTimer,
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    Cron,
    #[cfg(target_os = "macos")]
    Launchd,
    #[cfg(target_os = "windows")]
    TaskScheduler,
}

#[cfg(target_os = "windows")]
const fn detect_backend() -> Backend {
    Backend::TaskScheduler
}

#[cfg(target_os = "macos")]
const fn detect_backend() -> Backend {
    // macOS: prefer launchd (always available), fall back to cron
    Backend::Launchd
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn detect_backend() -> Backend {
    // Linux/Unix: prefer systemd if available, fall back to cron
    if std::process::Command::new("systemctl")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        Backend::SystemdTimer
    } else {
        Backend::Cron
    }
}

/// Convert a frequency string like "daily", "weekly", "hourly", or "4h" into
/// a systemd calendar expression and a cron expression.
fn parse_frequency(freq: &str) -> Result<(&'static str, &'static str)> {
    match freq.to_lowercase().as_str() {
        "hourly" | "1h" => Ok(("hourly", "0 * * * *")),
        "daily" | "24h" => Ok(("daily", "0 2 * * *")),
        "weekly" | "7d" => Ok(("weekly", "0 2 * * 0")),
        "4h" => Ok(("*-*-* 0/4:00:00", "0 */4 * * *")),
        "12h" => Ok(("*-*-* 0/12:00:00", "0 */12 * * *")),
        _ => bail!("unsupported frequency '{freq}'. Use: hourly, 4h, 12h, daily, weekly"),
    }
}

fn sd_binary_path() -> String {
    std::env::current_exe().map_or_else(|_| "sd".to_string(), |p| p.to_string_lossy().to_string())
}

// ─── systemd timer ──────────────────────────────────────────────────────────

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn systemd_unit_dir() -> std::path::PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_string());
    std::path::PathBuf::from(home).join(".config/systemd/user")
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn install_systemd_timer(scan_path: &str, frequency: &str, data_dir: &Path) -> Result<()> {
    let scan_path = sanitize_path(scan_path)?;
    let (calendar, _) = parse_frequency(frequency)?;
    let unit_dir = systemd_unit_dir();
    std::fs::create_dir_all(&unit_dir).context("failed to create systemd user unit directory")?;

    let sd_bin = sd_binary_path();
    let data_dir_str = data_dir.to_string_lossy();

    // Service unit.
    let service_content = format!(
        "[Unit]\n\
         Description=Sylvode SD scheduled scan of {scan_path}\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         ExecStart={sd_bin} --data-dir {data_dir_str} --log-level warn scan {scan_path} --recursive\n\
         Nice=19\n\
         IOSchedulingClass=idle\n"
    );

    // Timer unit.
    let timer_content = format!(
        "[Unit]\n\
         Description=Sylvode SD scheduled scan timer\n\
         \n\
         [Timer]\n\
         OnCalendar={calendar}\n\
         Persistent=true\n\
         RandomizedDelaySec=300\n\
         \n\
         [Install]\n\
         WantedBy=timers.target\n"
    );

    let service_path = unit_dir.join("prx-sd-scan.service");
    let timer_path = unit_dir.join("prx-sd-scan.timer");

    std::fs::write(&service_path, service_content).context("failed to write systemd service unit")?;
    std::fs::write(&timer_path, timer_content).context("failed to write systemd timer unit")?;

    // Reload and enable.
    let reload = std::process::Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .status();

    if let Ok(s) = reload
        && s.success()
    {
        let _ = std::process::Command::new("systemctl")
            .args(["--user", "enable", "--now", "prx-sd-scan.timer"])
            .status();
    }

    println!("{} systemd timer installed", "success:".green().bold());
    println!("  Service: {}", service_path.display());
    println!("  Timer:   {}", timer_path.display());
    println!("  Schedule: {calendar}");
    println!("  Scan path: {scan_path}");
    println!();
    println!("  Check status: systemctl --user status prx-sd-scan.timer");
    println!("  View logs:    journalctl --user -u prx-sd-scan.service");

    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
#[allow(clippy::unnecessary_wraps)]
fn remove_systemd_timer() -> Result<()> {
    let _ = std::process::Command::new("systemctl")
        .args(["--user", "disable", "--now", "prx-sd-scan.timer"])
        .status();

    let unit_dir = systemd_unit_dir();
    let service_path = unit_dir.join("prx-sd-scan.service");
    let timer_path = unit_dir.join("prx-sd-scan.timer");

    if service_path.exists() {
        std::fs::remove_file(&service_path).ok();
    }
    if timer_path.exists() {
        std::fs::remove_file(&timer_path).ok();
    }

    let _ = std::process::Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .status();

    println!("{} systemd timer removed", "success:".green().bold());
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
#[allow(clippy::unnecessary_wraps)]
fn show_systemd_status() -> Result<()> {
    let output = std::process::Command::new("systemctl")
        .args(["--user", "status", "prx-sd-scan.timer"])
        .output();

    match output {
        Ok(o) => {
            let stdout = String::from_utf8_lossy(&o.stdout);
            let stderr = String::from_utf8_lossy(&o.stderr);
            if !stdout.is_empty() {
                println!("{stdout}");
            }
            if !stderr.is_empty() && !o.status.success() {
                println!("{}", "No scheduled scan configured (systemd timer not found)".yellow());
            }
        }
        Err(_) => {
            println!("{}", "systemctl not available".yellow());
        }
    }
    Ok(())
}

// ─── cron ───────────────────────────────────────────────────────────────────

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn install_cron_job(scan_path: &str, frequency: &str, data_dir: &Path) -> Result<()> {
    let scan_path = sanitize_path(scan_path)?;
    let (_, cron_expr) = parse_frequency(frequency)?;
    let sd_bin = sd_binary_path();
    let data_dir_str = data_dir.to_string_lossy();

    let cron_line = format!(
        "{cron_expr} {sd_bin} --data-dir {data_dir_str} --log-level warn scan {scan_path} --recursive # prx-sd-scheduled-scan"
    );

    // Read existing crontab, filter out old prx-sd entries, add new one.
    let existing = std::process::Command::new("crontab")
        .arg("-l")
        .output()
        .map_or_default(|o| String::from_utf8_lossy(&o.stdout).to_string());

    let mut lines: Vec<&str> = existing
        .lines()
        .filter(|l| !l.contains("prx-sd-scheduled-scan"))
        .collect();
    lines.push(&cron_line);

    let new_crontab = lines.join("\n") + "\n";

    let mut child = std::process::Command::new("crontab")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .spawn()
        .context("failed to spawn crontab")?;

    if let Some(stdin) = child.stdin.as_mut() {
        use std::io::Write;
        stdin
            .write_all(new_crontab.as_bytes())
            .context("failed to write crontab")?;
    }

    let status = child.wait().context("crontab failed")?;
    if !status.success() {
        bail!("crontab returned non-zero exit code");
    }

    println!("{} cron job installed", "success:".green().bold());
    println!("  Cron expression: {cron_expr}");
    println!("  Scan path: {scan_path}");
    println!("  View: crontab -l | grep prx-sd");

    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn remove_cron_job() -> Result<()> {
    let existing = std::process::Command::new("crontab")
        .arg("-l")
        .output()
        .map_or_default(|o| String::from_utf8_lossy(&o.stdout).to_string());

    let lines: Vec<&str> = existing
        .lines()
        .filter(|l| !l.contains("prx-sd-scheduled-scan"))
        .collect();

    let new_crontab = lines.join("\n") + "\n";

    let mut child = std::process::Command::new("crontab")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .spawn()
        .context("failed to spawn crontab")?;

    if let Some(stdin) = child.stdin.as_mut() {
        use std::io::Write;
        stdin.write_all(new_crontab.as_bytes()).ok();
    }

    let _ = child.wait();

    println!("{} cron job removed", "success:".green().bold());
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
#[allow(clippy::unnecessary_wraps)]
fn show_cron_status() -> Result<()> {
    let output = std::process::Command::new("crontab").arg("-l").output();

    match output {
        Ok(o) => {
            let stdout = String::from_utf8_lossy(&o.stdout);
            let found: Vec<&str> = stdout.lines().filter(|l| l.contains("prx-sd-scheduled-scan")).collect();
            if found.is_empty() {
                println!("{}", "No scheduled scan configured (no cron job found)".yellow());
            } else {
                println!("{}", "Scheduled scan cron jobs:".cyan().bold());
                for line in found {
                    println!("  {line}");
                }
            }
        }
        Err(_) => {
            println!("{}", "crontab not available".yellow());
        }
    }
    Ok(())
}

// ─── macOS launchd ──────────────────────────────────────────────────────────

#[cfg(target_os = "macos")]
fn launchd_plist_dir() -> std::path::PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    std::path::PathBuf::from(home).join("Library/LaunchAgents")
}

#[cfg(target_os = "macos")]
fn install_launchd_job(scan_path: &str, frequency: &str, data_dir: &Path) -> Result<()> {
    let scan_path = sanitize_path(scan_path)?;
    let (_, _) = parse_frequency(frequency)?; // validate frequency
    let plist_dir = launchd_plist_dir();
    std::fs::create_dir_all(&plist_dir).context("failed to create LaunchAgents directory")?;

    let sd_bin = sd_binary_path();
    let data_dir_str = data_dir.to_string_lossy();

    // Convert frequency to launchd interval in seconds.
    let interval_secs: u64 = match frequency.to_lowercase().as_str() {
        "hourly" | "1h" => 3600,
        "4h" => 4 * 3600,
        "12h" => 12 * 3600,
        "weekly" | "7d" => 7 * 86400,
        // "daily" | "24h", and the default for anything else.
        _ => 86400,
    };

    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>dev.prx-sd.scheduled-scan</string>
    <key>ProgramArguments</key>
    <array>
        <string>{sd_bin}</string>
        <string>--data-dir</string>
        <string>{data_dir_str}</string>
        <string>--log-level</string>
        <string>warn</string>
        <string>scan</string>
        <string>{scan_path}</string>
        <string>--recursive</string>
    </array>
    <key>StartInterval</key>
    <integer>{interval_secs}</integer>
    <key>Nice</key>
    <integer>10</integer>
    <key>ProcessType</key>
    <string>Background</string>
</dict>
</plist>"#
    );

    let plist_path = plist_dir.join("dev.prx-sd.scheduled-scan.plist");
    std::fs::write(&plist_path, plist).context("failed to write launchd plist")?;

    let _ = std::process::Command::new("launchctl")
        .args(["load", "-w"])
        .arg(&plist_path)
        .status();

    println!("{} launchd job installed", "success:".green().bold());
    println!("  Plist: {}", plist_path.display());
    println!("  Interval: every {interval_secs} seconds");
    println!("  Scan path: {scan_path}");
    Ok(())
}

#[cfg(target_os = "macos")]
// Infallible here, but returns `Result` like the other backends dispatched from `run_remove`.
#[allow(clippy::unnecessary_wraps)]
fn remove_launchd_job() -> Result<()> {
    let plist_path = launchd_plist_dir().join("dev.prx-sd.scheduled-scan.plist");
    if plist_path.exists() {
        let _ = std::process::Command::new("launchctl")
            .args(["unload"])
            .arg(&plist_path)
            .status();
        std::fs::remove_file(&plist_path).ok();
    }
    println!("{} launchd job removed", "success:".green().bold());
    Ok(())
}

#[cfg(target_os = "macos")]
// Infallible here, but returns `Result` like the other backends dispatched from `run_status`.
#[allow(clippy::unnecessary_wraps)]
fn show_launchd_status() -> Result<()> {
    let output = std::process::Command::new("launchctl")
        .args(["list", "dev.prx-sd.scheduled-scan"])
        .output();

    match output {
        Ok(o) if o.status.success() => {
            println!("{}", "Scheduled scan (launchd):".cyan().bold());
            println!("{}", String::from_utf8_lossy(&o.stdout));
        }
        _ => {
            println!("{}", "No scheduled scan configured (launchd job not found)".yellow());
        }
    }
    Ok(())
}

// ─── Windows Task Scheduler ────────────────────────────────────────────────

#[cfg(target_os = "windows")]
fn query_windows_task(name: &str) -> Result<Option<String>> {
    let output = std::process::Command::new("schtasks")
        .args(["/Query", "/TN", name, "/V", "/FO", "LIST"])
        .output()
        .with_context(|| format!("failed to query Windows task '{name}'"))?;
    if output.status.success() {
        Ok(Some(String::from_utf8_lossy(&output.stdout).into_owned()))
    } else {
        Ok(None)
    }
}

#[cfg(target_os = "windows")]
fn install_task_scheduler(scan_path: &str, frequency: &str, data_dir: &Path) -> Result<()> {
    let scan_path = sanitize_path(scan_path)?;
    let (_, _) = parse_frequency(frequency)?;
    let sd_bin = sd_binary_path();
    let data_dir_str = data_dir.to_string_lossy();

    let (schtasks_freq, modifier) = match frequency.to_lowercase().as_str() {
        "hourly" | "1h" => ("HOURLY", None),
        "4h" => ("HOURLY", Some("4")),
        "12h" => ("HOURLY", Some("12")),
        "daily" | "24h" => ("DAILY", None),
        "weekly" | "7d" => ("WEEKLY", None),
        _ => ("DAILY", None),
    };

    let task_cmd =
        format!("\"{sd_bin}\" --data-dir \"{data_dir_str}\" --log-level warn scan \"{scan_path}\" --recursive");
    let mut args = vec!["/Create", "/F", "/TN", CURRENT_WINDOWS_TASK_NAME, "/SC", schtasks_freq];
    if let Some(mo) = modifier {
        args.push("/MO");
        args.push(mo);
    }
    args.extend(["/TR", &task_cmd, "/RL", "HIGHEST"]);

    let status = std::process::Command::new("schtasks")
        .args(&args)
        .status()
        .context("failed to run schtasks")?;

    if !status.success() {
        bail!("schtasks /Create failed with status {status}");
    }

    // Read back the newly created task before removing any product-owned legacy task (R4-07).
    if query_windows_task(CURRENT_WINDOWS_TASK_NAME)?.is_none() {
        bail!("created task '{CURRENT_WINDOWS_TASK_NAME}' could not be read back; leaving legacy task untouched");
    }
    if let Some(legacy_info) = query_windows_task(LEGACY_WINDOWS_TASK_NAME)? {
        if is_owned_windows_task_command(&legacy_info) {
            let del = std::process::Command::new("schtasks")
                .args(["/Delete", "/F", "/TN", LEGACY_WINDOWS_TASK_NAME])
                .status()
                .context("failed to remove legacy Windows scheduled task")?;
            if del.success() {
                println!(
                    "  Migrated legacy task '{}' -> '{}'",
                    LEGACY_WINDOWS_TASK_NAME, CURRENT_WINDOWS_TASK_NAME
                );
            } else {
                eprintln!(
                    "  warning: failed to remove legacy task '{}' (status {del}); both tasks may exist",
                    LEGACY_WINDOWS_TASK_NAME
                );
            }
        } else {
            eprintln!(
                "  warning: legacy task '{}' appears user-modified or foreign; preserved untouched",
                LEGACY_WINDOWS_TASK_NAME
            );
        }
    }

    println!("{} Windows scheduled task created", "success:".green().bold());
    println!("  Task name: {CURRENT_WINDOWS_TASK_NAME}");
    println!("  Frequency: {frequency}");
    println!("  Scan path: {scan_path}");
    Ok(())
}

#[cfg(target_os = "windows")]
fn remove_task_scheduler() -> Result<()> {
    let mut removed = Vec::new();
    let mut failures = Vec::new();
    for name in [CURRENT_WINDOWS_TASK_NAME, LEGACY_WINDOWS_TASK_NAME] {
        if let Some(info) = query_windows_task(name)? {
            if name == LEGACY_WINDOWS_TASK_NAME && !is_owned_windows_task_command(&info) {
                eprintln!("  warning: skipping legacy task '{name}' because it does not appear owned by Sylvode SD");
                continue;
            }
            let status = std::process::Command::new("schtasks")
                .args(["/Delete", "/F", "/TN", name])
                .status()
                .with_context(|| format!("failed to run schtasks /Delete for '{name}'"))?;
            if !status.success() {
                failures.push(format!("{name}: schtasks /Delete exited {status}"));
                continue;
            }
            if query_windows_task(name)?.is_some() {
                failures.push(format!("{name}: task still present after delete"));
                continue;
            }
            removed.push(name);
        }
    }
    if !failures.is_empty() {
        bail!("failed to remove Windows scheduled task(s): {}", failures.join("; "));
    }
    if removed.is_empty() {
        println!("{}", "No scheduled scan configured (task not found)".yellow());
    } else {
        println!(
            "{} Windows scheduled task removed: {}",
            "success:".green().bold(),
            removed.join(", ")
        );
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn show_task_scheduler_status() -> Result<()> {
    let mut found_any = false;
    for (label, name) in [
        ("Scheduled scan (Task Scheduler)", CURRENT_WINDOWS_TASK_NAME),
        (
            "Legacy scheduled scan (Task Scheduler — run `sd schedule add` to migrate)",
            LEGACY_WINDOWS_TASK_NAME,
        ),
    ] {
        if let Some(stdout) = query_windows_task(name)? {
            found_any = true;
            println!("{}:", label.cyan().bold());
            println!("{stdout}");
        }
    }
    if !found_any {
        println!("{}", "No scheduled scan configured (task not found)".yellow());
    }
    Ok(())
}

// ─── public API ─────────────────────────────────────────────────────────────

pub fn run_add(scan_path: &str, frequency: &str, data_dir: &Path) -> Result<()> {
    let backend = detect_backend();
    match backend {
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        Backend::SystemdTimer => install_systemd_timer(scan_path, frequency, data_dir),
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        Backend::Cron => install_cron_job(scan_path, frequency, data_dir),
        #[cfg(target_os = "macos")]
        Backend::Launchd => install_launchd_job(scan_path, frequency, data_dir),
        #[cfg(target_os = "windows")]
        Backend::TaskScheduler => install_task_scheduler(scan_path, frequency, data_dir),
    }
}

pub fn run_remove() -> Result<()> {
    let backend = detect_backend();
    match backend {
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        Backend::SystemdTimer => remove_systemd_timer(),
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        Backend::Cron => remove_cron_job(),
        #[cfg(target_os = "macos")]
        Backend::Launchd => remove_launchd_job(),
        #[cfg(target_os = "windows")]
        Backend::TaskScheduler => remove_task_scheduler(),
    }
}

pub fn run_status() -> Result<()> {
    let backend = detect_backend();
    match backend {
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        Backend::SystemdTimer => show_systemd_status(),
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        Backend::Cron => show_cron_status(),
        #[cfg(target_os = "macos")]
        Backend::Launchd => show_launchd_status(),
        #[cfg(target_os = "windows")]
        Backend::TaskScheduler => show_task_scheduler_status(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r4_11_os_native_schedule_paths() {
        // Windows native drive paths with spaces & non-ASCII succeed when is_windows=true.
        assert!(sanitize_path_for_os(r"C:\Data", true).is_ok());
        assert!(sanitize_path_for_os(r"D:\Docs", true).is_ok());
        assert!(sanitize_path_for_os(r"E:\Team Folder\资料", true).is_ok());
        assert!(sanitize_path_for_os(r"C:\Data\..\Windows", true).is_err());
        assert!(sanitize_path_for_os(r"C:\Data;whoami", true).is_err());
        assert!(sanitize_path_for_os("relative\\dir", true).is_err());

        // Unix paths succeed on Unix and reject backslashes & traversal.
        assert!(sanitize_path_for_os("/home/demo", false).is_ok());
        assert!(sanitize_path_for_os("/home/demo/my docs", false).is_ok());
        assert!(sanitize_path_for_os(r"C:\Data", false).is_err());
        assert!(sanitize_path_for_os("/home/../etc", false).is_err());

        // Ownership detection for legacy Windows tasks (R4-07).
        assert!(is_owned_windows_task_command(
            r#""C:\Program Files\Sylvode SD\sd.exe" --data-dir "C:\data" scan "C:\Data" --recursive"#
        ));
        assert!(!is_owned_windows_task_command(r"powershell.exe -File C:\custom.ps1"));
    }
}
