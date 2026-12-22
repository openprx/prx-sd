use std::io::Read as _;
use std::path::Path;

use anyhow::Result;
use colored::Colorize;

use prx_sd_core::{DataDirTrust, SignatureDbOpen};
#[cfg(any(target_os = "linux", test))]
use prx_sd_realtime::coverage::{CoverageRecord, MarkMode, SkipRule};
use prx_sd_sdk::{B0Tier, DegradedRow, DetectOnlyReason, Enforcement, Sdk, SdkOptions, SystemService};

use crate::output;

/// Name of the daemon's PID file in the data directory.
const PID_FILE: &str = "prx-sd.pid";

/// What `sd status` shows for the signature database and the vault of a data
/// directory that is not trusted, which it does not open.
const NOT_READ: &str = "not read (data directory not trusted)";

/// The most bytes of the PID file that are read: a PID and a line end fit
/// many times over.
const PID_FILE_CAP: u64 = 64;

/// The PID in the PID file of the directory `trust` judged, with the opened
/// file. The file is opened without following a link and only when it is a
/// regular file ([`DataDirTrust::open_file_nofollow`]), whatever the trust
/// decision, and at most [`PID_FILE_CAP`] bytes are read: a link to a
/// device or a FIFO planted at the name is never opened (P008 batch 2b-F2,
/// audit F-2). `None` when there is no such file or it holds no PID.
fn read_pid(trust: &DataDirTrust) -> Option<(u32, std::fs::File)> {
    let file = match trust.open_file_nofollow(PID_FILE) {
        Ok(Some(file)) => file,
        Ok(None) => return None,
        Err(e) => {
            tracing::debug!(error = %e, "PID file not read");
            return None;
        }
    };
    let pid = parse_pid(&file)?;
    Some((pid, file))
}

/// The PID in `reader`: at most [`PID_FILE_CAP`] bytes of decimal digits
/// with surrounding white space; `None` for anything longer or else.
fn parse_pid(reader: impl std::io::Read) -> Option<u32> {
    let mut bytes = Vec::new();
    reader.take(PID_FILE_CAP + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > PID_FILE_CAP {
        return None;
    }
    std::str::from_utf8(&bytes).ok()?.trim().parse::<u32>().ok()
}

/// What the status socket of the protection service showed.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Seen {
    /// A root service answered and passed every check.
    Verified {
        tier: B0Tier,
        enforcement: Enforcement,
        reason: Option<DetectOnlyReason>,
        /// The `b0_degraded` bits.
        degraded: u32,
    },
    /// No service answers.
    Absent,
    /// Something answers but failed a check.
    Untrusted(String),
    /// No status socket on this platform, or no answer could be asked for.
    Unknown,
}

impl Seen {
    fn of(s: &SystemService) -> Self {
        match s {
            SystemService::Verified(p) => Self::Verified {
                tier: p.b0_tier,
                enforcement: p.enforcement,
                reason: p.detect_only_reason,
                degraded: p.b0_degraded,
            },
            SystemService::Absent => Self::Absent,
            SystemService::Untrusted { reason } => Self::Untrusted(format!("{reason:?}")),
            _ => Self::Unknown,
        }
    }
}

/// How a protection verdict is shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    Good,
    Warn,
    Bad,
}

/// The verdict on default protection and the lines under it, in plain words.
fn protection(seen: &Seen) -> (Level, String, Vec<String>) {
    match seen {
        Seen::Verified {
            tier,
            enforcement,
            reason,
            degraded,
        } => {
            let mut lines = Vec::new();
            let (level, verdict) = match tier {
                B0Tier::T1Lsm | B0Tier::T1FmodRet => (Level::Good, "ON"),
                B0Tier::T2 => {
                    lines.push("reduced: refusals go through fanotify, not the kernel's BPF LSM".to_owned());
                    lines.push(lsm_hint(&KernelLsm::read()));
                    (Level::Good, "ON (reduced)")
                }
                B0Tier::Off => {
                    lines.push(
                        "the service runs, but default protection could not start; see: journalctl -u prx-sd"
                            .to_owned(),
                    );
                    (Level::Bad, "OFF")
                }
                _ => {
                    lines.push("the service does not report default protection (an older version)".to_owned());
                    (Level::Warn, "UNKNOWN")
                }
            };
            if *enforcement == Enforcement::DetectOnly {
                lines.push(match reason {
                    Some(DetectOnlyReason::BaselinePending) => {
                        "first start: the service is learning the installed programs; protection begins when it ends"
                            .to_owned()
                    }
                    Some(DetectOnlyReason::BlockOff) => {
                        "threats are detected but not blocked (--block is off)".to_owned()
                    }
                    Some(r) => format!("threats are detected but not blocked ({r:?})"),
                    None => "threats are detected but not blocked".to_owned(),
                });
            }
            let rows = DegradedRow::from_bits(*degraded);
            if !rows.is_empty() {
                lines.push(format!("reduced on this system ({}):", rows.len()));
                lines.extend(rows.into_iter().map(|row| format!("  - {}", row_text(row))));
            }
            (level, verdict.to_owned(), lines)
        }
        Seen::Absent => (
            Level::Bad,
            "OFF".to_owned(),
            vec![if cfg!(target_os = "linux") {
                "the protection service is not running; turn it on: sudo systemctl enable --now prx-sd".to_owned()
            } else {
                "the protection service is not running".to_owned()
            }],
        ),
        Seen::Untrusted(why) => (
            Level::Bad,
            "UNVERIFIED".to_owned(),
            vec![format!(
                "something answers on the service's status socket but failed a check ({why})"
            )],
        ),
        Seen::Unknown => (Level::Warn, "UNKNOWN".to_owned(), Vec::new()),
    }
}

/// What the running kernel says about its security modules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct KernelLsm {
    /// `/sys/kernel/security/lsm`: the active modules, comma-separated.
    active: Option<String>,
    /// `CONFIG_BPF_LSM` in `/boot/config-<release>`: `None` when unknown.
    built: Option<bool>,
}

impl KernelLsm {
    fn read() -> Self {
        let read = |p: &str, cap: u64| -> Option<String> {
            let mut s = String::new();
            std::fs::File::open(p).ok()?.take(cap).read_to_string(&mut s).ok()?;
            Some(s)
        };
        let release = read("/proc/sys/kernel/osrelease", 256).map(|s| s.trim().to_owned());
        let config = release
            .filter(|r| !r.is_empty() && !r.contains('/'))
            .and_then(|r| read(&format!("/boot/config-{r}"), 1024 * 1024));
        Self {
            active: read("/sys/kernel/security/lsm", 4096).map(|s| s.trim().trim_end_matches(',').to_owned()),
            built: config.map(|c| c.lines().any(|l| l.trim() == "CONFIG_BPF_LSM=y")),
        }
    }
}

/// How to get full protection on a kernel where it runs reduced (tier 2).
fn lsm_hint(k: &KernelLsm) -> String {
    match (k.built, k.active.as_deref()) {
        (Some(false), _) => {
            "this kernel is built without the BPF LSM (CONFIG_BPF_LSM); full protection needs a kernel that has it"
                .to_owned()
        }
        (_, Some(active)) if !active.is_empty() && !active.split(',').any(|m| m == "bpf") => format!(
            "for full protection, add lsm={active},bpf to the kernel command line and reboot \
             (GRUB: append it to GRUB_CMDLINE_LINUX in /etc/default/grub, then run update-grub or grub2-mkconfig)"
        ),
        _ => {
            "for full protection, boot a kernel with the BPF LSM on (lsm=...,bpf on the kernel command line)".to_owned()
        }
    }
}

/// What a degraded row leaves open, in plain words (design 1.9).
const fn row_text(row: DegradedRow) -> &'static str {
    match row {
        DegradedRow::TaintedRootT2 => {
            "a program sd watches that runs as root can switch protection off (this kernel has no BPF LSM)"
        }
        DegradedRow::A2RootUnlink => "a watched program running as root can delete or rename backups",
        DegradedRow::A2SnapshotIoctl => "a watched program running as root can remove filesystem snapshots",
        DegradedRow::A3RenameInto => "a file moved into a startup location is put back afterwards, not refused",
        DegradedRow::A4Yama => "a watched program can attach to other programs of the same user (ptrace)",
        DegradedRow::A5RootLoad => "a watched program running as root can load kernel code from memory",
        DegradedRow::A6RootSignal => "a watched program running as root can stop sd",
        DegradedRow::V1PathTruncate => "emptying a file by its path is not refused (it still counts towards rule M)",
        DegradedRow::P1CgroupFallback => "network rules reach a program taken over while running a few ms late",
        DegradedRow::AgentSockets => "a watched program can use ssh-agent, gpg-agent and the kernel keyring",
        DegradedRow::OtherNamespaces => "files on filesystems mounted only inside containers are not covered",
        DegradedRow::Mounts => "a watched program running as root can mount over protected folders (undone within 1 s)",
        DegradedRow::CommandServers => "a watched program can reach tmux, screen, editor and container sockets",
        DegradedRow::LegacyTiocsti => "a watched program can type into its terminal",
        DegradedRow::SessionBus => "the desktop message bus is not filtered for watched programs",
        DegradedRow::KernelControl => "a watched program running as root can change kernel settings for up to 10 s",
        DegradedRow::X11Session => "on X11 any program can type into other windows and read keystrokes",
        DegradedRow::ServiceAbsentT2 => "while the service is down, watched programs are stopped rather than refused",
        DegradedRow::SyncRootRename => {
            "a file moved into a sync folder after reading documents is put back, not refused"
        }
        DegradedRow::MappedTrustedWrite => {
            "a write to a library running programs use is caught as it starts, not refused"
        }
        DegradedRow::NetPrograms => "some network rules are not loaded",
        DegradedRow::DnsUnproxied => "name lookups of watched programs are not checked",
        DegradedRow::SocketFamilies => "a watched program that opens a refused kind of socket is killed instead",
        DegradedRow::UnixConnects => "local connects to name resolvers are not refused",
        DegradedRow::LayoutMigration => "state of another sd version was not carried over (rebuilt at start)",
        DegradedRow::VersionStoreFull => "a version store is full: changes to existing files there are refused",
        DegradedRow::ProgramsRefused => {
            "the kernel refused some protection programs; what they guard is open (journalctl -u prx-sd names them)"
        }
        _ => "a reduced row this version of sd does not know",
    }
}

/// What the protection service's status socket shows (at most 500 ms).
async fn seen(data_dir: &Path) -> Seen {
    match Sdk::open(SdkOptions::new(data_dir)) {
        Ok(sdk) => Seen::of(&sdk.system_service().await),
        Err(e) => {
            tracing::debug!(error = %e, "service status not read");
            Seen::Unknown
        }
    }
}

/// Check whether a process with the given PID is running.
fn is_process_running(pid: u32) -> bool {
    // Check /proc/<pid> on Linux, or use `kill -0` via command on other Unix.
    #[cfg(target_os = "linux")]
    {
        std::path::Path::new(&format!("/proc/{pid}")).exists()
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    #[cfg(not(unix))]
    {
        // Best-effort: assume not running on unknown platforms.
        let _ = pid;
        false
    }
}

/// `sd status`: the daemon, the signature database and the vault of the
/// data directory, read through one trust decision and the directory it
/// judged. On a directory that is not trusted, after the read-only notice,
/// only the PID file is read ([`read_pid`]); the signature database and the
/// vault are shown as [`NOT_READ`], and nothing in the directory is opened
/// for writing or created. With `verbose`, the coverage record of the root
/// fanotify service follows ([`print_coverage`]).
#[allow(clippy::unnecessary_wraps)]
pub async fn run(data_dir: &Path, verbose: bool) -> Result<()> {
    // Default protection first (Linux, where it exists): it is what an
    // ordinary user asks about.
    if cfg!(target_os = "linux") {
        let (level, verdict, lines) = protection(&seen(data_dir).await);
        let verdict = match level {
            Level::Good => verdict.green().bold(),
            Level::Warn => verdict.yellow().bold(),
            Level::Bad => verdict.red().bold(),
        };
        println!("  {:<22} {verdict}", "Default protection:".bold());
        for line in lines {
            println!("  {:<22} {line}", "");
        }
        println!();
    }

    run_data_dir(data_dir);
    if verbose {
        print_coverage();
    }
    Ok(())
}

/// The daemon, signature and vault lines of [`run`].
fn run_data_dir(data_dir: &Path) {
    let trust = super::decide_data_dir(data_dir);
    if let Some(notice) = super::untrusted_listing_notice(&trust) {
        eprintln!("{} {notice}", "note:".yellow());
    }
    let data_dir = trust.work_dir().unwrap_or_else(|| trust.given());

    println!("{}", "Sylvode SD Daemon Status".cyan().bold());
    println!();

    // Check PID file and process status.
    match read_pid(&trust) {
        Some((pid, pid_file)) => {
            // Only the uptime on Linux reads the file's metadata.
            #[cfg(not(target_os = "linux"))]
            drop(pid_file);
            let running = is_process_running(pid);
            if running {
                println!("  {:<22} {} (PID {})", "Status:".bold(), "RUNNING".green().bold(), pid);

                // Try to get uptime from /proc on Linux.
                #[cfg(target_os = "linux")]
                {
                    let uptime = pid_file
                        .metadata()
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .and_then(|t| t.elapsed().ok());
                    if let Some(elapsed) = uptime {
                        let secs = elapsed.as_secs();
                        let hours = secs / 3600;
                        let mins = (secs % 3600) / 60;
                        println!("  {:<22} {hours}h {mins}m", "Uptime:".bold());
                    }
                }
            } else {
                println!(
                    "  {:<22} {} (stale PID file, PID {})",
                    "Status:".bold(),
                    "STOPPED".red().bold(),
                    pid
                );
            }
        }
        None => {
            println!("  {:<22} {} (no PID file)", "Status:".bold(), "STOPPED".yellow());
        }
    }

    // On an untrusted data directory neither the signature database nor the
    // vault is opened: opening the database creates and writes files by path
    // through any link planted there (audit 2b-F2 MF-2), and the vault count
    // would walk whatever the vault path names.
    if !trust.is_trusted() {
        println!("  {:<22} {}", "Signatures:".bold(), NOT_READ.yellow());
        println!("  {:<22} {}", "Threats blocked:".bold(), NOT_READ.yellow());
        return;
    }

    // Signature database info, through the gate (design 16.4 and 16.5).
    let sig_dir = data_dir.join("signatures");
    if sig_dir.exists() {
        match prx_sd_core::open_signature_db(&trust) {
            Ok(SignatureDbOpen::NotUsed { detail, .. }) => {
                let why = detail.map_or_else(|| NOT_READ.to_string(), prx_sd_core::describe_detail);
                println!(
                    "  {:<22} {}",
                    "Signatures:".bold(),
                    format!("not opened ({why})").yellow()
                );
            }
            Ok(SignatureDbOpen::Opened(db)) => match db.get_stats() {
                Ok(stats) => {
                    println!("  {:<22} v{}", "Signature version:".bold(), stats.version);
                    println!("  {:<22} {}", "Hash signatures:".bold(), stats.hash_count);

                    if let Some(ts) = stats.last_update {
                        let dt = chrono::DateTime::from_timestamp(ts, 0)
                            .map_or_else(|| ts.to_string(), |d| d.format("%Y-%m-%d %H:%M:%S UTC").to_string());
                        println!("  {:<22} {}", "Last update:".bold(), dt);
                    } else {
                        println!("  {:<22} {}", "Last update:".bold(), "never".dimmed());
                    }
                }
                Err(e) => {
                    println!("  {:<22} {} ({})", "Signatures:".bold(), "error reading stats".red(), e);
                }
            },
            Err(e) => {
                println!("  {:<22} {} ({})", "Signatures:".bold(), "not initialised".yellow(), e);
            }
        }
    } else {
        println!("  {:<22} {}", "Signatures:".bold(), "not found".yellow());
    }

    // Quarantine stats.
    let vault_dir = data_dir.join("quarantine").join("vault");
    if vault_dir.exists() {
        let mut file_count = 0u64;
        let mut total_size = 0u64;

        if let Ok(entries) = std::fs::read_dir(&vault_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() && !path.to_string_lossy().ends_with(".meta.json") {
                    file_count += 1;
                    total_size += entry.metadata().map_or(0, |m| m.len());
                }
            }
        }

        println!(
            "  {:<22} {} file(s), {}",
            "Threats blocked:".bold(),
            file_count,
            output::format_bytes(total_size)
        );
    } else {
        println!("  {:<22} {}", "Threats blocked:".bold(), "0".dimmed());
    }
}

/// The coverage lines of `sd status --verbose` (P010 L0 2.2): the record the
/// root fanotify service keeps at
/// [`prx_sd_realtime::coverage::COVERAGE_FILE`], then the residuals.
fn print_coverage() {
    #[cfg(target_os = "linux")]
    match read_coverage(Path::new(prx_sd_realtime::coverage::COVERAGE_FILE), 0) {
        Ok(Some(record)) => {
            for (label, text) in coverage_lines(&record, is_process_running(record.pid), chrono::Utc::now()) {
                println!("  {:<22} {text}", label.bold());
            }
        }
        Ok(None) => println!(
            "  {:<22} {}",
            "Coverage:".bold(),
            "not recorded (no fanotify service runs as root)".yellow()
        ),
        Err(e) => println!(
            "  {:<22} {}",
            "Coverage:".bold(),
            format!("not read ({})", terminal_safe(&e)).yellow()
        ),
    }
    #[cfg(not(target_os = "linux"))]
    println!(
        "  {:<22} {}",
        "Coverage:".bold(),
        "not recorded on this platform (Linux fanotify only)".dimmed()
    );
}

/// The coverage record at `path`, when the service wrote one: a regular
/// file, never read through a link, at most
/// [`prx_sd_realtime::coverage::MAX_COVERAGE_FILE_BYTES`], owned by `owner`
/// (root: 0) and not writable by group or others. `Ok(None)` when there is
/// no file.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn read_coverage(path: &Path, owner: u32) -> std::result::Result<Option<CoverageRecord>, String> {
    use prx_sd_realtime::coverage::MAX_COVERAGE_FILE_BYTES;
    use std::os::unix::fs::MetadataExt as _;

    let shown = path.display();
    let Some(file) =
        prx_sd_safefs::ops::read_regular_file(path, MAX_COVERAGE_FILE_BYTES).map_err(|e| format!("{shown}: {e}"))?
    else {
        return Ok(None);
    };
    if file.metadata.uid() != owner {
        return Err(format!("{shown} is not owned by root"));
    }
    if file.metadata.mode() & 0o022 != 0 {
        return Err(format!("{shown} is writable by group or others"));
    }
    CoverageRecord::from_json(&file.bytes)
        .map(Some)
        .map_err(|e| format!("{shown} is not a coverage record: {e}"))
}

/// Text from the record (mount points, types, errors) as safe to print:
/// control characters, escape sequences and bidi controls shown as escapes.
#[cfg(any(target_os = "linux", test))]
fn terminal_safe(text: &str) -> String {
    prx_sd_tui::terminal_safe_path(Path::new(text))
}

/// `N file system(s) watched, M skipped, E excluded by rule, K failed`.
#[cfg(any(target_os = "linux", test))]
pub(super) fn coverage_summary(record: &CoverageRecord) -> String {
    format!(
        "{} file system(s) watched, {} skipped, {} excluded by rule, {} failed",
        record.marked.len(),
        record.skipped.len(),
        record.excluded.len(),
        record.failed.len()
    )
}

/// What `sd status --verbose` says cannot be seen, after the record.
#[cfg(any(target_os = "linux", test))]
const NOT_VISIBLE: [&str; 4] = [
    "mounts in other mount namespaces (rootless containers, user namespaces)",
    "a program started in the moment between a mount and its mark is not checked",
    "programs started from a FUSE file system, or from one mounted below a FUSE mount, are not checked before they \
     run: FUSE needs its own permission group (follow-up)",
    "programs started from a FUSE file system that an ordinary user mounted without allow_other (for example \
     AppImages, gvfs, sshfs and the document portal) could not be checked even then: the kernel lets no other \
     user, root included, watch or read such a file system. Behaviour monitoring (eBPF) sees these starts after \
     the fact",
];

/// The lines of the coverage record, as `(label, text)`: a summary, how marks
/// are placed, one line per file system, and the residuals.
/// `writer_running`: whether the process that wrote it still runs; `now`:
/// the time its heartbeat is compared with.
#[cfg(any(target_os = "linux", test))]
fn coverage_lines(
    record: &CoverageRecord,
    writer_running: bool,
    now: chrono::DateTime<chrono::Utc>,
) -> Vec<(&'static str, String)> {
    use std::fmt::Write as _;
    let mut summary = format!(
        "{} (updated {})",
        coverage_summary(record),
        record.updated_at.format("%Y-%m-%d %H:%M:%S UTC")
    );
    if !writer_running {
        let _ = write!(
            summary,
            "; recorded by PID {}, which is not running: out of date",
            record.pid
        );
    } else if record.is_stale(now) {
        let _ = write!(
            summary,
            "; last heartbeat {} s ago: out of date (the monitor's control thread has stopped or hangs)",
            record.heartbeat_age_secs(now)
        );
    }
    let roots: Vec<String> = record.roots.iter().map(|r| terminal_safe(r)).collect();
    let marks = match (record.mark_mode, &record.fallback) {
        (MarkMode::Filesystem, _) => "one per file system".to_owned(),
        (MarkMode::Mount, Some(why)) => format!("one per mount ({})", terminal_safe(why)),
        (MarkMode::Mount, None) => "one per mount".to_owned(),
    };
    let network = if record.network_fs {
        "watched (realtime.network_fs is true)"
    } else {
        "not watched (set realtime.network_fs to true to watch them)"
    };
    let mut lines = vec![
        ("Coverage:", summary),
        ("Coverage roots:", roots.join(", ")),
        ("Marks:", marks),
        ("Network file systems:", network.to_owned()),
    ];
    for fs in &record.marked {
        let mut text = format!(
            "watched  {}  {}  {}",
            terminal_safe(&fs.mount_point),
            terminal_safe(&fs.fs_type),
            terminal_safe(&fs.device)
        );
        if !fs.also_at.is_empty() {
            let also: Vec<String> = fs.also_at.iter().map(|m| terminal_safe(m)).collect();
            let _ = write!(text, ", also at {}", also.join(", "));
        }
        lines.push(("", text));
    }
    for fs in &record.skipped {
        let rule = match fs.rule {
            SkipRule::SkipList => "skip list: holds no programs or is not a file system",
            SkipRule::NetworkFs => "network file system",
        };
        lines.push((
            "",
            format!(
                "skipped  {}  {}  {}  ({rule})",
                terminal_safe(&fs.mount_point),
                terminal_safe(&fs.fs_type),
                terminal_safe(&fs.device)
            ),
        ));
    }
    for fs in &record.excluded {
        lines.push((
            "",
            format!(
                "excluded {}  {}  {}  (excluded by rule: {})",
                terminal_safe(&fs.mount_point),
                terminal_safe(&fs.fs_type),
                terminal_safe(&fs.device),
                terminal_safe(&fs.reason)
            ),
        ));
    }
    for fs in &record.failed {
        lines.push((
            "",
            format!(
                "FAILED   {}  {}  {}  (not watched: {})",
                terminal_safe(&fs.mount_point),
                terminal_safe(&fs.fs_type),
                terminal_safe(&fs.device),
                terminal_safe(&fs.error)
            ),
        ));
    }
    for (i, text) in NOT_VISIBLE.iter().enumerate() {
        lines.push((if i == 0 { "Not visible:" } else { "" }, (*text).to_owned()));
    }
    lines
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn record() -> CoverageRecord {
        CoverageRecord::from_json(
            br#"{
              "version": 1, "pid": 4242, "updated_at": "2026-12-09T10:00:00Z",
              "heartbeat_at": "2026-12-09T10:05:00Z",
              "mark_mode": "filesystem", "roots": ["/"], "network_fs": false,
              "marked": [
                {"mount_point": "/", "fs_type": "ext4", "source": "/dev/sda1", "device": "8:1"},
                {"mount_point": "/home", "fs_type": "btrfs", "source": "/dev/sda2", "device": "0:31",
                 "also_at": ["/srv/home"]}
              ],
              "skipped": [
                {"mount_point": "/mnt/nfs", "fs_type": "nfs4", "device": "0:60", "rule": "network_fs"},
                {"mount_point": "/proc", "fs_type": "proc", "device": "0:22", "rule": "skip_list"}
              ],
              "excluded": [
                {"mount_point": "/run/user/1000/gvfs", "fs_type": "fuse.gvfsd-fuse", "device": "0:50",
                 "rule": "fuse", "reason": "FUSE needs its own permission group (follow-up)"}
              ],
              "failed": [
                {"mount_point": "/mnt/\u001b[31mx", "fs_type": "xfs", "device": "253:3", "error": "Permission denied"}
              ]
            }"#,
        )
        .unwrap()
    }

    /// Ten seconds after the fixture's heartbeat.
    fn fresh() -> chrono::DateTime<chrono::Utc> {
        "2026-12-09T10:05:10Z".parse().unwrap()
    }

    /// P010 L0 2.2: `sd status --verbose` lists the coverage record and the
    /// residuals; text from the record is escaped.
    #[test]
    fn coverage_lines_list_the_record_and_the_residuals() {
        let rec = record();
        assert_eq!(
            coverage_summary(&rec),
            "2 file system(s) watched, 2 skipped, 1 excluded by rule, 1 failed"
        );
        let lines = coverage_lines(&rec, true, fresh());
        let text: Vec<String> = lines.iter().map(|(l, t)| format!("{l} {t}")).collect();
        assert_eq!(
            text[0],
            "Coverage: 2 file system(s) watched, 2 skipped, 1 excluded by rule, 1 failed (updated 2026-12-09 \
             10:00:00 UTC)"
        );
        assert_eq!(text[1], "Coverage roots: /");
        assert_eq!(text[2], "Marks: one per file system");
        assert_eq!(
            text[3],
            "Network file systems: not watched (set realtime.network_fs to true to watch them)"
        );
        assert_eq!(text[4], " watched  /  ext4  8:1");
        assert_eq!(text[5], " watched  /home  btrfs  0:31, also at /srv/home");
        assert_eq!(text[6], " skipped  /mnt/nfs  nfs4  0:60  (network file system)");
        assert_eq!(
            text[7],
            " skipped  /proc  proc  0:22  (skip list: holds no programs or is not a file system)"
        );
        assert_eq!(
            text[8],
            " excluded /run/user/1000/gvfs  fuse.gvfsd-fuse  0:50  (excluded by rule: FUSE needs its own \
             permission group (follow-up))"
        );
        assert!(text[9].starts_with(" FAILED   /mnt/"), "{}", text[9]);
        assert!(
            !text[9].contains('\u{1b}'),
            "an escape sequence reached the terminal: {:?}",
            text[9]
        );
        assert!(
            text[9].ends_with("xfs  253:3  (not watched: Permission denied)"),
            "{}",
            text[9]
        );
        assert_eq!(
            text[10],
            "Not visible: mounts in other mount namespaces (rootless containers, user namespaces)"
        );
        assert_eq!(
            text[11],
            " a program started in the moment between a mount and its mark is not checked"
        );
        assert!(text[12].starts_with(" programs started from a FUSE file system, or from one mounted below"));
        assert!(text[13].contains("without allow_other"), "{}", text[13]);
        assert!(text[13].ends_with("Behaviour monitoring (eBPF) sees these starts after the fact"));
        assert_eq!(text.len(), 14);
    }

    #[test]
    fn coverage_lines_say_when_the_record_is_stale_or_per_mount() {
        let mut rec = record();
        rec.mark_mode = MarkMode::Mount;
        rec.fallback = Some(prx_sd_realtime::coverage::FALLBACK_NO_FILESYSTEM_MARKS.to_owned());
        rec.network_fs = true;
        let lines = coverage_lines(&rec, false, fresh());
        assert!(
            lines[0]
                .1
                .ends_with("; recorded by PID 4242, which is not running: out of date"),
            "{}",
            lines[0].1
        );
        assert_eq!(
            lines[2].1,
            "one per mount (the kernel has no FAN_MARK_FILESYSTEM (before Linux 4.20): one mark per mount)"
        );
        assert_eq!(lines[3].1, "watched (realtime.network_fs is true)");
    }

    /// L2-M security check M3: a running writer with an old heartbeat is out
    /// of date too; a fresh one is not.
    #[test]
    fn coverage_lines_say_when_the_heartbeat_is_old() {
        let rec = record();
        let fresh_line = &coverage_lines(&rec, true, fresh())[0].1;
        assert!(!fresh_line.contains("out of date"), "{fresh_line}");
        let later: chrono::DateTime<chrono::Utc> = "2026-12-09T10:06:00Z".parse().unwrap();
        let stale_line = &coverage_lines(&rec, true, later)[0].1;
        assert!(
            stale_line.ends_with(
                "; last heartbeat 60 s ago: out of date (the monitor's control thread has stopped or hangs)"
            ),
            "{stale_line}"
        );
    }

    /// F11: the reader of the record refuses a record of another owner, one
    /// writable by group or others, a link, and one that does not parse, and
    /// says when there is none. The owner is this test's user, standing in
    /// for root.
    #[cfg(unix)]
    #[test]
    fn read_coverage_accepts_only_a_closed_record_of_its_owner() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let tmp = tempfile::tempdir().unwrap();
        // The reader walks the path from `/`: no link on the way.
        let dir = tmp.path().canonicalize().unwrap();
        let path = dir.join("coverage.json");
        let me = std::fs::metadata(&dir).unwrap().uid();
        assert_eq!(read_coverage(&path, me), Ok(None));

        std::fs::write(&path, record().to_json().unwrap()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(read_coverage(&path, me), Ok(Some(record())));

        let other = me.wrapping_add(1);
        let err = read_coverage(&path, other).unwrap_err();
        assert!(err.ends_with("is not owned by root"), "{err}");

        for mode in [0o664, 0o646] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let err = read_coverage(&path, me).unwrap_err();
            assert!(err.ends_with("is writable by group or others"), "{mode:o}: {err}");
        }

        std::fs::write(&path, b"{\"version\": 1}").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = read_coverage(&path, me).unwrap_err();
        assert!(err.contains("is not a coverage record"), "{err}");

        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(read_coverage(&link, me).is_err(), "a record was read through a link");
    }

    #[test]
    fn default_protection_is_told_in_plain_words() {
        let on = Seen::Verified {
            tier: B0Tier::T1Lsm,
            enforcement: Enforcement::Blocking,
            reason: None,
            degraded: 0,
        };
        assert_eq!(protection(&on), (Level::Good, "ON".to_owned(), Vec::new()));
        let learning = Seen::Verified {
            tier: B0Tier::T2,
            enforcement: Enforcement::DetectOnly,
            reason: Some(DetectOnlyReason::BaselinePending),
            degraded: DegradedRow::A2RootUnlink.mask() | DegradedRow::TaintedRootT2.mask(),
        };
        let (level, verdict, lines) = protection(&learning);
        assert_eq!((level, verdict.as_str(), lines.len()), (Level::Good, "ON (reduced)", 6));
        assert!(lines.iter().any(|l| l.starts_with("first start")));
        assert_eq!(lines.get(3).map(String::as_str), Some("reduced on this system (2):"));
        assert!(
            lines.get(4).is_some_and(|l| l.contains("switch protection off")),
            "D-ROOT first"
        );
        assert!(lines.get(5).is_some_and(|l| l.contains("backups")));
        let off = Seen::Verified {
            tier: B0Tier::Off,
            enforcement: Enforcement::DetectOnly,
            reason: Some(DetectOnlyReason::DefaultProtectionOff),
            degraded: 0,
        };
        assert_eq!(protection(&off).0, Level::Bad);
        let (level, verdict, _) = protection(&Seen::Absent);
        assert_eq!((level, verdict.as_str()), (Level::Bad, "OFF"));
        assert_eq!(protection(&Seen::Untrusted("PeerNotRoot".into())).0, Level::Bad);
    }

    #[test]
    fn the_lsm_hint_names_the_command_line_to_use() {
        let k = |active: Option<&str>, built| KernelLsm {
            active: active.map(str::to_owned),
            built,
        };
        assert!(
            lsm_hint(&k(Some("lockdown,capability,landlock,yama,apparmor"), Some(true)))
                .contains("lsm=lockdown,capability,landlock,yama,apparmor,bpf to the kernel command line")
        );
        assert!(lsm_hint(&k(Some("capability,yama"), None)).contains("lsm=capability,yama,bpf"));
        assert!(lsm_hint(&k(Some("capability,yama"), Some(false))).contains("built without the BPF LSM"));
        assert!(lsm_hint(&k(None, None)).contains("lsm=...,bpf"));
        assert!(lsm_hint(&k(Some("capability,bpf"), Some(true))).contains("lsm=...,bpf"));
    }

    #[test]
    fn the_pid_is_read_from_at_most_64_bytes() {
        assert_eq!(parse_pid(&b"4242\n"[..]), Some(4242));
        assert_eq!(parse_pid(&b"  17  "[..]), Some(17));
        assert_eq!(parse_pid(&b""[..]), None);
        assert_eq!(parse_pid(&b"x17"[..]), None);
        let padded = format!("{:>64}", "9");
        assert_eq!(parse_pid(padded.as_bytes()), Some(9));
        let long = format!("{:>65}", "9");
        assert_eq!(parse_pid(long.as_bytes()), None, "more than 64 bytes");
        // An endless source is read only up to the cap.
        assert_eq!(parse_pid(std::io::repeat(b'1')), None);
    }

    #[cfg(unix)]
    #[test]
    fn the_pid_file_is_never_read_through_a_link_or_from_a_fifo() {
        let dir = tempfile::tempdir().unwrap();
        let trust = DataDirTrust::assess(dir.path());
        if !trust.is_trusted() {
            // TMPDIR on a path another user can change: nothing to compare.
            return;
        }
        assert!(read_pid(&trust).is_none(), "no PID file");
        std::fs::write(dir.path().join(PID_FILE), "4242\n").unwrap();
        assert_eq!(read_pid(&trust).map(|(pid, _)| pid), Some(4242));

        let other = tempfile::tempdir().unwrap();
        std::fs::write(other.path().join("pid"), "4242\n").unwrap();
        std::fs::remove_file(dir.path().join(PID_FILE)).unwrap();
        std::os::unix::fs::symlink(other.path().join("pid"), dir.path().join(PID_FILE)).unwrap();
        assert!(read_pid(&trust).is_none(), "read through a link");

        std::fs::remove_file(dir.path().join(PID_FILE)).unwrap();
        std::os::unix::fs::symlink("/dev/zero", dir.path().join(PID_FILE)).unwrap();
        assert!(read_pid(&trust).is_none(), "a link to a device");

        std::fs::remove_file(dir.path().join(PID_FILE)).unwrap();
        let status = std::process::Command::new("mkfifo")
            .arg(dir.path().join(PID_FILE))
            .status()
            .unwrap();
        assert!(status.success());
        // Returns at once: a FIFO without a writer is not waited on.
        assert!(read_pid(&trust).is_none(), "a FIFO");
    }
}
