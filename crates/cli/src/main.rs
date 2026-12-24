// CLI binary — printing to stdout/stderr is the primary interface.
#![allow(clippy::print_stdout, clippy::print_stderr)]
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result};
use clap::{Parser, Subcommand};

mod commands;
mod embedded_rules;
mod first_run;
mod logredact;
mod output;

/// Subcommands for quarantine management.
#[derive(Subcommand)]
pub enum QuarantineAction {
    /// List all quarantined files.
    List,
    /// Restore a quarantined file to its original location.
    Restore {
        /// Quarantine entry ID.
        id: String,
        /// Restore to an alternate path instead of the original location.
        #[arg(long)]
        to: Option<PathBuf>,
        /// Replace an existing file at the target (asks first unless --yes).
        #[arg(long)]
        overwrite: bool,
        /// Answer yes to the question before replacing an existing file
        /// (only that question).
        #[arg(long)]
        yes: bool,
        /// Running as root, restore into a root-owned directory without asking
        /// (only the directory the first attempt resolved).
        #[arg(long)]
        allow_root_owned_directory: bool,
        /// Running as root, give the restored file to the target directory's
        /// owner without asking, even when that user could not read it before.
        #[arg(long)]
        allow_owner_change: bool,
    },
    /// Permanently delete a quarantined file.
    Delete {
        /// Quarantine entry ID.
        id: String,
    },
    /// Permanently delete all quarantined files.
    DeleteAll {
        /// Skip confirmation prompt.
        #[arg(long)]
        yes: bool,
    },
    /// Show quarantine statistics.
    Stats,
    /// Reseal entries written by earlier versions in the current vault
    /// format (entries are never lost; an interrupted run is resumed).
    Migrate,
}

/// Subcommands of `sd shell-hook`.
#[derive(Subcommand)]
pub enum ShellHookAction {
    /// Print the snippet for bash (add `eval "$(sd shell-hook bash)"` to ~/.bashrc).
    Bash,
    /// Print the snippet for zsh (add `eval "$(sd shell-hook zsh)"` to ~/.zshrc).
    Zsh,
    /// Check one command line and print a warning when it runs downloaded code.
    /// Never blocks: the exit status is 0 either way.
    Check {
        /// The command line, after `--`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        line: Vec<String>,
    },
}

/// Subcommands of the trust index (default protection).
#[derive(Subcommand)]
pub enum TrustAction {
    /// Run the first-run baseline: index installed packages and learn the
    /// clean programs in application locations (runs once).
    Baseline {
        /// Print the baseline counts as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show a program's trust class, reason, origin and object sets.
    Explain {
        /// The file to explain.
        path: PathBuf,
        /// Print as JSON.
        #[arg(long)]
        json: bool,
    },
    /// List identities in the trust index (root sees all; others see their
    /// own grants).
    List {
        /// Only this class (for example `learned`, `package-verified`).
        #[arg(long, value_parser = commands::trust::parse_class)]
        class: Option<prx_sd_sdk::TrustClassView>,
        /// At most this many entries.
        #[arg(long, default_value_t = 1000)]
        limit: usize,
        /// Print as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Trust a program you have checked (root): shows its fingerprint and
    /// binds the grant to it, for the user who ran sudo unless told otherwise.
    Allow {
        /// The program, or one application folder, to allow.
        #[arg(required_unless_present = "package")]
        path: Option<PathBuf>,
        /// Allow every program file of this installed package instead (one
        /// installed from a downloaded file: a browser, an editor).
        #[arg(long, conflicts_with_all = ["path", "send"])]
        package: Option<String>,
        /// Confirm a package grant without a terminal: the installed version
        /// the grant is for (a different one is refused).
        #[arg(long, requires = "package")]
        package_version: Option<String>,
        /// Why it is allowed (kept with the grant).
        #[arg(long)]
        reason: Option<String>,
        /// Allow it for this uid instead of the user who ran sudo.
        #[arg(long, conflicts_with = "all_users")]
        user: Option<u32>,
        /// Allow it for every user.
        #[arg(long)]
        all_users: bool,
        /// Confirm without a terminal: 16 or more leading hex characters of
        /// the file's SHA-256.
        #[arg(long)]
        fingerprint: Option<String>,
        /// Only let it send what it read (a program that read documents is
        /// refused the network); it stays restricted otherwise.
        #[arg(long, conflicts_with = "all_users")]
        send: bool,
    },
    /// Remove your grant and remembered answers for a program (root: all).
    Revoke {
        /// The file whose grants are removed.
        path: PathBuf,
    },
}

/// Subcommands for configuration management.
#[derive(Subcommand)]
pub enum ConfigAction {
    /// Display the current configuration.
    Show,
    /// Set a configuration key to a value.
    Set {
        /// Configuration key (dot-separated, e.g. "`scan.max_file_size`").
        key: String,
        /// New value for the key.
        value: String,
    },
    /// Reset configuration to defaults.
    Reset,
}

/// Subcommands for webhook alert management.
#[derive(Subcommand)]
pub enum WebhookAction {
    /// List configured webhook endpoints.
    List,
    /// Add a new webhook endpoint.
    Add {
        /// Webhook name (e.g., "my-slack").
        name: String,
        /// Webhook URL.
        url: String,
        /// Payload format: slack, discord, or generic.
        #[arg(long, default_value = "generic")]
        format: String,
    },
    /// Remove a webhook endpoint by name.
    Remove {
        /// Name of the webhook to remove.
        name: String,
    },
    /// Send a test alert to all enabled webhooks.
    Test,
}

/// Subcommands for email alert management.
#[derive(Subcommand)]
pub enum EmailAlertAction {
    /// Create or show the email alert configuration.
    Configure,
    /// Send a test alert email.
    Test,
    /// Send a custom alert email.
    Send {
        /// Threat name.
        threat_name: String,
        /// Threat level (e.g., Malicious, Suspicious).
        threat_level: String,
        /// File path that triggered the alert.
        file_path: String,
    },
}

/// Subcommands for adblock filter management.
#[derive(Subcommand)]
pub enum AdblockAction {
    /// Enable adblock: download lists + install DNS blocking (/etc/hosts).
    Enable,
    /// Disable adblock: remove DNS blocking entries.
    Disable,
    /// Force re-download all filter lists.
    Sync,
    /// Show engine statistics and status.
    Stats,
    /// Check if a URL/domain is blocked.
    Check {
        /// URL or domain to check.
        url: String,
    },
    /// Show recent blocked entries from log.
    Log {
        /// Number of entries to show.
        #[arg(short, long, default_value = "50")]
        count: usize,
    },
    /// Add a custom filter list source.
    Add {
        /// List name.
        name: String,
        /// URL to download from.
        url: String,
        /// Category: ads, tracking, malware, social.
        #[arg(long, default_value = "unknown")]
        category: String,
    },
    /// Remove a filter list source.
    Remove {
        /// List name to remove.
        name: String,
    },
}

/// Subcommands for scheduled scan management.
#[derive(Subcommand)]
pub enum ScheduleAction {
    /// Register a recurring scheduled scan.
    Add {
        /// Path to scan (e.g., /home).
        scan_path: String,
        /// Frequency: hourly, 4h, 12h, daily, weekly.
        #[arg(long, default_value = "weekly")]
        frequency: String,
    },
    /// Remove the scheduled scan.
    Remove,
    /// Show current schedule status.
    Status,
}

/// Subcommands for static AI model inspection.
#[derive(Subcommand)]
pub enum ModelAction {
    /// Statically inspect an AI model file or model repository (no model code is executed).
    Scan {
        /// Path to a model file (GGUF, `SafeTensors`, ONNX, `PyTorch`, ...) or model directory.
        path: PathBuf,
        /// Emit `sd.model-report/1` JSON.
        #[arg(long)]
        json: bool,
        /// Analysis profile: quick, standard, or deep.
        #[arg(long, default_value = "standard")]
        profile: String,
        /// Stream full file bytes to compute SHA-256 and verify full content.
        #[arg(long)]
        verify_content: bool,
    },
    /// Compare an SD static model report against a runtime load plan (UX03).
    Compare {
        /// Path to the `sd.model-report/1` JSON report.
        report: PathBuf,
        /// Path to the `sd.model-load-plan/1` JSON load plan.
        plan: PathBuf,
        /// Output comparison result as JSON.
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands for the Agent & Skill Change Center (`sd changes`, UX02).
#[derive(Subcommand)]
pub enum ChangesAction {
    /// List observed agent/skill changes.
    List {
        /// Show only pending items awaiting review.
        #[arg(long)]
        pending: bool,
        /// Output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show detailed diff, attribution, and revision metadata for one change.
    Show {
        /// Immutable change ID.
        change_id: String,
        /// Output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Conditionally approve an observed change matching the expected digest.
    Approve {
        /// Immutable change ID.
        change_id: String,
        /// Expected SHA-256 bundle digest seen during review.
        #[arg(long)]
        expected_digest: String,
        /// Expected declared version seen during review.
        #[arg(long)]
        expected_version: Option<String>,
        /// Optional idempotency request ID.
        #[arg(long)]
        request_id: Option<String>,
        /// Output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Revoke an existing approval by approval ID or change ID.
    Revoke {
        /// Approval ID or change ID to revoke.
        id: String,
        /// Optional revocation reason.
        #[arg(long)]
        reason: Option<String>,
        /// Output as JSON.
        #[arg(long)]
        json: bool,
    },
}

/// Subcommands for read-only operation history inspection and export (`sd history`, UX04).
#[derive(Subcommand)]
pub enum HistoryAction {
    /// Show operation timeline for an operation, batch, change, or quarantine ID (or `all`).
    Show {
        /// Operation, batch, change, or quarantine ID (or `all`).
        id: String,
        /// Output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Export operation history timeline (supports strict path/token redaction).
    Export {
        /// Operation, batch, change, or quarantine ID (or `all`).
        id: String,
        /// Strip absolute user paths, tokens, and secrets before export.
        #[arg(long)]
        redacted: bool,
        /// Optional output file path (prints JSON to stdout when omitted).
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

/// Subcommands for eBPF runtime management.
#[derive(Subcommand)]
pub enum RuntimeAction {
    /// Show eBPF runtime status, capabilities, and event metrics.
    Status,
}

/// Monitoring backend selection.
#[derive(Clone, Debug, Default)]
pub enum MonitorBackend {
    /// Automatically pick the best backend: fanotify → ebpf → notify, or ebpf first with `--ebpf-policy`.
    #[default]
    Auto,
    /// Cross-platform `notify` crate (inotify on Linux, `FSEvents` on macOS).
    Notify,
    /// eBPF-based kernel telemetry (Linux only, requires `--features ebpf`).
    Ebpf,
    /// Linux fanotify with permission-event blocking (requires `CAP_SYS_ADMIN`).
    Fanotify,
}

impl std::str::FromStr for MonitorBackend {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "notify" => Ok(Self::Notify),
            "ebpf" => Ok(Self::Ebpf),
            "fanotify" => Ok(Self::Fanotify),
            other => Err(format!(
                "unknown backend '{other}', expected: auto, notify, ebpf, fanotify"
            )),
        }
    }
}

/// Subcommands for community threat intelligence sharing.
#[derive(Subcommand)]
pub enum CommunityAction {
    /// Show community sharing configuration and enrollment status.
    Status,
    /// Enroll this machine with the community threat sharing API.
    Enroll,
    /// Disable community threat intelligence sharing.
    Disable,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a file or directory for threats.
    Scan {
        /// Path to scan (file or directory).
        path: PathBuf,
        /// Recurse into subdirectories (the default for directories; kept
        /// for compatibility).
        #[arg(short, long, overrides_with = "no_recursive")]
        recursive: bool,
        /// Scan only the files directly in the directory, not its
        /// subdirectories.
        #[arg(long, overrides_with = "recursive")]
        no_recursive: bool,
        /// Output results as JSON instead of human-readable text.
        #[arg(long, conflicts_with = "json_object")]
        json: bool,
        /// Output one JSON object with the results and a summary that counts skipped files.
        #[arg(long)]
        json_object: bool,
        /// Number of scanner threads (defaults to CPU count).
        #[arg(short, long)]
        threads: Option<usize>,
        /// Automatically quarantine detected threats.
        #[arg(long)]
        auto_quarantine: bool,
        /// Auto-remediate threats (kill process, quarantine, report persistence entries; persistence handling is report-only).
        #[arg(long)]
        remediate: bool,
        /// Glob patterns to exclude from scanning.
        #[arg(short, long)]
        exclude: Vec<String>,
        /// Scan the product's own data (rule files, audit log, update staging, Apple rule stores) for this run.
        #[arg(long)]
        no_default_exclusions: bool,
        /// Export results as HTML report to this path.
        #[arg(long)]
        report: Option<PathBuf>,
        /// Exit 1 when a threat is found, 3 when the scan is incomplete, 2 on an error (default: 0 unless the command fails).
        #[arg(long)]
        strict_exit: bool,
    },
    /// Start real-time file system monitoring.
    Monitor {
        /// Paths to monitor for file system events.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// Block malicious programs before they start (requires root + fanotify).
        #[arg(long)]
        block: bool,
        /// Run as a background daemon.
        #[arg(long)]
        daemon: bool,
        /// Monitoring backend: auto, notify, or ebpf.
        #[arg(long, default_value = "auto")]
        backend: MonitorBackend,
        /// Path to an eBPF policy TOML file for runtime response rules.
        #[arg(long)]
        ebpf_policy: Option<PathBuf>,
    },
    /// Manage quarantined files.
    Quarantine {
        #[command(subcommand)]
        action: QuarantineAction,
    },
    /// Inspect and manage the trust index of default protection.
    Trust {
        #[command(subcommand)]
        action: TrustAction,
    },
    /// Restore the files a program running under default protection changed,
    /// deleted or created (Linux, root).
    Recover {
        /// The process tree to restore (`sd recover --list` shows them).
        #[arg(long, conflicts_with = "list")]
        tree: Option<u64>,
        /// List the trees with recorded changes.
        #[arg(long)]
        list: bool,
        /// Print what would be restored and removed; change nothing.
        #[arg(long)]
        dry_run: bool,
        /// JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Show default protection's notices for you as desktop notifications
    /// (started with your desktop session).
    Agent {
        /// Print your recent notices and exit.
        #[arg(long)]
        list: bool,
    },
    /// Warn before a command line runs code straight from the network
    /// (`curl … | sh`); prints a snippet for the shell's start-up file.
    ShellHook {
        #[command(subcommand)]
        action: ShellHookAction,
    },
    /// Check for and apply signature database updates.
    Update {
        /// Only check whether an update is available; do not download.
        #[arg(long)]
        check_only: bool,
        /// Force re-download even if signatures are already up to date.
        #[arg(long)]
        force: bool,
        /// Override the update server URL.
        #[arg(long)]
        server_url: Option<String>,
        /// Update from an offline directory containing a signed mirror layout.
        #[arg(long, value_name = "DIR")]
        from_dir: Option<PathBuf>,
    },
    /// Manage engine configuration.
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// Display engine version, signature database status, YARA rule counts and system info.
    Info {
        /// Print one JSON object instead of text.
        #[arg(long)]
        json: bool,
        /// Build the scan engine once and write the YARA counts
        /// (`yara-summary.json`) before showing them.
        #[arg(long)]
        refresh: bool,
    },
    /// Import hash signatures from a blocklist file into the signature database.
    Import {
        /// Path to the blocklist file (one "`hex_hash` `malware_name`" per line).
        path: PathBuf,
    },
    /// Import `ClamAV` signature files (.cvd, .hdb, .hsb) into the database.
    ImportClamav {
        /// Paths to `ClamAV` signature files (main.cvd, daily.cvd, .hdb, .hsb).
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
    /// Manage scheduled scans (add, remove, status).
    Schedule {
        #[command(subcommand)]
        action: ScheduleAction,
    },
    /// Manage remediation policy (show, set, reset).
    Policy {
        /// Action: show, set, reset.
        action: String,
        /// Key to set (for 'set' action).
        key: Option<String>,
        /// Value to set (for 'set' action).
        value: Option<String>,
    },
    /// Run as a background daemon with real-time monitoring and auto-updates.
    Daemon {
        /// Paths to monitor for file system events (default: /home, /tmp).
        #[arg(default_values_os_t = vec![
            PathBuf::from("/home"),
            PathBuf::from("/tmp"),
        ])]
        paths: Vec<PathBuf>,
        /// Interval in hours between automatic signature updates.
        #[arg(long, default_value = "4", value_parser = clap::value_parser!(u32).range(1..=8760))]
        update_hours: u32,
        /// Enable eBPF-based runtime behaviour monitoring (Linux only).
        #[arg(long)]
        ebpf: bool,
        /// If eBPF fails to start, continue with file-only monitoring instead of aborting.
        #[arg(long)]
        ebpf_fail_open: bool,
        /// Path to an eBPF policy TOML file for runtime response rules.
        #[arg(long)]
        ebpf_policy: Option<PathBuf>,
    },
    /// Scan USB/removable devices.
    ScanUsb {
        /// Device path (e.g., /dev/sdb1). Scans all USB devices if omitted.
        device: Option<String>,
        /// Automatically quarantine detected threats.
        #[arg(long)]
        auto_quarantine: bool,
    },
    /// Scan process memory for threats (Linux only, requires root).
    #[cfg(target_os = "linux")]
    ScanMemory {
        /// Scan a specific process by PID. Scans all if omitted.
        #[arg(long)]
        pid: Option<u32>,
        /// Output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Check for rootkit indicators (kernel modules, hidden processes).
    #[cfg(target_os = "linux")]
    CheckRootkit {
        /// Output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Manage webhook alert endpoints.
    Webhook {
        #[command(subcommand)]
        action: WebhookAction,
    },
    /// Manage email alert configuration and send alerts via SMTP.
    EmailAlert {
        #[command(subcommand)]
        action: EmailAlertAction,
    },
    /// Generate HTML report from JSON scan results.
    Report {
        /// Output HTML file path.
        output: PathBuf,
        /// Input JSON file (or - for stdin).
        #[arg(long, default_value = "-")]
        input: String,
    },
    /// Show daemon status (running/stopped, PID, signature version, threats blocked).
    Status {
        /// Also show which file systems real-time monitoring covers (Linux
        /// fanotify: watched, skipped and failed file systems).
        #[arg(short, long)]
        verbose: bool,
    },
    /// Check GitHub Releases for a newer sd binary (installing it is refused until release binaries are signed).
    SelfUpdate {
        /// Only check if an update is available, and name the release asset for this platform.
        #[arg(long)]
        check_only: bool,
    },
    /// Install file manager right-click scan integration.
    InstallIntegration,
    /// Manage adblock/malware domain filter lists.
    Adblock {
        #[command(subcommand)]
        action: AdblockAction,
    },
    /// Manage community threat intelligence sharing.
    Community {
        #[command(subcommand)]
        action: CommunityAction,
    },
    /// Statically inspect AI model files and repositories.
    Model {
        #[command(subcommand)]
        action: ModelAction,
    },
    /// Manage eBPF runtime (status, diagnostics).
    Runtime {
        #[command(subcommand)]
        action: RuntimeAction,
    },
    /// Open the interactive terminal interface.
    Tui {
        /// Paths to put into the Scan screen's target.
        #[arg(value_name = "PATHS")]
        paths: Vec<PathBuf>,
        /// Screen to open first.
        #[arg(long, value_parser = screen_parser())]
        screen: Option<prx_sd_tui::Screen>,
        /// ASCII borders and markers only.
        #[arg(long)]
        ascii: bool,
        /// No colour (the `NO_COLOR` environment variable has the same effect).
        #[arg(long)]
        no_color: bool,
        /// Disable every state-changing action.
        #[arg(long)]
        read_only: bool,
        /// Colour theme: sublime (default), light, plain.
        #[arg(long)]
        theme: Option<String>,
        /// Language, for example en or zh-CN (default: from the environment).
        #[arg(long)]
        lang: Option<String>,
        /// Panic after the first frame (checks terminal restoration; debug builds only).
        #[cfg(debug_assertions)]
        #[arg(long, hide = true)]
        debug_panic: bool,
    },
    /// Start local DNS proxy with adblock + IOC + custom blocklist filtering.
    DnsProxy {
        /// Listen address (default: 127.0.0.1:53).
        #[arg(long, default_value = "127.0.0.1:53")]
        listen: String,
        /// Upstream DNS server (default: 8.8.8.8:53).
        #[arg(long, default_value = "8.8.8.8:53")]
        upstream: String,
        /// Path for the JSONL query log [default: dns-proxy.log in the data
        /// directory]. An existing file must be a regular file owned by this
        /// user with one name; a link is never followed.
        #[arg(long)]
        log_path: Option<PathBuf>,
    },
    /// Show read-only runtime health, per-field configuration adoption, and reload status.
    Doctor {
        /// Output diagnostics as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Inspect, approve, or revoke Agent & Skill changes (Change Center, UX02).
    Changes {
        #[command(subcommand)]
        action: ChangesAction,
    },
    /// Inspect or export read-only operation history timelines (UX04).
    History {
        #[command(subcommand)]
        action: HistoryAction,
    },
}

/// Value parser for `sd tui --screen`: the screen names, case-insensitive.
fn screen_parser() -> impl clap::builder::TypedValueParser<Value = prx_sd_tui::Screen> {
    use clap::builder::TypedValueParser as _;
    clap::builder::PossibleValuesParser::new(prx_sd_tui::Screen::ALL.map(prx_sd_tui::Screen::name))
        .map(|name| prx_sd_tui::Screen::from_name(&name).unwrap_or_default())
}

#[derive(Parser)]
#[command(name = "sd", version, about = "Sylvode SD: Open-source Rust antivirus engine")]
struct Cli {
    #[command(subcommand)]
    command: Commands,

    /// Logging level: trace, debug, info, warn, error.
    #[arg(long, default_value = "warn", global = true)]
    log_level: String,

    /// Base data directory (signatures, quarantine, config). Defaults to ~/.prx-sd/, and for root to the
    /// packaged service's /etc/prx-sd when it is installed.
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
}

impl Cli {
    /// The data directory: `--data-dir`, the packaged service's for root
    /// ([`packaged_data_dir`]), or `~/.prx-sd`. Creates nothing.
    fn data_dir_path(&self) -> PathBuf {
        self.data_dir.as_ref().map_or_else(
            || {
                if let Some(dir) = packaged_data_dir() {
                    return dir;
                }
                let home = std::env::var("HOME")
                    .or_else(|_| std::env::var("USERPROFILE"))
                    .unwrap_or_else(|_| "/tmp".to_string());
                PathBuf::from(home).join(".prx-sd")
            },
            Clone::clone,
        )
    }
}

/// The data directory of the packaged service (`prx-sd.service`).
#[cfg(target_os = "linux")]
const PACKAGED_DATA_DIR: &str = "/etc/prx-sd";

/// For root, the packaged service's data directory when the packages
/// installed it (a root-owned directory nobody else can write): `sudo sd
/// trust allow`, `sudo sd recover` and the other administration commands
/// then act on the store the service uses, not on root's own.
#[cfg(target_os = "linux")]
fn packaged_data_dir() -> Option<PathBuf> {
    (prx_sd_safefs::fsat::effective_uid() == 0 && packaged_dir_present()).then(|| PathBuf::from(PACKAGED_DATA_DIR))
}

/// Whether the packages installed the service's data directory (root-owned,
/// writable by nobody else).
#[cfg(target_os = "linux")]
fn packaged_dir_present() -> bool {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::symlink_metadata(PACKAGED_DATA_DIR).is_ok_and(|md| md.is_dir() && md.uid() == 0 && md.mode() & 0o022 == 0)
}

#[cfg(not(target_os = "linux"))]
const fn packaged_data_dir() -> Option<PathBuf> {
    None
}

/// Refuses a trust query or change of a user other than root, without
/// `--data-dir`, while the packaged service is installed: protection uses
/// the service's records, which only root can read, so an answer from the
/// user's own `~/.prx-sd` would be wrong.
#[cfg(target_os = "linux")]
fn service_records_only(explicit_dir: bool, command: &str) -> Result<()> {
    if explicit_dir || prx_sd_safefs::fsat::effective_uid() == 0 || !packaged_dir_present() {
        return Ok(());
    }
    anyhow::bail!(
        "default protection keeps its trust records in {PACKAGED_DATA_DIR}, which only root can read: run `sudo sd trust {command}`"
    )
}

#[cfg(not(target_os = "linux"))]
#[expect(clippy::unnecessary_wraps, reason = "the Linux version refuses")]
const fn service_records_only(_explicit_dir: bool, _command: &str) -> Result<()> {
    Ok(())
}

/// Create the data directory and run first-time initialization if it is
/// empty or missing essential subdirectories ([`first_run::prepare`]): only
/// in a data directory that is trusted for this user and owned by it, and
/// never through a link.
fn prepare_data_dir(data_dir: &Path) -> Result<()> {
    first_run::prepare(data_dir)
}

/// The first-run line that names the data directory. The path is printed
/// with control characters, escape sequences and bidi controls shown as
/// visible escapes: it is chosen by whoever named the directory and is
/// printed on the user's terminal (just before the TUI starts, for `sd tui`).
pub(crate) fn created_dirs_line(data_dir: &Path) -> String {
    format!(
        "  Created data directories at {}",
        prx_sd_tui::terminal_safe_path(data_dir)
    )
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // Initialise tracing with the requested log level. Not for the TUI: a log
    // line on stdout would corrupt the screen while the TUI owns it.
    if !matches!(cli.command, Commands::Tui { .. }) {
        let filter = tracing_subscriber::EnvFilter::try_new(&cli.log_level)
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));

        // Logs go to stderr so that stdout carries only command output (for
        // example `sd scan --json`). In the journal, without personal data.
        if logredact::wanted() {
            use tracing_subscriber::field::MakeExt as _;
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_target(false)
                .with_ansi(false)
                .fmt_fields(tracing_subscriber::fmt::format::debug_fn(logredact::field).delimited(" "))
                .with_writer(std::io::stderr)
                .init();
        } else {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_target(false)
                .with_writer(std::io::stderr)
                .init();
        }
    }

    // The shell hook runs before command lines: no data directory setup or writes.
    if let Commands::ShellHook { action } = &cli.command {
        match action {
            ShellHookAction::Bash => commands::shell_hook::run_snippet(commands::shell_hook::Shell::Bash),
            ShellHookAction::Zsh => commands::shell_hook::run_snippet(commands::shell_hook::Shell::Zsh),
            ShellHookAction::Check { line } => commands::shell_hook::run_check(line, &cli.data_dir_path()).await,
        }
        return Ok(());
    }

    let data_dir = cli.data_dir_path();
    let explicit_dir = cli.data_dir.is_some();
    let strict_scan = matches!(cli.command, Commands::Scan { strict_exit: true, .. });
    // `sd tui` and read-only diagnostics/queries do not create data directories.
    if !matches!(
        cli.command,
        Commands::Tui { .. }
            | Commands::Doctor { .. }
            | Commands::History { .. }
            | Commands::Changes {
                action: ChangesAction::List { .. } | ChangesAction::Show { .. }
            }
            | Commands::Model {
                action: ModelAction::Compare { .. }
            }
    ) && let Err(e) = prepare_data_dir(&data_dir)
    {
        if strict_scan {
            eprintln!("Error: {e:#}");
            std::process::exit(2);
        }
        return Err(e);
    }

    match cli.command {
        Commands::Scan {
            path,
            recursive: _,
            no_recursive,
            json,
            json_object,
            threads,
            auto_quarantine,
            remediate,
            exclude,
            no_default_exclusions,
            report,
            strict_exit,
        } => {
            let output_form = if json_object {
                commands::scan::ScanOutput::JsonObject
            } else if json {
                commands::scan::ScanOutput::Json
            } else {
                commands::scan::ScanOutput::Text
            };
            let outcome = commands::scan::run(
                path,
                !no_recursive,
                output_form,
                threads,
                auto_quarantine,
                remediate,
                exclude,
                !no_default_exclusions,
                report,
                &data_dir,
            )
            .await;
            if !strict_exit {
                return outcome.map(|_| ());
            }
            // `--strict-exit` (audit 2026-12-14 A06): the outcome is the exit
            // status, and an error is 2, never the 1 of a detection.
            let code = match outcome {
                Ok(outcome) => outcome.exit_code(),
                Err(e) => {
                    eprintln!("Error: {e:#}");
                    2
                }
            };
            let _ = std::io::Write::flush(&mut std::io::stdout());
            std::process::exit(code)
        }
        Commands::Monitor {
            paths,
            block,
            daemon,
            backend,
            ebpf_policy,
        } => commands::realtime::run(paths, block, daemon, backend, ebpf_policy, &data_dir).await,
        Commands::Quarantine { action } => commands::quarantine::run(action, &data_dir),
        Commands::Trust { action } => match action {
            TrustAction::Baseline { json } => commands::trust::run_baseline(&data_dir, json).await,
            TrustAction::Explain { path, json } => {
                service_records_only(explicit_dir, "explain <PATH>")?;
                commands::trust::run_explain(&data_dir, &path, json).await
            }
            TrustAction::List { class, limit, json } => {
                service_records_only(explicit_dir, "list")?;
                commands::trust::run_list(&data_dir, class, limit, json).await
            }
            TrustAction::Allow {
                path,
                package,
                package_version,
                reason,
                user,
                all_users,
                fingerprint,
                send,
            } => {
                let target = match (all_users, user) {
                    (true, _) => commands::trust::GrantFor::Everyone,
                    (false, Some(u)) => commands::trust::GrantFor::Uid(u),
                    (false, None) => commands::trust::GrantFor::Invoker,
                };
                let what = if send {
                    commands::trust::Allow::Send
                } else {
                    commands::trust::Allow::Trust
                };
                match (package, path) {
                    (Some(name), _) => {
                        commands::trust::run_allow_package(
                            &data_dir,
                            &name,
                            package_version,
                            reason,
                            target,
                            fingerprint,
                        )
                        .await
                    }
                    (None, Some(path)) => {
                        commands::trust::run_allow(&data_dir, &path, reason, target, fingerprint, what).await
                    }
                    (None, None) => Err(anyhow::anyhow!("name a program, a folder, or --package")),
                }
            }
            TrustAction::Revoke { path } => {
                service_records_only(explicit_dir, "revoke <PATH>")?;
                commands::trust::run_revoke(&data_dir, &path).await
            }
        },
        Commands::ShellHook { .. } => Ok(()),
        #[cfg(unix)]
        Commands::Agent { list: true } => commands::agent::run_list(),
        #[cfg(unix)]
        Commands::Agent { list: false } => tokio::task::spawn_blocking(commands::agent::run)
            .await
            .map_err(|e| anyhow::anyhow!("the agent stopped: {e}"))?,
        #[cfg(not(unix))]
        Commands::Agent { .. } => anyhow::bail!("sd agent needs Linux"),
        #[cfg(unix)]
        Commands::Recover {
            tree,
            list,
            dry_run,
            json,
        } => commands::recover::run(commands::recover::Request {
            tree,
            list,
            dry_run,
            json,
        }),
        #[cfg(not(unix))]
        Commands::Recover { .. } => anyhow::bail!("sd recover needs Linux"),
        Commands::Update {
            check_only,
            force,
            server_url,
            from_dir,
        } => commands::update::run(check_only, force, server_url, from_dir, &data_dir).await,
        Commands::Config { action } => commands::config::run(action, &data_dir),
        Commands::Info { json, refresh } => commands::info::run(&data_dir, json, refresh),
        Commands::Import { path } => commands::import::run(&path, &data_dir),
        Commands::ImportClamav { paths } => commands::import_clamav::run(&paths, &data_dir),
        Commands::Schedule { action } => match action {
            ScheduleAction::Add { scan_path, frequency } => {
                commands::schedule::run_add(&scan_path, &frequency, &data_dir)
            }
            ScheduleAction::Remove => commands::schedule::run_remove(),
            ScheduleAction::Status => commands::schedule::run_status(),
        },
        Commands::Policy { action, key, value } => {
            commands::policy::run(&action, key.as_deref(), value.as_deref(), &data_dir)
        }
        Commands::ScanUsb {
            device,
            auto_quarantine,
        } => commands::scan_usb::run(device.as_deref(), auto_quarantine, &data_dir).await,
        Commands::Daemon {
            paths,
            update_hours,
            ebpf,
            ebpf_fail_open,
            ebpf_policy,
        } => commands::daemon::run(&data_dir, paths, update_hours, ebpf, ebpf_fail_open, ebpf_policy).await,
        #[cfg(target_os = "linux")]
        Commands::ScanMemory { pid, json } => commands::memscan::run(pid, json, &data_dir),
        #[cfg(target_os = "linux")]
        Commands::CheckRootkit { json } => commands::rootkit::run(json, &data_dir),
        Commands::Webhook { action } => match action {
            WebhookAction::List => commands::webhook::run_list(&data_dir),
            WebhookAction::Add { name, url, format } => commands::webhook::run_add(&name, &url, &format, &data_dir),
            WebhookAction::Remove { name } => commands::webhook::run_remove(&name, &data_dir),
            WebhookAction::Test => commands::webhook::run_test(&data_dir).await,
        },
        Commands::EmailAlert { action } => match action {
            EmailAlertAction::Configure => commands::email_alert::run_configure(&data_dir),
            EmailAlertAction::Test => commands::email_alert::run_test(&data_dir).await,
            EmailAlertAction::Send {
                threat_name,
                threat_level,
                file_path,
            } => commands::email_alert::run_send(&threat_name, &threat_level, &file_path, &data_dir).await,
        },
        Commands::Report { output, input } => commands::report::run(&output, &input),
        Commands::Status { verbose } => commands::status::run(&data_dir, verbose).await,
        Commands::SelfUpdate { check_only } => commands::self_update::run(check_only, &data_dir).await,
        Commands::InstallIntegration => commands::integration::run(&data_dir),
        // The adblock commands download lists with a blocking HTTP client,
        // which must neither run nor be dropped on the async runtime's
        // threads: the whole command runs on a blocking thread.
        Commands::Adblock { action } => tokio::task::spawn_blocking(move || match action {
            AdblockAction::Enable => commands::adblock::run_enable(&data_dir),
            AdblockAction::Disable => commands::adblock::run_disable(&data_dir),
            AdblockAction::Sync => commands::adblock::run_sync(&data_dir),
            AdblockAction::Stats => commands::adblock::run_stats(&data_dir),
            AdblockAction::Check { url } => commands::adblock::run_check(&url, &data_dir),
            AdblockAction::Log { count } => commands::adblock::run_log(&data_dir, count),
            AdblockAction::Add { name, url, category } => commands::adblock::run_add(&name, &url, &category, &data_dir),
            AdblockAction::Remove { name } => commands::adblock::run_remove(&name, &data_dir),
        })
        .await
        .context("the adblock command stopped unexpectedly")?,
        Commands::Community { action } => match action {
            CommunityAction::Status => commands::community::run_status(&data_dir),
            CommunityAction::Enroll => commands::community::run_enroll(&data_dir).await,
            CommunityAction::Disable => commands::community::run_disable(&data_dir),
        },
        Commands::Model { action } => match action {
            ModelAction::Scan {
                path,
                json,
                profile,
                verify_content,
            } => commands::model::run_scan(&path, json, &profile, verify_content),
            ModelAction::Compare { report, plan, json } => commands::model::run_compare(&report, &plan, json),
        },
        Commands::Runtime { action } => match action {
            RuntimeAction::Status => commands::runtime::run_status().await,
        },
        Commands::DnsProxy {
            listen,
            upstream,
            log_path,
        } => commands::dns_proxy::run(&listen, &upstream, log_path.as_deref(), &data_dir).await,
        Commands::Doctor { json } => commands::doctor::run(&data_dir, json).await,
        Commands::Changes { action } => match action {
            ChangesAction::List { pending, json } => commands::changes::run_list(&data_dir, pending, json),
            ChangesAction::Show { change_id, json } => commands::changes::run_show(&data_dir, &change_id, json),
            ChangesAction::Approve {
                change_id,
                expected_digest,
                expected_version,
                request_id,
                json,
            } => commands::changes::run_approve(
                &data_dir,
                &change_id,
                &expected_digest,
                expected_version.as_deref(),
                request_id.as_deref(),
                json,
            ),
            ChangesAction::Revoke { id, reason, json } => {
                commands::changes::run_revoke(&data_dir, &id, reason.as_deref(), json)
            }
        },
        Commands::History { action } => match action {
            HistoryAction::Show { id, json } => commands::history::run_show(&data_dir, &id, json),
            HistoryAction::Export { id, redacted, output } => {
                commands::history::run_export(&data_dir, &id, redacted, output.as_deref())
            }
        },
        Commands::Tui {
            paths,
            screen,
            ascii,
            no_color,
            read_only,
            theme,
            lang,
            #[cfg(debug_assertions)]
            debug_panic,
        } => {
            let mut opts = prx_sd_tui::TuiOptions::new(data_dir);
            opts.paths = paths;
            opts.screen = screen;
            opts.ascii = ascii;
            opts.no_color = no_color;
            opts.read_only = read_only;
            opts.theme = theme;
            opts.lang = lang;
            #[cfg(debug_assertions)]
            {
                opts.debug_panic = debug_panic;
            }
            commands::tui::run(opts, prepare_data_dir)
                .await
                .map(|never| match never {})
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `--recursive` was a flag that defaulted to true and could not be
    /// turned off; `--no-recursive` turns it off, the last of the two wins.
    #[test]
    fn scan_recursion_can_be_turned_off() {
        use clap::Parser as _;
        let no_recursive = |args: &[&str]| match Cli::try_parse_from(args).unwrap().command {
            Commands::Scan { no_recursive, .. } => no_recursive,
            _ => panic!("not a scan"),
        };
        assert!(!no_recursive(&["sd", "scan", "/x"]));
        assert!(!no_recursive(&["sd", "scan", "-r", "/x"]));
        assert!(!no_recursive(&["sd", "scan", "/x", "--recursive"]));
        assert!(no_recursive(&["sd", "scan", "/x", "--no-recursive"]));
        assert!(!no_recursive(&["sd", "scan", "/x", "--no-recursive", "--recursive"]));
        assert!(no_recursive(&["sd", "scan", "--recursive", "/x", "--no-recursive"]));
    }

    #[test]
    fn first_run_line_escapes_hostile_data_dir() {
        let line = created_dirs_line(Path::new("/tmp/h\u{1b}]0;x\u{7}\u{1b}[2J\u{202e}evil"));
        assert!(
            !line
                .chars()
                .any(|c| c.is_control() || ('\u{202a}'..='\u{202e}').contains(&c)),
            "{line:?}"
        );
        assert!(line.contains("\\x1b]0;x\\x07") && line.ends_with("evil"), "{line}");
        assert_eq!(
            created_dirs_line(Path::new("/home/a/.prx-sd")),
            "  Created data directories at /home/a/.prx-sd"
        );
    }
}
