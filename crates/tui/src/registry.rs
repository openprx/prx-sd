//! The action registry (plan 6.3): one static table of every action, with
//! its id, translated title and footer hint, owning screen, keys and
//! availability. The footer hints, the Help overlay, the command palette
//! and the key handling all read this table, so they cannot disagree.
//! Screen batches add their actions here.

use prx_sd_sdk::JobKind;

use crate::app::App;
use crate::cli_commands;
use crate::i18n::{Msg, msg};
use crate::keys;
use crate::screen::Screen;
use crate::screens::{network, quarantine, scan, settings, signatures};

/// Where an action applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// On every screen.
    Global,
    /// On one screen (the palette switches to it first).
    Screen(Screen),
}

/// What an action does; carried out by `App::run_command`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Go(Screen),
    Previous,
    Next,
    Palette,
    Help,
    Quit,
    QuitNow,
    Redraw,
    Suspend,
    Dismiss,
    GoToJob(JobKind),
    StatusRefresh,
    LogsLevel,
    LogsFollow,
    ScanStart,
    ScanTarget,
    ScanRecursive,
    ScanReportClean,
    ScanCancel,
    ScanQuarantine,
    ScanDetails,
    ScanErrors,
    QuarantineRestore,
    QuarantineDelete,
    QuarantineDeleteAll,
    QuarantineFilter,
    SignaturesCheck,
    SignaturesUpdate,
    SignaturesCancel,
    NetworkEnable,
    NetworkDisable,
    NetworkSync,
    NetworkCheck,
    SettingsEdit,
    SettingsSave,
    SettingsDiscard,
    SettingsClearKey,
}

/// How an action appears in the footer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Footer {
    /// Not in the footer (Help and the palette still list it).
    Hidden,
    /// Its own hint. Lower priorities are kept longer; `NEVER_DROPPED`
    /// hints are never dropped.
    Shown(u8),
    /// Shown only while the action is available (`Esc` dismisses a status
    /// message only when there is one).
    WhenAvailable(u8),
    /// One hint for a group of actions (`1-8 Screens`, `[ ] Previous/next`),
    /// shown once, at the position of the group's first action.
    Group(Group),
}

/// Footer groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Group {
    Screens,
    Switch,
}

impl Group {
    pub(crate) const fn key(self) -> &'static str {
        match self {
            Self::Screens => keys::SCREENS,
            Self::Switch => keys::PREV_NEXT,
        }
    }

    pub(crate) const fn hint(self) -> Msg {
        match self {
            Self::Screens => msg::palette_global_screens_hint(),
            Self::Switch => msg::palette_global_switch_hint(),
        }
    }

    pub(crate) const fn priority(self) -> u8 {
        match self {
            Self::Screens => 1,
            Self::Switch => 4,
        }
    }
}

/// Footer hints with this priority are never dropped (`? Help`, `q Quit`;
/// batch 3a UI review, section 7 item 1).
pub const NEVER_DROPPED: u8 = 0;

/// One action.
#[derive(Debug)]
pub struct Action {
    /// Stable id, matched by the palette in every locale (`:status.refresh`).
    pub id: &'static str,
    pub scope: Scope,
    /// Key names (`keys.rs`); the first is shown. Empty: palette only.
    pub keys: &'static [&'static str],
    /// Title in the palette and Help.
    pub title: fn() -> Msg,
    /// Short label in the footer, when it has its own hint.
    pub hint: Option<fn() -> Msg>,
    pub command: Command,
    pub footer: Footer,
    /// Destructive: the palette and the key both go through a confirmation
    /// when it would lose work (quit while a job runs).
    pub destructive: bool,
    /// Changes state on disk or in the system: unavailable with
    /// `--read-only` ("read-only mode").
    pub state_changing: bool,
    /// `None` when available, else the reason (shown dimmed beside it).
    pub available: fn(&App) -> Option<Msg>,
    /// Extra words the palette matches (the CLI's vocabulary).
    pub aliases: &'static [&'static str],
}

impl Action {
    /// `None` when the action can run now, else the reason it cannot.
    pub(crate) fn unavailable(&self, app: &App) -> Option<Msg> {
        if self.state_changing && app.read_only {
            return Some(msg::palette_reason_read_only());
        }
        (self.available)(app)
    }

    /// The key shown for the action, if any.
    pub(crate) const fn key(&self) -> Option<&'static str> {
        self.keys.first().copied()
    }

    /// Whether the action applies on `screen`.
    pub(crate) fn applies_on(&self, screen: Screen) -> bool {
        match self.scope {
            Scope::Global => true,
            Scope::Screen(s) => s == screen,
        }
    }
}

const fn always(_: &App) -> Option<Msg> {
    None
}

const fn suspend_available(_: &App) -> Option<Msg> {
    if cfg!(unix) {
        None
    } else {
        Some(msg::palette_reason_not_on_this_platform())
    }
}

fn dismiss_available(app: &App) -> Option<Msg> {
    if app.status.current().is_some() {
        None
    } else {
        Some(msg::palette_reason_no_message())
    }
}

fn job_running(app: &App, kind: JobKind, reason: fn() -> Msg) -> Option<Msg> {
    if app.jobs.iter().any(|j| j.kind == kind) {
        None
    } else {
        Some(reason())
    }
}

const fn go(
    id: &'static str,
    screen: Screen,
    key: &'static [&'static str],
    title: fn() -> Msg,
    aliases: &'static [&'static str],
) -> Action {
    Action {
        id,
        scope: Scope::Global,
        keys: key,
        title,
        hint: None,
        command: Command::Go(screen),
        footer: Footer::Group(Group::Screens),
        destructive: false,
        state_changing: false,
        available: always,
        aliases,
    }
}

const fn go_job(id: &'static str, kind: JobKind, title: fn() -> Msg, available: fn(&App) -> Option<Msg>) -> Action {
    Action {
        id,
        scope: Scope::Global,
        keys: &[],
        title,
        hint: None,
        command: Command::GoToJob(kind),
        footer: Footer::Hidden,
        destructive: false,
        state_changing: false,
        available,
        aliases: &[],
    }
}

/// Every action, in footer and palette order.
pub static ACTIONS: [Action; 47] = [
    go(
        "screen.status",
        Screen::Status,
        &["1"],
        msg::common_screen_status,
        &["info", "dashboard"],
    ),
    go("screen.scan", Screen::Scan, &["2"], msg::common_screen_scan, &[]),
    go(
        "screen.quarantine",
        Screen::Quarantine,
        &["3"],
        msg::common_screen_quarantine,
        &["quarantine list"],
    ),
    go(
        "screen.protection",
        Screen::Protection,
        &["4"],
        msg::common_screen_protection,
        &["monitor", "daemon"],
    ),
    go(
        "screen.signatures",
        Screen::Signatures,
        &["5"],
        msg::common_screen_signatures,
        &["update", "signatures"],
    ),
    go(
        "screen.network",
        Screen::Network,
        &["6"],
        msg::common_screen_network,
        &["adblock", "dns"],
    ),
    go(
        "screen.settings",
        Screen::Settings,
        &["7"],
        msg::common_screen_settings,
        &["config"],
    ),
    go("screen.logs", Screen::Logs, &["8"], msg::common_screen_logs, &["log"]),
    Action {
        id: "global.palette",
        scope: Scope::Global,
        keys: &[keys::PALETTE, keys::PALETTE_ALT],
        title: msg::palette_global_palette_title,
        hint: Some(msg::palette_global_palette_hint),
        command: Command::Palette,
        footer: Footer::Shown(2),
        destructive: false,
        state_changing: false,
        available: always,
        aliases: &["commands"],
    },
    Action {
        id: "global.previous",
        scope: Scope::Global,
        keys: &[keys::PREVIOUS],
        title: msg::palette_global_previous_title,
        hint: None,
        command: Command::Previous,
        footer: Footer::Group(Group::Switch),
        destructive: false,
        state_changing: false,
        available: always,
        aliases: &[],
    },
    Action {
        id: "global.next",
        scope: Scope::Global,
        keys: &[keys::NEXT],
        title: msg::palette_global_next_title,
        hint: None,
        command: Command::Next,
        footer: Footer::Group(Group::Switch),
        destructive: false,
        state_changing: false,
        available: always,
        aliases: &[],
    },
    Action {
        id: "status.refresh",
        scope: Scope::Screen(Screen::Status),
        keys: &[keys::REFRESH],
        title: msg::palette_status_refresh_title,
        hint: Some(msg::palette_status_refresh_hint),
        command: Command::StatusRefresh,
        footer: Footer::Shown(3),
        destructive: false,
        state_changing: false,
        available: always,
        aliases: &[],
    },
    Action {
        id: "scan.start",
        scope: Scope::Screen(Screen::Scan),
        keys: &[keys::ENTER],
        title: msg::palette_scan_start_title,
        hint: Some(msg::palette_scan_start_hint),
        command: Command::ScanStart,
        footer: Footer::Shown(2),
        destructive: false,
        state_changing: false,
        available: scan::start_unavailable,
        aliases: &["start scan", "scan"],
    },
    Action {
        id: "scan.cancel",
        scope: Scope::Screen(Screen::Scan),
        keys: &[keys::CANCEL],
        title: msg::palette_scan_cancel_title,
        hint: Some(msg::palette_scan_cancel_hint),
        command: Command::ScanCancel,
        footer: Footer::WhenAvailable(1),
        destructive: false,
        state_changing: false,
        available: scan::cancel_unavailable,
        aliases: &["stop scan"],
    },
    Action {
        id: "scan.quarantine",
        scope: Scope::Screen(Screen::Scan),
        keys: &[keys::QUARANTINE],
        title: msg::palette_scan_quarantine_title,
        hint: Some(msg::palette_scan_quarantine_hint),
        command: Command::ScanQuarantine,
        footer: Footer::Shown(3),
        destructive: false,
        state_changing: true,
        available: scan::quarantine_unavailable,
        aliases: &["quarantine"],
    },
    Action {
        id: "scan.target",
        scope: Scope::Screen(Screen::Scan),
        keys: &[keys::TARGET],
        title: msg::palette_scan_target_title,
        hint: Some(msg::palette_scan_target_hint),
        command: Command::ScanTarget,
        footer: Footer::Shown(4),
        destructive: false,
        state_changing: false,
        available: always,
        aliases: &["path"],
    },
    Action {
        id: "scan.details",
        scope: Scope::Screen(Screen::Scan),
        keys: &[keys::DETAILS],
        title: msg::palette_scan_details_title,
        hint: Some(msg::palette_scan_details_hint),
        command: Command::ScanDetails,
        footer: Footer::Shown(4),
        destructive: false,
        state_changing: false,
        available: always,
        aliases: &["info"],
    },
    Action {
        id: "scan.errors",
        scope: Scope::Screen(Screen::Scan),
        keys: &[keys::ERRORS],
        title: msg::palette_scan_errors_title,
        hint: Some(msg::palette_scan_errors_hint),
        command: Command::ScanErrors,
        footer: Footer::Shown(4),
        destructive: false,
        state_changing: false,
        available: always,
        aliases: &["errors"],
    },
    Action {
        id: "scan.recursive",
        scope: Scope::Screen(Screen::Scan),
        keys: &[keys::RECURSIVE],
        title: msg::palette_scan_recursive_title,
        hint: Some(msg::palette_scan_recursive_hint),
        command: Command::ScanRecursive,
        footer: Footer::Shown(5),
        destructive: false,
        state_changing: false,
        available: scan::toggle_unavailable,
        aliases: &["recursive"],
    },
    Action {
        id: "scan.report-clean",
        scope: Scope::Screen(Screen::Scan),
        keys: &[keys::REPORT_CLEAN],
        title: msg::palette_scan_report_clean_title,
        hint: Some(msg::palette_scan_report_clean_hint),
        command: Command::ScanReportClean,
        footer: Footer::Shown(5),
        destructive: false,
        state_changing: false,
        available: scan::toggle_unavailable,
        aliases: &["clean files"],
    },
    Action {
        id: "quarantine.restore",
        scope: Scope::Screen(Screen::Quarantine),
        keys: &[keys::RESTORE],
        title: msg::palette_quarantine_restore_title,
        hint: Some(msg::palette_quarantine_restore_hint),
        command: Command::QuarantineRestore,
        footer: Footer::Shown(2),
        destructive: false,
        state_changing: true,
        available: quarantine::restore_unavailable,
        aliases: &["quarantine restore"],
    },
    Action {
        id: "quarantine.delete",
        scope: Scope::Screen(Screen::Quarantine),
        keys: &[keys::ENTRY_DELETE],
        title: msg::palette_quarantine_delete_title,
        hint: Some(msg::palette_quarantine_delete_hint),
        command: Command::QuarantineDelete,
        footer: Footer::Shown(2),
        destructive: false,
        state_changing: true,
        available: quarantine::delete_unavailable,
        aliases: &["quarantine delete"],
    },
    Action {
        id: "quarantine.delete-all",
        scope: Scope::Screen(Screen::Quarantine),
        keys: &[keys::DELETE_ALL],
        title: msg::palette_quarantine_delete_all_title,
        hint: Some(msg::palette_quarantine_delete_all_hint),
        command: Command::QuarantineDeleteAll,
        footer: Footer::Shown(3),
        destructive: false,
        state_changing: true,
        available: quarantine::delete_all_unavailable,
        aliases: &["quarantine clear"],
    },
    Action {
        id: "quarantine.filter",
        scope: Scope::Screen(Screen::Quarantine),
        keys: &[keys::FILTER],
        title: msg::palette_quarantine_filter_title,
        hint: Some(msg::palette_quarantine_filter_hint),
        command: Command::QuarantineFilter,
        footer: Footer::Shown(3),
        destructive: false,
        state_changing: false,
        available: always,
        aliases: &["search"],
    },
    Action {
        id: "signatures.check",
        scope: Scope::Screen(Screen::Signatures),
        keys: &[keys::CHECK],
        title: msg::palette_signatures_check_title,
        hint: Some(msg::palette_signatures_check_hint),
        command: Command::SignaturesCheck,
        footer: Footer::Shown(2),
        destructive: false,
        state_changing: false,
        available: signatures::check_unavailable,
        aliases: &["update check"],
    },
    Action {
        id: "signatures.update",
        scope: Scope::Screen(Screen::Signatures),
        keys: &[keys::UPDATE],
        title: msg::palette_signatures_update_title,
        hint: Some(msg::palette_signatures_update_hint),
        command: Command::SignaturesUpdate,
        footer: Footer::Shown(2),
        destructive: false,
        state_changing: true,
        available: signatures::update_unavailable,
        aliases: &["update", "download"],
    },
    Action {
        id: "signatures.cancel",
        scope: Scope::Screen(Screen::Signatures),
        keys: &[keys::CANCEL],
        title: msg::palette_signatures_cancel_title,
        hint: Some(msg::palette_signatures_cancel_hint),
        command: Command::SignaturesCancel,
        footer: Footer::WhenAvailable(1),
        destructive: false,
        state_changing: false,
        available: signatures::cancel_unavailable,
        aliases: &["stop update"],
    },
    Action {
        id: "network.enable",
        scope: Scope::Screen(Screen::Network),
        keys: &[keys::ENABLE],
        title: msg::palette_network_enable_title,
        hint: Some(msg::palette_network_enable_hint),
        command: Command::NetworkEnable,
        footer: Footer::Shown(2),
        destructive: false,
        state_changing: true,
        available: network::enable_unavailable,
        aliases: &["adblock enable"],
    },
    Action {
        id: "network.disable",
        scope: Scope::Screen(Screen::Network),
        keys: &[keys::DISABLE],
        title: msg::palette_network_disable_title,
        hint: Some(msg::palette_network_disable_hint),
        command: Command::NetworkDisable,
        footer: Footer::Shown(2),
        destructive: false,
        state_changing: true,
        available: network::disable_unavailable,
        aliases: &["adblock disable"],
    },
    Action {
        id: "network.sync",
        scope: Scope::Screen(Screen::Network),
        keys: &[keys::SYNC],
        title: msg::palette_network_sync_title,
        hint: Some(msg::palette_network_sync_hint),
        command: Command::NetworkSync,
        footer: Footer::Shown(3),
        destructive: false,
        state_changing: true,
        available: network::sync_unavailable,
        aliases: &["adblock sync"],
    },
    Action {
        id: "network.check",
        scope: Scope::Screen(Screen::Network),
        keys: &[keys::CHECK],
        title: msg::palette_network_check_title,
        hint: Some(msg::palette_network_check_hint),
        command: Command::NetworkCheck,
        footer: Footer::Shown(2),
        destructive: false,
        state_changing: false,
        available: network::check_unavailable,
        aliases: &["adblock check"],
    },
    Action {
        id: "settings.edit",
        scope: Scope::Screen(Screen::Settings),
        keys: &[keys::ENTER],
        title: msg::palette_settings_edit_title,
        hint: Some(msg::palette_settings_edit_hint),
        command: Command::SettingsEdit,
        footer: Footer::Shown(2),
        destructive: false,
        state_changing: true,
        available: settings::edit_unavailable,
        aliases: &["config set"],
    },
    Action {
        id: "settings.save",
        scope: Scope::Screen(Screen::Settings),
        keys: &[keys::SAVE],
        title: msg::palette_settings_save_title,
        hint: Some(msg::palette_settings_save_hint),
        command: Command::SettingsSave,
        footer: Footer::Shown(2),
        destructive: false,
        state_changing: true,
        available: settings::save_unavailable,
        aliases: &["config", "write"],
    },
    Action {
        id: "settings.discard",
        scope: Scope::Screen(Screen::Settings),
        keys: &[keys::ESC],
        title: msg::palette_settings_discard_title,
        hint: Some(msg::palette_settings_discard_hint),
        command: Command::SettingsDiscard,
        footer: Footer::Shown(3),
        destructive: false,
        state_changing: false,
        available: settings::discard_unavailable,
        aliases: &["undo"],
    },
    Action {
        id: "settings.clear-key",
        scope: Scope::Screen(Screen::Settings),
        keys: &[keys::CLEAR_KEY],
        title: msg::palette_settings_clear_key_title,
        hint: Some(msg::palette_settings_clear_key_hint),
        command: Command::SettingsClearKey,
        footer: Footer::Shown(4),
        destructive: false,
        state_changing: true,
        available: settings::clear_key_unavailable,
        aliases: &["virustotal"],
    },
    Action {
        id: "logs.level",
        scope: Scope::Screen(Screen::Logs),
        keys: &[keys::LEVEL],
        title: msg::palette_logs_level_title,
        hint: Some(msg::palette_logs_level_hint),
        command: Command::LogsLevel,
        footer: Footer::Shown(3),
        destructive: false,
        state_changing: false,
        available: always,
        aliases: &[],
    },
    Action {
        id: "logs.follow",
        scope: Scope::Screen(Screen::Logs),
        keys: &[keys::FOLLOW],
        title: msg::palette_logs_follow_title,
        hint: Some(msg::palette_logs_follow_hint),
        command: Command::LogsFollow,
        footer: Footer::Shown(3),
        destructive: false,
        state_changing: false,
        available: always,
        aliases: &[],
    },
    Action {
        id: "global.dismiss",
        scope: Scope::Global,
        keys: &[keys::ESC],
        title: msg::palette_global_dismiss_title,
        hint: Some(msg::palette_global_dismiss_hint),
        command: Command::Dismiss,
        footer: Footer::WhenAvailable(5),
        destructive: false,
        state_changing: false,
        available: dismiss_available,
        aliases: &[],
    },
    Action {
        id: "global.help",
        scope: Scope::Global,
        keys: &[keys::HELP],
        title: msg::palette_global_help_title,
        hint: Some(msg::palette_global_help_hint),
        command: Command::Help,
        footer: Footer::Shown(NEVER_DROPPED),
        destructive: false,
        state_changing: false,
        available: always,
        aliases: &["keys"],
    },
    Action {
        id: "global.quit",
        scope: Scope::Global,
        keys: &[keys::QUIT],
        title: msg::palette_global_quit_title,
        hint: Some(msg::palette_global_quit_hint),
        command: Command::Quit,
        footer: Footer::Shown(NEVER_DROPPED),
        destructive: true,
        state_changing: false,
        available: always,
        aliases: &["exit"],
    },
    Action {
        id: "global.quit-now",
        scope: Scope::Global,
        keys: &[keys::QUIT_NOW],
        title: msg::palette_global_quit_now_title,
        hint: None,
        command: Command::QuitNow,
        footer: Footer::Hidden,
        destructive: true,
        state_changing: false,
        available: always,
        aliases: &[],
    },
    Action {
        id: "global.redraw",
        scope: Scope::Global,
        keys: &[keys::REDRAW],
        title: msg::palette_global_redraw_title,
        hint: None,
        command: Command::Redraw,
        footer: Footer::Hidden,
        destructive: false,
        state_changing: false,
        available: always,
        aliases: &[],
    },
    Action {
        id: "global.suspend",
        scope: Scope::Global,
        keys: &[keys::SUSPEND],
        title: msg::palette_global_suspend_title,
        hint: None,
        command: Command::Suspend,
        footer: Footer::Hidden,
        destructive: false,
        state_changing: false,
        available: suspend_available,
        aliases: &[],
    },
    go_job("job.scan", JobKind::Scan, msg::palette_job_scan_title, |app| {
        job_running(app, JobKind::Scan, msg::palette_reason_no_scan)
    }),
    go_job(
        "job.signature-update",
        JobKind::SignatureUpdate,
        msg::palette_job_signature_update_title,
        |app| job_running(app, JobKind::SignatureUpdate, msg::palette_reason_no_signature_update),
    ),
    go_job(
        "job.adblock-sync",
        JobKind::AdblockSync,
        msg::palette_job_adblock_sync_title,
        |app| job_running(app, JobKind::AdblockSync, msg::palette_reason_no_adblock_sync),
    ),
    go_job(
        "job.session-monitor",
        JobKind::SessionMonitor,
        msg::palette_job_session_monitor_title,
        |app| job_running(app, JobKind::SessionMonitor, msg::palette_reason_no_session_monitor),
    ),
];

/// An operation of the CLI without a screen in this version: the palette
/// shows the exact command to run (plan 6.3).
#[derive(Debug)]
pub struct CliOnly {
    pub id: &'static str,
    pub title: fn() -> Msg,
    pub command: &'static str,
}

/// Every "CLI only" entry.
pub static CLI_ONLY: [CliOnly; 12] = [
    CliOnly {
        id: "cli.scan-memory",
        title: msg::palette_cli_scan_memory_title,
        command: cli_commands::SCAN_MEMORY,
    },
    CliOnly {
        id: "cli.check-rootkit",
        title: msg::palette_cli_check_rootkit_title,
        command: cli_commands::CHECK_ROOTKIT,
    },
    CliOnly {
        id: "cli.scan-usb",
        title: msg::palette_cli_scan_usb_title,
        command: cli_commands::SCAN_USB,
    },
    CliOnly {
        id: "cli.schedule",
        title: msg::palette_cli_schedule_title,
        command: cli_commands::SCHEDULE,
    },
    CliOnly {
        id: "cli.webhook",
        title: msg::palette_cli_webhook_title,
        command: cli_commands::WEBHOOK,
    },
    CliOnly {
        id: "cli.email-alert",
        title: msg::palette_cli_email_alert_title,
        command: cli_commands::EMAIL_ALERT,
    },
    CliOnly {
        id: "cli.policy",
        title: msg::palette_cli_policy_title,
        command: cli_commands::POLICY,
    },
    CliOnly {
        id: "cli.import",
        title: msg::palette_cli_import_title,
        command: cli_commands::IMPORT,
    },
    CliOnly {
        id: "cli.import-clamav",
        title: msg::palette_cli_import_clamav_title,
        command: cli_commands::IMPORT_CLAMAV,
    },
    CliOnly {
        id: "cli.report",
        title: msg::palette_cli_report_title,
        command: cli_commands::REPORT,
    },
    CliOnly {
        id: "cli.community",
        title: msg::palette_cli_community_title,
        command: cli_commands::COMMUNITY,
    },
    CliOnly {
        id: "cli.dns-proxy",
        title: msg::palette_cli_dns_proxy_title,
        command: cli_commands::DNS_PROXY,
    },
];

/// One footer hint, in display order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FooterHint {
    pub key: &'static str,
    pub label: Msg,
    pub priority: u8,
    /// Shown dimmed, with the reason.
    pub unavailable: Option<Msg>,
    /// A global hint (`1-8 Screens`, `[ ] Prev/next`, `: Commands`): Help
    /// lists it, so it is the first to go when the footer is narrow.
    pub chrome: bool,
}

/// The footer hints for the current screen, from the registry.
pub fn footer_hints(app: &App) -> Vec<FooterHint> {
    let mut out: Vec<FooterHint> = Vec::new();
    let mut groups: Vec<Group> = Vec::new();
    for action in ACTIONS.iter().filter(|a| a.applies_on(app.screen)) {
        let unavailable = action.unavailable(app);
        let (key, label, priority) = match action.footer {
            Footer::Hidden => continue,
            Footer::Group(group) => {
                if groups.contains(&group) {
                    continue;
                }
                groups.push(group);
                (group.key(), group.hint(), group.priority())
            }
            Footer::WhenAvailable(_) if unavailable.is_some() => continue,
            Footer::Shown(priority) | Footer::WhenAvailable(priority) => {
                let (Some(key), Some(hint)) = (action.key(), action.hint) else {
                    continue;
                };
                (key, hint(), priority)
            }
        };
        let unavailable = if matches!(action.footer, Footer::Group(_)) {
            None
        } else {
            unavailable
        };
        out.push(FooterHint {
            key,
            label,
            priority,
            unavailable,
            chrome: matches!(action.footer, Footer::Group(_)) || action.id == "global.palette",
        });
    }
    out
}

/// The action bound to `key` on `screen`, if any.
pub fn action_for_key(screen: Screen, key: &str) -> Option<&'static Action> {
    ACTIONS.iter().find(|a| a.applies_on(screen) && a.keys.contains(&key))
}

/// The action that carries out `command`.
#[cfg(test)]
pub fn action_for_command(command: Command) -> Option<&'static Action> {
    ACTIONS.iter().find(|a| a.command == command)
}
