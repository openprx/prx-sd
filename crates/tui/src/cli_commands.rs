//! CLI commands shown in messages. Never translated (plan 6.10): they are
//! typed as shown.

use crate::screen::Screen;

/// The command that starts the TUI.
pub const TUI: &str = "sd tui";
/// The TUI as root: offered only for the hosts file (batch 3b, `sudo`
/// rule) and, with `--data-dir`, for a data directory owned by root.
pub const SUDO_TUI: &str = "sudo sd tui";
/// The commands that turn ad blocking on and off as root: offered to a
/// normal user, who cannot change the hosts file (`sudo` only for the hosts
/// file, batch 3b).
pub const SUDO_ADBLOCK_ENABLE: &str = "sudo sd adblock enable";
pub const SUDO_ADBLOCK_DISABLE: &str = "sudo sd adblock disable";
/// The update command, which covers an update server of the configuration.
pub const UPDATE: &str = "sd update";
/// The status command, offered when the terminal is too small.
pub const STATUS: &str = "sd status";
/// The line-oriented commands that cover what the TUI shows (plan T7).
pub const LINE_COMMANDS: &str = "sd status, sd info, sd scan --json, sd quarantine list, sd update, sd adblock stats";

/// The flag that makes the TUI look only, named in its notes.
pub const READ_ONLY_FLAG: &str = "--read-only";
/// The flag that selects the data directory.
pub const DATA_DIR_FLAG: &str = "--data-dir";
/// The data directory of the system service unit.
pub const SYSTEM_DATA_DIR: &str = "/etc/prx-sd";

/// Commands and flags the wrap helper keeps on one line inside messages
/// (batch 3a UI review P2-6).
pub const KEEP_WHOLE: [&str; 9] = [
    SUDO_ADBLOCK_ENABLE,
    SUDO_ADBLOCK_DISABLE,
    SUDO_TUI,
    TUI,
    STATUS,
    UPDATE,
    READ_ONLY_FLAG,
    DATA_DIR_FLAG,
    "NO_COLOR",
];

/// The command that covers a screen until the screen lands (plan 6.10 and
/// batch 3a UI review P3-3).
pub const fn screen_command(screen: Screen) -> &'static str {
    match screen {
        Screen::Status => STATUS,
        Screen::Scan => "sd scan <path>",
        Screen::Quarantine => "sd quarantine list",
        Screen::Protection => "sd monitor <paths>",
        Screen::Signatures => "sd update",
        Screen::Network => "sd adblock stats",
        Screen::Settings => "sd config show",
        Screen::Logs => "sd --log-level info",
    }
}

/// Operations of the CLI without a screen in this version: shown in the
/// palette as "CLI only" entries with the command to run (plan 6.3).
pub const SCAN_MEMORY: &str = "sd scan-memory";
pub const CHECK_ROOTKIT: &str = "sd check-rootkit";
pub const SCAN_USB: &str = "sd scan-usb";
pub const SCHEDULE: &str = "sd schedule status";
pub const WEBHOOK: &str = "sd webhook list";
pub const EMAIL_ALERT: &str = "sd email-alert configure";
pub const POLICY: &str = "sd policy show";
pub const IMPORT: &str = "sd import <file>";
pub const IMPORT_CLAMAV: &str = "sd import-clamav <files>";
pub const REPORT: &str = "sd report <output.html>";
pub const COMMUNITY: &str = "sd community status";
pub const DNS_PROXY: &str = "sd dns-proxy";

/// Every command shown (the pseudo-locale test allows their words).
#[cfg(test)]
pub const ALL: [&str; 30] = [
    TUI,
    UPDATE,
    SUDO_TUI,
    SUDO_ADBLOCK_ENABLE,
    SUDO_ADBLOCK_DISABLE,
    STATUS,
    LINE_COMMANDS,
    READ_ONLY_FLAG,
    DATA_DIR_FLAG,
    SYSTEM_DATA_DIR,
    screen_command(Screen::Scan),
    screen_command(Screen::Quarantine),
    screen_command(Screen::Protection),
    screen_command(Screen::Signatures),
    screen_command(Screen::Network),
    screen_command(Screen::Settings),
    screen_command(Screen::Logs),
    SCAN_MEMORY,
    CHECK_ROOTKIT,
    SCAN_USB,
    SCHEDULE,
    WEBHOOK,
    EMAIL_ALERT,
    POLICY,
    IMPORT,
    IMPORT_CLAMAV,
    REPORT,
    COMMUNITY,
    DNS_PROXY,
    "sudo sd tui --data-dir /etc/prx-sd",
];
