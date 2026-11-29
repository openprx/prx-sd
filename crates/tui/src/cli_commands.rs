//! CLI commands shown in messages. Never translated (plan 6.10): they are
//! typed as shown.

/// The command that starts the TUI.
pub const TUI: &str = "sd tui";
/// The TUI as root, the fix for most permission errors.
pub const SUDO_TUI: &str = "sudo sd tui";
/// The status command, offered when the terminal is too small.
pub const STATUS: &str = "sd status";
/// The line-oriented commands that cover what the TUI shows (plan T7).
pub const LINE_COMMANDS: &str = "sd status, sd info, sd scan --json, sd quarantine list, sd update, sd adblock stats";

/// The flag that makes the TUI look only, named in its notes.
pub const READ_ONLY_FLAG: &str = "--read-only";

/// Every command shown (the pseudo-locale test allows their words).
#[cfg(test)]
pub const ALL: [&str; 5] = [TUI, SUDO_TUI, STATUS, LINE_COMMANDS, READ_ONLY_FLAG];
