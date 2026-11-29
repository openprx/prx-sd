//! Key names as printed on keycaps. Never translated (plan 6.10): bindings
//! and their names are the same in every locale.

/// The screen keys.
pub const SCREENS: &str = "1-8";
/// Previous and next screen.
pub const PREV_NEXT: &str = "[ ]";
/// Quit.
pub const QUIT: &str = "q";
/// Suspend (Unix, with job control).
pub const SUSPEND: &str = "Ctrl-Z";

/// Every key name drawn by the TUI (the pseudo-locale test allows them).
#[cfg(test)]
pub const ALL: [&str; 4] = [SCREENS, PREV_NEXT, QUIT, SUSPEND];
