//! Key names as printed on keycaps. Never translated (plan 6.10): bindings
//! and their names are the same in every locale. The registry
//! (`registry.rs`) binds actions to these names; [`name_of`] turns a key
//! event into the same names, so the footer, Help, the palette and the key
//! handling read one table.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

/// The screen keys, as one footer hint.
pub const SCREENS: &str = "1-8";
/// Previous and next screen, as one footer hint.
pub const PREV_NEXT: &str = "[ ]";
pub const PREVIOUS: &str = "[";
pub const NEXT: &str = "]";
pub const PALETTE: &str = ":";
pub const PALETTE_ALT: &str = "Ctrl-P";
pub const HELP: &str = "?";
pub const QUIT: &str = "q";
pub const QUIT_NOW: &str = "Ctrl-C";
pub const REDRAW: &str = "Ctrl-L";
/// Suspend (Unix, with job control).
pub const SUSPEND: &str = "Ctrl-Z";
pub const ESC: &str = "Esc";
pub const ENTER: &str = "Enter";
pub const TAB: &str = "Tab";
pub const SHIFT_TAB: &str = "Shift-Tab";
pub const BACKSPACE: &str = "Backspace";
pub const DELETE: &str = "Delete";
/// The prompt before the typed word of a dialog.
pub const PROMPT: &str = ">";
pub const UP_DOWN: &str = "Up/Down j/k";
/// The scroll keys in the footer hint.
pub const SCROLL: &str = "j/k";
pub const PAGE: &str = "PgUp/PgDn";
pub const HOME_END: &str = "Home/End g/G";
pub const YES: &str = "y";
pub const NO: &str = "n";
pub const REFRESH: &str = "r";
pub const LEVEL: &str = "l";
pub const FOLLOW: &str = "f";
/// Scan screen.
pub const TARGET: &str = "t";
pub const RECURSIVE: &str = "r";
pub const REPORT_CLEAN: &str = "c";
pub const CANCEL: &str = "x";
pub const QUARANTINE: &str = "Q";
pub const DETAILS: &str = "i";
pub const ERRORS: &str = "e";
/// Signatures screen.
pub const CHECK: &str = "c";
pub const UPDATE: &str = "u";
/// Network screen (the check is [`CHECK`], as on the Signatures screen).
pub const ENABLE: &str = "e";
pub const DISABLE: &str = "x";
pub const SYNC: &str = "s";
/// Settings screen.
pub const SAVE: &str = "s";
pub const CLEAR_KEY: &str = "X";
/// Quarantine screen.
pub const RESTORE: &str = "r";
pub const ENTRY_DELETE: &str = "d";
pub const DELETE_ALL: &str = "D";
pub const FILTER: &str = "/";
pub const UP: &str = "Up";
pub const DOWN: &str = "Down";
pub const PAGE_UP: &str = "PgUp";
pub const PAGE_DOWN: &str = "PgDn";
pub const HOME: &str = "Home";
pub const END: &str = "End";

/// The key a Chinese input method produces in place of an ASCII binding
/// (batch 3a UI review P2-7): `【` `】` for `[` `]`, full-width digits,
/// colon and question mark.
const fn alias(c: char) -> char {
    match c {
        '\u{3010}' => '[',
        '\u{3011}' => ']',
        '\u{ff1a}' => ':',
        '\u{ff1f}' => '?',
        '\u{ff11}'..='\u{ff18}' => match char::from_u32(c as u32 - 0xff11 + '1' as u32) {
            Some(d) => d,
            None => c,
        },
        _ => c,
    }
}

/// The key name of a key event, aliases resolved; `None` for keys the TUI
/// does not bind.
pub fn name_of(key: &KeyEvent) -> Option<String> {
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    let name = match key.code {
        KeyCode::Char(c) if ctrl => format!("Ctrl-{}", c.to_ascii_uppercase()),
        KeyCode::Char(c) => alias(c).to_string(),
        KeyCode::Esc => ESC.to_string(),
        KeyCode::Enter => ENTER.to_string(),
        KeyCode::Tab => TAB.to_string(),
        KeyCode::BackTab => SHIFT_TAB.to_string(),
        KeyCode::Backspace => BACKSPACE.to_string(),
        KeyCode::Delete => DELETE.to_string(),
        KeyCode::Up => UP.to_string(),
        KeyCode::Down => DOWN.to_string(),
        KeyCode::PageUp => PAGE_UP.to_string(),
        KeyCode::PageDown => PAGE_DOWN.to_string(),
        KeyCode::Home => HOME.to_string(),
        KeyCode::End => END.to_string(),
        KeyCode::Left => "Left".to_string(),
        KeyCode::Right => "Right".to_string(),
        _ => return None,
    };
    Some(name)
}

/// Every key name drawn by the TUI (the pseudo-locale test allows them).
#[cfg(test)]
pub const ALL: [&str; 32] = [
    SCREENS,
    PREV_NEXT,
    PREVIOUS,
    NEXT,
    PALETTE,
    PALETTE_ALT,
    HELP,
    QUIT,
    QUIT_NOW,
    REDRAW,
    SUSPEND,
    ESC,
    ENTER,
    TAB,
    SHIFT_TAB,
    UP_DOWN,
    PAGE,
    HOME_END,
    YES,
    NO,
    REFRESH,
    LEVEL,
    FOLLOW,
    BACKSPACE,
    DELETE,
    TARGET,
    RECURSIVE,
    REPORT_CLEAN,
    CANCEL,
    QUARANTINE,
    DETAILS,
    ERRORS,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chinese_input_method_keys_are_aliases() {
        let name = |c| name_of(&KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE));
        assert_eq!(name('\u{3010}').as_deref(), Some("["));
        assert_eq!(name('\u{3011}').as_deref(), Some("]"));
        assert_eq!(name('\u{ff11}').as_deref(), Some("1"));
        assert_eq!(name('\u{ff18}').as_deref(), Some("8"));
        assert_eq!(name('\u{ff19}').as_deref(), Some("\u{ff19}"));
        assert_eq!(name('\u{ff1a}').as_deref(), Some(":"));
        assert_eq!(
            name_of(&KeyEvent::new(KeyCode::Char('p'), KeyModifiers::CONTROL)).as_deref(),
            Some("Ctrl-P")
        );
    }
}
