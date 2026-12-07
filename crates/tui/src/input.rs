//! A single-line text input (plan 6.3 and 6.7): printable keys edit it, a
//! paste is inserted as text, control and invisible characters never enter
//! it, the length is capped, and it is echoed only through the sanitiser.
//! The owner of the input decides what `Enter`, `Esc` and `Tab` mean.

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::i18n::render::Run;
use crate::sanitize::{Marker, SafeText, is_forbidden};
use crate::theme::Token;

/// Characters an input keeps (plan 6.7, paste rule).
pub const MAX_CHARS: usize = 4096;

/// A line of text with a cursor. A masked input (a secret) draws one mask
/// character per character and its `Debug` output hides the text.
#[derive(Clone, PartialEq, Eq)]
pub struct TextInput {
    text: String,
    /// Cursor position in characters, at most the number of characters.
    cursor: usize,
    max: usize,
    masked: bool,
}

impl std::fmt::Debug for TextInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut shown = f.debug_struct("TextInput");
        if self.masked {
            shown.field("text", &"<redacted>");
        } else {
            shown.field("text", &self.text);
        }
        shown.field("cursor", &self.cursor).field("max", &self.max).finish()
    }
}

impl Default for TextInput {
    fn default() -> Self {
        Self::new(MAX_CHARS)
    }
}

impl TextInput {
    /// An empty input that keeps at most `max` characters.
    pub const fn new(max: usize) -> Self {
        Self {
            text: String::new(),
            cursor: 0,
            max,
            masked: false,
        }
    }

    /// An empty input for a secret: drawn as mask characters.
    pub const fn masked(max: usize) -> Self {
        Self {
            text: String::new(),
            cursor: 0,
            max,
            masked: true,
        }
    }

    /// The text, leaving the input empty.
    pub fn take(&mut self) -> String {
        self.cursor = 0;
        std::mem::take(&mut self.text)
    }

    /// The text as typed.
    pub fn text(&self) -> &str {
        &self.text
    }

    pub const fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    /// Replace the text; the cursor goes to the end. Characters the input
    /// refuses are dropped, and so is the excess; `true` when anything was.
    pub fn set(&mut self, text: &str) -> bool {
        self.text.clear();
        self.cursor = 0;
        self.insert(text)
    }

    /// Insert at the cursor. Control and invisible characters are dropped,
    /// and so is whatever does not fit; `true` when the length cap dropped
    /// something.
    pub fn insert(&mut self, text: &str) -> bool {
        let room = self.max.saturating_sub(self.text.chars().count());
        let kept: String = text.chars().filter(|c| !is_forbidden(*c)).take(room).collect();
        let capped = text.chars().filter(|c| !is_forbidden(*c)).count() > kept.chars().count();
        let at = self.byte_of(self.cursor);
        self.text.insert_str(at, &kept);
        self.cursor += kept.chars().count();
        capped
    }

    fn byte_of(&self, chars: usize) -> usize {
        self.text.char_indices().nth(chars).map_or(self.text.len(), |(i, _)| i)
    }

    fn len_chars(&self) -> usize {
        self.text.chars().count()
    }

    /// Apply an editing key. `true` when the input used it (even when
    /// nothing changed), so the owner keeps it from other bindings.
    /// Returns the cap flag of an insertion in `capped`.
    pub fn key(&mut self, key: &KeyEvent, capped: &mut bool) -> bool {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char(c) if !ctrl => {
                *capped |= self.insert(c.encode_utf8(&mut [0; 4]));
            }
            KeyCode::Backspace => {
                if self.cursor > 0 {
                    self.cursor -= 1;
                    let at = self.byte_of(self.cursor);
                    self.text.remove(at);
                }
            }
            KeyCode::Delete => {
                if self.cursor < self.len_chars() {
                    let at = self.byte_of(self.cursor);
                    self.text.remove(at);
                }
            }
            KeyCode::Left => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Right => self.cursor = (self.cursor + 1).min(self.len_chars()),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = self.len_chars(),
            _ => return false,
        }
        true
    }

    /// The input as runs in at most `room` cells: the text with the cursor
    /// mark (when `focused`) at its place; when it is too wide, the part
    /// around the cursor stays visible.
    pub fn runs(&self, focused: bool, room: usize, marker: Marker) -> Vec<Run> {
        let at = self.byte_of(self.cursor);
        let (before, after) = if self.masked {
            let hidden = |n: usize| SafeText::new(&marker.mask().repeat(n));
            (
                hidden(self.cursor),
                hidden(self.len_chars().saturating_sub(self.cursor)),
            )
        } else {
            (
                SafeText::new(self.text.get(..at).unwrap_or_default()),
                SafeText::new(self.text.get(at..).unwrap_or_default()),
            )
        };
        let cursor = usize::from(focused);
        let after_room = after.width().min(room.saturating_sub(cursor) / 3);
        let before_room = room.saturating_sub(cursor + after_room);
        let before = before.truncate_start(before_room, marker);
        let after = after.truncate_end(room.saturating_sub(cursor + before.width()), marker);
        let mut runs = vec![Run::Text(before, Token::Text)];
        if focused {
            runs.push(Run::Text(SafeText::new(marker.cursor()), Token::Accent));
        }
        runs.push(Run::Text(after, Token::Text));
        runs
    }
}

#[cfg(test)]
mod tests {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    use super::*;

    fn press(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn typing_editing_and_cursor_movement() {
        let mut input = TextInput::default();
        let mut capped = false;
        for c in "abd".chars() {
            assert!(input.key(&press(KeyCode::Char(c)), &mut capped));
        }
        input.key(&press(KeyCode::Left), &mut capped);
        input.key(&press(KeyCode::Char('c')), &mut capped);
        assert_eq!(input.text(), "abcd");
        input.key(&press(KeyCode::Home), &mut capped);
        input.key(&press(KeyCode::Delete), &mut capped);
        assert_eq!(input.text(), "bcd");
        input.key(&press(KeyCode::End), &mut capped);
        input.key(&press(KeyCode::Backspace), &mut capped);
        assert_eq!(input.text(), "bc");
        assert!(!input.key(&press(KeyCode::Enter), &mut capped));
        assert!(!input.key(&press(KeyCode::Esc), &mut capped));
        assert!(!capped);
        // A control chord is not text.
        let ctrl = KeyEvent::new(KeyCode::Char('a'), KeyModifiers::CONTROL);
        assert!(!input.key(&ctrl, &mut capped));
        assert_eq!(input.text(), "bc");
    }

    /// Pasted text is capped, control and invisible characters never enter,
    /// and the echo is the sanitiser's.
    #[test]
    fn insert_caps_filters_and_reports() {
        let mut input = TextInput::new(5);
        assert!(!input.insert("ab\n\u{1b}c\u{202e}"));
        assert_eq!(input.text(), "abc");
        assert!(input.insert("defgh"));
        assert_eq!(input.text(), "abcde");
        let mut input = TextInput::default();
        let long = "x".repeat(MAX_CHARS + 10);
        assert!(input.set(&long));
        assert_eq!(input.text().chars().count(), MAX_CHARS);
    }

    #[test]
    fn runs_keep_the_cursor_in_view() {
        let mut input = TextInput::default();
        input.set(&"0123456789".repeat(5));
        let width = |runs: &[Run]| runs.iter().map(Run::width).sum::<usize>();
        for room in [1, 5, 20, 80] {
            assert!(width(&input.runs(true, room, Marker::Unicode)) <= room, "{room}");
        }
        // The end of a long text is the part shown while typing at its end.
        let runs = input.runs(true, 12, Marker::Ascii);
        let Some(Run::Text(before, _)) = runs.first() else {
            panic!("no text run");
        };
        assert!(before.width() <= 11);
    }
}
