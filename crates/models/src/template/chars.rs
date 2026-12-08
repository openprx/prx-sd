//! Codepoints that hide or reorder text (PM-TPL-022, PM-TOK-003).
//!
//! Bidi embedding, override and isolate controls reorder strong text (Trojan
//! Source); zero-width and format characters, the tag block and private-use
//! characters hide it. The zero-width joiners (U+200C, U+200D) and the
//! direction marks (U+200E, U+200F, U+061C) are left out: scripts and emoji
//! need them. The sets follow canary (MIT, reimplemented, see
//! `THIRD_PARTY_NOTICES.md`).

/// Distinct codepoints listed per class.
const LISTED_MAX: usize = 8;

/// Bidi embedding, override and isolate controls.
pub const fn is_bidi(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Zero-width, format, tag and private-use characters that hide text.
pub const fn is_hidden(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{180E}'
            | '\u{200B}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{2060}'..='\u{2064}'
            | '\u{206A}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E000}'..='\u{F8FF}'
            | '\u{F0000}'..='\u{FFFFD}'
            | '\u{100000}'..='\u{10FFFD}'
    )
}

/// C0 and C1 controls and DEL, except tab, line feed and carriage return.
pub const fn is_control(c: char) -> bool {
    c.is_control() && !matches!(c, '\t' | '\n' | '\r')
}

/// The concealing codepoints of a text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Concealed {
    pub bidi: Vec<char>,
    pub hidden: Vec<char>,
    pub control: Vec<char>,
    /// Byte offset of the first one.
    pub first: Option<usize>,
}

impl Concealed {
    pub const fn is_empty(&self) -> bool {
        self.bidi.is_empty() && self.hidden.is_empty() && self.control.is_empty()
    }

    /// `U+202E, U+200B`, at most eight per class.
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        for (label, list) in [
            ("bidi", &self.bidi),
            ("hidden", &self.hidden),
            ("control", &self.control),
        ] {
            if !list.is_empty() {
                let cps: Vec<String> = list.iter().map(|c| format!("U+{:04X}", u32::from(*c))).collect();
                parts.push(format!("{label} {}", cps.join(", ")));
            }
        }
        parts.join("; ")
    }
}

fn add(list: &mut Vec<char>, c: char) {
    if list.len() < LISTED_MAX && !list.contains(&c) {
        list.push(c);
    }
}

/// The concealing codepoints of `text`. A byte-order mark at the very start
/// is a file marker and is skipped; `controls` also collects controls.
pub fn concealed(text: &str, controls: bool) -> Concealed {
    let mut out = Concealed::default();
    for (at, c) in text.char_indices() {
        let class = if is_bidi(c) {
            Some(&mut out.bidi)
        } else if is_hidden(c) && !(at == 0 && c == '\u{FEFF}') {
            Some(&mut out.hidden)
        } else if controls && is_control(c) {
            Some(&mut out.control)
        } else {
            None
        };
        if let Some(list) = class {
            add(list, c);
            if out.first.is_none() {
                out.first = Some(at);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes() {
        let c = concealed("\u{FEFF}a\u{202E}b\u{200B}c\u{200D}d\u{200F}e\u{0007}", true);
        assert_eq!(c.bidi, vec!['\u{202E}']);
        assert_eq!(c.hidden, vec!['\u{200B}']);
        assert_eq!(c.control, vec!['\u{0007}']);
        assert_eq!(c.first, Some(4));
        assert_eq!(c.describe(), "bidi U+202E; hidden U+200B; control U+0007");
        let plain = concealed("plain\ttext\n", true);
        assert!(plain.is_empty());
        assert!(concealed("bell \u{0007}", false).is_empty());
    }
}
