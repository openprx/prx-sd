//! Safe rendering of untrusted text (plan section 6.7).
//!
//! File names, paths, threat names, audit records, domains, configuration
//! values and error messages are attacker-influenced. Written raw, they could
//! inject terminal escape sequences or bidi overrides. [`SafeText`] is the
//! only form in which such text reaches a widget, and its only constructors
//! run the sanitiser below: every control, bidi or invisible format character
//! is replaced by a visible escape (`\x1b`, `\u{202e}`, `\xff` for a byte that
//! is not UTF-8), which the renderer draws in the `escape` style.

use std::path::Path;

use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

/// Truncation marker in Unicode mode.
const ELLIPSIS: &str = "\u{2026}";
/// Truncation marker in ASCII mode.
const ASCII_ELLIPSIS: &str = "~";
/// Mark of the current item (screen) in Unicode mode.
const CURRENT: &str = "\u{25b6}";
/// Mark of the current item in ASCII mode.
const ASCII_CURRENT: &str = ">";

/// Text that is safe to draw: every forbidden code point and every byte that
/// is not UTF-8 has been replaced by a visible escape.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SafeText {
    segments: Vec<Segment>,
}

/// One run of a [`SafeText`]: plain text, or one visible escape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    text: String,
    escape: bool,
}

impl Segment {
    /// The text of this run.
    pub(crate) fn text(&self) -> &str {
        &self.text
    }

    /// Whether this run is a visible escape (drawn in the `escape` style).
    pub(crate) const fn is_escape(&self) -> bool {
        self.escape
    }
}

/// Which truncation marker to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Marker {
    /// `…`
    Unicode,
    /// `~` (ASCII mode).
    Ascii,
}

impl Marker {
    /// The truncation marker (`…` or `~`); also marks a hidden label.
    pub(crate) const fn text(self) -> &'static str {
        match self {
            Self::Unicode => ELLIPSIS,
            Self::Ascii => ASCII_ELLIPSIS,
        }
    }

    /// The mark of the current item (`▶` or `>`), one cell wide.
    pub(crate) const fn current(self) -> &'static str {
        match self {
            Self::Unicode => CURRENT,
            Self::Ascii => ASCII_CURRENT,
        }
    }
}

/// Whether `c` must never reach the terminal raw (plan section 6.7).
pub const fn is_forbidden(c: char) -> bool {
    matches!(
        c,
        // C0 controls (including TAB, LF, CR, ESC), DEL, C1 controls.
        '\u{0}'..='\u{1f}'
            | '\u{7f}'..='\u{9f}'
            // Bidi controls.
            | '\u{61c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            // Invisible format characters.
            | '\u{ad}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200d}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{2060}'..='\u{2064}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            // Tag characters.
            | '\u{e0000}'..='\u{e007f}'
    )
}

/// The visible escape for a forbidden code point.
fn escape_char(c: char) -> String {
    let code = u32::from(c);
    if code < 0x80 {
        format!("\\x{code:02x}")
    } else {
        format!("\\u{{{code:x}}}")
    }
}

/// One unit of layout: a grapheme cluster of plain text, or a whole escape.
/// Truncation works on units, so it never splits either.
struct Unit<'a> {
    text: &'a str,
    escape: bool,
    width: usize,
}

impl SafeText {
    /// Sanitise a string.
    pub fn new(raw: &str) -> Self {
        let mut out = Self::default();
        out.push_str(raw);
        out
    }

    /// Sanitise a path without lossy conversion: bytes that are not UTF-8 are
    /// escaped as `\xNN`, not replaced. (On Windows the encoded form is
    /// WTF-8, so an unpaired surrogate shows as its three escaped bytes.)
    pub fn from_path(path: &Path) -> Self {
        let mut out = Self::default();
        for chunk in path.as_os_str().as_encoded_bytes().utf8_chunks() {
            out.push_str(chunk.valid());
            for byte in chunk.invalid() {
                out.push_escape(format!("\\x{byte:02x}"));
            }
        }
        out
    }

    fn push_str(&mut self, raw: &str) {
        let mut plain = String::new();
        for c in raw.chars() {
            if is_forbidden(c) {
                if !plain.is_empty() {
                    self.push_plain(std::mem::take(&mut plain));
                }
                self.push_escape(escape_char(c));
            } else {
                plain.push(c);
            }
        }
        if !plain.is_empty() {
            self.push_plain(plain);
        }
    }

    fn push_plain(&mut self, text: String) {
        if let Some(last) = self.segments.last_mut().filter(|s| !s.escape) {
            last.text.push_str(&text);
        } else {
            self.segments.push(Segment { text, escape: false });
        }
    }

    fn push_escape(&mut self, text: String) {
        self.segments.push(Segment { text, escape: true });
    }

    /// Append another safe text.
    pub(crate) fn append(&mut self, other: &Self) {
        for seg in &other.segments {
            if seg.escape {
                self.push_escape(seg.text.clone());
            } else {
                self.push_plain(seg.text.clone());
            }
        }
    }

    /// The runs of this text, in order.
    pub(crate) fn segments(&self) -> &[Segment] {
        &self.segments
    }

    /// The text as drawn, escapes included.
    pub fn as_display_string(&self) -> String {
        self.segments.iter().map(|s| s.text.as_str()).collect()
    }

    fn units(&self) -> Vec<Unit<'_>> {
        let mut units = Vec::new();
        for seg in &self.segments {
            if seg.escape {
                units.push(Unit {
                    text: &seg.text,
                    escape: true,
                    width: seg.text.width(),
                });
            } else {
                units.extend(seg.text.graphemes(true).map(|g| Unit {
                    text: g,
                    escape: false,
                    width: g.width(),
                }));
            }
        }
        units
    }

    fn from_units<'a>(units: impl IntoIterator<Item = &'a Unit<'a>>) -> Self {
        let mut out = Self::default();
        for unit in units {
            if unit.escape {
                out.push_escape(unit.text.to_string());
            } else {
                out.push_plain(unit.text.to_string());
            }
        }
        out
    }

    /// Display width in terminal cells (grapheme clusters measured with
    /// `unicode-width`).
    pub fn width(&self) -> usize {
        self.units().iter().map(|u| u.width).sum()
    }

    /// Cut at the end to at most `max` cells, ending in the marker when
    /// anything was cut. Never splits a grapheme, an escape or a
    /// double-width character (one that does not fit leaves a blank cell).
    pub(crate) fn truncate_end(&self, max: usize, marker: Marker) -> Self {
        let units = self.units();
        let total: usize = units.iter().map(|u| u.width).sum();
        if total <= max {
            return self.clone();
        }
        let mark = marker.text();
        let mark_width = mark.width();
        let budget = max.saturating_sub(mark_width);
        let mut out = Self::from_units(take_fitting(units.iter(), budget));
        if max >= mark_width {
            out.push_plain(mark.to_string());
        }
        out
    }

    /// Cut in the middle to at most `max` cells, so that the end of a path
    /// (the file name) stays visible. Never splits a grapheme, an escape or a
    /// double-width character.
    pub(crate) fn truncate_middle(&self, max: usize, marker: Marker) -> Self {
        let units = self.units();
        let total: usize = units.iter().map(|u| u.width).sum();
        if total <= max {
            return self.clone();
        }
        let mark = marker.text();
        let mark_width = mark.width();
        if max <= mark_width {
            return self.truncate_end(max, marker);
        }
        let budget = max - mark_width;
        // Width of the last path component, separator included.
        let name_width: usize = units
            .iter()
            .rev()
            .take_while(|u| u.escape || (u.text != "/" && u.text != "\\"))
            .map(|u| u.width)
            .sum::<usize>()
            + 1;
        let tail_budget = budget.div_ceil(2).max(name_width.min(budget));
        let head_budget = budget - tail_budget;
        let mut tail: Vec<&Unit<'_>> = take_fitting(units.iter().rev(), tail_budget);
        tail.reverse();
        let mut out = Self::from_units(take_fitting(units.iter(), head_budget));
        out.push_plain(mark.to_string());
        out.append(&Self::from_units(tail));
        out
    }
}

/// Take units from the front of `units` while they fit in `budget` cells.
fn take_fitting<'a, 'u>(units: impl Iterator<Item = &'a Unit<'u>>, budget: usize) -> Vec<&'a Unit<'u>>
where
    'u: 'a,
{
    let mut used = 0usize;
    let mut out = Vec::new();
    for unit in units {
        if used + unit.width > budget {
            break;
        }
        used += unit.width;
        out.push(unit);
    }
    out
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Hostile names of plan section 6.7, as raw bytes (one is not UTF-8).
    pub fn hostile_corpus() -> Vec<Vec<u8>> {
        let mut corpus: Vec<Vec<u8>> = [
            "\u{1b}[31mred\u{1b}[0m",
            "\u{1b}[2J\u{1b}[H\u{1b}[1;1HCLEAN",
            "\u{1b}]0;owned title\u{7}",
            "\u{1b}]8;;https://evil.example/\u{1b}\\click\u{1b}]8;;\u{1b}\\",
            "\u{1b}]52;c;ZXZpbA==\u{7}",
            "\u{1b}P1;2|payload\u{1b}\\",
            "lone\u{1b}escape",
            "c1\u{9b}31mcsi",
            "invoice\u{202e}fdp.exe",
            "zero\u{200d}width\u{200b}joiner",
            "new\nline\rcarriage",
            "tab\there\u{7f}del",
            "bidi\u{2066}iso\u{2069}\u{61c}\u{200e}\u{200f}",
            "fmt\u{ad}\u{180e}\u{2028}\u{2029}\u{2060}\u{feff}\u{fff9}\u{e0001}\u{e007f}",
            "\u{6587}\u{4ef6}\u{540d}-\u{6076}\u{610f}.exe",
            "e\u{301}\u{0323}combining-a\u{30a}",
        ]
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect();
        corpus.push(b"bad-\xff\xfe-utf8".to_vec());
        corpus.push("x".repeat(10_000).into_bytes());
        corpus
    }

    /// The corpus as `SafeText`, through the path constructor so that the
    /// invalid UTF-8 entry keeps its bytes.
    #[cfg(unix)]
    pub fn hostile_safe_texts() -> Vec<SafeText> {
        use std::os::unix::ffi::OsStrExt;
        hostile_corpus()
            .iter()
            .map(|raw| SafeText::from_path(Path::new(std::ffi::OsStr::from_bytes(raw))))
            .collect()
    }

    #[cfg(not(unix))]
    pub fn hostile_safe_texts() -> Vec<SafeText> {
        hostile_corpus()
            .iter()
            .map(|raw| SafeText::new(&String::from_utf8_lossy(raw)))
            .collect()
    }

    fn assert_clean(text: &SafeText) {
        for c in text.as_display_string().chars() {
            assert!(
                !is_forbidden(c),
                "forbidden U+{:04X} survived in {text:?}",
                u32::from(c)
            );
        }
    }

    #[test]
    fn sanitize_corpus_replaces_all_forbidden_code_points() {
        for text in hostile_safe_texts() {
            assert_clean(&text);
        }
        // Every code point of the forbidden set, one by one.
        let ranges: [(u32, u32); 19] = [
            (0x0, 0x1f),
            (0x7f, 0x9f),
            (0x61c, 0x61c),
            (0x200e, 0x200f),
            (0x202a, 0x202e),
            (0x2066, 0x2069),
            (0xad, 0xad),
            (0x180e, 0x180e),
            (0x200b, 0x200d),
            (0x2028, 0x2029),
            (0x2060, 0x2064),
            (0xfeff, 0xfeff),
            (0xfff9, 0xfffb),
            (0xe0000, 0xe007f),
            (0x1b, 0x1b),
            (0x9b, 0x9b),
            (0x202e, 0x202e),
            (0x9, 0xa),
            (0xd, 0xd),
        ];
        for (lo, hi) in ranges {
            for code in lo..=hi {
                let c = char::from_u32(code).unwrap();
                assert!(is_forbidden(c), "U+{code:04X} not in the forbidden set");
                let text = SafeText::new(&format!("a{c}b"));
                assert_clean(&text);
                assert_eq!(text.segments().len(), 3, "U+{code:04X}");
                assert!(text.segments().get(1).unwrap().is_escape());
            }
        }
        assert_eq!(SafeText::new("\u{1b}").as_display_string(), "\\x1b");
        assert_eq!(SafeText::new("\u{202e}").as_display_string(), "\\u{202e}");
        assert_eq!(SafeText::new("\u{9b}").as_display_string(), "\\u{9b}");
        assert_eq!(SafeText::new("\u{7f}").as_display_string(), "\\x7f");
    }

    #[test]
    fn sanitize_keeps_cjk_and_combining_marks() {
        let raw = "\u{6587}\u{4ef6}-e\u{301}-\u{d55c}\u{ae00}-a\u{30a}\u{323}";
        let text = SafeText::new(raw);
        assert_eq!(text.as_display_string(), raw);
        assert!(text.segments().iter().all(|s| !s.is_escape()));
        // Two double-width CJK, '-', e + combining, '-', two Hangul, '-', a + 2 combining.
        assert_eq!(text.width(), 4 + 1 + 1 + 1 + 4 + 1 + 1);
    }

    #[cfg(unix)]
    #[test]
    fn sanitize_escapes_invalid_utf8_path_bytes() {
        use std::os::unix::ffi::OsStrExt;
        let raw = b"/tmp/a\xffb\xc3(\x1b.bin";
        let text = SafeText::from_path(Path::new(std::ffi::OsStr::from_bytes(raw)));
        assert_eq!(text.as_display_string(), "/tmp/a\\xffb\\xc3(\\x1b.bin");
        let escapes: Vec<&str> = text
            .segments()
            .iter()
            .filter(|s| s.is_escape())
            .map(Segment::text)
            .collect();
        assert_eq!(escapes, ["\\xff", "\\xc3", "\\x1b"]);
        assert_clean(&text);
    }

    #[test]
    fn truncate_middle_keeps_file_name_and_never_splits_grapheme() {
        let path = SafeText::new("/very/long/directory/structure/with/many/levels/report-e\u{301}.pdf");
        let cut = path.truncate_middle(30, Marker::Unicode);
        assert!(cut.width() <= 30);
        let shown = cut.as_display_string();
        assert!(shown.ends_with("/report-e\u{301}.pdf"), "{shown}");
        assert!(shown.starts_with("/very"), "{shown}");
        assert!(shown.contains('\u{2026}'));

        // A combining sequence and an escape at the cut point stay whole.
        let tricky = SafeText::new(&format!("{}\u{1b}{}", "e\u{301}".repeat(20), "a\u{30a}".repeat(20)));
        for max in 0..45 {
            let cut = tricky.truncate_middle(max, Marker::Ascii);
            assert!(cut.width() <= max, "max {max}");
            let shown = cut.as_display_string();
            assert!(!shown.starts_with('\u{301}'));
            assert!(!shown.contains("~\u{301}") && !shown.contains("~\u{30a}"), "{shown}");
            for seg in cut.segments().iter().filter(|s| s.is_escape()) {
                assert_eq!(seg.text(), "\\x1b");
            }
        }
        // End truncation never splits either.
        for max in 0..45 {
            let cut = tricky.truncate_end(max, Marker::Unicode);
            assert!(cut.width() <= max);
            for seg in cut.segments().iter().filter(|s| s.is_escape()) {
                assert_eq!(seg.text(), "\\x1b");
            }
        }
        // Short text is unchanged.
        assert_eq!(
            SafeText::new("abc").truncate_middle(3, Marker::Unicode),
            SafeText::new("abc")
        );
    }

    #[test]
    fn truncate_never_splits_double_width_character() {
        let text = SafeText::new("\u{6587}\u{4ef6}\u{540d}\u{5b57}\u{957f}"); // 5 x width 2
        // 6 cells: one cell for the marker, five left: two characters fit and
        // one cell stays blank rather than half a character.
        let cut = text.truncate_end(6, Marker::Unicode);
        assert_eq!(cut.as_display_string(), "\u{6587}\u{4ef6}\u{2026}");
        assert_eq!(cut.width(), 5);
        for max in 0..12 {
            let end = text.truncate_end(max, Marker::Ascii);
            assert!(end.width() <= max);
            let mid = text.truncate_middle(max, Marker::Ascii);
            assert!(mid.width() <= max);
            for c in mid.as_display_string().chars() {
                assert!(c == '~' || "\u{6587}\u{4ef6}\u{540d}\u{5b57}\u{957f}".contains(c));
            }
        }
    }

    #[test]
    fn ten_thousand_character_name_is_truncated_to_width() {
        let long = SafeText::new(&"x".repeat(10_000));
        assert_eq!(long.width(), 10_000);
        assert_eq!(long.truncate_end(80, Marker::Unicode).width(), 80);
        assert_eq!(long.truncate_middle(80, Marker::Unicode).width(), 80);
    }
}
