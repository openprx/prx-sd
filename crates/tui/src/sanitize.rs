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

use crate::sanitize_tables::FORBIDDEN;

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

    /// The text cursor of an input, one cell wide in every terminal (block
    /// elements are East Asian ambiguous width, so `_` in both modes).
    pub(crate) const fn cursor(self) -> &'static str {
        match self {
            Self::Unicode | Self::Ascii => "_",
        }
    }

    /// The mask of a hidden character in a secret input, one cell wide.
    pub(crate) const fn mask(self) -> &'static str {
        match self {
            Self::Unicode => "\u{2022}",
            Self::Ascii => "*",
        }
    }

    /// The mark of the current item (`▶` or `>`), one cell wide.
    pub(crate) const fn current(self) -> &'static str {
        match self {
            Self::Unicode => CURRENT,
            Self::Ascii => ASCII_CURRENT,
        }
    }

    /// The mark of rows hidden above (`▲` or `^`), one cell wide.
    pub(crate) const fn more_above(self) -> &'static str {
        match self {
            Self::Unicode => "\u{25b2}",
            Self::Ascii => "^",
        }
    }

    /// The mark of rows hidden below (`▼` or `v`), one cell wide.
    pub(crate) const fn more_below(self) -> &'static str {
        match self {
            Self::Unicode => "\u{25bc}",
            Self::Ascii => "v",
        }
    }
}

/// Raw input from an unbounded source (log records, SDK free text, error
/// and status messages) is cut to this many bytes before it is sanitised
/// (plan 6.7, bounds).
pub const MAX_RAW_BYTES: usize = 4096;
/// Combining marks kept per grapheme cluster: every code point after the
/// cluster's first counts (plan 6.7, bounds).
pub const MAX_MARKS: usize = 16;
/// Visible marker, in the `escape` style, for the combining marks dropped
/// from one cluster. ASCII, so it reads the same in ASCII mode.
const MARKS_ELIDED: &str = "+...";
/// Visible marker, in the `escape` style, for raw input cut at
/// [`MAX_RAW_BYTES`].
const RAW_CUT: &str = "...";

/// Whether `c` must never reach the terminal raw (plan section 6.7, as
/// amended): general category Cc, Cf, Co, Cs and Cn, every
/// `Default_Ignorable_Code_Point`, every noncharacter, U+2028, U+2029, U+2800
/// and U+FFFC. The table is generated from one copy of the Unicode Character
/// Database (`sanitize_tables.rs`).
pub fn is_forbidden(c: char) -> bool {
    let code = u32::from(c);
    FORBIDDEN
        .binary_search_by(|&(lo, hi)| {
            if hi < code {
                std::cmp::Ordering::Less
            } else if lo > code {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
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

    /// Sanitise text from an unbounded source: the raw input is cut to
    /// [`MAX_RAW_BYTES`] (at a character boundary) before it is sanitised,
    /// and the cut is shown by a visible marker.
    pub fn new_capped(raw: &str) -> Self {
        if raw.len() <= MAX_RAW_BYTES {
            return Self::new(raw);
        }
        let mut end = MAX_RAW_BYTES;
        while !raw.is_char_boundary(end) {
            end -= 1;
        }
        let mut out = Self::new(raw.get(..end).unwrap_or_default());
        out.push_escape(RAW_CUT.to_string());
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

    /// A path as one POSIX shell word, for a command the user may copy
    /// (batch 4g TUI audit F2): unchanged when it is not empty and every
    /// byte is in the portable safe set (`A-Z a-z 0-9 _ @ % + = : , . / -`),
    /// else in single quotes with each `'` written as `'\''`. Sanitised like
    /// [`Self::from_path`]: a control character or a byte that is not UTF-8
    /// still shows as a visible escape, inside the quotes.
    pub fn shell_quoted_path(path: &Path) -> Self {
        const SAFE: &[u8] = b"_@%+=:,./-";
        let bytes = path.as_os_str().as_encoded_bytes();
        if !bytes.is_empty() && bytes.iter().all(|b| b.is_ascii_alphanumeric() || SAFE.contains(b)) {
            return Self::from_path(path);
        }
        let mut out = Self::default();
        out.push_str("'");
        for chunk in bytes.utf8_chunks() {
            out.push_str(&chunk.valid().replace('\'', r"'\''"));
            for byte in chunk.invalid() {
                out.push_escape(format!("\\x{byte:02x}"));
            }
        }
        out.push_str("'");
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

    /// Append the byte range `range` of a segment of another safe text (the
    /// wrap helper). Only text that has already been sanitised can be copied
    /// this way; an escape is always copied whole, and a range that is not on
    /// character boundaries copies nothing.
    pub(crate) fn push_slice(&mut self, seg: &Segment, range: std::ops::Range<usize>) {
        if seg.escape {
            self.push_escape(seg.text.clone());
        } else if let Some(text) = seg.text.get(range) {
            self.push_plain_unchecked(text.to_string());
        }
    }

    /// Append one space (the wrap helper).
    pub(crate) fn push_space(&mut self) {
        self.push_plain_unchecked(" ".to_string());
    }

    /// Drop spaces at the end of the last plain segment.
    pub(crate) fn trim_end_spaces(&mut self) {
        if let Some(last) = self.segments.last_mut()
            && !last.escape
        {
            let len = last.text.trim_end_matches(' ').len();
            last.text.truncate(len);
            if last.text.is_empty() {
                self.segments.pop();
            }
        }
    }

    /// Append sanitised plain text, keeping at most [`MAX_MARKS`] combining
    /// marks per grapheme cluster; the rest of a cluster is replaced by one
    /// visible marker.
    fn push_plain(&mut self, text: String) {
        if !text.graphemes(true).any(|g| g.chars().nth(1 + MAX_MARKS).is_some()) {
            self.push_plain_unchecked(text);
            return;
        }
        let mut kept = String::new();
        for g in text.graphemes(true) {
            match g.char_indices().nth(1 + MAX_MARKS) {
                Some((cut, _)) => {
                    kept.push_str(g.get(..cut).unwrap_or_default());
                    self.push_plain_unchecked(std::mem::take(&mut kept));
                    self.push_escape(MARKS_ELIDED.to_string());
                }
                None => kept.push_str(g),
            }
        }
        if !kept.is_empty() {
            self.push_plain_unchecked(kept);
        }
    }

    fn push_plain_unchecked(&mut self, text: String) {
        if let Some(last) = self.segments.last_mut().filter(|s| !s.escape) {
            last.text.push_str(&text);
        } else {
            self.segments.push(Segment { text, escape: false });
        }
    }

    fn push_escape(&mut self, text: String) {
        self.segments.push(Segment { text, escape: true });
    }

    /// Approximate heap use in bytes: the segment array and the text of
    /// every segment, each allocation counted with an allocator overhead.
    /// Used to bound the log ring by memory (batch 3b audit F2).
    pub(crate) fn heap_bytes(&self) -> usize {
        const ALLOCATION_OVERHEAD: usize = 16;
        let array = self
            .segments
            .capacity()
            .saturating_mul(std::mem::size_of::<Segment>())
            .saturating_add(ALLOCATION_OVERHEAD);
        self.segments.iter().fold(array, |n, seg| {
            n.saturating_add(seg.text.capacity())
                .saturating_add(ALLOCATION_OVERHEAD)
        })
    }

    /// Append another safe text.
    pub(crate) fn append(&mut self, other: &Self) {
        for seg in &other.segments {
            if seg.escape {
                self.push_escape(seg.text.clone());
            } else {
                self.push_plain_unchecked(seg.text.clone());
            }
        }
    }

    /// The runs of this text, in order.
    pub(crate) fn segments(&self) -> &[Segment] {
        &self.segments
    }

    /// Whether the first run is plain text that starts with `c`; a visible
    /// escape never counts. For layout decisions only: nothing is flattened.
    pub(crate) fn starts_with_plain(&self, c: char) -> bool {
        self.segments
            .first()
            .is_some_and(|s| !s.escape && s.text.starts_with(c))
    }

    /// Whether the last run is plain text that ends with `c`; a visible
    /// escape never counts. For layout decisions only: nothing is flattened.
    pub(crate) fn ends_with_plain(&self, c: char) -> bool {
        self.segments.last().is_some_and(|s| !s.escape && s.text.ends_with(c))
    }

    /// The text as drawn, escapes included.
    pub fn as_display_string(&self) -> String {
        self.segments.iter().map(|s| s.text.as_str()).collect()
    }

    /// The text as plain output on the normal screen (plan batch 4b, P2-3;
    /// audit MF-6 and MF-R2-2): like [`Self::as_display_string`], but
    /// reversible, by runs. A run of n literal backslashes followed by what
    /// reads as one of this sanitiser's escapes (literal `x` and two hex
    /// digits, or `u{`, or a real escape that starts with a backslash) is
    /// written as 2n backslashes; any other run is copied. Reading back, a
    /// run of k backslashes before escape-shaped text is k/2 literal
    /// backslashes followed by literal text when k is even, and (k-1)/2
    /// literal backslashes followed by a real escape when k is odd; any other
    /// run is k literal backslashes. So `\` + ESC prints `\\\x1b` and the
    /// literal text `\x1b` prints `\\x1b`. The marker segments for cut raw
    /// input and elided marks (`...`, `+...`) are not escapes in this sense:
    /// literal text can look the same, an accepted residual.
    pub fn as_plain_string(&self) -> String {
        enum Item<'a> {
            Char(char),
            Escape(&'a str),
        }
        let items: Vec<Item<'_>> = self
            .segments
            .iter()
            .flat_map(|seg| {
                if seg.escape {
                    vec![Item::Escape(seg.text.as_str())]
                } else {
                    seg.text.chars().map(Item::Char).collect()
                }
            })
            .collect();
        let hex = |item: Option<&Item<'_>>| matches!(item, Some(Item::Char(c)) if c.is_ascii_hexdigit());
        let mut out = String::new();
        let mut at = 0;
        while let Some(item) = items.get(at) {
            match item {
                Item::Escape(text) => out.push_str(text),
                Item::Char('\\') => {
                    let end = items
                        .iter()
                        .skip(at)
                        .position(|i| !matches!(i, Item::Char('\\')))
                        .map_or(items.len(), |n| at + n);
                    let after = items.get(end);
                    let reads_as_escape = match after {
                        Some(Item::Escape(text)) => text.starts_with('\\'),
                        Some(Item::Char('x')) => hex(items.get(end + 1)) && hex(items.get(end + 2)),
                        Some(Item::Char('u')) => matches!(items.get(end + 1), Some(Item::Char('{'))),
                        _ => false,
                    };
                    let run = end - at;
                    out.push_str(&"\\".repeat(if reads_as_escape { run * 2 } else { run }));
                    at = end;
                    continue;
                }
                Item::Char(c) => out.push(*c),
            }
            at += 1;
        }
        out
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
                out.push_plain_unchecked(unit.text.to_string());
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
            out.push_plain_unchecked(mark.to_string());
        }
        out
    }

    /// Display width of the final path component (after the last `/` or
    /// `\\`), without the separator.
    pub(crate) fn last_component_width(&self) -> usize {
        self.units()
            .iter()
            .rev()
            .take_while(|u| u.escape || (u.text != "/" && u.text != "\\"))
            .map(|u| u.width)
            .sum()
    }

    /// Cut at the start to at most `max` cells, so that the end stays
    /// visible (the end of a typed filter). Never splits a grapheme, an
    /// escape or a double-width character.
    pub(crate) fn truncate_start(&self, max: usize, marker: Marker) -> Self {
        let units = self.units();
        let total: usize = units.iter().map(|u| u.width).sum();
        if total <= max {
            return self.clone();
        }
        let mark = marker.text();
        let budget = max.saturating_sub(mark.width());
        let mut tail: Vec<&Unit<'_>> = take_fitting(units.iter().rev(), budget);
        tail.reverse();
        let mut out = Self::default();
        if max >= mark.width() {
            out.push_plain_unchecked(mark.to_string());
        }
        out.append(&Self::from_units(tail));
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
        out.push_plain_unchecked(mark.to_string());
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
#[allow(clippy::disallowed_methods, reason = "tests compare the visible text")]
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
            // Invisible and blank-looking code points beyond the 3a list
            // (batch 3a audit P2-1).
            "cgj\u{34f}hangul\u{115f}\u{1160}\u{3164}\u{ffa0}khmer\u{17b4}\u{17b5}",
            "fmt\u{206a}\u{206f}braille\u{2800}vs\u{fe00}\u{fe0f}\u{e0100}\u{e01ef}",
            "music\u{1d173}\u{1d17a}shorthand\u{1bca0}\u{1bca3}egypt\u{13430}\u{1343f}",
            "cf\u{600}\u{70f}\u{8e2}\u{110bd}pua\u{e000}\u{f0000}\u{10fffd}",
            "nonchar\u{fdd0}\u{fffe}unassigned\u{378}obj\u{fffc}",
        ]
        .iter()
        .map(|s| s.as_bytes().to_vec())
        .collect();
        corpus.push(b"bad-\xff\xfe-utf8".to_vec());
        corpus.push("x".repeat(10_000).into_bytes());
        // A combining-mark flood in one cluster (batch 3a audit P2-2).
        let mut flood = String::from("a");
        flood.push_str(&"\u{301}".repeat(262_144));
        corpus.push(flood.into_bytes());
        corpus
    }

    /// Code points named by the batch 3a audit (P2-1) that the 3a list let
    /// through, one by one or as ranges; all must be escaped.
    pub const AUDIT_P2_1: [(u32, u32); 26] = [
        (0x34F, 0x34F),
        (0x115F, 0x1160),
        (0x3164, 0x3164),
        (0xFFA0, 0xFFA0),
        (0x17B4, 0x17B5),
        (0x206A, 0x206F),
        (0x2800, 0x2800),
        (0xFE00, 0xFE0F),
        (0xE_0100, 0xE_01EF),
        (0x1_D173, 0x1_D17A),
        (0x1_BCA0, 0x1_BCA3),
        (0x1_3430, 0x1_343F),
        (0x600, 0x600),
        (0x70F, 0x70F),
        (0x8E2, 0x8E2),
        (0x1_10BD, 0x1_10BD),
        (0xE000, 0xE000),
        (0xF_0000, 0xF_FFFD),
        (0x10_0000, 0x10_FFFD),
        (0xFDD0, 0xFDD0),
        (0xFFFE, 0xFFFE),
        (0x378, 0x378),
        (0xFFFC, 0xFFFC),
        (0x1_FFFE, 0x1_FFFF),
        (0x10_FFFE, 0x10_FFFF),
        (0xFDEF, 0xFDEF),
    ];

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

    /// The corpus as paths built from the raw bytes, for the SDK error path
    /// (batch 3a audit P2-10 a): never the escaped form.
    #[cfg(unix)]
    pub fn hostile_paths() -> Vec<std::path::PathBuf> {
        use std::os::unix::ffi::OsStrExt;
        hostile_corpus()
            .iter()
            .map(|raw| Path::new(std::ffi::OsStr::from_bytes(raw)).to_path_buf())
            .collect()
    }

    #[cfg(not(unix))]
    pub fn hostile_paths() -> Vec<std::path::PathBuf> {
        hostile_corpus()
            .iter()
            .map(|raw| std::path::PathBuf::from(String::from_utf8_lossy(raw).into_owned()))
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
        // The amended set (plan 6.7, batch 3a audit P2-1).
        for (lo, hi) in AUDIT_P2_1 {
            for code in lo..=hi {
                let c = char::from_u32(code).unwrap();
                assert!(is_forbidden(c), "U+{code:04X} not in the forbidden set");
                let text = SafeText::new(&format!("a{c}b"));
                assert_clean(&text);
                assert!(text.segments().get(1).unwrap().is_escape(), "U+{code:04X}");
            }
        }
        // Ordinary text stays: letters, CJK, Hangul syllables, combining
        // marks, emoji without a variation selector, Hebrew letters.
        for c in [
            'a',
            'Z',
            '\u{4e2d}',
            '\u{d55c}',
            '\u{301}',
            '\u{1f600}',
            '\u{5d0}',
            '\u{27e6}',
            '\u{2026}',
        ] {
            assert!(!is_forbidden(c), "U+{:04X} escaped", u32::from(c));
        }
        assert_eq!(SafeText::new("\u{1b}").as_display_string(), "\\x1b");
        assert_eq!(SafeText::new("\u{202e}").as_display_string(), "\\u{202e}");
        assert_eq!(SafeText::new("\u{9b}").as_display_string(), "\\u{9b}");
        assert_eq!(SafeText::new("\u{7f}").as_display_string(), "\\x7f");
    }

    /// The table is generated from one Unicode Character Database version;
    /// this pins it, so a regenerated table is a deliberate change. It is
    /// the version of the width table (so a newly assigned character has
    /// both a width and a category); the grapheme rules are pinned too.
    #[test]
    fn sanitize_unicode_tables_version_is_pinned() {
        assert_eq!(crate::sanitize_tables::UNICODE_VERSION, (18, 0, 0));
        assert_eq!(unicode_width::UNICODE_VERSION, crate::sanitize_tables::UNICODE_VERSION);
        assert_eq!(unicode_segmentation::UNICODE_VERSION, (17, 0, 0));
        // Sorted and disjoint, so the binary search is valid.
        for pair in FORBIDDEN.windows(2) {
            let (a, b) = (pair.first().unwrap(), pair.get(1).unwrap());
            assert!(a.0 <= a.1 && a.1 + 1 < b.0, "{a:X?} {b:X?}");
        }
    }

    /// The layout predicates look at plain text only: an escape at either
    /// end never matches, even when its visible form would.
    #[test]
    fn plain_edge_predicates_ignore_escapes() {
        let label = SafeText::new("\u{ff08}name\u{ff1a}");
        assert!(label.starts_with_plain('\u{ff08}'));
        assert!(label.ends_with_plain('\u{ff1a}'));
        assert!(!label.starts_with_plain('n'));
        assert!(!label.ends_with_plain('e'));
        let escaped = SafeText::new("\u{1b}x\u{1b}");
        assert!(!escaped.starts_with_plain('\\'));
        assert!(!escaped.ends_with_plain('b'));
        assert!(!SafeText::default().starts_with_plain('a'));
        assert!(!SafeText::default().ends_with_plain('a'));
    }

    /// At most 16 combining marks per grapheme cluster are kept; the rest is
    /// one visible marker in the escape style (plan 6.7, bounds).
    #[test]
    fn sanitize_caps_combining_marks_per_cluster() {
        let mut flood = String::from("a");
        flood.push_str(&"\u{301}".repeat(262_144));
        flood.push('b');
        let text = SafeText::new(&flood);
        let segments = text.segments();
        assert_eq!(
            segments.len(),
            3,
            "{:?}",
            segments.iter().map(|s| s.text().len()).collect::<Vec<_>>()
        );
        let first = segments.first().unwrap();
        assert_eq!(first.text().chars().count(), 1 + MAX_MARKS);
        assert!(segments.get(1).unwrap().is_escape());
        assert_eq!(segments.get(1).unwrap().text(), MARKS_ELIDED);
        assert_eq!(segments.get(2).unwrap().text(), "b");
        assert!(text.width() <= 2 + MARKS_ELIDED.len());
        // Sixteen marks are kept as they are.
        let mut ok = String::from("e");
        ok.push_str(&"\u{301}".repeat(MAX_MARKS));
        let kept = SafeText::new(&ok);
        assert_eq!(kept.as_display_string(), ok);
        assert!(kept.segments().iter().all(|s| !s.is_escape()));
    }

    /// Text from an unbounded source is cut to 4 096 bytes before it is
    /// sanitised: 1 MiB of ESC becomes at most 4 096 escapes plus the cut
    /// marker, not a million segments.
    #[test]
    fn raw_text_capped_before_sanitising() {
        let raw = "\u{1b}".repeat(1 << 20);
        let text = SafeText::new_capped(&raw);
        let segments = text.segments();
        assert_eq!(segments.len(), MAX_RAW_BYTES + 1);
        assert!(segments.iter().all(Segment::is_escape));
        assert_eq!(segments.last().unwrap().text(), RAW_CUT);
        // The cut never splits a character.
        let wide = "\u{4e2d}".repeat(2000);
        let cut = SafeText::new_capped(&wide);
        let shown = cut.as_display_string();
        assert!(shown.ends_with(RAW_CUT));
        assert!(shown.trim_end_matches(RAW_CUT).chars().all(|c| c == '\u{4e2d}'));
        assert!(shown.len() <= MAX_RAW_BYTES + RAW_CUT.len());
        // Short text is unchanged.
        assert_eq!(SafeText::new_capped("short"), SafeText::new("short"));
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

    /// Read plain output back by runs, the rule of
    /// [`SafeText::as_plain_string`]: a run of k backslashes before
    /// escape-shaped text (`x` and two hex digits, or `u{`) is k/2 literal
    /// backslashes and literal text when k is even, (k-1)/2 literal
    /// backslashes and a real escape when k is odd; any other run is k
    /// literal backslashes.
    pub fn decode_plain(plain: &str) -> String {
        let chars: Vec<char> = plain.chars().collect();
        let mut out = String::new();
        let mut at = 0;
        while let Some(&c) = chars.get(at) {
            if c != '\\' {
                out.push(c);
                at += 1;
                continue;
            }
            let mut end = at;
            while chars.get(end) == Some(&'\\') {
                end += 1;
            }
            let run = end - at;
            let hex = |i: usize| chars.get(end + i).is_some_and(char::is_ascii_hexdigit);
            let x_escape = chars.get(end) == Some(&'x') && hex(1) && hex(2);
            let u_escape = chars.get(end) == Some(&'u') && chars.get(end + 1) == Some(&'{');
            if !(x_escape || u_escape) {
                out.extend(std::iter::repeat_n('\\', run));
                at = end;
            } else if run % 2 == 0 {
                out.extend(std::iter::repeat_n('\\', run / 2));
                at = end;
            } else {
                out.extend(std::iter::repeat_n('\\', (run - 1) / 2));
                let (digits, next) = if x_escape {
                    (
                        chars
                            .get(end + 1..end + 3)
                            .unwrap_or_default()
                            .iter()
                            .collect::<String>(),
                        end + 3,
                    )
                } else {
                    let close = chars
                        .get(end..)
                        .unwrap_or_default()
                        .iter()
                        .position(|c| *c == '}')
                        .map_or(chars.len(), |n| end + n);
                    (
                        chars.get(end + 2..close).unwrap_or_default().iter().collect::<String>(),
                        close + 1,
                    )
                };
                out.extend(u32::from_str_radix(&digits, 16).ok().and_then(char::from_u32));
                at = next;
            }
        }
        out
    }

    /// Audit MF-R2-2: the plain output reads back to its input for every
    /// string of up to five characters from backslash, ESC, `x`, `1`, `b`,
    /// U+202E and `a`; so no two inputs print alike.
    #[test]
    fn plain_output_round_trips_over_all_short_strings() {
        const ALPHABET: [char; 7] = ['\\', '\u{1b}', 'x', '1', 'b', '\u{202e}', 'a'];
        let mut level: Vec<String> = vec![String::new()];
        let mut seen = std::collections::HashMap::new();
        for _ in 0..=5 {
            let mut next = Vec::new();
            for input in &level {
                let plain = SafeText::new(input).as_plain_string();
                assert_eq!(decode_plain(&plain), *input, "{input:?} printed as {plain:?}");
                assert!(
                    seen.insert(plain.clone(), input.clone()).is_none(),
                    "{input:?} prints like another string: {plain:?}"
                );
                for c in ALPHABET {
                    next.push(format!("{input}{c}"));
                }
            }
            level = next;
        }
        assert!(seen.len() > 19_000);
    }
}
