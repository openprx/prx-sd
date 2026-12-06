//! Line wrapping that suits Chinese as well as English (plan 6.10, "dialog
//! text wraps"): a line may break at a space, before or after a double-width
//! character (Han, kana, full-width forms) but not before closing
//! punctuation, and never inside a span the caller keeps whole, such as a
//! CLI command.

use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

use crate::sanitize::SafeText;

/// Closing punctuation that must not start a line.
fn is_closing(g: &str) -> bool {
    matches!(
        g,
        "\u{3001}" // 、
            | "\u{3002}" // 。
            | "\u{ff0c}" // ，
            | "\u{ff0e}" // ．
            | "\u{ff1a}" // ：
            | "\u{ff1b}" // ；
            | "\u{ff01}" // ！
            | "\u{ff1f}" // ？
            | "\u{ff09}" // ）
            | "\u{300d}" // 」
            | "\u{300f}" // 』
            | "\u{3011}" // 】
            | "\u{201d}" // ”
            | "\u{2019}" // ’
            | ")"
            | ","
            | "."
            | ";"
            | ":"
            | "!"
            | "?"
    )
}

/// Opening punctuation that must not end a line.
fn is_opening(g: &str) -> bool {
    matches!(
        g,
        "\u{ff08}" // （
            | "\u{300c}" // 「
            | "\u{300e}" // 『
            | "\u{3010}" // 【
            | "\u{201c}" // “
            | "\u{2018}" // ‘
            | "("
    )
}

/// Split `text` into units that are never broken: a kept span, a run of
/// non-space narrow characters, or one double-width character; closing
/// punctuation is attached to the unit before it. Spaces are their own units.
fn units(text: &str, keep: &[&str]) -> Vec<std::ops::Range<usize>> {
    let graphemes: Vec<(usize, &str)> = text.grapheme_indices(true).collect();
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    // Start of the narrow run in progress, if any.
    let mut run: Option<usize> = None;
    let mut k = 0;
    while let Some(&(at, g)) = graphemes.get(k) {
        let end = at + g.len();
        let rest = text.get(at..).unwrap_or_default();
        if let Some(span) = keep.iter().find(|span| !span.is_empty() && rest.starts_with(**span)) {
            if let Some(from) = run.take() {
                ranges.push((from, at));
            }
            let span_end = at + span.len();
            ranges.push((at, span_end));
            while graphemes.get(k).is_some_and(|&(a, _)| a < span_end) {
                k += 1;
            }
            continue;
        }
        if g == " " {
            if let Some(from) = run.take() {
                ranges.push((from, at));
            }
            ranges.push((at, end));
        } else if is_closing(g) {
            // Part of the narrow run in progress, else of the unit before.
            if run.is_none() {
                match ranges.last_mut() {
                    Some(last) if text.get(last.0..last.1) != Some(" ") => last.1 = end,
                    _ => run = Some(at),
                }
            }
        } else if g.width() > 1 {
            if let Some(from) = run.take() {
                ranges.push((from, at));
            }
            ranges.push((at, end));
        } else if run.is_none() {
            run = Some(at);
        }
        k += 1;
    }
    if let Some(from) = run {
        ranges.push((from, text.len()));
    }
    // Opening punctuation never ends a line: join it to the unit after it.
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for (a, b) in ranges {
        match merged.last_mut() {
            Some(last)
                if last.1 == a && text.get(last.0..last.1).is_some_and(is_opening) && text.get(a..b) != Some(" ") =>
            {
                last.1 = b;
            }
            _ => merged.push((a, b)),
        }
    }
    merged.into_iter().map(|(a, b)| a..b).collect()
}

/// Wrap safe text into lines of at most `width` cells. Spans in `keep`
/// stay on one line (a span wider than `width` gets a line of its own and is
/// cut by the renderer); any other word wider than `width` is broken
/// between grapheme clusters; an escape is never split and keeps its style.
/// Spaces at a break are dropped.
pub fn wrap(text: &SafeText, keep: &[&str], width: usize) -> Vec<SafeText> {
    wrap_styled(&[(text, ())], keep, width)
        .into_iter()
        .map(|pieces| {
            let mut line = SafeText::default();
            for (text, ()) in &pieces {
                line.append(text);
            }
            line
        })
        .collect()
}

/// Wrap a sequence of styled pieces as one text: like [`wrap`], but each
/// line comes back as pieces that keep the style tag of the piece they came
/// from.
#[expect(
    clippy::disallowed_methods,
    reason = "splits sanitised segments into lines without flattening: escapes stay escapes"
)]
pub fn wrap_styled<T: Copy>(pieces: &[(&SafeText, T)], keep: &[&str], width: usize) -> Vec<Vec<(SafeText, T)>> {
    let mut lines = Vec::new();
    let mut line: Vec<(SafeText, T)> = Vec::new();
    let mut used = 0;
    for &(text, tag) in pieces {
        let mut current = SafeText::default();
        for seg in text.segments() {
            let units: Vec<std::ops::Range<usize>> = if seg.is_escape() {
                std::iter::once(0..seg.text().len()).collect()
            } else {
                units(seg.text(), keep)
                    .into_iter()
                    .flat_map(|range| split_long(seg.text(), range, keep, width))
                    .collect()
            };
            for range in units {
                let unit = seg.text().get(range.clone()).unwrap_or_default();
                if !seg.is_escape() && unit == " " {
                    if used > 0 && used < width {
                        current.push_space();
                        used += 1;
                    }
                    continue;
                }
                let w = unit.width();
                if used + w > width && used > 0 {
                    line.push((std::mem::take(&mut current), tag));
                    lines.push(finish(std::mem::take(&mut line)));
                    used = 0;
                }
                current.push_slice(seg, range);
                used += w;
            }
        }
        if current.width() > 0 {
            line.push((current, tag));
        }
    }
    let line = finish(line);
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

/// A unit wider than a line (a long path or word) is broken between
/// grapheme clusters, so that all of it can be read; a kept span is not.
fn split_long(text: &str, range: std::ops::Range<usize>, keep: &[&str], width: usize) -> Vec<std::ops::Range<usize>> {
    let unit = text.get(range.clone()).unwrap_or_default();
    if unit.width() <= width || keep.contains(&unit) {
        return vec![range];
    }
    let mut out = Vec::new();
    let mut start = range.start;
    let mut used = 0;
    for (at, g) in unit.grapheme_indices(true) {
        let w = g.width();
        if used + w > width && used > 0 {
            out.push(start..range.start + at);
            start = range.start + at;
            used = 0;
        }
        used += w;
    }
    out.push(start..range.end);
    out
}

/// Drop the spaces at the end of a line and the pieces left empty.
fn finish<T>(mut line: Vec<(SafeText, T)>) -> Vec<(SafeText, T)> {
    while let Some((last, _)) = line.last_mut() {
        last.trim_end_spaces();
        if last.width() > 0 {
            break;
        }
        line.pop();
    }
    line.retain(|(text, _)| text.width() > 0);
    line
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, reason = "tests compare the visible text")]
mod tests {
    use super::*;

    fn wrap(text: &str, keep: &[&str], width: usize) -> Vec<String> {
        super::wrap(&SafeText::new(text), keep, width)
            .iter()
            .map(SafeText::as_display_string)
            .collect()
    }

    /// An escape is one unit and keeps its escape segment.
    #[test]
    fn wrap_keeps_escapes_whole_and_styled() {
        let lines = super::wrap(&SafeText::new("abc \u{1b}[2J tail"), &[], 6);
        let escapes: Vec<_> = lines
            .iter()
            .flat_map(|l| {
                l.segments()
                    .iter()
                    .filter(|s| s.is_escape())
                    .map(|s| s.text().to_string())
            })
            .collect();
        assert_eq!(escapes, ["\\x1b"]);
        assert!(lines.iter().all(|l| l.width() <= 6));
    }

    #[test]
    fn wrap_breaks_han_between_characters_and_keeps_commands_whole() {
        let zh = "终端窗口太小（59x16），至少需要 60x16。请调整窗口大小，或使用命令行 sd status。";
        let lines = wrap(zh, &["sd status"], 20);
        for line in &lines {
            assert!(line.width() <= 20, "{lines:?}");
            assert!(!line.starts_with(['，', '。', '）']), "{lines:?}");
        }
        // Han text breaks between characters, not only at spaces.
        let wide = |g: Option<&str>| g.is_some_and(|g| g.width() == 2);
        assert!(
            lines
                .windows(2)
                .any(|w| wide(w.first().and_then(|l| l.graphemes(true).next_back()))
                    && wide(w.get(1).and_then(|l| l.graphemes(true).next()))),
            "{lines:?}"
        );
        assert!(lines.iter().any(|l| l.contains("sd status")), "{lines:?}");
        assert_eq!(lines.concat().replace(' ', ""), zh.replace(' ', ""));
        // The command is never split, even when it would otherwise straddle the edge.
        for width in 10..40 {
            let lines = wrap(zh, &["sd status"], width);
            assert!(lines.iter().any(|l| l.contains("sd status")), "{width}: {lines:?}");
        }
        // English breaks at spaces only.
        let en = "Terminal too small (59x16); need at least 60x16. Resize, or use the CLI: sd status.";
        let lines = wrap(en, &["sd status"], 30);
        assert!(lines.iter().all(|l| l.width() <= 30), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("sd status.")), "{lines:?}");
        assert_eq!(lines.join(" "), en);
    }
}
