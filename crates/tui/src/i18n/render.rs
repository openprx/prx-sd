//! From messages and safe text to ratatui text.
//!
//! This is the only module that constructs ratatui text (`Span`, `Line`,
//! `Text`, paragraphs, block titles): the crate's `clippy.toml` disallows
//! those types and constructors everywhere else (the type-boundary gate of
//! plan batch 3b), and the targeted `expect`s below are the only exceptions.
//! Text reaches a widget only as catalogue messages and sanitised
//! [`SafeText`]: catalogue text passes through the sanitiser as well (defence
//! in depth; the catalogues are validated by tests), escapes take the
//! `escape` style, and a message that is missing everywhere shows its key in
//! `text_dim`.
#![expect(
    clippy::disallowed_types,
    clippy::disallowed_methods,
    reason = "the type-boundary gate: the one module that builds ratatui text, from SafeText only"
)]

use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Paragraph};

use super::{Catalog, Locale, Msg, Part};
use crate::sanitize::{Marker, SafeText};
use crate::theme::{Theme, Token};

/// A run of a line laid out by [`Painter::fit`].
#[derive(Debug, Clone)]
pub enum Run {
    /// Text in a token's style.
    Text(SafeText, Token),
    /// Blank cells in a token's style.
    Pad(usize, Token),
}

impl Run {
    /// Display width in cells.
    pub(crate) fn width(&self) -> usize {
        match self {
            Self::Text(text, _) => text.width(),
            Self::Pad(n, _) => *n,
        }
    }
}

/// One painted line, ready for [`Painter::paragraph`]. Only this module
/// can build one.
#[derive(Debug, Clone, Default)]
pub struct Painted(Line<'static>);

/// Draws messages and safe text in the active locale and theme.
#[derive(Debug, Clone, Copy)]
pub struct Painter<'a> {
    catalog: &'a Catalog,
    locale: Locale,
    theme: Theme,
    marker: Marker,
}

impl<'a> Painter<'a> {
    pub(crate) const fn new(catalog: &'a Catalog, locale: Locale, theme: Theme, ascii: bool) -> Self {
        Self {
            catalog,
            locale,
            theme,
            marker: if ascii { Marker::Ascii } else { Marker::Unicode },
        }
    }

    pub(crate) const fn theme(&self) -> &Theme {
        &self.theme
    }

    pub(crate) const fn marker(&self) -> Marker {
        self.marker
    }

    pub(crate) const fn catalog(&self) -> &'a Catalog {
        self.catalog
    }

    /// The formatted message as safe text; `true` when its key is missing.
    pub(crate) fn text(&self, msg: &Msg) -> (SafeText, bool) {
        let mut out = SafeText::default();
        let mut missing = false;
        for part in self.catalog.format(self.locale, msg) {
            match part {
                Part::Text(text) => out.append(&SafeText::new(&text)),
                Part::Safe(text) => out.append(&text),
                Part::MissingKey(key) => {
                    missing = true;
                    out.append(&SafeText::new(key));
                }
            }
        }
        (out, missing)
    }

    /// Display width of a message in the active locale.
    pub(crate) fn width(&self, msg: &Msg) -> usize {
        self.text(msg).0.width()
    }

    /// Spans of safe text in a token's style; escapes in the `escape` style.
    fn spans(&self, text: &SafeText, token: Token) -> Vec<Span<'static>> {
        let style = self.theme.style(token);
        let escape = self.theme.style(Token::Escape);
        text.segments()
            .iter()
            .map(|seg| Span::styled(seg.text().to_string(), if seg.is_escape() { escape } else { style }))
            .collect()
    }

    /// A run holding a message (`text_dim` when its key is missing).
    pub(crate) fn run(&self, msg: &Msg, token: Token) -> Run {
        let (text, missing) = self.text(msg);
        Run::Text(text, if missing { Token::TextDim } else { token })
    }

    /// A line holding one message.
    pub(crate) fn line(&self, msg: &Msg, token: Token) -> Painted {
        self.fit(vec![self.run(msg, token)], usize::MAX)
    }

    /// A line holding safe text.
    pub(crate) fn safe_line(&self, text: &SafeText, token: Token) -> Painted {
        Painted(Line::from(self.spans(text, token)))
    }

    /// Lay out runs left to right in at most `max` cells. The first run that
    /// does not fit is end-truncated with the marker; the rest are dropped.
    pub(crate) fn fit(&self, runs: Vec<Run>, max: usize) -> Painted {
        let mut spans = Vec::new();
        let mut left = max;
        for run in runs {
            let width = run.width();
            match run {
                Run::Pad(n, token) => {
                    if n > left {
                        break;
                    }
                    spans.push(Span::styled(" ".repeat(n), self.theme.style(token)));
                }
                Run::Text(text, token) => {
                    if width > left {
                        spans.extend(self.spans(&text.truncate_end(left, self.marker), token));
                        break;
                    }
                    spans.extend(self.spans(&text, token));
                }
            }
            left -= width;
        }
        Painted(Line::from(spans))
    }

    /// A paragraph of painted lines (no wrapping: lines are laid out by
    /// [`Painter::fit`] or the wrap helper).
    #[expect(
        clippy::unused_self,
        reason = "a method, so that widgets are built only through the painter"
    )]
    pub(crate) fn paragraph(&self, lines: Vec<Painted>) -> Paragraph<'static> {
        Paragraph::new(Text::from(lines.into_iter().map(|l| l.0).collect::<Vec<_>>()))
    }

    /// A block with a painted title.
    #[expect(
        clippy::unused_self,
        reason = "a method, so that widgets are built only through the painter"
    )]
    pub(crate) fn titled(&self, block: Block<'static>, title: Painted) -> Block<'static> {
        block.title(title.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::tests::sublime;

    #[test]
    fn fit_truncates_the_first_run_that_does_not_fit_and_keeps_escapes() {
        let catalog = Catalog::new();
        let p = Painter::new(&catalog, Locale::En, sublime(), true);
        let line = p.fit(
            vec![
                Run::Text(SafeText::new("ab\u{1b}cd"), Token::Text),
                Run::Pad(2, Token::Surface),
                Run::Text(SafeText::new("tail"), Token::Text),
            ],
            7,
        );
        assert!(line.0.width() <= 7);
        let spans = &line.0.spans;
        assert_eq!(spans.get(1).map(|s| s.content.as_ref()), Some("\\x1b"));
        assert_eq!(spans.get(1).map(|s| s.style), Some(p.theme().style(Token::Escape)));
    }
}
