//! From messages and safe text to ratatui spans.
//!
//! This is the only path by which text reaches a widget: catalogue text is
//! passed through the sanitiser as well (defence in depth; the catalogues are
//! validated by tests), escapes take the `escape` style, and a message that
//! is missing everywhere shows its key in `text_dim`.

use ratatui::text::{Line, Span};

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
    fn width(&self) -> usize {
        match self {
            Self::Text(text, _) => text.width(),
            Self::Pad(n, _) => *n,
        }
    }
}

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
    pub(crate) fn safe(&self, text: &SafeText, token: Token) -> Vec<Span<'static>> {
        let style = self.theme.style(token);
        let escape = self.theme.style(Token::Escape);
        text.segments()
            .iter()
            .map(|seg| Span::styled(seg.text().to_string(), if seg.is_escape() { escape } else { style }))
            .collect()
    }

    /// Spans of a message in a token's style.
    pub(crate) fn msg(&self, msg: &Msg, token: Token) -> Vec<Span<'static>> {
        let (text, missing) = self.text(msg);
        self.safe(&text, if missing { Token::TextDim } else { token })
    }

    /// A line holding one message.
    pub(crate) fn line(&self, msg: &Msg, token: Token) -> Line<'static> {
        Line::from(self.msg(msg, token))
    }

    /// A run holding a message.
    pub(crate) fn run(&self, msg: &Msg, token: Token) -> Run {
        let (text, missing) = self.text(msg);
        Run::Text(text, if missing { Token::TextDim } else { token })
    }

    /// Blank cells in a token's style (layout, not text).
    pub(crate) fn pad(&self, n: usize, token: Token) -> Span<'static> {
        Span::styled(" ".repeat(n), self.theme.style(token))
    }

    /// Lay out runs left to right in at most `max` cells. The first run that
    /// does not fit is end-truncated with the marker; the rest are dropped.
    pub(crate) fn fit(&self, runs: Vec<Run>, max: usize) -> Vec<Span<'static>> {
        let mut spans = Vec::new();
        let mut left = max;
        for run in runs {
            let width = run.width();
            match run {
                Run::Pad(n, token) => {
                    if n > left {
                        break;
                    }
                    spans.push(self.pad(n, token));
                }
                Run::Text(text, token) => {
                    if width > left {
                        spans.extend(self.safe(&text.truncate_end(left, self.marker), token));
                        break;
                    }
                    spans.extend(self.safe(&text, token));
                }
            }
            left -= width;
        }
        spans
    }
}
