//! From messages and safe text to ratatui text.
//!
//! This is the only module that constructs ratatui text (`Span`, `Line`,
//! `Text`, paragraphs, block titles) and the only one that draws into a
//! frame: the crate's `clippy.toml` disallows those types and constructors,
//! `Frame::render_widget`, `Frame::render_stateful_widget`,
//! `Frame::buffer_mut` and `Widget::render` everywhere else (the
//! type-boundary gate of plan batch 3b), and the targeted `expect`s below are
//! the only exceptions. Other modules draw through [`Painter::render`], which
//! takes only the crate's own [`Draw`] forms, so no widget built from a
//! string (`&str` or `String` widgets, `ToLine`, `Stylize`, tabs, lists,
//! tables, bar charts) can reach the screen.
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

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, Clear, Paragraph, Widget};
use unicode_width::UnicodeWidthStr;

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

impl Painted {
    /// The same line in bold, on top of each run's own style.
    pub(crate) fn bold(self) -> Self {
        Self(
            self.0
                .patch_style(ratatui::style::Style::new().add_modifier(ratatui::style::Modifier::BOLD)),
        )
    }
}

/// What other modules may draw: the crate's own widget forms.
#[derive(Debug, Clone)]
pub enum Draw {
    /// Painted lines (no wrapping: lines are laid out by [`Painter::fit`] or
    /// the wrap helper).
    Lines(Vec<Painted>),
    /// A block: a styled fill or a frame. Its title can only be set through
    /// [`Painter::titled`].
    Block(Box<Block<'static>>),
    /// Clear an overlay's area. A double-width character of the content
    /// underneath that straddles the left edge is blanked first, so that the
    /// overlay's border cell is not swallowed by it (plan 6.10).
    Clear,
}

impl From<Block<'static>> for Draw {
    fn from(block: Block<'static>) -> Self {
        Self::Block(Box::new(block))
    }
}

impl From<Clear> for Draw {
    fn from(_: Clear) -> Self {
        Self::Clear
    }
}

impl From<Vec<Painted>> for Draw {
    fn from(lines: Vec<Painted>) -> Self {
        Self::Lines(lines)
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

    /// `block` with the crate's own border symbols for the symbol mode
    /// (`widgets::border_set`): static sets, never text. The only call of
    /// `Block::border_set` (batch 3b audit R2-M2).
    pub(crate) const fn bordered(block: Block<'static>, ascii: bool) -> Block<'static> {
        block.border_set(crate::widgets::border_set(ascii))
    }

    /// Draw one of the crate's widget forms into `area`.
    #[expect(
        clippy::unused_self,
        reason = "a method, so that widgets are drawn only through the painter"
    )]
    pub(crate) fn render(&self, frame: &mut Frame<'_>, draw: impl Into<Draw>, area: Rect) {
        match draw.into() {
            Draw::Lines(lines) => frame.render_widget(
                Paragraph::new(Text::from(lines.into_iter().map(|l| l.0).collect::<Vec<_>>())),
                area,
            ),
            Draw::Block(block) => frame.render_widget(*block, area),
            Draw::Clear => {
                let buffer = frame.buffer_mut();
                if let Some(left) = area.x.checked_sub(1) {
                    for y in area.top()..area.bottom() {
                        if let Some(cell) = buffer.cell_mut((left, y))
                            && cell.symbol().width() > 1
                        {
                            cell.set_symbol(" ");
                        }
                    }
                }
                Clear.render(area, buffer);
            }
        }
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

    /// Clearing an overlay blanks a double-width character of the content
    /// underneath that straddles its left edge, so that the overlay's border
    /// cell is drawn (batch 3b UI review P2-1); the content elsewhere stays.
    #[test]
    fn clear_blanks_wide_character_straddling_the_left_edge() {
        use ratatui::Terminal;
        use ratatui::backend::TestBackend;

        let catalog = Catalog::new();
        let p = Painter::new(&catalog, Locale::ZhCn, sublime(), false);
        let mut terminal = Terminal::new(TestBackend::new(10, 2)).unwrap();
        terminal
            .draw(|frame| {
                // "\u{7279}" (特) at columns 1-2, 3-4 (straddling the
                // overlay's left edge at 4), 5-6 and 7-8.
                let text = SafeText::new(" \u{7279}\u{7279}\u{7279}\u{7279}");
                p.render(frame, vec![p.safe_line(&text, Token::Text)], frame.area());
                let overlay = Rect::new(4, 0, 4, 2);
                p.render(frame, Clear, overlay);
                p.render(frame, Block::bordered(), overlay);
            })
            .unwrap();
        let buffer = terminal.backend().buffer();
        let row: Vec<&str> = (0..10).map(|x| buffer.cell((x, 0)).unwrap().symbol()).collect();
        assert_eq!(
            row.get(..5),
            Some(&[" ", "\u{7279}", " ", " ", "\u{250c}"][..]),
            "{row:?}"
        );
    }
}
