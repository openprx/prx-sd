//! The Help overlay (`?`, plan 6.2): the actions of the current screen and
//! the global ones from the registry, the movement keys, the CLI
//! equivalents, and the note that `Ctrl-C` works whatever the input method
//! state (batch 3a UI review P2-7).

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::widgets::{Block, Clear};

use crate::app::App;
use crate::cli_commands;
use crate::i18n::render::{Painted, Painter, Run};
use crate::i18n::{Msg, msg};
use crate::keys;
use crate::registry::{ACTIONS, Action, CLI_ONLY, Scope};
use crate::sanitize::SafeText;
use crate::theme::Token;
use crate::widgets::{border_set, centered, scroll_marks};

/// One row of Help.
#[derive(Debug, Clone)]
pub struct Row {
    /// Section heading, or a key and its description.
    pub(crate) kind: RowKind,
}

#[derive(Debug, Clone)]
pub enum RowKind {
    Heading(Msg),
    Key {
        key: SafeText,
        text: Msg,
        /// Unavailable: dimmed, with the reason.
        reason: Option<Msg>,
    },
    Note(Msg),
    Blank,
}

fn key_row(key: &str, text: Msg) -> Row {
    Row {
        kind: RowKind::Key {
            key: SafeText::new(key),
            text,
            reason: None,
        },
    }
}

fn action_row(app: &App, action: &'static Action) -> Row {
    let key = action.keys.join(" ");
    Row {
        kind: RowKind::Key {
            key: SafeText::new(&key),
            text: (action.title)(),
            reason: action.unavailable(app),
        },
    }
}

/// Every row of Help for the current state.
pub fn rows(app: &App) -> Vec<Row> {
    let heading = |m: Msg| Row {
        kind: RowKind::Heading(m),
    };
    let blank = || Row { kind: RowKind::Blank };
    let mut out = vec![heading(msg::help_section_screen())];
    let screen_actions: Vec<&'static Action> = ACTIONS
        .iter()
        .filter(|a| a.scope == Scope::Screen(app.screen))
        .collect();
    if screen_actions.is_empty() {
        out.push(Row {
            kind: RowKind::Note(msg::help_no_screen_actions()),
        });
    }
    out.extend(screen_actions.into_iter().map(|a| action_row(app, a)));
    out.push(blank());
    out.push(heading(msg::help_section_global()));
    out.extend(
        ACTIONS
            .iter()
            .filter(|a| a.scope == Scope::Global && !a.keys.is_empty())
            .map(|a| action_row(app, a)),
    );
    out.push(Row {
        kind: RowKind::Note(msg::help_ctrl_c_any_input_method(&SafeText::new(keys::QUIT_NOW))),
    });
    out.push(blank());
    out.push(heading(msg::help_section_movement()));
    out.push(key_row(keys::TAB, msg::help_move_focus()));
    out.push(key_row(keys::UP_DOWN, msg::help_move_rows()));
    out.push(key_row(keys::PAGE, msg::help_move_pages()));
    out.push(key_row(keys::HOME_END, msg::help_move_ends()));
    out.push(key_row(keys::ENTER, msg::help_move_enter()));
    out.push(key_row(keys::ESC, msg::help_move_esc()));
    out.push(blank());
    out.push(heading(msg::help_section_jobs()));
    out.extend(
        ACTIONS
            .iter()
            .filter(|a| a.scope == Scope::Global && a.keys.is_empty())
            .map(|a| action_row(app, a)),
    );
    out.push(blank());
    out.push(heading(msg::help_section_cli()));
    out.push(key_row(
        cli_commands::screen_command(app.screen),
        msg::help_cli_screen(),
    ));
    out.extend(CLI_ONLY.iter().map(|c| key_row(c.command, (c.title)())));
    out
}

/// Draw Help: a modal over the screen, scrolled by `offset`.
pub fn render(app: &App, offset: usize, p: &Painter<'_>, frame: &mut Frame<'_>, area: Rect) {
    let width = area.width.saturating_sub(2).clamp(20, 96);
    let rect = centered(area, width, area.height);
    p.render(frame, Clear, rect);
    let title = p.fit(
        vec![
            Run::Pad(1, Token::SurfaceRaised),
            p.run(&msg::help_title(), Token::Accent),
            Run::Pad(1, Token::SurfaceRaised),
        ],
        usize::from(width),
    );
    let block = p
        .titled(
            Block::bordered()
                .border_style(p.theme().style(Token::BorderFocus))
                .style(p.theme().style(Token::SurfaceRaised)),
            title,
        )
        .border_set(border_set(app.ascii));
    let inner = block.inner(rect);
    p.render(frame, block, rect);
    let w = usize::from(inner.width);
    let all = rows(app);
    let key_width = all
        .iter()
        .filter_map(|r| match &r.kind {
            RowKind::Key { key, .. } => Some(key.width()),
            _ => None,
        })
        .max()
        .unwrap_or(0)
        .min(w / 3);
    let body = usize::from(inner.height).saturating_sub(1);
    let painted: Vec<Painted> = all.iter().flat_map(|row| row_lines(p, row, key_width, w)).collect();
    let max_offset = painted.len().saturating_sub(body);
    let offset = offset.min(max_offset);
    let total = painted.len();
    let mut lines: Vec<Painted> = painted.into_iter().skip(offset).take(body).collect();
    while lines.len() < body {
        lines.push(Painted::default());
    }
    lines.push(p.fit(
        vec![
            Run::Pad(1, Token::SurfaceRaised),
            p.run(
                &msg::help_footer(&SafeText::new(keys::UP_DOWN), &SafeText::new(keys::ESC)),
                Token::TextMuted,
            ),
        ],
        w,
    ));
    p.render(frame, lines, inner);
    scroll_marks(p, frame, rect, offset > 0, offset + body < total);
}

/// The lines of a row. A key (a CLI command) wider than the key column
/// gets a line of its own, so that it is never cut; its text follows on
/// the next line.
fn row_lines(p: &Painter<'_>, row: &Row, key_width: usize, w: usize) -> Vec<Painted> {
    let base = Token::SurfaceRaised;
    match &row.kind {
        RowKind::Heading(m) => vec![p.fit(vec![Run::Pad(1, base), p.run(m, Token::Accent)], w)],
        RowKind::Note(m) => vec![p.fit(vec![Run::Pad(3, base), p.run(m, Token::TextMuted)], w)],
        RowKind::Blank => vec![Painted::default()],
        RowKind::Key { key, text, reason } => {
            let dim = reason.is_some();
            let key_token = if dim { Token::TextDim } else { Token::KeyHint };
            let mut out = Vec::new();
            let mut runs = vec![Run::Pad(3, base)];
            if key.width() > key_width {
                out.push(p.fit(vec![Run::Pad(3, base), Run::Text(key.clone(), key_token)], w));
                runs.push(Run::Pad(key_width + 2, base));
            } else {
                runs.push(Run::Text(key.clone(), key_token));
                runs.push(Run::Pad(key_width - key.width() + 2, base));
            }
            runs.push(p.run(text, if dim { Token::TextDim } else { Token::Text }));
            // The reason as in the footer, `(no message)`, in a colour that
            // is read (batch 3b UI review P2-6); the title is dimmed.
            if let Some(reason) = reason {
                runs.push(Run::Pad(1, base));
                runs.push(p.run(&msg::common_hint_reason(&p.text(reason).0), Token::TextMuted));
            }
            out.push(p.fit(runs, w));
            out
        }
    }
}
