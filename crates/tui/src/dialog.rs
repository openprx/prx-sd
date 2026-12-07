//! Confirmation dialogs (plan 6.6): a modal with the question, the facts,
//! and two buttons, focus on Cancel. The focused button carries a mark and
//! the selection style, so focus never depends on colour alone.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::widgets::{Block, Clear};

use crate::app::{App, Button, Confirm, ConfirmKind, Dialog, DialogKind};
use crate::i18n::render::{Painted, Painter, Run};
use crate::i18n::sdk::Localize;
use crate::i18n::{Msg, msg};
use crate::input::TextInput;
use crate::keys;
use crate::sanitize::SafeText;
use crate::theme::Token;
use crate::widgets::centered;
use crate::wrap;

/// The texts of a dialog.
struct Texts {
    title: Msg,
    /// Paragraphs, each the concatenation of its messages.
    body: Vec<Vec<Msg>>,
    confirm: Msg,
}

fn texts(app: &App, confirm: &Confirm) -> Texts {
    match confirm.kind {
        ConfirmKind::QuitDuringJob(_) => {
            let body: Vec<Vec<Msg>> = app
                .jobs
                .iter()
                .map(|job| {
                    vec![
                        job.kind.msg(),
                        msg::common_gap(),
                        job.progress.map_or_else(msg::common_confirm_job_running, |percent| {
                            msg::common_confirm_job_running_progress(u64::from(percent))
                        }),
                    ]
                })
                .collect();
            Texts {
                title: msg::common_confirm_quit_title(),
                body,
                confirm: msg::common_button_quit(),
            }
        }
    }
}

/// The texts of a screen's confirmation dialog.
fn dialog_texts(dialog: &Dialog) -> Texts {
    match &dialog.kind {
        DialogKind::QuarantineFinding { finding, .. } => {
            let path = SafeText::from_path(finding.path.as_path());
            let threat = finding
                .threat_name
                .as_deref()
                .map_or_else(SafeText::default, SafeText::new_capped);
            Texts {
                title: msg::scan_quarantine_title(),
                body: vec![
                    vec![msg::scan_quarantine_path(&path)],
                    vec![msg::scan_quarantine_threat(&threat)],
                    vec![msg::scan_quarantine_warning()],
                ],
                confirm: msg::scan_quarantine_confirm(),
            }
        }
    }
}

/// Draw the quit confirmation.
pub fn render(app: &App, confirm: &Confirm, p: &Painter<'_>, frame: &mut Frame<'_>, area: Rect) {
    let hint = msg::common_confirm_keys(
        &SafeText::new(keys::YES),
        &SafeText::new(keys::NO),
        &SafeText::new(keys::ESC),
    );
    draw(
        app,
        p,
        frame,
        area,
        &texts(app, confirm),
        confirm.focus,
        true,
        &hint,
        None,
    );
}

/// Draw a screen's confirmation dialog.
pub fn render_dialog(app: &App, dialog: &Dialog, p: &Painter<'_>, frame: &mut Frame<'_>, area: Rect) {
    let hint = if dialog.typed.is_some() {
        msg::common_dialog_keys_typed(&SafeText::new(Dialog::DELETE_WORD), &SafeText::new(keys::ESC))
    } else {
        msg::common_dialog_keys(
            &SafeText::new(keys::YES),
            &SafeText::new(keys::NO),
            &SafeText::new(keys::ESC),
        )
    };
    draw(
        app,
        p,
        frame,
        area,
        &dialog_texts(dialog),
        dialog.focus,
        dialog.confirm_enabled(),
        &hint,
        dialog.typed.as_ref(),
    );
}

/// Draw a confirmation dialog: the question and facts, the typed-word input
/// when there is one, the two buttons, the key hint. The buttons and the
/// hint are always visible; the body gives way first.
#[expect(clippy::too_many_arguments, reason = "one drawing routine for every dialog")]
fn draw(
    app: &App,
    p: &Painter<'_>,
    frame: &mut Frame<'_>,
    area: Rect,
    t: &Texts,
    focus: Button,
    enabled: bool,
    hint: &Msg,
    input: Option<&TextInput>,
) {
    let width = area.width.saturating_sub(4).clamp(20, 64);
    let inner_w = usize::from(width.saturating_sub(4));
    let mut body: Vec<SafeText> = Vec::new();
    for (i, parts) in t.body.iter().enumerate() {
        if i > 0 {
            body.push(SafeText::default());
        }
        let mut text = SafeText::default();
        for m in parts {
            text.append(&p.text(m).0);
        }
        body.extend(wrap::wrap(&text, &[], inner_w));
    }
    let hint = p.text(hint);
    let hint_lines = wrap::wrap(&hint.0, &[], inner_w);
    let input_rows = usize::from(input.is_some()) * 2;
    let wanted = u16::try_from(body.len() + hint_lines.len() + input_rows + 6).unwrap_or(u16::MAX);
    let height = wanted.min(area.height);
    let rect = centered(area, width, height);
    p.render(frame, Clear, rect);
    let title = p.fit(
        vec![
            Run::Pad(1, Token::SurfaceRaised),
            p.run(&t.title, Token::Accent),
            Run::Pad(1, Token::SurfaceRaised),
        ],
        usize::from(width),
    );
    let block = Painter::bordered(
        p.titled(
            Block::bordered()
                .border_style(p.theme().style(Token::BorderFocus))
                .style(p.theme().style(Token::SurfaceRaised)),
            title,
        ),
        app.ascii,
    );
    let inner = block.inner(rect);
    p.render(frame, block, rect);
    let w = usize::from(inner.width);
    let rows = usize::from(inner.height);
    // The buttons and the key hint are always visible (UI review section 7
    // item 11); the body gives way first.
    let fixed = 2 + hint_lines.len() + input_rows;
    let body_rows = rows.saturating_sub(fixed + 1);
    let mut lines: Vec<Painted> = vec![Painted::default()];
    lines.extend(body.iter().take(body_rows).map(|l| {
        p.fit(
            vec![Run::Pad(1, Token::SurfaceRaised), Run::Text(l.clone(), Token::Text)],
            w,
        )
    }));
    while lines.len() < rows.saturating_sub(fixed) {
        lines.push(Painted::default());
    }
    if let Some(input) = input {
        lines.push(Painted::default());
        let mut runs = vec![
            Run::Pad(1, Token::SurfaceRaised),
            Run::Text(SafeText::new(keys::PROMPT), Token::KeyHint),
            Run::Pad(1, Token::SurfaceRaised),
        ];
        runs.extend(input.runs(true, w.saturating_sub(4), p.marker()));
        lines.push(p.fit(runs, w));
    }
    lines.push(buttons(p, focus, &t.confirm, enabled, w));
    lines.push(Painted::default());
    lines.extend(hint_lines.into_iter().map(|l| {
        p.fit(
            vec![Run::Pad(1, Token::SurfaceRaised), Run::Text(l, Token::TextMuted)],
            w,
        )
    }));
    p.render(frame, lines, inner);
}

/// `[ Cancel ]  [ Quit ]`, the focused one marked and in the selection
/// style.
fn buttons(p: &Painter<'_>, focus: Button, confirm: &Msg, enabled: bool, w: usize) -> Painted {
    let button = |label: &Msg, focused: bool, enabled: bool| -> Vec<Run> {
        let token = match (focused, enabled) {
            (true, _) => Token::Selection,
            (false, true) => Token::Text,
            (false, false) => Token::TextDim,
        };
        let mark = if focused {
            Run::Text(SafeText::new(p.marker().current()), Token::Selection)
        } else {
            Run::Pad(1, Token::SurfaceRaised)
        };
        vec![
            mark,
            Run::Text(SafeText::new("["), token),
            Run::Pad(1, token),
            p.run(label, token),
            Run::Pad(1, token),
            Run::Text(SafeText::new("]"), token),
        ]
    };
    let mut runs = button(&msg::common_button_cancel(), focus == Button::Cancel, true);
    runs.push(Run::Pad(2, Token::SurfaceRaised));
    runs.extend(button(confirm, focus == Button::Confirm, enabled));
    let width: usize = runs.iter().map(Run::width).sum();
    let mut line = vec![Run::Pad(w.saturating_sub(width) / 2, Token::SurfaceRaised)];
    line.extend(runs);
    p.fit(line, w)
}
