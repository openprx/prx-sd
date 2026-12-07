//! Confirmation dialogs (plan 6.6): a modal with the question, the facts,
//! and two buttons, focus on Cancel. The focused button carries a mark and
//! the selection style, so focus never depends on colour alone.

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::widgets::{Block, Clear};

use prx_sd_sdk::OwnerChangeReason;

use crate::app::{App, Button, Confirm, ConfirmKind, Dialog, DialogKind};
use crate::i18n::render::{Painted, Painter, Run};
use crate::i18n::sdk::Localize;
use crate::i18n::{Msg, msg};
use crate::input::TextInput;
use crate::keys;
use crate::sanitize::SafeText;
use crate::screens::settings::{Change, ChangeLine};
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
            let mut body: Vec<Vec<Msg>> = app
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
            if app.settings.dirty() {
                body.push(vec![msg::common_confirm_unsaved()]);
            }
            Texts {
                title: msg::common_confirm_quit_title(),
                body,
                confirm: msg::common_button_quit(),
            }
        }
    }
}

/// One line of the save confirmation: the field and what happens to it. The
/// API key is only ever "changed" or "removed".
fn change_parts(line: &ChangeLine) -> Vec<Msg> {
    let on_off = |on: bool| if on { msg::settings_on() } else { msg::settings_off() };
    let mut parts = vec![line.field.label(), msg::common_detail_joiner()];
    match &line.change {
        Change::Value { old, new } => parts.push(msg::settings_change_value(old, new)),
        Change::Toggle { old, new } => {
            parts.push(on_off(*old));
            parts.push(msg::settings_change_arrow());
            parts.push(on_off(*new));
        }
        Change::KeyChanged => parts.push(msg::settings_change_key_changed()),
        Change::KeyCleared => parts.push(msg::settings_change_key_cleared()),
    }
    parts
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
        DialogKind::RestoreStart { entry, untrusted_vault } => {
            let typed = dialog.typed_text().trim();
            let target = if *untrusted_vault {
                msg::quarantine_restore_untrusted()
            } else if typed.is_empty() {
                msg::quarantine_restore_target(&SafeText::from_path(entry.original_path.as_path()))
            } else {
                msg::quarantine_restore_target(&SafeText::new_capped(typed))
            };
            Texts {
                title: msg::quarantine_restore_title(),
                body: vec![
                    vec![msg::quarantine_dialog_threat(&SafeText::new_capped(&entry.threat_name))],
                    vec![msg::quarantine_restore_sha(&SafeText::new_capped(&entry.sha256))],
                    vec![target],
                    vec![msg::quarantine_restore_warning()],
                    vec![msg::quarantine_restore_field_label()],
                ],
                confirm: msg::quarantine_restore_confirm(),
            }
        }
        DialogKind::RestoreOverwrite { path, .. } => Texts {
            title: msg::quarantine_overwrite_title(),
            body: vec![
                vec![msg::quarantine_overwrite_exists(&SafeText::from_path(path.as_path()))],
                vec![msg::quarantine_overwrite_warning()],
            ],
            confirm: msg::quarantine_overwrite_confirm(),
        },
        DialogKind::RestoreRootOwned { dir, .. } => Texts {
            title: msg::quarantine_root_dir_title(),
            body: vec![
                vec![msg::quarantine_root_dir_owned(&SafeText::from_path(dir.as_path()))],
                vec![msg::quarantine_root_dir_warning()],
            ],
            confirm: msg::quarantine_root_dir_confirm(),
        },
        DialogKind::RestoreOwnerChange { dir, change, .. } => {
            let uid = u64::from(change.to);
            let owner = change.from.map_or_else(msg::quarantine_owner_not_recorded, |from| {
                msg::quarantine_owner_recorded(u64::from(from))
            });
            let mode = change
                .recorded_mode
                .map_or_else(msg::quarantine_mode_not_recorded, |mode| {
                    msg::quarantine_mode_recorded(&SafeText::new(&format!("{mode:04o}")))
                });
            let reason = match change.reason {
                OwnerChangeReason::NotReadable => msg::quarantine_owner_reason_not_readable(uid),
                OwnerChangeReason::NoRecord => msg::quarantine_owner_reason_no_record(),
                OwnerChangeReason::UntrustedMount => msg::quarantine_owner_reason_untrusted_mount(),
            };
            Texts {
                title: msg::quarantine_owner_title(),
                body: vec![
                    vec![msg::quarantine_owner_dir(&SafeText::from_path(dir.as_path()))],
                    vec![msg::quarantine_owner_new(uid)],
                    vec![owner],
                    vec![mode],
                    vec![reason],
                ],
                confirm: msg::quarantine_owner_confirm(),
            }
        }
        DialogKind::DeleteOne { entry } => Texts {
            title: msg::quarantine_delete_title(),
            body: vec![
                vec![msg::quarantine_dialog_threat(&SafeText::new_capped(&entry.threat_name))],
                vec![msg::quarantine_dialog_path(&SafeText::from_path(
                    entry.original_path.as_path(),
                ))],
                // Next to the name, so that two names that look alike are told
                // apart (plan batch 4b, P2-3).
                vec![msg::quarantine_restore_sha(&SafeText::new_capped(&entry.sha256))],
                vec![msg::quarantine_delete_warning()],
            ],
            confirm: msg::quarantine_delete_confirm(),
        },
        DialogKind::UpdateConfirm { local, remote, force } => Texts {
            title: msg::signatures_confirm_title(),
            body: crate::screens::signatures::confirm_parts(local.as_deref(), remote, *force),
            confirm: msg::signatures_confirm_button(),
        },
        DialogKind::SaveSettings { changes, .. } => {
            let mut body: Vec<Vec<Msg>> = changes.iter().map(change_parts).collect();
            body.push(vec![msg::settings_save_note()]);
            Texts {
                title: msg::settings_save_title(),
                body,
                confirm: msg::settings_save_confirm(),
            }
        }
        DialogKind::DiscardSettings => Texts {
            title: msg::settings_discard_title(),
            body: vec![vec![msg::settings_discard_body()]],
            confirm: msg::settings_discard_confirm(),
        },
        DialogKind::DeleteAll { count, total_size } => {
            let (value, unit) = crate::screens::size(*total_size);
            Texts {
                title: msg::quarantine_delete_all_title(),
                body: vec![
                    vec![msg::quarantine_delete_all_count(*count, &value, &unit)],
                    vec![msg::quarantine_delete_all_warning()],
                    vec![msg::quarantine_delete_all_type(&SafeText::new(Dialog::DELETE_WORD))],
                ],
                confirm: msg::quarantine_delete_all_confirm(),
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
    let hint = if dialog.field && dialog.typed.is_some() {
        // `y` and `n` are text now: say what the keys do.
        msg::common_dialog_keys_typing(
            &SafeText::new(keys::ENTER),
            &SafeText::new(keys::ESC),
            &SafeText::new(keys::TAB),
        )
    } else if matches!(dialog.kind, DialogKind::DeleteAll { .. }) {
        msg::common_dialog_keys_typed(&SafeText::new(Dialog::DELETE_WORD), &SafeText::new(keys::ESC))
    } else if dialog.typed.is_some() {
        msg::common_dialog_keys_field(
            &SafeText::new(keys::YES),
            &SafeText::new(keys::NO),
            &SafeText::new(keys::ESC),
            &SafeText::new(keys::TAB),
        )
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
        dialog.typed.as_ref().map(|input| (input, dialog.field)),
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
    input: Option<(&TextInput, bool)>,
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
    if let Some((input, focused)) = input {
        lines.push(Painted::default());
        let mut runs = vec![
            Run::Pad(1, Token::SurfaceRaised),
            Run::Text(SafeText::new(keys::PROMPT), Token::KeyHint),
            Run::Pad(1, Token::SurfaceRaised),
        ];
        runs.extend(input.runs(focused, w.saturating_sub(4), p.marker()));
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
