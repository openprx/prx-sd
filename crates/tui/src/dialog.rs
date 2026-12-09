//! Confirmation dialogs (plan 6.6): a modal with the question, the facts,
//! and two buttons, focus on Cancel. The focused button carries a mark and
//! the selection style, so focus never depends on colour alone.

use std::sync::atomic::{AtomicUsize, Ordering};

use ratatui::Frame;
use ratatui::layout::Rect;
use ratatui::widgets::{Block, Clear};

use prx_sd_sdk::{JobKind, OwnerChangeReason};

use crate::app::{App, Button, Confirm, ConfirmKind, Dialog, DialogKind};
use crate::i18n::render::{Painted, Painter, Run};
use crate::i18n::sdk::Localize;
use crate::i18n::{Msg, msg};
use crate::input::TextInput;
use crate::keys;
use crate::sanitize::SafeText;
use crate::screens::settings::{Change, ChangeLine};
use crate::screens::signatures::Update;
use crate::theme::Token;
use crate::widgets::centered;
use crate::wrap;

/// The texts of a dialog.
struct Texts {
    title: Msg,
    /// Paragraphs, each the concatenation of its messages.
    body: Vec<Vec<Msg>>,
    /// The paragraphs that never give way, the most important first: the
    /// consequence, the target and the label of the field. On a terminal too
    /// small for the whole body they stay in view and the rest scrolls.
    keep: Vec<usize>,
    /// The label of the text field, drawn directly above it.
    label: Option<Msg>,
    confirm: Msg,
}

fn texts(app: &App, confirm: &Confirm) -> Texts {
    match confirm.kind {
        ConfirmKind::QuitDuringJob(_) => {
            let mut body: Vec<Vec<Msg>> = app
                .jobs
                .iter()
                .map(|job| {
                    // The install step of a signature update cannot be
                    // stopped: it finishes, then the TUI quits.
                    let installing = job.kind == JobKind::SignatureUpdate
                        && matches!(app.signatures.update, Update::Installing { .. });
                    vec![
                        job.kind.msg(),
                        msg::common_gap(),
                        if installing {
                            msg::common_confirm_job_installing()
                        } else {
                            job.progress.map_or_else(msg::common_confirm_job_running, |percent| {
                                msg::common_confirm_job_running_progress(u64::from(percent))
                            })
                        },
                    ]
                })
                .collect();
            if app.settings.dirty() {
                body.push(vec![msg::common_confirm_unsaved()]);
            }
            Texts {
                title: msg::common_confirm_quit_title(),
                keep: (0..body.len()).collect(),
                label: None,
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
                keep: vec![2],
                label: None,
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
                ],
                keep: vec![3, 2],
                label: Some(msg::quarantine_restore_field_label()),
                confirm: msg::quarantine_restore_confirm(),
            }
        }
        DialogKind::RestoreOverwrite { path, .. } => Texts {
            title: msg::quarantine_overwrite_title(),
            body: vec![
                vec![msg::quarantine_overwrite_exists(&SafeText::from_path(path.as_path()))],
                vec![msg::quarantine_overwrite_warning()],
            ],
            keep: vec![1, 0],
            label: None,
            confirm: msg::quarantine_overwrite_confirm(),
        },
        DialogKind::RestoreRootOwned { dir, .. } => Texts {
            title: msg::quarantine_root_dir_title(),
            body: vec![
                vec![msg::quarantine_root_dir_owned(&SafeText::from_path(dir.as_path()))],
                vec![msg::quarantine_root_dir_warning()],
            ],
            keep: vec![1, 0],
            label: None,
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
                keep: vec![4, 1],
                label: None,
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
            keep: vec![3, 0],
            label: None,
            confirm: msg::quarantine_delete_confirm(),
        },
        DialogKind::UpdateConfirm { local, remote, force } => {
            let body = crate::screens::signatures::confirm_parts(local.as_deref(), remote, *force);
            Texts {
                title: msg::signatures_confirm_title(),
                keep: vec![body.len().saturating_sub(1)],
                label: None,
                body,
                confirm: msg::signatures_confirm_button(),
            }
        }
        DialogKind::SaveSettings { changes, .. } => {
            let mut body: Vec<Vec<Msg>> = changes.iter().map(change_parts).collect();
            body.push(vec![msg::settings_save_note()]);
            Texts {
                title: msg::settings_save_title(),
                keep: vec![body.len().saturating_sub(1)],
                label: None,
                body,
                confirm: msg::settings_save_confirm(),
            }
        }
        DialogKind::AdblockEnable { hosts_file, rules } => Texts {
            title: msg::network_confirm_enable_title(),
            body: crate::screens::network::confirm_enable_parts(hosts_file, *rules),
            keep: vec![1, 0],
            label: None,
            confirm: msg::network_button_enable(),
        },
        DialogKind::AdblockDisable { hosts_file, rules } => Texts {
            title: msg::network_confirm_disable_title(),
            body: crate::screens::network::confirm_disable_parts(hosts_file, *rules),
            // The consequence first, then the hosts file.
            keep: vec![0, 1],
            label: None,
            confirm: msg::network_button_disable(),
        },
        DialogKind::DiscardSettings => Texts {
            title: msg::settings_discard_title(),
            body: vec![vec![msg::settings_discard_body()]],
            keep: vec![0],
            label: None,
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
                keep: vec![1, 2],
                label: None,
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
        (0, None),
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
        (dialog.scroll, Some(&dialog.scroll_max)),
    );
}

/// A paragraph of the body, wrapped to the dialog's width.
struct Para {
    lines: Vec<SafeText>,
    /// Position in the `keep` list (0 is the most important), or `None`.
    rank: Option<usize>,
}

/// Draw a confirmation dialog: the question and facts, the typed-word input
/// when there is one, the two buttons, the key hint. The buttons and the
/// hint are always visible. When the whole body does not fit, the blank
/// lines go first; when that is not enough, the paragraphs that must stay
/// (consequence, target, field label) stay in view and the rest scrolls,
/// with a mark on the edge where more text is hidden and a key hint.
/// `scroll` is the first visible line and receives how far the body can
/// scroll.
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
    scroll: (usize, Option<&AtomicUsize>),
) {
    let raised = Token::SurfaceRaised;
    let width = area.width.saturating_sub(4).clamp(20, 64);
    let inner_w = usize::from(width.saturating_sub(4));
    let paras: Vec<Para> = t
        .body
        .iter()
        .enumerate()
        .map(|(i, parts)| {
            let mut text = SafeText::default();
            for m in parts {
                text.append(&p.text(m).0);
            }
            Para {
                lines: wrap::wrap(&text, &[], inner_w),
                rank: t.keep.iter().position(|k| *k == i),
            }
        })
        .collect();
    let compact_rows: usize = paras.iter().map(|para| para.lines.len()).sum();
    let full_rows = compact_rows + paras.len().saturating_sub(1);
    let mut hint_lines = wrap::wrap(&p.text(hint).0, &[], inner_w);
    // The field's label stands directly above it, so it is counted with it.
    let label_lines = match (&t.label, input) {
        (Some(label), Some(_)) => wrap::wrap(&p.text(label).0, &[], inner_w),
        _ => Vec::new(),
    };
    let has_input = usize::from(input.is_some());
    let input_rows = if input.is_some() { 1 + label_lines.len() } else { 0 };
    let max_inner = usize::from(area.height).saturating_sub(2);
    // Whole body with its blank lines; else without them; else scrolling.
    let full_need = 4 + full_rows + (input_rows + has_input) + hint_lines.len();
    let compact_need = 1 + compact_rows + input_rows + hint_lines.len();
    let level = if full_need <= max_inner {
        1
    } else if compact_need <= max_inner {
        2
    } else {
        3
    };
    let kept_rows: usize = paras
        .iter()
        .filter(|para| para.rank.is_some())
        .map(|para| para.lines.len())
        .sum();
    if level == 3 {
        // While the field has the keyboard `j` and `k` are text: only the
        // arrows scroll (UI review R2-P2-2).
        let keys_text = if matches!(input, Some((_, true))) {
            SafeText::new(&format!("{}/{}", keys::UP, keys::DOWN))
        } else {
            SafeText::new(keys::UP_DOWN)
        };
        let scroll_hint = wrap::wrap(&p.text(&msg::common_dialog_scroll(&keys_text)).0, &[], inner_w);
        // The lines that must stay come before the key hint: when they do
        // not fit with it, only the scroll hint stays (the buttons work
        // with Tab and Enter).
        let room_with_hints = max_inner.saturating_sub(input_rows + 1 + hint_lines.len() + scroll_hint.len());
        if room_with_hints > kept_rows {
            hint_lines.extend(scroll_hint);
        } else {
            hint_lines = scroll_hint;
        }
    }
    let inner_rows = match level {
        1 => full_need,
        2 => compact_need,
        _ => max_inner,
    };
    let height = u16::try_from(inner_rows + 2).unwrap_or(u16::MAX).min(area.height);
    let rect = centered(area, width, height);
    p.render(frame, Clear, rect);
    let title = p.fit(
        vec![Run::Pad(1, raised), p.run(&t.title, Token::Accent), Run::Pad(1, raised)],
        usize::from(width),
    );
    let block = Painter::bordered(
        p.titled(
            Block::bordered()
                .border_style(p.theme().style(Token::BorderFocus))
                .style(p.theme().style(raised)),
            title,
        ),
        app.ascii,
    );
    let inner = block.inner(rect);
    p.render(frame, block, rect);
    let w = usize::from(inner.width);
    let text_line = |l: &SafeText, mark: Option<&str>| -> Painted {
        let mut runs = vec![Run::Pad(1, raised), Run::Text(l.clone(), Token::Text)];
        if let Some(mark) = mark {
            let used: usize = runs.iter().map(Run::width).sum();
            runs.push(Run::Pad(w.saturating_sub(used + 1), raised));
            runs.push(Run::Text(SafeText::new(mark), Token::Accent));
        }
        p.fit(runs, w)
    };
    let mut lines: Vec<Painted> = Vec::new();
    match level {
        1 => {
            lines.push(Painted::default());
            for (i, para) in paras.iter().enumerate() {
                if i > 0 {
                    lines.push(Painted::default());
                }
                lines.extend(para.lines.iter().map(|l| text_line(l, None)));
            }
            lines.push(Painted::default());
        }
        2 => {
            lines.extend(paras.iter().flat_map(|para| &para.lines).map(|l| text_line(l, None)));
        }
        _ => {
            let others: Vec<&SafeText> = paras
                .iter()
                .filter(|para| para.rank.is_none())
                .flat_map(|para| &para.lines)
                .collect();
            let mut ranked: Vec<&Para> = paras.iter().filter(|para| para.rank.is_some()).collect();
            let kept_in_order: Vec<&SafeText> = ranked.iter().flat_map(|para| &para.lines).collect();
            ranked.sort_by_key(|para| para.rank);
            let room = max_inner.saturating_sub(input_rows + 1 + hint_lines.len()).max(1);
            // The kept lines stay below a scrolling window of the others;
            // when they alone fill the room, they come first, the most
            // important first, and scroll with the rest.
            let (pinned, scrolled): (Vec<&SafeText>, Vec<&SafeText>) =
                if kept_in_order.len() < room && !others.is_empty() {
                    (kept_in_order, others)
                } else {
                    (
                        Vec::new(),
                        ranked.iter().flat_map(|para| &para.lines).chain(others).collect(),
                    )
                };
            let window = room.saturating_sub(pinned.len()).max(1);
            let max = scrolled.len().saturating_sub(window);
            let offset = scroll.0.min(max);
            if let Some(out) = scroll.1 {
                out.store(max, Ordering::Relaxed);
            }
            for (row, l) in scrolled.iter().skip(offset).take(window).enumerate() {
                let mark = if row == 0 && offset > 0 {
                    Some(p.marker().more_above())
                } else if row + 1 == window && offset < max {
                    Some(p.marker().more_below())
                } else {
                    None
                };
                lines.push(text_line(l, mark));
            }
            lines.extend(pinned.iter().map(|l| text_line(l, None)));
        }
    }
    if level != 3
        && let Some(out) = scroll.1
    {
        out.store(0, Ordering::Relaxed);
    }
    if let Some((input, focused)) = input {
        lines.extend(label_lines.iter().map(|l| text_line(l, None)));
        let mut runs = vec![
            Run::Pad(1, raised),
            Run::Text(SafeText::new(keys::PROMPT), Token::KeyHint),
            Run::Pad(1, raised),
        ];
        runs.extend(input.runs(focused, w.saturating_sub(4), p.marker()));
        lines.push(p.fit(runs, w));
        if level == 1 {
            lines.push(Painted::default());
        }
    }
    lines.push(buttons(p, focus, &t.confirm, enabled, w));
    if level == 1 {
        lines.push(Painted::default());
    }
    lines.extend(
        hint_lines
            .into_iter()
            .map(|l| p.fit(vec![Run::Pad(1, raised), Run::Text(l, Token::TextMuted)], w)),
    );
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
