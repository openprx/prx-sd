//! Screen 3, Quarantine (plan 6.2 and 6.6).
//!
//! The table of quarantined files
//! (short ID, date, threat, size, original path) with a filter, a details
//! pane (full ID, SHA-256, full path), restore (`r`), delete (`d`) and
//! delete all (`D`), each behind a confirmation.
//!
//! A restore writes a file detected as malicious back to disk. Its dialog
//! shows the threat, the SHA-256 and the target, takes an alternate target,
//! and a refusal that needs another answer (the target exists, the directory
//! belongs to root, the file would change owner) opens the next dialog and
//! passes the refusal's token back on confirmation. Every name and path is
//! drawn as `SafeText`.

use std::path::PathBuf;

use chrono::FixedOffset;
use prx_sd_sdk::{
    Confirmation, DeleteAllReport, QuarantineEntry, Refusal, RestoreOptions, RestoreReport, RestoreTarget, SdkError,
    SdkPath,
};
use ratatui::Frame;
use ratatui::layout::Rect;

use crate::app::{App, Dialog, DialogKind, Effect, Load, Modal, OwnerChange, RestoreStep, StatusKind};
use crate::i18n::render::{Painted, Painter, Run};
use crate::i18n::sdk::error_parts;
use crate::i18n::{Msg, msg};
use crate::input::TextInput;
use crate::keys;
use crate::requests::{Call, QuarantineData, Reply, Request};
use crate::sanitize::SafeText;
use crate::screens::{count, size, when};
use crate::theme::Token;
use crate::wrap::wrap;

/// Rows of the details pane.
const DETAILS_ROWS: usize = 7;
/// The details pane is shown from this body height on.
const DETAILS_MIN_HEIGHT: usize = 14;
/// The date column is dropped below this width.
const DATE_MIN_WIDTH: usize = 72;
/// Characters of the short ID.
const SHORT_ID: usize = 8;

/// The Quarantine screen's state.
#[derive(Debug, Clone)]
pub struct QuarantineScreen {
    pub(crate) load: Load<Box<QuarantineData>>,
    /// A read of the quarantine is in flight.
    pub(crate) pending: bool,
    /// A call that changes the quarantine is in flight; the actions wait.
    pub(crate) busy: bool,
    pub(crate) filter: TextInput,
    /// The filter has the keyboard.
    pub(crate) filtering: bool,
    /// Index into the filtered entries.
    pub(crate) selected: usize,
    /// Offset of local time, for the dates shown.
    pub(crate) utc_offset: FixedOffset,
}

impl QuarantineScreen {
    pub(crate) const fn new(utc_offset: FixedOffset) -> Self {
        Self {
            load: Load::NotLoaded,
            pending: false,
            busy: false,
            filter: TextInput::new(crate::input::MAX_CHARS),
            filtering: false,
            selected: 0,
            utc_offset,
        }
    }

    /// The entries that match the filter, in the order of the vault (newest
    /// first).
    pub(crate) fn visible(&self) -> Vec<&QuarantineEntry> {
        let Load::Loaded(data) = &self.load else {
            return Vec::new();
        };
        let query = self.filter.text().trim().to_lowercase();
        data.entries
            .iter()
            .filter(|e| query.is_empty() || matches(e, &query))
            .collect()
    }

    /// The selected entry.
    pub(crate) fn selected_entry(&self) -> Option<&QuarantineEntry> {
        self.visible().get(self.selected).copied()
    }
}

/// Whether the lower-case `query` is in the entry's ID, threat, SHA-256 or
/// path.
fn matches(entry: &QuarantineEntry, query: &str) -> bool {
    [
        entry.id.to_string(),
        entry.threat_name.clone(),
        entry.sha256.clone(),
        entry.original_path.as_path().to_string_lossy().into_owned(),
    ]
    .iter()
    .any(|field| field.to_lowercase().contains(query))
}

/// The short form of an ID: its first characters.
fn short_id(entry: &QuarantineEntry) -> SafeText {
    SafeText::new(&entry.id.to_string().chars().take(SHORT_ID).collect::<String>())
}

impl App {
    /// Ask for the entries and the totals (when the screen is shown, and
    /// after each change).
    pub(crate) fn quarantine_load(&mut self) {
        if self.quarantine.pending {
            return;
        }
        if !matches!(self.quarantine.load, Load::Loaded(_)) {
            self.quarantine.load = Load::Loading;
        }
        self.quarantine.pending = true;
        self.outbox.push(Request::Call(Call::QuarantineLoad));
    }

    pub(crate) const fn quarantine_filter(&mut self) -> Effect {
        self.quarantine.filtering = true;
        Effect::Redraw
    }

    /// `Esc` outside the filter: clear it. `false` when there is none.
    pub(crate) fn quarantine_clear_filter(&mut self) -> bool {
        if self.quarantine.filter.is_empty() {
            return false;
        }
        self.quarantine.filter.set("");
        self.quarantine.selected = 0;
        true
    }

    /// Keys while the filter has the keyboard: editing keys edit, `Enter`
    /// keeps the filter and leaves, `Esc` clears it and leaves, the movement
    /// keys that are no editing keys move the selection, a control chord is
    /// left to the global bindings, anything else is ignored.
    pub(crate) fn quarantine_filter_key(&mut self, name: &str, key: &crossterm::event::KeyEvent) -> Option<Effect> {
        let mut capped = false;
        if self.quarantine.filter.key(key, &mut capped) {
            self.quarantine.selected = 0;
            if capped {
                self.push_input_capped();
            }
            return Some(Effect::Redraw);
        }
        match name {
            keys::ESC => {
                self.quarantine.filter.set("");
                self.quarantine.filtering = false;
                self.quarantine.selected = 0;
                Some(Effect::Redraw)
            }
            keys::ENTER => {
                self.quarantine.filtering = false;
                Some(Effect::Redraw)
            }
            keys::UP | keys::DOWN | keys::PAGE_UP | keys::PAGE_DOWN => Some(if self.quarantine_scroll(name) {
                Effect::Redraw
            } else {
                Effect::None
            }),
            _ if name.starts_with("Ctrl-") => None,
            _ => Some(Effect::None),
        }
    }

    /// A paste into the filter: text, capped.
    pub(crate) fn quarantine_paste(&mut self, text: &str) -> Effect {
        if self.quarantine.filter.insert(text) {
            self.push_input_capped();
        }
        self.quarantine.selected = 0;
        Effect::Redraw
    }

    /// Movement keys: the selection.
    pub(crate) fn quarantine_scroll(&mut self, name: &str) -> bool {
        let len = self.quarantine.visible().len();
        let moved = crate::app::scroll(&mut self.quarantine.selected, name, false);
        self.quarantine.selected = self.quarantine.selected.min(len.saturating_sub(1));
        moved
    }

    /// `r`: ask before restoring the selected entry.
    pub(crate) fn quarantine_restore(&mut self) -> Effect {
        let Some(entry) = self.quarantine.selected_entry().cloned() else {
            return Effect::None;
        };
        // The target field has the keyboard from the start: a path typed
        // for it never reaches the dialog's own keys (audit MF-1).
        self.modal = Modal::Dialog(Box::new(Dialog::with_field(
            DialogKind::RestoreStart {
                entry: Box::new(entry),
                untrusted_vault: false,
            },
            true,
        )));
        Effect::Redraw
    }

    /// `d`: ask before deleting the selected entry.
    pub(crate) fn quarantine_delete(&mut self) -> Effect {
        let Some(entry) = self.quarantine.selected_entry().cloned() else {
            return Effect::None;
        };
        self.modal = Modal::Dialog(Box::new(Dialog::new(DialogKind::DeleteOne { entry: Box::new(entry) })));
        Effect::Redraw
    }

    /// `D`: ask, and ask for the word `delete`, before deleting everything.
    pub(crate) fn quarantine_delete_all(&mut self) -> Effect {
        let Load::Loaded(data) = &self.quarantine.load else {
            return Effect::None;
        };
        let kind = DialogKind::DeleteAll {
            count: data.stats.count,
            total_size: data.stats.total_size,
        };
        self.modal = Modal::Dialog(Box::new(Dialog::with_field(kind, true)));
        Effect::Redraw
    }

    /// The restore dialog was confirmed: the target is the alternate path
    /// typed, or the recorded one.
    pub(crate) fn restore_confirmed(&mut self, entry: Box<QuarantineEntry>, typed: Option<&str>) -> Effect {
        let text = typed.map_or("", str::trim);
        let target = if text.is_empty() {
            RestoreTarget::Original
        } else {
            RestoreTarget::Path(PathBuf::from(text))
        };
        self.restore_again(RestoreStep {
            entry,
            target,
            options: RestoreOptions::new(),
        })
    }

    /// Ask for a restore step.
    pub(crate) fn restore_again(&mut self, step: RestoreStep) -> Effect {
        self.quarantine.busy = true;
        self.outbox.push(Request::Call(Call::QuarantineRestore {
            entry: step.entry,
            target: step.target,
            options: step.options,
        }));
        Effect::Redraw
    }

    pub(crate) fn delete_confirmed(&mut self, entry: Box<QuarantineEntry>) -> Effect {
        self.quarantine.busy = true;
        self.outbox.push(Request::Call(Call::QuarantineDelete(entry)));
        Effect::Redraw
    }

    pub(crate) fn delete_all_confirmed(&mut self) -> Effect {
        self.quarantine.busy = true;
        self.outbox.push(Request::Call(Call::QuarantineDeleteAll));
        Effect::Redraw
    }

    /// The result of reading the quarantine.
    pub(crate) fn handle_quarantine_loaded(&mut self, result: Result<Box<QuarantineData>, SdkError>) -> Effect {
        self.quarantine.pending = false;
        match result {
            Ok(data) => {
                self.quarantine.load = Load::Loaded(data);
                let len = self.quarantine.visible().len();
                self.quarantine.selected = self.quarantine.selected.min(len.saturating_sub(1));
            }
            Err(err) => {
                tracing::warn!(error = %err, "reading the quarantine failed");
                let parts = error_parts(&err, &self.hint);
                self.push_status(StatusKind::Error, parts.clone());
                self.quarantine.load = Load::Failed(parts);
            }
        }
        Effect::Redraw
    }

    /// The result of a restore step.
    pub(crate) fn handle_quarantine_restored(
        &mut self,
        step: RestoreStep,
        result: Result<RestoreReport, SdkError>,
    ) -> Effect {
        self.quarantine.busy = false;
        let name = SafeText::new_capped(&step.entry.threat_name);
        match result {
            Ok(report) => {
                tracing::info!("quarantine entry restored");
                self.push_status(
                    StatusKind::Info,
                    vec![msg::quarantine_restored(&SafeText::from_path(report.path.as_path()))],
                );
                self.quarantine_load();
            }
            Err(SdkError::NeedsConfirmation { confirmation, path }) => {
                if let Some(kind) = confirmation_dialog(&step, &confirmation, path) {
                    self.offer_dialog(Dialog::new(kind));
                } else {
                    tracing::warn!("a restore needs a confirmation this version does not know");
                    self.push_status(
                        StatusKind::Error,
                        vec![msg::quarantine_restore_failed(&name), msg::errors_unknown_value()],
                    );
                }
            }
            Err(SdkError::AlreadyExists { path }) if !step.options.overwrite => {
                self.offer_dialog(Dialog::new(DialogKind::RestoreOverwrite { step, path }));
            }
            Err(
                err @ SdkError::Refused {
                    reason: Refusal::UntrustedVault,
                    ..
                },
            ) if matches!(step.target, RestoreTarget::Original) => {
                // The recorded path is not used for this vault: say so, and
                // ask again with an empty target field that has the
                // keyboard (never prefilled with the recorded path).
                self.restore_failed(&name, &err);
                self.offer_dialog(Dialog::with_field(
                    DialogKind::RestoreStart {
                        entry: step.entry,
                        untrusted_vault: true,
                    },
                    true,
                ));
            }
            Err(err) => {
                self.restore_failed(&name, &err);
                // The vault may have changed (an entry that could not be
                // removed after the restore): read it again.
                self.quarantine_load();
            }
        }
        Effect::Redraw
    }

    fn restore_failed(&mut self, name: &SafeText, err: &SdkError) {
        tracing::warn!(error = %err, "restore failed");
        let mut parts = vec![msg::quarantine_restore_failed(name)];
        parts.extend(error_parts(err, &self.hint));
        self.push_status(StatusKind::Error, parts);
    }

    /// The result of deleting one entry.
    pub(crate) fn handle_quarantine_deleted(
        &mut self,
        entry: &QuarantineEntry,
        result: Result<(), SdkError>,
    ) -> Effect {
        self.quarantine.busy = false;
        let name = SafeText::new_capped(&entry.threat_name);
        match result {
            Ok(()) => self.push_status(StatusKind::Info, vec![msg::quarantine_deleted(&name)]),
            Err(err) => {
                tracing::warn!(error = %err, "delete failed");
                let mut parts = vec![msg::quarantine_delete_failed(&name)];
                parts.extend(error_parts(&err, &self.hint));
                self.push_status(StatusKind::Error, parts);
            }
        }
        self.quarantine_load();
        Effect::Redraw
    }

    /// The result of deleting everything.
    pub(crate) fn handle_quarantine_deleted_all(&mut self, result: Result<DeleteAllReport, SdkError>) -> Effect {
        self.quarantine.busy = false;
        match result {
            Ok(report) => {
                self.push_status(StatusKind::Info, vec![msg::quarantine_deleted_all(report.deleted)]);
                if !report.failed.is_empty() {
                    self.push_status(
                        StatusKind::Warning,
                        vec![msg::quarantine_delete_all_failed(count(report.failed.len()))],
                    );
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "delete all failed");
                let mut parts = vec![msg::quarantine_delete_all_error()];
                parts.extend(error_parts(&err, &self.hint));
                self.push_status(StatusKind::Error, parts);
            }
        }
        self.quarantine_load();
        Effect::Redraw
    }

    /// The reply to a call of this screen.
    pub(crate) fn handle_quarantine_reply(&mut self, reply: Reply) -> Effect {
        match reply {
            Reply::QuarantineLoaded(result) => self.handle_quarantine_loaded(result),
            Reply::QuarantineRestored {
                entry,
                target,
                options,
                result,
            } => self.handle_quarantine_restored(RestoreStep { entry, target, options }, result),
            Reply::QuarantineDeleted { entry, result } => self.handle_quarantine_deleted(&entry, result),
            Reply::QuarantineDeletedAll(result) => self.handle_quarantine_deleted_all(result),
            // Calls of other screens.
            other => self.handle_settings_reply(other),
        }
    }
}

/// The dialog for a refusal that asks for a confirmation; `None` for a
/// confirmation this version does not know, which cannot be answered.
fn confirmation_dialog(step: &RestoreStep, confirmation: &Confirmation, dir: SdkPath) -> Option<DialogKind> {
    let step = step.clone();
    match confirmation {
        Confirmation::RootOwnedDirectory { token } => Some(DialogKind::RestoreRootOwned {
            step,
            dir,
            token: *token,
        }),
        Confirmation::OwnerChange {
            from,
            to,
            recorded_mode,
            reason,
            token,
        } => Some(DialogKind::RestoreOwnerChange {
            step,
            dir,
            change: OwnerChange {
                from: *from,
                to: *to,
                recorded_mode: *recorded_mode,
                reason: *reason,
                token: *token,
            },
        }),
        _ => None,
    }
}

/// Why an action that needs an entry is unavailable, if it is.
fn needs_entry(app: &App) -> Option<Msg> {
    if app.quarantine.busy {
        return Some(msg::palette_reason_busy());
    }
    if matches!(app.quarantine.load, Load::Failed(_)) {
        return Some(msg::palette_reason_quarantine_unreadable());
    }
    if app.quarantine.selected_entry().is_none() {
        return Some(msg::palette_reason_no_entry());
    }
    None
}

/// Restore is not available on Windows (the SDK refuses every restore).
pub fn restore_unavailable(app: &App) -> Option<Msg> {
    if cfg!(windows) {
        return Some(msg::palette_reason_not_on_this_platform());
    }
    needs_entry(app)
}

pub fn delete_unavailable(app: &App) -> Option<Msg> {
    needs_entry(app)
}

pub fn delete_all_unavailable(app: &App) -> Option<Msg> {
    if app.quarantine.busy {
        return Some(msg::palette_reason_busy());
    }
    match &app.quarantine.load {
        Load::Loaded(data) if data.stats.count > 0 || !data.entries.is_empty() => None,
        Load::Failed(_) => Some(msg::palette_reason_quarantine_unreadable()),
        _ => Some(msg::palette_reason_quarantine_empty()),
    }
}

// ---------------------------------------------------------------------
// Drawing
// ---------------------------------------------------------------------

/// The state line above the table: the totals, and what the filter shows.
fn summary_line(s: &QuarantineScreen, p: &Painter<'_>, w: usize, data: &QuarantineData, shown: usize) -> Painted {
    let (value, unit) = size(data.stats.total_size);
    let mut runs = vec![p.run(
        &msg::quarantine_summary(data.stats.count, &value, &unit),
        Token::TextMuted,
    )];
    if !s.filter.is_empty() {
        runs.push(Run::Pad(3, Token::Surface));
        runs.push(p.run(
            &msg::quarantine_filtered(count(shown), count(data.entries.len())),
            Token::Warning,
        ));
    }
    p.fit(runs, w)
}

fn filter_line(s: &QuarantineScreen, p: &Painter<'_>, w: usize) -> Painted {
    let label = p.run(
        &msg::quarantine_filter_label(),
        if s.filtering { Token::Accent } else { Token::TextMuted },
    );
    let room = w.saturating_sub(label.width());
    let mut runs = vec![label];
    if s.filter.is_empty() && !s.filtering {
        runs.push(p.run(
            &msg::quarantine_filter_placeholder(&SafeText::new(keys::FILTER)),
            Token::TextDim,
        ));
    } else {
        runs.extend(s.filter.runs(s.filtering, room, p.marker()));
    }
    p.fit(runs, w)
}

/// Column widths of the table: (date shown, size, threat).
struct Columns {
    date: bool,
    size: usize,
    threat: usize,
}

fn columns(p: &Painter<'_>, entries: &[&QuarantineEntry], w: usize) -> Columns {
    let date = w >= DATE_MIN_WIDTH;
    let size_width = entries
        .iter()
        .map(|e| {
            let (value, unit) = size(e.size);
            p.text(&msg::quarantine_size(&value, &unit)).0.width()
        })
        .chain(std::iter::once(p.width(&msg::quarantine_col_size())))
        .max()
        .unwrap_or(8)
        .min(12);
    let fixed = 2 + SHORT_ID + 1 + if date { 17 } else { 0 } + size_width + 1 + 1;
    let threat = (w.saturating_sub(fixed) / 3).clamp(8, 32);
    Columns {
        date,
        size: size_width,
        threat,
    }
}

fn header_row(p: &Painter<'_>, cols: &Columns, w: usize) -> Painted {
    let mut runs = vec![Run::Pad(2, Token::Surface)];
    let mut cell = |msg: Msg, width: usize, right: bool| {
        let text = p.text(&msg).0.truncate_end(width, p.marker());
        let pad = width.saturating_sub(text.width());
        if right {
            runs.push(Run::Pad(pad, Token::Surface));
            runs.push(Run::Text(text, Token::TextMuted));
        } else {
            runs.push(Run::Text(text, Token::TextMuted));
            runs.push(Run::Pad(pad, Token::Surface));
        }
        runs.push(Run::Pad(1, Token::Surface));
    };
    cell(msg::quarantine_col_id(), SHORT_ID, false);
    if cols.date {
        cell(msg::quarantine_col_date(), 16, false);
    }
    cell(msg::quarantine_col_threat(), cols.threat, false);
    cell(msg::quarantine_col_size(), cols.size, true);
    runs.push(p.run(&msg::quarantine_col_path(), Token::TextMuted));
    p.fit(runs, w)
}

fn entry_row(
    s: &QuarantineScreen,
    p: &Painter<'_>,
    cols: &Columns,
    entry: &QuarantineEntry,
    selected: bool,
    w: usize,
) -> Painted {
    let base = if selected { Token::Selection } else { Token::Surface };
    let token = if selected { Token::Selection } else { Token::Text };
    let muted = if selected { Token::Selection } else { Token::TextMuted };
    let mark = if selected {
        Run::Text(SafeText::new(p.marker().current()), Token::Selection)
    } else {
        Run::Pad(1, base)
    };
    let mut runs = vec![mark, Run::Pad(1, base)];
    runs.push(Run::Text(short_id(entry), muted));
    runs.push(Run::Pad(1, base));
    if cols.date {
        runs.push(Run::Text(when(entry.quarantined_at, s.utc_offset), muted));
        runs.push(Run::Pad(1, base));
    }
    let threat = SafeText::new_capped(&entry.threat_name).truncate_end(cols.threat, p.marker());
    let threat_width = threat.width();
    runs.push(Run::Text(threat, token));
    runs.push(Run::Pad(cols.threat.saturating_sub(threat_width) + 1, base));
    let (value, unit) = size(entry.size);
    let size_text = p.text(&msg::quarantine_size(&value, &unit)).0;
    runs.push(Run::Pad(cols.size.saturating_sub(size_text.width()), base));
    runs.push(Run::Text(size_text, token));
    runs.push(Run::Pad(1, base));
    let used: usize = runs.iter().map(Run::width).sum();
    let room = w.saturating_sub(used);
    let path = SafeText::from_path(entry.original_path.as_path()).truncate_middle(room, p.marker());
    runs.push(Run::Text(path.clone(), token));
    runs.push(Run::Pad(room.saturating_sub(path.width()), base));
    p.fit(runs, w)
}

fn table_lines(app: &App, p: &Painter<'_>, w: usize, rows: usize) -> Vec<Painted> {
    let s = &app.quarantine;
    let mut out: Vec<Painted> = Vec::new();
    if rows == 0 {
        return out;
    }
    let visible = s.visible();
    if visible.is_empty() {
        let empty = if s.filter.text().trim().is_empty() {
            msg::quarantine_empty()
        } else {
            msg::quarantine_no_match()
        };
        out.push(p.fit(vec![p.run(&empty, Token::TextMuted)], w));
        return out;
    }
    let cols = columns(p, &visible, w);
    out.push(header_row(p, &cols, w));
    let body = rows - 1;
    let selected = s.selected.min(visible.len() - 1);
    let first = selected.saturating_sub(body.saturating_sub(1));
    for (i, entry) in visible.iter().enumerate().skip(first).take(body) {
        out.push(entry_row(s, p, &cols, entry, i == selected, w));
    }
    out
}

fn details_lines(app: &App, p: &Painter<'_>, w: usize, rows: usize) -> Vec<Painted> {
    let s = &app.quarantine;
    let mut out = vec![p.fit(vec![p.run(&msg::quarantine_details_heading(), Token::Accent)], w)];
    let Some(entry) = s.selected_entry() else {
        out.truncate(rows);
        return out;
    };
    let (value, unit) = size(entry.size);
    let pieces: Vec<(Msg, SafeText)> = vec![
        (msg::quarantine_details_id_label(), SafeText::new(&entry.id.to_string())),
        (msg::quarantine_details_sha_label(), SafeText::new_capped(&entry.sha256)),
        (
            msg::quarantine_details_path_label(),
            SafeText::from_path(entry.original_path.as_path()),
        ),
        (
            msg::quarantine_details_threat_label(),
            SafeText::new_capped(&entry.threat_name),
        ),
        (
            msg::quarantine_details_date_label(),
            when(entry.quarantined_at, s.utc_offset),
        ),
        (
            msg::quarantine_details_size_label(),
            p.text(&msg::quarantine_size(&value, &unit)).0,
        ),
    ];
    for (label, text) in pieces {
        let (label, _) = p.text(&label);
        let gap = crate::screens::label_gap(&label);
        let indent = 2 + label.width() + gap;
        let mut first = true;
        for line in wrap(&text, &[], w.saturating_sub(indent).max(1)) {
            let lead = if first {
                Run::Text(label.clone(), Token::TextMuted)
            } else {
                Run::Pad(label.width(), Token::Surface)
            };
            first = false;
            out.push(p.fit(
                vec![
                    Run::Pad(2, Token::Surface),
                    lead,
                    Run::Pad(gap, Token::Surface),
                    Run::Text(line, Token::Text),
                ],
                w,
            ));
        }
    }
    out.truncate(rows);
    out
}

/// Every line of the body for `area`'s size.
pub fn lines(app: &App, p: &Painter<'_>, w: usize, h: usize) -> Vec<Painted> {
    let s = &app.quarantine;
    let mut out: Vec<Painted> = Vec::new();
    match &s.load {
        Load::NotLoaded | Load::Loading => {
            out.push(p.fit(vec![p.run(&msg::quarantine_loading(), Token::TextMuted)], w));
        }
        Load::Failed(parts) => out.extend(crate::screens::error_block(p, parts, w)),
        Load::Loaded(data) => {
            let visible = s.visible().len();
            out.push(summary_line(s, p, w, data, visible));
            out.push(filter_line(s, p, w));
            out.push(Painted::default());
            let details = if h >= DETAILS_MIN_HEIGHT && visible > 0 {
                DETAILS_ROWS.min(h / 2)
            } else {
                0
            };
            let table_rows = h.saturating_sub(out.len() + details);
            out.extend(table_lines(app, p, w, table_rows));
            if details > 0 {
                while out.len() + details < h {
                    out.push(Painted::default());
                }
                out.extend(details_lines(app, p, w, details));
            }
        }
    }
    out.truncate(h);
    out
}

/// Draw the Quarantine screen's body.
pub fn render(app: &App, p: &Painter<'_>, frame: &mut Frame<'_>, area: Rect) {
    let all = lines(app, p, usize::from(area.width), usize::from(area.height));
    p.render(frame, all, area);
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, reason = "tests compare the visible text")]
pub mod tests {
    use crossterm::event::KeyCode;
    use prx_sd_sdk::{
        DirConfirmation, OwnerChangeConfirmation, OwnerChangeReason, QuarantineStats, Sdk, SdkOptions, SdkPath,
    };
    use std::fs;

    use super::*;
    use crate::app::Message;
    use crate::app::tests::{ch, fixture, press, sublime};
    use crate::i18n::{Catalog, Locale};
    use crate::render_tests::render_text;
    use crate::sanitize::tests::hostile_paths;
    use crate::screen::Screen;
    use crate::source::{SdkSource, Source};

    const ID_A: &str = "0a1b2c3d-0000-4000-8000-000000000001";
    const ID_B: &str = "4e5f6a7b-0000-4000-8000-000000000002";
    const ID_C: &str = "8c9d0e1f-0000-4000-8000-000000000003";

    /// An entry from JSON (the SDK type is non-exhaustive).
    pub fn entry(id: &str, threat: &str, path: &str, size: u64) -> QuarantineEntry {
        serde_json::from_value(serde_json::json!({
            "id": id,
            "original_path": path,
            "threat_name": threat,
            "quarantined_at": "2026-12-03T09:30:00Z",
            "sha256": "1234567890123456789012345678901234567890123456789012345678901234",
            "size": size,
            "original_uid": 1000,
            "original_gid": 1000,
            "original_mode": 420,
        }))
        .unwrap()
    }

    fn stats(count: u64, total_size: u64) -> QuarantineStats {
        serde_json::from_value(serde_json::json!({"count": count, "total_size": total_size})).unwrap()
    }

    fn data(entries: Vec<QuarantineEntry>) -> QuarantineData {
        let total: u64 = entries.iter().map(|e| e.size).sum();
        QuarantineData {
            stats: stats(entries.len() as u64, total),
            entries,
        }
    }

    pub fn quarantine_app(locale: Locale) -> App {
        let mut app = fixture(locale, sublime());
        app.screen = Screen::Quarantine;
        app
    }

    /// Three entries, loaded.
    pub fn loaded_app(locale: Locale) -> App {
        let mut app = quarantine_app(locale);
        app.quarantine.load = Load::Loaded(Box::new(data(vec![
            entry(
                ID_A,
                "Trojan.GenericKD.1",
                "/home/user/Downloads/invoice.exe",
                1_572_864,
            ),
            entry(ID_B, "Suspicious.Script", "/srv/data/scripts/run.sh", 2048),
            entry(ID_C, "Miner.Linux.XMRig", "/tmp/.cache/miner", 4_194_304),
        ])));
        app
    }

    /// The Quarantine screen's states for the pseudo-locale test: fixture
    /// data without ASCII letters.
    pub fn pseudo_states() -> Vec<App> {
        let cyr = |app: &mut App| {
            app.quarantine.load = Load::Loaded(Box::new(data(vec![
                entry(ID_A, "\u{416}.\u{416}-1", "/\u{436}/\u{436}-1.\u{436}", 1_572_864),
                entry(ID_B, "\u{416}.\u{416}-2", "/\u{436}/\u{436}-2.\u{436}", 2048),
            ])));
        };
        let mut states = Vec::new();
        let mut list = quarantine_app(Locale::EnXa);
        cyr(&mut list);
        states.push(list.clone());
        let mut loading = quarantine_app(Locale::EnXa);
        loading.quarantine.load = Load::Loading;
        states.push(loading);
        let mut empty = quarantine_app(Locale::EnXa);
        empty.quarantine.load = Load::Loaded(Box::new(data(Vec::new())));
        states.push(empty);
        let mut failed = quarantine_app(Locale::EnXa);
        failed.handle_message(Message::Reply(Reply::QuarantineLoaded(Err(
            SdkError::PermissionDenied {
                operation: prx_sd_sdk::Operation::ReadQuarantine,
                path: Some(SdkPath::from(PathBuf::from("/\u{436}"))),
                hint: String::new(),
            },
        ))));
        states.push(failed);
        let mut filtered = list.clone();
        filtered.quarantine.filter.set("\u{416}");
        states.push(filtered.clone());
        filtered.quarantine.filter.set("\u{444}");
        states.push(filtered);
        let catalog = Catalog::new();
        let mut restore = list.clone();
        restore.handle_key(ch('r'), &catalog);
        states.push(restore);
        let mut delete = list.clone();
        delete.handle_key(ch('d'), &catalog);
        states.push(delete);
        let mut delete_all = list.clone();
        delete_all.handle_key(ch('D'), &catalog);
        states.push(delete_all);
        let first = entry(ID_A, "\u{416}.\u{416}-1", "/\u{436}/\u{436}-1.\u{436}", 1);
        let step = |result: Result<RestoreReport, SdkError>| {
            Message::Reply(Reply::QuarantineRestored {
                entry: Box::new(first.clone()),
                target: RestoreTarget::Original,
                options: RestoreOptions::new(),
                result,
            })
        };
        let dir = || SdkPath::from(PathBuf::from("/\u{436}"));
        for message in [
            step(Err(SdkError::AlreadyExists { path: dir() })),
            step(Err(SdkError::NeedsConfirmation {
                confirmation: Confirmation::RootOwnedDirectory {
                    token: DirConfirmation { dev: 1, ino: 2 },
                },
                path: dir(),
            })),
            step(Err(SdkError::NeedsConfirmation {
                confirmation: owner_change(Some(1000), Some(0o644), OwnerChangeReason::NotReadable),
                path: dir(),
            })),
            step(Err(SdkError::NeedsConfirmation {
                confirmation: owner_change(None, None, OwnerChangeReason::NoRecord),
                path: dir(),
            })),
            step(Err(SdkError::NeedsConfirmation {
                confirmation: owner_change(None, None, OwnerChangeReason::UntrustedMount),
                path: dir(),
            })),
            step(Err(SdkError::Refused {
                reason: Refusal::UntrustedVault,
                path: None,
                detail: None,
            })),
            step(Err(SdkError::Refused {
                reason: Refusal::TargetChanged,
                path: Some(dir()),
                detail: None,
            })),
        ] {
            let mut app = list.clone();
            app.handle_message(message);
            states.push(app);
        }
        states
    }

    fn owner_change(from: Option<u32>, mode: Option<u32>, reason: OwnerChangeReason) -> Confirmation {
        Confirmation::OwnerChange {
            from,
            to: 33,
            recorded_mode: mode,
            reason,
            token: OwnerChangeConfirmation {
                dev: 1,
                ino: 2,
                to_uid: 33,
            },
        }
    }

    fn first_entry() -> QuarantineEntry {
        entry(
            ID_A,
            "Trojan.GenericKD.1",
            "/home/user/Downloads/invoice.exe",
            1_572_864,
        )
    }

    fn restore_reply(
        app: &mut App,
        target: RestoreTarget,
        options: RestoreOptions,
        result: Result<RestoreReport, SdkError>,
    ) -> Effect {
        app.handle_message(Message::Reply(Reply::QuarantineRestored {
            entry: Box::new(first_entry()),
            target,
            options,
            result,
        }))
    }

    fn only_call(app: &mut App) -> Call {
        let mut requests = app.take_requests();
        assert_eq!(requests.len(), 1, "{requests:?}");
        match requests.remove(0) {
            Request::Call(call) => call,
            other => panic!("not a call: {other:?}"),
        }
    }

    #[test]
    fn quarantine_snapshots_list_details_dialogs_and_errors() {
        let catalog = Catalog::new();
        for (name, locale, w, h) in [
            ("en_80x24", Locale::En, 80, 24),
            ("en_120x40", Locale::En, 120, 40),
            ("zh_cn_80x24", Locale::ZhCn, 80, 24),
            ("en_xa_80x24", Locale::EnXa, 80, 24),
        ] {
            insta::assert_snapshot!(
                format!("quarantine_list_{name}"),
                render_text(&loaded_app(locale), w, h)
            );
        }
        let mut empty = quarantine_app(Locale::En);
        empty.quarantine.load = Load::Loaded(Box::new(data(Vec::new())));
        insta::assert_snapshot!("quarantine_empty_en_80x24", render_text(&empty, 80, 24));
        let mut loading = quarantine_app(Locale::En);
        loading.quarantine.load = Load::Loading;
        insta::assert_snapshot!("quarantine_loading_en_80x24", render_text(&loading, 80, 24));

        let mut app = loaded_app(Locale::En);
        app.handle_key(ch('j'), &catalog);
        insta::assert_snapshot!("quarantine_details_en_120x40", render_text(&app, 120, 40));
        let mut filtered = loaded_app(Locale::En);
        filtered.quarantine.filter.set("script");
        filtered.quarantine.filtering = true;
        insta::assert_snapshot!("quarantine_filter_en_80x24", render_text(&filtered, 80, 24));

        // The dialogs, in English and Chinese.
        for (name, locale) in [("en", Locale::En), ("zh_cn", Locale::ZhCn)] {
            let mut restore = loaded_app(locale);
            restore.handle_key(ch('r'), &catalog);
            insta::assert_snapshot!(
                format!("quarantine_restore_dialog_{name}_80x24"),
                render_text(&restore, 80, 24)
            );
            let mut delete = loaded_app(locale);
            delete.handle_key(ch('d'), &catalog);
            insta::assert_snapshot!(
                format!("quarantine_delete_dialog_{name}_80x24"),
                render_text(&delete, 80, 24)
            );
            let mut all = loaded_app(locale);
            all.handle_key(ch('D'), &catalog);
            insta::assert_snapshot!(
                format!("quarantine_delete_all_dialog_{name}_80x24"),
                render_text(&all, 80, 24)
            );
            all.handle_key(ch('d'), &catalog);
            for c in "elete".chars() {
                all.handle_key(ch(c), &catalog);
            }
            insta::assert_snapshot!(
                format!("quarantine_delete_all_typed_{name}_80x24"),
                render_text(&all, 80, 24)
            );
        }
        let dir = || SdkPath::from(PathBuf::from("/var/www"));
        let mut overwrite = loaded_app(Locale::En);
        restore_reply(
            &mut overwrite,
            RestoreTarget::Original,
            RestoreOptions::new(),
            Err(SdkError::AlreadyExists {
                path: SdkPath::from(PathBuf::from("/var/www/index.php")),
            }),
        );
        insta::assert_snapshot!("quarantine_overwrite_dialog_en_80x24", render_text(&overwrite, 80, 24));
        let mut root = loaded_app(Locale::En);
        restore_reply(
            &mut root,
            RestoreTarget::Original,
            RestoreOptions::new(),
            Err(SdkError::NeedsConfirmation {
                confirmation: Confirmation::RootOwnedDirectory {
                    token: DirConfirmation { dev: 1, ino: 2 },
                },
                path: dir(),
            }),
        );
        insta::assert_snapshot!("quarantine_root_owned_dialog_en_80x24", render_text(&root, 80, 24));
        let mut owner = loaded_app(Locale::En);
        restore_reply(
            &mut owner,
            RestoreTarget::Original,
            RestoreOptions::new(),
            Err(SdkError::NeedsConfirmation {
                confirmation: owner_change(Some(1000), Some(0o644), OwnerChangeReason::NotReadable),
                path: dir(),
            }),
        );
        insta::assert_snapshot!("quarantine_owner_change_dialog_en_80x24", render_text(&owner, 80, 24));
        let mut changed = loaded_app(Locale::En);
        restore_reply(
            &mut changed,
            RestoreTarget::Original,
            RestoreOptions::new(),
            Err(SdkError::Refused {
                reason: Refusal::TargetChanged,
                path: Some(dir()),
                detail: None,
            }),
        );
        insta::assert_snapshot!("quarantine_target_changed_en_80x24", render_text(&changed, 80, 24));
        let mut vault = loaded_app(Locale::En);
        restore_reply(
            &mut vault,
            RestoreTarget::Original,
            RestoreOptions::new(),
            Err(SdkError::Refused {
                reason: Refusal::UntrustedVault,
                path: None,
                detail: None,
            }),
        );
        insta::assert_snapshot!("quarantine_untrusted_vault_en_80x24", render_text(&vault, 80, 24));
        let mut failed = quarantine_app(Locale::En);
        failed.handle_message(Message::Reply(Reply::QuarantineLoaded(Err(
            SdkError::PermissionDenied {
                operation: prx_sd_sdk::Operation::ReadQuarantine,
                path: None,
                hint: String::new(),
            },
        ))));
        insta::assert_snapshot!("quarantine_refused_en_80x24", render_text(&failed, 80, 24));
    }

    /// The states every screen has: loading, empty, filter without a match,
    /// error and refused.
    #[test]
    fn quarantine_screen_shows_its_loading_empty_error_and_refused_states() {
        let catalog = Catalog::new();
        let mut app = quarantine_app(Locale::En);
        // Entering the screen asks for the data and shows it is loading.
        let mut app2 = fixture(Locale::En, sublime());
        assert_eq!(app2.handle_key(ch('3'), &catalog), Effect::Redraw);
        assert!(matches!(app2.quarantine.load, Load::Loading));
        assert!(matches!(only_call(&mut app2), Call::QuarantineLoad));
        assert!(render_text(&app2, 80, 24).contains("Reading the quarantine"));
        // No second read while one is in flight.
        app2.handle_key(ch('1'), &catalog);
        app2.handle_key(ch('3'), &catalog);
        assert!(app2.take_requests().is_empty());
        // Empty.
        app2.handle_message(Message::Reply(Reply::QuarantineLoaded(Ok(Box::new(data(Vec::new()))))));
        assert!(render_text(&app2, 80, 24).contains("The quarantine is empty."));
        // Nothing to act on: the three actions say why.
        for key in ['r', 'd', 'D'] {
            app2.handle_key(ch(key), &catalog);
            assert!(matches!(app2.modal, Modal::None));
            assert_eq!(app2.current_status().map(|s| s.kind), Some(StatusKind::Warning));
        }
        // A filter without a match.
        app.quarantine.load = Load::Loaded(Box::new(data(vec![first_entry()])));
        app.quarantine.filter.set("nothing like this");
        assert!(render_text(&app, 80, 24).contains("No entry matches the filter."));
        // Refused: another user's quarantine, with the hint.
        let mut refused = quarantine_app(Locale::En);
        refused.handle_message(Message::Reply(Reply::QuarantineLoaded(Err(
            SdkError::PermissionDenied {
                operation: prx_sd_sdk::Operation::ReadQuarantine,
                path: None,
                hint: String::new(),
            },
        ))));
        let shown = render_text(&refused, 100, 30);
        assert!(
            shown.contains("Error:") && shown.contains("belongs to another user"),
            "{shown}"
        );
        assert!(matches!(refused.quarantine.load, Load::Failed(_)));
        assert!(!refused.quarantine.pending);
        // Another kind of error.
        let mut broken = quarantine_app(Locale::En);
        broken.handle_message(Message::Reply(Reply::QuarantineLoaded(Err(SdkError::Corrupt {
            what: "quarantine",
            detail: "bad key".into(),
        }))));
        assert!(render_text(&broken, 100, 30).contains("Error:"));
    }

    /// Restore asks first and shows the threat, the SHA-256 and the target;
    /// nothing changes without the confirmation (plan 6.6).
    #[test]
    fn restore_without_y_changes_nothing() {
        let catalog = Catalog::new();
        for cancel in [ch('n'), press(KeyCode::Esc), press(KeyCode::Enter)] {
            let mut app = loaded_app(Locale::En);
            assert_eq!(app.handle_key(ch('r'), &catalog), Effect::Redraw);
            let shown = render_text(&app, 100, 30);
            assert!(shown.contains("Trojan.GenericKD.1"), "{shown}");
            assert!(
                shown.contains("12345678901234567890123456789012345678901234567890"),
                "{shown}"
            );
            assert!(
                shown.contains("Restore to: /home/user/Downloads/invoice.exe"),
                "{shown}"
            );
            assert!(
                shown.contains("writes a file detected as malicious back to disk"),
                "{shown}"
            );
            let Modal::Dialog(dialog) = &app.modal else {
                panic!("no dialog");
            };
            assert_eq!(dialog.focus, crate::app::Button::Cancel);
            assert!(dialog.field, "the target field has the keyboard from the start");
            // Leave the field: then keys that are not answers do nothing and
            // a paste changes nothing.
            app.handle_key(press(KeyCode::Esc), &catalog);
            assert!(matches!(app.modal, Modal::Dialog(_)));
            assert_eq!(app.handle_key(ch('3'), &catalog), Effect::None);
            assert_eq!(app.handle_paste("y"), Effect::None);
            assert_eq!(app.handle_paste("\n"), Effect::None);
            assert!(app.take_requests().is_empty());
            assert_eq!(app.handle_key(cancel, &catalog), Effect::Redraw);
            assert!(matches!(app.modal, Modal::None));
            assert!(app.take_requests().is_empty());
            assert!(!app.quarantine.busy);
        }
        // `y` asks for the restore to the recorded path.
        let mut app = loaded_app(Locale::En);
        app.handle_key(ch('r'), &catalog);
        app.handle_key(press(KeyCode::Esc), &catalog);
        assert_eq!(app.handle_key(ch('y'), &catalog), Effect::Redraw);
        let Call::QuarantineRestore { entry, target, options } = only_call(&mut app) else {
            panic!("not a restore");
        };
        assert_eq!(entry.id.to_string(), ID_A);
        assert_eq!(target, RestoreTarget::Original);
        assert_eq!(options, RestoreOptions::new());
        assert!(app.quarantine.busy);
        // While it runs, the actions wait.
        app.handle_key(ch('d'), &catalog);
        assert!(matches!(app.modal, Modal::None));
        assert!(app.take_requests().is_empty());
    }

    #[test]
    fn restore_to_an_alternate_target_typed_in_the_dialog() {
        let catalog = Catalog::new();
        let mut app = loaded_app(Locale::En);
        app.handle_key(ch('r'), &catalog);
        let Modal::Dialog(dialog) = &app.modal else {
            panic!("no dialog");
        };
        assert!(dialog.field);
        // In the field printable keys are text: `y` and `n` do not answer.
        for c in "/tmp/yn/restored".chars() {
            app.handle_key(ch(c), &catalog);
        }
        assert!(app.take_requests().is_empty());
        assert!(matches!(app.modal, Modal::Dialog(_)));
        assert!(render_text(&app, 100, 30).contains("Restore to: /tmp/yn/restored"));
        // A paste goes into the field, never answers.
        assert_eq!(app.handle_paste("2\n"), Effect::Redraw);
        assert!(app.take_requests().is_empty());
        // Enter leaves the field (to Cancel), then `y` confirms.
        app.handle_key(press(KeyCode::Enter), &catalog);
        assert!(matches!(app.modal, Modal::Dialog(_)));
        assert!(app.take_requests().is_empty());
        app.handle_key(ch('y'), &catalog);
        let Call::QuarantineRestore { target, .. } = only_call(&mut app) else {
            panic!("not a restore");
        };
        assert_eq!(target, RestoreTarget::Path(PathBuf::from("/tmp/yn/restored2")));
    }

    /// A refusal that needs another answer opens the next dialog, which
    /// focuses Cancel and passes the refusal's token back on confirmation;
    /// a refusal of the target changing or of an untrusted vault is an
    /// error.
    #[test]
    fn restore_refusals_open_the_next_dialog_and_pass_the_token_back() {
        let catalog = Catalog::new();
        let dir = || SdkPath::from(PathBuf::from("/var/www"));
        let opened = |app: &App| match &app.modal {
            Modal::Dialog(d) => {
                assert_eq!(d.focus, crate::app::Button::Cancel);
                Some(d.kind.clone())
            }
            _ => None,
        };

        // The target exists: overwrite.
        let mut app = loaded_app(Locale::En);
        app.quarantine.busy = true;
        restore_reply(
            &mut app,
            RestoreTarget::Original,
            RestoreOptions::new(),
            Err(SdkError::AlreadyExists { path: dir() }),
        );
        assert!(!app.quarantine.busy);
        assert!(matches!(opened(&app), Some(DialogKind::RestoreOverwrite { .. })));
        assert!(app.take_requests().is_empty());
        app.handle_key(ch('y'), &catalog);
        let Call::QuarantineRestore { options, .. } = only_call(&mut app) else {
            panic!("not a restore");
        };
        assert!(options.overwrite);
        // Asked to overwrite already and still refused: an error, not a loop.
        let mut app = loaded_app(Locale::En);
        restore_reply(
            &mut app,
            RestoreTarget::Original,
            RestoreOptions::new().overwrite(true),
            Err(SdkError::AlreadyExists { path: dir() }),
        );
        assert!(matches!(app.modal, Modal::None));
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Error));

        // A directory owned by root.
        let mut app = loaded_app(Locale::En);
        let token = DirConfirmation { dev: 7, ino: 9 };
        restore_reply(
            &mut app,
            RestoreTarget::Path(PathBuf::from("/var/www/x")),
            RestoreOptions::new().overwrite(true),
            Err(SdkError::NeedsConfirmation {
                confirmation: Confirmation::RootOwnedDirectory { token },
                path: dir(),
            }),
        );
        assert!(matches!(opened(&app), Some(DialogKind::RestoreRootOwned { .. })));
        assert!(render_text(&app, 100, 30).contains("/var/www is owned by root"));
        assert_eq!(app.handle_key(ch('n'), &catalog), Effect::Redraw);
        assert!(app.take_requests().is_empty());
        restore_reply(
            &mut app,
            RestoreTarget::Path(PathBuf::from("/var/www/x")),
            RestoreOptions::new().overwrite(true),
            Err(SdkError::NeedsConfirmation {
                confirmation: Confirmation::RootOwnedDirectory { token },
                path: dir(),
            }),
        );
        app.handle_key(ch('y'), &catalog);
        let Call::QuarantineRestore { target, options, .. } = only_call(&mut app) else {
            panic!("not a restore");
        };
        assert_eq!(target, RestoreTarget::Path(PathBuf::from("/var/www/x")));
        assert!(options.overwrite, "earlier answers are kept");
        assert_eq!(options.root_owned_directory, Some(token));

        // An owner change.
        let mut app = loaded_app(Locale::En);
        restore_reply(
            &mut app,
            RestoreTarget::Original,
            RestoreOptions::new(),
            Err(SdkError::NeedsConfirmation {
                confirmation: owner_change(None, None, OwnerChangeReason::NoRecord),
                path: dir(),
            }),
        );
        let shown = render_text(&app, 100, 30);
        for expected in [
            "Directory: /var/www",
            "uid 33",
            "Recorded owner: not recorded",
            "Recorded mode: not recorded",
            "no owner was recorded",
        ] {
            assert!(shown.contains(expected), "{expected}: {shown}");
        }
        app.handle_key(press(KeyCode::Tab), &catalog);
        app.handle_key(press(KeyCode::Enter), &catalog);
        let Call::QuarantineRestore { options, .. } = only_call(&mut app) else {
            panic!("not a restore");
        };
        assert_eq!(options.owner_change.map(|t| t.to_uid), Some(33));

        // The target changed: an error, the entry stays, the list is read
        // again.
        let mut app = loaded_app(Locale::En);
        restore_reply(
            &mut app,
            RestoreTarget::Original,
            RestoreOptions::new(),
            Err(SdkError::Refused {
                reason: Refusal::TargetChanged,
                path: Some(dir()),
                detail: None,
            }),
        );
        assert!(matches!(app.modal, Modal::None));
        let status = app.current_status().unwrap();
        assert_eq!(status.kind, StatusKind::Error);
        assert!(matches!(only_call(&mut app), Call::QuarantineLoad));
        assert!(render_text(&app, 120, 40).contains("changed during the operation"));

        // An untrusted vault: an error, and the dialog again with an empty
        // target field that has the keyboard and a confirm button that waits
        // for a target; the recorded path is never put into the field.
        let mut app = loaded_app(Locale::En);
        restore_reply(
            &mut app,
            RestoreTarget::Original,
            RestoreOptions::new(),
            Err(SdkError::Refused {
                reason: Refusal::UntrustedVault,
                path: None,
                detail: None,
            }),
        );
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Error));
        let Modal::Dialog(dialog) = &app.modal else {
            panic!("no dialog");
        };
        assert!(dialog.field);
        assert_eq!(dialog.typed_text(), "");
        assert!(!dialog.confirm_enabled());
        let shown = render_text(&app, 100, 30);
        assert!(shown.contains("recorded path is not used"), "{shown}");
        assert!(!shown.contains("Restore to: /home/user"), "{shown}");
        // Without a target nothing can be confirmed.
        app.handle_key(press(KeyCode::Esc), &catalog);
        app.handle_key(press(KeyCode::Tab), &catalog);
        app.handle_key(ch('y'), &catalog);
        assert!(app.take_requests().is_empty());
        assert!(matches!(app.modal, Modal::Dialog(_)));
        // With one it works (Tab from Confirm goes to the field).
        app.handle_key(press(KeyCode::Tab), &catalog);
        for c in "/home/me/back".chars() {
            app.handle_key(ch(c), &catalog);
        }
        app.handle_key(press(KeyCode::Esc), &catalog);
        app.handle_key(ch('y'), &catalog);
        let Call::QuarantineRestore { target, .. } = only_call(&mut app) else {
            panic!("not a restore");
        };
        assert_eq!(target, RestoreTarget::Path(PathBuf::from("/home/me/back")));
    }

    #[test]
    fn restore_and_delete_replies_update_the_screen_and_read_the_vault_again() {
        let catalog = Catalog::new();
        let mut app = loaded_app(Locale::En);
        let report: RestoreReport = serde_json::from_value(serde_json::json!({
            "path": "/tmp/back/invoice.exe", "uid": 1000, "gid": 1000, "mode": 384, "created_dirs": []
        }))
        .unwrap();
        restore_reply(&mut app, RestoreTarget::Original, RestoreOptions::new(), Ok(report));
        let status = app.current_status().unwrap();
        assert_eq!(status.kind, StatusKind::Info);
        assert!(matches!(only_call(&mut app), Call::QuarantineLoad));
        assert!(render_text(&app, 120, 40).contains("Restored to /tmp/back/invoice.exe"));

        // Delete one.
        let mut app = loaded_app(Locale::En);
        app.handle_key(ch('d'), &catalog);
        let shown = render_text(&app, 100, 30);
        assert!(
            shown.contains("Trojan.GenericKD.1") && shown.contains("cannot be undone"),
            "{shown}"
        );
        assert_eq!(app.handle_key(ch('n'), &catalog), Effect::Redraw);
        assert!(app.take_requests().is_empty());
        app.handle_key(ch('d'), &catalog);
        app.handle_key(ch('y'), &catalog);
        let Call::QuarantineDelete(entry) = only_call(&mut app) else {
            panic!("not a delete");
        };
        assert_eq!(entry.id.to_string(), ID_A);
        app.handle_message(Message::Reply(Reply::QuarantineDeleted { entry, result: Ok(()) }));
        assert!(!app.quarantine.busy);
        assert!(matches!(only_call(&mut app), Call::QuarantineLoad));
        // A failed delete is an error.
        let mut app = loaded_app(Locale::En);
        app.handle_message(Message::Reply(Reply::QuarantineDeleted {
            entry: Box::new(first_entry()),
            result: Err(SdkError::PermissionDenied {
                operation: prx_sd_sdk::Operation::WriteQuarantine,
                path: None,
                hint: String::new(),
            }),
        }));
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Error));
    }

    /// Delete all is impossible until `delete` is typed (plan 6.6).
    #[test]
    fn delete_all_is_impossible_until_delete_is_typed() {
        let catalog = Catalog::new();
        let mut app = loaded_app(Locale::En);
        app.handle_key(ch('D'), &catalog);
        let Modal::Dialog(dialog) = &app.modal else {
            panic!("no dialog");
        };
        assert!(dialog.field, "the field has the keyboard from the start");
        assert!(!dialog.confirm_enabled());
        let shown = render_text(&app, 100, 30);
        assert!(
            shown.contains("3 files") && shown.contains("cannot be undone"),
            "{shown}"
        );
        // `y` and `n` are text while the field has the keyboard.
        app.handle_key(ch('y'), &catalog);
        assert!(app.take_requests().is_empty());
        assert!(matches!(app.modal, Modal::Dialog(_)));
        // Leave the field: `y` is the answer, but the button is disabled.
        app.handle_key(press(KeyCode::Esc), &catalog);
        assert_eq!(app.handle_key(ch('y'), &catalog), Effect::None);
        app.handle_key(press(KeyCode::Tab), &catalog);
        assert_eq!(app.handle_key(press(KeyCode::Enter), &catalog), Effect::None);
        assert!(app.take_requests().is_empty());
        assert!(matches!(app.modal, Modal::Dialog(_)));
        // Back to the field (Tab from Confirm), clear what was typed, type
        // the word.
        app.handle_key(press(KeyCode::Tab), &catalog);
        for _ in 0..4 {
            app.handle_key(press(KeyCode::Backspace), &catalog);
        }
        for c in "delete".chars() {
            app.handle_key(ch(c), &catalog);
        }
        let Modal::Dialog(dialog) = &app.modal else {
            panic!("no dialog");
        };
        assert!(dialog.confirm_enabled());
        // Typing the word does not delete: the button must be activated.
        assert!(app.take_requests().is_empty());
        app.handle_key(press(KeyCode::Esc), &catalog);
        assert!(matches!(app.modal, Modal::Dialog(_)));
        app.handle_key(ch('y'), &catalog);
        assert!(matches!(only_call(&mut app), Call::QuarantineDeleteAll));
        assert!(app.quarantine.busy);
        // The word is exact: a different case does not enable it.
        let mut app = loaded_app(Locale::En);
        app.handle_key(ch('D'), &catalog);
        for c in "Delete".chars() {
            app.handle_key(ch(c), &catalog);
        }
        let Modal::Dialog(dialog) = &app.modal else {
            panic!("no dialog");
        };
        assert!(!dialog.confirm_enabled());
        // The result.
        let report: DeleteAllReport = serde_json::from_value(serde_json::json!({"deleted": 3, "failed": []})).unwrap();
        app.handle_message(Message::Reply(Reply::QuarantineDeletedAll(Ok(report))));
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Info));
        assert!(matches!(only_call(&mut app), Call::QuarantineLoad));
    }

    #[test]
    fn read_only_mode_hides_all_three_actions() {
        let catalog = Catalog::new();
        let mut app = loaded_app(Locale::En);
        app.read_only = true;
        for key in ['r', 'd', 'D'] {
            assert_eq!(app.handle_key(ch(key), &catalog), Effect::Redraw);
            assert!(matches!(app.modal, Modal::None));
            assert!(app.take_requests().is_empty());
            let status = app.current_status().unwrap();
            assert_eq!(status.kind, StatusKind::Warning);
            let text = catalog.plain(Locale::En, status.parts.last().unwrap());
            assert_eq!(text, "read-only mode");
        }
        // The footer shows them dimmed with the reason; the filter stays.
        let hints = crate::registry::footer_hints(&app);
        for key in [keys::RESTORE, keys::ENTRY_DELETE, keys::DELETE_ALL] {
            let hint = hints.iter().find(|h| h.key == key).unwrap();
            assert!(hint.unavailable.is_some(), "{key}");
        }
        assert!(
            hints
                .iter()
                .find(|h| h.key == keys::FILTER)
                .unwrap()
                .unavailable
                .is_none()
        );
    }

    #[test]
    fn paste_never_confirms_quarantine() {
        let catalog = Catalog::new();
        let mut app = loaded_app(Locale::En);
        // Outside the filter: ignored.
        assert_eq!(app.handle_paste("script"), Effect::None);
        assert!(app.quarantine.filter.is_empty());
        // In the filter: text, no escape sequence, nothing activated.
        app.handle_key(ch('/'), &catalog);
        assert_eq!(app.handle_paste("scr\u{1b}[31mipt\n"), Effect::Redraw);
        assert_eq!(app.quarantine.filter.text(), "scr[31mipt");
        assert!(app.take_requests().is_empty());
        app.quarantine.filter.set("");
        app.handle_paste(&"x".repeat(5000));
        assert_eq!(app.quarantine.filter.text().chars().count(), crate::input::MAX_CHARS);
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Warning));
        app.handle_key(press(KeyCode::Esc), &catalog);
        // Dialogs: a pasted `y`, `n` or newline answers nothing.
        for key in ['r', 'd'] {
            let mut app = loaded_app(Locale::En);
            app.handle_key(ch(key), &catalog);
            // The restore dialog's target field has the keyboard: leave it.
            app.handle_key(press(KeyCode::Esc), &catalog);
            if key == 'd' {
                assert!(matches!(app.modal, Modal::None), "Esc closes the delete dialog");
                app.handle_key(ch(key), &catalog);
            }
            for text in ["y", "n", "\n", "\r\n", "delete"] {
                assert_eq!(app.handle_paste(text), Effect::None, "{key} {text:?}");
            }
            assert!(matches!(app.modal, Modal::Dialog(_)));
            assert!(app.take_requests().is_empty());
        }
        // The delete-all field takes the paste as text; the word enables
        // the button but never activates it, with or without a newline.
        let mut app = loaded_app(Locale::En);
        app.handle_key(ch('D'), &catalog);
        assert_eq!(app.handle_paste("delete\ny\n"), Effect::Redraw);
        assert!(app.take_requests().is_empty());
        let Modal::Dialog(dialog) = &app.modal else {
            panic!("no dialog");
        };
        assert_eq!(dialog.typed_text(), "deletey");
        assert!(!dialog.confirm_enabled());
        app.handle_key(press(KeyCode::Backspace), &catalog);
        assert!(matches!(&app.modal, Modal::Dialog(d) if d.confirm_enabled()));
        assert!(app.take_requests().is_empty());
        // Off the field, a paste is ignored again.
        app.handle_key(press(KeyCode::Esc), &catalog);
        assert_eq!(app.handle_paste("y"), Effect::None);
        assert!(app.take_requests().is_empty());
    }

    #[test]
    fn filter_narrows_the_table_and_esc_clears_it() {
        let catalog = Catalog::new();
        let mut app = loaded_app(Locale::En);
        app.handle_key(ch('/'), &catalog);
        assert!(app.quarantine.filtering);
        for c in "script".chars() {
            app.handle_key(ch(c), &catalog);
        }
        assert_eq!(app.quarantine.visible().len(), 1);
        let shown = render_text(&app, 100, 30);
        assert!(shown.contains("run.sh") && !shown.contains("invoice.exe"), "{shown}");
        assert!(shown.contains("showing 1 of 3"), "{shown}");
        // `Enter` keeps it and leaves; the keys are actions again.
        app.handle_key(press(KeyCode::Enter), &catalog);
        assert!(!app.quarantine.filtering);
        assert_eq!(app.quarantine.visible().len(), 1);
        // The restore dialog is of the entry that is shown.
        app.handle_key(ch('r'), &catalog);
        assert!(render_text(&app, 100, 30).contains("Suspicious.Script"));
        app.handle_key(press(KeyCode::Esc), &catalog);
        app.handle_key(ch('n'), &catalog);
        // `Esc` clears the filter before it dismisses anything.
        app.push_status(StatusKind::Warning, vec![msg::common_badge_read_only()]);
        assert_eq!(app.handle_key(press(KeyCode::Esc), &catalog), Effect::Redraw);
        assert!(app.quarantine.filter.is_empty());
        assert!(app.current_status().is_some());
        assert_eq!(app.quarantine.visible().len(), 3);
        // Filtering matches the threat, the path, the ID and the hash.
        for (query, expected) in [
            ("XMRIG", 1),
            ("/tmp/.cache", 1),
            ("0a1b2c3d", 1),
            ("12345678", 3),
            ("none", 0),
        ] {
            app.quarantine.filter.set(query);
            assert_eq!(app.quarantine.visible().len(), expected, "{query}");
        }
        // Typing in the filter does not start actions or leave the screen.
        app.quarantine.filter.set("");
        app.handle_key(ch('/'), &catalog);
        for c in "r3Dq".chars() {
            app.handle_key(ch(c), &catalog);
        }
        assert_eq!(app.screen, Screen::Quarantine);
        assert!(matches!(app.modal, Modal::None));
        assert_eq!(app.quarantine.filter.text(), "r3Dq");
        // Esc in the filter clears it and leaves it.
        app.handle_key(press(KeyCode::Esc), &catalog);
        assert!(!app.quarantine.filtering && app.quarantine.filter.is_empty());
    }

    #[test]
    fn selection_moves_and_stays_inside_the_table() {
        let catalog = Catalog::new();
        let mut app = loaded_app(Locale::En);
        app.handle_key(ch('j'), &catalog);
        assert_eq!(app.quarantine.selected, 1);
        app.handle_key(ch('G'), &catalog);
        assert_eq!(app.quarantine.selected, 2);
        app.handle_key(ch('j'), &catalog);
        assert_eq!(app.quarantine.selected, 2);
        app.handle_key(ch('g'), &catalog);
        assert_eq!(app.quarantine.selected, 0);
        // A smaller list after a reload keeps the selection in range.
        app.quarantine.selected = 2;
        app.handle_message(Message::Reply(Reply::QuarantineLoaded(Ok(Box::new(data(vec![
            first_entry(),
        ]))))));
        assert_eq!(app.quarantine.selected, 0);
    }

    /// Hostile names in the table, the details, every dialog and the errors
    /// render without a raw control character (plan 6.7).
    #[test]
    fn hostile_names_render_without_raw_controls_on_the_quarantine_screen() {
        let catalog = Catalog::new();
        for raw in hostile_paths() {
            let name = raw.to_string_lossy().into_owned();
            let mut hostile = entry(ID_A, &name, "/x", 5);
            hostile.original_path = SdkPath::from(raw.clone());
            let mut app = quarantine_app(Locale::En);
            app.quarantine.load = Load::Loaded(Box::new(data(vec![hostile.clone(), first_entry()])));
            app.quarantine.filter.set(&name);
            for (w, h) in [(120, 40), (80, 24), (60, 16)] {
                render_text(&app, w, h);
            }
            app.quarantine.filter.set("");
            for key in ['r', 'd', 'D'] {
                app.handle_key(ch(key), &catalog);
                for (w, h) in [(120, 40), (80, 24), (60, 16)] {
                    render_text(&app, w, h);
                }
                app.locale = Locale::ZhCn;
                render_text(&app, 80, 24);
                app.locale = Locale::En;
                app.modal = Modal::None;
            }
            let dir = SdkPath::from(raw.clone());
            for result in [
                SdkError::AlreadyExists { path: dir.clone() },
                SdkError::NeedsConfirmation {
                    confirmation: Confirmation::RootOwnedDirectory {
                        token: DirConfirmation { dev: 1, ino: 1 },
                    },
                    path: dir.clone(),
                },
                SdkError::NeedsConfirmation {
                    confirmation: owner_change(Some(1), Some(0o4755), OwnerChangeReason::NotReadable),
                    path: dir.clone(),
                },
                SdkError::Refused {
                    reason: Refusal::TargetChanged,
                    path: Some(dir),
                    detail: None,
                },
            ] {
                let mut step = app.clone();
                step.handle_message(Message::Reply(Reply::QuarantineRestored {
                    entry: Box::new(hostile.clone()),
                    target: RestoreTarget::Path(raw.clone()),
                    options: RestoreOptions::new(),
                    result: Err(result),
                }));
                for (w, h) in [(120, 40), (80, 24), (60, 16)] {
                    render_text(&step, w, h);
                }
            }
        }
    }

    /// Literal text that looks like one of the sanitiser's escapes is told
    /// from a real escape in plain output (plan batch 4b, P2-3).
    #[test]
    fn plain_output_distinguishes_literal_backslash_escape() {
        let catalog = Catalog::new();
        let literal = SafeText::new("a\\x1b[31m");
        let real = SafeText::new("a\u{1b}[31m");
        let m = |text: &SafeText| msg::quarantine_restored(text);
        let plain_literal = catalog.plain(Locale::En, &m(&literal));
        let plain_real = catalog.plain(Locale::En, &m(&real));
        assert_ne!(plain_literal, plain_real);
        assert_eq!(plain_real, "Restored to a\\x1b[31m");
        assert_eq!(plain_literal, "Restored to a\\\\x1b[31m");
        // The same for the unicode form, and nothing else is doubled: a
        // Windows path stays as it is.
        let literal_u = catalog.plain(Locale::En, &m(&SafeText::new("\\u{202e}")));
        let real_u = catalog.plain(Locale::En, &m(&SafeText::new("\u{202e}")));
        assert_ne!(literal_u, real_u);
        assert_eq!(
            catalog.plain(Locale::En, &m(&SafeText::new("C:\\Users\\x\\xyz"))),
            "Restored to C:\\Users\\x\\xyz"
        );
        // Audit MF-6: a literal backslash directly before a real escape is
        // not the literal text `\x1b` (both used to print `a\\x1b[31m`).
        let backslash_then_esc = catalog.plain(Locale::En, &m(&SafeText::new("a\\\u{1b}[31m")));
        let literal_text = catalog.plain(Locale::En, &m(&SafeText::new("a\\x1b[31m")));
        assert_ne!(backslash_then_esc, literal_text);
        assert_eq!(backslash_then_esc, "Restored to a\\\\\\x1b[31m");
        let backslash_then_rlo = catalog.plain(Locale::En, &m(&SafeText::new("\\\u{202e}")));
        assert_ne!(backslash_then_rlo, literal_u);
        // The output reads back to the input (by runs, see `decode_plain`).
        for input in [
            "\\\u{1b}",
            "\\x1b",
            "\\\\x1b",
            "\\\\\u{1b}",
            "\u{1b}\\",
            "\\\\",
            "\\\\q",
        ] {
            let plain = SafeText::new(input).as_plain_string();
            assert_eq!(
                crate::sanitize::tests::decode_plain(&plain),
                input,
                "printed as {plain:?}"
            );
        }
        // Plain text never holds a raw control character.
        for text in [&literal, &real] {
            assert!(!catalog.plain(Locale::En, &m(text)).contains('\u{1b}'));
        }
    }

    /// A real SDK on a temporary data directory: restore to an alternate
    /// path and delete one entry through the screen's calls (plan batch 4b).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn restore_to_an_alternate_path_and_delete_one_entry_with_a_real_sdk() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let data_dir = root.join("data");
        fs::create_dir_all(data_dir.join("yara")).unwrap();
        fs::create_dir_all(data_dir.join("signatures")).unwrap();
        let sdk = Sdk::open(SdkOptions::new(data_dir)).unwrap();
        let source = SdkSource::new(sdk.clone());
        let catalog = Catalog::new();
        let target = root.join("target");
        fs::create_dir(&target).unwrap();
        for name in ["one.bin", "two.bin"] {
            fs::write(target.join(name), format!("content of {name}")).unwrap();
            sdk.quarantine_add(&target.join(name), &format!("Test.{name}"))
                .await
                .unwrap();
        }

        let mut app = quarantine_app(Locale::En);
        app.screen_shown();
        assert!(matches!(only_call(&mut app), Call::QuarantineLoad));
        let reply = source.call(Call::QuarantineLoad).await;
        app.handle_message(Message::Reply(reply));
        assert_eq!(app.quarantine.visible().len(), 2);
        let render = render_text(&app, 120, 40);
        assert!(
            render.contains("Test.one.bin") && render.contains("Test.two.bin"),
            "{render}"
        );

        // Restore `one.bin` to an alternate path through the dialog; as root
        // the extra confirmations are given too.
        let index = app
            .quarantine
            .visible()
            .iter()
            .position(|e| e.threat_name == "Test.one.bin")
            .unwrap();
        app.quarantine.selected = index;
        let alt = root.join("restored").join("one.bin");
        app.handle_key(ch('r'), &catalog);
        for c in alt.to_str().unwrap().chars() {
            app.handle_key(ch(c), &catalog);
        }
        app.handle_key(press(KeyCode::Enter), &catalog);
        app.handle_key(ch('y'), &catalog);
        for _ in 0..4 {
            let call = only_call(&mut app);
            assert!(call.changes_state());
            let reply = source.call(call).await;
            app.handle_message(Message::Reply(reply));
            if matches!(app.modal, Modal::Dialog(_)) {
                app.handle_key(ch('y'), &catalog);
            } else {
                break;
            }
        }
        assert_eq!(fs::read_to_string(&alt).unwrap(), "content of one.bin");
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Info));
        // The vault is read again and the entry is gone.
        assert!(matches!(only_call(&mut app), Call::QuarantineLoad));
        let reply = source.call(Call::QuarantineLoad).await;
        app.handle_message(Message::Reply(reply));
        assert_eq!(app.quarantine.visible().len(), 1);

        // Delete the other entry.
        app.quarantine.selected = 0;
        app.handle_key(ch('d'), &catalog);
        app.handle_key(ch('y'), &catalog);
        let call = only_call(&mut app);
        assert!(call.changes_state());
        let reply = source.call(call).await;
        app.handle_message(Message::Reply(reply));
        assert!(matches!(only_call(&mut app), Call::QuarantineLoad));
        assert_eq!(sdk.quarantine_list().await.unwrap(), Vec::new());
        assert!(!target.join("two.bin").exists());
    }

    /// Restore (audit MF-1): the target field has the keyboard when the
    /// dialog opens, so a path typed for it, with a `y` and an odd number of
    /// `h` and `l`, never confirms, never moves the focus, and `Enter` only
    /// leaves the field.
    #[test]
    fn restore_target_typing_never_acts_as_dialog_keys() {
        let catalog = Catalog::new();
        let mut app = loaded_app(Locale::En);
        app.handle_key(ch('r'), &catalog);
        let path = "/home/yuki/hl/Desktop/a.txt";
        assert_eq!(path.chars().filter(|c| matches!(c, 'h' | 'l')).count() % 2, 1);
        for c in path.chars() {
            app.handle_key(ch(c), &catalog);
        }
        assert!(app.take_requests().is_empty(), "a `y` in the path confirmed");
        let Modal::Dialog(dialog) = &app.modal else {
            panic!("the dialog closed");
        };
        assert_eq!(dialog.typed_text(), path);
        assert_eq!(dialog.focus, crate::app::Button::Cancel);
        // A pasted path lands in the field too.
        assert_eq!(app.handle_paste("-pasted"), Effect::Redraw);
        let Modal::Dialog(dialog) = &app.modal else {
            panic!("the dialog closed");
        };
        assert_eq!(dialog.typed_text(), format!("{path}-pasted"));
        // Enter leaves the field to Cancel and restores nothing.
        app.handle_key(press(KeyCode::Enter), &catalog);
        assert!(app.take_requests().is_empty());
        assert!(matches!(&app.modal, Modal::Dialog(d) if !d.field && d.focus == crate::app::Button::Cancel));
        // Tab order: the field comes first.
        app.handle_key(press(KeyCode::Tab), &catalog);
        app.handle_key(press(KeyCode::Tab), &catalog);
        assert!(matches!(&app.modal, Modal::Dialog(d) if d.field));
    }

    fn quit_confirmation(app: &mut App) {
        app.jobs.push(crate::app::Job {
            kind: prx_sd_sdk::JobKind::Scan,
            progress: None,
        });
        app.handle_key(ch('q'), &Catalog::new());
        assert!(matches!(app.modal, Modal::Confirm(_)));
    }

    fn overwrite_refusal(app: &mut App) {
        restore_reply(
            app,
            RestoreTarget::Original,
            RestoreOptions::new(),
            Err(SdkError::AlreadyExists {
                path: SdkPath::from(PathBuf::from("/var/www")),
            }),
        );
    }

    /// Audit MF-2: a follow-up dialog from an SDK reply never replaces the
    /// quit confirmation; it waits, and the `y` meant for the quit does not
    /// answer it.
    #[test]
    fn follow_up_dialog_waits_for_the_quit_confirmation() {
        let catalog = Catalog::new();
        let mut app = loaded_app(Locale::En);
        quit_confirmation(&mut app);
        overwrite_refusal(&mut app);
        assert!(
            matches!(app.modal, Modal::Confirm(_)),
            "the quit confirmation was replaced"
        );
        assert_eq!(app.pending_dialogs.len(), 1);
        // `n` cancels the quit; only then does the queued dialog open, and
        // nothing was restored on the way.
        assert_eq!(app.handle_key(ch('n'), &catalog), Effect::Redraw);
        assert!(app.take_requests().is_empty());
        assert!(matches!(&app.modal, Modal::Dialog(d) if matches!(d.kind, DialogKind::RestoreOverwrite { .. })));
        assert!(app.pending_dialogs.is_empty());
        // `y` for the quit, instead, quits and restores nothing.
        let mut app = loaded_app(Locale::En);
        quit_confirmation(&mut app);
        overwrite_refusal(&mut app);
        assert_eq!(app.handle_key(ch('y'), &catalog), Effect::Quit(crate::ExitStatus::Quit));
        assert!(app.take_requests().is_empty());
    }

    /// Audit MF-2: nor does it take the keyboard from a focused input; a
    /// `y` typed into the filter stays text.
    #[test]
    fn follow_up_dialog_waits_for_a_focused_input() {
        let catalog = Catalog::new();
        let mut app = loaded_app(Locale::En);
        app.handle_key(ch('/'), &catalog);
        assert!(app.quarantine.filtering);
        overwrite_refusal(&mut app);
        assert!(matches!(app.modal, Modal::None));
        assert_eq!(app.pending_dialogs.len(), 1);
        app.handle_key(ch('y'), &catalog);
        assert_eq!(app.quarantine.filter.text(), "y");
        assert!(app.take_requests().is_empty());
        // Enter leaves the filter: the dialog opens.
        app.handle_key(press(KeyCode::Enter), &catalog);
        assert!(matches!(&app.modal, Modal::Dialog(d) if matches!(d.kind, DialogKind::RestoreOverwrite { .. })));
        // Two replies queue in order.
        let mut app = loaded_app(Locale::En);
        overwrite_refusal(&mut app);
        overwrite_refusal(&mut app);
        assert!(matches!(app.modal, Modal::Dialog(_)));
        assert_eq!(app.pending_dialogs.len(), 1);
        app.handle_key(ch('n'), &catalog);
        assert!(
            matches!(app.modal, Modal::Dialog(_)),
            "the second one opens after the first closes"
        );
        assert!(app.pending_dialogs.is_empty());
    }

    /// Audit MF-2: a confirmation ignores `y` and `Enter` until it has been
    /// on screen for the guard interval; `n` and `Esc` work at once.
    #[test]
    fn dialog_ignores_y_and_enter_until_armed() {
        let catalog = Catalog::new();
        let later = std::time::Instant::now() + std::time::Duration::from_secs(3600);
        let mut app = loaded_app(Locale::En);
        app.handle_key(ch('d'), &catalog);
        if let Modal::Dialog(d) = &mut app.modal {
            d.armed_at = later;
        }
        assert_eq!(app.handle_key(ch('y'), &catalog), Effect::None);
        app.handle_key(press(KeyCode::Tab), &catalog);
        assert_eq!(app.handle_key(press(KeyCode::Enter), &catalog), Effect::None);
        assert!(app.take_requests().is_empty());
        assert!(matches!(app.modal, Modal::Dialog(_)));
        // Armed: the same keys answer.
        if let Modal::Dialog(d) = &mut app.modal {
            d.armed_at = std::time::Instant::now();
        }
        assert_eq!(app.handle_key(ch('y'), &catalog), Effect::Redraw);
        assert!(matches!(only_call(&mut app), Call::QuarantineDelete(_)));
        // `n` works during the guard.
        let mut app = loaded_app(Locale::En);
        app.handle_key(ch('d'), &catalog);
        if let Modal::Dialog(d) = &mut app.modal {
            d.armed_at = later;
        }
        assert_eq!(app.handle_key(ch('n'), &catalog), Effect::Redraw);
        assert!(matches!(app.modal, Modal::None));
        // The quit confirmation has the guard too.
        let mut app = loaded_app(Locale::En);
        quit_confirmation(&mut app);
        if let Modal::Confirm(c) = &mut app.modal {
            c.armed_at = later;
        }
        assert_eq!(app.handle_key(ch('y'), &catalog), Effect::None);
        app.handle_key(press(KeyCode::Tab), &catalog);
        assert_eq!(app.handle_key(press(KeyCode::Enter), &catalog), Effect::None);
        if let Modal::Confirm(c) = &mut app.modal {
            c.armed_at = std::time::Instant::now();
        }
        assert_eq!(app.handle_key(ch('y'), &catalog), Effect::Quit(crate::ExitStatus::Quit));
    }

    /// Audit F-R2-1: a queued dialog is armed when it opens, not when it
    /// arrived (the delay is injected, so this fails without the re-arm).
    #[test]
    fn queued_dialog_is_armed_when_it_opens() {
        let catalog = Catalog::new();
        let hour = std::time::Duration::from_secs(3600);
        let mut app = loaded_app(Locale::En);
        app.arm_delay = hour;
        quit_confirmation(&mut app);
        overwrite_refusal(&mut app);
        app.handle_key(ch('n'), &catalog);
        let Modal::Dialog(dialog) = &app.modal else {
            panic!("no dialog");
        };
        assert!(dialog.armed_at > std::time::Instant::now() + hour / 2);
        assert_eq!(app.handle_key(ch('y'), &catalog), Effect::None);
        assert!(app.take_requests().is_empty());
    }

    /// Audit F-R2-2: a dialog that waited in the queue checks again, when
    /// confirmed, that its action may still run.
    #[test]
    fn queued_dialog_is_checked_again_when_confirmed() {
        let catalog = Catalog::new();
        let mut app = loaded_app(Locale::En);
        quit_confirmation(&mut app);
        overwrite_refusal(&mut app);
        app.handle_key(ch('n'), &catalog);
        assert!(matches!(app.modal, Modal::Dialog(_)));
        // Meanwhile another change started.
        app.quarantine.busy = true;
        assert_eq!(app.handle_key(ch('y'), &catalog), Effect::Redraw);
        assert!(app.take_requests().is_empty());
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Warning));
    }

    /// Plan 4b, P2-3 (audit MF-6): the delete dialog shows the SHA-256 next
    /// to the name.
    #[test]
    fn delete_dialog_shows_the_sha256_next_to_the_name() {
        let catalog = Catalog::new();
        let mut app = loaded_app(Locale::En);
        app.handle_key(ch('d'), &catalog);
        let shown = render_text(&app, 120, 40);
        assert!(shown.contains("Trojan.GenericKD.1"), "{shown}");
        assert!(shown.contains("SHA-256:"), "{shown}");
        assert!(
            shown.contains("12345678901234567890123456789012345678901234567890"),
            "{shown}"
        );
    }

    /// UI review P1-1: every confirmation of the Quarantine screen keeps its
    /// consequence line and its field label at the smallest size, in English
    /// and Chinese.
    #[test]
    fn dialogs_at_60x16_keep_their_warnings() {
        use crate::i18n::msg as m;
        let catalog = Catalog::new();
        let dir = || SdkPath::from(PathBuf::from("/var/www"));
        for (name, locale) in [("en", Locale::En), ("zh_cn", Locale::ZhCn)] {
            let mut cases: Vec<(&str, App, Vec<crate::i18n::Msg>)> = Vec::new();
            let mut restore = loaded_app(locale);
            restore.handle_key(ch('r'), &catalog);
            cases.push((
                "restore",
                restore,
                vec![m::quarantine_restore_warning(), m::quarantine_restore_field_label()],
            ));
            let mut delete = loaded_app(locale);
            delete.handle_key(ch('d'), &catalog);
            cases.push(("delete", delete, vec![m::quarantine_delete_warning()]));
            let mut all = loaded_app(locale);
            all.handle_key(ch('D'), &catalog);
            cases.push(("delete_all", all, vec![m::quarantine_delete_all_warning()]));
            let mut overwrite = loaded_app(locale);
            restore_reply(
                &mut overwrite,
                RestoreTarget::Original,
                RestoreOptions::new(),
                Err(SdkError::AlreadyExists {
                    path: SdkPath::from(PathBuf::from("/var/www/index.php")),
                }),
            );
            cases.push(("overwrite", overwrite, vec![m::quarantine_overwrite_warning()]));
            let mut root = loaded_app(locale);
            restore_reply(
                &mut root,
                RestoreTarget::Original,
                RestoreOptions::new(),
                Err(SdkError::NeedsConfirmation {
                    confirmation: Confirmation::RootOwnedDirectory {
                        token: DirConfirmation { dev: 1, ino: 2 },
                    },
                    path: dir(),
                }),
            );
            cases.push(("root_owned", root, vec![m::quarantine_root_dir_warning()]));
            let mut owner = loaded_app(locale);
            restore_reply(
                &mut owner,
                RestoreTarget::Original,
                RestoreOptions::new(),
                Err(SdkError::NeedsConfirmation {
                    confirmation: owner_change(None, None, OwnerChangeReason::NoRecord),
                    path: dir(),
                }),
            );
            cases.push(("owner_change", owner, vec![m::quarantine_owner_reason_no_record()]));
            for (kind, app, wanted) in cases {
                assert!(matches!(app.modal, crate::app::Modal::Dialog(_)), "{kind}");
                insta::assert_snapshot!(
                    format!("quarantine_{kind}_dialog_{name}_60x16"),
                    render_text(&app, 60, 16)
                );
                crate::render_tests::assert_dialog_keeps(&app, &wanted);
                // The label and the warning also show whole at 80x24 in
                // both languages (the English restore dialog lost its label).
                let at_80 = crate::render_tests::dialog_text(&app, 80, 24);
                for msg in &wanted {
                    let want = crate::render_tests::squash(&catalog.plain(locale, msg));
                    assert!(at_80.contains(&want), "{kind} {name} 80x24: {want}");
                }
            }
        }
    }

    /// A dialog that does not fit scrolls: the body moves with the arrow
    /// presses and stops at its ends.
    #[test]
    fn dialog_body_scrolls_when_it_does_not_fit() {
        let catalog = Catalog::new();
        let mut app = loaded_app(Locale::En);
        app.handle_key(ch('r'), &catalog);
        // Drawn once at the smallest size, so the dialog knows how far it
        // can scroll.
        let _ = render_text(&app, 60, 16);
        let max = |app: &crate::app::App| match &app.modal {
            crate::app::Modal::Dialog(dialog) => dialog.scroll_max.load(std::sync::atomic::Ordering::Relaxed),
            _ => panic!("no dialog"),
        };
        let scroll = |app: &crate::app::App| match &app.modal {
            crate::app::Modal::Dialog(dialog) => dialog.scroll,
            _ => panic!("no dialog"),
        };
        assert!(max(&app) > 0, "the restore dialog does not fit 60x16");
        app.handle_key(press(KeyCode::Down), &catalog);
        assert_eq!(scroll(&app), 1);
        for _ in 0..50 {
            app.handle_key(press(KeyCode::Down), &catalog);
        }
        assert_eq!(scroll(&app), max(&app), "stops at the end");
        app.handle_key(press(KeyCode::Up), &catalog);
        assert_eq!(scroll(&app), max(&app) - 1);
        for _ in 0..50 {
            app.handle_key(press(KeyCode::Up), &catalog);
        }
        assert_eq!(scroll(&app), 0, "stops at the start");
        // Scrolling never confirms or cancels.
        assert!(matches!(app.modal, crate::app::Modal::Dialog(_)));
        assert!(app.take_requests().is_empty());
    }

    /// UI review R2-P2-1: the label of the target field stands directly
    /// above the field, at every size.
    #[test]
    fn restore_label_stands_directly_above_the_field() {
        let catalog = Catalog::new();
        for (w, h) in [(60, 16), (80, 24)] {
            let mut app = loaded_app(Locale::En);
            app.handle_key(ch('r'), &catalog);
            let shown = render_text(&app, w, h);
            let rows: Vec<&str> = shown.lines().collect();
            let at = rows.iter().position(|r| r.contains("> _")).expect("the field");
            assert!(
                rows.get(at - 1).is_some_and(|r| r.contains("path):")),
                "{w}x{h}\n{shown}"
            );
        }
    }

    /// UI review R2-P2-2: with the field focused only the arrows are named
    /// as scroll keys (`j` and `k` are text there); on a button all four.
    #[test]
    fn scroll_hint_names_only_the_arrows_while_the_field_has_the_keyboard() {
        let catalog = Catalog::new();
        let mut app = loaded_app(Locale::En);
        app.handle_key(ch('r'), &catalog);
        let typing = render_text(&app, 60, 16);
        assert!(typing.contains("Up/Down scroll the text"), "{typing}");
        assert!(!typing.contains("j/k"), "{typing}");
        app.handle_key(press(KeyCode::Tab), &catalog);
        let buttons = render_text(&app, 60, 16);
        assert!(buttons.contains("Up/Down j/k scroll the text"), "{buttons}");
    }

    /// UI review P2-5: the footer says why `r` and `d` cannot run when the
    /// quarantine could not be read.
    #[test]
    fn unreadable_quarantine_gives_its_own_reason_in_the_footer() {
        let mut failed = quarantine_app(Locale::En);
        failed.handle_message(Message::Reply(Reply::QuarantineLoaded(Err(
            SdkError::PermissionDenied {
                operation: prx_sd_sdk::Operation::ReadQuarantine,
                path: None,
                hint: String::new(),
            },
        ))));
        let shown = render_text(&failed, 100, 30);
        assert!(shown.contains("quarantine not readable"), "{shown}");
        assert!(!shown.contains("no entry selected"), "{shown}");
    }

    /// UI review R2-P2-6: the Chinese overwrite line reads naturally.
    #[test]
    fn zh_overwrite_dialog_reads_naturally() {
        let mut app = loaded_app(Locale::ZhCn);
        restore_reply(
            &mut app,
            RestoreTarget::Original,
            RestoreOptions::new(),
            Err(SdkError::AlreadyExists {
                path: SdkPath::from(PathBuf::from("/var/www/index.php")),
            }),
        );
        let shown = render_text(&app, 80, 24);
        assert!(shown.contains("/var/www/index.php 处已有文件"), "{shown}");
    }
}
