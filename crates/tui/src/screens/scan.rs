//! Screen 2, Scan (plan 6.2).
//!
//! The target input (pre-filled from `sd tui
//! PATHS`, a paste is accepted), the recursive and list-clean toggles,
//! while it runs a gauge, rates, elapsed time and ETA, the current file and
//! the counters, a findings table that fills as the scan goes, a details
//! pane for the selected finding, the summary at the end and the list of
//! files that could not be scanned.
//!
//! The scan is a job of the SDK (`Sdk::start_scan`); the screen keeps what
//! the job reports and never blocks on it. A finding is quarantined with
//! `Q` after a confirmation. Every name and path is drawn as `SafeText`.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use prx_sd_sdk::{
    CancelToken, DetectionKind, Finding, JobKind, ScanEvent, ScanRequest, ScanSummary, SdkError, SdkPath, Verdict,
};
use ratatui::Frame;
use ratatui::layout::Rect;

use crate::app::{App, Dialog, DialogKind, Effect, Modal, StatusKind};
use crate::i18n::render::{Painted, Painter, Run};
use crate::i18n::sdk::{Localize, error_parts};
use crate::i18n::{Msg, msg};
use crate::input::TextInput;
use crate::keys;
use crate::requests::{Call, Reply, Request, ScanItem};
use crate::sanitize::{MAX_RAW_BYTES, SafeText};
use crate::screens::{count, size};
use crate::theme::Token;
use crate::wrap::wrap;

/// Rows of the findings table kept; further ones are counted (the SDK never
/// drops a finding, but the screen's memory is bounded).
pub const MAX_ROWS: usize = 10_000;
/// Entries of the error list kept.
pub const MAX_ERRORS: usize = 1_000;
/// Rows of the details pane.
const DETAILS_ROWS: usize = 6;
/// Rows the table keeps before the optional header lines are dropped.
const MIN_TABLE_ROWS: usize = 4;
/// Width of the gauge between its brackets.
const GAUGE_WIDTH: usize = 24;

/// Where the scan stands.
#[derive(Debug, Clone)]
pub enum Phase {
    /// Nothing started, or the screen was reset.
    Idle,
    /// The job was asked for and has reported nothing yet: the engine loads
    /// its signatures and rules (the first scan can take seconds).
    Starting,
    Running,
    /// Cancellation was requested; the job ends with its summary.
    Cancelling,
    /// The final summary (`cancelled` says whether it was cut short).
    Finished(Box<ScanSummary>),
    /// The job failed; the error's messages.
    Failed(Vec<Msg>),
}

impl Phase {
    /// A scan is starting, running or being cancelled.
    pub const fn active(&self) -> bool {
        matches!(self, Self::Starting | Self::Running | Self::Cancelling)
    }
}

/// What became of a finding's file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Disposition {
    Quarantining,
    Quarantined,
    /// The call failed; the file is where it was.
    NotQuarantined,
}

/// A row of the findings table.
#[derive(Debug, Clone)]
pub enum Item {
    Finding(Box<Finding>),
    /// A clean file (only with the list-clean toggle).
    Clean(SdkPath),
}

#[derive(Debug, Clone)]
pub struct Row {
    pub(crate) item: Item,
    pub(crate) disposition: Option<Disposition>,
}

/// A file that could not be scanned.
#[derive(Debug, Clone)]
pub struct FileError {
    pub(crate) path: SdkPath,
    /// Cut to the raw-input bound when it is stored.
    pub(crate) message: String,
}

/// The counters of the last `Progress` event.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    pub(crate) scanned: u64,
    pub(crate) planned: u64,
    pub(crate) bytes: u64,
    pub(crate) threats: u64,
    pub(crate) errors: u64,
}

/// Which list the table area shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    Findings,
    Errors,
}

/// The two switches of a scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanOptions {
    pub(crate) recursive: bool,
    pub(crate) report_clean: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            recursive: true,
            report_clean: false,
        }
    }
}

/// The Scan screen's state.
#[derive(Debug, Clone)]
pub struct ScanScreen {
    pub(crate) target: TextInput,
    /// The target input has the keyboard.
    pub(crate) editing: bool,
    pub(crate) options: ScanOptions,
    pub(crate) phase: Phase,
    pub(crate) counters: Counters,
    pub(crate) current: Option<SdkPath>,
    pub(crate) rows: Vec<Row>,
    pub(crate) rows_dropped: u64,
    pub(crate) errors: Vec<FileError>,
    pub(crate) errors_dropped: u64,
    pub(crate) view: View,
    pub(crate) selected: usize,
    pub(crate) error_selected: usize,
    pub(crate) details: bool,
    pub(crate) cancel: Option<CancelToken>,
    pub(crate) started: Option<Instant>,
    /// The time of the last tick; elapsed time and rates are computed from
    /// it, so drawing stays a pure function of the state.
    pub(crate) now: Option<Instant>,
}

impl ScanScreen {
    /// The idle screen. `prefill` (the paths of `sd tui PATHS`) goes into the
    /// target input; the second value is the number of paths that could not
    /// be shown because their name holds the list separator.
    pub fn new(prefill: &[PathBuf]) -> (Self, usize) {
        let mut target = TextInput::default();
        let (text, dropped) = join_targets(prefill);
        target.set(&text);
        (
            Self {
                target,
                editing: false,
                options: ScanOptions::default(),
                phase: Phase::Idle,
                counters: Counters::default(),
                current: None,
                rows: Vec::new(),
                rows_dropped: 0,
                errors: Vec::new(),
                errors_dropped: 0,
                view: View::Findings,
                selected: 0,
                error_selected: 0,
                details: false,
                cancel: None,
                started: None,
                now: None,
            },
            dropped,
        )
    }

    /// Forget the last run's results (the target and the toggles stay).
    fn reset_run(&mut self) {
        self.counters = Counters::default();
        self.current = None;
        self.rows.clear();
        self.rows_dropped = 0;
        self.errors.clear();
        self.errors_dropped = 0;
        self.view = View::Findings;
        self.selected = 0;
        self.error_selected = 0;
        self.cancel = None;
        self.started = None;
        self.now = None;
    }

    /// The selected row's finding, when it is one.
    fn selected_finding(&self) -> Option<(usize, &Finding)> {
        match self.rows.get(self.selected) {
            Some(Row {
                item: Item::Finding(f), ..
            }) => Some((self.selected, f)),
            _ => None,
        }
    }

    /// Time since the scan started, as of the last tick.
    fn elapsed(&self) -> Duration {
        match (self.started, self.now) {
            (Some(start), Some(now)) => now.saturating_duration_since(start),
            _ => Duration::ZERO,
        }
    }

    /// Percent done from the counters, when the plan is known.
    fn percent(&self) -> Option<u8> {
        let c = self.counters;
        (c.planned > 0).then(|| u8::try_from((c.scanned.saturating_mul(100) / c.planned).min(100)).unwrap_or(100))
    }
}

/// The list separator of the platform's path lists (`:` or `;`).
const fn separator() -> char {
    if cfg!(windows) { ';' } else { ':' }
}

/// The targets as the input's text, and how many paths were left out
/// because their name holds the separator.
fn join_targets(paths: &[PathBuf]) -> (String, usize) {
    let mut parts: Vec<String> = Vec::new();
    let mut dropped = 0;
    for path in paths {
        match path.to_str() {
            Some(text) if !text.contains(separator()) => parts.push(text.to_string()),
            _ => dropped += 1,
        }
    }
    (parts.join(&separator().to_string()), dropped)
}

/// The targets of the input's text: its parts, empty ones left out.
fn split_targets(text: &str) -> Vec<PathBuf> {
    text.split(separator())
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(PathBuf::from)
        .collect()
}

impl App {
    /// `Enter`: start the scan; with no target yet, move to the input.
    pub(crate) fn scan_start(&mut self) -> Effect {
        if let Some(reason) = start_unavailable(self) {
            self.push_status(StatusKind::Warning, vec![msg::palette_scan_start_title(), reason]);
            return Effect::Redraw;
        }
        let targets = split_targets(self.scan.target.text());
        if targets.is_empty() {
            self.scan.editing = true;
            return Effect::Redraw;
        }
        self.scan.editing = false;
        self.scan.reset_run();
        self.scan.phase = Phase::Starting;
        self.scan.started = Some(Instant::now());
        self.scan.now = self.scan.started;
        self.set_job(JobKind::Scan, None);
        self.outbox.push(Request::StartScan(ScanRequest {
            targets,
            recursive: self.scan.options.recursive,
            report_clean: self.scan.options.report_clean,
            ..ScanRequest::default()
        }));
        Effect::Redraw
    }

    /// The job exists: keep its cancel token.
    pub(crate) fn scan_started(&mut self, cancel: CancelToken) {
        self.scan.cancel = Some(cancel);
    }

    /// `x`: cancel the running scan.
    pub(crate) fn scan_cancel(&mut self) -> Effect {
        if let Some(cancel) = &self.scan.cancel {
            cancel.cancel();
        }
        if matches!(self.scan.phase, Phase::Starting | Phase::Running) {
            self.scan.phase = Phase::Cancelling;
        }
        Effect::Redraw
    }

    pub(crate) const fn scan_target(&mut self) -> Effect {
        self.scan.editing = true;
        Effect::Redraw
    }

    pub(crate) const fn scan_toggle_recursive(&mut self) -> Effect {
        self.scan.options.recursive = !self.scan.options.recursive;
        Effect::Redraw
    }

    pub(crate) const fn scan_toggle_report_clean(&mut self) -> Effect {
        self.scan.options.report_clean = !self.scan.options.report_clean;
        Effect::Redraw
    }

    pub(crate) const fn scan_toggle_details(&mut self) -> Effect {
        self.scan.details = !self.scan.details;
        Effect::Redraw
    }

    pub(crate) const fn scan_toggle_errors(&mut self) -> Effect {
        self.scan.view = match self.scan.view {
            View::Findings => View::Errors,
            View::Errors => View::Findings,
        };
        Effect::Redraw
    }

    /// `Q`: ask before quarantining the selected finding.
    pub(crate) fn scan_quarantine(&mut self) -> Effect {
        let Some((row, finding)) = self.scan.selected_finding() else {
            return Effect::None;
        };
        let finding = Box::new(finding.clone());
        self.modal = Modal::Dialog(Box::new(Dialog::new(DialogKind::QuarantineFinding { row, finding })));
        Effect::Redraw
    }

    /// The user confirmed: mark the row and ask for the call.
    pub(crate) fn scan_quarantine_confirmed(&mut self, row: usize, finding: Box<Finding>) -> Effect {
        if let Some(r) = self.scan.rows.get_mut(row) {
            r.disposition = Some(Disposition::Quarantining);
        }
        self.outbox.push(Request::Call(Call::QuarantineFinding(finding)));
        Effect::Redraw
    }

    /// Keys while the target input has the keyboard. `Enter` starts the
    /// scan, `Esc` leaves the input; editing keys edit; a control chord
    /// (`Ctrl-P`, `Ctrl-L`) is left to the global bindings, and anything
    /// else is ignored, so no key reaches an action by accident.
    pub(crate) fn scan_input_key(&mut self, name: &str, key: &crossterm::event::KeyEvent) -> Option<Effect> {
        let mut capped = false;
        if self.scan.target.key(key, &mut capped) {
            if capped {
                self.push_status(
                    StatusKind::Warning,
                    vec![msg::common_input_capped(count(crate::input::MAX_CHARS))],
                );
            }
            return Some(Effect::Redraw);
        }
        match name {
            keys::ESC => {
                self.scan.editing = false;
                Some(Effect::Redraw)
            }
            keys::ENTER => Some(self.scan_start()),
            _ if name.starts_with("Ctrl-") => None,
            _ => Some(Effect::None),
        }
    }

    /// A paste into the target input: inserted as text, capped.
    pub(crate) fn scan_paste(&mut self, text: &str) -> Effect {
        if self.scan.target.insert(text) {
            self.push_status(
                StatusKind::Warning,
                vec![msg::common_input_capped(count(crate::input::MAX_CHARS))],
            );
        }
        Effect::Redraw
    }

    /// Movement keys: the selection of the table, or the error list.
    pub(crate) fn scan_scroll(&mut self, name: &str) -> bool {
        let (selected, len) = match self.scan.view {
            View::Findings => (&mut self.scan.selected, self.scan.rows.len()),
            View::Errors => (&mut self.scan.error_selected, self.scan.errors.len()),
        };
        let moved = crate::app::scroll(selected, name, false);
        *selected = (*selected).min(len.saturating_sub(1));
        moved
    }

    /// An item of the running scan.
    pub(crate) fn handle_scan_item(&mut self, item: ScanItem) -> Effect {
        match item {
            ScanItem::Event(event) => self.scan_event(event),
            ScanItem::Ended(Ok(summary)) => {
                if matches!(self.scan.phase, Phase::Finished(_)) {
                    return Effect::None;
                }
                self.scan_finished(Box::new(summary));
                Effect::Redraw
            }
            ScanItem::Ended(Err(err)) => {
                tracing::warn!(error = %err, "scan failed");
                self.scan_failed(&err);
                Effect::Redraw
            }
        }
    }

    fn scan_event(&mut self, event: ScanEvent) -> Effect {
        if !self.scan.phase.active() {
            return Effect::None;
        }
        if self.scan.phase_is_starting() {
            self.scan.phase = Phase::Running;
        }
        match event {
            ScanEvent::Progress {
                scanned,
                planned,
                bytes,
                threats,
                errors,
                current,
            } => {
                self.scan.counters = Counters {
                    scanned,
                    planned,
                    bytes,
                    threats,
                    errors,
                };
                self.scan.current = current;
                let percent = self.scan.percent();
                self.set_job(JobKind::Scan, percent);
            }
            ScanEvent::Finding(finding) => self.scan.push_row(Item::Finding(Box::new(finding))),
            ScanEvent::Clean { path } => self.scan.push_row(Item::Clean(path)),
            ScanEvent::FileError { path, message } => self.scan.push_error(path, &message),
            ScanEvent::Finished(summary) => self.scan_finished(Box::new(summary)),
            // An event this version does not know: nothing to show.
            _ => {}
        }
        Effect::Redraw
    }

    fn scan_finished(&mut self, summary: Box<ScanSummary>) {
        self.scan.counters = Counters {
            scanned: summary.scanned,
            planned: summary.scanned.max(self.scan.counters.planned),
            bytes: summary.bytes,
            threats: summary.suspicious.saturating_add(summary.malicious),
            errors: summary.errors,
        };
        self.scan.current = None;
        self.scan.phase = Phase::Finished(summary);
        self.scan.cancel = None;
        self.end_job(JobKind::Scan);
    }

    fn scan_failed(&mut self, err: &SdkError) {
        let mut parts = error_parts(err, &self.hint);
        // Name the path the user typed when the SDK's message does not.
        let target = self.scan.target.text().trim();
        if matches!(err, SdkError::InvalidInput { .. }) && !target.is_empty() {
            parts.push(msg::errors_path(&SafeText::new_capped(target)));
        }
        self.push_status(StatusKind::Error, parts.clone());
        self.scan.phase = Phase::Failed(parts);
        self.scan.current = None;
        self.scan.cancel = None;
        self.end_job(JobKind::Scan);
    }

    /// The result of `quarantine_finding`.
    pub(crate) fn handle_quarantine_finding_reply(
        &mut self,
        finding: &Finding,
        result: Result<prx_sd_sdk::QuarantineId, SdkError>,
    ) -> Effect {
        let disposition = match result {
            Ok(id) => {
                self.push_status(
                    StatusKind::Info,
                    vec![msg::scan_quarantined(&SafeText::from_path(finding.path.as_path()))],
                );
                tracing::info!(id = %id, "finding quarantined");
                Disposition::Quarantined
            }
            Err(err) => {
                tracing::warn!(error = %err, "quarantine of a finding failed");
                let mut parts = vec![msg::scan_quarantine_failed(&SafeText::from_path(
                    finding.path.as_path(),
                ))];
                parts.extend(error_parts(&err, &self.hint));
                self.push_status(StatusKind::Error, parts);
                Disposition::NotQuarantined
            }
        };
        // The row is found by its finding, not by position: the table may
        // have grown meanwhile (a row is never removed).
        if let Some(row) = self
            .scan
            .rows
            .iter_mut()
            .find(|r| matches!(&r.item, Item::Finding(f) if **f == *finding))
        {
            row.disposition = Some(disposition);
        }
        Effect::Redraw
    }

    /// A tick: the running scan's elapsed time moves on.
    pub(crate) const fn scan_tick(&mut self, now: Instant) -> Effect {
        if self.scan.phase.active() {
            self.scan.now = Some(now);
            Effect::Redraw
        } else {
            Effect::None
        }
    }

    /// The reply to a call of this screen.
    pub(crate) fn handle_reply(&mut self, reply: Reply) -> Effect {
        match reply {
            Reply::QuarantineFinding { finding, result } => self.handle_quarantine_finding_reply(&finding, result),
            other => self.handle_quarantine_reply(other),
        }
    }

    /// Cancel the scan when the TUI ends.
    pub(crate) fn scan_cancel_on_exit(&self) {
        if let Some(cancel) = &self.scan.cancel {
            cancel.cancel();
        }
    }
}

impl ScanScreen {
    const fn phase_is_starting(&self) -> bool {
        matches!(self.phase, Phase::Starting)
    }

    fn push_row(&mut self, item: Item) {
        if self.rows.len() >= MAX_ROWS {
            self.rows_dropped = self.rows_dropped.saturating_add(1);
        } else {
            self.rows.push(Row {
                item,
                disposition: None,
            });
        }
    }

    fn push_error(&mut self, path: SdkPath, message: &str) {
        if self.errors.len() >= MAX_ERRORS {
            self.errors_dropped = self.errors_dropped.saturating_add(1);
            return;
        }
        let mut end = message.len().min(MAX_RAW_BYTES);
        while !message.is_char_boundary(end) {
            end -= 1;
        }
        self.errors.push(FileError {
            path,
            message: message.get(..end).unwrap_or_default().to_string(),
        });
    }
}

/// Why `Enter` cannot start a scan now.
pub fn start_unavailable(app: &App) -> Option<Msg> {
    // A scan opens the signature database by path and may create it: not
    // under the poll gate (audit F-1).
    if let Some(reason) = crate::screens::gate_reason(app) {
        return Some(reason);
    }
    app.scan.phase.active().then(msg::palette_reason_scan_running)
}

/// Why the cancel action is unavailable.
pub const fn cancel_unavailable(app: &App) -> Option<Msg> {
    if matches!(app.scan.phase, Phase::Starting | Phase::Running) {
        None
    } else {
        Some(msg::palette_reason_no_scan())
    }
}

/// Why the toggles are unavailable (they apply to the next scan).
pub fn toggle_unavailable(app: &App) -> Option<Msg> {
    app.scan.phase.active().then(msg::palette_reason_scan_running)
}

/// Why quarantining the selected finding is unavailable.
pub fn quarantine_unavailable(app: &App) -> Option<Msg> {
    if app.scan.view != View::Findings {
        return Some(msg::palette_reason_no_finding());
    }
    match app.scan.rows.get(app.scan.selected) {
        Some(Row {
            item: Item::Finding(_),
            disposition: None | Some(Disposition::NotQuarantined),
        }) => None,
        Some(Row {
            item: Item::Finding(_), ..
        }) => Some(msg::palette_reason_already_quarantined()),
        _ => Some(msg::palette_reason_no_finding()),
    }
}

// ---------------------------------------------------------------------
// Drawing
// ---------------------------------------------------------------------

const fn verdict_token(verdict: Verdict) -> Token {
    match verdict {
        Verdict::Malicious => Token::VerdictMalicious,
        Verdict::Suspicious => Token::VerdictSuspicious,
        Verdict::Clean => Token::VerdictClean,
    }
}

/// `m:ss`, or `h:mm:ss` from an hour on.
fn clock(duration: Duration) -> SafeText {
    let secs = duration.as_secs();
    let text = if secs >= 3600 {
        format!("{}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60)
    } else {
        format!("{}:{:02}", secs / 60, secs % 60)
    };
    SafeText::new(&text)
}

/// A number with one decimal from tenths.
fn tenths(value: u64) -> SafeText {
    SafeText::new(&format!("{}.{}", value / 10, value % 10))
}

fn gauge(p: &Painter<'_>, percent: u8) -> Vec<Run> {
    let filled = usize::from(percent) * GAUGE_WIDTH / 100;
    vec![
        Run::Text(SafeText::new("["), Token::TextMuted),
        Run::Text(SafeText::new(&"#".repeat(filled)), Token::Progress),
        Run::Text(SafeText::new(&"-".repeat(GAUGE_WIDTH - filled)), Token::TextDim),
        Run::Text(SafeText::new("]"), Token::TextMuted),
        Run::Pad(1, Token::Surface),
        p.run(&msg::scan_percent(u64::from(percent)), Token::Text),
    ]
}

/// The line with the target path and its input.
fn target_line(s: &ScanScreen, p: &Painter<'_>, w: usize) -> Painted {
    let label = p.run(
        &msg::scan_target_label(),
        if s.editing { Token::Accent } else { Token::TextMuted },
    );
    let room = w.saturating_sub(label.width());
    let mut runs = vec![label];
    if s.target.is_empty() && !s.editing {
        runs.push(p.run(
            &msg::scan_target_placeholder(&SafeText::new(keys::TARGET)),
            Token::TextDim,
        ));
    } else {
        runs.extend(s.target.runs(s.editing, room, p.marker()));
    }
    p.fit(runs, w)
}

/// One switch of the option line: `[x] Label (key)`.
fn toggle(p: &Painter<'_>, on: bool, label: &Msg, key: &str) -> Vec<Run> {
    vec![
        Run::Text(SafeText::new(if on { "[x]" } else { "[ ]" }), Token::Text),
        Run::Pad(1, Token::Surface),
        p.run(label, Token::Text),
        Run::Pad(1, Token::Surface),
        Run::Text(SafeText::new(&format!("({key})")), Token::KeyHint),
    ]
}

fn options_line(s: &ScanScreen, p: &Painter<'_>, w: usize) -> Painted {
    let mut runs = toggle(p, s.options.recursive, &msg::scan_option_recursive(), keys::RECURSIVE);
    runs.push(Run::Pad(3, Token::Surface));
    runs.extend(toggle(
        p,
        s.options.report_clean,
        &msg::scan_option_report_clean(),
        keys::REPORT_CLEAN,
    ));
    p.fit(runs, w)
}

/// The lines above the table, each with a priority: when the terminal is
/// short, the lines with the highest number go first.
fn header_lines(app: &App, p: &Painter<'_>, w: usize) -> Vec<(u8, Painted)> {
    let s = &app.scan;
    let mut out: Vec<(u8, Painted)> = vec![
        (0, target_line(s, p, w)),
        (0, options_line(s, p, w)),
        (3, Painted::default()),
    ];
    match &s.phase {
        Phase::Idle => out.push((
            0,
            p.fit(
                vec![p.run(
                    &msg::scan_idle(&SafeText::new(keys::TARGET), &SafeText::new(keys::ENTER)),
                    Token::TextMuted,
                )],
                w,
            ),
        )),
        Phase::Starting => out.push((0, p.fit(vec![p.run(&msg::scan_loading(), Token::Progress)], w))),
        Phase::Running | Phase::Cancelling => running_lines(s, p, w, &mut out),
        Phase::Finished(summary) => finished_lines(summary, p, w, &mut out),
        Phase::Failed(parts) => out.extend(crate::screens::error_block(p, parts, w).into_iter().map(|l| (0, l))),
    }
    out
}

fn running_lines(s: &ScanScreen, p: &Painter<'_>, w: usize, out: &mut Vec<(u8, Painted)>) {
    let c = s.counters;
    let mut runs = if matches!(s.phase, Phase::Cancelling) {
        vec![p.run(&msg::scan_cancelling(), Token::Warning)]
    } else if let Some(percent) = s.percent() {
        gauge(p, percent)
    } else {
        vec![p.run(&msg::scan_counting(), Token::Progress)]
    };
    if c.planned > 0 {
        runs.push(Run::Pad(2, Token::Surface));
        runs.push(p.run(&msg::scan_files_of(c.scanned, c.planned), Token::Text));
    }
    out.push((0, p.fit(runs, w)));

    // Rates, elapsed time and ETA, from the counters and the last tick.
    let elapsed = s.elapsed();
    let ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX).max(1);
    let files_x10 = c.scanned.saturating_mul(10_000) / ms;
    let mib_x10 = c.bytes.saturating_mul(10_000) / ms / 1_048_576;
    let eta = if c.scanned > 0 && c.planned > c.scanned && elapsed.as_secs() > 0 {
        let left = c.planned - c.scanned;
        let secs = left.saturating_mul(ms) / c.scanned / 1000;
        clock(Duration::from_secs(secs))
    } else {
        SafeText::new("-")
    };
    out.push((
        2,
        p.fit(
            vec![p.run(
                &msg::scan_stats(
                    &tenths(files_x10),
                    &tenths(mib_x10),
                    &SafeText::new("MiB"),
                    &clock(elapsed),
                    &eta,
                ),
                Token::TextMuted,
            )],
            w,
        ),
    ));
    if let Some(current) = &s.current {
        let label = p.run(&msg::scan_current_label(), Token::TextMuted);
        let room = w.saturating_sub(label.width());
        let path = SafeText::from_path(current.as_path()).truncate_middle(room, p.marker());
        out.push((1, p.fit(vec![label, Run::Text(path, Token::Text)], w)));
    }
    out.push((
        1,
        p.fit(
            vec![p.run(&msg::scan_counters(c.threats, c.errors), counters_token(c))],
            w,
        ),
    ));
}

const fn counters_token(c: Counters) -> Token {
    if c.threats > 0 {
        Token::VerdictMalicious
    } else {
        Token::Text
    }
}

fn finished_lines(summary: &ScanSummary, p: &Painter<'_>, w: usize, out: &mut Vec<(u8, Painted)>) {
    let headline = if summary.cancelled {
        p.run(&msg::scan_cancelled(), Token::Warning)
    } else if summary.suspicious.saturating_add(summary.malicious) == 0 {
        p.run(&msg::scan_finished_clean(), Token::Success)
    } else {
        p.run(&msg::scan_finished_threats(), Token::VerdictMalicious)
    };
    out.push((0, p.fit(vec![headline], w).bold()));
    let (size, unit) = size(summary.bytes);
    out.push((
        0,
        p.fit(
            vec![p.run(
                &msg::scan_summary(
                    summary.scanned,
                    summary.malicious,
                    summary.suspicious,
                    summary.errors,
                    &size,
                    &unit,
                    &clock(Duration::from_millis(summary.elapsed_ms)),
                ),
                Token::Text,
            )],
            w,
        ),
    ));
    let skipped = summary
        .skipped_default_exclusion
        .saturating_add(summary.skipped_user_exclusion)
        .saturating_add(summary.skipped_too_large);
    if skipped > 0 {
        out.push((
            2,
            p.fit(
                vec![p.run(&msg::scan_skipped(skipped, summary.skipped_too_large), Token::TextMuted)],
                w,
            ),
        ));
    }
}

/// One table row: mark, verdict, threat, path, and the state of the file.
fn finding_row(p: &Painter<'_>, row: &Row, widths: (usize, usize), selected: bool, w: usize) -> Painted {
    let base = if selected { Token::Selection } else { Token::Surface };
    let (verdict, threat, path) = match &row.item {
        Item::Finding(f) => (
            f.verdict.msg(),
            f.threat_name
                .as_deref()
                .map_or_else(SafeText::default, SafeText::new_capped),
            SafeText::from_path(f.path.as_path()),
        ),
        Item::Clean(path) => (
            Verdict::Clean.msg(),
            SafeText::default(),
            SafeText::from_path(path.as_path()),
        ),
    };
    let token_of = |v: Token| if selected { Token::Selection } else { v };
    let verdict_token_ = match &row.item {
        Item::Finding(f) => verdict_token(f.verdict),
        Item::Clean(_) => Token::VerdictClean,
    };
    let state = row.disposition.as_ref().map(|d| match d {
        Disposition::Quarantining => (msg::scan_row_quarantining(), Token::Progress),
        Disposition::Quarantined => (msg::scan_row_quarantined(), Token::Success),
        Disposition::NotQuarantined => (msg::scan_row_not_quarantined(), Token::Warning),
    });
    let state_text = state.as_ref().map(|(m, t)| (p.text(m).0, *t));
    let state_width = state_text.as_ref().map_or(0, |(t, _)| t.width() + 1);
    let (vw, tw) = widths;
    let path_room = w.saturating_sub(2 + vw + 1 + tw + 1 + state_width);
    let mark = if selected {
        Run::Text(SafeText::new(p.marker().current()), Token::Selection)
    } else {
        Run::Pad(1, base)
    };
    let (verdict_text, _) = p.text(&verdict);
    let mut runs = vec![
        mark,
        Run::Pad(1, base),
        Run::Text(verdict_text.truncate_end(vw, p.marker()), token_of(verdict_token_)),
    ];
    runs.push(Run::Pad(vw.saturating_sub(p.width(&verdict)) + 1, base));
    runs.push(Run::Text(threat.truncate_end(tw, p.marker()), token_of(Token::Text)));
    runs.push(Run::Pad(
        tw.saturating_sub(threat.truncate_end(tw, p.marker()).width()) + 1,
        base,
    ));
    runs.push(Run::Text(
        path.truncate_middle(path_room, p.marker()),
        token_of(Token::Text),
    ));
    let used: usize = runs.iter().map(Run::width).sum();
    if let Some((text, token)) = state_text {
        runs.push(Run::Pad(w.saturating_sub(used + text.width()), base));
        runs.push(Run::Text(text, token_of(token)));
    } else {
        runs.push(Run::Pad(w.saturating_sub(used), base));
    }
    p.fit(runs, w)
}

/// Column widths of the findings table: the widest verdict word, and about
/// a third of the rest for the threat name.
fn finding_widths(p: &Painter<'_>, w: usize) -> (usize, usize) {
    let verdict = [Verdict::Malicious, Verdict::Suspicious, Verdict::Clean]
        .iter()
        .map(|v| p.width(&v.msg()))
        .max()
        .unwrap_or(10)
        .min(14);
    let threat = (w.saturating_sub(verdict + 4) / 3).clamp(8, 32);
    (verdict, threat)
}

/// The column titles of the findings table.
fn findings_header(p: &Painter<'_>, widths: (usize, usize), w: usize) -> Painted {
    let title = |m: &Msg, width: usize| -> Vec<Run> {
        let text = p.text(m).0.truncate_end(width, p.marker());
        let pad = width.saturating_sub(text.width()) + 1;
        vec![Run::Text(text, Token::TextMuted), Run::Pad(pad, Token::Surface)]
    };
    let mut runs = vec![Run::Pad(2, Token::Surface)];
    runs.extend(title(&msg::scan_col_verdict(), widths.0));
    runs.extend(title(&msg::scan_col_threat(), widths.1));
    runs.push(p.run(&msg::scan_col_path(), Token::TextMuted));
    p.fit(runs, w)
}

/// A line of a table that says there is nothing to list.
fn table_note(p: &Painter<'_>, m: &Msg, token: Token, w: usize) -> Painted {
    p.fit(vec![Run::Pad(2, Token::Surface), p.run(m, token)], w)
}

fn findings_table(app: &App, p: &Painter<'_>, w: usize, rows: usize) -> Vec<Painted> {
    let s = &app.scan;
    let widths = finding_widths(p, w);
    let mut out = vec![findings_header(p, widths, w)];
    let body = rows.saturating_sub(1);
    if s.rows.is_empty() {
        if body > 0 {
            let empty = match s.phase {
                Phase::Idle | Phase::Failed(_) => msg::scan_no_findings_yet(),
                Phase::Starting | Phase::Running | Phase::Cancelling => msg::scan_no_findings_so_far(),
                Phase::Finished(_) => msg::scan_no_findings(),
            };
            out.push(table_note(p, &empty, Token::TextMuted, w));
        }
        return out;
    }
    let selected = s.selected.min(s.rows.len() - 1);
    let first = selected.saturating_sub(body.saturating_sub(1));
    out.extend(
        s.rows
            .iter()
            .enumerate()
            .skip(first)
            .take(body)
            .map(|(i, row)| finding_row(p, row, widths, i == selected, w)),
    );
    if s.rows_dropped > 0 && out.len() < rows {
        out.push(table_note(
            p,
            &msg::scan_rows_dropped(s.rows_dropped),
            Token::Warning,
            w,
        ));
    }
    out
}

/// One line of the error list: the path, then what went wrong.
fn error_row(p: &Painter<'_>, e: &FileError, selected: bool, w: usize) -> Painted {
    let base = if selected { Token::Selection } else { Token::Surface };
    let token = if selected { Token::Selection } else { Token::Text };
    let room = w.saturating_sub(4);
    let path_room = (room / 2).max(8).min(room);
    let mark = if selected {
        Run::Text(SafeText::new(p.marker().current()), Token::Selection)
    } else {
        Run::Pad(1, base)
    };
    let path = SafeText::from_path(e.path.as_path()).truncate_middle(path_room, p.marker());
    let used = 2 + path.width() + 2;
    let message = SafeText::new_capped(&e.message).truncate_end(w.saturating_sub(used), p.marker());
    p.fit(
        vec![
            mark,
            Run::Pad(1, base),
            Run::Text(path, token),
            Run::Pad(2, base),
            Run::Text(message, token),
        ],
        w,
    )
}

fn errors_table(app: &App, p: &Painter<'_>, w: usize, rows: usize) -> Vec<Painted> {
    let s = &app.scan;
    let total = count(s.errors.len()).saturating_add(s.errors_dropped);
    let mut out = vec![p.fit(vec![p.run(&msg::scan_errors_heading(total), Token::Accent)], w)];
    let body = rows.saturating_sub(1);
    if s.errors.is_empty() {
        if body > 0 {
            out.push(table_note(p, &msg::scan_no_errors(), Token::TextMuted, w));
        }
        return out;
    }
    let selected = s.error_selected.min(s.errors.len() - 1);
    let first = selected.saturating_sub(body.saturating_sub(1));
    out.extend(
        s.errors
            .iter()
            .enumerate()
            .skip(first)
            .take(body)
            .map(|(i, e)| error_row(p, e, i == selected, w)),
    );
    out
}

fn table_lines(app: &App, p: &Painter<'_>, w: usize, rows: usize) -> Vec<Painted> {
    if rows == 0 {
        return Vec::new();
    }
    match app.scan.view {
        View::Findings => findings_table(app, p, w, rows),
        View::Errors => errors_table(app, p, w, rows),
    }
}

/// The details of the selected finding, wrapped, at most `rows` lines.
fn details_lines(app: &App, p: &Painter<'_>, w: usize, rows: usize) -> Vec<Painted> {
    let mut out = vec![p.fit(vec![p.run(&msg::scan_details_heading(), Token::Accent)], w)];
    let Some((_, finding)) = app.scan.selected_finding() else {
        out.push(p.fit(
            vec![
                Run::Pad(2, Token::Surface),
                p.run(&msg::scan_details_none(), Token::TextMuted),
            ],
            w,
        ));
        out.truncate(rows);
        return out;
    };
    let threat = finding
        .threat_name
        .as_deref()
        .map_or_else(SafeText::default, SafeText::new_capped);
    let kind = finding
        .detection
        .map_or_else(msg::scan_details_kind_unknown, |k: DetectionKind| k.msg());
    let mut pieces: Vec<(Msg, SafeText)> = vec![
        (msg::scan_details_verdict_label(), p.text(&finding.verdict.msg()).0),
        (
            msg::scan_details_path_label(),
            SafeText::from_path(finding.path.as_path()),
        ),
        (msg::scan_details_threat_label(), threat),
        (msg::scan_details_kind_label(), p.text(&kind).0),
    ];
    for detail in &finding.details {
        pieces.push((msg::scan_details_note_label(), SafeText::new_capped(detail)));
    }
    for (label, value) in pieces {
        let (label, _) = p.text(&label);
        let indent = 2 + label.width() + 1;
        let mut first = true;
        for line in wrap(&value, &[], w.saturating_sub(indent).max(1)) {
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
                    Run::Pad(1, Token::Surface),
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
    let details_rows = if app.scan.details && app.scan.view == View::Findings {
        DETAILS_ROWS.min(h / 3)
    } else {
        0
    };
    let mut header = header_lines(app, p, w);
    // A short terminal gives up the optional lines before the table.
    while h.saturating_sub(header.len() + details_rows) < MIN_TABLE_ROWS {
        let Some(worst) = header
            .iter()
            .map(|(priority, _)| *priority)
            .max()
            .filter(|priority| *priority > 0)
        else {
            break;
        };
        if let Some(at) = header.iter().rposition(|(priority, _)| *priority == worst) {
            header.remove(at);
        }
    }
    let mut out: Vec<Painted> = header.into_iter().map(|(_, line)| line).collect();
    let table_rows = h.saturating_sub(out.len() + details_rows);
    out.extend(table_lines(app, p, w, table_rows));
    if details_rows > 0 {
        while out.len() + details_rows < h {
            out.push(Painted::default());
        }
        out.extend(details_lines(app, p, w, details_rows));
    }
    out.truncate(h);
    out
}

/// Draw the Scan screen's body.
pub fn render(app: &App, p: &Painter<'_>, frame: &mut Frame<'_>, area: Rect) {
    let all = lines(app, p, usize::from(area.width), usize::from(area.height));
    p.render(frame, all, area);
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, reason = "tests compare the visible text")]
pub mod tests {
    use std::fs;
    use std::path::Path;

    use crossterm::event::KeyCode;
    use prx_sd_sdk::{Sdk, SdkOptions};
    use tokio::time::timeout;

    use super::*;
    use crate::app::tests::{ch, ctrl, fixture, press, sublime};
    use crate::app::{Button, Message};
    use crate::i18n::{Catalog, Locale};
    use crate::render_tests::render_text;
    use crate::requests::ScanRun;
    use crate::sanitize::tests::hostile_paths;
    use crate::screen::Screen;
    use crate::source::{SdkSource, Source};

    /// A finding from JSON (the SDK type is non-exhaustive).
    pub fn finding(path: &str, name: &str, verdict: &str) -> Finding {
        serde_json::from_value(serde_json::json!({
            "path": path,
            "verdict": verdict,
            "detection": "yara_rule",
            "threat_name": name,
            "details": ["matched string at offset 4"],
            "scan_time_ms": 3,
        }))
        .unwrap()
    }

    /// A summary from JSON.
    pub fn summary(scanned: u64, malicious: u64, errors: u64, cancelled: bool) -> ScanSummary {
        serde_json::from_value(serde_json::json!({
            "targets": ["/srv/data"],
            "scanned": scanned,
            "clean": scanned - malicious - errors,
            "suspicious": 0,
            "malicious": malicious,
            "errors": errors,
            "bytes": 3_145_728,
            "elapsed_ms": 65_000,
            "cancelled": cancelled,
        }))
        .unwrap()
    }

    pub fn scan_app(locale: Locale) -> App {
        let mut app = fixture(locale, sublime());
        app.screen = Screen::Scan;
        app
    }

    /// The Scan screen's states for the pseudo-locale test: fixture data
    /// that contains no ASCII letters (paths `/ж/ж-1.bin`, threat names
    /// `Ж.Ж-1`), so any run of ASCII letters on screen is untranslated text.
    pub fn pseudo_states() -> Vec<App> {
        let cyrillic = |app: &mut App| {
            app.scan.target.set("/\u{436}/\u{434}");
            app.scan.current = Some(SdkPath::from(PathBuf::from("/\u{436}/\u{436}-2.\u{436}")));
            let mut f = finding("/\u{436}/\u{436}-1.\u{436}", "\u{416}.\u{416}-1", "malicious");
            f.details = vec!["\u{436}".into()];
            app.scan.rows.push(Row {
                item: Item::Finding(Box::new(f)),
                disposition: Some(Disposition::NotQuarantined),
            });
            app.scan.errors.push(FileError {
                path: SdkPath::from(PathBuf::from("/\u{436}/\u{436}-3.\u{436}")),
                message: "\u{436}".into(),
            });
        };
        let mut states = Vec::new();
        let mut idle = scan_app(Locale::EnXa);
        cyrillic(&mut idle);
        states.push(idle.clone());
        let mut empty = scan_app(Locale::EnXa);
        empty.scan.target.set("/\u{436}");
        states.push(empty);
        let mut running = running_app(Locale::EnXa);
        running.scan.rows.clear();
        running.scan.errors.clear();
        cyrillic(&mut running);
        states.push(running.clone());
        let mut details = running.clone();
        details.scan.details = true;
        states.push(details);
        let mut errors = running.clone();
        errors.scan.view = View::Errors;
        states.push(errors);
        let mut finished = running.clone();
        finished.handle_message(Message::Scan(ScanItem::Event(ScanEvent::Finished(summary(
            42, 1, 1, false,
        )))));
        states.push(finished);
        let mut cancelled = running.clone();
        cancelled.handle_message(Message::Scan(ScanItem::Event(ScanEvent::Finished(summary(
            42, 1, 1, true,
        )))));
        states.push(cancelled);
        let mut cancelling = running.clone();
        cancelling.scan.phase = Phase::Cancelling;
        states.push(cancelling);
        let mut starting = idle;
        starting.scan.phase = Phase::Starting;
        states.push(starting);
        let mut failed = running.clone();
        failed.handle_message(Message::Scan(ScanItem::Ended(Err(SdkError::Refused {
            reason: prx_sd_sdk::Refusal::SystemDirectory,
            path: Some(SdkPath::from(PathBuf::from("/\u{436}"))),
            detail: None,
        }))));
        states.push(failed);
        let mut dialog = running;
        dialog.handle_key(ch('Q'), &Catalog::new());
        states.push(dialog);
        states
    }

    /// A scan under way: 42 of 100 files in 21 s, two findings, one error.
    pub fn running_app(locale: Locale) -> App {
        let mut app = scan_app(locale);
        app.scan.target.set("/srv/data");
        app.scan.phase = Phase::Running;
        app.scan.counters = Counters {
            scanned: 42,
            planned: 100,
            bytes: 3_145_728,
            threats: 2,
            errors: 1,
        };
        app.scan.current = Some(SdkPath::from(PathBuf::from(
            "/srv/data/archive/2026/very/long/directory/name/file.bin",
        )));
        let start = Instant::now();
        app.scan.started = Some(start);
        app.scan.now = Some(start + Duration::from_secs(21));
        for (path, name, verdict) in [
            ("/srv/data/a/invoice.exe", "Trojan.GenericKD.1", "malicious"),
            ("/srv/data/b/script.sh", "Suspicious.Script", "suspicious"),
        ] {
            app.scan.rows.push(Row {
                item: Item::Finding(Box::new(finding(path, name, verdict))),
                disposition: None,
            });
        }
        app.scan.errors.push(FileError {
            path: SdkPath::from(PathBuf::from("/srv/data/locked.db")),
            message: "permission denied".into(),
        });
        app.set_job(JobKind::Scan, Some(42));
        app
    }

    fn finished_app(locale: Locale, cancelled: bool) -> App {
        let mut app = running_app(locale);
        app.handle_message(Message::Scan(ScanItem::Event(ScanEvent::Finished(summary(
            42, 2, 1, cancelled,
        )))));
        app
    }

    #[test]
    fn scan_snapshots_idle_running_finished_cancelled_errors_dialog_and_failure() {
        for (name, locale, w, h) in [
            ("en_80x24", Locale::En, 80, 24),
            ("en_120x40", Locale::En, 120, 40),
            ("zh_cn_80x24", Locale::ZhCn, 80, 24),
            ("en_xa_80x24", Locale::EnXa, 80, 24),
        ] {
            let mut idle = scan_app(locale);
            idle.scan.target.set("/home/user/Downloads");
            insta::assert_snapshot!(format!("scan_idle_{name}"), render_text(&idle, w, h));
            insta::assert_snapshot!(format!("scan_running_{name}"), render_text(&running_app(locale), w, h));
            insta::assert_snapshot!(
                format!("scan_finished_{name}"),
                render_text(&finished_app(locale, false), w, h)
            );
        }
        let mut app = finished_app(Locale::En, true);
        insta::assert_snapshot!("scan_cancelled_en_80x24", render_text(&app, 80, 24));
        app.scan.view = View::Errors;
        insta::assert_snapshot!("scan_errors_en_80x24", render_text(&app, 80, 24));
        let mut app = finished_app(Locale::En, false);
        app.scan.details = true;
        insta::assert_snapshot!("scan_details_en_120x40", render_text(&app, 120, 40));
        let mut app = running_app(Locale::En);
        app.handle_key(ch('Q'), &Catalog::new());
        assert!(matches!(app.modal, Modal::Dialog(_)));
        insta::assert_snapshot!("scan_quarantine_dialog_en_80x24", render_text(&app, 80, 24));
        let mut zh = running_app(Locale::ZhCn);
        zh.handle_key(ch('Q'), &Catalog::new());
        insta::assert_snapshot!("scan_quarantine_dialog_zh_cn_80x24", render_text(&zh, 80, 24));
        let mut failed = scan_app(Locale::En);
        failed.handle_message(Message::Scan(ScanItem::Ended(Err(SdkError::InvalidInput {
            field: "targets",
            reason: "no such file".into(),
        }))));
        insta::assert_snapshot!("scan_failed_en_80x24", render_text(&failed, 80, 24));
    }

    /// The states every screen has: empty (idle, nothing found), loading
    /// (rules), running, error (failed job, error list) and refused (a
    /// refused quarantine).
    #[test]
    fn scan_screen_shows_its_empty_loading_error_and_refused_states() {
        let mut app = scan_app(Locale::En);
        let shown = render_text(&app, 80, 24);
        assert!(shown.contains("Findings appear here."), "{shown}");
        assert!(shown.contains("to type or paste a path"), "{shown}");
        // Loading rules.
        app.scan.target.set("/srv/data");
        app.handle_key(press(KeyCode::Enter), &Catalog::new());
        let shown = render_text(&app, 80, 24);
        assert!(shown.contains("Loading signatures and rules"), "{shown}");
        assert!(shown.contains("No findings so far."), "{shown}");
        // Done, nothing found.
        app.handle_message(Message::Scan(ScanItem::Event(ScanEvent::Finished(summary(
            10, 0, 0, false,
        )))));
        let shown = render_text(&app, 80, 24);
        assert!(
            shown.contains("no threats found") && shown.contains("No findings."),
            "{shown}"
        );
        // The error list, empty.
        app.handle_key(ch('e'), &Catalog::new());
        assert!(render_text(&app, 80, 24).contains("Every file could be read."));
        // A failed job.
        app.handle_message(Message::Scan(ScanItem::Ended(Err(SdkError::Busy {
            job: JobKind::Scan,
        }))));
        let shown = render_text(&app, 80, 24);
        assert!(shown.contains("Error:") && shown.contains("scan"), "{shown}");
        assert_eq!(app.jobs, Vec::new());
        // A refusal of the quarantine call, shown with its reason.
        let mut app = running_app(Locale::En);
        let f = finding("/srv/data/a/invoice.exe", "Trojan.GenericKD.1", "malicious");
        app.handle_message(Message::Reply(Reply::QuarantineFinding {
            finding: Box::new(f),
            result: Err(SdkError::Refused {
                reason: prx_sd_sdk::Refusal::TargetChanged,
                path: None,
                detail: None,
            }),
        }));
        let shown = render_text(&app, 120, 40);
        assert!(shown.contains("changed during the operation"), "{shown}");
        assert!(shown.contains("not quarantined"), "{shown}");
    }

    #[test]
    fn rates_elapsed_time_and_eta_come_from_the_counters_and_the_tick() {
        let mut app = running_app(Locale::En);
        app.scan.counters = Counters {
            scanned: 50,
            planned: 100,
            bytes: 10 * 1_048_576,
            threats: 0,
            errors: 0,
        };
        let start = Instant::now();
        app.scan.started = Some(start);
        app.scan.now = Some(start + Duration::from_secs(10));
        let shown = render_text(&app, 120, 40);
        assert!(shown.contains("5.0 files/s"), "{shown}");
        assert!(shown.contains("1.0 MiB/s"), "{shown}");
        assert!(shown.contains("elapsed 0:10"), "{shown}");
        assert!(shown.contains("left 0:10"), "{shown}");
        assert!(shown.contains("50 of 100 files"), "{shown}");
        // A tick moves the clock on; an idle screen ignores it.
        assert_eq!(app.on_tick(start + Duration::from_secs(20)), Effect::Redraw);
        assert!(render_text(&app, 120, 40).contains("elapsed 0:20"));
        let mut idle = scan_app(Locale::En);
        assert_eq!(idle.on_tick(Instant::now()), Effect::None);
    }

    #[test]
    fn enter_without_a_target_moves_to_the_input_and_typing_triggers_no_action() {
        let catalog = Catalog::new();
        let mut app = scan_app(Locale::En);
        assert_eq!(app.handle_key(press(KeyCode::Enter), &catalog), Effect::Redraw);
        assert!(app.scan.editing);
        assert!(app.take_requests().is_empty());
        // Printable keys are text: `q` does not quit, digits do not switch
        // screens, `x` does not cancel, `Q` does not quarantine.
        for c in "q3x?Qt".chars() {
            assert_eq!(app.handle_key(ch(c), &catalog), Effect::Redraw);
        }
        assert_eq!(app.scan.target.text(), "q3x?Qt");
        assert_eq!(app.screen, Screen::Scan);
        assert!(matches!(app.modal, Modal::None));
        // Control chords stay global: Ctrl-P opens the palette.
        assert_eq!(app.handle_key(ctrl('p'), &catalog), Effect::Redraw);
        assert!(matches!(app.modal, Modal::Palette(_)));
        app.modal = Modal::None;
        // Esc leaves the input; then the keys are actions again.
        assert_eq!(app.handle_key(press(KeyCode::Esc), &catalog), Effect::Redraw);
        assert!(!app.scan.editing);
        assert_eq!(app.handle_key(ch('q'), &catalog), Effect::Quit(crate::ExitStatus::Quit));
        // `t` enters it again.
        app.handle_key(ch('t'), &catalog);
        assert!(app.scan.editing);
    }

    #[test]
    fn enter_starts_the_scan_and_asks_the_loop_for_a_job() {
        let catalog = Catalog::new();
        let mut app = scan_app(Locale::En);
        app.scan.target.set(&format!("/srv/a{}/srv/b", separator()));
        app.scan.options.recursive = false;
        app.scan.options.report_clean = true;
        assert_eq!(app.handle_key(press(KeyCode::Enter), &catalog), Effect::Redraw);
        let requests = app.take_requests();
        assert_eq!(requests.len(), 1);
        let Some(Request::StartScan(req)) = requests.into_iter().next() else {
            panic!("no scan request");
        };
        assert_eq!(req.targets, vec![PathBuf::from("/srv/a"), PathBuf::from("/srv/b")]);
        assert!(!req.recursive && req.report_clean);
        assert!(matches!(app.scan.phase, Phase::Starting));
        assert_eq!(app.jobs.len(), 1);
        // While it runs, Enter and the toggles are unavailable, with a reason.
        assert_eq!(app.handle_key(press(KeyCode::Enter), &catalog), Effect::Redraw);
        assert!(app.take_requests().is_empty());
        app.handle_key(ch('c'), &catalog);
        assert!(app.scan.options.report_clean);
        // The job's failure at start ends the job and shows the error.
        app.handle_message(Message::Scan(ScanItem::Ended(Err(SdkError::Busy {
            job: JobKind::Scan,
        }))));
        assert!(matches!(app.scan.phase, Phase::Failed(_)));
        assert_eq!(app.jobs, Vec::new());
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Error));
    }

    #[test]
    fn events_fill_the_table_the_counters_and_the_summary() {
        let catalog = Catalog::new();
        let mut app = scan_app(Locale::En);
        app.scan.target.set("/srv/data");
        app.handle_key(press(KeyCode::Enter), &catalog);
        app.scan_started(CancelToken::default());
        let send = |app: &mut App, event| app.handle_message(Message::Scan(ScanItem::Event(event)));
        send(
            &mut app,
            ScanEvent::Planned {
                target: SdkPath::from(PathBuf::from("/srv/data")),
                files: 100,
            },
        );
        assert!(matches!(app.scan.phase, Phase::Running));
        send(
            &mut app,
            ScanEvent::Progress {
                scanned: 25,
                planned: 100,
                bytes: 1000,
                threats: 1,
                errors: 0,
                current: Some(SdkPath::from(PathBuf::from("/srv/data/x"))),
            },
        );
        assert_eq!(app.jobs.first().and_then(|j| j.progress), Some(25));
        send(
            &mut app,
            ScanEvent::Finding(finding("/srv/data/x", "Trojan.A", "malicious")),
        );
        send(
            &mut app,
            ScanEvent::Clean {
                path: SdkPath::from(PathBuf::from("/srv/data/ok")),
            },
        );
        send(
            &mut app,
            ScanEvent::FileError {
                path: SdkPath::from(PathBuf::from("/srv/data/locked")),
                message: "permission denied".into(),
            },
        );
        assert_eq!(app.scan.rows.len(), 2);
        assert_eq!(app.scan.errors.len(), 1);
        send(&mut app, ScanEvent::Finished(summary(100, 1, 1, false)));
        assert!(matches!(app.scan.phase, Phase::Finished(_)));
        assert_eq!(app.jobs, Vec::new());
        // The job's own end after `Finished` changes nothing.
        assert_eq!(
            app.handle_message(Message::Scan(ScanItem::Ended(Ok(summary(100, 1, 1, false))))),
            Effect::None
        );
        // Movement keys select rows; `i` shows the details of a finding and
        // not of a clean file.
        app.handle_key(ch('i'), &catalog);
        let shown = render_text(&app, 120, 40);
        assert!(shown.contains("Trojan.A") && shown.contains("YARA rule"), "{shown}");
        app.handle_key(ch('j'), &catalog);
        assert_eq!(app.scan.selected, 1);
        app.handle_key(ch('j'), &catalog);
        assert_eq!(app.scan.selected, 1, "the selection stays on the last row");
        assert!(
            quarantine_unavailable(&app).is_some(),
            "a clean file has nothing to quarantine"
        );
    }

    #[test]
    fn cancel_asks_the_job_to_stop_and_a_cancelled_summary_ends_it() {
        let catalog = Catalog::new();
        let mut app = running_app(Locale::En);
        let token = CancelToken::default();
        app.scan_started(token.clone());
        assert_eq!(app.handle_key(ch('x'), &catalog), Effect::Redraw);
        assert!(token.is_cancelled());
        assert!(matches!(app.scan.phase, Phase::Cancelling));
        assert!(render_text(&app, 80, 24).contains("Cancelling"));
        app.handle_message(Message::Scan(ScanItem::Event(ScanEvent::Finished(summary(
            42, 2, 1, true,
        )))));
        assert!(matches!(&app.scan.phase, Phase::Finished(s) if s.cancelled));
        assert!(render_text(&app, 80, 24).contains("Scan cancelled"));
        // Nothing to cancel any more.
        assert!(cancel_unavailable(&app).is_some());
        // Ending the TUI cancels a running scan.
        let mut app = running_app(Locale::En);
        let token = CancelToken::default();
        app.scan_started(token.clone());
        app.cancel_jobs();
        assert!(token.is_cancelled());
    }

    /// `Q` asks first; only `y` or `Enter` on the focused confirm button
    /// quarantines; `n`, `Esc`, `Enter` on Cancel and a paste change nothing
    /// (plan 6.6).
    #[test]
    fn quarantine_asks_first_and_only_confirmation_changes_anything() {
        let catalog = Catalog::new();
        for cancel in [ch('n'), press(KeyCode::Esc), press(KeyCode::Enter)] {
            let mut app = running_app(Locale::En);
            assert_eq!(app.handle_key(ch('Q'), &catalog), Effect::Redraw);
            let Modal::Dialog(dialog) = &app.modal else {
                panic!("no dialog");
            };
            assert_eq!(dialog.focus, Button::Cancel);
            assert!(app.take_requests().is_empty());
            // Other keys do nothing, not even screen switches.
            assert_eq!(app.handle_key(ch('3'), &catalog), Effect::None);
            assert_eq!(app.handle_paste("y\n"), Effect::None);
            assert!(matches!(app.modal, Modal::Dialog(_)));
            assert_eq!(app.handle_key(cancel, &catalog), Effect::Redraw);
            assert!(matches!(app.modal, Modal::None));
            assert!(app.take_requests().is_empty());
            assert!(app.scan.rows.iter().all(|r| r.disposition.is_none()));
        }
        // `y` confirms.
        let mut app = running_app(Locale::En);
        app.handle_key(ch('Q'), &catalog);
        assert_eq!(app.handle_key(ch('y'), &catalog), Effect::Redraw);
        assert!(matches!(app.modal, Modal::None));
        let requests = app.take_requests();
        assert!(matches!(
            requests.as_slice(),
            [Request::Call(Call::QuarantineFinding(f))] if f.path.as_path() == Path::new("/srv/data/a/invoice.exe")
        ));
        assert_eq!(
            app.scan.rows.first().and_then(|r| r.disposition.clone()),
            Some(Disposition::Quarantining)
        );
        // Tab moves the focus to Confirm; Enter then confirms.
        let mut app = running_app(Locale::En);
        app.handle_key(ch('Q'), &catalog);
        app.handle_key(press(KeyCode::Tab), &catalog);
        app.handle_key(press(KeyCode::Enter), &catalog);
        assert_eq!(app.take_requests().len(), 1);
        // The reply marks the row.
        let f = finding("/srv/data/a/invoice.exe", "Trojan.GenericKD.1", "malicious");
        let id: prx_sd_sdk::QuarantineId = "00000000-0000-0000-0000-000000001234".parse().unwrap();
        app.handle_message(Message::Reply(Reply::QuarantineFinding {
            finding: Box::new(f),
            result: Ok(id),
        }));
        assert_eq!(
            app.scan.rows.first().and_then(|r| r.disposition.clone()),
            Some(Disposition::Quarantined)
        );
        assert!(quarantine_unavailable(&app).is_some());
    }

    #[test]
    fn read_only_mode_hides_the_quarantine_action() {
        let catalog = Catalog::new();
        let mut app = running_app(Locale::En);
        app.read_only = true;
        assert_eq!(app.handle_key(ch('Q'), &catalog), Effect::Redraw);
        assert!(matches!(app.modal, Modal::None));
        assert!(app.take_requests().is_empty());
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Warning));
        // Scanning itself changes nothing and stays available.
        let mut idle = scan_app(Locale::En);
        idle.read_only = true;
        idle.scan.target.set("/srv/data");
        idle.handle_key(press(KeyCode::Enter), &catalog);
        assert_eq!(idle.take_requests().len(), 1);
    }

    /// A paste into the target is text: capped, echoed through the
    /// sanitiser, never starting the scan; outside the input it is ignored.
    #[test]
    fn paste_never_confirms_scan() {
        let catalog = Catalog::new();
        let mut app = scan_app(Locale::En);
        // Outside the input: ignored.
        assert_eq!(app.handle_paste("/etc\n"), Effect::None);
        assert!(app.scan.target.is_empty());
        assert!(app.take_requests().is_empty());
        // In the input: inserted without the newline, nothing starts.
        app.handle_key(ch('t'), &catalog);
        assert_eq!(app.handle_paste("/etc\n/tmp\u{1b}[31m"), Effect::Redraw);
        assert_eq!(app.scan.target.text(), "/etc/tmp[31m");
        assert!(app.take_requests().is_empty());
        assert!(matches!(app.scan.phase, Phase::Idle));
        let shown = render_text(&app, 80, 24);
        assert!(shown.contains("/etc/tmp[31m"), "{shown}");
        // Capped, with a note.
        app.scan.target = TextInput::default();
        app.handle_paste(&"x".repeat(5000));
        assert_eq!(app.scan.target.text().chars().count(), crate::input::MAX_CHARS);
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Warning));
        // A dialog is never answered by a paste.
        let mut app = running_app(Locale::En);
        app.handle_key(ch('Q'), &catalog);
        for text in ["y", "n", "\n", "\r\n", "delete"] {
            assert_eq!(app.handle_paste(text), Effect::None);
        }
        assert!(matches!(app.modal, Modal::Dialog(_)));
        assert!(app.take_requests().is_empty());
        // Nor is the quit confirmation (a scan is running).
        app.modal = Modal::None;
        app.handle_key(ch('q'), &catalog);
        assert!(matches!(app.modal, Modal::Confirm(_)));
        assert_eq!(app.handle_paste("y"), Effect::None);
        assert!(matches!(app.modal, Modal::Confirm(_)));
    }

    #[test]
    fn command_line_paths_prefill_the_target() {
        let (screen, dropped) = ScanScreen::new(&[PathBuf::from("/srv/a"), PathBuf::from("/srv/b")]);
        assert_eq!(dropped, 0);
        assert_eq!(screen.target.text(), format!("/srv/a{}/srv/b", separator()));
        assert_eq!(
            split_targets(screen.target.text()),
            vec![PathBuf::from("/srv/a"), PathBuf::from("/srv/b")]
        );
        // A path whose name holds the separator cannot be shown, and is
        // counted instead of dropped silently.
        let odd = PathBuf::from(format!("/srv/x{}y", separator()));
        let (screen, dropped) = ScanScreen::new(&[PathBuf::from("/srv/a"), odd]);
        assert_eq!(dropped, 1);
        assert_eq!(screen.target.text(), "/srv/a");
        assert_eq!(split_targets(" "), Vec::<PathBuf>::new());
    }

    /// Hostile names in findings, the current file, the error list and the
    /// details render without a raw control character (plan 6.7).
    #[test]
    fn hostile_names_render_without_raw_controls_on_the_scan_screen() {
        for raw in hostile_paths() {
            let mut app = running_app(Locale::En);
            let name = raw.to_string_lossy().into_owned();
            let hostile = SdkPath::from(raw);
            app.scan.current = Some(hostile.clone());
            app.scan.target.set(&name);
            let mut f = finding("/x", &name, "malicious");
            f.path = hostile.clone();
            f.details = vec![name.clone()];
            app.scan.rows.push(Row {
                item: Item::Finding(Box::new(f)),
                disposition: Some(Disposition::Quarantining),
            });
            app.scan.errors.push(FileError {
                path: hostile,
                message: name.clone(),
            });
            app.scan.selected = app.scan.rows.len() - 1;
            app.scan.details = true;
            for (w, h) in [(120, 40), (80, 24), (60, 16)] {
                render_text(&app, w, h);
                app.scan.view = View::Errors;
                render_text(&app, w, h);
                app.scan.view = View::Findings;
            }
            app.locale = Locale::ZhCn;
            render_text(&app, 80, 24);
            app.handle_key(ch('Q'), &Catalog::new());
            render_text(&app, 80, 24);
        }
    }

    #[test]
    fn the_findings_table_is_bounded() {
        let mut screen = ScanScreen::new(&[]).0;
        for i in 0..MAX_ROWS + 5 {
            screen.push_row(Item::Clean(SdkPath::from(PathBuf::from(format!("/f/{i}")))));
        }
        assert_eq!(screen.rows.len(), MAX_ROWS);
        assert_eq!(screen.rows_dropped, 5);
        for i in 0..MAX_ERRORS + 2 {
            screen.push_error(SdkPath::from(PathBuf::from(format!("/e/{i}"))), &"m".repeat(10_000));
        }
        assert_eq!(screen.errors.len(), MAX_ERRORS);
        assert_eq!(screen.errors_dropped, 2);
        assert!(screen.errors.iter().all(|e| e.message.len() <= MAX_RAW_BYTES));
    }

    /// The EICAR test string, assembled at run time so the repository holds
    /// no file that other scanners flag.
    fn eicar() -> Vec<u8> {
        let head = ["X5O!P%@AP[4", "\\PZX54(P^)7CC)7}$"].concat();
        let tail = ["EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!$H+H*"].concat();
        [head, tail].concat().into_bytes()
    }

    /// Drive a scan to its end: every item goes to the app.
    async fn pump(app: &mut App, run: &mut ScanRun) {
        while let Some(item) = timeout(Duration::from_secs(120), run.items.recv()).await.unwrap() {
            app.handle_message(Message::Scan(item));
        }
    }

    /// A real SDK on a temporary data directory with EICAR: the finding
    /// appears, `Q` then `y` moves the file into the vault (plan batch 4a).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn eicar_finding_appears_and_q_then_y_moves_it_to_the_vault() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let data_dir = root.join("data");
        fs::create_dir_all(data_dir.join("yara")).unwrap();
        fs::create_dir_all(data_dir.join("signatures")).unwrap();
        {
            let db = prx_sd_signatures::SignatureDatabase::open(&data_dir.join("signatures")).unwrap();
            db.import_hashes(&[(
                prx_sd_signatures::hash::sha256_hash(&eicar()),
                "EICAR-Test-File".to_string(),
            )])
            .unwrap();
        }
        let target = root.join("target");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("eicar.com"), eicar()).unwrap();
        for i in 0..5 {
            fs::write(target.join(format!("clean{i}.txt")), format!("clean file {i}")).unwrap();
        }
        let sdk = Sdk::open(SdkOptions::new(data_dir)).unwrap();
        let source = SdkSource::new(sdk.clone());
        let catalog = Catalog::new();

        let mut app = scan_app(Locale::En);
        app.scan.target.set(target.to_str().unwrap());
        app.handle_key(press(KeyCode::Enter), &catalog);
        let Some(Request::StartScan(req)) = app.take_requests().into_iter().next() else {
            panic!("no scan request");
        };
        let mut run = source.start_scan(req).unwrap();
        app.scan_started(run.cancel.clone());
        pump(&mut app, &mut run).await;
        assert!(matches!(&app.scan.phase, Phase::Finished(s) if s.scanned == 6 && s.malicious == 1));
        assert_eq!(app.scan.rows.len(), 1);
        let dir_trusted = sdk.health_snapshot().await.unwrap().data_dir_trusted;
        let shown = render_text(&app, 120, 40);
        if dir_trusted {
            assert!(
                shown.contains("EICAR-Test-File") && shown.contains("MALICIOUS"),
                "{shown}"
            );

            // `Q`, then `y`: trusted directory allows quarantine, receipt, and vault entry.
            app.handle_key(ch('Q'), &catalog);
            assert!(target.join("eicar.com").exists(), "nothing happens before the answer");
            app.handle_key(ch('y'), &catalog);
            let Some(Request::Call(call)) = app.take_requests().into_iter().next() else {
                panic!("no call");
            };
            assert!(call.changes_state());
            let reply = source.call(call).await;
            app.handle_message(Message::Reply(reply));
            assert_eq!(
                app.scan.rows.first().and_then(|r| r.disposition.clone()),
                Some(Disposition::Quarantined)
            );
            assert!(!target.join("eicar.com").exists());
            let entries = sdk.quarantine_list().await.unwrap();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries.first().map(|e| e.threat_name.as_str()), Some("EICAR-Test-File"));
        } else {
            // W5-02 restricted mount: built-in rule detects EICAR (`EICAR.Test.File`)
            // in report-only mode and quarantine refuses without touching the original file.
            assert!(
                shown.contains("EICAR.Test.File") && shown.contains("MALICIOUS"),
                "{shown}"
            );
            app.handle_key(ch('Q'), &catalog);
            assert!(target.join("eicar.com").exists(), "nothing happens before confirmation");
            app.handle_key(ch('y'), &catalog);
            if let Some(Request::Call(call)) = app.take_requests().into_iter().next() {
                let reply = source.call(call).await;
                app.handle_message(Message::Reply(reply));
            }
            assert!(
                target.join("eicar.com").exists(),
                "restricted untrusted mount must never mutate or remove target file"
            );
            assert_ne!(
                app.scan.rows.first().and_then(|r| r.disposition.clone()),
                Some(Disposition::Quarantined)
            );
        }
    }

    /// Audit F-1: under the poll gate (`--read-only`, or a data directory the
    /// effective user does not own) a scan does not start: it would create
    /// `signatures/` and open the database by path.
    #[test]
    fn scan_does_not_start_under_the_poll_gate() {
        use crate::owner::Gate;
        let catalog = Catalog::new();
        for gate in [Gate::ReadOnly, Gate::ForeignOwner { owner: 1000 }, Gate::OwnerUnknown] {
            let mut app = scan_app(Locale::En);
            app.status_screen.gate = Some(gate);
            app.scan.target.set("/srv/data");
            assert_eq!(
                app.handle_key(press(KeyCode::Enter), &catalog),
                Effect::Redraw,
                "{gate:?}"
            );
            assert!(app.take_requests().is_empty(), "{gate:?}");
            assert!(matches!(app.scan.phase, Phase::Idle));
            assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Warning));
            // From the input, too.
            app.handle_key(ch('t'), &catalog);
            app.handle_key(press(KeyCode::Enter), &catalog);
            assert!(app.take_requests().is_empty(), "{gate:?}");
        }
        let hints = crate::registry::footer_hints(&{
            let mut app = scan_app(Locale::En);
            app.status_screen.gate = Some(Gate::ForeignOwner { owner: 1000 });
            app
        });
        assert!(
            hints
                .iter()
                .find(|h| h.key == keys::ENTER)
                .unwrap()
                .unavailable
                .is_some()
        );
    }

    #[test]
    fn idle_footer_shows_the_scan_action_and_not_cancel() {
        let app = scan_app(Locale::En);
        let hints = crate::registry::footer_hints(&app);
        assert!(hints.iter().any(|h| h.key == keys::ENTER && h.unavailable.is_none()));
        assert!(!hints.iter().any(|h| h.key == keys::CANCEL));
    }

    /// UI review P1-1 and P2-1: at the smallest size the dialog keeps its
    /// warning, and the footer under it has no screen hints (its `x Cancel`
    /// would read as the dialog's button).
    #[test]
    fn quarantine_dialog_at_60x16_keeps_its_warning() {
        use crate::i18n::msg as m;
        for (name, locale) in [("en", Locale::En), ("zh_cn", Locale::ZhCn)] {
            let mut app = running_app(locale);
            app.handle_key(ch('Q'), &Catalog::new());
            assert!(matches!(app.modal, crate::app::Modal::Dialog(_)));
            insta::assert_snapshot!(
                format!("scan_quarantine_dialog_{name}_60x16"),
                render_text(&app, 60, 16)
            );
            crate::render_tests::assert_dialog_keeps(&app, &[m::scan_quarantine_warning()]);
        }
        let mut app = running_app(Locale::En);
        app.handle_key(ch('Q'), &Catalog::new());
        let shown = render_text(&app, 80, 24);
        let under: Vec<&str> = shown.lines().skip_while(|row| !row.starts_with('\u{2514}')).collect();
        assert!(!under.join("\n").contains("x Cancel"), "{shown}");
    }

    /// UI review P2-2: a scan target that does not exist is named, and the
    /// field is not shown as an internal identifier.
    #[test]
    fn failed_scan_names_the_target_and_not_the_field() {
        let mut app = scan_app(Locale::En);
        app.scan.target.set("/srv/missing");
        app.handle_message(Message::Scan(ScanItem::Ended(Err(SdkError::InvalidInput {
            field: "targets",
            reason: "no such file".into(),
        }))));
        let shown = render_text(&app, 100, 30);
        assert!(shown.contains("Scan target: no such file"), "{shown}");
        assert!(shown.contains("/srv/missing"), "{shown}");
        assert!(!shown.contains("targets:"), "{shown}");
    }

    /// UI review P1-2: the error list key is in the footer whenever the scan
    /// had errors.
    #[test]
    fn finished_scan_with_errors_lists_the_error_key_at_80_columns() {
        let app = finished_app(Locale::En, false);
        assert!(!app.scan.errors.is_empty(), "the fixture has an error");
        let shown = render_text(&app, 80, 24);
        let listed = shown
            .lines()
            .skip_while(|row| !row.starts_with('\u{2514}'))
            .flat_map(str::split_whitespace)
            .any(|token| token == keys::ERRORS);
        assert!(listed, "{shown}");
    }

    /// UI review P2-3: the details pane names the verdict.
    #[test]
    fn details_pane_names_the_verdict() {
        let mut app = finished_app(Locale::En, false);
        app.scan.details = true;
        let shown = render_text(&app, 120, 40);
        assert!(shown.contains("Verdict:") && shown.contains("MALICIOUS"), "{shown}");
    }
}
