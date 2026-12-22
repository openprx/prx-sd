//! Screen 6, Network (plan 6.2 and 6.6): the ad-blocking state, the hosts
//! file, a domain check with its verdict, the filter lists, and the newest
//! blocked requests.
//!
//! The screen talks to the engine only through the SDK calls of the event
//! loop (`requests::Call::Adblock*`). Every string that comes from a filter
//! list, the block log or the engine's verdict (list names, the last-sync
//! text, log fields, the matching filter and rule) is untrusted (contract
//! A32) and reaches the screen only as [`SafeText`]. What the user types into
//! the check input is echoed the same way.
//!
//! Which actions are offered follows the SDK as it stands:
//!
//! - Turning ad blocking on or off edits the hosts file, which needs root. A
//!   normal user sees both dimmed with the root hint. Each asks first (plan
//!   6.6), with the hosts file named.
//! - Running as root, turning on and syncing are not offered: until batch 1f
//!   (adblock and DNS log hardening) is merged, they would write root-owned
//!   files into a user's data directory. The screen never calls them as
//!   root. Turning off stays offered: it only removes the product's lines
//!   from the hosts file.
//! - A data directory that is not trusted (contract A32) makes the screen
//!   read-only: only the state and the log are read, and nothing else is
//!   called (root may still turn blocking off, which reads nothing in it).

use chrono::FixedOffset;
use prx_sd_sdk::{
    AdblockCategory, AdblockEnableReport, AdblockLogEntry, AdblockStatus, AdblockSyncReport, AdblockVerdict,
    HealthWarning, JobKind, Privilege, SdkError,
};
use ratatui::Frame;
use ratatui::layout::Rect;

use crate::app::{App, Dialog, DialogKind, Effect, Load, Modal, StatusKind};
use crate::cli_commands;
use crate::i18n::render::{Painted, Painter, Run};
use crate::i18n::sdk::{Localize, error_parts};
use crate::i18n::{Msg, msg};
use crate::input::TextInput;
use crate::keys;
use crate::requests::{Call, Reply, Request};
use crate::sanitize::SafeText;
use crate::screens::{count, when};
use crate::theme::Token;
use crate::wrap::wrap;

/// Entries of the block log read and shown (plan 6.2: the newest 200).
pub const LOG_LIMIT: u32 = 200;

/// Longest check input the SDK accepts, in bytes.
pub const CHECK_LIMIT: usize = 2048;

/// Widest category column of the block log.
const LOG_CATEGORY_MAX: usize = 12;

/// A change of the ad-blocking state; one runs at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Enable,
    Disable,
    Sync,
}

/// A read of the state and the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reading {
    Idle,
    InFlight,
    /// In flight, and another read follows when it returns (a change ended
    /// meanwhile).
    Again,
}

/// The verdict of the last check, with the input it answers.
#[derive(Debug, Clone)]
pub struct CheckShown {
    pub(crate) input: SafeText,
    pub(crate) verdict: AdblockVerdict,
}

/// The Network screen's state.
#[derive(Debug, Clone)]
pub struct NetworkScreen {
    pub(crate) status: Load<Box<AdblockStatus>>,
    /// The block log, newest first.
    pub(crate) log: Load<Vec<AdblockLogEntry>>,
    /// Whether a read of the state and the log is in flight.
    pub(crate) reading: Reading,
    /// The turn-on, turn-off or sync that is running: the others wait.
    pub(crate) busy: Option<Change>,
    /// The domain or URL to check.
    pub(crate) input: TextInput,
    /// The check input has the keyboard.
    pub(crate) editing: bool,
    /// A check is in flight.
    pub(crate) checking: bool,
    pub(crate) check: Option<CheckShown>,
    /// Root turned blocking off on an untrusted data directory: the hosts
    /// lines are gone, but the setting recorded in the directory was left
    /// as it is (contract A32), so the state may still read "on".
    pub(crate) hosts_cleared: bool,
    /// Offset of local time, for the log times.
    pub(crate) utc_offset: FixedOffset,
    /// First body row shown.
    pub(crate) offset: usize,
}

impl NetworkScreen {
    pub(crate) const fn new(utc_offset: FixedOffset) -> Self {
        Self {
            status: Load::NotLoaded,
            log: Load::NotLoaded,
            reading: Reading::Idle,
            busy: None,
            input: TextInput::new(crate::input::MAX_CHARS),
            editing: false,
            checking: false,
            check: None,
            hosts_cleared: false,
            utc_offset,
            offset: 0,
        }
    }
}

/// Why a check input is not sent to the SDK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputError {
    Empty,
    TooLong,
    Invalid,
}

impl InputError {
    /// The status-line message.
    pub(crate) fn msg(self) -> Msg {
        match self {
            Self::Empty => msg::network_input_empty(),
            Self::TooLong => msg::network_input_too_long(count(CHECK_LIMIT)),
            Self::Invalid => msg::network_input_invalid(),
        }
    }
}

/// The SDK's input rule: 1 to 2 048 bytes, no whitespace or control
/// character. The screen checks it itself so that the messages are
/// translated; the SDK stays the backstop.
pub fn validate(input: &str) -> Result<(), InputError> {
    if input.is_empty() {
        Err(InputError::Empty)
    } else if input.len() > CHECK_LIMIT {
        Err(InputError::TooLong)
    } else if input.chars().any(|c| c.is_whitespace() || c.is_control()) {
        Err(InputError::Invalid)
    } else {
        Ok(())
    }
}

impl App {
    /// Ask for the state and the log (when the screen is shown, and after
    /// each change). A read already in flight is followed by one more.
    pub(crate) fn network_load(&mut self) {
        if self.network.reading != Reading::Idle {
            self.network.reading = Reading::Again;
            return;
        }
        if !matches!(self.network.status, Load::Loaded(_)) {
            self.network.status = Load::Loading;
        }
        if !matches!(self.network.log, Load::Loaded(_)) {
            self.network.log = Load::Loading;
        }
        self.network.reading = Reading::InFlight;
        self.outbox.push(Request::Call(Call::AdblockLoad));
    }

    /// The hosts file and the rule count of the loaded state, for the
    /// dialogs (plan 6.6).
    fn network_facts(&self) -> Option<(prx_sd_sdk::SdkPath, u64)> {
        match &self.network.status {
            Load::Loaded(status) => Some((status.hosts_file.clone(), status.total_rules)),
            _ => None,
        }
    }

    /// `e`: ask before turning ad blocking on.
    pub(crate) fn network_enable(&mut self) -> Effect {
        let Some((hosts_file, rules)) = self.network_facts() else {
            return Effect::None;
        };
        self.modal = Modal::Dialog(Box::new(Dialog::new(DialogKind::AdblockEnable { hosts_file, rules })));
        Effect::Redraw
    }

    /// `x`: ask before turning ad blocking off. The dialog names what
    /// stops being blocked; the rule count is left out when the lists of an
    /// untrusted data directory were not read.
    pub(crate) fn network_disable(&mut self) -> Effect {
        let Some((hosts_file, rules)) = self.network_facts() else {
            return Effect::None;
        };
        let rules = (!untrusted(self)).then_some(rules);
        self.modal = Modal::Dialog(Box::new(Dialog::new(DialogKind::AdblockDisable { hosts_file, rules })));
        Effect::Redraw
    }

    /// `s`: download the filter lists again.
    pub(crate) fn network_sync(&mut self) -> Effect {
        self.network_start(Change::Sync)
    }

    /// A confirmed turn-on or turn-off, or a sync: the screen is busy until
    /// the answer arrives, and a sync is a job (header indicator, quit
    /// confirmation).
    pub(crate) fn network_start(&mut self, change: Change) -> Effect {
        self.network.busy = Some(change);
        let call = match change {
            Change::Enable => Call::AdblockEnable,
            Change::Disable => Call::AdblockDisable,
            Change::Sync => {
                self.set_job(JobKind::AdblockSync, None);
                Call::AdblockSync
            }
        };
        self.outbox.push(Request::Call(call));
        Effect::Redraw
    }

    /// `c`: the check input takes the keyboard (the body scrolls back to
    /// the top, where the input is).
    pub(crate) const fn network_check(&mut self) -> Effect {
        self.network.editing = true;
        self.network.offset = 0;
        Effect::Redraw
    }

    /// Keys while the check input has the keyboard. `Enter` checks what was
    /// typed, `Esc` leaves the input; editing keys edit; a control chord
    /// (`Ctrl-P`, `Ctrl-L`) is left to the global bindings, and anything
    /// else is ignored, so no key reaches an action by accident.
    pub(crate) fn network_input_key(&mut self, name: &str, key: &crossterm::event::KeyEvent) -> Option<Effect> {
        let mut capped = false;
        if self.network.input.key(key, &mut capped) {
            if capped {
                self.push_input_capped();
            }
            return Some(Effect::Redraw);
        }
        match name {
            keys::ESC => {
                self.network.editing = false;
                Some(Effect::Redraw)
            }
            keys::ENTER => Some(self.network_submit()),
            _ if name.starts_with("Ctrl-") => None,
            _ => Some(Effect::None),
        }
    }

    /// A paste into the check input: inserted as text, capped; it never
    /// sends the check.
    pub(crate) fn network_paste(&mut self, text: &str) -> Effect {
        if self.network.input.insert(text) {
            self.push_input_capped();
        }
        Effect::Redraw
    }

    /// `Enter` in the check input: send it when it is valid and the check
    /// is still offered; otherwise say why and keep the input.
    fn network_submit(&mut self) -> Effect {
        if let Some(reason) = check_unavailable(self) {
            self.network.editing = false;
            self.push_status(StatusKind::Warning, vec![msg::palette_network_check_title(), reason]);
            return Effect::Redraw;
        }
        let text = self.network.input.text().to_string();
        if let Err(err) = validate(&text) {
            self.push_status(StatusKind::Warning, vec![err.msg()]);
            return Effect::Redraw;
        }
        self.network.editing = false;
        self.network.checking = true;
        self.outbox.push(Request::Call(Call::AdblockCheck(text)));
        Effect::Redraw
    }

    /// The reply to a call of this screen (and the end of the chain of
    /// handlers: a reply that no screen knows changes nothing).
    pub(crate) fn handle_network_reply(&mut self, reply: Reply) -> Effect {
        match reply {
            Reply::AdblockLoaded { status, log } => self.network_loaded(status, log),
            Reply::AdblockEnabled(result) => self.network_enabled(result),
            Reply::AdblockDisabled(result) => self.network_disabled(result),
            Reply::AdblockSynced(result) => self.network_synced(result),
            Reply::AdblockChecked { input, result } => self.network_checked(&input, result),
            _ => Effect::None,
        }
    }

    fn network_loaded(
        &mut self,
        status: Result<Box<AdblockStatus>, SdkError>,
        log: Result<Vec<AdblockLogEntry>, SdkError>,
    ) -> Effect {
        let again = self.network.reading == Reading::Again;
        self.network.reading = Reading::Idle;
        match status {
            Ok(status) => {
                // The note on cleared hosts lines lasts while the untrusted
                // directory still records "on".
                self.network.hosts_cleared &= status.untrusted_data_dir && status.enabled;
                self.network.status = Load::Loaded(status);
            }
            Err(err) => {
                tracing::warn!(error = %err, "reading the ad-block state failed");
                let parts = error_parts(&err, &self.hint);
                self.push_status(StatusKind::Error, parts.clone());
                self.network.status = Load::Failed(parts);
            }
        }
        match log {
            Ok(entries) => self.network.log = Load::Loaded(entries),
            Err(err) => {
                tracing::warn!(error = %err, "reading the block log failed");
                self.network.log = Load::Failed(error_parts(&err, &self.hint));
            }
        }
        if again {
            self.network_load();
        }
        Effect::Redraw
    }

    fn network_enabled(&mut self, result: Result<AdblockEnableReport, SdkError>) -> Effect {
        let done = result.map(|r| msg::network_done_enabled(r.domains_blocked, r.lists));
        self.network_changed(msg::palette_network_enable_title(), done)
    }

    fn network_disabled(&mut self, result: Result<(), SdkError>) -> Effect {
        // Root on an untrusted data directory: the SDK removes the hosts
        // lines only and leaves the recorded setting (contract A32).
        let untrusted = untrusted(self);
        let done = result.map(|()| {
            if untrusted {
                self.network.hosts_cleared = true;
                msg::network_done_disabled_untrusted()
            } else {
                msg::network_done_disabled()
            }
        });
        self.network_changed(msg::palette_network_disable_title(), done)
    }

    fn network_synced(&mut self, result: Result<AdblockSyncReport, SdkError>) -> Effect {
        let done = result.map(|r| msg::network_done_synced(r.lists_synced, r.total_rules));
        self.network_changed(msg::palette_network_sync_title(), done)
    }

    /// A turn-on, turn-off or sync ended: the screen is free again, the
    /// outcome goes to the status line, and the state is read again.
    fn network_changed(&mut self, title: Msg, done: Result<Msg, SdkError>) -> Effect {
        if self.network.busy.take() == Some(Change::Sync) {
            self.end_job(JobKind::AdblockSync);
        }
        match done {
            Ok(note) => self.push_status(StatusKind::Info, vec![note]),
            Err(err) => self.network_error(&err, title),
        }
        self.network_load();
        Effect::Redraw
    }

    fn network_checked(&mut self, input: &str, result: Result<AdblockVerdict, SdkError>) -> Effect {
        self.network.checking = false;
        match result {
            Ok(verdict) => {
                self.network.check = Some(CheckShown {
                    input: SafeText::new_capped(input),
                    verdict,
                });
            }
            Err(err) => {
                self.network.check = None;
                self.network_error(&err, msg::palette_network_check_title());
                // A refusal for an untrusted data directory shows in the
                // state too.
                self.network_load();
            }
        }
        Effect::Redraw
    }

    /// An ad-block call failed: the action's title, then the error.
    fn network_error(&mut self, err: &SdkError, title: Msg) {
        tracing::warn!(error = %err, "ad-block call failed");
        let mut parts = vec![title];
        parts.extend(error_parts(err, &self.hint));
        self.push_status(StatusKind::Error, parts);
    }
}

const fn is_root(app: &App) -> bool {
    matches!(app.header.privilege, Privilege::Root)
}

fn hosts_writable(app: &App) -> bool {
    app.status_screen
        .capabilities
        .as_ref()
        .is_some_and(|c| c.hosts_file_writable)
}

/// The data directory is not trusted (contract A32): the state says so, or
/// the dashboard's health holds the warning.
pub fn untrusted(app: &App) -> bool {
    let from_status = matches!(&app.network.status, Load::Loaded(s) if s.untrusted_data_dir);
    let from_health = matches!(
        &app.status_screen.dashboard,
        Load::Loaded(d) if d.health.iter().any(|w| matches!(w, HealthWarning::DataDirUntrusted))
    );
    from_status || from_health
}

/// The loaded state says ad blocking is on.
fn enabled(app: &App) -> bool {
    matches!(&app.network.status, Load::Loaded(s) if s.enabled)
}

fn busy(app: &App) -> Option<Msg> {
    app.network.busy.map(|_| msg::palette_reason_busy())
}

/// Why turning ad blocking on is unavailable, if it is.
pub fn enable_unavailable(app: &App) -> Option<Msg> {
    if let Some(reason) = busy(app) {
        return Some(reason);
    }
    // The dialog names the hosts file of the state.
    if !matches!(app.network.status, Load::Loaded(_)) {
        return Some(msg::palette_reason_network_not_read());
    }
    if untrusted(app) {
        return Some(msg::palette_reason_untrusted_data_dir());
    }
    if enabled(app) {
        return Some(msg::palette_reason_network_already_on());
    }
    // Batch 1f is not merged: no turn-on as root until it is.
    if is_root(app) {
        return Some(msg::palette_reason_network_root());
    }
    (!hosts_writable(app)).then(msg::palette_reason_network_hosts_root)
}

/// Why turning ad blocking off is unavailable, if it is. As root it stays
/// offered, also for a data directory that is not trusted: the SDK then only
/// removes the product's lines from the hosts file (contract A32, F-5).
pub fn disable_unavailable(app: &App) -> Option<Msg> {
    if let Some(reason) = busy(app) {
        return Some(reason);
    }
    if !matches!(app.network.status, Load::Loaded(_)) {
        return Some(msg::palette_reason_network_not_read());
    }
    // An untrusted directory's state is only what it records, so turning
    // off stays offered until the hosts lines are known to be gone.
    if app.network.hosts_cleared || (!untrusted(app) && !enabled(app)) {
        return Some(msg::palette_reason_network_already_off());
    }
    if is_root(app) {
        return None;
    }
    if untrusted(app) {
        return Some(msg::palette_reason_untrusted_data_dir());
    }
    (!hosts_writable(app)).then(msg::palette_reason_network_hosts_root)
}

/// Why the sync is unavailable, if it is.
pub fn sync_unavailable(app: &App) -> Option<Msg> {
    if let Some(reason) = busy(app) {
        return Some(reason);
    }
    // Until the state is read, an untrusted data directory is not known.
    if !matches!(app.network.status, Load::Loaded(_)) {
        return Some(msg::palette_reason_network_not_read());
    }
    if untrusted(app) {
        return Some(msg::palette_reason_untrusted_data_dir());
    }
    // Batch 1f is not merged: no sync as root until it is.
    is_root(app).then(msg::palette_reason_network_root)
}

/// Why the check is unavailable, if it is.
pub fn check_unavailable(app: &App) -> Option<Msg> {
    // Until the state is read, an untrusted data directory is not known.
    if !matches!(app.network.status, Load::Loaded(_)) {
        return Some(msg::palette_reason_network_not_read());
    }
    if untrusted(app) {
        return Some(msg::palette_reason_untrusted_data_dir());
    }
    app.network.checking.then(msg::palette_reason_busy)
}

/// Why a confirmed turn-on or turn-off cannot run now, if it cannot: the
/// state may have changed while the dialog was open or queued.
pub fn confirm_unavailable(app: &App, change: Change) -> Option<Msg> {
    if app.read_only {
        return Some(msg::palette_reason_read_only());
    }
    match change {
        Change::Enable => enable_unavailable(app),
        Change::Disable => disable_unavailable(app),
        Change::Sync => sync_unavailable(app),
    }
}

// ---------------------------------------------------------------------
// Drawing
// ---------------------------------------------------------------------

/// `m` wrapped to `w` cells, every line indented by `indent`.
fn message_lines(p: &Painter<'_>, m: &Msg, token: Token, indent: usize, w: usize) -> Vec<Painted> {
    text_lines(p, &p.text(m).0, token, indent, w)
}

fn text_lines(p: &Painter<'_>, text: &SafeText, token: Token, indent: usize, w: usize) -> Vec<Painted> {
    wrap(text, &cli_commands::KEEP_WHOLE, w.saturating_sub(indent).max(1))
        .into_iter()
        .map(|line| p.fit(vec![Run::Pad(indent, Token::Surface), Run::Text(line, token)], w))
        .collect()
}

fn heading(p: &Painter<'_>, m: &Msg, w: usize) -> Painted {
    p.fit(vec![p.run(m, Token::Accent)], w)
}

/// `text` cut at its end to `width` cells, then padded to it.
fn cell(p: &Painter<'_>, text: &SafeText, token: Token, width: usize) -> Vec<Run> {
    let cut = text.truncate_end(width, p.marker());
    let pad = width.saturating_sub(cut.width());
    vec![Run::Text(cut, token), Run::Pad(pad, Token::Surface)]
}

fn widest(texts: &[SafeText]) -> usize {
    texts.iter().map(SafeText::width).max().unwrap_or(0)
}

/// `m` in bold, wrapped (never cut): the state line must stay whole at
/// every width.
fn bold_lines(p: &Painter<'_>, m: &Msg, token: Token, w: usize) -> Vec<Painted> {
    message_lines(p, m, token, 0, w)
        .into_iter()
        .map(Painted::bold)
        .collect()
}

/// The first line and the notes under it.
fn state_lines(app: &App, p: &Painter<'_>, w: usize) -> Vec<Painted> {
    let view = &app.network;
    let mut out = Vec::new();
    match &view.status {
        Load::Loaded(status) => {
            // From an untrusted directory the state is only what it
            // records, not what the hosts file holds.
            // After root removed the hosts lines the hosts file blocks
            // nothing, whatever the directory records.
            let (m, token) = match (status.enabled, status.untrusted_data_dir) {
                _ if view.hosts_cleared => (msg::network_state_hosts_cleared(), Token::Text),
                (true, false) => (msg::network_state_enabled(), Token::Success),
                (false, false) => (msg::network_state_disabled(), Token::Text),
                (true, true) => (msg::network_state_recorded_enabled(), Token::Text),
                (false, true) => (msg::network_state_recorded_disabled(), Token::Text),
            };
            out.extend(bold_lines(p, &m, token, w));
        }
        Load::Failed(parts) => {
            out.extend(bold_lines(p, &msg::network_load_failed(), Token::Error, w));
            out.extend(crate::screens::error_block(p, parts, w));
        }
        Load::Loading | Load::NotLoaded => {
            out.extend(bold_lines(p, &msg::network_state_unknown(), Token::TextMuted, w));
        }
    }
    if let Some(change) = view.busy {
        let m = match change {
            Change::Enable => msg::network_busy_enabling(),
            Change::Disable => msg::network_busy_disabling(),
            Change::Sync => msg::network_busy_syncing(),
        };
        out.extend(message_lines(p, &m, Token::Progress, 0, w));
    }
    // One note at most: what an untrusted directory leaves (root may still
    // remove Sylvode SD's hosts lines, contract A32), why root cannot turn on
    // or sync here, or what a normal user can run instead.
    let note = if untrusted(app) {
        Some(if view.hosts_cleared {
            (msg::network_note_hosts_cleared(), Token::TextMuted)
        } else if is_root(app) {
            (msg::network_untrusted_notice_root(), Token::Warning)
        } else {
            (msg::network_untrusted_notice(), Token::Warning)
        })
    } else if is_root(app) {
        let command = SafeText::new(cli_commands::SUDO_ADBLOCK_ENABLE);
        Some((msg::network_note_root(&command), Token::Warning))
    } else if app.status_screen.capabilities.is_some() && !hosts_writable(app) {
        // The command that fits the state: turn on while off, off while on.
        let command = if enabled(app) {
            cli_commands::SUDO_ADBLOCK_DISABLE
        } else {
            cli_commands::SUDO_ADBLOCK_ENABLE
        };
        Some((msg::network_note_hosts_root(&SafeText::new(command)), Token::TextMuted))
    } else {
        None
    };
    if let Some((m, token)) = note {
        out.extend(message_lines(p, &m, token, 0, w));
    }
    out
}

/// The hosts file, the rule count and the last sync of the loaded state.
fn fact_lines(p: &Painter<'_>, status: &AdblockStatus, offset: FixedOffset, w: usize) -> Vec<Painted> {
    let hosts = SafeText::from_path(status.hosts_file.as_path());
    let mut out = message_lines(p, &msg::network_hosts_file(&hosts), Token::Text, 0, w);
    // A data directory that is not trusted has no list read or counted.
    if !status.untrusted_data_dir {
        out.extend(message_lines(
            p,
            &msg::network_rules(status.total_rules),
            Token::Text,
            0,
            w,
        ));
    }
    let sync = status
        .last_sync
        .as_deref()
        .filter(|s| !s.is_empty())
        .map_or_else(msg::network_last_sync_never, |s| {
            msg::network_last_sync(&sync_time(s, offset))
        });
    out.extend(message_lines(p, &sync, Token::Text, 0, w));
    out
}

/// The last sync in local time (plan 6.10), or the recorded text as it is
/// when it is not an RFC 3339 time.
fn sync_time(raw: &str, offset: FixedOffset) -> SafeText {
    chrono::DateTime::parse_from_rfc3339(raw.trim()).map_or_else(
        |_| SafeText::new_capped(raw),
        |t| when(t.with_timezone(&chrono::Utc), offset),
    )
}

/// The check section: the heading, the input line (its index in the
/// returned lines is the second value), and the verdict.
fn check_lines(app: &App, p: &Painter<'_>, w: usize) -> (Vec<Painted>, usize) {
    let view = &app.network;
    let mut out = vec![heading(p, &msg::network_check_heading(), w)];
    let label = p.run(
        &msg::network_check_label(),
        if view.editing { Token::Accent } else { Token::TextMuted },
    );
    let room = w.saturating_sub(2 + label.width());
    let mut runs = vec![Run::Pad(2, Token::Surface), label];
    if view.input.is_empty() && !view.editing {
        // The placeholder offers `c` only while the check is offered; else
        // it gives the reason (a check in flight shows below).
        if !view.checking {
            let m = check_unavailable(app).map_or_else(
                || msg::network_check_placeholder(&SafeText::new(keys::CHECK)),
                |reason| msg::network_check_unavailable(&p.text(&reason).0),
            );
            runs.push(p.run(&m, Token::TextDim));
        }
    } else {
        runs.extend(view.input.runs(view.editing, room, p.marker()));
    }
    let input_row = out.len();
    out.push(p.fit(runs, w));
    if view.editing {
        let hint = msg::network_check_input_hint(&SafeText::new(keys::ENTER), &SafeText::new(keys::ESC));
        out.extend(message_lines(p, &hint, Token::TextDim, 2, w));
    }
    if view.checking {
        out.extend(message_lines(p, &msg::network_check_running(), Token::Progress, 2, w));
        return (out, input_row);
    }
    let Some(shown) = &view.check else {
        return (out, input_row);
    };
    let verdict = &shown.verdict;
    let (head, token) = if verdict.blocked {
        (
            msg::network_check_blocked(&shown.input, &p.text(&verdict.category.msg()).0),
            Token::VerdictMalicious,
        )
    } else {
        (msg::network_check_allowed(&shown.input), Token::Success)
    };
    out.extend(message_lines(p, &head, token, 2, w));
    // The lists match whatever the state; say when nothing blocks it now.
    let off = view.hosts_cleared || matches!(&view.status, Load::Loaded(s) if !s.enabled);
    if off {
        out.extend(message_lines(p, &msg::network_check_not_active(), Token::Warning, 2, w));
    }
    if !verdict.filter.is_empty() {
        let filter = SafeText::new_capped(&verdict.filter);
        out.extend(message_lines(
            p,
            &msg::network_check_filter(&filter),
            Token::TextMuted,
            4,
            w,
        ));
    }
    if let Some(rule) = verdict.matched_rule.as_deref().filter(|r| !r.is_empty()) {
        let rule = SafeText::new_capped(rule);
        out.extend(message_lines(
            p,
            &msg::network_check_rule(&rule),
            Token::TextMuted,
            4,
            w,
        ));
    }
    (out, input_row)
}

fn list_lines(p: &Painter<'_>, status: &AdblockStatus, w: usize) -> Vec<Painted> {
    let mut out = vec![heading(p, &msg::network_lists_heading(), w)];
    if status.lists.is_empty() {
        out.extend(message_lines(p, &msg::network_lists_empty(), Token::TextMuted, 2, w));
        return out;
    }
    let text = |m: Msg| p.text(&m).0;
    let categories: Vec<SafeText> = status.lists.iter().map(|l| text(l.category.msg())).collect();
    let switched: Vec<SafeText> = status
        .lists
        .iter()
        .map(|l| {
            text(if l.enabled {
                msg::network_list_on()
            } else {
                msg::network_list_off()
            })
        })
        .collect();
    let stored: Vec<SafeText> = status
        .lists
        .iter()
        .map(|l| {
            text(if l.cached {
                msg::network_list_cached()
            } else {
                msg::network_list_not_cached()
            })
        })
        .collect();
    // A data directory that is not trusted has no local copy read: the
    // column is left out.
    let show_stored = !status.untrusted_data_dir;
    let cat_w = widest(&categories);
    let state_w = widest(&switched);
    let stored_w = if show_stored { widest(&stored) + 2 } else { 0 };
    let name_w = w.saturating_sub(2 + 2 + cat_w + 2 + state_w + stored_w).max(10);
    let none = SafeText::default();
    for (i, list) in status.lists.iter().enumerate() {
        let name = SafeText::new_capped(&list.name);
        let mut runs = vec![Run::Pad(2, Token::Surface)];
        runs.extend(cell(p, &name, Token::Text, name_w));
        runs.push(Run::Pad(2, Token::Surface));
        runs.extend(cell(p, categories.get(i).unwrap_or(&none), Token::TextMuted, cat_w));
        runs.push(Run::Pad(2, Token::Surface));
        // A list that is on but has no local copy protects nothing.
        let idle = show_stored && list.enabled && !list.cached;
        let state_token = match (list.enabled, idle) {
            (true, true) => Token::Warning,
            (true, false) => Token::Success,
            (false, _) => Token::TextMuted,
        };
        runs.extend(cell(p, switched.get(i).unwrap_or(&none), state_token, state_w));
        if show_stored {
            runs.push(Run::Pad(2, Token::Surface));
            let stored_token = if idle { Token::Warning } else { Token::TextMuted };
            runs.extend(cell(p, stored.get(i).unwrap_or(&none), stored_token, stored_w - 2));
        }
        out.push(p.fit(runs, w));
    }
    if show_stored && status.lists.iter().any(|l| l.enabled && !l.cached) {
        out.extend(message_lines(
            p,
            &msg::network_lists_not_downloaded(),
            Token::Warning,
            2,
            w,
        ));
    }
    out
}

fn log_time(p: &Painter<'_>, entry: &AdblockLogEntry, offset: FixedOffset) -> SafeText {
    entry
        .timestamp
        .map_or_else(|| p.text(&msg::network_log_no_time()).0, |t| when(t, offset))
}

/// A log record's category: the catalogue's name for a known one (the log
/// stores the engine's category name), the sanitised text otherwise.
fn log_category(p: &Painter<'_>, raw: &str) -> SafeText {
    let known = [
        ("ads", AdblockCategory::Ads),
        ("tracking", AdblockCategory::Tracking),
        ("malware", AdblockCategory::Malware),
        ("social", AdblockCategory::Social),
        ("annoyances", AdblockCategory::Annoyances),
        ("unknown", AdblockCategory::Unknown),
    ];
    known
        .iter()
        .find(|(name, _)| raw.trim().eq_ignore_ascii_case(name))
        .map_or_else(|| SafeText::new_capped(raw), |(_, c)| p.text(&c.msg()).0)
}

/// The block log: a heading and one row per entry (newest first, at most
/// [`LOG_LIMIT`]); nothing before it is read.
pub fn log_lines(app: &App, p: &Painter<'_>, w: usize) -> Vec<Painted> {
    let view = &app.network;
    match &view.log {
        Load::Loaded(entries) => {
            let shown: Vec<&AdblockLogEntry> = entries
                .iter()
                .take(usize::try_from(LOG_LIMIT).unwrap_or(usize::MAX))
                .collect();
            let title = if shown.is_empty() {
                msg::network_log_heading_none()
            } else {
                msg::network_log_heading(count(shown.len()))
            };
            let mut out = vec![heading(p, &title, w)];
            if shown.is_empty() {
                out.extend(message_lines(p, &msg::network_log_empty(), Token::TextMuted, 2, w));
                return out;
            }
            let times: Vec<SafeText> = shown.iter().map(|e| log_time(p, e, view.utc_offset)).collect();
            // Every record is a block (the heading says so): the action
            // column is left out.
            let categories: Vec<SafeText> = shown.iter().map(|e| log_category(p, &e.category)).collect();
            let time_w = widest(&times);
            let cat_w = widest(&categories).min(LOG_CATEGORY_MAX);
            let domain_w = w.saturating_sub(2 + time_w + 2 + 2 + cat_w).max(12);
            let none = SafeText::default();
            for (i, entry) in shown.iter().enumerate() {
                let domain = SafeText::new_capped(&entry.domain);
                let mut runs = vec![Run::Pad(2, Token::Surface)];
                runs.extend(cell(p, times.get(i).unwrap_or(&none), Token::TextMuted, time_w));
                runs.push(Run::Pad(2, Token::Surface));
                runs.extend(cell(p, &domain, Token::Text, domain_w));
                runs.push(Run::Pad(2, Token::Surface));
                runs.extend(cell(p, categories.get(i).unwrap_or(&none), Token::TextMuted, cat_w));
                out.push(p.fit(runs, w));
            }
            out
        }
        Load::Failed(parts) => {
            let mut out = vec![heading(p, &msg::network_log_failed(), w)];
            out.extend(crate::screens::error_block(p, parts, w));
            out
        }
        Load::Loading | Load::NotLoaded => Vec::new(),
    }
}

/// Every line of the body, top to bottom, and the index of the check
/// input's line.
pub fn lines(app: &App, p: &Painter<'_>, w: usize) -> (Vec<Painted>, usize) {
    let mut out = state_lines(app, p, w);
    let loaded = match &app.network.status {
        Load::Loaded(status) => Some(status),
        _ => None,
    };
    if let Some(status) = loaded {
        out.push(Painted::default());
        out.extend(fact_lines(p, status, app.network.utc_offset, w));
    }
    out.push(Painted::default());
    let (check, input_row) = check_lines(app, p, w);
    let input_row = out.len() + input_row;
    out.extend(check);
    if let Some(status) = loaded {
        out.push(Painted::default());
        out.extend(list_lines(p, status, w));
    }
    let log = log_lines(app, p, w);
    if !log.is_empty() {
        out.push(Painted::default());
        out.extend(log);
    }
    (out, input_row)
}

/// The first row shown: the stored offset within the body, moved so that
/// the check input and the key hint under it stay in view while the input
/// has the keyboard (the input wins when only one row fits).
fn first_row(app: &App, total: usize, rows: usize, input_row: usize) -> usize {
    let offset = app.network.offset.min(total.saturating_sub(rows));
    if !app.network.editing || rows == 0 {
        offset
    } else if input_row < offset {
        input_row
    } else if input_row + 2 > offset + rows {
        (input_row + 2).saturating_sub(rows).min(input_row)
    } else {
        offset
    }
}

/// Draw the Network screen's body; returns whether rows are hidden above
/// and below (for the scroll marks).
pub fn render(app: &App, p: &Painter<'_>, frame: &mut Frame<'_>, area: Rect) -> (bool, bool) {
    let (all, input_row) = lines(app, p, usize::from(area.width));
    let total = all.len();
    let rows = usize::from(area.height);
    let offset = first_row(app, total, rows, input_row);
    let shown: Vec<Painted> = all.into_iter().skip(offset).take(rows).collect();
    p.render(frame, shown, area);
    (offset > 0, offset + rows < total)
}

/// Whether the body has more lines than `area` shows.
pub fn overflows(app: &App, p: &Painter<'_>, area: Rect) -> bool {
    lines(app, p, usize::from(area.width)).0.len() > usize::from(area.height)
}

/// The texts of the turn-on confirmation (plan 6.6: the hosts file and the
/// number of rules).
pub fn confirm_enable_parts(hosts_file: &prx_sd_sdk::SdkPath, rules: u64) -> Vec<Vec<Msg>> {
    vec![
        vec![msg::network_confirm_hosts(&SafeText::from_path(hosts_file.as_path()))],
        vec![msg::network_confirm_enable_body(rules)],
    ]
}

/// The texts of the turn-off confirmation (UI review P1-1): what stops
/// being blocked first, then the hosts file, then how it changes.
pub fn confirm_disable_parts(hosts_file: &prx_sd_sdk::SdkPath, rules: Option<u64>) -> Vec<Vec<Msg>> {
    let consequence = rules.map_or_else(
        msg::network_confirm_disable_consequence_unread,
        msg::network_confirm_disable_consequence,
    );
    vec![
        vec![consequence],
        vec![msg::network_confirm_hosts(&SafeText::from_path(hosts_file.as_path()))],
        vec![msg::network_confirm_disable_body()],
    ]
}

#[cfg(test)]
pub mod tests {
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use prx_sd_sdk::{Refusal, SdkError};
    use serde_json::json;

    use super::*;
    use crate::app::tests::{ch, fixture, press, sublime};
    use crate::app::{Button, Message, Status};
    use crate::i18n::{Catalog, Locale};
    use crate::registry::{ACTIONS, Command, action_for_command, action_for_key, footer_hints};
    use crate::render_tests::{assert_dialog_keeps, dialog_text, render_text, squash};
    use crate::screen::Screen;

    /// An ad-block status from JSON (the SDK type is non-exhaustive); the
    /// lists of an untrusted data directory carry hostile names.
    pub fn status(enabled: bool, untrusted: bool) -> AdblockStatus {
        let lists = if untrusted {
            json!([
                {"name": "EasyList", "url": "https://easylist.example/list.txt", "category": "ads",
                 "enabled": true, "cached": false},
                {"name": "Tracker \u{1b}]0;x\u{7}Lists", "url": "https://t.example/", "category": "tracking",
                 "enabled": true, "cached": false}
            ])
        } else {
            json!([
                {"name": "EasyList", "url": "https://easylist.example/list.txt", "category": "ads",
                 "enabled": true, "cached": true},
                {"name": "Tracker Lists", "url": "https://t.example/", "category": "tracking",
                 "enabled": true, "cached": true},
                {"name": "Malware Domains", "url": "https://m.example/", "category": "malware",
                 "enabled": true, "cached": false},
                {"name": "Social Media", "url": "https://s.example/", "category": "social",
                 "enabled": false, "cached": false}
            ])
        };
        let last_sync = if untrusted {
            "2026-12-05T10:00:00Z\u{1b}[2J"
        } else {
            "2026-12-05T10:00:00Z"
        };
        serde_json::from_value(json!({
            "enabled": enabled,
            "lists": lists,
            "total_rules": if untrusted { 0 } else { 123_456 },
            "last_sync": last_sync,
            "hosts_file": "/etc/hosts",
            "untrusted_data_dir": untrusted
        }))
        .unwrap()
    }

    /// Log entries from JSON, newest first; `domains` are untrusted text.
    pub fn log(domains: &[&str]) -> Vec<AdblockLogEntry> {
        domains
            .iter()
            .enumerate()
            .map(|(i, domain)| {
                serde_json::from_value(json!({
                    "timestamp": format!("2026-12-05T10:{:02}:00Z", 59usize.saturating_sub(i % 60)),
                    "domain": domain,
                    "url": format!("https://{domain}/"),
                    "category": if i % 2 == 0 { "ads" } else { "tracking" },
                    "source": "dns",
                    "action": "blocked"
                }))
                .unwrap()
            })
            .collect()
    }

    pub fn verdict(blocked: bool) -> AdblockVerdict {
        let (category, filter, rule) = if blocked {
            ("ads", "EasyList", json!("||ads.example.com^"))
        } else {
            ("unknown", "", json!(null))
        };
        serde_json::from_value(json!({
            "blocked": blocked,
            "category": category,
            "filter": filter,
            "matched_rule": rule
        }))
        .unwrap()
    }

    /// Capabilities of a normal user whose hosts file is writable when
    /// `hosts` is set.
    pub fn capabilities(hosts: bool) -> prx_sd_sdk::Capabilities {
        serde_json::from_value(json!({
            "privilege": {"type": "user", "uid": 1000},
            "data_dir_writable": true,
            "quarantine_readable": true,
            "hosts_file_writable": hosts
        }))
        .unwrap()
    }

    /// The Network screen of a normal user (hosts file writable when `hosts`
    /// is set) with `status` loaded and an empty log.
    pub fn app(hosts: bool, status: AdblockStatus) -> App {
        let mut app = fixture(Locale::En, sublime());
        app.screen = Screen::Network;
        app.status_screen.capabilities = Some(capabilities(hosts));
        app.network.status = Load::Loaded(Box::new(status));
        app.network.log = Load::Loaded(Vec::new());
        app
    }

    fn key(app: &mut App, event: KeyEvent) -> Effect {
        app.handle_key(event, &Catalog::new())
    }

    fn type_text(app: &mut App, text: &str) {
        for c in text.chars() {
            key(app, ch(c));
        }
    }

    fn warning(app: &App) -> Option<Status> {
        app.current_status().filter(|s| s.kind == StatusKind::Warning).cloned()
    }

    fn calls(app: &mut App) -> Vec<Call> {
        app.take_requests()
            .into_iter()
            .map(|r| match r {
                Request::Call(call) => call,
                other => panic!("not a call: {other:?}"),
            })
            .collect()
    }

    fn reply(app: &mut App, reply: Reply) -> Effect {
        app.handle_message(Message::Reply(reply))
    }

    /// The text inside the content frame, rows joined and whitespace
    /// removed, so a message wrapped over rows reads as it was written.
    fn body_text(app: &App, w: u16, h: u16) -> String {
        let mut inner = String::new();
        for row in render_text(app, w, h).lines() {
            let pieces: Vec<&str> = row.split('\u{2502}').collect();
            if let [_, content, _] = pieces.as_slice() {
                inner.push_str(content);
            }
        }
        squash(&inner)
    }

    /// `m` is shown whole in the content frame at `w` x `h`.
    fn body_shows(app: &App, w: u16, h: u16, m: &Msg) -> bool {
        body_text(app, w, h).contains(&squash(&Catalog::new().plain(app.locale, m)))
    }

    fn is_dialog(app: &App, enable: bool) -> bool {
        matches!(&app.modal, Modal::Dialog(d) if match d.kind {
            DialogKind::AdblockEnable { .. } => enable,
            DialogKind::AdblockDisable { .. } => !enable,
            _ => false,
        })
    }

    #[test]
    fn check_input_follows_the_sdk_rule() {
        assert_eq!(validate(""), Err(InputError::Empty));
        assert_eq!(validate("a b"), Err(InputError::Invalid));
        assert_eq!(validate("a\tb"), Err(InputError::Invalid));
        assert_eq!(validate("a\nb"), Err(InputError::Invalid));
        assert_eq!(validate("a\u{1b}[2Jb"), Err(InputError::Invalid));
        assert_eq!(validate(&"x".repeat(CHECK_LIMIT + 1)), Err(InputError::TooLong));
        assert_eq!(validate(&"x".repeat(CHECK_LIMIT)), Ok(()));
        assert_eq!(validate("https://ads.example.com/a?b=c"), Ok(()));
        assert_eq!(validate("\u{4f8b}\u{3048}.jp"), Ok(()));
    }

    /// Who may do what: privilege (root until batch 1f), the hosts file,
    /// trust of the data directory (from the state or the health), one
    /// change at a time, and the state read before a dialog names it.
    #[test]
    fn actions_follow_privilege_trust_and_busy_state() {
        let reasons = |app: &App| {
            [
                enable_unavailable(app),
                disable_unavailable(app),
                sync_unavailable(app),
                check_unavailable(app),
            ]
        };
        let hosts_root = || Some(msg::palette_reason_network_hosts_root());
        let root_reason = || Some(msg::palette_reason_network_root());
        let untrusted_reason = || Some(msg::palette_reason_untrusted_data_dir());
        let busy_reason = || Some(msg::palette_reason_busy());
        let not_read = || Some(msg::palette_reason_network_not_read());
        let already_on = || Some(msg::palette_reason_network_already_on());
        let already_off = || Some(msg::palette_reason_network_already_off());
        // A normal user whose hosts file is writable: everything is offered
        // but the change to the state it is already in (UI review P2-1).
        assert_eq!(
            reasons(&app(true, status(false, false))),
            [None, already_off(), None, None]
        );
        assert_eq!(
            reasons(&app(true, status(true, false))),
            [already_on(), None, None, None]
        );
        // Without hosts-file access: on and off are dimmed with the root
        // hint; sync and check work.
        assert_eq!(
            reasons(&app(false, status(false, false))),
            [hosts_root(), already_off(), None, None]
        );
        assert_eq!(
            reasons(&app(false, status(true, false))),
            [already_on(), hosts_root(), None, None]
        );
        // Root: turning on and syncing are not offered (batch 1f).
        let mut root = app(true, status(false, false));
        root.header.privilege = Privilege::Root;
        assert_eq!(reasons(&root), [root_reason(), already_off(), root_reason(), None]);
        root.network.status = Load::Loaded(Box::new(status(true, false)));
        assert_eq!(reasons(&root), [already_on(), None, root_reason(), None]);
        // An untrusted data directory, from the state: read-only for a
        // normal user; root can still turn blocking off.
        let all_untrusted = [
            untrusted_reason(),
            untrusted_reason(),
            untrusted_reason(),
            untrusted_reason(),
        ];
        assert_eq!(reasons(&app(true, status(true, true))), all_untrusted);
        let mut untrusted_root = app(true, status(true, true));
        untrusted_root.header.privilege = Privilege::Root;
        assert_eq!(
            reasons(&untrusted_root),
            [untrusted_reason(), None, untrusted_reason(), untrusted_reason()]
        );
        // The state of an untrusted directory is only recorded: turning off
        // stays offered to root while it says "off", until the hosts lines
        // are known to be gone.
        untrusted_root.network.status = Load::Loaded(Box::new(status(false, true)));
        assert_eq!(reasons(&untrusted_root).get(1), Some(&None));
        untrusted_root.network.hosts_cleared = true;
        assert_eq!(reasons(&untrusted_root).get(1), Some(&already_off()));
        // The health warning alone has the same effect.
        let mut health = app(true, status(false, false));
        health.status_screen.dashboard = Load::Loaded(crate::screens::status::tests::dashboard(
            r#"{"type": "data_dir_untrusted"}"#,
            "",
        ));
        assert_eq!(reasons(&health), all_untrusted);
        // One change at a time; the check still works.
        let mut busy_app = app(true, status(false, false));
        busy_app.network.busy = Some(Change::Sync);
        assert_eq!(reasons(&busy_app), [busy_reason(), busy_reason(), busy_reason(), None]);
        // One check at a time.
        let mut checking = app(true, status(false, false));
        checking.network.checking = true;
        assert_eq!(reasons(&checking), [None, already_off(), None, busy_reason()]);
        // Before the state is read the dialogs have no hosts file to name,
        // and an untrusted data directory is not known yet (audit F-1).
        let mut unread = app(true, status(false, false));
        unread.network.status = Load::Loading;
        assert_eq!(reasons(&unread), [not_read(), not_read(), not_read(), not_read()]);
        unread.network.status = Load::Failed(Vec::new());
        assert_eq!(reasons(&unread), [not_read(), not_read(), not_read(), not_read()]);
    }

    /// Audit F-1: `s` and `c` pressed before the first read reply make no
    /// call, so an untrusted data directory never sees a sync or a check.
    #[test]
    fn sync_and_check_wait_for_the_first_read() {
        let mut app = fixture(Locale::En, sublime());
        app.status_screen.capabilities = Some(capabilities(true));
        key(&mut app, ch('6'));
        assert!(matches!(calls(&mut app).as_slice(), [Call::AdblockLoad]));
        key(&mut app, ch('s'));
        assert!(warning(&app).is_some_and(|w| w.parts.contains(&msg::palette_reason_network_not_read())));
        assert_eq!(app.network.busy, None);
        assert_eq!(app.jobs, Vec::new());
        key(&mut app, ch('c'));
        assert!(!app.network.editing);
        assert!(warning(&app).is_some_and(|w| w.parts.contains(&msg::palette_reason_network_not_read())));
        assert!(calls(&mut app).is_empty());
        assert!(!app.network.checking);
        // The read reports an untrusted directory: still nothing is offered.
        reply(
            &mut app,
            Reply::AdblockLoaded {
                status: Ok(Box::new(status(false, true))),
                log: Ok(Vec::new()),
            },
        );
        for k in ['s', 'c'] {
            key(&mut app, ch(k));
        }
        assert!(!app.network.editing);
        assert!(calls(&mut app).is_empty());
    }

    /// Audit F-2: a dialog confirmed after the data directory became
    /// untrusted (from the state or the health) or the hosts-file access was
    /// lost starts nothing and says why.
    #[test]
    fn stale_dialog_rechecks_trust_and_hosts_access() {
        let refused = |app: &mut App, reason: Msg| {
            assert_eq!(key(app, ch('y')), Effect::Redraw);
            assert!(matches!(app.modal, Modal::None));
            assert!(calls(app).is_empty());
            assert_eq!(app.network.busy, None);
            let shown = warning(app).expect("a warning");
            assert!(shown.parts.contains(&reason), "{shown:?}");
        };
        // Turn-on; a reload reports the directory untrusted.
        let mut app = app(true, status(false, false));
        key(&mut app, ch('e'));
        assert!(is_dialog(&app, true));
        app.network.status = Load::Loaded(Box::new(status(false, true)));
        refused(&mut app, msg::palette_reason_untrusted_data_dir());
        // Turn-on; the dashboard health gains the warning.
        let mut app = self::app(true, status(false, false));
        key(&mut app, ch('e'));
        app.status_screen.dashboard = Load::Loaded(crate::screens::status::tests::dashboard(
            r#"{"type": "data_dir_untrusted"}"#,
            "",
        ));
        refused(&mut app, msg::palette_reason_untrusted_data_dir());
        // Turn-off as a normal user; the hosts file is no longer writable.
        let mut app = self::app(true, status(true, false));
        key(&mut app, ch('x'));
        assert!(is_dialog(&app, false));
        app.status_screen.capabilities = Some(capabilities(false));
        refused(&mut app, msg::palette_reason_network_hosts_root());
        // Turn-on; the hosts file is no longer writable.
        let mut app = self::app(true, status(false, false));
        key(&mut app, ch('e'));
        app.status_screen.capabilities = Some(capabilities(false));
        refused(&mut app, msg::palette_reason_network_hosts_root());
    }

    /// Audit F-3: both confirmations ignore `y` and `Enter` on Confirm
    /// until they are armed (400 ms outside tests); `n` works at once.
    #[test]
    fn network_dialogs_wait_for_the_arm_delay() {
        let later = std::time::Instant::now() + std::time::Duration::from_secs(3600);
        let arm = |app: &mut App, at: std::time::Instant| {
            if let Modal::Dialog(d) = &mut app.modal {
                d.armed_at = at;
            }
        };
        for (opener, enabled) in [('e', false), ('x', true)] {
            let mut app = app(true, status(enabled, false));
            key(&mut app, ch(opener));
            arm(&mut app, later);
            assert_eq!(key(&mut app, ch('y')), Effect::None, "{opener}");
            key(&mut app, press(KeyCode::Tab));
            assert_eq!(key(&mut app, press(KeyCode::Enter)), Effect::None, "{opener}");
            assert!(matches!(app.modal, Modal::Dialog(_)), "{opener}");
            assert!(calls(&mut app).is_empty(), "{opener}");
            assert_eq!(app.network.busy, None, "{opener}");
            // Armed: `y` answers.
            arm(&mut app, std::time::Instant::now());
            assert_eq!(key(&mut app, ch('y')), Effect::Redraw, "{opener}");
            let sent = calls(&mut app);
            if opener == 'e' {
                assert!(matches!(sent.as_slice(), [Call::AdblockEnable]), "{sent:?}");
            } else {
                assert!(matches!(sent.as_slice(), [Call::AdblockDisable]), "{sent:?}");
            }
            // `n` closes during the guard.
            let mut app = self::app(true, status(enabled, false));
            key(&mut app, ch(opener));
            arm(&mut app, later);
            assert_eq!(key(&mut app, ch('n')), Effect::Redraw, "{opener}");
            assert!(matches!(app.modal, Modal::None), "{opener}");
            assert!(calls(&mut app).is_empty(), "{opener}");
        }
    }

    /// Audit F-4: as root on an untrusted data directory the screen says
    /// that only turning off is possible, labels the state as recorded in
    /// the directory, and after the turn-off says that the hosts lines were
    /// removed and the recorded setting kept, while the re-read still says
    /// "on".
    #[test]
    fn root_turn_off_on_an_untrusted_directory_tells_what_changed() {
        let mut app = app(true, status(true, true));
        app.header.privilege = Privilege::Root;
        assert!(body_shows(&app, 120, 40, &msg::network_untrusted_notice_root()));
        assert!(!body_shows(&app, 120, 40, &msg::network_untrusted_notice()));
        assert!(body_shows(&app, 120, 40, &msg::network_state_recorded_enabled()));
        key(&mut app, ch('x'));
        assert!(is_dialog(&app, false));
        key(&mut app, ch('y'));
        assert!(matches!(calls(&mut app).as_slice(), [Call::AdblockDisable]));
        reply(&mut app, Reply::AdblockDisabled(Ok(())));
        let done = app.current_status().unwrap();
        assert_eq!(done.kind, StatusKind::Info);
        assert_eq!(done.parts, vec![msg::network_done_disabled_untrusted()]);
        // The state is read again; it still records "on".
        assert!(matches!(calls(&mut app).as_slice(), [Call::AdblockLoad]));
        reply(
            &mut app,
            Reply::AdblockLoaded {
                status: Ok(Box::new(status(true, true))),
                log: Ok(Vec::new()),
            },
        );
        assert!(app.network.hosts_cleared);
        // UI review P1-4: the first line says the hosts file blocks nothing
        // now, and one note says what the directory still records. The
        // status line holds the done message until it is dismissed or
        // replaced.
        let note = msg::network_note_hosts_cleared();
        for (w, h) in [(120, 40), (80, 24), (60, 16)] {
            assert!(body_shows(&app, w, h, &note), "{}", render_text(&app, w, h));
            assert!(
                body_shows(&app, w, h, &msg::network_state_hosts_cleared()),
                "{}",
                render_text(&app, w, h)
            );
        }
        let root_note = msg::network_note_root(&SafeText::new(cli_commands::SUDO_ADBLOCK_ENABLE));
        for gone in [
            msg::network_state_recorded_enabled(),
            msg::network_untrusted_notice_root(),
            root_note,
        ] {
            assert!(!body_shows(&app, 120, 40, &gone), "{gone:?}");
        }
        // Nothing is left to turn off.
        assert_eq!(
            disable_unavailable(&app),
            Some(msg::palette_reason_network_already_off())
        );
        // Once the recorded setting is off, the note goes.
        reply(
            &mut app,
            Reply::AdblockLoaded {
                status: Ok(Box::new(status(false, true))),
                log: Ok(Vec::new()),
            },
        );
        assert!(!app.network.hosts_cleared);
        assert!(!body_shows(&app, 120, 40, &note), "{}", render_text(&app, 120, 40));
        assert!(body_shows(&app, 120, 40, &msg::network_state_recorded_disabled()));
        // A normal user's notice still says nothing is changed, and a
        // trusted turn-off has the plain message.
        let user = self::app(true, status(true, true));
        assert!(body_shows(&user, 120, 40, &msg::network_untrusted_notice()));
        let mut trusted = self::app(true, status(true, false));
        key(&mut trusted, ch('x'));
        key(&mut trusted, ch('y'));
        trusted.take_requests();
        reply(&mut trusted, Reply::AdblockDisabled(Ok(())));
        assert_eq!(
            trusted.current_status().unwrap().parts,
            vec![msg::network_done_disabled()]
        );
        assert!(!trusted.network.hosts_cleared);
    }

    #[test]
    fn registry_binds_the_four_network_actions() {
        for (command, k) in [
            (Command::NetworkEnable, keys::ENABLE),
            (Command::NetworkDisable, keys::DISABLE),
            (Command::NetworkSync, keys::SYNC),
            (Command::NetworkCheck, keys::CHECK),
        ] {
            let action = action_for_command(command).unwrap();
            assert_eq!(action.key(), Some(k));
            assert!(action.applies_on(Screen::Network));
            assert!(!action.applies_on(Screen::Status));
            assert_eq!(action_for_key(Screen::Network, k).map(|a| a.command), Some(command));
        }
        for action in ACTIONS.iter().filter(|a| a.id.starts_with("network.")) {
            assert_eq!(
                action.state_changing,
                action.command != Command::NetworkCheck,
                "{}",
                action.id
            );
        }
        // The body scrolls with j/k: neither is an action of the screen.
        for k in ["j", "k"] {
            assert!(action_for_key(Screen::Network, k).is_none(), "{k}");
        }
    }

    /// Entering the screen reads the state and the log, once while a read
    /// is in flight; a read asked for meanwhile follows the answer.
    #[test]
    fn entering_the_screen_reads_the_state_once() {
        let mut app = fixture(Locale::En, sublime());
        assert_eq!(key(&mut app, ch('6')), Effect::Redraw);
        assert_eq!(app.screen, Screen::Network);
        assert!(matches!(calls(&mut app).as_slice(), [Call::AdblockLoad]));
        assert!(matches!(app.network.status, Load::Loading));
        let shown = render_text(&app, 100, 30);
        assert!(shown.contains("Ad blocking: not read yet"), "{shown}");
        key(&mut app, ch('1'));
        key(&mut app, ch('6'));
        assert!(
            !calls(&mut app).iter().any(|c| matches!(c, Call::AdblockLoad)),
            "no second read while one is in flight"
        );
        reply(
            &mut app,
            Reply::AdblockLoaded {
                status: Ok(Box::new(status(false, false))),
                log: Ok(log(&["ads.example.com"])),
            },
        );
        assert!(matches!(app.network.status, Load::Loaded(_)));
        assert!(matches!(app.network.log, Load::Loaded(_)));
        // The read asked for while one was in flight.
        assert!(matches!(calls(&mut app).as_slice(), [Call::AdblockLoad]));
        reply(
            &mut app,
            Reply::AdblockLoaded {
                status: Ok(Box::new(status(false, false))),
                log: Ok(Vec::new()),
            },
        );
        assert!(calls(&mut app).is_empty());
        assert_eq!(app.network.reading, Reading::Idle);
    }

    /// A state that cannot be read is an error with its headline; a log
    /// that cannot be read says so in its section.
    #[test]
    fn failed_reads_are_shown() {
        let mut app = fixture(Locale::En, sublime());
        key(&mut app, ch('6'));
        app.take_requests();
        reply(
            &mut app,
            Reply::AdblockLoaded {
                status: Err(SdkError::Corrupt {
                    what: "hosts file",
                    detail: "bad".into(),
                }),
                log: Err(SdkError::Cancelled),
            },
        );
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Error));
        let shown = render_text(&app, 100, 30);
        assert!(shown.contains("the state could not be read"), "{shown}");
        // Nothing that needs the state is offered.
        assert!(enable_unavailable(&app).is_some() && disable_unavailable(&app).is_some());
    }

    #[test]
    fn turning_blocking_on_asks_first_and_then_calls_once() {
        let mut app = app(true, status(false, false));
        assert_eq!(key(&mut app, ch('e')), Effect::Redraw);
        assert!(is_dialog(&app, true));
        let Modal::Dialog(dialog) = &app.modal else {
            panic!("no dialog");
        };
        assert_eq!(dialog.focus, Button::Cancel);
        // The dialog names the hosts file and the rules (plan 6.6).
        let shown = dialog_text(&app, 100, 30);
        assert!(shown.contains("/etc/hosts") && shown.contains("123456"), "{shown}");
        // Cancel is focused: Enter, `n` and Esc close without a call.
        assert_eq!(key(&mut app, press(KeyCode::Enter)), Effect::Redraw);
        assert!(matches!(app.modal, Modal::None));
        key(&mut app, ch('e'));
        assert_eq!(key(&mut app, ch('n')), Effect::Redraw);
        assert!(matches!(app.modal, Modal::None));
        key(&mut app, ch('e'));
        assert_eq!(key(&mut app, press(KeyCode::Esc)), Effect::Redraw);
        assert!(matches!(app.modal, Modal::None));
        assert!(calls(&mut app).is_empty());
        assert_eq!(app.network.busy, None);
        // `y` confirms.
        key(&mut app, ch('e'));
        assert_eq!(key(&mut app, ch('y')), Effect::Redraw);
        assert!(matches!(calls(&mut app).as_slice(), [Call::AdblockEnable]));
        assert_eq!(app.network.busy, Some(Change::Enable));
        assert!(render_text(&app, 100, 30).contains("Turning ad blocking on"));
        // Meanwhile nothing else starts.
        for k in ['e', 'x', 's'] {
            key(&mut app, ch(k));
            assert!(matches!(app.modal, Modal::None), "{k}");
        }
        assert!(calls(&mut app).is_empty());
        let report = serde_json::from_value(json!({"domains_blocked": 5, "lists": 2})).unwrap();
        reply(&mut app, Reply::AdblockEnabled(Ok(report)));
        assert_eq!(app.network.busy, None);
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Info));
        // The state is read again.
        assert!(matches!(calls(&mut app).as_slice(), [Call::AdblockLoad]));
        reply(
            &mut app,
            Reply::AdblockLoaded {
                status: Ok(Box::new(status(true, false))),
                log: Ok(Vec::new()),
            },
        );
        // A failed turn-off is an error with the action's title.
        key(&mut app, ch('x'));
        key(&mut app, ch('y'));
        assert!(matches!(calls(&mut app).as_slice(), [Call::AdblockDisable]));
        reply(
            &mut app,
            Reply::AdblockDisabled(Err(SdkError::PermissionDenied {
                operation: prx_sd_sdk::Operation::ModifyHostsFile,
                path: None,
                hint: String::new(),
            })),
        );
        let error = app.current_status().unwrap();
        assert_eq!(error.kind, StatusKind::Error);
        assert_eq!(error.parts.first(), Some(&msg::palette_network_disable_title()));
        assert_eq!(app.network.busy, None);
    }

    #[test]
    fn turning_blocking_off_asks_first() {
        let mut app = app(true, status(true, false));
        key(&mut app, ch('x'));
        assert!(is_dialog(&app, false));
        assert!(calls(&mut app).is_empty());
        let shown = dialog_text(&app, 100, 30);
        assert!(shown.contains("/etc/hosts"), "{shown}");
        key(&mut app, press(KeyCode::Tab));
        assert_eq!(key(&mut app, press(KeyCode::Enter)), Effect::Redraw);
        assert!(matches!(calls(&mut app).as_slice(), [Call::AdblockDisable]));
        assert_eq!(app.network.busy, Some(Change::Disable));
        reply(&mut app, Reply::AdblockDisabled(Ok(())));
        assert_eq!(app.network.busy, None);
        assert!(matches!(calls(&mut app).as_slice(), [Call::AdblockLoad]));
    }

    /// A dialog confirmed after the state changed starts nothing (another
    /// change running, `--read-only`).
    #[test]
    fn confirmation_is_checked_again_when_confirmed() {
        let mut app = app(true, status(false, false));
        key(&mut app, ch('e'));
        app.network.busy = Some(Change::Sync);
        key(&mut app, ch('y'));
        assert!(calls(&mut app).is_empty());
        assert!(warning(&app).is_some());
        assert_eq!(app.network.busy, Some(Change::Sync));

        let mut app = self::app(true, status(true, false));
        key(&mut app, ch('x'));
        assert!(is_dialog(&app, false));
        app.read_only = true;
        key(&mut app, ch('y'));
        assert!(calls(&mut app).is_empty());
        assert_eq!(app.network.busy, None);
    }

    #[test]
    fn root_never_calls_enable_or_sync() {
        let mut app = app(true, status(false, false));
        app.header.privilege = Privilege::Root;
        for k in ['e', 's'] {
            key(&mut app, ch(k));
            assert!(matches!(app.modal, Modal::None), "{k}");
            assert_eq!(app.network.busy, None, "{k}");
            assert!(warning(&app).is_some(), "{k}");
        }
        assert!(calls(&mut app).is_empty());
        assert_eq!(app.jobs, Vec::new());
        // The note says why and gives the way forward (UI review P1-5).
        let note = msg::network_note_root(&SafeText::new(cli_commands::SUDO_ADBLOCK_ENABLE));
        for locale in [Locale::En, Locale::ZhCn] {
            app.locale = locale;
            for (w, h) in [(120, 40), (80, 24), (60, 16)] {
                assert!(
                    body_shows(&app, w, h, &note),
                    "{locale:?} {w}x{h}\n{}",
                    render_text(&app, w, h)
                );
            }
        }
        app.locale = Locale::En;
        // Turning off is offered as root while blocking is on.
        app.network.status = Load::Loaded(Box::new(status(true, false)));
        key(&mut app, ch('x'));
        assert!(is_dialog(&app, false));
    }

    #[test]
    fn dimmed_enable_for_a_user_explains_the_root_need() {
        let mut app = app(false, status(false, false));
        key(&mut app, ch('e'));
        assert!(matches!(app.modal, Modal::None));
        let shown = warning(&app).unwrap();
        assert!(shown.parts.contains(&msg::palette_reason_network_hosts_root()));
        // Audit F-5, UI review P2-6: one hint with the command that fits the
        // state (turn on while off, off while on), saying it acts with
        // root's own settings; whole at every size and in both languages.
        for (enabled, command, other) in [
            (
                false,
                cli_commands::SUDO_ADBLOCK_ENABLE,
                cli_commands::SUDO_ADBLOCK_DISABLE,
            ),
            (
                true,
                cli_commands::SUDO_ADBLOCK_DISABLE,
                cli_commands::SUDO_ADBLOCK_ENABLE,
            ),
        ] {
            app.network.status = Load::Loaded(Box::new(status(enabled, false)));
            let hint = msg::network_note_hosts_root(&SafeText::new(command));
            for locale in [Locale::En, Locale::ZhCn] {
                app.locale = locale;
                for (w, h) in [(120, 40), (80, 24), (60, 16)] {
                    assert!(
                        body_shows(&app, w, h, &hint),
                        "{locale:?} {w}x{h}: {hint:?}\n{}",
                        render_text(&app, w, h)
                    );
                    assert!(!body_text(&app, w, h).contains(&squash(other)), "{other}");
                }
            }
            app.locale = Locale::En;
        }
        app.network.status = Load::Loaded(Box::new(status(false, false)));
        let body = body_text(&app, 80, 24);
        assert!(body.contains("root'sownsettingsandlists,nottheonesshownhere"), "{body}");
        let hints = footer_hints(&app);
        let enable = hints.iter().find(|h| h.key == keys::ENABLE).unwrap();
        assert_eq!(enable.unavailable, Some(msg::palette_reason_network_hosts_root()));
    }

    #[test]
    fn read_only_mode_blocks_the_changes_but_not_the_check() {
        let mut app = app(true, status(false, false));
        app.read_only = true;
        for k in ['e', 'x', 's'] {
            key(&mut app, ch(k));
            assert!(matches!(app.modal, Modal::None), "{k}");
            assert_eq!(app.network.busy, None, "{k}");
            assert!(
                warning(&app).is_some_and(|s| s.parts.contains(&msg::palette_reason_read_only())),
                "{k}"
            );
        }
        assert!(calls(&mut app).is_empty());
        key(&mut app, ch('c'));
        assert!(app.network.editing);
    }

    #[test]
    fn a_sync_is_a_job_until_its_answer() {
        let mut app = app(true, status(false, false));
        key(&mut app, ch('s'));
        assert!(matches!(calls(&mut app).as_slice(), [Call::AdblockSync]));
        assert_eq!(app.jobs.len(), 1);
        assert_eq!(app.jobs.first().map(|j| j.kind), Some(JobKind::AdblockSync));
        assert!(render_text(&app, 100, 30).contains("Downloading the filter lists"));
        // The palette entry "go to the running sync" is offered now.
        let go = action_for_command(Command::GoToJob(JobKind::AdblockSync)).unwrap();
        assert!(go.unavailable(&app).is_none());
        let report = serde_json::from_value(json!({"lists_synced": 3, "total_rules": 99})).unwrap();
        reply(&mut app, Reply::AdblockSynced(Ok(report)));
        assert_eq!(app.jobs, Vec::new());
        assert_eq!(app.network.busy, None);
        assert!(matches!(calls(&mut app).as_slice(), [Call::AdblockLoad]));
        // A failed sync ends the job too.
        key(&mut app, ch('s'));
        app.take_requests();
        reply(&mut app, Reply::AdblockSynced(Err(SdkError::Cancelled)));
        assert_eq!(app.jobs, Vec::new());
        assert_eq!(app.network.busy, None);
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Error));
    }

    #[test]
    fn check_input_types_validates_and_sends() {
        let mut app = app(true, status(false, false));
        key(&mut app, ch('c'));
        assert!(app.network.editing);
        // Screen keys are text here: `q` does not quit, `6` stays.
        type_text(&mut app, "q6");
        assert_eq!(app.network.input.text(), "q6");
        assert_eq!(app.screen, Screen::Network);
        key(&mut app, press(KeyCode::Backspace));
        key(&mut app, press(KeyCode::Backspace));
        // Empty: refused with a message, the input keeps the keyboard.
        key(&mut app, press(KeyCode::Enter));
        assert!(app.network.editing);
        assert!(warning(&app).unwrap().parts.contains(&msg::network_input_empty()));
        // A space is invalid.
        type_text(&mut app, "a b");
        key(&mut app, press(KeyCode::Enter));
        assert!(warning(&app).unwrap().parts.contains(&msg::network_input_invalid()));
        assert!(calls(&mut app).is_empty());
        // A control chord does not type.
        key(&mut app, KeyEvent::new(KeyCode::Char('w'), KeyModifiers::CONTROL));
        assert!(!app.network.input.text().contains('w'));
        app.network.input.set("a");
        type_text(&mut app, ".example.com");
        key(&mut app, press(KeyCode::Enter));
        assert!(!app.network.editing);
        assert!(app.network.checking);
        let sent = calls(&mut app);
        assert!(
            matches!(sent.as_slice(), [Call::AdblockCheck(input)] if input == "a.example.com"),
            "{sent:?}"
        );
        assert!(render_text(&app, 100, 30).contains("Checking"));
        // Esc leaves the input without a check.
        app.network.checking = false;
        key(&mut app, ch('c'));
        type_text(&mut app, "x");
        key(&mut app, press(KeyCode::Esc));
        assert!(!app.network.editing);
        assert!(calls(&mut app).is_empty());
    }

    #[test]
    fn check_answers_are_shown_and_a_refusal_rereads_the_state() {
        let mut app = app(true, status(false, false));
        app.network.checking = true;
        reply(
            &mut app,
            Reply::AdblockChecked {
                input: "ads.example.com".into(),
                result: Ok(verdict(true)),
            },
        );
        assert!(!app.network.checking);
        let shown = render_text(&app, 120, 40);
        assert!(
            shown.contains("ads.example.com matches the filter lists (Ads)"),
            "{shown}"
        );
        assert!(shown.contains("List: EasyList"), "{shown}");
        assert!(shown.contains("Rule: ||ads.example.com^"), "{shown}");
        reply(
            &mut app,
            Reply::AdblockChecked {
                input: "example.org".into(),
                result: Ok(verdict(false)),
            },
        );
        let shown = render_text(&app, 120, 40);
        assert!(shown.contains("example.org matches no enabled filter list"), "{shown}");
        assert!(!shown.contains("Rule:"), "{shown}");
        let refused = SdkError::Refused {
            reason: Refusal::DataDirNotTrusted,
            path: None,
            detail: None,
        };
        reply(
            &mut app,
            Reply::AdblockChecked {
                input: "x".into(),
                result: Err(refused),
            },
        );
        assert!(app.network.check.is_none());
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Error));
        assert!(matches!(calls(&mut app).as_slice(), [Call::AdblockLoad]));
    }

    #[test]
    fn untrusted_data_directory_makes_the_screen_read_only() {
        let mut app = app(true, status(true, true));
        let shown = render_text(&app, 120, 40);
        assert!(
            shown.contains("Read-only: the data directory is not trusted"),
            "{shown}"
        );
        assert!(!shown.contains("Rules:"), "{shown}");
        // No change or check is offered; nothing is called.
        for k in ['e', 'x', 's', 'c'] {
            key(&mut app, ch(k));
            assert!(matches!(app.modal, Modal::None), "{k}");
            assert!(!app.network.editing, "{k}");
            assert_eq!(app.network.busy, None, "{k}");
        }
        assert!(calls(&mut app).is_empty());
        // A check typed before the state said so is not sent.
        let mut app = self::app(true, status(false, false));
        key(&mut app, ch('c'));
        type_text(&mut app, "ads.example.com");
        app.network.status = Load::Loaded(Box::new(status(false, true)));
        key(&mut app, press(KeyCode::Enter));
        assert!(calls(&mut app).is_empty());
        assert!(warning(&app).is_some());
    }

    #[test]
    fn untrusted_text_never_reaches_the_screen_raw() {
        let mut app = app(true, status(true, true));
        app.network.log = Load::Loaded(log(&[
            "evil\u{1b}[2J\u{1b}]0;pwned\u{7}.example.com",
            "rlo\u{202e}moc.live.example",
            "tab\tand\nnewline.example",
            "\u{9b}31mc1.example",
        ]));
        app.network.check = Some(CheckShown {
            input: SafeText::new("a\u{1b}[31m.example"),
            verdict: serde_json::from_value(json!({
                "blocked": true, "category": "ads",
                "filter": "f\u{1b}[0m", "matched_rule": "r\u{202e}x"
            }))
            .unwrap(),
        });
        for (w, h) in [(120, 40), (80, 24), (60, 16)] {
            // `render_text` fails on any raw control in any cell.
            render_text(&app, w, h);
        }
        let shown = render_text(&app, 120, 40);
        assert!(!shown.contains('\u{1b}') && !shown.contains('\u{202e}'), "{shown}");
    }

    /// Every name of the hostile corpus, as a list name, a log domain, a
    /// filter, a rule and a typed input, in both languages and at the
    /// smallest and a common size.
    #[test]
    fn hostile_corpus_renders_without_raw_controls_on_the_network_screen() {
        let hostile: Vec<String> = crate::sanitize::tests::hostile_paths()
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let refs: Vec<&str> = hostile.iter().map(String::as_str).collect();
        for untrusted in [false, true] {
            let mut app = app(true, status(true, untrusted));
            app.network.log = Load::Loaded(log(&refs));
            for name in &hostile {
                if let Load::Loaded(status) = &mut app.network.status
                    && let Some(list) = status.lists.first_mut()
                {
                    list.name.clone_from(name);
                }
                app.network.check = Some(CheckShown {
                    input: SafeText::new_capped(name),
                    verdict: serde_json::from_value(json!({
                        "blocked": true, "category": "ads", "filter": name, "matched_rule": name
                    }))
                    .unwrap(),
                });
                app.network.input.set(name);
                app.network.editing = true;
                for locale in [Locale::En, Locale::ZhCn] {
                    app.locale = locale;
                    render_text(&app, 80, 24);
                    render_text(&app, 60, 16);
                }
            }
        }
    }

    #[test]
    fn log_shows_at_most_two_hundred_entries() {
        let mut app = app(true, status(true, false));
        let domains: Vec<String> = (0..250).map(|i| format!("d{i}.example")).collect();
        let refs: Vec<&str> = domains.iter().map(String::as_str).collect();
        app.network.log = Load::Loaded(log(&refs));
        let catalog = Catalog::new();
        let painter = Painter::new(&catalog, Locale::En, sublime(), false);
        // The heading and 200 rows.
        assert_eq!(log_lines(&app, &painter, 100).len(), 201);
        // The body scrolls to its end, which is the 200th entry.
        key(&mut app, ch('G'));
        let bottom = render_text(&app, 100, 30);
        assert!(bottom.contains("d199.example"), "{bottom}");
        assert!(!bottom.contains("d200.example"), "{bottom}");
    }

    /// While the input has the keyboard it stays in view, wherever the body
    /// was scrolled.
    #[test]
    fn check_input_stays_in_view_while_typing() {
        let mut app = app(true, status(true, false));
        app.header.privilege = Privilege::Root;
        app.network.log = Load::Loaded(log(&["a.example", "b.example", "c.example"]));
        app.network.offset = 40;
        app.network.editing = true;
        let catalog = Catalog::new();
        let painter = Painter::new(&catalog, Locale::En, sublime(), false);
        let (all, input_row) = lines(&app, &painter, 58);
        for rows in [1, 4, 10] {
            let first = first_row(&app, all.len(), rows, input_row);
            assert!(
                first <= input_row && input_row < first + rows,
                "{rows}: {first} {input_row}"
            );
        }
    }

    /// Paste rule (plan 6.7, batch 4d): a `Paste` event never confirms,
    /// cancels or activates anything on the Network screen. A pasted `y`,
    /// `n` or newline does not answer a dialog; outside the check input it is
    /// ignored; inside it is inserted as text and never sends the check.
    #[test]
    fn paste_never_confirms_network() {
        let pastes = [
            "y",
            "n",
            "\n",
            "\r\n",
            "y\n",
            "yes\r",
            "\u{1b}",
            "\u{1b}[201~y\n",
            "\t",
            "e",
            "x",
            "s",
            "c",
        ];
        // The two confirmation dialogs.
        for opener in ['e', 'x'] {
            let mut app = app(true, status(opener == 'x', false));
            key(&mut app, ch(opener));
            assert!(matches!(app.modal, Modal::Dialog(_)), "{opener}");
            for pasted in pastes {
                assert_eq!(app.handle_paste(pasted), Effect::None, "{pasted:?}");
                assert!(
                    matches!(&app.modal, Modal::Dialog(d) if d.focus == Button::Cancel),
                    "{opener} {pasted:?}"
                );
            }
            assert!(calls(&mut app).is_empty());
            assert_eq!(app.network.busy, None);
        }
        // On the screen, outside the input: ignored, nothing starts.
        let mut app = app(true, status(true, false));
        for pasted in pastes {
            assert_eq!(app.handle_paste(pasted), Effect::None, "{pasted:?}");
            assert!(matches!(app.modal, Modal::None));
            assert!(!app.network.editing);
        }
        assert!(calls(&mut app).is_empty());
        assert_eq!(app.jobs, Vec::new());
        // In the check input: inserted as text, never sent.
        key(&mut app, ch('c'));
        for pasted in pastes {
            app.handle_paste(pasted);
            assert!(app.network.editing, "{pasted:?}");
        }
        assert!(calls(&mut app).is_empty());
        assert!(!app.network.checking);
        // Control characters never enter the input; the echo is sanitised.
        assert!(!app.network.input.text().contains(['\n', '\r', '\u{1b}', '\t']));
        app.network.input.set("");
        app.handle_paste("evil\u{202e}.example");
        render_text(&app, 120, 40);
        // The input is capped, and the cut is said.
        assert_eq!(app.handle_paste(&"x".repeat(10_000)), Effect::Redraw);
        assert_eq!(app.network.input.text().chars().count(), crate::input::MAX_CHARS);
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Warning));
        assert!(calls(&mut app).is_empty());
    }

    /// The confirmation at the smallest size keeps the hosts file and what
    /// the change does.
    #[test]
    fn dialogs_at_60x16_keep_the_hosts_file_and_the_consequence() {
        for locale in [Locale::En, Locale::ZhCn] {
            let mut on = app(true, status(false, false));
            on.locale = locale;
            key(&mut on, ch('e'));
            assert_dialog_keeps(
                &on,
                &[
                    msg::network_confirm_enable_body(123_456),
                    msg::network_confirm_hosts(&SafeText::new("/etc/hosts")),
                ],
            );
            let mut off = app(true, status(true, false));
            off.locale = locale;
            key(&mut off, ch('x'));
            assert_dialog_keeps(
                &off,
                &[
                    msg::network_confirm_disable_consequence(123_456),
                    msg::network_confirm_hosts(&SafeText::new("/etc/hosts")),
                ],
            );
        }
        // Root on an untrusted directory: the consequence without a count.
        let mut root = app(true, status(true, true));
        root.header.privilege = Privilege::Root;
        key(&mut root, ch('x'));
        assert_dialog_keeps(&root, &[msg::network_confirm_disable_consequence_unread()]);
    }

    /// Every state line wraps instead of being cut, so the whole state
    /// stays readable at the smallest sizes, in both languages.
    #[test]
    fn state_lines_wrap_and_stay_whole() {
        let mut cases: Vec<(App, Msg)> = Vec::new();
        for (enabled, untrusted, m) in [
            (true, false, msg::network_state_enabled()),
            (false, false, msg::network_state_disabled()),
            (true, true, msg::network_state_recorded_enabled()),
            (false, true, msg::network_state_recorded_disabled()),
        ] {
            cases.push((app(true, status(enabled, untrusted)), m));
        }
        let mut cleared = app(true, status(true, true));
        cleared.header.privilege = Privilege::Root;
        cleared.network.hosts_cleared = true;
        cases.push((cleared, msg::network_state_hosts_cleared()));
        let mut loading = app(true, status(false, false));
        loading.network.status = Load::Loading;
        cases.push((loading, msg::network_state_unknown()));
        let mut failed = app(true, status(false, false));
        failed.network.status = Load::Failed(Vec::new());
        cases.push((failed, msg::network_load_failed()));
        for (mut app, m) in cases {
            for locale in [Locale::En, Locale::ZhCn] {
                app.locale = locale;
                for (w, h) in [(60, 16), (80, 24)] {
                    assert!(
                        body_shows(&app, w, h, &m),
                        "{locale:?} {w}x{h}: {m:?}\n{}",
                        render_text(&app, w, h)
                    );
                }
            }
        }
    }

    /// UI review round 2: the placeholder offers `c` only while the check
    /// is offered, and gives the reason otherwise; an empty log has a
    /// heading without a count.
    #[test]
    fn placeholder_and_empty_log_tell_the_truth() {
        let offer = msg::network_check_placeholder(&SafeText::new(keys::CHECK));
        let app = app(true, status(true, false));
        assert!(body_shows(&app, 80, 24, &offer));
        let catalog = Catalog::new();
        let painter = Painter::new(&catalog, Locale::En, sublime(), false);
        let mut loading = self::app(true, status(true, false));
        loading.network.status = Load::Loading;
        let mut failed = self::app(true, status(true, false));
        failed.network.status = Load::Failed(Vec::new());
        let mut untrusted_root = self::app(true, status(true, true));
        untrusted_root.header.privilege = Privilege::Root;
        for app in [loading, failed, self::app(true, status(true, true)), untrusted_root] {
            let reason = check_unavailable(&app).expect("not offered");
            let shown = msg::network_check_unavailable(&painter.text(&reason).0);
            assert!(!body_shows(&app, 80, 24, &offer), "{}", render_text(&app, 80, 24));
            assert!(body_shows(&app, 80, 24, &shown), "{}", render_text(&app, 80, 24));
        }
        let mut checking = self::app(true, status(true, false));
        checking.network.checking = true;
        assert!(!body_shows(&checking, 80, 24, &offer));
        // The empty log.
        let empty = self::app(true, status(true, false));
        assert!(body_shows(&empty, 120, 40, &msg::network_log_heading_none()));
        assert!(!body_shows(&empty, 120, 40, &msg::network_log_heading(0)));
        assert!(body_shows(&empty, 120, 40, &msg::network_log_empty()));
    }

    /// UI review P1-1: the turn-off dialog opens with what stops being
    /// blocked, then names the hosts file, then how it changes.
    #[test]
    fn turn_off_dialog_leads_with_the_consequence() {
        let catalog = Catalog::new();
        let mut app = app(true, status(true, false));
        key(&mut app, ch('x'));
        let shown = dialog_text(&app, 120, 40);
        let at = |m: &Msg| shown.find(&squash(&catalog.plain(Locale::En, m)));
        let consequence = at(&msg::network_confirm_disable_consequence(123_456)).expect("consequence");
        let hosts = at(&msg::network_confirm_hosts(&SafeText::new("/etc/hosts"))).expect("hosts");
        let how = at(&msg::network_confirm_disable_body()).expect("how");
        assert!(consequence < hosts && hosts < how, "{shown}");
        assert!(shown.contains("malwaredomainsincluded"), "{shown}");
    }

    /// UI review P1-2: the verdict is a match against the lists, and while
    /// blocking is off the screen says nothing blocks it now.
    #[test]
    fn check_verdict_is_a_list_match_and_says_when_blocking_is_off() {
        let not_active = msg::network_check_not_active();
        for (enabled, cleared, says_off) in [(false, false, true), (true, false, false), (true, true, true)] {
            let mut app = app(true, status(enabled, cleared));
            app.network.hosts_cleared = cleared;
            app.network.check = Some(CheckShown {
                input: SafeText::new("ads.example.com"),
                verdict: verdict(true),
            });
            let blocked = msg::network_check_blocked(&SafeText::new("ads.example.com"), &SafeText::new("Ads"));
            assert!(body_shows(&app, 120, 40, &blocked), "{}", render_text(&app, 120, 40));
            assert_eq!(body_shows(&app, 120, 40, &not_active), says_off, "{enabled} {cleared}");
        }
        let body = body_text(&app(true, status(false, false)), 120, 40);
        assert!(!body.contains("isblocked"), "{body}");
    }

    /// UI review P1-3: log categories are the catalogue's names in every
    /// locale, an unknown one is shown sanitised, and the action column is
    /// gone (every record is a block).
    #[test]
    fn log_categories_are_translated_and_the_action_column_is_gone() {
        let mut app = app(true, status(true, false));
        let entry = |domain: &str, category: &str| -> AdblockLogEntry {
            serde_json::from_value(json!({
                "timestamp": "2026-12-05T10:00:00Z", "domain": domain, "url": "https://d.example/",
                "category": category, "source": "dns", "action": "blocked"
            }))
            .unwrap()
        };
        let expected = [
            ("d1.example", "Ads", "Ads"),
            ("d2.example", "tracking", "Tracking"),
            ("d3.example", "MALWARE", "Malware"),
            ("d4.example", "odd\u{1b}[2J", "odd\\x1b[2J"),
        ];
        app.network.log = Load::Loaded(expected.iter().map(|(d, c, _)| entry(d, c)).collect());
        let shown = render_text(&app, 100, 40);
        for (domain, _, want) in expected {
            let row = shown.lines().find(|r| r.contains(domain)).expect(domain);
            let content = row.split('\u{2502}').nth(1).unwrap_or_default();
            assert!(content.trim_end().ends_with(want), "{row:?} {want}");
            assert!(!content.contains("blocked"), "{row:?}");
        }
        app.locale = Locale::ZhCn;
        let shown = render_text(&app, 100, 40);
        assert!(
            shown.contains("\u{5e7f}\u{544a}") && shown.contains("\u{8ddf}\u{8e2a}"),
            "{shown}"
        );
        assert!(!shown.contains("blocked") && !shown.contains("tracking"), "{shown}");
    }

    /// UI review P2-2: the last sync is shown in local time; text that is
    /// not a time is shown as it is, sanitised.
    #[test]
    fn last_sync_is_local_time() {
        let mut app = app(true, status(true, false));
        app.network.utc_offset = FixedOffset::east_opt(2 * 3600).unwrap();
        let body = body_text(&app, 120, 40);
        assert!(body.contains("Lastsync:2026-12-0512:00"), "{body}");
        if let Load::Loaded(s) = &mut app.network.status {
            s.last_sync = Some("yesterday\u{1b}[2J".into());
        }
        let body = body_text(&app, 120, 40);
        assert!(body.contains("Lastsync:yesterday\\x1b[2J"), "{body}");
        if let Load::Loaded(s) = &mut app.network.status {
            s.last_sync = None;
        }
        assert!(body_shows(&app, 120, 40, &msg::network_last_sync_never()));
    }

    /// UI review P2-3: a list that is on but not downloaded is marked and
    /// explained; a trusted screen with every list downloaded has no
    /// warning, and an untrusted one shows no download column at all.
    #[test]
    fn lists_on_but_not_downloaded_are_marked() {
        let warning = msg::network_lists_not_downloaded();
        let app = app(true, status(true, false));
        assert!(body_shows(&app, 120, 40, &warning), "{}", render_text(&app, 120, 40));
        let mut cached = self::app(true, status(true, false));
        if let Load::Loaded(s) = &mut cached.network.status {
            for list in &mut s.lists {
                list.cached = true;
            }
        }
        assert!(!body_shows(&cached, 120, 40, &warning));
        assert!(!body_shows(&self::app(true, status(true, true)), 120, 40, &warning));
    }

    /// The footer rows under the content frame, joined.
    fn footer_text(app: &App, w: u16, h: u16) -> String {
        let shown = render_text(app, w, h);
        let rows: Vec<&str> = shown.lines().collect();
        let last_frame = rows
            .iter()
            .rposition(|r| r.starts_with('\u{2514}') || r.contains(" \u{2514}"))
            .unwrap_or(0);
        rows.iter().skip(last_frame + 1).copied().collect::<Vec<_>>().join("\n")
    }

    /// UI review P2-4: the scroll hint is in the footer while the body
    /// overflows, but not under a confirmation or the palette, where `j`
    /// and `k` do not scroll the screen.
    #[test]
    fn footer_has_no_scroll_hint_under_a_dialog_or_the_palette() {
        let domains: Vec<String> = (0..30).map(|i| format!("d{i}.example")).collect();
        let refs: Vec<&str> = domains.iter().map(String::as_str).collect();
        let mut app = app(true, status(true, false));
        app.network.log = Load::Loaded(log(&refs));
        assert!(
            footer_text(&app, 80, 24).contains(keys::SCROLL),
            "{}",
            render_text(&app, 80, 24)
        );
        key(&mut app, ch('x'));
        assert!(is_dialog(&app, false));
        assert!(
            !footer_text(&app, 80, 24).contains(keys::SCROLL),
            "{}",
            render_text(&app, 80, 24)
        );
        key(&mut app, press(KeyCode::Esc));
        app.modal = Modal::Palette(crate::palette::PaletteState {
            query: String::new(),
            selected: 0,
        });
        assert!(
            !footer_text(&app, 80, 24).contains(keys::SCROLL),
            "{}",
            render_text(&app, 80, 24)
        );
    }

    /// UI review P2-7: while the check input has the keyboard, a line under
    /// it says what Enter and Esc do.
    #[test]
    fn check_input_says_what_enter_and_esc_do() {
        let mut app = app(true, status(true, false));
        let hint = msg::network_check_input_hint(&SafeText::new(keys::ENTER), &SafeText::new(keys::ESC));
        assert!(!body_shows(&app, 80, 24, &hint));
        key(&mut app, ch('c'));
        for (w, h) in [(80, 24), (60, 16)] {
            assert!(body_shows(&app, w, h, &hint), "{}", render_text(&app, w, h));
        }
    }

    /// The Network screen in one of its states, for the snapshots.
    fn snapshot_app(locale: Locale, state: &str) -> App {
        let normal = ["ads.example.com", "tracker.example.net", "metrics.example.org"];
        let hostile = [
            "evil\u{1b}[2J\u{1b}]0;pwned\u{7}.example.com",
            "rlo\u{202e}moc.live.example",
            "tab\tand\nnewline.example",
            "\u{9b}31mc1.example",
            "zero\u{200b}width\u{2066}.example",
            "long.example.com.long.example.com.long.example.com.long.example.com.long.example.com",
        ];
        let mut a = match state {
            "disabled" | "confirm_enable" | "check_verdict_disabled" | "enabling" => app(true, status(false, false)),
            "enable_dimmed_user" => app(false, status(false, false)),
            "enable_dimmed_root" => {
                let mut a = app(true, status(false, false));
                a.header.privilege = Privilege::Root;
                a
            }
            "untrusted" => app(true, status(true, true)),
            "untrusted_root" | "confirm_disable_untrusted_root" => {
                let mut a = app(true, status(true, true));
                a.header.privilege = Privilege::Root;
                a
            }
            "untrusted_root_cleared" => {
                let mut a = app(true, status(true, true));
                a.header.privilege = Privilege::Root;
                a.network.hosts_cleared = true;
                a
            }
            "root_enabled" => {
                let mut a = app(true, status(true, false));
                a.header.privilege = Privilege::Root;
                a
            }
            _ => app(true, status(true, false)),
        };
        a.network.log = Load::Loaded(log(
            if matches!(
                state,
                "hostile_log"
                    | "untrusted"
                    | "untrusted_root"
                    | "untrusted_root_cleared"
                    | "confirm_disable_untrusted_root"
            ) {
                &hostile
            } else {
                &normal
            },
        ));
        match state {
            "check_verdict" | "check_verdict_disabled" => {
                a.network.check = Some(CheckShown {
                    input: SafeText::new("ads.example.com"),
                    verdict: verdict(true),
                });
            }
            "loading" => {
                a.network.status = Load::Loading;
                a.network.log = Load::Loading;
            }
            "load_failed" => {
                a.handle_message(Message::Reply(Reply::AdblockLoaded {
                    status: Err(SdkError::Corrupt {
                        what: "hosts file",
                        detail: "larger than 16777216 bytes".into(),
                    }),
                    log: Err(SdkError::Cancelled),
                }));
            }
            "syncing" => {
                key(&mut a, ch('s'));
                a.take_requests();
            }
            "empty" => {
                if let Load::Loaded(s) = &mut a.network.status {
                    s.enabled = false;
                    s.lists.clear();
                    s.total_rules = 0;
                    s.last_sync = None;
                }
                a.network.log = Load::Loaded(Vec::new());
            }
            "hostile_log" => {
                a.network.check = Some(CheckShown {
                    input: SafeText::new("a\u{1b}[31m.example\u{202e}"),
                    verdict: serde_json::from_value(json!({
                        "blocked": true, "category": "ads",
                        "filter": "list\u{1b}[0m", "matched_rule": "||x\u{202e}y^"
                    }))
                    .unwrap(),
                });
            }
            "confirm_enable" => {
                key(&mut a, ch('e'));
            }
            "confirm_disable" | "confirm_disable_untrusted_root" => {
                key(&mut a, ch('x'));
            }
            "enabling" => {
                key(&mut a, ch('e'));
                key(&mut a, ch('y'));
                a.take_requests();
            }
            "disabling" => {
                key(&mut a, ch('x'));
                key(&mut a, ch('y'));
                a.take_requests();
            }
            "checking" => {
                a.network.input.set("ads.example.com");
                a.network.checking = true;
            }
            "check_allowed" => {
                a.network.check = Some(CheckShown {
                    input: SafeText::new("example.org"),
                    verdict: verdict(false),
                });
            }
            "check_input" => {
                key(&mut a, ch('c'));
                a.handle_paste("evil\u{1b}[31m.example.com");
            }
            _ => {}
        }
        a.locale = locale;
        a
    }

    /// Batch 4d: every state in `en` at 80x24, the enabled state also at
    /// 120x40, and the main states in `zh-CN` and `en-XA` at 80x24. New
    /// snapshots are generated on Linux (qa-vm) and reviewed there.
    #[test]
    fn network_snapshots() {
        let states = [
            "disabled",
            "enabled",
            "check_verdict",
            "check_input",
            "hostile_log",
            "enable_dimmed_user",
            "enable_dimmed_root",
            "untrusted",
            "untrusted_root",
            "untrusted_root_cleared",
            "confirm_enable",
            "confirm_disable",
            "check_verdict_disabled",
            "loading",
            "load_failed",
            "syncing",
            "empty",
            "confirm_disable_untrusted_root",
            "enabling",
            "disabling",
            "checking",
            "check_allowed",
            "root_enabled",
        ];
        for state in states {
            let app = snapshot_app(Locale::En, state);
            insta::assert_snapshot!(format!("network_{state}_en_80x24"), render_text(&app, 80, 24));
        }
        insta::assert_snapshot!(
            "network_enabled_en_120x40",
            render_text(&snapshot_app(Locale::En, "enabled"), 120, 40)
        );
        for (tag, locale) in [("zh_cn", Locale::ZhCn), ("en_xa", Locale::EnXa)] {
            for state in [
                "enabled",
                "enable_dimmed_user",
                "untrusted",
                "confirm_enable",
                "confirm_disable",
            ] {
                let app = snapshot_app(locale, state);
                insta::assert_snapshot!(format!("network_{state}_{tag}_80x24"), render_text(&app, 80, 24));
            }
        }
        // UI review round 2: the turn-off dialog as root on an untrusted
        // directory and the root note, in zh-CN.
        for state in ["confirm_disable_untrusted_root", "enable_dimmed_root"] {
            let app = snapshot_app(Locale::ZhCn, state);
            insta::assert_snapshot!(format!("network_{state}_zh_cn_80x24"), render_text(&app, 80, 24));
        }
        // The smallest size (UI review P1-6).
        for (state, tag, locale) in [
            ("confirm_disable", "en", Locale::En),
            ("confirm_disable", "zh_cn", Locale::ZhCn),
            ("confirm_enable", "en", Locale::En),
            ("confirm_enable", "zh_cn", Locale::ZhCn),
            ("enabled", "en", Locale::En),
            ("enable_dimmed_user", "zh_cn", Locale::ZhCn),
            ("untrusted_root_cleared", "en", Locale::En),
            ("confirm_disable_untrusted_root", "en", Locale::En),
        ] {
            let app = snapshot_app(locale, state);
            insta::assert_snapshot!(format!("network_{state}_{tag}_60x16"), render_text(&app, 60, 16));
        }
    }

    /// The Network screen's states for the pseudo-locale test and the
    /// footer test: fixture data without ASCII words (Cyrillic names, a
    /// hosts path of Cyrillic letters).
    pub fn pseudo_states() -> Vec<App> {
        let cy = "\u{436}\u{434}";
        let made = |enabled: bool, untrusted: bool| -> AdblockStatus {
            serde_json::from_value(json!({
                "enabled": enabled,
                "lists": [
                    {"name": cy, "url": cy, "category": "ads", "enabled": true, "cached": !untrusted},
                    {"name": cy, "url": cy, "category": "social", "enabled": false, "cached": false}
                ],
                "total_rules": if untrusted { 0 } else { 1234 },
                "last_sync": "2026-12-05 10:00",
                "hosts_file": "/\u{436}/\u{434}",
                "untrusted_data_dir": untrusted
            }))
            .unwrap()
        };
        let entries: Vec<AdblockLogEntry> = (0..3)
            .map(|i| {
                serde_json::from_value(json!({
                    "timestamp": format!("2026-12-05T10:0{i}:00Z"),
                    "domain": cy, "url": cy, "category": cy, "source": cy, "action": cy
                }))
                .unwrap()
            })
            .collect();
        let base = |hosts: bool, status: AdblockStatus| {
            let mut a = app(hosts, status);
            a.locale = Locale::EnXa;
            a.network.log = Load::Loaded(entries.clone());
            a
        };
        let mut states = vec![
            base(true, made(false, false)),
            base(true, made(true, false)),
            base(false, made(false, false)),
        ];
        let mut root = base(true, made(true, false));
        root.header.privilege = Privilege::Root;
        states.push(root);
        states.push(base(true, made(true, true)));
        let mut empty = base(true, made(false, false));
        empty.network.log = Load::Loaded(Vec::new());
        if let Load::Loaded(s) = &mut empty.network.status {
            s.lists.clear();
            s.last_sync = None;
        }
        states.push(empty);
        let mut blocked = base(true, made(true, false));
        blocked.network.check = Some(CheckShown {
            input: SafeText::new(cy),
            verdict: serde_json::from_value(json!({
                "blocked": true, "category": "ads", "filter": cy, "matched_rule": cy
            }))
            .unwrap(),
        });
        let mut allowed = base(true, made(true, false));
        allowed.network.check = Some(CheckShown {
            input: SafeText::new(cy),
            verdict: verdict(false),
        });
        states.push(allowed);
        let mut typing = blocked.clone();
        key(&mut typing, ch('c'));
        typing.handle_paste(cy);
        states.push(typing);
        let mut checking = blocked.clone();
        checking.network.checking = true;
        states.push(checking);
        states.push(blocked);
        for k in ['e', 'x', 's'] {
            let mut changing = base(true, made(k == 'x', false));
            key(&mut changing, ch(k));
            states.push(changing.clone());
            if k != 's' {
                key(&mut changing, ch('y'));
            }
            changing.take_requests();
            states.push(changing);
        }
        let mut untrusted_root = base(true, made(true, true));
        untrusted_root.header.privilege = Privilege::Root;
        states.push(untrusted_root.clone());
        untrusted_root.network.hosts_cleared = true;
        states.push(untrusted_root);
        let mut unread = base(true, made(false, false));
        unread.network.status = Load::Loading;
        unread.network.log = Load::Loading;
        states.push(unread);
        let mut failed = base(true, made(false, false));
        failed.handle_message(Message::Reply(Reply::AdblockLoaded {
            status: Err(SdkError::Corrupt {
                what: "hosts file",
                detail: cy.into(),
            }),
            log: Err(SdkError::Network {
                context: cy.into(),
                message: cy.into(),
            }),
        }));
        states.push(failed);
        states
    }

    /// Against the real SDK on a fresh data directory: entering the screen
    /// reads the state and the empty log from the local cache (no network),
    /// a check answers from the same cache, and the hosts file is never
    /// touched.
    #[tokio::test]
    async fn real_sdk_reads_the_state_and_checks_from_the_cache() {
        use crate::source::{SdkSource, Source};
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        std::fs::create_dir(&data_dir).unwrap();
        let hosts = tmp.path().join("hosts");
        std::fs::write(&hosts, "127.0.0.1 localhost\n").unwrap();
        let options = prx_sd_sdk::SdkOptions::new(data_dir).with_hosts_file(&hosts);
        let source = SdkSource::new(prx_sd_sdk::Sdk::open(options).unwrap());
        let mut app = fixture(Locale::En, sublime());
        key(&mut app, ch('6'));
        for call in calls(&mut app) {
            let answer = source.call(call).await;
            reply(&mut app, answer);
        }
        let Load::Loaded(status) = &app.network.status else {
            panic!("state not read: {:?}", app.network.status);
        };
        assert_eq!(status.hosts_file.as_path(), hosts.as_path());
        assert!(!status.enabled);
        assert!(matches!(&app.network.log, Load::Loaded(entries) if entries.is_empty()));
        // In a shared temporary directory the data directory may not be
        // trusted; the check is then not offered.
        if status.untrusted_data_dir {
            assert!(check_unavailable(&app).is_some());
            return;
        }
        key(&mut app, ch('c'));
        type_text(&mut app, "ads.example.com");
        key(&mut app, press(KeyCode::Enter));
        for call in calls(&mut app) {
            let answer = source.call(call).await;
            reply(&mut app, answer);
        }
        let shown = app.network.check.as_ref().expect("a verdict");
        assert!(!shown.verdict.blocked, "no list is cached");
        assert!(render_text(&app, 120, 40).contains("ads.example.com matches no enabled filter list"));
        assert_eq!(std::fs::read_to_string(&hosts).unwrap(), "127.0.0.1 localhost\n");
    }
}
