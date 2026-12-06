//! Application state and its update function.
//!
//! State update and rendering are separate: [`App::handle_key`] and
//! [`App::handle_message`] change the state and return an [`Effect`] for the
//! event loop; `widgets::render` is a pure function of the state. Keys are
//! looked up in the action registry (`registry.rs`), so what the footer, Help
//! and the palette show is what the keys do.

use std::collections::VecDeque;
use std::sync::Arc;

use chrono::{DateTime, FixedOffset, Utc};
use crossterm::event::{KeyEvent, KeyEventKind};
use prx_sd_sdk::{Capabilities, Dashboard, JobKind, Privilege, SdkError, ServiceState};

use crate::ExitStatus;
use crate::i18n::sdk::{Localize, error_parts};
use crate::i18n::{Catalog, Locale, Msg, msg};
use crate::keys;
use crate::log::{LogBuffer, LogLevel};
use crate::owner::{Gate, HintContext};
use crate::palette::PaletteState;
use crate::registry::{self, Action, Command};
use crate::sanitize::SafeText;
use crate::screen::Screen;
use crate::theme::{Theme, Token};

/// What the event loop should do after an update.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// Nothing changed.
    None,
    /// The state changed; draw a new frame.
    Redraw,
    /// Clear the terminal and draw everything again (`Ctrl-L`).
    Clear,
    /// Restore the terminal and stop the process (`Ctrl-Z`, Unix).
    Suspend,
    /// Fetch the Status screen's data again, then redraw.
    Refresh,
    /// Leave the TUI.
    Quit(ExitStatus),
}

/// Results of background work, sent to the event loop.
#[derive(Debug)]
pub enum Message {
    /// The verified service state.
    Service(Result<ServiceView, SdkError>),
    /// Result of `Sdk::dashboard`.
    Dashboard(Result<Box<Dashboard>, SdkError>),
    /// Result of `Sdk::capabilities`.
    Capabilities(Capabilities),
}

/// The service state shown in the header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceView {
    Checking,
    /// A state other than running. A PID file never yields a running
    /// service here: that is [`Self::Unverified`].
    Known(ServiceState),
    /// The service proved itself through a verified status socket. Built
    /// only from a verified status socket (batch 4g); in batch 3b only test
    /// fakes construct it. The only view that counts as running.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "built from the verified status socket of batch 4g; in batch 3b only test fakes construct it"
        )
    )]
    Verified {
        pid: u32,
        since: Option<DateTime<Utc>>,
    },
    /// A PID file names a live process. Same-user code can write any PID
    /// file, so this is never evidence (service verification, interim rule
    /// I2); not counted as running.
    Unverified {
        pid: u32,
    },
    Failed,
}

/// Severity of a status message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusKind {
    Info,
    Warning,
    Error,
}

/// A status message: a label and messages joined by the catalogue's joiner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub(crate) kind: StatusKind,
    pub(crate) parts: Vec<Msg>,
}

/// Status messages kept at most (batch 3a audit P2-11).
pub const STATUS_CAPACITY: usize = 64;

/// The status messages: a bounded queue with the status-line policy of the
/// batch 3a UI review (P2-2): the newest error is shown before any warning,
/// `Esc` dismisses the shown message, and when the queue is full the oldest
/// warning (or note) is dropped first, an error only when no warning is
/// left. Every message is also handed to the log (see [`Self::take_unlogged`]).
#[derive(Debug, Clone, Default)]
pub struct StatusQueue {
    items: VecDeque<Status>,
    unlogged: VecDeque<Status>,
}

impl StatusQueue {
    pub(crate) fn push(&mut self, kind: StatusKind, parts: Vec<Msg>) {
        let status = Status { kind, parts };
        if self.items.len() >= STATUS_CAPACITY {
            let drop_at = self.items.iter().position(|s| s.kind != StatusKind::Error).unwrap_or(0);
            self.items.remove(drop_at);
        }
        self.items.push_back(status.clone());
        if self.unlogged.len() >= STATUS_CAPACITY {
            self.unlogged.pop_front();
        }
        self.unlogged.push_back(status);
    }

    fn current_index(&self) -> Option<usize> {
        self.items
            .iter()
            .rposition(|s| s.kind == StatusKind::Error)
            .or_else(|| self.items.len().checked_sub(1))
    }

    /// The message to show: the newest error, else the newest message.
    pub(crate) fn current(&self) -> Option<&Status> {
        self.current_index().and_then(|i| self.items.get(i))
    }

    /// Messages queued besides the shown one.
    pub(crate) fn more(&self) -> usize {
        self.items.len().saturating_sub(1)
    }

    /// Remove the shown message.
    pub(crate) fn dismiss(&mut self) -> bool {
        self.current_index().and_then(|i| self.items.remove(i)).is_some()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.items.len()
    }

    /// Every queued message, oldest first.
    #[cfg(test)]
    pub(crate) fn iter(&self) -> impl Iterator<Item = &Status> {
        self.items.iter()
    }

    /// The messages not yet written to the log.
    pub(crate) fn take_unlogged(&mut self) -> Vec<Status> {
        self.unlogged.drain(..).collect()
    }
}

/// A running job (plan 6.3, "jobs outlive screens"). No job is started in
/// this version: the Scan, Signatures, Network and Protection screens
/// (batches 4a to 4f) add them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    pub(crate) kind: JobKind,
    /// Percent done, when known.
    pub(crate) progress: Option<u8>,
}

/// The screen that owns a job of `kind`.
pub const fn job_screen(kind: JobKind) -> Screen {
    match kind {
        JobKind::SignatureUpdate => Screen::Signatures,
        JobKind::AdblockSync => Screen::Network,
        JobKind::SessionMonitor => Screen::Protection,
        _ => Screen::Scan,
    }
}

/// A modal over the screen.
#[derive(Debug, Clone, Default)]
pub enum Modal {
    #[default]
    None,
    Palette(PaletteState),
    Help {
        offset: usize,
    },
    Confirm(Confirm),
}

/// A confirmation dialog (plan 6.6): focus starts on Cancel, `y` confirms,
/// `n` or `Esc` cancels, `Enter` activates the focused button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Confirm {
    pub(crate) kind: ConfirmKind,
    pub(crate) focus: Button,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmKind {
    /// Quit while a job runs; the exit status to use.
    QuitDuringJob(ExitStatus),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Button {
    Cancel,
    Confirm,
}

/// The Status screen's data.
#[derive(Debug, Clone)]
pub enum Load<T> {
    NotLoaded,
    Loading,
    Loaded(T),
    Failed(Vec<Msg>),
}

/// The Status screen.
#[derive(Debug, Clone)]
pub struct StatusScreen {
    /// Why the dashboard is not fetched, if it is not.
    pub(crate) gate: Option<Gate>,
    pub(crate) dashboard: Load<Box<Dashboard>>,
    pub(crate) capabilities: Option<Capabilities>,
    /// Conditions that change what the screen means, shown as health lines
    /// for as long as they hold (batch 3a UI review R2-P1-1 item 3).
    pub(crate) conditions: Vec<Msg>,
    /// Notes that are not problems (the system service's data directory).
    pub(crate) notes: Vec<Msg>,
    /// When the dashboard arrived (ages are computed from it, so drawing
    /// stays a pure function of the state).
    pub(crate) loaded_at: Option<DateTime<Utc>>,
    /// Offset of local time, for the dates shown.
    pub(crate) utc_offset: FixedOffset,
    pub(crate) offset: usize,
}

impl StatusScreen {
    pub(crate) const fn new(gate: Option<Gate>, utc_offset: FixedOffset) -> Self {
        Self {
            gate,
            dashboard: Load::NotLoaded,
            capabilities: None,
            conditions: Vec::new(),
            notes: Vec::new(),
            loaded_at: None,
            utc_offset,
            offset: 0,
        }
    }
}

/// The Logs screen.
#[derive(Debug, Clone)]
pub struct LogsView {
    pub(crate) buffer: Arc<LogBuffer>,
    pub(crate) level: LogLevel,
    pub(crate) follow: bool,
    /// Rows scrolled up from the newest record (0 while following).
    pub(crate) offset: usize,
}

impl LogsView {
    pub(crate) const fn new(buffer: Arc<LogBuffer>) -> Self {
        Self {
            buffer,
            level: LogLevel::Info,
            follow: true,
            offset: 0,
        }
    }
}

/// Header data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub(crate) version: SafeText,
    pub(crate) data_dir: SafeText,
    pub(crate) privilege: Privilege,
    pub(crate) service: ServiceView,
}

/// The whole state of the TUI.
#[derive(Debug, Clone)]
pub struct App {
    pub(crate) screen: Screen,
    /// Active locale; changing it re-renders the next frame in that language.
    pub(crate) locale: Locale,
    pub(crate) theme: Theme,
    pub(crate) ascii: bool,
    pub(crate) read_only: bool,
    pub(crate) header: Header,
    pub(crate) status: StatusQueue,
    pub(crate) modal: Modal,
    pub(crate) jobs: Vec<Job>,
    /// The focused job indicator in the header (`Tab`), if any.
    pub(crate) focus: Option<usize>,
    pub(crate) status_screen: StatusScreen,
    pub(crate) logs: LogsView,
    /// What permission hints may suggest.
    pub(crate) hint: HintContext,
}

impl App {
    /// Show a status message.
    pub(crate) fn push_status(&mut self, kind: StatusKind, parts: Vec<Msg>) {
        self.status.push(kind, parts);
    }

    /// The status message to show.
    #[cfg(test)]
    pub(crate) fn current_status(&self) -> Option<&Status> {
        self.status.current()
    }

    /// Handle a key press.
    pub(crate) fn handle_key(&mut self, key: KeyEvent, catalog: &Catalog) -> Effect {
        if key.kind != KeyEventKind::Press {
            return Effect::None;
        }
        let Some(name) = keys::name_of(&key) else {
            return Effect::None;
        };
        // `Ctrl-C` quits at once, whatever is open (plan 6.3).
        if name == keys::QUIT_NOW {
            return Effect::Quit(ExitStatus::Interrupted);
        }
        match self.modal {
            Modal::Palette(_) => return self.palette_key(&name, key, catalog),
            Modal::Help { .. } => return self.help_key(&name),
            Modal::Confirm(_) => return self.confirm_key(&name),
            Modal::None => {}
        }
        if let Some(effect) = self.focus_key(&name) {
            return effect;
        }
        match registry::action_for_key(self.screen, &name) {
            Some(action) => self.invoke(action),
            None => self.scroll_key(&name),
        }
    }

    /// Text pasted outside a text input is ignored; in the palette's filter
    /// it is inserted (never confirming or activating anything).
    pub(crate) fn handle_paste(&mut self, text: &str) -> Effect {
        match &mut self.modal {
            Modal::Palette(state) => {
                state.insert(text);
                Effect::Redraw
            }
            _ => Effect::None,
        }
    }

    /// Run an action: unavailable ones report their reason; destructive ones
    /// ask first while a job runs.
    pub(crate) fn invoke(&mut self, action: &'static Action) -> Effect {
        if let Some(reason) = action.unavailable(self) {
            self.push_status(StatusKind::Warning, vec![(action.title)(), reason]);
            return Effect::Redraw;
        }
        if action.destructive && !self.jobs.is_empty() {
            let status = match action.command {
                Command::QuitNow => ExitStatus::Interrupted,
                _ => ExitStatus::Quit,
            };
            self.modal = Modal::Confirm(Confirm {
                kind: ConfirmKind::QuitDuringJob(status),
                focus: Button::Cancel,
            });
            return Effect::Redraw;
        }
        self.run_command(action.command)
    }

    fn run_command(&mut self, command: Command) -> Effect {
        match command {
            Command::Go(screen) => self.go(screen),
            Command::Previous => self.go(self.screen.previous()),
            Command::Next => self.go(self.screen.next()),
            Command::Palette => {
                self.modal = Modal::Palette(PaletteState::default());
                Effect::Redraw
            }
            Command::Help => {
                self.modal = Modal::Help { offset: 0 };
                Effect::Redraw
            }
            Command::Quit => Effect::Quit(ExitStatus::Quit),
            Command::QuitNow => Effect::Quit(ExitStatus::Interrupted),
            Command::Redraw => Effect::Clear,
            Command::Suspend => Effect::Suspend,
            Command::Dismiss => {
                if self.status.dismiss() {
                    Effect::Redraw
                } else {
                    Effect::None
                }
            }
            Command::GoToJob(kind) => {
                self.focus = None;
                self.go(job_screen(kind));
                Effect::Redraw
            }
            Command::StatusRefresh => Effect::Refresh,
            Command::LogsLevel => {
                self.logs.level = self.logs.level.next();
                self.logs.offset = 0;
                Effect::Redraw
            }
            Command::LogsFollow => {
                self.logs.follow = !self.logs.follow;
                self.logs.offset = 0;
                Effect::Redraw
            }
        }
    }

    fn go(&mut self, screen: Screen) -> Effect {
        if screen == self.screen {
            Effect::None
        } else {
            self.screen = screen;
            Effect::Redraw
        }
    }

    /// `Tab`/`Shift-Tab` move the focus through the job indicators; `Enter`
    /// on one returns to its job's screen; `Esc` leaves the indicators.
    fn focus_key(&mut self, name: &str) -> Option<Effect> {
        let n = self.jobs.len();
        match (name, self.focus) {
            (keys::TAB, _) if n > 0 => {
                self.focus = match self.focus {
                    None => Some(0),
                    Some(i) if i + 1 < n => Some(i + 1),
                    Some(_) => None,
                };
                Some(Effect::Redraw)
            }
            (keys::SHIFT_TAB, _) if n > 0 => {
                self.focus = match self.focus {
                    None => n.checked_sub(1),
                    Some(0) => None,
                    Some(i) => Some(i - 1),
                };
                Some(Effect::Redraw)
            }
            (keys::ENTER, Some(i)) => {
                let kind = self.jobs.get(i).map(|j| j.kind)?;
                Some(self.run_command(Command::GoToJob(kind)))
            }
            (keys::ESC, Some(_)) => {
                self.focus = None;
                Some(Effect::Redraw)
            }
            _ => None,
        }
    }

    fn help_key(&mut self, name: &str) -> Effect {
        let Modal::Help { offset } = &mut self.modal else {
            return Effect::None;
        };
        match name {
            keys::ESC | keys::HELP | keys::QUIT => {
                self.modal = Modal::None;
                return Effect::Redraw;
            }
            _ => {}
        }
        if scroll(offset, name, false) {
            Effect::Redraw
        } else {
            Effect::None
        }
    }

    fn confirm_key(&mut self, name: &str) -> Effect {
        let Modal::Confirm(confirm) = &mut self.modal else {
            return Effect::None;
        };
        let ConfirmKind::QuitDuringJob(status) = confirm.kind;
        let toggle = |b: Button| match b {
            Button::Cancel => Button::Confirm,
            Button::Confirm => Button::Cancel,
        };
        match name {
            keys::YES => Effect::Quit(status),
            keys::NO | keys::ESC => {
                self.modal = Modal::None;
                Effect::Redraw
            }
            keys::ENTER => match confirm.focus {
                Button::Confirm => Effect::Quit(status),
                Button::Cancel => {
                    self.modal = Modal::None;
                    Effect::Redraw
                }
            },
            keys::TAB | keys::SHIFT_TAB | "Left" | "Right" | "h" | "l" => {
                confirm.focus = toggle(confirm.focus);
                Effect::Redraw
            }
            _ => Effect::None,
        }
    }

    /// Movement keys on the screens with a scrolling body.
    fn scroll_key(&mut self, name: &str) -> Effect {
        let moved = match self.screen {
            Screen::Status => scroll(&mut self.status_screen.offset, name, false),
            Screen::Logs => {
                let moved = scroll(&mut self.logs.offset, name, true);
                if moved {
                    self.logs.follow = self.logs.offset == 0;
                }
                moved
            }
            _ => false,
        };
        if moved { Effect::Redraw } else { Effect::None }
    }

    /// Handle the result of background work.
    pub(crate) fn handle_message(&mut self, message: Message) -> Effect {
        match message {
            Message::Service(Ok(view)) => {
                if self.header.service == view {
                    return Effect::None;
                }
                self.header.service = view;
            }
            Message::Service(Err(err)) => {
                tracing::warn!(error = %err, "service status failed");
                let first_failure = self.header.service != ServiceView::Failed;
                self.header.service = ServiceView::Failed;
                if !first_failure {
                    return Effect::None;
                }
                let parts = error_parts(&err, &self.hint);
                self.push_status(StatusKind::Error, parts);
            }
            Message::Dashboard(Ok(dashboard)) => {
                self.status_screen.dashboard = Load::Loaded(dashboard);
                self.status_screen.loaded_at = Some(Utc::now());
            }
            Message::Dashboard(Err(err)) => {
                tracing::warn!(error = %err, "dashboard failed");
                let parts = error_parts(&err, &self.hint);
                self.status_screen.dashboard = Load::Failed(parts.clone());
                self.push_status(StatusKind::Error, parts);
            }
            Message::Capabilities(capabilities) => {
                if self.status_screen.capabilities.as_ref() == Some(&capabilities) {
                    return Effect::None;
                }
                self.status_screen.capabilities = Some(capabilities);
            }
        }
        Effect::Redraw
    }

    /// The header's service text and its style (P3-1: warning style when the
    /// service is not running or not verified).
    pub(crate) fn service_msg(&self) -> (Msg, Token) {
        match &self.header.service {
            ServiceView::Checking => (msg::common_header_service_checking(), Token::Text),
            ServiceView::Verified { pid, since } => (
                ServiceState::Running {
                    pid: *pid,
                    since: *since,
                }
                .msg(),
                Token::Text,
            ),
            ServiceView::Known(state) => (state.msg(), Token::Warning),
            ServiceView::Unverified { pid } => (msg::common_header_service_unverified(u64::from(*pid)), Token::Warning),
            ServiceView::Failed => (msg::common_header_service_unknown(), Token::Warning),
        }
    }
}

/// Apply a movement key to a scroll offset; `true` when it changed.
/// `from_bottom`: the offset counts rows up from the end (the Logs screen),
/// so "up" increases it.
fn scroll(offset: &mut usize, name: &str, from_bottom: bool) -> bool {
    const PAGE: usize = 10;
    let before = *offset;
    let back: fn(usize, usize) -> usize = usize::saturating_sub;
    let forward: fn(usize, usize) -> usize = usize::saturating_add;
    let (up, down) = if from_bottom { (forward, back) } else { (back, forward) };
    *offset = match name {
        keys::UP | "k" => up(*offset, 1),
        keys::DOWN | "j" => down(*offset, 1),
        keys::PAGE_UP => up(*offset, PAGE),
        keys::PAGE_DOWN => down(*offset, PAGE),
        keys::HOME | "g" => {
            if from_bottom {
                usize::MAX / 2
            } else {
                0
            }
        }
        keys::END | "G" => {
            if from_bottom {
                0
            } else {
                usize::MAX / 2
            }
        }
        _ => *offset,
    };
    *offset != before
}

#[cfg(test)]
pub mod tests {
    use std::path::Path;

    use crossterm::event::{KeyCode, KeyModifiers};

    use super::*;
    use crate::theme::{ColorDepth, ThemeName};

    /// A fixed app for tests and snapshots (no version or host data).
    pub fn fixture(locale: Locale, theme: Theme) -> App {
        let data_dir = SafeText::from_path(Path::new("/home/user/.prx-sd"));
        App {
            screen: Screen::Status,
            locale,
            theme,
            ascii: false,
            read_only: false,
            header: Header {
                version: SafeText::new("9.9.9"),
                data_dir: data_dir.clone(),
                privilege: Privilege::User { uid: 1000 },
                service: ServiceView::Known(ServiceState::NotDetected),
            },
            status: StatusQueue::default(),
            modal: Modal::None,
            jobs: Vec::new(),
            focus: None,
            status_screen: StatusScreen::new(None, FixedOffset::east_opt(0).unwrap()),
            logs: LogsView::new(LogBuffer::new(crate::log::CAPACITY)),
            hint: HintContext {
                data_dir,
                owner: Some(1000),
            },
        }
    }

    pub fn sublime() -> Theme {
        Theme::new(ThemeName::Sublime, ColorDepth::TrueColor, false)
    }

    pub fn press(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    pub fn ctrl(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
    }

    pub fn ch(c: char) -> KeyEvent {
        press(KeyCode::Char(c))
    }

    #[test]
    fn keys_switch_screens_and_quit() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::En, sublime());
        let key = |app: &mut App, k| app.handle_key(k, &catalog);
        assert_eq!(key(&mut app, ch('3')), Effect::Redraw);
        assert_eq!(app.screen, Screen::Quarantine);
        assert_eq!(key(&mut app, ch('3')), Effect::None);
        assert_eq!(key(&mut app, ch(']')), Effect::Redraw);
        assert_eq!(app.screen, Screen::Protection);
        key(&mut app, ch('8'));
        key(&mut app, ch(']'));
        assert_eq!(app.screen, Screen::Status);
        key(&mut app, ch('['));
        assert_eq!(app.screen, Screen::Logs);
        // Aliases of a Chinese input method.
        key(&mut app, ch('\u{3011}'));
        assert_eq!(app.screen, Screen::Status);
        key(&mut app, ch('\u{3010}'));
        assert_eq!(app.screen, Screen::Logs);
        key(&mut app, ch('\u{ff12}'));
        assert_eq!(app.screen, Screen::Scan);
        assert_eq!(key(&mut app, ch('9')), Effect::None);
        assert_eq!(key(&mut app, ch('q')), Effect::Quit(ExitStatus::Quit));
        assert_eq!(key(&mut app, ctrl('c')), Effect::Quit(ExitStatus::Interrupted));
        assert_eq!(key(&mut app, ctrl('l')), Effect::Clear);
        assert_eq!(key(&mut app, ctrl('q')), Effect::None);
        #[cfg(unix)]
        assert_eq!(key(&mut app, ctrl('z')), Effect::Suspend);
        let mut release = ch('q');
        release.kind = KeyEventKind::Release;
        assert_eq!(key(&mut app, release), Effect::None);
    }

    #[test]
    fn service_messages_update_header_and_status_once() {
        let mut app = fixture(Locale::En, sublime());
        app.header.service = ServiceView::Checking;
        let running = ServiceView::Verified { pid: 7, since: None };
        assert_eq!(
            app.handle_message(Message::Service(Ok(running.clone()))),
            Effect::Redraw
        );
        assert_eq!(app.handle_message(Message::Service(Ok(running))), Effect::None);
        let err = || SdkError::Cancelled;
        assert_eq!(app.handle_message(Message::Service(Err(err()))), Effect::Redraw);
        assert_eq!(app.handle_message(Message::Service(Err(err()))), Effect::None);
        assert_eq!(app.status.len(), 1);
        assert_eq!(app.current_status().map(|s| s.kind), Some(StatusKind::Error));
        assert_eq!(app.service_msg().0, msg::common_header_service_unknown());
        assert_eq!(app.service_msg().1, Token::Warning);
    }

    /// A service that fails and recovers again and again adds a message per
    /// failure; the queue stays bounded and keeps the errors (batch 3a
    /// audit P2-11).
    #[test]
    fn status_list_is_bounded_under_flapping_service() {
        let mut app = fixture(Locale::En, sublime());
        app.push_status(StatusKind::Warning, vec![msg::common_badge_read_only()]);
        for i in 0..10_000u32 {
            app.handle_message(Message::Service(Ok(ServiceView::Verified { pid: i, since: None })));
            app.handle_message(Message::Service(Err(SdkError::Cancelled)));
        }
        assert_eq!(app.status.len(), STATUS_CAPACITY);
        assert_eq!(app.status.more(), STATUS_CAPACITY - 1);
        // The warning was dropped first; only errors remain.
        assert!(app.status.items.iter().all(|s| s.kind == StatusKind::Error));
        // The log hand-off is bounded too.
        assert!(app.status.take_unlogged().len() <= STATUS_CAPACITY);
        assert_eq!(app.status.take_unlogged(), []);

        // An old error outlives a flood of newer warnings: warnings are
        // dropped first, an error only when no warning is left.
        let mut app = fixture(Locale::En, sublime());
        app.push_status(StatusKind::Error, vec![msg::errors_error_code_io()]);
        for _ in 0..10_000 {
            app.push_status(StatusKind::Warning, vec![msg::common_badge_read_only()]);
        }
        assert_eq!(app.status.len(), STATUS_CAPACITY);
        assert_eq!(app.status.current().map(|s| s.kind), Some(StatusKind::Error));
    }

    /// The status-line policy (batch 3a UI review P2-2): an error is never
    /// hidden by a later warning, `Esc` dismisses the shown message, and the
    /// rest come forward.
    #[test]
    fn status_line_shows_errors_first_and_esc_dismisses() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::En, sublime());
        app.push_status(StatusKind::Warning, vec![msg::common_badge_read_only()]);
        app.push_status(StatusKind::Error, vec![msg::errors_error_code_io()]);
        app.push_status(StatusKind::Warning, vec![msg::errors_error_code_busy()]);
        assert_eq!(app.status.current().map(|s| s.kind), Some(StatusKind::Error));
        assert_eq!(app.status.more(), 2);
        assert_eq!(app.handle_key(press(KeyCode::Esc), &catalog), Effect::Redraw);
        assert_eq!(
            app.status.current().map(|s| s.parts.clone()),
            Some(vec![msg::errors_error_code_busy()])
        );
        app.handle_key(press(KeyCode::Esc), &catalog);
        app.handle_key(press(KeyCode::Esc), &catalog);
        assert!(app.status.current().is_none());
        // Nothing to dismiss: the unavailable action says why.
        app.handle_key(press(KeyCode::Esc), &catalog);
        assert_eq!(app.status.current().map(|s| s.kind), Some(StatusKind::Warning));
    }

    /// `q` while a job runs asks first, focused on Cancel; `n`, `Esc` and
    /// `Enter` on Cancel keep the TUI running; `y` quits (plan 6.6).
    #[test]
    fn quit_confirms_when_job_running() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::En, sublime());
        assert_eq!(app.handle_key(ch('q'), &catalog), Effect::Quit(ExitStatus::Quit));
        app.jobs.push(Job {
            kind: JobKind::Scan,
            progress: Some(42),
        });
        for cancel in [ch('n'), press(KeyCode::Esc), press(KeyCode::Enter)] {
            assert_eq!(app.handle_key(ch('q'), &catalog), Effect::Redraw);
            let Modal::Confirm(confirm) = app.modal else {
                panic!("no confirmation: {:?}", app.modal);
            };
            assert_eq!(confirm.focus, Button::Cancel);
            // Other keys do nothing, not even screen switches.
            assert_eq!(app.handle_key(ch('3'), &catalog), Effect::None);
            assert_eq!(app.handle_paste("y"), Effect::None);
            assert_eq!(app.handle_key(cancel, &catalog), Effect::Redraw);
            assert!(matches!(app.modal, Modal::None));
            assert_eq!(app.screen, Screen::Status);
        }
        app.handle_key(ch('q'), &catalog);
        assert_eq!(app.handle_key(ch('y'), &catalog), Effect::Quit(ExitStatus::Quit));
        // Enter on the focused confirm button.
        app.modal = Modal::None;
        app.handle_key(ch('q'), &catalog);
        app.handle_key(press(KeyCode::Tab), &catalog);
        assert_eq!(
            app.handle_key(press(KeyCode::Enter), &catalog),
            Effect::Quit(ExitStatus::Quit)
        );
        // Ctrl-C still quits at once.
        app.modal = Modal::None;
        app.handle_key(ch('q'), &catalog);
        assert_eq!(
            app.handle_key(ctrl('c'), &catalog),
            Effect::Quit(ExitStatus::Interrupted)
        );
    }

    /// The job indicator: `Tab` focuses it, `Enter` returns to the job's
    /// screen; the palette's "Go to running scan" does the same (plan 6.3).
    #[test]
    fn job_indicator_returns_to_running_job() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::En, sublime());
        // Without jobs, Tab does nothing and the palette entry is unavailable.
        assert_eq!(app.handle_key(press(KeyCode::Tab), &catalog), Effect::None);
        let go_scan = registry::action_for_command(Command::GoToJob(JobKind::Scan)).unwrap();
        assert!(go_scan.unavailable(&app).is_some());

        app.jobs.push(Job {
            kind: JobKind::Scan,
            progress: Some(10),
        });
        app.jobs.push(Job {
            kind: JobKind::SignatureUpdate,
            progress: None,
        });
        app.screen = Screen::Logs;
        app.handle_key(press(KeyCode::Tab), &catalog);
        assert_eq!(app.focus, Some(0));
        app.handle_key(press(KeyCode::Tab), &catalog);
        assert_eq!(app.focus, Some(1));
        assert_eq!(app.handle_key(press(KeyCode::Enter), &catalog), Effect::Redraw);
        assert_eq!(app.screen, Screen::Signatures);
        assert_eq!(app.focus, None);

        app.screen = Screen::Logs;
        assert!(go_scan.unavailable(&app).is_none());
        app.invoke(go_scan);
        assert_eq!(app.screen, Screen::Scan);
        // Shift-Tab goes backwards and Esc leaves the indicators.
        app.handle_key(KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT), &catalog);
        assert_eq!(app.focus, Some(1));
        app.handle_key(press(KeyCode::Esc), &catalog);
        assert_eq!(app.focus, None);
    }

    #[test]
    fn logs_keys_filter_follow_and_scroll() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::En, sublime());
        app.screen = Screen::Logs;
        app.handle_key(ch('l'), &catalog);
        assert_eq!(app.logs.level, LogLevel::Warn);
        app.handle_key(press(KeyCode::Up), &catalog);
        assert_eq!(app.logs.offset, 1);
        assert!(!app.logs.follow);
        app.handle_key(ch('G'), &catalog);
        assert_eq!(app.logs.offset, 0);
        assert!(app.logs.follow);
        app.handle_key(ch('f'), &catalog);
        assert!(!app.logs.follow);
        // `r` belongs to the Status screen only.
        assert_eq!(app.handle_key(ch('r'), &catalog), Effect::None);
        app.screen = Screen::Status;
        assert_eq!(app.handle_key(ch('r'), &catalog), Effect::Refresh);
    }
}
