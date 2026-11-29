//! Application state and its update function.
//!
//! State update and rendering are separate: [`App::handle_key`] and
//! [`App::handle_message`] change the state and return an [`Effect`] for the
//! event loop; `widgets::render` is a pure function of the state.

use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use prx_sd_sdk::{Privilege, SdkError, ServiceState};

use crate::ExitStatus;
use crate::i18n::sdk::{Localize, error_parts};
use crate::i18n::{Locale, Msg, msg};
use crate::sanitize::SafeText;
use crate::screen::Screen;
use crate::theme::Theme;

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
    /// Leave the TUI.
    Quit(ExitStatus),
}

/// Results of background work, sent to the event loop.
#[derive(Debug)]
pub enum Message {
    /// Result of `Sdk::service_status`.
    Service(Result<ServiceState, SdkError>),
}

/// The service state shown in the header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceView {
    Checking,
    Known(ServiceState),
    Failed,
}

/// Severity of the status line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusKind {
    Warning,
    Error,
}

/// The footer status line: a label and messages joined by the catalogue's
/// joiner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub(crate) kind: StatusKind,
    pub(crate) parts: Vec<Msg>,
}

/// Header data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub(crate) version: SafeText,
    pub(crate) data_dir: SafeText,
    pub(crate) privilege: Privilege,
    pub(crate) service: ServiceView,
}

/// The whole state of the shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct App {
    pub(crate) screen: Screen,
    /// Active locale; changing it re-renders the next frame in that language.
    pub(crate) locale: Locale,
    pub(crate) theme: Theme,
    pub(crate) ascii: bool,
    pub(crate) read_only: bool,
    pub(crate) header: Header,
    /// Notes and errors, oldest first; the newest is shown.
    pub(crate) status: Vec<Status>,
}

impl App {
    /// Show a status message.
    pub(crate) fn push_status(&mut self, kind: StatusKind, parts: Vec<Msg>) {
        self.status.push(Status { kind, parts });
    }

    /// The status message to show.
    pub(crate) fn current_status(&self) -> Option<&Status> {
        self.status.last()
    }

    /// Handle a key press.
    pub(crate) fn handle_key(&mut self, key: KeyEvent) -> Effect {
        if key.kind != KeyEventKind::Press {
            return Effect::None;
        }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char('c') if ctrl => Effect::Quit(ExitStatus::Interrupted),
            KeyCode::Char('l') if ctrl => Effect::Clear,
            KeyCode::Char('z') if ctrl && cfg!(unix) => Effect::Suspend,
            _ if ctrl => Effect::None,
            KeyCode::Char('q') => Effect::Quit(ExitStatus::Quit),
            KeyCode::Char('[') => self.go(self.screen.previous()),
            KeyCode::Char(']') => self.go(self.screen.next()),
            KeyCode::Char(c) => Screen::from_key(c).map_or(Effect::None, |s| self.go(s)),
            _ => Effect::None,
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

    /// Handle the result of background work.
    pub(crate) fn handle_message(&mut self, message: Message) -> Effect {
        match message {
            Message::Service(Ok(state)) => {
                let view = ServiceView::Known(state);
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
                self.push_status(StatusKind::Error, error_parts(&err));
            }
        }
        Effect::Redraw
    }

    /// The header's service text.
    pub(crate) fn service_msg(&self) -> Msg {
        match &self.header.service {
            ServiceView::Checking => msg::common_header_service_checking(),
            ServiceView::Known(state) => state.msg(),
            ServiceView::Failed => msg::common_header_service_unknown(),
        }
    }
}

#[cfg(test)]
pub mod tests {
    use std::path::Path;

    use super::*;
    use crate::theme::{ColorDepth, ThemeName};

    /// A fixed app for tests and snapshots (no version or host data).
    pub fn fixture(locale: Locale, theme: Theme) -> App {
        App {
            screen: Screen::Status,
            locale,
            theme,
            ascii: false,
            read_only: false,
            header: Header {
                version: SafeText::new("9.9.9"),
                data_dir: SafeText::from_path(Path::new("/home/user/.prx-sd")),
                privilege: Privilege::User { uid: 1000 },
                service: ServiceView::Known(ServiceState::NotDetected),
            },
            status: Vec::new(),
        }
    }

    pub fn sublime() -> Theme {
        Theme::new(ThemeName::Sublime, ColorDepth::TrueColor, false)
    }

    fn press(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn ctrl(c: char) -> KeyEvent {
        KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
    }

    #[test]
    fn keys_switch_screens_and_quit() {
        let mut app = fixture(Locale::En, sublime());
        assert_eq!(app.handle_key(press(KeyCode::Char('3'))), Effect::Redraw);
        assert_eq!(app.screen, Screen::Quarantine);
        assert_eq!(app.handle_key(press(KeyCode::Char('3'))), Effect::None);
        assert_eq!(app.handle_key(press(KeyCode::Char(']'))), Effect::Redraw);
        assert_eq!(app.screen, Screen::Protection);
        app.handle_key(press(KeyCode::Char('8')));
        app.handle_key(press(KeyCode::Char(']')));
        assert_eq!(app.screen, Screen::Status);
        app.handle_key(press(KeyCode::Char('[')));
        assert_eq!(app.screen, Screen::Logs);
        assert_eq!(app.handle_key(press(KeyCode::Char('9'))), Effect::None);
        assert_eq!(
            app.handle_key(press(KeyCode::Char('q'))),
            Effect::Quit(ExitStatus::Quit)
        );
        assert_eq!(app.handle_key(ctrl('c')), Effect::Quit(ExitStatus::Interrupted));
        assert_eq!(app.handle_key(ctrl('l')), Effect::Clear);
        assert_eq!(app.handle_key(ctrl('q')), Effect::None);
        #[cfg(unix)]
        assert_eq!(app.handle_key(ctrl('z')), Effect::Suspend);
        let mut release = press(KeyCode::Char('q'));
        release.kind = KeyEventKind::Release;
        assert_eq!(app.handle_key(release), Effect::None);
    }

    #[test]
    fn service_messages_update_header_and_status_once() {
        let mut app = fixture(Locale::En, sublime());
        app.header.service = ServiceView::Checking;
        let running = ServiceState::Running { pid: 7, since: None };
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
        assert_eq!(app.service_msg(), msg::common_header_service_unknown());
    }
}
