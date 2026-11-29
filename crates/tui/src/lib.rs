//! Terminal user interface of the PRX-SD antivirus engine (`sd tui`).
//!
//! [`run`] takes over the terminal, runs the event loop on tokio and always
//! restores the terminal: on return, on error, on panic and on `SIGTERM`,
//! `SIGHUP` or `SIGINT`. The crate reaches the engine only through
//! `prx-sd-sdk`, never prints (the terminal is written through the ratatui
//! backend), draws untrusted text only as sanitised `SafeText`, takes every
//! user-visible string from the Fluent catalogues under `locales/`, and every
//! colour from the active theme.

mod app;
mod cli_commands;
mod event_loop;
mod i18n;
mod keys;
mod prefs;
mod sanitize;
mod screen;
mod setup;
mod terminal;
mod theme;
mod widgets;

#[cfg(test)]
mod render_tests;

use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crossterm::event::EventStream;
use prx_sd_sdk::{Sdk, SdkOptions};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use tokio::sync::mpsc;

pub use screen::Screen;

use crate::app::{App, Header, ServiceView, StatusKind};
use crate::i18n::{Catalog, Locale, Msg, msg};
use crate::sanitize::SafeText;
use crate::terminal::{Crossterm, TerminalGuard};

/// How long the loop may take to finish after `Ctrl-C` before the watchdog
/// restores the terminal and ends the process.
const CTRL_C_GRACE: Duration = Duration::from_secs(2);

/// Options of `sd tui`. Build with [`TuiOptions::new`] and set the fields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
#[expect(clippy::struct_excessive_bools, reason = "one field per command-line flag")]
pub struct TuiOptions {
    /// Data directory, resolved by the caller.
    pub data_dir: PathBuf,
    /// Screen to open first (`--screen`).
    pub screen: Option<Screen>,
    /// ASCII borders and markers only (`--ascii`).
    pub ascii: bool,
    /// No colour (`--no-color`); `NO_COLOR` has the same effect.
    pub no_color: bool,
    /// Disable every state-changing action (`--read-only`).
    pub read_only: bool,
    /// Theme name (`--theme`).
    pub theme: Option<String>,
    /// Language tag (`--lang`).
    pub lang: Option<String>,
    /// Panic after the first frame, to check terminal restoration. Exists
    /// only in debug builds.
    #[cfg(debug_assertions)]
    pub debug_panic: bool,
}

impl TuiOptions {
    /// Options with defaults for a data directory.
    pub fn new(data_dir: PathBuf) -> Self {
        Self {
            data_dir,
            ..Self::default()
        }
    }
}

/// How the TUI ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExitStatus {
    /// The user quit.
    Quit,
    /// `Ctrl-C`.
    Interrupted,
    /// A signal (`SIGTERM`, `SIGHUP`, `SIGINT`) ended the TUI.
    Signal(i32),
}

impl ExitStatus {
    /// The process exit code: 0, 130 for `Ctrl-C`, `128 + signal`.
    pub const fn code(self) -> i32 {
        match self {
            Self::Quit => 0,
            Self::Interrupted => 130,
            Self::Signal(n) => 128 + n,
        }
    }
}

/// Kind of a [`TuiError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TuiErrorKind {
    /// The TUI refused to start (no terminal, `TERM=dumb`): exit code 2.
    Refused,
    /// The TUI failed: exit code 1.
    Failed,
}

/// An error of [`run`]. Its message is already translated into the user's
/// language and safe to print on the normal screen.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct TuiError {
    kind: TuiErrorKind,
    message: String,
}

impl TuiError {
    pub const fn kind(&self) -> TuiErrorKind {
        self.kind
    }

    /// The process exit code: 2 refused, 1 failed.
    pub const fn exit_code(&self) -> i32 {
        match self.kind {
            TuiErrorKind::Refused => 2,
            TuiErrorKind::Failed => 1,
        }
    }
}

/// Text of a list of messages, joined by the catalogue's joiner.
fn plain_joined(catalog: &Catalog, locale: Locale, parts: &[Msg]) -> String {
    let joiner = catalog.plain(locale, &msg::common_detail_joiner());
    parts
        .iter()
        .map(|m| catalog.plain(locale, m))
        .collect::<Vec<_>>()
        .join(&joiner)
}

/// The terminal glue of the event loop: suspend on `Ctrl-Z`.
struct RealHost<'a> {
    guard: &'a TerminalGuard,
}

impl event_loop::Host for RealHost<'_> {
    fn suspend(&mut self) -> io::Result<()> {
        self.guard.suspend()?;
        #[cfg(unix)]
        nix::sys::signal::raise(nix::sys::signal::Signal::SIGTSTP).map_err(io::Error::from)?;
        self.guard.resume()
    }
}

/// Run the TUI until the user quits.
pub async fn run(opts: TuiOptions) -> Result<ExitStatus, TuiError> {
    let env = setup::Env::from_process();
    let (prefs, prefs_error) = prefs::load(&opts.data_dir);
    let os_locale = sys_locale::get_locale();
    let setup = setup::resolve(&opts, &env, os_locale.as_deref(), &prefs, prefs_error.as_ref());
    let catalog = Catalog::new();
    let failed = |parts: &[Msg]| TuiError {
        kind: TuiErrorKind::Failed,
        message: plain_joined(&catalog, setup.locale, parts),
    };

    if let Some(refusal) = setup::refusal(&env, io::stdin().is_terminal(), io::stdout().is_terminal()) {
        return Err(TuiError {
            kind: TuiErrorKind::Refused,
            message: catalog.plain(setup.locale, &refusal.msg()),
        });
    }
    let sdk = Sdk::open(SdkOptions::new(opts.data_dir.clone())).map_err(|e| failed(&i18n::sdk::error_parts(&e)))?;
    let mut app = App {
        screen: opts.screen.unwrap_or_default(),
        locale: setup.locale,
        theme: setup.theme,
        ascii: setup.ascii,
        read_only: opts.read_only,
        header: Header {
            version: SafeText::new(env!("CARGO_PKG_VERSION")),
            data_dir: SafeText::from_path(&opts.data_dir),
            privilege: sdk.privilege(),
            service: ServiceView::Checking,
        },
        status: Vec::new(),
    };
    for note in setup.notes {
        app.push_status(StatusKind::Warning, vec![note]);
    }

    let terminal_error = |e: &io::Error| failed(&[msg::common_error_terminal(&SafeText::new(&e.to_string()))]);
    let signals = event_loop::Signals::new().map_err(|e| terminal_error(&e))?;
    let guard = TerminalGuard::enter(Arc::new(Crossterm)).map_err(|e| terminal_error(&e))?;
    let result = run_entered(&opts, &guard, &mut app, &catalog, &sdk, signals).await;
    let restored = guard.suspend();
    drop(guard);
    let status = result.map_err(|e| terminal_error(&e))?;
    restored.map_err(|e| terminal_error(&e))?;
    Ok(status)
}

/// The part of [`run`] that owns the terminal.
async fn run_entered(
    opts: &TuiOptions,
    guard: &TerminalGuard,
    app: &mut App,
    catalog: &Catalog,
    sdk: &Sdk,
    signals: event_loop::Signals,
) -> io::Result<ExitStatus> {
    let mut terminal = Terminal::new(CrosstermBackend::new(io::stdout()))?;
    #[cfg(debug_assertions)]
    if opts.debug_panic {
        terminal.draw(|frame| widgets::render(app, catalog, frame))?;
        debug_panic();
    }
    #[cfg(not(debug_assertions))]
    let _ = opts;

    let (input_tx, input) = mpsc::channel(256);
    let (interrupt_tx, interrupt) = mpsc::channel(1);
    let (message_tx, messages) = mpsc::channel(64);
    let watchdog = guard.watchdog();
    let reader = tokio::spawn(event_loop::read_input(
        EventStream::new(),
        input_tx,
        interrupt_tx,
        move || watchdog.arm(CTRL_C_GRACE, || std::process::exit(ExitStatus::Interrupted.code())),
    ));
    let sources = event_loop::Sources {
        input,
        interrupt,
        messages,
        message_tx,
        signals: Some(signals),
    };
    let result = event_loop::run(&mut terminal, &mut RealHost { guard }, app, catalog, Some(sdk), sources).await;
    reader.abort();
    result
}

/// The forced panic of `--debug-panic` (debug builds only).
#[cfg(debug_assertions)]
#[expect(
    clippy::panic,
    reason = "forced panic to check terminal restoration; debug builds only"
)]
fn debug_panic() {
    panic!("forced panic (--debug-panic)");
}
