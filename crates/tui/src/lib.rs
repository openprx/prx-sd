//! Terminal user interface of the PRX-SD antivirus engine (`sd tui`).
//!
//! [`run`] takes over the terminal, runs the event loop on tokio and always
//! restores the terminal: on return, on error, on panic and on `SIGTERM`,
//! `SIGHUP`, `SIGINT` or `SIGQUIT`, and around a suspend (`Ctrl-Z` or
//! `SIGTSTP`). The crate reaches the engine only through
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
mod wrap;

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

/// How long the loop may take to finish after `Ctrl-C` or a terminating
/// signal before the watchdog restores the terminal and ends the process.
const GRACE: Duration = Duration::from_secs(2);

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
    /// A signal (`SIGTERM`, `SIGHUP`, `SIGINT`, `SIGQUIT`) ended the TUI.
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

/// The terminal glue of the event loop: suspend on `Ctrl-Z` or `SIGTSTP`.
struct RealHost<'a> {
    guard: &'a TerminalGuard,
}

impl event_loop::Host for RealHost<'_> {
    /// Restore the terminal, stop until `SIGCONT`, re-enter; only when a
    /// shell can resume the program (`job_control`), otherwise nothing.
    ///
    /// The stop is `SIGSTOP` sent to the whole process group: the group, so
    /// that a wrapper script in it stops too and the shell gets the terminal
    /// back; `SIGSTOP`, because `SIGTSTP` is caught by the TUI (see
    /// `event_loop::Signals`) and would come back as another suspend request
    /// instead of stopping it.
    fn suspend(&mut self) -> io::Result<bool> {
        #[cfg(unix)]
        {
            if !job_control(JobIds::current()) {
                return Ok(false);
            }
            self.guard.suspend()?;
            nix::sys::signal::killpg(nix::unistd::getpgrp(), nix::sys::signal::Signal::SIGSTOP)
                .map_err(io::Error::from)?;
            self.guard.resume()?;
            Ok(true)
        }
        #[cfg(not(unix))]
        {
            let _ = self.guard;
            Ok(false)
        }
    }
}

/// The process's place in its terminal session.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct JobIds {
    pid: i32,
    /// Session ID; `None` if it cannot be read.
    sid: Option<i32>,
    pgid: i32,
}

#[cfg(unix)]
impl JobIds {
    fn current() -> Self {
        use nix::unistd::{getpgrp, getpid, getsid};
        Self {
            pid: getpid().as_raw(),
            sid: getsid(None).ok().map(nix::unistd::Pid::as_raw),
            pgid: getpgrp().as_raw(),
        }
    }
}

/// Whether a stop can be undone: the process group is not the session
/// leader's group. A job-control shell puts each job in a group of its own;
/// the TUI as session leader (a terminal window started for it,
/// `ssh -t host sd tui`, `script`) or in the session leader's group has no
/// shell that could continue it, and the kernel would treat the group as
/// orphaned. A wrapper script in the same group as the TUI still counts as
/// job control, which a check of the parent's group alone would get wrong.
#[cfg(unix)]
const fn job_control(ids: JobIds) -> bool {
    match ids.sid {
        Some(sid) => sid != ids.pid && sid != ids.pgid,
        None => false,
    }
}

/// The exit status after the terminal was restored. A failed restore is an
/// error after a normal quit, but never replaces the status of a signal or
/// `Ctrl-C` (after `SIGHUP` the terminal is usually gone and restoring it
/// fails with `EIO`; the exit code must still be 129).
fn final_status(result: io::Result<ExitStatus>, restored: io::Result<()>) -> io::Result<ExitStatus> {
    let status = result?;
    match restored {
        Ok(()) => Ok(status),
        Err(e) if status == ExitStatus::Quit => Err(e),
        Err(e) => {
            tracing::warn!(error = %e, "terminal restore failed after a signal");
            Ok(status)
        }
    }
}

/// Start-up state computed before the terminal is touched: environment,
/// preferences, locale, theme. Building it reads the environment and
/// `tui.json` and writes nothing.
struct Start {
    env: setup::Env,
    setup: setup::Setup,
    catalog: Catalog,
}

impl Start {
    fn new(opts: &TuiOptions, env: setup::Env, os_locale: Option<&str>) -> Self {
        let (prefs, prefs_error) = prefs::load(&opts.data_dir);
        let setup = setup::resolve(opts, &env, os_locale, &prefs, prefs_error.as_ref());
        Self {
            env,
            setup,
            catalog: Catalog::new(),
        }
    }

    fn from_process(opts: &TuiOptions) -> Self {
        Self::new(opts, setup::Env::from_process(), sys_locale::get_locale().as_deref())
    }

    fn failed(&self, parts: &[Msg]) -> TuiError {
        TuiError {
            kind: TuiErrorKind::Failed,
            message: plain_joined(&self.catalog, self.setup.locale, parts),
        }
    }

    /// Refuse to start unless standard input and output are a usable
    /// terminal. `usable` is asked only when both are terminals.
    fn check_terminal(&self, stdin_tty: bool, stdout_tty: bool, usable: impl FnOnce() -> bool) -> Result<(), TuiError> {
        setup::refusal(&self.env, stdin_tty, stdout_tty, usable).map_or(Ok(()), |refusal| {
            Err(TuiError {
                kind: TuiErrorKind::Refused,
                message: self.catalog.plain(self.setup.locale, &refusal.msg()),
            })
        })
    }

    fn check_process_terminal(&self) -> Result<(), TuiError> {
        self.check_terminal(io::stdin().is_terminal(), io::stdout().is_terminal(), terminal::usable)
    }

    /// The data directory must be an absolute path (the SDK refuses anything
    /// else); checked before the caller prepares it, so a relative path is
    /// never created or set up.
    fn check_data_dir(&self, opts: &TuiOptions) -> Result<(), TuiError> {
        if opts.data_dir.is_absolute() {
            Ok(())
        } else {
            Err(self.failed(&[msg::common_error_data_dir_relative(&SafeText::from_path(
                &opts.data_dir,
            ))]))
        }
    }

    fn open_sdk(&self, opts: &TuiOptions) -> Result<Sdk, TuiError> {
        Sdk::open(SdkOptions::new(opts.data_dir.clone())).map_err(|e| self.failed(&i18n::sdk::error_parts(&e)))
    }

    /// The initial state. With `--read-only`, a data directory that does not
    /// exist or is not set up is reported in the status line; nothing is
    /// created.
    fn app(&self, opts: &TuiOptions, sdk: &Sdk) -> App {
        let mut app = App {
            screen: opts.screen.unwrap_or_default(),
            locale: self.setup.locale,
            theme: self.setup.theme,
            ascii: self.setup.ascii,
            read_only: opts.read_only,
            header: Header {
                version: SafeText::new(env!("CARGO_PKG_VERSION")),
                data_dir: SafeText::from_path(&opts.data_dir),
                privilege: sdk.privilege(),
                service: ServiceView::Checking,
            },
            status: Vec::new(),
        };
        for note in &self.setup.notes {
            app.push_status(StatusKind::Warning, vec![note.clone()]);
        }
        let paths = sdk.data_paths();
        if opts.read_only && !(paths.signatures.as_path().is_dir() && paths.yara.as_path().is_dir()) {
            app.push_status(
                StatusKind::Warning,
                vec![msg::common_data_dir_not_initialised(
                    &SafeText::from_path(&opts.data_dir),
                    &SafeText::new(cli_commands::READ_ONLY_FLAG),
                )],
            );
        }
        app
    }
}

/// A path as text that is safe to print on a terminal.
///
/// Control characters, escape sequences, bidi controls and bytes that are
/// not UTF-8 are shown as visible escapes, exactly as the TUI draws them
/// (plan 6.7). For the CLI's messages printed before the TUI starts.
pub fn terminal_safe_path(path: &std::path::Path) -> String {
    SafeText::from_path(path).as_display_string()
}

/// Decide whether `sd tui` can start on this terminal, writing nothing.
///
/// Standard input and output must be terminals, `TERM` must not be `dumb`,
/// and the terminal's settings must be readable. Writes nothing anywhere, so
/// the caller can run it before any set-up of the data directory. The error
/// is a translated refusal (exit code 2).
pub fn preflight(opts: &TuiOptions) -> Result<(), TuiError> {
    let start = Start::from_process(opts);
    start.check_process_terminal()?;
    start.check_data_dir(opts)
}

/// Run the TUI until the user quits. Checks the terminal first (see
/// [`preflight`]). Writes nothing to the data directory itself.
pub async fn run(opts: TuiOptions) -> Result<ExitStatus, TuiError> {
    let start = Start::from_process(&opts);
    start.check_process_terminal()?;
    start.check_data_dir(&opts)?;
    let sdk = start.open_sdk(&opts)?;
    let mut app = start.app(&opts, &sdk);

    let terminal_error = |e: &io::Error| start.failed(&[msg::common_error_terminal(&SafeText::new(&e.to_string()))]);
    let signals = event_loop::Signals::new().map_err(|e| terminal_error(&e))?;
    let guard = TerminalGuard::enter(Arc::new(Crossterm)).map_err(|e| terminal_error(&e))?;
    let result = run_entered(&opts, &guard, &mut app, &start.catalog, &sdk, signals).await;
    let restored = guard.suspend();
    drop(guard);
    final_status(result, restored).map_err(|e| terminal_error(&e))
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
    let (signal_tx, signal_rx) = mpsc::channel(8);
    let watchdog = guard.watchdog();
    let reader = tokio::spawn(event_loop::read_input(
        EventStream::new(),
        input_tx,
        interrupt_tx,
        move || watchdog.arm(GRACE, || std::process::exit(ExitStatus::Interrupted.code())),
    ));
    let watchdog = guard.watchdog();
    let forwarder = tokio::spawn(event_loop::forward_signals(
        event_loop::signal_stream(signals),
        signal_tx,
        move |signal| {
            watchdog.arm(GRACE, move || std::process::exit(ExitStatus::Signal(signal).code()));
        },
    ));
    let sources = event_loop::Sources {
        input,
        interrupt,
        messages,
        message_tx,
        signals: Some(signal_rx),
    };
    let result = event_loop::run(&mut terminal, &mut RealHost { guard }, app, catalog, Some(sdk), sources).await;
    reader.abort();
    forwarder.abort();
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

#[cfg(test)]
mod tests {
    use std::path::Path;

    use ratatui::backend::TestBackend;

    use super::*;
    use crate::app::Message;
    use crate::event_loop::Input;

    struct NoHost;

    impl event_loop::Host for NoHost {
        fn suspend(&mut self) -> io::Result<bool> {
            Ok(true)
        }
    }

    #[cfg(unix)]
    #[test]
    fn suspend_only_with_job_control() {
        let ids = |pid, sid, pgid| JobIds { pid, sid, pgid };
        // A job of an interactive shell: own group, the shell leads the session.
        assert!(job_control(ids(200, Some(100), 200)));
        // A wrapper script started the TUI: same job group, still a job.
        assert!(job_control(ids(201, Some(100), 200)));
        // Session leader (terminal window, ssh -t host sd tui, script).
        assert!(!job_control(ids(100, Some(100), 100)));
        // In the session leader's group (sh -c started by the terminal).
        assert!(!job_control(ids(101, Some(100), 100)));
        // Session unknown.
        assert!(!job_control(ids(200, None, 200)));
        // This test process is not suspended by asking.
        let _ = JobIds::current();
    }

    /// Every entry under `root` (the root included) with kind, size and
    /// modification time; empty when `root` does not exist.
    fn listing(root: &Path) -> Vec<String> {
        fn walk(path: &Path, root: &Path, out: &mut Vec<String>) {
            let Ok(meta) = std::fs::symlink_metadata(path) else {
                return;
            };
            let rel = path.strip_prefix(root).unwrap().display().to_string();
            let mtime = meta.modified().unwrap();
            out.push(format!("{rel:?} {} {} {mtime:?}", meta.is_dir(), meta.len()));
            if meta.is_dir() {
                for entry in std::fs::read_dir(path).unwrap() {
                    walk(&entry.unwrap().path(), root, out);
                }
            }
        }
        let mut out = Vec::new();
        walk(root, root, &mut out);
        out.sort();
        out
    }

    #[cfg(unix)]
    fn set_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Start the TUI on `data_dir` with `--read-only` against a fake
    /// terminal, let the first service check run, quit with `q`; returns the
    /// status-line texts.
    async fn run_read_only(data_dir: &Path) -> Vec<String> {
        let mut opts = TuiOptions::new(data_dir.to_path_buf());
        opts.read_only = true;
        let env = setup::Env {
            term: Some("xterm-256color".into()),
            ..setup::Env::default()
        };
        let start = Start::new(&opts, env, None);
        start.check_terminal(true, true, || true).unwrap();
        let sdk = start.open_sdk(&opts).unwrap();
        let mut app = start.app(&opts, &sdk);
        let (input_tx, input) = mpsc::channel(4);
        let (_interrupt_tx, interrupt) = mpsc::channel(1);
        let (message_tx, messages) = mpsc::channel::<Message>(4);
        let sources = event_loop::Sources {
            input,
            interrupt,
            messages,
            message_tx,
            signals: None,
        };
        let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
        let quit = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let event = crossterm::event::KeyEvent::new(
                crossterm::event::KeyCode::Char('q'),
                crossterm::event::KeyModifiers::NONE,
            );
            input_tx
                .send(Input::Event(crossterm::event::Event::Key(event)))
                .await
                .unwrap();
        });
        let status = event_loop::run(
            &mut terminal,
            &mut NoHost,
            &mut app,
            &start.catalog,
            Some(&sdk),
            sources,
        )
        .await
        .unwrap();
        quit.await.unwrap();
        assert_eq!(status, ExitStatus::Quit);
        app.status
            .iter()
            .map(|s| plain_joined(&start.catalog, Locale::En, &s.parts))
            .collect()
    }

    /// With `--read-only` nothing is written: not into a missing, an empty
    /// or an initialised data directory. The directories are mode 0500, so
    /// a write would fail for a normal user; as root it would succeed, and
    /// the listings before and after catch it either way.
    #[tokio::test]
    async fn read_only_start_writes_nothing() {
        let parent = tempfile::tempdir().unwrap();
        let missing = parent.path().join("missing");
        let empty = parent.path().join("empty");
        let initialised = parent.path().join("initialised");
        std::fs::create_dir(&empty).unwrap();
        for sub in ["signatures", "yara"] {
            std::fs::create_dir_all(initialised.join(sub)).unwrap();
        }
        std::fs::write(initialised.join("config.json"), b"{}").unwrap();
        #[cfg(unix)]
        for dir in [
            &empty,
            &initialised.join("signatures"),
            &initialised.join("yara"),
            &initialised,
            &parent.path().to_path_buf(),
        ] {
            set_mode(dir, 0o500);
        }

        let before = listing(parent.path());
        let notes = run_read_only(&missing).await;
        assert!(
            notes.iter().any(|n| n.contains("does not exist or is not set up")),
            "{notes:?}"
        );
        let notes = run_read_only(&empty).await;
        assert!(
            notes.iter().any(|n| n.contains("does not exist or is not set up")),
            "{notes:?}"
        );
        let notes = run_read_only(&initialised).await;
        assert!(
            !notes.iter().any(|n| n.contains("does not exist or is not set up")),
            "{notes:?}"
        );
        assert!(!missing.exists());
        assert_eq!(listing(parent.path()), before);

        #[cfg(unix)]
        for dir in [
            &parent.path().to_path_buf(),
            &empty,
            &initialised,
            &initialised.join("signatures"),
            &initialised.join("yara"),
        ] {
            set_mode(dir, 0o700);
        }
    }

    #[test]
    fn relative_data_dir_is_rejected_before_set_up() {
        let opts = TuiOptions::new(std::path::PathBuf::from("rel/\u{1b}]0;x\u{7}dir"));
        let start = Start::new(&opts, setup::Env::default(), None);
        let err = start.check_data_dir(&opts).unwrap_err();
        assert_eq!(err.exit_code(), 1);
        assert!(err.to_string().contains("absolute"), "{err}");
        assert!(
            err.to_string().chars().all(|c| !crate::sanitize::is_forbidden(c)),
            "{err:?}"
        );
        let absolute = TuiOptions::new(std::env::temp_dir());
        assert!(start.check_data_dir(&absolute).is_ok());
    }

    #[test]
    fn terminal_safe_path_escapes_controls_and_bidi() {
        let shown = terminal_safe_path(std::path::Path::new("/h\u{1b}]0;x\u{7}\u{1b}[2J\u{202e}evil"));
        assert!(shown.chars().all(|c| !crate::sanitize::is_forbidden(c)), "{shown:?}");
        assert!(shown.contains("\\x1b") && shown.contains("evil"), "{shown}");
    }

    #[test]
    fn restore_failure_never_replaces_a_signal_exit_status() {
        let eio = || Err(io::Error::other("EIO"));
        assert_eq!(final_status(Ok(ExitStatus::Signal(1)), eio()).unwrap().code(), 129);
        assert_eq!(final_status(Ok(ExitStatus::Signal(3)), eio()).unwrap().code(), 131);
        assert_eq!(final_status(Ok(ExitStatus::Interrupted), eio()).unwrap().code(), 130);
        assert!(final_status(Ok(ExitStatus::Quit), eio()).is_err());
        assert_eq!(final_status(Ok(ExitStatus::Quit), Ok(())).unwrap(), ExitStatus::Quit);
        assert!(final_status(Err(io::Error::other("loop")), Ok(())).is_err());
    }
}
