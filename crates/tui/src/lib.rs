//! Terminal user interface of the Sylvode SD antivirus engine (`sd tui`).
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
mod dialog;
mod event_loop;
mod help;
mod i18n;
mod inflight;
mod input;
mod keys;
mod log;
mod notice;
mod owner;
mod palette;
mod prefs;
mod registry;
mod requests;
mod sanitize;
#[allow(clippy::unreadable_literal, reason = "generated table of code point ranges")]
mod sanitize_tables;
mod screen;
mod screens;
mod setup;
mod sgr;
mod source;
mod terminal;
mod theme;
mod widgets;
mod wrap;

// Probes of the type-boundary gate, compiled only by `tools/gate-probe.sh`.
#[cfg(gate_probe)]
mod gate_probe;
#[cfg(test)]
mod render_tests;

use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crossterm::event::EventStream;
use prx_sd_sdk::{Sdk, SdkOptions};
use ratatui::Terminal;
use tokio::sync::mpsc;

pub use notice::{NoticeFacts, NoticeKind, NoticeText};
pub use owner::root_guard_owner;
pub use screen::Screen;

use crate::app::{App, Header, LogsView, Modal, ServiceView, StatusKind, StatusQueue, StatusScreen};
use crate::i18n::{Catalog, Locale, Msg, msg};
use crate::log::{LogBuffer, LogLayer};
use crate::owner::HintContext;
use crate::sanitize::SafeText;
use crate::screens::network::NetworkScreen;
use crate::screens::quarantine::QuarantineScreen;
use crate::screens::scan::ScanScreen;
use crate::screens::settings::SettingsScreen;
use crate::screens::signatures::SignaturesScreen;
use crate::source::SdkSource;
use crate::terminal::{Crossterm, TerminalGuard};

/// How long the loop may take to finish after `Ctrl-C` or a terminating
/// signal before the watchdog restores the terminal and ends the process.
const GRACE: Duration = Duration::from_secs(2);
/// Exit code after a panic anywhere in the TUI (plan 6.8).
const PANIC_EXIT_CODE: i32 = 1;

/// Options of `sd tui`. Build with [`TuiOptions::new`] and set the fields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
#[expect(clippy::struct_excessive_bools, reason = "one field per command-line flag")]
pub struct TuiOptions {
    /// Data directory, resolved by the caller.
    pub data_dir: PathBuf,
    /// Screen to open first (`--screen`).
    pub screen: Option<Screen>,
    /// Paths to put into the Scan screen's target (`sd tui PATHS`).
    pub paths: Vec<PathBuf>,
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

    /// The terminal is gone when its settings can no longer be read: after
    /// a hang-up the descriptor fails with `EIO` (batch 3a audit R3-1). It
    /// is in the background when another process group holds its
    /// foreground.
    #[cfg(unix)]
    fn terminal(&mut self) -> event_loop::TerminalState {
        terminal_state()
    }

    /// `SIGTTIN` with its default action; see [`raise_terminal_stop`].
    #[cfg(unix)]
    fn stop_for_terminal(&mut self) -> event_loop::Raise {
        raise_terminal_stop()
    }
}

/// Where the terminal stands for this process.
#[cfg(unix)]
fn terminal_state() -> event_loop::TerminalState {
    use event_loop::TerminalState;
    use nix::errno::Errno;
    match nix::sys::termios::tcgetattr(io::stdin()) {
        Ok(_) => match nix::unistd::tcgetpgrp(io::stdin()) {
            Ok(foreground) if foreground != nix::unistd::getpgrp() => TerminalState::Background,
            _ => TerminalState::Foreground,
        },
        Err(Errno::EIO | Errno::ENOTTY | Errno::EBADF | Errno::ENXIO) => TerminalState::Gone,
        Err(_) => TerminalState::Foreground,
    }
}

/// Raise `SIGTTIN` on this process, as a background read of the terminal
/// would (batch 3b audit R2-M1), and tell from the time the raise took
/// whether it stopped the process (audit R3-F1). Nothing in the process
/// handles `SIGTTIN` (tokio listens only for the signals in
/// `event_loop::Signals`), so the default action applies: the process stops
/// if a job-control shell owns its process group. The stop takes effect
/// before the raising thread returns to user space, so the call returns
/// only after the process was continued, which no shell or user does
/// within [`event_loop::STOP_BOUND`]. POSIX, Linux and XNU discard the stop
/// for a process in an orphaned group, and the call returns at once; so
/// does it when an ancestor left `SIGTTIN` ignored or blocked, which then
/// counts as orphaned (the safe side: the TUI exits rather than staying on
/// a terminal it does not own). The clock is monotonic, so a change of the
/// wall clock decides nothing.
#[cfg(unix)]
fn raise_terminal_stop() -> event_loop::Raise {
    let start = std::time::Instant::now();
    if let Err(e) = nix::sys::signal::raise(nix::sys::signal::Signal::SIGTTIN) {
        tracing::warn!(error = %e, "could not raise SIGTTIN");
        return event_loop::Raise::Discarded;
    }
    event_loop::Raise::from_elapsed(start.elapsed())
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
        self.check_terminal(
            io::stdin().is_terminal(),
            terminal::stdout_is_terminal(),
            terminal::usable,
        )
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
        let ctx = HintContext {
            data_dir: opts.data_dir.clone(),
            owner: owner::nearest_owner(&opts.data_dir),
        };
        Sdk::open(SdkOptions::new(opts.data_dir.clone())).map_err(|e| self.failed(&i18n::sdk::error_parts(&e, &ctx)))
    }

    /// The initial state. With `--read-only`, a data directory that does not
    /// exist or is not set up is reported in the status line and on the
    /// Status screen; nothing is created. As root on a data directory another
    /// user owns, the CLI skipped its set-up (`root_guard_owner`) and the
    /// TUI says so. The poll gate decides whether the Status screen may call
    /// `Sdk::dashboard`.
    fn app(&self, opts: &TuiOptions, sdk: &Sdk, logs: Arc<LogBuffer>, facts: &HostFacts) -> App {
        let data_dir = SafeText::from_path(&opts.data_dir);
        let gate = owner::poll_gate(opts.read_only, facts.euid, facts.owner);
        let utc_offset = *chrono::Local::now().offset();
        let (scan, scan_paths_dropped) = ScanScreen::new(&opts.paths);
        let mut app = App {
            screen: opts.screen.unwrap_or_default(),
            locale: self.setup.locale,
            theme: self.setup.theme,
            ascii: self.setup.ascii,
            read_only: opts.read_only,
            header: Header {
                version: SafeText::new(env!("CARGO_PKG_VERSION")),
                data_dir,
                privilege: sdk.privilege(),
                service: ServiceView::Checking,
            },
            status: StatusQueue::default(),
            modal: Modal::None,
            jobs: Vec::new(),
            focus: None,
            status_screen: StatusScreen::new(gate, utc_offset),
            scan,
            quarantine: QuarantineScreen::new(utc_offset),
            signatures: SignaturesScreen::new(utc_offset),
            settings: SettingsScreen::new(),
            network: NetworkScreen::new(utc_offset),
            logs: LogsView::new(logs),
            hint: HintContext {
                data_dir: opts.data_dir.clone(),
                owner: facts.owner,
            },
            outbox: Vec::new(),
            pending_dialogs: std::collections::VecDeque::new(),
            arm_delay: crate::app::ARM_DELAY,
        };
        // The screen that opens first reads what it shows.
        app.screen_shown();
        if scan_paths_dropped > 0 {
            app.push_status(
                StatusKind::Warning,
                vec![msg::scan_paths_dropped(screens::count(scan_paths_dropped))],
            );
        }
        for note in &self.setup.notes {
            app.push_status(StatusKind::Warning, vec![note.clone()]);
        }
        let mut conditions = Vec::new();
        let paths = sdk.data_paths();
        if opts.read_only && !(paths.signatures.as_path().is_dir() && paths.yara.as_path().is_dir()) {
            conditions.push(msg::common_data_dir_not_initialised(&SafeText::new(
                cli_commands::READ_ONLY_FLAG,
            )));
        }
        if !opts.read_only
            && let Some(uid) = owner::root_guard(facts.euid, facts.owner)
        {
            conditions.push(msg::common_root_guard_skipped(
                u64::from(uid),
                &SafeText::new(cli_commands::TUI),
            ));
        }
        for condition in &conditions {
            app.push_status(StatusKind::Warning, vec![condition.clone()]);
        }
        app.status_screen.conditions = conditions;
        // NO_COLOR changes only the presentation: a note, never a problem
        // (batch 3b UI review P1-2).
        if self.setup.colour_locked {
            app.status_screen.notes.push(msg::common_no_color_theme_locked());
        }
        if facts.system_dir {
            let system_dir = std::path::Path::new(cli_commands::SYSTEM_DATA_DIR);
            let command = if facts.system_dir_owner == Some(0) {
                owner::sudo_tui_command(system_dir)
            } else {
                owner::tui_command(system_dir)
            };
            app.status_screen.system_note = Some(msg::common_system_data_dir(
                &SafeText::new(cli_commands::SYSTEM_DATA_DIR),
                &command,
            ));
        }
        app
    }
}

/// Facts about the host that decide the guards, read with `lstat` only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct HostFacts {
    euid: Option<u32>,
    /// Owner of the data directory or its nearest existing ancestor.
    owner: Option<u32>,
    /// `/etc/prx-sd` exists and is not the data directory.
    system_dir: bool,
    /// Owner of `/etc/prx-sd`, when it exists.
    system_dir_owner: Option<u32>,
}

impl HostFacts {
    fn probe(data_dir: &std::path::Path) -> Self {
        let system = std::path::Path::new(cli_commands::SYSTEM_DATA_DIR);
        let system_dir = cfg!(unix) && data_dir != system && system.is_dir();
        Self {
            euid: owner::effective_uid(),
            owner: owner::nearest_owner(data_dir),
            system_dir,
            system_dir_owner: if system_dir { owner::nearest_owner(system) } else { None },
        }
    }
}

/// A path as text that is safe to print on a terminal.
///
/// Control characters, escape sequences, bidi controls and bytes that are
/// not UTF-8 are shown as visible escapes, exactly as the TUI draws them
/// (plan 6.7). For the CLI's messages printed before the TUI starts.
#[expect(
    clippy::disallowed_methods,
    reason = "plain text for the CLI's messages on the normal screen, never handed to a widget"
)]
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
    let logs = LogBuffer::new(log::CAPACITY);
    install_log_layer(&logs);
    let start = Start::from_process(&opts);
    start.check_process_terminal()?;
    start.check_data_dir(&opts)?;
    let sdk = start.open_sdk(&opts)?;
    let mut app = start.app(&opts, &sdk, logs, &HostFacts::probe(&opts.data_dir));

    let terminal_error = |e: &io::Error| start.failed(&[msg::common_error_terminal(&SafeText::new(&e.to_string()))]);
    let signals = event_loop::Signals::new().map_err(|e| terminal_error(&e))?;
    let guard = TerminalGuard::enter(
        Arc::new(Crossterm),
        GRACE,
        Arc::new(|| std::process::exit(PANIC_EXIT_CODE)),
    )
    .map_err(|e| terminal_error(&e))?;
    let result = run_entered(&opts, &guard, &mut app, &start.catalog, &sdk, signals).await;
    let restored = guard.finish();
    drop(guard);
    final_status(result, restored).map_err(|e| terminal_error(&e))
}

/// Send the process's `tracing` records (`INFO` and above) to the Logs
/// screen's ring buffer. The CLI installs no subscriber for `sd tui`, so
/// nothing is printed while the TUI owns the terminal.
fn install_log_layer(logs: &Arc<LogBuffer>) {
    use tracing_subscriber::Layer;
    use tracing_subscriber::layer::SubscriberExt;
    let layer = LogLayer::new(Arc::clone(logs)).with_filter(tracing_subscriber::filter::LevelFilter::INFO);
    // Fails only when the embedding program installed a subscriber first;
    // the Logs screen then stays empty.
    let _ = tracing::subscriber::set_global_default(tracing_subscriber::registry().with(layer));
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
    let mut terminal = Terminal::new(sgr::stdout_backend())?;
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
        panicked: Some(guard.panic_signal()),
        in_flight: guard.in_flight(),
    };
    let source = SdkSource::new(sdk.clone());
    let result = event_loop::run(
        &mut terminal,
        &mut RealHost { guard },
        app,
        catalog,
        Some(&source),
        sources,
    )
    .await;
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

    /// The kernel's orphan test that the TUI relies on (batch 3b audit
    /// R2-M1), with the function the TUI calls: in a process group with a
    /// member whose parent is in another group of the session, `SIGTTIN`
    /// stops the process; in an orphaned group (two levels: the group's
    /// leader has exited, its member was reparented) the stop is discarded
    /// and the process carries on. Runs this test binary as the helper
    /// processes.
    #[cfg(unix)]
    #[test]
    fn sigttin_stops_a_job_and_is_discarded_in_an_orphaned_group() {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        const ROLE: &str = "PRX_SD_TUI_SIGTTIN_ROLE";
        const MARK: &str = "PRX_SD_TUI_SIGTTIN_MARK";
        const NAME: &str = "tests::sigttin_stops_a_job_and_is_discarded_in_an_orphaned_group";
        // Standard input of the helpers: a regular file, which is no
        // terminal on every platform (`ENOTTY`).
        let input = |mark: &Path| std::fs::File::open(Path::new(&mark).parent().unwrap().join("input")).unwrap();
        let helper = |role: &str, mark: &Path| {
            let mut cmd = Command::new(std::env::current_exe().unwrap());
            cmd.args(["--exact", NAME, "--test-threads=1", "--quiet"])
                .env(ROLE, role)
                .env(MARK, mark)
                .stdin(input(mark))
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            cmd
        };
        match std::env::var(ROLE).as_deref() {
            // The group's leader: starts the member in its own group, exits.
            Ok("leader") => {
                let mark = std::env::var_os(MARK).unwrap();
                // A session of its own: the member is reparented to the
                // nearest subreaper or init, which in a container without an
                // init (process 1 in the test's session) would keep the group
                // from being orphaned. The leader is no group leader here, so
                // setsid succeeds.
                nix::unistd::setsid().unwrap();
                let mut member = helper("member", Path::new(&mark));
                member.process_group(nix::unistd::getpgrp().as_raw());
                #[expect(
                    clippy::zombie_processes,
                    reason = "the leader exits at once so that the member is reparented and its group orphaned"
                )]
                member.spawn().unwrap();
                return;
            }
            // The member: waits until the leader is gone, raises SIGTTIN,
            // and marks that it carried on.
            Ok("member" | "job") => {
                let mark = std::env::var_os(MARK).unwrap();
                if std::env::var(ROLE).as_deref() == Ok("member") {
                    // The leader's pid is the group's id.
                    let leader = nix::unistd::getpgrp();
                    let deadline = std::time::Instant::now() + Duration::from_secs(5);
                    while nix::unistd::getppid() == leader && std::time::Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
                // Through the TUI's own host, so that unwiring either call
                // fails this test. Standard input is a regular file here:
                // no terminal.
                let guard = TerminalGuard::inert();
                let mut host = RealHost { guard: &guard };
                let state = event_loop::Host::terminal(&mut host);
                event_loop::Host::stop_for_terminal(&mut host);
                std::fs::write(mark, format!("{state:?}")).unwrap();
                return;
            }
            _ => {}
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("input"), b"").unwrap();
        let wait_for = |path: &Path, limit: Duration| {
            let deadline = std::time::Instant::now() + limit;
            while std::time::Instant::now() < deadline {
                if path.exists() {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            false
        };
        // A job: its own group, whose leader's parent (this test) is in
        // another group of the session. SIGTTIN stops it.
        let job_mark = dir.path().join("job");
        let mut job = helper("job", &job_mark);
        job.process_group(0);
        let mut child = job.spawn().unwrap();
        let stopped = !wait_for(&job_mark, Duration::from_secs(1));
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(stopped, "SIGTTIN did not stop a job of a live group");
        // Orphaned: the leader exits, the member carries on past SIGTTIN.
        let orphan_mark = dir.path().join("orphan");
        let mut leader = helper("leader", &orphan_mark);
        // Not a group leader, so that it can start a session of its own.
        let status = leader.spawn().unwrap().wait().unwrap();
        assert!(status.success());
        assert!(
            wait_for(&orphan_mark, Duration::from_secs(10)),
            "SIGTTIN stopped a process of an orphaned group"
        );
        // Written after the file appears; read it once it is complete.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut state = String::new();
        while state.is_empty() && std::time::Instant::now() < deadline {
            state = std::fs::read_to_string(&orphan_mark).unwrap_or_default();
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(state, "Gone", "a process without a terminal saw one");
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

    /// `NO_COLOR` reaches the Status screen as a note, never as a condition
    /// that changes the verdict (batch 3b UI review P1-2).
    #[test]
    fn no_color_is_a_status_note_not_a_condition() {
        let dir = tempfile::tempdir().unwrap();
        let opts = TuiOptions::new(dir.path().to_path_buf());
        let env = setup::Env {
            term: Some("xterm-256color".into()),
            no_color: Some("1".into()),
            ..setup::Env::default()
        };
        let start = Start::new(&opts, env, None);
        assert!(start.setup.colour_locked);
        let sdk = start.open_sdk(&opts).unwrap();
        let facts = HostFacts::probe(dir.path());
        let app = start.app(&opts, &sdk, LogBuffer::new(log::CAPACITY), &facts);
        let locked = msg::common_no_color_theme_locked();
        assert!(
            app.status_screen.notes.contains(&locked),
            "{:?}",
            app.status_screen.notes
        );
        assert!(
            !app.status_screen.conditions.contains(&locked),
            "{:?}",
            app.status_screen.conditions
        );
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
        let facts = HostFacts::probe(data_dir);
        let mut app = start.app(&opts, &sdk, LogBuffer::new(log::CAPACITY), &facts);
        assert_eq!(app.status_screen.gate, Some(owner::Gate::ReadOnly));
        let (input_tx, input) = mpsc::channel(4);
        let (_interrupt_tx, interrupt) = mpsc::channel(1);
        let (message_tx, messages) = mpsc::channel::<Message>(4);
        let sources = event_loop::Sources {
            input,
            interrupt,
            messages,
            message_tx,
            signals: None,
            panicked: None,
            in_flight: Arc::default(),
        };
        let source = SdkSource::new(sdk.clone());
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
            Some(&source),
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
        assert!(notes.iter().any(|n| n.contains("not set up")), "{notes:?}");
        let notes = run_read_only(&empty).await;
        assert!(notes.iter().any(|n| n.contains("not set up")), "{notes:?}");
        let notes = run_read_only(&initialised).await;
        assert!(!notes.iter().any(|n| n.contains("not set up")), "{notes:?}");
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
