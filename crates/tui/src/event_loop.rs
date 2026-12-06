//! The event loop (plan 6.8).
//!
//! `select!` over the terminal input (crossterm's `EventStream`, read in its
//! own task), an internal message channel fed by background tasks, a 250 ms
//! tick, and the process signals. Input handling never awaits an SDK call;
//! it spawns a task that reports back. A frame is drawn only when the state
//! changed, at most 30 per second.
//!
//! `Ctrl-C` is recognised by the input task itself and signalled on a
//! dedicated channel that the loop polls first, so it is handled before any
//! queued work, and it arms a watchdog that ends the process if the loop
//! does not finish.
//!
//! The loop joins its background tasks: a task that panics ends the TUI
//! with an error (exit code 1), as does a panic in any other thread, which
//! the panic hook signals (batch 3a audit P2-5). The end of the terminal
//! input, an input error, or a terminal that is gone (checked every tick)
//! ends the TUI too, so a lost terminal never leaves it spinning (batch 3a
//! audit R3-1).

use std::io;
use std::sync::Arc;
use std::time::Duration;

use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use futures_util::{Stream, StreamExt};
use ratatui::Terminal;
use ratatui::backend::{Backend, ClearType};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior};

use crate::ExitStatus;
use crate::app::{App, Effect, Load, Message, Status, StatusKind};
use crate::i18n::{Catalog, Locale, msg};
use crate::keys;
use crate::sanitize::SafeText;
use crate::screen::Screen;
use crate::source::Source;
use crate::terminal::PanicSignal;
use crate::widgets;

/// Interval of the tick.
const TICK: Duration = Duration::from_millis(250);
/// Shortest time between two frames (30 frames per second).
const FRAME: Duration = Duration::from_millis(33);
/// The service state is refreshed every this many ticks (5 s).
const SERVICE_REFRESH_TICKS: u32 = 20;

/// What the input task forwards.
#[derive(Debug)]
pub enum Input {
    Event(Event),
    /// The terminal input failed or ended.
    Closed(Option<io::Error>),
}

/// Whether a key event is `Ctrl-C`.
pub fn is_ctrl_c(key: &KeyEvent) -> bool {
    key.kind == KeyEventKind::Press
        && key.modifiers.contains(KeyModifiers::CONTROL)
        && matches!(key.code, KeyCode::Char('c' | 'C'))
}

/// Read terminal events and forward them. `Ctrl-C` goes to `interrupt`
/// first (the loop polls it before anything else) and then calls
/// `on_interrupt` (which arms the watchdog).
pub async fn read_input<S>(
    mut events: S,
    input: mpsc::Sender<Input>,
    interrupt: mpsc::Sender<()>,
    on_interrupt: impl Fn() + Send,
) where
    S: Stream<Item = io::Result<Event>> + Unpin,
{
    loop {
        match events.next().await {
            Some(Ok(Event::Key(key))) if is_ctrl_c(&key) => {
                let _ = interrupt.try_send(());
                on_interrupt();
            }
            Some(Ok(event)) => {
                if input.send(Input::Event(event)).await.is_err() {
                    return;
                }
            }
            Some(Err(e)) => {
                let _ = input.send(Input::Closed(Some(e))).await;
                return;
            }
            None => {
                let _ = input.send(Input::Closed(None)).await;
                return;
            }
        }
    }
}

/// What a process signal asks of the TUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalEvent {
    /// End the TUI, restore the terminal and exit with `128 + signal`.
    Terminate(i32),
    /// Restore the terminal and stop, like `Ctrl-Z` (an external `SIGTSTP`).
    #[cfg(unix)]
    Suspend,
    /// The process was continued (`SIGCONT`): draw everything again.
    #[cfg(unix)]
    Continue,
}

/// Process signals of the TUI. `SIGTERM`, `SIGHUP` (SSH disconnect),
/// `SIGINT` (sent by `kill`; the terminal sends none in raw mode) and
/// `SIGQUIT` end it; `SIGTSTP` suspends it; `SIGCONT` redraws.
///
/// Once a signal is registered here its default action no longer happens.
/// `SIGQUIT` therefore ends the TUI with exit code 131 after the terminal is
/// restored, without the default core dump: putting the default disposition
/// back to re-raise it needs `sigaction`, which is `unsafe`. `SIGTSTP` can no
/// longer stop the process, so suspending raises `SIGSTOP` instead.
#[cfg(unix)]
pub struct Signals {
    term: tokio::signal::unix::Signal,
    hup: tokio::signal::unix::Signal,
    int: tokio::signal::unix::Signal,
    quit: tokio::signal::unix::Signal,
    tstp: tokio::signal::unix::Signal,
    cont: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl Signals {
    pub(crate) fn new() -> io::Result<Self> {
        use nix::sys::signal::Signal;
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            term: signal(SignalKind::terminate())?,
            hup: signal(SignalKind::hangup())?,
            int: signal(SignalKind::interrupt())?,
            quit: signal(SignalKind::quit())?,
            tstp: signal(SignalKind::from_raw(Signal::SIGTSTP as i32))?,
            cont: signal(SignalKind::from_raw(Signal::SIGCONT as i32))?,
        })
    }

    /// The next signal.
    pub(crate) async fn recv(&mut self) -> SignalEvent {
        use nix::sys::signal::Signal;
        tokio::select! {
            _ = self.term.recv() => SignalEvent::Terminate(Signal::SIGTERM as i32),
            _ = self.hup.recv() => SignalEvent::Terminate(Signal::SIGHUP as i32),
            _ = self.int.recv() => SignalEvent::Terminate(Signal::SIGINT as i32),
            _ = self.quit.recv() => SignalEvent::Terminate(Signal::SIGQUIT as i32),
            _ = self.tstp.recv() => SignalEvent::Suspend,
            _ = self.cont.recv() => SignalEvent::Continue,
        }
    }
}

/// Process signals on other platforms: the console's `Ctrl-C`/`Ctrl-Break`.
#[cfg(not(unix))]
pub struct Signals;

#[cfg(not(unix))]
impl Signals {
    pub(crate) fn new() -> io::Result<Self> {
        Ok(Self)
    }

    pub(crate) async fn recv(&mut self) -> SignalEvent {
        let _ = tokio::signal::ctrl_c().await;
        SignalEvent::Terminate(2)
    }
}

/// The signals as a stream, for [`forward_signals`].
pub fn signal_stream(signals: Signals) -> impl Stream<Item = SignalEvent> + Unpin {
    Box::pin(futures_util::stream::unfold(signals, |mut signals| async move {
        Some((signals.recv().await, signals))
    }))
}

/// The signal number when `event` ends the TUI.
const fn terminating_signal(event: SignalEvent) -> Option<i32> {
    match event {
        SignalEvent::Terminate(signal) => Some(signal),
        #[cfg(unix)]
        SignalEvent::Suspend | SignalEvent::Continue => None,
    }
}

/// Forward signals to the loop. A terminating signal first calls
/// `on_terminate` (which arms the watchdog), so the process ends even when
/// the loop is stuck and never takes the event.
pub async fn forward_signals<S>(mut events: S, tx: mpsc::Sender<SignalEvent>, on_terminate: impl Fn(i32) + Send)
where
    S: Stream<Item = SignalEvent> + Unpin,
{
    while let Some(event) = events.next().await {
        if let Some(signal) = terminating_signal(event) {
            on_terminate(signal);
        }
        if tx.send(event).await.is_err() {
            return;
        }
    }
}

/// Hooks of the loop into the real terminal; replaced in tests.
pub trait Host: Send {
    /// Leave TUI mode, stop the process until it is continued, re-enter
    /// (`Ctrl-Z`). `Ok(false)` when suspending is not possible here (no job
    /// control) and nothing was done.
    fn suspend(&mut self) -> io::Result<bool>;

    /// Where the terminal stands for this process; checked every tick. A
    /// hung-up terminal can leave the input stream silent instead of
    /// ending it.
    fn terminal(&mut self) -> TerminalState {
        TerminalState::Foreground
    }

    /// Raise `SIGTTIN` on the process, as reading the terminal from the
    /// background would. With its default action the process stops when a
    /// job-control shell owns its process group, and this returns once it
    /// is continued; in an orphaned group the kernel discards the signal
    /// and this returns at once.
    fn stop_for_terminal(&mut self) {}
}

/// The terminal as seen from this process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalState {
    /// Hung up or closed.
    Gone,
    /// The process group holds the terminal's foreground (or the
    /// foreground could not be read).
    Foreground,
    /// Another process group holds the foreground.
    Background,
}

/// The per-tick decision whether the terminal is still the TUI's (batch 3b
/// audit M3 and R2-M1). The kernel decides whether the process group is
/// orphaned: in the background the TUI raises `SIGTTIN` on itself
/// ([`Host::stop_for_terminal`]). A job-control shell that owns the group
/// sees the job stop, and continuing it sends `SIGCONT`, which the loop
/// reports through [`Liveness::continued`]. If the TUI is still in the
/// background after the raise, and no `SIGCONT` arrived since the previous
/// tick also found it there, the stop was discarded: the group is orphaned,
/// and the terminal is lost. One raise per tick, never in a loop; a TUI
/// continued in the background (`bg`) simply stops again on the next tick,
/// as a background job reading its terminal does. The loop never ticks
/// while the TUI is stopped by its own suspend (`Ctrl-Z`).
#[derive(Debug, Default)]
struct Liveness {
    /// The previous tick raised `SIGTTIN` and was still in the background
    /// afterwards, and no `SIGCONT` has arrived since.
    suspect: bool,
}

impl Liveness {
    /// Whether the terminal is still the TUI's.
    fn check(&mut self, host: &mut impl Host) -> bool {
        match host.terminal() {
            TerminalState::Gone => false,
            TerminalState::Foreground => {
                self.suspect = false;
                true
            }
            TerminalState::Background => {
                host.stop_for_terminal();
                if host.terminal() != TerminalState::Background {
                    // Stopped, then brought to the foreground (or gone,
                    // which the next tick sees).
                    self.suspect = false;
                    return true;
                }
                if self.suspect {
                    return false;
                }
                self.suspect = true;
                true
            }
        }
    }

    /// `SIGCONT` arrived: the stop was not discarded.
    const fn continued(&mut self) {
        self.suspect = false;
    }
}

/// The exit status when the terminal is gone: as for `SIGHUP` (129).
const HANGUP: ExitStatus = ExitStatus::Signal(1);

/// The channels and sources the loop selects over.
pub struct Sources {
    pub(crate) input: mpsc::Receiver<Input>,
    pub(crate) interrupt: mpsc::Receiver<()>,
    pub(crate) messages: mpsc::Receiver<Message>,
    pub(crate) message_tx: mpsc::Sender<Message>,
    /// Signals forwarded by [`forward_signals`]; `None` in tests that do
    /// not send any.
    pub(crate) signals: Option<mpsc::Receiver<SignalEvent>>,
    /// Raised by the panic hook when any thread panics.
    pub(crate) panicked: Option<Arc<PanicSignal>>,
}

/// A panic signalled by the hook, or never.
async fn next_panic(panicked: Option<&PanicSignal>) {
    match panicked {
        Some(signal) => signal.raised().await,
        None => std::future::pending().await,
    }
}

/// The error that ends the TUI after a panic (exit code 1).
fn panic_error() -> io::Error {
    io::Error::other("a task of the terminal UI panicked")
}

/// Log the status messages not yet logged, in English (everything in the
/// status line also goes to the Logs screen; batch 3a UI review P2-2).
fn log_status(app: &mut App, catalog: &Catalog) {
    for Status { kind, parts } in app.status.take_unlogged() {
        let joiner = catalog.plain(Locale::En, &msg::common_detail_joiner());
        let text = parts
            .iter()
            .map(|m| catalog.plain(Locale::En, m))
            .collect::<Vec<_>>()
            .join(&joiner);
        match kind {
            StatusKind::Info => tracing::info!(target: "sd_tui::status", "{text}"),
            StatusKind::Warning => tracing::warn!(target: "sd_tui::status", "{text}"),
            StatusKind::Error => tracing::error!(target: "sd_tui::status", "{text}"),
        }
    }
}

/// What the loop does for a signal: end with `128 + signal`, suspend like
/// `Ctrl-Z` (Unix), or redraw everything after `SIGCONT`.
const fn signal_effect(signal: SignalEvent) -> Effect {
    match signal {
        SignalEvent::Terminate(n) => Effect::Quit(ExitStatus::Signal(n)),
        #[cfg(unix)]
        SignalEvent::Suspend => Effect::Suspend,
        #[cfg(unix)]
        SignalEvent::Continue => Effect::Clear,
    }
}

/// The next signal, or never when there is no signal source.
async fn next_signal(signals: &mut Option<mpsc::Receiver<SignalEvent>>) -> SignalEvent {
    match signals {
        Some(rx) => match rx.recv().await {
            Some(event) => event,
            None => std::future::pending().await,
        },
        None => std::future::pending().await,
    }
}

/// Run until the user quits, a signal arrives, the input ends or a task
/// panics.
pub async fn run<B: Backend, S: Source>(
    terminal: &mut Terminal<B>,
    host: &mut impl Host,
    app: &mut App,
    catalog: &Catalog,
    source: Option<&S>,
    mut sources: Sources,
) -> io::Result<ExitStatus>
where
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let mut tasks = JoinSet::new();
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut ticks: u32 = 0;
    let mut service_pending = false;
    if let Some(source) = source {
        spawn_service(&mut tasks, source, &sources.message_tx);
        service_pending = true;
        spawn_status(&mut tasks, app, source, &sources.message_tx);
    }
    let mut dirty = true;
    let mut last_frame: Option<Instant> = None;
    let mut log_generation = app.logs.buffer.generation();
    let panicked = sources.panicked.clone();
    let mut liveness = Liveness::default();

    let status = loop {
        log_status(app, catalog);
        if dirty {
            let due = last_frame.map_or_else(Instant::now, |t| t + FRAME);
            if due <= Instant::now() {
                terminal
                    .draw(|frame| widgets::render(app, catalog, frame))
                    .map_err(io::Error::other)?;
                last_frame = Some(Instant::now());
                dirty = false;
            }
        }
        let next_frame = last_frame.map_or_else(Instant::now, |t| t + FRAME);
        let effect = tokio::select! {
            biased;
            _ = sources.interrupt.recv() => Effect::Quit(ExitStatus::Interrupted),
            () = next_panic(panicked.as_deref()) => return Err(panic_error()),
            Some(joined) = tasks.join_next(), if !tasks.is_empty() => match joined {
                Err(e) if e.is_panic() => return Err(panic_error()),
                _ => Effect::None,
            },
            signal = next_signal(&mut sources.signals) => {
                #[cfg(unix)]
                if signal == SignalEvent::Continue {
                    liveness.continued();
                }
                signal_effect(signal)
            }
            input = sources.input.recv() => match input {
                Some(Input::Event(Event::Key(key))) => app.handle_key(key, catalog),
                Some(Input::Event(Event::Paste(text))) => app.handle_paste(&text),
                // Drawn in this turn of the loop (batch 3a UI review R2-P2-7).
                Some(Input::Event(Event::Resize(_, _))) => {
                    last_frame = None;
                    Effect::Redraw
                }
                Some(Input::Event(_)) => Effect::None,
                Some(Input::Closed(err)) => {
                    if let Some(e) = err {
                        return Err(e);
                    }
                    Effect::Quit(HANGUP)
                }
                None => Effect::Quit(HANGUP),
            },
            message = sources.messages.recv() => message.map_or(Effect::None, |message| {
                if matches!(message, Message::Service(_)) {
                    service_pending = false;
                }
                app.handle_message(message)
            }),
            _ = tick.tick() => {
                ticks = ticks.wrapping_add(1);
                if liveness.check(host) {
                    let due = !service_pending && ticks.is_multiple_of(SERVICE_REFRESH_TICKS);
                    if let Some(source) = source.filter(|_| due) {
                        spawn_service(&mut tasks, source, &sources.message_tx);
                        service_pending = true;
                    }
                    let generation = app.logs.buffer.generation();
                    if generation != log_generation && app.screen == Screen::Logs {
                        log_generation = generation;
                        Effect::Redraw
                    } else {
                        Effect::None
                    }
                } else {
                    Effect::Quit(HANGUP)
                }
            }
            () = tokio::time::sleep_until(next_frame), if dirty => Effect::None,
        };
        match effect {
            Effect::None => {}
            Effect::Redraw => dirty = true,
            Effect::Clear => {
                full_redraw(terminal)?;
                dirty = true;
                last_frame = None;
            }
            Effect::Refresh => {
                if let Some(source) = source {
                    spawn_service(&mut tasks, source, &sources.message_tx);
                    service_pending = true;
                    spawn_status(&mut tasks, app, source, &sources.message_tx);
                }
                dirty = true;
            }
            Effect::Suspend => {
                if host.suspend()? {
                    full_redraw(terminal)?;
                    last_frame = None;
                } else {
                    app.push_status(
                        StatusKind::Warning,
                        vec![msg::common_suspend_unavailable(
                            &SafeText::new(keys::SUSPEND),
                            &SafeText::new(keys::QUIT),
                        )],
                    );
                }
                dirty = true;
            }
            Effect::Quit(status) => break status,
        }
    };
    log_status(app, catalog);
    // Cancel everything still running before the terminal is restored.
    tasks.abort_all();
    Ok(status)
}

/// Clear the screen and forget what was drawn, so the next frame paints
/// every cell. Not `Terminal::clear`, which queries the cursor position from
/// the terminal and so races with the input task for the reply.
fn full_redraw<B: Backend>(terminal: &mut Terminal<B>) -> io::Result<()>
where
    B::Error: std::error::Error + Send + Sync + 'static,
{
    terminal
        .backend_mut()
        .clear_region(ClearType::All)
        .map_err(io::Error::other)?;
    // Each swap resets the buffer it leaves; two swaps reset both.
    terminal.swap_buffers();
    terminal.swap_buffers();
    Ok(())
}

fn spawn_service<S: Source>(tasks: &mut JoinSet<()>, source: &S, tx: &mpsc::Sender<Message>) {
    let source = source.clone();
    let tx = tx.clone();
    tasks.spawn(async move {
        let result = source.service().await;
        let _ = tx.send(Message::Service(result)).await;
    });
}

/// Fetch the capabilities and, when the poll gate allows it, the dashboard.
fn spawn_status<S: Source>(tasks: &mut JoinSet<()>, app: &mut App, source: &S, tx: &mpsc::Sender<Message>) {
    let caps_source = source.clone();
    let caps_tx = tx.clone();
    tasks.spawn(async move {
        let caps = caps_source.capabilities().await;
        let _ = caps_tx.send(Message::Capabilities(caps)).await;
    });
    if app.status_screen.gate.is_some() {
        return;
    }
    if !matches!(app.status_screen.dashboard, Load::Loaded(_)) {
        app.status_screen.dashboard = Load::Loading;
    }
    let source = source.clone();
    let tx = tx.clone();
    tasks.spawn(async move {
        let result = source.dashboard().await.map(Box::new);
        let _ = tx.send(Message::Dashboard(result)).await;
    });
}

#[cfg(test)]
pub mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use prx_sd_sdk::{Capabilities, Dashboard, Privilege, SdkError, ServiceState};
    use ratatui::backend::TestBackend;

    use super::*;
    use crate::app::ServiceView;
    use crate::app::tests::{fixture, sublime};
    use crate::i18n::Locale;
    use crate::owner::{Gate, poll_gate};

    struct NoHost(usize);

    impl Host for NoHost {
        fn suspend(&mut self) -> io::Result<bool> {
            self.0 += 1;
            Ok(true)
        }
    }

    /// A terminal without job control.
    struct NoJobControl;

    impl Host for NoJobControl {
        fn suspend(&mut self) -> io::Result<bool> {
            Ok(false)
        }
    }

    /// A terminal that is gone after `alive` ticks.
    struct DyingTerminal {
        alive: usize,
    }

    impl Host for DyingTerminal {
        fn suspend(&mut self) -> io::Result<bool> {
            Ok(false)
        }

        fn terminal(&mut self) -> TerminalState {
            self.alive = self.alive.saturating_sub(1);
            if self.alive > 0 {
                TerminalState::Foreground
            } else {
                TerminalState::Gone
            }
        }
    }

    /// A TUI in the background of its terminal. `owned`: a job-control
    /// shell owns the group, so `SIGTTIN` stops the process and the shell
    /// continues it, in the foreground (`fg`) when `fg` is set, else in
    /// the background (`bg`), which also sends `SIGCONT`. Otherwise the
    /// group is orphaned and the kernel discards the stop.
    struct Background {
        owned: bool,
        fg: bool,
        foreground: bool,
        stops: usize,
        cont: Option<mpsc::Sender<SignalEvent>>,
    }

    impl Background {
        fn new(owned: bool, fg: bool, cont: Option<mpsc::Sender<SignalEvent>>) -> Self {
            Self {
                owned,
                fg,
                foreground: false,
                stops: 0,
                cont,
            }
        }
    }

    impl Host for Background {
        fn suspend(&mut self) -> io::Result<bool> {
            Ok(false)
        }

        fn terminal(&mut self) -> TerminalState {
            if self.foreground {
                TerminalState::Foreground
            } else {
                TerminalState::Background
            }
        }

        fn stop_for_terminal(&mut self) {
            self.stops += 1;
            if self.owned {
                self.foreground = self.fg;
                #[cfg(unix)]
                if let Some(tx) = &self.cont {
                    tx.try_send(SignalEvent::Continue).unwrap();
                }
            }
        }
    }

    /// The orphan decision (batch 3b audit R2-M1): in the background the
    /// loop raises `SIGTTIN` on the TUI every tick. In an orphaned group
    /// the stop is discarded, no `SIGCONT` follows, and the second such tick
    /// ends the TUI with 129. A job of a live shell stops instead: brought
    /// to the foreground it carries on; continued in the background it
    /// stops again on every tick and never exits. A foreground TUI never
    /// raises anything.
    #[tokio::test]
    async fn background_tui_stops_or_exits_when_orphaned() {
        let catalog = Catalog::new();
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        let mut app = fixture(Locale::En, sublime());
        // Orphaned: exits 129 after two ticks, having raised SIGTTIN twice.
        let (sources, _ch) = make_sources(4);
        let mut host = Background::new(false, false, None);
        let status = tokio::time::timeout(
            Duration::from_secs(5),
            run(&mut terminal, &mut host, &mut app, &catalog, NONE, sources),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(status.code(), 129);
        assert_eq!(host.stops, 2);
        // A live shell's job, continued in the background each time: it
        // stops on every tick and keeps running until it is quit.
        #[cfg(unix)]
        {
            let (mut sources, ch) = make_sources(4);
            let (signal_tx, signal_rx) = mpsc::channel(64);
            sources.signals = Some(signal_rx);
            let mut host = Background::new(true, false, Some(signal_tx));
            let quit = ch.input.clone();
            tokio::spawn(async move {
                tokio::time::sleep(TICK * 6).await;
                let q = crossterm::event::KeyEvent::new(KeyCode::Char('q'), crossterm::event::KeyModifiers::NONE);
                let _ = quit.send(Input::Event(Event::Key(q))).await;
            });
            let status = tokio::time::timeout(
                Duration::from_secs(5),
                run(&mut terminal, &mut host, &mut app, &catalog, NONE, sources),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(status, ExitStatus::Quit);
            assert!(host.stops >= 4, "{}", host.stops);
            drop(ch);
        }
        // Brought to the foreground by `fg`: one stop, then nothing more.
        let (sources, ch) = make_sources(4);
        let mut host = Background::new(true, true, None);
        let quit = ch.input.clone();
        tokio::spawn(async move {
            tokio::time::sleep(TICK * 4).await;
            let q = crossterm::event::KeyEvent::new(KeyCode::Char('q'), crossterm::event::KeyModifiers::NONE);
            let _ = quit.send(Input::Event(Event::Key(q))).await;
        });
        let status = run(&mut terminal, &mut host, &mut app, &catalog, NONE, sources)
            .await
            .unwrap();
        assert_eq!(status, ExitStatus::Quit);
        assert_eq!(host.stops, 1);
        drop(ch);
    }

    /// A source with call counters.
    #[derive(Clone, Default)]
    pub struct FakeSource {
        pub service: Arc<AtomicUsize>,
        pub dashboard: Arc<AtomicUsize>,
        pub capabilities: Arc<AtomicUsize>,
        pub panic_in_service: bool,
    }

    fn boom() {
        panic!("background task panicked on purpose");
    }

    impl Source for FakeSource {
        fn service(&self) -> impl Future<Output = Result<ServiceView, SdkError>> + Send {
            let this = self.clone();
            async move {
                this.service.fetch_add(1, Ordering::SeqCst);
                if this.panic_in_service {
                    boom();
                }
                Ok(ServiceView::Known(ServiceState::NotDetected))
            }
        }

        fn dashboard(&self) -> impl Future<Output = Result<Dashboard, SdkError>> + Send {
            self.dashboard.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Ok(*crate::screens::status::tests::dashboard("", "")))
        }

        fn capabilities(&self) -> impl Future<Output = Capabilities> + Send {
            self.capabilities.fetch_add(1, Ordering::SeqCst);
            std::future::ready(
                serde_json::from_value(serde_json::json!({
                    "privilege": {"type": "root"},
                    "data_dir_writable": true,
                    "quarantine_readable": true,
                    "hosts_file_writable": true
                }))
                .unwrap(),
            )
        }
    }

    const NONE: Option<&FakeSource> = None;

    /// Without job control, `Ctrl-Z` leaves the TUI running and shows the
    /// note; the loop continues and quits normally.
    #[tokio::test]
    async fn suspend_without_job_control_shows_note_and_continues() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::En, sublime());
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        let (sources, ch) = make_sources(8);
        ch.input
            .try_send(Input::Event(Event::Key(KeyEvent::new(
                KeyCode::Char('z'),
                KeyModifiers::CONTROL,
            ))))
            .unwrap();
        ch.input.try_send(key('2')).unwrap();
        ch.input.try_send(key('q')).unwrap();
        let status = run(&mut terminal, &mut NoJobControl, &mut app, &catalog, NONE, sources)
            .await
            .unwrap();
        assert_eq!(status, ExitStatus::Quit);
        assert_eq!(app.screen, crate::screen::Screen::Scan);
        if cfg!(unix) {
            let note = app.current_status().unwrap();
            assert_eq!(note.kind, StatusKind::Warning);
            let text = catalog.plain(Locale::En, note.parts.first().unwrap());
            assert!(text.contains("Ctrl-Z") && text.contains("job control"), "{text}");
        }
    }

    pub struct Channels {
        pub input: mpsc::Sender<Input>,
        pub interrupt: mpsc::Sender<()>,
        pub messages: mpsc::Sender<Message>,
    }

    pub fn make_sources(capacity: usize) -> (Sources, Channels) {
        let (input_tx, input) = mpsc::channel(capacity);
        let (interrupt_tx, interrupt) = mpsc::channel(1);
        let (message_tx, messages) = mpsc::channel(capacity);
        (
            Sources {
                input,
                interrupt,
                messages,
                message_tx: message_tx.clone(),
                signals: None,
                panicked: None,
            },
            Channels {
                input: input_tx,
                interrupt: interrupt_tx,
                messages: message_tx,
            },
        )
    }

    fn key(c: char) -> Input {
        Input::Event(Event::Key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE)))
    }

    #[tokio::test]
    async fn ctrl_c_preempts_queued_work_when_ui_is_busy() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::En, sublime());
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        let (sources, ch) = make_sources(10_000);
        // A flood of queued input and results, then Ctrl-C.
        for _ in 0..5_000 {
            ch.input.try_send(key(']')).unwrap();
            ch.messages
                .try_send(Message::Service(Ok(ServiceView::Known(ServiceState::NotDetected))))
                .unwrap();
        }
        ch.interrupt.try_send(()).unwrap();
        let status = tokio::time::timeout(
            Duration::from_secs(5),
            run(&mut terminal, &mut NoHost(0), &mut app, &catalog, NONE, sources),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(status, ExitStatus::Interrupted);
        // Ctrl-C was handled before the queued keys.
        assert_eq!(app.screen, crate::screen::Screen::Status);
    }

    #[tokio::test]
    async fn ctrl_c_from_the_terminal_reaches_the_interrupt_channel() {
        let (input_tx, mut input_rx) = mpsc::channel(8);
        let (interrupt_tx, mut interrupt_rx) = mpsc::channel(1);
        let armed = Arc::new(AtomicUsize::new(0));
        let armed2 = Arc::clone(&armed);
        let events = futures_util::stream::iter(vec![
            Ok(Event::Key(KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE))),
            Ok(Event::Key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL))),
        ]);
        read_input(events, input_tx, interrupt_tx, move || {
            armed2.fetch_add(1, Ordering::SeqCst);
        })
        .await;
        assert!(interrupt_rx.recv().await.is_some());
        assert_eq!(armed.load(Ordering::SeqCst), 1);
        assert!(matches!(input_rx.recv().await, Some(Input::Event(Event::Key(_)))));
        assert!(matches!(input_rx.recv().await, Some(Input::Closed(None))));
    }

    #[tokio::test]
    async fn loop_switches_screens_redraws_suspends_and_quits() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::En, sublime());
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        let (sources, ch) = make_sources(16);
        let mut host = NoHost(0);
        ch.input.try_send(key('2')).unwrap();
        ch.input
            .try_send(Input::Event(Event::Key(KeyEvent::new(
                KeyCode::Char('z'),
                KeyModifiers::CONTROL,
            ))))
            .unwrap();
        ch.input.try_send(Input::Event(Event::Resize(90, 20))).unwrap();
        ch.input.try_send(key('q')).unwrap();
        let status = run(&mut terminal, &mut host, &mut app, &catalog, NONE, sources)
            .await
            .unwrap();
        assert_eq!(status, ExitStatus::Quit);
        assert_eq!(app.screen, crate::screen::Screen::Scan);
        assert_eq!(host.0, usize::from(cfg!(unix)));
        drop(ch.messages);
    }

    /// The end of the terminal input, an input error, or a terminal that is
    /// gone ends the TUI instead of leaving it spinning (batch 3a audit
    /// R3-1): end of input and a dead terminal exit as `SIGHUP` (129), an
    /// input error as an error (1).
    #[tokio::test]
    async fn input_eof_or_hangup_ends_tui() {
        let catalog = Catalog::new();
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        let mut app = fixture(Locale::En, sublime());
        // End of input (the reader task sends Closed(None) and ends).
        let (sources, ch) = make_sources(4);
        ch.input.try_send(Input::Closed(None)).unwrap();
        let status = run(&mut terminal, &mut NoHost(0), &mut app, &catalog, NONE, sources)
            .await
            .unwrap();
        assert_eq!(status.code(), 129);
        // The reader is gone without a word.
        let (sources, ch) = make_sources(4);
        drop(ch.input);
        let status = run(&mut terminal, &mut NoHost(0), &mut app, &catalog, NONE, sources)
            .await
            .unwrap();
        assert_eq!(status.code(), 129);
        // An input error.
        let (sources, ch) = make_sources(4);
        ch.input.try_send(Input::Closed(Some(io::Error::other("EIO")))).unwrap();
        assert!(
            run(&mut terminal, &mut NoHost(0), &mut app, &catalog, NONE, sources)
                .await
                .is_err()
        );
        // A hung-up terminal whose input stays silent: the tick notices.
        let (sources, _ch) = make_sources(4);
        let status = tokio::time::timeout(
            Duration::from_secs(5),
            run(
                &mut terminal,
                &mut DyingTerminal { alive: 2 },
                &mut app,
                &catalog,
                NONE,
                sources,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(status.code(), 129);
    }

    /// A background task that panics ends the TUI with an error, which the
    /// caller turns into exit code 1; so does a panic signalled by the hook
    /// from any other thread (batch 3a audit P2-5).
    #[tokio::test]
    async fn panic_in_background_task_ends_tui_with_exit_1() {
        let catalog = Catalog::new();
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        let mut app = fixture(Locale::En, sublime());
        let source = FakeSource {
            panic_in_service: true,
            ..FakeSource::default()
        };
        let (sources, _ch) = make_sources(4);
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            run(
                &mut terminal,
                &mut NoHost(0),
                &mut app,
                &catalog,
                Some(&source),
                sources,
            ),
        )
        .await
        .unwrap();
        let err = result.unwrap_err();
        // `run` (lib.rs) maps an error of the loop to a failure: exit code 1.
        let exit = crate::final_status(Err(err), Ok(())).map_err(|e| crate::TuiError {
            kind: crate::TuiErrorKind::Failed,
            message: e.to_string(),
        });
        assert_eq!(exit.unwrap_err().exit_code(), 1);

        // The hook's signal (a panic in a thread the loop does not own).
        let signal = Arc::new(PanicSignal::default());
        let (mut sources, _ch) = make_sources(4);
        sources.panicked = Some(Arc::clone(&signal));
        let raiser = Arc::clone(&signal);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            raiser.raise();
        });
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            run(&mut terminal, &mut NoHost(0), &mut app, &catalog, NONE, sources),
        )
        .await
        .unwrap();
        assert!(result.is_err());
    }

    /// A resize is drawn in the same turn of the loop that received it
    /// (batch 3a UI review R2-P2-7), not after the frame interval.
    #[tokio::test]
    async fn resize_renders_in_the_same_turn() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::En, sublime());
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        let (sources, ch) = make_sources(32);
        let started = Instant::now();
        // Many resizes in a row, each drawn at once, then quit.
        for _ in 0..20 {
            ch.input.try_send(Input::Event(Event::Resize(80, 24))).unwrap();
        }
        ch.input.try_send(key('q')).unwrap();
        run(&mut terminal, &mut NoHost(0), &mut app, &catalog, NONE, sources)
            .await
            .unwrap();
        // Twenty frames at the 33 ms limit would take 660 ms.
        assert!(
            started.elapsed() < Duration::from_millis(300),
            "{:?}",
            started.elapsed()
        );
    }

    /// As root on a data directory another user owns, the Status screen
    /// never calls `Sdk::dashboard` (neither at start nor on refresh); it
    /// shows the service state and the reason (batch 3a audit round 3 gate).
    #[tokio::test]
    async fn status_screen_as_root_on_foreign_dir_does_not_poll_dashboard() {
        let catalog = Catalog::new();
        for (gate, expect_dashboard) in [(poll_gate(false, Some(0), Some(1000)), false), (None, true)] {
            let mut app = fixture(Locale::En, sublime());
            app.header.privilege = Privilege::Root;
            app.status_screen.gate = gate;
            let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
            let source = FakeSource::default();
            let (sources, ch) = make_sources(8);
            let caps = Arc::clone(&source.capabilities);
            let driver = async move {
                // Start-up fetch, then a refresh with `r`; wait for both.
                while caps.load(Ordering::SeqCst) < 1 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                ch.input.send(key('r')).await.unwrap();
                while caps.load(Ordering::SeqCst) < 2 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
                ch.input.send(key('q')).await.unwrap();
                ch
            };
            let mut host = NoHost(0);
            let (result, _ch) = tokio::time::timeout(Duration::from_secs(10), async {
                tokio::join!(
                    run(&mut terminal, &mut host, &mut app, &catalog, Some(&source), sources),
                    driver
                )
            })
            .await
            .unwrap();
            assert_eq!(result.unwrap(), ExitStatus::Quit);
            let calls = source.dashboard.load(Ordering::SeqCst);
            if expect_dashboard {
                assert_eq!(calls, 2);
                assert!(matches!(app.status_screen.dashboard, Load::Loaded(_)));
            } else {
                assert_eq!(calls, 0, "dashboard polled on a foreign directory");
                assert!(matches!(app.status_screen.dashboard, Load::NotLoaded));
                assert_eq!(app.status_screen.gate, Some(Gate::ForeignOwner { owner: 1000 }));
                let shown = crate::render_tests::render_text(&app, 100, 30);
                assert!(shown.contains("uid 1000"), "{shown}");
            }
            assert!(source.service.load(Ordering::SeqCst) >= 1);
        }
    }

    /// A terminating signal arms the watchdog before it is queued for the
    /// loop, so a stuck loop still ends; other signals do not arm it.
    #[tokio::test]
    async fn terminating_signals_arm_the_watchdog_before_reaching_the_loop() {
        let (tx, mut rx) = mpsc::channel(8);
        let armed = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let armed2 = Arc::clone(&armed);
        let sent = vec![
            #[cfg(unix)]
            SignalEvent::Suspend,
            #[cfg(unix)]
            SignalEvent::Continue,
            SignalEvent::Terminate(15),
            SignalEvent::Terminate(3),
        ];
        let events = futures_util::stream::iter(sent.clone());
        forward_signals(events, tx, move |signal| armed2.lock().push(signal)).await;
        assert_eq!(*armed.lock(), [15, 3]);
        let mut received = Vec::new();
        while let Some(event) = rx.recv().await {
            received.push(event);
        }
        assert_eq!(received, sent);
    }

    #[test]
    fn signal_effects() {
        #[cfg(unix)]
        assert_eq!(signal_effect(SignalEvent::Continue), Effect::Clear);
        assert_eq!(
            signal_effect(SignalEvent::Terminate(3)),
            Effect::Quit(ExitStatus::Signal(3))
        );
        #[cfg(unix)]
        assert_eq!(signal_effect(SignalEvent::Suspend), Effect::Suspend);
    }

    /// An external `SIGTSTP` suspends like `Ctrl-Z`, `SIGCONT` redraws, and
    /// `SIGQUIT` ends the loop with exit code 131.
    #[tokio::test]
    async fn signals_suspend_redraw_and_quit_the_loop() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::En, sublime());
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        let (mut sources, _ch) = make_sources(16);
        let (signal_tx, signal_rx) = mpsc::channel(8);
        sources.signals = Some(signal_rx);
        #[cfg(unix)]
        for event in [SignalEvent::Suspend, SignalEvent::Continue] {
            signal_tx.try_send(event).unwrap();
        }
        signal_tx.try_send(SignalEvent::Terminate(3)).unwrap();
        let mut host = NoHost(0);
        let status = tokio::time::timeout(
            Duration::from_secs(5),
            run(&mut terminal, &mut host, &mut app, &catalog, NONE, sources),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(status, ExitStatus::Signal(3));
        assert_eq!(status.code(), 131);
        assert_eq!(host.0, usize::from(cfg!(unix)));
    }
}
