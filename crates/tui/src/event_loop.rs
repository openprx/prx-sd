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
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use futures_util::{Stream, StreamExt};
use ratatui::Terminal;
use ratatui::backend::Backend;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior};

use crate::ExitStatus;
use crate::app::{App, Effect, Load, Message, ServiceView, Status, StatusKind};
use crate::i18n::{Catalog, Locale, msg};
use crate::inflight::{self, InFlightWrites};
use crate::keys;
use crate::requests::{Call, Request};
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
/// Longest wait for the owner of a service's other data directory (one
/// `lstat`, batch 4g TUI audit F1); past it the hint goes without `sudo`
/// until a later poll finds the owner.
const OWNER_LOOKUP_BOUND: Duration = Duration::from_millis(250);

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

/// Process signals of the TUI.
///
/// `SIGTERM`, `SIGHUP` (SSH disconnect), `SIGINT` (sent by `kill`; the terminal sends none in raw
/// mode) and `SIGQUIT` end it; `SIGTSTP` suspends it; `SIGCONT` redraws.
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
    /// ending it. Unix only: there is no foreground process group to lose
    /// elsewhere, and the console's end closes the input.
    #[cfg(unix)]
    fn terminal(&mut self) -> TerminalState {
        TerminalState::Foreground
    }

    /// Raise `SIGTTIN` on the process, as reading the terminal from the
    /// background would, and say whether it stopped the process. With its
    /// default action the process stops when a job-control shell owns its
    /// process group, and the raise returns once it is continued; in an
    /// orphaned group the kernel discards the signal and the raise returns
    /// at once. Without a terminal to lose there is nothing to raise, and
    /// nothing stopped.
    #[cfg(unix)]
    fn stop_for_terminal(&mut self) -> Raise {
        Raise::Discarded
    }
}

/// The longest a raise of `SIGTTIN` may take and still count as discarded
/// (batch 3b audit R3-F1). A discarded raise is one system call and returns
/// in microseconds; a raise that stopped the process returns only after a
/// shell, a user or another process continued it, which takes far longer.
/// A raise slowed past the bound by a busy scheduler counts as a stop:
/// that delays the orphan exit by a tick, never the other way round.
#[cfg(unix)]
pub const STOP_BOUND: Duration = Duration::from_millis(20);

/// What a raise of `SIGTTIN` did to the process.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Raise {
    /// The process was stopped and then continued: a job-control shell
    /// owns its process group.
    Stopped,
    /// The raise returned at once: the kernel discarded the stop, as it
    /// does in an orphaned process group (or `SIGTTIN` was ignored or
    /// blocked, or could not be raised).
    Discarded,
}

#[cfg(unix)]
impl Raise {
    /// The outcome of a raise that returned after `elapsed`.
    pub fn from_elapsed(elapsed: Duration) -> Self {
        if elapsed > STOP_BOUND {
            Self::Stopped
        } else {
            Self::Discarded
        }
    }
}

/// The terminal as seen from this process.
#[cfg(unix)]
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
/// audit M3, R2-M1 and R3-F1). The kernel decides whether the process group
/// is orphaned.
///
/// In the background the TUI raises `SIGTTIN` on itself
/// ([`Host::stop_for_terminal`]). A job-control shell that owns the group
/// sees the job stop, and the raise returns only once the job is continued
/// (`fg` or `bg`); in an orphaned group the kernel discards the stop and the
/// raise returns at once. The decision is taken from the raise itself
/// ([`Raise`]), not from the `SIGCONT` that continues the process: that
/// signal reaches the loop through the signal driver and a channel, and
/// after a stop longer than a tick the overdue tick can run first (a job
/// continued with `bg` twice used to exit 129). A `SIGCONT` that does
/// arrive ([`Liveness::continued`]) still clears the suspicion.
///
/// The TUI exits only after two consecutive ticks whose raise was
/// discarded, with no stop and no `SIGCONT` in between: one discarded raise
/// (the first tick after losing the foreground, before a shell could act)
/// never ends it. One raise per tick, never in a loop; a TUI continued in
/// the background simply stops again on the next tick, as a background job
/// reading its terminal does. The loop never ticks while the TUI is
/// stopped by its own suspend (`Ctrl-Z`). Unix only, as are job control
/// and process groups.
#[cfg(unix)]
#[derive(Debug, Default)]
struct Liveness {
    /// The previous tick found the TUI in the background, its raise was
    /// discarded, and neither a stop nor a `SIGCONT` has been seen since.
    suspect: bool,
}

#[cfg(unix)]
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
                let raise = host.stop_for_terminal();
                if host.terminal() != TerminalState::Background {
                    // Stopped, then brought to the foreground (or gone,
                    // which the next tick sees).
                    self.suspect = false;
                    return true;
                }
                match raise {
                    // Continued in the background (`bg`): a live job.
                    Raise::Stopped => {
                        self.suspect = false;
                        true
                    }
                    Raise::Discarded if self.suspect => false,
                    Raise::Discarded => {
                        self.suspect = true;
                        true
                    }
                }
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
    /// State-changing SDK calls in flight: the loop waits for them before it
    /// ends, and so does the watchdog.
    pub(crate) in_flight: Arc<InFlightWrites>,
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
/// Run until the user quits, a signal arrives, the input ends or a task
/// panics. On every way out, an error included, the jobs are asked to stop
/// and a state-changing call that is still running gets the time to return
/// before the tasks are dropped and the process can end (plan batch 4b:
/// nothing cuts such a call).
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
    let result = run_loop(terminal, host, app, catalog, source, &mut sources, &mut tasks).await;
    app.cancel_jobs();
    // The message receiver stays alive and is drained while waiting, so a
    // forwarder never fails a send and lets go of its mark early (audit
    // MF-R2-1).
    let deadline = tokio::time::Instant::now() + inflight::BOUND;
    while sources.in_flight.count() > 0 && tokio::time::Instant::now() < deadline {
        tokio::select! {
            _ = sources.messages.recv() => {}
            () = tokio::time::sleep(Duration::from_millis(10)) => {}
        }
    }
    if sources.in_flight.count() > 0 {
        tracing::warn!(
            running = sources.in_flight.count(),
            "ending with a state change still running"
        );
    }
    tasks.abort_all();
    result
}

async fn run_loop<B: Backend, S: Source>(
    terminal: &mut Terminal<B>,
    host: &mut impl Host,
    app: &mut App,
    catalog: &Catalog,
    source: Option<&S>,
    sources: &mut Sources,
    tasks: &mut JoinSet<()>,
) -> io::Result<ExitStatus>
where
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut ticks: u32 = 0;
    let mut service_pending = false;
    // One owner lookup in flight per loop; `owner_busy` stays set while its
    // thread is still in the file system, even past the bound.
    let mut owner_pending = false;
    let owner_busy = Arc::new(AtomicBool::new(false));
    if let Some(source) = source {
        spawn_service(tasks, source, &sources.message_tx);
        service_pending = true;
        spawn_status(tasks, app, source, &sources.message_tx);
    }
    let mut dirty = true;
    let mut last_frame: Option<Instant> = None;
    let mut log_generation = app.logs.buffer.generation();
    let panicked = sources.panicked.clone();
    #[cfg(unix)]
    let mut liveness = Liveness::default();

    // What the first screen asked for when it was set up.
    let first = app.take_requests();
    carry_out_all(first, app, source, tasks, sources);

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
                let probe_result = matches!(message, Message::Service(_) | Message::Dashboard(_));
                let service_before = matches!(message, Message::Service(_)).then(|| app.header.service.clone());
                match message {
                    Message::Service(_) => service_pending = false,
                    Message::ServiceDirOwner { .. } => owner_pending = false,
                    _ => {}
                }
                let effect = app.handle_message(message);
                // The health was read with the old service state; read it
                // again so its service part and the rest follow (batch 4g UI
                // review P1-1). The first answer needs no second read: the
                // dashboard was fetched at the same moment.
                if let Some(source) = source.filter(|_| reread_status(service_before.as_ref(), &app.header.service)) {
                    spawn_status(tasks, app, source, &sources.message_tx);
                }
                // After a probe result only, so a failed lookup is tried
                // again at the next poll, not in a loop.
                if probe_result
                    && !owner_pending
                    && let Some(dir) = app.owner_lookup_due()
                {
                    spawn_owner_lookup(tasks, dir, &owner_busy, &sources.message_tx);
                    owner_pending = true;
                }
                effect
            }),
            _ = tick.tick() => {
                ticks = ticks.wrapping_add(1);
                #[cfg(unix)]
                let live = liveness.check(host);
                #[cfg(not(unix))]
                let live = true;
                if live {
                    let due = !service_pending && ticks.is_multiple_of(SERVICE_REFRESH_TICKS);
                    if let Some(source) = source.filter(|_| due) {
                        spawn_service(tasks, source, &sources.message_tx);
                        service_pending = true;
                    }
                    let generation = app.logs.buffer.generation();
                    let logs_changed = generation != log_generation && app.screen == Screen::Logs;
                    if logs_changed {
                        log_generation = generation;
                    }
                    let clock = app.on_tick(std::time::Instant::now());
                    if logs_changed || clock == Effect::Redraw {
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
        // What the screens asked for while handling the event.
        let requests = app.take_requests();
        if !requests.is_empty() {
            dirty = true;
        }
        carry_out_all(requests, app, source, tasks, sources);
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
                    spawn_service(tasks, source, &sources.message_tx);
                    service_pending = true;
                    spawn_status(tasks, app, source, &sources.message_tx);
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
    Ok(status)
}

/// Clear the screen and draw every cell again ([`crate::terminal::clear_screen`]).
fn full_redraw<B: Backend>(terminal: &mut Terminal<B>) -> io::Result<()>
where
    B::Error: std::error::Error + Send + Sync + 'static,
{
    crate::terminal::clear_screen(terminal)
}

/// Carry out the requests of the screens; without a source (tests of the
/// loop alone) they are dropped.
fn carry_out_all<S: Source>(
    requests: Vec<Request>,
    app: &mut App,
    source: Option<&S>,
    tasks: &mut JoinSet<()>,
    sources: &Sources,
) {
    if let Some(source) = source {
        for request in requests {
            carry_out(request, app, source, tasks, sources);
        }
    }
}

/// Carry out a request of a screen: a scan job is started and its items are
/// forwarded to the loop; a call runs in a task of its own, and holds the
/// "in flight" mark while it changes state.
fn carry_out<S: Source>(request: Request, app: &mut App, source: &S, tasks: &mut JoinSet<()>, sources: &Sources) {
    match request {
        Request::StartScan(req) => match source.start_scan(req) {
            Ok(mut run) => {
                app.scan_started(run.cancel.clone());
                let tx = sources.message_tx.clone();
                tasks.spawn(async move {
                    while let Some(item) = run.items.recv().await {
                        if tx.send(Message::Scan(item)).await.is_err() {
                            return;
                        }
                    }
                });
            }
            Err(err) => {
                app.handle_message(Message::Scan(crate::requests::ScanItem::Ended(Err(err))));
            }
        },
        Request::StartUpdate(req) => {
            // A real update (not its check) changes the signatures: it is
            // in flight from its start until its stream ends.
            let guard = (!req.check_only).then(|| sources.in_flight.begin());
            match source.start_update(req) {
                Ok(mut run) => {
                    app.signatures_started(run.cancel.clone());
                    let tx = sources.message_tx.clone();
                    tasks.spawn(async move {
                        let _guard = guard;
                        // Reads the stream to its end even when nobody takes
                        // the items any more: the mark is held until the job
                        // really ended (audit MF-R2-1).
                        let mut open = true;
                        while let Some(item) = run.items.recv().await {
                            if open && tx.send(Message::Update(item)).await.is_err() {
                                open = false;
                            }
                        }
                    });
                }
                Err(err) => {
                    app.handle_message(Message::Update(crate::requests::UpdateItem::Ended(Err(err))));
                }
            }
        }
        Request::Call(call) => spawn_call(tasks, source, &sources.message_tx, &sources.in_flight, call),
    }
}

fn spawn_call<S: Source>(
    tasks: &mut JoinSet<()>,
    source: &S,
    tx: &mpsc::Sender<Message>,
    in_flight: &Arc<InFlightWrites>,
    call: Call,
) {
    // Registered before the task starts, so the loop cannot end between the
    // key and the call.
    let guard = call.changes_state().then(|| in_flight.begin());
    let source = source.clone();
    let tx = tx.clone();
    tasks.spawn(async move {
        let reply = source.call(call).await;
        let _ = tx.send(Message::Reply(reply)).await;
        drop(guard);
    });
}

fn spawn_service<S: Source>(tasks: &mut JoinSet<()>, source: &S, tx: &mpsc::Sender<Message>) {
    let source = source.clone();
    let tx = tx.clone();
    tasks.spawn(async move {
        let result = source.service().await;
        let _ = tx.send(Message::Service(result)).await;
    });
}

/// Whether a service answer calls for a new read of the health: the view
/// changed from an earlier answer (not from the first check, which ran
/// alongside the first read).
fn reread_status(before: Option<&ServiceView>, after: &ServiceView) -> bool {
    before.is_some_and(|before| *before != ServiceView::Checking && before != after)
}

/// Look up the owner of `dir` off the UI thread and send the result.
fn spawn_owner_lookup(tasks: &mut JoinSet<()>, dir: PathBuf, busy: &Arc<AtomicBool>, tx: &mpsc::Sender<Message>) {
    let busy = Arc::clone(busy);
    let tx = tx.clone();
    tasks.spawn(async move {
        let owner = bounded_owner_lookup(&dir, &busy, OWNER_LOOKUP_BOUND, crate::owner::path_owner).await;
        let _ = tx.send(Message::ServiceDirOwner { dir, owner }).await;
    });
}

/// Clears the in-flight mark when the lookup thread ends (or never starts).
struct InFlight(Arc<AtomicBool>);

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// `lookup(dir)` on a detached thread, waited for at most `bound`: `None`
/// past the bound, on failure, or while an earlier lookup is still in the
/// file system (`busy`), so a hung mount holds at most one thread and never
/// the UI or the process exit (batch 4g TUI audit F1).
async fn bounded_owner_lookup(
    dir: &Path,
    busy: &Arc<AtomicBool>,
    bound: Duration,
    lookup: fn(&Path) -> Option<u32>,
) -> Option<u32> {
    if busy.swap(true, Ordering::AcqRel) {
        return None;
    }
    let in_flight = InFlight(Arc::clone(busy));
    let dir = dir.to_path_buf();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let started = std::thread::Builder::new().name("sd-tui-owner".into()).spawn(move || {
        let result = lookup(&dir);
        // Clear the mark before the result is visible, so a caller that has
        // the answer never finds the mark still set; the guard also clears it
        // when `lookup` panics.
        drop(in_flight);
        let _ = tx.send(result);
    });
    if started.is_err() {
        return None;
    }
    tokio::time::timeout(bound, rx)
        .await
        .ok()
        .and_then(Result::ok)
        .flatten()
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
    #[cfg(unix)]
    struct DyingTerminal {
        alive: usize,
    }

    #[cfg(unix)]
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
    /// the background (`bg`). The `SIGCONT` of a `bg` is never delivered to
    /// the loop here: on a real terminal it can arrive after the next tick
    /// (batch 3b audit R3-F1), and the decision must not need it.
    /// Otherwise the group is orphaned and the kernel discards the stop.
    #[cfg(unix)]
    struct Background {
        owned: bool,
        fg: bool,
        foreground: bool,
        stops: usize,
    }

    #[cfg(unix)]
    impl Background {
        const fn new(owned: bool, fg: bool) -> Self {
            Self {
                owned,
                fg,
                foreground: false,
                stops: 0,
            }
        }
    }

    #[cfg(unix)]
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

        fn stop_for_terminal(&mut self) -> Raise {
            self.stops += 1;
            if self.owned {
                self.foreground = self.fg;
                Raise::Stopped
            } else {
                Raise::Discarded
            }
        }
    }

    /// The orphan decision (batch 3b audit R2-M1 and R3-F1): in the
    /// background the loop raises `SIGTTIN` on the TUI once per tick. In an
    /// orphaned group the stop is discarded, and the second such tick ends
    /// the TUI with 129. A job of a live shell stops instead: brought to the
    /// foreground it carries on; continued in the background (`bg`) it stops
    /// again on every tick and never exits, even though no `SIGCONT` ever
    /// reaches the loop. A foreground TUI never raises anything.
    #[cfg(unix)]
    #[tokio::test]
    async fn background_tui_stops_or_exits_when_orphaned() {
        let catalog = Catalog::new();
        let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
        let mut app = fixture(Locale::En, sublime());
        // Orphaned: exits 129 after two ticks, having raised SIGTTIN twice.
        let (sources, _ch) = make_sources(4);
        let mut host = Background::new(false, false);
        let status = tokio::time::timeout(
            Duration::from_secs(5),
            run(&mut terminal, &mut host, &mut app, &catalog, NONE, sources),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(status.code(), 129);
        assert_eq!(host.stops, 2);
        // A live shell's job, continued in the background each time and
        // never told so by a `SIGCONT` event: it stops on every tick and
        // keeps running until it is quit.
        let (sources, ch) = make_sources(4);
        let mut host = Background::new(true, false);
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
        // Brought to the foreground by `fg`: one stop, then nothing more.
        let (sources, ch) = make_sources(4);
        let mut host = Background::new(true, true);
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

    /// A background TUI whose raises have the outcomes given, in order.
    #[cfg(unix)]
    struct Scripted(std::collections::VecDeque<Raise>);

    #[cfg(unix)]
    impl Host for Scripted {
        fn suspend(&mut self) -> io::Result<bool> {
            Ok(false)
        }

        fn terminal(&mut self) -> TerminalState {
            TerminalState::Background
        }

        fn stop_for_terminal(&mut self) -> Raise {
            self.0.pop_front().unwrap()
        }
    }

    /// The exit needs two consecutive discarded raises with neither a stop
    /// nor a `SIGCONT` between them; a stop or a `SIGCONT` starts the count
    /// again (batch 3b audit R3-F1). The bound between a discarded raise
    /// and a stop is [`STOP_BOUND`], inclusive on the discarded side.
    #[cfg(unix)]
    #[test]
    fn orphan_exit_needs_two_discarded_raises_in_a_row() {
        use Raise::{Discarded as D, Stopped as S};
        // The ticks' outcomes until the first `false`, for each script.
        let run = |script: &[Raise], cont_after: Option<usize>| {
            let mut host = Scripted(script.iter().copied().collect());
            let mut liveness = Liveness::default();
            let mut alive = Vec::new();
            for i in 0..script.len() {
                let ok = liveness.check(&mut host);
                alive.push(ok);
                if !ok {
                    break;
                }
                if cont_after == Some(i) {
                    liveness.continued();
                }
            }
            alive
        };
        assert_eq!(run(&[D, D], None), [true, false]);
        assert_eq!(run(&[S, D, D], None), [true, true, false]);
        assert_eq!(run(&[D, S, D, S, D, S], None), [true; 6]);
        assert_eq!(run(&[S, S, S, S], None), [true; 4]);
        // A late `SIGCONT` between two discarded raises.
        assert_eq!(run(&[D, D, D], Some(0)), [true, true, false]);
        // The bound.
        assert_eq!(Raise::from_elapsed(Duration::ZERO), D);
        assert_eq!(Raise::from_elapsed(STOP_BOUND), D);
        assert_eq!(Raise::from_elapsed(STOP_BOUND + Duration::from_millis(1)), S);
        assert_eq!(Raise::from_elapsed(Duration::from_secs(3)), S);
    }

    /// The loop in the background of a terminal, raising `SIGTTIN` through
    /// the TUI's own [`crate::raise_terminal_stop`]; for the helper
    /// processes of [`bg_twice_keeps_a_live_job_and_an_orphan_exits`].
    #[cfg(unix)]
    struct RaisingBackground {
        raises: usize,
    }

    #[cfg(unix)]
    impl Host for RaisingBackground {
        fn suspend(&mut self) -> io::Result<bool> {
            Ok(false)
        }

        fn terminal(&mut self) -> TerminalState {
            TerminalState::Background
        }

        fn stop_for_terminal(&mut self) -> Raise {
            self.raises += 1;
            crate::raise_terminal_stop()
        }
    }

    /// Batch 3b audit R3-F1 with real processes and real signals.
    ///
    /// The event
    /// loop runs in a helper process whose terminal is in the background,
    /// and raises `SIGTTIN` with the TUI's own function.
    /// - A job of a live group (its own group, whose leader's parent, this
    ///   test, is in another group of the session) stops with `SIGTTIN`.
    ///   It is continued in the background three times (`bg`, a bare
    ///   `SIGCONT`), each time after more than a tick, so that the overdue
    ///   tick is ready the moment it runs again. It must stop again each
    ///   time and never exit.
    /// - In an orphaned group (the group's leader has exited) the raises are
    ///   discarded, and the loop exits 129 after exactly two of them.
    ///
    /// No `SIGCONT` event reaches the loop (`signals` is `None`): the
    /// decision rests on the raise alone.
    #[cfg(unix)]
    #[test]
    fn bg_twice_keeps_a_live_job_and_an_orphan_exits() {
        use std::os::unix::process::CommandExt;
        use std::path::Path;
        use std::process::{Command, Stdio};

        use nix::sys::signal::{Signal, kill};
        use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
        use nix::unistd::Pid;

        const ROLE: &str = "PRX_SD_TUI_BG_ROLE";
        const MARK: &str = "PRX_SD_TUI_BG_MARK";
        const NAME: &str = "event_loop::tests::bg_twice_keeps_a_live_job_and_an_orphan_exits";
        let helper = |role: &str, mark: &Path| {
            let input = std::fs::File::open(mark.parent().unwrap().join("input")).unwrap();
            let mut cmd = Command::new(std::env::current_exe().unwrap());
            cmd.args(["--exact", NAME, "--test-threads=1", "--quiet"])
                .env(ROLE, role)
                .env(MARK, mark)
                .stdin(input)
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            cmd
        };
        match std::env::var(ROLE).as_deref() {
            // The orphaned group's leader: starts the loop in its group, exits.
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
            // The loop; writes its exit code and the number of raises.
            Ok(role @ ("member" | "job")) => {
                let mark = std::env::var_os(MARK).unwrap();
                if role == "member" {
                    let leader = nix::unistd::getpgrp();
                    let deadline = std::time::Instant::now() + Duration::from_secs(5);
                    while nix::unistd::getppid() == leader && std::time::Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
                let runtime = tokio::runtime::Runtime::new().unwrap();
                let (code, raises) = runtime.block_on(async {
                    let catalog = Catalog::new();
                    let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
                    let mut app = fixture(Locale::En, sublime());
                    // The channels stay open: a closed input would end the
                    // loop with 129 too.
                    let (sources, _ch) = make_sources(4);
                    let mut host = RaisingBackground { raises: 0 };
                    let status = run(&mut terminal, &mut host, &mut app, &catalog, NONE, sources)
                        .await
                        .unwrap();
                    (status.code(), host.raises)
                });
                std::fs::write(mark, format!("{code} {raises}")).unwrap();
                return;
            }
            _ => {}
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("input"), b"").unwrap();

        // The live job.
        let job_mark = dir.path().join("job");
        let mut job = helper("job", &job_mark);
        job.process_group(0);
        #[expect(
            clippy::zombie_processes,
            reason = "reaped below with waitpid, which also reports its stops"
        )]
        let child = job.spawn().unwrap();
        let pid = Pid::from_raw(i32::try_from(child.id()).unwrap());
        let next_stop = || {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            loop {
                match waitpid(pid, Some(WaitPidFlag::WUNTRACED | WaitPidFlag::WNOHANG)).unwrap() {
                    WaitStatus::StillAlive => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "the job neither stopped nor exited"
                        );
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    WaitStatus::Stopped(_, signal) => return signal,
                    other => panic!(
                        "the job ended: {other:?}, {:?}",
                        std::fs::read_to_string(&job_mark).unwrap_or_default()
                    ),
                }
            }
        };
        for _ in 0..3 {
            assert_eq!(next_stop(), Signal::SIGTTIN);
            std::thread::sleep(TICK * 2);
            kill(pid, Signal::SIGCONT).unwrap();
        }
        // Stopped a fourth time: alive, and still one raise per tick.
        assert_eq!(next_stop(), Signal::SIGTTIN);
        kill(pid, Signal::SIGKILL).unwrap();
        assert!(matches!(
            waitpid(pid, None).unwrap(),
            WaitStatus::Signaled(_, Signal::SIGKILL, _)
        ));
        assert!(!job_mark.exists(), "{:?}", std::fs::read_to_string(&job_mark));

        // The orphaned group.
        let orphan_mark = dir.path().join("orphan");
        let mut leader = helper("leader", &orphan_mark);
        // Not a group leader, so that it can start a session of its own.
        assert!(leader.spawn().unwrap().wait().unwrap().success());
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut result = String::new();
        while result.is_empty() && std::time::Instant::now() < deadline {
            result = std::fs::read_to_string(&orphan_mark).unwrap_or_default();
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(result, "129 2", "an orphaned loop must exit 129 after two raises");
    }

    /// A source with call counters.
    #[derive(Clone, Default)]
    pub struct FakeSource {
        pub service: Arc<AtomicUsize>,
        pub dashboard: Arc<AtomicUsize>,
        pub capabilities: Arc<AtomicUsize>,
        pub panic_in_service: bool,
        /// `start_update` returns a stream of events for this long, then ends
        /// it (a real update does not stop because the TUI does).
        pub update_stream: Option<Duration>,
        /// The service view to report; not detected when `None`.
        pub view: Option<ServiceView>,
        /// The service call never answers (the test sends the answers).
        pub hold_service: bool,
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
                if this.hold_service {
                    std::future::pending::<()>().await;
                }
                Ok(this.view.unwrap_or(ServiceView::Known(ServiceState::NotDetected)))
            }
        }

        fn dashboard(&self) -> impl Future<Output = Result<Dashboard, SdkError>> + Send {
            self.dashboard.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Ok(*crate::screens::status::tests::dashboard("", "")))
        }

        fn start_scan(&self, _request: prx_sd_sdk::ScanRequest) -> Result<crate::requests::ScanRun, SdkError> {
            Err(SdkError::NotSupported {
                what: "scan",
                hint: String::new(),
            })
        }

        fn start_update(&self, _request: prx_sd_sdk::UpdateRequest) -> Result<crate::requests::UpdateRun, SdkError> {
            let Some(length) = self.update_stream else {
                return Err(SdkError::NotSupported {
                    what: "signature update",
                    hint: String::new(),
                });
            };
            let (tx, items) = mpsc::channel(4);
            tokio::spawn(async move {
                let end = tokio::time::Instant::now() + length;
                while tokio::time::Instant::now() < end {
                    let event = prx_sd_sdk::UpdateEvent::Extracting;
                    if tx.send(crate::requests::UpdateItem::Event(event)).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(30)).await;
                }
                let outcome = prx_sd_sdk::UpdateOutcome::UpToDate { commit: String::new() };
                let _ = tx.send(crate::requests::UpdateItem::Ended(Ok(outcome))).await;
            });
            Ok(crate::requests::UpdateRun {
                cancel: prx_sd_sdk::CancelToken::default(),
                items,
            })
        }

        fn call(&self, call: Call) -> impl Future<Output = crate::requests::Reply> + Send {
            // Every call fails with `Cancelled`.
            let err = SdkError::Cancelled;
            std::future::ready(match call {
                Call::QuarantineFinding(finding) => crate::requests::Reply::QuarantineFinding {
                    finding,
                    result: Err(err),
                },
                Call::QuarantineLoad => crate::requests::Reply::QuarantineLoaded(Err(err)),
                Call::QuarantineRestore { entry, target, options } => crate::requests::Reply::QuarantineRestored {
                    entry,
                    target,
                    options,
                    result: Err(err),
                },
                Call::QuarantineDelete(entry) => crate::requests::Reply::QuarantineDeleted {
                    entry,
                    result: Err(err),
                },
                Call::QuarantineDeleteAll => crate::requests::Reply::QuarantineDeletedAll(Err(err)),
                Call::EngineInfo => crate::requests::Reply::EngineInfoLoaded(Err(err)),
                Call::SettingsLoad => crate::requests::Reply::SettingsLoaded(Err(err)),
                Call::SaveSettings(_) => crate::requests::Reply::SettingsSaved(Err(err)),
                Call::AdblockLoad => crate::requests::Reply::AdblockLoaded {
                    status: Err(err),
                    log: Err(SdkError::Cancelled),
                },
                Call::AdblockEnable => crate::requests::Reply::AdblockEnabled(Err(err)),
                Call::AdblockDisable => crate::requests::Reply::AdblockDisabled(Err(err)),
                Call::AdblockSync => crate::requests::Reply::AdblockSynced(Err(err)),
                Call::AdblockCheck(input) => crate::requests::Reply::AdblockChecked {
                    input,
                    result: Err(err),
                },
            })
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

    /// Quitting does not cut a state-changing call that is still running
    /// (plan batch 4b): the loop waits for it, up to the second deadline.
    #[tokio::test]
    async fn quit_waits_for_a_state_change_in_flight() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::En, sublime());
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        let (sources, ch) = make_sources(8);
        let call = sources.in_flight.begin();
        ch.input.try_send(key('q')).unwrap();
        let mut host = NoHost(0);
        let ended = run(&mut terminal, &mut host, &mut app, &catalog, NONE, sources);
        tokio::pin!(ended);
        tokio::select! {
            _ = &mut ended => panic!("the loop ended with a state change in flight"),
            () = tokio::time::sleep(Duration::from_millis(400)) => {}
        }
        drop(call);
        let status = tokio::time::timeout(Duration::from_secs(5), ended)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status, ExitStatus::Quit);
    }

    /// A one-shot call of a screen runs in a task of its own and its reply
    /// reaches the app as a message; a call that changes state is counted as
    /// in flight until its reply is sent. A scan that cannot start ends its
    /// job with the error.
    #[tokio::test]
    async fn requests_of_the_screens_run_in_tasks_and_replies_come_back() {
        let source = FakeSource::default();
        let (mut sources, _ch) = make_sources(8);
        let mut tasks = JoinSet::new();
        let mut app = fixture(Locale::En, sublime());
        let finding = crate::screens::scan::tests::finding("/x", "T", "malicious");
        carry_out(
            Request::Call(Call::QuarantineFinding(Box::new(finding))),
            &mut app,
            &source,
            &mut tasks,
            &sources,
        );
        assert_eq!(sources.in_flight.count(), 1, "registered before the task runs");
        let message = tokio::time::timeout(Duration::from_secs(5), sources.messages.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            message,
            Message::Reply(crate::requests::Reply::QuarantineFinding { .. })
        ));
        while let Some(joined) = tasks.join_next().await {
            joined.unwrap();
        }
        assert_eq!(sources.in_flight.count(), 0);

        app.scan.target.set("/x");
        app.scan_start();
        for request in app.take_requests() {
            carry_out(request, &mut app, &source, &mut tasks, &sources);
        }
        assert!(matches!(app.scan.phase, crate::screens::scan::Phase::Failed(_)));
        assert_eq!(app.jobs, Vec::new());

        // A signature update that cannot start ends its job with the error,
        // and does not stay registered as a state change in flight.
        app.screen = crate::screen::Screen::Signatures;
        app.signatures_update_confirmed(false);
        for request in app.take_requests() {
            carry_out(request, &mut app, &source, &mut tasks, &sources);
        }
        assert!(matches!(
            app.signatures.update,
            crate::screens::signatures::Update::Failed(_)
        ));
        assert_eq!(app.jobs, Vec::new());
        assert_eq!(sources.in_flight.count(), 0);
    }

    /// Batch 4d: an ad-block sync is a state change in flight until its
    /// reply, which ends the job; the read that follows is not.
    #[tokio::test]
    async fn adblock_sync_is_in_flight_until_its_reply() {
        let source = FakeSource::default();
        let (mut sources, _ch) = make_sources(8);
        let mut tasks = JoinSet::new();
        let mut app = crate::screens::network::tests::app(true, crate::screens::network::tests::status(false, false));
        app.network_start(crate::screens::network::Change::Sync);
        for request in app.take_requests() {
            carry_out(request, &mut app, &source, &mut tasks, &sources);
        }
        assert_eq!(sources.in_flight.count(), 1, "registered before the task runs");
        assert_eq!(app.jobs.len(), 1);
        let message = tokio::time::timeout(Duration::from_secs(5), sources.messages.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            message,
            Message::Reply(crate::requests::Reply::AdblockSynced(Err(_)))
        ));
        while let Some(joined) = tasks.join_next().await {
            joined.unwrap();
        }
        assert_eq!(sources.in_flight.count(), 0);
        app.handle_message(message);
        assert_eq!(app.jobs, Vec::new());
        assert_eq!(app.network.busy, None);
        // The read after the sync does not hold quit back.
        for request in app.take_requests() {
            carry_out(request, &mut app, &source, &mut tasks, &sources);
        }
        assert_eq!(sources.in_flight.count(), 0);
        while let Some(joined) = tasks.join_next().await {
            joined.unwrap();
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
                in_flight: Arc::default(),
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
        #[cfg(unix)]
        {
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
    /// The owner lookup runs on a thread of its own and is waited for at
    /// most the bound; while that thread is still in the file system no
    /// second one starts; once it ends, lookups work again (batch 4g TUI
    /// audit F1).
    #[tokio::test]
    async fn owner_lookup_is_bounded_and_single_flight() {
        static FAST_CALLS: AtomicUsize = AtomicUsize::new(0);
        // The slow lookup stays in the file system until the test releases it,
        // so nothing here depends on wall-clock speed under CPU load. The cap
        // only keeps a failed test from leaking the thread.
        static RELEASE: AtomicBool = AtomicBool::new(false);
        let slow: fn(&Path) -> Option<u32> = |_| {
            let cap = std::time::Instant::now() + Duration::from_secs(30);
            while !RELEASE.load(Ordering::SeqCst) && std::time::Instant::now() < cap {
                std::thread::sleep(Duration::from_millis(5));
            }
            Some(0)
        };
        let fast: fn(&Path) -> Option<u32> = |_| {
            FAST_CALLS.fetch_add(1, Ordering::SeqCst);
            Some(7)
        };
        let busy = Arc::new(AtomicBool::new(false));
        let dir = Path::new("/srv/hung");
        let bound = Duration::from_millis(50);
        // Bounded: the call answers `None` at the bound while the lookup is
        // still blocked, so it cannot have waited for the lookup.
        assert_eq!(bounded_owner_lookup(dir, &busy, bound, slow).await, None);
        assert!(busy.load(Ordering::SeqCst), "the slow thread is still running");
        assert_eq!(bounded_owner_lookup(dir, &busy, bound, fast).await, None);
        assert_eq!(
            FAST_CALLS.load(Ordering::SeqCst),
            0,
            "second thread while one is in flight"
        );
        RELEASE.store(true, Ordering::SeqCst);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while busy.load(Ordering::SeqCst) {
            assert!(std::time::Instant::now() < deadline, "in-flight mark never cleared");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            bounded_owner_lookup(dir, &busy, Duration::from_secs(5), fast).await,
            Some(7)
        );
        assert_eq!(FAST_CALLS.load(Ordering::SeqCst), 1);
        assert!(!busy.load(Ordering::SeqCst));
    }

    /// The loop looks up the owner of the service's other data directory
    /// itself and hands it to the app as a message.
    #[cfg(unix)]
    #[tokio::test]
    async fn service_dir_owner_arrives_from_the_loop() {
        use std::os::unix::fs::MetadataExt;
        let catalog = Catalog::new();
        let dir = tempfile::tempdir().unwrap();
        let mut p = crate::app::tests::proof(false, 1, "blocking", None);
        p.data_dir = prx_sd_sdk::SdkPath::from(dir.path());
        let source = FakeSource {
            view: Some(ServiceView::Verified(p)),
            ..FakeSource::default()
        };
        let mut app = fixture(Locale::En, sublime());
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        let (sources, ch) = make_sources(8);
        let calls = Arc::clone(&source.service);
        let driver = async move {
            while calls.load(Ordering::SeqCst) < 1 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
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
        let own = std::fs::symlink_metadata(dir.path()).unwrap().uid();
        assert_eq!(app.status_screen.owner_of(dir.path()), Some(own));
        assert_eq!(app.owner_lookup_due(), None);
    }
    /// A service answer that changes the view reads the health again; the
    /// first answer (after `Checking`), an unchanged answer and other
    /// messages do not (batch 4g UI review P1-1).
    #[test]
    fn reread_status_only_when_the_view_changes() {
        let detect = crate::app::tests::verified(true, 1, "detect_only", Some("no_auth_source"));
        let stalled = ServiceView::Untrusted {
            reason: prx_sd_sdk::ServiceProofFailure::Timeout,
            pid: Some(3),
        };
        assert!(reread_status(Some(&detect), &stalled));
        assert!(reread_status(Some(&stalled), &detect));
        assert!(!reread_status(Some(&detect), &detect));
        assert!(!reread_status(Some(&ServiceView::Checking), &detect));
        assert!(!reread_status(None, &detect));
    }

    /// Wait until `counter` reaches `n`, failing after 5 s.
    async fn wait_for_count(counter: &AtomicUsize, n: usize) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while counter.load(Ordering::SeqCst) < n {
            assert!(Instant::now() < deadline, "count {n} never reached");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// In the loop, a service answer that changes the view fetches the
    /// dashboard again without `r`.
    #[tokio::test]
    async fn service_change_rereads_the_dashboard() {
        let catalog = Catalog::new();
        let source = FakeSource {
            hold_service: true,
            ..FakeSource::default()
        };
        let mut app = fixture(Locale::En, sublime());
        app.header.service = ServiceView::Checking;
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        let (sources, ch) = make_sources(8);
        let dashboards = Arc::clone(&source.dashboard);
        let driver = async move {
            wait_for_count(&dashboards, 1).await;
            let detect = crate::app::tests::verified(true, 1, "detect_only", Some("no_auth_source"));
            let stalled = ServiceView::Untrusted {
                reason: prx_sd_sdk::ServiceProofFailure::Timeout,
                pid: Some(3),
            };
            ch.messages.send(Message::Service(Ok(detect.clone()))).await.unwrap();
            ch.messages.send(Message::Service(Ok(stalled))).await.unwrap();
            wait_for_count(&dashboards, 2).await;
            ch.messages.send(Message::Service(Ok(detect))).await.unwrap();
            wait_for_count(&dashboards, 3).await;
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
        assert!(matches!(app.status_screen.dashboard, Load::Loaded(_)));
    }

    /// Audit MF-3: a terminal read error ends the loop with an error, but
    /// not before a state-changing call in flight has returned.
    #[tokio::test]
    async fn input_error_waits_for_a_state_change_in_flight() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::En, sublime());
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        let (sources, ch) = make_sources(8);
        let call = sources.in_flight.begin();
        ch.input
            .try_send(Input::Closed(Some(io::Error::from_raw_os_error(5))))
            .unwrap();
        let mut host = NoHost(0);
        let ended = run(&mut terminal, &mut host, &mut app, &catalog, NONE, sources);
        tokio::pin!(ended);
        tokio::select! {
            _ = &mut ended => panic!("the loop ended on an input error with a state change in flight"),
            () = tokio::time::sleep(Duration::from_millis(400)) => {}
        }
        drop(call);
        let result = tokio::time::timeout(Duration::from_secs(5), ended).await.unwrap();
        assert!(result.is_err());
    }

    /// Audit MF-3: the same when a background task panics.
    #[tokio::test]
    async fn task_panic_waits_for_a_state_change_in_flight() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::En, sublime());
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        let source = FakeSource {
            panic_in_service: true,
            ..FakeSource::default()
        };
        let (sources, _ch) = make_sources(8);
        let call = sources.in_flight.begin();
        let mut host = NoHost(0);
        let ended = run(&mut terminal, &mut host, &mut app, &catalog, Some(&source), sources);
        tokio::pin!(ended);
        tokio::select! {
            _ = &mut ended => panic!("the loop ended on a task panic with a state change in flight"),
            () = tokio::time::sleep(Duration::from_millis(400)) => {}
        }
        drop(call);
        let result = tokio::time::timeout(Duration::from_secs(5), ended).await.unwrap();
        assert!(result.is_err());
    }

    /// Audit MF-R2-1: an update stream that goes on after the loop was told
    /// to end keeps its in-flight mark until it really ends; `run` does not
    /// return before, and the loop's receiver is still read meanwhile.
    #[tokio::test]
    async fn update_stream_that_outlives_the_loop_keeps_the_mark_until_it_ends() {
        let catalog = Catalog::new();
        let mut app = fixture(Locale::En, sublime());
        app.screen = crate::screen::Screen::Signatures;
        let mut terminal = Terminal::new(TestBackend::new(100, 30)).unwrap();
        let source = FakeSource {
            update_stream: Some(Duration::from_millis(600)),
            ..FakeSource::default()
        };
        // A real update (not its check) is asked for before the loop starts.
        app.signatures_update_confirmed(false);
        let (sources, ch) = make_sources(2);
        let in_flight = Arc::clone(&sources.in_flight);
        ch.interrupt.try_send(()).unwrap();
        let started = std::time::Instant::now();
        let mut host = NoHost(0);
        let status = run(&mut terminal, &mut host, &mut app, &catalog, Some(&source), sources)
            .await
            .unwrap();
        assert_eq!(status, ExitStatus::Interrupted);
        assert!(
            started.elapsed() >= Duration::from_millis(500),
            "run returned after {:?}, before the update stream ended",
            started.elapsed()
        );
        assert_eq!(in_flight.count(), 0);
    }
}
