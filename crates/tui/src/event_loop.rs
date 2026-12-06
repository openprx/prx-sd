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

use std::io;
use std::time::Duration;

use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use futures_util::{Stream, StreamExt};
use prx_sd_sdk::Sdk;
use ratatui::Terminal;
use ratatui::backend::{Backend, ClearType};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior};

use crate::ExitStatus;
use crate::app::{App, Effect, Message, StatusKind};
use crate::i18n::Catalog;
use crate::i18n::msg;
use crate::keys;
use crate::sanitize::SafeText;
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
}

/// The channels and sources the loop selects over.
pub struct Sources {
    pub(crate) input: mpsc::Receiver<Input>,
    pub(crate) interrupt: mpsc::Receiver<()>,
    pub(crate) messages: mpsc::Receiver<Message>,
    pub(crate) message_tx: mpsc::Sender<Message>,
    /// Signals forwarded by [`forward_signals`]; `None` in tests that do
    /// not send any.
    pub(crate) signals: Option<mpsc::Receiver<SignalEvent>>,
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

/// Run until the user quits, a signal arrives or the input ends.
pub async fn run<B: Backend>(
    terminal: &mut Terminal<B>,
    host: &mut impl Host,
    app: &mut App,
    catalog: &Catalog,
    sdk: Option<&Sdk>,
    mut sources: Sources,
) -> io::Result<ExitStatus>
where
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let mut tasks = JoinSet::new();
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut ticks: u32 = 0;
    let mut service_pending = sdk
        .inspect(|sdk| spawn_service_status(&mut tasks, sdk, &sources.message_tx))
        .is_some();
    let mut dirty = true;
    let mut last_frame: Option<Instant> = None;

    let status = loop {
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
            signal = next_signal(&mut sources.signals) => signal_effect(signal),
            input = sources.input.recv() => match input {
                Some(Input::Event(Event::Key(key))) => app.handle_key(key),
                Some(Input::Event(Event::Resize(_, _))) => Effect::Redraw,
                Some(Input::Event(_)) => Effect::None,
                Some(Input::Closed(err)) => {
                    if let Some(e) = err {
                        return Err(e);
                    }
                    Effect::Quit(ExitStatus::Quit)
                }
                None => Effect::Quit(ExitStatus::Quit),
            },
            message = sources.messages.recv() => message.map_or(Effect::None, |message| {
                if matches!(message, Message::Service(_)) {
                    service_pending = false;
                }
                app.handle_message(message)
            }),
            _ = tick.tick() => {
                ticks = ticks.wrapping_add(1);
                let due = !service_pending && ticks.is_multiple_of(SERVICE_REFRESH_TICKS);
                if let Some(sdk) = sdk.filter(|_| due) {
                    spawn_service_status(&mut tasks, sdk, &sources.message_tx);
                    service_pending = true;
                }
                Effect::None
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

fn spawn_service_status(tasks: &mut JoinSet<()>, sdk: &Sdk, tx: &mpsc::Sender<Message>) {
    let sdk = sdk.clone();
    let tx = tx.clone();
    tasks.spawn(async move {
        let result = sdk.service_status().await.map(|s| s.state);
        let _ = tx.send(Message::Service(result)).await;
    });
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use prx_sd_sdk::ServiceState;
    use ratatui::backend::TestBackend;

    use super::*;
    use crate::app::tests::{fixture, sublime};
    use crate::i18n::Locale;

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
        let status = run(&mut terminal, &mut NoJobControl, &mut app, &catalog, None, sources)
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

    struct Channels {
        input: mpsc::Sender<Input>,
        interrupt: mpsc::Sender<()>,
        messages: mpsc::Sender<Message>,
    }

    fn make_sources(capacity: usize) -> (Sources, Channels) {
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
                .try_send(Message::Service(Ok(ServiceState::NotDetected)))
                .unwrap();
        }
        ch.interrupt.try_send(()).unwrap();
        let status = tokio::time::timeout(
            Duration::from_secs(5),
            run(&mut terminal, &mut NoHost(0), &mut app, &catalog, None, sources),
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
        let status = run(&mut terminal, &mut host, &mut app, &catalog, None, sources)
            .await
            .unwrap();
        assert_eq!(status, ExitStatus::Quit);
        assert_eq!(app.screen, crate::screen::Screen::Scan);
        assert_eq!(host.0, usize::from(cfg!(unix)));
        // Closed input ends the loop too.
        let (sources, ch) = make_sources(4);
        drop(ch.input);
        let status = run(&mut terminal, &mut host, &mut app, &catalog, None, sources)
            .await
            .unwrap();
        assert_eq!(status, ExitStatus::Quit);
        drop(ch.messages);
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
            run(&mut terminal, &mut host, &mut app, &catalog, None, sources),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(status, ExitStatus::Signal(3));
        assert_eq!(status.code(), 131);
        assert_eq!(host.0, usize::from(cfg!(unix)));
    }
}
