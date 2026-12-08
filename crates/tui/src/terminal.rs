//! Terminal lifecycle (plan 6.8).
//!
//! A guard that enters raw mode, the
//! alternate screen, hides the cursor and enables bracketed paste, and
//! restores all of it on drop, on error return and on panic.
//!
//! The panic hook is installed before the terminal is touched. It restores
//! the terminal first and then hands the panic to the previous hook, so the
//! message is printed on the normal screen, raises the panic signal for the
//! event loop and arms the watchdog. A watchdog thread restores the terminal
//! and ends the process if the main path has not finished restoring soon
//! after `Ctrl-C`, a terminating signal or a panic, so all of them work even
//! when the loop is stuck or its own restore blocks. Entering and restoring
//! are serialised behind one lock, and nothing re-enters once the watchdog
//! has fired.

use std::io::{self, Write};
use std::panic::PanicHookInfo;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use parking_lot::Mutex;

use crate::inflight::{self, InFlightWrites};
use crossterm::cursor::{Hide, Show};
use crossterm::event::{DisableBracketedPaste, EnableBracketedPaste};
use crossterm::execute;
use crossterm::terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode};

/// The terminal operations the guard performs; a trait so that tests can use
/// a recording fake instead of the real terminal.
pub trait TerminalOps: Send + Sync {
    fn enter(&self) -> io::Result<()>;
    fn restore(&self) -> io::Result<()>;
}

/// The real terminal on standard output, through crossterm.
#[derive(Debug, Clone, Copy, Default)]
pub struct Crossterm;

// The terminal guard is one of the two places that write to standard output
// directly (with `sgr`); everything else draws through `i18n::render`
// (batch 3b audit R2-M2). It writes only fixed control sequences.
#[expect(
    clippy::disallowed_methods,
    reason = "the terminal guard writes only fixed control sequences (alternate screen, cursor, paste mode) to standard output"
)]
impl TerminalOps for Crossterm {
    fn enter(&self) -> io::Result<()> {
        enable_raw_mode()?;
        execute!(io::stdout(), EnterAlternateScreen, Hide, EnableBracketedPaste)
    }

    /// Every step is attempted even when an earlier one fails; the first
    /// error is returned.
    fn restore(&self) -> io::Result<()> {
        let mut out = io::stdout();
        let steps = [
            execute!(out, DisableBracketedPaste),
            execute!(out, Show),
            execute!(out, LeaveAlternateScreen),
            disable_raw_mode(),
            out.flush(),
        ];
        steps.into_iter().collect()
    }
}

/// Whether standard output is a terminal. Reads only.
#[expect(
    clippy::disallowed_methods,
    reason = "the terminal guard queries standard output; nothing is written"
)]
pub fn stdout_is_terminal() -> bool {
    use std::io::IsTerminal;
    io::stdout().is_terminal()
}

/// Clear the screen and forget what was drawn, so the next frame paints
/// every cell. Not `Terminal::clear`, which queries the cursor position from
/// the terminal and so races with the input task for the reply.
#[expect(
    clippy::disallowed_methods,
    reason = "the terminal guard sends the fixed clear-screen sequence through the backend; no text is written"
)]
pub fn clear_screen<B: ratatui::backend::Backend>(terminal: &mut ratatui::Terminal<B>) -> io::Result<()>
where
    B::Error: std::error::Error + Send + Sync + 'static,
{
    terminal
        .backend_mut()
        .clear_region(ratatui::backend::ClearType::All)
        .map_err(io::Error::other)?;
    // Each swap resets the buffer it leaves; two swaps reset both.
    terminal.swap_buffers();
    terminal.swap_buffers();
    Ok(())
}

/// Whether the terminal on standard input can be taken over: its settings
/// can be read (raw mode starts from them). Reads only.
#[cfg(unix)]
pub fn usable() -> bool {
    nix::sys::termios::tcgetattr(io::stdin()).is_ok()
}

/// Whether the console can be taken over; checked when entering.
#[cfg(not(unix))]
pub const fn usable() -> bool {
    true
}

type Hook = Arc<dyn Fn(&PanicHookInfo<'_>) + Send + Sync + 'static>;

/// How long the watchdog waits for the terminal to be restored. A restore
/// can block (the stdout lock is held by a write stalled on a dead SSH
/// connection); the process ends regardless.
const RESTORE_BOUND: Duration = Duration::from_secs(1);

/// Raised by the panic hook when any thread panics while the TUI runs; the
/// event loop waits on it and ends the TUI with exit code 1 (plan 6.8).
#[derive(Debug, Default)]
pub struct PanicSignal {
    raised: AtomicBool,
    notify: tokio::sync::Notify,
}

impl PanicSignal {
    /// Record a panic and wake the loop.
    pub(crate) fn raise(&self) {
        self.raised.store(true, Ordering::SeqCst);
        self.notify.notify_one();
    }

    /// Whether a panic was recorded.
    pub(crate) fn is_raised(&self) -> bool {
        self.raised.load(Ordering::SeqCst)
    }

    /// Wait until a panic is recorded.
    pub(crate) async fn raised(&self) {
        while !self.is_raised() {
            self.notify.notified().await;
        }
    }
}

/// State shared by the guard, the panic hook and the watchdog.
struct Shared {
    ops: Arc<dyn TerminalOps>,
    /// Whether the terminal is in TUI mode. The lock serialises entering and
    /// restoring, so the terminal is restored exactly once and an enter can
    /// never land after a restore by another thread.
    active: Mutex<bool>,
    /// The watchdog has restored the terminal and is ending the process; the
    /// terminal is never entered again.
    fired: AtomicBool,
    /// The main path has finished restoring the terminal for good; the
    /// watchdog then does nothing.
    done: AtomicBool,
    /// State-changing SDK calls in flight: the watchdog waits for them (up
    /// to the second deadline) before it ends the process.
    in_flight: Arc<InFlightWrites>,
}

impl Shared {
    /// Restore if in TUI mode, under the lock.
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the terminal is restored while the lock is held"
    )]
    fn restore(&self) -> io::Result<()> {
        let mut active = self.active.lock();
        if *active {
            *active = false;
            self.ops.restore()
        } else {
            Ok(())
        }
    }
}

/// Owns the terminal while the TUI runs.
pub struct TerminalGuard {
    shared: Arc<Shared>,
    panicked: Arc<PanicSignal>,
    previous_hook: Hook,
}

impl TerminalGuard {
    /// Install the panic hook, then enter TUI mode. If entering fails, what
    /// was done is undone and the hook is removed.
    ///
    /// The hook restores the terminal (waiting at most [`RESTORE_BOUND`] for
    /// the lock), hands the panic to the previous hook, raises the panic
    /// signal for the loop and arms the watchdog with `on_panic`, so that a
    /// panic in any thread ends the process even if the loop never notices.
    pub(crate) fn enter(
        ops: Arc<dyn TerminalOps>,
        grace: Duration,
        on_panic: Arc<dyn Fn() + Send + Sync>,
    ) -> io::Result<Self> {
        let previous_hook: Hook = Arc::from(std::panic::take_hook());
        let shared = Arc::new(Shared {
            ops,
            active: Mutex::new(false),
            fired: AtomicBool::new(false),
            done: AtomicBool::new(false),
            in_flight: Arc::new(InFlightWrites::default()),
        });
        let panicked = Arc::new(PanicSignal::default());
        {
            let shared = Arc::clone(&shared);
            let panicked = Arc::clone(&panicked);
            let previous = Arc::clone(&previous_hook);
            std::panic::set_hook(Box::new(move |info| {
                if let Some(mut active) = shared.active.try_lock_for(RESTORE_BOUND)
                    && *active
                {
                    *active = false;
                    let _ = shared.ops.restore();
                }
                previous(info);
                panicked.raise();
                let on_panic = Arc::clone(&on_panic);
                Watchdog {
                    shared: Arc::clone(&shared),
                }
                .arm(grace, move || on_panic());
            }));
        }
        let guard = Self {
            shared,
            panicked,
            previous_hook,
        };
        guard.resume()?;
        Ok(guard)
    }

    /// Enter TUI mode again (after a suspend). Does nothing once the
    /// watchdog has fired: the process is ending and the terminal stays
    /// restored.
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the terminal is entered while the lock is held"
    )]
    pub(crate) fn resume(&self) -> io::Result<()> {
        let mut active = self.shared.active.lock();
        if self.shared.fired.load(Ordering::SeqCst) || *active {
            return Ok(());
        }
        if let Err(e) = self.shared.ops.enter() {
            let _ = self.shared.ops.restore();
            return Err(e);
        }
        *active = true;
        Ok(())
    }

    /// Leave TUI mode (before a suspend; job control is Unix only).
    #[cfg(unix)]
    pub(crate) fn suspend(&self) -> io::Result<()> {
        self.shared.restore()
    }

    /// Leave TUI mode for good and tell the watchdog that the main path has
    /// finished restoring.
    pub(crate) fn finish(&self) -> io::Result<()> {
        let result = self.shared.restore();
        self.shared.done.store(true, Ordering::SeqCst);
        result
    }

    /// A guard that is not in TUI mode and whose terminal operations do
    /// nothing, for tests of the code around it.
    #[cfg(test)]
    pub(crate) fn inert() -> Self {
        struct Inert;
        impl TerminalOps for Inert {
            fn enter(&self) -> io::Result<()> {
                Ok(())
            }
            fn restore(&self) -> io::Result<()> {
                Ok(())
            }
        }
        Self {
            shared: Arc::new(Shared {
                ops: Arc::new(Inert),
                active: Mutex::new(false),
                fired: AtomicBool::new(false),
                done: AtomicBool::new(true),
                in_flight: Arc::new(InFlightWrites::default()),
            }),
            panicked: Arc::new(PanicSignal::default()),
            previous_hook: Arc::new(|_| {}),
        }
    }

    /// The panic signal raised by the hook.
    pub(crate) fn panic_signal(&self) -> Arc<PanicSignal> {
        Arc::clone(&self.panicked)
    }

    /// The state-changing calls in flight, which the watchdog waits for.
    pub(crate) fn in_flight(&self) -> Arc<InFlightWrites> {
        Arc::clone(&self.shared.in_flight)
    }

    /// A handle for the watchdog.
    pub(crate) fn watchdog(&self) -> Watchdog {
        Watchdog {
            shared: Arc::clone(&self.shared),
        }
    }
}

/// Restores the terminal and runs an action if the main path has not
/// finished restoring in time after `Ctrl-C`, a terminating signal or a
/// panic.
#[derive(Clone)]
pub struct Watchdog {
    shared: Arc<Shared>,
}

impl Watchdog {
    /// Restore the terminal and run `on_expire` unless the main path has finished within `timeout`.
    ///
    /// `on_expire` runs on a thread of its own, independent of the async runtime. The decision
    /// rests on the "done" flag, not on whether the terminal is still in TUI mode, so a main-path
    /// restore that blocks does not stop the watchdog; `on_expire` runs after at most
    /// [`RESTORE_BOUND`] more, whether or not the restore completed.
    ///
    /// A state-changing SDK call in flight is never cut: after the restore
    /// the watchdog waits for such calls to return, up to
    /// [`inflight::BOUND`], and only then runs `on_expire` (plan batch 4b).
    pub(crate) fn arm(&self, timeout: Duration, on_expire: impl FnOnce() + Send + 'static) {
        self.arm_with(timeout, inflight::BOUND, on_expire);
    }

    /// [`Self::arm`] with the second deadline given.
    pub(crate) fn arm_with(
        &self,
        timeout: Duration,
        in_flight_bound: Duration,
        on_expire: impl FnOnce() + Send + 'static,
    ) {
        let shared = Arc::clone(&self.shared);
        let spawned = std::thread::Builder::new()
            .name("sd-tui-watchdog".into())
            .spawn(move || {
                std::thread::sleep(timeout);
                if shared.done.load(Ordering::SeqCst) {
                    return;
                }
                shared.fired.store(true, Ordering::SeqCst);
                let in_flight = Arc::clone(&shared.in_flight);
                restore_bounded(shared, RESTORE_BOUND);
                if !in_flight.wait_idle_blocking(in_flight_bound) {
                    tracing::warn!(running = in_flight.count(), "ending with a state change still running");
                }
                on_expire();
            });
        if let Err(e) = spawned {
            tracing::warn!(error = %e, "could not start the watchdog");
        }
    }
}

/// Restore the terminal on a thread of its own and wait at most `bound`.
fn restore_bounded(shared: Arc<Shared>, bound: Duration) {
    let (tx, rx) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("sd-tui-restore".into())
        .spawn(move || {
            let _ = shared.restore();
            let _ = tx.send(());
        });
    if spawned.is_ok() {
        let _ = rx.recv_timeout(bound);
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        if let Err(e) = self.finish() {
            tracing::warn!(error = %e, "terminal restore failed");
        }
        // Put the previous hook back. Not while unwinding: the hook functions
        // panic on a panicking thread, and the installed hook only forwards
        // to the previous one once the terminal is restored.
        if std::thread::panicking() {
            return;
        }
        drop(std::panic::take_hook());
        let previous = Arc::clone(&self.previous_hook);
        std::panic::set_hook(Box::new(move |info| previous(info)));
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;

    #[derive(Default)]
    struct Recorder {
        log: Mutex<Vec<&'static str>>,
        fail_enter: bool,
    }

    impl TerminalOps for Recorder {
        fn enter(&self) -> io::Result<()> {
            self.log.lock().push("enter");
            if self.fail_enter {
                Err(io::Error::other("no tty"))
            } else {
                Ok(())
            }
        }

        fn restore(&self) -> io::Result<()> {
            self.log.lock().push("restore");
            Ok(())
        }
    }

    /// The panic action of tests: nothing (the process must not exit).
    fn no_exit() -> Arc<dyn Fn() + Send + Sync> {
        Arc::new(|| {})
    }

    fn shared(ops: Arc<dyn TerminalOps>, active: bool) -> Arc<Shared> {
        Arc::new(Shared {
            ops,
            active: Mutex::new(active),
            fired: AtomicBool::new(false),
            done: AtomicBool::new(false),
            in_flight: Arc::new(InFlightWrites::default()),
        })
    }

    /// One test, because panic hooks are global to the process.
    #[test]
    fn guard_restores_on_drop_error_and_panic_before_previous_hook() {
        let rec = Arc::new(Recorder::default());
        let hook_log = Arc::clone(&rec);
        std::panic::set_hook(Box::new(move |_| hook_log.log.lock().push("previous hook")));
        let grace = Duration::from_secs(3600);

        // Normal drop.
        {
            let _guard = TerminalGuard::enter(rec.clone(), grace, no_exit()).unwrap();
        }
        assert_eq!(*rec.log.lock(), ["enter", "restore"]);
        rec.log.lock().clear();

        // Panic while the guard is alive: restore first, then the previous
        // hook, then the panic signal; the drop during unwinding does not
        // restore twice.
        let ops = rec.clone();
        let (tx, rx) = mpsc::channel();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let guard = TerminalGuard::enter(ops, grace, no_exit()).unwrap();
            tx.send(guard.panic_signal()).unwrap();
            std::panic::panic_any("boom");
        }));
        assert!(result.is_err());
        assert_eq!(*rec.log.lock(), ["enter", "restore", "previous hook"]);
        assert!(rx.recv().unwrap().is_raised());
        rec.log.lock().clear();

        // After the guard is gone the previous hook is in place again.
        let _ = std::panic::catch_unwind(|| std::panic::panic_any("later"));
        assert_eq!(*rec.log.lock(), ["previous hook"]);
        rec.log.lock().clear();

        // Suspend and resume (Ctrl-Z) restore and re-enter.
        #[cfg(unix)]
        {
            let guard = TerminalGuard::enter(rec.clone(), grace, no_exit()).unwrap();
            guard.suspend().unwrap();
            guard.suspend().unwrap();
            guard.resume().unwrap();
        }
        #[cfg(unix)]
        assert_eq!(*rec.log.lock(), ["enter", "restore", "enter", "restore"]);

        // Entering fails: undone, error returned, hook removed.
        let failing = Arc::new(Recorder {
            fail_enter: true,
            ..Recorder::default()
        });
        assert!(TerminalGuard::enter(failing.clone(), grace, no_exit()).is_err());
        assert_eq!(*failing.log.lock(), ["enter", "restore"]);
        rec.log.lock().clear();
        let _ = std::panic::catch_unwind(|| std::panic::panic_any("after failure"));
        assert_eq!(*rec.log.lock(), ["previous hook"]);

        drop(std::panic::take_hook());
    }

    #[test]
    fn watchdog_restores_and_fires_only_when_the_loop_hangs() {
        let rec = Arc::new(Recorder::default());
        let watchdog = Watchdog {
            shared: shared(rec.clone(), true),
        };
        let (tx, rx) = mpsc::channel();
        watchdog.arm(Duration::from_millis(10), move || tx.send(()).unwrap());
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(*rec.log.lock(), ["restore"]);

        // The main path finished restoring in time: nothing happens. 500 ms,
        // so that a test thread descheduled on a loaded machine still marks
        // the restore as done in time.
        let rec = Arc::new(Recorder::default());
        let watchdog = Watchdog {
            shared: shared(rec.clone(), true),
        };
        let (tx, rx) = mpsc::channel::<()>();
        watchdog.arm(Duration::from_millis(500), move || tx.send(()).unwrap());
        watchdog.shared.restore().unwrap();
        watchdog.shared.done.store(true, Ordering::SeqCst);
        assert!(rx.recv_timeout(Duration::from_millis(1500)).is_err());
        assert_eq!(*rec.log.lock(), ["restore"]);
    }

    /// The watchdog does not end the process while a state-changing call is
    /// in flight: it waits until the call returns, or until the second
    /// deadline passes (plan batch 4b, "watchdog against in-flight writes").
    #[test]
    fn watchdog_waits_for_in_flight_state_change() {
        let rec = Arc::new(Recorder::default());
        let watchdog = Watchdog {
            shared: shared(rec.clone(), true),
        };
        // A fake SDK call that blocks.
        let call = watchdog.shared.in_flight.begin();
        let (tx, rx) = mpsc::channel();
        watchdog.arm_with(Duration::from_millis(10), Duration::from_secs(30), move || {
            tx.send(()).unwrap();
        });
        // The terminal is restored, but the process is not ended.
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(*rec.log.lock(), ["restore"]);
        assert!(rx.try_recv().is_err(), "ended with a call in flight");
        // The call returns: the process may end.
        drop(call);
        rx.recv_timeout(Duration::from_secs(5)).unwrap();

        // A call that never returns holds the process only until the second
        // deadline.
        let watchdog = Watchdog {
            shared: shared(Arc::new(Recorder::default()), true),
        };
        let _stuck = watchdog.shared.in_flight.begin();
        let (tx, rx) = mpsc::channel();
        watchdog.arm_with(Duration::from_millis(10), Duration::from_millis(200), move || {
            tx.send(()).unwrap();
        });
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
    }

    /// A restore that blocks (stdout lock held by a stalled write) does not
    /// keep the watchdog from ending the process.
    #[test]
    fn watchdog_fires_even_when_restore_blocks() {
        struct Stuck;
        impl TerminalOps for Stuck {
            fn enter(&self) -> io::Result<()> {
                Ok(())
            }
            fn restore(&self) -> io::Result<()> {
                std::thread::sleep(Duration::from_secs(3600));
                Ok(())
            }
        }
        let watchdog = Watchdog {
            shared: shared(Arc::new(Stuck), true),
        };
        let (tx, rx) = mpsc::channel();
        watchdog.arm(Duration::from_millis(10), move || tx.send(()).unwrap());
        // A fixed deadline, independent of RESTORE_BOUND (1 s).
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
    }

    /// The main path's own restore blocks (it has already left TUI mode as
    /// far as the flag goes and holds the lock in a stalled write): the
    /// watchdog still fires, because it waits for "done", not for the
    /// active flag (batch 3a audit R2-4 a).
    #[test]
    fn watchdog_fires_when_main_restore_blocks() {
        struct Stuck;
        impl TerminalOps for Stuck {
            fn enter(&self) -> io::Result<()> {
                Ok(())
            }
            fn restore(&self) -> io::Result<()> {
                std::thread::sleep(Duration::from_secs(3600));
                Ok(())
            }
        }
        // The guard is never dropped, not even while a failed assertion
        // unwinds: its drop would block on the stuck restore, and the test
        // would hang instead of failing (batch 3b audit M5).
        let guard = std::mem::ManuallyDrop::new(TerminalGuard {
            shared: shared(Arc::new(Stuck), true),
            panicked: Arc::new(PanicSignal::default()),
            previous_hook: Arc::new(|_| {}),
        });
        let watchdog = guard.watchdog();
        let main = Arc::clone(&guard.shared);
        // The main path: the final restore, which blocks.
        std::thread::spawn(move || {
            let _ = main.restore();
            main.done.store(true, Ordering::SeqCst);
        });
        std::thread::sleep(Duration::from_millis(50));
        let (tx, rx) = mpsc::channel();
        watchdog.arm(Duration::from_millis(10), move || tx.send(()).unwrap());
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(guard.shared.fired.load(Ordering::SeqCst));
        assert!(!guard.shared.done.load(Ordering::SeqCst));
    }

    /// A resume racing the watchdog: once the watchdog has fired (and
    /// restored), a resume after `SIGCONT` does not enter TUI mode again
    /// (batch 3a audit R2-4 b).
    #[cfg(unix)]
    #[test]
    fn resume_after_watchdog_fired_does_not_reenter() {
        let rec = Arc::new(Recorder::default());
        let guard = TerminalGuard {
            shared: shared(rec.clone(), true),
            panicked: Arc::new(PanicSignal::default()),
            previous_hook: Arc::new(|_| {}),
        };
        // Ctrl-Z: restored before the stop.
        guard.suspend().unwrap();
        // A terminating signal had armed the watchdog; it fires while stopped.
        let (tx, rx) = mpsc::channel();
        guard
            .watchdog()
            .arm(Duration::from_millis(10), move || tx.send(()).unwrap());
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        // SIGCONT: the resume is a no-op.
        guard.resume().unwrap();
        assert_eq!(*rec.log.lock(), ["restore"]);
        assert!(!*guard.shared.active.lock());
        drop(guard);
        assert_eq!(*rec.log.lock(), ["restore"]);
    }
}
