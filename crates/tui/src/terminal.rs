//! Terminal lifecycle (plan 6.8): a guard that enters raw mode, the
//! alternate screen, hides the cursor and enables bracketed paste, and
//! restores all of it on drop, on error return and on panic.
//!
//! The panic hook is installed before the terminal is touched. It restores
//! the terminal first and then hands the panic to the previous hook, so the
//! message is printed on the normal screen. A watchdog thread restores the
//! terminal and ends the process if the event loop does not finish soon after
//! `Ctrl-C` or a terminating signal, so both work even when the loop is
//! stuck.

use std::io::{self, Write};
use std::panic::PanicHookInfo;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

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

/// Owns the terminal while the TUI runs.
pub struct TerminalGuard {
    ops: Arc<dyn TerminalOps>,
    /// Whether the terminal is in TUI mode (shared with the panic hook and
    /// the watchdog, so the terminal is restored exactly once).
    active: Arc<AtomicBool>,
    previous_hook: Hook,
}

impl TerminalGuard {
    /// Install the panic hook, then enter TUI mode. If entering fails, what
    /// was done is undone and the hook is removed.
    pub(crate) fn enter(ops: Arc<dyn TerminalOps>) -> io::Result<Self> {
        let previous_hook: Hook = Arc::from(std::panic::take_hook());
        let active = Arc::new(AtomicBool::new(false));
        {
            let ops = Arc::clone(&ops);
            let active = Arc::clone(&active);
            let previous = Arc::clone(&previous_hook);
            std::panic::set_hook(Box::new(move |info| {
                if active.swap(false, Ordering::SeqCst) {
                    let _ = ops.restore();
                }
                previous(info);
            }));
        }
        let guard = Self {
            ops,
            active,
            previous_hook,
        };
        guard.resume()?;
        Ok(guard)
    }

    /// Enter TUI mode again (after a suspend).
    pub(crate) fn resume(&self) -> io::Result<()> {
        self.active.store(true, Ordering::SeqCst);
        if let Err(e) = self.ops.enter() {
            self.suspend_quietly();
            return Err(e);
        }
        Ok(())
    }

    /// Leave TUI mode (before a suspend, or on exit).
    pub(crate) fn suspend(&self) -> io::Result<()> {
        if self.active.swap(false, Ordering::SeqCst) {
            self.ops.restore()
        } else {
            Ok(())
        }
    }

    fn suspend_quietly(&self) {
        if let Err(e) = self.suspend() {
            tracing::warn!(error = %e, "terminal restore failed");
        }
    }

    /// A handle for the `Ctrl-C` watchdog.
    pub(crate) fn watchdog(&self) -> Watchdog {
        Watchdog {
            ops: Arc::clone(&self.ops),
            active: Arc::clone(&self.active),
        }
    }
}

/// Restores the terminal and runs an action if the event loop has not
/// finished in time after `Ctrl-C` or a terminating signal.
#[derive(Clone)]
pub struct Watchdog {
    ops: Arc<dyn TerminalOps>,
    active: Arc<AtomicBool>,
}

impl Watchdog {
    /// Unless the guard has restored the terminal within `timeout`, restore
    /// it and run `on_expire` (on a thread of its own, independent of the
    /// async runtime). `on_expire` runs even when the restore blocks, after
    /// at most `RESTORE_BOUND`.
    pub(crate) fn arm(&self, timeout: Duration, on_expire: impl FnOnce() + Send + 'static) {
        let ops = Arc::clone(&self.ops);
        let active = Arc::clone(&self.active);
        let spawned = std::thread::Builder::new()
            .name("sd-tui-watchdog".into())
            .spawn(move || {
                std::thread::sleep(timeout);
                if active.swap(false, Ordering::SeqCst) {
                    restore_bounded(ops, RESTORE_BOUND);
                    on_expire();
                }
            });
        if let Err(e) = spawned {
            tracing::warn!(error = %e, "could not start the Ctrl-C watchdog");
        }
    }
}

/// How long the watchdog waits for the terminal to be restored. A restore
/// can block (the stdout lock is held by a write stalled on a dead SSH
/// connection); the process ends regardless.
const RESTORE_BOUND: Duration = Duration::from_secs(1);

/// Restore the terminal on a thread of its own and wait at most `bound`.
fn restore_bounded(ops: Arc<dyn TerminalOps>, bound: Duration) {
    let (tx, rx) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("sd-tui-restore".into())
        .spawn(move || {
            let _ = ops.restore();
            let _ = tx.send(());
        });
    if spawned.is_ok() {
        let _ = rx.recv_timeout(bound);
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        self.suspend_quietly();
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

    use parking_lot::Mutex;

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

    /// One test, because panic hooks are global to the process.
    #[test]
    fn guard_restores_on_drop_error_and_panic_before_previous_hook() {
        let rec = Arc::new(Recorder::default());
        let hook_log = Arc::clone(&rec);
        std::panic::set_hook(Box::new(move |_| hook_log.log.lock().push("previous hook")));

        // Normal drop.
        {
            let _guard = TerminalGuard::enter(rec.clone()).unwrap();
        }
        assert_eq!(*rec.log.lock(), ["enter", "restore"]);
        rec.log.lock().clear();

        // Panic while the guard is alive: restore first, then the previous
        // hook; the drop during unwinding does not restore twice.
        let ops = rec.clone();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _guard = TerminalGuard::enter(ops).unwrap();
            std::panic::panic_any("boom");
        }));
        assert!(result.is_err());
        assert_eq!(*rec.log.lock(), ["enter", "restore", "previous hook"]);
        rec.log.lock().clear();

        // After the guard is gone the previous hook is in place again.
        let _ = std::panic::catch_unwind(|| std::panic::panic_any("later"));
        assert_eq!(*rec.log.lock(), ["previous hook"]);
        rec.log.lock().clear();

        // Suspend and resume (Ctrl-Z) restore and re-enter.
        {
            let guard = TerminalGuard::enter(rec.clone()).unwrap();
            guard.suspend().unwrap();
            guard.suspend().unwrap();
            guard.resume().unwrap();
        }
        assert_eq!(*rec.log.lock(), ["enter", "restore", "enter", "restore"]);

        // Entering fails: undone, error returned, hook removed.
        let failing = Arc::new(Recorder {
            fail_enter: true,
            ..Recorder::default()
        });
        assert!(TerminalGuard::enter(failing.clone()).is_err());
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
            ops: rec.clone(),
            active: Arc::new(AtomicBool::new(true)),
        };
        let (tx, rx) = mpsc::channel();
        watchdog.arm(Duration::from_millis(10), move || tx.send(()).unwrap());
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(*rec.log.lock(), ["restore"]);

        // The loop finished in time (the guard restored): nothing happens.
        watchdog.active.store(true, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel::<()>();
        // 500 ms, so that a test thread descheduled on a loaded machine still
        // clears the flag in time.
        watchdog.arm(Duration::from_millis(500), move || tx.send(()).unwrap());
        watchdog.active.store(false, Ordering::SeqCst);
        assert!(rx.recv_timeout(Duration::from_millis(1500)).is_err());
        assert_eq!(*rec.log.lock(), ["restore"]);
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
            ops: Arc::new(Stuck),
            active: Arc::new(AtomicBool::new(true)),
        };
        let (tx, rx) = mpsc::channel();
        watchdog.arm(Duration::from_millis(10), move || tx.send(()).unwrap());
        // A fixed deadline, independent of RESTORE_BOUND (1 s).
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
    }
}
