//! Watchdog of the protection service (P002 batch 4g-F1 round 2, decision W).
//!
//! The in-loop guard ([`super::realtime::ServiceGuard`]) checks the source
//! only while the event loop polls it. On fanotify the loop can block inside
//! its own `open` behind a wedged reader, and then nothing would release the
//! held permission events. The watchdog is a plain OS thread, outside the
//! tokio runtime, that ends the process exactly when the status socket would
//! answer `Stalled` or `Absent` for a source or loop reason: the main source
//! is dead or past 30 s, a fatal sidecar is, or the hold-aware loop age is
//! past 30 s. Its loop takes no lock, allocates nothing and opens no file;
//! the exit itself ([`terminate`]) only uses what was prepared at start.
//!
//! Unix only: on Windows there is no status socket and no fanotify.

use std::io::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use prx_sd_realtime::failsafe::{self, ExitUnlink};
use prx_sd_realtime::liveness::SourceLiveness;
use prx_sd_sdk::Heartbeat;

use super::realtime::{EXIT_SOURCE_FAILED, SourceFailure};

/// How often the watchdog evaluates its verdict.
pub(super) const WATCHDOG_PERIOD: Duration = Duration::from_millis(500);

/// How often the unit's watchdog (`WatchdogSec=60`) is told the service is
/// healthy.
const SYSTEMD_PING_EVERY: Duration = Duration::from_secs(10);
/// How long the exit path waits for stderr to accept its one line.
pub(super) const STDERR_GRACE: Duration = Duration::from_millis(100);

/// Period and stall bound of the watchdog; tests shorten both.
#[derive(Debug, Clone, Copy)]
pub(super) struct WatchdogLimits {
    pub(super) period: Duration,
    pub(super) stalled: Duration,
}

impl Default for WatchdogLimits {
    fn default() -> Self {
        Self {
            period: WATCHDOG_PERIOD,
            stalled: super::realtime::SOURCE_WEDGED,
        }
    }
}

/// What the watchdog reads.
pub(super) struct WatchView {
    /// The loop heartbeat; only its hold-aware loop age is read.
    pub(super) heartbeat: Heartbeat,
    /// The main monitoring source.
    pub(super) source: SourceLiveness,
    /// A sidecar whose failure ends the service (the daemon's eBPF sidecar
    /// without `--ebpf-fail-open`). A non-fatal sidecar is not watched here.
    pub(super) sidecar: Option<(&'static str, SourceLiveness)>,
    /// Optional second fatal sidecar (e.g. default protection alongside
    /// `fanotify-control`).
    pub(super) extra_sidecar: Option<(&'static str, SourceLiveness)>,
}

impl WatchView {
    /// The view of a service: `sidecar` is `(name, liveness, fatal)`; only a
    /// fatal sidecar is watched.
    pub(super) fn new(
        heartbeat: Heartbeat,
        source: SourceLiveness,
        sidecar: Option<(&'static str, SourceLiveness, bool)>,
    ) -> Self {
        Self {
            heartbeat,
            source,
            sidecar: sidecar.and_then(|(name, liveness, fatal)| fatal.then_some((name, liveness))),
            extra_sidecar: None,
        }
    }

    /// Attach an optional second fatal sidecar to the view.
    pub(super) fn with_extra_sidecar(mut self, sidecar: Option<(&'static str, SourceLiveness, bool)>) -> Self {
        self.extra_sidecar = sidecar.and_then(|(name, liveness, fatal)| fatal.then_some((name, liveness)));
        self
    }
}

/// What the exit path removes and how it names the back end, prepared at
/// start so that the exit opens and allocates nothing.
#[derive(Debug)]
pub(super) struct ExitPlan {
    pub(super) backend: &'static str,
    pub(super) socket: Option<ExitUnlink>,
    pub(super) pid_file: Option<ExitUnlink>,
}

/// A verdict: the failure and the back end it belongs to (the plan's back
/// end, or a fatal sidecar's name).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Verdict {
    pub(super) backend: Option<&'static str>,
    pub(super) reason: SourceFailure,
}

/// What the watchdog calls on a verdict: production passes a function that
/// calls [`terminate`]; tests record. The back end is already resolved.
pub(super) type OnFailure = fn(&ExitPlan, &'static str, SourceFailure);

/// The running watchdog. Dropping it disarms the thread, which then ends at
/// its next period; it is never joined.
pub(super) struct Watchdog {
    disarmed: Arc<AtomicBool>,
    _thread: JoinHandle<()>,
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.disarmed.store(true, Ordering::Release);
    }
}

fn ms(limit: Duration) -> u64 {
    u64::try_from(limit.as_millis()).unwrap_or(u64::MAX)
}

/// Dead or past the bound; holds never apply to a source.
fn source_verdict(source: &SourceLiveness, stalled_ms: u64, now: Instant) -> Option<SourceFailure> {
    if source.is_dead() {
        return Some(SourceFailure::Dead);
    }
    let age_ms = source.age_ms_at(now)?;
    (age_ms > stalled_ms).then_some(SourceFailure::Wedged { age_ms })
}

/// The pure decision, in this order: the main source dead or wedged, a fatal
/// sidecar dead or wedged, the hold-aware loop age past the bound.
pub(super) fn watchdog_verdict(view: &WatchView, limits: &WatchdogLimits, now: Instant) -> Option<Verdict> {
    let stalled_ms = ms(limits.stalled);
    if let Some(reason) = source_verdict(&view.source, stalled_ms, now) {
        return Some(Verdict { backend: None, reason });
    }
    if let Some((name, sidecar)) = &view.sidecar
        && let Some(reason) = source_verdict(sidecar, stalled_ms, now)
    {
        return Some(Verdict {
            backend: Some(name),
            reason,
        });
    }
    if let Some((name, sidecar)) = &view.extra_sidecar
        && let Some(reason) = source_verdict(sidecar, stalled_ms, now)
    {
        return Some(Verdict {
            backend: Some(name),
            reason,
        });
    }
    let age_ms = view.heartbeat.loop_age_ms();
    (age_ms > stalled_ms).then_some(Verdict {
        backend: None,
        reason: SourceFailure::LoopStalled { age_ms },
    })
}

/// Spawn the `sd-watchdog` thread.
pub(super) fn spawn_watchdog(
    view: WatchView,
    plan: Arc<ExitPlan>,
    limits: WatchdogLimits,
    on_failure: OnFailure,
) -> std::io::Result<Watchdog> {
    let disarmed = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&disarmed);
    let thread = std::thread::Builder::new().name("sd-watchdog".into()).spawn(move || {
        let mut pinged: Option<Instant> = None;
        loop {
            std::thread::sleep(limits.period);
            let verdict = watchdog_verdict(&view, &limits, Instant::now());
            // The disarm flag is read after the verdict: a clean shutdown
            // disarms before it stops the reader, so a death seen here
            // during a clean shutdown always follows a visible disarm.
            if flag.load(Ordering::Acquire) {
                return;
            }
            if let Some(verdict) = verdict {
                on_failure(&plan, verdict.backend.unwrap_or(plan.backend), verdict.reason);
                return;
            }
            // The unit's watchdog hears from the service only while this
            // one finds it healthy.
            if pinged.is_none_or(|t| t.elapsed() >= SYSTEMD_PING_EVERY) {
                super::sdnotify::watchdog();
                pinged = Some(Instant::now());
            }
        }
    })?;
    Ok(Watchdog {
        disarmed,
        _thread: thread,
    })
}

/// The production [`OnFailure`].
pub(super) fn terminate_on_failure(plan: &ExitPlan, backend: &'static str, reason: SourceFailure) {
    terminate(plan, backend, reason);
}

/// End the process from any thread: unlink the status socket and the PID
/// file if they are still ours, write one prepared line to stderr (bounded
/// by [`STDERR_GRACE`]), then `_exit(70)`. Opens nothing, allocates nothing,
/// logs nothing through `tracing`, never panics.
pub(super) fn terminate(plan: &ExitPlan, backend: &str, reason: SourceFailure) -> ! {
    if let Some(socket) = &plan.socket {
        let _ = socket.unlink();
    }
    if let Some(pid_file) = &plan.pid_file {
        let _ = pid_file.unlink();
    }
    let mut buf = [0u8; 256];
    let mut cursor = std::io::Cursor::new(&mut buf[..]);
    let complete = writeln!(
        cursor,
        "error: {backend} back end: {reason}; exiting with status {EXIT_SOURCE_FAILED}"
    )
    .is_ok();
    let len = usize::try_from(cursor.position()).unwrap_or(0);
    if !complete && let Some(last) = buf.get_mut(len.saturating_sub(1)) {
        *last = b'\n';
    }
    failsafe::write_stderr_bounded(buf.get(..len).unwrap_or_default(), STDERR_GRACE);
    failsafe::exit_now(EXIT_SOURCE_FAILED)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use std::sync::atomic::AtomicU64;

    use prx_sd_realtime::liveness::source_liveness;

    use super::*;

    /// Slots for the recording `OnFailure`, keyed by the plan's back end
    /// (`"t0"` to `"t7"`), so parallel tests do not see each other.
    /// 0: nothing; 1: dead; 2: wedged; 3: loop stalled; 4: channel closed;
    /// plus 16 when the resolved back end is not the plan's.
    static RECORDED: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];

    fn slot(label: &str) -> &'static AtomicU64 {
        let index = label
            .strip_prefix('t')
            .and_then(|d| d.parse::<usize>().ok())
            .unwrap_or(0);
        RECORDED.get(index).unwrap()
    }

    fn record(plan: &ExitPlan, backend: &'static str, reason: SourceFailure) {
        let code = match reason {
            SourceFailure::Dead => 1,
            SourceFailure::Wedged { .. } => 2,
            SourceFailure::LoopStalled { .. } => 3,
            SourceFailure::ChannelClosed => 4,
        };
        let other = if backend == plan.backend { 0 } else { 16 };
        slot(plan.backend).store(code + other, Ordering::SeqCst);
    }

    const LIMITS: WatchdogLimits = WatchdogLimits {
        period: Duration::from_millis(50),
        stalled: Duration::from_millis(300),
    };

    fn plan(label: &'static str) -> Arc<ExitPlan> {
        slot(label).store(0, Ordering::SeqCst);
        Arc::new(ExitPlan {
            backend: label,
            socket: None,
            pid_file: None,
        })
    }

    fn view(source: &SourceLiveness, heartbeat: &Heartbeat) -> WatchView {
        WatchView::new(heartbeat.clone(), source.clone(), None)
    }

    /// Wait up to `limit` for a recording in `label`'s slot.
    fn wait_recorded(label: &str, limit: Duration) -> u64 {
        let deadline = Instant::now() + limit;
        loop {
            let code = slot(label).load(Ordering::SeqCst);
            if code != 0 || Instant::now() > deadline {
                return code;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A heartbeat that the "loop" keeps stamping from a helper thread.
    fn stamped_heartbeat(source: &SourceLiveness) -> (Heartbeat, Arc<AtomicBool>) {
        let heartbeat = Heartbeat::with_source(source.clone());
        let stop = Arc::new(AtomicBool::new(false));
        let (h, s) = (heartbeat.clone(), Arc::clone(&stop));
        std::thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                h.stamp();
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        (heartbeat, stop)
    }

    #[test]
    fn watchdog_fires_on_dead_source() {
        let (stamp, source) = source_liveness(false);
        let (heartbeat, stop) = stamped_heartbeat(&source);
        let _dog = spawn_watchdog(view(&source, &heartbeat), plan("t0"), LIMITS, record).unwrap();
        drop(stamp);
        assert_eq!(wait_recorded("t0", Duration::from_secs(2)), 1);
        stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn watchdog_fires_on_wedged_source_despite_hold() {
        let (_stamp, source) = source_liveness(true);
        let heartbeat = Heartbeat::with_source(source.clone());
        heartbeat.hold(Duration::from_secs(10));
        let _dog = spawn_watchdog(view(&source, &heartbeat), plan("t1"), LIMITS, record).unwrap();
        assert_eq!(wait_recorded("t1", Duration::from_secs(2)), 2);
        // The verdict itself, at a later instant.
        let verdict = watchdog_verdict(&view(&source, &heartbeat), &LIMITS, Instant::now() + LIMITS.stalled);
        assert!(matches!(
            verdict,
            Some(Verdict {
                backend: None,
                reason: SourceFailure::Wedged { .. }
            })
        ));
    }

    #[test]
    fn watchdog_fires_on_stalled_loop() {
        let (stamp, source) = source_liveness(true);
        let heartbeat = Heartbeat::with_source(source.clone());
        // The source stays fresh, the loop never stamps again.
        let stop = Arc::new(AtomicBool::new(false));
        let s = Arc::clone(&stop);
        let stamper = std::thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                stamp.stamp();
                std::thread::sleep(Duration::from_millis(10));
            }
            drop(stamp);
        });
        let dog = spawn_watchdog(view(&source, &heartbeat), plan("t2"), LIMITS, record).unwrap();
        assert_eq!(wait_recorded("t2", Duration::from_secs(2)), 3);
        drop(dog);
        stop.store(true, Ordering::SeqCst);
        stamper.join().unwrap();
    }

    #[test]
    fn watchdog_honours_loop_hold() {
        let (stamp, source) = source_liveness(true);
        let heartbeat = Heartbeat::with_source(source.clone());
        heartbeat.hold(Duration::from_secs(1));
        let stop = Arc::new(AtomicBool::new(false));
        let s = Arc::clone(&stop);
        let stamper = std::thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                stamp.stamp();
                std::thread::sleep(Duration::from_millis(10));
            }
            // Keep the stamp alive until the watchdog is gone.
            stamp
        });
        let dog = spawn_watchdog(view(&source, &heartbeat), plan("t3"), LIMITS, record).unwrap();
        std::thread::sleep(Duration::from_millis(800));
        assert_eq!(slot("t3").load(Ordering::SeqCst), 0);
        drop(dog);
        std::thread::sleep(2 * LIMITS.period);
        stop.store(true, Ordering::SeqCst);
        drop(stamper.join().unwrap());
    }

    #[test]
    fn watchdog_fires_while_runtime_blocked() {
        let (stamp, source) = source_liveness(false);
        let (heartbeat, stop) = stamped_heartbeat(&source);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let code = rt.block_on(async move {
            // Started from inside the runtime, as the service starts it.
            let _dog = spawn_watchdog(view(&source, &heartbeat), plan("t4"), LIMITS, record).unwrap();
            let blocked = tokio::spawn(async move {
                drop(stamp);
                // The runtime's only thread blocks, as the fanotify loop does
                // inside its own open. wait_recorded sleeps on this thread, so
                // the runtime stays blocked until the watchdog has fired.
                wait_recorded("t4", Duration::from_secs(2))
            });
            blocked.await.unwrap()
        });
        assert_eq!(code, 1);
        stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn watchdog_disarmed_on_clean_shutdown() {
        let (stamp, source) = source_liveness(false);
        let (heartbeat, stop) = stamped_heartbeat(&source);
        let dog = spawn_watchdog(view(&source, &heartbeat), plan("t5"), LIMITS, record).unwrap();
        std::thread::sleep(LIMITS.period);
        drop(dog);
        drop(stamp);
        std::thread::sleep(5 * LIMITS.period);
        assert_eq!(slot("t5").load(Ordering::SeqCst), 0);
        stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn watchdog_ignores_non_fatal_sidecar() {
        // A non-fatal sidecar's death changes nothing for the watchdog.
        let (_stamp, source) = source_liveness(false);
        let (heartbeat, stop) = stamped_heartbeat(&source);
        let (sidecar_stamp, sidecar) = source_liveness(true);
        let v = WatchView::new(heartbeat, source, Some(("ebpf", sidecar, false)));
        let dog = spawn_watchdog(v, plan("t6"), LIMITS, record).unwrap();
        drop(sidecar_stamp);
        std::thread::sleep(5 * LIMITS.period);
        assert_eq!(slot("t6").load(Ordering::SeqCst), 0);
        drop(dog);
        stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn watchdog_fires_on_fatal_sidecar_death() {
        let (_stamp, source) = source_liveness(false);
        let (heartbeat, stop) = stamped_heartbeat(&source);
        let (sidecar_stamp, sidecar) = source_liveness(true);
        let v = WatchView::new(heartbeat, source, Some(("ebpf", sidecar, true)));
        let _dog = spawn_watchdog(v, plan("t7"), LIMITS, record).unwrap();
        drop(sidecar_stamp);
        // Dead, under the sidecar's name.
        assert_eq!(wait_recorded("t7", Duration::from_secs(2)), 1 + 16);
        stop.store(true, Ordering::SeqCst);
    }
}
