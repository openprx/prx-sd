use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use colored::Colorize;

#[cfg(test)]
use prx_sd_core::FileStamp;
use prx_sd_core::{DataDirTrust, ScanConfig, ScanEngine, ThreatLevel};
use prx_sd_realtime::event::FileEvent;
use prx_sd_realtime::protected_dirs::{ProtectedDirsConfig, ProtectedDirsEnforcer, ProtectionVerdict};
use prx_sd_realtime::ransomware::{RansomwareConfig, RansomwareDetector, RansomwareVerdict};

use notify::{RecursiveMode, Watcher};
use prx_sd_realtime::liveness::{SourceLiveness, source_liveness};
#[cfg(test)]
use prx_sd_safefs::ops::{self, Expect};
use prx_sd_sdk::{B0Cell, BeaconBackend, BeaconInfo, DetectOnlyReason, EnforcementCell, Heartbeat, ServiceBeacon};

use super::b0::{B0Service, StopKind};
use tokio::sync::mpsc;

use crate::MonitorBackend;

/// Interval at which an idle event loop still stamps its heartbeat (P002
/// batch 4g) and the service guard checks its sources for wedging (4g-F1);
/// the status socket reports a heartbeat older than 30 s as stalled.
pub(super) const HEARTBEAT_TICK: Duration = Duration::from_secs(10);
/// A source that stamps while idle and has not stamped for longer than this
/// is wedged: the same bound as the probe's, so the beacon turns stalled and
/// the guard exits at about the same time (at most one tick later).
pub(super) const SOURCE_WEDGED: Duration = Duration::from_secs(30);
/// Hold taken before each inline scan.
pub(super) const SCAN_HOLD: Duration = Duration::from_secs(60);
/// Hold taken before a signature reload (`sd daemon`).
pub(super) const RELOAD_HOLD: Duration = Duration::from_secs(120);
/// How long `sd monitor` and `sd daemon` wait for the eBPF programs to attach
/// before the status socket starts.
#[cfg(any(all(test, unix), all(target_os = "linux", feature = "ebpf")))]
pub(super) const SOURCE_READY_TIMEOUT: Duration = Duration::from_secs(10);
/// Exit status when the monitoring source dies or wedges (`EX_SOFTWARE`); the
/// service manager restarts the service.
pub(super) const EXIT_SOURCE_FAILED: i32 = 70;

/// Listens for Ctrl+C or SIGINT, and on Unix also for SIGTERM (the signal a
/// service manager stops a service with), so that both take the same
/// shutdown path: the status socket is removed and the PID file deleted.
///
/// The listeners are installed when this function is called, not when the
/// returned future is first polled: a signal that arrives in between is kept
/// and resolves the future on its first poll. Call it once, before the
/// service announces that it is active, so a signal sent on that
/// announcement never meets the default disposition and kills the process
/// past the shutdown path.
pub(super) fn shutdown_signal() -> impl Future<Output = ()> {
    #[cfg(unix)]
    let (interrupt, terminate) = {
        use tokio::signal::unix::{SignalKind, signal as unix_signal};
        let interrupt = unix_signal(SignalKind::interrupt())
            .inspect_err(|e| tracing::error!(error = %e, "cannot listen for Ctrl+C"))
            .ok();
        let terminate = unix_signal(SignalKind::terminate())
            .inspect_err(|e| tracing::warn!(error = %e, "cannot listen for SIGTERM; only Ctrl+C stops the monitor"))
            .ok();
        (interrupt, terminate)
    };
    #[cfg(not(unix))]
    let interrupt = tokio::signal::windows::ctrl_c()
        .inspect_err(|e| tracing::error!(error = %e, "cannot listen for Ctrl+C"))
        .ok();
    async move {
        #[cfg(unix)]
        tokio::select! {
            () = received(interrupt) => {}
            () = received(terminate) => {}
        };
        #[cfg(not(unix))]
        received(interrupt).await;
    }
}

/// Resolves when the listener receives its signal; never without a
/// listener.
#[cfg(unix)]
async fn received(listener: Option<tokio::signal::unix::Signal>) {
    match listener {
        Some(mut listener) => {
            listener.recv().await;
        }
        None => std::future::pending::<()>().await,
    }
}

/// Resolves when the listener receives Ctrl+C; never without a listener.
#[cfg(not(unix))]
async fn received(listener: Option<tokio::signal::windows::CtrlC>) {
    match listener {
        Some(mut listener) => {
            listener.recv().await;
        }
        None => std::future::pending::<()>().await,
    }
}

/// Start the status socket of the root service (P002 batch 4g), once the
/// monitor watches. Binds nothing unless the effective uid is 0; a failure is
/// logged and protection continues without it. The heartbeat is bound to
/// `source` (4g-F1), so the socket reports the older of the loop and the
/// source age, and a dead source as stalled. The caller stamps the returned
/// heartbeat from its event loop and drops the beacon on shutdown, which
/// removes the socket. The socket reports the data directory `trust` judged,
/// the one the service works in (P008 batch 2b, audit M1), and `enforcement`
/// as the service's blocking state (contract A29b), and `b0` as the tier
/// and degraded rows of default protection (contract A29d).
pub(super) async fn start_beacon(
    trust: &DataDirTrust,
    watching: u32,
    backend: BeaconBackend,
    enforcement: EnforcementCell,
    b0: B0Cell,
    source: SourceLiveness,
) -> (Heartbeat, Option<ServiceBeacon>) {
    let heartbeat = Heartbeat::with_source(source);
    let info = BeaconInfo::judged(trust, watching, backend)
        .with_enforcement(enforcement)
        .with_b0(b0);
    let beacon = ServiceBeacon::start(info, heartbeat.clone()).await;
    (heartbeat, beacon)
}

/// What a service without authorisation of program starts reports (notify,
/// eBPF tracepoints, `sd daemon`): detection only, for ever (contract A29b
/// C6).
pub(super) fn detect_only_no_auth_source() -> EnforcementCell {
    EnforcementCell::detect_only(DetectOnlyReason::NoAuthSource)
}

/// Why the fanotify back end only detects, until P010 L2 adds the worker
/// pool its authorisation path needs (contract A29b C6): without `--block`
/// blocking is off; with it the path checks hashes only and cannot reach a
/// verdict. It never reports blocking in this version.
#[cfg(any(test, target_os = "linux"))]
pub(super) const fn fanotify_detect_only_reason(block_mode: bool) -> DetectOnlyReason {
    if block_mode {
        DetectOnlyReason::VerdictUnavailable
    } else {
        DetectOnlyReason::BlockOff
    }
}

/// Number of watched paths as the status socket reports it.
pub(super) fn watched_count(paths: &[PathBuf]) -> u32 {
    u32::try_from(paths.len()).unwrap_or(u32::MAX)
}

/// What the eBPF back end reports as `watching` (P002 batch 4g-F1, owner
/// item F1-Q1 option A): one scope, the whole system, when a policy with at
/// least one rule is loaded (the executor is always created with it), else
/// 0, because without a policy the eBPF monitor neither scans nor acts.
#[cfg(any(test, all(target_os = "linux", feature = "ebpf")))]
pub(super) const fn ebpf_watching(policy_rules: Option<usize>) -> u32 {
    match policy_rules {
        Some(rules) if rules > 0 => 1,
        _ => 0,
    }
}

/// Wait up to `timeout` for `source` to report ready (eBPF: programs loaded
/// and attached, ring buffer built). An error when it does not, naming
/// whether the reader ended or the wait timed out.
#[cfg(any(all(test, unix), all(target_os = "linux", feature = "ebpf")))]
pub(super) async fn wait_source_ready(source: &SourceLiveness, timeout: Duration) -> Result<()> {
    if source.ready(timeout).await {
        return Ok(());
    }
    if source.is_dead() {
        anyhow::bail!("eBPF programs failed to load or attach (the reader thread ended; see the log)");
    }
    anyhow::bail!("eBPF programs not attached within {} s", timeout.as_secs())
}

/// Run `start` (which starts the status socket) only once `source` is ready
/// (P002 batch 4g-F1): a beacon must never report a source that never
/// attached.
#[cfg(any(all(test, unix), all(target_os = "linux", feature = "ebpf")))]
pub(super) async fn when_source_ready<F, Fut>(
    source: &SourceLiveness,
    timeout: Duration,
    start: F,
) -> Result<Fut::Output>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future,
{
    wait_source_ready(source, timeout).await?;
    Ok(start().await)
}

/// Drop `value` on a detached thread. For an eBPF pipeline that did not
/// become ready: its drop joins the reader thread, which may still sit in
/// load or attach, and start-up must not wait on it.
#[cfg(all(target_os = "linux", feature = "ebpf"))]
pub(super) fn drop_detached<T: Send + 'static>(value: T) {
    if let Err(e) = std::thread::Builder::new()
        .name("ebpf-teardown".into())
        .spawn(move || drop(value))
    {
        tracing::warn!(error = %e, "could not spawn a thread to tear down the eBPF pipeline");
    }
}

/// Start a `notify` watcher on `paths` whose event handler owns the only
/// sender and a death-only source stamp (P002 batch 4g-F1): when the
/// `notify` event thread dies and drops the handler, the source is dead and
/// the receiver closes.
pub(super) fn watch_with_notify(
    paths: &[PathBuf],
) -> Result<(
    notify::RecommendedWatcher,
    mpsc::Receiver<notify::Event>,
    SourceLiveness,
)> {
    let (tx, rx) = mpsc::channel::<notify::Event>(4096);
    let (stamp, source) = source_liveness(false);
    let mut watcher = notify::recommended_watcher(move |res: std::result::Result<notify::Event, notify::Error>| {
        let _source = &stamp;
        match res {
            Ok(event) => {
                let _ = tx.blocking_send(event);
            }
            Err(e) => {
                tracing::error!("watcher error: {e}");
            }
        }
    })
    .context("failed to create file system watcher")?;
    for p in paths {
        watcher
            .watch(p, RecursiveMode::Recursive)
            .with_context(|| format!("failed to watch: {}", p.display()))?;
    }
    Ok((watcher, rx, source))
}

// ── Service guard (P002 batch 4g-F1) ────────────────────────────────────────

/// Tick and wedge bound of a [`ServiceGuard`]; tests shorten both.
#[derive(Debug, Clone, Copy)]
pub(super) struct GuardLimits {
    pub(super) tick: Duration,
    pub(super) wedged: Duration,
}

impl Default for GuardLimits {
    fn default() -> Self {
        Self {
            tick: HEARTBEAT_TICK,
            wedged: SOURCE_WEDGED,
        }
    }
}

/// What [`ServiceGuard::next`] yields.
#[derive(Debug)]
pub(super) enum Step<T> {
    Event(T),
    Tick,
    Failed(SourceFailure),
}

/// Why the monitoring source counts as failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SourceFailure {
    /// The source's stamp was dropped: the reader thread or the event
    /// handler ended.
    Dead,
    /// The event channel closed: every sender is gone.
    ChannelClosed,
    /// An idle-stamping source has not stamped for longer than the wedge
    /// bound.
    Wedged { age_ms: u64 },
    /// The service loop has not stamped for longer than the bound, outside a
    /// hold (seen only by the watchdog, P002 batch 4g-F1 round 2), which
    /// exists on Unix only.
    #[cfg(unix)]
    LoopStalled { age_ms: u64 },
}

impl std::fmt::Display for SourceFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Dead => f.write_str("the monitoring source stopped"),
            Self::ChannelClosed => f.write_str("the event channel of the monitoring source closed"),
            Self::Wedged { age_ms } => write!(f, "the monitoring source has not answered for {age_ms} ms"),
            #[cfg(unix)]
            Self::LoopStalled { age_ms } => write!(f, "the service loop has not run for {age_ms} ms"),
        }
    }
}

/// The name of the fanotify control thread as a watched source.
#[cfg(any(test, target_os = "linux"))]
const FANOTIFY_CONTROL: &str = "fanotify-control";

/// A second source the guard watches (the eBPF sidecar of `sd daemon`, the
/// control thread of the fanotify monitor).
struct Sidecar {
    name: &'static str,
    liveness: SourceLiveness,
    /// Whether its failure ends the service (`sd daemon` without
    /// `--ebpf-fail-open`).
    fatal: bool,
}

/// The liveness rule of every service loop, in one place (P002 batch 4g-F1):
/// stamp the loop heartbeat, wake at once on source death or a closed
/// channel, check wedging on the tick, and on failure drop the status socket
/// and the PID file before the process exits with [`EXIT_SOURCE_FAILED`].
pub(super) struct ServiceGuard {
    heartbeat: Heartbeat,
    source: Option<SourceLiveness>,
    beacon: Option<ServiceBeacon>,
    tick: tokio::time::Interval,
    limits: GuardLimits,
    pid_file: Option<PathBuf>,
    /// Back end named in the failure log.
    backend: &'static str,
    sidecar: Option<Sidecar>,
    extra_sidecar: Option<Sidecar>,
    /// What the exit path removes, prepared at start (Unix).
    #[cfg(unix)]
    plan: std::sync::Arc<super::watchdog::ExitPlan>,
    /// The independent watchdog thread; disarmed when the guard drops.
    #[cfg(unix)]
    watchdog: Option<super::watchdog::Watchdog>,
}

/// Resolves when `source` dies; never without a source.
async fn dead_or_pending(source: Option<&SourceLiveness>) {
    match source {
        Some(source) => source.dead().await,
        None => std::future::pending().await,
    }
}

/// Age of an idle-stamping source above `limit`; `None` for death-only
/// sources and fresh ones.
fn wedged_age(source: &SourceLiveness, limit: Duration) -> Option<u64> {
    let limit = u64::try_from(limit.as_millis()).unwrap_or(u64::MAX);
    source.age_ms().filter(|&age| age > limit)
}

impl ServiceGuard {
    pub(super) fn new(
        heartbeat: Heartbeat,
        source: Option<SourceLiveness>,
        beacon: Option<ServiceBeacon>,
        backend: BeaconBackend,
        pid_file: Option<PathBuf>,
        limits: GuardLimits,
    ) -> Self {
        Self {
            heartbeat,
            source,
            beacon,
            // The first tick one period from now, not at once.
            tick: tokio::time::interval_at(tokio::time::Instant::now() + limits.tick, limits.tick),
            limits,
            pid_file,
            backend: backend.as_str(),
            sidecar: None,
            extra_sidecar: None,
            #[cfg(unix)]
            plan: std::sync::Arc::new(super::watchdog::ExitPlan {
                backend: backend.as_str(),
                socket: None,
                pid_file: None,
            }),
            #[cfg(unix)]
            watchdog: None,
        }
    }

    /// Start the status socket for `source` ([`start_beacon`]) and guard it.
    /// `sidecar` is `(name, liveness, fatal)` (the daemon's eBPF sidecar).
    /// On Unix the watchdog thread starts once the beacon has bound; if it
    /// cannot be spawned, the beacon is dropped and the start fails.
    pub(super) async fn start(
        trust: &DataDirTrust,
        watching: u32,
        backend: BeaconBackend,
        enforcement: EnforcementCell,
        b0: B0Cell,
        source: SourceLiveness,
        pid_file: Option<PathBuf>,
        sidecar: Option<(&'static str, SourceLiveness, bool)>,
    ) -> Result<Self> {
        Self::start_with_extra_sidecar(
            trust,
            watching,
            backend,
            enforcement,
            b0,
            source,
            pid_file,
            sidecar,
            None,
        )
        .await
    }

    /// Like [`start`](Self::start), with an optional second sidecar (e.g.
    /// `fanotify-control` alongside default protection).
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn start_with_extra_sidecar(
        trust: &DataDirTrust,
        watching: u32,
        backend: BeaconBackend,
        enforcement: EnforcementCell,
        b0: B0Cell,
        source: SourceLiveness,
        pid_file: Option<PathBuf>,
        sidecar: Option<(&'static str, SourceLiveness, bool)>,
        extra_sidecar: Option<(&'static str, SourceLiveness, bool)>,
    ) -> Result<Self> {
        let (heartbeat, beacon) = start_beacon(trust, watching, backend, enforcement, b0, source.clone()).await;
        let mut guard = Self::new(
            heartbeat,
            Some(source),
            beacon,
            backend,
            pid_file,
            GuardLimits::default(),
        );
        if let Some((name, liveness, fatal)) = &sidecar {
            guard.sidecar = Some(Sidecar {
                name,
                liveness: liveness.clone(),
                fatal: *fatal,
            });
        }
        if let Some((name, liveness, fatal)) = &extra_sidecar {
            guard.extra_sidecar = Some(Sidecar {
                name,
                liveness: liveness.clone(),
                fatal: *fatal,
            });
        }
        #[cfg(unix)]
        guard.arm_watchdog(sidecar, extra_sidecar)?;
        #[cfg(not(unix))]
        let _ = (sidecar, extra_sidecar);
        Ok(guard)
    }

    /// Prepare the exit plan and spawn the watchdog thread.
    #[cfg(unix)]
    fn arm_watchdog(
        &mut self,
        sidecar: Option<(&'static str, SourceLiveness, bool)>,
        extra_sidecar: Option<(&'static str, SourceLiveness, bool)>,
    ) -> Result<()> {
        use super::watchdog::{ExitPlan, WatchView, WatchdogLimits, spawn_watchdog, terminate_on_failure};
        use prx_sd_realtime::failsafe::ExitUnlink;
        let Some(source) = self.source.clone() else {
            return Ok(());
        };
        let socket = self.beacon.as_ref().and_then(|beacon| match beacon.exit_unlink() {
            Ok(unlink) => Some(unlink),
            Err(e) => {
                tracing::warn!(error = %e, "status socket cannot be prepared for removal on exit");
                None
            }
        });
        let pid_file = self.pid_file.as_deref().and_then(|path| match ExitUnlink::new(path) {
            Ok(unlink) => Some(unlink),
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "PID file cannot be prepared for removal on exit");
                None
            }
        });
        let plan = std::sync::Arc::new(ExitPlan {
            backend: self.backend,
            socket,
            pid_file,
        });
        let view = WatchView::new(self.heartbeat.clone(), source, sidecar).with_extra_sidecar(extra_sidecar);
        match spawn_watchdog(
            view,
            std::sync::Arc::clone(&plan),
            WatchdogLimits::default(),
            terminate_on_failure,
        ) {
            Ok(watchdog) => {
                self.plan = plan;
                self.watchdog = Some(watchdog);
                Ok(())
            }
            Err(e) => {
                drop(self.beacon.take());
                Err(anyhow::Error::new(e).context("failed to start the service watchdog thread"))
            }
        }
    }

    /// Whether this service holds the status socket: the service instance,
    /// as `sd status` and the SDK see it.
    #[cfg(any(test, target_os = "linux"))]
    pub(super) const fn owns_status_socket(&self) -> bool {
        self.beacon.is_some()
    }

    /// Also watch a second source in the loop; its failure ends the service
    /// only when `fatal`, else it is logged once and no longer watched.
    #[cfg(test)]
    pub(super) fn watch_sidecar(&mut self, name: &'static str, liveness: SourceLiveness, fatal: bool) {
        self.sidecar = Some(Sidecar { name, liveness, fatal });
    }

    /// The next event, tick or failure. Stamps the loop heartbeat, then waits
    /// (biased, in this order) for source death, an event or a closed channel,
    /// and the tick; on the tick it checks the sources for wedging.
    /// Cancel-safe.
    pub(super) async fn next<T>(&mut self, rx: &mut mpsc::Receiver<T>) -> Step<T> {
        loop {
            self.heartbeat.stamp();
            let source = self.source.clone();
            let sidecar = self.sidecar.as_ref().map(|s| s.liveness.clone());
            let extra = self.extra_sidecar.as_ref().map(|s| s.liveness.clone());
            tokio::select! {
                biased;
                () = dead_or_pending(source.as_ref()) => return Step::Failed(SourceFailure::Dead),
                () = dead_or_pending(sidecar.as_ref()) => {
                    if let Some(reason) = self.sidecar_failed(SourceFailure::Dead) {
                        return Step::Failed(reason);
                    }
                }
                () = dead_or_pending(extra.as_ref()) => {
                    if let Some(reason) = self.extra_sidecar_failed(SourceFailure::Dead) {
                        return Step::Failed(reason);
                    }
                }
                event = rx.recv() => {
                    return event.map_or(Step::Failed(SourceFailure::ChannelClosed), Step::Event);
                }
                _ = self.tick.tick() => return self.check_wedged().map_or(Step::Tick, Step::Failed),
            }
        }
    }

    /// Wedge check of the tick: the main source first, then any sidecars.
    fn check_wedged(&mut self) -> Option<SourceFailure> {
        if let Some(age_ms) = self.source.as_ref().and_then(|s| wedged_age(s, self.limits.wedged)) {
            return Some(SourceFailure::Wedged { age_ms });
        }
        if let Some(age_ms) = self
            .sidecar
            .as_ref()
            .and_then(|s| wedged_age(&s.liveness, self.limits.wedged))
            && let Some(reason) = self.sidecar_failed(SourceFailure::Wedged { age_ms })
        {
            return Some(reason);
        }
        let age_ms = self
            .extra_sidecar
            .as_ref()
            .and_then(|s| wedged_age(&s.liveness, self.limits.wedged))?;
        self.extra_sidecar_failed(SourceFailure::Wedged { age_ms })
    }

    /// A fatal sidecar failure is returned; a non-fatal one is logged and the
    /// sidecar is no longer watched.
    fn sidecar_failed(&mut self, reason: SourceFailure) -> Option<SourceFailure> {
        let sidecar = self.sidecar.take()?;
        self.handle_sidecar_failure(&sidecar, reason)
    }

    fn extra_sidecar_failed(&mut self, reason: SourceFailure) -> Option<SourceFailure> {
        let sidecar = self.extra_sidecar.take()?;
        self.handle_sidecar_failure(&sidecar, reason)
    }

    fn handle_sidecar_failure(&mut self, sidecar: &Sidecar, reason: SourceFailure) -> Option<SourceFailure> {
        if sidecar.fatal {
            self.backend = sidecar.name;
            return Some(reason);
        }
        tracing::error!(
            backend = sidecar.name,
            cause = %reason,
            "monitoring source failed; continuing without it (fail-open)"
        );
        None
    }

    /// Keep the loop heartbeat fresh for `min(lease, 120 s)` of long work.
    pub(super) fn hold(&self, lease: Duration) {
        self.heartbeat.hold(lease);
    }

    /// Renew the loop lease ([`SCAN_HOLD`]), then run `action`.
    ///
    /// `action` is an automatic quarantine after a scan. The scan may have used
    /// most of its own lease; the vault add then still has a whole one, and the
    /// loop-stall watchdog does not end the service in the middle of it (P010
    /// L1 audit F7).
    pub(super) fn with_action_lease<R>(&self, action: impl FnOnce() -> R) -> R {
        self.hold(SCAN_HOLD);
        action()
    }

    /// Fail closed: drop the status socket first (the probe then says
    /// absent), remove the PID file, and log the cause.
    pub(super) fn fail(&mut self, reason: SourceFailure) {
        drop(self.beacon.take());
        if let Some(pid_file) = self.pid_file.take()
            && let Err(e) = std::fs::remove_file(&pid_file)
            && e.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(path = %pid_file.display(), error = %e, "could not remove the PID file");
        }
        tracing::error!(
            backend = self.backend,
            cause = %reason,
            "monitoring source failed; exiting with status {EXIT_SOURCE_FAILED} so that the service manager restarts the service"
        );
    }
}

/// [`ServiceGuard::fail`], then end the process with [`EXIT_SOURCE_FAILED`]
/// without unwinding: no join on a possibly wedged reader thread is
/// attempted, and the exit closes the fanotify fd (releasing every held
/// permission event) and detaches the BPF programs. On Unix the exit is the
/// watchdog's own [`super::watchdog::terminate`] (`_exit`, no stdio flush,
/// no `eprintln!` that could panic on a closed stderr).
pub(super) fn exit_on_source_failure(mut guard: ServiceGuard, reason: SourceFailure) -> ! {
    guard.fail(reason);
    #[cfg(unix)]
    {
        let plan = std::sync::Arc::clone(&guard.plan);
        super::watchdog::terminate(&plan, guard.backend, reason)
    }
    #[cfg(not(unix))]
    {
        use std::io::Write as _;
        let _ = writeln!(
            std::io::stderr(),
            "error: {} back end: {reason}; exiting with status {EXIT_SOURCE_FAILED}",
            guard.backend
        );
        std::process::exit(EXIT_SOURCE_FAILED)
    }
}

/// Convert a `notify::Event` into zero or more [`FileEvent`]s.
///
/// The `notify` crate does not expose PIDs, so PID-dependent variants
/// (`Open`, `Execute`, `Rename`) are not produced here.  The ransomware
/// detector and protected-dirs enforcer handle the absence of a PID
/// gracefully (returning `Clean` / `Allowed`).
fn notify_to_file_events(event: &notify::Event) -> Vec<FileEvent> {
    let mut out = Vec::with_capacity(event.paths.len());
    for p in &event.paths {
        let fe = match event.kind {
            notify::EventKind::Create(_) => FileEvent::Create { path: p.clone() },
            notify::EventKind::Modify(notify::event::ModifyKind::Name(_)) => {
                // notify rename events carry two paths (from, to).  When
                // both are present we emit a Rename; otherwise treat as a
                // plain Modify so the ransomware detector still sees it.
                if let (Some(from), Some(to)) = (event.paths.first(), event.paths.get(1)) {
                    if p == from {
                        return vec![FileEvent::Rename {
                            from: from.clone(),
                            to: to.clone(),
                            pid: 0,
                        }];
                    }
                    // Second path of the rename pair – already handled.
                    return out;
                }
                FileEvent::Modify { path: p.clone() }
            }
            notify::EventKind::Modify(_) => FileEvent::Modify { path: p.clone() },
            notify::EventKind::Access(notify::event::AccessKind::Close(notify::event::AccessMode::Write)) => {
                FileEvent::CloseWrite {
                    path: p.clone(),
                    pid: 0,
                    file: None,
                }
            }
            notify::EventKind::Remove(_) => FileEvent::Delete { path: p.clone() },
            _ => continue,
        };
        out.push(fe);
    }
    out
}

/// Create a `ScanConfig` for the real-time monitor, rooted in the data
/// directory `trust` judged, with the YARA level overrides of
/// `config.json`, which is read only when the data directory is trusted
/// (P008 batch 2 design 5.5).
fn build_config(trust: &Arc<DataDirTrust>) -> ScanConfig {
    build_config_from(trust, super::read_config_json(trust).as_ref())
}

/// [`build_config`] from a `config.json` already read.
fn build_config_from(trust: &Arc<DataDirTrust>, doc: Option<&serde_json::Value>) -> ScanConfig {
    let mut config = super::data_dir_config(trust);
    // `exclude_paths` only from root's own configuration (design 4.9).
    super::apply_config_json(&mut config, trust, doc, false);
    config
}

/// Print and log a ransomware verdict of the detector; nothing for Clean.
///
/// Report only: a response to behaviour goes through the action policy (P010
/// X1/X2), and no process is spawned for it (4g-F1 rule S4).
fn report_ransomware(verdict: &RansomwareVerdict) {
    match verdict {
        RansomwareVerdict::RansomwareDetected {
            pid,
            process_name,
            reason,
        } => {
            println!(
                "  {} {} (PID {}) - {}",
                "RANSOMWARE DETECTED:".red().bold(),
                process_name,
                pid,
                reason,
            );
            tracing::error!(pid, process = %process_name, reason = %reason, "ransomware behaviour detected");
        }
        RansomwareVerdict::Suspicious {
            pid,
            process_name,
            reason,
            score,
        } => {
            println!(
                "  {} {} (PID {}) score={} - {}",
                "SUSPICIOUS ACTIVITY:".yellow().bold(),
                process_name,
                pid,
                score,
                reason,
            );
            tracing::warn!(
                pid,
                process = %process_name,
                score,
                reason = %reason,
                "suspicious ransomware-like activity"
            );
        }
        RansomwareVerdict::Clean => {}
    }
}

/// What safe stamp-bound file removal did with one detected file.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
enum BlockOutcome {
    /// Removed; how many other names of the file remain (`None` where link
    /// counts are not available).
    Removed { other_links: Option<u64> },
    /// Not removed: the file changed while it was scanned, so there is no
    /// identity to bind the delete to (Unix).
    #[cfg(unix)]
    NoIdentity,
    /// Not removed: refused or failed, with the reason as shown to the user
    /// (never a link target, design 14.4).
    NotRemoved(String),
}

/// Remove the detected file only while it still carries `stamp`, the identity
/// of the scanned file. On Unix a missing stamp refuses; a symbolic link at
/// the path is never followed.
#[cfg(test)]
fn block_file(path: &Path, stamp: Option<FileStamp>) -> BlockOutcome {
    #[cfg(unix)]
    let Some(stamp) = stamp else {
        return BlockOutcome::NoIdentity;
    };
    #[cfg(unix)]
    let expect = Expect::Stamp(stamp);
    // No stamp exists on this platform (path fallback, unhardened, design 2.8).
    #[cfg(not(unix))]
    let expect = stamp.map_or(Expect::AnyRegularFile, Expect::Stamp);
    match ops::make_absolute(path).and_then(|absolute| ops::remove_regular_file(&absolute, expect)) {
        Ok(removed) => BlockOutcome::Removed {
            other_links: removed.other_links,
        },
        Err(e) => BlockOutcome::NotRemoved(e.to_string()),
    }
}

/// Format one real-time scan verdict using the shared result projector so
/// skipped or incomplete files are never displayed as `CLEAN`.
fn format_monitor_verdict(result: &prx_sd_core::ScanResult) -> (String, String) {
    match crate::output::project_result(result) {
        crate::output::ProjectedVerdict::Skipped(reason) => (
            format!("{}", "SKIPPED".yellow().bold()),
            format!(" ({})", crate::output::skip_reason_text(&reason)),
        ),
        crate::output::ProjectedVerdict::Incomplete(ThreatLevel::Malicious) => (
            format!("{}", "MALICIOUS (INCOMPLETE)".red().bold()),
            result
                .threat_name
                .as_deref()
                .map_or_default(|n| format!(" ({})", prx_sd_signatures::summary::display_text(n))),
        ),
        crate::output::ProjectedVerdict::Incomplete(_) => (
            format!("{}", "INCOMPLETE".yellow().bold()),
            result
                .threat_name
                .as_deref()
                .map_or_default(|n| format!(" ({})", prx_sd_signatures::summary::display_text(n))),
        ),
        crate::output::ProjectedVerdict::Clean => (format!("{}", "CLEAN".green()), String::new()),
        crate::output::ProjectedVerdict::Suspicious => (
            format!("{}", "SUSPICIOUS".yellow().bold()),
            result
                .threat_name
                .as_deref()
                .map_or_default(|n| format!(" ({})", prx_sd_signatures::summary::display_text(n))),
        ),
        crate::output::ProjectedVerdict::Malicious => (
            format!("{}", "MALICIOUS".red().bold()),
            result
                .threat_name
                .as_deref()
                .map_or_default(|n| format!(" ({})", prx_sd_signatures::summary::display_text(n))),
        ),
    }
}

/// `--block` on the notify path: blocking requires an execution-authorizing
/// backend (`fanotify`). Never downgrade a refused or unsupported block into
/// deleting the file on disk. Returns `false` because no block was enforced.
fn block_if_permitted(block_mode: bool, result: &prx_sd_core::ScanResult, path: &Path) -> bool {
    if !(block_mode && result.permits_automatic_action()) {
        return false;
    }
    let reason = "notify backend cannot enforce blocking (requires fanotify); not downgraded to delete";
    println!("  {} {}: {reason}", "NOT BLOCKED:".yellow().bold(), path.display());
    tracing::warn!(path = ?path, "--block: {reason}");
    false
}

/// Back ends `--backend auto` tries, in order (P002 batch 4g-F1 round 2,
/// audit F3): eBPF first only with a policy, because without one it neither
/// scans nor acts (and reports `watching: 0`); otherwise fanotify first.
/// Notify is always last.
pub(super) const fn auto_backend_order(has_policy: bool) -> &'static [MonitorBackend] {
    if has_policy {
        &[MonitorBackend::Ebpf, MonitorBackend::Fanotify, MonitorBackend::Notify]
    } else {
        &[MonitorBackend::Fanotify, MonitorBackend::Ebpf, MonitorBackend::Notify]
    }
}

pub async fn run(
    paths: Vec<PathBuf>,
    block_mode: bool,
    daemon: bool,
    backend: MonitorBackend,
    ebpf_policy: Option<PathBuf>,
    data_dir: &Path,
) -> Result<()> {
    // Silence unused-variable warnings when ebpf feature is not compiled in.
    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    let _ = &ebpf_policy;

    // One trust decision for the whole run (audit M1). `--block` is refused
    // up front for an untrusted data directory (P008 batch 2 design 5.5):
    // its hash database and rules must not delete or block files. The
    // engines built below use this decision and are report-only there as
    // well.
    let trust = super::decide_data_dir(data_dir);
    super::refuse_automatic_actions_if_untrusted(&trust, block_mode);

    // Open the quarantine vault once (P002 batch 1e design 2.7): a failure is
    // logged with the path and the reason, and monitoring continues.
    super::check_vault_at_start(&trust);

    // Default protection's programs and fanotify's event descriptors outgrow
    // a shell's soft limit of 1024 descriptors.
    #[cfg(target_os = "linux")]
    match prx_sd_realtime::linux::raise_fd_limit() {
        Ok(limit) => tracing::debug!(limit, "open descriptor limit"),
        Err(e) => tracing::warn!("could not raise the open descriptor limit: {e}"),
    }

    // Default protection starts before any back end, so the monitor's
    // fanotify groups start after its programs (B0 design 1.3). Off unless
    // root on Linux with eBPF and a trusted data directory.
    let b0 = {
        let trust = Arc::clone(&trust);
        tokio::task::spawn_blocking(move || B0Service::start(&trust))
            .await
            .unwrap_or_else(|_| B0Service::off("the start of default protection panicked"))
    };

    // Try the back ends in order; `--backend auto` falls through to the next
    // one when a back end is unavailable, an explicit back end fails.
    let order = match backend {
        MonitorBackend::Auto => auto_backend_order(ebpf_policy.is_some()),
        MonitorBackend::Ebpf => &[MonitorBackend::Ebpf],
        MonitorBackend::Fanotify => &[MonitorBackend::Fanotify],
        MonitorBackend::Notify => &[MonitorBackend::Notify],
    };
    for step in order {
        match step {
            // ── eBPF backend (Linux only) ─────────────────────────────
            MonitorBackend::Ebpf => {
                #[cfg(all(target_os = "linux", feature = "ebpf"))]
                if let Some(result) = try_ebpf_monitor(&backend, ebpf_policy.as_deref(), &trust, &b0).await {
                    return result;
                }
                #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
                if matches!(backend, MonitorBackend::Ebpf) {
                    anyhow::bail!(
                        "eBPF backend not available. Compile with --features ebpf on Linux, \
                         or use --backend auto"
                    );
                }
            }
            // ── fanotify backend (Linux only, pre-execution blocking) ─
            MonitorBackend::Fanotify => {
                #[cfg(target_os = "linux")]
                match try_fanotify_monitor(&paths, block_mode, &trust, &b0).await {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        if matches!(backend, MonitorBackend::Fanotify) {
                            return Err(e.context("fanotify backend failed (requires CAP_SYS_ADMIN)"));
                        }
                        tracing::info!("fanotify unavailable ({e:#}), trying the next back end");
                    }
                }
                #[cfg(not(target_os = "linux"))]
                if matches!(backend, MonitorBackend::Fanotify) {
                    anyhow::bail!("fanotify backend is only available on Linux");
                }
            }
            MonitorBackend::Notify | MonitorBackend::Auto => break,
        }
    }

    // Explicit `--block` requires an execution-authorizing backend (`fanotify`).
    // Refuse instead of silently falling back to `notify` (R2).
    if block_mode {
        anyhow::bail!(
            "blocking mode (--block) requires Linux fanotify with CAP_SYS_ADMIN; \
             refusing to silently fall back to the notify watcher"
        );
    }

    // ── notify backend (default / fallback) ───────────────────────────
    let config = build_config(&trust);
    let engine = ScanEngine::new(config).context("failed to initialise scan engine")?;
    super::write_yara_summary(&engine);
    super::print_hash_db_notes(&engine);

    println!(
        "{} Starting real-time monitor on {} path(s)",
        ">>>".cyan().bold(),
        paths.len()
    );
    for p in &paths {
        println!("  {} {}", "Watching:".green(), p.display());
    }

    if block_mode {
        println!(
            "  {} blocking mode enabled (requires root + fanotify on Linux)",
            "Mode:".yellow().bold()
        );
    }

    if daemon {
        println!(
            "  {} running in foreground (daemon fork not implemented)",
            "Note:".yellow()
        );
    }

    // Use the notify-based cross-platform watcher.
    let (watcher, mut rx, source) = watch_with_notify(&paths)?;

    // Ransomware behaviour detector (stateful, tracks per-PID sliding windows).
    let mut ransomware_detector = RansomwareDetector::new(RansomwareConfig::default());
    // Protected directory enforcer (blocks unauthorised writes to sensitive paths).
    let protected_dirs = ProtectedDirsEnforcer::new(ProtectedDirsConfig::default());

    // Listen for the stop signals before the service starts and announces
    // itself, so a signal sent on the announcement takes the shutdown path.
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    let enforcement = detect_only_no_auth_source();
    b0.bind(&enforcement, Some(DetectOnlyReason::NoAuthSource));
    let mut guard = ServiceGuard::start(
        &trust,
        watched_count(&paths),
        BeaconBackend::Notify,
        enforcement,
        b0.cell(),
        source,
        None,
        b0.sidecar(),
    )
    .await?;
    b0.monitor_ready();
    #[cfg(unix)]
    super::sdnotify::ready();

    println!(
        "\n{} Monitoring active. Press {} to stop.\n",
        ">>>".green().bold(),
        "Ctrl+C".bold()
    );

    // Event processing loop.
    loop {
        tokio::select! {
            step = guard.next(&mut rx) => {
                let event = match step {
                    Step::Event(event) => event,
                    Step::Tick => continue,
                    Step::Failed(reason) => exit_on_source_failure(guard, reason),
                };
                // Only scan on file creation, modification, or close-write.
                let dominated = matches!(
                    event.kind,
                    notify::EventKind::Create(_)
                    | notify::EventKind::Modify(_)
                    | notify::EventKind::Access(notify::event::AccessKind::Close(
                        notify::event::AccessMode::Write,
                    ))
                );

                if !dominated {
                    continue;
                }

                // ── Ransomware + protected-dirs checks ──────────────
                let file_events = notify_to_file_events(&event);
                for fe in &file_events {
                    // 1. Ransomware behaviour analysis.
                    report_ransomware(&ransomware_detector.on_file_event(fe));

                    // 2. Protected directory enforcement.
                    if let Some(pid) = fe.pid()
                        && let ProtectionVerdict::Blocked { ref path, pid: blocked_pid, ref process_name, ref reason } = protected_dirs.check_access(fe.path(), pid)
                    {
                        println!(
                            "  {} {} (PID {}) tried to modify {}",
                            "PROTECTED DIR VIOLATION:".red().bold(),
                            process_name,
                            blocked_pid,
                            path.display(),
                        );
                        tracing::warn!(
                            pid = blocked_pid,
                            process = %process_name,
                            path = %path.display(),
                            reason = %reason,
                            "protected directory violation"
                        );
                    }
                }

                for file_path in &event.paths {
                    if !file_path.is_file() {
                        continue;
                    }

                    let kind_label = match event.kind {
                        notify::EventKind::Create(_) => "CREATE",
                        notify::EventKind::Modify(_) => "MODIFY",
                        _ => "WRITE",
                    };

                    guard.hold(SCAN_HOLD);
                    match engine.scan_file(file_path).await {
                        Ok(result) => {
                            let (level_str, threat_info) = format_monitor_verdict(&result);
                            let safe_path = prx_sd_tui::terminal_safe_path(file_path);

                            println!(
                                "[{}] {} {} → {}{}",
                                kind_label.dimmed(),
                                chrono::Local::now().format("%H:%M:%S"),
                                safe_path,
                                level_str,
                                threat_info,
                            );

                            // Blocking requires fanotify; never downgrade to delete on notify.
                            block_if_permitted(block_mode, &result, file_path);
                        }
                        Err(e) => {
                            tracing::debug!(
                                path = %file_path.display(),
                                error = %e,
                                "failed to scan file event"
                            );
                        }
                    }
                }
            }
            () = &mut shutdown => {
                println!("\n{} Shutting down monitor...", ">>>".yellow().bold());
                break;
            }
        }
    }

    drop(guard);
    // Absent mode is in force before the monitor's marks go (B0 design 1.11).
    b0.stop(StopKind::Deliberate);
    drop(watcher);
    println!("{} Monitor stopped.", ">>>".green().bold());
    Ok(())
}

/// Whether the fanotify monitor installs its pre-execution hash checker:
/// only with `--block` and an engine that is not report-only, so a hash
/// database of an untrusted data directory never blocks a program (P008
/// batch 2 design 5.5, audit M1).
#[cfg(any(target_os = "linux", test))]
fn blocks_before_execution(block_mode: bool, engine: &ScanEngine) -> bool {
    block_mode && !engine.report_only()
}

/// What the fanotify loop scans after the reader has answered.
///
/// P010 L0 2.4: a close-write is the post-scan trigger, and only its result may
/// be quarantined (with `--block`); an exec is scanned and reported; an open is
/// not scanned (a read changes nothing, and the open that starts a write is
/// followed by that write's close-write: one scan per write).
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PostScan {
    None,
    Report,
    QuarantineUnderGate,
}

/// What the fanotify loop scans for `event`, and whether a detection may be
/// quarantined (L2-M security re-check N2).
///
/// Its path; or, when the reader could not read the path, the file the event
/// holds, through `/proc/self/fd`, which has no path to quarantine from.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn fanotify_scan_target(event: &FileEvent) -> (PathBuf, bool) {
    event
        .file()
        .map_or_else(|| (event.path().clone(), true), |file| (file.proc_path(), false))
}

#[cfg(any(target_os = "linux", test))]
const fn fanotify_post_scan(event: &FileEvent) -> PostScan {
    match event {
        FileEvent::CloseWrite { .. } => PostScan::QuarantineUnderGate,
        FileEvent::Execute { .. } => PostScan::Report,
        _ => PostScan::None,
    }
}

/// The fanotify loop's response side, the same as the daemon's.
///
/// P010 L0 2.4: the ransomware detector gets every event with the PID the
/// reader reported, and with `--block` a close-write result goes through the
/// automatic-action gate for quarantine (never deletion, L0 5.2). Nothing here
/// spawns a process (4g-F1 rule S4).
#[cfg(any(target_os = "linux", test))]
struct FanotifyResponse {
    detector: RansomwareDetector,
    /// The trusted data directory to quarantine into: set only with
    /// `--block` and an engine that is not report-only.
    quarantine_dir: Option<PathBuf>,
    /// The scan configuration's `max_file_size` (design 15.2 item 2).
    max_file_size: u64,
}

#[cfg(any(target_os = "linux", test))]
impl FanotifyResponse {
    fn new(block_mode: bool, engine: &ScanEngine, trust: &DataDirTrust) -> Self {
        let quarantine_dir = trust
            .trusted_dir()
            .filter(|_| block_mode && !engine.report_only())
            .map(Path::to_path_buf);
        Self {
            detector: RansomwareDetector::new(RansomwareConfig::default()),
            quarantine_dir,
            max_file_size: engine.config().max_file_size,
        }
    }

    /// Feed one event to the ransomware detector and report its verdict.
    fn observe(&mut self, event: &FileEvent) -> RansomwareVerdict {
        let verdict = self.detector.on_file_event(event);
        report_ransomware(&verdict);
        verdict
    }

    /// Quarantine the scanned file of a close-write when the gate permits it.
    ///
    /// Only with `--block`, bound to the scanned file's stamp. Returns whether
    /// it tried.
    fn quarantine_if_permitted(&self, result: &prx_sd_core::ScanResult, path: &Path) -> bool {
        let Some(dir) = self.quarantine_dir.as_deref() else {
            return false;
        };
        let threat_name = result.threat_name.as_deref().unwrap_or("Unknown Threat");
        super::daemon::auto_quarantine_if_permitted(true, result, path, threat_name, dir, self.max_file_size)
    }
}

/// Print one fanotify post-scan result line.
#[cfg(target_os = "linux")]
fn print_fanotify_result(path: &Path, result: &prx_sd_core::ScanResult) {
    let level_str = match result.threat_level {
        ThreatLevel::Clean => format!("{}", "CLEAN".green()),
        ThreatLevel::Suspicious => format!("{}", "SUSPICIOUS".yellow().bold()),
        ThreatLevel::Malicious => format!("{}", "MALICIOUS".red().bold()),
    };
    let threat_info = result.threat_name.as_deref().map_or_default(|n| format!(" ({n})"));
    let shown_path = if crate::logredact::wanted() {
        crate::logredact::cut(&path.display().to_string())
    } else {
        path.display().to_string()
    };
    println!(
        "[FANOTIFY] {} {} → {}{}",
        chrono::Local::now().format("%H:%M:%S"),
        shown_path,
        level_str,
        threat_info,
    );
}

/// Why the `sd` binary is outside the install trust boundary (P010 B8).
///
/// `None` when it is inside: the file opened from the path is the running image
/// (`running_image`: same `(dev, ino)` as `/proc/self/exe`, L0 amendment L1-A1
/// 11.1 rule 4), owned by root, not writable by group or others, on a mount
/// whose ownership is believed, below directories that are owned by root and
/// not writable by group or others unless sticky.
#[cfg(any(target_os = "linux", test))]
fn binary_untrusted_reason(
    running_image: bool,
    file_uid: u32,
    file_mode: u32,
    mount_trusted: bool,
    dirs: impl IntoIterator<Item = (u32, u32)>,
) -> Option<&'static str> {
    if !running_image {
        Some("it is not the file this service runs from (replaced since the start, or the service runs from elsewhere)")
    } else if !mount_trusted {
        Some("its file system does not enforce ownership")
    } else if file_uid != 0 {
        Some("it is not owned by root")
    } else if file_mode & 0o022 != 0 {
        Some("it is writable by group or others")
    } else if dirs
        .into_iter()
        .any(|(uid, mode)| !prx_sd_core::datadir::ancestor_trusted(uid, mode, 0))
    {
        Some("a directory above it can be changed by a user other than root")
    } else {
        None
    }
}

/// The `sd` binary for the reader's pre-pass rule 3, when it is trusted.
///
/// P010 L0 section 4 and amendment L1-A1 11.1: opened before `fanotify_init`
/// without following links and held for the life of the service, when it passes
/// the install trust boundary ([`binary_untrusted_reason`]). Outside it, the
/// binary is logged and nothing is recorded: its execs are checked like any
/// other program's. (Hardened mode, which refuses to start instead, comes with
/// P010 L2.)
#[cfg(target_os = "linux")]
fn trusted_self_binary() -> Option<prx_sd_realtime::own_processes::SelfBinary> {
    use prx_sd_safefs::fsat;
    use std::os::unix::fs::MetadataExt as _;

    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(e) => {
            tracing::warn!(error = %e, "the sd binary cannot be located; its program starts are checked like any other");
            return None;
        }
    };
    let outside = |reason: &str| {
        tracing::warn!(
            binary = %exe.display(),
            reason,
            "the sd binary is outside the install trust boundary; its program starts are checked like any other"
        );
    };
    let (Some(parent), Some(name)) = (exe.parent(), exe.file_name()) else {
        outside("it has no parent directory");
        return None;
    };
    let walked = match fsat::walk(parent, 0) {
        Ok(walked) if walked.missing.is_empty() => walked,
        Ok(_) => {
            outside("its directory does not exist");
            return None;
        }
        Err(e) => {
            outside(&e.to_string());
            return None;
        }
    };
    let file = match fsat::open_file_nofollow(&walked.deepest, name) {
        Ok(file) => file,
        Err(e) => {
            outside(&e.to_string());
            return None;
        }
    };
    let meta = match file.metadata() {
        Ok(meta) if meta.is_file() => meta,
        Ok(_) => {
            outside("it is not a regular file");
            return None;
        }
        Err(e) => {
            outside(&e.to_string());
            return None;
        }
    };
    // The running image: stat follows the /proc/self/exe link to the inode
    // this process was started from.
    let running_image =
        std::fs::metadata("/proc/self/exe").is_ok_and(|exe| (exe.dev(), exe.ino()) == (meta.dev(), meta.ino()));
    let dirs = walked.chain.iter().map(|d| (d.uid, d.mode));
    if let Some(reason) = binary_untrusted_reason(
        running_image,
        meta.uid(),
        meta.mode(),
        walked.deepest.info().mount_trusted,
        dirs,
    ) {
        outside(reason);
        return None;
    }
    prx_sd_realtime::own_processes::SelfBinary::from_file(file)
        .inspect_err(|e| outside(&e.to_string()))
        .ok()
}

/// Try to start the fanotify-based monitor with pre-execution blocking support.
///
/// Returns `Ok(())` if fanotify started and ran until Ctrl+C.
/// Largest update file of a self-updating application that is scanned (as
/// the baseline's limit); a larger one is not learned.
#[cfg(target_os = "linux")]
const UPDATE_SCAN_MAX: u64 = 256 << 20;

/// Returns `Err` if fanotify is unavailable (no `CAP_SYS_ADMIN`, etc.).
#[cfg(target_os = "linux")]
async fn try_fanotify_monitor(
    paths: &[PathBuf],
    block_mode: bool,
    trust: &Arc<DataDirTrust>,
    b0: &B0Service,
) -> Result<()> {
    use prx_sd_realtime::linux::FanotifyMonitor;
    use prx_sd_realtime::monitor::FileSystemMonitor;

    use prx_sd_realtime::rule_k::{ExecRefusal, GateConfig, PostAction, RuleKGate, Scanners, post_action};

    let doc = super::read_config_json(trust);
    let config = build_config_from(trust, doc.as_ref());
    let engine = Arc::new(ScanEngine::new(config).context("failed to initialise scan engine")?);
    super::write_yara_summary(&engine);
    super::print_hash_db_notes(&engine);

    // Rule K (B0-L10). With block_mode, every exec of another process is
    // held for the gate, which answers within the exec budget: the hash
    // lookup over MD5, SHA-1 and SHA-256 with their sized entries (Lead
    // input MT-3) for a trusted or untracked program, the full local verdict
    // for an untrusted one (B0 active). A report-only engine (untrusted data
    // directory) never blocks (audit M1).
    let b0_rule_k = b0.rule_k();
    let follow = super::rule_k::KFollowUp {
        data_dir: trust.trusted_dir().map(Path::to_path_buf),
        max_file_size: engine.config().max_file_size,
    };
    let gate = if blocks_before_execution(block_mode, &engine) {
        let on_refusal = follow.clone();
        let lookup = b0_rule_k.as_ref().map(|k| Arc::clone(&k.lookup));
        let gate = RuleKGate::start(
            Scanners::in_process(super::rule_k::EngineExecScanner::new(Arc::clone(&engine))),
            lookup.as_ref(),
            move |r: ExecRefusal<super::rule_k::ScanEvidence>| on_refusal.on_refusal(&r),
            GateConfig::default(),
        )
        .context("start the rule K gate")?;
        tracing::info!(
            b0 = lookup.is_some(),
            unconfined_workers = gate.unconfined(),
            "rule K gate started"
        );
        Some(Arc::new(gate))
    } else {
        None
    };
    let mut monitor = FanotifyMonitor::new(4096);
    if let Some(gate) = &gate {
        monitor.set_rule_k(Arc::clone(gate))?;
    }
    // The B0 memory layer scans its triggers with this engine.
    b0.set_mem_scanner(Arc::new(super::rule_k::EngineMemScanner::new(
        Arc::clone(&engine),
        b0_rule_k.as_ref().map(|k| Arc::clone(&k.stopper)),
        follow.clone(),
    )));
    // And the updates of self-updating applications before they are trusted.
    let update_engine = Arc::clone(&engine);
    b0.set_file_scanner(Arc::new(move |file: &std::fs::File, path: &Path| {
        super::trust::scan_descriptor(&update_engine, file, path, UPDATE_SCAN_MAX)
    }));
    // Recorded before fanotify_init (P010 L0 section 4).
    if let Some(binary) = trusted_self_binary() {
        monitor.set_self_binary(binary)?;
    }
    // Coverage (P010 L0 2.2): network file systems only when configured.
    monitor.set_network_fs(super::config_realtime_network_fs(doc.as_ref()))?;

    monitor.start(paths).await.context("failed to start fanotify monitor")?;

    println!(
        "{} fanotify monitor started on {} path(s) (block={})",
        ">>>".green().bold(),
        paths.len(),
        block_mode,
    );
    for p in paths {
        println!("  {} {}", "Watching:".green(), p.display());
    }
    if let Some(coverage) = monitor.coverage() {
        println!(
            "  {} {}",
            "Coverage:".green(),
            super::status::coverage_summary(&coverage)
        );
    }

    // Listen for the stop signals before the monitor announces itself, so a
    // signal sent on the announcement takes the shutdown path.
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    println!(
        "\n{} Monitoring active. Press {} to stop.\n",
        ">>>".green().bold(),
        "Ctrl+C".bold()
    );

    let source = monitor
        .liveness()
        .context("fanotify monitor started without a source liveness")?;
    let own = fanotify_detect_only_reason(block_mode);
    let enforcement = EnforcementCell::detect_only(own);
    b0.bind(&enforcement, Some(own));
    // The control thread that keeps the marks is watched like the reader
    // (L2-M security check M3): a dead or hung one ends the service.
    let control = monitor
        .control_liveness()
        .context("fanotify monitor started without a control thread liveness")?;
    let mut guard = ServiceGuard::start_with_extra_sidecar(
        trust,
        watched_count(paths),
        BeaconBackend::Fanotify,
        enforcement,
        b0.cell(),
        source,
        None,
        Some((FANOTIFY_CONTROL, control, true)),
        b0.sidecar(),
    )
    .await?;
    // Only the service instance, the one that holds the status socket,
    // publishes its coverage for `sd status --verbose` (F6): a second root
    // monitor neither overwrites nor removes that record.
    if guard.owns_status_socket() {
        monitor.set_coverage_file(Some(PathBuf::from(prx_sd_realtime::coverage::COVERAGE_FILE)));
    }
    b0.monitor_ready();
    #[cfg(unix)]
    super::sdnotify::ready();

    // Drain events from the fanotify receiver. Permission events were
    // answered by the reader; the service's own events (its scans and its
    // quarantine writes) never arrive here (pre-pass, P010 L0 section 4).
    let mut response = FanotifyResponse::new(block_mode, &engine, trust);
    let rx = monitor.event_receiver_mut();
    loop {
        tokio::select! {
            step = guard.next(rx) => {
                let event = match step {
                    Step::Event(event) => event,
                    Step::Tick => continue,
                    Step::Failed(reason) => exit_on_source_failure(guard, reason),
                };
                response.observe(&event);
                let post_scan = fanotify_post_scan(&event);
                // `event` holds the file of an unreadable path until the
                // scan is done.
                let (file_path, may_quarantine) = fanotify_scan_target(&event);
                if post_scan == PostScan::None || !file_path.is_file() {
                    continue;
                }
                // Rule K's post path: the writer's tree, looked up now, before
                // the scan (the writer may exit meanwhile).
                let writer = match (&event, &b0_rule_k) {
                    (FileEvent::CloseWrite { pid, .. }, Some(k)) => k.lookup.governed_tree(*pid).map(|t| (*pid, t)),
                    _ => None,
                };
                guard.hold(SCAN_HOLD);
                match engine.scan_file(&file_path).await {
                    Ok(result) => {
                        print_fanotify_result(&file_path, &result);
                        if let (Some((pid, tree)), Some(k)) = (writer, &b0_rule_k) {
                            let verdict = super::rule_k::verdict_of(&result);
                            if let (PostAction::StopTreeAndQuarantine { tree_id }, prx_sd_realtime::rule_k::KVerdict::Refuse { threat, .. }) =
                                (post_action(&verdict, Some(tree)), &verdict)
                            {
                                guard.with_action_lease(|| {
                                    let queued = k.stopper.stop_tree(tree_id);
                                    tracing::warn!(tree_id, pid, path = %file_path.display(), threat = %threat, "rule K: governed tree wrote a known-bad file; stopping it");
                                    follow.tree_stopped(&file_path, threat, pid, tree_id, queued);
                                    if may_quarantine {
                                        let evidence = super::rule_k::ScanEvidence {
                                            stamp: result.file_stamp,
                                            detection_type: result
                                                .action_basis()
                                                .detection_type
                                                .map_or_else(|| "Unknown".to_owned(), |d| format!("{d:?}")),
                                        };
                                        follow.quarantine(&file_path, threat, Some(&evidence));
                                    } else {
                                        tracing::warn!(
                                            pid,
                                            "rule K: detected file whose path could not be read is not quarantined"
                                        );
                                    }
                                });
                                continue;
                            }
                        }
                        if post_scan == PostScan::QuarantineUnderGate {
                            if may_quarantine {
                                guard.with_action_lease(|| response.quarantine_if_permitted(&result, &file_path));
                            } else if result.threat_level != ThreatLevel::Clean {
                                tracing::warn!(
                                    pid = ?event.pid(),
                                    "a detected file whose path could not be read is not quarantined: there \
                                     is no path to move it from"
                                );
                            }
                        }
                    }
                    Err(e) => {
                        tracing::debug!(
                            path = %file_path.display(),
                            error = %e,
                            "failed to scan fanotify event"
                        );
                    }
                }
            }
            () = &mut shutdown => {
                println!("\n{} Shutting down fanotify monitor...", ">>>".yellow().bold());
                break;
            }
        }
    }

    drop(guard);
    b0.stop(StopKind::Deliberate);
    monitor.stop().await.ok();
    // Every exec still held is answered (allowed) as the gate stops.
    drop(gate);
    // `post_dropped` (L0 2.5): written or started files never passed on for
    // scanning because the event channel was full.
    println!(
        "{} fanotify monitor stopped (post_dropped={}).",
        ">>>".green().bold(),
        monitor.post_dropped()
    );
    Ok(())
}

/// Try to start the eBPF event monitor. Returns `Some(Result)` if eBPF was
/// explicitly requested or successfully started; `None` if auto-detect should
/// fall through to the notify backend.
#[cfg(all(target_os = "linux", feature = "ebpf"))]
async fn try_ebpf_monitor(
    backend: &MonitorBackend,
    policy_path: Option<&Path>,
    trust: &Arc<DataDirTrust>,
    b0: &B0Service,
) -> Option<Result<()>> {
    use prx_sd_realtime::ebpf;

    // Capability pre-check.
    if let Err(e) = ebpf::loader::check_capabilities() {
        if matches!(backend, MonitorBackend::Ebpf) {
            return Some(Err(e.context("eBPF capability check failed")));
        }
        tracing::info!("eBPF unavailable ({e:#}), falling back to notify backend");
        return None;
    }

    let mut policy_rules = None;
    let pipeline_result = if let Some(path) = policy_path {
        let engine = match ebpf::PolicyEngine::load_from_file(path) {
            Ok(e) => e,
            Err(e) => {
                return Some(Err(e.context(format!("failed to load eBPF policy: {}", path.display()))));
            }
        };

        println!(
            "  {} loaded {} rules from {}",
            "Policy:".cyan().bold(),
            engine.rule_count(),
            path.display(),
        );
        policy_rules = Some(engine.rule_count());

        let executor: std::sync::Arc<dyn ebpf::ActionExecutor> = match super::daemon::create_sd_executor(trust) {
            Ok(e) => e,
            Err(e) => {
                return Some(Err(e.context("failed to create action executor")));
            }
        };

        let config = ebpf::PolicyConfig {
            engine,
            executor,
            dispatcher_config: ebpf::DispatcherConfig::default(),
        };

        ebpf::EbpfPipeline::start_with_policy(8192, config)
    } else {
        ebpf::EbpfPipeline::start(8192)
    };

    let (mut pipeline, mut rx) = match pipeline_result {
        Ok(pair) => pair,
        Err(e) => {
            if matches!(backend, MonitorBackend::Ebpf) {
                return Some(Err(e.context("failed to start eBPF pipeline")));
            }
            tracing::info!("eBPF start failed ({e:#}), falling back to notify backend");
            return None;
        }
    };

    // Listen for the stop signals before the service starts and announces
    // itself, so a signal sent on the announcement takes the shutdown path.
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    // The programs load and attach in the reader thread: the status socket
    // starts only once they are attached (P002 batch 4g-F1). The eBPF
    // pipeline watches the whole system, one scope, and only with a policy
    // does it scan or act.
    let source = pipeline.liveness();
    let enforcement = detect_only_no_auth_source();
    b0.bind(&enforcement, Some(DetectOnlyReason::NoAuthSource));
    let started = when_source_ready(&source, SOURCE_READY_TIMEOUT, || {
        ServiceGuard::start(
            trust,
            ebpf_watching(policy_rules),
            BeaconBackend::Ebpf,
            enforcement.clone(),
            b0.cell(),
            source.clone(),
            None,
            b0.sidecar(),
        )
    })
    .await;
    let mut guard = match started.and_then(|guard| guard) {
        Ok(guard) => guard,
        Err(e) => {
            drop_detached(pipeline);
            if matches!(backend, MonitorBackend::Ebpf) {
                return Some(Err(e.context("failed to start eBPF pipeline")));
            }
            tracing::info!("eBPF start failed ({e:#}), falling back to notify backend");
            return None;
        }
    };

    b0.monitor_ready();
    #[cfg(unix)]
    super::sdnotify::ready();
    println!(
        "{} eBPF pipeline started — streaming events + correlation (Ctrl+C to stop)",
        ">>>".green().bold()
    );

    // Stream events + alerts until Ctrl+C.
    loop {
        tokio::select! {
            step = guard.next(&mut rx) => {
                let output = match step {
                    Step::Event(output) => output,
                    Step::Tick => continue,
                    Step::Failed(reason) => exit_on_source_failure(guard, reason),
                };
                match &output {
                    ebpf::PipelineOutput::Event(event) => {
                        println!(
                            "[{}] {}",
                            chrono::Local::now().format("%H:%M:%S"),
                            event,
                        );
                    }
                    ebpf::PipelineOutput::Alert(alert) => {
                        println!(
                            "[{}] {}",
                            chrono::Local::now().format("%H:%M:%S"),
                            format!("{alert}").red().bold(),
                        );
                    }
                    ebpf::PipelineOutput::Policy(policy_match) => {
                        println!(
                            "[{}] {}",
                            chrono::Local::now().format("%H:%M:%S"),
                            format!("{policy_match}").yellow().bold(),
                        );
                    }
                }
            }
            () = &mut shutdown => {
                println!("\n{} Shutting down eBPF monitor...", ">>>".yellow().bold());
                break;
            }
        }
    }

    drop(guard);
    b0.stop(StopKind::Deliberate);
    let snap = pipeline.metrics().snapshot();
    println!();
    println!("{snap}");
    pipeline.stop();
    println!("{} eBPF monitor stopped.", ">>>".green().bold());
    Some(Ok(()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// Audit M1: the fanotify hash checker is installed only for `--block`
    /// with an engine that is not report-only.
    #[cfg(unix)]
    #[test]
    fn hash_checker_only_for_block_with_a_trusted_data_dir() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("signatures")).unwrap();
        let trusted = ScanEngine::new(build_config(&super::super::decide_data_dir(dir.path()))).unwrap();
        assert!(blocks_before_execution(true, &trusted));
        assert!(!blocks_before_execution(false, &trusted));
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let untrusted = ScanEngine::new(build_config(&super::super::decide_data_dir(dir.path()))).unwrap();
        assert!(untrusted.report_only());
        assert!(!blocks_before_execution(true, &untrusted));
    }

    /// f3-12 (design 16.8): the engines the monitor and the daemon build on
    /// an untrusted data directory use only the built-in hashes and never
    /// open its signature database (nothing is created in `signatures/`);
    /// on a trusted one they use it.
    #[cfg(unix)]
    #[test]
    fn daemon_and_monitor_engines_use_builtin_on_untrusted() {
        use std::os::unix::fs::PermissionsExt as _;

        use prx_sd_core::{HashDbOffReason, HashDbState};
        const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("signatures")).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let trust = super::super::decide_data_dir(dir.path());
        for (who, config) in [
            ("monitor", build_config(&trust)),
            ("daemon", super::super::daemon::build_config(&trust)),
        ] {
            let engine = ScanEngine::new(config).unwrap();
            assert_eq!(
                engine.hash_db_state(),
                HashDbState::NotUsed {
                    reason: HashDbOffReason::DataDirUntrusted
                },
                "{who}"
            );
            assert!(engine.signatures.as_database().is_none(), "{who}");
            assert!(engine.scan_bytes(EICAR, "eicar").is_threat(), "{who}");
        }
        assert_eq!(
            std::fs::read_dir(dir.path().join("signatures")).unwrap().count(),
            0,
            "the signature database was opened"
        );

        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let trust = super::super::decide_data_dir(dir.path());
        if trust.is_trusted() {
            for config in [build_config(&trust), super::super::daemon::build_config(&trust)] {
                assert_eq!(ScanEngine::new(config).unwrap().hash_db_state(), HashDbState::Used);
            }
        }
    }
    use prx_sd_core::{Detection, DetectionType, LevelSource, ScanResult, Severity, ThreatLevel};

    #[test]
    fn monitor_block_never_downgrades_to_delete_on_notify() {
        let dir = tempfile::tempdir().unwrap();
        let info = Detection::new(DetectionType::YaraRule, Severity::Info, LevelSource::RuleSeverity, "P");
        let malicious = || ScanResult::detected("/x", ThreatLevel::Malicious, DetectionType::YaraRule, "M", vec![], 0);
        let cases = [
            ("info.bin", ScanResult::clean("/x", 0).with_detection(info), true),
            (
                "suspicious.bin",
                ScanResult::detected("/x", ThreatLevel::Suspicious, DetectionType::YaraRule, "S", vec![], 0),
                true,
            ),
            ("malicious_block_off.bin", malicious(), false),
            ("malicious.bin", malicious(), true),
        ];
        for (name, mut result, block) in cases {
            let path = dir.path().join(name);
            std::fs::write(&path, b"inert test content").unwrap();
            result.file_stamp = stamp_of(&path);
            assert!(!block_if_permitted(block, &result, &path), "{name}");
            assert!(path.exists(), "notify --block must never delete {name}");
        }
    }

    // ── fanotify parity (P010 L1) ────────────────────────────────────────

    /// One scan per write: a close-write is scanned and may be quarantined,
    /// an exec is scanned and reported, an open is not scanned.
    #[test]
    fn fanotify_post_scan_only_close_write_quarantines() {
        let path = PathBuf::from("/watched/f");
        let cases = [
            (
                FileEvent::CloseWrite {
                    path: path.clone(),
                    pid: 7,
                    file: None,
                },
                PostScan::QuarantineUnderGate,
            ),
            (
                FileEvent::Execute {
                    path: path.clone(),
                    pid: 7,
                    file: None,
                },
                PostScan::Report,
            ),
            (
                FileEvent::Open {
                    path: path.clone(),
                    pid: 7,
                },
                PostScan::None,
            ),
            (FileEvent::Modify { path }, PostScan::None),
        ];
        for (event, expected) in cases {
            assert_eq!(fanotify_post_scan(&event), expected, "{event:?}");
        }
    }

    /// N2: an event with a path is scanned by it and may be quarantined; an
    /// event whose path could not be read is scanned through the file it
    /// holds and is never quarantined.
    #[cfg(unix)]
    #[test]
    fn fanotify_scan_target_uses_the_held_file_without_a_path() {
        use std::os::fd::AsFd as _;
        use std::sync::atomic::AtomicUsize;
        let named = FileEvent::CloseWrite {
            path: PathBuf::from("/watched/f"),
            pid: 7,
            file: None,
        };
        assert_eq!(fanotify_scan_target(&named), (PathBuf::from("/watched/f"), true));

        let scratch = tempfile::tempfile().unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let file = prx_sd_realtime::event::EventFile::try_hold(scratch.as_fd(), &count, 1).unwrap();
        let expected = file.proc_path();
        let unnamed = FileEvent::CloseWrite {
            path: PathBuf::new(),
            pid: 7,
            file: Some(file),
        };
        let (target, may_quarantine) = fanotify_scan_target(&unnamed);
        assert_eq!(target, expected);
        assert!(target.starts_with("/proc/self/fd/"), "{}", target.display());
        assert!(!may_quarantine);
    }

    /// With `--block`, a close-write result is quarantined where the gate
    /// permits it.
    ///
    /// It is quarantined, not deleted, and only where the automatic-action gate
    /// permits it; without `--block` nothing is touched.
    #[test]
    fn fanotify_close_write_quarantine_follows_the_gate() {
        let data = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(data.path().join("signatures")).unwrap();
        let trust = super::super::decide_data_dir(data.path());
        let engine = ScanEngine::new(build_config(&trust)).unwrap();
        let watched = tempfile::tempdir().unwrap();
        let info = Detection::new(DetectionType::YaraRule, Severity::Info, LevelSource::RuleSeverity, "P");
        let malicious = || ScanResult::detected("/x", ThreatLevel::Malicious, DetectionType::YaraRule, "M", vec![], 0);
        let cases = [
            ("info.bin", ScanResult::clean("/x", 0).with_detection(info), true, true),
            (
                "suspicious.bin",
                ScanResult::detected("/x", ThreatLevel::Suspicious, DetectionType::YaraRule, "S", vec![], 0),
                true,
                true,
            ),
            ("malicious_block_off.bin", malicious(), false, true),
            ("malicious.bin", malicious(), true, false),
        ];
        for (name, mut result, block, stays) in cases {
            let response = FanotifyResponse::new(block, &engine, &trust);
            let path = watched.path().join(name);
            std::fs::write(&path, b"inert test content").unwrap();
            result.file_stamp = stamp_of(&path);
            assert_eq!(response.quarantine_if_permitted(&result, &path), !stays, "{name}");
            assert_eq!(path.exists(), stays, "{name}");
        }
        let vault = prx_sd_quarantine::Quarantine::new(data.path().join("quarantine")).unwrap();
        assert_eq!(
            vault.list().unwrap().len(),
            1,
            "exactly the malicious file is in the vault"
        );
    }

    /// The fanotify loop feeds the detector the writer's PID.
    ///
    /// Writes of one process are therefore counted together (unit side of
    /// `ransomware_detector_gets_real_pids_from_fanotify`).
    #[test]
    fn fanotify_events_reach_the_ransomware_detector_with_their_pid() {
        let mut response = FanotifyResponse {
            detector: RansomwareDetector::new(RansomwareConfig {
                modification_threshold: 3,
                ..RansomwareConfig::default()
            }),
            quarantine_dir: None,
            max_file_size: 0,
        };
        let mut last = RansomwareVerdict::Clean;
        for i in 0..3 {
            let event = FileEvent::CloseWrite {
                path: PathBuf::from(format!("/watched/f{i}")),
                pid: 4242,
                file: None,
            };
            last = response.observe(&event);
        }
        assert!(
            matches!(last, RansomwareVerdict::Suspicious { pid: 4242, .. }),
            "{last:?}"
        );
        // A close-write without a PID (notify) is not counted under 4242.
        let unattributed = FileEvent::CloseWrite {
            path: PathBuf::from("/watched/g"),
            pid: 0,
            file: None,
        };
        assert_eq!(response.observe(&unattributed), RansomwareVerdict::Clean);
    }

    /// P010 B8 for the `sd` binary whose exec the reader allows.
    #[test]
    fn binary_trust_boundary_rules() {
        let none = Vec::<(u32, u32)>::new;
        assert_eq!(
            binary_untrusted_reason(true, 0, 0o100_755, true, [(0, 0o40_755), (0, 0o41_777)]),
            None
        );
        assert!(binary_untrusted_reason(true, 0, 0o100_755, false, none()).is_some());
        assert!(binary_untrusted_reason(true, 1000, 0o100_755, true, none()).is_some());
        assert!(binary_untrusted_reason(true, 0, 0o100_775, true, none()).is_some());
        assert!(binary_untrusted_reason(true, 0, 0o100_757, true, none()).is_some());
        assert!(binary_untrusted_reason(true, 0, 0o100_755, true, [(1000, 0o40_755)]).is_some());
        assert!(binary_untrusted_reason(true, 0, 0o100_755, true, [(0, 0o40_777)]).is_some());
    }

    /// L1-A1 11.1 rule 4: a file at the path that is not the running image
    /// is outside the boundary, whatever its owner and mode.
    #[test]
    fn self_binary_must_be_the_running_image() {
        let trusted_dirs = [(0, 0o40_755)];
        assert_eq!(binary_untrusted_reason(true, 0, 0o100_755, true, trusted_dirs), None);
        let reason = binary_untrusted_reason(false, 0, 0o100_755, true, trusted_dirs);
        assert!(
            reason.is_some_and(|r| r.contains("not the file this service runs from")),
            "{reason:?}"
        );
    }

    fn stamp_of(path: &Path) -> Option<FileStamp> {
        FileStamp::of(&std::fs::metadata(path).unwrap())
    }

    #[cfg(unix)]
    #[test]
    fn block_file_refuses_without_stamp() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("detected.bin");
        std::fs::write(&path, b"inert test content").unwrap();
        assert_eq!(block_file(&path, None), BlockOutcome::NoIdentity);
        assert!(path.exists());
        // Through the notify path as well: unsupported, the file stays.
        let result = ScanResult::detected(&path, ThreatLevel::Malicious, DetectionType::YaraRule, "M", vec![], 0);
        assert!(!block_if_permitted(true, &result, &path));
        assert!(path.exists());
    }

    #[test]
    fn monitor_verdict_shows_skipped_oversized_file_not_clean() {
        let skipped = ScanResult::skipped(
            "/tmp/huge.bin",
            prx_sd_core::SkipReason::TooLarge {
                limit: 100 * 1024 * 1024,
            },
        );
        let (label, detail) = format_monitor_verdict(&skipped);
        assert!(
            label.contains("SKIPPED"),
            "oversized file must never display CLEAN: {label}"
        );
        assert!(!label.contains("CLEAN"), "{label}");
        assert!(
            detail.contains("large") || detail.contains("size") || detail.contains("limit"),
            "{detail}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn block_file_refuses_replaced_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("detected.bin");
        std::fs::write(&path, b"inert test content").unwrap();
        let stamp = stamp_of(&path);
        let saved = dir.path().join("saved.tmp");
        std::fs::write(&saved, b"clean data saved after the scan").unwrap();
        std::fs::rename(&saved, &path).unwrap();
        match block_file(&path, stamp) {
            BlockOutcome::NotRemoved(reason) => {
                assert!(reason.contains("is not the one that was scanned"), "{reason}");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(std::fs::read(&path).unwrap(), b"clean data saved after the scan");
    }

    #[test]
    fn block_file_with_matching_stamp_removes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("detected.bin");
        std::fs::write(&path, b"inert test content").unwrap();
        let outcome = block_file(&path, stamp_of(&path));
        assert!(matches!(outcome, BlockOutcome::Removed { .. }), "{outcome:?}");
        #[cfg(unix)]
        assert_eq!(outcome, BlockOutcome::Removed { other_links: Some(0) });
        assert!(!path.exists());
    }

    /// The stop listeners exist as soon as `shutdown_signal` returns: a
    /// SIGTERM sent before its future is first polled is kept and resolves
    /// it, instead of ending the process by the default disposition (as a
    /// SIGTERM sent on the "Monitoring active" line did while the listener
    /// was installed only on the first poll).
    #[cfg(unix)]
    #[tokio::test]
    async fn sigterm_before_first_poll_takes_the_shutdown_path() {
        let shutdown = shutdown_signal();
        let status = std::process::Command::new("kill")
            .args(["-TERM", &std::process::id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
        tokio::time::timeout(Duration::from_secs(30), shutdown).await.unwrap();
    }

    /// A run that is not root binds no status socket, and still gets a
    /// fresh heartbeat to stamp (P002 batch 4g).
    #[cfg(unix)]
    #[tokio::test]
    async fn start_beacon_binds_nothing_without_root() {
        let dir = tempfile::tempdir().unwrap();
        let sdk = prx_sd_sdk::Sdk::open(prx_sd_sdk::SdkOptions::new(dir.path())).unwrap();
        if sdk.privilege() == prx_sd_sdk::Privilege::Root {
            // As root the beacon binds the system socket: covered by the
            // root container test of the SDK.
            return;
        }
        let (_stamp, source) = source_liveness(false);
        let (heartbeat, beacon) = start_beacon(
            &DataDirTrust::assess(dir.path()),
            1,
            BeaconBackend::Notify,
            detect_only_no_auth_source(),
            B0Cell::off(),
            source,
        )
        .await;
        assert!(beacon.is_none());
        heartbeat.stamp();
    }

    /// No back end reports blocking before P010 L2 (contract A29b C6):
    /// notify, eBPF and `sd daemon` lack an authorisation source; fanotify
    /// without `--block` has blocking off, and with it cannot reach a
    /// verdict yet.
    #[test]
    fn enforcement_until_l2_is_detect_only_for_every_back_end() {
        assert_eq!(
            detect_only_no_auth_source(),
            EnforcementCell::detect_only(DetectOnlyReason::NoAuthSource)
        );
        assert_ne!(detect_only_no_auth_source(), EnforcementCell::blocking());
        assert_eq!(fanotify_detect_only_reason(false), DetectOnlyReason::BlockOff);
        assert_eq!(fanotify_detect_only_reason(true), DetectOnlyReason::VerdictUnavailable);
    }

    // ── Service guard (P002 batch 4g-F1) ────────────────────────────────

    const LONG: GuardLimits = GuardLimits {
        tick: Duration::from_secs(3600),
        wedged: SOURCE_WEDGED,
    };

    fn guard_for(source: &SourceLiveness, limits: GuardLimits) -> ServiceGuard {
        ServiceGuard::new(
            Heartbeat::with_source(source.clone()),
            Some(source.clone()),
            None,
            BeaconBackend::Notify,
            None,
            limits,
        )
    }

    /// Audit F7: the quarantine after a scan runs under a lease renewed for
    /// it, not under what is left of the scan's.
    #[tokio::test]
    async fn quarantine_runs_under_a_renewed_lease() {
        let heartbeat = Heartbeat::new();
        let guard = ServiceGuard::new(heartbeat.clone(), None, None, BeaconBackend::Fanotify, None, LONG);
        // A scan that used up its lease.
        guard.hold(Duration::from_millis(20));
        std::thread::sleep(Duration::from_millis(80));
        assert!(heartbeat.loop_age_ms() >= 40, "the scan lease did not run out");
        // The action sees a fresh lease that outlasts it.
        let age_during_action = guard.with_action_lease(|| {
            std::thread::sleep(Duration::from_millis(50));
            heartbeat.loop_age_ms()
        });
        assert_eq!(age_during_action, 0, "the quarantine ran without a renewed lease");
    }

    /// The first step that is not a tick, within `limit`.
    async fn first_non_tick<T: std::fmt::Debug>(
        guard: &mut ServiceGuard,
        rx: &mut mpsc::Receiver<T>,
        limit: Duration,
    ) -> Step<T> {
        tokio::time::timeout(limit, async {
            loop {
                match guard.next(rx).await {
                    Step::Tick => {}
                    other => return other,
                }
            }
        })
        .await
        .expect("no event or failure in time")
    }

    #[tokio::test]
    async fn service_guard_fails_on_dead_source() {
        let (stamp, source) = source_liveness(true);
        let mut guard = guard_for(&source, LONG);
        let (_tx, mut rx) = mpsc::channel::<u8>(1);
        let killer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            drop(stamp);
        });
        let step = first_non_tick(&mut guard, &mut rx, Duration::from_secs(1)).await;
        assert!(matches!(step, Step::Failed(SourceFailure::Dead)), "{step:?}");
        killer.await.unwrap();
    }

    #[tokio::test]
    async fn service_guard_fails_on_closed_channel() {
        let (_stamp, source) = source_liveness(false);
        let mut guard = guard_for(&source, LONG);
        let (tx, mut rx) = mpsc::channel::<u8>(4);
        tx.send(7).await.unwrap();
        drop(tx);
        // Queued events still come first.
        let step = first_non_tick(&mut guard, &mut rx, Duration::from_secs(1)).await;
        assert!(matches!(step, Step::Event(7)), "{step:?}");
        let step = first_non_tick(&mut guard, &mut rx, Duration::from_secs(1)).await;
        assert!(matches!(step, Step::Failed(SourceFailure::ChannelClosed)), "{step:?}");
    }

    #[tokio::test]
    async fn service_guard_fails_on_wedged_source() {
        let (_stamp, source) = source_liveness(true);
        let limits = GuardLimits {
            tick: Duration::from_millis(50),
            wedged: Duration::from_millis(200),
        };
        let mut guard = guard_for(&source, limits);
        let (_tx, mut rx) = mpsc::channel::<u8>(1);
        let step = first_non_tick(&mut guard, &mut rx, Duration::from_secs(2)).await;
        match step {
            Step::Failed(SourceFailure::Wedged { age_ms }) => assert!(age_ms > 200, "{age_ms}"),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn service_guard_idle_death_only_source_never_wedges() {
        let (_stamp, source) = source_liveness(false);
        let limits = GuardLimits {
            tick: Duration::from_millis(20),
            wedged: Duration::from_millis(30),
        };
        let mut guard = guard_for(&source, limits);
        let (_tx, mut rx) = mpsc::channel::<u8>(1);
        for _ in 0..15 {
            let step = tokio::time::timeout(Duration::from_secs(1), guard.next(&mut rx))
                .await
                .unwrap();
            assert!(matches!(step, Step::Tick), "{step:?}");
        }
    }

    #[tokio::test]
    async fn service_guard_sidecar_is_fatal_only_without_fail_open() {
        let (_stamp, source) = source_liveness(false);
        let (_tx, mut rx) = mpsc::channel::<u8>(1);

        // Fail-open: logged, no longer watched, the loop goes on.
        let mut guard = guard_for(&source, LONG);
        let (sidecar_stamp, sidecar) = source_liveness(true);
        guard.watch_sidecar("ebpf", sidecar, false);
        drop(sidecar_stamp);
        let step = tokio::time::timeout(Duration::from_millis(200), guard.next(&mut rx)).await;
        assert!(step.is_err(), "fail-open sidecar death ended the loop: {step:?}");
        assert!(guard.sidecar.is_none());

        // Fatal: the sidecar's death is the service's failure.
        let mut guard = guard_for(&source, LONG);
        let (sidecar_stamp, sidecar) = source_liveness(true);
        guard.watch_sidecar("ebpf", sidecar, true);
        drop(sidecar_stamp);
        let step = first_non_tick(&mut guard, &mut rx, Duration::from_secs(1)).await;
        assert!(matches!(step, Step::Failed(SourceFailure::Dead)), "{step:?}");
        assert_eq!(guard.backend, "ebpf");
    }

    /// L2-M security check M3: the fanotify control thread is a fatal second
    /// source. A stamp that goes stale (a hung control thread) ends the
    /// service, under its name; so does its death. A guard without a status
    /// socket is not the service instance and publishes no coverage record.
    #[tokio::test]
    async fn service_guard_ends_on_a_stale_fanotify_control_thread() {
        let (_stamp, source) = source_liveness(false);
        let (_tx, mut rx) = mpsc::channel::<u8>(1);
        let limits = GuardLimits {
            tick: Duration::from_millis(20),
            wedged: Duration::from_millis(100),
        };
        let mut guard = guard_for(&source, limits);
        assert!(!guard.owns_status_socket());
        let (_control_stamp, control) = source_liveness(true);
        guard.watch_sidecar(FANOTIFY_CONTROL, control, true);
        let step = first_non_tick(&mut guard, &mut rx, Duration::from_secs(2)).await;
        assert!(matches!(step, Step::Failed(SourceFailure::Wedged { .. })), "{step:?}");
        assert_eq!(guard.backend, FANOTIFY_CONTROL);

        let mut guard = guard_for(&source, LONG);
        let (control_stamp, control) = source_liveness(true);
        guard.watch_sidecar(FANOTIFY_CONTROL, control, true);
        drop(control_stamp);
        let step = first_non_tick(&mut guard, &mut rx, Duration::from_secs(1)).await;
        assert!(matches!(step, Step::Failed(SourceFailure::Dead)), "{step:?}");
        assert_eq!(guard.backend, FANOTIFY_CONTROL);
    }

    /// A link to a fresh `run` directory owned by and served by this uid.
    #[cfg(unix)]
    fn own_link(root: &Path) -> prx_sd_sdk::ServiceLink {
        use std::os::unix::fs::MetadataExt as _;
        let uid = std::fs::metadata(root).unwrap().uid();
        prx_sd_sdk::ServiceLink::at(root.join("run"), uid, uid)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn service_guard_failure_removes_status_socket() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let data = root.join("data");
        std::fs::create_dir(&data).unwrap();
        let pid_file = data.join("prx-sd.pid");
        std::fs::write(&pid_file, std::process::id().to_string()).unwrap();
        let link = own_link(&root);

        let (stamp, source) = source_liveness(false);
        let heartbeat = Heartbeat::with_source(source.clone());
        let beacon = ServiceBeacon::start_at(
            &link,
            BeaconInfo::new(&data, 1, BeaconBackend::Notify),
            heartbeat.clone(),
        )
        .await
        .unwrap();
        let socket = beacon.socket_path().to_path_buf();
        assert!(socket.exists());
        let mut guard = ServiceGuard::new(
            heartbeat,
            Some(source),
            Some(beacon),
            BeaconBackend::Notify,
            Some(pid_file.clone()),
            LONG,
        );
        let (_tx, mut rx) = mpsc::channel::<u8>(1);
        drop(stamp);
        let Step::Failed(reason) = first_non_tick(&mut guard, &mut rx, Duration::from_secs(1)).await else {
            panic!("no failure");
        };
        guard.fail(reason);
        assert!(!socket.exists(), "the status socket survived the failure");
        assert!(!pid_file.exists(), "the PID file survived the failure");
        assert!(guard.beacon.is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn beacon_not_started_when_source_never_ready() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let data = root.join("data");
        std::fs::create_dir(&data).unwrap();
        let link = own_link(&root);
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let start = |source: SourceLiveness| {
            let link = link.clone();
            let data = data.clone();
            let calls = std::sync::Arc::clone(&calls);
            move || async move {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                ServiceBeacon::start_at(
                    &link,
                    BeaconInfo::new(&data, 0, BeaconBackend::Ebpf),
                    Heartbeat::with_source(source),
                )
                .await
                .unwrap()
            }
        };

        // Alive but never ready: the start-up error, nothing bound.
        let (_stamp, source) = source_liveness(true);
        let started = when_source_ready(&source, Duration::from_millis(100), start(source.clone())).await;
        let err = started.expect_err("started without ready");
        assert!(err.to_string().contains("not attached within"), "{err:#}");
        assert!(!link.socket_path().exists());

        // Dead before ready: the start-up error, nothing bound.
        let (stamp, source) = source_liveness(true);
        drop(stamp);
        let started = when_source_ready(&source, SOURCE_READY_TIMEOUT, start(source.clone())).await;
        let err = started.expect_err("started for a dead source");
        assert!(err.to_string().contains("failed to load or attach"), "{err:#}");
        assert!(!link.socket_path().exists());
        // A beacon started early and dropped on the error path would remove
        // its socket again: the start must not have run at all.
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        // Ready: the beacon starts.
        let (stamp, source) = source_liveness(true);
        stamp.ready();
        let beacon = when_source_ready(&source, SOURCE_READY_TIMEOUT, start(source.clone()))
            .await
            .unwrap();
        assert!(beacon.socket_path().exists());
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn auto_backend_order_prefers_fanotify_without_policy() {
        assert!(matches!(
            auto_backend_order(false),
            [MonitorBackend::Fanotify, MonitorBackend::Ebpf, MonitorBackend::Notify]
        ));
        assert!(matches!(
            auto_backend_order(true),
            [MonitorBackend::Ebpf, MonitorBackend::Fanotify, MonitorBackend::Notify]
        ));
    }

    #[test]
    fn ebpf_watching_counts_policy_scope() {
        assert_eq!(ebpf_watching(None), 0);
        assert_eq!(ebpf_watching(Some(0)), 0);
        assert_eq!(ebpf_watching(Some(3)), 1);
    }

    #[test]
    fn notify_events_map_to_file_events() {
        use notify::EventKind;
        use notify::event::{AccessKind, AccessMode, CreateKind, ModifyKind, RemoveKind, RenameMode};
        let ev = |kind, paths: &[&str]| {
            let mut e = notify::Event::new(kind);
            for p in paths {
                e = e.add_path(std::path::PathBuf::from(p));
            }
            e
        };
        let created = notify_to_file_events(&ev(EventKind::Create(CreateKind::File), &["/a"]));
        assert!(matches!(created.as_slice(), [FileEvent::Create { .. }]));
        let modified = notify_to_file_events(&ev(EventKind::Modify(ModifyKind::Any), &["/a"]));
        assert!(matches!(modified.as_slice(), [FileEvent::Modify { .. }]));
        let renamed = notify_to_file_events(&ev(
            EventKind::Modify(ModifyKind::Name(RenameMode::Both)),
            &["/f", "/t"],
        ));
        assert!(matches!(renamed.as_slice(), [FileEvent::Rename { from, to, .. }]
            if from == &std::path::PathBuf::from("/f") && to == &std::path::PathBuf::from("/t")));
        let renamed_from = notify_to_file_events(&ev(EventKind::Modify(ModifyKind::Name(RenameMode::From)), &["/f"]));
        assert!(matches!(renamed_from.as_slice(), [FileEvent::Modify { .. }]));
        let removed = notify_to_file_events(&ev(EventKind::Remove(RemoveKind::File), &["/a"]));
        assert!(matches!(removed.as_slice(), [FileEvent::Delete { .. }]));
        let closed = notify_to_file_events(&ev(EventKind::Access(AccessKind::Close(AccessMode::Write)), &["/a"]));
        assert!(matches!(closed.as_slice(), [FileEvent::CloseWrite { .. }]));
    }
}
