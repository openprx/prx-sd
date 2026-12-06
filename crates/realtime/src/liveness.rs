//! Liveness of a monitoring source (P002 batch 4g-F1).
//!
//! A source (the fanotify reader thread, the `notify` event handler, the eBPF
//! ring-buffer reader) owns the writer half, [`SourceStamp`]. The writer half
//! is not `Clone` and dies with the source: dropping it, by return, `break` or
//! unwinding, marks the source dead and wakes every waiter. A source that can
//! loop while idle also stamps on each iteration, so idle time proves liveness
//! without events. The reader half, [`SourceLiveness`], is a cheap clone that
//! the service loop and the status socket read.
//!
//! Ages are measured with [`Instant`] from the creation of the pair, never
//! with wall time: a clock jump must neither fake a fresh nor a dead source.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::Notify;

#[derive(Debug)]
struct Shared {
    /// Creation time; every stamp is milliseconds since then.
    base: Instant,
    /// Milliseconds since `base` at the last stamp.
    last_ms: AtomicU64,
    /// Whether the source stamps while idle (fanotify, eBPF) or can only
    /// report its death (notify).
    idle_stamping: bool,
    ready: AtomicBool,
    dead: AtomicBool,
    /// Woken on `ready` and on death.
    changed: Notify,
}

impl Shared {
    fn ms_at(&self, now: Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(self.base).as_millis()).unwrap_or(u64::MAX)
    }
}

/// Writer half, owned by the source. Dropping it marks the source dead.
#[derive(Debug)]
pub struct SourceStamp(Arc<Shared>);

impl SourceStamp {
    /// Record that the source is alive. Only idle-capable sources need to
    /// call it; for a death-only source the age is never reported.
    pub fn stamp(&self) {
        self.0.last_ms.store(self.0.ms_at(Instant::now()), Ordering::Release);
    }

    /// Start-up finished (for eBPF: programs attached, ring buffer built).
    /// Also stamps.
    pub fn ready(&self) {
        self.stamp();
        self.0.ready.store(true, Ordering::Release);
        self.0.changed.notify_waiters();
    }
}

impl Drop for SourceStamp {
    fn drop(&mut self) {
        self.0.dead.store(true, Ordering::Release);
        self.0.changed.notify_waiters();
    }
}

/// Reader half of a source's liveness. Cheap clone.
#[derive(Debug, Clone)]
pub struct SourceLiveness(Arc<Shared>);

impl SourceLiveness {
    /// Whether the source's [`SourceStamp`] has been dropped.
    pub fn is_dead(&self) -> bool {
        self.0.dead.load(Ordering::Acquire)
    }

    /// Milliseconds since the last stamp; `None` for death-only sources
    /// (notify). Callers check [`is_dead`](Self::is_dead) first.
    pub fn age_ms(&self) -> Option<u64> {
        self.age_ms_at(Instant::now())
    }

    /// [`age_ms`](Self::age_ms) as seen at `now`, for callers that evaluate
    /// several stamps at one instant (the status socket reports the older of
    /// the loop and the source stamp). An instant before the last stamp gives
    /// 0.
    pub fn age_ms_at(&self, now: Instant) -> Option<u64> {
        self.0
            .idle_stamping
            .then(|| self.0.ms_at(now).saturating_sub(self.0.last_ms.load(Ordering::Acquire)))
    }

    /// Resolves once the source is dead; at once if it already is.
    pub async fn dead(&self) {
        loop {
            let changed = self.0.changed.notified();
            tokio::pin!(changed);
            // Register before checking, so a death between the check and the
            // await is not missed.
            changed.as_mut().enable();
            if self.is_dead() {
                return;
            }
            changed.await;
        }
    }

    /// Wait up to `timeout` for the source to report [`SourceStamp::ready`].
    /// `false` on timeout or when the source died first.
    pub async fn ready(&self, timeout: Duration) -> bool {
        let wait = async {
            loop {
                let changed = self.0.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                if self.is_dead() || self.0.ready.load(Ordering::Acquire) {
                    return;
                }
                changed.await;
            }
        };
        let _ = tokio::time::timeout(timeout, wait).await;
        self.0.ready.load(Ordering::Acquire) && !self.is_dead()
    }
}

/// A new liveness pair, stamped now and not yet ready.
pub fn source_liveness(idle_stamping: bool) -> (SourceStamp, SourceLiveness) {
    let shared = Arc::new(Shared {
        base: Instant::now(),
        last_ms: AtomicU64::new(0),
        idle_stamping,
        ready: AtomicBool::new(false),
        dead: AtomicBool::new(false),
        changed: Notify::new(),
    });
    (SourceStamp(Arc::clone(&shared)), SourceLiveness(shared))
}

/// Spawn a named reader thread that owns the stamp.
///
/// Every exit path of `f` (return, `break`, unwinding) marks the source dead.
/// If the thread cannot be spawned, the stamp is dropped with the closure and
/// the error returned.
pub fn spawn_reader<F>(
    name: &str,
    idle_stamping: bool,
    f: F,
) -> std::io::Result<(std::thread::JoinHandle<()>, SourceLiveness)>
where
    F: FnOnce(SourceStamp) + Send + 'static,
{
    let (stamp, liveness) = source_liveness(idle_stamping);
    let handle = std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || f(stamp))?;
    Ok((handle, liveness))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    const DEAD_WITHIN: Duration = Duration::from_secs(1);

    #[tokio::test]
    async fn spawn_reader_error_return_marks_dead() {
        let (handle, liveness) = spawn_reader("test-reader", true, |stamp| {
            stamp.stamp();
            // An early error return: the stamp goes with the closure.
        })
        .unwrap();
        tokio::time::timeout(DEAD_WITHIN, liveness.dead())
            .await
            .expect("dead() did not resolve within 1 s");
        assert!(liveness.is_dead());
        handle.join().unwrap();
    }

    #[tokio::test]
    async fn spawn_reader_panic_marks_dead() {
        let (handle, liveness) = spawn_reader("test-reader-panic", true, |stamp| {
            stamp.stamp();
            panic!("injected reader panic");
        })
        .unwrap();
        tokio::time::timeout(DEAD_WITHIN, liveness.dead())
            .await
            .expect("dead() did not resolve within 1 s");
        assert!(liveness.is_dead());
        assert!(handle.join().is_err());
    }

    #[tokio::test]
    async fn source_ready_times_out_without_ready() {
        let (stamp, liveness) = source_liveness(true);
        let started = Instant::now();
        assert!(!liveness.ready(Duration::from_millis(100)).await);
        assert!(started.elapsed() >= Duration::from_millis(100));
        assert!(!liveness.is_dead());
        // Ready later: a fresh wait sees it at once.
        stamp.ready();
        assert!(liveness.ready(Duration::from_millis(10)).await);
    }

    #[tokio::test]
    async fn source_ready_false_when_dead_before_ready() {
        let (stamp, liveness) = source_liveness(true);
        let waiter = tokio::spawn({
            let liveness = liveness.clone();
            async move { liveness.ready(Duration::from_secs(30)).await }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(stamp);
        let ready = tokio::time::timeout(DEAD_WITHIN, waiter)
            .await
            .expect("ready() did not return on death")
            .unwrap();
        assert!(!ready);
        // Ready and then dead is not ready either.
        let (stamp, liveness) = source_liveness(true);
        stamp.ready();
        drop(stamp);
        assert!(!liveness.ready(Duration::from_millis(10)).await);
    }

    #[test]
    fn source_age_grows_without_stamp_and_resets_on_stamp() {
        let (stamp, liveness) = source_liveness(true);
        std::thread::sleep(Duration::from_millis(60));
        let grown = liveness.age_ms().unwrap();
        assert!(grown >= 50, "{grown}");
        stamp.stamp();
        let reset = liveness.age_ms().unwrap();
        assert!(reset < grown, "{reset} >= {grown}");
        assert!(reset < 40, "{reset}");
        // Evaluated at a later instant.
        let later = Instant::now() + Duration::from_secs(40);
        assert!(liveness.age_ms_at(later).unwrap() >= 40_000);
    }

    #[tokio::test]
    async fn death_only_source_reports_no_age() {
        let (stamp, liveness) = source_liveness(false);
        std::thread::sleep(Duration::from_millis(20));
        stamp.stamp();
        assert_eq!(liveness.age_ms(), None);
        assert_eq!(liveness.age_ms_at(Instant::now() + Duration::from_secs(3600)), None);
        assert!(!liveness.is_dead());
        drop(stamp);
        assert!(liveness.is_dead());
        tokio::time::timeout(DEAD_WITHIN, liveness.dead()).await.unwrap();
    }
}
