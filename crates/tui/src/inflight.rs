//! State-changing SDK calls in flight (plan batch 4b, watchdog rule): the
//! watchdog's `process::exit` and the normal quit never cut a call that
//! changes state on disk and whose interruption is not proven harmless. Such
//! a call holds an [`InFlightGuard`] for as long as it runs; the watchdog
//! (after its first deadline) and the quit path wait for the count to reach
//! zero, up to a second deadline, before the process ends.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// The second deadline: how long an ending process waits for state-changing
/// calls (plan batch 4b).
pub const BOUND: Duration = Duration::from_secs(10);

/// How often the waiters look at the count.
const POLL: Duration = Duration::from_millis(10);

/// The number of state-changing calls running.
#[derive(Debug, Default)]
pub struct InFlightWrites {
    count: AtomicUsize,
}

impl InFlightWrites {
    /// Register a call; it counts until the guard is dropped.
    pub fn begin(self: &Arc<Self>) -> InFlightGuard {
        self.count.fetch_add(1, Ordering::SeqCst);
        InFlightGuard(Arc::clone(self))
    }

    /// Calls running now.
    pub fn count(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }

    /// Wait on a thread of its own until no call runs, or `bound` passes;
    /// `true` when none runs.
    pub fn wait_idle_blocking(&self, bound: Duration) -> bool {
        let deadline = Instant::now() + bound;
        while self.count() > 0 {
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(POLL);
        }
        true
    }

    /// Wait in a task until no call runs, or `bound` passes; `true` when
    /// none runs.
    pub async fn wait_idle(&self, bound: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + bound;
        while self.count() > 0 {
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(POLL).await;
        }
        true
    }
}

/// Keeps one call registered while it lives.
#[derive(Debug)]
pub struct InFlightGuard(Arc<InFlightWrites>);

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.0.count.fetch_sub(1, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_counts_until_dropped() {
        let writes = Arc::new(InFlightWrites::default());
        assert_eq!(writes.count(), 0);
        let a = writes.begin();
        let b = writes.begin();
        assert_eq!(writes.count(), 2);
        assert!(!writes.wait_idle_blocking(Duration::from_millis(30)));
        drop(a);
        assert_eq!(writes.count(), 1);
        let waiter = {
            let writes = Arc::clone(&writes);
            std::thread::spawn(move || writes.wait_idle_blocking(Duration::from_secs(5)))
        };
        std::thread::sleep(Duration::from_millis(30));
        drop(b);
        assert!(waiter.join().unwrap());
        assert!(writes.wait_idle_blocking(Duration::ZERO));
    }

    #[tokio::test]
    async fn async_wait_ends_at_zero_or_at_the_bound() {
        let writes = Arc::new(InFlightWrites::default());
        let guard = writes.begin();
        assert!(!writes.wait_idle(Duration::from_millis(30)).await);
        let release = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            drop(guard);
        });
        assert!(writes.wait_idle(Duration::from_secs(5)).await);
        release.await.unwrap();
    }
}
