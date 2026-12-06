//! Time seams: the wall clock and sleeping, replaced in tests.

use std::future::Future;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The wall clock in Unix seconds.
pub trait Clock {
    fn now_unix(&self) -> i64;
}

/// Sleeping between requests and during back-off.
pub trait Sleeper {
    fn sleep(&self, d: Duration) -> impl Future<Output = ()>;
}

/// The system clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
    }
}

/// Tokio's timer.
pub struct TokioSleeper;

impl Sleeper for TokioSleeper {
    async fn sleep(&self, d: Duration) {
        tokio::time::sleep(d).await;
    }
}

#[cfg(test)]
pub(crate) mod fake {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI64, Ordering};

    use parking_lot::Mutex;

    use super::*;

    /// A clock that advances only when slept on.
    #[derive(Clone)]
    pub struct FakeTime {
        pub now: Arc<AtomicI64>,
        pub sleeps: Arc<Mutex<Vec<Duration>>>,
    }

    impl FakeTime {
        pub fn at(unix: i64) -> Self {
            Self {
                now: Arc::new(AtomicI64::new(unix)),
                sleeps: Arc::new(Mutex::new(Vec::new())),
            }
        }

        pub fn advance(&self, secs: i64) {
            self.now.fetch_add(secs, Ordering::SeqCst);
        }
    }

    impl Clock for FakeTime {
        fn now_unix(&self) -> i64 {
            self.now.load(Ordering::SeqCst)
        }
    }

    impl Sleeper for FakeTime {
        async fn sleep(&self, d: Duration) {
            self.sleeps.lock().push(d);
            self.advance(i64::try_from(d.as_secs()).unwrap_or(0));
        }
    }
}
