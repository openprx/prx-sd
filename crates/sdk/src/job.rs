//! Long-running operations: [`Job`], [`CancelToken`] and the per-kind slots.
//!
//! A job runs on the tokio runtime, streams events through a bounded channel,
//! and ends with a final event that carries the same value [`Job::wait`]
//! returns. Front ends `select!` on [`Job::next_event`].

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;

use crate::error::SdkError;

/// Capacity of every job's event channel. A consumer that stops reading
/// holds a job back once this many events are queued.
pub const EVENT_CAPACITY: usize = 1024;

/// Identifier of a job, unique per [`crate::Sdk`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct JobId(pub u64);

impl fmt::Display for JobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Kind of job; at most one job of each kind runs per [`crate::Sdk`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum JobKind {
    Scan,
    SignatureUpdate,
    AdblockSync,
    SessionMonitor,
    /// [`crate::Sdk::start_quarantine_migration`] (P010 C2-F).
    QuarantineMigration,
}

impl fmt::Display for JobKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Scan => "scan",
            Self::SignatureUpdate => "signature update",
            Self::AdblockSync => "adblock sync",
            Self::SessionMonitor => "session monitor",
            Self::QuarantineMigration => "quarantine migration",
        })
    }
}

#[derive(Debug, Default)]
struct CancelState {
    cancelled: AtomicBool,
    notify: Notify,
}

/// Cancellation flag of a job; cheap to clone and usable from any task or
/// thread.
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    state: Arc<CancelState>,
}

impl CancelToken {
    /// Request cancellation. Idempotent.
    pub fn cancel(&self) {
        self.state.cancelled.store(true, Ordering::SeqCst);
        self.state.notify.notify_waiters();
    }

    /// The flag itself, for engine code that polls an `AtomicBool`.
    pub(crate) fn flag(&self) -> &AtomicBool {
        &self.state.cancelled
    }

    /// Whether cancellation was requested.
    pub fn is_cancelled(&self) -> bool {
        self.state.cancelled.load(Ordering::SeqCst)
    }

    /// Wait until cancellation is requested.
    pub async fn cancelled(&self) {
        loop {
            let notified = self.state.notify.notified();
            tokio::pin!(notified);
            // Register before checking the flag so a concurrent `cancel` is
            // not missed.
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

/// A running operation with an event stream and a final result.
///
/// Dropping a `Job` cancels it.
#[derive(Debug)]
pub struct Job<E, R> {
    id: JobId,
    events: mpsc::Receiver<E>,
    cancel: CancelToken,
    handle: Option<JoinHandle<Result<R, SdkError>>>,
}

impl<E, R> Job<E, R> {
    /// The job's identifier.
    pub const fn id(&self) -> JobId {
        self.id
    }

    /// The next event; `None` after the final event (or after a failure,
    /// which [`Job::wait`] then reports).
    pub async fn next_event(&mut self) -> Option<E> {
        self.events.recv().await
    }

    /// Request cancellation. Idempotent.
    ///
    /// Cancelling does not drain the event channel: keep reading events (or
    /// call [`Job::wait`]), or drop the job.
    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    /// A token that cancels this job from another task.
    pub fn cancel_token(&self) -> CancelToken {
        self.cancel.clone()
    }

    /// Drain the remaining events and return the job's result.
    pub async fn wait(mut self) -> Result<R, SdkError> {
        while self.events.recv().await.is_some() {}
        let Some(handle) = self.handle.take() else {
            return Err(SdkError::Engine {
                context: "job".to_string(),
                message: "result already taken".to_string(),
            });
        };
        match handle.await {
            Ok(result) => result,
            Err(e) if e.is_cancelled() => Err(SdkError::Cancelled),
            Err(e) => Err(SdkError::Engine {
                context: "job task".to_string(),
                message: e.to_string(),
            }),
        }
    }
}

impl<E, R> Drop for Job<E, R> {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

pub use registry::JobRegistry;

/// Starting jobs: identifiers, one slot per [`JobKind`], the spawned task.
mod registry {
    use std::collections::HashSet;
    use std::future::Future;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use tokio::sync::mpsc;

    use super::{CancelToken, EVENT_CAPACITY, Job, JobId, JobKind};
    use crate::error::SdkError;

    /// What a job body gets: the event sender and its cancellation token.
    #[derive(Debug)]
    pub struct JobContext<E> {
        pub events: mpsc::Sender<E>,
        pub cancel: CancelToken,
    }

    /// Job identifiers and the job kinds currently running.
    #[derive(Debug, Default)]
    pub struct JobRegistry {
        next_id: AtomicU64,
        running: Arc<parking_lot::Mutex<HashSet<JobKind>>>,
    }

    /// Frees a job slot when dropped (job finished, failed or panicked).
    struct SlotGuard {
        running: Arc<parking_lot::Mutex<HashSet<JobKind>>>,
        kind: JobKind,
    }

    impl Drop for SlotGuard {
        fn drop(&mut self) {
            self.running.lock().remove(&self.kind);
        }
    }

    impl JobRegistry {
        /// Whether a job of `kind` is running.
        #[cfg(test)]
        pub fn is_running(&self, kind: JobKind) -> bool {
            self.running.lock().contains(&kind)
        }

        /// Start a job of `kind` on the current tokio runtime.
        ///
        /// `body` produces the result; `final_event` turns a copy of it into
        /// the final event, which is sent after every event the body sent and
        /// before [`Job::wait`] returns. A body that fails sends no final
        /// event. A second job of the same kind is refused with
        /// [`SdkError::Busy`] until the first one's task has ended.
        pub fn start<E, R, F, Fut>(
            &self,
            kind: JobKind,
            body: F,
            final_event: fn(R) -> E,
        ) -> Result<Job<E, R>, SdkError>
        where
            E: Send + 'static,
            R: Clone + Send + 'static,
            F: FnOnce(JobContext<E>) -> Fut,
            Fut: Future<Output = Result<R, SdkError>> + Send + 'static,
        {
            let runtime = tokio::runtime::Handle::try_current().map_err(|_| SdkError::NotSupported {
                what: "starting a job outside a tokio runtime",
                hint: "call from within a tokio runtime".to_string(),
            })?;

            if !self.running.lock().insert(kind) {
                return Err(SdkError::Busy { job: kind });
            }
            let guard = SlotGuard {
                running: Arc::clone(&self.running),
                kind,
            };
            let id = JobId(self.next_id.fetch_add(1, Ordering::Relaxed) + 1);

            let (tx, rx) = mpsc::channel(EVENT_CAPACITY);
            let cancel = CancelToken::default();
            let future = body(JobContext {
                events: tx.clone(),
                cancel: cancel.clone(),
            });
            let handle = runtime.spawn(async move {
                let _guard = guard;
                let result = future.await;
                if let Ok(value) = &result {
                    // The receiver may be gone (job dropped); the result stands.
                    let _ = tx.send(final_event(value.clone())).await;
                }
                result
            });

            Ok(Job {
                id,
                events: rx,
                cancel,
                handle: Some(handle),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Ev {
        Step(u64),
        Done(u64),
    }

    fn slots() -> JobRegistry {
        JobRegistry::default()
    }

    #[tokio::test]
    async fn job_streams_events_then_final_event_matching_wait() {
        let slots = slots();
        let mut job = slots
            .start(
                JobKind::Scan,
                |ctx| async move {
                    for i in 0..3 {
                        ctx.events.send(Ev::Step(i)).await.ok();
                    }
                    Ok(42_u64)
                },
                Ev::Done,
            )
            .unwrap();
        assert_eq!(job.id(), JobId(1));
        let mut seen = Vec::new();
        while let Some(ev) = job.next_event().await {
            seen.push(ev);
        }
        assert_eq!(seen, vec![Ev::Step(0), Ev::Step(1), Ev::Step(2), Ev::Done(42)]);
        assert_eq!(job.wait().await.unwrap(), 42);
    }

    #[tokio::test]
    async fn wait_drains_more_events_than_the_channel_holds() {
        let slots = slots();
        let job = slots
            .start(
                JobKind::Scan,
                |ctx| async move {
                    let n = u64::try_from(EVENT_CAPACITY).unwrap() * 3;
                    for i in 0..n {
                        ctx.events.send(Ev::Step(i)).await.ok();
                    }
                    Ok(n)
                },
                Ev::Done,
            )
            .unwrap();
        let result = tokio::time::timeout(Duration::from_secs(10), job.wait()).await;
        assert_eq!(result.unwrap().unwrap(), u64::try_from(EVENT_CAPACITY).unwrap() * 3);
    }

    #[tokio::test]
    async fn second_job_of_same_kind_is_busy_until_first_ends() {
        let slots = slots();
        let first = slots
            .start(
                JobKind::Scan,
                |ctx| async move {
                    ctx.cancel.cancelled().await;
                    Ok(0_u64)
                },
                Ev::Done,
            )
            .unwrap();
        let busy = slots.start(JobKind::Scan, |_| async { Ok(1_u64) }, Ev::Done);
        assert!(matches!(busy, Err(SdkError::Busy { job: JobKind::Scan })));

        // Another kind is independent.
        let other = slots
            .start(JobKind::SignatureUpdate, |_| async { Ok(2_u64) }, Ev::Done)
            .unwrap();
        assert_eq!(other.wait().await.unwrap(), 2);

        first.cancel();
        assert_eq!(first.wait().await.unwrap(), 0);
        let again = slots.start(JobKind::Scan, |_| async { Ok(5_u64) }, Ev::Done).unwrap();
        assert_eq!(again.wait().await.unwrap(), 5);
    }

    #[tokio::test]
    async fn cancel_token_from_another_task_and_drop_cancel() {
        let slots = slots();
        let job = slots
            .start(
                JobKind::Scan,
                |ctx| async move {
                    ctx.cancel.cancelled().await;
                    Err::<u64, _>(SdkError::Cancelled)
                },
                Ev::Done,
            )
            .unwrap();
        let token = job.cancel_token();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            token.cancel();
            token.cancel(); // idempotent
        });
        let result = tokio::time::timeout(Duration::from_secs(5), job.wait()).await.unwrap();
        assert!(matches!(result, Err(SdkError::Cancelled)));

        // Dropping a job cancels it and frees its slot.
        let observed = CancelToken::default();
        let seen = observed.clone();
        let job = slots
            .start(
                JobKind::Scan,
                |ctx| async move {
                    ctx.cancel.cancelled().await;
                    seen.cancel();
                    Ok(0_u64)
                },
                Ev::Done,
            )
            .unwrap();
        drop(job);
        tokio::time::timeout(Duration::from_secs(5), observed.cancelled())
            .await
            .unwrap();
        // The slot is freed once the task ends.
        tokio::time::timeout(Duration::from_secs(5), async {
            while slots.is_running(JobKind::Scan) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn failed_job_sends_no_final_event_and_frees_slot() {
        let slots = slots();
        let mut job = slots
            .start(
                JobKind::Scan,
                |ctx| async move {
                    ctx.events.send(Ev::Step(1)).await.ok();
                    Err::<u64, _>(SdkError::invalid("x", "bad"))
                },
                Ev::Done,
            )
            .unwrap();
        assert_eq!(job.next_event().await, Some(Ev::Step(1)));
        assert_eq!(job.next_event().await, None);
        assert!(matches!(job.wait().await, Err(SdkError::InvalidInput { .. })));
        assert!(!slots.is_running(JobKind::Scan));
    }

    #[test]
    fn spawn_outside_runtime_is_refused() {
        let slots = slots();
        let result = slots.start(JobKind::Scan, |_| async { Ok(0_u64) }, Ev::Done);
        assert!(matches!(result, Err(SdkError::NotSupported { .. })));
        assert!(!slots.is_running(JobKind::Scan));
    }

    #[test]
    fn cancel_token_is_send_sync_and_job_kind_serialises() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<CancelToken>();
        assert_send_sync::<Job<Ev, u64>>();
        assert_eq!(
            serde_json::to_value(JobKind::SignatureUpdate).unwrap(),
            "signature_update"
        );
    }
}
