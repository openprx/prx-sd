use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result};
use async_trait::async_trait;
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use tokio::sync::mpsc;

use crate::event::FileEvent;
use crate::liveness::{SourceLiveness, source_liveness};
use crate::monitor::FileSystemMonitor;

/// Cross-platform file system monitor using the `notify` crate.
///
/// This provides a fallback implementation that works on all major platforms
/// but does not support blocking (pre-access) decisions.
pub struct NotifyMonitor {
    watcher: Option<RecommendedWatcher>,
    tx: mpsc::Sender<FileEvent>,
    rx: mpsc::Receiver<FileEvent>,
    running: Arc<AtomicBool>,
    /// Liveness of the event handler, after `start`: it dies when the
    /// `notify` event thread drops the handler.
    liveness: Option<SourceLiveness>,
}

impl NotifyMonitor {
    /// Create a new `NotifyMonitor` with a buffered channel of the given capacity.
    pub fn new(channel_capacity: usize) -> Self {
        let (tx, rx) = mpsc::channel(channel_capacity);
        Self {
            watcher: None,
            tx,
            rx,
            running: Arc::new(AtomicBool::new(false)),
            liveness: None,
        }
    }

    /// Convert a `notify::Event` into one or more `FileEvent` values.
    fn convert_event(event: Event) -> Vec<FileEvent> {
        let mut results = Vec::new();

        for path in event.paths {
            let file_event = match event.kind {
                EventKind::Create(_) => Some(FileEvent::Create { path }),
                EventKind::Modify(_) => Some(FileEvent::Modify { path }),
                EventKind::Remove(_) => Some(FileEvent::Delete { path }),
                EventKind::Access(notify::event::AccessKind::Open(_)) => Some(FileEvent::Open { path, pid: 0 }),
                EventKind::Access(notify::event::AccessKind::Close(notify::event::AccessMode::Write)) => {
                    Some(FileEvent::CloseWrite {
                        path,
                        pid: 0,
                        file: None,
                    })
                }
                _ => None,
            };

            if let Some(fe) = file_event {
                results.push(fe);
            }
        }

        results
    }
}

#[async_trait]
impl FileSystemMonitor for NotifyMonitor {
    async fn start(&mut self, paths: &[PathBuf]) -> Result<()> {
        if self.running.load(Ordering::Acquire) {
            anyhow::bail!("monitor is already running");
        }

        let tx = self.tx.clone();
        let running = self.running.clone();
        // Death-only source: the handler owns the stamp, so the stamp dies
        // when the event thread drops the handler (P002 batch 4g-F1).
        let (stamp, liveness) = source_liveness(false);

        let mut watcher = notify::recommended_watcher(move |res: std::result::Result<Event, notify::Error>| {
            let _source = &stamp;
            if !running.load(Ordering::Relaxed) {
                return;
            }

            match res {
                Ok(event) => {
                    let file_events = Self::convert_event(event);
                    for fe in file_events {
                        // Use try_send to avoid blocking the notify thread.
                        // Events are dropped if the channel is full.
                        let _ = tx.try_send(fe);
                    }
                }
                Err(e) => {
                    tracing::error!("notify watcher error: {e}");
                }
            }
        })
        .context("failed to create notify watcher")?;

        for path in paths {
            watcher
                .watch(path, RecursiveMode::Recursive)
                .with_context(|| format!("failed to watch path: {}", path.display()))?;
        }

        self.running.store(true, Ordering::Release);
        self.watcher = Some(watcher);
        self.liveness = Some(liveness);

        tracing::info!("notify monitor started, watching {} path(s)", paths.len());

        Ok(())
    }

    async fn stop(&mut self) -> Result<()> {
        self.running.store(false, Ordering::Release);

        if let Some(watcher) = self.watcher.take() {
            drop(watcher);
        }
        self.liveness = None;

        tracing::info!("notify monitor stopped");
        Ok(())
    }

    fn event_receiver(&self) -> &mpsc::Receiver<FileEvent> {
        &self.rx
    }

    fn liveness(&self) -> Option<SourceLiveness> {
        self.liveness.clone()
    }

    fn supports_blocking(&self) -> bool {
        false
    }
}

impl Default for NotifyMonitor {
    fn default() -> Self {
        Self::new(4096)
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::indexing_slicing,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::uninlined_format_args
    )]
    use super::*;
    use std::fs;
    use tokio::time::{Duration, timeout};

    #[test]
    fn test_notify_monitor_new_creates_successfully() {
        let monitor = NotifyMonitor::new(128);
        assert!(monitor.watcher.is_none());
        assert!(!monitor.running.load(Ordering::Relaxed));
    }

    #[test]
    fn test_supports_blocking_returns_false() {
        let monitor = NotifyMonitor::new(128);
        assert!(!monitor.supports_blocking());
    }

    #[tokio::test]
    async fn test_start_stop_lifecycle() {
        let tmp_dir = tempfile::tempdir().expect("failed to create temp dir");
        let mut monitor = NotifyMonitor::new(128);

        monitor
            .start(&[tmp_dir.path().to_path_buf()])
            .await
            .expect("start failed");
        assert!(monitor.running.load(Ordering::Relaxed));
        assert!(monitor.watcher.is_some());
        let liveness = monitor.liveness().expect("liveness after start");
        assert!(!liveness.is_dead());
        assert_eq!(liveness.age_ms(), None, "notify is a death-only source");

        monitor.stop().await.expect("stop failed");
        assert!(!monitor.running.load(Ordering::Relaxed));
        assert!(monitor.watcher.is_none());
        // Dropping the watcher ends the event thread, which drops the
        // handler and with it the stamp (inotify: shortly after the drop).
        timeout(Duration::from_secs(1), liveness.dead())
            .await
            .expect("the handler's stamp outlived the watcher");
        assert!(monitor.liveness().is_none());
    }

    #[tokio::test]
    async fn test_start_twice_fails() {
        let tmp_dir = tempfile::tempdir().expect("failed to create temp dir");
        let mut monitor = NotifyMonitor::new(128);

        monitor
            .start(&[tmp_dir.path().to_path_buf()])
            .await
            .expect("first start failed");

        let result = monitor.start(&[tmp_dir.path().to_path_buf()]).await;
        assert!(result.is_err());

        monitor.stop().await.expect("stop failed");
    }

    #[tokio::test]
    async fn test_file_creation_generates_event() {
        let tmp_dir = tempfile::tempdir().expect("failed to create temp dir");
        let mut monitor = NotifyMonitor::new(128);

        monitor
            .start(&[tmp_dir.path().to_path_buf()])
            .await
            .expect("start failed");

        // Create a file in the watched directory
        let file_path = tmp_dir.path().join("test_file.txt");
        fs::write(&file_path, "hello").expect("failed to write file");

        // Receive events until one references our file. Some platforms (FSEvents on macOS)
        // may deliver events for the directory or other paths first.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut seen: Vec<String> = Vec::new();
        let mut matched = false;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match timeout(remaining, monitor.rx.recv()).await {
                Ok(Some(event)) => {
                    let path = event.path().to_string_lossy().into_owned();
                    if path.contains("test_file.txt") {
                        matched = true;
                        break;
                    }
                    seen.push(path);
                }
                Ok(None) | Err(_) => break,
            }
        }
        assert!(
            matched,
            "no event for test_file.txt within 10s (or channel closed); paths seen: {:?}",
            seen
        );

        monitor.stop().await.expect("stop failed");
    }

    fn ev(kind: EventKind, paths: &[&str]) -> Event {
        let mut e = Event::new(kind);
        for p in paths {
            e = e.add_path(PathBuf::from(p));
        }
        e
    }

    #[test]
    fn test_convert_event_mapping() {
        use notify::event::{AccessKind, AccessMode, CreateKind, ModifyKind, RemoveKind, RenameMode};

        let created = NotifyMonitor::convert_event(ev(EventKind::Create(CreateKind::File), &["/a"]));
        assert!(matches!(created.as_slice(), [FileEvent::Create { path }] if path == &PathBuf::from("/a")));

        let modified = NotifyMonitor::convert_event(ev(EventKind::Modify(ModifyKind::Any), &["/a"]));
        assert!(matches!(modified.as_slice(), [FileEvent::Modify { .. }]));

        // Renames are reported as Modify for every path involved (none lost).
        let renamed = NotifyMonitor::convert_event(ev(
            EventKind::Modify(ModifyKind::Name(RenameMode::Both)),
            &["/from", "/to"],
        ));
        assert_eq!(renamed.len(), 2);
        assert!(renamed.iter().all(|e| matches!(e, FileEvent::Modify { .. })));

        let removed = NotifyMonitor::convert_event(ev(EventKind::Remove(RemoveKind::File), &["/a"]));
        assert!(matches!(removed.as_slice(), [FileEvent::Delete { .. }]));

        let closed = NotifyMonitor::convert_event(ev(EventKind::Access(AccessKind::Close(AccessMode::Write)), &["/a"]));
        assert!(matches!(closed.as_slice(), [FileEvent::CloseWrite { .. }]));

        let opened = NotifyMonitor::convert_event(ev(EventKind::Access(AccessKind::Open(AccessMode::Any)), &["/a"]));
        assert!(matches!(opened.as_slice(), [FileEvent::Open { pid: 0, .. }]));

        assert!(NotifyMonitor::convert_event(ev(EventKind::Other, &["/a"])).is_empty());
    }

    #[test]
    fn test_default_creates_with_4096_capacity() {
        let monitor = NotifyMonitor::default();
        assert!(monitor.watcher.is_none());
        assert!(!monitor.running.load(Ordering::Relaxed));
    }
}
