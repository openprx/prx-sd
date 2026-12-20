//! Default-off durable idempotent notification outbox (R5).
//!
//! Keeps outbound delivery strictly off by default (`enabled: false`), emits
//! zero network traffic when disabled, persists redacted minimal payloads to
//! local disk, deduplicates by idempotency key, retries idempotently on
//! transient failures, and separates delivery receipts from action execution
//! receipts.

use std::collections::BTreeSet;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Outbound delivery configuration (strictly disabled by default).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxConfig {
    /// Must be explicitly set to `true` by the operator before any outbound
    /// connection is attempted.
    pub enabled: bool,
    /// Loopback or operator-configured `host:port` target for HTTP POST.
    pub endpoint_host_port: Option<String>,
    /// HTTP path on the receiver (e.g. `"/webhook"`).
    pub endpoint_path: String,
    pub timeout_ms: u64,
}

impl Default for OutboxConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint_host_port: None,
            endpoint_path: "/events".to_string(),
            timeout_ms: 5_000,
        }
    }
}

/// Minimal, redacted outbound event queued in the local outbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxEntry {
    pub idempotency_key: String,
    pub event_id: String,
    pub action_state: String,
    pub threat_name: String,
    pub object_digest: Option<String>,
    pub created_at: DateTime<Utc>,
    pub delivered: bool,
    pub attempts: u32,
}

/// Delivery receipt kept strictly distinct from remediation [`crate::ActionReceipt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxDeliveryReceipt {
    pub idempotency_key: String,
    pub delivered: bool,
    pub status_code: Option<u16>,
    pub error: Option<String>,
    pub timestamp: DateTime<Utc>,
}

/// File-backed durable idempotent delivery outbox.
#[derive(Debug, Clone)]
pub struct DeliveryOutbox {
    path: PathBuf,
    config: OutboxConfig,
}

impl DeliveryOutbox {
    /// Open or prepare an outbox file at `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>, config: OutboxConfig) -> Self {
        Self {
            path: path.into(),
            config,
        }
    }

    /// Update outbox config (for example disabling delivery immediately).
    pub const fn set_enabled(&mut self, enabled: bool) {
        self.config.enabled = enabled;
    }

    /// Enqueue a minimal redacted entry idempotently (duplicate
    /// `idempotency_key` is ignored).
    pub fn enqueue(&self, entry: OutboxEntry) -> Result<bool> {
        let mut entries = self.load_all()?;
        if entries.iter().any(|e| e.idempotency_key == entry.idempotency_key) {
            return Ok(false);
        }
        entries.push(entry);
        self.save_all(&entries)?;
        Ok(true)
    }

    /// Load all queued entries from disk.
    pub fn load_all(&self) -> Result<Vec<OutboxEntry>> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let raw = std::fs::read_to_string(&self.path)
            .with_context(|| format!("failed to read outbox {}", self.path.display()))?;
        let mut out = Vec::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(entry) = serde_json::from_str::<OutboxEntry>(trimmed) {
                out.push(entry);
            }
        }
        Ok(out)
    }

    fn save_all(&self, entries: &[OutboxEntry]) -> Result<()> {
        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let mut buf = String::new();
        for e in entries {
            buf.push_str(&serde_json::to_string(e)?);
            buf.push('\n');
        }
        let tmp = self.path.with_extension("jsonl.tmp");
        std::fs::write(&tmp, buf.as_bytes())?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    /// Attempt delivery of all undelivered entries.
    ///
    /// When `config.enabled == false` (the default), performs ZERO network I/O
    /// and returns an empty receipt list.
    pub fn flush(&self) -> Result<Vec<OutboxDeliveryReceipt>> {
        if !self.config.enabled {
            return Ok(Vec::new());
        }
        let Some(host_port) = self.config.endpoint_host_port.as_deref() else {
            return Ok(Vec::new());
        };
        let mut entries = self.load_all()?;
        let mut receipts = Vec::new();
        let mut seen = BTreeSet::new();
        let timeout = Duration::from_millis(self.config.timeout_ms.max(100));

        for entry in &mut entries {
            if entry.delivered || !seen.insert(entry.idempotency_key.clone()) {
                continue;
            }
            entry.attempts = entry.attempts.saturating_add(1);
            let receipt = post_json_http(host_port, &self.config.endpoint_path, entry, timeout);
            if receipt.delivered {
                entry.delivered = true;
            }
            receipts.push(receipt);
        }

        self.save_all(&entries)?;
        Ok(receipts)
    }

    /// Outbox file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn post_json_http(host_port: &str, path: &str, entry: &OutboxEntry, timeout: Duration) -> OutboxDeliveryReceipt {
    let body = match serde_json::to_string(entry) {
        Ok(b) => b,
        Err(e) => {
            return OutboxDeliveryReceipt {
                idempotency_key: entry.idempotency_key.clone(),
                delivered: false,
                status_code: None,
                error: Some(format!("serialize failed: {e}")),
                timestamp: Utc::now(),
            };
        }
    };
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nIdempotency-Key: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        entry.idempotency_key,
        body.len()
    );
    let mut stream = match TcpStream::connect(host_port) {
        Ok(s) => s,
        Err(e) => {
            return OutboxDeliveryReceipt {
                idempotency_key: entry.idempotency_key.clone(),
                delivered: false,
                status_code: None,
                error: Some(format!("connect failed: {e}")),
                timestamp: Utc::now(),
            };
        }
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    if let Err(e) = stream.write_all(req.as_bytes()) {
        return OutboxDeliveryReceipt {
            idempotency_key: entry.idempotency_key.clone(),
            delivered: false,
            status_code: None,
            error: Some(format!("write failed: {e}")),
            timestamp: Utc::now(),
        };
    }
    let mut resp = [0u8; 256];
    let n = stream.read(&mut resp).unwrap_or(0);
    let head = String::from_utf8_lossy(resp.get(..n).unwrap_or(&[]));
    let status_code = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok());
    let delivered = status_code.is_some_and(|c| (200..300).contains(&c));
    OutboxDeliveryReceipt {
        idempotency_key: entry.idempotency_key.clone(),
        delivered,
        status_code,
        error: (!delivered).then(|| format!("unexpected HTTP status: {status_code:?}")),
        timestamp: Utc::now(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn disabled_outbox_sends_zero_bytes_and_enabled_retries_idempotently() {
        let dir = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);

        // Background mock receiver: first request returns 503, second returns 200 OK.
        let server = std::thread::spawn(move || {
            for attempt in 0..2 {
                if let Ok((mut stream, _)) = listener.accept() {
                    hits_bg.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf);
                    let resp = if attempt == 0 {
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice()
                    } else {
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".as_slice()
                    };
                    let _ = stream.write_all(resp);
                }
            }
        });

        let entry = OutboxEntry {
            idempotency_key: "ev-1:act-1".to_string(),
            event_id: "ev-1".to_string(),
            action_state: "succeeded".to_string(),
            threat_name: "Test.EICAR".to_string(),
            object_digest: Some("a".repeat(64)),
            created_at: Utc::now(),
            delivered: false,
            attempts: 0,
        };

        // 1. Default config is disabled -> ZERO outbound traffic.
        let mut outbox = DeliveryOutbox::new(
            dir.path().join("outbox.jsonl"),
            OutboxConfig {
                enabled: false,
                endpoint_host_port: Some(addr.to_string()),
                ..OutboxConfig::default()
            },
        );
        assert!(outbox.enqueue(entry.clone()).unwrap());
        assert!(
            !outbox.enqueue(entry).unwrap(),
            "duplicate idempotency key must be deduped"
        );
        assert_eq!(outbox.flush().unwrap().len(), 0);
        assert_eq!(hits.load(Ordering::SeqCst), 0, "disabled outbox must send zero traffic");

        // 2. Explicitly enable -> first flush sees 503 (remains pending).
        outbox.set_enabled(true);
        let r1 = outbox.flush().unwrap();
        assert_eq!(r1.len(), 1);
        assert!(!r1[0].delivered);
        assert_eq!(r1[0].status_code, Some(503));

        // 3. Second flush retries idempotently and succeeds with 200 OK.
        let r2 = outbox.flush().unwrap();
        assert_eq!(r2.len(), 1);
        assert!(r2[0].delivered);
        assert_eq!(r2[0].status_code, Some(200));

        // 4. Third flush sends nothing because entry is already marked delivered.
        let r3 = outbox.flush().unwrap();
        assert_eq!(r3.len(), 0);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        let _ = server.join();
    }
}
