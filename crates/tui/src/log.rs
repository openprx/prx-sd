//! The session log behind the Logs screen (plan 6.2, screen 8): a `tracing`
//! layer that keeps the records of this session in a bounded ring buffer.
//!
//! Log records carry attacker-influenced text (paths, threat names, SDK
//! error details). Every field is formatted into a bounded buffer, cut to
//! [`MAX_RAW_BYTES`] and sanitised before it is stored, so the buffer holds
//! only [`SafeText`], at most [`CAPACITY`] records and at most
//! [`BYTE_BUDGET`] bytes of them: a record full of control characters
//! becomes thousands of escape segments, so the count alone does not bound
//! the memory (batch 3b audit F2). The oldest record is dropped first and
//! the drops are counted. Records below `INFO` are not kept.

use std::collections::VecDeque;
use std::fmt::{self, Write as _};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use parking_lot::Mutex;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context;

use crate::sanitize::{MAX_RAW_BYTES, SafeText};

/// Records kept (plan 6.2: 2 000 lines).
pub const CAPACITY: usize = 2000;

/// Heap bytes the kept records may use, as counted by [`LogRecord::cost`].
/// A record is at most a few hundred KiB (three fields of at most
/// [`MAX_RAW_BYTES`] input bytes each), so the newest records always fit.
pub const BYTE_BUDGET: usize = 4 << 20;

/// Severity of a record, as filtered on the Logs screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

impl LogLevel {
    const fn of(level: Level) -> Option<Self> {
        match level {
            Level::ERROR => Some(Self::Error),
            Level::WARN => Some(Self::Warn),
            Level::INFO => Some(Self::Info),
            _ => None,
        }
    }

    /// The next filter of the `l` key: info, warn, error, info.
    pub(crate) const fn next(self) -> Self {
        match self {
            Self::Info => Self::Warn,
            Self::Warn => Self::Error,
            Self::Error => Self::Info,
        }
    }
}

/// One record, sanitised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogRecord {
    /// Local time of day, `HH:MM:SS`.
    pub(crate) time: SafeText,
    pub(crate) level: LogLevel,
    pub(crate) target: SafeText,
    /// The message followed by the other fields as `name=value`.
    pub(crate) message: SafeText,
}

impl LogRecord {
    /// Approximate heap bytes of the record.
    pub(crate) fn cost(&self) -> usize {
        self.time
            .heap_bytes()
            .saturating_add(self.target.heap_bytes())
            .saturating_add(self.message.heap_bytes())
            .saturating_add(std::mem::size_of::<Self>())
    }
}

#[derive(Debug, Default)]
struct Inner {
    records: VecDeque<LogRecord>,
    /// The sum of [`LogRecord::cost`] over `records`.
    bytes: usize,
    dropped: u64,
}

/// The ring buffer, shared by the layer and the Logs screen.
#[derive(Debug)]
pub struct LogBuffer {
    capacity: usize,
    inner: Mutex<Inner>,
    /// Bumped on every record, so the loop redraws the Logs screen only
    /// when something arrived.
    generation: AtomicU64,
}

impl LogBuffer {
    pub(crate) fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            capacity,
            inner: Mutex::new(Inner::default()),
            generation: AtomicU64::new(0),
        })
    }

    pub(crate) fn push(&self, record: LogRecord) {
        let cost = record.cost();
        let mut inner = self.inner.lock();
        while inner.records.len() >= self.capacity.max(1)
            || (!inner.records.is_empty() && inner.bytes.saturating_add(cost) > BYTE_BUDGET)
        {
            if let Some(old) = inner.records.pop_front() {
                inner.bytes = inner.bytes.saturating_sub(old.cost());
            }
            inner.dropped = inner.dropped.saturating_add(1);
        }
        inner.bytes = inner.bytes.saturating_add(cost);
        inner.records.push_back(record);
        drop(inner);
        self.generation.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    /// Run `f` over the records at or above `level`, oldest first, and the
    /// number of records dropped so far.
    pub(crate) fn with_records<T>(&self, level: LogLevel, f: impl FnOnce(&[&LogRecord], u64) -> T) -> T {
        let inner = self.inner.lock();
        let records: Vec<&LogRecord> = inner.records.iter().filter(|r| r.level >= level).collect();
        f(&records, inner.dropped)
    }
}

/// The `tracing` layer that feeds a [`LogBuffer`].
#[derive(Debug, Clone)]
pub struct LogLayer {
    buffer: Arc<LogBuffer>,
}

impl LogLayer {
    pub(crate) const fn new(buffer: Arc<LogBuffer>) -> Self {
        Self { buffer }
    }
}

/// A `fmt::Write` that keeps at most `cap` bytes and drops the rest, so a
/// huge field never becomes a huge allocation.
struct Bounded {
    text: String,
    cap: usize,
}

impl Bounded {
    /// One byte more than [`MAX_RAW_BYTES`] is kept, so the sanitiser's cut
    /// (and its marker) applies when the input was longer.
    const fn new() -> Self {
        Self {
            text: String::new(),
            cap: MAX_RAW_BYTES + 4,
        }
    }
}

impl fmt::Write for Bounded {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let room = self.cap.saturating_sub(self.text.len());
        if room == 0 {
            return Ok(());
        }
        let mut end = s.len().min(room);
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        self.text.push_str(s.get(..end).unwrap_or_default());
        Ok(())
    }
}

/// Collects the message and the other fields of an event.
struct Collect {
    message: Bounded,
    fields: Bounded,
}

impl Collect {
    fn field(&mut self, field: &Field) -> &mut Bounded {
        if field.name() == "message" {
            &mut self.message
        } else {
            let _ = write!(self.fields, " {}=", field.name());
            &mut self.fields
        }
    }
}

impl Visit for Collect {
    fn record_str(&mut self, field: &Field, value: &str) {
        let _ = self.field(field).write_str(value);
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        let _ = write!(self.field(field), "{value:?}");
    }
}

impl<S: Subscriber> Layer<S> for LogLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();
        let Some(level) = LogLevel::of(*meta.level()) else {
            return;
        };
        let mut collect = Collect {
            message: Bounded::new(),
            fields: Bounded::new(),
        };
        event.record(&mut collect);
        let mut text = collect.message;
        let _ = text.write_str(&collect.fields.text);
        self.buffer.push(LogRecord {
            time: SafeText::new(&chrono::Local::now().format("%H:%M:%S").to_string()),
            level,
            target: SafeText::new_capped(meta.target()),
            message: SafeText::new_capped(&text.text),
        });
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, reason = "tests compare the visible text")]
mod tests {
    use tracing_subscriber::layer::SubscriberExt;

    use super::*;
    use crate::sanitize::{Segment, is_forbidden};

    /// Every record is sanitised and bounded, the ring buffer keeps at most
    /// its capacity (oldest dropped and counted), and debug records are not
    /// kept (batch 3b acceptance; plan 6.7 bounds).
    #[test]
    fn log_layer_sanitises_and_bounds_ring_buffer() {
        let buffer = LogBuffer::new(CAPACITY);
        let subscriber = tracing_subscriber::registry().with(LogLayer::new(Arc::clone(&buffer)));
        let flood = "\u{1b}".repeat(1 << 20);
        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!("not kept");
            tracing::trace!("not kept");
            for i in 0..(CAPACITY + 500) {
                tracing::info!(n = i, "record");
            }
            tracing::warn!(path = "/tmp/\u{1b}]52;c;AAAA\u{7}x", "osc 52 \u{1b}[2J clear");
            tracing::error!(name = %"invoice\u{202e}fdp.exe", "bidi");
            tracing::warn!(detail = %flood, "flood");
            tracing::warn!("{flood}");
        });
        buffer.with_records(LogLevel::Info, |records, dropped| {
            assert_eq!(records.len(), CAPACITY);
            assert_eq!(dropped, 504);
            for record in records {
                for text in [&record.time, &record.target, &record.message] {
                    for seg in text.segments() {
                        assert!(seg.is_escape() || !seg.text().chars().any(is_forbidden), "{seg:?}");
                    }
                }
            }
            let last: Vec<&&LogRecord> = records.iter().rev().take(4).collect();
            // Both floods are cut before sanitising: at most the cap plus the
            // marker, not a million escapes.
            for record in last.iter().take(2) {
                assert!(
                    record.message.segments().len() <= MAX_RAW_BYTES + 2,
                    "{}",
                    record.message.segments().len()
                );
                assert!(record.message.as_display_string().len() < 5 * MAX_RAW_BYTES);
                assert!(record.message.segments().last().is_some_and(Segment::is_escape));
            }
            let bidi = last.get(2).unwrap();
            assert_eq!(bidi.level, LogLevel::Error);
            assert!(bidi.message.as_display_string().contains("invoice\\u{202e}fdp.exe"));
            let osc = last.get(3).unwrap();
            assert!(
                osc.message
                    .as_display_string()
                    .starts_with("osc 52 \\x1b[2J clear path=/tmp/\\x1b]52;c;AAAA\\x07x")
            );
        });
        buffer.with_records(LogLevel::Error, |records, _| assert_eq!(records.len(), 1));
        assert!(buffer.generation() >= u64::try_from(CAPACITY).unwrap());
    }

    /// The ring is bounded by memory as well as by count: a flood of the
    /// worst records (every byte a control character, so every byte its own
    /// escape segment) keeps at most [`BYTE_BUDGET`] bytes, drops the oldest
    /// first and counts the drops (batch 3b audit F2). The accounting is not
    /// optimistic: a worst record counts at least its segments' size.
    #[test]
    fn log_ring_is_bounded_by_bytes() {
        let buffer = LogBuffer::new(CAPACITY);
        let subscriber = tracing_subscriber::registry().with(LogLayer::new(Arc::clone(&buffer)));
        let worst = "\u{7}".repeat(MAX_RAW_BYTES);
        tracing::subscriber::with_default(subscriber, || {
            for i in 0..CAPACITY {
                tracing::warn!(detail = %worst, n = i, "{worst}");
            }
            tracing::info!("last");
        });
        buffer.with_records(LogLevel::Info, |records, dropped| {
            assert!(records.len() < CAPACITY / 10, "{}", records.len());
            assert!(records.len() > 1);
            let total: usize = records.iter().map(|r| r.cost()).sum();
            assert!(total <= BYTE_BUDGET, "{total}");
            assert_eq!(dropped, u64::try_from(CAPACITY + 1 - records.len()).unwrap());
            assert_eq!(records.last().unwrap().message.as_display_string(), "last");
            let first = records.first().unwrap();
            assert!(first.message.segments().len() > MAX_RAW_BYTES);
            assert!(first.cost() > 2 * MAX_RAW_BYTES * std::mem::size_of::<Segment>());
        });
        // The count bound still holds for small records, and the byte count
        // follows the records that were dropped.
        let buffer = LogBuffer::new(3);
        for i in 0..10u8 {
            buffer.push(LogRecord {
                time: SafeText::new("12:00:00"),
                level: LogLevel::Info,
                target: SafeText::new("t"),
                message: SafeText::new(&i.to_string()),
            });
        }
        assert_eq!(buffer.inner.lock().records.len(), 3);
        let kept: usize = buffer.inner.lock().records.iter().map(LogRecord::cost).sum();
        assert_eq!(buffer.inner.lock().bytes, kept);
    }

    #[test]
    fn level_filter_cycles() {
        assert_eq!(LogLevel::Info.next(), LogLevel::Warn);
        assert_eq!(LogLevel::Warn.next(), LogLevel::Error);
        assert_eq!(LogLevel::Error.next(), LogLevel::Info);
    }
}
