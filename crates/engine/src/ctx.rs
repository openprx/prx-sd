//! The budget of one engine run and the limits it can hit (P010 E0 contract
//! section 3.5).

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::id::EngineId;

/// A limit an engine or an object hit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Limit {
    Time {
        limit_ms: u64,
    },
    Memory {
        limit_bytes: u64,
    },
    InputBytes {
        limit_bytes: u64,
    },
    /// Object larger than the engine accepts.
    Size {
        size: u64,
        limit: u64,
    },
    Depth {
        limit: u32,
    },
    ChildCount {
        limit: u32,
    },
    ChildBytes {
        limit_bytes: u64,
    },
    /// Decompression ratio guard.
    Ratio {
        limit: u32,
    },
    WorkerKilled {
        engine: EngineId,
        after_ms: u64,
    },
    WorkerCrashed {
        engine: Option<EngineId>,
    },
    /// Stamp of the descriptor changed during the scan.
    SourceChanged,
    /// Object could not be opened or read.
    Io {
        errno: i32,
    },
    /// Findings cap hit.
    Findings {
        dropped: u32,
    },
    /// Worker output refused.
    ProtocolViolation,
    /// Engine failed, or disabled while mandatory.
    EngineUnavailable {
        engine: EngineId,
    },
    Cancelled,
}

impl Limit {
    /// The reason in `Scan.Incomplete.<Reason>` (merge step 7).
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Time { .. } => "Time",
            Self::Memory { .. } => "Memory",
            Self::InputBytes { .. } => "InputBytes",
            Self::Size { .. } => "Size",
            Self::Depth { .. } => "Depth",
            Self::ChildCount { .. } => "ChildCount",
            Self::ChildBytes { .. } => "ChildBytes",
            Self::Ratio { .. } => "Ratio",
            Self::WorkerKilled { .. } => "WorkerKilled",
            Self::WorkerCrashed { .. } => "WorkerCrashed",
            Self::SourceChanged => "SourceChanged",
            Self::Io { .. } => "Io",
            Self::Findings { .. } => "Findings",
            Self::ProtocolViolation => "ProtocolViolation",
            Self::EngineUnavailable { .. } => "EngineUnavailable",
            Self::Cancelled => "Cancelled",
        }
    }

    /// A short description for a detail line.
    pub fn describe(&self) -> String {
        match self {
            Self::Time { limit_ms } => format!("time limit of {limit_ms} ms reached"),
            Self::Memory { limit_bytes } => format!("memory budget of {limit_bytes} bytes reached"),
            Self::InputBytes { limit_bytes } => format!("input budget of {limit_bytes} bytes reached"),
            Self::Size { size, limit } => format!("object of {size} bytes is larger than the limit of {limit} bytes"),
            Self::Depth { limit } => format!("nesting depth limit of {limit} reached"),
            Self::ChildCount { limit } => format!("child count limit of {limit} reached"),
            Self::ChildBytes { limit_bytes } => format!("child bytes limit of {limit_bytes} reached"),
            Self::Ratio { limit } => format!("decompression ratio limit of {limit} reached"),
            Self::WorkerKilled { engine, after_ms } => format!("worker killed in {engine} after {after_ms} ms"),
            Self::WorkerCrashed { engine: Some(engine) } => format!("worker crashed in {engine}"),
            Self::WorkerCrashed { engine: None } => "worker crashed".to_owned(),
            Self::SourceChanged => "the file changed while it was scanned".to_owned(),
            Self::Io { errno } => format!("the object could not be read (errno {errno})"),
            Self::Findings { dropped } => format!("{dropped} findings dropped at the findings cap"),
            Self::ProtocolViolation => "worker output refused".to_owned(),
            Self::EngineUnavailable { engine } => format!("engine {engine} unavailable"),
            Self::Cancelled => "scan cancelled".to_owned(),
        }
    }

    /// Whether this is a time limit.
    pub const fn is_time(&self) -> bool {
        matches!(self, Self::Time { .. })
    }
}

/// The budget of one engine run on one object, created by the orchestrator.
///
/// Batch E1 carries the deadline, the cancellation flag and the input
/// account; the memory account, progress, the bounded log and the engine
/// options arrive with the batches that use them (E2, E3).
#[derive(Debug)]
pub struct EngineCtx<'a> {
    deadline: Instant,
    limit_ms: u64,
    cancel: Option<&'a AtomicBool>,
    max_input_bytes: u64,
    bytes_read: u64,
}

impl<'a> EngineCtx<'a> {
    /// A budget that ends `allow` from now, with `max_input_bytes` (0 = no
    /// cap) and an optional cancellation flag.
    pub fn new(allow: Duration, max_input_bytes: u64, cancel: Option<&'a AtomicBool>) -> Self {
        let now = Instant::now();
        Self {
            deadline: now.checked_add(allow).unwrap_or(now),
            limit_ms: u64::try_from(allow.as_millis()).unwrap_or(u64::MAX),
            cancel,
            max_input_bytes,
            bytes_read: 0,
        }
    }

    /// When the run must end.
    pub const fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Ok while time remains and the orchestrator has not cancelled; engines
    /// call it between units of work.
    pub fn check(&self) -> Result<(), Limit> {
        if self.cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(Limit::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(Limit::Time {
                limit_ms: self.limit_ms,
            });
        }
        Ok(())
    }

    /// Bytes this run read from the object so far.
    pub const fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    /// How many of `want` bytes the run may still read.
    pub(crate) fn input_allowance(&self, want: usize) -> Result<usize, Limit> {
        if self.max_input_bytes == 0 {
            return Ok(want);
        }
        let left = self.max_input_bytes.saturating_sub(self.bytes_read);
        if left == 0 && want > 0 {
            return Err(Limit::InputBytes {
                limit_bytes: self.max_input_bytes,
            });
        }
        Ok(usize::try_from(left).map_or(want, |left| want.min(left)))
    }

    /// Count `n` bytes read.
    pub(crate) const fn charge(&mut self, n: usize) {
        self.bytes_read = self.bytes_read.saturating_add(n as u64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_reports_time_and_cancellation() {
        let ctx = EngineCtx::new(Duration::from_secs(60), 0, None);
        assert_eq!(ctx.check(), Ok(()));
        let ctx = EngineCtx::new(Duration::ZERO, 0, None);
        assert_eq!(ctx.check(), Err(Limit::Time { limit_ms: 0 }));
        let cancel = AtomicBool::new(true);
        let ctx = EngineCtx::new(Duration::from_secs(60), 0, Some(&cancel));
        assert_eq!(ctx.check(), Err(Limit::Cancelled));
    }

    #[test]
    fn input_allowance_counts_bytes() {
        let mut ctx = EngineCtx::new(Duration::from_secs(60), 10, None);
        assert_eq!(ctx.input_allowance(4), Ok(4));
        ctx.charge(8);
        assert_eq!(ctx.input_allowance(4), Ok(2));
        ctx.charge(2);
        assert_eq!(ctx.input_allowance(4), Err(Limit::InputBytes { limit_bytes: 10 }));
        assert_eq!(ctx.input_allowance(0), Ok(0));
        let uncapped = EngineCtx::new(Duration::from_secs(60), 0, None);
        assert_eq!(uncapped.input_allowance(1 << 20), Ok(1 << 20));
    }

    #[test]
    fn limit_names_and_serde() {
        assert_eq!(Limit::Size { size: 2, limit: 1 }.name(), "Size");
        assert_eq!(Limit::SourceChanged.name(), "SourceChanged");
        assert_eq!(
            serde_json::to_value(Limit::Io { errno: 13 }).expect("json"),
            serde_json::json!({"reason": "io", "errno": 13})
        );
    }
}
