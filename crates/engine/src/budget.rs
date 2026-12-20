//! Shared parent-child budget and object lineage identifiers (S4).
//!
//! Enforces a single total budget across a parent object and all of its
//! extracted archive or container children (deadline, total bytes read,
//! expanded bytes, child count, recursion depth, peak memory, and
//! cancellation). Children carry non-path lineage labels so they never trigger
//! host filesystem actions.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::ctx::Limit;

/// Stable identifier linking a child object to its parent container without
/// exposing host paths as child identities.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ObjectNodeId {
    pub object_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    /// Container-relative lineage labels (for example `["outer.zip", "inner.tar", "payload.bin"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lineage: Vec<String>,
}

impl ObjectNodeId {
    /// Create a root object node identifier.
    #[must_use]
    pub fn root(object_id: impl Into<String>) -> Self {
        Self {
            object_id: object_id.into(),
            parent_id: None,
            lineage: Vec::new(),
        }
    }

    /// Derive a child object node identifier from this parent and a sanitized
    /// entry label.
    #[must_use]
    pub fn child(&self, index: u32, label: impl Into<String>) -> Self {
        let mut lineage = self.lineage.clone();
        lineage.push(label.into());
        Self {
            object_id: format!("{}:{index}", self.object_id),
            parent_id: Some(self.object_id.clone()),
            lineage,
        }
    }

    /// Current nesting depth (`0` for root, `1` for direct children, ...).
    #[must_use]
    pub fn depth(&self) -> u32 {
        u32::try_from(self.lineage.len()).unwrap_or(u32::MAX)
    }
}

/// Configured resource ceilings shared across a parent object and its children.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetLimits {
    pub timeout_ms: u64,
    pub max_read_bytes: u64,
    pub max_expanded_bytes: u64,
    pub max_entries: u32,
    pub max_depth: u32,
    pub max_peak_memory_bytes: u64,
}

impl Default for BudgetLimits {
    fn default() -> Self {
        Self {
            timeout_ms: 30_000,
            max_read_bytes: 256 * 1024 * 1024,
            max_expanded_bytes: 256 * 1024 * 1024,
            max_entries: 4_096,
            max_depth: 5,
            max_peak_memory_bytes: 256 * 1024 * 1024,
        }
    }
}

/// Snapshot of resources consumed against a [`SharedBudget`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetUsage {
    pub read_bytes: u64,
    pub expanded_bytes: u64,
    pub entries: u32,
    pub peak_memory_bytes: u64,
    pub elapsed_ms: u64,
    pub cancelled: bool,
}

#[derive(Debug)]
struct BudgetInner {
    limits: BudgetLimits,
    started: Instant,
    deadline: Instant,
    read_bytes: AtomicU64,
    expanded_bytes: AtomicU64,
    entries: AtomicU32,
    peak_memory_bytes: AtomicU64,
    cancelled: AtomicBool,
}

/// Thread-safe shared budget enforced across parent and child scans.
#[derive(Debug, Clone)]
pub struct SharedBudget {
    inner: Arc<BudgetInner>,
}

impl SharedBudget {
    /// Start a new shared budget with `limits`.
    #[must_use]
    pub fn new(limits: BudgetLimits) -> Self {
        let started = Instant::now();
        let deadline = started
            .checked_add(Duration::from_millis(limits.timeout_ms))
            .unwrap_or(started);
        Self {
            inner: Arc::new(BudgetInner {
                limits,
                started,
                deadline,
                read_bytes: AtomicU64::new(0),
                expanded_bytes: AtomicU64::new(0),
                entries: AtomicU32::new(0),
                peak_memory_bytes: AtomicU64::new(0),
                cancelled: AtomicBool::new(false),
            }),
        }
    }

    /// Configured limits of this budget.
    #[must_use]
    pub fn limits(&self) -> BudgetLimits {
        self.inner.limits
    }

    /// Cancel all work running under this budget.
    pub fn cancel(&self) {
        self.inner.cancelled.store(true, Ordering::SeqCst);
    }

    /// Whether cancellation was requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.inner.cancelled.load(Ordering::SeqCst)
    }

    /// Check cancellation and deadline.
    pub fn check_alive(&self) -> Result<(), Limit> {
        if self.is_cancelled() {
            return Err(Limit::Cancelled);
        }
        if Instant::now() > self.inner.deadline {
            return Err(Limit::Time {
                limit_ms: self.inner.limits.timeout_ms,
            });
        }
        Ok(())
    }

    /// Charge `bytes` of raw input read against the shared budget.
    pub fn charge_read(&self, bytes: u64) -> Result<(), Limit> {
        self.check_alive()?;
        let prev = self.inner.read_bytes.fetch_add(bytes, Ordering::Relaxed);
        let total = prev.saturating_add(bytes);
        if total > self.inner.limits.max_read_bytes {
            return Err(Limit::InputBytes {
                limit_bytes: self.inner.limits.max_read_bytes,
            });
        }
        Ok(())
    }

    /// Charge `bytes` of decompressed / expanded child content against the
    /// shared budget.
    pub fn charge_expanded(&self, bytes: u64) -> Result<(), Limit> {
        self.check_alive()?;
        let prev = self.inner.expanded_bytes.fetch_add(bytes, Ordering::Relaxed);
        let total = prev.saturating_add(bytes);
        if total > self.inner.limits.max_expanded_bytes {
            return Err(Limit::ChildBytes {
                limit_bytes: self.inner.limits.max_expanded_bytes,
            });
        }
        Ok(())
    }

    /// Admit one child entry at `depth` (1-based for direct children).
    pub fn admit_entry(&self, depth: u32) -> Result<u32, Limit> {
        self.check_alive()?;
        if depth > self.inner.limits.max_depth {
            return Err(Limit::Depth {
                limit: self.inner.limits.max_depth,
            });
        }
        let prev = self.inner.entries.fetch_add(1, Ordering::Relaxed);
        let next = prev.saturating_add(1);
        if next > self.inner.limits.max_entries {
            return Err(Limit::ChildCount {
                limit: self.inner.limits.max_entries,
            });
        }
        Ok(next)
    }

    /// Record an observed memory footprint and enforce the peak memory ceiling.
    pub fn record_memory(&self, bytes: u64) -> Result<(), Limit> {
        self.check_alive()?;
        self.inner.peak_memory_bytes.fetch_max(bytes, Ordering::Relaxed);
        if bytes > self.inner.limits.max_peak_memory_bytes {
            return Err(Limit::Memory {
                limit_bytes: self.inner.limits.max_peak_memory_bytes,
            });
        }
        Ok(())
    }

    /// Snapshot current resource consumption.
    #[must_use]
    pub fn usage(&self) -> BudgetUsage {
        let elapsed_ms = u64::try_from(self.inner.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        BudgetUsage {
            read_bytes: self.inner.read_bytes.load(Ordering::Relaxed),
            expanded_bytes: self.inner.expanded_bytes.load(Ordering::Relaxed),
            entries: self.inner.entries.load(Ordering::Relaxed),
            peak_memory_bytes: self.inner.peak_memory_bytes.load(Ordering::Relaxed),
            elapsed_ms,
            cancelled: self.is_cancelled(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_budget_enforces_depth_entries_bytes_memory_and_cancel() {
        let budget = SharedBudget::new(BudgetLimits {
            timeout_ms: 60_000,
            max_read_bytes: 100,
            max_expanded_bytes: 200,
            max_entries: 2,
            max_depth: 2,
            max_peak_memory_bytes: 512,
        });
        let root = ObjectNodeId::root("obj-1");
        let child1 = root.child(1, "a.zip");
        let child2 = child1.child(2, "b.tar");
        let child3 = child2.child(3, "c.gz");

        assert_eq!(budget.admit_entry(child1.depth()), Ok(1));
        assert_eq!(budget.admit_entry(child2.depth()), Ok(2));
        assert_eq!(budget.admit_entry(child3.depth()), Err(Limit::Depth { limit: 2 }));
        assert_eq!(budget.admit_entry(1), Err(Limit::ChildCount { limit: 2 }));

        assert_eq!(budget.charge_read(60), Ok(()));
        assert_eq!(budget.charge_read(50), Err(Limit::InputBytes { limit_bytes: 100 }));
        assert_eq!(budget.charge_expanded(200), Ok(()));
        assert_eq!(budget.charge_expanded(1), Err(Limit::ChildBytes { limit_bytes: 200 }));
        assert_eq!(budget.record_memory(512), Ok(()));
        assert_eq!(budget.record_memory(513), Err(Limit::Memory { limit_bytes: 512 }));

        budget.cancel();
        assert_eq!(budget.check_alive(), Err(Limit::Cancelled));
        assert!(budget.usage().cancelled);
    }
}
