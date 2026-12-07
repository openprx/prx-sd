//! Time, memory, input and step budget for one analysis (design P011 MF0 3).
//!
//! Every parser in this crate charges its work here before doing it: memory
//! before an allocation whose size comes from file data, input bytes before a
//! read, steps before a unit of interpretation (opcode, AST node, proto node),
//! depth before a recursion. A refusal is a [`Limit`]; the caller reports the
//! analysis as incomplete with the findings found so far, never as clean.
//!
//! The adapters of MF11 map [`Limit`] one to one onto the engine contract's
//! `Limit` (design 6.4) and install a check hook that forwards to
//! `EngineCtx::check`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Library-level limit. Mapped 1:1 onto E0 `Limit` by the adapters (design 6.4).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Limit {
    /// The deadline passed.
    #[error("time limit")]
    Time { limit_ms: u64 },
    /// The memory account would exceed its cap.
    #[error("memory limit")]
    Memory { limit_bytes: u64 },
    /// The input byte account would exceed its cap.
    #[error("input byte limit")]
    InputBytes { limit_bytes: u64 },
    /// An interpretation step budget is exhausted.
    #[error("analysis step limit")]
    Steps { what: StepKind, limit: u64 },
    /// A nesting depth cap is exceeded.
    #[error("depth limit")]
    Depth { what: StepKind, limit: u32 },
    /// Input this analysis cannot interpret (for example an unknown ggml type);
    /// at most 128 bytes, see [`Limit::unsupported`].
    #[error("unsupported: {0}")]
    Unsupported(String),
    /// The run was cancelled.
    #[error("cancelled")]
    Cancelled,
}

/// Longest detail kept in [`Limit::Unsupported`].
pub const UNSUPPORTED_DETAIL_MAX: usize = 128;

impl Limit {
    /// `Unsupported` with the detail sanitised and capped at 128 bytes.
    pub fn unsupported(detail: &str) -> Self {
        Self::Unsupported(crate::finding::sanitise(
            detail,
            crate::finding::LengthCap::Bytes(UNSUPPORTED_DETAIL_MAX),
        ))
    }
}

/// What a step or depth budget counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum StepKind {
    PickleOpcodes,
    PickleStack,
    PickleMemo,
    PickleNested,
    JinjaAst,
    JinjaFold,
    ProtoNodes,
    ProtoDepth,
    ZipEntries,
    Inflate,
    Tokens,
    YamlNodes,
}

/// Number of [`StepKind`] values.
const STEP_KINDS: usize = 12;

impl StepKind {
    /// Every kind, in declaration order.
    pub const ALL: [Self; STEP_KINDS] = [
        Self::PickleOpcodes,
        Self::PickleStack,
        Self::PickleMemo,
        Self::PickleNested,
        Self::JinjaAst,
        Self::JinjaFold,
        Self::ProtoNodes,
        Self::ProtoDepth,
        Self::ZipEntries,
        Self::Inflate,
        Self::Tokens,
        Self::YamlNodes,
    ];

    const fn index(self) -> usize {
        match self {
            Self::PickleOpcodes => 0,
            Self::PickleStack => 1,
            Self::PickleMemo => 2,
            Self::PickleNested => 3,
            Self::JinjaAst => 4,
            Self::JinjaFold => 5,
            Self::ProtoNodes => 6,
            Self::ProtoDepth => 7,
            Self::ZipEntries => 8,
            Self::Inflate => 9,
            Self::Tokens => 10,
            Self::YamlNodes => 11,
        }
    }
}

/// Step and depth caps per [`StepKind`] (design 4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepCaps {
    steps: [u64; STEP_KINDS],
    depths: [u32; STEP_KINDS],
}

const MIB: u64 = 1024 * 1024;

impl StepCaps {
    /// The defaults of design 4.4. Where 4.4 names no depth for a kind, the
    /// depth cap is 64 (PRX default; the batch that first recurses over that
    /// kind confirms or tunes it).
    pub const DEFAULT: Self = Self {
        steps: [
            1_000_000,  // PickleOpcodes (ModelAudit)
            10_000,     // PickleStack (ModelAudit)
            100_000,    // PickleMemo (ModelAudit)
            2 * MIB,    // PickleNested: bytes per nested payload (ModelAudit)
            1_000_000,  // JinjaAst (gguf-radar)
            200_000,    // JinjaFold (gguf-radar)
            1_000_000,  // ProtoNodes (PRX)
            1_000_000,  // ProtoDepth: steps unused, nodes are counted under ProtoNodes
            65_536,     // ZipEntries (PRX, E0 5.3)
            1024 * MIB, // Inflate: total inflated bytes (PRX, E0 5.3)
            1_000_000,  // Tokens or merges (gguf-radar)
            1_000_000,  // YamlNodes (PRX)
        ],
        depths: [
            64,     // PickleOpcodes
            10_000, // PickleStack
            64,     // PickleMemo
            2,      // PickleNested (ModelAudit)
            100,    // JinjaAst
            100,    // JinjaFold (gguf-radar)
            32,     // ProtoNodes
            32,     // ProtoDepth (PRX)
            64,     // ZipEntries
            64,     // Inflate
            64,     // Tokens
            64,     // YamlNodes (PRX)
        ],
    };

    /// Step cap for `what`.
    pub fn steps(&self, what: StepKind) -> u64 {
        self.steps.get(what.index()).copied().unwrap_or(0)
    }

    /// Depth cap for `what`.
    pub fn depth(&self, what: StepKind) -> u32 {
        self.depths.get(what.index()).copied().unwrap_or(0)
    }

    /// The same caps with the step cap for `what` replaced.
    #[must_use]
    pub fn with_steps(mut self, what: StepKind, cap: u64) -> Self {
        if let Some(slot) = self.steps.get_mut(what.index()) {
            *slot = cap;
        }
        self
    }

    /// The same caps with the depth cap for `what` replaced.
    #[must_use]
    pub fn with_depth(mut self, what: StepKind, cap: u32) -> Self {
        if let Some(slot) = self.depths.get_mut(what.index()) {
            *slot = cap;
        }
        self
    }
}

impl Default for StepCaps {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Caps for one analysis; every field comes from the engine's effective E0
/// `Limits` (memory, input bytes, deadline) or from the per-format table
/// (steps, depth).
#[derive(Debug, Clone, Copy)]
pub struct BudgetLimits {
    pub deadline: Instant,
    pub memory_bytes: u64,
    /// 0 = no cap.
    pub input_bytes: u64,
    /// Per [`StepKind`], defaults in design 4.4.
    pub steps: StepCaps,
}

impl BudgetLimits {
    /// The limits from an engine run's effective E0 values, passed as plain
    /// numbers so that the library needs no engine types: `deadline` is
    /// `EngineCtx::deadline()`, `memory_bytes` and `max_input_bytes` are the
    /// engine's `Limits` fields (0 in `max_input_bytes` keeps its E0 meaning,
    /// no byte cap), and `steps` is the per-format table.
    pub const fn from_engine_limits(
        deadline: Instant,
        memory_bytes: u64,
        max_input_bytes: u64,
        steps: StepCaps,
    ) -> Self {
        Self {
            deadline,
            memory_bytes,
            input_bytes: max_input_bytes,
            steps,
        }
    }
}

/// External check, polled by [`Budget::check`] (MF11: forwards to `EngineCtx::check`).
pub type CheckHook = Box<dyn Fn() -> Result<(), Limit> + Send + Sync>;

/// Memory, input, step and time account of one analysis.
pub struct Budget {
    limits: BudgetLimits,
    started: Instant,
    memory: AtomicU64,
    memory_peak: AtomicU64,
    read: AtomicU64,
    steps: [AtomicU64; STEP_KINDS],
    cancel: Arc<AtomicBool>,
    hook: parking_lot::RwLock<Option<Arc<CheckHook>>>,
}

impl std::fmt::Debug for Budget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Budget")
            .field("limits", &self.limits)
            .field("memory_in_use", &self.memory_in_use())
            .field("bytes_read", &self.bytes_read())
            .field("cancelled", &self.cancel.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

/// Adds `n` to `counter` only when the sum stays at or below `cap`.
fn charge(counter: &AtomicU64, n: u64, cap: u64) -> Result<u64, ()> {
    // An explicit compare-exchange loop: `fetch_update` is deprecated in
    // favour of `try_update` on newer toolchains, which older ones lack.
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        let sum = cur.checked_add(n).filter(|&sum| sum <= cap).ok_or(())?;
        match counter.compare_exchange_weak(cur, sum, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Ok(sum),
            Err(actual) => cur = actual,
        }
    }
}

impl Budget {
    pub fn new(limits: BudgetLimits) -> Arc<Self> {
        Arc::new(Self {
            limits,
            started: Instant::now(),
            memory: AtomicU64::new(0),
            memory_peak: AtomicU64::new(0),
            read: AtomicU64::new(0),
            steps: std::array::from_fn(|_| AtomicU64::new(0)),
            cancel: Arc::new(AtomicBool::new(false)),
            hook: parking_lot::RwLock::new(None),
        })
    }

    /// Optional hook polled by `check` (MF11: forwards to `EngineCtx::check`).
    /// A later call replaces an earlier hook.
    pub fn with_check_hook(self: Arc<Self>, hook: CheckHook) -> Arc<Self> {
        *self.hook.write() = Some(Arc::new(hook));
        self
    }

    /// The limits this budget enforces.
    pub const fn limits(&self) -> &BudgetLimits {
        &self.limits
    }

    /// Before any allocation whose size comes from file data.
    pub fn alloc(&self, bytes: u64) -> Result<Reservation<'_>, Limit> {
        let cap = self.limits.memory_bytes;
        let in_use = charge(&self.memory, bytes, cap).map_err(|()| Limit::Memory { limit_bytes: cap })?;
        self.memory_peak.fetch_max(in_use, Ordering::AcqRel);
        Ok(Reservation { budget: self, bytes })
    }

    /// Charges `bytes` of input before they are read. A refused read is not counted.
    pub fn read(&self, bytes: u64) -> Result<(), Limit> {
        let cap = match self.limits.input_bytes {
            0 => u64::MAX,
            cap => cap,
        };
        charge(&self.read, bytes, cap)
            .map(|_| ())
            .map_err(|()| Limit::InputBytes {
                limit_bytes: self.limits.input_bytes,
            })
    }

    /// Counts `n` steps of `what`.
    pub fn step(&self, what: StepKind, n: u64) -> Result<(), Limit> {
        let limit = self.limits.steps.steps(what);
        let Some(counter) = self.steps.get(what.index()) else {
            return Err(Limit::Steps { what, limit });
        };
        charge(counter, n, limit)
            .map(|_| ())
            .map_err(|()| Limit::Steps { what, limit })
    }

    /// Refuses a recursion deeper than the cap for `what`.
    pub fn depth(&self, what: StepKind, depth: u32) -> Result<(), Limit> {
        let limit = self.limits.steps.depth(what);
        if depth > limit {
            Err(Limit::Depth { what, limit })
        } else {
            Ok(())
        }
    }

    /// Deadline, cancel flag and hook; called at least every 1 MiB processed or 10 ms CPU.
    pub fn check(&self) -> Result<(), Limit> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(Limit::Cancelled);
        }
        if Instant::now() >= self.limits.deadline {
            let allowed = self
                .limits
                .deadline
                .checked_duration_since(self.started)
                .unwrap_or(Duration::ZERO);
            return Err(Limit::Time {
                limit_ms: u64::try_from(allowed.as_millis()).unwrap_or(u64::MAX),
            });
        }
        // Clone the hook out of the lock so that a hook calling back into this
        // budget cannot deadlock against a concurrent `with_check_hook`.
        let hook = self.hook.read().clone();
        hook.map_or(Ok(()), |h| h())
    }

    /// Makes every later `check` fail with [`Limit::Cancelled`].
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Release);
    }

    pub fn memory_in_use(&self) -> u64 {
        self.memory.load(Ordering::Acquire)
    }

    /// Highest memory in use so far.
    pub fn memory_peak(&self) -> u64 {
        self.memory_peak.load(Ordering::Acquire)
    }

    pub fn bytes_read(&self) -> u64 {
        self.read.load(Ordering::Acquire)
    }

    /// Steps of `what` counted so far.
    pub fn steps_used(&self, what: StepKind) -> u64 {
        self.steps.get(what.index()).map_or(0, |c| c.load(Ordering::Acquire))
    }
}

/// Returns its bytes on drop.
#[derive(Debug)]
pub struct Reservation<'b> {
    budget: &'b Budget,
    bytes: u64,
}

impl Reservation<'_> {
    /// Bytes held by this reservation.
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.budget.memory.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits(memory: u64, input: u64) -> BudgetLimits {
        BudgetLimits::from_engine_limits(
            Instant::now() + Duration::from_secs(60),
            memory,
            input,
            StepCaps::DEFAULT,
        )
    }

    #[test]
    fn budget_alloc_refuses_over_limit() {
        let b = Budget::new(limits(1000, 0));
        let r1 = b.alloc(600).unwrap();
        assert_eq!(b.memory_in_use(), 600);
        assert_eq!(b.alloc(401).unwrap_err(), Limit::Memory { limit_bytes: 1000 });
        // A refused allocation leaves the account unchanged.
        assert_eq!(b.memory_in_use(), 600);
        let r2 = b.alloc(400).unwrap();
        assert_eq!(b.memory_in_use(), 1000);
        drop(r1);
        assert_eq!(b.memory_in_use(), 400);
        drop(r2);
        assert_eq!(b.memory_in_use(), 0);
        assert_eq!(b.memory_peak(), 1000);
        // Overflowing sizes are refused, not wrapped.
        let _r3 = b.alloc(1).unwrap();
        assert!(b.alloc(u64::MAX).is_err());
    }

    #[test]
    fn budget_limits_from_engine_limits() {
        let deadline = Instant::now() + Duration::from_secs(10);
        let caps = StepCaps::DEFAULT.with_steps(StepKind::PickleOpcodes, 5);
        let l = BudgetLimits::from_engine_limits(deadline, 512 * MIB, 256 * MIB, caps);
        assert_eq!(l.deadline, deadline);
        assert_eq!(l.memory_bytes, 512 * MIB);
        assert_eq!(l.input_bytes, 256 * MIB);
        assert_eq!(l.steps.steps(StepKind::PickleOpcodes), 5);

        // Memory cap is the engine account; refusal is `Limit::Memory`.
        let b = Budget::new(l);
        assert_eq!(
            b.alloc(512 * MIB + 1).unwrap_err(),
            Limit::Memory { limit_bytes: 512 * MIB }
        );
        // Input cap maps onto `Limit::InputBytes`.
        b.read(256 * MIB).unwrap();
        assert_eq!(b.read(1).unwrap_err(), Limit::InputBytes { limit_bytes: 256 * MIB });
        assert_eq!(b.bytes_read(), 256 * MIB);
        // Step caps come from the per-format table.
        b.step(StepKind::PickleOpcodes, 5).unwrap();
        assert_eq!(
            b.step(StepKind::PickleOpcodes, 1).unwrap_err(),
            Limit::Steps {
                what: StepKind::PickleOpcodes,
                limit: 5
            }
        );

        // E0's 0 in `max_input_bytes` means no byte cap.
        let unlimited = Budget::new(BudgetLimits::from_engine_limits(deadline, 1, 0, StepCaps::DEFAULT));
        unlimited.read(u64::MAX / 2).unwrap();
        unlimited.read(u64::MAX / 2).unwrap();

        // The deadline is honoured by `check`.
        let past = Budget::new(BudgetLimits::from_engine_limits(
            Instant::now(),
            1,
            0,
            StepCaps::DEFAULT,
        ));
        assert!(matches!(past.check(), Err(Limit::Time { .. })));
    }

    #[test]
    fn step_caps_match_design_table() {
        let c = StepCaps::DEFAULT;
        assert_eq!(c.steps(StepKind::PickleOpcodes), 1_000_000);
        assert_eq!(c.steps(StepKind::PickleStack), 10_000);
        assert_eq!(c.steps(StepKind::PickleMemo), 100_000);
        assert_eq!(c.depth(StepKind::PickleNested), 2);
        assert_eq!(c.steps(StepKind::PickleNested), 2 * MIB);
        assert_eq!(c.steps(StepKind::JinjaAst), 1_000_000);
        assert_eq!(c.steps(StepKind::JinjaFold), 200_000);
        assert_eq!(c.depth(StepKind::JinjaFold), 100);
        assert_eq!(c.steps(StepKind::ProtoNodes), 1_000_000);
        assert_eq!(c.depth(StepKind::ProtoDepth), 32);
        assert_eq!(c.steps(StepKind::ZipEntries), 65_536);
        assert_eq!(c.steps(StepKind::Inflate), 1024 * MIB);
        assert_eq!(c.steps(StepKind::Tokens), 1_000_000);
        assert_eq!(c.steps(StepKind::YamlNodes), 1_000_000);
        assert_eq!(c.depth(StepKind::YamlNodes), 64);
        for k in StepKind::ALL {
            assert!(c.steps(k) > 0 && c.depth(k) > 0, "{k:?}");
        }
    }

    #[test]
    fn depth_refuses_beyond_cap() {
        let b = Budget::new(limits(1, 0));
        b.depth(StepKind::ProtoDepth, 32).unwrap();
        assert_eq!(
            b.depth(StepKind::ProtoDepth, 33).unwrap_err(),
            Limit::Depth {
                what: StepKind::ProtoDepth,
                limit: 32
            }
        );
    }

    #[test]
    fn check_reports_cancel_and_hook() {
        let b = Budget::new(limits(1, 0));
        b.check().unwrap();
        let b = b.with_check_hook(Box::new(|| Err(Limit::Time { limit_ms: 7 })));
        assert_eq!(b.check().unwrap_err(), Limit::Time { limit_ms: 7 });
        let b = b.with_check_hook(Box::new(|| Ok(())));
        b.check().unwrap();
        b.cancel();
        assert_eq!(b.check().unwrap_err(), Limit::Cancelled);
    }

    #[test]
    fn unsupported_detail_is_capped_and_sanitised() {
        let long = "x".repeat(300);
        let Limit::Unsupported(s) = Limit::unsupported(&long) else {
            panic!("variant");
        };
        assert!(s.len() <= UNSUPPORTED_DETAIL_MAX);
        let Limit::Unsupported(s) = Limit::unsupported("ggml type 41\u{1b}[31m") else {
            panic!("variant");
        };
        assert_eq!(s, "ggml type 41\\u{001B}[31m");
    }
}
