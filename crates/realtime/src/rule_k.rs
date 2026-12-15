//! Rule K: known-bad programs are refused at exec and quarantined, and a
//! governed tree that writes a known-bad file is stopped.
//!
//! Design `P000-B0-default-protection-design.md`, revision 6.1, sections 3.8
//! and 1.7; P010 L0 2.3 and 2.5; batch B0-L10.
//!
//! **Exec hold.** Every `FAN_OPEN_EXEC_PERM` event the reader does not answer
//! in its pre-pass is handed to the [`RuleKGate`] with the event descriptor,
//! and the reader reads on at once: it never hashes and never waits on a
//! scan (L0 2.3, rule S1). The gate:
//!
//! 1. looks the object's identity up ([`B0Lookup::identity`]); without B0
//!    the identity is [`Identity::NotTracked`];
//! 2. scans it ([`ExecScanner::scan`]): a trusted or untracked identity keeps
//!    the path it had (the hash lookup, now over all three digests and their
//!    sizes, Lead input MT-3); an untrusted or unknown identity gets the B1
//!    verdict, hash plus the YARA rules (design 3.8). The hash check runs for
//!    every held exec, so a hash-listed object is refused even when its
//!    identity is trusted (trust never overrides known-bad);
//! 3. answers `FAN_DENY` for a refusing verdict ([`KVerdict::Refuse`]),
//!    `FAN_ALLOW` for a clean one, and by the fail policy (L0 2.5,
//!    [`FailPolicy`]) for an incomplete or failed scan;
//! 4. hands a refusal to the follow-up ([`ExecFollowUp`]), which quarantines
//!    the object through the stamp-bound vault add and writes the audit
//!    record, after the answer and off the reader.
//!
//! A responder thread answers every event still unanswered at the exec
//! budget ([`EXEC_BUDGET`], 250 ms) by the fail policy; exactly one answer is
//! written per event (an atomic claim). A verdict that arrives after the
//! budget is never used for the answer; a late refusal still goes to the
//! follow-up (quarantine and audit; the program already runs, governed).
//!
//! **Post path.** A `CLOSE_WRITE` by a governed writer whose scan refuses
//! stops the writer's tree ([`post_action`], [`TreeStopper`], B0-L4) and the
//! file is quarantined.
//!
//! **Placement (S13).** The scan runs in the confined scan worker pool
//! whenever one is given ([`Scanners::with_confined`]); until then in this
//! process, and [`Scanners::unconfined`] is what the status states as
//! `unconfined_workers`.

use std::collections::VecDeque;
use std::fs::File;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::stop::{StopCause, StopHandle};

/// The exec budget (P010 L0 2.3, B4.4; design 1.7): an exec held for rule K
/// is answered within this time, by the verdict or by the fail policy.
pub const EXEC_BUDGET: Duration = Duration::from_millis(250);
/// Held execs queued for a scan at most (L0 2.3, the global bound).
pub const AUTH_QUEUE_BOUND: usize = 1024;
/// Unanswered execs of files of one owner at most (L0 2.3, F-L2).
pub const OWNER_BOUND: u32 = 64;
/// Exec events of one `read` that enter the queue at most (L0 2.3, FA part 2).
pub const BATCH_BOUND: usize = 256;
/// Scan threads.
pub const DISPATCHERS: usize = 2;

/// Owner counters are kept in this many slots, by uid; two owners sharing a
/// slot share its bound (stricter, never looser).
const OWNER_SLOTS: usize = 256;
/// The responder's longest sleep while nothing is held.
const RESPONDER_IDLE: Duration = Duration::from_millis(50);

// ── Identity and plan ───────────────────────────────────────────────────────

/// What the identity lookup found for the object of a held exec (design 1.1,
/// 3.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Identity {
    /// B0 is not active, so no identity is known: the exec keeps the path it
    /// had before B0 (the hash lookup).
    NotTracked,
    /// A trusted identity (design 1.1): the existing path, the hash lookup.
    Trusted,
    /// Not a trusted identity: the B1 verdict.
    Untrusted,
    /// The lookup failed: governed as untrusted ("unknown means governed").
    Unknown,
}

impl Identity {
    /// The scan an object of this identity gets.
    pub const fn plan(self) -> ScanPlan {
        match self {
            Self::NotTracked | Self::Trusted => ScanPlan::HashOnly,
            Self::Untrusted | Self::Unknown => ScanPlan::Full,
        }
    }

    /// Whether the fail policy's trust exemption applies (L0 2.5, hardened
    /// mode): only a trusted identity, never one that was not looked up.
    const fn exempt(self) -> bool {
        matches!(self, Self::Trusted)
    }

    /// The name the audit record and the status use.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotTracked => "not_tracked",
            Self::Trusted => "trusted",
            Self::Untrusted => "untrusted",
            Self::Unknown => "unknown",
        }
    }

    const fn code(self) -> u8 {
        match self {
            Self::NotTracked => 1,
            Self::Trusted => 2,
            Self::Untrusted => 3,
            Self::Unknown => 4,
        }
    }

    /// `None`: not looked up yet.
    const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::NotTracked),
            2 => Some(Self::Trusted),
            3 => Some(Self::Untrusted),
            4 => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// What a held exec is scanned with (design 3.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScanPlan {
    /// The hash lookup over MD5, SHA-1 and SHA-256 with their sized entries.
    HashOnly,
    /// The B1 verdict on the auth path: the hash lookup plus the YARA rules
    /// and the heuristics; never a network engine (L0 2.3).
    Full,
}

// ── Verdict and answer ──────────────────────────────────────────────────────

/// Why a verdict refuses (design 3.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KBasis {
    /// The object's hash is listed.
    HashListed,
    /// The verdict is `Malicious` and permits an automatic action.
    Malicious,
    /// A YARA rule of High or Critical severity matched.
    HighRule,
}

impl KBasis {
    /// The name the audit record uses.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HashListed => "hash_listed",
            Self::Malicious => "malicious",
            Self::HighRule => "high_rule",
        }
    }
}

/// The scan result reduced to what rule K acts on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KVerdict {
    /// Known-bad: refuse the exec, stop a governed writer, quarantine.
    Refuse {
        /// Why.
        basis: KBasis,
        /// The threat name.
        threat: String,
    },
    /// Complete and nothing to act on.
    Clean,
    /// No finding to act on, but the scan did not cover the whole object
    /// (L0 2.3, L-M1: never a verdict of Clean).
    Incomplete,
    /// The scan could not run (engine error, unreadable object, panic).
    Failed(String),
}

impl KVerdict {
    /// Whether this verdict refuses.
    pub const fn refuses(&self) -> bool {
        matches!(self, Self::Refuse { .. })
    }
}

/// The conditions the fail policy answers (L0 2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FailRow {
    /// No verdict within the exec budget (`exec_budget_exceeded`).
    BudgetExceeded,
    /// The scan was incomplete (`exec_incomplete`).
    Incomplete,
    /// The engine failed (`exec_engine_failed`).
    EngineFailed,
    /// The owner's or the global bound was reached (`exec_overload`).
    Overload,
    /// The gate is shutting down. Always allowed: the kernel allows every
    /// held event of a group anyway once the group is closed.
    Shutdown,
}

impl FailRow {
    /// The counter name of L0 2.5.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BudgetExceeded => "exec_budget_exceeded",
            Self::Incomplete => "exec_incomplete",
            Self::EngineFailed => "exec_engine_failed",
            Self::Overload => "exec_overload",
            Self::Shutdown => "exec_shutdown",
        }
    }
}

/// The fail policy of L0 2.5 for held execs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FailPolicy {
    /// `realtime.fail_closed_exec`: deny instead of allow, except for a
    /// trusted identity (the trust exemption) and, on overload, for files
    /// owned by root. Default false (allow; the program runs governed anyway,
    /// design 3.8).
    pub hardened: bool,
}

impl FailPolicy {
    /// Whether `row` is answered with ALLOW for an object of `identity` whose
    /// file is owned by root (`owner_root`).
    pub const fn allows(self, row: FailRow, identity: Identity, owner_root: bool) -> bool {
        if !self.hardened {
            return true;
        }
        match row {
            FailRow::Shutdown => true,
            FailRow::Overload => owner_root || identity.exempt(),
            FailRow::BudgetExceeded | FailRow::Incomplete | FailRow::EngineFailed => identity.exempt(),
        }
    }
}

/// The answer to a held exec whose scan finished: `(allow, the fail-policy
/// row when the fail policy decided)`.
pub const fn answer_for(
    verdict: &KVerdict,
    identity: Identity,
    policy: FailPolicy,
    owner_root: bool,
) -> (bool, Option<FailRow>) {
    match verdict {
        KVerdict::Refuse { .. } => (false, None),
        KVerdict::Clean => (true, None),
        KVerdict::Incomplete => (
            policy.allows(FailRow::Incomplete, identity, owner_root),
            Some(FailRow::Incomplete),
        ),
        KVerdict::Failed(_) => (
            policy.allows(FailRow::EngineFailed, identity, owner_root),
            Some(FailRow::EngineFailed),
        ),
    }
}

// ── Post path ───────────────────────────────────────────────────────────────

/// What rule K does after the scan of a `CLOSE_WRITE` (design 3.8, second
/// bullet).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PostAction {
    /// Nothing for rule K (the writer is not governed, or nothing refuses);
    /// the `--block` quarantine of the post path applies as before.
    None,
    /// Stop the writer's tree (3.7 steps 1 to 3), then quarantine the file.
    StopTreeAndQuarantine {
        /// The writer's tree.
        tree_id: u64,
    },
}

/// Rule K on the post path: a refusing verdict on a file written by a
/// process of a governed tree (`writer_tree`, looked up when the event
/// arrived) stops that tree.
pub const fn post_action(verdict: &KVerdict, writer_tree: Option<u64>) -> PostAction {
    match (verdict, writer_tree) {
        (KVerdict::Refuse { .. }, Some(tree_id)) if tree_id != 0 => PostAction::StopTreeAndQuarantine { tree_id },
        _ => PostAction::None,
    }
}

// ── Interfaces ──────────────────────────────────────────────────────────────

/// The B0 state rule K reads (Linux: the pinned taint maps,
/// `ebpf::rule_k::TaintLookup`).
pub trait B0Lookup: Send + Sync {
    /// The identity of the object behind `file` for a process `pid` about to
    /// execute it (the user grant of `UserAllowed` depends on its uid).
    fn identity(&self, file: &File, pid: u32) -> Identity;
    /// The tree of process `pid` when it is governed (design 1.4).
    fn governed_tree(&self, pid: u32) -> Option<u64>;
}

/// Stops a tree for rule K (B0-L4).
pub trait TreeStopper: Send + Sync {
    /// Sets `TS_STOPPING` now and queues the stop; false when it could not be
    /// queued.
    fn stop_tree(&self, tree_id: u64) -> bool;
}

impl TreeStopper for StopHandle {
    fn stop_tree(&self, tree_id: u64) -> bool {
        self.request(tree_id, StopCause::RuleK)
    }
}

/// What B0 gives rule K: the identity and governance lookup and the tree
/// stop. The B0 service builds it once its runtime is attached.
#[derive(Clone)]
pub struct B0RuleK {
    /// Identities and governed processes.
    pub lookup: Arc<dyn B0Lookup>,
    /// The tree stop.
    pub stopper: Arc<dyn TreeStopper>,
}

impl std::fmt::Debug for B0RuleK {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("B0RuleK").finish_non_exhaustive()
    }
}

/// One finished scan.
#[derive(Debug)]
pub struct KScan<E> {
    /// The verdict.
    pub verdict: KVerdict,
    /// What the follow-up needs to act (for example the stamp of the scanned
    /// descriptor); `None` when the scan produced none.
    pub evidence: Option<E>,
}

impl<E> KScan<E> {
    /// A scan without evidence.
    pub const fn bare(verdict: KVerdict) -> Self {
        Self {
            verdict,
            evidence: None,
        }
    }
}

/// Scans the object of a held exec through its event descriptor (rule S5:
/// never by path). Runs on a gate thread, never on the reader.
pub trait ExecScanner: Send + Sync + 'static {
    /// What a scan hands to the follow-up.
    type Evidence: Send + 'static;
    /// Scan `file` with `plan`.
    fn scan(&self, file: &File, plan: ScanPlan) -> KScan<Self::Evidence>;
}

/// The scanners of the gate: the confined worker pool when it exists
/// (design S13), else this process.
#[derive(Debug)]
pub struct Scanners<S> {
    in_process: S,
    confined: Option<S>,
}

impl<S> Scanners<S> {
    /// Scans in this process only (`unconfined_workers`).
    pub const fn in_process(scanner: S) -> Self {
        Self {
            in_process: scanner,
            confined: None,
        }
    }

    /// Scans through the confined worker pool `scanner`.
    #[must_use]
    pub fn with_confined(mut self, scanner: S) -> Self {
        self.confined = Some(scanner);
        self
    }

    /// Whether untrusted content is scanned inside this (root) process: the
    /// status states `unconfined_workers` while it is (S13).
    pub const fn unconfined(&self) -> bool {
        self.confined.is_none()
    }

    /// The scanner every scan uses.
    pub fn active(&self) -> &S {
        self.confined.as_ref().unwrap_or(&self.in_process)
    }
}

/// The source of the held events: answers them and names their file.
pub trait ExecEvents: Send + Sync {
    /// Writes the one answer of the event behind `event`.
    fn respond(&self, event: &File, allow: bool);
    /// The path of the event's file, for the follow-up (quarantine, audit).
    fn path(&self, event: &File) -> Option<PathBuf>;
}

/// A refused exec, after its answer.
#[derive(Debug)]
pub struct ExecRefusal<E> {
    /// The process that tried to execute it.
    pub pid: u32,
    /// The file's path when it could be read from the descriptor.
    pub path: Option<PathBuf>,
    /// Its identity.
    pub identity: Identity,
    /// Why it was refused.
    pub basis: KBasis,
    /// The threat name.
    pub threat: String,
    /// The verdict came after the budget: the exec was answered by the fail
    /// policy (allowed by default) and the program runs.
    pub late: bool,
    /// The scan's evidence.
    pub evidence: Option<E>,
}

/// Acts on a refused exec: quarantine and audit. Runs on a gate thread
/// after the answer was written.
pub trait ExecFollowUp<E>: Send + Sync + 'static {
    /// One refusal.
    fn refused(&self, refusal: ExecRefusal<E>);
}

impl<E, F: Fn(ExecRefusal<E>) + Send + Sync + 'static> ExecFollowUp<E> for F {
    fn refused(&self, refusal: ExecRefusal<E>) {
        self(refusal);
    }
}

// ── Counters ────────────────────────────────────────────────────────────────

/// The gate's counters (L0 2.5 rows, plus refusals and scans).
#[derive(Debug, Default)]
pub struct RuleKCounters {
    budget_exceeded: AtomicU64,
    incomplete: AtomicU64,
    engine_failed: AtomicU64,
    overload: AtomicU64,
    refused: AtomicU64,
    late_refused: AtomicU64,
    scans_hash: AtomicU64,
    scans_full: AtomicU64,
}

/// A copy of [`RuleKCounters`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RuleKCounts {
    /// `exec_budget_exceeded`.
    pub budget_exceeded: u64,
    /// `exec_incomplete`.
    pub incomplete: u64,
    /// `exec_engine_failed`.
    pub engine_failed: u64,
    /// `exec_overload`.
    pub overload: u64,
    /// Execs refused by a verdict.
    pub refused: u64,
    /// Refusing verdicts that came after the budget.
    pub late_refused: u64,
    /// Hash-only scans.
    pub scans_hash: u64,
    /// Full scans.
    pub scans_full: u64,
}

impl RuleKCounters {
    fn row(&self, row: FailRow) {
        let c = match row {
            FailRow::BudgetExceeded => &self.budget_exceeded,
            FailRow::Incomplete => &self.incomplete,
            FailRow::EngineFailed => &self.engine_failed,
            FailRow::Overload => &self.overload,
            FailRow::Shutdown => return,
        };
        c.fetch_add(1, Ordering::Relaxed);
    }

    fn snapshot(&self) -> RuleKCounts {
        RuleKCounts {
            budget_exceeded: self.budget_exceeded.load(Ordering::Relaxed),
            incomplete: self.incomplete.load(Ordering::Relaxed),
            engine_failed: self.engine_failed.load(Ordering::Relaxed),
            overload: self.overload.load(Ordering::Relaxed),
            refused: self.refused.load(Ordering::Relaxed),
            late_refused: self.late_refused.load(Ordering::Relaxed),
            scans_hash: self.scans_hash.load(Ordering::Relaxed),
            scans_full: self.scans_full.load(Ordering::Relaxed),
        }
    }
}

// ── The gate ────────────────────────────────────────────────────────────────

/// Settings of the gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateConfig {
    /// See [`EXEC_BUDGET`].
    pub budget: Duration,
    /// See [`AUTH_QUEUE_BOUND`].
    pub queue_bound: usize,
    /// See [`OWNER_BOUND`].
    pub owner_bound: u32,
    /// See [`BATCH_BOUND`].
    pub batch_bound: usize,
    /// See [`DISPATCHERS`] (at least one).
    pub dispatchers: usize,
    /// The fail policy.
    pub policy: FailPolicy,
}

impl Default for GateConfig {
    fn default() -> Self {
        Self {
            budget: EXEC_BUDGET,
            queue_bound: AUTH_QUEUE_BOUND,
            owner_bound: OWNER_BOUND,
            batch_bound: BATCH_BOUND,
            dispatchers: DISPATCHERS,
            policy: FailPolicy::default(),
        }
    }
}

const PENDING: u8 = 0;
const ANSWERED: u8 = 1;

/// One held exec.
struct Hold {
    file: File,
    pid: u32,
    owner: u32,
    deadline: Instant,
    state: AtomicU8,
    /// [`Identity::code`]; 0 until the dispatcher looked it up.
    identity: AtomicU8,
    events: Arc<dyn ExecEvents>,
}

impl Hold {
    fn answered(&self) -> bool {
        self.state.load(Ordering::Acquire) == ANSWERED
    }

    fn identity(&self) -> Option<Identity> {
        Identity::from_code(self.identity.load(Ordering::Acquire))
    }
}

struct Shared {
    owners: [AtomicU32; OWNER_SLOTS],
    counters: RuleKCounters,
    cfg: GateConfig,
    running: AtomicBool,
    unconfined: bool,
}

impl Shared {
    fn slot(&self, owner: u32) -> Option<&AtomicU32> {
        self.owners.get(usize::try_from(owner).unwrap_or(0) % OWNER_SLOTS)
    }

    /// Counts one more unanswered exec of `owner`; returns the count before.
    fn owner_add(&self, owner: u32) -> u32 {
        self.slot(owner).map_or(0, |s| s.fetch_add(1, Ordering::AcqRel))
    }

    fn owner_sub(&self, owner: u32) {
        if let Some(s) = self.slot(owner) {
            s.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// Claims `hold` and writes its one answer. False when it had been
    /// answered already.
    fn answer(&self, hold: &Hold, allow: bool, row: Option<FailRow>) -> bool {
        if hold
            .state
            .compare_exchange(PENDING, ANSWERED, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        hold.events.respond(&hold.file, allow);
        self.owner_sub(hold.owner);
        if let Some(row) = row {
            self.counters.row(row);
        }
        true
    }

    /// The fail-policy answer of `hold` for `row`.
    fn fail(&self, hold: &Hold, row: FailRow) -> bool {
        let identity = hold.identity().unwrap_or(Identity::NotTracked);
        let allow = self.cfg.policy.allows(row, identity, hold.owner == 0);
        self.answer(hold, allow, Some(row))
    }
}

/// The rule K exec gate: a bounded queue of held execs, the scan threads and
/// the responder that answers at the budget.
pub struct RuleKGate {
    shared: Arc<Shared>,
    dispatch: Vec<mpsc::SyncSender<Arc<Hold>>>,
    next: AtomicUsize,
    timer: Option<mpsc::Sender<Arc<Hold>>>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl std::fmt::Debug for RuleKGate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuleKGate")
            .field("cfg", &self.shared.cfg)
            .field("counts", &self.counts())
            .finish_non_exhaustive()
    }
}

impl RuleKGate {
    /// Starts the gate: the scan threads over `scanners`, the identity lookup
    /// of B0 when it is active (`b0`; without it every exec keeps the
    /// hash-only path), and `follow_up` for refusals.
    pub fn start<S, F>(
        scanners: Scanners<S>,
        b0: Option<&Arc<dyn B0Lookup>>,
        follow_up: F,
        cfg: GateConfig,
    ) -> std::io::Result<Self>
    where
        S: ExecScanner,
        F: ExecFollowUp<S::Evidence>,
    {
        let shared = Arc::new(Shared {
            owners: [const { AtomicU32::new(0) }; OWNER_SLOTS],
            counters: RuleKCounters::default(),
            cfg,
            running: AtomicBool::new(true),
            unconfined: scanners.unconfined(),
        });
        let scanners = Arc::new(scanners);
        let follow_up = Arc::new(follow_up);
        let n = cfg.dispatchers.max(1);
        let per_queue = (cfg.queue_bound / n).max(1);
        let mut dispatch = Vec::with_capacity(n);
        let mut threads = Vec::with_capacity(n + 1);
        for i in 0..n {
            let (tx, rx) = mpsc::sync_channel::<Arc<Hold>>(per_queue);
            let shared = Arc::clone(&shared);
            let scanners = Arc::clone(&scanners);
            let follow_up = Arc::clone(&follow_up);
            let b0 = b0.cloned();
            let t = std::thread::Builder::new()
                .name(format!("rule-k-scan-{i}"))
                .spawn(move || dispatcher(&rx, &shared, &scanners, b0.as_deref(), follow_up.as_ref()))?;
            dispatch.push(tx);
            threads.push(t);
        }
        let (timer, timer_rx) = mpsc::channel::<Arc<Hold>>();
        let responder_shared = Arc::clone(&shared);
        threads.push(
            std::thread::Builder::new()
                .name("rule-k-responder".to_owned())
                .spawn(move || responder(&timer_rx, &responder_shared))?,
        );
        Ok(Self {
            shared,
            dispatch,
            next: AtomicUsize::new(0),
            timer: Some(timer),
            threads,
        })
    }

    /// Takes one held exec from the reader: `file` is its event descriptor,
    /// `pid` the process, `in_batch` how many execs of the same `read` came
    /// before it. Never blocks: when a bound is reached the event is answered
    /// at once by the fail policy's overload row. One `fstat` (the owner),
    /// no open, no lock (rule S1).
    pub fn submit(&self, events: &Arc<dyn ExecEvents>, file: File, pid: u32, in_batch: usize) {
        let owner = owner_of(&file);
        let hold = Arc::new(Hold {
            file,
            pid,
            owner,
            deadline: Instant::now() + self.shared.cfg.budget,
            state: AtomicU8::new(PENDING),
            identity: AtomicU8::new(0),
            events: Arc::clone(events),
        });
        let cfg = &self.shared.cfg;
        if in_batch >= cfg.batch_bound || self.shared.owner_add(owner) >= cfg.owner_bound {
            if in_batch < cfg.batch_bound {
                // The owner's bound: undo this event's count (it is answered here).
                self.shared.owner_sub(owner);
            }
            let allow = cfg.policy.allows(FailRow::Overload, Identity::NotTracked, owner == 0);
            if hold
                .state
                .compare_exchange(PENDING, ANSWERED, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                hold.events.respond(&hold.file, allow);
                self.shared.counters.row(FailRow::Overload);
            }
            return;
        }
        let timed = self.timer.as_ref().is_some_and(|t| t.send(Arc::clone(&hold)).is_ok());
        if !timed {
            self.shared.answer(&hold, true, Some(FailRow::Shutdown));
            return;
        }
        if !self.enqueue(Arc::clone(&hold)) {
            self.shared.fail(&hold, FailRow::Overload);
        }
    }

    /// Puts `hold` on a scan queue, starting with the next one in turn;
    /// false when every queue is full or gone.
    fn enqueue(&self, mut hold: Arc<Hold>) -> bool {
        let n = self.dispatch.len();
        let start = self.next.fetch_add(1, Ordering::Relaxed);
        for k in 0..n {
            let Some(tx) = self.dispatch.get(start.wrapping_add(k) % n) else {
                continue;
            };
            match tx.try_send(hold) {
                Ok(()) => return true,
                Err(mpsc::TrySendError::Full(h) | mpsc::TrySendError::Disconnected(h)) => hold = h,
            }
        }
        false
    }

    /// The counters.
    pub fn counts(&self) -> RuleKCounts {
        self.shared.counters.snapshot()
    }

    /// Whether untrusted content is scanned inside this process (S13).
    pub fn unconfined(&self) -> bool {
        self.shared.unconfined
    }

    /// Stops the threads: every event still held is answered by the fail
    /// policy's shutdown row (allow), and no further scan starts.
    pub fn shutdown(&mut self) {
        self.shared.running.store(false, Ordering::Release);
        self.dispatch.clear();
        drop(self.timer.take());
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

impl Drop for RuleKGate {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn owner_of(file: &File) -> u32 {
    use std::os::unix::fs::MetadataExt as _;
    // An owner that cannot be read counts as a non-root owner (stricter).
    file.metadata().map_or(u32::MAX, |m| m.uid())
}

/// One scan thread: identity, scan, answer, follow-up.
fn dispatcher<S: ExecScanner, F: ExecFollowUp<S::Evidence>>(
    rx: &mpsc::Receiver<Arc<Hold>>,
    shared: &Shared,
    scanners: &Scanners<S>,
    b0: Option<&dyn B0Lookup>,
    follow_up: &F,
) {
    while let Ok(hold) = rx.recv() {
        if !shared.running.load(Ordering::Acquire) {
            // The responder answers it at shutdown.
            continue;
        }
        let identity = b0.map_or(Identity::NotTracked, |lookup| {
            catch_unwind(AssertUnwindSafe(|| lookup.identity(&hold.file, hold.pid))).unwrap_or(Identity::Unknown)
        });
        hold.identity.store(identity.code(), Ordering::Release);
        let plan = identity.plan();
        let counter = match plan {
            ScanPlan::HashOnly => &shared.counters.scans_hash,
            ScanPlan::Full => &shared.counters.scans_full,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        let scan = catch_unwind(AssertUnwindSafe(|| scanners.active().scan(&hold.file, plan)))
            .unwrap_or_else(|_| KScan::bare(KVerdict::Failed("the scanner panicked".to_owned())));
        let (allow, row) = answer_for(&scan.verdict, identity, shared.cfg.policy, hold.owner == 0);
        let in_time = shared.answer(&hold, allow, row);
        let KVerdict::Refuse { basis, threat } = scan.verdict else {
            continue;
        };
        let late = !in_time;
        if late {
            shared.counters.late_refused.fetch_add(1, Ordering::Relaxed);
        } else {
            shared.counters.refused.fetch_add(1, Ordering::Relaxed);
        }
        let refusal = ExecRefusal {
            pid: hold.pid,
            path: hold.events.path(&hold.file),
            identity,
            basis,
            threat,
            late,
            evidence: scan.evidence,
        };
        if catch_unwind(AssertUnwindSafe(|| follow_up.refused(refusal))).is_err() {
            tracing::error!(pid = hold.pid, "rule K follow-up panicked");
        }
    }
}

/// The responder: answers every hold still unanswered at its deadline by the
/// fail policy. Deadlines are arrival plus one fixed budget, so the queue is
/// in deadline order.
fn responder(rx: &mpsc::Receiver<Arc<Hold>>, shared: &Shared) {
    let mut held: VecDeque<Arc<Hold>> = VecDeque::new();
    loop {
        let now = Instant::now();
        while let Some(front) = held.front() {
            if front.answered() {
                held.pop_front();
            } else if front.deadline <= now {
                if let Some(h) = held.pop_front() {
                    shared.fail(&h, FailRow::BudgetExceeded);
                }
            } else {
                break;
            }
        }
        let wait = held
            .front()
            .map_or(RESPONDER_IDLE, |f| f.deadline.saturating_duration_since(now));
        match rx.recv_timeout(wait) {
            Ok(h) => held.push_back(h),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    for h in held {
        shared.answer(&h, true, Some(FailRow::Shutdown));
    }
}

/// The real uid of `/proc/<pid>/status` (its `Uid:` line, first field).
pub fn parse_real_uid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

#[cfg(test)]
#[path = "rule_k_tests.rs"]
mod tests;
