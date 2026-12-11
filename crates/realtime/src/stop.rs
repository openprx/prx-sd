//! The tree stop used by rule M and rule K (design
//! `P000-B0-default-protection-design.md`, revision 6.1, section 3.7 steps 1
//! to 3, section 3.8; batch B0-L4).
//!
//! The sequence, run by [`run_stop`] for one tree:
//!
//! 1. **Stopping** (`t0`): `TS_STOPPING` is set in the tree's `tree_state`.
//!    From then on the tier 1 programs of `bpf/stop.bpf.c` refuse every
//!    write, unlink, rename, connect and fork by members, every signal from a
//!    member to a process outside the tree, every `SIGCONT` from a member and
//!    every `ptrace` by a member (M14). [`StopHandle::request`] sets the flag
//!    in the caller's thread before it queues the stop, so `t0` is the
//!    moment of the decision, not the moment the worker picks it up.
//! 2. **Freeze**: `cgroup.freeze` = 1 on the tree cgroup, then a wait for
//!    `frozen 1` in `cgroup.events` (target 100 ms, timeout 500 ms). Members
//!    the task iterator reports outside that cgroup, and every member when
//!    the tree has no cgroup or there is no cgroup v2 freezer, get `SIGSTOP`
//!    top-down (oldest first, so a parent is stopped before the children it
//!    could still fork) through pidfds, repeated until two passes find no
//!    new member.
//! 3. **Kill**: `cgroup.kill` when every process in the tree cgroup carries
//!    the tree id (a foreign process moved in by root makes the kill use the
//!    sweep alone, and the cgroup is thawed afterwards so the foreign process
//!    runs on; R2-3), **then always** a sweep: every task the iterator lists
//!    with the tree id, wherever its cgroup is, gets `SIGKILL` through a
//!    pidfd opened with the start-time check, repeated until a sweep finds no
//!    live member. X7 bound: no member running 1 s after `t0`.
//!
//! Restore, quarantine, the audit record and the notification (steps 4 to 6)
//! belong to B0-L5, which receives a [`StopReport`] through
//! [`StopFollowUp`]. The report carries an `O_PATH` descriptor on each
//! member's executable, taken while the tree was frozen, for the quarantine
//! of step 5.
//!
//! The engine is generic over [`StopOps`], so the order of the steps is unit
//! tested against a simulated process table; the Linux operations (pidfds,
//! cgroupfs, `/proc`) are [`ProcStopOps`].

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Target time for the cgroup freeze to report `frozen 1` (design 3.7 step 2).
pub const FREEZE_TARGET: Duration = Duration::from_millis(100);
/// The freeze wait gives up after this long and the stop goes on to the kill.
pub const FREEZE_TIMEOUT: Duration = Duration::from_millis(500);
/// X7: no member may run this long after `t0` (design 3.7 step 3, P000 X7).
pub const X7_BOUND: Duration = Duration::from_secs(1);
/// The sweep keeps going this long after `t0` before the stop is reported failed
/// (a member in uninterruptible sleep dies only when its I/O ends).
pub const KILL_DEADLINE: Duration = Duration::from_secs(10);
/// Pause between sweeps and between `cgroup.events` reads.
pub const POLL_INTERVAL: Duration = Duration::from_millis(5);
/// Upper bound of `SIGSTOP` passes (a tree that forks faster than the passes
/// stop it is killed anyway, by the sweep).
pub const MAX_SIGSTOP_PASSES: u32 = 64;
/// Consecutive `SIGSTOP` passes without a new member that end the freeze.
pub const QUIET_PASSES: u32 = 2;

/// Why a tree is stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StopCause {
    /// Rule M: mass encryption or overwrite of user files (3.7).
    RuleM,
    /// Rule K: a `Malicious` verdict on an object a running untrusted tree
    /// wrote, or on its memory (3.8, 2.6).
    RuleK,
    /// A behaviour verdict (3.8: the stop path accepts one as input).
    Behaviour,
}

impl StopCause {
    /// The name the audit record and the status use.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RuleM => "rule_m",
            Self::RuleK => "rule_k",
            Self::Behaviour => "behaviour",
        }
    }
}

/// Timing and capability settings of the stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopConfig {
    /// See [`FREEZE_TIMEOUT`].
    pub freeze_timeout: Duration,
    /// See [`X7_BOUND`].
    pub x7_bound: Duration,
    /// See [`KILL_DEADLINE`].
    pub kill_deadline: Duration,
    /// See [`POLL_INTERVAL`].
    pub poll_interval: Duration,
    /// See [`MAX_SIGSTOP_PASSES`].
    pub max_sigstop_passes: u32,
    /// The cgroup v2 freezer exists (probe of design 1.8); without it every
    /// member is stopped with `SIGSTOP`.
    pub cgroup_freezer: bool,
}

impl Default for StopConfig {
    fn default() -> Self {
        Self {
            freeze_timeout: FREEZE_TIMEOUT,
            x7_bound: X7_BOUND,
            kill_deadline: KILL_DEADLINE,
            poll_interval: POLL_INTERVAL,
            max_sigstop_passes: MAX_SIGSTOP_PASSES,
            cgroup_freezer: true,
        }
    }
}

// ── The state machine ───────────────────────────────────────────────────────

/// Where a stop is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StopPhase {
    /// Queued, `TS_STOPPING` possibly already set by the requester.
    Requested,
    /// Step 1 done: `TS_STOPPING` set (or found missing, a degraded row).
    Stopping,
    /// Step 2 done: the freeze ran (confirmed, timed out, or by `SIGSTOP`).
    Frozen,
    /// Step 3 running: `cgroup.kill` and the sweeps.
    Killing,
    /// No member is left running.
    Gone,
    /// The stop could not finish: the member list failed, or members still
    /// ran at the kill deadline.
    Failed,
}

impl StopPhase {
    /// Whether `self -> next` is a step of the sequence. The steps never run
    /// out of order: no kill before the freeze, no freeze before
    /// `TS_STOPPING`. A stop can fail from any phase that is not final.
    pub const fn may_advance(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Requested, Self::Stopping)
                | (Self::Stopping, Self::Frozen)
                | (Self::Frozen, Self::Killing)
                | (Self::Killing, Self::Gone)
                | (
                    Self::Requested | Self::Stopping | Self::Frozen | Self::Killing,
                    Self::Failed
                )
        )
    }

    /// `Gone` or `Failed`.
    pub const fn is_final(self) -> bool {
        matches!(self, Self::Gone | Self::Failed)
    }
}

/// A transition the sequence does not allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidTransition {
    /// The phase the stop was in.
    pub from: StopPhase,
    /// The phase asked for.
    pub to: StopPhase,
}

impl std::fmt::Display for InvalidTransition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "tree stop cannot go from {:?} to {:?}", self.from, self.to)
    }
}

impl std::error::Error for InvalidTransition {}

/// The phase of one stop with the instant each phase was entered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopMachine {
    phase: StopPhase,
    entered: Vec<(StopPhase, Instant)>,
}

impl StopMachine {
    /// A stop requested at `t0`.
    pub fn new(t0: Instant) -> Self {
        Self {
            phase: StopPhase::Requested,
            entered: vec![(StopPhase::Requested, t0)],
        }
    }

    /// The current phase.
    pub const fn phase(&self) -> StopPhase {
        self.phase
    }

    /// Every phase entered, in order, with its instant.
    pub fn history(&self) -> &[(StopPhase, Instant)] {
        &self.entered
    }

    /// Enters `next` at `at`.
    pub fn advance(&mut self, next: StopPhase, at: Instant) -> Result<(), InvalidTransition> {
        if !self.phase.may_advance(next) {
            return Err(InvalidTransition {
                from: self.phase,
                to: next,
            });
        }
        self.phase = next;
        self.entered.push((next, at));
        Ok(())
    }

    /// When `phase` was entered, if it was.
    pub fn entered_at(&self, phase: StopPhase) -> Option<Instant> {
        self.entered.iter().find(|(p, _)| *p == phase).map(|(_, t)| *t)
    }
}

// ── What the engine works on ────────────────────────────────────────────────

/// One member of a tree as the task iterator reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TreeMember {
    /// The process (thread-group id).
    pub tgid: u32,
    /// `task->start_boottime` of its leader, nanoseconds (identifies it beyond pid reuse).
    pub start_boottime: u64,
    /// Its cgroup v2 id.
    pub cgroup_id: u64,
    /// `PT_*` flags.
    pub flags: u32,
    /// Real uid.
    pub uid: u32,
}

impl TreeMember {
    /// The identity of the process: its pid and its start time.
    pub const fn key(&self) -> (u32, u64) {
        (self.tgid, self.start_boottime)
    }
}

/// The SIGSTOP order (design 3.7 step 2, "top-down"): oldest first, so a
/// parent, which always started before its children, is stopped before any
/// child it could still fork; ties by pid.
pub fn sigstop_order(members: &mut [TreeMember]) {
    members.sort_by_key(|m| (m.start_boottime, m.tgid));
}

/// The tree's cgroup as the stop found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeCgroup {
    /// Its directory.
    pub path: PathBuf,
    /// Its cgroup id (inode number).
    pub id: u64,
}

/// The signals the stop sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopSignal {
    /// `SIGSTOP` (the freeze fallback).
    Stop,
    /// `SIGKILL`.
    Kill,
}

/// What became of one signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// Delivered to the process the member record names.
    Sent,
    /// That process is gone (exited, or the pid names another process now).
    Gone,
    /// Not delivered for another reason (descriptor limit, permission); the
    /// next sweep tries again.
    Failed,
}

/// Whether a member still runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Liveness {
    /// Running (or stopped, or frozen, or dying but not yet exited).
    Running,
    /// Exited (a zombie counts), or the pid names another process now.
    Exited,
}

/// The kernel, cgroupfs and process operations of the stop.
///
/// Errors of the member list fail the stop; the other operations report what
/// happened and the engine decides. Implementations never signal a process
/// other than the one a [`TreeMember`] names (pid and start time).
pub trait StopOps {
    /// What [`Self::capture_exe`] returns (an `O_PATH` descriptor on Linux).
    type Exe;

    /// The clock.
    fn now(&self) -> Instant;
    /// Waits `d`.
    fn sleep(&mut self, d: Duration);
    /// Sets `TS_STOPPING`; `Ok(false)` when the tree has no `tree_state`
    /// (it is never created from userspace, audit M5).
    fn mark_stopping(&mut self, tree_id: u64) -> anyhow::Result<bool>;
    /// Sets `TS_FROZEN` (status only).
    fn mark_frozen(&mut self, tree_id: u64) -> anyhow::Result<()>;
    /// Every process whose entry carries `tree_id`, from the task iterator.
    fn members(&mut self, tree_id: u64) -> anyhow::Result<Vec<TreeMember>>;
    /// The tree's cgroup, when the tree was placed and a member is in it.
    fn tree_cgroup(&mut self, tree_id: u64, members: &[TreeMember]) -> Option<TreeCgroup>;
    /// `cgroup.freeze` = 1.
    fn freeze(&mut self, cg: &TreeCgroup) -> io::Result<()>;
    /// `frozen 1` in `cgroup.events`.
    fn frozen(&mut self, cg: &TreeCgroup) -> io::Result<bool>;
    /// `cgroup.freeze` = 0.
    fn thaw(&mut self, cg: &TreeCgroup) -> io::Result<()>;
    /// `cgroup.procs`.
    fn procs(&mut self, cg: &TreeCgroup) -> io::Result<Vec<u32>>;
    /// `cgroup.kill` = 1 (`Unsupported` before Linux 5.14).
    fn cgroup_kill(&mut self, cg: &TreeCgroup) -> io::Result<()>;
    /// Sends `sig` to the process `m` names, never to a reused pid.
    fn signal(&mut self, m: &TreeMember, sig: StopSignal) -> Delivery;
    /// Whether the process `m` names still runs.
    fn liveness(&mut self, m: &TreeMember) -> Liveness;
    /// A handle on the member's executable, for the quarantine (B0-L5).
    fn capture_exe(&mut self, m: &TreeMember) -> Option<Self::Exe>;
    /// Whether the tier 1 stop refusals of step 1 are attached.
    fn refusals_in_kernel(&self) -> bool;
}

// ── The report ──────────────────────────────────────────────────────────────

/// How step 2 went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreezeOutcome {
    /// The tree cgroup was frozen; `confirmed` false when `frozen 1` did not
    /// appear within the timeout (the stop went on to the kill).
    Cgroup {
        /// `frozen 1` was seen.
        confirmed: bool,
    },
    /// Writing `cgroup.freeze` failed: every member got `SIGSTOP`.
    CgroupFailed,
    /// The tree had no cgroup (not placed yet, or no member in it): `SIGSTOP`.
    NoCgroup,
    /// No cgroup v2 freezer on this host: `SIGSTOP`.
    NoFreezer,
}

/// What became of `cgroup.kill` in step 3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CgroupKill {
    /// Written; every process in the cgroup carried the tree id.
    Used,
    /// Not written: these processes in the tree cgroup do not carry the tree
    /// id (moved in by root); the sweep alone killed the members and the
    /// cgroup was thawed afterwards (R2-3).
    SkippedForeign(Vec<u32>),
    /// The tree has no cgroup.
    NoCgroup,
    /// `cgroup.kill` does not exist (kernel before 5.14).
    Unavailable,
    /// Reading `cgroup.procs` or writing `cgroup.kill` failed.
    Failed,
}

/// A part of the stop that ran in a weaker form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StopDegradation {
    /// Tier 2, or the stop programs did not load: the refusals of step 1
    /// (signals, `SIGCONT`, `ptrace`, fork, connect, unlink, rename, writes)
    /// are not made in the kernel between `t0` and the freeze.
    NoKernelRefusals,
    /// The tree had no `tree_state`, so `TS_STOPPING` could not be set and
    /// the tier 1 refusals did not apply.
    StoppingNotMarked,
    /// Members were stopped with `SIGSTOP` instead of the cgroup freezer.
    FreezeBySigstop,
    /// The cgroup freeze was not confirmed within the timeout.
    FreezeTimedOut,
    /// `cgroup.kill` was unavailable or failed; the sweep alone killed.
    CgroupKillUnavailable,
}

/// One member the stop saw, with the handle on its executable.
#[derive(Debug)]
pub struct StoppedMember<E> {
    /// The member.
    pub member: TreeMember,
    /// Its executable, captured while the tree was frozen (`None` when it
    /// had exited, or the capture failed).
    pub exe: Option<E>,
}

/// Durations after `t0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StopTimings {
    /// Step 2 finished (frozen, or the freeze gave up).
    pub frozen_after: Option<Duration>,
    /// The sweep found no live member.
    pub gone_after: Option<Duration>,
}

/// The result of one stop, handed to B0-L5 for steps 4 to 7.
#[derive(Debug)]
pub struct StopReport<E> {
    /// The tree.
    pub tree_id: u64,
    /// Why it was stopped.
    pub cause: StopCause,
    /// When `TS_STOPPING` was set (the decision).
    pub t0: Instant,
    /// The final phase: `Gone`, or `Failed`.
    pub phase: StopPhase,
    /// Every member any step saw, each once, in the order first seen.
    pub members: Vec<StoppedMember<E>>,
    /// The tree cgroup, when it had one.
    pub cgroup: Option<TreeCgroup>,
    /// Step 2.
    pub freeze: FreezeOutcome,
    /// `SIGSTOP` passes run (0 when the cgroup freeze covered the tree and
    /// the first two passes found nobody outside it, which still counts 2).
    pub sigstop_passes: u32,
    /// Members stopped with `SIGSTOP`.
    pub sigstopped: usize,
    /// Step 3, `cgroup.kill`.
    pub cgroup_kill: CgroupKill,
    /// Sweeps run.
    pub sweeps: u32,
    /// `SIGKILL`s delivered by the sweeps (the `cgroup.kill` ones are not counted).
    pub killed: usize,
    /// Timings.
    pub timings: StopTimings,
    /// Weaker forms the stop ran in (each once).
    pub degraded: Vec<StopDegradation>,
    /// Why the stop failed, when it did.
    pub error: Option<String>,
}

impl<E> StopReport<E> {
    fn new(tree_id: u64, cause: StopCause, t0: Instant) -> Self {
        Self {
            tree_id,
            cause,
            t0,
            phase: StopPhase::Requested,
            members: Vec::new(),
            cgroup: None,
            freeze: FreezeOutcome::NoCgroup,
            sigstop_passes: 0,
            sigstopped: 0,
            cgroup_kill: CgroupKill::NoCgroup,
            sweeps: 0,
            killed: 0,
            timings: StopTimings::default(),
            degraded: Vec::new(),
            error: None,
        }
    }

    /// Whether no member runs any more.
    pub fn gone(&self) -> bool {
        self.phase == StopPhase::Gone
    }

    /// Whether the tree was gone within `bound` of `t0` (X7 with [`X7_BOUND`]).
    pub fn gone_within(&self, bound: Duration) -> bool {
        self.gone() && self.timings.gone_after.is_some_and(|d| d <= bound)
    }

    fn degrade(&mut self, d: StopDegradation) {
        if !self.degraded.contains(&d) {
            self.degraded.push(d);
        }
    }

    fn note(&mut self, seen: &mut HashSet<(u32, u64)>, members: &[TreeMember]) {
        for m in members {
            if seen.insert(m.key()) {
                self.members.push(StoppedMember { member: *m, exe: None });
            }
        }
    }
}

// ── The engine ──────────────────────────────────────────────────────────────

/// One stop to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopRequest {
    /// The tree.
    pub tree_id: u64,
    /// Why.
    pub cause: StopCause,
    /// When the decision was taken and `TS_STOPPING` set.
    pub t0: Instant,
}

struct Run<'a, O: StopOps> {
    ops: &'a mut O,
    cfg: &'a StopConfig,
    tree: u64,
    t0: Instant,
    machine: StopMachine,
    report: StopReport<O::Exe>,
    seen: HashSet<(u32, u64)>,
}

impl<O: StopOps> Run<'_, O> {
    fn elapsed(&self) -> Duration {
        self.ops.now().saturating_duration_since(self.t0)
    }

    fn enter(&mut self, phase: StopPhase) {
        let at = self.ops.now();
        if let Err(e) = self.machine.advance(phase, at) {
            // The engine only asks for allowed steps; a refusal is a bug, recorded, never ignored.
            tracing::error!(tree_id = self.tree, "{e}");
            self.report.error.get_or_insert_with(|| e.to_string());
        }
    }

    fn fail(mut self, why: String) -> StopReport<O::Exe> {
        tracing::error!(tree_id = self.tree, "tree stop failed: {why}");
        self.enter(StopPhase::Failed);
        self.report.error = Some(why);
        self.report.phase = self.machine.phase();
        self.report
    }

    fn members(&mut self) -> anyhow::Result<Vec<TreeMember>> {
        let own = std::process::id();
        let mut v = self.ops.members(self.tree)?;
        // Never the service itself, never init: a guard, not a rule (neither is ever governed).
        v.retain(|m| m.tgid != own && m.tgid > 1);
        self.report.note(&mut self.seen, &v);
        Ok(v)
    }

    /// Step 2: the cgroup freeze, then `SIGSTOP` for members outside it.
    fn freeze(&mut self, members: &[TreeMember], cg: Option<&TreeCgroup>) -> anyhow::Result<()> {
        let frozen_id = match cg {
            None => {
                self.report.freeze = if self.cfg.cgroup_freezer {
                    FreezeOutcome::NoCgroup
                } else {
                    FreezeOutcome::NoFreezer
                };
                None
            }
            Some(_) if !self.cfg.cgroup_freezer => {
                self.report.freeze = FreezeOutcome::NoFreezer;
                None
            }
            Some(cg) => match self.ops.freeze(cg) {
                Ok(()) => {
                    let confirmed = self.wait_frozen(cg);
                    if !confirmed {
                        self.report.degrade(StopDegradation::FreezeTimedOut);
                    }
                    self.report.freeze = FreezeOutcome::Cgroup { confirmed };
                    Some(cg.id)
                }
                Err(e) => {
                    tracing::warn!(tree_id = self.tree, error = %e, "cgroup freeze failed; stopping members with SIGSTOP");
                    self.report.freeze = FreezeOutcome::CgroupFailed;
                    None
                }
            },
        };
        if frozen_id.is_none() {
            self.report.degrade(StopDegradation::FreezeBySigstop);
        }
        self.sigstop_passes(members, frozen_id)
    }

    fn wait_frozen(&mut self, cg: &TreeCgroup) -> bool {
        let start = self.ops.now();
        loop {
            match self.ops.frozen(cg) {
                Ok(true) => return true,
                Ok(false) => {}
                Err(e) => {
                    tracing::debug!(tree_id = self.tree, error = %e, "cgroup.events");
                }
            }
            if self.ops.now().saturating_duration_since(start) >= self.cfg.freeze_timeout {
                return false;
            }
            self.ops.sleep(self.cfg.poll_interval);
        }
    }

    /// `SIGSTOP` top-down to every member outside the frozen cgroup (every
    /// member without one), repeated until [`QUIET_PASSES`] passes in a row
    /// find no new member.
    fn sigstop_passes(&mut self, first: &[TreeMember], frozen_id: Option<u64>) -> anyhow::Result<()> {
        let mut stopped: HashSet<(u32, u64)> = HashSet::new();
        let mut quiet = 0u32;
        let mut members = first.to_vec();
        while quiet < QUIET_PASSES && self.report.sigstop_passes < self.cfg.max_sigstop_passes {
            if self.report.sigstop_passes > 0 {
                members = self.members()?;
            }
            self.report.sigstop_passes = self.report.sigstop_passes.saturating_add(1);
            let mut targets: Vec<TreeMember> = members
                .iter()
                .filter(|m| frozen_id != Some(m.cgroup_id) && !stopped.contains(&m.key()))
                .copied()
                .collect();
            sigstop_order(&mut targets);
            let mut found = 0usize;
            for m in &targets {
                stopped.insert(m.key());
                if self.ops.liveness(m) == Liveness::Exited {
                    continue;
                }
                found = found.saturating_add(1);
                if self.ops.signal(m, StopSignal::Stop) == Delivery::Sent {
                    self.report.sigstopped = self.report.sigstopped.saturating_add(1);
                }
            }
            quiet = if found == 0 { quiet.saturating_add(1) } else { 0 };
        }
        Ok(())
    }

    /// Step 3, first half: `cgroup.kill` when the cgroup holds members only.
    /// Returns the cgroup to thaw after the sweep (foreign processes).
    fn cgroup_kill(&mut self, cg: &TreeCgroup) -> anyhow::Result<Option<TreeCgroup>> {
        let members = self.members()?;
        let ours: HashSet<u32> = members.iter().map(|m| m.tgid).collect();
        let procs = match self.ops.procs(cg) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(tree_id = self.tree, error = %e, "cgroup.procs of the tree cgroup");
                self.report.cgroup_kill = CgroupKill::Failed;
                self.report.degrade(StopDegradation::CgroupKillUnavailable);
                return Ok(None);
            }
        };
        let foreign: Vec<u32> = procs.into_iter().filter(|p| !ours.contains(p)).collect();
        if !foreign.is_empty() {
            tracing::warn!(
                tree_id = self.tree,
                ?foreign,
                "processes without the tree id in the tree cgroup; killing by sweep alone"
            );
            self.report.cgroup_kill = CgroupKill::SkippedForeign(foreign);
            return Ok(Some(cg.clone()));
        }
        self.report.cgroup_kill = match self.ops.cgroup_kill(cg) {
            Ok(()) => CgroupKill::Used,
            Err(e) if e.kind() == io::ErrorKind::Unsupported => {
                self.report.degrade(StopDegradation::CgroupKillUnavailable);
                CgroupKill::Unavailable
            }
            Err(e) => {
                tracing::warn!(tree_id = self.tree, error = %e, "cgroup.kill");
                self.report.degrade(StopDegradation::CgroupKillUnavailable);
                CgroupKill::Failed
            }
        };
        Ok(None)
    }

    /// `SIGKILL` to a live member not signalled yet; a failed delivery is
    /// retried by the next sweep.
    fn kill_once(&mut self, m: &TreeMember, signalled: &mut HashSet<(u32, u64)>) {
        if !signalled.insert(m.key()) {
            return;
        }
        match self.ops.signal(m, StopSignal::Kill) {
            Delivery::Sent => self.report.killed = self.report.killed.saturating_add(1),
            Delivery::Gone => {}
            Delivery::Failed => {
                signalled.remove(&m.key());
            }
        }
    }

    /// Step 3, second half: sweeps until no member with the tree id runs.
    /// Returns false at the kill deadline.
    fn sweep(&mut self) -> bool {
        let mut signalled: HashSet<(u32, u64)> = HashSet::new();
        loop {
            self.report.sweeps = self.report.sweeps.saturating_add(1);
            match self.members() {
                Ok(members) => {
                    let mut live = 0usize;
                    for m in &members {
                        if self.ops.liveness(m) == Liveness::Exited {
                            continue;
                        }
                        live = live.saturating_add(1);
                        self.kill_once(m, &mut signalled);
                    }
                    if live == 0 {
                        return true;
                    }
                }
                Err(e) => {
                    tracing::warn!(tree_id = self.tree, "member sweep failed: {e:#}");
                }
            }
            if self.elapsed() >= self.cfg.kill_deadline {
                return false;
            }
            self.ops.sleep(self.cfg.poll_interval);
        }
    }

    fn run(mut self) -> StopReport<O::Exe> {
        if !self.ops.refusals_in_kernel() {
            self.report.degrade(StopDegradation::NoKernelRefusals);
        }

        // Step 1 (idempotent: the requester normally set it already).
        match self.ops.mark_stopping(self.tree) {
            Ok(true) => {}
            Ok(false) => self.report.degrade(StopDegradation::StoppingNotMarked),
            Err(e) => {
                tracing::warn!(tree_id = self.tree, "TS_STOPPING not set: {e:#}");
                self.report.degrade(StopDegradation::StoppingNotMarked);
            }
        }
        self.enter(StopPhase::Stopping);

        // Step 2.
        let members = match self.members() {
            Ok(m) => m,
            Err(e) => return self.fail(format!("tree members: {e:#}")),
        };
        let cg = self.ops.tree_cgroup(self.tree, &members);
        self.report.cgroup.clone_from(&cg);
        if let Err(e) = self.freeze(&members, cg.as_ref()) {
            return self.fail(format!("tree members during the freeze: {e:#}"));
        }
        if let Err(e) = self.ops.mark_frozen(self.tree) {
            tracing::debug!(tree_id = self.tree, "TS_FROZEN not set: {e:#}");
        }
        self.enter(StopPhase::Frozen);
        self.report.timings.frozen_after = Some(self.elapsed());

        // The executables, while nothing of the tree runs (quarantine, step 5).
        for i in 0..self.report.members.len() {
            let Some(m) = self.report.members.get(i).map(|s| s.member) else {
                continue;
            };
            if self.ops.liveness(&m) == Liveness::Exited {
                continue;
            }
            let exe = self.ops.capture_exe(&m);
            if let Some(slot) = self.report.members.get_mut(i) {
                slot.exe = exe;
            }
        }

        // Step 3.
        self.enter(StopPhase::Killing);
        let mut thaw_after = None;
        if let Some(cg) = cg.as_ref() {
            match self.cgroup_kill(cg) {
                Ok(t) => thaw_after = t,
                Err(e) => {
                    tracing::warn!(tree_id = self.tree, "tree members before cgroup.kill: {e:#}");
                    self.report.cgroup_kill = CgroupKill::Failed;
                }
            }
        } else {
            self.report.cgroup_kill = CgroupKill::NoCgroup;
        }
        let gone = self.sweep();
        if let Some(cg) = thaw_after
            && matches!(self.report.freeze, FreezeOutcome::Cgroup { .. })
            && let Err(e) = self.ops.thaw(&cg)
        {
            tracing::warn!(tree_id = self.tree, error = %e, "foreign processes left frozen in the tree cgroup");
        }
        if !gone {
            let why = format!(
                "members still running {} ms after t0 ({} sweeps)",
                self.elapsed().as_millis(),
                self.report.sweeps
            );
            return self.fail(why);
        }
        self.report.timings.gone_after = Some(self.elapsed());
        self.enter(StopPhase::Gone);
        self.report.phase = self.machine.phase();
        tracing::info!(
            tree_id = self.tree,
            cause = self.report.cause.as_str(),
            members = self.report.members.len(),
            gone_ms = self.report.timings.gone_after.map_or(0, |d| d.as_millis()),
            "tree stopped"
        );
        self.report
    }
}

/// Runs steps 1 to 3 of design 3.7 for `req.tree_id` and reports.
pub fn run_stop<O: StopOps>(ops: &mut O, req: &StopRequest, cfg: &StopConfig) -> StopReport<O::Exe> {
    let run = Run {
        tree: req.tree_id,
        t0: req.t0,
        machine: StopMachine::new(req.t0),
        report: StopReport::new(req.tree_id, req.cause, req.t0),
        seen: HashSet::new(),
        ops,
        cfg,
    };
    run.run()
}

// ── The worker and the interface for B0-L5 ──────────────────────────────────

/// Sets `TS_STOPPING` at the moment of the decision (the requester's thread).
pub trait StoppingMarker: Send + Sync {
    /// Sets the flag; `Ok(false)` when the tree has no `tree_state`.
    fn mark_stopping(&self, tree_id: u64) -> anyhow::Result<bool>;
}

/// Receives every finished stop: B0-L5 restores, quarantines, audits and
/// notifies (design 3.7 steps 4 to 6). Runs on the stop worker's thread.
pub trait StopFollowUp<E>: Send {
    /// One finished stop (gone or failed).
    fn stopped(&mut self, report: StopReport<E>);
}

impl<E, F: FnMut(StopReport<E>) + Send> StopFollowUp<E> for F {
    fn stopped(&mut self, report: StopReport<E>) {
        self(report);
    }
}

/// Asks the stop worker to stop a tree. Cheap to clone.
#[derive(Clone)]
pub struct StopHandle {
    tx: mpsc::Sender<StopRequest>,
    marker: Arc<dyn StoppingMarker>,
}

impl StopHandle {
    /// Sets `TS_STOPPING` now (`t0`, design 3.7 step 1) and queues the stop.
    /// False when the worker has ended.
    pub fn request(&self, tree_id: u64, cause: StopCause) -> bool {
        let t0 = Instant::now();
        match self.marker.mark_stopping(tree_id) {
            Ok(true) => {}
            Ok(false) => tracing::warn!(tree_id, "no tree_state: TS_STOPPING cannot be set"),
            Err(e) => tracing::warn!(tree_id, "TS_STOPPING not set: {e:#}"),
        }
        self.tx.send(StopRequest { tree_id, cause, t0 }).is_ok()
    }
}

impl std::fmt::Debug for StopHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StopHandle").finish_non_exhaustive()
    }
}

/// Trees stopped with success that are remembered, so a repeated request is
/// not run twice; beyond this the memory starts over.
const DONE_CAP: usize = 65_536;

/// The thread that runs the stops, one at a time, in request order.
#[derive(Debug)]
pub struct StopWorker {
    running: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl StopWorker {
    /// Starts the worker over `ops`; every finished stop goes to `follow_up`.
    pub fn spawn<O, F>(
        mut ops: O,
        cfg: StopConfig,
        marker: Arc<dyn StoppingMarker>,
        mut follow_up: F,
    ) -> io::Result<(Self, StopHandle)>
    where
        O: StopOps + Send + 'static,
        F: StopFollowUp<O::Exe> + 'static,
    {
        let (tx, rx) = mpsc::channel::<StopRequest>();
        let running = Arc::new(AtomicBool::new(true));
        let r = Arc::clone(&running);
        let thread = std::thread::Builder::new().name("b0-stop".to_owned()).spawn(move || {
            let mut done: HashMap<u64, Instant> = HashMap::new();
            while r.load(Ordering::Acquire) {
                let req = match rx.recv_timeout(Duration::from_millis(100)) {
                    Ok(req) => req,
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                };
                if done.contains_key(&req.tree_id) {
                    tracing::debug!(tree_id = req.tree_id, "tree already stopped");
                    continue;
                }
                let report = run_stop(&mut ops, &req, &cfg);
                if report.gone() {
                    if done.len() >= DONE_CAP {
                        done.clear();
                    }
                    done.insert(req.tree_id, req.t0);
                }
                follow_up.stopped(report);
            }
        })?;
        Ok((
            Self {
                running,
                thread: Some(thread),
            },
            StopHandle { tx, marker },
        ))
    }

    /// Ends the worker after the stop it is running, and waits for it.
    pub fn stop(&mut self) {
        self.running.store(false, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for StopWorker {
    fn drop(&mut self) {
        self.stop();
    }
}

// ── Linux operations: pidfds, cgroupfs, /proc ───────────────────────────────

/// The kernel state the Linux operations read and write: implemented over
/// the pinned taint maps in `ebpf::stop`.
#[cfg(target_os = "linux")]
pub trait TreeSource: Send + Sync {
    /// Sets `TS_STOPPING`; `Ok(false)` when the tree has no `tree_state`.
    fn mark_stopping(&self, tree_id: u64) -> anyhow::Result<bool>;
    /// Sets `TS_FROZEN`.
    fn mark_frozen(&self, tree_id: u64) -> anyhow::Result<()>;
    /// Every process with this tree id (task iterator, inside the test scope).
    fn members(&self, tree_id: u64) -> anyhow::Result<Vec<TreeMember>>;
    /// The cgroup id the tree was placed in.
    fn tree_cgroup_id(&self, tree_id: u64) -> anyhow::Result<Option<u64>>;
    /// Whether the tier 1 stop refusals are attached.
    fn refusals_in_kernel(&self) -> bool;
}

/// The Linux [`StopOps`]: signals through pidfds opened with the start-time
/// check (`prx-sd-remediation`), the tree cgroup under `layout`, and
/// `O_PATH` descriptors on `/proc/<pid>/exe`.
///
/// It keeps no descriptor between calls: every signal and every liveness
/// check opens its own pidfd, so a tree of any size never exhausts the
/// service's descriptor limit.
#[cfg(target_os = "linux")]
pub struct ProcStopOps<S> {
    source: S,
    layout: crate::cgroup::CgroupLayout,
}

#[cfg(target_os = "linux")]
impl<S: TreeSource> ProcStopOps<S> {
    /// Operations over `source`, with tree cgroups under `layout` (the
    /// placer's layout, so a test scope applies to both).
    pub const fn new(source: S, layout: crate::cgroup::CgroupLayout) -> Self {
        Self { source, layout }
    }

    /// The source.
    pub const fn source(&self) -> &S {
        &self.source
    }

    fn open(m: &TreeMember) -> Result<Option<prx_sd_remediation::linux::ProcessRef>, io::Error> {
        prx_sd_remediation::linux::ProcessRef::open(
            m.tgid,
            prx_sd_remediation::linux::ExpectedStart::BootNs(m.start_boottime),
        )
    }
}

/// Whether `dir`'s last component is the cgroup of tree `tree_id`
/// (`t<id>` in the slice, `sd-tree-<id>` as a leaf child; design 1.10).
#[cfg(target_os = "linux")]
fn is_tree_dir(dir: &std::path::Path, tree_id: u64) -> bool {
    dir.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == format!("t{tree_id:016x}") || n == format!("sd-tree-{tree_id:016x}"))
}

#[cfg(target_os = "linux")]
impl<S: TreeSource> StopOps for ProcStopOps<S> {
    type Exe = std::os::fd::OwnedFd;

    fn now(&self) -> Instant {
        Instant::now()
    }

    fn sleep(&mut self, d: Duration) {
        std::thread::sleep(d);
    }

    fn mark_stopping(&mut self, tree_id: u64) -> anyhow::Result<bool> {
        self.source.mark_stopping(tree_id)
    }

    fn mark_frozen(&mut self, tree_id: u64) -> anyhow::Result<()> {
        self.source.mark_frozen(tree_id)
    }

    fn members(&mut self, tree_id: u64) -> anyhow::Result<Vec<TreeMember>> {
        self.source.members(tree_id)
    }

    fn tree_cgroup(&mut self, tree_id: u64, members: &[TreeMember]) -> Option<TreeCgroup> {
        let id = match self.source.tree_cgroup_id(tree_id) {
            Ok(Some(id)) if id != 0 => id,
            Ok(_) => return None,
            Err(e) => {
                tracing::debug!(tree_id, "tree cgroup record: {e:#}");
                return None;
            }
        };
        members
            .iter()
            .filter(|m| m.cgroup_id == id)
            .find_map(|m| crate::cgroup::dir_of_member(&self.layout, m.tgid, id))
            // Never freeze or kill a cgroup that is not this tree's own directory.
            .filter(|dir| is_tree_dir(dir, tree_id))
            .map(|path| TreeCgroup { path, id })
    }

    fn freeze(&mut self, cg: &TreeCgroup) -> io::Result<()> {
        crate::cgroup::freeze(&cg.path)
    }

    fn frozen(&mut self, cg: &TreeCgroup) -> io::Result<bool> {
        Ok(crate::cgroup::events(&cg.path)?.frozen)
    }

    fn thaw(&mut self, cg: &TreeCgroup) -> io::Result<()> {
        crate::cgroup::thaw(&cg.path)
    }

    fn procs(&mut self, cg: &TreeCgroup) -> io::Result<Vec<u32>> {
        crate::cgroup::procs(&cg.path)
    }

    fn cgroup_kill(&mut self, cg: &TreeCgroup) -> io::Result<()> {
        crate::cgroup::kill(&cg.path)
    }

    fn signal(&mut self, m: &TreeMember, sig: StopSignal) -> Delivery {
        use prx_sd_remediation::linux::ProcSignal;
        let p = match Self::open(m) {
            Ok(Some(p)) => p,
            Ok(None) => return Delivery::Gone,
            Err(e) => {
                tracing::debug!(tgid = m.tgid, error = %e, "pidfd_open");
                return Delivery::Failed;
            }
        };
        let s = match sig {
            StopSignal::Stop => ProcSignal::Stop,
            StopSignal::Kill => ProcSignal::Kill,
        };
        match p.signal(s) {
            Ok(true) => Delivery::Sent,
            Ok(false) => Delivery::Gone,
            Err(e) => {
                tracing::debug!(tgid = m.tgid, error = %e, "pidfd_send_signal");
                Delivery::Failed
            }
        }
    }

    fn liveness(&mut self, m: &TreeMember) -> Liveness {
        // Unknown (an open or poll error) counts as running: the sweep goes on.
        match Self::open(m) {
            Ok(None) => Liveness::Exited,
            Ok(Some(p)) if p.has_exited().unwrap_or(false) => Liveness::Exited,
            Ok(Some(_)) | Err(_) => Liveness::Running,
        }
    }

    fn capture_exe(&mut self, m: &TreeMember) -> Option<Self::Exe> {
        use std::os::unix::fs::OpenOptionsExt as _;
        // Held first, so the checks below are about the process the pidfd names.
        let p = Self::open(m).ok()??;
        // O_PATH: the magic link is resolved without opening the file, so a
        // FUSE-served executable cannot stall the stop.
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
            .open(format!("/proc/{}/exe", m.tgid))
            .ok()?;
        // Still the same process after the open (the pid was not reused meanwhile).
        let ticks = prx_sd_remediation::linux::start_ticks(m.tgid)?;
        let expected = prx_sd_remediation::linux::ExpectedStart::BootNs(m.start_boottime);
        if !expected.matches(ticks, prx_sd_remediation::linux::ticks_per_second()) || p.has_exited().unwrap_or(true) {
            return None;
        }
        Some(std::os::fd::OwnedFd::from(f))
    }

    fn refusals_in_kernel(&self) -> bool {
        self.source.refusals_in_kernel()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    // ── A simulated process table ─────────────────────────────────────────────

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum State {
        Running,
        Stopped,
        Frozen,
        /// Exits at the next sleep.
        Dying,
        Exited,
    }

    #[derive(Debug, Clone)]
    struct Proc {
        member: TreeMember,
        /// Carries the tree id (a foreign process does not).
        in_tree: bool,
        state: State,
    }

    /// What the fake saw, in order.
    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Call {
        MarkStopping,
        MarkFrozen,
        Freeze,
        Thaw,
        CgroupKill,
        Signal(u32, StopSignal),
        Capture(u32),
    }

    const TREE: u64 = 0x77;
    const CG: u64 = 900;

    #[allow(clippy::struct_excessive_bools, reason = "one switch per simulated kernel condition")]
    struct Fake {
        clock: Instant,
        procs: BTreeMap<u32, Proc>,
        calls: Vec<Call>,
        has_state: bool,
        cgroup: bool,
        freeze_ok: bool,
        /// `frozen 1` appears after this many reads.
        frozen_after_reads: u32,
        reads: u32,
        cgroup_kill: io::ErrorKind,
        cgroup_kill_ok: bool,
        /// Forks done at the given call: (on freeze write, child) inside the cgroup.
        fork_on_freeze: Vec<TreeMember>,
        /// Forks done during the first SIGSTOP pass, outside the cgroup.
        fork_on_first_stop: Vec<TreeMember>,
        /// A process that ignores SIGKILL (uninterruptible sleep) for good.
        unkillable: Option<u32>,
        refusals: bool,
    }

    impl Fake {
        fn new() -> Self {
            Self {
                clock: Instant::now(),
                procs: BTreeMap::new(),
                calls: Vec::new(),
                has_state: true,
                cgroup: true,
                freeze_ok: true,
                frozen_after_reads: 2,
                reads: 0,
                cgroup_kill: io::ErrorKind::Other,
                cgroup_kill_ok: true,
                fork_on_freeze: Vec::new(),
                fork_on_first_stop: Vec::new(),
                unkillable: None,
                refusals: true,
            }
        }

        fn add(&mut self, tgid: u32, start: u64, cgroup_id: u64) -> TreeMember {
            let m = TreeMember {
                tgid,
                start_boottime: start,
                cgroup_id,
                flags: 1,
                uid: 1000,
            };
            self.procs.insert(
                tgid,
                Proc {
                    member: m,
                    in_tree: true,
                    state: State::Running,
                },
            );
            m
        }

        fn add_foreign(&mut self, tgid: u32) {
            let mut m = self.add(tgid, 1, CG);
            m.flags = 0;
            if let Some(p) = self.procs.get_mut(&tgid) {
                p.in_tree = false;
                p.member = m;
            }
        }

        fn running(&self, tgid: u32) -> bool {
            self.procs.get(&tgid).is_some_and(|p| p.state != State::Exited)
        }

        fn pos(&self, call: &Call) -> usize {
            self.calls
                .iter()
                .position(|c| c == call)
                .unwrap_or_else(|| panic!("{call:?} never happened: {:?}", self.calls))
        }

        fn spawn_child(&mut self, m: TreeMember, frozen: bool) {
            self.procs.insert(
                m.tgid,
                Proc {
                    member: m,
                    in_tree: true,
                    state: if frozen { State::Frozen } else { State::Running },
                },
            );
        }
    }

    impl StopOps for Fake {
        type Exe = u32;

        fn now(&self) -> Instant {
            self.clock
        }

        fn sleep(&mut self, d: Duration) {
            self.clock += d;
            for p in self.procs.values_mut() {
                if p.state == State::Dying && Some(p.member.tgid) != self.unkillable {
                    p.state = State::Exited;
                }
            }
        }

        fn mark_stopping(&mut self, _tree_id: u64) -> anyhow::Result<bool> {
            self.calls.push(Call::MarkStopping);
            Ok(self.has_state)
        }

        fn mark_frozen(&mut self, _tree_id: u64) -> anyhow::Result<()> {
            self.calls.push(Call::MarkFrozen);
            Ok(())
        }

        fn members(&mut self, tree_id: u64) -> anyhow::Result<Vec<TreeMember>> {
            assert_eq!(tree_id, TREE);
            // The kernel keeps a zombie's entry until it is reaped: exited ones are listed too.
            Ok(self.procs.values().filter(|p| p.in_tree).map(|p| p.member).collect())
        }

        fn tree_cgroup(&mut self, _tree_id: u64, members: &[TreeMember]) -> Option<TreeCgroup> {
            (self.cgroup && members.iter().any(|m| m.cgroup_id == CG)).then(|| TreeCgroup {
                path: PathBuf::from("/sys/fs/cgroup/prx-sd.slice/trees/u1000/t0000000000000077"),
                id: CG,
            })
        }

        fn freeze(&mut self, _cg: &TreeCgroup) -> io::Result<()> {
            self.calls.push(Call::Freeze);
            if !self.freeze_ok {
                return Err(io::Error::other("write failed"));
            }
            for p in self.procs.values_mut() {
                if p.member.cgroup_id == CG && p.state == State::Running {
                    p.state = State::Frozen;
                }
            }
            // A child forked at the freeze inside the cgroup is born frozen.
            for m in std::mem::take(&mut self.fork_on_freeze) {
                self.spawn_child(m, m.cgroup_id == CG);
            }
            Ok(())
        }

        fn frozen(&mut self, _cg: &TreeCgroup) -> io::Result<bool> {
            self.reads += 1;
            Ok(self.reads >= self.frozen_after_reads)
        }

        fn thaw(&mut self, _cg: &TreeCgroup) -> io::Result<()> {
            self.calls.push(Call::Thaw);
            for p in self.procs.values_mut() {
                if p.state == State::Frozen {
                    p.state = State::Running;
                }
            }
            Ok(())
        }

        fn procs(&mut self, _cg: &TreeCgroup) -> io::Result<Vec<u32>> {
            Ok(self
                .procs
                .values()
                .filter(|p| p.member.cgroup_id == CG && p.state != State::Exited)
                .map(|p| p.member.tgid)
                .collect())
        }

        fn cgroup_kill(&mut self, _cg: &TreeCgroup) -> io::Result<()> {
            if !self.cgroup_kill_ok {
                return Err(io::Error::from(self.cgroup_kill));
            }
            self.calls.push(Call::CgroupKill);
            for p in self.procs.values_mut() {
                if p.member.cgroup_id == CG && p.state != State::Exited {
                    p.state = State::Dying;
                }
            }
            Ok(())
        }

        fn signal(&mut self, m: &TreeMember, sig: StopSignal) -> Delivery {
            let Some(p) = self.procs.get_mut(&m.tgid) else {
                return Delivery::Gone;
            };
            if p.member.start_boottime != m.start_boottime || p.state == State::Exited {
                return Delivery::Gone;
            }
            assert!(p.in_tree, "a foreign process was signalled: {}", m.tgid);
            self.calls.push(Call::Signal(m.tgid, sig));
            match sig {
                StopSignal::Stop => {
                    if p.state == State::Running {
                        p.state = State::Stopped;
                    }
                    let forks = std::mem::take(&mut self.fork_on_first_stop);
                    for c in forks {
                        self.spawn_child(c, false);
                    }
                }
                StopSignal::Kill => p.state = State::Dying,
            }
            Delivery::Sent
        }

        fn liveness(&mut self, m: &TreeMember) -> Liveness {
            match self.procs.get(&m.tgid) {
                Some(p) if p.member.start_boottime == m.start_boottime && p.state != State::Exited => Liveness::Running,
                _ => Liveness::Exited,
            }
        }

        fn capture_exe(&mut self, m: &TreeMember) -> Option<u32> {
            self.calls.push(Call::Capture(m.tgid));
            Some(m.tgid)
        }

        fn refusals_in_kernel(&self) -> bool {
            self.refusals
        }
    }

    fn req(f: &Fake) -> StopRequest {
        StopRequest {
            tree_id: TREE,
            cause: StopCause::RuleM,
            t0: f.clock,
        }
    }

    fn run(f: &mut Fake) -> StopReport<u32> {
        let r = req(f);
        run_stop(f, &r, &StopConfig::default())
    }

    // ── The state machine ─────────────────────────────────────────────────────

    #[test]
    fn stop_phases_advance_only_in_order() {
        let t = Instant::now();
        let mut m = StopMachine::new(t);
        assert_eq!(m.phase(), StopPhase::Requested);
        // No freeze before TS_STOPPING, no kill before the freeze, no "gone" before the kill.
        for wrong in [StopPhase::Frozen, StopPhase::Killing, StopPhase::Gone] {
            assert_eq!(
                m.advance(wrong, t),
                Err(InvalidTransition {
                    from: StopPhase::Requested,
                    to: wrong
                })
            );
        }
        m.advance(StopPhase::Stopping, t).unwrap();
        assert!(m.advance(StopPhase::Killing, t).is_err());
        m.advance(StopPhase::Frozen, t).unwrap();
        assert!(m.advance(StopPhase::Gone, t).is_err());
        m.advance(StopPhase::Killing, t).unwrap();
        m.advance(StopPhase::Gone, t).unwrap();
        assert!(m.phase().is_final());
        // Nothing after a final phase, not even a failure.
        assert!(m.advance(StopPhase::Failed, t).is_err());
        assert!(m.advance(StopPhase::Stopping, t).is_err());
        let phases: Vec<StopPhase> = m.history().iter().map(|(p, _)| *p).collect();
        assert_eq!(
            phases,
            [
                StopPhase::Requested,
                StopPhase::Stopping,
                StopPhase::Frozen,
                StopPhase::Killing,
                StopPhase::Gone
            ]
        );
        assert_eq!(m.entered_at(StopPhase::Killing), Some(t));
    }

    #[test]
    fn stop_can_fail_from_every_phase_that_is_not_final() {
        for from in [
            StopPhase::Requested,
            StopPhase::Stopping,
            StopPhase::Frozen,
            StopPhase::Killing,
        ] {
            assert!(from.may_advance(StopPhase::Failed), "{from:?}");
        }
        for from in [StopPhase::Gone, StopPhase::Failed] {
            assert!(!from.may_advance(StopPhase::Failed), "{from:?}");
        }
    }

    #[test]
    fn sigstop_order_is_oldest_first() {
        let m = |tgid, start| TreeMember {
            tgid,
            start_boottime: start,
            cgroup_id: 0,
            flags: 1,
            uid: 0,
        };
        // A parent always started before its children, whatever the pids.
        let mut v = vec![m(300, 30), m(100, 50), m(200, 10), m(150, 30)];
        sigstop_order(&mut v);
        let order: Vec<u32> = v.iter().map(|m| m.tgid).collect();
        assert_eq!(order, [200, 150, 300, 100]);
    }

    // ── The sequence ──────────────────────────────────────────────────────────

    #[test]
    fn stop_marks_freezes_then_kills_and_always_sweeps() {
        let mut f = Fake::new();
        f.add(10, 100, CG);
        f.add(11, 200, CG);
        let rep = run(&mut f);
        assert!(rep.gone(), "{rep:?}");
        assert!(rep.gone_within(X7_BOUND), "{:?}", rep.timings);
        // Order: TS_STOPPING, freeze, TS_FROZEN, executables, cgroup.kill.
        let stopping = f.pos(&Call::MarkStopping);
        let freeze = f.pos(&Call::Freeze);
        let frozen = f.pos(&Call::MarkFrozen);
        let capture = f.pos(&Call::Capture(10));
        let kill = f.pos(&Call::CgroupKill);
        assert!(stopping < freeze && freeze < frozen && frozen < capture && capture < kill);
        assert_eq!(rep.freeze, FreezeOutcome::Cgroup { confirmed: true });
        assert_eq!(rep.cgroup_kill, CgroupKill::Used);
        assert!(rep.sweeps >= 1, "the sweep always runs after cgroup.kill");
        // Every member inside the frozen cgroup: no SIGSTOP; two quiet passes end the freeze.
        assert_eq!(rep.sigstopped, 0);
        assert_eq!(rep.sigstop_passes, QUIET_PASSES);
        assert!(rep.degraded.is_empty(), "{:?}", rep.degraded);
        assert!(!f.running(10) && !f.running(11));
        let exes: Vec<Option<u32>> = rep.members.iter().map(|m| m.exe).collect();
        assert_eq!(exes, [Some(10), Some(11)]);
    }

    #[test]
    fn m_freeze_includes_late_fork_inside_and_outside_the_cgroup() {
        let mut f = Fake::new();
        f.add(10, 100, CG);
        // Forked at the moment of the freeze into the tree cgroup: born frozen.
        f.fork_on_freeze.push(TreeMember {
            tgid: 12,
            start_boottime: 300,
            cgroup_id: CG,
            flags: 1,
            uid: 1000,
        });
        // A member outside the cgroup (placed late, or moved by tainted root),
        // which forks while the first SIGSTOP pass runs.
        f.add(20, 150, 555);
        f.fork_on_first_stop.push(TreeMember {
            tgid: 21,
            start_boottime: 400,
            cgroup_id: 555,
            flags: 1,
            uid: 1000,
        });
        let rep = run(&mut f);
        assert!(rep.gone(), "{rep:?}");
        // The late fork outside the cgroup was found by a later pass and stopped before the kill.
        let stop21 = f.pos(&Call::Signal(21, StopSignal::Stop));
        assert!(stop21 < f.pos(&Call::CgroupKill));
        assert!(f.calls.contains(&Call::Signal(20, StopSignal::Stop)));
        assert!(
            !f.calls.contains(&Call::Signal(12, StopSignal::Stop)),
            "frozen by the cgroup"
        );
        // Members outside the cgroup die by the sweep.
        assert!(f.calls.contains(&Call::Signal(20, StopSignal::Kill)));
        assert!(f.calls.contains(&Call::Signal(21, StopSignal::Kill)));
        for tgid in [10, 12, 20, 21] {
            assert!(!f.running(tgid), "{tgid} still runs");
        }
        let seen: Vec<u32> = rep.members.iter().map(|m| m.member.tgid).collect();
        assert_eq!(seen.len(), 4, "{seen:?}");
        assert!(rep.sigstop_passes > QUIET_PASSES, "a pass found the late fork");
    }

    #[test]
    fn sigstop_fallback_without_cgroup_is_top_down_until_two_quiet_passes() {
        let mut f = Fake::new();
        f.cgroup = false;
        f.add(30, 500, 1);
        f.add(31, 100, 1); // the oldest: stopped first
        f.add(32, 300, 1);
        let rep = run(&mut f);
        assert!(rep.gone());
        assert_eq!(rep.freeze, FreezeOutcome::NoCgroup);
        assert_eq!(rep.cgroup_kill, CgroupKill::NoCgroup);
        assert!(rep.degraded.contains(&StopDegradation::FreezeBySigstop));
        let stops: Vec<u32> = f
            .calls
            .iter()
            .filter_map(|c| match c {
                Call::Signal(t, StopSignal::Stop) => Some(*t),
                _ => None,
            })
            .collect();
        assert_eq!(stops, [31, 32, 30]);
        // One pass that found members, then two that found none.
        assert_eq!(rep.sigstop_passes, 1 + QUIET_PASSES);
        assert_eq!(rep.sigstopped, 3);
        // Every SIGSTOP comes before the first SIGKILL.
        let first_kill = f
            .calls
            .iter()
            .position(|c| matches!(c, Call::Signal(_, StopSignal::Kill)))
            .unwrap();
        let last_stop = f
            .calls
            .iter()
            .rposition(|c| matches!(c, Call::Signal(_, StopSignal::Stop)))
            .unwrap();
        assert!(last_stop < first_kill);
        assert_eq!(rep.killed, 3);
    }

    #[test]
    fn no_freezer_means_sigstop_even_with_a_cgroup() {
        let mut f = Fake::new();
        f.add(10, 1, CG);
        let r = req(&f);
        let cfg = StopConfig {
            cgroup_freezer: false,
            ..StopConfig::default()
        };
        let rep = run_stop(&mut f, &r, &cfg);
        assert!(rep.gone());
        assert_eq!(rep.freeze, FreezeOutcome::NoFreezer);
        assert!(!f.calls.contains(&Call::Freeze));
        assert!(f.calls.contains(&Call::Signal(10, StopSignal::Stop)));
        // The cgroup still exists, so cgroup.kill is still used.
        assert_eq!(rep.cgroup_kill, CgroupKill::Used);
    }

    #[test]
    fn failed_freeze_write_falls_back_to_sigstop_of_every_member() {
        let mut f = Fake::new();
        f.freeze_ok = false;
        f.add(10, 1, CG);
        f.add(11, 2, CG);
        let rep = run(&mut f);
        assert!(rep.gone());
        assert_eq!(rep.freeze, FreezeOutcome::CgroupFailed);
        assert!(f.calls.contains(&Call::Signal(10, StopSignal::Stop)));
        assert!(f.calls.contains(&Call::Signal(11, StopSignal::Stop)));
        assert!(rep.degraded.contains(&StopDegradation::FreezeBySigstop));
    }

    #[test]
    fn freeze_timeout_goes_on_to_the_kill() {
        let mut f = Fake::new();
        f.frozen_after_reads = u32::MAX;
        f.add(10, 1, CG);
        let rep = run(&mut f);
        assert!(rep.gone());
        assert_eq!(rep.freeze, FreezeOutcome::Cgroup { confirmed: false });
        assert!(rep.degraded.contains(&StopDegradation::FreezeTimedOut));
        let frozen_after = rep.timings.frozen_after.unwrap();
        assert!(frozen_after >= FREEZE_TIMEOUT && frozen_after < FREEZE_TIMEOUT + Duration::from_millis(50));
        assert!(rep.gone_within(X7_BOUND));
    }

    #[test]
    fn rule_m_kill_spares_foreign_tasks_in_tree_cgroup() {
        let mut f = Fake::new();
        f.add(10, 1, CG);
        f.add(11, 2, CG);
        f.add_foreign(99); // moved into the tree cgroup by root, no tree id
        let rep = run(&mut f);
        assert!(rep.gone(), "{rep:?}");
        assert_eq!(rep.cgroup_kill, CgroupKill::SkippedForeign(vec![99]));
        assert!(!f.calls.contains(&Call::CgroupKill));
        assert!(f.calls.contains(&Call::Signal(10, StopSignal::Kill)));
        assert!(f.calls.contains(&Call::Signal(11, StopSignal::Kill)));
        // Thawed after the sweep, so the foreign process runs on.
        let thaw = f.pos(&Call::Thaw);
        assert!(f.pos(&Call::Signal(11, StopSignal::Kill)) < thaw);
        assert_eq!(f.procs[&99].state, State::Running);
        assert!(rep.members.iter().all(|m| m.member.tgid != 99));
    }

    #[test]
    fn m_kill_sweeps_tree_id_after_cgroup_kill() {
        let mut f = Fake::new();
        f.add(10, 1, CG);
        // Left the cgroup through CLONE_INTO_CGROUP (tainted root in tier 2):
        // only the tree id finds it.
        f.add(40, 5, 4242);
        let rep = run(&mut f);
        assert!(rep.gone());
        assert_eq!(rep.cgroup_kill, CgroupKill::Used);
        let kill_cg = f.pos(&Call::CgroupKill);
        let kill_40 = f.pos(&Call::Signal(40, StopSignal::Kill));
        assert!(kill_cg < kill_40);
        assert!(!f.running(40));
    }

    #[test]
    fn cgroup_kill_unavailable_kills_by_sweep() {
        let mut f = Fake::new();
        f.cgroup_kill_ok = false;
        f.cgroup_kill = io::ErrorKind::Unsupported;
        f.add(10, 1, CG);
        let rep = run(&mut f);
        assert!(rep.gone());
        assert_eq!(rep.cgroup_kill, CgroupKill::Unavailable);
        assert!(rep.degraded.contains(&StopDegradation::CgroupKillUnavailable));
        assert!(f.calls.contains(&Call::Signal(10, StopSignal::Kill)));
    }

    #[test]
    fn reused_pid_is_never_signalled() {
        let mut f = Fake::new();
        f.cgroup = false;
        let m = f.add(10, 100, 1);
        // The pid now names another process: same pid, another start time.
        f.procs.insert(
            10,
            Proc {
                member: TreeMember {
                    start_boottime: 999,
                    ..m
                },
                in_tree: false,
                state: State::Running,
            },
        );
        let r = req(&f);
        let mut ops = ListOnly {
            inner: &mut f,
            list: vec![m],
        };
        let rep = run_stop(&mut ops, &r, &StopConfig::default());
        assert!(rep.gone(), "a member whose pid was reused has exited");
        assert!(f.calls.iter().all(|c| !matches!(c, Call::Signal(10, _))));
        assert_eq!(f.procs[&10].state, State::Running);
    }

    /// Lists a fixed member set (a record the iterator took before the pid was reused).
    struct ListOnly<'a> {
        inner: &'a mut Fake,
        list: Vec<TreeMember>,
    }

    impl StopOps for ListOnly<'_> {
        type Exe = u32;
        fn now(&self) -> Instant {
            self.inner.now()
        }
        fn sleep(&mut self, d: Duration) {
            self.inner.sleep(d);
        }
        fn mark_stopping(&mut self, t: u64) -> anyhow::Result<bool> {
            self.inner.mark_stopping(t)
        }
        fn mark_frozen(&mut self, t: u64) -> anyhow::Result<()> {
            self.inner.mark_frozen(t)
        }
        fn members(&mut self, _t: u64) -> anyhow::Result<Vec<TreeMember>> {
            Ok(self.list.clone())
        }
        fn tree_cgroup(&mut self, _t: u64, _m: &[TreeMember]) -> Option<TreeCgroup> {
            None
        }
        fn freeze(&mut self, cg: &TreeCgroup) -> io::Result<()> {
            self.inner.freeze(cg)
        }
        fn frozen(&mut self, cg: &TreeCgroup) -> io::Result<bool> {
            self.inner.frozen(cg)
        }
        fn thaw(&mut self, cg: &TreeCgroup) -> io::Result<()> {
            self.inner.thaw(cg)
        }
        fn procs(&mut self, cg: &TreeCgroup) -> io::Result<Vec<u32>> {
            self.inner.procs(cg)
        }
        fn cgroup_kill(&mut self, cg: &TreeCgroup) -> io::Result<()> {
            self.inner.cgroup_kill(cg)
        }
        fn signal(&mut self, m: &TreeMember, s: StopSignal) -> Delivery {
            self.inner.signal(m, s)
        }
        fn liveness(&mut self, m: &TreeMember) -> Liveness {
            self.inner.liveness(m)
        }
        fn capture_exe(&mut self, m: &TreeMember) -> Option<u32> {
            self.inner.capture_exe(m)
        }
        fn refusals_in_kernel(&self) -> bool {
            true
        }
    }

    #[test]
    fn member_that_never_dies_fails_the_stop_at_the_deadline() {
        let mut f = Fake::new();
        f.add(10, 1, CG);
        f.unkillable = Some(10);
        let rep = run(&mut f);
        assert_eq!(rep.phase, StopPhase::Failed);
        assert!(!rep.gone() && !rep.gone_within(X7_BOUND));
        assert!(rep.error.as_deref().unwrap_or("").contains("still running"));
        assert!(f.clock.saturating_duration_since(rep.t0) >= KILL_DEADLINE);
        // Signalled once, not once per sweep.
        let kills = f
            .calls
            .iter()
            .filter(|c| **c == Call::Signal(10, StopSignal::Kill))
            .count();
        assert_eq!(kills, 1);
    }

    #[test]
    fn missing_tree_state_and_tier2_are_reported_degraded() {
        let mut f = Fake::new();
        f.has_state = false;
        f.refusals = false;
        f.add(10, 1, CG);
        let rep = run(&mut f);
        assert!(rep.gone());
        assert!(rep.degraded.contains(&StopDegradation::StoppingNotMarked));
        assert!(rep.degraded.contains(&StopDegradation::NoKernelRefusals));
    }

    #[test]
    fn empty_tree_is_gone_at_once() {
        let mut f = Fake::new();
        let rep = run(&mut f);
        assert!(rep.gone());
        assert_eq!(rep.sweeps, 1);
        assert!(rep.members.is_empty());
    }

    #[test]
    fn exited_members_do_not_hold_the_sweep() {
        let mut f = Fake::new();
        f.cgroup = false;
        f.add(10, 1, 1);
        f.procs.get_mut(&10).unwrap().state = State::Exited; // a zombie still listed
        let rep = run(&mut f);
        assert!(rep.gone());
        assert_eq!(rep.killed, 0);
        assert_eq!(rep.members[0].exe, None, "no executable for an exited member");
    }

    // ── The worker ────────────────────────────────────────────────────────────

    struct Marker(std::sync::atomic::AtomicU64);

    impl StoppingMarker for Marker {
        fn mark_stopping(&self, tree_id: u64) -> anyhow::Result<bool> {
            self.0.store(tree_id, Ordering::SeqCst);
            Ok(true)
        }
    }

    /// A Send fake for the worker thread (real clock, no process table needed).
    struct Empty;

    impl StopOps for Empty {
        type Exe = ();
        fn now(&self) -> Instant {
            Instant::now()
        }
        fn sleep(&mut self, _d: Duration) {}
        fn mark_stopping(&mut self, _t: u64) -> anyhow::Result<bool> {
            Ok(true)
        }
        fn mark_frozen(&mut self, _t: u64) -> anyhow::Result<()> {
            Ok(())
        }
        fn members(&mut self, _t: u64) -> anyhow::Result<Vec<TreeMember>> {
            Ok(Vec::new())
        }
        fn tree_cgroup(&mut self, _t: u64, _m: &[TreeMember]) -> Option<TreeCgroup> {
            None
        }
        fn freeze(&mut self, _cg: &TreeCgroup) -> io::Result<()> {
            Ok(())
        }
        fn frozen(&mut self, _cg: &TreeCgroup) -> io::Result<bool> {
            Ok(true)
        }
        fn thaw(&mut self, _cg: &TreeCgroup) -> io::Result<()> {
            Ok(())
        }
        fn procs(&mut self, _cg: &TreeCgroup) -> io::Result<Vec<u32>> {
            Ok(Vec::new())
        }
        fn cgroup_kill(&mut self, _cg: &TreeCgroup) -> io::Result<()> {
            Ok(())
        }
        fn signal(&mut self, _m: &TreeMember, _s: StopSignal) -> Delivery {
            Delivery::Gone
        }
        fn liveness(&mut self, _m: &TreeMember) -> Liveness {
            Liveness::Exited
        }
        fn capture_exe(&mut self, _m: &TreeMember) -> Option<()> {
            None
        }
        fn refusals_in_kernel(&self) -> bool {
            true
        }
    }

    #[test]
    fn worker_marks_at_request_runs_once_and_hands_the_report_on() {
        let marker = Arc::new(Marker(std::sync::atomic::AtomicU64::new(0)));
        let (tx, rx) = mpsc::channel::<(u64, StopCause, StopPhase)>();
        let (mut worker, handle) =
            StopWorker::spawn(Empty, StopConfig::default(), marker.clone(), move |r: StopReport<()>| {
                let _ = tx.send((r.tree_id, r.cause, r.phase));
            })
            .unwrap();
        assert!(handle.request(5, StopCause::RuleK));
        // TS_STOPPING is set in the requester's thread, before the worker runs.
        assert_eq!(marker.0.load(Ordering::SeqCst), 5);
        let got = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(got, (5, StopCause::RuleK, StopPhase::Gone));
        // A second request for a tree already gone is not run again.
        assert!(handle.request(5, StopCause::RuleM));
        assert!(handle.request(6, StopCause::RuleM));
        let next = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(next.0, 6);
        worker.stop();
        assert!(!handle.request(7, StopCause::RuleM), "the worker has ended");
    }

    #[test]
    fn cause_names() {
        assert_eq!(StopCause::RuleM.as_str(), "rule_m");
        assert_eq!(StopCause::RuleK.as_str(), "rule_k");
        assert_eq!(StopCause::Behaviour.as_str(), "behaviour");
    }
}
