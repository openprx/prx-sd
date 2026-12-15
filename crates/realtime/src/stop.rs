//! The tree stop used by rule M and rule K (design
//! `P000-B0-default-protection-design.md`, revision 6.1, section 3.7 steps 1
//! to 3, section 3.8; batch B0-L4).
//!
//! The sequence, run by [`run_stop`] for one tree:
//!
//! 1. **Stopping** (`t0`): `TS_STOPPING` is set in the tree's `tree_state`.
//!    From then on the tier 1 programs of `bpf/stop.bpf.c` refuse, for
//!    members: every write (new write-opens, writes through descriptors
//!    already held, truncation, new writable shared mappings), unlink,
//!    rename, connect and fork, every signal to a process outside the tree,
//!    every `SIGCONT`, every `ptrace`, and the arming of SIGIO delivery
//!    (M14). `SIGCONT` to a member is refused from anyone but the service.
//!    [`StopHandle::request`] sets the flag in the caller's thread before it
//!    queues the stop, so `t0` is the moment of the decision, not the moment
//!    a worker picks it up. Writes through a shared mapping made before `t0`
//!    pass no hook; they end with the freeze.
//! 2. **Freeze**: `cgroup.freeze` = 1 on the tree cgroup, then a wait for
//!    `frozen 1` in `cgroup.events` (target 100 ms, timeout 500 ms). Members
//!    the task iterator reports outside that cgroup, and every member when
//!    the tree has no cgroup or there is no cgroup v2 freezer, get `SIGSTOP`
//!    top-down (members that trace other members first, then oldest first, so
//!    a parent is stopped before the children it could still fork), re-sent
//!    on every pass and once more just before the kill, until two passes
//!    find no new member. A member traced by a process outside the tree is
//!    killed at once: its tracer could swallow or undo the `SIGSTOP`.
//! 3. **Kill**: `cgroup.kill` when every process in the tree cgroup and in
//!    the cgroups below it carries the tree id (a foreign process moved in by
//!    root makes the kill use the sweep alone, and the cgroup is thawed
//!    afterwards so the foreign process runs on; R2-3), **then always** a
//!    sweep: every task the iterator lists with the tree id, wherever its
//!    cgroup is, gets `SIGKILL` through a pidfd opened with the start-time
//!    check, repeated until a sweep finds no live member. X7 bound: no member
//!    running 1 s after `t0`. A frozen cgroup on which `cgroup.kill` was not
//!    used is thawed at the end, whatever happened, so nothing foreign stays
//!    frozen.
//!
//! Restore, quarantine, the audit record and the notification (steps 4 to 6)
//! belong to B0-L5, which receives a [`StopReport`] through
//! [`StopFollowUp`]. The report carries an `O_PATH` descriptor on each
//! member's executable that could be taken. The capture runs on its own
//! thread from the moment the tree is frozen: it takes the oldest member
//! (the root, while it lives) and one member of every other executable
//! first, and the kill waits for that first pass while the tree is frozen,
//! at most [`CAPTURE_BEFORE_KILL`]; the other members are captured beside
//! the kill, which does not wait for them.
//!
//! Stops of different trees run concurrently on a small pool
//! ([`StopConfig::workers`]), so a member that does not die never holds back
//! the stop of another tree.
//!
//! The engine is generic over [`StopOps`], so the order of the steps is unit
//! tested against a simulated process table; the Linux operations (pidfds,
//! cgroupfs, `/proc`) are [`ProcStopOps`].

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Target time for the cgroup freeze to report `frozen 1` (design 3.7 step 2).
pub const FREEZE_TARGET: Duration = Duration::from_millis(100);
/// The freeze wait gives up after this long and the stop goes on to the kill.
/// The first member listing is retried for as long.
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
/// Stops that run at the same time, one per tree.
pub const STOP_WORKERS: usize = 4;
/// How long the report waits, after the sweep, for executable handles the
/// capture thread is still taking.
pub const CAPTURE_WAIT: Duration = Duration::from_millis(200);
/// How long the kill waits, with the tree frozen, for the handles on the
/// root's executable and on each distinct executable of the tree.
pub const CAPTURE_BEFORE_KILL: Duration = Duration::from_millis(50);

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
    /// Tier 2: a governed rename, link or symlink into a protected location,
    /// reverted by the service (D-A3r, 3.4).
    Persistence,
}

impl StopCause {
    /// The name the audit record and the status use.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RuleM => "rule_m",
            Self::RuleK => "rule_k",
            Self::Behaviour => "behaviour",
            Self::Persistence => "persistence",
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
    /// See [`STOP_WORKERS`] (at least one).
    pub workers: usize,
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
            workers: STOP_WORKERS,
        }
    }
}

// ── The kernel refusals of step 1 ───────────────────────────────────────────

/// The hooks of the refusal programs in `bpf/stop.bpf.c`, in program order.
/// The LSM program of a hook attaches to `bpf_lsm_<hook>`, the `fmod_ret`
/// program to `security_<hook>`.
pub const REFUSAL_HOOKS: [&str; 17] = [
    "file_open",
    "file_permission",
    "path_truncate",
    "file_truncate",
    "inode_unlink",
    "inode_rename",
    "socket_connect",
    "task_alloc",
    "task_kill",
    "ptrace_access_check",
    "ptrace_traceme",
    "file_send_sigiotask",
    "file_fcntl",
    "file_ioctl",
    "mmap_file",
    "file_mprotect",
    "file_ioctl_compat",
];

/// Index of `path_truncate` in [`REFUSAL_HOOKS`].
const HOOK_PATH_TRUNCATE: usize = 2;
/// Index of `file_truncate` in [`REFUSAL_HOOKS`].
const HOOK_FILE_TRUNCATE: usize = 3;
/// Index of `file_ioctl` in [`REFUSAL_HOOKS`].
const HOOK_FILE_IOCTL: usize = 13;
/// Index of `file_ioctl_compat` in [`REFUSAL_HOOKS`].
const HOOK_FILE_IOCTL_COMPAT: usize = 16;

/// Which refusals of design 3.7 step 1 the kernel makes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum KernelRefusals {
    /// Every essential hook is attached.
    Full,
    /// Some refusal programs are attached, but not these essential hooks.
    Partial(Vec<&'static str>),
    /// None (tier 2, no BTF, or the stop programs did not load).
    Absent,
}

impl KernelRefusals {
    /// What a set of attached hooks (one flag per entry of [`REFUSAL_HOOKS`])
    /// amounts to; `None` when nothing could be attached (tier 2, or the
    /// kernel's BTF was unreadable).
    ///
    /// The loader attaches a program to every hook whose kernel function
    /// exists (and fails when one does not attach), so a hook not attached is
    /// one the kernel lacks. Every hook is essential, except two that only
    /// newer kernels have, each essential where it exists:
    ///
    /// - `file_truncate` (Linux 6.2): before it, `ftruncate(2)` goes through
    ///   `path_truncate`, so its absence is accepted only while
    ///   `path_truncate` is attached;
    /// - `file_ioctl_compat` (Linux 6.8): before it, the 32-bit `ioctl(2)`
    ///   goes through `file_ioctl`, so its absence is accepted only while
    ///   `file_ioctl` is attached.
    pub fn from_attached(attached: Option<&[bool]>) -> Self {
        let Some(at) = attached else {
            return Self::Absent;
        };
        let has = |i: usize| at.get(i).copied().unwrap_or(false);
        let mut missing: Vec<&'static str> = REFUSAL_HOOKS
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != HOOK_FILE_TRUNCATE && *i != HOOK_FILE_IOCTL_COMPAT && !has(*i))
            .map(|(_, h)| *h)
            .collect();
        for (newer, older) in [
            (HOOK_FILE_TRUNCATE, HOOK_PATH_TRUNCATE),
            (HOOK_FILE_IOCTL_COMPAT, HOOK_FILE_IOCTL),
        ] {
            if !has(newer)
                && !has(older)
                && let Some(h) = REFUSAL_HOOKS.get(newer)
            {
                missing.push(h);
            }
        }
        if missing.is_empty() {
            Self::Full
        } else if (0..REFUSAL_HOOKS.len()).any(has) {
            Self::Partial(missing)
        } else {
            Self::Absent
        }
    }

    /// Whether every essential refusal is made.
    pub const fn is_full(&self) -> bool {
        matches!(self, Self::Full)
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
    /// Step 2 done: the freeze ran (confirmed, timed out, by `SIGSTOP`, or
    /// skipped because the members could not be listed).
    Frozen,
    /// Step 3 running: `cgroup.kill` and the sweeps.
    Killing,
    /// No member is left running.
    Gone,
    /// Members still ran at the kill deadline.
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

/// Takes handles on members' executables, on a thread of its own.
pub trait ExeCapture: Send + 'static {
    /// The handle (an `O_PATH` descriptor on Linux).
    type Exe: Send + 'static;
    /// A cheap name of the executable `m` runs, telling executables apart
    /// before any handle is taken (on Linux the link text of
    /// `/proc/<pid>/exe`: the kernel's path of the file, marked deleted when
    /// the file at that path was replaced, so two names are two files).
    fn exe_name(&mut self, m: &TreeMember) -> Option<String>;
    /// A handle on the executable of the process `m` names, if it still runs.
    fn capture(&mut self, m: &TreeMember) -> Option<Self::Exe>;
    /// A handle on the script an interpreter member runs (its operand file),
    /// taken while the member is held like its executable; `None` when the
    /// member runs no script or the capture cannot tell.
    fn capture_script(&mut self, _m: &TreeMember) -> Option<Self::Exe> {
        None
    }
}

/// The script file of the interpreter process a thread-group id names, read
/// from its argument area (the interpreter grammars are the caller's).
pub type ScriptOf = Arc<dyn Fn(u32) -> Option<PathBuf> + Send + Sync>;

/// What the capture thread sends.
enum CaptureMsg<E> {
    /// A handle on a member's executable.
    Exe((u32, u64), E),
    /// A handle on the script a member runs.
    Script((u32, u64), E),
    /// The root and one member of each executable are done.
    FirstPassDone,
}

/// The capture thread's order: oldest first, so the root comes first while
/// it lives; one member per executable name in a first pass, the rest after.
fn capture_all<C: ExeCapture>(cap: &mut C, mut list: Vec<TreeMember>, tx: &mpsc::Sender<CaptureMsg<C::Exe>>) {
    sigstop_order(&mut list);
    let mut taken: HashSet<String> = HashSet::new();
    let mut later = Vec::new();
    for m in list {
        let name = cap.exe_name(&m).filter(|n| !taken.contains(n));
        let Some(name) = name else {
            later.push(m);
            continue;
        };
        let Some(e) = cap.capture(&m) else {
            later.push(m);
            continue;
        };
        taken.insert(name);
        if tx.send(CaptureMsg::Exe(m.key(), e)).is_err() || !send_script(cap, &m, tx) {
            return;
        }
    }
    if tx.send(CaptureMsg::FirstPassDone).is_err() {
        return;
    }
    for m in later {
        if let Some(e) = cap.capture(&m)
            && (tx.send(CaptureMsg::Exe(m.key(), e)).is_err() || !send_script(cap, &m, tx))
        {
            return;
        }
    }
}

/// Captures and sends the script of `m`, if any; false when the receiver is gone.
fn send_script<C: ExeCapture>(cap: &mut C, m: &TreeMember, tx: &mpsc::Sender<CaptureMsg<C::Exe>>) -> bool {
    cap.capture_script(m)
        .is_none_or(|s| tx.send(CaptureMsg::Script(m.key(), s)).is_ok())
}

/// The kernel, cgroupfs and process operations of the stop.
///
/// The operations report what happened and the engine decides; a failed
/// member list is retried. Implementations never signal a process other
/// than the one a [`TreeMember`] names (pid and start time); the engine
/// checks [`Self::same_process`] before every signal as well.
pub trait StopOps {
    /// What the executable capture returns.
    type Exe: Send + 'static;
    /// The executable capture.
    type Capture: ExeCapture<Exe = Self::Exe>;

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
    /// The processes in the cgroup and in every cgroup below it (what
    /// `cgroup.kill` would kill).
    fn procs(&mut self, cg: &TreeCgroup) -> io::Result<Vec<u32>>;
    /// `cgroup.kill` = 1 (`Unsupported` before Linux 5.14).
    fn cgroup_kill(&mut self, cg: &TreeCgroup) -> io::Result<()>;
    /// Whether `m.tgid` still names the process that started at `m.start_boottime`.
    fn same_process(&mut self, m: &TreeMember) -> bool;
    /// Sends `sig` to the process `m` names, never to a reused pid.
    fn signal(&mut self, m: &TreeMember, sig: StopSignal) -> Delivery;
    /// Whether the process `m` names still runs.
    fn liveness(&mut self, m: &TreeMember) -> Liveness;
    /// The processes (thread-group ids) tracing any thread of the process `m`
    /// names; empty when none is traced.
    fn tracers(&mut self, m: &TreeMember) -> Vec<u32>;
    /// A capture of executables, to run on its own thread.
    fn capturer(&self) -> Self::Capture;
    /// Which tier 1 stop refusals of step 1 are attached.
    fn kernel_refusals(&self) -> KernelRefusals;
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
    /// The member list could not be read within the freeze timeout: nothing
    /// was frozen; the sweep killed by tree id as soon as the list could be read.
    Unlisted,
}

/// What became of `cgroup.kill` in step 3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CgroupKill {
    /// Written; every process in the cgroup and below it carried the tree id.
    Used,
    /// Not written: these processes in the tree cgroup or below it do not
    /// carry the tree id (moved in by root); the sweep alone killed the
    /// members and the cgroup was thawed afterwards (R2-3).
    SkippedForeign(Vec<u32>),
    /// The tree has no cgroup.
    NoCgroup,
    /// `cgroup.kill` does not exist (kernel before 5.14).
    Unavailable,
    /// Listing the members or the cgroup's processes, or writing
    /// `cgroup.kill`, failed; the sweep alone killed and the cgroup was thawed.
    Failed,
}

/// A part of the stop that ran in a weaker form.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum StopDegradation {
    /// Tier 2, or the stop programs did not load: the refusals of step 1
    /// (signals, `SIGCONT`, `ptrace`, fork, connect, unlink, rename, writes)
    /// are not made in the kernel between `t0` and the freeze.
    NoKernelRefusals,
    /// Only some refusal programs are attached: the refusals of these hooks
    /// are not made between `t0` and the freeze.
    PartialKernelRefusals(Vec<&'static str>),
    /// The tree had no `tree_state`, so `TS_STOPPING` could not be set and
    /// the tier 1 refusals did not apply.
    StoppingNotMarked,
    /// Members were stopped with `SIGSTOP` instead of the cgroup freezer.
    FreezeBySigstop,
    /// The cgroup freeze was not confirmed within the timeout.
    FreezeTimedOut,
    /// `cgroup.kill` was unavailable or failed; the sweep alone killed.
    CgroupKillUnavailable,
    /// A member traced by a process outside the tree was killed at once
    /// instead of being stopped (its tracer could undo a `SIGSTOP`).
    TracedByOutsider,
    /// The member list could not be read within the freeze timeout: no freeze.
    MembersUnlisted,
}

/// One member the stop saw, with the handle on its executable.
#[derive(Debug)]
pub struct StoppedMember<E> {
    /// The member.
    pub member: TreeMember,
    /// Its executable (`None` when it had exited before the capture got to
    /// it, the capture failed, or the member was first seen after the freeze).
    pub exe: Option<E>,
    /// The script it ran, when it was an interpreter running a script file.
    pub script: Option<E>,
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
    /// `SIGSTOP` passes run (at least [`QUIET_PASSES`] when the members could be listed).
    pub sigstop_passes: u32,
    /// Distinct members that received `SIGSTOP`.
    pub sigstopped: usize,
    /// Step 3, `cgroup.kill`.
    pub cgroup_kill: CgroupKill,
    /// Sweeps run.
    pub sweeps: u32,
    /// `SIGKILL`s delivered by the engine (the `cgroup.kill` ones are not counted).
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
                self.members.push(StoppedMember {
                    member: *m,
                    exe: None,
                    script: None,
                });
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

type Captured<E> = mpsc::Receiver<CaptureMsg<E>>;

struct Run<'a, O: StopOps> {
    ops: &'a mut O,
    cfg: &'a StopConfig,
    tree: u64,
    t0: Instant,
    machine: StopMachine,
    report: StopReport<O::Exe>,
    seen: HashSet<(u32, u64)>,
    /// Members a `SIGSTOP` pass has handled (stopped, exited, or killed early).
    stop_seen: HashSet<(u32, u64)>,
    /// Members a `SIGSTOP` reached.
    stop_sent: HashSet<(u32, u64)>,
    /// `SIGKILL`s delivered (each member once).
    signalled: HashSet<(u32, u64)>,
    /// The cgroup this stop froze.
    frozen_cg: Option<TreeCgroup>,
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

    fn members(&mut self) -> anyhow::Result<Vec<TreeMember>> {
        let own = std::process::id();
        let mut v = self.ops.members(self.tree)?;
        // Never the service itself, never init: a guard, not a rule (neither is ever governed).
        v.retain(|m| m.tgid != own && m.tgid > 1);
        self.report.note(&mut self.seen, &v);
        Ok(v)
    }

    /// Whether the process `m` names still runs; a pid that names another
    /// process now counts as exited (checked here, not only in the ops).
    fn alive(&mut self, m: &TreeMember) -> bool {
        self.ops.same_process(m) && self.ops.liveness(m) == Liveness::Running
    }

    /// Sends `sig` to the process `m` names, after the engine's own
    /// start-time check.
    fn send(&mut self, m: &TreeMember, sig: StopSignal) -> Delivery {
        if !self.ops.same_process(m) {
            return Delivery::Gone;
        }
        self.ops.signal(m, sig)
    }

    /// `SIGKILL` to a member not killed yet; a failed delivery is retried later.
    fn kill_once(&mut self, m: &TreeMember) {
        if !self.signalled.insert(m.key()) {
            return;
        }
        match self.send(m, StopSignal::Kill) {
            Delivery::Sent => self.report.killed = self.report.killed.saturating_add(1),
            Delivery::Gone => {}
            Delivery::Failed => {
                self.signalled.remove(&m.key());
            }
        }
    }

    /// The first member listing, retried until the freeze timeout (S-5).
    fn first_listing(&mut self) -> Option<Vec<TreeMember>> {
        let start = self.ops.now();
        loop {
            match self.members() {
                Ok(v) => return Some(v),
                Err(e) => tracing::warn!(tree_id = self.tree, "tree members: {e:#}"),
            }
            if self.ops.now().saturating_duration_since(start) >= self.cfg.freeze_timeout {
                return None;
            }
            self.ops.sleep(self.cfg.poll_interval);
        }
    }

    /// Step 2: the cgroup freeze, then `SIGSTOP` for members outside it.
    fn freeze(&mut self, members: &[TreeMember], cg: Option<&TreeCgroup>) -> Option<u64> {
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
                    self.frozen_cg = Some(cg.clone());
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
        self.sigstop_passes(members, frozen_id);
        frozen_id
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

    /// `SIGSTOP` passes over the members outside the frozen cgroup (every
    /// member without one) until [`QUIET_PASSES`] passes in a row find no
    /// new member. A pass whose listing fails ends the passes: the kill
    /// follows, and the sweep retries the listing.
    fn sigstop_passes(&mut self, first: &[TreeMember], frozen_id: Option<u64>) {
        let mut quiet = 0u32;
        let mut members = first.to_vec();
        while quiet < QUIET_PASSES && self.report.sigstop_passes < self.cfg.max_sigstop_passes {
            if self.report.sigstop_passes > 0 {
                match self.members() {
                    Ok(v) => members = v,
                    Err(e) => {
                        tracing::warn!(tree_id = self.tree, "tree members during the freeze: {e:#}");
                        break;
                    }
                }
            }
            self.report.sigstop_passes = self.report.sigstop_passes.saturating_add(1);
            let new = self.stop_outside(&members, frozen_id);
            quiet = if new == 0 { quiet.saturating_add(1) } else { 0 };
        }
    }

    /// One `SIGSTOP` pass; returns the members it saw for the first time.
    ///
    /// Members that trace other members go first (a younger tracer could
    /// otherwise resume its tracee or swallow its `SIGSTOP`), then oldest
    /// first. A member traced from outside the tree is killed at once. Every
    /// live target gets `SIGSTOP` again on every pass, so a `SIGCONT` the
    /// kernel could not refuse (tier 2) is undone.
    fn stop_outside(&mut self, members: &[TreeMember], frozen_id: Option<u64>) -> usize {
        let all: HashSet<u32> = members.iter().map(|m| m.tgid).collect();
        let mut targets: Vec<TreeMember> = members
            .iter()
            .filter(|m| frozen_id != Some(m.cgroup_id))
            .copied()
            .collect();
        let tracer_of: HashMap<u32, Vec<u32>> = targets
            .iter()
            .map(|m| (m.tgid, self.ops.tracers(m)))
            .filter(|(_, t)| !t.is_empty())
            .collect();
        let tracers: HashSet<u32> = tracer_of
            .values()
            .flatten()
            .filter(|t| all.contains(t))
            .copied()
            .collect();
        sigstop_order(&mut targets);
        targets.sort_by_key(|m| !tracers.contains(&m.tgid));
        let mut new = 0usize;
        for m in &targets {
            let first_time = self.stop_seen.insert(m.key());
            if !self.alive(m) {
                continue;
            }
            if first_time {
                new = new.saturating_add(1);
            }
            if tracer_of
                .get(&m.tgid)
                .is_some_and(|ts| ts.iter().any(|t| !all.contains(t)))
            {
                self.report.degrade(StopDegradation::TracedByOutsider);
                self.kill_once(m);
                continue;
            }
            if self.send(m, StopSignal::Stop) == Delivery::Sent {
                self.stop_sent.insert(m.key());
            }
        }
        self.report.sigstopped = self.stop_sent.len();
        new
    }

    /// Starts the executable capture on its own thread, for every member
    /// seen so far.
    fn start_capture(&self) -> Option<Captured<O::Exe>> {
        let list: Vec<TreeMember> = self.report.members.iter().map(|s| s.member).collect();
        let mut cap = self.ops.capturer();
        let (tx, rx) = mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("b0-stop-exe".to_owned())
            .spawn(move || capture_all(&mut cap, list, &tx));
        match spawned {
            Ok(_) => Some(rx),
            Err(e) => {
                tracing::warn!(tree_id = self.tree, error = %e, "executable capture thread");
                None
            }
        }
    }

    /// Whether the members are held still (frozen by the cgroup, or stopped
    /// with `SIGSTOP`), so waiting for the capture gives them no time to act.
    const fn held_still(&self) -> bool {
        matches!(
            self.report.freeze,
            FreezeOutcome::Cgroup { confirmed: true }
                | FreezeOutcome::NoCgroup
                | FreezeOutcome::NoFreezer
                | FreezeOutcome::CgroupFailed
        )
    }

    /// Collects what the capture took for at most `wait` (real time), until
    /// its first pass is done when `first_pass` is set, else until it ends.
    fn collect_capture(&mut self, rx: &Captured<O::Exe>, wait: Duration, first_pass: bool) {
        let until = Instant::now().checked_add(wait);
        loop {
            let left = until.map_or(Duration::ZERO, |u| u.saturating_duration_since(Instant::now()));
            match rx.recv_timeout(left) {
                Ok(CaptureMsg::Exe(key, exe)) => {
                    if let Some(slot) = self.report.members.iter_mut().find(|s| s.member.key() == key) {
                        slot.exe = Some(exe);
                    }
                }
                Ok(CaptureMsg::Script(key, script)) => {
                    if let Some(slot) = self.report.members.iter_mut().find(|s| s.member.key() == key) {
                        slot.script = Some(script);
                    }
                }
                Ok(CaptureMsg::FirstPassDone) => {
                    if first_pass {
                        return;
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => return,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    tracing::debug!(tree_id = self.tree, first_pass, "executable capture still running");
                    return;
                }
            }
        }
    }

    /// Step 3, first half: `cgroup.kill` when the cgroup and every cgroup
    /// below it hold members only.
    fn cgroup_kill(&mut self, cg: &TreeCgroup) {
        let members = match self.members() {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(tree_id = self.tree, "tree members before cgroup.kill: {e:#}");
                self.report.cgroup_kill = CgroupKill::Failed;
                self.report.degrade(StopDegradation::CgroupKillUnavailable);
                return;
            }
        };
        let ours: HashSet<u32> = members.iter().map(|m| m.tgid).collect();
        let procs = match self.ops.procs(cg) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(tree_id = self.tree, error = %e, "processes of the tree cgroup");
                self.report.cgroup_kill = CgroupKill::Failed;
                self.report.degrade(StopDegradation::CgroupKillUnavailable);
                return;
            }
        };
        let mut foreign: Vec<u32> = procs.into_iter().filter(|p| !ours.contains(p)).collect();
        if !foreign.is_empty() {
            foreign.sort_unstable();
            foreign.dedup();
            tracing::warn!(
                tree_id = self.tree,
                ?foreign,
                "processes without the tree id in the tree cgroup; killing by sweep alone"
            );
            self.report.cgroup_kill = CgroupKill::SkippedForeign(foreign);
            return;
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
    }

    /// Step 3, second half: sweeps until no member with the tree id runs.
    /// Returns false at the kill deadline.
    fn sweep(&mut self) -> bool {
        loop {
            self.report.sweeps = self.report.sweeps.saturating_add(1);
            match self.members() {
                Ok(members) => {
                    let mut live = 0usize;
                    for m in &members {
                        if !self.alive(m) {
                            continue;
                        }
                        live = live.saturating_add(1);
                        self.kill_once(m);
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
        match self.ops.kernel_refusals() {
            KernelRefusals::Full => {}
            KernelRefusals::Partial(missing) => {
                self.report.degrade(StopDegradation::PartialKernelRefusals(missing));
            }
            KernelRefusals::Absent => self.report.degrade(StopDegradation::NoKernelRefusals),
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
        let (cg, frozen_id) = if let Some(members) = self.first_listing() {
            let cg = self.ops.tree_cgroup(self.tree, &members);
            self.report.cgroup.clone_from(&cg);
            let frozen_id = self.freeze(&members, cg.as_ref());
            (cg, frozen_id)
        } else {
            tracing::error!(tree_id = self.tree, "tree members unreadable; killing by tree-id sweep");
            self.report.freeze = FreezeOutcome::Unlisted;
            self.report.degrade(StopDegradation::MembersUnlisted);
            (None, None)
        };
        if let Err(e) = self.ops.mark_frozen(self.tree) {
            tracing::debug!(tree_id = self.tree, "TS_FROZEN not set: {e:#}");
        }
        self.enter(StopPhase::Frozen);
        self.report.timings.frozen_after = Some(self.elapsed());

        // The executables (quarantine, step 5): the root and one member of
        // each executable while the tree is held still, bounded; the rest
        // beside the kill.
        let capture = self.start_capture();
        if let Some(rx) = capture.as_ref()
            && self.held_still()
        {
            self.collect_capture(rx, CAPTURE_BEFORE_KILL, true);
        }

        // Step 3. A SIGSTOP freeze is renewed once more just before the kill.
        self.enter(StopPhase::Killing);
        if !self.stop_sent.is_empty()
            && let Ok(members) = self.members()
        {
            self.stop_outside(&members, frozen_id);
        }
        if let Some(cg) = cg.as_ref() {
            self.cgroup_kill(cg);
        } else {
            self.report.cgroup_kill = CgroupKill::NoCgroup;
        }
        let gone = self.sweep();
        // A frozen cgroup that cgroup.kill did not empty may hold foreign
        // processes (or the check could not run): it never stays frozen.
        if let Some(fcg) = self.frozen_cg.take()
            && self.report.cgroup_kill != CgroupKill::Used
            && let Err(e) = self.ops.thaw(&fcg)
        {
            tracing::warn!(tree_id = self.tree, error = %e, "tree cgroup left frozen");
        }
        if let Some(rx) = capture {
            self.collect_capture(&rx, CAPTURE_WAIT, false);
        }
        if gone {
            self.report.timings.gone_after = Some(self.elapsed());
            self.enter(StopPhase::Gone);
            tracing::info!(
                tree_id = self.tree,
                cause = self.report.cause.as_str(),
                members = self.report.members.len(),
                gone_ms = self.report.timings.gone_after.map_or(0, |d| d.as_millis()),
                "tree stopped"
            );
        } else {
            let why = format!(
                "members still running {} ms after t0 ({} sweeps)",
                self.elapsed().as_millis(),
                self.report.sweeps
            );
            tracing::error!(tree_id = self.tree, "tree stop failed: {why}");
            self.enter(StopPhase::Failed);
            self.report.error = Some(why);
        }
        self.report.phase = self.machine.phase();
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
        stop_seen: HashSet::new(),
        stop_sent: HashSet::new(),
        signalled: HashSet::new(),
        frozen_cg: None,
        ops,
        cfg,
    };
    run.run()
}

// ── The worker pool and the interface for B0-L5 ─────────────────────────────

/// Sets `TS_STOPPING` at the moment of the decision (the requester's thread).
pub trait StoppingMarker: Send + Sync {
    /// Sets the flag; `Ok(false)` when the tree has no `tree_state`.
    fn mark_stopping(&self, tree_id: u64) -> anyhow::Result<bool>;
}

/// Receives every finished stop: B0-L5 restores, quarantines, audits and
/// notifies (design 3.7 steps 4 to 6). Runs on the dispatcher thread, one
/// report at a time.
pub trait StopFollowUp<E>: Send {
    /// One finished stop (gone or failed).
    fn stopped(&mut self, report: StopReport<E>);
}

impl<E, F: FnMut(StopReport<E>) + Send> StopFollowUp<E> for F {
    fn stopped(&mut self, report: StopReport<E>) {
        self(report);
    }
}

/// Asks the stop workers to stop a tree. Cheap to clone.
#[derive(Clone)]
pub struct StopHandle {
    tx: mpsc::Sender<StopRequest>,
    marker: Arc<dyn StoppingMarker>,
}

impl StopHandle {
    /// Sets `TS_STOPPING` now (`t0`, design 3.7 step 1) and queues the stop.
    /// False when the workers have ended.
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

/// How often the dispatcher looks for finished stops while no request arrives.
const DISPATCH_TICK: Duration = Duration::from_millis(5);

/// The stop workers: a dispatcher thread and a pool of stop threads.
///
/// Each of the [`StopConfig::workers`] threads runs one stop at a time, so
/// stops of different trees run concurrently; requests beyond the pool wait
/// in request order; a tree queued, running or already gone is not run twice.
#[derive(Debug)]
pub struct StopWorker {
    running: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

struct Dispatch<E, F> {
    workers: Vec<mpsc::Sender<StopRequest>>,
    threads: Vec<std::thread::JoinHandle<()>>,
    idle: Vec<usize>,
    pending: VecDeque<StopRequest>,
    active: HashSet<u64>,
    done: HashSet<u64>,
    done_rx: mpsc::Receiver<(usize, StopReport<E>)>,
    follow_up: F,
}

impl<E, F: StopFollowUp<E>> Dispatch<E, F> {
    fn reap(&mut self) {
        while let Ok((i, report)) = self.done_rx.try_recv() {
            self.idle.push(i);
            self.active.remove(&report.tree_id);
            if report.gone() {
                if self.done.len() >= DONE_CAP {
                    self.done.clear();
                }
                self.done.insert(report.tree_id);
            }
            self.follow_up.stopped(report);
        }
    }

    fn dispatch(&mut self) {
        while !self.pending.is_empty() {
            let Some(i) = self.idle.pop() else { return };
            let Some(req) = self.pending.pop_front() else {
                self.idle.push(i);
                return;
            };
            let sent = self.workers.get(i).is_some_and(|w| w.send(req).is_ok());
            if !sent {
                tracing::error!(tree_id = req.tree_id, worker = i, "stop worker gone");
                self.active.remove(&req.tree_id);
            }
        }
    }

    fn accept(&mut self, req: StopRequest) {
        if self.active.contains(&req.tree_id) || self.done.contains(&req.tree_id) {
            tracing::debug!(tree_id = req.tree_id, "tree already stopping or stopped");
            return;
        }
        self.active.insert(req.tree_id);
        self.pending.push_back(req);
    }

    fn busy(&self) -> bool {
        !self.pending.is_empty() || self.idle.len() < self.workers.len()
    }

    fn close(mut self) {
        self.workers.clear();
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
        self.reap();
    }
}

impl StopWorker {
    /// Starts the workers over clones of `ops`; every finished stop goes to
    /// `follow_up`.
    pub fn spawn<O, F>(
        ops: O,
        cfg: StopConfig,
        marker: Arc<dyn StoppingMarker>,
        follow_up: F,
    ) -> io::Result<(Self, StopHandle)>
    where
        O: StopOps + Clone + Send + 'static,
        F: StopFollowUp<O::Exe> + 'static,
    {
        let (tx, rx) = mpsc::channel::<StopRequest>();
        let (done_tx, done_rx) = mpsc::channel::<(usize, StopReport<O::Exe>)>();
        let n = cfg.workers.max(1);
        let mut d = Dispatch {
            workers: Vec::with_capacity(n),
            threads: Vec::with_capacity(n),
            idle: (0..n).rev().collect(),
            pending: VecDeque::new(),
            active: HashSet::new(),
            done: HashSet::new(),
            done_rx,
            follow_up,
        };
        let mut all_ops: Vec<O> = (1..n).map(|_| ops.clone()).collect();
        all_ops.push(ops);
        for (i, mut wops) in all_ops.into_iter().enumerate() {
            let (wtx, wrx) = mpsc::channel::<StopRequest>();
            let dtx = done_tx.clone();
            let t = std::thread::Builder::new()
                .name(format!("b0-stop-{i}"))
                .spawn(move || {
                    while let Ok(req) = wrx.recv() {
                        let report = run_stop(&mut wops, &req, &cfg);
                        if dtx.send((i, report)).is_err() {
                            break;
                        }
                    }
                })?;
            d.workers.push(wtx);
            d.threads.push(t);
        }
        drop(done_tx);
        let running = Arc::new(AtomicBool::new(true));
        let r = Arc::clone(&running);
        let thread = std::thread::Builder::new()
            .name("b0-stop-dispatch".to_owned())
            .spawn(move || {
                let mut open = true;
                while r.load(Ordering::Acquire) && (open || d.busy()) {
                    d.reap();
                    d.dispatch();
                    if !open {
                        std::thread::sleep(DISPATCH_TICK);
                        continue;
                    }
                    match rx.recv_timeout(DISPATCH_TICK) {
                        Ok(req) => d.accept(req),
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                        Err(mpsc::RecvTimeoutError::Disconnected) => open = false,
                    }
                }
                drop(rx);
                d.close();
            })?;
        Ok((
            Self {
                running,
                thread: Some(thread),
            },
            StopHandle { tx, marker },
        ))
    }

    /// Ends the workers after the stops they are running, and waits for them.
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
    /// Which tier 1 stop refusals are attached.
    fn kernel_refusals(&self) -> KernelRefusals;
}

/// The Linux [`StopOps`]: signals through pidfds opened with the start-time
/// check (`prx-sd-remediation`, with its `kill(2)` fallback), the tree cgroup
/// under `layout`, and `O_PATH` descriptors on `/proc/<pid>/exe`.
///
/// It keeps no descriptor between calls: every signal and every liveness
/// check opens its own pidfd, so a tree of any size never exhausts the
/// service's descriptor limit.
#[cfg(target_os = "linux")]
#[derive(Clone)]
pub struct ProcStopOps<S> {
    source: S,
    layout: crate::cgroup::CgroupLayout,
    script: Option<ScriptOf>,
}

#[cfg(target_os = "linux")]
impl<S: TreeSource> ProcStopOps<S> {
    /// Operations over `source`, with tree cgroups under `layout` (the
    /// placer's layout, so a test scope applies to both).
    pub const fn new(source: S, layout: crate::cgroup::CgroupLayout) -> Self {
        Self {
            source,
            layout,
            script: None,
        }
    }

    /// The capture also takes the script file of each interpreter member
    /// `script` names.
    #[must_use]
    pub fn with_scripts(mut self, script: Option<ScriptOf>) -> Self {
        self.script = script;
        self
    }

    /// The source.
    pub const fn source(&self) -> &S {
        &self.source
    }
}

#[cfg(target_os = "linux")]
fn open_member(m: &TreeMember) -> Result<Option<prx_sd_remediation::linux::ProcessRef>, io::Error> {
    prx_sd_remediation::linux::ProcessRef::open(
        m.tgid,
        prx_sd_remediation::linux::ExpectedStart::BootNs(m.start_boottime),
    )
}

/// Whether `dir`'s last component is the cgroup of tree `tree_id`
/// (`t<id>` in the slice, `sd-tree-<id>` as a leaf child; design 1.10).
#[cfg(target_os = "linux")]
fn is_tree_dir(dir: &std::path::Path, tree_id: u64) -> bool {
    dir.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == format!("t{tree_id:016x}") || n == format!("sd-tree-{tree_id:016x}"))
}

/// A numeric field (`"Tgid:"`, `"TracerPid:"`) of a `/proc/<id>/status` text.
pub fn parse_status_u32(status: &str, field: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix(field))
        .and_then(|v| v.trim().parse::<u32>().ok())
}

/// `TracerPid` of a `/proc/<id>/status` text (a thread id); `None` when not traced.
pub fn parse_tracer_pid(status: &str) -> Option<u32> {
    parse_status_u32(status, "TracerPid:").filter(|p| *p != 0)
}

/// The tracer of thread `thread` of process `tgid`, as the tracer's thread-group id.
#[cfg(target_os = "linux")]
fn thread_tracer(tgid: u32, thread: u32) -> Option<u32> {
    let status = std::fs::read_to_string(format!("/proc/{tgid}/task/{thread}/status")).ok()?;
    let tracer = parse_tracer_pid(&status)?;
    // `TracerPid` names the tracing thread; its process is what the tree is checked against.
    let tracer_status = std::fs::read_to_string(format!("/proc/{tracer}/status")).ok();
    Some(
        tracer_status
            .and_then(|s| parse_status_u32(&s, "Tgid:"))
            .unwrap_or(tracer),
    )
}

/// The Linux [`ExeCapture`]: an `O_PATH` descriptor on `/proc/<pid>/exe`,
/// taken while a pidfd holds the process and checked against its start time
/// afterwards.
#[cfg(target_os = "linux")]
#[derive(Clone, Default)]
pub struct ProcExeCapture {
    script: Option<ScriptOf>,
}

#[cfg(target_os = "linux")]
impl ProcExeCapture {
    /// Whether `m` still names the process that started at its start time
    /// and has not exited, after a handle was taken.
    fn still(m: &TreeMember, p: &prx_sd_remediation::linux::ProcessRef) -> bool {
        let Some(ticks) = prx_sd_remediation::linux::start_ticks(m.tgid) else {
            return false;
        };
        let expected = prx_sd_remediation::linux::ExpectedStart::BootNs(m.start_boottime);
        expected.matches(ticks, prx_sd_remediation::linux::ticks_per_second()) && !p.has_exited().unwrap_or(true)
    }
}

#[cfg(target_os = "linux")]
impl ExeCapture for ProcExeCapture {
    type Exe = std::os::fd::OwnedFd;

    fn exe_name(&mut self, m: &TreeMember) -> Option<String> {
        // readlink of the magic link: the kernel's path of the file, no file system call.
        std::fs::read_link(format!("/proc/{}/exe", m.tgid))
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    }

    fn capture(&mut self, m: &TreeMember) -> Option<Self::Exe> {
        use std::os::unix::fs::OpenOptionsExt as _;
        // Held first, so the checks below are about the process the pidfd names.
        let p = open_member(m).ok()??;
        // O_PATH: the magic link is resolved without opening the file, so a
        // FUSE-served executable cannot stall the capture.
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
            .open(format!("/proc/{}/exe", m.tgid))
            .ok()?;
        // Still the same process after the open (the pid was not reused meanwhile).
        Self::still(m, &p).then(|| std::os::fd::OwnedFd::from(f))
    }

    fn capture_script(&mut self, m: &TreeMember) -> Option<Self::Exe> {
        use std::os::unix::fs::OpenOptionsExt as _;
        let script = self.script.as_ref()?;
        let p = open_member(m).ok()??;
        let path = script(m.tgid)?;
        // O_PATH without following a last-component link: a link put in the
        // script's place yields the link, which is never quarantined.
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .ok()?;
        Self::still(m, &p).then(|| std::os::fd::OwnedFd::from(f))
    }
}

#[cfg(target_os = "linux")]
impl<S: TreeSource> StopOps for ProcStopOps<S> {
    type Exe = std::os::fd::OwnedFd;
    type Capture = ProcExeCapture;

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
        crate::cgroup::procs_below(&cg.path)
    }

    fn cgroup_kill(&mut self, cg: &TreeCgroup) -> io::Result<()> {
        crate::cgroup::kill(&cg.path)
    }

    fn same_process(&mut self, m: &TreeMember) -> bool {
        prx_sd_remediation::linux::start_ticks(m.tgid).is_some_and(|t| {
            prx_sd_remediation::linux::ExpectedStart::BootNs(m.start_boottime)
                .matches(t, prx_sd_remediation::linux::ticks_per_second())
        })
    }

    fn signal(&mut self, m: &TreeMember, sig: StopSignal) -> Delivery {
        use prx_sd_remediation::linux::ProcSignal;
        let p = match open_member(m) {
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
                tracing::debug!(tgid = m.tgid, error = %e, "signal");
                Delivery::Failed
            }
        }
    }

    fn liveness(&mut self, m: &TreeMember) -> Liveness {
        // Unknown (an open or poll error) counts as running: the sweep goes on.
        match open_member(m) {
            Ok(None) => Liveness::Exited,
            Ok(Some(p)) if p.has_exited().unwrap_or(false) => Liveness::Exited,
            Ok(Some(_)) | Err(_) => Liveness::Running,
        }
    }

    fn tracers(&mut self, m: &TreeMember) -> Vec<u32> {
        // Every thread: ptrace attaches to one thread, not to the process.
        let Ok(dir) = std::fs::read_dir(format!("/proc/{}/task", m.tgid)) else {
            return Vec::new();
        };
        let mut out: Vec<u32> = dir
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
            .filter_map(|tid| thread_tracer(m.tgid, tid))
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    fn capturer(&self) -> ProcExeCapture {
        ProcExeCapture {
            script: self.script.clone(),
        }
    }

    fn kernel_refusals(&self) -> KernelRefusals {
        self.source.kernel_refusals()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
#[path = "stop_tests.rs"]
mod tests;
