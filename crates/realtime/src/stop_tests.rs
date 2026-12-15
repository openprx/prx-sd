//! Unit tests of the tree stop engine against a simulated process table.

use super::*;
use std::collections::BTreeMap;

// ── A simulated process table ───────────────────────────────────────────────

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
}

const TREE: u64 = 0x77;
/// The tree cgroup, and a child cgroup below it.
const CG: u64 = 900;
const CG_CHILD: u64 = 901;

/// The simulated kernel. It signals and reports by pid alone, as a careless
/// kernel interface would: telling a reused pid apart is left to the engine
/// ([`StopOps::same_process`]).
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
    /// Children forked at the freeze write.
    fork_on_freeze: Vec<TreeMember>,
    /// Children forked during the first SIGSTOP.
    fork_on_first_stop: Vec<TreeMember>,
    /// A process that ignores SIGKILL (uninterruptible sleep) for good.
    unkillable: Option<u32>,
    refusals: KernelRefusals,
    /// Member listings numbered from 1 that fail.
    fail_listings: std::ops::Range<u32>,
    listings: u32,
    /// `TracerPid` per pid.
    /// Tracer processes per pid.
    tracers: HashMap<u32, Vec<u32>>,
    /// Executable names per pid (default: one executable per pid).
    exe_names: HashMap<u32, String>,
    /// Set by `cgroup.kill`: the capture finds no executable afterwards.
    killed: Arc<AtomicBool>,
    /// Real time each capture takes.
    capture_delay: Duration,
    /// A capture that blocks this long (real time).
    capture_block: Option<(u32, Duration)>,
    /// Members that run a script (handle: pid + 1000).
    script_members: Vec<u32>,
    /// Real time `cgroup.kill` was written.
    kill_real: Option<Instant>,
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
            refusals: KernelRefusals::Full,
            fail_listings: 0..0,
            listings: 0,
            tracers: HashMap::new(),
            exe_names: HashMap::new(),
            killed: Arc::new(AtomicBool::new(false)),
            capture_delay: Duration::ZERO,
            capture_block: None,
            script_members: Vec::new(),
            kill_real: None,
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

    fn add_foreign(&mut self, tgid: u32, cgroup_id: u64) {
        self.add(tgid, 1, cgroup_id);
        if let Some(p) = self.procs.get_mut(&tgid) {
            p.in_tree = false;
            p.member.flags = 0;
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

    fn stops(&self) -> Vec<u32> {
        self.calls
            .iter()
            .filter_map(|c| match c {
                Call::Signal(t, StopSignal::Stop) => Some(*t),
                _ => None,
            })
            .collect()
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

    fn in_tree_cgroup(cgroup_id: u64) -> bool {
        cgroup_id == CG || cgroup_id == CG_CHILD
    }
}

/// The fake's capture: the pid stands for the executable handle. After
/// `cgroup.kill` the members' executables can no longer be resolved.
struct FakeCapture {
    names: HashMap<u32, String>,
    killed: Arc<AtomicBool>,
    delay: Duration,
    block: Option<(u32, Duration)>,
    scripts: Vec<u32>,
}

impl ExeCapture for FakeCapture {
    type Exe = u32;
    fn exe_name(&mut self, m: &TreeMember) -> Option<String> {
        Some(
            self.names
                .get(&m.tgid)
                .cloned()
                .unwrap_or_else(|| format!("/x/{}", m.tgid)),
        )
    }
    fn capture(&mut self, m: &TreeMember) -> Option<u32> {
        if let Some((tgid, d)) = self.block
            && tgid == m.tgid
        {
            std::thread::sleep(d);
        }
        std::thread::sleep(self.delay);
        (!self.killed.load(Ordering::SeqCst)).then_some(m.tgid)
    }
    fn capture_script(&mut self, m: &TreeMember) -> Option<u32> {
        (self.scripts.contains(&m.tgid) && !self.killed.load(Ordering::SeqCst)).then_some(m.tgid + 1000)
    }
}

impl StopOps for Fake {
    type Exe = u32;
    type Capture = FakeCapture;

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
        self.listings += 1;
        if self.fail_listings.contains(&self.listings) {
            anyhow::bail!("iterator run {} failed", self.listings);
        }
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
            if Self::in_tree_cgroup(p.member.cgroup_id) && p.state == State::Running {
                p.state = State::Frozen;
            }
        }
        // A child forked at the freeze inside the cgroup is born frozen.
        for m in std::mem::take(&mut self.fork_on_freeze) {
            self.spawn_child(m, Self::in_tree_cgroup(m.cgroup_id));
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
            .filter(|p| Self::in_tree_cgroup(p.member.cgroup_id) && p.state != State::Exited)
            .map(|p| p.member.tgid)
            .collect())
    }

    fn cgroup_kill(&mut self, _cg: &TreeCgroup) -> io::Result<()> {
        if !self.cgroup_kill_ok {
            return Err(io::Error::from(self.cgroup_kill));
        }
        self.calls.push(Call::CgroupKill);
        self.killed.store(true, Ordering::SeqCst);
        self.kill_real = Some(Instant::now());
        for p in self.procs.values_mut() {
            assert!(
                p.in_tree || !Self::in_tree_cgroup(p.member.cgroup_id),
                "cgroup.kill hit a foreign process"
            );
            if Self::in_tree_cgroup(p.member.cgroup_id) && p.state != State::Exited {
                p.state = State::Dying;
            }
        }
        Ok(())
    }

    fn same_process(&mut self, m: &TreeMember) -> bool {
        self.procs
            .get(&m.tgid)
            .is_some_and(|p| p.member.start_boottime == m.start_boottime)
    }

    /// By pid alone: whatever process holds the pid gets the signal.
    fn signal(&mut self, m: &TreeMember, sig: StopSignal) -> Delivery {
        let Some(p) = self.procs.get_mut(&m.tgid) else {
            return Delivery::Gone;
        };
        if p.state == State::Exited {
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

    /// By pid alone.
    fn liveness(&mut self, m: &TreeMember) -> Liveness {
        match self.procs.get(&m.tgid) {
            Some(p) if p.state != State::Exited => Liveness::Running,
            _ => Liveness::Exited,
        }
    }

    fn tracers(&mut self, m: &TreeMember) -> Vec<u32> {
        self.tracers.get(&m.tgid).cloned().unwrap_or_default()
    }

    fn capturer(&self) -> FakeCapture {
        FakeCapture {
            names: self.exe_names.clone(),
            killed: Arc::clone(&self.killed),
            delay: self.capture_delay,
            block: self.capture_block,
            scripts: self.script_members.clone(),
        }
    }

    fn kernel_refusals(&self) -> KernelRefusals {
        self.refusals.clone()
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

fn member(tgid: u32, start: u64, cgroup_id: u64) -> TreeMember {
    TreeMember {
        tgid,
        start_boottime: start,
        cgroup_id,
        flags: 1,
        uid: 1000,
    }
}

// ── The kernel refusals (MF-1) ──────────────────────────────────────────────

fn attached(missing: &[&str]) -> Vec<bool> {
    REFUSAL_HOOKS.iter().map(|h| !missing.contains(h)).collect()
}

#[test]
fn refusals_full_only_with_every_essential_hook() {
    assert_eq!(
        KernelRefusals::from_attached(Some(&attached(&[]))),
        KernelRefusals::Full
    );
    // Before Linux 6.2 there is no file_truncate; path_truncate covers ftruncate.
    assert_eq!(
        KernelRefusals::from_attached(Some(&attached(&["file_truncate"]))),
        KernelRefusals::Full
    );
    // Without CONFIG_SECURITY_PATH, truncate(2) by path is never refused.
    assert_eq!(
        KernelRefusals::from_attached(Some(&attached(&["path_truncate"]))),
        KernelRefusals::Partial(vec!["path_truncate"])
    );
    assert_eq!(
        KernelRefusals::from_attached(Some(&attached(&["path_truncate", "file_truncate"]))),
        KernelRefusals::Partial(vec!["path_truncate", "file_truncate"])
    );
    assert_eq!(
        KernelRefusals::from_attached(Some(&attached(&["task_kill", "mmap_file"]))),
        KernelRefusals::Partial(vec!["task_kill", "mmap_file"])
    );
    assert!(!KernelRefusals::from_attached(Some(&attached(&["file_fcntl"]))).is_full());
    // Before Linux 6.8 there is no file_ioctl_compat; file_ioctl covers the 32-bit ioctl.
    assert_eq!(
        KernelRefusals::from_attached(Some(&attached(&["file_ioctl_compat"]))),
        KernelRefusals::Full
    );
    assert_eq!(
        KernelRefusals::from_attached(Some(&attached(&["file_ioctl", "file_ioctl_compat"]))),
        KernelRefusals::Partial(vec!["file_ioctl", "file_ioctl_compat"])
    );
}

#[test]
fn refusals_absent_without_btf_or_without_any_hook() {
    // The kernel's BTF could not be read: nothing was attached.
    assert_eq!(KernelRefusals::from_attached(None), KernelRefusals::Absent);
    let none = vec![false; REFUSAL_HOOKS.len()];
    assert_eq!(KernelRefusals::from_attached(Some(&none)), KernelRefusals::Absent);
    // A short table counts the hooks it lacks as missing.
    assert!(matches!(
        KernelRefusals::from_attached(Some(&[true, true])),
        KernelRefusals::Partial(_)
    ));
}

#[test]
fn partial_and_absent_refusals_are_reported_degraded() {
    let mut f = Fake::new();
    f.refusals = KernelRefusals::Partial(vec!["mmap_file"]);
    f.add(10, 1, CG);
    let rep = run(&mut f);
    assert!(rep.gone());
    assert!(
        rep.degraded
            .contains(&StopDegradation::PartialKernelRefusals(vec!["mmap_file"]))
    );
    assert!(!rep.degraded.contains(&StopDegradation::NoKernelRefusals));

    let mut f = Fake::new();
    f.refusals = KernelRefusals::Absent;
    f.has_state = false;
    f.add(10, 1, CG);
    let rep = run(&mut f);
    assert!(rep.gone());
    assert!(rep.degraded.contains(&StopDegradation::NoKernelRefusals));
    assert!(rep.degraded.contains(&StopDegradation::StoppingNotMarked));
}

// ── The state machine ───────────────────────────────────────────────────────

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
    // A parent always started before its children, whatever the pids.
    let mut v = vec![
        member(300, 30, 0),
        member(100, 50, 0),
        member(200, 10, 0),
        member(150, 30, 0),
    ];
    sigstop_order(&mut v);
    let order: Vec<u32> = v.iter().map(|m| m.tgid).collect();
    assert_eq!(order, [200, 150, 300, 100]);
}

#[test]
fn tracer_pid_parsed_from_status() {
    assert_eq!(parse_tracer_pid("Name:\tx\nTracerPid:\t4242\nUid:\t0\n"), Some(4242));
    assert_eq!(parse_tracer_pid("TracerPid:\t0\n"), None);
    assert_eq!(parse_tracer_pid("Name:\tx\n"), None);
    // A tracer thread is mapped to its process through the `Tgid:` line.
    assert_eq!(
        parse_status_u32("Name:\tx\nTgid:\t300\nPid:\t301\n", "Tgid:"),
        Some(300)
    );
    assert_eq!(parse_status_u32("Pid:\t301\n", "Tgid:"), None);
}

#[test]
fn any_thread_traced_from_outside_kills_the_member_at_once() {
    let mut f = Fake::new();
    f.cgroup = false;
    f.add(60, 100, 1);
    f.add(61, 200, 1);
    // One thread traced by a member, another by a debugger outside the tree.
    f.tracers.insert(61, vec![60, 7777]);
    let rep = run(&mut f);
    assert!(rep.gone());
    assert!(rep.degraded.contains(&StopDegradation::TracedByOutsider));
    assert!(!f.calls.contains(&Call::Signal(61, StopSignal::Stop)));
    assert!(f.pos(&Call::Signal(61, StopSignal::Kill)) < f.pos(&Call::MarkFrozen));
    // The member tracer is stopped first.
    assert_eq!(f.stops().first(), Some(&60));
}

// ── The sequence ────────────────────────────────────────────────────────────

#[test]
fn stop_marks_freezes_then_kills_and_always_sweeps() {
    let mut f = Fake::new();
    f.add(10, 100, CG);
    f.add(11, 200, CG);
    let rep = run(&mut f);
    assert!(rep.gone(), "{rep:?}");
    assert!(rep.gone_within(X7_BOUND), "{:?}", rep.timings);
    // Order: TS_STOPPING, freeze, TS_FROZEN, cgroup.kill.
    let stopping = f.pos(&Call::MarkStopping);
    let freeze = f.pos(&Call::Freeze);
    let frozen = f.pos(&Call::MarkFrozen);
    let kill = f.pos(&Call::CgroupKill);
    assert!(stopping < freeze && freeze < frozen && frozen < kill);
    assert_eq!(rep.freeze, FreezeOutcome::Cgroup { confirmed: true });
    assert_eq!(rep.cgroup_kill, CgroupKill::Used);
    assert!(rep.sweeps >= 1, "the sweep always runs after cgroup.kill");
    // Every member inside the frozen cgroup: no SIGSTOP; two quiet passes end the freeze.
    assert_eq!(rep.sigstopped, 0);
    assert_eq!(f.stops(), Vec::<u32>::new());
    assert_eq!(rep.sigstop_passes, QUIET_PASSES);
    assert!(rep.degraded.is_empty(), "{:?}", rep.degraded);
    assert!(!f.running(10) && !f.running(11));
    // cgroup.kill was used: the cgroup is not thawed.
    assert!(!f.calls.contains(&Call::Thaw));
    // The executables were captured on the side.
    let exes: Vec<Option<u32>> = rep.members.iter().map(|m| m.exe).collect();
    assert_eq!(exes, [Some(10), Some(11)]);
}

/// An interpreter member's script is taken with its executable, before the
/// kill; a member that runs no script has none.
#[test]
fn scripts_of_interpreter_members_are_captured_before_the_kill() {
    let mut f = Fake::new();
    f.add(10, 100, CG);
    f.add(11, 200, CG);
    f.add(12, 300, CG);
    f.exe_names.insert(11, "/usr/bin/python3".into());
    f.exe_names.insert(12, "/usr/bin/python3".into());
    f.script_members = vec![11, 12];
    let rep = run(&mut f);
    assert!(rep.gone(), "{rep:?}");
    let got: Vec<(Option<u32>, Option<u32>)> = rep.members.iter().map(|m| (m.exe, m.script)).collect();
    assert_eq!(got, [(Some(10), None), (Some(11), Some(1011)), (Some(12), Some(1012))]);
}

#[test]
fn root_and_each_executable_are_captured_before_the_kill() {
    let mut f = Fake::new();
    f.capture_delay = Duration::from_millis(1);
    f.add(10, 1, CG); // the root
    f.exe_names.insert(10, "/home/u/dl/payload".to_owned());
    for tgid in 11..=40 {
        f.add(tgid, u64::from(tgid), CG);
        f.exe_names.insert(tgid, "/usr/bin/sleep".to_owned());
    }
    f.add(41, 99, CG); // the youngest, another executable
    f.exe_names.insert(41, "/tmp/dropped (deleted)".to_owned());
    let rep = run(&mut f);
    assert!(rep.gone());
    let captured: Vec<u32> = rep
        .members
        .iter()
        .filter(|m| m.exe.is_some())
        .map(|m| m.member.tgid)
        .collect();
    // The root, the oldest member of the shared executable, and the youngest
    // with its own executable; the duplicates came after the kill and found nothing.
    assert_eq!(captured, [10, 11, 41]);
}

#[test]
fn capture_before_the_kill_is_bounded() {
    let mut f = Fake::new();
    f.add(10, 1, CG);
    f.capture_block = Some((10, Duration::from_secs(2)));
    let start = Instant::now();
    let rep = run(&mut f);
    assert!(rep.gone());
    let waited = f.kill_real.unwrap().saturating_duration_since(start);
    assert!(
        waited >= CAPTURE_BEFORE_KILL,
        "the kill waited for the capture: {waited:?}"
    );
    assert!(waited < Duration::from_secs(1), "but not past its bound: {waited:?}");
    assert!(rep.members.iter().all(|m| m.exe.is_none()));
}

#[test]
fn m_freeze_includes_late_fork_inside_and_outside_the_cgroup() {
    let mut f = Fake::new();
    f.add(10, 100, CG);
    // Forked at the moment of the freeze into the tree cgroup: born frozen.
    f.fork_on_freeze.push(member(12, 300, CG));
    // A member outside the cgroup (placed late, or moved by tainted root),
    // which forks while the first SIGSTOP pass runs.
    f.add(20, 150, 555);
    f.fork_on_first_stop.push(member(21, 400, 555));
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
    assert_eq!(rep.sigstopped, 2);
}

#[test]
fn sigstop_fallback_without_cgroup_is_top_down_and_renewed_until_the_kill() {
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
    let stops = f.stops();
    assert_eq!(stops.get(..3), Some(&[31, 32, 30][..]));
    // One pass that found members, then two that found none; every pass and
    // the moment before the kill renew the SIGSTOP of every live member.
    assert_eq!(rep.sigstop_passes, 1 + QUIET_PASSES);
    assert_eq!(stops.len(), 3 * (1 + QUIET_PASSES as usize + 1));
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
fn member_tracer_is_stopped_before_its_older_tracee() {
    let mut f = Fake::new();
    f.cgroup = false;
    f.add(40, 100, 1); // the tracee, older
    f.add(41, 900, 1); // its tracer, a younger member
    f.tracers.insert(40, vec![41]);
    let rep = run(&mut f);
    assert!(rep.gone());
    assert_eq!(f.stops().get(..2), Some(&[41, 40][..]), "the tracer first");
    assert!(!rep.degraded.contains(&StopDegradation::TracedByOutsider));
}

#[test]
fn member_traced_from_outside_the_tree_is_killed_at_once() {
    let mut f = Fake::new();
    f.cgroup = false;
    f.add(50, 100, 1);
    f.add(51, 200, 1);
    f.tracers.insert(51, vec![7777]); // a debugger outside the tree
    let rep = run(&mut f);
    assert!(rep.gone());
    assert!(rep.degraded.contains(&StopDegradation::TracedByOutsider));
    assert!(
        !f.calls.contains(&Call::Signal(51, StopSignal::Stop)),
        "never left under SIGSTOP"
    );
    let early = f.pos(&Call::Signal(51, StopSignal::Kill));
    assert!(early < f.pos(&Call::MarkFrozen), "killed during the freeze");
    let kills = f
        .calls
        .iter()
        .filter(|c| **c == Call::Signal(51, StopSignal::Kill))
        .count();
    assert_eq!(kills, 1, "the sweep does not signal it again");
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
    assert!(!f.calls.contains(&Call::Thaw), "nothing was frozen, nothing to thaw");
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
    f.add_foreign(99, CG); // moved into the tree cgroup by root, no tree id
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
fn foreign_task_in_a_child_cgroup_skips_cgroup_kill() {
    let mut f = Fake::new();
    f.add(10, 1, CG);
    // A cgroup root made below the tree cgroup, holding a foreign process:
    // cgroup.kill on the tree cgroup would kill it too.
    f.add_foreign(98, CG_CHILD);
    let rep = run(&mut f);
    assert!(rep.gone());
    assert_eq!(rep.cgroup_kill, CgroupKill::SkippedForeign(vec![98]));
    assert!(!f.calls.contains(&Call::CgroupKill));
    assert!(f.calls.contains(&Call::Thaw));
    assert_eq!(f.procs[&98].state, State::Running);
}

#[test]
fn listing_failure_before_cgroup_kill_still_thaws_foreign_tasks() {
    let mut f = Fake::new();
    f.add(10, 1, CG);
    f.add_foreign(99, CG);
    // Listings: 1 = first, 2 = the second SIGSTOP pass, 3 = before cgroup.kill.
    f.fail_listings = 3..4;
    let rep = run(&mut f);
    assert!(rep.gone(), "{rep:?}");
    assert_eq!(rep.cgroup_kill, CgroupKill::Failed);
    assert!(!f.calls.contains(&Call::CgroupKill), "never written without the check");
    assert!(f.calls.contains(&Call::Thaw), "the frozen cgroup was thawed");
    assert_eq!(f.procs[&99].state, State::Running);
    assert!(!f.running(10));
}

#[test]
fn deadline_failure_with_foreign_tasks_still_thaws() {
    let mut f = Fake::new();
    f.add(10, 1, CG);
    f.add_foreign(99, CG);
    f.unkillable = Some(10);
    let rep = run(&mut f);
    assert_eq!(rep.phase, StopPhase::Failed);
    assert!(f.calls.contains(&Call::Thaw));
    assert_eq!(f.procs[&99].state, State::Running);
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
    assert!(f.calls.contains(&Call::Thaw), "frozen and not emptied by cgroup.kill");
}

/// The fake signals by pid alone; only the engine's start-time check keeps
/// the process that took over the pid from being stopped or killed.
#[test]
fn engine_never_signals_a_pid_that_names_another_process() {
    let mut f = Fake::new();
    f.cgroup = false;
    let m = f.add(10, 100, 1);
    // The pid now names another process, which happens to be a member of
    // the same tree record set (so the fake would signal it).
    f.procs.insert(
        10,
        Proc {
            member: TreeMember {
                start_boottime: 999,
                ..m
            },
            in_tree: true,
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
    assert!(
        f.calls.iter().all(|c| !matches!(c, Call::Signal(10, _))),
        "{:?}",
        f.calls
    );
    assert_eq!(f.procs[&10].state, State::Running);
}

/// Lists a fixed member set (a record the iterator took before the pid was reused).
struct ListOnly<'a> {
    inner: &'a mut Fake,
    list: Vec<TreeMember>,
}

impl StopOps for ListOnly<'_> {
    type Exe = u32;
    type Capture = FakeCapture;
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
    fn same_process(&mut self, m: &TreeMember) -> bool {
        self.inner.same_process(m)
    }
    fn signal(&mut self, m: &TreeMember, s: StopSignal) -> Delivery {
        self.inner.signal(m, s)
    }
    fn liveness(&mut self, m: &TreeMember) -> Liveness {
        self.inner.liveness(m)
    }
    fn tracers(&mut self, m: &TreeMember) -> Vec<u32> {
        self.inner.tracers(m)
    }
    fn capturer(&self) -> FakeCapture {
        self.inner.capturer()
    }
    fn kernel_refusals(&self) -> KernelRefusals {
        KernelRefusals::Full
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
fn first_listing_is_retried() {
    let mut f = Fake::new();
    f.add(10, 1, CG);
    f.fail_listings = 1..4;
    let rep = run(&mut f);
    assert!(rep.gone());
    assert_eq!(rep.freeze, FreezeOutcome::Cgroup { confirmed: true });
    assert_eq!(rep.cgroup_kill, CgroupKill::Used);
    assert!(!rep.degraded.contains(&StopDegradation::MembersUnlisted));
}

#[test]
fn unlisted_tree_is_still_killed_by_the_sweep() {
    let mut f = Fake::new();
    f.add(10, 1, CG);
    f.add(11, 2, 1);
    // Unreadable for longer than the freeze timeout (100 retries at 5 ms),
    // readable again before the kill deadline.
    f.fail_listings = 1..400;
    let rep = run(&mut f);
    assert!(rep.gone(), "never abandoned: {rep:?}");
    assert_eq!(rep.freeze, FreezeOutcome::Unlisted);
    assert!(rep.degraded.contains(&StopDegradation::MembersUnlisted));
    assert!(!f.calls.contains(&Call::Freeze));
    assert!(f.calls.contains(&Call::Signal(10, StopSignal::Kill)));
    assert!(f.calls.contains(&Call::Signal(11, StopSignal::Kill)));
    assert!(!f.running(10) && !f.running(11));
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
}

// ── The worker pool ─────────────────────────────────────────────────────────

struct Marker(std::sync::atomic::AtomicU64);

impl StoppingMarker for Marker {
    fn mark_stopping(&self, tree_id: u64) -> anyhow::Result<bool> {
        self.0.store(tree_id, Ordering::SeqCst);
        Ok(true)
    }
}

/// A fake for the pool, on the real clock: every tree has one member,
/// `100 + tree id`, which dies when killed, except the members of
/// `unkillable`. Each worker has its own clone.
#[derive(Clone)]
struct PoolFake {
    unkillable: u64,
    killed: HashSet<u32>,
}

struct NoCapture;

impl ExeCapture for NoCapture {
    type Exe = ();
    fn exe_name(&mut self, _m: &TreeMember) -> Option<String> {
        None
    }
    fn capture(&mut self, _m: &TreeMember) -> Option<()> {
        None
    }
}

impl StopOps for PoolFake {
    type Exe = ();
    type Capture = NoCapture;
    fn now(&self) -> Instant {
        Instant::now()
    }
    fn sleep(&mut self, d: Duration) {
        std::thread::sleep(d);
    }
    fn mark_stopping(&mut self, _t: u64) -> anyhow::Result<bool> {
        Ok(true)
    }
    fn mark_frozen(&mut self, _t: u64) -> anyhow::Result<()> {
        Ok(())
    }
    fn members(&mut self, t: u64) -> anyhow::Result<Vec<TreeMember>> {
        let tgid = 100 + u32::try_from(t).unwrap();
        Ok(vec![member(tgid, u64::from(tgid), 1)])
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
    fn same_process(&mut self, _m: &TreeMember) -> bool {
        true
    }
    fn signal(&mut self, m: &TreeMember, s: StopSignal) -> Delivery {
        if s == StopSignal::Kill && u64::from(m.tgid) != 100 + self.unkillable {
            self.killed.insert(m.tgid);
        }
        Delivery::Sent
    }
    fn liveness(&mut self, m: &TreeMember) -> Liveness {
        if self.killed.contains(&m.tgid) {
            Liveness::Exited
        } else {
            Liveness::Running
        }
    }
    fn tracers(&mut self, _m: &TreeMember) -> Vec<u32> {
        Vec::new()
    }
    fn capturer(&self) -> NoCapture {
        NoCapture
    }
    fn kernel_refusals(&self) -> KernelRefusals {
        KernelRefusals::Full
    }
}

fn pool_config() -> StopConfig {
    StopConfig {
        kill_deadline: Duration::from_millis(1500),
        ..StopConfig::default()
    }
}

#[test]
fn pool_stops_a_second_tree_while_the_first_hangs() {
    let marker = Arc::new(Marker(std::sync::atomic::AtomicU64::new(0)));
    let (tx, rx) = mpsc::channel::<(u64, StopPhase, bool)>();
    let ops = PoolFake {
        unkillable: 1,
        killed: HashSet::new(),
    };
    let (mut worker, handle) = StopWorker::spawn(ops, pool_config(), marker, move |r: StopReport<()>| {
        let _ = tx.send((r.tree_id, r.phase, r.gone_within(X7_BOUND)));
    })
    .unwrap();
    assert!(handle.request(1, StopCause::RuleM));
    assert!(handle.request(2, StopCause::RuleM));
    // Tree 2 is gone within X7 of its own t0 while tree 1 still runs to its deadline.
    let first = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(first, (2, StopPhase::Gone, true));
    let second = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!((second.0, second.1), (1, StopPhase::Failed));
    worker.stop();
}

#[test]
fn worker_marks_at_request_runs_once_and_hands_the_report_on() {
    let marker = Arc::new(Marker(std::sync::atomic::AtomicU64::new(0)));
    let (tx, rx) = mpsc::channel::<(u64, StopCause, StopPhase)>();
    let ops = PoolFake {
        unkillable: 0,
        killed: HashSet::new(),
    };
    let (mut worker, handle) = StopWorker::spawn(ops, pool_config(), marker.clone(), move |r: StopReport<()>| {
        let _ = tx.send((r.tree_id, r.cause, r.phase));
    })
    .unwrap();
    assert!(handle.request(5, StopCause::RuleK));
    // TS_STOPPING is set in the requester's thread, before a worker runs.
    assert_eq!(marker.0.load(Ordering::SeqCst), 5);
    let got = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(got, (5, StopCause::RuleK, StopPhase::Gone));
    // A second request for a tree already gone is not run again.
    assert!(handle.request(5, StopCause::RuleM));
    assert!(handle.request(6, StopCause::RuleM));
    let next = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(next.0, 6);
    worker.stop();
    assert!(!handle.request(7, StopCause::RuleM), "the workers have ended");
}

#[test]
fn cause_names() {
    assert_eq!(StopCause::RuleM.as_str(), "rule_m");
    assert_eq!(StopCause::RuleK.as_str(), "rule_k");
    assert_eq!(StopCause::Behaviour.as_str(), "behaviour");
}
