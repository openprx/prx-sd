//! Unit tests of rule K: the plan per identity, the fail policy of L0 2.5,
//! the post action, and the gate (one answer per event, the budget, the
//! bounds, the follow-up, the placement of the scan). Detection is simulated
//! by the test scanner; nothing here reads a sample.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use super::*;

use std::os::unix::fs::MetadataExt as _;
use std::sync::mpsc::{Receiver, Sender, channel};

const WAIT: Duration = Duration::from_secs(5);

// ── Pure rules ──────────────────────────────────────────────────────────────

#[test]
fn trusted_and_untracked_keep_the_hash_path_untrusted_and_unknown_get_the_full_scan() {
    assert_eq!(Identity::NotTracked.plan(), ScanPlan::HashOnly);
    assert_eq!(Identity::Trusted.plan(), ScanPlan::HashOnly);
    assert_eq!(Identity::Untrusted.plan(), ScanPlan::Full);
    assert_eq!(Identity::Unknown.plan(), ScanPlan::Full);
    for id in [
        Identity::NotTracked,
        Identity::Trusted,
        Identity::Untrusted,
        Identity::Unknown,
    ] {
        assert_eq!(Identity::from_code(id.code()), Some(id));
    }
    assert_eq!(Identity::from_code(0), None);
}

#[test]
fn default_fail_policy_allows_every_row() {
    let p = FailPolicy::default();
    for row in [
        FailRow::BudgetExceeded,
        FailRow::Incomplete,
        FailRow::EngineFailed,
        FailRow::Overload,
        FailRow::Shutdown,
    ] {
        for id in [
            Identity::NotTracked,
            Identity::Trusted,
            Identity::Untrusted,
            Identity::Unknown,
        ] {
            assert!(p.allows(row, id, false), "{row:?} {id:?}");
        }
    }
}

#[test]
fn hardened_fail_policy_denies_except_the_trust_exemption_and_root_owned_overload() {
    let p = FailPolicy { hardened: true };
    for row in [FailRow::BudgetExceeded, FailRow::Incomplete, FailRow::EngineFailed] {
        assert!(p.allows(row, Identity::Trusted, false), "{row:?}");
        assert!(!p.allows(row, Identity::Untrusted, true), "{row:?}");
        assert!(!p.allows(row, Identity::Unknown, false), "{row:?}");
        assert!(
            !p.allows(row, Identity::NotTracked, false),
            "{row:?}: nothing is exempt without the index"
        );
    }
    assert!(p.allows(FailRow::Overload, Identity::NotTracked, true));
    assert!(!p.allows(FailRow::Overload, Identity::NotTracked, false));
    assert!(p.allows(FailRow::Overload, Identity::Trusted, false));
    assert!(p.allows(FailRow::Shutdown, Identity::Untrusted, false));
}

#[test]
fn verdict_answers() {
    let refuse = KVerdict::Refuse {
        basis: KBasis::HashListed,
        threat: "T".into(),
    };
    let hard = FailPolicy { hardened: true };
    for p in [FailPolicy::default(), hard] {
        assert_eq!(answer_for(&refuse, Identity::Trusted, p, true), (false, None));
        assert_eq!(
            answer_for(&KVerdict::Clean, Identity::Untrusted, p, false),
            (true, None)
        );
    }
    assert_eq!(
        answer_for(&KVerdict::Incomplete, Identity::Untrusted, FailPolicy::default(), false),
        (true, Some(FailRow::Incomplete))
    );
    assert_eq!(
        answer_for(&KVerdict::Incomplete, Identity::Untrusted, hard, false),
        (false, Some(FailRow::Incomplete))
    );
    assert_eq!(
        answer_for(&KVerdict::Failed("x".into()), Identity::Trusted, hard, false),
        (true, Some(FailRow::EngineFailed))
    );
    assert_eq!(
        answer_for(&KVerdict::Failed("x".into()), Identity::Untrusted, hard, false),
        (false, Some(FailRow::EngineFailed))
    );
}

#[test]
fn post_action_stops_only_a_governed_writer_on_a_refusal() {
    let refuse = KVerdict::Refuse {
        basis: KBasis::Malicious,
        threat: "EICAR".into(),
    };
    assert_eq!(
        post_action(&refuse, Some(7)),
        PostAction::StopTreeAndQuarantine { tree_id: 7 }
    );
    assert_eq!(post_action(&refuse, None), PostAction::None);
    assert_eq!(post_action(&refuse, Some(0)), PostAction::None);
    for v in [KVerdict::Clean, KVerdict::Incomplete, KVerdict::Failed("e".into())] {
        assert_eq!(post_action(&v, Some(7)), PostAction::None, "{v:?}");
    }
}

#[test]
fn real_uid_is_the_first_uid_field() {
    let status = "Name:\tx\nUmask:\t0022\nUid:\t1000\t0\t0\t0\nGid:\t1000\t1000\t1000\t1000\n";
    assert_eq!(parse_real_uid(status), Some(1000));
    assert_eq!(parse_real_uid("Name:\tx\n"), None);
    assert_eq!(parse_real_uid("Uid:\tx\n"), None);
}

// ── The gate ────────────────────────────────────────────────────────────────

/// Records every answer: (inode of the event file, allow).
struct Events {
    tx: Sender<(u64, bool)>,
    path: PathBuf,
}

impl ExecEvents for Events {
    fn respond(&self, event: &File, allow: bool) {
        let ino = event.metadata().map_or(0, |m| m.ino());
        let _ = self.tx.send((ino, allow));
    }

    fn path(&self, _event: &File) -> Option<PathBuf> {
        Some(self.path.clone())
    }
}

/// The test scanner: returns `verdict` after `delay`, reports every plan it
/// is asked for, tagged with its name; panics when `verdict` is `None`.
struct Scanner {
    name: &'static str,
    verdict: Option<KVerdict>,
    delay: Duration,
    plans: Sender<(&'static str, ScanPlan)>,
}

impl ExecScanner for Scanner {
    type Evidence = &'static str;

    fn scan(&self, _file: &File, plan: ScanPlan) -> KScan<&'static str> {
        let _ = self.plans.send((self.name, plan));
        std::thread::sleep(self.delay);
        let verdict = self.verdict.clone().expect("the test asked this scanner to panic");
        KScan {
            verdict,
            evidence: Some(self.name),
        }
    }
}

struct Lookup(Option<Identity>);

impl B0Lookup for Lookup {
    fn identity(&self, _file: &File, _pid: u32) -> Identity {
        self.0.expect("the test asked this lookup to panic")
    }

    fn governed_tree(&self, _pid: u32) -> Option<u64> {
        None
    }
}

struct Rig {
    gate: RuleKGate,
    events: Arc<dyn ExecEvents>,
    answers: Receiver<(u64, bool)>,
    plans: Receiver<(&'static str, ScanPlan)>,
    refusals: Receiver<ExecRefusal<&'static str>>,
    _dir: tempfile::TempDir,
    dir_path: PathBuf,
}

struct RigSpec {
    verdict: Option<KVerdict>,
    delay: Duration,
    lookup: Option<Lookup>,
    confined: bool,
    cfg: GateConfig,
}

impl Default for RigSpec {
    fn default() -> Self {
        Self {
            verdict: Some(KVerdict::Clean),
            delay: Duration::ZERO,
            lookup: None,
            confined: false,
            cfg: GateConfig::default(),
        }
    }
}

fn rig(spec: RigSpec) -> Rig {
    let (atx, answers) = channel();
    let (ptx, plans) = channel();
    let (rtx, refusals) = channel::<ExecRefusal<&'static str>>();
    let dir = tempfile::tempdir().unwrap();
    let mk = |name| Scanner {
        name,
        verdict: spec.verdict.clone(),
        delay: spec.delay,
        plans: ptx.clone(),
    };
    let mut scanners = Scanners::in_process(mk("in-process"));
    if spec.confined {
        scanners = scanners.with_confined(mk("confined"));
    }
    let b0 = spec.lookup.map(|l| Arc::new(l) as Arc<dyn B0Lookup>);
    let follow_up = move |r: ExecRefusal<&'static str>| {
        let _ = rtx.send(r);
    };
    let gate = RuleKGate::start(scanners, b0.as_ref(), follow_up, spec.cfg).unwrap();
    let events: Arc<dyn ExecEvents> = Arc::new(Events {
        tx: atx,
        path: dir.path().join("prog"),
    });
    Rig {
        gate,
        events,
        answers,
        plans,
        refusals,
        dir_path: dir.path().to_path_buf(),
        _dir: dir,
    }
}

impl Rig {
    /// A new file standing for one held exec; returns its inode.
    fn exec(&self, name: &str, in_batch: usize) -> u64 {
        let path = self.dir_path.join(name);
        std::fs::write(&path, b"not a program").unwrap();
        let file = File::open(&path).unwrap();
        let ino = file.metadata().unwrap().ino();
        self.gate.submit(&self.events, file, 4242, in_batch);
        ino
    }

    fn answer(&self) -> (u64, bool) {
        self.answers.recv_timeout(WAIT).expect("an answer")
    }

    fn no_more_answers(&self) {
        assert!(
            self.answers.recv_timeout(Duration::from_millis(400)).is_err(),
            "exactly one answer per event"
        );
    }
}

fn refuse() -> KVerdict {
    KVerdict::Refuse {
        basis: KBasis::HighRule,
        threat: "Test_Marker".into(),
    }
}

#[test]
fn refusing_verdict_denies_once_and_reaches_the_follow_up() {
    let r = rig(RigSpec {
        verdict: Some(refuse()),
        lookup: Some(Lookup(Some(Identity::Untrusted))),
        ..RigSpec::default()
    });
    let ino = r.exec("a", 0);
    assert_eq!(r.answer(), (ino, false));
    let refusal = r.refusals.recv_timeout(WAIT).unwrap();
    assert_eq!(refusal.basis, KBasis::HighRule);
    assert_eq!(refusal.threat, "Test_Marker");
    assert_eq!(refusal.identity, Identity::Untrusted);
    assert_eq!(refusal.pid, 4242);
    assert!(!refusal.late);
    assert_eq!(refusal.evidence, Some("in-process"));
    assert_eq!(refusal.path, Some(r.dir_path.join("prog")));
    r.no_more_answers();
    let c = r.gate.counts();
    assert_eq!((c.refused, c.scans_full, c.scans_hash), (1, 1, 0));
}

#[test]
fn clean_verdict_allows_without_follow_up() {
    let r = rig(RigSpec::default());
    let ino = r.exec("a", 0);
    assert_eq!(r.answer(), (ino, true));
    assert!(r.refusals.recv_timeout(Duration::from_millis(200)).is_err());
    r.no_more_answers();
}

#[test]
fn identity_selects_the_plan() {
    for (identity, plan) in [
        (Some(Identity::Trusted), ScanPlan::HashOnly),
        (Some(Identity::Untrusted), ScanPlan::Full),
        (None, ScanPlan::Full),
    ] {
        let r = rig(RigSpec {
            lookup: Some(Lookup(identity)),
            ..RigSpec::default()
        });
        r.exec("a", 0);
        assert_eq!(r.plans.recv_timeout(WAIT).unwrap().1, plan, "{identity:?}");
        r.answer();
    }
    // Without B0 every exec keeps the hash path.
    let r = rig(RigSpec::default());
    r.exec("a", 0);
    assert_eq!(r.plans.recv_timeout(WAIT).unwrap().1, ScanPlan::HashOnly);
}

#[test]
fn trusted_but_hash_listed_is_still_refused() {
    let r = rig(RigSpec {
        verdict: Some(KVerdict::Refuse {
            basis: KBasis::HashListed,
            threat: "Listed".into(),
        }),
        lookup: Some(Lookup(Some(Identity::Trusted))),
        ..RigSpec::default()
    });
    let ino = r.exec("a", 0);
    assert_eq!(r.plans.recv_timeout(WAIT).unwrap().1, ScanPlan::HashOnly);
    assert_eq!(r.answer(), (ino, false));
    let refusal = r.refusals.recv_timeout(WAIT).unwrap();
    assert_eq!(
        (refusal.identity, refusal.basis),
        (Identity::Trusted, KBasis::HashListed)
    );
}

#[test]
fn budget_answers_by_fail_policy_and_a_late_refusal_still_follows_up() {
    let budget = Duration::from_millis(100);
    let r = rig(RigSpec {
        verdict: Some(refuse()),
        delay: Duration::from_millis(400),
        lookup: Some(Lookup(Some(Identity::Untrusted))),
        cfg: GateConfig {
            budget,
            ..GateConfig::default()
        },
        ..RigSpec::default()
    });
    let started = Instant::now();
    let ino = r.exec("a", 0);
    assert_eq!(r.answer(), (ino, true), "default fail policy: allow");
    let took = started.elapsed();
    assert!(took >= budget, "not before the budget: {took:?}");
    assert!(
        took < Duration::from_millis(350),
        "at the budget, not at the verdict: {took:?}"
    );
    let refusal = r.refusals.recv_timeout(WAIT).unwrap();
    assert!(refusal.late);
    r.no_more_answers();
    let c = r.gate.counts();
    assert_eq!((c.budget_exceeded, c.late_refused, c.refused), (1, 1, 0));
}

#[test]
fn hardened_budget_denies_untrusted_and_exempts_trusted() {
    for (identity, allow) in [(Identity::Untrusted, false), (Identity::Trusted, true)] {
        let r = rig(RigSpec {
            delay: Duration::from_millis(300),
            lookup: Some(Lookup(Some(identity))),
            cfg: GateConfig {
                budget: Duration::from_millis(100),
                policy: FailPolicy { hardened: true },
                ..GateConfig::default()
            },
            ..RigSpec::default()
        });
        let ino = r.exec("a", 0);
        assert_eq!(r.answer(), (ino, allow), "{identity:?}");
        r.no_more_answers();
    }
}

#[test]
fn incomplete_and_failed_scans_take_the_fail_policy() {
    let r = rig(RigSpec {
        verdict: Some(KVerdict::Incomplete),
        ..RigSpec::default()
    });
    let ino = r.exec("a", 0);
    assert_eq!(r.answer(), (ino, true));
    let r2 = rig(RigSpec {
        verdict: None,
        ..RigSpec::default()
    });
    let ino2 = r2.exec("b", 0);
    assert_eq!(
        r2.answer(),
        (ino2, true),
        "a scanner panic is an engine failure, allowed by default"
    );
    assert_eq!(r.gate.counts().incomplete, 1);
    // The answer is written before the counter is read back.
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(r2.gate.counts().engine_failed, 1);
}

#[test]
fn owner_bound_answers_overload_at_once() {
    let r = rig(RigSpec {
        delay: Duration::from_millis(300),
        cfg: GateConfig {
            owner_bound: 1,
            ..GateConfig::default()
        },
        ..RigSpec::default()
    });
    let first = r.exec("a", 0);
    let second = r.exec("b", 0);
    let got = r.answer();
    assert_eq!(
        got,
        (second, true),
        "the second exec of the owner is answered first, at once"
    );
    assert_eq!(r.answer(), (first, true));
    assert_eq!(r.gate.counts().overload, 1);
    // The owner's count went back down: a third exec is queued again.
    let third = r.exec("c", 0);
    assert_eq!(r.answer(), (third, true));
    assert_eq!(r.gate.counts().overload, 1);
}

#[test]
fn batch_bound_answers_overload_at_once() {
    let r = rig(RigSpec {
        delay: Duration::from_millis(300),
        cfg: GateConfig {
            batch_bound: 1,
            ..GateConfig::default()
        },
        ..RigSpec::default()
    });
    let first = r.exec("a", 0);
    let second = r.exec("b", 1);
    assert_eq!(r.answer(), (second, true));
    assert_eq!(r.answer(), (first, true));
    assert_eq!(r.gate.counts().overload, 1);
}

#[test]
fn full_queue_answers_overload() {
    let r = rig(RigSpec {
        delay: Duration::from_millis(300),
        cfg: GateConfig {
            queue_bound: 1,
            dispatchers: 1,
            ..GateConfig::default()
        },
        ..RigSpec::default()
    });
    // The first is taken by the scan thread, the second waits in the queue,
    // the third finds it full.
    r.exec("a", 0);
    r.plans.recv_timeout(WAIT).unwrap();
    r.exec("b", 0);
    let third = r.exec("c", 0);
    assert_eq!(r.answer(), (third, true));
    assert_eq!(r.gate.counts().overload, 1);
}

#[test]
fn rule_k_scan_runs_in_confined_worker_when_available() {
    let r = rig(RigSpec {
        confined: true,
        lookup: Some(Lookup(Some(Identity::Untrusted))),
        ..RigSpec::default()
    });
    assert!(!r.gate.unconfined());
    r.exec("a", 0);
    assert_eq!(r.plans.recv_timeout(WAIT).unwrap(), ("confined", ScanPlan::Full));
    r.answer();

    let r = rig(RigSpec {
        lookup: Some(Lookup(Some(Identity::Untrusted))),
        ..RigSpec::default()
    });
    assert!(r.gate.unconfined(), "stated as unconfined_workers (S13)");
    r.exec("a", 0);
    assert_eq!(r.plans.recv_timeout(WAIT).unwrap(), ("in-process", ScanPlan::Full));
}

#[test]
fn shutdown_answers_every_held_exec() {
    let mut r = rig(RigSpec {
        delay: Duration::from_millis(200),
        cfg: GateConfig {
            budget: Duration::from_secs(30),
            dispatchers: 1,
            ..GateConfig::default()
        },
        ..RigSpec::default()
    });
    let a = r.exec("a", 0);
    r.plans.recv_timeout(WAIT).unwrap();
    let b = r.exec("b", 0);
    r.gate.shutdown();
    let mut got = vec![r.answer(), r.answer()];
    got.sort_unstable();
    let mut want = vec![(a, true), (b, true)];
    want.sort_unstable();
    assert_eq!(got, want);
    r.no_more_answers();
    // After the shutdown an exec is answered at once.
    let c = r.exec("c", 0);
    assert_eq!(r.answer(), (c, true));
}
