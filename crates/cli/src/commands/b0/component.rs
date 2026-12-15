//! The extension point of the B0 service: each layer (entry tables, memory
//! layer, self-protection, stop worker, network service) registers one
//! [`B0Component`] and plugs into start, stop and status without touching
//! the others.
//!
//! The registry is generic over the context the service hands to the
//! components (on Linux with eBPF: the taint runtime, the probe decision,
//! the trust store and the filesystem table), so the lifecycle rules are
//! tested on every platform with a stand-in context.
//!
//! Lifecycle, in the order the service calls it:
//!
//! 1. [`B0Component::attach`] after the taint programs are loaded and
//!    attached, before the kernel trust map is filled and before they act:
//!    load maps and programs, fill tables.
//! 2. [`B0Component::kernel_word`] during the fill, for each trusted
//!    identity: the identity word the kernel entry carries.
//! 3. [`B0Component::ready`] once the programs act and the monitor's marks
//!    are in place: start workers, arm self-protection.
//! 4. [`B0Component::on_taint_event`] for every event of the critical ring,
//!    [`B0Component::on_trust_change`] after each change the service made to
//!    the kernel trust map, [`B0Component::tick`] about every 50 ms.
//! 5. [`B0Component::stop`] in reverse registration order.
//!
//! A component that fails in `attach` or `ready` is marked failed and
//! stopped; the others go on, and the status counts none of its rules.

use std::path::Path;

use prx_sd_realtime::taint::TaintEvent;

use super::model::ComponentReport;

/// Why the service stops its components.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopKind {
    /// A deliberate exit (`systemctl stop`, an upgrade, a signal): the
    /// kernel programs and maps stay pinned (design 1.11).
    Deliberate,
    /// The service is failing (a dead source, the watchdog): stop fast.
    Failure,
}

/// A change the service made to the kernel trust map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustChange {
    /// Kernel entries inserted or updated.
    pub inserted: u64,
    /// Kernel entries removed.
    pub removed: u64,
    /// The change was a full resynchronisation (start, package import,
    /// hourly).
    pub full: bool,
}

/// One layer of default protection.
pub trait B0Component<C>: Send {
    /// A short stable name, for logs and the audit trail.
    fn name(&self) -> &'static str;

    /// After the taint programs are attached, before they act.
    fn attach(&mut self, _ctx: &mut C) -> anyhow::Result<()> {
        Ok(())
    }

    /// The identity word (`TrustedVal::id_bits`) of a trusted identity at
    /// `path` with the trust index's identity `bits`; `None` leaves it to
    /// the next component, and the bits alone when no component answers.
    fn kernel_word(&self, _path: &Path, _bits: u16) -> Option<u32> {
        None
    }

    /// Once the programs act and the monitor's marks are in place.
    fn ready(&mut self, _ctx: &mut C) -> anyhow::Result<()> {
        Ok(())
    }

    /// One event of the critical ring.
    fn on_taint_event(&mut self, _ctx: &mut C, _event: &TaintEvent) {}

    /// After a change of the kernel trust map.
    fn on_trust_change(&mut self, _ctx: &mut C, _change: &TrustChange) {}

    /// About every 50 ms on the service's worker thread.
    fn tick(&mut self, _ctx: &mut C) {}

    /// What the component enforces and the degraded rows it states now.
    fn report(&self) -> ComponentReport;

    /// Stop; called once, in reverse registration order.
    fn stop(&mut self, _ctx: &mut C, _kind: StopKind) {}
}

/// Where a component is in its lifecycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    Registered,
    Attached,
    Ready,
    Failed(String),
    Stopped,
}

struct Entry<C> {
    component: Box<dyn B0Component<C>>,
    state: State,
}

/// The registered components, in registration order.
pub struct B0Registry<C> {
    entries: Vec<Entry<C>>,
}

impl<C> Default for B0Registry<C> {
    fn default() -> Self {
        Self { entries: Vec::new() }
    }
}

impl<C> std::fmt::Debug for B0Registry<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.entries.iter().map(|e| (e.component.name(), &e.state)))
            .finish()
    }
}

impl<C> B0Registry<C> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a component; components registered later start later and stop
    /// earlier.
    pub fn register(&mut self, component: Box<dyn B0Component<C>>) {
        self.entries.push(Entry {
            component,
            state: State::Registered,
        });
    }

    /// The state of every component, by name.
    pub fn states(&self) -> Vec<(&'static str, State)> {
        self.entries
            .iter()
            .map(|e| (e.component.name(), e.state.clone()))
            .collect()
    }

    fn fail(entry: &mut Entry<C>, ctx: &mut C, step: &str, err: &anyhow::Error) {
        let name = entry.component.name();
        tracing::error!(component = name, "B0 component failed at {step}: {err:#}");
        entry.component.stop(ctx, StopKind::Failure);
        entry.state = State::Failed(format!("{step}: {err:#}"));
    }

    /// Attaches every registered component.
    pub fn attach_all(&mut self, ctx: &mut C) {
        for entry in &mut self.entries {
            if entry.state != State::Registered {
                continue;
            }
            match entry.component.attach(ctx) {
                Ok(()) => entry.state = State::Attached,
                Err(e) => Self::fail(entry, ctx, "attach", &e),
            }
        }
    }

    /// The identity word the first attached component gives for `path`.
    pub fn kernel_word(&self, path: &Path, bits: u16) -> Option<u32> {
        self.entries
            .iter()
            .filter(|e| matches!(e.state, State::Attached | State::Ready))
            .find_map(|e| e.component.kernel_word(path, bits))
    }

    /// Makes every attached component ready.
    pub fn ready_all(&mut self, ctx: &mut C) {
        for entry in &mut self.entries {
            if entry.state != State::Attached {
                continue;
            }
            match entry.component.ready(ctx) {
                Ok(()) => entry.state = State::Ready,
                Err(e) => Self::fail(entry, ctx, "ready", &e),
            }
        }
    }

    fn live(&mut self) -> impl Iterator<Item = &mut Entry<C>> {
        self.entries
            .iter_mut()
            .filter(|e| matches!(e.state, State::Attached | State::Ready))
    }

    /// Hands a taint event to every live component.
    pub fn on_taint_event(&mut self, ctx: &mut C, event: &TaintEvent) {
        for entry in self.live() {
            entry.component.on_taint_event(ctx, event);
        }
    }

    /// Tells every live component about a change of the kernel trust map.
    pub fn on_trust_change(&mut self, ctx: &mut C, change: &TrustChange) {
        for entry in self.live() {
            entry.component.on_trust_change(ctx, change);
        }
    }

    /// Ticks every live component.
    pub fn tick(&mut self, ctx: &mut C) {
        for entry in self.live() {
            entry.component.tick(ctx);
        }
    }

    /// The report of every component: a failed or stopped one reports
    /// failed, one not yet ready enforces nothing.
    pub fn reports(&self) -> Vec<ComponentReport> {
        self.entries
            .iter()
            .map(|e| match e.state {
                State::Ready => e.component.report(),
                State::Attached => ComponentReport {
                    enforcing: Vec::new(),
                    ..e.component.report()
                },
                State::Registered | State::Failed(_) | State::Stopped => ComponentReport::failed(),
            })
            .collect()
    }

    /// Stops every attached or ready component, last registered first.
    pub fn stop_all(&mut self, ctx: &mut C, kind: StopKind) {
        for entry in self.entries.iter_mut().rev() {
            if matches!(entry.state, State::Attached | State::Ready) {
                entry.component.stop(ctx, kind);
                entry.state = State::Stopped;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use prx_sd_realtime::taint::{EventKind, ObjKey};

    use super::super::model::CoreRule;
    use super::*;

    /// The stand-in context: a log of every call, in order.
    #[derive(Default)]
    struct Ctx {
        log: Vec<String>,
    }

    struct Fake {
        name: &'static str,
        fail_attach: bool,
        fail_ready: bool,
        word: Option<u32>,
        rules: Vec<CoreRule>,
        rows: u32,
    }

    impl Fake {
        fn new(name: &'static str) -> Self {
            Self {
                name,
                fail_attach: false,
                fail_ready: false,
                word: None,
                rules: Vec::new(),
                rows: 0,
            }
        }
    }

    impl B0Component<Ctx> for Fake {
        fn name(&self) -> &'static str {
            self.name
        }

        fn attach(&mut self, ctx: &mut Ctx) -> anyhow::Result<()> {
            ctx.log.push(format!("attach {}", self.name));
            if self.fail_attach {
                anyhow::bail!("no attach");
            }
            Ok(())
        }

        fn kernel_word(&self, path: &Path, bits: u16) -> Option<u32> {
            self.word
                .filter(|_| path == Path::new("/usr/bin/python3"))
                .map(|w| w | u32::from(bits))
        }

        fn ready(&mut self, ctx: &mut Ctx) -> anyhow::Result<()> {
            ctx.log.push(format!("ready {}", self.name));
            if self.fail_ready {
                anyhow::bail!("no ready");
            }
            Ok(())
        }

        fn on_taint_event(&mut self, ctx: &mut Ctx, event: &TaintEvent) {
            ctx.log.push(format!("event {} {}", self.name, event.tree_id));
        }

        fn on_trust_change(&mut self, ctx: &mut Ctx, change: &TrustChange) {
            ctx.log.push(format!("trust {} {}", self.name, change.inserted));
        }

        fn tick(&mut self, ctx: &mut Ctx) {
            ctx.log.push(format!("tick {}", self.name));
        }

        fn report(&self) -> ComponentReport {
            ComponentReport {
                enforcing: self.rules.clone(),
                degraded: self.rows,
                failed: false,
            }
        }

        fn stop(&mut self, ctx: &mut Ctx, kind: StopKind) {
            ctx.log.push(format!("stop {} {kind:?}", self.name));
        }
    }

    fn event(tree_id: u64) -> TaintEvent {
        TaintEvent {
            ts_ns: 0,
            tree_id,
            kind: EventKind::TreeNew,
            tgid: 1,
            tid: 1,
            uid: 0,
            flags: 0,
            aux: 0,
            obj: ObjKey::default(),
        }
    }

    /// The lifecycle in order; a component failing at attach is stopped at
    /// once and left out of everything after, the others carry on; stop
    /// runs in reverse order.
    #[test]
    fn registry_runs_the_lifecycle_and_isolates_a_failed_component() {
        let mut ctx = Ctx::default();
        let mut reg = B0Registry::new();
        let mut entry = Fake::new("entry");
        entry.word = Some(1 << 16);
        reg.register(Box::new(entry));
        reg.register(Box::new(Fake {
            fail_attach: true,
            ..Fake::new("memory")
        }));
        reg.register(Box::new(Fake {
            rules: vec![CoreRule::M],
            rows: 4,
            ..Fake::new("stop")
        }));

        reg.attach_all(&mut ctx);
        assert_eq!(reg.kernel_word(Path::new("/usr/bin/python3"), 1), Some((1 << 16) | 1));
        assert_eq!(reg.kernel_word(&PathBuf::from("/bin/ls"), 1), None);
        // Attached but not ready: no rule counts yet.
        assert!(reg.reports().iter().all(|r| r.enforcing.is_empty()));
        reg.ready_all(&mut ctx);
        reg.on_taint_event(&mut ctx, &event(9));
        reg.on_trust_change(
            &mut ctx,
            &TrustChange {
                inserted: 3,
                removed: 0,
                full: true,
            },
        );
        reg.tick(&mut ctx);
        let reports = reg.reports();
        assert_eq!(
            reports,
            vec![
                ComponentReport::default(),
                ComponentReport::failed(),
                ComponentReport {
                    enforcing: vec![CoreRule::M],
                    degraded: 4,
                    failed: false
                },
            ]
        );
        reg.stop_all(&mut ctx, StopKind::Deliberate);
        reg.stop_all(&mut ctx, StopKind::Deliberate);
        assert_eq!(
            ctx.log,
            [
                "attach entry",
                "attach memory",
                "stop memory Failure",
                "attach stop",
                "ready entry",
                "ready stop",
                "event entry 9",
                "event stop 9",
                "trust entry 3",
                "trust stop 3",
                "tick entry",
                "tick stop",
                "stop stop Deliberate",
                "stop entry Deliberate",
            ]
        );
        assert_eq!(
            reg.states().into_iter().map(|(_, s)| s).collect::<Vec<_>>(),
            vec![
                State::Stopped,
                State::Failed("attach: no attach".to_string()),
                State::Stopped
            ]
        );
        // After the stop nothing is live and nothing gives a word.
        assert_eq!(reg.kernel_word(Path::new("/usr/bin/python3"), 1), None);
    }

    /// A component failing at ready is stopped and reports failed; one that
    /// was never attached is not stopped.
    #[test]
    fn registry_fails_a_component_at_ready() {
        let mut ctx = Ctx::default();
        let mut reg = B0Registry::new();
        reg.register(Box::new(Fake {
            fail_ready: true,
            rules: vec![CoreRule::A1],
            ..Fake::new("selfprot")
        }));
        reg.attach_all(&mut ctx);
        reg.ready_all(&mut ctx);
        assert_eq!(reg.reports(), vec![ComponentReport::failed()]);
        reg.tick(&mut ctx);
        reg.stop_all(&mut ctx, StopKind::Failure);
        assert_eq!(ctx.log, ["attach selfprot", "ready selfprot", "stop selfprot Failure"]);

        let mut late = B0Registry::new();
        late.register(Box::new(Fake::new("late")));
        let mut ctx = Ctx::default();
        late.stop_all(&mut ctx, StopKind::Deliberate);
        assert!(ctx.log.is_empty(), "{:?}", ctx.log);
    }
}
