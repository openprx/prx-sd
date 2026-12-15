//! The P1 decision interface for the prompt and the user surfaces (B0-L7)
//! (design 4.3 and 5).
//!
//! The kernel refuses on its own (4.3 order 1 and 2, the egress backstop);
//! user space only decides whom to ask and what an answer changes:
//!
//! - one prompt per `(identity, uid)`: while a prompt or a "Not now" entry
//!   is pending for the key, further attempts are refused silently, counted
//!   and attached to it;
//! - "Not now", or [`NOT_NOW_AFTER_MS`] without an answer, keeps the
//!   operation refused and the entry in the agent's list, from which the
//!   user can still choose Allow;
//! - at most one pending prompt per root origin lineage (S6): further
//!   identities of the lineage queue under the first prompt;
//! - an Allow is remembered by `(identity, uid)` (for a hijack-born tree by
//!   the pair (hijacked program, source object), stored in the source's
//!   provenance) and sets `TS_DOC_SEND_ALLOWED` on every live tree of the
//!   key; an answer never applies to a tree of another uid;
//! - at a tree root's exec hold, [`P1Broker::on_tree_start`] reads the
//!   remembered answer for the tree's uid.
//!
//! B0-L7 implements [`PromptSink`] (the agent channel), [`AnswerStore`] (the
//! `answers` of provenance records in the trust store), [`TreeFlagWriter`]
//! (the pinned `tree_state` map) and [`IdentityResolver`] (the tree's root
//! identity and origin lineage). [`StubAgent`] is the test agent.
//!
//! The broker is owned by one thread (the network service thread), which
//! feeds it kernel events, proxy refusals and agent answers in order; it
//! holds no lock.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;

use super::abi::{NEVA_FORWARDER, NEVA_TREE_MISSING, NetEvent, NetEventKind};
use super::tunnel::TunnelReason;
use crate::taint::ObjKey;

/// A pending prompt turns into a "Not now" entry after this long without an
/// answer.
pub const NOT_NOW_AFTER_MS: u64 = 60_000;
/// Entries kept in the agent's list at most; the oldest "Not now" entry is
/// dropped past this (the operation stays refused; the next attempt
/// prompts again).
const MAX_ENTRIES: usize = 256;
/// Attempts kept per entry for display; the count goes on.
const MAX_ATTEMPTS_KEPT: usize = 16;

/// A program identity: the trust store's identity key (object, change time
/// and size of the executable; a changed binary is a new identity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProgramId {
    pub obj: ObjKey,
    pub ctime_ns: i64,
    pub size: u64,
}

/// Whose answer a prompt asks for (4.3 "Remembered answers").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PromptKey {
    /// An ordinary governed tree: its root identity and uid.
    Program { identity: ProgramId, uid: u32 },
    /// A hijack-born tree: the hijacked program and the untrusted object
    /// that changed it (`helper.so`); stored in the source's provenance, so
    /// allowing "Firefox changed by `helper.so`" never allows Firefox in
    /// general.
    Hijack {
        program: ProgramId,
        source: ObjKey,
        uid: u32,
    },
}

impl PromptKey {
    pub const fn uid(&self) -> u32 {
        match self {
            Self::Program { uid, .. } | Self::Hijack { uid, .. } => *uid,
        }
    }
}

/// The root origin lineage of a tree (S6): the download host and creator of
/// the tree root's first untrusted ancestor, reduced by the resolver to an
/// opaque id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Lineage(pub u64);

/// What the resolver knows of a tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TreeIdentity {
    pub key: PromptKey,
    /// `None` when the tree has no untrusted ancestor with an origin.
    pub lineage: Option<Lineage>,
}

/// The channel a document went out on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SendChannel {
    /// A connect after a document read (order 1).
    Connect,
    /// An unconnected send (order 1).
    Send,
    /// The egress backstop dropped a packet of a socket held from before.
    Egress,
    /// A document read-open after a connection (order 2).
    OpenAfterConnect,
    /// An inbound non-loopback connection accepted after a document read.
    Accept,
    /// A DNS query refused by the tunnelling rule.
    Dns(TunnelReason),
    /// A copy into a sync root (S9; raised by group B or the protected-dir
    /// map of B0-L3/L4).
    SyncRoot,
}

/// One P1 refusal, from the kernel ring or the DNS proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P1Event {
    pub tree_id: u64,
    pub tgid: u32,
    pub uid: u32,
    pub channel: SendChannel,
    pub dest: Option<IpAddr>,
    pub port: u16,
    /// The document for order 2.
    pub obj: Option<ObjKey>,
    /// Through a loopback forwarder.
    pub forwarder: bool,
    /// The tree had no state (read as a document read, M15).
    pub tree_missing: bool,
    pub at_ms: u64,
}

impl P1Event {
    /// The P1 event of a kernel event; `None` for events that do not prompt.
    pub fn from_kernel(e: &NetEvent, at_ms: u64) -> Option<Self> {
        let channel = match e.kind {
            NetEventKind::Connect => SendChannel::Connect,
            NetEventKind::Send => SendChannel::Send,
            NetEventKind::Egress => SendChannel::Egress,
            NetEventKind::Open => SendChannel::OpenAfterConnect,
            NetEventKind::Accept => SendChannel::Accept,
            _ => return None,
        };
        let obj = (e.kind == NetEventKind::Open).then_some(e.obj);
        Some(Self {
            tree_id: e.tree_id,
            tgid: e.tgid,
            uid: e.uid,
            channel,
            dest: e.dest(),
            port: u16::try_from(e.port).unwrap_or(0),
            obj,
            forwarder: e.aux & NEVA_FORWARDER != 0,
            tree_missing: e.aux & NEVA_TREE_MISSING != 0,
            at_ms,
        })
    }
}

/// An agent's answer. There is no remembered Deny (S-14): the kernel
/// refuses until an Allow, and a remembered refusal would only hide later
/// attempts from the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    Allow,
    NotNow,
}

/// The id of an entry in the agent's list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PromptId(pub u64);

/// The state of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryState {
    /// Shown, waiting for an answer.
    Pending,
    /// "Not now" or timed out: refused, still in the list.
    NotNow,
    /// Queued under the lineage's pending prompt; not shown yet.
    Queued,
}

/// One entry of the agent's list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prompt {
    pub id: PromptId,
    pub key: PromptKey,
    pub lineage: Option<Lineage>,
    pub state: EntryState,
    /// The first refusal.
    pub first: P1Event,
    /// Refusals after the first (the newest [`MAX_ATTEMPTS_KEPT`]).
    pub attempts: VecDeque<P1Event>,
    /// Every refusal, the first included.
    pub count: u64,
    pub shown_ms: u64,
}

/// The agent channel (B0-L7, design 5.1 and 5.2).
pub trait PromptSink {
    /// Show `prompt` to the user of `prompt.key.uid()`.
    fn show(&mut self, prompt: &Prompt);
    /// Update an entry: more attempts, or its state changed.
    fn update(&mut self, prompt: &Prompt);
    /// Remove an entry (answered, or its trees are all gone).
    fn withdraw(&mut self, id: PromptId);
}

/// Remembered answers (M20), kept in the provenance of the identity, or of
/// the source object for a hijack key.
pub trait AnswerStore {
    /// The remembered answer for `key` (its uid included): `Some(true)` for
    /// Allow. Anything else is treated as no answer.
    fn remembered(&self, key: &PromptKey) -> Option<bool>;
    /// Remember an answer.
    fn remember(&mut self, key: &PromptKey, allow: bool, at_ms: u64) -> anyhow::Result<()>;
}

/// Writes to the pinned `tree_state` map.
pub trait TreeFlagWriter {
    /// ORs `TS_DOC_SEND_ALLOWED` into the tree's flags.
    fn allow_send(&mut self, tree_id: u64) -> anyhow::Result<()>;
}

/// Maps a tree to the key of its prompt.
pub trait IdentityResolver {
    fn identify(&self, tree_id: u64, tgid: u32, uid: u32) -> Option<TreeIdentity>;
}

/// What happened to one refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// A new prompt was shown.
    Prompted(PromptId),
    /// Attached to the pending or "Not now" entry of the same key.
    Attached(PromptId),
    /// Queued under the lineage's pending prompt.
    Queued(PromptId),
    /// The key already has a remembered Allow: the flag is (re)written and
    /// the next attempt passes.
    AlreadyAllowed,
    /// The tree could not be identified: refused silently and counted.
    Unidentified,
}

/// The P1 broker: one per network service.
pub struct P1Broker<S, A, W, R> {
    pub sink: S,
    pub answers: A,
    pub flags: W,
    pub resolver: R,
    next_id: u64,
    entries: BTreeMap<PromptId, Prompt>,
    by_key: HashMap<PromptKey, PromptId>,
    /// Live trees and their identities.
    trees: HashMap<u64, TreeIdentity>,
    unidentified: u64,
}

impl<S, A, W, R> P1Broker<S, A, W, R>
where
    S: PromptSink,
    A: AnswerStore,
    W: TreeFlagWriter,
    R: IdentityResolver,
{
    pub fn new(sink: S, answers: A, flags: W, resolver: R) -> Self {
        Self {
            sink,
            answers,
            flags,
            resolver,
            next_id: 1,
            entries: BTreeMap::new(),
            by_key: HashMap::new(),
            trees: HashMap::new(),
            unidentified: 0,
        }
    }

    /// A tree root at its exec hold (4.3, M20): a remembered Allow of the
    /// key, for the tree's uid, sets `TS_DOC_SEND_ALLOWED` before the root
    /// runs. Returns whether it did.
    pub fn on_tree_start(&mut self, tree_id: u64, id: TreeIdentity) -> anyhow::Result<bool> {
        self.trees.insert(tree_id, id);
        if self.answers.remembered(&id.key) == Some(true) {
            self.flags.allow_send(tree_id)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// A tree ended. Entries whose key has no live tree left stay in the
    /// list (the user may still allow the program for its next run).
    pub fn on_tree_exit(&mut self, tree_id: u64) {
        self.trees.remove(&tree_id);
    }

    /// One refusal.
    pub fn on_event(&mut self, ev: P1Event) -> anyhow::Result<Outcome> {
        let known = self.trees.get(&ev.tree_id).copied();
        let Some(id) = known.or_else(|| self.resolver.identify(ev.tree_id, ev.tgid, ev.uid)) else {
            self.unidentified = self.unidentified.saturating_add(1);
            return Ok(Outcome::Unidentified);
        };
        self.trees.entry(ev.tree_id).or_insert(id);
        let (key, lineage) = (id.key, id.lineage);
        if self.answers.remembered(&key) == Some(true) {
            // The kernel refused before the flag reached this tree (a tree
            // that started before the answer, or a relay).
            self.flags.allow_send(ev.tree_id)?;
            return Ok(Outcome::AlreadyAllowed);
        }
        if let Some(pid) = self.by_key.get(&key).copied()
            && let Some(p) = self.entries.get_mut(&pid)
        {
            p.count = p.count.saturating_add(1);
            if p.attempts.len() >= MAX_ATTEMPTS_KEPT {
                p.attempts.pop_front();
            }
            p.attempts.push_back(ev);
            if p.state != EntryState::Queued {
                self.sink.update(p);
            }
            return Ok(Outcome::Attached(pid));
        }
        let lineage_busy = lineage.is_some()
            && self
                .entries
                .values()
                .any(|p| p.lineage == lineage && p.state == EntryState::Pending);
        let pid = PromptId(self.next_id);
        self.next_id = self.next_id.saturating_add(1);
        let state = if lineage_busy {
            EntryState::Queued
        } else {
            EntryState::Pending
        };
        let at = ev.at_ms;
        let p = Prompt {
            id: pid,
            key,
            lineage,
            state,
            first: ev,
            attempts: VecDeque::new(),
            count: 1,
            shown_ms: at,
        };
        if state == EntryState::Pending {
            self.sink.show(&p);
        }
        self.entries.insert(pid, p);
        self.by_key.insert(key, pid);
        self.trim();
        Ok(if state == EntryState::Queued {
            Outcome::Queued(pid)
        } else {
            Outcome::Prompted(pid)
        })
    }

    /// An answer from the agent of `uid`. An answer for another uid's
    /// prompt is ignored (returns false).
    pub fn on_answer(&mut self, id: PromptId, choice: Choice, uid: u32, now_ms: u64) -> anyhow::Result<bool> {
        let Some(p) = self.entries.get(&id) else {
            return Ok(false);
        };
        if p.key.uid() != uid || p.state == EntryState::Queued {
            return Ok(false);
        }
        let key = p.key;
        let lineage = p.lineage;
        match choice {
            Choice::NotNow => {
                if let Some(p) = self.entries.get_mut(&id) {
                    p.state = EntryState::NotNow;
                    self.sink.update(p);
                }
                self.promote(lineage, now_ms);
                return Ok(true);
            }
            Choice::Allow => {
                self.answers.remember(&key, true, now_ms)?;
                let trees: Vec<u64> = self
                    .trees
                    .iter()
                    .filter(|(_, t)| t.key == key)
                    .map(|(t, _)| *t)
                    .collect();
                for t in trees {
                    self.flags.allow_send(t)?;
                }
            }
        }
        self.entries.remove(&id);
        self.by_key.remove(&key);
        self.sink.withdraw(id);
        self.promote(lineage, now_ms);
        Ok(true)
    }

    /// Time passes: pending prompts older than [`NOT_NOW_AFTER_MS`] become
    /// "Not now" entries.
    pub fn tick(&mut self, now_ms: u64) {
        let mut freed = Vec::new();
        for p in self.entries.values_mut() {
            if p.state == EntryState::Pending && now_ms.saturating_sub(p.shown_ms) >= NOT_NOW_AFTER_MS {
                p.state = EntryState::NotNow;
                self.sink.update(p);
                freed.push(p.lineage);
            }
        }
        for l in freed {
            self.promote(l, now_ms);
        }
    }

    /// The agent's list (entries not queued).
    pub fn list(&self) -> impl Iterator<Item = &Prompt> {
        self.entries.values().filter(|p| p.state != EntryState::Queued)
    }

    /// Every entry, queued ones included.
    pub fn entries(&self) -> impl Iterator<Item = &Prompt> {
        self.entries.values()
    }

    /// Refusals of trees the resolver could not identify.
    pub const fn unidentified(&self) -> u64 {
        self.unidentified
    }

    /// The oldest queued entry of `lineage` is shown once the lineage has no
    /// pending prompt.
    fn promote(&mut self, lineage: Option<Lineage>, now_ms: u64) {
        if lineage.is_none() {
            return;
        }
        if self
            .entries
            .values()
            .any(|p| p.lineage == lineage && p.state == EntryState::Pending)
        {
            return;
        }
        if let Some(p) = self
            .entries
            .values_mut()
            .find(|p| p.lineage == lineage && p.state == EntryState::Queued)
        {
            p.state = EntryState::Pending;
            p.shown_ms = now_ms;
            self.sink.show(p);
        }
    }

    /// Keeps at most [`MAX_ENTRIES`]: the oldest "Not now" entry goes
    /// first, then the oldest queued one, then the oldest pending one. A
    /// dropped entry's key prompts again at its next refusal.
    fn trim(&mut self) {
        while self.entries.len() > MAX_ENTRIES {
            let Some((id, key, state)) = [EntryState::NotNow, EntryState::Queued, EntryState::Pending]
                .into_iter()
                .find_map(|s| self.entries.values().find(|p| p.state == s))
                .map(|p| (p.id, p.key, p.state))
            else {
                return;
            };
            self.entries.remove(&id);
            self.by_key.remove(&key);
            if state != EntryState::Queued {
                self.sink.withdraw(id);
            }
        }
    }
}

// ── Test agent stub ─────────────────────────────────────────────────────────

/// What the stub agent saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentCall {
    Show(PromptId, PromptKey),
    Update(PromptId, EntryState, u64),
    Withdraw(PromptId),
}

/// A test agent: records every call; answers come from the test through
/// [`P1Broker::on_answer`]. Used by the unit tests here and by the root
/// tests of B0-L7N (`tests/b0_net.rs`) in place of the B0-L7 agent.
#[derive(Debug, Default, Clone)]
pub struct StubAgent {
    pub calls: Vec<AgentCall>,
}

impl StubAgent {
    /// Prompts shown so far.
    pub fn shown(&self) -> Vec<PromptId> {
        self.calls
            .iter()
            .filter_map(|c| match c {
                AgentCall::Show(id, _) => Some(*id),
                _ => None,
            })
            .collect()
    }
}

impl PromptSink for StubAgent {
    fn show(&mut self, prompt: &Prompt) {
        self.calls.push(AgentCall::Show(prompt.id, prompt.key));
    }

    fn update(&mut self, prompt: &Prompt) {
        self.calls
            .push(AgentCall::Update(prompt.id, prompt.state, prompt.count));
    }

    fn withdraw(&mut self, id: PromptId) {
        self.calls.push(AgentCall::Withdraw(id));
    }
}

/// An in-memory [`AnswerStore`] for tests.
#[derive(Debug, Default, Clone)]
pub struct MemAnswers {
    pub answers: HashMap<PromptKey, bool>,
}

impl AnswerStore for MemAnswers {
    fn remembered(&self, key: &PromptKey) -> Option<bool> {
        self.answers.get(key).copied()
    }

    fn remember(&mut self, key: &PromptKey, allow: bool, _at_ms: u64) -> anyhow::Result<()> {
        self.answers.insert(*key, allow);
        Ok(())
    }
}

/// A [`TreeFlagWriter`] for tests: records the trees it allowed.
#[derive(Debug, Default, Clone)]
pub struct MemFlags {
    pub allowed: Vec<u64>,
}

impl TreeFlagWriter for MemFlags {
    fn allow_send(&mut self, tree_id: u64) -> anyhow::Result<()> {
        if !self.allowed.contains(&tree_id) {
            self.allowed.push(tree_id);
        }
        Ok(())
    }
}

/// An [`IdentityResolver`] for tests: a fixed table.
#[derive(Debug, Default, Clone)]
pub struct MemResolver {
    pub trees: HashMap<u64, TreeIdentity>,
}

impl IdentityResolver for MemResolver {
    fn identify(&self, tree_id: u64, _tgid: u32, _uid: u32) -> Option<TreeIdentity> {
        self.trees.get(&tree_id).copied()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;

    type Broker = P1Broker<StubAgent, MemAnswers, MemFlags, MemResolver>;

    fn prog(n: u64) -> ProgramId {
        ProgramId {
            obj: ObjKey {
                fs: 1,
                subvol: 0,
                ino: n,
                generation: 0,
            },
            ctime_ns: 1,
            size: 100,
        }
    }

    fn key(n: u64, uid: u32) -> PromptKey {
        PromptKey::Program { identity: prog(n), uid }
    }

    const fn ident(key: PromptKey) -> TreeIdentity {
        TreeIdentity { key, lineage: None }
    }

    fn ev(tree: u64, at: u64) -> P1Event {
        P1Event {
            tree_id: tree,
            tgid: 100,
            uid: 1000,
            channel: SendChannel::Connect,
            dest: Some("198.18.0.5".parse().unwrap()),
            port: 443,
            obj: None,
            forwarder: false,
            tree_missing: false,
            at_ms: at,
        }
    }

    fn broker(trees: &[(u64, PromptKey, Option<u64>)]) -> Broker {
        let mut r = MemResolver::default();
        for (t, k, l) in trees {
            r.trees.insert(
                *t,
                TreeIdentity {
                    key: *k,
                    lineage: l.map(Lineage),
                },
            );
        }
        P1Broker::new(StubAgent::default(), MemAnswers::default(), MemFlags::default(), r)
    }

    /// `p1_first_document_send_prompts_once` (the broker part).
    #[test]
    fn one_prompt_per_identity_and_uid() {
        let mut b = broker(&[
            (1, key(1, 1000), None),
            (2, key(1, 1000), None),
            (3, key(1, 1001), None),
        ]);
        let first = b.on_event(ev(1, 0)).unwrap();
        let Outcome::Prompted(id) = first else {
            panic!("{first:?}")
        };
        assert_eq!(b.on_event(ev(1, 10)).unwrap(), Outcome::Attached(id));
        // Another tree of the same identity and uid: same entry.
        assert_eq!(b.on_event(ev(2, 20)).unwrap(), Outcome::Attached(id));
        // Another uid: its own prompt.
        assert!(matches!(b.on_event(ev(3, 30)).unwrap(), Outcome::Prompted(_)));
        assert_eq!(b.sink.shown().len(), 2);
        assert_eq!(b.entries().find(|p| p.id == id).unwrap().count, 3);
    }

    #[test]
    fn allow_sets_the_flag_on_every_live_tree_of_the_key_only() {
        let mut b = broker(&[
            (1, key(1, 1000), None),
            (2, key(1, 1000), None),
            (3, key(2, 1000), None),
        ]);
        b.on_tree_start(1, ident(key(1, 1000))).unwrap();
        b.on_tree_start(2, ident(key(1, 1000))).unwrap();
        b.on_tree_start(3, ident(key(2, 1000))).unwrap();
        let Outcome::Prompted(id) = b.on_event(ev(1, 0)).unwrap() else {
            panic!()
        };
        // Answers of another uid are ignored.
        assert!(!b.on_answer(id, Choice::Allow, 1001, 5).unwrap());
        assert_eq!(b.flags.allowed, Vec::<u64>::new());
        assert!(b.on_answer(id, Choice::Allow, 1000, 5).unwrap());
        let mut allowed = b.flags.allowed.clone();
        allowed.sort_unstable();
        assert_eq!(allowed, vec![1, 2]);
        assert_eq!(b.answers.remembered(&key(1, 1000)), Some(true));
        assert!(b.sink.calls.contains(&AgentCall::Withdraw(id)));
        // A new run of the same identity and uid starts allowed.
        assert!(b.on_tree_start(4, ident(key(1, 1000))).unwrap());
        // The same identity for another uid does not.
        assert!(!b.on_tree_start(5, ident(key(1, 1001))).unwrap());
        // A late refusal of an allowed key rewrites the flag.
        assert_eq!(b.on_event(ev(1, 9)).unwrap(), Outcome::AlreadyAllowed);
    }

    /// S-14: a stored refusal is not an answer; the user is asked again.
    #[test]
    fn a_stored_refusal_does_not_silence_the_prompt() {
        let mut b = broker(&[(1, key(1, 1000), None)]);
        b.answers.answers.insert(key(1, 1000), false);
        assert!(matches!(b.on_event(ev(1, 0)).unwrap(), Outcome::Prompted(_)));
    }

    #[test]
    fn the_list_stays_bounded_with_queued_and_pending_entries() {
        let rows: Vec<(u64, PromptKey, Option<u64>)> = (0..u64::try_from(MAX_ENTRIES).unwrap() + 20)
            .map(|i| (i + 1, key(i + 1, 1000), if i % 2 == 0 { Some(7) } else { None }))
            .collect();
        let mut b = broker(&rows);
        for (tree, _, _) in &rows {
            b.on_event(ev(*tree, *tree)).unwrap();
        }
        assert!(b.entries().count() <= MAX_ENTRIES);
    }

    #[test]
    fn not_now_and_timeout_keep_the_entry_refused_and_listed() {
        let mut b = broker(&[(1, key(1, 1000), None), (2, key(2, 1000), None)]);
        let Outcome::Prompted(a) = b.on_event(ev(1, 0)).unwrap() else {
            panic!()
        };
        b.on_answer(a, Choice::NotNow, 1000, 1).unwrap();
        assert_eq!(b.on_event(ev(1, 2)).unwrap(), Outcome::Attached(a));
        let Outcome::Prompted(c) = b.on_event(ev(2, 10)).unwrap() else {
            panic!()
        };
        b.tick(10 + NOT_NOW_AFTER_MS);
        assert!(b.list().all(|p| p.state == EntryState::NotNow));
        // Allow from the list still works.
        assert!(b.on_answer(c, Choice::Allow, 1000, NOT_NOW_AFTER_MS + 20).unwrap());
        assert_eq!(b.flags.allowed, vec![2]);
    }

    /// S6: a tree spawning identities queues them under the first prompt.
    #[test]
    fn one_pending_prompt_per_origin_lineage() {
        let mut b = broker(&[
            (1, key(1, 1000), Some(9)),
            (2, key(2, 1000), Some(9)),
            (3, key(3, 1000), Some(9)),
            (4, key(4, 1000), Some(8)),
        ]);
        let Outcome::Prompted(first) = b.on_event(ev(1, 0)).unwrap() else {
            panic!()
        };
        let Outcome::Queued(second) = b.on_event(ev(2, 1)).unwrap() else {
            panic!()
        };
        assert!(matches!(b.on_event(ev(3, 2)).unwrap(), Outcome::Queued(_)));
        assert!(
            matches!(b.on_event(ev(4, 3)).unwrap(), Outcome::Prompted(_)),
            "another lineage"
        );
        assert_eq!(b.sink.shown().len(), 2);
        assert_eq!(b.list().count(), 2);
        // Answering the first shows the next of the lineage.
        b.on_answer(first, Choice::Allow, 1000, 5).unwrap();
        assert_eq!(b.sink.shown().last(), Some(&second));
        // A queued entry cannot be answered before it is shown.
        let third = b.entries().find(|p| p.state == EntryState::Queued).unwrap().id;
        assert!(!b.on_answer(third, Choice::Allow, 1000, 6).unwrap());
    }

    /// `p1_hijack_answer_keyed_by_source` (the broker part).
    #[test]
    fn hijack_answers_never_allow_the_program_in_general() {
        let src = ObjKey {
            fs: 1,
            subvol: 0,
            ino: 777,
            generation: 0,
        };
        let hij = PromptKey::Hijack {
            program: prog(1),
            source: src,
            uid: 1000,
        };
        let mut b = broker(&[(1, hij, None), (2, key(1, 1000), None)]);
        b.on_tree_start(1, ident(hij)).unwrap();
        let Outcome::Prompted(id) = b.on_event(ev(1, 0)).unwrap() else {
            panic!()
        };
        b.on_answer(id, Choice::Allow, 1000, 1).unwrap();
        assert!(
            !b.on_tree_start(2, ident(key(1, 1000))).unwrap(),
            "the plain program is not allowed"
        );
        assert!(matches!(b.on_event(ev(2, 2)).unwrap(), Outcome::Prompted(_)));
        let other_src = PromptKey::Hijack {
            program: prog(1),
            source: ObjKey { ino: 778, ..src },
            uid: 1000,
        };
        assert!(!b.on_tree_start(3, ident(other_src)).unwrap());
        assert!(b.on_tree_start(4, ident(hij)).unwrap());
    }

    #[test]
    fn unidentified_trees_are_counted() {
        let mut b = broker(&[]);
        assert_eq!(b.on_event(ev(42, 0)).unwrap(), Outcome::Unidentified);
        assert_eq!(b.unidentified(), 1);
    }

    #[test]
    fn kernel_events_map_to_channels() {
        let mut e = NetEvent {
            ts_ns: 0,
            tree_id: 5,
            kind: NetEventKind::Open,
            tgid: 1,
            uid: 1000,
            tree_flags: 0,
            family: 0,
            proto: 0,
            port: 0,
            aux: NEVA_TREE_MISSING,
            addr: [0; 16],
            obj: ObjKey {
                fs: 1,
                subvol: 0,
                ino: 9,
                generation: 0,
            },
        };
        let p = P1Event::from_kernel(&e, 3).unwrap();
        assert_eq!(p.channel, SendChannel::OpenAfterConnect);
        assert_eq!(p.obj.map(|o| o.ino), Some(9));
        assert!(p.tree_missing);
        e.kind = NetEventKind::Egress;
        e.aux = NEVA_FORWARDER;
        e.family = 2;
        let p = P1Event::from_kernel(&e, 3).unwrap();
        assert_eq!(p.channel, SendChannel::Egress);
        assert!(p.forwarder && p.obj.is_none());
        e.kind = NetEventKind::Ioc;
        assert!(P1Event::from_kernel(&e, 3).is_none());
    }
}
