//! Document-send refusals told to the user and answered by root (B0-L7
//! second slice, design 4.3 and 5.3; no agent socket yet).
//!
//! The kernel refuses a governed tree that read documents and then sends
//! (P1). This thread runs the P1 broker of `prx_sd_realtime::net::prompt`:
//!
//! - a tree whose root is an untrusted program is identified at its start
//!   by that program's identity (a tree born of an interpreter, a hijack or
//!   network data is not: allowing it would allow the interpreter, the
//!   hijacked program or nothing nameable);
//! - the first refusal of an identity posts a notice to the tree's user
//!   naming the program and `sudo sd trust allow --send <program>`;
//! - that command stores an Allow answer for the user in the program's
//!   record; the broker reads it when a tree of the program starts, at its
//!   next refusal, and every few seconds for the trees still listed, so a
//!   waiting program can retry;
//! - every Allow (stored at start, read at a tree start, applied to a
//!   listed program) is also loaded into the kernel's `send_allow`, which
//!   sets the flag at the exec of the program's next tree, before it runs.
//!
//! A tree an interpreter runs a script in is not identified (allowing it
//! would allow the interpreter), but its notice names the script, read
//! from the root's arguments at the tree's start: trusting the script
//! makes its next runs trusted as a whole.
//!
//! The program stays governed: it still cannot read secrets, install
//! itself or change protected files; only the send after a document read is
//! no longer refused.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::File;
use std::os::unix::ffi::OsStringExt as _;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

use prx_sd_realtime::ebpf::{NetMaps, TaintMaps};
use prx_sd_realtime::net::prompt::{
    AnswerStore, Choice, IdentityResolver, Outcome, P1Broker, P1Event, ProgramId, Prompt, PromptId, PromptKey,
    PromptSink, TreeIdentity,
};
use prx_sd_realtime::taint::{self, EventKind, TaintEvent};
use prx_sd_trust::index::{ActiveAllowlist, TrustIndex};
use prx_sd_trust::interp::GrammarTable;
use prx_sd_trust::{Answer, FsTable, IdentityKey, ObjKey, PromptTrigger, TrustStore};

use super::notices::{self, Notice};

/// Listed entries are checked for an answer given since this often.
const ANSWERS_EVERY: Duration = Duration::from_secs(3);
/// Program paths kept for notices; the map is cleared past this.
const PATHS_MAX: usize = 4096;
/// Trees already logged; the set is cleared past this.
const LOGGED_MAX: usize = 4096;
/// The flags of a tree root that make it something other than an untrusted
/// program of its own.
const NOT_A_PROGRAM: u32 = taint::PT_HIJACKED
    | taint::PT_INTERP
    | taint::PT_NETPIPE
    | taint::PT_PENDING_HASH
    | taint::PT_INTERP_PENDING
    | taint::PT_EXEC_MEMONLY;

/// The program behind each identity, for the notice.
type Paths = Rc<RefCell<HashMap<ProgramId, PathBuf>>>;

/// What a governed tree started from, for the notices of its refusals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeOrigin {
    /// An untrusted program: trusting it is what helps.
    Program(PathBuf),
    /// A trusted interpreter running this untrusted script.
    Script(PathBuf),
    /// Code piped straight from the network (`curl … | sh`).
    Piped,
    /// Nothing one grant would change (hijack, inline code).
    Other,
}

/// The origin of each tree the P1 thread was told about, shared with the
/// service's refusal notices (which must not read user paths themselves).
pub type Origins = Arc<parking_lot::Mutex<HashMap<u64, TreeOrigin>>>;

/// What the P1 thread knows of the trees it was told about.
struct Trees<'a> {
    store: &'a TrustStore,
    table: &'a FsTable,
    paths: Paths,
    net: &'a NetMaps,
    grammar: Option<&'a GrammarTable>,
    /// The untrusted script each interpreter tree runs, for its notice.
    scripts: HashMap<u64, PathBuf>,
    origins: Origins,
}

impl Trees<'_> {
    fn set_origin(&self, tree: u64, origin: TreeOrigin) {
        let mut o = self.origins.lock();
        if o.len() >= PATHS_MAX {
            o.clear();
        }
        o.insert(tree, origin);
    }
}

/// The program identity of a stored identity key (the broker treats it as
/// an opaque key).
const fn program_id(id: IdentityKey) -> ProgramId {
    ProgramId {
        obj: taint::ObjKey {
            fs: id.obj.fs,
            subvol: id.obj.subvol,
            ino: id.obj.ino,
            generation: id.obj.generation,
        },
        ctime_ns: id.ctime_ns,
        size: id.size,
    }
}

const fn identity_key(p: ProgramId) -> IdentityKey {
    IdentityKey {
        obj: ObjKey {
            fs: p.obj.fs,
            subvol: p.obj.subvol,
            ino: p.obj.ino,
            generation: p.obj.generation,
        },
        ctime_ns: p.ctime_ns,
        size: p.size,
    }
}

/// Remembered answers in the program's trust record.
struct StoreAnswers {
    store: Arc<TrustStore>,
}

impl StoreAnswers {
    fn allowed(&self, id: IdentityKey, uid: u32) -> Option<bool> {
        let p = self.store.provenance(&id).ok()??;
        p.answer_for(PromptTrigger::DocumentSend, uid).map(|a| a.allow)
    }
}

impl AnswerStore for StoreAnswers {
    fn remembered(&self, key: &PromptKey) -> Option<bool> {
        match key {
            PromptKey::Program { identity, uid } => self.allowed(identity_key(*identity), *uid),
            // Hijack-born trees are not identified (see the module comment).
            PromptKey::Hijack { .. } => None,
        }
    }

    fn remember(&mut self, key: &PromptKey, allow: bool, at_ms: u64) -> anyhow::Result<()> {
        let PromptKey::Program { identity, uid } = *key else {
            return Ok(());
        };
        let id = identity_key(identity);
        if self.allowed(id, uid) == Some(allow) {
            return Ok(());
        }
        let answer = Answer {
            trigger: PromptTrigger::DocumentSend,
            allow,
            at_ms: i64::try_from(at_ms).unwrap_or(i64::MAX),
            uid,
        };
        TrustIndex::new(&self.store, ActiveAllowlist::default()).remember_answer(id, answer)?;
        Ok(())
    }
}

/// Trees are identified only at their start ([`identify_root`]); a tree
/// first seen at a refusal is not, because the refusing process may be a
/// trusted child (`curl`) of the program that read the documents.
struct StartOnly;

impl IdentityResolver for StartOnly {
    fn identify(&self, _tree_id: u64, _tgid: u32, _uid: u32) -> Option<TreeIdentity> {
        None
    }
}

/// Shows a prompt as a notice to the tree's user.
struct NoticeSink {
    paths: Paths,
}

impl PromptSink for NoticeSink {
    fn show(&mut self, prompt: &Prompt) {
        let PromptKey::Program { identity, uid } = prompt.key else {
            return;
        };
        let mut n = Notice::new(notices::Kind::Refused, prompt.first.tree_id).rule("P1");
        if let Some(p) = self.paths.borrow().get(&identity) {
            n = n.program(p);
        }
        notices::post(uid, &n);
    }

    // Further attempts of a listed program are not told again.
    fn update(&mut self, _prompt: &Prompt) {}

    fn withdraw(&mut self, _id: PromptId) {}
}

/// The identity of a new tree's root: its executable, when the tree exists
/// because that executable is untrusted for `uid`.
fn identify_root(store: &TrustStore, table: &FsTable, ev: &TaintEvent) -> Option<(TreeIdentity, PathBuf)> {
    if ev.flags & taint::PT_UNTRUSTED == 0 || ev.flags & NOT_A_PROGRAM != 0 {
        return None;
    }
    let link = format!("/proc/{}/exe", ev.tgid);
    let path = std::fs::read_link(&link).ok()?;
    let file = File::open(&link).ok()?;
    let id = table.identity(&file).ok()?;
    // The root may have execed a trusted program since (`exec curl`).
    let class = TrustIndex::new(store, ActiveAllowlist::default())
        .classify(&id, ev.uid)
        .ok()?;
    if class.class.is_trusted() {
        return None;
    }
    let key = PromptKey::Program {
        identity: program_id(id),
        uid: ev.uid,
    };
    Some((TreeIdentity { key, lineage: None }, path))
}

/// The script the root of an interpreter tree runs: the operand its
/// grammar finds in the root's arguments, against the root's working
/// directory, when it is a regular file that is not trusted for `uid`.
/// For the notice only: the grant it offers is bound to what the agent
/// reads when the user asks for it.
fn script_of(grammar: &GrammarTable, store: &TrustStore, table: &FsTable, tgid: u32, uid: u32) -> Option<PathBuf> {
    let path = operand_file(grammar, tgid)?;
    let file = File::open(&path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let id = table.identity(&file).ok()?;
    let class = TrustIndex::new(store, ActiveAllowlist::default())
        .classify(&id, uid)
        .ok()?;
    (!class.class.is_trusted()).then_some(path)
}

/// The script file the interpreter process `tgid` runs: its operand by the
/// interpreter's grammar, resolved against its working directory, links
/// followed; `None` for inline code, standard input, a module, or anything
/// that is not a regular file.
pub(super) fn operand_file(grammar: &GrammarTable, tgid: u32) -> Option<PathBuf> {
    let exe = std::fs::read_link(format!("/proc/{tgid}/exe")).ok()?;
    let g = grammar.grammar_for_name(exe.file_name()?.to_str()?)?;
    let area = std::fs::read(format!("/proc/{tgid}/cmdline")).ok()?;
    let op = PathBuf::from(OsString::from_vec(grammar.parse(g, &area).operand?));
    let path = if op.is_absolute() {
        op
    } else {
        std::fs::read_link(format!("/proc/{tgid}/cwd")).ok()?.join(op)
    };
    let path = std::fs::canonicalize(path).ok()?;
    std::fs::metadata(&path).ok()?.is_file().then_some(path)
}

/// What the P1 thread is told, in arrival order.
pub enum P1In {
    /// A refusal from the kernel or the DNS proxy.
    Refused(P1Event),
    /// A tree started or ended.
    Tree(TaintEvent),
}

/// Forwards the refusals of `p1` to the P1 thread until either side closes.
pub fn forward(p1: &Receiver<P1Event>, tx: &Sender<P1In>) {
    while let Ok(ev) = p1.recv() {
        if tx.send(P1In::Refused(ev)).is_err() {
            return;
        }
    }
}

/// Loads one Allow into the kernel's `send_allow`.
fn to_kernel(net: &NetMaps, table: &FsTable, id: IdentityKey, uid: u32) {
    let Some(k) = table.kernel_key(id.obj) else {
        return;
    };
    let key = taint::ObjKey {
        fs: k.fs,
        subvol: k.subvol,
        ino: k.ino,
        generation: k.generation,
    };
    if let Err(e) = net.allow_program_send(&key, uid, id.ctime_ns, id.size) {
        tracing::debug!("send permission not loaded into the kernel: {e:#}");
    }
}

/// Every stored Allow, loaded into the kernel at start.
fn preload(net: &NetMaps, store: &TrustStore, table: &FsTable) {
    let mut n = 0u64;
    let r = store.for_each_provenance(|id, p| {
        for a in &p.answers {
            if a.trigger == PromptTrigger::DocumentSend
                && a.allow
                && p.answer_for(PromptTrigger::DocumentSend, a.uid)
                    .is_some_and(|last| last.allow)
            {
                to_kernel(net, table, id, a.uid);
                n += 1;
            }
        }
    });
    match r {
        Ok(()) if n > 0 => tracing::info!(programs = n, "programs allowed to send loaded"),
        Ok(()) => {}
        Err(e) => tracing::warn!("programs allowed to send not loaded: {e:#}"),
    }
}

/// The P1 thread. Returns when every sender of `rx` is gone.
pub fn run(
    rx: &Receiver<P1In>,
    store: &Arc<TrustStore>,
    table: &FsTable,
    flags: TaintMaps,
    net: &NetMaps,
    grammar: Option<&GrammarTable>,
    origins: Origins,
) {
    preload(net, store, table);
    let paths: Paths = Rc::new(RefCell::new(HashMap::new()));
    let mut trees = Trees {
        store,
        table,
        paths: Rc::clone(&paths),
        net,
        grammar,
        scripts: HashMap::new(),
        origins,
    };
    let mut broker = P1Broker::new(
        NoticeSink {
            paths: Rc::clone(&paths),
        },
        StoreAnswers {
            store: Arc::clone(store),
        },
        flags,
        StartOnly,
    );
    let mut logged: HashSet<u64> = HashSet::new();
    let mut checked = Instant::now();
    loop {
        match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(P1In::Refused(ev)) => refused(&mut broker, ev, &mut logged, &trees.scripts),
            Ok(P1In::Tree(ev)) => tree_event(&mut broker, &ev, &mut trees),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        if checked.elapsed() >= ANSWERS_EVERY {
            checked = Instant::now();
            let now = now_ms();
            broker.tick(now);
            answered(&mut broker, now, table, net);
        }
    }
}

type Broker = P1Broker<NoticeSink, StoreAnswers, TaintMaps, StartOnly>;

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0)
}

fn tree_event(broker: &mut Broker, ev: &TaintEvent, t: &mut Trees<'_>) {
    let (store, table, net) = (t.store, t.table, t.net);
    match ev.kind {
        EventKind::TreeNew => {
            let Some((id, path)) = identify_root(store, table, ev) else {
                if ev.flags & (taint::PT_HIJACKED | taint::PT_NETPIPE) == 0
                    && let Some(script) = t.grammar.and_then(|g| script_of(g, store, table, ev.tgid, ev.uid))
                {
                    if t.scripts.len() >= PATHS_MAX {
                        t.scripts.clear();
                    }
                    t.set_origin(ev.tree_id, TreeOrigin::Script(script.clone()));
                    t.scripts.insert(ev.tree_id, script);
                } else if ev.flags & taint::PT_NETPIPE != 0 {
                    t.set_origin(ev.tree_id, TreeOrigin::Piped);
                } else {
                    t.set_origin(ev.tree_id, TreeOrigin::Other);
                }
                return;
            };
            t.set_origin(ev.tree_id, TreeOrigin::Program(path.clone()));
            if let PromptKey::Program { identity, .. } = id.key {
                let mut p = t.paths.borrow_mut();
                if p.len() >= PATHS_MAX {
                    p.clear();
                }
                p.insert(identity, path);
            }
            match broker.on_tree_start(ev.tree_id, id) {
                Ok(true) => {
                    tracing::info!(tree = ev.tree_id, "a program allowed to send started");
                    if let PromptKey::Program { identity, uid } = id.key {
                        to_kernel(net, table, identity_key(identity), uid);
                    }
                }
                Ok(false) => {}
                Err(e) => tracing::warn!(tree = ev.tree_id, "send permission not applied: {e:#}"),
            }
        }
        EventKind::TreeEnd => {
            t.scripts.remove(&ev.tree_id);
            t.origins.lock().remove(&ev.tree_id);
            broker.on_tree_exit(ev.tree_id);
        }
        _ => {}
    }
}

fn refused(broker: &mut Broker, ev: P1Event, logged: &mut HashSet<u64>, scripts: &HashMap<u64, PathBuf>) {
    let (tree, tgid, uid, channel, port) = (ev.tree_id, ev.tgid, ev.uid, ev.channel.clone(), ev.port);
    let outcome = broker.on_event(ev);
    if logged.len() >= LOGGED_MAX {
        logged.clear();
    }
    let first = logged.insert(tree);
    match outcome {
        Ok(Outcome::AlreadyAllowed) => {
            tracing::info!(
                tree,
                "a program allowed to send was refused once before its permission reached it"
            );
        }
        Ok(Outcome::Unidentified) => {
            if first {
                tracing::warn!(
                    tree,
                    tgid,
                    uid,
                    ?channel,
                    port,
                    "a program that read your documents tried to send data out; refused"
                );
                // No program is named: the refusing process may be a
                // trusted helper of the one that read the documents. A
                // script the tree runs is named, with full trust offered.
                let n = Notice::new(notices::Kind::Refused, tree);
                let n = match scripts.get(&tree) {
                    Some(script) => n.rule("P1S").program(script),
                    None => n.rule("P1"),
                };
                notices::post(uid, &n);
            }
        }
        Ok(_) => {
            if first {
                tracing::warn!(
                    tree,
                    tgid,
                    uid,
                    ?channel,
                    port,
                    "a program that read your documents tried to send data out; refused"
                );
            }
        }
        Err(e) => tracing::warn!(tree, "send refusal not handled: {e:#}"),
    }
}

/// Listed programs root has allowed since (`sd trust allow --send`).
fn answered(broker: &mut Broker, now: u64, table: &FsTable, net: &NetMaps) {
    let allowed: Vec<(PromptId, PromptKey)> = broker
        .entries()
        .filter(|p| broker.answers.remembered(&p.key) == Some(true))
        .map(|p| (p.id, p.key))
        .collect();
    for (id, key) in allowed {
        let uid = key.uid();
        if let PromptKey::Program { identity, .. } = key {
            to_kernel(net, table, identity_key(identity), uid);
        }
        match broker.on_answer(id, Choice::Allow, uid, now) {
            Ok(_) => tracing::info!(prompt = id.0, uid, "a program was allowed to send what it read"),
            Err(e) => tracing::warn!(prompt = id.0, "send permission not applied: {e:#}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_ids_and_identity_keys_convert_both_ways() {
        let id = IdentityKey {
            obj: ObjKey {
                fs: 3,
                subvol: 256,
                ino: 77,
                generation: 9,
            },
            ctime_ns: -5,
            size: 4096,
        };
        assert_eq!(identity_key(program_id(id)), id);
    }

    #[test]
    fn only_a_root_untrusted_by_itself_is_a_program() {
        for f in [
            taint::PT_HIJACKED,
            taint::PT_INTERP,
            taint::PT_NETPIPE,
            taint::PT_PENDING_HASH,
            taint::PT_INTERP_PENDING,
            taint::PT_EXEC_MEMONLY,
        ] {
            assert_ne!(f & NOT_A_PROGRAM, 0);
        }
        assert_eq!(taint::PT_UNTRUSTED & NOT_A_PROGRAM, 0);
        assert_eq!(taint::PT_EXEC_UNTRUSTED & NOT_A_PROGRAM, 0);
    }
}
