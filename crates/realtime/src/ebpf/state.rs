//! Process state cache for eBPF runtime event correlation.
//!
//! [`ProcessCache`] maintains a mapping from process identity to accumulated
//! state, allowing the correlation engine to reason about sequences of events
//! from the same process (e.g. "exec then connect within 30 seconds").
//!
//! The cache uses a composite key `(pid, mnt_ns)` to guard against PID reuse
//! across mount namespaces and uses `parking_lot::RwLock` per project rules.

use super::events::{EventDetail, RuntimeEvent};
use crate::taint::{self, EventKind, TaintEvent, TrustRec};
use parking_lot::RwLock;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Default TTL for exited processes before eviction.
const EXITED_TTL: Duration = Duration::from_secs(60);

/// Default TTL for idle processes (no events received).
const IDLE_TTL: Duration = Duration::from_secs(300);

/// Maximum number of recent file accesses to track per process.
const MAX_RECENT_FILES: usize = 32;

/// Maximum number of recent network targets to track per process.
const MAX_RECENT_TARGETS: usize = 16;

/// Composite key that uniquely identifies a process, guarding against
/// PID reuse by including the mount namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcessKey {
    pub pid: u32,
    pub mnt_ns: u64,
}

/// Accumulated state for a single process.
#[derive(Debug, Clone)]
pub struct ProcessState {
    /// Process ID.
    pub pid: u32,
    /// Parent process ID.
    pub ppid: u32,
    /// User ID.
    pub uid: u32,
    /// Command name (comm field, max 16 bytes).
    pub comm: String,
    /// Mount namespace.
    pub mnt_ns: u64,
    /// PID namespace.
    pub pid_ns: u64,
    /// Cgroup ID.
    pub cgroup_id: u64,
    /// First exec filename observed for this process.
    pub exec_path: Option<String>,
    /// Timestamp (monotonic ns) of the first exec event.
    pub exec_ts_ns: Option<u64>,
    /// Recent file accesses (path, flags, `monotonic_ns`).
    /// Uses `VecDeque` for O(1) front eviction when cap is reached.
    pub recent_files: VecDeque<FileAccess>,
    /// Recent network connection targets.
    /// Uses `VecDeque` for O(1) front eviction when cap is reached.
    pub recent_targets: VecDeque<NetworkTarget>,
    /// Whether the process has exited.
    pub exited: bool,
    /// Exit code (if exited).
    pub exit_code: Option<i32>,
    /// Wall-clock instant when this entry was created.
    pub created_at: Instant,
    /// Wall-clock instant of the last event update.
    pub last_seen: Instant,
}

/// A recorded file access event.
#[derive(Debug, Clone)]
pub struct FileAccess {
    pub path: String,
    pub flags: i32,
    pub ts_ns: u64,
    pub wall: Instant,
}

/// A recorded network connection target.
#[derive(Debug, Clone)]
pub struct NetworkTarget {
    pub addr: IpAddr,
    pub port: u16,
    pub af: u32,
    pub ts_ns: u64,
    pub wall: Instant,
}

/// Thread-safe process state cache.
pub struct ProcessCache {
    inner: Arc<RwLock<HashMap<ProcessKey, ProcessState>>>,
}

impl ProcessCache {
    /// Create a new empty cache.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Get a clone-able handle to the same underlying cache.
    #[must_use]
    pub fn handle(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }

    /// Update the cache with a new runtime event.
    ///
    /// Creates a new entry if the process is not yet tracked, or updates
    /// the existing entry with event-specific data.
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the guard is held while `state`, borrowed from it, is updated"
    )]
    pub fn on_event(&self, event: &RuntimeEvent) {
        let key = ProcessKey {
            pid: event.pid,
            mnt_ns: event.mnt_ns,
        };
        let now = Instant::now();

        let mut map = self.inner.write();
        let state = map.entry(key).or_insert_with(|| ProcessState {
            pid: event.pid,
            ppid: event.ppid,
            uid: event.uid,
            comm: event.comm.clone(),
            mnt_ns: event.mnt_ns,
            pid_ns: event.pid_ns,
            cgroup_id: event.cgroup_id,
            exec_path: None,
            exec_ts_ns: None,
            recent_files: VecDeque::new(),
            recent_targets: VecDeque::new(),
            exited: false,
            exit_code: None,
            created_at: now,
            last_seen: now,
        });

        state.last_seen = now;
        if state.comm != event.comm {
            state.comm.clone_from(&event.comm);
        }

        match &event.detail {
            EventDetail::Exec { filename, .. } => {
                if state.exec_path.is_none() {
                    state.exec_path = Some(filename.clone());
                    state.exec_ts_ns = Some(event.ts_ns);
                }
            }
            EventDetail::FileOpen { path, flags } => {
                if state.recent_files.len() >= MAX_RECENT_FILES {
                    state.recent_files.pop_front();
                }
                state.recent_files.push_back(FileAccess {
                    path: path.clone(),
                    flags: *flags,
                    ts_ns: event.ts_ns,
                    wall: now,
                });
            }
            EventDetail::Connect { af, port, addr } => {
                if state.recent_targets.len() >= MAX_RECENT_TARGETS {
                    state.recent_targets.pop_front();
                }
                state.recent_targets.push_back(NetworkTarget {
                    addr: *addr,
                    port: *port,
                    af: *af,
                    ts_ns: event.ts_ns,
                    wall: now,
                });
            }
            EventDetail::Exit { exit_code } => {
                state.exited = true;
                state.exit_code = Some(*exit_code);
            }
        }
    }

    /// Look up a process by key. Returns a clone of the state.
    pub fn get(&self, key: &ProcessKey) -> Option<ProcessState> {
        let map = self.inner.read();
        map.get(key).cloned()
    }

    /// Look up a process by PID alone (first match). Useful when `mnt_ns`
    /// is not available from the caller. Returns a clone of the state.
    pub fn get_by_pid(&self, pid: u32) -> Option<ProcessState> {
        let map = self.inner.read();
        map.values().find(|s| s.pid == pid && !s.exited).cloned()
    }

    /// Return the current number of tracked processes.
    pub fn len(&self) -> usize {
        self.inner.read().len()
    }

    /// Whether the cache is empty.
    pub fn is_empty(&self) -> bool {
        self.inner.read().is_empty()
    }

    /// Evict stale entries:
    /// - Exited processes older than `EXITED_TTL`
    /// - Idle processes (no events) older than `IDLE_TTL`
    ///
    /// Returns the number of evicted entries.
    pub fn evict_stale(&self) -> usize {
        let now = Instant::now();
        let mut map = self.inner.write();
        let before = map.len();
        map.retain(|_key, state| {
            if state.exited && now.duration_since(state.last_seen) > EXITED_TTL {
                return false;
            }
            if now.duration_since(state.last_seen) > IDLE_TTL {
                return false;
            }
            true
        });
        before - map.len()
    }

    /// Iterate over all processes that have a non-None `exec_path` and are
    /// not yet exited. Calls the closure with each matching state.
    pub fn for_each_active<F>(&self, mut f: F)
    where
        F: FnMut(&ProcessKey, &ProcessState),
    {
        let map = self.inner.read();
        for (key, state) in map.iter() {
            if !state.exited {
                f(key, state);
            }
        }
    }
}

impl Default for ProcessCache {
    fn default() -> Self {
        Self::new()
    }
}

// ── B0 trees: placement bookkeeping (design 1.4, 1.10) ──────────────────────

/// How long a tree governed only through `PT_INTERP_PENDING` waits for its
/// cgroup after exec (design 1.4, S3-1).
pub const PENDING_PLACEMENT_DELAY: Duration = Duration::from_secs(1);

/// How soon a failed placement is retried.
pub const PLACEMENT_RETRY: Duration = Duration::from_millis(250);

/// A tree no sweep has found a live member of this many times in a row has
/// ended (its `TreeEnd` event was lost, audit S9).
pub const MISSING_SWEEPS_TO_END: u8 = 2;

/// What the service must do for a tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TreeAction {
    /// Move every member of the tree into its cgroup.
    Place {
        /// The tree.
        tree_id: u64,
        /// Uid of the tree root at creation.
        uid: u32,
        /// The root process.
        root_tgid: u32,
    },
    /// The tree ended: remove its cgroup (if placed) and its `tree_state`.
    Remove {
        /// The tree.
        tree_id: u64,
        /// Its cgroup, when it was placed.
        cgroup: Option<std::path::PathBuf>,
    },
}

#[derive(Debug, Clone)]
struct TreeEntry {
    uid: u32,
    root_tgid: u32,
    cgroup: Option<std::path::PathBuf>,
    /// Placement due at this instant (pending trees, retries).
    due: Option<Instant>,
    /// Consecutive sweeps that found no live member.
    missing_sweeps: u8,
}

/// The service's view of the B0 trees, driven by the critical ring and by
/// the periodic task-iterator sweep. Pure: callers pass the clock, so the
/// pending-placement rule is unit-tested.
#[derive(Debug, Default)]
pub struct TreeTable {
    trees: HashMap<u64, TreeEntry>,
}

impl TreeTable {
    /// An empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of live trees.
    pub fn len(&self) -> usize {
        self.trees.len()
    }

    /// Whether no tree is live.
    pub fn is_empty(&self) -> bool {
        self.trees.is_empty()
    }

    /// The cgroup a tree was placed in.
    pub fn cgroup(&self, tree_id: u64) -> Option<&std::path::Path> {
        self.trees.get(&tree_id).and_then(|t| t.cgroup.as_deref())
    }

    /// Handles one critical-ring event received at `now`, `age` after the
    /// kernel emitted it.
    pub fn on_event(&mut self, ev: &TaintEvent, now: Instant, age: Duration) -> Option<TreeAction> {
        match ev.kind {
            EventKind::TreeNew => {
                let due = taint::pending_only(ev.flags).then(|| now + PENDING_PLACEMENT_DELAY.saturating_sub(age));
                self.trees.entry(ev.tree_id).or_insert(TreeEntry {
                    uid: ev.uid,
                    root_tgid: ev.tgid,
                    cgroup: None,
                    due,
                    missing_sweeps: 0,
                });
                due.is_none().then_some(TreeAction::Place {
                    tree_id: ev.tree_id,
                    uid: ev.uid,
                    root_tgid: ev.tgid,
                })
            }
            EventKind::PlaceNow => {
                let entry = self.trees.entry(ev.tree_id).or_insert(TreeEntry {
                    uid: ev.uid,
                    root_tgid: ev.tgid,
                    cgroup: None,
                    due: None,
                    missing_sweeps: 0,
                });
                entry.due = None;
                Some(TreeAction::Place {
                    tree_id: ev.tree_id,
                    uid: entry.uid,
                    root_tgid: entry.root_tgid,
                })
            }
            EventKind::TreeReleased | EventKind::TreeEnd => {
                self.trees.remove(&ev.tree_id).map(|t| TreeAction::Remove {
                    tree_id: ev.tree_id,
                    cgroup: t.cgroup,
                })
            }
            _ => None,
        }
    }

    /// Placements that are due at `now` (pending trees after 1 s, retries).
    pub fn due(&mut self, now: Instant) -> Vec<TreeAction> {
        let mut out = Vec::new();
        for (&tree_id, t) in &mut self.trees {
            if t.due.is_some_and(|d| d <= now) {
                t.due = None;
                out.push(TreeAction::Place {
                    tree_id,
                    uid: t.uid,
                    root_tgid: t.root_tgid,
                });
            }
        }
        out
    }

    /// The earliest due placement.
    pub fn next_due(&self) -> Option<Instant> {
        self.trees.values().filter_map(|t| t.due).min()
    }

    /// Records a successful placement.
    pub fn placed(&mut self, tree_id: u64, cgroup: std::path::PathBuf) {
        if let Some(t) = self.trees.get_mut(&tree_id) {
            t.cgroup = Some(cgroup);
            t.due = None;
        }
    }

    /// Records a failed placement; it is retried after [`PLACEMENT_RETRY`].
    pub fn placement_failed(&mut self, tree_id: u64, now: Instant) {
        if let Some(t) = self.trees.get_mut(&tree_id) {
            t.due = Some(now + PLACEMENT_RETRY);
        }
    }

    /// Reconciles with a task-iterator sweep: trees whose `TreeNew` event was
    /// lost (critical ring full) are adopted and placed (pending-only ones
    /// when the delay, counted from the process's start time, has passed,
    /// audit S11); placed trees with members outside their cgroup are placed
    /// again (members forked before placement); trees without a live member
    /// in [`MISSING_SWEEPS_TO_END`] sweeps in a row end (audit S9).
    /// `cgroup_ids` maps a tree to the cgroup id it was placed in;
    /// `boot_now_ns` is `CLOCK_BOOTTIME` now.
    pub fn sweep(
        &mut self,
        recs: &[TrustRec],
        cgroup_ids: &HashMap<u64, u64>,
        now: Instant,
        boot_now_ns: u64,
    ) -> Vec<TreeAction> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for r in recs {
            if r.tree_id == 0 || !taint::governed(r.flags) {
                continue;
            }
            seen.insert(r.tree_id);
            match self.trees.get_mut(&r.tree_id) {
                None => {
                    let age = Duration::from_nanos(boot_now_ns.saturating_sub(r.start_boottime));
                    let due = taint::pending_only(r.flags)
                        .then(|| now + PENDING_PLACEMENT_DELAY.saturating_sub(age))
                        .filter(|d| *d > now);
                    self.trees.insert(
                        r.tree_id,
                        TreeEntry {
                            uid: r.uid,
                            root_tgid: r.tgid,
                            cgroup: None,
                            due,
                            missing_sweeps: 0,
                        },
                    );
                    if due.is_none() {
                        out.push(TreeAction::Place {
                            tree_id: r.tree_id,
                            uid: r.uid,
                            root_tgid: r.tgid,
                        });
                    }
                }
                Some(t) if t.cgroup.is_some() && t.due.is_none() => {
                    let expected = cgroup_ids.get(&r.tree_id).copied();
                    if expected.is_some_and(|id| id != r.cgroup_id)
                        && !out
                            .iter()
                            .any(|a| matches!(a, TreeAction::Place { tree_id, .. } if *tree_id == r.tree_id))
                    {
                        out.push(TreeAction::Place {
                            tree_id: r.tree_id,
                            uid: t.uid,
                            root_tgid: t.root_tgid,
                        });
                    }
                }
                Some(_) => {}
            }
        }
        let mut ended = Vec::new();
        for (&tree_id, t) in &mut self.trees {
            if seen.contains(&tree_id) {
                t.missing_sweeps = 0;
                continue;
            }
            t.missing_sweeps = t.missing_sweeps.saturating_add(1);
            if t.missing_sweeps >= MISSING_SWEEPS_TO_END {
                ended.push(tree_id);
            }
        }
        for tree_id in ended {
            if let Some(t) = self.trees.remove(&tree_id) {
                out.retain(|a| !matches!(a, TreeAction::Place { tree_id: id, .. } if *id == tree_id));
                out.push(TreeAction::Remove {
                    tree_id,
                    cgroup: t.cgroup,
                });
            }
        }
        out
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::super::events::RuntimeEventKind;
    use super::*;
    use std::net::Ipv4Addr;

    fn make_exec_event(pid: u32, mnt_ns: u64, filename: &str) -> RuntimeEvent {
        RuntimeEvent {
            ts_ns: 1_000_000,
            pid,
            tid: pid,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            kind: RuntimeEventKind::Exec,
            cgroup_id: 1,
            mnt_ns,
            pid_ns: 1,
            comm: "test".to_string(),
            detail: EventDetail::Exec {
                filename: filename.to_string(),
                argv: String::new(),
            },
        }
    }

    fn make_connect_event(pid: u32, mnt_ns: u64, port: u16) -> RuntimeEvent {
        RuntimeEvent {
            ts_ns: 2_000_000,
            pid,
            tid: pid,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            kind: RuntimeEventKind::Connect,
            cgroup_id: 1,
            mnt_ns,
            pid_ns: 1,
            comm: "test".to_string(),
            detail: EventDetail::Connect {
                af: 2,
                port,
                addr: IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            },
        }
    }

    fn make_exit_event(pid: u32, mnt_ns: u64) -> RuntimeEvent {
        RuntimeEvent {
            ts_ns: 3_000_000,
            pid,
            tid: pid,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            kind: RuntimeEventKind::Exit,
            cgroup_id: 1,
            mnt_ns,
            pid_ns: 1,
            comm: "test".to_string(),
            detail: EventDetail::Exit { exit_code: 0 },
        }
    }

    #[test]
    fn test_exec_creates_entry() {
        let cache = ProcessCache::new();
        let event = make_exec_event(100, 1, "/usr/bin/curl");
        cache.on_event(&event);

        let key = ProcessKey { pid: 100, mnt_ns: 1 };
        let state = cache.get(&key);
        assert!(state.is_some());
        let s = state.unwrap();
        assert_eq!(s.exec_path.as_deref(), Some("/usr/bin/curl"));
        assert!(!s.exited);
    }

    #[test]
    fn test_connect_appends_target() {
        let cache = ProcessCache::new();
        cache.on_event(&make_exec_event(100, 1, "/usr/bin/curl"));
        cache.on_event(&make_connect_event(100, 1, 443));

        let key = ProcessKey { pid: 100, mnt_ns: 1 };
        let s = cache.get(&key).unwrap();
        assert_eq!(s.recent_targets.len(), 1);
        assert_eq!(s.recent_targets[0].port, 443);
    }

    #[test]
    fn test_exit_marks_exited() {
        let cache = ProcessCache::new();
        cache.on_event(&make_exec_event(100, 1, "/bin/sh"));
        cache.on_event(&make_exit_event(100, 1));

        let key = ProcessKey { pid: 100, mnt_ns: 1 };
        let s = cache.get(&key).unwrap();
        assert!(s.exited);
        assert_eq!(s.exit_code, Some(0));
    }

    #[test]
    fn test_pid_reuse_with_different_mnt_ns() {
        let cache = ProcessCache::new();
        cache.on_event(&make_exec_event(100, 1, "/bin/a"));
        cache.on_event(&make_exec_event(100, 2, "/bin/b"));

        assert_eq!(cache.len(), 2);

        let a = cache.get(&ProcessKey { pid: 100, mnt_ns: 1 }).unwrap();
        let b = cache.get(&ProcessKey { pid: 100, mnt_ns: 2 }).unwrap();
        assert_eq!(a.exec_path.as_deref(), Some("/bin/a"));
        assert_eq!(b.exec_path.as_deref(), Some("/bin/b"));
    }

    #[test]
    fn test_recent_files_cap() {
        let cache = ProcessCache::new();
        cache.on_event(&make_exec_event(100, 1, "/bin/sh"));

        for i in 0u32..40 {
            let event = RuntimeEvent {
                ts_ns: u64::from(i) * 1000,
                pid: 100,
                tid: 100,
                ppid: 1,
                uid: 1000,
                gid: 1000,
                kind: RuntimeEventKind::FileOpen,
                cgroup_id: 1,
                mnt_ns: 1,
                pid_ns: 1,
                comm: "sh".to_string(),
                detail: EventDetail::FileOpen {
                    path: format!("/tmp/file{i}"),
                    flags: 0,
                },
            };
            cache.on_event(&event);
        }

        let key = ProcessKey { pid: 100, mnt_ns: 1 };
        let s = cache.get(&key).unwrap();
        assert_eq!(s.recent_files.len(), MAX_RECENT_FILES);
    }

    #[test]
    fn test_evict_exited() {
        let cache = ProcessCache::new();
        cache.on_event(&make_exec_event(100, 1, "/bin/sh"));
        cache.on_event(&make_exit_event(100, 1));

        // Immediately after exit, should still be present.
        assert_eq!(cache.len(), 1);

        // Cannot test real TTL expiry in a unit test without sleeping,
        // but we verify the method runs without error.
        let evicted = cache.evict_stale();
        // Exited < EXITED_TTL ago, so not evicted yet.
        assert_eq!(evicted, 0);
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn test_get_by_pid() {
        let cache = ProcessCache::new();
        cache.on_event(&make_exec_event(100, 1, "/bin/sh"));
        cache.on_event(&make_exec_event(200, 1, "/bin/bash"));

        let found = cache.get_by_pid(100);
        assert!(found.is_some());
        assert_eq!(found.unwrap().pid, 100);

        assert!(cache.get_by_pid(999).is_none());
    }

    #[test]
    fn test_get_by_pid_skips_exited() {
        let cache = ProcessCache::new();
        cache.on_event(&make_exec_event(100, 1, "/bin/sh"));
        cache.on_event(&make_exit_event(100, 1));

        // get_by_pid should skip exited processes.
        assert!(cache.get_by_pid(100).is_none());
    }

    #[test]
    fn test_handle_shares_state() {
        let cache = ProcessCache::new();
        let handle = cache.handle();

        cache.on_event(&make_exec_event(100, 1, "/bin/sh"));
        // handle should see the same entry.
        assert_eq!(handle.len(), 1);
        let key = ProcessKey { pid: 100, mnt_ns: 1 };
        assert!(handle.get(&key).is_some());
    }

    #[test]
    fn test_for_each_active_skips_exited() {
        let cache = ProcessCache::new();
        cache.on_event(&make_exec_event(100, 1, "/bin/a"));
        cache.on_event(&make_exec_event(200, 1, "/bin/b"));
        cache.on_event(&make_exit_event(100, 1));

        let mut active_pids = Vec::new();
        cache.for_each_active(|_key, state| {
            active_pids.push(state.pid);
        });

        assert_eq!(active_pids.len(), 1);
        assert_eq!(active_pids[0], 200);
    }

    #[test]
    fn test_is_empty_and_len() {
        let cache = ProcessCache::new();
        assert!(cache.is_empty());
        assert_eq!(cache.len(), 0);

        cache.on_event(&make_exec_event(100, 1, "/bin/sh"));
        assert!(!cache.is_empty());
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn test_recent_targets_cap() {
        let cache = ProcessCache::new();
        cache.on_event(&make_exec_event(100, 1, "/bin/sh"));

        // Add 20 connect events — should cap at MAX_RECENT_TARGETS (16).
        for i in 0u16..20 {
            let event = RuntimeEvent {
                ts_ns: u64::from(i) * 1000,
                pid: 100,
                tid: 100,
                ppid: 1,
                uid: 1000,
                gid: 1000,
                kind: RuntimeEventKind::Connect,
                cgroup_id: 1,
                mnt_ns: 1,
                pid_ns: 1,
                comm: "sh".to_string(),
                detail: EventDetail::Connect {
                    af: 2,
                    port: 1000 + i,
                    addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
                },
            };
            cache.on_event(&event);
        }

        let key = ProcessKey { pid: 100, mnt_ns: 1 };
        let s = cache.get(&key).unwrap();
        assert_eq!(s.recent_targets.len(), MAX_RECENT_TARGETS);
    }

    #[test]
    fn test_exec_does_not_overwrite_first() {
        let cache = ProcessCache::new();
        cache.on_event(&make_exec_event(100, 1, "/bin/first"));
        cache.on_event(&make_exec_event(100, 1, "/bin/second"));

        let key = ProcessKey { pid: 100, mnt_ns: 1 };
        let s = cache.get(&key).unwrap();
        // First exec path is preserved.
        assert_eq!(s.exec_path.as_deref(), Some("/bin/first"));
    }

    #[test]
    fn test_comm_updates_on_each_event() {
        let cache = ProcessCache::new();
        cache.on_event(&make_exec_event(100, 1, "/bin/sh"));

        let mut event = make_connect_event(100, 1, 80);
        event.comm = "curl".to_string();
        cache.on_event(&event);

        let key = ProcessKey { pid: 100, mnt_ns: 1 };
        let s = cache.get(&key).unwrap();
        assert_eq!(s.comm, "curl");
    }

    // ── TreeTable (B0-L2, design 1.4 and 1.10) ──────────────────────────────

    fn tree_event(kind: EventKind, tree_id: u64, tgid: u32, flags: u32) -> TaintEvent {
        TaintEvent {
            ts_ns: 0,
            tree_id,
            kind,
            tgid,
            tid: tgid,
            uid: 1000,
            flags,
            aux: 0,
            obj: taint::ObjKey::default(),
        }
    }

    #[test]
    fn tree_new_is_placed_at_once() {
        let mut t = TreeTable::new();
        let now = Instant::now();
        let a = t.on_event(
            &tree_event(EventKind::TreeNew, 7, 42, taint::PT_UNTRUSTED),
            now,
            Duration::ZERO,
        );
        assert_eq!(
            a,
            Some(TreeAction::Place {
                tree_id: 7,
                uid: 1000,
                root_tgid: 42
            })
        );
        t.placed(7, std::path::PathBuf::from("/cg/t7"));
        assert_eq!(t.cgroup(7), Some(std::path::Path::new("/cg/t7")));
        let end = t.on_event(&tree_event(EventKind::TreeEnd, 7, 42, 0), now, Duration::ZERO);
        assert_eq!(
            end,
            Some(TreeAction::Remove {
                tree_id: 7,
                cgroup: Some(std::path::PathBuf::from("/cg/t7"))
            })
        );
        assert!(t.is_empty());
    }

    #[test]
    fn pending_hash_tree_waits_and_trusted_hash_releases_it() {
        // B0-L2M, L1-6: a memory-only exec by a non-governed process.
        let mut t = TreeTable::new();
        let now = Instant::now();
        let ev = tree_event(EventKind::TreeNew, 11, 60, taint::PT_PENDING_HASH);
        assert_eq!(
            t.on_event(&ev, now, Duration::ZERO),
            None,
            "the hash resolves within the delay"
        );
        // A trusted hash: the service synthesises TreeReleased, nothing was placed.
        let rel = tree_event(EventKind::TreeReleased, 11, 60, 0);
        assert_eq!(
            t.on_event(&rel, now + Duration::from_millis(30), Duration::ZERO),
            Some(TreeAction::Remove {
                tree_id: 11,
                cgroup: None
            })
        );
        assert_eq!(t.due(now + Duration::from_secs(2)), Vec::<TreeAction>::new());
        // An untrusted hash: PT_UNTRUSTED arrives, the kernel asks for placement now.
        let ev = tree_event(EventKind::TreeNew, 12, 61, taint::PT_PENDING_HASH);
        assert_eq!(t.on_event(&ev, now, Duration::ZERO), None);
        let place = tree_event(EventKind::PlaceNow, 12, 61, taint::PT_UNTRUSTED);
        assert_eq!(
            t.on_event(&place, now + Duration::from_millis(30), Duration::ZERO),
            Some(TreeAction::Place {
                tree_id: 12,
                uid: 1000,
                root_tgid: 61
            })
        );
    }

    #[test]
    fn pending_never_binding_tree_placed_after_one_second() {
        let mut t = TreeTable::new();
        let now = Instant::now();
        let ev = tree_event(EventKind::TreeNew, 9, 50, taint::PT_INTERP_PENDING);
        assert_eq!(
            t.on_event(&ev, now, Duration::from_millis(100)),
            None,
            "a pending-only tree waits"
        );
        assert_eq!(t.due(now + Duration::from_millis(800)), Vec::<TreeAction>::new());
        let due = t.due(now + Duration::from_millis(900));
        assert_eq!(
            due,
            vec![TreeAction::Place {
                tree_id: 9,
                uid: 1000,
                root_tgid: 50
            }]
        );
        assert!(t.due(now + Duration::from_secs(5)).is_empty(), "placed once");
    }

    #[test]
    fn pending_tree_placed_at_once_on_another_flag_or_released() {
        let mut t = TreeTable::new();
        let now = Instant::now();
        t.on_event(
            &tree_event(EventKind::TreeNew, 1, 10, taint::PT_INTERP_PENDING),
            now,
            Duration::ZERO,
        );
        let a = t.on_event(
            &tree_event(EventKind::PlaceNow, 1, 10, taint::PT_INTERP_PENDING | taint::PT_INTERP),
            now,
            Duration::ZERO,
        );
        assert_eq!(
            a,
            Some(TreeAction::Place {
                tree_id: 1,
                uid: 1000,
                root_tgid: 10
            })
        );
        assert_eq!(t.due(now + Duration::from_secs(2)), Vec::<TreeAction>::new());

        t.on_event(
            &tree_event(EventKind::TreeNew, 2, 11, taint::PT_INTERP_PENDING),
            now,
            Duration::ZERO,
        );
        let r = t.on_event(&tree_event(EventKind::TreeReleased, 2, 11, 0), now, Duration::ZERO);
        assert_eq!(
            r,
            Some(TreeAction::Remove {
                tree_id: 2,
                cgroup: None
            })
        );
        assert!(
            t.due(now + Duration::from_secs(2)).is_empty(),
            "a released tree is never placed"
        );
    }

    #[test]
    fn failed_placement_is_retried() {
        let mut t = TreeTable::new();
        let now = Instant::now();
        t.on_event(
            &tree_event(EventKind::TreeNew, 3, 12, taint::PT_UNTRUSTED),
            now,
            Duration::ZERO,
        );
        t.placement_failed(3, now);
        assert_eq!(t.next_due(), Some(now + PLACEMENT_RETRY));
        assert_eq!(t.due(now + PLACEMENT_RETRY).len(), 1);
    }

    #[test]
    fn sweep_adopts_lost_trees_and_moves_strays() {
        let mut t = TreeTable::new();
        let now = Instant::now();
        let rec = |tgid, tree_id, flags, cgroup_id| TrustRec {
            tgid,
            flags,
            tree_id,
            start_boottime: 0,
            cgroup_id,
            uid: 1000,
            root_ident_slot: 0,
        };
        let recs = [
            rec(20, 5, taint::PT_UNTRUSTED, 1),
            rec(21, 6, taint::PT_INTERP_PENDING, 1),
            rec(22, 0, taint::PT_NETDATA, 1),
        ];
        let a = t.sweep(&recs, &HashMap::new(), now, 0);
        assert_eq!(
            a,
            vec![TreeAction::Place {
                tree_id: 5,
                uid: 1000,
                root_tgid: 20
            }]
        );
        assert_eq!(
            t.len(),
            2,
            "the pending tree is adopted with a delay; a non-governed entry is ignored"
        );

        t.placed(5, std::path::PathBuf::from("/cg/t5"));
        let ids: HashMap<u64, u64> = std::iter::once((5u64, 77u64)).collect();
        let stray = [rec(20, 5, taint::PT_UNTRUSTED, 77), rec(23, 5, taint::PT_UNTRUSTED, 1)];
        assert_eq!(
            t.sweep(&stray, &ids, now, 0),
            vec![TreeAction::Place {
                tree_id: 5,
                uid: 1000,
                root_tgid: 20
            }]
        );
    }

    fn rec(tgid: u32, tree_id: u64, flags: u32, start_boottime: u64) -> TrustRec {
        TrustRec {
            tgid,
            flags,
            tree_id,
            start_boottime,
            cgroup_id: 1,
            uid: 1000,
            root_ident_slot: 0,
        }
    }

    #[test]
    fn sweep_pending_delay_counts_from_start_time() {
        let mut t = TreeTable::new();
        let now = Instant::now();
        let sec = 1_000_000_000u64;
        // Started 5 s ago: the delay is over, placed at once.
        let old = [rec(30, 8, taint::PT_INTERP_PENDING, sec)];
        assert_eq!(
            t.sweep(&old, &HashMap::new(), now, 6 * sec),
            vec![TreeAction::Place {
                tree_id: 8,
                uid: 1000,
                root_tgid: 30
            }]
        );
        // Started 400 ms ago: due 600 ms from now.
        let young = [rec(31, 9, taint::PT_INTERP_PENDING, 10 * sec)];
        assert_eq!(
            t.sweep(&young, &HashMap::new(), now, 10 * sec + 400_000_000),
            Vec::<TreeAction>::new()
        );
        assert_eq!(t.due(now + Duration::from_millis(500)), Vec::<TreeAction>::new());
        assert_eq!(t.due(now + Duration::from_millis(600)).len(), 1);
    }

    #[test]
    fn sweep_ends_tree_without_live_member() {
        let mut t = TreeTable::new();
        let now = Instant::now();
        t.on_event(
            &tree_event(EventKind::TreeNew, 4, 13, taint::PT_UNTRUSTED),
            now,
            Duration::ZERO,
        );
        t.placed(4, std::path::PathBuf::from("/cg/t4"));
        let live = [rec(13, 4, taint::PT_UNTRUSTED, 0)];
        assert_eq!(t.sweep(&live, &HashMap::new(), now, 0), Vec::<TreeAction>::new());
        assert!(
            t.sweep(&[], &HashMap::new(), now, 0).is_empty(),
            "one miss is not enough"
        );
        assert!(
            t.sweep(&live, &HashMap::new(), now, 0).is_empty(),
            "a member seen again resets the count"
        );
        assert_eq!(t.sweep(&[], &HashMap::new(), now, 0), Vec::<TreeAction>::new());
        assert_eq!(
            t.sweep(&[], &HashMap::new(), now, 0),
            vec![TreeAction::Remove {
                tree_id: 4,
                cgroup: Some(std::path::PathBuf::from("/cg/t4"))
            }]
        );
        assert!(t.is_empty());
    }
}
