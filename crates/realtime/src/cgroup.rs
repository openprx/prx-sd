//! Per-tree cgroups (design `P000-B0-default-protection-design.md`, revision
//! 6, section 1.10, Lead audit decision 1).
//!
//! - **Tier 2:** a tree is placed in `/sys/fs/cgroup/prx-sd.slice/trees/u<uid>/t<id>`.
//!   The slice and its `u<uid>` and `t<id>` levels are root-owned and never
//!   delegated, so a non-root tree cannot leave: migrating needs write access
//!   to the common ancestor's `cgroup.procs`, which is the root cgroup's, and
//!   so does `clone3(CLONE_INTO_CGROUP)`. The `u<uid>` level copies the user
//!   slice's `pids.max` and `memory.max`, so a moved tree cannot escape the
//!   user's `TasksMax`.
//! - **Tier 1:** the tree cgroup is `sd-tree-<id>`, a child of the root
//!   process's current leaf cgroup (session accounting is kept); the kernel
//!   refuses governed write-opens of cgroupfs control files and
//!   `CLONE_INTO_CGROUP` (`taint.bpf.c`). If the leaf placement fails, the
//!   tree goes to the tier 2 slice.
//!
//! Every member the task iterator finds with the tree id is moved, not only
//! the root, so a tree placed after it forked (hijack-born trees, pending
//! interpreter trees) is moved whole.
//!
//! A placer made with [`TreePlacer::new`] works only on cgroup v2 and never
//! creates a control file itself (audit S8). [`TreePlacer::new_unchecked`],
//! compiled only into tests, works on a plain directory tree, which is how
//! its unit tests run without cgroupfs.
//!
//! With a scope set ([`TreePlacer::with_scope`], the test-scope filter of
//! design 1.10, audit M1) the placer moves only processes whose cgroup is
//! the scope or below it, and a member whose start time does not match is
//! never moved (pid reuse).

use std::fs;
use std::io::{self, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

/// The cgroup v2 mount point.
pub const DEFAULT_CGROUP_ROOT: &str = "/sys/fs/cgroup";
/// sd's slice, outside every delegated subtree (design 1.10).
pub const SLICE_NAME: &str = "prx-sd.slice";
/// The limits the per-uid level copies from the user slice.
const COPIED_LIMITS: [&str; 2] = ["pids.max", "memory.max"];
/// The controllers the slice levels enable so that the copied limits apply.
const CONTROLLERS: [&str; 2] = ["pids", "memory"];
/// `ESRCH`: the process is gone.
const ESRCH: i32 = 3;
/// cgroup v2 superblock magic.
#[cfg(target_os = "linux")]
const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;

/// Where trees are placed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlacementMode {
    /// Tier 2: the sd-owned slice.
    Slice,
    /// Tier 1: a child of the root process's leaf, falling back to the slice.
    Leaf,
}

/// The paths of the per-tree cgroups under one cgroup v2 root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgroupLayout {
    root: PathBuf,
    proc_root: PathBuf,
    slice_base: PathBuf,
}

impl CgroupLayout {
    /// The layout under `root`, reading process cgroups from `proc_root`
    /// (normally `/sys/fs/cgroup` and `/proc`).
    pub fn new(root: impl Into<PathBuf>, proc_root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        Self {
            slice_base: root.clone(),
            root,
            proc_root: proc_root.into(),
        }
    }

    /// The same layout with `prx-sd.slice` created under the cgroup `rel`
    /// (as `/proc/<pid>/cgroup` prints it) instead of the root: a test puts
    /// the slice inside its own test cgroup.
    #[must_use]
    pub fn with_slice_base(mut self, rel: &str) -> Self {
        let rel = rel.trim_start_matches('/');
        self.slice_base = if rel.is_empty() {
            self.root.clone()
        } else {
            self.root.join(rel)
        };
        self
    }

    /// The system layout.
    pub fn system() -> Self {
        Self::new(DEFAULT_CGROUP_ROOT, "/proc")
    }

    /// The cgroup v2 root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The directory `prx-sd.slice` is created in (the root, or a test cgroup).
    pub fn slice_base(&self) -> &Path {
        &self.slice_base
    }

    /// `prx-sd.slice`.
    pub fn slice_dir(&self) -> PathBuf {
        self.slice_base.join(SLICE_NAME)
    }

    /// `prx-sd.slice/trees`.
    pub fn trees_dir(&self) -> PathBuf {
        self.slice_dir().join("trees")
    }

    /// `prx-sd.slice/trees/u<uid>`.
    pub fn user_dir(&self, uid: u32) -> PathBuf {
        self.trees_dir().join(format!("u{uid}"))
    }

    /// `prx-sd.slice/trees/u<uid>/t<id>` (tier 2).
    pub fn slice_tree_dir(&self, uid: u32, tree_id: u64) -> PathBuf {
        self.user_dir(uid).join(format!("t{tree_id:016x}"))
    }

    /// `user.slice/user-<uid>.slice`, whose limits the per-uid level copies.
    pub fn user_slice(&self, uid: u32) -> PathBuf {
        self.root.join("user.slice").join(format!("user-{uid}.slice"))
    }

    /// `<leaf>/sd-tree-<id>` (tier 1), `leaf` as `/proc/<pid>/cgroup` prints it.
    pub fn leaf_tree_dir(&self, leaf: &str, tree_id: u64) -> PathBuf {
        let rel = leaf.trim_start_matches('/');
        let base = if rel.is_empty() {
            self.root.clone()
        } else {
            self.root.join(rel)
        };
        base.join(format!("sd-tree-{tree_id:016x}"))
    }

    /// The cgroup v2 path of a process (`0::<path>` in `/proc/<pid>/cgroup`).
    pub fn current_cgroup(&self, tgid: u32) -> io::Result<String> {
        let content = fs::read_to_string(self.proc_root.join(tgid.to_string()).join("cgroup"))?;
        parse_proc_cgroup(&content).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no cgroup v2 line"))
    }

    /// The start time of a process in clock ticks (`/proc/<pid>/stat` field 22).
    pub fn start_ticks(&self, tgid: u32) -> Option<u64> {
        let stat = fs::read_to_string(self.proc_root.join(tgid.to_string()).join("stat")).ok()?;
        parse_stat_start_ticks(&stat)
    }
}

/// Field 22 (start time in clock ticks) of a `/proc/<pid>/stat` line.
pub fn parse_stat_start_ticks(stat: &str) -> Option<u64> {
    let after = stat.rsplit_once(')')?.1;
    // Field 3 (state) is the first after the command; field 22 is 19 further.
    after.split_whitespace().nth(19)?.parse().ok()
}

/// Whether the kernel's `start_boottime` (ns) is the start time `/proc`
/// prints in ticks: the kernel derives the ticks by exact division, so equal
/// quotients identify the same process.
pub const fn start_matches(start_boottime_ns: u64, ticks: u64, ticks_per_sec: u64) -> bool {
    if ticks_per_sec == 0 {
        return false;
    }
    let ns_per_tick = 1_000_000_000 / ticks_per_sec;
    ns_per_tick != 0 && start_boottime_ns / ns_per_tick == ticks
}

/// Whether cgroup `cg` is `scope` or below it (both as `/proc/<pid>/cgroup` prints them).
pub fn cgroup_under(cg: &str, scope: &str) -> bool {
    let scope = scope.trim_end_matches('/');
    if scope.is_empty() {
        return true;
    }
    cg == scope || cg.strip_prefix(scope).is_some_and(|rest| rest.starts_with('/'))
}

/// One tree member to move: its tgid and, when known, the kernel's exact
/// start time, checked against `/proc` so a reused pid is never moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Member {
    /// The process.
    pub tgid: u32,
    /// `start_boottime` in nanoseconds, from the task iterator.
    pub start_boottime: Option<u64>,
}

impl Member {
    /// A member without a start time (moved without the reuse check).
    pub const fn pid(tgid: u32) -> Self {
        Self {
            tgid,
            start_boottime: None,
        }
    }
}

/// The unified-hierarchy path of a `/proc/<pid>/cgroup` file.
pub fn parse_proc_cgroup(content: &str) -> Option<String> {
    content
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(|p| p.trim().to_owned())
}

/// Where a tree was placed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    /// The tree's cgroup directory.
    pub path: PathBuf,
    /// Its cgroup id (the directory's inode number on cgroup v2), for `tree_state.cgroup_id`.
    pub cgroup_id: u64,
    /// Tier 1 only: the leaf placement failed and the tree went to the slice.
    pub fell_back: bool,
    /// Processes moved.
    pub moved: usize,
}

/// Places trees in their cgroups.
#[derive(Debug, Clone)]
pub struct TreePlacer {
    layout: CgroupLayout,
    mode: PlacementMode,
    /// Only processes in this cgroup or below are moved (test scope).
    scope: Option<String>,
    /// Clock ticks per second of `/proc/<pid>/stat`.
    ticks_per_sec: u64,
    /// Plain directories stand in for cgroupfs (unit tests only).
    fake: bool,
}

#[cfg(target_os = "linux")]
fn check_cgroup2(root: &Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt as _;
    let c = std::ffi::CString::new(root.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "cgroup root contains NUL"))?;
    let mut st = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: `c` is a valid NUL-terminated path and `st` points to writable memory of the right size.
    let rc = unsafe { libc::statfs(c.as_ptr(), st.as_mut_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: statfs returned 0, so it filled the struct.
    let st = unsafe { st.assume_init() };
    #[allow(clippy::useless_conversion)] // f_type is i64 on 64-bit glibc, u32 or i32 elsewhere
    let magic = i64::from(st.f_type);
    if magic == CGROUP2_SUPER_MAGIC {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("{} is not a cgroup v2 mount", root.display()),
        ))
    }
}

#[cfg(not(target_os = "linux"))]
fn check_cgroup2(_root: &Path) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "cgroup v2 needs Linux"))
}

#[cfg(target_os = "linux")]
fn clock_ticks() -> u64 {
    // SAFETY: sysconf takes an integer name and has no memory side effects.
    let t = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    u64::try_from(t).unwrap_or(100)
}

#[cfg(not(target_os = "linux"))]
const fn clock_ticks() -> u64 {
    100
}

impl TreePlacer {
    /// A placer for `mode` over `layout`, whose root must be a cgroup v2
    /// mount. It never creates `cgroup.procs` or a limit file itself.
    pub fn new(layout: CgroupLayout, mode: PlacementMode) -> io::Result<Self> {
        check_cgroup2(layout.root())?;
        Ok(Self {
            layout,
            mode,
            scope: None,
            ticks_per_sec: clock_ticks(),
            fake: false,
        })
    }

    /// A placer over plain directories, which creates the control files a
    /// cgroupfs directory would have. Compiled only into tests.
    #[cfg(any(test, feature = "test-hooks"))]
    pub const fn new_unchecked(layout: CgroupLayout, mode: PlacementMode) -> Self {
        Self {
            layout,
            mode,
            scope: None,
            ticks_per_sec: 100,
            fake: true,
        }
    }

    /// Moves only processes whose cgroup is `rel` or below it (the test
    /// scope, as `/proc/<pid>/cgroup` prints it).
    #[must_use]
    pub fn with_scope(mut self, rel: &str) -> Self {
        self.scope = Some(rel.to_owned());
        self
    }

    /// The layout.
    pub const fn layout(&self) -> &CgroupLayout {
        &self.layout
    }

    /// The mode.
    pub const fn mode(&self) -> PlacementMode {
        self.mode
    }

    /// Places tree `tree_id` of `uid`, whose root is `root_tgid`, moving
    /// `members` (the root first; members that exited, whose start time does
    /// not match, or that are outside the scope are skipped).
    pub fn place(&self, tree_id: u64, uid: u32, root_tgid: u32, members: &[Member]) -> io::Result<Placement> {
        let ordered: Vec<u32> = order_members(root_tgid, members)
            .into_iter()
            .filter(|m| self.may_move(m))
            .map(|m| m.tgid)
            .collect();
        if self.scope.is_some() && !ordered.contains(&root_tgid) && ordered.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "no tree member inside the placement scope",
            ));
        }
        if self.mode == PlacementMode::Leaf {
            match self.place_leaf(tree_id, root_tgid, &ordered) {
                Ok(p) => return Ok(p),
                Err(e) => {
                    tracing::warn!(tree_id, error = %e, "leaf cgroup placement failed; using the sd slice");
                }
            }
            let mut p = self.place_slice(tree_id, uid, &ordered)?;
            p.fell_back = true;
            return Ok(p);
        }
        self.place_slice(tree_id, uid, &ordered)
    }

    /// The scope and start-time checks of one member.
    fn may_move(&self, m: &Member) -> bool {
        if let Some(scope) = &self.scope {
            match self.layout.current_cgroup(m.tgid) {
                Ok(cg) if cgroup_under(&cg, scope) => {}
                _ => {
                    tracing::debug!(tgid = m.tgid, "process outside the placement scope is not moved");
                    return false;
                }
            }
        }
        if let Some(start) = m.start_boottime {
            let Some(ticks) = self.layout.start_ticks(m.tgid) else {
                return false; // exited
            };
            if !start_matches(start, ticks, self.ticks_per_sec) {
                tracing::debug!(tgid = m.tgid, "pid reused; not moved");
                return false;
            }
        }
        true
    }

    fn place_leaf(&self, tree_id: u64, root_tgid: u32, members: &[u32]) -> io::Result<Placement> {
        let leaf_pid = members.first().copied().unwrap_or(root_tgid);
        let leaf = self.layout.current_cgroup(leaf_pid)?;
        if let Some(scope) = &self.scope
            && !cgroup_under(&leaf, scope)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "leaf outside the scope",
            ));
        }
        // Already placed (a later sweep): keep the existing directory.
        let dir = if leaf_is_tree_dir(&leaf, tree_id) {
            self.layout.root().join(leaf.trim_start_matches('/'))
        } else {
            self.layout.leaf_tree_dir(&leaf, tree_id)
        };
        mkdir_existing_ok(&dir)?;
        match move_members(&dir, members, self.fake) {
            Ok(moved) => Ok(Placement {
                cgroup_id: cgroup_id(&dir)?,
                path: dir,
                fell_back: false,
                moved,
            }),
            Err(e) => {
                let _ = fs::remove_dir(&dir);
                Err(e)
            }
        }
    }

    fn place_slice(&self, tree_id: u64, uid: u32, members: &[u32]) -> io::Result<Placement> {
        self.ensure_user_level(uid)?;
        let dir = self.layout.slice_tree_dir(uid, tree_id);
        mkdir_existing_ok(&dir)?;
        let moved = move_members(&dir, members, self.fake)?;
        Ok(Placement {
            cgroup_id: cgroup_id(&dir)?,
            path: dir,
            fell_back: false,
            moved,
        })
    }

    /// Creates `prx-sd.slice/trees/u<uid>` with the user slice's limits.
    /// Enabling controllers and copying limits is best effort: a failure is
    /// logged and the tree is still placed.
    pub fn ensure_user_level(&self, uid: u32) -> io::Result<PathBuf> {
        let slice = self.layout.slice_dir();
        let trees = self.layout.trees_dir();
        let user = self.layout.user_dir(uid);
        mkdir_existing_ok(&slice)?;
        mkdir_existing_ok(&trees)?;
        let fresh = !user.exists();
        mkdir_existing_ok(&user)?;
        for level in [self.layout.slice_base(), slice.as_path(), trees.as_path()] {
            if let Err(e) = enable_controllers(level) {
                tracing::warn!(level = %level.display(), error = %e, "cannot enable cgroup controllers");
            }
        }
        if (fresh || !limits_copied(&self.layout.user_slice(uid), &user))
            && let Err(e) = copy_limits(&self.layout.user_slice(uid), &user, self.fake)
        {
            tracing::warn!(uid, error = %e, "cannot copy the user slice limits");
        }
        Ok(user)
    }

    /// Removes a tree's cgroup after the tree ended. A directory that is
    /// already gone is not an error; one that still has members is left.
    pub fn remove(&self, path: &Path) -> io::Result<()> {
        match fs::remove_dir(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }
}

// ── The tree stop: freeze, membership, kill (design 3.7 steps 2 and 3) ──────

/// The two keys of a cgroup's `cgroup.events` that the stop reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CgroupEvents {
    /// `populated 1`: the cgroup or a descendant has a live process.
    pub populated: bool,
    /// `frozen 1`: every task of the cgroup is frozen (cgroup v2 freezer, 5.2).
    pub frozen: bool,
}

/// Parses a `cgroup.events` file (`key value` lines).
pub fn parse_cgroup_events(content: &str) -> CgroupEvents {
    let mut ev = CgroupEvents::default();
    for line in content.lines() {
        let mut it = line.split_whitespace();
        let (Some(key), Some(value)) = (it.next(), it.next()) else {
            continue;
        };
        let on = value == "1";
        match key {
            "populated" => ev.populated = on,
            "frozen" => ev.frozen = on,
            _ => {}
        }
    }
    ev
}

/// Parses a `cgroup.procs` file: one pid per line.
pub fn parse_cgroup_procs(content: &str) -> Vec<u32> {
    content.lines().filter_map(|l| l.trim().parse().ok()).collect()
}

/// Writes `value` to an existing control file of `dir`; a missing file is
/// `Unsupported` (no cgroup v2 freezer, a kernel before 5.14 for
/// `cgroup.kill`). A control file is never created.
fn write_control(dir: &Path, file: &str, value: &str) -> io::Result<()> {
    let path = dir.join(file);
    let mut f = match fs::OpenOptions::new().write(true).open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("{} is missing", path.display()),
            ));
        }
        Err(e) => return Err(e),
    };
    f.write_all(value.as_bytes())
}

/// Freezes the cgroup `dir` (`cgroup.freeze` = 1).
///
/// Every task in it and in its descendants stops at its next return to user
/// space, and tasks forked into it later are born frozen (a late fork stays
/// inside the freeze).
pub fn freeze(dir: &Path) -> io::Result<()> {
    write_control(dir, "cgroup.freeze", "1")
}

/// Thaws the cgroup `dir` (`cgroup.freeze` = 0).
pub fn thaw(dir: &Path) -> io::Result<()> {
    write_control(dir, "cgroup.freeze", "0")
}

/// The `cgroup.events` of `dir`.
pub fn events(dir: &Path) -> io::Result<CgroupEvents> {
    Ok(parse_cgroup_events(&fs::read_to_string(dir.join("cgroup.events"))?))
}

/// The processes (thread-group ids) in `dir` itself (`cgroup.procs`).
pub fn procs(dir: &Path) -> io::Result<Vec<u32>> {
    Ok(parse_cgroup_procs(&fs::read_to_string(dir.join("cgroup.procs"))?))
}

/// Child cgroups below this depth are not walked; the kernel's own limit
/// (`cgroup.max.depth`) is far lower in practice for a tree cgroup.
const MAX_WALK_DEPTH: usize = 32;

/// The processes in `dir` and in every cgroup below it: the processes that
/// `cgroup.freeze` and `cgroup.kill` on `dir` act on.
///
/// A descendant that vanished during the walk is skipped; one that cannot
/// be read is an error (the caller cannot then know that it holds no
/// foreign process). A descendant below [`MAX_WALK_DEPTH`] is an error too.
pub fn procs_below(dir: &Path) -> io::Result<Vec<u32>> {
    let mut out = procs(dir)?;
    let mut stack = vec![(dir.to_path_buf(), 0usize)];
    while let Some((d, depth)) = stack.pop() {
        let rd = match fs::read_dir(&d) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        for e in rd {
            let e = e?;
            if !e.file_type()?.is_dir() {
                continue;
            }
            if depth >= MAX_WALK_DEPTH {
                return Err(io::Error::other(format!("cgroup below {} too deep", dir.display())));
            }
            let child = e.path();
            match procs(&child) {
                Ok(p) => out.extend(p),
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err),
            }
            stack.push((child, depth.saturating_add(1)));
        }
    }
    Ok(out)
}

/// Kills every process in `dir` and its descendants (`cgroup.kill` = 1, Linux 5.14).
///
/// The kernel sends `SIGKILL` without `check_kill_permission` (claim
/// KC-11), and processes forked into the cgroup while the kill runs are
/// killed too.
pub fn kill(dir: &Path) -> io::Result<()> {
    write_control(dir, "cgroup.kill", "1")
}

/// The cgroup directory of process `tgid` when its cgroup id is
/// `cgroup_id` (the directory's inode number on cgroup v2, which is what
/// the task iterator reports and [`Placement::cgroup_id`] records).
pub fn dir_of_member(layout: &CgroupLayout, tgid: u32, cgroup_id: u64) -> Option<PathBuf> {
    let rel = layout.current_cgroup(tgid).ok()?;
    let dir = layout.root().join(rel.trim_start_matches('/'));
    (fs::metadata(&dir).ok()?.ino() == cgroup_id).then_some(dir)
}

/// The root first (with its start time when a member carries it), then every
/// other member once.
fn order_members(root: u32, members: &[Member]) -> Vec<Member> {
    let mut out = Vec::with_capacity(members.len().saturating_add(1));
    out.push(
        members
            .iter()
            .find(|m| m.tgid == root)
            .copied()
            .unwrap_or_else(|| Member::pid(root)),
    );
    for m in members {
        if !out.iter().any(|o| o.tgid == m.tgid) {
            out.push(*m);
        }
    }
    out
}

fn leaf_is_tree_dir(leaf: &str, tree_id: u64) -> bool {
    leaf.rsplit('/')
        .next()
        .is_some_and(|last| last == format!("sd-tree-{tree_id:016x}"))
}

fn mkdir_existing_ok(dir: &Path) -> io::Result<()> {
    match fs::create_dir(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e),
    }
}

fn cgroup_id(dir: &Path) -> io::Result<u64> {
    Ok(fs::metadata(dir)?.ino())
}

/// Writes each pid to `dir/cgroup.procs` (one write per pid, as cgroupfs
/// requires). A member that exited (`ESRCH`) is skipped; the root must move
/// unless it has exited too. Only a `fake` placer creates the file.
fn move_members(dir: &Path, members: &[u32], fake: bool) -> io::Result<usize> {
    let procs = dir.join("cgroup.procs");
    let mut moved = 0usize;
    for &pid in members {
        let mut f = fs::OpenOptions::new().append(true).create(fake).open(&procs)?;
        match f.write_all(format!("{pid}\n").as_bytes()) {
            Ok(()) => moved = moved.saturating_add(1),
            Err(e) if e.raw_os_error() == Some(ESRCH) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(moved)
}

fn is_cgroupfs(dir: &Path) -> bool {
    dir.join("cgroup.controllers").exists()
}

fn enable_controllers(level: &Path) -> io::Result<()> {
    let available = match fs::read_to_string(level.join("cgroup.controllers")) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let enabled = fs::read_to_string(level.join("cgroup.subtree_control")).unwrap_or_default();
    for c in CONTROLLERS {
        let has = |s: &str| s.split_whitespace().any(|w| w == c);
        if has(&available) && !has(&enabled) {
            fs::OpenOptions::new()
                .write(true)
                .open(level.join("cgroup.subtree_control"))?
                .write_all(format!("+{c}").as_bytes())?;
        }
    }
    Ok(())
}

fn limits_copied(from: &Path, to: &Path) -> bool {
    COPIED_LIMITS.iter().all(|l| {
        match (fs::read_to_string(from.join(l)), fs::read_to_string(to.join(l))) {
            (Ok(a), Ok(b)) => a.trim() == b.trim(),
            (Err(_), _) => true, // nothing to copy
            (Ok(_), Err(_)) => false,
        }
    })
}

fn copy_limits(from: &Path, to: &Path, fake: bool) -> io::Result<()> {
    for l in COPIED_LIMITS {
        let value = match fs::read_to_string(from.join(l)) {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let target = to.join(l);
        let mut f = if !fake || is_cgroupfs(to) {
            fs::OpenOptions::new().write(true).open(&target)?
        } else {
            fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&target)?
        };
        f.write_all(value.trim().as_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn fixture() -> (tempfile::TempDir, CgroupLayout) {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("cg");
        let proc_root = tmp.path().join("proc");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&proc_root).unwrap();
        (tmp, CgroupLayout::new(root, proc_root))
    }

    fn set_proc_cgroup(layout: &CgroupLayout, pid: u32, path: &str) {
        let d = layout.proc_root.join(pid.to_string());
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("cgroup"), format!("0::{path}\n")).unwrap();
    }

    fn procs(dir: &Path) -> Vec<String> {
        fs::read_to_string(dir.join("cgroup.procs"))
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn slice_paths_follow_design() {
        let l = CgroupLayout::new("/sys/fs/cgroup", "/proc");
        assert_eq!(
            l.slice_tree_dir(1000, 0xab),
            PathBuf::from("/sys/fs/cgroup/prx-sd.slice/trees/u1000/t00000000000000ab")
        );
        assert_eq!(
            l.leaf_tree_dir("/user.slice/user-1000.slice/session-2.scope", 1),
            PathBuf::from("/sys/fs/cgroup/user.slice/user-1000.slice/session-2.scope/sd-tree-0000000000000001")
        );
        assert_eq!(
            l.leaf_tree_dir("/", 1),
            PathBuf::from("/sys/fs/cgroup/sd-tree-0000000000000001")
        );
        assert_eq!(parse_proc_cgroup("12:pids:/x\n0::/a/b\n"), Some("/a/b".to_owned()));
        assert_eq!(parse_proc_cgroup("12:pids:/x\n"), None);
    }

    #[test]
    fn untrusted_exec_lands_in_untrusted_cgroup_slice_mode() {
        let (_t, layout) = fixture();
        let placer = TreePlacer::new_unchecked(layout.clone(), PlacementMode::Slice);
        let p = placer
            .place(7, 1000, 42, &[Member::pid(43), Member::pid(42), Member::pid(44)])
            .unwrap();
        assert_eq!(p.path, layout.slice_tree_dir(1000, 7));
        assert!(!p.fell_back);
        assert_eq!(
            procs(&p.path),
            vec!["42", "43", "44"],
            "root first, every member moved once"
        );
        assert_ne!(p.cgroup_id, 0);
    }

    #[test]
    fn cgroup_placement_inside_leaf_and_fallback() {
        let (_t, layout) = fixture();
        fs::create_dir_all(layout.root().join("user.slice/user-1000.slice/session-1.scope")).unwrap();
        set_proc_cgroup(&layout, 42, "/user.slice/user-1000.slice/session-1.scope");
        let placer = TreePlacer::new_unchecked(layout.clone(), PlacementMode::Leaf);
        let p = placer.place(9, 1000, 42, &[]).unwrap();
        assert_eq!(
            p.path,
            layout.leaf_tree_dir("/user.slice/user-1000.slice/session-1.scope", 9)
        );
        assert!(!p.fell_back);

        // The root process's cgroup is unknown: the tree goes to the slice.
        let p = placer.place(10, 1000, 77, &[]).unwrap();
        assert!(p.fell_back);
        assert_eq!(p.path, layout.slice_tree_dir(1000, 10));

        // A second sweep after the process moved into its tree dir keeps it there.
        set_proc_cgroup(
            &layout,
            42,
            "/user.slice/user-1000.slice/session-1.scope/sd-tree-0000000000000009",
        );
        let again = placer.place(9, 1000, 42, &[]).unwrap();
        assert_eq!(
            again.path,
            layout.leaf_tree_dir("/user.slice/user-1000.slice/session-1.scope", 9)
        );
    }

    #[test]
    fn tree_cgroup_inherits_user_pids_max() {
        let (_t, layout) = fixture();
        let us = layout.user_slice(1000);
        fs::create_dir_all(&us).unwrap();
        fs::write(us.join("pids.max"), "1234\n").unwrap();
        fs::write(us.join("memory.max"), "max\n").unwrap();
        let placer = TreePlacer::new_unchecked(layout.clone(), PlacementMode::Slice);
        placer.place(1, 1000, 5, &[]).unwrap();
        let u = layout.user_dir(1000);
        assert_eq!(fs::read_to_string(u.join("pids.max")).unwrap().trim(), "1234");
        assert_eq!(fs::read_to_string(u.join("memory.max")).unwrap().trim(), "max");

        // A changed user limit is copied again at the next placement.
        fs::write(us.join("pids.max"), "99\n").unwrap();
        placer.place(2, 1000, 6, &[]).unwrap();
        assert_eq!(fs::read_to_string(u.join("pids.max")).unwrap().trim(), "99");
    }

    #[test]
    fn production_placer_refuses_plain_directory() {
        let (_t, layout) = fixture();
        assert!(TreePlacer::new(layout, PlacementMode::Slice).is_err());
    }

    #[test]
    fn scope_filter_moves_only_processes_inside() {
        let (_t, layout) = fixture();
        set_proc_cgroup(&layout, 42, "/test/runner");
        set_proc_cgroup(&layout, 43, "/user.slice/user-1000.slice");
        set_proc_cgroup(&layout, 44, "/testing");
        let layout = layout.with_slice_base("/test");
        fs::create_dir_all(layout.root().join("test")).unwrap();
        let placer = TreePlacer::new_unchecked(layout.clone(), PlacementMode::Slice).with_scope("/test");
        let p = placer
            .place(3, 0, 42, &[Member::pid(42), Member::pid(43), Member::pid(44)])
            .unwrap();
        assert!(p.path.starts_with(layout.root().join("test/prx-sd.slice")));
        assert_eq!(procs(&p.path), vec!["42"], "only the process inside the scope moves");
        // Nothing inside the scope: refused.
        assert!(placer.place(4, 0, 43, &[Member::pid(43)]).is_err());
        assert!(cgroup_under("/a/b", "/a") && cgroup_under("/a", "/a") && !cgroup_under("/ab", "/a"));
    }

    #[test]
    fn member_with_reused_pid_not_moved() {
        let (_t, layout) = fixture();
        let d = layout.proc_root.join("50");
        fs::create_dir_all(&d).unwrap();
        // Field 22 = 500 ticks = 5 s at 100 Hz.
        let stat = format!("50 (sh) S {}500 0 0", "1 ".repeat(18));
        fs::write(d.join("stat"), stat).unwrap();
        assert_eq!(layout.start_ticks(50), Some(500));
        let placer = TreePlacer::new_unchecked(layout, PlacementMode::Slice);
        let same = Member {
            tgid: 50,
            start_boottime: Some(5_000_000_000),
        };
        let reused = Member {
            tgid: 50,
            start_boottime: Some(6_000_000_000),
        };
        let p = placer.place(5, 0, 50, &[reused]).unwrap();
        assert_eq!(p.moved, 0, "a reused pid is never moved");
        let p = placer.place(6, 0, 50, &[same]).unwrap();
        assert_eq!(procs(&p.path), vec!["50"]);
        assert!(start_matches(5_000_000_000, 500, 100));
        assert!(!start_matches(5_000_000_000, 500, 0));
    }

    #[test]
    fn events_and_procs_parse() {
        assert_eq!(
            parse_cgroup_events("populated 1\nfrozen 0\n"),
            CgroupEvents {
                populated: true,
                frozen: false
            }
        );
        assert_eq!(
            parse_cgroup_events("frozen 1\npopulated 0\nbogus\n"),
            CgroupEvents {
                populated: false,
                frozen: true
            }
        );
        assert_eq!(parse_cgroup_events(""), CgroupEvents::default());
        assert_eq!(parse_cgroup_procs("12\n 13 \n\nx\n14\n"), vec![12, 13, 14]);
    }

    #[test]
    fn freeze_thaw_and_kill_write_existing_control_files_only() {
        let (_t, layout) = fixture();
        let dir = layout.slice_tree_dir(1000, 5);
        fs::create_dir_all(&dir).unwrap();
        // No control files: nothing is created, the operation is unsupported.
        for r in [freeze(&dir), thaw(&dir), kill(&dir)] {
            assert_eq!(r.unwrap_err().kind(), io::ErrorKind::Unsupported);
        }
        assert!(!dir.join("cgroup.freeze").exists() && !dir.join("cgroup.kill").exists());

        fs::write(dir.join("cgroup.freeze"), "").unwrap();
        fs::write(dir.join("cgroup.kill"), "").unwrap();
        freeze(&dir).unwrap();
        assert_eq!(fs::read_to_string(dir.join("cgroup.freeze")).unwrap(), "1");
        kill(&dir).unwrap();
        assert_eq!(fs::read_to_string(dir.join("cgroup.kill")).unwrap(), "1");
        fs::write(dir.join("cgroup.events"), "populated 1\nfrozen 1\n").unwrap();
        assert!(events(&dir).unwrap().frozen);
        fs::write(dir.join("cgroup.procs"), "7\n8\n").unwrap();
        assert_eq!(super::procs(&dir).unwrap(), vec![7, 8]);
    }

    #[test]
    fn procs_below_walks_every_child_cgroup() {
        let (_t, layout) = fixture();
        let dir = layout.slice_tree_dir(1000, 6);
        let child = dir.join("made-by-root");
        let grandchild = child.join("deeper");
        fs::create_dir_all(&grandchild).unwrap();
        fs::write(dir.join("cgroup.procs"), "10\n").unwrap();
        fs::write(child.join("cgroup.procs"), "").unwrap();
        fs::write(grandchild.join("cgroup.procs"), "99\n").unwrap();
        let mut all = procs_below(&dir).unwrap();
        all.sort_unstable();
        assert_eq!(all, vec![10, 99], "a process in a grandchild cgroup is seen");
        // A child cgroup without a readable cgroup.procs that still exists:
        // treated as vanished only when it is gone.
        fs::remove_file(grandchild.join("cgroup.procs")).unwrap();
        assert_eq!(procs_below(&dir).unwrap(), vec![10]);
    }

    #[test]
    fn member_dir_found_by_cgroup_id() {
        let (_t, layout) = fixture();
        let rel = "/prx-sd.slice/trees/u1000/t0000000000000005";
        let dir = layout.root().join(rel.trim_start_matches('/'));
        fs::create_dir_all(&dir).unwrap();
        set_proc_cgroup(&layout, 42, rel);
        let id = fs::metadata(&dir).unwrap().ino();
        assert_eq!(dir_of_member(&layout, 42, id), Some(dir));
        assert_eq!(dir_of_member(&layout, 42, id.wrapping_add(1)), None, "another cgroup");
        assert_eq!(dir_of_member(&layout, 43, id), None, "no such process");
    }

    #[test]
    fn remove_tolerates_missing_dir() {
        let (_t, layout) = fixture();
        let placer = TreePlacer::new_unchecked(layout.clone(), PlacementMode::Slice);
        assert!(placer.remove(&layout.slice_tree_dir(0, 1)).is_ok());
    }
}
