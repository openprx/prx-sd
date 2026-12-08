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
//! The placer works on any directory tree, which is how its unit tests run
//! without cgroupfs.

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
}

impl CgroupLayout {
    /// The layout under `root`, reading process cgroups from `proc_root`
    /// (normally `/sys/fs/cgroup` and `/proc`).
    pub fn new(root: impl Into<PathBuf>, proc_root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            proc_root: proc_root.into(),
        }
    }

    /// The system layout.
    pub fn system() -> Self {
        Self::new(DEFAULT_CGROUP_ROOT, "/proc")
    }

    /// The cgroup v2 root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `prx-sd.slice`.
    pub fn slice_dir(&self) -> PathBuf {
        self.root.join(SLICE_NAME)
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
}

impl TreePlacer {
    /// A placer for `mode` over `layout`.
    pub const fn new(layout: CgroupLayout, mode: PlacementMode) -> Self {
        Self { layout, mode }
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
    /// `members` (the root first; members that exited are skipped).
    pub fn place(&self, tree_id: u64, uid: u32, root_tgid: u32, members: &[u32]) -> io::Result<Placement> {
        let ordered = order_members(root_tgid, members);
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

    fn place_leaf(&self, tree_id: u64, root_tgid: u32, members: &[u32]) -> io::Result<Placement> {
        let leaf = self.layout.current_cgroup(root_tgid)?;
        // Already placed (a later sweep): keep the existing directory.
        let dir = if leaf_is_tree_dir(&leaf, tree_id) {
            self.layout.root().join(leaf.trim_start_matches('/'))
        } else {
            self.layout.leaf_tree_dir(&leaf, tree_id)
        };
        mkdir_existing_ok(&dir)?;
        match move_members(&dir, members) {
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
        let moved = move_members(&dir, members)?;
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
        for level in [self.layout.root(), slice.as_path(), trees.as_path()] {
            if let Err(e) = enable_controllers(level) {
                tracing::warn!(level = %level.display(), error = %e, "cannot enable cgroup controllers");
            }
        }
        if fresh || !limits_copied(&self.layout.user_slice(uid), &user) {
            if let Err(e) = copy_limits(&self.layout.user_slice(uid), &user) {
                tracing::warn!(uid, error = %e, "cannot copy the user slice limits");
            }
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

fn order_members(root: u32, members: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(members.len().saturating_add(1));
    out.push(root);
    for &m in members {
        if m != root && !out.contains(&m) {
            out.push(m);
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
/// unless it has exited too.
fn move_members(dir: &Path, members: &[u32]) -> io::Result<usize> {
    let procs = dir.join("cgroup.procs");
    let mut moved = 0usize;
    for &pid in members {
        let mut f = fs::OpenOptions::new()
            .append(true)
            .create(false)
            .open(&procs)
            .or_else(|e| {
                // A plain directory (tests) has no cgroup.procs until the first write.
                if e.kind() == io::ErrorKind::NotFound && !is_cgroupfs(dir) {
                    fs::OpenOptions::new().append(true).create(true).open(&procs)
                } else {
                    Err(e)
                }
            })?;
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

fn copy_limits(from: &Path, to: &Path) -> io::Result<()> {
    for l in COPIED_LIMITS {
        let value = match fs::read_to_string(from.join(l)) {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let target = to.join(l);
        let mut f = if is_cgroupfs(to) {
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
        let placer = TreePlacer::new(layout.clone(), PlacementMode::Slice);
        let p = placer.place(7, 1000, 42, &[43, 42, 44]).unwrap();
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
        let placer = TreePlacer::new(layout.clone(), PlacementMode::Leaf);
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
        let placer = TreePlacer::new(layout.clone(), PlacementMode::Slice);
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
    fn remove_tolerates_missing_dir() {
        let (_t, layout) = fixture();
        let placer = TreePlacer::new(layout.clone(), PlacementMode::Slice);
        assert!(placer.remove(&layout.slice_tree_dir(0, 1)).is_ok());
    }
}
