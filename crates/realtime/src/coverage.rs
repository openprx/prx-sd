//! Cross-mount coverage of the fanotify monitor (P010 L0 2.2, batch L2-M).
//!
//! The monitor marks every file system mounted at or below each configured
//! root, read from `/proc/self/mountinfo`: one filesystem mark per distinct
//! superblock (one mark per mount on kernels without `FAN_MARK_FILESYSTEM`),
//! minus a skip list. A control thread keeps the set current as mounts come
//! and go; this module holds the parts of that work that need no kernel:
//!
//! - [`parse_mountinfo`]: the mount table, with its octal escapes, optional
//!   fields and separator;
//! - [`fs_policy`] and [`plan`]: the skip list, FUSE (excluded by rule, as is
//!   everything mounted below a FUSE mount, by mount tree or by path), network
//!   file systems (only with `realtime.network_fs = true`), mount points
//!   hidden by a later mount (never opened), and which file systems are in
//!   scope, deduplicated by superblock;
//! - [`MarkState::refresh`]: the diff against what is already marked, which
//!   marks every in-scope file system again (a device number or mount id can
//!   be reused), retries failed ones and forgets removed ones;
//! - [`ScopeMap`]: the event filter, because a filesystem mark reports the
//!   whole superblock. It is keyed by mount id and checked against the
//!   device, so a file under a root that is reached through a bind mount
//!   elsewhere is still in scope, and a reused mount id is not trusted;
//! - [`CoverageRecord`]: the lists marked, skipped, excluded (each with its
//!   rule) and failed, written to [`COVERAGE_FILE`] for `sd status --verbose`.
//!
//! The module compiles on every platform so that `sd status` can read the
//! record and the logic is tested everywhere; only the Linux monitor marks.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Where the root service writes its coverage record (root, 0644, replaced
/// by rename).
pub const COVERAGE_FILE: &str = "/run/prx-sd/coverage.json";

/// Version of the record format.
pub const COVERAGE_VERSION: u32 = 1;

/// Most bytes of a coverage record a reader accepts.
pub const MAX_COVERAGE_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// How often the control thread writes its heartbeat into the record.
pub const HEARTBEAT_INTERVAL_SECS: i64 = 10;

/// A record whose heartbeat is older than this is out of date: the control
/// thread that keeps it has stopped or hangs.
pub const HEARTBEAT_STALE_SECS: i64 = 30;

/// File system types that hold no regular executables, or are not file
/// systems (L0 2.2 skip list). `nsfs` is not in the design's list: the
/// kernel refuses filesystem and mount marks on it (a kernel-internal
/// pseudo file system that `ip netns` and container runtimes bind-mount), so
/// without it every such mount would show as a coverage gap.
const SKIP_LIST: &[&str] = &[
    "proc",
    "sysfs",
    "devtmpfs",
    "devpts",
    "cgroup",
    "cgroup2",
    "bpf",
    "tracefs",
    "debugfs",
    "securityfs",
    "pstore",
    "configfs",
    "mqueue",
    "hugetlbfs",
    "autofs",
    "binfmt_misc",
    "efivarfs",
    "fusectl",
    "nsfs",
];

/// Network file systems, skipped unless `realtime.network_fs = true`.
const NETWORK_FS: &[&str] = &["nfs", "nfs4", "cifs", "smb3", "ceph", "glusterfs", "9p", "afs"];

// ── mountinfo ──────────────────────────────────────────────────────────────

/// One line of `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    /// Field 1: the mount's unique id.
    pub mount_id: u32,
    /// Field 2: the parent mount's id.
    pub parent_id: u32,
    /// Field 3: the superblock's device number (`st_dev` of the superblock,
    /// which several mounts share: bind mounts, btrfs subvolumes).
    pub major: u32,
    pub minor: u32,
    /// Field 4, unescaped: the directory of the file system that is mounted
    /// (`/` for a whole file system, a subdirectory for a bind mount or a
    /// btrfs subvolume).
    pub root: Vec<u8>,
    /// Field 5, unescaped: the mount point in this process's root.
    pub mount_point: Vec<u8>,
    /// The file system type after the separator, with a FUSE subtype
    /// (`fuse.sshfs`).
    pub fs_type: String,
    /// The mount source after the type (`/dev/sda1`, `tmpfs`, `none`).
    pub source: String,
}

impl MountEntry {
    /// `major:minor`, as mountinfo writes it.
    pub fn device(&self) -> String {
        format!("{}:{}", self.major, self.minor)
    }

    /// The mount point as text, invalid UTF-8 replaced.
    pub fn mount_point_lossy(&self) -> String {
        String::from_utf8_lossy(&self.mount_point).into_owned()
    }
}

/// Undo mountinfo's escapes: `\ooo` (three octal digits) is one byte. The
/// kernel escapes space, tab, newline and backslash this way; a backslash
/// not followed by three octal digits is kept as it is.
pub fn unescape(field: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(field.len());
    let mut i = 0usize;
    while let Some(&b) = field.get(i) {
        if b == b'\\'
            && let Some(digits) = field.get(i + 1..i + 4)
            && digits.iter().all(|d| (b'0'..=b'7').contains(d))
        {
            let value = digits.iter().fold(0u32, |acc, d| acc * 8 + u32::from(d - b'0'));
            if let Ok(byte) = u8::try_from(value) {
                out.push(byte);
                i += 4;
                continue;
            }
        }
        out.push(b);
        i += 1;
    }
    out
}

fn parse_u32(field: &[u8]) -> Option<u32> {
    std::str::from_utf8(field).ok()?.parse().ok()
}

fn lossy(field: &[u8]) -> String {
    String::from_utf8_lossy(&unescape(field)).into_owned()
}

/// One mountinfo line; `None` when it does not have the fields of the format
/// (`proc(5)`): id, parent id, `major:minor`, root, mount point, options, zero
/// or more optional fields, `-`, type, source, super options.
pub fn parse_mountinfo_line(line: &[u8]) -> Option<MountEntry> {
    // Single spaces: an empty source gives an empty field, not a shift.
    let mut fields = line.split(|&b| b == b' ');
    let mount_id = parse_u32(fields.next()?)?;
    let parent_id = parse_u32(fields.next()?)?;
    let dev = fields.next()?;
    let colon = dev.iter().position(|&b| b == b':')?;
    let major = parse_u32(dev.get(..colon)?)?;
    let minor = parse_u32(dev.get(colon + 1..)?)?;
    let root = unescape(fields.next()?);
    let mount_point = unescape(fields.next()?);
    let _options = fields.next()?;
    // Optional fields (`shared:N`, `master:N`, ...) up to the separator.
    loop {
        if fields.next()? == b"-" {
            break;
        }
    }
    let fs_type = lossy(fields.next()?);
    let source = fields.next().map_or_default(lossy);
    if mount_point.first() != Some(&b'/') || root.first() != Some(&b'/') || fs_type.is_empty() {
        return None;
    }
    Some(MountEntry {
        mount_id,
        parent_id,
        major,
        minor,
        root,
        mount_point,
        fs_type,
        source,
    })
}

/// The mount table, in its order (later mounts on one point stack on top),
/// and the number of lines left out because they do not parse.
pub fn parse_mountinfo(text: &[u8]) -> (Vec<MountEntry>, usize) {
    let mut unparsed = 0usize;
    let entries = text
        .split(|&b| b == b'\n')
        .filter(|line| !line.is_empty())
        .filter_map(|line| {
            let entry = parse_mountinfo_line(line);
            if entry.is_none() {
                unparsed += 1;
            }
            entry
        })
        .collect();
    (entries, unparsed)
}

/// The `mnt_id:` of a `/proc/self/fdinfo/<fd>` text: the mount an open
/// descriptor is on.
pub fn parse_fdinfo_mnt_id(text: &str) -> Option<u32> {
    text.lines()
        .find_map(|line| line.strip_prefix("mnt_id:"))
        .and_then(|value| value.trim().parse().ok())
}

// ── scope ──────────────────────────────────────────────────────────────────

/// Whether `path` is `root` or below it, by whole components. Both are
/// absolute; `root` has no trailing slash unless it is `/`.
pub fn at_or_below(path: &[u8], root: &[u8]) -> bool {
    if root == b"/" {
        return path.first() == Some(&b'/');
    }
    path.strip_prefix(root)
        .is_some_and(|rest| rest.is_empty() || rest.first() == Some(&b'/'))
}

/// What is left of `path` below `root`: empty for `root` itself, else a
/// part that starts with `/`. `None` when `path` is not at or below `root`.
fn below<'a>(path: &'a [u8], root: &[u8]) -> Option<&'a [u8]> {
    if !at_or_below(path, root) {
        return None;
    }
    if root == b"/" {
        return Some(if path == b"/" { b"" } else { path });
    }
    path.get(root.len()..)
}

/// `base` (absolute) followed by `rest` (empty, or starting with `/`).
fn join(base: &[u8], rest: &[u8]) -> Vec<u8> {
    if rest.is_empty() {
        return base.to_vec();
    }
    if base == b"/" {
        return rest.to_vec();
    }
    [base, rest].concat()
}

/// The configured roots, canonical.
///
/// Also the path filter of events on kernels that cannot name an event's
/// mount ([`ScopeMap::wants`]): a filesystem mark reports every event of the
/// superblock, so an event whose path is outside every root is dropped (or,
/// for a permission event, allowed at once) without a scan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RootScope {
    roots: Vec<Vec<u8>>,
}

impl RootScope {
    /// The scope of `roots` (absolute paths): trailing slashes removed,
    /// duplicates and empty entries left out.
    pub fn new(roots: impl IntoIterator<Item = Vec<u8>>) -> Self {
        let mut out: Vec<Vec<u8>> = Vec::new();
        for mut root in roots {
            while root.len() > 1 && root.last() == Some(&b'/') {
                root.pop();
            }
            if !root.is_empty() && !out.contains(&root) {
                out.push(root);
            }
        }
        Self { roots: out }
    }

    /// The roots, in the order given.
    pub fn roots(&self) -> &[Vec<u8>] {
        &self.roots
    }

    /// Whether an event at `path` belongs to a root. The root `/` takes every
    /// path, whatever the kernel wrote for it.
    pub fn contains(&self, path: &[u8]) -> bool {
        self.roots.iter().any(|root| root == b"/" || at_or_below(path, root))
    }
}

/// Where the files of one mount stand against the roots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountScope {
    /// Every file of the mount is under a root, by some path.
    Inside,
    /// No file of the mount is under a root, by any path.
    Outside,
    /// Only the files at or below these paths (as this mount names them) are
    /// under a root.
    Within(Vec<Vec<u8>>),
}

/// The event filter, by mount id (Q1 of the L2-M security check).
///
/// The control thread builds it from the mount table and publishes it; the
/// reader asks the kernel for the mount of the event's file (`statx` with
/// `STATX_MNT_ID` on the event descriptor) and looks it up. The scope of a
/// mount is decided in file system terms: the roots are expressed as
/// directories of each superblock (through mountinfo field 4), so a file
/// under `/home` reached through a bind mount at `/app` is in scope. A mount
/// the table does not know (another mount namespace, a detached tree, a
/// mount newer than the table) is scanned.
///
/// A mount id is reused once its mount is gone, so the map also keeps each
/// mount's device and an event is scanned when the device of its file
/// differs from its entry's (L2-M security re-check N3): a mount that took a
/// stale entry's id is then treated as unknown.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScopeMap {
    mounts: BTreeMap<u32, MapEntry>,
}

/// One mount of a [`ScopeMap`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct MapEntry {
    scope: MountScope,
    /// `(major, minor)` of the mount's superblock (mountinfo field 3).
    device: (u32, u32),
}

/// What the kernel says about the mount of an event's file: `statx` on the
/// event descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventMount {
    /// `stx_mnt_id` with `STATX_MNT_ID` (Linux 5.8): the id mountinfo shows.
    pub id: u32,
    /// `(stx_dev_major, stx_dev_minor)`: the device of the file.
    pub device: (u32, u32),
}

impl ScopeMap {
    /// The map of `entries` for `scope`.
    pub fn build(entries: &[MountEntry], scope: &RootScope) -> Self {
        // For each superblock, its directories that are under a root.
        let mut inside: BTreeMap<(u32, u32), Vec<Vec<u8>>> = BTreeMap::new();
        for root in scope.roots() {
            if let Some((_, holder)) = holding_mount(entries, root)
                && let Some(rest) = below(root, &holder.mount_point)
            {
                inside
                    .entry((holder.major, holder.minor))
                    .or_default()
                    .push(join(&holder.root, rest));
            }
            for entry in entries.iter().filter(|e| at_or_below(&e.mount_point, root)) {
                inside
                    .entry((entry.major, entry.minor))
                    .or_default()
                    .push(entry.root.clone());
            }
        }
        let mut mounts = BTreeMap::new();
        for entry in entries {
            let dirs = inside.get(&(entry.major, entry.minor)).map_or(&[][..], Vec::as_slice);
            let scope = if dirs.iter().any(|dir| at_or_below(&entry.root, dir)) {
                MountScope::Inside
            } else {
                let within: Vec<Vec<u8>> = dirs
                    .iter()
                    .filter_map(|dir| below(dir, &entry.root))
                    .map(|rest| join(&entry.mount_point, rest))
                    .collect();
                if within.is_empty() {
                    MountScope::Outside
                } else {
                    MountScope::Within(within)
                }
            };
            mounts.insert(
                entry.mount_id,
                MapEntry {
                    scope,
                    device: (entry.major, entry.minor),
                },
            );
        }
        Self { mounts }
    }

    /// The scope of the mount `mount_id`, when the table knows it.
    pub fn get(&self, mount_id: u32) -> Option<&MountScope> {
        self.mounts.get(&mount_id).map(|entry| &entry.scope)
    }

    /// Whether an event is scanned. `mount`: the mount of the event's file,
    /// `None` when the kernel cannot say (before Linux 5.8); `path`: its
    /// path, `None` when it cannot be read.
    ///
    /// An unknown mount, a mount whose device is not the file's, an
    /// unreadable path and an unknown mount id are all scanned; an event is
    /// dropped only when its mount is known to hold nothing under a root, or
    /// its path is known to be outside the part of its mount that is.
    /// Without a mount id the roots filter the path.
    pub fn wants(&self, mount: Option<EventMount>, path: Option<&[u8]>, fallback: &RootScope) -> bool {
        let Some(mount) = mount else {
            return path.is_none_or(|p| fallback.contains(p));
        };
        let Some(entry) = self.mounts.get(&mount.id) else {
            return true;
        };
        if entry.device != mount.device {
            return true;
        }
        match &entry.scope {
            MountScope::Inside => true,
            MountScope::Outside => false,
            MountScope::Within(dirs) => path.is_none_or(|p| dirs.iter().any(|dir| at_or_below(p, dir))),
        }
    }
}

// ── policy ─────────────────────────────────────────────────────────────────

/// Why an in-scope file system is not marked: a type that holds no programs,
/// or one the configuration leaves out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipRule {
    /// On the skip list: no regular executables, or not a file system.
    SkipList,
    /// A network file system while `realtime.network_fs` is false.
    NetworkFs,
}

/// Why an in-scope file system that can hold programs is excluded by rule.
/// Neither a failure nor a coverage gap: the monitor does not try to mark
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExcludeRule {
    /// A FUSE file system (`fuse`, `fuseblk`, `fuse.*`): its daemon could
    /// stall the reader that answers every permission event.
    Fuse,
    /// Mounted below a FUSE mount, in the mount tree or by path (a FUSE
    /// mount on a directory above its mount point): marking it, and naming
    /// its events, would resolve paths through FUSE.
    UnderFuse,
}

impl ExcludeRule {
    /// The reason shown in the record and by `sd status --verbose`.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Fuse => "FUSE needs its own permission group (follow-up)",
            Self::UnderFuse => {
                "mounted below a FUSE mount, so its paths resolve through FUSE; FUSE needs its own permission \
                 group (follow-up)"
            }
        }
    }
}

/// What the monitor does with a file system of one type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsPolicy {
    Mark,
    Skip(SkipRule),
    Exclude(ExcludeRule),
}

/// `fuse`, `fuseblk`, or either with any subtype (`fuse.sshfs`,
/// `fuse.glusterfs`): the subtype is chosen by whoever mounts it.
fn is_fuse(fs_type: &str) -> bool {
    matches!(fs_type, "fuse" | "fuseblk") || fs_type.starts_with("fuse.") || fs_type.starts_with("fuseblk.")
}

/// The policy for `fs_type` (L0 2.2, L2-M security check M2 and F3): the skip
/// list; FUSE of any subtype excluded by rule; network file systems only
/// with `network_fs`; everything else marked.
pub fn fs_policy(fs_type: &str, network_fs: bool) -> FsPolicy {
    if SKIP_LIST.contains(&fs_type) {
        return FsPolicy::Skip(SkipRule::SkipList);
    }
    if is_fuse(fs_type) {
        return FsPolicy::Exclude(ExcludeRule::Fuse);
    }
    if NETWORK_FS.contains(&fs_type) && !network_fs {
        return FsPolicy::Skip(SkipRule::NetworkFs);
    }
    FsPolicy::Mark
}

/// Whether `entries[index]` hangs below a FUSE mount in the mount tree: its
/// parent mount is FUSE and it is mounted below that mount's top (not
/// stacked on it), or the parent's own mount point is.
fn under_fuse(entries: &[MountEntry], index: usize) -> bool {
    let mut current = entries.get(index);
    // At most one step per mount: a malformed table cannot loop.
    for _ in 0..entries.len() {
        let Some(child) = current else {
            return false;
        };
        // The root mount names itself (or a mount outside this namespace)
        // as its parent.
        if child.parent_id == child.mount_id {
            return false;
        }
        let Some(parent) = entries.iter().find(|e| e.mount_id == child.parent_id) else {
            return false;
        };
        if is_fuse(&parent.fs_type) && child.mount_point != parent.mount_point {
            return true;
        }
        current = Some(parent);
    }
    false
}

/// `/`, every directory above the absolute `path`, then `path` itself.
fn path_and_ancestors(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    let above = path
        .iter()
        .enumerate()
        .skip(1)
        .filter(|(_, byte)| **byte == b'/')
        .filter_map(move |(end, _)| path.get(..end));
    std::iter::once(&b"/"[..])
        .chain(above)
        .chain((path != b"/").then_some(path))
}

/// Whether `entries[index]` hangs below the mount `ancestor_id` in the mount
/// tree.
fn descends_from(entries: &[MountEntry], by_id: &BTreeMap<u32, usize>, index: usize, ancestor_id: u32) -> bool {
    let mut current = entries.get(index);
    // At most one step per mount: a malformed table cannot loop.
    for _ in 0..entries.len() {
        let Some(child) = current else {
            return false;
        };
        if child.parent_id == child.mount_id {
            return false;
        }
        if child.parent_id == ancestor_id {
            return true;
        }
        current = by_id.get(&child.parent_id).and_then(|&i| entries.get(i));
    }
    false
}

/// The mounts (indices) whose mount point is hidden by a later mount (L2-M
/// security re-check N1).
///
/// A mount is hidden when a mount later in the table sits on its mount point
/// or on a directory above it and is not one of its ancestors in the mount
/// tree: a lookup of the mount point then lands in the later mount. The
/// table lists mounts in the order they were attached. The monitor never
/// opens a hidden mount point.
fn hidden_mounts(entries: &[MountEntry]) -> BTreeSet<usize> {
    let mut by_point: BTreeMap<&[u8], Vec<usize>> = BTreeMap::new();
    let mut by_id = BTreeMap::new();
    for (i, entry) in entries.iter().enumerate() {
        by_point.entry(entry.mount_point.as_slice()).or_default().push(i);
        by_id.insert(entry.mount_id, i);
    }
    let covered_by = |i: usize, j: usize| {
        j > i
            && entries
                .get(j)
                .is_some_and(|over| !descends_from(entries, &by_id, i, over.mount_id))
    };
    entries
        .iter()
        .enumerate()
        .filter(|&(i, entry)| {
            path_and_ancestors(&entry.mount_point)
                .filter_map(|point| by_point.get(point))
                .flatten()
                .any(|&j| covered_by(i, j))
        })
        .map(|(i, _)| i)
        .collect()
}

/// Whether the mount point of `entry` lies strictly below one of
/// `fuse_points`, the mount points of the FUSE mounts that are not hidden:
/// its lookup then goes through FUSE, whatever the mount tree says (N1).
fn below_fuse_point(entry: &MountEntry, fuse_points: &[&[u8]]) -> bool {
    fuse_points
        .iter()
        .any(|point| *point != entry.mount_point.as_slice() && at_or_below(&entry.mount_point, point))
}

// ── plan ───────────────────────────────────────────────────────────────────

/// How marks are placed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarkMode {
    /// `FAN_MARK_FILESYSTEM`: one mark per superblock (Linux 4.20 and later).
    Filesystem,
    /// `FAN_MARK_MOUNT`: one mark per mount, on older kernels.
    Mount,
}

/// What one mark covers: a superblock, or one mount in [`MarkMode::Mount`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MarkKey {
    Superblock { major: u32, minor: u32 },
    Mount(u32),
}

impl MarkKey {
    /// The key of `entry` under `mode`.
    pub const fn of(entry: &MountEntry, mode: MarkMode) -> Self {
        match mode {
            MarkMode::Filesystem => Self::Superblock {
                major: entry.major,
                minor: entry.minor,
            },
            MarkMode::Mount => Self::Mount(entry.mount_id),
        }
    }
}

/// The file systems in scope of a mount table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    /// For each file system to mark, its in-scope mounts in table order; the
    /// first that can be marked through is used.
    pub wanted: BTreeMap<MarkKey, Vec<MountEntry>>,
    pub skipped: BTreeMap<MarkKey, (MountEntry, SkipRule)>,
    /// Excluded by rule, and not marked through another mount.
    pub excluded: BTreeMap<MarkKey, (MountEntry, ExcludeRule)>,
    /// The mount ids in `wanted` whose mount point is hidden by a later
    /// mount: never opened (N1).
    pub hidden: BTreeSet<u32>,
    /// For each root of the scope, in order, the key of the file system that
    /// holds it (`None` when no mount does).
    pub root_keys: Vec<Option<MarkKey>>,
}

/// The mount that holds `root`: the longest mount point at or above it, the
/// last in the table when several mounts share that point (the top of the
/// stack).
fn holding_mount<'a>(entries: &'a [MountEntry], root: &[u8]) -> Option<(usize, &'a MountEntry)> {
    entries
        .iter()
        .enumerate()
        .filter(|(_, e)| at_or_below(root, &e.mount_point))
        .max_by_key(|(i, e)| (e.mount_point.len(), *i))
}

/// The file systems to mark for `scope` (L0 2.2).
///
/// For each root: the file system that holds it and every file system
/// mounted at or below it, minus the skip list, FUSE and whatever is mounted
/// below a FUSE mount, and (without `network_fs`) network file systems.
/// Below FUSE means below it in the mount tree or, for a FUSE mount that is
/// not hidden, below its mount point (L2-M security re-check N1): a FUSE
/// mount stacked on a directory above a mount hides that mount's point.
/// Deduplicated by [`MarkKey`]: bind mounts of one superblock add nothing in
/// [`MarkMode::Filesystem`].
pub fn plan(entries: &[MountEntry], scope: &RootScope, network_fs: bool, mode: MarkMode) -> Plan {
    let mut selected = BTreeSet::new();
    let mut root_keys = Vec::with_capacity(scope.roots().len());
    for root in scope.roots() {
        let holding = holding_mount(entries, root);
        root_keys.push(holding.map(|(_, e)| MarkKey::of(e, mode)));
        if let Some((i, _)) = holding {
            selected.insert(i);
        }
        selected.extend(
            entries
                .iter()
                .enumerate()
                .filter(|(_, e)| at_or_below(&e.mount_point, root))
                .map(|(i, _)| i),
        );
    }
    let mut out = Plan {
        root_keys,
        ..Plan::default()
    };
    let hidden = hidden_mounts(entries);
    let fuse_points: Vec<&[u8]> = entries
        .iter()
        .enumerate()
        .filter(|(i, e)| is_fuse(&e.fs_type) && !hidden.contains(i))
        .map(|(_, e)| e.mount_point.as_slice())
        .collect();
    for (i, entry) in entries.iter().enumerate().filter(|(i, _)| selected.contains(i)) {
        let key = MarkKey::of(entry, mode);
        let policy = match fs_policy(&entry.fs_type, network_fs) {
            FsPolicy::Mark | FsPolicy::Skip(SkipRule::NetworkFs)
                if under_fuse(entries, i) || below_fuse_point(entry, &fuse_points) =>
            {
                FsPolicy::Exclude(ExcludeRule::UnderFuse)
            }
            policy => policy,
        };
        if policy == FsPolicy::Mark && hidden.contains(&i) {
            out.hidden.insert(entry.mount_id);
        }
        match policy {
            FsPolicy::Skip(rule) => {
                out.skipped.entry(key).or_insert_with(|| (entry.clone(), rule));
            }
            FsPolicy::Exclude(rule) => {
                out.excluded.entry(key).or_insert_with(|| (entry.clone(), rule));
            }
            FsPolicy::Mark => out.wanted.entry(key).or_default().push(entry.clone()),
        }
    }
    // A superblock marked through another of its mounts is covered there.
    out.excluded.retain(|key, _| !out.wanted.contains_key(key));
    out
}

// ── marking state ──────────────────────────────────────────────────────────

/// Why a mount point is not marked through: another mount sits on it or
/// above it.
pub const COVERED_MOUNT_POINT: &str = "the mount point is covered by a later mount";

/// Places one mark through a mount point.
pub trait Marker {
    /// Mark the file system (or the mount) of `mount`; the error text on
    /// refusal. Marking what is already marked must succeed and change
    /// nothing.
    fn mark(&mut self, mount: &MountEntry) -> Result<(), String>;
}

/// A marked file system in the record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkedFs {
    /// The mount point the mark went through at the last refresh.
    pub mount_point: String,
    pub fs_type: String,
    pub source: String,
    /// `major:minor` of the superblock.
    pub device: String,
    /// The other in-scope mount points of the same superblock, covered by
    /// the same mark.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub also_at: Vec<String>,
}

/// A skipped file system in the record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedFs {
    pub mount_point: String,
    pub fs_type: String,
    pub device: String,
    pub rule: SkipRule,
}

/// A file system excluded by rule in the record: not watched, and neither a
/// failure nor a gap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExcludedFs {
    pub mount_point: String,
    pub fs_type: String,
    pub device: String,
    pub rule: ExcludeRule,
    /// [`ExcludeRule::reason`].
    pub reason: String,
}

/// An in-scope file system whose mark was refused: a coverage gap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailedFs {
    pub mount_point: String,
    pub fs_type: String,
    pub device: String,
    pub error: String,
}

/// What one [`MarkState::refresh`] changed, for the log (mount points).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Changes {
    /// Newly marked, now marked through another mount point of the same
    /// file system (the earlier one went away, or one earlier in table order
    /// can be marked through again), or now marked through another file
    /// system under a reused key. Marks are placed in [`MarkKey`] order, so
    /// the list is in that order too.
    pub marked: Vec<String>,
    pub forgotten: Vec<String>,
    /// Newly failed, or failed with another error than before.
    pub failed: Vec<(String, String)>,
}

/// The marks the control thread holds, by [`MarkKey`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MarkState {
    marked: BTreeMap<MarkKey, MarkedFs>,
    failed: BTreeMap<MarkKey, FailedFs>,
    skipped: Vec<SkippedFs>,
    excluded: Vec<ExcludedFs>,
}

fn other_mount_points(mounts: &[MountEntry], used: &str) -> Vec<String> {
    mounts
        .iter()
        .map(MountEntry::mount_point_lossy)
        .filter(|m| m != used)
        .collect()
}

/// Whether the mark of `fs` went through one of `mounts`: same mount point,
/// type and source.
fn marked_through_one_of(fs: &MarkedFs, mounts: &[MountEntry]) -> bool {
    mounts
        .iter()
        .any(|m| m.mount_point_lossy() == fs.mount_point && m.fs_type == fs.fs_type && m.source == fs.source)
}

impl MarkState {
    /// Bring the marks in line with `plan`: forget file systems no longer in
    /// scope (unmounted, or moved out of every root), and mark every wanted
    /// one through each of its mounts in turn until one succeeds.
    ///
    /// A file system already marked is marked again (L2-M security check
    /// M1): anonymous device numbers and mount ids are reused, so the same
    /// key can name a new file system between two refreshes, and only a new
    /// mark makes the record true. The call is idempotent for a superblock
    /// that is still marked. A key whose new mark is refused moves to the
    /// failed list. A hidden mount point is never opened (N1): a file system
    /// whose every in-scope mount point is hidden keeps the mark it already
    /// had through one of them, and is a failure otherwise.
    ///
    /// Forgetting removes nothing from the kernel: a superblock that is
    /// unmounted takes its marks with it, and one that is still mounted
    /// outside the roots keeps reporting events, which the [`ScopeMap`]
    /// drops.
    pub fn refresh(&mut self, plan: &Plan, marker: &mut impl Marker) -> Changes {
        let mut changes = Changes::default();
        let gone: Vec<MarkKey> = self
            .marked
            .keys()
            .filter(|k| !plan.wanted.contains_key(k))
            .copied()
            .collect();
        for key in gone {
            if let Some(fs) = self.marked.remove(&key) {
                changes.forgotten.push(fs.mount_point);
            }
        }
        self.failed.retain(|k, _| plan.wanted.contains_key(k));

        for (key, mounts) in &plan.wanted {
            let previous = self.marked.remove(key);
            let mut error = String::from("no mount point to mark through");
            let mut done = None;
            let mut tried = false;
            for mount in mounts {
                if plan.hidden.contains(&mount.mount_id) {
                    error = format!("{}: {COVERED_MOUNT_POINT}", mount.mount_point_lossy());
                    continue;
                }
                tried = true;
                match marker.mark(mount) {
                    Ok(()) => {
                        done = Some(mount);
                        break;
                    }
                    Err(e) => error = format!("{}: {e}", mount.mount_point_lossy()),
                }
            }
            if let Some(mount) = done {
                self.failed.remove(key);
                let fs = MarkedFs {
                    also_at: other_mount_points(mounts, &mount.mount_point_lossy()),
                    mount_point: mount.mount_point_lossy(),
                    fs_type: mount.fs_type.clone(),
                    source: mount.source.clone(),
                    device: mount.device(),
                };
                let same_fs = previous.as_ref().is_some_and(|p| {
                    p.mount_point == fs.mount_point && p.fs_type == fs.fs_type && p.source == fs.source
                });
                if !same_fs {
                    changes.marked.push(fs.mount_point.clone());
                }
                self.marked.insert(*key, fs);
            } else if let Some(fs) = previous.as_ref().filter(|p| !tried && marked_through_one_of(p, mounts)) {
                // Every mount point of the file system is hidden, so none is
                // opened (N1). Its mark stays: the hidden mount it went
                // through keeps that file system (or mount) alive, so the key
                // cannot name another one.
                self.marked.insert(*key, fs.clone());
            } else if let Some(first) = mounts.first() {
                let fresh = previous.is_some() || self.failed.get(key).is_none_or(|f| f.error != error);
                if fresh {
                    changes.failed.push((first.mount_point_lossy(), error.clone()));
                }
                self.failed.insert(
                    *key,
                    FailedFs {
                        mount_point: first.mount_point_lossy(),
                        fs_type: first.fs_type.clone(),
                        device: first.device(),
                        error,
                    },
                );
            }
        }
        self.skipped = plan
            .skipped
            .values()
            .map(|(entry, rule)| SkippedFs {
                mount_point: entry.mount_point_lossy(),
                fs_type: entry.fs_type.clone(),
                device: entry.device(),
                rule: *rule,
            })
            .collect();
        self.excluded = plan
            .excluded
            .values()
            .map(|(entry, rule)| ExcludedFs {
                mount_point: entry.mount_point_lossy(),
                fs_type: entry.fs_type.clone(),
                device: entry.device(),
                rule: *rule,
                reason: rule.reason().to_owned(),
            })
            .collect();
        changes
    }

    /// Whether the file system of `key` is marked.
    pub fn is_marked(&self, key: &MarkKey) -> bool {
        self.marked.contains_key(key)
    }

    /// The error of the file system of `key`, when its mark was refused.
    pub fn failure(&self, key: &MarkKey) -> Option<&str> {
        self.failed.get(key).map(|f| f.error.as_str())
    }

    /// Whether nothing is marked.
    pub fn nothing_marked(&self) -> bool {
        self.marked.is_empty()
    }

    /// The coverage record of this state, sorted by mount point. Its
    /// heartbeat is the header's time.
    pub fn record(&self, header: RecordHeader) -> CoverageRecord {
        let mut marked: Vec<MarkedFs> = self.marked.values().cloned().collect();
        marked.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));
        let mut skipped = self.skipped.clone();
        skipped.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));
        let mut excluded = self.excluded.clone();
        excluded.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));
        let mut failed: Vec<FailedFs> = self.failed.values().cloned().collect();
        failed.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));
        CoverageRecord {
            version: COVERAGE_VERSION,
            pid: header.pid,
            updated_at: header.updated_at,
            heartbeat_at: header.updated_at,
            mark_mode: header.mark_mode,
            fallback: header.fallback,
            roots: header.roots,
            network_fs: header.network_fs,
            marked,
            skipped,
            excluded,
            failed,
        }
    }
}

// ── record ─────────────────────────────────────────────────────────────────

/// The parts of a record that do not come from the marks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordHeader {
    pub pid: u32,
    pub updated_at: chrono::DateTime<chrono::Utc>,
    pub mark_mode: MarkMode,
    pub fallback: Option<String>,
    pub roots: Vec<String>,
    pub network_fs: bool,
}

/// The coverage record at [`COVERAGE_FILE`] (L0 2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageRecord {
    pub version: u32,
    /// The service that wrote it.
    pub pid: u32,
    /// When its content last changed.
    pub updated_at: chrono::DateTime<chrono::Utc>,
    /// When the control thread last wrote it: every
    /// [`HEARTBEAT_INTERVAL_SECS`] while it runs. A record without one is
    /// out of date.
    #[serde(default)]
    pub heartbeat_at: chrono::DateTime<chrono::Utc>,
    pub mark_mode: MarkMode,
    /// Why marks are per mount, when they are.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
    /// The configured roots, canonical.
    pub roots: Vec<String>,
    pub network_fs: bool,
    pub marked: Vec<MarkedFs>,
    pub skipped: Vec<SkippedFs>,
    #[serde(default)]
    pub excluded: Vec<ExcludedFs>,
    pub failed: Vec<FailedFs>,
}

impl CoverageRecord {
    /// The record as written to the file.
    pub fn to_json(&self) -> serde_json::Result<Vec<u8>> {
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    /// A record read from the file.
    pub fn from_json(bytes: &[u8]) -> serde_json::Result<Self> {
        serde_json::from_slice(bytes)
    }

    /// Whether `other` has the same content, the times it was written aside.
    pub fn same_content(&self, other: &Self) -> bool {
        Self {
            updated_at: other.updated_at,
            heartbeat_at: other.heartbeat_at,
            ..self.clone()
        } == *other
    }

    /// Seconds since the heartbeat at `now` (0 for a heartbeat in the
    /// future).
    pub fn heartbeat_age_secs(&self, now: chrono::DateTime<chrono::Utc>) -> i64 {
        (now - self.heartbeat_at).num_seconds().max(0)
    }

    /// Whether the heartbeat is older than [`HEARTBEAT_STALE_SECS`] at `now`.
    pub fn is_stale(&self, now: chrono::DateTime<chrono::Utc>) -> bool {
        self.heartbeat_age_secs(now) > HEARTBEAT_STALE_SECS
    }
}

/// What the text of the fallback says.
pub const FALLBACK_NO_FILESYSTEM_MARKS: &str =
    "the kernel has no FAN_MARK_FILESYSTEM (before Linux 4.20): one mark per mount";

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
    use super::*;

    fn entry_in(id: u32, parent: u32, dev: (u32, u32), mount_point: &str, fs_type: &str) -> MountEntry {
        MountEntry {
            mount_id: id,
            parent_id: parent,
            major: dev.0,
            minor: dev.1,
            root: b"/".to_vec(),
            mount_point: mount_point.as_bytes().to_vec(),
            fs_type: fs_type.to_owned(),
            source: "src".to_owned(),
        }
    }

    fn entry(id: u32, dev: (u32, u32), mount_point: &str, fs_type: &str) -> MountEntry {
        entry_in(id, 1, dev, mount_point, fs_type)
    }

    fn bind(id: u32, dev: (u32, u32), root: &str, mount_point: &str, fs_type: &str) -> MountEntry {
        MountEntry {
            root: root.as_bytes().to_vec(),
            ..entry(id, dev, mount_point, fs_type)
        }
    }

    fn scope(roots: &[&str]) -> RootScope {
        RootScope::new(roots.iter().map(|r| r.as_bytes().to_vec()))
    }

    // ── mountinfo ──

    #[test]
    fn mountinfo_line_with_optional_fields_and_separator() {
        let line = b"36 35 98:0 /mnt1 /mnt/parent rw,noatime master:1 shared:7 - ext3 /dev/root rw,errors=continue";
        let e = parse_mountinfo_line(line).unwrap();
        assert_eq!((e.mount_id, e.parent_id, e.major, e.minor), (36, 35, 98, 0));
        assert_eq!(e.root, b"/mnt1");
        assert_eq!(e.mount_point, b"/mnt/parent");
        assert_eq!(e.fs_type, "ext3");
        assert_eq!(e.source, "/dev/root");
        assert_eq!(e.device(), "98:0");
    }

    #[test]
    fn mountinfo_line_without_optional_fields() {
        let e = parse_mountinfo_line(b"22 1 0:21 / /proc rw,nosuid - proc proc rw").unwrap();
        assert_eq!(e.root, b"/");
        assert_eq!(e.mount_point, b"/proc");
        assert_eq!(e.fs_type, "proc");
    }

    #[test]
    fn mountinfo_escapes_are_undone() {
        let line = b"40 1 0:50 /r\\040x /mnt/with\\040space\\011tab\\134back rw - fuse.my\\040fs src\\040x rw";
        let e = parse_mountinfo_line(line).unwrap();
        assert_eq!(e.root, b"/r x");
        assert_eq!(e.mount_point, b"/mnt/with space\ttab\\back");
        assert_eq!(e.fs_type, "fuse.my fs");
        assert_eq!(e.source, "src x");
        // A backslash without three octal digits stays.
        assert_eq!(unescape(b"a\\9b\\04"), b"a\\9b\\04");
        assert_eq!(unescape(b"\\012"), b"\n");
        // Above one byte: kept as written.
        assert_eq!(unescape(b"\\777"), b"\\777");
    }

    #[test]
    fn mountinfo_empty_source_and_non_utf8_mount_point() {
        let mut line = b"41 1 0:51 / /mnt/\xff rw - tmpfs  rw".to_vec();
        let e = parse_mountinfo_line(&line).unwrap();
        assert_eq!(e.mount_point, b"/mnt/\xff");
        assert_eq!(e.source, "");
        assert_eq!(e.mount_point_lossy(), "/mnt/\u{fffd}");
        // No separator: not a mountinfo line.
        line = b"41 1 0:51 / /mnt rw tmpfs tmpfs rw".to_vec();
        assert!(parse_mountinfo_line(&line).is_none());
        // A root that is not absolute: not a mountinfo line.
        assert!(parse_mountinfo_line(b"41 1 0:51 x /mnt rw - tmpfs t rw").is_none());
    }

    /// L2-M security check Q3: lines that do not parse are counted.
    #[test]
    fn mountinfo_table_skips_and_counts_malformed_lines() {
        let text = b"1 0 8:1 / / rw - ext4 /dev/sda1 rw\n\
                     garbage\n\
                     2 1 0:5 / /dev rw - devtmpfs udev rw\n\
                     3 1 x:5 / /bad rw - tmpfs t rw\n\
                     4 1 0:6 / relative rw - tmpfs t rw\n";
        let (table, unparsed) = parse_mountinfo(text);
        let points: Vec<&[u8]> = table.iter().map(|e| e.mount_point.as_slice()).collect();
        assert_eq!(points, [b"/".as_slice(), b"/dev".as_slice()]);
        assert_eq!(unparsed, 3);
        assert_eq!(parse_mountinfo(b"").1, 0);
    }

    #[test]
    fn fdinfo_mount_id() {
        let text = "pos:\t0\nflags:\t012100000\nmnt_id:\t29\nino:\t2\n";
        assert_eq!(parse_fdinfo_mnt_id(text), Some(29));
        assert_eq!(parse_fdinfo_mnt_id("pos:\t0\n"), None);
    }

    // ── scope ──

    #[test]
    fn scope_is_at_or_below_by_whole_components() {
        assert!(at_or_below(b"/home", b"/home"));
        assert!(at_or_below(b"/home/user/x", b"/home"));
        assert!(!at_or_below(b"/homework", b"/home"));
        assert!(!at_or_below(b"/", b"/home"));
        assert!(at_or_below(b"/anything", b"/"));
        let s = scope(&["/srv/data/", "/home", "/home"]);
        assert_eq!(s.roots(), [b"/srv/data".to_vec(), b"/home".to_vec()]);
        assert!(s.contains(b"/srv/data/f (deleted)"));
        assert!(!s.contains(b"/srv/database"));
        assert!(!s.contains(b"/tmp/x"));
        assert!(scope(&["/"]).contains(b"weird"));
    }

    #[test]
    fn below_and_join_translate_paths() {
        assert_eq!(below(b"/home/u", b"/home"), Some(&b"/u"[..]));
        assert_eq!(below(b"/home", b"/home"), Some(&b""[..]));
        assert_eq!(below(b"/home/u", b"/"), Some(&b"/home/u"[..]));
        assert_eq!(below(b"/", b"/"), Some(&b""[..]));
        assert_eq!(below(b"/homework", b"/home"), None);
        assert_eq!(join(b"/", b""), b"/");
        assert_eq!(join(b"/", b"/x"), b"/x");
        assert_eq!(join(b"/app", b""), b"/app");
        assert_eq!(join(b"/app", b"/x"), b"/app/x");
    }

    /// L2-M security check Q1: scope by mount id, in file system terms.
    fn bind_table() -> Vec<MountEntry> {
        vec![
            entry(1, (8, 1), "/", "ext4"),
            entry(2, (8, 2), "/home", "ext4"),
            // A bind of /home/u/proj at /app (outside the roots).
            bind(3, (8, 2), "/u/proj", "/app", "ext4"),
            // A bind of another part of /home's file system: outside.
            bind(4, (8, 2), "/other", "/srv/other", "ext4"),
            entry(5, (0, 30), "/tmp", "tmpfs"),
            // A bind of / (the whole root file system) at /mnt/root.
            bind(6, (8, 1), "/", "/mnt/root", "ext4"),
        ]
    }

    #[test]
    fn scope_map_follows_bind_mounts_by_file_system_directory() {
        let table = bind_table();
        let map = ScopeMap::build(&table, &scope(&["/home/u", "/var/tmp"]));
        // /home holds /home/u: only that part of it.
        assert_eq!(map.get(2), Some(&MountScope::Within(vec![b"/home/u".to_vec()])));
        // /app is /home/u/proj: wholly in scope.
        assert_eq!(map.get(3), Some(&MountScope::Inside));
        // /srv/other is another part of the same file system.
        assert_eq!(map.get(4), Some(&MountScope::Outside));
        assert_eq!(map.get(5), Some(&MountScope::Outside));
        // / holds /var/tmp; its bind at /mnt/root names it /mnt/root/var/tmp.
        assert_eq!(map.get(1), Some(&MountScope::Within(vec![b"/var/tmp".to_vec()])));
        assert_eq!(
            map.get(6),
            Some(&MountScope::Within(vec![b"/mnt/root/var/tmp".to_vec()]))
        );
        assert_eq!(map.get(99), None);
    }

    #[test]
    fn scope_map_wants_unknown_mounts_and_unreadable_paths() {
        let table = bind_table();
        let roots = scope(&["/home/u"]);
        let map = ScopeMap::build(&table, &roots);
        // The mount as statx names it: its id and the device of its entry.
        let on = |id: u32| {
            let device = table
                .iter()
                .find(|e| e.mount_id == id)
                .map_or((0, 99), |e| (e.major, e.minor));
            Some(EventMount { id, device })
        };
        // Known mounts.
        assert!(map.wants(on(3), Some(b"/app/x"), &roots));
        assert!(map.wants(on(2), Some(b"/home/u/x"), &roots));
        assert!(!map.wants(on(2), Some(b"/home/v/x"), &roots));
        assert!(!map.wants(on(4), Some(b"/srv/other/x"), &roots));
        assert!(!map.wants(on(5), Some(b"/tmp/x"), &roots));
        // A path that cannot be read (M4): scanned unless the mount holds
        // nothing in scope.
        assert!(map.wants(on(2), None, &roots));
        assert!(map.wants(on(3), None, &roots));
        assert!(!map.wants(on(5), None, &roots));
        // A mount the table does not know: scanned, whatever the path says.
        assert!(map.wants(on(99), Some(b"/elsewhere"), &roots));
        assert!(map.wants(on(99), None, &roots));
        // No mount id (old kernel): the roots filter the path; no path:
        // scanned.
        assert!(map.wants(None, Some(b"/home/u/x"), &roots));
        assert!(!map.wants(None, Some(b"/app/x"), &roots));
        assert!(map.wants(None, None, &roots));
        // N3: a mount id reused by another file system before the next
        // table names another device: scanned, whatever the entry says.
        assert!(map.wants(Some(EventMount { id: 5, device: (8, 1) }), Some(b"/tmp/x"), &roots));
        assert!(map.wants(
            Some(EventMount { id: 4, device: (0, 31) }),
            Some(b"/srv/other/x"),
            &roots
        ));
        assert!(map.wants(Some(EventMount { id: 2, device: (8, 1) }), Some(b"/home/v/x"), &roots));
        assert!(map.wants(Some(EventMount { id: 5, device: (0, 31) }), None, &roots));
        // An empty map (before the first table): everything is scanned.
        assert!(ScopeMap::default().wants(on(5), Some(b"/tmp/x"), &roots));
    }

    #[test]
    fn scope_map_under_slash_is_inside_everywhere() {
        let table = bind_table();
        let map = ScopeMap::build(&table, &scope(&["/"]));
        for e in &table {
            assert_eq!(
                map.get(e.mount_id),
                Some(&MountScope::Inside),
                "{}",
                e.mount_point_lossy()
            );
        }
    }

    // ── policy ──

    #[test]
    fn skip_list_fuse_and_network_policy() {
        for t in ["proc", "sysfs", "cgroup2", "autofs", "fusectl", "nsfs", "mqueue"] {
            assert_eq!(fs_policy(t, true), FsPolicy::Skip(SkipRule::SkipList), "{t}");
        }
        for t in ["ext4", "xfs", "btrfs", "tmpfs", "overlay", "squashfs", "vfat"] {
            assert_eq!(fs_policy(t, false), FsPolicy::Mark, "{t}");
        }
        // F3: every FUSE subtype is FUSE, also one named like a network
        // file system, and also with network_fs.
        for t in [
            "fuse",
            "fuseblk",
            "fuse.sshfs",
            "fuse.gvfsd-fuse",
            "fuse.glusterfs",
            "fuseblk.ntfs",
        ] {
            assert_eq!(fs_policy(t, false), FsPolicy::Exclude(ExcludeRule::Fuse), "{t}");
            assert_eq!(fs_policy(t, true), FsPolicy::Exclude(ExcludeRule::Fuse), "{t}");
        }
        for t in ["nfs", "nfs4", "cifs", "smb3", "ceph", "glusterfs", "9p", "afs"] {
            assert_eq!(fs_policy(t, false), FsPolicy::Skip(SkipRule::NetworkFs), "{t}");
        }
        // Network opt-in: marked.
        assert_eq!(fs_policy("nfs4", true), FsPolicy::Mark);
        assert_eq!(
            ExcludeRule::Fuse.reason(),
            "FUSE needs its own permission group (follow-up)"
        );
        assert!(ExcludeRule::UnderFuse.reason().contains("below a FUSE mount"));
    }

    // ── plan ──

    fn host_table() -> Vec<MountEntry> {
        vec![
            entry(1, (8, 1), "/", "ext4"),
            entry(2, (0, 5), "/proc", "proc"),
            entry(3, (8, 2), "/home", "btrfs"),
            entry(4, (0, 30), "/tmp", "tmpfs"),
            entry(5, (8, 2), "/srv/homebind", "btrfs"),
            entry(6, (0, 40), "/mnt/nfs", "nfs4"),
            entry(7, (0, 41), "/home/u/sshfs", "fuse.sshfs"),
            entry(8, (8, 2), "/home/u/sub", "btrfs"),
        ]
    }

    #[test]
    fn plan_under_slash_dedupes_superblocks_and_applies_the_rules() {
        let p = plan(&host_table(), &scope(&["/"]), false, MarkMode::Filesystem);
        let sb = |major, minor| MarkKey::Superblock { major, minor };
        let keys: Vec<MarkKey> = p.wanted.keys().copied().collect();
        assert_eq!(keys, [sb(0, 30), sb(8, 1), sb(8, 2)]);
        // /home, /srv/homebind and /home/u/sub share one superblock.
        let points: Vec<String> = p.wanted[&sb(8, 2)].iter().map(MountEntry::mount_point_lossy).collect();
        assert_eq!(points, ["/home", "/srv/homebind", "/home/u/sub"]);
        assert_eq!(p.skipped[&sb(0, 5)].1, SkipRule::SkipList);
        assert_eq!(p.skipped[&sb(0, 40)].1, SkipRule::NetworkFs);
        assert_eq!(p.excluded[&sb(0, 41)].1, ExcludeRule::Fuse);
        assert_eq!(p.root_keys, [Some(sb(8, 1))]);
    }

    #[test]
    fn plan_takes_the_holding_file_system_and_mounts_below_only() {
        let p = plan(&host_table(), &scope(&["/home/u"]), false, MarkMode::Filesystem);
        let sb = |major, minor| MarkKey::Superblock { major, minor };
        let keys: Vec<MarkKey> = p.wanted.keys().copied().collect();
        // /home holds /home/u; sub is below it; / and /tmp are not.
        assert_eq!(keys, [sb(8, 2)]);
        let points: Vec<String> = p.wanted[&sb(8, 2)].iter().map(MountEntry::mount_point_lossy).collect();
        assert_eq!(points, ["/home", "/home/u/sub"], "the bind at /srv is out of scope");
        assert!(p.skipped.is_empty());
        let excluded: Vec<MarkKey> = p.excluded.keys().copied().collect();
        assert_eq!(excluded, [sb(0, 41)]);
        assert_eq!(p.root_keys, [Some(sb(8, 2))]);
    }

    #[test]
    fn plan_network_opt_in() {
        let p = plan(&host_table(), &scope(&["/mnt"]), true, MarkMode::Filesystem);
        let keys: Vec<MarkKey> = p.wanted.keys().copied().collect();
        assert_eq!(
            keys,
            [
                MarkKey::Superblock { major: 0, minor: 40 },
                MarkKey::Superblock { major: 8, minor: 1 }
            ]
        );
        let p = plan(&host_table(), &scope(&["/mnt/nfs"]), false, MarkMode::Filesystem);
        assert!(p.wanted.is_empty());
        assert_eq!(p.root_keys, [Some(MarkKey::Superblock { major: 0, minor: 40 })]);
    }

    /// M3: whatever is mounted below a FUSE mount is excluded by the same
    /// rule, network file systems too; a mount stacked on the FUSE mount
    /// point, and what is below that, is not.
    #[test]
    fn plan_excludes_mounts_below_fuse() {
        let table = vec![
            entry_in(1, 0, (8, 1), "/", "ext4"),
            entry_in(2, 1, (0, 50), "/home/u/fuse", "fuse.sshfs"),
            entry_in(3, 2, (0, 51), "/home/u/fuse/tmp", "tmpfs"),
            entry_in(4, 3, (0, 52), "/home/u/fuse/tmp/deeper", "tmpfs"),
            entry_in(5, 2, (0, 53), "/home/u/fuse/nfs", "nfs4"),
            // Stacked on the FUSE mount point: looked up without FUSE.
            entry_in(6, 2, (0, 54), "/home/u/fuse", "tmpfs"),
            entry_in(7, 6, (0, 55), "/home/u/fuse/top", "tmpfs"),
            // A bind of the tmpfs below FUSE, also mounted outside it.
            entry_in(8, 1, (0, 51), "/home/u/tmpbind", "tmpfs"),
        ];
        let p = plan(&table, &scope(&["/home"]), false, MarkMode::Filesystem);
        let sb = |major, minor| MarkKey::Superblock { major, minor };
        assert_eq!(p.excluded[&sb(0, 50)].1, ExcludeRule::Fuse);
        assert_eq!(p.excluded[&sb(0, 52)].1, ExcludeRule::UnderFuse);
        assert_eq!(p.excluded[&sb(0, 53)].1, ExcludeRule::UnderFuse);
        assert!(!p.skipped.contains_key(&sb(0, 53)));
        let keys: Vec<MarkKey> = p.wanted.keys().copied().collect();
        assert_eq!(keys, [sb(0, 51), sb(0, 54), sb(0, 55), sb(8, 1)]);
        // 0:51 is marked through its bind outside FUSE, not excluded.
        assert!(!p.excluded.contains_key(&sb(0, 51)));
        let points: Vec<String> = p.wanted[&sb(0, 51)].iter().map(MountEntry::mount_point_lossy).collect();
        assert_eq!(points, ["/home/u/tmpbind"]);
    }

    #[test]
    fn under_fuse_survives_a_parent_loop() {
        let table = vec![
            entry_in(1, 2, (8, 1), "/a", "ext4"),
            entry_in(2, 1, (8, 2), "/a/b", "ext4"),
            entry_in(3, 3, (8, 3), "/c", "ext4"),
        ];
        assert!(!under_fuse(&table, 0));
        assert!(!under_fuse(&table, 2));
        assert!(!under_fuse(&table, 9));
    }

    #[test]
    fn path_and_ancestors_lists_every_directory_above() {
        let list: Vec<&[u8]> = path_and_ancestors(b"/home/u/data").collect();
        assert_eq!(list, [&b"/"[..], b"/home", b"/home/u", b"/home/u/data"]);
        let list: Vec<&[u8]> = path_and_ancestors(b"/").collect();
        assert_eq!(list, [&b"/"[..]]);
    }

    /// N1: a mount is hidden by a later mount on its point or above it,
    /// unless that later mount is its ancestor in the tree; not by an
    /// earlier one, nor by one on a sibling path.
    #[test]
    fn hidden_mounts_are_covered_by_a_later_mount_on_or_above_their_point() {
        let table = vec![
            entry_in(1, 1, (8, 1), "/", "ext4"),
            entry_in(2, 1, (8, 2), "/home", "ext4"),
            entry_in(3, 2, (8, 3), "/home/u/data", "ext4"),
            entry_in(4, 2, (0, 60), "/home/u", "tmpfs"),
            entry_in(5, 1, (0, 61), "/mnt", "tmpfs"),
            entry_in(6, 5, (0, 62), "/mnt", "tmpfs"),
            entry_in(7, 1, (0, 63), "/srv/a", "tmpfs"),
            entry_in(8, 1, (0, 64), "/srv/ab", "tmpfs"),
            // Listed before its parent (moved there): not hidden by it.
            entry_in(9, 10, (0, 65), "/opt/x/y", "tmpfs"),
            entry_in(10, 1, (0, 66), "/opt/x", "tmpfs"),
        ];
        let hidden: Vec<u32> = hidden_mounts(&table).into_iter().map(|i| table[i].mount_id).collect();
        assert_eq!(hidden, [3, 5]);
    }

    /// N1: a FUSE mount on a directory above a wanted mount (a sibling in
    /// the mount tree, mounted later) puts that mount point below FUSE: the
    /// mount is excluded by rule and never opened.
    #[test]
    fn plan_excludes_a_mount_below_a_fuse_mount_point_by_path() {
        let table = vec![
            entry_in(1, 1, (8, 1), "/", "ext4"),
            entry_in(2, 1, (8, 2), "/home", "ext4"),
            // An admin data disk inside a user's home directory.
            entry_in(3, 2, (8, 3), "/home/u/data", "ext4"),
            // The user's FUSE mount with allow_other on that home directory:
            // a child of /home, not a parent of the data disk.
            entry_in(4, 2, (0, 60), "/home/u", "fuse.evil"),
            // A network file system there, and a mount inside FUSE.
            entry_in(5, 2, (0, 61), "/home/u/data/nfs", "nfs4"),
            entry_in(6, 4, (0, 62), "/home/u/later", "tmpfs"),
            // A sibling path that only shares a prefix.
            entry_in(7, 2, (8, 4), "/home/u2", "ext4"),
        ];
        let p = plan(&table, &scope(&["/home"]), true, MarkMode::Filesystem);
        let sb = |major, minor| MarkKey::Superblock { major, minor };
        assert_eq!(p.excluded[&sb(0, 60)].1, ExcludeRule::Fuse);
        for key in [sb(8, 3), sb(0, 61), sb(0, 62)] {
            assert_eq!(p.excluded[&key].1, ExcludeRule::UnderFuse, "{key:?}");
        }
        let wanted: Vec<MarkKey> = p.wanted.keys().copied().collect();
        assert_eq!(wanted, [sb(8, 2), sb(8, 4)]);
        assert!(p.hidden.is_empty(), "{:?}", p.hidden);

        let mut state = MarkState::default();
        let mut marker = FakeMarker::default();
        let changes = state.refresh(&p, &mut marker);
        assert_eq!(
            marker.calls,
            ["/home", "/home/u2"],
            "a mount point below FUSE was opened"
        );
        assert!(changes.failed.is_empty(), "{:?}", changes.failed);
        assert_eq!(state.record(header()).excluded.len(), 4);
    }

    /// N1: a FUSE mount that is itself hidden (a later mount on its point)
    /// is not on the lookup path; what it covered is hidden too, so it is
    /// never opened, and recorded as covered.
    #[test]
    fn plan_hidden_fuse_mount_is_not_on_the_path() {
        let table = vec![
            entry_in(1, 1, (8, 1), "/", "ext4"),
            entry_in(2, 1, (8, 2), "/home", "ext4"),
            entry_in(3, 2, (8, 3), "/home/u/data", "ext4"),
            entry_in(4, 2, (0, 60), "/home/u", "fuse.evil"),
            entry_in(5, 4, (0, 61), "/home/u", "tmpfs"),
        ];
        let p = plan(&table, &scope(&["/home"]), false, MarkMode::Filesystem);
        let sb = |major, minor| MarkKey::Superblock { major, minor };
        assert_eq!(p.excluded[&sb(0, 60)].1, ExcludeRule::Fuse);
        let wanted: Vec<MarkKey> = p.wanted.keys().copied().collect();
        assert_eq!(wanted, [sb(0, 61), sb(8, 2), sb(8, 3)]);
        assert_eq!(p.hidden.iter().copied().collect::<Vec<u32>>(), [3]);

        let mut state = MarkState::default();
        let mut marker = FakeMarker::default();
        let changes = state.refresh(&p, &mut marker);
        assert!(!marker.calls.contains(&"/home/u/data".to_owned()), "{:?}", marker.calls);
        assert_eq!(
            state.failure(&sb(8, 3)),
            Some(format!("/home/u/data: {COVERED_MOUNT_POINT}").as_str())
        );
        assert_eq!(changes.failed.len(), 1);
    }

    #[test]
    fn plan_holding_mount_is_the_top_of_a_stack() {
        let table = vec![
            entry(1, (8, 1), "/", "ext4"),
            entry(2, (0, 30), "/data", "tmpfs"),
            entry(3, (0, 31), "/data", "tmpfs"),
        ];
        let p = plan(&table, &scope(&["/data/x"]), false, MarkMode::Filesystem);
        assert_eq!(p.root_keys, [Some(MarkKey::Superblock { major: 0, minor: 31 })]);
    }

    #[test]
    fn plan_per_mount_fallback_keeps_bind_mounts_apart() {
        let p = plan(&host_table(), &scope(&["/"]), false, MarkMode::Mount);
        assert!(p.wanted.contains_key(&MarkKey::Mount(3)));
        assert!(p.wanted.contains_key(&MarkKey::Mount(5)));
        assert!(p.wanted.contains_key(&MarkKey::Mount(8)));
        assert_eq!(p.wanted.len(), 5);
        assert_eq!(p.root_keys, [Some(MarkKey::Mount(1))]);
    }

    // ── diff ──

    /// Records every mark; refuses the mount points in `refuse` with
    /// `error`.
    #[derive(Default)]
    struct FakeMarker {
        calls: Vec<String>,
        refuse: Vec<String>,
        error: Option<String>,
    }

    impl Marker for FakeMarker {
        fn mark(&mut self, mount: &MountEntry) -> Result<(), String> {
            let point = mount.mount_point_lossy();
            self.calls.push(point.clone());
            if self.refuse.contains(&point) {
                Err(self
                    .error
                    .clone()
                    .unwrap_or_else(|| "Permission denied (os error 13)".to_owned()))
            } else {
                Ok(())
            }
        }
    }

    fn header() -> RecordHeader {
        RecordHeader {
            pid: 4242,
            updated_at: chrono::DateTime::from_timestamp(1_765_000_000, 0).unwrap(),
            mark_mode: MarkMode::Filesystem,
            fallback: None,
            roots: vec!["/".to_owned()],
            network_fs: false,
        }
    }

    #[test]
    fn refresh_marks_each_superblock_once_per_refresh_and_diffs_add_and_remove() {
        let mut table = host_table();
        let s = scope(&["/"]);
        let mut state = MarkState::default();
        let mut marker = FakeMarker::default();
        let changes = state.refresh(&plan(&table, &s, false, MarkMode::Filesystem), &mut marker);
        assert_eq!(changes.marked, ["/tmp", "/", "/home"]);
        assert_eq!(marker.calls.len(), 3, "one mark per superblock: {:?}", marker.calls);
        assert!(
            !marker.calls.contains(&"/home/u/sshfs".to_owned()),
            "FUSE is never marked"
        );

        // Unchanged table: every file system is marked again (M1), and
        // nothing is reported.
        let changes = state.refresh(&plan(&table, &s, false, MarkMode::Filesystem), &mut marker);
        assert_eq!(changes, Changes::default());
        assert_eq!(marker.calls.len(), 6);

        // A new tmpfs appears and /tmp goes away.
        table.retain(|e| e.mount_point != b"/tmp");
        table.push(entry(9, (0, 60), "/home/u/new", "tmpfs"));
        let changes = state.refresh(&plan(&table, &s, false, MarkMode::Filesystem), &mut marker);
        assert_eq!(changes.marked, ["/home/u/new"]);
        assert_eq!(changes.forgotten, ["/tmp"]);
        assert!(state.is_marked(&MarkKey::Superblock { major: 0, minor: 60 }));
        assert!(!state.is_marked(&MarkKey::Superblock { major: 0, minor: 30 }));

        // The mount the /home mark went through goes away; the superblock is
        // marked through a remaining mount point.
        table.retain(|e| e.mount_point != b"/home");
        let changes = state.refresh(&plan(&table, &s, false, MarkMode::Filesystem), &mut marker);
        assert_eq!(changes.marked, ["/srv/homebind"]);
        assert!(marker.calls.contains(&"/srv/homebind".to_owned()));
        let record = state.record(header());
        let home = record.marked.iter().find(|m| m.device == "8:2").unwrap();
        assert_eq!(home.mount_point, "/srv/homebind");
        assert_eq!(home.also_at, ["/home/u/sub"]);
    }

    /// M1: file system A unmounts and B mounts with the same device number
    /// between two refreshes. B must be marked, not taken as A.
    #[test]
    fn refresh_marks_a_new_file_system_under_a_reused_key() {
        let s = scope(&["/"]);
        let mut a = entry(9, (0, 60), "/a", "tmpfs");
        a.source = "a".to_owned();
        let mut b = entry(10, (0, 60), "/b", "tmpfs");
        b.source = "b".to_owned();
        let first = vec![entry(1, (8, 1), "/", "ext4"), a];
        let second = vec![entry(1, (8, 1), "/", "ext4"), b];
        let key = MarkKey::Superblock { major: 0, minor: 60 };

        let mut state = MarkState::default();
        let mut marker = FakeMarker::default();
        state.refresh(&plan(&first, &s, false, MarkMode::Filesystem), &mut marker);
        assert!(state.is_marked(&key));
        marker.calls.clear();

        let changes = state.refresh(&plan(&second, &s, false, MarkMode::Filesystem), &mut marker);
        assert!(
            marker.calls.contains(&"/b".to_owned()),
            "B was not marked: {:?}",
            marker.calls
        );
        assert_eq!(changes.marked, ["/b"]);
        let record = state.record(header());
        let fs = record.marked.iter().find(|m| m.device == "0:60").unwrap();
        assert_eq!((fs.mount_point.as_str(), fs.source.as_str()), ("/b", "b"));

        // The same swap, and B refuses its mark: the key moves to failed,
        // and the record no longer claims it.
        let mut state = MarkState::default();
        let mut marker = FakeMarker::default();
        state.refresh(&plan(&first, &s, false, MarkMode::Filesystem), &mut marker);
        marker.refuse = vec!["/b".to_owned()];
        let changes = state.refresh(&plan(&second, &s, false, MarkMode::Filesystem), &mut marker);
        assert!(!state.is_marked(&key));
        assert_eq!(state.failure(&key), Some("/b: Permission denied (os error 13)"));
        assert_eq!(
            changes.failed,
            [("/b".to_owned(), "/b: Permission denied (os error 13)".to_owned())]
        );
        let record = state.record(header());
        assert!(record.marked.iter().all(|m| m.device != "0:60"));
        assert_eq!(record.failed.len(), 1);
    }

    /// M1, per-mount fallback: a reused mount id is marked again too.
    #[test]
    fn refresh_marks_again_under_a_reused_mount_id() {
        let s = scope(&["/"]);
        let first = vec![entry(1, (8, 1), "/", "ext4"), entry(9, (0, 60), "/a", "tmpfs")];
        let second = vec![entry(1, (8, 1), "/", "ext4"), entry(9, (0, 61), "/a", "xfs")];
        let mut state = MarkState::default();
        let mut marker = FakeMarker::default();
        state.refresh(&plan(&first, &s, false, MarkMode::Mount), &mut marker);
        marker.calls.clear();
        let changes = state.refresh(&plan(&second, &s, false, MarkMode::Mount), &mut marker);
        assert!(marker.calls.contains(&"/a".to_owned()));
        assert_eq!(
            changes.marked,
            ["/a"],
            "another file system type under the same mount id"
        );
    }

    #[test]
    fn refresh_tries_the_next_mount_records_failures_and_retries() {
        let table = vec![
            entry(1, (8, 1), "/", "ext4"),
            entry(2, (0, 30), "/a", "tmpfs"),
            entry(3, (0, 30), "/b", "tmpfs"),
            entry(4, (0, 31), "/c", "xfs"),
        ];
        let s = scope(&["/"]);
        let p = plan(&table, &s, false, MarkMode::Filesystem);
        let mut state = MarkState::default();
        let mut marker = FakeMarker {
            refuse: vec!["/a".to_owned(), "/c".to_owned()],
            ..FakeMarker::default()
        };
        let changes = state.refresh(&p, &mut marker);
        assert_eq!(
            changes.marked,
            ["/b", "/"],
            "/a refused, /b of the same superblock used"
        );
        assert_eq!(changes.failed.len(), 1);
        assert_eq!(changes.failed[0].0, "/c");
        let xfs = MarkKey::Superblock { major: 0, minor: 31 };
        assert_eq!(state.failure(&xfs), Some("/c: Permission denied (os error 13)"));

        // Same failure again: retried, not reported again.
        let changes = state.refresh(&p, &mut marker);
        assert_eq!(changes, Changes::default());
        assert_eq!(marker.calls.iter().filter(|m| *m == "/c").count(), 2);

        // Both succeed later. /c moves from failed to marked. /a is first
        // in table order for its superblock, so the mark now goes through
        // /a and that move is reported too, as a move after an unmount is.
        marker.refuse.clear();
        let changes = state.refresh(&p, &mut marker);
        assert_eq!(changes.marked, ["/a", "/c"]);
        let record = state.record(header());
        let tmpfs = record.marked.iter().find(|m| m.device == "0:30").unwrap();
        assert_eq!(tmpfs.mount_point, "/a");
        assert_eq!(tmpfs.also_at, ["/b"]);
        assert!(state.failure(&xfs).is_none());
        assert!(state.is_marked(&xfs));
    }

    /// F11: the mount check of the kernel marker refuses a covered mount
    /// point; the refusal is a failure with that reason.
    #[test]
    fn refresh_records_a_covered_mount_point_as_failed() {
        let table = vec![entry(1, (8, 1), "/", "ext4"), entry(2, (0, 30), "/data", "tmpfs")];
        let mut state = MarkState::default();
        let mut marker = FakeMarker {
            refuse: vec!["/data".to_owned()],
            error: Some("the mount point is covered by a later mount".to_owned()),
            ..FakeMarker::default()
        };
        let changes = state.refresh(&plan(&table, &scope(&["/"]), false, MarkMode::Filesystem), &mut marker);
        assert_eq!(
            changes.failed,
            [(
                "/data".to_owned(),
                "/data: the mount point is covered by a later mount".to_owned()
            )]
        );
        assert_eq!(state.record(header()).failed.len(), 1);
    }

    /// N1: a file system marked through a mount point that a later mount
    /// then hides keeps its mark and is not opened again; one never marked
    /// is a failure; one whose hidden mount is another file system under the
    /// same key is a failure too.
    #[test]
    fn refresh_keeps_the_mark_of_a_mount_point_hidden_since() {
        let sb = |major, minor| MarkKey::Superblock { major, minor };
        let before = vec![entry(1, (8, 1), "/", "ext4"), entry(2, (0, 30), "/mnt/data", "tmpfs")];
        let mut after = before.clone();
        after.push(entry(3, (0, 31), "/mnt", "tmpfs"));
        let roots = scope(&["/"]);

        let mut state = MarkState::default();
        state.refresh(
            &plan(&before, &roots, false, MarkMode::Filesystem),
            &mut FakeMarker::default(),
        );
        assert!(state.is_marked(&sb(0, 30)));
        let mut marker = FakeMarker::default();
        let changes = state.refresh(&plan(&after, &roots, false, MarkMode::Filesystem), &mut marker);
        // Marks go in key order, superblock (0, 31) before (8, 1); (0, 30)
        // is reached only through its hidden mount point and is skipped.
        assert_eq!(marker.calls, ["/mnt", "/"], "a hidden mount point was opened");
        assert!(
            state.is_marked(&sb(0, 30)),
            "the mark of a hidden mount point was dropped"
        );
        assert!(changes.failed.is_empty(), "{:?}", changes.failed);
        assert_eq!(changes.marked, ["/mnt"]);

        let mut fresh = MarkState::default();
        let changes = fresh.refresh(
            &plan(&after, &roots, false, MarkMode::Filesystem),
            &mut FakeMarker::default(),
        );
        assert_eq!(
            fresh.failure(&sb(0, 30)),
            Some(format!("/mnt/data: {COVERED_MOUNT_POINT}").as_str())
        );
        assert_eq!(changes.failed.len(), 1);

        let mut swapped = after.clone();
        swapped[1].source = "another".to_owned();
        let changes = state.refresh(
            &plan(&swapped, &roots, false, MarkMode::Filesystem),
            &mut FakeMarker::default(),
        );
        assert!(
            !state.is_marked(&sb(0, 30)),
            "a hidden mount of another file system kept the mark"
        );
        assert_eq!(changes.failed.len(), 1);
    }

    // ── record ──

    #[test]
    fn coverage_record_json_round_trip_and_shape() {
        let table = vec![
            entry(1, (8, 1), "/", "ext4"),
            entry(2, (0, 5), "/proc", "proc"),
            entry(3, (0, 40), "/mnt/nfs", "nfs4"),
            entry(4, (0, 30), "/b", "tmpfs"),
            entry(5, (0, 30), "/a", "tmpfs"),
            entry(6, (0, 31), "/f", "fuse.x"),
            entry(7, (0, 32), "/z", "xfs"),
        ];
        let mut state = MarkState::default();
        let mut marker = FakeMarker {
            refuse: vec!["/z".to_owned()],
            ..FakeMarker::default()
        };
        state.refresh(&plan(&table, &scope(&["/"]), false, MarkMode::Filesystem), &mut marker);
        let record = state.record(header());
        let json = record.to_json().unwrap();
        let value: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(value["version"], 1);
        assert_eq!(value["pid"], 4242);
        assert_eq!(value["mark_mode"], "filesystem");
        assert_eq!(value["heartbeat_at"], value["updated_at"]);
        assert!(value.get("fallback").is_none());
        assert_eq!(value["network_fs"], false);
        assert_eq!(value["roots"], serde_json::json!(["/"]));
        let marked_points: Vec<&str> = value["marked"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["mount_point"].as_str().unwrap())
            .collect();
        assert_eq!(marked_points, ["/", "/b"]);
        assert_eq!(value["marked"][1]["also_at"], serde_json::json!(["/a"]));
        assert_eq!(value["marked"][1]["device"], "0:30");
        assert!(value["marked"][0].get("also_at").is_none());
        assert_eq!(value["skipped"][0]["mount_point"], "/mnt/nfs");
        assert_eq!(value["skipped"][0]["rule"], "network_fs");
        assert_eq!(value["skipped"][1]["rule"], "skip_list");
        assert_eq!(value["excluded"][0]["mount_point"], "/f");
        assert_eq!(value["excluded"][0]["rule"], "fuse");
        assert_eq!(
            value["excluded"][0]["reason"],
            "FUSE needs its own permission group (follow-up)"
        );
        assert_eq!(value["failed"][0]["mount_point"], "/z");
        assert_eq!(value["failed"][0]["error"], "/z: Permission denied (os error 13)");
        assert!(json.ends_with(b"}\n"));

        let back = CoverageRecord::from_json(&json).unwrap();
        assert_eq!(back, record);
        let later = CoverageRecord {
            updated_at: chrono::DateTime::from_timestamp(1_765_000_100, 0).unwrap(),
            heartbeat_at: chrono::DateTime::from_timestamp(1_765_000_200, 0).unwrap(),
            ..record.clone()
        };
        assert!(later.same_content(&record));
        let fallback = CoverageRecord {
            mark_mode: MarkMode::Mount,
            fallback: Some(FALLBACK_NO_FILESYSTEM_MARKS.to_owned()),
            ..record.clone()
        };
        assert!(!fallback.same_content(&record));
        let value = serde_json::to_value(&fallback).unwrap();
        assert_eq!(value["mark_mode"], "mount");
        assert_eq!(value["fallback"], FALLBACK_NO_FILESYSTEM_MARKS);
    }

    /// M3: a record is out of date when its heartbeat is old; one without a
    /// heartbeat (or `excluded`) still parses and is out of date.
    #[test]
    fn coverage_record_heartbeat_age() {
        let record = MarkState::default().record(header());
        let at = |secs| chrono::DateTime::from_timestamp(1_765_000_000 + secs, 0).unwrap();
        assert_eq!(record.heartbeat_age_secs(at(5)), 5);
        assert_eq!(record.heartbeat_age_secs(at(-5)), 0);
        assert!(!record.is_stale(at(HEARTBEAT_STALE_SECS)));
        assert!(record.is_stale(at(HEARTBEAT_STALE_SECS + 1)));

        let old = br#"{"version": 1, "pid": 1, "updated_at": "2026-12-09T10:00:00Z", "mark_mode": "filesystem",
                       "roots": ["/"], "network_fs": false, "marked": [], "skipped": [], "failed": []}"#;
        let record = CoverageRecord::from_json(old).unwrap();
        assert!(record.excluded.is_empty(), "an old record has no exclusions");
        assert!(record.is_stale(chrono::Utc::now()));
    }
}
