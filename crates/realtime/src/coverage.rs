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
//! - [`fs_policy`]: the skip list, FUSE (program starts only) and network
//!   file systems (only with `realtime.network_fs = true`);
//! - [`plan`]: which file systems are in scope, deduplicated by superblock;
//! - [`MarkState::refresh`]: the diff against what is already marked, which
//!   marks new file systems, retries failed ones and forgets removed ones;
//! - [`RootScope`]: the path filter, because a filesystem mark reports the
//!   whole superblock;
//! - [`CoverageRecord`]: the lists marked, skipped (with the rule) and failed,
//!   written to [`COVERAGE_FILE`] for `sd status --verbose`.
//!
//! The module compiles on every platform so that `sd status` can read the
//! record and the logic is tested everywhere; only the Linux monitor marks.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Where the root service writes its coverage record (root, 0644, replaced
/// by rename).
pub const COVERAGE_FILE: &str = "/run/prx-sd/coverage.json";

/// Version of the record format.
pub const COVERAGE_VERSION: u32 = 1;

/// Most bytes of a coverage record a reader accepts.
pub const MAX_COVERAGE_FILE_BYTES: u64 = 4 * 1024 * 1024;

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
    let _root = fields.next()?;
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
    if mount_point.first() != Some(&b'/') || fs_type.is_empty() {
        return None;
    }
    Some(MountEntry {
        mount_id,
        parent_id,
        major,
        minor,
        mount_point,
        fs_type,
        source,
    })
}

/// The mount table, in its order (later mounts on one point stack on top).
/// Lines that do not parse are left out.
pub fn parse_mountinfo(text: &[u8]) -> Vec<MountEntry> {
    text.split(|&b| b == b'\n')
        .filter(|line| !line.is_empty())
        .filter_map(parse_mountinfo_line)
        .collect()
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

/// The configured roots, canonical, as the path filter of events.
///
/// A filesystem mark reports every event of the superblock, so an event
/// whose path is outside every root is dropped (or, for a permission event,
/// allowed at once) without a scan.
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

// ── policy ─────────────────────────────────────────────────────────────────

/// Why an in-scope file system is not marked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipRule {
    /// On the skip list: no regular executables, or not a file system.
    SkipList,
    /// A network file system while `realtime.network_fs` is false.
    NetworkFs,
}

/// Which events a mark carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarkEvents {
    /// The monitor's whole mask.
    Full,
    /// Program starts only (FUSE: no close-write, no plain open).
    ExecOnly,
}

/// What the monitor does with a file system of one type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsPolicy {
    Mark(MarkEvents),
    Skip(SkipRule),
}

/// `fuse`, `fuseblk`, or either with a subtype (`fuse.sshfs`).
fn is_fuse(fs_type: &str) -> bool {
    matches!(fs_type, "fuse" | "fuseblk") || fs_type.starts_with("fuse.") || fs_type.starts_with("fuseblk.")
}

/// The policy for `fs_type` (L0 2.2): the skip list; network file systems
/// (also as a FUSE subtype, `fuse.glusterfs`) only with `network_fs`; FUSE
/// with program starts only; everything else with the whole mask.
pub fn fs_policy(fs_type: &str, network_fs: bool) -> FsPolicy {
    if SKIP_LIST.contains(&fs_type) {
        return FsPolicy::Skip(SkipRule::SkipList);
    }
    let fuse = is_fuse(fs_type);
    let subtype = fs_type.split_once('.').map_or("", |(_, sub)| sub);
    let network = NETWORK_FS.contains(&fs_type) || (fuse && NETWORK_FS.contains(&subtype));
    if network && !network_fs {
        return FsPolicy::Skip(SkipRule::NetworkFs);
    }
    if fuse {
        FsPolicy::Mark(MarkEvents::ExecOnly)
    } else {
        FsPolicy::Mark(MarkEvents::Full)
    }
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

/// An in-scope file system to mark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    pub events: MarkEvents,
    /// Its in-scope mounts in table order; the first that can be marked
    /// through is used.
    pub mounts: Vec<MountEntry>,
}

/// The file systems in scope of a mount table.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub wanted: BTreeMap<MarkKey, Wanted>,
    pub skipped: BTreeMap<MarkKey, (MountEntry, SkipRule)>,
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
/// mounted at or below it, minus the skip list and (without `network_fs`)
/// network file systems. Deduplicated by [`MarkKey`]: bind mounts of one superblock add nothing in
/// [`MarkMode::Filesystem`].
pub fn plan(entries: &[MountEntry], scope: &RootScope, network_fs: bool, mode: MarkMode) -> Plan {
    let mut selected = std::collections::BTreeSet::new();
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
    for (_, entry) in entries.iter().enumerate().filter(|(i, _)| selected.contains(i)) {
        let key = MarkKey::of(entry, mode);
        match fs_policy(&entry.fs_type, network_fs) {
            FsPolicy::Skip(rule) => {
                out.skipped.entry(key).or_insert_with(|| (entry.clone(), rule));
            }
            FsPolicy::Mark(events) => {
                out.wanted
                    .entry(key)
                    .or_insert_with(|| Wanted {
                        events,
                        mounts: Vec::new(),
                    })
                    .mounts
                    .push(entry.clone());
            }
        }
    }
    out
}

// ── marking state ──────────────────────────────────────────────────────────

/// Places one mark through a mount point.
pub trait Marker {
    /// Mark the file system (or the mount) of `mount` with `events`; the
    /// error text on refusal.
    fn mark(&mut self, mount: &MountEntry, events: MarkEvents) -> Result<(), String>;
}

/// A marked file system in the record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkedFs {
    /// The mount point the mark went through (or, after that mount went
    /// away, another in-scope mount of the same superblock).
    pub mount_point: String,
    pub fs_type: String,
    pub source: String,
    /// `major:minor` of the superblock.
    pub device: String,
    pub events: MarkEvents,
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
}

fn other_mount_points(mounts: &[MountEntry], used: &str) -> Vec<String> {
    mounts
        .iter()
        .map(MountEntry::mount_point_lossy)
        .filter(|m| m != used)
        .collect()
}

impl MarkState {
    /// Bring the marks in line with `plan`: forget file systems no longer in
    /// scope (unmounted, or moved out of every root), mark new ones and
    /// retry failed ones through each of their mounts in turn. A file system
    /// already marked is not marked again; only the mount points shown for
    /// it are updated.
    ///
    /// Forgetting removes nothing from the kernel: a superblock that is
    /// unmounted takes its marks with it, and one that is still mounted
    /// outside the roots keeps reporting events, which the path filter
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

        for (key, wanted) in &plan.wanted {
            if let Some(fs) = self.marked.get_mut(key) {
                if !wanted.mounts.iter().any(|m| m.mount_point_lossy() == fs.mount_point)
                    && let Some(first) = wanted.mounts.first()
                {
                    fs.mount_point = first.mount_point_lossy();
                }
                fs.also_at = other_mount_points(&wanted.mounts, &fs.mount_point);
                continue;
            }
            let mut error = String::from("no mount point to mark through");
            let mut done = None;
            for mount in &wanted.mounts {
                match marker.mark(mount, wanted.events) {
                    Ok(()) => {
                        done = Some(mount);
                        break;
                    }
                    Err(e) => error = format!("{}: {e}", mount.mount_point_lossy()),
                }
            }
            if let Some(mount) = done {
                self.failed.remove(key);
                let mount_point = mount.mount_point_lossy();
                changes.marked.push(mount_point.clone());
                self.marked.insert(
                    *key,
                    MarkedFs {
                        also_at: other_mount_points(&wanted.mounts, &mount_point),
                        mount_point,
                        fs_type: mount.fs_type.clone(),
                        source: mount.source.clone(),
                        device: mount.device(),
                        events: wanted.events,
                    },
                );
            } else if let Some(first) = wanted.mounts.first() {
                let fresh = self.failed.get(key).is_none_or(|f| f.error != error);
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

    /// The coverage record of this state, sorted by mount point.
    pub fn record(&self, header: RecordHeader) -> CoverageRecord {
        let mut marked: Vec<MarkedFs> = self.marked.values().cloned().collect();
        marked.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));
        let mut skipped = self.skipped.clone();
        skipped.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));
        let mut failed: Vec<FailedFs> = self.failed.values().cloned().collect();
        failed.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));
        CoverageRecord {
            version: COVERAGE_VERSION,
            pid: header.pid,
            updated_at: header.updated_at,
            mark_mode: header.mark_mode,
            fallback: header.fallback,
            roots: header.roots,
            network_fs: header.network_fs,
            marked,
            skipped,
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
    pub updated_at: chrono::DateTime<chrono::Utc>,
    pub mark_mode: MarkMode,
    /// Why marks are per mount, when they are.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<String>,
    /// The configured roots, canonical.
    pub roots: Vec<String>,
    pub network_fs: bool,
    pub marked: Vec<MarkedFs>,
    pub skipped: Vec<SkippedFs>,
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

    /// Whether `other` has the same content, the time it was written aside.
    pub fn same_content(&self, other: &Self) -> bool {
        Self {
            updated_at: other.updated_at,
            ..self.clone()
        } == *other
    }
}

/// What the text of the fallback says.
pub const FALLBACK_NO_FILESYSTEM_MARKS: &str =
    "the kernel has no FAN_MARK_FILESYSTEM (before Linux 4.20): one mark per mount";

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
    use super::*;

    fn entry(id: u32, dev: (u32, u32), mount_point: &str, fs_type: &str) -> MountEntry {
        MountEntry {
            mount_id: id,
            parent_id: 1,
            major: dev.0,
            minor: dev.1,
            mount_point: mount_point.as_bytes().to_vec(),
            fs_type: fs_type.to_owned(),
            source: "src".to_owned(),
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
        assert_eq!(e.mount_point, b"/mnt/parent");
        assert_eq!(e.fs_type, "ext3");
        assert_eq!(e.source, "/dev/root");
        assert_eq!(e.device(), "98:0");
    }

    #[test]
    fn mountinfo_line_without_optional_fields() {
        let e = parse_mountinfo_line(b"22 1 0:21 / /proc rw,nosuid - proc proc rw").unwrap();
        assert_eq!(e.mount_point, b"/proc");
        assert_eq!(e.fs_type, "proc");
    }

    #[test]
    fn mountinfo_escapes_are_undone() {
        let line = b"40 1 0:50 / /mnt/with\\040space\\011tab\\134back rw - fuse.my\\040fs src\\040x rw";
        let e = parse_mountinfo_line(line).unwrap();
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
    }

    #[test]
    fn mountinfo_table_skips_malformed_lines() {
        let text = b"1 0 8:1 / / rw - ext4 /dev/sda1 rw\n\
                     garbage\n\
                     2 1 0:5 / /dev rw - devtmpfs udev rw\n\
                     3 1 x:5 / /bad rw - tmpfs t rw\n\
                     4 1 0:6 / relative rw - tmpfs t rw\n";
        let table = parse_mountinfo(text);
        let points: Vec<&[u8]> = table.iter().map(|e| e.mount_point.as_slice()).collect();
        assert_eq!(points, [b"/".as_slice(), b"/dev".as_slice()]);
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

    // ── policy ──

    #[test]
    fn skip_list_fuse_and_network_policy() {
        for t in ["proc", "sysfs", "cgroup2", "autofs", "fusectl", "nsfs", "mqueue"] {
            assert_eq!(fs_policy(t, true), FsPolicy::Skip(SkipRule::SkipList), "{t}");
        }
        for t in ["ext4", "xfs", "btrfs", "tmpfs", "overlay", "squashfs", "vfat"] {
            assert_eq!(fs_policy(t, false), FsPolicy::Mark(MarkEvents::Full), "{t}");
        }
        for t in ["fuse", "fuseblk", "fuse.sshfs", "fuse.gvfsd-fuse"] {
            assert_eq!(fs_policy(t, false), FsPolicy::Mark(MarkEvents::ExecOnly), "{t}");
        }
        for t in [
            "nfs",
            "nfs4",
            "cifs",
            "smb3",
            "ceph",
            "glusterfs",
            "9p",
            "afs",
            "fuse.glusterfs",
        ] {
            assert_eq!(fs_policy(t, false), FsPolicy::Skip(SkipRule::NetworkFs), "{t}");
        }
        // Network opt-in: marked, FUSE still with program starts only.
        assert_eq!(fs_policy("nfs4", true), FsPolicy::Mark(MarkEvents::Full));
        assert_eq!(fs_policy("fuse.glusterfs", true), FsPolicy::Mark(MarkEvents::ExecOnly));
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
    fn plan_under_slash_dedupes_superblocks_and_applies_the_skip_list() {
        let p = plan(&host_table(), &scope(&["/"]), false, MarkMode::Filesystem);
        let sb = |major, minor| MarkKey::Superblock { major, minor };
        let keys: Vec<MarkKey> = p.wanted.keys().copied().collect();
        assert_eq!(keys, [sb(0, 30), sb(0, 41), sb(8, 1), sb(8, 2)]);
        // /home, /srv/homebind and /home/u/sub share one superblock.
        let home = &p.wanted[&sb(8, 2)];
        let points: Vec<String> = home.mounts.iter().map(MountEntry::mount_point_lossy).collect();
        assert_eq!(points, ["/home", "/srv/homebind", "/home/u/sub"]);
        assert_eq!(p.wanted[&sb(0, 41)].events, MarkEvents::ExecOnly);
        assert_eq!(p.skipped[&sb(0, 5)].1, SkipRule::SkipList);
        assert_eq!(p.skipped[&sb(0, 40)].1, SkipRule::NetworkFs);
        assert_eq!(p.root_keys, [Some(sb(8, 1))]);
    }

    #[test]
    fn plan_takes_the_holding_file_system_and_mounts_below_only() {
        let p = plan(&host_table(), &scope(&["/home/u"]), false, MarkMode::Filesystem);
        let sb = |major, minor| MarkKey::Superblock { major, minor };
        let keys: Vec<MarkKey> = p.wanted.keys().copied().collect();
        // /home holds /home/u; sshfs and sub are below it; / and /tmp are not.
        assert_eq!(keys, [sb(0, 41), sb(8, 2)]);
        let points: Vec<String> = p.wanted[&sb(8, 2)]
            .mounts
            .iter()
            .map(MountEntry::mount_point_lossy)
            .collect();
        assert_eq!(points, ["/home", "/home/u/sub"], "the bind at /srv is out of scope");
        assert!(p.skipped.is_empty());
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
        assert_eq!(p.wanted.len(), 6);
        assert_eq!(p.root_keys, [Some(MarkKey::Mount(1))]);
    }

    // ── diff ──

    /// Records every mark; refuses the mount points in `refuse`.
    #[derive(Default)]
    struct FakeMarker {
        calls: Vec<(String, MarkEvents)>,
        refuse: Vec<String>,
    }

    impl Marker for FakeMarker {
        fn mark(&mut self, mount: &MountEntry, events: MarkEvents) -> Result<(), String> {
            let point = mount.mount_point_lossy();
            self.calls.push((point.clone(), events));
            if self.refuse.contains(&point) {
                Err("Permission denied (os error 13)".to_owned())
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
    fn refresh_marks_each_superblock_once_and_diffs_add_and_remove() {
        let mut table = host_table();
        let s = scope(&["/"]);
        let mut state = MarkState::default();
        let mut marker = FakeMarker::default();
        let changes = state.refresh(&plan(&table, &s, false, MarkMode::Filesystem), &mut marker);
        assert_eq!(changes.marked, ["/tmp", "/home/u/sshfs", "/", "/home"]);
        assert_eq!(marker.calls.len(), 4, "one mark per superblock: {:?}", marker.calls);
        assert!(
            marker
                .calls
                .contains(&("/home/u/sshfs".to_owned(), MarkEvents::ExecOnly))
        );

        // Unchanged table: nothing is marked again.
        let changes = state.refresh(&plan(&table, &s, false, MarkMode::Filesystem), &mut marker);
        assert_eq!(changes, Changes::default());
        assert_eq!(marker.calls.len(), 4);

        // A new tmpfs appears and /tmp goes away.
        table.retain(|e| e.mount_point != b"/tmp");
        table.push(entry(9, (0, 60), "/home/u/new", "tmpfs"));
        let changes = state.refresh(&plan(&table, &s, false, MarkMode::Filesystem), &mut marker);
        assert_eq!(changes.marked, ["/home/u/new"]);
        assert_eq!(changes.forgotten, ["/tmp"]);
        assert!(state.is_marked(&MarkKey::Superblock { major: 0, minor: 60 }));
        assert!(!state.is_marked(&MarkKey::Superblock { major: 0, minor: 30 }));

        // The mount the /home mark went through goes away; the superblock
        // stays marked, shown at a remaining mount point.
        table.retain(|e| e.mount_point != b"/home");
        let changes = state.refresh(&plan(&table, &s, false, MarkMode::Filesystem), &mut marker);
        assert_eq!(changes, Changes::default());
        let record = state.record(header());
        let home = record.marked.iter().find(|m| m.device == "8:2").unwrap();
        assert_eq!(home.mount_point, "/srv/homebind");
        assert_eq!(home.also_at, ["/home/u/sub"]);
    }

    #[test]
    fn refresh_tries_the_next_mount_records_failures_and_retries() {
        let table = vec![
            entry(1, (8, 1), "/", "ext4"),
            entry(2, (0, 30), "/a", "tmpfs"),
            entry(3, (0, 30), "/b", "tmpfs"),
            entry(4, (0, 31), "/c", "fuse.x"),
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
        let fuse = MarkKey::Superblock { major: 0, minor: 31 };
        assert_eq!(state.failure(&fuse), Some("/c: Permission denied (os error 13)"));

        // Same failure again: retried, not reported again.
        let changes = state.refresh(&p, &mut marker);
        assert_eq!(changes, Changes::default());
        assert_eq!(marker.calls.iter().filter(|(m, _)| m == "/c").count(), 2);

        // It succeeds later: moved from failed to marked.
        marker.refuse.clear();
        let changes = state.refresh(&p, &mut marker);
        assert_eq!(changes.marked, ["/c"]);
        assert!(state.failure(&fuse).is_none());
        assert!(state.is_marked(&fuse));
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
        assert!(value.get("fallback").is_none());
        assert_eq!(value["network_fs"], false);
        assert_eq!(value["roots"], serde_json::json!(["/"]));
        let marked_points: Vec<&str> = value["marked"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["mount_point"].as_str().unwrap())
            .collect();
        assert_eq!(marked_points, ["/", "/b", "/f"]);
        assert_eq!(value["marked"][1]["also_at"], serde_json::json!(["/a"]));
        assert_eq!(value["marked"][1]["device"], "0:30");
        assert_eq!(value["marked"][2]["events"], "exec_only");
        assert_eq!(value["marked"][0]["events"], "full");
        assert!(value["marked"][0].get("also_at").is_none());
        assert_eq!(value["skipped"][0]["mount_point"], "/mnt/nfs");
        assert_eq!(value["skipped"][0]["rule"], "network_fs");
        assert_eq!(value["skipped"][1]["rule"], "skip_list");
        assert_eq!(value["failed"][0]["mount_point"], "/z");
        assert_eq!(value["failed"][0]["error"], "/z: Permission denied (os error 13)");
        assert!(json.ends_with(b"}\n"));

        let back = CoverageRecord::from_json(&json).unwrap();
        assert_eq!(back, record);
        let later = CoverageRecord {
            updated_at: chrono::DateTime::from_timestamp(1_765_000_100, 0).unwrap(),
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
}
