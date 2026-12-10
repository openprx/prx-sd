//! The block-device stack behind a mount, for the offline-forgery rule of
//! `FS_NOTRUST` (design 1.2, revision 6.1 G3; audit round 2, R2-M2 and
//! G-R2-1).
//!
//! A filesystem whose metadata can be forged offline must not hold trust: a
//! loop device, removable or hot-pluggable media, and block devices whose
//! node a user can write. The
//! mounted device is rarely the device that carries the risk: a partition
//! of a loop device (`loop0p1`), device-mapper, LVM, md or dm-crypt over a
//! loop device or a USB disk all show a root-owned `root:disk 0660` node at
//! the top. So the whole stack is inspected:
//!
//! - for a partition, its whole-disk device as well;
//! - every device under `slaves/`, recursively, down to the leaves;
//! - every rule (loop device, removable, node owner, mode and ACL) on every
//!   device found.
//!
//! Every loop device counts as forgeable, whoever owns its backing file
//! (audit M9 of the P010 L0 re-check 2). The backing file is never looked
//! up: `loop/backing_file` is a path text, and resolving it from the service
//! can walk into a user's FUSE mount and block for good (P010 rule F-1),
//! while a lazily detached or namespaced mount makes the text name a
//! root-owned file that is not the one the loop reads. Only sysfs and the
//! device nodes under `/dev` are read.
//!
//! Anything that cannot be inspected counts as forgeable. A stack deeper
//! than [`MAX_STACK`] is final ([`NotrustReason::Uninspectable`]); a missing
//! sysfs entry, an unreadable `uevent` or a missing device node is transient
//! ([`NotrustReason::UninspectableTransient`]), so the next refresh looks
//! again (audit F-F of the B0-L2 M9 spot check).
//!
//! A node lookup that fails for any reason other than "not there" (an
//! `openat2` EAGAIN, which any user can force on a walk through `..`) gives
//! no verdict at all ([`NoVerdict`]): the entry keeps its state and a new
//! mount waits for the next refresh (audit MF-1 of the B0-L2F audit).
//!
//! The mounted device decides, never the mount source text
//! ([`mount_forge_reason`], audit F-A and F-F2): the source is whatever the
//! mounter passed, and a content-derived link (`/dev/disk/by-label/<L>`) can
//! be pointed elsewhere after the mount. btrfs reports an anonymous device,
//! so its source is mapped to a device through sysfs alone and its member
//! devices are read from `/sys/fs/btrfs/<fsid>/devices/`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::taint::{self, FileFacts, MountRec, NotrustReason};

/// Most devices inspected in one stack; a larger stack is not inspected
/// further and counts as forgeable.
pub const MAX_STACK: usize = 64;

/// Path components of a hot-plug bus (G-R2-1): a device whose sysfs path
/// runs through one of them counts as removable, whatever its `removable`
/// attribute says (most USB disks, Thunderbolt enclosures and SD readers
/// report `removable=0`).
/// MMC is handled by card type (round 4): see [`mmc_removable`].
const HOTPLUG_PREFIXES: [&str; 5] = ["usb", "ieee1394", "firewire", "thunderbolt", "memstick"];

/// Device names of network-backed block devices (round 4): nbd, Ceph rbd and
/// ATA over Ethernet (sysfs `etherd!e<shelf>.<slot>`). Their content can
/// change without any local write-open, like a network filesystem.
const NETWORK_DEV_PREFIXES: [&str; 3] = ["nbd", "rbd", "etherd"];

/// A device node as the inspector found it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeFacts {
    /// Owner, group and mode.
    pub facts: FileFacts,
    /// The node carries an extended POSIX ACL (for example udev `uaccess`).
    pub acl: bool,
}

/// The answer of one lookup beneath `/dev`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup<T> {
    /// Found, and of the kind asked for.
    Found(T),
    /// Not there, or not a block device.
    Missing,
    /// Any other failure (an `openat2` EAGAIN, an `fstat` error): no answer
    /// this time, and nothing may be concluded from it.
    Retry,
}

impl<T> Lookup<T> {
    /// The value when found.
    pub fn found(self) -> Option<T> {
        match self {
            Self::Found(v) => Some(v),
            Self::Missing | Self::Retry => None,
        }
    }
}

/// No verdict this refresh: a lookup failed in a way that says nothing about the device.
///
/// The caller leaves an existing entry as it is, does not number a new
/// mount, and counts no transient failure (B0-L2F audit MF-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoVerdict;

/// A classification: why nothing on the mount may be trusted, `None` when it
/// may be, or [`NoVerdict`].
pub type Verdict = Result<Option<NotrustReason>, NoVerdict>;

/// The block device node a mount source names, as the inspector found it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceNode {
    /// Owner, mode and ACL of the node.
    pub node: NodeFacts,
    /// `(major, minor)` of the node's `st_rdev`.
    pub rdev: (u32, u32),
}

/// What is read outside sysfs: the device nodes under `/dev` (devtmpfs,
/// where no user can mount). Nothing else is resolved by path.
pub trait Inspector {
    /// The block device node `/dev/<devname>` (the kernel's name: no `..`
    /// in the walk).
    fn node(&self, devname: &str) -> Lookup<NodeFacts>;

    /// The block device node `/dev/<rel>` that a mount source names, with
    /// its device number.
    fn source(&self, rel: &str) -> Lookup<SourceNode>;
}

/// One device of the stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackDevice {
    /// The sysfs directory name (`loop0`, `loop0p1`, `dm-0`, `sdb`).
    pub name: String,
    /// A loop device (a `loop/` attribute directory, or a `loop<N>` name).
    pub is_loop: bool,
    /// Removable or hot-pluggable: the block `removable` attribute is 1, an
    /// ancestor device reports `removable`, or the path runs through a
    /// hot-plug bus.
    pub removable: bool,
    /// The device node; `None` when it could not be inspected.
    pub node: Option<NodeFacts>,
    /// Network-backed: nbd, rbd, `AoE`, an iSCSI session or `NVMe` over fabrics.
    pub network: bool,
}

/// The inspected stack.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockStack {
    /// Every device found, the mounted one first.
    pub devices: Vec<StackDevice>,
    /// False when any part of the stack could not be inspected.
    pub complete: bool,
    /// The stack is deeper than [`MAX_STACK`]: not inspected further, for good.
    pub overflow: bool,
    /// A node lookup answered [`Lookup::Retry`].
    pub retry: bool,
}

/// A file or node is writable by a non-root user: a non-root owner, write
/// for other, or group write for a group other than root and `disk`.
///
/// Members of `disk` are treated as root (audit D6): they can write the raw
/// device under any mounted filesystem, which no B0 hook sees, so B0 cannot
/// protect an interactive user who is in `disk`. The status output must say
/// so (B0-L8).
pub const fn writable_by_non_root(f: &FileFacts, disk_gid: Option<u32>) -> bool {
    if f.uid != 0 || f.mode & 0o002 != 0 {
        return true;
    }
    let group_ok = f.gid == 0
        || match disk_gid {
            Some(g) => f.gid == g,
            None => false,
        };
    f.mode & 0o020 != 0 && !group_ok
}

/// Why the stack's metadata can be forged offline (`FS_NOTRUST`); `None`
/// when it cannot.
///
/// It can when a device is removable or hot-pluggable, is network-backed,
/// or has a node that carries an ACL or is writable by a non-root user (the
/// final reasons, which come first); when the stack was not fully inspected
/// ([`NotrustReason::Uninspectable`] for a stack deeper than [`MAX_STACK`],
/// [`NotrustReason::UninspectableTransient`] for a missing entry or node);
/// or when any device is a loop device.
///
/// [`NotrustReason::LoopBackedUnverified`] is reported only when nothing
/// else is wrong, so lifting it after a verified probe (a later batch) can
/// never lift a stack that is forgeable for another reason. A transient
/// failure never hides a final reason found on the devices that were read.
pub fn forge_reason(stack: &BlockStack, disk_gid: Option<u32>) -> Option<NotrustReason> {
    classify_stack(stack, disk_gid).unwrap_or(Some(NotrustReason::UninspectableTransient))
}

/// [`forge_reason`], with [`NoVerdict`] when a node lookup answered
/// [`Lookup::Retry`] and no final reason was found on the devices read.
pub fn classify_stack(stack: &BlockStack, disk_gid: Option<u32>) -> Verdict {
    let final_reason = stack.devices.iter().find_map(|d| match &d.node {
        _ if d.removable => Some(NotrustReason::Removable),
        _ if d.network => Some(NotrustReason::NetworkBlock),
        Some(n) if n.acl || writable_by_non_root(&n.facts, disk_gid) => Some(NotrustReason::NodeWritable),
        _ => None,
    });
    if final_reason.is_some() {
        return Ok(final_reason);
    }
    if stack.overflow {
        return Ok(Some(NotrustReason::Uninspectable));
    }
    if stack.retry {
        return Err(NoVerdict);
    }
    if !stack.complete || stack.devices.is_empty() || stack.devices.iter().any(|d| d.node.is_none()) {
        return Ok(Some(NotrustReason::UninspectableTransient));
    }
    Ok(stack
        .devices
        .iter()
        .any(|d| d.is_loop)
        .then_some(NotrustReason::LoopBackedUnverified))
}

/// A `loop<N>` device name, or a partition of one (`loop<N>p<M>`).
fn loop_name(name: &str) -> bool {
    name.strip_prefix("loop")
        .is_some_and(|r| r.chars().next().is_some_and(|ch| ch.is_ascii_digit()))
}

fn read_trimmed(p: &Path) -> Option<String> {
    std::fs::read_to_string(p).ok().map(|s| s.trim().to_owned())
}

fn devname_of(dir: &Path) -> Option<String> {
    let uevent = std::fs::read_to_string(dir.join("uevent")).ok()?;
    uevent
        .lines()
        .find_map(|l| l.strip_prefix("DEVNAME="))
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty() && !v.contains(".."))
}

fn hotplug_component(c: &str) -> bool {
    HOTPLUG_PREFIXES.iter().any(|p| c.starts_with(p))
        || c.strip_prefix("fw")
            .is_some_and(|rest| rest.chars().next().is_some_and(|ch| ch.is_ascii_digit()))
}

/// `mmc<host>:<rca>`, the sysfs directory of an MMC or SD card.
fn mmc_card_component(c: &str) -> bool {
    c.strip_prefix("mmc")
        .and_then(|r| r.split_once(':'))
        .is_some_and(|(host, rca)| {
            !host.is_empty()
                && host.chars().all(|ch| ch.is_ascii_digit())
                && !rca.is_empty()
                && rca.chars().all(|ch| ch.is_ascii_hexdigit())
        })
}

/// A device on the MMC bus is removable unless its card reports type `MMC`
/// (soldered eMMC). An SD or SDIO card, a card whose sysfs `type` cannot be
/// read, or no card directory at all counts as removable (round 4).
fn mmc_removable(rel: &Path, devices_root: &Path) -> bool {
    let mut card = devices_root.to_path_buf();
    for c in rel.components() {
        card.push(c);
        if mmc_card_component(&c.as_os_str().to_string_lossy()) {
            return read_trimmed(&card.join("type")).is_none_or(|t| t != "MMC");
        }
    }
    true
}

/// Network-backed: an nbd, rbd or `AoE` device, a device below an iSCSI
/// session (`session<n>`), or `NVMe` over fabrics (round 4).
fn network_backed(name: &str, rel: &Path) -> bool {
    let digit_after = |c: &str, p: &str| {
        c.strip_prefix(p)
            .is_some_and(|r| r.chars().next().is_some_and(|ch| ch.is_ascii_digit()))
    };
    NETWORK_DEV_PREFIXES.iter().any(|p| name.starts_with(p))
        || rel.components().any(|c| {
            let c = c.as_os_str().to_string_lossy();
            digit_after(&c, "session") || c == "nvme-fabrics"
        })
}

/// Removable or hot-pluggable: a hot-plug bus in the path below
/// `<sys>/devices`, an MMC device that is not soldered eMMC, or the device
/// or any ancestor with a `removable` attribute of `1` (block) or
/// `removable` (device core, for example an external-facing `PCIe` port
/// behind Thunderbolt).
fn removable(dev: &Path, devices_root: &Path) -> bool {
    let rel = dev.strip_prefix(devices_root).unwrap_or(dev);
    if rel
        .components()
        .any(|c| hotplug_component(&c.as_os_str().to_string_lossy()))
    {
        return true;
    }
    if rel
        .components()
        .any(|c| c.as_os_str().to_string_lossy().starts_with("mmc"))
        && mmc_removable(rel, devices_root)
    {
        return true;
    }
    let mut cur = Some(dev);
    while let Some(d) = cur {
        if !d.starts_with(devices_root) || d == devices_root {
            break;
        }
        if read_trimmed(&d.join("removable")).is_some_and(|v| v == "1" || v == "removable") {
            return true;
        }
        cur = d.parent();
    }
    false
}

/// Inspects the stack of block device `major:minor` under the sysfs root
/// `sys` (`/sys` in production).
pub fn inspect(sys: &Path, major: u32, minor: u32, insp: &dyn Inspector) -> BlockStack {
    let devices_root = std::fs::canonicalize(sys.join("devices")).unwrap_or_else(|_| sys.join("devices"));
    let mut stack = BlockStack {
        devices: Vec::new(),
        complete: true,
        overflow: false,
        retry: false,
    };
    let Ok(top) = std::fs::canonicalize(sys.join("dev/block").join(format!("{major}:{minor}"))) else {
        stack.complete = false;
        return stack;
    };
    let mut queue: Vec<PathBuf> = vec![top];
    let mut seen: HashSet<PathBuf> = HashSet::new();
    while let Some(dir) = queue.pop() {
        if !seen.insert(dir.clone()) {
            continue;
        }
        if seen.len() > MAX_STACK {
            stack.complete = false;
            stack.overflow = true;
            break;
        }
        if !dir.is_dir() {
            stack.complete = false;
            continue;
        }
        let name = dir
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        // A partition: its whole disk (the parent directory) is part of the stack.
        if dir.join("partition").exists() {
            match dir.parent() {
                Some(p) => queue.push(p.to_path_buf()),
                None => stack.complete = false,
            }
        }
        // Lower devices (device-mapper, LVM, md, dm-crypt, bcache).
        match std::fs::read_dir(dir.join("slaves")) {
            Ok(rd) => {
                for e in rd {
                    match e.ok().and_then(|e| std::fs::canonicalize(e.path()).ok()) {
                        Some(p) => queue.push(p),
                        None => stack.complete = false,
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => stack.complete = false,
        }
        // Never `loop/backing_file`: see the module documentation.
        let is_loop = loop_name(&name) || dir.join("loop").is_dir();
        let node = match devname_of(&dir).map(|n| insp.node(&n)) {
            Some(Lookup::Found(n)) => Some(n),
            Some(Lookup::Retry) => {
                stack.retry = true;
                None
            }
            Some(Lookup::Missing) | None => None,
        };
        if node.is_none() {
            stack.complete = false;
        }
        let rel = dir.strip_prefix(&devices_root).unwrap_or(&dir);
        stack.devices.push(StackDevice {
            removable: removable(&dir, &devices_root),
            network: network_backed(&name, rel),
            name,
            is_loop,
            node,
        });
    }
    stack
}

/// The stacks of several devices as one (the members of a multi-device
/// btrfs): complete only when every one is, and no more than [`MAX_STACK`]
/// devices in all.
pub fn inspect_all(sys: &Path, devs: &[(u32, u32)], insp: &dyn Inspector) -> BlockStack {
    let mut all = BlockStack {
        devices: Vec::new(),
        complete: !devs.is_empty(),
        overflow: false,
        retry: false,
    };
    for &(major, minor) in devs {
        let s = inspect(sys, major, minor, insp);
        all.complete &= s.complete;
        all.overflow |= s.overflow;
        all.retry |= s.retry;
        all.devices.extend(s.devices);
        if all.devices.len() > MAX_STACK {
            all.complete = false;
            all.overflow = true;
            break;
        }
    }
    all
}

/// `major:minor` as sysfs prints it in a `dev` attribute.
fn parse_dev(text: &str) -> Option<(u32, u32)> {
    let (major, minor) = text.trim().split_once(':')?;
    Some((major.parse().ok()?, minor.parse().ok()?))
}

/// The kernel's name of block device `dev` (`DEVNAME`, as `/dev/<name>` in
/// the devtmpfs), from sysfs.
fn kernel_name(sys: &Path, dev: (u32, u32)) -> Option<String> {
    let dir = std::fs::canonicalize(sys.join("dev/block").join(format!("{}:{}", dev.0, dev.1))).ok()?;
    devname_of(&dir)
}

/// The block device a btrfs mount source names, from sysfs alone (audit
/// MF-1: no walk under `/dev`, where a `mapper/<name>` link to `../dm-N`
/// can be made to fail with EAGAIN by any user).
///
/// Only names no user can point elsewhere count: a kernel name, read as
/// `<sys>/class/block/<name>` and confirmed by its `DEVNAME`, or
/// `mapper/<name>` where `<name>` is the `dm/name` of exactly one device in
/// `<sys>/block`. `None` when nothing in sysfs has that name.
fn source_device(sys: &Path, rel: &str) -> Option<(u32, u32)> {
    if rel.split('/').any(|c| c.is_empty() || c == "." || c == "..") {
        return None;
    }
    if let Some(name) = rel.strip_prefix("mapper/") {
        let mut found = None;
        for e in std::fs::read_dir(sys.join("block")).ok()? {
            let dir = e.ok()?.path();
            if read_trimmed(&dir.join("dm/name")).is_some_and(|n| n == name) {
                if found.is_some() {
                    return None; // two devices with one dm name: never pick one
                }
                found = Some(parse_dev(&read_trimmed(&dir.join("dev"))?)?);
            }
        }
        return found;
    }
    // sysfs spells a `/` in a kernel name as `!` (`cciss!c0d0`).
    let dev = parse_dev(&read_trimmed(
        &sys.join("class/block").join(rel.replace('/', "!")).join("dev"),
    )?)?;
    (kernel_name(sys, dev)? == rel).then_some(dev)
}

/// The member devices of the mounted btrfs filesystem that holds `dev`.
///
/// They are read from `<sys>/fs/btrfs/<fsid>/devices/` (sysfs lists only
/// mounted btrfs filesystems there). `None` when no mounted btrfs lists the
/// device, or the member list of the one that does cannot be read in full.
pub fn btrfs_members(sys: &Path, dev: (u32, u32)) -> Option<Vec<(u32, u32)>> {
    for fsid in std::fs::read_dir(sys.join("fs/btrfs")).ok()? {
        let Ok(fsid) = fsid else { continue };
        let Ok(devices) = std::fs::read_dir(fsid.path().join("devices")) else {
            continue; // `features/` and the like
        };
        let mut members = Vec::new();
        let mut complete = true;
        for e in devices {
            match e
                .ok()
                .and_then(|e| read_trimmed(&e.path().join("dev")))
                .and_then(|t| parse_dev(&t))
            {
                Some(d) => members.push(d),
                None => complete = false,
            }
        }
        if members.contains(&dev) {
            return (complete && members.len() <= MAX_STACK).then_some(members);
        }
    }
    None
}

/// The part of a mount source below `/dev/`: the only sources the
/// classifier looks up, and only through the [`Inspector`].
pub fn dev_source(source: &str) -> Option<&str> {
    source.strip_prefix("/dev/").filter(|r| !r.is_empty())
}

/// Why nothing on the mount may be trusted (`FS_NOTRUST`); `None` when it may be.
///
/// It may not be for a type outside the allowlist, or a block-backed
/// filesystem whose device stack can be forged offline, contains a loop
/// device, or cannot be inspected (design 1.2, G3; audit round 2, R2-M2 and
/// G-R2-1; P010 L0 re-check 2, M9; B0-L2 M9 spot check F-A; B0-L2F audit
/// MF-1 and F-F2). [`NoVerdict`] when a node lookup gave no answer.
///
/// The mounted device decides, never the source text:
///
/// - A real device number (`major != 0`) is inspected as such. A source node
///   under `/dev` is checked as well (owner, mode, ACL) only when it is that
///   very device. When the source names another device, or its lookup fails
///   in any way, the source is ignored: the mounted device's own node, found
///   by its kernel name, is checked in the stack.
/// - An anonymous device is inspected only for btrfs. Its source is mapped
///   to a device through sysfs alone ([`source_device`]); a content-derived
///   link under `disk/` is final [`NotrustReason::Uninspectable`]. Every
///   member of the filesystem that holds that device is inspected.
///
/// Reads sysfs, and nodes through `insp` only; it may take a while on a deep
/// stack, so callers run it without holding any lock.
pub fn mount_forge_reason(sys: &Path, m: &MountRec, insp: &dyn Inspector, disk_gid: Option<u32>) -> Verdict {
    if taint::fs_type_notrust(&m.fstype) {
        return Ok(Some(NotrustReason::FsType));
    }
    if !taint::fs_type_block_backed(&m.fstype) {
        return Ok(None); // tmpfs: no device to forge
    }
    let rel = dev_source(&m.source);
    let kdev = (m.kdev >> 20, m.kdev & 0x000f_ffff);
    if kdev.0 != 0 {
        if let Some(Lookup::Found(s)) = rel.map(|r| insp.source(r))
            && s.rdev == kdev
            && (s.node.acl || writable_by_non_root(&s.node.facts, disk_gid))
        {
            return Ok(Some(NotrustReason::NodeWritable));
        }
        return classify_stack(&inspect(sys, kdev.0, kdev.1, insp), disk_gid);
    }
    if m.fstype != "btrfs" {
        return Ok(Some(NotrustReason::Uninspectable));
    }
    let Some(rel) = rel.filter(|r| !r.starts_with("disk/")) else {
        return Ok(Some(NotrustReason::Uninspectable));
    };
    let Some(dev) = source_device(sys, rel) else {
        return Ok(Some(NotrustReason::UninspectableTransient));
    };
    let Some(members) = btrfs_members(sys, dev) else {
        return Ok(Some(NotrustReason::UninspectableTransient));
    };
    classify_stack(&inspect_all(sys, &members, insp), disk_gid)
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use std::collections::HashMap;
    use std::os::unix::fs::symlink;

    const ROOT_DISK: FileFacts = FileFacts {
        uid: 0,
        gid: 6,
        mode: 0o660,
    };
    const DISK_GID: Option<u32> = Some(6);

    /// Nodes by name; every node defaults to `root:disk 0660`. Mount sources
    /// resolve only through `sources`.
    #[derive(Default)]
    struct Fake {
        nodes: HashMap<String, NodeFacts>,
        missing_nodes: HashSet<String>,
        /// Node lookups that fail with something other than "not there" (EAGAIN).
        retry_nodes: HashSet<String>,
        sources: HashMap<String, SourceNode>,
        retry_sources: HashSet<String>,
    }

    impl Fake {
        /// `/dev/<rel>` resolves to device `rdev`, a `root:disk 0660` node.
        fn source_to(&mut self, rel: &str, rdev: (u32, u32)) {
            self.sources.insert(
                rel.to_owned(),
                SourceNode {
                    node: NodeFacts {
                        facts: ROOT_DISK,
                        acl: false,
                    },
                    rdev,
                },
            );
        }
    }

    fn mount(kdev: u32, fstype: &str, source: &str) -> MountRec {
        MountRec {
            mount_id: 40,
            kdev,
            fstype: fstype.to_owned(),
            mount_point: "/mnt".to_owned(),
            source: source.to_owned(),
        }
    }

    fn forgeable(stack: &BlockStack, disk_gid: Option<u32>) -> bool {
        forge_reason(stack, disk_gid).is_some()
    }

    impl Inspector for Fake {
        fn node(&self, devname: &str) -> Lookup<NodeFacts> {
            if self.retry_nodes.contains(devname) {
                return Lookup::Retry;
            }
            if self.missing_nodes.contains(devname) {
                return Lookup::Missing;
            }
            Lookup::Found(self.nodes.get(devname).copied().unwrap_or(NodeFacts {
                facts: ROOT_DISK,
                acl: false,
            }))
        }

        fn source(&self, rel: &str) -> Lookup<SourceNode> {
            if self.retry_sources.contains(rel) {
                return Lookup::Retry;
            }
            self.sources.get(rel).copied().map_or(Lookup::Missing, Lookup::Found)
        }
    }

    /// A fake sysfs tree.
    struct Sys {
        dir: tempfile::TempDir,
    }

    impl Sys {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(dir.path().join("dev/block")).unwrap();
            std::fs::create_dir_all(dir.path().join("devices")).unwrap();
            Self { dir }
        }

        fn root(&self) -> &Path {
            self.dir.path()
        }

        /// A device at `devices/<rel>` with node name `name`, registered as `major:minor`.
        fn dev(&self, rel: &str, major: u32, minor: u32) -> PathBuf {
            let d = self.root().join("devices").join(rel);
            std::fs::create_dir_all(&d).unwrap();
            let name = d.file_name().unwrap().to_string_lossy().into_owned();
            std::fs::write(
                d.join("uevent"),
                format!("MAJOR={major}\nMINOR={minor}\nDEVNAME={name}\n"),
            )
            .unwrap();
            std::fs::write(d.join("dev"), format!("{major}:{minor}\n")).unwrap();
            symlink(&d, self.root().join(format!("dev/block/{major}:{minor}"))).unwrap();
            for dir in ["class/block", "block"] {
                std::fs::create_dir_all(self.root().join(dir)).unwrap();
                symlink(&d, self.root().join(dir).join(&name)).unwrap();
            }
            d
        }

        fn partition(&self, rel: &str, major: u32, minor: u32) -> PathBuf {
            let d = self.dev(rel, major, minor);
            std::fs::write(d.join("partition"), "1\n").unwrap();
            d
        }

        fn loop_backing(dev: &Path, file: &str) {
            std::fs::create_dir_all(dev.join("loop")).unwrap();
            std::fs::write(dev.join("loop/backing_file"), format!("{file}\n")).unwrap();
        }

        fn slave(upper: &Path, lower: &Path) {
            std::fs::create_dir_all(upper.join("slaves")).unwrap();
            symlink(lower, upper.join("slaves").join(lower.file_name().unwrap())).unwrap();
        }

        fn attr(dev: &Path, name: &str, value: &str) {
            std::fs::write(dev.join(name), format!("{value}\n")).unwrap();
        }

        /// A mounted btrfs filesystem `fsid` over `members`, as
        /// `fs/btrfs/<fsid>/devices/<name>` links to the device directories.
        fn btrfs(&self, fsid: &str, members: &[&Path]) {
            std::fs::create_dir_all(self.root().join("fs/btrfs/features")).unwrap();
            let d = self.root().join("fs/btrfs").join(fsid).join("devices");
            std::fs::create_dir_all(&d).unwrap();
            for m in members {
                symlink(m, d.join(m.file_name().unwrap())).unwrap();
            }
        }

        fn mount_reason(&self, m: &MountRec, fake: &Fake) -> Option<NotrustReason> {
            self.mount_verdict(m, fake).unwrap()
        }

        fn mount_verdict(&self, m: &MountRec, fake: &Fake) -> Verdict {
            mount_forge_reason(self.root(), m, fake, DISK_GID)
        }

        fn classify(&self, major: u32, minor: u32, fake: &Fake) -> bool {
            self.reason(major, minor, fake).is_some()
        }

        fn reason(&self, major: u32, minor: u32, fake: &Fake) -> Option<NotrustReason> {
            forge_reason(&inspect(self.root(), major, minor, fake), DISK_GID)
        }
    }

    const LOOP: Option<NotrustReason> = Some(NotrustReason::LoopBackedUnverified);

    #[test]
    fn fixed_disk_partition_is_trusted() {
        let sys = Sys::new();
        let disk = sys.dev("pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0/block/sda", 8, 0);
        Sys::attr(&disk, "removable", "0");
        sys.partition(
            "pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0/block/sda/sda1",
            8,
            1,
        );
        let fake = Fake::default();
        let stack = inspect(sys.root(), 8, 1, &fake);
        assert!(stack.complete);
        assert_eq!(stack.devices.len(), 2, "the partition and its whole disk");
        assert!(!forgeable(&stack, DISK_GID));
        assert!(stack.devices.iter().all(|d| !d.is_loop));
    }

    #[test]
    fn loop_partition_of_user_image_not_trusted() {
        // loop0p1 has no loop/ directory of its own: its whole disk is in the stack.
        let sys = Sys::new();
        let lo = sys.dev("virtual/block/loop0", 7, 0);
        Sys::loop_backing(&lo, "/home/u/disk.img");
        sys.partition("virtual/block/loop0/loop0p1", 259, 0);
        assert_eq!(sys.reason(259, 0, &Fake::default()), LOOP, "loop0p1 of a user image");
    }

    #[test]
    fn dm_and_lvm_on_user_loop_not_trusted() {
        let sys = Sys::new();
        let lo = sys.dev("virtual/block/loop3", 7, 3);
        Sys::loop_backing(&lo, "/home/u/lvm.img");
        let pv = sys.partition("virtual/block/loop3/loop3p1", 259, 3);
        let crypt = sys.dev("virtual/block/dm-0", 253, 0);
        Sys::slave(&crypt, &pv);
        let lv = sys.dev("virtual/block/dm-1", 253, 1);
        Sys::slave(&lv, &crypt);
        let stack = inspect(sys.root(), 253, 1, &Fake::default());
        let names: HashSet<&str> = stack.devices.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["dm-1", "dm-0", "loop3p1", "loop3"].into_iter().collect());
        assert_eq!(
            forge_reason(&stack, DISK_GID),
            LOOP,
            "LVM over dm-crypt over a loop partition"
        );
    }

    #[test]
    fn dm_crypt_and_lvm_on_removable_not_trusted() {
        let sys = Sys::new();
        // A USB disk reporting removable=0, as most do (G-R2-1).
        let usb = sys.dev(
            "pci0000:00/0000:00:14.0/usb2/2-1/2-1:1.0/host6/target6:0:0/6:0:0:0/block/sdb",
            8,
            16,
        );
        Sys::attr(&usb, "removable", "0");
        let part = sys.partition(
            "pci0000:00/0000:00:14.0/usb2/2-1/2-1:1.0/host6/target6:0:0/6:0:0:0/block/sdb/sdb1",
            8,
            17,
        );
        let crypt = sys.dev("virtual/block/dm-2", 253, 2);
        Sys::slave(&crypt, &part);
        let lv = sys.dev("virtual/block/dm-3", 253, 3);
        Sys::slave(&lv, &crypt);
        assert!(
            sys.classify(253, 3, &Fake::default()),
            "LVM over dm-crypt over a USB disk"
        );
    }

    #[test]
    fn removable_media_not_trusted() {
        let sys = Sys::new();
        let sd = sys.dev("platform/fe320000.mmc/mmc_host/mmc1/mmc1:0001/block/mmcblk1", 179, 0);
        Sys::attr(&sd, "removable", "0");
        Sys::attr(
            &sys.root().join("devices/platform/fe320000.mmc/mmc_host/mmc1/mmc1:0001"),
            "type",
            "SD",
        );
        assert!(sys.classify(179, 0, &Fake::default()), "SD card behind an mmc host");

        let emmc = sys.dev("platform/fe330000.mmc/mmc_host/mmc0/mmc0:0001/block/mmcblk0", 179, 32);
        Sys::attr(&emmc, "removable", "0");
        Sys::attr(
            &sys.root().join("devices/platform/fe330000.mmc/mmc_host/mmc0/mmc0:0001"),
            "type",
            "MMC",
        );
        assert!(!sys.classify(179, 32, &Fake::default()), "control: soldered eMMC");
        sys.partition(
            "platform/fe330000.mmc/mmc_host/mmc0/mmc0:0001/block/mmcblk0/mmcblk0p2",
            179,
            34,
        );
        assert!(!sys.classify(179, 34, &Fake::default()), "control: an eMMC partition");

        let unknown = sys.dev("platform/fe340000.mmc/mmc_host/mmc2/mmc2:aaaa/block/mmcblk2", 179, 64);
        Sys::attr(&unknown, "removable", "0");
        assert!(sys.classify(179, 64, &Fake::default()), "card type cannot be read");

        let fixed = sys.dev("pci0000:00/0000:00:1d.0/0000:3c:00.0/nvme/nvme0/nvme0n1", 259, 9);
        Sys::attr(&fixed, "removable", "0");
        assert!(!sys.classify(259, 9, &Fake::default()), "control: internal NVMe");

        // Thunderbolt NVMe: no bus name in the path, but an external-facing port.
        let tb = sys.dev("pci0000:00/0000:00:07.0/0000:05:00.0/nvme/nvme1/nvme1n1", 259, 10);
        Sys::attr(&tb, "removable", "0");
        Sys::attr(
            &sys.root().join("devices/pci0000:00/0000:00:07.0"),
            "removable",
            "removable",
        );
        assert!(
            sys.classify(259, 10, &Fake::default()),
            "behind an external-facing port"
        );

        let floppy = sys.dev("platform/floppy.0/block/fd0", 2, 0);
        Sys::attr(&floppy, "removable", "1");
        assert!(sys.classify(2, 0, &Fake::default()), "sysfs removable=1");

        let fw = sys.dev(
            "pci0000:00/0000:00:1e.0/fw1/fw1.0/host9/target9:0:0/9:0:0:0/block/sdz",
            65,
            144,
        );
        Sys::attr(&fw, "removable", "0");
        assert!(sys.classify(65, 144, &Fake::default()), "FireWire");
    }

    #[test]
    fn network_block_devices_are_forgeable() {
        let sys = Sys::new();
        sys.dev("virtual/block/nbd0", 43, 0);
        assert!(sys.classify(43, 0, &Fake::default()), "nbd");
        sys.dev("virtual/block/rbd0", 252, 0);
        assert!(sys.classify(252, 0, &Fake::default()), "Ceph rbd");
        sys.dev("virtual/block/etherd!e0.1", 152, 16);
        assert!(sys.classify(152, 16, &Fake::default()), "ATA over Ethernet");
        let iscsi = sys.dev("platform/host7/session3/target7:0:0/7:0:0:1/block/sdq", 65, 0);
        Sys::attr(&iscsi, "removable", "0");
        assert!(sys.classify(65, 0, &Fake::default()), "iSCSI session");
        sys.dev("virtual/nvme-fabrics/ctl/nvme4/nvme4n1", 259, 40);
        assert!(sys.classify(259, 40, &Fake::default()), "NVMe over fabrics");
        // LVM on top of an nbd device.
        let nbd1 = sys.dev("virtual/block/nbd1", 43, 32);
        let lv = sys.dev("virtual/block/dm-9", 253, 9);
        Sys::slave(&lv, &nbd1);
        assert!(sys.classify(253, 9, &Fake::default()), "LVM over nbd");
        assert!(!network_backed(
            "sda",
            Path::new("pci0000:00/ata1/host0/target0:0:0/0:0:0:0/block/sda")
        ));
        assert!(!network_backed("sessionless", Path::new("virtual/block/sessionless")));
    }

    #[test]
    fn user_owned_loop_image_not_trusted() {
        let sys = Sys::new();
        let lo = sys.dev("virtual/block/loop1", 7, 1);
        Sys::loop_backing(&lo, "/home/u/a.img");
        assert_eq!(sys.reason(7, 1, &Fake::default()), LOOP);
    }

    #[test]
    fn every_loop_is_untrusted_whatever_its_backing_text() {
        // Audit M9: the backing_file text is never resolved, so neither a
        // root-owned path in it (a spoof through a lazily detached mount) nor a
        // path into a stalled FUSE mount changes or delays the answer.
        let sys = Sys::new();
        let root_img = sys.dev("virtual/block/loop4", 7, 4);
        Sys::loop_backing(&root_img, "/var/lib/snapd/snaps/core_1.snap");
        assert_eq!(sys.reason(7, 4, &Fake::default()), LOOP, "a root-owned path");
        // A FIFO in place of the image: an open would block. It is never opened
        // or looked up.
        let fifo = sys.root().join("stall");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        let fifo_img = sys.dev("virtual/block/loop5", 7, 5);
        Sys::loop_backing(&fifo_img, &fifo.to_string_lossy());
        assert_eq!(sys.reason(7, 5, &Fake::default()), LOOP, "a path that would block");
        // No backing text at all, and no loop/ directory (a bare loop<N> name).
        sys.dev("virtual/block/loop6", 7, 6);
        assert_eq!(sys.reason(7, 6, &Fake::default()), LOOP, "a bare loop name");
        // A loop under otherwise trusted storage still wins: dm over a fixed disk and a loop.
        let disk = sys.dev(
            "pci0000:00/0000:00:17.0/ata3/host2/target2:0:0/2:0:0:0/block/sdd",
            8,
            48,
        );
        let dm = sys.dev("virtual/block/dm-6", 253, 6);
        Sys::slave(&dm, &disk);
        assert_eq!(
            sys.reason(253, 6, &Fake::default()),
            None,
            "control: dm over a fixed disk"
        );
        Sys::slave(&dm, &root_img);
        assert_eq!(sys.reason(253, 6, &Fake::default()), LOOP, "dm with a loop leg");
    }

    #[test]
    fn final_reasons_win_over_loop_backed_unverified() {
        // Only loop_backed_unverified may be lifted by a later verified probe, so
        // a loop stack that is forgeable for another reason must report that one.
        let sys = Sys::new();
        let lo = sys.dev("virtual/block/loop7", 7, 7);
        let mut fake = Fake::default();
        fake.nodes.insert(
            "loop7".into(),
            NodeFacts {
                facts: ROOT_DISK,
                acl: true,
            },
        );
        assert_eq!(
            sys.reason(7, 7, &fake),
            Some(NotrustReason::NodeWritable),
            "a uaccess ACL"
        );
        fake.missing_nodes.insert("loop7".into());
        assert_eq!(
            sys.reason(7, 7, &fake),
            Some(NotrustReason::UninspectableTransient),
            "no node: looked up again at the next refresh"
        );
        // LVM over a loop leg and a USB disk.
        let usb = sys.dev("pci0000:00/0000:00:14.0/usb3/3-1/3-1:1.0/host8/block/sdg", 8, 96);
        let lv = sys.dev("virtual/block/dm-8", 253, 8);
        Sys::slave(&lv, &lo);
        Sys::slave(&lv, &usb);
        let fake = Fake::default();
        assert_eq!(sys.reason(253, 8, &fake), Some(NotrustReason::Removable), "a USB leg");
        sys.dev("virtual/block/nbd3", 43, 96);
        let lv2 = sys.dev("virtual/block/dm-10", 253, 10);
        Sys::slave(&lv2, &lo);
        Sys::slave(&lv2, &sys.root().join("devices/virtual/block/nbd3"));
        assert_eq!(
            sys.reason(253, 10, &fake),
            Some(NotrustReason::NetworkBlock),
            "an nbd leg"
        );
        assert!(NotrustReason::LoopBackedUnverified.lifted_by_verification());
        assert!(!NotrustReason::NodeWritable.lifted_by_verification());
    }

    #[test]
    fn reasons_name_the_risk() {
        let sys = Sys::new();
        sys.dev("pci0000:00/0000:00:14.0/usb1/1-1/1-1:1.0/host5/block/sde", 8, 64);
        assert_eq!(sys.reason(8, 64, &Fake::default()), Some(NotrustReason::Removable));
        sys.dev("virtual/block/nbd2", 43, 64);
        assert_eq!(sys.reason(43, 64, &Fake::default()), Some(NotrustReason::NetworkBlock));
        let disk = sys.dev(
            "pci0000:00/0000:00:17.0/ata4/host3/target3:0:0/3:0:0:0/block/sdf",
            8,
            80,
        );
        Sys::attr(&disk, "removable", "0");
        let mut fake = Fake::default();
        fake.nodes.insert(
            "sdf".into(),
            NodeFacts {
                facts: ROOT_DISK,
                acl: true,
            },
        );
        assert_eq!(sys.reason(8, 80, &fake), Some(NotrustReason::NodeWritable));
        assert_eq!(sys.reason(8, 99, &fake), Some(NotrustReason::UninspectableTransient));
    }

    #[test]
    fn transient_failure_never_hides_a_final_reason() {
        // Audit F-F: a node that cannot be found now is transient, but a USB leg
        // found in the same stack is final and wins.
        let sys = Sys::new();
        let usb = sys.dev("pci0000:00/0000:00:14.0/usb4/4-1/4-1:1.0/host9/block/sdh", 8, 112);
        let disk = sys.dev(
            "pci0000:00/0000:00:17.0/ata5/host4/target4:0:0/4:0:0:0/block/sdi",
            8,
            128,
        );
        let lv = sys.dev("virtual/block/dm-11", 253, 11);
        Sys::slave(&lv, &usb);
        Sys::slave(&lv, &disk);
        let mut fake = Fake::default();
        fake.missing_nodes.insert("sdi".into());
        assert_eq!(sys.reason(253, 11, &fake), Some(NotrustReason::Removable));
        // Without the USB leg the missing node is transient.
        let lv2 = sys.dev("virtual/block/dm-12", 253, 12);
        Sys::slave(&lv2, &disk);
        assert_eq!(sys.reason(253, 12, &fake), Some(NotrustReason::UninspectableTransient));
        // A stack too deep to walk is final.
        let deep = BlockStack {
            devices: Vec::new(),
            complete: false,
            overflow: true,
            retry: false,
        };
        assert_eq!(forge_reason(&deep, DISK_GID), Some(NotrustReason::Uninspectable));
    }

    #[test]
    fn lookup_without_an_answer_gives_no_verdict() {
        // B0-L2F audit MF-1: an EAGAIN says nothing about the device. It never
        // becomes a transient (counted) failure, and never hides a final reason.
        let sys = Sys::new();
        let disk = sys.dev(
            "pci0000:00/0000:00:17.0/ata6/host5/target5:0:0/5:0:0:0/block/sdj",
            8,
            144,
        );
        Sys::attr(&disk, "removable", "0");
        let dm = sys.dev("virtual/block/dm-13", 253, 13);
        Sys::slave(&dm, &disk);
        let on_dm = mount(taint::kernel_dev(253, 13), "ext4", "/dev/mapper/vg-root");
        let mut fake = Fake::default();
        assert_eq!(sys.mount_verdict(&on_dm, &fake), Ok(None), "control: clean");
        fake.retry_nodes.insert("sdj".into());
        assert_eq!(
            sys.mount_verdict(&on_dm, &fake),
            Err(NoVerdict),
            "a lower node without an answer"
        );
        assert!(inspect(sys.root(), 253, 13, &fake).retry);
        assert_eq!(
            sys.reason(253, 13, &fake),
            Some(NotrustReason::UninspectableTransient),
            "forge_reason alone stays fail-closed"
        );
        // A final reason found on the devices read still wins.
        let usb = sys.dev("pci0000:00/0000:00:14.0/usb5/5-1/5-1:1.0/host10/block/sdk", 8, 160);
        let lv = sys.dev("virtual/block/dm-14", 253, 14);
        Sys::slave(&lv, &usb);
        Sys::slave(&lv, &disk);
        let on_lv = mount(taint::kernel_dev(253, 14), "ext4", "/dev/dm-14");
        assert_eq!(sys.mount_verdict(&on_lv, &fake), Ok(Some(NotrustReason::Removable)));
        // "Not there" is still transient.
        fake.retry_nodes.clear();
        fake.missing_nodes.insert("sdj".into());
        assert_eq!(
            sys.mount_verdict(&on_dm, &fake),
            Ok(Some(NotrustReason::UninspectableTransient))
        );
    }

    #[test]
    fn mounted_device_decides_not_the_source_text() {
        // Audit F-A: the source is the text the mounter passed. A by-label link
        // that a user relabels to point at a fixed partition must not make the
        // loop's superblock trusted.
        let sys = Sys::new();
        let lo = sys.dev("virtual/block/loop0", 7, 0);
        Sys::loop_backing(&lo, "/home/u/disk.img");
        let disk = sys.dev("pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0/block/sda", 8, 0);
        Sys::attr(&disk, "removable", "0");
        sys.partition(
            "pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0/block/sda/sda1",
            8,
            1,
        );
        let on_loop = mount(taint::kernel_dev(7, 0), "ext4", "/dev/disk/by-label/L");
        let mut fake = Fake::default();
        fake.source_to("disk/by-label/L", (8, 1));
        assert_eq!(
            sys.mount_reason(&on_loop, &fake),
            LOOP,
            "relabelled: the link names a fixed partition; the mounted loop decides (F-F2)"
        );
        fake.source_to("disk/by-label/L", (7, 0));
        assert_eq!(sys.mount_reason(&on_loop, &fake), LOOP, "the link names the loop again");
        fake.sources.clear();
        assert_eq!(
            sys.mount_reason(&on_loop, &fake),
            LOOP,
            "no source node: the mounted device alone"
        );
        // The fixed partition itself.
        let on_disk = mount(taint::kernel_dev(8, 1), "ext4", "/dev/sda1");
        fake.source_to("sda1", (8, 1));
        assert_eq!(sys.mount_reason(&on_disk, &fake), None, "control: a fixed partition");
        // Its source node is checked when it is that device...
        fake.sources.insert(
            "sda1".into(),
            SourceNode {
                node: NodeFacts {
                    facts: ROOT_DISK,
                    acl: true,
                },
                rdev: (8, 1),
            },
        );
        assert_eq!(sys.mount_reason(&on_disk, &fake), Some(NotrustReason::NodeWritable));
        // ...and ignored when it is another device: it says nothing of the mount.
        fake.sources.insert(
            "sda1".into(),
            SourceNode {
                node: NodeFacts {
                    facts: ROOT_DISK,
                    acl: true,
                },
                rdev: (7, 0),
            },
        );
        assert_eq!(
            sys.mount_reason(&on_disk, &fake),
            None,
            "a source naming another device is ignored"
        );
        // A source lookup that fails (EAGAIN through a `..` link) is ignored too:
        // the mounted device's own node is found by its kernel name.
        fake.retry_sources.insert("sda1".into());
        assert_eq!(sys.mount_verdict(&on_disk, &fake), Ok(None));
        // Types.
        let fake = Fake::default();
        assert_eq!(
            sys.mount_reason(&mount(taint::kernel_dev(0, 60), "fuse", "/dev/sda1"), &fake),
            Some(NotrustReason::FsType)
        );
        assert_eq!(
            sys.mount_reason(&mount(taint::kernel_dev(0, 61), "tmpfs", "tmpfs"), &fake),
            None
        );
        assert_eq!(
            sys.mount_reason(&mount(taint::kernel_dev(0, 62), "ext4", "/dev/sda1"), &fake),
            Some(NotrustReason::Uninspectable),
            "an anonymous device that is not btrfs"
        );
    }

    #[test]
    fn btrfs_members_read_from_sysfs() {
        // Audit F-A: btrfs mounts report an anonymous device; every member of
        // the filesystem that holds the source device is inspected.
        let sys = Sys::new();
        let fixed = |name: &str, minor: u32| {
            let d = sys.dev(
                &format!("pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0/block/{name}"),
                8,
                minor,
            );
            Sys::attr(&d, "removable", "0");
            d
        };
        let root_disk = fixed("sda2", 2);
        let multi_first = fixed("sdc1", 33);
        let sdd = fixed("sdd", 48);
        let loop2 = sys.dev("virtual/block/loop2", 7, 2);
        let loop3 = sys.dev("virtual/block/loop3", 7, 3);
        let dm0 = sys.dev("virtual/block/dm-0", 253, 0);
        Sys::slave(&dm0, &sdd);
        std::fs::create_dir_all(dm0.join("dm")).unwrap();
        Sys::attr(&dm0.join("dm"), "name", "luks-1");
        sys.btrfs("aaaa-root", &[&root_disk]);
        sys.btrfs("bbbb-multi", &[&multi_first, &loop2]);
        sys.btrfs("cccc-image", &[&loop3]);
        sys.btrfs("dddd-crypt", &[&dm0]);
        // btrfs sources are mapped through sysfs alone: no source lookup under /dev.
        let mut fake = Fake::default();
        fake.retry_sources
            .extend(["sda2", "mapper/luks-1", "dm-0"].map(String::from));
        let btrfs = |minor: u32, source: &str| mount(taint::kernel_dev(0, minor), "btrfs", source);
        assert_eq!(
            sys.mount_reason(&btrfs(45, "/dev/sda2"), &fake),
            None,
            "fixed single disk"
        );
        assert_eq!(
            sys.mount_reason(&btrfs(46, "/dev/sdc1"), &fake),
            LOOP,
            "a second member is a loop device"
        );
        assert_eq!(sys.mount_reason(&btrfs(47, "/dev/loop3"), &fake), LOOP);
        assert_eq!(
            sys.mount_reason(&btrfs(48, "/dev/mapper/luks-1"), &fake),
            None,
            "a dm-crypt member named by its dm name"
        );
        assert_eq!(sys.mount_reason(&btrfs(48, "/dev/dm-0"), &fake), None);
        assert_eq!(
            sys.mount_reason(&btrfs(48, "/dev/mapper/other"), &fake),
            Some(NotrustReason::UninspectableTransient),
            "no device holds that dm name"
        );
        // Relabel: the image's filesystem was mounted through a by-label link
        // that now names the fixed root disk, a member of another btrfs.
        assert_eq!(
            sys.mount_reason(&btrfs(47, "/dev/disk/by-label/L"), &fake),
            Some(NotrustReason::Uninspectable),
            "a content-derived link never names a btrfs mount"
        );
        assert_eq!(
            sys.mount_reason(&btrfs(49, "none"), &fake),
            Some(NotrustReason::Uninspectable),
            "no source under /dev"
        );
        assert_eq!(
            sys.mount_reason(&btrfs(45, "/dev/sdz9"), &fake),
            Some(NotrustReason::UninspectableTransient),
            "no device of that name in sysfs now"
        );
        assert_eq!(
            sys.mount_reason(&btrfs(45, "/dev/../sda2"), &fake),
            Some(NotrustReason::UninspectableTransient),
            "a source with a `..` component names nothing"
        );
        // A device no mounted btrfs lists, and a member list with a dangling link.
        fixed("sde", 64);
        assert_eq!(
            sys.mount_reason(&btrfs(50, "/dev/sde"), &fake),
            Some(NotrustReason::UninspectableTransient)
        );
        let sdf = fixed("sdf", 80);
        sys.btrfs("eeee-partial", &[&sdf]);
        symlink(
            sys.root().join("devices/virtual/block/gone"),
            sys.root().join("fs/btrfs/eeee-partial/devices/gone"),
        )
        .unwrap();
        assert_eq!(
            sys.mount_reason(&btrfs(51, "/dev/sdf"), &fake),
            Some(NotrustReason::UninspectableTransient)
        );
        // A member node lookup without an answer gives no verdict, never a transient one.
        fake.retry_nodes.insert("sda2".into());
        assert_eq!(sys.mount_verdict(&btrfs(45, "/dev/sda2"), &fake), Err(NoVerdict));
        let mut members = btrfs_members(sys.root(), (7, 2)).unwrap();
        members.sort_unstable();
        assert_eq!(members, [(7, 2), (8, 33)], "found through any member");
    }

    #[test]
    fn node_rules_apply_to_every_device_in_the_stack() {
        let sys = Sys::new();
        let disk = sys.dev(
            "pci0000:00/0000:00:17.0/ata2/host1/target1:0:0/1:0:0:0/block/sdc",
            8,
            32,
        );
        let dm = sys.dev("virtual/block/dm-5", 253, 5);
        Sys::slave(&dm, &disk);
        let mut fake = Fake::default();
        assert!(!sys.classify(253, 5, &fake), "control");
        fake.nodes.insert(
            "sdc".into(),
            NodeFacts {
                facts: ROOT_DISK,
                acl: true,
            },
        );
        assert!(sys.classify(253, 5, &fake), "a uaccess ACL on the lower disk");
        fake.nodes.insert(
            "sdc".into(),
            NodeFacts {
                facts: FileFacts {
                    uid: 1000,
                    gid: 6,
                    mode: 0o660,
                },
                acl: false,
            },
        );
        assert!(sys.classify(253, 5, &fake), "a user-owned lower node");
        fake.nodes.clear();
        fake.missing_nodes.insert("sdc".into());
        assert!(sys.classify(253, 5, &fake), "a lower node that cannot be inspected");
    }

    #[test]
    fn uninspectable_stack_is_forgeable() {
        let sys = Sys::new();
        assert!(sys.classify(8, 99, &Fake::default()), "no sysfs entry");
        let dm = sys.dev("virtual/block/dm-7", 253, 7);
        std::fs::create_dir_all(dm.join("slaves")).unwrap();
        symlink(sys.root().join("devices/virtual/block/gone"), dm.join("slaves/gone")).unwrap();
        assert!(sys.classify(253, 7, &Fake::default()), "a dangling slave link");
        let bare = sys.root().join("devices/virtual/block/odd");
        std::fs::create_dir_all(&bare).unwrap();
        symlink(&bare, sys.root().join("dev/block/253:8")).unwrap();
        assert!(
            sys.classify(253, 8, &Fake::default()),
            "no uevent: the node cannot be found"
        );
        assert!(forgeable(&BlockStack::default(), DISK_GID), "an empty stack");
    }

    #[test]
    fn disk_group_counts_as_root() {
        let n = FileFacts {
            uid: 0,
            gid: 6,
            mode: 0o660,
        };
        assert!(!writable_by_non_root(&n, Some(6)));
        assert!(
            writable_by_non_root(&n, None),
            "without a disk group, group write is a user's"
        );
        assert!(writable_by_non_root(
            &FileFacts {
                uid: 0,
                gid: 0,
                mode: 0o662
            },
            Some(6)
        ));
    }
}
