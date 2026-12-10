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
//! Anything that cannot be inspected (a missing sysfs entry, an unreadable
//! `uevent`, a missing device node, a stack deeper than [`MAX_STACK`])
//! counts as forgeable.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::taint::{FileFacts, NotrustReason};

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

/// What is read outside sysfs: the device nodes under `/dev` (devtmpfs,
/// where no user can mount). Nothing else is resolved by path.
pub trait Inspector {
    /// The block device node `/dev/<devname>`; `None` when it is missing,
    /// not a block device, or cannot be inspected.
    fn node(&self, devname: &str) -> Option<NodeFacts>;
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
/// It can when the stack was not fully inspected, a device is removable or
/// hot-pluggable, is network-backed, or has a node that is missing, carries
/// an ACL, or is writable by a non-root user, or any device is a loop device.
///
/// The final reasons come first: [`NotrustReason::LoopBackedUnverified`] is
/// reported only when nothing else is wrong, so lifting it after a verified
/// probe (a later batch) can never lift a stack that is forgeable for another
/// reason.
pub fn forge_reason(stack: &BlockStack, disk_gid: Option<u32>) -> Option<NotrustReason> {
    if !stack.complete || stack.devices.is_empty() {
        return Some(NotrustReason::Uninspectable);
    }
    let final_reason = stack.devices.iter().find_map(|d| match &d.node {
        _ if d.removable => Some(NotrustReason::Removable),
        _ if d.network => Some(NotrustReason::NetworkBlock),
        None => Some(NotrustReason::Uninspectable),
        Some(n) if n.acl || writable_by_non_root(&n.facts, disk_gid) => Some(NotrustReason::NodeWritable),
        Some(_) => None,
    });
    final_reason.or_else(|| {
        stack
            .devices
            .iter()
            .any(|d| d.is_loop)
            .then_some(NotrustReason::LoopBackedUnverified)
    })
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
        let node = devname_of(&dir).and_then(|n| insp.node(&n));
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

    /// Nodes by name; every node defaults to `root:disk 0660`.
    #[derive(Default)]
    struct Fake {
        nodes: HashMap<String, NodeFacts>,
        missing_nodes: HashSet<String>,
    }

    fn forgeable(stack: &BlockStack, disk_gid: Option<u32>) -> bool {
        forge_reason(stack, disk_gid).is_some()
    }

    impl Inspector for Fake {
        fn node(&self, devname: &str) -> Option<NodeFacts> {
            if self.missing_nodes.contains(devname) {
                return None;
            }
            Some(self.nodes.get(devname).copied().unwrap_or(NodeFacts {
                facts: ROOT_DISK,
                acl: false,
            }))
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
        assert_eq!(sys.reason(7, 7, &fake), Some(NotrustReason::Uninspectable), "no node");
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
        assert_eq!(sys.reason(8, 99, &fake), Some(NotrustReason::Uninspectable));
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
