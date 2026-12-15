//! The object sets as tier 2 answers them (design 3.2 to 3.5): group B
//! holds the opens of governed processes, and this view says which set an
//! opened object belongs to and whether the open is refused.
//!
//! Membership is by object first: the members the set plan resolved are
//! kept by `(dev, ino)`, so a hard link or a rename of a member keeps it in
//! the set (M4). The path matcher and the subtree bits of the protected
//! directories are an add-only second layer, which also covers names created
//! after the plan was resolved. The refusal is the kernel's own decision
//! table ([`set_rule`]), so both tiers answer alike.

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use prx_sd_realtime::selfprot::{set_op, set_rule};
use prx_sd_trust::objsets::ObjectSets;
use prx_sd_trust::setmap::KernelPlan;

use super::versions;

/// Pseudo filesystems: never marked for group B.
const PSEUDO: [&str; 3] = ["/proc", "/sys", "/dev"];

/// The set bits the decision table acts on (`user-files` and the other
/// path sets are not refusal sets).
const REFUSAL_SETS: u32 = {
    use prx_sd_realtime::selfprot::set_bits as b;
    b::CRED
        | b::BACKUPS
        | b::PERSIST
        | b::SECTOOLS
        | b::ANCHORS
        | b::KCODE
        | b::KCTL
        | b::HOLDING
        | b::INITCTL
        | b::REPOMETA
        | b::ANCHOR_UP
        | b::PKGDB
        | b::RAWDEV
};

/// Sets whose names a governed rename, link or symlink may not take
/// (D-A3r): the service reverts it in tier 2 and keeps a mirror link of
/// each regular member so the replaced original can be put back.
const INTO_SETS: u32 = {
    use prx_sd_realtime::selfprot::set_bits as b;
    b::CRED | b::PERSIST | b::SECTOOLS | b::ANCHORS
};

/// Names left to the package managers: their transactions rename into
/// them, and tier 2 records rather than reverts there (X-12, 3.5).
const MANAGER_NAMES: u32 = {
    use prx_sd_realtime::selfprot::set_bits as b;
    b::PKGDB | b::REPOMETA
};

/// At most this many members are mirrored for D-A3r.
pub const PROTECTED_MAX: usize = 16_384;

/// The sets as group B sees them.
pub struct SetsView {
    /// Set bits of the resolved members, by `(dev, ino)`.
    by_obj: HashMap<(u64, u64), u32>,
    /// Regular members whose names are reverted, with their objects.
    protected: Vec<(PathBuf, u64, u64)>,
    /// `protected_dir` subtree bits, by directory path.
    dirs: Vec<(PathBuf, u32)>,
    sets: ObjectSets,
}

impl SetsView {
    /// The view of a resolved plan; members that are gone are left out.
    pub fn build(plan: &KernelPlan, sets: ObjectSets) -> Self {
        let mut by_obj = HashMap::new();
        let mut protected = Vec::new();
        for (p, bits) in &plan.members {
            if let Ok(md) = std::fs::symlink_metadata(p) {
                *by_obj.entry((md.dev(), md.ino())).or_insert(0) |= *bits;
                if md.is_file() && bits & INTO_SETS != 0 && bits & MANAGER_NAMES == 0 && protected.len() < PROTECTED_MAX
                {
                    protected.push((p.clone(), md.dev(), md.ino()));
                }
            }
        }
        let dirs = plan
            .dirs
            .iter()
            .filter(|(_, v)| v.subtree != 0)
            .map(|(p, v)| (p.clone(), v.subtree))
            .collect();
        Self {
            by_obj,
            protected,
            dirs,
            sets,
        }
    }

    /// The regular members to mirror, with the objects the plan found.
    pub fn protected(&self) -> &[(PathBuf, u64, u64)] {
        &self.protected
    }

    /// Refusal set bits of the object `(dev, ino)`, reached at `path` when
    /// known.
    pub fn bits(&self, dev: u64, ino: u64, path: Option<&Path>) -> u32 {
        let mut bits = self.by_obj.get(&(dev, ino)).copied().unwrap_or(0);
        if let Some(path) = path {
            bits |= self.sets.sets_of(path).0;
            for (d, sub) in &self.dirs {
                if path.starts_with(d) && path != d.as_path() {
                    bits |= *sub;
                }
            }
        }
        bits & REFUSAL_SETS
    }

    /// Objects kept by identity.
    pub fn objects(&self) -> usize {
        self.by_obj.len()
    }

    /// Protected directories with subtree bits.
    pub const fn dirs(&self) -> usize {
        self.dirs.len()
    }
}

/// The rule (1 to 6 for A1 to A6) that refuses an open by a governed
/// process of an object with set bits `bits`; 0 when the open is allowed.
/// `pkgfile`: the opener is a package manager that opened an untrusted
/// package file itself (its own database stays writable, X-12).
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "the kernel decision's subject facts, one each"
)]
pub const fn refusal(bits: u32, write: bool, pkgfile: bool, root: bool, blockdev: bool) -> u32 {
    let op = if write { set_op::WRITE } else { set_op::READ };
    set_rule(bits, op, false, pkgfile, root, blockdev)
}

/// The rule (1 to 6) that a governed rename, link or symlink into a name
/// with set bits `bits` breaks, which tier 2 reverts; 0 when it stands.
/// Package-manager names are left alone (recorded, not reverted).
pub const fn into_rule(bits: u32, pkgfile: bool, root: bool) -> u32 {
    if bits & MANAGER_NAMES != 0 || bits & INTO_SETS == 0 {
        return 0;
    }
    set_rule(bits, set_op::INTO, false, pkgfile, root, false)
}

/// Whether a write of network data into an object with set bits `bits`
/// by a trusted writer is reverted (R2-5): persistence, package-manager
/// names excepted.
pub const fn reverts_network_writes(bits: u32) -> bool {
    use prx_sd_realtime::selfprot::set_bits as b;
    bits & b::PERSIST != 0 && bits & MANAGER_NAMES == 0
}

/// File contents by object, bounded in total: what a persistence member
/// held at its last trusted open (R2-5). Over the bound everything kept so
/// far is dropped, so the newest content always fits.
pub struct Snapshots {
    by: HashMap<(u64, u64), Vec<u8>>,
    bytes: usize,
    max: usize,
}

impl Snapshots {
    /// An empty cache of at most `max` bytes.
    pub fn new(max: usize) -> Self {
        Self {
            by: HashMap::new(),
            bytes: 0,
            max,
        }
    }

    /// Keeps `content` for `obj`, in place of what was kept for it.
    pub fn put(&mut self, obj: (u64, u64), content: Vec<u8>) {
        if let Some(old) = self.by.remove(&obj) {
            self.bytes = self.bytes.saturating_sub(old.len());
        }
        if content.len() > self.max {
            return;
        }
        if self.bytes + content.len() > self.max {
            self.by.clear();
            self.bytes = 0;
        }
        self.bytes += content.len();
        self.by.insert(obj, content);
    }

    /// What is kept for `obj`.
    pub fn get(&self, obj: (u64, u64)) -> Option<&[u8]> {
        self.by.get(&obj).map(Vec::as_slice)
    }

    /// Whether anything is kept for `obj`.
    pub fn contains(&self, obj: (u64, u64)) -> bool {
        self.by.contains_key(&obj)
    }

    /// Bytes kept.
    #[cfg(test)]
    pub const fn bytes(&self) -> usize {
        self.bytes
    }
}

/// The filesystems holding set objects, pseudo filesystems left out, in the
/// order the plan names them.
pub fn set_mounts(plan: &KernelPlan, mounts: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for p in plan.members.keys().chain(plan.dirs.keys()) {
        if PSEUDO.iter().any(|x| p.starts_with(x)) {
            continue;
        }
        if let Some(m) = versions::mount_of(p, mounts)
            && !PSEUDO.iter().any(|x| m.starts_with(x))
            && !out.contains(&m)
        {
            out.push(m);
        }
    }
    out
}

/// Block devices that are never guarded: virtual and removable media (an
/// open of an empty drive's node fails, and the probing of such drives must
/// not be refused).
const DISK_SKIP: [&str; 6] = ["loop", "ram", "zram", "sr", "fd", "nbd"];

/// The device nodes of the fixed disks and their partitions (A2 in tier 2:
/// no filesystem mark covers `/dev`): every entry of `sys_block`
/// (`/sys/block`) that is not removable, not empty and not virtual, as
/// `dev/<name>`, and its partitions.
pub fn raw_disks(sys_block: &Path, dev: &Path) -> Vec<PathBuf> {
    let read = |p: PathBuf| std::fs::read_to_string(p).unwrap_or_default();
    let node = |name: &str| dev.join(name.replace('!', "/"));
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(sys_block) else {
        return out;
    };
    let mut names: Vec<String> = rd
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for name in names {
        if DISK_SKIP.iter().any(|p| name.starts_with(p)) {
            continue;
        }
        let at = sys_block.join(&name);
        if read(at.join("removable")).trim() == "1" || matches!(read(at.join("size")).trim(), "" | "0") {
            continue;
        }
        out.push(node(&name));
        let Ok(parts) = std::fs::read_dir(&at) else { continue };
        let mut parts: Vec<String> = parts
            .flatten()
            .filter(|e| e.path().join("partition").is_file())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        parts.sort();
        out.extend(parts.iter().map(|p| node(p)));
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use prx_sd_realtime::selfprot::set_bits as b;
    use prx_sd_trust::pattern::Homes;
    use prx_sd_trust::setmap::DirValue;

    fn md(p: &Path) -> (u64, u64) {
        let m = std::fs::symlink_metadata(p).unwrap();
        (m.dev(), m.ino())
    }

    /// A member stays a member under another name (hard link, rename), and a
    /// name the path matcher knows counts before any plan reload.
    #[test]
    fn membership_follows_the_object_and_the_path_only_adds() {
        let t = tempfile::tempdir().unwrap();
        let home = t.path().join("home/alice");
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        let key = home.join(".ssh/id_ed25519");
        std::fs::write(&key, b"k").unwrap();
        let mut plan = KernelPlan::default();
        plan.members.insert(key.clone(), b::CRED);
        let homes = Homes {
            homes: vec![home.to_string_lossy().into_owned()],
        };
        let view = SetsView::build(&plan, ObjectSets::compiled(&homes));
        assert_eq!(view.objects(), 1);

        let elsewhere = t.path().join("copy-name");
        std::fs::hard_link(&key, &elsewhere).unwrap();
        let (dev, ino) = md(&elsewhere);
        assert_ne!(
            view.bits(dev, ino, Some(&elsewhere)) & b::CRED,
            0,
            "the hard link is the member"
        );

        let fresh = home.join(".ssh/id_new");
        std::fs::write(&fresh, b"n").unwrap();
        let (dev, ino) = md(&fresh);
        assert_ne!(
            view.bits(dev, ino, Some(&fresh)) & b::CRED,
            0,
            "a key created after the plan is matched by its path"
        );

        let notes = home.join("notes.txt");
        std::fs::write(&notes, b"p").unwrap();
        let (dev, ino) = md(&notes);
        assert_eq!(view.bits(dev, ino, Some(&notes)), 0, "user files are not a refusal set");
    }

    #[test]
    fn protected_directories_cover_what_is_below_them() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("cron.d");
        std::fs::create_dir_all(&dir).unwrap();
        let mut plan = KernelPlan::default();
        plan.dirs.insert(
            dir.clone(),
            DirValue {
                subtree: b::PERSIST,
                flags: 0,
            },
        );
        let view = SetsView::build(&plan, ObjectSets::compiled(&Homes { homes: Vec::new() }));
        assert_eq!(view.dirs(), 1);
        assert_eq!(view.bits(1, 2, Some(&dir.join("job"))), b::PERSIST);
        assert_eq!(
            view.bits(1, 2, Some(&dir)),
            0,
            "the directory itself is not below itself"
        );
        assert_eq!(view.bits(1, 2, None), 0);
    }

    #[test]
    fn refusals_follow_the_kernel_table() {
        assert_eq!(
            refusal(b::CRED, false, false, false, false),
            1,
            "credential stores: any open"
        );
        assert_eq!(
            refusal(b::PERSIST, false, false, false, false),
            0,
            "persistence may be read"
        );
        assert_eq!(refusal(b::PERSIST, true, false, false, false), 3);
        assert_eq!(refusal(b::SECTOOLS, true, false, false, false), 6);
        assert_eq!(refusal(b::BACKUPS, true, false, false, false), 2);
        assert_eq!(refusal(b::ANCHORS | b::PKGDB, true, false, false, false), 6);
        assert_eq!(
            refusal(b::ANCHORS | b::PKGDB, true, true, false, false),
            0,
            "a package manager with its own package file writes its database"
        );
        assert_eq!(
            refusal(b::ANCHORS | b::PKGDB | b::REPOMETA, true, true, false, false),
            6
        );
        assert_eq!(refusal(0, true, false, true, false), 0);
    }

    #[test]
    fn renames_into_protected_names_are_reverted_except_for_managers() {
        assert_eq!(into_rule(b::PERSIST, false, false), 3);
        assert_eq!(into_rule(b::CRED, false, false), 1);
        assert_eq!(into_rule(b::SECTOOLS, false, false), 6);
        assert_eq!(into_rule(b::ANCHORS, false, false), 6);
        assert_eq!(
            into_rule(b::ANCHORS | b::PKGDB, false, false),
            0,
            "dpkg renames its status"
        );
        assert_eq!(into_rule(b::ANCHORS | b::REPOMETA, false, false), 0);
        assert_eq!(into_rule(b::BACKUPS, false, false), 0, "not a D-A3r set");
        assert_eq!(into_rule(0, false, false), 0);
    }

    #[test]
    fn kept_contents_stay_within_their_bound() {
        let mut s = Snapshots::new(10);
        s.put((1, 1), b"abcd".to_vec());
        s.put((1, 2), b"efgh".to_vec());
        assert_eq!(s.bytes(), 8);
        s.put((1, 1), b"ab".to_vec());
        assert_eq!(
            (s.bytes(), s.get((1, 1))),
            (6, Some(b"ab".as_slice())),
            "replaced, not added"
        );
        s.put((1, 3), b"ijklmn".to_vec());
        assert!(!s.contains((1, 2)), "over the bound the old contents go");
        assert_eq!((s.bytes(), s.get((1, 3))), (6, Some(b"ijklmn".as_slice())));
        s.put((1, 4), vec![0; 11]);
        assert!(!s.contains((1, 4)), "larger than the whole bound: not kept");
        assert!(s.contains((1, 3)));
    }

    #[test]
    fn network_writes_are_reverted_in_persistence_only() {
        assert!(reverts_network_writes(b::PERSIST));
        assert!(reverts_network_writes(b::PERSIST | b::SECTOOLS));
        assert!(!reverts_network_writes(b::CRED));
        assert!(!reverts_network_writes(b::PERSIST | b::PKGDB));
        assert!(!reverts_network_writes(0));
    }

    #[test]
    fn regular_members_are_kept_for_the_mirror() {
        let t = tempfile::tempdir().unwrap();
        let rc = t.path().join("bashrc");
        let status = t.path().join("status");
        let dir = t.path().join("cron.d");
        std::fs::write(&rc, b"x").unwrap();
        std::fs::write(&status, b"x").unwrap();
        std::fs::create_dir(&dir).unwrap();
        let mut plan = KernelPlan::default();
        plan.members.insert(rc.clone(), b::PERSIST);
        plan.members.insert(status, b::ANCHORS | b::PKGDB);
        plan.members.insert(dir, b::PERSIST);
        plan.members.insert(t.path().join("gone"), b::PERSIST);
        let view = SetsView::build(&plan, ObjectSets::compiled(&Homes { homes: Vec::new() }));
        let (dev, ino) = md(&rc);
        assert_eq!(view.protected(), [(rc, dev, ino)].as_slice());
    }

    /// Fixed disks and their partitions are guarded; removable, empty and
    /// virtual devices are not.
    #[test]
    fn fixed_disks_and_their_partitions_are_guarded() {
        let t = tempfile::tempdir().unwrap();
        let sys = t.path().join("sys/block");
        let disk = |name: &str, removable: &str, size: &str, parts: &[&str]| {
            let d = sys.join(name);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("removable"), removable).unwrap();
            std::fs::write(d.join("size"), size).unwrap();
            for p in parts {
                std::fs::create_dir_all(d.join(p)).unwrap();
                std::fs::write(d.join(p).join("partition"), "1\n").unwrap();
            }
            std::fs::create_dir_all(d.join("queue")).unwrap();
        };
        disk("nvme0n1", "0\n", "1000215216\n", &["nvme0n1p1", "nvme0n1p2"]);
        disk("sda", "0\n", "100\n", &[]);
        disk("sdb", "1\n", "62521344\n", &["sdb1"]);
        disk("sdc", "0\n", "0\n", &[]);
        disk("dm-0", "0\n", "100\n", &[]);
        disk("loop0", "0\n", "100\n", &[]);
        disk("sr0", "1\n", "0\n", &[]);
        disk("cciss!c0d0", "0\n", "100\n", &[]);
        let dev = Path::new("/dev");
        let got = raw_disks(&sys, dev);
        let want: Vec<PathBuf> = ["cciss/c0d0", "dm-0", "nvme0n1", "nvme0n1p1", "nvme0n1p2", "sda"]
            .iter()
            .map(|n| dev.join(n))
            .collect();
        assert_eq!(got, want);
        assert_eq!(raw_disks(&t.path().join("none"), dev), Vec::<PathBuf>::new());
    }

    /// The kernel-control files resolve to the A5 set by path (tier 2 has
    /// no object key for them before the open), and only writes are refused.
    #[test]
    fn kernel_control_files_are_refused_for_writes() {
        let sets = ObjectSets::compiled(&Homes { homes: Vec::new() });
        for p in [
            "/proc/sys/kernel/core_pattern",
            "/proc/sys/fs/binfmt_misc/register",
            "/sys/kernel/uevent_helper",
        ] {
            let bits = sets.sets_of(Path::new(p)).0 & REFUSAL_SETS;
            assert_ne!(bits & b::KCTL, 0, "{p}");
            assert_eq!(refusal(bits, true, false, true, false), 5, "{p}");
            assert_eq!(refusal(bits, false, false, true, false), 0, "{p}");
        }
        let (paths, _) = prx_sd_realtime::selfprot::set_paths(&prx_sd_realtime::selfprot::KERNEL_CONTROL_FLOOR);
        assert!(paths.iter().all(|p| PSEUDO.iter().any(|x| p.path().starts_with(x))));
    }

    #[test]
    fn set_filesystems_leave_pseudo_filesystems_out() {
        let mut plan = KernelPlan::default();
        plan.members.insert(PathBuf::from("/boot/grub/grub.cfg"), b::ANCHORS);
        plan.members.insert(PathBuf::from("/etc/cron.d/job"), b::PERSIST);
        plan.members.insert(PathBuf::from("/proc/sys/kernel/modprobe"), b::KCTL);
        plan.members.insert(PathBuf::from("/home/a/.ssh/id_rsa"), b::CRED);
        let mounts = vec![
            PathBuf::from("/home"),
            PathBuf::from("/boot"),
            PathBuf::from("/proc"),
            PathBuf::from("/"),
        ];
        assert_eq!(
            set_mounts(&plan, &mounts),
            vec![PathBuf::from("/boot"), PathBuf::from("/"), PathBuf::from("/home")]
        );
    }
}
