//! The identity of the device a filesystem lives on (B0-L2 re-audit
//! G-R2-2).
//!
//! ext4 accepts duplicate UUIDs, so a filesystem UUID alone does not say
//! that persistent trust belongs to the filesystem in front of us: a cloned
//! disk, an LVM snapshot or a copied image carries the same UUID. Stored
//! keys therefore name the UUID, the btrfs subvolume and this device
//! identity together ([`crate::TrustStore::stable_fs_id`]); trust recorded
//! on one device is never applied on another.
//!
//! The identity is a SHA-256 over, for each backing block device (several
//! for a multi-device btrfs), the most stable name sysfs gives it:
//! the device-mapper UUID (`dm/uuid`, which differs for an LVM snapshot),
//! else the disk's hardware identity (`wwid` or `serial`) with the
//! partition number, else the device number. A filesystem without a
//! backing block device has none, and holds no persistent trust.

use std::path::{Path, PathBuf};

use sha2::Digest as _;

/// The major and minor numbers of a Linux `dev_t` (glibc encoding).
pub const fn major_minor(dev: u64) -> (u64, u64) {
    let major = ((dev >> 32) & 0xffff_f000) | ((dev >> 8) & 0x0fff);
    let minor = ((dev >> 12) & 0xffff_ff00) | (dev & 0xff);
    (major, minor)
}

/// The SHA-256 of the sorted per-device names.
pub fn identity_of(names: &[String]) -> [u8; 32] {
    let mut sorted: Vec<&String> = names.iter().collect();
    sorted.sort();
    sorted.dedup();
    let mut h = sha2::Sha256::new();
    h.update(b"prx-sd-device-identity/1\0");
    for name in sorted {
        h.update(u64::try_from(name.len()).unwrap_or(u64::MAX).to_be_bytes());
        h.update(name.as_bytes());
    }
    h.finalize().into()
}

/// The first non-empty, trimmed content of `files` under `dir`.
fn first_of(dir: &Path, files: &[&str]) -> Option<String> {
    files.iter().find_map(|f| {
        std::fs::read_to_string(dir.join(f))
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    })
}

/// The stable name of one block device `major:minor`, read under `sys`
/// (`/sys` on a running system).
pub fn device_name(sys: &Path, major: u64, minor: u64) -> String {
    let node = sys.join(format!("dev/block/{major}:{minor}"));
    if let Some(uuid) = first_of(&node, &["dm/uuid"]) {
        return format!("dm:{uuid}");
    }
    let real = std::fs::canonicalize(&node).unwrap_or(node);
    let (disk, part) = match first_of(&real, &["partition"]) {
        Some(part) => (real.parent().map(Path::to_path_buf).unwrap_or_default(), part),
        None => (real.clone(), "0".to_owned()),
    };
    match first_of(&disk, &["wwid", "device/wwid", "device/serial", "serial"]) {
        Some(hw) => format!("hw:{hw}:{part}"),
        None => format!("dev:{major}:{minor}"),
    }
}

/// The backing block devices of a filesystem whose files report `st_dev`.
///
/// They are `st_dev` itself when it is a block device number (major other than 0),
/// else, for btrfs (anonymous device numbers), the devices listed under
/// `fs/btrfs/<uuid>/devices`.
///
pub fn backing_devices(sys: &Path, st_dev: u64, uuid: &[u8; 16]) -> Vec<(u64, u64)> {
    let (major, minor) = major_minor(st_dev);
    if major != 0 {
        return vec![(major, minor)];
    }
    let dir: PathBuf = sys.join(format!("fs/btrfs/{}/devices", hyphenated(uuid)));
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|e| first_of(&e.path(), &["dev"]))
        .filter_map(|mm| {
            let (a, b) = mm.split_once(':')?;
            Some((a.parse().ok()?, b.parse().ok()?))
        })
        .collect()
}

/// A UUID in its hyphenated text form.
fn hyphenated(uuid: &[u8; 16]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(36);
    for (i, b) in uuid.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// The device identity of the filesystem whose files report `st_dev`;
/// `None` without a backing block device (or off Linux).
pub fn device_identity(st_dev: u64, uuid: &[u8; 16]) -> Option<[u8; 32]> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    identity_under(Path::new("/sys"), st_dev, uuid)
}

/// [`device_identity`] with sysfs at `sys`.
pub fn identity_under(sys: &Path, st_dev: u64, uuid: &[u8; 16]) -> Option<[u8; 32]> {
    let names: Vec<String> = backing_devices(sys, st_dev, uuid)
        .into_iter()
        .map(|(major, minor)| device_name(sys, major, minor))
        .collect();
    (!names.is_empty()).then(|| identity_of(&names))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    const fn mkdev(major: u64, minor: u64) -> u64 {
        ((major & 0xffff_f000) << 32) | ((major & 0x0fff) << 8) | ((minor & 0xffff_ff00) << 12) | (minor & 0xff)
    }

    /// A cloned disk (another serial) or an LVM snapshot (another dm UUID)
    /// has another identity than the original, even with the same device
    /// numbers; the same disk on another port keeps its identity.
    #[test]
    fn clones_and_snapshots_have_other_device_identities() {
        assert_eq!(major_minor(mkdev(259, 3)), (259, 3));
        assert_eq!(major_minor(mkdev(8, 300)), (8, 300));
        let sys = tempfile::tempdir().unwrap();
        let s = sys.path();
        let disk = s.join("devices/pci/block/sda");
        std::fs::create_dir_all(disk.join("sda1")).unwrap();
        std::fs::create_dir_all(disk.join("device")).unwrap();
        std::fs::write(disk.join("sda1/partition"), "1\n").unwrap();
        std::fs::write(disk.join("device/serial"), "SERIAL-A\n").unwrap();
        std::fs::create_dir_all(s.join("dev/block")).unwrap();
        std::os::unix::fs::symlink(disk.join("sda1"), s.join("dev/block/8:1")).unwrap();
        let uuid = [7; 16];
        let original = identity_under(s, mkdev(8, 1), &uuid).unwrap();
        std::fs::write(disk.join("device/serial"), "SERIAL-CLONE\n").unwrap();
        let clone = identity_under(s, mkdev(8, 1), &uuid).unwrap();
        assert_ne!(original, clone);
        // Device mapper: the dm UUID decides.
        std::fs::create_dir_all(s.join("dev/block/253:0/dm")).unwrap();
        std::fs::write(s.join("dev/block/253:0/dm/uuid"), "LVM-vg-root\n").unwrap();
        let lv = identity_under(s, mkdev(253, 0), &uuid).unwrap();
        std::fs::write(s.join("dev/block/253:0/dm/uuid"), "LVM-vg-snap\n").unwrap();
        assert_ne!(identity_under(s, mkdev(253, 0), &uuid).unwrap(), lv);
        // btrfs: the devices listed under its UUID; none means no identity.
        assert_eq!(identity_under(s, mkdev(0, 40), &uuid), None);
        let dev = s.join(format!("fs/btrfs/{}/devices/sda1", hyphenated(&uuid)));
        std::fs::create_dir_all(&dev).unwrap();
        std::fs::write(dev.join("dev"), "8:1\n").unwrap();
        assert_eq!(identity_under(s, mkdev(0, 40), &uuid), Some(clone));
        assert_eq!(hyphenated(&[0xab; 16]), "abababab-abab-abab-abab-abababababab");
    }
}
