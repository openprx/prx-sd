//! Object keys and identity keys (design 1.2).
//!
//! The object key names one filesystem object the same way in the kernel and
//! in userspace: the filesystem table index of its superblock, the btrfs
//! subvolume, the inode number and the inode generation. An identity adds the
//! change time and the size, so any change of either ends the identity.

use std::collections::HashMap;
use std::fs::File;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

/// Encoded length of an [`ObjKey`].
pub const OBJ_KEY_LEN: usize = 24;
/// Encoded length of an [`IdentityKey`].
pub const IDENTITY_KEY_LEN: usize = 40;

/// The object key (design 1.2): 24 bytes, big-endian in LMDB keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ObjKey {
    /// Index into the service's filesystem table (one entry per superblock).
    pub fs: u32,
    /// btrfs subvolume root id; 0 on every other filesystem.
    pub subvol: u64,
    /// Inode number (for overlayfs, the real inode).
    pub ino: u64,
    /// Inode generation where the filesystem exposes it (`has_gen`), else 0.
    pub generation: u32,
}

impl ObjKey {
    /// The 24-byte big-endian encoding used in every LMDB key.
    pub fn to_bytes(self) -> [u8; OBJ_KEY_LEN] {
        let mut out = [0u8; OBJ_KEY_LEN];
        let parts: [&[u8]; 4] = [
            &self.fs.to_be_bytes(),
            &self.subvol.to_be_bytes(),
            &self.ino.to_be_bytes(),
            &self.generation.to_be_bytes(),
        ];
        let mut dst = out.iter_mut();
        for byte in parts.iter().flat_map(|p| p.iter()) {
            if let Some(slot) = dst.next() {
                *slot = *byte;
            }
        }
        out
    }

    /// Decodes [`ObjKey::to_bytes`]; `None` for any other length.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let raw: &[u8; OBJ_KEY_LEN] = bytes.try_into().ok()?;
        let (fs, rest) = raw.split_first_chunk::<4>()?;
        let (subvol, rest) = rest.split_first_chunk::<8>()?;
        let (ino, rest) = rest.split_first_chunk::<8>()?;
        let generation: &[u8; 4] = rest.try_into().ok()?;
        Some(Self {
            fs: u32::from_be_bytes(*fs),
            subvol: u64::from_be_bytes(*subvol),
            ino: u64::from_be_bytes(*ino),
            generation: u32::from_be_bytes(*generation),
        })
    }
}

/// Encoded length of the kernel's `struct obj_key` (B0-L2 `taint.h`).
pub const KERNEL_OBJ_KEY_LEN: usize = 24;

impl ObjKey {
    /// The kernel map key, `struct obj_key` of B0-L2 `taint.h`: `fs` (u32),
    /// `gen` (u32), `subvol` (u64), `ino` (u64), in native byte order, no
    /// padding. The LMDB keys keep the big-endian [`ObjKey::to_bytes`].
    pub fn to_kernel_bytes(self) -> [u8; KERNEL_OBJ_KEY_LEN] {
        let mut out = [0u8; KERNEL_OBJ_KEY_LEN];
        let parts: [&[u8]; 4] = [
            &self.fs.to_ne_bytes(),
            &self.generation.to_ne_bytes(),
            &self.subvol.to_ne_bytes(),
            &self.ino.to_ne_bytes(),
        ];
        let mut dst = out.iter_mut();
        for byte in parts.iter().flat_map(|p| p.iter()) {
            if let Some(slot) = dst.next() {
                *slot = *byte;
            }
        }
        out
    }

    /// Decodes [`ObjKey::to_kernel_bytes`]; `None` for any other length.
    pub fn from_kernel_bytes(bytes: &[u8]) -> Option<Self> {
        let raw: &[u8; KERNEL_OBJ_KEY_LEN] = bytes.try_into().ok()?;
        let (fs, rest) = raw.split_first_chunk::<4>()?;
        let (generation, rest) = rest.split_first_chunk::<4>()?;
        let (subvol, rest) = rest.split_first_chunk::<8>()?;
        let ino: &[u8; 8] = rest.try_into().ok()?;
        Some(Self {
            fs: u32::from_ne_bytes(*fs),
            subvol: u64::from_ne_bytes(*subvol),
            ino: u64::from_ne_bytes(*ino),
            generation: u32::from_ne_bytes(*generation),
        })
    }
}

/// The identity of an object (design 1.3): object key, change time and size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct IdentityKey {
    pub obj: ObjKey,
    pub ctime_ns: i64,
    pub size: u64,
}

impl IdentityKey {
    /// The 40-byte big-endian encoding used in every LMDB key.
    pub fn to_bytes(self) -> [u8; IDENTITY_KEY_LEN] {
        let mut out = [0u8; IDENTITY_KEY_LEN];
        let obj = self.obj.to_bytes();
        let parts: [&[u8]; 3] = [&obj, &self.ctime_ns.to_be_bytes(), &self.size.to_be_bytes()];
        let mut dst = out.iter_mut();
        for byte in parts.iter().flat_map(|p| p.iter()) {
            if let Some(slot) = dst.next() {
                *slot = *byte;
            }
        }
        out
    }

    /// Decodes [`IdentityKey::to_bytes`]; `None` for any other length.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let raw: &[u8; IDENTITY_KEY_LEN] = bytes.try_into().ok()?;
        let (obj, rest) = raw.split_first_chunk::<OBJ_KEY_LEN>()?;
        let (ctime, rest) = rest.split_first_chunk::<8>()?;
        let size: &[u8; 8] = rest.try_into().ok()?;
        Some(Self {
            obj: ObjKey::from_bytes(obj)?,
            ctime_ns: i64::from_be_bytes(*ctime),
            size: u64::from_be_bytes(*size),
        })
    }
}

/// One entry of the filesystem table (design 1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsEntry {
    /// The kernel's runtime table index (`struct fs_entry.fs`), carried in
    /// the kernel's `struct obj_key`. Never reused within a boot, never
    /// stored in LMDB keys (revision 6.1, G4).
    pub fs: u32,
    /// btrfs subvolume of this userspace device number; 0 elsewhere.
    pub subvol: u64,
    /// The filesystem answers `FS_IOC_GETVERSION`.
    pub has_gen: bool,
    /// The filesystem holds a version store (B0-L5).
    pub versioned_fs: bool,
    /// `FS_NOTRUST`: content can change without a local write-open (overlay,
    /// FUSE, network), or metadata can be forged offline (user-backed loop,
    /// removable, user-writable block device). Nothing on it is trusted
    /// (revision 6.1, G3).
    pub notrust: bool,
    /// The filesystem UUID (`s_uuid`) the calibration reported; `None`
    /// when the filesystem has no stable UUID, which then holds no
    /// persistent trust (G4).
    pub uuid: Option<[u8; 16]>,
    /// The identity of the device the filesystem lives on
    /// ([`crate::devid`]); `None` without one, which then holds no
    /// persistent trust (B0-L2 re-audit G-R2-2).
    pub device: Option<[u8; 32]>,
    /// The store's persistent number of `(uuid, subvol, device)`, carried
    /// in [`ObjKey::fs`] of every stored key; assigned by
    /// [`crate::TrustStore::stable_fs_id`], never reused.
    pub stable: Option<u32>,
}

/// `FS_HAS_GEN` of `struct fs_entry` (B0-L2 `taint.h`).
pub const KERNEL_FS_HAS_GEN: u32 = 1 << 0;
/// `FS_VERSIONED` of `struct fs_entry` (B0-L2 `taint.h`).
pub const KERNEL_FS_VERSIONED: u32 = 1 << 1;
/// `FS_NOTRUST` of `struct fs_entry` (B0-L2 `taint.h`, revision 6.1 G3).
pub const KERNEL_FS_NOTRUST: u32 = 1 << 2;

impl FsEntry {
    /// The entry of one calibrated userspace device: the runtime number and
    /// flags from the kernel's `struct fs_entry` (`fs`, `FS_*`), the btrfs
    /// subvolume the calibration reported for that device (0 elsewhere) and
    /// the filesystem UUID (`None` without a stable one). The persistent
    /// number is resolved when the entry is bound
    /// ([`FsTable::bind_persistent`]).
    pub const fn from_calibration(fs: u32, subvol: u64, kernel_flags: u32, uuid: Option<[u8; 16]>) -> Self {
        Self {
            fs,
            subvol,
            has_gen: kernel_flags & KERNEL_FS_HAS_GEN != 0,
            versioned_fs: kernel_flags & KERNEL_FS_VERSIONED != 0,
            notrust: kernel_flags & KERNEL_FS_NOTRUST != 0,
            uuid,
            device: None,
            stable: None,
        }
    }

    /// The entry with the identity of its device ([`crate::devid`]).
    #[must_use]
    pub const fn with_device(mut self, device: [u8; 32]) -> Self {
        self.device = Some(device);
        self
    }
}

/// Why an object key could not be derived. A file without a key is never
/// indexed, so it stays `untrusted` (fail-safe).
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("the file's device is not in the filesystem table")]
    UnknownFilesystem,
    /// The filesystem is `FS_NOTRUST` (G3).
    #[error("the file's filesystem holds no trust")]
    NoTrust,
    /// The filesystem has no stable UUID, so nothing on it is stored (G4).
    #[error("the file's filesystem has no stable identity")]
    NoStableIdentity,
    #[error("the inode generation could not be read: {0}")]
    Generation(std::io::Error),
    #[error("the file could not be inspected: {0}")]
    Io(#[from] std::io::Error),
    #[error("object keys are not available on this platform")]
    Unsupported,
}

/// Why a calibrated entry was not bound.
#[derive(Debug, thiserror::Error)]
pub enum BindError {
    /// The runtime number was retired in this boot; numbers are never
    /// reused (G4).
    #[error("filesystem number {0} was retired and is never reused")]
    Retired(u32),
    #[error(transparent)]
    Store(#[from] crate::store::StoreError),
    /// The calibrated descriptor could not be inspected.
    #[error("the calibrated file could not be inspected: {0}")]
    Io(std::io::Error),
}

#[derive(Debug, Default)]
struct TableState {
    by_dev: HashMap<u64, FsEntry>,
    retired: std::collections::BTreeSet<u32>,
    /// `(uuid, subvol)` seen on two live superblocks in this boot: every
    /// binding of it is `notrust` (audit R2-S4, G-R2-2).
    duplicated: std::collections::BTreeSet<([u8; 16], u64)>,
}

/// The userspace view of the filesystem table: userspace device number
/// (`st_dev`, which differs per btrfs subvolume) to the kernel's
/// `(fs, subvol)` and to the store's persistent number (design 1.2).
///
/// The runtime filesystem numbers are an input, never generated here (Lead
/// ruling on the B0-L1/B0-L2 interface): the kernel-side calibration of
/// B0-L2 owns them, and the service binds each userspace device it
/// calibrated with [`FsTable::bind_persistent`] and saves the table with
/// [`crate::TrustStore::put_fs_table`], from which a process without the
/// service rebuilds it ([`crate::TrustStore::fs_table`]). Stored keys carry
/// the persistent number of the filesystem UUID (and btrfs subvolume), so
/// trust survives a reboot that renumbers filesystems; the kernel key is
/// derived with [`FsTable::kernel_key`] (revision 6.1, G4). A file on a
/// device the table does not hold, on an `FS_NOTRUST` filesystem or on one
/// without a stable UUID has no key, so it is never indexed and stays
/// `untrusted` (fail-safe).
#[derive(Debug, Default)]
pub struct FsTable {
    state: Mutex<TableState>,
}

impl FsTable {
    /// An empty table filled by [`FsTable::bind_persistent`].
    pub fn new() -> Self {
        Self::default()
    }

    /// A table holding `entries` and `retired` numbers (as
    /// [`FsTable::entries`] and [`FsTable::retired`] returned them).
    pub fn with_entries(entries: &[(u64, FsEntry)], retired: &[u32]) -> Self {
        let table = Self::new();
        {
            let mut state = table.state.lock();
            state.retired.extend(retired.iter().copied());
            for (dev, entry) in entries {
                if !state.retired.contains(&entry.fs) {
                    state.by_dev.insert(*dev, *entry);
                }
            }
            // Two live superblocks sharing a persistent number hold no trust
            // (audit R2-S4), also in a table rebuilt from the store.
            let mut first: HashMap<([u8; 16], u64), u32> = HashMap::new();
            let mut duplicated = std::collections::BTreeSet::new();
            for e in state.by_dev.values() {
                if let Some(uuid) = e.uuid
                    && *first.entry((uuid, e.subvol)).or_insert(e.fs) != e.fs
                {
                    duplicated.insert((uuid, e.subvol));
                }
            }
            for e in state.by_dev.values_mut() {
                if e.uuid.is_some_and(|uuid| duplicated.contains(&(uuid, e.subvol))) {
                    e.notrust = true;
                }
            }
            state.duplicated = duplicated;
        }
        table
    }

    /// Every entry, by userspace device number.
    pub fn entries(&self) -> Vec<(u64, FsEntry)> {
        let mut out: Vec<(u64, FsEntry)> = self.state.lock().by_dev.iter().map(|(d, e)| (*d, *e)).collect();
        out.sort_by_key(|(d, e)| (e.fs, e.subvol, *d));
        out
    }

    /// The runtime numbers retired in this boot.
    pub fn retired(&self) -> Vec<u32> {
        self.state.lock().retired.iter().copied().collect()
    }

    /// Whether the table holds no entry (not calibrated).
    pub fn is_empty(&self) -> bool {
        self.state.lock().by_dev.is_empty()
    }

    /// Records the entry of userspace device `st_dev` as given, persistent
    /// number included. Refused for a retired runtime number.
    pub fn bind(&self, st_dev: u64, entry: FsEntry) -> Result<(), BindError> {
        let mut state = self.state.lock();
        if state.retired.contains(&entry.fs) {
            return Err(BindError::Retired(entry.fs));
        }
        state.by_dev.insert(st_dev, entry);
        drop(state);
        Ok(())
    }

    /// Records the calibrated entry of userspace device `st_dev`, resolving
    /// the persistent number of its `(uuid, subvol, device)` in `store`
    /// (assigned on first sight). An entry without a UUID or without a
    /// device identity is bound without one and holds no persistent trust,
    /// and so is an `FS_NOTRUST` entry.
    ///
    /// The pairing is the caller's (B0-L2 interface): `st_dev` is what
    /// userspace sees (`fstat`), while `entry` comes from the kernel's
    /// calibration of a descriptor on that same device
    /// (`TaintMaps::fs_calibration`: runtime number, `FS_*` flags, UUID).
    /// [`FsTable::bind_calibrated`] takes both from one descriptor and adds
    /// the device identity. The `FS_NOTRUST` flag is B0-L2's decision
    /// (overlay, FUSE, network, the block devices of G3) and is only read
    /// here.
    ///
    /// A `(uuid, subvol)` mounted more than once in this boot (two live
    /// superblocks: a cloned disk, an LVM snapshot, a copied image; ext4
    /// accepts duplicate UUIDs) marks every binding of it `notrust`, so
    /// none of them holds trust (audit R2-S4, B0-L2 re-audit G-R2-2); the
    /// mark stays for the rest of the boot, even after one of them is
    /// retired.
    pub fn bind_persistent(
        &self,
        store: &crate::store::TrustStore,
        st_dev: u64,
        mut entry: FsEntry,
    ) -> Result<FsEntry, BindError> {
        if self.state.lock().retired.contains(&entry.fs) {
            return Err(BindError::Retired(entry.fs));
        }
        entry.stable = match (entry.uuid, entry.device, entry.notrust) {
            (Some(uuid), Some(device), false) => Some(store.stable_fs_id(uuid, entry.subvol, &device)?),
            _ => None,
        };
        let mut state = self.state.lock();
        if state.retired.contains(&entry.fs) {
            return Err(BindError::Retired(entry.fs));
        }
        if let Some(uuid) = entry.uuid {
            let mut duplicate = false;
            for other in state.by_dev.values_mut() {
                if other.uuid == Some(uuid) && other.subvol == entry.subvol && other.fs != entry.fs {
                    other.notrust = true;
                    duplicate = true;
                }
            }
            if duplicate || state.duplicated.contains(&(uuid, entry.subvol)) {
                state.duplicated.insert((uuid, entry.subvol));
                entry.notrust = true;
            }
        }
        state.by_dev.insert(st_dev, entry);
        drop(state);
        Ok(entry)
    }

    /// [`FsTable::bind_persistent`] for the device of `file`: the userspace
    /// device number is read from the descriptor with `fstat`, `entry` must
    /// be the kernel calibration of that same descriptor, and the device
    /// identity is read from sysfs when `entry` carries none
    /// ([`crate::devid::device_identity`]). This is the pairing seam the
    /// service uses after both batches are integrated.
    pub fn bind_calibrated(
        &self,
        store: &crate::store::TrustStore,
        file: &File,
        mut entry: FsEntry,
    ) -> Result<FsEntry, BindError> {
        let meta = file.metadata().map_err(BindError::Io)?;
        let (st_dev, _) =
            dev_ino(&meta).map_err(|_| BindError::Io(std::io::Error::from(std::io::ErrorKind::Unsupported)))?;
        if entry.device.is_none()
            && let Some(uuid) = entry.uuid
        {
            entry.device = crate::devid::device_identity(st_dev, &uuid);
        }
        self.bind_persistent(store, st_dev, entry)
    }

    /// Retires runtime number `fs` (its superblock was torn down,
    /// `generic_shutdown_super`): its bindings are dropped and the number
    /// is never bound again in this boot. Returns the dropped entries, whose
    /// kernel `trusted_inode` entries the service purges (G4).
    pub fn retire(&self, fs: u32) -> Vec<FsEntry> {
        let mut state = self.state.lock();
        state.retired.insert(fs);
        let mut dropped = Vec::new();
        state.by_dev.retain(|_, e| {
            if e.fs == fs {
                dropped.push(*e);
                false
            } else {
                true
            }
        });
        dropped
    }

    /// The entry of `st_dev`, if known.
    pub fn entry(&self, st_dev: u64) -> Option<FsEntry> {
        self.state.lock().by_dev.get(&st_dev).copied()
    }

    /// The kernel key of a stored key: the persistent number replaced by the
    /// runtime number it is bound to in this boot; `None` when that
    /// filesystem is not mounted (or not calibrated).
    pub fn kernel_key(&self, stored: ObjKey) -> Option<ObjKey> {
        let state = self.state.lock();
        state
            .by_dev
            .values()
            .find(|e| e.stable == Some(stored.fs) && e.subvol == stored.subvol && !e.notrust)
            .map(|e| ObjKey { fs: e.fs, ..stored })
    }

    /// The stored key of a kernel key: the runtime number replaced by the
    /// persistent number; `None` for an unknown, retired, `FS_NOTRUST` or
    /// UUID-less filesystem.
    pub fn stored_key(&self, kernel: ObjKey) -> Option<ObjKey> {
        let state = self.state.lock();
        if state.retired.contains(&kernel.fs) {
            return None;
        }
        state
            .by_dev
            .values()
            .find(|e| e.fs == kernel.fs && e.subvol == kernel.subvol && !e.notrust)
            .and_then(|e| e.stable)
            .map(|stable| ObjKey { fs: stable, ..kernel })
    }

    /// The stored object key of an open file: `fstat` for the device and
    /// inode, and `FS_IOC_GETVERSION` where the filesystem has generations.
    /// Nothing is opened (design 1.2). Refused on an `FS_NOTRUST`
    /// filesystem and on one without a persistent number.
    pub fn obj_key(&self, file: &File) -> Result<ObjKey, KeyError> {
        let meta = file.metadata()?;
        let (dev, ino) = dev_ino(&meta)?;
        let entry = self.entry(dev).ok_or(KeyError::UnknownFilesystem)?;
        if entry.notrust {
            return Err(KeyError::NoTrust);
        }
        let stable = entry.stable.ok_or(KeyError::NoStableIdentity)?;
        let generation = if entry.has_gen {
            crate::sys::generation(file).map_err(KeyError::Generation)?
        } else {
            0
        };
        Ok(ObjKey {
            fs: stable,
            subvol: entry.subvol,
            ino,
            generation,
        })
    }

    /// The identity of an open file.
    pub fn identity(&self, file: &File) -> Result<IdentityKey, KeyError> {
        let obj = self.obj_key(file)?;
        let meta = file.metadata()?;
        Ok(IdentityKey {
            obj,
            ctime_ns: ctime_ns(&meta)?,
            size: meta.len(),
        })
    }
}

#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)] // the other platforms' variant fails
fn dev_ino(meta: &std::fs::Metadata) -> Result<(u64, u64), KeyError> {
    use std::os::unix::fs::MetadataExt;
    Ok((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
const fn dev_ino(_meta: &std::fs::Metadata) -> Result<(u64, u64), KeyError> {
    Err(KeyError::Unsupported)
}

/// The change time in nanoseconds since the epoch.
#[cfg(unix)]
pub fn ctime_ns(meta: &std::fs::Metadata) -> Result<i64, KeyError> {
    use std::os::unix::fs::MetadataExt;
    Ok(meta
        .ctime()
        .saturating_mul(1_000_000_000)
        .saturating_add(meta.ctime_nsec()))
}

/// The change time in nanoseconds since the epoch.
#[cfg(not(unix))]
pub const fn ctime_ns(_meta: &std::fs::Metadata) -> Result<i64, KeyError> {
    Err(KeyError::Unsupported)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn sample() -> ObjKey {
        ObjKey {
            fs: 3,
            subvol: 257,
            ino: 0x0102_0304_0506_0708,
            generation: 0xdead_beef,
        }
    }

    #[test]
    fn obj_key_is_24_bytes_big_endian() {
        let bytes = sample().to_bytes();
        assert_eq!(bytes.len(), OBJ_KEY_LEN);
        assert_eq!(&bytes[..4], &[0, 0, 0, 3]);
        assert_eq!(&bytes[4..12], &257u64.to_be_bytes());
        assert_eq!(&bytes[12..20], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&bytes[20..], &[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(ObjKey::from_bytes(&bytes), Some(sample()));
        assert_eq!(ObjKey::from_bytes(&bytes[..23]), None);
    }

    #[test]
    fn identity_key_is_40_bytes_and_orders_by_object_first() {
        let a = IdentityKey {
            obj: sample(),
            ctime_ns: 1_700_000_000_123_456_789,
            size: 4096,
        };
        let bytes = a.to_bytes();
        assert_eq!(bytes.len(), IDENTITY_KEY_LEN);
        assert_eq!(IdentityKey::from_bytes(&bytes), Some(a));
        assert_eq!(IdentityKey::from_bytes(&[0u8; 39]), None);
        let mut b = a;
        b.obj.ino += 1;
        assert!(a.to_bytes() < b.to_bytes());
    }

    /// The userspace half of the round trip (design 1.2): the kernel reports
    /// `(fs, subvol, ino, gen)` for an object and the service binds the
    /// userspace device number to `(fs, subvol)`; the userspace derivation of
    /// the same open file then yields the same key, and two btrfs subvolumes
    /// that share a superblock and an inode number stay distinct. The kernel
    /// half runs in the rootful lane of B0-L2.
    #[cfg(unix)]
    #[test]
    fn object_key_round_trip_kernel_userspace() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("object");
        std::fs::write(&path, b"object").unwrap();
        let file = File::open(&path).unwrap();
        let meta = file.metadata().unwrap();
        let generation = crate::sys::generation(&file).ok();

        // What the kernel program reports for this object.
        let kernel = ObjKey {
            fs: 7,
            subvol: 256,
            ino: meta.ino(),
            generation: generation.unwrap_or(0),
        };
        let table = FsTable::new();
        assert!(matches!(table.obj_key(&file), Err(KeyError::UnknownFilesystem)));
        table
            .bind(
                meta.dev(),
                FsEntry {
                    stable: Some(7),
                    ..FsEntry::from_calibration(
                        7,
                        256,
                        if generation.is_some() { KERNEL_FS_HAS_GEN } else { 0 },
                        Some([7; 16]),
                    )
                },
            )
            .unwrap();
        let user = table.obj_key(&file).unwrap();
        assert_eq!(user, kernel);
        assert_eq!(ObjKey::from_bytes(&user.to_bytes()), Some(kernel));

        // A second subvolume of the same superblock with the same inode
        // number is another object.
        let other = ObjKey { subvol: 257, ..kernel };
        assert_ne!(other.to_bytes(), kernel.to_bytes());

        // The identity follows the file's change time and size.
        let id = table.identity(&file).unwrap();
        assert_eq!(id.obj, kernel);
        assert_eq!(id.size, 6);
        std::fs::write(&path, b"object changed").unwrap();
        let after = table.identity(&File::open(&path).unwrap()).unwrap();
        assert_eq!(after.obj, kernel);
        assert_ne!(after, id);
    }

    #[test]
    fn kernel_key_layout_round_trip() {
        let key = sample();
        let bytes = key.to_kernel_bytes();
        assert_eq!(bytes.len(), KERNEL_OBJ_KEY_LEN);
        // `struct obj_key { u32 fs; u32 gen; u64 subvol; u64 ino; }`.
        let mut expected = Vec::new();
        expected.extend_from_slice(&key.fs.to_ne_bytes());
        expected.extend_from_slice(&key.generation.to_ne_bytes());
        expected.extend_from_slice(&key.subvol.to_ne_bytes());
        expected.extend_from_slice(&key.ino.to_ne_bytes());
        assert_eq!(bytes.as_slice(), expected.as_slice());
        assert_eq!(ObjKey::from_kernel_bytes(&bytes), Some(key));
        assert_eq!(ObjKey::from_kernel_bytes(&bytes[..23]), None);
        // Kernel layout to LMDB layout and back.
        let lmdb = ObjKey::from_kernel_bytes(&bytes).unwrap().to_bytes();
        assert_eq!(ObjKey::from_bytes(&lmdb).unwrap().to_kernel_bytes(), bytes);
    }

    #[cfg(unix)]
    #[test]
    fn filesystem_numbers_come_from_calibration_only() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a");
        std::fs::write(&path, b"a").unwrap();
        let file = File::open(&path).unwrap();
        // No calibration: no key, never an invented number.
        let table = FsTable::new();
        assert!(table.is_empty());
        assert!(matches!(table.obj_key(&file), Err(KeyError::UnknownFilesystem)));
        // The calibrated number is used as given in the kernel key.
        let entry = FsEntry::from_calibration(41, 0, KERNEL_FS_VERSIONED, Some([1; 16]));
        assert!(!entry.has_gen && entry.versioned_fs && !entry.notrust);
        // Without a persistent number nothing is keyed.
        table.bind(file.metadata().unwrap().dev(), entry).unwrap();
        assert!(matches!(table.obj_key(&file), Err(KeyError::NoStableIdentity)));
        table
            .bind(
                file.metadata().unwrap().dev(),
                FsEntry {
                    stable: Some(3),
                    ..entry
                },
            )
            .unwrap();
        let stored = table.obj_key(&file).unwrap();
        assert_eq!(stored.fs, 3);
        assert_eq!(table.kernel_key(stored).unwrap().fs, 41);
        assert_eq!(table.stored_key(table.kernel_key(stored).unwrap()), Some(stored));
        let again = FsTable::with_entries(&table.entries(), &table.retired());
        assert_eq!(again.obj_key(&file).unwrap(), stored);
        assert!(FsEntry::from_calibration(1, 256, KERNEL_FS_HAS_GEN, None).has_gen);
    }

    /// G3: an `FS_NOTRUST` filesystem yields no key, so nothing on it is
    /// indexed or trusted.
    #[cfg(unix)]
    #[test]
    fn notrust_filesystem_has_no_key() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a");
        std::fs::write(&path, b"a").unwrap();
        let file = File::open(&path).unwrap();
        let table = FsTable::new();
        let entry = FsEntry {
            stable: Some(1),
            ..FsEntry::from_calibration(2, 0, KERNEL_FS_NOTRUST, Some([2; 16]))
        };
        assert!(entry.notrust);
        table.bind(file.metadata().unwrap().dev(), entry).unwrap();
        assert!(matches!(table.obj_key(&file), Err(KeyError::NoTrust)));
        assert!(matches!(table.identity(&file), Err(KeyError::NoTrust)));
        let kernel = ObjKey {
            fs: 2,
            subvol: 0,
            ino: 1,
            generation: 0,
        };
        assert_eq!(table.stored_key(kernel), None);
    }

    /// G4: a retired runtime number is never bound again, and its entries
    /// are returned for the purge.
    #[test]
    fn retired_numbers_are_never_reused() {
        let table = FsTable::new();
        let entry = FsEntry {
            stable: Some(1),
            ..FsEntry::from_calibration(4, 0, 0, Some([4; 16]))
        };
        table.bind(10, entry).unwrap();
        let dropped = table.retire(4);
        assert_eq!(dropped, vec![entry]);
        assert!(table.entry(10).is_none());
        assert!(matches!(table.bind(11, entry), Err(BindError::Retired(4))));
        let kernel = ObjKey {
            fs: 4,
            subvol: 0,
            ino: 1,
            generation: 0,
        };
        assert_eq!(table.stored_key(kernel), None);
        let reloaded = FsTable::with_entries(&[(10, entry)], &table.retired());
        assert!(reloaded.entry(10).is_none());
        assert!(matches!(reloaded.bind(12, entry), Err(BindError::Retired(4))));
    }

    fn store() -> (tempfile::TempDir, crate::store::TrustStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::store::TrustStore::open(&dir.path().join("trust")).unwrap();
        (dir, store)
    }

    const UUID: Option<[u8; 16]> = Some([0x42; 16]);
    const DISK: [u8; 32] = [0xd1; 32];
    const CLONE: [u8; 32] = [0xc1; 32];

    fn stored(stable: u32) -> ObjKey {
        ObjKey {
            fs: stable,
            subvol: 0,
            ino: 9,
            generation: 1,
        }
    }

    /// G-R2-2 (1) and audit R2-S4: a `(uuid, subvol)` mounted more than once
    /// (two live superblocks: a cloned disk, an LVM snapshot) holds no
    /// trust on any of its bindings, also in a table rebuilt from the store
    /// and after one of them is retired. The same superblock seen under a
    /// second device number is not a second mount.
    #[test]
    fn uuid_mounted_twice_holds_no_trust() {
        let (_dir, store) = store();
        let table = FsTable::new();
        let calibrated = |fs, device| FsEntry::from_calibration(fs, 0, KERNEL_FS_HAS_GEN, UUID).with_device(device);
        let first = table.bind_persistent(&store, 10, calibrated(3, DISK)).unwrap();
        assert!(!first.notrust);
        assert!(!table.bind_persistent(&store, 11, calibrated(3, DISK)).unwrap().notrust);
        let other_uuid = FsEntry::from_calibration(4, 0, 0, Some([0x43; 16])).with_device([0x43; 32]);
        assert!(!table.bind_persistent(&store, 12, other_uuid).unwrap().notrust);
        assert_eq!(table.kernel_key(stored(first.stable.unwrap())).map(|k| k.fs), Some(3));
        // The clone, on another device.
        let clone = table.bind_persistent(&store, 20, calibrated(5, CLONE)).unwrap();
        assert!(clone.notrust);
        assert!(table.entry(10).unwrap().notrust);
        assert!(table.entry(11).unwrap().notrust);
        assert!(!table.entry(12).unwrap().notrust);
        assert_eq!(table.kernel_key(stored(first.stable.unwrap())), None);
        // Retiring one keeps the other untrusted for the rest of the boot.
        table.retire(5);
        assert!(table.entry(10).unwrap().notrust);
        assert!(table.bind_persistent(&store, 13, calibrated(6, DISK)).unwrap().notrust);
        // A rebuilt table marks both of a twice-mounted pair.
        let mut a = first;
        a.notrust = false;
        let b = FsEntry {
            fs: 5,
            notrust: false,
            ..a
        };
        let rebuilt = FsTable::with_entries(&[(10, a), (20, b)], &[]);
        assert!(rebuilt.entry(10).unwrap().notrust);
        assert!(rebuilt.entry(20).unwrap().notrust);
    }

    /// G-R2-2 (2): trust recorded on one device is never applied on another
    /// device with the same UUID: the stored number names the device
    /// identity too. Back on the original device (another boot, another
    /// runtime number) the trust applies again; an entry without a device
    /// identity holds no persistent trust.
    #[test]
    fn same_uuid_on_another_device_gets_no_recorded_trust() {
        let (_dir, store) = store();
        let boot1 = FsTable::new();
        let original = boot1
            .bind_persistent(&store, 10, FsEntry::from_calibration(3, 0, 0, UUID).with_device(DISK))
            .unwrap();
        let key = stored(original.stable.unwrap());
        // Next boot: only the clone is attached.
        let boot2 = FsTable::new();
        let clone = boot2
            .bind_persistent(&store, 10, FsEntry::from_calibration(3, 0, 0, UUID).with_device(CLONE))
            .unwrap();
        assert!(!clone.notrust);
        assert_ne!(clone.stable, original.stable);
        assert_eq!(boot2.kernel_key(key), None);
        // The original again, numbered differently by the kernel.
        let boot3 = FsTable::new();
        let back = boot3
            .bind_persistent(&store, 10, FsEntry::from_calibration(7, 0, 0, UUID).with_device(DISK))
            .unwrap();
        assert_eq!(back.stable, original.stable);
        assert_eq!(boot3.kernel_key(key).map(|k| k.fs), Some(7));
        // No device identity: no persistent number.
        let boot4 = FsTable::new();
        let unknown = boot4
            .bind_persistent(&store, 10, FsEntry::from_calibration(3, 0, 0, UUID))
            .unwrap();
        assert_eq!(unknown.stable, None);
        assert_eq!(boot4.kernel_key(key), None);
    }

    /// G-R2-2 (3): nothing is loaded or applied onto an `FS_NOTRUST`
    /// filesystem, even when its UUID and device match recorded trust.
    #[test]
    fn notrust_filesystem_gets_no_recorded_trust() {
        let (_dir, store) = store();
        let boot1 = FsTable::new();
        let trusted = boot1
            .bind_persistent(&store, 10, FsEntry::from_calibration(3, 0, 0, UUID).with_device(DISK))
            .unwrap();
        let key = stored(trusted.stable.unwrap());
        let boot2 = FsTable::new();
        let flagged = boot2
            .bind_persistent(
                &store,
                10,
                FsEntry::from_calibration(3, 0, KERNEL_FS_NOTRUST, UUID).with_device(DISK),
            )
            .unwrap();
        assert!(flagged.notrust);
        assert_eq!(flagged.stable, None);
        assert_eq!(boot2.kernel_key(key), None);
        assert_eq!(boot2.stored_key(ObjKey { fs: 3, ..key }), None);
    }
}
