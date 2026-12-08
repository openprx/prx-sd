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
    /// The table index carried in [`ObjKey::fs`].
    pub fs: u32,
    /// btrfs subvolume of this userspace device number; 0 elsewhere.
    pub subvol: u64,
    /// The filesystem answers `FS_IOC_GETVERSION`.
    pub has_gen: bool,
    /// The filesystem holds a version store (B0-L5).
    pub versioned_fs: bool,
}

/// `FS_HAS_GEN` of `struct fs_entry` (B0-L2 `taint.h`).
pub const KERNEL_FS_HAS_GEN: u32 = 1 << 0;
/// `FS_VERSIONED` of `struct fs_entry` (B0-L2 `taint.h`).
pub const KERNEL_FS_VERSIONED: u32 = 1 << 1;

impl FsEntry {
    /// The entry of one calibrated userspace device: the filesystem number
    /// and flags from the kernel's `struct fs_entry` (`fs`, `FS_*`), and the
    /// btrfs subvolume the calibration reported for that device (0
    /// elsewhere).
    pub const fn from_calibration(fs: u32, subvol: u64, kernel_flags: u32) -> Self {
        Self {
            fs,
            subvol,
            has_gen: kernel_flags & KERNEL_FS_HAS_GEN != 0,
            versioned_fs: kernel_flags & KERNEL_FS_VERSIONED != 0,
        }
    }
}

/// Why an object key could not be derived. A file without a key is never
/// indexed, so it stays `untrusted` (fail-safe).
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("the file's device is not in the filesystem table")]
    UnknownFilesystem,
    #[error("the inode generation could not be read: {0}")]
    Generation(std::io::Error),
    #[error("the file could not be inspected: {0}")]
    Io(#[from] std::io::Error),
    #[error("object keys are not available on this platform")]
    Unsupported,
}

/// The userspace view of the filesystem table: userspace device number
/// (`st_dev`, which differs per btrfs subvolume) to the kernel's
/// `(fs, subvol)` (design 1.2).
///
/// The filesystem numbers are an input, never generated here (Lead ruling
/// on the B0-L1/B0-L2 interface): the kernel-side calibration of B0-L2 owns
/// them, and the service binds each userspace device it calibrated with
/// [`FsTable::bind`] (an entry built with [`FsEntry::from_calibration`]) and
/// saves the table with [`crate::TrustStore::put_fs_table`], from which a
/// process without the service rebuilds it ([`FsTable::with_entries`]). A
/// file on a device the table does not hold has no key, so it is never
/// indexed and stays `untrusted` (fail-safe).
#[derive(Debug, Default)]
pub struct FsTable {
    by_dev: Mutex<HashMap<u64, FsEntry>>,
}

impl FsTable {
    /// An empty table filled by [`FsTable::bind`].
    pub fn new() -> Self {
        Self::default()
    }

    /// A table holding `entries` (as [`FsTable::entries`] returned them).
    pub fn with_entries(entries: &[(u64, FsEntry)]) -> Self {
        let table = Self::new();
        for (dev, entry) in entries {
            table.bind(*dev, *entry);
        }
        table
    }

    /// Every entry, by userspace device number.
    pub fn entries(&self) -> Vec<(u64, FsEntry)> {
        let mut out: Vec<(u64, FsEntry)> = self.by_dev.lock().iter().map(|(d, e)| (*d, *e)).collect();
        out.sort_by_key(|(d, e)| (e.fs, e.subvol, *d));
        out
    }

    /// Whether the table holds no entry (not calibrated).
    pub fn is_empty(&self) -> bool {
        self.by_dev.lock().is_empty()
    }

    /// Records the calibrated entry of userspace device `st_dev`.
    pub fn bind(&self, st_dev: u64, entry: FsEntry) {
        self.by_dev.lock().insert(st_dev, entry);
    }

    /// The entry of `st_dev`, if known.
    pub fn entry(&self, st_dev: u64) -> Option<FsEntry> {
        self.by_dev.lock().get(&st_dev).copied()
    }

    /// The object key of an open file: `fstat` for the device and inode, and
    /// `FS_IOC_GETVERSION` where the filesystem has generations. Nothing is
    /// opened (design 1.2).
    pub fn obj_key(&self, file: &File) -> Result<ObjKey, KeyError> {
        let meta = file.metadata()?;
        let (dev, ino) = dev_ino(&meta)?;
        let entry = self.entry(dev).ok_or(KeyError::UnknownFilesystem)?;
        let generation = if entry.has_gen {
            crate::sys::generation(file).map_err(KeyError::Generation)?
        } else {
            0
        };
        Ok(ObjKey {
            fs: entry.fs,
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
        table.bind(
            meta.dev(),
            FsEntry {
                fs: 7,
                subvol: 256,
                has_gen: generation.is_some(),
                versioned_fs: false,
            },
        );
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
        // The calibrated number is used as given.
        let entry = FsEntry::from_calibration(41, 0, KERNEL_FS_VERSIONED);
        assert!(!entry.has_gen && entry.versioned_fs);
        table.bind(file.metadata().unwrap().dev(), entry);
        assert_eq!(table.obj_key(&file).unwrap().fs, 41);
        let again = FsTable::with_entries(&table.entries());
        assert_eq!(again.obj_key(&file).unwrap(), table.obj_key(&file).unwrap());
        assert!(FsEntry::from_calibration(1, 256, KERNEL_FS_HAS_GEN).has_gen);
    }
}
