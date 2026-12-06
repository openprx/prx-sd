//! Mount trust: whether the owner and mode a file system reports are believed.
//!
//! Removable media, loop images, FUSE file systems and network file systems
//! mounted for users report whatever their image, server or owner says: an
//! attacker who can mount such a file system can make a directory claim
//! `uid 0, mode 0755`, and can remount a different image at the same path
//! between two operations. A directory on such a mount is therefore never
//! trusted, whatever its owner and mode say ([`crate::fsat::dir_trusted`]).
//!
//! The predicate is evaluated once per opened directory descriptor:
//!
//! | Platform | `nosuid` | `fuse` | `ignore_ownership` |
//! |---|---|---|---|
//! | Linux | `fstatvfs` flag `ST_NOSUID` | `fstatfs` `f_type == FUSE_SUPER_MAGIC` (a value that does not convert to `u64` counts as FUSE) | always `false` |
//! | macOS | `fstatvfs` flag `ST_NOSUID` | `fstatfs` `f_fstypename` starts with `macfuse`, `osxfuse` or `fuse` | `fstatfs` `f_flags & MNT_IGNORE_OWNERSHIP` |
//!
//! Every udisks, `fusermount` and `user`-option mount on Linux is `nosuid`,
//! so the `nosuid` test alone covers removable media and user loop images;
//! the FUSE and ignore-ownership tests cover a FUSE mount made by root with
//! `suid` and macOS volumes mounted with ownership ignored. An error from
//! either call makes the directory untrusted (fail closed). Both calls work
//! on Linux `O_PATH` descriptors.
//!
//! [`MountFacts::network`] (NFS, SMB, CIFS, AFP, `WebDAV`) is informational
//! only: it does not change [`mount_trusted`]. A restore uses it to word the
//! refusal when a network file system did not apply the owner root asked for
//! (for example NFS with `root_squash`; P002 batch 1e design 13.7 row 6).

use std::io;
use std::os::fd::AsFd;

#[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
use rustix::fs::StatVfsMountFlags;

/// What the mount check found for one directory.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent facts of one mount, each a flag in the kernel
pub struct MountFacts {
    /// Mounted `nosuid`.
    pub nosuid: bool,
    /// A FUSE file system (or, on Linux, a file system type that could not be
    /// read as an unsigned number).
    pub fuse: bool,
    /// macOS `MNT_IGNORE_OWNERSHIP` (the "Ignore ownership on this volume"
    /// setting, `noowners`).
    pub ignore_ownership: bool,
    /// A network file system (Linux `f_type` NFS, SMB, CIFS or SMB2; macOS
    /// `f_fstypename` `nfs`, `smbfs`, `afpfs` or `webdav`). Informational
    /// only: not part of [`mount_trusted`].
    pub network: bool,
}

/// Whether the ownership a file system with these facts reports is believed.
pub const fn mount_trusted(facts: &MountFacts) -> bool {
    !facts.nosuid && !facts.fuse && !facts.ignore_ownership
}

/// `FUSE_SUPER_MAGIC` from `<linux/magic.h>`.
pub const FUSE_SUPER_MAGIC: u64 = 0x6573_5546;

/// Whether a Linux `statfs.f_type` value names FUSE.
///
/// The integer type of
/// `f_type` differs by architecture; a value that does not convert to `u64`
/// (a negative one) counts as FUSE, so the directory is not trusted.
pub fn linux_fs_type_is_fuse<T: TryInto<u64>>(f_type: T) -> bool {
    f_type.try_into().map_or(true, |t| t == FUSE_SUPER_MAGIC)
}

/// Whether a macOS `statfs.f_fstypename` (the bytes before the first NUL)
/// names a FUSE file system.
pub fn macos_fstypename_is_fuse(name: &[u8]) -> bool {
    [b"macfuse".as_slice(), b"osxfuse", b"fuse"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

/// Linux `statfs.f_type` values of network file systems, from
/// `<linux/magic.h>` and the kernel's SMB client: `NFS_SUPER_MAGIC`,
/// `SMB_SUPER_MAGIC`, `CIFS_SUPER_MAGIC`, `SMB2_SUPER_MAGIC`.
pub const LINUX_NETWORK_FS_TYPES: [u64; 4] = [0x6969, 0x517B, 0xFF53_4D42, 0xFE53_4D42];

/// Whether a Linux `statfs.f_type` value names a network file system. A value
/// that does not convert to `u64` counts as not network (the fact only words
/// a refusal; it never makes anything trusted).
pub fn linux_fs_type_is_network<T: TryInto<u64>>(f_type: T) -> bool {
    f_type.try_into().is_ok_and(|t| LINUX_NETWORK_FS_TYPES.contains(&t))
}

/// Whether a macOS `statfs.f_fstypename` (the bytes before the first NUL)
/// names a network file system.
pub fn macos_fstypename_is_network(name: &[u8]) -> bool {
    [b"nfs".as_slice(), b"smbfs", b"afpfs", b"webdav"].contains(&name)
}

/// `MNT_IGNORE_OWNERSHIP` from macOS `<sys/mount.h>` (same value as
/// `MNT_UNKNOWNPERMISSIONS`).
pub const MNT_IGNORE_OWNERSHIP: u32 = 0x0020_0000;

/// Read the mount facts of the file system holding `fd`.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn mount_facts<Fd: AsFd>(fd: Fd) -> io::Result<MountFacts> {
    let fd = fd.as_fd();
    let vfs = rustix::fs::fstatvfs(fd)?;
    let fs = rustix::fs::fstatfs(fd)?;
    Ok(MountFacts {
        nosuid: vfs.f_flag.contains(StatVfsMountFlags::NOSUID),
        fuse: linux_fs_type_is_fuse(fs.f_type),
        ignore_ownership: false,
        network: linux_fs_type_is_network(fs.f_type),
    })
}

/// Read the mount facts of the file system holding `fd`.
#[cfg(target_os = "macos")]
pub fn mount_facts<Fd: AsFd>(fd: Fd) -> io::Result<MountFacts> {
    let fd = fd.as_fd();
    let vfs = rustix::fs::fstatvfs(fd)?;
    let fs = rustix::fs::fstatfs(fd)?;
    let name: Vec<u8> = fs
        .f_fstypename
        .iter()
        .take_while(|c| **c != 0)
        .map(|c| c.cast_unsigned())
        .collect();
    Ok(MountFacts {
        nosuid: vfs.f_flag.contains(StatVfsMountFlags::NOSUID),
        fuse: macos_fstypename_is_fuse(&name),
        ignore_ownership: fs.f_flags & MNT_IGNORE_OWNERSHIP != 0,
        network: macos_fstypename_is_network(&name),
    })
}

/// No mount check is implemented for this platform: every directory counts
/// as untrusted.
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
pub fn mount_facts<Fd: AsFd>(_fd: Fd) -> io::Result<MountFacts> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "mount trust is not implemented on this platform",
    ))
}

/// Whether `fd` is on a network file system ([`MountFacts::network`]);
/// `false` when the facts cannot be read.
pub fn fd_on_network_fs<Fd: AsFd>(fd: Fd) -> bool {
    mount_facts(fd).is_ok_and(|facts| facts.network)
}

/// The trust verdict for `fd`: [`mount_trusted`] of its facts, `false` when
/// they cannot be read.
pub fn fd_mount_trusted<Fd: AsFd>(fd: Fd) -> bool {
    match mount_facts(fd) {
        Ok(facts) => mount_trusted(&facts),
        Err(e) => {
            tracing::debug!(error = %e, "mount facts unreadable; directory treated as untrusted");
            false
        }
    }
}
