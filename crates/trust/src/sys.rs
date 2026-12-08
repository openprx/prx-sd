//! The two operations of this crate that the platform only offers as
//! `unsafe` calls: opening (and growing) the LMDB environment, and reading an
//! inode generation with `FS_IOC_GETVERSION`. Each is one call with its
//! safety argument; nothing else in the crate uses `unsafe`.
#![allow(unsafe_code)]

use std::fs::File;
use std::path::Path;

use heed::{Env, EnvOpenOptions};

/// Opens the trust environment at `dir` read-write.
// The trust store is the second LMDB environment of the product, owned by
// prx-sd-trust (B0 design 1.3); it is never the signature database, which
// stays behind prx_sd_core::open_signature_db.
#[allow(clippy::disallowed_methods)]
pub fn open_env(dir: &Path, map_size: usize, max_dbs: u32) -> heed::Result<Env> {
    let mut options = EnvOpenOptions::new();
    options.map_size(map_size).max_dbs(max_dbs);
    // SAFETY: LMDB maps `data.mdb` into memory and requires that no other
    // opener of the same files uses an incompatible configuration. The trust
    // directory is opened only by this function, always with these options
    // (map size and database count) and without `NO_LOCK`, `NO_SYNC` or
    // `NO_META_SYNC`, so every opener shares LMDB's lock table; heed refuses
    // a second open in this process with other options (`BadOpenOptions`).
    unsafe { options.open(dir) }
}

/// Grows the map of `env` to `new_size` bytes.
pub fn resize(env: &Env, new_size: usize) -> heed::Result<()> {
    // SAFETY: `mdb_env_set_mapsize` may only be called while no transaction
    // of this process is active on the environment. It is called only by the
    // store's single writer thread, after its failed write transaction was
    // aborted, while the store holds the writer lock that every read
    // transaction of the store also takes for its lifetime.
    unsafe { env.resize(new_size) }
}

/// The inode generation of `file` (`FS_IOC_GETVERSION`).
#[cfg(target_os = "linux")]
pub fn generation(file: &File) -> std::io::Result<u32> {
    use rustix::ioctl::{Getter, ioctl, opcode};
    // `FS_IOC_GETVERSION` is `_IOR('v', 1, long)`; the kernel writes an
    // `int` (`put_user(inode->i_generation, (int __user *)arg)`).
    const FS_IOC_GETVERSION: rustix::ioctl::Opcode = opcode::read::<std::ffi::c_long>(b'v', 1);
    // SAFETY: the opcode is `FS_IOC_GETVERSION`, whose kernel handlers
    // (ext4, xfs, btrfs, f2fs, ...) write exactly one 4-byte `int` to the
    // argument, which is what the `u32` output buffer provides; a filesystem
    // without the ioctl returns an error and writes nothing.
    unsafe { ioctl(file, Getter::<FS_IOC_GETVERSION, u32>::new()) }.map_err(std::io::Error::from)
}

/// No generation outside Linux: macOS keys use 0 on both sides (design 1.2).
#[cfg(not(target_os = "linux"))]
pub fn generation(_file: &File) -> std::io::Result<u32> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}
