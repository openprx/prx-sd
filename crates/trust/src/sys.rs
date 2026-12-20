//! The two operations of this crate that the platform only offers as
//! `unsafe` calls: opening (and growing) the LMDB environment, and reading an
//! inode generation with `FS_IOC_GETVERSION`. Each is one call with its
//! safety argument; nothing else in the crate uses `unsafe`.
#![allow(unsafe_code)]

use std::fs::File;
use std::path::Path;

use heed::{Env, EnvFlags, EnvOpenOptions};

/// Opens the trust environment at `dir` read-write.
// The trust store is the second LMDB environment of the product, owned by
// prx-sd-trust (B0 design 1.3); it is never the signature database, which
// stays behind prx_sd_core::open_signature_db.
#[allow(clippy::disallowed_methods)]
pub fn open_env(dir: &Path, map_size: usize, max_dbs: u32) -> heed::Result<Env> {
    let mut options = EnvOpenOptions::new();
    options.map_size(map_size).max_dbs(max_dbs);
    // SAFETY: `NO_TLS` (`MDB_NOTLS`) ties reader lock-table slots to each
    // transaction instead of thread-local storage; it preserves LMDB's reader
    // lock table and full durability (none of `NO_LOCK`, `NO_SYNC`, or
    // `NO_META_SYNC` is set). Without `NO_TLS`, any fanotify open+close of
    // `lock.mdb` in the daemon drops the process's POSIX fcntl lock, allowing
    // a concurrent CLI process's stale-reader check to clear the daemon's
    // cached TLS slot and fail subsequent reads with `MDB_BAD_RSLOT`.
    unsafe {
        options.flags(EnvFlags::NO_TLS);
    }
    // SAFETY: LMDB maps `data.mdb` into memory and requires that no other
    // process writes the files outside LMDB and that no other opener uses
    // an incompatible configuration. The caller (`TrustStore::open`) first
    // checks that the directory is the effective user's own and mode 0700
    // and that `data.mdb` and `lock.mdb` are its own regular files not
    // writable by others, so no other unprivileged user can write them. The trust
    // directory is opened only by this function, always with these options
    // (map size, database count, and `NO_TLS`) and without `NO_LOCK`,
    // `NO_SYNC` or `NO_META_SYNC`, so every opener shares LMDB's lock table;
    // heed refuses a second open in this process with other options
    // (`BadOpenOptions`).
    unsafe { options.open(dir) }
}

/// Grows the map of `env` to `new_size` bytes.
pub fn resize(env: &Env, new_size: usize) -> heed::Result<()> {
    // SAFETY: `mdb_env_set_mapsize` may only be called while no transaction
    // of this process is active on the environment. It is called only by the
    // store's single writer thread, outside any write transaction (after a
    // failed one was aborted, or before one could begin), while it holds the
    // gate exclusively that every read transaction of the store holds shared
    // for its lifetime.
    unsafe { env.resize(new_size) }
}

/// The inode generation of `file` (`FS_IOC_GETVERSION`).
#[cfg(target_os = "linux")]
pub fn generation(file: &File) -> std::io::Result<u32> {
    use rustix::ioctl::{Updater, ioctl, opcode};
    // `FS_IOC_GETVERSION` is `_IOR('v', 1, long)`: its encoded size is that
    // of a `long` (8 bytes here). ext4, xfs, btrfs and f2fs write one `int`
    // at the start of the argument; FUSE copies back up to the encoded size
    // from the filesystem server.
    const FS_IOC_GETVERSION: rustix::ioctl::Opcode = opcode::read::<std::ffi::c_long>(b'v', 1);
    let mut buf = [0u8; std::mem::size_of::<std::ffi::c_long>()];
    // SAFETY: the argument is a zero-initialised buffer of the full encoded
    // size of the opcode (`_IOC_SIZE`), so a handler that writes an `int`
    // and one (such as FUSE) that writes up to the encoded size both stay in
    // bounds, and every byte read afterwards is initialised. A filesystem
    // without the ioctl returns an error and writes nothing.
    unsafe { ioctl(file, Updater::<FS_IOC_GETVERSION, _>::new(&mut buf)) }.map_err(std::io::Error::from)?;
    // The `int` the kernel writes is the first four bytes; a server that
    // wrote a whole `long` is truncated to them.
    let (head, _) = buf.split_first_chunk::<4>().ok_or(std::io::ErrorKind::InvalidData)?;
    Ok(u32::from_ne_bytes(*head))
}

/// No generation outside Linux: macOS keys use 0 on both sides (design 1.2).
#[cfg(not(target_os = "linux"))]
pub fn generation(_file: &File) -> std::io::Result<u32> {
    Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
}
