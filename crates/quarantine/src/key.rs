//! Creating and reading the vault key (P002 batch 1e design 15.4, 15.4a).
//!
//! The key is 32 random bytes generated once per call and placed at `.key`
//! by a three-rung ladder; each rung's error decides whether the next one is
//! tried, and the file system type is never probed:
//!
//! 1. a temporary file, written and synced, hard-linked to `.key` (Unix);
//! 2. the temporary file renamed to `.key` without replacing;
//! 3. `.key` created exclusively in place and written.
//!
//! After any rung placed the key, a fresh look at `.key` must show the file
//! this call wrote; otherwise, as when the name was taken, the key on disk
//! is read and used, so the key in memory always equals the key on disk.
//! Every read follows the reader rules K1 to K5 of 15.4a. The platform parts
//! implement [`KeyIo`]; the ladder and the rules here are shared, and are
//! tested against a fake.

use std::io;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use prx_sd_safefs::hook::{Hook, hook};

use crate::vault::short_key_error;

/// Length of the vault key.
pub const KEY_LEN: usize = 32;

/// What a failed rung's error means (design 15.4a, error mapping); a rung
/// that succeeded placed the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// `.key` exists: someone else placed a key first; read it.
    Taken,
    /// This file system does not support the rung; try the next one.
    NextRung,
    /// A real error: fail with it.
    Fail,
}

/// The raw OS error of `err`, if any.
fn raw(err: &io::Error) -> Option<i32> {
    err.raw_os_error()
}

/// Rung 1, `linkat`: `EEXIST` taken; `ENOTSUP`, `EOPNOTSUPP`, `EPERM` (Linux
/// `vfat` and `exfat`) and `ENOSYS` unsupported; anything else fails.
#[cfg(unix)]
pub fn classify_link(err: &io::Error) -> Outcome {
    use rustix::io::Errno;
    let code = raw(err);
    if code == Some(Errno::EXIST.raw_os_error()) {
        Outcome::Taken
    } else if [Errno::NOTSUP, Errno::OPNOTSUPP, Errno::PERM, Errno::NOSYS]
        .iter()
        .any(|e| code == Some(e.raw_os_error()))
    {
        Outcome::NextRung
    } else {
        Outcome::Fail
    }
}

/// Rung 2, rename without replace: `EEXIST` taken; `EINVAL`, `ENOSYS`,
/// `ENOTSUP` and `EOPNOTSUPP` unsupported; anything else, `EPERM` included,
/// fails.
#[cfg(unix)]
pub fn classify_noreplace(err: &io::Error) -> Outcome {
    use rustix::io::Errno;
    let code = raw(err);
    if code == Some(Errno::EXIST.raw_os_error()) {
        Outcome::Taken
    } else if [Errno::INVAL, Errno::NOSYS, Errno::NOTSUP, Errno::OPNOTSUPP]
        .iter()
        .any(|e| code == Some(e.raw_os_error()))
    {
        Outcome::NextRung
    } else {
        Outcome::Fail
    }
}

/// Windows rung 2, `persist_noclobber` (`MoveFileExW` without
/// `MOVEFILE_REPLACE_EXISTING`): `ERROR_ALREADY_EXISTS` (183) and
/// `ERROR_FILE_EXISTS` (80) taken; `ERROR_NOT_SUPPORTED` (50),
/// `ERROR_INVALID_FUNCTION` (1) and `ERROR_INVALID_PARAMETER` (87)
/// unsupported; anything else fails. Codes as plain numbers, so the mapping
/// is tested on every host.
#[cfg(any(windows, test))]
pub fn classify_windows_persist(err: &io::Error) -> Outcome {
    match raw(err) {
        Some(183 | 80) => Outcome::Taken,
        Some(50 | 1 | 87) => Outcome::NextRung,
        _ if err.kind() == io::ErrorKind::AlreadyExists => Outcome::Taken,
        _ => Outcome::Fail,
    }
}

/// Rung 3, the exclusive create of `.key`: taken when the name exists,
/// anything else fails.
pub fn classify_create(err: &io::Error) -> Outcome {
    if err.kind() == io::ErrorKind::AlreadyExists {
        Outcome::Taken
    } else {
        Outcome::Fail
    }
}

/// One read of `.key` under K1.
#[derive(Debug)]
pub enum KeyRead {
    /// At most 32 bytes were read; `owner` is the file's uid (0 where there
    /// is none).
    Data { data: Vec<u8>, owner: u32 },
    /// Windows: the open failed with a sharing violation (another process
    /// is writing the key in rung 3); this is the error.
    #[cfg(any(windows, test))]
    Busy(io::Error),
}

/// The platform part of the ladder. `Held` is a file this call created
/// (the temporary key, or `.key` from rung 3).
pub trait KeyIo {
    type Held;
    /// The path of `.key`, for messages.
    fn key_path(&self) -> &Path;
    /// Whether rung 1 (a hard link) is tried on this platform.
    fn link_supported(&self) -> bool;
    /// Create the temporary key exclusively, write `key` and sync it.
    fn create_temp(&mut self, key: &[u8; KEY_LEN]) -> Result<Self::Held>;
    /// Rung 1: link the temporary key to `.key`.
    fn link(&mut self, temp: &Self::Held) -> io::Result<()>;
    /// Classify an error of [`KeyIo::link`].
    fn classify_link(&self, err: &io::Error) -> Outcome;
    /// Rung 2: rename the temporary key to `.key` without replacing; on
    /// success `temp` holds the placed file.
    fn rename_noreplace(&mut self, temp: &mut Self::Held) -> io::Result<()>;
    /// Classify an error of [`KeyIo::rename_noreplace`].
    fn classify_rename(&self, err: &io::Error) -> Outcome;
    /// Remove the temporary key's name while it is still `temp`. `expected`
    /// says whether the name should still be there (a missing name is then
    /// logged).
    fn discard_temp(&mut self, temp: Self::Held, expected: bool);
    /// Rung 3: create `.key` exclusively.
    fn create_in_place(&mut self) -> io::Result<Self::Held>;
    /// Rung 3: write `key` to the created `.key` and sync it.
    fn write_placed(&mut self, placed: &mut Self::Held, key: &[u8; KEY_LEN]) -> io::Result<()>;
    /// Rung 3 after a failed write: remove `.key` while it is still ours.
    fn remove_placed(&mut self, placed: Self::Held);
    /// Whether `.key` is the file this call wrote, by a fresh look after the
    /// write: `Some(owner)` when it is.
    fn check_placed(&mut self, placed: &Self::Held, key: &[u8; KEY_LEN]) -> io::Result<Option<u32>>;
    /// Make the new name durable (a directory sync where there is one).
    fn sync_dir(&mut self);
    /// Read `.key` once under K1 (open without following, regular file, at
    /// most 32 bytes, larger is an error). `NotFound` in the chain when it
    /// does not exist.
    fn read(&mut self) -> Result<KeyRead>;
    /// Pause before the next read.
    fn sleep(&mut self, pause: Duration);
}

/// The pause before retry `n` (K3): 10, 20, 40, 80, then 100 ms.
const fn retry_pause(n: usize) -> Duration {
    match n {
        0 => Duration::from_millis(10),
        1 => Duration::from_millis(20),
        2 => Duration::from_millis(40),
        3 => Duration::from_millis(80),
        _ => Duration::from_millis(100),
    }
}

/// The total time K3 waits for a short key to be completed.
const RETRY_BUDGET: Duration = Duration::from_secs(1);

/// The error for an all-zero key (K4), with the recovery text of 15.4.
fn zero_key_error(path: &Path) -> anyhow::Error {
    anyhow::anyhow!(
        "invalid vault key: all bytes are zero (an interrupted write on a file system without a journal): {}. If \
         the vault holds no entries (`sd quarantine list` is empty), remove this file and the key is created \
         again; otherwise restore it from a backup.",
        path.display()
    )
}

fn is_not_found(err: &anyhow::Error) -> bool {
    err.chain()
        .filter_map(|c| c.downcast_ref::<io::Error>())
        .any(|e| e.kind() == io::ErrorKind::NotFound)
}

/// Why a read did not give a key yet (K3).
enum Short {
    /// Fewer than 32 bytes.
    Len(usize),
    /// A sharing violation (Windows).
    #[cfg(any(windows, test))]
    Busy(io::Error),
}

/// Read `.key` under the reader rules: K2 accept exactly 32 bytes that are
/// not all zero; K3 retry a short key (or a sharing violation) for up to
/// 1 s, then the short-key error; K4 refuse an all-zero key. `.key` is never
/// changed. `first` is a read already made.
pub fn read_key<I: KeyIo>(io: &mut I, first: Option<KeyRead>) -> Result<([u8; KEY_LEN], u32)> {
    let mut waited = Duration::ZERO;
    let mut retry = 0;
    let mut next = first;
    loop {
        let read = match next.take() {
            Some(r) => r,
            None => io.read()?,
        };
        let short = match read {
            KeyRead::Data { data, owner } => match <[u8; KEY_LEN]>::try_from(data.as_slice()) {
                Ok(key) if key.iter().all(|&b| b == 0) => return Err(zero_key_error(io.key_path())),
                Ok(key) => {
                    tracing::debug!("loaded existing vault key");
                    return Ok((key, owner));
                }
                Err(_) => Short::Len(data.len()),
            },
            #[cfg(any(windows, test))]
            KeyRead::Busy(e) => Short::Busy(e),
        };
        if waited >= RETRY_BUDGET {
            return Err(match short {
                Short::Len(len) => short_key_error(len, io.key_path()),
                #[cfg(any(windows, test))]
                Short::Busy(e) => anyhow::Error::new(e).context(format!(
                    "the vault key stayed locked by another process: {}",
                    io.key_path().display()
                )),
            });
        }
        hook(Hook::KeyShortRetry(retry))?;
        let pause = retry_pause(retry);
        io.sleep(pause);
        waited += pause;
        retry += 1;
    }
}

/// How a rung ended.
enum Step<H> {
    Placed(H, Rung),
    Taken(Option<H>),
    Next(H),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rung {
    Link,
    Rename,
    Create,
}

/// Read `.key`, or create it with the ladder when it does not exist.
/// Returns the key and the uid of its file.
pub fn load_or_create<I: KeyIo>(io: &mut I, key: [u8; KEY_LEN]) -> Result<([u8; KEY_LEN], u32)> {
    match io.read() {
        Ok(first) => return read_key(io, Some(first)),
        Err(e) if is_not_found(&e) => {}
        Err(e) => return Err(e),
    }
    let shown = io.key_path().to_path_buf();
    let write_error =
        |e: io::Error| anyhow::Error::new(e).context(format!("failed to write vault key: {}", shown.display()));
    let temp = io.create_temp(&key)?;

    // Rung 1.
    let step = if io.link_supported() {
        match hook(Hook::BeforeLink).and_then(|()| io.link(&temp)) {
            Ok(()) => Step::Placed(temp, Rung::Link),
            Err(e) => match io.classify_link(&e) {
                Outcome::Taken => Step::Taken(Some(temp)),
                Outcome::NextRung => Step::Next(temp),
                Outcome::Fail => {
                    io.discard_temp(temp, true);
                    return Err(write_error(e));
                }
            },
        }
    } else {
        Step::Next(temp)
    };

    // Rung 2.
    let step = match step {
        Step::Next(mut temp) => match hook(Hook::BeforeRenameNoReplace).and_then(|()| io.rename_noreplace(&mut temp)) {
            Ok(()) => Step::Placed(temp, Rung::Rename),
            Err(e) => match io.classify_rename(&e) {
                Outcome::Taken => Step::Taken(Some(temp)),
                Outcome::NextRung => Step::Next(temp),
                Outcome::Fail => {
                    io.discard_temp(temp, true);
                    return Err(write_error(e));
                }
            },
        },
        other => other,
    };

    // Rung 3.
    let step = match step {
        Step::Next(temp) => {
            io.discard_temp(temp, true);
            match hook(Hook::BeforeKeyCreate).and_then(|()| io.create_in_place()) {
                Ok(mut placed) => {
                    let written = hook(Hook::AfterKeyCreate).and_then(|()| io.write_placed(&mut placed, &key));
                    if let Err(e) = written {
                        io.remove_placed(placed);
                        return Err(write_error(e));
                    }
                    Step::Placed(placed, Rung::Create)
                }
                Err(e) => match classify_create(&e) {
                    Outcome::Taken => Step::Taken(None),
                    _ => {
                        return Err(
                            anyhow::Error::new(e).context(format!("failed to create vault key: {}", shown.display()))
                        );
                    }
                },
            }
        }
        other => other,
    };

    let taken = match step {
        Step::Placed(placed, rung) => {
            hook(Hook::AfterPlace).map_err(write_error)?;
            let checked = io
                .check_placed(&placed, &key)
                .with_context(|| format!("failed to check vault key: {}", shown.display()))?;
            if let Some(owner) = checked {
                if rung == Rung::Link {
                    io.discard_temp(placed, true);
                }
                io.sync_dir();
                tracing::info!(path = ?shown, "generated new vault encryption key");
                return Ok((key, owner));
            }
            tracing::warn!(
                path = ?shown,
                "vault key at .key is not the file this call wrote; using the key on disk"
            );
            // After rung 1 the temporary name may still be there.
            (rung == Rung::Link).then_some(placed)
        }
        Step::Taken(temp) => temp,
        Step::Next(_) => None,
    };

    // Lost race (step 7).
    hook(Hook::KeyTaken).map_err(write_error)?;
    if let Some(temp) = taken {
        io.discard_temp(temp, false);
    }
    read_key(io, None)
}

#[cfg(test)]
#[path = "key_tests.rs"]
mod tests;
