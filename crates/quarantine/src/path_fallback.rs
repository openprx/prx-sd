//! Platforms without the descriptor walk (Windows).
//!
//! Restore is refused here until a Windows CI job and a hardening batch exist
//! (P002 batch 1e design section 5, owner decision O1): it is the only
//! operation that writes attacker-influenced content to a chosen location,
//! and the path-based checks are bypassable with junctions, reparse points
//! and UNC forms.
//!
//! Add, delete and vault I/O keep path-based code here, with the same
//! interface as the Unix `store` module (design 2.8). It is **not hardened**
//! against junction or reparse-point swaps between a check and the operation
//! that follows it; the Windows hardening batch replaces it (design 13.12).
//! The path-call check of design 13.9 runs on Unix hosts only, where this
//! file is not compiled.
#![allow(clippy::disallowed_methods)] // non-Unix path fallback, design 2.8

use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use aes_gcm::aead::OsRng;
use anyhow::{Context, Result};
use prx_sd_safefs::FileStamp;
use rand::RngCore;

use crate::key::KEY_LEN;
use crate::target::RestoreDenied;
use crate::vault::{QuarantineDenied, SourceAttributes, denied, read_opened};

const KEY_NAME: &str = ".key";
const META_NAME: &str = "meta";

/// The refusal every restore gets on this platform, returned before any
/// metadata is read or anything is decrypted.
pub fn restore_refused(to: &Path) -> anyhow::Error {
    anyhow::Error::new(RestoreDenied::UnsupportedPlatform { path: to.to_path_buf() })
}

/// Which vault directory a vault file is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Area {
    /// The vault directory (`<id>.enc`, `.key`).
    Vault,
    /// The metadata directory (`<id>.json`).
    Meta,
}

/// A vault file this process created and may have to remove again.
#[derive(Debug)]
pub struct NewFile {
    path: PathBuf,
}

/// Free space is not checked on this platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreeSpace {
    pub available: u64,
    pub total: u64,
}

/// The vault directories and key.
pub struct Store {
    path: PathBuf,
    meta_path: PathBuf,
    key: [u8; KEY_LEN],
}

impl std::fmt::Debug for Store {
    // Written out so that the key never reaches a log line.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl Store {
    /// Create the vault and `meta/` when missing and load or create the key.
    pub fn open(dir: &Path) -> Result<Self> {
        let path =
            std::path::absolute(dir).with_context(|| format!("failed to make path absolute: {}", dir.display()))?;
        let meta_path = path.join(META_NAME);
        fs::create_dir_all(&meta_path)
            .with_context(|| format!("failed to create vault dir: {}", meta_path.display()))?;
        let key = load_or_create_key(&path.join(KEY_NAME))?;
        Ok(Self { path, meta_path, key })
    }

    /// Open an existing vault for reading only: nothing is created. `None`
    /// when the vault directory does not exist; an error when it exists
    /// without `meta/` or without a key.
    pub fn open_existing(dir: &Path) -> Result<Option<Self>> {
        let path =
            std::path::absolute(dir).with_context(|| format!("failed to make path absolute: {}", dir.display()))?;
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => anyhow::bail!("quarantine vault is not a directory: {}", path.display()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(
                    anyhow::Error::new(e).context(format!("failed to open quarantine vault: {}", path.display()))
                );
            }
        }
        let meta_path = path.join(META_NAME);
        if !fs::symlink_metadata(&meta_path).is_ok_and(|m| m.is_dir()) {
            anyhow::bail!("quarantine vault has no metadata directory: {}", meta_path.display());
        }
        let mut io = WindowsKeyIo {
            path: path.join(KEY_NAME),
        };
        let (key, _) = crate::key::read_key(&mut io, None)?;
        Ok(Some(Self { path, meta_path, key }))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn meta_path(&self) -> &Path {
        &self.meta_path
    }

    pub const fn key(&self) -> &[u8; KEY_LEN] {
        &self.key
    }

    /// No ownership checks exist on this platform.
    pub const fn trusted(&self) -> bool {
        false
    }

    /// No ownership checks exist on this platform.
    pub const fn single_owner(&self) -> Option<u32> {
        None
    }

    fn file(&self, area: Area, name: &str) -> PathBuf {
        match area {
            Area::Vault => self.path.join(name),
            Area::Meta => self.meta_path.join(name),
        }
    }

    /// Not checked on this platform.
    pub const fn free_space(&self) -> Result<Option<FreeSpace>> {
        Ok(None)
    }

    pub fn create(&self, area: Area, name: &str, data: &[u8]) -> Result<NewFile> {
        let path = self.file(area, name);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .with_context(|| format!("failed to create vault file: {}", path.display()))?;
        if let Err(e) = file.write_all(data).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&path);
            return Err(anyhow::Error::new(e).context(format!("failed to write vault file: {}", path.display())));
        }
        Ok(NewFile { path })
    }

    pub fn discard(&self, new: &NewFile) {
        if let Err(e) = fs::remove_file(&new.path) {
            tracing::warn!(path = ?new.path, error = %e, "rollback: failed to remove vault file");
        }
    }

    /// Directory sync is not available through `std` on this platform.
    pub const fn sync_dirs(&self) {}

    pub fn read(&self, area: Area, name: &str, cap: u64) -> Result<Vec<u8>> {
        read_capped(&self.file(area, name), cap)
    }

    pub fn remove(&self, area: Area, name: &str) -> Result<()> {
        let path = self.file(area, name);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(anyhow::Error::new(e).context(format!("failed to delete: {}", path.display()))),
        }
    }

    /// The names in `area` that are valid UTF-8: of the first `max` names
    /// in directory order, with whether the directory holds more.
    pub fn names(&self, area: Area, max: usize) -> Result<(Vec<String>, bool)> {
        match area {
            Area::Vault => names_in(&self.path, max),
            Area::Meta => names_in(&self.meta_path, max),
        }
    }

    /// Whether `name` in `area` is a regular file (not followed when it is
    /// a link).
    pub fn is_regular(&self, area: Area, name: &str) -> Result<bool> {
        let path = self.file(area, name);
        match fs::symlink_metadata(&path) {
            Ok(m) => Ok(m.is_file()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(anyhow::Error::new(e).context(format!("failed to inspect: {}", path.display()))),
        }
    }

    /// Remove `name` in `area` only when it is a regular file (not followed
    /// when it is a link). Returns whether it was removed.
    pub fn remove_regular(&self, area: Area, name: &str) -> Result<bool> {
        let path = self.file(area, name);
        match fs::symlink_metadata(&path) {
            Ok(m) if m.is_file() => {}
            Ok(_) => return Ok(false),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(anyhow::Error::new(e).context(format!("failed to inspect: {}", path.display()))),
        }
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(anyhow::Error::new(e).context(format!("failed to delete: {}", path.display()))),
        }
    }
}

fn names_in(dir: &Path, max: usize) -> Result<(Vec<String>, bool)> {
    let mut names = Vec::new();
    let mut seen = 0usize;
    for entry in fs::read_dir(dir).with_context(|| format!("failed to read directory: {}", dir.display()))? {
        let entry = entry.context("failed to read directory entry")?;
        if seen >= max {
            return Ok((names, true));
        }
        seen += 1;
        if let Ok(name) = entry.file_name().into_string() {
            names.push(name);
        }
    }
    Ok((names, false))
}

fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path).with_context(|| format!("failed to inspect: {}", path.display()))?;
    if meta.file_type().is_symlink() {
        anyhow::bail!("vault file is a symbolic link; not followed: {}", path.display());
    }
    if !meta.is_file() {
        anyhow::bail!("vault file is not a regular file: {}", path.display());
    }
    if meta.len() > cap {
        anyhow::bail!(
            "vault file is larger than allowed ({} bytes, at most {cap}): {}",
            meta.len(),
            path.display()
        );
    }
    let mut data = Vec::new();
    fs::File::open(path)
        .and_then(|f| f.take(cap.saturating_add(1)).read_to_end(&mut data))
        .with_context(|| format!("failed to read vault file: {}", path.display()))?;
    if data.len() as u64 > cap {
        anyhow::bail!(
            "vault file grew beyond {cap} bytes while it was read: {}",
            path.display()
        );
    }
    Ok(data)
}

/// Read the key, or create it with the ladder and the reader rules of
/// design 15.4a ([`crate::key`]): rung 1 is skipped, rung 2 is
/// `persist_noclobber`, rung 3 an exclusive create without sharing.
fn load_or_create_key(path: &Path) -> Result<[u8; KEY_LEN]> {
    let mut key = [0u8; KEY_LEN];
    OsRng.fill_bytes(&mut key);
    let mut io = WindowsKeyIo {
        path: path.to_path_buf(),
    };
    crate::key::load_or_create(&mut io, key).map(|(key, _)| key)
}

/// `ERROR_SHARING_VIOLATION`: another process holds the key open in rung 3.
const ERROR_SHARING_VIOLATION: i32 = 32;

/// A file this call created for the key.
enum HeldKey {
    /// The temporary key, removed on drop.
    Temp(tempfile::NamedTempFile),
    /// `.key` (placed by rung 2, or created by rung 3; closed after the
    /// write so that readers are not locked out).
    Placed(Option<fs::File>),
}

/// [`crate::key::KeyIo`] by path (design 2.8).
struct WindowsKeyIo {
    /// The path of `.key`.
    path: PathBuf,
}

impl crate::key::KeyIo for WindowsKeyIo {
    type Held = HeldKey;

    fn key_path(&self) -> &Path {
        &self.path
    }

    fn link_supported(&self) -> bool {
        false
    }

    fn create_temp(&mut self, key: &[u8; KEY_LEN]) -> Result<HeldKey> {
        let dir = self.path.parent().unwrap_or(&self.path);
        let mut temp = tempfile::Builder::new()
            .prefix(".key.tmp-")
            .rand_bytes(16)
            .tempfile_in(dir)
            .with_context(|| format!("failed to create vault key: {}", dir.display()))?;
        temp.write_all(key)
            .and_then(|()| temp.as_file().sync_all())
            .with_context(|| format!("failed to write vault key: {}", self.path.display()))?;
        Ok(HeldKey::Temp(temp))
    }

    fn link(&mut self, _temp: &HeldKey) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    fn classify_link(&self, _err: &io::Error) -> crate::key::Outcome {
        crate::key::Outcome::NextRung
    }

    fn rename_noreplace(&mut self, temp: &mut HeldKey) -> io::Result<()> {
        let HeldKey::Temp(_) = temp else {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        };
        let HeldKey::Temp(named) = std::mem::replace(temp, HeldKey::Placed(None)) else {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        };
        match named.persist_noclobber(&self.path) {
            Ok(file) => {
                *temp = HeldKey::Placed(Some(file));
                Ok(())
            }
            Err(e) => {
                *temp = HeldKey::Temp(e.file);
                Err(e.error)
            }
        }
    }

    fn classify_rename(&self, err: &io::Error) -> crate::key::Outcome {
        crate::key::classify_windows_persist(err)
    }

    fn discard_temp(&mut self, temp: HeldKey, _expected: bool) {
        if let HeldKey::Temp(named) = temp
            && let Err(e) = named.close()
        {
            tracing::warn!(path = ?self.path, error = %e, "failed to remove temporary vault key");
        }
    }

    fn create_in_place(&mut self) -> io::Result<HeldKey> {
        use std::os::windows::fs::OpenOptionsExt;
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(&self.path)?;
        Ok(HeldKey::Placed(Some(file)))
    }

    fn write_placed(&mut self, placed: &mut HeldKey, key: &[u8; KEY_LEN]) -> io::Result<()> {
        let HeldKey::Placed(slot) = placed else {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        };
        let Some(mut file) = slot.take() else {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        };
        // Closed when `file` drops, so readers waiting under K3 get in.
        file.write_all(key).and_then(|()| file.sync_all())
    }

    fn remove_placed(&mut self, placed: HeldKey) {
        drop(placed);
        if let Err(e) = fs::remove_file(&self.path)
            && e.kind() != io::ErrorKind::NotFound
        {
            tracing::warn!(path = ?self.path, error = %e, "failed to remove partial vault key");
        }
    }

    fn check_placed(&mut self, placed: &HeldKey, key: &[u8; KEY_LEN]) -> io::Result<Option<u32>> {
        // No stable file index in `std`: the content is the comparison.
        let _ = placed;
        match read_capped(&self.path, KEY_LEN as u64) {
            Ok(data) if data.as_slice() == key.as_slice() => Ok(Some(0)),
            Ok(_) | Err(_) => Ok(None),
        }
    }

    fn sync_dir(&mut self) {}

    fn read(&mut self) -> Result<crate::key::KeyRead> {
        match read_capped(&self.path, KEY_LEN as u64) {
            Ok(data) => Ok(crate::key::KeyRead::Data { data, owner: 0 }),
            Err(e) => {
                let busy = e
                    .chain()
                    .filter_map(|c| c.downcast_ref::<io::Error>())
                    .any(|io| io.raw_os_error() == Some(ERROR_SHARING_VIOLATION));
                if busy {
                    Ok(crate::key::KeyRead::Busy(io::Error::from_raw_os_error(
                        ERROR_SHARING_VIOLATION,
                    )))
                } else {
                    Err(e)
                }
            }
        }
    }

    fn sleep(&mut self, pause: std::time::Duration) {
        std::thread::sleep(pause);
    }
}

/// A file being quarantined, by path.
#[derive(Debug)]
pub struct Source {
    path: PathBuf,
    size: u64,
}

impl Source {
    /// The checks of design 2.5 that `std` can do by path: not a link, a
    /// regular file. No stamp exists on this platform; an expected stamp is
    /// compared by size only (design 14.2 item 4, non-Unix).
    pub fn open(path: &Path, expect: Option<FileStamp>, limit: u64) -> Result<Self> {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) => {
                return Err(anyhow::Error::new(e).context(format!("failed to inspect file: {}", path.display())));
            }
        };
        if meta.file_type().is_symlink() {
            return Err(denied(QuarantineDenied::Symlink {
                path: path.to_path_buf(),
            }));
        }
        if !meta.is_file() {
            return Err(denied(QuarantineDenied::NotARegularFile {
                path: path.to_path_buf(),
            }));
        }
        if expect.is_some_and(|s| s.size != meta.len()) {
            return Err(denied(QuarantineDenied::SourceChanged {
                path: path.to_path_buf(),
            }));
        }
        if meta.len() > limit {
            return Err(denied(QuarantineDenied::SourceTooLarge {
                path: path.to_path_buf(),
                size: meta.len(),
                limit,
            }));
        }
        Ok(Self {
            path: path.to_path_buf(),
            size: meta.len(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Not recorded on this platform (design 4.1).
    pub const fn attributes(&self) -> Option<SourceAttributes> {
        None
    }

    pub const fn size(&self) -> u64 {
        self.size
    }

    /// At most the size seen at open plus one byte, into `buffer`; any other
    /// length is `SourceChanged`.
    pub fn read_into(&self, buffer: &mut Vec<u8>) -> Result<()> {
        let file =
            fs::File::open(&self.path).with_context(|| format!("failed to read file: {}", self.path.display()))?;
        read_opened(file, self.size, &self.path, buffer)
    }

    /// Remove the original by path, after checking it is still a regular
    /// file (and, with an expected stamp, of the expected size).
    pub fn remove(self, expect: Option<FileStamp>) -> Result<u64> {
        let meta = fs::symlink_metadata(&self.path)
            .with_context(|| format!("failed to inspect original: {}", self.path.display()))?;
        if meta.file_type().is_symlink() || !meta.is_file() || expect.is_some_and(|s| s.size != meta.len()) {
            return Err(denied(QuarantineDenied::SourceChanged { path: self.path }));
        }
        fs::remove_file(&self.path)
            .with_context(|| format!("failed to delete original file: {}", self.path.display()))?;
        Ok(0)
    }
}
