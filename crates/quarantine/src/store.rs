//! Vault and source I/O on directory descriptors (Unix; P002 batch 1e design
//! 2.5, 2.7, 14.2 item 6, 14.8).
//!
//! The vault directory and `meta/` are walked (and created where missing)
//! once, in [`Store::open`], and held open; every vault file is then created
//! exclusively, read, listed and unlinked relative to those descriptors.
//! Reads open with `O_NOFOLLOW | O_NONBLOCK`, check that the descriptor is a
//! regular file and cap the size before reading, so a link, a FIFO or a huge
//! file planted in a vault that its owner (not root) can write never makes a
//! root process follow it, hang, or exhaust memory.
//!
//! A file to quarantine ([`Source`]) is opened relative to its parent's
//! descriptor from the walk, read from that descriptor, and its name is
//! unlinked only while `statat` still shows the file that was read.

#![deny(clippy::disallowed_methods)]

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use prx_sd_safefs::FileStamp;
use prx_sd_safefs::fsat::{
    self, CreateError, CreatePolicy, Created, Dir, DirInfo, EntryKind, FreeSpace, OpenError, OpenFileError, WalkError,
};
use prx_sd_safefs::hook::{Hook, hook};

use crate::key::KEY_LEN;
use crate::vault::{QuarantineDenied, SourceAttributes, denied, read_opened};

/// Name of the key file in the vault directory.
const KEY_NAME: &str = ".key";
/// Name of the metadata directory in the vault directory.
const META_NAME: &str = "meta";

/// Which held directory a vault file is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Area {
    /// The vault directory (`<id>.e3`, `<id>.enc`, `.key`).
    Vault,
    /// The metadata directory (`<id>.json`).
    Meta,
}

/// A vault file this process created and may have to remove again.
#[derive(Debug)]
pub struct NewFile {
    area: Area,
    name: OsString,
    file: File,
}

impl NewFile {
    /// The descriptor of the created file.
    pub const fn file(&self) -> &File {
        &self.file
    }
}

/// A vault file opened for reading: a regular file, reached without
/// following a link, and its size from the descriptor's `fstat`.
#[derive(Debug)]
pub struct Opened {
    /// The descriptor.
    pub file: File,
    /// Its size.
    pub len: u64,
}

/// The exclusive advisory lock of a vault (P010 C0 design 4.5, F-C8); held
/// until dropped.
#[derive(Debug)]
pub struct VaultLock {
    _held: File,
}

/// Whether an error of [`Store::lock`] means the file system offers no lock.
pub fn lock_unavailable(err: &io::Error) -> bool {
    fsat::lock_unavailable(err)
}

/// Whether a vault whose directories and key have these facts can be
/// trusted by a process with effective uid `euid` (design 2.7): always for a
/// non-root process; as root only when both directories are mount-trusted,
/// owned by root and not writable by group or others, and the key is owned
/// by root.
pub const fn vault_trusted(euid: u32, vault: &DirInfo, meta: &DirInfo, key_uid: u32) -> bool {
    euid != 0
        || (vault.mount_trusted
            && meta.mount_trusted
            && vault.uid == 0
            && meta.uid == 0
            && key_uid == 0
            && vault.mode & 0o022 == 0
            && meta.mode & 0o022 == 0)
}

/// Whether a process with effective uid `euid` may migrate the vault with
/// `facts` (P010 C0 design 4.5, audit C2 SF-1): root only a vault it
/// trusts ([`vault_trusted`], `meta/` and the key included); any other
/// process only a vault whose single owner ([`single_owner`]) it is.
pub const fn migrate_permitted(euid: u32, facts: &VaultOwnerFacts) -> bool {
    if euid == 0 {
        vault_trusted(0, &facts.vault, &facts.meta, facts.key_uid)
    } else {
        matches!(single_owner(facts), Some(owner) if owner == euid)
    }
}

/// The facts of a vault the root-add rule decides on (design 15.3), all from
/// the held directory descriptors and the key's `fstat` of one
/// [`Store::open`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultOwnerFacts {
    /// The vault directory.
    pub vault: DirInfo,
    /// The metadata directory.
    pub meta: DirInfo,
    /// Owner of the key.
    pub key_uid: u32,
}

/// The vault's single non-root owner U (design 15.3): vault directory,
/// `meta/` and key owned by U, U not root, both directories writable by
/// nobody but their owner and mount-trusted. `None` otherwise.
pub const fn single_owner(facts: &VaultOwnerFacts) -> Option<u32> {
    let owner = facts.vault.uid;
    if owner != 0
        && facts.meta.uid == owner
        && facts.key_uid == owner
        && facts.vault.mode & 0o022 == 0
        && facts.meta.mode & 0o022 == 0
        && facts.vault.mount_trusted
        && facts.meta.mount_trusted
    {
        Some(owner)
    } else {
        None
    }
}

/// Whether a process with effective uid `euid` may add a file owned by
/// `source_uid` into the vault with `facts` (design 15.3, owner decision O4
/// (b)): always for a non-root process and into a vault root can trust; as
/// root into any other vault only a file owned by its single non-root owner.
/// The refusal carries that owner, or `None` when there is none.
pub const fn root_add_permitted(euid: u32, facts: &VaultOwnerFacts, source_uid: u32) -> Result<(), Option<u32>> {
    if euid != 0 || vault_trusted(0, &facts.vault, &facts.meta, facts.key_uid) {
        return Ok(());
    }
    match single_owner(facts) {
        Some(owner) if owner == source_uid => Ok(()),
        owner => Err(owner),
    }
}

/// Whether a process with effective uid `euid` may quarantine a file with
/// owner `file_uid` and `nlink` names from the directory `parent` (design 2.5
/// step 4, audit P1-2): as root, a file with other names only when its owner
/// owns the parent and the parent is writable by its owner alone (in such a
/// directory only that owner can have placed the link, and only to a file
/// they own). Non-root callers can read only what they can read anyway.
pub const fn hard_link_allowed(euid: u32, file_uid: u32, nlink: u64, parent: &DirInfo) -> bool {
    euid != 0 || nlink <= 1 || (file_uid == parent.uid && parent.mode & 0o022 == 0)
}

fn walk_error(context: &str, err: WalkError) -> anyhow::Error {
    let at = err.at().display().to_string();
    anyhow::Error::new(err).context(format!("{context}: {at}"))
}

fn create_error(err: CreateError) -> anyhow::Error {
    let what = match &err {
        CreateError::Changed { at } => format!(
            "refused to use a vault directory that is not the one this call created or would have created \
             (replaced, a link, on another device, owned by another user or writable by others): {}",
            at.display()
        ),
        CreateError::Io { at, .. } => format!("failed to create vault directory: {}", at.display()),
        other => other.to_string(),
    };
    anyhow::Error::new(err).context(what)
}

/// The vault directories and key, held for the life of a `Quarantine`.
pub struct Store {
    path: PathBuf,
    meta_path: PathBuf,
    vault: Dir,
    meta: Dir,
    key: [u8; KEY_LEN],
    trusted: bool,
    owner: VaultOwnerFacts,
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
    /// Walk `dir` from `/`, create what is missing (design 14.8), open
    /// `meta/` and the key. On failure, remove only what this call created.
    pub fn open(dir: &Path) -> Result<Self> {
        let euid = fsat::effective_uid();
        let absolute =
            std::path::absolute(dir).with_context(|| format!("failed to make path absolute: {}", dir.display()))?;
        let walked = fsat::walk(&absolute, euid).map_err(|e| walk_error("failed to open quarantine vault", e))?;
        // The vault location comes from the administrator's configuration or
        // --data-dir, not from attacker-influenced metadata; the restore deny
        // list would refuse packaged layouts without protecting anything.
        let never = |_| false;
        let policy = CreatePolicy::new(euid, &never);
        let vault_created = fsat::create_missing_dirs(walked.deepest, &walked.physical, &walked.missing, &policy)
            .map_err(create_error)?;
        let meta_created = match open_meta(&vault_created, &policy) {
            Ok(m) => m,
            Err(e) => {
                vault_created.cleanup(None);
                return Err(e);
            }
        };
        let path = vault_created.physical().to_path_buf();
        let (key, key_uid) = match load_or_create_key(vault_created.dir(), &path) {
            Ok(k) => k,
            Err(e) => {
                meta_created.cleanup(None);
                vault_created.cleanup(None);
                return Err(e);
            }
        };
        let meta_path = meta_created.physical().to_path_buf();
        let vault = vault_created.into_dir();
        let meta = meta_created.into_dir();
        let owner = VaultOwnerFacts {
            vault: vault.info(),
            meta: meta.info(),
            key_uid,
        };
        let trusted = vault_trusted(euid, &owner.vault, &owner.meta, owner.key_uid);
        Ok(Self {
            path,
            meta_path,
            vault,
            meta,
            key,
            trusted,
            owner,
        })
    }

    /// Open an existing vault for reading only: walk `dir` from `/`, open
    /// `meta/` and read the key, all without creating or changing anything.
    /// `None` when the vault directory does not exist; an error when it
    /// exists without `meta/` or without a key.
    pub fn open_existing(dir: &Path) -> Result<Option<Self>> {
        let euid = fsat::effective_uid();
        let absolute =
            std::path::absolute(dir).with_context(|| format!("failed to make path absolute: {}", dir.display()))?;
        let walked = fsat::walk(&absolute, euid).map_err(|e| walk_error("failed to open quarantine vault", e))?;
        if !walked.missing.is_empty() {
            return Ok(None);
        }
        let path = walked.physical;
        let vault = walked.deepest;
        let name = OsStr::new(META_NAME);
        let meta_path = path.join(name);
        let meta = match fsat::entry_kind(&vault, name)
            .with_context(|| format!("failed to inspect: {}", meta_path.display()))?
        {
            EntryKind::Directory => fsat::open_existing_dir(&vault, name, euid).map_err(|e| match e {
                OpenError::Changed => {
                    anyhow::anyhow!(
                        "vault metadata directory changed while it was opened: {}",
                        meta_path.display()
                    )
                }
                OpenError::Io(source) => {
                    anyhow::Error::new(source).context(format!("failed to open: {}", meta_path.display()))
                }
            })?,
            EntryKind::Missing => anyhow::bail!("quarantine vault has no metadata directory: {}", meta_path.display()),
            EntryKind::Symlink | EntryKind::RegularFile | EntryKind::Other => anyhow::bail!(
                "vault metadata directory is not a directory (a symbolic link or another file type is never followed): {}",
                meta_path.display()
            ),
        };
        let mut io = UnixKeyIo {
            vault: &vault,
            vault_path: &path,
            shown: path.join(KEY_NAME),
        };
        let (key, key_uid) = crate::key::read_key(&mut io, None)?;
        let owner = VaultOwnerFacts {
            vault: vault.info(),
            meta: meta.info(),
            key_uid,
        };
        let trusted = vault_trusted(euid, &owner.vault, &owner.meta, owner.key_uid);
        Ok(Some(Self {
            path,
            meta_path,
            vault,
            meta,
            key,
            trusted,
            owner,
        }))
    }

    /// Physical path of the vault directory.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Physical path of the metadata directory.
    pub fn meta_path(&self) -> &Path {
        &self.meta_path
    }

    /// The vault key.
    pub const fn key(&self) -> &[u8; KEY_LEN] {
        &self.key
    }

    /// [`vault_trusted`] for the effective uid when the vault was opened.
    pub const fn trusted(&self) -> bool {
        self.trusted
    }

    /// The facts the root-add rule decides on.
    pub const fn owner_facts(&self) -> &VaultOwnerFacts {
        &self.owner
    }

    /// [`single_owner`] of this vault.
    pub const fn single_owner(&self) -> Option<u32> {
        single_owner(&self.owner)
    }

    const fn dir(&self, area: Area) -> &Dir {
        match area {
            Area::Vault => &self.vault,
            Area::Meta => &self.meta,
        }
    }

    fn shown(&self, area: Area, name: &OsStr) -> PathBuf {
        match area {
            Area::Vault => self.path.join(name),
            Area::Meta => self.meta_path.join(name),
        }
    }

    /// Free space of the vault's file system.
    pub fn free_space(&self) -> Result<Option<FreeSpace>> {
        fsat::free_space(&self.vault)
            .map(Some)
            .with_context(|| format!("failed to read free space of {}", self.path.display()))
    }

    /// Create `name` exclusively (mode `0600`) in `area`, write `data` and
    /// `fsync` it. Removes it again when the write fails.
    pub fn create(&self, area: Area, name: &str, data: &[u8]) -> Result<NewFile> {
        self.create_with(area, name, |mut file| {
            file.write_all(data).with_context(|| {
                format!(
                    "failed to write vault file: {}",
                    self.shown(area, OsStr::new(name)).display()
                )
            })
        })
    }

    /// Create `name` exclusively (mode `0600`) in `area`, let `write` fill
    /// it and `fsync` it. Removes it again when either fails.
    pub fn create_with(&self, area: Area, name: &str, write: impl FnOnce(&File) -> Result<()>) -> Result<NewFile> {
        let name = OsString::from(name);
        let dir = self.dir(area);
        let shown = self.shown(area, &name);
        let file = fsat::create_file_exclusive(dir, &name)
            .with_context(|| format!("failed to create vault file: {}", shown.display()))?;
        let new = NewFile { area, name, file };
        let written = write(&new.file).and_then(|()| {
            new.file
                .sync_all()
                .with_context(|| format!("failed to write vault file: {}", shown.display()))
        });
        if let Err(e) = written {
            self.discard(&new);
            return Err(e);
        }
        Ok(new)
    }

    /// Open `name` in `area` for reading with `O_NOFOLLOW | O_NONBLOCK`; it
    /// must be a regular file. `None` when the name does not exist.
    pub fn open_regular(&self, area: Area, name: &str) -> Result<Option<Opened>> {
        let name = OsString::from(name);
        let shown = self.shown(area, &name);
        Ok(open_checked(self.dir(area), &name, &shown)?.map(|(file, meta)| Opened { file, len: meta.len() }))
    }

    /// The size of `name` in `area` when it is still the file `held`
    /// (device and inode from a fresh `fstat` of `held`, compared with a
    /// `statat` without following a link) and a regular file; `None`
    /// otherwise.
    pub fn len_if_same(&self, area: Area, name: &str, held: &File) -> Result<Option<u64>> {
        let name = OsString::from(name);
        let shown = self.shown(area, &name);
        let now = held
            .metadata()
            .with_context(|| format!("failed to stat vault file: {}", shown.display()))?;
        let facts = fsat::entry_facts(self.dir(area), &name)
            .with_context(|| format!("failed to inspect: {}", shown.display()))?;
        Ok(facts
            .filter(|f| f.kind == EntryKind::RegularFile && (f.stamp.dev, f.stamp.ino) == (now.dev(), now.ino()))
            .map(|f| f.stamp.size))
    }

    /// Whether two descriptors are the same file (device and inode from a
    /// fresh `fstat` of each).
    #[allow(clippy::unused_self)] // same signature as the path fallback
    pub fn same_file(&self, a: &File, b: &File) -> Result<bool> {
        let a = a.metadata().context("failed to stat vault file")?;
        let b = b.metadata().context("failed to stat vault file")?;
        Ok((a.dev(), a.ino()) == (b.dev(), b.ino()))
    }

    /// Unlink `name` in `area` only while it still names `held`. Returns
    /// whether it was removed.
    pub fn unlink_if_same(&self, area: Area, name: &str, held: &File) -> Result<bool> {
        let name = OsString::from(name);
        fsat::unlink_if_same(self.dir(area), &name, held)
            .with_context(|| format!("failed to delete: {}", self.shown(area, &name).display()))
    }

    /// The size of `name` in `area` when it is a regular file (inspected
    /// without following a link); `None` otherwise.
    pub fn regular_len(&self, area: Area, name: &str) -> Result<Option<u64>> {
        let name = OsString::from(name);
        let facts = fsat::entry_facts(self.dir(area), &name)
            .with_context(|| format!("failed to inspect: {}", self.shown(area, &name).display()))?;
        Ok(facts.filter(|f| f.kind == EntryKind::RegularFile).map(|f| f.stamp.size))
    }

    /// Replace the record `name` in `meta/` atomically (P010 C0 design 4.5
    /// M5): a stray `<name>.migrate` (a regular file) is removed first; the
    /// new record is created exclusively as `<name>.migrate`, written,
    /// synced and renamed over `name`. On an error before the rename the
    /// temporary file is removed again. The directory is not synced here.
    pub fn replace_record(&self, name: &str, data: &[u8]) -> Result<()> {
        let temp = format!("{name}.migrate");
        self.remove_regular(Area::Meta, &temp)?;
        let new = self.create(Area::Meta, &temp, data)?;
        if let Err(e) = fsat::rename_within(&self.meta, OsStr::new(&temp), OsStr::new(name)) {
            self.discard(&new);
            return Err(anyhow::Error::new(e).context(format!(
                "failed to replace vault record: {}",
                self.shown(Area::Meta, OsStr::new(name)).display()
            )));
        }
        Ok(())
    }

    /// Durable sync of the directory of `area` (`fsat::sync_dir_durable`);
    /// an error is returned, never only logged.
    pub fn sync_durable(&self, area: Area) -> io::Result<()> {
        prx_sd_safefs::hook::hook(prx_sd_safefs::hook::Hook::BeforeAreaSync {
            meta: matches!(area, Area::Meta),
        })?;
        fsat::sync_dir_durable(self.dir(area))
    }

    /// Take the vault's exclusive advisory lock: `flock` on the held vault
    /// directory; blocks until granted.
    pub fn lock(&self) -> io::Result<VaultLock> {
        fsat::lock_dir_exclusive(&self.vault).map(|held| VaultLock { _held: held })
    }

    /// [`Self::lock`] without waiting: [`io::ErrorKind::WouldBlock`] when
    /// another process holds it.
    pub fn try_lock(&self) -> io::Result<VaultLock> {
        fsat::try_lock_dir_exclusive(&self.vault).map(|held| VaultLock { _held: held })
    }

    /// Remove a file [`Self::create`] made, while its name still refers to
    /// it (rollback). Anything left is logged.
    pub fn discard(&self, new: &NewFile) {
        let shown = self.shown(new.area, &new.name);
        match fsat::unlink_if_same(self.dir(new.area), &new.name, &new.file) {
            Ok(true) => {}
            Ok(false) => tracing::warn!(path = ?shown, "rollback: vault entry is no longer the created file; left"),
            Err(e) => tracing::warn!(path = ?shown, error = %e, "rollback: failed to remove vault file"),
        }
    }

    /// `fsync` of both vault directories, best effort.
    pub fn sync_dirs(&self) {
        for (dir, path) in [(&self.vault, &self.path), (&self.meta, &self.meta_path)] {
            if let Err(e) = fsat::sync_dir(dir) {
                tracing::warn!(path = ?path, error = %e, "vault directory sync failed");
            }
        }
    }

    /// Read `name` in `area`: opened with `O_NOFOLLOW | O_NONBLOCK`, a
    /// regular file, at most `cap` bytes (design 2.7).
    pub fn read(&self, area: Area, name: &str, cap: u64) -> Result<Vec<u8>> {
        let name = OsString::from(name);
        let shown = self.shown(area, &name);
        read_capped(self.dir(area), &name, &shown, cap).map(|(data, _)| data)
    }

    /// Unlink `name` in `area`; a missing name is not an error.
    pub fn remove(&self, area: Area, name: &str) -> Result<()> {
        let name = OsString::from(name);
        match fsat::unlink_file(self.dir(area), &name) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => {
                Err(anyhow::Error::new(e).context(format!("failed to delete: {}", self.shown(area, &name).display())))
            }
        }
    }

    /// The names in `area` that are valid UTF-8, read through its held
    /// descriptor: of the first `max` names in directory order, with
    /// whether the directory holds more (audit FU-6).
    pub fn names(&self, area: Area, max: usize) -> Result<(Vec<String>, bool)> {
        let shown = match area {
            Area::Vault => &self.path,
            Area::Meta => &self.meta_path,
        };
        let (names, more) = fsat::list_names_limited(self.dir(area), max)
            .with_context(|| format!("failed to read directory: {}", shown.display()))?;
        Ok((names.into_iter().filter_map(|n| n.into_string().ok()).collect(), more))
    }

    /// Whether `name` in `area` is a regular file, inspected without
    /// following a link, relative to the held directory.
    pub fn is_regular(&self, area: Area, name: &str) -> Result<bool> {
        let name = OsString::from(name);
        let facts = fsat::entry_facts(self.dir(area), &name)
            .with_context(|| format!("failed to inspect: {}", self.shown(area, &name).display()))?;
        Ok(facts.is_some_and(|f| f.kind == EntryKind::RegularFile))
    }

    /// Unlink `name` in `area` only when it is a regular file (inspected
    /// without following a link, relative to the held directory). Returns
    /// whether it was removed; a missing name, a link or another type is
    /// left and gives `false`.
    pub fn remove_regular(&self, area: Area, name: &str) -> Result<bool> {
        let name = OsString::from(name);
        let dir = self.dir(area);
        let shown = self.shown(area, &name);
        let facts = fsat::entry_facts(dir, &name).with_context(|| format!("failed to inspect: {}", shown.display()))?;
        if !facts.is_some_and(|f| f.kind == EntryKind::RegularFile) {
            return Ok(false);
        }
        match fsat::unlink_file(dir, &name) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(anyhow::Error::new(e).context(format!("failed to delete: {}", shown.display()))),
        }
    }
}

/// Open `meta/` in the vault: created (and verified) when missing, opened
/// without following a link when present. Returns it as a [`Created`] so the
/// caller can remove it again after a later failure.
fn open_meta(vault: &Created, policy: &CreatePolicy<'_>) -> Result<Created> {
    let name = OsStr::new(META_NAME);
    let at = vault.physical().join(name);
    let dir = vault
        .dir()
        .try_clone()
        .with_context(|| format!("failed to open quarantine vault: {}", vault.physical().display()))?;
    let kind = fsat::entry_kind(&dir, name).with_context(|| format!("failed to inspect: {}", at.display()))?;
    match kind {
        EntryKind::Missing => {
            fsat::create_missing_dirs(dir, vault.physical(), &[name.to_os_string()], policy).map_err(create_error)
        }
        EntryKind::Directory => {
            let euid = fsat::effective_uid();
            let meta = fsat::open_existing_dir(&dir, name, euid).map_err(|e| match e {
                OpenError::Changed => {
                    anyhow::anyhow!("vault metadata directory changed while it was opened: {}", at.display())
                }
                OpenError::Io(source) => {
                    anyhow::Error::new(source).context(format!("failed to open: {}", at.display()))
                }
            })?;
            fsat::create_missing_dirs(meta, &at, &[], policy).map_err(create_error)
        }
        EntryKind::Symlink | EntryKind::RegularFile | EntryKind::Other => Err(anyhow::anyhow!(
            "vault metadata directory is not a directory (a symbolic link or another file type is never followed): {}",
            at.display()
        )),
    }
}

/// Open `name` in `dir` for reading with `O_NOFOLLOW | O_NONBLOCK`, as a
/// regular file; `shown` names it in errors. `None` when it does not exist.
fn open_checked(dir: &Dir, name: &OsStr, shown: &Path) -> Result<Option<(File, std::fs::Metadata)>> {
    let file = match fsat::open_file_nofollow(dir, name) {
        Ok(f) => f,
        Err(OpenFileError::Symlink) => {
            anyhow::bail!("vault file is a symbolic link; not followed: {}", shown.display())
        }
        Err(OpenFileError::Missing) => return Ok(None),
        Err(OpenFileError::Io(e)) => {
            return Err(anyhow::Error::new(e).context(format!("failed to open vault file: {}", shown.display())));
        }
    };
    let meta = file
        .metadata()
        .with_context(|| format!("failed to stat vault file: {}", shown.display()))?;
    if !meta.is_file() {
        anyhow::bail!("vault file is not a regular file: {}", shown.display());
    }
    Ok(Some((file, meta)))
}

/// Open `name` in `dir` for reading, as a regular file of at most `cap`
/// bytes; `shown` names it in errors. Returns the content and the metadata
/// of the descriptor it was read from.
fn read_capped(dir: &Dir, name: &OsStr, shown: &Path, cap: u64) -> Result<(Vec<u8>, std::fs::Metadata)> {
    let Some((file, meta)) = open_checked(dir, name, shown)? else {
        return Err(anyhow::Error::new(io::Error::from(io::ErrorKind::NotFound))
            .context(format!("vault file not found: {}", shown.display())));
    };
    if meta.len() > cap {
        anyhow::bail!(
            "vault file is larger than allowed ({} bytes, at most {cap}): {}",
            meta.len(),
            shown.display()
        );
    }
    let mut data = Vec::new();
    file.take(cap.saturating_add(1))
        .read_to_end(&mut data)
        .with_context(|| format!("failed to read vault file: {}", shown.display()))?;
    if data.len() as u64 > cap {
        anyhow::bail!(
            "vault file grew beyond {cap} bytes while it was read: {}",
            shown.display()
        );
    }
    Ok((data, meta))
}

/// Read the key, or create it when it does not exist, with the ladder and
/// the reader rules of design 15.4a ([`crate::key`]), every call relative to
/// the vault descriptor. Returns the key and its owner.
fn load_or_create_key(vault: &Dir, vault_path: &Path) -> Result<([u8; KEY_LEN], u32)> {
    // The 32 bytes come from the suite provider (P010 C0 design 4.2); the
    // ladder and the reader rules are unchanged.
    let key = prx_sd_crypto::crypto()
        .and_then(prx_sd_crypto::Crypto::random::<KEY_LEN>)
        .context("failed to generate the vault key")?;
    let mut io = UnixKeyIo {
        vault,
        vault_path,
        shown: vault_path.join(KEY_NAME),
    };
    crate::key::load_or_create(&mut io, key)
}

/// A file this call created for the key: the temporary key, or `.key`.
struct HeldKey {
    file: File,
    name: OsString,
}

/// [`crate::key::KeyIo`] on the held vault descriptor.
struct UnixKeyIo<'a> {
    vault: &'a Dir,
    vault_path: &'a Path,
    shown: PathBuf,
}

impl crate::key::KeyIo for UnixKeyIo<'_> {
    type Held = HeldKey;

    fn key_path(&self) -> &Path {
        &self.shown
    }

    fn link_supported(&self) -> bool {
        true
    }

    fn create_temp(&mut self, key: &[u8; KEY_LEN]) -> Result<HeldKey> {
        let name = OsString::from(format!(".key.tmp-{}", uuid::Uuid::new_v4().simple()));
        let temp_shown = self.vault_path.join(&name);
        let file = fsat::create_file_exclusive(self.vault, &name)
            .with_context(|| format!("failed to create vault key: {}", temp_shown.display()))?;
        let held = HeldKey { file, name };
        let written = hook(Hook::AfterCreate)
            .and_then(|()| (&held.file).write_all(key))
            .and_then(|()| held.file.sync_all());
        if let Err(e) = written {
            self.discard_temp(held, true);
            return Err(anyhow::Error::new(e).context(format!("failed to write vault key: {}", self.shown.display())));
        }
        Ok(held)
    }

    fn link(&mut self, temp: &HeldKey) -> io::Result<()> {
        fsat::link_within(self.vault, &temp.name, OsStr::new(KEY_NAME))
    }

    fn classify_link(&self, err: &io::Error) -> crate::key::Outcome {
        crate::key::classify_link(err)
    }

    fn rename_noreplace(&mut self, temp: &mut HeldKey) -> io::Result<()> {
        fsat::rename_within_noreplace(self.vault, &temp.name, OsStr::new(KEY_NAME))?;
        temp.name = OsString::from(KEY_NAME);
        Ok(())
    }

    fn classify_rename(&self, err: &io::Error) -> crate::key::Outcome {
        crate::key::classify_noreplace(err)
    }

    fn discard_temp(&mut self, temp: HeldKey, expected: bool) {
        if temp.name == KEY_NAME {
            // Rung 2 moved it: the temporary name is gone.
            return;
        }
        let temp_shown = self.vault_path.join(&temp.name);
        match fsat::unlink_if_same(self.vault, &temp.name, &temp.file) {
            Ok(false) if expected => {
                tracing::warn!(path = ?temp_shown, "temporary vault key is no longer the created file; left");
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(path = ?temp_shown, error = %e, "failed to remove temporary vault key"),
        }
    }

    fn create_in_place(&mut self) -> io::Result<HeldKey> {
        let file = fsat::create_file_exclusive(self.vault, OsStr::new(KEY_NAME))?;
        Ok(HeldKey {
            file,
            name: OsString::from(KEY_NAME),
        })
    }

    fn write_placed(&mut self, placed: &mut HeldKey, key: &[u8; KEY_LEN]) -> io::Result<()> {
        (&placed.file).write_all(key)?;
        placed.file.sync_all()
    }

    fn remove_placed(&mut self, placed: HeldKey) {
        if let Err(e) = fsat::unlink_if_same(self.vault, OsStr::new(KEY_NAME), &placed.file) {
            tracing::warn!(path = ?self.shown, error = %e, "failed to remove partial vault key");
        }
    }

    fn check_placed(&mut self, placed: &HeldKey, _key: &[u8; KEY_LEN]) -> io::Result<Option<u32>> {
        // A fresh fstat after the write: on msdosfs the inode number of an
        // empty file differs from the same file with data (design 15.4a).
        let held = placed.file.metadata()?;
        let facts = fsat::entry_facts(self.vault, OsStr::new(KEY_NAME))?;
        let ours = facts.is_some_and(|f| {
            f.kind == EntryKind::RegularFile
                && (f.stamp.dev, f.stamp.ino) == (held.dev(), held.ino())
                && f.stamp.size == KEY_LEN as u64
        });
        Ok(ours.then(|| held.uid()))
    }

    fn sync_dir(&mut self) {
        if let Err(e) = fsat::sync_dir(self.vault) {
            tracing::warn!(path = ?self.vault_path, error = %e, "vault directory sync failed");
        }
    }

    fn read(&mut self) -> Result<crate::key::KeyRead> {
        let (data, meta) = read_capped(self.vault, OsStr::new(KEY_NAME), &self.shown, KEY_LEN as u64)?;
        Ok(crate::key::KeyRead::Data {
            data,
            owner: meta.uid(),
        })
    }

    fn sleep(&mut self, pause: std::time::Duration) {
        std::thread::sleep(pause);
    }
}

/// A file being quarantined: its parent's descriptor from the walk, its
/// name, and the descriptor it is read from (design 2.5 steps 2 to 5, 7).
#[derive(Debug)]
pub struct Source {
    dir: Dir,
    name: OsString,
    shown: PathBuf,
    file: File,
    stamp: FileStamp,
    size: u64,
    attributes: SourceAttributes,
}

fn walk_denial(err: WalkError) -> anyhow::Error {
    match err {
        WalkError::Symlink { at, .. } | WalkError::TooManyLinks { at } => {
            denied(QuarantineDenied::Symlink { path: at })
        }
        WalkError::NotADirectory { at } => denied(QuarantineDenied::NotARegularFile { path: at }),
        WalkError::Changed { at } => denied(QuarantineDenied::SourceChanged { path: at }),
        other => walk_error("failed to resolve the file to quarantine", other),
    }
}

fn not_found(path: &Path) -> anyhow::Error {
    anyhow::Error::new(io::Error::from(io::ErrorKind::NotFound))
        .context(format!("file to quarantine not found: {}", path.display()))
}

impl Source {
    /// Steps 2 to 4 of design 2.5, the first stamp check of 14.2 item 6 and
    /// the size limit `limit` (15.1, 15.2). `path` is absolute and has no
    /// `..` component.
    pub fn open(path: &Path, expect: Option<FileStamp>, limit: u64) -> Result<Self> {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(denied(QuarantineDenied::NotARegularFile {
                path: path.to_path_buf(),
            }));
        };
        let euid = fsat::effective_uid();
        let walked = fsat::walk(parent, euid).map_err(walk_denial)?;
        if !walked.missing.is_empty() {
            let mut missing = walked.physical;
            missing.extend(&walked.missing);
            missing.push(name);
            return Err(not_found(&missing));
        }
        let dir = walked.deepest;
        let shown = walked.physical.join(name);
        let file = match fsat::open_file_nofollow(&dir, name) {
            Ok(f) => f,
            Err(OpenFileError::Symlink) => return Err(denied(QuarantineDenied::Symlink { path: shown })),
            Err(OpenFileError::Missing) => return Err(not_found(&shown)),
            Err(OpenFileError::Io(e)) => {
                return Err(anyhow::Error::new(e).context(format!("failed to open file: {}", shown.display())));
            }
        };
        let meta = file
            .metadata()
            .with_context(|| format!("failed to stat file: {}", shown.display()))?;
        if !meta.is_file() {
            return Err(denied(QuarantineDenied::NotARegularFile { path: shown }));
        }
        let stamp = FileStamp::of(&meta).ok_or_else(|| anyhow::anyhow!("no file stamp on this platform"))?;
        if expect.is_some_and(|expected| expected != stamp) {
            tracing::debug!(path = ?shown, "quarantine refused: the file is not the one that was scanned");
            return Err(denied(QuarantineDenied::SourceChanged { path: shown }));
        }
        if meta.len() > limit {
            return Err(denied(QuarantineDenied::SourceTooLarge {
                path: shown,
                size: meta.len(),
                limit,
            }));
        }
        if !hard_link_allowed(euid, meta.uid(), meta.nlink(), &dir.info()) {
            return Err(denied(QuarantineDenied::HardLinked {
                path: shown,
                links: meta.nlink(),
            }));
        }
        let attributes = SourceAttributes {
            uid: meta.uid(),
            gid: meta.gid(),
            mode: meta.mode() & 0o7777,
            mtime: meta.modified().ok().map(DateTime::<Utc>::from),
        };
        Ok(Self {
            dir,
            name: name.to_os_string(),
            shown,
            file,
            stamp,
            size: meta.len(),
            attributes,
        })
    }

    /// Size of the opened file, from its `fstat`.
    pub const fn size(&self) -> u64 {
        self.size
    }

    /// Physical path of the file.
    pub fn path(&self) -> &Path {
        &self.shown
    }

    /// Owner (`st_uid`) of the opened descriptor.
    pub const fn owner(&self) -> u32 {
        self.attributes.uid
    }

    /// Owner, group, mode and modification time from the opened descriptor.
    #[allow(clippy::unnecessary_wraps)] // same signature as the non-Unix fallback, which records none
    pub const fn attributes(&self) -> Option<SourceAttributes> {
        Some(self.attributes)
    }

    /// Step 5: the whole content, from the descriptor, into `buffer` (design
    /// 15.2: reserved by the caller for the opened size plus the tag): at
    /// most the opened size plus one byte is read, and anything other than
    /// exactly the opened size means the file changed (`SourceChanged`).
    pub fn read_into(&self, buffer: &mut Vec<u8>) -> Result<()> {
        hook(Hook::AddAfterOpen).with_context(|| format!("failed to read file: {}", self.shown.display()))?;
        let read = read_opened(&self.file, self.size, &self.shown, buffer);
        #[cfg(test)]
        crate::vault::LAST_ADD_READ.with(|last| last.set(Some(buffer.len())));
        read?;
        hook(Hook::AddAfterRead).with_context(|| format!("failed to read file: {}", self.shown.display()))?;
        Ok(())
    }

    /// Step 7: unlink the name while it still refers to the file that was
    /// read (`dev`/`ino`), or, with an expected stamp, while it still carries
    /// that whole stamp. Returns how many other names the file has.
    pub fn remove(self, expect: Option<FileStamp>) -> Result<u64> {
        hook(Hook::AddBeforeUnlink).with_context(|| format!("failed to remove original: {}", self.shown.display()))?;
        let facts = fsat::entry_facts(&self.dir, &self.name)
            .with_context(|| format!("failed to inspect original: {}", self.shown.display()))?;
        let unchanged = facts.is_some_and(|f| match expect {
            Some(expected) => f.stamp == expected,
            None => f.stamp.same_file(&self.stamp),
        });
        let Some(facts) = facts.filter(|_| unchanged) else {
            tracing::warn!(path = ?self.shown, "quarantine refused: source changed before its name was removed");
            return Err(denied(QuarantineDenied::SourceChanged { path: self.shown }));
        };
        fsat::unlink_file(&self.dir, &self.name).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                denied(QuarantineDenied::SourceChanged {
                    path: self.shown.clone(),
                })
            } else {
                anyhow::Error::new(e).context(format!("failed to delete original file: {}", self.shown.display()))
            }
        })?;
        Ok(facts.nlink.saturating_sub(1))
    }
}
