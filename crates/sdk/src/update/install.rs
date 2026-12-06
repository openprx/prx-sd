//! Staging, swap and bookkeeping of a signature update in the data
//! directory.
//!
//! Layout during an update, all directly inside the data directory and all
//! named with the prefix [`STAGING_PREFIX`] (amendments A18, A23):
//!
//! - `<base>/` (mode `0700`): the downloaded archive and the extracted
//!   `hashes/` tree;
//! - `<base>-yara/` and `<base>-ioc/` (mode `0700` until the swap, then
//!   `0755`): the new `yara/` and `ioc/` trees;
//! - `<base>-old-yara/` and `<base>-old-ioc/`: the replaced trees, removed
//!   after the swap.
//!
//! Siblings rather than subdirectories of `<base>`, because the swap is a
//! rename within one held directory descriptor (`fsat::rename_within`).
//!
//! `yara/` follows the install record of amendment A23 (P008-A18):
//! `signatures/yara-installed.json` lists the relative paths and SHA-256 of
//! the files the last update installed. The new tree holds the archive's
//! files plus every file of the old tree that the archive does not replace,
//! except the files the record lists with an unchanged hash (installed by
//! the previous update and gone upstream). Without a record nothing is
//! dropped. Entries of the old tree that are not regular files (symbolic
//! links, FIFOs) are not carried over. `yara-local/` is never touched.
//!
//! Every step acts relative to directory descriptors and never follows a
//! symbolic link. The signature database is opened by path (LMDB), after
//! `signatures` was checked to be a real directory.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg};
use prx_sd_safefs::fsat::{self, Dir, EntryKind, OpenError, OpenFileError, WalkError};
use prx_sd_signatures::SignatureDatabase;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use super::archive::{self, Extracted, Targets};
use super::{InstallStage, UpdateEvent, UpdateOutcome};
use crate::error::{Operation, Refusal, SdkError};
use crate::job::{CancelToken, JobKind};
use crate::path::SdkPath;

/// Prefix of every staging directory; leftovers with it are removed by the
/// next update.
pub(super) const STAGING_PREFIX: &str = ".update-staging-";

/// Deepest directory level below a tree root that extraction creates and
/// the merge and the count descend into.
pub(super) const MAX_DEPTH: usize = 32;

/// Deepest level [`remove_tree`] descends to (leftovers can be deeper than
/// what extraction creates).
const MAX_REMOVE_DEPTH: usize = 64;

const COMMIT_FILE: &str = "commit_sha";
const RECORD_FILE: &str = "yara-installed.json";
const ARCHIVE_FILE: &str = "archive.tar.gz";
/// Lock file of the update, directly in the data directory.
pub(super) const LOCK_FILE: &str = ".update.lock";
const MAX_COMMIT_FILE: u64 = 256;
const MAX_RECORD_FILE: u64 = 64 * 1024 * 1024;

/// Map a write error in the data directory.
pub(super) fn write_error(e: io::Error) -> SdkError {
    SdkError::io("failed to write the data directory", e, Operation::WriteDataDir, None)
}

fn open_error(e: OpenError, path: &Path) -> SdkError {
    match e {
        OpenError::Changed => SdkError::Refused {
            reason: Refusal::TargetChanged,
            path: Some(SdkPath::from(path)),
        },
        OpenError::Io(e) => SdkError::io(
            "failed to open a directory in the data directory",
            e,
            Operation::WriteDataDir,
            Some(path),
        ),
    }
}

/// Give an open file `mode` (through its descriptor).
pub(super) fn set_file_mode(file: &File, mode: u32) -> Result<(), SdkError> {
    file.set_permissions(std::fs::Permissions::from_mode(mode))
        .map_err(write_error)
}

/// Give the directory `name` in `parent`, which must still be `dir`, mode
/// `mode`, through a descriptor opened without following a link.
fn set_dir_mode(parent: &Dir, name: &OsStr, dir: &Dir, mode: u32) -> Result<(), SdkError> {
    let file = fsat::open_file_nofollow(parent, name).map_err(|e| match e {
        OpenFileError::Io(e) => write_error(e),
        OpenFileError::Symlink | OpenFileError::Missing => SdkError::Refused {
            reason: Refusal::TargetChanged,
            path: None,
        },
    })?;
    let meta = file.metadata().map_err(write_error)?;
    if fsat::FileId::of(&meta) != dir.id() {
        return Err(SdkError::Refused {
            reason: Refusal::TargetChanged,
            path: None,
        });
    }
    set_file_mode(&file, mode)
}

/// Create the directory `name` in `parent`, which must not exist, and open
/// it (mode `0700`, verified to be the one this call created).
fn make_new_dir(parent: &Dir, name: &OsStr) -> Result<Dir, SdkError> {
    if !fsat::make_dir(parent, name).map_err(write_error)? {
        return Err(write_error(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "staging directory already exists",
        )));
    }
    fsat::open_made_dir(parent, name, fsat::effective_uid()).map_err(|e| open_error(e, Path::new(name)))
}

/// Open the directories `parts` below `root`, creating the missing ones with
/// mode `0755`. Used inside staging trees only.
pub(super) fn ensure_dirs(root: &Dir, parts: &[OsString]) -> Result<Dir, SdkError> {
    let euid = fsat::effective_uid();
    let mut current = root.try_clone().map_err(write_error)?;
    for part in parts {
        let next = if fsat::make_dir(&current, part).map_err(write_error)? {
            let made = fsat::open_made_dir(&current, part, euid).map_err(|e| open_error(e, Path::new(part)))?;
            set_dir_mode(&current, part, &made, 0o755)?;
            made
        } else {
            fsat::open_existing_dir(&current, part, euid).map_err(|e| match e {
                OpenError::Changed => SdkError::Corrupt {
                    what: "signature archive",
                    detail: "an entry is both a file and a directory".to_string(),
                },
                OpenError::Io(e) => write_error(e),
            })?
        };
        current = next;
    }
    Ok(current)
}

/// Remove the directory `name` in `parent` with everything in it, without
/// following a link. A name that is not a directory (or is gone) is left
/// alone.
fn remove_tree(parent: &Dir, name: &OsStr, depth: usize) -> io::Result<()> {
    let dir = match fsat::open_existing_dir(parent, name, fsat::effective_uid()) {
        Ok(dir) => dir,
        Err(OpenError::Changed) => return Ok(()),
        Err(OpenError::Io(e)) => return Err(e),
    };
    remove_contents(&dir, depth)?;
    fsat::remove_dir_if_same(parent, name, &dir).map(|_| ())
}

fn remove_contents(dir: &Dir, depth: usize) -> io::Result<()> {
    for child in fsat::list_names(dir)? {
        match fsat::entry_kind(dir, &child)? {
            EntryKind::Missing => {}
            EntryKind::Directory if depth < MAX_REMOVE_DEPTH => remove_tree(dir, &child, depth + 1)?,
            EntryKind::Directory => return Err(io::Error::other("directory tree too deep to remove")),
            EntryKind::Symlink | EntryKind::RegularFile | EntryKind::Other => fsat::unlink_file(dir, &child)?,
        }
    }
    Ok(())
}

/// Owner and mode (`st_mode`, type bits included) of one directory, as the
/// root rule sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DirFacts {
    pub uid: u32,
    pub mode: u32,
}

impl DirFacts {
    const fn of(info: &fsat::DirInfo) -> Self {
        Self {
            uid: info.uid,
            mode: info.mode,
        }
    }
}

const WRITABLE_BY_OTHERS: u32 = 0o022;
const STICKY: u32 = 0o1000;

/// The root rule of an update (audit MF-1 and R2-MF-1): when `euid` is 0,
/// every directory of `chain` (from `/` down to the data directory, or to
/// its nearest existing ancestor when `data_dir_exists` is false) and every
/// directory of `children` (`signatures/`, `yara/`, `ioc/` when they exist)
/// must be owned by root and not writable by group or others. One
/// exception: an ancestor of the data directory that is sticky (such as
/// `/tmp`) may be writable by others when the next directory down is owned
/// by root, since then only root can rename or remove that entry.
///
/// With such a chain no one but root can change what the data directory's
/// path, or `signatures/`, resolves to, so the signature database, which
/// LMDB opens by path, cannot be redirected.
///
/// On failure returns the index of the offending directory in `chain`
/// followed by `children`, and the refusal: `ForeignOwnedDataDir` with its
/// owner, or with owner 0 when the directory is root's but writable by
/// others.
pub(super) fn root_rule(
    euid: u32,
    chain: &[DirFacts],
    data_dir_exists: bool,
    children: &[DirFacts],
) -> Result<(), (usize, Refusal)> {
    if euid != 0 {
        return Ok(());
    }
    let last = chain.len().saturating_sub(1);
    for (i, facts) in chain.iter().enumerate() {
        if facts.uid != 0 {
            return Err((i, Refusal::ForeignOwnedDataDir { owner: facts.uid }));
        }
        // A sticky ancestor may be writable by others: the next level is
        // checked in the next round and must be root's, so it names a
        // foreign owner there. The data directory itself gets no exception.
        let is_data_dir = data_dir_exists && i == last;
        if facts.mode & WRITABLE_BY_OTHERS != 0 && (is_data_dir || facts.mode & STICKY == 0) {
            return Err((i, Refusal::ForeignOwnedDataDir { owner: 0 }));
        }
    }
    for (j, facts) in children.iter().enumerate() {
        if facts.uid != 0 {
            return Err((chain.len() + j, Refusal::ForeignOwnedDataDir { owner: facts.uid }));
        }
        if facts.mode & WRITABLE_BY_OTHERS != 0 {
            return Err((chain.len() + j, Refusal::ForeignOwnedDataDir { owner: 0 }));
        }
    }
    Ok(())
}

/// The directories the root rule judges, with their paths: the walked chain
/// (facts from `fstat` of each descriptor the walk opened) and, when the
/// data directory exists, `signatures/`, `yara/` and `ioc/` opened without
/// following a link through the walk's descriptor. A symbolic link at one
/// of those three names is refused here.
pub(super) fn rule_facts(walked: &fsat::Walked) -> Result<RuleFacts, SdkError> {
    let chain: Vec<DirFacts> = walked.chain.iter().map(DirFacts::of).collect();
    let mut paths = Vec::with_capacity(chain.len() + 3);
    let mut prefix = PathBuf::from("/");
    paths.push(prefix.clone());
    for component in walked.physical.components().skip(1) {
        prefix.push(component);
        paths.push(prefix.clone());
    }
    let mut children = Vec::new();
    if walked.missing.is_empty() {
        let euid = fsat::effective_uid();
        for name in ["signatures", "yara", "ioc"] {
            let path = walked.physical.join(name);
            match fsat::entry_kind(&walked.deepest, OsStr::new(name)).map_err(|e| {
                SdkError::io(
                    "failed to inspect the data directory",
                    e,
                    Operation::ReadDataDir,
                    Some(&path),
                )
            })? {
                EntryKind::Directory => {
                    let dir = fsat::open_existing_dir(&walked.deepest, OsStr::new(name), euid)
                        .map_err(|e| open_error(e, &path))?;
                    children.push(DirFacts::of(&dir.info()));
                    paths.push(path);
                }
                EntryKind::Symlink => {
                    return Err(SdkError::Refused {
                        reason: Refusal::Symlink,
                        path: Some(SdkPath::from(path)),
                    });
                }
                EntryKind::Missing | EntryKind::RegularFile | EntryKind::Other => {}
            }
        }
    }
    Ok((chain, children, paths))
}

/// The chain, the children and the path of each, in that order.
pub(super) type RuleFacts = (Vec<DirFacts>, Vec<DirFacts>, Vec<PathBuf>);

/// Apply [`root_rule`] to a walk; the refusal names the offending
/// directory.
fn root_rule_on(euid: u32, walked: &fsat::Walked) -> Result<(), SdkError> {
    if euid != 0 {
        return Ok(());
    }
    let (chain, children, paths) = rule_facts(walked)?;
    root_rule(euid, &chain, walked.missing.is_empty(), &children).map_err(|(index, reason)| SdkError::Refused {
        reason,
        path: paths.get(index).map(|p| SdkPath::from(p.as_path())),
    })
}

/// The root rule at job start, before anything else touches the data
/// directory or the network. Nothing is checked (nor read) when `euid` is
/// not 0.
pub(super) fn check_root_guard(data_dir: &Path, euid: u32) -> Result<(), SdkError> {
    if euid != 0 {
        return Ok(());
    }
    let walked = walk_data_dir(data_dir)?;
    root_rule_on(euid, &walked)
}

fn walk_data_dir(data_dir: &Path) -> Result<fsat::Walked, SdkError> {
    fsat::walk(data_dir, fsat::effective_uid()).map_err(|e| match e {
        WalkError::Symlink { at, .. } => SdkError::Refused {
            reason: Refusal::Symlink,
            path: Some(SdkPath::from(at)),
        },
        WalkError::Changed { at } => SdkError::Refused {
            reason: Refusal::TargetChanged,
            path: Some(SdkPath::from(at)),
        },
        WalkError::Io { at, source } => SdkError::io(
            "failed to open the data directory",
            source,
            Operation::WriteDataDir,
            Some(&at),
        ),
        other => SdkError::Io {
            context: "failed to open the data directory".to_string(),
            source: io::Error::other(format!("{other:?}")),
        },
    })
}

/// Read a small regular file `name` in `dir` without following a link;
/// `None` when it is missing, not a regular file or larger than `max`.
fn read_small(dir: &Dir, name: &str, max: u64) -> Option<Vec<u8>> {
    let file = fsat::open_file_nofollow(dir, OsStr::new(name)).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > max {
        return None;
    }
    let mut out = Vec::new();
    file.take(max.saturating_add(1)).read_to_end(&mut out).ok()?;
    (u64::try_from(out.len()).unwrap_or(u64::MAX) <= max).then_some(out)
}

/// The commit of the installed signatures (`signatures/commit_sha`), read
/// without following a link; `None` when absent or unreadable.
pub(super) fn read_local_commit(data_dir: &Path) -> Option<String> {
    let data = fsat::walk(data_dir, fsat::effective_uid()).ok()?;
    if !data.missing.is_empty() {
        return None;
    }
    let signatures = fsat::open_existing_dir(&data.deepest, OsStr::new("signatures"), fsat::effective_uid()).ok()?;
    let bytes = read_small(&signatures, COMMIT_FILE, MAX_COMMIT_FILE)?;
    let text = String::from_utf8(bytes).ok()?;
    let commit = text.trim();
    (!commit.is_empty()).then(|| commit.to_string())
}

/// The install record of the previous update; `None` when absent or not
/// readable as one (then nothing is dropped from `yara/`).
fn read_record(signatures: Option<&Dir>) -> Option<BTreeMap<String, String>> {
    let bytes = read_small(signatures?, RECORD_FILE, MAX_RECORD_FILE)?;
    match serde_json::from_slice::<Record>(&bytes) {
        Ok(record) => Some(record.files),
        Err(e) => {
            tracing::warn!(error = %e, "ignoring an unreadable yara install record");
            None
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Record {
    files: BTreeMap<String, String>,
}

/// Write `bytes` to `name` in `dir` atomically: exclusive temporary file,
/// `fsync`, mode `0644`, rename over `name` (a link at `name` is replaced,
/// never followed).
fn write_atomically(dir: &Dir, name: &str, bytes: &[u8]) -> Result<(), SdkError> {
    let tmp = OsString::from(format!(".{name}.tmp-{}", uuid::Uuid::new_v4().simple()));
    let mut file = fsat::create_file_exclusive(dir, &tmp).map_err(write_error)?;
    let written = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(write_error)
        .and_then(|()| set_file_mode(&file, 0o644))
        .and_then(|()| fsat::rename_within(dir, &tmp, OsStr::new(name)).map_err(write_error));
    if written.is_err() {
        let _ = fsat::unlink_if_same(dir, &tmp, &file);
    }
    written
}

/// How an entry of the data directory may be used by the install.
fn check_entry(data: &Dir, data_dir: &Path, name: &str) -> Result<EntryKind, SdkError> {
    let path = data_dir.join(name);
    match fsat::entry_kind(data, OsStr::new(name)).map_err(|e| {
        SdkError::io(
            "failed to inspect the data directory",
            e,
            Operation::ReadDataDir,
            Some(&path),
        )
    })? {
        kind @ (EntryKind::Missing | EntryKind::Directory) => Ok(kind),
        EntryKind::Symlink => Err(SdkError::Refused {
            reason: Refusal::Symlink,
            path: Some(SdkPath::from(path)),
        }),
        EntryKind::RegularFile | EntryKind::Other => Err(SdkError::Corrupt {
            what: "data directory",
            detail: format!("{name} is not a directory"),
        }),
    }
}

/// Open `signatures` in the data directory, creating it (mode `0755`) when
/// missing.
fn ensure_signatures_dir(data: &Dir) -> Result<Dir, SdkError> {
    let parts = [OsString::from("signatures")];
    ensure_dirs(data, &parts)
}

/// Take the exclusive update lock: [`LOCK_FILE`] in the data directory,
/// opened (or created) without following a link, `flock` without waiting.
/// Another process's update holds it for its whole install path, so its
/// staging directories are never taken for leftovers.
fn lock_data_dir(data: &Dir, lock_path: &Path) -> Result<Flock<File>, SdkError> {
    let name = OsStr::new(LOCK_FILE);
    let lock_error = |e: io::Error| {
        SdkError::io(
            "failed to take the update lock",
            e,
            Operation::WriteDataDir,
            Some(lock_path),
        )
    };
    let file = match fsat::open_file_nofollow(data, name) {
        Ok(file) => file,
        Err(OpenFileError::Missing) => match fsat::create_file_exclusive(data, name) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                fsat::open_file_nofollow(data, name).map_err(|e| lock_open_error(e, lock_path))?
            }
            Err(e) => return Err(lock_error(e)),
        },
        Err(e) => return Err(lock_open_error(e, lock_path)),
    };
    if !file.metadata().map_err(lock_error)?.is_file() {
        return Err(SdkError::Refused {
            reason: Refusal::NotARegularFile,
            path: Some(SdkPath::from(lock_path)),
        });
    }
    Flock::lock(file, FlockArg::LockExclusiveNonblock).map_err(|(_, errno)| {
        if errno == Errno::EWOULDBLOCK {
            SdkError::Busy {
                job: JobKind::SignatureUpdate,
            }
        } else {
            lock_error(errno.into())
        }
    })
}

fn lock_open_error(e: OpenFileError, lock_path: &Path) -> SdkError {
    let path = Some(SdkPath::from(lock_path));
    match e {
        OpenFileError::Symlink => SdkError::Refused {
            reason: Refusal::Symlink,
            path,
        },
        OpenFileError::Missing => SdkError::Refused {
            reason: Refusal::TargetChanged,
            path,
        },
        OpenFileError::Io(e) => SdkError::io(
            "failed to take the update lock",
            e,
            Operation::WriteDataDir,
            Some(lock_path),
        ),
    }
}

/// Before LMDB opens `signatures/` by path: the directory the path resolves
/// to now (a fresh descriptor walk) must be the one held through the data
/// directory's descriptor (same device and inode), and `data.mdb` and
/// `lock.mdb` in it must be missing or regular files, never links. LMDB
/// resolves the path once more itself; that last resolution can only be
/// changed by someone who can write a directory on the path, which the
/// root rule excludes for root.
fn verify_database_dir(held: &Dir, path: &Path) -> Result<(), SdkError> {
    let changed = || SdkError::Refused {
        reason: Refusal::TargetChanged,
        path: Some(SdkPath::from(path)),
    };
    let walked = walk_data_dir(path)?;
    if !walked.missing.is_empty() || walked.deepest.id() != held.id() {
        return Err(changed());
    }
    for name in ["data.mdb", "lock.mdb"] {
        let file = path.join(name);
        match fsat::entry_kind(held, OsStr::new(name)).map_err(|e| {
            SdkError::io(
                "failed to inspect the signature database",
                e,
                Operation::ReadDataDir,
                Some(&file),
            )
        })? {
            EntryKind::Missing | EntryKind::RegularFile => {}
            EntryKind::Symlink => {
                return Err(SdkError::Refused {
                    reason: Refusal::Symlink,
                    path: Some(SdkPath::from(file)),
                });
            }
            EntryKind::Directory | EntryKind::Other => {
                return Err(SdkError::Refused {
                    reason: Refusal::NotARegularFile,
                    path: Some(SdkPath::from(file)),
                });
            }
        }
    }
    Ok(())
}

/// Remove leftover staging directories: only directories (opened without
/// following a link) owned by the effective user.
fn remove_leftovers(data: &Dir) -> Result<(), SdkError> {
    let euid = fsat::effective_uid();
    for name in fsat::list_names(data).map_err(write_error)? {
        if !name.as_encoded_bytes().starts_with(STAGING_PREFIX.as_bytes()) {
            continue;
        }
        let dir = match fsat::open_existing_dir(data, &name, euid) {
            Ok(dir) if dir.uid() == euid => dir,
            Ok(_) | Err(OpenError::Changed) => continue,
            Err(OpenError::Io(e)) => {
                tracing::warn!(error = %e, "cannot open a leftover staging entry");
                continue;
            }
        };
        if let Err(e) = remove_contents(&dir, 0).and_then(|()| fsat::remove_dir_if_same(data, &name, &dir)) {
            tracing::warn!(error = %e, "cannot remove a leftover staging directory");
        }
    }
    Ok(())
}

/// Count regular files below `dir`, optionally only those whose extension
/// is `.yar` or `.yara`.
fn count_files(dir: &Dir, yara_only: bool, depth: usize) -> Result<u64, SdkError> {
    let mut count: u64 = 0;
    for name in fsat::list_names(dir).map_err(write_error)? {
        match fsat::entry_kind(dir, &name).map_err(write_error)? {
            EntryKind::RegularFile => {
                let ext = Path::new(&name).extension().and_then(OsStr::to_str).unwrap_or_default();
                if !yara_only || ext.eq_ignore_ascii_case("yar") || ext.eq_ignore_ascii_case("yara") {
                    count += 1;
                }
            }
            EntryKind::Directory if depth < MAX_DEPTH => {
                let sub = fsat::open_existing_dir(dir, &name, fsat::effective_uid())
                    .map_err(|e| open_error(e, Path::new(&name)))?;
                count += count_files(&sub, yara_only, depth + 1)?;
            }
            _ => {}
        }
    }
    Ok(count)
}

/// SHA-256 of an open file.
fn sha256_of(mut file: &File) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0_u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(buf.get(..n).unwrap_or_default());
    }
    Ok(archive::hex(&hasher.finalize()))
}

/// Whether a file of the old `yara/` tree is copied into the new one: only
/// a regular file with a single link, owned by the effective user. A hard
/// link to a file elsewhere (another user's, or a system file) is never
/// copied by content.
const fn carry_over_allowed(is_file: bool, nlink: u64, uid: u32, euid: u32) -> bool {
    is_file && nlink == 1 && uid == euid
}

/// Carry the files of the old `yara/` tree into the new one (see the module
/// documentation). `rel` is the path of `old` below `yara/`.
fn merge_old(
    old: &Dir,
    new: &Dir,
    rel: &mut Vec<OsString>,
    record: Option<&BTreeMap<String, String>>,
) -> Result<(), SdkError> {
    let euid = fsat::effective_uid();
    for name in fsat::list_names(old).map_err(write_error)? {
        rel.push(name.clone());
        let result = merge_entry(old, new, &name, rel, record, euid);
        rel.pop();
        result?;
    }
    Ok(())
}

fn merge_entry(
    old: &Dir,
    new: &Dir,
    name: &OsStr,
    rel: &mut Vec<OsString>,
    record: Option<&BTreeMap<String, String>>,
    euid: u32,
) -> Result<(), SdkError> {
    match fsat::entry_kind(old, name).map_err(write_error)? {
        EntryKind::Directory if rel.len() <= MAX_DEPTH => {
            let Ok(old_sub) = fsat::open_existing_dir(old, name, euid) else {
                return Ok(());
            };
            let new_sub = match fsat::entry_kind(new, name).map_err(write_error)? {
                EntryKind::Missing => ensure_dirs(new, &[name.to_os_string()])?,
                EntryKind::Directory => {
                    fsat::open_existing_dir(new, name, euid).map_err(|e| open_error(e, Path::new(name)))?
                }
                _ => {
                    tracing::warn!("an old yara directory is replaced by a file of the update");
                    return Ok(());
                }
            };
            merge_old(&old_sub, &new_sub, rel, record)
        }
        EntryKind::RegularFile => {
            if fsat::entry_kind(new, name).map_err(write_error)? != EntryKind::Missing {
                return Ok(()); // replaced by the update
            }
            let Ok(file) = fsat::open_file_nofollow(old, name) else {
                return Ok(());
            };
            let meta = file.metadata().map_err(write_error)?;
            if !carry_over_allowed(meta.is_file(), meta.nlink(), meta.uid(), euid) {
                tracing::warn!(
                    "an old yara file that is not a regular file with one link owned by this user is not carried over"
                );
                return Ok(());
            }
            let recorded = archive::joined(rel).and_then(|key| record.and_then(|r| r.get(&key)));
            if let Some(recorded) = recorded {
                let actual = sha256_of(&file).map_err(write_error)?;
                if &actual == recorded {
                    return Ok(()); // installed by the last update, gone upstream
                }
                (&file).seek(SeekFrom::Start(0)).map_err(write_error)?;
            }
            copy_file(&file, new, name)
        }
        EntryKind::Missing => Ok(()),
        EntryKind::Directory | EntryKind::Symlink | EntryKind::Other => {
            tracing::warn!("an old yara entry that is not a regular file is not carried over");
            Ok(())
        }
    }
}

/// Copy the open file `src` to a new file `name` in `dir`, mode `0644`.
fn copy_file(src: &File, dir: &Dir, name: &OsStr) -> Result<(), SdkError> {
    let mut src = src;
    let mut dst = fsat::create_file_exclusive(dir, name).map_err(write_error)?;
    io::copy(&mut src, &mut dst).map_err(write_error)?;
    set_file_mode(&dst, 0o644)
}

/// Replace `live` in the data directory by `new` (rename), moving the
/// existing `live` aside to `old` first. On a failed second rename the
/// first is undone.
fn swap(data: &Dir, live: &str, new: &OsStr, old: &OsStr) -> Result<(), SdkError> {
    let live = OsStr::new(live);
    if fsat::entry_kind(data, live).map_err(write_error)? == EntryKind::Missing {
        return fsat::rename_within(data, new, live).map_err(write_error);
    }
    fsat::rename_within(data, live, old).map_err(write_error)?;
    if let Err(e) = fsat::rename_within(data, new, live) {
        if let Err(undo) = fsat::rename_within(data, old, live) {
            tracing::error!(error = %undo, "cannot move the previous signature tree back");
        }
        return Err(write_error(e));
    }
    Ok(())
}

/// Parse one hash list and import it; mirrors `import_hash_directory` of
/// `sd update` (`<hex> <name>`, `<hex>,<name>`, `<hex>\t<name>` or a bare
/// hash; `#` comments).
fn import_hash_text(text: &str, db: &SignatureDatabase) -> Result<u64, SdkError> {
    let mut entries: Vec<(Vec<u8>, String)> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (hex_hash, name) = line
            .split_once([' ', '\t', ','])
            .map_or((line, "malware"), |(h, n)| (h.trim(), n.trim()));
        let name = if name.is_empty() { "malware" } else { name };
        if let Some(bytes) = decode_hex(hex_hash) {
            entries.push((bytes, name.to_string()));
        }
    }
    if entries.is_empty() {
        return Ok(0);
    }
    let imported = db
        .import_hashes(&entries)
        .map_err(|e| SdkError::engine("failed to import signature hashes", &e, Operation::WriteDataDir, None))?;
    Ok(u64::try_from(imported).unwrap_or(u64::MAX))
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| s.get(i..i + 2).and_then(|pair| u8::from_str_radix(pair, 16).ok()))
        .collect()
}

/// Import every `.txt` and `.csv` file below the staged `hashes` tree.
fn import_hash_tree(dir: &Dir, db: &SignatureDatabase, depth: usize) -> Result<u64, SdkError> {
    let mut total: u64 = 0;
    let mut names = fsat::list_names(dir).map_err(write_error)?;
    names.sort();
    for name in names {
        match fsat::entry_kind(dir, &name).map_err(write_error)? {
            EntryKind::Directory if depth < MAX_DEPTH => {
                let sub = fsat::open_existing_dir(dir, &name, fsat::effective_uid())
                    .map_err(|e| open_error(e, Path::new(&name)))?;
                total = total.saturating_add(import_hash_tree(&sub, db, depth + 1)?);
            }
            EntryKind::RegularFile => {
                let ext = Path::new(&name).extension().and_then(OsStr::to_str).unwrap_or_default();
                if ext != "txt" && ext != "csv" {
                    continue;
                }
                let Ok(mut file) = fsat::open_file_nofollow(dir, &name) else {
                    continue;
                };
                let mut text = String::new();
                if file.read_to_string(&mut text).is_err() {
                    continue; // not UTF-8: skipped, as `sd update` does
                }
                total = total.saturating_add(import_hash_text(&text, db)?);
            }
            _ => {}
        }
    }
    Ok(total)
}

/// The staging directories of one update.
pub(super) struct Staging {
    data_dir: PathBuf,
    data: Dir,
    base: String,
    root: Dir,
    yara: Dir,
    ioc: Dir,
    hashes: Dir,
    /// Exclusive lock on [`LOCK_FILE`], held until the staging set is
    /// dropped (after the cleanup).
    _lock: Flock<File>,
}

impl Staging {
    fn name(&self, suffix: &str) -> OsString {
        OsString::from(format!("{}{suffix}", self.base))
    }

    /// Open the data directory, remove leftover staging directories, and
    /// create this update's; returns the staging set and the (empty) file
    /// the archive is downloaded into.
    ///
    /// Refuses as root unless the data directory passes [`root_rule`] on the
    /// descriptors of this walk (`guard_euid` is the effective uid the rule
    /// decides on), and with
    /// [`SdkError::Busy`] while another process holds the update lock.
    pub(super) fn create(data_dir: &Path, guard_euid: u32) -> Result<(Self, File), SdkError> {
        let walked = walk_data_dir(data_dir)?;
        if !walked.missing.is_empty() {
            return Err(SdkError::NotFound {
                what: "data directory",
                id: data_dir.to_string_lossy().into_owned(),
            });
        }
        root_rule_on(guard_euid, &walked)?;
        let data = walked.deepest;
        let lock = lock_data_dir(&data, &data_dir.join(LOCK_FILE))?;
        remove_leftovers(&data)?;
        let base = format!("{STAGING_PREFIX}{}", uuid::Uuid::new_v4().simple());
        let root = make_new_dir(&data, OsStr::new(&base))?;
        let staging = Self {
            data_dir: data_dir.to_path_buf(),
            yara: make_new_dir(&data, OsStr::new(&format!("{base}-yara")))?,
            ioc: make_new_dir(&data, OsStr::new(&format!("{base}-ioc")))?,
            hashes: make_new_dir(&root, OsStr::new("hashes"))?,
            data,
            base,
            root,
            _lock: lock,
        };
        let file = fsat::create_file_exclusive(&staging.root, OsStr::new(ARCHIVE_FILE)).map_err(write_error)?;
        Ok((staging, file))
    }

    /// Remove every staging directory of this update. Failures are logged;
    /// the next update removes what is left.
    pub(super) fn cleanup(&self) {
        for suffix in ["", "-yara", "-ioc", "-old-yara", "-old-ioc"] {
            if let Err(e) = remove_tree(&self.data, &self.name(suffix), 0) {
                tracing::warn!(error = %e, "cannot remove a staging directory");
            }
        }
    }

    /// Extract the downloaded archive and install it.
    pub(super) fn extract_and_install(
        &self,
        commit: &str,
        max_unpacked: u64,
        cancel: &CancelToken,
        events: &mpsc::Sender<UpdateEvent>,
    ) -> Result<UpdateOutcome, SdkError> {
        let archive = fsat::open_file_nofollow(&self.root, OsStr::new(ARCHIVE_FILE)).map_err(|e| match e {
            OpenFileError::Io(e) => write_error(e),
            OpenFileError::Symlink | OpenFileError::Missing => SdkError::Refused {
                reason: Refusal::TargetChanged,
                path: None,
            },
        })?;
        let targets = Targets {
            yara: &self.yara,
            ioc: &self.ioc,
            hashes: &self.hashes,
        };
        let extracted = archive::extract(archive, &targets, max_unpacked, cancel)?;
        if cancel.is_cancelled() {
            return Err(SdkError::Cancelled);
        }
        if !(extracted.has_yara || extracted.has_ioc || extracted.has_hashes) {
            return Err(SdkError::Corrupt {
                what: "signature archive",
                detail: "the archive has none of yara/, ioc/ and hashes/ under its root".to_string(),
            });
        }
        self.install(commit, &extracted, events)
    }

    /// The install step; not cancellable.
    fn install(
        &self,
        commit: &str,
        extracted: &Extracted,
        events: &mpsc::Sender<UpdateEvent>,
    ) -> Result<UpdateOutcome, SdkError> {
        let data = &self.data;
        // Checks that can refuse run before anything changes.
        let yara_kind = check_entry(data, &self.data_dir, "yara")?;
        check_entry(data, &self.data_dir, "ioc")?;
        let signatures_kind = check_entry(data, &self.data_dir, "signatures")?;
        let euid = fsat::effective_uid();
        let send = |stage, done| {
            let _ = events.blocking_send(UpdateEvent::Installing { stage, done });
        };

        send(InstallStage::Yara, 0);
        let mut yara_files = 0;
        if extracted.has_yara {
            let signatures = if signatures_kind == EntryKind::Directory {
                fsat::open_existing_dir(data, OsStr::new("signatures"), euid).ok()
            } else {
                None
            };
            let record = read_record(signatures.as_ref());
            if yara_kind == EntryKind::Directory {
                let old = fsat::open_existing_dir(data, OsStr::new("yara"), euid)
                    .map_err(|e| open_error(e, &self.data_dir.join("yara")))?;
                merge_old(&old, &self.yara, &mut Vec::new(), record.as_ref())?;
            }
            yara_files = count_files(&self.yara, true, 0)?;
            set_dir_mode(data, &self.name("-yara"), &self.yara, 0o755)?;
            swap(data, "yara", &self.name("-yara"), &self.name("-old-yara"))?;
            let signatures = ensure_signatures_dir(data)?;
            let record = serde_json::to_vec(&Record {
                files: extracted.yara_installed.clone(),
            })
            .map_err(|e| SdkError::Engine {
                context: "failed to encode the yara install record".to_string(),
                message: e.to_string(),
            })?;
            write_atomically(&signatures, RECORD_FILE, &record)?;
        }
        send(InstallStage::Yara, yara_files);

        send(InstallStage::Ioc, 0);
        let mut ioc_files = 0;
        if extracted.has_ioc {
            ioc_files = count_files(&self.ioc, false, 0)?;
            set_dir_mode(data, &self.name("-ioc"), &self.ioc, 0o755)?;
            swap(data, "ioc", &self.name("-ioc"), &self.name("-old-ioc"))?;
        }
        send(InstallStage::Ioc, ioc_files);

        send(InstallStage::Hashes, 0);
        let signatures = ensure_signatures_dir(data)?;
        let hashes_imported = if extracted.has_hashes {
            let path = self.data_dir.join("signatures");
            verify_database_dir(&signatures, &path)?;
            let db = SignatureDatabase::open(&path).map_err(|e| {
                SdkError::engine(
                    "failed to open the signature database",
                    &e,
                    Operation::WriteDataDir,
                    Some(&path),
                )
            })?;
            import_hash_tree(&self.hashes, &db, 0)?
        } else {
            0
        };
        send(InstallStage::Hashes, hashes_imported);

        // Last: the commit marks the installed set as complete.
        write_atomically(&signatures, COMMIT_FILE, commit.as_bytes())?;
        if let Err(e) = fsat::sync_dir(data) {
            tracing::warn!(error = %e, "cannot sync the data directory");
        }
        Ok(UpdateOutcome::Updated {
            commit: commit.to_string(),
            yara_files,
            ioc_files,
            hashes_imported,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The second root check, on the descriptor `Staging::create` holds:
    /// refused before the lock file, leftovers or staging are touched.
    #[test]
    fn staging_refuses_root_on_a_user_owned_data_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().canonicalize().unwrap().join("data");
        std::fs::create_dir_all(data.join(".update-staging-leftover")).unwrap();
        if fsat::effective_uid() == 0 {
            std::os::unix::fs::chown(&data, Some(1000), Some(1000)).unwrap();
        }
        let result = Staging::create(&data, 0);
        assert!(
            matches!(
                result,
                Err(SdkError::Refused {
                    reason: Refusal::ForeignOwnedDataDir { .. },
                    ..
                })
            ),
            "refusal expected"
        );
        let names: Vec<_> = std::fs::read_dir(&data)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![OsString::from(".update-staging-leftover")]);
    }

    const fn d(uid: u32, mode: u32) -> DirFacts {
        DirFacts {
            uid,
            mode: 0o040_000 | mode,
        }
    }

    /// `/`, `/var`, `/var/lib/prx-sd`: all root's, 0755.
    const ROOT_CHAIN: [DirFacts; 3] = [d(0, 0o755), d(0, 0o755), d(0, 0o755)];
    const FOREIGN: Refusal = Refusal::ForeignOwnedDataDir { owner: 1000 };
    const WRITABLE: Refusal = Refusal::ForeignOwnedDataDir { owner: 0 };

    #[test]
    fn root_rule_accepts_a_root_chain_and_any_chain_for_other_users() {
        let children = [d(0, 0o755), d(0, 0o755), d(0, 0o700)];
        assert_eq!(root_rule(0, &ROOT_CHAIN, true, &children), Ok(()));
        let user = [d(0, 0o755), d(1000, 0o777), d(1000, 0o777)];
        assert_eq!(root_rule(1000, &user, true, &[d(2000, 0o777)]), Ok(()));
    }

    #[test]
    fn root_rule_refuses_a_foreign_owned_signatures_directory() {
        let children = [d(1000, 0o755)];
        assert_eq!(root_rule(0, &ROOT_CHAIN, true, &children), Err((3, FOREIGN)));
        let writable = [d(0, 0o755), d(0, 0o775)];
        assert_eq!(root_rule(0, &ROOT_CHAIN, true, &writable), Err((4, WRITABLE)));
    }

    #[test]
    fn root_rule_refuses_a_group_or_other_writable_data_directory() {
        for mode in [0o775, 0o757, 0o1777] {
            let chain = [d(0, 0o755), d(0, 0o755), d(0, mode)];
            assert_eq!(root_rule(0, &chain, true, &[]), Err((2, WRITABLE)), "{mode:o}");
        }
    }

    #[test]
    fn root_rule_refuses_a_foreign_owned_or_writable_parent() {
        let chain = [d(0, 0o755), d(1000, 0o755), d(0, 0o755)];
        assert_eq!(root_rule(0, &chain, true, &[]), Err((1, FOREIGN)));
        let chain = [d(0, 0o755), d(0, 0o775), d(0, 0o755)];
        assert_eq!(root_rule(0, &chain, true, &[]), Err((1, WRITABLE)));
        // A missing data directory: the nearest existing ancestor decides.
        let chain = [d(0, 0o755), d(1000, 0o700)];
        assert_eq!(root_rule(0, &chain, false, &[]), Err((1, FOREIGN)));
    }

    #[test]
    fn root_rule_accepts_a_sticky_ancestor_only_above_a_root_owned_entry() {
        let tmp = [d(0, 0o755), d(0, 0o1777), d(0, 0o700), d(0, 0o755)];
        assert_eq!(root_rule(0, &tmp, true, &[]), Ok(()));
        let user_below = [d(0, 0o755), d(0, 0o1777), d(1000, 0o700), d(0, 0o755)];
        assert_eq!(root_rule(0, &user_below, true, &[]), Err((2, FOREIGN)));
        let not_sticky = [d(0, 0o755), d(0, 0o777), d(0, 0o700), d(0, 0o755)];
        assert_eq!(root_rule(0, &not_sticky, true, &[]), Err((1, WRITABLE)));
        // Missing data directory right below a sticky directory: nothing
        // below exists yet; the staging check sees the created one.
        assert_eq!(root_rule(0, &[d(0, 0o755), d(0, 0o1777)], false, &[]), Ok(()));
    }

    #[test]
    fn rule_facts_list_the_chain_and_the_three_children_with_paths() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().canonicalize().unwrap().join("data");
        std::fs::create_dir_all(data.join("signatures")).unwrap();
        std::fs::create_dir_all(data.join("ioc")).unwrap();
        std::fs::set_permissions(data.join("signatures"), std::fs::Permissions::from_mode(0o775)).unwrap();
        let walked = fsat::walk(&data, fsat::effective_uid()).unwrap();
        let (chain, children, paths) = rule_facts(&walked).unwrap();
        assert_eq!(paths.len(), chain.len() + children.len());
        assert_eq!(paths.first().unwrap(), Path::new("/"));
        assert_eq!(paths.get(chain.len() - 1).unwrap(), &data);
        assert_eq!(
            paths.get(chain.len()..).unwrap(),
            &[data.join("signatures"), data.join("ioc")]
        );
        let meta = std::fs::metadata(data.join("signatures")).unwrap();
        assert_eq!(
            children.first().copied(),
            Some(DirFacts {
                uid: meta.uid(),
                mode: meta.mode()
            })
        );
        for (facts, path) in chain.iter().zip(&paths) {
            let meta = std::fs::metadata(path).unwrap();
            assert_eq!((facts.uid, facts.mode), (meta.uid(), meta.mode()), "{path:?}");
        }
        // A link at one of the three names is refused.
        std::fs::remove_dir(data.join("ioc")).unwrap();
        std::os::unix::fs::symlink("/", data.join("ioc")).unwrap();
        let walked = fsat::walk(&data, fsat::effective_uid()).unwrap();
        assert!(matches!(
            rule_facts(&walked),
            Err(SdkError::Refused {
                reason: Refusal::Symlink,
                ..
            })
        ));
    }

    #[test]
    fn database_dir_must_be_the_held_one_and_hold_no_links() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().canonicalize().unwrap().join("data");
        std::fs::create_dir_all(data.join("signatures")).unwrap();
        let path = data.join("signatures");
        let held = fsat::walk(&path, fsat::effective_uid()).unwrap().deepest;
        assert!(verify_database_dir(&held, &path).is_ok());

        // Swapped after it was opened: another directory at the path.
        std::fs::rename(&path, data.join("moved")).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(matches!(
            verify_database_dir(&held, &path),
            Err(SdkError::Refused {
                reason: Refusal::TargetChanged,
                ..
            })
        ));

        let held = fsat::walk(&path, fsat::effective_uid()).unwrap().deepest;
        std::os::unix::fs::symlink(tmp.path().join("victim"), path.join("data.mdb")).unwrap();
        assert!(matches!(
            verify_database_dir(&held, &path),
            Err(SdkError::Refused {
                reason: Refusal::Symlink,
                ..
            })
        ));
        std::fs::remove_file(path.join("data.mdb")).unwrap();
        std::fs::create_dir(path.join("lock.mdb")).unwrap();
        assert!(matches!(
            verify_database_dir(&held, &path),
            Err(SdkError::Refused {
                reason: Refusal::NotARegularFile,
                ..
            })
        ));
        assert!(!tmp.path().join("victim").exists());
    }

    #[test]
    fn only_single_link_files_of_the_user_are_carried_over() {
        assert!(carry_over_allowed(true, 1, 1000, 1000));
        assert!(!carry_over_allowed(true, 2, 1000, 1000));
        assert!(!carry_over_allowed(true, 1, 0, 1000));
        assert!(!carry_over_allowed(false, 1, 1000, 1000));
    }

    #[test]
    fn hash_lines_parse_like_sd_update() {
        assert_eq!(decode_hex("00ff"), Some(vec![0, 255]));
        assert_eq!(decode_hex("0"), None);
        assert_eq!(decode_hex("zz"), None);
        assert_eq!(decode_hex(""), None);
    }
}
