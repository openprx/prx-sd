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
//! symbolic link. The signature database is opened by path (LMDB): the
//! physical path of the data directory staging holds, after a fresh walk of
//! it reached the held `signatures/` and, as root, the root rule of
//! contract A28 passed once more.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg};
use prx_sd_core::{DataDirTrust, SignatureDbOpen};
use prx_sd_safefs::error::SymlinkReason;
use prx_sd_safefs::fsat::{self, Dir, EntryKind, OpenError, OpenFileError, WalkError};
use prx_sd_signatures::SignatureDatabase;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use super::archive::{self, Extracted, Targets};
use super::{InstallStage, UpdateEvent, UpdateOutcome};
use crate::error::{DataDirCause, Operation, Refusal, SdkError};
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
            detail: None,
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
            detail: None,
        },
    })?;
    let meta = file.metadata().map_err(write_error)?;
    if fsat::FileId::of(&meta) != dir.id() {
        return Err(SdkError::Refused {
            reason: Refusal::TargetChanged,
            path: None,
            detail: None,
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

/// Owner, mode (`st_mode`, type bits included) and mount trust of one
/// directory, as the root rule sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DirFacts {
    pub uid: u32,
    pub mode: u32,
    pub mount_trusted: bool,
}

impl DirFacts {
    const fn of(info: &fsat::DirInfo) -> Self {
        Self {
            uid: info.uid,
            mode: info.mode,
            mount_trusted: info.mount_trusted,
        }
    }
}

/// Owner, mode and link count of `signatures/data.mdb` or
/// `signatures/lock.mdb`, from `fstat` of a descriptor opened without
/// following a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct DbFileFacts {
    pub uid: u32,
    pub mode: u32,
    pub nlink: u64,
}

/// One entry the root rule judges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Fact {
    /// A directory of the physical chain, or `signatures/`, `yara/`, `ioc/`.
    Dir(DirFacts),
    /// `data.mdb` or `lock.mdb` in `signatures/`.
    DbFile(DbFileFacts),
}

const WRITABLE_BY_OTHERS: u32 = 0o022;

/// The root rule for one directory (contract A28): when `euid` is 0 it must
/// pass the trust predicate of 1e, `fsat::untrusted_reason` for uid 0 (a
/// trusted mount, owned by root, not writable by group or others; no sticky
/// exception). Anything passes for another `euid`.
pub(super) fn dir_cause(euid: u32, facts: DirFacts) -> Option<DataDirCause> {
    if euid != 0 {
        return None;
    }
    Some(
        match fsat::untrusted_reason(facts.uid, facts.mode, facts.mount_trusted, 0)? {
            SymlinkReason::UntrustedMount => DataDirCause::UntrustedMount,
            SymlinkReason::WritableByOthers => DataDirCause::WritableByOthers,
            // `UntrustedOwner`, and any reason a later version of the predicate
            // adds: not root's.
            _ => DataDirCause::ForeignOwner,
        },
    )
}

/// The root rule for a signature database file (contract A28): when `euid`
/// is 0 it must be owned by root, not writable by group or others, and have
/// one link. Anything passes for another `euid`.
pub(super) const fn db_file_cause(euid: u32, facts: DbFileFacts) -> Option<DataDirCause> {
    if euid != 0 {
        None
    } else if facts.uid != 0 {
        Some(DataDirCause::ForeignOwner)
    } else if facts.mode & WRITABLE_BY_OTHERS != 0 {
        Some(DataDirCause::WritableByOthers)
    } else if facts.nlink != 1 {
        Some(DataDirCause::HardLinked)
    } else {
        None
    }
}

/// The cause of a fact, if any.
fn fact_cause(euid: u32, fact: Fact) -> Option<(DataDirCause, u32)> {
    match fact {
        Fact::Dir(facts) => dir_cause(euid, facts).map(|cause| (cause, facts.uid)),
        Fact::DbFile(facts) => db_file_cause(euid, facts).map(|cause| (cause, facts.uid)),
    }
}

/// The refusal for an entry that fails the root rule.
/// The refusal of a signature database the gate of P008 design 16.4 did not
/// open, for a non-root caller and the data directory `data` (contract
/// A33): [`Refusal::DataDirNotTrusted`] with the data directory when it is
/// not trusted (`detail` `None`); otherwise
/// [`Refusal::SignatureDbUntrusted`] with the entry that failed as the path
/// (the data directory itself for a changed data directory) and its owner
/// as the gate read it.
fn gate_refusal(detail: Option<prx_sd_core::SignatureDbDetail>, owner: Option<u32>, data: &Path) -> SdkError {
    use crate::error::SignatureDbCause as C;
    use prx_sd_core::SignatureDbProblem as P;
    let Some((entry, problem)) = detail else {
        return SdkError::Refused {
            reason: Refusal::DataDirNotTrusted,
            path: Some(SdkPath::from(data)),
            detail: None,
        };
    };
    let signatures = data.join("signatures");
    let path = match (problem, entry) {
        (P::DataDirChanged, _) => data.to_path_buf(),
        (_, "") => signatures,
        (_, entry) => signatures.join(entry),
    };
    let (cause, owner) = match problem {
        P::Symlink | P::ReparsePoint => (C::Symlink, owner),
        P::NotADirectory => (C::NotADirectory, owner),
        P::ForeignOwner { owner } => (C::ForeignOwner, Some(owner)),
        P::WritableByOthers => (C::WritableByOthers, owner),
        P::UntrustedMount => (C::UntrustedMount, owner),
        P::HardLinked => (C::HardLinked, owner),
        P::DataDirChanged => (C::DataDirChanged, owner),
        // `NotARegularFile`, and any problem added later.
        _ => (C::NotARegularFile, owner),
    };
    SdkError::Refused {
        reason: Refusal::SignatureDbUntrusted { cause, owner },
        path: Some(SdkPath::from(path.as_path())),
        detail: None,
    }
}

fn untrusted(cause: DataDirCause, owner: u32, path: &Path) -> SdkError {
    SdkError::Refused {
        reason: Refusal::UntrustedDataDir { cause, owner },
        path: Some(SdkPath::from(path)),
        detail: None,
    }
}

/// Visit the entries the root rule judges, in its order, with their
/// physical paths.
///
/// The walked chain from `/` (facts from `fstat` of each
/// descriptor the walk opened); when the data directory exists,
/// `signatures/`, `yara/` and `ioc/` opened without following a link through
/// the walk's descriptor; then `data.mdb` and `lock.mdb` in `signatures/`.
///
/// Entries are looked up lazily: the visit of an entry returns before
/// anything below it is opened, so an error of `visit` stops the walk there
/// and nothing inside an untrusted directory is touched. A symbolic link at
/// one of the five names is refused here, and so is a database file that is
/// not a regular file.
pub(super) fn rule_facts(
    walked: &fsat::Walked,
    visit: &mut dyn FnMut(Fact, &Path) -> Result<(), SdkError>,
) -> Result<(), SdkError> {
    let mut prefix = PathBuf::from("/");
    let mut components = walked.physical.components().skip(1);
    for (i, info) in walked.chain.iter().enumerate() {
        if i > 0
            && let Some(component) = components.next()
        {
            prefix.push(component);
        }
        visit(Fact::Dir(DirFacts::of(info)), &prefix)?;
    }
    if !walked.missing.is_empty() {
        return Ok(());
    }
    let euid = fsat::effective_uid();
    let mut signatures = None;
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
                visit(Fact::Dir(DirFacts::of(&dir.info())), &path)?;
                if name == "signatures" {
                    signatures = Some((dir, path));
                }
            }
            EntryKind::Symlink => {
                return Err(SdkError::Refused {
                    reason: Refusal::Symlink,
                    path: Some(SdkPath::from(path)),
                    detail: None,
                });
            }
            // A regular file or another type is left to `check_entry`.
            EntryKind::Missing | EntryKind::RegularFile | EntryKind::Other => {}
        }
    }
    if let Some((signatures, signatures_path)) = signatures {
        for name in DB_FILES {
            if let Some(facts) = db_file_facts(&signatures, &signatures_path, name, true)? {
                visit(Fact::DbFile(facts), &signatures_path.join(name))?;
            }
        }
    }
    Ok(())
}

/// The files of the signature database (LMDB) in `signatures/`.
const DB_FILES: [&str; 2] = ["data.mdb", "lock.mdb"];

/// Look at the database file `name` in `signatures` (physical path
/// `signatures_path`) without following a link: `None` when it is missing; a
/// link is `Refused { Symlink }`, a directory or any other type `Refused {
/// NotARegularFile }` (so no device or FIFO is opened). With `open`, a
/// regular file is opened without following a link and its facts are taken
/// from `fstat` of that descriptor (it must still be a regular file, else
/// `Refused { TargetChanged }`); without, the facts are not read.
fn db_file_facts(
    signatures: &Dir,
    signatures_path: &Path,
    name: &str,
    open: bool,
) -> Result<Option<DbFileFacts>, SdkError> {
    let path = signatures_path.join(name);
    let refused = |reason| SdkError::Refused {
        reason,
        path: Some(SdkPath::from(path.as_path())),
        detail: None,
    };
    let inspect_error = |e| {
        SdkError::io(
            "failed to inspect the signature database",
            e,
            Operation::ReadDataDir,
            Some(&path),
        )
    };
    match fsat::entry_kind(signatures, OsStr::new(name)).map_err(inspect_error)? {
        EntryKind::Missing => return Ok(None),
        EntryKind::RegularFile => {}
        EntryKind::Symlink => return Err(refused(Refusal::Symlink)),
        EntryKind::Directory | EntryKind::Other => return Err(refused(Refusal::NotARegularFile)),
    }
    if !open {
        return Ok(None);
    }
    let file = fsat::open_file_nofollow(signatures, OsStr::new(name)).map_err(|e| match e {
        OpenFileError::Symlink | OpenFileError::Missing => refused(Refusal::TargetChanged),
        OpenFileError::Io(e) => inspect_error(e),
    })?;
    let meta = file.metadata().map_err(inspect_error)?;
    if !meta.is_file() {
        return Err(refused(Refusal::TargetChanged));
    }
    Ok(Some(DbFileFacts {
        uid: meta.uid(),
        mode: meta.mode(),
        nlink: meta.nlink(),
    }))
}

/// Apply the root rule to a walk: the first entry that fails, in the order
/// of [`rule_facts`], is refused with its physical path. Nothing is checked
/// (nor opened) when `euid` is not 0.
fn root_rule_on(euid: u32, walked: &fsat::Walked) -> Result<(), SdkError> {
    if euid != 0 {
        return Ok(());
    }
    rule_facts(walked, &mut |fact, path| match fact_cause(euid, fact) {
        Some((cause, owner)) => Err(untrusted(cause, owner, path)),
        None => Ok(()),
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
            detail: None,
        },
        WalkError::Changed { at } => SdkError::Refused {
            reason: Refusal::TargetChanged,
            path: Some(SdkPath::from(at)),
            detail: None,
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
            detail: None,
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
            detail: None,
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
            detail: None,
        },
        OpenFileError::Missing => SdkError::Refused {
            reason: Refusal::TargetChanged,
            path,
            detail: None,
        },
        OpenFileError::Io(e) => SdkError::io(
            "failed to take the update lock",
            e,
            Operation::WriteDataDir,
            Some(lock_path),
        ),
    }
}

/// Check `signatures/` before LMDB opens it by path, for every user.
///
/// `path` is the physical path of the data directory staging holds, joined with `signatures`. The
/// directory the path resolves to now (a fresh descriptor walk) must be `held`, the one held
/// through the data directory's descriptor (same device and inode), else `Refused { TargetChanged
/// }`; and `data.mdb` and `lock.mdb` in it must be missing or regular files (`Refused { Symlink }`,
/// `Refused { NotARegularFile }`).
///
/// When `euid` is 0, the root rule is applied once more on fresh facts
/// (contract A28, check point (c)): `held` itself, and the owner, mode and
/// link count of `data.mdb` and `lock.mdb` from `fstat` of descriptors
/// opened without following a link. LMDB resolves the path once more
/// itself; with the whole physical chain root's, only root can change what
/// it resolves to.
fn verify_database_dir(held: &Dir, path: &Path, euid: u32) -> Result<(), SdkError> {
    let walked = walk_data_dir(path)?;
    if !walked.missing.is_empty() || walked.deepest.id() != held.id() {
        return Err(SdkError::Refused {
            reason: Refusal::TargetChanged,
            path: Some(SdkPath::from(path)),
            detail: None,
        });
    }
    let root = euid == 0;
    if let Some((cause, owner)) = fact_cause(euid, Fact::Dir(DirFacts::of(&held.info()))) {
        return Err(untrusted(cause, owner, path));
    }
    for name in DB_FILES {
        if let Some(facts) = db_file_facts(held, path, name, root)?
            && let Some((cause, owner)) = fact_cause(euid, Fact::DbFile(facts))
        {
            return Err(untrusted(cause, owner, &path.join(name)));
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

/// Parse one hash list and import it with the routing of `sd import` and
/// `sd update` (`prx_sd_signatures::parse_hash_list`: `<hex> <name>`,
/// `<hex>,<name>`, `<hex>\t<name>` or a bare hash; `#` comments; 32 hex
/// digits MD5, 40 SHA-1, 64 SHA-256, any other line rejected and counted).
fn import_hash_text(text: &str, db: &SignatureDatabase) -> Result<u64, SdkError> {
    let parsed = prx_sd_signatures::parse_hash_list(text);
    if parsed.rejected > 0 {
        tracing::warn!(
            rejected = parsed.rejected,
            "hash lines rejected: not 32, 40 or 64 hex digits"
        );
    }
    if parsed.entries.is_empty() {
        return Ok(0);
    }
    let counts = db
        .import_entries(&parsed.entries)
        .map_err(|e| SdkError::engine("failed to import signature hashes", &e, Operation::WriteDataDir, None))?;
    Ok(u64::try_from(counts.total()).unwrap_or(u64::MAX))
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
                // A file that cannot be opened or read as UTF-8 fails the
                // install, so `commit_sha` is not written and the next
                // update tries again (audit 2026-12-14 F4), as `sd update`.
                let unreadable = |e: &dyn std::fmt::Display| SdkError::Corrupt {
                    what: "signature hash file",
                    detail: format!("{}: {e}", Path::new(&name).display()),
                };
                let mut file = fsat::open_file_nofollow(dir, &name).map_err(|e| unreadable(&e))?;
                let mut text = String::new();
                file.read_to_string(&mut text).map_err(|e| unreadable(&e))?;
                total = total.saturating_add(import_hash_text(&text, db)?);
            }
            _ => {}
        }
    }
    Ok(total)
}

/// The staging directories of one update.
pub(super) struct Staging {
    /// Physical path of `data` (the walk's, links resolved): the only path
    /// the job uses and reports after staging was created.
    physical: PathBuf,
    /// The effective uid the root rule decides on.
    guard_euid: u32,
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

    /// The path the signature database is verified and opened by: the
    /// physical path of the held data directory, joined with `signatures`.
    fn database_path(&self) -> PathBuf {
        self.physical.join("signatures")
    }

    /// Open the signature database at `path` (A28's checks passed): as root
    /// directly, otherwise through the gate of P008 design 16.4 (contract
    /// A33) on the trust decision of the held data directory, which refuses
    /// a database that fails its entry check.
    fn open_database(&self, path: &Path) -> Result<SignatureDatabase, SdkError> {
        let open_error = |e: &anyhow::Error| {
            SdkError::engine(
                "failed to open the signature database",
                e,
                Operation::WriteDataDir,
                Some(path),
            )
        };
        if self.guard_euid == 0 {
            // Root: A28's checks (`verify_database_dir`) are the gate here,
            // as P008 design 16.4 allows.
            #[allow(clippy::disallowed_methods)]
            let db = SignatureDatabase::open(path).map_err(|e| open_error(&e));
            return db;
        }
        let trust = DataDirTrust::assess(&self.physical);
        match prx_sd_core::open_signature_db(&trust).map_err(|e| open_error(&e))? {
            SignatureDbOpen::Opened(db) => Ok(db),
            SignatureDbOpen::NotUsed { detail, owner, .. } => Err(gate_refusal(detail, owner, &self.physical)),
        }
    }

    /// Open the data directory, remove leftover staging directories, and create this update's.
    ///
    /// Returns the staging set and the (empty) file the archive is downloaded into.
    ///
    /// Refuses as root unless the data directory passes the root rule
    /// ([`rule_facts`], [`dir_cause`], [`db_file_cause`]) on the descriptors
    /// of this walk (`guard_euid` is the effective uid the rule decides on),
    /// and with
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
        let physical = walked.physical;
        let data = walked.deepest;
        let lock = lock_data_dir(&data, &physical.join(LOCK_FILE))?;
        remove_leftovers(&data)?;
        let base = format!("{STAGING_PREFIX}{}", uuid::Uuid::new_v4().simple());
        let root = make_new_dir(&data, OsStr::new(&base))?;
        let staging = Self {
            physical,
            guard_euid,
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
                detail: None,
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
        let yara_kind = check_entry(data, &self.physical, "yara")?;
        check_entry(data, &self.physical, "ioc")?;
        let signatures_kind = check_entry(data, &self.physical, "signatures")?;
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
                    .map_err(|e| open_error(e, &self.physical.join("yara")))?;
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
            let path = self.database_path();
            verify_database_dir(&signatures, &path, self.guard_euid)?;
            let db = self.open_database(&path)?;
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

    /// Contract A33: the refusals of the gate for a non-root install name
    /// the entry and the owner the gate read, never the caller's uid, and
    /// do not use root's A28 refusal.
    #[test]
    fn gate_refusal_names_the_entry_and_its_problem() {
        use crate::error::SignatureDbCause as C;
        use prx_sd_core::SignatureDbProblem as P;
        let data = Path::new("/home/u/.prx-sd");
        let reason_path = |e: SdkError| match e {
            SdkError::Refused { reason, path, .. } => (reason, path.map(|p| p.as_path().to_path_buf())),
            other => panic!("unexpected {other:?}"),
        };
        let untrusted = |cause, owner| Refusal::SignatureDbUntrusted { cause, owner };
        assert_eq!(
            reason_path(gate_refusal(None, None, data)),
            (Refusal::DataDirNotTrusted, Some(data.to_path_buf()))
        );
        assert_eq!(
            reason_path(gate_refusal(Some(("", P::Symlink)), Some(501), data)),
            (untrusted(C::Symlink, Some(501)), Some(data.join("signatures")))
        );
        // A plain file where `signatures/` belongs.
        assert_eq!(
            reason_path(gate_refusal(Some(("", P::NotADirectory)), Some(501), data)),
            (untrusted(C::NotADirectory, Some(501)), Some(data.join("signatures")))
        );
        assert_eq!(
            reason_path(gate_refusal(Some(("lock.mdb", P::NotARegularFile)), Some(501), data)),
            (
                untrusted(C::NotARegularFile, Some(501)),
                Some(data.join("signatures/lock.mdb"))
            )
        );
        assert_eq!(
            reason_path(gate_refusal(
                Some(("data.mdb", P::ForeignOwner { owner: 7 })),
                Some(7),
                data
            )),
            (
                untrusted(C::ForeignOwner, Some(7)),
                Some(data.join("signatures/data.mdb"))
            )
        );
        // A root-owned `signatures/` writable by others is reported as root's.
        assert_eq!(
            reason_path(gate_refusal(Some(("", P::WritableByOthers)), Some(0), data)),
            (untrusted(C::WritableByOthers, Some(0)), Some(data.join("signatures")))
        );
        assert_eq!(
            reason_path(gate_refusal(Some(("", P::DataDirChanged)), None, data)),
            (untrusted(C::DataDirChanged, None), Some(data.to_path_buf()))
        );
        let text = gate_refusal(Some(("", P::WritableByOthers)), Some(0), data).to_string();
        assert!(!text.contains("running as root"), "{text}");
    }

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
                    reason: Refusal::UntrustedDataDir { .. },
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

    /// A directory's facts on a trusted mount.
    const fn d(uid: u32, mode: u32) -> Fact {
        Fact::Dir(DirFacts {
            uid,
            mode: 0o040_000 | mode,
            mount_trusted: true,
        })
    }

    /// A directory's facts on an untrusted mount.
    const fn untrusted_mount(uid: u32, mode: u32) -> Fact {
        Fact::Dir(DirFacts {
            uid,
            mode: 0o040_000 | mode,
            mount_trusted: false,
        })
    }

    /// A regular database file's facts.
    const fn f(uid: u32, mode: u32, nlink: u64) -> DbFileFacts {
        DbFileFacts {
            uid,
            mode: 0o100_000 | mode,
            nlink,
        }
    }

    /// The first entry that fails, in order, as [`root_rule_on`] reports it:
    /// its index, the cause and the owner.
    fn first_failure(euid: u32, facts: &[Fact]) -> Option<(usize, DataDirCause, u32)> {
        facts
            .iter()
            .enumerate()
            .find_map(|(i, fact)| fact_cause(euid, *fact).map(|(cause, owner)| (i, cause, owner)))
    }

    /// `/`, `/var`, `/var/lib/prx-sd`: all root's, 0755, trusted.
    const ROOT_CHAIN: [Fact; 3] = [d(0, 0o755), d(0, 0o755), d(0, 0o755)];

    fn with_root_chain(more: &[Fact]) -> Vec<Fact> {
        ROOT_CHAIN.iter().chain(more).copied().collect()
    }

    use DataDirCause::{ForeignOwner, HardLinked, UntrustedMount, WritableByOthers};

    #[test]
    fn root_rule_accepts_a_trusted_chain_and_anything_for_other_users() {
        let tree = with_root_chain(&[
            d(0, 0o755),
            d(0, 0o755),
            d(0, 0o700),
            Fact::DbFile(f(0, 0o600, 1)),
            Fact::DbFile(f(0, 0o644, 1)),
        ]);
        assert_eq!(first_failure(0, &tree), None);
        let anything = [
            d(0, 0o755),
            d(1000, 0o777),
            d(2000, 0o1777),
            untrusted_mount(3000, 0o777),
            Fact::DbFile(f(2000, 0o666, 3)),
        ];
        assert_eq!(first_failure(1000, &anything), None);
    }

    #[test]
    fn root_rule_refuses_a_foreign_owned_directory_with_its_owner() {
        let chain = [d(0, 0o755), d(1000, 0o755), d(0, 0o755)];
        assert_eq!(first_failure(0, &chain), Some((1, ForeignOwner, 1000)));
        // A missing data directory: the nearest existing ancestor is last.
        assert_eq!(
            first_failure(0, &[d(0, 0o755), d(1000, 0o700)]),
            Some((1, ForeignOwner, 1000))
        );
        let child = with_root_chain(&[d(0, 0o755), d(1000, 0o755)]);
        assert_eq!(first_failure(0, &child), Some((4, ForeignOwner, 1000)));
    }

    #[test]
    fn root_rule_refuses_a_writable_directory_even_when_sticky() {
        let sticky = [d(0, 0o755), d(0, 0o1777), d(0, 0o755), d(0, 0o755)];
        assert_eq!(first_failure(0, &sticky), Some((1, WritableByOthers, 0)));
        // A missing data directory right below a sticky directory.
        assert_eq!(
            first_failure(0, &[d(0, 0o755), d(0, 0o1777)]),
            Some((1, WritableByOthers, 0))
        );
        let data_dir = [d(0, 0o755), d(0, 0o755), d(0, 0o775)];
        assert_eq!(first_failure(0, &data_dir), Some((2, WritableByOthers, 0)));
        let child = with_root_chain(&[d(0, 0o757)]);
        assert_eq!(first_failure(0, &child), Some((3, WritableByOthers, 0)));
    }

    #[test]
    fn root_rule_refuses_an_untrusted_mount() {
        let chain = [d(0, 0o755), untrusted_mount(0, 0o755), d(0, 0o755)];
        assert_eq!(first_failure(0, &chain), Some((1, UntrustedMount, 0)));
        let child = with_root_chain(&[d(0, 0o755), untrusted_mount(0, 0o755)]);
        assert_eq!(first_failure(0, &child), Some((4, UntrustedMount, 0)));
        // Ahead of a foreign owner (and of writable bits) on the same entry.
        let both = [d(0, 0o755), untrusted_mount(1000, 0o777)];
        assert_eq!(first_failure(0, &both), Some((1, UntrustedMount, 1000)));
    }

    #[test]
    fn root_rule_refuses_database_files_that_are_foreign_writable_or_hard_linked() {
        assert_eq!(db_file_cause(0, f(1000, 0o644, 1)), Some(ForeignOwner));
        assert_eq!(db_file_cause(0, f(0, 0o666, 1)), Some(WritableByOthers));
        assert_eq!(db_file_cause(0, f(0, 0o664, 1)), Some(WritableByOthers));
        assert_eq!(db_file_cause(0, f(0, 0o644, 2)), Some(HardLinked));
        assert_eq!(db_file_cause(0, f(0, 0o644, 1)), None);
        // The cause order within one file.
        assert_eq!(db_file_cause(0, f(1000, 0o666, 2)), Some(ForeignOwner));
        assert_eq!(db_file_cause(0, f(0, 0o666, 2)), Some(WritableByOthers));
        for facts in [f(1000, 0o644, 1), f(0, 0o666, 1), f(0, 0o644, 2), f(2000, 0o666, 5)] {
            assert_eq!(db_file_cause(1000, facts), None, "{facts:?}");
        }
        // After the directories, with the file's owner.
        let tree = with_root_chain(&[
            d(0, 0o755),
            Fact::DbFile(f(0, 0o644, 1)),
            Fact::DbFile(f(1000, 0o644, 1)),
        ]);
        assert_eq!(first_failure(0, &tree), Some((5, ForeignOwner, 1000)));
    }

    /// `<tmp>/real/data` with `signatures/` (holding `data.mdb` and
    /// `lock.mdb`), `yara/` and `ioc/`, reached through `<tmp>/u/link`.
    /// Returns the canonical temporary directory.
    fn linked_tree(tmp: &tempfile::TempDir) -> PathBuf {
        let root = tmp.path().canonicalize().unwrap();
        let data = root.join("real/data");
        for sub in ["signatures", "yara", "ioc"] {
            std::fs::create_dir_all(data.join(sub)).unwrap();
        }
        std::fs::write(data.join("signatures/data.mdb"), b"").unwrap();
        std::fs::write(data.join("signatures/lock.mdb"), b"").unwrap();
        std::fs::create_dir_all(root.join("u")).unwrap();
        std::os::unix::fs::symlink(&data, root.join("u/link")).unwrap();
        root
    }

    #[test]
    fn rule_facts_use_the_physical_chain_and_carry_mount_trust() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let tmp = tempfile::tempdir().unwrap();
        let root = linked_tree(&tmp);
        let data = root.join("real/data");
        std::fs::set_permissions(data.join("signatures"), std::fs::Permissions::from_mode(0o775)).unwrap();
        let walked = fsat::walk(&root.join("u/link"), fsat::effective_uid()).unwrap();
        assert_eq!(walked.physical, data);
        let mut seen: Vec<(Fact, PathBuf)> = Vec::new();
        rule_facts(&walked, &mut |fact, path| {
            seen.push((fact, path.to_path_buf()));
            Ok(())
        })
        .unwrap();
        let chain = walked.chain.len();
        let paths: Vec<&Path> = seen.iter().map(|(_, p)| p.as_path()).collect();
        assert_eq!(paths.first().copied(), Some(Path::new("/")));
        assert_eq!(paths.get(chain - 1).copied(), Some(data.as_path()));
        assert_eq!(
            paths.get(chain..).unwrap(),
            &[
                data.join("signatures").as_path(),
                data.join("yara").as_path(),
                data.join("ioc").as_path(),
                data.join("signatures/data.mdb").as_path(),
                data.join("signatures/lock.mdb").as_path(),
            ]
        );
        for path in &paths {
            assert!(!path.starts_with(root.join("u")), "lexical path reported: {path:?}");
        }
        for (i, (fact, path)) in seen.iter().enumerate() {
            let meta = std::fs::symlink_metadata(path).unwrap();
            match fact {
                Fact::Dir(facts) => {
                    assert_eq!((facts.uid, facts.mode), (meta.uid(), meta.mode()), "{path:?}");
                    let info = walked.chain.get(i).copied().unwrap_or_else(|| {
                        let name = path.file_name().unwrap();
                        fsat::open_existing_dir(&walked.deepest, name, fsat::effective_uid())
                            .unwrap()
                            .info()
                    });
                    assert_eq!(facts.mount_trusted, info.mount_trusted, "{path:?}");
                    assert_eq!((facts.uid, facts.mode), (info.uid, info.mode), "{path:?}");
                }
                Fact::DbFile(facts) => {
                    assert_eq!(
                        (facts.uid, facts.mode, facts.nlink),
                        (meta.uid(), meta.mode(), 1),
                        "{path:?}"
                    );
                }
            }
        }

        // A link at `ioc` or at a database file is refused.
        std::fs::remove_file(data.join("signatures/lock.mdb")).unwrap();
        std::os::unix::fs::symlink(root.join("victim"), data.join("signatures/lock.mdb")).unwrap();
        let walked = fsat::walk(&data, fsat::effective_uid()).unwrap();
        let refused = rule_facts(&walked, &mut |_, _| Ok(()));
        assert!(
            matches!(&refused, Err(SdkError::Refused { reason: Refusal::Symlink, path: Some(p), .. })
                if p.as_path() == data.join("signatures/lock.mdb")),
            "{refused:?}"
        );
        std::fs::remove_dir(data.join("ioc")).unwrap();
        std::os::unix::fs::symlink("/", data.join("ioc")).unwrap();
        let walked = fsat::walk(&data, fsat::effective_uid()).unwrap();
        let refused = rule_facts(&walked, &mut |_, _| Ok(()));
        assert!(
            matches!(&refused, Err(SdkError::Refused { reason: Refusal::Symlink, path: Some(p), .. })
                if p.as_path() == data.join("ioc")),
            "{refused:?}"
        );
        assert!(!root.join("victim").exists());
    }

    #[test]
    fn staging_database_path_is_the_physical_path() {
        let tmp = tempfile::tempdir().unwrap();
        let root = linked_tree(&tmp);
        let (staging, _file) = Staging::create(&root.join("u/link"), fsat::effective_uid()).unwrap();
        assert_eq!(staging.database_path(), root.join("real/data/signatures"));
        staging.cleanup();
    }

    /// A gzip-compressed tarball with only `hashes/`, listing one hash.
    fn hashes_only_archive() -> Vec<u8> {
        let mut tar = tar::Builder::new(Vec::new());
        let mut add = |name: &str, kind: tar::EntryType, data: &[u8]| {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(kind);
            header.set_size(u64::try_from(data.len()).unwrap());
            header.set_mode(if kind == tar::EntryType::Directory {
                0o755
            } else {
                0o644
            });
            tar.append_data(&mut header, name, data).unwrap();
        };
        add("root/", tar::EntryType::Directory, b"");
        add("root/hashes/", tar::EntryType::Directory, b"");
        add(
            "root/hashes/list.txt",
            tar::EntryType::Regular,
            b"aa00000000000000000000000000000000000000000000000000000000000002 Test.Swap\n",
        );
        let tar = tar.into_inner().unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&tar).unwrap();
        gz.finish().unwrap()
    }

    #[test]
    fn install_after_a_lexical_swap_uses_the_held_physical_tree() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let data = root.join("real/data");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(root.join("u/sub")).unwrap();
        std::os::unix::fs::symlink(&data, root.join("u/sub/link")).unwrap();
        std::fs::create_dir_all(root.join("victim")).unwrap();

        let (staging, mut file) = Staging::create(&root.join("u/sub/link"), fsat::effective_uid()).unwrap();
        file.write_all(&hashes_only_archive()).unwrap();
        drop(file);

        // The lexical path now leads to another tree whose database file is
        // a link to the victim.
        std::fs::rename(root.join("u/sub"), root.join("u/moved")).unwrap();
        std::fs::create_dir_all(root.join("u/sub/link/signatures")).unwrap();
        std::os::unix::fs::symlink(
            root.join("victim/data.mdb"),
            root.join("u/sub/link/signatures/data.mdb"),
        )
        .unwrap();

        let commit = "3".repeat(40);
        let (tx, _rx) = mpsc::channel(64);
        let result = staging.extract_and_install(&commit, 1 << 20, &CancelToken::default(), &tx);
        staging.cleanup();
        assert!(
            matches!(result, Ok(UpdateOutcome::Updated { hashes_imported: 1, .. })),
            "{result:?}"
        );
        assert!(!root.join("victim/data.mdb").exists(), "the victim was created");
        assert!(data.join("signatures/data.mdb").is_file());
        assert_eq!(
            std::fs::read_to_string(data.join("signatures/commit_sha")).unwrap(),
            commit
        );
        assert!(!root.join("u/sub/link/signatures/commit_sha").exists());
    }

    #[test]
    fn database_check_judges_signatures_and_its_files_for_root() {
        use std::os::unix::fs::MetadataExt as _;
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().canonicalize().unwrap().join("data");
        let path = data.join("signatures");
        std::fs::create_dir_all(&path).unwrap();
        std::fs::write(path.join("data.mdb"), b"").unwrap();
        let real_euid = fsat::effective_uid();
        if real_euid == 0 {
            std::os::unix::fs::chown(&path, Some(1000), Some(1000)).unwrap();
        }
        let owner = std::fs::metadata(&path).unwrap().uid();
        let held = fsat::walk(&path, real_euid).unwrap().deepest;
        let result = verify_database_dir(&held, &path, 0);
        match &result {
            Err(SdkError::Refused {
                reason:
                    Refusal::UntrustedDataDir {
                        cause: ForeignOwner,
                        owner: got,
                    },
                path: Some(p),
                ..
            }) => {
                assert_eq!(*got, owner);
                assert_eq!(p.as_path(), path.as_path());
            }
            other => panic!("expected untrusted_data_dir for signatures/, got {other:?}"),
        }
        if real_euid != 0 {
            assert!(verify_database_dir(&held, &path, real_euid).is_ok());
            // A user's own hard links are not a privilege boundary.
            std::fs::hard_link(path.join("data.mdb"), data.join("sibling")).unwrap();
            assert!(verify_database_dir(&held, &path, real_euid).is_ok());
        }
    }

    #[test]
    fn database_dir_must_be_the_held_one_and_hold_no_links() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().canonicalize().unwrap().join("data");
        std::fs::create_dir_all(data.join("signatures")).unwrap();
        let path = data.join("signatures");
        let held = fsat::walk(&path, fsat::effective_uid()).unwrap().deepest;
        assert!(verify_database_dir(&held, &path, fsat::effective_uid()).is_ok());

        // Swapped after it was opened: another directory at the path.
        std::fs::rename(&path, data.join("moved")).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(matches!(
            verify_database_dir(&held, &path, fsat::effective_uid()),
            Err(SdkError::Refused {
                reason: Refusal::TargetChanged,
                ..
            })
        ));

        let held = fsat::walk(&path, fsat::effective_uid()).unwrap().deepest;
        std::os::unix::fs::symlink(tmp.path().join("victim"), path.join("data.mdb")).unwrap();
        assert!(matches!(
            verify_database_dir(&held, &path, fsat::effective_uid()),
            Err(SdkError::Refused {
                reason: Refusal::Symlink,
                ..
            })
        ));
        std::fs::remove_file(path.join("data.mdb")).unwrap();
        std::fs::create_dir(path.join("lock.mdb")).unwrap();
        assert!(matches!(
            verify_database_dir(&held, &path, fsat::effective_uid()),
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
    fn hash_lines_route_like_sd_import() {
        let dir = tempfile::tempdir().unwrap();
        #[expect(
            clippy::disallowed_methods,
            reason = "test fixture: a scratch database in a private temporary directory"
        )]
        let db = SignatureDatabase::open(dir.path()).unwrap();
        let data = b"synthetic set import sample";
        let text = format!(
            "# set\n{} Set.Md5\n{}\tSet.Sha1\n{},Set.Sha256\n{} Set.Odd\nzz Set.NotHex\n",
            prx_sd_signatures::hash::md5_hex(data),
            prx_sd_signatures::hash::sha1_hex(data),
            prx_sd_signatures::hash::sha256_hex(data),
            "a".repeat(48),
        );
        assert_eq!(import_hash_text(&text, &db).unwrap(), 3);
        let stats = db.get_stats().unwrap();
        assert_eq!((stats.hash_count, stats.sha1_count, stats.md5_count), (1, 1, 1));
        assert_eq!(db.hash_lookup(data).unwrap().as_deref(), Some("Set.Sha256"));
    }
}
