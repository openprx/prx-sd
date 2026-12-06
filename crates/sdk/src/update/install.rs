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
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use prx_sd_safefs::fsat::{self, Dir, EntryKind, OpenError, OpenFileError, WalkError};
use prx_sd_signatures::SignatureDatabase;
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;

use super::archive::{self, Extracted, Targets};
use super::{InstallStage, UpdateEvent, UpdateOutcome};
use crate::error::{Operation, Refusal, SdkError};
use crate::job::CancelToken;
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

/// Open the data directory with a descriptor walk from `/`.
fn open_data_dir(data_dir: &Path) -> Result<Dir, SdkError> {
    let walked = fsat::walk(data_dir, fsat::effective_uid()).map_err(|e| match e {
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
    })?;
    if !walked.missing.is_empty() {
        return Err(SdkError::NotFound {
            what: "data directory",
            id: data_dir.to_string_lossy().into_owned(),
        });
    }
    Ok(walked.deepest)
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
            if !meta.is_file() {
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
}

impl Staging {
    fn name(&self, suffix: &str) -> OsString {
        OsString::from(format!("{}{suffix}", self.base))
    }

    /// Open the data directory, remove leftover staging directories, and
    /// create this update's; returns the staging set and the (empty) file
    /// the archive is downloaded into.
    pub(super) fn create(data_dir: &Path) -> Result<(Self, File), SdkError> {
        let data = open_data_dir(data_dir)?;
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

    #[test]
    fn hash_lines_parse_like_sd_update() {
        assert_eq!(decode_hex("00ff"), Some(vec![0, 255]));
        assert_eq!(decode_hex("0"), None);
        assert_eq!(decode_hex("zz"), None);
        assert_eq!(decode_hex(""), None);
    }
}
