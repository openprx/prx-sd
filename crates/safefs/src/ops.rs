//! File operations other crates call instead of path-based `std::fs`
//! functions (all platforms; P002 batch 1e design 13.2).
//!
//! On Unix every helper walks the parent from `/` with directory
//! descriptors ([`crate::fsat::walk`]) and acts relative to the walked
//! directory, so a component swapped by another user can never redirect it.
//! On other platforms the same signatures are implemented with path-based
//! calls (`ops_fallback.rs`) and are not hardened against junction or
//! reparse-point swaps (design 2.8); callers need no `cfg`.
//!
//! Every helper refuses a relative path and a path with a `..` component
//! before touching the file system.
//!
//! The write, append and read helpers of batch 1e-4 (design 12.1 and 13.2)
//! are the only way a process running as root writes into, or reads from, a
//! data directory another user may control (product rule D11, design 12.4).

use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};

use crate::error::{Denied, OpError};
use crate::stamp::FileStamp;

#[cfg(not(unix))]
#[path = "ops_fallback.rs"]
mod imp;

/// Which file a destructive helper may act on (design 14.2 item 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    /// Whatever regular file holds the name. Production code uses it only on
    /// platforms without a [`FileStamp`] (the non-Unix branch of the two
    /// delete callers, design 14.2 item 5).
    AnyRegularFile,
    /// Only the file that still carries this stamp: same device, inode, size
    /// and change time; otherwise [`Denied::FileChanged`]. On platforms
    /// without a stamp only the size is compared.
    Stamp(FileStamp),
}

/// What [`remove_regular_file`] removed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Removed {
    /// The physical path of the removed name (links on the way resolved).
    pub path: PathBuf,
    /// How many other names the file still has (its content stays on disk
    /// under them, design 14.3); `None` on platforms without link counts.
    pub other_links: Option<u64>,
}

/// Remove the regular file at `path` (design 2.6, 14.2 item 4, 14.3).
///
/// On Unix: the parent is walked from `/`; the entry is inspected once
/// without following a link (a symbolic link is refused with
/// [`crate::error::SymlinkReason::TargetIsLink`], anything but a regular file
/// with [`Denied::NotARegularFile`]); with [`Expect::Stamp`] the entry must
/// carry that stamp ([`Denied::FileChanged`] otherwise); then the name is
/// unlinked relative to the walked directory. A swap between the inspection
/// and the unlink can only make it unlink a name in that directory; unlinking
/// a link or a hard link name never touches another file's data.
///
/// Refusals carry the physical path (links on the way resolved), except the
/// checks of the input, which carry `path` as given. A missing entry or
/// parent is [`OpError::NotFound`].
pub fn remove_regular_file(path: &Path, expect: Expect) -> Result<Removed, OpError> {
    let (parent, name) = split(path)?;
    imp::remove_regular_file(path, parent, name, expect)
}

/// The mode a file written by [`write_file_atomically`] ends up with
/// (design 12.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ModeRule {
    /// Always this mode (permission bits, `& 0o7777`).
    Fixed(u32),
    /// The mode of the regular file being replaced `& 0o755` (setuid,
    /// setgid, sticky and group or other write are never carried over), or
    /// this mode when there is no regular file at the name.
    KeepExistingElse(u32),
}

/// The owner a file written by [`write_file_atomically`] ends up with
/// (design 6 and 12.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OwnerRule {
    /// The process's own uid and gid: no `fchown`.
    Process,
    /// Running as root: the uid and gid of the regular file being replaced,
    /// or, when there is none (nothing, a symbolic link or another type at
    /// the name), those of the directory it is written into. Skipped with a
    /// warning when that directory is on a file system whose ownership is
    /// not trusted, or when the file system refuses the owner. Other users:
    /// no `fchown`.
    KeepExistingElseDirectory,
}

/// Mode and owner of a file written by [`write_file_atomically`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteAttrs {
    pub mode: ModeRule,
    pub owner: OwnerRule,
}

/// What [`append_line_no_follow`] did. The two skips wrote nothing and
/// logged a warning (design 12.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AppendOutcome {
    /// The line was written.
    Appended,
    /// The file has `links` names; one of them may be a file elsewhere that
    /// the writer must not change.
    SkippedHardLinked { links: u64 },
    /// Running as root, the file belongs to uid `uid`, which is neither root
    /// nor the owner of a directory only its owner can write.
    SkippedForeignOwner { uid: u32 },
}

/// A file read by [`read_regular_file`].
#[derive(Debug)]
#[non_exhaustive]
pub struct RegularFile {
    /// The whole content.
    pub bytes: Vec<u8>,
    /// `fstat` of the descriptor that was read.
    pub metadata: std::fs::Metadata,
}

/// Write `bytes` to the file at `path`, replacing it atomically (design 6
/// and 12.1).
///
/// On Unix: the parent is walked from `/` (no symbolic link followed in a
/// directory that is not trusted); a temporary file is created exclusively,
/// mode `0600`, relative to the walked directory, written, given the mode of
/// `attrs.mode` and, as root, the owner of `attrs.owner`, synced, renamed
/// over the name relative to the same directory, and the directory is
/// synced. A symbolic link at the name is replaced, never written through.
/// The parent must exist ([`OpError::NotFound`] otherwise). On failure the
/// temporary file is removed and the name is unchanged.
pub fn write_file_atomically(path: &Path, bytes: &[u8], attrs: WriteAttrs) -> Result<(), OpError> {
    let (parent, name) = split(path)?;
    imp::write_file_atomically(parent, name, bytes, attrs)
}

/// Append `line` and a newline to the file at `path` with one `write`,
/// creating it with `create_mode` when it does not exist (design 12.1).
///
/// On Unix: the parent is walked from `/`; the file is opened relative to it
/// with `O_APPEND | O_NOFOLLOW | O_NONBLOCK`, and a missing one is created
/// with `O_CREAT | O_EXCL` (an `O_CREAT` open of an existing file of another
/// user fails under Linux `fs.protected_regular`). A symbolic link at
/// the name is refused ([`Denied::Symlink`]), anything but a regular file
/// too ([`Denied::NotARegularFile`]; a FIFO never blocks the call). A file
/// with more than one name is skipped ([`AppendOutcome::SkippedHardLinked`]).
/// As root, an existing file is written only when it is owned by root, or by
/// the owner of its directory while no one else can write that directory
/// ([`root_may_append`]); otherwise it is skipped
/// ([`AppendOutcome::SkippedForeignOwner`]).
pub fn append_line_no_follow(path: &Path, line: &str, create_mode: u32) -> Result<AppendOutcome, OpError> {
    let (parent, name) = split(path)?;
    imp::append_line_no_follow(parent, name, line, create_mode)
}

/// Read the regular file at `path`, at most `max_len` bytes (design 12.1).
///
/// `Ok(None)` when it, or a directory on its path, does not exist. On Unix:
/// the parent is walked from `/`; the entry is inspected first without
/// following a link (`lstat`), so a symbolic link, a FIFO, a device or a
/// file larger than `max_len` already in place is refused without ever
/// being opened; then it is opened relative to the walked directory with
/// `O_NOFOLLOW | O_NONBLOCK | O_NOCTTY`, and the type and size are checked
/// again on the descriptor before anything is read. Refusals:
/// [`Denied::Symlink`], [`Denied::NotARegularFile`], [`Denied::TooLarge`].
pub fn read_regular_file(path: &Path, max_len: u64) -> Result<Option<RegularFile>, OpError> {
    let (parent, name) = split(path)?;
    imp::read_regular_file(parent, name, max_len)
}

/// Create the directory `path` and every missing directory above it, mode
/// `0700`, owned by the process; nothing when it exists. Returns its
/// physical path.
///
/// On Unix: walked from `/` as the other helpers; each missing level is
/// created relative to its parent's descriptor and verified as the one this
/// call created, so a directory planted by another user at a missing name is
/// never used unless it passes the acceptance check of design 13.4.
pub fn create_dir_all(path: &Path) -> Result<PathBuf, OpError> {
    check_input(path)?;
    imp::create_dir_all(path)
}

/// The mode [`write_file_atomically`] gives a file under `rule`, when the
/// regular file it replaces has mode `existing` (`st_mode`).
pub const fn resolve_mode(rule: ModeRule, existing: Option<u32>) -> u32 {
    match (rule, existing) {
        (ModeRule::KeepExistingElse(_), Some(existing)) => existing & 0o755,
        (ModeRule::Fixed(mode), _) | (ModeRule::KeepExistingElse(mode), None) => mode & 0o7777,
    }
}

/// The owner and group [`write_file_atomically`] gives a file under `rule`.
///
/// `euid` is the effective uid of the process; `None` means no `fchown`.
/// `existing` is the owner and group of the regular file being replaced,
/// `dir` those of the directory it is written into.
pub fn resolve_owner(rule: OwnerRule, euid: u32, existing: Option<(u32, u32)>, dir: (u32, u32)) -> Option<(u32, u32)> {
    match rule {
        OwnerRule::KeepExistingElseDirectory if euid == 0 => Some(existing.unwrap_or(dir)),
        OwnerRule::Process | OwnerRule::KeepExistingElseDirectory => None,
    }
}

/// Whether root may append to an existing file (design 12.1, the hard link
/// rule P1-2).
///
/// The file is owned by `file_uid`, in a directory owned by `dir_uid` with
/// mode `dir_mode`. Root may append when the file is root's, or when it is
/// the directory owner's and no one else can write the directory. A file
/// another user put into `/tmp` or any shared directory is never written by
/// root.
pub const fn root_may_append(file_uid: u32, dir_uid: u32, dir_mode: u32) -> bool {
    file_uid == 0 || (file_uid == dir_uid && dir_mode & 0o022 == 0)
}

/// Whether [`append_line_no_follow`] skips an opened regular file; `None`
/// when it writes.
///
/// The file has `nlink` names and is owned by `file_uid`, in a directory
/// owned by `dir_uid` with mode `dir_mode`; the process has effective uid
/// `euid`.
pub const fn append_skip(euid: u32, nlink: u64, file_uid: u32, dir_uid: u32, dir_mode: u32) -> Option<AppendOutcome> {
    if nlink != 1 {
        Some(AppendOutcome::SkippedHardLinked { links: nlink })
    } else if euid == 0 && !root_may_append(file_uid, dir_uid, dir_mode) {
        Some(AppendOutcome::SkippedForeignOwner { uid: file_uid })
    } else {
        None
    }
}

/// How many temporary names [`write_file_atomically`] tries before it gives
/// up.
const TEMP_ATTEMPTS: usize = 16;

#[cfg(test)]
thread_local! {
    /// Names the next temporary files of this thread take, in order (tests
    /// only: a planted entry at a known temporary name).
    pub(crate) static FORCED_TEMP_NAMES: std::cell::RefCell<std::collections::VecDeque<OsString>> =
        const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
}

/// A fresh name for a temporary file: `.prx-sd-<16 hex digits>.tmp`, from a
/// randomly keyed hash of the clock, the process id and a counter.
/// Collisions are handled by the exclusive create, which then takes another
/// name.
fn temp_name() -> OsString {
    use std::hash::BuildHasher as _;
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    #[cfg(test)]
    if let Some(forced) = FORCED_TEMP_NAMES.with(|names| names.borrow_mut().pop_front()) {
        return forced;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let x = std::collections::hash_map::RandomState::new().hash_one((
        nanos,
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed),
    ));
    OsString::from(format!(".prx-sd-{x:016x}.tmp"))
}

/// `path` made absolute for the helpers of this module (design 14.6).
///
/// An absolute path is returned unchanged. A relative one is joined to the
/// physical working directory (`std::env::current_dir`) after popping only
/// its leading `..` components against that directory, which is correct
/// because the kernel's `..` of a physical directory is its physical parent.
/// A `..` after a normal component is kept, so the helpers then refuse it:
/// that component may be a symbolic link and cannot be popped lexically.
///
/// A path whose raw bytes end in a separator or in a separator followed by
/// `.` ([`ends_in_separator`]) is refused with [`Denied::NotARegularFile`]
/// as given, relative or absolute: it names a directory, and rebuilding a
/// relative path from its components would drop that ending (audit 1e-2b-2
/// F-1, design 14.6).
pub fn make_absolute(path: &Path) -> Result<PathBuf, OpError> {
    if ends_in_separator(path) {
        return Err(Denied::NotARegularFile {
            path: path.to_path_buf(),
        }
        .into());
    }
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    let cwd = std::env::current_dir().map_err(|source| OpError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(make_absolute_from(path, &cwd))
}

/// [`make_absolute`] against the given working directory `cwd` (absolute,
/// physical).
///
/// The path is rebuilt from its components, so a trailing
/// separator or `/.` is not kept: callers check [`ends_in_separator`] first,
/// as [`make_absolute`] does.
pub fn make_absolute_from(path: &Path, cwd: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    let mut base = cwd.to_path_buf();
    let mut components = path.components().peekable();
    while let Some(c) = components.peek() {
        match c {
            Component::ParentDir => {
                base.pop();
            }
            Component::CurDir => {}
            _ => break,
        }
        components.next();
    }
    base.extend(components);
    base
}

/// Whether the raw bytes of `path` end in a separator or in a separator
/// followed by `.` (design 14.6): such a path names a directory, not the
/// file `std` would reduce it to.
pub fn ends_in_separator(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    let is_sep = |b: u8| b == b'/' || (cfg!(windows) && b == b'\\');
    match bytes {
        [.., last] if is_sep(*last) => true,
        [.., sep, b'.'] => is_sep(*sep),
        _ => false,
    }
}

/// The checks every helper runs on its input: no `..`, absolute, no trailing
/// separator or `/.`, with a final name. Returns the parent and the name.
fn split(path: &Path) -> Result<(&Path, &OsStr), OpError> {
    check_input(path)?;
    if ends_in_separator(path) {
        return Err(Denied::NotARegularFile {
            path: path.to_path_buf(),
        }
        .into());
    }
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => Ok((parent, name)),
        _ => Err(Denied::NotARegularFile {
            path: path.to_path_buf(),
        }
        .into()),
    }
}

/// No `..` component, absolute.
fn check_input(path: &Path) -> Result<(), OpError> {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(Denied::ParentDirComponent {
            path: path.to_path_buf(),
        }
        .into());
    }
    if !path.is_absolute() {
        return Err(Denied::RelativePath {
            path: path.to_path_buf(),
        }
        .into());
    }
    Ok(())
}

#[cfg(unix)]
mod imp {
    use std::ffi::{OsStr, OsString};
    use std::fs::File;
    use std::io::{self, Read as _, Write as _};
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::path::{Path, PathBuf};

    use rustix::fs::{AtFlags, Mode, OFlags};
    use rustix::io::Errno;

    use super::{AppendOutcome, Expect, RegularFile, Removed, TEMP_ATTEMPTS, WriteAttrs};
    use crate::error::{Denied, OpError, SymlinkReason};
    use crate::fsat::{self, CreatePolicy, Dir, EntryKind, OpenFileError, WalkError};
    use crate::hook::{Hook, hook};

    fn io_at(path: &Path) -> impl FnOnce(io::Error) -> OpError + '_ {
        move |source| OpError::Io {
            path: path.to_path_buf(),
            source,
        }
    }

    /// The walked parent directory of an existing `parent`, and the physical
    /// path of `name` in it; [`OpError::NotFound`] when a directory on the
    /// way is missing.
    fn walk_parent(parent: &Path, name: &OsStr, euid: u32) -> Result<(Dir, PathBuf, PathBuf), OpError> {
        let walked = fsat::walk(parent, euid).map_err(from_walk)?;
        if !walked.missing.is_empty() {
            let mut path = walked.physical;
            path.extend(&walked.missing);
            path.push(name);
            return Err(OpError::NotFound { path });
        }
        let shown = walked.physical.join(name);
        Ok((walked.deepest, walked.physical, shown))
    }

    /// A symbolic link at the final name, with its facts when they can be
    /// read consistently.
    fn target_is_link(dir: &Dir, dir_path: &Path, name: &OsStr, shown: PathBuf) -> OpError {
        Denied::Symlink {
            path: shown,
            reason: SymlinkReason::TargetIsLink,
            link: fsat::link_info_at(dir, dir_path, name),
        }
        .into()
    }

    /// `mode` as the permission bits of a `mode_t`.
    #[allow(clippy::cast_possible_truncation, clippy::unnecessary_cast)] // `mode_t` is u16 on macOS, u32 on Linux; the bits fit both
    const fn mode_bits(mode: u32) -> Mode {
        Mode::from_bits_truncate((mode & 0o7777) as rustix::fs::RawMode)
    }

    /// Create a temporary file exclusively in `dir`, mode `0600`, under a
    /// fresh name; another name is tried when one is taken by anything.
    fn create_temp(dir: &Dir, dir_path: &Path) -> Result<(OsString, File), OpError> {
        for _ in 0..TEMP_ATTEMPTS {
            let name = super::temp_name();
            match fsat::create_file_exclusive(dir, &name) {
                Ok(file) => return Ok((name, file)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(source) => {
                    return Err(OpError::Io {
                        path: dir_path.join(&name),
                        source,
                    });
                }
            }
        }
        Err(OpError::Io {
            path: dir_path.to_path_buf(),
            source: io::Error::new(io::ErrorKind::AlreadyExists, "no free name for a temporary file"),
        })
    }

    /// Write the temporary file, give it the owner (skipped with a warning
    /// when the file system refuses it) and the mode, and sync it.
    fn fill_temp(file: &File, bytes: &[u8], owner: Option<(u32, u32)>, mode: u32, shown: &Path) -> io::Result<()> {
        let mut writer = file;
        writer.write_all(bytes)?;
        if let Some((uid, gid)) = owner {
            let given = rustix::fs::fchown(
                file,
                Some(rustix::fs::Uid::from_raw(uid)),
                Some(rustix::fs::Gid::from_raw(gid)),
            )
            .map_err(io::Error::from);
            match given {
                Ok(()) => {}
                Err(e) if fsat::ownership_refused(&e) => tracing::warn!(
                    path = ?shown,
                    error = %e,
                    "the file system refused the owner; the written file keeps the process's owner"
                ),
                Err(e) => return Err(e),
            }
        }
        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        file.sync_all()
    }

    pub(super) fn write_file_atomically(
        parent: &Path,
        name: &OsStr,
        bytes: &[u8],
        attrs: WriteAttrs,
    ) -> Result<(), OpError> {
        let euid = fsat::effective_uid();
        let (dir, dir_path, shown) = walk_parent(parent, name, euid)?;
        hook(Hook::OpsAfterWalk).map_err(io_at(&shown))?;
        let existing = fsat::entry_facts(&dir, name)
            .map_err(io_at(&shown))?
            .filter(|facts| facts.kind == EntryKind::RegularFile);
        let mode = super::resolve_mode(attrs.mode, existing.map(|facts| facts.mode));
        let mut owner = super::resolve_owner(
            attrs.owner,
            euid,
            existing.map(|facts| (facts.uid, facts.gid)),
            (dir.uid(), dir.gid()),
        );
        if owner.is_some() && !dir.mount_trusted() {
            tracing::warn!(
                path = ?shown,
                "file system ownership not trusted: the written file keeps the process's owner"
            );
            owner = None;
        }
        let (temp, file) = create_temp(&dir, &dir_path)?;
        let written =
            fill_temp(&file, bytes, owner, mode, &shown).and_then(|()| fsat::rename_within(&dir, &temp, name));
        if let Err(source) = written {
            if let Err(e) = fsat::unlink_if_same(&dir, &temp, &file) {
                tracing::warn!(path = ?dir_path.join(&temp), error = %e, "temporary file left in place");
            }
            return Err(OpError::Io { path: shown, source });
        }
        // The rename is done; a failed directory sync does not undo it.
        if let Err(e) = fsat::sync_dir(&dir) {
            tracing::warn!(path = ?dir_path, error = %e, "failed to sync the directory after a write");
        }
        Ok(())
    }

    pub(super) fn append_line_no_follow(
        parent: &Path,
        name: &OsStr,
        line: &str,
        create_mode: u32,
    ) -> Result<AppendOutcome, OpError> {
        let euid = fsat::effective_uid();
        let (dir, dir_path, shown) = walk_parent(parent, name, euid)?;
        hook(Hook::OpsAfterWalk).map_err(io_at(&shown))?;
        let flags =
            OFlags::WRONLY | OFlags::APPEND | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
        let open = |flags: OFlags| rustix::fs::openat(&dir, name, flags, mode_bits(create_mode));
        // An existing file is opened without `O_CREAT`: Linux
        // `fs.protected_regular` refuses an `O_CREAT` open of another user's
        // file in a sticky world-writable directory, root included, which
        // would turn the owner check below into an error. A missing file is
        // created with `O_EXCL`; when another process creates it in between,
        // that file is opened and checked like any other.
        let opened = match open(flags) {
            Err(Errno::NOENT) => match open(flags | OFlags::CREATE | OFlags::EXCL) {
                Err(Errno::EXIST) => open(flags),
                created => created,
            },
            existing => existing,
        };
        let file = match opened {
            Ok(fd) => File::from(fd),
            Err(Errno::LOOP) => return Err(target_is_link(&dir, &dir_path, name, shown)),
            // A FIFO without a reader (`O_NONBLOCK | O_WRONLY`), a directory.
            Err(Errno::NXIO | Errno::ISDIR) => return Err(Denied::NotARegularFile { path: shown }.into()),
            Err(e) => {
                return Err(OpError::Io {
                    path: shown,
                    source: e.into(),
                });
            }
        };
        let meta = file.metadata().map_err(io_at(&shown))?;
        if !meta.is_file() {
            return Err(Denied::NotARegularFile { path: shown }.into());
        }
        match super::append_skip(euid, meta.nlink(), meta.uid(), dir.uid(), dir.mode()) {
            None => {}
            Some(skip @ AppendOutcome::SkippedHardLinked { links }) => {
                tracing::warn!(path = ?shown, links, "file has other hard links; line not written");
                return Ok(skip);
            }
            Some(skip) => {
                tracing::warn!(path = ?shown, uid = meta.uid(), "file owned by another user; line not written as root");
                return Ok(skip);
            }
        }
        // One write call, so concurrent appenders do not interleave a line.
        let mut buf = Vec::with_capacity(line.len() + 1);
        buf.extend_from_slice(line.as_bytes());
        buf.push(b'\n');
        (&file).write_all(&buf).map_err(io_at(&shown))?;
        Ok(AppendOutcome::Appended)
    }

    pub(super) fn read_regular_file(parent: &Path, name: &OsStr, max_len: u64) -> Result<Option<RegularFile>, OpError> {
        let euid = fsat::effective_uid();
        let (dir, dir_path, shown) = match walk_parent(parent, name, euid) {
            Ok(walked) => walked,
            Err(OpError::NotFound { .. }) => return Ok(None),
            Err(e) => return Err(e),
        };
        let too_large = |path: PathBuf, len: u64| -> OpError {
            Denied::TooLarge {
                path,
                len,
                max: max_len,
            }
            .into()
        };
        // Look before opening: a link, FIFO, device or oversized file
        // already in place is refused without an `open(2)`.
        let Some(facts) = fsat::entry_facts(&dir, name).map_err(io_at(&shown))? else {
            return Ok(None);
        };
        match facts.kind {
            EntryKind::RegularFile if facts.stamp.size > max_len => return Err(too_large(shown, facts.stamp.size)),
            EntryKind::RegularFile => {}
            EntryKind::Missing => return Ok(None),
            EntryKind::Symlink => return Err(target_is_link(&dir, &dir_path, name, shown)),
            EntryKind::Directory | EntryKind::Other => return Err(Denied::NotARegularFile { path: shown }.into()),
        }
        hook(Hook::ReadBeforeOpen).map_err(io_at(&shown))?;
        // The name may have been replaced since: the open and the
        // descriptor checks hold on their own.
        let file = match fsat::open_file_nofollow(&dir, name) {
            Ok(file) => file,
            Err(OpenFileError::Symlink) => return Err(target_is_link(&dir, &dir_path, name, shown)),
            Err(OpenFileError::Missing) => return Ok(None),
            Err(OpenFileError::Io(source)) => return Err(OpError::Io { path: shown, source }),
        };
        let metadata = file.metadata().map_err(io_at(&shown))?;
        if !metadata.is_file() {
            return Err(Denied::NotARegularFile { path: shown }.into());
        }
        if metadata.len() > max_len {
            return Err(too_large(shown, metadata.len()));
        }
        let mut bytes = Vec::new();
        file.take(max_len.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(io_at(&shown))?;
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if len > max_len {
            return Err(too_large(shown, len));
        }
        Ok(Some(RegularFile { bytes, metadata }))
    }

    pub(super) fn create_dir_all(path: &Path) -> Result<PathBuf, OpError> {
        let euid = fsat::effective_uid();
        let walked = fsat::walk(path, euid).map_err(from_walk)?;
        if walked.missing.is_empty() {
            return Ok(walked.physical);
        }
        let never = |_| false;
        let policy = CreatePolicy::new(euid, &never);
        fsat::create_missing_dirs(walked.deepest, &walked.physical, &walked.missing, &policy)
            .map(|created| created.physical().to_path_buf())
            .map_err(|e| match e {
                fsat::CreateError::Changed { at } => Denied::Changed { path: at }.into(),
                fsat::CreateError::Io { at, source } => OpError::Io { path: at, source },
                other => OpError::Io {
                    path: path.to_path_buf(),
                    source: io::Error::other(other.to_string()),
                },
            })
    }

    pub(super) fn from_walk(err: WalkError) -> OpError {
        match err {
            WalkError::Symlink { at, reason, link } => Denied::Symlink { path: at, reason, link }.into(),
            WalkError::TooManyLinks { at } => Denied::Symlink {
                path: at,
                reason: SymlinkReason::TooManyLinks,
                link: None,
            }
            .into(),
            WalkError::NotADirectory { at } => Denied::NotARegularFile { path: at }.into(),
            WalkError::Changed { at } => Denied::Changed { path: at }.into(),
            WalkError::Io { at, source } => OpError::Io { path: at, source },
        }
    }

    pub(super) fn remove_regular_file(
        _path: &Path,
        parent: &Path,
        name: &OsStr,
        expect: Expect,
    ) -> Result<Removed, OpError> {
        let walked = fsat::walk(parent, fsat::effective_uid()).map_err(from_walk)?;
        if !walked.missing.is_empty() {
            let mut path = walked.physical;
            path.extend(&walked.missing);
            path.push(name);
            return Err(OpError::NotFound { path });
        }
        let dir = walked.deepest;
        let shown = walked.physical.join(name);
        hook(Hook::RemoveBeforeCheck).map_err(|source| OpError::Io {
            path: shown.clone(),
            source,
        })?;
        let facts = match fsat::entry_facts(&dir, name) {
            Ok(Some(facts)) => facts,
            Ok(None) => return Err(OpError::NotFound { path: shown }),
            Err(source) => return Err(OpError::Io { path: shown, source }),
        };
        match facts.kind {
            EntryKind::RegularFile => {}
            EntryKind::Missing => return Err(OpError::NotFound { path: shown }),
            EntryKind::Symlink => {
                let link = fsat::link_info_at(&dir, &walked.physical, name);
                return Err(Denied::Symlink {
                    path: shown,
                    reason: SymlinkReason::TargetIsLink,
                    link,
                }
                .into());
            }
            EntryKind::Directory | EntryKind::Other => {
                return Err(Denied::NotARegularFile { path: shown }.into());
            }
        }
        if let Expect::Stamp(expected) = expect
            && facts.stamp != expected
        {
            return Err(Denied::FileChanged { path: shown }.into());
        }
        hook(Hook::RemoveBeforeUnlink).map_err(|source| OpError::Io {
            path: shown.clone(),
            source,
        })?;
        match rustix::fs::unlinkat(&dir, name, AtFlags::empty()) {
            Ok(()) => {
                tracing::debug!(path = ?shown, "removed regular file");
                Ok(Removed {
                    path: shown,
                    other_links: Some(facts.nlink.saturating_sub(1)),
                })
            }
            Err(Errno::NOENT) => Err(OpError::NotFound { path: shown }),
            Err(e) => Err(OpError::Io {
                path: shown,
                source: e.into(),
            }),
        }
    }
}

#[cfg(test)]
#[cfg(unix)]
#[path = "ops_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(windows)]
#[path = "ops_fallback_tests.rs"]
mod fallback_tests;
