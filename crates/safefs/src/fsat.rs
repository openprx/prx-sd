//! The descriptor walk and the primitives that act relative to it.
//!
//! # Mechanism
//!
//! [`walk`] descends from an open `/` one component at a time. Each
//! component is inspected with `statat(.., AT_SYMLINK_NOFOLLOW)` relative to
//! the directory descriptor held for its parent, and a directory is opened
//! with `openat(.., O_DIRECTORY | O_NOFOLLOW)` relative to the same
//! descriptor. Every later create, write, rename or unlink acts relative to a
//! descriptor from that walk, so a component swapped after it was opened
//! cannot redirect anything, and no path is ever resolved twice.
//!
//! # Rules (binding, P002 batch 1e design section 2.2)
//!
//! - The input is absolute and has no `..` component; `.` is dropped.
//! - A symbolic link is followed only when the directory holding it is
//!   *trusted* ([`dir_trusted`]): mount-trusted ([`crate::mount`]), owned by
//!   root or by the effective user, and not writable by group or others.
//!   Elsewhere the walk refuses with [`WalkError::Symlink`]. An absolute
//!   target restarts from the root descriptor, a relative one continues from
//!   the directory holding the link; `..` in a target goes back to the held
//!   parent descriptor (never above `/`). At most [`MAX_LINKS`] links are
//!   followed per walk.
//! - A link whose target, or any component of it, does not exist is refused:
//!   nothing is ever created through a link.
//! - Plain descent into a directory that is not trusted is allowed; only
//!   symbolic link following (and the policies of callers) depend on trust.
//! - A component that `statat` reported as a directory but that `openat`
//!   with `O_NOFOLLOW` cannot open as one was swapped in between:
//!   [`WalkError::Changed`], never a retry by path.
//! - On Linux a directory that cannot be opened for reading (`EACCES`, for
//!   example mode `0711` owned by someone else) is opened with `O_PATH`.
//! - Every decision uses `fstat` of the opened descriptor, never the
//!   `statat` that preceded the open.
//!
//! # Residual risk: ACLs (audit P2-3)
//!
//! Trust is decided from the owner and the mode bits. macOS ACLs and
//! NFSv4/CIFS ACLs can grant write access to other users on a directory
//! whose mode shows `0755`, and no safe API available here detects macOS
//! ACLs, so such a directory counts as trusted and symbolic links in it are
//! followed. The risk depends on an administrator having set such an ACL on
//! a root-owned or user-owned directory on the path. Linux POSIX ACLs are
//! covered: the group bits of the mode show the ACL mask, so a directory
//! with a writable named ACL entry fails the `mode & 0o022 == 0` test.
//!
//! # Other limits
//!
//! - A directory moved by its owner after it was walked keeps its
//!   descriptor: an operation lands in that directory object at its new
//!   location, and reports name the path seen at walk time.
//! - On macOS a search-only directory (`0711` not owned by the caller)
//!   cannot be walked (`PermissionDenied`); there is no `O_PATH`.

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;

use crate::hook::{Hook, hook};
use crate::mount::fd_mount_trusted;

/// Most symbolic links one walk follows.
pub const MAX_LINKS: usize = 40;

/// Identity of a file: device and inode, as `std` reports them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileId {
    pub dev: u64,
    pub ino: u64,
}

impl FileId {
    /// The identity in `metadata`.
    pub fn of(metadata: &std::fs::Metadata) -> Self {
        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
        }
    }
}

/// Whether a directory with this owner, mode and mount verdict is trusted by
/// a process with effective uid `euid`: symbolic links in it are followed
/// only then.
pub const fn dir_trusted(uid: u32, mode: u32, mount_trusted: bool, euid: u32) -> bool {
    mount_trusted && (uid == 0 || uid == euid) && mode & 0o022 == 0
}

/// Whether a directory opened right after `mkdirat(.., 0o700)` is the one
/// this process created.
///
/// It must be owned by `euid`, have mode `0700` and be empty. Anything else means another directory was put at the name between
/// the `mkdirat` and the open (audit P2-1).
pub const fn made_dir_ok(uid: u32, mode: u32, euid: u32, empty: bool) -> bool {
    uid == euid && mode & 0o777 == 0o700 && empty
}

/// An open directory with the facts the walk decided on.
#[derive(Debug)]
pub struct Dir {
    file: File,
    id: FileId,
    uid: u32,
    gid: u32,
    mode: u32,
    mount_trusted: bool,
    trusted: bool,
}

impl Dir {
    /// Take the facts from `fstat` of `file` and the mount check.
    fn from_file(file: File, euid: u32) -> io::Result<Self> {
        let meta = file.metadata()?;
        if !meta.is_dir() {
            return Err(io::Error::new(io::ErrorKind::NotADirectory, "not a directory"));
        }
        let mount_trusted = fd_mount_trusted(&file);
        let (uid, mode) = (meta.uid(), meta.mode());
        Ok(Self {
            id: FileId::of(&meta),
            uid,
            gid: meta.gid(),
            mode,
            mount_trusted,
            trusted: dir_trusted(uid, mode, mount_trusted, euid),
            file,
        })
    }

    /// Device and inode.
    pub const fn id(&self) -> FileId {
        self.id
    }

    /// Owner.
    pub const fn uid(&self) -> u32 {
        self.uid
    }

    /// Group.
    pub const fn gid(&self) -> u32 {
        self.gid
    }

    /// `st_mode` (file type bits included).
    pub const fn mode(&self) -> u32 {
        self.mode
    }

    /// Whether the file system's ownership claims are believed.
    pub const fn mount_trusted(&self) -> bool {
        self.mount_trusted
    }

    /// [`dir_trusted`] for the effective uid of the walk.
    pub const fn trusted(&self) -> bool {
        self.trusted
    }
}

impl AsFd for Dir {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}

/// The result of a [`walk`].
#[derive(Debug)]
pub struct Walked {
    /// Open directories, `/` first; the last one is the deepest existing
    /// directory. Never empty.
    pub chain: Vec<Dir>,
    /// Physical path of the last element of `chain` (links resolved).
    pub physical: PathBuf,
    /// Components below the last element that do not exist, outermost first.
    pub missing: Vec<OsString>,
}

impl Walked {
    /// Split into the deepest existing directory, its physical path and the
    /// missing components.
    pub fn into_deepest(mut self) -> io::Result<(Dir, PathBuf, Vec<OsString>)> {
        let deepest = self
            .chain
            .pop()
            .ok_or_else(|| io::Error::other("walk produced no directory"))?;
        Ok((deepest, self.physical, self.missing))
    }
}

/// Why a [`walk`] stopped.
#[derive(Debug)]
#[non_exhaustive]
pub enum WalkError {
    /// A symbolic link in a directory that is not trusted, or a dangling
    /// link. `at` is the physical path of the link.
    Symlink { at: PathBuf },
    /// A component that must be a directory is something else.
    NotADirectory { at: PathBuf },
    /// More than [`MAX_LINKS`] links, or a loop.
    TooManyLinks { at: PathBuf },
    /// A component changed between its inspection and its open.
    Changed { at: PathBuf },
    /// Any other error.
    Io { at: PathBuf, source: io::Error },
}

impl WalkError {
    /// The path the error is about.
    pub fn at(&self) -> &Path {
        match self {
            Self::Symlink { at }
            | Self::NotADirectory { at }
            | Self::TooManyLinks { at }
            | Self::Changed { at }
            | Self::Io { at, .. } => at,
        }
    }
}

impl fmt::Display for WalkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Symlink { at } => write!(
                f,
                "symbolic link not followed (in a directory others can change, or dangling): {}",
                at.display()
            ),
            Self::NotADirectory { at } => write!(f, "not a directory: {}", at.display()),
            Self::TooManyLinks { at } => write!(f, "too many levels of symbolic links: {}", at.display()),
            Self::Changed { at } => write!(f, "path changed while it was being opened: {}", at.display()),
            Self::Io { at, source } => write!(f, "{}: {source}", at.display()),
        }
    }
}

impl std::error::Error for WalkError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// One component still to walk.
enum Step {
    /// A name. `link` is the physical path of the symbolic link whose target
    /// produced it, `None` for a component of the input.
    Name { name: OsString, link: Option<PathBuf> },
    /// `..` from a link target.
    Up,
}

fn invalid(at: &Path, what: &str) -> WalkError {
    WalkError::Io {
        at: at.to_path_buf(),
        source: io::Error::new(io::ErrorKind::InvalidInput, what.to_string()),
    }
}

fn physical_of(names: &[OsString]) -> PathBuf {
    let mut p = PathBuf::from("/");
    p.extend(names);
    p
}

/// Walk `path` from `/` with directory descriptors (see the module rules).
pub fn walk(path: &Path, euid: u32) -> Result<Walked, WalkError> {
    if !path.is_absolute() {
        return Err(invalid(path, "path is not absolute"));
    }
    let mut pending = VecDeque::new();
    for c in path.components() {
        match c {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => pending.push_back(Step::Name {
                name: name.to_os_string(),
                link: None,
            }),
            Component::ParentDir | Component::Prefix(_) => {
                return Err(invalid(path, "path contains a '..' or prefix component"));
            }
        }
    }

    let root = File::from(
        rustix::fs::openat(
            CWD,
            "/",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| io_at(Path::new("/"), e.into()))?,
    );
    let mut chain = vec![Dir::from_file(root, euid).map_err(|e| io_at(Path::new("/"), e))?];
    // Physical names of `chain[1..]`.
    let mut names: Vec<OsString> = Vec::new();
    let mut links = 0usize;
    let mut step_no = 0usize;
    let mut missing = Vec::new();

    while let Some(step) = pending.pop_front() {
        let (name, link) = match step {
            Step::Up => {
                if chain.len() > 1 {
                    chain.pop();
                    names.pop();
                }
                continue;
            }
            Step::Name { name, link } => (name, link),
        };
        let at = physical_of(&names).join(&name);
        let this_step = step_no;
        hook(Hook::BeforeComponent(this_step)).map_err(|e| io_at(&at, e))?;
        step_no += 1;
        let Some(cur) = chain.last() else {
            return Err(io_at(&at, io::Error::other("walk lost its directory chain")));
        };

        let stat = match rustix::fs::statat(cur, name.as_os_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => {
                if let Some(link) = link {
                    return Err(WalkError::Symlink { at: link });
                }
                missing.push(name);
                for rest in pending {
                    match rest {
                        Step::Name { name, link: None } => missing.push(name),
                        // Unreachable by construction (link components are
                        // always in front of input components); refuse.
                        Step::Name { link: Some(link), .. } => return Err(WalkError::Symlink { at: link }),
                        Step::Up => return Err(WalkError::Symlink { at }),
                    }
                }
                break;
            }
            Err(e) => return Err(io_at(&at, e.into())),
        };

        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Symlink => {
                if !cur.trusted() {
                    return Err(WalkError::Symlink { at });
                }
                links += 1;
                if links > MAX_LINKS {
                    return Err(WalkError::TooManyLinks { at });
                }
                let target =
                    rustix::fs::readlinkat(cur, name.as_os_str(), Vec::new()).map_err(|e| io_at(&at, e.into()))?;
                let target = PathBuf::from(OsStr::from_bytes(target.as_bytes()));
                if target.as_os_str().is_empty() {
                    return Err(WalkError::Symlink { at });
                }
                let mut steps = Vec::new();
                for c in target.components() {
                    match c {
                        Component::Normal(n) => steps.push(Step::Name {
                            name: n.to_os_string(),
                            link: Some(at.clone()),
                        }),
                        Component::ParentDir => steps.push(Step::Up),
                        Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
                    }
                }
                if target.is_absolute() {
                    chain.truncate(1);
                    names.clear();
                }
                for s in steps.into_iter().rev() {
                    pending.push_front(s);
                }
            }
            FileType::Directory => {
                hook(Hook::BeforeOpen(this_step)).map_err(|e| io_at(&at, e))?;
                let dir = open_dir_nofollow(cur, &name, euid).map_err(|e| match e {
                    OpenError::Changed => WalkError::Changed { at: at.clone() },
                    OpenError::Io(source) => WalkError::Io { at: at.clone(), source },
                })?;
                chain.push(dir);
                names.push(name);
            }
            _ => return Err(WalkError::NotADirectory { at }),
        }
    }

    Ok(Walked {
        chain,
        physical: physical_of(&names),
        missing,
    })
}

fn io_at(at: &Path, source: io::Error) -> WalkError {
    WalkError::Io {
        at: at.to_path_buf(),
        source,
    }
}

/// Why a directory could not be opened as the expected one.
#[derive(Debug)]
pub enum OpenError {
    /// The entry is not (or no longer) the directory that was expected: a
    /// symbolic link, a non-directory, gone, or (for [`open_made_dir`]) not
    /// the directory this process created.
    Changed,
    /// Any other error.
    Io(io::Error),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Changed => f.write_str("directory changed while it was being opened"),
            Self::Io(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for OpenError {}

fn dir_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// `openat(parent, name, O_DIRECTORY | O_NOFOLLOW)`, with the Linux `O_PATH`
/// fallback on `EACCES`.
fn open_dir_nofollow(parent: &Dir, name: &OsStr, euid: u32) -> Result<Dir, OpenError> {
    let opened = match rustix::fs::openat(parent, name, dir_flags(), Mode::empty()) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        Err(Errno::ACCESS) => {
            hook(Hook::BeforePathRetry).map_err(OpenError::Io)?;
            rustix::fs::openat(
                parent,
                name,
                OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
        }
        other => other,
    };
    match opened {
        Ok(fd) => Dir::from_file(File::from(fd), euid).map_err(|e| {
            if e.kind() == io::ErrorKind::NotADirectory {
                OpenError::Changed
            } else {
                OpenError::Io(e)
            }
        }),
        Err(Errno::LOOP | Errno::NOTDIR | Errno::NOENT) => Err(OpenError::Changed),
        Err(e) => Err(OpenError::Io(e.into())),
    }
}

/// Open the existing directory `name` in `parent` without following a link.
pub fn open_existing_dir(parent: &Dir, name: &OsStr, euid: u32) -> Result<Dir, OpenError> {
    open_dir_nofollow(parent, name, euid)
}

/// `mkdirat(parent, name, 0o700)`. Returns `false` when the name already
/// exists (`EEXIST`), `true` when this call created it.
pub fn make_dir(parent: &Dir, name: &OsStr) -> io::Result<bool> {
    match rustix::fs::mkdirat(parent, name, Mode::RWXU) {
        Ok(()) => Ok(true),
        Err(Errno::EXIST) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Open the directory [`make_dir`] just created and verify it is that
/// directory ([`made_dir_ok`]).
///
/// A failed check is [`OpenError::Changed`]:
/// another real directory was put at the name in between, and the caller
/// must neither change it nor remove it.
pub fn open_made_dir(parent: &Dir, name: &OsStr, euid: u32) -> Result<Dir, OpenError> {
    let dir = open_dir_nofollow(parent, name, euid)?;
    let empty = dir_is_empty(&dir).unwrap_or(false);
    if made_dir_ok(dir.uid, dir.mode, euid, empty) {
        Ok(dir)
    } else {
        Err(OpenError::Changed)
    }
}

/// Whether the directory holds nothing but `.` and `..`.
fn dir_is_empty(dir: &Dir) -> io::Result<bool> {
    let entries = rustix::fs::Dir::read_from(dir)?;
    for entry in entries {
        let entry = entry?;
        let n = entry.file_name().to_bytes();
        if n != b"." && n != b".." {
            return Ok(false);
        }
    }
    Ok(true)
}

/// What an entry in a directory is, without following a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    Missing,
    Symlink,
    RegularFile,
    Directory,
    Other,
}

/// `statat(dir, name, AT_SYMLINK_NOFOLLOW)`, reduced to the entry's kind.
pub fn entry_kind(dir: &Dir, name: &OsStr) -> io::Result<EntryKind> {
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(match FileType::from_raw_mode(stat.st_mode) {
            FileType::Symlink => EntryKind::Symlink,
            FileType::RegularFile => EntryKind::RegularFile,
            FileType::Directory => EntryKind::Directory,
            _ => EntryKind::Other,
        }),
        Err(Errno::NOENT) => Ok(EntryKind::Missing),
        Err(e) => Err(e.into()),
    }
}

/// Create `name` in `dir` exclusively, mode `0600` (before the umask),
/// never following or reusing an existing entry. `AlreadyExists` when the
/// name is taken by anything, a symbolic link included.
pub fn create_file_exclusive(dir: &Dir, name: &OsStr) -> io::Result<File> {
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    rustix::fs::openat(dir, name, flags, Mode::RUSR | Mode::WUSR)
        .map(File::from)
        .map_err(io::Error::from)
}

const fn same_file(a: &Stat, b: &Stat) -> bool {
    a.st_dev == b.st_dev && a.st_ino == b.st_ino
}

/// Unlink `name` from `dir` only while it still names the file `held`.
///
/// Returns whether it was removed. The remaining gap (between the `statat`
/// and the `unlinkat` in the same held directory) can only remove a name in
/// a directory the other party can already write, never another file's data.
pub fn unlink_if_same(dir: &Dir, name: &OsStr, held: &File) -> io::Result<bool> {
    let held = rustix::fs::fstat(held)?;
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(at) if same_file(&at, &held) => match rustix::fs::unlinkat(dir, name, AtFlags::empty()) {
            Ok(()) => Ok(true),
            Err(Errno::NOENT) => Ok(false),
            Err(e) => Err(e.into()),
        },
        Ok(_) | Err(Errno::NOENT) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Remove the directory `name` from `parent` only while it still is the
/// directory `held`, and only when empty. Returns whether it was removed.
pub fn remove_dir_if_same(parent: &Dir, name: &OsStr, held: &Dir) -> io::Result<bool> {
    let held = rustix::fs::fstat(held)?;
    match rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(at) if same_file(&at, &held) => match rustix::fs::unlinkat(parent, name, AtFlags::REMOVEDIR) {
            Ok(()) => Ok(true),
            Err(Errno::NOENT | Errno::NOTEMPTY | Errno::EXIST) => Ok(false),
            Err(e) => Err(e.into()),
        },
        Ok(_) | Err(Errno::NOENT) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// `renameat(dir, from, dir, to)`: both names in the same held directory.
pub fn rename_within(dir: &Dir, from: &OsStr, to: &OsStr) -> io::Result<()> {
    rustix::fs::renameat(dir, from, dir, to).map_err(io::Error::from)
}

/// `fsync` of a directory through a descriptor opened relative to it (works
/// for Linux `O_PATH` descriptors too).
pub fn sync_dir(dir: &Dir) -> io::Result<()> {
    let fd = rustix::fs::openat(
        dir,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    rustix::fs::fsync(fd).map_err(io::Error::from)
}

/// Number of links of an open file.
pub fn link_count(file: &File) -> io::Result<u64> {
    file.metadata().map(|m| m.nlink())
}

/// The effective uid of this process.
pub fn effective_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

#[cfg(test)]
#[path = "fsat_tests.rs"]
mod tests;
