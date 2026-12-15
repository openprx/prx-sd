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
//! # Rules (binding, P002 batch 1e design sections 2.2 and 13.3)
//!
//! - The input is absolute and has no `..` component; `.` is dropped.
//! - A symbolic link is followed only when the directory holding it is
//!   *trusted* ([`dir_trusted`]): mount-trusted ([`crate::mount`]), owned by
//!   root or by the effective user, and not writable by group or others.
//!   Elsewhere the walk refuses with [`WalkError::Symlink`], which carries
//!   the reason and, when they can be read consistently, the link's owner
//!   and content. An absolute target restarts from the root descriptor, a
//!   relative one continues from the directory holding the link. At most
//!   [`MAX_LINKS`] links are followed per walk.
//! - `..` in a link target (the only upward step) reopens `..` relative to
//!   the current descriptor and accepts it only when its identity equals the
//!   recorded parent's; otherwise [`WalkError::Changed`] (the directory
//!   holding the link was moved after it was walked). It never goes above
//!   `/`.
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
//! # Descriptor bound
//!
//! A walk keeps the identity and facts of every level ([`DirInfo`]), not its
//! descriptor: it holds at most three descriptors at any time (`/`, the
//! current directory, and transiently the one being opened), whatever the
//! depth of the path. [`create_missing_dirs`] and the cleanup of what it
//! created ([`Created::cleanup`]) likewise hold only the current directory,
//! its parent while ascending, and the caller's file. Paths longer than
//! `PATH_MAX` work, because only one component at a time reaches the kernel.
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
//! - The identity check of a `..` reopen compares device and inode. If the
//!   recorded parent was removed and its inode reused in the meantime, the
//!   walk continues in a directory its creator can write, which the
//!   confinement property already allows.

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;

use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, Stat};
use rustix::io::Errno;

use crate::error::{LinkInfo, SymlinkReason};
use crate::hook::{Hook, hook};
use crate::mount::{fd_mount_trusted, fd_on_network_fs};
use crate::stamp::FileStamp;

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
    untrusted_reason(uid, mode, mount_trusted, euid).is_none()
}

/// Why a directory with these facts is not trusted ([`dir_trusted`]), first
/// reason that applies; `None` when it is trusted.
pub const fn untrusted_reason(uid: u32, mode: u32, mount_trusted: bool, euid: u32) -> Option<SymlinkReason> {
    if !mount_trusted {
        Some(SymlinkReason::UntrustedMount)
    } else if uid != 0 && uid != euid {
        Some(SymlinkReason::UntrustedOwner)
    } else if mode & 0o022 != 0 {
        Some(SymlinkReason::WritableByOthers)
    } else {
        None
    }
}

/// Whether a directory opened right after `mkdirat(.., 0o700)` is the one
/// this process created (design 2.4 phase 2 step 1, as amended in 13.6).
///
/// It must be owned by `euid`, have no group or other permission bits, and
/// be empty. The owner bits are not compared: a umask may have removed some
/// of them, and [`open_made_dir`] then sets `0700` on the opened descriptor.
/// Anything else means another directory was put at the name between the
/// `mkdirat` and the open (audit P2-1).
#[allow(clippy::verbose_bit_mask)] // the group and other bits, spelled as the design states them
pub const fn made_dir_ok(uid: u32, mode: u32, euid: u32, empty: bool) -> bool {
    uid == euid && mode & 0o077 == 0 && empty
}

/// Whether a directory root just created belongs to a file system that did
/// not apply root's ownership.
///
/// That is: running as root, the directory is empty and without group or
/// other bits, but owned by another uid, and its parent is on a network
/// file system (NFS with `root_squash` and similar; design 13.7 row 6).
/// Only then the refusal
/// is [`CreateError::OwnershipNotApplied`]; anywhere else a foreign owner
/// means the directory was replaced ([`CreateError::Changed`]).
#[allow(clippy::verbose_bit_mask)] // the group and other bits, spelled as the design states them
pub const fn ownership_not_applied(euid: u32, uid: u32, mode: u32, empty: bool, parent_network: bool) -> bool {
    euid == 0 && uid != euid && mode & 0o077 == 0 && empty && parent_network
}

/// Which property of a directory found at a missing name (`mkdirat` gave
/// `EEXIST`) differs from the directory this call would have created there
/// (design 13.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AcceptMismatch {
    /// Another file system: a mount point appeared at the name.
    OtherDevice,
    /// The identity of a location the caller's deny list refuses.
    DenyIdentity,
    /// Not owned by the owner a created directory would get.
    ForeignOwner,
    /// Writable by group or others.
    WritableByOthers,
}

impl AcceptMismatch {
    /// The name of the failed check, for logs.
    pub const fn describe(self) -> &'static str {
        match self {
            Self::OtherDevice => "other device",
            Self::DenyIdentity => "deny-list identity",
            Self::ForeignOwner => "foreign owner",
            Self::WritableByOthers => "writable by group or others",
        }
    }
}

/// The checks of design 13.4, in order, on a directory found at a missing
/// name.
///
/// Same device as `parent`, not a deny-list identity (`denied`, the
/// caller's verdict on `dir.id`), owned by `owner`, not writable by group or
/// others.
pub const fn accepted_dir_check(
    parent: &DirInfo,
    dir: &DirInfo,
    owner: u32,
    denied: bool,
) -> Result<(), AcceptMismatch> {
    if dir.id.dev != parent.id.dev {
        Err(AcceptMismatch::OtherDevice)
    } else if denied {
        Err(AcceptMismatch::DenyIdentity)
    } else if dir.uid != owner {
        Err(AcceptMismatch::ForeignOwner)
    } else if dir.mode & 0o022 != 0 {
        Err(AcceptMismatch::WritableByOthers)
    } else {
        Ok(())
    }
}

/// Identity and facts of one directory, from `fstat` of its descriptor and
/// the mount check when it was opened. Holds no descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirInfo {
    /// Device and inode.
    pub id: FileId,
    /// Owner.
    pub uid: u32,
    /// Group.
    pub gid: u32,
    /// `st_mode` (file type bits included).
    pub mode: u32,
    /// Whether the file system's ownership claims are believed.
    pub mount_trusted: bool,
    /// [`dir_trusted`] for the effective uid of the walk.
    pub trusted: bool,
}

/// An open directory with the facts the walk decided on.
#[derive(Debug)]
pub struct Dir {
    file: File,
    info: DirInfo,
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
            info: DirInfo {
                id: FileId::of(&meta),
                uid,
                gid: meta.gid(),
                mode,
                mount_trusted,
                trusted: dir_trusted(uid, mode, mount_trusted, euid),
            },
            file,
        })
    }

    /// Identity and facts, without the descriptor.
    pub const fn info(&self) -> DirInfo {
        self.info
    }

    /// Device and inode.
    pub const fn id(&self) -> FileId {
        self.info.id
    }

    /// Owner.
    pub const fn uid(&self) -> u32 {
        self.info.uid
    }

    /// Group.
    pub const fn gid(&self) -> u32 {
        self.info.gid
    }

    /// `st_mode` (file type bits included).
    pub const fn mode(&self) -> u32 {
        self.info.mode
    }

    /// Whether the file system's ownership claims are believed.
    pub const fn mount_trusted(&self) -> bool {
        self.info.mount_trusted
    }

    /// [`dir_trusted`] for the effective uid of the walk.
    pub const fn trusted(&self) -> bool {
        self.info.trusted
    }

    /// A second descriptor for the same directory, with the same facts.
    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            file: self.file.try_clone()?,
            info: self.info,
        })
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
    /// Identity and facts of every directory the walk ended up on, `/`
    /// first; the last one is `deepest`. Never empty.
    pub chain: Vec<DirInfo>,
    /// The deepest existing directory: the only descriptor the walk returns.
    pub deepest: Dir,
    /// Physical path of `deepest` (links resolved).
    pub physical: PathBuf,
    /// Components below `deepest` that do not exist, outermost first.
    pub missing: Vec<OsString>,
}

/// Why a [`walk`] stopped.
#[derive(Debug)]
#[non_exhaustive]
pub enum WalkError {
    /// A symbolic link in a directory that is not trusted, or a dangling
    /// link. `at` is the physical path of the link; `link` holds its owner
    /// and content when they could be read consistently.
    Symlink {
        at: PathBuf,
        reason: SymlinkReason,
        link: Option<LinkInfo>,
    },
    /// A component that must be a directory is something else.
    NotADirectory { at: PathBuf },
    /// More than [`MAX_LINKS`] links, or a loop.
    TooManyLinks { at: PathBuf },
    /// A component changed between its inspection and its open, or the
    /// directory holding a link was moved before a `..` in its target was
    /// taken (`at` is then the recorded parent).
    Changed { at: PathBuf },
    /// Any other error.
    Io { at: PathBuf, source: io::Error },
}

impl WalkError {
    /// The path the error is about.
    pub fn at(&self) -> &Path {
        match self {
            Self::Symlink { at, .. }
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
            Self::Symlink { at, reason, .. } => {
                write!(
                    f,
                    "symbolic link not followed ({}): {}",
                    reason.describe(),
                    at.display()
                )
            }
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

/// A symbolic link the walk followed: its physical path and its facts.
struct LinkRef {
    at: PathBuf,
    info: Option<LinkInfo>,
}

/// One component still to walk.
enum Step {
    /// A name. `link` is the symbolic link whose target produced it, `None`
    /// for a component of the input.
    Name { name: OsString, link: Option<Rc<LinkRef>> },
    /// `..` from the target of `link`.
    Up { link: Rc<LinkRef> },
}

impl Step {
    const fn link(&self) -> Option<&Rc<LinkRef>> {
        match self {
            Self::Name { link, .. } => link.as_ref(),
            Self::Up { link } => Some(link),
        }
    }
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

fn dangling(link: &LinkRef) -> WalkError {
    WalkError::Symlink {
        at: link.at.clone(),
        reason: SymlinkReason::Dangling,
        link: link.info.clone(),
    }
}

/// Lexical resolution of a link for display (design 13.5): the physical
/// names of the directory holding it, the target applied (`.` dropped, `..`
/// popped, never above `/`), then the remaining steps of the walk; `None`
/// when a remaining step came from another link.
fn lexical_resolution<'a>(
    dir_names: &[OsString],
    target: &Path,
    rest: impl IntoIterator<Item = &'a Step>,
) -> Option<PathBuf> {
    let mut parts: Vec<OsString> = if target.is_absolute() {
        Vec::new()
    } else {
        dir_names.to_vec()
    };
    for c in target.components() {
        match c {
            Component::Normal(n) => parts.push(n.to_os_string()),
            Component::ParentDir => {
                parts.pop();
            }
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    for step in rest {
        match step {
            Step::Name { name, link: None } => parts.push(name.clone()),
            Step::Name { link: Some(_), .. } | Step::Up { .. } => return None,
        }
    }
    Some(physical_of(&parts))
}

/// Read the link `name` in `dir`, whose `statat` was `first`: its content,
/// and its owner when a second `statat` shows the same identity and owner.
fn read_link(dir: &Dir, name: &OsStr, first: &Stat) -> io::Result<(PathBuf, Option<u32>)> {
    let target = rustix::fs::readlinkat(dir, name, Vec::new())?;
    let target = PathBuf::from(OsStr::from_bytes(target.as_bytes()));
    let consistent = matches!(
        rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW),
        Ok(second) if same_file(&second, first) && second.st_uid == first.st_uid
    );
    Ok((target, consistent.then_some(first.st_uid)))
}

/// [`LinkInfo`] for a link that is refused, when it can be read
/// consistently.
fn refused_link_info(
    dir: &Dir,
    name: &OsStr,
    first: &Stat,
    dir_names: &[OsString],
    rest: &VecDeque<Step>,
) -> Option<LinkInfo> {
    match read_link(dir, name, first) {
        Ok((target, Some(owner))) => Some(LinkInfo {
            owner,
            resolved: lexical_resolution(dir_names, &target, rest),
            target,
        }),
        Ok((_, None)) | Err(_) => None,
    }
}

/// Open `/`. This is the only path-based open in the crate.
fn open_root(euid: u32) -> Result<Dir, WalkError> {
    let root = Path::new("/");
    let fd = rustix::fs::openat(
        CWD,
        "/",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| io_at(root, e.into()))?;
    Dir::from_file(File::from(fd), euid).map_err(|e| io_at(root, e))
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

    // Held for the whole walk, for absolute link targets.
    let root = open_root(euid)?;
    // Facts of every level, `/` first; the descriptor only of the current
    // one (`None`: the current directory is `root`).
    let mut chain = vec![root.info()];
    let mut cur: Option<Dir> = None;
    // Physical names of `chain[1..]`.
    let mut names: Vec<OsString> = Vec::new();
    let mut links = 0usize;
    let mut step_no = 0usize;
    let mut missing = Vec::new();

    while let Some(step) = pending.pop_front() {
        let (name, link) = match step {
            Step::Up { .. } => {
                if chain.len() > 1 {
                    let up = reopen_parent(cur.as_ref().unwrap_or(&root), &chain, &names, euid)?;
                    chain.pop();
                    names.pop();
                    if let Some(last) = chain.last_mut() {
                        *last = up.info();
                    }
                    cur = Some(up);
                }
                continue;
            }
            Step::Name { name, link } => (name, link),
        };
        let at = physical_of(&names).join(&name);
        let this_step = step_no;
        hook(Hook::BeforeComponent(this_step)).map_err(|e| io_at(&at, e))?;
        step_no += 1;
        let dir = cur.as_ref().unwrap_or(&root);

        let stat = match rustix::fs::statat(dir, name.as_os_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(Errno::NOENT) => {
                if let Some(link) = link {
                    return Err(dangling(&link));
                }
                missing.push(name);
                for rest in pending {
                    match rest.link() {
                        // Unreachable by construction (link components are
                        // always in front of input components); refuse.
                        Some(link) => return Err(dangling(link)),
                        None => {
                            if let Step::Name { name, .. } = rest {
                                missing.push(name);
                            }
                        }
                    }
                }
                break;
            }
            Err(e) => return Err(io_at(&at, e.into())),
        };

        match FileType::from_raw_mode(stat.st_mode) {
            FileType::Symlink => {
                let info = dir.info();
                if let Some(reason) = untrusted_reason(info.uid, info.mode, info.mount_trusted, euid) {
                    let link = refused_link_info(dir, &name, &stat, &names, &pending);
                    return Err(WalkError::Symlink { at, reason, link });
                }
                links += 1;
                if links > MAX_LINKS {
                    return Err(WalkError::TooManyLinks { at });
                }
                let (target, owner) = read_link(dir, &name, &stat).map_err(|e| io_at(&at, e))?;
                let link = Rc::new(LinkRef {
                    info: owner.map(|owner| LinkInfo {
                        owner,
                        resolved: lexical_resolution(&names, &target, &pending),
                        target: target.clone(),
                    }),
                    at,
                });
                if target.as_os_str().is_empty() {
                    return Err(dangling(&link));
                }
                let mut steps = Vec::new();
                for c in target.components() {
                    match c {
                        Component::Normal(n) => steps.push(Step::Name {
                            name: n.to_os_string(),
                            link: Some(Rc::clone(&link)),
                        }),
                        Component::ParentDir => steps.push(Step::Up { link: Rc::clone(&link) }),
                        Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
                    }
                }
                if target.is_absolute() {
                    chain.truncate(1);
                    names.clear();
                    cur = None;
                }
                for s in steps.into_iter().rev() {
                    pending.push_front(s);
                }
            }
            FileType::Directory => {
                hook(Hook::BeforeOpen(this_step)).map_err(|e| io_at(&at, e))?;
                let opened = open_dir_nofollow(dir, &name, euid).map_err(|e| match e {
                    OpenError::Changed => WalkError::Changed { at: at.clone() },
                    OpenError::Io(source) => WalkError::Io { at: at.clone(), source },
                })?;
                chain.push(opened.info());
                names.push(name);
                // The previous current directory is closed here.
                cur = Some(opened);
            }
            _ => return Err(WalkError::NotADirectory { at }),
        }
    }

    Ok(Walked {
        chain,
        deepest: cur.unwrap_or(root),
        physical: physical_of(&names),
        missing,
    })
}

/// `..` from `cur`, the last level of `chain`: reopened relative to `cur`
/// and accepted only when it is the recorded parent (design 13.3 item 2).
fn reopen_parent(cur: &Dir, chain: &[DirInfo], names: &[OsString], euid: u32) -> Result<Dir, WalkError> {
    let level = chain.len().saturating_sub(1);
    let parent_at = physical_of(names.get(..level.saturating_sub(1)).unwrap_or_default());
    let expected = chain
        .get(level.saturating_sub(1))
        .map(|d| d.id)
        .ok_or_else(|| io_at(&parent_at, io::Error::other("walk lost its directory chain")))?;
    hook(Hook::BeforeDotDot(level)).map_err(|e| io_at(&parent_at, e))?;
    let up = open_dir_nofollow(cur, OsStr::new(".."), euid).map_err(|e| match e {
        OpenError::Changed => WalkError::Changed { at: parent_at.clone() },
        OpenError::Io(source) => WalkError::Io {
            at: parent_at.clone(),
            source,
        },
    })?;
    if up.id() == expected {
        Ok(up)
    } else {
        tracing::warn!(
            path = %parent_at.display(),
            "walk: the directory holding a symbolic link was moved; '..' in its target refused"
        );
        Err(WalkError::Changed { at: parent_at })
    }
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
/// directory ([`made_dir_ok`]); then give it mode `0700` if a umask removed
/// owner bits.
///
/// A failed check is [`OpenError::Changed`]: another real directory was put
/// at the name in between, and the caller must neither change it nor remove
/// it. A directory that cannot be listed or whose mode cannot be set (an
/// `O_PATH` descriptor on Linux) cannot be proven ours and fails the same
/// way (design 13.6 item 2).
pub fn open_made_dir(parent: &Dir, name: &OsStr, euid: u32) -> Result<Dir, OpenError> {
    verify_made_dir(parent, name, euid).map_err(|e| match e {
        MadeDirError::Changed | MadeDirError::ForeignOwner => OpenError::Changed,
        MadeDirError::Io(e) => OpenError::Io(e),
    })
}

/// Why [`verify_made_dir`] did not accept a directory.
enum MadeDirError {
    /// Not the directory this process created.
    Changed,
    /// Empty and without group or other bits, as created, but owned by
    /// another uid: for root, possibly a file system that did not apply its
    /// ownership ([`ownership_not_applied`]).
    ForeignOwner,
    /// Any other error.
    Io(io::Error),
}

/// [`open_made_dir`], telling a foreign owner on an otherwise unchanged
/// directory apart (design 13.7 row 6).
fn verify_made_dir(parent: &Dir, name: &OsStr, euid: u32) -> Result<Dir, MadeDirError> {
    let dir = open_dir_nofollow(parent, name, euid).map_err(|e| match e {
        OpenError::Changed => MadeDirError::Changed,
        OpenError::Io(e) => MadeDirError::Io(e),
    })?;
    let empty = dir_is_empty(&dir).unwrap_or(false);
    if !made_dir_ok(dir.uid(), dir.mode(), euid, empty) {
        // The network check is the caller's: it needs the parent.
        return Err(if ownership_not_applied(euid, dir.uid(), dir.mode(), empty, true) {
            MadeDirError::ForeignOwner
        } else {
            MadeDirError::Changed
        });
    }
    if dir.mode() & 0o777 == 0o700 {
        return Ok(dir);
    }
    if rustix::fs::fchmod(&dir, Mode::RWXU).is_err() {
        return Err(MadeDirError::Changed);
    }
    Dir::from_file(dir.file, euid).map_err(MadeDirError::Io)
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

/// What [`create_missing_dirs`] needs to know besides the names.
pub struct CreatePolicy<'a> {
    euid: u32,
    owner: u32,
    chown: Option<(u32, u32)>,
    denies_identity: &'a dyn Fn(FileId) -> bool,
}

impl<'a> CreatePolicy<'a> {
    /// Directories are created by `euid` and stay owned by it.
    /// `denies_identity` says whether a directory identity is a location the
    /// caller refuses (its deny list).
    pub const fn new(euid: u32, denies_identity: &'a dyn Fn(FileId) -> bool) -> Self {
        Self {
            euid,
            owner: euid,
            chown: None,
            denies_identity,
        }
    }

    /// Give every directory this call creates the owner `uid` and group
    /// `gid` (`fchown` on its descriptor after it was verified), and accept
    /// a directory found at a missing name only when it is owned by `uid`
    /// (design 13.4 check 3 with the planned owner; 4.2).
    #[must_use]
    pub const fn with_owner(mut self, uid: u32, gid: u32) -> Self {
        self.owner = uid;
        self.chown = Some((uid, gid));
        self
    }

    /// The owner a directory this call creates ends up with, which is also
    /// the owner a directory found at a missing name must have.
    pub const fn owner(&self) -> u32 {
        self.owner
    }
}

/// One directory level below the deepest existing directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Level {
    /// Name in its parent.
    pub name: OsString,
    /// Identity of the directory.
    pub id: FileId,
    /// Physical path.
    pub physical: PathBuf,
    /// Created and verified by this call; `false` for a directory found at
    /// the name and accepted (design 13.4), which is never removed.
    pub ours: bool,
}

/// The result of [`create_missing_dirs`]: the final directory and the levels
/// below the deepest existing directory, outermost first.
#[derive(Debug)]
pub struct Created {
    dir: Dir,
    physical: PathBuf,
    base_id: FileId,
    base_physical: PathBuf,
    levels: Vec<Level>,
    euid: u32,
}

/// Why [`create_missing_dirs`] stopped. What it created before is already
/// removed (or logged when it could not be).
#[derive(Debug)]
#[non_exhaustive]
pub enum CreateError {
    /// The directory at `at` is not the one this call created or would have
    /// created: replaced, a link, or a directory found at the name that does
    /// not pass the checks of design 13.4. It is left as it is.
    Changed { at: PathBuf },
    /// Running as root, the file system did not apply the owner this call
    /// asked for: a directory it created is owned by another uid on a
    /// network file system (left in place, it cannot be proven ours), or
    /// `fchown` of a created directory failed with `EPERM` or `EINVAL`
    /// (removed again). `at` is that directory (design 13.7 row 6).
    OwnershipNotApplied { at: PathBuf },
    /// Any other error.
    Io { at: PathBuf, source: io::Error },
}

impl fmt::Display for CreateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Changed { at } => write!(f, "directory changed while it was being created: {}", at.display()),
            Self::OwnershipNotApplied { at } => write!(
                f,
                "the file system did not apply the requested owner to a created directory: {}",
                at.display()
            ),
            Self::Io { at, source } => write!(f, "{}: {source}", at.display()),
        }
    }
}

impl std::error::Error for CreateError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Changed { .. } | Self::OwnershipNotApplied { .. } => None,
        }
    }
}

/// Whether an error from `fchown` or `fchmod` means the file system refused
/// to apply the owner or mode (`EPERM`, `EINVAL`: NFS `root_squash`, FAT,
/// some SMB servers; design 4.2, 13.7 row 6).
pub fn ownership_refused(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error().map(Errno::from_raw_os_error),
        Some(Errno::PERM | Errno::INVAL)
    )
}

/// Create the `missing` directories below `deepest` (physical path
/// `physical`), one level at a time, holding only the current directory
/// (design 13.3 item 4).
///
/// For each name: `mkdirat` mode `0700`; a directory this call created is
/// verified with [`open_made_dir`] and, when the policy names an owner
/// ([`CreatePolicy::with_owner`]), given that owner and group with `fchown`
/// on its descriptor; a directory found at the name (`EEXIST`) is opened
/// without following a link and accepted only when it passes
/// [`accepted_dir_check`] with the policy's owner and deny predicate, and is
/// never recorded as ours nor changed. On any failure the levels created so
/// far are removed ([`Created::cleanup`]) before the error is returned.
pub fn create_missing_dirs(
    deepest: Dir,
    physical: &Path,
    missing: &[OsString],
    policy: &CreatePolicy<'_>,
) -> Result<Created, CreateError> {
    let mut created = Created {
        base_id: deepest.id(),
        dir: deepest,
        physical: physical.to_path_buf(),
        base_physical: physical.to_path_buf(),
        levels: Vec::new(),
        euid: policy.euid,
    };
    for (i, name) in missing.iter().enumerate() {
        let at = created.physical.join(name);
        match create_level(&created.dir, name, i, &at, policy) {
            Ok((dir, ours)) => {
                created.levels.push(Level {
                    name: name.clone(),
                    id: dir.id(),
                    physical: at.clone(),
                    ours,
                });
                created.dir = dir;
                created.physical = at;
            }
            Err(e) => {
                created.cleanup(None);
                return Err(e);
            }
        }
        if let (Some((uid, gid)), Some(Level { ours: true, .. })) = (policy.chown, created.levels.last())
            && let Err(e) = give_owner(&mut created.dir, uid, gid, policy.euid)
        {
            {
                let at = created.physical.clone();
                created.cleanup(None);
                return Err(if ownership_refused(&e) {
                    tracing::warn!(path = ?at, error = %e, "created directory: the file system refused the owner");
                    CreateError::OwnershipNotApplied { at }
                } else {
                    CreateError::Io { at, source: e }
                });
            }
        }
    }
    Ok(created)
}

/// `fchown` of a directory this call created and verified, then its facts
/// taken again from `fstat`.
fn give_owner(dir: &mut Dir, uid: u32, gid: u32, euid: u32) -> io::Result<()> {
    rustix::fs::fchown(
        &*dir,
        Some(rustix::fs::Uid::from_raw(uid)),
        Some(rustix::fs::Gid::from_raw(gid)),
    )?;
    let file = dir.file.try_clone()?;
    *dir = Dir::from_file(file, euid)?;
    Ok(())
}

fn create_level(
    parent: &Dir,
    name: &OsStr,
    index: usize,
    at: &Path,
    policy: &CreatePolicy<'_>,
) -> Result<(Dir, bool), CreateError> {
    let io = |source| CreateError::Io {
        at: at.to_path_buf(),
        source,
    };
    let changed = |why: &str| {
        tracing::warn!(path = %at.display(), check = why, "directory at a missing name refused");
        CreateError::Changed { at: at.to_path_buf() }
    };
    hook(Hook::BeforeMkdir(index)).map_err(io)?;
    let made = make_dir(parent, name).map_err(io)?;
    hook(Hook::AfterMkdir(index)).map_err(io)?;
    if made {
        return match verify_made_dir(parent, name, policy.euid) {
            Ok(dir) => Ok((dir, true)),
            Err(MadeDirError::ForeignOwner) if fd_on_network_fs(parent) => {
                tracing::warn!(
                    path = ?at,
                    "created directory is owned by another user on a network file system (root_squash?); left in place"
                );
                Err(CreateError::OwnershipNotApplied { at: at.to_path_buf() })
            }
            Err(MadeDirError::Changed | MadeDirError::ForeignOwner) => {
                Err(changed("replaced between mkdirat and open"))
            }
            Err(MadeDirError::Io(e)) => Err(io(e)),
        };
    }
    let dir = match open_existing_dir(parent, name, policy.euid) {
        Ok(dir) => dir,
        Err(OpenError::Changed) => return Err(changed("not a directory")),
        Err(OpenError::Io(e)) => return Err(io(e)),
    };
    let denied = (policy.denies_identity)(dir.id());
    match accepted_dir_check(&parent.info(), &dir.info(), policy.owner, denied) {
        Ok(()) => Ok((dir, false)),
        Err(mismatch) => Err(changed(mismatch.describe())),
    }
}

impl Created {
    /// The final directory (the deepest existing one when nothing was
    /// missing).
    pub const fn dir(&self) -> &Dir {
        &self.dir
    }

    /// Physical path of [`Self::dir`].
    pub fn physical(&self) -> &Path {
        &self.physical
    }

    /// The levels below the deepest existing directory, outermost first.
    pub fn levels(&self) -> &[Level] {
        &self.levels
    }

    /// Keep everything that was created and take the final directory.
    pub fn into_dir(self) -> Dir {
        self.dir
    }

    /// Undo after a failure (design 13.3 item 5): remove `file` (its name in
    /// the final directory and the open file) while the name still refers
    /// to it, then each level innermost first. The parent of each level is
    /// reached by reopening `..` and accepted only when its identity is the
    /// recorded parent; a directory is removed only when it is ours, still
    /// the held directory and empty. When a parent's identity differs, the
    /// cleanup stops. Everything not removed is logged at `warn`.
    pub fn cleanup(self, file: Option<(&OsStr, &File)>) {
        if let Err(e) = hook(Hook::BeforeCleanup) {
            tracing::debug!(error = %e, "cleanup hook failed");
        }
        let Self {
            dir,
            physical,
            base_id,
            base_physical,
            levels,
            euid,
        } = self;
        if let Some((name, file)) = file {
            let shown = physical.join(name);
            match unlink_if_same(&dir, name, file) {
                Ok(true) => {}
                Ok(false) => {
                    tracing::warn!(path = %shown.display(), "cleanup: entry is no longer the created file; left in place");
                }
                Err(e) => tracing::warn!(path = %shown.display(), error = %e, "cleanup: failed to remove created file"),
            }
        }
        let mut child = dir;
        for (n, level) in levels.iter().enumerate().rev() {
            let (parent_id, parent_path) = n
                .checked_sub(1)
                .and_then(|p| levels.get(p))
                .map_or((base_id, base_physical.as_path()), |p| (p.id, p.physical.as_path()));
            if let Err(e) = hook(Hook::CleanupBeforeAscend(n)) {
                tracing::debug!(error = %e, "cleanup hook failed");
            }
            let parent = match open_dir_nofollow(&child, OsStr::new(".."), euid) {
                Ok(parent) if parent.id() == parent_id => parent,
                Ok(_) | Err(OpenError::Changed) => {
                    tracing::warn!(
                        path = %parent_path.display(),
                        "cleanup: parent directory is no longer the one walked; stopping"
                    );
                    log_left(levels.get(..=n).unwrap_or_default());
                    return;
                }
                Err(OpenError::Io(e)) => {
                    tracing::warn!(path = %parent_path.display(), error = %e, "cleanup: failed to reopen parent directory; stopping");
                    log_left(levels.get(..=n).unwrap_or_default());
                    return;
                }
            };
            if level.ours {
                match remove_dir_if_same(&parent, &level.name, &child) {
                    Ok(true) => {}
                    Ok(false) => tracing::warn!(
                        path = %level.physical.display(),
                        "cleanup: created directory not empty or replaced; left in place"
                    ),
                    Err(e) => tracing::warn!(
                        path = %level.physical.display(),
                        error = %e,
                        "cleanup: failed to remove created directory"
                    ),
                }
            }
            child = parent;
        }
    }
}

fn log_left(levels: &[Level]) {
    for level in levels.iter().filter(|l| l.ours) {
        tracing::warn!(path = %level.physical.display(), "cleanup: created directory left in place");
    }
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
        Ok(stat) => Ok(kind_of(&stat)),
        Err(Errno::NOENT) => Ok(EntryKind::Missing),
        Err(e) => Err(e.into()),
    }
}

const fn kind_of(stat: &Stat) -> EntryKind {
    match FileType::from_raw_mode(stat.st_mode) {
        FileType::Symlink => EntryKind::Symlink,
        FileType::RegularFile => EntryKind::RegularFile,
        FileType::Directory => EntryKind::Directory,
        _ => EntryKind::Other,
    }
}

/// [`LinkInfo`] for the link `name` in `dir` (physical path `dir_path`),
/// when it can be read consistently; `resolved` is the target applied to
/// `dir_path`.
pub fn link_info_at(dir: &Dir, dir_path: &Path, name: &OsStr) -> Option<LinkInfo> {
    let first = rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW).ok()?;
    if kind_of(&first) != EntryKind::Symlink {
        return None;
    }
    let names: Vec<OsString> = dir_path
        .components()
        .filter_map(|c| match c {
            Component::Normal(n) => Some(n.to_os_string()),
            _ => None,
        })
        .collect();
    refused_link_info(dir, name, &first, &names, &VecDeque::new())
}

/// Create `name` in `dir` exclusively, mode `0600` (before the umask),
/// never following or reusing an existing entry. `AlreadyExists` when the
/// name is taken by anything, a symbolic link included.
pub fn create_file_exclusive(dir: &Dir, name: &OsStr) -> io::Result<File> {
    // O_EXCL with O_CREAT already refuses a symbolic link at the name (POSIX, Linux and macOS
    // open(2)), so O_NOFOLLOW is defence in depth that no test can observe; its guard is the O_EXCL
    // tests: create_file_exclusive_never_follows_or_reuses, restore_target_planted_after_resolve_is_refused,
    // restore_target_planted_as_file_after_resolve_is_refused (design 13.8).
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

/// Rename `from` to `to` in the same held directory only when `to` does not
/// exist (design 15.4a rung 2).
///
/// `renameat2(RENAME_NOREPLACE)` on Linux, `renameatx_np(RENAME_EXCL)` on
/// macOS. `AlreadyExists` when `to` is taken. Other Unix platforms get
/// `ENOSYS` without a system call; a kernel or file system without it gives
/// `EINVAL`, `ENOSYS` or `ENOTSUP`.
pub fn rename_within_noreplace(dir: &Dir, from: &OsStr, to: &OsStr) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        rustix::fs::renameat_with(dir, from, dir, to, rustix::fs::RenameFlags::NOREPLACE).map_err(io::Error::from)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    {
        let _ = (dir, from, to);
        Err(io::Error::from_raw_os_error(Errno::NOSYS.raw_os_error()))
    }
}

/// `linkat(dir, from, dir, to, 0)`: a second name `to` for the entry `from`,
/// both in the same held directory, without following a link at `from`.
/// `AlreadyExists` when `to` is taken by anything.
pub fn link_within(dir: &Dir, from: &OsStr, to: &OsStr) -> io::Result<()> {
    rustix::fs::linkat(dir, from, dir, to, AtFlags::empty()).map_err(io::Error::from)
}

/// `linkat(from_dir, from, to_dir, to, 0)` between two held directories.
///
/// A second name for the entry `from` in another directory of the same file
/// system, without following a link at `from` (B0 version store mirror).
/// `AlreadyExists` when `to` is taken by anything.
pub fn link_between(from_dir: &Dir, from: &OsStr, to_dir: &Dir, to: &OsStr) -> io::Result<()> {
    rustix::fs::linkat(from_dir, from, to_dir, to, AtFlags::empty()).map_err(io::Error::from)
}

/// `linkat(file, "", to_dir, to, AT_EMPTY_PATH)`: a name for the open file.
///
/// Links exactly the inode `file` holds, whatever its names are now (Linux;
/// needs `CAP_DAC_READ_SEARCH` for a file this process did not create).
/// `AlreadyExists` when `to` is taken by anything.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn link_open_file(file: &File, to_dir: &Dir, to: &OsStr) -> io::Result<()> {
    rustix::fs::linkat(file, "", to_dir, to, AtFlags::EMPTY_PATH).map_err(io::Error::from)
}

/// `renameat(from_dir, from, to_dir, to)` only when `to` does not exist.
///
/// Both directories are held and on the same file system (Linux and macOS;
/// `ENOSYS` elsewhere).
pub fn rename_between_noreplace(from_dir: &Dir, from: &OsStr, to_dir: &Dir, to: &OsStr) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    {
        rustix::fs::renameat_with(from_dir, from, to_dir, to, rustix::fs::RenameFlags::NOREPLACE)
            .map_err(io::Error::from)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    {
        let _ = (from_dir, from, to_dir, to);
        Err(io::Error::from_raw_os_error(Errno::NOSYS.raw_os_error()))
    }
}

/// Set the extended attribute `name` to `value` on an open file
/// (`fsetxattr`; design 4.2, `com.apple.quarantine` on restored files).
#[cfg(target_os = "macos")]
pub fn set_xattr(file: &File, name: &str, value: &[u8]) -> io::Result<()> {
    rustix::fs::fsetxattr(file, name, value, rustix::fs::XattrFlags::empty()).map_err(io::Error::from)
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

/// Durable sync of a directory (P010 C0 design 4.5).
///
/// On Apple targets `fcntl(F_FULLFSYNC)` on a descriptor opened relative to
/// `dir`, falling back to `fsync` when the file system refuses it
/// (`ENOTSUP`, `EINVAL`); elsewhere `fsync`.
///
/// Unlike callers of [`sync_dir`], which may only warn, a caller that later
/// deletes data treats an error as a failure.
pub fn sync_dir_durable(dir: &Dir) -> io::Result<()> {
    hook(Hook::BeforeDurableSync)?;
    let fd = rustix::fs::openat(
        dir,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    #[cfg(target_vendor = "apple")]
    match rustix::fs::fcntl_fullfsync(&fd) {
        Ok(()) => return Ok(()),
        Err(Errno::NOTSUP | Errno::INVAL) => {}
        Err(e) => return Err(e.into()),
    }
    rustix::fs::fsync(fd).map_err(io::Error::from)
}

/// Take an exclusive advisory lock (`flock(LOCK_EX)`) on the directory `dir`.
///
/// The lock is taken through a descriptor opened relative to `dir` and blocks
/// until it is granted. It is held until the returned file is dropped.
///
/// File systems without `flock` support report `ENOLCK`, `ENOTSUP`,
/// `EOPNOTSUPP` or `EBADF` (Linux NFS emulation refuses an exclusive lock on
/// a read-only descriptor); [`lock_unavailable`] classifies those.
pub fn lock_dir_exclusive(dir: &Dir) -> io::Result<File> {
    let fd = rustix::fs::openat(
        dir,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    rustix::fs::flock(&fd, rustix::fs::FlockOperation::LockExclusive)?;
    Ok(File::from(fd))
}

/// [`lock_dir_exclusive`] without waiting: an error of kind
/// [`io::ErrorKind::WouldBlock`] when another descriptor holds the lock.
pub fn try_lock_dir_exclusive(dir: &Dir) -> io::Result<File> {
    let fd = rustix::fs::openat(
        dir,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    rustix::fs::flock(&fd, rustix::fs::FlockOperation::NonBlockingLockExclusive)?;
    Ok(File::from(fd))
}

/// Whether an error of [`lock_dir_exclusive`] means that the file system
/// offers no usable lock (as opposed to any other failure).
pub fn lock_unavailable(err: &io::Error) -> bool {
    err.raw_os_error().is_some_and(|raw| {
        [Errno::NOLCK, Errno::NOTSUP, Errno::OPNOTSUPP, Errno::BADF]
            .iter()
            .any(|e| e.raw_os_error() == raw)
    })
}

/// Number of links of an open file.
pub fn link_count(file: &File) -> io::Result<u64> {
    file.metadata().map(|m| m.nlink())
}

/// [`FileStamp`] of a `statat` or `fstat` result, converted field by field
/// exactly as `std`'s `MetadataExt` converts the same `struct stat` on this
/// platform, so that a stamp taken through `std` equals one taken here (test
/// `stamp_from_statat_equals_stamp_from_metadata`). On macOS `st_dev` is a
/// signed 32-bit value that `std` widens with `as u64`; the same cast is used.
#[allow(
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::cast_lossless,
    clippy::unnecessary_cast
)] // the integer types of `struct stat` differ by platform; these are std's casts
pub(crate) const fn stamp_of_stat(st: &Stat) -> FileStamp {
    FileStamp {
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        size: st.st_size as u64,
        ctime_sec: st.st_ctime as i64,
        ctime_nsec: st.st_ctime_nsec as i64,
    }
}

#[allow(clippy::cast_lossless, clippy::unnecessary_cast)] // `st_nlink` is u16, u32 or u64 by platform
const fn nlink_of(st: &Stat) -> u64 {
    st.st_nlink as u64
}

#[allow(clippy::cast_lossless, clippy::unnecessary_cast)] // `st_mode` is u16 on macOS, u32 on Linux
const fn mode_of(st: &Stat) -> u32 {
    st.st_mode as u32
}

/// What `statat(dir, name, AT_SYMLINK_NOFOLLOW)` reports about an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryFacts {
    /// The entry's type (a link is not followed).
    pub kind: EntryKind,
    /// Device, inode, size and change time of the entry itself.
    pub stamp: FileStamp,
    /// Number of names of the entry.
    pub nlink: u64,
    /// Owner of the entry itself.
    pub uid: u32,
    /// Group of the entry itself.
    pub gid: u32,
    /// `st_mode` of the entry itself (file type bits included).
    pub mode: u32,
}

/// `statat(dir, name, AT_SYMLINK_NOFOLLOW)`: `None` when the name does not
/// exist.
pub fn entry_facts(dir: &Dir, name: &OsStr) -> io::Result<Option<EntryFacts>> {
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(EntryFacts {
            kind: kind_of(&stat),
            stamp: stamp_of_stat(&stat),
            nlink: nlink_of(&stat),
            uid: stat.st_uid,
            gid: stat.st_gid,
            mode: mode_of(&stat),
        })),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Why [`open_file_nofollow`] returned no descriptor.
#[derive(Debug)]
pub enum OpenFileError {
    /// The name is a symbolic link; it was not followed.
    Symlink,
    /// The name does not exist.
    Missing,
    /// Any other error.
    Io(io::Error),
}

impl fmt::Display for OpenFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Symlink => f.write_str("symbolic link not followed"),
            Self::Missing => f.write_str("not found"),
            Self::Io(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for OpenFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Symlink | Self::Missing => None,
        }
    }
}

/// Open the entry `name` in `dir` for reading with `O_NOFOLLOW | O_NONBLOCK |
/// O_NOCTTY` (design 2.3 "open source", 2.7).
///
/// A symbolic link at the name is never followed. `O_NONBLOCK` makes the open
/// of a FIFO return at once instead of waiting for a writer, so a FIFO put at
/// the name cannot hang the caller. The entry can be of any type: the caller
/// checks the type on the returned descriptor (`file.metadata()`), never with
/// a lookup before the open.
pub fn open_file_nofollow(dir: &Dir, name: &OsStr) -> Result<File, OpenFileError> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    match rustix::fs::openat(dir, name, flags, Mode::empty()) {
        Ok(fd) => Ok(File::from(fd)),
        Err(Errno::LOOP) => Err(OpenFileError::Symlink),
        Err(Errno::NOENT) => Err(OpenFileError::Missing),
        Err(e) => Err(OpenFileError::Io(e.into())),
    }
}

/// Open the entry `name` in `dir` for appending with `O_WRONLY | O_APPEND |
/// O_NOFOLLOW | O_NONBLOCK | O_NOCTTY`.
///
/// A symbolic link at the name is never followed; a FIFO without a reader
/// fails at once instead of blocking. The caller checks the type, the link
/// count and the owner on the returned descriptor before writing.
pub fn open_append_nofollow(dir: &Dir, name: &OsStr) -> Result<File, OpenFileError> {
    let flags =
        OFlags::WRONLY | OFlags::APPEND | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC;
    match rustix::fs::openat(dir, name, flags, Mode::empty()) {
        Ok(fd) => Ok(File::from(fd)),
        Err(Errno::LOOP) => Err(OpenFileError::Symlink),
        Err(Errno::NOENT) => Err(OpenFileError::Missing),
        Err(e) => Err(OpenFileError::Io(e.into())),
    }
}

/// `unlinkat(dir, name)` for a name that is not a directory.
///
/// The caller decides beforehand, relative to the same `dir`, that the entry
/// is the one to remove (for example with [`entry_facts`] against a held
/// descriptor); a swap in between can only remove a name in `dir`, never
/// another file's data.
pub fn unlink_file(dir: &Dir, name: &OsStr) -> io::Result<()> {
    rustix::fs::unlinkat(dir, name, AtFlags::empty()).map_err(io::Error::from)
}

/// Free and total space of the file system holding a directory, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreeSpace {
    /// Bytes available to unprivileged users (`f_bavail * f_frsize`).
    pub available: u64,
    /// Size of the file system (`f_blocks * f_frsize`).
    pub total: u64,
}

/// `fstatvfs` of `dir`, as [`FreeSpace`].
pub fn free_space(dir: &Dir) -> io::Result<FreeSpace> {
    let vfs = rustix::fs::fstatvfs(dir)?;
    Ok(FreeSpace {
        available: vfs.f_bavail.saturating_mul(vfs.f_frsize),
        total: vfs.f_blocks.saturating_mul(vfs.f_frsize),
    })
}

/// The names in a directory, read through its descriptor (`.` and `..`
/// left out).
pub fn list_names(dir: &Dir) -> io::Result<Vec<OsString>> {
    list_names_limited(dir, usize::MAX).map(|(names, _)| names)
}

/// At most `max` names of a directory, and whether it holds more.
///
/// The names are read in directory order through its descriptor (`.` and
/// `..` left out). Reading stops at the first name past `max`, so a
/// directory with any number of entries costs at most `max + 1` entries of
/// time and `max` names of memory.
pub fn list_names_limited(dir: &Dir, max: usize) -> io::Result<(Vec<OsString>, bool)> {
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(dir)? {
        let entry = entry?;
        let n = entry.file_name().to_bytes();
        if n == b"." || n == b".." {
            continue;
        }
        if names.len() >= max {
            return Ok((names, true));
        }
        names.push(OsStr::from_bytes(n).to_os_string());
    }
    Ok((names, false))
}

/// The effective uid of this process.
pub fn effective_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

#[cfg(test)]
#[path = "fsat_tests.rs"]
mod tests;
