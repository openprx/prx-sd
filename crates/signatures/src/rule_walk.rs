//! Walk of a YARA rule root for the loader and the summary fingerprint
//! (P008 batch 2 design 4.4, 5.2, 6.3).
//!
//! On Unix the walk is descriptor-relative (`prx_sd_safefs::fsat`): the root
//! is opened without following a link at its last component, every
//! directory is opened with `O_NOFOLLOW` relative to its parent, a directory
//! that is not trusted for the effective user (owner root or the effective
//! user, not writable by group or others, on a mount whose ownership is
//! believed) is skipped with everything below it, and a rule file is opened
//! relative to the directory that was checked, so there is no gap between
//! the trust check and the read. Symbolic links are never followed.
//! Elsewhere the walk uses `symlink_metadata` and does not check trust (the
//! caller decides trust of the data directory, design 4.4 "Windows").
//!
//! Entries are visited depth-first with the names of each directory sorted,
//! which is the order of their relative paths (`Path` compares component by
//! component).

use std::ffi::OsStr;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

/// Extensions of rule files (compared exactly).
const RULE_EXTENSIONS: &[&str] = &["yar", "yara", "rule"];

/// Deepest directory level below a root that is walked; deeper directories
/// are skipped with a warning.
const MAX_DEPTH: usize = 64;

/// Largest rule file read from disk (P008 batch 2b audit F3).
///
/// The largest file of the downloaded set is about 2.7 MB
/// (`yara-rules/peid.yar`, measured 2026-12-07); a larger file is not read
/// and counts as failed.
pub const MAX_RULE_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Why a rule file found by the walk was not read (P008 batch 2b audit F3,
/// F4). It reaches the caller inside the [`io::Error`] of
/// [`RuleFile::read`]; [`refusal`] takes it out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuleFileRefusal {
    /// Larger than [`MAX_RULE_FILE_BYTES`].
    TooLarge {
        /// Size seen, in bytes.
        size: u64,
    },
    /// Writable by group or others.
    WritableByOthers {
        /// Permission bits.
        mode: u32,
    },
    /// Owned by neither root nor the owner of its directory.
    ForeignOwner {
        /// Owner of the file.
        uid: u32,
    },
}

impl std::fmt::Display for RuleFileRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge { size } => write!(
                f,
                "not loaded: {size} bytes, larger than the {} MiB limit for a rule file",
                MAX_RULE_FILE_BYTES / (1024 * 1024)
            ),
            Self::WritableByOthers { mode } => {
                let who = match (mode & 0o020 != 0, mode & 0o002 != 0) {
                    (true, true) => "group- and world-writable",
                    (true, false) => "group-writable",
                    (false, _) => "world-writable",
                };
                write!(f, "not loaded: {who} (mode {:04o})", mode & 0o7777)
            }
            Self::ForeignOwner { uid } => write!(
                f,
                "not loaded: owned by uid {uid}, which is neither root nor the owner of its directory; replace it \
                 with a copy owned by the directory's owner"
            ),
        }
    }
}

impl RuleFileRefusal {
    /// The command that removes the cause, for the file at `path`: `chmod`
    /// for a file another user can write; `None` for the other causes. The
    /// path has control and bidirectional characters replaced and is quoted
    /// for a POSIX shell when it needs to be.
    pub fn remedy(&self, path: &Path) -> Option<String> {
        let Self::WritableByOthers { mode } = self else {
            return None;
        };
        let bits = match (mode & 0o020 != 0, mode & 0o002 != 0) {
            (true, true) => "go-w",
            (true, false) => "g-w",
            (false, _) => "o-w",
        };
        let shown = crate::summary::display_text(&path.to_string_lossy());
        Some(format!("chmod {bits} {}", shell_word(&shown)))
    }
}

/// `word` as one word for a POSIX shell: unchanged when it has only
/// characters that need no quoting, otherwise in single quotes.
fn shell_word(word: &str) -> String {
    let plain = !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | ',' | ':' | '@' | '%'));
    if plain {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

impl std::error::Error for RuleFileRefusal {}

/// The refusal inside an error of [`RuleFile::read`]; `None` for an I/O
/// error.
pub fn refusal(err: &io::Error) -> Option<&RuleFileRefusal> {
    err.get_ref().and_then(|inner| inner.downcast_ref())
}

/// Why a rule file with owner `uid` and mode `mode`, in a directory owned
/// by `dir_uid`, may not be read (P008 batch 2b audit F4); `None` when it
/// may.
///
/// The rule of a trusted directory, applied to the file itself: owned by
/// root or by the directory's owner, and not writable by group or others.
pub const fn file_refusal(uid: u32, mode: u32, dir_uid: u32) -> Option<RuleFileRefusal> {
    if mode & 0o022 != 0 {
        Some(RuleFileRefusal::WritableByOthers { mode })
    } else if uid != 0 && uid != dir_uid {
        Some(RuleFileRefusal::ForeignOwner { uid })
    } else {
        None
    }
}

/// Identity of a file: device, inode, size, modification and change time in
/// nanoseconds, from the descriptor that was read (design 4.3 R1 (a)).
///
/// On platforms without inodes (`dev` and `ino` are 0) the change time is
/// the last write time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct FileIdentity {
    pub dev: u64,
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
}

/// Seconds and nanoseconds as nanoseconds, saturating.
const fn nanos(secs: i64, nsec: i64) -> i64 {
    secs.saturating_mul(1_000_000_000).saturating_add(nsec)
}

impl FileIdentity {
    /// Whether the identity names the file (device and inode); off Unix
    /// [`FileIdentity::of`] has neither, and the identity is only size and
    /// times, which the owner can forge (P008 batch 2 design 15.2).
    pub const fn has_file_id(&self) -> bool {
        self.dev != 0 || self.ino != 0
    }

    /// The identity in `metadata`.
    #[cfg(unix)]
    pub fn of(metadata: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt as _;
        Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
            size: metadata.size(),
            mtime_ns: nanos(metadata.mtime(), metadata.mtime_nsec()),
            ctime_ns: nanos(metadata.ctime(), metadata.ctime_nsec()),
        }
    }

    /// The identity in `metadata`.
    #[cfg(not(unix))]
    pub fn of(metadata: &std::fs::Metadata) -> Self {
        let since_epoch = |t: io::Result<std::time::SystemTime>| {
            t.ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| {
                    nanos(
                        i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
                        i64::from(d.subsec_nanos()),
                    )
                })
        };
        let mtime_ns = since_epoch(metadata.modified());
        Self {
            dev: 0,
            ino: 0,
            size: metadata.len(),
            mtime_ns,
            ctime_ns: mtime_ns,
        }
    }
}

/// What a walk skipped.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WalkSkips {
    /// Symbolic links (never followed), the root itself included.
    pub symlinks: u64,
    /// Directories that are not trusted (with everything below them), the
    /// root itself included.
    pub untrusted_dirs: u64,
}

/// Whether `name` has a rule file extension.
fn has_rule_extension(name: &OsStr) -> bool {
    Path::new(name)
        .extension()
        .and_then(OsStr::to_str)
        .is_some_and(|ext| RULE_EXTENSIONS.contains(&ext))
}

/// Read everything from `file`, at most [`MAX_RULE_FILE_BYTES`], then
/// check that `file` still has the identity `before` (design N9: identity
/// and bytes come from the same descriptor, and a file that changed while it
/// was read is refused). The buffer is never sized from the file's metadata
/// (audit F3).
fn read_whole(file: &std::fs::File, before: FileIdentity) -> io::Result<Vec<u8>> {
    let too_large = |size| io::Error::other(RuleFileRefusal::TooLarge { size });
    if before.size > MAX_RULE_FILE_BYTES {
        return Err(too_large(before.size));
    }
    let mut bytes = Vec::new();
    file.take(MAX_RULE_FILE_BYTES + 1).read_to_end(&mut bytes)?;
    let read = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if read > MAX_RULE_FILE_BYTES {
        return Err(too_large(read));
    }
    let after = FileIdentity::of(&file.metadata()?);
    if after != before {
        return Err(io::Error::other("file changed while it was read"));
    }
    Ok(bytes)
}

fn not_regular() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "not a regular file")
}

#[cfg(unix)]
mod imp {
    use std::ffi::OsString;

    use prx_sd_safefs::fsat::{self, Dir, EntryKind, OpenError};

    use std::os::unix::fs::MetadataExt as _;

    use super::{
        FileIdentity, MAX_DEPTH, OsStr, Path, PathBuf, WalkSkips, file_refusal, has_rule_extension, io, not_regular,
        read_whole,
    };

    /// A rule file found by the walk; opened only on request.
    pub struct RuleFile<'a> {
        dir: &'a Dir,
        name: &'a OsStr,
    }

    impl RuleFile<'_> {
        fn open(&self) -> io::Result<(std::fs::File, std::fs::Metadata)> {
            let file = fsat::open_file_nofollow(self.dir, self.name).map_err(|e| match e {
                fsat::OpenFileError::Io(e) => e,
                other => io::Error::other(other.to_string()),
            })?;
            let metadata = file.metadata()?;
            if !metadata.is_file() {
                return Err(not_regular());
            }
            Ok((file, metadata))
        }

        /// The identity of the file, from `fstat` of a descriptor opened
        /// without following a link.
        pub fn identity(&self) -> io::Result<FileIdentity> {
            self.open().map(|(_, metadata)| FileIdentity::of(&metadata))
        }

        /// The content and the identity, from one descriptor. A file that
        /// another user can change (owned by neither root nor the owner of
        /// its directory, or writable by group or others) or that is larger
        /// than [`super::MAX_RULE_FILE_BYTES`] is refused with a
        /// [`super::RuleFileRefusal`], from `fstat` of that descriptor.
        pub fn read(&self) -> io::Result<(Vec<u8>, FileIdentity)> {
            let (file, metadata) = self.open()?;
            if let Some(refused) = file_refusal(metadata.uid(), metadata.mode(), self.dir.uid()) {
                return Err(io::Error::other(refused));
            }
            let identity = FileIdentity::of(&metadata);
            Ok((read_whole(&file, identity)?, identity))
        }
    }

    /// Open `root` (the last component without following a link). `None`
    /// when it does not exist or was skipped (counted in `skips`).
    fn open_root(root: &Path, euid: u32, skips: &mut WalkSkips) -> io::Result<Option<Dir>> {
        let mut absolute = std::path::absolute(root)?;
        if absolute.file_name().is_none() {
            // Ends in `..` (or is `/`): resolve it to name its last component.
            absolute = match std::fs::canonicalize(&absolute) {
                Ok(resolved) => resolved,
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e),
            };
        }
        let dir = match (absolute.parent(), absolute.file_name()) {
            (Some(parent), Some(name)) => {
                // The directories above the root are resolved (links and
                // `..` included); the root itself is opened without
                // following a link.
                let parent = match std::fs::canonicalize(parent) {
                    Ok(parent) => parent,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
                    Err(e) => return Err(e),
                };
                let walked = match fsat::walk(&parent, euid) {
                    Ok(walked) => walked,
                    Err(e) => return Err(io::Error::other(e.to_string())),
                };
                if !walked.missing.is_empty() {
                    return Ok(None);
                }
                match fsat::open_existing_dir(&walked.deepest, name, euid) {
                    Ok(dir) => dir,
                    Err(OpenError::Changed) => {
                        match fsat::entry_kind(&walked.deepest, name)? {
                            EntryKind::Missing => {}
                            EntryKind::Symlink => {
                                skips.symlinks += 1;
                                tracing::warn!(root = ?absolute, "YARA rule directory is a symbolic link; not loaded");
                            }
                            EntryKind::RegularFile | EntryKind::Directory | EntryKind::Other => {
                                tracing::warn!(root = ?absolute, "YARA rule directory is not a directory; not loaded");
                            }
                        }
                        return Ok(None);
                    }
                    Err(OpenError::Io(e)) => return Err(e),
                }
            }
            _ => match fsat::walk(&absolute, euid) {
                Ok(walked) if walked.missing.is_empty() => walked.deepest,
                Ok(_) => return Ok(None),
                Err(e) => return Err(io::Error::other(e.to_string())),
            },
        };
        if !dir.trusted() {
            skips.untrusted_dirs += 1;
            tracing::warn!(
                root = ?absolute,
                "YARA rule directory is not trusted for this user (owner or mode); not loaded"
            );
            return Ok(None);
        }
        Ok(Some(dir))
    }

    /// Walk `root` and call `visit` with the relative path of every regular
    /// rule file below directories that are trusted. A missing root is not
    /// an error.
    pub fn walk(root: &Path, skips: &mut WalkSkips, visit: &mut dyn FnMut(&Path, &RuleFile<'_>)) -> io::Result<()> {
        let euid = fsat::effective_uid();
        let Some(dir) = open_root(root, euid, skips)? else {
            return Ok(());
        };
        walk_dir(&dir, &PathBuf::new(), 0, euid, skips, visit);
        Ok(())
    }

    fn walk_dir(
        dir: &Dir,
        rel: &Path,
        depth: usize,
        euid: u32,
        skips: &mut WalkSkips,
        visit: &mut dyn FnMut(&Path, &RuleFile<'_>),
    ) {
        let mut names: Vec<OsString> = match fsat::list_names(dir) {
            Ok(names) => names,
            Err(e) => {
                tracing::warn!(dir = ?rel, error = %e, "cannot list YARA rule directory");
                return;
            }
        };
        names.sort();
        for name in &names {
            let kind = match fsat::entry_kind(dir, name) {
                Ok(kind) => kind,
                Err(e) => {
                    tracing::warn!(entry = ?rel.join(name), error = %e, "cannot inspect YARA rule directory entry");
                    continue;
                }
            };
            match kind {
                EntryKind::Symlink => {
                    skips.symlinks += 1;
                    tracing::debug!(entry = ?rel.join(name), "skipping symbolic link below a YARA rule directory");
                }
                EntryKind::Directory => {
                    let sub_rel = rel.join(name);
                    if depth + 1 > MAX_DEPTH {
                        tracing::warn!(dir = ?sub_rel, "YARA rule directory nested too deeply; skipped");
                        continue;
                    }
                    match fsat::open_existing_dir(dir, name, euid) {
                        Ok(sub) if sub.trusted() => walk_dir(&sub, &sub_rel, depth + 1, euid, skips, visit),
                        Ok(_) => {
                            skips.untrusted_dirs += 1;
                            tracing::warn!(
                                dir = ?sub_rel,
                                "YARA rule subdirectory is not trusted for this user (owner or mode); skipped"
                            );
                        }
                        Err(e) => tracing::warn!(dir = ?sub_rel, error = %e, "cannot open YARA rule subdirectory"),
                    }
                }
                EntryKind::RegularFile if has_rule_extension(name) => {
                    visit(&rel.join(name), &RuleFile { dir, name });
                }
                EntryKind::RegularFile | EntryKind::Missing | EntryKind::Other => {}
            }
        }
    }
}

#[cfg(not(unix))]
mod imp {
    use super::{FileIdentity, MAX_DEPTH, Path, PathBuf, WalkSkips, has_rule_extension, io, not_regular, read_whole};

    /// A rule file found by the walk; opened only on request.
    pub struct RuleFile<'a> {
        path: &'a Path,
    }

    impl RuleFile<'_> {
        fn open(&self) -> io::Result<(std::fs::File, FileIdentity)> {
            // Checked again after the open: the walk saw a regular file, and
            // a link put at the name since is refused here.
            if std::fs::symlink_metadata(self.path)?.file_type().is_symlink() {
                return Err(not_regular());
            }
            let file = std::fs::File::open(self.path)?;
            let metadata = file.metadata()?;
            if !metadata.is_file() {
                return Err(not_regular());
            }
            let identity = FileIdentity::of(&metadata);
            Ok((file, identity))
        }

        /// The identity of the file, from the opened handle.
        pub fn identity(&self) -> io::Result<FileIdentity> {
            self.open().map(|(_, identity)| identity)
        }

        /// The content and the identity, from one handle.
        pub fn read(&self) -> io::Result<(Vec<u8>, FileIdentity)> {
            let (file, identity) = self.open()?;
            Ok((read_whole(&file, identity)?, identity))
        }
    }

    /// Walk `root` and call `visit` with the relative path of every regular
    /// rule file. A missing root is not an error.
    pub fn walk(root: &Path, skips: &mut WalkSkips, visit: &mut dyn FnMut(&Path, &RuleFile<'_>)) -> io::Result<()> {
        match std::fs::symlink_metadata(root) {
            Ok(m) if m.file_type().is_symlink() => {
                skips.symlinks += 1;
                tracing::warn!(root = ?root, "YARA rule directory is a symbolic link; not loaded");
                return Ok(());
            }
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        }
        walk_dir(root, &PathBuf::new(), 0, skips, visit);
        Ok(())
    }

    fn walk_dir(
        dir: &Path,
        rel: &Path,
        depth: usize,
        skips: &mut WalkSkips,
        visit: &mut dyn FnMut(&Path, &RuleFile<'_>),
    ) {
        let mut entries: Vec<_> = match std::fs::read_dir(dir) {
            Ok(entries) => entries.filter_map(Result::ok).collect(),
            Err(e) => {
                tracing::warn!(dir = ?rel, error = %e, "cannot list YARA rule directory");
                return;
            }
        };
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let name = entry.file_name();
            let Ok(file_type) = entry.file_type() else { continue };
            if file_type.is_symlink() {
                skips.symlinks += 1;
            } else if file_type.is_dir() {
                if depth + 1 > MAX_DEPTH {
                    tracing::warn!(dir = ?rel.join(&name), "YARA rule directory nested too deeply; skipped");
                    continue;
                }
                walk_dir(&entry.path(), &rel.join(&name), depth + 1, skips, visit);
            } else if file_type.is_file() && has_rule_extension(&name) {
                let path = entry.path();
                visit(&rel.join(&name), &RuleFile { path: &path });
            }
        }
    }
}

pub use imp::{RuleFile, walk};

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn walked(root: &Path) -> (Vec<String>, WalkSkips) {
        let mut seen = Vec::new();
        let mut skips = WalkSkips::default();
        walk(root, &mut skips, &mut |rel, _| {
            seen.push(rel.to_string_lossy().replace('\\', "/"));
        })
        .unwrap();
        (seen, skips)
    }

    #[test]
    fn walk_visits_rule_files_in_path_order() {
        let dir = tempfile::tempdir().unwrap();
        for rel in ["b.yar", "a-c/x.yara", "a/z.rule", "a/y.txt", "a/b/w.yar", "UP.YAR"] {
            let path = dir.path().join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "rule X { condition: false }").unwrap();
        }
        let (seen, skips) = walked(dir.path());
        assert_eq!(seen, ["a/b/w.yar", "a/z.rule", "a-c/x.yara", "b.yar"]);
        assert_eq!(skips, WalkSkips::default());
        let mut paths: Vec<PathBuf> = seen.iter().map(PathBuf::from).collect();
        let order = paths.clone();
        paths.sort();
        assert_eq!(paths, order, "visit order is relative path order");
    }

    #[test]
    fn root_given_with_parent_components_is_walked() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("a/rules")).unwrap();
        std::fs::create_dir_all(dir.path().join("b")).unwrap();
        std::fs::write(dir.path().join("a/rules/x.yar"), "rule X { condition: false }").unwrap();
        let mut seen = Vec::new();
        let mut skips = WalkSkips::default();
        walk(&dir.path().join("b/../a/rules"), &mut skips, &mut |rel, _| {
            seen.push(rel.to_string_lossy().into_owned());
        })
        .unwrap();
        assert_eq!(seen, ["x.yar"]);
        let mut seen = 0;
        walk(&dir.path().join("a/rules/sub/.."), &mut skips, &mut |_, _| seen += 1).unwrap();
        assert_eq!(seen, 0, "a missing component is a missing root");
        walk(&dir.path().join("a/rules/.."), &mut skips, &mut |_, _| seen += 1).unwrap();
        assert_eq!(seen, 1);
    }

    #[test]
    fn missing_root_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        let (seen, skips) = walked(&dir.path().join("absent"));
        assert_eq!(seen, Vec::<String>::new());
        assert_eq!(skips, WalkSkips::default());
    }

    #[cfg(unix)]
    #[test]
    fn links_are_never_followed() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("o.yar"), "rule O { condition: true }").unwrap();
        let root = dir.path().join("yara");
        std::fs::create_dir_all(&root).unwrap();
        std::os::unix::fs::symlink(outside.path().join("o.yar"), root.join("link.yar")).unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("linkdir")).unwrap();
        let (seen, skips) = walked(&root);
        assert!(seen.is_empty(), "{seen:?}");
        assert_eq!(skips.symlinks, 2);
        // The root itself as a link is not followed either.
        let root_link = dir.path().join("yara-link");
        std::os::unix::fs::symlink(outside.path(), &root_link).unwrap();
        let (seen, skips) = walked(&root_link);
        assert!(seen.is_empty(), "{seen:?}");
        assert_eq!(skips.symlinks, 1);
    }

    #[test]
    fn read_returns_content_and_identity_of_the_same_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("r.yar"), "rule R { condition: false }").unwrap();
        let mut got = None;
        let mut skips = WalkSkips::default();
        walk(dir.path(), &mut skips, &mut |_, file| {
            got = Some((file.read().unwrap(), file.identity().unwrap()));
        })
        .unwrap();
        let ((bytes, identity), again) = got.unwrap();
        assert_eq!(bytes, b"rule R { condition: false }");
        assert_eq!(identity, again);
        assert_eq!(identity.size, bytes.len() as u64);
        assert_eq!(
            identity,
            FileIdentity::of(&std::fs::metadata(dir.path().join("r.yar")).unwrap())
        );
    }
}
