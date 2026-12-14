//! Trust of the data directory (P008 batch 2 design 4.4 and 5.5).
//!
//! A data directory is *trusted* for the running process when nobody but
//! the effective user (or root) can change what lies in it:
//!
//! - Unix: the canonical directory passes `prx_sd_safefs::fsat::dir_trusted`
//!   on an opened descriptor (owner root or the effective user, not writable
//!   by group or others, on a mount whose ownership is believed), and every
//!   ancestor up to `/` is owned by root or the effective user and is either
//!   not writable by group or others or has the sticky bit set.
//! - Windows: the canonical directory lies inside the effective user's
//!   profile directory (compared case-insensitively, component by component)
//!   and is not a reparse point.
//!
//! When the data directory is not trusted (for example `sudo sd scan` on
//! macOS, which keeps the user's `HOME`), the engine compiles only the
//! built-in rules, `config.json` is not read for scan configuration, and the
//! engine is report-only (design 5.5).

use std::io;
use std::path::{Path, PathBuf};

use serde::Serialize;

/// Why a data directory is not trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum UntrustedReason {
    /// It does not exist or cannot be resolved or opened.
    Unavailable,
    /// Owned by someone other than root and the effective user.
    ForeignOwner,
    /// Writable by group or others.
    WritableByOthers,
    /// On a mount whose ownership claims are not believed (`nosuid`, FUSE,
    /// ownership ignored).
    UntrustedMount,
    /// An ancestor is owned by another user, or writable by group or others
    /// without the sticky bit.
    UntrustedAncestor,
    /// Windows: outside the effective user's profile directory.
    OutsideProfile,
    /// Windows: a reparse point (link or junction).
    ReparsePoint,
}

impl UntrustedReason {
    /// A short description for logs and output.
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Unavailable => "it cannot be opened",
            Self::ForeignOwner => "it is owned by another user",
            Self::WritableByOthers => "it is writable by group or others",
            Self::UntrustedMount => "its file system does not enforce ownership",
            Self::UntrustedAncestor => "a directory above it can be changed by another user",
            Self::OutsideProfile => "it is outside your profile directory",
            Self::ReparsePoint => "it is a link or junction",
        }
    }
}

/// The trust decision for one data directory, made once per command or
/// engine build.
///
/// The decision judges the canonical location of the directory, and every
/// read and write that follows it goes through that location
/// ([`DataDirTrust::work_dir`]), never through the path as the caller named
/// it: a link at the given path can be swapped after the decision, but a
/// trusted canonical directory and its ancestors can only be changed by root
/// or the effective user (P008 batch 2b audit M1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataDirTrust {
    /// The directory as the caller named it.
    given: PathBuf,
    /// The canonical location, when it could be resolved.
    canonical: Option<PathBuf>,
    /// `None` when trusted.
    reason: Option<UntrustedReason>,
    /// Owner of the directory (Unix), from the opened descriptor.
    owner: Option<u32>,
    /// Device and inode of the judged directory (Unix), from the opened
    /// descriptor, so that a later open can tell a replaced directory
    /// (P008 batch 2b-F3 audit F-1).
    identity: Option<(u64, u64)>,
}

/// What [`assess_canonical`] learns about a trusted directory.
#[derive(Debug, Clone, Copy, Default)]
struct Judged {
    owner: Option<u32>,
    identity: Option<(u64, u64)>,
}

/// Whether an ancestor of the data directory with this owner and mode is
/// acceptable for a process with effective uid `euid`.
///
/// Owned by root or
/// `euid`, and not writable by group or others unless the sticky bit is set
/// (a sticky world-writable directory such as `/tmp` does not let others
/// replace an entry they do not own).
#[allow(clippy::verbose_bit_mask)] // the group and other write bits, spelled as the design states them
pub const fn ancestor_trusted(uid: u32, mode: u32, euid: u32) -> bool {
    (uid == 0 || uid == euid) && (mode & 0o022 == 0 || mode & 0o1000 != 0)
}

/// Why a data directory with this owner, mode and mount verdict is not
/// trusted by a process with effective uid `euid`; `None` when trusted.
///
/// Design 4.4 (1), the rule of `prx_sd_safefs::fsat::dir_trusted`. The first reason that applies: a mount whose ownership is not believed,
/// an owner other than root and `euid`, write access for group or others.
#[allow(clippy::verbose_bit_mask)] // the group and other write bits, spelled as the design states them
pub const fn data_dir_untrusted_reason(uid: u32, mode: u32, mount_trusted: bool, euid: u32) -> Option<UntrustedReason> {
    if !mount_trusted {
        Some(UntrustedReason::UntrustedMount)
    } else if uid != 0 && uid != euid {
        Some(UntrustedReason::ForeignOwner)
    } else if mode & 0o022 != 0 {
        Some(UntrustedReason::WritableByOthers)
    } else {
        None
    }
}

impl DataDirTrust {
    /// Decide trust of `dir` for this process.
    pub fn assess(dir: &Path) -> Self {
        let (canonical, verdict) = std::fs::canonicalize(dir).map_or_else(
            |_| (None, Err(UntrustedReason::Unavailable)),
            |canonical| {
                let verdict = assess_canonical(&canonical);
                (Some(canonical), verdict)
            },
        );
        let (reason, judged) = match verdict {
            Ok(judged) => (None, judged),
            Err(reason) => (Some(reason), Judged::default()),
        };
        Self {
            given: dir.to_path_buf(),
            canonical,
            reason,
            owner: judged.owner,
            identity: judged.identity,
        }
    }

    /// Log the one warning of design 5.5 when the directory is not trusted.
    pub fn warn_if_untrusted(&self) {
        if let Some(reason) = self.reason {
            tracing::warn!(
                data_dir = ?self.given,
                "data directory not trusted for this user ({}): rules from untrusted data directory not loaded, \
                 config.json not read, automatic actions off",
                reason.describe()
            );
        }
    }

    /// Whether the data directory is trusted.
    pub const fn is_trusted(&self) -> bool {
        self.reason.is_none()
    }

    /// Why it is not trusted; `None` when trusted.
    pub const fn reason(&self) -> Option<UntrustedReason> {
        self.reason
    }

    /// The directory as the caller named it.
    pub fn given(&self) -> &Path {
        &self.given
    }

    /// The canonical location, when it could be resolved.
    pub fn canonical(&self) -> Option<&Path> {
        self.canonical.as_deref()
    }

    /// The directory every read and write under this decision goes through:
    /// the canonical location that was judged. `None` when the directory
    /// could not be resolved; then nothing may be read from or written to
    /// it.
    pub fn work_dir(&self) -> Option<&Path> {
        self.canonical.as_deref()
    }

    /// [`DataDirTrust::work_dir`] of a trusted directory; `None` when it is
    /// not trusted. Writes that act for the user (updates, quarantine,
    /// first-run setup) go only here.
    pub fn trusted_dir(&self) -> Option<&Path> {
        self.canonical.as_deref().filter(|_| self.is_trusted())
    }

    /// Owner uid of a trusted directory (Unix); `None` elsewhere or when
    /// not trusted.
    pub const fn owner(&self) -> Option<u32> {
        self.owner
    }

    /// Device and inode of a trusted directory as the decision found it
    /// (Unix); `None` elsewhere or when not trusted.
    pub const fn identity(&self) -> Option<(u64, u64)> {
        self.identity
    }

    /// The text of `<data_dir>/config.json` for scan configuration, read
    /// only when the data directory is trusted (design 5.5). `None` when it
    /// is not trusted; `Some(Err(NotFound))` when trusted and absent.
    pub fn read_config_json(&self) -> Option<io::Result<String>> {
        let Some(dir) = self.trusted_dir() else {
            tracing::debug!(data_dir = ?self.given, "config.json of an untrusted data directory not read");
            return None;
        };
        Some(std::fs::read_to_string(dir.join("config.json")))
    }
}

/// Largest file [`DataDirTrust::read_file`] reads from a data directory that
/// is not trusted.
pub const UNTRUSTED_READ_CAP: u64 = 4 * 1024 * 1024;

impl DataDirTrust {
    /// Open `name` in the judged directory for reading; `None` when it does not exist.
    ///
    /// `name` is a file of the data directory or of one of its subdirectories, with `/` between the
    /// components (for example `adblock/blocked_log.jsonl`).
    ///
    /// A trusted directory is opened by path, as the scan commands read
    /// `config.json`. A directory that is not trusted can be changed by
    /// another user while it is read, so on Unix it is walked with
    /// descriptors down to the directory holding the file (no link is
    /// followed in a directory another user can change), the file is opened
    /// without following a link and without blocking, and only a regular
    /// file is returned (P008 batch 2b-F, audit R2-2; batch 2b-F2, FU-2).
    pub fn open_file(&self, name: &str) -> io::Result<Option<std::fs::File>> {
        self.open_in_work_dir(name, !self.is_trusted())
    }

    /// Open `name` as [`Self::open_file`] opens it in a directory that is
    /// not trusted, whatever the decision: walked with descriptors, the file
    /// opened without following a link and without blocking, and only a
    /// regular file returned. For a small file a command reads by itself,
    /// such as the daemon's PID file, where a link to a device or a FIFO
    /// must never be opened (audit 2b-F2 F-2).
    pub fn open_file_nofollow(&self, name: &str) -> io::Result<Option<std::fs::File>> {
        self.open_in_work_dir(name, true)
    }

    /// [`Self::open_file`], guarded as for a directory that is not trusted
    /// when `guarded`.
    fn open_in_work_dir(&self, name: &str, guarded: bool) -> io::Result<Option<std::fs::File>> {
        let Some(work) = self.work_dir() else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the data directory cannot be resolved",
            ));
        };
        let opened = if guarded {
            let (subdir, file) = name.rsplit_once('/').unwrap_or(("", name));
            let dir = if subdir.is_empty() {
                work.to_path_buf()
            } else {
                work.join(subdir)
            };
            open_untrusted(&dir, std::ffi::OsStr::new(file)).and_then(|f| {
                if f.metadata()?.is_file() {
                    Ok(f)
                } else {
                    Err(io::Error::new(io::ErrorKind::InvalidData, "not a regular file"))
                }
            })
        } else {
            std::fs::File::open(work.join(name))
        };
        match opened {
            Ok(file) => Ok(Some(file)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The text of `name` in the judged directory, for a command that shows
    /// or edits it; `None` when it does not exist. Opened as
    /// [`Self::open_file`] opens it; in a directory that is not trusted only
    /// a file of at most [`UNTRUSTED_READ_CAP`] bytes is read.
    pub fn read_file(&self, name: &str) -> io::Result<Option<String>> {
        use std::io::Read as _;
        let Some(file) = self.open_file(name)? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        if self.is_trusted() {
            let mut file = file;
            file.read_to_end(&mut bytes)?;
        } else {
            file.take(UNTRUSTED_READ_CAP + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > UNTRUSTED_READ_CAP {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "larger than 4 MiB; not read",
                ));
            }
        }
        String::from_utf8(bytes)
            .map(Some)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// The text of the small file `name` in the judged directory, opened as
    /// [`Self::open_file_nofollow`] opens it (no link, regular files only,
    /// whatever the decision) and at most `cap` bytes long; `None` when it
    /// does not exist. A larger file is an error and is not read past
    /// `cap + 1` bytes (design 16.5: `signatures/commit_sha`).
    pub fn read_small_file(&self, name: &str, cap: u64) -> io::Result<Option<String>> {
        use std::io::Read as _;
        let Some(file) = self.open_file_nofollow(name)? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        file.take(cap.saturating_add(1)).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > cap {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("larger than {cap} bytes; not read"),
            ));
        }
        String::from_utf8(bytes)
            .map(Some)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

/// Open `name` in `dir`, a directory another user can change (see
/// [`DataDirTrust::open_file`]).
#[cfg(unix)]
fn open_untrusted(dir: &Path, name: &std::ffi::OsStr) -> io::Result<std::fs::File> {
    use prx_sd_safefs::fsat;

    let walked = fsat::walk(dir, fsat::effective_uid()).map_err(|e| io::Error::other(e.to_string()))?;
    if !walked.missing.is_empty() {
        return Err(io::ErrorKind::NotFound.into());
    }
    fsat::open_file_nofollow(&walked.deepest, name).map_err(|e| match e {
        fsat::OpenFileError::Missing => io::ErrorKind::NotFound.into(),
        fsat::OpenFileError::Symlink => io::Error::other("a symbolic link; not followed"),
        fsat::OpenFileError::Io(e) => e,
    })
}

/// Open `name` in `dir`, a directory another user can change (see
/// [`DataDirTrust::open_file`]): a link at the name is not followed.
#[cfg(windows)]
fn open_untrusted(dir: &Path, name: &std::ffi::OsStr) -> io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt as _;
    /// `FILE_FLAG_OPEN_REPARSE_POINT`: open a link or junction itself,
    /// never its target.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    // The check is made on the handle that is read (audit FU-5).
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dir.join(name))?;
    if file.metadata()?.file_type().is_symlink() {
        return Err(io::Error::other("a symbolic link; not followed"));
    }
    Ok(file)
}

#[cfg(not(any(unix, windows)))]
fn open_untrusted(dir: &Path, name: &std::ffi::OsStr) -> io::Result<std::fs::File> {
    let path = dir.join(name);
    if std::fs::symlink_metadata(&path)?.file_type().is_symlink() {
        return Err(io::Error::other("a symbolic link; not followed"));
    }
    std::fs::File::open(path)
}

/// The refusal of automatic actions for an untrusted data directory (design
/// 5.5). Control characters in the path are shown as escapes.
pub fn untrusted_data_dir_message(dir: &Path) -> String {
    let shown: String = dir
        .display()
        .to_string()
        .chars()
        .map(|c| {
            if c.is_control() {
                c.escape_default().collect()
            } else {
                c.to_string()
            }
        })
        .collect();
    format!(
        "Data directory {shown} is not trusted for this user; automatic actions are off. Run as its owner, or pass \
         --data-dir with a directory owned by you"
    )
}

/// Trust of a canonical directory: its owner and identity when trusted.
#[cfg(unix)]
fn assess_canonical(canonical: &Path) -> Result<Judged, UntrustedReason> {
    use prx_sd_safefs::fsat;

    let euid = fsat::effective_uid();
    let walked = fsat::walk(canonical, euid).map_err(|_| UntrustedReason::Unavailable)?;
    if !walked.missing.is_empty() {
        return Err(UntrustedReason::Unavailable);
    }
    let dir = walked.deepest.info();
    if let Some(reason) = data_dir_untrusted_reason(dir.uid, dir.mode, dir.mount_trusted, euid) {
        return Err(reason);
    }
    if let Some((_, ancestors)) = walked.chain.split_last()
        && ancestors.iter().any(|a| !ancestor_trusted(a.uid, a.mode, euid))
    {
        return Err(UntrustedReason::UntrustedAncestor);
    }
    Ok(Judged {
        owner: Some(dir.uid),
        identity: Some((dir.id.dev, dir.id.ino)),
    })
}

/// Trust of a canonical directory: no owner or identity when trusted.
#[cfg(windows)]
fn assess_canonical(canonical: &Path) -> Result<Judged, UntrustedReason> {
    use std::os::windows::fs::MetadataExt as _;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

    let metadata = std::fs::symlink_metadata(canonical).map_err(|_| UntrustedReason::Unavailable)?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(UntrustedReason::ReparsePoint);
    }
    let profile = std::env::var_os("USERPROFILE")
        .and_then(|p| std::fs::canonicalize(p).ok())
        .ok_or(UntrustedReason::OutsideProfile)?;
    if within_case_insensitive(canonical, &profile) {
        Ok(Judged::default())
    } else {
        Err(UntrustedReason::OutsideProfile)
    }
}

/// Trust of a canonical directory on platforms without either check: never
/// trusted (fail closed).
#[cfg(not(any(unix, windows)))]
fn assess_canonical(_canonical: &Path) -> Result<Judged, UntrustedReason> {
    Err(UntrustedReason::Unavailable)
}

/// Whether `path` lies inside `base`, comparing components
/// case-insensitively (Windows paths).
#[cfg(any(windows, test))]
fn within_case_insensitive(path: &Path, base: &Path) -> bool {
    let lower = |c: std::path::Component<'_>| c.as_os_str().to_string_lossy().to_lowercase();
    let mut path = path.components();
    base.components()
        .all(|b| path.next().is_some_and(|p| lower(p) == lower(b)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn ancestor_rule_needs_owner_and_no_foreign_write_unless_sticky() {
        assert!(ancestor_trusted(0, 0o40755, 501));
        assert!(ancestor_trusted(501, 0o40700, 501));
        assert!(ancestor_trusted(0, 0o41777, 501), "sticky /tmp");
        assert!(!ancestor_trusted(0, 0o40777, 501), "world-writable without sticky");
        assert!(!ancestor_trusted(0, 0o40775, 501), "group-writable");
        assert!(!ancestor_trusted(502, 0o40755, 501), "another user's directory");
        assert!(!ancestor_trusted(501, 0o40755, 0), "a user's directory for root");
    }

    #[test]
    fn user_owned_data_dir_untrusted_for_root() {
        // Design 4.1 (iii): root with a user's data directory.
        assert_eq!(
            data_dir_untrusted_reason(501, 0o40700, true, 0),
            Some(UntrustedReason::ForeignOwner)
        );
        assert_eq!(data_dir_untrusted_reason(501, 0o40700, true, 501), None);
        assert_eq!(data_dir_untrusted_reason(0, 0o40755, true, 0), None);
        assert_eq!(data_dir_untrusted_reason(0, 0o40755, true, 501), None);
        assert_eq!(
            data_dir_untrusted_reason(502, 0o40700, true, 501),
            Some(UntrustedReason::ForeignOwner)
        );
    }

    #[test]
    fn untrusted_mount_disables_exclusion() {
        assert_eq!(
            data_dir_untrusted_reason(501, 0o40700, false, 501),
            Some(UntrustedReason::UntrustedMount)
        );
        assert_eq!(
            data_dir_untrusted_reason(0, 0o40755, false, 0),
            Some(UntrustedReason::UntrustedMount)
        );
    }

    #[test]
    fn writable_data_dir_mode_is_untrusted() {
        for mode in [0o40777, 0o40770, 0o40707, 0o40720, 0o40702] {
            assert_eq!(
                data_dir_untrusted_reason(501, mode, true, 501),
                Some(UntrustedReason::WritableByOthers),
                "{mode:o}"
            );
        }
        assert_eq!(data_dir_untrusted_reason(501, 0o40750, true, 501), None);
    }

    /// The precondition of most tests in this workspace, checked once with
    /// one clear message: their fixtures are data directories created in the
    /// temporary directory, and the trust rule refuses a directory on a
    /// `nosuid`, FUSE or ownership-ignoring mount, or one that another user
    /// can change. On such a host hundreds of tests fail with
    /// `DataDirUntrusted`; this test names the cause. CI runs it before the
    /// suite (CONTRIBUTING.md, "Test environment").
    #[test]
    fn test_environment_temporary_directory_is_trusted() {
        let dir = tempfile::tempdir().unwrap();
        let trust = DataDirTrust::assess(dir.path());
        assert!(
            trust.is_trusted(),
            "TEST ENVIRONMENT: a directory created in the temporary directory ({}) is not a trusted data \
             directory: {}. Most tests of this workspace keep their data directories there and will fail. The \
             trust rule refuses directories on nosuid, FUSE or ownership-ignoring mounts and directories another \
             user can change. Run the tests with TMPDIR on a trusted mount, for example: mkdir -p ~/tmp && \
             TMPDIR=~/tmp cargo test --workspace (see CONTRIBUTING.md, Test environment).",
            std::env::temp_dir().display(),
            trust.reason().map_or("unknown reason", UntrustedReason::describe),
        );
    }

    #[test]
    fn temporary_data_dir_is_trusted_and_config_is_read() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("config.json"), "{}").unwrap();
        let trust = DataDirTrust::assess(dir.path());
        assert!(trust.is_trusted(), "{trust:?}");
        assert_eq!(trust.read_config_json().unwrap().unwrap(), "{}");
    }

    #[test]
    fn missing_data_dir_is_untrusted() {
        let dir = tempfile::tempdir().unwrap();
        let trust = DataDirTrust::assess(&dir.path().join("absent"));
        assert_eq!(trust.reason(), Some(UntrustedReason::Unavailable));
        assert!(trust.read_config_json().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn world_writable_data_dir_is_untrusted_and_config_not_read() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("config.json"), "{}").unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let trust = DataDirTrust::assess(dir.path());
        assert_eq!(trust.reason(), Some(UntrustedReason::WritableByOthers));
        assert!(trust.read_config_json().is_none());
        // Below a world-writable directory without the sticky bit.
        let inner = dir.path().join("d");
        std::fs::create_dir(&inner).unwrap();
        std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            DataDirTrust::assess(&inner).reason(),
            Some(UntrustedReason::UntrustedAncestor)
        );
    }

    #[test]
    fn message_names_the_directory_and_escapes_control_characters() {
        let m = untrusted_data_dir_message(Path::new("/home/a/.prx-sd"));
        assert_eq!(
            m,
            "Data directory /home/a/.prx-sd is not trusted for this user; automatic actions are off. Run as its \
             owner, or pass --data-dir with a directory owned by you"
        );
        let m = untrusted_data_dir_message(Path::new("/tmp/x\u{1b}[2J"));
        assert!(!m.chars().any(char::is_control), "{m:?}");
    }

    #[test]
    fn case_insensitive_containment() {
        assert!(within_case_insensitive(
            Path::new("/Users/A/.prx-sd"),
            Path::new("/users/a")
        ));
        assert!(!within_case_insensitive(Path::new("/users/ab"), Path::new("/users/a")));
        assert!(!within_case_insensitive(Path::new("/users"), Path::new("/users/a")));
    }

    #[cfg(unix)]
    #[test]
    fn open_file_nofollow_follows_no_link_and_opens_only_a_regular_file_even_when_trusted() {
        // Audit 2b-F2 F-2: the PID file of `sd status`.
        let dir = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        std::fs::write(other.path().join("secret"), "1234").unwrap();
        std::fs::write(dir.path().join("plain"), "42\n").unwrap();
        std::os::unix::fs::symlink(other.path().join("secret"), dir.path().join("linked")).unwrap();
        std::os::unix::fs::symlink("/dev/zero", dir.path().join("device")).unwrap();
        let fifo = std::ffi::CString::new(dir.path().join("fifo").to_str().unwrap()).unwrap();
        // SAFETY: `fifo` is a valid NUL-terminated path for the call.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        let trust = DataDirTrust::assess(dir.path());
        if !trust.is_trusted() {
            // TMPDIR on a path another user can change: nothing to compare.
            return;
        }
        // The ordinary open of a trusted directory follows the link.
        assert!(trust.open_file("linked").unwrap().is_some());
        assert!(trust.open_file_nofollow("plain").unwrap().is_some());
        assert!(trust.open_file_nofollow("absent").unwrap().is_none());
        for name in ["linked", "device", "fifo", "sub"] {
            assert!(trust.open_file_nofollow(name).is_err(), "{name} was opened");
        }
        // Design 16.5: the capped read of a small file.
        assert_eq!(trust.read_small_file("plain", 256).unwrap().as_deref(), Some("42\n"));
        assert_eq!(trust.read_small_file("plain", 3).unwrap().as_deref(), Some("42\n"));
        assert!(trust.read_small_file("plain", 2).is_err(), "over the cap");
        assert!(trust.read_small_file("absent", 256).unwrap().is_none());
        for name in ["linked", "device", "fifo"] {
            assert!(trust.read_small_file(name, 256).is_err(), "{name} was read");
        }
    }
}
