//! Validation of restore targets and the final write of a restored file.
//!
//! A restore writes a file that was detected as malicious back to disk, often
//! from a process running as root. The checks here run before anything is
//! decrypted or written:
//!
//! - no `..` component in the requested path;
//! - the nearest existing ancestor is canonicalised (symbolic links resolved)
//!   before any directory is created, so a link higher up the path cannot lead
//!   `create_dir` into a protected location;
//! - the resolved path is compared against a deny list of system locations by
//!   path components (never by string prefix) and, on Unix, by the device and
//!   inode of every existing ancestor;
//! - an existing entry at the target is refused if it is a symbolic link or not
//!   a regular file, and refused if it is a regular file unless the caller asked
//!   to overwrite it.
//!
//! The write itself never follows a symbolic link at the target: a new file is
//! opened with create-new semantics (`O_CREAT | O_EXCL`), and an overwrite goes
//! through a new temporary file in the same directory that is renamed over the
//! target. Before any byte is written the opened file is checked to be the
//! entry at the expected path, which narrows the window between check and write
//! to what the standard library allows without `openat`.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result};

/// Options for [`crate::Quarantine::restore_with_options`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RestoreOptions {
    /// Replace an existing regular file at the target. Symbolic links and
    /// non-regular files are refused even when this is set.
    pub overwrite: bool,
}

/// A restore refused by the vault's own checks, before or instead of a write.
///
/// Returned inside the [`anyhow::Error`] of
/// [`crate::Quarantine::restore_with_options`]; callers recover it with
/// `err.downcast_ref::<RestoreDenied>()`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RestoreDenied {
    /// The requested path contains a `..` component.
    ParentDirComponent { path: PathBuf },
    /// The requested path has no final file name component (for example `/`).
    NoFileName { path: PathBuf },
    /// The resolved path lies in a protected system location.
    SystemDirectory { path: PathBuf },
    /// The target, or an ancestor that had to be resolved, is a symbolic link
    /// that cannot be followed safely (dangling, or the target itself).
    Symlink { path: PathBuf },
    /// The target exists and is not a regular file.
    NotARegularFile { path: PathBuf },
    /// The target exists and overwriting was not requested.
    AlreadyExists { path: PathBuf },
    /// The path changed between validation and write (a component was
    /// replaced); nothing was written.
    TargetChanged { path: PathBuf },
}

impl RestoreDenied {
    /// The path the refusal is about.
    pub fn path(&self) -> &Path {
        match self {
            Self::ParentDirComponent { path }
            | Self::NoFileName { path }
            | Self::SystemDirectory { path }
            | Self::Symlink { path }
            | Self::NotARegularFile { path }
            | Self::AlreadyExists { path }
            | Self::TargetChanged { path } => path,
        }
    }
}

impl fmt::Display for RestoreDenied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ParentDirComponent { path } => write!(
                f,
                "restore path contains '..' component, which is not allowed: {}",
                path.display()
            ),
            Self::NoFileName { path } => write!(f, "restore path has no file name: {}", path.display()),
            Self::SystemDirectory { path } => {
                write!(f, "restoring to system directory is denied: {}", path.display())
            }
            Self::Symlink { path } => write!(f, "restore target is a symbolic link: {}", path.display()),
            Self::NotARegularFile { path } => {
                write!(f, "restore target exists and is not a regular file: {}", path.display())
            }
            Self::AlreadyExists { path } => write!(f, "restore target already exists: {}", path.display()),
            Self::TargetChanged { path } => {
                write!(f, "restore target changed during restore: {}", path.display())
            }
        }
    }
}

impl std::error::Error for RestoreDenied {}

/// A validated restore target. Nothing has been created yet.
#[derive(Debug)]
pub struct ResolvedTarget {
    /// Canonical path of the nearest existing ancestor of the target's parent.
    anchor: PathBuf,
    /// Directories below `anchor` that do not exist yet, outermost first.
    missing_dirs: Vec<OsString>,
    /// Final file name.
    file_name: OsString,
    /// Canonical parent directory once `missing_dirs` exist.
    parent: PathBuf,
    /// Full resolved target path (`parent` joined with `file_name`).
    path: PathBuf,
    /// The target exists as a regular file and will be replaced.
    replaces_existing: bool,
}

impl ResolvedTarget {
    /// The resolved path the file will be written to.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn denied(reason: RestoreDenied) -> anyhow::Error {
    anyhow::Error::new(reason)
}

/// Validate `to` and resolve it without creating or writing anything.
pub fn resolve(to: &Path, options: RestoreOptions) -> Result<ResolvedTarget> {
    if to.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(denied(RestoreDenied::ParentDirComponent { path: to.to_path_buf() }));
    }

    let absolute =
        std::path::absolute(to).with_context(|| format!("failed to make restore path absolute: {}", to.display()))?;

    // Refuse obviously protected paths before touching the filesystem, so a
    // denial never depends on what an unprivileged `lstat` is allowed to see.
    if deny_list().denies(&absolute) {
        return Err(denied(RestoreDenied::SystemDirectory { path: absolute }));
    }

    let file_name = absolute
        .file_name()
        .map(OsStr::to_os_string)
        .ok_or_else(|| denied(RestoreDenied::NoFileName { path: to.to_path_buf() }))?;
    let requested_parent = absolute
        .parent()
        .ok_or_else(|| denied(RestoreDenied::NoFileName { path: to.to_path_buf() }))?;

    // Nearest existing ancestor of the parent (by `lstat`, so a dangling link
    // counts as existing and is caught by `canonicalize` below).
    let mut existing = None;
    for ancestor in requested_parent.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(_) => {
                existing = Some(ancestor);
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| format!("failed to inspect restore path: {}", ancestor.display()));
            }
        }
    }
    let existing = existing.with_context(|| format!("no existing ancestor for restore path: {}", to.display()))?;

    let anchor = match existing.canonicalize() {
        Ok(p) => p,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(denied(RestoreDenied::Symlink {
                path: existing.to_path_buf(),
            }));
        }
        Err(e) => {
            return Err(e).with_context(|| format!("failed to resolve restore path: {}", existing.display()));
        }
    };

    let missing_dirs: Vec<OsString> = requested_parent
        .strip_prefix(existing)
        .context("restore path ancestor is not a prefix of its parent")?
        .components()
        .filter_map(|c| match c {
            Component::Normal(name) => Some(name.to_os_string()),
            _ => None,
        })
        .collect();

    let mut parent = anchor.clone();
    for dir in &missing_dirs {
        parent.push(dir);
    }
    let path = parent.join(&file_name);

    if deny_list().denies(&path) {
        return Err(denied(RestoreDenied::SystemDirectory { path }));
    }

    let mut replaces_existing = false;
    if missing_dirs.is_empty() {
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => return Err(denied(RestoreDenied::Symlink { path })),
            Ok(meta) if !meta.is_file() => return Err(denied(RestoreDenied::NotARegularFile { path })),
            Ok(_) if !options.overwrite => return Err(denied(RestoreDenied::AlreadyExists { path })),
            Ok(_) => replaces_existing = true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(e).with_context(|| format!("failed to inspect restore target: {}", path.display()));
            }
        }
    }

    Ok(ResolvedTarget {
        anchor,
        missing_dirs,
        file_name,
        parent,
        path,
        replaces_existing,
    })
}

/// Create the missing parent directories and write `data` to the target.
pub fn write(target: &ResolvedTarget, data: &[u8]) -> Result<()> {
    let mut dir = target.anchor.clone();
    for name in &target.missing_dirs {
        dir.push(name);
        match fs::create_dir(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                // Created concurrently: accept only a real directory.
                let meta = fs::symlink_metadata(&dir)
                    .with_context(|| format!("failed to inspect parent dir: {}", dir.display()))?;
                if !meta.is_dir() {
                    return Err(denied(RestoreDenied::TargetChanged { path: dir }));
                }
            }
            Err(e) => {
                return Err(e).with_context(|| format!("failed to create parent dir: {}", dir.display()));
            }
        }
    }

    ensure_parent_unchanged(target)?;

    if target.replaces_existing {
        write_replacing(target, data)
    } else {
        write_new(target, data)
    }
}

/// The parent must still canonicalise to the validated location.
fn ensure_parent_unchanged(target: &ResolvedTarget) -> Result<()> {
    let now = target
        .parent
        .canonicalize()
        .with_context(|| format!("failed to resolve parent dir: {}", target.parent.display()))?;
    if now == target.parent {
        Ok(())
    } else {
        Err(denied(RestoreDenied::TargetChanged {
            path: target.path.clone(),
        }))
    }
}

/// Open `path` as a new file; never follows or replaces an existing entry.
fn create_new(path: &Path) -> io::Result<File> {
    fs::OpenOptions::new().write(true).create_new(true).open(path)
}

fn write_new(target: &ResolvedTarget, data: &[u8]) -> Result<()> {
    let path = &target.path;
    let mut file = match create_new(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            return Err(denied(RestoreDenied::AlreadyExists { path: path.clone() }));
        }
        Err(e) => return Err(e).with_context(|| format!("failed to create restored file: {}", path.display())),
    };

    if let Err(e) = verify_opened(target, &file, path) {
        tracing::warn!(path = %path.display(), "restore target changed after open; left empty file in place");
        return Err(e);
    }

    if let Err(e) = file.write_all(data).and_then(|()| file.sync_all()) {
        drop(file);
        remove_if_ours(target, path);
        return Err(e).with_context(|| format!("failed to write restored file: {}", path.display()));
    }
    Ok(())
}

fn write_replacing(target: &ResolvedTarget, data: &[u8]) -> Result<()> {
    let mut temp_name = OsString::from(".");
    temp_name.push(&target.file_name);
    temp_name.push(format!(".prx-sd-restore-{}", uuid::Uuid::new_v4().simple()));
    let temp = target.parent.join(temp_name);

    let mut file = create_new(&temp).with_context(|| format!("failed to create temporary file: {}", temp.display()))?;
    if let Err(e) = verify_opened(target, &file, &temp) {
        tracing::warn!(path = %temp.display(), "restore target changed after open; left empty file in place");
        return Err(e);
    }
    if let Err(e) = file.write_all(data).and_then(|()| file.sync_all()) {
        drop(file);
        remove_if_ours(target, &temp);
        return Err(e).with_context(|| format!("failed to write restored file: {}", temp.display()));
    }
    drop(file);

    // Re-check the entry being replaced; `rename` replaces a link rather than
    // following it, but a link or directory there now means something changed.
    let replace_ok = match fs::symlink_metadata(&target.path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(RestoreDenied::Symlink {
            path: target.path.clone(),
        }),
        Ok(meta) if !meta.is_file() => Err(RestoreDenied::NotARegularFile {
            path: target.path.clone(),
        }),
        _ => Ok(()),
    };
    if let Err(reason) = replace_ok {
        remove_if_ours(target, &temp);
        return Err(denied(reason));
    }

    if let Err(e) = fs::rename(&temp, &target.path) {
        remove_if_ours(target, &temp);
        return Err(e).with_context(|| format!("failed to replace restore target: {}", target.path.display()));
    }
    Ok(())
}

/// Check that `file` (just opened at `path`) is the entry at `path` inside the
/// validated parent, so no component was swapped between check and open.
fn verify_opened(target: &ResolvedTarget, file: &File, path: &Path) -> Result<()> {
    ensure_parent_unchanged(target)?;
    if same_entry(file, path)? {
        Ok(())
    } else {
        Err(denied(RestoreDenied::TargetChanged {
            path: target.path.clone(),
        }))
    }
}

#[cfg(unix)]
fn same_entry(file: &File, path: &Path) -> Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let opened = file.metadata().context("failed to stat restored file")?;
    let at_path = fs::symlink_metadata(path).with_context(|| format!("failed to stat: {}", path.display()))?;
    Ok(opened.dev() == at_path.dev() && opened.ino() == at_path.ino())
}

#[cfg(not(unix))]
fn same_entry(_file: &File, path: &Path) -> Result<bool> {
    // No stable file identity in std on this platform; the parent check in
    // `verify_opened` and create-new semantics are what remains.
    let at_path = fs::symlink_metadata(path).with_context(|| format!("failed to stat: {}", path.display()))?;
    Ok(at_path.is_file())
}

/// Best-effort removal of a file this restore created, only while the parent
/// still resolves to the validated location.
fn remove_if_ours(target: &ResolvedTarget, path: &Path) {
    if ensure_parent_unchanged(target).is_ok()
        && let Err(e) = fs::remove_file(path)
    {
        tracing::warn!(path = %path.display(), error = %e, "failed to remove partial restore file");
    }
}

// ---------------------------------------------------------------------------
// Deny list
// ---------------------------------------------------------------------------

/// One deny-list rule: a location and whether it is denied or an exception.
struct Rule {
    components: Vec<String>,
    deny: bool,
    #[cfg(unix)]
    identity: Option<(u64, u64)>,
}

struct DenyList {
    rules: Vec<Rule>,
}

/// Locations a restore must never write into, as `(path, deny)`; `deny ==
/// false` marks an exception inside a denied location.
#[cfg(unix)]
fn rule_paths() -> Vec<(PathBuf, bool)> {
    const DENY: &[&str] = &[
        // System binaries, libraries and configuration (all Unix).
        "/etc",
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib32",
        "/lib64",
        "/libx32",
        "/boot",
        // Kernel and device interfaces.
        "/proc",
        "/sys",
        "/dev",
        // Service manager runtime state and cron persistence (Linux).
        "/run/systemd",
        "/var/spool/cron",
        // Root's SSH credentials.
        "/root/.ssh",
        // macOS: `/etc`, `/var` and `/tmp` are links into `/private`, and a
        // canonicalised target carries the `/private` form.
        "/System",
        "/Library",
        "/private/etc",
        "/private/var",
    ];
    // Per-user and shared temporary directories under `/private/var` stay
    // usable (`$TMPDIR` is `/var/folders/...`).
    const ALLOW: &[&str] = &["/private/var/folders", "/private/var/tmp"];

    DENY.iter()
        .map(|p| (PathBuf::from(p), true))
        .chain(ALLOW.iter().map(|p| (PathBuf::from(p), false)))
        .collect()
}

#[cfg(windows)]
fn rule_paths() -> Vec<(PathBuf, bool)> {
    let env_or = |var: &str, default: &str| std::env::var_os(var).map_or_else(|| PathBuf::from(default), PathBuf::from);
    let program_data = env_or("ProgramData", r"C:\ProgramData");
    vec![
        (env_or("SystemRoot", r"C:\Windows"), true),
        (env_or("ProgramFiles", r"C:\Program Files"), true),
        (env_or("ProgramFiles(x86)", r"C:\Program Files (x86)"), true),
        (env_or("ProgramW6432", r"C:\Program Files"), true),
        (
            program_data.join(r"Microsoft\Windows\Start Menu\Programs\StartUp"),
            true,
        ),
    ]
}

#[cfg(not(any(unix, windows)))]
fn rule_paths() -> Vec<(PathBuf, bool)> {
    Vec::new()
}

/// Whether path components are compared ignoring ASCII case.
const CASE_INSENSITIVE: bool = cfg!(any(target_os = "macos", target_os = "ios", windows));

/// Normalised components for comparison: drive prefixes reduced to `x:`, root
/// and `.` dropped, ASCII case folded where the platform ignores case.
fn normalise(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|c| {
            let s = match c {
                Component::Prefix(p) => match p.kind() {
                    std::path::Prefix::Disk(d) | std::path::Prefix::VerbatimDisk(d) => {
                        format!("{}:", char::from(d))
                    }
                    _ => p.as_os_str().to_string_lossy().into_owned(),
                },
                Component::Normal(n) => n.to_string_lossy().into_owned(),
                Component::RootDir | Component::CurDir | Component::ParentDir => return None,
            };
            Some(if CASE_INSENSITIVE { s.to_ascii_lowercase() } else { s })
        })
        .collect()
}

#[cfg(unix)]
fn identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

impl DenyList {
    fn build() -> Self {
        let mut rules = Vec::new();
        for (path, deny) in rule_paths() {
            let mut forms = vec![normalise(&path)];
            if let Ok(canonical) = path.canonicalize() {
                let c = normalise(&canonical);
                if !forms.contains(&c) {
                    forms.push(c);
                }
            }
            #[cfg(unix)]
            let id = identity(&path);
            for components in forms {
                rules.push(Rule {
                    components,
                    deny,
                    #[cfg(unix)]
                    identity: id,
                });
            }
        }
        Self { rules }
    }

    /// Whether writing at `path` is denied.
    fn denies(&self, path: &Path) -> bool {
        #[cfg(unix)]
        if self.denies_by_identity(path) {
            return true;
        }
        self.denies_by_name(path)
    }

    /// Longest matching rule by path components decides.
    fn denies_by_name(&self, path: &Path) -> bool {
        let target = normalise(path);
        self.rules
            .iter()
            .filter(|r| target.starts_with(&r.components))
            .max_by_key(|r| r.components.len())
            .is_some_and(|r| r.deny)
    }

    /// The deepest existing ancestor that is a rule location decides.
    #[cfg(unix)]
    fn denies_by_identity(&self, path: &Path) -> bool {
        for ancestor in path.ancestors() {
            let Some(id) = identity(ancestor) else {
                continue;
            };
            if let Some(rule) = self.rules.iter().find(|r| r.identity == Some(id)) {
                return rule.deny;
            }
        }
        false
    }
}

fn deny_list() -> &'static DenyList {
    static LIST: std::sync::OnceLock<DenyList> = std::sync::OnceLock::new();
    LIST.get_or_init(DenyList::build)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn restore_deny_list_compares_path_components() {
        let list = deny_list();
        assert!(list.denies_by_name(Path::new("/etc")));
        assert!(list.denies_by_name(Path::new("/etc/x")));
        assert!(!list.denies_by_name(Path::new("/etcetera/x")));
        assert!(!list.denies_by_name(Path::new("/home/etc/x")));
        assert!(list.denies_by_name(Path::new("/root/.ssh/authorized_keys")));
        assert!(!list.denies_by_name(Path::new("/root/.sshx/authorized_keys")));
        assert!(!list.denies_by_name(Path::new("/root/notes.txt")));
        assert!(list.denies_by_name(Path::new("/run/systemd/system/x.service")));
        assert!(!list.denies_by_name(Path::new("/run/user/1000/x")));
    }

    #[cfg(unix)]
    #[test]
    fn restore_deny_list_covers_macos_canonical_locations() {
        let list = deny_list();
        assert!(list.denies_by_name(Path::new("/private/etc/passwd")));
        assert!(list.denies_by_name(Path::new("/private/var/root/.ssh/authorized_keys")));
        assert!(list.denies_by_name(Path::new("/private/var/db/x")));
        assert!(list.denies_by_name(Path::new("/System/Library/x")));
        assert!(list.denies_by_name(Path::new("/Library/LaunchDaemons/x.plist")));
        assert!(!list.denies_by_name(Path::new("/private/var/folders/ab/cd/T/x")));
        assert!(!list.denies_by_name(Path::new("/private/var/tmp/x")));
        assert!(!list.denies_by_name(Path::new("/private/tmp/x")));
        assert!(!list.denies_by_name(Path::new("/Users/me/Library/x")));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn restore_deny_list_ignores_ascii_case_on_macos() {
        let list = deny_list();
        assert!(list.denies_by_name(Path::new("/LIBRARY/x")));
        assert!(list.denies_by_name(Path::new("/private/ETC/x")));
    }

    #[cfg(unix)]
    #[test]
    fn restore_deny_list_matches_by_identity() {
        // `/etc` exists on every Unix; its identity is in the list whatever
        // name reaches it.
        let list = deny_list();
        assert!(list.denies_by_identity(Path::new("/etc/passwd")));
        let tmp = std::env::temp_dir();
        assert!(!list.denies_by_identity(&tmp.join("prx-sd-not-there")));
    }
}
