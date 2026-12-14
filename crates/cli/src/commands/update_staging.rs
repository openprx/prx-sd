//! Update staging inside the data directory (P008 batch 2 design 4.6).
//!
//! The downloaded tarball is unpacked into a fresh `.update-staging-*`
//! directory (mode `0700`) inside the data directory, never into the system
//! temporary directory, so a root monitor watching `/tmp` does not scan and
//! delete the rules mid-update. Extraction is normalised (audit P2-6): only
//! regular files and directories are written, with fixed modes; links,
//! devices and FIFOs are rejected and counted. Leftovers of an interrupted
//! update are removed descriptor-relative and only when they are directories
//! of the effective user (audit P2-5).

use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
#[cfg(unix)]
use prx_sd_core::exclusions::staging_dir_age;
use prx_sd_core::exclusions::{STAGING_MAX_AGE, STAGING_PREFIX};

/// Mode of the staging directory itself.
#[cfg(unix)]
const STAGING_ROOT_MODE: u32 = 0o700;
/// Mode of every extracted directory.
const DIR_MODE: u32 = 0o755;
/// Mode of every extracted file.
const FILE_MODE: u32 = 0o644;

/// What a normalised extraction did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ExtractReport {
    pub files: usize,
    pub dirs: usize,
    /// Entries refused: links, devices, FIFOs, unknown types, and paths
    /// that are absolute or leave the destination.
    pub rejected: usize,
}

/// Name of the lock file inside a staging directory: the run that created
/// the directory holds an exclusive lock on it until the update ends, so
/// another run's cleanup leaves the directory alone (audit F6).
pub const STAGING_LOCK: &str = ".lock";

/// The staging directory of this run, locked while it exists.
#[derive(Debug)]
pub struct Staging {
    /// Holds the exclusive lock on [`STAGING_LOCK`]; closed before the
    /// directory is removed.
    _lock: File,
    dir: tempfile::TempDir,
}

impl Staging {
    /// The staging directory.
    pub fn path(&self) -> &Path {
        self.dir.path()
    }
}

/// A fresh staging directory in `data_dir` (mode `0700`), locked by this
/// run and removed when dropped.
pub fn staging_dir(data_dir: &Path) -> Result<Staging> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(STAGING_PREFIX);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        builder.permissions(fs::Permissions::from_mode(STAGING_ROOT_MODE));
    }
    let dir = builder
        .tempdir_in(data_dir)
        .context("failed to create the update staging directory")?;
    let lock = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dir.path().join(STAGING_LOCK))
        .context("failed to create the update staging lock")?;
    lock.try_lock()
        .map_err(|e| anyhow::anyhow!("failed to lock the update staging directory: {e}"))?;
    Ok(Staging { _lock: lock, dir })
}

/// Whether `lock`, the lock file of a staging directory, is held by another
/// run. An error other than "held" counts as held: the directory is left
/// alone.
fn lock_held(lock: &File) -> bool {
    match lock.try_lock() {
        Ok(()) => false,
        Err(fs::TryLockError::WouldBlock) => true,
        Err(fs::TryLockError::Error(e)) => {
            tracing::debug!(error = %e, "staging lock not readable; directory left in place");
            true
        }
    }
}

/// What to do with one tar entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EntryAction {
    File,
    Dir,
    /// Archive metadata (extended headers, long names): nothing to write.
    Ignore,
    Reject,
}

fn entry_action(kind: tar::EntryType) -> EntryAction {
    if kind.is_file() {
        EntryAction::File
    } else if kind.is_dir() {
        EntryAction::Dir
    } else if kind.is_pax_global_extensions()
        || kind.is_pax_local_extensions()
        || kind.is_gnu_longname()
        || kind.is_gnu_longlink()
    {
        EntryAction::Ignore
    } else {
        EntryAction::Reject
    }
}

/// `path` as a relative path of plain names only; `None` for an absolute
/// path, a `..` component, or an empty path.
fn plain_relative(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(name) => out.push(name),
            Component::CurDir => {}
            _ => return None,
        }
    }
    (!out.as_os_str().is_empty()).then_some(out)
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)] // modes exist on Unix only
const fn set_mode(_path: &Path, _mode: u32) -> io::Result<()> {
    Ok(())
}

/// Create the directories of `rel` below `dest`, each `0755`, never
/// through a link.
fn make_dirs(dest: &Path, rel: &Path) -> Result<()> {
    let mut current = dest.to_path_buf();
    for name in rel.components() {
        current.push(name);
        match fs::symlink_metadata(&current) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => anyhow::bail!("{} exists and is not a directory", current.display()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&current).with_context(|| format!("failed to create {}", current.display()))?;
                set_mode(&current, DIR_MODE)?;
            }
            Err(e) => return Err(e).with_context(|| format!("failed to inspect {}", current.display())),
        }
    }
    Ok(())
}

/// Write `content` as the new regular file `path`, mode `0644`.
fn write_file(path: &Path, content: &mut impl Read) -> Result<()> {
    if fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file()) {
        // A later entry with the same name replaces the earlier one.
        fs::remove_file(path)?;
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(FILE_MODE);
    }
    let mut file: File = options
        .open(path)
        .with_context(|| format!("failed to create {}", path.display()))?;
    io::copy(content, &mut file).with_context(|| format!("failed to write {}", path.display()))?;
    set_mode(path, FILE_MODE)?;
    Ok(())
}

/// Unpack `archive` into `dest` one entry at a time: regular files (`0644`)
/// and directories (`0755`) only, whatever the header says (audit P2-6).
pub fn extract_normalised<R: Read>(archive: &mut tar::Archive<R>, dest: &Path) -> Result<ExtractReport> {
    let mut report = ExtractReport::default();
    for entry in archive.entries().context("failed to read signatures tarball")? {
        let mut entry = entry.context("failed to read a tarball entry")?;
        let action = entry_action(entry.header().entry_type());
        if action == EntryAction::Ignore {
            continue;
        }
        let rel = entry.path().ok().and_then(|p| plain_relative(&p));
        let (Some(rel), false) = (rel, action == EntryAction::Reject) else {
            tracing::debug!(path = ?entry.path().ok(), "tarball entry rejected");
            report.rejected += 1;
            continue;
        };
        if action == EntryAction::Dir {
            make_dirs(dest, &rel)?;
            report.dirs += 1;
        } else {
            if let Some(parent) = rel.parent() {
                make_dirs(dest, parent)?;
            }
            write_file(&dest.join(&rel), &mut entry)?;
            report.files += 1;
        }
    }
    Ok(report)
}

/// Replace the tree `name` of the data directory `data_dir` with `src`, a
/// directory unpacked inside `staging`. The live tree, when there is one, is
/// first moved into `staging` (and removed with it), then `src` is moved
/// into its place; both are renames inside the data directory. The result is
/// exactly the downloaded tree, so a file withdrawn upstream is gone, as with
/// the SDK's update job (audit 2026-12-14 A03). A link, or anything other
/// than a directory, at the live name is refused and left in place; when the
/// second rename fails, the first is undone.
pub fn replace_tree(staging: &Staging, src: &Path, data_dir: &Path, name: &str) -> Result<()> {
    let live = data_dir.join(name);
    let old = staging.path().join(format!("previous-{name}"));
    let had_live = match fs::symlink_metadata(&live) {
        Ok(meta) if meta.file_type().is_symlink() => {
            anyhow::bail!("{} is a symbolic link; not replaced", live.display())
        }
        Ok(meta) if meta.is_dir() => true,
        Ok(_) => anyhow::bail!("{} is not a directory; not replaced", live.display()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e).with_context(|| format!("failed to inspect {}", live.display())),
    };
    if had_live {
        fs::rename(&live, &old).with_context(|| format!("failed to move {} aside", live.display()))?;
    }
    if let Err(e) = fs::rename(src, &live) {
        if had_live && let Err(undo) = fs::rename(&old, &live) {
            tracing::error!(error = %undo, path = ?live, "cannot move the previous signature tree back");
        }
        return Err(e).with_context(|| format!("failed to install {}", live.display()));
    }
    Ok(())
}

/// Whether a leftover staging entry is removed (design 4.6): a directory
/// (never a link) owned by the effective user.
pub const fn stale_staging_removable(is_dir: bool, is_link: bool, owner: u32, euid: u32) -> bool {
    is_dir && !is_link && owner == euid
}

/// Whether `name` is the name of a staging directory.
fn is_staging_name(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .is_some_and(|n| n.starts_with(STAGING_PREFIX) && n.len() > STAGING_PREFIX.len())
}

/// Deepest directory level removed below a staging directory; deeper trees
/// are left in place.
#[cfg(unix)]
const MAX_REMOVE_DEPTH: usize = 64;

/// Remove the contents of `dir` and then `name` itself from `parent`,
/// descriptor-relative; links inside are removed as names, never followed.
#[cfg(unix)]
fn remove_tree(
    parent: &prx_sd_safefs::fsat::Dir,
    name: &std::ffi::OsStr,
    dir: &prx_sd_safefs::fsat::Dir,
    depth: usize,
    euid: u32,
) -> io::Result<bool> {
    use prx_sd_safefs::fsat::{self, EntryKind};
    if depth > MAX_REMOVE_DEPTH {
        return Ok(false);
    }
    for child in fsat::list_names(dir)? {
        match fsat::entry_kind(dir, &child)? {
            EntryKind::Directory => match fsat::open_existing_dir(dir, &child, euid) {
                Ok(sub) => {
                    remove_tree(dir, &child, &sub, depth + 1, euid)?;
                }
                Err(e) => tracing::debug!(error = %e, "staging entry changed during cleanup"),
            },
            EntryKind::Missing => {}
            _ => fsat::unlink_file(dir, &child)?,
        }
    }
    fsat::remove_dir_if_same(parent, name, dir)
}

/// Remove staging directories an interrupted update left in `data_dir`;
/// see [`cleanup_stale_staging_at`].
pub fn cleanup_stale_staging(data_dir: &Path) -> Result<usize> {
    cleanup_stale_staging_at(data_dir, SystemTime::now())
}

/// Remove staging directories an interrupted update left in `data_dir`,
/// judged at `now`. Returns how many were removed. Only directories owned
/// by the effective user, older than the staging bound, and whose lock no
/// running update holds are removed (audit F6); a link with a staging name
/// is left in place and logged. Every step is relative to descriptors of
/// the directories that were checked, never by path (design 4.6, audit
/// P2-5).
#[cfg(unix)]
pub fn cleanup_stale_staging_at(data_dir: &Path, now: SystemTime) -> Result<usize> {
    use prx_sd_safefs::fsat::{self, EntryKind};
    let euid = fsat::effective_uid();
    let walked = fsat::walk(data_dir, euid).context("failed to open the data directory")?;
    anyhow::ensure!(walked.missing.is_empty(), "data directory missing");
    let parent = walked.deepest;
    let mut removed = 0;
    for name in fsat::list_names(&parent)? {
        if !is_staging_name(&name) {
            continue;
        }
        let kind = fsat::entry_kind(&parent, &name)?;
        if kind == EntryKind::Symlink {
            tracing::warn!(name = ?name, "link with an update staging name left in place");
            continue;
        }
        if kind != EntryKind::Directory {
            continue;
        }
        let dir = match fsat::open_existing_dir(&parent, &name, euid) {
            Ok(dir) => dir,
            Err(e) => {
                tracing::debug!(name = ?name, error = %e, "staging directory changed during cleanup");
                continue;
            }
        };
        if !stale_staging_removable(true, false, dir.uid(), euid) {
            tracing::warn!(name = ?name, owner = dir.uid(), "staging directory of another user left in place");
            continue;
        }
        if !staging_expired(staging_dir_age(&dir, now)) {
            tracing::debug!(name = ?name, "staging directory younger than the bound left in place");
            continue;
        }
        // Held for the removal, so a run starting now cannot take it over.
        let lock = match fsat::open_file_nofollow(&dir, std::ffi::OsStr::new(STAGING_LOCK)) {
            Ok(lock) if lock.metadata().is_ok_and(|m| m.is_file()) => Some(lock),
            Ok(_) => {
                tracing::warn!(name = ?name, "staging lock is not a regular file; directory left in place");
                continue;
            }
            Err(fsat::OpenFileError::Missing) => None,
            Err(e) => {
                tracing::debug!(name = ?name, error = %e, "staging lock not readable; directory left in place");
                continue;
            }
        };
        if lock.as_ref().is_some_and(lock_held) {
            tracing::info!(name = ?name, "staging directory in use by another update left in place");
            continue;
        }
        if remove_tree(&parent, &name, &dir, 0, euid)? {
            removed += 1;
        }
    }
    Ok(removed)
}

/// Whether a staging directory of this age may be removed: older than the
/// bound within which a running update may still use it. An unknown age
/// keeps the directory.
const fn staging_expired(age: Option<Duration>) -> bool {
    match age {
        Some(age) => age.as_secs() >= STAGING_MAX_AGE.as_secs(),
        None => false,
    }
}

/// Remove staging directories an interrupted update left in `data_dir`
/// (path-based: no descriptor-relative primitives on this platform; links
/// and reparse points are left in place).
#[cfg(not(unix))]
pub fn cleanup_stale_staging_at(data_dir: &Path, now: SystemTime) -> Result<usize> {
    let mut removed = 0;
    for entry in fs::read_dir(data_dir)? {
        let entry = entry?;
        if !is_staging_name(&entry.file_name()) {
            continue;
        }
        let meta = fs::symlink_metadata(entry.path())?;
        if !stale_staging_removable(meta.is_dir(), meta.file_type().is_symlink(), 0, 0) {
            continue;
        }
        let age = meta.created().ok().and_then(|born| now.duration_since(born).ok());
        if !staging_expired(age) {
            continue;
        }
        if File::open(entry.path().join(STAGING_LOCK)).is_ok_and(|lock| lock_held(&lock)) {
            continue;
        }
        fs::remove_dir_all(entry.path())?;
        removed += 1;
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    /// A tar header for `path` of `kind` with mode `mode`; the name is
    /// written raw, so `..` and absolute names can be built.
    fn header(path: &str, kind: tar::EntryType, mode: u32, size: u64) -> tar::Header {
        let mut h = tar::Header::new_ustar();
        let name = &mut h.as_old_mut().name;
        name[..path.len()].copy_from_slice(path.as_bytes());
        h.set_entry_type(kind);
        h.set_mode(mode);
        h.set_size(size);
        h.set_cksum();
        h
    }

    fn tarball() -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        let body = b"rule Staged { condition: false }";
        let size = body.len() as u64;
        b.append(&header("root/", tar::EntryType::Directory, 0o777, 0), io::empty())
            .unwrap();
        b.append(&header("root/yara/", tar::EntryType::Directory, 0o700, 0), io::empty())
            .unwrap();
        b.append(
            &header("root/yara/a.yar", tar::EntryType::Regular, 0o777, size),
            &body[..],
        )
        .unwrap();
        b.append(
            &header("root/ioc/list.txt", tar::EntryType::Regular, 0o4755, size),
            &body[..],
        )
        .unwrap();
        let mut link = header("root/yara/link.yar", tar::EntryType::Symlink, 0o777, 0);
        link.set_link_name("/etc/passwd").unwrap();
        link.set_cksum();
        b.append(&link, io::empty()).unwrap();
        let mut hard = header("root/yara/hard.yar", tar::EntryType::Link, 0o644, 0);
        hard.set_link_name("root/yara/a.yar").unwrap();
        hard.set_cksum();
        b.append(&hard, io::empty()).unwrap();
        b.append(&header("root/dev", tar::EntryType::Char, 0o666, 0), io::empty())
            .unwrap();
        b.append(&header("root/fifo", tar::EntryType::Fifo, 0o666, 0), io::empty())
            .unwrap();
        b.append(
            &header("root/../escape.yar", tar::EntryType::Regular, 0o644, size),
            &body[..],
        )
        .unwrap();
        b.append(&header("/abs.yar", tar::EntryType::Regular, 0o644, size), &body[..])
            .unwrap();
        b.into_inner().unwrap()
    }

    #[test]
    fn update_extracts_inside_data_dir_with_normalised_modes() {
        let data = tempfile::tempdir().unwrap();
        let staging = staging_dir(data.path()).unwrap();
        assert_eq!(staging.path().parent(), Some(data.path()));
        let name = staging.path().file_name().unwrap().to_str().unwrap().to_string();
        assert!(name.starts_with(".update-staging-") && name.len() > STAGING_PREFIX.len());
        let bytes = tarball();
        let report = extract_normalised(&mut tar::Archive::new(&bytes[..]), staging.path()).unwrap();
        assert_eq!(
            report,
            ExtractReport {
                files: 2,
                dirs: 2,
                rejected: 6
            }
        );
        let root = staging.path().join("root");
        assert!(root.join("yara/a.yar").is_file());
        assert!(fs::symlink_metadata(root.join("yara/link.yar")).is_err());
        assert!(fs::symlink_metadata(root.join("yara/hard.yar")).is_err());
        assert!(fs::symlink_metadata(root.join("dev")).is_err());
        assert!(fs::symlink_metadata(root.join("fifo")).is_err());
        assert!(fs::symlink_metadata(staging.path().join("escape.yar")).is_err());
        assert!(fs::symlink_metadata(data.path().join("escape.yar")).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o7777;
            assert_eq!(mode(staging.path()), 0o700);
            assert_eq!(mode(&root), 0o755);
            assert_eq!(mode(&root.join("yara")), 0o755);
            assert_eq!(mode(&root.join("ioc")), 0o755, "created for a file entry");
            assert_eq!(mode(&root.join("yara/a.yar")), 0o644);
            assert_eq!(mode(&root.join("ioc/list.txt")), 0o644);
        }
        // The staging directory goes away when the update ends.
        let path = staging.path().to_path_buf();
        drop(staging);
        assert!(!path.exists());
    }

    #[test]
    fn entry_types_outside_files_and_dirs_are_rejected() {
        use tar::EntryType;
        assert_eq!(entry_action(EntryType::Regular), EntryAction::File);
        assert_eq!(entry_action(EntryType::Directory), EntryAction::Dir);
        assert_eq!(entry_action(EntryType::XGlobalHeader), EntryAction::Ignore);
        for kind in [
            EntryType::Symlink,
            EntryType::Link,
            EntryType::Char,
            EntryType::Block,
            EntryType::Fifo,
            EntryType::GNUSparse,
        ] {
            assert_eq!(entry_action(kind), EntryAction::Reject, "{kind:?}");
        }
        assert_eq!(plain_relative(Path::new("a/./b")), Some(PathBuf::from("a/b")));
        assert_eq!(plain_relative(Path::new("a/../b")), None);
        assert_eq!(plain_relative(Path::new("/a")), None);
        assert_eq!(plain_relative(Path::new(".")), None);
    }

    /// The staged tree replaces the live one whole: a withdrawn file is
    /// gone, the old tree ends in the staging directory, and a link at the
    /// live name is refused and left in place.
    #[cfg(unix)]
    #[test]
    fn replace_tree_installs_exactly_the_staged_tree_and_refuses_a_link() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("data");
        fs::create_dir_all(data.join("yara/feed")).unwrap();
        fs::write(data.join("yara/feed/withdrawn.yar"), b"old").unwrap();
        fs::write(data.join("yara/kept.yar"), b"old").unwrap();

        let staging = staging_dir(&data).unwrap();
        let src = staging.path().join("root/yara");
        fs::create_dir_all(src.join("feed")).unwrap();
        fs::write(src.join("kept.yar"), b"new").unwrap();
        fs::write(src.join("feed/added.yar"), b"new").unwrap();
        replace_tree(&staging, &src, &data, "yara").unwrap();
        assert_eq!(fs::read(data.join("yara/kept.yar")).unwrap(), b"new");
        assert_eq!(fs::read(data.join("yara/feed/added.yar")).unwrap(), b"new");
        assert!(!data.join("yara/feed/withdrawn.yar").exists());
        assert!(staging.path().join("previous-yara/feed/withdrawn.yar").exists());

        // A first install: nothing to move aside.
        let src = staging.path().join("root/ioc");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("ips.txt"), b"192.0.2.1\n").unwrap();
        replace_tree(&staging, &src, &data, "ioc").unwrap();
        assert_eq!(fs::read(data.join("ioc/ips.txt")).unwrap(), b"192.0.2.1\n");

        // A link at the live name is neither followed nor replaced.
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("victim.yar"), b"victim").unwrap();
        fs::remove_dir_all(data.join("yara")).unwrap();
        std::os::unix::fs::symlink(&outside, data.join("yara")).unwrap();
        let src = staging.path().join("root2/yara");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("x.yar"), b"new").unwrap();
        assert!(replace_tree(&staging, &src, &data, "yara").is_err());
        assert!(
            fs::symlink_metadata(data.join("yara"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(outside.join("victim.yar")).unwrap(), b"victim");
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);
        drop(staging);
        assert_eq!(fs::read(outside.join("victim.yar")).unwrap(), b"victim");
    }

    #[cfg(unix)]
    #[test]
    fn stale_staging_cleanup_never_follows_link() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("d");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(data.join(".update-staging-old/root/yara/deep")).unwrap();
        fs::write(data.join(".update-staging-old/root/yara/deep/x.yar"), b"x").unwrap();
        fs::create_dir_all(outside.join("keep")).unwrap();
        fs::write(outside.join("keep/file"), b"keep").unwrap();
        // Links inside the leftover: removed as names, targets untouched.
        std::os::unix::fs::symlink(outside.join("keep"), data.join(".update-staging-old/root/dirlink")).unwrap();
        std::os::unix::fs::symlink(outside.join("keep/file"), data.join(".update-staging-old/filelink")).unwrap();
        // A link with a staging name: left in place.
        std::os::unix::fs::symlink(&outside, data.join(".update-staging-link")).unwrap();
        // Not staging names: untouched.
        fs::create_dir_all(data.join(".update-staging-")).unwrap();
        fs::create_dir_all(data.join("yara")).unwrap();
        assert_eq!(cleanup_stale_staging_at(&data, later()).unwrap(), 1);
        assert!(fs::symlink_metadata(data.join(".update-staging-old")).is_err());
        assert!(
            fs::symlink_metadata(data.join(".update-staging-link"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(outside.join("keep/file")).unwrap(), b"keep");
        assert!(data.join(".update-staging-").is_dir());
        assert!(data.join("yara").is_dir());
    }

    /// Two hours from now: every staging directory made by a test is older
    /// than the bound.
    fn later() -> SystemTime {
        SystemTime::now() + 2 * STAGING_MAX_AGE
    }

    #[cfg(unix)]
    #[test]
    fn stale_staging_cleanup_keeps_fresh_or_locked_directories() {
        // Audit F6: another run's staging directory survives the cleanup.
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("d");
        fs::create_dir_all(data.join(".update-staging-young/root")).unwrap();
        fs::create_dir_all(data.join(".update-staging-old/root")).unwrap();
        let running = staging_dir(&data).unwrap();
        assert!(running.path().join(STAGING_LOCK).is_file());
        // At once: everything is younger than the bound.
        assert_eq!(cleanup_stale_staging_at(&data, SystemTime::now()).unwrap(), 0);
        assert!(data.join(".update-staging-young").is_dir());
        // Later: unlocked leftovers go, the running update's directory stays.
        assert_eq!(cleanup_stale_staging_at(&data, later()).unwrap(), 2);
        assert!(running.path().is_dir());
        assert!(!data.join(".update-staging-young").exists());
        assert!(!data.join(".update-staging-old").exists());
        // Once that update ended (lock released, directory kept), it goes too.
        let kept = running.path().to_path_buf();
        let Staging { _lock: lock, dir } = running;
        drop(lock);
        let kept_dir = dir.keep();
        assert_eq!(kept_dir, kept);
        assert_eq!(cleanup_stale_staging_at(&data, later()).unwrap(), 1);
        assert!(!kept.exists());
        assert!(!staging_expired(None));
        assert!(!staging_expired(Some(Duration::from_secs(
            STAGING_MAX_AGE.as_secs() - 1
        ))));
        assert!(staging_expired(Some(STAGING_MAX_AGE)));
    }

    #[test]
    fn extracted_root_is_the_directory_beside_the_lock() {
        let data = tempfile::tempdir().unwrap();
        let staging = staging_dir(data.path()).unwrap();
        fs::create_dir(staging.path().join("prx-sd-signatures-main")).unwrap();
        assert_eq!(
            super::super::update::find_extracted_root(staging.path()).unwrap(),
            staging.path().join("prx-sd-signatures-main")
        );
    }

    #[test]
    fn stale_staging_cleanup_keeps_foreign_owner() {
        assert!(stale_staging_removable(true, false, 501, 501));
        assert!(stale_staging_removable(true, false, 0, 0));
        assert!(!stale_staging_removable(true, false, 0, 501), "root's directory");
        assert!(!stale_staging_removable(true, false, 502, 501), "another user's");
        assert!(!stale_staging_removable(true, false, 501, 0), "a user's, for root");
        assert!(!stale_staging_removable(true, true, 501, 501), "a link");
        assert!(!stale_staging_removable(false, false, 501, 501), "a file");
    }
}
