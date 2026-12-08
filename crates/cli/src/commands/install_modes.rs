//! Modes of the trees `sd update` installs (P008 batch 2b-F, audit F4).
//!
//! GitHub's tarballs carry mode 0664 for files and 0775 for directories,
//! and earlier versions of `sd update` installed them with those modes. The
//! rule loader does not load a rule file another user can change, so every
//! `sd update` run strips the group and other write bits from the installed
//! `yara/` and `ioc/` trees, and such an install recovers without
//! `--force`.

use std::path::Path;

/// The trees of the data directory that `sd update` installs (repaired on
/// Unix only).
#[cfg(unix)]
const INSTALLED_TREES: [&str; 2] = ["yara", "ioc"];

/// Strip the group and other write bits from the installed trees below `data_dir`.
///
/// Every directory and regular file of the installed trees is changed; `data_dir` is the judged,
/// trusted data directory. Returns how many entries changed.
///
/// On Unix the trees are walked with directory descriptors: every entry is
/// opened relative to its parent without following a link, its mode comes
/// from `fstat` of that descriptor and is changed with `fchmod` on it, so a
/// link is never followed and never changed. Only entries owned by the
/// effective user are changed, and a directory owned by anyone else is not
/// entered. Failures are logged and the repair goes on.
#[cfg(unix)]
pub fn repair(data_dir: &Path) -> u64 {
    use prx_sd_safefs::fsat;

    let euid = fsat::effective_uid();
    let walked = match fsat::walk(data_dir, euid) {
        Ok(walked) if walked.missing.is_empty() => walked,
        Ok(_) => return 0,
        Err(e) => {
            tracing::warn!(error = %e, "cannot open the data directory to repair the modes of installed rules");
            return 0;
        }
    };
    let mut changed = 0;
    for tree in INSTALLED_TREES {
        let name = std::ffi::OsStr::new(tree);
        match fsat::entry_kind(&walked.deepest, name) {
            Ok(fsat::EntryKind::Directory) => {}
            _ => continue,
        }
        match fsat::open_existing_dir(&walked.deepest, name, euid) {
            Ok(dir) => changed += repair_dir(&dir, Path::new(tree), 0, euid),
            Err(e) => tracing::warn!(tree, error = %e, "cannot open an installed tree to repair its modes"),
        }
    }
    if changed > 0 {
        tracing::info!(
            changed,
            "removed group and other write permission from installed rule files"
        );
    }
    changed
}

/// No modes to repair on this platform.
#[cfg(not(unix))]
pub const fn repair(_data_dir: &Path) -> u64 {
    0
}

/// Deepest level below an installed tree that is repaired.
#[cfg(unix)]
const MAX_DEPTH: usize = 64;

/// `fchmod` of `file` to `mode` without the group and other write bits,
/// when it has either; whether it changed.
#[cfg(unix)]
fn strip_write(file: &std::fs::File, mode: u32, rel: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    if mode & 0o022 == 0 {
        return false;
    }
    match file.set_permissions(std::fs::Permissions::from_mode(mode & 0o7755)) {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(entry = ?rel, error = %e, "cannot remove group and other write permission");
            false
        }
    }
}

/// Repair `dir` (at `rel` below the data directory) and everything below
/// it.
#[cfg(unix)]
fn repair_dir(dir: &prx_sd_safefs::fsat::Dir, rel: &Path, depth: usize, euid: u32) -> u64 {
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::MetadataExt as _;

    use prx_sd_safefs::fsat::{self, EntryKind};

    let mut changed = 0;
    // Only what this user owns is changed, and a directory owned by anyone
    // else is not entered: the loader does not read it either (audit FU-4).
    if dir.uid() != euid {
        return 0;
    }
    if dir.mode() & 0o022 != 0 {
        // `fchmod` on the held descriptor, through a duplicate of it.
        match dir.as_fd().try_clone_to_owned() {
            Ok(fd) => changed += u64::from(strip_write(&std::fs::File::from(fd), dir.mode(), rel)),
            Err(e) => tracing::warn!(entry = ?rel, error = %e, "cannot repair the mode of a directory"),
        }
    }
    let names = match fsat::list_names(dir) {
        Ok(names) => names,
        Err(e) => {
            tracing::warn!(entry = ?rel, error = %e, "cannot list an installed directory");
            return changed;
        }
    };
    for name in &names {
        let at = rel.join(name);
        match fsat::entry_kind(dir, name) {
            Ok(EntryKind::Directory) if depth < MAX_DEPTH => match fsat::open_existing_dir(dir, name, euid) {
                Ok(sub) => changed += repair_dir(&sub, &at, depth + 1, euid),
                Err(e) => tracing::warn!(entry = ?at, error = %e, "cannot open an installed directory"),
            },
            Ok(EntryKind::RegularFile) => match fsat::open_file_nofollow(dir, name) {
                Ok(file) => match file.metadata() {
                    Ok(meta) if meta.is_file() && meta.uid() == euid => {
                        changed += u64::from(strip_write(&file, meta.mode(), &at));
                    }
                    Ok(_) => {}
                    Err(e) => tracing::warn!(entry = ?at, error = %e, "cannot inspect an installed file"),
                },
                Err(e) => tracing::warn!(entry = ?at, error = %e, "cannot open an installed file"),
            },
            // Links are never followed; other types are left alone.
            _ => {}
        }
    }
    changed
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::unwrap_used)]
    use std::os::unix::fs::PermissionsExt as _;

    use super::*;

    fn mode(path: &Path) -> u32 {
        std::fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
    }

    fn chmod(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn repair_strips_group_and_other_write_and_follows_no_link() {
        let dir = tempfile::tempdir().unwrap();
        let dd = dir.path();
        let outside = tempfile::tempdir().unwrap();
        let victim = outside.path().join("victim.yar");
        std::fs::write(&victim, "rule V { condition: false }").unwrap();
        chmod(&victim, 0o666);
        std::fs::create_dir_all(dd.join("yara/feed")).unwrap();
        std::fs::create_dir_all(dd.join("ioc")).unwrap();
        std::fs::create_dir_all(dd.join("yara-local")).unwrap();
        for (rel, m) in [
            ("yara/feed/a.yar", 0o664),
            ("yara/feed/b.yar", 0o646),
            ("yara/c.yar", 0o755),
            ("ioc/list.txt", 0o666),
            ("yara-local/mine.yar", 0o664),
        ] {
            std::fs::write(dd.join(rel), "x").unwrap();
            chmod(&dd.join(rel), m);
        }
        std::os::unix::fs::symlink(&victim, dd.join("yara/feed/link.yar")).unwrap();
        chmod(&dd.join("yara/feed"), 0o775);
        chmod(&dd.join("yara"), 0o777);

        assert_eq!(repair(dd), 5);
        assert_eq!(mode(&dd.join("yara")), 0o755);
        assert_eq!(mode(&dd.join("yara/feed")), 0o755);
        assert_eq!(mode(&dd.join("yara/feed/a.yar")), 0o644);
        assert_eq!(mode(&dd.join("yara/feed/b.yar")), 0o644);
        assert_eq!(mode(&dd.join("yara/c.yar")), 0o755, "only the write bits are removed");
        assert_eq!(mode(&dd.join("ioc/list.txt")), 0o644);
        assert_eq!(mode(&victim), 0o666, "a link is not followed");
        assert_eq!(
            mode(&dd.join("yara-local/mine.yar")),
            0o664,
            "user rules are not installed trees"
        );
        assert_eq!(repair(dd), 0, "nothing left to repair");
    }

    #[test]
    fn repair_of_a_data_dir_without_installed_trees_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(repair(dir.path()), 0);
        assert_eq!(repair(&dir.path().join("absent")), 0);
        // An installed tree that is a link is not followed.
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("x.yar"), "x").unwrap();
        chmod(&outside.path().join("x.yar"), 0o666);
        std::os::unix::fs::symlink(outside.path(), dir.path().join("yara")).unwrap();
        assert_eq!(repair(dir.path()), 0);
        assert_eq!(mode(&outside.path().join("x.yar")), 0o666);
    }

    /// As root: entries another user owns are left alone (the premise needs
    /// `chown`).
    #[test]
    fn repair_changes_only_what_the_effective_user_owns() {
        if prx_sd_safefs::fsat::effective_uid() != 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let dd = dir.path();
        std::fs::create_dir_all(dd.join("yara/theirs")).unwrap();
        for rel in ["yara/mine.yar", "yara/foreign.yar", "yara/theirs/inner.yar"] {
            std::fs::write(dd.join(rel), "x").unwrap();
            chmod(&dd.join(rel), 0o664);
        }
        chmod(&dd.join("yara/theirs"), 0o775);
        for rel in ["yara/foreign.yar", "yara/theirs"] {
            std::os::unix::fs::chown(dd.join(rel), Some(1000), None).unwrap();
        }
        assert_eq!(repair(dd), 1);
        assert_eq!(mode(&dd.join("yara/mine.yar")), 0o644);
        assert_eq!(mode(&dd.join("yara/foreign.yar")), 0o664);
        assert_eq!(mode(&dd.join("yara/theirs")), 0o775);
        assert_eq!(mode(&dd.join("yara/theirs/inner.yar")), 0o664, "not entered");
    }
}
