//! When the installed packages must be indexed again: a fingerprint of the
//! package databases (change time and size of each database file), saved
//! after each import and compared about every 5 s. A change is imported
//! once the databases have been quiet for [`QUIET`], so a running
//! transaction is not indexed half-way.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// How long the databases must stay unchanged before an import.
pub const QUIET: Duration = Duration::from_secs(10);

/// The package database files and directories under the root: dpkg, the
/// two rpm database locations, pacman's local database, apk.
pub const DATABASES: [&str; 5] = [
    "var/lib/dpkg/status",
    "var/lib/rpm",
    "usr/lib/sysimage/rpm",
    "var/lib/pacman/local",
    "lib/apk/db/installed",
];

/// Change time (ns) and size of every database file, by path.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fingerprint {
    pub files: Vec<(String, i64, u64)>,
}

#[cfg(unix)]
fn stamp(path: &Path) -> Option<(i64, u64)> {
    use std::os::unix::fs::MetadataExt as _;
    let md = std::fs::symlink_metadata(path).ok()?;
    Some((
        md.ctime().saturating_mul(1_000_000_000).saturating_add(md.ctime_nsec()),
        md.size(),
    ))
}

#[cfg(not(unix))]
fn stamp(path: &Path) -> Option<(i64, u64)> {
    let md = std::fs::symlink_metadata(path).ok()?;
    Some((0, md.len()))
}

/// The fingerprint of the databases under `root`. A directory counts with
/// itself and its direct entries (the rpm databases are several files;
/// pacman adds and removes one directory per package).
pub fn fingerprint(root: &Path, homes: &[PathBuf]) -> Fingerprint {
    let mut files = Vec::new();
    for rel in DATABASES {
        let path = root.join(rel);
        let Some(top) = stamp(&path) else { continue };
        files.push((rel.to_string(), top.0, top.1));
        if path.is_dir()
            && let Ok(entries) = std::fs::read_dir(&path)
        {
            let mut inner: Vec<(String, i64, u64)> = entries
                .filter_map(Result::ok)
                .filter_map(|e| {
                    let (ctime, size) = stamp(&e.path())?;
                    Some((format!("{rel}/{}", e.file_name().to_string_lossy()), ctime, size))
                })
                .collect();
            inner.sort();
            files.extend(inner);
        }
    }
    // A Flatpak update deploys a new commit and moves its `active` link,
    // in the system installation or a user's own.
    let user = homes
        .iter()
        .flat_map(|h| prx_sd_trust::baseline::flatpak_deployments_in(&h.join(prx_sd_trust::baseline::FLATPAK_USER)));
    files.extend(
        prx_sd_trust::baseline::flatpak_deployments(root)
            .into_iter()
            .chain(user)
            .map(|d| (d.strip_prefix(root).unwrap_or(&d).to_string_lossy().into_owned(), 0, 0)),
    );
    Fingerprint { files }
}

/// Where the fingerprint of the last import is kept.
pub fn stamp_path(data_dir: &Path) -> PathBuf {
    data_dir.join("trust-pkgdb.json")
}

/// The fingerprint saved at the last import; `None` when there is none or
/// it cannot be read.
pub fn load(path: &Path) -> Option<Fingerprint> {
    let file = prx_sd_safefs::ops::read_regular_file(path, 1 << 20).ok()??;
    serde_json::from_slice(&file.bytes).ok()
}

/// Saves the fingerprint of an import (root-only file).
pub fn save(path: &Path, fp: &Fingerprint) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec(fp)?;
    prx_sd_safefs::ops::write_file_atomically(
        path,
        &bytes,
        prx_sd_safefs::ops::WriteAttrs {
            mode: prx_sd_safefs::ops::ModeRule::Fixed(0o600),
            owner: prx_sd_safefs::ops::OwnerRule::Process,
        },
    )?;
    Ok(())
}

/// Debounces database changes.
#[derive(Debug)]
pub struct Watch {
    imported: Option<Fingerprint>,
    seen: Option<(Fingerprint, Instant)>,
}

impl Watch {
    /// `imported`: the fingerprint of the last import, if known.
    pub const fn new(imported: Option<Fingerprint>) -> Self {
        Self { imported, seen: None }
    }

    /// Whether to import now, given the fingerprint read at `now`: it
    /// differs from the last import and has not changed for [`QUIET`].
    pub fn due(&mut self, current: Fingerprint, now: Instant) -> bool {
        if self.imported.as_ref() == Some(&current) {
            self.seen = None;
            return false;
        }
        match &self.seen {
            Some((fp, since)) if *fp == current => now.duration_since(*since) >= QUIET,
            _ => {
                self.seen = Some((current, now));
                false
            }
        }
    }

    /// Records an import of `fp`.
    pub fn imported(&mut self, fp: Fingerprint) {
        self.imported = Some(fp);
        self.seen = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(n: i64) -> Fingerprint {
        Fingerprint {
            files: vec![("var/lib/dpkg/status".into(), n, 10)],
        }
    }

    #[test]
    fn watch_imports_a_change_once_it_is_quiet() {
        let t0 = Instant::now();
        let mut w = Watch::new(Some(fp(1)));
        assert!(!w.due(fp(1), t0));
        assert!(!w.due(fp(2), t0));
        assert!(!w.due(fp(2), t0 + QUIET / 2));
        // Changed again: the quiet period restarts.
        assert!(!w.due(fp(3), t0 + QUIET));
        assert!(!w.due(fp(3), t0 + QUIET + QUIET / 2));
        assert!(w.due(fp(3), t0 + QUIET * 2));
        w.imported(fp(3));
        assert!(!w.due(fp(3), t0 + QUIET * 5));
        // Nothing imported yet: the first look starts the quiet period.
        let mut fresh = Watch::new(None);
        assert!(!fresh.due(fp(1), t0));
        assert!(fresh.due(fp(1), t0 + QUIET));
    }

    #[test]
    fn fingerprint_follows_database_files_and_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        assert_eq!(fingerprint(root, &[]), Fingerprint::default());
        std::fs::create_dir_all(root.join("var/lib/dpkg")).unwrap();
        std::fs::write(root.join("var/lib/dpkg/status"), b"Package: a\n").unwrap();
        std::fs::create_dir_all(root.join("var/lib/rpm")).unwrap();
        std::fs::write(root.join("var/lib/rpm/rpmdb.sqlite"), b"x").unwrap();
        let first = fingerprint(root, &[]);
        let names: Vec<&str> = first.files.iter().map(|(n, _, _)| n.as_str()).collect();
        assert_eq!(
            names,
            ["var/lib/dpkg/status", "var/lib/rpm", "var/lib/rpm/rpmdb.sqlite"]
        );
        std::fs::write(root.join("var/lib/dpkg/status"), b"Package: a\nPackage: b\n").unwrap();
        assert_ne!(fingerprint(root, &[]), first);

        // A Flatpak update: a new commit and its `active` link.
        let branch = root.join("var/lib/flatpak/app/org.example.App/x86_64/stable");
        let (old, new) = ("a".repeat(64), "b".repeat(64));
        std::fs::create_dir_all(branch.join(&old).join("files")).unwrap();
        std::fs::create_dir_all(branch.join(&new).join("files")).unwrap();
        std::os::unix::fs::symlink(&old, branch.join("active")).unwrap();
        let before = fingerprint(root, &[]);
        std::fs::remove_file(branch.join("active")).unwrap();
        std::os::unix::fs::symlink(&new, branch.join("active")).unwrap();
        assert_ne!(fingerprint(root, &[]), before);

        let path = stamp_path(root);
        assert_eq!(load(&path), None);
        save(&path, &first).unwrap();
        assert_eq!(load(&path), Some(first));
    }
}
