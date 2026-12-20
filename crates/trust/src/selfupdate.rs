//! Self-updating applications in the users' homes (Lead decision
//! 2026-12-15).
//!
//! An application installed by hand in a home (a browser or IDE tarball, a
//! toolbox that installs and updates IDEs) replaces its own code when it
//! updates. Its code was learned at the baseline, but the new files have no
//! trusted record, and a trusted program that maps an untrusted object is
//! hijacked (H-1): after its first update the application would run
//! governed and be refused its own profile.
//!
//! A code file a trusted, non-governed process writes, creates, moves or
//! changes inside the application folder of its own executable is learned
//! as that application's successor (`learned`, origin `SelfUpdate`):
//!
//! - the folder is the directory of the writer's executable, or its parent
//!   when that directory is `bin`, `sbin` or `libexec`; it lies strictly
//!   inside a home and is not one of the home's shared directories
//!   ([`SHARED_DIRS`]);
//! - the writer carries none of [`WRITER_EXCLUDED`]: interpreters, shells,
//!   package managers, fetchers, browsers, mail clients, archive tools and
//!   toolchains write content that is not the application's own update
//!   (`pip` or `npm -g` into their prefix, a download saved there);
//! - every directory from the home down to the file, and the file, belong
//!   to the home's owner and are writable by nobody else; the file has one
//!   link and no download origin attribute;
//! - no governed process wrote the object, no writer holds it open, and the
//!   write generation holds across the insert, as for packages.
//!
//! The service checks that the writer's own executable is trusted.

use std::fs::File;
use std::path::{Component, Path, PathBuf};

use crate::baseline::ScanOutcome;
use crate::bounded::Sha256;
use crate::index::IndexError;
use crate::key::{FsTable, IdentityKey};
use crate::objsets::ObjectSets;
use crate::provenance::bits;
use crate::store::TrustStore;
use crate::writegen::WriteGenSource;

/// What [`learn`] did with a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Learn {
    /// Learned: its identity and identity bits.
    Learned(IdentityKey, u16),
    /// Not learned: the scanner flagged it.
    Detected,
    /// Not learned: not a successor (or it changed meanwhile).
    No,
}

/// Home directories shared by many programs: never an application folder.
pub const SHARED_DIRS: [&str; 16] = [
    ".local",
    ".local/bin",
    ".local/share",
    ".local/lib",
    ".local/state",
    ".config",
    ".cache",
    "bin",
    "Downloads",
    "Desktop",
    "Documents",
    "Applications",
    "tmp",
    ".var",
    ".var/app",
    "snap",
];

/// Identity bits of writers whose output is never an update of their own
/// application.
pub const WRITER_EXCLUDED: u16 =
    bits::INTERP | bits::SHELL | bits::PKGMGR | bits::PKGHELPER | bits::NETFETCH | bits::CMDSRV | bits::ORIGIN_ROLES;

/// Directory names whose parent is the application folder.
const EXE_DIRS: [&str; 3] = ["bin", "sbin", "libexec"];

/// The application folder of the executable at `exe` in `home`, when it
/// has one.
pub fn app_root(exe: &Path, home: &Path) -> Option<PathBuf> {
    let mut dir = exe.parent()?;
    if dir
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| EXE_DIRS.contains(&n))
    {
        dir = dir.parent()?;
    }
    let rel = dir.strip_prefix(home).ok()?;
    if rel.as_os_str().is_empty()
        || rel.components().any(|c| !matches!(c, Component::Normal(_)))
        || SHARED_DIRS.iter().any(|s| rel == Path::new(s))
    {
        return None;
    }
    Some(dir.to_path_buf())
}

/// Whether a trusted executable with identity bits `bits` may update its
/// folder.
pub const fn writer_eligible(bits: u16) -> bool {
    bits & WRITER_EXCLUDED == 0
}

/// Where a successor is learned.
#[derive(Debug, Clone, Copy)]
pub struct Folder<'a> {
    pub home: &'a Path,
    /// The application folder ([`app_root`]).
    pub root: &'a Path,
    /// The home's owner.
    pub owner: u32,
    /// The digest of the writer's executable, when its record has one.
    pub updater: Option<Sha256>,
}

/// Learns `file`, found at `path`, as a successor in `folder`. Returns its
/// identity and identity bits when it was recorded; `None` when it is not
/// eligible, already trusted, or changed while it was hashed.
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
pub fn learn(
    store: &TrustStore,
    table: &FsTable,
    sets: &ObjectSets,
    source: &dyn WriteGenSource,
    file: &File,
    path: &Path,
    folder: &Folder<'_>,
    scan: &dyn Fn(&File, &Path) -> ScanOutcome,
) -> Result<Learn, IndexError> {
    use std::os::unix::fs::{FileExt as _, MetadataExt as _};

    use crate::provenance::{Origin, Provenance, TrustClass, TrustReason};

    if path == folder.root || !path.starts_with(folder.root) || !folder.root.starts_with(folder.home) {
        return Ok(Learn::No);
    }
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != folder.owner || meta.mode() & 0o022 != 0 || meta.nlink() != 1 {
        return Ok(Learn::No);
    }
    let Some(parent) = path.parent() else {
        return Ok(Learn::No);
    };
    if !crate::baseline::owned_chain(folder.home, parent, folder.owner) {
        return Ok(Learn::No);
    }
    let mut head = [0u8; 4];
    let n = file.read_at(&mut head, 0).unwrap_or(0);
    if !crate::baseline::code_candidate(path, &meta, head.get(..n).unwrap_or_default())
        || crate::baseline::has_origin_url(file)
    {
        return Ok(Learn::No);
    }
    let Ok(before) = table.identity(file) else {
        return Ok(Learn::No);
    };
    if store.provenance(&before)?.is_some_and(|p| p.trust.is_trusted()) || store.gov_written(before.obj)?.is_some() {
        return Ok(Learn::No);
    }
    if crate::writegen::writers_open_or_unknown(source, file, before.obj) {
        return Ok(Learn::No);
    }
    let Some(gen_before) = crate::writegen::trust_generation(source, file, before.obj) else {
        return Ok(Learn::No);
    };
    let Ok(found) = crate::pkgdb::inspect(file) else {
        source.release_unused(file, before.obj);
        return Ok(Learn::No);
    };
    // The engine scans the descriptor that was keyed, as at the baseline: an
    // update the engine flags, or cannot finish, is not learned.
    let outcome = scan(file, path);
    if outcome != ScanOutcome::Clean || table.identity(file).ok() != Some(before) {
        source.release_unused(file, before.obj);
        return Ok(if outcome == ScanOutcome::Detected {
            Learn::Detected
        } else {
            Learn::No
        });
    }
    let origin = Origin::SelfUpdate {
        updater_exe: folder.updater.unwrap_or(crate::origin::UNKNOWN_EXE),
    };
    let mut p = Provenance::untrusted(origin, crate::now_ms(), path);
    p.sha256 = Some(found.digests.sha256);
    p.trust = TrustClass::Learned;
    p.reason = TrustReason::SelfUpdate;
    p.bits = sets.identity_bits(path, &found.needed);
    let id_bits = p.bits;
    if !crate::index::insert_by_generation(store, source, file, before, p, gen_before)? {
        return Ok(Learn::No);
    }
    // The object's earlier successor records (before a chmod or a rename
    // changed its change time) are gone with that identity.
    for (old, rec) in store.provenance_of_object(before.obj)? {
        if old != before && superseded(&rec) {
            store.update_provenance(old, |cur| cur.filter(|r| !superseded(r)))?;
        }
    }
    Ok(Learn::Learned(before, id_bits))
}

/// A successor record never executed: replaced by the object's next one.
#[cfg(unix)]
const fn superseded(rec: &crate::provenance::Provenance) -> bool {
    matches!(rec.origin, crate::provenance::Origin::SelfUpdate { .. }) && !rec.executed
}

/// No folder is learned on this platform.
#[cfg(not(unix))]
#[allow(clippy::too_many_arguments)]
pub fn learn(
    _store: &TrustStore,
    _table: &FsTable,
    _sets: &ObjectSets,
    _source: &dyn WriteGenSource,
    _file: &File,
    _path: &Path,
    _folder: &Folder<'_>,
    _scan: &dyn Fn(&File, &Path) -> ScanOutcome,
) -> Result<Learn, IndexError> {
    Ok(Learn::No)
}

#[cfg(all(test, unix))]
mod tests;
