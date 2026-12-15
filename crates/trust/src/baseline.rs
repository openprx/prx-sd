//! The first-run baseline (design 1.1 `learned`, S1; P010 B6.2; F-4).
//!
//! The baseline indexes the installed packages (`package-verified`),
//! verifies the package caches into `pkgfile`, and learns the executables
//! and scripts of application locations that the scanner finds clean. It is
//! restricted (S1) to files whose change time precedes the baseline start,
//! in application locations only, never under downloads, temporary
//! directories, mail attachments or browser caches, and never a file that
//! carries `user.xdg.origin.url`.

use std::fs::File;
use std::path::{Path, PathBuf};

use crate::index::IndexError;
use crate::key::FsTable;
use crate::objsets::ObjectSets;
use crate::pkgdb::{self, IndexMode, IndexOptions};
use crate::provenance::{Origin, Provenance, TrustClass, TrustReason};
use crate::records::{BaselineRecord, Verdict};
use crate::store::TrustStore;

/// System application locations, relative to the root.
pub const SYSTEM_LOCATIONS: [&str; 5] = ["usr/local", "opt", "var/lib/flatpak/app", "snap", "var/lib/snapd/snap"];

/// Application locations in each home.
pub const HOME_LOCATIONS: [&str; 12] = [
    ".local/bin",
    "bin",
    "Applications",
    ".local/share/flatpak/app",
    ".pyenv",
    ".nvm",
    ".conda",
    "miniconda3",
    "anaconda3",
    ".rbenv",
    ".cargo/bin",
    "go/bin",
];

/// Never learned, relative to the root.
pub const SYSTEM_EXCLUSIONS: [&str; 4] = ["tmp", "var/tmp", "dev/shm", "var/cache"];

/// Never learned, relative to each home: downloads, mail attachments,
/// browser caches, trash.
pub const HOME_EXCLUSIONS: [&str; 13] = [
    "Downloads",
    ".cache",
    ".mozilla",
    ".thunderbird",
    ".local/share/evolution",
    ".local/share/Trash",
    "Mail",
    ".config/google-chrome",
    ".config/chromium",
    ".config/BraveSoftware",
    ".config/microsoft-edge",
    "snap/firefox",
    ".var/app",
];

/// The xattr browsers and download tools set on downloaded files.
pub const ORIGIN_URL_XATTR: &str = "user.xdg.origin.url";

/// File name extensions of code an interpreter or loader opens.
const CODE_EXTENSIONS: [&str; 18] = [
    "py", "pyc", "pyo", "rb", "pl", "pm", "js", "mjs", "cjs", "sh", "bash", "lua", "php", "jar", "so", "node", "tcl",
    "AppImage",
];

/// What the scanner says about one file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanOutcome {
    Clean,
    Detected,
    /// The scan could not complete (size limit, read error, timeout).
    Incomplete,
}

/// Options of a baseline run.
#[derive(Debug, Clone)]
pub struct BaselineOptions {
    /// `/`, or a directory standing in for it.
    pub root: PathBuf,
    /// Home directories (absolute, under `root`).
    pub homes: Vec<PathBuf>,
    /// The baseline start; a learned file's change time precedes it.
    pub started_ms: i64,
    pub id: u32,
    /// Largest file inspected for `learned`.
    pub max_file: u64,
    /// Owner a package file must have (root).
    pub package_owner_uid: u32,
    /// Index the installed packages and verify the package caches.
    pub packages: bool,
    /// sd's rpm directories (private keyring and empty home, under the
    /// data directory, in `security-tools`); `None` gives rpm packages no
    /// signed origin.
    pub rpm: Option<crate::rpm::RpmDirs>,
    /// B0-L2's answer on whether an rpm child ran ungoverned (wired at the
    /// integration step); `None` relies on the guard's own checks.
    pub child_governance: Option<std::sync::Arc<dyn crate::child::ChildGovernance>>,
    /// Write generations for the insertion protocol (TR-7, G1).
    pub write_gen: std::sync::Arc<dyn crate::writegen::WriteGenSource>,
}

impl BaselineOptions {
    /// The options for the running system.
    pub fn system(homes: Vec<PathBuf>, started_ms: i64, id: u32, rpm: Option<crate::rpm::RpmDirs>) -> Self {
        Self {
            root: PathBuf::from("/"),
            homes,
            started_ms,
            id,
            max_file: 256 << 20,
            package_owner_uid: 0,
            packages: true,
            rpm,
            child_governance: None,
            write_gen: crate::writegen::none(),
        }
    }
}

/// Whether a file carries `user.xdg.origin.url`.
pub type OriginProbe = fn(&File) -> bool;

/// The real probe: the attribute is present (any size).
#[cfg(unix)]
pub fn has_origin_url(file: &File) -> bool {
    match rustix::fs::fgetxattr_query(file, ORIGIN_URL_XATTR) {
        Ok(_) => true,
        Err(err) => err == rustix::io::Errno::RANGE,
    }
}

/// The real probe: no attributes on this platform.
#[cfg(not(unix))]
pub const fn has_origin_url(_file: &File) -> bool {
    false
}

fn excluded(opts: &BaselineOptions, path: &Path) -> bool {
    SYSTEM_EXCLUSIONS.iter().any(|e| path.starts_with(opts.root.join(e)))
        || opts
            .homes
            .iter()
            .any(|h| HOME_EXCLUSIONS.iter().any(|e| path.starts_with(h.join(e))))
}

/// The locations walked, existing ones only.
pub fn locations(opts: &BaselineOptions) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = SYSTEM_LOCATIONS.iter().map(|l| opts.root.join(l)).collect();
    for home in &opts.homes {
        out.extend(HOME_LOCATIONS.iter().map(|l| home.join(l)));
    }
    out.retain(|p| p.is_dir());
    out
}

/// The path as the system sees it (without the stand-in root).
fn system_path(opts: &BaselineOptions, path: &Path) -> PathBuf {
    path.strip_prefix(&opts.root)
        .map_or_else(|_| path.to_path_buf(), |rel| Path::new("/").join(rel))
}

#[cfg(unix)]
fn executable_bits(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
const fn executable_bits(_meta: &std::fs::Metadata) -> bool {
    false
}

/// Whether a file is code a loader or interpreter may run: ELF or `#!` by
/// its first bytes, executable bits, or a code file name.
pub fn code_candidate(path: &Path, meta: &std::fs::Metadata, head: &[u8]) -> bool {
    head.starts_with(b"\x7fELF") || head.starts_with(b"#!") || executable_bits(meta) || code_extension(path)
}

fn code_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| CODE_EXTENSIONS.contains(&e))
        || path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.contains(".so."))
}

/// Where the system-wide Flatpak installation lives, relative to the root.
pub const FLATPAK_SYSTEM: &str = "var/lib/flatpak";
/// Where a user's own Flatpak installation lives, relative to the home.
pub const FLATPAK_USER: &str = ".local/share/flatpak";

/// The `files` directories of the system Flatpak installation's active
/// deployments.
///
/// Every `{app,runtime}/<id>/<arch>/<branch>/active` link that names a commit directory beside it. No link other than `active` is
/// followed, and only to a commit name (64 hex digits).
pub fn flatpak_deployments(root: &Path) -> Vec<PathBuf> {
    flatpak_deployments_in(&root.join(FLATPAK_SYSTEM))
}

/// [`flatpak_deployments`] of the installation at `base`.
pub fn flatpak_deployments_in(base: &Path) -> Vec<PathBuf> {
    fn dirs(path: &Path) -> Vec<PathBuf> {
        let Ok(entries) = std::fs::read_dir(path) else {
            return Vec::new();
        };
        let mut out: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
            .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
            .map(|e| e.path())
            .collect();
        out.sort();
        out
    }
    let mut out = Vec::new();
    for kind in ["app", "runtime"] {
        for id in dirs(&base.join(kind)) {
            for arch in dirs(&id) {
                for branch in dirs(&arch) {
                    let Ok(target) = std::fs::read_link(branch.join("active")) else {
                        continue;
                    };
                    let Some(commit) = target
                        .to_str()
                        .filter(|t| t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()))
                    else {
                        continue;
                    };
                    let files = branch.join(commit).join("files");
                    if std::fs::symlink_metadata(&files).is_ok_and(|m| m.is_dir()) {
                        out.push(files);
                    }
                }
            }
        }
    }
    out
}

/// Whether every directory from `base` down to `dir` belongs to `owner` and
/// is writable by nobody else.
#[cfg(unix)]
pub(crate) fn owned_chain(base: &Path, dir: &Path, owner: u32) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let Ok(rest) = dir.strip_prefix(base) else {
        return false;
    };
    let mut at = base.to_path_buf();
    let mut ok = owned_dir(&at, owner);
    for c in rest.components() {
        at.push(c);
        ok = ok && owned_dir(&at, owner);
    }
    ok && std::fs::symlink_metadata(dir).is_ok_and(|m| m.uid() == owner)
}

#[cfg(unix)]
fn owned_dir(path: &Path, owner: u32) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir() && m.uid() == owner && m.mode() & 0o022 == 0)
}

/// Trusts the code files of the Flatpak installations' active deployments:
/// the system's, and each home's own.
///
/// They become `package-verified` with origin `AppStore("flatpak")` (Lead
/// decision 2026-12-15). Flatpak checks a commit's signature before
/// it deploys it, and the installation is root's: governed root may not
/// write it (`trust-anchors`), and a file a governed process ever wrote is
/// never trusted. Each file must be root's and writable by nobody else,
/// below directories that are, unchanged while it is hashed, with no writer
/// open. Files already trusted are not hashed again, so a run after an
/// update reads only what the update added.
#[cfg(unix)]
pub fn index_flatpak(
    store: &TrustStore,
    table: &FsTable,
    sets: &ObjectSets,
    opts: &BaselineOptions,
    rec: &mut BaselineRecord,
) -> Result<(), IndexError> {
    use std::os::unix::fs::MetadataExt as _;
    let mut installs = vec![(opts.root.join(FLATPAK_SYSTEM), opts.package_owner_uid, false)];
    for home in &opts.homes {
        // A user's installation is that user's; a governed process of the
        // user writing or linking into it makes the object `gov_written`.
        if let Ok(md) = std::fs::symlink_metadata(home) {
            installs.push((home.join(FLATPAK_USER), md.uid(), true));
        }
    }
    for (base, owner, user) in installs {
        index_flatpak_install(store, table, sets, opts, &base, owner, user, rec)?;
    }
    Ok(())
}

/// [`index_flatpak`] for the installation at `base`, owned by `owner`.
#[cfg(unix)]
#[allow(clippy::too_many_arguments)]
fn index_flatpak_install(
    store: &TrustStore,
    table: &FsTable,
    sets: &ObjectSets,
    opts: &BaselineOptions,
    base: &Path,
    owner: u32,
    user: bool,
    rec: &mut BaselineRecord,
) -> Result<(), IndexError> {
    use std::os::unix::fs::MetadataExt as _;
    for files in flatpak_deployments_in(base) {
        if !owned_chain(base, &files, owner) {
            continue;
        }
        let walker = walkdir::WalkDir::new(&files)
            .follow_links(false)
            .same_file_system(true)
            .into_iter()
            .filter_entry(|e| !e.file_type().is_dir() || owned_dir(e.path(), owner));
        for entry in walker.filter_map(Result::ok) {
            if !entry.file_type().is_file() {
                continue;
            }
            let Ok((file, meta)) = crate::fsutil::open_regular(entry.path()) else {
                continue;
            };
            if meta.uid() != owner || meta.mode() & 0o022 != 0 || (user && has_origin_url(&file)) {
                continue;
            }
            let mut head = [0u8; 4];
            let n = std::io::Read::read(&mut &file, &mut head).unwrap_or(0);
            if !code_candidate(entry.path(), &meta, head.get(..n).unwrap_or_default()) {
                continue;
            }
            trust_app_store_file(store, table, sets, opts, &file, entry.path(), rec)?;
        }
    }
    Ok(())
}

/// [`index_flatpak`] for one open code file.
#[cfg(unix)]
fn trust_app_store_file(
    store: &TrustStore,
    table: &FsTable,
    sets: &ObjectSets,
    opts: &BaselineOptions,
    file: &File,
    path: &Path,
    rec: &mut BaselineRecord,
) -> Result<(), IndexError> {
    let Ok(before) = table.identity(file) else {
        rec.skipped_incomplete += 1;
        return Ok(());
    };
    if store.provenance(&before)?.is_some_and(|p| p.trust.is_trusted()) {
        return Ok(());
    }
    rec.package_files += 1;
    if store.gov_written(before.obj)?.is_some() {
        rec.skipped_not_eligible += 1;
        return Ok(());
    }
    if crate::writegen::writers_open_or_unknown(&*opts.write_gen, file, before.obj) {
        rec.skipped_incomplete += 1;
        return Ok(());
    }
    let Some(gen_before) = crate::writegen::trust_generation(&*opts.write_gen, file, before.obj) else {
        rec.skipped_incomplete += 1;
        return Ok(());
    };
    let Ok(found) = pkgdb::inspect(file) else {
        rec.skipped_incomplete += 1;
        opts.write_gen.release_unused(file, before.obj);
        return Ok(());
    };
    if table.identity(file).ok() != Some(before) {
        rec.skipped_incomplete += 1;
        opts.write_gen.release_unused(file, before.obj);
        return Ok(());
    }
    let shown = system_path(opts, path);
    let store_name = crate::bounded::BoundedStr::truncated("flatpak");
    let mut p = Provenance::untrusted(Origin::AppStore { store: store_name }, crate::now_ms(), &shown);
    p.sha256 = Some(found.digests.sha256);
    p.trust = TrustClass::PackageVerified;
    p.reason = TrustReason::PackageVerified;
    p.bits = sets.identity_bits(&shown, &found.needed);
    if crate::index::insert_by_generation(store, &*opts.write_gen, file, before, p, gen_before)? {
        rec.package_verified += 1;
    } else {
        rec.skipped_incomplete += 1;
    }
    Ok(())
}

/// The scanner: it scans the content of the open descriptor it is given
/// (from offset 0), never the file by its path, so the identity recorded is
/// that of the bytes scanned (audit M8).
///
/// The path is for display only.
pub type Scanner<'a> = &'a dyn Fn(&File, &Path) -> ScanOutcome;

/// Runs the baseline: packages first, then the application locations.
/// `scan` is the B1 scanner; `progress` sees the record as it grows.
pub fn run(
    store: &TrustStore,
    table: &FsTable,
    sets: &ObjectSets,
    opts: &BaselineOptions,
    scan: &dyn Fn(&File, &Path) -> ScanOutcome,
    origin_probe: OriginProbe,
    progress: &mut dyn FnMut(&BaselineRecord),
) -> Result<BaselineRecord, IndexError> {
    let mut rec = BaselineRecord {
        id: opts.id,
        started_ms: opts.started_ms,
        ..BaselineRecord::default()
    };
    store.put_baseline(rec)?;
    if opts.packages {
        index_system_packages(store, table, sets, opts, &IndexMode::Baseline, &mut rec)?;
        #[cfg(unix)]
        index_flatpak(store, table, sets, opts, &mut rec)?;
        progress(&rec);
    }
    let start_ns = opts.started_ms.saturating_mul(1_000_000);
    for location in locations(opts) {
        let walker = walkdir::WalkDir::new(&location)
            .follow_links(false)
            .same_file_system(true)
            .into_iter()
            .filter_entry(|e| !excluded(opts, e.path()));
        for entry in walker.filter_map(Result::ok) {
            if !entry.file_type().is_file() {
                continue;
            }
            learn_one(
                store,
                table,
                sets,
                opts,
                entry.path(),
                start_ns,
                scan,
                origin_probe,
                &mut rec,
            )?;
            if rec.inspected.is_multiple_of(256) {
                progress(&rec);
            }
        }
    }
    rec.finished_ms = Some(crate::now_ms().max(opts.started_ms));
    store.put_baseline(rec)?;
    progress(&rec);
    Ok(rec)
}

#[allow(clippy::too_many_arguments)]
fn learn_one(
    store: &TrustStore,
    table: &FsTable,
    sets: &ObjectSets,
    opts: &BaselineOptions,
    path: &Path,
    start_ns: i64,
    scan: &dyn Fn(&File, &Path) -> ScanOutcome,
    origin_probe: OriginProbe,
    rec: &mut BaselineRecord,
) -> Result<(), IndexError> {
    // No link is followed and type, mode and size come from the descriptor
    // that is hashed, scanned and keyed (audit M8).
    let Ok((file, meta)) = crate::fsutil::open_regular(path) else {
        return Ok(());
    };
    let mut head = [0u8; 4];
    let head_len = std::io::Read::read(&mut &file, &mut head).unwrap_or(0);
    let head = head.get(..head_len).unwrap_or_default();
    if !code_candidate(path, &meta, head) {
        return Ok(());
    }
    rec.inspected += 1;
    let Ok(before) = table.identity(&file) else {
        rec.skipped_incomplete += 1;
        return Ok(());
    };
    if before.ctime_ns >= start_ns || origin_probe(&file) || meta.len() > opts.max_file {
        rec.skipped_not_eligible += 1;
        return Ok(());
    }
    if store.provenance(&before)?.is_some_and(|p| p.trust.is_trusted()) || store.gov_written(before.obj)?.is_some() {
        rec.skipped_not_eligible += 1;
        return Ok(());
    }
    if crate::writegen::writers_open_or_unknown(&*opts.write_gen, &file, before.obj) {
        rec.skipped_incomplete += 1;
        return Ok(());
    }
    // The write generation before the content is read (TR-7, G1); a failed
    // read (the kernel's generation table is full) is never learned.
    let Some(gen_before) = crate::writegen::trust_generation(&*opts.write_gen, &file, before.obj) else {
        rec.skipped_incomplete += 1;
        return Ok(());
    };
    let Ok(found) = pkgdb::inspect(&file) else {
        rec.skipped_incomplete += 1;
        opts.write_gen.release_unused(&file, before.obj);
        return Ok(());
    };
    let outcome = scan(&file, path);
    let after = table.identity(&file).ok();
    let shown = system_path(opts, path);
    if after != Some(before) || outcome == ScanOutcome::Incomplete {
        rec.skipped_incomplete += 1;
        opts.write_gen.release_unused(&file, before.obj);
        store.record_sighting(found.digests.sha256, &shown, Some(Verdict::Incomplete), crate::now_ms())?;
        return Ok(());
    }
    let mut p = Provenance::untrusted(Origin::Baseline { baseline_id: opts.id }, opts.started_ms, &shown);
    p.sha256 = Some(found.digests.sha256);
    let verdict = if outcome == ScanOutcome::Clean {
        p.trust = TrustClass::Learned;
        p.reason = TrustReason::Learned;
        p.bits = sets.identity_bits(&shown, &found.needed);
        if crate::index::insert_by_generation(store, &*opts.write_gen, &file, before, p, gen_before)? {
            rec.learned += 1;
        } else {
            rec.skipped_incomplete += 1;
        }
        Verdict::Clean
    } else {
        rec.skipped_detected += 1;
        p.reason = TrustReason::BaselineDetected;
        opts.write_gen.release_unused(&file, before.obj);
        store.put_provenance(before, &p)?;
        Verdict::Malicious
    };
    store.record_sighting(found.digests.sha256, &shown, Some(verdict), crate::now_ms())?;
    Ok(())
}

/// Re-indexes the installed packages after the baseline.
///
/// The service runs it when a package database changed (design 1.10). The same discovery and
/// guards as the baseline's package step, in `mode` (an
/// [`IndexMode::Change`], so a changed package written by a governed
/// manager, or a changed dpkg package without a linked verified archive,
/// gets no signed origin). The counts are returned in a record with only
/// the package fields set; the stored baseline record is not changed.
pub fn reindex_system_packages(
    store: &TrustStore,
    table: &FsTable,
    sets: &ObjectSets,
    opts: &BaselineOptions,
    mode: &IndexMode<'_>,
) -> Result<BaselineRecord, IndexError> {
    let mut rec = BaselineRecord::default();
    index_system_packages(store, table, sets, opts, mode, &mut rec)?;
    #[cfg(unix)]
    index_flatpak(store, table, sets, opts, &mut rec)?;
    Ok(rec)
}

fn index_system_packages(
    store: &TrustStore,
    table: &FsTable,
    sets: &ObjectSets,
    opts: &BaselineOptions,
    mode: &IndexMode<'_>,
    rec: &mut BaselineRecord,
) -> Result<(), IndexError> {
    // A file that cannot be keyed counts as governed-written, and a store
    // error stops the baseline (audit M5).
    let store_error = std::cell::RefCell::new(None);
    let gov = |path: &Path| -> bool {
        let Ok((file, _)) = crate::fsutil::open_regular(path) else {
            return true;
        };
        let Ok(obj) = table.obj_key(&file) else {
            return true;
        };
        match store.gov_written(obj) {
            Ok(found) => found.is_some(),
            Err(err) => {
                store_error.borrow_mut().get_or_insert(err);
                true
            }
        }
    };
    let apt = pkgdb::load_apt_index(&opts.root, &gov);
    // rpm (design 1.1, revision 6.1; audit R2-M1): only on the running
    // system, every run through the guard (binaries, configuration and
    // library closure root-owned and never governed-written, checked before
    // and after each run), against sd's private keyring; installed packages
    // by rpm's header check (KC-19). Nothing is indexed yet, so the guard
    // cannot require trusted objects here.
    let mut rpm_keyring = None;
    let mut rpm = Vec::new();
    if opts.root == Path::new("/")
        && crate::rpm::system_dbpath().is_some()
        && Path::new(crate::rpm::RPM_BINARY).exists()
    {
        let built = opts.rpm.as_ref().and_then(|dirs| {
            let guard =
                crate::rpm::RpmGuard::system(store, table, &dirs.home, false, opts.child_governance.clone()).ok()?;
            let (keyring, system) = crate::rpm::build_private_keyring(&guard, &dirs.keyring, &gov).ok()?;
            let view = crate::rpm::KeyringView {
                private: keyring.fingerprints.clone(),
                system,
            };
            let (pkgs, holds) = crate::rpm::installed_system(&guard, &view, &gov);
            Some((keyring, pkgs, holds))
        });
        match built {
            Some((keyring, pkgs, holds)) => {
                rec.rpm_no_signed_origin = !holds;
                rpm = pkgs;
                rpm_keyring = Some(keyring);
            }
            None => rec.rpm_no_signed_origin = true,
        }
    }
    if let Some(err) = store_error.into_inner() {
        return Err(err.into());
    }
    let mut packages = pkgdb::dpkg_packages(&opts.root, &apt);
    packages.extend(pkgdb::pacman_packages(&opts.root));
    packages.extend(pkgdb::apk_packages(&opts.root));
    packages.extend(rpm);
    let index_opts = IndexOptions {
        root: opts.root.clone(),
        owner_uid: opts.package_owner_uid,
        write_gen: std::sync::Arc::clone(&opts.write_gen),
    };
    let counts = pkgdb::index_packages(store, table, sets, &packages, &index_opts, mode)?;
    rec.package_files = counts.files;
    rec.package_verified = counts.verified;
    // Archives cached before sd carry no manager-written mark: verify them
    // now (F-4).
    let cache = opts.root.join("var/cache/apt/archives");
    if let Ok(entries) = std::fs::read_dir(&cache) {
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            let is_deb = path.extension().is_some_and(|e| e == "deb");
            let Ok((file, _)) = crate::fsutil::open_regular(&path) else {
                continue;
            };
            if is_deb
                && pkgdb::verify_archive(
                    store,
                    table,
                    &apt,
                    &*opts.write_gen,
                    &file,
                    &system_path(opts, &path),
                    false,
                )?
                .is_ok()
            {
                rec.package_archives_verified += 1;
            }
        }
    }
    // Cached rpm archives, once every object the guard checks is a trusted
    // object.
    if let Some(keyring) = rpm_keyring
        && let Some(dirs) = &opts.rpm
        && let Ok(guard) = crate::rpm::RpmGuard::system(store, table, &dirs.home, true, opts.child_governance.clone())
    {
        for cache in RPM_CACHES {
            let walker = walkdir::WalkDir::new(opts.root.join(cache))
                .follow_links(false)
                .max_depth(4)
                .into_iter()
                .filter_map(Result::ok);
            for entry in walker {
                let path = entry.path();
                if !entry.file_type().is_file() || path.extension().is_none_or(|e| e != "rpm") {
                    continue;
                }
                let Ok((file, _)) = crate::fsutil::open_regular(path) else {
                    continue;
                };
                let shown = system_path(opts, path);
                if crate::rpm::verify_rpm_archive(&guard, &*opts.write_gen, &keyring.dir, &file, &shown, false)?.is_ok()
                {
                    rec.package_archives_verified += 1;
                }
            }
        }
    }
    Ok(())
}

/// The dnf, yum and zypper package caches.
const RPM_CACHES: [&str; 4] = [
    "var/cache/dnf",
    "var/cache/libdnf5",
    "var/cache/yum",
    "var/cache/zypp/packages",
];

#[cfg(all(test, unix))]
mod tests;
