//! The rpm child and everything it reads and loads (B0-L1 audit R2-M1).
//!
//! sd believes what rpm and rpmkeys print, so a run counts only when:
//!
//! - the environment is cleared and `HOME` and `XDG_CONFIG_HOME` name an
//!   sd-owned, empty 0700 directory, so no per-user macro, rc or popt file
//!   is read ([`prepare_home`]);
//! - the verification macros are pinned on the command line
//!   ([`super::pinned_macros`]);
//! - every file of rpm's configuration ([`RPM_CONFIG_PATHS`], in
//!   `trust-anchors`), the dynamic loader's configuration, and every shared
//!   object in the library closure of the two binaries and of rpm's plugins
//!   is owned by root, not writable by group or other, never
//!   `gov_written`, and (once objects are indexed) trusted
//!   ([`EnvSnapshot`]);
//! - after the run the same snapshot is taken again and is equal, so both
//!   binaries kept their identity and nothing in the closure was replaced
//!   or governed-written meanwhile;
//! - when a [`ChildGovernance`] is given (B0-L2, wired at the integration
//!   step), it reports that the child ran ungoverned.
//!
//! Otherwise the run's output is discarded.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::Mutex;

use super::{Invocation, RPM_BINARY, RPMKEYS_BINARY, RpmUnavailable, RunOutput};
use crate::child::{ChildGovernance, ChildRun};
use crate::index::{ActiveAllowlist, TrustIndex};
use crate::key::{FsTable, IdentityKey};
use crate::store::TrustStore;

/// rpm's configuration: macro files, rc files, platform files and popt
/// aliases. All of it is in `trust-anchors`; a governed write to any of it
/// stops sd from running rpm.
pub const RPM_CONFIG_PATHS: [&str; 5] = ["/etc/rpm", "/usr/lib/rpm", "/etc/rpmrc", "/etc/popt", "/etc/popt.d"];
/// The dynamic loader's configuration (with its `include`s).
pub const LOADER_CONF: &str = "/etc/ld.so.conf";
/// The dynamic loader's cache: every path it names for a needed library is
/// part of the closure.
pub const LOADER_CACHE: &str = "/etc/ld.so.cache";
/// Libraries the loader maps into every process.
pub const LOADER_PRELOAD: &str = "/etc/ld.so.preload";
/// Largest shared object parsed for its dependencies.
const ELF_MAX: u64 = 256 << 20;
/// Largest number of objects in the library closure.
const CLOSURE_MAX: usize = 512;
/// Largest number of entries under the configuration paths.
const CONFIG_MAX: usize = 8192;
/// Deepest `include` nesting of the loader configuration.
const CONF_DEPTH: u32 = 4;
/// Largest loader configuration, cache or preload file read.
const LOADER_FILE_MAX: u64 = 16 << 20;
/// Subdirectories of a library directory the loader also searches: the
/// legacy hardware-capability directories of glibc before 2.37 (the
/// `glibc-hwcaps/*` directories are listed from the filesystem).
const HWCAP_SUBDIRS: [&str; 6] = ["tls", "x86_64", "haswell", "avx512_1", "tls/x86_64", "tls/haswell"];

/// The library directories the loader searches by default, with the
/// multiarch directories of this architecture.
pub fn system_lib_dirs() -> Vec<PathBuf> {
    let triplet = format!("{}-linux-gnu", std::env::consts::ARCH);
    let mut dirs: Vec<PathBuf> = ["/lib64", "/usr/lib64", "/lib", "/usr/lib"]
        .iter()
        .map(PathBuf::from)
        .collect();
    dirs.push(PathBuf::from(format!("/lib/{triplet}")));
    dirs.push(PathBuf::from(format!("/usr/lib/{triplet}")));
    dirs
}

/// What the snapshot covers and requires.
#[derive(Debug, Clone)]
pub struct RpmPolicy {
    /// The programs that may be run, by absolute path; each must be a
    /// regular file at exactly that path.
    pub binaries: Vec<PathBuf>,
    /// rpm's configuration files and directories (walked).
    pub config_roots: Vec<PathBuf>,
    /// Default library directories.
    pub lib_dirs: Vec<PathBuf>,
    pub loader_conf: Option<PathBuf>,
    pub loader_cache: Option<PathBuf>,
    pub loader_preload: Option<PathBuf>,
    /// rpm's plugin directories; every shared object in them is a closure
    /// root.
    pub plugin_dirs: Vec<PathBuf>,
    /// The owner every object must have (root).
    pub owner_uid: u32,
    /// Require every object to be a trusted object of the index. The
    /// baseline, which runs rpm before anything is indexed, does not.
    pub require_trusted: bool,
}

impl RpmPolicy {
    /// The policy of the running system.
    pub fn system(require_trusted: bool) -> Self {
        let lib_dirs = system_lib_dirs();
        Self {
            binaries: vec![PathBuf::from(RPM_BINARY), PathBuf::from(RPMKEYS_BINARY)],
            config_roots: RPM_CONFIG_PATHS.iter().map(PathBuf::from).collect(),
            plugin_dirs: lib_dirs.iter().map(|d| d.join("rpm-plugins")).collect(),
            lib_dirs,
            loader_conf: Some(PathBuf::from(LOADER_CONF)),
            loader_cache: Some(PathBuf::from(LOADER_CACHE)),
            loader_preload: Some(PathBuf::from(LOADER_PRELOAD)),
            owner_uid: 0,
            require_trusted,
        }
    }
}

/// Every checked object by path, with its identity.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EnvSnapshot(BTreeMap<PathBuf, IdentityKey>);

impl EnvSnapshot {
    /// The checked paths.
    pub fn paths(&self) -> impl Iterator<Item = &Path> {
        self.0.keys().map(PathBuf::as_path)
    }

    /// The identity recorded for `path`.
    pub fn identity(&self, path: &Path) -> Option<IdentityKey> {
        self.0.get(path).copied()
    }
}

/// The dependencies of one ELF object.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ElfDeps {
    interp: Option<String>,
    needed: Vec<String>,
    /// The object carries `DT_RPATH` or `DT_RUNPATH`.
    runpath: bool,
}

/// Parsed results that depend only on content, by identity.
#[derive(Debug, Default)]
struct Caches {
    deps: HashMap<IdentityKey, ElfDeps>,
    loader_cache: Option<(IdentityKey, Arc<HashMap<String, Vec<PathBuf>>>)>,
}

fn refused(path: &Path, why: &'static str) -> RpmUnavailable {
    RpmUnavailable::Refused {
        path: path.to_path_buf(),
        why,
    }
}

/// One snapshot in the making.
struct Checker<'a> {
    store: &'a TrustStore,
    table: &'a FsTable,
    policy: &'a RpmPolicy,
    caches: &'a Mutex<Caches>,
    out: BTreeMap<PathBuf, IdentityKey>,
}

impl Checker<'_> {
    /// Opens `path` (a regular file, no link at the last component) and
    /// applies the owner, mode, `gov_written` and trust rules.
    fn check_open(&mut self, path: &Path) -> Result<(IdentityKey, File), RpmUnavailable> {
        let (file, meta) =
            crate::fsutil::open_regular(path).map_err(|_| refused(path, "cannot be opened as a regular file"))?;
        if !owner_ok(&meta, self.policy.owner_uid) {
            return Err(refused(path, "not owned by root, or writable by group or other"));
        }
        let id = self
            .table
            .identity(&file)
            .map_err(|_| refused(path, "has no object key"))?;
        if self.store.gov_written(id.obj)?.is_some() {
            return Err(refused(path, "a governed process wrote it"));
        }
        if self.policy.require_trusted
            && !TrustIndex::new(self.store, ActiveAllowlist::default())
                .classify(&id, 0)?
                .class
                .is_trusted()
        {
            return Err(refused(path, "not a trusted object"));
        }
        if let Some(old) = self.out.insert(path.to_path_buf(), id)
            && old != id
        {
            return Err(refused(path, "changed while it was checked"));
        }
        Ok((id, file))
    }

    fn check(&mut self, path: &Path) -> Result<IdentityKey, RpmUnavailable> {
        self.check_open(path).map(|(id, _)| id)
    }

    /// A directory whose listing is used: owned by root, not writable by
    /// group or other (a link is followed to its target).
    fn check_dir(&self, path: &Path) -> Result<(), RpmUnavailable> {
        let meta = std::fs::metadata(path).map_err(|_| refused(path, "cannot be inspected"))?;
        if !meta.is_dir() {
            return Err(refused(path, "not a directory"));
        }
        if !owner_ok(&meta, self.policy.owner_uid) {
            return Err(refused(path, "not owned by root, or writable by group or other"));
        }
        Ok(())
    }

    /// Reads a checked file, at most `max` bytes.
    fn read_checked(&mut self, path: &Path, max: u64) -> Result<Vec<u8>, RpmUnavailable> {
        let (_, file) = self.check_open(path)?;
        let mut bytes = Vec::new();
        (&file)
            .take(max)
            .read_to_end(&mut bytes)
            .map_err(|_| refused(path, "cannot be read"))?;
        Ok(bytes)
    }

    /// The dependencies of the checked ELF object at `path`.
    fn check_elf(&mut self, path: &Path) -> Result<ElfDeps, RpmUnavailable> {
        let (id, file) = self.check_open(path)?;
        let cached = self.caches.lock().deps.get(&id).cloned();
        if let Some(deps) = cached {
            return Ok(deps);
        }
        let deps = elf_deps(&file, id.size).ok_or_else(|| refused(path, "not an ELF object"))?;
        self.caches.lock().deps.insert(id, deps.clone());
        Ok(deps)
    }

    /// Every entry under one configuration path. A link must stay inside
    /// the configuration paths (`roots`); a dangling link is not read by
    /// rpm either and is skipped.
    fn config_tree(&mut self, root: &Path, roots: &[PathBuf], count: &mut usize) -> Result<(), RpmUnavailable> {
        match std::fs::symlink_metadata(root) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(refused(root, "cannot be inspected")),
        }
        for entry in walkdir::WalkDir::new(root).follow_links(false).max_depth(16) {
            let entry = entry.map_err(|_| refused(root, "cannot be listed"))?;
            *count += 1;
            if *count > CONFIG_MAX {
                return Err(refused(root, "holds too many entries"));
            }
            let path = entry.path();
            let kind = entry.file_type();
            if kind.is_dir() {
                self.check_dir(path)?;
            } else if kind.is_file() {
                self.check(path)?;
            } else if kind.is_symlink() {
                let Ok(target) = std::fs::canonicalize(path) else {
                    continue;
                };
                if !roots.iter().any(|r| target.starts_with(r)) {
                    return Err(refused(path, "a link that leaves rpm's configuration"));
                }
                if target.is_dir() {
                    self.check_dir(&target)?;
                } else {
                    self.check(&target)?;
                }
            } else {
                return Err(refused(path, "neither a file, a directory nor a link"));
            }
        }
        Ok(())
    }

    /// The directories named by the loader configuration `conf` and its
    /// `include`s.
    fn loader_dirs(&mut self, conf: &Path, depth: u32, dirs: &mut Vec<PathBuf>) -> Result<(), RpmUnavailable> {
        if depth > CONF_DEPTH {
            return Err(refused(conf, "includes nest too deep"));
        }
        let real = match std::fs::canonicalize(conf) {
            Ok(real) => real,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(refused(conf, "cannot be resolved")),
        };
        let text = String::from_utf8_lossy(&self.read_checked(&real, LOADER_FILE_MAX)?).into_owned();
        let base = real.parent().map(Path::to_path_buf).unwrap_or_default();
        for raw in text.lines() {
            let line = raw.split('#').next().unwrap_or_default().trim();
            if line.is_empty() || line.starts_with("hwcap") {
                continue;
            }
            if let Some(patterns) = line.strip_prefix("include")
                && patterns.starts_with(char::is_whitespace)
            {
                for pattern in patterns.split_whitespace() {
                    for (dir, included) in glob(&base, pattern)? {
                        self.check_dir(&dir)?;
                        self.loader_dirs(&included, depth + 1, dirs)?;
                    }
                }
                continue;
            }
            for token in line.split(|c: char| c.is_whitespace() || c == ',' || c == ':') {
                let dir = token.split('=').next().unwrap_or_default();
                if dir.starts_with('/') {
                    dirs.push(PathBuf::from(dir));
                }
            }
        }
        Ok(())
    }

    /// The paths the loader cache names, by file name (cached by the
    /// cache's identity).
    fn loader_cache(&mut self, path: &Path) -> Result<Arc<HashMap<String, Vec<PathBuf>>>, RpmUnavailable> {
        let real = match std::fs::canonicalize(path) {
            Ok(real) => real,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Arc::default()),
            Err(_) => return Err(refused(path, "cannot be resolved")),
        };
        let (id, file) = self.check_open(&real)?;
        let cached = self
            .caches
            .lock()
            .loader_cache
            .as_ref()
            .filter(|(cached, _)| *cached == id)
            .map(|(_, map)| Arc::clone(map));
        if let Some(map) = cached {
            return Ok(map);
        }
        let mut bytes = Vec::new();
        (&file)
            .take(LOADER_FILE_MAX)
            .read_to_end(&mut bytes)
            .map_err(|_| refused(path, "cannot be read"))?;
        let map = Arc::new(cache_paths(&bytes));
        self.caches.lock().loader_cache = Some((id, Arc::clone(&map)));
        Ok(map)
    }

    /// The library directories: the policy's defaults and those the loader
    /// configuration names, each existing one checked.
    fn search_dirs(&mut self) -> Result<Vec<PathBuf>, RpmUnavailable> {
        let mut named = self.policy.lib_dirs.clone();
        if let Some(conf) = &self.policy.loader_conf {
            self.loader_dirs(conf, 0, &mut named)?;
        }
        let mut dirs: Vec<PathBuf> = Vec::new();
        for dir in named {
            if std::fs::symlink_metadata(&dir).is_ok() && !dirs.contains(&dir) {
                self.check_dir(&dir)?;
                dirs.push(dir);
            }
        }
        Ok(dirs)
    }

    /// The libraries the loader preload file names.
    fn preload_roots(
        &mut self,
        dirs: &[PathBuf],
        cache: &HashMap<String, Vec<PathBuf>>,
    ) -> Result<Vec<PathBuf>, RpmUnavailable> {
        let mut out = Vec::new();
        let Some(preload) = &self.policy.loader_preload else {
            return Ok(out);
        };
        if std::fs::symlink_metadata(preload).is_err() {
            return Ok(out);
        }
        let real = std::fs::canonicalize(preload).map_err(|_| refused(preload, "cannot be resolved"))?;
        let text = String::from_utf8_lossy(&self.read_checked(&real, LOADER_FILE_MAX)?).into_owned();
        for token in text.split(|ch: char| ch.is_whitespace() || ch == ':') {
            if token.starts_with('/') {
                out.push(PathBuf::from(token));
            } else if !token.is_empty() {
                out.extend(candidates(token, dirs, cache));
            }
        }
        Ok(out)
    }

    /// The shared objects in rpm's plugin directories.
    fn plugin_roots(&self) -> Result<Vec<PathBuf>, RpmUnavailable> {
        let mut out = Vec::new();
        for dir in &self.policy.plugin_dirs {
            let Ok(entries) = std::fs::read_dir(dir) else {
                continue;
            };
            self.check_dir(dir)?;
            let mut plugins: Vec<PathBuf> = entries
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "so"))
                .collect();
            plugins.sort();
            out.extend(plugins);
        }
        Ok(out)
    }

    /// The library closure of `roots`.
    fn closure(
        &mut self,
        roots: Vec<PathBuf>,
        dirs: &[PathBuf],
        cache: &HashMap<String, Vec<PathBuf>>,
    ) -> Result<(), RpmUnavailable> {
        let mut queue: VecDeque<PathBuf> = roots.into();
        let mut seen = BTreeSet::new();
        while let Some(next) = queue.pop_front() {
            let path = std::fs::canonicalize(&next).map_err(|_| refused(&next, "cannot be resolved"))?;
            if !seen.insert(path.clone()) {
                continue;
            }
            if seen.len() > CLOSURE_MAX {
                return Err(refused(&path, "the library closure is too large"));
            }
            let deps = self.check_elf(&path)?;
            if deps.runpath {
                return Err(refused(&path, "carries an RPATH or RUNPATH"));
            }
            if let Some(interp) = deps.interp {
                queue.push_back(PathBuf::from(interp));
            }
            for name in deps.needed {
                if name.contains('/') {
                    queue.push_back(PathBuf::from(name));
                    continue;
                }
                let found = candidates(&name, dirs, cache);
                if found.is_empty() {
                    return Err(RpmUnavailable::MissingLibrary { name, by: path });
                }
                queue.extend(found);
            }
        }
        Ok(())
    }
}

/// The files matching an `include` pattern: a path whose last component
/// may hold one `*`; relative to the including file's directory.
/// Returns (directory, file) pairs, sorted.
fn glob(base: &Path, pattern: &str) -> Result<Vec<(PathBuf, PathBuf)>, RpmUnavailable> {
    let full = if pattern.starts_with('/') {
        PathBuf::from(pattern)
    } else {
        base.join(pattern)
    };
    let (Some(dir), Some(name)) = (full.parent(), full.file_name().and_then(OsStr::to_str)) else {
        return Ok(Vec::new());
    };
    let Some((prefix, suffix)) = name.split_once('*') else {
        let dir = dir.to_path_buf();
        return Ok(vec![(dir, full)]);
    };
    if suffix.contains('*') || dir.to_string_lossy().contains('*') {
        return Err(refused(&full, "an include pattern this check does not resolve"));
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(Vec::new());
    };
    let mut out: Vec<(PathBuf, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.len() >= prefix.len() + suffix.len() && n.starts_with(prefix) && n.ends_with(suffix))
        })
        .map(|e| (dir.to_path_buf(), e.path()))
        .collect();
    out.sort();
    Ok(out)
}

/// Every existing path the loader could map for `name`: in each directory,
/// its hardware-capability subdirectories, and every path of the loader
/// cache with that file name.
fn candidates(name: &str, dirs: &[PathBuf], cache: &HashMap<String, Vec<PathBuf>>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for dir in dirs {
        out.push(dir.join(name));
        out.extend(HWCAP_SUBDIRS.iter().map(|sub| dir.join(sub).join(name)));
        if let Ok(entries) = std::fs::read_dir(dir.join("glibc-hwcaps")) {
            out.extend(entries.filter_map(Result::ok).map(|e| e.path().join(name)));
        }
    }
    out.extend(cache.get(name).into_iter().flatten().cloned());
    out.sort();
    out.dedup();
    out.retain(|p| std::fs::symlink_metadata(p).is_ok());
    out
}

/// The absolute paths in a loader cache, by file name. Every
/// NUL-terminated string is taken from each `/` it holds, so the result
/// does not depend on the cache format's offsets: a superset of what the
/// loader can read.
fn cache_paths(bytes: &[u8]) -> HashMap<String, Vec<PathBuf>> {
    let mut out: HashMap<String, Vec<PathBuf>> = HashMap::new();
    for segment in bytes.split(|b| *b == 0) {
        let Ok(text) = std::str::from_utf8(segment) else {
            continue;
        };
        let Some((_, name)) = text.rsplit_once('/') else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        for (at, _) in text.match_indices('/') {
            if let Some(path) = text.get(at..) {
                out.entry(name.to_owned()).or_default().push(PathBuf::from(path));
            }
        }
    }
    out
}

/// The interpreter, needed libraries and run paths of an ELF object.
fn elf_deps(file: &File, len: u64) -> Option<ElfDeps> {
    if len > ELF_MAX {
        return None;
    }
    let mut bytes = Vec::with_capacity(usize::try_from(len).unwrap_or(0));
    file.take(ELF_MAX).read_to_end(&mut bytes).ok()?;
    if !bytes.starts_with(b"\x7fELF") {
        return None;
    }
    let elf = goblin::elf::Elf::parse(&bytes).ok()?;
    Some(ElfDeps {
        interp: elf.interpreter.map(str::to_owned),
        needed: elf.libraries.iter().map(|s| (*s).to_owned()).collect(),
        runpath: !elf.rpaths.is_empty() || !elf.runpaths.is_empty(),
    })
}

#[cfg(unix)]
fn owner_ok(meta: &std::fs::Metadata, owner_uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.uid() == owner_uid && meta.mode() & 0o022 == 0
}

#[cfg(not(unix))]
const fn owner_ok(_meta: &std::fs::Metadata, _owner_uid: u32) -> bool {
    false
}

/// Takes the snapshot of `policy`: refused on the first object that breaks
/// a rule.
fn take_snapshot(
    store: &TrustStore,
    table: &FsTable,
    policy: &RpmPolicy,
    caches: &Mutex<Caches>,
) -> Result<EnvSnapshot, RpmUnavailable> {
    let mut c = Checker {
        store,
        table,
        policy,
        caches,
        out: BTreeMap::new(),
    };
    for bin in &policy.binaries {
        c.check(bin)?;
    }
    let roots: Vec<PathBuf> = policy
        .config_roots
        .iter()
        .filter_map(|r| std::fs::canonicalize(r).ok())
        .collect();
    let mut count = 0;
    for root in &policy.config_roots {
        c.config_tree(root, &roots, &mut count)?;
    }
    let dirs = c.search_dirs()?;
    let cache = match &policy.loader_cache {
        Some(path) => c.loader_cache(path)?,
        None => Arc::default(),
    };
    let mut closure_roots = policy.binaries.clone();
    closure_roots.extend(c.preload_roots(&dirs, &cache)?);
    closure_roots.extend(c.plugin_roots()?);
    c.closure(closure_roots, &dirs, &cache)?;
    Ok(EnvSnapshot(c.out))
}

/// Whether `dir` is an empty directory.
fn is_empty_dir(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|mut entries| entries.next().is_none())
}

/// Makes `dir` sd's rpm home: removed if present (a link is removed, never
/// followed) and created again empty, mode 0700, owned by the effective
/// uid. rpm then reads no `~/.rpmmacros`, `~/.rpmrc`, `~/.popt` or
/// `$XDG_CONFIG_HOME/rpm/macros`.
#[cfg(unix)]
pub fn prepare_home(dir: &Path) -> Result<(), RpmUnavailable> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let refuse = || RpmUnavailable::Home(dir.to_path_buf());
    match std::fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(dir).map_err(|_| refuse())?,
        Ok(_) => std::fs::remove_file(dir).map_err(|_| refuse())?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(refuse()),
    }
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .map_err(|_| refuse())?;
    let meta = std::fs::symlink_metadata(dir).map_err(|_| refuse())?;
    let euid = rustix::process::geteuid().as_raw();
    if !meta.is_dir() || meta.uid() != euid || meta.mode() & 0o077 != 0 || !is_empty_dir(dir) {
        return Err(refuse());
    }
    Ok(())
}

/// rpm runs only on Linux.
#[cfg(not(unix))]
pub fn prepare_home(_dir: &Path) -> Result<(), RpmUnavailable> {
    Err(RpmUnavailable::Platform)
}

/// The checked rpm environment: runs an [`Invocation`] and returns its
/// output only when the run counts (module documentation).
pub struct RpmGuard<'a> {
    store: &'a TrustStore,
    table: &'a FsTable,
    policy: RpmPolicy,
    home: PathBuf,
    snapshot: EnvSnapshot,
    caches: Mutex<Caches>,
    governance: Option<Arc<dyn ChildGovernance>>,
}

impl std::fmt::Debug for RpmGuard<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RpmGuard")
            .field("policy", &self.policy)
            .field("home", &self.home)
            .field("objects", &self.snapshot.0.len())
            .finish_non_exhaustive()
    }
}

impl<'a> RpmGuard<'a> {
    /// The guard of the running system, with sd's rpm home at `home`.
    pub fn system(
        store: &'a TrustStore,
        table: &'a FsTable,
        home: &Path,
        require_trusted: bool,
        governance: Option<Arc<dyn ChildGovernance>>,
    ) -> Result<Self, RpmUnavailable> {
        if !cfg!(target_os = "linux") {
            return Err(RpmUnavailable::Platform);
        }
        Self::with_policy(store, table, RpmPolicy::system(require_trusted), home, governance)
    }

    /// The guard of `policy`: prepares the home and takes the first
    /// snapshot.
    pub fn with_policy(
        store: &'a TrustStore,
        table: &'a FsTable,
        policy: RpmPolicy,
        home: &Path,
        governance: Option<Arc<dyn ChildGovernance>>,
    ) -> Result<Self, RpmUnavailable> {
        prepare_home(home)?;
        let caches = Mutex::new(Caches::default());
        let snapshot = take_snapshot(store, table, &policy, &caches)?;
        Ok(Self {
            store,
            table,
            policy,
            home: home.to_path_buf(),
            snapshot,
            caches,
            governance,
        })
    }

    /// sd's rpm home, which every invocation must carry.
    pub fn home(&self) -> &Path {
        &self.home
    }

    /// The snapshot taken when the guard was made.
    pub const fn snapshot(&self) -> &EnvSnapshot {
        &self.snapshot
    }

    pub(crate) const fn store(&self) -> &'a TrustStore {
        self.store
    }

    pub(crate) const fn table(&self) -> &'a FsTable {
        self.table
    }

    /// Whether `inv` names exactly this guard's home in every variable of
    /// [`super::RPM_HOME_VARS`].
    pub fn carries_home(&self, inv: &Invocation) -> bool {
        let home = self.home.as_os_str();
        super::RPM_HOME_VARS.iter().all(|var| {
            inv.env
                .iter()
                .filter(|(k, _)| k == var)
                .map(|(_, v)| v.as_os_str())
                .eq([home])
        })
    }

    /// Runs `inv` with `stdin` (or none) and returns its success, standard
    /// output and standard error; `None` when the program is not one of the
    /// policy's binaries, the invocation does not carry this home, the home
    /// is not empty, the run failed to start, or the run does not count
    /// ([`RpmGuard::accept`]).
    pub fn run(&self, inv: &Invocation, stdin: Option<&File>) -> Option<RunOutput> {
        if !self.policy.binaries.contains(&inv.program) {
            return None;
        }
        if !self.carries_home(inv) || !is_empty_dir(&self.home) {
            return None;
        }
        let mut cmd = inv.command();
        cmd.stdin(match stdin {
            Some(f) => std::process::Stdio::from(f.try_clone().ok()?),
            None => std::process::Stdio::null(),
        })
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
        let child = cmd.spawn().ok()?;
        let run = ChildRun {
            pid: child.id(),
            program: inv.program.clone(),
        };
        let out = child.wait_with_output().ok()?;
        if !self.accept(&run) {
            return None;
        }
        Some((
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ))
    }

    /// Whether a finished run counts: the snapshot taken now equals the
    /// first (both binaries kept their identity, nothing in the
    /// configuration or the closure was replaced, added or governed-written)
    /// and, with a [`ChildGovernance`], the child ran ungoverned.
    pub fn accept(&self, child: &ChildRun) -> bool {
        let Ok(now) = take_snapshot(self.store, self.table, &self.policy, &self.caches) else {
            return false;
        };
        if now != self.snapshot {
            return false;
        }
        self.governance
            .as_ref()
            .is_none_or(|g| g.ran_ungoverned(child).unwrap_or(false))
    }
}

#[cfg(all(test, unix))]
mod tests;
