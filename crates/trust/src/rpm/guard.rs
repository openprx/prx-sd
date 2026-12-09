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
//!   `trust-anchors`), the configuration of the dynamic loader, the name
//!   service switch and OpenSSL ([`ANCHOR_SCOPE`], in `trust-anchors`), and
//!   every shared object in the library closure is owned by root, not
//!   writable by group or other, never `gov_written`, and (once objects are
//!   indexed) trusted ([`EnvSnapshot`]). The closure starts from the two
//!   binaries and from everything rpm's libraries load with `dlopen`
//!   ([`Checker::closure`]);
//! - after the run the same snapshot is taken again and is equal, so both
//!   binaries kept their identity and nothing in the closure was replaced
//!   or governed-written meanwhile, and the home is still the same empty
//!   directory;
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
/// The name service switch configuration: glibc loads
/// `libnss_<service>.so.2` for every service it names (B0-L1 R3-2).
pub const NSSWITCH_CONF: &str = "/etc/nsswitch.conf";
/// The OpenSSL configuration files libcrypto loads when it initialises:
/// the default of the RHEL and Fedora builds, and of the Debian family
/// (`/etc/ssl`, and its `OPENSSLDIR` link `/usr/lib/ssl/openssl.cnf`;
/// B0-L1 audit R3-M1, R4).
pub const OPENSSL_CONF_FILES: [&str; 3] = [
    "/etc/pki/tls/openssl.cnf",
    "/etc/ssl/openssl.cnf",
    "/usr/lib/ssl/openssl.cnf",
];
/// Where the loader, name service switch and OpenSSL configuration may
/// lie, every location in `trust-anchors`.
///
/// A file of that configuration the guard reads, and an OpenSSL
/// `.include`, must be inside these both as named and after links are
/// resolved. `/etc/authselect` holds the target
/// of `/etc/nsswitch.conf` where authselect manages it as a link, and
/// `/usr/share/crypto-policies` the targets of the crypto-policies
/// back-end links.
/// Every entry's parent directory must be its own resolved form
/// ([`check_scope`], audit R4-S3), so a link at a parent cannot widen it.
pub const ANCHOR_SCOPE: [&str; 12] = [
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/ld.so.cache",
    "/etc/ld.so.preload",
    "/etc/nsswitch.conf",
    "/etc/authselect",
    "/etc/pki/tls",
    "/etc/ssl/openssl.cnf",
    "/etc/ssl/openssl.cnf.d",
    "/usr/lib/ssl/openssl.cnf",
    "/etc/crypto-policies",
    "/usr/share/crypto-policies",
];
/// Libraries glibc itself loads with `dlopen` (the unwinder, for thread
/// cancellation and backtraces).
pub const GLIBC_DLOPEN: [&str; 1] = ["libgcc_s.so.1"];
/// OpenSSL configuration keys that name code to load: the provider
/// `module`, the engine `dynamic_path` and `engine_id`, and the dynamic
/// engine's `SO_PATH` and `ID` control commands (compared without case;
/// an engine id resolves through `ENGINE_by_id` like a module name, audit
/// R4-S1).
const OPENSSL_MODULE_KEYS: [&str; 5] = ["module", "dynamic_path", "so_path", "engine_id", "id"];
/// The OpenSSL key that adds a directory the dynamic engine loads from.
const OPENSSL_DIR_KEY: &str = "dir_add";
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
    /// Where the loader, name service switch and OpenSSL configuration may
    /// lie ([`ANCHOR_SCOPE`]).
    pub anchor_scope: Vec<PathBuf>,
    /// The name service switch configuration; the modules of the services
    /// it names are closure roots.
    pub nsswitch: Option<PathBuf>,
    /// The OpenSSL configuration files; each existing one and everything it
    /// includes is checked, and every module it names must lie in
    /// `openssl_module_dirs`.
    pub openssl_conf: Vec<PathBuf>,
    /// The OpenSSL provider and engine directories; every shared object in
    /// them is a closure root.
    pub openssl_module_dirs: Vec<PathBuf>,
    /// Library names loaded with `dlopen` through the loader's search
    /// ([`GLIBC_DLOPEN`]); every candidate is a closure root.
    pub dlopen_names: Vec<String>,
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
            anchor_scope: ANCHOR_SCOPE.iter().map(PathBuf::from).collect(),
            nsswitch: Some(PathBuf::from(NSSWITCH_CONF)),
            openssl_conf: OPENSSL_CONF_FILES.iter().map(PathBuf::from).collect(),
            openssl_module_dirs: lib_dirs
                .iter()
                .flat_map(|d| [d.join("ossl-modules"), d.join("engines-3")])
                .collect(),
            dlopen_names: GLIBC_DLOPEN.iter().map(|n| (*n).to_owned()).collect(),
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

/// The parsed loader cache: library name to the paths it resolves to.
type LoaderMap = HashMap<String, Vec<PathBuf>>;

/// Parsed results that depend only on content, by identity.
#[derive(Debug, Default)]
struct Caches {
    deps: HashMap<IdentityKey, ElfDeps>,
    loader_cache: Option<(IdentityKey, Arc<LoaderMap>)>,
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
    /// the configuration paths as named (`roots`, never resolved, audit
    /// R4-S2); a dangling link is not read by rpm either and is skipped.
    fn config_tree(&mut self, root: &Path, roots: &[PathBuf], count: &mut usize) -> Result<(), RpmUnavailable> {
        match std::fs::symlink_metadata(root) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(refused(root, "cannot be inspected")),
        }
        let walk = walkdir::WalkDir::new(root)
            .follow_links(false)
            .follow_root_links(false)
            .max_depth(16);
        for entry in walk {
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
        let Some(real) = self.anchored(conf)? else {
            return Ok(());
        };
        let text = String::from_utf8_lossy(&self.read_checked(&real, LOADER_FILE_MAX)?).into_owned();
        let base = real.parent().map_or_else(PathBuf::new, Path::to_path_buf);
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
        let Some(real) = self.anchored(path)? else {
            return Ok(Arc::default());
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
        let Some(real) = self.anchored(preload)? else {
            return Ok(out);
        };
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

    /// The shared objects (`*.so`) in each existing directory of `dirs`,
    /// each directory checked.
    fn shared_objects(&self, dirs: &[PathBuf]) -> Result<Vec<PathBuf>, RpmUnavailable> {
        let mut out = Vec::new();
        for dir in dirs {
            let Ok(entries) = std::fs::read_dir(dir) else {
                continue;
            };
            self.check_dir(dir)?;
            let mut objects: Vec<PathBuf> = entries
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|e| e == "so"))
                .collect();
            objects.sort();
            out.extend(objects);
        }
        Ok(out)
    }

    /// Resolves a loader, name service switch or OpenSSL configuration
    /// path: refused when it names a `..` component or lies outside the
    /// policy's [`RpmPolicy::anchor_scope`] as named; `None` when it does
    /// not exist (or is a dangling link, which nothing can read); refused
    /// when its resolved form lies outside the scope.
    fn anchored(&self, path: &Path) -> Result<Option<PathBuf>, RpmUnavailable> {
        let outside = || refused(path, "outside the configuration locations in trust-anchors");
        if path.components().any(|c| c == std::path::Component::ParentDir) {
            return Err(refused(path, "names a parent directory"));
        }
        let scope = &self.policy.anchor_scope;
        if !within(path, scope) {
            return Err(outside());
        }
        match std::fs::symlink_metadata(path) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(refused(path, "cannot be inspected")),
        }
        let Ok(real) = std::fs::canonicalize(path) else {
            return Ok(None);
        };
        if !within(&real, scope) {
            return Err(outside());
        }
        Ok(Some(real))
    }

    /// The modules of the services the name service switch configuration
    /// names (R3-2): glibc loads `libnss_<service>.so.2` through the
    /// loader's search, so every candidate is a closure root. A service
    /// with no candidate is skipped, as glibc skips it.
    fn nss_roots(
        &mut self,
        dirs: &[PathBuf],
        cache: &HashMap<String, Vec<PathBuf>>,
    ) -> Result<Vec<PathBuf>, RpmUnavailable> {
        let mut out = Vec::new();
        let Some(conf) = &self.policy.nsswitch else {
            return Ok(out);
        };
        let Some(real) = self.anchored(conf)? else {
            return Ok(out);
        };
        let text = String::from_utf8_lossy(&self.read_checked(&real, LOADER_FILE_MAX)?).into_owned();
        let services =
            nss_services(&text).ok_or_else(|| refused(&real, "a service name this check does not resolve"))?;
        for service in services {
            out.extend(candidates(&format!("libnss_{service}.so.2"), dirs, cache));
        }
        Ok(out)
    }

    /// The OpenSSL modules and configuration (R3-M1): every shared object in
    /// the provider and engine directories, every configuration file and
    /// what it includes, and the modules the configuration names.
    fn openssl_roots(&mut self) -> Result<Vec<PathBuf>, RpmUnavailable> {
        let mut out = self.shared_objects(&self.policy.openssl_module_dirs)?;
        for conf in &self.policy.openssl_conf {
            self.openssl_file(conf, 0, &mut out)?;
        }
        Ok(out)
    }

    /// One OpenSSL configuration path (a file, or a directory whose `*.cnf`
    /// and `*.conf` files, in any case, are read), its includes and the
    /// modules it names.
    fn openssl_file(&mut self, path: &Path, depth: u32, roots: &mut Vec<PathBuf>) -> Result<(), RpmUnavailable> {
        if depth > CONF_DEPTH {
            return Err(refused(path, "includes nest too deep"));
        }
        let Some(real) = self.anchored(path)? else {
            return Ok(());
        };
        if real.is_dir() {
            self.check_dir(&real)?;
            let entries = std::fs::read_dir(&real).map_err(|_| refused(&real, "cannot be listed"))?;
            let mut names: Vec<PathBuf> = entries
                .filter_map(Result::ok)
                .map(|e| e.file_name())
                .filter(|n| {
                    // OpenSSL compares the extension without case (R4-S1).
                    Path::new(n).extension().is_some_and(|e| {
                        let e = e.as_encoded_bytes();
                        e.eq_ignore_ascii_case(b"cnf") || e.eq_ignore_ascii_case(b"conf")
                    })
                })
                .map(|n| path.join(n))
                .collect();
            names.sort();
            for name in names {
                self.openssl_file(&name, depth + 1, roots)?;
            }
            return Ok(());
        }
        let text = String::from_utf8_lossy(&self.read_checked(&real, LOADER_FILE_MAX)?).into_owned();
        let directives = openssl_directives(&text)
            .ok_or_else(|| refused(&real, "an OpenSSL directive this check does not resolve"))?;
        for directive in directives {
            match directive {
                OpensslDirective::Include(target) => {
                    let target = PathBuf::from(target);
                    if !target.is_absolute() {
                        return Err(refused(&real, "a relative OpenSSL include"));
                    }
                    self.openssl_file(&target, depth + 1, roots)?;
                }
                OpensslDirective::Module(module) => roots.extend(self.openssl_module(&real, &module)?),
                OpensslDirective::ModuleDir(dir) => {
                    if !self.in_module_dir(Path::new(&dir)) {
                        return Err(refused(
                            &real,
                            "an OpenSSL module directory outside the module directories",
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Whether `path` (absolute) lies in one of the OpenSSL module
    /// directories, as named and, when it exists, after links are resolved.
    fn in_module_dir(&self, path: &Path) -> bool {
        let dirs = &self.policy.openssl_module_dirs;
        path.is_absolute() && within(path, dirs) && std::fs::canonicalize(path).map_or(true, |real| within(&real, dirs))
    }

    /// The closure roots of a module the OpenSSL configuration at `conf`
    /// names: an absolute path must lie in a module directory; a bare name
    /// resolves in the module directories (with or without `.so`).
    fn openssl_module(&self, conf: &Path, module: &str) -> Result<Vec<PathBuf>, RpmUnavailable> {
        let path = Path::new(module);
        if path.is_absolute() {
            if !self.in_module_dir(path) {
                return Err(refused(conf, "an OpenSSL module outside the module directories"));
            }
            let exists = std::fs::symlink_metadata(path).is_ok();
            return Ok(if exists { vec![path.to_path_buf()] } else { Vec::new() });
        }
        if module.contains('/') {
            return Err(refused(conf, "a relative OpenSSL module path"));
        }
        Ok(self
            .policy
            .openssl_module_dirs
            .iter()
            .flat_map(|d| [d.join(module), d.join(format!("{module}.so"))])
            .filter(|p| std::fs::symlink_metadata(p).is_ok())
            .collect())
    }

    /// The library closure of `roots`.
    ///
    /// The closure follows `PT_INTERP` and `DT_NEEDED`. Code that rpm's
    /// libraries load with `dlopen` is not named there, so the rule is:
    /// every `dlopen` site brings the configuration that names what it
    /// loads into the snapshot (and into `trust-anchors`), and every module
    /// it can load into the roots. The sites, and how each is covered:
    ///
    /// - rpm plugins (`%__plugindir`): every `*.so` in the `rpm-plugins`
    ///   directories ([`RpmPolicy::plugin_dirs`]); the macro files are rpm's
    ///   configuration ([`RPM_CONFIG_PATHS`]).
    /// - The loader's preload list (`/etc/ld.so.preload`), its
    ///   configuration and cache ([`LOADER_CONF`], [`LOADER_CACHE`],
    ///   [`LOADER_PRELOAD`]), which decide where every name resolves.
    /// - NSS (R3-2): `libnss_<service>.so.2` for every service
    ///   `/etc/nsswitch.conf` names ([`Checker::nss_roots`]).
    /// - OpenSSL providers and engines (R3-M1): every `*.so` in the
    ///   `ossl-modules` and `engines-3` directories, `openssl.cnf` and its
    ///   includes, and every module the configuration names, which must lie
    ///   in those directories ([`Checker::openssl_roots`]).
    /// - glibc's unwinder (`libgcc_s.so.1`, [`GLIBC_DLOPEN`]).
    /// - gconv modules: not loaded, because every run has `LC_ALL=C`
    ///   ([`super::RPM_ENV`]). A run with another charset must add
    ///   `gconv-modules` and its directory here first.
    ///
    /// What a module loaded this way loads in turn is not followed: neither
    /// through module parameters inside `openssl.cnf`, which are read but
    /// not interpreted (pkcs11-provider's `pkcs11-module-path`, the pkcs11
    /// engine's `MODULE_PATH`), nor through configuration of the module's
    /// own (p11-kit's `/etc/pkcs11/modules`). A planted target is ELF and so
    /// `gov_written`, which the B0-L2 `ChildGovernance` answer sees once it
    /// is mapped; production construction fails closed without that answer
    /// (R3-M2), which closes this gap (B0-L1 audit R4, D5).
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

/// Whether `path` lies at or below one of `scope`, compared as given:
/// nothing in the scope is resolved, so neither a link planted at a scope
/// entry nor one at its parent widens it ([`check_scope`]).
fn within(path: &Path, scope: &[PathBuf]) -> bool {
    scope.iter().any(|s| path.starts_with(s))
}

/// Refuses a scope whose entries do not name real locations: the parent
/// directory of every entry must resolve to itself (audit R4-S3). A parent
/// that does not exist holds nothing.
fn check_scope(scope: &[PathBuf]) -> Result<(), RpmUnavailable> {
    for entry in scope {
        let Some(parent) = entry.parent() else {
            continue;
        };
        match std::fs::canonicalize(parent) {
            Ok(real) if real == parent => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(refused(entry, "a parent of this configuration location is a link")),
        }
    }
    Ok(())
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

/// The services a name service switch configuration names, from every
/// `database: service [ACTION] ...` line; `None` when a service name holds
/// anything but letters, digits, `_` and `-` (glibc would build a module
/// path from it).
fn nss_services(text: &str) -> Option<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or_default();
        let Some((_, sources)) = line.split_once(':') else {
            continue;
        };
        let mut depth = 0u32;
        let mut word = String::new();
        for ch in sources.chars().chain(std::iter::once(' ')) {
            match ch {
                '[' => depth = depth.saturating_add(1),
                ']' => depth = depth.saturating_sub(1),
                _ if depth > 0 => {}
                c if c.is_whitespace() => {
                    if !word.is_empty() {
                        out.insert(std::mem::take(&mut word));
                    }
                }
                c if c.is_ascii_alphanumeric() || c == '_' || c == '-' => word.push(c),
                _ => return None,
            }
        }
        if depth > 0 {
            return None;
        }
    }
    Some(out)
}

/// An OpenSSL configuration directive that loads a file.
#[derive(Debug, Clone, PartialEq, Eq)]
enum OpensslDirective {
    /// `.include` of a file or directory.
    Include(String),
    /// A module to load ([`OPENSSL_MODULE_KEYS`]).
    Module(String),
    /// A directory the dynamic engine loads from ([`OPENSSL_DIR_KEY`]).
    ModuleDir(String),
}

/// The logical lines of an OpenSSL configuration text: as in OpenSSL's
/// `conf_def.c`, a line continues on the next exactly when its last byte
/// is a backslash and the byte before it is not (audit R4-S1).
fn joined_lines(text: &str) -> Vec<String> {
    let mut logical = Vec::new();
    let mut joined = String::new();
    for raw in text.lines() {
        if let Some(head) = raw.strip_suffix('\\')
            && !head.ends_with('\\')
        {
            joined.push_str(head);
            continue;
        }
        joined.push_str(raw);
        logical.push(std::mem::take(&mut joined));
    }
    logical.push(joined);
    logical
}

/// `value`, trimmed, when it is a plain path: letters, digits and
/// `/._-+@` only, and no `..` component.
fn plain_path(value: &str) -> Option<String> {
    let value = value.trim();
    let ok = !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | '@'))
        && !Path::new(value)
            .components()
            .any(|c| c == std::path::Component::ParentDir);
    ok.then(|| value.to_owned())
}

/// The directives of an OpenSSL configuration text that load files.
/// Lines are joined first exactly as OpenSSL joins them ([`joined_lines`]),
/// so a key cannot be split across lines or hidden in a continuation. Any
/// key whose name holds `/` refuses the text. A key is matched without case, after
/// any `section::` prefix and, as the engine code does, after a leading
/// `<n>.`. `None` when such a directive's value is not a plain path (a
/// quote, an escape, a `$` expansion, whitespace or a `..` component), which
/// this check cannot resolve.
fn openssl_directives(text: &str) -> Option<Vec<OpensslDirective>> {
    let logical = joined_lines(text);
    let mut out = Vec::new();
    for line in &logical {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() || line.starts_with('[') {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix(".include")
            && rest.starts_with(|c: char| c.is_whitespace() || c == '=')
        {
            let value = line.get(".include".len()..).unwrap_or_default().trim_start();
            let value = value.strip_prefix('=').unwrap_or(value);
            out.push(OpensslDirective::Include(plain_path(value)?));
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().replace('\\', "").to_ascii_lowercase();
        // A provider or engine named by a path loads that path (OpenSSL
        // merges the name after the first dot with the module directory
        // and uses a name holding `/` as it stands, audit R4-S1).
        if key.contains('/') {
            return None;
        }
        let key = key.rsplit("::").next().unwrap_or_default();
        let forms = [
            Some(key),
            key.split_once('.').map(|(_, k)| k),
            key.rsplit_once('.').map(|(_, k)| k),
        ];
        let names = |wanted: &str| forms.iter().flatten().any(|k| *k == wanted);
        if OPENSSL_MODULE_KEYS.iter().any(|k| names(k)) {
            out.push(OpensslDirective::Module(plain_path(value)?));
        } else if names(OPENSSL_DIR_KEY) {
            out.push(OpensslDirective::ModuleDir(plain_path(value)?));
        }
    }
    Some(out)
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
    check_scope(&policy.anchor_scope)?;
    for bin in &policy.binaries {
        c.check(bin)?;
    }
    // A configuration root that is a link would make its target the tree
    // (audit R4-S2); inner links are compared with the roots as named.
    for root in &policy.config_roots {
        if std::fs::symlink_metadata(root).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(refused(root, "an rpm configuration root that is a link"));
        }
    }
    let mut count = 0;
    for root in &policy.config_roots {
        c.config_tree(root, &policy.config_roots, &mut count)?;
    }
    let dirs = c.search_dirs()?;
    let cache = match &policy.loader_cache {
        Some(path) => c.loader_cache(path)?,
        None => Arc::default(),
    };
    let mut closure_roots = policy.binaries.clone();
    closure_roots.extend(c.preload_roots(&dirs, &cache)?);
    closure_roots.extend(c.shared_objects(&policy.plugin_dirs)?);
    closure_roots.extend(c.nss_roots(&dirs, &cache)?);
    closure_roots.extend(c.openssl_roots()?);
    for name in &policy.dlopen_names {
        closure_roots.extend(candidates(name, &dirs, &cache));
    }
    c.closure(closure_roots, &dirs, &cache)?;
    Ok(EnvSnapshot(c.out))
}

/// Whether `dir` is an empty directory.
fn is_empty_dir(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|mut entries| entries.next().is_none())
}

/// The identity (device, inode) of sd's rpm home, when it is a directory
/// (not a link) owned by the effective uid that no one else can use.
#[cfg(unix)]
fn home_identity(dir: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(dir).ok()?;
    let euid = rustix::process::geteuid().as_raw();
    // No group or other permission bits: the low six mode bits (0o077) are zero.
    (meta.is_dir() && meta.uid() == euid && meta.mode().trailing_zeros() >= 6).then(|| (meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
const fn home_identity(_dir: &Path) -> Option<(u64, u64)> {
    None
}

/// Makes `dir` sd's rpm home: removed if present (a link is removed, never
/// followed) and created again empty, mode 0700, owned by the effective
/// uid.
///
/// rpm then reads no `~/.rpmmacros`, `~/.rpmrc`, `~/.popt` or
/// `$XDG_CONFIG_HOME/rpm/macros`.
#[cfg(unix)]
pub fn prepare_home(dir: &Path) -> Result<(), RpmUnavailable> {
    use std::os::unix::fs::DirBuilderExt;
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
    if home_identity(dir).is_none() || !is_empty_dir(dir) {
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
    /// The home's (device, inode) when it was made.
    home_id: (u64, u64),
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
        let home_id = home_identity(home).ok_or_else(|| RpmUnavailable::Home(home.to_path_buf()))?;
        let caches = Mutex::new(Caches::default());
        let snapshot = take_snapshot(store, table, &policy, &caches)?;
        Ok(Self {
            store,
            table,
            policy,
            home: home.to_path_buf(),
            home_id,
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

    /// Whether a finished run counts: the home is still the same empty
    /// directory (audit R3-S2), the snapshot taken now equals the first
    /// (both binaries kept their identity, nothing in the configuration or
    /// the closure was replaced, added or governed-written) and, with a
    /// [`ChildGovernance`], the child ran ungoverned.
    pub fn accept(&self, child: &ChildRun) -> bool {
        if home_identity(&self.home) != Some(self.home_id) || !is_empty_dir(&self.home) {
            return false;
        }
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
