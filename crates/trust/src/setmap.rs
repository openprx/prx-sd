//! The kernel form of the object sets (design 1.6 "Compiled forms", batch
//! B0-L3).
//!
//! What the loader writes into `protected_inode`, `protected_dir` and
//! `set_names`, as paths and name hashes. The loader turns the paths into
//! object keys through the kernel's filesystem table.
//!
//! - **Members** (`protected_inode`): existing objects a pattern names. For a
//!   pattern ending in `/**` only the directory is recorded (a subtree
//!   directory, below), except in `credential-stores`, whose files are also
//!   recorded one by one so that membership follows the object (M4).
//! - **Directories** (`protected_dir`): subtree directories (`a/**`: `a`
//!   and everything below it), holding directories, sync roots, ancestors of
//!   set objects, and directories above a `trust-anchors` member
//!   (F-B0L3-2).
//! - **Names** (`set_names`): for objects that do not exist yet, keyed by an
//!   existing anchor directory, a depth (0 to 2 components between the anchor
//!   and the name), a chain hash of those components and a hash of the name.
//!   The kernel walks up to three parents of a new or opened dentry and looks
//!   the names up, so a directory created later under a set name (by anyone)
//!   is covered from its first instant. This replaces the design's insertion
//!   at `fexit/vfs_mkdir` with a lookup that cannot race; B0-L2M's
//!   runtime-directory names work the same way.
//!
//! Exclusions (`!~/.ssh/*.pub`) become names with [`NM_NOT`]; existing
//! excluded objects are never recorded. A pattern with `**` before its last
//! component (`**/*.kdbx`) has no kernel name form: group B's path matcher,
//! which runs in both tiers, covers it.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::objsets::{ObjectSets, PACKAGE_DATABASES, SetId, SetMask};
use crate::pattern::{Pattern, PatternComp};

/// Name entry bit: an intermediate component of a set pattern (no
/// membership of its own).
pub const NM_PREFIX: u32 = 1 << 29;
/// Name entry bit: the name and everything below it are members.
pub const NM_SUBTREE: u32 = 1 << 30;
/// Name entry bit: an exclusion; its set bits are removed at its level.
pub const NM_NOT: u32 = 1 << 31;
/// The set bits of a name or directory value.
pub const SET_BITS_MASK: u32 = (1 << 24) - 1;

/// `protected_dir` flag: an ancestor of a set object (mount targets, 3.4.1).
pub const PD_ANCESTOR: u32 = 1 << 0;
/// `protected_dir` flag: a holding directory of credential stores (M4).
pub const PD_HOLDING: u32 = 1 << 1;
/// `protected_dir` flag: a sync root (S9, 4.5; read by B0-L7N).
pub const PD_SYNC_ROOT: u32 = 1 << 2;
/// `protected_dir` flag: a set directory (`a/**`).
pub const PD_SET_DIR: u32 = 1 << 3;
/// `protected_dir` flag: a directory above a `trust-anchors` member (F-B0L3-2).
pub const PD_ANCHOR_ANCESTOR: u32 = 1 << 4;

/// FNV-1a offset basis of exact names (the same as B0-L2M's `NAME_SEED_EXACT`).
pub const SEED_EXACT: u64 = 0xcbf2_9ce4_8422_2325;
/// FNV-1a offset basis of name prefixes (B0-L2M's `NAME_SEED_PREFIX`).
pub const SEED_PREFIX: u64 = 0x8422_2325_cbf2_9ce4;
/// FNV-1a offset basis of name suffixes.
pub const SEED_SUFFIX: u64 = 0x2325_cbf2_9ce4_8422;
/// The hash of a `*` component (any name).
pub const NAME_WILD: u64 = 0x5749_4c44_5345_5453;
/// Longest name the kernel hashes; longer names never match (B0-L2M's
/// `NAME_MAX_HASHED` minus the terminator).
pub const NAME_MAX_HASHED: usize = 63;
/// Most prefix or suffix lengths the kernel tries (`SETS_LENS` in `sets.h`).
pub const MAX_LENS: usize = 4;
/// Deepest name level below an anchor (`SETS_DEPTH` in `sets.h`).
pub const MAX_DEPTH: usize = 3;

const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// FNV-1a 64 of `bytes` from `seed`.
pub fn fnv(seed: u64, bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(seed, |h, b| (h ^ u64::from(*b)).wrapping_mul(FNV_PRIME))
}

/// The mixing function of the taint programs (`mix64` in `taint.bpf.c`).
pub const fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    x
}

/// The chain after one more intermediate component.
pub const fn chain_next(chain: u64, comp: u64) -> u64 {
    mix64(chain ^ comp)
}

/// How a name component is matched in the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NameKey {
    Exact(u64),
    Wild,
    Prefix { len: u8, hash: u64 },
    Suffix { len: u8, hash: u64 },
}

impl NameKey {
    /// The 64-bit key the kernel compares.
    pub const fn hash(self) -> u64 {
        match self {
            Self::Exact(h) | Self::Prefix { hash: h, .. } | Self::Suffix { hash: h, .. } => h,
            Self::Wild => NAME_WILD,
        }
    }

    /// The key of a glob component. `a*b` and other inner stars keep only
    /// the prefix, which matches more names (tighter, never wider).
    pub fn of(glob: &str) -> Self {
        if !glob.contains('*') {
            return Self::Exact(fnv(SEED_EXACT, glob.as_bytes()));
        }
        let first = glob.find('*').unwrap_or(0);
        let last = glob.rfind('*').unwrap_or(0);
        if first > 0 {
            let p = glob.get(..first).unwrap_or_default();
            let len = u8::try_from(p.len().min(NAME_MAX_HASHED)).unwrap_or(u8::MAX);
            return Self::Prefix {
                len,
                hash: fnv(SEED_PREFIX, p.as_bytes()),
            };
        }
        if first == last && last + 1 < glob.len() {
            let sfx = glob.get(last + 1..).unwrap_or_default();
            let len = u8::try_from(sfx.len().min(NAME_MAX_HASHED)).unwrap_or(u8::MAX);
            return Self::Suffix {
                len,
                hash: fnv(SEED_SUFFIX, sfx.as_bytes()),
            };
        }
        Self::Wild
    }

    /// The literal text a prefix or suffix key hashes (`None` for an exact
    /// or wildcard key).
    pub fn literal(glob: &str) -> Option<&str> {
        let first = glob.find('*')?;
        let last = glob.rfind('*').unwrap_or(first);
        if first > 0 {
            return glob.get(..first);
        }
        if first == last && last + 1 < glob.len() {
            return glob.get(last + 1..);
        }
        None
    }

    /// The key of an intermediate component: exact, or any name.
    pub fn intermediate(glob: &str) -> u64 {
        if glob.contains('*') {
            NAME_WILD
        } else {
            fnv(SEED_EXACT, glob.as_bytes())
        }
    }

    /// Whether the kernel's hashing of `name` produces this key (the
    /// userspace mirror of the kernel lookup, for tests and `explain`). A
    /// name longer than [`NAME_MAX_HASHED`] matches no exact key; its prefix
    /// and suffix keys use its first and last bytes, and `*` matches it, so
    /// a long name cannot slip past a `*.desktop` entry.
    pub fn matches(self, name: &str) -> bool {
        let b = name.as_bytes();
        match self {
            Self::Exact(h) => b.len() <= NAME_MAX_HASHED && fnv(SEED_EXACT, b) == h,
            Self::Wild => !b.is_empty(),
            Self::Prefix { len, hash } => b.get(..usize::from(len)).is_some_and(|p| fnv(SEED_PREFIX, p) == hash),
            Self::Suffix { len, hash } => b
                .len()
                .checked_sub(usize::from(len))
                .and_then(|i| b.get(i..))
                .is_some_and(|s| fnv(SEED_SUFFIX, s) == hash),
        }
    }
}

/// Key of one `set_names` entry, by anchor path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NameEntryKey {
    pub anchor: PathBuf,
    pub depth: u8,
    pub chain: u64,
    pub name: NameKey,
}

/// Value of one `protected_dir` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DirValue {
    /// Set bits of the directory and everything below it.
    pub subtree: u32,
    /// `PD_*`.
    pub flags: u32,
}

/// Limits of one resolution.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub members: usize,
    pub dirs: usize,
    pub names: usize,
    /// Directory entries read per pattern.
    pub per_pattern: usize,
    /// Extra levels a `**` in the middle of a pattern descends.
    pub mid_depth: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            members: 262_144,
            dirs: 65_536,
            names: 131_072,
            per_pattern: 4096,
            mid_depth: 4,
        }
    }
}

/// The compiled kernel form.
#[derive(Debug, Clone, Default)]
pub struct KernelPlan {
    /// Existing set objects (host paths) and their set bits.
    pub members: BTreeMap<PathBuf, u32>,
    /// `protected_dir` entries (host paths).
    pub dirs: BTreeMap<PathBuf, DirValue>,
    /// `set_names` entries.
    pub names: BTreeMap<NameEntryKey, u32>,
    /// Prefix lengths the kernel must hash (at most [`MAX_LENS`]).
    pub prefix_lens: Vec<u8>,
    /// Suffix lengths the kernel must hash (at most [`MAX_LENS`]).
    pub suffix_lens: Vec<u8>,
    /// `$XDG_RUNTIME_DIR` persistence entries for B0-L2M's name map
    /// (`SC_SET_PERSIST`, N2): runtime directories mount after sd starts.
    pub runtime_persistence: Vec<String>,
    /// Command-server socket directories for B0-L2M's name map
    /// (`SC_CMDSRV_DIR`, F-6).
    pub command_server_dirs: Vec<String>,
    /// A limit was reached: status reports `partial_coverage` (3.2).
    pub truncated: bool,
}

/// The sets compiled into the kernel, with their membership bits.
const KERNEL_SETS: [SetId; 8] = [
    SetId::CredentialStores,
    SetId::Backups,
    SetId::Persistence,
    SetId::SecurityTools,
    SetId::TrustAnchors,
    SetId::KernelCode,
    SetId::SyncRoots,
    SetId::UserFiles,
];

/// Device classes whose character devices reach storage past every
/// filesystem (A2, 3.3 M13).
///
/// SCSI generic and block SCSI generic, `NVMe` controllers and their generic
/// namespaces, SCSI tapes and MTD flash. Block devices are recognised by
/// type, in both tiers.
pub const RAW_DEVICE_CLASSES: [&str; 6] = ["scsi_generic", "bsg", "nvme", "nvme-generic", "scsi_tape", "mtd"];

/// The device nodes of [`RAW_DEVICE_CLASSES`] under `root`: each device of
/// `sys/class/<class>/`, by the `DEVNAME` of its `uevent`, as
/// `dev/<DEVNAME>`. A name that would leave `dev/` is skipped.
pub fn raw_device_nodes(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for class in RAW_DEVICE_CLASSES {
        let Ok(rd) = std::fs::read_dir(root.join("sys/class").join(class)) else {
            continue;
        };
        for e in rd.flatten() {
            let uevent = std::fs::read_to_string(e.path().join("uevent")).unwrap_or_default();
            let Some(name) = uevent.lines().find_map(|l| l.strip_prefix("DEVNAME=")) else {
                continue;
            };
            let name = name.trim();
            if name.split('/').any(|c| c.is_empty() || c == "." || c == "..") {
                continue;
            }
            out.push(root.join("dev").join(name));
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Resolves `sets` under `root` (`/` in production; a test directory in
/// tests). Paths in the plan are host paths (under `root`).
pub fn resolve(sets: &ObjectSets, root: &Path, limits: Limits, extra_backups: &[PathBuf]) -> KernelPlan {
    let mut r = Resolver {
        root,
        limits,
        plan: KernelPlan::default(),
        budget: 0,
        literals: BTreeMap::new(),
    };
    for id in KERNEL_SETS {
        let Some(mask) = id.mask() else { continue };
        for (includes, excludes) in sets.tiers(id) {
            for p in includes {
                if id == SetId::Persistence
                    && let Some(rt) = runtime_rest(p)
                {
                    r.plan.runtime_persistence.push(format!("$XDG_RUNTIME_DIR/{rt}"));
                }
                // X-12: a package manager's own database keeps PKGDB in the
                // kernel, the one anchor a `PT_PKGFILE` manager may write.
                let pkgdb = id == SetId::TrustAnchors && PACKAGE_DATABASES.contains(&p.to_source().as_str());
                let bits = if pkgdb { mask.0 | SetMask::PKGDB } else { mask.0 };
                r.pattern(p, bits, excludes);
            }
            for x in excludes {
                r.exclusion(x, mask.0);
            }
        }
    }
    for (includes, _) in sets.holding_tiers() {
        for p in includes {
            r.flagged_dirs(p, PD_HOLDING);
        }
    }
    for repo in extra_backups {
        let rel = repo.strip_prefix(root).unwrap_or(repo);
        let source = format!("/{}/**", rel.to_string_lossy().trim_start_matches('/'));
        if let Ok(ps) = crate::pattern::compile(&source, &crate::pattern::Homes { homes: Vec::new() }) {
            for p in &ps {
                r.pattern(p, SetMask::BACKUPS, &[]);
            }
        }
    }
    #[cfg(unix)]
    for node in raw_device_nodes(root) {
        use std::os::unix::fs::FileTypeExt as _;
        if std::fs::symlink_metadata(&node).is_ok_and(|m| m.file_type().is_char_device()) {
            r.member(&node, SetMask::RAW_DEVICE);
        }
    }
    r.ancestors();
    r.plan.command_server_dirs = sets.command_server_dirs();
    r.plan.runtime_persistence.sort();
    r.plan.runtime_persistence.dedup();
    r.lens();
    r.plan
}

/// The rest of a `/run/user/*/rest` pattern.
fn runtime_rest(p: &Pattern) -> Option<String> {
    p.to_source().strip_prefix("/run/user/*/").map(str::to_owned)
}

struct Resolver<'a> {
    root: &'a Path,
    limits: Limits,
    plan: KernelPlan,
    /// Entries read for the current pattern.
    budget: usize,
    /// The literal text of every prefix and suffix name key, for shortening.
    literals: BTreeMap<NameEntryKey, String>,
}

impl Resolver<'_> {
    fn logical(&self, host: &Path) -> PathBuf {
        host.strip_prefix(self.root)
            .map_or_else(|_| host.to_path_buf(), |r| Path::new("/").join(r))
    }

    fn pattern(&mut self, p: &Pattern, bits: u32, excludes: &[Pattern]) {
        let comps: Vec<PatternComp<'_>> = p.components().collect();
        self.budget = 0;
        let start = self.root.to_path_buf();
        self.descend(&start, &comps, 0, bits, excludes, 0);
    }

    fn exclusion(&mut self, p: &Pattern, bits: u32) {
        let comps: Vec<PatternComp<'_>> = p.components().collect();
        self.budget = 0;
        let start = self.root.to_path_buf();
        self.descend_names_only(&start, &comps, 0, bits | NM_NOT);
    }

    const fn spend(&mut self) -> bool {
        self.budget += 1;
        if self.budget > self.limits.per_pattern {
            self.plan.truncated = true;
            return false;
        }
        true
    }

    fn excluded(&self, host: &Path, excludes: &[Pattern]) -> bool {
        let l = self.logical(host);
        excludes.iter().any(|x| x.matches(&l))
    }

    fn descend(&mut self, dir: &Path, comps: &[PatternComp<'_>], i: usize, bits: u32, ex: &[Pattern], mid: usize) {
        let rest = comps.get(i..).unwrap_or_default();
        if dir.is_dir() {
            self.names(dir, rest, bits);
        }
        let Some(comp) = comps.get(i).copied() else {
            if !self.excluded(dir, ex) {
                self.member(dir, bits);
            }
            return;
        };
        match comp {
            PatternComp::AnyDepth if i + 1 == comps.len() => {
                if !dir.is_dir() {
                    return;
                }
                self.dir(dir, bits, PD_SET_DIR);
                if bits & SetMask::SYNC_ROOTS != 0 {
                    self.dir(dir, 0, PD_SYNC_ROOT);
                }
                if bits & SetMask::CREDENTIAL_STORES != 0 {
                    self.enumerate(dir, bits, ex, 0);
                }
            }
            PatternComp::AnyDepth => {
                self.descend(dir, comps, i + 1, bits, ex, mid);
                if mid >= self.limits.mid_depth {
                    return;
                }
                for child in self.children(dir, None) {
                    if child.is_dir() && !is_symlink(&child) {
                        self.descend(&child, comps, i, bits, ex, mid + 1);
                    }
                }
            }
            PatternComp::Glob(g) if !g.contains('*') => {
                let child = dir.join(g);
                let last = i + 1 == comps.len();
                if (last && child.symlink_metadata().is_ok()) || child.is_dir() {
                    self.descend(&child, comps, i + 1, bits, ex, mid);
                }
            }
            PatternComp::Glob(g) => {
                let last = i + 1 == comps.len();
                for child in self.children(dir, Some(g)) {
                    if last || child.is_dir() {
                        self.descend(&child, comps, i + 1, bits, ex, mid);
                    }
                }
            }
        }
    }

    /// Exclusions contribute names only (existing excluded objects are never
    /// recorded by [`Self::descend`]).
    fn descend_names_only(&mut self, dir: &Path, comps: &[PatternComp<'_>], i: usize, bits: u32) {
        let rest = comps.get(i..).unwrap_or_default();
        self.names(dir, rest, bits);
        match comps.get(i).copied() {
            Some(PatternComp::Glob(g)) if !g.contains('*') => {
                let child = dir.join(g);
                if child.is_dir() {
                    self.descend_names_only(&child, comps, i + 1, bits);
                }
            }
            Some(PatternComp::Glob(g)) => {
                for child in self.children(dir, Some(g)) {
                    if child.is_dir() {
                        self.descend_names_only(&child, comps, i + 1, bits);
                    }
                }
            }
            _ => {}
        }
    }

    /// Children of `dir` whose name matches `glob` (all when `None`), sorted.
    fn children(&mut self, dir: &Path, glob: Option<&str>) -> Vec<PathBuf> {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for e in rd.flatten() {
            if !self.spend() {
                break;
            }
            let name = e.file_name();
            let name = name.to_string_lossy();
            if glob.is_none_or(|g| crate::pattern::name_matches(g, &name)) {
                out.push(e.path());
            }
        }
        out.sort();
        out
    }

    /// Every file below a credential-store subtree directory (bounded).
    fn enumerate(&mut self, dir: &Path, bits: u32, ex: &[Pattern], depth: usize) {
        if depth > 8 {
            self.plan.truncated = true;
            return;
        }
        for child in self.children(dir, None) {
            if is_symlink(&child) {
                continue;
            }
            if child.is_dir() {
                self.enumerate(&child, bits, ex, depth + 1);
            } else if !self.excluded(&child, ex) {
                self.member(&child, bits);
            }
        }
    }

    fn member(&mut self, host: &Path, bits: u32) {
        if !self.plan.members.contains_key(host) && self.plan.members.len() >= self.limits.members {
            self.plan.truncated = true;
            return;
        }
        *self.plan.members.entry(host.to_path_buf()).or_default() |= bits;
    }

    fn dir(&mut self, host: &Path, subtree: u32, flags: u32) {
        if !self.plan.dirs.contains_key(host) && self.plan.dirs.len() >= self.limits.dirs {
            self.plan.truncated = true;
            return;
        }
        let v = self.plan.dirs.entry(host.to_path_buf()).or_default();
        v.subtree |= subtree;
        v.flags |= flags;
    }

    /// Directories a pattern names, with `flags` (holding directories).
    fn flagged_dirs(&mut self, p: &Pattern, flags: u32) {
        let comps: Vec<PatternComp<'_>> = p.components().collect();
        let mut found = Vec::new();
        self.budget = 0;
        let start = self.root.to_path_buf();
        self.collect(&start, &comps, 0, &mut found);
        for d in found {
            if d.is_dir() {
                self.dir(&d, 0, flags);
            }
        }
    }

    fn collect(&mut self, dir: &Path, comps: &[PatternComp<'_>], i: usize, out: &mut Vec<PathBuf>) {
        match comps.get(i).copied() {
            None => out.push(dir.to_path_buf()),
            Some(PatternComp::Glob(g)) if !g.contains('*') => {
                let child = dir.join(g);
                if child.is_dir() {
                    self.collect(&child, comps, i + 1, out);
                }
            }
            Some(PatternComp::Glob(g)) => {
                for child in self.children(dir, Some(g)) {
                    if child.is_dir() {
                        self.collect(&child, comps, i + 1, out);
                    }
                }
            }
            Some(PatternComp::AnyDepth) => {}
        }
    }

    /// Name entries below the existing directory `anchor` for `rest`.
    fn names(&mut self, anchor: &Path, rest: &[PatternComp<'_>], bits: u32) {
        let mut chain = 0u64;
        for (k, comp) in rest.iter().enumerate().take(MAX_DEPTH) {
            let PatternComp::Glob(g) = *comp else { break };
            let last = k + 1 == rest.len();
            let subtree_tail = k + 2 == rest.len() && rest.get(k + 1) == Some(&PatternComp::AnyDepth);
            let value = if last {
                bits
            } else if subtree_tail {
                bits | NM_SUBTREE
            } else {
                NM_PREFIX | (bits & NM_NOT)
            };
            let key = NameEntryKey {
                anchor: anchor.to_path_buf(),
                depth: u8::try_from(k).unwrap_or(u8::MAX),
                chain,
                name: NameKey::of(g),
            };
            if !self.plan.names.contains_key(&key) && self.plan.names.len() >= self.limits.names {
                self.plan.truncated = true;
                return;
            }
            if let Some(text) = NameKey::literal(g) {
                self.literals.entry(key.clone()).or_insert_with(|| text.to_owned());
            }
            *self.plan.names.entry(key).or_default() |= value;
            chain = chain_next(chain, NameKey::intermediate(g));
        }
    }

    /// Ancestor flags for every member and directory: `PD_ANCESTOR` up to
    /// the root, `PD_ANCHOR_ANCESTOR` for `trust-anchors` (below `/`).
    fn ancestors(&mut self) {
        let mut todo: Vec<(PathBuf, u32)> = self.plan.members.iter().map(|(p, b)| (p.clone(), *b)).collect();
        todo.extend(
            self.plan
                .dirs
                .iter()
                .filter(|(_, v)| v.subtree != 0)
                .map(|(p, v)| (p.clone(), v.subtree)),
        );
        for (path, bits) in todo {
            if bits & !(SetMask::USER_FILES | SetMask::SYNC_ROOTS) == 0 {
                continue;
            }
            let anchor = bits & SetMask::TRUST_ANCHORS != 0;
            let mut cur = path.parent();
            while let Some(d) = cur {
                if !d.starts_with(self.root) || d == self.root.parent().unwrap_or(self.root) {
                    break;
                }
                let flags = PD_ANCESTOR
                    | if anchor && d != self.root {
                        PD_ANCHOR_ANCESTOR
                    } else {
                        0
                    };
                let known = self.plan.dirs.get(d).is_some_and(|v| v.flags & flags == flags);
                if known {
                    break;
                }
                self.dir(d, 0, flags);
                if d == self.root {
                    break;
                }
                cur = d.parent();
            }
        }
    }

    /// The prefix and suffix lengths the names use; above [`MAX_LENS`]
    /// distinct lengths, the longest are shortened (a shorter prefix or
    /// suffix matches more names: tighter).
    fn lens(&mut self) {
        let mut pre: Vec<u8> = Vec::new();
        let mut suf: Vec<u8> = Vec::new();
        for k in self.plan.names.keys() {
            match k.name {
                NameKey::Prefix { len, .. } => pre.push(len),
                NameKey::Suffix { len, .. } => suf.push(len),
                _ => {}
            }
        }
        for v in [&mut pre, &mut suf] {
            v.sort_unstable();
            v.dedup();
        }
        if pre.len() > MAX_LENS || suf.len() > MAX_LENS {
            self.shorten(&pre, &suf);
            return;
        }
        self.plan.prefix_lens = pre;
        self.plan.suffix_lens = suf;
    }

    /// Keeps the [`MAX_LENS`] shortest prefix and suffix lengths and
    /// re-keys every other prefix or suffix entry to the longest kept length
    /// below it, hashing the first (prefix) or last (suffix) bytes of its
    /// text: `krb5cc_*` becomes `krb5c*`, which matches more names (tighter)
    /// and never every name. An exclusion is not widened: one whose length
    /// is not kept is dropped (the objects stay in the set). Only an entry
    /// whose text is unknown falls back to `*`, reported as truncation.
    fn shorten(&mut self, pre: &[u8], suf: &[u8]) {
        let keep = |all: &[u8]| -> Vec<u8> { all.iter().copied().take(MAX_LENS).collect() };
        let (kp, ks) = (keep(pre), keep(suf));
        let below = |kept: &[u8], len: u8| kept.iter().copied().filter(|l| *l <= len).max();
        let names = std::mem::take(&mut self.plan.names);
        for (mut k, v) in names {
            let text = self.literals.get(&k).map(String::as_bytes);
            let (prefix, len) = match k.name {
                NameKey::Prefix { len, .. } if !kp.contains(&len) => (true, len),
                NameKey::Suffix { len, .. } if !ks.contains(&len) => (false, len),
                _ => {
                    *self.plan.names.entry(k).or_default() |= v;
                    continue;
                }
            };
            if v & NM_NOT != 0 {
                continue;
            }
            let kept = below(if prefix { &kp } else { &ks }, len);
            let short = kept.zip(text).and_then(|(kl, t)| {
                let n = usize::from(kl);
                let part = if prefix {
                    t.get(..n)
                } else {
                    t.len().checked_sub(n).and_then(|i| t.get(i..))
                }?;
                Some(if prefix {
                    NameKey::Prefix {
                        len: kl,
                        hash: fnv(SEED_PREFIX, part),
                    }
                } else {
                    NameKey::Suffix {
                        len: kl,
                        hash: fnv(SEED_SUFFIX, part),
                    }
                })
            });
            k.name = short.unwrap_or_else(|| {
                self.plan.truncated = true;
                NameKey::Wild
            });
            *self.plan.names.entry(k).or_default() |= v;
        }
        self.plan.prefix_lens = kp;
        self.plan.suffix_lens = ks;
    }
}

fn is_symlink(p: &Path) -> bool {
    p.symlink_metadata().is_ok_and(|m| m.file_type().is_symlink())
}

/// The userspace mirror of the kernel name lookup (`sets_name_bits` in
/// `sets.bpf.c`): the set bits the names give `path` (a host path), from
/// up to [`MAX_DEPTH`] anchors above it that are in `anchors`.
pub fn name_bits(plan: &KernelPlan, path: &Path) -> u32 {
    let comps: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    let n = comps.len();
    let mut out = 0u32;
    // Level d: the anchor is d + 1 components above the name.
    for d in 0..MAX_DEPTH {
        let Some(anchor_len) = n.checked_sub(d + 1) else { break };
        let anchor: PathBuf = std::iter::once(String::from("/"))
            .chain(comps.iter().take(anchor_len).cloned())
            .collect();
        let between = comps.get(anchor_len..n - 1).unwrap_or_default();
        let name = comps.get(n - 1).map_or("", String::as_str);
        out |= level_bits(plan, &anchor, between, name);
        // A subtree entry on one of the components between (`a/**` below
        // the anchor) makes everything below it a member.
        for (j, comp) in between.iter().enumerate() {
            let v = level_bits(plan, &anchor, between.get(..j).unwrap_or_default(), comp);
            if v & NM_SUBTREE != 0 {
                out |= v;
            }
        }
    }
    out & SET_BITS_MASK
}

/// Bits of `name` at one level, exclusions applied; only entries with
/// [`NM_SUBTREE`] or member bits count, never [`NM_PREFIX`] alone.
fn level_bits(plan: &KernelPlan, anchor: &Path, between: &[String], name: &str) -> u32 {
    let mut inc = 0u32;
    let mut exc = 0u32;
    for chain in chains(between) {
        for (k, v) in plan
            .names
            .range(
                NameEntryKey {
                    anchor: anchor.to_path_buf(),
                    depth: u8::try_from(between.len()).unwrap_or(u8::MAX),
                    chain,
                    name: NameKey::Exact(0),
                }..,
            )
            .take_while(|(k, _)| k.anchor == anchor && usize::from(k.depth) == between.len() && k.chain == chain)
        {
            if !k.name.matches(name) {
                continue;
            }
            if v & NM_NOT != 0 {
                exc |= v & SET_BITS_MASK;
            } else {
                inc |= v & (SET_BITS_MASK | NM_SUBTREE);
            }
        }
    }
    inc & !exc
}

/// Every chain the kernel tries for `between` (exact or wildcard per
/// component).
fn chains(between: &[String]) -> Vec<u64> {
    let mut out = vec![0u64];
    for c in between {
        let exact = fnv(SEED_EXACT, c.as_bytes());
        out = out
            .iter()
            .flat_map(|ch| [chain_next(*ch, exact), chain_next(*ch, NAME_WILD)])
            .collect();
    }
    out
}

#[cfg(test)]
mod tests;
