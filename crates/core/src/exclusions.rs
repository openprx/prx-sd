//! Default scan exclusions (P008 batch 2 design 4.1-4.6 and 4.9).
//!
//! A file is skipped by default only when it lies in a named area of the
//! process's own trusted data directory `D` **and** its content is the
//! product's own format for that area:
//!
//! - `D/yara/` and `D/yara-local/` (`yar`, `yara`, `rule`): a file this
//!   engine build compiled (by identity), or a file changed after the build
//!   that compiles on its own (R1, audit N3);
//! - `D/.update-staging-*` (`yar`, `yara`, `rule`): a fresh staging
//!   directory owned by the effective user and not a link, holding a file
//!   that compiles on its own (R2);
//! - `D/audit/` (`jsonl`): every line is an audit record exactly as the
//!   audit writer emits it, with no raw shell metacharacter (R3, audit N4);
//! - on macOS, Apple's `XProtect.bundle` rule text under a chain of
//!   root-owned directories without ACL entries (R4, design 4.5).
//!
//! Every directory from `D` down to the file's parent must be trusted, and
//! the walk from `D` is descriptor-relative and never follows a link
//! (Unix). The identity of `D` is checked again at the start of every
//! classification session. Anything that does not meet these rules is
//! scanned normally. Skips are counted and reported, never a Clean verdict.

use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize, Serializer};

use prx_sd_signatures::{FileIdentity, YaraEngine, compiles_alone};

use crate::datadir::DataDirTrust;
use crate::result::ExclusionArea;

/// Name prefix of the update staging directories inside the data directory
/// (design 4.6).
pub const STAGING_PREFIX: &str = ".update-staging-";

/// Oldest update staging directory whose rule files are skipped (R2).
pub const STAGING_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(3600);

/// Largest audit log file that is skipped (R3).
pub const MAX_AUDIT_LOG: u64 = 64 * 1024 * 1024;

/// Largest rule file skipped under R1 (b) and R2, and largest Apple rule
/// file skipped under R4.
pub const MAX_RULE_TEXT: u64 = prx_sd_signatures::yara::MAX_STANDALONE_RULE_SOURCE as u64;

/// Extensions of rule files in the rule and staging areas.
const RULE_EXTENSIONS: &[&str] = &["yar", "yara", "rule"];

/// The data directory's managed rule directory, which holds the legacy and
/// superseded copies of built-in rule files.
const MANAGED_RULES_DIR: &str = "yara";

/// Extensions of audit log files.
const AUDIT_EXTENSIONS: &[&str] = &["jsonl"];

/// Why the default exclusions are off for an engine (design 4.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ExclusionOffReason {
    /// `sd scan --no-default-exclusions`, or switched off in code.
    DisabledForRun,
    /// The data directory is not trusted for the running user (design 4.4).
    DataDirUntrusted,
    /// The data directory at the judged location is no longer the
    /// directory the engine was built on.
    DataDirReplaced,
    /// The engine has no data directory.
    NoDataDir,
}

impl ExclusionOffReason {
    /// The serde word.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DisabledForRun => "disabled_for_run",
            Self::DataDirUntrusted => "data_dir_untrusted",
            Self::DataDirReplaced => "data_dir_replaced",
            Self::NoDataDir => "no_data_dir",
        }
    }

    /// A short description for the scan summary.
    pub const fn describe(self) -> &'static str {
        match self {
            Self::DisabledForRun => "disabled for this run",
            Self::DataDirUntrusted => "data directory not trusted",
            Self::DataDirReplaced => "data directory replaced since the engine was built",
            Self::NoDataDir => "no data directory",
        }
    }
}

/// Whether the default exclusions apply (design 4.9).
///
/// Serialised as `"active"` or `{"off": "<reason>"}` (the `--json-object`
/// summary form).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExclusionState {
    /// Areas of the data directory (and on macOS Apple's rule stores) are
    /// skipped when their content rules hold.
    Active,
    /// Nothing is skipped by default.
    Off { reason: ExclusionOffReason },
}

impl Serialize for ExclusionState {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        match self {
            Self::Active => serializer.serialize_str("active"),
            Self::Off { reason } => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("off", reason)?;
                map.end()
            }
        }
    }
}

/// Device and inode of a directory or file (Unix); `None` elsewhere.
pub(crate) type DirKey = Option<(u64, u64)>;

#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)] // `None` on other platforms
pub(crate) fn dir_key(metadata: &std::fs::Metadata) -> DirKey {
    use std::os::unix::fs::MetadataExt as _;
    Some((metadata.dev(), metadata.ino()))
}

#[cfg(not(unix))]
pub(crate) const fn dir_key(_metadata: &std::fs::Metadata) -> DirKey {
    None
}

/// The data directory the exclusions are bound to.
#[derive(Debug)]
struct Base {
    /// Canonical location (the one the trust decision judged).
    dir: PathBuf,
    /// Identity recorded at engine build.
    key: DirKey,
}

/// The data directory the exclusions of an engine build are bound to, or
/// why they are off.
fn decide_base(enabled: bool, trust: Option<&DataDirTrust>) -> Result<Base, ExclusionOffReason> {
    if !enabled {
        return Err(ExclusionOffReason::DisabledForRun);
    }
    let trust = trust.ok_or(ExclusionOffReason::NoDataDir)?;
    let Some(dir) = trust.trusted_dir() else {
        tracing::warn!(data_dir = ?trust.given(), "default exclusions off: data directory not trusted");
        return Err(ExclusionOffReason::DataDirUntrusted);
    };
    match std::fs::metadata(dir) {
        Ok(metadata) if metadata.is_dir() => Ok(Base {
            dir: dir.to_path_buf(),
            key: dir_key(&metadata),
        }),
        _ => Err(ExclusionOffReason::DataDirReplaced),
    }
}

/// The default exclusions of one engine build.
#[derive(Debug)]
pub(crate) struct Exclusions {
    base: Result<Base, ExclusionOffReason>,
    /// Whether the one warning about a replaced data directory was logged.
    replaced_warned: AtomicBool,
}

impl Exclusions {
    /// Decide at engine build: `enabled` is `ScanConfig::default_exclusions`,
    /// `trust` the engine's decision for its data directory.
    pub(crate) fn new(enabled: bool, trust: Option<&DataDirTrust>) -> Self {
        Self {
            base: decide_base(enabled, trust),
            replaced_warned: AtomicBool::new(false),
        }
    }

    /// The state now: the identity of the data directory is checked again.
    pub(crate) fn state(&self) -> ExclusionState {
        match &self.base {
            Err(reason) => ExclusionState::Off { reason: *reason },
            Ok(base) => {
                let same = std::fs::metadata(&base.dir).is_ok_and(|m| m.is_dir() && dir_key(&m) == base.key);
                if same {
                    ExclusionState::Active
                } else {
                    ExclusionState::Off {
                        reason: ExclusionOffReason::DataDirReplaced,
                    }
                }
            }
        }
    }

    fn warn_replaced(&self, base: &Base) {
        if !self.replaced_warned.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                data_dir = ?base.dir,
                "the data directory is no longer the one the engine was built on; default exclusions off"
            );
        }
    }

    /// Start classifying (one `scan_file` call or one walk): the identity of
    /// the data directory is checked again (design 4.4 "Re-check"). `None`
    /// when the exclusions are off or the directory was replaced.
    pub(crate) fn session<'a>(&'a self, yara: &'a YaraEngine, built_at_ns: i64) -> Option<Session<'a>> {
        let base = self.base.as_ref().ok()?;
        let Some(root) = open_base(base) else {
            self.warn_replaced(base);
            return None;
        };
        Some(Session {
            base,
            root,
            yara,
            built_at_ns,
            #[cfg(unix)]
            now: std::time::SystemTime::now(),
        })
    }
}

/// The data directory opened for one session, when it is still the one
/// recorded.
#[cfg(unix)]
type BaseDir = prx_sd_safefs::fsat::Dir;

#[cfg(unix)]
fn open_base(base: &Base) -> Option<BaseDir> {
    use prx_sd_safefs::fsat;
    let walked = fsat::walk(&base.dir, fsat::effective_uid()).ok()?;
    if !walked.missing.is_empty() {
        return None;
    }
    let dir = walked.deepest;
    (Some((dir.id().dev, dir.id().ino)) == base.key && dir.trusted()).then_some(dir)
}

#[cfg(not(unix))]
type BaseDir = ();

#[cfg(not(unix))]
fn open_base(base: &Base) -> Option<BaseDir> {
    let metadata = std::fs::symlink_metadata(&base.dir).ok()?;
    (metadata.is_dir() && !is_link_like(&metadata)).then_some(())
}

/// A symbolic link, or on Windows any reparse point.
#[cfg(not(unix))]
fn is_link_like(metadata: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    metadata.file_type().is_symlink()
}

/// `path` relative to `base`, comparing components (never a string
/// prefix): case-sensitively on Unix, case-insensitively on Windows.
pub(crate) fn relative_to(path: &Path, base: &Path) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let lower = |c: Component<'_>| c.as_os_str().to_string_lossy().to_lowercase();
        let mut rest = path.components();
        for b in base.components() {
            let p = rest.next()?;
            if lower(p) != lower(b) {
                return None;
            }
        }
        Some(rest.as_path().to_path_buf())
    }
    #[cfg(not(windows))]
    {
        path.strip_prefix(base).ok().map(Path::to_path_buf)
    }
}

/// The area named by the first component below the data directory.
fn area_of(first: &str) -> Option<ExclusionArea> {
    match first {
        MANAGED_RULES_DIR | "yara-local" => Some(ExclusionArea::Rules),
        "audit" => Some(ExclusionArea::AuditLog),
        name if name.starts_with(STAGING_PREFIX) && name.len() > STAGING_PREFIX.len() => {
            Some(ExclusionArea::UpdateStaging)
        }
        _ => None,
    }
}

/// Whether `name` has one of `extensions`, compared case-insensitively.
fn has_extension(name: &Path, extensions: &[&str]) -> bool {
    name.extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|ext| extensions.iter().any(|e| e.eq_ignore_ascii_case(ext)))
}

const fn candidate_extensions(area: ExclusionArea) -> &'static [&'static str] {
    match area {
        ExclusionArea::Rules | ExclusionArea::UpdateStaging => RULE_EXTENSIONS,
        ExclusionArea::AuditLog => AUDIT_EXTENSIONS,
        ExclusionArea::AppleRuleStore => apple::APPLE_EXTENSIONS,
        // An area this build does not know excludes nothing: the file is scanned.
        _ => &[],
    }
}

/// Read at most `limit` bytes from `file`; `None` when it holds more or
/// cannot be read.
fn read_bounded(file: &std::fs::File, limit: u64) -> Option<Vec<u8>> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    // From the start, whatever an earlier read of the same handle left
    // (audit R2-F1: R1 (a) may have read it already).
    let mut handle = file;
    handle.seek(SeekFrom::Start(0)).ok()?;
    let mut data = Vec::new();
    handle.take(limit.saturating_add(1)).read_to_end(&mut data).ok()?;
    (data.len() as u64 <= limit).then_some(data)
}

/// R1 (a): the rule file with `identity` holds bytes this build compiled
/// (design 4.3, amendment N10 15.2). With a file id (Unix: device and
/// inode, plus size and times the owner cannot all set) the identity of a
/// compiled file decides. Without one (Windows) size and times are
/// forgeable, so the content read by `read` (at most [`MAX_RULE_TEXT`]
/// bytes) must have the SHA-256 of a compiled file.
pub(crate) fn compiled_by_this_build(
    identity: &FileIdentity,
    identity_compiled: impl FnOnce(&FileIdentity) -> bool,
    sha256_compiled: impl FnOnce(&[u8; 32]) -> bool,
    read: impl FnOnce() -> Option<Vec<u8>>,
) -> bool {
    if identity.has_file_id() {
        return identity_compiled(identity);
    }
    identity.size <= MAX_RULE_TEXT
        && read().is_some_and(|data| {
            <[u8; 32]>::try_from(prx_sd_signatures::hash::sha256_hash(&data).as_slice())
                .is_ok_and(|sha| sha256_compiled(&sha))
        })
}

/// Whether `rel` (relative to the data directory) is a legacy or superseded
/// copy of a built-in rule file in `yara/` (design 5.2, 5.3): no build
/// loads it, so R1 (b) never applies there (amendment N10 15.2).
pub(crate) fn never_loaded_rule_path(rel: &Path) -> bool {
    let mut names = Vec::new();
    for component in rel.components() {
        match component {
            Component::Normal(name) => match name.to_str() {
                Some(name) => names.push(name),
                None => return false,
            },
            _ => return false,
        }
    }
    let Some((&MANAGED_RULES_DIR, below)) = names.split_first() else {
        return false;
    };
    let joined = below.join("/");
    prx_sd_signatures::EMBEDDED_RULE_FILES
        .iter()
        .any(|e| e.rel_path == joined || e.supersedes == joined)
}

/// Whether the rule loader refuses a rule file with `metadata` in a
/// directory owned by `dir_uid` (P008 2b-F audit F4), so it is never
/// skipped as a file the build compiled or could compile.
#[cfg(unix)]
fn rule_file_refused(metadata: &std::fs::Metadata, dir_uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    prx_sd_signatures::rule_walk::file_refusal(metadata.uid(), metadata.mode(), dir_uid).is_some()
}

/// R3: the content of an audit log file as the product writes it (design
/// 4.3): valid UTF-8 without NUL, at least one line, every line an audit
/// record without raw shell metacharacters or control characters.
pub(crate) fn audit_log_content_ok(data: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    if text.is_empty() || text.contains('\0') {
        return false;
    }
    let body = text.strip_suffix('\n').unwrap_or(text);
    body.split('\n').all(prx_sd_remediation::audit::is_product_record_line)
}

/// R2: an update staging directory with this owner and age (now minus its
/// birth time, or its change time where the platform reports no birth
/// time) for a process with effective uid `euid`. A time in the future is
/// not fresh.
#[cfg(unix)]
pub(crate) fn staging_dir_ok(owner: u32, euid: u32, age: Option<std::time::Duration>) -> bool {
    owner == euid && age.is_some_and(|age| age < STAGING_MAX_AGE)
}

/// One classification session (see [`Exclusions::session`]).
pub(crate) struct Session<'a> {
    base: &'a Base,
    root: BaseDir,
    yara: &'a YaraEngine,
    built_at_ns: i64,
    /// The time the staging age is measured against (R2; staging is
    /// skipped only on Unix).
    #[cfg(unix)]
    now: std::time::SystemTime,
}

impl Session<'_> {
    /// The same session measuring the staging age at `now` (tests of R2
    /// through the classifier).
    #[cfg(all(test, unix))]
    pub(crate) const fn at(mut self, now: std::time::SystemTime) -> Self {
        self.now = now;
        self
    }

    /// The area that excludes the file at the canonical location
    /// `canonical`, when its content rule holds; `None` when it is scanned.
    pub(crate) fn classify(&self, canonical: &Path) -> Option<ExclusionArea> {
        self.classify_walked(canonical, None)
    }

    /// [`Session::classify`] for a walked entry whose device and inode the
    /// walk saw (`walked`, Unix): in the data directory the file opened
    /// relative to the data directory must be that same file, so a tree
    /// swapped in after the session opened is never classified against the
    /// old directory's files (audit F3).
    pub(crate) fn classify_walked(&self, canonical: &Path, walked: DirKey) -> Option<ExclusionArea> {
        if let Some(rel) = relative_to(canonical, &self.base.dir) {
            return self.classify_in_data_dir(&rel, walked);
        }
        apple::classify(canonical)
    }

    /// The area and the components of `rel` (relative to the data
    /// directory), when it names a candidate file in an area.
    fn candidate(rel: &Path) -> Option<(ExclusionArea, Vec<&std::ffi::OsStr>)> {
        let mut names = Vec::new();
        for component in rel.components() {
            match component {
                Component::Normal(name) => names.push(name),
                _ => return None,
            }
        }
        // A directory of the area and a file below it.
        if names.len() < 2 {
            return None;
        }
        let area = area_of(names.first()?.to_str()?)?;
        let file = names.last()?;
        has_extension(Path::new(file), candidate_extensions(area)).then_some((area, names))
    }

    /// R1 for the opened rule file at `rel` with `identity` (design 4.3,
    /// amendment N10). Both checks read the same handle; each read starts
    /// at the beginning of the file.
    pub(crate) fn rule_file_ok(&self, rel: &Path, identity: &FileIdentity, file: &std::fs::File) -> bool {
        let compiled = compiled_by_this_build(
            identity,
            |id| self.yara.compiled_file_by_identity(id),
            |sha| self.yara.compiled_file_by_sha256(sha).is_some(),
            || read_bounded(file, MAX_RULE_TEXT),
        );
        if compiled {
            return true;
        }
        // R1 (b): never at a path no build loads (amendment N10).
        !never_loaded_rule_path(rel)
            && identity.ctime_ns > self.built_at_ns
            && identity.size <= MAX_RULE_TEXT
            && read_bounded(file, MAX_RULE_TEXT).is_some_and(|data| compiles_alone(&data))
    }

    /// The content rule of `area` for the opened regular file at `rel`
    /// (relative to the data directory).
    fn content_ok(&self, area: ExclusionArea, rel: &Path, file: &std::fs::File, metadata: &std::fs::Metadata) -> bool {
        match area {
            ExclusionArea::Rules => self.rule_file_ok(rel, &FileIdentity::of(metadata), file),
            ExclusionArea::UpdateStaging => {
                metadata.len() <= MAX_RULE_TEXT
                    && read_bounded(file, MAX_RULE_TEXT).is_some_and(|data| compiles_alone(&data))
            }
            ExclusionArea::AuditLog => {
                metadata.len() <= MAX_AUDIT_LOG
                    && read_bounded(file, MAX_AUDIT_LOG).is_some_and(|data| audit_log_content_ok(&data))
            }
            // `AppleRuleStore` is decided by its own rule, never here; an area
            // this build does not know is scanned, never excluded.
            _ => false,
        }
    }

    #[cfg(unix)]
    fn classify_in_data_dir(&self, rel: &Path, walked: DirKey) -> Option<ExclusionArea> {
        use prx_sd_safefs::fsat;
        let (area, names) = Self::candidate(rel)?;
        let (file_name, dirs) = names.split_last()?;
        let euid = fsat::effective_uid();
        let mut current: Option<fsat::Dir> = None;
        for (depth, name) in dirs.iter().enumerate() {
            let parent = current.as_ref().unwrap_or(&self.root);
            let dir = fsat::open_existing_dir(parent, name, euid).ok()?;
            if !dir.trusted() {
                return None;
            }
            if depth == 0 && area == ExclusionArea::UpdateStaging && !staging_dir_fresh(&dir, euid, self.now) {
                return None;
            }
            current = Some(dir);
        }
        let parent = current.as_ref().unwrap_or(&self.root);
        let file = fsat::open_file_nofollow(parent, file_name).ok()?;
        let metadata = file.metadata().ok()?;
        if walked.is_some() && dir_key(&metadata) != walked {
            return None;
        }
        // A rule file the loader refuses (P008 2b-F audit F4: writable by
        // group or others, or owned by neither root nor its directory's
        // owner) is never product data.
        if area == ExclusionArea::Rules && rule_file_refused(&metadata, parent.uid()) {
            return None;
        }
        (metadata.is_file() && self.content_ok(area, rel, &file, &metadata)).then_some(area)
    }

    /// Without descriptor-relative opens (Windows): every directory on the
    /// way must be a plain directory, not a link or reparse point; the data
    /// directory's trust comes from its location (design 4.4 "Windows").
    /// Ownership cannot be checked, so update staging is never skipped.
    #[cfg(not(unix))]
    fn classify_in_data_dir(&self, rel: &Path, _walked: DirKey) -> Option<ExclusionArea> {
        let _ = &self.root;
        let (area, names) = Self::candidate(rel)?;
        if area == ExclusionArea::UpdateStaging {
            return None;
        }
        let (file_name, dirs) = names.split_last()?;
        let mut path = self.base.dir.clone();
        for name in dirs {
            path.push(name);
            let metadata = std::fs::symlink_metadata(&path).ok()?;
            if !metadata.is_dir() || is_link_like(&metadata) {
                return None;
            }
        }
        path.push(file_name);
        let metadata = std::fs::symlink_metadata(&path).ok()?;
        if !metadata.is_file() || is_link_like(&metadata) {
            return None;
        }
        let file = std::fs::File::open(&path).ok()?;
        let metadata = file.metadata().ok()?;
        (metadata.is_file() && self.content_ok(area, rel, &file, &metadata)).then_some(area)
    }
}

/// Age of an opened update staging directory at `now`: now minus its
/// birth time, or its change time where the platform reports no birth
/// time. `None` when neither can be read or the time lies after `now`.
#[cfg(unix)]
pub fn staging_dir_age(dir: &prx_sd_safefs::fsat::Dir, now: std::time::SystemTime) -> Option<std::time::Duration> {
    use std::os::fd::AsFd as _;
    let owned = dir.as_fd().try_clone_to_owned().ok()?;
    let metadata = std::fs::File::from(owned).metadata().ok()?;
    let born = metadata.created().ok().or_else(|| {
        use std::os::unix::fs::MetadataExt as _;
        let secs = u64::try_from(metadata.ctime()).ok()?;
        let nanos = u32::try_from(metadata.ctime_nsec()).ok()?;
        std::time::UNIX_EPOCH.checked_add(std::time::Duration::new(secs, nanos))
    })?;
    now.duration_since(born).ok()
}

/// R2 for an opened staging directory at `now`: owned by the effective
/// user and younger than [`STAGING_MAX_AGE`].
#[cfg(unix)]
fn staging_dir_fresh(dir: &prx_sd_safefs::fsat::Dir, euid: u32, now: std::time::SystemTime) -> bool {
    staging_dir_ok(dir.uid(), euid, staging_dir_age(dir, now))
}

/// Apple's `XProtect` rule stores (design 4.2 and 4.5): the table exists on
/// macOS only.
pub(crate) mod apple {
    use std::path::Path;

    #[cfg(unix)]
    use crate::result::ExclusionArea;

    /// Extensions of Apple rule files.
    pub const APPLE_EXTENSIONS: &[&str] = &["yara", "yr", "yar"];

    /// Bytes at the start of an Apple rule file that must hold no NUL.
    #[cfg(unix)]
    pub const HEADER_LEN: usize = 4096;

    /// The canonical locations of Apple's rule bundles (macOS only).
    #[cfg(target_os = "macos")]
    pub const APPLE_RULE_STORES: &[&str] = &[
        "/Library/Apple/System/Library/CoreServices/XProtect.bundle",
        "/System/Library/CoreServices/XProtect.bundle",
        "/private/var/protected/xprotect/XProtect.bundle",
    ];

    /// No Apple rule stores outside macOS (read only by the Unix
    /// classifier).
    #[cfg(all(any(unix, test), not(target_os = "macos")))]
    pub const APPLE_RULE_STORES: &[&str] = &[];

    /// What the chain rule needs to know about one directory on the way to
    /// an Apple rule file.
    #[cfg(any(unix, test))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ComponentFacts {
        pub is_dir: bool,
        pub is_link: bool,
        pub uid: u32,
        pub mode: u32,
        /// Extended ACL entries; an ACL that cannot be read counts as one.
        pub acl_entries: usize,
    }

    /// One directory of the chain: a directory, not a link, owned by root,
    /// not writable by group or others, no extended ACL entry.
    #[cfg(any(unix, test))]
    #[allow(clippy::verbose_bit_mask)] // the group and other write bits, spelled as the design states them
    pub const fn component_trusted(facts: ComponentFacts) -> bool {
        facts.is_dir && !facts.is_link && facts.uid == 0 && facts.mode & 0o022 == 0 && facts.acl_entries == 0
    }

    /// Every directory from `/` to the file's parent passes
    /// [`component_trusted`].
    #[cfg(any(unix, test))]
    pub fn chain_trusted(chain: &[ComponentFacts]) -> bool {
        !chain.is_empty() && chain.iter().copied().all(component_trusted)
    }

    /// The directories whose facts the chain rule checks for the file
    /// `file`: its parent and every ancestor up to `/`, so the directories
    /// inside the bundle (`Contents/Resources`) as well as the bundle and
    /// the directories above it.
    #[cfg(any(unix, test))]
    pub fn chain_of(file: &Path) -> Vec<&Path> {
        file.parent().map(Path::ancestors).into_iter().flatten().collect()
    }

    /// R4 for the file itself: at most 4 MiB, no execute bit, no NUL in the
    /// header.
    #[cfg(any(unix, test))]
    pub const fn file_ok(size: u64, mode: u32, header_has_nul: bool) -> bool {
        size <= super::MAX_RULE_TEXT && mode & 0o111 == 0 && !header_has_nul
    }

    /// Extended ACL entries of `path` (not following a link); one when the
    /// ACL cannot be read, so the check fails closed.
    #[cfg(target_os = "macos")]
    fn acl_entries(path: &Path) -> usize {
        use std::os::unix::ffi::OsStrExt as _;

        use libc::{c_char, c_int, c_void};

        const ACL_TYPE_EXTENDED: c_int = 0x0000_0100;
        const ACL_FIRST_ENTRY: c_int = 0;

        // SAFETY: declarations of three functions of the macOS C library
        // (<sys/acl.h>) with their documented signatures; `acl_t` and
        // `acl_entry_t` are opaque pointers.
        unsafe extern "C" {
            fn acl_get_link_np(path: *const c_char, acl_type: c_int) -> *mut c_void;
            fn acl_get_entry(acl: *mut c_void, entry_id: c_int, entry: *mut *mut c_void) -> c_int;
            fn acl_free(obj: *mut c_void) -> c_int;
        }

        let Ok(c_path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
            return 1;
        };
        // SAFETY: `c_path` is a valid NUL-terminated string that outlives the
        // call; the function does not keep the pointer.
        let acl = unsafe { acl_get_link_np(c_path.as_ptr(), ACL_TYPE_EXTENDED) };
        if acl.is_null() {
            // ENOENT: the file has no extended ACL. Anything else: unknown.
            return usize::from(std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT));
        }
        let mut entry: *mut c_void = std::ptr::null_mut();
        // SAFETY: `acl` is a valid ACL returned above and not yet freed;
        // `entry` is a valid out-pointer for the duration of the call.
        let first = unsafe { acl_get_entry(acl, ACL_FIRST_ENTRY, &raw mut entry) };
        // SAFETY: `acl` came from `acl_get_link_np` and is freed exactly once;
        // `entry` points into it and is not used afterwards.
        unsafe { acl_free(acl) };
        usize::from(first == 0)
    }

    /// No ACL support is used outside macOS (the Apple table is empty
    /// there); fail closed.
    #[cfg(all(unix, not(target_os = "macos")))]
    const fn acl_entries(_path: &Path) -> usize {
        1
    }

    /// Facts of one directory of the chain.
    #[cfg(unix)]
    fn facts(path: &Path) -> Option<ComponentFacts> {
        use std::os::unix::fs::MetadataExt as _;
        let metadata = std::fs::symlink_metadata(path).ok()?;
        Some(ComponentFacts {
            is_dir: metadata.is_dir(),
            is_link: metadata.file_type().is_symlink(),
            uid: metadata.uid(),
            mode: metadata.mode(),
            acl_entries: acl_entries(path),
        })
    }

    /// The Apple rule store area for the canonical file `canonical`, when
    /// R4 and the chain rule hold.
    #[cfg(unix)]
    pub fn classify(canonical: &Path) -> Option<ExclusionArea> {
        use std::io::Read as _;
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

        APPLE_RULE_STORES
            .iter()
            .find(|store| canonical.starts_with(Path::new(store)))?;
        let name = canonical.file_name()?;
        if !super::has_extension(Path::new(name), APPLE_EXTENSIONS) {
            return None;
        }
        let chain: Option<Vec<ComponentFacts>> = chain_of(canonical).into_iter().map(facts).collect();
        if !chain_trusted(&chain?) {
            return None;
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(canonical)
            .ok()?;
        let metadata = file.metadata().ok()?;
        if !metadata.is_file() {
            return None;
        }
        let mut header = Vec::with_capacity(HEADER_LEN);
        (&file).take(HEADER_LEN as u64).read_to_end(&mut header).ok()?;
        file_ok(metadata.len(), metadata.mode(), header.contains(&0)).then_some(ExclusionArea::AppleRuleStore)
    }

    /// No Apple rule stores outside Unix.
    #[cfg(not(unix))]
    pub const fn classify(_canonical: &Path) -> Option<crate::result::ExclusionArea> {
        None
    }
}
