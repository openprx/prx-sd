//! YARA-X integration for rule-based malware detection.
//!
//! Uses the `yara-x` crate (a pure-Rust YARA implementation) to compile and
//! scan data against YARA rules in two rule sets (P008 batch 2 design 5 and
//! 7.2): set 1, the built-in rules compiled from the binary
//! ([`crate::embedded`]), and set 2, the `.yar`, `.yara` and `.rule` files
//! under the data directory's `yara/` and `yara-local/`. The namespace of a
//! rule is the path of its file relative to its root, without extension
//! (`builtin/test/eicar`, `elastic/Windows_Trojan_X`, `local/my_rules`), so
//! files with the same name in two directories never collide. Includes are
//! disabled in both sets.

use std::collections::{HashMap, HashSet};
use std::path::{Component, Path};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::embedded::EmbeddedRuleFile;
use crate::rule_digest::parse_rule_source;
use crate::rule_walk::{self, FileIdentity, RuleFile, WalkSkips};

/// Metadata keys copied from a matching rule into [`YaraMatch::meta`].
/// Everything else in the rule's `meta:` block is dropped.
const META_ALLOWLIST: &[&str] = &[
    "severity",
    "score",
    "threat_level",
    "confidence",
    "category",
    "threat_name",
    "malware_family",
    "family",
    "malware",
    "description",
];

/// Longest text value, in characters, copied from rule metadata.
pub const MAX_META_TEXT_CHARS: usize = 256;

/// Most metadata entries copied per match.
pub const MAX_META_ENTRIES: usize = 16;

/// Source reported for a rule file directly in the rules directory.
pub const SOURCE_LOCAL: &str = "local";

/// Source reported for a rule file that cannot be attributed to a valid
/// source name.
///
/// That is a file in a subdirectory whose name is not a valid source name
/// (not UTF-8, longer than 64 bytes, or with characters outside
/// `[A-Za-z0-9._-]`), or a rule whose file is not known. It is itself not a
/// valid source name, so it cannot collide with a directory and cannot be
/// configured in `yara_levels`; the severity policy caps it.
pub const SOURCE_UNATTRIBUTED: &str = "(unattributed)";

/// Source reported for a namespace fed by rule files of more than one source.
///
/// With namespaces from relative paths (design 5.2) a namespace is fed by
/// one directory, so this no longer arises from a normal load; it is kept as
/// the fail-safe attribution should two sources ever share a namespace.
pub const SOURCE_MIXED: &str = "mixed";

/// Source reported for the built-in rules.
pub const SOURCE_BUILTIN: &str = "builtin";

/// Directories first-run setup used to write the built-in rules into; files
/// under them in `yara/` are reported as [`SOURCE_BUILTIN`], like the
/// downloaded `builtin/` copy (P008 1s design 4.4).
const BUILTIN_DIRS: &[&str] = &["test", "malware", "packer", "pua"];

/// Longest source name kept; longer names are reported as
/// [`SOURCE_UNATTRIBUTED`].
const MAX_SOURCE_LEN: usize = 64;

/// A metadata value of a matching rule.
///
/// Rule metadata comes from rule files that may be third-party and arrive
/// over an unsigned channel: treat every value as untrusted input.
#[derive(Debug, Clone, PartialEq)]
pub enum RuleMetaValue {
    /// Integer value.
    Integer(i64),
    /// Floating-point value.
    Float(f64),
    /// Boolean value.
    Bool(bool),
    /// Text value, cut to [`MAX_META_TEXT_CHARS`] characters. Byte strings
    /// that are not valid UTF-8 are converted lossily.
    Text(String),
}

/// A match result from a YARA scan.
#[derive(Debug, Clone)]
pub struct YaraMatch {
    /// The rule identifier that matched.
    pub name: String,
    /// The namespace of the matched rule: the path of its file relative to
    /// its root, without extension, `builtin/` or `local/` prefixed for the
    /// built-in rules and `yara-local/`.
    pub namespace: String,
    /// Tags attached to the matched rule.
    pub tags: Vec<String>,
    /// Top-level directory the rule file came from (`"builtin"`, `"elastic"`,
    /// `"local"`, `"mixed"`).
    pub source: String,
    /// File stem of the rule file (for shipped file overrides).
    pub file_stem: String,
    /// Allow-listed metadata, first occurrence of each key, keys lower-cased,
    /// at most [`MAX_META_ENTRIES`] entries.
    /// Untrusted text: sanitise before display.
    pub meta: Vec<(String, RuleMetaValue)>,
}

/// Source name of a rule file: [`SOURCE_LOCAL`] for a file directly in the
/// rules directory; otherwise the first path component of `rel_path` when it
/// is a valid source name, else [`SOURCE_UNATTRIBUTED`].
fn source_of(rel_path: &Path) -> String {
    let mut components = rel_path.components();
    let first = components.next();
    // A file directly in the rules directory has a single component.
    if components.next().is_none() {
        return if matches!(first, Some(Component::Normal(_))) {
            SOURCE_LOCAL.to_string()
        } else {
            SOURCE_UNATTRIBUTED.to_string()
        };
    }
    let Some(Component::Normal(dir)) = first else {
        return SOURCE_UNATTRIBUTED.to_string();
    };
    let Some(dir) = dir.to_str() else {
        return SOURCE_UNATTRIBUTED.to_string();
    };
    if !is_valid_source_name(dir) {
        return SOURCE_UNATTRIBUTED.to_string();
    }
    if BUILTIN_DIRS.contains(&dir) {
        return SOURCE_BUILTIN.to_string();
    }
    dir.to_string()
}

/// `[A-Za-z0-9._-]{1,64}`.
pub fn is_valid_source_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_SOURCE_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// First [`MAX_META_TEXT_CHARS`] characters of `s`.
fn cut_text(s: &str) -> String {
    s.chars().take(MAX_META_TEXT_CHARS).collect()
}

/// Lossy UTF-8 of a byte string, cut to [`MAX_META_TEXT_CHARS`] characters.
/// Only the first `4 * MAX_META_TEXT_CHARS` bytes are converted: that many
/// bytes always yield at least `MAX_META_TEXT_CHARS` characters, so the cut
/// never depends on the rest.
fn cut_bytes(bytes: &[u8]) -> String {
    let head = bytes.get(..bytes.len().min(4 * MAX_META_TEXT_CHARS)).unwrap_or(bytes);
    cut_text(&String::from_utf8_lossy(head))
}

/// Copy the allow-listed metadata of a rule: keys compared
/// case-insensitively and stored lower-cased, first occurrence of a key
/// wins, text cut to [`MAX_META_TEXT_CHARS`] characters, at most
/// [`MAX_META_ENTRIES`] entries.
fn allowlisted_meta<'a, I>(metadata: I) -> Vec<(String, RuleMetaValue)>
where
    I: Iterator<Item = (&'a str, yara_x::MetaValue<'a>)>,
{
    let mut out: Vec<(String, RuleMetaValue)> = Vec::new();
    for (key, value) in metadata {
        if out.len() >= MAX_META_ENTRIES {
            break;
        }
        let Some(canonical) = META_ALLOWLIST.iter().find(|k| k.eq_ignore_ascii_case(key)) else {
            continue;
        };
        if out.iter().any(|(k, _)| k == canonical) {
            continue;
        }
        let value = match value {
            yara_x::MetaValue::Integer(i) => RuleMetaValue::Integer(i),
            yara_x::MetaValue::Float(f) => RuleMetaValue::Float(f),
            yara_x::MetaValue::Bool(b) => RuleMetaValue::Bool(b),
            yara_x::MetaValue::String(s) => RuleMetaValue::Text(cut_text(s)),
            yara_x::MetaValue::Bytes(b) => RuleMetaValue::Text(cut_bytes(b)),
        };
        out.push(((*canonical).to_string(), value));
    }
    out
}

/// Record that a file of `source` (with stem `file_stem`) feeds
/// `namespace`. Returns the warning to log when this makes the namespace
/// `mixed`: once per namespace, because later files find it already mixed.
/// Source names are validated (or reserved); the namespace comes from a file
/// path, quoted with escapes.
fn record_namespace_source(
    namespace_sources: &mut HashMap<String, (String, String)>,
    namespace: &str,
    source: String,
    file_stem: &str,
) -> Option<String> {
    let Some((existing, _)) = namespace_sources.get_mut(namespace) else {
        namespace_sources.insert(namespace.to_string(), (source, file_stem.to_string()));
        return None;
    };
    if *existing == source || existing == SOURCE_MIXED {
        return None;
    }
    let warning = format!(
        "YARA namespace {namespace:?} is fed by rule files of sources {:?} and {source:?}; \
         its rules are reported as source \"mixed\", so <source>:<rule> keys and \
         sources.<name> settings in yara_levels do not apply to them",
        existing.as_str()
    );
    *existing = SOURCE_MIXED.to_string();
    Some(warning)
}

/// Most failed files listed in a [`YaraLoadReport`]; all are counted.
pub const MAX_FAILED_FILES: usize = 100;

/// Longest error text kept per failed file, in characters.
pub const MAX_FAILED_ERROR_CHARS: usize = 256;

/// Label of the managed rule root (`<data_dir>/yara`) in reported paths.
pub const ROOT_MANAGED: &str = "yara";

/// Label of the user rule root (`<data_dir>/yara-local`) in reported paths.
pub const ROOT_LOCAL: &str = "yara-local";

/// Prefix of the namespaces of the built-in rules (set 1).
pub const NAMESPACE_BUILTIN_PREFIX: &str = "builtin/";

/// Prefix of the namespaces of the rules in `yara-local/`.
pub const NAMESPACE_LOCAL_PREFIX: &str = "local/";

/// The rule roots and the built-in files [`YaraEngine::load`] compiles
/// (design 5.2).
#[derive(Debug, Clone, Copy)]
pub struct YaraRoots<'a> {
    /// The managed root, `<data_dir>/yara`; `None` when the data directory
    /// is not trusted.
    pub managed: Option<&'a Path>,
    /// The user root, `<data_dir>/yara-local`; `None` when the data
    /// directory is not trusted.
    pub local: Option<&'a Path>,
    /// The built-in rule files (set 1).
    pub embedded: &'a [EmbeddedRuleFile],
    /// The data directory is not trusted: only set 1 is compiled, whatever
    /// `managed` and `local` say.
    pub untrusted_data_dir: bool,
}

/// A rule file that failed to load.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FailedRuleFile {
    /// Root label and relative path (`yara/elastic/x.yar`,
    /// `yara-local/x.yar`, `builtin:test/eicar.yar`).
    pub path: String,
    /// First line of the error, at most [`MAX_FAILED_ERROR_CHARS`]
    /// characters, control characters replaced.
    pub error: String,
}

/// What one engine build loaded and skipped (design 5.7, 6.1).
///
/// Paths and errors come from file names and rule text that may be
/// third-party: sanitise before display ([`YaraLoadReport::sanitized`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct YaraLoadReport {
    /// The data directory was not trusted: only the built-in rules loaded.
    pub untrusted_data_dir: bool,
    /// Built-in rule files given to the build.
    pub embedded_files: u64,
    /// Rule files that compiled, built-in files included.
    pub compiled_files: u64,
    /// Rules in both compiled sets.
    pub compiled_rules: u64,
    /// Rule files that failed (could not be read, or did not compile).
    pub failed_count: u64,
    /// The first [`MAX_FAILED_FILES`] failed files.
    pub failed_files: Vec<FailedRuleFile>,
    /// Paths, relative to `yara/`, of repository copies of built-in files
    /// that were not compiled (design 5.3).
    pub superseded_files: Vec<String>,
    /// Paths, relative to `yara/`, of copies first-run setup used to write,
    /// ignored (design 5.2).
    pub legacy_files_ignored: Vec<String>,
    /// Ignored legacy copies whose content differs from the built-in file.
    pub legacy_files_modified: u64,
    /// Files holding only `include` statements, skipped.
    pub index_files_skipped: u64,
    /// Symbolic links below a rule root (and a root that is a link), never
    /// followed.
    pub symlinks_skipped: u64,
    /// Directories skipped because they are not trusted for this user,
    /// each with everything below it.
    pub untrusted_dirs_skipped: u64,
}

impl YaraLoadReport {
    /// A copy with every string made safe to display
    /// ([`crate::summary::display_text`]).
    #[must_use]
    pub fn sanitized(&self) -> Self {
        let clean = |v: &[String]| v.iter().map(|s| crate::summary::display_text(s)).collect();
        Self {
            failed_files: self
                .failed_files
                .iter()
                .map(|f| FailedRuleFile {
                    path: crate::summary::display_text(&f.path),
                    error: crate::summary::display_text(&f.error),
                })
                .collect(),
            superseded_files: clean(&self.superseded_files),
            legacy_files_ignored: clean(&self.legacy_files_ignored),
            ..self.clone()
        }
    }
}

/// Identity of a compiled rule: its source, namespace and identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct RuleIdentity {
    pub source: String,
    pub namespace: String,
    pub rule: String,
}

/// The two compiled rule sets (design 7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RuleTier {
    /// Set 1: the built-in rules compiled from the binary.
    Builtin,
    /// Set 2: everything loaded from `yara/` and `yara-local/`.
    Disk,
}

/// How the scan of one tier ended.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum YaraScanStatus {
    /// The scan finished.
    Complete,
    /// The scan hit its time limit; its matches are lost.
    TimedOut { limit_secs: u64 },
    /// The scan failed; the YARA-X message is for logs only.
    Failed { error: String },
}

/// The scan of one tier.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct TierScan {
    pub tier: RuleTier,
    /// Empty unless the status is [`YaraScanStatus::Complete`].
    pub matches: Vec<YaraMatch>,
    pub status: YaraScanStatus,
}

/// The scan of every tier, tier 1 first.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct YaraScan {
    pub tiers: Vec<TierScan>,
}

impl YaraScan {
    /// The matches of every tier, tier 1 first. A disk match with the same
    /// (source, rule identifier) as a built-in match is left out, so the
    /// built-in match is reported once (design 5.3).
    pub fn matches(&self) -> Vec<YaraMatch> {
        let builtin: HashSet<(&str, &str)> = self
            .tiers
            .iter()
            .filter(|t| t.tier == RuleTier::Builtin)
            .flat_map(|t| t.matches.iter().map(|m| (m.source.as_str(), m.name.as_str())))
            .collect();
        let mut out = Vec::new();
        for tier in &self.tiers {
            for m in &tier.matches {
                if tier.tier == RuleTier::Builtin || !builtin.contains(&(m.source.as_str(), m.name.as_str())) {
                    out.push(m.clone());
                }
            }
        }
        out
    }
}

/// Time limits per tier; `None` scans without a limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ScanLimits {
    pub builtin: Option<Duration>,
    pub disk: Option<Duration>,
}

/// One compiled rule set and the attribution of its namespaces.
struct RuleSet {
    rules: Arc<yara_x::Rules>,
    /// Namespace to (source, file stem) of the rule files compiled into it.
    /// A namespace fed by files of two sources has source [`SOURCE_MIXED`];
    /// its file stem is the first file's.
    namespace_sources: HashMap<String, (String, String)>,
}

impl RuleSet {
    /// (source, file stem) of a namespace; a namespace no loaded file fed is
    /// [`SOURCE_UNATTRIBUTED`], never `local`.
    fn namespace_source(&self, namespace: &str) -> (String, String) {
        self.namespace_sources
            .get(namespace)
            .cloned()
            .unwrap_or_else(|| (SOURCE_UNATTRIBUTED.to_string(), namespace.to_string()))
    }

    fn scan(&self, tier: RuleTier, data: &[u8], limit: Option<Duration>) -> TierScan {
        let mut scanner = yara_x::Scanner::new(&self.rules);
        if let Some(limit) = limit {
            scanner.set_timeout(limit);
        }
        let results = match scanner.scan(data) {
            Ok(results) => results,
            Err(yara_x::ScanError::Timeout) => {
                let limit_secs = limit.map_or(0, |l| l.as_secs() + u64::from(l.subsec_nanos() > 0));
                tracing::debug!(?tier, limit_secs, "YARA-X scan hit its time limit");
                return TierScan {
                    tier,
                    matches: Vec::new(),
                    status: YaraScanStatus::TimedOut { limit_secs },
                };
            }
            Err(e) => {
                tracing::debug!(?tier, "YARA-X scan error: {e}");
                return TierScan {
                    tier,
                    matches: Vec::new(),
                    status: YaraScanStatus::Failed { error: e.to_string() },
                };
            }
        };
        // Metadata is read only for matching rules, so the cost is
        // proportional to the number of matches.
        let matches = results
            .matching_rules()
            .map(|rule| {
                let namespace = rule.namespace();
                let (source, file_stem) = self.namespace_source(namespace);
                YaraMatch {
                    name: rule.identifier().to_string(),
                    namespace: namespace.to_string(),
                    tags: rule.tags().map(|t| t.identifier().to_string()).collect(),
                    source,
                    file_stem,
                    meta: allowlisted_meta(rule.metadata()),
                }
            })
            .collect();
        TierScan {
            tier,
            matches,
            status: YaraScanStatus::Complete,
        }
    }
}

/// A rule set being compiled.
struct SetBuilder {
    compiler: yara_x::Compiler<'static>,
    compiled_files: usize,
    namespace_sources: HashMap<String, (String, String)>,
}

impl SetBuilder {
    fn new() -> Self {
        let mut compiler = yara_x::Compiler::new();
        // Design 5.4: no file can pull in another file's text.
        compiler.enable_includes(false);
        Self {
            compiler,
            compiled_files: 0,
            namespace_sources: HashMap::new(),
        }
    }

    /// The compiled set, or `None` when no file compiled.
    fn finish(self) -> Option<RuleSet> {
        (self.compiled_files > 0).then(|| RuleSet {
            rules: Arc::new(self.compiler.build()),
            namespace_sources: self.namespace_sources,
        })
    }
}

/// Which root a disk file comes from.
#[derive(Clone, Copy)]
enum RootKind<'a> {
    /// `<data_dir>/yara`: legacy copies and superseded repository copies of
    /// `embedded` are not compiled.
    Managed { embedded: &'a [EmbeddedRuleFile] },
    /// `<data_dir>/yara-local`: source `local`, namespaces `local/...`.
    Local,
    /// A directory given to [`YaraEngine::load_rules`]: every rule file.
    Plain,
}

impl RootKind<'_> {
    const fn label(self) -> &'static str {
        match self {
            Self::Managed { .. } | Self::Plain => ROOT_MANAGED,
            Self::Local => ROOT_LOCAL,
        }
    }
}

/// One rule file to compile.
struct RuleSource<'a> {
    /// Root label and relative path, for the report.
    shown: String,
    namespace: String,
    source: String,
    file_stem: String,
    bytes: &'a [u8],
    /// `None` for a built-in file.
    identity: Option<FileIdentity>,
}

/// `rel` with `/` separators, converted lossily.
fn slash_path(rel: &Path) -> String {
    rel.components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// `rel` (with `/` separators) without its extension.
fn without_extension(rel: &str) -> &str {
    match rel.rfind('.') {
        Some(dot) if !rel.get(dot..).is_some_and(|ext| ext.contains('/')) => rel.get(..dot).unwrap_or(rel),
        _ => rel,
    }
}

/// File stem of `rel` (with `/` separators).
fn file_stem_of(rel: &str) -> String {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    without_extension(name).to_string()
}

/// First line of `error`, control characters replaced, cut to
/// [`MAX_FAILED_ERROR_CHARS`] characters.
fn first_error_line(error: &str) -> String {
    let line = error.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    crate::summary::display_text(line)
        .chars()
        .take(MAX_FAILED_ERROR_CHARS)
        .collect()
}

/// State of one load.
#[derive(Default)]
struct Loader {
    report: YaraLoadReport,
    namespace_warnings: Vec<String>,
    compiled_identities: HashSet<FileIdentity>,
    by_sha256: HashMap<[u8; 32], Vec<RuleIdentity>>,
    /// `None` marks two compiled definitions of one identity that differ.
    digests: HashMap<RuleIdentity, Option<[u8; 32]>>,
    /// Shared by the file checks of this load (the group database is read
    /// at most once).
    checks: rule_walk::LoadChecks,
}

impl Loader {
    fn fail(&mut self, shown: &str, error: &str) {
        tracing::warn!(path = ?shown, "YARA rule file not loaded: {}", first_error_line(error));
        self.report.failed_count += 1;
        if self.report.failed_files.len() < MAX_FAILED_FILES {
            self.report.failed_files.push(FailedRuleFile {
                path: crate::summary::display_text(shown),
                error: first_error_line(error),
            });
        }
    }

    /// Compile one file into `set` and record what the self-match cap needs
    /// (design 4.7): identity, SHA-256, rule identities and digests, all
    /// from `file.bytes`, the buffer that was compiled (design N9).
    fn compile(&mut self, set: &mut SetBuilder, file: &RuleSource<'_>) {
        set.compiler.new_namespace(&file.namespace);
        // Recorded before compiling: when a file fails, YARA-X keeps the
        // rules of that file that compiled before the error, and their
        // matches must still carry the file's source.
        if let Some(warning) = record_namespace_source(
            &mut set.namespace_sources,
            &file.namespace,
            file.source.clone(),
            &file.file_stem,
        ) {
            tracing::warn!("{warning}");
            self.namespace_warnings.push(warning);
        }
        if let Err(e) = set.compiler.add_source(file.bytes) {
            self.fail(&file.shown, &e.to_string());
            return;
        }
        tracing::debug!(path = ?file.shown, "compiled YARA rule file");
        set.compiled_files += 1;
        self.report.compiled_files += 1;
        if let Some(identity) = file.identity {
            self.compiled_identities.insert(identity);
        }
        let parsed = parse_rule_source(file.bytes);
        let sha256: [u8; 32] = Sha256::digest(file.bytes).into();
        let defined = self.by_sha256.entry(sha256).or_default();
        for definition in &parsed.definitions {
            let identity = RuleIdentity {
                source: file.source.clone(),
                namespace: file.namespace.clone(),
                rule: definition.identifier.clone(),
            };
            if !defined.contains(&identity) {
                defined.push(identity.clone());
            }
            self.digests
                .entry(identity)
                .and_modify(|d| {
                    if *d != Some(definition.digest) {
                        *d = None;
                    }
                })
                .or_insert(Some(definition.digest));
        }
    }

    fn load_embedded(&mut self, files: &[EmbeddedRuleFile]) -> Option<RuleSet> {
        let mut set = SetBuilder::new();
        for file in files {
            self.compile(
                &mut set,
                &RuleSource {
                    shown: format!("{SOURCE_BUILTIN}:{}", file.rel_path),
                    namespace: format!("{NAMESPACE_BUILTIN_PREFIX}{}", without_extension(file.rel_path)),
                    source: file.source.to_string(),
                    file_stem: file_stem_of(file.rel_path),
                    bytes: file.content.as_bytes(),
                    identity: None,
                },
            );
        }
        set.finish()
    }

    fn load_root(&mut self, set: &mut SetBuilder, root: &Path, kind: RootKind<'_>) {
        let mut skips = WalkSkips::default();
        let walked = rule_walk::walk(root, &mut skips, &mut |rel, file| self.visit(set, kind, rel, file));
        if let Err(e) = walked {
            self.fail(kind.label(), &format!("cannot open the rule directory: {e}"));
        }
        self.report.symlinks_skipped += skips.symlinks;
        self.report.untrusted_dirs_skipped += skips.untrusted_dirs;
    }

    fn visit(&mut self, set: &mut SetBuilder, kind: RootKind<'_>, rel_path: &Path, file: &RuleFile<'_>) {
        let rel = slash_path(rel_path);
        let shown = format!("{}/{rel}", kind.label());
        if let RootKind::Managed { embedded } = kind {
            if let Some(builtin) = embedded.iter().find(|e| e.rel_path == rel) {
                let same = file
                    .read(&self.checks)
                    .is_ok_and(|(bytes, _)| bytes == builtin.content.as_bytes());
                if !same {
                    self.report.legacy_files_modified += 1;
                }
                tracing::info!(path = ?shown, modified = !same, "legacy copy of a built-in rule file ignored");
                self.report.legacy_files_ignored.push(rel);
                return;
            }
            if embedded.iter().any(|e| e.supersedes == rel) {
                tracing::info!(path = ?shown, "repository copy of a built-in rule file superseded");
                self.report.superseded_files.push(rel);
                return;
            }
        }
        let (bytes, identity) = match file.read(&self.checks) {
            Ok(read) => read,
            Err(e) => {
                // A refused file (too large, or one another user can
                // change) is counted as failed with the reason (audit F3,
                // F4); it is never dropped silently.
                let reason = rule_walk::refusal(&e).map_or_else(|| format!("cannot read: {e}"), ToString::to_string);
                self.fail(&shown, &reason);
                return;
            }
        };
        if parse_rule_source(&bytes).is_index_only() {
            tracing::debug!(path = ?shown, "index file (includes only) skipped");
            self.report.index_files_skipped += 1;
            return;
        }
        let (namespace, source) = match kind {
            RootKind::Local => (
                format!("{NAMESPACE_LOCAL_PREFIX}{}", without_extension(&rel)),
                SOURCE_LOCAL.to_string(),
            ),
            RootKind::Managed { .. } | RootKind::Plain => (without_extension(&rel).to_string(), source_of(rel_path)),
        };
        self.compile(
            set,
            &RuleSource {
                shown,
                namespace,
                source,
                file_stem: file_stem_of(&rel),
                bytes: &bytes,
                identity: Some(identity),
            },
        );
    }

    fn finish(mut self, builtin: Option<RuleSet>, disk: Option<RuleSet>) -> YaraEngine {
        let count = |set: &Option<RuleSet>| set.as_ref().map_or(0, |s| s.rules.iter().len());
        self.report.compiled_rules = u64::try_from(count(&builtin) + count(&disk)).unwrap_or(u64::MAX);
        if self.report.legacy_files_modified > 0 {
            tracing::warn!(
                modified = self.report.legacy_files_modified,
                "legacy copies of built-in rule files in yara/ differ from the built-in rules; they are ignored \
                 (put your own rules in yara-local/)"
            );
        }
        if self.report.failed_count > 0 {
            tracing::warn!(failed = self.report.failed_count, "some YARA rule files failed to load");
        }
        tracing::info!(
            compiled_files = self.report.compiled_files,
            compiled_rules = self.report.compiled_rules,
            failed = self.report.failed_count,
            "YARA-X engine ready"
        );
        YaraEngine {
            rule_count: usize::try_from(self.report.compiled_files).unwrap_or(usize::MAX),
            builtin,
            disk,
            report: self.report,
            namespace_warnings: self.namespace_warnings,
            compiled_identities: self.compiled_identities,
            by_sha256: self.by_sha256,
            digests: self.digests,
        }
    }
}

/// YARA rule scanning engine backed by `yara-x`: two compiled rule sets,
/// the built-in rules (set 1) and the rules on disk (set 2), scanned one
/// after the other (design 5.2, 7.2).
pub struct YaraEngine {
    /// Number of rule files that compiled, built-in files included.
    rule_count: usize,
    /// Set 1, shared via `Arc` so the engine is cheap to share.
    builtin: Option<RuleSet>,
    /// Set 2.
    disk: Option<RuleSet>,
    report: YaraLoadReport,
    /// Warnings of this load about namespaces fed by two sources, one per
    /// namespace, in the order they were found (also logged at `warn`).
    namespace_warnings: Vec<String>,
    compiled_identities: HashSet<FileIdentity>,
    by_sha256: HashMap<[u8; 32], Vec<RuleIdentity>>,
    digests: HashMap<RuleIdentity, Option<[u8; 32]>>,
}

impl YaraEngine {
    /// Compile the built-in rules (set 1) and, unless the data directory is
    /// not trusted, the rules under `roots.managed` and `roots.local`
    /// (set 2), both with includes disabled (design 5.2-5.5).
    ///
    /// A missing root is not an error, and a file that fails is counted and
    /// skipped; the result is in [`YaraEngine::load_report`].
    pub fn load(roots: &YaraRoots<'_>) -> Result<Self> {
        let mut loader = Loader::default();
        loader.report.untrusted_data_dir = roots.untrusted_data_dir;
        loader.report.embedded_files = u64::try_from(roots.embedded.len()).unwrap_or(u64::MAX);
        let builtin = loader.load_embedded(roots.embedded);
        let disk = if roots.untrusted_data_dir {
            tracing::debug!("data directory not trusted: only the built-in rules are compiled");
            None
        } else {
            let mut set = SetBuilder::new();
            if let Some(managed) = roots.managed {
                loader.load_root(
                    &mut set,
                    managed,
                    RootKind::Managed {
                        embedded: roots.embedded,
                    },
                );
            }
            if let Some(local) = roots.local {
                loader.load_root(&mut set, local, RootKind::Local);
            }
            set.finish()
        };
        Ok(loader.finish(builtin, disk))
    }

    /// Load and compile every rule file under `rules_dir` (recursively) as
    /// set 2, without the built-in rules and without the legacy and
    /// supersede rules that relate a data directory to them (for tests and
    /// tools). Fails when `rules_dir` is not a directory.
    pub fn load_rules(rules_dir: &Path) -> Result<Self> {
        if !rules_dir.is_dir() {
            anyhow::bail!("YARA rules directory does not exist: {}", rules_dir.display());
        }
        let mut loader = Loader::default();
        let mut set = SetBuilder::new();
        loader.load_root(&mut set, rules_dir, RootKind::Plain);
        Ok(loader.finish(None, set.finish()))
    }

    /// Scan `data` with each tier in turn, tier 1 first, each with its own
    /// scanner and limit.
    pub fn scan(&self, data: &[u8], limits: &ScanLimits) -> YaraScan {
        let mut tiers = Vec::with_capacity(2);
        if let Some(set) = &self.builtin {
            tiers.push(set.scan(RuleTier::Builtin, data, limits.builtin));
        }
        if let Some(set) = &self.disk {
            tiers.push(set.scan(RuleTier::Disk, data, limits.disk));
        }
        YaraScan { tiers }
    }

    /// What the build that made this engine loaded and skipped.
    pub const fn load_report(&self) -> &YaraLoadReport {
        &self.report
    }

    /// Whether a file with this identity was compiled by this build (design
    /// 4.3 R1 (a)).
    pub fn compiled_file_by_identity(&self, id: &FileIdentity) -> bool {
        self.compiled_identities.contains(id)
    }

    /// The definition digest of a compiled rule (design 4.7); `None` when no
    /// compiled file defines it, or when two compiled files define it
    /// differently under the same identity.
    pub fn rule_definition_digest(&self, source: &str, namespace: &str, rule: &str) -> Option<[u8; 32]> {
        self.digests
            .get(&RuleIdentity {
                source: source.to_string(),
                namespace: namespace.to_string(),
                rule: rule.to_string(),
            })
            .copied()
            .flatten()
    }

    /// The rules defined by the compiled files whose content has this
    /// SHA-256, each with its source and namespace (design 4.7 fast path,
    /// audit N1).
    pub fn compiled_file_by_sha256(&self, sha256: &[u8; 32]) -> Option<&[RuleIdentity]> {
        self.by_sha256.get(sha256).map(Vec::as_slice)
    }

    /// Warnings of the load that built this engine about namespaces fed by
    /// rule files of two sources (reported as source `mixed`): one per
    /// namespace. Each load starts afresh, so a reload reports them again.
    pub fn namespace_warnings(&self) -> &[String] {
        &self.namespace_warnings
    }

    /// Return the number of successfully compiled YARA rule files, built-in
    /// files included.
    pub const fn rule_count(&self) -> usize {
        self.rule_count
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::embedded::EMBEDDED_RULE_FILES;

    const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    fn scan(engine: &YaraEngine, data: &[u8]) -> Vec<YaraMatch> {
        engine.scan(data, &ScanLimits::default()).matches()
    }

    fn write_files(root: &Path, files: &[(&str, &str)]) {
        for (rel, content) in files {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
    }

    /// Load `files` (relative path, content) into a fresh rules directory.
    fn engine_with(files: &[(&str, &str)]) -> (tempfile::TempDir, YaraEngine) {
        let dir = tempfile::tempdir().unwrap();
        write_files(dir.path(), files);
        let engine = YaraEngine::load_rules(dir.path()).unwrap();
        (dir, engine)
    }

    /// A data directory with `yara/` and `yara-local/` holding `managed`
    /// and `local`, loaded with the built-in rules.
    fn data_dir_engine(managed: &[(&str, &str)], local: &[(&str, &str)]) -> (tempfile::TempDir, YaraEngine) {
        let dir = tempfile::tempdir().unwrap();
        let (yara, yara_local) = (dir.path().join("yara"), dir.path().join("yara-local"));
        std::fs::create_dir_all(&yara).unwrap();
        std::fs::create_dir_all(&yara_local).unwrap();
        write_files(&yara, managed);
        write_files(&yara_local, local);
        let engine = YaraEngine::load(&YaraRoots {
            managed: Some(&yara),
            local: Some(&yara_local),
            embedded: EMBEDDED_RULE_FILES,
            untrusted_data_dir: false,
        })
        .unwrap();
        (dir, engine)
    }

    fn marker_rule(name: &str, marker: &str) -> String {
        format!("rule {name} {{ strings: $m = \"{marker}\" condition: $m }}")
    }

    fn find<'a>(matches: &'a [YaraMatch], name: &str) -> &'a YaraMatch {
        matches
            .iter()
            .find(|m| m.name == name)
            .unwrap_or_else(|| panic!("no match {name}"))
    }

    #[test]
    fn test_load_empty_dir() {
        let dir = tempfile::tempdir().unwrap();
        let engine = YaraEngine::load_rules(dir.path()).unwrap();
        assert_eq!(engine.rule_count(), 0);
    }

    #[test]
    fn test_load_nonexistent_dir() {
        let result = YaraEngine::load_rules(Path::new("/nonexistent/yara/rules"));
        assert!(result.is_err());
    }

    #[test]
    fn test_load_with_yar_files() {
        let rule_content = r#"
rule TestRule : tag1 tag2 {
    meta:
        description = "Test rule"
    strings:
        $s1 = "malicious_string"
    condition:
        $s1
}
"#;
        // Non-YARA file should be ignored.
        let (_dir, engine) = engine_with(&[
            ("test.yar", rule_content),
            ("another.yara", rule_content),
            ("readme.txt", "not a rule"),
        ]);
        assert_eq!(engine.rule_count(), 2);
    }

    #[test]
    fn test_scan_returns_empty_for_clean_data() {
        let dir = tempfile::tempdir().unwrap();
        let engine = YaraEngine::load_rules(dir.path()).unwrap();
        assert!(scan(&engine, b"some binary data").is_empty());
        assert!(
            engine
                .scan(b"some binary data", &ScanLimits::default())
                .tiers
                .is_empty()
        );
    }

    #[test]
    fn test_scan_detects_matching_rule() {
        let rule_content = r#"
rule TestMalware : test {
    meta:
        description = "Detects test malware string"
    strings:
        $evil = "EVIL_PAYLOAD_MARKER"
    condition:
        $evil
}
"#;
        let (_dir, engine) = engine_with(&[("test.yar", rule_content)]);
        assert_eq!(engine.rule_count(), 1);
        assert!(scan(&engine, b"this is clean data").is_empty());
        let matches = scan(&engine, b"prefix EVIL_PAYLOAD_MARKER suffix");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].name, "TestMalware");
        assert_eq!(matches[0].tags, vec!["test"]);
    }

    #[test]
    fn test_bad_rule_skipped_gracefully() {
        let good_rule = "rule GoodRule { strings: $s = \"good\" condition: $s }";
        let (_dir, engine) = engine_with(&[
            ("good.yar", good_rule),
            ("bad.yar", "this is not a valid yara rule {{{"),
        ]);
        assert_eq!(engine.rule_count(), 1);
        let matches = scan(&engine, b"this contains good marker");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].name, "GoodRule");
        assert_eq!(engine.load_report().failed_count, 1);
    }

    #[test]
    fn yara_match_carries_allowlisted_meta() {
        let long = "x".repeat(1000);
        let rule = format!(
            r#"
rule MetaRule {{
    meta:
        Severity = "high"
        score = 70
        confidence = 0.5
        severity = "info"
        author = "dropped"
        category = "abc\xff\xfedef"
        description = "{long}"
        malware = true
    strings:
        $m = "META_MARKER_1"
    condition:
        $m
}}
"#
        );
        let (_dir, engine) = engine_with(&[("local.yar", &rule)]);
        let matches = scan(&engine, b"..META_MARKER_1..");
        assert_eq!(matches.len(), 1);
        let meta = &matches[0].meta;
        let get = |k: &str| meta.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
        // Key compared case-insensitively, stored lower-cased; first wins.
        assert_eq!(get("severity"), Some(RuleMetaValue::Text("high".into())));
        assert_eq!(meta.iter().filter(|(k, _)| k == "severity").count(), 1);
        assert_eq!(get("score"), Some(RuleMetaValue::Integer(70)));
        assert_eq!(get("confidence"), Some(RuleMetaValue::Float(0.5)));
        assert_eq!(get("malware"), Some(RuleMetaValue::Bool(true)));
        assert_eq!(get("author"), None);
        assert_eq!(
            get("category"),
            Some(RuleMetaValue::Text("abc\u{fffd}\u{fffd}def".into()))
        );
        assert_eq!(
            get("description"),
            Some(RuleMetaValue::Text("x".repeat(MAX_META_TEXT_CHARS)))
        );
        assert!(meta.len() <= MAX_META_ENTRIES);
    }

    #[test]
    fn meta_text_cut_respects_character_boundaries() {
        let s = "\u{e9}".repeat(300);
        assert_eq!(cut_text(&s).chars().count(), MAX_META_TEXT_CHARS);
        let bytes = "\u{1f600}".repeat(300).into_bytes();
        assert_eq!(cut_bytes(&bytes), "\u{1f600}".repeat(MAX_META_TEXT_CHARS));
        assert_eq!(cut_bytes(&[0xff; 5000]).chars().count(), MAX_META_TEXT_CHARS);
        assert_eq!(cut_bytes(b""), "");
    }

    #[test]
    fn yara_match_source_from_top_directory() {
        let files = [
            ("builtin/a.yar", marker_rule("R_builtin", "SRC_MARK_A")),
            ("elastic/x/y.yar", marker_rule("R_elastic", "SRC_MARK_B")),
            ("top.yar", marker_rule("R_top", "SRC_MARK_C")),
            ("packer/common_packers.yar", marker_rule("R_packer", "SRC_MARK_D")),
            ("bad dir!/z.yar", marker_rule("R_bad", "SRC_MARK_E")),
            ("test/eicar.yar", marker_rule("R_test", "SRC_MARK_F")),
        ];
        let refs: Vec<(&str, &str)> = files.iter().map(|(p, c)| (*p, c.as_str())).collect();
        let (_dir, engine) = engine_with(&refs);
        let matches = scan(
            &engine,
            b"SRC_MARK_A SRC_MARK_B SRC_MARK_C SRC_MARK_D SRC_MARK_E SRC_MARK_F",
        );
        let source_of_rule = |name: &str| {
            let m = find(&matches, name);
            (m.source.clone(), m.file_stem.clone())
        };
        assert_eq!(source_of_rule("R_builtin"), ("builtin".into(), "a".into()));
        assert_eq!(source_of_rule("R_elastic"), ("elastic".into(), "y".into()));
        assert_eq!(source_of_rule("R_top"), ("local".into(), "top".into()));
        assert_eq!(source_of_rule("R_packer"), ("builtin".into(), "common_packers".into()));
        assert_eq!(source_of_rule("R_bad"), (SOURCE_UNATTRIBUTED.into(), "z".into()));
        assert_eq!(source_of_rule("R_test"), ("builtin".into(), "eicar".into()));
    }

    #[test]
    fn source_names_are_validated() {
        assert!(is_valid_source_name("signature-base"));
        assert!(is_valid_source_name("yara-rules"));
        assert!(is_valid_source_name("a.b_c-1"));
        assert!(!is_valid_source_name(""));
        assert!(!is_valid_source_name("has space"));
        assert!(!is_valid_source_name("caf\u{e9}"));
        assert!(!is_valid_source_name(&"a".repeat(65)));
        assert!(is_valid_source_name(&"a".repeat(64)));
        assert_eq!(
            source_of(Path::new(&format!("{}/x.yar", "a".repeat(65)))),
            SOURCE_UNATTRIBUTED
        );
        assert!(!is_valid_source_name(SOURCE_UNATTRIBUTED));
    }

    #[test]
    fn invalid_subdirectory_names_are_unattributed_not_local() {
        let long = format!("{}/t.yar", "a".repeat(65));
        for rel in [
            "My Rules/t.yar",
            "eset /t.yar",
            "\u{435}set/t.yar",
            long.as_str(),
            "bad dir!/x/y.yar",
        ] {
            assert_eq!(source_of(Path::new(rel)), SOURCE_UNATTRIBUTED, "{rel:?}");
        }
        for (rel, source) in [
            ("t.yar", SOURCE_LOCAL),
            ("ESET/t.yar", "ESET"),
            ("eset/t.yar", "eset"),
            ("yara-rules/eset/t.yar", "yara-rules"),
            ("eset/yara-rules/t.yar", "eset"),
            ("malware/t.yar", SOURCE_BUILTIN),
            (&"a".repeat(64), SOURCE_LOCAL),
        ] {
            assert_eq!(source_of(Path::new(rel)), source, "{rel:?}");
        }
        assert_eq!(
            source_of(Path::new(&format!("{}/t.yar", "a".repeat(64)))),
            "a".repeat(64)
        );
        assert_eq!(source_of(Path::new("/t.yar")), SOURCE_UNATTRIBUTED);
        assert_eq!(source_of(Path::new("../t.yar")), SOURCE_UNATTRIBUTED);
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let rel = Path::new(std::ffi::OsStr::from_bytes(b"\xffset/t.yar"));
            assert_eq!(source_of(rel), SOURCE_UNATTRIBUTED);
        }
        // A namespace no loaded file fed is not `local` either.
        let (_dir, engine) = engine_with(&[("eset/known.yar", &marker_rule("Known", "KNOWN_MARK"))]);
        let set = engine.disk.as_ref().unwrap();
        assert_eq!(
            set.namespace_source("eset/known"),
            ("eset".to_string(), "known".to_string())
        );
        assert_eq!(
            set.namespace_source("unknown"),
            (SOURCE_UNATTRIBUTED.to_string(), "unknown".to_string())
        );
    }

    #[test]
    fn rules_kept_from_a_failing_file_carry_its_source() {
        // The second rule fails (unused pattern); YARA-X keeps the first.
        let content = format!(
            "{}\nrule Broken {{ strings: $a = \"x\" $b = \"y\" condition: $a }}\n",
            marker_rule("Survivor", "PARTIAL_MARK")
        );
        let (_dir, engine) = engine_with(&[
            ("good/ok.yar", &marker_rule("Ok", "OK_MARK")),
            ("malware/partial.yar", &content),
        ]);
        let matches = scan(&engine, b"PARTIAL_MARK OK_MARK");
        let survivor = find(&matches, "Survivor");
        assert_eq!(
            (survivor.source.as_str(), survivor.file_stem.as_str()),
            ("builtin", "partial")
        );
    }

    #[test]
    fn namespace_warning_is_decided_once_and_escaped() {
        let mut map = HashMap::new();
        let ns = "evil\u{1b}[31m";
        assert_eq!(record_namespace_source(&mut map, ns, "eset".into(), "s"), None);
        assert_eq!(record_namespace_source(&mut map, ns, "eset".into(), "s"), None);
        let w = record_namespace_source(&mut map, ns, "icewater".into(), "s").unwrap();
        assert!(!w.contains('\u{1b}'), "{w}");
        assert!(w.contains("\\u{1b}"), "{w}");
        assert!(w.contains("\"eset\"") && w.contains("\"icewater\""), "{w}");
        assert_eq!(record_namespace_source(&mut map, ns, "third".into(), "s"), None);
        assert_eq!(record_namespace_source(&mut map, ns, "eset".into(), "s"), None);
        assert_eq!(map.get(ns).map(|(s, _)| s.as_str()), Some(SOURCE_MIXED));
        assert_eq!(map.get(ns).map(|(_, f)| f.as_str()), Some("s"));
    }

    // ---- P008 batch 2b (design 8.2) ---------------------------------------

    #[test]
    fn embedded_rules_load_without_files_on_disk() {
        let engine = YaraEngine::load(&YaraRoots {
            managed: None,
            local: None,
            embedded: EMBEDDED_RULE_FILES,
            untrusted_data_dir: false,
        })
        .unwrap();
        let eicar = find(&scan(&engine, EICAR), "EICAR_Test_File").clone();
        assert_eq!(eicar.namespace, "builtin/test/eicar");
        assert_eq!(eicar.source, SOURCE_BUILTIN);
        assert_eq!(eicar.file_stem, "eicar");
        assert_eq!(engine.load_report().embedded_files, 5);
    }

    #[test]
    fn every_embedded_rule_file_compiles() {
        let engine = YaraEngine::load(&YaraRoots {
            managed: None,
            local: None,
            embedded: EMBEDDED_RULE_FILES,
            untrusted_data_dir: false,
        })
        .unwrap();
        let report = engine.load_report();
        assert_eq!(report.failed_files, Vec::new(), "embedded rule files failed");
        assert_eq!(engine.rule_count(), EMBEDDED_RULE_FILES.len());
        assert_eq!(report.compiled_files, 5);
        assert!(report.compiled_rules >= 5, "{report:?}");
    }

    #[test]
    fn namespace_is_relative_path() {
        let (_dir, engine) = data_dir_engine(
            &[("elastic/sub/Windows_X.yar", &marker_rule("R_e", "NS_MARK_E"))],
            &[("mine/rules.yara", &marker_rule("R_l", "NS_MARK_L"))],
        );
        let matches = scan(&engine, b"NS_MARK_E NS_MARK_L");
        assert_eq!(find(&matches, "R_e").namespace, "elastic/sub/Windows_X");
        assert_eq!(find(&matches, "R_l").namespace, "local/mine/rules");
    }

    #[test]
    fn same_stem_in_two_directories_both_load() {
        let (_dir, engine) = data_dir_engine(
            &[
                ("eset/shared.yar", &marker_rule("Same_Name", "STEM_MARK_1")),
                ("icewater/shared.yar", &marker_rule("Same_Name", "STEM_MARK_2")),
            ],
            &[],
        );
        let report = engine.load_report();
        assert_eq!(report.failed_count, 0, "{:?}", report.failed_files);
        assert_eq!(engine.namespace_warnings(), Vec::<String>::new());
        let matches = scan(&engine, b"STEM_MARK_1 STEM_MARK_2");
        let mut got: Vec<(String, String)> = matches
            .iter()
            .filter(|m| m.name == "Same_Name")
            .map(|m| (m.namespace.clone(), m.source.clone()))
            .collect();
        got.sort();
        assert_eq!(
            got,
            [
                ("eset/shared".to_string(), "eset".to_string()),
                ("icewater/shared".to_string(), "icewater".to_string())
            ]
        );
    }

    #[test]
    fn downloaded_copy_of_embedded_file_is_superseded() {
        // A copy with a rule that is not in the embedded file: were the
        // copy compiled, the rule would match.
        let copy = format!(
            "{}\n{}",
            EMBEDDED_RULE_FILES[0].content,
            marker_rule("Only_In_Copy", "SUPERSEDE_MARK")
        );
        let (_dir, engine) = data_dir_engine(&[("builtin/eicar.yar", &copy)], &[]);
        assert_eq!(engine.load_report().superseded_files, ["builtin/eicar.yar"]);
        assert!(scan(&engine, b"SUPERSEDE_MARK").is_empty());
        // EICAR still detected, from the embedded set only.
        let matches = scan(&engine, EICAR);
        assert_eq!(matches.iter().filter(|m| m.name == "EICAR_Test_File").count(), 1);
        assert_eq!(find(&matches, "EICAR_Test_File").namespace, "builtin/test/eicar");
    }

    #[test]
    fn downloaded_builtin_extra_file_loads() {
        let (_dir, engine) = data_dir_engine(
            &[
                (
                    "builtin/macos/macos_malware.yar",
                    &marker_rule("Extra_Mac", "EXTRA_MARK_1"),
                ),
                ("builtin/upx.yar", &marker_rule("Extra_Upx", "EXTRA_MARK_2")),
            ],
            &[],
        );
        assert_eq!(engine.load_report().superseded_files, Vec::<String>::new());
        let matches = scan(&engine, b"EXTRA_MARK_1 EXTRA_MARK_2");
        assert_eq!(find(&matches, "Extra_Mac").source, SOURCE_BUILTIN);
        assert_eq!(find(&matches, "Extra_Mac").namespace, "builtin/macos/macos_malware");
        assert_eq!(find(&matches, "Extra_Upx").source, SOURCE_BUILTIN);
    }

    #[test]
    fn file_with_superseded_stem_elsewhere_loads() {
        let (_dir, engine) = data_dir_engine(
            &[
                (
                    "builtin/macos/ransomware.yar",
                    &marker_rule("Mac_Ransom", "STEM_ELSEWHERE_1"),
                ),
                ("elastic/eicar.yar", &marker_rule("Elastic_Eicar", "STEM_ELSEWHERE_2")),
            ],
            &[],
        );
        assert_eq!(engine.load_report().superseded_files, Vec::<String>::new());
        let matches = scan(&engine, b"STEM_ELSEWHERE_1 STEM_ELSEWHERE_2");
        assert_eq!(find(&matches, "Mac_Ransom").namespace, "builtin/macos/ransomware");
        assert_eq!(find(&matches, "Elastic_Eicar").namespace, "elastic/eicar");
    }

    #[test]
    fn legacy_copies_are_ignored() {
        let legacy: Vec<(&str, &str)> = EMBEDDED_RULE_FILES.iter().map(|f| (f.rel_path, f.content)).collect();
        let (_dir, engine) = data_dir_engine(&legacy, &[]);
        let report = engine.load_report();
        let mut ignored = report.legacy_files_ignored.clone();
        ignored.sort();
        let mut expected: Vec<String> = EMBEDDED_RULE_FILES.iter().map(|f| f.rel_path.to_string()).collect();
        expected.sort();
        assert_eq!(ignored, expected);
        assert_eq!(report.legacy_files_modified, 0);
        assert_eq!(report.failed_count, 0, "{:?}", report.failed_files);
        // Only the embedded set compiled; no duplicate EICAR match.
        assert_eq!(engine.rule_count(), 5);
        assert!(engine.disk.is_none());
        let matches = scan(&engine, EICAR);
        assert_eq!(matches.iter().filter(|m| m.name == "EICAR_Test_File").count(), 1);
    }

    #[test]
    fn legacy_path_rule_does_not_apply_to_yara_local() {
        let (_dir, engine) = data_dir_engine(&[], &[("test/eicar.yar", &marker_rule("Local_Test", "LOCAL_LEGACY"))]);
        assert_eq!(engine.load_report().legacy_files_ignored, Vec::<String>::new());
        let matches = scan(&engine, b"LOCAL_LEGACY");
        assert_eq!(find(&matches, "Local_Test").namespace, "local/test/eicar");
        assert_eq!(find(&matches, "Local_Test").source, SOURCE_LOCAL);
    }

    #[test]
    fn modified_legacy_copy_is_ignored_and_reported() {
        let (_dir, engine) = data_dir_engine(
            &[
                ("malware/ransomware.yar", &marker_rule("Edited", "EDITED_LEGACY")),
                ("test/eicar.yar", EMBEDDED_RULE_FILES[0].content),
            ],
            &[],
        );
        let report = engine.load_report();
        assert_eq!(report.legacy_files_ignored.len(), 2);
        assert_eq!(report.legacy_files_modified, 1);
        assert!(scan(&engine, b"EDITED_LEGACY").is_empty());
    }

    #[test]
    fn duplicate_rule_identity_keeps_builtin_match() {
        // A downloaded rule with the built-in identity (source builtin,
        // EICAR_Test_File) but other metadata.
        let forged = r#"
rule EICAR_Test_File {
    meta:
        severity = "info"
        description = "downloaded copy"
    strings:
        $e = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $e
}
"#;
        let (_dir, engine) = data_dir_engine(&[("builtin/other/eicar_copy.yar", forged)], &[]);
        let full = engine.scan(EICAR, &ScanLimits::default());
        // Both sets matched...
        assert!(
            full.tiers[1].matches.iter().any(|m| m.name == "EICAR_Test_File"),
            "{:?}",
            full.tiers
        );
        // ...and the built-in match is the one reported, once.
        let matches = full.matches();
        let eicar: Vec<_> = matches.iter().filter(|m| m.name == "EICAR_Test_File").collect();
        assert_eq!(eicar.len(), 1);
        assert_eq!(eicar[0].namespace, "builtin/test/eicar");
        assert!(
            eicar[0]
                .meta
                .contains(&("severity".to_string(), RuleMetaValue::Text("test".into()))),
            "{:?}",
            eicar[0].meta
        );
        // A disk rule with another source is not deduplicated.
        let (_dir, engine) = data_dir_engine(&[("elastic/eicar.yar", forged)], &[]);
        let names: Vec<_> = scan(&engine, EICAR)
            .into_iter()
            .filter(|m| m.name == "EICAR_Test_File")
            .map(|m| m.source)
            .collect();
        assert_eq!(names, ["builtin", "elastic"]);
    }

    #[test]
    fn include_statements_are_rejected() {
        // An include by absolute path: with includes enabled it would pull
        // the target's text into the includer's namespace.
        let target_dir = tempfile::tempdir().unwrap();
        let target = target_dir.path().join("target.yar");
        std::fs::write(&target, marker_rule("Included_Target", "INCLUDE_MARK")).unwrap();
        let includer = format!(
            "include \"{}\"\n{}",
            target.display().to_string().replace('\\', "/"),
            marker_rule("Includer", "INCLUDER_MARK")
        );
        let (_dir, engine) = data_dir_engine(&[("inc/includer.yar", &includer)], &[]);
        let report = engine.load_report();
        assert_eq!(report.failed_count, 1, "{report:?}");
        assert_eq!(report.failed_files[0].path, "yara/inc/includer.yar");
        assert!(
            report.failed_files[0].error.contains("include statements not allowed"),
            "{report:?}"
        );
        assert!(
            scan(&engine, b"INCLUDE_MARK")
                .iter()
                .all(|m| m.name != "Included_Target"),
            "included text was compiled"
        );
    }

    #[test]
    fn index_only_file_is_skipped_not_failed() {
        let (_dir, engine) = data_dir_engine(
            &[
                ("yara-rules/a.yar", &marker_rule("A", "INDEX_MARK")),
                ("yara-rules/all_index.yar", "include \"./a.yar\"\ninclude \"./b.yar\"\n"),
            ],
            &[],
        );
        let report = engine.load_report();
        assert_eq!(report.index_files_skipped, 1);
        assert_eq!(report.failed_count, 0, "{report:?}");
        assert_eq!(scan(&engine, b"INDEX_MARK").len(), 1);
    }

    #[test]
    fn load_report_lists_failed_files_with_first_error_line() {
        let broken = "rule Broken { strings: $a = \"x\" $b = \"y\" condition: $a }";
        let mut files: Vec<(String, String)> = (0..105)
            .map(|i| (format!("bad/f{i:03}.yar"), broken.to_string()))
            .collect();
        files.push(("bad/\u{1b}[31mevil.yar".to_string(), broken.to_string()));
        let refs: Vec<(&str, &str)> = files.iter().map(|(p, c)| (p.as_str(), c.as_str())).collect();
        let (_dir, engine) = data_dir_engine(&refs, &[]);
        let report = engine.load_report();
        assert_eq!(report.failed_count, 106);
        assert_eq!(report.failed_files.len(), MAX_FAILED_FILES);
        let first = &report.failed_files[0];
        assert!(first.path.starts_with("yara/bad/"), "{first:?}");
        assert!(!first.error.contains('\n'), "{first:?}");
        assert!(first.error.chars().count() <= MAX_FAILED_ERROR_CHARS);
        assert!(first.error.contains("unused"), "{first:?}");
        for f in &report.failed_files {
            assert!(!f.path.chars().any(char::is_control), "{f:?}");
            assert!(!f.error.chars().any(char::is_control), "{f:?}");
        }
        assert_eq!(
            first_error_line(&format!("e\u{7}rr {}\nsecond line", "y".repeat(400)))
                .chars()
                .count(),
            MAX_FAILED_ERROR_CHARS
        );
    }

    #[test]
    fn local_root_rules_have_source_local() {
        let (_dir, engine) = data_dir_engine(
            &[],
            &[
                ("top.yar", &marker_rule("L_top", "LOCAL_MARK_1")),
                ("eset/nested.yar", &marker_rule("L_nested", "LOCAL_MARK_2")),
            ],
        );
        let matches = scan(&engine, b"LOCAL_MARK_1 LOCAL_MARK_2");
        for name in ["L_top", "L_nested"] {
            assert_eq!(find(&matches, name).source, SOURCE_LOCAL, "{name}");
        }
        assert_eq!(find(&matches, "L_nested").namespace, "local/eset/nested");
    }

    #[test]
    fn missing_roots_still_load_embedded() {
        let dir = tempfile::tempdir().unwrap();
        let engine = YaraEngine::load(&YaraRoots {
            managed: Some(&dir.path().join("yara")),
            local: Some(&dir.path().join("yara-local")),
            embedded: EMBEDDED_RULE_FILES,
            untrusted_data_dir: false,
        })
        .unwrap();
        assert_eq!(engine.rule_count(), 5);
        assert_eq!(engine.load_report().failed_count, 0);
        assert!(!scan(&engine, EICAR).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn rule_files_below_untrusted_dir_are_skipped_and_counted() {
        use std::os::unix::fs::PermissionsExt as _;
        let (dir, _) = data_dir_engine(&[], &[]);
        let yara = dir.path().join("yara");
        write_files(
            &yara,
            &[
                ("open/x.yar", &marker_rule("Below_Open", "UNTRUSTED_MARK_1")),
                ("open/deeper/y.yar", &marker_rule("Below_Open_Deep", "UNTRUSTED_MARK_2")),
                ("closed/z.yar", &marker_rule("Below_Closed", "UNTRUSTED_MARK_3")),
            ],
        );
        std::fs::set_permissions(yara.join("open"), std::fs::Permissions::from_mode(0o777)).unwrap();
        let engine = YaraEngine::load(&YaraRoots {
            managed: Some(&yara),
            local: None,
            embedded: &[],
            untrusted_data_dir: false,
        })
        .unwrap();
        let report = engine.load_report();
        assert_eq!(report.untrusted_dirs_skipped, 1);
        let names: Vec<String> = scan(&engine, b"UNTRUSTED_MARK_1 UNTRUSTED_MARK_2 UNTRUSTED_MARK_3")
            .into_iter()
            .map(|m| m.name)
            .collect();
        assert_eq!(names, ["Below_Closed"]);
        // A rule root that is itself writable by others loads nothing.
        std::fs::set_permissions(&yara, std::fs::Permissions::from_mode(0o777)).unwrap();
        let engine = YaraEngine::load_rules(&yara).unwrap();
        assert_eq!(engine.rule_count(), 0);
        assert_eq!(engine.load_report().untrusted_dirs_skipped, 1);
    }

    /// Load `yara/` and `yara-local/` of `dir` with no built-in files.
    fn load_both(dir: &Path) -> YaraEngine {
        YaraEngine::load(&YaraRoots {
            managed: Some(&dir.join("yara")),
            local: Some(&dir.join("yara-local")),
            embedded: &[],
            untrusted_data_dir: false,
        })
        .unwrap()
    }

    /// The failed files of `engine` as (path, error).
    fn failures(engine: &YaraEngine) -> Vec<(String, String)> {
        engine
            .load_report()
            .failed_files
            .iter()
            .map(|f| (f.path.clone(), f.error.clone()))
            .collect()
    }

    #[test]
    fn oversize_rule_file_is_failed_with_the_reason() {
        let dir = tempfile::tempdir().unwrap();
        // A valid rule padded with spaces to one byte over the cap: without
        // the cap it would compile.
        let mut big = marker_rule("Oversize_Rule", "OVERSIZE_MARK").into_bytes();
        big.resize(usize::try_from(rule_walk::MAX_RULE_FILE_BYTES).unwrap() + 1, b' ');
        let at_cap = &big[..usize::try_from(rule_walk::MAX_RULE_FILE_BYTES).unwrap()];
        for root in ["yara", "yara-local"] {
            std::fs::create_dir_all(dir.path().join(root)).unwrap();
            std::fs::write(dir.path().join(root).join("big.yar"), &big).unwrap();
            std::fs::write(
                dir.path().join(root).join("at_cap.yar"),
                at_cap
                    .iter()
                    .map(|&b| if b == b'O' { b'C' } else { b })
                    .collect::<Vec<u8>>(),
            )
            .unwrap();
        }
        let engine = load_both(dir.path());
        let reason = format!(
            "not loaded: {} bytes, larger than the 16 MiB limit for a rule file",
            rule_walk::MAX_RULE_FILE_BYTES + 1
        );
        assert_eq!(
            failures(&engine),
            [
                ("yara/big.yar".to_string(), reason.clone()),
                ("yara-local/big.yar".to_string(), reason)
            ]
        );
        assert_eq!(engine.load_report().failed_count, 2);
        assert_eq!(engine.load_report().compiled_files, 2, "files at the cap load");
        assert!(scan(&engine, b"OVERSIZE_MARK").is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn rule_file_another_user_can_change_is_failed_with_the_reason() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let dir = tempfile::tempdir().unwrap();
        for (rel, mode) in [
            ("yara/feed/world.yar", 0o666),
            ("yara/feed/group.yar", 0o664),
            ("yara-local/world.yar", 0o646),
            ("yara/feed/ok.yar", 0o644),
        ] {
            let path = dir.path().join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let stem = path.file_stem().unwrap().to_str().unwrap().to_string();
            std::fs::write(
                &path,
                marker_rule(&format!("Mode_{stem}"), &format!("MODE_MARK_{stem}")),
            )
            .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        // Whether the group-writable file loads depends on whether its group
        // is its owner's private group on this host (Debian user-group-modes
        // rule); the rule itself is tested with fixed databases below.
        let group_file = std::fs::metadata(dir.path().join("yara/feed/group.yar")).unwrap();
        let private =
            crate::group_db::is_private_group(&crate::group_db::SystemGroups, group_file.uid(), group_file.gid());
        let engine = load_both(dir.path());
        let mut expected = Vec::new();
        if !private {
            expected.push((
                "yara/feed/group.yar".to_string(),
                format!(
                    "not loaded: writable by group {}, which is not the private group of the file's owner (mode \
                     0664); remove that write permission",
                    group_file.gid()
                ),
            ));
        }
        expected.push((
            "yara/feed/world.yar".to_string(),
            "not loaded: writable by others (mode 0666); remove that write permission".to_string(),
        ));
        expected.push((
            "yara-local/world.yar".to_string(),
            "not loaded: writable by others (mode 0646); remove that write permission".to_string(),
        ));
        assert_eq!(failures(&engine), expected);
        let names: Vec<String> = scan(&engine, b"MODE_MARK_world MODE_MARK_group MODE_MARK_ok")
            .into_iter()
            .map(|m| m.name)
            .collect();
        let want: &[&str] = if private {
            &["Mode_group", "Mode_ok"]
        } else {
            &["Mode_ok"]
        };
        assert_eq!(names, want);
    }

    /// A fixed answer of the group databases.
    #[cfg(unix)]
    struct FixedGroups(Option<crate::group_db::GroupFacts>);

    #[cfg(unix)]
    impl crate::group_db::GroupDb for FixedGroups {
        fn facts(&self, _uid: u32, _gid: u32) -> Option<crate::group_db::GroupFacts> {
            self.0.clone()
        }
    }

    /// Owner `alice` (uid 501) whose primary group 501 is hers alone.
    #[cfg(unix)]
    fn private_group_of_alice() -> FixedGroups {
        FixedGroups(Some(crate::group_db::GroupFacts {
            owner_name: "alice".into(),
            owner_primary_gid: 501,
            members: Vec::new(),
            other_primary_users: false,
        }))
    }

    #[cfg(unix)]
    #[test]
    fn rule_file_owner_and_mode_rules() {
        use rule_walk::{RuleFileRefusal, file_refusal};
        let private = private_group_of_alice();
        assert_eq!(file_refusal(501, 501, 0o100_644, 501, &private), None);
        assert_eq!(
            file_refusal(0, 0, 0o100_644, 501, &private),
            None,
            "root's file in a user's directory"
        );
        assert_eq!(file_refusal(0, 0, 0o100_600, 0, &private), None);
        assert_eq!(
            file_refusal(502, 502, 0o100_644, 501, &private),
            Some(RuleFileRefusal::ForeignOwner { uid: 502 })
        );
        assert_eq!(
            file_refusal(501, 501, 0o100_644, 0, &private),
            Some(RuleFileRefusal::ForeignOwner { uid: 501 }),
            "a user's file in root's directory"
        );
        assert_eq!(
            RuleFileRefusal::ForeignOwner { uid: 502 }.to_string(),
            "not loaded: owned by uid 502, which is neither root nor the owner of its directory"
        );
    }

    #[cfg(unix)]
    #[test]
    fn group_writable_rule_file_only_with_the_owners_private_group() {
        use rule_walk::{RuleFileRefusal, file_refusal};
        // Private group: accepted.
        assert_eq!(file_refusal(501, 501, 0o100_664, 501, &private_group_of_alice()), None);
        // Shared groups: refused.
        let shared = |edit: &dyn Fn(&mut crate::group_db::GroupFacts)| {
            let mut facts = private_group_of_alice().0.unwrap();
            edit(&mut facts);
            file_refusal(501, 501, 0o100_664, 501, &FixedGroups(Some(facts)))
        };
        let refused = Some(RuleFileRefusal::WritableByGroup {
            mode: 0o100_664,
            gid: 501,
        });
        assert_eq!(shared(&|f| f.members = vec!["alice".into(), "bob".into()]), refused);
        assert_eq!(shared(&|f| f.other_primary_users = true), refused);
        assert_eq!(shared(&|f| f.owner_primary_gid = 20), refused, "not her primary group");
        assert_eq!(
            file_refusal(501, 20, 0o100_664, 501, &private_group_of_alice()),
            Some(RuleFileRefusal::WritableByGroup {
                mode: 0o100_664,
                gid: 20
            }),
            "a group-writable file whose group is not hers"
        );
        // A group database that cannot be read: refused.
        assert_eq!(file_refusal(501, 501, 0o100_664, 501, &FixedGroups(None)), refused);
        // World-writable: refused even with a private group.
        assert_eq!(
            file_refusal(501, 501, 0o100_666, 501, &private_group_of_alice()),
            Some(RuleFileRefusal::WritableByOthers { mode: 0o100_666 })
        );
        assert_eq!(
            file_refusal(0, 0, 0o100_602, 0, &private_group_of_alice()),
            Some(RuleFileRefusal::WritableByOthers { mode: 0o100_602 })
        );
        assert_eq!(
            RuleFileRefusal::WritableByGroup {
                mode: 0o100_664,
                gid: 501
            }
            .to_string(),
            "not loaded: writable by group 501, which is not the private group of the file's owner (mode 0664); \
             remove that write permission"
        );
    }

    /// A group source that counts its reads and answers that the group of
    /// this process's files is its owner's private group.
    #[cfg(unix)]
    struct CountingGroups {
        reads: std::sync::Arc<std::sync::atomic::AtomicU32>,
        readable: bool,
        uid: u32,
        gid: u32,
    }

    #[cfg(unix)]
    impl crate::group_db::GroupSource for CountingGroups {
        fn read(&self) -> Option<crate::group_db::GroupSnapshot> {
            self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.readable.then(|| {
                crate::group_db::GroupSnapshot::new(
                    vec![crate::group_db::UserEntry {
                        uid: self.uid,
                        gid: self.gid,
                        name: "owner".into(),
                    }],
                    [(self.gid, Vec::new())],
                )
            })
        }
    }

    #[cfg(unix)]
    #[test]
    fn one_load_reads_the_group_database_once_for_two_group_writable_files() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let dir = tempfile::tempdir().unwrap();
        for stem in ["one", "two"] {
            let path = dir.path().join(format!("{stem}.yar"));
            std::fs::write(
                &path,
                marker_rule(&format!("Group_{stem}"), &format!("GROUP_MARK_{stem}")),
            )
            .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        }
        let meta = std::fs::metadata(dir.path().join("one.yar")).unwrap();
        for readable in [true, false] {
            let reads = std::sync::Arc::default();
            let mut loader = Loader {
                checks: rule_walk::LoadChecks::with_groups(Box::new(CountingGroups {
                    reads: std::sync::Arc::clone(&reads),
                    readable,
                    uid: meta.uid(),
                    gid: meta.gid(),
                })),
                ..Loader::default()
            };
            let mut set = SetBuilder::new();
            loader.load_root(&mut set, dir.path(), RootKind::Plain);
            assert_eq!(
                reads.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "readable: {readable}"
            );
            if readable {
                assert_eq!(loader.report.compiled_files, 2);
                assert_eq!(loader.report.failed_count, 0);
            } else {
                // A database that cannot be read: both refused, not reread.
                assert_eq!(loader.report.compiled_files, 0);
                assert_eq!(loader.report.failed_count, 2);
            }
        }
    }

    /// As root: a rule file owned by another user in root's rule directory
    /// is refused on the real file (the premise needs `chown`).
    #[cfg(unix)]
    #[test]
    fn foreign_owned_rule_file_is_failed_as_root() {
        use std::os::unix::fs::PermissionsExt as _;
        if prx_sd_safefs::fsat::effective_uid() != 0 {
            // Covered without chown by rule_file_owner_must_be_root_or_the_directory_owner.
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let feed = dir.path().join("yara/feed");
        std::fs::create_dir_all(&feed).unwrap();
        std::fs::create_dir_all(dir.path().join("yara-local")).unwrap();
        std::fs::write(feed.join("user.yar"), marker_rule("Foreign_Owned", "FOREIGN_MARK")).unwrap();
        std::fs::set_permissions(feed.join("user.yar"), std::fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::chown(feed.join("user.yar"), Some(1000), None).unwrap();
        let engine = load_both(dir.path());
        assert_eq!(
            failures(&engine),
            [(
                "yara/feed/user.yar".to_string(),
                "not loaded: owned by uid 1000, which is neither root nor the owner of its directory".to_string()
            )]
        );
        assert!(scan(&engine, b"FOREIGN_MARK").is_empty());
    }

    #[test]
    fn untrusted_data_dir_loads_builtin_only() {
        let dir = tempfile::tempdir().unwrap();
        let (yara, yara_local) = (dir.path().join("yara"), dir.path().join("yara-local"));
        write_files(&yara, &[("elastic/a.yar", &marker_rule("Disk_Rule", "UNTRUSTED_DD_1"))]);
        write_files(&yara_local, &[("b.yar", &marker_rule("Local_Rule", "UNTRUSTED_DD_2"))]);
        // Even when roots are passed, an untrusted data directory loads
        // only the built-in set.
        let engine = YaraEngine::load(&YaraRoots {
            managed: Some(&yara),
            local: Some(&yara_local),
            embedded: EMBEDDED_RULE_FILES,
            untrusted_data_dir: true,
        })
        .unwrap();
        let report = engine.load_report();
        assert!(report.untrusted_data_dir);
        assert_eq!(report.compiled_files, 5);
        assert!(engine.disk.is_none());
        assert!(scan(&engine, b"UNTRUSTED_DD_1 UNTRUSTED_DD_2").is_empty());
        assert!(!scan(&engine, EICAR).is_empty());
    }

    #[test]
    fn definition_digests_recorded_for_compiled_rules() {
        let rule = marker_rule("Digest_Rule", "DIGEST_MARK");
        let (dir, engine) = data_dir_engine(&[("elastic/d.yar", &rule)], &[("d.yar", &rule)]);
        let parsed = parse_rule_source(rule.as_bytes());
        let expected = parsed.definitions[0].digest;
        assert_eq!(
            engine.rule_definition_digest("elastic", "elastic/d", "Digest_Rule"),
            Some(expected)
        );
        assert_eq!(
            engine.rule_definition_digest("local", "local/d", "Digest_Rule"),
            Some(expected)
        );
        assert_eq!(
            engine.rule_definition_digest("elastic", "elastic/x", "Digest_Rule"),
            None
        );
        // Built-in rules have digests too.
        assert!(
            engine
                .rule_definition_digest(SOURCE_BUILTIN, "builtin/test/eicar", "EICAR_Test_File")
                .is_some()
        );
        // Identity of the compiled file, as the descriptor read saw it.
        let meta = std::fs::metadata(dir.path().join("yara/elastic/d.yar")).unwrap();
        assert!(engine.compiled_file_by_identity(&FileIdentity::of(&meta)));
        let other = std::fs::metadata(dir.path()).unwrap();
        assert!(!engine.compiled_file_by_identity(&FileIdentity::of(&other)));
    }

    #[test]
    fn compiled_file_by_sha256_returns_namespaced_identities() {
        // Audit N1: the fast path is bound to source, namespace and rule.
        let rule = marker_rule("Linux_Reverse_Shell", "N1_MARK");
        let (_dir, engine) = data_dir_engine(&[], &[("x.yar", &rule)]);
        let sha: [u8; 32] = Sha256::digest(rule.as_bytes()).into();
        let ids = engine.compiled_file_by_sha256(&sha).unwrap();
        assert_eq!(
            ids,
            [RuleIdentity {
                source: SOURCE_LOCAL.to_string(),
                namespace: "local/x".to_string(),
                rule: "Linux_Reverse_Shell".to_string(),
            }]
        );
        let embedded_sha: [u8; 32] = Sha256::digest(EMBEDDED_RULE_FILES[0].content.as_bytes()).into();
        let builtin = engine.compiled_file_by_sha256(&embedded_sha).unwrap();
        assert!(
            builtin
                .iter()
                .all(|id| id.source == SOURCE_BUILTIN && id.namespace == "builtin/test/eicar")
        );
        assert!(engine.compiled_file_by_sha256(&[0u8; 32]).is_none());
    }

    #[test]
    fn two_rule_sets_scan_in_tier_order() {
        let (_dir, engine) = data_dir_engine(&[("elastic/t.yar", &marker_rule("Disk_Tier", "TIER_MARK"))], &[]);
        let mut data = EICAR.to_vec();
        data.extend_from_slice(b" TIER_MARK");
        let result = engine.scan(&data, &ScanLimits::default());
        let tiers: Vec<RuleTier> = result.tiers.iter().map(|t| t.tier).collect();
        assert_eq!(tiers, [RuleTier::Builtin, RuleTier::Disk]);
        assert!(result.tiers.iter().all(|t| t.status == YaraScanStatus::Complete));
        assert!(result.tiers[0].matches.iter().any(|m| m.name == "EICAR_Test_File"));
        assert!(result.tiers[0].matches.iter().all(|m| m.source == SOURCE_BUILTIN));
        assert_eq!(result.tiers[1].matches.len(), 1);
        let names: Vec<String> = result.matches().into_iter().map(|m| m.name).collect();
        assert_eq!(names.last().map(String::as_str), Some("Disk_Tier"));
    }

    #[test]
    fn scan_limit_reports_timed_out_tier() {
        // The slow regex shape of design 2.1, on inert repeated text.
        let slow = r"rule Slow { strings: $r = /echo\s[^\n]{0,120}>\s*[^\s]*release_agent/ condition: $r }";
        let (_dir, engine) = engine_with(&[("slow.yar", slow)]);
        let data = b">release_agent".repeat(256 * 1024 / 14);
        let start = std::time::Instant::now();
        let limits = ScanLimits {
            builtin: None,
            disk: Some(Duration::from_secs(1)),
        };
        let result = engine.scan(&data, &limits);
        assert!(start.elapsed() < Duration::from_secs(10), "{:?}", start.elapsed());
        assert_eq!(result.tiers.len(), 1);
        assert_eq!(result.tiers[0].status, YaraScanStatus::TimedOut { limit_secs: 1 });
        assert!(result.tiers[0].matches.is_empty());
    }
}
