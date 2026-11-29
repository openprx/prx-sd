//! YARA-X integration for rule-based malware detection.
//!
//! Uses the `yara-x` crate (a pure-Rust YARA implementation) to compile
//! and scan binary data against YARA rules. Rules are loaded from `.yar`
//! and `.yara` files in a given directory.

use std::collections::HashMap;
use std::path::{Component, Path};
use std::sync::Arc;

use anyhow::Result;
use tracing::instrument;
use walkdir::WalkDir;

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
pub const SOURCE_MIXED: &str = "mixed";

/// Source reported for the built-in rules.
pub const SOURCE_BUILTIN: &str = "builtin";

/// Directories that `write_embedded_rules` uses for the built-in rules; they
/// are reported as [`SOURCE_BUILTIN`], like the downloaded `builtin/` copy.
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
    /// The namespace of the matched rule (typically the file it came from).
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

/// Source name of the rule file at `path` under `rules_dir`; a path outside
/// `rules_dir` is [`SOURCE_UNATTRIBUTED`], never `local`.
fn source_under(rules_dir: &Path, path: &Path) -> String {
    path.strip_prefix(rules_dir)
        .map_or_else(|_| SOURCE_UNATTRIBUTED.to_string(), source_of)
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

/// Record that a file of `source` feeds `namespace`. Returns the warning to
/// log when this makes the namespace `mixed`: once per namespace, because
/// later files find it already mixed. Source names are validated (or
/// reserved); the namespace is a file stem, quoted with escapes.
fn record_namespace_source(
    namespace_sources: &mut HashMap<String, (String, String)>,
    namespace: &str,
    source: String,
) -> Option<String> {
    let Some((existing, _)) = namespace_sources.get_mut(namespace) else {
        namespace_sources.insert(namespace.to_string(), (source, namespace.to_string()));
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

/// YARA rule scanning engine backed by `yara-x`.
///
/// Compiles all `.yar`/`.yara` rule files from a directory into an optimized
/// rule set and scans binary data against them.
pub struct YaraEngine {
    /// Number of rule files that were successfully compiled.
    rule_count: usize,
    /// Compiled YARA-X rules, shared via `Arc` so the engine is cheaply cloneable.
    compiled_rules: Option<Arc<yara_x::Rules>>,
    /// Namespace to (source, file stem) of the rule files compiled into it.
    /// A namespace fed by files of two sources has source [`SOURCE_MIXED`];
    /// its file stem is the first file's.
    namespace_sources: HashMap<String, (String, String)>,
    /// Warnings of this load about namespaces fed by two sources, one per
    /// namespace, in the order they were found (also logged at `warn`).
    namespace_warnings: Vec<String>,
}

impl YaraEngine {
    /// Load and compile all `.yar`/`.yara` rule files from `rules_dir` (recursively).
    ///
    /// Rules that fail to compile are logged and skipped — a single bad rule
    /// does not prevent the rest from loading.
    #[instrument(skip_all, fields(rules_dir = %rules_dir.display()))]
    pub fn load_rules(rules_dir: &Path) -> Result<Self> {
        if !rules_dir.is_dir() {
            anyhow::bail!("YARA rules directory does not exist: {}", rules_dir.display());
        }

        let mut compiler = yara_x::Compiler::new();
        let mut count = 0usize;
        let mut errors = 0usize;
        let mut namespace_sources: HashMap<String, (String, String)> = HashMap::new();
        let mut namespace_warnings: Vec<String> = Vec::new();

        for entry in WalkDir::new(rules_dir)
            .follow_links(false)
            .into_iter()
            .filter_map(std::result::Result::ok)
        {
            let path = entry.path();
            // Use entry.file_type() (lstat) rather than path.is_file() (stat)
            // to avoid following symlinks that could escape the rules directory.
            if !entry.file_type().is_file() {
                continue;
            }
            if entry.path_is_symlink() {
                tracing::debug!(path = %path.display(), "skipping symlinked YARA rule file");
                continue;
            }

            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or_default();
            if ext != "yar" && ext != "yara" && ext != "rule" {
                continue;
            }

            let source = match std::fs::read_to_string(path) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(path = %path.display(), "failed to read YARA rule: {e}");
                    errors += 1;
                    continue;
                }
            };

            // Use filename stem as namespace to avoid rule name collisions.
            let namespace = path.file_stem().and_then(|s| s.to_str()).unwrap_or("default");

            compiler.new_namespace(namespace);

            // Record the source before compiling: when a file fails, YARA-X
            // keeps the rules of that file that compiled before the error, and
            // their matches must still carry the file's source.
            let source_name = source_under(rules_dir, path);
            if let Some(warning) = record_namespace_source(&mut namespace_sources, namespace, source_name) {
                tracing::warn!("{warning}");
                namespace_warnings.push(warning);
            }

            if let Err(e) = compiler.add_source(source.as_str()) {
                tracing::warn!(
                    path = %path.display(),
                    "YARA compilation error (skipping): {e}"
                );
                errors += 1;
                continue;
            }

            tracing::debug!(path = %path.display(), "compiled YARA rule file");
            count += 1;
        }

        let compiled_rules = if count > 0 {
            let rules = compiler.build();
            Some(Arc::new(rules))
        } else {
            None
        };

        if errors > 0 {
            tracing::warn!(errors, "some YARA rule files failed to compile");
        }
        tracing::info!(compiled = count, skipped = errors, "YARA-X engine ready");

        Ok(Self {
            rule_count: count,
            compiled_rules,
            namespace_sources,
            namespace_warnings,
        })
    }

    /// Scan binary data against all loaded YARA rules.
    ///
    /// Returns a list of `YaraMatch` for each rule that matched.
    #[instrument(skip_all, fields(data_len = data.len(), rules = self.rule_count))]
    pub fn scan(&self, data: &[u8]) -> Vec<YaraMatch> {
        let Some(rules) = &self.compiled_rules else {
            return Vec::new();
        };

        let mut scanner = yara_x::Scanner::new(rules);
        let results = match scanner.scan(data) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("YARA-X scan error: {e}");
                return Vec::new();
            }
        };

        // Metadata is read only for matching rules, so the cost is
        // proportional to the number of matches.
        results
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
            .collect()
    }

    /// (source, file stem) of a namespace; a namespace no loaded file fed is
    /// [`SOURCE_UNATTRIBUTED`], never `local`.
    fn namespace_source(&self, namespace: &str) -> (String, String) {
        self.namespace_sources
            .get(namespace)
            .cloned()
            .unwrap_or_else(|| (SOURCE_UNATTRIBUTED.to_string(), namespace.to_string()))
    }

    /// Warnings of the load that built this engine about namespaces fed by
    /// rule files of two sources (reported as source `mixed`): one per
    /// namespace. Each load starts afresh, so a reload reports them again.
    pub fn namespace_warnings(&self) -> &[String] {
        &self.namespace_warnings
    }

    /// Return the number of successfully compiled YARA rule files.
    pub const fn rule_count(&self) -> usize {
        self.rule_count
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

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
        let dir = tempfile::tempdir().unwrap();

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
        std::fs::write(dir.path().join("test.yar"), rule_content).unwrap();
        std::fs::write(dir.path().join("another.yara"), rule_content).unwrap();
        // Non-YARA file should be ignored.
        std::fs::write(dir.path().join("readme.txt"), "not a rule").unwrap();

        let engine = YaraEngine::load_rules(dir.path()).unwrap();
        assert_eq!(engine.rule_count(), 2);
    }

    #[test]
    fn test_scan_returns_empty_for_clean_data() {
        let dir = tempfile::tempdir().unwrap();
        let engine = YaraEngine::load_rules(dir.path()).unwrap();
        let matches = engine.scan(b"some binary data");
        assert!(matches.is_empty());
    }

    #[test]
    fn test_scan_detects_matching_rule() {
        let dir = tempfile::tempdir().unwrap();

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
        std::fs::write(dir.path().join("test.yar"), rule_content).unwrap();

        let engine = YaraEngine::load_rules(dir.path()).unwrap();
        assert_eq!(engine.rule_count(), 1);

        // Should NOT match clean data.
        let matches = engine.scan(b"this is clean data");
        assert!(matches.is_empty());

        // Should match data containing the marker.
        let matches = engine.scan(b"prefix EVIL_PAYLOAD_MARKER suffix");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].name, "TestMalware");
        assert_eq!(matches[0].tags, vec!["test"]);
    }

    #[test]
    fn test_bad_rule_skipped_gracefully() {
        let dir = tempfile::tempdir().unwrap();

        // Valid rule.
        let good_rule = r#"
rule GoodRule {
    strings:
        $s = "good"
    condition:
        $s
}
"#;
        // Invalid YARA syntax.
        let bad_rule = "this is not a valid yara rule {{{";

        std::fs::write(dir.path().join("good.yar"), good_rule).unwrap();
        std::fs::write(dir.path().join("bad.yar"), bad_rule).unwrap();

        let engine = YaraEngine::load_rules(dir.path()).unwrap();
        // Only the good rule should compile successfully.
        assert_eq!(engine.rule_count(), 1);

        let matches = engine.scan(b"this contains good marker");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].name, "GoodRule");
    }

    /// Load `files` (relative path, content) into a fresh rules directory.
    fn engine_with(files: &[(&str, &str)]) -> (tempfile::TempDir, YaraEngine) {
        let dir = tempfile::tempdir().unwrap();
        for (rel, content) in files {
            let path = dir.path().join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
        let engine = YaraEngine::load_rules(dir.path()).unwrap();
        (dir, engine)
    }

    fn marker_rule(name: &str, marker: &str) -> String {
        format!("rule {name} {{ strings: $m = \"{marker}\" condition: $m }}")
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
        let matches = engine.scan(b"..META_MARKER_1..");
        assert_eq!(matches.len(), 1);
        let meta = &matches[0].meta;
        let get = |k: &str| meta.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
        // Key compared case-insensitively, stored lower-cased; first wins.
        assert_eq!(get("severity"), Some(RuleMetaValue::Text("high".into())));
        assert_eq!(meta.iter().filter(|(k, _)| k == "severity").count(), 1);
        assert_eq!(get("score"), Some(RuleMetaValue::Integer(70)));
        assert_eq!(get("confidence"), Some(RuleMetaValue::Float(0.5)));
        assert_eq!(get("malware"), Some(RuleMetaValue::Bool(true)));
        // Not allow-listed.
        assert_eq!(get("author"), None);
        // Byte string converted lossily.
        assert_eq!(
            get("category"),
            Some(RuleMetaValue::Text("abc\u{fffd}\u{fffd}def".into()))
        );
        // Text cut at 256 characters.
        assert_eq!(
            get("description"),
            Some(RuleMetaValue::Text("x".repeat(MAX_META_TEXT_CHARS)))
        );
        assert!(meta.len() <= MAX_META_ENTRIES);
    }

    #[test]
    fn meta_text_cut_respects_character_boundaries() {
        // Multi-byte characters: cut by characters, never inside one.
        let s = "\u{e9}".repeat(300);
        assert_eq!(cut_text(&s).chars().count(), MAX_META_TEXT_CHARS);
        let bytes = "\u{1f600}".repeat(300).into_bytes();
        let cut = cut_bytes(&bytes);
        assert_eq!(cut, "\u{1f600}".repeat(MAX_META_TEXT_CHARS));
        // Invalid bytes still give at most 256 characters.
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
        let matches = engine.scan(b"SRC_MARK_A SRC_MARK_B SRC_MARK_C SRC_MARK_D SRC_MARK_E SRC_MARK_F");
        let source_of_rule = |name: &str| {
            matches
                .iter()
                .find(|m| m.name == name)
                .map(|m| (m.source.clone(), m.file_stem.clone()))
                .unwrap()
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
        // The reserved name cannot be a directory name.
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
        // Valid controls keep their names: case is kept, nested directories
        // take the first component, embedded directories are `builtin`.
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
        // Not a plain relative path: never `local`.
        assert_eq!(source_of(Path::new("/t.yar")), SOURCE_UNATTRIBUTED);
        assert_eq!(source_of(Path::new("../t.yar")), SOURCE_UNATTRIBUTED);
        // A directory name that is not UTF-8.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let rel = Path::new(std::ffi::OsStr::from_bytes(b"\xffset/t.yar"));
            assert_eq!(source_of(rel), SOURCE_UNATTRIBUTED);
        }
        // The defensive fallbacks are not `local` either.
        let root = Path::new("/data/yara");
        assert_eq!(source_under(root, Path::new("/data/yara/t.yar")), SOURCE_LOCAL);
        assert_eq!(source_under(root, Path::new("/data/yara/eset/t.yar")), "eset");
        assert_eq!(source_under(root, Path::new("/elsewhere/t.yar")), SOURCE_UNATTRIBUTED);
        let (_dir, engine) = engine_with(&[("eset/known.yar", &marker_rule("Known", "KNOWN_MARK"))]);
        assert_eq!(
            engine.namespace_source("known"),
            ("eset".to_string(), "known".to_string())
        );
        assert_eq!(
            engine.namespace_source("unknown"),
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
        let matches = engine.scan(b"PARTIAL_MARK OK_MARK");
        let survivor = matches
            .iter()
            .find(|m| m.name == "Survivor")
            .expect("partial rule kept");
        assert_eq!(
            (survivor.source.as_str(), survivor.file_stem.as_str()),
            ("builtin", "partial")
        );
    }

    #[test]
    fn mixed_namespace_is_warned_once_with_both_sources() {
        let dir = tempfile::tempdir().unwrap();
        for (rel, name) in [
            ("eset/shared.yar", "A1"),
            ("icewater/shared.yar", "A2"),
            ("third/shared.yar", "A3"),
        ] {
            let path = dir.path().join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, marker_rule(name, &format!("MARK_{name}"))).unwrap();
        }
        let engine = YaraEngine::load_rules(dir.path()).unwrap();
        let warnings = engine.namespace_warnings();
        assert_eq!(warnings.len(), 1, "{warnings:#?}");
        let w = &warnings[0];
        assert!(w.contains("\"shared\""), "{w}");
        // Walk order decides which source comes first; exactly two are named.
        let named = ["\"eset\"", "\"icewater\"", "\"third\""]
            .into_iter()
            .filter(|s| w.contains(s))
            .count();
        assert_eq!(named, 2, "{w}");
        assert!(w.contains("mixed") && w.contains("do not apply"), "{w}");

        // A second load warns again (per load, not per process).
        let again = YaraEngine::load_rules(dir.path()).unwrap();
        assert_eq!(again.namespace_warnings().len(), 1);

        // One source only: no warning.
        let single = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(single.path().join("eset")).unwrap();
        std::fs::write(single.path().join("eset/a.yar"), marker_rule("B1", "MARK_B1")).unwrap();
        std::fs::write(single.path().join("eset/b.yar"), marker_rule("B2", "MARK_B2")).unwrap();
        let engine = YaraEngine::load_rules(single.path()).unwrap();
        assert_eq!(engine.namespace_warnings().len(), 0);
    }

    #[test]
    fn namespace_warning_is_decided_once_and_escaped() {
        let mut map = HashMap::new();
        let ns = "evil\u{1b}[31m";
        assert_eq!(record_namespace_source(&mut map, ns, "eset".into()), None);
        assert_eq!(record_namespace_source(&mut map, ns, "eset".into()), None);
        let w = record_namespace_source(&mut map, ns, "icewater".into()).unwrap();
        assert!(!w.contains('\u{1b}'), "{w}");
        assert!(w.contains("\\u{1b}"), "{w}");
        assert!(w.contains("\"eset\"") && w.contains("\"icewater\""), "{w}");
        // Already mixed: no second warning, whatever the next source is.
        assert_eq!(record_namespace_source(&mut map, ns, "third".into()), None);
        assert_eq!(record_namespace_source(&mut map, ns, "eset".into()), None);
        assert_eq!(map.get(ns).map(|(s, _)| s.as_str()), Some(SOURCE_MIXED));
    }

    #[test]
    fn namespace_fed_by_two_sources_is_mixed() {
        let files = [
            ("eset/shared.yar", marker_rule("R_one", "NS_MARK_1")),
            ("icewater/shared.yar", marker_rule("R_two", "NS_MARK_2")),
            ("eset/alone.yar", marker_rule("R_three", "NS_MARK_3")),
        ];
        let refs: Vec<(&str, &str)> = files.iter().map(|(p, c)| (*p, c.as_str())).collect();
        let (_dir, engine) = engine_with(&refs);
        assert_eq!(engine.rule_count(), 3);
        let matches = engine.scan(b"NS_MARK_1 NS_MARK_2 NS_MARK_3");
        assert_eq!(matches.len(), 3);
        for m in &matches {
            if m.namespace == "shared" {
                assert_eq!(m.source, "mixed", "rule {}", m.name);
                assert_eq!(m.file_stem, "shared");
            } else {
                assert_eq!(m.source, "eset");
            }
        }
    }
}
