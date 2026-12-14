//! Severity of matching YARA rules.
//!
//! Every matching rule gets a [`Severity`] on a five-step scale from, in this
//! order (the first step that yields a severity decides, then the caps may
//! lower it):
//!
//! 1. the user's override for the rule (`yara_levels.rules` in
//!    `config.json`): `"<source>:<rule>"`, then `"<rule>"`;
//! 2. the shipped override for the rule ([`SHIPPED_RULE_OVERRIDES`]);
//! 3. the shipped override for the rule file ([`SHIPPED_FILE_OVERRIDES`]);
//! 4. the rule's `severity` meta as a word;
//! 5. a numeric level meta: `severity` as a number, then `score` (both
//!    0-100), then `threat_level` (0-10, times 10);
//! 6. an informational `category` meta;
//! 7. an informational tag;
//! 8. the default of the rule's source (the user's
//!    `yara_levels.sources.<source>.default`, else [`SOURCE_DEFAULTS`]);
//! 9. caps, on the result of steps 4-8 only: a low `confidence` meta caps at
//!    medium, and the source cap caps at its value. The source cap is the
//!    user's `yara_levels.sources.<source>.max` when set (it replaces the
//!    shipped cap in both directions), else the shipped cap of the source
//!    ([`SOURCE_CAPS`], [`FALLBACK_CAP`] for sources not listed there).
//!
//! The file verdict stays three-valued ([`Severity::verdict`]): info rules
//! are observations, low and medium rules are Suspicious, high and critical
//! rules are Malicious. Several matches do not add up: the YARA verdict is
//! the highest verdict of its matches.
//!
//! The shipped caps keep third-party, community and unknown rule sources in
//! the "report, never act" tier: a rule from such a source cannot make itself
//! Malicious (and so quarantinable) by its own metadata; only the user can
//! lift that, per source (`max`) or per rule (a rule override).
//!
//! The shipped tables are data in this module, compiled into the binary, so a
//! level file downloaded over the unsigned default update path cannot switch
//! detection off or lift a cap. Rule metadata is untrusted input: every value of every type
//! is handled, and a value that does not normalise falls through to the next
//! step.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};

use prx_sd_signatures::YaraMatch;
use prx_sd_signatures::yara::{
    RuleMetaValue, SOURCE_BUILTIN, SOURCE_LOCAL, SOURCE_MIXED, SOURCE_UNATTRIBUTED, is_valid_source_name,
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::result::{Detection, DetectionType, LevelSource, Severity, ThreatLevel};

// ---------------------------------------------------------------------------
// Shipped data. Every change here is a one-line data edit with a reason.
// ---------------------------------------------------------------------------

/// A shipped default or override: the key, the severity, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShippedLevel {
    /// Source name ([`SOURCE_DEFAULTS`]), `"<source>/<file stem>"`
    /// ([`SHIPPED_FILE_OVERRIDES`]) or `"<source>:<rule>"` / `"<rule>"`
    /// ([`SHIPPED_RULE_OVERRIDES`]).
    pub key: &'static str,
    /// The severity it sets.
    pub severity: Severity,
    /// One-line reason.
    pub reason: &'static str,
}

const fn shipped(key: &'static str, severity: Severity, reason: &'static str) -> ShippedLevel {
    ShippedLevel { key, severity, reason }
}

/// Default severity of a rule without usable metadata, per source (step 8).
/// Sources not listed here, `local`, `mixed` and `(unattributed)` get
/// [`FALLBACK_DEFAULT`].
pub const SOURCE_DEFAULTS: &[ShippedLevel] = &[
    // Owner decision O1 (recommended value): vendor-curated family rules
    // without a level field by convention.
    shipped(
        "eset",
        Severity::High,
        "O1: vendor family rules, no level field by convention",
    ),
    shipped(
        "gcti",
        Severity::High,
        "O1: vendor family rules, no level field by convention",
    ),
    shipped(
        "reversinglabs",
        Severity::High,
        "O1: non-INFO rules are MALWARE family rules (INFO ones are caught by category)",
    ),
    shipped(
        "builtin",
        Severity::Medium,
        "our rules must carry severity; a missing one is a bug",
    ),
    shipped("elastic", Severity::Medium, "every rule carries a numeric severity"),
    shipped(
        "signature-base",
        Severity::Medium,
        "unscored rules are mostly generated sample rules",
    ),
    shipped("yara-rules", Severity::Medium, "mixed quality, mostly no metadata"),
    // Owner decision O3 (recommended value): machine-generated clusters.
    shipped(
        "icewater",
        Severity::Info,
        "O3: machine-generated clusters, hit 19 of 924 stock macOS binaries",
    ),
];

/// Default for any source not in [`SOURCE_DEFAULTS`], `local` and `mixed`:
/// report, never act, until the user says otherwise.
pub const FALLBACK_DEFAULT: Severity = Severity::Medium;

/// A shipped cap: the source, its cap (`None`: not capped), and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShippedCap {
    /// Source name.
    pub key: &'static str,
    /// Highest severity the source's rules get from metadata or default;
    /// `None` for a source that is not capped.
    pub max: Option<Severity>,
    /// One-line reason.
    pub reason: &'static str,
}

const fn cap(key: &'static str, max: Option<Severity>, reason: &'static str) -> ShippedCap {
    ShippedCap { key, max, reason }
}

/// Shipped cap per source (step 9), design section 12.4.
///
/// A source not listed here gets [`FALLBACK_CAP`], so an empty or shortened
/// table caps more, never less. A user `yara_levels.sources.<source>.max`
/// replaces the entry.
pub const SOURCE_CAPS: &[ShippedCap] = &[
    // Capped rows first, in the order `sd info` lists them.
    cap(
        "yara-rules",
        Some(Severity::Medium),
        "community collection of mixed quality, mostly without metadata",
    ),
    cap(
        "icewater",
        Some(Severity::Medium),
        "machine-generated, not reviewed rule by rule",
    ),
    // Owner decision O4b (recommended value).
    cap(
        "signature-base",
        Some(Severity::Medium),
        "O4b: written for scanners that only report; many generated sample rules",
    ),
    cap(
        SOURCE_MIXED,
        Some(Severity::Medium),
        "namespace fed by two sources; its rules cannot be attributed",
    ),
    cap(
        SOURCE_UNATTRIBUTED,
        Some(Severity::Medium),
        "subdirectory whose name is not a valid source name, or unknown file",
    ),
    cap(
        SOURCE_BUILTIN,
        None,
        "our own rules, false positives are fixed at the rule",
    ),
    cap("eset", None, "vendor-curated family rules"),
    cap("gcti", None, "vendor-curated family rules"),
    cap("reversinglabs", None, "vendor-curated family rules"),
    // Owner decision O4b (recommended value).
    cap(
        "elastic",
        None,
        "O4b: the vendor's own malware-protection rules, per-rule severity",
    ),
    cap(
        SOURCE_LOCAL,
        None,
        "files the user placed directly in the YARA directory",
    ),
];

/// Cap of any source not in [`SOURCE_CAPS`]: unknown provenance (a new feed,
/// a user's own subdirectory) is reported, never acted on, until someone
/// decides.
pub const FALLBACK_CAP: Option<Severity> = Some(Severity::Medium);

/// Shipped overrides per rule file (step 3), keyed `"<source>/<file stem>"`.
pub const SHIPPED_FILE_OVERRIDES: &[ShippedLevel] = &[
    shipped(
        "yara-rules/peid",
        Severity::Info,
        "PEiD packer and compiler identifiers",
    ),
    shipped("yara-rules/packer", Severity::Info, "packer identifiers"),
    shipped(
        "yara-rules/packer_compiler_signatures",
        Severity::Info,
        "packer and compiler identifiers",
    ),
    shipped("yara-rules/crypto_signatures", Severity::Info, "crypto constants"),
    shipped("yara-rules/capabilities", Severity::Info, "capability identifiers"),
    shipped(
        "yara-rules/antidebug_antivm",
        Severity::Info,
        "anti-debug and anti-VM identifiers",
    ),
    shipped("yara-rules/suspicious_strings", Severity::Info, "string identifiers"),
    shipped("yara-rules/url", Severity::Info, "any URL (725 of 924 /usr/bin files)"),
    shipped("yara-rules/urls", Severity::Info, "URL identifiers"),
    shipped(
        "yara-rules/ip",
        Severity::Info,
        "any IP address (342 of 924 /usr/bin files)",
    ),
    shipped(
        "yara-rules/domain",
        Severity::Info,
        "any domain name (883 of 924 /usr/bin files)",
    ),
    shipped(
        "yara-rules/base64",
        Severity::Info,
        "any base64 run (865 of 924 /usr/bin files)",
    ),
    shipped("yara-rules/magic", Severity::Info, "file magic identifiers"),
    shipped("yara-rules/image", Severity::Info, "image identifiers"),
    shipped("yara-rules/attachment", Severity::Info, "e-mail helper rules"),
    shipped("yara-rules/virustotal", Severity::Info, "utility rule"),
    shipped(
        "yara-rules/MALW_Sqlite",
        Severity::Info,
        "one rule: SQLite data present",
    ),
    // Owner decision O5 (default applied): downloaded copies of built-in
    // files that are not embedded and have not passed the false-positive
    // gate. Remove each entry when P008 batch 3 replaces the file.
    shipped(
        "builtin/macos_malware",
        Severity::Medium,
        "O5: downloaded copy, critical rules hit security, codesign, certtool; until P008 batch 3",
    ),
    shipped(
        "builtin/worm",
        Severity::Medium,
        "O5: downloaded copy, high rules hit perlbug and perlthanks; until P008 batch 3",
    ),
];

/// Shipped overrides per rule (step 2), keyed `"<source>:<rule>"` or
/// `"<rule>"`.
pub const SHIPPED_RULE_OVERRIDES: &[ShippedLevel] = &[shipped(
    "yara-rules:android_meterpreter",
    Severity::Info,
    "fires on any file containing `eval` (175 of 924 /usr/bin files)",
)];

// ---------------------------------------------------------------------------
// Normalisation tables (design section 4.3).
// ---------------------------------------------------------------------------

/// `severity` words (table 4.3a), already trimmed and lower-cased.
fn severity_word(word: &str) -> Option<Severity> {
    match word {
        "critical" | "crit" | "severe" | "very high" | "very_high" => Some(Severity::Critical),
        // `test`: EICAR and test files stay Malicious and quarantinable.
        "high" | "test" => Some(Severity::High),
        "medium" | "med" | "moderate" => Some(Severity::Medium),
        "low" => Some(Severity::Low),
        "info" | "informational" | "information" | "notice" | "none" => Some(Severity::Info),
        _ => None,
    }
}

/// Score bands 0-100 (table 4.3b) for an integer.
const fn band_int(score: i64) -> Option<Severity> {
    match score {
        0..=39 => Some(Severity::Info),
        40..=59 => Some(Severity::Low),
        60..=79 => Some(Severity::Medium),
        80..=100 => Some(Severity::High),
        _ => None,
    }
}

/// Score bands 0-100 (table 4.3b) for a float; NaN and out-of-range values
/// are not usable.
fn band_float(score: f64) -> Option<Severity> {
    if !score.is_finite() || !(0.0..=100.0).contains(&score) {
        None
    } else if score < 40.0 {
        Some(Severity::Info)
    } else if score < 60.0 {
        Some(Severity::Low)
    } else if score < 80.0 {
        Some(Severity::Medium)
    } else {
        Some(Severity::High)
    }
}

/// A 0-100 number as a severity: integers and floats only.
fn band_value(value: &RuleMetaValue) -> Option<Severity> {
    match value {
        RuleMetaValue::Integer(i) => band_int(*i),
        RuleMetaValue::Float(f) => band_float(*f),
        RuleMetaValue::Bool(_) | RuleMetaValue::Text(_) => None,
    }
}

/// `threat_level` 0-10, multiplied by 10.
fn threat_level_value(value: &RuleMetaValue) -> Option<Severity> {
    match value {
        RuleMetaValue::Integer(i) if (0..=10).contains(i) => band_int(i.saturating_mul(10)),
        RuleMetaValue::Float(f) if f.is_finite() && (0.0..=10.0).contains(f) => band_float(f * 10.0),
        _ => None,
    }
}

/// `category` values that make a rule informational (table 4.3c).
const INFO_CATEGORIES: &[&str] = &[
    "info",
    "informational",
    "hunting",
    "capability",
    "capabilities",
    "packer",
    "compiler",
];

/// Tags that make a rule informational (table 4.3c), compared
/// case-insensitively.
const INFO_TAGS: &[&str] = &["PEiD", "packer", "PECheck"];

/// True when the `confidence` meta is low (table 4.3d): the word `low` or a
/// number below 50. Anything else does not cap.
fn confidence_is_low(value: &RuleMetaValue) -> bool {
    match value {
        RuleMetaValue::Text(t) => t.trim().eq_ignore_ascii_case("low"),
        RuleMetaValue::Integer(i) => *i < 50,
        RuleMetaValue::Float(f) => !f.is_nan() && *f < 50.0,
        RuleMetaValue::Bool(_) => false,
    }
}

// ---------------------------------------------------------------------------
// User overrides (`yara_levels` in config.json, design section 4.7).
// ---------------------------------------------------------------------------

/// Most rule entries read from `yara_levels.rules`.
pub const MAX_USER_RULE_ENTRIES: usize = 10_000;
/// Most source entries read from `yara_levels.sources`.
pub const MAX_USER_SOURCE_ENTRIES: usize = 256;
/// Longest YARA rule identifier accepted in a key.
const MAX_RULE_IDENT_LEN: usize = 128;
/// Longest part of a rejected key quoted in a warning.
const MAX_KEY_IN_WARNING: usize = 64;

/// Per-source user settings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct SourceLevels {
    /// Severity of the source's rules that carry no usable metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default: Option<Severity>,
    /// Cap on the severity the source's rules get from metadata or default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<Severity>,
}

/// The user's `yara_levels` from `config.json`, validated entry by entry.
///
/// Deserialising never fails: invalid entries are skipped with a `WARN`, the
/// same as [`YaraLevels::from_config_value`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct YaraLevels {
    /// `"<rule>"` or `"<source>:<rule>"` to severity.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub rules: BTreeMap<String, Severity>,
    /// Source name to its `default` and `max`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sources: BTreeMap<String, SourceLevels>,
}

impl<'de> Deserialize<'de> for YaraLevels {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        let (levels, warnings) = Self::from_config_value(&value);
        for warning in &warnings {
            tracing::warn!("{warning}");
        }
        Ok(levels)
    }
}

/// A key quoted for a warning: at most [`MAX_KEY_IN_WARNING`] characters,
/// control characters escaped.
/// The shipped source name that `name` matches only when case is ignored
/// (audit F-e): source names are case-sensitive, so such an entry configures
/// a different, usually non-existent source.
fn case_only_match(name: &str) -> Option<&'static str> {
    SOURCE_CAPS
        .iter()
        .map(|c| c.key)
        .chain(SOURCE_DEFAULTS.iter().map(|d| d.key))
        .chain([SOURCE_LOCAL, SOURCE_BUILTIN, SOURCE_MIXED])
        .find(|known| *known != name && known.eq_ignore_ascii_case(name))
}

fn quote_key(key: &str) -> String {
    let head: String = key.chars().take(MAX_KEY_IN_WARNING).collect();
    if head.len() < key.len() {
        format!("{head:?}...")
    } else {
        format!("{head:?}")
    }
}

/// `[A-Za-z_][A-Za-z0-9_]{0,127}`: a YARA rule identifier. No wildcards.
fn is_rule_ident(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    s.len() <= MAX_RULE_IDENT_LEN
        && (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// A rule key: `<rule>` or `<source>:<rule>`.
fn is_rule_key(key: &str) -> bool {
    match key.split_once(':') {
        Some((source, rule)) => is_valid_source_name(source) && is_rule_ident(rule),
        None => is_rule_ident(key),
    }
}

/// A user severity value: exactly one of the five words. There is no
/// `clean`, `off` or `disabled`.
fn user_severity(value: &Value) -> Option<Severity> {
    match value.as_str()? {
        "info" => Some(Severity::Info),
        "low" => Some(Severity::Low),
        "medium" => Some(Severity::Medium),
        "high" => Some(Severity::High),
        "critical" => Some(Severity::Critical),
        _ => None,
    }
}

impl YaraLevels {
    /// True when no override is set.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty() && self.sources.is_empty()
    }

    /// Validate the `yara_levels` value of `config.json` entry by entry.
    ///
    /// Invalid entries (unknown value, malformed key, unknown field) are
    /// skipped one by one, each with a warning naming the key; the rest
    /// apply. A value that is not an object is ignored with a warning. At
    /// most [`MAX_USER_RULE_ENTRIES`] rule entries and
    /// [`MAX_USER_SOURCE_ENTRIES`] source entries are read; the rest are
    /// skipped with one warning.
    pub fn from_config_value(value: &Value) -> (Self, Vec<String>) {
        let mut levels = Self::default();
        let mut warnings = Vec::new();
        let Some(top) = value.as_object() else {
            warnings.push("yara_levels: not an object; ignored".to_string());
            return (levels, warnings);
        };
        for (field, inner) in top {
            match field.as_str() {
                "rules" => levels.read_rules(inner, &mut warnings),
                "sources" => levels.read_sources(inner, &mut warnings),
                other => warnings.push(format!("yara_levels: unknown field {}; skipped", quote_key(other))),
            }
        }
        (levels, warnings)
    }

    fn read_rules(&mut self, value: &Value, warnings: &mut Vec<String>) {
        let Some(rules) = value.as_object() else {
            warnings.push("yara_levels.rules: not an object; ignored".to_string());
            return;
        };
        if rules.len() > MAX_USER_RULE_ENTRIES {
            warnings.push(format!(
                "yara_levels.rules: {} entries, only the first {MAX_USER_RULE_ENTRIES} are read",
                rules.len()
            ));
        }
        for (key, level) in rules.iter().take(MAX_USER_RULE_ENTRIES) {
            if !is_rule_key(key) {
                warnings.push(format!(
                    "yara_levels.rules: key {} is not a rule name or <source>:<rule>; skipped",
                    quote_key(key)
                ));
                continue;
            }
            let Some(severity) = user_severity(level) else {
                warnings.push(format!(
                    "yara_levels.rules.{}: value must be one of info, low, medium, high, critical; skipped",
                    quote_key(key)
                ));
                continue;
            };
            self.rules.insert(key.clone(), severity);
        }
    }

    fn read_sources(&mut self, value: &Value, warnings: &mut Vec<String>) {
        let Some(sources) = value.as_object() else {
            warnings.push("yara_levels.sources: not an object; ignored".to_string());
            return;
        };
        if sources.len() > MAX_USER_SOURCE_ENTRIES {
            warnings.push(format!(
                "yara_levels.sources: {} entries, only the first {MAX_USER_SOURCE_ENTRIES} are read",
                sources.len()
            ));
        }
        for (name, entry) in sources.iter().take(MAX_USER_SOURCE_ENTRIES) {
            if name == SOURCE_MIXED || name == SOURCE_UNATTRIBUTED {
                warnings.push(format!(
                    "yara_levels.sources.{}: {name} cannot be configured; use a rule override; skipped",
                    quote_key(name)
                ));
                continue;
            }
            if !is_valid_source_name(name) {
                warnings.push(format!(
                    "yara_levels.sources: key {} is not a source name; skipped",
                    quote_key(name)
                ));
                continue;
            }
            if let Some(known) = case_only_match(name) {
                warnings.push(format!(
                    "yara_levels.sources.{}: differs from source {known:?} only by case; source names are \
                     case-sensitive, so it does not apply to {known:?}",
                    quote_key(name)
                ));
            }
            let Some(fields) = entry.as_object() else {
                warnings.push(format!(
                    "yara_levels.sources.{}: not an object; skipped",
                    quote_key(name)
                ));
                continue;
            };
            let mut levels = SourceLevels::default();
            for (field, level) in fields {
                let slot = match field.as_str() {
                    "default" => &mut levels.default,
                    "max" => &mut levels.max,
                    other => {
                        warnings.push(format!(
                            "yara_levels.sources.{}: unknown field {} (only default and max); skipped",
                            quote_key(name),
                            quote_key(other)
                        ));
                        continue;
                    }
                };
                match user_severity(level) {
                    Some(severity) => *slot = Some(severity),
                    None => warnings.push(format!(
                        "yara_levels.sources.{}.{field}: value must be one of info, low, medium, high, critical; skipped",
                        quote_key(name)
                    )),
                }
            }
            if levels != SourceLevels::default() {
                self.sources.insert(name.clone(), levels);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Classification.
// ---------------------------------------------------------------------------

/// The severity of one matching rule and how it was decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Classification {
    /// The severity.
    pub severity: Severity,
    /// How it was decided.
    pub level_source: LevelSource,
    /// A cap (step 9) lowered it.
    pub capped: bool,
    /// The severity before a cap lowered it; set exactly when `capped`.
    pub uncapped_severity: Option<Severity>,
}

/// Shipped tables merged with the user's overrides, ready for lookups.
#[derive(Debug, Clone, Default)]
pub struct LevelPolicy {
    /// User rule overrides keyed by bare rule name.
    rules: HashMap<String, Severity>,
    /// User rule overrides keyed by source, then rule name.
    qualified_rules: HashMap<String, HashMap<String, Severity>>,
    /// User per-source settings.
    sources: HashMap<String, SourceLevels>,
}

/// Look `key` up in a shipped rule table: `"<source>:<rule>"`, then
/// `"<rule>"`.
fn shipped_rule(source: &str, rule: &str) -> Option<Severity> {
    let qualified = SHIPPED_RULE_OVERRIDES
        .iter()
        .find(|e| e.key.split_once(':').is_some_and(|(s, r)| s == source && r == rule));
    qualified
        .or_else(|| SHIPPED_RULE_OVERRIDES.iter().find(|e| e.key == rule))
        .map(|e| e.severity)
}

/// Look `"<source>/<stem>"` up in the shipped file table.
fn shipped_file(source: &str, stem: &str) -> Option<Severity> {
    SHIPPED_FILE_OVERRIDES
        .iter()
        .find(|e| e.key.split_once('/').is_some_and(|(s, f)| s == source && f == stem))
        .map(|e| e.severity)
}

/// The shipped cap of a source: its [`SOURCE_CAPS`] entry, else
/// [`FALLBACK_CAP`].
pub fn shipped_cap(source: &str) -> Option<Severity> {
    SOURCE_CAPS
        .iter()
        .find(|e| e.key == source)
        .map_or(FALLBACK_CAP, |e| e.max)
}

/// The shipped default of a source.
fn shipped_default(source: &str) -> Severity {
    SOURCE_DEFAULTS
        .iter()
        .find(|e| e.key == source)
        .map_or(FALLBACK_DEFAULT, |e| e.severity)
}

/// First value of an allow-listed meta key (keys are stored lower-cased).
fn meta<'a>(m: &'a YaraMatch, key: &str) -> Option<&'a RuleMetaValue> {
    m.meta.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

/// Steps 4-7: the severity a rule's own metadata and tags give it.
fn from_metadata(m: &YaraMatch) -> Option<(Severity, LevelSource)> {
    let severity_meta = meta(m, "severity");

    // Step 4: `severity` as a word; a string that parses as an integer is a
    // score (step 5).
    if let Some(RuleMetaValue::Text(text)) = severity_meta {
        let word = text.trim().to_ascii_lowercase();
        let found = word.parse::<i64>().map_or_else(|_| severity_word(&word), band_int);
        if let Some(severity) = found {
            return Some((severity, LevelSource::RuleSeverity));
        }
    }

    // Step 5: numeric `severity`, then `score`, then `threat_level`.
    if let Some(severity) = severity_meta.and_then(band_value) {
        return Some((severity, LevelSource::RuleSeverity));
    }
    if let Some(severity) = meta(m, "score").and_then(band_value) {
        return Some((severity, LevelSource::RuleScore));
    }
    if let Some(severity) = meta(m, "threat_level").and_then(threat_level_value) {
        return Some((severity, LevelSource::RuleThreatLevel));
    }

    // Step 6: informational category.
    if let Some(RuleMetaValue::Text(category)) = meta(m, "category") {
        let category = category.trim();
        if INFO_CATEGORIES.iter().any(|c| c.eq_ignore_ascii_case(category)) {
            return Some((Severity::Info, LevelSource::RuleCategory));
        }
    }

    // Step 7: informational tag.
    if m.tags
        .iter()
        .any(|t| INFO_TAGS.iter().any(|i| i.eq_ignore_ascii_case(t)))
    {
        return Some((Severity::Info, LevelSource::RuleTag));
    }

    if severity_meta.is_some() || meta(m, "score").is_some() || meta(m, "threat_level").is_some() {
        tracing::debug!(rule = %m.name, source = %m.source, "YARA rule level metadata not usable, falling through");
    }
    None
}

/// Whether a cap lowers anything: a cap at `critical` (for example a user
/// `max: critical` on an uncapped source) does not, so it is not counted as
/// a cap (audit F-e).
const fn lowers(max: Option<Severity>) -> bool {
    matches!(max, Some(m) if !matches!(m, Severity::Critical))
}

impl LevelPolicy {
    /// Merge the shipped tables with the user's overrides.
    pub fn new(user: &YaraLevels) -> Self {
        let mut policy = Self::default();
        for (key, severity) in &user.rules {
            match key.split_once(':') {
                Some((source, rule)) => {
                    policy
                        .qualified_rules
                        .entry(source.to_string())
                        .or_default()
                        .insert(rule.to_string(), *severity);
                }
                None => {
                    policy.rules.insert(key.clone(), *severity);
                }
            }
            tracing::debug!(key = %key, severity = %severity, "YARA level user override (rule)");
        }
        for (source, levels) in &user.sources {
            policy.sources.insert(source.clone(), *levels);
            tracing::debug!(source = %source, default = ?levels.default, max = ?levels.max, "YARA level user override (source)");
        }
        if !user.is_empty() {
            tracing::info!(
                rules = user.rules.len(),
                sources = user.sources.len(),
                "YARA level user overrides loaded from yara_levels"
            );
        }
        let caps = severity_caps(user);
        let capped = caps
            .iter()
            .filter(|c| c.source != OTHER_SOURCES && lowers(c.effective_max))
            .count();
        let other = caps
            .iter()
            .find(|c| c.source == OTHER_SOURCES)
            .and_then(|c| c.effective_max)
            .filter(|max| lowers(Some(*max)))
            .map_or_else(|| "none".to_string(), |s| s.to_string());
        tracing::info!("yara_levels: {capped} named sources capped; cap for other sources: {other}");
        for c in caps.iter().filter(|c| c.raised()) {
            if let (Some(shipped), Some(user_max)) = (c.shipped_max, c.user_max) {
                tracing::info!(
                    "yara_levels: source {} cap raised from {shipped} to {user_max} by config.json",
                    c.source
                );
            }
        }
        policy
    }

    fn user_rule(&self, source: &str, rule: &str) -> Option<Severity> {
        self.qualified_rules
            .get(source)
            .and_then(|rules| rules.get(rule))
            .or_else(|| self.rules.get(rule))
            .copied()
    }

    /// Classify one matching rule (design section 4.2).
    pub fn classify(&self, m: &YaraMatch) -> Classification {
        let stated = |severity, level_source| Classification {
            severity,
            level_source,
            capped: false,
            uncapped_severity: None,
        };
        // Steps 1-3: overrides, taken as stated.
        if let Some(severity) = self.user_rule(&m.source, &m.name) {
            return stated(severity, LevelSource::UserOverride);
        }
        if let Some(severity) = shipped_rule(&m.source, &m.name) {
            return stated(severity, LevelSource::ShippedOverride);
        }
        if let Some(severity) = shipped_file(&m.source, &m.file_stem) {
            return stated(severity, LevelSource::ShippedOverride);
        }

        let user_source = self.sources.get(&m.source);

        // Steps 4-8.
        let (mut severity, mut level_source) = from_metadata(m).unwrap_or_else(|| {
            user_source.and_then(|s| s.default).map_or_else(
                || (shipped_default(&m.source), LevelSource::SourceDefault),
                |d| (d, LevelSource::UserOverride),
            )
        });

        // Step 9: caps, the lowest of the confidence cap and the source cap.
        let uncapped = severity;
        if meta(m, "confidence").is_some_and(confidence_is_low) {
            severity = severity.min(Severity::Medium);
        }
        let shipped_max = shipped_cap(&m.source);
        if let Some(user_max) = user_source.and_then(|s| s.max) {
            // The user's max replaces the shipped cap, in both directions.
            if user_max < severity {
                severity = user_max;
                // A user cap that lowers the level is shown as a user override.
                level_source = LevelSource::UserOverride;
            } else if shipped_max.is_some_and(|max| max < severity) {
                // A lifted cap let it through: never silent.
                level_source = LevelSource::UserOverride;
            }
        } else if let Some(max) = shipped_max
            && max < severity
        {
            severity = max;
            level_source = LevelSource::ShippedOverride;
        }

        let capped = severity < uncapped;
        Classification {
            severity,
            level_source,
            capped,
            uncapped_severity: capped.then_some(uncapped),
        }
    }

    /// Classify one matching rule into a [`Detection`].
    pub fn detection(&self, m: &YaraMatch) -> Detection {
        let c = self.classify(m);
        let mut d = Detection::new(DetectionType::YaraRule, c.severity, c.level_source, m.name.clone());
        d.source = Some(m.source.clone());
        d.namespace = Some(m.namespace.clone());
        d.capped = c.capped;
        d.uncapped_severity = c.uncapped_severity;
        // Credit third-party authors only: the built-in rules are the
        // project's own (`author = "prx-sd"`).
        if m.source != SOURCE_BUILTIN {
            d.author.clone_from(&m.author);
        }
        d
    }
}

/// Source name standing for every source without its own row in
/// [`severity_caps`].
pub const OTHER_SOURCES: &str = "*";

/// The cap of one source, shipped and as configured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceCap {
    /// Source name; [`OTHER_SOURCES`] for every source without its own row.
    pub source: String,
    /// Shipped cap ([`shipped_cap`]).
    pub shipped_max: Option<Severity>,
    /// The user's `yara_levels.sources.<source>.max`.
    pub user_max: Option<Severity>,
    /// The cap that applies: the user's max when set, else the shipped one.
    pub effective_max: Option<Severity>,
    /// The user's `yara_levels.sources.<source>.default`.
    pub user_default: Option<Severity>,
}

impl SourceCap {
    fn new(source: &str, shipped_max: Option<Severity>, user: Option<&SourceLevels>) -> Self {
        let user_max = user.and_then(|u| u.max);
        Self {
            source: source.to_string(),
            shipped_max,
            user_max,
            effective_max: user_max.or(shipped_max),
            user_default: user.and_then(|u| u.default),
        }
    }

    /// The user's max lets rules exceed the shipped cap.
    pub fn raised(&self) -> bool {
        matches!((self.shipped_max, self.user_max), (Some(shipped), Some(user)) if user > shipped)
    }

    /// The user's max is below the shipped cap, or caps an uncapped source.
    pub fn lowered(&self) -> bool {
        match (self.shipped_max, self.user_max) {
            (Some(shipped), Some(user)) => user < shipped,
            (None, Some(user)) => user < Severity::Critical,
            (_, None) => false,
        }
    }

    /// The user's default is above the cap that applies, so it is capped.
    pub fn default_capped(&self) -> bool {
        matches!((self.user_default, self.effective_max), (Some(default), Some(max)) if default > max)
    }
}

/// The caps of every source in [`SOURCE_CAPS`], then of every source the user
/// configured that is not in it, then [`OTHER_SOURCES`].
pub fn severity_caps(user: &YaraLevels) -> Vec<SourceCap> {
    let mut caps: Vec<SourceCap> = SOURCE_CAPS
        .iter()
        .map(|e| SourceCap::new(e.key, e.max, user.sources.get(e.key)))
        .collect();
    caps.extend(
        user.sources
            .iter()
            .filter(|(name, _)| !SOURCE_CAPS.iter().any(|e| e.key == name.as_str()))
            .map(|(name, levels)| SourceCap::new(name, shipped_cap(name), Some(levels))),
    );
    caps.push(SourceCap::new(OTHER_SOURCES, FALLBACK_CAP, None));
    caps
}

/// Order of detections within YARA: severity (highest first), then source
/// (`builtin` first, then by name), then rule identifier.
pub fn detection_order(a: &Detection, b: &Detection) -> Ordering {
    match_order(
        (a.severity, a.source.as_deref(), &a.name),
        (b.severity, b.source.as_deref(), &b.name),
    )
}

/// [`detection_order`] on (severity, source, name).
fn match_order(a: (Severity, Option<&str>, &str), b: (Severity, Option<&str>, &str)) -> Ordering {
    let builtin_last = |s: Option<&str>| s != Some(SOURCE_BUILTIN);
    b.0.cmp(&a.0)
        .then_with(|| builtin_last(a.1).cmp(&builtin_last(b.1)))
        .then_with(|| a.1.cmp(&b.1))
        .then_with(|| a.2.cmp(b.2))
}

/// The YARA layer of one scan, classified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YaraOutcome {
    /// Highest verdict of the matches; `Clean` when every match is info.
    pub level: ThreatLevel,
    /// First non-info match in [`detection_order`].
    pub threat_name: Option<String>,
    /// `yara rule: <rule> (<severity>)` per match, in [`detection_order`],
    /// followed by `, author: <author>` for a rule outside the built-in set
    /// that names one ([`detail`]).
    pub details: Vec<String>,
    /// One detection per match, in [`detection_order`].
    pub detections: Vec<Detection>,
}

/// The detail line of one YARA detection.
///
/// `yara rule: <rule> (<severity>)`, then `, author: <author>` when the
/// detection carries one ([`LevelPolicy::detection`] sets it for rules from
/// outside the built-in set). Some upstream rule licences (Detection Rule
/// License 1.1) require a message based on a match to keep the rule's author.
pub fn detail(d: &Detection) -> String {
    let line = format!("yara rule: {} ({})", d.name, d.severity);
    match d.author.as_deref() {
        Some(author) => format!("{line}, author: {author}"),
        None => line,
    }
}

/// Cap the self-match `d` at medium when it is above medium, keeping the
/// severity before any cap in `uncapped_severity` (design 4.7). Returns
/// whether it was lowered.
pub fn cap_self_match(d: &mut Detection) -> bool {
    if d.severity <= Severity::Medium {
        return false;
    }
    d.uncapped_severity = d.uncapped_severity.or(Some(d.severity));
    d.severity = Severity::Medium;
    d.capped = true;
    d.self_match = true;
    true
}

/// Classify every match of one scan (design section 5).
pub fn classify_matches(policy: &LevelPolicy, matches: &[YaraMatch]) -> YaraOutcome {
    YaraOutcome::from_detections(matches.iter().map(|m| policy.detection(m)).collect())
}

impl YaraOutcome {
    /// The outcome of these detections: sorted in [`detection_order`], the
    /// level from the highest verdict, the name from the first non-info
    /// detection.
    pub fn from_detections(mut detections: Vec<Detection>) -> Self {
        detections.sort_by(detection_order);
        let level = detections
            .iter()
            .map(|d| d.severity.verdict())
            .max()
            .unwrap_or(ThreatLevel::Clean);
        let threat_name = detections
            .iter()
            .find(|d| d.severity > Severity::Info)
            .map(|d| d.name.clone());
        let details = detections.iter().map(detail).collect();
        Self {
            level,
            threat_name,
            details,
            detections,
        }
    }

    /// Cap at medium every detection above medium for which `is_self_match`
    /// holds (the self-match cap, P008 batch 2 design 4.7), keeping the
    /// severity before any cap in `uncapped_severity`, and classify again.
    /// Returns whether a detection was lowered.
    pub fn cap_self_matches(&mut self, is_self_match: impl Fn(&Detection) -> bool) -> bool {
        let mut lowered = false;
        let mut detections = std::mem::take(&mut self.detections);
        for d in &mut detections {
            if is_self_match(d) {
                lowered |= cap_self_match(d);
            }
        }
        *self = Self::from_detections(detections);
        lowered
    }
}

/// Fold the matches found in one process's memory into its level and name.
///
/// Info matches do not raise the level; the name is the first non-info match
/// in [`detection_order`]. Each item is (severity, source, name); hash
/// matches have no source.
pub fn fold_region_matches<'a, I>(matches: I) -> (ThreatLevel, Option<String>)
where
    I: IntoIterator<Item = (Severity, Option<&'a str>, &'a str)>,
{
    let mut best: Option<(Severity, Option<&str>, &str)> = None;
    for item in matches {
        if item.0 == Severity::Info {
            continue;
        }
        if best.is_none_or(|b| match_order(item, b) == Ordering::Less) {
            best = Some(item);
        }
    }
    best.map_or((ThreatLevel::Clean, None), |b| (b.0.verdict(), Some(b.2.to_string())))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use serde_json::json;

    fn m(source: &str, stem: &str, name: &str, meta: &[(&str, RuleMetaValue)]) -> YaraMatch {
        YaraMatch {
            name: name.to_string(),
            namespace: stem.to_string(),
            tags: Vec::new(),
            source: source.to_string(),
            file_stem: stem.to_string(),
            meta: meta.iter().map(|(k, v)| ((*k).to_string(), v.clone())).collect(),
            author: None,
            patterns: Vec::new(),
        }
    }

    fn text(s: &str) -> RuleMetaValue {
        RuleMetaValue::Text(s.to_string())
    }

    fn classify(policy: &LevelPolicy, m: &YaraMatch) -> (Severity, LevelSource) {
        let c = policy.classify(m);
        (c.severity, c.level_source)
    }

    fn sev_of(meta: &[(&str, RuleMetaValue)]) -> Option<(Severity, LevelSource)> {
        from_metadata(&m("local", "f", "R", meta))
    }

    fn user(value: &serde_json::Value) -> LevelPolicy {
        let (levels, warnings) = YaraLevels::from_config_value(value);
        assert_eq!(warnings.len(), 0, "{warnings:?}");
        LevelPolicy::new(&levels)
    }

    #[test]
    fn severity_strings_normalise() {
        let cases = [
            ("critical", Severity::Critical),
            ("crit", Severity::Critical),
            ("severe", Severity::Critical),
            ("very high", Severity::Critical),
            ("very_high", Severity::Critical),
            ("high", Severity::High),
            ("test", Severity::High),
            ("medium", Severity::Medium),
            ("med", Severity::Medium),
            ("moderate", Severity::Medium),
            ("low", Severity::Low),
            ("info", Severity::Info),
            ("informational", Severity::Info),
            ("information", Severity::Info),
            ("notice", Severity::Info),
            ("none", Severity::Info),
            ("  HIGH\t", Severity::High),
            ("Test", Severity::High),
            ("Info ", Severity::Info),
        ];
        for (word, expected) in cases {
            assert_eq!(
                sev_of(&[("severity", text(word))]),
                Some((expected, LevelSource::RuleSeverity)),
                "{word:?}"
            );
        }
        // Unknown word falls through (here to the source default).
        assert_eq!(sev_of(&[("severity", text("dangerous"))]), None);
        assert_eq!(sev_of(&[("severity", text(""))]), None);
        assert_eq!(
            sev_of(&[("severity", text("dangerous")), ("score", RuleMetaValue::Integer(85))]),
            Some((Severity::High, LevelSource::RuleScore))
        );
    }

    #[test]
    fn score_bands_map_to_severity() {
        let cases = [
            (0, Some(Severity::Info)),
            (39, Some(Severity::Info)),
            (40, Some(Severity::Low)),
            (59, Some(Severity::Low)),
            (60, Some(Severity::Medium)),
            (79, Some(Severity::Medium)),
            (80, Some(Severity::High)),
            (100, Some(Severity::High)),
            (-1, None),
            (101, None),
            (i64::MAX, None),
            (i64::MIN, None),
        ];
        for (score, expected) in cases {
            assert_eq!(
                sev_of(&[("score", RuleMetaValue::Integer(score))]).map(|s| s.0),
                expected,
                "{score}"
            );
        }
        assert_eq!(
            sev_of(&[("score", RuleMetaValue::Float(59.9))]),
            Some((Severity::Low, LevelSource::RuleScore))
        );
        for bad in [f64::NAN, f64::INFINITY, -0.5, 100.5] {
            assert_eq!(sev_of(&[("score", RuleMetaValue::Float(bad))]), None, "{bad}");
        }
        // Booleans and strings are not scores.
        assert_eq!(sev_of(&[("score", RuleMetaValue::Bool(true))]), None);
        assert_eq!(sev_of(&[("score", text("90"))]), None);
    }

    #[test]
    fn numeric_severity_is_a_score() {
        assert_eq!(
            sev_of(&[("severity", RuleMetaValue::Integer(100))]),
            Some((Severity::High, LevelSource::RuleSeverity))
        );
        assert_eq!(
            sev_of(&[("severity", RuleMetaValue::Integer(50))]),
            Some((Severity::Low, LevelSource::RuleSeverity))
        );
        assert_eq!(
            sev_of(&[("severity", text("100"))]),
            Some((Severity::High, LevelSource::RuleSeverity))
        );
        assert_eq!(
            sev_of(&[("severity", text(" 50 "))]),
            Some((Severity::Low, LevelSource::RuleSeverity))
        );
        assert_eq!(
            sev_of(&[("severity", RuleMetaValue::Float(75.0))]),
            Some((Severity::Medium, LevelSource::RuleSeverity))
        );
        // Out of range as a string or a number: not usable, the score decides.
        assert_eq!(
            sev_of(&[("severity", text("250")), ("score", RuleMetaValue::Integer(40))]),
            Some((Severity::Low, LevelSource::RuleScore))
        );
        assert_eq!(sev_of(&[("severity", RuleMetaValue::Integer(-3))]), None);
    }

    #[test]
    fn threat_level_scales_by_ten() {
        let tl = |v| sev_of(&[("threat_level", v)]);
        assert_eq!(
            tl(RuleMetaValue::Integer(10)),
            Some((Severity::High, LevelSource::RuleThreatLevel))
        );
        assert_eq!(tl(RuleMetaValue::Integer(5)).map(|s| s.0), Some(Severity::Low));
        assert_eq!(tl(RuleMetaValue::Integer(3)).map(|s| s.0), Some(Severity::Info));
        assert_eq!(tl(RuleMetaValue::Integer(7)).map(|s| s.0), Some(Severity::Medium));
        assert_eq!(tl(RuleMetaValue::Float(8.5)).map(|s| s.0), Some(Severity::High));
        assert_eq!(tl(RuleMetaValue::Integer(11)), None);
        assert_eq!(tl(RuleMetaValue::Integer(i64::MAX)), None);
        assert_eq!(tl(RuleMetaValue::Integer(-1)), None);
        assert_eq!(tl(RuleMetaValue::Float(f64::NAN)), None);
        // `score` comes before `threat_level`.
        assert_eq!(
            sev_of(&[
                ("threat_level", RuleMetaValue::Integer(10)),
                ("score", RuleMetaValue::Integer(40))
            ]),
            Some((Severity::Low, LevelSource::RuleScore))
        );
    }

    #[test]
    fn severity_meta_wins_over_score() {
        assert_eq!(
            sev_of(&[("score", RuleMetaValue::Integer(90)), ("severity", text("low"))]),
            Some((Severity::Low, LevelSource::RuleSeverity))
        );
        assert_eq!(
            sev_of(&[("score", RuleMetaValue::Integer(10)), ("severity", text("critical"))]),
            Some((Severity::Critical, LevelSource::RuleSeverity))
        );
    }

    #[test]
    fn category_info_and_info_tags_apply_only_without_level_meta() {
        assert_eq!(
            sev_of(&[("category", text("INFO"))]),
            Some((Severity::Info, LevelSource::RuleCategory))
        );
        assert_eq!(
            sev_of(&[("category", text(" hunting "))]),
            Some((Severity::Info, LevelSource::RuleCategory))
        );
        assert_eq!(sev_of(&[("category", text("MALWARE"))]), None);
        assert_eq!(
            sev_of(&[("category", text("info")), ("score", RuleMetaValue::Integer(85))]),
            Some((Severity::High, LevelSource::RuleScore))
        );
        assert_eq!(
            sev_of(&[("category", text("packer")), ("severity", text("high"))]),
            Some((Severity::High, LevelSource::RuleSeverity))
        );

        let mut tagged = m("yara-rules", "other", "R", &[]);
        tagged.tags = vec!["peid".into()];
        assert_eq!(from_metadata(&tagged), Some((Severity::Info, LevelSource::RuleTag)));
        tagged.tags = vec!["windows".into(), "PECheck".into()];
        assert_eq!(from_metadata(&tagged), Some((Severity::Info, LevelSource::RuleTag)));
        tagged.meta = vec![("severity".into(), text("medium"))];
        assert_eq!(
            from_metadata(&tagged),
            Some((Severity::Medium, LevelSource::RuleSeverity))
        );
        tagged.tags = vec!["windows".into()];
        tagged.meta.clear();
        assert_eq!(from_metadata(&tagged), None);
    }

    #[test]
    fn source_default_applies_only_without_usable_meta() {
        let p = LevelPolicy::default();
        let cases = [
            ("eset", Severity::High),
            ("gcti", Severity::High),
            ("reversinglabs", Severity::High),
            ("icewater", Severity::Info),
            ("builtin", Severity::Medium),
            ("elastic", Severity::Medium),
            ("signature-base", Severity::Medium),
            ("yara-rules", Severity::Medium),
            ("some-new-feed", Severity::Medium),
            ("local", Severity::Medium),
            ("mixed", Severity::Medium),
        ];
        for (source, expected) in cases {
            assert_eq!(
                classify(&p, &m(source, "f", "R", &[])),
                (expected, LevelSource::SourceDefault),
                "{source}"
            );
        }
        // Usable metadata wins over the default, both ways.
        assert_eq!(
            classify(&p, &m("eset", "f", "R", &[("severity", text("low"))])),
            (Severity::Low, LevelSource::RuleSeverity)
        );
        assert_eq!(
            classify(&p, &m("icewater", "f", "R", &[("score", RuleMetaValue::Integer(70))])),
            (Severity::Medium, LevelSource::RuleScore)
        );
        // Unusable metadata falls through to the default.
        assert_eq!(
            classify(&p, &m("eset", "f", "R", &[("severity", RuleMetaValue::Bool(true))])),
            (Severity::High, LevelSource::SourceDefault)
        );
    }

    #[test]
    fn shipped_file_override_sets_yara_rules_utilities_to_info() {
        let p = LevelPolicy::default();
        for stem in [
            "peid",
            "packer",
            "packer_compiler_signatures",
            "crypto_signatures",
            "capabilities",
            "antidebug_antivm",
            "suspicious_strings",
            "url",
            "urls",
            "ip",
            "domain",
            "base64",
            "magic",
            "image",
            "attachment",
            "virustotal",
            "MALW_Sqlite",
        ] {
            // Even a rule that claims a high score is info in these files.
            let rule = m(
                "yara-rules",
                stem,
                "Some_Rule",
                &[("score", RuleMetaValue::Integer(90))],
            );
            assert_eq!(
                classify(&p, &rule),
                (Severity::Info, LevelSource::ShippedOverride),
                "{stem}"
            );
        }
        // Only for that source.
        assert_eq!(
            classify(&p, &m("elastic", "domain", "R", &[])),
            (Severity::Medium, LevelSource::SourceDefault)
        );
        // Rule override.
        assert_eq!(
            classify(&p, &m("yara-rules", "android", "android_meterpreter", &[])),
            (Severity::Info, LevelSource::ShippedOverride)
        );
        assert_eq!(
            classify(&p, &m("elastic", "android", "android_meterpreter", &[])),
            (Severity::Medium, LevelSource::SourceDefault)
        );
        // Every shipped key is well formed.
        for e in SHIPPED_FILE_OVERRIDES {
            let (s, f) = e.key.split_once('/').expect("source/stem");
            assert!(is_valid_source_name(s) && !f.is_empty(), "{}", e.key);
        }
        for e in SHIPPED_RULE_OVERRIDES {
            assert!(is_rule_key(e.key), "{}", e.key);
        }
        for e in SOURCE_DEFAULTS {
            assert!(is_valid_source_name(e.key), "{}", e.key);
        }
    }

    #[test]
    fn user_rule_override_wins_over_everything_and_is_marked() {
        let p = user(&json!({
            "rules": {
                "EICAR_Test_File": "info",
                "builtin:EICAR_Test_File": "low",
                "android_meterpreter": "medium",
                "yara-rules:Domain_Rule": "high"
            }
        }));
        let eicar = |source| m(source, "eicar", "EICAR_Test_File", &[("severity", text("test"))]);
        // Qualified key before bare key.
        assert_eq!(
            classify(&p, &eicar("builtin")),
            (Severity::Low, LevelSource::UserOverride)
        );
        assert_eq!(
            classify(&p, &eicar("local")),
            (Severity::Info, LevelSource::UserOverride)
        );
        // Wins over shipped rule and file overrides.
        assert_eq!(
            classify(&p, &m("yara-rules", "android", "android_meterpreter", &[])),
            (Severity::Medium, LevelSource::UserOverride)
        );
        assert_eq!(
            classify(&p, &m("yara-rules", "domain", "Domain_Rule", &[])),
            (Severity::High, LevelSource::UserOverride)
        );
        // Not capped by a low confidence.
        let c = p.classify(&m(
            "yara-rules",
            "domain",
            "Domain_Rule",
            &[("confidence", text("low"))],
        ));
        assert_eq!((c.severity, c.capped), (Severity::High, false));
        // Exact names only.
        assert_eq!(
            classify(
                &p,
                &m(
                    "builtin",
                    "eicar",
                    "EICAR_Test_File_Anywhere",
                    &[("severity", text("test"))]
                )
            ),
            (Severity::High, LevelSource::RuleSeverity)
        );
    }

    #[test]
    fn user_source_max_caps_metadata_and_defaults_but_not_overrides() {
        let p = user(&json!({
            "rules": { "Pinned_Rule": "critical" },
            "sources": {
                "icewater": { "max": "medium", "default": "high" },
                "eset": { "max": "low" },
                "local": { "default": "high" }
            }
        }));
        // Metadata capped.
        let c = p.classify(&m("eset", "f", "R", &[("severity", text("critical"))]));
        assert_eq!(
            c,
            Classification {
                severity: Severity::Low,
                level_source: LevelSource::UserOverride,
                capped: true,
                uncapped_severity: Some(Severity::Critical),
            }
        );
        // Default capped (eset shipped default high).
        let c = p.classify(&m("eset", "f", "R", &[]));
        assert_eq!((c.severity, c.capped), (Severity::Low, true));
        // User default, then capped by the user max.
        let c = p.classify(&m("icewater", "f", "R", &[]));
        assert_eq!(
            c,
            Classification {
                severity: Severity::Medium,
                level_source: LevelSource::UserOverride,
                capped: true,
                uncapped_severity: Some(Severity::High),
            }
        );
        // User default alone (an uncapped source).
        assert_eq!(
            classify(&p, &m("local", "f", "R", &[])),
            (Severity::High, LevelSource::UserOverride)
        );
        // A user default does not override usable metadata.
        assert_eq!(
            classify(&p, &m("local", "f", "R", &[("severity", text("low"))])),
            (Severity::Low, LevelSource::RuleSeverity)
        );
        // Below the max: unchanged, not capped.
        let c = p.classify(&m("eset", "f", "R", &[("severity", text("info"))]));
        assert_eq!(
            c,
            Classification {
                severity: Severity::Info,
                level_source: LevelSource::RuleSeverity,
                capped: false,
                uncapped_severity: None,
            }
        );
        // User rule override is taken as stated.
        let c = p.classify(&m("eset", "f", "Pinned_Rule", &[]));
        assert_eq!(
            (c.severity, c.level_source, c.capped),
            (Severity::Critical, LevelSource::UserOverride, false)
        );
    }

    #[test]
    fn low_confidence_caps_at_medium() {
        let p = LevelPolicy::default();
        for conf in [
            text("low"),
            text(" LOW "),
            RuleMetaValue::Integer(30),
            RuleMetaValue::Float(49.9),
        ] {
            let c = p.classify(&m(
                "local",
                "f",
                "R",
                &[("severity", text("critical")), ("confidence", conf.clone())],
            ));
            assert_eq!(
                c,
                Classification {
                    severity: Severity::Medium,
                    level_source: LevelSource::RuleSeverity,
                    capped: true,
                    uncapped_severity: Some(Severity::Critical),
                },
                "{conf:?}"
            );
        }
        for conf in [
            text("medium"),
            text("high"),
            text("Prod"),
            RuleMetaValue::Integer(50),
            RuleMetaValue::Integer(100),
            RuleMetaValue::Bool(false),
            RuleMetaValue::Float(f64::NAN),
        ] {
            let c = p.classify(&m(
                "local",
                "f",
                "R",
                &[("severity", text("critical")), ("confidence", conf.clone())],
            ));
            assert_eq!((c.severity, c.capped), (Severity::Critical, false), "{conf:?}");
        }
        // Caps the source default too (eset high -> medium).
        let c = p.classify(&m("eset", "f", "R", &[("confidence", text("low"))]));
        assert_eq!(
            (c.severity, c.level_source, c.capped),
            (Severity::Medium, LevelSource::SourceDefault, true)
        );
        // Medium or lower: nothing to cap.
        let c = p.classify(&m(
            "local",
            "f",
            "R",
            &[("severity", text("low")), ("confidence", text("low"))],
        ));
        assert_eq!((c.severity, c.capped), (Severity::Low, false));
    }

    #[test]
    fn invalid_user_entries_are_skipped_with_warnings() {
        let (levels, warnings) = YaraLevels::from_config_value(&json!({
            "rules": {
                "Good_Rule": "low",
                "src:Qualified": "info",
                "Bad_Value": "off",
                "Clean_Value": "clean",
                "Case_Value": "Info",
                "Number_Value": 3,
                "Wild*": "info",
                "Regex.+": "info",
                "bad source!:Rule": "info",
                "src:": "info",
                "": "info",
                "1Starts_With_Digit": "info"
            },
            "sources": {
                "icewater": { "max": "medium", "min": "high" },
                "eset": { "default": "disabled" },
                "bad name!": { "max": "low" },
                "elastic": "low",
                "gcti": { "default": "low", "max": "info" }
            },
            "extra": true
        }));
        assert_eq!(levels.rules.len(), 2);
        assert_eq!(levels.rules.get("Good_Rule"), Some(&Severity::Low));
        assert_eq!(levels.rules.get("src:Qualified"), Some(&Severity::Info));
        assert_eq!(
            levels.sources.get("icewater"),
            Some(&SourceLevels {
                default: None,
                max: Some(Severity::Medium)
            })
        );
        assert_eq!(
            levels.sources.get("gcti"),
            Some(&SourceLevels {
                default: Some(Severity::Low),
                max: Some(Severity::Info)
            })
        );
        assert!(!levels.sources.contains_key("eset"));
        assert!(!levels.sources.contains_key("elastic"));
        // 10 bad rules + min + disabled + bad name + non-object + extra.
        assert_eq!(warnings.len(), 15, "{warnings:#?}");
        assert!(warnings.iter().any(|w| w.contains("\"Wild*\"")));
        assert!(warnings.iter().any(|w| w.contains("\"min\"")));
        assert!(warnings.iter().any(|w| w.contains("\"extra\"")));

        // Not an object.
        for bad in [json!("info"), json!(null), json!([1, 2]), json!(5)] {
            let (levels, warnings) = YaraLevels::from_config_value(&bad);
            assert!(levels.is_empty());
            assert_eq!(warnings.len(), 1, "{bad}");
        }
        let (_, warnings) = YaraLevels::from_config_value(&json!({ "rules": [], "sources": 1 }));
        assert_eq!(warnings.len(), 2);

        // Entry cap: one warning for the rest.
        let many: serde_json::Map<String, Value> = (0..MAX_USER_RULE_ENTRIES + 5)
            .map(|i| (format!("Rule_{i:06}"), json!("info")))
            .collect();
        let (levels, warnings) = YaraLevels::from_config_value(&json!({ "rules": many }));
        assert_eq!(levels.rules.len(), MAX_USER_RULE_ENTRIES);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        let sources: serde_json::Map<String, Value> = (0..=MAX_USER_SOURCE_ENTRIES)
            .map(|i| (format!("s{i:04}"), json!({ "max": "low" })))
            .collect();
        let (levels, warnings) = YaraLevels::from_config_value(&json!({ "sources": sources }));
        assert_eq!(levels.sources.len(), MAX_USER_SOURCE_ENTRIES);
        assert_eq!(warnings.len(), 1);

        // Long and control-character keys are cut and escaped in warnings.
        let long_key = format!("{}\u{1b}[31m", "k".repeat(5000));
        let (_, warnings) = YaraLevels::from_config_value(&json!({ "rules": { long_key: "info" } }));
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].len() < 300, "{}", warnings[0]);
        assert!(!warnings[0].contains('\u{1b}'));
    }

    #[test]
    fn yara_levels_serde_round_trip_and_lenient_deserialise() {
        let (levels, _) = YaraLevels::from_config_value(&json!({
            "rules": { "R": "high" },
            "sources": { "icewater": { "max": "medium" } }
        }));
        let v = serde_json::to_value(&levels).expect("serialise");
        assert_eq!(
            v,
            json!({ "rules": { "R": "high" }, "sources": { "icewater": { "max": "medium" } } })
        );
        let back: YaraLevels = serde_json::from_value(v).expect("deserialise");
        assert_eq!(back, levels);
        // Invalid entries never fail deserialisation.
        let lenient: YaraLevels =
            serde_json::from_value(json!({ "rules": { "R": "off", "S": "low" }, "bogus": 1 })).expect("lenient");
        assert_eq!(lenient.rules.len(), 1);
        let not_object: YaraLevels = serde_json::from_value(json!("off")).expect("lenient");
        assert!(not_object.is_empty());
        assert_eq!(
            serde_json::to_value(YaraLevels::default()).expect("serialise"),
            json!({})
        );
    }

    #[test]
    fn third_party_authors_are_kept_in_the_detection_and_its_detail() {
        let p = LevelPolicy::default();
        let credited = |source: &str, name: &str| YaraMatch {
            author: Some("Jane Doe".into()),
            ..m(source, "f", name, &[("severity", text("high"))])
        };
        let out = classify_matches(
            &p,
            &[
                credited("signature-base", "SB"),
                credited("builtin", "BI"),
                m("elastic", "f", "EL", &[("severity", text("low"))]),
            ],
        );
        assert_eq!(
            out.details,
            [
                "yara rule: BI (high)",
                // signature-base is capped at medium.
                "yara rule: SB (medium), author: Jane Doe",
                "yara rule: EL (low)"
            ]
        );
        // The structured detection carries it for third-party rules only;
        // absent, not null, otherwise.
        let json = serde_json::to_value(&out.detections).expect("serialise");
        assert!(json[0].get("author").is_none(), "built-in rules are not credited");
        assert_eq!(json[1]["author"], "Jane Doe");
        assert!(json[2].get("author").is_none(), "no author meta");
    }

    #[test]
    fn matches_are_ordered_and_info_contributes_nothing() {
        let p = LevelPolicy::default();
        let matches = [
            m("zeta", "f", "Z_low", &[("severity", text("low"))]),
            m("builtin", "f", "B_info", &[("severity", text("info"))]),
            m("alpha", "f", "A_med", &[("severity", text("medium"))]),
            m("builtin", "f", "B_med", &[("severity", text("medium"))]),
        ];
        let out = classify_matches(&p, &matches);
        assert_eq!(out.level, ThreatLevel::Suspicious);
        assert_eq!(out.threat_name.as_deref(), Some("B_med"));
        assert_eq!(
            out.details,
            [
                "yara rule: B_med (medium)",
                "yara rule: A_med (medium)",
                "yara rule: Z_low (low)",
                "yara rule: B_info (info)"
            ]
        );
        assert_eq!(out.detections.len(), 4);

        let only_info = classify_matches(&p, &matches[1..2]);
        assert_eq!(only_info.level, ThreatLevel::Clean);
        assert_eq!(only_info.threat_name, None);
        assert_eq!(only_info.detections.len(), 1);

        let none = classify_matches(&p, &[]);
        assert_eq!(none.level, ThreatLevel::Clean);
        assert_eq!(none.details.len(), 0);
    }

    #[test]
    fn fold_region_matches_ignores_info() {
        assert_eq!(fold_region_matches([]), (ThreatLevel::Clean, None));
        assert_eq!(
            fold_region_matches([(Severity::Info, Some("builtin"), "Packer")]),
            (ThreatLevel::Clean, None)
        );
        assert_eq!(
            fold_region_matches([
                (Severity::Info, Some("builtin"), "Packer"),
                (Severity::Low, Some("zeta"), "Pua"),
                (Severity::Medium, Some("alpha"), "Generic"),
            ]),
            (ThreatLevel::Suspicious, Some("Generic".to_string()))
        );
        assert_eq!(
            fold_region_matches([
                (Severity::Medium, Some("alpha"), "Generic"),
                (Severity::High, None, "Hash.Sig"),
                (Severity::Critical, Some("builtin"), "Family"),
            ]),
            (ThreatLevel::Malicious, Some("Family".to_string()))
        );
    }
    // -----------------------------------------------------------------------
    // Shipped caps (design section 12, batch 1s-1b).
    // -----------------------------------------------------------------------

    /// Rule metadata and the severity and level source it states.
    type MetaCase = (Vec<(&'static str, RuleMetaValue)>, Severity, LevelSource);

    /// The rule metadata forms that would reach Malicious on their own.
    fn acting_meta() -> Vec<MetaCase> {
        vec![
            (
                vec![("severity", text("critical"))],
                Severity::Critical,
                LevelSource::RuleSeverity,
            ),
            (
                vec![("severity", text("test"))],
                Severity::High,
                LevelSource::RuleSeverity,
            ),
            (
                vec![("score", RuleMetaValue::Integer(100))],
                Severity::High,
                LevelSource::RuleScore,
            ),
            (
                vec![("severity", RuleMetaValue::Integer(90))],
                Severity::High,
                LevelSource::RuleSeverity,
            ),
            (
                vec![("threat_level", RuleMetaValue::Integer(10))],
                Severity::High,
                LevelSource::RuleThreatLevel,
            ),
        ]
    }

    fn shipped_capped(severity: Severity, uncapped: Severity) -> Classification {
        Classification {
            severity,
            level_source: LevelSource::ShippedOverride,
            capped: true,
            uncapped_severity: Some(uncapped),
        }
    }

    #[test]
    fn shipped_cap_limits_low_trust_sources_to_medium() {
        let p = LevelPolicy::default();
        for source in ["yara-rules", "icewater", "signature-base"] {
            for (meta, stated, _) in acting_meta() {
                let c = p.classify(&m(source, "f", "R", &meta));
                assert_eq!(c, shipped_capped(Severity::Medium, stated), "{source} {meta:?}");
                assert_eq!(c.severity.verdict(), ThreatLevel::Suspicious);
            }
        }
        // The detection carries the same fields.
        let d = p.detection(&m("yara-rules", "f", "R", &[("severity", text("critical"))]));
        assert_eq!(
            (d.severity, d.level_source, d.capped, d.uncapped_severity),
            (
                Severity::Medium,
                LevelSource::ShippedOverride,
                true,
                Some(Severity::Critical)
            )
        );
        // Medium and below are not touched.
        for (word, severity) in [
            ("medium", Severity::Medium),
            ("low", Severity::Low),
            ("info", Severity::Info),
        ] {
            let c = p.classify(&m("yara-rules", "f", "R", &[("severity", text(word))]));
            assert_eq!(
                c,
                Classification {
                    severity,
                    level_source: LevelSource::RuleSeverity,
                    capped: false,
                    uncapped_severity: None,
                },
                "{word}"
            );
        }
        // A capped match never makes the YARA verdict Malicious.
        let out = classify_matches(
            &p,
            &[
                m("yara-rules", "f", "A", &[("severity", text("critical"))]),
                m("signature-base", "g", "B", &[("score", RuleMetaValue::Integer(100))]),
            ],
        );
        assert_eq!(out.level, ThreatLevel::Suspicious);
        assert_eq!(out.details, ["yara rule: B (medium)", "yara rule: A (medium)"]);
    }

    #[test]
    fn shipped_cap_applies_to_unknown_source_and_mixed() {
        let p = LevelPolicy::default();
        for source in ["inquest", "my-rules", SOURCE_MIXED, SOURCE_UNATTRIBUTED] {
            for (meta, stated, _) in acting_meta() {
                assert_eq!(
                    p.classify(&m(source, "f", "R", &meta)),
                    shipped_capped(Severity::Medium, stated),
                    "{source} {meta:?}"
                );
            }
        }
        assert_eq!(shipped_cap("inquest"), Some(Severity::Medium));
        assert_eq!(shipped_cap(SOURCE_MIXED), Some(Severity::Medium));
        assert_eq!(shipped_cap(SOURCE_UNATTRIBUTED), Some(Severity::Medium));
        // A source default above the cap (as a user sets it) is capped too;
        // `mixed` cannot be configured, so it is shown for an unknown source.
        let p = user(&json!({ "sources": { "inquest": { "default": "critical" } } }));
        assert_eq!(
            p.classify(&m("inquest", "f", "R", &[])),
            Classification {
                severity: Severity::Medium,
                level_source: LevelSource::ShippedOverride,
                capped: true,
                uncapped_severity: Some(Severity::Critical),
            }
        );
    }

    #[test]
    fn shipped_cap_does_not_apply_to_builtin_vendor_elastic_and_local() {
        let p = LevelPolicy::default();
        for source in [SOURCE_BUILTIN, "eset", "gcti", "reversinglabs", "elastic", SOURCE_LOCAL] {
            assert_eq!(shipped_cap(source), None, "{source}");
            for (meta, stated, level_source) in acting_meta() {
                assert_eq!(
                    p.classify(&m(source, "f", "R", &meta)),
                    Classification {
                        severity: stated,
                        level_source,
                        capped: false,
                        uncapped_severity: None,
                    },
                    "{source} {meta:?}"
                );
            }
        }
        // Vendor defaults stay high (Malicious).
        assert_eq!(
            classify(&p, &m("eset", "f", "R", &[])),
            (Severity::High, LevelSource::SourceDefault)
        );
        // The O5 entries: downloaded, non-embedded built-in files are held
        // at medium by a shipped file override, not by a cap.
        for stem in ["macos_malware", "worm"] {
            let c = p.classify(&m(SOURCE_BUILTIN, stem, "R", &[("severity", text("critical"))]));
            assert_eq!(
                c,
                Classification {
                    severity: Severity::Medium,
                    level_source: LevelSource::ShippedOverride,
                    capped: false,
                    uncapped_severity: None,
                },
                "{stem}"
            );
        }
        // Other built-in files are not affected.
        assert_eq!(
            classify(
                &p,
                &m(
                    SOURCE_BUILTIN,
                    "eicar",
                    "EICAR_Test_File",
                    &[("severity", text("test"))]
                )
            ),
            (Severity::High, LevelSource::RuleSeverity)
        );
        // Every cap row names a valid source, once.
        for (i, e) in SOURCE_CAPS.iter().enumerate() {
            assert!(is_valid_source_name(e.key) || e.key == SOURCE_UNATTRIBUTED, "{}", e.key);
            assert!(!SOURCE_CAPS[..i].iter().any(|o| o.key == e.key), "{}", e.key);
        }
    }

    #[test]
    fn user_source_max_lifts_shipped_cap_and_is_marked_user_override() {
        let p = user(&json!({
            "sources": {
                "yara-rules": { "max": "critical" },
                "signature-base": { "max": "high" },
                "inquest": { "max": "critical" }
            }
        }));
        for (meta, stated, _) in acting_meta() {
            assert_eq!(
                p.classify(&m("yara-rules", "f", "R", &meta)),
                Classification {
                    severity: stated,
                    level_source: LevelSource::UserOverride,
                    capped: false,
                    uncapped_severity: None,
                },
                "{meta:?}"
            );
        }
        // Lifted only up to the user's max.
        assert_eq!(
            p.classify(&m("signature-base", "f", "R", &[("severity", text("critical"))])),
            Classification {
                severity: Severity::High,
                level_source: LevelSource::UserOverride,
                capped: true,
                uncapped_severity: Some(Severity::Critical),
            }
        );
        // An unknown source lifted.
        assert_eq!(
            classify(&p, &m("inquest", "f", "R", &[("severity", text("high"))])),
            (Severity::High, LevelSource::UserOverride)
        );
        // Not above the shipped cap: the rule's own level source stays.
        assert_eq!(
            p.classify(&m("yara-rules", "f", "R", &[("severity", text("medium"))])),
            Classification {
                severity: Severity::Medium,
                level_source: LevelSource::RuleSeverity,
                capped: false,
                uncapped_severity: None,
            }
        );
        // Other capped sources stay capped.
        assert_eq!(
            p.classify(&m("icewater", "f", "R", &[("severity", text("critical"))])),
            shipped_capped(Severity::Medium, Severity::Critical)
        );
    }

    #[test]
    fn user_source_max_can_lower_below_shipped_cap() {
        let p = user(&json!({ "sources": { "yara-rules": { "max": "low" }, "elastic": { "max": "medium" } } }));
        assert_eq!(
            p.classify(&m("yara-rules", "f", "R", &[("severity", text("critical"))])),
            Classification {
                severity: Severity::Low,
                level_source: LevelSource::UserOverride,
                capped: true,
                uncapped_severity: Some(Severity::Critical),
            }
        );
        assert_eq!(
            p.classify(&m("yara-rules", "f", "R", &[("severity", text("medium"))])),
            Classification {
                severity: Severity::Low,
                level_source: LevelSource::UserOverride,
                capped: true,
                uncapped_severity: Some(Severity::Medium),
            }
        );
        // An uncapped source capped by the user.
        assert_eq!(
            p.classify(&m("elastic", "f", "R", &[("severity", RuleMetaValue::Integer(100))])),
            Classification {
                severity: Severity::Medium,
                level_source: LevelSource::UserOverride,
                capped: true,
                uncapped_severity: Some(Severity::High),
            }
        );
    }

    #[test]
    fn user_default_above_shipped_cap_is_still_capped() {
        let p = user(&json!({
            "sources": {
                "icewater": { "default": "high" },
                "yara-rules": { "default": "critical" }
            }
        }));
        assert_eq!(
            p.classify(&m("icewater", "f", "R", &[])),
            shipped_capped(Severity::Medium, Severity::High)
        );
        assert_eq!(
            p.classify(&m("yara-rules", "f", "R", &[])),
            shipped_capped(Severity::Medium, Severity::Critical)
        );
        // With max raised too, the default applies.
        let p = user(&json!({ "sources": { "icewater": { "default": "high", "max": "high" } } }));
        assert_eq!(
            p.classify(&m("icewater", "f", "R", &[])),
            Classification {
                severity: Severity::High,
                level_source: LevelSource::UserOverride,
                capped: false,
                uncapped_severity: None,
            }
        );
    }

    #[test]
    fn user_rule_override_is_not_capped_by_shipped_cap() {
        let p = user(&json!({
            "rules": {
                "yara-rules:Lifted_Rule": "critical",
                "Bare_Rule": "high"
            }
        }));
        for (source, rule, severity) in [
            ("yara-rules", "Lifted_Rule", Severity::Critical),
            ("yara-rules", "Bare_Rule", Severity::High),
            (SOURCE_MIXED, "Bare_Rule", Severity::High),
            ("inquest", "Bare_Rule", Severity::High),
        ] {
            assert_eq!(
                p.classify(&m(source, "f", rule, &[("confidence", text("low"))])),
                Classification {
                    severity,
                    level_source: LevelSource::UserOverride,
                    capped: false,
                    uncapped_severity: None,
                },
                "{source}:{rule}"
            );
        }
        // The qualified key applies to its source only.
        assert_eq!(
            p.classify(&m("icewater", "f", "Lifted_Rule", &[("severity", text("critical"))])),
            shipped_capped(Severity::Medium, Severity::Critical)
        );
        // A user override also lifts an O5 file override.
        let p = user(&json!({ "rules": { "builtin:macOS_Keychain_Theft": "critical" } }));
        assert_eq!(
            classify(
                &p,
                &m(
                    SOURCE_BUILTIN,
                    "macos_malware",
                    "macOS_Keychain_Theft",
                    &[("severity", text("critical"))]
                )
            ),
            (Severity::Critical, LevelSource::UserOverride)
        );
    }

    #[test]
    fn mixed_is_not_a_configurable_source() {
        let (levels, warnings) = YaraLevels::from_config_value(&json!({
            "sources": {
                "mixed": { "max": "critical", "default": "high" },
                "yara-rules": { "max": "high" }
            }
        }));
        assert!(!levels.sources.contains_key("mixed"));
        assert!(levels.sources.contains_key("yara-rules"));
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("\"mixed\"") && warnings[0].contains("use a rule override"),
            "{}",
            warnings[0]
        );
        // So a mixed namespace stays capped whatever the config says.
        let p = LevelPolicy::new(&levels);
        assert_eq!(
            p.classify(&m(SOURCE_MIXED, "f", "R", &[("severity", text("critical"))])),
            shipped_capped(Severity::Medium, Severity::Critical)
        );
        // Even when the entry is built by hand, bypassing validation.
        let mut forced = YaraLevels::default();
        forced.sources.insert(
            SOURCE_MIXED.to_string(),
            SourceLevels {
                default: None,
                max: Some(Severity::Critical),
            },
        );
        let (from_serde, warnings) = YaraLevels::from_config_value(&serde_json::to_value(&forced).expect("serialise"));
        assert!(from_serde.sources.is_empty());
        assert_eq!(warnings.len(), 1);
    }

    #[test]
    fn unattributed_is_capped_and_not_configurable() {
        let (levels, warnings) = YaraLevels::from_config_value(&json!({
            "sources": { "(unattributed)": { "max": "critical", "default": "high" } },
            "rules": { "(unattributed):R": "critical", "Bare_Rule": "high" }
        }));
        assert!(levels.sources.is_empty());
        assert_eq!(levels.rules.len(), 1, "{:?}", levels.rules);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("\"(unattributed)\"") && w.contains("use a rule override")),
            "{warnings:?}"
        );
        let p = LevelPolicy::new(&levels);
        // Capped like any unknown source.
        assert_eq!(
            p.classify(&m(SOURCE_UNATTRIBUTED, "f", "R", &[("severity", text("critical"))])),
            shipped_capped(Severity::Medium, Severity::Critical)
        );
        // A bare rule key is the way to raise one of its rules.
        assert_eq!(
            classify(&p, &m(SOURCE_UNATTRIBUTED, "f", "Bare_Rule", &[])),
            (Severity::High, LevelSource::UserOverride)
        );
    }

    #[test]
    fn confidence_and_source_caps_take_the_lower() {
        // Both at medium: medium; the confidence cap came first, so the
        // rule's own level source stays.
        let p = LevelPolicy::default();
        assert_eq!(
            p.classify(&m(
                "yara-rules",
                "f",
                "R",
                &[("severity", text("critical")), ("confidence", text("low"))]
            )),
            Classification {
                severity: Severity::Medium,
                level_source: LevelSource::RuleSeverity,
                capped: true,
                uncapped_severity: Some(Severity::Critical),
            }
        );
        // A lifted source cap does not lift the confidence cap.
        let p = user(&json!({ "sources": { "yara-rules": { "max": "critical" }, "eset": { "max": "low" } } }));
        assert_eq!(
            p.classify(&m(
                "yara-rules",
                "f",
                "R",
                &[
                    ("severity", text("critical")),
                    ("confidence", RuleMetaValue::Integer(10))
                ]
            )),
            Classification {
                severity: Severity::Medium,
                level_source: LevelSource::RuleSeverity,
                capped: true,
                uncapped_severity: Some(Severity::Critical),
            }
        );
        // A source cap below the confidence cap wins.
        assert_eq!(
            p.classify(&m("eset", "f", "R", &[("confidence", text("low"))])),
            Classification {
                severity: Severity::Low,
                level_source: LevelSource::UserOverride,
                capped: true,
                uncapped_severity: Some(Severity::High),
            }
        );
    }

    #[test]
    fn severity_caps_report_shipped_user_and_effective_caps() {
        let (levels, _) = YaraLevels::from_config_value(&json!({
            "sources": {
                "yara-rules": { "max": "critical" },
                "eset": { "max": "low" },
                "icewater": { "default": "high" },
                "inquest": { "max": "high" },
                "my-rules": { "default": "low" }
            }
        }));
        let caps = severity_caps(&levels);
        let get = |name: &str| caps.iter().find(|c| c.source == name).cloned().expect(name);
        let yr = get("yara-rules");
        assert_eq!(
            (yr.shipped_max, yr.user_max, yr.effective_max),
            (
                Some(Severity::Medium),
                Some(Severity::Critical),
                Some(Severity::Critical)
            )
        );
        assert!(yr.raised() && !yr.lowered() && !yr.default_capped());
        let eset = get("eset");
        assert_eq!(eset.effective_max, Some(Severity::Low));
        assert!(eset.lowered() && !eset.raised());
        let ice = get("icewater");
        assert!(ice.default_capped() && !ice.raised() && !ice.lowered());
        let inquest = get("inquest");
        assert_eq!(inquest.shipped_max, Some(Severity::Medium));
        assert!(inquest.raised());
        let mine = get("my-rules");
        assert!(!mine.raised() && !mine.lowered() && !mine.default_capped());
        let other = caps.last().expect("other row");
        assert_eq!(
            (other.source.as_str(), other.effective_max),
            (OTHER_SOURCES, Some(Severity::Medium))
        );
        // Without a config: the shipped table as it is.
        let plain = severity_caps(&YaraLevels::default());
        assert_eq!(plain.len(), SOURCE_CAPS.len() + 1);
        assert!(
            plain
                .iter()
                .all(|c| c.effective_max == c.shipped_max && !c.raised() && !c.lowered())
        );
        let capped: Vec<&str> = plain
            .iter()
            .filter(|c| c.shipped_max.is_some())
            .map(|c| c.source.as_str())
            .collect();
        assert_eq!(
            capped,
            [
                "yara-rules",
                "icewater",
                "signature-base",
                "mixed",
                "(unattributed)",
                "*"
            ]
        );
    }

    #[test]
    fn case_only_source_name_is_warned_and_does_not_apply() {
        let (levels, warnings) = YaraLevels::from_config_value(&json!({
            "sources": { "Mixed": { "max": "critical" }, "ESET": { "default": "low" }, "eset": { "max": "high" } }
        }));
        let case: Vec<&String> = warnings.iter().filter(|w| w.contains("only by case")).collect();
        assert_eq!(case.len(), 2, "{warnings:?}");
        assert!(
            case.iter().any(|w| w.contains("\"Mixed\"") && w.contains("\"mixed\"")),
            "{case:?}"
        );
        assert!(
            case.iter().any(|w| w.contains("\"ESET\"") && w.contains("\"eset\"")),
            "{case:?}"
        );
        // The entries are kept under their own (other) name: `mixed` stays capped.
        assert!(levels.sources.contains_key("Mixed"));
        let caps = severity_caps(&levels);
        let mixed = caps.iter().find(|c| c.source == SOURCE_MIXED).unwrap();
        assert_eq!(mixed.effective_max, Some(Severity::Medium));
    }

    #[test]
    fn cap_at_critical_is_not_counted_as_a_cap() {
        assert!(lowers(Some(Severity::Medium)));
        assert!(lowers(Some(Severity::High)));
        assert!(!lowers(Some(Severity::Critical)));
        assert!(!lowers(None));
    }
}
