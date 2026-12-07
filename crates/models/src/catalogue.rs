//! Rule catalogue loader (design P011 MF0 5.1, `prx-model-rules/1`).
//!
//! The catalogue is data compiled into the binary (`catalogue/rules.toml`).
//! Loading validates every entry and the invariants of design 5.1 and
//! refuses the whole file on the first violation, so a broken catalogue never
//! half-loads. Severity, `act_alone` and the level source are read from here
//! by the adapters and the host, never from a finding.

use std::collections::{BTreeMap, BTreeSet};

use crate::finding::is_rule_id;

/// The compiled catalogue text.
pub const COMPILED_RULES: &str = include_str!("../catalogue/rules.toml");

/// Schema tag of a catalogue file.
pub const SCHEMA: &str = "prx-model-rules/1";

/// Engine ids of P011 (E0 amendment R-5, design 6.1).
pub const ENGINE_IDS: [&str; 14] = [
    "model-container",
    "model-unpack",
    "model-pickle",
    "model-gguf",
    "model-carve",
    "model-safetensors",
    "model-keras-tf",
    "model-onnx",
    "model-template",
    "model-repo",
    "model-fingerprint",
    "model-provenance",
    "model-stats",
    "model-zk",
];

/// Rule id engine segment(s) of each engine (`PM-<ENG>-NNN`): a rule's id
/// names the engine that owns it, so a set or a worker cannot file one
/// engine's rule under another (audit F-6 (b)). Extractors own no rules.
const ENGINE_ID_SEGMENTS: [(&str, &[&str]); 14] = [
    ("model-container", &["CTR"]),
    ("model-unpack", &[]),
    ("model-pickle", &["PKL", "NPY"]),
    ("model-gguf", &["GGUF"]),
    ("model-carve", &[]),
    ("model-safetensors", &["ST"]),
    ("model-keras-tf", &["KTF"]),
    ("model-onnx", &["ONNX"]),
    ("model-template", &["TPL", "TOK"]),
    ("model-repo", &["REPO"]),
    ("model-fingerprint", &["FP"]),
    ("model-provenance", &["PROV"]),
    ("model-stats", &["STAT"]),
    ("model-zk", &["ZK"]),
];

/// Whether `id` (a well-formed rule id) carries an engine segment of `engine`.
pub fn id_belongs_to_engine(id: &str, engine: &str) -> bool {
    let segment = id.split('-').nth(1);
    ENGINE_ID_SEGMENTS
        .iter()
        .find(|(e, _)| *e == engine)
        .is_some_and(|(_, segments)| segment.is_some_and(|s| segments.contains(&s)))
}

/// Severity levels of the catalogue, lowest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "info" => Some(Self::Info),
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// Which model level source the adapter sets for a rule's findings; `Limit`
/// entries are not findings (the adapter reports the run as incomplete).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LevelSourceKind {
    Rule,
    Statistic,
    Integrity,
    Limit,
}

impl LevelSourceKind {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "rule" => Some(Self::Rule),
            "statistic" => Some(Self::Statistic),
            "integrity" => Some(Self::Integrity),
            "limit" => Some(Self::Limit),
            _ => None,
        }
    }
}

/// Origin licence class of a rule (design 5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Licence {
    Mit,
    Apache2,
    Bsd3,
    Fact,
    Prx,
    IdeaOnly,
}

impl Licence {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "MIT" => Some(Self::Mit),
            "Apache-2.0" => Some(Self::Apache2),
            "BSD-3-Clause" => Some(Self::Bsd3),
            "fact" => Some(Self::Fact),
            "PRX" => Some(Self::Prx),
            "idea-only" => Some(Self::IdeaOnly),
            _ => None,
        }
    }
}

/// One validated catalogue entry.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RuleEntry {
    pub id: String,
    pub name: String,
    pub engine: &'static str,
    pub level_source: LevelSourceKind,
    /// `None` only for `limit` entries.
    pub severity_initial: Option<Severity>,
    /// Set when a signed calibration promoted or demoted the rule (MF15).
    pub severity_calibrated: Option<Severity>,
    pub day_one: bool,
    pub act_alone: bool,
    pub maps_to: Vec<String>,
    pub provenance: String,
    pub licence: Licence,
    pub cves: Vec<String>,
    pub description: String,
    pub fp_notes: String,
}

impl RuleEntry {
    /// Calibrated severity when set, else the initial one; `None` for `limit` entries.
    pub fn effective_severity(&self) -> Option<Severity> {
        self.severity_calibrated.or(self.severity_initial)
    }
}

/// Why a catalogue was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CatalogueError {
    #[error("catalogue is not valid TOML for prx-model-rules/1: {0}")]
    Parse(String),
    #[error("catalogue schema is not prx-model-rules/1")]
    Schema,
    #[error("catalogue has no rules")]
    Empty,
    #[error("catalogue rule {id}: {problem}")]
    Rule { id: String, problem: &'static str },
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCatalogue {
    schema: String,
    #[serde(default)]
    rule: Vec<RawRule>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    id: String,
    name: String,
    engine: String,
    level_source: String,
    severity_initial: String,
    severity_calibrated: String,
    day_one: bool,
    act_alone: bool,
    maps_to: Vec<String>,
    provenance: String,
    licence: String,
    cves: Vec<String>,
    description: String,
    fp_notes: String,
}

/// Longest string field accepted (descriptions, provenance, notes).
const TEXT_MAX: usize = 1024;

/// `^Model\.[A-Za-z]+\.[A-Za-z0-9]+$`
fn is_detection_name(s: &str) -> bool {
    let mut parts = s.split('.');
    let (Some(head), Some(engine), Some(rule), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    head == "Model"
        && !engine.is_empty()
        && engine.bytes().all(|b| b.is_ascii_alphabetic())
        && !rule.is_empty()
        && rule.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// `^CVE-[0-9]{4}-[0-9]{4,7}$`
fn is_cve(s: &str) -> bool {
    let mut parts = s.split('-');
    let (Some(head), Some(year), Some(num), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    head == "CVE"
        && year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && (4..=7).contains(&num.len())
        && num.bytes().all(|b| b.is_ascii_digit())
}

/// `<tool>:<id>`, printable ASCII without spaces.
fn is_mapping(s: &str) -> bool {
    s.split_once(':').is_some_and(|(tool, id)| {
        !tool.is_empty() && !id.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_graphic())
    })
}

fn optional_severity(s: &str) -> Result<Option<Severity>, ()> {
    if s.is_empty() {
        Ok(None)
    } else {
        Severity::parse(s).map(Some).ok_or(())
    }
}

/// Converts one raw entry and checks the per-entry invariants of design 5.1.
fn validate(raw: RawRule) -> Result<RuleEntry, CatalogueError> {
    let fail = |problem: &'static str| CatalogueError::Rule {
        id: crate::finding::sanitise(&raw.id, crate::finding::LengthCap::Bytes(32)),
        problem,
    };
    if !is_rule_id(&raw.id) {
        return Err(fail("id does not match ^PM-[A-Z]{2,5}-[0-9]{3}$"));
    }
    if !is_detection_name(&raw.name) {
        return Err(fail("name does not match ^Model\\.[A-Za-z]+\\.[A-Za-z0-9]+$"));
    }
    let engine = ENGINE_IDS
        .iter()
        .copied()
        .find(|e| *e == raw.engine)
        .ok_or_else(|| fail("engine is not a P011 engine id"))?;
    if !id_belongs_to_engine(&raw.id, engine) {
        return Err(fail("id engine segment does not name the rule's engine"));
    }
    let level_source = LevelSourceKind::parse(&raw.level_source).ok_or_else(|| fail("unknown level_source"))?;
    let severity_initial = optional_severity(&raw.severity_initial).map_err(|()| fail("unknown severity_initial"))?;
    let severity_calibrated =
        optional_severity(&raw.severity_calibrated).map_err(|()| fail("unknown severity_calibrated"))?;
    let licence = Licence::parse(&raw.licence).ok_or_else(|| fail("licence outside the allowed set"))?;
    if raw.provenance.trim().is_empty() {
        return Err(fail("provenance is empty"));
    }
    if raw.description.trim().is_empty() {
        return Err(fail("description is empty"));
    }
    if [&raw.provenance, &raw.description, &raw.fp_notes]
        .iter()
        .any(|t| t.len() > TEXT_MAX || t.chars().any(char::is_control))
    {
        return Err(fail("text field too long or contains control characters"));
    }
    if !raw.cves.iter().all(|c| is_cve(c)) {
        return Err(fail("cves entry is not a CVE id"));
    }
    if !raw.maps_to.iter().all(|m| is_mapping(m)) {
        return Err(fail("maps_to entry is not <tool>:<id>"));
    }

    // Severity presence: limit entries carry none, every other entry one.
    match (level_source, severity_initial) {
        (LevelSourceKind::Limit, None) => {
            if severity_calibrated.is_some() || raw.day_one || raw.act_alone {
                return Err(fail("limit entry with a severity, day_one or act_alone"));
            }
        }
        (LevelSourceKind::Limit, Some(_)) => return Err(fail("limit entry with severity_initial")),
        (_, None) => return Err(fail("severity_initial is empty")),
        (_, Some(_)) => {}
    }

    // day_one => high or critical and level_source = rule (O-3).
    if raw.day_one
        && (level_source != LevelSourceKind::Rule
            || !matches!(severity_initial, Some(Severity::High | Severity::Critical)))
    {
        return Err(fail("day_one requires severity high or critical and level_source rule"));
    }
    // Not day_one => at most medium (O-3), except integrity entries (MF1-D1).
    if !raw.day_one
        && level_source != LevelSourceKind::Integrity
        && severity_initial.is_some_and(|s| s > Severity::Medium)
    {
        return Err(fail("severity_initial above medium without day_one"));
    }
    // integrity => initial and calibrated at most high, never act_alone
    // (O-7, MF0-D4, MF1-D1).
    if level_source == LevelSourceKind::Integrity
        && (severity_initial.is_some_and(|s| s > Severity::High)
            || severity_calibrated.is_some_and(|s| s > Severity::High))
    {
        return Err(fail("integrity rule above high"));
    }
    // act_alone => level_source rule (so never integrity), engine not
    // model-stats or model-zk, (day_one or calibrated high or critical), and
    // the effective severity high or critical: a day-one rule a calibration
    // lowers below high loses act_alone (audit F-6 (a)).
    if raw.act_alone {
        let promoted = matches!(severity_calibrated, Some(Severity::High | Severity::Critical));
        let effective = severity_calibrated.or(severity_initial);
        if level_source != LevelSourceKind::Rule
            || engine == "model-stats"
            || engine == "model-zk"
            || !(raw.day_one || promoted)
            || !matches!(effective, Some(Severity::High | Severity::Critical))
        {
            return Err(fail("act_alone violates its invariant"));
        }
    }
    // statistic => engine model-stats, severity at most medium, never act_alone;
    // and model-stats emits only statistics (E0 15.3 output mapping).
    let stats_engine = engine == "model-stats";
    if (level_source == LevelSourceKind::Statistic) != stats_engine {
        return Err(fail("statistic level_source and engine model-stats go together"));
    }
    if level_source == LevelSourceKind::Statistic
        && (severity_initial.is_some_and(|s| s > Severity::Medium)
            || severity_calibrated.is_some_and(|s| s > Severity::Medium))
    {
        return Err(fail("statistic above medium"));
    }
    // model-zk => info.
    if engine == "model-zk"
        && (severity_initial != Some(Severity::Info) || severity_calibrated.is_some_and(|s| s != Severity::Info))
    {
        return Err(fail("model-zk rule above info"));
    }
    // idea-only => provenance names the source as an idea only.
    if licence == Licence::IdeaOnly && !raw.provenance.contains("idea only") {
        return Err(fail("idea-only licence without an idea-only provenance"));
    }

    Ok(RuleEntry {
        id: raw.id,
        name: raw.name,
        engine,
        level_source,
        severity_initial,
        severity_calibrated,
        day_one: raw.day_one,
        act_alone: raw.act_alone,
        maps_to: raw.maps_to,
        provenance: raw.provenance,
        licence,
        cves: raw.cves,
        description: raw.description,
        fp_notes: raw.fp_notes,
    })
}

/// A validated rule catalogue.
#[derive(Debug, Clone)]
pub struct Catalogue {
    rules: Vec<RuleEntry>,
    by_id: BTreeMap<String, usize>,
}

impl Catalogue {
    /// The catalogue compiled into the binary.
    pub fn compiled() -> Result<Self, CatalogueError> {
        Self::from_toml_str(COMPILED_RULES)
    }

    /// Parses and validates a `prx-model-rules/1` file; any violation refuses it whole.
    pub fn from_toml_str(text: &str) -> Result<Self, CatalogueError> {
        let raw: RawCatalogue = toml::from_str(text).map_err(|e| {
            CatalogueError::Parse(crate::finding::sanitise(
                e.message(),
                crate::finding::LengthCap::Bytes(256),
            ))
        })?;
        if raw.schema != SCHEMA {
            return Err(CatalogueError::Schema);
        }
        if raw.rule.is_empty() {
            return Err(CatalogueError::Empty);
        }
        let mut rules = Vec::with_capacity(raw.rule.len());
        let mut by_id = BTreeMap::new();
        let mut names = BTreeSet::new();
        for raw_rule in raw.rule {
            let entry = validate(raw_rule)?;
            if by_id.contains_key(&entry.id) {
                return Err(CatalogueError::Rule {
                    id: entry.id,
                    problem: "duplicate id",
                });
            }
            if !names.insert(entry.name.clone()) {
                return Err(CatalogueError::Rule {
                    id: entry.id,
                    problem: "duplicate name",
                });
            }
            by_id.insert(entry.id.clone(), rules.len());
            rules.push(entry);
        }
        Ok(Self { rules, by_id })
    }

    /// Every rule, in file order.
    pub fn rules(&self) -> &[RuleEntry] {
        &self.rules
    }

    pub fn get(&self, id: &str) -> Option<&RuleEntry> {
        self.by_id.get(id).and_then(|&i| self.rules.get(i))
    }

    pub const fn len(&self) -> usize {
        self.rules.len()
    }

    pub const fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compiled() -> Catalogue {
        Catalogue::compiled().unwrap()
    }

    #[test]
    fn catalogue_loads_and_ids_are_unique() {
        let c = compiled();
        assert!(!c.is_empty());
        let ids: BTreeSet<&str> = c.rules().iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids.len(), c.len());
        let names: BTreeSet<&str> = c.rules().iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names.len(), c.len());
        for r in c.rules() {
            assert_eq!(c.get(&r.id), Some(r));
        }
        assert!(c.get("PM-NOPE-001").is_none());
    }

    #[test]
    fn catalogue_has_provenance_and_licence_for_every_rule() {
        for r in compiled().rules() {
            assert!(!r.provenance.trim().is_empty(), "{}", r.id);
            assert!(!r.description.trim().is_empty(), "{}", r.id);
            // `licence` is typed, so every entry has one of the six classes.
            if r.licence == Licence::IdeaOnly {
                assert!(r.provenance.contains("idea only"), "{}", r.id);
            }
        }
    }

    /// Re-checks the invariants of design 5.1 on the compiled data, independent
    /// of the loader, plus the decisions recorded in MF0 5.3 and 10.
    #[test]
    fn catalogue_invariants() {
        let c = compiled();
        for r in c.rules() {
            if r.day_one {
                assert!(
                    matches!(r.severity_initial, Some(Severity::High | Severity::Critical)),
                    "{}",
                    r.id
                );
                assert_eq!(r.level_source, LevelSourceKind::Rule, "{}", r.id);
            } else if r.level_source == LevelSourceKind::Limit {
                assert_eq!(r.severity_initial, None, "{}", r.id);
            } else if r.level_source == LevelSourceKind::Integrity {
                assert!(r.severity_initial <= Some(Severity::High), "{}", r.id);
            } else {
                assert!(r.severity_initial <= Some(Severity::Medium), "{}", r.id);
            }
            if r.level_source == LevelSourceKind::Integrity {
                // MF1-D1: up to High, initial and calibrated, never act_alone.
                assert!(r.severity_initial <= Some(Severity::High), "{}", r.id);
                assert!(r.severity_calibrated <= Some(Severity::High), "{}", r.id);
                assert!(!r.act_alone, "{}", r.id);
            }
            if r.act_alone {
                assert_eq!(r.level_source, LevelSourceKind::Rule, "{}", r.id);
                assert!(r.engine != "model-stats" && r.engine != "model-zk", "{}", r.id);
                assert!(
                    r.day_one || matches!(r.severity_calibrated, Some(Severity::High | Severity::Critical)),
                    "{}",
                    r.id
                );
                assert!(
                    matches!(r.effective_severity(), Some(Severity::High | Severity::Critical)),
                    "{}",
                    r.id
                );
            }
            assert!(id_belongs_to_engine(&r.id, r.engine), "{}", r.id);
            if r.level_source == LevelSourceKind::Statistic {
                assert_eq!(r.engine, "model-stats", "{}", r.id);
                assert!(r.effective_severity() <= Some(Severity::Medium), "{}", r.id);
                assert!(!r.act_alone, "{}", r.id);
            }
            if r.engine == "model-zk" {
                assert_eq!(r.effective_severity(), Some(Severity::Info), "{}", r.id);
            }
            // Nothing is calibrated before MF15.
            assert_eq!(r.severity_calibrated, None, "{}", r.id);
        }

        // Day-one act_alone set of MF0 section 10 (revision 1), exactly.
        let act_alone: BTreeSet<&str> = c
            .rules()
            .iter()
            .filter(|r| r.act_alone)
            .map(|r| r.id.as_str())
            .collect();
        let expected: BTreeSet<&str> = [
            "PM-PKL-001",
            "PM-PKL-003",
            "PM-PKL-005",
            "PM-PKL-012",
            "PM-PKL-041",
            "PM-CTR-012",
            "PM-GGUF-010",
            "PM-GGUF-012",
            "PM-TPL-001",
            "PM-TPL-010",
            "PM-TPL-011",
            "PM-TPL-012",
            "PM-ST-005",
            "PM-ONNX-001",
            "PM-ONNX-002",
            "PM-KTF-001",
            "PM-KTF-004",
            "PM-KTF-006",
            "PM-KTF-008",
            "PM-REPO-004",
        ]
        .into_iter()
        .collect();
        assert_eq!(act_alone, expected);

        // Moved to review by audit F-MF2: Medium, not act_alone.
        for id in ["PM-PKL-002", "PM-TPL-002", "PM-GGUF-015", "PM-GGUF-016", "PM-ONNX-007"] {
            let r = c.get(id).unwrap();
            assert_eq!(r.severity_initial, Some(Severity::Medium), "{id}");
            assert!(!r.act_alone && !r.day_one, "{id}");
        }
        // Integrity rules (MF0-D4, D9): never act_alone.
        for id in ["PM-PROV-002", "PM-FP-004"] {
            let r = c.get(id).unwrap();
            assert_eq!(r.level_source, LevelSourceKind::Integrity, "{id}");
            assert_eq!(r.severity_initial, Some(Severity::High), "{id}");
            assert!(!r.act_alone, "{id}");
        }
        // MF1-D2: the fingerprint match is an Info integrity finding.
        let m = c.get("PM-FP-005").unwrap();
        assert_eq!(m.name, "Model.Fingerprint.ReferenceMatch");
        assert_eq!(m.engine, "model-fingerprint");
        assert_eq!(m.level_source, LevelSourceKind::Integrity);
        assert_eq!(
            (m.severity_initial, m.severity_calibrated),
            (Some(Severity::Info), None)
        );
        assert!(!m.day_one && !m.act_alone);
        assert_eq!(m.maps_to, Vec::<String>::new());
        assert_eq!(m.cves, Vec::<String>::new());
        assert_eq!((m.provenance.as_str(), m.licence), ("PRX (MF0 4.5.5)", Licence::Prx));
        assert!(m.description.contains("file bytes outside tensors differ"));
        // Limit entries of design 6.3 (PM-PROV-006 is the stated Info exception).
        for id in ["PM-PKL-090", "PM-GGUF-008", "PM-ST-008", "PM-ONNX-006", "PM-TPL-034"] {
            assert_eq!(c.get(id).unwrap().level_source, LevelSourceKind::Limit, "{id}");
        }
        assert_eq!(c.get("PM-PROV-006").unwrap().severity_initial, Some(Severity::Info));
        // The modifier PM-TPL-023 is not a catalogue entry.
        assert!(c.get("PM-TPL-023").is_none());
        // Every engine that emits findings in P011 has rules; extractors have none.
        for e in ENGINE_IDS {
            let has = c.rules().iter().any(|r| r.engine == e);
            assert_eq!(has, e != "model-unpack" && e != "model-carve", "{e}");
        }
    }

    const ONE: &str = r#"schema = "prx-model-rules/1"
[[rule]]
id = "PM-GGUF-012"
name = "Model.Gguf.OverlayExecutable"
engine = "model-gguf"
level_source = "rule"
severity_initial = "critical"
severity_calibrated = ""
day_one = true
act_alone = true
maps_to = ["pait:PAIT-GGUF-101"]
provenance = "gguf-radar (MIT), reimplemented"
licence = "MIT"
cves = []
description = "Overlay carries an executable header."
fp_notes = ""
"#;

    fn with(field: &str, value: &str) -> String {
        ONE.lines()
            .map(|l| {
                if l.starts_with(&format!("{field} = ")) {
                    format!("{field} = {value}")
                } else {
                    l.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn problem(text: &str) -> &'static str {
        match Catalogue::from_toml_str(text).unwrap_err() {
            CatalogueError::Rule { problem, .. } => problem,
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn loader_refuses_each_invariant_violation() {
        assert_eq!(Catalogue::from_toml_str(ONE).unwrap().len(), 1);
        assert!(problem(&with("id", "\"PM-GGUF-12\"")).starts_with("id does not match"));
        assert!(problem(&with("name", "\"Model.Gguf.Overlay-Exe\"")).starts_with("name does not match"));
        assert_eq!(
            problem(&with("engine", "\"heuristic\"")),
            "engine is not a P011 engine id"
        );
        assert_eq!(
            problem(&with("licence", "\"GPL-3.0\"")),
            "licence outside the allowed set"
        );
        assert_eq!(problem(&with("provenance", "\" \"")), "provenance is empty");
        assert_eq!(
            problem(&with("severity_initial", "\"medium\"")),
            "day_one requires severity high or critical and level_source rule"
        );
        assert_eq!(
            problem(&with("level_source", "\"integrity\"")),
            "day_one requires severity high or critical and level_source rule"
        );
        let not_d1 = with("day_one", "false");
        assert_eq!(problem(&not_d1), "severity_initial above medium without day_one");
        let review = not_d1.replace("severity_initial = \"critical\"", "severity_initial = \"medium\"");
        assert_eq!(problem(&review), "act_alone violates its invariant");
        let promoted = review.replace("severity_calibrated = \"\"", "severity_calibrated = \"high\"");
        assert_eq!(Catalogue::from_toml_str(&promoted).unwrap().len(), 1);
        assert_eq!(problem(&with("cves", "[\"CVE-24-1\"]")), "cves entry is not a CVE id");
        assert_eq!(
            problem(&with("maps_to", "[\"no-colon\"]")),
            "maps_to entry is not <tool>:<id>"
        );
        let limit = with("level_source", "\"limit\"")
            .replace("day_one = true", "day_one = false")
            .replace("act_alone = true", "act_alone = false");
        assert_eq!(problem(&limit), "limit entry with severity_initial");
        assert_eq!(
            Catalogue::from_toml_str(&limit.replace("severity_initial = \"critical\"", "severity_initial = \"\""))
                .unwrap()
                .len(),
            1
        );
        let stats = review
            .replace("act_alone = true", "act_alone = false")
            .replace("model-gguf", "model-stats")
            .replace("PM-GGUF-012", "PM-STAT-012");
        assert_eq!(
            problem(&stats),
            "statistic level_source and engine model-stats go together"
        );
        let zk = review
            .replace("act_alone = true", "act_alone = false")
            .replace("model-gguf", "model-zk")
            .replace("PM-GGUF-012", "PM-ZK-012");
        assert_eq!(problem(&zk), "model-zk rule above info");
        let idea = with("licence", "\"idea-only\"");
        assert_eq!(problem(&idea), "idea-only licence without an idea-only provenance");
        // F-6 (b): the id's engine segment names the engine.
        assert_eq!(
            problem(&with("engine", "\"model-pickle\"")),
            "id engine segment does not name the rule's engine"
        );
        // F-6 (a): a day-one rule calibrated below high loses act_alone.
        assert_eq!(
            problem(&with("severity_calibrated", "\"info\"")),
            "act_alone violates its invariant"
        );
        let demoted = with("severity_calibrated", "\"medium\"").replace("act_alone = true", "act_alone = false");
        assert_eq!(Catalogue::from_toml_str(&demoted).unwrap().len(), 1);
        // MF1-D1: integrity rules up to high, initial and calibrated, never act_alone.
        let integrity = not_d1
            .replace("level_source = \"rule\"", "level_source = \"integrity\"")
            .replace("act_alone = true", "act_alone = false");
        assert_eq!(problem(&integrity), "integrity rule above high");
        let integrity_high = integrity.replace("severity_initial = \"critical\"", "severity_initial = \"high\"");
        assert_eq!(Catalogue::from_toml_str(&integrity_high).unwrap().len(), 1);
        assert_eq!(
            problem(&integrity_high.replace("severity_calibrated = \"\"", "severity_calibrated = \"critical\"")),
            "integrity rule above high"
        );
        assert_eq!(
            problem(&integrity_high.replace("act_alone = false", "act_alone = true")),
            "act_alone violates its invariant"
        );
        // Duplicate id and duplicate name.
        let second = ONE.split_once("[[rule]]").unwrap().1;
        assert_eq!(problem(&format!("{ONE}\n[[rule]]{second}")), "duplicate id");
        let renamed = second.replace("PM-GGUF-012", "PM-GGUF-013");
        assert_eq!(problem(&format!("{ONE}\n[[rule]]{renamed}")), "duplicate name");
    }

    #[test]
    fn loader_refuses_schema_unknown_fields_and_empty() {
        assert_eq!(
            Catalogue::from_toml_str(&ONE.replace("prx-model-rules/1", "prx-model-rules/2")).unwrap_err(),
            CatalogueError::Schema
        );
        assert!(matches!(
            Catalogue::from_toml_str(&format!("{ONE}extra = 1\n")).unwrap_err(),
            CatalogueError::Parse(_)
        ));
        assert_eq!(
            Catalogue::from_toml_str("schema = \"prx-model-rules/1\"\n").unwrap_err(),
            CatalogueError::Empty
        );
        assert!(matches!(
            Catalogue::from_toml_str("not toml [").unwrap_err(),
            CatalogueError::Parse(_)
        ));
    }
}
