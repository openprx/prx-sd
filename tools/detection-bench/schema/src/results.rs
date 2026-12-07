//! `results.json`, schema `prx-bench/1` (design 11.2, 16.3).

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{self, MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::SchemaError;
use crate::canonical::{Document, check_schema};
use crate::enums::{Arch, CorpusKind, FileType, Level, ObjectStatus, Platform, Purpose};
use crate::forms::{Commit, Date, Digest, Id, Label, Lineage, Name, Timestamp};
use crate::model::ModelSummary;

/// The schema string of `results.json`.
pub const SCHEMA: &str = "prx-bench/1";

/// A split identifier (9.2 step 3): `all`, `builtin`, `nohash`, `retro`, or `engine:<label>` from E2 on.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SplitId(String);

impl SplitId {
    /// Validates a split identifier.
    pub fn new(value: impl Into<String>) -> Result<Self, SchemaError> {
        let value = value.into();
        let ok = matches!(value.as_str(), "all" | "builtin" | "nohash" | "retro")
            || value.strip_prefix("engine:").is_some_and(|e| Label::new(e).is_ok());
        if ok {
            Ok(Self(value))
        } else {
            Err(SchemaError::Form("split"))
        }
    }

    /// The identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for SplitId {
    type Error = SchemaError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<SplitId> for String {
    fn from(value: SplitId) -> Self {
        value.0
    }
}

/// How a split isolates its signature set (9.2 step 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SplitMechanism {
    Default,
    EmbeddedOnly,
    EmptyLmdb,
    SignaturesCommit,
    EngineOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunInfo {
    /// For example `20261208T030000Z-p010-h2`.
    pub id: Name,
    pub started: Timestamp,
    pub finished: Timestamp,
    pub purpose: Purpose,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignaturesIdentity {
    pub prxsd_commit: Commit,
    pub builtin_digest: Id,
    pub retro_commit: Option<Commit>,
    pub retro_cutoff: Option<Date>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClamavIdentity {
    pub engine: Name,
    pub db_version: Name,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmIdentity {
    pub name: Label,
    pub cpus: u32,
    pub memory_bytes: u64,
    pub kernel: Name,
    /// CPU model, for throughput runs (9.5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_model: Option<Name>,
}

/// The identity block; the comparator refuses to gate when the comparable parts differ (11.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub sd_commit: Commit,
    pub sd_sha256: Id,
    /// SHA-256 of each `prx-bench-*` binary, keyed by binary name.
    pub bench_binaries: BTreeMap<Label, Id>,
    pub arch: Arch,
    pub signatures: SignaturesIdentity,
    pub clamav: ClamavIdentity,
    /// Per-image arm64 digests, keyed by image role (`scan`, `tool`, ...).
    pub images: BTreeMap<Label, Digest>,
    pub vm: VmIdentity,
    pub threads: u32,
    pub aliases_sha256: Id,
    pub types_sha256: Id,
    pub waivers_sha256: Id,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CorpusIdentity {
    pub mal_snapshot: Option<Label>,
    pub mal_manifest_sha256: Option<Id>,
    pub clean_snapshot: Option<Label>,
    pub clean_manifest_sha256: Option<Id>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SplitInfo {
    pub id: SplitId,
    pub mechanism: SplitMechanism,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cutoff: Option<Date>,
}

/// One detection as kept from `sd` (9.2 step 4): never `details`, `threat_name` or matched data.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Detection {
    pub layer: Label,
    pub name: Name,
    pub severity: Label,
    pub source: Label,
    pub level_source: Label,
}

/// One split's verdict on an object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SplitVerdict {
    pub level: Level,
    pub ml_engine_enabled: bool,
    pub detections: Vec<Detection>,
    pub elapsed_us: u64,
}

/// The `ClamAV` reference verdict on an object (9.2 step 6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClamavVerdict {
    pub level: Level,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<Name>,
}

/// The `verdicts` object: one entry per split, plus an optional `clamav` entry.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Verdicts {
    pub splits: BTreeMap<SplitId, SplitVerdict>,
    pub clamav: Option<ClamavVerdict>,
}

const CLAMAV_KEY: &str = "clamav";

impl Serialize for Verdicts {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.splits.len() + usize::from(self.clamav.is_some())))?;
        for (k, v) in &self.splits {
            map.serialize_entry(k.as_str(), v)?;
        }
        if let Some(c) = &self.clamav {
            map.serialize_entry(CLAMAV_KEY, c)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Verdicts {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Verdicts;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map of split verdicts and an optional clamav verdict")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut access: A) -> Result<Verdicts, A::Error> {
                let mut out = Verdicts::default();
                while let Some(key) = access.next_key::<String>()? {
                    let duplicate = if key == CLAMAV_KEY {
                        out.clamav.replace(access.next_value()?).is_some()
                    } else {
                        let id = SplitId::new(key).map_err(|_| de::Error::custom("unknown split id"))?;
                        out.splits.insert(id, access.next_value()?).is_some()
                    };
                    if duplicate {
                        return Err(de::Error::custom("duplicate verdict key"));
                    }
                }
                Ok(out)
            }
        }
        deserializer.deserialize_map(V)
    }
}

/// One object of a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectRecord {
    pub id: Id,
    pub kind: CorpusKind,
    pub lineage: Lineage,
    pub family: Label,
    pub file_type: FileType,
    pub source_file_type: Option<Label>,
    pub platform: Platform,
    pub source: Label,
    pub size: u64,
    pub status: ObjectStatus,
    pub verdicts: Verdicts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<ModelSummary>,
}

/// Which binary a throughput run used (9.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PerfBinary {
    Base,
    Candidate,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PerfRun {
    pub binary: PerfBinary,
    pub files: u64,
    pub bytes: u64,
    pub wall_us: u64,
    pub rss_peak_bytes: u64,
}

/// Throughput runs, kept in the interleaved order they ran in (base, candidate, base, ...).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Perf {
    pub subset: Label,
    pub runs: Vec<PerfRun>,
    /// Container `memory.peak` including tmpfs pages (9.5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_peak_bytes: Option<u64>,
}

/// Clean-corpus aggregates; only non-clean clean objects are listed individually (11.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleanTotals {
    pub objects: u64,
    pub files: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counters {
    pub corrupt: u64,
    pub oversize_member: u64,
    pub crash: u64,
    pub timeout: u64,
    pub missing: u64,
    pub unexpected_path: u64,
    pub clamav_unparsed: u64,
    pub skipped_links: u64,
    pub skipped_specials: u64,
    pub unencrypted_member: u64,
}

/// The whole `results.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultsFile {
    pub schema: String,
    pub run: RunInfo,
    pub identity: Identity,
    pub corpus: CorpusIdentity,
    pub splits: Vec<SplitInfo>,
    pub objects: Vec<ObjectRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clean_totals: Option<CleanTotals>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub perf: Option<Perf>,
    pub counters: Counters,
}

impl Document for ResultsFile {
    const SCHEMA: &'static str = SCHEMA;

    fn canonicalize(&mut self) {
        self.splits.sort_by(|a, b| a.id.cmp(&b.id));
        self.objects
            .sort_by(|a, b| (&a.id, &a.lineage).cmp(&(&b.id, &b.lineage)));
        for o in &mut self.objects {
            for v in o.verdicts.splits.values_mut() {
                v.detections.sort();
            }
            if let Some(m) = &mut o.model {
                m.canonicalize();
            }
        }
    }

    fn validate(&self) -> Result<(), SchemaError> {
        check_schema(&self.schema, SCHEMA)?;
        if self.splits.windows(2).any(|w| matches!(w, [a, b] if a.id == b.id)) {
            return Err(SchemaError::Invalid("split listed twice"));
        }
        for o in &self.objects {
            if o.verdicts
                .splits
                .keys()
                .any(|k| !self.splits.iter().any(|s| &s.id == k))
            {
                return Err(SchemaError::Invalid("verdict for a split the run does not declare"));
            }
            if let Some(m) = &o.model {
                m.validate()?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::canonical::{parse_document, write_document};
    use crate::enums::Severity;
    use crate::model::{EngineStatus, ModelEngine, ModelFormat, ModelProfile, ModelRule};

    fn id(c: char) -> Id {
        Id::new(c.to_string().repeat(64)).unwrap()
    }

    fn label(s: &str) -> Label {
        Label::new(s).unwrap()
    }

    pub fn sample_identity() -> Identity {
        Identity {
            sd_commit: Commit::new("8d108070".repeat(5)).unwrap(),
            sd_sha256: id('1'),
            bench_binaries: BTreeMap::from([(label("prx-bench-scan"), id('2'))]),
            arch: Arch::Aarch64,
            signatures: SignaturesIdentity {
                prxsd_commit: Commit::new("a".repeat(40)).unwrap(),
                builtin_digest: id('3'),
                retro_commit: None,
                retro_cutoff: Some(Date::new("2026-11-08").unwrap()),
            },
            clamav: ClamavIdentity {
                engine: Name::new("1.4.3").unwrap(),
                db_version: Name::new("27480").unwrap(),
            },
            images: BTreeMap::from([(
                label("scan"),
                Digest::new(format!("sha256:{}", "4".repeat(64))).unwrap(),
            )]),
            vm: VmIdentity {
                name: label("prx-bench"),
                cpus: 8,
                memory_bytes: 34_359_738_368,
                kernel: Name::new("6.12.0").unwrap(),
                cpu_model: None,
            },
            threads: 6,
            aliases_sha256: id('5'),
            types_sha256: id('6'),
            waivers_sha256: id('7'),
        }
    }

    pub fn sample_results() -> ResultsFile {
        let all = SplitId::new("all").unwrap();
        let verdict = SplitVerdict {
            level: Level::Malicious,
            ml_engine_enabled: false,
            detections: vec![Detection {
                layer: label("yara"),
                name: Name::new("Mirai_Botnet").unwrap(),
                severity: label("high"),
                source: label("builtin"),
                level_source: label("rule_severity"),
            }],
            elapsed_us: 4000,
        };
        ResultsFile {
            schema: SCHEMA.to_owned(),
            run: RunInfo {
                id: Name::new("20261208T030000Z-p010-h2").unwrap(),
                started: Timestamp::new("2026-12-08T03:00:00Z").unwrap(),
                finished: Timestamp::new("2026-12-08T04:00:00Z").unwrap(),
                purpose: Purpose::Benchmark,
            },
            identity: sample_identity(),
            corpus: CorpusIdentity {
                mal_snapshot: Some(label("corpus-20261208")),
                mal_manifest_sha256: Some(id('8')),
                clean_snapshot: None,
                clean_manifest_sha256: None,
            },
            splits: vec![SplitInfo {
                id: all.clone(),
                mechanism: SplitMechanism::Default,
                cutoff: None,
            }],
            objects: vec![ObjectRecord {
                id: id('9'),
                kind: CorpusKind::Malware,
                lineage: Lineage::new(format!("mb:{}", "9".repeat(64))).unwrap(),
                family: label("mirai"),
                file_type: FileType::Elf,
                source_file_type: Some(label("elf")),
                platform: Platform::Linux,
                source: label("mb"),
                size: 123_456,
                status: ObjectStatus::Ok,
                verdicts: Verdicts {
                    splits: BTreeMap::from([(all, verdict)]),
                    clamav: Some(ClamavVerdict {
                        level: Level::Malicious,
                        name: Some(Name::new("Unix.Trojan.Mirai-123").unwrap()),
                    }),
                },
                model: None,
            }],
            clean_totals: None,
            perf: None,
            counters: Counters::default(),
        }
    }

    #[test]
    fn results_schema_roundtrip() {
        let mut r = sample_results();
        let bytes = write_document(&mut r).unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        assert!(text.contains("\"clamav\": {\n"));
        let mut back: ResultsFile = parse_document(&bytes).unwrap();
        assert_eq!(back, r);
        assert_eq!(write_document(&mut back).unwrap(), bytes);
        // Unknown fields anywhere, an undeclared split, a foreign arch and a float are refused.
        let with_details = text.replacen("\"elapsed_us\": 4000", "\"elapsed_us\": 4000, \"details\": \"x\"", 1);
        assert!(parse_document::<ResultsFile>(with_details.as_bytes()).is_err());
        let threat_name = text.replacen("\"family\":", "\"threat_name\": \"x\", \"family\":", 1);
        assert!(parse_document::<ResultsFile>(threat_name.as_bytes()).is_err());
        let undeclared = text.replacen("\"all\": {", "\"nohash\": {", 1);
        assert!(parse_document::<ResultsFile>(undeclared.as_bytes()).is_err());
        let x86 = text.replace("\"aarch64\"", "\"x86_64\"");
        assert!(parse_document::<ResultsFile>(x86.as_bytes()).is_err());
        let float = text.replace("\"elapsed_us\": 4000", "\"elapsed_us\": 4000.5");
        assert!(parse_document::<ResultsFile>(float.as_bytes()).is_err());
    }

    #[test]
    fn model_field_validates_and_exports_no_offsets() {
        let mut r = sample_results();
        if let Some(o) = r.objects.first_mut() {
            o.model = Some(ModelSummary {
                format: ModelFormat::Gguf,
                profile: ModelProfile::Standard,
                partial: true,
                engines: vec![
                    ModelEngine {
                        id: label("model-gguf"),
                        status: EngineStatus::Complete,
                        coverage: 1000,
                    },
                    ModelEngine {
                        id: label("model-carve"),
                        status: EngineStatus::Incomplete,
                        coverage: 250,
                    },
                ],
                rules: vec![ModelRule {
                    id: Name::new("PM-TPL-001").unwrap(),
                    severity: Severity::High,
                }],
                checks_not_done: 2,
                bytes_read: 83_886_080,
                elapsed_us: 1200,
            });
        }
        let bytes = write_document(&mut r).unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        // Engines were sorted; the written field carries rule ids and severities only.
        assert!(text.find("model-carve").unwrap() < text.find("model-gguf").unwrap());
        for forbidden in ["offset", "evidence", "excerpt", "matched"] {
            assert!(!text.contains(forbidden), "{forbidden}");
        }
        assert!(parse_document::<ResultsFile>(&bytes).is_ok());
        // An offset, an evidence excerpt, a value outside a closed set or a coverage above 1000 is refused.
        let cases = [
            text.replacen(
                "\"severity\": \"high\"\n",
                "\"severity\": \"high\",\n\"offset\": 4096\n",
                1,
            ),
            text.replacen(
                "\"severity\": \"high\"\n",
                "\"severity\": \"high\",\n\"evidence\": \"x\"\n",
                1,
            ),
            text.replace("\"format\": \"gguf\"", "\"format\": \"exe\""),
            text.replace("\"profile\": \"standard\"", "\"profile\": \"paranoid\""),
            text.replace("\"coverage\": 1000", "\"coverage\": 1001"),
            text.replace("\"PM-TPL-001\"", "\"PM TPL 001\""),
        ];
        for (i, case) in cases.iter().enumerate() {
            assert_ne!(case, text, "case {i} did not apply");
            assert!(parse_document::<ResultsFile>(case.as_bytes()).is_err(), "case {i}");
        }
    }
}
