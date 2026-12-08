//! Model repository analysis (plan P011 MF4, design 6.8): the library behind
//! the `model-repo` engine.
//!
//! A repository folder is read as text and never run. [`analyse_repo_file`]
//! takes one file of it:
//!
//! - `config.json` and the other `*config.json` files: `auto_map` (the
//!   repository runs its own Python code when loaded), references to other
//!   repositories or to files the folder lacks, kernel-loading and
//!   implementation-selection keys, and, for `adapter_config.json`, the
//!   adapter tensors against the declared rank;
//! - `.yaml` and `.yml`: a bounded reader for the subset Hydra and NeMo use,
//!   which finds `_target_` callables and python tags ([`yaml`]);
//! - `.py`: repository code that a sibling `auto_map` references, scanned for
//!   process, network, native-loading and package-install primitives, and the
//!   code members of a TorchScript archive, read against what the serializer
//!   writes ([`pycode`]);
//! - a file named as weights: whether its first bytes say executable, script
//!   or archive ([`weights`]).
//!
//! [`inventory`] (Unix) lists a real directory through a descriptor and applies
//! the name and head judgements to every entry. What a check needs and the
//! caller did not give (sibling configs, directory entries, adapter tensors) is
//! listed in [`RepoFacts::context_checks_skipped`] and is never a finding.
//!
//! Ideas: canary (MIT) for the remote-code notice and the folder inventory;
//! ModelAudit (MIT) for the TorchScript operation lists and the extension
//! checks. See `THIRD_PARTY_NOTICES.md`.

mod hydra;
#[cfg(unix)]
mod inventory;
mod pycode;
mod weights;
mod yaml;

pub(crate) use weights::{head_magic, magic_label};

#[cfg(test)]
mod tests;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use crate::budget::{Budget, Limit, StepKind};
use crate::facts::{CoverageFacts, CoverageGap, FormatFacts, ModelFacts, ModelFormat, Profile, RepoFacts};
use crate::finding::{Analysis, Evidence, LengthCap, ModelFinding, RuleId, RuleKey, sanitise};
use crate::source::{DeclaredBytes, DeclaredLenError, ModelSource, ReadDeclaredError, SourceError};
use hydra::TargetClass;
use yaml::TargetKind;

#[cfg(unix)]
pub use inventory::{EntryType, INVENTORY_MAX_ENTRIES, InventoryEntry, RepoInventory, inventory, inventory_capped};

const MIB: u64 = 1024 * 1024;
/// Largest file parsed (design 6.8: larger Hydra files are incomplete).
pub const FILE_MAX: u64 = 64 * MIB;
/// Largest model card read.
const CARD_MAX: u64 = 4 * MIB;
/// Findings kept per rule and file.
const PER_RULE_CAP: u32 = 64;
/// `auto_map` references, Hydra targets and code hits kept.
const LIST_CAP: usize = 256;
/// A parsed JSON document is charged this many times its text.
const JSON_FACTOR: u64 = 3;
/// Read size of the `_target_` token search.
const SEARCH_CHUNK: usize = 64 * 1024;
const TARGET_TOKEN: &[u8] = b"_target_";

/// Values of the attention-implementation keys that select a built-in kernel.
const STANDARD_IMPLEMENTATIONS: [&str; 6] = [
    "eager",
    "sdpa",
    "flash_attention_2",
    "flash_attention_3",
    "flex_attention",
    "paged_attention",
];
/// Keys that choose how a transformer loads its attention kernel; a value
/// that is not a built-in name makes the loader fetch code from the hub
/// (CVE-2026-4372).
const GADGET_KEYS: [&str; 3] = [
    "_attn_implementation_internal",
    "_attn_implementation",
    "attn_implementation",
];

/// Where the scanned `.py` file sits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RepoParent {
    /// A file of the repository folder.
    #[default]
    TopLevel,
    /// A member of a PyTorch or TorchScript archive.
    ModelZip,
    /// A member of another zip.
    Zip,
}

/// A tensor of a sibling adapter file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterTensor {
    pub name: String,
    pub shape: Vec<u64>,
}

/// What the caller knows about the folder (E0 15.6 context, or the library
/// path's directory read). Every field is optional; a check that needs a
/// missing one is skipped and listed in the facts.
#[derive(Debug, Clone, Default)]
pub struct RepoContext {
    pub parent: RepoParent,
    /// Contents of the sibling `config.json`.
    pub config_json: Option<Vec<u8>>,
    /// Contents of the sibling `tokenizer_config.json`.
    pub tokenizer_config_json: Option<Vec<u8>>,
    /// Names of the folder's top-level entries.
    pub entries: Option<Vec<String>>,
    /// Tensors of the sibling adapter weights.
    pub adapter_tensors: Option<Vec<AdapterTensor>>,
}

/// Why a run stopped early.
enum Stop {
    Limit(Limit),
    Source(SourceError),
}

impl From<Limit> for Stop {
    fn from(l: Limit) -> Self {
        Self::Limit(l)
    }
}

impl From<SourceError> for Stop {
    fn from(e: SourceError) -> Self {
        match e {
            SourceError::Limit(l) => Self::Limit(l),
            other => Self::Source(other),
        }
    }
}

impl From<ReadDeclaredError> for Stop {
    fn from(e: ReadDeclaredError) -> Self {
        match e {
            ReadDeclaredError::Declared(DeclaredLenError::OverCap { cap, .. }) => {
                Self::Limit(Limit::InputBytes { limit_bytes: cap })
            }
            ReadDeclaredError::Declared(_) => Self::Limit(Limit::unsupported("declared length")),
            ReadDeclaredError::Source(e) => e.into(),
        }
    }
}

/// Findings of one analysis, at most [`PER_RULE_CAP`] per rule.
#[derive(Debug, Default)]
pub(crate) struct Sink {
    pub findings: Vec<ModelFinding>,
    per_rule: BTreeMap<&'static str, u32>,
}

impl Sink {
    pub fn push(&mut self, id: &'static str, evidence: Evidence) {
        let Some(rule) = RuleId::new(id) else {
            return;
        };
        let n = self.per_rule.entry(id).or_insert(0);
        if *n >= PER_RULE_CAP {
            return;
        }
        *n = n.saturating_add(1);
        self.findings.push(ModelFinding::new(RuleKey::Compiled(rule), evidence));
    }
}

/// Every rule id this module can report, for the catalogue test.
#[cfg(test)]
pub(crate) const RULE_IDS: [&str; 13] = [
    "PM-REPO-001",
    "PM-REPO-002",
    "PM-REPO-003",
    "PM-REPO-004",
    "PM-REPO-005",
    "PM-REPO-006",
    "PM-REPO-007",
    "PM-REPO-008",
    "PM-REPO-009",
    "PM-REPO-010",
    "PM-REPO-011",
    "PM-REPO-012",
    "PM-REPO-013",
];

/// What a file name asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Config { adapter: bool },
    Yaml,
    Python,
    Card,
    Weights,
    Other,
}

fn kind_of(base: &str) -> Kind {
    let lower = base.to_ascii_lowercase();
    if lower.ends_with("config.json") {
        return Kind::Config {
            adapter: lower == "adapter_config.json",
        };
    }
    match weights::extension(base).as_deref() {
        Some("yaml" | "yml") => Kind::Yaml,
        Some("py") => Kind::Python,
        Some("md") => Kind::Card,
        _ if weights::is_weights_name(base) => Kind::Weights,
        _ => Kind::Other,
    }
}

/// Analyses one file of a model repository.
///
/// Budget refusals make the result incomplete (`Analysis::incomplete`) with
/// the facts and findings found so far; an i/o error or a changed source is
/// returned as the error. A file that is `.yaml` without the token `_target_`
/// is complete with no findings; a config that does not parse is incomplete,
/// never clean.
pub fn analyse_repo_file(
    src: &dyn ModelSource,
    name: &str,
    ctx: &RepoContext,
    b: &Budget,
) -> Result<Analysis<ModelFacts>, SourceError> {
    let base = weights::base_name(name);
    let kind = kind_of(base);
    let mut run = Run {
        src,
        b,
        ctx,
        name,
        sink: Sink::default(),
        facts: RepoFacts {
            auto_map: Vec::new(),
            remote_code: false,
            hydra_targets: Vec::new(),
            kernel_keys: Vec::new(),
            base_model: None,
            context_checks_skipped: Vec::new(),
        },
        skipped: BTreeSet::new(),
        truncated: false,
    };
    let mut incomplete = None;
    match run.go(kind) {
        Ok(()) => {}
        Err(Stop::Limit(l)) => incomplete = Some(l),
        Err(Stop::Source(e)) => return Err(e),
    }
    let format = match kind {
        Kind::Config { .. } => ModelFormat::HfConfig,
        Kind::Yaml => ModelFormat::HydraYaml,
        Kind::Python | Kind::Card | Kind::Weights | Kind::Other => ModelFormat::NotAnalysed,
    };
    let mut facts = ModelFacts::new(
        format,
        src.len(),
        Profile::Standard,
        CoverageFacts::NotValidated {
            reason: CoverageGap::FormatHasNoView,
        },
    );
    facts.truncated = run.truncated;
    run.facts.context_checks_skipped = run.skipped.iter().map(|s| (*s).to_owned()).collect();
    facts.detail = FormatFacts::Repo(run.facts);
    Ok(Analysis {
        facts,
        findings: run.sink.findings,
        incomplete,
    })
}

struct Run<'a> {
    src: &'a dyn ModelSource,
    b: &'a Budget,
    ctx: &'a RepoContext,
    name: &'a str,
    sink: Sink,
    facts: RepoFacts,
    skipped: BTreeSet<&'static str>,
    truncated: bool,
}

/// Evidence naming a key and the value found there.
fn evidence(key: &str, value: &str) -> Evidence {
    Evidence::default().with_key(key).with_excerpt(value.as_bytes())
}

fn cap_text(s: &str) -> String {
    sanitise(s, LengthCap::Bytes(256))
}

impl<'a> Run<'a> {
    fn go(&mut self, kind: Kind) -> Result<(), Stop> {
        match kind {
            Kind::Config { adapter } => self.config(adapter),
            Kind::Yaml => self.hydra(),
            Kind::Python => self.python(),
            Kind::Card => self.card(),
            Kind::Weights => self.weights(),
            Kind::Other => {
                if weights::not_analysed(self.name) {
                    self.sink.push(
                        "PM-REPO-012",
                        Evidence::default().with_key(weights::base_name(self.name)),
                    );
                }
                Ok(())
            }
        }
    }

    /// The whole file, within `cap`.
    fn read_file(&self, cap: u64) -> Result<DeclaredBytes<'a>, Stop> {
        Ok(crate::source::read_declared(self.src, self.b, 0, self.src.len(), cap)?)
    }

    // ---- JSON configs ----

    fn config(&mut self, adapter: bool) -> Result<(), Stop> {
        let bytes = self.read_file(FILE_MAX)?;
        let _dom = self.b.alloc(bytes.reserved().saturating_mul(JSON_FACTOR))?;
        let Some(doc) = parse_json(bytes.as_slice()) else {
            return Err(Stop::Limit(Limit::unsupported("config is not valid JSON")));
        };
        let Some(obj) = doc.as_object() else {
            return Ok(());
        };
        self.gadget_keys(&doc)?;
        self.auto_map(obj);
        self.base_model(obj, adapter);
        if adapter {
            self.adapter(obj);
        }
        Ok(())
    }

    fn base_model(&mut self, obj: &Map<String, Value>, adapter: bool) {
        let key = if adapter {
            "base_model_name_or_path"
        } else {
            "_name_or_path"
        };
        self.facts.base_model = obj.get(key).and_then(Value::as_str).map(cap_text);
    }

    /// PM-REPO-006 over every object of the document.
    fn gadget_keys(&mut self, doc: &Value) -> Result<(), Stop> {
        let mut stack: Vec<(&Value, u32)> = vec![(doc, 1)];
        while let Some((value, depth)) = stack.pop() {
            self.b.step(StepKind::YamlNodes, 1)?;
            self.b.depth(StepKind::YamlNodes, depth)?;
            match value {
                Value::Object(map) => {
                    for (key, child) in map {
                        if GADGET_KEYS.contains(&key.as_str()) {
                            self.kernel_key(key, child);
                        }
                        stack.push((child, depth.saturating_add(1)));
                    }
                }
                Value::Array(items) => {
                    stack.extend(items.iter().map(|v| (v, depth.saturating_add(1))));
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn kernel_key(&mut self, key: &str, value: &Value) {
        let standard = match value {
            Value::Null => true,
            Value::String(s) => STANDARD_IMPLEMENTATIONS.contains(&s.as_str()),
            _ => false,
        };
        if standard {
            return;
        }
        let text = match value {
            Value::String(s) => s.clone(),
            other => sanitise(&other.to_string(), LengthCap::Chars(160)),
        };
        if self.facts.kernel_keys.len() < LIST_CAP {
            self.facts.kernel_keys.push((cap_text(key), cap_text(&text)));
        }
        self.sink.push("PM-REPO-006", evidence(key, &text));
    }

    /// PM-REPO-001 and PM-REPO-002.
    fn auto_map(&mut self, obj: &Map<String, Value>) {
        let refs = auto_map_refs(obj);
        if refs.is_empty() {
            return;
        }
        self.facts.remote_code = true;
        self.truncated |= refs.len() >= LIST_CAP;
        self.sink.push(
            "PM-REPO-001",
            Evidence::default()
                .with_key("auto_map")
                .with_excerpt(b"this model runs its own Python code when loaded"),
        );
        for (key, reference) in &refs {
            self.facts.auto_map.push((cap_text(key), cap_text(reference)));
            if is_foreign(reference) || self.file_absent(reference) {
                self.sink.push("PM-REPO-002", evidence(key, reference));
            }
        }
    }

    /// Whether the folder lacks the file a local reference names. Without the
    /// folder's entries the check is skipped.
    fn file_absent(&mut self, reference: &str) -> bool {
        let Some(entries) = &self.ctx.entries else {
            self.skipped.insert("auto_map_files");
            return false;
        };
        let module = reference.rsplit_once('.').map_or(reference, |(m, _)| m);
        let wanted = module.split('.').next().unwrap_or_default();
        let file = format!("{module}.py");
        let present = if module.contains('.') {
            entries.iter().any(|e| e == wanted)
        } else {
            entries.iter().any(|e| *e == file)
        };
        !present
    }

    /// PM-REPO-010: adapter tensors against `adapter_config.json`.
    fn adapter(&mut self, obj: &Map<String, Value>) {
        self.skipped.insert("adapter_base_reference");
        let ctx = self.ctx;
        let Some(tensors) = &ctx.adapter_tensors else {
            self.skipped.insert("adapter_tensors");
            return;
        };
        let spec = AdapterSpec::of(obj);
        let mut seen_lora = false;
        for t in tensors {
            let Some(side) = lora_side(&t.name) else {
                continue;
            };
            seen_lora = true;
            if let Some(problem) = spec.problem(t, side) {
                self.sink.push("PM-REPO-010", problem);
            }
        }
        if spec.lora && !seen_lora && !tensors.is_empty() {
            self.sink.push(
                "PM-REPO-010",
                Evidence::default()
                    .with_key("peft_type")
                    .with_excerpt(b"LORA adapter has no lora_A or lora_B tensor"),
            );
        }
    }

    // ---- Hydra YAML ----

    fn hydra(&mut self) -> Result<(), Stop> {
        if !self.has_target_token()? {
            return Ok(());
        }
        let bytes = self.read_file(FILE_MAX)?;
        let _copy = self.b.alloc(bytes.reserved())?;
        let text = String::from_utf8_lossy(bytes.as_slice());
        let targets = yaml::scan(&text, self.b, LIST_CAP)?;
        for t in targets {
            self.facts.hydra_targets.push(cap_text(&t.value));
            let class = match t.kind {
                TargetKind::Unresolved => TargetClass::Unknown,
                TargetKind::Plain | TargetKind::PythonTag => hydra::classify(&t.value),
            };
            let key = if t.kind == TargetKind::PythonTag {
                "python tag"
            } else {
                "_target_"
            };
            match class {
                TargetClass::Dangerous => self.sink.push("PM-REPO-004", evidence(key, &t.value)),
                TargetClass::Unknown => self.sink.push("PM-REPO-005", evidence(key, &t.value)),
                TargetClass::Known => {}
            }
        }
        Ok(())
    }

    /// Streams the whole file for the token `_target_`; a file past
    /// [`FILE_MAX`] that holds it is incomplete (design 6.6, E0 rule 2).
    fn has_target_token(&self) -> Result<bool, Stop> {
        let len = self.src.len();
        let overlap = TARGET_TOKEN.len().saturating_sub(1);
        let _buffer = self
            .b
            .alloc(u64::try_from(SEARCH_CHUNK.saturating_mul(2)).unwrap_or(0))?;
        let mut buf = vec![0u8; SEARCH_CHUNK];
        let mut carry: Vec<u8> = Vec::with_capacity(SEARCH_CHUNK.saturating_add(overlap));
        let mut offset = 0u64;
        while offset < len {
            self.b.check()?;
            let n = self.src.read_at(offset, &mut buf)?;
            if n == 0 {
                break;
            }
            offset = offset.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
            carry.extend_from_slice(buf.get(..n).unwrap_or_default());
            if carry.windows(TARGET_TOKEN.len()).any(|w| w == TARGET_TOKEN) {
                if len > FILE_MAX {
                    return Err(Stop::Limit(Limit::InputBytes { limit_bytes: FILE_MAX }));
                }
                return Ok(true);
            }
            let keep = carry.len().saturating_sub(overlap);
            carry.drain(..keep);
        }
        Ok(false)
    }

    // ---- Python code ----

    fn python(&mut self) -> Result<(), Stop> {
        match self.ctx.parent {
            RepoParent::TopLevel => self.repository_code(),
            RepoParent::ModelZip | RepoParent::Zip => self.torchscript(),
        }
    }

    /// PM-REPO-003: a top-level `.py` that a sibling `auto_map` references.
    fn repository_code(&mut self) -> Result<(), Stop> {
        let configs: Vec<&[u8]> = [&self.ctx.config_json, &self.ctx.tokenizer_config_json]
            .into_iter()
            .filter_map(|c| c.as_deref())
            .collect();
        if configs.is_empty() {
            self.skipped.insert("auto_map_reference");
            return Ok(());
        }
        let total: u64 = configs.iter().map(|c| u64::try_from(c.len()).unwrap_or(u64::MAX)).sum();
        let _dom = self.b.alloc(total.saturating_mul(JSON_FACTOR))?;
        if !referenced_files(&configs).contains(self.name.trim_start_matches("./")) {
            return Ok(());
        }
        let bytes = self.read_file(FILE_MAX)?;
        let text = String::from_utf8_lossy(bytes.as_slice());
        let _copy = self.copy_reservation(&text, &bytes)?;
        for hit in pycode::repository_code_hits(&text, self.b, LIST_CAP)? {
            self.sink.push("PM-REPO-003", evidence("code", &hit));
        }
        Ok(())
    }

    /// PM-REPO-009 and PM-REPO-013: a code member of a TorchScript archive.
    fn torchscript(&mut self) -> Result<(), Stop> {
        let bytes = self.read_file(FILE_MAX)?;
        let text = String::from_utf8_lossy(bytes.as_slice());
        let _copy = self.copy_reservation(&text, &bytes)?;
        let report = pycode::torchscript(&text, self.b, LIST_CAP)?;
        if let Some((reason, line)) = report.not_generated {
            self.sink.push("PM-REPO-009", evidence(reason, &line));
        }
        for op in report.dangerous_ops {
            self.sink.push("PM-REPO-013", evidence("op", &op));
        }
        Ok(())
    }

    /// Reserves the lossy copy `String::from_utf8_lossy` makes of invalid text.
    fn copy_reservation(
        &self,
        text: &Cow<'_, str>,
        bytes: &DeclaredBytes<'_>,
    ) -> Result<Option<crate::budget::Reservation<'a>>, Stop> {
        if matches!(text, Cow::Owned(_)) {
            return Ok(Some(self.b.alloc(bytes.reserved())?));
        }
        Ok(None)
    }

    // ---- model card ----

    /// PM-REPO-011: invisible or bidirectional-control characters.
    fn card(&mut self) -> Result<(), Stop> {
        let bytes = self.read_file(CARD_MAX)?;
        let text = String::from_utf8_lossy(bytes.as_slice());
        let _copy = self.copy_reservation(&text, &bytes)?;
        let hit = text
            .char_indices()
            .find(|&(i, c)| is_invisible(c) && !(i == 0 && c == '\u{FEFF}'));
        if let Some((i, c)) = hit {
            self.sink.push(
                "PM-REPO-011",
                Evidence::default()
                    .at(
                        u64::try_from(i).unwrap_or(u64::MAX),
                        Some(u64::try_from(c.len_utf8()).unwrap_or(1)),
                    )
                    .with_excerpt(format!("U+{:04X}", u32::from(c)).as_bytes()),
            );
        }
        Ok(())
    }

    // ---- weights by name ----

    /// PM-REPO-007 for a file named as weights.
    fn weights(&mut self) -> Result<(), Stop> {
        let len = self.src.len();
        let want = len.min(u64::try_from(crate::detect::head::HEAD_LEN).unwrap_or(64));
        let mut head = vec![0u8; usize::try_from(want).unwrap_or(0)];
        self.src.read_exact_at(0, &mut head)?;
        let src = self.src;
        let magic = weights::head_magic(&head, len, |at| {
            if at.checked_add(4).is_none_or(|end| end > len) {
                return Ok(None);
            }
            let mut sig = [0u8; 4];
            src.read_exact_at(at, &mut sig)?;
            Ok::<_, SourceError>(Some(sig))
        })?;
        if let Some(m) = magic
            && weights::mismatch(self.name, m)
        {
            self.sink.push(
                "PM-REPO-007",
                evidence(weights::base_name(self.name), weights::magic_label(m)),
            );
        }
        Ok(())
    }
}

/// What `adapter_config.json` declares about the tensors.
struct AdapterSpec<'a> {
    rank: Option<u64>,
    /// `rank_pattern`: module name to rank.
    pattern: Vec<(&'a str, u64)>,
    /// `target_modules` when it is a list (a string is a regular expression).
    modules: Option<Vec<&'a str>>,
    lora: bool,
}

impl<'a> AdapterSpec<'a> {
    fn of(obj: &'a Map<String, Value>) -> Self {
        let pattern = obj
            .get("rank_pattern")
            .and_then(Value::as_object)
            .map(|m| {
                m.iter()
                    .filter_map(|(k, v)| v.as_u64().map(|r| (k.as_str(), r)))
                    .collect()
            })
            .unwrap_or_default();
        Self {
            rank: obj.get("r").and_then(Value::as_u64),
            pattern,
            modules: obj
                .get("target_modules")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect()),
            lora: obj
                .get("peft_type")
                .and_then(Value::as_str)
                .is_some_and(|t| t.eq_ignore_ascii_case("lora")),
        }
    }

    /// The rank declared for a tensor: its `rank_pattern` entry, else `r`.
    fn expected(&self, name: &str) -> Option<u64> {
        self.pattern
            .iter()
            .find(|(k, _)| name.contains(&format!(".{k}.")) || name.ends_with(k))
            .map(|(_, r)| *r)
            .or(self.rank)
    }

    /// Evidence of the first inconsistency of a LoRA tensor with the config.
    fn problem(&self, t: &AdapterTensor, side: usize) -> Option<Evidence> {
        if let (Some(want), Some(have)) = (self.expected(&t.name), t.shape.get(side).copied())
            && want != have
        {
            return Some(
                Evidence::default()
                    .with_tensor(&t.name)
                    .with_key("r")
                    .with_excerpt(format!("declared rank {want}, tensor rank {have}").as_bytes()),
            );
        }
        let list = self.modules.as_ref().filter(|l| !l.is_empty())?;
        let dotted = format!(".{}.", t.name);
        if list.iter().any(|m| dotted.contains(&format!(".{m}."))) {
            return None;
        }
        Some(
            Evidence::default()
                .with_tensor(&t.name)
                .with_key("target_modules")
                .with_excerpt(b"tensor names no declared target module"),
        )
    }
}

/// Whether `c` hides or reorders text: bidi controls, zero-width and format
/// characters, the tag block, and control characters other than line breaks
/// and tabs.
pub(crate) const fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{0}'..='\u{8}'
            | '\u{B}'
            | '\u{E}'..='\u{1F}'
            | '\u{7F}'..='\u{9F}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// The dimension of a LoRA tensor that holds the rank
/// (`lora_A` is `[r, in]`, `lora_B` is `[out, r]`).
fn lora_side(name: &str) -> Option<usize> {
    if name.contains("lora_A") {
        Some(0)
    } else if name.contains("lora_B") {
        Some(1)
    } else {
        None
    }
}

fn parse_json(bytes: &[u8]) -> Option<Value> {
    let bytes = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    serde_json::from_slice(bytes).ok()
}

/// A reference to code in another repository (`org/repo--module.Class`).
fn is_foreign(reference: &str) -> bool {
    reference.contains("--") || reference.contains('/')
}

/// `(class key, reference)` pairs of the `auto_map` object: strings, and the
/// strings of arrays (slow and fast tokenizer classes).
fn auto_map_refs(obj: &Map<String, Value>) -> Vec<(String, String)> {
    let mut refs = Vec::new();
    let Some(map) = obj.get("auto_map").and_then(Value::as_object) else {
        return refs;
    };
    for (key, value) in map {
        match value {
            Value::String(s) => refs.push((key.clone(), s.clone())),
            Value::Array(items) => {
                refs.extend(
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .map(|s| (key.clone(), s.to_owned())),
                );
            }
            _ => {}
        }
        if refs.len() >= LIST_CAP {
            break;
        }
    }
    refs.truncate(LIST_CAP);
    refs
}

/// Files of the folder that a config's `auto_map` names (`module.Class` is
/// `module.py`, `pkg.module.Class` is `pkg/module.py`); references to other
/// repositories name no local file.
fn referenced_files(configs: &[&[u8]]) -> BTreeSet<String> {
    let mut files = BTreeSet::new();
    for config in configs {
        let Some(Value::Object(obj)) = parse_json(config) else {
            continue;
        };
        for (_, reference) in auto_map_refs(&obj) {
            if is_foreign(&reference) {
                continue;
            }
            let module = reference.rsplit_once('.').map_or(reference.as_str(), |(m, _)| m);
            files.insert(format!("{}.py", module.replace('.', "/")));
        }
    }
    files
}
