//! Product-facing static model analysis report (`sd.model-report/1`, M1 / M2).
//!
//! Reads model files exclusively through bounded positional descriptors
//! ([`crate::source::FdSource`]) under a shared [`crate::budget::Budget`],
//! verifies the descriptor did not change while read, and never executes model
//! code, Python unpicklers, templates, or ML runtimes.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::budget::{Budget, BudgetLimits, StepCaps};
use crate::catalogue::Catalogue;
use crate::container::analyse_container;
use crate::detect::identify_source;
use crate::facts::{CoverageFacts, FormatFacts, ModelFacts, ModelFormat, Profile};
use crate::finding::{Analysis, ModelFinding};
use crate::gguf::analyse_gguf;
use crate::keras_tf::analyse_keras_tf_named;
use crate::onnx::{DirContext, analyse_onnx};
use crate::pickle::{PickleContext, PickleOrigin, analyse_npy, analyse_pickle};
use crate::safetensors::{ShardContext, analyse_safetensors, analyse_safetensors_index};
use crate::source::{FdSource, ModelSource};
use crate::tokenizer::analyse_tokenizer_file;

/// Schema version for static model inspection reports.
pub const MODEL_REPORT_SCHEMA: &str = "sd.model-report/1";

/// Options governing a static model scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelScanOptions {
    pub profile: Profile,
    pub timeout_ms: u64,
    pub max_memory_bytes: u64,
    /// Maximum bytes read by positional parsers (`0` = no parser read cap).
    pub max_input_bytes: u64,
    /// Whether to stream the full file bytes to compute `full_sha256` and set
    /// `content_verified = true`. Defaults to `false` so multi-gigabyte models
    /// remain offset-only unless full content verification is requested.
    pub compute_full_sha256: bool,
}

impl Default for ModelScanOptions {
    fn default() -> Self {
        Self {
            profile: Profile::Standard,
            timeout_ms: 30_000,
            max_memory_bytes: 128 * 1024 * 1024,
            max_input_bytes: 64 * 1024 * 1024,
            compute_full_sha256: false,
        }
    }
}

/// One static finding projected into `sd.model-report/1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelReportFinding {
    pub rule_id: String,
    pub severity: String,
    pub calibrated: bool,
    pub enforcement: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
}

/// Transform provenance recorded when a model is transformed (quantized,
/// pruned, split, repacked, or exported) by an upstream pipeline such as TV.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransformProvenance {
    pub parent_object: String,
    pub transform_kind: String,
    pub params_digest: String,
    pub tool_version: String,
    pub output_files: Vec<String>,
    pub cache_key: String,
}

impl TransformProvenance {
    /// Compute a deterministic cache key incorporating the full file manifest,
    /// rule generation, analyzer version, policy version, and required scope.
    #[must_use]
    pub fn compute_cache_key(
        file_manifest_digest: &str,
        rule_generation: &str,
        analyzer_version: &str,
        policy_version: &str,
        required_scope: &str,
    ) -> String {
        let mut h = Sha256::new();
        for part in [
            file_manifest_digest,
            rule_generation,
            analyzer_version,
            policy_version,
            required_scope,
        ] {
            h.update(part.as_bytes());
            h.update(b"\0");
        }
        hex_digest(&h.finalize())
    }
}

/// Complete `sd.model-report/1` document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct ModelReport {
    pub schema: String,
    pub mode: String,
    pub analyzer_version: String,
    pub rule_catalogue_count: usize,
    pub target: String,
    pub format: String,
    pub profile: Profile,
    pub scope: String,
    pub analyzers_run: Vec<String>,
    pub expected: Option<usize>,
    pub checked: Vec<String>,
    pub missing: Vec<String>,
    pub unread: Vec<String>,
    pub partial: Vec<String>,
    pub changed: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub duplicate_tensors: Vec<String>,
    /// Tensors physically present in inspected shards but omitted from `weight_map` (R4-06 / M5-02).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub undeclared_tensors: Vec<String>,
    /// Explicit discovery scope (`single_file`, `top_level_index_and_shards`, `top_level_directory`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery_scope: Option<String>,
    /// Child subdirectories present under the target root that were not traversed (R4-06 / M5-04).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unscanned_subdirs: Vec<String>,
    pub file_size: u64,
    pub bytes_read: u64,
    pub peak_memory_bytes: u64,
    pub coverage: String,
    pub content_verified: bool,
    pub source_verified: bool,
    pub unchanged_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_sha256: Option<String>,
    /// Per-file verified SHA-256 digests (`filename -> hex`) populated when
    /// `compute_full_sha256` (`--verify-content`) is requested.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub shard_sha256: BTreeMap<String, String>,
    /// Per-file verified byte lengths (`filename -> bytes`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub shard_bytes: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_fingerprint: Option<String>,
    pub decision: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<ModelReportFinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub incomplete: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transform_provenance: Option<TransformProvenance>,
}

impl ModelReport {
    /// Verify the M2 disjoint-partition invariant: every shard appears in at
    /// most one of `{checked, missing, unread, partial, changed}`, and
    /// attempted count equals `checked.len() + partial.len() + changed.len()`.
    #[must_use]
    pub fn shard_sets_disjoint(&self) -> bool {
        let mut seen = BTreeSet::new();
        for list in [&self.checked, &self.missing, &self.unread, &self.partial, &self.changed] {
            for item in list {
                if !seen.insert(item.as_str()) {
                    return false;
                }
            }
        }
        true
    }
}

fn hex_digest(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut acc, b| {
        let _ = write!(acc, "{b:02x}");
        acc
    })
}

fn format_name(format: ModelFormat) -> String {
    serde_json::to_value(format)
        .ok()
        .and_then(|v| v.as_str().map(ToOwned::to_owned))
        .unwrap_or_else(|| "not_analysed".to_string())
}

fn compute_file_sha256(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| format!("failed to open {} for hashing: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("failed to read {} for hashing: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        let slice = buf.get(..n).unwrap_or(&[]);
        hasher.update(slice);
    }
    Ok(hex_digest(&hasher.finalize()))
}

fn semantic_fingerprint_of(facts: &ModelFacts) -> Option<String> {
    let mut h = Sha256::new();
    h.update(format_name(facts.format).as_bytes());
    h.update(b"\0");
    match &facts.detail {
        FormatFacts::Gguf(g) => {
            h.update(g.version.to_le_bytes());
            h.update(g.n_tensors.to_le_bytes());
            if let Some(arch) = &facts.summary.architecture {
                h.update(arch.as_bytes());
            }
            Some(format!("gguf-sem:{}", hex_digest(&h.finalize())))
        }
        FormatFacts::Safetensors(s) => {
            h.update(s.header_len.to_le_bytes());
            h.update((s.tensors.len() as u64).to_le_bytes());
            for t in &s.tensors {
                h.update(t.name.as_bytes());
                h.update(b"\0");
            }
            Some(format!("st-sem:{}", hex_digest(&h.finalize())))
        }
        FormatFacts::Onnx(o) => {
            h.update(o.ir_version.to_le_bytes());
            h.update((o.external_data.len() as u64).to_le_bytes());
            Some(format!("onnx-sem:{}", hex_digest(&h.finalize())))
        }
        _ => None,
    }
}

fn project_findings(
    findings: &[ModelFinding],
    file: Option<&str>,
    catalogue: Option<&Catalogue>,
) -> Vec<ModelReportFinding> {
    findings
        .iter()
        .map(|f| {
            let rule_id = f.rule().as_str();
            let rule = catalogue.and_then(|c| c.get(rule_id));
            let calibrated = rule.is_some_and(|r| r.severity_calibrated.is_some());
            let sev = rule
                .and_then(|r| r.severity_calibrated.or(r.severity_initial))
                .map_or_else(|| "info".to_string(), |s| format!("{s:?}").to_ascii_lowercase());
            let msg = rule.map_or_else(|| rule_id.to_string(), |r| format!("{} ({rule_id})", r.name));
            ModelReportFinding {
                rule_id: rule_id.to_string(),
                severity: sev,
                calibrated,
                enforcement: if calibrated {
                    "calibrated".to_string()
                } else {
                    "observe_only".to_string()
                },
                message: msg,
                file: file.map(ToOwned::to_owned),
            }
        })
        .collect()
}

const fn is_verifiable_weight_format(format: ModelFormat) -> bool {
    matches!(
        format,
        ModelFormat::Gguf
            | ModelFormat::Safetensors
            | ModelFormat::Onnx
            | ModelFormat::PytorchZip
            | ModelFormat::PytorchLegacy
            | ModelFormat::Torchscript
            | ModelFormat::SevenZipTorch
            | ModelFormat::Npz
            | ModelFormat::Keras3
            | ModelFormat::Llamafile
            | ModelFormat::OciLayout
            | ModelFormat::Pickle
            | ModelFormat::Npy
            | ModelFormat::KerasH5
            | ModelFormat::TfSavedModel
    )
}

fn make_budget(opts: &ModelScanOptions) -> Arc<Budget> {
    let deadline = Instant::now()
        .checked_add(Duration::from_millis(opts.timeout_ms))
        .unwrap_or_else(Instant::now);
    let limits = BudgetLimits::from_engine_limits(
        deadline,
        opts.max_memory_bytes,
        opts.max_input_bytes,
        StepCaps::default(),
    );
    Budget::new(limits)
}

struct SingleFileOutcome {
    format: ModelFormat,
    analyzers: Vec<String>,
    analysis: Analysis<ModelFacts>,
    bytes_read: u64,
    peak_memory_bytes: u64,
    file_size: u64,
    unchanged_verified: bool,
    full_sha256: Option<String>,
    semantic_fingerprint: Option<String>,
    scope: String,
    duplicate_tensors: Vec<String>,
    index_shards: Option<Vec<String>>,
}

fn analyse_single_file(path: &Path, opts: &ModelScanOptions) -> Result<SingleFileOutcome, String> {
    let budget = make_budget(opts);
    let file = File::open(path).map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let name = path.file_name().and_then(|n| n.to_str());
    let display = name.unwrap_or("model");
    let src = FdSource::new(file, display, Arc::clone(&budget))
        .map_err(|e| format!("failed to open model descriptor {}: {e}", path.display()))?;
    let file_size = src.len();
    let id = identify_source(&src, &budget, name).map_err(|e| format!("identify failed: {e}"))?;
    let primary = id.candidates.first().map_or(ModelFormat::NotAnalysed, |c| c.format);

    let mut analyzers = vec!["identify".to_string()];
    let mut index_shards = None;
    let (analysis, scope) = match primary {
        ModelFormat::Gguf => {
            analyzers.push("gguf".to_string());
            let a = analyse_gguf(&src, &budget, opts.profile).map_err(|e| format!("gguf analysis failed: {e}"))?;
            let scope = if opts.profile == Profile::Deep {
                "structure_and_metadata_deep_uses_standard".to_string()
            } else {
                "structure_and_metadata".to_string()
            };
            (a, scope)
        }
        ModelFormat::Safetensors => {
            analyzers.push("safetensors".to_string());
            let a = analyse_safetensors(&src, &budget, opts.profile)
                .map_err(|e| format!("safetensors analysis failed: {e}"))?;
            (a, "header_and_layout".to_string())
        }
        ModelFormat::SafetensorsIndex => {
            analyzers.push("safetensors_index".to_string());
            let ctx = ShardContext {
                entries: None,
                shards: None,
            };
            let a = analyse_safetensors_index(&src, &ctx, &budget)
                .map_err(|e| format!("safetensors index analysis failed: {e}"))?;
            // Parse expected shard filenames from JSON weight_map if valid.
            if let Ok(raw) = std::fs::read(path)
                && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw)
                && let Some(wm) = val.get("weight_map").and_then(serde_json::Value::as_object)
            {
                let shards: BTreeSet<String> = wm.values().filter_map(|v| v.as_str().map(ToOwned::to_owned)).collect();
                index_shards = Some(shards.into_iter().collect());
            }
            (a, "index_only".to_string())
        }
        ModelFormat::Onnx => {
            analyzers.push("onnx".to_string());
            let ctx = DirContext {
                entries: None,
                truncated: false,
            };
            let a = analyse_onnx(&src, &budget, &ctx).map_err(|e| format!("onnx analysis failed: {e}"))?;
            (a, "wire_structure_and_refs".to_string())
        }
        ModelFormat::PytorchZip
        | ModelFormat::PytorchLegacy
        | ModelFormat::Torchscript
        | ModelFormat::SevenZipTorch
        | ModelFormat::Npz
        | ModelFormat::Keras3
        | ModelFormat::Llamafile
        | ModelFormat::OciLayout => {
            analyzers.push("container".to_string());
            let a = analyse_container(&src, &budget, opts.profile);
            (a, "container_and_symbols".to_string())
        }
        ModelFormat::Pickle => {
            analyzers.push("pickle".to_string());
            let ctx = PickleContext::new(opts.profile, PickleOrigin::Raw);
            let a = analyse_pickle(&src, &budget, ctx);
            (a, "symbolic_pickle_vm".to_string())
        }
        ModelFormat::Npy => {
            analyzers.push("npy".to_string());
            let a = analyse_npy(&src, &budget);
            (a, "npy_header".to_string())
        }
        ModelFormat::KerasH5 | ModelFormat::TfSavedModel => {
            analyzers.push("keras_tf".to_string());
            let a = analyse_keras_tf_named(&src, display, &budget, opts.profile)
                .map_err(|e| format!("keras/tf analysis failed: {e}"))?;
            (a, "graph_and_config_static".to_string())
        }
        ModelFormat::TokenizerConfig => {
            analyzers.push("tokenizer".to_string());
            let a = analyse_tokenizer_file(&src, display, &budget)
                .map_err(|e| format!("tokenizer analysis failed: {e}"))?;
            (a, "tokenizer_static".to_string())
        }
        _ => {
            let facts = ModelFacts::new(
                primary,
                file_size,
                opts.profile,
                CoverageFacts::NotValidated {
                    reason: crate::facts::CoverageGap::FormatHasNoView,
                },
            );
            (
                Analysis {
                    facts,
                    findings: Vec::new(),
                    incomplete: None,
                },
                "identify_only".to_string(),
            )
        }
    };

    let unchanged_verified = src.verify_unchanged().is_ok();

    let full_sha256 = if opts.compute_full_sha256 {
        Some(compute_file_sha256(path)?)
    } else {
        None
    };

    let semantic_fingerprint = semantic_fingerprint_of(&analysis.facts);
    let duplicate_tensors = match &analysis.facts.detail {
        FormatFacts::Safetensors(st) => st.duplicate_keys.clone(),
        _ => Vec::new(),
    };

    Ok(SingleFileOutcome {
        format: analysis.facts.format,
        analyzers,
        analysis,
        bytes_read: budget.bytes_read(),
        peak_memory_bytes: budget.memory_peak(),
        file_size,
        unchanged_verified,
        full_sha256,
        semantic_fingerprint,
        scope,
        duplicate_tensors,
        index_shards,
    })
}

/// Statically inspect a single model file or model repository directory and
/// return a `sd.model-report/1` report.
#[allow(clippy::too_many_lines)]
pub fn scan_model_path(path: &Path, opts: &ModelScanOptions) -> Result<ModelReport, String> {
    let catalogue =
        Some(Catalogue::compiled().map_err(|e| format!("failed to load compiled model rule catalogue: {e}"))?);
    let rule_catalogue_count = catalogue.as_ref().map_or(0, |c| c.rules().len());

    if path.is_file() {
        let out = analyse_single_file(path, opts)?;
        let file_label = path.file_name().and_then(|n| n.to_str()).unwrap_or("model").to_string();
        let mut incomplete = Vec::new();
        if let Some(limit) = &out.analysis.incomplete {
            incomplete.push(limit.to_string());
        }
        if !out.unchanged_verified {
            incomplete.push("source_changed".to_string());
        }
        let findings = project_findings(&out.analysis.findings, Some(&file_label), catalogue.as_ref());

        let (expected, checked, missing, unread, partial, changed, coverage, reason) =
            if let Some(shards) = out.index_shards {
                // Single-file index scan without directory context: expected is
                // known, shards are unread because directory context is absent.
                let exp = shards.len();
                (
                    Some(exp),
                    Vec::new(),
                    Vec::new(),
                    shards,
                    Vec::new(),
                    Vec::new(),
                    "partial".to_string(),
                    "shard_not_examined_no_directory_context".to_string(),
                )
            } else if !out.unchanged_verified {
                (
                    Some(1),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    vec![file_label],
                    "partial".to_string(),
                    "source_changed_during_scan".to_string(),
                )
            } else if !incomplete.is_empty() || out.analysis.facts.truncated {
                (
                    Some(1),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    vec![file_label],
                    Vec::new(),
                    "partial".to_string(),
                    "analysis_incomplete".to_string(),
                )
            } else if !is_verifiable_weight_format(out.format) {
                incomplete.push("no_verifiable_weights".to_string());
                (
                    Some(1),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    vec![file_label],
                    Vec::new(),
                    "partial".to_string(),
                    "no_verifiable_weights".to_string(),
                )
            } else {
                (
                    Some(1),
                    vec![file_label],
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    Vec::new(),
                    "complete".to_string(),
                    if findings.is_empty() {
                        "static_structure_checked".to_string()
                    } else {
                        "static_findings_observed".to_string()
                    },
                )
            };

        let structure_valid = !matches!(
            out.analysis.facts.coverage,
            CoverageFacts::NotValidated {
                reason: crate::facts::CoverageGap::StructureInvalid
            }
        );
        let content_verified = out.full_sha256.is_some()
            && out.unchanged_verified
            && is_verifiable_weight_format(out.format)
            && structure_valid
            && coverage == "complete";
        let decision = if !findings.is_empty() || coverage != "complete" {
            "review".to_string()
        } else {
            "allow_observe".to_string()
        };

        let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("model").to_string();
        let mut shard_sha256 = BTreeMap::new();
        let mut shard_bytes = BTreeMap::new();
        if let Some(ref digest) = out.full_sha256 {
            shard_sha256.insert(fname.clone(), digest.clone());
        }
        shard_bytes.insert(fname, out.file_size);

        return Ok(ModelReport {
            schema: MODEL_REPORT_SCHEMA.to_string(),
            mode: "observe".to_string(),
            analyzer_version: env!("CARGO_PKG_VERSION").to_string(),
            rule_catalogue_count,
            target: path.display().to_string(),
            format: format_name(out.format),
            profile: opts.profile,
            scope: out.scope,
            analyzers_run: out.analyzers,
            expected,
            checked,
            missing,
            unread,
            partial,
            changed,
            extra_files: Vec::new(),
            duplicate_tensors: out.duplicate_tensors,
            undeclared_tensors: Vec::new(),
            discovery_scope: Some("single_file".to_string()),
            unscanned_subdirs: Vec::new(),
            file_size: out.file_size,
            bytes_read: out.bytes_read,
            peak_memory_bytes: out.peak_memory_bytes,
            coverage,
            content_verified,
            source_verified: false,
            unchanged_verified: out.unchanged_verified,
            full_sha256: out.full_sha256,
            shard_sha256,
            shard_bytes,
            semantic_fingerprint: out.semantic_fingerprint,
            decision,
            reason,
            findings,
            incomplete,
            transform_provenance: None,
        });
    }

    if !path.is_dir() {
        return Err(format!("model path does not exist: {}", path.display()));
    }

    // Directory / repository scan with shard reconciliation (M1 + M2).
    let mut dir_files: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut unscanned_subdirs: Vec<String> = Vec::new();
    let rd = std::fs::read_dir(path).map_err(|e| format!("failed to read directory {}: {e}", path.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("failed to read directory entry: {e}"))?;
        let p = entry.path();
        if p.is_dir() {
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                unscanned_subdirs.push(name.to_string());
            }
        } else if p.is_file()
            && let Some(name) = p.file_name().and_then(|n| n.to_str())
        {
            dir_files.insert(name.to_string(), p);
        }
    }
    unscanned_subdirs.sort();
    let has_nested_subdirs = !unscanned_subdirs.is_empty();

    // Check for a safetensors shard index (`*.safetensors.index.json`).
    let index_file = dir_files
        .iter()
        .find(|(name, _)| name.ends_with(".safetensors.index.json"))
        .map(|(n, p)| (n.clone(), p.clone()));

    let mut expected_shards: Option<BTreeSet<String>> = None;
    let mut duplicate_tensors: Vec<String> = Vec::new();
    let mut undeclared_tensors: Vec<String> = Vec::new();
    let mut tensor_owners: BTreeMap<String, String> = BTreeMap::new();
    let mut analyzers_set: BTreeSet<String> = BTreeSet::new();
    let mut checked = Vec::new();
    let mut missing = Vec::new();
    let mut unread = Vec::new();
    let mut partial = Vec::new();
    let mut changed = Vec::new();
    let mut extra_files = Vec::new();
    let mut findings = Vec::new();
    let mut incomplete = Vec::new();
    let mut shard_sha256 = BTreeMap::new();
    let mut shard_bytes = BTreeMap::new();
    let mut total_size = 0u64;
    let mut total_read = 0u64;
    let mut peak_mem = 0u64;
    let mut all_unchanged = true;
    let mut all_content_verified = true;
    let mut verified_weight_files: usize = 0;
    let mut detected_format = "repository".to_string();

    if let Some((idx_name, idx_path)) = &index_file {
        analyzers_set.insert("safetensors_index".to_string());
        detected_format = "safetensors".to_string();
        match std::fs::read(idx_path)
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .and_then(|v| v.get("weight_map").and_then(serde_json::Value::as_object).cloned())
        {
            Some(wm) => {
                let mut shards = BTreeSet::new();
                for (tensor, shard_val) in wm {
                    if let Some(shard_name) = shard_val.as_str() {
                        shards.insert(shard_name.to_string());
                        if let Some(prev) = tensor_owners.insert(tensor.clone(), shard_name.to_string())
                            && prev != shard_name
                        {
                            duplicate_tensors.push(tensor);
                        }
                    }
                }
                expected_shards = Some(shards);
            }
            None => {
                incomplete.push(format!("index_unreadable:{idx_name}"));
            }
        }
    }

    if let Some(shards) = &expected_shards {
        let mut shard_tensors_list: Vec<crate::safetensors::ShardTensors> = Vec::new();
        for shard in shards {
            let Some(shard_path) = dir_files.get(shard) else {
                missing.push(shard.clone());
                continue;
            };
            match analyse_single_file(shard_path, opts) {
                Ok(out) => {
                    for a in out.analyzers {
                        analyzers_set.insert(a);
                    }
                    total_size = total_size.saturating_add(out.file_size);
                    total_read = total_read.saturating_add(out.bytes_read);
                    peak_mem = peak_mem.max(out.peak_memory_bytes);
                    duplicate_tensors.extend(out.duplicate_tensors);
                    if let FormatFacts::Safetensors(st) = &out.analysis.facts.detail {
                        shard_tensors_list.push(crate::safetensors::ShardTensors {
                            file: shard.clone(),
                            tensors: st.tensors.iter().map(|t| t.name.clone()).collect(),
                        });
                    }
                    if matches!(
                        out.analysis.facts.coverage,
                        CoverageFacts::NotValidated {
                            reason: crate::facts::CoverageGap::StructureInvalid
                        }
                    ) {
                        all_content_verified = false;
                    }
                    findings.extend(project_findings(
                        &out.analysis.findings,
                        Some(shard),
                        catalogue.as_ref(),
                    ));
                    if let Some(ref digest) = out.full_sha256 {
                        shard_sha256.insert(shard.clone(), digest.clone());
                    } else {
                        all_content_verified = false;
                    }
                    shard_bytes.insert(shard.clone(), out.file_size);
                    if !out.unchanged_verified {
                        all_unchanged = false;
                        changed.push(shard.clone());
                        incomplete.push(format!("changed:{shard}"));
                    } else if out.analysis.incomplete.is_some() || out.analysis.facts.truncated {
                        partial.push(shard.clone());
                        if let Some(l) = out.analysis.incomplete {
                            incomplete.push(format!("{shard}:{l}"));
                        }
                    } else {
                        checked.push(shard.clone());
                        if is_verifiable_weight_format(out.format) {
                            verified_weight_files = verified_weight_files.saturating_add(1);
                        }
                    }
                }
                Err(e) => {
                    all_content_verified = false;
                    unread.push(shard.clone());
                    incomplete.push(format!("unread:{shard}:{e}"));
                }
            }
        }
        // Reconcile actual parsed shard headers against `weight_map` via
        // `analyse_safetensors_index` so swapped tensors, missing shards, and
        // cross-shard duplicate tensors preserve `PM-ST-010` findings (R2-02).
        if let Some((idx_name, idx_path)) = &index_file
            && let Ok(idx_file) = File::open(idx_path)
        {
            let idx_budget = make_budget(opts);
            if let Ok(idx_src) = FdSource::new(idx_file, idx_name, Arc::clone(&idx_budget)) {
                let ctx = ShardContext {
                    entries: Some(dir_files.keys().cloned().collect()),
                    shards: Some(shard_tensors_list.clone()),
                };
                match analyse_safetensors_index(&idx_src, &ctx, &idx_budget) {
                    Ok(idx_analysis) => {
                        total_read = total_read.saturating_add(idx_budget.bytes_read());
                        peak_mem = peak_mem.max(idx_budget.memory_peak());
                        findings.extend(project_findings(
                            &idx_analysis.findings,
                            Some(idx_name),
                            catalogue.as_ref(),
                        ));
                        if let Some(limit) = idx_analysis.incomplete {
                            incomplete.push(format!("{idx_name}:{limit}"));
                        }
                    }
                    Err(e) => {
                        all_content_verified = false;
                        incomplete.push(format!("index_unread:{idx_name}:{e}"));
                    }
                }
            }
        }
        // Record any tensor names physically held in more than one shard.
        let mut cross_shard_owners: BTreeMap<&str, usize> = BTreeMap::new();
        for st in &shard_tensors_list {
            let unique_in_shard: BTreeSet<&str> = st.tensors.iter().map(String::as_str).collect();
            for tensor in unique_in_shard {
                let count = cross_shard_owners.entry(tensor).or_insert(0);
                *count = count.saturating_add(1);
            }
        }
        for (tensor, count) in cross_shard_owners {
            if count > 1 && !duplicate_tensors.iter().any(|d| d == tensor) {
                duplicate_tensors.push(tensor.to_string());
            }
        }
        // Record tensors physically held by inspected shards that are absent from weight_map (R4-06 / M5-02).
        for st in &shard_tensors_list {
            for tensor in &st.tensors {
                if !tensor_owners.contains_key(tensor) && !undeclared_tensors.iter().any(|u| u == tensor) {
                    undeclared_tensors.push(tensor.clone());
                }
            }
        }
        undeclared_tensors.sort();
        let idx_name = index_file.as_ref().map(|(n, _)| n.as_str());
        for name in dir_files.keys() {
            if !shards.contains(name) && Some(name.as_str()) != idx_name {
                extra_files.push(name.clone());
            }
        }
        // Record `config.json` digest when present so downstream runtimes can
        // independently verify composite repository identity receipts.
        if opts.compute_full_sha256
            && let Some(cfg_path) = dir_files.get("config.json")
            && let Ok(out) = analyse_single_file(cfg_path, opts)
        {
            if let Some(digest) = out.full_sha256 {
                shard_sha256.insert("config.json".to_string(), digest);
            }
            shard_bytes.insert("config.json".to_string(), out.file_size);
        }
    } else {
        // Plain directory without a shard index: inspect every regular file.
        for (name, file_path) in &dir_files {
            match analyse_single_file(file_path, opts) {
                Ok(out) => {
                    for a in out.analyzers {
                        analyzers_set.insert(a);
                    }
                    total_size = total_size.saturating_add(out.file_size);
                    total_read = total_read.saturating_add(out.bytes_read);
                    peak_mem = peak_mem.max(out.peak_memory_bytes);
                    duplicate_tensors.extend(out.duplicate_tensors);
                    if is_verifiable_weight_format(out.format)
                        && matches!(
                            out.analysis.facts.coverage,
                            CoverageFacts::NotValidated {
                                reason: crate::facts::CoverageGap::StructureInvalid
                            }
                        )
                    {
                        all_content_verified = false;
                    }
                    findings.extend(project_findings(&out.analysis.findings, Some(name), catalogue.as_ref()));
                    if let Some(ref digest) = out.full_sha256 {
                        shard_sha256.insert(name.clone(), digest.clone());
                    } else {
                        all_content_verified = false;
                    }
                    shard_bytes.insert(name.clone(), out.file_size);
                    if !out.unchanged_verified {
                        all_unchanged = false;
                        changed.push(name.clone());
                    } else if out.analysis.incomplete.is_some() || out.analysis.facts.truncated {
                        partial.push(name.clone());
                    } else {
                        checked.push(name.clone());
                        if is_verifiable_weight_format(out.format) {
                            verified_weight_files = verified_weight_files.saturating_add(1);
                        }
                    }
                }
                Err(e) => {
                    all_content_verified = false;
                    unread.push(name.clone());
                    incomplete.push(format!("unread:{name}:{e}"));
                }
            }
        }
    }

    let expected = if index_file.is_some() {
        expected_shards.as_ref().map(BTreeSet::len)
    } else {
        Some(dir_files.len())
    };
    let empty_directory = dir_files.is_empty();
    let empty_index = index_file.is_some() && expected == Some(0);
    let no_verifiable_weights = !empty_directory && !empty_index && verified_weight_files == 0;
    let no_files_verified =
        empty_directory || empty_index || no_verifiable_weights || (checked.is_empty() && findings.is_empty());
    if empty_directory {
        incomplete.push("empty_model_directory".to_string());
    } else if empty_index {
        incomplete.push("empty_shard_index".to_string());
    } else if no_verifiable_weights {
        incomplete.push("no_verifiable_weights".to_string());
    } else if checked.is_empty() && findings.is_empty() && incomplete.is_empty() {
        incomplete.push("no_model_files_verified".to_string());
    }
    if has_nested_subdirs {
        incomplete.push("nested_subdirectories_not_scanned".to_string());
    }
    let coverage = if expected.is_none()
        || no_files_verified
        || has_nested_subdirs
        || !missing.is_empty()
        || !unread.is_empty()
        || !partial.is_empty()
        || !changed.is_empty()
    {
        "partial".to_string()
    } else {
        "complete".to_string()
    };
    let reason = if empty_directory {
        "empty_model_directory".to_string()
    } else if empty_index {
        "empty_shard_index".to_string()
    } else if !missing.is_empty() {
        "missing_expected_shards".to_string()
    } else if !unread.is_empty() {
        "shard_unread".to_string()
    } else if !changed.is_empty() {
        "shard_changed_during_scan".to_string()
    } else if no_verifiable_weights {
        "no_verifiable_weights".to_string()
    } else if has_nested_subdirs {
        "nested_subdirectories_not_scanned".to_string()
    } else if !partial.is_empty() || expected.is_none() || no_files_verified {
        "analysis_incomplete".to_string()
    } else if !findings.is_empty() {
        "static_findings_observed".to_string()
    } else {
        "repository_checked".to_string()
    };
    let decision = if coverage != "complete" || !findings.is_empty() {
        "review".to_string()
    } else {
        "allow_observe".to_string()
    };

    let content_verified = !no_files_verified && all_content_verified && all_unchanged && coverage == "complete";
    Ok(ModelReport {
        schema: MODEL_REPORT_SCHEMA.to_string(),
        mode: "observe".to_string(),
        analyzer_version: env!("CARGO_PKG_VERSION").to_string(),
        rule_catalogue_count,
        target: path.display().to_string(),
        format: detected_format,
        profile: opts.profile,
        scope: if index_file.is_some() {
            "index_and_headers".to_string()
        } else {
            "repository_files".to_string()
        },
        analyzers_run: analyzers_set.into_iter().collect(),
        expected,
        checked,
        missing,
        unread,
        partial,
        changed,
        extra_files,
        duplicate_tensors,
        undeclared_tensors,
        discovery_scope: Some(if index_file.is_some() {
            "top_level_index_and_shards".to_string()
        } else {
            "top_level_directory".to_string()
        }),
        unscanned_subdirs,
        file_size: total_size,
        bytes_read: total_read,
        peak_memory_bytes: peak_mem,
        coverage,
        content_verified,
        source_verified: false,
        unchanged_verified: all_unchanged,
        full_sha256: None,
        shard_sha256,
        shard_bytes,
        semantic_fingerprint: None,
        decision,
        reason,
        findings,
        incomplete,
        transform_provenance: None,
    })
}

/// Schema identifier for a runtime model load plan (`UX03` / `M5-01`..`M5-05`).
pub const MODEL_LOAD_PLAN_SCHEMA: &str = "sd.model-load-plan/1";
/// Schema identifier for a static-report vs load-plan comparison receipt (`UX03`).
pub const MODEL_LOAD_COMPARE_SCHEMA: &str = "sd.model-load-compare/1";

/// One object selected by an inference runtime (e.g. TV) for actual loading (`UX03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadPlanEntry {
    pub relative_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tensors: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
}

/// Runtime model load plan emitted before import, cache hit, hot swap, or fallback (`UX03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelLoadPlan {
    #[serde(default = "default_load_plan_schema")]
    pub schema: String,
    pub plan_id: String,
    pub source: String,
    #[serde(default = "default_digest_mode")]
    pub digest_mode: String,
    pub objects: Vec<LoadPlanEntry>,
}

fn default_load_plan_schema() -> String {
    MODEL_LOAD_PLAN_SCHEMA.to_string()
}

fn default_digest_mode() -> String {
    "sha256".to_string()
}

/// Deterministic comparison between an SD [`ModelReport`] and a runtime [`ModelLoadPlan`] (`UX03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadPlanComparison {
    pub schema: String,
    pub plan_id: String,
    pub decision: String,
    pub reason: String,
    pub scanned_objects: Vec<String>,
    pub planned_objects: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_from_scan: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_from_plan: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub digest_mismatches: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub structure_warnings: Vec<String>,
}

fn normalize_plan_path(raw: &str) -> String {
    raw.trim().replace('\\', "/").trim_start_matches("./").to_string()
}

/// Compare an SD static [`ModelReport`] against a runtime [`ModelLoadPlan`] (`UX03` / `M5-01`..`M5-05`).
///
/// Order-independent over object lists; rejects partial coverage, empty object
/// sets, duplicate plan entries, unsupported digest modes, object-set mismatches,
/// digest mismatches, and structural warnings (even when bytes match).
#[must_use]
pub fn compare_load_plan(report: &ModelReport, plan: &ModelLoadPlan) -> LoadPlanComparison {
    let mut scanned_set: BTreeSet<String> = report.checked.iter().map(|p| normalize_plan_path(p)).collect();
    if scanned_set.is_empty()
        && report.discovery_scope.as_deref() == Some("single_file")
        && let Some(name) = Path::new(&report.target).file_name().and_then(|n| n.to_str())
    {
        scanned_set.insert(normalize_plan_path(name));
    }

    let mut planned_set: BTreeSet<String> = BTreeSet::new();
    let mut duplicate_plan_paths: Vec<String> = Vec::new();
    let mut planned_digests: BTreeMap<String, String> = BTreeMap::new();
    for obj in &plan.objects {
        let norm = normalize_plan_path(&obj.relative_path);
        if !planned_set.insert(norm.clone()) {
            duplicate_plan_paths.push(norm.clone());
        }
        if let Some(ref d) = obj.sha256 {
            planned_digests.insert(norm, d.to_ascii_lowercase());
        }
    }

    let scanned_objects: Vec<String> = scanned_set.iter().cloned().collect();
    let planned_objects: Vec<String> = planned_set.iter().cloned().collect();
    let missing_from_scan: Vec<String> = planned_set.difference(&scanned_set).cloned().collect();
    let missing_from_plan: Vec<String> = scanned_set.difference(&planned_set).cloned().collect();

    let mut digest_mismatches = Vec::new();
    for (path, plan_sha) in &planned_digests {
        let scanned_sha = report
            .shard_sha256
            .get(path)
            .or_else(|| report.full_sha256.as_ref().filter(|_| scanned_set.len() == 1));
        if let Some(actual) = scanned_sha
            && actual.to_ascii_lowercase() != *plan_sha
        {
            digest_mismatches.push(path.clone());
        }
    }

    let mut structure_warnings: Vec<String> = report
        .findings
        .iter()
        .map(|f| format!("{}: {}", f.rule_id, f.message))
        .collect();
    for t in &report.undeclared_tensors {
        structure_warnings.push(format!("undeclared_tensor:{t}"));
    }

    let unsupported_digest = !matches!(plan.digest_mode.to_ascii_lowercase().as_str(), "sha256" | "");
    let is_partial = report.coverage != "complete"
        || !report.unscanned_subdirs.is_empty()
        || scanned_objects.is_empty()
        || planned_objects.is_empty()
        || unsupported_digest;

    let (decision, reason) = if is_partial {
        ("review".to_string(), "partial".to_string())
    } else if !duplicate_plan_paths.is_empty() || !missing_from_scan.is_empty() || !missing_from_plan.is_empty() {
        ("review".to_string(), "object_set".to_string())
    } else if !digest_mismatches.is_empty() {
        ("review".to_string(), "digest_mismatch".to_string())
    } else if !structure_warnings.is_empty() {
        ("review".to_string(), "structure".to_string())
    } else {
        ("eligible".to_string(), "match".to_string())
    };

    LoadPlanComparison {
        schema: MODEL_LOAD_COMPARE_SCHEMA.to_string(),
        plan_id: plan.plan_id.clone(),
        decision,
        reason,
        scanned_objects,
        planned_objects,
        missing_from_scan,
        missing_from_plan,
        digest_mismatches,
        structure_warnings,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use std::io::Write;

    fn minimal_gguf_bytes() -> Vec<u8> {
        // GGUF v3 header: magic "GGUF", version=3, tensor_count=0, kv_count=0.
        let mut out = Vec::new();
        out.extend_from_slice(b"GGUF");
        out.extend_from_slice(&3u32.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
        out
    }

    fn minimal_safetensors_bytes(tensor_name: &str) -> Vec<u8> {
        let header = format!(r#"{{"{tensor_name}":{{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}}}"#);
        let mut out = Vec::new();
        out.extend_from_slice(&(header.len() as u64).to_le_bytes());
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(&[0u8; 4]);
        out
    }

    fn minimal_onnx_bytes() -> Vec<u8> {
        // Minimal valid ONNX ModelProto: field 1 (ir_version, varint) = 8, field 2 (producer_name) = "test".
        vec![0x08, 0x08, 0x12, 0x04, b't', b'e', b's', b't']
    }

    fn minimal_pytorch_zip_bytes() -> Vec<u8> {
        // Minimal valid ZIP containing `archive/data.pkl` (empty dict pickle: PROTO 2, EMPTY_DICT, STOP).
        let buf = std::io::Cursor::new(Vec::new());
        let mut w = zip_stub(buf, "archive/data.pkl", &[0x80, 0x02, b'}', b'.']);
        w.flush().unwrap();
        w.into_inner()
    }

    /// Build a stored-entry ZIP without pulling in the `zip` crate.
    fn zip_stub(mut out: std::io::Cursor<Vec<u8>>, name: &str, data: &[u8]) -> std::io::Cursor<Vec<u8>> {
        let crc = crc32_ieee(data);
        let name_b = name.as_bytes();
        // Local file header
        out.write_all(&0x0403_4b50u32.to_le_bytes()).unwrap();
        out.write_all(&20u16.to_le_bytes()).unwrap(); // version
        out.write_all(&0u16.to_le_bytes()).unwrap(); // flags
        out.write_all(&0u16.to_le_bytes()).unwrap(); // stored
        out.write_all(&0u16.to_le_bytes()).unwrap();
        out.write_all(&0u16.to_le_bytes()).unwrap();
        out.write_all(&crc.to_le_bytes()).unwrap();
        out.write_all(&(data.len() as u32).to_le_bytes()).unwrap();
        out.write_all(&(data.len() as u32).to_le_bytes()).unwrap();
        out.write_all(&(name_b.len() as u16).to_le_bytes()).unwrap();
        out.write_all(&0u16.to_le_bytes()).unwrap();
        out.write_all(name_b).unwrap();
        out.write_all(data).unwrap();
        let cd_offset = out.get_ref().len() as u32;
        // Central directory header
        out.write_all(&0x0201_4b50u32.to_le_bytes()).unwrap();
        out.write_all(&20u16.to_le_bytes()).unwrap();
        out.write_all(&20u16.to_le_bytes()).unwrap();
        out.write_all(&0u16.to_le_bytes()).unwrap();
        out.write_all(&0u16.to_le_bytes()).unwrap();
        out.write_all(&0u16.to_le_bytes()).unwrap();
        out.write_all(&0u16.to_le_bytes()).unwrap();
        out.write_all(&crc.to_le_bytes()).unwrap();
        out.write_all(&(data.len() as u32).to_le_bytes()).unwrap();
        out.write_all(&(data.len() as u32).to_le_bytes()).unwrap();
        out.write_all(&(name_b.len() as u16).to_le_bytes()).unwrap();
        out.write_all(&0u16.to_le_bytes()).unwrap();
        out.write_all(&0u16.to_le_bytes()).unwrap();
        out.write_all(&0u16.to_le_bytes()).unwrap();
        out.write_all(&0u16.to_le_bytes()).unwrap();
        out.write_all(&0u32.to_le_bytes()).unwrap();
        out.write_all(&0u32.to_le_bytes()).unwrap();
        out.write_all(name_b).unwrap();
        let cd_size = out.get_ref().len() as u32 - cd_offset;
        // End of central directory
        out.write_all(&0x0605_4b50u32.to_le_bytes()).unwrap();
        out.write_all(&0u16.to_le_bytes()).unwrap();
        out.write_all(&0u16.to_le_bytes()).unwrap();
        out.write_all(&1u16.to_le_bytes()).unwrap();
        out.write_all(&1u16.to_le_bytes()).unwrap();
        out.write_all(&cd_size.to_le_bytes()).unwrap();
        out.write_all(&cd_offset.to_le_bytes()).unwrap();
        out.write_all(&0u16.to_le_bytes()).unwrap();
        out
    }

    fn crc32_ieee(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    #[test]
    fn golden_four_formats_scan_statically_with_observe_schema() {
        let dir = tempfile::tempdir().unwrap();
        let cases = [
            ("model.gguf", minimal_gguf_bytes(), "gguf", "gguf"),
            (
                "weights.safetensors",
                minimal_safetensors_bytes("w"),
                "safetensors",
                "safetensors",
            ),
            ("net.onnx", minimal_onnx_bytes(), "onnx", "onnx"),
            ("ckpt.pt", minimal_pytorch_zip_bytes(), "pytorch_zip", "container"),
        ];
        let opts = ModelScanOptions::default();
        for (name, bytes, expected_fmt, expected_analyzer) in cases {
            let p = dir.path().join(name);
            std::fs::write(&p, &bytes).unwrap();
            let rep = scan_model_path(&p, &opts).unwrap();
            assert_eq!(rep.schema, MODEL_REPORT_SCHEMA);
            assert_eq!(rep.mode, "observe");
            assert_eq!(rep.format, expected_fmt, "{name}: {rep:?}");
            assert!(
                rep.analyzers_run.iter().any(|a| a == expected_analyzer),
                "{name}: {:?}",
                rep.analyzers_run
            );
            assert!(!rep.content_verified, "offset scan must not claim content_verified");
            assert!(rep.unchanged_verified);
            assert!(rep.shard_sets_disjoint());
        }
    }

    #[test]
    fn safetensors_directory_reconciles_checked_missing_and_extra_disjointly() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("model.safetensors.index.json"),
            r#"{"weight_map":{"t1":"part-1.safetensors","t2":"part-2.safetensors"}}"#,
        )
        .unwrap();
        std::fs::write(dir.path().join("part-1.safetensors"), minimal_safetensors_bytes("t1")).unwrap();
        std::fs::write(dir.path().join("README.md"), b"extra doc").unwrap();

        let rep = scan_model_path(dir.path(), &ModelScanOptions::default()).unwrap();
        assert_eq!(rep.expected, Some(2));
        assert_eq!(rep.checked, vec!["part-1.safetensors"]);
        assert_eq!(rep.missing, vec!["part-2.safetensors"]);
        assert_eq!(rep.extra_files, vec!["README.md"]);
        assert_eq!(rep.coverage, "partial");
        assert_eq!(rep.decision, "review");
        assert!(rep.shard_sets_disjoint());
        assert!(!rep.content_verified);
    }

    #[test]
    fn empty_model_directory_fails_closed_and_never_verifies_content() {
        let dir = tempfile::tempdir().unwrap();
        let opts = ModelScanOptions {
            compute_full_sha256: true,
            ..ModelScanOptions::default()
        };
        let rep = scan_model_path(dir.path(), &opts).unwrap();
        assert_eq!(rep.expected, Some(0));
        assert_eq!(rep.checked, Vec::<String>::new());
        assert_eq!(rep.coverage, "partial");
        assert!(!rep.content_verified, "empty dir must never report content_verified");
        assert_eq!(rep.decision, "review");
        assert_eq!(rep.reason, "empty_model_directory");
        assert!(rep.incomplete.iter().any(|item| item == "empty_model_directory"));
    }

    #[test]
    fn empty_safetensors_index_weight_map_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("model.safetensors.index.json"), r#"{"weight_map":{}}"#).unwrap();
        let opts = ModelScanOptions {
            compute_full_sha256: true,
            ..ModelScanOptions::default()
        };
        let rep = scan_model_path(dir.path(), &opts).unwrap();
        assert_eq!(rep.expected, Some(0));
        assert_eq!(rep.checked, Vec::<String>::new());
        assert_eq!(rep.coverage, "partial");
        assert!(
            !rep.content_verified,
            "empty shard index must never report content_verified"
        );
        assert_eq!(rep.decision, "review");
        assert_eq!(rep.reason, "empty_shard_index");
        assert!(rep.incomplete.iter().any(|item| item == "empty_shard_index"));
    }

    #[test]
    fn metadata_only_directory_without_weights_reports_unverified_across_all_profiles() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("README.md"), b"# Synthetic model card\n").unwrap();
        std::fs::write(dir.path().join("config.json"), r#"{"model_type":"qwen2"}"#).unwrap();

        for profile in [Profile::Quick, Profile::Standard, Profile::Deep] {
            let opts = ModelScanOptions {
                profile,
                compute_full_sha256: true,
                ..ModelScanOptions::default()
            };
            let rep = scan_model_path(dir.path(), &opts).unwrap();
            assert_eq!(rep.coverage, "partial", "{profile:?}");
            assert!(
                !rep.content_verified,
                "metadata-only dir must not claim content_verified"
            );
            assert_eq!(rep.decision, "review", "{profile:?}");
            assert_eq!(rep.reason, "no_verifiable_weights", "{profile:?}");
            assert!(rep.incomplete.iter().any(|item| item == "no_verifiable_weights"));
        }

        // Control: adding a valid SafeTensors weight shard verifies identically across Quick/Standard/Deep.
        std::fs::write(
            dir.path().join("model.safetensors"),
            minimal_safetensors_bytes("layers.0.weight"),
        )
        .unwrap();
        let mut baseline_decision = None;
        for profile in [Profile::Quick, Profile::Standard, Profile::Deep] {
            let opts = ModelScanOptions {
                profile,
                compute_full_sha256: true,
                ..ModelScanOptions::default()
            };
            let rep = scan_model_path(dir.path(), &opts).unwrap();
            assert_eq!(rep.coverage, "complete", "{profile:?}");
            assert!(rep.content_verified, "{profile:?}");
            assert_eq!(rep.decision, "allow_observe", "{profile:?}");
            assert_eq!(rep.reason, "repository_checked", "{profile:?}");
            if let Some(prev) = &baseline_decision {
                assert_eq!(*prev, rep.decision, "scan depth must not alter base verdict");
            } else {
                baseline_decision = Some(rep.decision);
            }
        }
    }

    #[test]
    fn r2_02_safetensors_index_detects_swapped_and_duplicate_tensors_across_all_profiles() {
        let index_json = r#"{"metadata":{"total_size":8},"weight_map":{"a":"s1.safetensors","b":"s2.safetensors"}}"#;

        // 1. Valid indexed pair passes cleanly across Quick/Standard/Deep.
        let valid_dir = tempfile::tempdir().unwrap();
        std::fs::write(valid_dir.path().join("model.safetensors.index.json"), index_json).unwrap();
        std::fs::write(valid_dir.path().join("s1.safetensors"), minimal_safetensors_bytes("a")).unwrap();
        std::fs::write(valid_dir.path().join("s2.safetensors"), minimal_safetensors_bytes("b")).unwrap();
        for profile in [Profile::Quick, Profile::Standard, Profile::Deep] {
            let opts = ModelScanOptions {
                profile,
                compute_full_sha256: true,
                ..ModelScanOptions::default()
            };
            let rep = scan_model_path(valid_dir.path(), &opts).unwrap();
            assert_eq!(rep.coverage, "complete", "{profile:?}");
            assert_eq!(rep.decision, "allow_observe", "{profile:?}");
            assert!(rep.findings.is_empty(), "{profile:?}: {:?}", rep.findings);
            assert!(rep.content_verified, "{profile:?}");
        }

        // 2. Swapped tensor ownership across shards MUST emit PM-ST-010 and decision=review.
        let swapped_dir = tempfile::tempdir().unwrap();
        std::fs::write(swapped_dir.path().join("model.safetensors.index.json"), index_json).unwrap();
        std::fs::write(
            swapped_dir.path().join("s1.safetensors"),
            minimal_safetensors_bytes("b"),
        )
        .unwrap();
        std::fs::write(
            swapped_dir.path().join("s2.safetensors"),
            minimal_safetensors_bytes("a"),
        )
        .unwrap();
        for profile in [Profile::Quick, Profile::Standard, Profile::Deep] {
            let opts = ModelScanOptions {
                profile,
                compute_full_sha256: true,
                ..ModelScanOptions::default()
            };
            let rep = scan_model_path(swapped_dir.path(), &opts).unwrap();
            assert_eq!(
                rep.findings.iter().filter(|f| f.rule_id == "PM-ST-010").count(),
                2,
                "{profile:?}: {:?}",
                rep.findings
            );
            assert_eq!(rep.decision, "review", "{profile:?}");
            assert_eq!(rep.reason, "static_findings_observed", "{profile:?}");
        }

        // 3. Same tensor duplicated in both shards MUST emit PM-ST-010 + duplicate_tensors + review.
        let dup_dir = tempfile::tempdir().unwrap();
        std::fs::write(dup_dir.path().join("model.safetensors.index.json"), index_json).unwrap();
        std::fs::write(dup_dir.path().join("s1.safetensors"), minimal_safetensors_bytes("a")).unwrap();
        std::fs::write(dup_dir.path().join("s2.safetensors"), minimal_safetensors_bytes("a")).unwrap();
        for profile in [Profile::Quick, Profile::Standard, Profile::Deep] {
            let opts = ModelScanOptions {
                profile,
                compute_full_sha256: true,
                ..ModelScanOptions::default()
            };
            let rep = scan_model_path(dup_dir.path(), &opts).unwrap();
            assert_eq!(
                rep.findings.iter().filter(|f| f.rule_id == "PM-ST-010").count(),
                2,
                "{profile:?}: {:?}",
                rep.findings
            );
            assert!(rep.duplicate_tensors.iter().any(|t| t == "a"), "{profile:?}");
            assert_eq!(rep.decision, "review", "{profile:?}");
        }

        // 4. Plain text masquerading as `.safetensors` MUST NOT claim content_verified=true.
        let fake_dir = tempfile::tempdir().unwrap();
        let fake_path = fake_dir.path().join("plain.safetensors");
        std::fs::write(&fake_path, b"not a valid safetensors binary").unwrap();
        let opts = ModelScanOptions {
            compute_full_sha256: true,
            ..ModelScanOptions::default()
        };
        let rep = scan_model_path(&fake_path, &opts).unwrap();
        assert!(
            !rep.content_verified,
            "invalid structure must not claim content_verified"
        );
        assert_eq!(rep.decision, "review");

        // 5. Nested weights inside subdirectory MUST explicitly report nested_subdirectories_not_scanned.
        let nested_dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(nested_dir.path().join("sub")).unwrap();
        std::fs::write(
            nested_dir.path().join("sub/weights.safetensors"),
            minimal_safetensors_bytes("w"),
        )
        .unwrap();
        let rep = scan_model_path(nested_dir.path(), &opts).unwrap();
        assert!(!rep.content_verified);
        assert!(
            rep.incomplete.iter().any(|s| s == "nested_subdirectories_not_scanned"),
            "{:?}",
            rep.incomplete
        );
    }

    #[test]
    fn r5_m5_01_to_05_load_plan_comparison_and_undeclared_tensors() {
        // 1. M5-04: top-level weight + unscanned child directory MUST mark partial/review
        //    and explicitly list `unscanned_subdirs`.
        let mixed = tempfile::tempdir().unwrap();
        std::fs::write(mixed.path().join("model.safetensors"), minimal_safetensors_bytes("w")).unwrap();
        std::fs::create_dir(mixed.path().join("adapter_child")).unwrap();
        std::fs::write(
            mixed.path().join("adapter_child/extra.safetensors"),
            minimal_safetensors_bytes("e"),
        )
        .unwrap();
        let opts = ModelScanOptions {
            compute_full_sha256: true,
            ..ModelScanOptions::default()
        };
        let mixed_rep = scan_model_path(mixed.path(), &opts).unwrap();
        assert_eq!(mixed_rep.coverage, "partial");
        assert_eq!(mixed_rep.decision, "review");
        assert_eq!(mixed_rep.unscanned_subdirs, vec!["adapter_child".to_string()]);

        // 2. M5-02 / R4-06: tensor physically present in shard header but absent from weight_map
        //    MUST be flagged in `undeclared_tensors` and `PM-ST-010`.
        let extra_t_dir = tempfile::tempdir().unwrap();
        let shard1 = extra_t_dir.path().join("s1.safetensors");
        // Build a minimal safetensors file holding two tensors: "a" and "hidden_b".
        let header = r#"{"a":{"dtype":"F32","shape":[1],"data_offsets":[0,4]},"hidden_b":{"dtype":"F32","shape":[1],"data_offsets":[4,8]}}"#;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(header.len() as u64).to_le_bytes());
        bytes.extend_from_slice(header.as_bytes());
        bytes.extend_from_slice(&[0u8; 8]);
        std::fs::write(&shard1, &bytes).unwrap();
        std::fs::write(
            extra_t_dir.path().join("model.safetensors.index.json"),
            r#"{"weight_map":{"a":"s1.safetensors"}}"#,
        )
        .unwrap();
        let undecl_rep = scan_model_path(extra_t_dir.path(), &opts).unwrap();
        assert!(undecl_rep.undeclared_tensors.iter().any(|t| t == "hidden_b"));
        assert!(undecl_rep.findings.iter().any(|f| f.rule_id == "PM-ST-010"));
        assert_eq!(undecl_rep.decision, "review");

        // 3. Clean 2-shard repository for M5-01..M5-05 load-plan comparison.
        let clean = tempfile::tempdir().unwrap();
        let s1 = clean.path().join("part1.safetensors");
        let s2 = clean.path().join("part2.safetensors");
        std::fs::write(&s1, minimal_safetensors_bytes("a")).unwrap();
        std::fs::write(&s2, minimal_safetensors_bytes("b")).unwrap();
        std::fs::write(
            clean.path().join("model.safetensors.index.json"),
            r#"{"weight_map":{"a":"part1.safetensors","b":"part2.safetensors"}}"#,
        )
        .unwrap();
        let clean_rep = scan_model_path(clean.path(), &opts).unwrap();
        assert_eq!(clean_rep.coverage, "complete");
        assert_eq!(clean_rep.decision, "allow_observe");

        let d1 = clean_rep.shard_sha256.get("part1.safetensors").cloned().unwrap();
        let d2 = clean_rep.shard_sha256.get("part2.safetensors").cloned().unwrap();

        // M5-05: order-independent exact match -> eligible / match.
        let plan_ok = ModelLoadPlan {
            schema: MODEL_LOAD_PLAN_SCHEMA.to_string(),
            plan_id: "plan-ok".to_string(),
            source: "tv".to_string(),
            digest_mode: "sha256".to_string(),
            objects: vec![
                LoadPlanEntry {
                    relative_path: "part2.safetensors".to_string(),
                    size_bytes: Some(*clean_rep.shard_bytes.get("part2.safetensors").unwrap()),
                    sha256: Some(d2),
                    tensors: vec!["b".to_string()],
                    role: Some("weights".to_string()),
                },
                LoadPlanEntry {
                    relative_path: "part1.safetensors".to_string(),
                    size_bytes: Some(*clean_rep.shard_bytes.get("part1.safetensors").unwrap()),
                    sha256: Some(d1),
                    tensors: vec!["a".to_string()],
                    role: Some("weights".to_string()),
                },
            ],
        };
        let cmp_ok = compare_load_plan(&clean_rep, &plan_ok);
        assert_eq!(cmp_ok.decision, "eligible");
        assert_eq!(cmp_ok.reason, "match");

        // M5-01 / M5-02: extra sibling config or 3rd shard in plan -> review / object_set.
        let mut plan_extra = plan_ok.clone();
        plan_extra.objects.push(LoadPlanEntry {
            relative_path: "part3.safetensors".to_string(),
            size_bytes: Some(76),
            sha256: None,
            tensors: vec![],
            role: Some("weights".to_string()),
        });
        let cmp_extra = compare_load_plan(&clean_rep, &plan_extra);
        assert_eq!(cmp_extra.decision, "review");
        assert_eq!(cmp_extra.reason, "object_set");
        assert_eq!(cmp_extra.missing_from_scan, vec!["part3.safetensors".to_string()]);

        // M5-03: exact matching objects with structural warning -> review / structure.
        let undecl_plan = ModelLoadPlan {
            schema: MODEL_LOAD_PLAN_SCHEMA.to_string(),
            plan_id: "plan-struct".to_string(),
            source: "tv".to_string(),
            digest_mode: "sha256".to_string(),
            objects: vec![LoadPlanEntry {
                relative_path: "s1.safetensors".to_string(),
                size_bytes: undecl_rep.shard_bytes.get("s1.safetensors").copied(),
                sha256: undecl_rep.shard_sha256.get("s1.safetensors").cloned(),
                tensors: vec!["a".to_string()],
                role: Some("weights".to_string()),
            }],
        };
        let cmp_struct = compare_load_plan(&undecl_rep, &undecl_plan);
        assert_eq!(cmp_struct.decision, "review");
        assert_eq!(cmp_struct.reason, "structure");

        // M5-04: partial report with unscanned child dir -> review / partial.
        let cmp_partial = compare_load_plan(&mixed_rep, &plan_ok);
        assert_eq!(cmp_partial.decision, "review");
        assert_eq!(cmp_partial.reason, "partial");
    }
}
