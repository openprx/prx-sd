//! Model load-time re-verification, cache invalidation, transform provenance,
//! and atomic hot-swap guard (M2).
//!
//! Ensures that:
//! - Full byte digests are strictly separated from GGUF/model semantic
//!   fingerprints (matching semantic fingerprint NEVER substitutes for byte
//!   verification).
//! - Any byte mutation, missing shard, source revocation, rule/analyzer/policy
//!   version change, or scope upgrade invalidates cached verdicts before load.
//! - Failed candidate validation before a hot-swap preserves the previously
//!   verified running model instance untouched.

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::report::{ModelReport, ModelScanOptions, TransformProvenance, scan_model_path};

/// Why a previously cached model verification verdict can no longer be reused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum InvalidationReason {
    CacheKeyMismatch,
    FullDigestChanged { file: String },
    MissingExpectedFile { file: String },
    RuleGenerationChanged { cached: String, current: String },
    AnalyzerVersionChanged { cached: String, current: String },
    PolicyVersionChanged { cached: String, current: String },
    RequiredScopeUpgraded { cached: String, required: String },
    SourceRevoked,
    CoverageIncomplete { coverage: String },
}

/// Cached verification entry bound to full file manifest, rule generation,
/// analyzer version, policy version, and required scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelCacheRecord {
    pub cache_key: String,
    pub file_digests: BTreeMap<String, String>,
    pub semantic_fingerprint: Option<String>,
    pub rule_generation: String,
    pub analyzer_version: String,
    pub policy_version: String,
    pub verified_scope: String,
    pub content_verified: bool,
    pub source_revoked: bool,
}

impl ModelCacheRecord {
    /// Build a cache record from a verified [`ModelReport`] and file digest map.
    #[must_use]
    pub fn from_report(
        report: &ModelReport,
        file_digests: BTreeMap<String, String>,
        rule_generation: impl Into<String>,
        policy_version: impl Into<String>,
    ) -> Self {
        let rule_gen = rule_generation.into();
        let pol_ver = policy_version.into();
        let manifest_digest = digest_file_map(&file_digests);
        let cache_key = TransformProvenance::compute_cache_key(
            &manifest_digest,
            &rule_gen,
            &report.analyzer_version,
            &pol_ver,
            &report.scope,
        );
        Self {
            cache_key,
            file_digests,
            semantic_fingerprint: report.semantic_fingerprint.clone(),
            rule_generation: rule_gen,
            analyzer_version: report.analyzer_version.clone(),
            policy_version: pol_ver,
            verified_scope: report.scope.clone(),
            content_verified: report.content_verified,
            source_revoked: false,
        }
    }
}

/// Result of load-time or hot-swap re-verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LoadValidation {
    Valid { cache_key: String },
    Invalidated { reasons: Vec<InvalidationReason> },
}

/// Re-verify a model artifact on disk against `cached` right before loading or
/// hot-swapping.
///
/// Recomputes full byte SHA-256 digests so a file modified with an identical
/// filename or semantic fingerprint is always caught and invalidated.
pub fn validate_before_load(
    path: &Path,
    cached: &ModelCacheRecord,
    current_rule_generation: &str,
    current_analyzer_version: &str,
    current_policy_version: &str,
    required_scope: &str,
    revoked_source: bool,
) -> LoadValidation {
    let mut reasons = Vec::new();
    if cached.source_revoked || revoked_source {
        reasons.push(InvalidationReason::SourceRevoked);
    }
    if cached.rule_generation != current_rule_generation {
        reasons.push(InvalidationReason::RuleGenerationChanged {
            cached: cached.rule_generation.clone(),
            current: current_rule_generation.to_string(),
        });
    }
    if cached.analyzer_version != current_analyzer_version {
        reasons.push(InvalidationReason::AnalyzerVersionChanged {
            cached: cached.analyzer_version.clone(),
            current: current_analyzer_version.to_string(),
        });
    }
    if cached.policy_version != current_policy_version {
        reasons.push(InvalidationReason::PolicyVersionChanged {
            cached: cached.policy_version.clone(),
            current: current_policy_version.to_string(),
        });
    }
    if cached.verified_scope != required_scope {
        reasons.push(InvalidationReason::RequiredScopeUpgraded {
            cached: cached.verified_scope.clone(),
            required: required_scope.to_string(),
        });
    }

    // Re-read full bytes for every file in the cached manifest.
    let mut live_digests = BTreeMap::new();
    for (rel, expected_hex) in &cached.file_digests {
        let target = if path.is_file() {
            path.to_path_buf()
        } else {
            path.join(rel)
        };
        if !target.is_file() {
            reasons.push(InvalidationReason::MissingExpectedFile { file: rel.clone() });
            continue;
        }
        match sha256_file_hex(&target) {
            Ok(actual_hex) => {
                if actual_hex != *expected_hex {
                    reasons.push(InvalidationReason::FullDigestChanged { file: rel.clone() });
                }
                live_digests.insert(rel.clone(), actual_hex);
            }
            Err(_) => {
                reasons.push(InvalidationReason::MissingExpectedFile { file: rel.clone() });
            }
        }
    }

    let live_manifest = digest_file_map(&live_digests);
    let expected_key = TransformProvenance::compute_cache_key(
        &live_manifest,
        current_rule_generation,
        current_analyzer_version,
        current_policy_version,
        required_scope,
    );
    if expected_key != cached.cache_key && reasons.is_empty() {
        reasons.push(InvalidationReason::CacheKeyMismatch);
    }

    if reasons.is_empty() {
        LoadValidation::Valid {
            cache_key: expected_key,
        }
    } else {
        LoadValidation::Invalidated { reasons }
    }
}

/// Record a TV transform (quantize, prune, split, edit, repack, export) while
/// retaining the parent report and generating a fresh cache key for the output.
pub fn record_transform(
    parent_report: &ModelReport,
    transform_kind: impl Into<String>,
    params_digest: impl Into<String>,
    tool_version: impl Into<String>,
    output_path: &Path,
    rule_generation: &str,
    policy_version: &str,
) -> Result<(ModelReport, TransformProvenance), String> {
    let opts = ModelScanOptions {
        compute_full_sha256: true,
        ..ModelScanOptions::default()
    };
    let mut output_report = scan_model_path(output_path, &opts)?;
    let output_name = output_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output")
        .to_string();
    let mut digests = BTreeMap::new();
    if let Some(h) = &output_report.full_sha256 {
        digests.insert(output_name.clone(), h.clone());
    }
    let manifest_digest = digest_file_map(&digests);
    let cache_key = TransformProvenance::compute_cache_key(
        &manifest_digest,
        rule_generation,
        &output_report.analyzer_version,
        policy_version,
        &output_report.scope,
    );
    let prov = TransformProvenance {
        parent_object: parent_report
            .full_sha256
            .clone()
            .unwrap_or_else(|| parent_report.target.clone()),
        transform_kind: transform_kind.into(),
        params_digest: params_digest.into(),
        tool_version: tool_version.into(),
        output_files: vec![output_name],
        cache_key,
    };
    output_report.transform_provenance = Some(prov.clone());
    Ok((output_report, prov))
}

/// Hot-swap model slot that keeps the previous verified running instance active
/// whenever candidate validation fails.
#[derive(Debug, Clone)]
pub struct ActiveModelSlot {
    active_id: String,
    active_cache_key: String,
}

impl ActiveModelSlot {
    /// Initialize the slot with an already-verified model instance.
    #[must_use]
    pub fn new(active_id: impl Into<String>, active_cache_key: impl Into<String>) -> Self {
        Self {
            active_id: active_id.into(),
            active_cache_key: active_cache_key.into(),
        }
    }

    /// Currently running verified model identifier.
    #[must_use]
    pub fn active_id(&self) -> &str {
        &self.active_id
    }

    /// Attempt a hot-swap to `candidate_id`; commits ONLY when `validation` is
    /// [`LoadValidation::Valid`], otherwise preserves the previous running
    /// instance unchanged.
    pub fn try_hot_swap(
        &mut self,
        candidate_id: impl Into<String>,
        validation: &LoadValidation,
    ) -> Result<(), Vec<InvalidationReason>> {
        match validation {
            LoadValidation::Valid { cache_key } => {
                self.active_id = candidate_id.into();
                self.active_cache_key.clone_from(cache_key);
                Ok(())
            }
            LoadValidation::Invalidated { reasons } => Err(reasons.clone()),
        }
    }
}

fn digest_file_map(map: &BTreeMap<String, String>) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for (k, v) in map {
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.as_bytes());
        h.update(b"\n");
    }
    hex(&h.finalize())
}

fn sha256_file_hex(path: &Path) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read as _;
    let mut file = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let slice = buf.get(..n).unwrap_or(&[]);
        h.update(slice);
    }
    Ok(hex(&h.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut acc, b| {
        let _ = write!(acc, "{b:02x}");
        acc
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn minimal_gguf(trailing_pad: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"GGUF");
        out.extend_from_slice(&3u32.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
        out.extend_from_slice(trailing_pad);
        out
    }

    #[test]
    fn byte_mutation_with_identical_semantic_fingerprint_invalidates_cache_and_preserves_hotswap() {
        let dir = tempfile::tempdir().unwrap();
        let model = dir.path().join("llama.gguf");
        std::fs::write(&model, minimal_gguf(b"aaaa")).unwrap();

        let opts = ModelScanOptions {
            compute_full_sha256: true,
            ..ModelScanOptions::default()
        };
        let rep1 = scan_model_path(&model, &opts).unwrap();
        let mut digests = BTreeMap::new();
        digests.insert("llama.gguf".to_string(), rep1.full_sha256.clone().unwrap());
        let cached = ModelCacheRecord::from_report(&rep1, digests, "rules-1", "policy-1");

        // Unchanged file passes load validation.
        let ok = validate_before_load(
            &model,
            &cached,
            "rules-1",
            &rep1.analyzer_version,
            "policy-1",
            &rep1.scope,
            false,
        );
        assert!(matches!(ok, LoadValidation::Valid { .. }));

        // Mutate trailing bytes while keeping identical GGUF header/semantic fingerprint!
        std::fs::write(&model, minimal_gguf(b"bbbb")).unwrap();
        let rep2 = scan_model_path(&model, &opts).unwrap();
        assert_eq!(rep1.semantic_fingerprint, rep2.semantic_fingerprint);
        assert_ne!(rep1.full_sha256, rep2.full_sha256);

        let invalidated = validate_before_load(
            &model,
            &cached,
            "rules-1",
            &rep1.analyzer_version,
            "policy-1",
            &rep1.scope,
            false,
        );
        assert!(
            matches!(
                invalidated,
                LoadValidation::Invalidated { ref reasons }
                    if reasons.contains(&InvalidationReason::FullDigestChanged { file: "llama.gguf".to_string() })
            ),
            "byte mutation must invalidate even with matching semantic fingerprint: {invalidated:?}"
        );

        // Hot-swap rollback guard: failed candidate keeps previous active model untouched.
        let mut slot = ActiveModelSlot::new("model-v1", &cached.cache_key);
        assert!(slot.try_hot_swap("model-v2-mutated", &invalidated).is_err());
        assert_eq!(slot.active_id(), "model-v1");

        // Transform provenance produces distinct cache key and keeps parent link.
        let quant = dir.path().join("llama-q4.gguf");
        std::fs::write(&quant, minimal_gguf(b"quantized-q4")).unwrap();
        let (quant_rep, prov) =
            record_transform(&rep1, "quantize", "q4_k_m", "tv-0.9.0", &quant, "rules-1", "policy-1").unwrap();
        assert_eq!(prov.parent_object, rep1.full_sha256.unwrap());
        assert_ne!(prov.cache_key, cached.cache_key);
        assert_eq!(quant_rep.transform_provenance, Some(prov));
    }
}
