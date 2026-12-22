//! Static AI model scanning entry point on [`Sdk`] (M1).
//!
//! Calls `prx-sd-models` directly on a blocking worker without executing any
//! model code, returning SDK-owned report types that preserve the SDK/TUI type
//! boundary.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::error::SdkError;
use crate::{Sdk, blocking};

/// Analysis depth profile for static model inspection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelScanProfile {
    Quick,
    #[default]
    Standard,
    Deep,
}

/// Request to statically inspect a model file or repository directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelScanRequest {
    pub path: PathBuf,
    #[serde(default)]
    pub profile: ModelScanProfile,
    #[serde(default)]
    pub verify_content: bool,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

const fn default_timeout_ms() -> u64 {
    30_000
}

impl ModelScanRequest {
    /// Construct a default observe-only static scan request for `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            profile: ModelScanProfile::Standard,
            verify_content: false,
            timeout_ms: default_timeout_ms(),
        }
    }
}

/// SDK-owned wrapper around the `sd.model-report/1` JSON payload, propagating
/// manifest and shard reconciliation state directly from `prx-sd-models`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModelScanReport {
    pub schema: String,
    pub mode: String,
    pub format: String,
    pub profile: ModelScanProfile,
    pub coverage: String,
    pub decision: String,
    pub reason: String,
    pub content_verified: bool,
    pub source_verified: bool,
    pub unchanged_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected: Option<usize>,
    #[serde(default)]
    pub checked: Vec<String>,
    #[serde(default)]
    pub missing: Vec<String>,
    #[serde(default)]
    pub unread: Vec<String>,
    #[serde(default)]
    pub partial: Vec<String>,
    #[serde(default)]
    pub changed: Vec<String>,
    #[serde(default)]
    pub extra_files: Vec<String>,
    #[serde(default)]
    pub shard_sha256: BTreeMap<String, String>,
    #[serde(default)]
    pub shard_bytes: BTreeMap<String, u64>,
    #[serde(default)]
    pub incomplete: Vec<String>,
    /// Full `sd.model-report/1` JSON document.
    pub raw: serde_json::Value,
}

#[derive(Deserialize)]
struct ModelScanReportWire {
    schema: String,
    mode: String,
    format: String,
    #[serde(default)]
    profile: Option<ModelScanProfile>,
    coverage: String,
    decision: String,
    reason: String,
    content_verified: bool,
    source_verified: bool,
    unchanged_verified: bool,
    #[serde(default)]
    expected: Option<usize>,
    #[serde(default)]
    checked: Option<Vec<String>>,
    #[serde(default)]
    missing: Option<Vec<String>>,
    #[serde(default)]
    unread: Option<Vec<String>>,
    #[serde(default)]
    partial: Option<Vec<String>>,
    #[serde(default)]
    changed: Option<Vec<String>>,
    #[serde(default)]
    extra_files: Option<Vec<String>>,
    #[serde(default)]
    shard_sha256: Option<BTreeMap<String, String>>,
    #[serde(default)]
    shard_bytes: Option<BTreeMap<String, u64>>,
    #[serde(default)]
    incomplete: Option<Vec<String>>,
    raw: serde_json::Value,
}

fn project_from_raw<T: serde::de::DeserializeOwned>(raw: &serde_json::Value, key: &str) -> Option<T> {
    raw.get(key).and_then(|v| serde_json::from_value::<T>(v.clone()).ok())
}

impl<'de> Deserialize<'de> for ModelScanReport {
    /// Deserialise both current SDK payloads and legacy `d7172e5` wrapper
    /// records (which omitted top-level `profile` and shard projections and
    /// carried them inside `raw`), projecting every missing field from `raw`
    /// so historical records round-trip without data loss (R3-03).
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = ModelScanReportWire::deserialize(deserializer)?;
        let profile = wire
            .profile
            .or_else(|| project_from_raw(&wire.raw, "profile"))
            .unwrap_or_default();
        let expected = wire.expected.or_else(|| project_from_raw(&wire.raw, "expected"));
        let checked = wire
            .checked
            .or_else(|| project_from_raw(&wire.raw, "checked"))
            .unwrap_or_default();
        let missing = wire
            .missing
            .or_else(|| project_from_raw(&wire.raw, "missing"))
            .unwrap_or_default();
        let unread = wire
            .unread
            .or_else(|| project_from_raw(&wire.raw, "unread"))
            .unwrap_or_default();
        let partial = wire
            .partial
            .or_else(|| project_from_raw(&wire.raw, "partial"))
            .unwrap_or_default();
        let changed = wire
            .changed
            .or_else(|| project_from_raw(&wire.raw, "changed"))
            .unwrap_or_default();
        let extra_files = wire
            .extra_files
            .or_else(|| project_from_raw(&wire.raw, "extra_files"))
            .unwrap_or_default();
        let shard_sha256 = wire
            .shard_sha256
            .or_else(|| project_from_raw(&wire.raw, "shard_sha256"))
            .unwrap_or_default();
        let shard_bytes = wire
            .shard_bytes
            .or_else(|| project_from_raw(&wire.raw, "shard_bytes"))
            .unwrap_or_default();
        let incomplete = wire
            .incomplete
            .or_else(|| project_from_raw(&wire.raw, "incomplete"))
            .unwrap_or_default();
        Ok(Self {
            schema: wire.schema,
            mode: wire.mode,
            format: wire.format,
            profile,
            coverage: wire.coverage,
            decision: wire.decision,
            reason: wire.reason,
            content_verified: wire.content_verified,
            source_verified: wire.source_verified,
            unchanged_verified: wire.unchanged_verified,
            expected,
            checked,
            missing,
            unread,
            partial,
            changed,
            extra_files,
            shard_sha256,
            shard_bytes,
            incomplete,
            raw: wire.raw,
        })
    }
}

impl Sdk {
    /// Run a static, read-only model inspection and return the
    /// `sd.model-report/1` report. Never executes model code or modifies disk.
    pub async fn scan_model(&self, req: ModelScanRequest) -> Result<ModelScanReport, SdkError> {
        if req.path.as_os_str().is_empty() {
            return Err(SdkError::invalid("path", "model path must not be empty"));
        }
        blocking(move || {
            let profile = match req.profile {
                ModelScanProfile::Quick => prx_sd_models::facts::Profile::Quick,
                ModelScanProfile::Standard => prx_sd_models::facts::Profile::Standard,
                ModelScanProfile::Deep => prx_sd_models::facts::Profile::Deep,
            };
            let opts = prx_sd_models::report::ModelScanOptions {
                profile,
                timeout_ms: req.timeout_ms,
                compute_full_sha256: req.verify_content,
                ..prx_sd_models::report::ModelScanOptions::default()
            };
            let requested_profile = req.profile;
            let report = prx_sd_models::report::scan_model_path(&req.path, &opts)
                .map_err(|msg| SdkError::invalid("path", msg))?;
            let raw = serde_json::to_value(&report)
                .map_err(|e| SdkError::invalid("report", format!("failed to serialize model report: {e}")))?;
            Ok(ModelScanReport {
                schema: report.schema,
                mode: report.mode,
                format: report.format,
                profile: requested_profile,
                coverage: report.coverage,
                decision: report.decision,
                reason: report.reason,
                content_verified: report.content_verified,
                source_verified: report.source_verified,
                unchanged_verified: report.unchanged_verified,
                expected: report.expected,
                checked: report.checked,
                missing: report.missing,
                unread: report.unread,
                partial: report.partial,
                changed: report.changed,
                extra_files: report.extra_files,
                shard_sha256: report.shard_sha256,
                shard_bytes: report.shard_bytes,
                incomplete: report.incomplete,
                raw,
            })
        })
        .await
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use crate::SdkOptions;

    fn minimal_safetensors(tensor_name: &str) -> Vec<u8> {
        let header = format!(r#"{{"{tensor_name}":{{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}}}"#);
        let mut out = Vec::new();
        out.extend_from_slice(&(header.len() as u64).to_le_bytes());
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(&[0u8; 4]);
        out
    }

    #[tokio::test]
    async fn sdk_scan_model_propagates_shards_fails_closed_without_weights_and_keeps_profile_invariance() {
        let data_dir = tempfile::tempdir().unwrap();
        let model_dir = tempfile::tempdir().unwrap();
        let sdk = Sdk::open(SdkOptions::new(data_dir.path())).unwrap();

        // 1. Metadata-only directory without weights must fail closed through SDK.
        std::fs::write(model_dir.path().join("README.md"), b"docs only").unwrap();
        for profile in [
            ModelScanProfile::Quick,
            ModelScanProfile::Standard,
            ModelScanProfile::Deep,
        ] {
            let mut req = ModelScanRequest::new(model_dir.path());
            req.profile = profile;
            req.verify_content = true;
            let rep = sdk.scan_model(req).await.unwrap();
            assert!(!rep.content_verified);
            assert_eq!(rep.coverage, "partial");
            assert_eq!(rep.decision, "review");
            assert_eq!(rep.reason, "no_verifiable_weights");
            assert!(rep.incomplete.iter().any(|x| x == "no_verifiable_weights"));
        }

        // 2. Indexed repo with one present shard and one missing shard propagates exact lists.
        std::fs::write(
            model_dir.path().join("model.safetensors.index.json"),
            r#"{"weight_map":{"t1":"shard-1.safetensors","t2":"shard-2.safetensors"}}"#,
        )
        .unwrap();
        std::fs::write(model_dir.path().join("shard-1.safetensors"), minimal_safetensors("t1")).unwrap();
        for profile in [
            ModelScanProfile::Quick,
            ModelScanProfile::Standard,
            ModelScanProfile::Deep,
        ] {
            let mut req = ModelScanRequest::new(model_dir.path());
            req.profile = profile;
            req.verify_content = true;
            let rep = sdk.scan_model(req).await.unwrap();
            assert_eq!(rep.expected, Some(2));
            assert_eq!(rep.checked, vec!["shard-1.safetensors"]);
            assert_eq!(rep.missing, vec!["shard-2.safetensors"]);
            assert!(rep.shard_sha256.contains_key("shard-1.safetensors"));
            assert!(!rep.content_verified);
            assert_eq!(rep.decision, "review");
            assert_eq!(rep.reason, "missing_expected_shards");
        }
    }

    fn strip_v2_projection_fields(legacy: &mut serde_json::Value) {
        let Some(obj) = legacy.as_object_mut() else {
            return;
        };
        for k in [
            "profile",
            "expected",
            "checked",
            "missing",
            "unread",
            "partial",
            "changed",
            "extra_files",
            "shard_sha256",
            "shard_bytes",
            "incomplete",
        ] {
            obj.remove(k);
        }
    }

    #[tokio::test]
    async fn r3_03_legacy_d7172e5_wrapper_deserializes_and_projects_all_fields_from_raw() {
        let data_dir = tempfile::tempdir().unwrap();
        let sdk = Sdk::open(SdkOptions::new(data_dir.path())).unwrap();
        let root = tempfile::tempdir().unwrap();

        // Prepare 3 fixtures: complete 2-shard, missing-shard, metadata-only.
        for case in ["complete", "missing", "metadata"] {
            let dir = root.path().join(case);
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(dir.join("config.json"), r#"{"model_type":"example"}"#).unwrap();
            if case != "metadata" {
                std::fs::write(
                    dir.join("model.safetensors.index.json"),
                    r#"{"weight_map":{"a":"s1.safetensors","b":"s2.safetensors"}}"#,
                )
                .unwrap();
                std::fs::write(dir.join("s1.safetensors"), minimal_safetensors("a")).unwrap();
                if case == "complete" {
                    std::fs::write(dir.join("s2.safetensors"), minimal_safetensors("b")).unwrap();
                }
            }
            for profile in [
                ModelScanProfile::Quick,
                ModelScanProfile::Standard,
                ModelScanProfile::Deep,
            ] {
                let mut req = ModelScanRequest::new(&dir);
                req.profile = profile;
                req.verify_content = true;
                let now = sdk.scan_model(req).await.unwrap();
                let mut legacy = serde_json::to_value(&now).unwrap();
                strip_v2_projection_fields(&mut legacy);
                let recovered: ModelScanReport = serde_json::from_value(legacy).unwrap();
                assert_eq!(recovered, now, "legacy projection mismatch for {case}/{profile:?}");
            }
        }
    }
}
