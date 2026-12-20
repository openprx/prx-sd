//! Static AI model scanning entry point on [`Sdk`] (M1).
//!
//! Calls `prx-sd-models` directly on a blocking worker without executing any
//! model code, returning SDK-owned report types that preserve the SDK/TUI type
//! boundary.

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

/// SDK-owned wrapper around the `sd.model-report/1` JSON payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelScanReport {
    pub schema: String,
    pub mode: String,
    pub format: String,
    pub coverage: String,
    pub decision: String,
    pub reason: String,
    pub content_verified: bool,
    pub source_verified: bool,
    pub unchanged_verified: bool,
    /// Full `sd.model-report/1` JSON document.
    pub raw: serde_json::Value,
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
            let report = prx_sd_models::report::scan_model_path(&req.path, &opts)
                .map_err(|msg| SdkError::invalid("path", msg))?;
            let raw = serde_json::to_value(&report)
                .map_err(|e| SdkError::invalid("report", format!("failed to serialize model report: {e}")))?;
            Ok(ModelScanReport {
                schema: report.schema,
                mode: report.mode,
                format: report.format,
                coverage: report.coverage,
                decision: report.decision,
                reason: report.reason,
                content_verified: report.content_verified,
                source_verified: report.source_verified,
                unchanged_verified: report.unchanged_verified,
                raw,
            })
        })
        .await
    }
}
