//! The optional `model` field of a `prx-bench/1` object (design 16.3, P011 MF0-D6).
//!
//! Every value is a string from a closed set or an integer; coverage is in integer thousandths. There is
//! deliberately no field for evidence excerpts or offsets of matched content (11.1): unknown fields are refused,
//! so such data cannot be smuggled into a results file or through export.

use serde::{Deserialize, Serialize};

use crate::SchemaError;
use crate::enums::Severity;
use crate::forms::{Label, Name};

/// The model formats of P011 `ModelFormat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelFormat {
    Gguf,
    GgmlLegacy,
    Safetensors,
    SafetensorsIndex,
    Pickle,
    PytorchZip,
    PytorchLegacy,
    Torchscript,
    SevenZipTorch,
    Npy,
    Npz,
    Keras3,
    KerasH5,
    TfSavedModel,
    Onnx,
    Llamafile,
    OciLayout,
    ChatTemplate,
    TokenizerConfig,
    HfConfig,
    HydraYaml,
    NotAnalysed,
}

/// The model scan profiles of P011 6.6.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelProfile {
    Quick,
    Standard,
    Deep,
}

/// How one model engine ended on the object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineStatus {
    Complete,
    Incomplete,
    NotApplicable,
    Error,
    Skipped,
}

/// One model engine's run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelEngine {
    pub id: Label,
    pub status: EngineStatus,
    /// Coverage in thousandths, 0 to 1 000.
    pub coverage: u16,
}

/// One model rule hit: the rule id and its severity, nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelRule {
    pub id: Name,
    pub severity: Severity,
}

/// The `model` object of 16.3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelSummary {
    pub format: ModelFormat,
    pub profile: ModelProfile,
    pub partial: bool,
    pub engines: Vec<ModelEngine>,
    pub rules: Vec<ModelRule>,
    pub checks_not_done: u64,
    pub bytes_read: u64,
    pub elapsed_us: u64,
}

impl ModelSummary {
    /// Sorts engines by id and rules by `(id, severity)`.
    pub fn canonicalize(&mut self) {
        self.engines.sort_by(|a, b| a.id.cmp(&b.id));
        self.rules.sort_by(|a, b| (&a.id, a.severity).cmp(&(&b.id, b.severity)));
    }

    /// Coverage within 0 to 1 000, no engine listed twice.
    pub fn validate(&self) -> Result<(), SchemaError> {
        if self.engines.iter().any(|e| e.coverage > 1000) {
            return Err(SchemaError::Invalid("model engine coverage above 1000 thousandths"));
        }
        if self.engines.windows(2).any(|w| matches!(w, [a, b] if a.id == b.id)) {
            return Err(SchemaError::Invalid("model engine listed twice"));
        }
        Ok(())
    }
}
