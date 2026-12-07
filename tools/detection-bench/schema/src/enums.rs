//! The closed sets (`enum` form of 11.1) shared by several schemas.

use serde::{Deserialize, Serialize};

/// What a corpus object is (6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CorpusKind {
    Malware,
    Clean,
    ModelMalicious,
    ModelClean,
}

/// The platform bucket (8.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Platform {
    Linux,
    Macos,
    Windows,
    Any,
}

/// The harness's own file-type buckets (8.2), plus the model buckets of 16.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FileType {
    Elf,
    Macho,
    Pe,
    Shell,
    Python,
    Javascript,
    OfficeOle,
    OfficeOoxml,
    Rtf,
    Pdf,
    Archive,
    Installer,
    ModelPickle,
    ModelGguf,
    ModelGgufLarge,
    ModelSafetensors,
    ModelPytorchZip,
    ModelOnnx,
    ModelKeras,
    ModelTf,
    ModelTemplate,
    ModelRepo,
    ModelNpy,
    Other,
}

/// ML use of an object (5.4). Only `Allowed` permits any ML use; `Unknown` is treated as `Forbidden`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MlUse {
    Allowed,
    Forbidden,
    Unknown,
}

impl MlUse {
    /// True only for `Allowed`.
    pub const fn permits_ml(self) -> bool {
        matches!(self, Self::Allowed)
    }
}

/// Whether hashes derived from a source may be published (5.4, 17.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HashPublication {
    Allowed,
    Forbidden,
    Unknown,
}

/// A verdict level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Level {
    Clean,
    Suspicious,
    Malicious,
}

/// The purpose of a scan run (5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Purpose {
    Benchmark,
    Ml,
}

/// The outcome of one object in a run (9.2, 10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectStatus {
    Ok,
    Corrupt,
    OversizeMember,
    Crash,
    Timeout,
    Missing,
    Incomplete,
    Error,
}

/// The only accepted architecture (11.2, Lead decision: arm64 pin).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    Aarch64,
}

/// A finding severity (sd detections and model rules).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}
