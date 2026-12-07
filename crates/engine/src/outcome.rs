//! How one engine run ended, and the record kept of it (P010 E0 contract
//! section 3.3).

use serde::{Deserialize, Serialize};

use crate::ctx::Limit;
use crate::id::EngineId;
use crate::result::{Detection, Incomplete};

/// How a run ended. Partial output is kept with `Incomplete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
#[non_exhaustive]
pub enum RunStatus {
    Complete,
    Incomplete {
        limit: Limit,
    },
    /// Claims matched, content says "not mine".
    NotApplicable,
    /// Counts as incomplete for the merge (section 6).
    Failed {
        error: EngineError,
    },
}

/// Why an engine failed on one object.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum EngineError {
    /// The object is of the engine's format but broken (`detail` at most 256
    /// bytes).
    #[error("malformed input: {detail}")]
    Malformed { detail: String },
    /// The engine has no content loaded.
    #[error("content not loaded")]
    NoContent,
    /// Reading the object or the engine's own data failed.
    #[error("i/o error: {detail}")]
    Io { detail: String },
    /// Anything else, including a panic caught by the orchestrator.
    #[error("internal error: {detail}")]
    Internal { detail: String },
}

/// Longest detail text of an [`EngineError`], in bytes.
pub const MAX_ERROR_DETAIL: usize = 256;

impl EngineError {
    /// `detail` cut to [`MAX_ERROR_DETAIL`] bytes at a character boundary.
    pub fn capped_detail(detail: &str) -> String {
        let mut end = detail.len().min(MAX_ERROR_DETAIL);
        while !detail.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        detail.get(..end).unwrap_or_default().to_owned()
    }
}

/// What a detector returns for one object.
///
/// `details`, `incomplete` and the self-match counters are additions of
/// batch E1 that carry today's result fields through the merge unchanged:
/// the detail lines of `ScanResult::details`, the P008 2c YARA tier entries,
/// and `ScanResult::self_match_rescans` / `self_match_rescan_ms`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DetectOutcome {
    pub findings: Vec<Detection>,
    pub status: RunStatus,
    /// Detail lines for `ScanResult::details`, in the engine's order.
    pub details: Vec<String>,
    /// Engine-specific incomplete entries (only the P008 2c YARA tier
    /// entries are accepted). When present they stand for the run's own
    /// `Incomplete` or `Failed` status in the result.
    pub incomplete: Vec<Incomplete>,
    /// Masked re-scans of the self-match check (yara-x only).
    pub self_match_rescans: u32,
    /// Wall-clock time of those re-scans, in milliseconds.
    pub self_match_rescan_ms: u64,
}

impl DetectOutcome {
    /// A run that ended with `status` and produced `findings` and `details`.
    pub const fn new(findings: Vec<Detection>, details: Vec<String>, status: RunStatus) -> Self {
        Self {
            findings,
            status,
            details,
            incomplete: Vec::new(),
            self_match_rescans: 0,
            self_match_rescan_ms: 0,
        }
    }

    /// A complete run without findings.
    pub const fn nothing() -> Self {
        Self::new(Vec::new(), Vec::new(), RunStatus::Complete)
    }

    /// A run that stopped at `limit` before producing anything.
    pub const fn stopped(limit: Limit) -> Self {
        Self::new(Vec::new(), Vec::new(), RunStatus::Incomplete { limit })
    }

    /// A run that failed with `error` before producing anything.
    pub const fn failed(error: EngineError) -> Self {
        Self::new(Vec::new(), Vec::new(), RunStatus::Failed { error })
    }

    /// Builder: engine-specific incomplete entries.
    #[must_use]
    pub fn with_incomplete(mut self, incomplete: Vec<Incomplete>) -> Self {
        self.incomplete = incomplete;
        self
    }

    /// Builder: the self-match re-scan counters.
    #[must_use]
    pub const fn with_self_match_rescans(mut self, count: u32, ms: u64) -> Self {
        self.self_match_rescans = count;
        self.self_match_rescan_ms = ms;
        self
    }
}

/// What a run produced, for the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum OutcomeKind {
    Findings,
    Children,
    Annotations,
    NotApplicable,
    /// Not run: skipped by the short-circuit (section 5.4) or a gate.
    Skipped,
}

/// The record of one run, kept in `ScanResult::engines`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EngineRun {
    pub id: EngineId,
    /// Semver text.
    pub version: String,
    pub content_version: Option<String>,
    pub outcome: OutcomeKind,
    pub status: RunStatus,
    pub elapsed_ms: u64,
    pub bytes_read: u64,
}

impl EngineRun {
    /// The record of a run of `id` at `version`.
    pub const fn new(
        id: EngineId,
        version: String,
        content_version: Option<String>,
        outcome: OutcomeKind,
        status: RunStatus,
        elapsed_ms: u64,
        bytes_read: u64,
    ) -> Self {
        Self {
            id,
            version,
            content_version,
            outcome,
            status,
            elapsed_ms,
            bytes_read,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_detail_is_capped_at_a_char_boundary() {
        let long = "é".repeat(200);
        let capped = EngineError::capped_detail(&long);
        assert!(capped.len() <= MAX_ERROR_DETAIL);
        assert_eq!(capped.len() % 2, 0, "cut between the two bytes of a character");
        assert_eq!(EngineError::capped_detail("short"), "short");
    }

    #[test]
    fn run_status_serde_form() {
        let status = RunStatus::Incomplete {
            limit: Limit::Size { size: 10, limit: 5 },
        };
        assert_eq!(
            serde_json::to_value(&status).expect("json"),
            serde_json::json!({"status": "incomplete", "limit": {"reason": "size", "size": 10, "limit": 5}})
        );
        let failed = RunStatus::Failed {
            error: EngineError::Internal { detail: "x".into() },
        };
        assert_eq!(
            serde_json::to_value(&failed).expect("json"),
            serde_json::json!({"status": "failed", "error": {"kind": "internal", "detail": "x"}})
        );
    }
}
