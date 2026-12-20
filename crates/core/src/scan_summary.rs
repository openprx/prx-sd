//! Structured directory scan summary and error types shared across CLI,
//! USB scanning, and the SDK.
//!
//! Traversal errors (`WalkError`) are kept separate from per-file scan errors
//! (`FileScanError`) so unreadable subdirectories do not distort the scanned
//! file denominator and unreadable files are never reported as `Clean`.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::result::{ScanResult, SkipReason};
use crate::scanner::WalkPlan;

/// A directory or entry that could not be traversed during the walk (for
/// example `EACCES` on a subdirectory).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct WalkError {
    /// Path where traversal failed, if reported by the walker.
    pub path: Option<PathBuf>,
    /// Human-readable error message.
    pub message: String,
}

impl WalkError {
    /// Create a new walk error record.
    #[must_use]
    pub fn new(path: Option<PathBuf>, message: impl Into<String>) -> Self {
        Self {
            path,
            message: message.into(),
        }
    }
}

/// A file selected by the walk that could not be scanned (for example it could
/// not be opened or read).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct FileScanError {
    /// Path of the file that failed to scan.
    pub path: PathBuf,
    /// Human-readable error message.
    pub message: String,
    /// Wall-clock milliseconds spent before the failure.
    pub elapsed_ms: u64,
}

impl FileScanError {
    /// Create a new file scan error record.
    #[must_use]
    pub fn new(path: PathBuf, message: impl Into<String>, elapsed_ms: u64) -> Self {
        Self {
            path,
            message: message.into(),
            elapsed_ms,
        }
    }
}

/// Coverage classification of a scan run over its requested scope.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ScanCoverage {
    /// Every file in the requested scope was scanned completely.
    Complete,
    /// At least one file error, walk error, incomplete file analysis, size-limit
    /// skip, or explicit-target skip prevented full coverage of the scope.
    Partial,
    /// The scan stopped early due to cooperative cancellation.
    Cancelled,
    /// Coverage could not be determined (for example from a legacy array-only
    /// input without summary metadata).
    #[default]
    Unknown,
}

impl ScanCoverage {
    /// Wire and display label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Cancelled => "cancelled",
            Self::Unknown => "unknown",
        }
    }

    /// Derive coverage from scan outcome counters.
    #[must_use]
    pub const fn derive(
        cancelled: bool,
        errors: usize,
        walk_errors: usize,
        incomplete: usize,
        skipped_too_large: usize,
        named_target_skipped: bool,
    ) -> Self {
        if cancelled {
            Self::Cancelled
        } else if errors > 0 || walk_errors > 0 || incomplete > 0 || skipped_too_large > 0 || named_target_skipped {
            Self::Partial
        } else {
            Self::Complete
        }
    }
}

/// Complete output of a single-pass directory scan: scanned results, per-file
/// errors, directory traversal errors, skip counts, and cancellation state.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct DirectoryScanSummary {
    /// Successfully scanned file results in walk order (skipped files are
    /// counted in [`Self::walk_plan`] rather than included here).
    pub results: Vec<ScanResult>,
    /// Files selected by the walk that failed to scan, in walk order.
    pub file_errors: Vec<FileScanError>,
    /// Directory traversal errors encountered during the walk.
    pub walk_errors: Vec<WalkError>,
    /// Walk counts (planned files, skip counts by reason, walk error count).
    pub walk_plan: WalkPlan,
    /// Whether the scan stopped early due to cancellation.
    pub cancelled: bool,
}

impl DirectoryScanSummary {
    /// Count of files that failed to scan.
    #[must_use]
    pub const fn error_count(&self) -> usize {
        self.file_errors.len()
    }

    /// Count of traversal errors during the walk.
    #[must_use]
    pub const fn walk_error_count(&self) -> usize {
        self.walk_plan.walk_errors
    }

    /// Derive coverage for this summary.
    #[must_use]
    pub fn coverage(&self) -> ScanCoverage {
        let incomplete = self
            .results
            .iter()
            .filter(|r| r.skipped.is_none() && !r.incomplete.is_empty())
            .count();
        let named_target_skipped = self.results.iter().any(|r| r.skipped.is_some());
        ScanCoverage::derive(
            self.cancelled,
            self.file_errors.len(),
            self.walk_plan.walk_errors,
            incomplete,
            self.walk_plan.skipped_too_large,
            named_target_skipped,
        )
    }

    /// Record a post-walk skip (for example a file that grew over `max_file_size`
    /// between planning and opening).
    pub const fn count_skip(&mut self, reason: Option<&SkipReason>) {
        match reason {
            Some(SkipReason::DefaultExclusion { .. }) => self.walk_plan.skipped_default_exclusion += 1,
            Some(SkipReason::UserExclusion) => self.walk_plan.skipped_user_exclusion += 1,
            Some(_) => self.walk_plan.skipped_too_large += 1,
            None => {}
        }
    }

    /// Merge another summary (for example a second USB mount) into this one.
    pub fn merge(&mut self, other: Self) {
        self.results.extend(other.results);
        self.file_errors.extend(other.file_errors);
        self.walk_errors.extend(other.walk_errors);
        self.walk_plan.files += other.walk_plan.files;
        self.walk_plan.skipped_default_exclusion += other.walk_plan.skipped_default_exclusion;
        self.walk_plan.skipped_user_exclusion += other.walk_plan.skipped_user_exclusion;
        self.walk_plan.skipped_too_large += other.walk_plan.skipped_too_large;
        self.walk_plan.walk_errors += other.walk_plan.walk_errors;
        self.cancelled |= other.cancelled;
    }
}
