// This crate uses unsafe for libc::kill in rootkit detection.
// All unsafe blocks have SAFETY comments.
#![allow(unsafe_code)]

//! `prx-sd-core` -- Scan coordination engine for the prx-sd antivirus toolkit.
//!
//! This crate glues together signature matching, YARA rules, format parsing,
//! and heuristic analysis into a single, thread-safe [`ScanEngine`] that
//! exposes file, directory, and in-memory scanning.
//!
//! # Quick start
//!
//! ```rust,no_run
//! use prx_sd_core::{ScanConfig, ScanEngine};
//!
//! let config = ScanConfig::default();
//! let engine = ScanEngine::new(config).expect("engine init");
//! let results = engine.scan_directory(std::path::Path::new("/tmp/suspect"));
//! for r in &results {
//!     if r.is_threat() {
//!         println!("{}: {} ({:?})", r.path.display(), r.threat_level, r.detection_type);
//!     }
//! }
//! ```

pub mod config;
pub mod config_file;
pub mod datadir;
pub mod engine;
pub mod engines;
pub mod exclusions;
pub mod limits;
pub mod magic;
#[cfg(target_os = "linux")]
pub mod memscan;
pub mod orchestrator;
pub mod result;
#[cfg(target_os = "linux")]
pub mod rootkit;
pub mod scan_summary;
pub mod scanner;
mod selfmatch;
pub mod sigdb;
pub mod virustotal;
pub mod yara_levels;

// Re-export the primary public API at the crate root for convenience.
pub use config::ScanConfig;
pub use datadir::{DataDirTrust, UNTRUSTED_READ_CAP, UntrustedReason, untrusted_data_dir_message};
pub use engine::ScanEngine;
pub use exclusions::{ExclusionOffReason, ExclusionState};
pub use magic::{FileType, detect_magic};
pub use orchestrator::{Orchestrator, ScanOptions};
// The types the engine and object incomplete entries carry.
pub use prx_sd_engine::{EngineId, Limit};
pub use prx_sd_safefs::FileStamp;
pub use prx_sd_signatures::yara::RuleTier;
pub use result::{
    ActionBasis, Detection, DetectionType, ExclusionArea, INCOMPLETE_ERROR_NAME, INCOMPLETE_TIME_LIMIT_NAME,
    Incomplete, LevelSource, SELF_MATCH_DETAIL, ScanResult, Severity, SkipReason, ThreatLevel,
};
pub use scan_summary::{DirectoryScanSummary, FileScanError, ScanCoverage, WalkError};
pub use scanner::{ScannedFile, WalkPlan};
pub use sigdb::{
    HashDbOffReason, HashDbState, SignatureDbDetail, SignatureDbOpen, SignatureDbProblem, SignatureStatsRead,
    describe_detail, open_signature_db, read_signature_stats,
};
pub use yara_levels::{LevelPolicy, YaraLevels};

#[cfg(test)]
mod engine_port_tests;
#[cfg(test)]
mod exclusions_tests;
#[cfg(test)]
mod legacy_scan;
#[cfg(test)]
mod orchestrator_tests;
