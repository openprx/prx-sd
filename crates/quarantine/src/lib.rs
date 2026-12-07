//! Quarantine vault for the prx-sd antivirus engine.
//!
//! Provides encrypted storage for malicious files with metadata tracking,
//! restoration capabilities, and batch management operations.
//!
//! Files are encrypted with AES-256-GCM using a per-vault key, each with
//! a unique random nonce. Metadata (original path, threat name, timestamp,
//! SHA-256 hash) is stored as JSON sidecar files.

//!
//! On Unix every vault file and every file being quarantined or restored is
//! reached through directory descriptors from the walk of `prx_sd_safefs`;
//! path-based `std::fs` and `rustix::fs` calls are refused for the whole
//! crate by the path-call check (P002 batch 1e design 13.9, 14.7).
#![deny(clippy::disallowed_methods)]

#[cfg(unix)]
mod deny;
mod key;
#[cfg(not(unix))]
mod path_fallback;
pub mod restore;
#[cfg(unix)]
mod store;
mod target;
pub mod vault;

pub use prx_sd_safefs::FileStamp;
pub use restore::{batch_delete, batch_restore, cleanup_expired};
pub use target::{
    DirConfirmation, OwnerChangeConfirmation, OwnerChangeReason, RestoreDenied, RestoreOptions, RestoreReport,
    RestoreStage, RestoreTo, final_mode, suggestion_allowed,
};
pub use vault::{
    AddOptions, AddReport, AddStage, ListLimits, META_FORMAT_VERSION, Quarantine, QuarantineDenied, QuarantineId,
    QuarantineMeta, QuarantineStats, SourceAttributes, VaultListing,
};
