//! Quarantine vault for the prx-sd antivirus engine.
//!
//! Provides encrypted storage for malicious files with metadata tracking,
//! restoration capabilities, and batch management operations.
//!
//! New entries (metadata format 3) are sealed with the AES-128-GCM of the
//! product ciphersuite (`prx-sd-crypto`, MLS suite 0x0001) in 1 MiB
//! segments, under a key derived per entry from the vault key, with the
//! entry's identity, SHA-256, path, owner and mode bound into every
//! segment. Entries of formats 1 and 2 (AES-256-GCM under the vault key)
//! are still restored and are resealed by [`Quarantine::migrate`]. Metadata
//! (original path, threat name, timestamp, SHA-256 hash) is stored as JSON
//! sidecar files.

//!
//! On Unix every vault file and every file being quarantined or restored is
//! reached through directory descriptors from the walk of `prx_sd_safefs`;
//! path-based `std::fs` and `rustix::fs` calls are refused for the whole
//! crate by the path-call check (P002 batch 1e design 13.9, 14.7).
#![deny(clippy::disallowed_methods)]

mod crypto_v2;
#[cfg(unix)]
mod deny;
mod key;
mod legacy_v1;
pub mod migrate;
#[cfg(not(unix))]
mod path_fallback;
pub mod restore;
#[cfg(unix)]
mod store;
mod target;
pub mod vault;

pub use migrate::{EntryOutcome, KeptReason, MigrateDenied, MigrateOptions, MigrateProgress, MigrateReport};
pub use prx_sd_safefs::FileStamp;
pub use restore::{batch_delete, batch_restore, cleanup_expired};
pub use target::{
    DirConfirmation, OwnerChangeConfirmation, OwnerChangeReason, RestoreDenied, RestoreOptions, RestoreReport,
    RestoreStage, RestoreTo, final_mode, suggestion_allowed,
};
pub use vault::{
    AddOptions, AddReport, AddStage, CryptoSection, ListLimits, META_FORMAT_VERSION, MigratedFrom, Quarantine,
    QuarantineDenied, QuarantineId, QuarantineMeta, QuarantineStats, SourceAttributes, VAULT_SUITE, VaultListing,
};
