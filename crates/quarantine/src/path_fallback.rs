//! Platforms without the descriptor walk (Windows).
//!
//! Restore is refused here until a Windows CI job and a hardening batch exist
//! (P002 batch 1e design section 5, owner decision O1): it is the only
//! operation that writes attacker-influenced content to a chosen location,
//! and the path-based checks are bypassable with junctions, reparse points
//! and UNC forms. Add, delete and vault I/O keep their path-based code in
//! `vault.rs` and are documented as not hardened against those swaps.

use std::path::Path;

use crate::target::RestoreDenied;

/// The refusal every restore gets on this platform, returned before any
/// metadata is read or anything is decrypted.
pub fn restore_refused(to: &Path) -> anyhow::Error {
    anyhow::Error::new(RestoreDenied::UnsupportedPlatform { path: to.to_path_buf() })
}
