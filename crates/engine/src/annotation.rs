//! Context annotations (P010 E0 contract section 3.7): facts about an object
//! that may lower (trust) or raise (prevalence) findings in the merge, never
//! findings themselves.

use serde::{Deserialize, Serialize};

/// One annotation of a context engine.
///
/// Batch E1 carries the two kinds the merge reads; signer and package-owner
/// annotations arrive with the context engines that produce them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Annotation {
    /// The object's trust class (code signature, package database).
    Trust { class: TrustClass },
    /// Local prevalence. A context engine emits it only when its raise rule
    /// holds (first seen recently and run from a user-writable place, P010
    /// B6.1); the merge then raises heuristic findings by one step, never
    /// above Medium.
    Prevalence {
        first_seen: chrono::DateTime<chrono::Utc>,
        sightings: u64,
    },
}

/// How far an object is trusted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum TrustClass {
    Platform,
    PackageVerified,
    DeveloperIdNotarized,
    Unknown,
}

impl TrustClass {
    /// Whether this class may lower findings (contract 6.3).
    pub const fn lowers(self) -> bool {
        matches!(
            self,
            Self::Platform | Self::PackageVerified | Self::DeveloperIdNotarized
        )
    }
}
