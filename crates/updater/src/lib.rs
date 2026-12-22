//! The verified update client of Sylvode SD (P007 batch 4,
//! `docs/plans/P007-update-format.md` section 6).
//!
//! One implementation for `sd update`, the daemon and the SDK job:
//!
//! - [`update`]: fetch each kind's manifest and signature file from one
//!   publication tag, verify the signature against the pinned keys
//!   ([`keys`]), check key epoch, expiry with a clock floor, `min_client`,
//!   anti-rollback and the blocked list, then download the index and the
//!   full bundle under the manifest's caps, confirm their SHA-256 before
//!   any parsing, unpack into a private staging directory under the path
//!   and archive rules, check every file against the index, validate the
//!   kind, and switch atomically (rename, pending record, pointer file,
//!   commit). Crash recovery runs first, under the update lock.
//! - [`rollback`]: back to the newest kept set that is not blocked.
//! - [`open_current`]: the checked current set for the engine, or the
//!   built-in tier, never unsigned data.
//! - [`migrate_legacy`]: moves the unsigned tarball layout into a backup.
//!
//! All cryptography goes through `prx-sd-crypto`: labelled signatures of
//! suite 0x0001 through `PinnedKeys::verify_signed_file`, the labelled index
//! digest, and plain SHA-256 for asset hashes.
//!
//! The functions are blocking; callers on an async runtime run them with
//! `spawn_blocking`.

mod archive;
pub mod community;
mod coordinator;
mod error;
mod fsx;
mod grammar;
mod index;
mod json;
pub mod keys;
mod kind;
mod manifest;
mod migrate;
mod net;
mod open;
pub mod release;
pub mod reload;
mod rollback;
mod state;
mod store;
mod update;
mod validate;

use chrono::{DateTime, Utc};

pub use coordinator::{ActiveGeneration, LocalOverlayPaths, UpdateCoordinator};
pub use error::{SigRefusal, UpdateError};
pub use grammar::{Semver, Serial};
pub use keys::{Keyring, PinEpoch, RoleFloors};
pub use kind::{KindLimits, SetKind};
pub use manifest::Manifest;
pub use migrate::{Migration, migrate_legacy};
pub use net::{ClientInfo, UpdateSource};
pub use open::{OpenSet, SignedSet, open_current, role_floors};
pub use release::{
    RELEASE_MANIFEST_SCHEMA, RELEASE_TARGETS, ReleaseAsset, ReleaseManifest, verify_signed_release_manifest,
};
pub use reload::{
    ConsumerAck, ConsumerKind, ReloadLedger, ReloadState, UPDATE_PIPELINE_RECEIPT_SCHEMA, UpdatePipelineReceipt,
    UpdatePipelineStage,
};
pub use rollback::{RollbackOptions, recover, rollback};
pub use store::DataDir;
pub use update::{BAD_SIGNATURE_RETRY, UpdateOptions, update};
#[cfg(feature = "test-hooks")]
pub use update::{FailPoint, TestHooks};
pub use validate::{KindValidator, Validators};

/// The wall clock.
pub trait Clock: Send + Sync {
    fn now(&self) -> DateTime<Utc>;
}

/// The system clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}

/// Install stages for progress reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallStage {
    Index,
    Unpack,
    Validate,
    Switch,
}

/// Progress of an update run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateProgress {
    /// Fetching the manifest of a kind.
    Checking { kind: SetKind },
    /// A verified remote manifest.
    RemoteSet {
        kind: SetKind,
        serial: Serial,
        created: DateTime<Utc>,
        expires: DateTime<Utc>,
        local_serial: Option<Serial>,
    },
    /// Bytes of the full bundle received.
    Downloading { kind: SetKind, received: u64, total: u64 },
    /// Validating a staged set.
    Verifying { kind: SetKind },
    /// An install stage started.
    Stage { kind: SetKind, stage: InstallStage },
}

/// The result of one kind in a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KindResult {
    /// The offered serial is the current set.
    UpToDate { serial: Serial },
    /// `check_only`: a newer set would be installed.
    UpdateAvailable { serial: Serial, from: Option<Serial> },
    /// A set was installed and switched to; reload the kind's consumers.
    Updated { serial: Serial, from: Option<Serial> },
    /// A rollback switched to an earlier set; reload the kind's consumers.
    RolledBack { serial: Serial, from: Option<Serial> },
    /// No signed release of this kind exists yet (silent).
    Unavailable,
    /// Refused; nothing of the active set changed.
    Refused { error: UpdateError },
}

/// One kind's outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KindOutcome {
    pub kind: SetKind,
    pub result: KindResult,
}

/// Status warnings (P007-update-format 6.9, 6.10, 11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Warning {
    /// No signed set of the kind is installed; the built-in tier runs.
    NoSignedSet { kind: SetKind },
    /// An installed set failed 6.9; an earlier set or the built-in tier runs.
    SetUnverified { kind: SetKind },
    /// The set is older than the kind's stale warning age.
    SetStale { kind: SetKind },
    /// The set has expired; it stays in use.
    SetExpired { kind: SetKind },
    /// The wall clock is more than 24 h below the time floor, or every
    /// fetched kind was not yet valid or expired.
    ClockSkew,
}

/// The outcomes and warnings of an update run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateReport {
    pub outcomes: Vec<KindOutcome>,
    pub warnings: Vec<Warning>,
}

impl UpdateReport {
    /// The outcome of `kind`, if it was requested.
    pub fn outcome(&self, kind: SetKind) -> Option<&KindResult> {
        self.outcomes.iter().find(|o| o.kind == kind).map(|o| &o.result)
    }
}
