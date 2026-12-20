//! Shared signed-update coordinator used by CLI, daemon, and SDK.
//!
//! Unifies online (`GitHub` / `Mirror`) and offline (`Directory`) signed
//! updates under the same verification, staging, atomic generation switch,
//! rollback, and local-overlay separation boundaries.

use std::path::{Path, PathBuf};

use crate::grammar::{Semver, Serial};
use crate::keys::Keyring;
use crate::migrate::{Migration, migrate_legacy};
use crate::net::{ClientInfo, UpdateSource};
use crate::open::{OpenSet, open_current};
use crate::rollback::{RollbackOptions, rollback};
use crate::store::DataDir;
use crate::update::{UpdateOptions, update};
use crate::{Clock, KindOutcome, SetKind, UpdateError, UpdateProgress, UpdateReport};

/// Paths of locally imported operator overlays.
///
/// Overlays live strictly outside `<data_dir>/sets/` so remote feed updates,
/// upstream revocations, and generation rollbacks never overwrite or delete
/// local rules or hashes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalOverlayPaths {
    pub yara_local: PathBuf,
    pub hashes_local: PathBuf,
    pub ioc_local: PathBuf,
}

impl LocalOverlayPaths {
    /// Resolve local overlay paths beneath `data_dir`.
    #[must_use]
    pub fn for_data_dir(data_dir: &Path) -> Self {
        Self {
            yara_local: data_dir.join("yara-local"),
            hashes_local: data_dir.join("hashes-local"),
            ioc_local: data_dir.join("ioc-local"),
        }
    }
}

/// Snapshot of the currently active verified generation for a set kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveGeneration {
    pub kind: SetKind,
    pub serial: Option<Serial>,
    pub tree_path: Option<PathBuf>,
    pub db_path: Option<PathBuf>,
    pub builtin_fallback: bool,
}

/// Unified coordinator for signed content transactions.
#[derive(Debug, Clone)]
pub struct UpdateCoordinator {
    data_dir: PathBuf,
    client: ClientInfo,
}

impl UpdateCoordinator {
    /// Create a coordinator bound to `data_dir` and client version `version`.
    #[must_use]
    pub fn new(data_dir: impl Into<PathBuf>, version: Semver) -> Self {
        Self {
            data_dir: data_dir.into(),
            client: ClientInfo { version },
        }
    }

    /// The data directory managed by this coordinator.
    #[must_use]
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Local overlay directories preserved across all remote updates and
    /// rollbacks.
    #[must_use]
    pub fn local_overlays(&self) -> LocalOverlayPaths {
        LocalOverlayPaths::for_data_dir(&self.data_dir)
    }

    /// Execute a verified online or offline update transaction.
    pub fn run(
        &self,
        keys: &Keyring,
        src: &UpdateSource,
        kinds: &[SetKind],
        opts: &UpdateOptions<'_>,
        progress: &dyn Fn(UpdateProgress),
    ) -> Result<UpdateReport, UpdateError> {
        let dir = DataDir::open(&self.data_dir)?;
        update(&dir, keys, src, &self.client, kinds, opts, progress)
    }

    /// Roll back `kind` to the newest verified kept generation that is not
    /// blocked.
    pub fn rollback(
        &self,
        keys: &Keyring,
        kind: SetKind,
        opts: &RollbackOptions<'_>,
    ) -> Result<KindOutcome, UpdateError> {
        let dir = DataDir::open(&self.data_dir)?;
        rollback(&dir, keys, kind, opts)
    }

    /// Migrate a legacy unsigned installation into a recoverable backup before
    /// enabling signed generations.
    pub fn migrate_legacy(&self, clock: &dyn Clock) -> Result<Migration, UpdateError> {
        let dir = DataDir::open(&self.data_dir)?;
        migrate_legacy(&dir, clock)
    }

    /// Inspect the currently active verified generation for `kind` without
    /// writing anything to disk.
    pub fn active_generation(
        &self,
        keys: &Keyring,
        kind: SetKind,
        clock: &dyn Clock,
    ) -> Result<ActiveGeneration, UpdateError> {
        let dir = DataDir::open(&self.data_dir)?;
        match open_current(&dir, keys, kind, clock)? {
            OpenSet::Signed(set) => Ok(ActiveGeneration {
                kind,
                serial: Some(set.serial),
                tree_path: Some(set.tree_path()),
                db_path: Some(set.db_path()),
                builtin_fallback: false,
            }),
            OpenSet::Builtin { .. } => Ok(ActiveGeneration {
                kind,
                serial: None,
                tree_path: None,
                db_path: None,
                builtin_fallback: true,
            }),
        }
    }
}
