//! Migration from the unsigned tarball layout (P007-update-format 11, M6).
//!
//! There is no legacy set: whenever the top-level `yara/`, `ioc/`,
//! `signatures/commit_sha` or `signatures/yara-installed.json` exist (first
//! run, or later after a downgrade), they are moved by rename into
//! `legacy-backup/<UTC date>/` and never loaded. `sets/` and its state are
//! not touched; until the first signed install the engine runs on the
//! built-in tier.

use chrono::Utc;

use crate::fsx::{Dir, Entry};
use crate::store::DataDir;
use crate::{Clock, UpdateError};

const BACKUP: &str = "legacy-backup";
const LEGACY_DIRS: [&str; 2] = ["yara", "ioc"];
const LEGACY_SIGNATURE_FILES: [&str; 2] = ["commit_sha", "yara-installed.json"];
const OLD_STAGING_PREFIX: &str = ".update-staging-";

/// What the migration did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Migration {
    /// The backup directory used, relative to the data directory.
    pub backup: Option<String>,
    /// The moved entries, relative to the data directory.
    pub moved: Vec<String>,
    /// Leftover `.update-staging-*` directories removed.
    pub staging_removed: usize,
}

impl Migration {
    /// Whether the status should raise `LegacyBackupPresent`.
    pub const fn moved_anything(&self) -> bool {
        !self.moved.is_empty()
    }
}

fn backup_dir(root: &Dir, clock: &dyn Clock) -> Result<(Dir, String), UpdateError> {
    let backups = root.ensure_dir(BACKUP)?;
    let date = clock.now().with_timezone(&Utc).format("%Y-%m-%d").to_string();
    for n in 0..100u32 {
        let name = if n == 0 { date.clone() } else { format!("{date}-{n}") };
        if backups.entry(&name)? == Entry::Missing {
            let dir = backups.make_new_dir(&name)?;
            return Ok((dir, format!("{BACKUP}/{name}")));
        }
    }
    Err(UpdateError::io_msg("too many legacy backups for one day"))
}

/// Moves the legacy trees of the data directory into a backup that is never
/// loaded, and removes leftover `.update-staging-*` directories.
pub fn migrate_legacy(data_dir: &DataDir, clock: &dyn Clock) -> Result<Migration, UpdateError> {
    let root = &data_dir.root;
    let mut migration = Migration::default();
    let signatures = root.open_dir("signatures")?;
    let mut todo: Vec<(&Dir, &str, String)> = Vec::new();
    for name in LEGACY_DIRS {
        if root.entry(name)? != Entry::Missing {
            todo.push((root, name, name.to_string()));
        }
    }
    if let Some(sig) = signatures.as_ref() {
        for name in LEGACY_SIGNATURE_FILES {
            if sig.entry(name)? != Entry::Missing {
                todo.push((sig, name, format!("signatures/{name}")));
            }
        }
    }
    if !todo.is_empty() {
        let (backup, backup_name) = backup_dir(root, clock)?;
        let backup_signatures = if todo.iter().any(|(_, _, rel)| rel.starts_with("signatures/")) {
            Some(backup.make_new_dir("signatures")?)
        } else {
            None
        };
        for (from_dir, name, rel) in todo {
            let target = if rel.starts_with("signatures/") {
                backup_signatures.as_ref().unwrap_or(&backup)
            } else {
                &backup
            };
            from_dir.rename_to(name, target, name)?;
            migration.moved.push(rel);
        }
        backup.sync()?;
        root.sync()?;
        tracing::warn!(backup = %backup_name, "unsigned legacy signature trees moved to a backup that is never loaded");
        migration.backup = Some(backup_name);
    }
    for name in root.list()? {
        if name.starts_with(OLD_STAGING_PREFIX) && root.entry(&name)? == Entry::Dir {
            root.remove_tree(&name)?;
            migration.staging_removed += 1;
        }
    }
    Ok(migration)
}
