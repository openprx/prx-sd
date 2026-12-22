//! First-run setup of the data directory (P008 batch 2b audit F1; the core
//! of P002 batch 1e-5).
//!
//! Setup writes only into a data directory that is trusted for this process
//! (P008 batch 2 design 4.4) and owned by its effective user. On Unix every
//! entry is created relative to a held descriptor of that directory, without
//! following a link, and an existing entry is never replaced. An untrusted or
//! foreign-owned data directory, for example a user's `~/.prx-sd` under
//! `sudo` on macOS, is left exactly as it is, with one warning. A missing data
//! directory is created only below directories that nobody but root or the
//! effective user can change.

use std::path::Path;

use anyhow::{Context, Result};

/// The directories setup creates. `yara-local/` is the user's own rule
/// directory, never written by an update.
const SUBDIRS: [&str; 4] = ["signatures", "yara", "yara-local", "quarantine"];

/// The configuration file setup writes when there is none.
const CONFIG_FILE: &str = "config.json";

/// Prepare the data directory `data_dir`: create it when it is missing and
/// may be created, then run first-time setup if it has not run yet. A data
/// directory that is not trusted, or not owned by this user, is skipped with
/// a warning and nothing is written. A failed setup is a warning; a missing
/// data directory that cannot be created is an error.
pub fn prepare(data_dir: &Path) -> Result<()> {
    match imp::open(data_dir)? {
        Opened::Skip(reason) => {
            tracing::warn!(
                data_dir = ?data_dir,
                "data directory not trusted for this user ({reason}); first-run setup skipped, nothing written"
            );
        }
        Opened::Ready(dir) => {
            if let Err(e) = setup(&dir, data_dir) {
                tracing::warn!("First-run setup encountered an error: {e:#}");
                eprintln!("Warning: first-run setup incomplete ({e:#}). Some features may be limited.");
            }
        }
    }
    Ok(())
}

/// What [`imp::open`] decided.
enum Opened {
    /// Setup does not touch the directory, for this reason.
    Skip(String),
    /// A trusted data directory owned by this user.
    Ready(imp::Ready),
}

/// What is already there in a ready data directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigEntry {
    Missing,
    /// A symbolic link (dangling or not): left as it is, never written
    /// through.
    Link,
    Present,
}

/// First-run setup in a ready data directory; `shown` is the path as the
/// user named it, for the output.
fn setup(dir: &imp::Ready, shown: &Path) -> Result<()> {
    let config = dir.config_entry()?;
    if config != ConfigEntry::Missing && dir.signatures_present()? {
        return Ok(());
    }

    eprintln!("Welcome to Sylvode SD! Setting up for first use...");

    // 1. Create the directory structure.
    for name in SUBDIRS {
        dir.make_subdir(name)
            .with_context(|| format!("failed to create {name} directory"))?;
    }
    eprintln!("{}", crate::created_dirs_line(shown));

    // 2. Import embedded hash signatures (EICAR, WannaCry, etc.) into LMDB.
    //    Through the gate (design 16.4).
    match crate::embedded_rules::import_embedded_hashes(dir.trust()) {
        Ok(0) => {} // already populated or empty
        Ok(n) => eprintln!("  Imported {n} built-in hash signatures"),
        Err(e) => eprintln!("  Warning: failed to import embedded hashes: {e:#}"),
    }

    // 3. Create the default configuration if there is none. A link at the
    //    name is never written through.
    match config {
        ConfigEntry::Missing => {
            let work = dir.work();
            let defaults = prx_sd_core::ScanConfig::default()
                .with_signatures_dir(work.join("signatures"))
                .with_yara_rules_dir(work.join("yara"))
                .with_quarantine_dir(work.join("quarantine"));
            let json = serde_json::to_string_pretty(&defaults).context("failed to serialize default config")?;
            dir.write_new_config(json.as_bytes())
                .context("failed to write default config")?;
            eprintln!("  Created default configuration");
        }
        ConfigEntry::Link => {
            eprintln!("  {CONFIG_FILE} is a symbolic link; left as it is, no default configuration written");
        }
        ConfigEntry::Present => {}
    }

    // 4. Signatures are downloaded by `sd update`, not here: setup runs
    //    synchronously before the command, and works offline.
    eprintln!("  Downloading latest threat signatures...");
    eprintln!("  (Run 'sd update' to download the latest signature database)");

    eprintln!("  Setup complete! Run 'sd scan <path>' to start scanning.");
    Ok(())
}

#[cfg(unix)]
mod imp {
    use std::ffi::OsStr;
    use std::io::Write as _;
    use std::path::{Component, Path, PathBuf};

    use anyhow::{Context, Result};
    use prx_sd_core::DataDirTrust;
    use prx_sd_core::datadir::ancestor_trusted;
    use prx_sd_safefs::fsat::{self, Dir, EntryKind, OpenError};

    use super::{CONFIG_FILE, ConfigEntry, Opened};

    /// A trusted data directory owned by this user, held open.
    pub struct Ready {
        /// Its canonical path.
        work: PathBuf,
        /// Its descriptor: every entry is made relative to it.
        dir: Dir,
        euid: u32,
        /// The trust decision that judged it.
        trust: DataDirTrust,
    }

    /// `data_dir` as an absolute path whose existing part is resolved: the
    /// canonical path of the deepest existing ancestor followed by the
    /// missing names. `None` when a missing part is not a plain name.
    fn resolvable(data_dir: &Path) -> Option<PathBuf> {
        let absolute = std::path::absolute(data_dir).ok()?;
        let mut missing = Vec::new();
        let mut cur = absolute.as_path();
        loop {
            if let Ok(mut resolved) = std::fs::canonicalize(cur) {
                for name in missing.iter().rev() {
                    resolved.push(name);
                }
                return Some(resolved);
            }
            match cur.components().next_back()? {
                Component::Normal(name) => missing.push(name.to_os_string()),
                _ => return None,
            }
            cur = cur.parent()?;
        }
    }

    /// Decide whether setup may write into `data_dir`, creating it first
    /// when it is missing and everything above it is trusted.
    pub fn open(data_dir: &Path) -> Result<Opened> {
        let euid = fsat::effective_uid();
        let Some(path) = resolvable(data_dir) else {
            return Ok(Opened::Skip("it cannot be resolved".to_string()));
        };
        // Links are followed only inside trusted directories; a dangling
        // link or one in a directory others can change stops the walk.
        let walked = match fsat::walk(&path, euid) {
            Ok(walked) => walked,
            Err(e) => return Ok(Opened::Skip(format!("it cannot be resolved safely: {e}"))),
        };
        let dir_path = if walked.missing.is_empty() {
            walked.physical
        } else {
            if !walked.chain.iter().all(|d| ancestor_trusted(d.uid, d.mode, euid)) {
                return Ok(Opened::Skip(
                    "it does not exist and a directory above it can be changed by another user".to_string(),
                ));
            }
            let created = fsat::create_missing_dirs(
                walked.deepest,
                &walked.physical,
                &walked.missing,
                &fsat::CreatePolicy::new(euid, &|_| false),
            )
            .with_context(|| format!("failed to create the data directory {}", path.display()))?;
            created.physical().to_path_buf()
        };
        let trust = DataDirTrust::assess(&dir_path);
        if let Some(reason) = trust.reason() {
            return Ok(Opened::Skip(reason.describe().to_string()));
        }
        if trust.owner() != Some(euid) {
            return Ok(Opened::Skip("it is owned by another user".to_string()));
        }
        let Some(work) = trust.trusted_dir() else {
            return Ok(Opened::Skip("it cannot be resolved".to_string()));
        };
        let held = match fsat::walk(work, euid) {
            Ok(held) if held.missing.is_empty() && held.deepest.uid() == euid && held.deepest.trusted() => held,
            _ => return Ok(Opened::Skip("it changed while it was checked".to_string())),
        };
        let work = work.to_path_buf();
        Ok(Opened::Ready(Ready {
            work,
            dir: held.deepest,
            euid,
            trust,
        }))
    }

    impl Ready {
        /// The canonical path of the data directory.
        pub fn work(&self) -> &Path {
            &self.work
        }

        /// The trust decision that judged it.
        pub const fn trust(&self) -> &DataDirTrust {
            &self.trust
        }

        /// What is at `config.json`, without following a link.
        pub fn config_entry(&self) -> Result<ConfigEntry> {
            Ok(match fsat::entry_kind(&self.dir, OsStr::new(CONFIG_FILE))? {
                EntryKind::Missing => ConfigEntry::Missing,
                EntryKind::Symlink => ConfigEntry::Link,
                EntryKind::RegularFile | EntryKind::Directory | EntryKind::Other => ConfigEntry::Present,
            })
        }

        /// Whether `signatures/` is a directory (not a link).
        pub fn signatures_present(&self) -> Result<bool> {
            Ok(fsat::entry_kind(&self.dir, OsStr::new("signatures"))? == EntryKind::Directory)
        }

        /// Create the directory `name` (mode `0700`) unless it exists, and
        /// check that what is there is a directory and not a link.
        pub fn make_subdir(&self, name: &str) -> Result<()> {
            let name = OsStr::new(name);
            fsat::make_dir(&self.dir, name)?;
            match fsat::open_existing_dir(&self.dir, name, self.euid) {
                Ok(_) => Ok(()),
                Err(OpenError::Changed) => anyhow::bail!("it is not a directory (a symbolic link?); left as it is"),
                Err(OpenError::Io(e)) => Err(e.into()),
            }
        }

        /// Write `config.json`, which must not exist: created exclusively,
        /// mode `0600`, never through a link.
        pub fn write_new_config(&self, content: &[u8]) -> Result<()> {
            let mut file = fsat::create_file_exclusive(&self.dir, OsStr::new(CONFIG_FILE))?;
            file.write_all(content)?;
            file.sync_all()?;
            Ok(())
        }
    }
}

#[cfg(not(unix))]
mod imp {
    use std::path::{Path, PathBuf};

    use anyhow::Result;
    use prx_sd_core::DataDirTrust;

    use super::{CONFIG_FILE, ConfigEntry, Opened};

    /// A trusted data directory.
    pub struct Ready {
        work: PathBuf,
        trust: DataDirTrust,
    }

    /// Create `data_dir` when it is missing, then decide whether setup may
    /// write into it.
    pub fn open(data_dir: &Path) -> Result<Opened> {
        std::fs::create_dir_all(data_dir)?;
        let trust = DataDirTrust::assess(data_dir);
        Ok(match trust.trusted_dir().map(Path::to_path_buf) {
            Some(work) => Opened::Ready(Ready { work, trust }),
            None => Opened::Skip(
                trust
                    .reason()
                    .map_or("it cannot be resolved", |r| r.describe())
                    .to_string(),
            ),
        })
    }

    impl Ready {
        pub fn work(&self) -> &Path {
            &self.work
        }

        pub const fn trust(&self) -> &DataDirTrust {
            &self.trust
        }

        pub fn config_entry(&self) -> Result<ConfigEntry> {
            Ok(match std::fs::symlink_metadata(self.work.join(CONFIG_FILE)) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => ConfigEntry::Missing,
                Err(e) => return Err(e.into()),
                Ok(m) if m.file_type().is_symlink() => ConfigEntry::Link,
                Ok(_) => ConfigEntry::Present,
            })
        }

        pub fn signatures_present(&self) -> Result<bool> {
            Ok(std::fs::symlink_metadata(self.work.join("signatures")).is_ok_and(|m| m.is_dir()))
        }

        pub fn make_subdir(&self, name: &str) -> Result<()> {
            std::fs::create_dir_all(self.work.join(name))?;
            Ok(())
        }

        pub fn write_new_config(&self, content: &[u8]) -> Result<()> {
            use std::io::Write as _;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(self.work.join(CONFIG_FILE))?;
            file.write_all(content)?;
            Ok(())
        }
    }
}
