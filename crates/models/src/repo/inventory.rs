//! Folder inventory (library path only, design 4.3).
//!
//! The entries of a real
//! directory, read through its descriptor, with the name and head judgements
//! of [`super::weights`] applied to each.
//!
//! No path is opened by name from outside the directory: entries are listed
//! with [`prx_sd_safefs::fsat::list_names`], looked at with `statat` without
//! following links, and opened with `O_NOFOLLOW`. Directories are listed, not
//! entered.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::os::unix::fs::FileExt;

use prx_sd_safefs::fsat::{Dir, EntryKind, OpenFileError, entry_facts, list_names, open_file_nofollow};

use super::{RepoContext, Sink, referenced_files, weights};
use crate::budget::{Budget, Limit};
use crate::detect::head::{HEAD_LEN, HeadMagic};
use crate::finding::{Analysis, Evidence, LengthCap, sanitise};
use crate::source::SourceError;

/// Entries listed before the inventory stops (design 6.6: 5 000 findings, 1 000
/// per rule is the engine's limit; the directory cap is twice the finding cap).
pub const INVENTORY_MAX_ENTRIES: usize = 10_000;
/// Largest `config.json` or `tokenizer_config.json` the inventory reads.
const CONFIG_MAX: u64 = 4 * 1024 * 1024;

/// What an entry is, without following a link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryType {
    File,
    Directory,
    Symlink,
    Other,
}

/// One entry of the folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryEntry {
    /// Sanitised, at most 256 bytes.
    pub name: String,
    pub kind: EntryType,
    pub size: u64,
    /// The recognised magic of a regular file's first bytes.
    pub magic: Option<HeadMagic>,
}

/// The folder as read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepoInventory {
    /// Sorted by name, at most the entry cap.
    pub entries: Vec<InventoryEntry>,
    pub config_json: Option<Vec<u8>>,
    pub tokenizer_config_json: Option<Vec<u8>>,
}

impl RepoInventory {
    /// The context for analysing the files of this folder.
    pub fn context(&self) -> RepoContext {
        RepoContext {
            entries: Some(self.entries.iter().map(|e| e.name.clone()).collect()),
            config_json: self.config_json.clone(),
            tokenizer_config_json: self.tokenizer_config_json.clone(),
            ..RepoContext::default()
        }
    }
}

/// Reads `dir` with the default entry cap.
pub fn inventory(dir: &Dir, b: &Budget) -> Result<Analysis<RepoInventory>, SourceError> {
    inventory_capped(dir, b, INVENTORY_MAX_ENTRIES)
}

/// Reads `dir`, listing at most `cap` entries. A larger directory is
/// incomplete (the first `cap` names in order are inspected). An i/o error is
/// the error; a budget refusal makes the result incomplete.
pub fn inventory_capped(dir: &Dir, b: &Budget, cap: usize) -> Result<Analysis<RepoInventory>, SourceError> {
    let mut names = list_names(dir)?;
    names.sort();
    let mut incomplete = if names.len() > cap {
        names.truncate(cap);
        Some(Limit::unsupported(&format!("directory over {cap} entries")))
    } else {
        None
    };
    let mut inv = RepoInventory::default();
    let mut sink = Sink::default();
    let run = fill(dir, &names, b, &mut inv, &mut sink);
    match run {
        Ok(()) => {}
        Err(SourceError::Limit(l)) => {
            if incomplete.is_none() {
                incomplete = Some(l);
            }
        }
        Err(e) => return Err(e),
    }
    Ok(Analysis {
        facts: inv,
        findings: sink.findings,
        incomplete,
    })
}

/// Reads the configs, then every entry.
fn fill(
    dir: &Dir,
    names: &[OsString],
    b: &Budget,
    inv: &mut RepoInventory,
    sink: &mut Sink,
) -> Result<(), SourceError> {
    inv.config_json = read_config(dir, "config.json", names, b)?;
    inv.tokenizer_config_json = read_config(dir, "tokenizer_config.json", names, b)?;
    let configs: Vec<&[u8]> = [&inv.config_json, &inv.tokenizer_config_json]
        .into_iter()
        .filter_map(|c| c.as_deref())
        .collect();
    let referenced = referenced_files(&configs);
    let mut entries = Vec::with_capacity(names.len());
    for name in names {
        b.check()?;
        if let Some(entry) = inspect(dir, name, &referenced, b, sink)? {
            entries.push(entry);
        }
    }
    inv.entries = entries;
    Ok(())
}

/// Reads a config file of the folder when it is a regular file within the cap.
fn read_config(dir: &Dir, name: &str, names: &[OsString], b: &Budget) -> Result<Option<Vec<u8>>, SourceError> {
    if !names.iter().any(|n| n.as_os_str() == OsStr::new(name)) {
        return Ok(None);
    }
    let file = match open_file_nofollow(dir, OsStr::new(name)) {
        Ok(f) => f,
        Err(OpenFileError::Symlink | OpenFileError::Missing) => return Ok(None),
        Err(OpenFileError::Io(e)) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > CONFIG_MAX {
        return Ok(None);
    }
    let _reservation = b.alloc(meta.len())?;
    b.read(meta.len())?;
    let mut bytes = Vec::new();
    (&file).take(CONFIG_MAX).read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

/// One entry: its kind, size and head, and the findings they give.
fn inspect(
    dir: &Dir,
    name: &OsStr,
    referenced: &BTreeSet<String>,
    b: &Budget,
    sink: &mut Sink,
) -> Result<Option<InventoryEntry>, SourceError> {
    let Some(facts) = entry_facts(dir, name)? else {
        return Ok(None);
    };
    let lossy = name.to_string_lossy();
    let shown = sanitise(&lossy, LengthCap::Bytes(256));
    let kind = match facts.kind {
        EntryKind::RegularFile => EntryType::File,
        EntryKind::Directory => EntryType::Directory,
        EntryKind::Symlink => EntryType::Symlink,
        EntryKind::Missing | EntryKind::Other => EntryType::Other,
    };
    let mut entry = InventoryEntry {
        name: shown.clone(),
        kind,
        size: facts.stamp.size,
        magic: None,
    };
    if kind == EntryType::File {
        entry.magic = head_of(dir, name, b)?;
    }
    judge(&lossy, &shown, &entry, referenced, sink);
    Ok(Some(entry))
}

fn judge(name: &str, shown: &str, entry: &InventoryEntry, referenced: &BTreeSet<String>, sink: &mut Sink) {
    if entry.kind == EntryType::File {
        if weights::is_weights_name(name) {
            if let Some(m) = entry.magic
                && weights::mismatch(name, m)
            {
                sink.push(
                    "PM-REPO-007",
                    Evidence::default()
                        .with_key(shown)
                        .with_excerpt(weights::magic_label(m).as_bytes()),
                );
            }
            return;
        }
        if weights::not_analysed(name) {
            sink.push("PM-REPO-012", Evidence::default().with_key(shown));
            return;
        }
        let is_llamafile = weights::extension(name).is_some_and(|e| e == "llamafile");
        let by_magic = entry
            .magic
            .filter(|m| weights::unexpected_by_magic(*m) && !is_llamafile);
        if let Some(m) = by_magic {
            sink.push(
                "PM-REPO-008",
                Evidence::default()
                    .with_key(shown)
                    .with_excerpt(weights::magic_label(m).as_bytes()),
            );
        } else if weights::unexpected_by_name(name, referenced.contains(name)) {
            sink.push(
                "PM-REPO-008",
                Evidence::default()
                    .with_key(shown)
                    .with_excerpt(b"executable or script by name"),
            );
        }
    }
}

/// The recognised magic of the first bytes of a regular file.
fn head_of(dir: &Dir, name: &OsStr, b: &Budget) -> Result<Option<HeadMagic>, SourceError> {
    let file = match open_file_nofollow(dir, name) {
        Ok(f) => f,
        Err(OpenFileError::Symlink | OpenFileError::Missing) => return Ok(None),
        Err(OpenFileError::Io(e)) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Ok(None);
    }
    let len = meta.len();
    let mut head = Vec::with_capacity(HEAD_LEN);
    (&file)
        .take(u64::try_from(HEAD_LEN).unwrap_or(64))
        .read_to_end(&mut head)?;
    b.read(u64::try_from(head.len()).unwrap_or(0))?;
    weights::head_magic(&head, len, |at| {
        if at.checked_add(4).is_none_or(|end| end > len) {
            return Ok(None);
        }
        let mut sig = [0u8; 4];
        match file.read_exact_at(&mut sig, at) {
            Ok(()) => {
                b.read(4)?;
                Ok(Some(sig))
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(None),
            Err(e) => Err(SourceError::from(e)),
        }
    })
}
