//! The model directory as the ONNX checks see it (E0 `DirEntries`, design
//! 6.4) and the judgement of an `external_data` location against it
//! (PM-ONNX-001, 005, 007).
//!
//! Locations are judged as text first (a `..` component or an absolute path),
//! then against the entries: a symbolic link along the path whose target
//! leaves the directory, a file that is missing, or a file shorter than the
//! offset and length declare. Nothing is opened by name here; the library path
//! builds the entries with descriptor-relative calls.

use std::collections::BTreeSet;

use super::wire::ExternalRef;

/// Depth of the entry listing (design 6.4: `DirEntries { depth: 2 }`).
pub const LIST_DEPTH: u32 = 2;
/// Entries listed (design 6.4: 4096).
#[cfg_attr(not(unix), allow(dead_code))]
pub const MAX_ENTRIES: usize = 4096;

/// What an entry is, without following a link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirEntryKind {
    File {
        size: u64,
    },
    Directory,
    /// `target` is the link's content as written; empty when it could not be read.
    Symlink {
        target: String,
    },
    Other,
}

/// One entry, by path relative to the model directory (`/` separated).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub path: String,
    pub kind: DirEntryKind,
}

/// The directory around the model, from E0 15.6 context or the library path.
#[derive(Debug, Clone, Default)]
pub struct DirContext {
    /// `None` when the caller gave no directory.
    pub entries: Option<Vec<DirEntry>>,
    /// The listing reached its depth or entry cap, so a missing entry is not proof.
    pub truncated: bool,
}

/// Whether a link's target, written relative to a directory `depth` levels
/// below the model directory, leaves it.
fn target_escapes(target: &str, depth: usize) -> bool {
    let t = target.replace('\\', "/");
    if t.starts_with('/') || t.as_bytes().get(1) == Some(&b':') {
        return true;
    }
    let mut level = depth;
    for c in t.split('/') {
        match c {
            "" | "." => {}
            ".." => match level.checked_sub(1) {
                Some(l) => level = l,
                None => return true,
            },
            _ => level = level.saturating_add(1),
        }
    }
    false
}

fn is_absolute(norm: &str) -> bool {
    norm.starts_with('/') || norm.as_bytes().get(1) == Some(&b':')
}

/// The findings of one reference: rule id and a short text.
pub fn judge(r: &ExternalRef, ctx: &DirContext, skipped: &mut BTreeSet<&'static str>) -> Vec<(&'static str, String)> {
    let norm = r.location.replace('\\', "/");
    if norm.contains('\0') || norm.split('/').any(|c| c == "..") {
        return vec![("PM-ONNX-001", "location has a .. component".to_owned())];
    }
    if is_absolute(&norm) {
        return vec![("PM-ONNX-007", "location is an absolute path".to_owned())];
    }
    let comps: Vec<&str> = norm.split('/').filter(|c| !c.is_empty() && *c != ".").collect();
    let Some(entries) = &ctx.entries else {
        skipped.insert("external_data_directory");
        return Vec::new();
    };
    if let Some(escape) = link_escape(&comps, entries) {
        return vec![("PM-ONNX-001", escape)];
    }
    availability(r, &comps, entries, ctx.truncated)
}

/// A symbolic link on the path whose target leaves the directory.
fn link_escape(comps: &[&str], entries: &[DirEntry]) -> Option<String> {
    for i in 1..=comps.len() {
        let prefix = comps.get(..i)?.join("/");
        let Some(entry) = entries.iter().find(|e| e.path == prefix) else {
            continue;
        };
        if let DirEntryKind::Symlink { target } = &entry.kind {
            if target.is_empty() {
                continue;
            }
            if target_escapes(target, i.saturating_sub(1)) {
                return Some(format!("symbolic link {prefix} leaves the model directory"));
            }
            // A link that stays inside redirects the rest of the path: unknown.
            return None;
        }
    }
    None
}

/// PM-ONNX-005: the file is missing or shorter than declared.
fn availability(r: &ExternalRef, comps: &[&str], entries: &[DirEntry], truncated: bool) -> Vec<(&'static str, String)> {
    let depth = usize::try_from(LIST_DEPTH).unwrap_or(2);
    if comps.is_empty() || comps.len() > depth {
        return Vec::new();
    }
    let path = comps.join("/");
    match entries.iter().find(|e| e.path == path).map(|e| &e.kind) {
        None if !truncated => vec![("PM-ONNX-005", "external data file is missing".to_owned())],
        Some(DirEntryKind::File { size }) => {
            let need = r.offset.unwrap_or(0).checked_add(r.length.unwrap_or(0));
            match need {
                Some(n) if *size < n => vec![(
                    "PM-ONNX-005",
                    format!("external data file has {size} bytes, {n} are declared"),
                )],
                _ => Vec::new(),
            }
        }
        _ => Vec::new(),
    }
}

#[cfg(unix)]
mod read {
    use std::ffi::OsStr;
    use std::path::Path;

    use prx_sd_safefs::fsat::{
        Dir, EntryKind, effective_uid, entry_facts, link_info_at, list_names, open_existing_dir,
    };

    use super::{DirContext, DirEntry, DirEntryKind, LIST_DEPTH, MAX_ENTRIES};
    use crate::budget::Budget;
    use crate::source::SourceError;

    impl DirContext {
        /// Lists `dir` (physical path `dir_path`) to [`LIST_DEPTH`] levels and
        /// [`MAX_ENTRIES`] entries, through descriptors: links are read, never followed.
        pub fn read(dir: &Dir, dir_path: &Path, b: &Budget) -> Result<Self, SourceError> {
            let mut out = Self {
                entries: Some(Vec::new()),
                truncated: false,
            };
            list(dir, dir_path, "", 1, b, &mut out)?;
            Ok(out)
        }
    }

    fn list(
        dir: &Dir,
        dir_path: &Path,
        prefix: &str,
        level: u32,
        b: &Budget,
        out: &mut DirContext,
    ) -> Result<(), SourceError> {
        let mut names = list_names(dir)?;
        names.sort();
        for name in names {
            b.check()?;
            let count = out.entries.as_ref().map_or(0, Vec::len);
            if count >= MAX_ENTRIES {
                out.truncated = true;
                return Ok(());
            }
            let Some(facts) = entry_facts(dir, &name)? else {
                continue;
            };
            let shown = name.to_string_lossy();
            let path = if prefix.is_empty() {
                shown.to_string()
            } else {
                format!("{prefix}/{shown}")
            };
            let kind = match facts.kind {
                EntryKind::RegularFile => DirEntryKind::File { size: facts.stamp.size },
                EntryKind::Directory => DirEntryKind::Directory,
                EntryKind::Symlink => DirEntryKind::Symlink {
                    target: link_target(dir, dir_path, &name),
                },
                EntryKind::Missing | EntryKind::Other => DirEntryKind::Other,
            };
            let is_dir = kind == DirEntryKind::Directory;
            if let Some(entries) = out.entries.as_mut() {
                entries.push(DirEntry {
                    path: path.clone(),
                    kind,
                });
            }
            if is_dir {
                if level >= LIST_DEPTH {
                    out.truncated = true;
                } else if let Ok(child) = open_existing_dir(dir, &name, effective_uid()) {
                    list(&child, &dir_path.join(&name), &path, level.saturating_add(1), b, out)?;
                }
            }
        }
        Ok(())
    }

    fn link_target(dir: &Dir, dir_path: &Path, name: &OsStr) -> String {
        link_info_at(dir, dir_path, name).map_or_else(String::new, |i| i.target.to_string_lossy().into_owned())
    }
}
