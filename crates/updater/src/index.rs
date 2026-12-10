//! The index `prx-sd-index/1` (P007-update-format 5.3).

use std::collections::{BTreeMap, HashSet};

use serde::Deserialize;

use crate::grammar::{check_path, parse_hex32};
use crate::json::parse_strict;
use crate::manifest::Manifest;

const SCHEMA: &str = "prx-sd-index/1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IndexWire {
    schema: String,
    kind: String,
    serial: u64,
    files: Vec<FileWire>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileWire {
    path: String,
    size: u64,
    sha256: String,
}

/// One file of a set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexEntry {
    pub size: u64,
    pub sha256: [u8; 32],
}

/// A parsed and checked index: every file of the set by path, in byte
/// order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Index {
    pub files: BTreeMap<String, IndexEntry>,
}

/// Why an index was refused (all reported as `IndexInvalid`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexError {
    Parse,
    Header,
    Order,
    CaseCollision,
    DirectoryPrefix,
    Path,
    Size,
    Counts,
}

impl Index {
    /// Parses the decompressed index bytes and checks them against the
    /// manifest and the kind caps (5.3).
    pub fn parse(bytes: &[u8], manifest: &Manifest) -> Result<Self, IndexError> {
        let wire: IndexWire = parse_strict(bytes).ok_or(IndexError::Parse)?;
        if wire.schema != SCHEMA || wire.kind != manifest.kind.as_str() || wire.serial != manifest.serial.get() {
            return Err(IndexError::Header);
        }
        let limits = manifest.kind.limits();
        let count = u64::try_from(wire.files.len()).unwrap_or(u64::MAX);
        if count != manifest.index.files || count > limits.files {
            return Err(IndexError::Counts);
        }
        let mut files = BTreeMap::new();
        let mut lower = HashSet::with_capacity(wire.files.len());
        let mut dirs = HashSet::new();
        let mut total: u64 = 0;
        let mut previous: Option<String> = None;
        for f in wire.files {
            if previous.as_deref().is_some_and(|p| p.as_bytes() >= f.path.as_bytes()) {
                return Err(IndexError::Order);
            }
            check_path(manifest.kind, &f.path).map_err(|_| IndexError::Path)?;
            if f.size > limits.single_file {
                return Err(IndexError::Size);
            }
            total = total.checked_add(f.size).ok_or(IndexError::Size)?;
            if !lower.insert(f.path.to_ascii_lowercase()) {
                return Err(IndexError::CaseCollision);
            }
            let mut end = 0;
            while let Some(pos) = f.path.get(end..).and_then(|rest| rest.find('/')) {
                end += pos;
                if let Some(dir) = f.path.get(..end) {
                    dirs.insert(dir.to_ascii_lowercase());
                }
                end += 1;
            }
            let sha256 = parse_hex32(&f.sha256).ok_or(IndexError::Parse)?;
            previous = Some(f.path.clone());
            files.insert(f.path, IndexEntry { size: f.size, sha256 });
        }
        if files.keys().any(|p| dirs.contains(&p.to_ascii_lowercase())) {
            return Err(IndexError::DirectoryPrefix);
        }
        if total != manifest.index.unpacked_size || total > limits.unpacked_total {
            return Err(IndexError::Counts);
        }
        Ok(Self { files })
    }
}
