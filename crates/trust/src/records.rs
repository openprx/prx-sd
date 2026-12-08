//! Value records of the trust databases other than `prov` (design 1.3).
//!
//! Every value is one schema byte plus postcard, like [`Provenance`]
//! (`crate::provenance`); an unknown schema byte reads as absent.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::bounded::{BoundedPath, BoundedStr, BoundedVec, Sha256};
use crate::provenance::{PkgManager, TrustClass};

/// Schema byte of the records in this module.
pub const RECORD_SCHEMA: u8 = 1;

/// Encodes a record (schema byte plus postcard).
pub fn encode<T: Serialize>(value: &T) -> Option<Vec<u8>> {
    let mut out = vec![RECORD_SCHEMA];
    out.extend_from_slice(&postcard::to_allocvec(value).ok()?);
    Some(out)
}

/// Decodes a record; `None` for another schema byte or trailing bytes.
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    let (&version, body) = bytes.split_first()?;
    if version != RECORD_SCHEMA {
        return None;
    }
    let (value, rest) = postcard::take_from_bytes::<T>(body).ok()?;
    rest.is_empty().then_some(value)
}

/// A file digest as a package database records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileDigest {
    Md5([u8; 16]),
    Sha1([u8; 20]),
    Sha256(Sha256),
}

/// Who last changed the package database record (design 1.3 `pkg`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DbWriter {
    /// A package manager that was not governed.
    Trusted,
    /// A governed package manager, by tree id (X-12).
    Governed { tree_id: u64 },
}

/// `pkg`: the package that owns an object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PkgRecord {
    pub manager: PkgManager,
    pub package: BoundedStr<128>,
    pub version: BoundedStr<64>,
    pub arch: BoundedStr<32>,
    pub digest: Option<FileDigest>,
    /// The package has a signed-repository origin (design 1.1).
    pub signed_origin: bool,
    pub last_writer: DbWriter,
    /// Change time of the package's database record file (dpkg
    /// `info/<pkg>.md5sums`, pacman `desc`) when it was indexed; a later
    /// change of the record is a change of the package (X-12, audit M6).
    pub record_ctime_ns: Option<i64>,
}

/// `pkgfile`: a package file whose signature or signed index entry was
/// verified (R2-7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PkgFileRecord {
    pub manager: PkgManager,
    pub package: BoundedStr<128>,
    pub version: BoundedStr<64>,
    pub arch: BoundedStr<32>,
    pub sha256: Sha256,
    /// What verified it: for apt, the signed `InRelease` index the archive's
    /// hash was found in.
    pub verified_by: BoundedStr<253>,
    /// The identity that was verified (audit S5): the record applies only
    /// while the object still has this change time and size.
    pub ctime_ns: i64,
    pub size: u64,
}

/// Kind of a package script (R2-8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScriptKind {
    Maintainer,
    Scriptlet,
    Trigger,
}

/// `pkg_script`: the package a script hash belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PkgScriptRecord {
    pub package: BoundedStr<128>,
    /// `true` for a package with a signed-repository origin; `false` for an
    /// untrusted one (X-12).
    pub signed_origin: bool,
    pub kind: ScriptKind,
    /// Set when the package is removed; dropped 30 days later.
    pub removed_since_ms: Option<i64>,
}

/// `gov_written`: the governed tree that last wrote an object (M9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovWritten {
    pub tree_id: u64,
    pub at_ms: i64,
}

/// The last verdict of a sighting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    Clean,
    Suspicious,
    Malicious,
    Incomplete,
}

/// `prev`: prevalence and first seen by content (P010 B6.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prevalence {
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    pub count: u64,
    pub paths: BoundedVec<BoundedPath<512>, 8>,
    pub last_verdict: Option<Verdict>,
}

/// `by_sha`: trust by content, for memory images and copies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByShaRecord {
    pub class: TrustClass,
    pub list_version: u64,
}

/// `allow`: a `user-allowed` grant (S2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowGrant {
    pub reason: BoundedStr<256>,
    pub at_ms: i64,
}

/// `meta` `baseline`: the first-run baseline and its counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BaselineRecord {
    pub id: u32,
    pub started_ms: i64,
    pub finished_ms: Option<i64>,
    /// Executables and scripts inspected in application locations.
    pub inspected: u64,
    pub learned: u64,
    pub skipped_detected: u64,
    pub skipped_incomplete: u64,
    /// Files outside the learned rule (post-baseline change time, origin
    /// attribute, excluded location).
    pub skipped_not_eligible: u64,
    pub package_files: u64,
    pub package_verified: u64,
    pub package_archives_verified: u64,
    /// rpm is installed but rpm reported no per-header signature result
    /// (KC-19 did not hold) or could not be used: installed rpm packages got
    /// no signed origin (fail-safe; reported to the Lead as friction).
    pub rpm_no_signed_origin: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_refuse_unknown_schema() {
        let rec = GovWritten { tree_id: 9, at_ms: 1 };
        let mut bytes = encode(&rec).unwrap();
        assert_eq!(decode::<GovWritten>(&bytes), Some(rec));
        if let Some(first) = bytes.first_mut() {
            *first = RECORD_SCHEMA + 1;
        }
        assert_eq!(decode::<GovWritten>(&bytes), None);
    }
}
