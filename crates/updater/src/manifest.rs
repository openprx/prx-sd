//! The manifest `prx-sd-manifest/1` (P007-update-format 5.2).
//!
//! The client verifies the signature over the exact bytes first and then
//! parses the same buffer here.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;

use crate::grammar::{Semver, Serial, is_commit, is_count_key, is_repository, is_tag, parse_hex32, parse_time};
use crate::json::{UniqueMap, parse_strict};
use crate::{SetKind, UpdateError};

const SCHEMA: &str = "prx-sd-manifest/1";
const PRODUCT: &str = "prx-sd";
const MAX_DELTAS: usize = 7;
const MAX_COUNTS: usize = 32;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestWire {
    schema: String,
    product: String,
    kind: String,
    serial: u64,
    created: String,
    expires: String,
    min_client: String,
    #[serde(default)]
    source: Option<SourceWire>,
    index: IndexRefWire,
    full: AssetRefWire,
    deltas: Vec<DeltaRefWire>,
    counts: UniqueMap<String, u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceWire {
    repository: String,
    commit: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IndexRefWire {
    tag: String,
    name: String,
    size: u64,
    sha256: String,
    digest: String,
    files: u64,
    unpacked_size: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssetRefWire {
    tag: String,
    name: String,
    size: u64,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeltaRefWire {
    from: u64,
    from_digest: String,
    tag: String,
    name: String,
    size: u64,
    sha256: String,
}

/// The source commit a set was built from (informational for the client).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub repository: String,
    pub commit: String,
}

/// The index asset of a manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexRef {
    pub tag: String,
    pub name: String,
    pub size: u64,
    pub sha256: [u8; 32],
    /// The set identity: `hash_labeled(Index, decompressed index)`.
    pub digest: [u8; 32],
    pub files: u64,
    pub unpacked_size: u64,
}

/// A bundle asset of a manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetRef {
    pub tag: String,
    pub name: String,
    pub size: u64,
    pub sha256: [u8; 32],
}

/// A delta entry (batch 8; parsed and checked, not used by this client).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaRef {
    pub from: Serial,
    pub from_digest: [u8; 32],
    pub asset: AssetRef,
}

/// A parsed and checked manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub kind: SetKind,
    pub serial: Serial,
    pub created: DateTime<Utc>,
    pub expires: DateTime<Utc>,
    pub min_client: Semver,
    pub source: Option<Source>,
    pub index: IndexRef,
    pub full: AssetRef,
    pub deltas: Vec<DeltaRef>,
    pub counts: BTreeMap<String, u64>,
}

const fn invalid(detail: &'static str) -> UpdateError {
    UpdateError::ManifestInvalid { detail }
}

fn hex32_field(text: &str, detail: &'static str) -> Result<[u8; 32], UpdateError> {
    parse_hex32(text).ok_or_else(|| invalid(detail))
}

fn tag_field(text: String) -> Result<String, UpdateError> {
    if is_tag(&text) { Ok(text) } else { Err(invalid("tag")) }
}

/// The asset names a client recomputes and requires (5.2).
pub fn index_name(kind: SetKind, serial: Serial) -> String {
    format!("{kind}-{serial}.index.json.zst")
}

/// The full bundle name for `serial`.
pub fn full_name(kind: SetKind, serial: Serial) -> String {
    format!("{kind}-{serial}.full.tar.zst")
}

/// The delta bundle name from `from` to `serial`.
pub fn delta_name(kind: SetKind, serial: Serial, from: Serial) -> String {
    format!("{kind}-{serial}-from-{from}.delta.tar.zst")
}

impl Manifest {
    /// Parses `bytes` and checks every rule of 5.2 for a manifest fetched as
    /// `expected`: [`UpdateError::ManifestInvalid`] for a grammar or rule
    /// failure, [`UpdateError::KindMismatch`] for a valid manifest of
    /// another kind.
    pub fn parse(bytes: &[u8], expected: SetKind) -> Result<Self, UpdateError> {
        let wire: ManifestWire = parse_strict(bytes).ok_or_else(|| invalid("does not parse"))?;
        if wire.schema != SCHEMA {
            return Err(invalid("schema"));
        }
        if wire.product != PRODUCT {
            return Err(invalid("product"));
        }
        let kind = SetKind::parse(&wire.kind).ok_or_else(|| invalid("kind"))?;
        let limits = kind.limits();
        let serial = Serial::new(wire.serial).ok_or_else(|| invalid("serial"))?;
        let created = parse_time(&wire.created).ok_or_else(|| invalid("created"))?;
        let expires = parse_time(&wire.expires).ok_or_else(|| invalid("expires"))?;
        if Serial::of_time(created) != Some(serial) {
            return Err(invalid("serial does not equal created"));
        }
        if expires <= created || expires > created + Duration::days(limits.lifetime_cap_days) {
            return Err(invalid("lifetime out of bounds"));
        }
        let min_client = Semver::parse(&wire.min_client).ok_or_else(|| invalid("min_client"))?;
        let source = match wire.source {
            None => None,
            Some(s) if is_repository(&s.repository) && is_commit(&s.commit) => Some(Source {
                repository: s.repository,
                commit: s.commit,
            }),
            Some(_) => return Err(invalid("source")),
        };

        let i = wire.index;
        if i.name != index_name(kind, serial) {
            return Err(invalid("index name"));
        }
        if i.size == 0 || i.size > limits.index_compressed {
            return Err(invalid("index size"));
        }
        if i.files == 0 || i.files > limits.files {
            return Err(invalid("index file count"));
        }
        if i.unpacked_size > limits.unpacked_total {
            return Err(invalid("index unpacked size"));
        }
        let index = IndexRef {
            tag: tag_field(i.tag)?,
            name: i.name,
            size: i.size,
            sha256: hex32_field(&i.sha256, "index sha256")?,
            digest: hex32_field(&i.digest, "index digest")?,
            files: i.files,
            unpacked_size: i.unpacked_size,
        };

        let f = wire.full;
        if f.name != full_name(kind, serial) {
            return Err(invalid("full name"));
        }
        if f.size == 0 || f.size > limits.full_bundle {
            return Err(invalid("full size"));
        }
        let full = AssetRef {
            tag: tag_field(f.tag)?,
            name: f.name,
            size: f.size,
            sha256: hex32_field(&f.sha256, "full sha256")?,
        };

        if wire.deltas.len() > MAX_DELTAS {
            return Err(invalid("too many deltas"));
        }
        let mut seen = BTreeSet::new();
        let mut deltas = Vec::with_capacity(wire.deltas.len());
        for d in wire.deltas {
            let from = Serial::new(d.from).ok_or_else(|| invalid("delta from"))?;
            if from >= serial || !seen.insert(from) {
                return Err(invalid("delta from"));
            }
            if d.name != delta_name(kind, serial, from) {
                return Err(invalid("delta name"));
            }
            if d.size == 0 || d.size > limits.full_bundle {
                return Err(invalid("delta size"));
            }
            deltas.push(DeltaRef {
                from,
                from_digest: hex32_field(&d.from_digest, "delta from_digest")?,
                asset: AssetRef {
                    tag: tag_field(d.tag)?,
                    name: d.name,
                    size: d.size,
                    sha256: hex32_field(&d.sha256, "delta sha256")?,
                },
            });
        }

        let counts = wire.counts.0;
        if counts.len() > MAX_COUNTS || !counts.keys().all(|k| is_count_key(k)) {
            return Err(invalid("counts"));
        }

        if kind != expected {
            return Err(UpdateError::KindMismatch);
        }
        Ok(Self {
            kind,
            serial,
            created,
            expires,
            min_client,
            source,
            index,
            full,
            deltas,
            counts,
        })
    }
}
