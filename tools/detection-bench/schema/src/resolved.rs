//! `prx-corpus-resolved/1` (design 6.3): one JSON line per decrypted member.
//!
//! Written by the scan step into its run volume, exported, re-validated by `import --kind resolved`, and read
//! by `fetch` from the inbox only.

use serde::{Deserialize, Serialize};

use crate::SchemaError;
use crate::canonical::{Document, check_schema};
use crate::enums::FileType;
use crate::forms::Id;

/// The schema string of a resolved record.
pub const SCHEMA: &str = "prx-corpus-resolved/1";

/// The one file in `prx-corpus-meta/inbox/` that `import --kind resolved` writes and `fetch` reads (4.1, 6.3).
pub const INBOX_FILE: &str = "resolved.jsonl";

/// One observed member of a delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedRecord {
    pub schema: String,
    /// The delivery the member came from; must name a manifest entry.
    pub delivered_sha256: Id,
    /// Member index inside the delivered archive.
    pub member: u32,
    /// Observed SHA-256 of the member.
    pub object_sha256: Id,
    /// Observed size in bytes.
    pub size: u64,
    /// Observed file type (8.2).
    pub file_type: FileType,
    /// The member failed its check (9.2 step 2).
    pub corrupt: bool,
}

impl Document for ResolvedRecord {
    const SCHEMA: &'static str = SCHEMA;

    fn canonicalize(&mut self) {}

    fn validate(&self) -> Result<(), SchemaError> {
        check_schema(&self.schema, SCHEMA)
    }
}

/// Parses `resolved.jsonl`: every line must validate, and lines must be sorted by `(delivered_sha256, member)`
/// without duplicates. One bad line rejects the whole file.
pub fn parse_resolved(bytes: &[u8]) -> Result<Vec<ResolvedRecord>, SchemaError> {
    let mut out: Vec<ResolvedRecord> = Vec::new();
    for line in bytes.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        let r: ResolvedRecord = crate::canonical::parse_document(line)?;
        if out
            .last()
            .is_some_and(|p| (&p.delivered_sha256, p.member) >= (&r.delivered_sha256, r.member))
        {
            return Err(SchemaError::Invalid("resolved records out of order or duplicated"));
        }
        out.push(r);
    }
    Ok(out)
}
