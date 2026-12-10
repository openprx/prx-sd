//! `prx-corpus-manifest/1` (design 6.3, 5.4, 16.2): one JSON line per corpus object in
//! `snapshots/<id>/manifest.jsonl`, sealed by `SEALED`.

use serde::{Deserialize, Serialize};

use crate::SchemaError;
use crate::canonical::{Document, check_schema, sha256_hex, write_line};
use crate::enums::{CorpusKind, HashPublication, MlUse, Platform};
use crate::forms::{Id, Label, Lineage, Name, Timestamp};

/// The schema string of a manifest record.
pub const SCHEMA: &str = "prx-corpus-manifest/1";

/// The per-delivery terms flags (5.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Terms {
    pub benchmark: bool,
    pub ml_use: MlUse,
    pub consent_ref: Option<Name>,
    pub hash_publication: HashPublication,
}

/// One delivery of an object (5.4: an object may arrive from several sources).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delivery {
    pub delivered_sha256: Id,
    /// `objects/<aa>/<delivered_sha256>` with `.zip` for encrypted archives.
    pub delivered_path: String,
    /// Member index inside the delivered archive, once known.
    pub member: Option<u32>,
    pub source: Label,
    /// The object's reference at its source: a hash, or a pin lineage for clean objects.
    pub source_ref: Lineage,
    pub fetched_at: Timestamp,
    pub terms: Terms,
}

impl Delivery {
    /// The path an object with this delivered hash is stored under.
    pub fn path_for(delivered: &Id, zip: bool) -> String {
        let hex = delivered.as_str();
        let prefix = hex.get(0..2).unwrap_or("00");
        if zip {
            format!("objects/{prefix}/{hex}.zip")
        } else {
            format!("objects/{prefix}/{hex}")
        }
    }

    fn validate(&self) -> Result<(), SchemaError> {
        let ok = self.delivered_path == Self::path_for(&self.delivered_sha256, true)
            || self.delivered_path == Self::path_for(&self.delivered_sha256, false);
        if ok {
            Ok(())
        } else {
            Err(SchemaError::Invalid("delivered_path does not match delivered_sha256"))
        }
    }
}

/// One `[offset, length]` byte range of a partial object (16.2).
pub type Range = [u64; 2];

/// One manifest record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestRecord {
    pub schema: String,
    /// The SHA-256 of the object itself; `null` until resolved by a scan run (6.3).
    pub object_sha256: Option<Id>,
    pub deliveries: Vec<Delivery>,
    pub first_seen: Option<Timestamp>,
    pub source_signature: Option<Name>,
    pub source_tags: Vec<Label>,
    pub source_file_type: Option<Label>,
    pub family: Label,
    pub platform: Platform,
    pub corpus_kind: CorpusKind,
    /// True size of the object; for a partial object, the size of the sparse file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Set only for partial clean model files (16.2).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub partial: bool,
    /// The fetched ranges of a partial object, sorted, non-overlapping, inside `size`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ranges: Vec<Range>,
}

impl ManifestRecord {
    /// The record's sort key in a manifest: its first delivered hash and member index.
    pub fn sort_key(&self) -> (&str, Option<u32>) {
        self.deliveries
            .first()
            .map_or(("", None), |d| (d.delivered_sha256.as_str(), d.member))
    }
}

impl Document for ManifestRecord {
    const SCHEMA: &'static str = SCHEMA;

    fn canonicalize(&mut self) {
        self.deliveries.sort_by(|a, b| {
            (a.delivered_sha256.as_str(), a.member, a.source.as_str()).cmp(&(
                b.delivered_sha256.as_str(),
                b.member,
                b.source.as_str(),
            ))
        });
        self.source_tags.sort();
        self.source_tags.dedup();
        self.ranges.sort_unstable();
    }

    fn validate(&self) -> Result<(), SchemaError> {
        check_schema(&self.schema, SCHEMA)?;
        if self.deliveries.is_empty() {
            return Err(SchemaError::Invalid("record without deliveries"));
        }
        for d in &self.deliveries {
            d.validate()?;
        }
        if self.partial {
            let size = self.size.ok_or(SchemaError::Invalid("partial record without size"))?;
            if self.ranges.is_empty() {
                return Err(SchemaError::Invalid("partial record without ranges"));
            }
            let mut end = 0u64;
            for &[off, len] in &self.ranges {
                let stop = off.checked_add(len).ok_or(SchemaError::Invalid("range overflow"))?;
                if len == 0 || off < end || stop > size {
                    return Err(SchemaError::Invalid("ranges unsorted, overlapping, empty or past size"));
                }
                end = stop;
            }
        } else if !self.ranges.is_empty() {
            return Err(SchemaError::Invalid("ranges on a whole object"));
        }
        Ok(())
    }
}

/// Writes a whole manifest: records canonicalised and sorted by their first delivery, one line each.
pub fn write_manifest(records: &mut [ManifestRecord]) -> Result<Vec<u8>, SchemaError> {
    for r in records.iter_mut() {
        r.canonicalize();
    }
    records.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    let mut out = Vec::new();
    if records
        .windows(2)
        .any(|w| matches!(w, [a, b] if a.sort_key() == b.sort_key()))
    {
        return Err(SchemaError::Invalid("two records share a first delivery"));
    }
    for r in records.iter_mut() {
        out.extend_from_slice(&write_line(r)?);
    }
    Ok(out)
}

/// Parses a whole manifest, validating every line and the canonical order.
pub fn parse_manifest(bytes: &[u8]) -> Result<Vec<ManifestRecord>, SchemaError> {
    let mut records: Vec<ManifestRecord> = Vec::new();
    for line in bytes.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        let r: ManifestRecord = crate::canonical::parse_document(line)?;
        if records.last().is_some_and(|p| p.sort_key() >= r.sort_key()) {
            return Err(SchemaError::Invalid("manifest out of order or duplicated"));
        }
        records.push(r);
    }
    Ok(records)
}

/// Parses a whole manifest and requires it to be byte-identical to its canonical form.
///
/// The canonical form is the writer's own output: no whitespace, key order, escape or field the writer would
/// not produce, and nothing but records. The manifest copy to the host (11.6) passes only through this check.
pub fn parse_canonical_manifest(bytes: &[u8]) -> Result<Vec<ManifestRecord>, SchemaError> {
    let records = parse_manifest(bytes)?;
    if records.is_empty() {
        return Err(SchemaError::Invalid("empty manifest"));
    }
    let mut again = records.clone();
    if write_manifest(&mut again)? != bytes {
        return Err(SchemaError::Invalid("manifest not in canonical form"));
    }
    Ok(records)
}

/// The content of `SEALED` for a manifest: its SHA-256 and a newline (7).
pub fn seal(manifest: &[u8]) -> String {
    format!("{}\n", sha256_hex(manifest))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn delivery(hex: &str) -> Delivery {
        let id = Id::new(hex).unwrap();
        Delivery {
            delivered_path: Delivery::path_for(&id, true),
            delivered_sha256: id,
            member: None,
            source: Label::new("mb").unwrap(),
            source_ref: Lineage::new(hex).unwrap(),
            fetched_at: Timestamp::new("2026-12-08T03:00:00Z").unwrap(),
            terms: Terms {
                benchmark: true,
                ml_use: MlUse::Forbidden,
                consent_ref: None,
                hash_publication: HashPublication::Allowed,
            },
        }
    }

    fn record(hex: &str) -> ManifestRecord {
        ManifestRecord {
            schema: SCHEMA.to_owned(),
            object_sha256: None,
            deliveries: vec![delivery(hex)],
            first_seen: Some(Timestamp::new("2026-11-30T12:00:00Z").unwrap()),
            source_signature: Some(Name::new("Mirai").unwrap()),
            source_tags: vec![Label::new("mirai").unwrap(), Label::new("elf").unwrap()],
            source_file_type: Some(Label::new("elf").unwrap()),
            family: Label::new("mirai").unwrap(),
            platform: Platform::Linux,
            corpus_kind: CorpusKind::Malware,
            size: None,
            partial: false,
            ranges: vec![],
        }
    }

    #[test]
    fn manifest_roundtrip_canonical() {
        let mut records = vec![record(&"b".repeat(64)), record(&"a".repeat(64))];
        let bytes = write_manifest(&mut records).unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        // Sorted by first delivery, compact, sorted keys, tags sorted, one final newline per line.
        assert!(text.starts_with("{\"corpus_kind\":\"malware\",\"deliveries\":[{\"delivered_path\":\"objects/aa/"));
        assert!(text.contains("\"source_tags\":[\"elf\",\"mirai\"]"));
        assert_eq!(text.lines().count(), 2);
        assert!(text.ends_with("}\n"));
        let mut parsed = parse_manifest(&bytes).unwrap();
        assert_eq!(parsed, records);
        // Byte-identical when written again.
        assert_eq!(write_manifest(&mut parsed).unwrap(), bytes);
        assert_eq!(seal(&bytes).len(), 65);
    }

    #[test]
    fn manifest_rejects_unknown_fields_and_bad_paths() {
        let mut r = record(&"a".repeat(64));
        let line = String::from_utf8(write_line(&mut r).unwrap()).unwrap();
        let extra = line.replacen('{', "{\"details\":\"x\",", 1);
        assert!(crate::canonical::parse_document::<ManifestRecord>(extra.as_bytes()).is_err());
        let bad_path = line.replace("objects/aa/", "objects/../");
        assert!(crate::canonical::parse_document::<ManifestRecord>(bad_path.as_bytes()).is_err());
        let wrong_schema = line.replace(SCHEMA, "prx-corpus-manifest/2");
        assert!(crate::canonical::parse_document::<ManifestRecord>(wrong_schema.as_bytes()).is_err());
    }

    #[test]
    fn canonical_manifest_refuses_anything_but_the_writer_output() {
        let mut records = vec![record(&"b".repeat(64)), record(&"a".repeat(64))];
        let bytes = write_manifest(&mut records).unwrap();
        assert_eq!(parse_canonical_manifest(&bytes).unwrap().len(), 2);
        // Valid JSON lines the writer would not produce: a space, CRLF, a blank line, an escaped character.
        let text = String::from_utf8(bytes).unwrap();
        for bad in [
            text.replacen("\"corpus_kind\":", "\"corpus_kind\": ", 1),
            text.replace('\n', "\r\n"),
            text.replacen('\n', "\n\n", 1),
            text.replacen("\"mirai\"", "\"mira\\u0069\"", 1),
        ] {
            assert!(parse_canonical_manifest(bad.as_bytes()).is_err());
        }
        assert!(parse_canonical_manifest(b"").is_err());
        assert!(parse_canonical_manifest(b"{\"schema\":\"prx-bench/1\"}\n").is_err());
    }

    #[test]
    fn partial_ranges_checked() {
        let mut r = record(&"a".repeat(64));
        r.partial = true;
        r.size = Some(100);
        r.ranges = vec![[0, 10], [90, 10]];
        assert!(r.validate().is_ok());
        r.ranges = vec![[0, 10], [5, 10]];
        assert!(r.validate().is_err());
        r.ranges = vec![[95, 10]];
        assert!(r.validate().is_err());
        r.partial = false;
        assert!(r.validate().is_err());
    }
}
