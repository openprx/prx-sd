//! `prx-bench-tool check-features` (design 5.4 "Enforcement at the training
//! input").
//!
//! `prx-bench-scan --purpose ml` output carries the sealed manifest hash and
//! the sorted object list. `tools/ml` refuses its input unless this check
//! confirms that every listed object is ML-`allowed` in the host copy of
//! that sealed manifest.
//!
//! The header this check reads (`prx-bench-features/1`, one JSON object):
//! `{"schema":"prx-bench-features/1","manifest_sha256":"<hex>","objects":["<hex>",...]}`.
//! The feature vectors themselves are not read here.

use std::collections::BTreeMap;

use detection_bench_schema::canonical::sha256_hex;
use detection_bench_schema::forms::Id;
use detection_bench_schema::manifest::{ManifestRecord, parse_manifest, seal};
use detection_bench_schema::sources::SourcesFile;
use serde::Deserialize;

use crate::mlgate::record_allows_ml;

pub const FEATURES_SCHEMA: &str = "prx-bench-features/1";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeaturesHeader {
    pub schema: String,
    pub manifest_sha256: Id,
    pub objects: Vec<Id>,
}

/// Why the training input was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeaturesError {
    Header,
    Unsorted,
    ManifestHash,
    Seal,
    Manifest,
    /// The number of listed objects not in the manifest.
    NotInManifest(u64),
    /// The number of listed objects not allowed for ML.
    NotAllowed(u64),
}

impl std::fmt::Display for FeaturesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Header => f.write_str("features=refused reason=header"),
            Self::Unsorted => f.write_str("features=refused reason=objects_unsorted"),
            Self::ManifestHash => f.write_str("features=refused reason=manifest_sha256"),
            Self::Seal => f.write_str("features=refused reason=seal"),
            Self::Manifest => f.write_str("features=refused reason=manifest"),
            Self::NotInManifest(n) => write!(f, "features=refused reason=not_in_manifest count={n}"),
            Self::NotAllowed(n) => write!(f, "features=refused reason=ml_not_allowed count={n}"),
        }
    }
}

impl std::error::Error for FeaturesError {}

/// Checks a features header against a host manifest copy, its `SEALED`
/// content and `SOURCES.md` front matter. Returns the object count.
pub fn check(header: &[u8], manifest: &[u8], sealed: &str, sources: &SourcesFile) -> Result<u64, FeaturesError> {
    let h: FeaturesHeader = serde_json::from_slice(header).map_err(|_| FeaturesError::Header)?;
    if h.schema != FEATURES_SCHEMA || h.objects.is_empty() {
        return Err(FeaturesError::Header);
    }
    if h.objects.windows(2).any(|w| matches!(w, [a, b] if a >= b)) {
        return Err(FeaturesError::Unsorted);
    }
    if seal(manifest) != sealed {
        return Err(FeaturesError::Seal);
    }
    if sha256_hex(manifest) != h.manifest_sha256.as_str() {
        return Err(FeaturesError::ManifestHash);
    }
    let records = parse_manifest(manifest).map_err(|_| FeaturesError::Manifest)?;
    let mut by_object: BTreeMap<&str, Vec<&ManifestRecord>> = BTreeMap::new();
    for r in &records {
        if let Some(o) = &r.object_sha256 {
            by_object.entry(o.as_str()).or_default().push(r);
        }
    }
    let mut missing = 0u64;
    let mut denied = 0u64;
    for o in &h.objects {
        match by_object.get(o.as_str()) {
            None => missing += 1,
            Some(recs) if !recs.iter().any(|r| record_allows_ml(r, sources)) => denied += 1,
            Some(_) => {}
        }
    }
    if missing > 0 {
        return Err(FeaturesError::NotInManifest(missing));
    }
    if denied > 0 {
        return Err(FeaturesError::NotAllowed(denied));
    }
    Ok(h.objects.len() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use detection_bench_schema::enums::{CorpusKind, HashPublication, MlUse, Platform};
    use detection_bench_schema::forms::{Label, Lineage, Name, Timestamp};
    use detection_bench_schema::manifest::{Delivery, SCHEMA, Terms, write_manifest};

    fn record(obj: &str, source: &str, ml: MlUse, consent: bool) -> ManifestRecord {
        let del = Id::new(format!("d{}", &obj[..63])).unwrap();
        ManifestRecord {
            schema: SCHEMA.to_owned(),
            object_sha256: Some(Id::new(obj).unwrap()),
            deliveries: vec![Delivery {
                delivered_path: Delivery::path_for(&del, true),
                delivered_sha256: del,
                member: Some(0),
                source: Label::new(source).unwrap(),
                source_ref: Lineage::new("x").unwrap(),
                fetched_at: Timestamp::new("2026-12-01T00:00:00Z").unwrap(),
                terms: Terms {
                    benchmark: true,
                    ml_use: ml,
                    consent_ref: consent.then(|| Name::new("consent-2026-12-01").unwrap()),
                    hash_publication: HashPublication::Allowed,
                },
            }],
            first_seen: None,
            source_signature: None,
            source_tags: vec![],
            source_file_type: None,
            family: Label::new("unknown").unwrap(),
            platform: Platform::Linux,
            corpus_kind: CorpusKind::Malware,
            size: None,
            partial: false,
            ranges: vec![],
        }
    }

    fn sources() -> SourcesFile {
        SourcesFile::parse(
            r#"schema = "prx-sources/1"
[[source]]
id = "mb"
enabled = true
terms_url = "https://bazaar.abuse.ch/faq/"
terms_read = "2026-12-01"
accepted_by = "lead"
benchmark = true
ml_use = "allowed"
consent_ref = "consent-2026-12-01"
[[source]]
id = "vs"
enabled = true
terms_url = "https://virusshare.com/about"
terms_read = "2026-12-01"
accepted_by = "lead"
benchmark = true
ml_use = "forbidden"
"#,
        )
        .unwrap()
    }

    fn header(manifest: &[u8], objects: &[&str]) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "schema": FEATURES_SCHEMA,
            "manifest_sha256": sha256_hex(manifest),
            "objects": objects,
        }))
        .unwrap()
    }

    #[test]
    #[allow(clippy::many_single_char_names)]
    fn training_input_checked_against_sealed_manifest() {
        let a = format!("a{}", "1".repeat(63));
        let b = format!("b{}", "1".repeat(63));
        let c = format!("c{}", "1".repeat(63));
        let e = format!("e{}", "1".repeat(63));
        let mut recs = vec![
            record(&a, "mb", MlUse::Allowed, true),
            record(&b, "mb", MlUse::Allowed, false),
            record(&c, "vs", MlUse::Allowed, false),
        ];
        let m = write_manifest(&mut recs).unwrap();
        let s = seal(&m);
        let src = sources();
        assert_eq!(check(&header(&m, &[&a]), &m, &s, &src), Ok(1));
        // mb without a consent reference, and a source whose record forbids ML.
        assert_eq!(
            check(&header(&m, &[&a, &b]), &m, &s, &src),
            Err(FeaturesError::NotAllowed(1))
        );
        assert_eq!(
            check(&header(&m, &[&a, &c]), &m, &s, &src),
            Err(FeaturesError::NotAllowed(1))
        );
        assert_eq!(
            check(&header(&m, &[&a, &e]), &m, &s, &src),
            Err(FeaturesError::NotInManifest(1))
        );
        assert_eq!(
            check(&header(&m, &[&b, &a]), &m, &s, &src),
            Err(FeaturesError::Unsorted)
        );
        assert_eq!(check(&header(&m, &[&a]), &m, "0\n", &src), Err(FeaturesError::Seal));
        let mut other = m.clone();
        other.extend_from_slice(b"");
        let h = header(b"different", &[&a]);
        assert_eq!(check(&h, &other, &s, &src), Err(FeaturesError::ManifestHash));
        assert_eq!(check(b"{}", &m, &s, &src), Err(FeaturesError::Header));
    }
}
