//! Decryption of delivered archives and the purpose gate (design 5.4, 9.2
//! step 2, M9, F12).
//!
//! This is the only decryption code in the harness (design 4.2). Every
//! member is written to the hash store under the SHA-256 of its content;
//! the member name from the archive is never used as a path.
//!
//! The purpose gate: with `--purpose ml` (feature extraction for training
//! and every ML evaluation run), an archive is decrypted only if its
//! delivery's own terms say `ml_use = allowed` **and** the delivery's source
//! record in the validated `sources.toml` says `allowed`. For `mb` and
//! `mb-daily` a `consent_ref` must also be present on the delivery. Any other
//! case is a hard error naming the source; there is no override.
//!
//! In benchmark runs everything is decrypted, and the same predicate
//! decides whether the ML engine may run on the object
//! ([`ml_engine_allowed`]).

use std::io::{Cursor, Read};

use detection_bench_schema::enums::{MlUse, Purpose};
use detection_bench_schema::manifest::{Delivery, ManifestRecord};
use detection_bench_schema::sources::SourcesFile;
use sha2::{Digest, Sha256};

use crate::hashstore::{HashStore, Stored};

/// Largest delivered archive the scan step reads into memory (design 6.2).
pub const MAX_DELIVERY: u64 = 256 * 1024 * 1024;
/// Largest member written (design 9.2 step 2).
pub const MAX_MEMBER: u64 = 512 * 1024 * 1024;
/// Largest number of members read from one archive (design 6.4).
pub const MAX_MEMBERS: usize = 10_000;

/// Errors of the purpose gate and the integrity checks.
#[derive(Debug, PartialEq, Eq)]
pub enum DecryptError {
    /// `--purpose ml` on a delivery whose terms do not allow ML use.
    MlForbidden {
        source: String,
    },
    /// The delivered bytes do not hash to `delivered_sha256` (design 7).
    DeliveryMismatch {
        delivered_sha256: String,
    },
    /// No password is known for the source.
    UnknownSource {
        source: String,
    },
    Io(String),
}

impl std::fmt::Display for DecryptError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MlForbidden { source } => write!(f, "ml purpose refused: source {source} does not allow ML use"),
            Self::DeliveryMismatch { delivered_sha256 } => {
                write!(f, "delivered bytes do not match {delivered_sha256}")
            }
            Self::UnknownSource { source } => write!(f, "no archive password known for source {source}"),
            Self::Io(e) => write!(f, "i/o error: {e}"),
        }
    }
}

impl std::error::Error for DecryptError {}

/// The archive password of a source (public, documented by each source).
pub fn password_for(source: &str) -> Option<&'static [u8]> {
    match source {
        "mb" | "mb-daily" | "vs" | "synth" => Some(b"infected"),
        "os" => Some(b"infect3d"),
        _ => None,
    }
}

/// Sources whose default is compiled in as `forbidden` and whose relaxation
/// needs a `consent_ref` (design 5.4).
fn needs_consent(source: &str) -> bool {
    matches!(source, "mb" | "mb-daily")
}

/// True if the delivery may be used for any ML purpose: its own terms and its
/// source record both say `allowed` (and a consent reference exists where the
/// source requires one).
pub fn ml_engine_allowed(delivery: &Delivery, sources: &SourcesFile) -> bool {
    let source = delivery.source.as_str();
    let own = delivery.terms.ml_use.permits_ml();
    let record = sources
        .get(source)
        .and_then(|s| s.ml_use)
        .unwrap_or(MlUse::Unknown)
        .permits_ml();
    let consent = !needs_consent(source) || delivery.terms.consent_ref.is_some();
    own && record && consent
}

/// The purpose gate for one delivery.
pub fn gate(purpose: Purpose, delivery: &Delivery, sources: &SourcesFile) -> Result<(), DecryptError> {
    match purpose {
        Purpose::Benchmark => Ok(()),
        Purpose::Ml if ml_engine_allowed(delivery, sources) => Ok(()),
        Purpose::Ml => Err(DecryptError::MlForbidden {
            source: delivery.source.as_str().to_owned(),
        }),
    }
}

/// Chooses the delivery to decrypt an object from. In `ml` mode only a
/// delivery that passes the gate may be chosen; an object without one is a
/// hard error naming the source of its first delivery.
pub fn choose_delivery<'a>(
    purpose: Purpose,
    record: &'a ManifestRecord,
    sources: &SourcesFile,
) -> Result<&'a Delivery, DecryptError> {
    let first = record
        .deliveries
        .first()
        .ok_or_else(|| DecryptError::Io("record without deliveries".into()))?;
    match purpose {
        Purpose::Benchmark => Ok(first),
        Purpose::Ml => record
            .deliveries
            .iter()
            .find(|d| ml_engine_allowed(d, sources))
            .ok_or_else(|| DecryptError::MlForbidden {
                source: first.source.as_str().to_owned(),
            }),
    }
}

/// One decrypted member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub index: u32,
    pub sha256: String,
    pub size: u64,
}

/// What came out of one archive.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Decrypted {
    pub members: Vec<Member>,
    /// Members above [`MAX_MEMBER`], skipped.
    pub oversize: Vec<u32>,
    /// Entries that could not be decrypted or failed their CRC or MAC.
    pub corrupt: Vec<u32>,
    /// Entries that were not encrypted: the archive is refused whole.
    pub unencrypted: u32,
    /// The archive structure could not be read.
    pub structure_error: bool,
}

/// Reads a delivered archive and checks it against `delivered_sha256`.
pub fn read_delivery<R: Read>(reader: R, delivered_sha256: &str) -> Result<Vec<u8>, DecryptError> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_DELIVERY + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| DecryptError::Io(e.kind().to_string()))?;
    let actual = detection_bench_schema::canonical::hex_lower(&Sha256::digest(&bytes));
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_DELIVERY || actual != delivered_sha256 {
        return Err(DecryptError::DeliveryMismatch {
            delivered_sha256: delivered_sha256.to_owned(),
        });
    }
    Ok(bytes)
}

/// Decrypts every member of `archive` into `store` after the purpose gate.
pub fn decrypt(
    purpose: Purpose,
    delivery: &Delivery,
    sources: &SourcesFile,
    archive: &[u8],
    store: &mut HashStore,
) -> Result<Decrypted, DecryptError> {
    gate(purpose, delivery, sources)?;
    let source = delivery.source.as_str();
    let password = password_for(source).ok_or_else(|| DecryptError::UnknownSource {
        source: source.to_owned(),
    })?;
    let mut out = Decrypted::default();
    let Ok(mut zip) = zip::ZipArchive::new(Cursor::new(archive)) else {
        out.structure_error = true;
        return Ok(out);
    };
    if zip.len() > MAX_MEMBERS {
        out.structure_error = true;
        return Ok(out);
    }
    // First pass: refuse an archive with any unencrypted non-empty entry
    // (design 6.4 is checked again here, independently of the fetcher).
    for i in 0..zip.len() {
        let Ok(entry) = zip.by_index_raw(i) else {
            out.structure_error = true;
            return Ok(out);
        };
        if !entry.is_dir() && !entry.encrypted() && (entry.size() > 0 || entry.compressed_size() > 0) {
            out.unencrypted += 1;
        }
    }
    if out.unencrypted > 0 {
        return Ok(out);
    }
    for i in 0..zip.len() {
        let index = u32::try_from(i).unwrap_or(u32::MAX);
        let mut entry = match zip.by_index_decrypt(i, password) {
            Ok(e) if e.is_dir() => continue,
            Ok(e) => e,
            Err(_) => {
                out.corrupt.push(index);
                continue;
            }
        };
        if entry.size() > MAX_MEMBER {
            out.oversize.push(index);
            continue;
        }
        match store.store(&mut entry, MAX_MEMBER) {
            Ok(Stored::File { sha256, size, .. }) => out.members.push(Member { index, sha256, size }),
            Ok(Stored::Oversize) => out.oversize.push(index),
            Err(_) => out.corrupt.push(index),
        }
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
pub(crate) mod tests {
    use super::*;
    use detection_bench_schema::canonical::hex_lower;
    use detection_bench_schema::enums::{CorpusKind, HashPublication, Platform};
    use detection_bench_schema::forms::{Id, Label, Lineage, Name, Timestamp};
    use detection_bench_schema::manifest::Terms;
    use std::io::Write;

    pub const EICAR: &[u8] = br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    /// Builds an AES-256 ZIP of `members` in the test, from EICAR-derived bytes.
    pub fn aes_zip(members: &[(&str, &[u8])], password: &str) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut buf);
            let o = zip::write::SimpleFileOptions::default().with_aes_encryption(zip::AesMode::Aes256, password);
            for (name, data) in members {
                w.start_file(*name, o).unwrap();
                w.write_all(data).unwrap();
            }
            w.finish().unwrap();
        }
        buf.into_inner()
    }

    pub fn delivery(source: &str, ml: MlUse, consent: bool, bytes: &[u8]) -> Delivery {
        let id = Id::new(hex_lower(&Sha256::digest(bytes))).unwrap();
        Delivery {
            delivered_path: Delivery::path_for(&id, true),
            delivered_sha256: id,
            member: None,
            source: Label::new(source).unwrap(),
            source_ref: Lineage::new("ref").unwrap(),
            fetched_at: Timestamp::new("2026-12-08T03:00:00Z").unwrap(),
            terms: Terms {
                benchmark: true,
                ml_use: ml,
                consent_ref: consent.then(|| Name::new("consent-2026-12-01").unwrap()),
                hash_publication: HashPublication::Allowed,
            },
        }
    }

    pub fn sources(entries: &[(&str, Option<&str>)]) -> SourcesFile {
        let mut text = String::from("schema = \"prx-sources/1\"\n");
        if entries.is_empty() {
            text.push_str("source = []\n");
        }
        for (id, ml) in entries {
            text.push_str(&format!(
                "[[source]]\nid = \"{id}\"\nenabled = true\nterms_url = \"https://example.invalid/terms\"\nterms_read = \"2026-12-07\"\naccepted_by = \"owner\"\nbenchmark = true\n"
            ));
            if let Some(m) = ml {
                text.push_str(&format!("ml_use = \"{m}\"\n"));
            }
        }
        SourcesFile::parse(&text).unwrap()
    }

    pub fn record(deliveries: Vec<Delivery>) -> ManifestRecord {
        ManifestRecord {
            schema: detection_bench_schema::manifest::SCHEMA.to_owned(),
            object_sha256: None,
            deliveries,
            first_seen: None,
            source_signature: None,
            source_tags: vec![],
            source_file_type: None,
            family: Label::new("eicar").unwrap(),
            platform: Platform::Any,
            corpus_kind: CorpusKind::Malware,
            size: None,
            partial: false,
            ranges: vec![],
        }
    }

    fn listing(dir: &std::path::Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn member_names_never_used_as_paths() {
        let zip = aes_zip(
            &[
                ("../../etc/passwd", EICAR),
                ("/abs/x", b"second"),
                ("dir/sub/n\u{0}x", b"third"),
            ],
            "infected",
        );
        let d = delivery("mb", MlUse::Forbidden, false, &zip);
        let dir = tempfile::tempdir().unwrap();
        let work = dir.path().join("work");
        std::fs::create_dir(&work).unwrap();
        let mut store = HashStore::open(&work).unwrap();
        let out = decrypt(Purpose::Benchmark, &d, &sources(&[("mb", None)]), &zip, &mut store).unwrap();
        assert_eq!(out.members.len(), 3);
        let mut expected: Vec<String> = [EICAR, &b"second"[..], b"third"]
            .iter()
            .map(|b| hex_lower(&Sha256::digest(b)))
            .collect();
        expected.sort();
        assert_eq!(listing(&work), expected);
        assert_eq!(
            listing(dir.path()),
            vec!["work".to_owned()],
            "nothing outside the store"
        );
    }

    #[test]
    fn decrypt_ml_purpose_refuses_forbidden() {
        let zip = aes_zip(&[("s", EICAR)], "infected");
        let dir = tempfile::tempdir().unwrap();
        let mut store = HashStore::open(dir.path()).unwrap();
        let srcs = sources(&[("mb", None), ("os", Some("unknown"))]);
        for d in [
            delivery("mb", MlUse::Forbidden, false, &zip),
            delivery("mb", MlUse::Unknown, false, &zip),
            // Relaxed in the delivery but not in the source record.
            delivery("mb", MlUse::Allowed, true, &zip),
            delivery("os", MlUse::Allowed, false, &zip),
        ] {
            let err = decrypt(Purpose::Ml, &d, &srcs, &zip, &mut store).unwrap_err();
            assert_eq!(
                err,
                DecryptError::MlForbidden {
                    source: d.source.as_str().to_owned()
                }
            );
        }
        // Allowed everywhere but no consent_ref on an mb delivery.
        let srcs = sources(&[("mb", Some("allowed"))]);
        let d = delivery("mb", MlUse::Allowed, false, &zip);
        assert!(decrypt(Purpose::Ml, &d, &srcs, &zip, &mut store).is_err());
        assert_eq!(listing(dir.path()).len(), 0, "nothing was decrypted");
        // With consent: decrypted.
        let d = delivery("mb", MlUse::Allowed, true, &zip);
        assert_eq!(
            decrypt(Purpose::Ml, &d, &srcs, &zip, &mut store).unwrap().members.len(),
            1
        );
    }

    #[test]
    fn decrypt_ml_purpose_refuses_forbidden_delivery_of_allowed_object() {
        let zip = aes_zip(&[("s", EICAR)], "infected");
        let srcs = sources(&[("mb", Some("allowed")), ("os", Some("allowed"))]);
        let allowed = delivery("mb", MlUse::Allowed, true, &zip);
        let mut forbidden = delivery("os", MlUse::Forbidden, false, &zip);
        forbidden.delivered_sha256 = Id::new("0".repeat(64)).unwrap();
        let rec = record(vec![forbidden.clone(), allowed.clone()]);
        let dir = tempfile::tempdir().unwrap();
        let mut store = HashStore::open(dir.path()).unwrap();
        // Decrypting from the forbidden delivery is refused, although the
        // object has an allowed delivery.
        assert_eq!(
            decrypt(Purpose::Ml, &forbidden, &srcs, &zip, &mut store).unwrap_err(),
            DecryptError::MlForbidden { source: "os".into() }
        );
        // The planner picks the allowed delivery.
        assert_eq!(choose_delivery(Purpose::Ml, &rec, &srcs).unwrap(), &allowed);
        // An object with only forbidden deliveries is a hard error.
        let rec = record(vec![forbidden]);
        assert!(matches!(
            choose_delivery(Purpose::Ml, &rec, &srcs),
            Err(DecryptError::MlForbidden { .. })
        ));
    }

    #[test]
    fn unencrypted_member_refuses_whole_archive() {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut buf);
            let enc = zip::write::SimpleFileOptions::default().with_aes_encryption(zip::AesMode::Aes128, "infected");
            w.start_file("a", enc).unwrap();
            w.write_all(EICAR).unwrap();
            w.start_file("b", zip::write::SimpleFileOptions::default()).unwrap();
            w.write_all(b"plain").unwrap();
            w.finish().unwrap();
        }
        let zip = buf.into_inner();
        let d = delivery("mb", MlUse::Forbidden, false, &zip);
        let dir = tempfile::tempdir().unwrap();
        let mut store = HashStore::open(dir.path()).unwrap();
        let out = decrypt(Purpose::Benchmark, &d, &sources(&[]), &zip, &mut store).unwrap();
        assert_eq!(out.unencrypted, 1);
        assert!(out.members.is_empty());
        assert_eq!(listing(dir.path()).len(), 0);
    }

    #[test]
    fn wrong_password_is_corrupt_and_delivery_hash_is_checked() {
        let zip = aes_zip(&[("s", EICAR)], "other");
        let d = delivery("mb", MlUse::Forbidden, false, &zip);
        let dir = tempfile::tempdir().unwrap();
        let mut store = HashStore::open(dir.path()).unwrap();
        let out = decrypt(Purpose::Benchmark, &d, &sources(&[]), &zip, &mut store).unwrap();
        assert_eq!(out.corrupt, vec![0]);
        assert!(read_delivery(&zip[..], d.delivered_sha256.as_str()).is_ok());
        assert!(read_delivery(&zip[1..], d.delivered_sha256.as_str()).is_err());
    }
}
