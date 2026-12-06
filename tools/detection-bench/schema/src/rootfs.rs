//! `prx-bench-rootfs/1`: the rootfs record of a fat clean image (design 3.4 `clean-snapshot`, 5.2).
//!
//! `prx-bench-tool snapshot-rootfs` writes it next to the image's rootfs tar, as
//! `/clean/rootfs/<sha256>.json`; `prx-bench-fetch seal` reads it before it puts the image into a clean
//! manifest.
//!
//! The record carries the files the snapshot could not read (for example `/etc/shadow` for the non-root
//! snapshot user), so a baseline can show them as not covered. Paths are absolute inside the image and stored
//! in the `lineage` form, which is reversible. At most [`MAX_UNREADABLE_PATHS`] paths are listed; the rest,
//! and any path too long for the form, are only counted.

use serde::{Deserialize, Serialize};

use crate::SchemaError;
use crate::canonical::{Document, check_schema};
use crate::forms::{Id, Lineage, Timestamp};

/// The schema string of a rootfs record.
pub const SCHEMA: &str = "prx-bench-rootfs/1";

/// The most unreadable paths a record lists.
pub const MAX_UNREADABLE_PATHS: usize = 4096;

/// True for a fat image reference `fat-<name>@sha256:<64 hex>`, `<name>` 1 to 32 bytes of `[a-z0-9-]`.
pub fn valid_fat_image_ref(s: &str) -> bool {
    let Some((name, digest)) = s.split_once("@sha256:") else {
        return false;
    };
    name.strip_prefix("fat-").is_some_and(|n| {
        !n.is_empty()
            && n.len() <= 32
            && n.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    }) && digest.len() == 64
        && digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// One rootfs snapshot of a fat clean image.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootfsRecord {
    pub schema: String,
    /// `fat-<name>@sha256:<image digest>`; also the lineage root of every file expanded from the tar.
    pub image_ref: Lineage,
    /// SHA-256 of the tar at `objects/<aa>/<sha256>`.
    pub sha256: Id,
    /// Size of the tar in bytes.
    pub size: u64,
    pub created_at: Timestamp,
    /// Regular files archived.
    pub files: u64,
    pub dirs: u64,
    pub links: u64,
    /// Sockets, FIFOs and device nodes: counted, never archived.
    pub skipped_specials: u64,
    /// Entries the snapshot could not read: not covered by the clean corpus.
    pub unreadable: u64,
    /// The unreadable paths, sorted and unique, at most [`MAX_UNREADABLE_PATHS`].
    pub unreadable_paths: Vec<Lineage>,
}

impl Document for RootfsRecord {
    const SCHEMA: &'static str = SCHEMA;

    fn canonicalize(&mut self) {
        self.unreadable_paths.sort();
        self.unreadable_paths.dedup();
    }

    fn validate(&self) -> Result<(), SchemaError> {
        check_schema(&self.schema, SCHEMA)?;
        if !valid_fat_image_ref(self.image_ref.as_str()) {
            return Err(SchemaError::Invalid("rootfs image_ref"));
        }
        if self.unreadable_paths.len() > MAX_UNREADABLE_PATHS || self.unreadable_paths.len() as u64 > self.unreadable {
            return Err(SchemaError::Invalid("rootfs unreadable_paths count"));
        }
        if self.unreadable_paths.windows(2).any(|w| matches!(w, [a, b] if a >= b)) {
            return Err(SchemaError::Invalid("rootfs unreadable_paths order"));
        }
        if self.unreadable_paths.iter().any(|p| !p.decode().starts_with(b"/")) {
            return Err(SchemaError::Invalid("rootfs unreadable path not absolute"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canonical::{parse_document, write_document};

    fn record() -> RootfsRecord {
        RootfsRecord {
            schema: SCHEMA.to_owned(),
            image_ref: Lineage::new(format!("fat-debian@sha256:{}", "a".repeat(64))).unwrap(),
            sha256: Id::new("b".repeat(64)).unwrap(),
            size: 10_240,
            created_at: Timestamp::new("2026-12-08T03:00:00Z").unwrap(),
            files: 3,
            dirs: 2,
            links: 1,
            skipped_specials: 1,
            unreadable: 3,
            unreadable_paths: vec![
                Lineage::encode(b"/root/.ssh").unwrap(),
                Lineage::encode(b"/etc/shadow").unwrap(),
            ],
        }
    }

    #[test]
    fn rootfs_record_roundtrip_canonical() {
        let mut r = record();
        let bytes = write_document(&mut r).unwrap();
        let back: RootfsRecord = parse_document(&bytes).unwrap();
        assert_eq!(back, r);
        assert_eq!(back.unreadable_paths.first().unwrap().decode(), b"/etc/shadow");
        let mut again = back;
        assert_eq!(write_document(&mut again).unwrap(), bytes, "byte-stable");
    }

    #[test]
    fn rootfs_record_rules() {
        let check = |f: &dyn Fn(&mut RootfsRecord)| {
            let mut r = record();
            r.canonicalize();
            f(&mut r);
            r.validate()
        };
        assert!(check(&|_| {}).is_ok());
        assert!(check(&|r| r.schema = "prx-bench-rootfs/2".into()).is_err());
        assert!(check(&|r| r.image_ref = Lineage::new("debian@sha256:ab").unwrap()).is_err());
        assert!(check(&|r| r.unreadable = 1).is_err(), "more paths than the count");
        assert!(check(&|r| r.unreadable_paths.reverse()).is_err(), "unsorted");
        assert!(check(&|r| r.unreadable_paths.push(Lineage::new("relative").unwrap())).is_err());
        let doc = format!(
            "{{\"schema\":\"{SCHEMA}\",\"image_ref\":\"fat-debian@sha256:{}\",\"sha256\":\"{}\",\"size\":1,\
             \"created_at\":\"2026-12-08T03:00:00Z\",\"files\":0,\"dirs\":0,\"links\":0,\"skipped_specials\":0,\
             \"unreadable\":0,\"unreadable_paths\":[],\"extra\":1}}",
            "a".repeat(64),
            "b".repeat(64)
        );
        assert!(parse_document::<RootfsRecord>(doc.as_bytes()).is_err(), "unknown field");
        assert!(valid_fat_image_ref(&format!("fat-ubuntu-24@sha256:{}", "0".repeat(64))));
        for bad in ["fat-@sha256:00", "fat-Debian@sha256:", "debian-clean@sha256:", "fat-x"] {
            assert!(!valid_fat_image_ref(bad), "{bad}");
        }
    }
}
