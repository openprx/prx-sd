//! `prx-clean-pins/1` (design 5.2, 5.3, 16.2): the pinned clean objects of one pins set.
//!
//! The owner-reviewed pins file reaches `prx-corpus-meta/inbox/<name>.toml` only through
//! `prx-bench-tool import --kind pins`, which validates it with [`PinsFile::parse`]; `prx-bench-fetch clean-fetch`
//! parses it again with the same function. The type lives here, in the data-only package, so that the importer
//! and the fetcher share one definition without the importer linking the fetcher's HTTP client (4.4).

use serde::{Deserialize, Serialize};

use crate::SchemaError;
use crate::enums::Platform;
use crate::forms::{Commit, Date, Id, Label};

/// The schema string of a pins file.
pub const SCHEMA: &str = "prx-clean-pins/1";

/// Inbox file names that belong to other imports (`inbox/sources.toml`, `inbox/aliases.toml`); a pins set may
/// not take one of them.
pub const RESERVED_NAMES: [&str; 3] = ["sources", "aliases", "resolved"];

/// True for a valid pins set name: `[a-z0-9-]{1,32}`, not reserved. The fetcher reads `inbox/<name>.toml`.
pub fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !RESERVED_NAMES.contains(&name)
}

/// The formats with a known non-tensor layout (16.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PartialFormat {
    Gguf,
    Safetensors,
    PytorchZip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PinKind {
    Clean,
    ModelClean,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinRange {
    pub offset: u64,
    pub length: u64,
    pub sha256: Id,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HfPin {
    pub repo: String,
    pub revision: Commit,
    pub file: String,
}

/// One pinned object.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub source: Label,
    pub kind: PinKind,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub ecosystem: Option<String>,
    pub url: String,
    pub sha256: Id,
    pub size: u64,
    pub released: Date,
    pub platform: Platform,
    /// Counts toward a bucket's "full" quota: fetched whole up to 2 GiB.
    #[serde(default)]
    pub full: bool,
    #[serde(default)]
    pub format: Option<PartialFormat>,
    #[serde(default, rename = "range")]
    pub ranges: Vec<PinRange>,
    #[serde(default)]
    pub hf: Option<HfPin>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exclude {
    pub name: String,
    pub reason: String,
}

/// A whole pins file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinsFile {
    pub schema: String,
    #[serde(default)]
    pub model_budget_bytes: Option<u64>,
    #[serde(default, rename = "exclude")]
    pub excludes: Vec<Exclude>,
    #[serde(default, rename = "object")]
    pub objects: Vec<Pin>,
}

fn plain(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_graphic())
}

impl PinsFile {
    /// Parses and validates a pins file. Errors name the rule, never the value.
    pub fn parse(text: &str) -> Result<Self, SchemaError> {
        let f: Self = toml::from_str(text).map_err(|e| SchemaError::from_toml(&e))?;
        if f.schema != SCHEMA {
            return Err(SchemaError::SchemaMismatch { expected: SCHEMA });
        }
        for p in &f.objects {
            let names_ok =
                plain(&p.name, 214) && plain(&p.version, 128) && p.ecosystem.as_deref().is_none_or(|e| plain(e, 32));
            if !names_ok || !p.url.starts_with("https://") || !plain(&p.url, 2048) {
                return Err(SchemaError::Invalid("name, version, ecosystem or url"));
            }
            if p.hf
                .as_ref()
                .is_some_and(|h| !plain(&h.repo, 128) || !plain(&h.file, 512))
            {
                return Err(SchemaError::Invalid("hf"));
            }
            if p.excluded_by(&f.excludes) {
                return Err(SchemaError::Invalid("an excluded package is pinned"));
            }
        }
        if f.excludes
            .iter()
            .any(|e| !plain(&e.name, 214) || e.reason.trim().is_empty())
        {
            return Err(SchemaError::Invalid("exclude entries need a name and a reason"));
        }
        Ok(f)
    }
}

impl Pin {
    /// True when an exclude entry names this package.
    pub fn excluded_by(&self, excludes: &[Exclude]) -> bool {
        excludes.iter().any(|e| e.name == self.name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str = r#"schema = "prx-clean-pins/1"
[[object]]
source = "debian"
kind = "clean"
name = "coreutils"
version = "9.1-1"
url = "https://deb.debian.org/debian/pool/main/c/coreutils/coreutils_9.1-1_arm64.deb"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
size = 10
released = "2026-01-01"
platform = "linux"
"#;

    #[test]
    fn pins_parse_accepts_a_valid_file_and_refuses_bad_ones() {
        let f = PinsFile::parse(ONE).unwrap();
        assert_eq!(f.objects.len(), 1);
        assert!(matches!(
            PinsFile::parse(&ONE.replace("prx-clean-pins/1", "prx-clean-pins/2")),
            Err(SchemaError::SchemaMismatch { .. })
        ));
        assert!(PinsFile::parse(&ONE.replace("https://", "http://")).is_err());
        assert!(PinsFile::parse(&format!("{ONE}unknown = 1\n")).is_err());
        let excluded = ONE.replace(
            "schema = \"prx-clean-pins/1\"\n",
            "schema = \"prx-clean-pins/1\"\n[[exclude]]\nname = \"coreutils\"\nreason = \"x\"\n",
        );
        assert!(PinsFile::parse(&excluded).is_err());
        assert!(PinsFile::parse("not toml = = 1").is_err());
    }

    #[test]
    fn pins_name_refuses_reserved_and_malformed_names() {
        assert!(name_ok("core"));
        assert!(name_ok("clean-ci-2"));
        for bad in [
            "",
            "sources",
            "aliases",
            "resolved",
            "Core",
            "a/b",
            "a.b",
            &"a".repeat(33),
        ] {
            assert!(!name_ok(bad), "{bad}");
        }
    }
}
