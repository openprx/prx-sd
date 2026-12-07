//! The fixed TOML schema of the `SOURCES.md` front matter (design 5, 5.4, 15.2), `prx-sources/1`.
//!
//! `prx-bench-tool import --kind sources` validates it and writes `prx-corpus-meta/inbox/sources.toml`;
//! `prx-bench-fetch` reads it from there and refuses a source that is missing or not enabled.

use serde::{Deserialize, Serialize};

use crate::SchemaError;
use crate::enums::{HashPublication, MlUse};
use crate::forms::{Date, Label, Name};

/// The schema string of the front matter.
pub const SCHEMA: &str = "prx-sources/1";

/// The delimiter line of the TOML front matter in `SOURCES.md`.
pub const FRONT_MATTER_DELIMITER: &str = "+++";

/// The character set the owner recorded for an Auth-Key (15.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyCharset {
    /// `[A-Za-z0-9]`.
    Alnum,
    /// `[0-9a-f]`.
    HexLower,
}

/// One source entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceEntry {
    pub id: Label,
    pub enabled: bool,
    /// HTTPS URL of the terms, printable ASCII without whitespace, at most 512 bytes.
    pub terms_url: String,
    pub terms_read: Date,
    pub accepted_by: Label,
    pub benchmark: bool,
    #[serde(default)]
    pub ml_use: Option<MlUse>,
    #[serde(default)]
    pub consent_ref: Option<Name>,
    #[serde(default)]
    pub hash_publication: Option<HashPublication>,
    #[serde(default)]
    pub key_charset: Option<KeyCharset>,
    #[serde(default)]
    pub key_min_len: Option<u16>,
    #[serde(default)]
    pub key_max_len: Option<u16>,
}

/// The whole front matter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourcesFile {
    pub schema: String,
    #[serde(rename = "source")]
    pub sources: Vec<SourceEntry>,
}

fn check_url(url: &str) -> bool {
    url.starts_with("https://") && url.len() <= 512 && url.bytes().all(|b| b.is_ascii_graphic())
}

impl SourcesFile {
    /// Parses and validates the TOML front matter.
    pub fn parse(toml_text: &str) -> Result<Self, SchemaError> {
        let file: Self = toml::from_str(toml_text).map_err(|e| SchemaError::from_toml(&e))?;
        file.validate()?;
        Ok(file)
    }

    /// Schema, URLs, unique ids and key-length bounds (16 to 256, the `key` frame cap).
    pub fn validate(&self) -> Result<(), SchemaError> {
        crate::canonical::check_schema(&self.schema, SCHEMA)?;
        for (i, s) in self.sources.iter().enumerate() {
            if !check_url(&s.terms_url) {
                return Err(SchemaError::Invalid("terms_url is not a plain https URL"));
            }
            if self.sources.iter().skip(i + 1).any(|o| o.id == s.id) {
                return Err(SchemaError::Invalid("source listed twice"));
            }
            let min = s.key_min_len.unwrap_or(16);
            let max = s.key_max_len.unwrap_or(256);
            if min < 16 || max > 256 || min > max {
                return Err(SchemaError::Invalid("key length bounds outside 16..=256"));
            }
        }
        Ok(())
    }

    /// The entry for `id`, if present.
    pub fn get(&self, id: &str) -> Option<&SourceEntry> {
        self.sources.iter().find(|s| s.id.as_str() == id)
    }
}

/// Extracts the TOML front matter between the first two `+++` lines of `SOURCES.md`.
pub fn extract_front_matter(markdown: &str) -> Option<&str> {
    let rest = markdown.strip_prefix(FRONT_MATTER_DELIMITER)?;
    let rest = rest.strip_prefix('\n').or_else(|| rest.strip_prefix("\r\n"))?;
    let end = rest.find("\n+++")?;
    rest.get(..=end)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "+++\nschema = \"prx-sources/1\"\n\n[[source]]\nid = \"mb\"\nenabled = true\n\
terms_url = \"https://abuse.ch/terms-of-use/\"\nterms_read = \"2026-12-07\"\naccepted_by = \"owner\"\n\
benchmark = true\nkey_charset = \"alnum\"\nkey_min_len = 32\nkey_max_len = 64\n+++\n\n# Sources\n";

    #[test]
    fn front_matter_parses_and_rejects_unknown_fields() {
        let fm = extract_front_matter(SAMPLE).unwrap();
        let file = SourcesFile::parse(fm).unwrap();
        let mb = file.get("mb").unwrap();
        assert!(mb.enabled);
        assert_eq!(mb.key_charset, Some(KeyCharset::Alnum));
        assert!(SourcesFile::parse(&fm.replace("benchmark = true", "benchmark = true\nextra = 1")).is_err());
        assert!(SourcesFile::parse(&fm.replace("https://abuse.ch", "http://abuse.ch")).is_err());
        assert!(SourcesFile::parse(&fm.replace("key_min_len = 32", "key_min_len = 8")).is_err());
        assert!(extract_front_matter("# no front matter\n").is_none());
    }
}
