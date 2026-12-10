//! The family alias table (design 8.1): `bench/corpus/aliases.toml`, imported with
//! `prx-bench-tool import --kind aliases` to `prx-corpus-meta/inbox/aliases.toml`, read by the scan step.
//!
//! Format: one `[aliases]` table of `"<signature>" = "<family>"`, where the family is a label (11.1). Keys are
//! matched lower-cased. Nothing else is allowed in the file.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::SchemaError;
use crate::forms::Label;

/// The file name in `prx-corpus-meta/inbox/`.
pub const INBOX_FILE: &str = "aliases.toml";

/// Largest key (a source signature) the table accepts.
const MAX_KEY: usize = 256;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    #[serde(default)]
    aliases: BTreeMap<String, String>,
}

/// Parses and validates the alias table into lower-cased signature keys and family labels.
pub fn parse_aliases(text: &str) -> Result<BTreeMap<String, Label>, SchemaError> {
    let raw: Raw = toml::from_str(text).map_err(|e| SchemaError::from_toml(&e))?;
    let mut out = BTreeMap::new();
    for (k, v) in raw.aliases {
        if k.is_empty() || k.len() > MAX_KEY || k.chars().any(char::is_control) {
            return Err(SchemaError::Invalid("alias key"));
        }
        let family = Label::new(v)?;
        if out.insert(k.to_ascii_lowercase(), family).is_some() {
            return Err(SchemaError::Invalid("alias keys equal after lower-casing"));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliases_parse_lowercases_and_refuses_bad_tables() {
        let a = parse_aliases("[aliases]\n\"Mirai.B\" = \"mirai\"\n").unwrap();
        assert_eq!(a.get("mirai.b").map(Label::as_str), Some("mirai"));
        assert!(parse_aliases("").unwrap().is_empty());
        assert!(parse_aliases("[aliases]\n\"x\" = \"Not A Label\"\n").is_err());
        assert!(parse_aliases("[other]\n\"x\" = \"y\"\n").is_err());
        assert!(parse_aliases("[aliases]\n\"A\" = \"a\"\n\"a\" = \"b\"\n").is_err());
        assert!(parse_aliases("[aliases]\n\"\" = \"a\"\n").is_err());
        assert!(parse_aliases("[aliases]\n\"x\" = 1\n").is_err());
    }
}
