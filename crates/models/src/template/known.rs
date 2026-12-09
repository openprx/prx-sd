//! Known-good templates by SHA-256 (`catalogue/known-templates.toml`).
//!
//! The match is exact, or, for tolerant entries, after CRLF is read as LF and
//! with one trailing newline more or less (gguf-radar `known_templates.py`,
//! MIT, reimplemented).

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::Deserialize;
use sha2::{Digest, Sha256};

/// The compiled list.
pub const COMPILED_KNOWN_TEMPLATES: &str = include_str!("../../catalogue/known-templates.toml");
const SCHEMA: &str = "prx-known-templates/1";

/// The list does not load.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KnownError {
    #[error("known-template data is not valid TOML: {0}")]
    Parse(String),
    #[error("known-template data has schema {0:?}")]
    Schema(String),
    #[error("known-template entry {name:?}: {problem}")]
    Entry { name: String, problem: &'static str },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    schema: String,
    #[serde(default)]
    template: Vec<RawEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    sha256: String,
    name: String,
    source: String,
    line_endings: String,
}

/// One known template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownTemplate {
    pub name: String,
    pub source: String,
    pub tolerant: bool,
}

/// The known templates by hash.
#[derive(Debug, Default)]
pub struct KnownTemplates {
    by_hash: BTreeMap<[u8; 32], KnownTemplate>,
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
        let text = std::str::from_utf8(pair).ok()?;
        if !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return None;
        }
        *slot = u8::from_str_radix(text, 16).ok()?;
    }
    Some(out)
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

static COMPILED: OnceLock<Result<KnownTemplates, KnownError>> = OnceLock::new();

impl KnownTemplates {
    /// The compiled list, built once.
    pub fn compiled() -> Result<&'static Self, &'static KnownError> {
        COMPILED
            .get_or_init(|| Self::from_toml_str(COMPILED_KNOWN_TEMPLATES))
            .as_ref()
    }

    pub fn from_toml_str(text: &str) -> Result<Self, KnownError> {
        let raw: RawFile = toml::from_str(text).map_err(|e| KnownError::Parse(e.to_string()))?;
        if raw.schema != SCHEMA {
            return Err(KnownError::Schema(raw.schema));
        }
        let mut by_hash = BTreeMap::new();
        for e in raw.template {
            let err = |problem| KnownError::Entry {
                name: e.name.clone(),
                problem,
            };
            let hash = hex32(&e.sha256).ok_or_else(|| err("sha256 is not 64 lower-case hex digits"))?;
            let tolerant = match e.line_endings.as_str() {
                "tolerant" => true,
                "exact" => false,
                _ => return Err(err("line_endings is neither \"exact\" nor \"tolerant\"")),
            };
            if e.name.is_empty() {
                return Err(err("empty name"));
            }
            let entry = KnownTemplate {
                name: e.name.clone(),
                source: e.source.clone(),
                tolerant,
            };
            if by_hash.insert(hash, entry).is_some() {
                return Err(err("duplicate hash"));
            }
        }
        Ok(Self { by_hash })
    }

    pub fn len(&self) -> usize {
        self.by_hash.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_hash.is_empty()
    }

    /// The known template `text` is, if any.
    pub fn find(&self, text: &[u8]) -> Option<&KnownTemplate> {
        if let Some(k) = self.by_hash.get(&sha256(text)) {
            return Some(k);
        }
        let mut lf = Vec::with_capacity(text.len());
        let mut i = 0usize;
        while let Some(&b) = text.get(i) {
            if b == b'\r' && text.get(i.saturating_add(1)) == Some(&b'\n') {
                i = i.saturating_add(1);
                continue;
            }
            lf.push(b);
            i = i.saturating_add(1);
        }
        let mut variants = vec![sha256(&lf)];
        let mut more = lf.clone();
        more.push(b'\n');
        variants.push(sha256(&more));
        if let Some(less) = lf.strip_suffix(b"\n") {
            variants.push(sha256(less));
        }
        variants.iter().filter_map(|h| self.by_hash.get(h)).find(|k| k.tolerant)
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    #[test]
    fn compiled_list_loads() {
        let k = KnownTemplates::compiled().unwrap();
        assert_eq!(k.len(), 22);
    }

    #[test]
    fn tolerant_variants_match() {
        let text = "{% for m in messages %}{{ m.content }}\n{% endfor %}\n";
        let hash = sha256(text.as_bytes()).iter().fold(String::new(), |mut acc, b| {
            let _ = write!(acc, "{b:02x}");
            acc
        });
        let data = format!(
            "schema = \"prx-known-templates/1\"\n[[template]]\nsha256 = \"{hash}\"\nname = \"t\"\nsource = \"s\"\nline_endings = \"tolerant\"\n"
        );
        let k = KnownTemplates::from_toml_str(&data).unwrap();
        assert!(k.find(text.as_bytes()).is_some());
        assert!(k.find(text.replace('\n', "\r\n").as_bytes()).is_some());
        assert!(k.find(text.trim_end().as_bytes()).is_some());
        assert!(k.find(format!("{text}\n").as_bytes()).is_some());
        assert_eq!(k.find(format!("x{text}").as_bytes()), None);
        let exact = KnownTemplates::from_toml_str(&data.replace("tolerant", "exact")).unwrap();
        assert_eq!(exact.find(text.trim_end().as_bytes()), None);
        assert!(KnownTemplates::from_toml_str(&data.replace(&hash, "ABC")).is_err());
    }
}
