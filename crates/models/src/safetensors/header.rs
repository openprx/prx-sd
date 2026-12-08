//! The safetensors header as a duplicate-key-aware JSON reader (design 5.2).
//!
//! `serde_json::Value` keeps the last of two equal keys and says nothing, so
//! the header is read through a map visitor that keeps every entry in file
//! order. Two levels are read this way: the top-level object (tensor names and
//! `__metadata__`) and the object under each key (tensor info, metadata
//! strings). Deeper levels are read as plain values.

use std::fmt;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

/// The value under a top-level key.
#[derive(Debug)]
pub enum Item {
    /// An object, entries in file order, duplicates kept.
    Map(Vec<(String, Value)>),
    /// Anything else.
    Other,
}

struct ItemVisitor;

impl<'de> Visitor<'de> for ItemVisitor {
    type Value = Item;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Item, A::Error> {
        let mut entries = Vec::new();
        while let Some(entry) = map.next_entry::<String, Value>()? {
            entries.push(entry);
        }
        Ok(Item::Map(entries))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Item, A::Error> {
        while seq.next_element::<de::IgnoredAny>()?.is_some() {}
        Ok(Item::Other)
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Item, E> {
        Ok(Item::Other)
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Item, E> {
        Ok(Item::Other)
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Item, E> {
        Ok(Item::Other)
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Item, E> {
        Ok(Item::Other)
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<Item, E> {
        Ok(Item::Other)
    }

    fn visit_unit<E: de::Error>(self) -> Result<Item, E> {
        Ok(Item::Other)
    }
}

impl<'de> Deserialize<'de> for Item {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(ItemVisitor)
    }
}

/// The top-level object, entries in file order.
#[derive(Debug)]
pub struct Entries(pub Vec<(String, Item)>);

struct EntriesVisitor;

impl<'de> Visitor<'de> for EntriesVisitor {
    type Value = Entries;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Entries, A::Error> {
        let mut entries = Vec::new();
        while let Some(entry) = map.next_entry::<String, Item>()? {
            entries.push(entry);
        }
        Ok(Entries(entries))
    }
}

impl<'de> Deserialize<'de> for Entries {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_map(EntriesVisitor)
    }
}

/// Why a header is not a JSON object followed by spaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderError {
    /// The first byte is not `{`.
    NotObject,
    /// Not valid UTF-8 JSON, or nesting too deep.
    Json,
    /// Bytes other than spaces after the object.
    Padding { at: u64 },
}

/// Parses a header: the first byte must be `{`, the object must be valid
/// JSON, and only spaces may follow it (`strict`), or any JSON whitespace
/// (an index file ends with a newline).
pub fn parse(json: &[u8], strict: bool) -> Result<Entries, HeaderError> {
    if json.first() != Some(&b'{') {
        return Err(HeaderError::NotObject);
    }
    let mut stream = serde_json::Deserializer::from_slice(json).into_iter::<Entries>();
    let Some(Ok(entries)) = stream.next() else {
        return Err(HeaderError::Json);
    };
    let end = stream.byte_offset();
    let rest = json.get(end..).unwrap_or_default();
    rest.iter()
        .position(|&c| if strict { c != b' ' } else { !c.is_ascii_whitespace() })
        .map_or_else(
            || Ok(entries),
            |i| {
                Err(HeaderError::Padding {
                    at: u64::try_from(end.saturating_add(i)).unwrap_or(u64::MAX),
                })
            },
        )
}

/// Keys that occur more than once in `entries`, each once, in first-seen order.
pub fn duplicates<'a>(keys: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut dup = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for k in keys {
        if !seen.insert(k) && dup.insert(k) {
            out.push(k.to_owned());
        }
    }
    out
}

/// Substrings that make a metadata or property string read as a command or a
/// download (lower case, ASCII). Plain URLs are not on the list.
const COMMAND_PATTERNS: [&str; 22] = [
    "curl ",
    "wget ",
    "powershell",
    "cmd.exe",
    "/bin/sh",
    "/bin/bash",
    "bash -c",
    "sh -c",
    "| sh",
    "| bash",
    "invoke-webrequest",
    "invoke-expression",
    "base64 -d",
    "os.system",
    "subprocess",
    "import os",
    "eval(",
    "exec(",
    "__import__",
    "certutil",
    "mshta",
    "rundll32",
];

/// The first command or download pattern in `text`, if any.
pub fn command_pattern(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    COMMAND_PATTERNS.iter().copied().find(|p| lower.contains(p))
}
