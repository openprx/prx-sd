//! The canonical writer of design 11.1.
//!
//! UTF-8, sorted keys, arrays sorted by their stated key, two-space
//! indentation, a final newline, integers only. The same inputs give byte-identical output.
//!
//! Keys are sorted by this writer itself, not by `serde_json::Map`, because another crate of the workspace
//! enables `serde_json/preserve_order`, which would otherwise keep insertion order.

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::SchemaError;
use crate::forms::Id;

/// A document type that knows how to put its arrays in their stated order and check its own rules.
pub trait Document: Serialize + DeserializeOwned {
    /// The `schema` string the document carries.
    const SCHEMA: &'static str;

    /// Sorts every array by its stated key.
    fn canonicalize(&mut self);

    /// Checks the rules that the types alone do not express.
    fn validate(&self) -> Result<(), SchemaError>;
}

/// Canonicalises, validates and writes a document as pretty canonical JSON with a final newline.
pub fn write_document<T: Document>(doc: &mut T) -> Result<Vec<u8>, SchemaError> {
    doc.canonicalize();
    doc.validate()?;
    to_canonical_pretty(doc)
}

/// Canonicalises, validates and writes one record as one compact canonical JSON line (for `.jsonl`).
pub fn write_line<T: Document>(doc: &mut T) -> Result<Vec<u8>, SchemaError> {
    doc.canonicalize();
    doc.validate()?;
    let value = serde_json::to_value(&*doc).map_err(|e| SchemaError::from_json(&e))?;
    let mut out = Vec::new();
    write_value(&value, None, 0, &mut out)?;
    out.push(b'\n');
    Ok(out)
}

/// Parses and validates a document, refusing unknown fields (every type denies them) and a wrong schema.
pub fn parse_document<T: Document>(bytes: &[u8]) -> Result<T, SchemaError> {
    let doc: T = serde_json::from_slice(bytes).map_err(|e| SchemaError::from_json(&e))?;
    doc.validate()?;
    Ok(doc)
}

/// Checks that a document's `schema` field equals the expected string.
pub fn check_schema(found: &str, expected: &'static str) -> Result<(), SchemaError> {
    if found == expected {
        Ok(())
    } else {
        Err(SchemaError::SchemaMismatch { expected })
    }
}

/// Serialises any value as pretty canonical JSON with a final newline.
pub fn to_canonical_pretty<T: Serialize>(value: &T) -> Result<Vec<u8>, SchemaError> {
    let value = serde_json::to_value(value).map_err(|e| SchemaError::from_json(&e))?;
    let mut out = Vec::new();
    write_value(&value, Some(2), 0, &mut out)?;
    out.push(b'\n');
    Ok(out)
}

/// The SHA-256 of a document's canonical pretty form with the top-level `field` removed (11.3 `self_sha256`).
pub fn self_sha256<T: Serialize>(value: &T, field: &str) -> Result<Id, SchemaError> {
    let mut value = serde_json::to_value(value).map_err(|e| SchemaError::from_json(&e))?;
    if let Value::Object(map) = &mut value {
        map.remove(field);
    }
    let mut out = Vec::new();
    write_value(&value, Some(2), 0, &mut out)?;
    out.push(b'\n');
    Id::new(sha256_hex(&out))
}

/// Lower-case hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

/// Lower-case hex of `bytes`.
pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(char::from(HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0')));
        s.push(char::from(HEX.get(usize::from(b & 0x0f)).copied().unwrap_or(b'0')));
    }
    s
}

fn newline_indent(indent: Option<usize>, depth: usize, out: &mut Vec<u8>) {
    if let Some(step) = indent {
        out.push(b'\n');
        out.resize(out.len() + step * depth, b' ');
    }
}

fn write_value(value: &Value, indent: Option<usize>, depth: usize, out: &mut Vec<u8>) -> Result<(), SchemaError> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Value::Number(n) => {
            if n.is_f64() {
                return Err(SchemaError::Float);
            }
            out.extend_from_slice(n.to_string().as_bytes());
        }
        Value::String(s) => {
            let quoted = serde_json::to_string(s).map_err(|e| SchemaError::from_json(&e))?;
            out.extend_from_slice(quoted.as_bytes());
        }
        Value::Array(items) => {
            if items.is_empty() {
                out.extend_from_slice(b"[]");
                return Ok(());
            }
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                newline_indent(indent, depth + 1, out);
                write_value(item, indent, depth + 1, out)?;
            }
            newline_indent(indent, depth, out);
            out.push(b']');
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.extend_from_slice(b"{}");
                return Ok(());
            }
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            out.push(b'{');
            for (i, (k, v)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                newline_indent(indent, depth + 1, out);
                let key = serde_json::to_string(k).map_err(|e| SchemaError::from_json(&e))?;
                out.extend_from_slice(key.as_bytes());
                out.push(b':');
                if indent.is_some() {
                    out.push(b' ');
                }
                write_value(v, indent, depth + 1, out)?;
            }
            newline_indent(indent, depth, out);
            out.push(b'}');
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_sorted_and_two_space_indent() {
        let v = serde_json::json!({"b": 1, "a": {"d": [], "c": [true, null]}, "e": {}});
        let out = String::from_utf8(to_canonical_pretty(&v).unwrap()).unwrap();
        assert_eq!(
            out,
            "{\n  \"a\": {\n    \"c\": [\n      true,\n      null\n    ],\n    \"d\": []\n  },\n  \"b\": 1,\n  \"e\": {}\n}\n"
        );
    }

    #[test]
    fn floats_refused() {
        assert_eq!(
            to_canonical_pretty(&serde_json::json!({"rate": 0.5})),
            Err(SchemaError::Float)
        );
    }

    #[test]
    fn self_sha256_ignores_its_own_field() {
        let a = serde_json::json!({"x": 1, "self_sha256": "whatever"});
        let b = serde_json::json!({"x": 1});
        assert_eq!(
            self_sha256(&a, "self_sha256").unwrap(),
            self_sha256(&b, "self_sha256").unwrap()
        );
    }
}
