// Adapted from promptfoo/modelaudit packages/modelaudit-picklescan/rust/src/nested.rs at 8d394c4 (MIT). See THIRD_PARTY_NOTICES.md.
//! Nested pickles inside string and bytes literals (PM-PKL-030).
//!
//! A literal is a nested pickle when it is, or decodes from base64 or hex to,
//! a byte string that starts like a pickle: a protocol 2 to 5 head followed by
//! at least three valid opcodes, or a protocol 0 `GLOBAL` with identifier
//! lines that runs to `STOP`. Only the start of a literal is probed (the
//! position a serialiser writes a payload at); probing every offset of large
//! binary literals would flag random tensor bytes.

use crate::detect::pickle_ops::{RunEnd, decode_run, is_framed_pickle_head};

/// Shortest encoded literal considered.
const MIN_ENCODED_CHARS: usize = 12;
/// Bytes decoded to recognise a pickle head before the whole literal is decoded.
const HEAD_BYTES: usize = 64;
/// Longest protocol 0 identifier line accepted in a head.
const MAX_IDENT_LINE: usize = 256;

/// How a nested payload was embedded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Raw,
    Base64,
    Hex,
}

impl Encoding {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Base64 => "base64",
            Self::Hex => "hex",
        }
    }
}

/// A nested payload: the decoded bytes (at most the cap) and whether the
/// literal held more than the cap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nested {
    pub encoding: Encoding,
    pub bytes: Vec<u8>,
    pub truncated: bool,
}

fn is_ident_line(line: &[u8]) -> bool {
    !line.is_empty()
        && line.len() <= MAX_IDENT_LINE
        && line
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
}

/// A protocol 0 pickle head: `GLOBAL` with identifier lines, and a decoding
/// that reaches `STOP` within `window` or runs to its end with three opcodes.
fn protocol0_head(window: &[u8]) -> bool {
    let Some(rest) = window.strip_prefix(b"c") else {
        return false;
    };
    let mut lines = rest.splitn(3, |&b| b == b'\n');
    let (Some(module), Some(name), Some(_)) = (lines.next(), lines.next(), lines.next()) else {
        return false;
    };
    if !is_ident_line(module) || !is_ident_line(name) {
        return false;
    }
    let run = decode_run(window);
    run.count >= 3 && matches!(run.end, RunEnd::Stop | RunEnd::Exhausted | RunEnd::Truncated)
}

/// Whether `bytes` starts like a pickle.
pub fn looks_like_pickle(bytes: &[u8]) -> bool {
    let window = bytes.get(..bytes.len().min(HEAD_BYTES)).unwrap_or(bytes);
    is_framed_pickle_head(window, 3) || protocol0_head(window)
}

const fn base64_value(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// Decodes strict base64 (standard or URL-safe alphabet, optional `=`
/// padding), stopping after `limit` output bytes. `None` when the text is
/// not base64.
pub fn base64_decode(text: &[u8], limit: usize) -> Option<(Vec<u8>, bool)> {
    let body = text
        .strip_suffix(b"==")
        .or_else(|| text.strip_suffix(b"="))
        .unwrap_or(text);
    if body.len() % 4 == 1 || !body.iter().all(|&b| base64_value(b).is_some()) {
        return None;
    }
    let mut out = Vec::with_capacity(body.len().saturating_mul(3) / 4 + 1);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &b in body {
        acc = (acc << 6) | u32::from(base64_value(b)?);
        bits = bits.saturating_add(6);
        if bits >= 8 {
            bits -= 8;
            if out.len() >= limit {
                return Some((out, true));
            }
            out.push(u8::try_from((acc >> bits) & 0xFF).ok()?);
        }
    }
    Some((out, false))
}

/// Decodes hex text (even length), stopping after `limit` output bytes.
pub fn hex_decode(text: &[u8], limit: usize) -> Option<(Vec<u8>, bool)> {
    if text.len() % 2 != 0 || !text.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let mut out = Vec::with_capacity((text.len() / 2).min(limit));
    for pair in text.chunks_exact(2) {
        if out.len() >= limit {
            return Some((out, true));
        }
        let [h, l] = pair else {
            return None;
        };
        let hi = super::opcode::hex_value(*h)?;
        let lo = super::opcode::hex_value(*l)?;
        out.push((hi << 4) | lo);
    }
    Some((out, false))
}

/// The nested payload of a literal, if it holds one. `binary` literals
/// (bytes, `BINSTRING`) are also probed raw; text literals only encoded.
/// At most `cap` decoded bytes are returned.
pub fn find(literal: &[u8], binary: bool, cap: usize) -> Option<Nested> {
    if binary && looks_like_pickle(literal) {
        let truncated = literal.len() > cap;
        let bytes = literal.get(..literal.len().min(cap)).unwrap_or(literal).to_vec();
        return Some(Nested {
            encoding: Encoding::Raw,
            bytes,
            truncated,
        });
    }
    let text = literal.trim_ascii();
    if text.len() < MIN_ENCODED_CHARS {
        return None;
    }
    for (encoding, decode) in [
        (Encoding::Hex, hex_decode as fn(&[u8], usize) -> Option<(Vec<u8>, bool)>),
        (Encoding::Base64, base64_decode),
    ] {
        // Recognise the head from a short prefix before decoding the rest.
        let head_chars = match encoding {
            Encoding::Hex => HEAD_BYTES.saturating_mul(2),
            _ => HEAD_BYTES.saturating_mul(4) / 3,
        };
        let head_text = text.get(..text.len().min(head_chars)).unwrap_or(text);
        let head_text = match encoding {
            Encoding::Base64 if head_text.len() < text.len() => {
                head_text.get(..head_text.len() / 4 * 4).unwrap_or(head_text)
            }
            _ => head_text,
        };
        let Some((head, _)) = decode(head_text, HEAD_BYTES) else {
            continue;
        };
        if !looks_like_pickle(&head) {
            continue;
        }
        let Some((bytes, truncated)) = decode(text, cap) else {
            continue;
        };
        return Some(Nested {
            encoding,
            bytes,
            truncated,
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::base64_encode;

    const INNER: &[u8] = b"\x80\x02cos\nsystem\nX\x04\x00\x00\x00true\x85R.";

    #[test]
    fn decoders_round_trip_and_refuse_other_text() {
        let encoded = base64_encode(INNER);
        assert_eq!(
            base64_decode(encoded.as_bytes(), 1 << 20),
            Some((INNER.to_vec(), false))
        );
        assert_eq!(base64_decode(b"abc$", 16), None);
        assert_eq!(hex_decode(b"80024e2e", 16), Some((vec![0x80, 0x02, b'N', b'.'], false)));
        assert_eq!(hex_decode(b"8002x", 16), None);
        assert_eq!(hex_decode(b"80024e2e", 2), Some((vec![0x80, 0x02], true)));
    }

    #[test]
    fn finds_raw_base64_and_hex_payloads() {
        assert_eq!(find(INNER, true, 1 << 20).map(|n| n.encoding), Some(Encoding::Raw));
        assert_eq!(find(INNER, false, 1 << 20), None);
        let b64 = base64_encode(INNER);
        let n = find(b64.as_bytes(), false, 1 << 20).unwrap();
        assert_eq!(
            (n.encoding, n.bytes.as_slice(), n.truncated),
            (Encoding::Base64, INNER, false)
        );
        let hex: String = INNER
            .iter()
            .flat_map(|&b| [b >> 4, b & 0xF])
            .map(|n| char::from_digit(u32::from(n), 16).unwrap())
            .collect();
        assert_eq!(
            find(hex.as_bytes(), false, 1 << 20).map(|n| n.encoding),
            Some(Encoding::Hex)
        );
        let cut = find(b64.as_bytes(), false, 8).unwrap();
        assert_eq!((cut.bytes.len(), cut.truncated), (8, true));
    }

    #[test]
    fn plain_text_and_random_bytes_are_not_nested() {
        assert_eq!(find(b"prx-sd-test-marker and more text", false, 1 << 20), None);
        assert_eq!(find(b"class Foo:\n    x = 1\n", true, 1 << 20), None);
        assert_eq!(find(&[0x80, 0x02, 0xFF, 0x3F, 0x00], true, 1 << 20), None);
        assert_eq!(find(b"0123456789abcdef", false, 1 << 20), None);
    }
}
