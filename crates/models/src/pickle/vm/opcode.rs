// Adapted from promptfoo/modelaudit packages/modelaudit-picklescan/rust/src/opcode.rs at 8d394c4 (MIT). See THIRD_PARTY_NOTICES.md.
//! Opcode decoder of the pickle VM, protocols 0 to 5.
//!
//! Argument layouts come from the crate's single opcode table
//! (`crate::detect::pickle_ops`); this module turns them into typed operands
//! and decodes protocol 0 text literals. Every read is bounds-checked; a line
//! operand is searched for at most [`MAX_LINE_BYTES`] bytes.

use crate::detect::pickle_ops::{Arg, shape};

/// Longest protocol 0 line operand (`ModelAudit` `MAX_PROTOCOL0_LINE_OPERAND_BYTES`).
pub const MAX_LINE_BYTES: usize = 8 * 1024 * 1024;

pub const MARK: u8 = b'(';
pub const STOP: u8 = b'.';
pub const POP: u8 = b'0';
pub const POP_MARK: u8 = b'1';
pub const DUP: u8 = b'2';
pub const FLOAT: u8 = b'F';
pub const INT: u8 = b'I';
pub const BININT: u8 = b'J';
pub const BININT1: u8 = b'K';
pub const LONG: u8 = b'L';
pub const BININT2: u8 = b'M';
pub const NONE: u8 = b'N';
pub const PERSID: u8 = b'P';
pub const BINPERSID: u8 = b'Q';
pub const REDUCE: u8 = b'R';
pub const STRING: u8 = b'S';
pub const BINSTRING: u8 = b'T';
pub const SHORT_BINSTRING: u8 = b'U';
pub const UNICODE: u8 = b'V';
pub const BINUNICODE: u8 = b'X';
pub const APPEND: u8 = b'a';
pub const BUILD: u8 = b'b';
pub const GLOBAL: u8 = b'c';
pub const DICT: u8 = b'd';
pub const EMPTY_DICT: u8 = b'}';
pub const APPENDS: u8 = b'e';
pub const GET: u8 = b'g';
pub const BINGET: u8 = b'h';
pub const INST: u8 = b'i';
pub const LONG_BINGET: u8 = b'j';
pub const LIST: u8 = b'l';
pub const EMPTY_LIST: u8 = b']';
pub const OBJ: u8 = b'o';
pub const PUT: u8 = b'p';
pub const BINPUT: u8 = b'q';
pub const LONG_BINPUT: u8 = b'r';
pub const SETITEM: u8 = b's';
pub const TUPLE: u8 = b't';
pub const EMPTY_TUPLE: u8 = b')';
pub const SETITEMS: u8 = b'u';
pub const BINFLOAT: u8 = b'G';
pub const BINBYTES: u8 = b'B';
pub const SHORT_BINBYTES: u8 = b'C';
pub const PROTO: u8 = 0x80;
pub const NEWOBJ: u8 = 0x81;
pub const EXT1: u8 = 0x82;
pub const EXT2: u8 = 0x83;
pub const EXT4: u8 = 0x84;
pub const TUPLE1: u8 = 0x85;
pub const TUPLE2: u8 = 0x86;
pub const TUPLE3: u8 = 0x87;
pub const NEWTRUE: u8 = 0x88;
pub const NEWFALSE: u8 = 0x89;
pub const LONG1: u8 = 0x8a;
pub const LONG4: u8 = 0x8b;
pub const SHORT_BINUNICODE: u8 = 0x8c;
pub const BINUNICODE8: u8 = 0x8d;
pub const BINBYTES8: u8 = 0x8e;
pub const EMPTY_SET: u8 = 0x8f;
pub const ADDITEMS: u8 = 0x90;
pub const FROZENSET: u8 = 0x91;
pub const NEWOBJ_EX: u8 = 0x92;
pub const STACK_GLOBAL: u8 = 0x93;
pub const MEMOIZE: u8 = 0x94;
pub const FRAME: u8 = 0x95;
pub const BYTEARRAY8: u8 = 0x96;
pub const NEXT_BUFFER: u8 = 0x97;
pub const READONLY_BUFFER: u8 = 0x98;

/// The operand of one opcode, borrowed from the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operand<'p> {
    None,
    /// A fixed-width integer (`BININT*`, `BINGET`, `BINPUT`, `EXT*`, `PROTO`).
    Int(i64),
    /// The length of a `FRAME`.
    Frame(u64),
    /// Length-prefixed data, or the eight bytes of a `BINFLOAT`.
    Data(&'p [u8]),
    /// One newline-terminated line, newline excluded.
    Line(&'p [u8]),
    /// Two lines (`GLOBAL`, `INST`).
    Lines(&'p [u8], &'p [u8]),
}

/// One decoded opcode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opcode<'p> {
    pub op: u8,
    pub operand: Operand<'p>,
    /// Offset of the opcode byte in the payload.
    pub pos: usize,
    /// Offset of the next opcode.
    pub next: usize,
    /// Protocol that introduced the opcode.
    pub protocol: u8,
}

/// Why an opcode could not be decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// End of the payload before the opcode.
    End,
    /// A byte that is no opcode.
    Unknown,
    /// The operand runs past the payload or is invalid.
    Truncated,
}

fn fixed<const N: usize>(rest: &[u8]) -> Result<[u8; N], DecodeError> {
    rest.first_chunk::<N>().copied().ok_or(DecodeError::Truncated)
}

fn line(rest: &[u8]) -> Result<(&[u8], usize), DecodeError> {
    let window = rest
        .get(..rest.len().min(MAX_LINE_BYTES.saturating_add(1)))
        .unwrap_or(rest);
    let at = window.iter().position(|&b| b == b'\n').ok_or(DecodeError::Truncated)?;
    let text = rest.get(..at).ok_or(DecodeError::Truncated)?;
    Ok((text, at.saturating_add(1)))
}

fn prefixed(rest: &[u8], width: usize, len: u64) -> Result<(&[u8], usize), DecodeError> {
    let len = usize::try_from(len).map_err(|_| DecodeError::Truncated)?;
    let end = width.checked_add(len).ok_or(DecodeError::Truncated)?;
    let data = rest.get(width..end).ok_or(DecodeError::Truncated)?;
    Ok((data, end))
}

/// Decodes the fixed-width operand of `op`.
fn fixed_operand(op: u8, rest: &[u8], n: usize) -> Result<Operand<'_>, DecodeError> {
    Ok(match (op, n) {
        (BININT, 4) => Operand::Int(i64::from(i32::from_le_bytes(fixed::<4>(rest)?))),
        (_, 4) => Operand::Int(i64::from(u32::from_le_bytes(fixed::<4>(rest)?))),
        (_, 2) => Operand::Int(i64::from(u16::from_le_bytes(fixed::<2>(rest)?))),
        (_, 1) => Operand::Int(i64::from(u8::from_le_bytes(fixed::<1>(rest)?))),
        (FRAME, 8) => Operand::Frame(u64::from_le_bytes(fixed::<8>(rest)?)),
        (_, 8) => Operand::Data(rest.get(..8).ok_or(DecodeError::Truncated)?),
        _ => return Err(DecodeError::Truncated),
    })
}

/// Decodes the opcode at `pos`.
pub fn decode(payload: &[u8], pos: usize) -> Result<Opcode<'_>, DecodeError> {
    let (&op, rest) = payload
        .get(pos..)
        .and_then(<[u8]>::split_first)
        .ok_or(DecodeError::End)?;
    let (arg, protocol) = shape(op).ok_or(DecodeError::Unknown)?;
    let (operand, used) = match arg {
        Arg::None => (Operand::None, 0),
        Arg::Fixed(n) => (fixed_operand(op, rest, n)?, n),
        Arg::Len1 => {
            let (data, used) = prefixed(rest, 1, u64::from(u8::from_le_bytes(fixed::<1>(rest)?)))?;
            (Operand::Data(data), used)
        }
        Arg::Len4 => {
            let (data, used) = prefixed(rest, 4, u64::from(u32::from_le_bytes(fixed::<4>(rest)?)))?;
            (Operand::Data(data), used)
        }
        Arg::Len4Signed => {
            let len = u64::try_from(i32::from_le_bytes(fixed::<4>(rest)?)).map_err(|_| DecodeError::Truncated)?;
            let (data, used) = prefixed(rest, 4, len)?;
            (Operand::Data(data), used)
        }
        Arg::Len8 => {
            let (data, used) = prefixed(rest, 8, u64::from_le_bytes(fixed::<8>(rest)?))?;
            (Operand::Data(data), used)
        }
        Arg::Line => {
            let (text, used) = line(rest)?;
            (Operand::Line(text), used)
        }
        Arg::TwoLines => {
            let (first, used1) = line(rest)?;
            let (second, used2) = line(rest.get(used1..).ok_or(DecodeError::Truncated)?)?;
            (Operand::Lines(first, second), used1.saturating_add(used2))
        }
    };
    let next = pos.saturating_add(1).saturating_add(used);
    Ok(Opcode {
        op,
        operand,
        pos,
        next,
        protocol,
    })
}

/// The value of a hexadecimal digit.
pub const fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Decodes the operand of `STRING`: surrounding quotes and Python string escapes
/// (`ModelAudit` `parse_pickle_string_literal_bytes`).
pub fn string_literal(value: &[u8]) -> Vec<u8> {
    let trimmed = value.trim_ascii();
    match trimmed {
        [q @ (b'\'' | b'"'), inner @ .., last] if last == q => python_unescape(inner),
        _ => trimmed.to_vec(),
    }
}

fn python_unescape(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len());
    let mut rest = value;
    while let Some((&b, tail)) = rest.split_first() {
        rest = tail;
        if b != b'\\' {
            out.push(b);
            continue;
        }
        let Some((&e, tail)) = rest.split_first() else {
            out.push(b);
            break;
        };
        match e {
            b'x' => {
                let byte = match tail {
                    [h, l, more @ ..] => hex_value(*h).zip(hex_value(*l)).map(|(hi, lo)| ((hi << 4) | lo, more)),
                    _ => None,
                };
                // Not an escape: keep the backslash and read on from the `x`.
                let (value, more) = byte.unwrap_or((b, rest));
                out.push(value);
                rest = more;
            }
            b'0'..=b'7' => {
                let mut value = 0u32;
                let mut digits = 0usize;
                while digits < 3 {
                    let Some((&d, more)) = rest.split_first() else {
                        break;
                    };
                    if !(b'0'..=b'7').contains(&d) {
                        break;
                    }
                    value = value.saturating_mul(8).saturating_add(u32::from(d - b'0'));
                    digits = digits.saturating_add(1);
                    rest = more;
                }
                out.push(u8::try_from(value & 0xFF).unwrap_or(0));
            }
            other => {
                out.push(match other {
                    b'a' => 0x07,
                    b'b' => 0x08,
                    b'f' => 0x0C,
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'v' => 0x0B,
                    _ => other,
                });
                rest = tail;
            }
        }
    }
    out
}

/// Decodes the operand of `UNICODE` (`raw-unicode-escape`): `\uXXXX` and
/// `\UXXXXXXXX` escapes, other bytes as Latin-1.
pub fn raw_unicode(value: &[u8]) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some((&b, tail)) = rest.split_first() {
        let escape = match (b, tail) {
            (b'\\', [b'u', more @ ..]) => more.get(..4).and_then(codepoint).map(|c| (c, 6)),
            (b'\\', [b'U', more @ ..]) => more.get(..8).and_then(codepoint).map(|c| (c, 10)),
            _ => None,
        };
        let (c, next) = escape.map_or_else(
            || (char::from(b), tail),
            |(c, used)| (c, rest.get(used..).unwrap_or_default()),
        );
        out.push(c);
        rest = next;
    }
    out
}

fn codepoint(digits: &[u8]) -> Option<char> {
    let mut value = 0u32;
    for &d in digits {
        value = value.checked_mul(16)?.checked_add(u32::from(hex_value(d)?))?;
    }
    char::from_u32(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_operands_of_each_layout() {
        let p = b"\x80\x02cos\nsystem\nK\x07J\xff\xff\xff\xffX\x02\x00\x00\x00hi\x95\x04\x00\x00\x00\x00\x00\x00\x00.";
        let proto = decode(p, 0).unwrap();
        assert_eq!(
            (proto.op, proto.operand, proto.next, proto.protocol),
            (PROTO, Operand::Int(2), 2, 2)
        );
        let global = decode(p, 2).unwrap();
        assert_eq!(global.operand, Operand::Lines(b"os", b"system"));
        assert_eq!(global.next, 13);
        assert_eq!(decode(p, 13).unwrap().operand, Operand::Int(7));
        assert_eq!(decode(p, 15).unwrap().operand, Operand::Int(-1));
        let text = decode(p, 20).unwrap();
        assert_eq!((text.operand, text.next), (Operand::Data(b"hi"), 27));
        assert_eq!(decode(p, 27).unwrap().operand, Operand::Frame(4));
        assert_eq!(decode(p, 36).unwrap().op, STOP);
        assert_eq!(decode(p, 37), Err(DecodeError::End));
    }

    #[test]
    fn refuses_unknown_and_truncated_opcodes() {
        assert_eq!(decode(&[0xFF], 0), Err(DecodeError::Unknown));
        assert_eq!(decode(b"X\x05\x00\x00\x00ab", 0), Err(DecodeError::Truncated));
        assert_eq!(decode(b"T\xff\xff\xff\xffab", 0), Err(DecodeError::Truncated));
        assert_eq!(decode(b"cos\nsystem", 0), Err(DecodeError::Truncated));
        assert_eq!(
            decode(b"\x8e\xff\xff\xff\xff\xff\xff\xff\xff", 0),
            Err(DecodeError::Truncated)
        );
    }

    #[test]
    fn protocol_0_literals_are_decoded() {
        assert_eq!(string_literal(b"'tr\\x75e'"), b"true".to_vec());
        assert_eq!(string_literal(b"\"a\\nb\\101\""), b"a\nbA".to_vec());
        assert_eq!(string_literal(b"bare"), b"bare".to_vec());
        assert_eq!(raw_unicode(b"a\\u0062c\\U00000064"), "abcd");
        assert_eq!(raw_unicode(b"\\q\xe9"), "\\q\u{e9}");
    }
}
