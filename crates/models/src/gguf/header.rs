//! The GGUF header: magic, version, the key-value list in file order with
//! duplicates kept, and the tensor table (design P011 5.2, MF0 4.1).
//!
//! Every count and length read from the file is checked against its cap and
//! against the bytes left before anything is allocated or read; a count above
//! a cap is PM-GGUF-002 and stops the parse. GGUF v1 stores counts, string
//! lengths, array lengths and dimensions as `u32`; v2 and v3 use `u64`.
//! The caps follow gguf-radar and gguf-guard (ideas, reimplemented, see
//! `THIRD_PARTY_NOTICES.md`) and the loader CVEs named in the catalogue.

use sha2::{Digest, Sha256};

use super::reader::{Cursor, ReadErr, Stop};
use super::{Account, HEADER_MAX, MIB, Sink, rules};
use crate::budget::Budget;
use crate::facts::{KvEntry, KvValue};
use crate::finding::Evidence;

/// `n_kv` above this is PM-GGUF-002.
pub(super) const N_KV_MAX: u64 = 100_000;
/// `n_tensors` above this is PM-GGUF-002.
pub(super) const N_TENSORS_MAX: u64 = 500_000;
/// A string value longer than this is PM-GGUF-002.
pub(super) const STRING_MAX: u64 = 64 * MIB;
/// A key longer than this is PM-GGUF-002.
pub(super) const KEY_MAX: u64 = 64 * 1024;
/// A tensor name longer than this is PM-GGUF-002.
pub(super) const TENSOR_NAME_MAX: u64 = 4096;
/// An array with more elements than this is PM-GGUF-002.
pub(super) const ARRAY_MAX: u64 = 10_000_000;
/// A tensor with more dimensions than this is PM-GGUF-002.
pub(super) const N_DIMS_MAX: u32 = 8;
/// Arrays nested deeper than this are PM-GGUF-002.
pub(super) const NEST_MAX: usize = 4;
/// Bytes of a string value kept in the facts.
pub(super) const PREFIX_MAX: u64 = 4096;
/// Chunk in which long strings are hashed.
const HASH_CHUNK: usize = 64 * 1024;
/// Entries between two budget checks.
const CHECK_EVERY: u64 = 1024;

/// GGUF value types.
pub(super) const T_U8: u32 = 0;
pub(super) const T_I8: u32 = 1;
pub(super) const T_U16: u32 = 2;
pub(super) const T_I16: u32 = 3;
pub(super) const T_U32: u32 = 4;
pub(super) const T_I32: u32 = 5;
pub(super) const T_F32: u32 = 6;
pub(super) const T_BOOL: u32 = 7;
pub(super) const T_STRING: u32 = 8;
pub(super) const T_ARRAY: u32 = 9;
pub(super) const T_U64: u32 = 10;
pub(super) const T_I64: u32 = 11;
pub(super) const T_F64: u32 = 12;

/// Size of a scalar value type, `None` for strings, arrays and unknown types.
pub(super) const fn scalar_size(t: u32) -> Option<u64> {
    match t {
        T_U8 | T_I8 | T_BOOL => Some(1),
        T_U16 | T_I16 => Some(2),
        T_U32 | T_I32 | T_F32 => Some(4),
        T_U64 | T_I64 | T_F64 => Some(8),
        _ => None,
    }
}

/// What the first four bytes say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Magic {
    Gguf,
    /// `FUGG`: the whole file is big-endian.
    Swapped,
    /// `ggml`, `ggmf`, `ggjt`, `ggla` or `ggsn` as llama.cpp wrote them.
    Legacy,
    Other,
}

pub(super) const fn magic(b: [u8; 4]) -> Magic {
    match b {
        [b'G', b'G', b'U', b'F'] => Magic::Gguf,
        [b'F', b'U', b'G', b'G'] => Magic::Swapped,
        [b'l' | b'f', b'm', b'g', b'g']
        | [b't', b'j', b'g', b'g']
        | [b'a', b'l', b'g', b'g']
        | [b'n', b's', b'g', b'g'] => Magic::Legacy,
        _ => Magic::Other,
    }
}

/// One tensor table entry as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RawTensor {
    pub name: String,
    pub dims: Vec<u64>,
    pub ggml_type: u32,
    /// Offset relative to the data section.
    pub rel_offset: u64,
    /// Offset of the table entry.
    pub entry: u64,
}

/// The parsed header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Header {
    pub version: u32,
    pub byte_swapped: bool,
    pub n_kv: u64,
    pub n_tensors: u64,
    pub kv: Vec<KvEntry>,
    pub tensors: Vec<RawTensor>,
    /// Offset after the last byte parsed (the tensor table's end when complete).
    pub end: u64,
    /// The key-value list and the tensor table were read in full.
    pub complete: bool,
    /// The parse stopped at a cap of design 5.2.
    pub capped: bool,
}

/// Why the structure cannot be read on.
enum Bad {
    Read(ReadErr),
    Cap { what: &'static str, value: u64, at: u64 },
    ValueType { value: u32, at: u64 },
}

impl From<ReadErr> for Bad {
    fn from(e: ReadErr) -> Self {
        Self::Read(e)
    }
}

impl From<crate::budget::Limit> for Bad {
    fn from(l: crate::budget::Limit) -> Self {
        Self::Read(ReadErr::Stop(Stop::Limit(l)))
    }
}

/// Reports a structural stop as PM-GGUF-002, or passes a budget or source stop on.
fn report(bad: Bad, sink: &mut Sink, header: &mut Header) -> Result<(), Stop> {
    let (at, text) = match bad {
        Bad::Read(ReadErr::Stop(s)) => return Err(s),
        Bad::Read(ReadErr::Truncated { at }) => (at, "the header runs past the end of the file".to_owned()),
        Bad::Cap { what, value, at } => {
            header.capped = true;
            (at, format!("{what} {value} is above the loader cap"))
        }
        Bad::ValueType { value, at } => (at, format!("unknown value type {value}")),
    };
    sink.push(
        rules::IMPLAUSIBLE,
        Evidence::default().at(at, None).with_excerpt(text.as_bytes()),
    );
    Ok(())
}

/// Reads the header after the 4-byte magic. Structural problems become
/// findings and leave `complete` false; only budget and source stops are errors.
pub(super) fn parse(
    cur: &mut Cursor<'_>,
    budget: &Budget,
    acct: &mut Account<'_>,
    sink: &mut Sink,
    swapped_magic: bool,
) -> Result<Header, Stop> {
    let mut header = Header {
        version: 0,
        byte_swapped: swapped_magic,
        n_kv: 0,
        n_tensors: 0,
        kv: Vec::new(),
        tensors: Vec::new(),
        end: cur.pos(),
        complete: false,
        capped: false,
    };
    cur.set_big_endian(swapped_magic);
    let result = parse_body(cur, budget, acct, &mut header, sink);
    header.end = cur.pos();
    match result {
        Ok(()) => header.complete = true,
        Err(bad) => report(bad, sink, &mut header)?,
    }
    Ok(header)
}

fn parse_body(
    cur: &mut Cursor<'_>,
    budget: &Budget,
    acct: &mut Account<'_>,
    header: &mut Header,
    sink: &mut Sink,
) -> Result<(), Bad> {
    let version_at = cur.pos();
    let mut version = cur.u32()?;
    if !header.byte_swapped && !(1..=3).contains(&version) && (1..=3).contains(&version.swap_bytes()) {
        // Magic written as bytes, everything else big-endian.
        header.byte_swapped = true;
        cur.set_big_endian(true);
        version = version.swap_bytes();
    }
    header.version = version;
    if header.byte_swapped || !(1..=3).contains(&version) {
        let text = format!("byte-swapped: {}, version {version}", header.byte_swapped);
        sink.push(
            rules::MAGIC_VERSION,
            Evidence::default()
                .at(version_at, Some(4))
                .with_excerpt(text.as_bytes()),
        );
    }
    let v1 = version == 1;
    let counts_at = cur.pos();
    header.n_tensors = cur.count(v1)?;
    header.n_kv = cur.count(v1)?;
    check_count(header.n_kv, N_KV_MAX, "n_kv", counts_at)?;
    check_count(header.n_tensors, N_TENSORS_MAX, "n_tensors", counts_at)?;
    // Each entry needs at least its fixed fields; more entries than the bytes
    // left can hold is an implausible count, found before any loop.
    let (kv_min, tensor_min) = if v1 { (9u64, 20u64) } else { (13u64, 24u64) };
    plausible(header.n_kv, kv_min, cur.remaining(), "n_kv", counts_at)?;
    header.kv = Vec::with_capacity(capacity(header.n_kv));
    for i in 0..header.n_kv {
        if i.is_multiple_of(CHECK_EVERY) {
            budget.check()?;
        }
        let entry = read_kv(cur, v1, budget, acct)?;
        header.kv.push(entry);
        header_cap(cur)?;
    }
    plausible(header.n_tensors, tensor_min, cur.remaining(), "n_tensors", counts_at)?;
    header.tensors = Vec::with_capacity(capacity(header.n_tensors));
    for i in 0..header.n_tensors {
        if i.is_multiple_of(CHECK_EVERY) {
            budget.check()?;
        }
        let t = read_tensor(cur, v1, acct)?;
        header.tensors.push(t);
        header_cap(cur)?;
    }
    Ok(())
}

/// A header past [`HEADER_MAX`] is a budget limit, not a finding (design 5.2).
const fn header_cap(cur: &Cursor<'_>) -> Result<(), Bad> {
    if cur.pos() > HEADER_MAX {
        Err(Bad::Read(ReadErr::Stop(Stop::Limit(
            crate::budget::Limit::InputBytes {
                limit_bytes: HEADER_MAX,
            },
        ))))
    } else {
        Ok(())
    }
}

/// Initial capacity for a list whose length comes from the file: never more
/// than a small constant, so an implausible count allocates nothing.
fn capacity(n: u64) -> usize {
    usize::try_from(n.min(1024)).unwrap_or(0)
}

const fn check_count(n: u64, cap: u64, what: &'static str, at: u64) -> Result<(), Bad> {
    if n > cap {
        Err(Bad::Cap { what, value: n, at })
    } else {
        Ok(())
    }
}

const fn plausible(n: u64, min_bytes: u64, remaining: u64, what: &'static str, at: u64) -> Result<(), Bad> {
    match n.checked_mul(min_bytes) {
        Some(need) if need <= remaining => Ok(()),
        _ => Err(Bad::Cap { what, value: n, at }),
    }
}

/// Reads a length field and checks it against `cap` and the bytes left.
fn length(cur: &mut Cursor<'_>, v1: bool, cap: u64, what: &'static str) -> Result<u64, Bad> {
    let at = cur.pos();
    let n = cur.count(v1)?;
    check_count(n, cap, what, at)?;
    if n > cur.remaining() {
        return Err(Bad::Read(ReadErr::Truncated { at }));
    }
    Ok(n)
}

/// Reads `n` bytes (at most a cap of 64 KiB) as lossy UTF-8, charged to the facts account.
fn short_string(cur: &mut Cursor<'_>, n: u64, acct: &mut Account<'_>) -> Result<String, Bad> {
    acct.charge(n)?;
    let mut bytes = vec![0u8; usize::try_from(n).unwrap_or(0)];
    cur.read_into(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn read_kv(cur: &mut Cursor<'_>, v1: bool, budget: &Budget, acct: &mut Account<'_>) -> Result<KvEntry, Bad> {
    let offset = cur.pos();
    let key_len = length(cur, v1, KEY_MAX, "key length")?;
    let key = short_string(cur, key_len, acct)?;
    let vtype = cur.u32()?;
    let value = read_value(cur, vtype, v1, budget, acct)?;
    Ok(KvEntry {
        key,
        value_type: vtype,
        value,
        offset,
    })
}

pub(super) fn signed(t: u32, raw: u64) -> i128 {
    match t {
        T_I8 => i128::from(i8::from_ne_bytes([u8::try_from(raw).unwrap_or(0)])),
        T_I16 => i128::from(i16::from_ne_bytes(u16::try_from(raw).unwrap_or(0).to_ne_bytes())),
        T_I32 => i128::from(i32::from_ne_bytes(u32::try_from(raw).unwrap_or(0).to_ne_bytes())),
        T_I64 => i128::from(i64::from_ne_bytes(raw.to_ne_bytes())),
        _ => i128::from(raw),
    }
}

fn read_scalar(cur: &mut Cursor<'_>, t: u32) -> Result<KvValue, Bad> {
    let raw = match scalar_size(t) {
        Some(1) => u64::from(cur.u8()?),
        Some(2) => u64::from(cur.u16()?),
        Some(4) => u64::from(cur.u32()?),
        _ => cur.u64()?,
    };
    Ok(match t {
        T_BOOL => KvValue::Bool(raw != 0),
        T_F32 => KvValue::Float(f64::from(f32::from_bits(u32::try_from(raw).unwrap_or(0))).to_bits()),
        T_F64 => KvValue::Float(raw),
        _ => KvValue::Int(signed(t, raw)),
    })
}

fn read_value(
    cur: &mut Cursor<'_>,
    vtype: u32,
    v1: bool,
    budget: &Budget,
    acct: &mut Account<'_>,
) -> Result<KvValue, Bad> {
    match vtype {
        T_STRING => read_string_value(cur, v1, budget, acct),
        T_ARRAY => {
            let elem_type = cur.u32()?;
            let len = length_unchecked(cur, v1, ARRAY_MAX, "array length")?;
            let offset = cur.pos();
            skip_array(cur, elem_type, len, v1, budget)?;
            Ok(KvValue::Array {
                elem_type,
                len,
                nested: elem_type == T_ARRAY,
                offset,
            })
        }
        t if scalar_size(t).is_some() => read_scalar(cur, t),
        value => Err(Bad::ValueType {
            value,
            at: cur.pos().saturating_sub(4),
        }),
    }
}

/// An element count: checked against its cap only (elements are sized later).
fn length_unchecked(cur: &mut Cursor<'_>, v1: bool, cap: u64, what: &'static str) -> Result<u64, Bad> {
    let at = cur.pos();
    let n = cur.count(v1)?;
    check_count(n, cap, what, at)?;
    Ok(n)
}

fn read_string_value(cur: &mut Cursor<'_>, v1: bool, budget: &Budget, acct: &mut Account<'_>) -> Result<KvValue, Bad> {
    let len = length(cur, v1, STRING_MAX, "string length")?;
    let keep = len.min(PREFIX_MAX);
    acct.charge(keep)?;
    let mut prefix = vec![0u8; usize::try_from(keep).unwrap_or(0)];
    cur.read_into(&mut prefix)?;
    let mut hasher = Sha256::new();
    hasher.update(&prefix);
    let mut left = len.saturating_sub(keep);
    if left > 0 {
        let _reservation = budget.alloc(u64::try_from(HASH_CHUNK).unwrap_or(u64::MAX))?;
        let mut chunk = vec![0u8; HASH_CHUNK];
        while left > 0 {
            budget.check()?;
            let n = usize::try_from(left).map_or(HASH_CHUNK, |l| l.min(HASH_CHUNK));
            let part = chunk.get_mut(..n).unwrap_or_default();
            cur.read_into(part)?;
            hasher.update(&*part);
            left = left.saturating_sub(u64::try_from(n).unwrap_or(u64::MAX));
        }
    }
    Ok(KvValue::Str {
        len,
        prefix: String::from_utf8_lossy(&prefix).into_owned(),
        sha256: hasher.finalize().into(),
    })
}

/// Walks an array's elements without keeping them, nested arrays included,
/// with an explicit stack (no recursion).
fn skip_array(cur: &mut Cursor<'_>, elem_type: u32, len: u64, v1: bool, budget: &Budget) -> Result<(), Bad> {
    let mut stack: Vec<(u32, u64)> = Vec::with_capacity(NEST_MAX);
    stack.push((elem_type, len));
    let mut steps = 0u64;
    while let Some((t, left)) = stack.last_mut() {
        if *left == 0 {
            stack.pop();
            continue;
        }
        steps = steps.wrapping_add(1);
        if steps.is_multiple_of(4096) {
            budget.check()?;
        }
        let at = cur.pos();
        if let Some(size) = scalar_size(*t) {
            let bytes = left.checked_mul(size).ok_or(Bad::Read(ReadErr::Truncated { at }))?;
            cur.skip(bytes)?;
            *left = 0;
            continue;
        }
        *left -= 1;
        match *t {
            T_STRING => {
                let n = length(cur, v1, STRING_MAX, "string length")?;
                cur.skip(n)?;
            }
            T_ARRAY => {
                let inner = cur.u32()?;
                let n = length_unchecked(cur, v1, ARRAY_MAX, "array length")?;
                if stack.len() >= NEST_MAX {
                    return Err(Bad::Cap {
                        what: "array nesting depth",
                        value: u64::try_from(stack.len()).unwrap_or(u64::MAX).saturating_add(1),
                        at,
                    });
                }
                stack.push((inner, n));
            }
            value => return Err(Bad::ValueType { value, at }),
        }
    }
    Ok(())
}

fn read_tensor(cur: &mut Cursor<'_>, v1: bool, acct: &mut Account<'_>) -> Result<RawTensor, Bad> {
    let entry = cur.pos();
    let name_len = length(cur, v1, TENSOR_NAME_MAX, "tensor name length")?;
    let name = short_string(cur, name_len, acct)?;
    let dims_at = cur.pos();
    let n_dims = cur.u32()?;
    check_count(u64::from(n_dims), u64::from(N_DIMS_MAX), "n_dims", dims_at)?;
    acct.charge(u64::from(n_dims).saturating_mul(8))?;
    let mut dims = Vec::with_capacity(usize::try_from(n_dims).unwrap_or(0));
    for _ in 0..n_dims {
        dims.push(cur.count(v1)?);
    }
    let ggml_type = cur.u32()?;
    let rel_offset = cur.u64()?;
    Ok(RawTensor {
        name,
        dims,
        ggml_type,
        rel_offset,
        entry,
    })
}
