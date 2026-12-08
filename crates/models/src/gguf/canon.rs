//! The canonical GGUF metadata stream of `prx-fp/1` (design MF0 4.5.1).
//!
//! The facts keep only a prefix and a digest of long strings and no array
//! contents, so the stream is written from a second walk over the header: each
//! key-value pair in file order, duplicates included, as
//! `V(key) || uint32 gguf_type || value`. Scalars are written big-endian at
//! their GGUF width, strings as `V()`, arrays as
//! `uint32 elem_type || uint64 n || elements`.
//!
//! The header must be the one the facts describe. The walk compares the
//! version and counts; each key-value entry's offset, key (as the facts
//! decoded it), value type and scalar value; each string's length, kept
//! prefix and plain SHA-256 over all its bytes (so a change in the tail of a
//! long string is seen too); each array's element type and length; and each
//! tensor table entry's raw name (valid UTF-8, equal to the facts' name),
//! dimensions, type and offset. Any disagreement means the source changed
//! between the analysis and the fingerprint and ends the fingerprint as
//! `Unsupported`.

use prx_sd_crypto::Hasher;

use super::header::{
    ARRAY_MAX, KEY_MAX, N_DIMS_MAX, NEST_MAX, PREFIX_MAX, STRING_MAX, T_ARRAY, T_BOOL, T_F32, T_F64, T_STRING,
    TENSOR_NAME_MAX, scalar_size, signed,
};
use super::reader::{Cursor, ReadErr, Stop};
use crate::budget::{Budget, Limit};
use crate::facts::{GgufFacts, KvEntry, KvValue, TensorEntry};
use crate::fingerprint::FingerprintError;
use crate::fingerprint::encode::push_v_len;
use crate::source::ModelSource;

/// Bytes copied per step.
const COPY_CHUNK: usize = 64 * 1024;
/// Elements between two budget checks.
const CHECK_EVERY: u64 = 4096;

/// Where the canonical bytes go.
pub type Emit<'a> = dyn FnMut(&[u8]) -> Result<(), FingerprintError> + 'a;

fn differs() -> FingerprintError {
    FingerprintError::Limit(Limit::unsupported(
        "gguf header differs from its facts (source changed)",
    ))
}

impl From<ReadErr> for FingerprintError {
    fn from(e: ReadErr) -> Self {
        match e {
            ReadErr::Truncated { .. } => differs(),
            ReadErr::Stop(Stop::Limit(l)) => Self::Limit(l),
            ReadErr::Stop(Stop::Source(s)) => s.into(),
        }
    }
}

/// The walk over the header.
struct Walk<'c, 'e, 'f> {
    cur: Cursor<'c>,
    v1: bool,
    big_endian: bool,
    buf: Vec<u8>,
    emit: &'e mut Emit<'f>,
    steps: u64,
    budget: &'c Budget,
}

impl Walk<'_, '_, '_> {
    fn tick(&mut self) -> Result<(), FingerprintError> {
        self.steps = self.steps.wrapping_add(1);
        if self.steps.is_multiple_of(CHECK_EVERY) {
            self.budget.check()?;
        }
        Ok(())
    }

    fn length(&mut self, cap: u64) -> Result<u64, FingerprintError> {
        let n = self.cur.count(self.v1)?;
        if n > cap || n > self.cur.remaining() {
            return Err(differs());
        }
        Ok(n)
    }

    /// Emits `V(bytes)` for `n` bytes at the cursor, copied in chunks.
    fn vector(&mut self, n: u64) -> Result<(), FingerprintError> {
        let mut prefix = Vec::with_capacity(4);
        push_v_len(&mut prefix, n)?;
        (self.emit)(&prefix)?;
        self.copy(n, 1)
    }

    /// Copies `n` elements of `size` bytes, each turned big-endian.
    fn copy(&mut self, n: u64, size: u64) -> Result<(), FingerprintError> {
        self.copy_hashed(n, size, None)
    }

    /// [`Self::copy`], also feeding the bytes as read to `sha` (plain SHA-256).
    fn copy_hashed(&mut self, n: u64, size: u64, mut sha: Option<&mut Hasher>) -> Result<(), FingerprintError> {
        let mut left = n.checked_mul(size).ok_or_else(differs)?;
        let step = COPY_CHUNK as u64;
        while left > 0 {
            self.budget.check()?;
            let take = left.min(step);
            let part = self
                .buf
                .get_mut(..usize::try_from(take).map_err(|_| differs())?)
                .ok_or_else(differs)?;
            self.cur.read_into(part)?;
            if let Some(h) = sha.as_deref_mut() {
                h.update(part);
            }
            if !self.big_endian && size > 1 {
                for element in part.chunks_exact_mut(usize::try_from(size).map_err(|_| differs())?) {
                    element.reverse();
                }
            }
            (self.emit)(part)?;
            left -= take;
        }
        Ok(())
    }

    fn u32_be(&mut self) -> Result<u32, FingerprintError> {
        let v = self.cur.u32()?;
        (self.emit)(&v.to_be_bytes())?;
        Ok(v)
    }

    fn count_be(&mut self, cap: u64) -> Result<u64, FingerprintError> {
        let n = self.cur.count(self.v1)?;
        if n > cap {
            return Err(differs());
        }
        (self.emit)(&n.to_be_bytes())?;
        Ok(n)
    }

    /// One value of type `t`, checked against the facts' value; arrays with an
    /// explicit stack, no recursion.
    fn value(&mut self, t: u32, expected: &KvValue) -> Result<(), FingerprintError> {
        if let Some(size) = scalar_size(t) {
            return self.scalar(t, size, expected);
        }
        match (t, expected) {
            (T_STRING, KvValue::Str { len, prefix, sha256 }) => {
                let n = self.length(STRING_MAX)?;
                if n != *len {
                    return Err(differs());
                }
                self.string(n, prefix, sha256)
            }
            (T_ARRAY, KvValue::Array { elem_type, len, .. }) => self.array(*elem_type, *len),
            _ => Err(differs()),
        }
    }

    /// A scalar at its GGUF width, written big-endian, equal to the facts' value.
    fn scalar(&mut self, t: u32, size: u64, expected: &KvValue) -> Result<(), FingerprintError> {
        let raw = match size {
            1 => u64::from(self.cur.u8()?),
            2 => u64::from(self.cur.u16()?),
            4 => u64::from(self.cur.u32()?),
            _ => self.cur.u64()?,
        };
        let bytes = raw.to_be_bytes();
        let skip = 8usize.saturating_sub(usize::try_from(size).map_err(|_| differs())?);
        (self.emit)(bytes.get(skip..).ok_or_else(differs)?)?;
        if scalar_matches(t, raw, expected) {
            Ok(())
        } else {
            Err(differs())
        }
    }

    /// `V(string)` of `n` bytes whose first bytes are the facts' prefix and
    /// whose plain SHA-256 over all `n` bytes, the tail beyond the prefix
    /// included, is the facts' digest.
    fn string(&mut self, n: u64, prefix: &str, sha256: &[u8; 32]) -> Result<(), FingerprintError> {
        let mut head = Vec::with_capacity(4);
        push_v_len(&mut head, n)?;
        (self.emit)(&head)?;
        let keep = n.min(PREFIX_MAX);
        let part = self
            .buf
            .get_mut(..usize::try_from(keep).map_err(|_| differs())?)
            .ok_or_else(differs)?;
        self.cur.read_into(part)?;
        if String::from_utf8_lossy(part) != prefix {
            return Err(differs());
        }
        let mut sha = Hasher::new();
        sha.update(part);
        (self.emit)(part)?;
        self.copy_hashed(n - keep, 1, Some(&mut sha))?;
        if sha.finish().map_err(FingerprintError::Crypto)? != *sha256 {
            return Err(differs());
        }
        Ok(())
    }

    fn array(&mut self, expected_elem: u32, expected_len: u64) -> Result<(), FingerprintError> {
        let elem = self.u32_be()?;
        let n = self.count_be(ARRAY_MAX)?;
        if elem != expected_elem || n != expected_len {
            return Err(differs());
        }
        let mut stack: Vec<(u32, u64)> = Vec::with_capacity(NEST_MAX);
        stack.push((elem, n));
        while let Some((t, left)) = stack.last_mut() {
            if *left == 0 {
                stack.pop();
                continue;
            }
            let t = *t;
            if let Some(size) = scalar_size(t) {
                let count = *left;
                *left = 0;
                self.copy(count, size)?;
                continue;
            }
            *left -= 1;
            self.tick()?;
            match t {
                T_STRING => {
                    let len = self.length(STRING_MAX)?;
                    self.vector(len)?;
                }
                T_ARRAY => {
                    if stack.len() >= NEST_MAX {
                        return Err(differs());
                    }
                    let inner = self.u32_be()?;
                    let inner_n = self.count_be(ARRAY_MAX)?;
                    stack.push((inner, inner_n));
                }
                _ => return Err(differs()),
            }
        }
        Ok(())
    }

    /// One key-value pair: its offset, the key (as the facts decoded it), the
    /// value type and the value must be the facts' entry.
    fn key_value(&mut self, expected: &KvEntry) -> Result<(), FingerprintError> {
        if self.cur.pos() != expected.offset {
            return Err(differs());
        }
        let n = self.length(KEY_MAX)?;
        let mut head = Vec::with_capacity(4);
        push_v_len(&mut head, n)?;
        (self.emit)(&head)?;
        let key = self
            .buf
            .get_mut(..usize::try_from(n).map_err(|_| differs())?)
            .ok_or_else(differs)?;
        self.cur.read_into(key)?;
        if String::from_utf8_lossy(key) != expected.key {
            return Err(differs());
        }
        (self.emit)(key)?;
        let t = self.u32_be()?;
        if t != expected.value_type {
            return Err(differs());
        }
        self.value(t, &expected.value)
    }

    /// One tensor table entry: the raw name must be valid UTF-8 and equal to
    /// the facts' name, and the dimensions, type and offset must be the facts'.
    fn tensor_entry(&mut self, expected: &TensorEntry, data_offset: u64) -> Result<(), FingerprintError> {
        let n = self.length(TENSOR_NAME_MAX)?;
        let name = self
            .buf
            .get_mut(..usize::try_from(n).map_err(|_| differs())?)
            .ok_or_else(differs)?;
        self.cur.read_into(name)?;
        if std::str::from_utf8(name) != Ok(expected.name.as_str()) {
            return Err(FingerprintError::Limit(Limit::unsupported(
                "tensor name is not valid UTF-8 or differs from its facts",
            )));
        }
        let n_dims = self.cur.u32()?;
        if n_dims > N_DIMS_MAX || u64::from(n_dims) != expected.dims.len() as u64 {
            return Err(differs());
        }
        for want in &expected.dims {
            if self.cur.count(self.v1)? != *want {
                return Err(differs());
            }
        }
        let ggml_type = self.cur.u32()?;
        let rel = self.cur.u64()?;
        if ggml_type != expected.ggml_type || data_offset.checked_add(rel).unwrap_or(u64::MAX) != expected.offset {
            return Err(differs());
        }
        Ok(())
    }
}

/// Whether a scalar read as `raw` with type `t` is the facts' value.
fn scalar_matches(t: u32, raw: u64, expected: &KvValue) -> bool {
    match expected {
        KvValue::Bool(b) => t == T_BOOL && *b == (raw != 0),
        KvValue::Float(bits) => match t {
            T_F32 => u32::try_from(raw).is_ok_and(|r| f64::from(f32::from_bits(r)).to_bits() == *bits),
            T_F64 => raw == *bits,
            _ => false,
        },
        KvValue::Int(v) => !matches!(t, T_BOOL | T_F32 | T_F64) && signed(t, raw) == *v,
        _ => false,
    }
}

/// Emits the key-value entries of the metadata stream (the stream head is the
/// caller's) and checks every entry and every tensor table entry against the
/// facts.
pub fn metadata_stream(
    src: &dyn ModelSource,
    budget: &Budget,
    facts: &GgufFacts,
    emit: &mut Emit<'_>,
) -> Result<(), FingerprintError> {
    let mut cur = Cursor::new(src, budget)?;
    cur.seek(4);
    cur.set_big_endian(facts.byte_swapped);
    let version = cur.u32()?;
    let v1 = version == 1;
    let n_tensors = cur.count(v1)?;
    let n_kv = cur.count(v1)?;
    if version != facts.version
        || n_tensors != facts.n_tensors
        || n_kv != facts.n_kv
        || facts.kv.len() as u64 != n_kv
        || facts.tensors.len() as u64 != n_tensors
    {
        return Err(differs());
    }
    let _reservation = budget.alloc(COPY_CHUNK as u64)?;
    let mut walk = Walk {
        cur,
        v1,
        big_endian: facts.byte_swapped,
        buf: vec![0u8; COPY_CHUNK],
        emit,
        steps: 0,
        budget,
    };
    for entry in &facts.kv {
        walk.tick()?;
        walk.key_value(entry)?;
    }
    for t in &facts.tensors {
        walk.tick()?;
        walk.tensor_entry(t, facts.data_offset)?;
    }
    Ok(())
}
