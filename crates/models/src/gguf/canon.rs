//! The canonical GGUF metadata stream of `prx-fp/1` (design MF0 4.5.1).
//!
//! The facts keep only a prefix and a digest of long strings and no array
//! contents, so the stream is written from a second walk over the header: each
//! key-value pair in file order, duplicates included, as
//! `V(key) || uint32 gguf_type || value`. Scalars are written big-endian at
//! their GGUF width, strings as `V()`, arrays as
//! `uint32 elem_type || uint64 n || elements`. The walk also
//! checks the raw bytes of every tensor name, which the facts hold as lossy UTF-8.
//!
//! The header must be the one the facts describe; any disagreement (another
//! version, count or value type) ends the fingerprint as unsupported.

use super::header::{
    ARRAY_MAX, KEY_MAX, N_DIMS_MAX, NEST_MAX, STRING_MAX, T_ARRAY, T_STRING, TENSOR_NAME_MAX, scalar_size,
};
use super::reader::{Cursor, ReadErr, Stop};
use crate::budget::{Budget, Limit};
use crate::facts::GgufFacts;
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
    FingerprintError::Limit(Limit::unsupported("gguf header differs from its facts"))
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

    /// One value of type `t`; arrays with an explicit stack, no recursion.
    fn value(&mut self, t: u32) -> Result<(), FingerprintError> {
        if let Some(size) = scalar_size(t) {
            return self.copy(1, size);
        }
        match t {
            T_STRING => {
                let n = self.length(STRING_MAX)?;
                self.vector(n)
            }
            T_ARRAY => self.array(),
            _ => Err(differs()),
        }
    }

    fn array(&mut self) -> Result<(), FingerprintError> {
        let elem = self.u32_be()?;
        let n = self.count_be(ARRAY_MAX)?;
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

    fn key_value(&mut self) -> Result<(), FingerprintError> {
        let n = self.length(KEY_MAX)?;
        self.vector(n)?;
        let t = self.u32_be()?;
        self.value(t)
    }

    /// Checks that the raw name of one tensor table entry is valid UTF-8 and
    /// equal to `expected`; the rest of the entry is skipped.
    fn tensor_name(&mut self, expected: &str) -> Result<(), FingerprintError> {
        let n = self.length(TENSOR_NAME_MAX)?;
        let mut name = vec![0u8; usize::try_from(n).map_err(|_| differs())?];
        self.cur.read_into(&mut name)?;
        let n_dims = self.cur.u32()?;
        if n_dims > N_DIMS_MAX {
            return Err(differs());
        }
        for _ in 0..n_dims {
            self.cur.count(self.v1)?;
        }
        self.cur.u32()?;
        self.cur.u64()?;
        if std::str::from_utf8(&name) != Ok(expected) {
            return Err(FingerprintError::Limit(Limit::unsupported(
                "tensor name is not valid UTF-8",
            )));
        }
        Ok(())
    }
}

/// Emits the key-value entries of the metadata stream (the stream head is the
/// caller's) and checks that every raw tensor name is the UTF-8 name of the facts.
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
    for _ in 0..n_kv {
        walk.tick()?;
        walk.key_value()?;
    }
    for t in &facts.tensors {
        walk.tick()?;
        walk.tensor_name(&t.name)?;
    }
    Ok(())
}
