//! Range planning for partial clean model files (design 16.2).
//!
//! A file above the whole-file limit gets its first `head` and last `tail` bytes, plus the format's whole
//! non-tensor part where the header locates it: the GGUF header, metadata and tensor-info table up to the data
//! offset; the safetensors 8-byte length plus JSON header; for a `PyTorch` ZIP, the central directory, every
//! local header and every non-tensor member, located by the header walker without inflating anything.
//!
//! The planner works on the pieces fetched so far and either returns the final ranges or the ranges it still
//! needs to read; the caller fetches those and asks again.

use serde::{Deserialize, Serialize};

use crate::walker::{self, rd16, rd32, rd64};

/// The formats with a known non-tensor layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PartialFormat {
    Gguf,
    Safetensors,
    PytorchZip,
}

/// Size limits of 16.2.
#[derive(Debug, Clone, Copy)]
pub struct PartialConfig {
    pub head: u64,
    pub tail: u64,
    /// Files up to this size are fetched whole.
    pub whole_max: u64,
    /// Files chosen for a bucket's "full" quota are fetched whole up to this size.
    pub full_max: u64,
    /// The largest non-tensor header the planner follows.
    pub header_cap: u64,
}

impl Default for PartialConfig {
    fn default() -> Self {
        Self {
            head: 64 << 20,
            tail: 16 << 20,
            whole_max: 512 << 20,
            full_max: 2 << 30,
            header_cap: 256 << 20,
        }
    }
}

/// Fetched pieces of one file: sorted, non-overlapping, adjacent pieces merged.
#[derive(Debug, Clone, Default)]
pub struct Pieces {
    pub size: u64,
    pieces: Vec<(u64, Vec<u8>)>,
}

impl Pieces {
    pub const fn new(size: u64) -> Self {
        Self {
            size,
            pieces: Vec::new(),
        }
    }

    /// Adds a fetched piece and merges it with its neighbours.
    pub fn add(&mut self, off: u64, bytes: Vec<u8>) {
        self.pieces.push((off, bytes));
        self.pieces.sort_by_key(|p| p.0);
        let mut merged: Vec<(u64, Vec<u8>)> = Vec::with_capacity(self.pieces.len());
        for (off, bytes) in self.pieces.drain(..) {
            if let Some((loff, lbytes)) = merged.last_mut() {
                let lend = *loff + lbytes.len() as u64;
                if off <= lend {
                    let skip = usize::try_from(lend - off).unwrap_or(usize::MAX);
                    if let Some(rest) = bytes.get(skip..) {
                        lbytes.extend_from_slice(rest);
                    }
                    continue;
                }
            }
            merged.push((off, bytes));
        }
        self.pieces = merged;
    }

    /// The bytes `[off, off + len)` when one piece holds them all.
    pub fn get(&self, off: u64, len: u64) -> Option<&[u8]> {
        self.pieces.iter().find_map(|(p, b)| {
            let end = off.checked_add(len)?;
            if off >= *p && end <= *p + b.len() as u64 {
                let s = usize::try_from(off - p).ok()?;
                b.get(s..s + usize::try_from(len).ok()?)
            } else {
                None
            }
        })
    }

    /// The parts of `[off, off + len)` not yet held.
    pub fn missing(&self, off: u64, len: u64) -> Vec<(u64, u64)> {
        let end = off.saturating_add(len).min(self.size);
        let mut out = Vec::new();
        let mut cur = off;
        for (p, b) in &self.pieces {
            let pend = *p + b.len() as u64;
            if pend <= cur || *p >= end {
                continue;
            }
            if *p > cur {
                out.push((cur, *p - cur));
            }
            cur = cur.max(pend);
        }
        if cur < end {
            out.push((cur, end - cur));
        }
        out
    }

    /// The longest prefix held from offset 0.
    pub fn prefix(&self) -> &[u8] {
        self.pieces.first().filter(|p| p.0 == 0).map_or(&[], |p| p.1.as_slice())
    }
}

/// A planning step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    /// Read these ranges, then plan again.
    Need(Vec<(u64, u64)>),
    /// The final merged ranges.
    Done(Vec<(u64, u64)>),
}

/// The file's structure is not the pinned format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("format")]
pub struct FormatError;

/// Sorts and merges overlapping or adjacent ranges.
pub fn merge(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.retain(|r| r.1 > 0);
    ranges.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (off, len) in ranges {
        match out.last_mut() {
            Some(last) if off <= last.0 + last.1 => last.1 = last.1.max(off + len - last.0),
            _ => out.push((off, len)),
        }
    }
    out
}

enum Gguf {
    Truncated,
    Bad,
}

struct Cursor<'a> {
    b: &'a [u8],
    pos: usize,
}

impl Cursor<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], Gguf> {
        let end = self.pos.checked_add(n).ok_or(Gguf::Bad)?;
        let s = self.b.get(self.pos..end).ok_or(Gguf::Truncated)?;
        self.pos = end;
        Ok(s)
    }
    fn u32(&mut self) -> Result<u32, Gguf> {
        let s = self.take(4)?;
        rd32(s, 0).ok_or(Gguf::Bad)
    }
    fn u64(&mut self) -> Result<u64, Gguf> {
        let s = self.take(8)?;
        rd64(s, 0).ok_or(Gguf::Bad)
    }
    fn string(&mut self) -> Result<&[u8], Gguf> {
        let n = self.u64()?;
        if n > 1 << 24 {
            return Err(Gguf::Bad);
        }
        self.take(usize::try_from(n).map_err(|_| Gguf::Bad)?)
    }
    fn skip_value(&mut self, ty: u32, depth: u8) -> Result<(), Gguf> {
        match ty {
            0 | 1 | 7 => self.take(1).map(|_| ()),
            2 | 3 => self.take(2).map(|_| ()),
            4..=6 => self.take(4).map(|_| ()),
            10..=12 => self.take(8).map(|_| ()),
            8 => self.string().map(|_| ()),
            9 if depth < 2 => {
                let ety = self.u32()?;
                let count = self.u64()?;
                if count > 1 << 26 {
                    return Err(Gguf::Bad);
                }
                for _ in 0..count {
                    self.skip_value(ety, depth + 1)?;
                }
                Ok(())
            }
            _ => Err(Gguf::Bad),
        }
    }
}

/// The GGUF data offset: header, metadata and tensor-info table, aligned.
fn gguf_data_offset(b: &[u8]) -> Result<u64, Gguf> {
    let mut c = Cursor { b, pos: 0 };
    if c.take(4)? != b"GGUF" {
        return Err(Gguf::Bad);
    }
    if !matches!(c.u32()?, 2 | 3) {
        return Err(Gguf::Bad);
    }
    let tensors = c.u64()?;
    let kvs = c.u64()?;
    if tensors > 1 << 20 || kvs > 1 << 20 {
        return Err(Gguf::Bad);
    }
    let mut alignment = 32u64;
    for _ in 0..kvs {
        let is_align = c.string()? == b"general.alignment";
        let ty = c.u32()?;
        if is_align && ty == 4 {
            alignment = u64::from(c.u32()?);
        } else {
            c.skip_value(ty, 0)?;
        }
    }
    if alignment == 0 || !alignment.is_power_of_two() {
        return Err(Gguf::Bad);
    }
    for _ in 0..tensors {
        c.string()?;
        let dims = c.u32()?;
        if dims > 8 {
            return Err(Gguf::Bad);
        }
        c.take(8 * dims as usize + 4 + 8)?;
    }
    let pos = c.pos as u64;
    Ok(pos.div_ceil(alignment) * alignment)
}

fn is_tensor_member(name: &[u8]) -> bool {
    let Ok(name) = std::str::from_utf8(name) else {
        return false;
    };
    let mut parts = name.rsplit('/');
    let (Some(last), Some(dir)) = (parts.next(), parts.next()) else {
        return false;
    };
    dir == "data" && !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit())
}

/// One planning step for `format` over the pieces fetched so far.
pub fn plan(format: PartialFormat, p: &Pieces, cfg: &PartialConfig) -> Result<Plan, FormatError> {
    let size = p.size;
    let head = (0, cfg.head.min(size));
    let tail = (size.saturating_sub(cfg.tail), cfg.tail.min(size));
    let mut need: Vec<(u64, u64)> = [head, tail].iter().flat_map(|r| p.missing(r.0, r.1)).collect();
    if !need.is_empty() {
        return Ok(Plan::Need(merge(need)));
    }
    let mut ranges = vec![head, tail];
    match format {
        PartialFormat::Safetensors => {
            let n = p.get(0, 8).and_then(|b| rd64(b, 0)).ok_or(FormatError)?;
            if n > cfg.header_cap || 8 + n > size {
                return Err(FormatError);
            }
            ranges.push((0, 8 + n));
        }
        PartialFormat::Gguf => match gguf_data_offset(p.prefix()) {
            Ok(off) if off <= size => ranges.push((0, off)),
            Ok(_) | Err(Gguf::Bad) => return Err(FormatError),
            Err(Gguf::Truncated) => {
                let have = p.prefix().len() as u64;
                if have >= cfg.header_cap.min(size) {
                    return Err(FormatError);
                }
                return Ok(Plan::Need(vec![(
                    have,
                    have.min(cfg.header_cap - have).min(size - have).max(1),
                )]));
            }
        },
        PartialFormat::PytorchZip => {
            let tail_bytes = p.get(tail.0, tail.1).ok_or(FormatError)?;
            let end = walker::find_end_record(tail_bytes).map_err(|_| FormatError)?;
            if end.cd_size > cfg.header_cap || end.cd_offset + end.cd_size != tail.0 + end.at as u64 {
                return Err(FormatError);
            }
            ranges.push((end.cd_offset, size - end.cd_offset));
            let Some(cd) = p.get(end.cd_offset, end.cd_size) else {
                return Ok(Plan::Need(p.missing(end.cd_offset, end.cd_size)));
            };
            let entries = walker::parse_central(cd, end.entries).map_err(|_| FormatError)?;
            for e in &entries {
                // The local extra field may be longer than the central one (alignment padding).
                let guess = 30 + e.name.len() as u64 + e.extra_len as u64 + 128;
                let Some(local) = p.get(e.local_offset, 30).and_then(|h| {
                    let n = u64::from(rd16(h, 26)?);
                    let x = u64::from(rd16(h, 28)?);
                    p.get(e.local_offset, 30 + n + x)
                }) else {
                    need.extend(p.missing(e.local_offset, guess.min(end.cd_offset - e.local_offset)));
                    continue;
                };
                let lh = walker::parse_local(local).map_err(|_| FormatError)?;
                if !walker::agrees(e, &lh) {
                    return Err(FormatError);
                }
                let len = if is_tensor_member(&e.name) {
                    lh.header_len
                } else {
                    lh.header_len + e.csize
                };
                ranges.push((e.local_offset, len));
            }
            if !need.is_empty() {
                return Ok(Plan::Need(merge(need)));
            }
        }
    }
    let ranges = merge(ranges);
    let missing: Vec<(u64, u64)> = ranges.iter().flat_map(|r| p.missing(r.0, r.1)).collect();
    if missing.is_empty() {
        Ok(Plan::Done(ranges))
    } else {
        Ok(Plan::Need(merge(missing)))
    }
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation, clippy::format_collect)]
pub(crate) mod tests {
    use super::*;

    /// A GGUF v3 file of `size` bytes with one string KV and one tensor, padded to its data offset.
    pub fn gguf(size: usize, kv_len: usize) -> (Vec<u8>, u64) {
        let mut b = b"GGUF".to_vec();
        b.extend_from_slice(&3u32.to_le_bytes());
        b.extend_from_slice(&1u64.to_le_bytes());
        b.extend_from_slice(&1u64.to_le_bytes());
        let key = b"tokenizer.chat_template";
        b.extend_from_slice(&(key.len() as u64).to_le_bytes());
        b.extend_from_slice(key);
        b.extend_from_slice(&8u32.to_le_bytes());
        b.extend_from_slice(&(kv_len as u64).to_le_bytes());
        b.extend(std::iter::repeat_n(b'x', kv_len));
        let name = b"blk.0.weight";
        b.extend_from_slice(&(name.len() as u64).to_le_bytes());
        b.extend_from_slice(name);
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&16u64.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u64.to_le_bytes());
        let off = (b.len() as u64).div_ceil(32) * 32;
        b.resize(size, 0x5a);
        (b, off)
    }

    /// A safetensors file of `size` bytes with a JSON header of `header_len` bytes.
    pub fn safetensors(size: usize, header_len: usize) -> Vec<u8> {
        let mut b = (header_len as u64).to_le_bytes().to_vec();
        b.push(b'{');
        b.extend(std::iter::repeat_n(b' ', header_len - 2));
        b.push(b'}');
        b.resize(size, 0x11);
        b
    }

    fn drive(format: PartialFormat, file: &[u8], cfg: &PartialConfig) -> Vec<(u64, u64)> {
        let mut p = Pieces::new(file.len() as u64);
        for _ in 0..10 {
            match plan(format, &p, cfg).unwrap() {
                Plan::Done(r) => return r,
                Plan::Need(n) => {
                    for (o, l) in n {
                        p.add(o, file.get(o as usize..(o + l) as usize).unwrap().to_vec());
                    }
                }
            }
        }
        panic!("planner did not converge");
    }

    fn small() -> PartialConfig {
        PartialConfig {
            head: 1024,
            tail: 512,
            whole_max: 4096,
            full_max: 8192,
            header_cap: 1 << 20,
        }
    }

    #[test]
    fn plans_cover_head_tail_and_non_tensor_part() {
        let st = safetensors(16 * 1024, 3000);
        assert_eq!(
            drive(PartialFormat::Safetensors, &st, &small()),
            vec![(0, 3008), (16 * 1024 - 512, 512)]
        );
        let (g, off) = gguf(20_000, 5000);
        assert!(off > 1024);
        assert_eq!(
            drive(PartialFormat::Gguf, &g, &small()),
            vec![(0, off), (20_000 - 512, 512)]
        );
        assert!(
            plan(
                PartialFormat::Gguf,
                &{
                    let mut p = Pieces::new(st.len() as u64);
                    p.add(0, st.get(..1024).unwrap().to_vec());
                    p.add(st.len() as u64 - 512, st.get(st.len() - 512..).unwrap().to_vec());
                    p
                },
                &small()
            )
            .is_err()
        );
        assert!(is_tensor_member(b"archive/data/12"));
        // PyTorch ZIP: the directory, every local header, and the non-tensor members in full.
        let z = {
            use std::io::Write;
            let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
            let o = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            w.start_file("archive/data.pkl", o).unwrap();
            w.write_all(&[0x80; 300]).unwrap();
            w.start_file("archive/data/0", o).unwrap();
            w.write_all(&[0x33; 12_000]).unwrap();
            w.start_file("archive/version", o).unwrap();
            w.write_all(b"3\n").unwrap();
            w.finish().unwrap().into_inner()
        };
        let ranges = drive(PartialFormat::PytorchZip, &z, &small());
        let tensor_at = z.windows(14).position(|w| w == b"archive/data/0").unwrap() as u64 - 30;
        // The tensor's data (12 000 bytes after its header) is not covered beyond the head and tail.
        let covered = |off: u64| ranges.iter().any(|(o, l)| off >= *o && off < o + l);
        assert!(covered(tensor_at));
        assert!(!covered(tensor_at + 30 + 14 + 6000));
        assert!(covered(z.len() as u64 - 1));
        let version_at = z.windows(15).position(|w| w == b"archive/version").unwrap() as u64;
        assert!(covered(version_at + 15));
        assert!(!is_tensor_member(b"archive/data.pkl"));
        assert_eq!(merge(vec![(10, 5), (0, 10), (30, 1)]), vec![(0, 15), (30, 1)]);
    }
}
