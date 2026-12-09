//! `PyTorch`-compatible zip walker (P011 5.2 table, design MF0 6.2 `ModelZip`).
//!
//! The walker mirrors `PyTorchStreamReader` (miniz): it takes the last end
//! record in the tail, follows a ZIP64 record when the classic fields are
//! escapes, reads the central directory at its absolute offset (the shifted
//! reading when only that one exists), and reads member data at the local
//! header it points to using the central sizes. It is tolerant of CRC and
//! flag bits and reads on where `zipfile` stops; every divergence from the
//! central directory is recorded for the PM-CTR rules. The directory is walked
//! by signature with the shared walker and held to its record's count and size
//! (design 6.2.1, MF1-A): a disagreement is reported, never trusted.

use super::read::{DataRef, Method, SourceRange, read_bytes, source_limit};
use crate::budget::{Budget, Limit, Reservation};
use crate::detect::zip_tail::{
    CANDIDATE_CAP, CANDIDATE_RESERVE_BYTES, EndRecord, HEADER_CAP, LOCAL_LEN, RangeReader, RecordKind, ScanStop,
    TAIL_LEN, WalkStop, counts_agree, end_records, readings, rebase, walk_by_signature,
};
use crate::facts::MemberRole;
use crate::source::ModelSource;

const CENTRAL_LEN: usize = 46;
const LOCAL_SIG: [u8; 4] = *b"PK\x03\x04";
/// Accounted bytes per member besides its name.
const MEMBER_SLOT: u64 = 256;
/// Members between two deadline checks while local headers are read.
const CHECK_EVERY: usize = 1024;

/// General-purpose flag bits.
pub const FLAG_ENCRYPTED: u16 = 0x0001;
pub const FLAG_DATA_DESCRIPTOR: u16 = 0x0008;
const FLAG_PATCHED: u16 = 0x0020;
const FLAG_STRONG_ENCRYPTION: u16 = 0x0040;
const FLAG_UTF8: u16 = 0x0800;
const FLAG_MASKED_HEADER: u16 = 0x2000;
/// Bits on which Python's `zipfile` refuses a member that miniz reads (CVE-2025-1945).
const FLAGS_PYTHON_REFUSES: u16 = FLAG_ENCRYPTED | FLAG_PATCHED | FLAG_STRONG_ENCRYPTION | FLAG_MASKED_HEADER;

fn le16(b: &[u8], at: usize) -> u16 {
    b.get(at..at.saturating_add(2))
        .and_then(|s| <[u8; 2]>::try_from(s).ok())
        .map_or(0, u16::from_le_bytes)
}

fn le32(b: &[u8], at: usize) -> u32 {
    b.get(at..at.saturating_add(4))
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .map_or(0, u32::from_le_bytes)
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at.checked_add(8)?)
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .map(u64::from_le_bytes)
}

fn len64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// ZIP64 extended information (extra id 1): the values of the fields that are
/// `0xFFFFFFFF` in the fixed part, in the order of the format.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Zip64 {
    uncompressed: Option<u64>,
    compressed: Option<u64>,
    offset: Option<u64>,
}

fn zip64_values(extra: &[u8], uncompressed: bool, compressed: bool, offset: bool) -> Zip64 {
    let mut rest = extra;
    while rest.len() >= 4 {
        let id = le16(rest, 0);
        let size = usize::from(le16(rest, 2));
        let Some(body) = rest.get(4..4usize.saturating_add(size)) else {
            break;
        };
        if id == 1 {
            let mut at = 0usize;
            let mut take = |present: bool| {
                if !present {
                    return None;
                }
                let v = le64(body, at);
                at = at.saturating_add(8);
                v
            };
            return Zip64 {
                uncompressed: take(uncompressed),
                compressed: take(compressed),
                offset: take(offset),
            };
        }
        rest = rest.get(4usize.saturating_add(size)..).unwrap_or_default();
    }
    Zip64::default()
}

/// A central directory header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Central {
    pub pos: u64,
    pub name: Vec<u8>,
    pub made_by: u16,
    pub flags: u16,
    pub method: u16,
    pub crc: u32,
    pub compressed: u64,
    pub uncompressed: u64,
    pub local_raw: u64,
    pub external_attr: u32,
}

/// A local header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Local {
    pub offset: u64,
    pub name: Vec<u8>,
    pub flags: u16,
    pub method: u16,
    pub crc: u32,
    pub compressed: u64,
    pub uncompressed: u64,
    /// First data byte.
    pub header_end: u64,
}

/// One member: its central header and the local header it points to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub central: Central,
    pub local: Option<Local>,
}

impl Member {
    /// Where the data lies, by the central sizes (as miniz reads it).
    pub fn data(&self) -> Option<DataRef> {
        self.local.as_ref().map(|l| DataRef {
            offset: l.header_end,
            compressed: self.central.compressed,
            method: Method::from_zip(self.central.method),
        })
    }

    /// `[start, end)` of the data.
    pub fn data_range(&self) -> Option<(u64, u64)> {
        self.data().map(|d| (d.offset, d.offset.saturating_add(d.compressed)))
    }

    /// The local header differs from the central one in name, method or sizes
    /// (sizes only when no data descriptor follows), or there is none (PM-CTR-001).
    pub fn mismatch(&self) -> bool {
        let Some(l) = &self.local else {
            return true;
        };
        let c = &self.central;
        let sizes_differ =
            l.flags & FLAG_DATA_DESCRIPTOR == 0 && (l.compressed != c.compressed || l.uncompressed != c.uncompressed);
        l.name != c.name || l.method != c.method || sizes_differ
    }

    /// Flag bits on which Python's reader fails while miniz reads on (PM-CTR-002).
    pub fn flag_differential(&self) -> bool {
        let local = self.local.as_ref().map_or(0, |l| l.flags);
        let both = self.central.flags | local;
        both & FLAGS_PYTHON_REFUSES != 0
            || (self.local.is_some() && (self.central.flags ^ local) & (FLAG_ENCRYPTED | FLAG_UTF8) != 0)
    }

    /// Either header sets a bit the view cannot trust for an excluded member:
    /// data descriptor or any encryption (audit F-MF1).
    pub fn untrusted_bits(&self) -> bool {
        let local = self.local.as_ref().map_or(0, |l| l.flags);
        (self.central.flags | local) & (FLAG_DATA_DESCRIPTOR | FLAG_ENCRYPTED | FLAG_STRONG_ENCRYPTION) != 0
    }

    /// Unix symlink entry.
    pub const fn is_symlink(&self) -> bool {
        self.central.made_by >> 8 == 3 && (self.central.external_attr >> 16) & 0o170_000 == 0o120_000
    }
}

/// An opened zip.
#[derive(Debug)]
pub struct ZipArchive<'b> {
    pub record: EndRecord,
    /// Other records of the same end (the classic record of a ZIP64 archive).
    pub companions: Vec<EndRecord>,
    pub cd_start: u64,
    pub cd_end: u64,
    /// The headers walked agree with the record's count and size (MF1-A).
    pub consistent: bool,
    pub members: Vec<Member>,
    _mem: Vec<Reservation<'b>>,
}

/// Outcome of [`open`].
#[derive(Debug)]
pub enum ZipOpen<'b> {
    NotZip,
    Zip(ZipArchive<'b>),
    /// An end record exists but no directory can be read from it.
    Malformed(&'static str),
}

fn is_escape(rec: &EndRecord) -> bool {
    rec.entries == u64::from(u16::MAX) || rec.cd_size == u64::from(u32::MAX) || rec.cd_offset == u64::from(u32::MAX)
}

/// The record miniz uses: the last classic record, or the ZIP64 record before
/// it when its fields are escapes.
fn choose(recs: &[EndRecord]) -> Option<(EndRecord, Vec<EndRecord>)> {
    let classic = recs
        .iter()
        .filter(|r| r.kind == RecordKind::Classic)
        .max_by_key(|r| r.pos);
    let zip64_before = |limit: u64| {
        recs.iter()
            .filter(|r| r.kind == RecordKind::Zip64 && r.pos < limit)
            .max_by_key(|r| r.pos)
            .copied()
    };
    match classic {
        Some(c) if is_escape(c) => Some(zip64_before(c.pos).map_or_else(|| (*c, Vec::new()), |z| (z, vec![*c]))),
        Some(c) => Some((*c, Vec::new())),
        None => zip64_before(u64::MAX).map(|z| (z, Vec::new())),
    }
}

fn read_central(
    r: &mut SourceRange<'_>,
    pos: u64,
    name: Vec<u8>,
    compressed: u64,
    local_raw: u64,
) -> Result<Central, WalkStop> {
    let mut h = [0u8; CENTRAL_LEN];
    if !r.fill(pos, &mut h)? {
        return Err(WalkStop::Unavailable);
    }
    let uncompressed32 = le32(&h, 24);
    let mut uncompressed = u64::from(uncompressed32);
    if uncompressed32 == u32::MAX {
        let extra_len = usize::from(le16(&h, 30));
        let extra_at = pos.saturating_add(len64(CENTRAL_LEN)).saturating_add(len64(name.len()));
        let mut extra = vec![0u8; extra_len];
        if !r.fill(extra_at, &mut extra)? {
            return Err(WalkStop::Unavailable);
        }
        if let Some(u) = zip64_values(&extra, true, false, false).uncompressed {
            uncompressed = u;
        }
    }
    Ok(Central {
        pos,
        name,
        made_by: le16(&h, 4),
        flags: le16(&h, 8),
        method: le16(&h, 10),
        crc: le32(&h, 16),
        compressed,
        uncompressed,
        local_raw,
        external_attr: le32(&h, 38),
    })
}

fn read_local(src: &dyn ModelSource, b: &Budget, offset: u64) -> Result<Option<Local>, Limit> {
    if offset.checked_add(len64(LOCAL_LEN)).is_none_or(|end| end > src.len()) {
        return Ok(None);
    }
    let mut h = [0u8; LOCAL_LEN];
    src.read_exact_at(offset, &mut h).map_err(source_limit)?;
    if h.first_chunk::<4>() != Some(&LOCAL_SIG) {
        return Ok(None);
    }
    let name_len = u64::from(le16(&h, 26));
    let extra_len = u64::from(le16(&h, 28));
    let var_at = offset.saturating_add(len64(LOCAL_LEN));
    let var_len = name_len.saturating_add(extra_len);
    if var_at.checked_add(var_len).is_none_or(|end| end > src.len()) {
        return Ok(None);
    }
    let var = read_bytes(src, b, var_at, var_len, 2 * 65_536)?;
    let (name, extra) = var.split_at(usize::try_from(name_len).unwrap_or(0).min(var.len()));
    let (comp32, full32) = (le32(&h, 18), le32(&h, 22));
    let z = zip64_values(extra, full32 == u32::MAX, comp32 == u32::MAX, false);
    Ok(Some(Local {
        offset,
        name: name.to_vec(),
        flags: le16(&h, 6),
        method: le16(&h, 8),
        crc: le32(&h, 14),
        compressed: z.compressed.unwrap_or_else(|| u64::from(comp32)),
        uncompressed: z.uncompressed.unwrap_or_else(|| u64::from(full32)),
        header_end: var_at.saturating_add(var_len),
    }))
}

/// Locates the end record, walks the directory and reads every local header.
pub fn open<'b>(src: &dyn ModelSource, b: &'b Budget) -> Result<ZipOpen<'b>, Limit> {
    let size = src.len();
    let tail_len = size.min(TAIL_LEN);
    let tail_start = size.saturating_sub(tail_len);
    let tail = read_bytes(src, b, tail_start, tail_len, TAIL_LEN)?;
    let mut r = SourceRange { src };
    let reserve = b.alloc(len64(CANDIDATE_CAP).saturating_mul(CANDIDATE_RESERVE_BYTES))?;
    let recs = match end_records(&mut r, &tail, tail_start, Some(b)) {
        Ok(recs) => recs,
        Err(ScanStop::CandidateCap) => return Ok(ZipOpen::Malformed("more end-record candidates than the cap")),
        Err(ScanStop::Source(e)) => return Err(source_limit(e)),
    };
    drop(reserve);
    drop(tail);
    let Some((record, companions)) = choose(&recs) else {
        return Ok(ZipOpen::NotZip);
    };
    let rs = readings(&mut r, &record).map_err(source_limit)?;
    let Some(reading) = rs.iter().find(|x| x.base == 0).or_else(|| rs.first()).copied() else {
        return Ok(ZipOpen::Malformed("no central directory at the end record's offsets"));
    };
    let mut mem = Vec::new();
    let mut centrals = Vec::new();
    let mut left = HEADER_CAP;
    let walked = walk_by_signature(&mut r, reading.start, &mut left, Some(b), true, |r, h| {
        let cost = MEMBER_SLOT.saturating_add(len64(h.name.len()).saturating_mul(2));
        mem.push(b.alloc(cost).map_err(|l| WalkStop::Source(l.into()))?);
        centrals.push(read_central(r, h.pos, h.name.clone(), h.compressed, h.local_raw)?);
        Ok(())
    });
    let end = match walked {
        Ok(end) => end,
        Err(WalkStop::Cap) => return Ok(ZipOpen::Malformed("central directory over its cap")),
        Err(WalkStop::Malformed | WalkStop::Unavailable | WalkStop::Halt) => {
            return Ok(ZipOpen::Malformed("central header runs past the end of the file"));
        }
        Err(WalkStop::Source(e)) => return Err(source_limit(e)),
    };
    let consistent = counts_agree(&record, reading.start, &end);
    let mut members = Vec::with_capacity(centrals.len());
    for (index, central) in centrals.into_iter().enumerate() {
        if index.is_multiple_of(CHECK_EVERY) {
            b.check()?;
        }
        let local = rebase(central.local_raw, reading.base)
            .map(|off| read_local(src, b, off))
            .transpose()?
            .flatten();
        members.push(Member { central, local });
    }
    Ok(ZipOpen::Zip(ZipArchive {
        record,
        companions,
        cd_start: reading.start,
        cd_end: end.end,
        consistent,
        members,
        _mem: mem,
    }))
}

/// The first path component and the rest, split at the first `/`.
pub fn split_top(name: &[u8]) -> (&[u8], Option<&[u8]>) {
    name.iter().position(|&c| c == b'/').map_or((name, None), |at| {
        (name.get(..at).unwrap_or_default(), name.get(at.saturating_add(1)..))
    })
}

fn ends_with_ci(name: &[u8], suffix: &[u8]) -> bool {
    name.len() >= suffix.len()
        && name
            .get(name.len().saturating_sub(suffix.len())..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(suffix))
}

/// Whether a name ends in a pickle suffix.
pub fn pickle_name(name: &[u8]) -> bool {
    [b".pkl".as_slice(), b".pickle", b".debug_pkl"]
        .iter()
        .any(|s| ends_with_ci(name, s))
}

/// The role of a member by its name.
pub fn role(name: &[u8]) -> MemberRole {
    let (_, rest) = split_top(name);
    match rest {
        Some(b"data.pkl" | b"constants.pkl" | b"bytecode.pkl") => MemberRole::Pickle,
        Some(r)
            if r.strip_prefix(b"data/")
                .is_some_and(|k| !k.is_empty() && !k.contains(&b'/')) =>
        {
            MemberRole::Storage
        }
        Some(r) if r.starts_with(b"code/") && !pickle_name(r) => MemberRole::Code,
        Some(_) | None if pickle_name(name) => MemberRole::Pickle,
        Some(_) if ends_with_ci(name, b".npy") => MemberRole::Npy,
        Some(_) if ends_with_ci(name, b".gguf") => MemberRole::Weights,
        Some(_) => MemberRole::Other,
        None => root_role(name),
    }
}

fn root_role(name: &[u8]) -> MemberRole {
    match name {
        b"config.json" | b"metadata.json" => MemberRole::Config,
        b"model.weights.h5" => MemberRole::Weights,
        n if ends_with_ci(n, b".npy") => MemberRole::Npy,
        n if ends_with_ci(n, b".gguf") => MemberRole::Weights,
        _ => MemberRole::Other,
    }
}

/// A member name that is unsafe as a path: `..`, absolute, drive letter, NUL (PM-CTR-004).
pub fn unsafe_name(name: &[u8]) -> bool {
    let absolute = matches!(name.first(), Some(b'/' | b'\\'));
    let drive = matches!(name, [l, b':', ..] if l.is_ascii_alphabetic());
    let dotdot = name.split(|&c| c == b'/' || c == b'\\').any(|part| part == b"..");
    absolute || drive || dotdot || name.contains(&0)
}

/// Whether `name` ends in `suffix`, ASCII case-insensitively.
pub fn has_suffix(name: &[u8], suffix: &[u8]) -> bool {
    ends_with_ci(name, suffix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roles_follow_the_pytorch_keras_and_npz_layouts() {
        assert_eq!(role(b"archive/data.pkl"), MemberRole::Pickle);
        assert_eq!(role(b"archive/data/0"), MemberRole::Storage);
        assert_eq!(role(b"archive/data/0/x"), MemberRole::Other);
        assert_eq!(role(b"archive/code/__torch__/m.py"), MemberRole::Code);
        assert_eq!(role(b"archive/code/__torch__/m.py.debug_pkl"), MemberRole::Pickle);
        assert_eq!(role(b"archive/extra.pkl"), MemberRole::Pickle);
        assert_eq!(role(b"archive/version"), MemberRole::Other);
        assert_eq!(role(b"config.json"), MemberRole::Config);
        assert_eq!(role(b"model.weights.h5"), MemberRole::Weights);
        assert_eq!(role(b"arr_0.npy"), MemberRole::Npy);
        assert_eq!(role(b"model.gguf"), MemberRole::Weights);
        assert_eq!(role(b"payload.pkl"), MemberRole::Pickle);
    }

    #[test]
    fn unsafe_names_are_recognised() {
        for bad in [
            &b"../x"[..],
            b"a/../../x",
            b"/etc/x",
            b"\\x",
            b"C:x",
            b"a\0b",
            b"a\\..\\b",
        ] {
            assert!(unsafe_name(bad), "{bad:?}");
        }
        for good in [&b"archive/data.pkl"[..], b"a..b/c", b"..."] {
            assert!(!unsafe_name(good), "{good:?}");
        }
    }

    #[test]
    fn zip64_extra_values_in_order() {
        let mut extra = vec![0x01, 0x00, 16, 0];
        extra.extend_from_slice(&7u64.to_le_bytes());
        extra.extend_from_slice(&9u64.to_le_bytes());
        let z = zip64_values(&extra, true, true, false);
        assert_eq!((z.uncompressed, z.compressed, z.offset), (Some(7), Some(9), None));
        assert_eq!(zip64_values(&extra, false, true, false).compressed, Some(7));
    }
}
