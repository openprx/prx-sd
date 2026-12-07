//! Zip archives located from the end of an object (design 6.2.1 item 2,
//! E0 15.8 rule 2 (b)).
//!
//! Readers that locate an archive from its end (zipimport for
//! `python3 file`, `java -jar`) find the end record in the last 64 KiB + 22
//! bytes, follow the central directory and accept local headers anywhere
//! before it, with prepended data. This module finds every candidate end
//! record in a tail, checks its consistency and walks its central directory
//! within the caps of design 4.4.
//!
//! Bases: the design names two, offsets taken as absolute and offsets shifted
//! by the prepended-data delta `end_record_pos − cd_size − cd_offset`. A
//! candidate is consistent under the absolute base only when its directory
//! ends at the record, that is when the delta is 0, where the two bases are
//! the same. So every candidate has at most one consistent base, the delta,
//! and the walk uses it.

use super::super::source::SourceError;

/// Bytes at the end of an object searched for end records: 65,535 bytes of
/// maximum comment plus the 22-byte record.
pub const TAIL_LEN: u64 = 65_557;
/// Central directory entries walked at most, across all candidates (design 4.4).
pub const ENTRY_CAP: u64 = 65_536;
/// Largest central directory walked (design 6.2.1 item 2).
pub const CENTRAL_DIR_CAP: u64 = 64 * 1024 * 1024;

const EOCD: [u8; 4] = *b"PK\x05\x06";
const ZIP64_LOCATOR: [u8; 4] = *b"PK\x06\x07";
const ZIP64_EOCD: [u8; 4] = *b"PK\x06\x06";
pub(crate) const CENTRAL: [u8; 4] = *b"PK\x01\x02";
pub(crate) const LOCAL: [u8; 4] = *b"PK\x03\x04";

const EOCD_LEN: usize = 22;
const LOCATOR_LEN: usize = 20;
const ZIP64_EOCD_LEN: usize = 56;
const CENTRAL_LEN: usize = 46;
pub(crate) const LOCAL_LEN: usize = 30;

/// Positional byte access for the walkers: a source for the excluded-region
/// check, the prefix and tail buffers for identification.
pub(crate) trait RangeReader {
    fn total_len(&self) -> u64;
    /// Fills `buf` from `offset`: `Ok(true)` when filled, `Ok(false)` when this
    /// reader does not hold those bytes (identification buffers only).
    fn fill(&mut self, offset: u64, buf: &mut [u8]) -> Result<bool, SourceError>;
}

/// The prefix and tail of an object, for identification without a source.
pub(crate) struct Buffers<'a> {
    pub prefix: &'a [u8],
    pub tail: &'a [u8],
    pub tail_start: u64,
    pub size: u64,
}

fn copy_from(hay: &[u8], start: u64, offset: u64, buf: &mut [u8]) -> bool {
    let Some(rel) = offset.checked_sub(start).and_then(|r| usize::try_from(r).ok()) else {
        return false;
    };
    let Some(end) = rel.checked_add(buf.len()) else {
        return false;
    };
    hay.get(rel..end).is_some_and(|src| {
        buf.copy_from_slice(src);
        true
    })
}

impl RangeReader for Buffers<'_> {
    fn total_len(&self) -> u64 {
        self.size
    }

    fn fill(&mut self, offset: u64, buf: &mut [u8]) -> Result<bool, SourceError> {
        Ok(copy_from(self.prefix, 0, offset, buf) || copy_from(self.tail, self.tail_start, offset, buf))
    }
}

fn le16(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at.checked_add(2)?)
        .and_then(|s| s.try_into().ok())
        .map(u16::from_le_bytes)
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at.checked_add(4)?)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
}

fn le64(b: &[u8], at: usize) -> Option<u64> {
    b.get(at..at.checked_add(8)?)
        .and_then(|s| s.try_into().ok())
        .map(u64::from_le_bytes)
}

/// A candidate end record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndRecord {
    /// Position of `PK\x05\x06`, or of the ZIP64 end record `PK\x06\x06`.
    pub pos: u64,
    pub entries: u64,
    pub cd_size: u64,
    pub cd_offset: u64,
    pub zip64: bool,
}

impl EndRecord {
    /// Start of the central directory under the delta base (it ends at the record).
    pub const fn cd_start(&self) -> Option<u64> {
        self.pos.checked_sub(self.cd_size)
    }

    /// The prepended-data delta `pos − cd_size − cd_offset`.
    pub fn delta(&self) -> i128 {
        i128::from(self.pos) - i128::from(self.cd_size) - i128::from(self.cd_offset)
    }

    /// `raw` (an offset from the central directory) under the delta base.
    pub fn rebase(&self, raw: u64) -> Option<u64> {
        u64::try_from(i128::from(raw).checked_add(self.delta())?).ok()
    }
}

fn zip64_record_at<R: RangeReader>(r: &mut R, pos: u64) -> Result<Option<EndRecord>, SourceError> {
    if pos
        .checked_add(ZIP64_EOCD_LEN as u64)
        .is_none_or(|end| end > r.total_len())
    {
        return Ok(None);
    }
    let mut b = [0u8; ZIP64_EOCD_LEN];
    if !r.fill(pos, &mut b)? || b.first_chunk::<4>() != Some(&ZIP64_EOCD) {
        return Ok(None);
    }
    Ok(match (le64(&b, 32), le64(&b, 40), le64(&b, 48)) {
        (Some(entries), Some(cd_size), Some(cd_offset)) => Some(EndRecord {
            pos,
            entries,
            cd_size,
            cd_offset,
            zip64: true,
        }),
        _ => None,
    })
}

/// Every candidate end record in `tail` (which starts at `tail_start`):
/// `PK\x05\x06`, and for each ZIP64 locator `PK\x06\x07` the ZIP64 end record
/// it points to and the one directly before it (where Python's reader looks).
pub(crate) fn end_records<R: RangeReader>(
    r: &mut R,
    tail: &[u8],
    tail_start: u64,
) -> Result<Vec<EndRecord>, SourceError> {
    let mut out: Vec<EndRecord> = Vec::new();
    let push = |rec: EndRecord, out: &mut Vec<EndRecord>| {
        if !out.contains(&rec) {
            out.push(rec);
        }
    };
    for (i, w) in tail.windows(4).enumerate() {
        let Ok(pos) = u64::try_from(i).map(|i| tail_start.saturating_add(i)) else {
            continue;
        };
        if w == EOCD {
            let Some(rec) = tail.get(i..).filter(|b| b.len() >= EOCD_LEN) else {
                continue;
            };
            if let (Some(entries), Some(cd_size), Some(cd_offset)) = (le16(rec, 10), le32(rec, 12), le32(rec, 16)) {
                push(
                    EndRecord {
                        pos,
                        entries: u64::from(entries),
                        cd_size: u64::from(cd_size),
                        cd_offset: u64::from(cd_offset),
                        zip64: false,
                    },
                    &mut out,
                );
            }
        } else if w == ZIP64_LOCATOR {
            let Some(loc) = tail.get(i..).filter(|b| b.len() >= LOCATOR_LEN) else {
                continue;
            };
            let pointed = le64(loc, 8);
            let before = pos.checked_sub(ZIP64_EOCD_LEN as u64);
            for at in [pointed, before].into_iter().flatten() {
                if let Some(rec) = zip64_record_at(r, at)? {
                    push(rec, &mut out);
                }
            }
        }
    }
    Ok(out)
}

/// Start of `rec`'s central directory when the candidate is consistent: the
/// directory lies in bounds, ends at the record, holds at least one entry and
/// starts with `PK\x01\x02`.
pub(crate) fn consistent_start<R: RangeReader>(r: &mut R, rec: &EndRecord) -> Result<Option<u64>, SourceError> {
    let Some(start) = rec.cd_start() else {
        return Ok(None);
    };
    if rec.entries == 0 || rec.cd_size < CENTRAL_LEN as u64 {
        return Ok(None);
    }
    let mut sig = [0u8; 4];
    if !r.fill(start, &mut sig)? {
        return Ok(None);
    }
    Ok((sig == CENTRAL).then_some(start))
}

/// One central directory entry, raw values with ZIP64 sizes applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CentralEntry {
    pub local_offset: u64,
    pub compressed: u64,
    /// Filled only when the walk was asked for names.
    pub name: Vec<u8>,
}

/// Why a walk stopped before the record's entry count.
#[derive(Debug)]
pub(crate) enum WalkStop {
    /// The entry or size cap was reached.
    Cap,
    /// The directory does not parse as the record describes.
    Malformed,
    /// The bytes are not available to this reader (identification).
    Unavailable,
    Source(SourceError),
}

impl From<SourceError> for WalkStop {
    fn from(e: SourceError) -> Self {
        Self::Source(e)
    }
}

fn need<R: RangeReader>(r: &mut R, offset: u64, buf: &mut [u8]) -> Result<(), WalkStop> {
    if r.fill(offset, buf)? {
        Ok(())
    } else {
        Err(WalkStop::Unavailable)
    }
}

/// Values of the ZIP64 extended information extra field (id 0x0001) for the
/// fields that are `0xFFFFFFFF` in the fixed part, in the order of the format.
fn zip64_extra(
    extra: &[u8],
    uncompressed_max: bool,
    compressed_max: bool,
    offset_max: bool,
) -> (Option<u64>, Option<u64>) {
    let mut rest = extra;
    while let (Some(id), Some(size)) = (le16(rest, 0), le16(rest, 2)) {
        let body_end = 4usize.saturating_add(usize::from(size));
        let Some(body) = rest.get(4..body_end) else {
            break;
        };
        if id == 1 {
            let mut at = 0usize;
            let mut take = |present: bool| -> Option<u64> {
                if !present {
                    return None;
                }
                let v = le64(body, at);
                at = at.saturating_add(8);
                v
            };
            let _uncompressed = take(uncompressed_max);
            let compressed = take(compressed_max);
            let offset = take(offset_max);
            return (compressed, offset);
        }
        rest = rest.get(body_end..).unwrap_or_default();
    }
    (None, None)
}

/// Walks `rec`'s central directory from `start`, calling `visit` per entry,
/// charging the shared entry `budget` (design 4.4: 65,536 across candidates).
pub(crate) fn walk<R, F>(
    r: &mut R,
    rec: &EndRecord,
    start: u64,
    budget: &mut u64,
    with_names: bool,
    mut visit: F,
) -> Result<(), WalkStop>
where
    R: RangeReader,
    F: FnMut(&mut R, &CentralEntry) -> Result<(), WalkStop>,
{
    if rec.cd_size > CENTRAL_DIR_CAP {
        return Err(WalkStop::Cap);
    }
    let end = start.checked_add(rec.cd_size).ok_or(WalkStop::Malformed)?;
    let mut cur = start;
    for _ in 0..rec.entries {
        *budget = budget.checked_sub(1).ok_or(WalkStop::Cap)?;
        if cur.checked_add(CENTRAL_LEN as u64).is_none_or(|e| e > end) {
            return Err(WalkStop::Malformed);
        }
        let mut h = [0u8; CENTRAL_LEN];
        need(r, cur, &mut h)?;
        if h.first_chunk::<4>() != Some(&CENTRAL) {
            return Err(WalkStop::Malformed);
        }
        let field = |at| le32(&h, at).ok_or(WalkStop::Malformed);
        let short = |at| le16(&h, at).map(usize::from).ok_or(WalkStop::Malformed);
        let (compressed, uncompressed, local) = (field(20)?, field(24)?, field(42)?);
        let (name_len, extra_len, comment_len) = (short(28)?, short(30)?, short(32)?);
        let name_at = cur.saturating_add(CENTRAL_LEN as u64);
        let extra_at = name_at.saturating_add(name_len as u64);
        let mut entry = CentralEntry {
            local_offset: u64::from(local),
            compressed: u64::from(compressed),
            name: Vec::new(),
        };
        if compressed == u32::MAX || uncompressed == u32::MAX || local == u32::MAX {
            let mut extra = vec![0u8; extra_len];
            need(r, extra_at, &mut extra)?;
            let (c, o) = zip64_extra(
                &extra,
                uncompressed == u32::MAX,
                compressed == u32::MAX,
                local == u32::MAX,
            );
            if let Some(c) = c {
                entry.compressed = c;
            }
            if let Some(o) = o {
                entry.local_offset = o;
            }
        }
        if with_names {
            entry.name = vec![0u8; name_len];
            need(r, name_at, &mut entry.name)?;
        }
        visit(r, &entry)?;
        let len = (CENTRAL_LEN as u64)
            .saturating_add(name_len as u64)
            .saturating_add(extra_len as u64)
            .saturating_add(comment_len as u64);
        cur = cur.checked_add(len).ok_or(WalkStop::Malformed)?;
        if cur > end {
            return Err(WalkStop::Malformed);
        }
    }
    Ok(())
}

/// The local header of an entry: byte ranges `[off, off + 30 + name + extra)`
/// and the compressed data after it, or `None` when no `PK\x03\x04` is there.
pub(crate) fn local_ranges<R: RangeReader>(
    r: &mut R,
    off: u64,
    central_compressed: u64,
) -> Result<Option<[(u64, u64); 2]>, WalkStop> {
    if off.checked_add(LOCAL_LEN as u64).is_none_or(|e| e > r.total_len()) {
        return Ok(None);
    }
    let mut h = [0u8; LOCAL_LEN];
    need(r, off, &mut h)?;
    if h.first_chunk::<4>() != Some(&LOCAL) {
        return Ok(None);
    }
    let local_compressed = le32(&h, 18).ok_or(WalkStop::Malformed)?;
    let name_len = le16(&h, 26).ok_or(WalkStop::Malformed)?;
    let extra_len = le16(&h, 28).ok_or(WalkStop::Malformed)?;
    let header_end = off
        .saturating_add(LOCAL_LEN as u64)
        .saturating_add(u64::from(name_len))
        .saturating_add(u64::from(extra_len));
    // The larger of the two sizes: a reader may trust either.
    let data_len = match local_compressed {
        u32::MAX => central_compressed,
        n => central_compressed.max(u64::from(n)),
    };
    Ok(Some([
        (off, header_end),
        (header_end, header_end.saturating_add(data_len)),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::ZipBuilder;

    fn buffers(file: &[u8]) -> Buffers<'_> {
        Buffers {
            prefix: file,
            tail: file,
            tail_start: 0,
            size: file.len() as u64,
        }
    }

    #[test]
    fn finds_and_walks_a_plain_zip() {
        let zip = ZipBuilder::new()
            .stored("archive/data.pkl", b"\x80\x02}q\x00.")
            .stored("archive/version", b"3\n")
            .build();
        let mut r = buffers(&zip);
        let recs = end_records(&mut r, &zip, 0).unwrap();
        assert_eq!(recs.len(), 1);
        let rec = recs.first().unwrap();
        assert_eq!(rec.entries, 2);
        assert_eq!(rec.delta(), 0);
        let start = consistent_start(&mut r, rec).unwrap().unwrap();
        let mut names = Vec::new();
        let mut budget = ENTRY_CAP;
        walk(&mut r, rec, start, &mut budget, true, |_, e| {
            names.push(String::from_utf8(e.name.clone()).unwrap());
            Ok(())
        })
        .unwrap();
        assert_eq!(names, ["archive/data.pkl", "archive/version"]);
        assert_eq!(budget, ENTRY_CAP - 2);
    }

    #[test]
    fn prepended_data_shifts_the_base() {
        let zip = ZipBuilder::new().stored("a.txt", b"hello").build();
        let mut file = vec![0xAA; 1000];
        file.extend_from_slice(&zip);
        let mut r = buffers(&file);
        let rec = *end_records(&mut r, &file, 0).unwrap().first().unwrap();
        assert_eq!(rec.delta(), 1000);
        let start = consistent_start(&mut r, &rec).unwrap().unwrap();
        let mut seen = Vec::new();
        let mut budget = ENTRY_CAP;
        walk(&mut r, &rec, start, &mut budget, false, |r, e| {
            let off = rec.rebase(e.local_offset).unwrap();
            seen.push(local_ranges(r, off, e.compressed).unwrap().unwrap());
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, vec![[(1000, 1035), (1035, 1040)]]);
    }

    #[test]
    fn walk_cap_and_malformed_directory_stop_the_walk() {
        let zip = ZipBuilder::new().stored("a", b"1").stored("b", b"2").build();
        let mut r = buffers(&zip);
        let rec = *end_records(&mut r, &zip, 0).unwrap().first().unwrap();
        let start = consistent_start(&mut r, &rec).unwrap().unwrap();
        let mut budget = 1;
        assert!(matches!(
            walk(&mut r, &rec, start, &mut budget, false, |_, _| Ok(())),
            Err(WalkStop::Cap)
        ));
        // A record claiming more entries than the directory holds.
        let more = EndRecord { entries: 3, ..rec };
        let mut budget = ENTRY_CAP;
        assert!(matches!(
            walk(&mut r, &more, start, &mut budget, false, |_, _| Ok(())),
            Err(WalkStop::Malformed)
        ));
        // An oversized directory is a cap, not a read.
        let huge = EndRecord {
            cd_size: CENTRAL_DIR_CAP + 1,
            ..rec
        };
        assert!(matches!(
            walk(&mut r, &huge, start, &mut budget, false, |_, _| Ok(())),
            Err(WalkStop::Cap)
        ));
    }

    #[test]
    fn inconsistent_candidates_are_ignored() {
        // An end record whose directory does not start with PK\x01\x02.
        let mut file = vec![0u8; 100];
        file.extend_from_slice(b"PK\x05\x06\0\0\0\0\x01\0\x01\0\x2e\0\0\0\x00\0\0\0\0\0");
        let mut r = buffers(&file);
        let recs = end_records(&mut r, &file, 0).unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(consistent_start(&mut r, recs.first().unwrap()).unwrap(), None);
        // A record cut off by the end of the tail is not a candidate.
        let cut = b"xxPK\x05\x06\0\0";
        assert!(end_records(&mut buffers(cut), cut, 0).unwrap().is_empty());
    }

    #[test]
    fn zip64_locator_record_is_a_candidate() {
        let zip = ZipBuilder::new()
            .stored("archive/data.pkl", b"\x80\x02N.")
            .zip64()
            .build();
        let mut r = buffers(&zip);
        let recs = end_records(&mut r, &zip, 0).unwrap();
        let z = recs.iter().find(|r| r.zip64).unwrap();
        assert_eq!(z.entries, 1);
        assert!(consistent_start(&mut r, z).unwrap().is_some());
    }

    #[test]
    fn zip64_extra_supplies_large_values() {
        let mut extra = vec![0x01, 0x00, 24, 0];
        extra.extend_from_slice(&7u64.to_le_bytes());
        extra.extend_from_slice(&(5u64 << 32).to_le_bytes());
        extra.extend_from_slice(&(9u64 << 32).to_le_bytes());
        assert_eq!(zip64_extra(&extra, true, true, true), (Some(5 << 32), Some(9 << 32)));
        assert_eq!(zip64_extra(&extra, false, true, false), (Some(7), None));
        assert_eq!(zip64_extra(&[0x09, 0x00, 2, 0, 1, 2], true, true, true), (None, None));
    }
}
