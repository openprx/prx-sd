//! Zip archives located from the end of an object (design 6.2.1 item 2 as
//! amended by MF1-A, E0 15.8 rule 2 (b)).
//!
//! Readers that locate an archive from its end (zipimport for `python3 file`,
//! `java -jar`, `zipfile`, Go `archive/zip`, Info-ZIP) find the end record in
//! the last 64 KiB + 22 bytes, follow the central directory and accept local
//! headers anywhere, with prepended data. They disagree on almost everything
//! else: which record they take, whether offsets are shifted by the
//! prepended-data delta, and whether the directory ends by count, by size or
//! by signature. This module therefore
//!
//! - takes every end record in the tail as a candidate, fields read literally
//!   ([`end_records`]), in a bounded ordered set;
//! - gives each candidate up to two readings, shifted and absolute
//!   ([`readings`]);
//! - walks a reading's central headers by signature, ignoring the record's
//!   count and size while it walks ([`walk_by_signature`]), so the caller can
//!   compare what it found with what the record claims ([`counts_agree`]).

use std::collections::BTreeMap;

use crate::budget::Budget;
use crate::source::SourceError;

/// Bytes at the end of an object searched for end records: 65,535 bytes of
/// maximum comment plus the 22-byte record.
pub const TAIL_LEN: u64 = 65_557;
/// Distinct end-record candidates at most (design 4.4); more fails the check.
pub const CANDIDATE_CAP: usize = 1024;
/// Memory reserved per candidate for the ordered set (entry and node share).
pub const CANDIDATE_RESERVE_BYTES: u64 = 128;
/// Central headers walked at most, across all readings (design 4.4).
pub const HEADER_CAP: u64 = 65_536;
/// Largest central directory walked in one reading, and largest `cd_size` (design 4.4).
pub const CENTRAL_DIR_CAP: u64 = 64 * 1024 * 1024;
/// Tail bytes scanned between two budget checks (MF1-A: at least every 4,096).
const TAIL_CHECK_EVERY: usize = 4096;
/// Central headers walked between two budget checks.
const HEADER_CHECK_EVERY: u64 = 1024;

const EOCD: [u8; 4] = *b"PK\x05\x06";
const ZIP64_LOCATOR: [u8; 4] = *b"PK\x06\x07";
const ZIP64_EOCD: [u8; 4] = *b"PK\x06\x06";
const CENTRAL: [u8; 4] = *b"PK\x01\x02";
const LOCAL: [u8; 4] = *b"PK\x03\x04";

const CLASSIC_LEN: usize = 22;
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

fn len_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

fn check(budget: Option<&Budget>) -> Result<(), SourceError> {
    budget.map_or(Ok(()), |b| b.check().map_err(SourceError::from))
}

/// Classic end record or ZIP64 end record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RecordKind {
    Classic,
    Zip64,
}

/// A candidate end record, fields as written (escape values included).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndRecord {
    /// Position of `PK\x05\x06`, or of the ZIP64 end record `PK\x06\x06`.
    pub pos: u64,
    pub kind: RecordKind,
    /// Total entries: 16-bit classic, 64-bit ZIP64.
    pub entries: u64,
    pub cd_size: u64,
    pub cd_offset: u64,
}

impl EndRecord {
    /// Bytes of the record itself: 22 classic, 56 ZIP64.
    pub const fn record_len(&self) -> u64 {
        match self.kind {
            RecordKind::Classic => 22,
            RecordKind::Zip64 => 56,
        }
    }

    /// The prepended-data delta `pos − cd_size − cd_offset`.
    pub fn delta(&self) -> i128 {
        i128::from(self.pos) - i128::from(self.cd_size) - i128::from(self.cd_offset)
    }
}

/// `raw` shifted by `delta`, when the result is a file offset.
pub(crate) fn rebase(raw: u64, delta: i128) -> Option<u64> {
    u64::try_from(i128::from(raw).checked_add(delta)?).ok()
}

fn classic_at(rec: &[u8], pos: u64) -> Option<EndRecord> {
    if rec.len() < CLASSIC_LEN {
        return None;
    }
    Some(EndRecord {
        pos,
        kind: RecordKind::Classic,
        entries: u64::from(le16(rec, 10)?),
        cd_size: u64::from(le32(rec, 12)?),
        cd_offset: u64::from(le32(rec, 16)?),
    })
}

fn zip64_record_at<R: RangeReader>(r: &mut R, pos: u64) -> Result<Option<EndRecord>, SourceError> {
    if pos
        .checked_add(len_u64(ZIP64_EOCD_LEN))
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
            kind: RecordKind::Zip64,
            entries,
            cd_size,
            cd_offset,
        }),
        _ => None,
    })
}

/// Why the candidate scan stopped.
#[derive(Debug)]
pub(crate) enum ScanStop {
    /// More than [`CANDIDATE_CAP`] distinct candidates.
    CandidateCap,
    Source(SourceError),
}

impl From<SourceError> for ScanStop {
    fn from(e: SourceError) -> Self {
        Self::Source(e)
    }
}

/// Every candidate end record in `tail` (which starts at `tail_start`), in
/// (position, kind) order: each `PK\x05\x06` with all 22 bytes present, and
/// for each ZIP64 locator `PK\x06\x07` the ZIP64 end record at its pointer
/// and the one directly before it. Fields are read literally; no candidate
/// shadows another. The set holds at most [`CANDIDATE_CAP`] entries; the
/// caller reserves `CANDIDATE_CAP × CANDIDATE_RESERVE_BYTES` before the scan.
/// With a budget, `check` runs every 4,096 tail bytes and before each ZIP64
/// read, and the reads themselves are charged by the source.
pub(crate) fn end_records<R: RangeReader>(
    r: &mut R,
    tail: &[u8],
    tail_start: u64,
    budget: Option<&Budget>,
) -> Result<Vec<EndRecord>, ScanStop> {
    let mut set: BTreeMap<(u64, RecordKind), EndRecord> = BTreeMap::new();
    let insert = |set: &mut BTreeMap<(u64, RecordKind), EndRecord>, rec: EndRecord| -> Result<(), ScanStop> {
        if set.contains_key(&(rec.pos, rec.kind)) {
            return Ok(());
        }
        if set.len() >= CANDIDATE_CAP {
            return Err(ScanStop::CandidateCap);
        }
        set.insert((rec.pos, rec.kind), rec);
        Ok(())
    };
    for (i, w) in tail.windows(4).enumerate() {
        if i.is_multiple_of(TAIL_CHECK_EVERY) {
            check(budget)?;
        }
        let Some(pos) = u64::try_from(i).ok().and_then(|i| tail_start.checked_add(i)) else {
            continue;
        };
        if w == EOCD {
            if let Some(rec) = tail.get(i..).and_then(|b| classic_at(b, pos)) {
                insert(&mut set, rec)?;
            }
        } else if w == ZIP64_LOCATOR {
            let Some(locator) = i.checked_add(LOCATOR_LEN).and_then(|end| tail.get(i..end)) else {
                continue;
            };
            let pointed = le64(locator, 8);
            let before = pos.checked_sub(len_u64(ZIP64_EOCD_LEN));
            for at in [pointed, before].into_iter().flatten() {
                if set.contains_key(&(at, RecordKind::Zip64)) {
                    continue;
                }
                check(budget)?;
                if let Some(rec) = zip64_record_at(r, at)? {
                    insert(&mut set, rec)?;
                }
            }
        }
    }
    Ok(set.into_values().collect())
}

/// One reading of a candidate: where its directory starts, and the shift its
/// readers apply to local offsets (the delta for the shifted reading, 0 for
/// the absolute one).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Reading {
    pub start: u64,
    pub base: i128,
}

/// The readings of `rec` that exist: shifted (directory at `pos − cd_size`)
/// and absolute (directory at `cd_offset`), each only when `PK\x01\x02` lies
/// there inside the object. When the delta is 0 the two coincide.
pub(crate) fn readings<R: RangeReader>(r: &mut R, rec: &EndRecord) -> Result<Vec<Reading>, SourceError> {
    let shifted = rec.pos.checked_sub(rec.cd_size).map(|start| Reading {
        start,
        base: rec.delta(),
    });
    let absolute = Reading {
        start: rec.cd_offset,
        base: 0,
    };
    let mut out = Vec::with_capacity(2);
    for reading in [shifted, Some(absolute)].into_iter().flatten() {
        if out.iter().any(|r: &Reading| r.start == reading.start) {
            continue;
        }
        if reading.start.checked_add(4).is_none_or(|end| end > r.total_len()) {
            continue;
        }
        let mut sig = [0u8; 4];
        if r.fill(reading.start, &mut sig)? && sig == CENTRAL {
            out.push(reading);
        }
    }
    Ok(out)
}

/// One central header as visited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CentralHeader {
    pub pos: u64,
    /// The local header offset as written (ZIP64 extra applied).
    pub local_raw: u64,
    /// Compressed size as written (ZIP64 extra applied).
    pub compressed: u64,
    /// Filled only when the walk was asked for names.
    pub name: Vec<u8>,
}

/// Why a walk stopped before its end.
#[derive(Debug)]
pub(crate) enum WalkStop {
    /// The header cap or the per-reading size cap was reached.
    Cap,
    /// A header's fixed or variable part runs past end of file.
    Malformed,
    /// The bytes are not available to this reader (identification).
    Unavailable,
    /// The visitor has its answer and stops the walk.
    Halt,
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

/// End of a walk: headers visited and the first position that is not a header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WalkEnd {
    pub headers: u64,
    pub end: u64,
}

/// Walks central headers from `start` while the next 4 bytes are
/// `PK\x01\x02`, ignoring any record's count and size, and calls `visit` per
/// header. Stops at the first other position or at end of file. A header
/// whose fixed or variable part runs past end of file is
/// [`WalkStop::Malformed`]; every header is charged to the shared
/// `headers_left` (65,536 across readings), and one reading may cover at most
/// 64 MiB.
pub(crate) fn walk_by_signature<R, F>(
    r: &mut R,
    start: u64,
    headers_left: &mut u64,
    budget: Option<&Budget>,
    with_names: bool,
    mut visit: F,
) -> Result<WalkEnd, WalkStop>
where
    R: RangeReader,
    F: FnMut(&mut R, &CentralHeader) -> Result<(), WalkStop>,
{
    let size = r.total_len();
    let mut cur = start;
    let mut headers = 0u64;
    loop {
        if cur.checked_add(4).is_none_or(|end| end > size) {
            break;
        }
        let mut sig = [0u8; 4];
        need(r, cur, &mut sig)?;
        if sig != CENTRAL {
            break;
        }
        if headers.is_multiple_of(HEADER_CHECK_EVERY) {
            check(budget)?;
        }
        *headers_left = headers_left.checked_sub(1).ok_or(WalkStop::Cap)?;
        if cur.checked_add(len_u64(CENTRAL_LEN)).is_none_or(|end| end > size) {
            return Err(WalkStop::Malformed);
        }
        let mut h = [0u8; CENTRAL_LEN];
        need(r, cur, &mut h)?;
        let field = |at| le32(&h, at).ok_or(WalkStop::Malformed);
        let short = |at| le16(&h, at).ok_or(WalkStop::Malformed);
        let (compressed, uncompressed, local) = (field(20)?, field(24)?, field(42)?);
        let (name_len, extra_len, comment_len) = (short(28)?, short(30)?, short(32)?);
        let len = len_u64(CENTRAL_LEN)
            .saturating_add(u64::from(name_len))
            .saturating_add(u64::from(extra_len))
            .saturating_add(u64::from(comment_len));
        let next = cur.checked_add(len).ok_or(WalkStop::Malformed)?;
        if next > size {
            return Err(WalkStop::Malformed);
        }
        if next.saturating_sub(start) > CENTRAL_DIR_CAP {
            return Err(WalkStop::Cap);
        }
        let name_at = cur.saturating_add(len_u64(CENTRAL_LEN));
        let mut header = CentralHeader {
            pos: cur,
            local_raw: u64::from(local),
            compressed: u64::from(compressed),
            name: Vec::new(),
        };
        if compressed == u32::MAX || uncompressed == u32::MAX || local == u32::MAX {
            let mut extra = vec![0u8; usize::from(extra_len)];
            need(r, name_at.saturating_add(u64::from(name_len)), &mut extra)?;
            let (c, o) = zip64_extra(
                &extra,
                uncompressed == u32::MAX,
                compressed == u32::MAX,
                local == u32::MAX,
            );
            if let Some(c) = c {
                header.compressed = c;
            }
            if let Some(o) = o {
                header.local_raw = o;
            }
        }
        if with_names {
            header.name = vec![0u8; usize::from(name_len)];
            need(r, name_at, &mut header.name)?;
        }
        visit(r, &header)?;
        headers = headers.saturating_add(1);
        cur = next;
    }
    Ok(WalkEnd { headers, end: cur })
}

/// Whether a reading of `rec` starting at `start` saw what the record claims:
/// as many headers as `entries`, a directory ending at `start + cd_size`, and
/// no header overlapping the record itself. The headers walked are contiguous,
/// so they cover exactly `[start, end)`.
pub(crate) fn counts_agree(rec: &EndRecord, start: u64, walk: &WalkEnd) -> bool {
    let record_end = rec.pos.saturating_add(rec.record_len());
    // Half-open intervals [start, walk.end) and [pos, record_end) intersect
    // when the later start lies before the earlier end.
    let overlaps = start.max(rec.pos) < walk.end.min(record_end);
    walk.headers == rec.entries && start.checked_add(rec.cd_size) == Some(walk.end) && !overlaps
}

/// The offsets at which a header's local header is looked up: `raw` and
/// `raw + delta`, once when they are equal.
pub(crate) fn lookup_offsets(raw: u64, delta: i128) -> [Option<u64>; 2] {
    let shifted = rebase(raw, delta).filter(|&s| s != raw);
    [Some(raw), shifted]
}

/// The local header at `off`: byte ranges `[off, off + 30 + name + extra)`
/// and the data after it (the larger of the local and central compressed
/// sizes), or `None` when no `PK\x03\x04` is there.
pub(crate) fn local_ranges<R: RangeReader>(
    r: &mut R,
    off: u64,
    central_compressed: u64,
) -> Result<Option<[(u64, u64); 2]>, WalkStop> {
    if off.checked_add(len_u64(LOCAL_LEN)).is_none_or(|e| e > r.total_len()) {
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
        .saturating_add(len_u64(LOCAL_LEN))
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
    use crate::testutil::{ZipBuilder, eocd, zip64_eocd, zip64_locator};

    fn buffers(file: &[u8]) -> Buffers<'_> {
        Buffers {
            prefix: file,
            tail: file,
            tail_start: 0,
            size: u64::try_from(file.len()).unwrap(),
        }
    }

    /// Counts the reads a scan makes.
    struct Counting<'a> {
        inner: Buffers<'a>,
        fills: u64,
    }

    impl RangeReader for Counting<'_> {
        fn total_len(&self) -> u64 {
            self.inner.total_len()
        }

        fn fill(&mut self, offset: u64, buf: &mut [u8]) -> Result<bool, SourceError> {
            self.fills += 1;
            self.inner.fill(offset, buf)
        }
    }

    fn records(file: &[u8]) -> Vec<EndRecord> {
        end_records(&mut buffers(file), file, 0, None).unwrap()
    }

    fn walk_all(file: &[u8], start: u64) -> (Result<WalkEnd, WalkStop>, Vec<String>) {
        let mut names = Vec::new();
        let mut left = HEADER_CAP;
        let res = walk_by_signature(&mut buffers(file), start, &mut left, None, true, |_, h| {
            names.push(String::from_utf8(h.name.clone()).unwrap());
            Ok(())
        });
        (res, names)
    }

    #[test]
    fn finds_and_walks_a_plain_zip() {
        let zip = ZipBuilder::new()
            .stored("archive/data.pkl", b"\x80\x02}q\x00.")
            .stored("archive/version", b"3\n")
            .build();
        let recs = records(&zip);
        assert_eq!(recs.len(), 1);
        let rec = *recs.first().unwrap();
        assert_eq!((rec.kind, rec.entries, rec.delta()), (RecordKind::Classic, 2, 0));
        let rs = readings(&mut buffers(&zip), &rec).unwrap();
        assert_eq!(rs.len(), 1, "delta 0: the two readings coincide");
        let start = rs.first().unwrap().start;
        let (walked, names) = walk_all(&zip, start);
        let end = walked.unwrap();
        assert_eq!(names, ["archive/data.pkl", "archive/version"]);
        assert!(counts_agree(&rec, start, &end));
    }

    #[test]
    fn prepended_data_gives_a_shifted_reading() {
        let zip = ZipBuilder::new().stored("a.txt", b"hello").build();
        let mut file = vec![0xAA; 1000];
        file.extend_from_slice(&zip);
        let rec = *records(&file).first().unwrap();
        assert_eq!(rec.delta(), 1000);
        let rs = readings(&mut buffers(&file), &rec).unwrap();
        // The absolute start (offset 40) holds 0xAA, so only the shifted reading exists.
        assert_eq!(
            rs,
            vec![Reading {
                start: rec.pos - rec.cd_size,
                base: 1000
            }]
        );
        assert_eq!(lookup_offsets(0, rec.delta()), [Some(0), Some(1000)]);
        assert_eq!(lookup_offsets(7, 0), [Some(7), None]);
        let ranges = local_ranges(&mut buffers(&file), 1000, 5).unwrap().unwrap();
        assert_eq!(ranges, [(1000, 1035), (1035, 1040)]);
        assert!(local_ranges(&mut buffers(&file), 0, 5).unwrap().is_none());
    }

    #[test]
    fn fields_are_read_literally_and_escape_values_stay_candidates() {
        // entries 0, cd_size 3, escape offset: still candidates, without readings.
        let mut file = vec![0u8; 64];
        file.extend_from_slice(&eocd(0, 3, u64::from(u32::MAX), b""));
        file.extend_from_slice(&eocd(
            u64::from(u16::MAX),
            u64::from(u32::MAX),
            u64::from(u32::MAX),
            b"",
        ));
        let recs = records(&file);
        assert_eq!(recs.len(), 2);
        assert_eq!(recs.first().map(|r| (r.entries, r.cd_size)), Some((0, 3)));
        for rec in &recs {
            assert_eq!(readings(&mut buffers(&file), rec).unwrap(), Vec::<Reading>::new());
        }
        // A record cut off by the end of the tail is not a candidate.
        assert_eq!(records(b"xxPK\x05\x06\0\0"), Vec::<EndRecord>::new());
    }

    #[test]
    fn zip64_records_at_pointer_and_before_locator_are_candidates() {
        let zip = ZipBuilder::new()
            .stored("archive/data.pkl", b"\x80\x02N.")
            .zip64()
            .build();
        let recs = records(&zip);
        // The ZIP64 record (found twice, kept once) and the classic record with escapes.
        assert_eq!(recs.iter().filter(|r| r.kind == RecordKind::Zip64).count(), 1);
        assert_eq!(recs.iter().filter(|r| r.kind == RecordKind::Classic).count(), 1);
        let z = recs.iter().find(|r| r.kind == RecordKind::Zip64).unwrap();
        assert_eq!((z.entries, z.delta()), (1, 0));
        assert_eq!(readings(&mut buffers(&zip), z).unwrap().len(), 1);

        // A locator whose pointer is wrong still finds the record directly before it.
        let mut file = vec![0u8; 100];
        let z64_pos = 100u64;
        file.extend_from_slice(&zip64_eocd(0, 0, 0));
        file.extend_from_slice(&zip64_locator(7));
        let recs = records(&file);
        assert_eq!(
            recs.iter().map(|r| (r.pos, r.kind)).collect::<Vec<_>>(),
            [(z64_pos, RecordKind::Zip64)]
        );
    }

    #[test]
    fn walk_is_by_signature_not_by_count_or_size() {
        // Record claims one entry and the size of one header; the walk sees both.
        let l = ZipBuilder::new().stored("a", b"1").stored("b", b"2").layout_at(0);
        let mut file = l.locals;
        file.extend_from_slice(&l.headers);
        file.extend_from_slice(&eocd(1, 47, l.cd.0, b""));
        let rec = *records(&file).first().unwrap();
        let (res, _) = walk_all(&file, l.cd.0);
        let end = res.unwrap();
        assert_eq!(end.headers, 2);
        assert!(!counts_agree(&rec, l.cd.0, &end));
    }

    #[test]
    fn counts_agree_detects_overlap_with_the_record() {
        let rec = EndRecord {
            pos: 100,
            kind: RecordKind::Classic,
            entries: 1,
            cd_size: 4,
            cd_offset: 96,
        };
        // One 57-byte header starting 4 bytes before the record runs into it.
        assert!(!counts_agree(&rec, 96, &WalkEnd { headers: 1, end: 153 }));
        let ok = EndRecord {
            cd_size: 57,
            cd_offset: 43,
            ..rec
        };
        assert!(counts_agree(&ok, 43, &WalkEnd { headers: 1, end: 100 }));
    }

    #[test]
    fn header_cap_size_cap_and_past_eof() {
        let l = ZipBuilder::new().stored("a", b"1").stored("b", b"2").layout_at(0);
        let mut file = l.locals;
        file.extend_from_slice(&l.headers);
        let mut left = 1;
        let res = walk_by_signature(&mut buffers(&file), l.cd.0, &mut left, None, false, |_, _| Ok(()));
        assert!(matches!(res, Err(WalkStop::Cap)));
        // A header whose fixed part runs past end of file.
        let mut cut = file.clone();
        cut.truncate(usize::try_from(l.cd.0).unwrap() + 20);
        let mut left = HEADER_CAP;
        let res = walk_by_signature(&mut buffers(&cut), l.cd.0, &mut left, None, false, |_, _| Ok(()));
        assert!(matches!(res, Err(WalkStop::Malformed)));
        // A header whose name runs past end of file.
        let mut long = file;
        let name_len_at = usize::try_from(l.cd.0).unwrap() + 28;
        long.get_mut(name_len_at..name_len_at + 2)
            .unwrap()
            .copy_from_slice(&5000u16.to_le_bytes());
        let mut left = HEADER_CAP;
        let res = walk_by_signature(&mut buffers(&long), l.cd.0, &mut left, None, false, |_, _| Ok(()));
        assert!(matches!(res, Err(WalkStop::Malformed)));
    }

    #[test]
    fn candidate_set_is_capped_and_deduplicated() {
        let mut file = Vec::new();
        for _ in 0..CANDIDATE_CAP {
            file.extend_from_slice(&eocd(0, 0, 0, b""));
        }
        assert_eq!(records(&file).len(), CANDIDATE_CAP);
        file.extend_from_slice(&eocd(0, 0, 0, b""));
        assert!(matches!(
            end_records(&mut buffers(&file), &file, 0, None),
            Err(ScanStop::CandidateCap)
        ));
        // 3,000 locators all pointing at one ZIP64 record: one candidate, quickly.
        let mut file = zip64_eocd(0, 0, 0);
        for _ in 0..3000 {
            file.extend_from_slice(&zip64_locator(0));
        }
        // Work, not wall time (audit R2-F3): at most two record reads per locator.
        let mut counting = Counting {
            inner: buffers(&file),
            fills: 0,
        };
        let recs = end_records(&mut counting, &file, 0, None).unwrap();
        assert_eq!(recs.len(), 1);
        assert!(counting.fills <= 2 * 3000, "{}", counting.fills);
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
