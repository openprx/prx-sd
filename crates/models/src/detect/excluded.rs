//! Excluded-region check (design 6.2.1, E0 15.8 rule 2): what every view
//! provider runs while it builds a view, before it may claim
//! `ViewCoverage::Complete`.
//!
//! 1. Head check: one 64-byte read at the start of every excluded extent,
//!    classified by [`classify_head`]; a PE is confirmed with one more 4-byte
//!    read of `PE\0\0`.
//! 2. Tail check (amendment MF1-A): one read of the object's last
//!    min(size, 65,557) bytes. Every end record there is a candidate, read
//!    literally; each has up to two readings (shifted and absolute); each
//!    reading's central headers are walked by signature. The check fails when
//!    the headers found disagree with the record (count, size, overlap), when
//!    a header runs past end of file, when a local header or its data
//!    intersects an excluded region, when neither lookup finds a local header,
//!    or when a cap is reached. The directory a `ModelZip` provider parsed
//!    itself is exempt as [`OwnDirectory`] describes.
//! 3. Every read is charged to the provider's budget through the source; a
//!    cap or a budget refusal fails the check, never passes it.
//!
//! The view providers of MF3, MF5 and MF7 call [`check_excluded_regions`] with
//! their validated extent list and map [`ExcludedCheck::NotInert`] onto
//! `ViewCoverage::Partial { reason: NOT_INERT_REASON }`.

use super::head::{HEAD_LEN, HeadMagic, HeadVerdict, PE_SIGNATURE, classify_head};
use std::collections::BTreeMap;

use super::zip_tail::{
    CANDIDATE_CAP, CANDIDATE_RESERVE_BYTES, CENTRAL_DIR_CAP, EndRecord, HEADER_CAP, RangeReader, Reading, RecordKind,
    ScanStop, TAIL_LEN, WalkStop, counts_agree, end_records, local_ranges, lookup_offsets, readings, rebase,
    walk_by_signature,
};
use crate::budget::{Budget, Limit};
use crate::source::{ModelSource, SourceError};

/// The `Partial` reason of a view whose excluded regions are not inert.
pub const NOT_INERT_REASON: &str = "excluded region not inert";

/// Extents between two calls of [`Budget::check`] during the head pass.
const CHECK_EVERY: usize = 1024;
/// Memory reserved per header position remembered for the own directory.
const OWN_ENTRY_RESERVE_BYTES: u64 = 64;

/// The directory a `ModelZip` provider (`model-container`) parsed itself.
///
/// It is identified by its end record's position and its directory start (MF1-A),
/// never by the record's `cd_offset`. Only its entries are exempt: the check
/// walks it by signature and holds it to its record's count and size like
/// every other reading (audit R2-F1), so the exemption does not rest on
/// `model-container` and `model-unpack` (MF3) refusing a mismatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnDirectory {
    /// Position of the end record the provider used (`PK\x05\x06`, or
    /// `PK\x06\x06` for ZIP64).
    pub end_record: u64,
    /// Where the provider's directory starts.
    pub cd_start: u64,
}

/// Why the excluded regions are not inert.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotInert {
    /// An excluded extent starts with an executable, archive, script or pickle head.
    HeadMagic { extent_offset: u64, magic: HeadMagic },
    /// A zip entry located from the tail has its local header or data in an excluded region.
    ZipEntryInExcluded { end_record: u64, range: (u64, u64) },
    /// A zip entry located from the tail has no local header.
    ZipLocalHeaderMissing { end_record: u64, local_offset: u64 },
    /// A central header of a reading runs past end of file (or, for
    /// identification buffers, past the bytes held).
    CentralDirectoryMalformed { end_record: u64 },
    /// The headers a reading walked disagree with the record: count, size, or
    /// a header overlapping the record.
    CentralDirectoryMismatch { end_record: u64 },
    /// More than 1,024 distinct end-record candidates in the tail.
    EndRecordCandidateCap,
    /// The header cap (65,536 across readings) or a size cap (64 MiB) was reached.
    WalkCap,
    /// An extent lies outside the object or overflows.
    ExtentOutOfBounds { offset: u64, len: u64 },
    /// The provider's budget refused a read or an allocation.
    Budget(Limit),
}

/// Outcome of [`check_excluded_regions`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExcludedCheck {
    Inert,
    NotInert(NotInert),
}

struct SourceReader<'a> {
    src: &'a dyn ModelSource,
}

impl RangeReader for SourceReader<'_> {
    fn total_len(&self) -> u64 {
        self.src.len()
    }

    fn fill(&mut self, offset: u64, buf: &mut [u8]) -> Result<bool, SourceError> {
        self.src.read_exact_at(offset, buf).map(|()| true)
    }
}

/// Splits a source error: budget refusals fail the check, other errors go to the caller.
fn budget_or(e: SourceError) -> Result<ExcludedCheck, SourceError> {
    match e {
        SourceError::Limit(l) => Ok(ExcludedCheck::NotInert(NotInert::Budget(l))),
        other => Err(other),
    }
}

/// Sorted, merged copy of the extents, for intersection tests.
struct Merged {
    spans: Vec<(u64, u64)>,
}

impl Merged {
    fn new(extents: &[(u64, u64)]) -> Self {
        let mut spans: Vec<(u64, u64)> = extents
            .iter()
            .filter(|(_, len)| *len > 0)
            .map(|&(off, len)| (off, off.saturating_add(len)))
            .collect();
        spans.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::with_capacity(spans.len());
        for (start, end) in spans {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        Self { spans: merged }
    }

    /// Whether `[start, end)` intersects any span.
    fn intersects(&self, start: u64, end: u64) -> bool {
        if start >= end {
            return false;
        }
        // First span whose end lies after `start`.
        let i = self.spans.partition_point(|&(_, e)| e <= start);
        self.spans.get(i).is_some_and(|&(s, _)| s < end)
    }
}

/// Runs the head and tail checks of design 6.2.1.
///
/// They run over `excluded` (file
/// offset and length of every excluded extent: tensor extents, the
/// safetensors data area and each tensor in it, storage-member data, ONNX
/// `raw_data` payloads, `Npy` data). `own` is the directory a `ModelZip`
/// provider parsed itself ([`OwnDirectory`]): its entries are exempt but its
/// count and size must agree; every other reading is walked in full.
///
/// Budget refusals and caps yield [`NotInert`]; i/o errors and a changed
/// source are returned, and the provider reports the view as not complete.
pub fn check_excluded_regions(
    src: &dyn ModelSource,
    budget: &Budget,
    excluded: &[(u64, u64)],
    own: Option<OwnDirectory>,
) -> Result<ExcludedCheck, SourceError> {
    let size = src.len();
    for &(offset, len) in excluded {
        if offset.checked_add(len).is_none_or(|end| end > size) {
            return Ok(ExcludedCheck::NotInert(NotInert::ExtentOutOfBounds { offset, len }));
        }
    }
    if excluded.iter().all(|&(_, len)| len == 0) {
        return Ok(ExcludedCheck::Inert);
    }
    match head_pass(src, budget, excluded) {
        Ok(ExcludedCheck::Inert) => {}
        Ok(hit) => return Ok(hit),
        Err(e) => return budget_or(e),
    }
    match tail_pass(src, budget, excluded, own) {
        Ok(result) => Ok(result),
        Err(e) => budget_or(e),
    }
}

fn head_pass(src: &dyn ModelSource, budget: &Budget, excluded: &[(u64, u64)]) -> Result<ExcludedCheck, SourceError> {
    let size = src.len();
    let mut head = [0u8; HEAD_LEN];
    for (i, &(offset, len)) in excluded.iter().enumerate() {
        if i.is_multiple_of(CHECK_EVERY) {
            budget.check()?;
        }
        if len == 0 {
            continue;
        }
        // Up to 64 bytes, bounded only by the end of the object: a magic that
        // runs into the next extent still counts.
        let n = usize::try_from(size.saturating_sub(offset).min(HEAD_LEN as u64)).unwrap_or(HEAD_LEN);
        let buf = head.get_mut(..n).unwrap_or_default();
        src.read_exact_at(offset, buf)?;
        let magic = match classify_head(buf, len) {
            HeadVerdict::Inert => continue,
            HeadVerdict::Hit(m) => m,
            HeadVerdict::ConfirmPe { e_lfanew } => {
                let mut sig = [0u8; 4];
                let at = offset
                    .checked_add(e_lfanew)
                    .ok_or_else(|| SourceError::io("short read"))?;
                src.read_exact_at(at, &mut sig)?;
                if sig != PE_SIGNATURE {
                    continue;
                }
                HeadMagic::Pe
            }
        };
        return Ok(ExcludedCheck::NotInert(NotInert::HeadMagic {
            extent_offset: offset,
            magic,
        }));
    }
    Ok(ExcludedCheck::Inert)
}

/// Maps a stopped walk onto the check's outcome for the candidate at `end_record`.
fn stop_outcome(stop: WalkStop, end_record: u64) -> Result<NotInert, SourceError> {
    match stop {
        WalkStop::Cap => Ok(NotInert::WalkCap),
        WalkStop::Malformed | WalkStop::Unavailable | WalkStop::Halt => {
            Ok(NotInert::CentralDirectoryMalformed { end_record })
        }
        WalkStop::Source(e) => Err(e),
    }
}

/// A reading walked and its entries looked up.
#[derive(Debug, Clone, Copy)]
struct Walked {
    end: super::zip_tail::WalkEnd,
    /// Every header lies at a position the own reading visited.
    subset: bool,
}

/// State of one tail pass.
struct TailPass<'a, 's> {
    reader: SourceReader<'s>,
    budget: &'a Budget,
    merged: &'a Merged,
    headers_left: u64,
    /// Own reading: header position to the local header offset its parse used.
    own_locals: Option<BTreeMap<u64, u64>>,
}

impl TailPass<'_, '_> {
    /// Walks the own reading, holds it to its record's count and size (audit
    /// R2-F1), and remembers where its headers and local headers are.
    fn walk_own(&mut self, rec: &EndRecord, start: u64, base: i128) -> Result<Option<NotInert>, SourceError> {
        let mut locals = BTreeMap::new();
        let walked = walk_by_signature(
            &mut self.reader,
            start,
            &mut self.headers_left,
            Some(self.budget),
            false,
            |_, h| {
                if let Some(local) = rebase(h.local_raw, base) {
                    locals.insert(h.pos, local);
                }
                Ok(())
            },
        );
        match walked {
            Ok(end) if !counts_agree(rec, start, &end) => {
                Ok(Some(NotInert::CentralDirectoryMismatch { end_record: rec.pos }))
            }
            Ok(_) => {
                self.own_locals = Some(locals);
                Ok(None)
            }
            Err(stop) => stop_outcome(stop, rec.pos).map(Some),
        }
    }

    /// Walks the reading at `start` and looks up every header's local header
    /// at `raw` and `raw + delta`.
    fn walk_reading(
        &mut self,
        rec: &EndRecord,
        start: u64,
        delta: i128,
    ) -> Result<Result<Walked, NotInert>, SourceError> {
        let own = self.own_locals.as_ref();
        let merged = self.merged;
        let mut subset = own.is_some();
        // A hit on the local header the own parse used counts only if the
        // reading turns out not to be a subset of the own reading.
        let mut pending: Option<NotInert> = None;
        let mut found: Option<NotInert> = None;
        let walked = walk_by_signature(
            &mut self.reader,
            start,
            &mut self.headers_left,
            Some(self.budget),
            false,
            |r, h| {
                let own_local = own.and_then(|m| m.get(&h.pos).copied());
                if own_local.is_none() {
                    subset = false;
                }
                let mut any = false;
                for off in lookup_offsets(h.local_raw, delta).into_iter().flatten() {
                    let Some(ranges) = local_ranges(r, off, h.compressed)? else {
                        continue;
                    };
                    any = true;
                    if let Some(&range) = ranges.iter().find(|(s, e)| merged.intersects(*s, *e)) {
                        let why = NotInert::ZipEntryInExcluded {
                            end_record: rec.pos,
                            range,
                        };
                        if own_local == Some(off) {
                            pending.get_or_insert(why);
                        } else {
                            found = Some(why);
                            return Err(WalkStop::Halt);
                        }
                    }
                }
                if !any {
                    found = Some(NotInert::ZipLocalHeaderMissing {
                        end_record: rec.pos,
                        local_offset: h.local_raw,
                    });
                    return Err(WalkStop::Halt);
                }
                Ok(())
            },
        );
        if let Some(why) = found {
            return Ok(Err(why));
        }
        match walked {
            Ok(end) => match pending {
                Some(why) if !subset => Ok(Err(why)),
                _ => Ok(Ok(Walked { end, subset })),
            },
            Err(stop) => stop_outcome(stop, rec.pos).map(Err),
        }
    }
}

fn tail_pass(
    src: &dyn ModelSource,
    budget: &Budget,
    excluded: &[(u64, u64)],
    own: Option<OwnDirectory>,
) -> Result<ExcludedCheck, SourceError> {
    let size = src.len();
    let tail_len = size.min(TAIL_LEN);
    let tail_start = size.saturating_sub(tail_len);
    let _tail_reservation = budget.alloc(tail_len)?;
    let merged_bytes = u64::try_from(excluded.len()).unwrap_or(u64::MAX).saturating_mul(16);
    let _merged_reservation = budget.alloc(merged_bytes)?;
    let candidate_bytes = u64::try_from(CANDIDATE_CAP)
        .unwrap_or(u64::MAX)
        .saturating_mul(CANDIDATE_RESERVE_BYTES);
    let _candidate_reservation = budget.alloc(candidate_bytes)?;
    let mut tail = vec![0u8; usize::try_from(tail_len).unwrap_or(0)];
    src.read_exact_at(tail_start, &mut tail)?;
    let merged = Merged::new(excluded);

    let mut pass = TailPass {
        reader: SourceReader { src },
        budget,
        merged: &merged,
        headers_left: HEADER_CAP,
        own_locals: None,
    };
    let records = match end_records(&mut pass.reader, &tail, tail_start, Some(budget)) {
        Ok(records) => records,
        Err(ScanStop::CandidateCap) => return Ok(ExcludedCheck::NotInert(NotInert::EndRecordCandidateCap)),
        Err(ScanStop::Source(e)) => return Err(e),
    };

    // The own reading first: the subset rule needs its header positions.
    let mut own_target: Option<(EndRecord, Reading)> = None;
    if let Some(own) = own {
        'find: for rec in records.iter().filter(|r| r.pos == own.end_record) {
            for reading in readings(&mut pass.reader, rec)? {
                if reading.start == own.cd_start {
                    own_target = Some((*rec, reading));
                    break 'find;
                }
            }
        }
    }
    // Memory for the own header positions, held until the pass ends.
    let own_bytes = own_target.map_or(0, |(rec, _)| {
        (rec.cd_size / 46)
            .saturating_add(1)
            .min(HEADER_CAP)
            .saturating_mul(OWN_ENTRY_RESERVE_BYTES)
    });
    let _own_reservation = budget.alloc(own_bytes)?;
    if let Some((rec, reading)) = own_target
        && let Some(why) = pass.walk_own(&rec, reading.start, reading.base)?
    {
        return Ok(ExcludedCheck::NotInert(why));
    }
    let own_reading: Option<(u64, RecordKind, u64)> =
        own_target.map(|(rec, reading)| (rec.pos, rec.kind, reading.start));

    // Readings with the same (start, delta) are walked and charged once.
    let mut done: BTreeMap<(u64, i128), Walked> = BTreeMap::new();
    for rec in &records {
        budget.check()?;
        for reading in readings(&mut pass.reader, rec)? {
            if own_reading == Some((rec.pos, rec.kind, reading.start)) {
                continue;
            }
            if rec.cd_size > CENTRAL_DIR_CAP {
                return Ok(ExcludedCheck::NotInert(NotInert::WalkCap));
            }
            let key = (reading.start, rec.delta());
            let walked = if let Some(w) = done.get(&key) {
                *w
            } else {
                match pass.walk_reading(rec, reading.start, rec.delta())? {
                    Ok(w) => {
                        done.insert(key, w);
                        w
                    }
                    Err(why) => return Ok(ExcludedCheck::NotInert(why)),
                }
            };
            if !walked.subset && !counts_agree(rec, reading.start, &walked.end) {
                return Ok(ExcludedCheck::NotInert(NotInert::CentralDirectoryMismatch {
                    end_record: rec.pos,
                }));
            }
        }
    }
    Ok(ExcludedCheck::Inert)
}

#[cfg(test)]
mod fixtures;
#[cfg(test)]
mod reader_fixtures;
#[cfg(test)]
mod tail_tests;

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::budget::{BudgetLimits, StepCaps};
    use crate::detect::zip_tail::HEADER_CAP;
    use crate::source::SliceSource;
    use crate::testutil::{ZipBuilder, pe_stub};

    /// Inert script body; the only argument is the allow-listed marker.
    const MAIN_PY: &[u8] = b"print('prx-sd-test-marker')";

    fn budget() -> Arc<Budget> {
        Budget::new(BudgetLimits::from_engine_limits(
            Instant::now() + Duration::from_secs(60),
            256 << 20,
            0,
            StepCaps::DEFAULT,
        ))
    }

    fn check(file: &[u8], excluded: &[(u64, u64)]) -> ExcludedCheck {
        let b = budget();
        let src = SliceSource::new(file.to_vec(), "f").with_budget(Arc::clone(&b));
        check_excluded_regions(&src, &b, excluded, None).unwrap()
    }

    /// A model-shaped file: 256 bytes of header, then `extents` of 4 KiB
    /// pseudo-float data each, then `overlay`.
    fn model(extents: usize, overlay: &[u8]) -> (Vec<u8>, Vec<(u64, u64)>) {
        let mut file = vec![0x20u8; 256];
        let mut ext = Vec::new();
        for i in 0..extents {
            let start = file.len() as u64;
            let seed = u32::try_from(i).unwrap();
            let floats: Vec<u8> = (0..1024u32)
                .flat_map(|k| f32::from_bits(0x3C00_0000 + k + seed).to_le_bytes())
                .collect();
            file.extend_from_slice(&floats);
            ext.push((start, 4096));
        }
        file.extend_from_slice(overlay);
        (file, ext)
    }

    fn put(file: &mut [u8], at: u64, bytes: &[u8]) {
        let at = usize::try_from(at).unwrap();
        file.get_mut(at..at + bytes.len()).unwrap().copy_from_slice(bytes);
    }

    #[test]
    fn float_extents_are_inert() {
        let (file, ext) = model(4, b"");
        assert_eq!(check(&file, &ext), ExcludedCheck::Inert);
    }

    #[test]
    fn float_data_with_80_0n_head_stays_inert() {
        let (mut file, ext) = model(2, b"");
        let (start, _) = *ext.get(1).unwrap();
        put(&mut file, start, &[0x80, 0x02, 0xC3, 0x3F]);
        assert_eq!(check(&file, &ext), ExcludedCheck::Inert);
    }

    #[test]
    fn magic_at_extent_start_is_not_inert() {
        for (bytes, magic) in [
            (&b"\x7fELF\x02\x01\x01\x00"[..], HeadMagic::Elf),
            (b"PK\x03\x04", HeadMagic::ZipLocal),
            (b"PK\x01\x02", HeadMagic::ZipCentral),
            (b"#!/bin/sh\n", HeadMagic::Shebang),
            (
                &[0x80, 0x04, 0x95, 1, 0, 0, 0, 0, 0, 0, 0, b'N', b'.'][..],
                HeadMagic::Pickle,
            ),
            // Audit F-8: a long first argument, and a space after `#!`.
            (&[0x80, 0x04, 0x8c, 0xFF][..], HeadMagic::Pickle),
            (b"#! /bin/sh\n", HeadMagic::Shebang),
        ] {
            let (mut file, ext) = model(3, b"");
            let (start, _) = *ext.get(2).unwrap();
            put(&mut file, start, bytes);
            assert_eq!(
                check(&file, &ext),
                ExcludedCheck::NotInert(NotInert::HeadMagic {
                    extent_offset: start,
                    magic
                }),
                "{magic:?}"
            );
        }
    }

    #[test]
    fn pe_magic_at_extent_start_is_confirmed() {
        let (mut file, ext) = model(2, b"");
        let (start, _) = *ext.first().unwrap();
        put(&mut file, start, &pe_stub());
        assert_eq!(
            check(&file, &ext),
            ExcludedCheck::NotInert(NotInert::HeadMagic {
                extent_offset: start,
                magic: HeadMagic::Pe
            })
        );
        // `MZ` whose e_lfanew does not reach `PE\0\0` is not a PE.
        let (mut file, ext) = model(2, b"");
        let mut fake = pe_stub();
        fake.truncate(0x40);
        put(&mut file, start, &fake);
        assert_eq!(check(&file, &ext), ExcludedCheck::Inert);
    }

    #[test]
    fn zip_entries_in_excluded_extent_with_end_record_outside_are_not_inert() {
        // Local entries 64 bytes into the last extent (past the head check),
        // central directory and end record in the overlay.
        let (mut file, ext) = model(2, b"");
        let (start, len) = *ext.get(1).unwrap();
        let cd_at = file.len() as u64;
        let zip = ZipBuilder::new()
            .stored("__main__.py", MAIN_PY)
            .layout(start + 64, cd_at);
        assert!(64 + zip.locals.len() as u64 <= len);
        put(&mut file, start + 64, &zip.locals);
        file.extend_from_slice(&zip.central);
        let got = check(&file, &ext);
        assert!(
            matches!(got, ExcludedCheck::NotInert(NotInert::ZipEntryInExcluded { range: (s, _), .. }) if s == start + 64),
            "{got:?}"
        );
    }

    #[test]
    fn zip_with_entries_outside_extents_stays_inert() {
        // Positive control: the same archive wholly in the overlay.
        let (mut file, ext) = model(2, b"");
        let base = file.len() as u64;
        file.extend_from_slice(&ZipBuilder::new().stored("__main__.py", MAIN_PY).build_at(base));
        assert_eq!(check(&file, &ext), ExcludedCheck::Inert);
    }

    #[test]
    fn central_directory_head_in_extent_is_not_inert() {
        let (mut file, ext) = model(2, b"");
        let (start, _) = *ext.get(1).unwrap();
        put(&mut file, start, b"PK\x01\x02");
        assert_eq!(
            check(&file, &ext),
            ExcludedCheck::NotInert(NotInert::HeadMagic {
                extent_offset: start,
                magic: HeadMagic::ZipCentral
            })
        );
    }

    #[test]
    fn prepended_data_delta_base_checked() {
        // A zip built for offset 0 and appended unchanged: readers rebase by the
        // delta, so its entries lie in the overlay and the check passes...
        let (file, ext) = model(2, b"");
        let mut appended = file.clone();
        appended.extend_from_slice(&ZipBuilder::new().stored("__main__.py", MAIN_PY).build());
        assert_eq!(check(&appended, &ext), ExcludedCheck::Inert);

        // ...and when the rebased local header falls inside an extent, it fails.
        // Offsets are written for base 0 and a directory at `cd_pos - p`, so the
        // delta is `p` and the local header is found at `p`.
        let (start, _) = *ext.get(1).unwrap();
        let p = start + 100;
        let mut file = file;
        let cd_pos = file.len() as u64;
        let zip = ZipBuilder::new().stored("__main__.py", MAIN_PY).layout(0, cd_pos - p);
        put(&mut file, p, &zip.locals);
        file.extend_from_slice(&zip.central);
        let got = check(&file, &ext);
        assert!(
            matches!(got, ExcludedCheck::NotInert(NotInert::ZipEntryInExcluded { range: (s, _), .. }) if s == p),
            "{got:?}"
        );
    }

    #[test]
    fn entry_without_local_header_fails() {
        let (mut file, ext) = model(1, b"");
        let cd_at = file.len() as u64;
        // Local header claimed at offset 300 (inside the extent), but nothing written there.
        let zip = ZipBuilder::new().stored("x", b"y").layout(300, cd_at);
        file.extend_from_slice(&zip.central);
        let got = check(&file, &ext);
        assert!(
            matches!(
                got,
                ExcludedCheck::NotInert(NotInert::ZipLocalHeaderMissing { local_offset: 300, .. })
            ),
            "{got:?}"
        );
    }

    #[test]
    fn tail_walk_cap_exceeded_fails() {
        // 65,537 entries (ZIP64 end record), all outside the excluded extent.
        let (mut file, ext) = model(1, b"");
        let base = file.len() as u64;
        let mut zb = ZipBuilder::new().zip64();
        for _ in 0..=HEADER_CAP {
            zb = zb.stored("e", b"");
        }
        file.extend_from_slice(&zb.build_at(base));
        assert_eq!(check(&file, &ext), ExcludedCheck::NotInert(NotInert::WalkCap));

        // At the cap exactly, the walk completes.
        let (mut file, ext) = model(1, b"");
        let base = file.len() as u64;
        let mut zb = ZipBuilder::new().zip64();
        for _ in 0..HEADER_CAP {
            zb = zb.stored("e", b"");
        }
        file.extend_from_slice(&zb.build_at(base));
        assert_eq!(check(&file, &ext), ExcludedCheck::Inert);
    }

    #[test]
    fn own_central_directory_is_exempt() {
        // A ModelZip whose storage member data is excluded: its own directory is exempt.
        let zip = ZipBuilder::new()
            .stored("archive/data.pkl", b"\x80\x02}q\x00.")
            .stored("archive/data/0", &[0x3Cu8; 64])
            .layout_at(0);
        let mut file = zip.locals.clone();
        file.extend_from_slice(&zip.central);
        let ext = [*zip.data.get(1).unwrap()];
        let b = budget();
        let src = SliceSource::new(file, "m").with_budget(Arc::clone(&b));
        let (cd_start, cd_size) = zip.cd;
        let own = OwnDirectory {
            end_record: cd_start + cd_size,
            cd_start,
        };
        assert_eq!(own.end_record, zip.end_record);
        let got = check_excluded_regions(&src, &b, &ext, Some(own)).unwrap();
        assert_eq!(got, ExcludedCheck::Inert);
        let got = check_excluded_regions(&src, &b, &ext, None).unwrap();
        assert!(
            matches!(got, ExcludedCheck::NotInert(NotInert::ZipEntryInExcluded { .. })),
            "{got:?}"
        );
    }

    #[test]
    fn second_archive_in_storage_data_counts_despite_exemption() {
        // The exemption covers only the provider's own directory: another
        // consistent end record whose entries lie in storage data fails.
        let (mut file, ext) = model(1, b"");
        let (start, _) = *ext.first().unwrap();
        let cd_at = file.len() as u64;
        let inner = ZipBuilder::new()
            .stored("__main__.py", MAIN_PY)
            .layout(start + 64, cd_at);
        put(&mut file, start + 64, &inner.locals);
        file.extend_from_slice(&inner.central);
        let b = budget();
        let src = SliceSource::new(file, "m").with_budget(Arc::clone(&b));
        let elsewhere = OwnDirectory {
            end_record: 0,
            cd_start: 0,
        };
        let got = check_excluded_regions(&src, &b, &ext, Some(elsewhere)).unwrap();
        assert!(
            matches!(got, ExcludedCheck::NotInert(NotInert::ZipEntryInExcluded { .. })),
            "{got:?}"
        );
    }

    #[test]
    fn budget_refusal_fails_the_check() {
        let (file, ext) = model(2, b"");
        let b = Budget::new(BudgetLimits::from_engine_limits(
            Instant::now() + Duration::from_secs(60),
            256 << 20,
            70,
            StepCaps::DEFAULT,
        ));
        let src = SliceSource::new(file, "f").with_budget(Arc::clone(&b));
        let got = check_excluded_regions(&src, &b, &ext, None).unwrap();
        assert!(
            matches!(got, ExcludedCheck::NotInert(NotInert::Budget(Limit::InputBytes { .. }))),
            "{got:?}"
        );
    }

    #[test]
    fn extent_out_of_bounds_fails_and_empty_list_is_inert() {
        let (file, _) = model(1, b"");
        let len = file.len() as u64;
        assert_eq!(
            check(&file, &[(len - 10, 11)]),
            ExcludedCheck::NotInert(NotInert::ExtentOutOfBounds {
                offset: len - 10,
                len: 11
            })
        );
        assert_eq!(
            check(&file, &[(u64::MAX, 2)]),
            ExcludedCheck::NotInert(NotInert::ExtentOutOfBounds {
                offset: u64::MAX,
                len: 2
            })
        );
        assert_eq!(check(&file, &[]), ExcludedCheck::Inert);
    }

    #[test]
    fn merged_intersection() {
        let m = Merged::new(&[(10, 5), (12, 10), (40, 0), (50, 10)]);
        assert_eq!(m.spans, vec![(10, 22), (50, 60)]);
        assert!(m.intersects(21, 30));
        assert!(!m.intersects(22, 50));
        assert!(m.intersects(0, 11));
        assert!(!m.intersects(30, 30));
        assert!(m.intersects(55, 56));
        assert!(!m.intersects(60, 70));
    }
}
