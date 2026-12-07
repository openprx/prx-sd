//! Synthetic, inert model-shaped files for the tail-check tests of amendment
//! MF1-A and for the reader-confirmation fixtures (design 6.2.1, 13.4).
//!
//! A file is 256 bytes of header (0x20), then 4 KiB extents of pseudo-float
//! data (the excluded regions), then an overlay in the view. The only script
//! body is `print('prx-sd-test-marker')`; nothing here runs anything.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{ExcludedCheck, NotInert, OwnDirectory, check_excluded_regions};
use crate::budget::{Budget, BudgetLimits, StepCaps};
use crate::source::SliceSource;
use crate::testutil::{MARKER, ZipBuilder, eocd, zip64_eocd, zip64_locator};

/// Inert `__main__.py` body; the only argument is the allow-listed marker.
pub const MAIN_PY: &[u8] = b"print('prx-sd-test-marker')";

pub fn len(v: &[u8]) -> u64 {
    u64::try_from(v.len()).unwrap()
}

pub fn budget() -> Arc<Budget> {
    Budget::new(BudgetLimits::from_engine_limits(
        Instant::now() + Duration::from_secs(120),
        256 << 20,
        0,
        StepCaps::DEFAULT,
    ))
}

pub fn check_with(file: &[u8], excluded: &[(u64, u64)], own: Option<OwnDirectory>) -> ExcludedCheck {
    let b = budget();
    let src = SliceSource::new(file.to_vec(), "f").with_budget(Arc::clone(&b));
    check_excluded_regions(&src, &b, excluded, own).unwrap()
}

pub fn check(file: &[u8], excluded: &[(u64, u64)]) -> ExcludedCheck {
    check_with(file, excluded, None)
}

/// Any outcome of the tail check that makes the view `Partial`.
pub const fn tail_not_inert(c: &ExcludedCheck) -> bool {
    matches!(
        c,
        ExcludedCheck::NotInert(
            NotInert::ZipEntryInExcluded { .. }
                | NotInert::ZipLocalHeaderMissing { .. }
                | NotInert::CentralDirectoryMalformed { .. }
                | NotInert::CentralDirectoryMismatch { .. }
                | NotInert::EndRecordCandidateCap
                | NotInert::WalkCap
        )
    )
}

pub const fn is_mismatch(c: &ExcludedCheck) -> bool {
    matches!(c, ExcludedCheck::NotInert(NotInert::CentralDirectoryMismatch { .. }))
}

pub const fn is_entry_in_excluded(c: &ExcludedCheck) -> bool {
    matches!(c, ExcludedCheck::NotInert(NotInert::ZipEntryInExcluded { .. }))
}

/// Header, then `extents` excluded extents of 4 KiB each.
pub fn model(extents: usize) -> (Vec<u8>, Vec<(u64, u64)>) {
    let mut file = vec![0x20u8; 256];
    let mut ext = Vec::new();
    for i in 0..extents {
        let start = len(&file);
        let seed = u32::try_from(i).unwrap();
        let floats: Vec<u8> = (0..1024u32)
            .flat_map(|k| f32::from_bits(0x3C00_0000 + k + seed).to_le_bytes())
            .collect();
        file.extend_from_slice(&floats);
        ext.push((start, 4096));
    }
    (file, ext)
}

pub fn put(file: &mut [u8], at: u64, bytes: &[u8]) {
    let at = usize::try_from(at).unwrap();
    file.get_mut(at..at + bytes.len()).unwrap().copy_from_slice(bytes);
}

/// Start of the second extent: payloads go 64 bytes into it, past the head check.
fn second_extent(ext: &[(u64, u64)]) -> u64 {
    ext.get(1).unwrap().0
}

/// Places `bytes` at `at` when that lies inside the file, else appends them
/// (callers pass the current length for "append").
fn place(file: &mut Vec<u8>, at: u64, bytes: &[u8]) {
    if at < len(file) {
        put(file, at, bytes);
    } else {
        assert_eq!(at, len(file));
        file.extend_from_slice(bytes);
    }
}

/// Files A, B and E: a benign entry and `__main__.py` in one directory in the
/// overlay, the record claiming `entries`. The payload lies 64 bytes into the
/// second extent or, for the control, in the overlay.
pub fn count_case(entries: u64, payload_in_extent: bool, zip64: bool) -> (Vec<u8>, Vec<(u64, u64)>) {
    let (mut file, ext) = model(2);
    let payload_at = if payload_in_extent {
        second_extent(&ext) + 64
    } else {
        len(&file)
    };
    let payload = ZipBuilder::new().stored("__main__.py", MAIN_PY).layout(payload_at, 0);
    place(&mut file, payload_at, &payload.locals);
    let benign_at = len(&file);
    let benign = ZipBuilder::new()
        .stored("readme.txt", MARKER.as_bytes())
        .layout(benign_at, 0);
    file.extend_from_slice(&benign.locals);
    let cd_at = len(&file);
    let mut headers = benign.headers;
    headers.extend_from_slice(&payload.headers);
    let cd_size = len(&headers);
    file.extend_from_slice(&headers);
    if zip64 {
        let z64_pos = len(&file);
        file.extend_from_slice(&zip64_eocd(entries, cd_size, cd_at));
        file.extend_from_slice(&zip64_locator(z64_pos));
        file.extend_from_slice(&eocd(
            u64::from(u16::MAX),
            u64::from(u32::MAX),
            u64::from(u32::MAX),
            b"",
        ));
    } else {
        file.extend_from_slice(&eocd(entries, cd_size, cd_at, b""));
    }
    (file, ext)
}

/// File C: one central header starting 4 bytes before the end record
/// (`cd_size = 4`); the rest of its fixed part and its name lie in the record
/// and its comment, so its local offset is chosen by the comment. The header's
/// compressed size is the record's `cd_offset` field, so a reader that
/// follows it reads into the record (zipimport is expected to refuse; the QA
/// run records what each reader does). The local offset names the payload
/// directly: 64 bytes into the second extent, or in the overlay for the
/// overlap-only variant.
pub fn overlap_case(payload_in_extent: bool) -> (Vec<u8>, Vec<(u64, u64)>) {
    let (mut file, ext) = model(2);
    let payload_at = if payload_in_extent {
        second_extent(&ext) + 64
    } else {
        len(&file)
    };
    let payload = ZipBuilder::new().stored("__main__.py", MAIN_PY).layout(payload_at, 0);
    place(&mut file, payload_at, &payload.locals);
    let mut comment = vec![0u8; 35];
    put(&mut comment, 2, &11u16.to_le_bytes()); // header name length
    put(&mut comment, 16, &u32::try_from(payload_at).unwrap().to_le_bytes()); // header local offset
    put(&mut comment, 20, b"__main__.py"); // header name
    file.extend_from_slice(b"PK\x01\x02");
    file.extend_from_slice(&eocd(1, 4, len(MAIN_PY), &comment));
    (file, ext)
}

/// A record whose single header starts `c` bytes before it (4 ≤ c ≤ 45),
/// filler and comment zero.
pub fn overlap_by(c: u64) -> (Vec<u8>, Vec<(u64, u64)>) {
    let (mut file, ext) = model(1);
    let start = len(&file);
    file.extend_from_slice(b"PK\x01\x02");
    file.extend_from_slice(&vec![0u8; usize::try_from(c - 4).unwrap()]);
    file.extend_from_slice(&eocd(1, c, start, &[0u8; 64]));
    (file, ext)
}

/// File D: local header, payload and central directory 64 bytes into the
/// second extent with absolute offsets; the end record in the overlay after
/// 64 bytes of padding, so the shifted reading finds nothing and only readers
/// that fall back to the absolute offset (Go, Info-ZIP, 7-Zip) list the entry.
/// The control puts the same structure in the overlay.
pub fn absolute_case(in_extent: bool) -> (Vec<u8>, Vec<(u64, u64)>) {
    let (mut file, ext) = model(2);
    let at = if in_extent {
        second_extent(&ext) + 64
    } else {
        len(&file)
    };
    let locals_len = len(&ZipBuilder::new().stored("__main__.py", MAIN_PY).layout(at, 0).locals);
    let zip = ZipBuilder::new()
        .stored("__main__.py", MAIN_PY)
        .layout(at, at + locals_len);
    let mut body = zip.locals;
    body.extend_from_slice(&zip.headers);
    place(&mut file, at, &body);
    file.extend_from_slice(&[0x20u8; 64]);
    file.extend_from_slice(&eocd(1, zip.cd.1, zip.cd.0, b""));
    (file, ext)
}

/// A plain archive holding `__main__.py`, appended to a two-extent model.
pub fn plain_control() -> (Vec<u8>, Vec<(u64, u64)>) {
    let (mut file, ext) = model(2);
    let base = len(&file);
    file.extend_from_slice(&ZipBuilder::new().stored("__main__.py", MAIN_PY).build_at(base));
    (file, ext)
}
