//! Tests of amendment MF1-A (design 6.2.1 item 2, E0 15.8 rule 2 (b)): every
//! end record, two readings, walks by signature, bounded candidates, and the
//! `ModelZip` exemption. Each must-fail case has its passing control.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::fixtures::{
    MAIN_PY, absolute_case, budget, check, check_with, count_case, is_entry_in_excluded, is_mismatch, len, model,
    overlap_by, overlap_case, plain_control, put, tail_not_inert,
};
use super::{ExcludedCheck, NotInert, OwnDirectory, check_excluded_regions};
use crate::budget::{Budget, BudgetLimits, Limit, StepCaps};
use crate::detect::zip_tail::{CANDIDATE_CAP, CANDIDATE_RESERVE_BYTES, TAIL_LEN};
use crate::source::SliceSource;
use crate::testutil::{MARKER, ZipBuilder, eocd, zip64_eocd, zip64_locator};

const PKL: &[u8] = b"\x80\x02}q\x00.";

fn second(ext: &[(u64, u64)]) -> u64 {
    ext.get(1).unwrap().0
}

#[test]
fn zip_entry_count_below_headers_makes_view_partial() {
    // The audit case: h2 `__main__.py` in a tensor extent, `entries = 1`.
    let (file, ext) = count_case(1, true, false);
    assert!(tail_not_inert(&check(&file, &ext)));
    // With every entry in the view, the count alone fails the check.
    let (file, ext) = count_case(1, false, false);
    assert!(is_mismatch(&check(&file, &ext)), "{:?}", check(&file, &ext));
    // Control: matching count, entries in the view.
    let (file, ext) = count_case(2, false, false);
    assert_eq!(check(&file, &ext), ExcludedCheck::Inert);
}

#[test]
fn zip_entry_count_zero_with_headers_makes_view_partial() {
    let (file, ext) = count_case(0, true, false);
    assert!(tail_not_inert(&check(&file, &ext)));
    let (file, ext) = count_case(0, false, false);
    assert!(is_mismatch(&check(&file, &ext)));
    let (file, ext) = count_case(2, false, false);
    assert_eq!(check(&file, &ext), ExcludedCheck::Inert);
}

#[test]
fn zip_central_header_overlapping_end_record_makes_view_partial() {
    let (file, ext) = overlap_case(true);
    assert!(is_entry_in_excluded(&check(&file, &ext)), "{:?}", check(&file, &ext));
    // The payload in the view: the header still overlaps the record.
    let (file, ext) = overlap_case(false);
    assert!(is_mismatch(&check(&file, &ext)), "{:?}", check(&file, &ext));
    // Every cd_size from 4 to 45 puts the only header across the record.
    for c in 4..=45 {
        let (file, ext) = overlap_by(c);
        assert!(
            tail_not_inert(&check(&file, &ext)),
            "cd_size {c}: {:?}",
            check(&file, &ext)
        );
    }
    let (file, ext) = plain_control();
    assert_eq!(check(&file, &ext), ExcludedCheck::Inert);
}

#[test]
fn zip_directory_size_mismatch_makes_view_partial() {
    let (base_file, ext) = model(2);
    let base = len(&base_file);
    let real = len(&ZipBuilder::new().stored("__main__.py", MAIN_PY).layout_at(base).headers);
    for size in [real - 1, real + 1, real + 46] {
        let mut file = base_file.clone();
        file.extend_from_slice(
            &ZipBuilder::new()
                .stored("__main__.py", MAIN_PY)
                .cd_size_field(size)
                .build_at(base),
        );
        assert!(
            is_mismatch(&check(&file, &ext)),
            "cd_size {size}: {:?}",
            check(&file, &ext)
        );
    }
    let mut file = base_file;
    file.extend_from_slice(&ZipBuilder::new().stored("__main__.py", MAIN_PY).build_at(base));
    assert_eq!(check(&file, &ext), ExcludedCheck::Inert);
}

#[test]
fn zip_absolute_base_directory_in_extent_makes_view_partial() {
    let (file, ext) = absolute_case(true);
    assert!(is_entry_in_excluded(&check(&file, &ext)), "{:?}", check(&file, &ext));
    let (file, ext) = absolute_case(false);
    assert_eq!(check(&file, &ext), ExcludedCheck::Inert);
}

/// A benign directory ends at the record (shifted reading); the record's
/// `cd_offset` names a second directory inside the second extent (absolute
/// reading). Both headers are 57 bytes, so both readings agree with the record.
fn beside_case(with_absolute_directory: bool) -> (Vec<u8>, Vec<(u64, u64)>) {
    let (mut file, ext) = model(2);
    let s2 = second(&ext);
    let mal_locals = ZipBuilder::new()
        .stored("__main__.py", MAIN_PY)
        .layout(s2 + 64, 0)
        .locals;
    let c = s2 + 64 + len(&mal_locals);
    let mal = ZipBuilder::new().stored("__main__.py", MAIN_PY).layout(s2 + 64, c);
    if with_absolute_directory {
        put(&mut file, s2 + 64, &mal.locals);
        put(&mut file, c, &mal.headers);
    }
    let o = len(&file);
    let benign_locals = ZipBuilder::new()
        .stored("readme0.txt", MARKER.as_bytes())
        .layout(o, 0)
        .locals;
    file.extend_from_slice(&benign_locals);
    let d = len(&file);
    // Shifted readers add delta = d - c to the raw offset: write raw = o - delta.
    let raw = o - (d - c);
    let benign = ZipBuilder::new()
        .stored("readme0.txt", MARKER.as_bytes())
        .layout(raw, 0);
    assert_eq!(benign.headers.len(), mal.headers.len());
    file.extend_from_slice(&benign.headers);
    file.extend_from_slice(&eocd(1, len(&benign.headers), c, b""));
    (file, ext)
}

#[test]
fn zip_absolute_base_beside_benign_shifted_directory_makes_view_partial() {
    let (file, ext) = beside_case(true);
    assert!(is_entry_in_excluded(&check(&file, &ext)), "{:?}", check(&file, &ext));
    let (file, ext) = beside_case(false);
    assert_eq!(check(&file, &ext), ExcludedCheck::Inert);
}

/// Directory right before the record with `cd_offset` written 50 lower
/// (delta 50); the header's raw offset names the payload, raw + 50 nothing.
fn raw_only_case(in_extent: bool) -> (Vec<u8>, Vec<(u64, u64)>) {
    let (mut file, ext) = model(2);
    let raw = if in_extent { second(&ext) + 64 } else { len(&file) };
    let zip = ZipBuilder::new().stored("__main__.py", MAIN_PY).layout(raw, 0);
    if in_extent {
        put(&mut file, raw, &zip.locals);
    } else {
        file.extend_from_slice(&zip.locals);
    }
    let d = len(&file);
    file.extend_from_slice(&zip.headers);
    file.extend_from_slice(&eocd(1, len(&zip.headers), d - 50, b""));
    (file, ext)
}

#[test]
fn zip_local_header_found_only_at_raw_offset_is_checked() {
    let (file, ext) = raw_only_case(true);
    assert!(is_entry_in_excluded(&check(&file, &ext)), "{:?}", check(&file, &ext));
    let (file, ext) = raw_only_case(false);
    assert_eq!(check(&file, &ext), ExcludedCheck::Inert);
}

#[test]
fn zip64_count_mismatch_makes_view_partial() {
    let (file, ext) = count_case(1, true, true);
    assert!(tail_not_inert(&check(&file, &ext)));
    let (file, ext) = count_case(1, false, true);
    assert!(is_mismatch(&check(&file, &ext)), "{:?}", check(&file, &ext));
    let (file, ext) = count_case(3, false, true);
    assert!(is_mismatch(&check(&file, &ext)));
    let (file, ext) = count_case(2, false, true);
    assert_eq!(check(&file, &ext), ExcludedCheck::Inert);
}

/// A benign ZIP64 archive in the overlay whose classic record carries literal
/// fields pointing at a directory inside the second extent (zipimport before
/// Python 3.13 reads only the classic record).
fn classic_literal_case(literal: bool) -> (Vec<u8>, Vec<(u64, u64)>) {
    let (mut file, ext) = model(2);
    let s2 = second(&ext);
    let locals_len = len(&ZipBuilder::new()
        .stored("__main__.py", MAIN_PY)
        .layout(s2 + 64, 0)
        .locals);
    let mal = ZipBuilder::new()
        .stored("__main__.py", MAIN_PY)
        .layout(s2 + 64, s2 + 64 + locals_len);
    put(&mut file, s2 + 64, &mal.locals);
    put(&mut file, mal.cd.0, &mal.headers);
    let base = len(&file);
    let mut benign = ZipBuilder::new().stored("readme.txt", MARKER.as_bytes()).zip64();
    if literal {
        benign = benign.classic_fields(1, mal.cd.1, mal.cd.0);
    }
    file.extend_from_slice(&benign.build_at(base));
    (file, ext)
}

#[test]
fn zip64_backed_classic_record_read_literally_makes_view_partial() {
    let (file, ext) = classic_literal_case(true);
    assert!(is_entry_in_excluded(&check(&file, &ext)), "{:?}", check(&file, &ext));
    let (file, ext) = classic_literal_case(false);
    assert_eq!(check(&file, &ext), ExcludedCheck::Inert);
}

/// A ZIP64 `ModelZip` whose classic record carries real values (delta 76),
/// storage data excluded; the provider's own directory is the ZIP64 reading.
fn model_zip64(first_name: &str) -> (Vec<u8>, Vec<(u64, u64)>, OwnDirectory, u64) {
    let l = ZipBuilder::new()
        .stored(first_name, PKL)
        .stored("archive/data/0", &[0x3Cu8; 64])
        .zip64()
        .classic_real()
        .layout_at(0);
    let first_header_len = 46 + len(first_name.as_bytes());
    let mut file = l.locals;
    file.extend_from_slice(&l.central);
    let own = OwnDirectory {
        end_record: l.end_record,
        cd_start: l.cd.0,
    };
    (file, vec![*l.data.get(1).unwrap()], own, first_header_len)
}

#[test]
fn zip64_model_zip_classic_record_stays_complete() {
    let (file, ext, own, _) = model_zip64("archive/data.pkl");
    assert_eq!(check_with(&file, &ext, Some(own)), ExcludedCheck::Inert);
    // Without the exemption the storage data in the directory fails the check.
    assert!(is_entry_in_excluded(&check_with(&file, &ext, None)));

    // First central header of exactly 76 bytes: the classic record's shifted
    // reading starts at the second header, a subset of the own reading.
    let (file, ext, own, first) = model_zip64("archive/aaaaaaaaaaaaaaaaaaaaaa");
    assert_eq!(first, 76);
    assert_eq!(check_with(&file, &ext, Some(own)), ExcludedCheck::Inert);
    assert!(is_entry_in_excluded(&check_with(&file, &ext, None)));
}

#[test]
fn zip64_archive_walked_once_within_entry_cap() {
    // 40,000 entries: the ZIP64 record is found at the locator's pointer and
    // directly before the locator, kept once and walked once (twice would
    // exceed the 65,536-header cap); the classic record's escapes give no reading.
    let (mut file, ext) = model(1);
    let base = len(&file);
    let mut zb = ZipBuilder::new().zip64();
    for _ in 0..40_000 {
        zb = zb.stored("e", b"");
    }
    file.extend_from_slice(&zb.build_at(base));
    assert_eq!(check(&file, &ext), ExcludedCheck::Inert);
}

/// A benign archive and one with `__main__.py`, each with its own record, in
/// either order.
fn two_archives(malicious_first: bool, payload_in_extent: bool) -> (Vec<u8>, Vec<(u64, u64)>) {
    let (mut file, ext) = model(2);
    let s2 = second(&ext);
    let add_benign = |file: &mut Vec<u8>| {
        let base = len(file);
        file.extend_from_slice(&ZipBuilder::new().stored("readme.txt", MARKER.as_bytes()).build_at(base));
    };
    let add_malicious = |file: &mut Vec<u8>| {
        let at = if payload_in_extent { s2 + 64 } else { len(file) };
        let locals = ZipBuilder::new().stored("__main__.py", MAIN_PY).layout(at, 0).locals;
        if payload_in_extent {
            put(file, at, &locals);
        } else {
            file.extend_from_slice(&locals);
        }
        let cd = len(file);
        file.extend_from_slice(&ZipBuilder::new().stored("__main__.py", MAIN_PY).layout(at, cd).central);
    };
    if malicious_first {
        add_malicious(&mut file);
        add_benign(&mut file);
    } else {
        add_benign(&mut file);
        add_malicious(&mut file);
    }
    (file, ext)
}

#[test]
fn every_end_record_walked_in_either_order() {
    for malicious_first in [false, true] {
        let (file, ext) = two_archives(malicious_first, true);
        assert!(is_entry_in_excluded(&check(&file, &ext)), "{malicious_first}");
        let (file, ext) = two_archives(malicious_first, false);
        assert_eq!(check(&file, &ext), ExcludedCheck::Inert, "{malicious_first}");
    }
}

#[test]
fn empty_zip_record_without_reading_is_ignored() {
    for record in [eocd(0, 0, 0, b""), eocd(0, 0, 12_345, b""), eocd(0, 46, 300, b"")] {
        let (mut file, ext) = model(1);
        file.extend_from_slice(&record);
        assert_eq!(check(&file, &ext), ExcludedCheck::Inert);
    }
}

#[test]
fn end_record_candidates_over_cap_make_view_partial() {
    let (mut file, ext) = model(1);
    for _ in 0..CANDIDATE_CAP {
        file.extend_from_slice(&eocd(0, 0, 0, b""));
    }
    assert_eq!(check(&file, &ext), ExcludedCheck::Inert);
    file.extend_from_slice(&eocd(0, 0, 0, b""));
    assert_eq!(
        check(&file, &ext),
        ExcludedCheck::NotInert(NotInert::EndRecordCandidateCap)
    );
}

fn run(file: Vec<u8>, ext: &[(u64, u64)], b: &Arc<Budget>) -> ExcludedCheck {
    let src = SliceSource::new(file, "f").with_budget(Arc::clone(b));
    check_excluded_regions(&src, b, ext, None).unwrap()
}

#[test]
fn end_record_scan_budget_refusal_makes_view_partial() {
    let limits = |memory: u64, input: u64| {
        BudgetLimits::from_engine_limits(
            Instant::now() + Duration::from_secs(60),
            memory,
            input,
            StepCaps::DEFAULT,
        )
    };

    // A check during the scan refuses (the head pass made the first check).
    let (mut file, ext) = model(1);
    file.extend_from_slice(&ZipBuilder::new().stored("a", b"b").build_at(len(&file)));
    let counter = AtomicU64::new(0);
    let b = Budget::new(limits(256 << 20, 0)).with_check_hook(Box::new(move || {
        if counter.fetch_add(1, Ordering::Relaxed) >= 1 {
            Err(Limit::Cancelled)
        } else {
            Ok(())
        }
    }));
    assert_eq!(
        run(file.clone(), &ext, &b),
        ExcludedCheck::NotInert(NotInert::Budget(Limit::Cancelled))
    );
    assert_eq!(run(file, &ext, &budget()), ExcludedCheck::Inert);

    // The scan checks at least every 4,096 tail bytes: a 64 KiB tail checks 17 times or more.
    let (file, ext) = model(17);
    let calls = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&calls);
    let b = Budget::new(limits(256 << 20, 0)).with_check_hook(Box::new(move || {
        counter.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }));
    assert_eq!(run(file, &ext, &b), ExcludedCheck::Inert);
    assert!(
        calls.load(Ordering::Relaxed) >= 18, // one in the head pass, 17 in the tail scan
        "{}",
        calls.load(Ordering::Relaxed)
    );

    // Every ZIP64 record read is charged: the input cap admits the head and
    // tail reads but not the 56 bytes the locator asks for.
    let (mut file, ext) = model(1);
    file.extend_from_slice(&zip64_locator(0));
    let size = len(&file);
    let b = Budget::new(limits(256 << 20, 64 + size + 10));
    assert_eq!(
        run(file.clone(), &ext, &b),
        ExcludedCheck::NotInert(NotInert::Budget(Limit::InputBytes {
            limit_bytes: 64 + size + 10
        }))
    );
    assert_eq!(run(file, &ext, &budget()), ExcludedCheck::Inert);

    // The candidate set is reserved before the scan.
    let (file, ext) = model(1);
    let size = len(&file);
    let reserve = u64::try_from(CANDIDATE_CAP).unwrap() * CANDIDATE_RESERVE_BYTES;
    let b = Budget::new(limits(size + 16 + reserve - 1, 0));
    assert!(matches!(
        run(file.clone(), &ext, &b),
        ExcludedCheck::NotInert(NotInert::Budget(Limit::Memory { .. }))
    ));
    let b = Budget::new(limits(size + 16 + reserve, 0));
    assert_eq!(run(file, &ext, &b), ExcludedCheck::Inert);
}

#[test]
fn end_record_dedupe_is_not_quadratic() {
    // About 3,000 ZIP64 locators all pointing at one record.
    let (mut file, ext) = model(1);
    let z64 = len(&file);
    file.extend_from_slice(&zip64_eocd(0, 0, 0));
    for _ in 0..3_000 {
        file.extend_from_slice(&zip64_locator(z64));
    }
    // Work, not wall time (audit R2-F3): at most two 56-byte record reads per
    // locator besides the head, the tail and the two 4-byte reading probes.
    let b = budget();
    assert_eq!(run(file.clone(), &ext, &b), ExcludedCheck::Inert);
    assert!(
        b.bytes_read() <= 64 + len(&file) + 2 * 3_000 * 56 + 8,
        "{}",
        b.bytes_read()
    );

    // A tail packed with classic records stops at the candidate cap.
    let (mut file, ext) = model(1);
    for _ in 0..2_900 {
        file.extend_from_slice(&eocd(0, 0, 0, b""));
    }
    let b = budget();
    assert_eq!(
        run(file, &ext, &b),
        ExcludedCheck::NotInert(NotInert::EndRecordCandidateCap)
    );
    // Nothing is read beyond the head and the tail.
    assert!(b.bytes_read() <= 64 + TAIL_LEN, "{}", b.bytes_read());
}

/// A `ModelZip` whose storage data (256 bytes) is excluded, with an optional
/// uncounted central header after its own directory naming a local header
/// written 64 bytes into that data, and the record fields given.
fn own_with(extra: bool, entries: u64, cd_size_delta: u64) -> (Vec<u8>, Vec<(u64, u64)>, OwnDirectory) {
    let l = ZipBuilder::new()
        .stored("archive/data.pkl", PKL)
        .stored("archive/data/0", &[0x3Cu8; 256])
        .layout_at(0);
    let (data, data_len) = *l.data.get(1).unwrap();
    let hidden = ZipBuilder::new().stored("m.py", MAIN_PY).layout(data + 64, 0);
    let mut file = l.locals.clone();
    if extra {
        put(&mut file, data + 64, &hidden.locals);
    }
    file.extend_from_slice(&l.headers);
    if extra {
        file.extend_from_slice(&hidden.headers);
    }
    let end_record = len(&file);
    file.extend_from_slice(&eocd(entries, l.cd.1 + cd_size_delta, l.cd.0, b""));
    let own = OwnDirectory {
        end_record,
        cd_start: l.cd.0,
    };
    (file, vec![(data, data_len)], own)
}

#[test]
fn own_reading_is_held_to_its_count_and_size() {
    // Audit R2-F1: the exempt directory still has to agree with its record.
    // An uncounted header hidden after the own directory:
    let (file, ext, own) = own_with(true, 2, 0);
    assert_eq!(
        check_with(&file, &ext, Some(own)),
        ExcludedCheck::NotInert(NotInert::CentralDirectoryMismatch {
            end_record: own.end_record
        })
    );
    assert!(tail_not_inert(&check_with(&file, &ext, None)));
    // A count below the headers, and a size above them:
    for (entries, cd_size_delta) in [(1, 0), (3, 0), (2, 1)] {
        let (file, ext, own) = own_with(false, entries, cd_size_delta);
        assert_eq!(
            check_with(&file, &ext, Some(own)),
            ExcludedCheck::NotInert(NotInert::CentralDirectoryMismatch {
                end_record: own.end_record
            }),
            "{entries} {cd_size_delta}"
        );
    }
    // Control: matching count and size, storage data exempt.
    let (file, ext, own) = own_with(false, 2, 0);
    assert_eq!(check_with(&file, &ext, Some(own)), ExcludedCheck::Inert);
    assert!(is_entry_in_excluded(&check_with(&file, &ext, None)));
}

#[test]
fn central_header_past_eof_is_malformed_not_io_error() {
    // The record's cd_offset names a `PK\x01\x02` in its own comment, 10 bytes
    // before end of file: the fixed part runs past it.
    let (mut file, ext) = model(1);
    let p = len(&file);
    let mut comment = b"PK\x01\x02".to_vec();
    comment.extend_from_slice(&[0u8; 6]);
    file.extend_from_slice(&eocd(1, 46, p + 22, &comment));
    assert_eq!(
        check(&file, &ext),
        ExcludedCheck::NotInert(NotInert::CentralDirectoryMalformed { end_record: p })
    );

    // Fixed part inside, name running past end of file.
    let (mut file, ext) = model(1);
    let p = len(&file);
    let mut comment = b"PK\x01\x02".to_vec();
    comment.extend_from_slice(&[0u8; 42]);
    put(&mut comment, 28, &1000u16.to_le_bytes());
    file.extend_from_slice(&eocd(1, 46, p + 22, &comment));
    assert_eq!(
        check(&file, &ext),
        ExcludedCheck::NotInert(NotInert::CentralDirectoryMalformed { end_record: p })
    );

    let (file, ext) = plain_control();
    assert_eq!(check(&file, &ext), ExcludedCheck::Inert);
}

/// A `ModelZip` written for offset 0 behind 100 bytes of prefix (delta 100),
/// its storage data excluded.
fn prefixed_model_zip() -> (Vec<u8>, Vec<(u64, u64)>, u64, u64, u64) {
    let l = ZipBuilder::new()
        .stored("archive/data.pkl", PKL)
        .stored("archive/data/0", &[0x3Cu8; 64])
        .layout_at(0);
    let mut file = vec![0x20u8; 100];
    file.extend_from_slice(&l.locals);
    file.extend_from_slice(&l.central);
    let (data, data_len) = *l.data.get(1).unwrap();
    (
        file,
        vec![(data + 100, data_len)],
        l.end_record + 100,
        l.cd.0 + 100,
        l.cd.0,
    )
}

#[test]
fn model_zip_exemption_keyed_on_end_record_position() {
    let (file, ext, end_record, cd_start, cd_offset_field) = prefixed_model_zip();
    let own = OwnDirectory { end_record, cd_start };
    assert_eq!(check_with(&file, &ext, Some(own)), ExcludedCheck::Inert);
    // Keyed on the record's cd_offset instead of the directory start: no exemption.
    let by_offset = OwnDirectory {
        end_record,
        cd_start: cd_offset_field,
    };
    assert!(is_entry_in_excluded(&check_with(&file, &ext, Some(by_offset))));
    // Another end-record position: no exemption.
    let elsewhere = OwnDirectory {
        end_record: end_record + 1,
        cd_start,
    };
    assert!(is_entry_in_excluded(&check_with(&file, &ext, Some(elsewhere))));
    assert!(is_entry_in_excluded(&check_with(&file, &ext, None)));
}

#[test]
fn model_zip_other_base_of_own_record_is_walked() {
    // A ModelZip written for offset 0 behind a 4,352-byte model prefix. Its
    // record's absolute reading (cd_offset = 160) lands in the prefix header,
    // where a second directory names a payload inside the prefix's extent.
    let l = ZipBuilder::new()
        .stored("archive/data.pkl", PKL)
        .stored("archive/data/0", &[0x3Cu8; 64])
        .layout_at(0);
    assert_eq!(l.cd.0, 160);
    let build = |with_other: bool| {
        let (mut file, mut ext) = model(1);
        let prefix = len(&file);
        if with_other {
            let payload = ZipBuilder::new().stored("m.py", MAIN_PY).layout(320, 0);
            put(&mut file, 160, &payload.headers);
            put(&mut file, 320, &payload.locals);
        }
        file.extend_from_slice(&l.locals);
        file.extend_from_slice(&l.central);
        let (data, data_len) = *l.data.get(1).unwrap();
        ext.push((data + prefix, data_len));
        let own = OwnDirectory {
            end_record: l.end_record + prefix,
            cd_start: l.cd.0 + prefix,
        };
        (file, ext, own)
    };
    let (file, ext, own) = build(true);
    assert!(
        is_entry_in_excluded(&check_with(&file, &ext, Some(own))),
        "{:?}",
        check_with(&file, &ext, Some(own))
    );
    let (file, ext, own) = build(false);
    assert_eq!(check_with(&file, &ext, Some(own)), ExcludedCheck::Inert);
}
