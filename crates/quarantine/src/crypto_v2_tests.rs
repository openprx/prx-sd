//! Format-level tests of crypto v2 (P010 C0 design 4.3, 4.4): the frozen
//! `BoundMeta` vector, the segment arithmetic and the reader rules, on
//! synthetic bytes only.

use std::cell::Cell;
use std::io;
use std::path::PathBuf;
use std::rc::Rc;

use chrono::{DateTime, Utc};

use super::*;
use crate::vault::{CryptoSection, QuarantineMeta, SourceAttributes};

const MIB: usize = 1 << 20;

/// A fixed format-3 record.
fn record(path: &str, time: &str) -> QuarantineMeta {
    QuarantineMeta {
        original_path: PathBuf::from(path),
        threat_name: "T".to_string(),
        quarantine_time: DateTime::parse_from_rfc3339(time).unwrap().with_timezone(&Utc),
        sha256: "33".repeat(32),
        file_size: 0x0102_0304_0506_0708,
        nonce: None,
        format_version: 3,
        source: Some(SourceAttributes {
            uid: 1000,
            gid: 20,
            mode: 0o644,
            mtime: None,
        }),
        crypto: Some(CryptoSection::new([0x22; 32])),
        migrated_from: None,
    }
}

fn id() -> Uuid {
    Uuid::from_bytes([0x11; 16])
}

/// Synthetic content with a different byte at every position of a cycle.
fn content(len: usize) -> Vec<u8> {
    (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

fn sha(data: &[u8]) -> [u8; 32] {
    let mut hasher = Hasher::new();
    hasher.update(data);
    hasher.finish().unwrap()
}

/// Keys of one test seal from a fixed vault key.
fn entry_keys(salt: u8) -> EntryKeys {
    VaultKeys::derive(&[7u8; 32])
        .unwrap()
        .entry(&id(), &[salt; 32])
        .unwrap()
}

/// `content` sealed under `keys` and `bound`.
fn sealed(keys: &EntryKeys, bound: &[u8], content: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    seal_into(&mut out, keys, bound, content).unwrap();
    out
}

fn is_decrypt(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|c| c.downcast_ref::<CryptoError>() == Some(&CryptoError::Decrypt))
}

/// A reader that counts the bytes it hands out.
struct Counting<'a> {
    data: &'a [u8],
    read: Rc<Cell<usize>>,
}

impl io::Read for Counting<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.data.read(buf)?;
        self.read.set(self.read.get() + n);
        Ok(n)
    }
}

#[cfg(unix)]
#[test]
fn bound_meta_vector_frozen() {
    let meta = record("/q/x", "2026-01-02T03:04:05.000000006Z");
    let mut expected = Vec::new();
    expected.extend_from_slice(b"PRXSDVLT");
    expected.extend_from_slice(&[0x00, 0x03, 0x00, 0x01]);
    expected.extend_from_slice(&[0x11; 16]);
    expected.extend_from_slice(&[0x22; 32]);
    expected.extend_from_slice(&[0x33; 32]);
    expected.extend_from_slice(&[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
    expected.extend_from_slice(&[0x00, 0x04]);
    expected.extend_from_slice(b"/q/x");
    expected.extend_from_slice(&[0x01]);
    expected.extend_from_slice(&[0x00, 0x00, 0x03, 0xe8, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x01, 0xa4]);
    expected.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x69, 0x57, 0x35, 0xa5]);
    expected.extend_from_slice(&[0x00, 0x00, 0x00, 0x06]);
    expected.extend_from_slice(&[0x01, b'T']);
    assert_eq!(bound_meta(&id(), &meta).unwrap(), expected);
}

#[test]
fn bound_meta_time_floors_before_1970_and_zeroes_missing_source() {
    let mut meta = record("/q/x", "1969-12-31T23:59:59.5Z");
    meta.source = None;
    let bound = bound_meta(&id(), &meta).unwrap();
    let mut tail = vec![0x00];
    tail.extend_from_slice(&[0u8; 12]);
    tail.extend_from_slice(&[0xff; 8]);
    tail.extend_from_slice(&[0x1d, 0xcd, 0x65, 0x00]);
    tail.extend_from_slice(&[0x01, b'T']);
    assert!(bound.ends_with(&tail), "{bound:02x?}");
}

#[test]
fn bound_meta_needs_crypto_section_and_hex_sha256() {
    let mut meta = record("/q/x", "2026-01-02T03:04:05Z");
    meta.crypto = None;
    assert!(bound_meta(&id(), &meta).is_err());
    let mut meta = record("/q/x", "2026-01-02T03:04:05Z");
    meta.sha256 = "zz".repeat(32);
    assert!(bound_meta(&id(), &meta).is_err());
}

#[test]
fn vector_length_prefix_follows_rfc9420_boundaries() {
    for (len, prefix) in [
        (0usize, vec![0x00]),
        (63, vec![0x3f]),
        (64, vec![0x40, 0x40]),
        (16_383, vec![0x7f, 0xff]),
        (16_384, vec![0x80, 0x00, 0x40, 0x00]),
    ] {
        let mut out = Vec::new();
        put_vector(&mut out, &vec![0xaa; len]).unwrap();
        assert!(out.starts_with(&prefix), "{len}");
        assert_eq!(out.len(), prefix.len() + len, "{len}");
    }
}

#[test]
fn segment_count_and_sealed_len_follow_the_recorded_size() {
    assert_eq!(segment_count(0), 1);
    assert_eq!(segment_count(1), 1);
    assert_eq!(segment_count(SEGMENT_SIZE), 1);
    assert_eq!(segment_count(SEGMENT_SIZE + 1), 2);
    assert_eq!(segment_count(3 * SEGMENT_SIZE), 3);
    assert_eq!(sealed_len(0), Some(16));
    assert_eq!(sealed_len(SEGMENT_SIZE + 1), Some(SEGMENT_SIZE + 1 + 32));
    assert_eq!(sealed_len(u64::MAX), None);
}

#[test]
fn segment_nonce_is_base_xor_big_endian_index() {
    let base = [0xf0; 12];
    assert_eq!(segment_nonce(&base, 0), base);
    let one = [0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf1];
    assert_eq!(segment_nonce(&base, 1), one);
    let high = [0xf0, 0xf0, 0xf0, 0xf0, 0xf1, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf2];
    assert_eq!(segment_nonce(&base, 0x0100_0000_0000_0002), high);
}

#[test]
fn hex_round_trip_and_refusals() {
    let bytes = [0x00, 0x7f, 0x80, 0xff];
    assert_eq!(to_hex(&bytes), "007f80ff");
    assert_eq!(parse_hex::<4>("007f80ff"), Some(bytes));
    assert_eq!(parse_hex::<4>("007F80FF"), Some(bytes));
    assert_eq!(parse_hex::<4>("007f80f"), None);
    assert_eq!(parse_hex::<4>("007f80fg"), None);
    assert_eq!(parse_hex::<2>("\u{fc}00"), None);
}

#[test]
fn segmented_roundtrip_at_segment_boundaries() {
    let keys = entry_keys(1);
    for len in [0, 1, MIB - 1, MIB, MIB + 1, 2 * MIB + 17] {
        let data = content(len);
        let ct = sealed(&keys, b"bound", &data);
        let expected_len = sealed_len(len as u64).unwrap();
        assert_eq!(ct.len() as u64, expected_len, "{len}");
        let opened = open_from(ct.as_slice(), expected_len, &keys, b"bound", len as u64, &sha(&data)).unwrap();
        assert_eq!(opened, data, "{len}");
    }
}

#[test]
fn empty_file_roundtrip() {
    let keys = entry_keys(2);
    let ct = sealed(&keys, b"bound", b"");
    assert_eq!(ct.len(), 16, "an empty file is one segment of 0 bytes");
    let opened = open_from(ct.as_slice(), 16, &keys, b"bound", 0, &sha(b"")).unwrap();
    assert_eq!(opened, Vec::<u8>::new());
}

#[test]
fn e3_length_must_equal_bound_size() {
    let keys = entry_keys(3);
    let data = content(1000);
    let ct = sealed(&keys, b"bound", &data);
    for len in [ct.len() as u64 - 1, ct.len() as u64 + 1] {
        let read = Rc::new(Cell::new(0));
        let reader = Counting {
            data: &ct,
            read: Rc::clone(&read),
        };
        let err = open_from(reader, len, &keys, b"bound", 1000, &sha(&data)).unwrap_err();
        assert!(is_decrypt(&err), "{err:#}");
        assert_eq!(read.get(), 0, "refused before any read");
    }
}

#[test]
fn e3_trailing_bytes_refused() {
    let keys = entry_keys(4);
    let data = content(1000);
    let mut ct = sealed(&keys, b"bound", &data);
    let len = ct.len() as u64;
    ct.push(0);
    let err = open_from(ct.as_slice(), len, &keys, b"bound", 1000, &sha(&data)).unwrap_err();
    assert!(is_decrypt(&err), "{err:#}");
    assert!(format!("{err:#}").contains("trailing"), "{err:#}");
}

#[test]
fn truncated_segment_stream_refused() {
    let keys = entry_keys(5);
    let data = content(3 * MIB);
    let ct = sealed(&keys, b"bound", &data);
    // The first two segments, presented as a complete two-segment entry:
    // segment 1 was sealed with last = 0.
    let two = 2 * (MIB + 16);
    let head = ct.get(..two).unwrap();
    let prefix = data.get(..2 * MIB).unwrap();
    let err = open_from(head, two as u64, &keys, b"bound", 2 * MIB as u64, &sha(prefix)).unwrap_err();
    assert!(is_decrypt(&err), "{err:#}");
    assert!(format!("{err:#}").contains("authentication"), "{err:#}");
}

#[test]
fn reordered_segments_refused() {
    let keys = entry_keys(6);
    let data = content(3 * MIB);
    let ct = sealed(&keys, b"bound", &data);
    let seg = MIB + 16;
    let mut swapped = Vec::with_capacity(ct.len());
    swapped.extend_from_slice(ct.get(seg..2 * seg).unwrap());
    swapped.extend_from_slice(ct.get(..seg).unwrap());
    swapped.extend_from_slice(ct.get(2 * seg..).unwrap());
    let err = open_from(
        swapped.as_slice(),
        ct.len() as u64,
        &keys,
        b"bound",
        data.len() as u64,
        &sha(&data),
    )
    .unwrap_err();
    assert!(is_decrypt(&err), "{err:#}");
}

#[test]
fn other_bound_metadata_or_salt_refused() {
    let keys = entry_keys(7);
    let data = content(100);
    let ct = sealed(&keys, b"bound", &data);
    let len = ct.len() as u64;
    let err = open_from(ct.as_slice(), len, &keys, b"other", 100, &sha(&data)).unwrap_err();
    assert!(is_decrypt(&err), "{err:#}");
    let err = open_from(ct.as_slice(), len, &entry_keys(8), b"bound", 100, &sha(&data)).unwrap_err();
    assert!(is_decrypt(&err), "{err:#}");
}

#[test]
fn plaintext_released_only_with_matching_sha256() {
    let keys = entry_keys(9);
    let data = content(100);
    let ct = sealed(&keys, b"bound", &data);
    let err = open_from(ct.as_slice(), ct.len() as u64, &keys, b"bound", 100, &sha(b"other")).unwrap_err();
    assert!(is_decrypt(&err), "{err:#}");
    assert!(format!("{err:#}").contains("SHA-256"), "{err:#}");
}

#[test]
fn entry_keys_differ_per_salt_and_id() {
    let vault = VaultKeys::derive(&[7u8; 32]).unwrap();
    let a = vault.entry(&id(), &[1; 32]).unwrap();
    let b = vault.entry(&id(), &[2; 32]).unwrap();
    let c = vault.entry(&Uuid::from_bytes([0x12; 16]), &[1; 32]).unwrap();
    assert_ne!(a.base_nonce, b.base_nonce);
    assert_ne!(a.base_nonce, c.base_nonce);
    // A ciphertext sealed under one salt does not open under another.
    let ct = sealed(&a, b"bound", b"x");
    assert!(open_from(ct.as_slice(), 17, &b, b"bound", 1, &sha(b"x")).is_err());
}
