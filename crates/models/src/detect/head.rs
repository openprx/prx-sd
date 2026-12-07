//! Head classes of design 6.2.1 item 1 (E0 15.8 rule 2 (a)): the byte
//! conditions under which the start of an excluded extent is not inert.
//!
//! Each class carries the confirmation the design requires so that float and
//! integer weights do not match by chance: ELF class and data bytes, the fat
//! Mach-O architecture count, PE through `e_lfanew` and `PE\0\0` (confirmed
//! by the caller with one more read), gzip method and flags, the bzip2 block
//! magic, and three valid pickle opcodes after `80 02`..`80 05`.

use super::pickle_ops::{framed_long_argument_end, is_framed_pickle_head};

/// Bytes read at the start of every excluded extent.
pub const HEAD_LEN: usize = 64;

/// A recognised head.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HeadMagic {
    Elf,
    MachO,
    MachOFat,
    Pe,
    ZipLocal,
    ZipCentral,
    ZipEnd,
    SevenZip,
    Rar,
    Gzip,
    Bzip2,
    Xz,
    Cab,
    Shebang,
    Batch,
    Html,
    Php,
    Pickle,
}

/// The class of a [`HeadMagic`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HeadClass {
    Executable,
    Archive,
    Script,
    Pickle,
}

impl HeadMagic {
    pub const fn class(self) -> HeadClass {
        match self {
            Self::Elf | Self::MachO | Self::MachOFat | Self::Pe => HeadClass::Executable,
            Self::ZipLocal
            | Self::ZipCentral
            | Self::ZipEnd
            | Self::SevenZip
            | Self::Rar
            | Self::Gzip
            | Self::Bzip2
            | Self::Xz
            | Self::Cab => HeadClass::Archive,
            Self::Shebang | Self::Batch | Self::Html | Self::Php => HeadClass::Script,
            Self::Pickle => HeadClass::Pickle,
        }
    }
}

/// Outcome of [`classify_head`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadVerdict {
    Inert,
    Hit(HeadMagic),
    /// `MZ` with `e_lfanew` inside the extent: a PE only when the 4 bytes at
    /// `e_lfanew` (relative to the extent start) are `PE\0\0`.
    ConfirmPe {
        e_lfanew: u64,
    },
}

const fn script_start(head: &[u8]) -> Option<HeadMagic> {
    // At most 3 bytes of UTF-8 BOM before the script start.
    let body = match head {
        [0xEF, 0xBB, 0xBF, rest @ ..] => rest,
        _ => head,
    };
    // `#!` then the interpreter path; Linux skips spaces and tabs before it
    // (`#! /bin/sh`, audit F-8).
    if let [b'#', b'!', rest @ ..] = body {
        let mut path = rest;
        while let [b' ' | b'\t', tail @ ..] = path {
            path = tail;
        }
        if let [b'/', ..] = path {
            return Some(HeadMagic::Shebang);
        }
    }
    if starts_with_ci(body, b"@echo") {
        return Some(HeadMagic::Batch);
    }
    if starts_with_ci(body, b"<script") || starts_with_ci(body, b"<html") || starts_with_ci(body, b"<hta:") {
        return Some(HeadMagic::Html);
    }
    if starts_with_ci(body, b"<?php") {
        return Some(HeadMagic::Php);
    }
    None
}

/// ASCII case-insensitive prefix test.
const fn starts_with_ci(hay: &[u8], needle: &[u8]) -> bool {
    let mut h = hay;
    let mut n = needle;
    loop {
        match (n, h) {
            ([], _) => return true,
            (_, []) => return false,
            ([nc, nrest @ ..], [hc, hrest @ ..]) => {
                if !hc.eq_ignore_ascii_case(nc) {
                    return false;
                }
                n = nrest;
                h = hrest;
            }
        }
    }
}

/// Classifies the first bytes of an excluded extent of `extent_len` bytes.
/// `head` holds up to [`HEAD_LEN`] bytes from the extent start (fewer only at
/// the end of the file).
pub fn classify_head(head: &[u8], extent_len: u64) -> HeadVerdict {
    let hit = match head {
        [0x7F, b'E', b'L', b'F', 1 | 2, 1 | 2, ..] => Some(HeadMagic::Elf),
        [0xFE, 0xED, 0xFA, 0xCE | 0xCF, ..] | [0xCE | 0xCF, 0xFA, 0xED, 0xFE, ..] => Some(HeadMagic::MachO),
        [0xCA, 0xFE, 0xBA, 0xBE, a, b, c, d, ..] if matches!(u32::from_be_bytes([*a, *b, *c, *d]), 1..=30) => {
            Some(HeadMagic::MachOFat)
        }
        [b'P', b'K', 3, 4, ..] => Some(HeadMagic::ZipLocal),
        [b'P', b'K', 1, 2, ..] => Some(HeadMagic::ZipCentral),
        [b'P', b'K', 5, 6, ..] => Some(HeadMagic::ZipEnd),
        [b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C, ..] => Some(HeadMagic::SevenZip),
        [b'R', b'a', b'r', b'!', 0x1A, 0x07, ..] => Some(HeadMagic::Rar),
        [0x1F, 0x8B, 0x08, flags, ..] if *flags < 0x20 => Some(HeadMagic::Gzip),
        [b'B', b'Z', b'h', b'1'..=b'9', 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, ..] => Some(HeadMagic::Bzip2),
        [0xFD, b'7', b'z', b'X', b'Z', 0x00, ..] => Some(HeadMagic::Xz),
        [b'M', b'S', b'C', b'F', 0, 0, 0, 0, ..] => Some(HeadMagic::Cab),
        _ => None,
    };
    if let Some(m) = hit {
        return HeadVerdict::Hit(m);
    }
    if let Some(m) = script_start(head) {
        return HeadVerdict::Hit(m);
    }
    // Three valid opcodes, or a first opcodes run ending in a length-prefixed
    // argument that is longer than the window but inside the extent (audit
    // F-8; its false-positive rate on float data is measured in MF15).
    if is_framed_pickle_head(head, 3) || framed_long_argument_end(head).is_some_and(|end| end <= extent_len) {
        return HeadVerdict::Hit(HeadMagic::Pickle);
    }
    if let [b'M', b'Z', ..] = head
        && let Some(raw) = head.get(0x3C..0x40).and_then(|s| <[u8; 4]>::try_from(s).ok())
    {
        let e_lfanew = u64::from(u32::from_le_bytes(raw));
        if e_lfanew.checked_add(4).is_some_and(|end| end <= extent_len) {
            return HeadVerdict::ConfirmPe { e_lfanew };
        }
    }
    HeadVerdict::Inert
}

/// The bytes that confirm a PE at `e_lfanew`.
pub const PE_SIGNATURE: [u8; 4] = *b"PE\0\0";

#[cfg(test)]
mod tests {
    use super::*;

    fn pad(prefix: &[u8]) -> Vec<u8> {
        let mut v = prefix.to_vec();
        v.resize(HEAD_LEN, 0x11);
        v
    }

    fn hit(prefix: &[u8]) -> Option<HeadMagic> {
        match classify_head(&pad(prefix), 1 << 20) {
            HeadVerdict::Hit(m) => Some(m),
            _ => None,
        }
    }

    #[test]
    fn executables_with_confirmations() {
        assert_eq!(hit(b"\x7fELF\x02\x01"), Some(HeadMagic::Elf));
        assert_eq!(hit(b"\x7fELF\x03\x01"), None);
        assert_eq!(hit(b"\x7fELF\x01\x00"), None);
        assert_eq!(hit(&[0xFE, 0xED, 0xFA, 0xCF]), Some(HeadMagic::MachO));
        assert_eq!(hit(&[0xCE, 0xFA, 0xED, 0xFE]), Some(HeadMagic::MachO));
        assert_eq!(hit(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 2]), Some(HeadMagic::MachOFat));
        // A Java class file (CAFEBABE + version) is not a fat Mach-O.
        assert_eq!(hit(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 52]), None);
        assert_eq!(hit(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 0]), None);
    }

    #[test]
    fn pe_needs_e_lfanew_inside_the_extent() {
        let mut h = pad(b"MZ");
        h.get_mut(0x3C..0x40).unwrap().copy_from_slice(&0x80u32.to_le_bytes());
        assert_eq!(classify_head(&h, 0x84), HeadVerdict::ConfirmPe { e_lfanew: 0x80 });
        assert_eq!(classify_head(&h, 0x83), HeadVerdict::Inert);
        h.get_mut(0x3C..0x40).unwrap().copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            classify_head(&h, u64::MAX),
            HeadVerdict::ConfirmPe {
                e_lfanew: u64::from(u32::MAX)
            }
        );
        // Too short to hold e_lfanew.
        assert_eq!(classify_head(b"MZ\x90\x00", 1 << 20), HeadVerdict::Inert);
    }

    #[test]
    fn archives() {
        assert_eq!(hit(b"PK\x03\x04"), Some(HeadMagic::ZipLocal));
        assert_eq!(hit(b"PK\x01\x02"), Some(HeadMagic::ZipCentral));
        assert_eq!(hit(b"PK\x05\x06"), Some(HeadMagic::ZipEnd));
        assert_eq!(hit(b"7z\xbc\xaf\x27\x1c"), Some(HeadMagic::SevenZip));
        assert_eq!(hit(b"Rar!\x1a\x07"), Some(HeadMagic::Rar));
        assert_eq!(hit(&[0x1F, 0x8B, 0x08, 0x08]), Some(HeadMagic::Gzip));
        assert_eq!(hit(&[0x1F, 0x8B, 0x08, 0x20]), None);
        assert_eq!(hit(&[0x1F, 0x8B, 0x07, 0x00]), None);
        assert_eq!(hit(b"BZh91AY&SY"), Some(HeadMagic::Bzip2));
        assert_eq!(hit(b"BZh9xxxxxx"), None);
        assert_eq!(hit(b"\xfd7zXZ\x00"), Some(HeadMagic::Xz));
        assert_eq!(hit(b"MSCF\0\0\0\0"), Some(HeadMagic::Cab));
        assert_eq!(hit(b"MSCF\0\0\0\x01"), None);
    }

    #[test]
    fn scripts_case_insensitive_after_bom() {
        assert_eq!(hit(b"#!/bin/sh"), Some(HeadMagic::Shebang));
        assert_eq!(hit(b"#! /bin/sh"), Some(HeadMagic::Shebang));
        assert_eq!(hit(b"#!\t \t/usr/bin/env python3"), Some(HeadMagic::Shebang));
        assert_eq!(hit(b"#! bin/sh"), None);
        assert_eq!(hit(b"#!bin"), None);
        assert_eq!(hit(b"\xef\xbb\xbf@ECHO off"), Some(HeadMagic::Batch));
        assert_eq!(hit(b"<SCRIPT>"), Some(HeadMagic::Html));
        assert_eq!(hit(b"<Html>"), Some(HeadMagic::Html));
        assert_eq!(hit(b"<HTA:application"), Some(HeadMagic::Html));
        assert_eq!(hit(b"<?PHP"), Some(HeadMagic::Php));
        // Only one BOM is skipped.
        assert_eq!(hit(b"\xef\xbb\xbf\xef\xbb\xbf#!/bin/sh"), None);
        assert_eq!(HeadMagic::Php.class(), HeadClass::Script);
    }

    #[test]
    fn pickle_needs_three_valid_opcodes() {
        assert_eq!(hit(&[0x80, 0x02, b'}', b'q', 0x00, b'.']), Some(HeadMagic::Pickle));
        // Float data that happens to start with 80 02.
        assert_eq!(hit(&[0x80, 0x02, 0xC3, 0x3F, 0x00, 0x00, 0x80, 0x3F]), None);
        assert_eq!(classify_head(&[0x80, 0x02], 2), HeadVerdict::Inert);
    }

    #[test]
    fn pickle_with_long_first_argument_is_a_hit_inside_the_extent() {
        // PROTO 4, SHORT_BINUNICODE of 255 bytes: ends at 259.
        let mut h = vec![0x80, 0x04, 0x8c, 0xFF];
        h.resize(HEAD_LEN, b'a');
        assert_eq!(classify_head(&h, 259), HeadVerdict::Hit(HeadMagic::Pickle));
        assert_eq!(classify_head(&h, 1 << 20), HeadVerdict::Hit(HeadMagic::Pickle));
        // The declared argument runs past the extent: not a pickle there.
        assert_eq!(classify_head(&h, 258), HeadVerdict::Inert);
    }

    #[test]
    fn zero_and_float_data_are_inert() {
        assert_eq!(classify_head(&[0u8; HEAD_LEN], 1 << 20), HeadVerdict::Inert);
        let floats: Vec<u8> = (0..16u32)
            .flat_map(|i| (f32::from_bits(0x3F80_0000 + i)).to_le_bytes())
            .collect();
        assert_eq!(classify_head(&floats, 1 << 20), HeadVerdict::Inert);
        assert_eq!(classify_head(&[], 0), HeadVerdict::Inert);
    }
}
