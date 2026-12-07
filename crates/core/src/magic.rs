use serde::{Deserialize, Serialize};

/// High-level file type determined by magic-byte inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FileType {
    /// Windows Portable Executable (`MZ`).
    PE,
    /// Linux ELF binary (`\x7fELF`).
    ELF,
    /// macOS Mach-O binary (fat or thin, little/big endian).
    MachO,
    /// PDF document (`%PDF`).
    PDF,
    /// ZIP archive (and derivatives like DOCX/XLSX/JAR).
    Zip,
    /// 7-Zip archive (`7z\xBC\xAF\x27\x1C`).
    SevenZip,
    /// tar archive (detected via the `ustar` magic at offset 257).
    Tar,
    /// gzip-compressed stream (`\x1f\x8b`).
    Gzip,
    /// Microsoft Office OLE2 compound document (`\xD0\xCF\x11\xE0`).
    Office,
    /// Script file (starts with `#!`).
    Script,
    /// Unrecognised format.
    Unknown,
}

impl std::fmt::Display for FileType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let label = match self {
            Self::PE => "PE",
            Self::ELF => "ELF",
            Self::MachO => "Mach-O",
            Self::PDF => "PDF",
            Self::Zip => "ZIP",
            Self::SevenZip => "7z",
            Self::Tar => "tar",
            Self::Gzip => "gzip",
            Self::Office => "Office (OLE2)",
            Self::Script => "Script",
            Self::Unknown => "Unknown",
        };
        write!(f, "{label}")
    }
}

/// The lowest Java class-file major version (Java 1.0.2 and 1.1 use 45).
pub const JAVA_MIN_MAJOR: u32 = 45;

/// Whether a file starting with `0xCAFEBABE` is a fat Mach-O rather than a Java class.
///
/// Bytes 4-7 are the architecture count of a fat Mach-O, and the minor and major version
/// (two bytes each) of a Java class. A count from 1 to `JAVA_MIN_MAJOR - 1` cannot be a
/// Java class (its major version would be below 45, and a non-zero minor version makes the
/// value at least 65,536), so it is a fat Mach-O whatever follows: if the rest is
/// malformed, the Mach-O parser says so and the scan scores it as a partial parse.
///
/// A larger count is a fat Mach-O when the whole architecture table lies inside the file
/// and at least one entry points after the table at a thin Mach-O magic inside the file.
/// That is what any loader needs to run one slice; whatever the other entries hold is
/// the parser's to judge (P010 audit MF-1). A Java class does not meet it: an entry's
/// offset field would have to point exactly at a Mach-O magic inside the class.
fn is_fat_macho(data: &[u8]) -> bool {
    let be_u32 = |at: usize| -> Option<u32> {
        let bytes = <[u8; 4]>::try_from(data.get(at..at.checked_add(4)?)?).ok()?;
        Some(u32::from_be_bytes(bytes))
    };
    let Some(nfat) = be_u32(4) else {
        return false;
    };
    if nfat == 0 {
        return false;
    }
    if nfat < JAVA_MIN_MAJOR {
        return true;
    }
    // 8-byte fat header, 20-byte entries: cputype, cpusubtype, offset, size, align.
    let table_end = usize::try_from(nfat)
        .ok()
        .and_then(|n| n.checked_mul(20))
        .and_then(|t| t.checked_add(8));
    let Some(table_end) = table_end.filter(|&end| end <= data.len()) else {
        return false;
    };
    (8..table_end).step_by(20).any(|entry| {
        be_u32(entry + 8)
            .and_then(|offset| usize::try_from(offset).ok())
            .filter(|&offset| offset >= table_end)
            .and_then(be_u32)
            .is_some_and(is_thin_macho_magic)
    })
}

/// Whether `magic`, read big-endian, is the magic of a thin Mach-O image (32 or 64 bit,
/// either byte order).
const fn is_thin_macho_magic(magic: u32) -> bool {
    matches!(magic, 0xFEED_FACE | 0xCEFA_EDFE | 0xFEED_FACF | 0xCFFA_EDFE)
}

/// Inspect the leading bytes of `data` and return the detected [`FileType`].
///
/// The function needs at most 265 bytes for every format except a fat Mach-O with
/// [`JAVA_MIN_MAJOR`] or more architectures, which is recognised from its architecture
/// table and so needs the whole file. Shorter slices are fine but may cause some formats
/// (e.g. tar, such a fat Mach-O) to go undetected.
#[allow(clippy::indexing_slicing)] // All index accesses are guarded by prior length checks
pub fn detect_magic(data: &[u8]) -> FileType {
    if data.len() < 2 {
        return FileType::Unknown;
    }

    // --- PE (MZ header) ---
    if data.starts_with(b"MZ") || data.starts_with(b"ZM") {
        return FileType::PE;
    }

    // --- ELF ---
    if data.len() >= 4 && data.starts_with(&[0x7f, b'E', b'L', b'F']) {
        return FileType::ELF;
    }

    // --- Mach-O ---
    if data.len() >= 4 {
        let magic32 = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        match magic32 {
            // MH_MAGIC, MH_CIGAM (32-bit), MH_MAGIC_64, MH_CIGAM_64, FAT_CIGAM, and
            // FAT_MAGIC_64 (fat64, which dyld loads; a Java class always starts with
            // exactly 0xCAFEBABE, so this is unambiguous).
            0xFEED_FACE | 0xCEFA_EDFE | 0xFEED_FACF | 0xCFFA_EDFE | 0xBEBA_FECA | 0xCAFE_BABF => {
                return FileType::MachO;
            }
            // FAT_MAGIC (0xCAFEBABE) is shared by fat Mach-O and Java .class, see
            // `is_fat_macho`.
            0xCAFE_BABE => {
                if data.len() < 8 || is_fat_macho(data) {
                    return FileType::MachO; // fewer than 8 bytes: conservative guess
                }
                // A Java .class or unknown data: fall through.
            }
            _ => {}
        }
    }

    // --- PDF ---
    if data.len() >= 5 && data.starts_with(b"%PDF-") {
        return FileType::PDF;
    }

    // --- ZIP (PK\x03\x04 or PK\x05\x06 empty archive or PK\x07\x08 spanned) ---
    if data.len() >= 4 && data[0] == b'P' && data[1] == b'K' {
        let sig = [data[2], data[3]];
        if sig == [0x03, 0x04] || sig == [0x05, 0x06] || sig == [0x07, 0x08] {
            return FileType::Zip;
        }
    }

    // --- 7-Zip ---
    if data.len() >= 6 && data.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return FileType::SevenZip;
    }

    // --- gzip ---
    if data[0] == 0x1f && data[1] == 0x8b {
        return FileType::Gzip;
    }

    // --- OLE2 Compound Document (legacy Office: .doc, .xls, .ppt) ---
    if data.len() >= 8 && data.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return FileType::Office;
    }

    // --- tar (POSIX `ustar` magic at byte 257) ---
    if data.len() >= 265
        && let Some(slice) = data.get(257..262)
        && slice == b"ustar"
    {
        return FileType::Tar;
    }

    // --- Script (shebang) ---
    if data[0] == b'#' && data[1] == b'!' {
        return FileType::Script;
    }

    FileType::Unknown
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    #[test]
    fn detect_pe() {
        assert_eq!(detect_magic(b"MZ\x90\x00"), FileType::PE);
    }

    #[test]
    fn detect_elf() {
        assert_eq!(detect_magic(b"\x7fELF\x02\x01\x01"), FileType::ELF);
    }

    #[test]
    fn detect_pdf() {
        assert_eq!(detect_magic(b"%PDF-1.7 ..."), FileType::PDF);
    }

    #[test]
    fn detect_zip() {
        assert_eq!(detect_magic(b"PK\x03\x04extra"), FileType::Zip);
    }

    #[test]
    fn detect_gzip() {
        assert_eq!(detect_magic(&[0x1f, 0x8b, 0x08, 0x00]), FileType::Gzip);
    }

    #[test]
    fn detect_7z() {
        assert_eq!(
            detect_magic(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0x00]),
            FileType::SevenZip
        );
    }

    #[test]
    fn detect_ole2_office() {
        assert_eq!(
            detect_magic(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 0x00]),
            FileType::Office
        );
    }

    #[test]
    fn detect_script() {
        assert_eq!(detect_magic(b"#!/bin/bash\n"), FileType::Script);
    }

    #[test]
    fn detect_tar() {
        let mut buf = vec![0u8; 300];
        buf[257..262].copy_from_slice(b"ustar");
        assert_eq!(detect_magic(&buf), FileType::Tar);
    }

    #[test]
    fn detect_unknown() {
        assert_eq!(detect_magic(b"\x00\x00\x00\x00"), FileType::Unknown);
    }

    #[test]
    fn empty_data() {
        assert_eq!(detect_magic(b""), FileType::Unknown);
        assert_eq!(detect_magic(b"\x00"), FileType::Unknown);
    }

    #[test]
    fn detect_macho_64() {
        let magic: [u8; 4] = 0xFEED_FACFu32.to_be_bytes();
        assert_eq!(detect_magic(&magic), FileType::MachO);
    }

    #[test]
    fn detect_java_class_not_macho() {
        // Java .class: 0xCAFEBABE + minor_version(0) + major_version(55 = Java 11)
        let data: [u8; 8] = [0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x37];
        assert_eq!(detect_magic(&data), FileType::Unknown);
    }

    #[test]
    fn detect_fat_macho_not_java() {
        // FAT Mach-O: 0xCAFEBABE + nfat_arch=2
        let data: [u8; 8] = [0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x02];
        assert_eq!(detect_magic(&data), FileType::MachO);
    }

    // ── 0xCAFEBABE: fat Mach-O against Java class (P010 F1) ──

    /// A fat header with `nfat` entries, each naming a 16-byte slice after the table that
    /// starts with a thin Mach-O magic (`slices` = false leaves the table and the slices
    /// out).
    fn fat_header(nfat: u32, slices: bool) -> Vec<u8> {
        let mut b = vec![0xCA, 0xFE, 0xBA, 0xBE];
        b.extend_from_slice(&nfat.to_be_bytes());
        if slices {
            let table_end = 8 + 20 * nfat as usize;
            b.resize(table_end + 16 * nfat as usize, 0);
            for i in 0..nfat as usize {
                let e = 8 + 20 * i;
                let offset = table_end + 16 * i;
                b[e..e + 4].copy_from_slice(&0x0100_000Cu32.to_be_bytes());
                b[e + 8..e + 12].copy_from_slice(&(offset as u32).to_be_bytes());
                b[e + 12..e + 16].copy_from_slice(&16u32.to_be_bytes());
                b[offset..offset + 4].copy_from_slice(&0xCFFA_EDFEu32.to_be_bytes());
            }
        }
        b
    }

    /// Overwrite the thin magic of every slice of a `fat_header` file but entry `keep`.
    fn keep_one_macho_slice(b: &mut [u8], nfat: u32, keep: Option<usize>) {
        let table_end = 8 + 20 * nfat as usize;
        for i in (0..nfat as usize).filter(|&i| Some(i) != keep) {
            let offset = table_end + 16 * i;
            b[offset..offset + 4].copy_from_slice(&[0x55; 4]);
        }
    }

    /// 21 and 44 architectures are a fat Mach-O (detection used to stop at 20), with
    /// or without a readable table.
    #[test]
    fn detect_fat_macho_up_to_44_architectures() {
        for nfat in [1, 20, 21, 44] {
            assert_eq!(
                detect_magic(&fat_header(nfat, true)),
                FileType::MachO,
                "{nfat} with table"
            );
            assert_eq!(
                detect_magic(&fat_header(nfat, false)),
                FileType::MachO,
                "{nfat} header only"
            );
        }
    }

    /// 45 or more architectures are a fat Mach-O when the table fits and at least one
    /// entry points after the table at a thin Mach-O magic; malformed other entries do
    /// not change that (P010 audit MF-1).
    #[test]
    fn detect_fat_macho_from_45_architectures_by_structure() {
        for nfat in [45, 64, 65, 200] {
            assert_eq!(detect_magic(&fat_header(nfat, true)), FileType::MachO, "{nfat}");
        }
        // Mach-O slices beside one entry whose slice runs past the end of the file.
        let mut b = fat_header(45, true);
        let last = 8 + 20 * 44;
        b[last + 12..last + 16].copy_from_slice(&0x1000u32.to_be_bytes());
        assert_eq!(detect_magic(&b), FileType::MachO, "entry past the end");
        // Mach-O slices beside one entry that starts inside the table.
        let mut b = fat_header(45, true);
        b[16..20].copy_from_slice(&8u32.to_be_bytes());
        assert_eq!(detect_magic(&b), FileType::MachO, "entry inside the table");
        // Mach-O slices beside one empty slice.
        let mut b = fat_header(45, true);
        b[20..24].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(detect_magic(&b), FileType::MachO, "empty entry");
        // Only the last entry holds a Mach-O magic.
        let mut b = fat_header(45, true);
        keep_one_macho_slice(&mut b, 45, Some(44));
        assert_eq!(detect_magic(&b), FileType::MachO, "last entry only");

        // No entry points at a Mach-O magic.
        let mut b = fat_header(45, true);
        keep_one_macho_slice(&mut b, 45, None);
        assert_eq!(detect_magic(&b), FileType::Unknown, "no Mach-O slice");
        // The only Mach-O magic is reached from an entry that starts inside the table.
        let mut b = fat_header(45, true);
        keep_one_macho_slice(&mut b, 45, None);
        b[8..12].copy_from_slice(&0xCFFA_EDFEu32.to_be_bytes());
        b[16..20].copy_from_slice(&8u32.to_be_bytes());
        assert_eq!(detect_magic(&b), FileType::Unknown, "magic inside the table");
        // The only Mach-O entry points past the end of the file.
        let mut b = fat_header(45, true);
        keep_one_macho_slice(&mut b, 45, None);
        let len = b.len() as u32;
        b[16..20].copy_from_slice(&(len - 2).to_be_bytes());
        assert_eq!(detect_magic(&b), FileType::Unknown, "magic cut off by the end");
        // The table does not fit in the data.
        assert_eq!(detect_magic(&fat_header(45, false)), FileType::Unknown);
    }

    /// The audit's MF-1 case: 45 entries, one real thin slice, one empty junk entry and
    /// one junk entry past the end of the file. It is a fat Mach-O, not Unknown.
    #[test]
    fn detect_fat_macho_45_architectures_with_junk_entries_is_macho() {
        let mut b = fat_header(45, true);
        keep_one_macho_slice(&mut b, 45, Some(0));
        b[8 + 20 + 12..8 + 20 + 16].copy_from_slice(&0u32.to_be_bytes());
        b[8 + 40 + 8..8 + 40 + 12].copy_from_slice(&0x00FF_0000u32.to_be_bytes());
        assert_eq!(detect_magic(&b), FileType::MachO);
    }

    /// Fat64 (`FAT_MAGIC_64`) is a Mach-O, whatever follows (P010 audit MF-2).
    #[test]
    fn detect_fat64_macho() {
        assert_eq!(detect_magic(&0xCAFE_BABFu32.to_be_bytes()), FileType::MachO);
        let mut b = 0xCAFE_BABFu32.to_be_bytes().to_vec();
        b.extend_from_slice(&[0, 0, 0, 0x37, 0xAA, 0xBB]);
        assert_eq!(detect_magic(&b), FileType::MachO);
    }

    /// A Java class header: magic, minor and major version, then the start of a typical
    /// constant pool (`java/lang/Object` and friends), padded with method bytecode.
    fn java_class(minor: u16, major: u16) -> Vec<u8> {
        let mut b = vec![0xCA, 0xFE, 0xBA, 0xBE];
        b.extend_from_slice(&minor.to_be_bytes());
        b.extend_from_slice(&major.to_be_bytes());
        b.extend_from_slice(&[
            0x00, 0x1D, 0x0A, 0x00, 0x02, 0x00, 0x03, 0x07, 0x00, 0x04, 0x0C, 0x00, 0x05,
        ]);
        for utf8 in [
            "java/lang/Object",
            "<init>",
            "()V",
            "Hello",
            "Code",
            "LineNumberTable",
            "main",
        ] {
            b.push(0x01);
            b.extend_from_slice(&(utf8.len() as u16).to_be_bytes());
            b.extend_from_slice(utf8.as_bytes());
        }
        for i in 0..2048u32 {
            b.push([0x2A, 0xB7, 0x00, 0x01, 0xB1, 0x12, 0x03, 0xB6][(i % 8) as usize]);
        }
        b
    }

    /// Java classes from major version 45 (Java 1.1, also with minor 3) to 70, and a
    /// preview class (minor `0xFFFF`), are not taken for a fat Mach-O.
    #[test]
    fn detect_java_class_major_45_and_above_stays_java() {
        for major in [45u16, 46, 49, 50, 52, 55, 61, 65, 69, 70] {
            assert_eq!(detect_magic(&java_class(0, major)), FileType::Unknown, "major {major}");
        }
        assert_eq!(detect_magic(&java_class(3, 45)), FileType::Unknown, "45.3");
        assert_eq!(detect_magic(&java_class(0xFFFF, 69)), FileType::Unknown, "preview");
        assert_eq!(JAVA_MIN_MAJOR, 45);
    }
}
