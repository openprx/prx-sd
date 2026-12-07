//! The header-only ZIP walker of design 6.4 (M8).
//!
//! Pure parsing of the ZIP structure: no inflate and no decryption code (4.4). An archive is accepted only if
//! every entry with a non-zero size is encrypted (and, for `mb`, AES: method 99 with extra field 0x9901), the
//! central directory and the local headers agree, the entries tile the file from offset 0 to the central
//! directory without gaps or overlaps, and nothing follows the end record except the archive comment.

const SIG_LOCAL: u32 = 0x0403_4b50;
const SIG_CENTRAL: u32 = 0x0201_4b50;
const SIG_EOCD: u32 = 0x0605_4b50;
const SIG_ZIP64_LOCATOR: u32 = 0x0706_4b50;
const SIG_DESCRIPTOR: u32 = 0x0807_4b50;
const EOCD_LEN: usize = 22;
const CENTRAL_LEN: usize = 46;
const LOCAL_LEN: usize = 30;
const FLAG_ENCRYPTED: u16 = 0x0001;
const FLAG_DESCRIPTOR: u16 = 0x0008;
const METHOD_AES: u16 = 99;
const EXTRA_AES: u16 = 0x9901;

/// The highest entry count accepted.
pub const MAX_ENTRIES: usize = 10_000;

/// Which structural rule an archive broke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Structure {
    NoEndRecord,
    TrailingData,
    MultiDisk,
    Zip64,
    TooManyEntries,
    CentralDirectory,
    LocalHeader,
    CdLocalMismatch,
    DataBeforeFirstEntry,
    GapOrOverlap,
    Truncated,
}

/// Why an archive was refused (6.4). [`WalkError::reason`] is the `fetch_error` reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalkError {
    /// An entry with data is not encrypted, and no entry is.
    UnencryptedMember,
    /// Some entries with data are encrypted and some are not.
    MixedEncryption,
    /// `mb` only: an encrypted entry is not AES (method 99 with extra field 0x9901).
    NotAes,
    /// The structure could not be validated.
    Structure(Structure),
}

impl WalkError {
    /// The reason string recorded with `fetch_error`.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::UnencryptedMember => "unencrypted_member",
            Self::MixedEncryption => "mixed_encryption",
            Self::NotAes => "not_aes",
            Self::Structure(_) => "structure",
        }
    }
}

/// What the walker found in an accepted archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalkSummary {
    pub entries: usize,
    pub encrypted_entries: usize,
}

/// Little-endian reads that never index out of bounds.
pub(crate) fn rd16(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes(s.try_into().ok()?))
}

pub(crate) fn rd32(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes(s.try_into().ok()?))
}

pub(crate) fn rd64(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes(s.try_into().ok()?))
}

/// The end-of-central-directory record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndRecord {
    /// Offset of the record inside the buffer it was found in.
    pub at: usize,
    pub entries: usize,
    pub cd_size: u64,
    pub cd_offset: u64,
}

/// Finds and checks the end record in `tail`, the last bytes of a file. `tail` must end at the end of the file.
pub fn find_end_record(tail: &[u8]) -> Result<EndRecord, Structure> {
    let max_back = tail.len().min(EOCD_LEN + 0xffff);
    let lowest = tail.len() - max_back;
    let mut at = tail.len().checked_sub(EOCD_LEN).ok_or(Structure::NoEndRecord)?;
    loop {
        if rd32(tail, at) == Some(SIG_EOCD) {
            let comment = usize::from(rd16(tail, at + 20).ok_or(Structure::NoEndRecord)?);
            if at + EOCD_LEN + comment == tail.len() {
                break;
            }
        }
        if at == lowest {
            return Err(Structure::NoEndRecord);
        }
        at -= 1;
    }
    let field16 = |o: usize| rd16(tail, at + o).ok_or(Structure::NoEndRecord);
    let (disk, cd_disk, on_disk, total) = (field16(4)?, field16(6)?, field16(8)?, field16(10)?);
    let cd_size = rd32(tail, at + 12).ok_or(Structure::NoEndRecord)?;
    let cd_offset = rd32(tail, at + 16).ok_or(Structure::NoEndRecord)?;
    if total == 0xffff || cd_size == u32::MAX || cd_offset == u32::MAX {
        return Err(Structure::Zip64);
    }
    if at >= 20 && rd32(tail, at - 20) == Some(SIG_ZIP64_LOCATOR) {
        return Err(Structure::Zip64);
    }
    if disk != 0 || cd_disk != 0 || on_disk != total {
        return Err(Structure::MultiDisk);
    }
    let entries = usize::from(total);
    if entries > MAX_ENTRIES {
        return Err(Structure::TooManyEntries);
    }
    Ok(EndRecord {
        at,
        entries,
        cd_size: u64::from(cd_size),
        cd_offset: u64::from(cd_offset),
    })
}

/// One central-directory entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CentralEntry {
    pub flags: u16,
    pub method: u16,
    pub crc: u32,
    pub csize: u64,
    pub usize: u64,
    pub name: Vec<u8>,
    pub aes_extra: bool,
    pub extra_len: usize,
    pub local_offset: u64,
}

/// Parses `count` central-directory entries that fill `cd` exactly.
pub fn parse_central(cd: &[u8], count: usize) -> Result<Vec<CentralEntry>, Structure> {
    let mut out = Vec::with_capacity(count.min(MAX_ENTRIES));
    let mut pos = 0usize;
    let bad = Structure::CentralDirectory;
    for _ in 0..count {
        if rd32(cd, pos) != Some(SIG_CENTRAL) {
            return Err(bad);
        }
        let f16 = |o: usize| rd16(cd, pos + o).ok_or(bad);
        let f32_ = |o: usize| rd32(cd, pos + o).ok_or(bad);
        let (flags, method) = (f16(8)?, f16(10)?);
        let (crc, csize, usize_) = (f32_(16)?, f32_(20)?, f32_(24)?);
        let (n, e, c) = (usize::from(f16(28)?), usize::from(f16(30)?), usize::from(f16(32)?));
        let disk = f16(34)?;
        let local = f32_(42)?;
        if disk != 0 {
            return Err(Structure::MultiDisk);
        }
        if csize == u32::MAX || usize_ == u32::MAX || local == u32::MAX {
            return Err(Structure::Zip64);
        }
        let name = cd.get(pos + CENTRAL_LEN..pos + CENTRAL_LEN + n).ok_or(bad)?.to_vec();
        let extra = cd.get(pos + CENTRAL_LEN + n..pos + CENTRAL_LEN + n + e).ok_or(bad)?;
        cd.get(pos + CENTRAL_LEN + n + e..pos + CENTRAL_LEN + n + e + c)
            .ok_or(bad)?;
        out.push(CentralEntry {
            flags,
            method,
            crc,
            csize: u64::from(csize),
            usize: u64::from(usize_),
            aes_extra: has_extra(extra, EXTRA_AES)?,
            extra_len: e,
            name,
            local_offset: u64::from(local),
        });
        pos += CENTRAL_LEN + n + e + c;
    }
    if pos == cd.len() { Ok(out) } else { Err(bad) }
}

/// Walks the extra-field records; a malformed list is a structure error. Returns whether `id` is present
/// with the 7-byte AES payload.
fn has_extra(extra: &[u8], id: u16) -> Result<bool, Structure> {
    let mut pos = 0usize;
    let mut found = false;
    while pos < extra.len() {
        let hid = rd16(extra, pos).ok_or(Structure::CentralDirectory)?;
        let len = usize::from(rd16(extra, pos + 2).ok_or(Structure::CentralDirectory)?);
        extra.get(pos + 4..pos + 4 + len).ok_or(Structure::CentralDirectory)?;
        if hid == 0x0001 {
            return Err(Structure::Zip64);
        }
        if hid == id && len == 7 {
            found = true;
        }
        pos += 4 + len;
    }
    Ok(found)
}

/// The parsed local header of an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalHeader {
    pub flags: u16,
    pub method: u16,
    pub crc: u32,
    pub csize: u64,
    pub usize: u64,
    pub name: Vec<u8>,
    pub aes_extra: bool,
    /// Header length: 30 + name + extra.
    pub header_len: u64,
}

/// Parses a local header from `b`, which starts at the header.
pub fn parse_local(b: &[u8]) -> Result<LocalHeader, Structure> {
    let bad = Structure::LocalHeader;
    if rd32(b, 0) != Some(SIG_LOCAL) {
        return Err(bad);
    }
    let n = usize::from(rd16(b, 26).ok_or(bad)?);
    let e = usize::from(rd16(b, 28).ok_or(bad)?);
    let name = b.get(LOCAL_LEN..LOCAL_LEN + n).ok_or(Structure::Truncated)?.to_vec();
    let extra = b.get(LOCAL_LEN + n..LOCAL_LEN + n + e).ok_or(Structure::Truncated)?;
    let (csize, usize_) = (rd32(b, 18).ok_or(bad)?, rd32(b, 22).ok_or(bad)?);
    if csize == u32::MAX || usize_ == u32::MAX {
        return Err(Structure::Zip64);
    }
    Ok(LocalHeader {
        flags: rd16(b, 6).ok_or(bad)?,
        method: rd16(b, 8).ok_or(bad)?,
        crc: rd32(b, 14).ok_or(bad)?,
        csize: u64::from(csize),
        usize: u64::from(usize_),
        aes_extra: has_extra(extra, EXTRA_AES).map_err(|_| bad)?,
        name,
        header_len: (LOCAL_LEN + n + e) as u64,
    })
}

/// True when the local header agrees with the central entry. With a data descriptor (flag bit 3), the
/// local CRC and sizes may be zero.
pub fn agrees(c: &CentralEntry, l: &LocalHeader) -> bool {
    let sizes = (l.crc, l.csize, l.usize) == (c.crc, c.csize, c.usize)
        || (c.flags & FLAG_DESCRIPTOR != 0 && (l.crc, l.csize, l.usize) == (0, 0, 0));
    l.name == c.name && l.flags == c.flags && l.method == c.method && l.aes_extra == c.aes_extra && sizes
}

fn to_usize(v: u64) -> Result<usize, Structure> {
    usize::try_from(v).map_err(|_| Structure::Truncated)
}

/// Walks a whole archive held in memory. `require_aes` is set for `mb` deliveries.
pub fn walk(archive: &[u8], require_aes: bool) -> Result<WalkSummary, WalkError> {
    let s = WalkError::Structure;
    let end = find_end_record(archive).map_err(s)?;
    let cd_start = to_usize(end.cd_offset).map_err(s)?;
    let cd_end = cd_start
        .checked_add(to_usize(end.cd_size).map_err(s)?)
        .ok_or_else(|| s(Structure::Truncated))?;
    if cd_end != end.at {
        return Err(s(Structure::TrailingData));
    }
    let cd = archive.get(cd_start..cd_end).ok_or_else(|| s(Structure::Truncated))?;
    let mut central = parse_central(cd, end.entries).map_err(s)?;
    central.sort_by_key(|c| c.local_offset);

    let mut expected_start = 0u64;
    let (mut encrypted, mut plain) = (0usize, 0usize);
    let mut non_aes = false;
    for c in &central {
        if c.local_offset != expected_start {
            return Err(s(if expected_start == 0 {
                Structure::DataBeforeFirstEntry
            } else {
                Structure::GapOrOverlap
            }));
        }
        let at = to_usize(c.local_offset).map_err(s)?;
        let local = parse_local(archive.get(at..cd_start).ok_or_else(|| s(Structure::Truncated))?).map_err(s)?;
        if !agrees(c, &local) {
            return Err(s(Structure::CdLocalMismatch));
        }
        let mut stop = c.local_offset + local.header_len + c.csize;
        if c.flags & FLAG_DESCRIPTOR != 0 {
            let d = to_usize(stop).map_err(s)?;
            stop += if rd32(archive, d) == Some(SIG_DESCRIPTOR) {
                16
            } else {
                12
            };
        }
        if stop > end.cd_offset {
            return Err(s(Structure::GapOrOverlap));
        }
        expected_start = stop;
        if c.csize > 0 || c.usize > 0 {
            if c.flags & FLAG_ENCRYPTED == 0 {
                plain += 1;
            } else {
                encrypted += 1;
                non_aes |= c.method != METHOD_AES || !c.aes_extra;
            }
        }
    }
    if expected_start != end.cd_offset {
        return Err(s(Structure::GapOrOverlap));
    }
    if plain > 0 {
        return Err(if encrypted > 0 {
            WalkError::MixedEncryption
        } else {
            WalkError::UnencryptedMember
        });
    }
    if require_aes && non_aes {
        return Err(WalkError::NotAes);
    }
    Ok(WalkSummary {
        entries: central.len(),
        encrypted_entries: encrypted,
    })
}

#[cfg(test)]
pub(crate) mod fixtures {
    use std::io::{Cursor, Write};

    use zip::AesMode;
    use zip::unstable::write::FileOptionsExt;
    use zip::write::SimpleFileOptions;

    /// Built from parts so the source file does not carry the test string verbatim on one line.
    pub fn eicar() -> Vec<u8> {
        let mut v = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$".to_vec();
        v.extend_from_slice(b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
        v
    }

    pub enum Entry {
        Aes(&'static str),
        Plain(&'static str),
        ZipCrypto(&'static str),
    }

    /// Builds an archive of EICAR members, stored (no compression).
    pub fn archive(entries: &[Entry]) -> Vec<u8> {
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let stored = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        for e in entries {
            match e {
                Entry::Aes(name) => w.start_file(*name, stored.with_aes_encryption(AesMode::Aes128, "infected")),
                Entry::Plain(name) => w.start_file(*name, stored),
                Entry::ZipCrypto(name) => w.start_file(*name, stored.with_deprecated_encryption(b"infect3d").unwrap()),
            }
            .unwrap();
            w.write_all(&eicar()).unwrap();
        }
        w.finish().unwrap().into_inner()
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::{Entry, archive};
    use super::*;

    #[test]
    fn fetch_accepts_aes_zip() {
        let z = archive(&[Entry::Aes("eicar.com")]);
        assert_eq!(
            walk(&z, true),
            Ok(WalkSummary {
                entries: 1,
                encrypted_entries: 1
            })
        );
        let two = archive(&[Entry::Aes("a"), Entry::Aes("b")]);
        assert_eq!(walk(&two, true).map(|s| s.encrypted_entries), Ok(2));
        // Objective-See archives use ZipCrypto: accepted without the AES requirement, refused with it.
        let zc = archive(&[Entry::ZipCrypto("sample")]);
        assert!(walk(&zc, false).is_ok());
        assert_eq!(walk(&zc, true), Err(WalkError::NotAes));
    }

    #[test]
    fn fetch_rejects_unencrypted_zip() {
        let z = archive(&[Entry::Plain("eicar.com")]);
        assert_eq!(walk(&z, true), Err(WalkError::UnencryptedMember));
        assert_eq!(walk(&z, false), Err(WalkError::UnencryptedMember));
        assert_eq!(WalkError::UnencryptedMember.reason(), "unencrypted_member");
    }

    #[test]
    fn fetch_rejects_mixed_encryption_zip() {
        let z = archive(&[Entry::Aes("a"), Entry::Plain("b")]);
        assert_eq!(walk(&z, true), Err(WalkError::MixedEncryption));
        assert_eq!(walk(&z, false), Err(WalkError::MixedEncryption));
    }

    #[test]
    fn fetch_rejects_cd_local_mismatch() {
        let z = archive(&[Entry::Aes("eicar.com")]);
        // The local name starts at offset 30; change one byte of it.
        let mut name = z.clone();
        *name.get_mut(30).unwrap() ^= 0x20;
        assert_eq!(walk(&name, true), Err(WalkError::Structure(Structure::CdLocalMismatch)));
        // Clear the encryption bit in the local header only.
        let mut flags = z.clone();
        *flags.get_mut(6).unwrap() &= !1;
        assert_eq!(
            walk(&flags, true),
            Err(WalkError::Structure(Structure::CdLocalMismatch))
        );
        // Change the local compressed size.
        let mut size = z;
        *size.get_mut(18).unwrap() ^= 1;
        assert_eq!(walk(&size, true), Err(WalkError::Structure(Structure::CdLocalMismatch)));
    }

    #[test]
    fn walker_rejects_structure_tricks() {
        let z = archive(&[Entry::Aes("eicar.com")]);
        // Data before the first local header (a polyglot prefix): the offsets no longer line up.
        let mut prefixed = b"MZ".to_vec();
        prefixed.extend_from_slice(&z);
        assert!(matches!(walk(&prefixed, true), Err(WalkError::Structure(_))));
        // The same with the end record's directory offset adjusted, so only the prefix is wrong.
        let at = prefixed.len() - 22 + 16;
        let off = u32::from_le_bytes(prefixed.get(at..at + 4).unwrap().try_into().unwrap()) + 2;
        prefixed
            .get_mut(at..at + 4)
            .unwrap()
            .copy_from_slice(&off.to_le_bytes());
        let loc = off as usize + 42;
        prefixed
            .get_mut(loc..loc + 4)
            .unwrap()
            .copy_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            walk(&prefixed, true),
            Err(WalkError::Structure(Structure::DataBeforeFirstEntry))
        );
        // Data after the end record that is not the comment.
        let mut trailing = z.clone();
        trailing.extend_from_slice(b"junk");
        assert_eq!(walk(&trailing, true), Err(WalkError::Structure(Structure::NoEndRecord)));
        // Not a ZIP at all, and a JSON error body.
        assert!(walk(b"{\"query_status\":\"file_not_found\"}", true).is_err());
        assert!(walk(b"", true).is_err());
        // A truncated archive.
        assert!(walk(z.get(..z.len() - 30).unwrap(), true).is_err());
        // A forged ZIP64 entry count.
        let mut z64 = z;
        let at = z64.len() - 22 + 10;
        z64.get_mut(at..at + 2).unwrap().copy_from_slice(&[0xff, 0xff]);
        assert!(walk(&z64, true).is_err());
    }
}
