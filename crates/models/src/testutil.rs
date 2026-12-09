//! Test-only builders for synthetic, inert inputs (design 13.4, H0 16.4).
//!
//! Everything here is built in memory from bytes: no Python, no pickle
//! library, no unpickler. Arguments come only from the allow-list (the
//! command `true`, the string `prx-sd-test-marker`, `192.0.2.0/24`, names
//! under `.invalid`); embedded executables are header-only stubs.

/// The allow-listed marker string.
pub const MARKER: &str = "prx-sd-test-marker";

/// A header-only PE stub: `MZ`, `e_lfanew` = 0x40, `PE\0\0`, an all-zero COFF
/// header. No code section.
pub fn pe_stub() -> Vec<u8> {
    let mut v = vec![0u8; 0x40];
    if let Some(mz) = v.get_mut(..2) {
        mz.copy_from_slice(b"MZ");
    }
    if let Some(lfanew) = v.get_mut(0x3C..0x40) {
        lfanew.copy_from_slice(&0x40u32.to_le_bytes());
    }
    v.extend_from_slice(b"PE\0\0");
    v.extend_from_slice(&[0u8; 20]);
    v
}

/// A benign protocol 2 pickle of an empty dict: `PROTO 2, EMPTY_DICT, BINPUT 0, STOP`.
pub const EMPTY_DICT_PICKLE: &[u8] = b"\x80\x02}q\x00.";

/// A benign protocol 4 pickle of the marker string:
/// `PROTO 4, SHORT_BINUNICODE <marker>, MEMOIZE, STOP`.
pub fn marker_pickle() -> Vec<u8> {
    let mut v = vec![0x80, 0x04, 0x8c, u8::try_from(MARKER.len()).unwrap_or(0)];
    v.extend_from_slice(MARKER.as_bytes());
    v.extend_from_slice(&[0x94, b'.']);
    v
}

/// Standard base64 with padding; test data only.
pub fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let symbol = |v: u32| {
        let i = usize::try_from(v & 0x3F).unwrap_or(0);
        ALPHABET.get(i).map_or('=', |&b| char::from(b))
    };
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk.first().copied().map_or(0, u32::from);
        let b1 = chunk.get(1).copied().map_or(0, u32::from);
        let b2 = chunk.get(2).copied().map_or(0, u32::from);
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(symbol(n >> 18));
        out.push(symbol(n >> 12));
        out.push(if chunk.len() > 1 { symbol(n >> 6) } else { '=' });
        out.push(if chunk.len() > 2 { symbol(n) } else { '=' });
    }
    out
}

/// A `BINUNICODE` opcode (`X`, 4-byte length) carrying `text`.
pub fn binunicode(text: &[u8]) -> Vec<u8> {
    let mut v = vec![b'X'];
    v.extend_from_slice(&u32_of(len64(text)));
    v.extend_from_slice(text);
    v
}

/// A protocol 2 pickle that calls `module.name(arg)` with one allow-listed string argument.
pub fn call_pickle(module: &str, name: &str, arg: &str) -> Vec<u8> {
    let mut v = vec![0x80, 0x02, b'c'];
    v.extend_from_slice(module.as_bytes());
    v.push(b'\n');
    v.extend_from_slice(name.as_bytes());
    v.push(b'\n');
    v.extend_from_slice(&binunicode(arg.as_bytes()));
    v.extend_from_slice(&[0x85, b'R', b'.']);
    v
}

/// CRC-32 (IEEE 802.3, as zip uses it), bitwise; test data only.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn u16_of(n: u64) -> [u8; 2] {
    u16::try_from(n).unwrap_or(u16::MAX).to_le_bytes()
}

fn u32_of(n: u64) -> [u8; 4] {
    u32::try_from(n).unwrap_or(u32::MAX).to_le_bytes()
}

fn len64(v: &[u8]) -> u64 {
    u64::try_from(v.len()).unwrap_or(u64::MAX)
}

/// A classic end record with the given fields (values above the field width
/// are written as the escape value) and comment.
pub fn eocd(entries: u64, cd_size: u64, cd_offset: u64, comment: &[u8]) -> Vec<u8> {
    let mut v = b"PK\x05\x06".to_vec();
    v.extend_from_slice(&[0, 0, 0, 0]); // disk numbers
    v.extend_from_slice(&u16_of(entries));
    v.extend_from_slice(&u16_of(entries));
    v.extend_from_slice(&u32_of(cd_size));
    v.extend_from_slice(&u32_of(cd_offset));
    v.extend_from_slice(&u16_of(len64(comment)));
    v.extend_from_slice(comment);
    v
}

/// A ZIP64 end record (56 bytes).
pub fn zip64_eocd(entries: u64, cd_size: u64, cd_offset: u64) -> Vec<u8> {
    let mut v = b"PK\x06\x06".to_vec();
    v.extend_from_slice(&44u64.to_le_bytes());
    v.extend_from_slice(&[45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]); // made, needed, disk, cd disk
    v.extend_from_slice(&entries.to_le_bytes());
    v.extend_from_slice(&entries.to_le_bytes());
    v.extend_from_slice(&cd_size.to_le_bytes());
    v.extend_from_slice(&cd_offset.to_le_bytes());
    v
}

/// A ZIP64 end-record locator (20 bytes) pointing at `z64_pos`.
pub fn zip64_locator(z64_pos: u64) -> Vec<u8> {
    let mut v = b"PK\x06\x07".to_vec();
    v.extend_from_slice(&[0, 0, 0, 0]);
    v.extend_from_slice(&z64_pos.to_le_bytes());
    v.extend_from_slice(&[1, 0, 0, 0]);
    v
}

/// Byte layout of a built archive.
#[derive(Debug, Clone)]
pub struct ZipLayout {
    /// Local headers and data, to be placed at `local_base`.
    pub locals: Vec<u8>,
    /// Central headers only, to be placed at `cd_base`.
    pub headers: Vec<u8>,
    /// Central headers followed by the end records.
    pub central: Vec<u8>,
    /// Data range of each member as written (`local_base` + relative offset, length).
    pub data: Vec<(u64, u64)>,
    /// Central directory start and size as written.
    pub cd: (u64, u64),
    /// Position of the primary end record (ZIP64 record in ZIP64 mode) when
    /// `central` is placed at `cd_base`.
    pub end_record: u64,
}

/// Field overrides of the primary end record (the ZIP64 record in ZIP64 mode).
#[derive(Debug, Clone, Copy, Default)]
struct Overrides {
    entries: Option<u64>,
    cd_size: Option<u64>,
}

/// Builds stored (uncompressed) zip archives with exact control over the
/// offsets and counts written into the central directory and end records.
#[derive(Debug, Clone, Default)]
pub struct ZipBuilder {
    members: Vec<(String, Vec<u8>)>,
    zip64: bool,
    /// In ZIP64 mode: the classic record carries real values instead of escapes.
    classic_real: bool,
    /// In ZIP64 mode: literal classic fields (`entries`, `cd_size`, `cd_offset`).
    classic_fields: Option<(u64, u64, u64)>,
    overrides: Overrides,
}

impl ZipBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a stored member with its CRC-32.
    #[must_use]
    pub fn stored(mut self, name: &str, data: &[u8]) -> Self {
        self.members.push((name.to_string(), data.to_vec()));
        self
    }

    /// Writes a ZIP64 end record and locator before the classic end record,
    /// whose fields are then the escape values (see [`ZipBuilder::classic_real`]).
    #[must_use]
    pub const fn zip64(mut self) -> Self {
        self.zip64 = true;
        self
    }

    /// ZIP64 mode: real values in the classic record, as some writers do.
    #[must_use]
    pub const fn classic_real(mut self) -> Self {
        self.classic_real = true;
        self
    }

    /// ZIP64 mode: these literal fields in the classic record.
    #[must_use]
    pub const fn classic_fields(mut self, entries: u64, cd_size: u64, cd_offset: u64) -> Self {
        self.classic_fields = Some((entries, cd_size, cd_offset));
        self
    }

    /// Total entries written in the primary record.
    #[must_use]
    pub const fn entries_field(mut self, n: u64) -> Self {
        self.overrides.entries = Some(n);
        self
    }

    /// Directory size written in the primary record.
    #[must_use]
    pub const fn cd_size_field(mut self, n: u64) -> Self {
        self.overrides.cd_size = Some(n);
        self
    }

    /// Locals written for `local_base`, central directory offset written as `cd_base`.
    pub fn layout(&self, local_base: u64, cd_base: u64) -> ZipLayout {
        let mut locals = Vec::new();
        let mut headers = Vec::new();
        let mut data = Vec::new();
        for (name, body) in &self.members {
            let rel = len64(&locals);
            let crc = crc32(body).to_le_bytes();
            let name_len = u16_of(len64(name.as_bytes()));
            locals.extend_from_slice(b"PK\x03\x04");
            locals.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0x21, 0]); // version, flags, method, time, date
            locals.extend_from_slice(&crc);
            locals.extend_from_slice(&u32_of(len64(body)));
            locals.extend_from_slice(&u32_of(len64(body)));
            locals.extend_from_slice(&name_len);
            locals.extend_from_slice(&[0, 0]); // extra length
            locals.extend_from_slice(name.as_bytes());
            data.push((local_base + len64(&locals), len64(body)));
            locals.extend_from_slice(body);

            headers.extend_from_slice(b"PK\x01\x02");
            headers.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0x21, 0]); // made, needed, flags, method, time, date
            headers.extend_from_slice(&crc);
            headers.extend_from_slice(&u32_of(len64(body)));
            headers.extend_from_slice(&u32_of(len64(body)));
            headers.extend_from_slice(&name_len);
            headers.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]); // extra, comment, disk, int attr, ext attr
            headers.extend_from_slice(&u32_of(local_base + rel));
            headers.extend_from_slice(name.as_bytes());
        }
        let cd_size = len64(&headers);
        let count = u64::try_from(self.members.len()).unwrap_or(u64::MAX);
        let entries = self.overrides.entries.unwrap_or(count);
        let size_field = self.overrides.cd_size.unwrap_or(cd_size);
        let mut central = headers.clone();
        let end_record = cd_base + cd_size;
        if self.zip64 {
            central.extend_from_slice(&zip64_eocd(entries, size_field, cd_base));
            central.extend_from_slice(&zip64_locator(end_record));
            let (e, z, o) = match (self.classic_fields, self.classic_real) {
                (Some(fields), _) => fields,
                (None, true) => (count, cd_size, cd_base),
                (None, false) => (u64::from(u16::MAX), u64::from(u32::MAX), u64::from(u32::MAX)),
            };
            central.extend_from_slice(&eocd(e, z, o, b""));
        } else {
            central.extend_from_slice(&eocd(entries, size_field, cd_base, b""));
        }
        ZipLayout {
            locals,
            headers,
            central,
            data,
            cd: (cd_base, cd_size),
            end_record,
        }
    }

    /// A contiguous archive (locals then central directory) placed at file offset `base`.
    pub fn layout_at(&self, base: u64) -> ZipLayout {
        let locals_len = self.layout(base, base).locals.len();
        self.layout(base, base + u64::try_from(locals_len).unwrap_or(0))
    }

    /// The bytes of [`ZipBuilder::layout_at`].
    pub fn build_at(&self, base: u64) -> Vec<u8> {
        let l = self.layout_at(base);
        let mut v = l.locals;
        v.extend_from_slice(&l.central);
        v
    }

    /// An archive for file offset 0.
    pub fn build(&self) -> Vec<u8> {
        self.build_at(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pe_stub_is_header_only() {
        let pe = pe_stub();
        assert_eq!(pe.get(..2), Some(&b"MZ"[..]));
        assert_eq!(pe.get(0x40..0x44), Some(&b"PE\0\0"[..]));
        assert_eq!(pe.len(), 0x40 + 4 + 20);
    }

    #[test]
    fn zip_layout_offsets_are_consistent() {
        let l = ZipBuilder::new().stored("a", b"xyz").stored("bb", b"").layout_at(100);
        assert_eq!(l.data, vec![(100 + 31, 3), (100 + 34 + 32, 0)]);
        assert_eq!(l.cd.0, 100 + u64::try_from(l.locals.len()).unwrap());
        assert_eq!(l.cd.1, 47 + 48);
        assert_eq!(l.headers.len(), 95);
        assert_eq!(l.end_record, l.cd.0 + 95);
        assert_eq!(l.central.len(), 95 + 22);
    }

    #[test]
    fn base64_known_answers() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn crc32_known_answer() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn zip64_layout_places_records_in_order() {
        let l = ZipBuilder::new().stored("a", b"x").zip64().classic_real().layout_at(0);
        let end = usize::try_from(l.end_record - l.cd.0).unwrap();
        assert_eq!(l.central.get(end..end + 4), Some(&b"PK\x06\x06"[..]));
        assert_eq!(l.central.get(end + 56..end + 60), Some(&b"PK\x06\x07"[..]));
        assert_eq!(l.central.get(end + 76..end + 80), Some(&b"PK\x05\x06"[..]));
        assert_eq!(l.central.len(), end + 76 + 22);
    }
}
