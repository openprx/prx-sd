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

/// Byte layout of a built archive.
#[derive(Debug, Clone)]
pub struct ZipLayout {
    /// Local headers and data, to be placed at `local_base`.
    pub locals: Vec<u8>,
    /// Central directory and end records, to be placed at `cd_base`.
    pub central: Vec<u8>,
    /// Data range of each member as written (`local_base` + relative offset, length).
    pub data: Vec<(u64, u64)>,
    /// Central directory start and size as written.
    pub cd: (u64, u64),
}

/// Builds stored (uncompressed) zip archives with exact control over the
/// offsets written into the central directory.
#[derive(Debug, Clone, Default)]
pub struct ZipBuilder {
    members: Vec<(String, Vec<u8>)>,
    zip64: bool,
}

fn u16_of(n: usize) -> [u8; 2] {
    u16::try_from(n).unwrap_or(u16::MAX).to_le_bytes()
}

fn u32_of(n: u64) -> [u8; 4] {
    u32::try_from(n).unwrap_or(u32::MAX).to_le_bytes()
}

fn len64(v: &[u8]) -> u64 {
    u64::try_from(v.len()).unwrap_or(u64::MAX)
}

impl ZipBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a stored member (CRC written as 0; readers that check it are not the subject here).
    #[must_use]
    pub fn stored(mut self, name: &str, data: &[u8]) -> Self {
        self.members.push((name.to_string(), data.to_vec()));
        self
    }

    /// Writes a ZIP64 end record and locator before the classic end record,
    /// whose fields are then the ZIP64 markers.
    #[must_use]
    pub const fn zip64(mut self) -> Self {
        self.zip64 = true;
        self
    }

    /// Locals written for `local_base`, central directory offset written as `cd_base`.
    pub fn layout(&self, local_base: u64, cd_base: u64) -> ZipLayout {
        let mut locals = Vec::new();
        let mut central = Vec::new();
        let mut data = Vec::new();
        for (name, body) in &self.members {
            let rel = len64(&locals);
            locals.extend_from_slice(b"PK\x03\x04");
            locals.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0]); // version, flags, method, time, date
            locals.extend_from_slice(&[0, 0, 0, 0]); // crc
            locals.extend_from_slice(&u32_of(len64(body)));
            locals.extend_from_slice(&u32_of(len64(body)));
            locals.extend_from_slice(&u16_of(name.len()));
            locals.extend_from_slice(&[0, 0]); // extra length
            locals.extend_from_slice(name.as_bytes());
            data.push((local_base + len64(&locals), len64(body)));
            locals.extend_from_slice(body);

            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]); // made, needed, flags, method, time, date
            central.extend_from_slice(&[0, 0, 0, 0]); // crc
            central.extend_from_slice(&u32_of(len64(body)));
            central.extend_from_slice(&u32_of(len64(body)));
            central.extend_from_slice(&u16_of(name.len()));
            central.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]); // extra, comment, disk, int attr, ext attr
            central.extend_from_slice(&u32_of(local_base + rel));
            central.extend_from_slice(name.as_bytes());
        }
        let cd_size = len64(&central);
        let entries = u64::try_from(self.members.len()).unwrap_or(u64::MAX);
        if self.zip64 {
            let z64_pos = cd_base + cd_size;
            central.extend_from_slice(b"PK\x06\x06");
            central.extend_from_slice(&44u64.to_le_bytes());
            central.extend_from_slice(&[45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]); // made, needed, disk, cd disk
            central.extend_from_slice(&entries.to_le_bytes());
            central.extend_from_slice(&entries.to_le_bytes());
            central.extend_from_slice(&cd_size.to_le_bytes());
            central.extend_from_slice(&cd_base.to_le_bytes());
            central.extend_from_slice(b"PK\x06\x07");
            central.extend_from_slice(&[0, 0, 0, 0]);
            central.extend_from_slice(&z64_pos.to_le_bytes());
            central.extend_from_slice(&[1, 0, 0, 0]);
            central.extend_from_slice(b"PK\x05\x06");
            central.extend_from_slice(&[0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF]);
            central.extend_from_slice(&[0xFF; 8]);
            central.extend_from_slice(&[0, 0]);
        } else {
            central.extend_from_slice(b"PK\x05\x06");
            central.extend_from_slice(&[0, 0, 0, 0]);
            central.extend_from_slice(&u16_of(self.members.len()));
            central.extend_from_slice(&u16_of(self.members.len()));
            central.extend_from_slice(&u32_of(cd_size));
            central.extend_from_slice(&u32_of(cd_base));
            central.extend_from_slice(&[0, 0]);
        }
        ZipLayout {
            locals,
            central,
            data,
            cd: (cd_base, cd_size),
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
    }
}
