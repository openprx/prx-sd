//! Clean-object expansion (design 9.3, M10, F16).
//!
//! Clean objects are stored as delivered (layer tars, rootfs tars, bottles,
//! npm tarballs, `.deb`, `.rpm`, wheels and sdists) and are expanded only
//! here, in the scan step:
//!
//! - only regular files are written, each to the hash store by its content
//!   hash, never by its member name;
//! - symbolic links and hard links are skipped and counted as links; device
//!   nodes, FIFOs, sockets and unknown entry types as specials;
//! - entries whose name is absolute, contains a `..` component or a NUL byte
//!   are skipped and counted as traversal names;
//! - the member name goes only into the lineage side table
//!   ([`crate::lineage`]);
//! - archive nesting is at most [`Limits::max_depth`] levels (a compression
//!   wrapper does not count as a level), with at most [`Limits::max_bytes`]
//!   and [`Limits::max_files`] per object, and members above
//!   [`Limits::max_member`] are skipped as oversize.

use std::io::{self, Cursor, Read, Seek, SeekFrom};

use crate::hashstore::{HashStore, Stored};
use crate::lineage;

/// Expansion limits per object.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_depth: u32,
    pub max_bytes: u64,
    pub max_files: u64,
    pub max_member: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_depth: 3,
            max_bytes: 2 * 1024 * 1024 * 1024,
            max_files: 100_000,
            max_member: 512 * 1024 * 1024,
        }
    }
}

/// Counters of one object's expansion.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    pub files: u64,
    pub skipped_links: u64,
    pub skipped_specials: u64,
    pub skipped_traversal: u64,
    pub oversize_member: u64,
    /// Members that could not be read (for example a CRC error).
    pub corrupt_members: u64,
    /// Containers whose structure could not be parsed to the end.
    pub structure_errors: u64,
    /// 1 when the byte or file limit stopped the expansion.
    pub limit_reached: u64,
}

/// One scanned file and where it came from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Entry {
    pub sha256: String,
    pub size: u64,
    pub lineage: String,
}

/// Result of expanding one object.
#[derive(Debug, Default)]
pub struct Expansion {
    pub entries: Vec<Entry>,
    pub counters: Counters,
}

/// Recognised container and stream formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Gzip,
    Xz,
    Zstd,
    Tar,
    Ar,
    Cpio,
    Rpm,
    Zip,
    Plain,
}

const PEEK: usize = 512;

fn classify(head: &[u8]) -> Kind {
    if head.starts_with(&[0x1f, 0x8b]) {
        Kind::Gzip
    } else if head.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
        Kind::Xz
    } else if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Kind::Zstd
    } else if head.starts_with(b"!<arch>\n") {
        Kind::Ar
    } else if head.starts_with(b"070701") || head.starts_with(b"070702") {
        Kind::Cpio
    } else if head.starts_with(&[0xed, 0xab, 0xee, 0xdb]) {
        Kind::Rpm
    } else if head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06") {
        Kind::Zip
    } else if head.get(257..262) == Some(b"ustar") {
        Kind::Tar
    } else {
        Kind::Plain
    }
}

/// Reads up to `n` bytes without losing them: returns the bytes and a reader
/// that yields them again followed by the rest.
type Peeked<R> = (Vec<u8>, io::Chain<Cursor<Vec<u8>>, R>);

fn peek<R: Read>(mut reader: R, n: usize) -> io::Result<Peeked<R>> {
    let mut head = Vec::with_capacity(n);
    reader.by_ref().take(n as u64).read_to_end(&mut head)?;
    let copy = head.clone();
    Ok((copy, Cursor::new(head).chain(reader)))
}

/// Why an entry name is refused, if it is.
fn traversal_name(name: &[u8]) -> bool {
    if name.is_empty() || name.contains(&0) || name.starts_with(b"/") {
        return true;
    }
    name.split(|&b| b == b'/').any(|c| c == b"..")
}

/// Expands one object file into `store`.
pub struct Expander<'a> {
    store: &'a mut HashStore,
    limits: Limits,
    bytes_left: u64,
    files_left: u64,
    out: Expansion,
}

/// Internal signal that the per-object budget is spent.
#[derive(Debug)]
enum Stop {
    Limit,
    Io(io::Error),
}

impl From<io::Error> for Stop {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl<'a> Expander<'a> {
    pub fn new(store: &'a mut HashStore, limits: Limits) -> Self {
        Self {
            store,
            limits,
            bytes_left: limits.max_bytes,
            files_left: limits.max_files,
            out: Expansion::default(),
        }
    }

    /// Expands the object read from `file`, whose lineage base is `base`
    /// (for example `distro-debian@sha256:…`). An object that is not a
    /// recognised container is stored as one file.
    pub fn expand_object<F: Read + Seek>(mut self, mut file: F, base: &str) -> io::Result<Expansion> {
        match self.expand_seekable(&mut file, base, 1, true) {
            Ok(()) => {}
            Err(Stop::Limit) => self.out.counters.limit_reached = 1,
            Err(Stop::Io(e)) => return Err(e),
        }
        self.out.entries.sort();
        Ok(self.out)
    }

    fn expand_seekable<F: Read + Seek>(
        &mut self,
        file: &mut F,
        lineage: &str,
        depth: u32,
        top: bool,
    ) -> Result<(), Stop> {
        let mut head = [0u8; PEEK];
        let n = read_up_to(file, &mut head)?;
        file.seek(SeekFrom::Start(0))?;
        let kind = classify(head.get(..n).unwrap_or_default());
        match kind {
            Kind::Zip => self.expand_zip(file, lineage, depth),
            Kind::Plain if top => self.store_member(file, lineage).map(|_| ()),
            Kind::Plain => Ok(()),
            _ => self.expand_stream(kind, file, lineage, depth, top),
        }
    }

    /// Expands a stream format. For a compression wrapper, the inner stream
    /// is classified again at the same depth.
    fn expand_stream(
        &mut self,
        kind: Kind,
        reader: &mut dyn Read,
        lineage: &str,
        depth: u32,
        top: bool,
    ) -> Result<(), Stop> {
        let result = match kind {
            Kind::Gzip => self.expand_decompressed(&mut flate2::read::MultiGzDecoder::new(reader), lineage, depth, top),
            Kind::Xz => self.expand_decompressed(&mut lzma_rust2::XzReader::new(reader, true), lineage, depth, top),
            Kind::Zstd => match zstd::stream::read::Decoder::new(reader) {
                Ok(mut d) => self.expand_decompressed(&mut d, lineage, depth, top),
                Err(e) => Err(Stop::Io(e)),
            },
            Kind::Tar => self.expand_tar(reader, lineage, depth),
            Kind::Ar => self.expand_ar(reader, lineage, depth),
            Kind::Cpio => self.expand_cpio(reader, lineage, depth),
            Kind::Rpm => self.expand_rpm(reader, lineage, depth),
            Kind::Zip | Kind::Plain => Ok(()),
        };
        match result {
            Err(Stop::Io(_)) => {
                // A malformed container ends its own expansion; what was
                // written so far stays, and the error is counted.
                self.out.counters.structure_errors += 1;
                Ok(())
            }
            other => other,
        }
    }

    fn expand_decompressed(&mut self, reader: &mut dyn Read, lineage: &str, depth: u32, top: bool) -> Result<(), Stop> {
        // The decompressed stream counts against the byte budget as it is read.
        let budget = self.bytes_left.saturating_add(1);
        let (head, mut chained) = peek(reader.take(budget), PEEK)?;
        match classify(&head) {
            k @ (Kind::Tar | Kind::Ar | Kind::Cpio) => self.expand_stream(k, &mut chained, lineage, depth, top),
            k @ (Kind::Gzip | Kind::Xz | Kind::Zstd) if top => self.expand_stream(k, &mut chained, lineage, depth, top),
            _ if top => {
                // A compressed single file (or a compressed zip or rpm):
                // store the decompressed bytes, then expand them if they are
                // a container.
                if let Some(sha) = self.store_member(&mut chained, lineage)? {
                    let mut f = self.store.open_stored(&sha)?;
                    let mut h = [0u8; PEEK];
                    let n = read_up_to(&mut f, &mut h)?;
                    if matches!(classify(h.get(..n).unwrap_or_default()), Kind::Zip | Kind::Rpm) {
                        f.seek(SeekFrom::Start(0))?;
                        return self.expand_seekable(&mut f, lineage, depth, false);
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Stores one regular member and, when depth allows and it is itself a
    /// container, expands it one level deeper. Returns its hash.
    fn store_member<R: Read + ?Sized>(&mut self, reader: &mut R, lineage: &str) -> Result<Option<String>, Stop> {
        if self.files_left == 0 || self.bytes_left == 0 {
            return Err(Stop::Limit);
        }
        self.files_left -= 1;
        let limit = self.limits.max_member.min(self.bytes_left);
        match self.store.store(reader, limit)? {
            Stored::Oversize => {
                if limit < self.limits.max_member {
                    return Err(Stop::Limit);
                }
                self.out.counters.oversize_member += 1;
                Ok(None)
            }
            Stored::File { sha256, size, .. } => {
                self.bytes_left = self.bytes_left.saturating_sub(size);
                self.out.counters.files += 1;
                self.out.entries.push(Entry {
                    sha256: sha256.clone(),
                    size,
                    lineage: lineage::bounded(lineage.to_owned()),
                });
                Ok(Some(sha256))
            }
        }
    }

    /// Stores a member and recurses into it if it is a container.
    fn member<R: Read + ?Sized>(&mut self, reader: &mut R, lineage: &str, depth: u32) -> Result<(), Stop> {
        let Some(sha) = self.store_member(reader, lineage)? else {
            return Ok(());
        };
        if depth >= self.limits.max_depth {
            return Ok(());
        }
        let mut f = self.store.open_stored(&sha)?;
        let mut h = [0u8; PEEK];
        let n = read_up_to(&mut f, &mut h)?;
        f.seek(SeekFrom::Start(0))?;
        match classify(h.get(..n).unwrap_or_default()) {
            Kind::Plain => Ok(()),
            Kind::Zip => self.expand_zip(&mut f, lineage, depth + 1),
            k => self.expand_stream(k, &mut f, lineage, depth + 1, false),
        }
    }

    fn check_name(&mut self, name: &[u8]) -> bool {
        let trimmed = name.strip_prefix(b"./").unwrap_or(name);
        if trimmed.is_empty() {
            return false;
        }
        if traversal_name(trimmed) {
            self.out.counters.skipped_traversal += 1;
            return false;
        }
        true
    }

    fn expand_tar(&mut self, reader: &mut dyn Read, lineage: &str, depth: u32) -> Result<(), Stop> {
        let mut archive = tar::Archive::new(reader);
        for entry in archive.entries()? {
            let mut entry = entry?;
            let et = entry.header().entry_type();
            let name = entry.path_bytes().into_owned();
            if et.is_dir() || et.is_pax_global_extensions() || et.is_pax_local_extensions() {
                continue;
            }
            if et.is_symlink() || et.is_hard_link() {
                self.out.counters.skipped_links += 1;
                continue;
            }
            if !(et.is_file() || et.is_contiguous() || et.is_gnu_sparse()) {
                self.out.counters.skipped_specials += 1;
                continue;
            }
            if !self.check_name(&name) {
                continue;
            }
            let child = lineage::child(lineage, &name);
            self.member(&mut entry, &child, depth)?;
        }
        Ok(())
    }

    fn expand_ar(&mut self, reader: &mut dyn Read, lineage: &str, depth: u32) -> Result<(), Stop> {
        let mut magic = [0u8; 8];
        reader.read_exact(&mut magic)?;
        loop {
            let mut hdr = [0u8; 60];
            match read_up_to(reader, &mut hdr)? {
                0 => return Ok(()),
                60 => {}
                _ => return Err(Stop::Io(invalid("truncated ar header"))),
            }
            if hdr.get(58..60) != Some(b"`\n") {
                return Err(Stop::Io(invalid("bad ar member magic")));
            }
            let size = parse_ascii_num(hdr.get(48..58).unwrap_or_default(), 10)?;
            let raw_name = trim_ascii_right(hdr.get(..16).unwrap_or_default());
            let mut body = Read::take(&mut *reader, size);
            let name: Vec<u8> = if let Some(len) = raw_name.strip_prefix(b"#1/") {
                // BSD long name: the name is the first `len` bytes of the body.
                let len = parse_ascii_num(len, 10)?;
                let mut n = vec![0u8; usize::try_from(len.min(4096)).unwrap_or(4096)];
                body.read_exact(&mut n)?;
                n
            } else {
                raw_name.strip_suffix(b"/").unwrap_or(raw_name).to_vec()
            };
            let special =
                raw_name == b"/" || raw_name == b"//" || raw_name.starts_with(b"__.SYMDEF") || name.is_empty();
            if !special && self.check_name(&name) {
                let child = lineage::child(lineage, &name);
                self.member(&mut body, &child, depth)?;
            }
            io::copy(&mut body, &mut io::sink())?;
            if size % 2 == 1 {
                let mut pad = [0u8; 1];
                let _ = read_up_to(reader, &mut pad)?;
            }
        }
    }

    fn expand_cpio(&mut self, reader: &mut dyn Read, lineage: &str, depth: u32) -> Result<(), Stop> {
        loop {
            let mut hdr = [0u8; 110];
            reader.read_exact(&mut hdr)?;
            let magic = hdr.get(..6).unwrap_or_default();
            if magic != b"070701" && magic != b"070702" {
                return Err(Stop::Io(invalid("bad cpio magic")));
            }
            let field = |i: usize| parse_ascii_num(hdr.get(6 + i * 8..14 + i * 8).unwrap_or_default(), 16);
            let mode = field(1)?;
            let nlink = field(4)?;
            let filesize = field(6)?;
            let namesize = field(11)?;
            if namesize == 0 || namesize > 4096 {
                return Err(Stop::Io(invalid("bad cpio name size")));
            }
            let mut name = vec![0u8; usize::try_from(namesize).unwrap_or(0)];
            reader.read_exact(&mut name)?;
            if name.last() == Some(&0) {
                name.pop();
            }
            skip(reader, pad4(110 + namesize))?;
            if name == b"TRAILER!!!" {
                return Ok(());
            }
            let mut body = Read::take(&mut *reader, filesize);
            match mode & 0o170_000 {
                0o040_000 => {}
                0o120_000 => self.out.counters.skipped_links += 1,
                0o100_000 if filesize == 0 && nlink > 1 => self.out.counters.skipped_links += 1,
                0o100_000 => {
                    if self.check_name(&name) {
                        let child = lineage::child(lineage, &name);
                        self.member(&mut body, &child, depth)?;
                    }
                }
                _ => self.out.counters.skipped_specials += 1,
            }
            io::copy(&mut body, &mut io::sink())?;
            skip(reader, pad4(filesize))?;
        }
    }

    fn expand_rpm(&mut self, reader: &mut dyn Read, lineage: &str, depth: u32) -> Result<(), Stop> {
        // Lead (96 bytes), signature header padded to 8, main header.
        skip(reader, 96)?;
        let sig = read_rpm_header(reader)?;
        skip(reader, (8 - (sig % 8)) % 8)?;
        let _ = read_rpm_header(reader)?;
        let (head, mut chained) = peek(reader, PEEK)?;
        match classify(&head) {
            k @ (Kind::Gzip | Kind::Xz | Kind::Zstd | Kind::Cpio) => {
                self.expand_stream(k, &mut chained, lineage, depth, false)
            }
            _ => Err(Stop::Io(invalid("unsupported rpm payload"))),
        }
    }

    fn expand_zip<F: Read + Seek>(&mut self, file: &mut F, lineage: &str, depth: u32) -> Result<(), Stop> {
        let Ok(mut archive) = zip::ZipArchive::new(file) else {
            self.out.counters.structure_errors += 1;
            return Ok(());
        };
        for i in 0..archive.len() {
            let Ok(mut entry) = archive.by_index(i) else {
                self.out.counters.corrupt_members += 1;
                continue;
            };
            let name = entry.name_raw().to_vec();
            if entry.is_dir() {
                continue;
            }
            if entry.is_symlink() {
                self.out.counters.skipped_links += 1;
                continue;
            }
            if let Some(mode) = entry.unix_mode()
                && mode & 0o170_000 != 0
                && mode & 0o170_000 != 0o100_000
            {
                self.out.counters.skipped_specials += 1;
                continue;
            }
            if !self.check_name(&name) {
                continue;
            }
            let child = lineage::child(lineage, &name);
            match self.member(&mut entry, &child, depth) {
                Ok(()) => {}
                Err(Stop::Io(_)) => self.out.counters.corrupt_members += 1,
                Err(Stop::Limit) => return Err(Stop::Limit),
            }
        }
        Ok(())
    }
}

fn read_rpm_header(reader: &mut dyn Read) -> Result<u64, Stop> {
    let mut h = [0u8; 16];
    reader.read_exact(&mut h)?;
    if h.get(..3) != Some(&[0x8e, 0xad, 0xe8]) {
        return Err(Stop::Io(invalid("bad rpm header magic")));
    }
    let be = |r: std::ops::Range<usize>| -> u64 {
        h.get(r)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map_or(0, |b| u64::from(u32::from_be_bytes(b)))
    };
    let count = be(8..12);
    let data = be(12..16);
    if count > 100_000 || data > 256 * 1024 * 1024 {
        return Err(Stop::Io(invalid("rpm header too large")));
    }
    let size = count * 16 + data;
    skip(reader, size)?;
    Ok(16 + size)
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

const fn pad4(n: u64) -> u64 {
    (4 - (n % 4)) % 4
}

fn skip<R: Read + ?Sized>(reader: &mut R, n: u64) -> io::Result<()> {
    let copied = io::copy(&mut reader.take(n), &mut io::sink())?;
    if copied == n { Ok(()) } else { Err(invalid("truncated")) }
}

fn read_up_to<R: Read + ?Sized>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let Some(rest) = buf.get_mut(filled..) else { break };
        match reader.read(rest) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

fn trim_ascii_right(b: &[u8]) -> &[u8] {
    let end = b.iter().rposition(|&c| c != b' ').map_or(0, |i| i + 1);
    b.get(..end).unwrap_or_default()
}

fn parse_ascii_num(b: &[u8], radix: u32) -> io::Result<u64> {
    let s = std::str::from_utf8(trim_ascii_right(b)).map_err(|_| invalid("bad number"))?;
    u64::from_str_radix(s.trim(), radix).map_err(|_| invalid("bad number"))
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::hashstore::sha256_hex;
    use std::io::Write;

    const EICAR: &[u8] = br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    fn raw_tar_entry(out: &mut Vec<u8>, name: &[u8], typeflag: u8, data: &[u8], link: &[u8]) {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name);
        h[100..108].copy_from_slice(b"0000644\0");
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        let size = format!("{:011o}\0", data.len());
        h[124..136].copy_from_slice(size.as_bytes());
        h[136..148].copy_from_slice(b"00000000000\0");
        h[156] = typeflag;
        h[157..157 + link.len()].copy_from_slice(link);
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        let ck = format!("{sum:06o}\0 ");
        h[148..156].copy_from_slice(ck.as_bytes());
        out.extend_from_slice(&h);
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }

    fn finish_tar(mut t: Vec<u8>) -> Vec<u8> {
        t.extend_from_slice(&[0u8; 1024]);
        t
    }

    fn expand(bytes: &[u8]) -> (tempfile::TempDir, Expansion) {
        let dir = tempfile::tempdir().unwrap();
        let mut store = HashStore::open(dir.path()).unwrap();
        let exp = Expander::new(&mut store, Limits::default())
            .expand_object(Cursor::new(bytes.to_vec()), "distro-test@sha256:00")
            .unwrap();
        (dir, exp)
    }

    fn listing(dir: &std::path::Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn clean_expansion_rejects_traversal_links_specials() {
        let mut t = Vec::new();
        raw_tar_entry(&mut t, b"usr/bin/ok", b'0', b"regular content", b"");
        raw_tar_entry(&mut t, b"../../etc/evil", b'0', EICAR, b"");
        raw_tar_entry(&mut t, b"/abs/evil", b'0', b"absolute", b"");
        raw_tar_entry(&mut t, b"a/../../b", b'0', b"dotdot inside", b"");
        raw_tar_entry(&mut t, b"usr/lib/link", b'2', b"", b"/etc/shadow");
        raw_tar_entry(&mut t, b"usr/lib/hard", b'1', b"", b"usr/bin/ok");
        raw_tar_entry(&mut t, b"dev/null", b'3', b"", b"");
        raw_tar_entry(&mut t, b"dev/sda", b'4', b"", b"");
        raw_tar_entry(&mut t, b"run/fifo", b'6', b"", b"");
        let tar = finish_tar(t);
        let (dir, exp) = expand(&tar);
        assert_eq!(exp.counters.files, 1);
        assert_eq!(exp.counters.skipped_traversal, 3);
        assert_eq!(exp.counters.skipped_links, 2);
        assert_eq!(exp.counters.skipped_specials, 3);
        assert_eq!(listing(dir.path()), vec![sha256_hex(b"regular content")]);
        // Nothing was written outside the store.
        assert!(!dir.path().parent().unwrap().join("etc").exists());
    }

    #[test]
    fn clean_expansion_writes_hash_names_only() {
        let mut t = Vec::new();
        raw_tar_entry(&mut t, b"usr/bin/ls", b'0', b"ls binary", b"");
        raw_tar_entry(&mut t, b"usr/bin/l s\xff!x", b'0', EICAR, b"");
        raw_tar_entry(&mut t, b"usr/bin/copy", b'0', b"ls binary", b"");
        let tar = finish_tar(t);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&tar).unwrap();
        let (dir, exp) = expand(&gz.finish().unwrap());
        let names = listing(dir.path());
        assert_eq!(names.len(), 2, "identical content is stored once");
        assert!(names.iter().all(|n| crate::hashstore::is_hex64(n)));
        assert_eq!(exp.entries.len(), 3, "each lineage is reported");
        let lineages: Vec<&str> = exp.entries.iter().map(|e| e.lineage.as_str()).collect();
        assert!(lineages.contains(&"distro-test@sha256:00%21/usr/bin/l%20s%FF%21x"));
        assert!(lineages.contains(&"distro-test@sha256:00%21/usr/bin/copy"));
    }

    fn ar_member(out: &mut Vec<u8>, name: &str, data: &[u8]) {
        let hdr = format!(
            "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            0,
            0,
            0,
            "100644",
            data.len()
        );
        assert_eq!(hdr.len(), 60);
        out.extend_from_slice(hdr.as_bytes());
        out.extend_from_slice(data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
    }

    #[test]
    fn deb_ar_with_xz_data_tar_is_expanded() {
        let mut t = Vec::new();
        raw_tar_entry(&mut t, b"./usr/bin/tool", b'0', b"tool bytes", b"");
        let tar = finish_tar(t);
        let mut xz = lzma_rust2::XzWriter::new(Vec::new(), lzma_rust2::XzOptions::default()).unwrap();
        xz.write_all(&tar).unwrap();
        let data_tar_xz = xz.finish().unwrap();
        let mut deb = b"!<arch>\n".to_vec();
        ar_member(&mut deb, "debian-binary", b"2.0\n");
        ar_member(&mut deb, "data.tar.xz", &data_tar_xz);
        let (_dir, exp) = expand(&deb);
        let lineages: Vec<&str> = exp.entries.iter().map(|e| e.lineage.as_str()).collect();
        assert!(
            lineages.contains(&"distro-test@sha256:00%21/data.tar.xz%21/usr/bin/tool"),
            "{lineages:?}"
        );
        assert!(exp.entries.iter().any(|e| e.sha256 == sha256_hex(b"tool bytes")));
    }

    fn cpio_entry(out: &mut Vec<u8>, name: &[u8], mode: u32, nlink: u32, data: &[u8]) {
        let namesize = name.len() + 1;
        let h = format!(
            "070701{:08x}{mode:08x}{:08x}{:08x}{nlink:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{namesize:08x}{:08x}",
            1,
            0,
            0,
            0,
            data.len(),
            0,
            0,
            0,
            0,
            0
        );
        out.extend_from_slice(h.as_bytes());
        out.extend_from_slice(name);
        out.push(0);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        out.extend_from_slice(data);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }

    #[test]
    fn rpm_cpio_payload_is_expanded_and_specials_skipped() {
        let mut cpio = Vec::new();
        cpio_entry(&mut cpio, b"./usr/bin/rpmtool", 0o100_755, 1, b"rpm tool");
        cpio_entry(&mut cpio, b"./usr/bin/link", 0o120_777, 1, b"rpmtool");
        cpio_entry(&mut cpio, b"./dev/x", 0o020_644, 1, b"");
        cpio_entry(&mut cpio, b"TRAILER!!!", 0, 1, b"");
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&cpio).unwrap();
        let payload = gz.finish().unwrap();
        let mut rpm = vec![0xed, 0xab, 0xee, 0xdb];
        rpm.resize(96, 0);
        // Signature header: no entries, 4 data bytes, then pad to 8.
        rpm.extend_from_slice(&[0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4]);
        rpm.extend_from_slice(&[0, 0, 0, 0]);
        rpm.extend_from_slice(&[0, 0, 0, 0]);
        rpm.extend_from_slice(&[0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        rpm.extend_from_slice(&payload);
        let (_dir, exp) = expand(&rpm);
        assert_eq!(exp.counters.files, 1, "{:?}", exp.counters);
        assert_eq!(exp.counters.skipped_links, 1);
        assert_eq!(exp.counters.skipped_specials, 1);
        assert_eq!(exp.entries[0].lineage, "distro-test@sha256:00%21/usr/bin/rpmtool");
    }

    #[test]
    fn wheel_zip_is_expanded_and_traversal_skipped() {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut buf);
            let o = zip::write::SimpleFileOptions::default();
            w.start_file("pkg/__init__.py", o).unwrap();
            w.write_all(b"print('x')").unwrap();
            w.start_file("../escape.py", o).unwrap();
            w.write_all(b"escape").unwrap();
            w.finish().unwrap();
        }
        let (dir, exp) = expand(buf.get_ref());
        assert_eq!(exp.counters.files, 1);
        assert_eq!(exp.counters.skipped_traversal, 1);
        assert_eq!(listing(dir.path()), vec![sha256_hex(b"print('x')")]);
    }

    #[test]
    fn depth_and_file_limits_hold() {
        // A tar inside a tar inside a tar inside a tar: the innermost is not
        // expanded at depth 3.
        let mut inner = Vec::new();
        raw_tar_entry(&mut inner, b"deep", b'0', b"deepest", b"");
        let mut level = finish_tar(inner);
        for i in 0..3 {
            let mut t = Vec::new();
            raw_tar_entry(&mut t, format!("l{i}.tar").as_bytes(), b'0', &level, b"");
            level = finish_tar(t);
        }
        let (_dir, exp) = expand(&level);
        assert!(!exp.entries.iter().any(|e| e.sha256 == sha256_hex(b"deepest")));

        let mut t = Vec::new();
        for i in 0..5 {
            raw_tar_entry(
                &mut t,
                format!("f{i}").as_bytes(),
                b'0',
                format!("c{i}").as_bytes(),
                b"",
            );
        }
        let tar = finish_tar(t);
        let dir = tempfile::tempdir().unwrap();
        let mut store = HashStore::open(dir.path()).unwrap();
        let limits = Limits {
            max_files: 3,
            ..Limits::default()
        };
        let exp = Expander::new(&mut store, limits)
            .expand_object(Cursor::new(tar), "x")
            .unwrap();
        assert_eq!(exp.counters.files, 3);
        assert_eq!(exp.counters.limit_reached, 1);
    }

    #[test]
    fn oversize_member_is_skipped() {
        let mut t = Vec::new();
        raw_tar_entry(&mut t, b"big", b'0', &[7u8; 2000], b"");
        raw_tar_entry(&mut t, b"small", b'0', b"s", b"");
        let tar = finish_tar(t);
        let dir = tempfile::tempdir().unwrap();
        let mut store = HashStore::open(dir.path()).unwrap();
        let limits = Limits {
            max_member: 1000,
            ..Limits::default()
        };
        let exp = Expander::new(&mut store, limits)
            .expand_object(Cursor::new(tar), "x")
            .unwrap();
        assert_eq!(exp.counters.oversize_member, 1);
        assert_eq!(exp.counters.files, 1);
    }

    #[test]
    fn plain_object_is_stored_as_one_file() {
        let (dir, exp) = expand(b"\x7fELF plain");
        assert_eq!(exp.entries.len(), 1);
        assert_eq!(exp.entries[0].lineage, "distro-test@sha256:00");
        assert_eq!(listing(dir.path()).len(), 1);
    }
}
