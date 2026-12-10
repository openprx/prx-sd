//! Unpacking the `prx-sd-signatures` tarball (design 4.4, 9.2 step 3).
//!
//! `sigs-fetch` stores the tarball as delivered, `prx-bench-sigs/prxsd/<commit>.tar.gz`,
//! because the fetcher has no tar or inflate code. The scan step unpacks it
//! into its own tmpfs (`/data/sigs/<commit>`) before preparing the split
//! data directories; `/sigs` itself stays read-only.
//!
//! The walk is strict and fails closed: every entry must be a directory or
//! a regular file (the pax global header GitHub writes is skipped); names
//! must be relative, without `..`, `.`, empty components or NUL; no
//! duplicates; at most [`MAX_ENTRIES`] entries, [`MAX_FILE`] per file and
//! [`MAX_TOTAL`] in total. Every inflated byte, of skipped entries too,
//! counts against [`MAX_STREAM`], so a gzip bomb in an entry outside the
//! contract cannot run the inflater unbounded. The single top-level directory of a GitHub
//! tarball is stripped, and only the contract directories `yara/`, `ioc/`
//! and `hashes/` are written. Files are created with
//! `O_CREAT|O_EXCL|O_NOFOLLOW` in a directory this step has just made.
//!
//! `/data` is a tmpfs shared with the split data directories. Running out
//! of space (`ENOSPC`) at any point removes the partial tree and reports
//! [`SigsError::Space`], printed as `sigs=refused reason=space`.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::{error, fmt};

use rustix::fs::{Mode, OFlags};

pub const MAX_ENTRIES: u64 = 200_000;
pub const MAX_FILE: u64 = 512 * 1024 * 1024;
/// The unpacked total. `/data` (a 4 GiB tmpfs) holds the signature set, a
/// retro set and the split directories that copy them, about five times
/// the set in the worst case, so the set is capped at 768 MiB.
pub const MAX_TOTAL: u64 = 768 * 1024 * 1024;
/// The compressed tarball cap, the same as the fetcher's.
pub const MAX_TARBALL: u64 = 2 * 1024 * 1024 * 1024;
/// The uncompressed tar stream cap: every byte the inflater produces, headers
/// and skipped entries included (the same cap as `index-names` uses for this
/// tarball).
pub const MAX_STREAM: u64 = 1024 * 1024 * 1024;

/// The top-level directories `sd update` reads (the repository contract).
pub const CONTRACT_DIRS: [&str; 3] = ["yara", "ioc", "hashes"];

/// What the unpack did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Unpacked {
    pub files: u64,
    pub bytes: u64,
    pub skipped_outside_contract: u64,
}

/// Why a signature set could not be prepared.
#[derive(Debug)]
pub enum SigsError {
    /// The unpack ran out of space in `/data`; nothing was left behind.
    Space,
    /// The tarball or its path was refused, or another I/O error.
    Refused(io::Error),
}

impl fmt::Display for SigsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Space => f.write_str("sigs=refused reason=space"),
            Self::Refused(e) => write!(f, "sigs=refused reason=invalid ({})", e.kind()),
        }
    }
}

impl error::Error for SigsError {}

/// True for "no space left on device".
pub fn is_space(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::StorageFull || e.raw_os_error() == Some(rustix::io::Errno::NOSPC.raw_os_error())
}

impl From<io::Error> for SigsError {
    fn from(e: io::Error) -> Self {
        if is_space(&e) { Self::Space } else { Self::Refused(e) }
    }
}

impl From<rustix::io::Errno> for SigsError {
    fn from(e: rustix::io::Errno) -> Self {
        io::Error::from(e).into()
    }
}

fn invalid(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// The commit a `<commit>.tar.gz` names.
pub fn commit_of_tarball(path: &Path) -> Option<&str> {
    let name = path.file_name()?.to_str()?.strip_suffix(".tar.gz")?;
    (name.len() == 40 && name.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))).then_some(name)
}

fn components(raw: &[u8], is_dir: bool) -> io::Result<Vec<String>> {
    if raw.is_empty() || raw.contains(&0) || raw.starts_with(b"/") {
        return Err(invalid("tar entry name"));
    }
    let s = std::str::from_utf8(raw).map_err(|_| invalid("tar entry name"))?;
    let s = if is_dir { s.strip_suffix('/').unwrap_or(s) } else { s };
    let parts: Vec<String> = s.split('/').map(str::to_owned).collect();
    if parts.iter().any(|p| p.is_empty() || p == "." || p == "..") {
        return Err(invalid("tar entry name"));
    }
    Ok(parts)
}

/// Opens one output file of the unpack.
type Create<'a> = dyn FnMut(&Path) -> io::Result<Box<dyn Write>> + 'a;

fn create_file(path: &Path) -> io::Result<Box<dyn Write>> {
    let fd = rustix::fs::open(
        path,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o644),
    )?;
    Ok(Box::new(File::from(fd)))
}

/// Unpacks a gzip tarball stream into `dest`, which must not exist yet. On
/// any failure, `ENOSPC` included, `dest` is removed.
pub fn unpack<R: Read>(tarball: R, dest: &Path) -> Result<Unpacked, SigsError> {
    unpack_with(tarball, dest, &mut create_file)
}

fn unpack_with<R: Read>(tarball: R, dest: &Path, create: &mut Create<'_>) -> Result<Unpacked, SigsError> {
    std::fs::create_dir(dest)?;
    let result = unpack_inner(tarball, dest, create);
    if result.is_err() {
        let _ = std::fs::remove_dir_all(dest);
    }
    Ok(result?)
}

fn unpack_inner<R: Read>(tarball: R, dest: &Path, create: &mut Create<'_>) -> io::Result<Unpacked> {
    unpack_tar(flate2::read::GzDecoder::new(tarball.take(MAX_TARBALL)), dest, create)
}

/// A reader that fails once more than `left` bytes have come through.
struct StreamCap<R> {
    inner: R,
    left: u64,
}

impl<R: Read> Read for StreamCap<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // Ask for at most one byte past the cap, so crossing it is seen without reading further.
        let want = buf
            .len()
            .min(usize::try_from(self.left.saturating_add(1)).unwrap_or(usize::MAX));
        let Some(part) = buf.get_mut(..want) else {
            return Ok(0);
        };
        let n = self.inner.read(part)?;
        let n64 = n as u64;
        if n64 > self.left {
            return Err(invalid("tarball decompresses past its cap"));
        }
        self.left -= n64;
        Ok(n)
    }
}

fn unpack_tar<R: Read>(tar: R, dest: &Path, create: &mut Create<'_>) -> io::Result<Unpacked> {
    unpack_tar_capped(tar, dest, create, MAX_STREAM)
}

fn unpack_tar_capped<R: Read>(tar: R, dest: &Path, create: &mut Create<'_>, cap: u64) -> io::Result<Unpacked> {
    let mut archive = tar::Archive::new(StreamCap { inner: tar, left: cap });
    let mut out = Unpacked::default();
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut top: Option<String> = None;
    let mut entries = 0u64;
    for entry in archive.entries()? {
        let mut entry = entry?;
        let et = entry.header().entry_type();
        if et.is_pax_global_extensions() {
            continue;
        }
        entries += 1;
        if entries > MAX_ENTRIES {
            return Err(invalid("too many tar entries"));
        }
        let is_dir = et.is_dir();
        if !(is_dir || et.is_file()) {
            return Err(invalid("tar entry is not a file or directory"));
        }
        let parts = components(&entry.path_bytes(), is_dir)?;
        if !names.insert(parts.join("/")) {
            return Err(invalid("duplicate tar entry"));
        }
        // One top-level directory, stripped.
        let (first, rest) = parts.split_first().ok_or_else(|| invalid("tar entry name"))?;
        match &top {
            None => top = Some(first.clone()),
            Some(t) if t == first => {}
            Some(_) => return Err(invalid("more than one top-level directory")),
        }
        let Some(dir) = rest.first() else { continue };
        if !CONTRACT_DIRS.contains(&dir.as_str()) {
            out.skipped_outside_contract += 1;
            continue;
        }
        let rel: PathBuf = rest.iter().collect();
        let path = dest.join(&rel);
        if is_dir {
            std::fs::create_dir_all(&path)?;
            continue;
        }
        let size = entry.size();
        if size > MAX_FILE {
            return Err(invalid("tar entry too large"));
        }
        out.bytes = out.bytes.saturating_add(size);
        if out.bytes > MAX_TOTAL {
            return Err(invalid("tarball too large"));
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut f = create(&path)?;
        let n = io::copy(&mut (&mut entry).take(MAX_FILE), &mut f)?;
        if n != size {
            return Err(invalid("short tar entry"));
        }
        f.flush()?;
        out.files += 1;
    }
    if top.is_none() {
        return Err(invalid("empty tarball"));
    }
    Ok(out)
}

/// Resolves `--sigs`: a directory is used as it is; a `<commit>.tar.gz` is
/// unpacked once into `<data>/sigs/<commit>`.
pub fn resolve(sigs: &Path, data: &Path) -> Result<PathBuf, SigsError> {
    if std::fs::symlink_metadata(sigs)?.is_dir() {
        return Ok(sigs.to_path_buf());
    }
    let commit = commit_of_tarball(sigs).ok_or_else(|| invalid("signature tarball is not <commit>.tar.gz"))?;
    let root = data.join("sigs");
    std::fs::create_dir_all(&root)?;
    let dest = root.join(commit);
    if dest.is_dir() {
        return Ok(dest);
    }
    unpack(open_tarball(sigs)?, &dest)?;
    Ok(dest)
}

/// Opens the tarball without following a link (`O_NOFOLLOW`; `O_NONBLOCK` so a
/// FIFO cannot block the open) and checks the descriptor, not the path: a
/// regular file of at most [`MAX_TARBALL`] bytes.
fn open_tarball(path: &Path) -> io::Result<File> {
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let file = File::from(fd);
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(invalid("signature tarball is not a regular file"));
    }
    if meta.len() > MAX_TARBALL {
        return Err(invalid("signature tarball too large"));
    }
    Ok(file)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    /// A raw ustar entry, so that entries the `tar` builder refuses can be made.
    fn raw_entry(out: &mut Vec<u8>, name: &[u8], typeflag: u8, data: &[u8]) {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name);
        h[100..108].copy_from_slice(b"0000644\0");
        h[108..116].copy_from_slice(b"0000000\0");
        h[116..124].copy_from_slice(b"0000000\0");
        h[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        h[136..148].copy_from_slice(b"00000000000\0");
        h[156] = typeflag;
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        out.extend_from_slice(&h);
        out.extend_from_slice(data);
        out.resize(out.len().div_ceil(512) * 512, 0);
    }

    fn gz(entries: &[(&[u8], u8, &[u8])]) -> Vec<u8> {
        let mut t = Vec::new();
        for (n, ty, d) in entries {
            raw_entry(&mut t, n, *ty, d);
        }
        t.extend_from_slice(&[0u8; 1024]);
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(&t).unwrap();
        e.finish().unwrap()
    }

    const TOP: &[u8] = b"prx-sd-signatures-abc/";

    fn good() -> Vec<(&'static [u8], u8, &'static [u8])> {
        vec![
            (b"pax_global_header", b'g', b"52 comment=abc\n"),
            (TOP, b'5', b""),
            (b"prx-sd-signatures-abc/yara/", b'5', b""),
            (
                b"prx-sd-signatures-abc/yara/r.yar",
                b'0',
                b"rule R { condition: false }",
            ),
            (b"prx-sd-signatures-abc/hashes/sha256/x.txt", b'0', b"00 Name\n"),
            (b"prx-sd-signatures-abc/README.md", b'0', b"readme"),
            (b"prx-sd-signatures-abc/sync.sh", b'0', b"#!/bin/sh\n"),
        ]
    }

    #[test]
    fn signature_tarball_unpacks_contract_dirs_only() {
        let d = tempfile::tempdir().unwrap();
        let u = unpack(&gz(&good())[..], &d.path().join("out")).unwrap();
        assert_eq!(u.files, 2);
        assert_eq!(u.skipped_outside_contract, 2);
        assert!(d.path().join("out/yara/r.yar").is_file());
        assert!(d.path().join("out/hashes/sha256/x.txt").is_file());
        assert!(!d.path().join("out/sync.sh").exists());
    }

    #[test]
    fn signature_tarball_refuses_traversal_links_and_specials() {
        let bad: Vec<(&[u8], u8)> = vec![
            (b"/etc/passwd", b'0'),
            (b"prx-sd-signatures-abc/../../escape", b'0'),
            (b"prx-sd-signatures-abc/yara//x", b'0'),
            (b"prx-sd-signatures-abc/yara/link", b'2'),
            (b"prx-sd-signatures-abc/yara/hard", b'1'),
            (b"prx-sd-signatures-abc/yara/fifo", b'6'),
            (b"prx-sd-signatures-abc/yara/dev", b'3'),
            (b"prx-sd-signatures-abc/yara/r.yar", b'0'),
            (b"other-top/yara/x.yar", b'0'),
        ];
        for (name, ty) in bad {
            let mut e = good();
            e.push((name, ty, b"x"));
            let d = tempfile::tempdir().unwrap();
            let out = d.path().join("out");
            assert!(unpack(&gz(&e)[..], &out).is_err(), "{}", String::from_utf8_lossy(name));
            assert!(!out.exists(), "a refused tarball leaves nothing behind");
        }
        let d = tempfile::tempdir().unwrap();
        assert!(unpack(&b"not gzip"[..], &d.path().join("x")).is_err());
    }

    /// Writes to the real file until `left` bytes are used up, then fails
    /// like a full tmpfs.
    struct Full {
        f: File,
        left: std::rc::Rc<std::cell::Cell<usize>>,
    }

    impl Write for Full {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let left = self.left.get();
            if left == 0 {
                return Err(io::Error::from_raw_os_error(rustix::io::Errno::NOSPC.raw_os_error()));
            }
            let n = buf.len().min(left);
            self.left.set(left - n);
            self.f.write(&buf[..n])
        }

        fn flush(&mut self) -> io::Result<()> {
            self.f.flush()
        }
    }

    #[test]
    fn signature_unpack_out_of_space_leaves_nothing_and_reports_space() {
        let mut e = good();
        e.push((b"prx-sd-signatures-abc/yara/big.yar", b'0', &[b'x'; 4096]));
        let tarball = gz(&e);
        let d = tempfile::tempdir().unwrap();
        let out = d.path().join("out");
        // Space for the first file and part of the second.
        let left = std::rc::Rc::new(std::cell::Cell::new(40));
        let mut create = |p: &Path| -> io::Result<Box<dyn Write>> {
            Ok(Box::new(Full {
                f: File::create_new(p)?,
                left: left.clone(),
            }))
        };
        let err = unpack_with(&tarball[..], &out, &mut create).unwrap_err();
        assert!(matches!(err, SigsError::Space));
        assert_eq!(err.to_string(), "sigs=refused reason=space");
        assert!(!out.exists(), "no partial tree");
        // Through anyhow context, as run() reports it.
        let wrapped = anyhow::Error::new(err).context("signature set");
        assert!(
            wrapped
                .chain()
                .any(|c| matches!(c.downcast_ref::<SigsError>(), Some(SigsError::Space)))
        );
        // Any other failure is not reported as space.
        let other = unpack(&b"not gzip"[..], &d.path().join("y")).unwrap_err();
        assert!(matches!(other, SigsError::Refused(_)));
        assert!(is_space(&io::Error::from(io::ErrorKind::StorageFull)));
    }

    /// An uncompressed tar stream of zero-filled files of the given sizes
    /// under `top/yara/`, produced lazily so nothing large is held in memory.
    fn zero_tar(sizes: &[u64]) -> Box<dyn Read> {
        let mut head = Vec::new();
        raw_entry(&mut head, b"top/", b'5', b"");
        let mut r: Box<dyn Read> = Box::new(io::Cursor::new(head));
        for (i, &n) in sizes.iter().enumerate() {
            let mut h = Vec::new();
            raw_entry(&mut h, format!("top/yara/f{i}.yar").as_bytes(), b'0', b"");
            // raw_entry wrote size 0; set the real size and checksum.
            h[124..136].copy_from_slice(format!("{n:011o}\0").as_bytes());
            h[148..156].copy_from_slice(b"        ");
            let sum: u32 = h[..512].iter().map(|&b| u32::from(b)).sum();
            h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            let pad = (512 - n % 512) % 512;
            r = Box::new(r.chain(io::Cursor::new(h)).chain(io::repeat(0).take(n + pad)));
        }
        Box::new(r.chain(io::Cursor::new(vec![0u8; 1024])))
    }

    #[test]
    fn signature_unpack_accepts_exactly_the_cap_and_refuses_one_byte_more() {
        assert_eq!(MAX_TOTAL, 768 * 1024 * 1024);
        let mut sink = |_: &Path| -> io::Result<Box<dyn Write>> { Ok(Box::new(io::sink())) };
        let d = tempfile::tempdir().unwrap();
        // Two files that together are exactly the cap (each under MAX_FILE).
        let half = MAX_TOTAL / 2;
        let out = d.path().join("at");
        std::fs::create_dir(&out).unwrap();
        let u = unpack_tar(zero_tar(&[half, half]), &out, &mut sink).unwrap();
        assert_eq!((u.files, u.bytes), (2, MAX_TOTAL));
        // One byte over is refused from the header, before the data is read.
        let out = d.path().join("over");
        std::fs::create_dir(&out).unwrap();
        let e = unpack_tar(zero_tar(&[half, half + 1]), &out, &mut sink).unwrap_err();
        assert_eq!(e.to_string(), "tarball too large");
    }

    #[test]
    fn signature_unpack_counts_skipped_entries_against_the_stream_cap() {
        let mut sink = |_: &Path| -> io::Result<Box<dyn Write>> { Ok(Box::new(io::sink())) };
        let d = tempfile::tempdir().unwrap();
        // An entry outside the contract is skipped, not written, but its inflated bytes still count.
        let mut head = Vec::new();
        raw_entry(&mut head, b"top/", b'5', b"");
        let mut hdr = Vec::new();
        raw_entry(&mut hdr, b"top/bomb.bin", b'0', b"");
        let size: u64 = 1024 * 1024;
        hdr[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
        hdr[148..156].copy_from_slice(b"        ");
        let sum: u32 = hdr[..512].iter().map(|&b| u32::from(b)).sum();
        hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        let tar = || {
            io::Cursor::new(head.clone())
                .chain(io::Cursor::new(hdr.clone()))
                .chain(io::repeat(0).take(size))
                .chain(io::Cursor::new(vec![0u8; 1024]))
        };
        let out = d.path().join("over");
        std::fs::create_dir(&out).unwrap();
        let err = unpack_tar_capped(tar(), &out, &mut sink, 64 * 1024).unwrap_err();
        assert_eq!(err.to_string(), "tarball decompresses past its cap");
        // The same stream within the cap passes, with nothing written.
        let out = d.path().join("under");
        std::fs::create_dir(&out).unwrap();
        let got = unpack_tar_capped(tar(), &out, &mut sink, 4 * 1024 * 1024).unwrap();
        assert_eq!((got.files, got.bytes, got.skipped_outside_contract), (0, 0, 1));
        // The real cap holds the written total and its headers.
        const { assert!(MAX_STREAM > MAX_TOTAL) };
    }

    #[test]
    fn resolve_opens_only_a_regular_file_without_following_links() {
        let d = tempfile::tempdir().unwrap();
        let data = d.path().join("data");
        let commit = "b".repeat(40);
        let real = d.path().join("real.tar.gz");
        std::fs::write(&real, gz(&good())).unwrap();
        // A link named <commit>.tar.gz is refused by O_NOFOLLOW.
        let link = d.path().join(format!("{commit}.tar.gz"));
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(resolve(&link, &data).is_err());
        assert!(!data.join("sigs").join(&commit).exists());
        // A directory opens, and is refused by the descriptor check, not by the path.
        let e = open_tarball(d.path()).unwrap_err();
        assert_eq!(e.to_string(), "signature tarball is not a regular file");
        // A FIFO does not block the open and is refused by the descriptor check (rustix has no
        // mknodat on macOS, so this part runs on Linux).
        #[cfg(target_os = "linux")]
        {
            let commit2 = "c".repeat(40);
            let fifo = d.path().join(format!("{commit2}.tar.gz"));
            rustix::fs::mknodat(
                rustix::fs::CWD,
                &fifo,
                rustix::fs::FileType::Fifo,
                Mode::from_raw_mode(0o600),
                0,
            )
            .unwrap();
            let e = open_tarball(&fifo).unwrap_err();
            assert_eq!(e.to_string(), "signature tarball is not a regular file");
            assert!(resolve(&fifo, &data).is_err());
            assert!(!data.join("sigs").join(&commit2).exists());
        }
        // A regular file passes the descriptor check.
        assert!(open_tarball(&real).unwrap().metadata().unwrap().is_file());
    }

    #[test]
    fn resolve_unpacks_once_by_commit() {
        let d = tempfile::tempdir().unwrap();
        let commit = "a".repeat(40);
        let tarball = d.path().join(format!("{commit}.tar.gz"));
        std::fs::write(&tarball, gz(&good())).unwrap();
        let data = d.path().join("data");
        let p = resolve(&tarball, &data).unwrap();
        assert_eq!(p, data.join("sigs").join(&commit));
        assert_eq!(resolve(&tarball, &data).unwrap(), p);
        assert_eq!(resolve(&p, &data).unwrap(), p, "a directory is used as it is");
        let wrong = d.path().join("latest.tar.gz");
        std::fs::write(&wrong, gz(&good())).unwrap();
        assert!(resolve(&wrong, &data).is_err());
    }
}
