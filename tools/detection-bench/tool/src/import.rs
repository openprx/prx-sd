//! `prx-bench-tool import` (design 11.6 "Inbound copies", 6.3, R2-F8).
//!
//! Each kind reads exactly `--size` bytes from stdin (EOF may not propagate
//! through remote attach, so the length is given on the command line),
//! validates them, and writes into one target directory (the mounted
//! volume, `/target`):
//!
//! - `src`: a `git archive` tar whose SHA-256 is given with `--sha256`. The
//!   tar is checked entry by entry: regular files and directories only (the
//!   pax global header `git archive` writes is skipped); names relative,
//!   without `..`, empty components, a leading `/` or NUL; no duplicates,
//!   also after case folding; at most 50 000 entries and 2 GiB. Files are
//!   written with `O_CREAT|O_EXCL|O_NOFOLLOW` and directories created one
//!   component at a time relative to open directory descriptors. On any
//!   failure, everything written is removed again.
//! - `sources`: the TOML front matter of `SOURCES.md`, written to
//!   `inbox/sources.toml`.
//! - `resolved`: `resolved.jsonl` lines, each referring to a delivery in a
//!   sealed snapshot manifest under `snapshots/`, written to
//!   `inbox/resolved/<sha256>.jsonl`.
//! - `baseline`: a `prx-bench-baseline/1` whose `self_sha256` matches,
//!   written to `<self_sha256>.json`.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::path::Path;

use detection_bench_schema::baseline::BaselineFile;
use detection_bench_schema::canonical::{hex_lower, parse_document};
use detection_bench_schema::manifest::parse_manifest;
use detection_bench_schema::resolved::parse_resolved;
use detection_bench_schema::sources::{SourcesFile, extract_front_matter};
use rustix::fs::{AtFlags, Mode, OFlags};
use sha2::{Digest, Sha256};

pub const MAX_SRC_ENTRIES: usize = 50_000;
pub const MAX_SRC_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Largest non-src import (sources, resolved, baseline).
pub const MAX_DOC_BYTES: u64 = 64 * 1024 * 1024;

/// Why an import was refused. The message never contains input bytes.
#[derive(Debug, PartialEq, Eq)]
pub enum ImportError {
    Size,
    Hash,
    EntryType,
    Name,
    Duplicate,
    Limit,
    Invalid(String),
    Io(String),
}

impl std::fmt::Display for ImportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Size => f.write_str("import=refused reason=size"),
            Self::Hash => f.write_str("import=refused reason=sha256"),
            Self::EntryType => f.write_str("import=refused reason=entry_type"),
            Self::Name => f.write_str("import=refused reason=name"),
            Self::Duplicate => f.write_str("import=refused reason=duplicate"),
            Self::Limit => f.write_str("import=refused reason=limit"),
            Self::Invalid(r) => write!(f, "import=refused reason=invalid detail={r}"),
            Self::Io(k) => write!(f, "import=refused reason=io detail={k}"),
        }
    }
}

impl std::error::Error for ImportError {}

fn io_err(e: impl std::fmt::Display) -> ImportError {
    let s = e.to_string();
    ImportError::Io(s.split_whitespace().take(4).collect::<Vec<_>>().join("_"))
}

/// Reads exactly `size` bytes.
pub fn read_exact_size<R: Read>(reader: &mut R, size: u64, cap: u64) -> Result<Vec<u8>, ImportError> {
    if size == 0 || size > cap {
        return Err(ImportError::Size);
    }
    let mut buf = Vec::with_capacity(usize::try_from(size.min(1 << 20)).unwrap_or(0));
    reader.take(size).read_to_end(&mut buf).map_err(io_err)?;
    if buf.len() as u64 != size {
        return Err(ImportError::Size);
    }
    Ok(buf)
}

fn open_dir(path: &Path) -> Result<OwnedFd, ImportError> {
    rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io_err)
}

/// Checks one tar entry name and returns its components.
fn check_name(raw: &[u8], is_dir: bool) -> Result<Vec<String>, ImportError> {
    if raw.is_empty() || raw.contains(&0) || raw.starts_with(b"/") {
        return Err(ImportError::Name);
    }
    let s = std::str::from_utf8(raw).map_err(|_| ImportError::Name)?;
    let s = if is_dir { s.strip_suffix('/').unwrap_or(s) } else { s };
    let parts: Vec<String> = s.split('/').map(str::to_owned).collect();
    if parts.iter().any(|p| p.is_empty() || p == ".." || p == ".") {
        return Err(ImportError::Name);
    }
    Ok(parts)
}

/// Tracks what an import created, to undo it on failure.
struct Created {
    root: OwnedFd,
    items: Vec<(String, bool)>,
}

impl Created {
    fn undo(&self) {
        for (path, dir) in self.items.iter().rev() {
            let flags = if *dir { AtFlags::REMOVEDIR } else { AtFlags::empty() };
            let _ = rustix::fs::unlinkat(&self.root, path.as_str(), flags);
        }
    }

    /// Opens (creating as needed) the directory `parts` below the root, one
    /// component at a time, never following a link.
    fn dir(&mut self, parts: &[String]) -> Result<OwnedFd, ImportError> {
        let mut cur = rustix::fs::openat(
            &self.root,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io_err)?;
        let mut rel = String::new();
        for p in parts {
            if !rel.is_empty() {
                rel.push('/');
            }
            rel.push_str(p);
            match rustix::fs::mkdirat(&cur, p.as_str(), Mode::from_raw_mode(0o755)) {
                Ok(()) => self.items.push((rel.clone(), true)),
                Err(rustix::io::Errno::EXIST) => {}
                Err(e) => return Err(io_err(e)),
            }
            cur = rustix::fs::openat(
                &cur,
                p.as_str(),
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(io_err)?;
        }
        Ok(cur)
    }

    fn file(&mut self, parts: &[String], exec: bool, data: &mut dyn Read) -> Result<u64, ImportError> {
        let (last, parents) = parts.split_last().ok_or(ImportError::Name)?;
        let dir = self.dir(parents)?;
        let mode = if exec { 0o755 } else { 0o644 };
        let fd = rustix::fs::openat(
            &dir,
            last.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(mode),
        )
        .map_err(io_err)?;
        self.items.push((parts.join("/"), false));
        let mut f = File::from(fd);
        let n = io::copy(data, &mut f).map_err(io_err)?;
        f.flush().map_err(io_err)?;
        Ok(n)
    }
}

/// A reader that hashes what passes through it.
struct Hashing<R> {
    inner: R,
    hasher: Sha256,
    total: u64,
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hasher.update(buf.get(..n).unwrap_or_default());
        self.total += n as u64;
        Ok(n)
    }
}

/// Imports a `git archive` tar of exactly `size` bytes into `target`.
pub fn import_src<R: Read>(reader: R, size: u64, sha256: &str, target: &Path) -> Result<u64, ImportError> {
    if size == 0 || size > MAX_SRC_BYTES {
        return Err(ImportError::Size);
    }
    let mut created = Created {
        root: open_dir(target)?,
        items: Vec::new(),
    };
    let result = import_src_inner(reader, size, sha256, &mut created);
    if result.is_err() {
        created.undo();
    }
    result
}

fn import_src_inner<R: Read>(reader: R, size: u64, sha256: &str, created: &mut Created) -> Result<u64, ImportError> {
    let mut hashing = Hashing {
        inner: reader.take(size),
        hasher: Sha256::new(),
        total: 0,
    };
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut folded: BTreeSet<String> = BTreeSet::new();
    let mut entries = 0usize;
    let mut bytes = 0u64;
    {
        let mut archive = tar::Archive::new(&mut hashing);
        for entry in archive.entries().map_err(io_err)? {
            let mut entry = entry.map_err(io_err)?;
            let et = entry.header().entry_type();
            if et.is_pax_global_extensions() {
                continue;
            }
            entries += 1;
            if entries > MAX_SRC_ENTRIES {
                return Err(ImportError::Limit);
            }
            let is_dir = et.is_dir();
            if !(is_dir || et.is_file()) {
                return Err(ImportError::EntryType);
            }
            let raw = entry.path_bytes().into_owned();
            let parts = check_name(&raw, is_dir)?;
            let joined = parts.join("/");
            if !names.insert(joined.clone()) || !folded.insert(joined.to_lowercase()) {
                return Err(ImportError::Duplicate);
            }
            if is_dir {
                created.dir(&parts)?;
                continue;
            }
            bytes = bytes.saturating_add(entry.size());
            if bytes > MAX_SRC_BYTES {
                return Err(ImportError::Limit);
            }
            let exec = entry.header().mode().is_ok_and(|m| m & 0o111 != 0);
            created.file(&parts, exec, &mut entry)?;
        }
    }
    // The rest of the stream (end-of-archive padding) belongs to the hash.
    io::copy(&mut hashing, &mut io::sink()).map_err(io_err)?;
    if hashing.total != size {
        return Err(ImportError::Size);
    }
    if hex_lower(&hashing.hasher.finalize()) != sha256 {
        return Err(ImportError::Hash);
    }
    Ok(entries as u64)
}

/// Writes `bytes` to `rel` under `target` through a temporary name.
fn write_new(target: &Path, rel_dir: &[&str], name: &str, bytes: &[u8], replace: bool) -> Result<(), ImportError> {
    let mut created = Created {
        root: open_dir(target)?,
        items: Vec::new(),
    };
    let parts: Vec<String> = rel_dir.iter().map(|s| (*s).to_owned()).collect();
    let dir = created.dir(&parts)?;
    let tmp = format!(".import-{name}");
    let fd = rustix::fs::openat(
        &dir,
        tmp.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o644),
    )
    .map_err(io_err)?;
    let mut f = File::from(fd);
    let written = f.write_all(bytes).and_then(|()| f.flush());
    drop(f);
    if let Err(e) = written {
        let _ = rustix::fs::unlinkat(&dir, tmp.as_str(), AtFlags::empty());
        return Err(io_err(e));
    }
    if !replace && rustix::fs::statat(&dir, name, AtFlags::SYMLINK_NOFOLLOW).is_ok() {
        let _ = rustix::fs::unlinkat(&dir, tmp.as_str(), AtFlags::empty());
        return Err(ImportError::Duplicate);
    }
    rustix::fs::renameat(&dir, tmp.as_str(), &dir, name).map_err(io_err)
}

/// Imports `SOURCES.md` front matter (or bare TOML).
pub fn import_sources(bytes: &[u8], target: &Path) -> Result<(), ImportError> {
    let text = std::str::from_utf8(bytes).map_err(|_| ImportError::Invalid("utf8".into()))?;
    let toml_text = extract_front_matter(text).unwrap_or(text);
    SourcesFile::parse(toml_text).map_err(|_| ImportError::Invalid("sources_schema".into()))?;
    write_new(target, &["inbox"], "sources.toml", toml_text.as_bytes(), true)
}

/// Every delivered SHA-256 in the sealed manifests under `meta/snapshots`.
pub fn sealed_deliveries(meta: &Path) -> Result<BTreeSet<String>, ImportError> {
    let mut out = BTreeSet::new();
    let Ok(dirs) = std::fs::read_dir(meta.join("snapshots")) else {
        return Ok(out);
    };
    for d in dirs.flatten() {
        let manifest = std::fs::read(d.path().join("manifest.jsonl"));
        let sealed = std::fs::read_to_string(d.path().join("SEALED"));
        let (Ok(m), Ok(s)) = (manifest, sealed) else { continue };
        if detection_bench_schema::manifest::seal(&m) != s {
            return Err(ImportError::Invalid("manifest_seal".into()));
        }
        for r in parse_manifest(&m).map_err(|_| ImportError::Invalid("manifest".into()))? {
            for dl in r.deliveries {
                out.insert(dl.delivered_sha256.as_str().to_owned());
            }
        }
    }
    Ok(out)
}

/// Imports `resolved.jsonl`; `meta` is the target `prx-corpus-meta`.
pub fn import_resolved(bytes: &[u8], meta: &Path) -> Result<String, ImportError> {
    let records = parse_resolved(bytes).map_err(|_| ImportError::Invalid("resolved_schema".into()))?;
    if records.is_empty() {
        return Err(ImportError::Invalid("resolved_empty".into()));
    }
    let known = sealed_deliveries(meta)?;
    if records.iter().any(|r| !known.contains(r.delivered_sha256.as_str())) {
        return Err(ImportError::Invalid("resolved_unknown_delivery".into()));
    }
    let name = format!("{}.jsonl", hex_lower(&Sha256::digest(bytes)));
    write_new(meta, &["inbox", "resolved"], &name, bytes, false)?;
    Ok(name)
}

/// Imports a baseline after checking its schema and `self_sha256`.
pub fn import_baseline(bytes: &[u8], target: &Path) -> Result<String, ImportError> {
    let b: BaselineFile = parse_document(bytes).map_err(|_| ImportError::Invalid("baseline_schema".into()))?;
    let name = format!("{}.json", b.self_sha256);
    write_new(target, &[], &name, bytes, false)?;
    Ok(name)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
pub(crate) mod tests {
    use super::*;

    pub fn raw_entry(out: &mut Vec<u8>, name: &[u8], typeflag: u8, data: &[u8]) {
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

    pub fn finish(mut t: Vec<u8>) -> Vec<u8> {
        t.extend_from_slice(&[0u8; 1024]);
        t
    }

    fn run(tar: &[u8]) -> (tempfile::TempDir, Result<u64, ImportError>) {
        let d = tempfile::tempdir().unwrap();
        let sha = hex_lower(&Sha256::digest(tar));
        let r = import_src(tar, tar.len() as u64, &sha, d.path());
        (d, r)
    }

    fn is_empty(d: &Path) -> bool {
        std::fs::read_dir(d).unwrap().next().is_none()
    }

    #[test]
    fn import_src_rejects_dotdot_absolute_duplicate_casefold_dup_and_links() {
        let mut good = Vec::new();
        raw_entry(&mut good, b"pax_global_header", b'g', b"52 comment=8d108070\n");
        raw_entry(&mut good, b"crates/", b'5', b"");
        raw_entry(&mut good, b"crates/a.rs", b'0', b"fn a() {}");
        raw_entry(&mut good, b"README.md", b'0', b"readme");
        let (d, r) = run(&finish(good.clone()));
        assert_eq!(r, Ok(3));
        assert_eq!(std::fs::read(d.path().join("crates/a.rs")).unwrap(), b"fn a() {}");

        let cases: Vec<(&[u8], u8, ImportError)> = vec![
            (b"../escape", b'0', ImportError::Name),
            (b"crates/../../escape", b'0', ImportError::Name),
            (b"/etc/passwd", b'0', ImportError::Name),
            (b"a//b", b'0', ImportError::Name),
            (b"crates/a.rs", b'0', ImportError::Duplicate),
            (b"readme.MD", b'0', ImportError::Duplicate),
            (b"link", b'2', ImportError::EntryType),
            (b"hard", b'1', ImportError::EntryType),
            (b"fifo", b'6', ImportError::EntryType),
            (b"dev", b'3', ImportError::EntryType),
        ];
        for (name, ty, want) in cases {
            let mut t = good.clone();
            raw_entry(&mut t, name, ty, b"x");
            let (d, r) = run(&finish(t));
            assert_eq!(r, Err(want), "{}", String::from_utf8_lossy(name));
            assert!(is_empty(d.path()), "nothing stays after a refusal");
        }
        // Wrong SHA-256: refused and undone.
        let tar = finish(good);
        let d = tempfile::tempdir().unwrap();
        assert_eq!(
            import_src(&tar[..], tar.len() as u64, &"0".repeat(64), d.path()),
            Err(ImportError::Hash)
        );
        assert!(is_empty(d.path()));
        // A short stream is refused.
        assert!(import_src(&tar[..100], tar.len() as u64, &"0".repeat(64), d.path()).is_err());
        assert!(is_empty(d.path()));
    }

    #[test]
    fn import_src_does_not_follow_planted_link() {
        let d = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), d.path().join("crates")).unwrap();
        let mut t = Vec::new();
        raw_entry(&mut t, b"crates/a.rs", b'0', b"x");
        let tar = finish(t);
        let sha = hex_lower(&Sha256::digest(&tar));
        assert!(import_src(&tar[..], tar.len() as u64, &sha, d.path()).is_err());
        assert!(is_empty(outside.path()));
    }

    #[test]
    fn import_resolved_rejects_unknown_delivery_and_bad_lines() {
        let meta = tempfile::tempdir().unwrap();
        let line = |d: &str| {
            format!(
                "{{\"corrupt\":false,\"delivered_sha256\":\"{d}\",\"file_type\":\"elf\",\"member\":0,\"object_sha256\":\"{}\",\"schema\":\"prx-corpus-resolved/1\",\"size\":10}}\n",
                "c".repeat(64)
            )
        };
        // No sealed manifest knows this delivery.
        assert!(matches!(
            import_resolved(line(&"a".repeat(64)).as_bytes(), meta.path()),
            Err(ImportError::Invalid(_))
        ));
        assert!(import_resolved(b"{\"schema\":\"x\"}\n", meta.path()).is_err());
        assert!(import_resolved(b"not json\n", meta.path()).is_err());
        assert!(!meta.path().join("inbox").exists());
    }

    #[test]
    fn read_exact_size_refuses_short_and_oversize() {
        assert!(read_exact_size(&mut &b"abc"[..], 3, 10).is_ok());
        assert_eq!(read_exact_size(&mut &b"ab"[..], 3, 10), Err(ImportError::Size));
        assert_eq!(read_exact_size(&mut &b"abc"[..], 30, 10), Err(ImportError::Size));
    }
}
