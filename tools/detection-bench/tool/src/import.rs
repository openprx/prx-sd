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
//! - `builtin` (Amendment H1-A3, A3.2): `git archive <commit> signatures-db`,
//!   checked like `src`, every entry below `signatures-db/` (stripped), at most
//!   5 000 entries and 64 MiB, written without exec bits into a staging
//!   directory of `prxsd-builtin/` in `prx-bench-sigs`, `SOURCE_SHA256` last,
//!   then renamed to `<commit>`. An existing `<commit>` passes without writing
//!   only when its `SOURCE_SHA256` matches (`builtin_exists_differs`
//!   otherwise).
//! - `sources`: the TOML front matter of `SOURCES.md`, written to
//!   `inbox/sources.toml`.
//! - `resolved`: `resolved.jsonl` lines, each referring to a delivery in a
//!   sealed snapshot manifest under `snapshots/`, written to
//!   `inbox/resolved.jsonl` (design 4.1, 6.3), the one file `fetch` reads.
//!   A new import replaces the previous one, so the file always holds one
//!   run's resolved hashes; import it right before the seal that uses its
//!   snapshot as `--base`.
//! - `pins` (with `--name <name>`): a `prx-clean-pins/1` file, validated by the
//!   parser `clean-fetch` uses, written to `inbox/<name>.toml` (replacing).
//!   The names of the other inbox files are reserved.
//! - `aliases`: the family alias table (design 8.1), validated by the parser
//!   the scan step uses, written to `inbox/aliases.toml` (replacing).
//! - `baseline`: a `prx-bench-baseline/1` whose `self_sha256` matches,
//!   written to `<self_sha256>.json`.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::path::Path;

use detection_bench_schema::aliases::{INBOX_FILE as ALIASES_FILE, parse_aliases};
use detection_bench_schema::baseline::BaselineFile;
use detection_bench_schema::canonical::{hex_lower, parse_document};
use detection_bench_schema::manifest::parse_manifest;
use detection_bench_schema::pins::{self, PinsFile};
use detection_bench_schema::resolved::{INBOX_FILE as RESOLVED_FILE, parse_resolved};
use detection_bench_schema::sources::{SourcesFile, extract_front_matter};
use rustix::fs::{AtFlags, Mode, OFlags};
use sha2::{Digest, Sha256};

pub const MAX_SRC_ENTRIES: usize = 50_000;
pub const MAX_SRC_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Largest non-src import (sources, resolved, baseline).
pub const MAX_DOC_BYTES: u64 = 64 * 1024 * 1024;
/// Largest inbox file the fetcher and the scan step read.
///
/// It equals `INBOX_CAP` of the fetcher's store: resolved hashes, pins and
/// aliases are capped here, so an import never succeeds with a file its
/// reader would refuse.
pub const MAX_INBOX_BYTES: u64 = 16 * 1024 * 1024;

/// Why an import was refused. The message never contains input bytes.
#[derive(Debug, PartialEq, Eq)]
pub enum ImportError {
    Size,
    Hash,
    EntryType,
    Name,
    Duplicate,
    Limit,
    BuiltinExistsDiffers,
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
            Self::BuiltinExistsDiffers => f.write_str("import=refused reason=builtin_exists_differs"),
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
    let walk = Walk {
        map: &|parts, _| Ok(Some(parts.to_vec())),
        keep_exec: true,
        max_entries: MAX_SRC_ENTRIES,
        max_bytes: MAX_SRC_BYTES,
        write: true,
    };
    let result = import_tar_inner(reader, size, sha256, &mut created, &walk);
    if result.is_err() {
        created.undo();
    }
    result
}

/// Where the shared tar walker writes one checked entry name (`None`: skip it).
type MapName<'a> = &'a dyn Fn(&[String], bool) -> Result<Option<Vec<String>>, ImportError>;

/// How the shared tar walker treats a tar.
struct Walk<'a> {
    /// The destination of each checked name.
    map: MapName<'a>,
    /// Whether a file keeps an exec bit from its tar header.
    keep_exec: bool,
    /// The most entries, and the most file bytes, accepted.
    max_entries: usize,
    max_bytes: u64,
    /// `false`: every check runs, nothing is written.
    write: bool,
}

/// Walks a tar of exactly `size` bytes whose SHA-256 is `sha256`, checks every
/// entry (11.6) and writes the ones `walk.map` places. Returns their number.
fn import_tar_inner<R: Read>(
    reader: R,
    size: u64,
    sha256: &str,
    created: &mut Created,
    walk: &Walk<'_>,
) -> Result<u64, ImportError> {
    let mut hashing = Hashing {
        inner: reader.take(size),
        hasher: Sha256::new(),
        total: 0,
    };
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut folded: BTreeSet<String> = BTreeSet::new();
    let mut entries = 0usize;
    let mut written = 0u64;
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
            if entries > walk.max_entries {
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
            let Some(dest) = (walk.map)(&parts, is_dir)? else {
                continue;
            };
            written += 1;
            if is_dir {
                if walk.write {
                    created.dir(&dest)?;
                }
                continue;
            }
            bytes = bytes.saturating_add(entry.size());
            if bytes > walk.max_bytes {
                return Err(ImportError::Limit);
            }
            if walk.write {
                let exec = walk.keep_exec && entry.header().mode().is_ok_and(|m| m & 0o111 != 0);
                created.file(&dest, exec, &mut entry)?;
            } else {
                io::copy(&mut entry, &mut io::sink()).map_err(io_err)?;
            }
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
    Ok(written)
}

/// The file a `builtin` import writes last into its staging directory: the
/// archive's SHA-256, one line (Amendment H1-A3, A3.2).
pub const BUILTIN_SOURCE: &str = "SOURCE_SHA256";
/// The directory of `sd`'s built-in rule set in the repository; every entry of a
/// `builtin` tar lies below it, and it is stripped.
pub const BUILTIN_PREFIX: &str = "signatures-db";
/// The directory in `prx-bench-sigs` that holds one built-in set per commit (4.1).
pub const BUILTIN_DIR: &str = "prxsd-builtin";
/// The most entries of a `builtin` tar (A3.2).
pub const MAX_BUILTIN_ENTRIES: usize = 5_000;
/// The most bytes of a `builtin` tar, and of its files (A3.2).
pub const MAX_BUILTIN_BYTES: u64 = 64 * 1024 * 1024;

/// The outcome of a `builtin` import.
#[derive(Debug, PartialEq, Eq)]
pub struct BuiltinImport {
    /// The entries of the tar below the prefix.
    pub entries: u64,
    /// `true`: `<commit>` already held this very archive, and nothing was written.
    pub existing: bool,
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// The `SOURCE_SHA256` of `<commit>` under `parent` (`prxsd-builtin`):
/// `Ok(None)` when `<commit>` does not exist, `Ok(Some(hash))` when it does (an
/// empty string when it is not a directory, or has no 64-hex `SOURCE_SHA256`
/// line). Never follows a link.
fn existing_source(parent: &OwnedFd, commit: &str) -> Result<Option<String>, ImportError> {
    let dir_flags = DIR_FLAGS;
    match rustix::fs::statat(parent, commit, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => {}
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => return Err(io_err(e)),
    }
    let Ok(dir) = rustix::fs::openat(parent, commit, dir_flags, Mode::empty()) else {
        return Ok(Some(String::new()));
    };
    let Ok(fd) = rustix::fs::openat(
        &dir,
        BUILTIN_SOURCE,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return Ok(Some(String::new()));
    };
    let mut text = String::new();
    if File::from(fd).take(128).read_to_string(&mut text).is_err() {
        return Ok(Some(String::new()));
    }
    let label = text.strip_suffix('\n').unwrap_or_default();
    Ok(Some(if is_lower_hex(label, 64) {
        label.to_owned()
    } else {
        String::new()
    }))
}

/// The destination of one `builtin` entry: below `signatures-db/`, which is
/// stripped. The prefix directory itself is skipped; any other name, and the
/// name `SOURCE_SHA256` at the top, fails.
fn builtin_map(parts: &[String], is_dir: bool) -> Result<Option<Vec<String>>, ImportError> {
    let (first, rest) = parts.split_first().ok_or(ImportError::Name)?;
    if first != BUILTIN_PREFIX {
        return Err(ImportError::Name);
    }
    if rest.is_empty() {
        return if is_dir { Ok(None) } else { Err(ImportError::Name) };
    }
    if rest.len() == 1 && rest.first().is_some_and(|n| n == BUILTIN_SOURCE) {
        return Err(ImportError::Name);
    }
    Ok(Some(rest.to_vec()))
}

/// Imports `git archive <commit> signatures-db` into `prxsd-builtin/<commit>/`
/// of `target`, the mounted `prx-bench-sigs` (Amendment H1-A3, A3.2).
///
/// The tar has exactly `size` bytes and SHA-256 `sha256`. Every entry check of
/// `src` applies (11.6), every name must start with `signatures-db/`, which is
/// stripped, and the caps are 5 000 entries and 64 MiB. Files are written
/// without exec bits into a staging directory `.<commit>.tmp-<pid>`,
/// `SOURCE_SHA256` last, and the staging directory is then renamed to
/// `<commit>`. If `<commit>` exists, the import passes without writing only
/// when its `SOURCE_SHA256` is `sha256` (the tar is still checked in full);
/// otherwise it fails with `builtin_exists_differs`. On failure only the
/// staging directory is removed.
pub fn import_builtin<R: Read>(
    reader: R,
    size: u64,
    sha256: &str,
    commit: &str,
    target: &Path,
) -> Result<BuiltinImport, ImportError> {
    if size == 0 || size > MAX_BUILTIN_BYTES {
        return Err(ImportError::Size);
    }
    if !is_lower_hex(commit, 40) {
        return Err(ImportError::Invalid("commit".into()));
    }
    if !is_lower_hex(sha256, 64) {
        return Err(ImportError::Invalid("sha256".into()));
    }
    let root = open_dir(target)?;
    match rustix::fs::mkdirat(&root, BUILTIN_DIR, Mode::from_raw_mode(0o755)) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(e) => return Err(io_err(e)),
    }
    let parent = rustix::fs::openat(&root, BUILTIN_DIR, DIR_FLAGS, Mode::empty()).map_err(io_err)?;
    let mut walk = Walk {
        map: &builtin_map,
        keep_exec: false,
        max_entries: MAX_BUILTIN_ENTRIES,
        max_bytes: MAX_BUILTIN_BYTES,
        write: true,
    };
    if let Some(found) = existing_source(&parent, commit)? {
        if found != sha256 {
            return Err(ImportError::BuiltinExistsDiffers);
        }
        // The same archive: every check runs, nothing is written.
        walk.write = false;
        let mut none = Created {
            root: parent,
            items: Vec::new(),
        };
        let entries = import_tar_inner(reader, size, sha256, &mut none, &walk)?;
        return Ok(BuiltinImport {
            entries,
            existing: true,
        });
    }
    let staging = format!(".{commit}.tmp-{}", std::process::id());
    rustix::fs::mkdirat(&parent, staging.as_str(), Mode::from_raw_mode(0o755)).map_err(io_err)?;
    let result = rustix::fs::openat(&parent, staging.as_str(), DIR_FLAGS, Mode::empty())
        .map_err(io_err)
        .and_then(|sdir| {
            let mut created = Created {
                root: sdir,
                items: Vec::new(),
            };
            let r = import_builtin_staged(reader, size, sha256, &mut created, &walk).and_then(|n| {
                rustix::fs::renameat(&parent, staging.as_str(), &parent, commit)
                    .map(|()| n)
                    .map_err(io_err)
            });
            if r.is_err() {
                created.undo();
            }
            r
        });
    if result.is_err() {
        let _ = rustix::fs::unlinkat(&parent, staging.as_str(), AtFlags::REMOVEDIR);
    }
    result.map(|entries| BuiltinImport {
        entries,
        existing: false,
    })
}

/// Writes the checked tar into the staging directory, then `SOURCE_SHA256`.
fn import_builtin_staged<R: Read>(
    reader: R,
    size: u64,
    sha256: &str,
    created: &mut Created,
    walk: &Walk<'_>,
) -> Result<u64, ImportError> {
    let entries = import_tar_inner(reader, size, sha256, created, walk)?;
    created.file(
        &[BUILTIN_SOURCE.to_owned()],
        false,
        &mut format!("{sha256}\n").as_bytes(),
    )?;
    Ok(entries)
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

/// Imports `resolved.jsonl`; `meta` is the target `prx-corpus-meta`. Writes
/// (replacing) `inbox/resolved.jsonl` and returns the record count.
pub fn import_resolved(bytes: &[u8], meta: &Path) -> Result<usize, ImportError> {
    if bytes.len() as u64 > MAX_INBOX_BYTES {
        return Err(ImportError::Size);
    }
    let records = parse_resolved(bytes).map_err(|_| ImportError::Invalid("resolved_schema".into()))?;
    if records.is_empty() {
        return Err(ImportError::Invalid("resolved_empty".into()));
    }
    let known = sealed_deliveries(meta)?;
    if records.iter().any(|r| !known.contains(r.delivered_sha256.as_str())) {
        return Err(ImportError::Invalid("resolved_unknown_delivery".into()));
    }
    write_new(meta, &["inbox"], RESOLVED_FILE, bytes, true)?;
    Ok(records.len())
}

/// Imports a clean pins file as `inbox/<name>.toml` (replacing); returns the
/// number of pinned objects.
pub fn import_pins(bytes: &[u8], name: &str, meta: &Path) -> Result<usize, ImportError> {
    if !pins::name_ok(name) {
        return Err(ImportError::Name);
    }
    if bytes.len() as u64 > MAX_INBOX_BYTES {
        return Err(ImportError::Size);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ImportError::Invalid("utf8".into()))?;
    let f = PinsFile::parse(text).map_err(|_| ImportError::Invalid("pins_schema".into()))?;
    write_new(meta, &["inbox"], &format!("{name}.toml"), bytes, true)?;
    Ok(f.objects.len())
}

/// Imports the family alias table as `inbox/aliases.toml` (replacing);
/// returns the number of aliases.
pub fn import_aliases(bytes: &[u8], meta: &Path) -> Result<usize, ImportError> {
    if bytes.len() as u64 > MAX_INBOX_BYTES {
        return Err(ImportError::Size);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ImportError::Invalid("utf8".into()))?;
    let a = parse_aliases(text).map_err(|_| ImportError::Invalid("aliases_schema".into()))?;
    write_new(meta, &["inbox"], ALIASES_FILE, bytes, true)?;
    Ok(a.len())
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

    const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

    /// `git archive <commit> signatures-db`, in miniature, plus `extra` entries.
    fn builtin_tar(extra: &[(&[u8], u8, &[u8])]) -> Vec<u8> {
        let mut t = Vec::new();
        raw_entry(&mut t, b"pax_global_header", b'g', b"52 comment=8d108070\n");
        raw_entry(&mut t, b"signatures-db/", b'5', b"");
        raw_entry(&mut t, b"signatures-db/yara/", b'5', b"");
        raw_entry(
            &mut t,
            b"signatures-db/yara/a.yar",
            b'0',
            b"rule a { condition: false }",
        );
        raw_entry(&mut t, b"signatures-db/hashes/", b'5', b"");
        raw_entry(&mut t, b"signatures-db/hashes/b.txt", b'0', b"# none");
        for (name, ty, data) in extra {
            raw_entry(&mut t, name, *ty, data);
        }
        finish(t)
    }

    fn run_builtin(d: &Path, tar: &[u8]) -> Result<BuiltinImport, ImportError> {
        let sha = hex_lower(&Sha256::digest(tar));
        import_builtin(tar, tar.len() as u64, &sha, COMMIT, d)
    }

    const WRITTEN: Result<BuiltinImport, ImportError> = Ok(BuiltinImport {
        entries: 4,
        existing: false,
    });
    const EXISTING: Result<BuiltinImport, ImportError> = Ok(BuiltinImport {
        entries: 4,
        existing: true,
    });

    /// `prxsd-builtin/` holds exactly `names`: no staging directory is left.
    fn builtin_dir_holds(d: &Path, names: &[&str]) -> bool {
        let mut found: Vec<String> = std::fs::read_dir(d.join(BUILTIN_DIR))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        found.sort();
        found == names
    }

    #[test]
    fn import_builtin_strips_the_prefix_writes_source_sha256_and_passes_when_identical() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let tar = builtin_tar(&[]);
        let sha = hex_lower(&Sha256::digest(&tar));
        assert_eq!(run_builtin(d.path(), &tar), WRITTEN);
        assert!(
            builtin_dir_holds(d.path(), &[COMMIT]),
            "the staging directory was renamed"
        );
        let base = d.path().join(BUILTIN_DIR).join(COMMIT);
        assert_eq!(
            std::fs::read(base.join("yara/a.yar")).unwrap(),
            b"rule a { condition: false }"
        );
        assert_eq!(std::fs::read(base.join("hashes/b.txt")).unwrap(), b"# none");
        assert!(!base.join(BUILTIN_PREFIX).exists(), "the prefix is stripped");
        let mode = std::fs::metadata(base.join("yara/a.yar")).unwrap().permissions().mode();
        assert_eq!(mode & 0o111, 0, "no exec bits");
        assert_eq!(
            std::fs::read_to_string(base.join(BUILTIN_SOURCE)).unwrap(),
            format!("{sha}\n")
        );

        // The same archive again: checked in full, passes, nothing written.
        assert_eq!(run_builtin(d.path(), &tar), EXISTING);
        assert!(builtin_dir_holds(d.path(), &[COMMIT]));
        // The same SOURCE_SHA256 but a short stream: refused.
        assert!(import_builtin(&tar[..100], tar.len() as u64, &sha, COMMIT, d.path()).is_err());
        // Another archive for the same commit: builtin_exists_differs, nothing added.
        let other = builtin_tar(&[(b"signatures-db/c.txt", b'0', b"c")]);
        assert_eq!(run_builtin(d.path(), &other), Err(ImportError::BuiltinExistsDiffers));
        assert!(!base.join("c.txt").exists());
        assert!(builtin_dir_holds(d.path(), &[COMMIT]));
        assert_eq!(
            ImportError::BuiltinExistsDiffers.to_string(),
            "import=refused reason=builtin_exists_differs"
        );
    }

    #[test]
    fn import_builtin_refuses_a_differing_or_unmarked_directory_and_links() {
        let tar = builtin_tar(&[]);
        // An existing directory without SOURCE_SHA256: it differs, and it is left as it was.
        let d = tempfile::tempdir().unwrap();
        let base = d.path().join(BUILTIN_DIR).join(COMMIT);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("x.yar"), b"x").unwrap();
        assert_eq!(run_builtin(d.path(), &tar), Err(ImportError::BuiltinExistsDiffers));
        assert!(!base.join(BUILTIN_SOURCE).exists());
        assert!(!base.join("yara").exists());
        assert!(base.join("x.yar").exists(), "nothing else is deleted");
        // A SOURCE_SHA256 that is not a SHA-256 line differs too.
        std::fs::write(base.join(BUILTIN_SOURCE), b"anything\n").unwrap();
        assert_eq!(run_builtin(d.path(), &tar), Err(ImportError::BuiltinExistsDiffers));
        assert!(builtin_dir_holds(d.path(), &[COMMIT]));

        // A planted link as the commit directory, and as prxsd-builtin itself.
        let outside = tempfile::tempdir().unwrap();
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join(BUILTIN_DIR)).unwrap();
        std::os::unix::fs::symlink(outside.path(), d.path().join(BUILTIN_DIR).join(COMMIT)).unwrap();
        assert_eq!(run_builtin(d.path(), &tar), Err(ImportError::BuiltinExistsDiffers));
        let d = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), d.path().join(BUILTIN_DIR)).unwrap();
        assert!(run_builtin(d.path(), &tar).is_err());
        assert!(is_empty(outside.path()));
    }

    #[test]
    fn import_builtin_caps_entries_and_bytes() {
        let d = tempfile::tempdir().unwrap();
        let mut t = Vec::new();
        raw_entry(&mut t, b"signatures-db/", b'5', b"");
        for i in 0..MAX_BUILTIN_ENTRIES {
            raw_entry(&mut t, format!("signatures-db/f{i}").as_bytes(), b'0', b"");
        }
        assert_eq!(run_builtin(d.path(), &finish(t)), Err(ImportError::Limit));
        assert!(builtin_dir_holds(d.path(), &[]), "the staging directory is removed");
        let tar = builtin_tar(&[]);
        let sha = hex_lower(&Sha256::digest(&tar));
        assert_eq!(
            import_builtin(&tar[..], MAX_BUILTIN_BYTES + 1, &sha, COMMIT, d.path()),
            Err(ImportError::Size)
        );
    }

    #[test]
    fn import_builtin_rejects_entries_outside_the_prefix_and_removes_its_staging() {
        let cases: Vec<(&[u8], u8, ImportError)> = vec![
            (b"README.md", b'0', ImportError::Name),
            (b"signatures-dbx/a.yar", b'0', ImportError::Name),
            (b"signatures-db/../escape", b'0', ImportError::Name),
            (b"signatures-db/SOURCE_SHA256", b'0', ImportError::Name),
            (b"signatures-db/yara/A.YAR", b'0', ImportError::Duplicate),
            (b"signatures-db/link", b'2', ImportError::EntryType),
            (b"signatures-db/hard", b'1', ImportError::EntryType),
        ];
        for (name, ty, want) in cases {
            let d = tempfile::tempdir().unwrap();
            let tar = builtin_tar(&[(name, ty, b"x")]);
            assert_eq!(
                run_builtin(d.path(), &tar),
                Err(want),
                "{}",
                String::from_utf8_lossy(name)
            );
            assert!(builtin_dir_holds(d.path(), &[]), "nothing stays after a refusal");
        }
        // The prefix as a plain file is not a rule set.
        let mut t = Vec::new();
        raw_entry(&mut t, b"signatures-db", b'0', b"x");
        let d = tempfile::tempdir().unwrap();
        assert_eq!(run_builtin(d.path(), &finish(t)), Err(ImportError::Name));
        assert!(builtin_dir_holds(d.path(), &[]));
        // A wrong SHA-256: refused, nothing stays.
        let tar = builtin_tar(&[]);
        assert_eq!(
            import_builtin(&tar[..], tar.len() as u64, &"0".repeat(64), COMMIT, d.path()),
            Err(ImportError::Hash)
        );
        assert!(builtin_dir_holds(d.path(), &[]));
        // A bad commit is refused before anything is created.
        let sha = hex_lower(&Sha256::digest(&tar));
        let d = tempfile::tempdir().unwrap();
        assert!(matches!(
            import_builtin(&tar[..], tar.len() as u64, &sha, "ABC", d.path()),
            Err(ImportError::Invalid(_))
        ));
        assert!(is_empty(d.path()));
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

    fn resolved_line(delivered: &str, member: u32) -> String {
        format!(
            "{{\"corrupt\":false,\"delivered_sha256\":\"{delivered}\",\"file_type\":\"elf\",\"member\":{member},\"object_sha256\":\"{}\",\"schema\":\"prx-corpus-resolved/1\",\"size\":10}}\n",
            "c".repeat(64)
        )
    }

    #[test]
    fn import_resolved_writes_the_one_inbox_file_fetch_reads_and_replaces_it() {
        let meta = tempfile::tempdir().unwrap();
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        crate::fixtures::sealed_snapshot(meta.path(), "corpus-20261208", &[a.clone(), b.clone()]);
        let first = format!("{}{}", resolved_line(&a, 0), resolved_line(&a, 1));
        assert_eq!(import_resolved(first.as_bytes(), meta.path()), Ok(2));
        // The path the fetcher reads (`Meta::apply_resolved`): inbox/resolved.jsonl, nothing else.
        let inbox = meta.path().join("inbox");
        assert_eq!(std::fs::read(inbox.join(RESOLVED_FILE)).unwrap(), first.as_bytes());
        assert_eq!(RESOLVED_FILE, "resolved.jsonl");
        // A second import replaces the first; no temporary or per-hash file stays behind.
        let second = resolved_line(&b, 0);
        assert_eq!(import_resolved(second.as_bytes(), meta.path()), Ok(1));
        assert_eq!(std::fs::read(inbox.join(RESOLVED_FILE)).unwrap(), second.as_bytes());
        let names: Vec<_> = std::fs::read_dir(&inbox)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, vec![RESOLVED_FILE.to_owned()]);
        // A refused import leaves the previous file untouched.
        assert!(import_resolved(resolved_line(&"d".repeat(64), 0).as_bytes(), meta.path()).is_err());
        assert_eq!(std::fs::read(inbox.join(RESOLVED_FILE)).unwrap(), second.as_bytes());
        // Over the fetcher's inbox cap: refused before parsing.
        let big = vec![b' '; usize::try_from(MAX_INBOX_BYTES).unwrap() + 1];
        assert_eq!(import_resolved(&big, meta.path()), Err(ImportError::Size));
    }

    #[test]
    fn import_resolved_does_not_follow_a_planted_link() {
        let meta = tempfile::tempdir().unwrap();
        let a = "a".repeat(64);
        crate::fixtures::sealed_snapshot(meta.path(), "corpus-20261208", std::slice::from_ref(&a));
        let inbox = meta.path().join("inbox");
        std::fs::create_dir_all(&inbox).unwrap();
        let outside = meta.path().join("outside");
        std::fs::write(&outside, b"keep").unwrap();
        std::os::unix::fs::symlink(&outside, inbox.join(RESOLVED_FILE)).unwrap();
        assert_eq!(import_resolved(resolved_line(&a, 0).as_bytes(), meta.path()), Ok(1));
        // The link itself was replaced by the rename; its target is unchanged.
        assert_eq!(std::fs::read(&outside).unwrap(), b"keep");
        assert!(
            !std::fs::symlink_metadata(inbox.join(RESOLVED_FILE))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    const PINS: &str = r#"schema = "prx-clean-pins/1"
[[object]]
source = "debian"
kind = "clean"
name = "coreutils"
version = "9.1-1"
url = "https://deb.debian.org/debian/pool/main/c/coreutils/coreutils_9.1-1_arm64.deb"
sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
size = 10
released = "2026-01-01"
platform = "linux"
"#;

    #[test]
    fn import_pins_validates_and_writes_inbox_name_toml() {
        let meta = tempfile::tempdir().unwrap();
        assert_eq!(import_pins(PINS.as_bytes(), "core", meta.path()), Ok(1));
        assert_eq!(
            std::fs::read(meta.path().join("inbox/core.toml")).unwrap(),
            PINS.as_bytes()
        );
        // Replacing an existing set is allowed (the owner revises pins).
        let none = "schema = \"prx-clean-pins/1\"\n";
        assert_eq!(import_pins(none.as_bytes(), "core", meta.path()), Ok(0));
        assert_eq!(
            std::fs::read(meta.path().join("inbox/core.toml")).unwrap(),
            none.as_bytes()
        );
        // Reserved and malformed names never reach the file system.
        for bad in ["sources", "aliases", "resolved", "../x", "Core", ""] {
            assert_eq!(
                import_pins(PINS.as_bytes(), bad, meta.path()),
                Err(ImportError::Name),
                "{bad}"
            );
        }
        assert!(!meta.path().join("inbox/sources.toml").exists());
        // Schema failures: wrong schema string, plain http, unknown field, not UTF-8.
        for bad in [
            PINS.replace("prx-clean-pins/1", "prx-clean-pins/9"),
            PINS.replace("https://", "http://"),
            format!("{PINS}extra = true\n"),
        ] {
            assert!(matches!(
                import_pins(bad.as_bytes(), "other", meta.path()),
                Err(ImportError::Invalid(_))
            ));
        }
        assert!(import_pins(&[0xff, 0xfe], "other", meta.path()).is_err());
        assert!(!meta.path().join("inbox/other.toml").exists());
    }

    #[test]
    fn import_aliases_validates_and_writes_inbox_aliases_toml() {
        let meta = tempfile::tempdir().unwrap();
        let good = b"[aliases]\n\"Mirai.B\" = \"mirai\"\n\"Gafgyt\" = \"bashlite\"\n";
        assert_eq!(import_aliases(good, meta.path()), Ok(2));
        assert_eq!(std::fs::read(meta.path().join("inbox/aliases.toml")).unwrap(), good);
        for bad in [
            &b"[aliases]\n\"x\" = \"Not A Label\"\n"[..],
            b"[other]\n\"x\" = \"y\"\n",
            b"[aliases]\n\"A\" = \"a\"\n\"a\" = \"b\"\n",
            b"not toml = = 1",
        ] {
            assert!(matches!(import_aliases(bad, meta.path()), Err(ImportError::Invalid(_))));
        }
        // The accepted table is still in place after the refusals.
        assert_eq!(std::fs::read(meta.path().join("inbox/aliases.toml")).unwrap(), good);
    }

    #[test]
    fn read_exact_size_refuses_short_and_oversize() {
        assert!(read_exact_size(&mut &b"abc"[..], 3, 10).is_ok());
        assert_eq!(read_exact_size(&mut &b"ab"[..], 3, 10), Err(ImportError::Size));
        assert_eq!(read_exact_size(&mut &b"abc"[..], 30, 10), Err(ImportError::Size));
    }
}
