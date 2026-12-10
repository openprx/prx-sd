//! `prx-bench-tool index-names` and the rule-name index (design 11.6).
//!
//! The index lists every detection name the pinned signature set and `ClamAV`
//! database can produce: YARA rule identifiers, hash-file names, and `ClamAV`
//! signature names. It is written to
//! `prx-corpus-meta/rule-names/<prxsd-commit>-<clamav-db-version>.txt`, one
//! name per line, sorted, and only names inside the `name` form (anything
//! else reaches results as `invalid` anyway). `export` accepts a detection
//! name only if it is in the index, is `unknown` or `invalid`, or matches a
//! fixed heuristic pattern.

use std::collections::BTreeSet;
use std::io::{self, Read};
use std::path::Path;

use detection_bench_schema::forms::{Name, UNKNOWN};

/// Largest single signature file read (`.yar`, hash list, `ClamAV` member).
pub const MAX_SIG_FILE: u64 = 512 * 1024 * 1024;

/// Largest compressed signature tarball read (the cap `sigs-fetch` stores under).
pub const MAX_TARBALL: u64 = 2 * 1024 * 1024 * 1024;

/// Most tar entries read from one signature tarball (the scan step's unpack cap).
pub const MAX_TARBALL_ENTRIES: u64 = 200_000;

/// Most signature bytes read from one tarball (the scan step's unpack cap, which also counts `ioc/`, so this
/// is never stricter than the scan).
pub const MAX_TARBALL_CONTENT: u64 = 768 * 1024 * 1024;

/// Most decompressed bytes of one signature tarball.
///
/// Every byte the gzip decoder yields counts, tar headers and the data of skipped entries included (audit
/// F6), so a gzip bomb of large entries outside `yara/` and `hashes/` stops here instead of spinning until
/// the compressed cap. The whole set is about 51 MB uncompressed in
/// December 2026; the cap leaves room above [`MAX_TARBALL_CONTENT`] for headers and the other directories.
pub const MAX_TARBALL_STREAM: u64 = 1024 * 1024 * 1024;

/// The fixed heuristic name patterns of `sd` (`crates/core/src/result.rs`).
pub fn is_heuristic_name(name: &str) -> bool {
    name.strip_prefix("Heuristic.Score.")
        .is_some_and(|n| !n.is_empty() && n.len() <= 3 && n.bytes().all(|b| b.is_ascii_digit()))
}

/// The rule-name index.
#[derive(Debug, Default, Clone)]
pub struct NameIndex {
    names: BTreeSet<String>,
}

impl NameIndex {
    pub fn insert(&mut self, raw: &str) {
        if let Ok(n) = Name::new(raw.trim()) {
            self.names.insert(n.as_str().to_owned());
        }
    }

    pub fn len(&self) -> usize {
        self.names.len()
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// True if `name` may appear in exported output.
    pub fn allows(&self, name: &str) -> bool {
        name == UNKNOWN || name == "invalid" || is_heuristic_name(name) || self.names.contains(name)
    }

    /// The index file contents.
    pub fn render(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for n in &self.names {
            out.extend_from_slice(n.as_bytes());
            out.push(b'\n');
        }
        out
    }

    /// Parses an index file; every line must be in the `name` form.
    pub fn parse(bytes: &[u8]) -> Result<Self, &'static str> {
        let text = std::str::from_utf8(bytes).map_err(|_| "index not UTF-8")?;
        let mut names = BTreeSet::new();
        for line in text.lines() {
            let n = Name::new(line).map_err(|_| "index line outside the name form")?;
            names.insert(n.as_str().to_owned());
        }
        Ok(Self { names })
    }

    /// Adds the rule identifiers of one YARA source text.
    pub fn add_yara(&mut self, text: &str) {
        let mut prev: Option<&str> = None;
        for tok in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            if tok.is_empty() {
                continue;
            }
            if prev == Some("rule")
                && tok.bytes().next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                && tok.len() <= 128
            {
                self.insert(tok);
            }
            prev = Some(tok);
        }
    }

    /// Adds the names of one hash list (`<hex> <name>` per line, `#` comments).
    pub fn add_hash_list(&mut self, text: &str) {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((_, name)) = line.split_once(char::is_whitespace) {
                self.insert(name);
            }
        }
    }

    /// Adds the names of one `ClamAV` signature file, by its extension.
    pub fn add_clamav(&mut self, ext: &str, text: &str) {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let name = match ext {
                // hash:size:name[:flevel]
                "hdb" | "hsb" | "mdb" | "msb" | "hdu" | "hsu" | "mdu" | "msu" => line.split(':').nth(2),
                // name:target:offset:sig / name;... / name:...
                "ndb" | "ndu" | "ldb" | "ldu" | "cdb" | "idb" | "ftm" | "crb" => line.split([':', ';']).next(),
                _ => None,
            };
            if let Some(n) = name {
                self.insert(n);
            }
        }
    }
}

fn read_capped(path: &Path) -> io::Result<Vec<u8>> {
    let f = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    f.take(MAX_SIG_FILE + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > MAX_SIG_FILE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "signature file too large"));
    }
    Ok(buf)
}

/// Walks a `prxsd/<commit>` or `prxsd-builtin/<commit>` directory: every
/// `.yar`/`.yara` file under it and every file under `hashes/`.
pub fn add_prxsd_dir(index: &mut NameIndex, root: &Path) -> io::Result<u64> {
    let mut files = 0u64;
    let mut stack = vec![(root.to_path_buf(), false)];
    while let Some((dir, in_hashes)) = stack.pop() {
        for e in std::fs::read_dir(&dir)? {
            let e = e?;
            let ft = e.file_type()?;
            let p = e.path();
            if ft.is_dir() {
                let h = in_hashes || e.file_name() == "hashes";
                stack.push((p, h));
            } else if ft.is_file() {
                let ext = p.extension().and_then(|x| x.to_str()).unwrap_or("");
                if matches!(ext, "yar" | "yara") {
                    index.add_yara(&String::from_utf8_lossy(&read_capped(&p)?));
                    files += 1;
                } else if in_hashes {
                    index.add_hash_list(&String::from_utf8_lossy(&read_capped(&p)?));
                    files += 1;
                }
            }
        }
    }
    Ok(files)
}

fn invalid(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// Walks a `prxsd/<commit>.tar.gz` exactly as `sigs-fetch` stores it.
///
/// The fetcher has no tar code, so the set is never unpacked in `prx-bench-sigs`; the scan step unpacks it
/// into its own tmpfs. Nothing is written here: the tar is read as a stream, the single top-level directory of a GitHub tarball is skipped, and
/// only the contract directories the scan step writes are read: every `.yar`/`.yara` file under `yara/` and
/// every regular file under `hashes/`. Links, pax headers and every other entry type are skipped. The path
/// must name a regular file, not a link.
pub fn add_prxsd_tarball(index: &mut NameIndex, path: &Path) -> io::Result<u64> {
    let file = open_regular_nofollow(path)?;
    add_prxsd_tar(index, flate2::read::GzDecoder::new(file.take(MAX_TARBALL)))
}

/// Opens a regular file without following a link (`O_NOFOLLOW`; `O_NONBLOCK` so a FIFO cannot block the open)
/// and checks the open descriptor, not the path (audit F6): regular file, at most [`MAX_TARBALL`] bytes.
fn open_regular_nofollow(path: &Path) -> io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use rustix::fs::OFlags;
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits().cast_signed());
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(invalid("signature tarball is not a regular file"));
    }
    if meta.len() > MAX_TARBALL {
        return Err(invalid("signature tarball too large"));
    }
    Ok(file)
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
            return Err(invalid("signature tarball decompresses past its cap"));
        }
        self.left -= n64;
        Ok(n)
    }
}

/// The tar walk of [`add_prxsd_tarball`], over the uncompressed tar stream, at most [`MAX_TARBALL_STREAM`]
/// bytes of it.
pub fn add_prxsd_tar<R: Read>(index: &mut NameIndex, reader: R) -> io::Result<u64> {
    add_prxsd_tar_capped(index, reader, MAX_TARBALL_STREAM)
}

fn add_prxsd_tar_capped<R: Read>(index: &mut NameIndex, reader: R, stream_cap: u64) -> io::Result<u64> {
    let mut archive = tar::Archive::new(StreamCap {
        inner: reader,
        left: stream_cap,
    });
    let (mut files, mut entries, mut total) = (0u64, 0u64, 0u64);
    for entry in archive.entries()? {
        let mut entry = entry?;
        entries += 1;
        if entries > MAX_TARBALL_ENTRIES {
            return Err(invalid("too many signature tar entries"));
        }
        if entry.header().entry_type() != tar::EntryType::Regular {
            continue;
        }
        let raw = entry.path_bytes().into_owned();
        let Ok(name) = std::str::from_utf8(&raw) else {
            continue;
        };
        let mut parts = name.split('/');
        let (Some(_top), Some(dir)) = (parts.next(), parts.next()) else {
            continue;
        };
        let rest: Vec<&str> = parts.collect();
        if rest.is_empty() || rest.iter().any(|p| p.is_empty() || *p == "." || *p == "..") {
            continue;
        }
        // The same extension rule as the directory walk of `add_prxsd_dir`.
        let yara = dir == "yara"
            && rest.last().is_some_and(|f| {
                Path::new(f)
                    .extension()
                    .and_then(|x| x.to_str())
                    .is_some_and(|x| matches!(x, "yar" | "yara"))
            });
        if !yara && dir != "hashes" {
            continue;
        }
        if entry.size() > MAX_SIG_FILE {
            return Err(invalid("signature file too large"));
        }
        total += entry.size();
        if total > MAX_TARBALL_CONTENT {
            return Err(invalid("signature set too large"));
        }
        let mut text = Vec::new();
        (&mut entry).take(MAX_SIG_FILE).read_to_end(&mut text)?;
        let text = String::from_utf8_lossy(&text);
        if yara {
            index.add_yara(&text);
        } else {
            index.add_hash_list(&text);
        }
        files += 1;
    }
    Ok(files)
}

/// Reads a `ClamAV` `.cvd`/`.cld` file: a 512-byte header, then a (gzip
/// compressed for `.cvd`) tar of signature files. Returns the database
/// version from the header.
pub fn add_clamav_db(index: &mut NameIndex, path: &Path) -> io::Result<u32> {
    let bytes = read_capped(path)?;
    let header = bytes
        .get(..512)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "short cvd"))?;
    let header = String::from_utf8_lossy(header);
    let mut fields = header.split(':');
    if fields.next() != Some("ClamAV-VDB") {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not a `ClamAV` database"));
    }
    let version: u32 = fields
        .nth(1)
        .and_then(|v| v.trim().parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "cvd version"))?;
    let body = bytes.get(512..).unwrap_or_default();
    let reader: Box<dyn Read> = if body.starts_with(&[0x1f, 0x8b]) {
        Box::new(flate2::read::GzDecoder::new(body))
    } else {
        Box::new(body)
    };
    let mut archive = tar::Archive::new(reader);
    for entry in archive.entries()? {
        let mut entry = entry?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let name = entry.path()?.to_string_lossy().into_owned();
        let ext = name.rsplit('.').next().unwrap_or("").to_owned();
        let mut text = Vec::new();
        (&mut entry).take(MAX_SIG_FILE).read_to_end(&mut text)?;
        index.add_clamav(&ext, &String::from_utf8_lossy(&text));
    }
    Ok(version)
}

/// The index file name for a signature commit and `ClamAV` database version.
pub fn index_file_name(prxsd_commit: &str, db_version: &str) -> Option<String> {
    let ok = |s: &str, max: usize| !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric());
    (ok(prxsd_commit, 64) && ok(db_version, 16)).then(|| format!("{prxsd_commit}-{db_version}.txt"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_collects_rule_hash_and_clamav_names() {
        let mut i = NameIndex::default();
        i.add_yara("import \"pe\"\nprivate rule Helper { condition: true }\nrule Mirai_A : tag { strings: $a = \"rule Fake\" condition: $a }");
        i.add_hash_list("# comment\nabcdef EICAR-Test-File\n0123 Win.Trojan.Thing\n");
        i.add_clamav("hdb", "44d88612fea8a8f36de82e1278abb02f:68:Eicar-Test-Signature:73\n");
        i.add_clamav("ldb", "Win.Trojan.Agent-1;Engine:51-255,Target:1;0;6161\n");
        for n in [
            "Helper",
            "Mirai_A",
            "EICAR-Test-File",
            "Win.Trojan.Thing",
            "Eicar-Test-Signature",
            "Win.Trojan.Agent-1",
        ] {
            assert!(i.allows(n), "{n}");
        }
        assert!(i.allows("Heuristic.Score.70"));
        assert!(i.allows("unknown") && i.allows("invalid"));
        assert!(!i.allows("Heuristic.Score.x"));
        assert!(!i.allows("Made.Up"));
        let again = NameIndex::parse(&i.render()).unwrap();
        assert_eq!(again.len(), i.len());
        assert!(NameIndex::parse(b"bad name with spaces\n").is_err());
        assert_eq!(index_file_name("a1b2", "27000").unwrap(), "a1b2-27000.txt");
        assert!(index_file_name("../x", "1").is_none());
    }

    fn tar_entry(b: &mut tar::Builder<Vec<u8>>, name: &str, kind: tar::EntryType, data: &[u8]) {
        let mut h = tar::Header::new_ustar();
        h.set_entry_type(kind);
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        if kind == tar::EntryType::Symlink {
            h.set_link_name("../../hashes/sha256/list.txt").unwrap();
        }
        b.append_data(&mut h, name, data).unwrap();
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(bytes).unwrap();
        gz.finish().unwrap()
    }

    #[test]
    fn index_reads_prxsd_tarball_contract_dirs_only() {
        let top = "prx-sd-signatures-0123456789abcdef0123456789abcdef01234567";
        let mut b = tar::Builder::new(Vec::new());
        tar_entry(
            &mut b,
            "pax_global_header",
            tar::EntryType::XGlobalHeader,
            b"52 comment=x\n",
        );
        tar_entry(&mut b, &format!("{top}/"), tar::EntryType::Directory, b"");
        tar_entry(
            &mut b,
            &format!("{top}/yara/src/a.yar"),
            tar::EntryType::Regular,
            b"rule Tar_Rule_A { condition: true }",
        );
        tar_entry(
            &mut b,
            &format!("{top}/yara/src/b.yara"),
            tar::EntryType::Regular,
            b"rule Tar_Rule_B { condition: true }",
        );
        tar_entry(
            &mut b,
            &format!("{top}/hashes/sha256/list.txt"),
            tar::EntryType::Regular,
            b"# c\nabcdef Tar.Hash.Name\n",
        );
        // Outside the contract directories, not a rule file, or not a regular file: skipped.
        tar_entry(
            &mut b,
            &format!("{top}/ioc/x.yar"),
            tar::EntryType::Regular,
            b"rule Ioc_Rule { condition: true }",
        );
        tar_entry(
            &mut b,
            &format!("{top}/top.yar"),
            tar::EntryType::Regular,
            b"rule Top_Rule { condition: true }",
        );
        tar_entry(
            &mut b,
            &format!("{top}/yara/src/notes.txt"),
            tar::EntryType::Regular,
            b"rule Txt_Rule { condition: true }",
        );
        tar_entry(
            &mut b,
            &format!("{top}/yara/src/link.yar"),
            tar::EntryType::Symlink,
            b"",
        );
        let tgz = gzip(&b.into_inner().unwrap());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("0123456789abcdef0123456789abcdef01234567.tar.gz");
        std::fs::write(&path, &tgz).unwrap();
        let mut i = NameIndex::default();
        assert_eq!(add_prxsd_tarball(&mut i, &path).unwrap(), 3);
        for n in ["Tar_Rule_A", "Tar_Rule_B", "Tar.Hash.Name"] {
            assert!(i.allows(n), "{n}");
        }
        for n in ["Ioc_Rule", "Top_Rule", "Txt_Rule"] {
            assert!(!i.allows(n), "{n}");
        }
        assert_eq!(i.len(), 3);

        // A link in place of the tarball is refused.
        let link = dir.path().join("link.tar.gz");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(add_prxsd_tarball(&mut NameIndex::default(), &link).is_err());
        // Not gzip: refused.
        let plain = dir.path().join("plain.tar.gz");
        std::fs::write(&plain, b"not a gzip stream").unwrap();
        assert!(add_prxsd_tarball(&mut NameIndex::default(), &plain).is_err());
        // A directory, and a FIFO (which must not block the open), are refused by the descriptor check.
        assert!(add_prxsd_tarball(&mut NameIndex::default(), dir.path()).is_err());
        let fifo = dir.path().join("fifo.tar.gz");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        assert!(add_prxsd_tarball(&mut NameIndex::default(), &fifo).is_err());
    }

    #[test]
    fn prxsd_tar_counts_skipped_entries_against_the_stream_cap() {
        let top = "prx-sd-signatures-0123456789abcdef0123456789abcdef01234567";
        let mut b = tar::Builder::new(Vec::new());
        // A large zero-filled entry outside the contract directories: skipped, but decompressed.
        tar_entry(
            &mut b,
            &format!("{top}/bomb/zeros.bin"),
            tar::EntryType::Regular,
            &vec![0u8; 256 * 1024],
        );
        tar_entry(
            &mut b,
            &format!("{top}/yara/a.yar"),
            tar::EntryType::Regular,
            b"rule After_Bomb { condition: true }",
        );
        let tar = b.into_inner().unwrap();
        // Under a cap above the whole stream it is read through; below it, the walk stops with an error
        // before the rule after the skipped entry is reached.
        let mut ok = NameIndex::default();
        assert_eq!(add_prxsd_tar_capped(&mut ok, &tar[..], tar.len() as u64).unwrap(), 1);
        assert!(ok.allows("After_Bomb"));
        let mut capped = NameIndex::default();
        assert!(add_prxsd_tar_capped(&mut capped, &tar[..], 128 * 1024).is_err());
        assert!(!capped.allows("After_Bomb"));
        // Through gzip as stored: the compressed file is tiny, the cap applies to the decompressed bytes.
        let tgz = gzip(&tar);
        assert!(tgz.len() < 16 * 1024);
        let mut gz = NameIndex::default();
        assert!(add_prxsd_tar_capped(&mut gz, flate2::read::GzDecoder::new(&tgz[..]), 128 * 1024).is_err());
    }

    fn cvd(magic: &str, version: u32, files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut header =
            format!("{magic}:10 Dec 2026 00-00 +0000:{version}:2:90:md5:dsig:builder:1765324800").into_bytes();
        header.resize(512, b' ');
        let mut b = tar::Builder::new(Vec::new());
        for (name, data) in files {
            tar_entry(&mut b, name, tar::EntryType::Regular, data);
        }
        header.extend(gzip(&b.into_inner().unwrap()));
        header
    }

    #[test]
    fn clamav_db_header_is_the_plain_clamav_vdb_magic() {
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("daily.cvd");
        std::fs::write(
            &good,
            cvd(
                "ClamAV-VDB",
                27000,
                &[(
                    "daily.hdb",
                    b"44d88612fea8a8f36de82e1278abb02f:68:Eicar-Test-Signature:73\n",
                )],
            ),
        )
        .unwrap();
        let mut i = NameIndex::default();
        assert_eq!(add_clamav_db(&mut i, &good).unwrap(), 27000);
        assert!(i.allows("Eicar-Test-Signature"));
        for magic in ["`ClamAV`-VDB", "ClamAV-VDX"] {
            let bad = dir.path().join("bad.cvd");
            std::fs::write(&bad, cvd(magic, 27000, &[])).unwrap();
            assert!(add_clamav_db(&mut NameIndex::default(), &bad).is_err(), "{magic}");
        }
    }
}
