//! `prx-bench-tool sweep` and `prx-bench-tool leak-scan` (design 15.4,
//! 17.3).
//!
//! Both read one PRXF1 frame from stdin (`hashes` or `patterns`),
//! walk the fixed `vm-scan` locations, and print counts only, one line per
//! location. Neither prints a hash, a pattern, a path or file content.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io;

use aho_corasick::AhoCorasick;
use sha2::{Digest, Sha256};

use crate::walk::{Location, Stats, for_each_chunk, walk};

/// Shortest leak pattern accepted: an empty or short pattern would match
/// everything (design 15.4 item 1).
pub const MIN_PATTERN: usize = 8;

/// Parses a `hashes` payload: one 64-hex SHA-256 per line.
pub fn parse_hashes(payload: &[u8]) -> Result<BTreeSet<[u8; 32]>, &'static str> {
    let text = std::str::from_utf8(payload).map_err(|_| "hashes not ASCII")?;
    let mut out = BTreeSet::new();
    for line in text.split('\n').filter(|l| !l.is_empty()) {
        if line.len() != 64 {
            return Err("hash line of the wrong length");
        }
        let mut h = [0u8; 32];
        for (i, slot) in h.iter_mut().enumerate() {
            let pair = line.get(i * 2..i * 2 + 2).ok_or("hash line truncated")?;
            if !pair.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
                return Err("hash line not lower-case hex");
            }
            *slot = u8::from_str_radix(pair, 16).map_err(|_| "hash line not hex")?;
        }
        out.insert(h);
    }
    if out.is_empty() {
        return Err("no hashes");
    }
    Ok(out)
}

/// Parses a `patterns` payload: one pattern per line, each at least
/// [`MIN_PATTERN`] bytes.
pub fn parse_patterns(payload: &[u8]) -> Result<Vec<Vec<u8>>, &'static str> {
    let mut out = Vec::new();
    for line in payload.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
        if line.len() < MIN_PATTERN {
            return Err("pattern too short");
        }
        out.push(line.to_vec());
    }
    if out.is_empty() {
        return Err("no patterns");
    }
    Ok(out)
}

/// One location's line and whether it passed.
#[derive(Debug, Clone)]
pub struct LocationResult {
    pub name: String,
    pub stats: Stats,
    pub passed: bool,
}

/// The printed report and the overall verdict.
#[derive(Debug, Clone)]
pub struct Report {
    pub results: Vec<LocationResult>,
}

impl Report {
    /// Fails on any hit or any location that breaks the no-false-zero rule.
    pub fn ok(&self) -> bool {
        self.results.iter().all(|r| r.passed && r.stats.hits == 0)
    }

    /// Count lines; `key` is `hits` (sweep) or `matches` (leak-scan).
    pub fn render(&self, key: &str) -> String {
        let mut out = String::new();
        for r in &self.results {
            let _ = writeln!(
                out,
                "location={} {key}={} files={} unreadable={} special={} links={} missing_root={} pass={}",
                r.name,
                r.stats.hits,
                r.stats.files,
                r.stats.unreadable,
                r.stats.special,
                r.stats.links,
                u8::from(r.stats.missing_root),
                if r.passed { "yes" } else { "no" }
            );
        }
        let _ = writeln!(out, "result={}", if self.ok() { "pass" } else { "fail" });
        out
    }
}

fn run(locations: &[Location], visit: &mut dyn FnMut(&mut std::fs::File) -> io::Result<bool>) -> Report {
    let results = locations
        .iter()
        .map(|loc| {
            let stats = walk(loc, visit);
            let passed = stats.passes(loc.content_implied);
            LocationResult {
                name: loc.name.clone(),
                stats,
                passed,
            }
        })
        .collect();
    Report { results }
}

/// The sweep: hashes every regular file and counts those in `hashes`.
pub fn sweep(locations: &[Location], hashes: &BTreeSet<[u8; 32]>) -> Report {
    run(locations, &mut |f| {
        let mut h = Sha256::new();
        for_each_chunk(f, |c| h.update(c))?;
        let d: [u8; 32] = h.finalize().into();
        Ok(hashes.contains(&d))
    })
}

/// The leak scan: counts files that contain any pattern, across chunk
/// boundaries.
pub fn leak_scan(locations: &[Location], patterns: &[Vec<u8>]) -> io::Result<Report> {
    let ac = AhoCorasick::new(patterns).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "patterns"))?;
    Ok(run(locations, &mut |f| {
        // The first match settles the file; a read error before it counts
        // as unreadable.
        ac.stream_find_iter(f).next().transpose().map(|m| m.is_some())
    }))
}

#[cfg(all(test, unix))]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::walk::vm_locations;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    fn loc(name: &str, root: &Path, implied: bool) -> Location {
        Location {
            name: name.into(),
            root: root.to_path_buf(),
            content_implied: implied,
            exclude: vec![],
        }
    }

    fn sha(b: &[u8]) -> [u8; 32] {
        Sha256::digest(b).into()
    }

    fn running_as_root() -> bool {
        rustix::process::geteuid().is_root()
    }

    #[test]
    fn sweep_counts_unreadable_and_fails() {
        if running_as_root() {
            // Root reads past file modes; the container test covers this case.
            return;
        }
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("ok"), b"fine").unwrap();
        let locked = d.path().join("locked");
        std::fs::write(&locked, b"secret").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let dir = d.path().join("closed");
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("inner"), b"x").unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        let hashes = BTreeSet::from([sha(b"never")]);
        let r = sweep(&[loc("t", d.path(), true)], &hashes);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(r.results[0].stats.unreadable, 2);
        assert!(!r.results[0].passed);
        assert!(!r.ok());
        assert!(r.render("hits").contains("result=fail"));
    }

    #[test]
    fn sweep_fails_on_missing_or_empty_required_root() {
        let d = tempfile::tempdir().unwrap();
        let empty = d.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        let hashes = BTreeSet::from([sha(b"never")]);
        let r = sweep(&[loc("gone", &d.path().join("nope"), false)], &hashes);
        assert!(r.results[0].stats.missing_root && !r.ok());
        let r = sweep(&[loc("empty", &empty, true)], &hashes);
        assert!(!r.ok(), "zero files where content is implied");
        let r = sweep(&[loc("empty", &empty, false)], &hashes);
        assert!(r.ok(), "an empty location without implied content passes");
    }

    #[test]
    fn sweep_skips_fifo_and_device_without_failing() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("regular"), b"sample bytes").unwrap();
        let fifo = d.path().join("fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let _sock = std::os::unix::net::UnixListener::bind(d.path().join("sock")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", d.path().join("link")).unwrap();
        // Opening the FIFO for reading would block; the walk must not open it.
        let hashes = BTreeSet::from([sha(b"sample bytes")]);
        let r = sweep(&[loc("t", d.path(), true)], &hashes);
        let s = &r.results[0].stats;
        assert_eq!((s.files, s.special, s.links, s.unreadable), (1, 2, 1, 0));
        assert_eq!(s.hits, 1);
        assert!(r.results[0].passed);
        assert!(!r.ok(), "a hit fails the sweep");
    }

    #[test]
    fn leak_scan_reads_one_framed_pattern_block() {
        use detection_bench_frame::{Deadlines, FrameType, read_frame};
        use std::io::Write;
        use std::os::fd::AsFd;
        let (mut tx, rx) = std::os::unix::net::UnixStream::pair().unwrap();
        let payload = b"canary-pattern-0001\nY2FuYXJ5LXBhdHRlcm4tMDAwMQ==\n";
        writeln!(tx, "PRXF1 patterns {}", payload.len()).unwrap();
        tx.write_all(payload).unwrap();
        let p = read_frame(rx.as_fd(), FrameType::Patterns, &Deadlines::default()).unwrap();
        let patterns = parse_patterns(p.bytes()).unwrap();
        assert_eq!(patterns.len(), 2);
        // A second frame or any trailing byte after the payload is refused.
        let (mut tx, rx) = std::os::unix::net::UnixStream::pair().unwrap();
        writeln!(tx, "PRXF1 patterns {}", payload.len()).unwrap();
        tx.write_all(payload).unwrap();
        tx.write_all(b"PRXF1 patterns 9\nmore-data").unwrap();
        assert!(read_frame(rx.as_fd(), FrameType::Patterns, &Deadlines::default()).is_err());
        // A hashes frame is not accepted as patterns.
        let (mut tx, rx) = std::os::unix::net::UnixStream::pair().unwrap();
        writeln!(tx, "PRXF1 hashes {}", payload.len()).unwrap();
        tx.write_all(payload).unwrap();
        assert!(read_frame(rx.as_fd(), FrameType::Patterns, &Deadlines::default()).is_err());
        assert!(parse_patterns(b"short\n").is_err());
        assert!(parse_patterns(b"\n\n").is_err());
    }

    /// `prx_b64_window` of `ops/bench/lib/keyfmt.sh`: the base64 of `off`
    /// zero bytes and `text`, without the characters the filler or the
    /// missing tail touch.
    fn b64_window(text: &[u8], off: usize) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut bytes = vec![0u8; off];
        bytes.extend_from_slice(text);
        let total = bytes.len();
        let mut out = String::new();
        for c in bytes.chunks(3) {
            let b = |i: usize| u32::from(c.get(i).copied().unwrap_or(0));
            let n = (b(0) << 16) | (b(1) << 8) | b(2);
            for shift in [18, 12, 6, 0] {
                out.push(char::from(A[((n >> shift) & 63) as usize]));
            }
        }
        let lead = match off {
            0 => 0,
            1 => 2,
            _ => 3,
        };
        let trail = match total % 3 {
            0 => 0,
            1 => 3,
            _ => 2,
        };
        out[lead..out.len() - trail].to_owned()
    }

    /// `prx_leak_patterns` of `ops/bench/lib/keyfmt.sh`.
    fn leak_patterns(key: &str) -> String {
        let mut list = vec![key.to_owned()];
        for off in 0..3 {
            let p = b64_window(key.as_bytes(), off);
            list.push(p.clone());
            list.push(p.replace('+', "-").replace('/', "_"));
        }
        let url: String = key
            .bytes()
            .map(|b| {
                if b.is_ascii_alphanumeric() {
                    char::from(b).to_string()
                } else {
                    format!("%{b:02X}")
                }
            })
            .collect();
        let lower: String = url
            .split('%')
            .enumerate()
            .map(|(i, part)| {
                if i == 0 {
                    part.to_owned()
                } else {
                    let (hex, rest) = part.split_at(2.min(part.len()));
                    format!("%{}{rest}", hex.to_ascii_lowercase())
                }
            })
            .collect();
        list.push(url);
        list.push(lower);
        let mut seen = std::collections::BTreeSet::new();
        let mut out = String::new();
        for p in list {
            if p.len() >= 8 && seen.insert(p.clone()) {
                out.push_str(&p);
                out.push('\n');
            }
        }
        // `pats="$(prx_leak_patterns "$k")"` drops the trailing newline.
        out.trim_end_matches('\n').to_owned()
    }

    #[test]
    fn leak_scan_accepts_check_key_leak_frame_and_matches_literally() {
        use detection_bench_frame::{Deadlines, FrameType, read_frame};
        use std::io::Write;
        use std::os::fd::AsFd;
        // A dummy key of the default format; never a real one.
        let key = "DummyLeakKey0123456789abcdefXYZW";
        let pats = leak_patterns(key);
        // check-key-leak.sh: printf 'PRXF1 patterns %d\n%s' "${#pats}" "$pats" (LC_ALL=C).
        let (mut tx, rx) = std::os::unix::net::UnixStream::pair().unwrap();
        write!(tx, "PRXF1 patterns {}\n{pats}", pats.len()).unwrap();
        drop(tx);
        let payload = read_frame(rx.as_fd(), FrameType::Patterns, &Deadlines::default()).unwrap();
        let patterns = parse_patterns(payload.bytes()).unwrap();
        assert_eq!(patterns.len(), pats.split('\n').count());
        assert!(patterns.iter().all(|p| p.len() >= 8));

        let d = tempfile::tempdir().unwrap();
        // The key base64-encoded inside a longer stream at offset 1, and URL-encoded in a query.
        let mut prefixed = vec![b'!'];
        prefixed.extend_from_slice(key.as_bytes());
        prefixed.extend_from_slice(b" tail");
        // Full base64 of the stream: the window at offset 0 of the whole
        // input, padded, is the standard encoding.
        let mut b64 = b64_window(&prefixed, 0);
        let rem = prefixed.len() % 3;
        if rem != 0 {
            let full = {
                let mut padded = prefixed.clone();
                padded.resize(prefixed.len() + (3 - rem), 0);
                b64_window(&padded, 0)
            };
            b64 = full[..full.len() - (3 - rem)].to_owned() + &"=".repeat(3 - rem);
        }
        std::fs::write(d.path().join("b64"), format!("data: {b64}\n")).unwrap();
        std::fs::write(d.path().join("raw"), format!("x={key}&y=1")).unwrap();
        std::fs::write(d.path().join("clean"), b"nothing to see").unwrap();
        let r = leak_scan(&[loc("t", d.path(), true)], &patterns).unwrap();
        assert_eq!(r.results[0].stats.hits, 2, "{}", r.render("matches"));
        assert!(!r.render("matches").contains(key));

        // Patterns are literal: regex metacharacters in base64 (`+`, `/`)
        // and others never act as operators.
        let lit = parse_patterns(b"AAAA+BBB/C.D*").unwrap();
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("regex-meaning"), b"AAAAAAABBB/CxD").unwrap();
        std::fs::write(d.path().join("other"), b"AAAABBB/C.D").unwrap();
        let r = leak_scan(&[loc("t", d.path(), true)], &lit).unwrap();
        assert_eq!(r.results[0].stats.hits, 0);
        std::fs::write(d.path().join("literal"), b"..AAAA+BBB/C.D*..").unwrap();
        let r = leak_scan(&[loc("t", d.path(), true)], &lit).unwrap();
        assert_eq!(r.results[0].stats.hits, 1);
    }

    #[test]
    fn leak_scan_reads_secret_store() {
        // The unit form of the container test: a podman-style file secret
        // store holding a dummy secret, base64-encoded, is found through the
        // base64 pattern. The runner repeats this in a real vm-scan container
        // with `podman secret create` (design 18.2).
        let d = tempfile::tempdir().unwrap();
        let store = d.path().join("secrets/filedriver");
        std::fs::create_dir_all(&store).unwrap();
        std::fs::write(
            store.join("secretsdata.json"),
            br#"{"0123":"ZHVtbXktbGVhay1wYXR0ZXJu"}"#,
        )
        .unwrap();
        std::fs::write(d.path().join("other"), b"nothing here").unwrap();
        // The pattern straddles a read-chunk boundary in a large file too.
        let mut big = vec![b'.'; 256 * 1024 - 5];
        big.extend_from_slice(b"dummy-leak-pattern");
        std::fs::write(d.path().join("big"), &big).unwrap();
        let patterns = parse_patterns(b"dummy-leak-pattern\nZHVtbXktbGVhay1wYXR0ZXJu\n").unwrap();
        let r = leak_scan(&[loc("storage", d.path(), true)], &patterns).unwrap();
        assert_eq!(r.results[0].stats.hits, 2);
        assert!(r.render("matches").contains("matches=2"));
        assert!(!r.render("matches").contains("dummy"));
    }

    #[test]
    fn vm_layout_and_exclusions() {
        let d = tempfile::tempdir().unwrap();
        let base = d.path();
        for p in [
            "host/var/log/journal/x",
            "host/run/log/journal",
            "host/var/lib/containers/storage/volumes/prx-corpus-enc/_data",
            "host/var/lib/containers/storage/overlay",
            "host/var/lib/systemd/coredump",
            "host/var/tmp",
            "host/tmp",
            "host/home/bench/.local/share/containers/storage/volumes/prx-corpus-enc/_data",
            "vols/prx-corpus-meta",
        ] {
            std::fs::create_dir_all(base.join(p)).unwrap();
        }
        std::fs::write(base.join("host/var/log/journal/x/system.journal"), b"j").unwrap();
        std::fs::write(base.join("host/var/lib/containers/storage/overlay/f"), b"o").unwrap();
        std::fs::write(
            base.join("host/var/lib/containers/storage/volumes/prx-corpus-enc/_data/s"),
            b"enc",
        )
        .unwrap();
        std::fs::write(
            base.join("host/home/bench/.local/share/containers/storage/db.sql"),
            b"db",
        )
        .unwrap();
        let locs = vm_locations(base, true).unwrap();
        let hashes = BTreeSet::from([sha(b"enc")]);
        let r = sweep(&locs, &hashes);
        assert!(r.ok(), "{}", r.render("hits"));
        assert_eq!(r.results.iter().map(|x| x.stats.files).sum::<u64>(), 3);
        std::fs::create_dir_all(base.join("vols/prx-corpus-enc")).unwrap();
        assert!(vm_locations(base, true).is_err());
        // No /vols at all (no prx-* volume in the rootful store): the fixed locations only, and the scan
        // still runs and passes.
        std::fs::remove_dir_all(base.join("vols")).unwrap();
        let locs = vm_locations(base, true).unwrap();
        assert!(locs.iter().all(|l| !l.name.starts_with("vol:")));
        assert_eq!(locs.len(), 7);
        let r = sweep(&locs, &hashes);
        assert!(r.ok(), "{}", r.render("hits"));
    }
}
