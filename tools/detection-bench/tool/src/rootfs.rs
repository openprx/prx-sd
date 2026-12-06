//! `prx-bench-tool snapshot-rootfs` (design 3.4 `clean-snapshot`, 8.1).
//!
//! Runs inside a built fat distro image with `--network=none` and only
//! `prx-corpus-clean` mounted read-write at `/clean`. It writes a tar of the
//! image's own file system to `/clean/objects/<aa>/<sha256>` and a record
//! `/clean/rootfs/<sha256>.json` (schema `prx-bench-rootfs/1`, in the
//! schema crate) with the image reference given on the command line, the
//! counts and the paths that could not be read, for the clean manifest. Excluded: `/proc`, `/sys`, `/dev`,
//! `/run`, `/tmp`, `/clean` and the tool's own binary. Only regular files,
//! directories and symbolic links are archived; special files are counted
//! and skipped. The tar is deterministic: sorted names, mtime 0.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use detection_bench_schema::canonical::{hex_lower, write_document};
use detection_bench_schema::forms::{Id, Lineage, Timestamp};
use detection_bench_schema::rootfs::{MAX_UNREADABLE_PATHS, RootfsRecord, SCHEMA, valid_fat_image_ref};
use rustix::fs::{AtFlags, Mode, OFlags};
use sha2::{Digest, Sha256};

/// Directories never archived.
pub const EXCLUDED: [&str; 6] = ["proc", "sys", "dev", "run", "tmp", "clean"];

/// Counts printed at the end.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RootfsCounts {
    pub files: u64,
    pub dirs: u64,
    pub links: u64,
    pub skipped_specials: u64,
    pub unreadable: u64,
    pub bytes: u64,
    /// Absolute paths (inside the image) of the unreadable entries that
    /// have a name; a directory entry that failed to list has none.
    pub unreadable_paths: Vec<Vec<u8>>,
}

impl RootfsCounts {
    fn unreadable_at(&mut self, rel: &Path) {
        self.unreadable += 1;
        let mut p = b"/".to_vec();
        p.extend_from_slice(rel.as_os_str().as_bytes());
        self.unreadable_paths.push(p);
    }
}

/// Validates `--image-ref`: `fat-<name>@sha256:<64 hex>`.
pub fn valid_image_ref(s: &str) -> bool {
    valid_fat_image_ref(s)
}

struct HashWriter<W> {
    inner: W,
    hasher: Sha256,
    n: u64,
}

impl<W: Write> Write for HashWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(buf.get(..n).unwrap_or_default());
        self.n += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn header(meta: &std::fs::Metadata, kind: tar::EntryType, size: u64) -> tar::Header {
    let mut h = tar::Header::new_gnu();
    h.set_entry_type(kind);
    h.set_size(size);
    h.set_mode(meta.mode() & 0o7777);
    h.set_uid(u64::from(meta.uid()));
    h.set_gid(u64::from(meta.gid()));
    h.set_mtime(0);
    h
}

/// Archives `root` (normally `/`) to `out`, skipping `skip` paths.
pub fn archive<W: Write>(root: &Path, skip: &[PathBuf], out: W) -> io::Result<(RootfsCounts, String, u64)> {
    let mut counts = RootfsCounts::default();
    let mut b = tar::Builder::new(HashWriter {
        inner: out,
        hasher: Sha256::new(),
        n: 0,
    });
    b.follow_symlinks(false);
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let dir = root.join(&rel);
        let Ok(rd) = std::fs::read_dir(&dir) else {
            counts.unreadable_at(&rel);
            continue;
        };
        let mut names = Vec::new();
        for e in rd {
            match e {
                Ok(e) => names.push(e.file_name()),
                Err(_) => counts.unreadable += 1,
            }
        }
        names.sort();
        let mut subdirs = Vec::new();
        for name in names {
            let r = rel.join(&name);
            if rel.as_os_str().is_empty() && EXCLUDED.iter().any(|x| name == *x) {
                continue;
            }
            let full = root.join(&r);
            if skip.iter().any(|s| s == &full) {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&full) else {
                counts.unreadable_at(&r);
                continue;
            };
            let ft = meta.file_type();
            if ft.is_dir() {
                let mut h = header(&meta, tar::EntryType::Directory, 0);
                b.append_data(&mut h, &r, io::empty())?;
                counts.dirs += 1;
                subdirs.push(r);
            } else if ft.is_symlink() {
                let target = std::fs::read_link(&full)?;
                let mut h = header(&meta, tar::EntryType::Symlink, 0);
                b.append_link(&mut h, &r, &target)?;
                counts.links += 1;
            } else if ft.is_file() {
                let fd = rustix::fs::open(
                    &full,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                );
                let Ok(fd) = fd else {
                    counts.unreadable_at(&r);
                    continue;
                };
                let f = File::from(fd);
                let size = meta.len();
                let mut h = header(&meta, tar::EntryType::Regular, size);
                // A file that changes size underneath would corrupt the tar.
                b.append_data(&mut h, &r, f.take(size))?;
                counts.files += 1;
                counts.bytes += size;
            } else {
                counts.skipped_specials += 1;
            }
        }
        // Depth-first in sorted order.
        stack.extend(subdirs.into_iter().rev());
    }
    let w = b.into_inner()?;
    let mut inner = w.inner;
    inner.flush()?;
    Ok((counts, hex_lower(&w.hasher.finalize()), w.n))
}

/// The record of one snapshot: every unreadable path that fits the
/// `lineage` form, sorted, at most [`MAX_UNREADABLE_PATHS`]; the rest are
/// only counted.
pub fn record(image_ref: &str, sha: &str, size: u64, counts: &RootfsCounts, now: i64) -> io::Result<RootfsRecord> {
    let bad = |_| io::Error::new(io::ErrorKind::InvalidData, "rootfs record");
    let mut paths: Vec<Lineage> = counts
        .unreadable_paths
        .iter()
        .filter_map(|p| Lineage::encode(p).ok())
        .collect();
    paths.sort();
    paths.dedup();
    paths.truncate(MAX_UNREADABLE_PATHS);
    Ok(RootfsRecord {
        schema: SCHEMA.to_owned(),
        image_ref: Lineage::new(image_ref).map_err(bad)?,
        sha256: Id::new(sha).map_err(bad)?,
        size,
        created_at: Timestamp::from_unix(now),
        files: counts.files,
        dirs: counts.dirs,
        links: counts.links,
        skipped_specials: counts.skipped_specials,
        unreadable: counts.unreadable,
        unreadable_paths: paths,
    })
}

/// Runs the snapshot: `/` to `clean`.
pub fn snapshot(root: &Path, clean: &Path, image_ref: &str, own_binary: &Path) -> io::Result<(RootfsCounts, String)> {
    if !valid_image_ref(image_ref) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "image_ref"));
    }
    let dir = rustix::fs::open(
        clean,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let part = format!(".rootfs-part-{}", std::process::id());
    let fd = rustix::fs::openat(
        &dir,
        part.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o644),
    )?;
    let skip = vec![own_binary.to_path_buf(), clean.to_path_buf()];
    let result = archive(root, &skip, io::BufWriter::new(File::from(fd)));
    let (counts, sha, size) = match result {
        Ok(r) => r,
        Err(e) => {
            let _ = rustix::fs::unlinkat(&dir, part.as_str(), AtFlags::empty());
            return Err(e);
        }
    };
    for sub in ["objects", "rootfs"] {
        match rustix::fs::mkdirat(&dir, sub, Mode::from_raw_mode(0o755)) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
            Err(e) => return Err(e.into()),
        }
    }
    let prefix = sha.get(..2).unwrap_or("00");
    let objects = rustix::fs::openat(
        &dir,
        "objects",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    match rustix::fs::mkdirat(&objects, prefix, Mode::from_raw_mode(0o755)) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(e) => return Err(e.into()),
    }
    let target = format!("objects/{prefix}/{sha}");
    rustix::fs::renameat(&dir, part.as_str(), &dir, target.as_str())?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    let mut rec = record(image_ref, &sha, size, &counts, now)?;
    let json = write_document(&mut rec).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "rootfs record"))?;
    let name = format!("rootfs/{sha}.json");
    let fd = rustix::fs::openat(
        &dir,
        name.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o644),
    )?;
    File::from(fd).write_all(&json)?;
    Ok((counts, sha))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_rootfs_excludes_and_is_deterministic() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("root");
        for p in ["etc", "usr/bin", "proc/1", "tmp", "clean", "usr/local/bin"] {
            std::fs::create_dir_all(root.join(p)).unwrap();
        }
        std::fs::write(root.join("etc/os-release"), b"ID=debian\n").unwrap();
        std::fs::write(root.join("usr/bin/tool"), b"\x7fELF").unwrap();
        std::fs::write(root.join("proc/1/status"), b"x").unwrap();
        std::fs::write(root.join("tmp/t"), b"x").unwrap();
        std::fs::write(root.join("usr/local/bin/prx-bench-tool"), b"self").unwrap();
        std::os::unix::fs::symlink("/etc/os-release", root.join("usr/os-release")).unwrap();
        assert!(
            std::process::Command::new("mkfifo")
                .arg(root.join("etc/fifo"))
                .status()
                .unwrap()
                .success()
        );
        let own = root.join("usr/local/bin/prx-bench-tool");
        let r = || {
            let mut out = Vec::new();
            let (c, sha, n) = archive(&root, std::slice::from_ref(&own), &mut out).unwrap();
            (c, sha, n, out)
        };
        let (c, sha, n, bytes) = r();
        assert_eq!((c.files, c.links, c.skipped_specials), (2, 1, 1));
        assert_eq!(n, bytes.len() as u64);
        assert_eq!(sha, hex_lower(&Sha256::digest(&bytes)));
        assert_eq!(r().1, sha, "deterministic");
        let mut names = Vec::new();
        for e in tar::Archive::new(&bytes[..]).entries().unwrap() {
            names.push(e.unwrap().path().unwrap().to_string_lossy().into_owned());
        }
        assert!(
            names
                .iter()
                .all(|n| !n.starts_with("proc") && !n.starts_with("tmp") && !n.starts_with("clean"))
        );
        assert!(!names.iter().any(|n| n.ends_with("prx-bench-tool")));
        assert!(names.contains(&"etc/os-release".to_owned()));

        let clean = d.path().join("cleanvol");
        std::fs::create_dir(&clean).unwrap();
        let (_, sha2) = snapshot(&root, &clean, &format!("fat-debian@sha256:{}", "a".repeat(64)), &own).unwrap();
        assert_eq!(sha2, sha);
        assert!(clean.join(format!("objects/{}/{sha}", &sha[..2])).is_file());
        assert!(clean.join(format!("rootfs/{sha}.json")).is_file());
        assert!(snapshot(&root, &clean, "debian:latest", &own).is_err());
        let rec: RootfsRecord = detection_bench_schema::canonical::parse_document(
            &std::fs::read(clean.join(format!("rootfs/{sha}.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!((rec.sha256.as_str(), rec.files, rec.unreadable), (sha.as_str(), 2, 0));
    }

    #[test]
    fn snapshot_rootfs_records_unreadable_paths() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("root");
        std::fs::create_dir_all(root.join("etc")).unwrap();
        std::fs::create_dir_all(root.join("root/.ssh")).unwrap();
        std::fs::write(root.join("etc/shadow"), b"x").unwrap();
        std::fs::write(root.join("etc/os-release"), b"ID=debian\n").unwrap();
        std::fs::set_permissions(root.join("etc/shadow"), std::fs::Permissions::from_mode(0o000)).unwrap();
        std::fs::set_permissions(root.join("root/.ssh"), std::fs::Permissions::from_mode(0o000)).unwrap();
        let clean = d.path().join("cleanvol");
        std::fs::create_dir(&clean).unwrap();
        let own = root.join("none");
        let result = snapshot(&root, &clean, &format!("fat-debian@sha256:{}", "a".repeat(64)), &own);
        std::fs::set_permissions(root.join("root/.ssh"), std::fs::Permissions::from_mode(0o700)).unwrap();
        let (c, sha) = result.unwrap();
        if rustix::process::geteuid().is_root() {
            // Root reads everything; the permission case cannot be shown here.
            assert_eq!(c.unreadable, 0);
            return;
        }
        assert_eq!(c.unreadable, 2);
        let rec: RootfsRecord = detection_bench_schema::canonical::parse_document(
            &std::fs::read(clean.join(format!("rootfs/{sha}.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!(rec.unreadable, 2);
        let paths: Vec<Vec<u8>> = rec.unreadable_paths.iter().map(Lineage::decode).collect();
        assert_eq!(paths, vec![b"/etc/shadow".to_vec(), b"/root/.ssh".to_vec()]);
    }

    #[test]
    fn rootfs_record_caps_listed_paths_and_keeps_the_count() {
        let mut c = RootfsCounts::default();
        for i in 0..(MAX_UNREADABLE_PATHS + 10) {
            c.unreadable_at(Path::new(&format!("var/lib/p{i:05}")));
        }
        // Too long for the lineage form: counted, not listed.
        c.unreadable_at(Path::new(&"x".repeat(2000)));
        let mut r = record(
            &format!("fat-debian@sha256:{}", "a".repeat(64)),
            &"b".repeat(64),
            1,
            &c,
            0,
        )
        .unwrap();
        assert_eq!(r.unreadable, MAX_UNREADABLE_PATHS as u64 + 11);
        assert_eq!(r.unreadable_paths.len(), MAX_UNREADABLE_PATHS);
        assert!(write_document(&mut r).is_ok());
    }
}
