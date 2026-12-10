//! The sealed manifest's copy to the host (design 4.3 `bench/corpus/manifests/<snapshot-id>.jsonl`, 7, 11.6,
//! 17.2).
//!
//! A manifest holds hashes, labels and terms flags only, never sample bytes. `check-host.sh` intersects the
//! host's files with the object and delivered hashes of these copies, so they must be the real ones.
//!
//! - `prx-bench-tool export --manifest <snapshot>` runs in the VM with `prx-corpus-meta` read-only and no other
//!   volume. It reads `snapshots/<snapshot>/manifest.jsonl` and `SEALED` without following links (regular files
//!   with one link, under the cap), checks the seal, and requires the manifest to be byte-identical to the
//!   canonical writer's output for its own records. Anything else is refused. It writes the manifest bytes,
//!   unchanged, to stdout.
//! - `prx-bench-tool host-import --kind manifest --snapshot <s> --sha256 <hex> --dest <dir>` runs on the host.
//!   The snapshot name and the expected SHA-256 (from `bench/corpus/snapshots.jsonl`, recorded at the seal) are
//!   validated host arguments; nothing in the input names a path. It reads stdin up to the cap, checks the
//!   SHA-256, applies the same canonical-manifest check, and writes `<dest>/<snapshot>.jsonl` with
//!   `O_CREAT|O_EXCL|O_NOFOLLOW`. An existing copy passes only when it is byte-identical.

use std::fs::File;
use std::io::{Read, Write};
use std::path::{Component, Path};

use detection_bench_schema::canonical::sha256_hex;
use detection_bench_schema::manifest::{parse_canonical_manifest, seal};
use rustix::fs::{AtFlags, Mode, OFlags};

use crate::export::{ExportError, io_err, open_dir_nofollow, read_regular};

/// Cap on one manifest copy. A 5 500-object snapshot is a few MiB.
pub const MAX_MANIFEST: u64 = 64 * 1024 * 1024;

/// True for a snapshot ID of design 7: `corpus-<yyyymmdd>[-n]` or `clean-<yyyymmdd>[-n]`, `n` of 1 to 3 digits.
pub fn snapshot_name_ok(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("corpus-").or_else(|| s.strip_prefix("clean-")) else {
        return false;
    };
    let (date, n) = rest.split_once('-').map_or((rest, None), |(d, n)| (d, Some(n)));
    let digits = |x: &str| x.bytes().all(|b| b.is_ascii_digit());
    date.len() == 8 && digits(date) && n.is_none_or(|n| (1..=3).contains(&n.len()) && digits(n))
}

fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The VM side: the checked manifest bytes of a sealed snapshot under `meta`.
pub fn export_manifest(meta: &Path, snapshot: &str) -> Result<Vec<u8>, ExportError> {
    if !snapshot_name_ok(snapshot) {
        return Err(ExportError::Mismatch("snapshot_name"));
    }
    let root = rustix::fs::open(
        meta,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io_err)?;
    let snapshots = open_dir_nofollow(&root, "snapshots")?;
    let dir = open_dir_nofollow(&snapshots, snapshot)?;
    let manifest = read_regular(&dir, "manifest.jsonl", MAX_MANIFEST)?;
    let sealed = read_regular(&dir, "SEALED", 128)?;
    if sealed != seal(&manifest).as_bytes() {
        return Err(ExportError::Mismatch("seal"));
    }
    parse_canonical_manifest(&manifest).map_err(|_| ExportError::Schema("manifest.jsonl"))?;
    Ok(manifest)
}

/// The outcome of a host import of a manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManifestImport {
    pub records: usize,
    /// An identical copy was already in place; nothing was written.
    pub existing: bool,
}

/// The host side: validates the manifest on `reader` against the expected SHA-256 and writes
/// `<dest>/<snapshot>.jsonl`.
pub fn host_import_manifest<R: Read>(
    reader: R,
    dest: &Path,
    snapshot: &str,
    sha256: &str,
) -> Result<ManifestImport, ExportError> {
    if !snapshot_name_ok(snapshot) {
        return Err(ExportError::Target("snapshot"));
    }
    if !is_lower_hex64(sha256) {
        return Err(ExportError::Target("sha256"));
    }
    if !dest.is_absolute() || dest.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(ExportError::Target("dest"));
    }
    let mut buf = Vec::new();
    reader.take(MAX_MANIFEST + 1).read_to_end(&mut buf).map_err(io_err)?;
    if buf.len() as u64 > MAX_MANIFEST {
        return Err(ExportError::Size);
    }
    if sha256_hex(&buf) != sha256 {
        return Err(ExportError::Mismatch("manifest_sha256"));
    }
    let records = parse_canonical_manifest(&buf)
        .map_err(|_| ExportError::Schema("manifest.jsonl"))?
        .len();
    let dir = rustix::fs::open(
        dest,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io_err)?;
    let name = format!("{snapshot}.jsonl");
    match rustix::fs::openat(
        &dir,
        name.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o644),
    ) {
        Ok(fd) => {
            let mut f = File::from(fd);
            if let Err(e) = f.write_all(&buf).and_then(|()| f.sync_all()) {
                drop(f);
                let _ = rustix::fs::unlinkat(&dir, name.as_str(), AtFlags::empty());
                return Err(io_err(e));
            }
            Ok(ManifestImport {
                records,
                existing: false,
            })
        }
        Err(rustix::io::Errno::EXIST) => {
            // read_regular refuses a link, a hard link and anything but a regular file.
            if read_regular(&dir, &name, MAX_MANIFEST)? == buf {
                Ok(ManifestImport {
                    records,
                    existing: true,
                })
            } else {
                Err(ExportError::Target("manifest_exists_differs"))
            }
        }
        Err(e) => Err(io_err(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{manifest_record, sealed_snapshot};
    use detection_bench_schema::manifest::write_manifest;

    fn hexes() -> Vec<String> {
        vec!["a".repeat(64), "b".repeat(64)]
    }

    #[test]
    fn snapshot_names_follow_design_7() {
        for ok in ["corpus-20261208", "corpus-20261208-1", "clean-20261208-123"] {
            assert!(snapshot_name_ok(ok), "{ok}");
        }
        for bad in [
            "",
            "corpus-2026120",
            "corpus-20261208-",
            "corpus-20261208-1234",
            "corpus-20261208/../x",
            "../corpus-20261208",
            "synth-20261208",
            "corpus-2026120a",
        ] {
            assert!(!snapshot_name_ok(bad), "{bad}");
        }
    }

    #[test]
    fn export_manifest_returns_the_sealed_canonical_bytes() {
        let meta = tempfile::tempdir().unwrap();
        let bytes = sealed_snapshot(meta.path(), "corpus-20261208", &hexes());
        assert_eq!(export_manifest(meta.path(), "corpus-20261208").unwrap(), bytes);
        assert!(matches!(
            export_manifest(meta.path(), "corpus-20261209"),
            Err(ExportError::Io(_))
        ));
        assert_eq!(
            export_manifest(meta.path(), "../x"),
            Err(ExportError::Mismatch("snapshot_name"))
        );
    }

    #[test]
    fn export_manifest_refuses_anything_that_is_not_the_sealed_manifest() {
        let meta = tempfile::tempdir().unwrap();
        let dir = meta.path().join("snapshots/corpus-20261208");
        let bytes = sealed_snapshot(meta.path(), "corpus-20261208", &hexes());

        // A manifest that no longer matches SEALED.
        let mut changed = bytes.clone();
        changed.extend_from_slice(b"\n");
        std::fs::write(dir.join("manifest.jsonl"), &changed).unwrap();
        assert_eq!(
            export_manifest(meta.path(), "corpus-20261208"),
            Err(ExportError::Mismatch("seal"))
        );

        // Sealed, but not manifest schema: arbitrary bytes, and a results-like JSON line.
        for other in [
            &b"\x7fELF\x02\x01\x01 not a manifest\n"[..],
            b"{\"schema\":\"prx-bench/1\"}\n",
        ] {
            std::fs::write(dir.join("manifest.jsonl"), other).unwrap();
            std::fs::write(dir.join("SEALED"), seal(other)).unwrap();
            assert_eq!(
                export_manifest(meta.path(), "corpus-20261208"),
                Err(ExportError::Schema("manifest.jsonl"))
            );
        }

        // Sealed manifest records, but not in canonical form (an extra space).
        let text = String::from_utf8(bytes.clone()).unwrap().replacen("\":", "\": ", 1);
        std::fs::write(dir.join("manifest.jsonl"), &text).unwrap();
        std::fs::write(dir.join("SEALED"), seal(text.as_bytes())).unwrap();
        assert_eq!(
            export_manifest(meta.path(), "corpus-20261208"),
            Err(ExportError::Schema("manifest.jsonl"))
        );

        // A symbolic link and a hard link in place of the manifest.
        let outside = meta.path().join("outside.jsonl");
        std::fs::write(&outside, &bytes).unwrap();
        std::fs::write(dir.join("SEALED"), seal(&bytes)).unwrap();
        std::fs::remove_file(dir.join("manifest.jsonl")).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("manifest.jsonl")).unwrap();
        assert_eq!(
            export_manifest(meta.path(), "corpus-20261208"),
            Err(ExportError::Symlink)
        );
        std::fs::remove_file(dir.join("manifest.jsonl")).unwrap();
        std::fs::hard_link(&outside, dir.join("manifest.jsonl")).unwrap();
        assert_eq!(
            export_manifest(meta.path(), "corpus-20261208"),
            Err(ExportError::Hardlink)
        );

        // A snapshot directory that is a link.
        let real = meta.path().join("real");
        std::fs::rename(&dir, &real).unwrap();
        std::os::unix::fs::symlink(&real, &dir).unwrap();
        assert!(export_manifest(meta.path(), "corpus-20261208").is_err());
    }

    #[test]
    fn host_import_manifest_checks_hash_and_schema_and_writes_once() {
        let meta = tempfile::tempdir().unwrap();
        let bytes = sealed_snapshot(meta.path(), "corpus-20261208", &hexes());
        let sha = sha256_hex(&bytes);
        let dest = tempfile::tempdir().unwrap();
        let d = dest.path();

        let r = host_import_manifest(&bytes[..], d, "corpus-20261208", &sha).unwrap();
        assert_eq!(
            r,
            ManifestImport {
                records: 2,
                existing: false
            }
        );
        let copy = std::fs::read(d.join("corpus-20261208.jsonl")).unwrap();
        assert_eq!(copy, bytes);
        // The copy carries the hashes check-host.sh greps for, in the compact canonical form.
        let text = String::from_utf8(copy).unwrap();
        assert!(text.contains(&format!("\"delivered_sha256\":\"{}\"", "a".repeat(64))));

        // Again with the same bytes: passes without writing.
        let r = host_import_manifest(&bytes[..], d, "corpus-20261208", &sha).unwrap();
        assert!(r.existing);

        // Different bytes for an existing copy are refused, even with a matching hash argument.
        let mut other_recs = vec![manifest_record(&"c".repeat(64))];
        let other = write_manifest(&mut other_recs).unwrap();
        assert_eq!(
            host_import_manifest(&other[..], d, "corpus-20261208", &sha256_hex(&other)),
            Err(ExportError::Target("manifest_exists_differs"))
        );

        // The hash must be the recorded one.
        assert_eq!(
            host_import_manifest(&bytes[..], d, "corpus-20261209", &"0".repeat(64)),
            Err(ExportError::Mismatch("manifest_sha256"))
        );
        assert!(!d.join("corpus-20261209.jsonl").exists());

        // Not manifest schema, with a matching hash.
        let junk = b"{\"schema\":\"prx-bench/1\"}\n";
        assert_eq!(
            host_import_manifest(&junk[..], d, "corpus-20261209", &sha256_hex(junk)),
            Err(ExportError::Schema("manifest.jsonl"))
        );
        assert_eq!(
            host_import_manifest(&b""[..], d, "corpus-20261209", &sha256_hex(b"")),
            Err(ExportError::Schema("manifest.jsonl"))
        );
        assert!(!d.join("corpus-20261209.jsonl").exists());

        // Host arguments are validated before anything is read.
        assert_eq!(
            host_import_manifest(&bytes[..], d, "../corpus-20261208", &sha),
            Err(ExportError::Target("snapshot"))
        );
        assert_eq!(
            host_import_manifest(&bytes[..], d, "corpus-20261209", &sha.to_uppercase()),
            Err(ExportError::Target("sha256"))
        );
        assert_eq!(
            host_import_manifest(&bytes[..], Path::new("relative"), "corpus-20261209", &sha),
            Err(ExportError::Target("dest"))
        );
        assert_eq!(
            host_import_manifest(&bytes[..], &d.join("x/../y"), "corpus-20261209", &sha),
            Err(ExportError::Target("dest"))
        );
    }

    #[test]
    fn host_import_manifest_does_not_follow_links() {
        let meta = tempfile::tempdir().unwrap();
        let bytes = sealed_snapshot(meta.path(), "corpus-20261208", &hexes());
        let sha = sha256_hex(&bytes);
        let dest = tempfile::tempdir().unwrap();
        let outside = dest.path().join("outside");
        std::fs::write(&outside, b"keep").unwrap();
        let d = dest.path().join("manifests");
        std::fs::create_dir(&d).unwrap();
        // A planted link (dangling or not) at the target name is never written through.
        std::os::unix::fs::symlink(&outside, d.join("corpus-20261208.jsonl")).unwrap();
        assert_eq!(
            host_import_manifest(&bytes[..], &d, "corpus-20261208", &sha),
            Err(ExportError::Symlink)
        );
        assert_eq!(std::fs::read(&outside).unwrap(), b"keep");
        // The destination directory itself may not be a link.
        let linked = dest.path().join("linked");
        std::os::unix::fs::symlink(&d, &linked).unwrap();
        assert!(host_import_manifest(&bytes[..], &linked, "corpus-20261209", &sha).is_err());
    }

    #[test]
    fn host_import_manifest_enforces_the_cap() {
        let dest = tempfile::tempdir().unwrap();
        let big = vec![b'\n'; usize::try_from(MAX_MANIFEST).unwrap() + 1];
        assert_eq!(
            host_import_manifest(&big[..], dest.path(), "corpus-20261208", &"0".repeat(64)),
            Err(ExportError::Size)
        );
    }
}
