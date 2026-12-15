//! Store-verified snap images (design 1.1 `package-verified`, Lead decision
//! 2026-12-15). A snap revision from the store is a read-only squashfs that
//! snapd mounted after checking it against the store's signed assertions;
//! the filesystem table verifies the mount and its loop image, and the
//! service then trusts the image's code files for as long as it stays
//! mounted. Nothing is stored: the image's files are trusted again at every
//! start, and their entries go with the image's filesystem number when it is
//! unmounted.

use std::fs::File;
use std::path::Path;

use prx_sd_trust::objsets::ObjectSets;

/// Largest executable whose linked libraries are read (an executable that
/// links an interpreter runtime is an interpreter, design 1.1).
const NEEDED_MAX: u64 = 32 << 20;

/// What one walk of an image found.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Walked {
    /// Regular files seen.
    pub files: u64,
    /// Code files handed on.
    pub code: u64,
}

/// Calls `each` for every code file of the image mounted at `mount` (ELF,
/// `#!`, executable bits or a code file name, as the baseline picks them)
/// with its descriptor, its path and its identity bits. Only files on the
/// image's own device `dev` (major, minor) count: nothing mounted over or
/// inside the image is walked, and no link is followed.
pub fn code_files(mount: &Path, dev: (u32, u32), sets: &ObjectSets, mut each: impl FnMut(&File, &Path, u16)) -> Walked {
    use std::os::unix::fs::MetadataExt as _;

    let mut out = Walked::default();
    let walker = walkdir::WalkDir::new(mount).follow_links(false).same_file_system(true);
    for entry in walker.into_iter().filter_map(Result::ok) {
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok((file, meta)) = prx_sd_trust::fsutil::open_regular(entry.path()) else {
            continue;
        };
        if prx_sd_realtime::taint::dev_major_minor(meta.dev()) != dev {
            continue;
        }
        out.files += 1;
        if let Some(bits) = code_bits(&file, &meta, entry.path(), sets) {
            out.code += 1;
            each(&file, entry.path(), bits);
        }
    }
    out
}

/// The open regular file at `path` (no link followed) and its identity
/// bits, when it is a code file by the same test as [`code_files`].
pub fn code_file(path: &Path, sets: &ObjectSets) -> Option<(File, u16)> {
    let (file, meta) = prx_sd_trust::fsutil::open_regular(path).ok()?;
    let bits = code_bits(&file, &meta, path, sets)?;
    Some((file, bits))
}

fn code_bits(file: &File, meta: &std::fs::Metadata, path: &Path, sets: &ObjectSets) -> Option<u16> {
    use std::io::Read as _;
    use std::os::unix::fs::PermissionsExt as _;

    let mut head = [0u8; 4];
    let n = (&*file).read(&mut head).unwrap_or(0);
    let head = head.get(..n).unwrap_or_default();
    if !prx_sd_trust::baseline::code_candidate(path, meta, head) {
        return None;
    }
    let elf_program = head.starts_with(b"\x7fELF")
        && meta.permissions().mode() & 0o111 != 0
        && !path.file_name().is_some_and(|n| n.to_string_lossy().contains(".so"));
    let needed = if elf_program {
        prx_sd_trust::pkgdb::elf_needed(file, NEEDED_MAX)
    } else {
        Vec::new()
    };
    Some(sets.identity_bits(path, &needed))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use prx_sd_trust::pattern::Homes;
    use prx_sd_trust::provenance::bits;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    fn write(path: &Path, body: &[u8], mode: u32) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn code_files_of_an_image_with_their_identity_bits() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        write(&root.join("usr/bin/python3.12"), b"\x7fELF-not-really", 0o755);
        write(&root.join("usr/bin/bash"), b"\x7fELF-not-really", 0o755);
        write(
            &root.join("command-chain/desktop-launch"),
            b"#!/bin/sh\nexec \"$@\"\n",
            0o755,
        );
        write(&root.join("usr/lib/libxul.so"), b"\x7fELF-not-really", 0o644);
        write(&root.join("usr/lib/python3.12/os.py"), b"import sys\n", 0o644);
        write(&root.join("usr/share/icons/a.png"), b"\x89PNG", 0o644);
        std::os::unix::fs::symlink("/etc/passwd", root.join("usr/bin/link")).unwrap();
        let sets = ObjectSets::compiled(&Homes { homes: Vec::new() });
        let dev = prx_sd_realtime::taint::dev_major_minor(std::fs::metadata(root).unwrap().dev());
        let mut seen = std::collections::BTreeMap::new();
        let walked = code_files(root, dev, &sets, |_, path, b| {
            seen.insert(path.strip_prefix(root).unwrap().to_string_lossy().into_owned(), b);
        });
        assert_eq!(walked, Walked { files: 6, code: 5 });
        assert!(!seen.contains_key("usr/share/icons/a.png"));
        assert!(!seen.contains_key("usr/bin/link"));
        let bits_of = |p: &str| seen.get(p).copied().unwrap();
        assert_ne!(bits_of("usr/bin/python3.12") & bits::INTERP, 0);
        assert_ne!(bits_of("usr/bin/bash") & bits::SHELL, 0);
        assert_eq!(bits_of("usr/lib/libxul.so"), 0);
        assert!(seen.contains_key("command-chain/desktop-launch"));
        assert!(seen.contains_key("usr/lib/python3.12/os.py"));
    }

    #[test]
    fn files_of_another_device_are_left_out() {
        let dir = tempfile::tempdir().unwrap();
        write(&dir.path().join("bin/tool"), b"#!/bin/sh\n", 0o755);
        let sets = ObjectSets::compiled(&Homes { homes: Vec::new() });
        let walked = code_files(dir.path(), (u32::MAX, u32::MAX), &sets, |_, _, _| panic!("walked"));
        assert_eq!(walked, Walked::default());
    }
}
