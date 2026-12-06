//! Restore target validation: deny list, symbolic links, missing parents,
//! existing targets.
//!
//! Every refusal is asserted as the vault's typed [`RestoreDenied`], so no test
//! here can pass because the operating system refused a write. None of the
//! tests writes outside its temporary directory.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use prx_sd_quarantine::{Quarantine, QuarantineId, RestoreDenied, RestoreOptions, RestoreTo};

const PAYLOAD: &[u8] = b"quarantined payload";

#[allow(clippy::unwrap_used)]
fn setup() -> (tempfile::TempDir, Quarantine, QuarantineId) {
    let tmp = tempfile::tempdir().unwrap();
    let vault = Quarantine::new(tmp.path().join("vault")).unwrap();
    let file = tmp.path().join("sample.bin");
    fs::write(&file, PAYLOAD).unwrap();
    let id = vault.quarantine(&file, "Test.Restore").unwrap();
    (tmp, vault, id)
}

#[allow(clippy::unwrap_used, clippy::panic)]
fn denial(vault: &Quarantine, id: QuarantineId, to: &Path, overwrite: bool) -> RestoreDenied {
    let err = vault
        .restore_with_options(id, RestoreTo::Path(to), RestoreOptions::new().overwrite(overwrite))
        .unwrap_err();
    err.downcast_ref::<RestoreDenied>()
        .cloned()
        .unwrap_or_else(|| panic!("expected a RestoreDenied refusal, got: {err:#}"))
}

#[test]
fn restore_rejects_root_ssh() {
    let (_tmp, vault, id) = setup();
    let target = PathBuf::from("/root/.ssh/authorized_keys");
    let reason = denial(&vault, id, &target, false);
    assert_eq!(reason, RestoreDenied::SystemDirectory { path: target });
}

#[test]
fn restore_rejects_relative_path() {
    let (_tmp, vault, id) = setup();
    let target = PathBuf::from("restored.bin");
    let reason = denial(&vault, id, &target, false);
    assert_eq!(reason, RestoreDenied::RelativePath { path: target.clone() });
    assert!(!target.exists(), "nothing written relative to the current directory");
}

#[test]
fn restore_rejects_root_home() {
    let (_tmp, vault, id) = setup();
    for target in ["/root/.bashrc", "/root/notes.txt", "/var/root/.profile"] {
        let reason = denial(&vault, id, Path::new(target), true);
        assert!(
            matches!(reason, RestoreDenied::SystemDirectory { .. }),
            "{target}: {reason:?}"
        );
    }
}

#[test]
fn restore_rejects_private_etc() {
    // The canonical macOS location of `/etc`; denied on every Unix.
    let (_tmp, vault, id) = setup();
    let reason = denial(&vault, id, Path::new("/private/etc/passwd"), true);
    assert!(
        matches!(reason, RestoreDenied::SystemDirectory { .. }),
        "got {reason:?}"
    );
}

#[test]
fn restore_rejects_symlink_into_system_directory() {
    // `link -> /etc`: the requested path looks harmless by name; the link
    // resolves into `/etc` (`/private/etc` on macOS), which is denied.
    let (tmp, vault, id) = setup();
    let link = tmp.path().join("link");
    symlink("/etc", &link).unwrap();
    let reason = denial(&vault, id, &link.join("passwd"), true);
    match reason {
        RestoreDenied::SystemDirectory { path } => assert!(path.ends_with("passwd"), "{}", path.display()),
        other => panic!("got {other:?}"),
    }
}

#[test]
fn restore_rejects_missing_parent_through_symlink() {
    // The parent does not exist; its nearest existing ancestor is a link into
    // a denied directory. The refusal must come before any directory is made.
    let (tmp, vault, id) = setup();
    let link = tmp.path().join("link");
    symlink("/etc", &link).unwrap();
    let dir_name = format!("prx-sd-test-{}", std::process::id());
    let target = link.join(&dir_name).join("sub").join("file.bin");
    let reason = denial(&vault, id, &target, false);
    assert!(
        matches!(reason, RestoreDenied::SystemDirectory { .. }),
        "got {reason:?}"
    );
    assert!(!Path::new("/etc").join(&dir_name).exists());
}

#[test]
fn restore_rejects_dangling_symlink_ancestor() {
    let (tmp, vault, id) = setup();
    let link = tmp.path().join("dangling");
    symlink(tmp.path().join("does-not-exist"), &link).unwrap();
    let reason = denial(&vault, id, &link.join("x").join("file.bin"), false);
    // Refusals name the physical path of the link (macOS: `/private/var/...`).
    let physical_link = tmp.path().canonicalize().unwrap().join("dangling");
    assert!(
        matches!(&reason, RestoreDenied::Symlink { path, .. } if *path == physical_link),
        "{reason:?}"
    );
}

#[test]
fn restore_allows_name_that_only_shares_a_prefix() {
    // Component comparison, not string prefix: a directory called `etcetera`
    // (here inside the temporary directory) is not `/etc`.
    let (tmp, vault, id) = setup();
    let target = tmp.path().join("etcetera").join("file.bin");
    let written = vault
        .restore_with_options(id, RestoreTo::Path(&target), RestoreOptions::default())
        .unwrap();
    assert_eq!(fs::read(&written.path).unwrap(), PAYLOAD);
}

#[test]
fn restore_creates_missing_parents() {
    let (tmp, vault, id) = setup();
    let target = tmp.path().join("a").join("b").join("c").join("file.bin");
    let written = vault
        .restore_with_options(id, RestoreTo::Path(&target), RestoreOptions::default())
        .unwrap();
    assert_eq!(
        written.path,
        target.parent().unwrap().canonicalize().unwrap().join("file.bin")
    );
    assert_eq!(fs::read(&target).unwrap(), PAYLOAD);
}

#[test]
fn restore_refuses_existing_file_without_overwrite() {
    let (tmp, vault, id) = setup();
    let target = tmp.path().join("existing.bin");
    fs::write(&target, b"keep me").unwrap();
    let reason = denial(&vault, id, &target, false);
    assert!(matches!(reason, RestoreDenied::AlreadyExists { .. }), "got {reason:?}");
    assert_eq!(fs::read(&target).unwrap(), b"keep me");
}

#[test]
fn restore_overwrites_existing_file_when_asked() {
    let (tmp, vault, id) = setup();
    let target = tmp.path().join("existing.bin");
    fs::write(&target, b"old").unwrap();
    vault
        .restore_with_options(id, RestoreTo::Path(&target), RestoreOptions::new().overwrite(true))
        .unwrap();
    assert_eq!(fs::read(&target).unwrap(), PAYLOAD);
    // No temporary file left behind.
    let leftovers: Vec<_> = fs::read_dir(tmp.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".prx-sd-restore-"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn restore_refuses_symlink_target_even_with_overwrite() {
    let (tmp, vault, id) = setup();
    let victim = tmp.path().join("victim.txt");
    fs::write(&victim, b"victim").unwrap();
    let target = tmp.path().join("target.bin");
    symlink(&victim, &target).unwrap();
    for overwrite in [false, true] {
        let reason = denial(&vault, id, &target, overwrite);
        assert!(matches!(reason, RestoreDenied::Symlink { .. }), "got {reason:?}");
    }
    assert_eq!(fs::read(&victim).unwrap(), b"victim");
    assert!(fs::symlink_metadata(&target).unwrap().file_type().is_symlink());
}

#[test]
fn restore_refuses_directory_target() {
    let (tmp, vault, id) = setup();
    let target = tmp.path().join("a-dir");
    fs::create_dir(&target).unwrap();
    let reason = denial(&vault, id, &target, true);
    assert!(
        matches!(reason, RestoreDenied::NotARegularFile { .. }),
        "got {reason:?}"
    );
}

#[test]
fn restore_rejects_root_path_without_file_name() {
    let (_tmp, vault, id) = setup();
    let reason = denial(&vault, id, Path::new("/"), false);
    assert!(matches!(reason, RestoreDenied::NoFileName { .. }), "got {reason:?}");
}
