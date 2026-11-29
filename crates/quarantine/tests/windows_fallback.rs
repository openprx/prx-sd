//! The path-based vault on Windows (P002 batch 1e design 2.8, 14.5 item 2).
//!
//! Run by the `windows-check` CI job with
//! `cargo test -p prx-sd-quarantine --test windows_fallback`. Every file is
//! inert test data created by the test.
#![cfg(windows)]

use std::fs;
use std::io::Write as _;
use std::path::PathBuf;

use prx_sd_quarantine::{Quarantine, QuarantineDenied, RestoreDenied};

fn setup() -> (tempfile::TempDir, PathBuf, Quarantine) {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().to_path_buf();
    let vault = Quarantine::new(base.join("vault")).unwrap();
    (tmp, base, vault)
}

fn denial(err: &anyhow::Error) -> QuarantineDenied {
    err.downcast_ref::<QuarantineDenied>()
        .cloned()
        .unwrap_or_else(|| panic!("expected a QuarantineDenied refusal, got: {err:#}"))
}

#[test]
fn windows_add_moves_file_into_vault_and_removes_original() {
    let (_tmp, base, vault) = setup();
    let file = base.join("x.bin");
    fs::write(&file, b"inert payload").unwrap();
    let id = vault.quarantine(&file, "Test.Windows").unwrap();
    assert!(!file.exists());
    let entries = vault.list().unwrap();
    let (_, meta) = entries.iter().find(|(e, _)| *e == id).unwrap();
    assert_eq!(meta.file_size, 13);
    assert_eq!(meta.source, None, "no owner or mode is recorded on Windows");
}

#[test]
fn windows_add_refuses_directory() {
    let (_tmp, base, vault) = setup();
    let dir = base.join("dir");
    fs::create_dir(&dir).unwrap();
    let err = vault.quarantine(&dir, "Test").unwrap_err();
    assert_eq!(denial(&err), QuarantineDenied::NotARegularFile { path: dir.clone() });
    assert!(dir.is_dir());
    assert!(vault.list().unwrap().is_empty());
}

#[test]
fn windows_add_refuses_symlink() {
    let (_tmp, base, vault) = setup();
    let target = base.join("target.bin");
    fs::write(&target, b"target").unwrap();
    let link = base.join("link.bin");
    if let Err(e) = std::os::windows::fs::symlink_file(&target, &link) {
        let _ = writeln!(std::io::stderr(), "skipped: symlink creation not permitted ({e})");
        return;
    }
    let err = vault.quarantine(&link, "Test").unwrap_err();
    assert_eq!(denial(&err), QuarantineDenied::Symlink { path: link.clone() });
    assert_eq!(fs::read(&target).unwrap(), b"target");
    assert!(vault.list().unwrap().is_empty());
}

#[test]
fn windows_restore_is_refused_and_entry_stays() {
    let (_tmp, base, vault) = setup();
    let file = base.join("x.bin");
    fs::write(&file, b"inert payload").unwrap();
    let id = vault.quarantine(&file, "Test").unwrap();
    let err = vault.restore(id, &file).unwrap_err();
    assert!(matches!(
        err.downcast_ref::<RestoreDenied>(),
        Some(RestoreDenied::UnsupportedPlatform { .. })
    ));
    assert!(!file.exists());
    assert_eq!(vault.list().unwrap().len(), 1);
}

#[test]
fn windows_delete_removes_entry() {
    let (_tmp, base, vault) = setup();
    let file = base.join("x.bin");
    fs::write(&file, b"inert payload").unwrap();
    let id = vault.quarantine(&file, "Test").unwrap();
    vault.delete(id).unwrap();
    assert!(vault.list().unwrap().is_empty());
    assert!(!base.join("vault").join(format!("{id}.enc")).exists());
    vault.delete(id).unwrap();
}
