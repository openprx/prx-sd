//! The vault records an absolute original path even when given a relative one.
//!
//! This file changes the process's current directory, so it holds a single
//! test and runs in its own test binary.

use std::fs;

use prx_sd_quarantine::Quarantine;

#[test]
fn quarantine_records_absolute_original_path() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().canonicalize().unwrap();
    std::env::set_current_dir(&dir).unwrap();
    fs::write("relative.bin", b"payload").unwrap();

    let vault = Quarantine::new(dir.join("vault")).unwrap();
    let id = vault
        .quarantine(std::path::Path::new("relative.bin"), "Test.Relative")
        .unwrap();
    let entries = vault.list().unwrap();
    let (_, meta) = entries.iter().find(|(e, _)| *e == id).unwrap();
    assert!(meta.original_path.is_absolute(), "{}", meta.original_path.display());
    assert_eq!(meta.original_path, dir.join("relative.bin"));

    // Restoring to the recorded original path works from any directory.
    std::env::set_current_dir(dir.join("vault")).unwrap();
    vault.restore(id, &meta.original_path).unwrap();
    assert_eq!(fs::read(dir.join("relative.bin")).unwrap(), b"payload");
}
