//! `quarantine_add` records an absolute original path for a relative input.
//!
//! This file changes the process's current directory, so it holds a single
//! test and runs in its own test binary.

use std::fs;
use std::path::Path;

use prx_sd_sdk::{RestoreOptions, RestoreTarget};

mod common;

#[tokio::test]
async fn quarantine_add_stores_absolute_path() {
    let (tmp, sdk) = common::sdk();
    let dir = tmp.path().canonicalize().unwrap();
    std::env::set_current_dir(&dir).unwrap();
    fs::write("relative.bin", b"payload").unwrap();

    let id = sdk
        .quarantine_add(Path::new("relative.bin"), "Test.Relative")
        .await
        .unwrap();
    let entries = sdk.quarantine_list().await.unwrap();
    let entry = entries.iter().find(|e| e.id == id).unwrap();
    assert!(entry.original_path.as_path().is_absolute());
    assert_eq!(entry.original_path.as_path(), dir.join("relative.bin"));

    // The restore lands at the recorded path, whatever the current directory.
    std::env::set_current_dir(common::data_dir(&sdk)).unwrap();
    sdk.quarantine_restore(id, RestoreTarget::Original, RestoreOptions::new())
        .await
        .unwrap();
    assert_eq!(fs::read(dir.join("relative.bin")).unwrap(), b"payload");
}
