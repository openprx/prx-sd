//! Shared helpers for the SDK integration tests.

use std::path::{Path, PathBuf};

use prx_sd_sdk::{Sdk, SdkOptions};

/// A fresh data directory and an SDK opened on it.
#[allow(clippy::unwrap_used)]
pub fn sdk() -> (tempfile::TempDir, Sdk) {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().canonicalize().unwrap().join("data");
    std::fs::create_dir(&data_dir).unwrap();
    let sdk = Sdk::open(SdkOptions::new(data_dir)).unwrap();
    (tmp, sdk)
}

/// The SDK's data directory.
#[allow(dead_code)] // Not every test file uses it.
pub fn data_dir(sdk: &Sdk) -> PathBuf {
    sdk.data_paths().data_dir.as_path().to_path_buf()
}

/// Write a file.
#[allow(dead_code, clippy::unwrap_used)] // Not every test file uses it.
pub fn write(path: &Path, contents: &[u8]) {
    std::fs::write(path, contents).unwrap();
}
