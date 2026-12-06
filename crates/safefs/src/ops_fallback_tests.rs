//! Tests of the path-based fallback of [`crate::ops`] (Windows; P002 batch 1e
//! design 14.5 item 3). Every file is inert test data created by the test.

use std::fs;
use std::path::PathBuf;

use super::{Expect, remove_regular_file};
use crate::error::{Denied, OpError, SymlinkReason};
use crate::stamp::FileStamp;

fn base() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().to_path_buf();
    (tmp, path)
}

fn denied<T: std::fmt::Debug>(result: Result<T, OpError>) -> Denied {
    match result {
        Err(OpError::Denied(d)) => d,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn fallback_removes_regular_file() {
    let (_tmp, base) = base();
    let file = base.join("f.bin");
    fs::write(&file, b"inert").unwrap();
    let removed = remove_regular_file(&file, Expect::AnyRegularFile).unwrap();
    assert_eq!(removed.path, file);
    assert_eq!(removed.other_links, None);
    assert!(fs::symlink_metadata(&file).is_err());
}

#[test]
fn fallback_refuses_directory() {
    let (_tmp, base) = base();
    let dir = base.join("d");
    fs::create_dir(&dir).unwrap();
    assert_eq!(
        denied(remove_regular_file(&dir, Expect::AnyRegularFile)),
        Denied::NotARegularFile { path: dir.clone() }
    );
    assert!(dir.is_dir());
}

#[test]
fn fallback_refuses_symlink_and_keeps_target() {
    let (_tmp, base) = base();
    let target = base.join("target.bin");
    fs::write(&target, b"inert").unwrap();
    let link = base.join("link.bin");
    if std::os::windows::fs::symlink_file(&target, &link).is_err() {
        println!("skipped: symlink creation not permitted");
        return;
    }
    match denied(remove_regular_file(&link, Expect::AnyRegularFile)) {
        Denied::Symlink { path, reason, .. } => {
            assert_eq!(path, link);
            assert_eq!(reason, SymlinkReason::TargetIsLink);
        }
        other => panic!("{other:?}"),
    }
    assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
    assert_eq!(fs::read(&target).unwrap(), b"inert");
}

#[test]
fn fallback_missing_is_not_found() {
    let (_tmp, base) = base();
    let missing = base.join("missing.bin");
    assert!(matches!(
        remove_regular_file(&missing, Expect::AnyRegularFile),
        Err(OpError::NotFound { path }) if path == missing
    ));
}

#[test]
fn fallback_refuses_trailing_separator() {
    let (_tmp, base) = base();
    let file = base.join("x");
    fs::write(&file, b"inert").unwrap();
    for suffix in ["\\", "/", "\\.", "/."] {
        let mut raw = file.clone().into_os_string();
        raw.push(suffix);
        let given = PathBuf::from(raw);
        assert_eq!(
            denied(remove_regular_file(&given, Expect::AnyRegularFile)),
            Denied::NotARegularFile { path: given.clone() },
            "{suffix}"
        );
    }
    assert!(file.exists());
}

#[test]
fn fallback_stamp_compares_size() {
    let (_tmp, base) = base();
    let file = base.join("f.bin");
    fs::write(&file, b"twelve bytes").unwrap();
    let stamp = |size| FileStamp {
        dev: 0,
        ino: 0,
        size,
        ctime_sec: 0,
        ctime_nsec: 0,
    };
    assert_eq!(
        denied(remove_regular_file(&file, Expect::Stamp(stamp(11)))),
        Denied::FileChanged { path: file.clone() }
    );
    assert!(file.exists());
    remove_regular_file(&file, Expect::Stamp(stamp(12))).unwrap();
    assert!(!file.exists());
}
