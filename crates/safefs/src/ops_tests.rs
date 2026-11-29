use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use super::remove_regular_file;
use crate::error::{Denied, OpError, SymlinkReason};
use crate::hook::{Hook, set_hook};

fn base() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().canonicalize().unwrap();
    (tmp, path)
}

fn denied(result: Result<(), OpError>) -> Denied {
    match result {
        Err(OpError::Denied(d)) => d,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn remove_regular_file_refuses_directory_and_symlink() {
    let (_tmp, base) = base();
    let victim = base.join("victim");
    fs::write(&victim, b"victim").unwrap();

    // A link at the name, to a regular file: refused, link and file kept.
    let link = base.join("link");
    symlink(&victim, &link).unwrap();
    match denied(remove_regular_file(&link)) {
        Denied::Symlink {
            path,
            reason,
            link: info,
        } => {
            assert_eq!(path, link);
            assert_eq!(reason, SymlinkReason::TargetIsLink);
            assert_eq!(info.unwrap().target, victim);
        }
        other => panic!("{other:?}"),
    }
    assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
    assert_eq!(fs::read(&victim).unwrap(), b"victim");

    // A directory (empty, so a plain unlink-as-rmdir would succeed) and a
    // FIFO: refused, kept.
    let dir = base.join("dir");
    fs::create_dir(&dir).unwrap();
    assert_eq!(
        denied(remove_regular_file(&dir)),
        Denied::NotARegularFile { path: dir.clone() }
    );
    assert!(dir.is_dir());
    let fifo = base.join("fifo");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(
        denied(remove_regular_file(&fifo)),
        Denied::NotARegularFile { path: fifo.clone() }
    );
    assert!(fs::symlink_metadata(&fifo).is_ok());

    // A link to a directory on the path, in a world-writable directory:
    // refused by the walk.
    let shared = base.join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    symlink(&base, shared.join("up")).unwrap();
    match denied(remove_regular_file(&shared.join("up").join("victim"))) {
        Denied::Symlink { path, .. } => assert_eq!(path, shared.join("up")),
        other => panic!("{other:?}"),
    }
    assert_eq!(fs::read(&victim).unwrap(), b"victim");

    // The regular file itself goes.
    remove_regular_file(&victim).unwrap();
    assert!(fs::symlink_metadata(&victim).is_err());
    // ... and is then not found.
    assert!(matches!(remove_regular_file(&victim), Err(OpError::NotFound { path }) if path == victim));
}

#[test]
fn remove_regular_file_refuses_relative_and_parent_dir_paths() {
    for rel in ["x", "a/b", "./x"] {
        assert_eq!(
            denied(remove_regular_file(Path::new(rel))),
            Denied::RelativePath { path: rel.into() }
        );
    }
    for p in ["/a/../b", "../x"] {
        assert_eq!(
            denied(remove_regular_file(Path::new(p))),
            Denied::ParentDirComponent { path: p.into() }
        );
    }
    assert_eq!(
        denied(remove_regular_file(Path::new("/"))),
        Denied::NotARegularFile { path: "/".into() }
    );
    let (_tmp, base) = base();
    let missing = base.join("m1").join("m2").join("f");
    assert!(matches!(remove_regular_file(&missing), Err(OpError::NotFound { path }) if path == missing));
}

#[test]
fn remove_regular_file_parent_swapped_unlinks_only_original() {
    // After the checks, just before the unlink, the parent is moved away
    // and replaced by a link to `victim`, which holds a file of the same
    // name. The unlink acts on the walked directory: the original goes,
    // the victim's file stays.
    let (_tmp, base) = base();
    let shared = base.join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    let parent = shared.join("parent");
    fs::create_dir(&parent).unwrap();
    fs::write(parent.join("f"), b"detected").unwrap();
    let victim = base.join("victim");
    fs::create_dir(&victim).unwrap();
    fs::write(victim.join("f"), b"victim").unwrap();
    let victim_meta = fs::metadata(victim.join("f")).unwrap();
    let moved = shared.join("moved");
    let (p, m, v) = (parent.clone(), moved.clone(), victim.clone());
    let guard = set_hook(move |point| {
        if point == Hook::RemoveBeforeUnlink {
            fs::rename(&p, &m)?;
            symlink(&v, &p)?;
        }
        Ok(())
    });
    remove_regular_file(&parent.join("f")).unwrap();
    drop(guard);
    assert!(fs::symlink_metadata(moved.join("f")).is_err(), "original removed");
    assert_eq!(fs::read_dir(&moved).unwrap().count(), 0);
    let after = fs::metadata(victim.join("f")).unwrap();
    assert_eq!(fs::read(victim.join("f")).unwrap(), b"victim");
    assert_eq!((after.ino(), after.nlink()), (victim_meta.ino(), victim_meta.nlink()));
    assert_eq!(fs::read_dir(&victim).unwrap().count(), 1);
    assert_eq!(fs::read_link(&parent).unwrap(), victim);
}
