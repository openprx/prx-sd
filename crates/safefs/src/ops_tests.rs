use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use super::{Expect, Removed, make_absolute, make_absolute_from, remove_regular_file};
use crate::error::{Denied, OpError, SymlinkReason};
use crate::hook::{Hook, set_hook};
use crate::stamp::FileStamp;

const ANY: Expect = Expect::AnyRegularFile;

fn base() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().canonicalize().unwrap();
    (tmp, path)
}

fn denied<T: std::fmt::Debug>(result: Result<T, OpError>) -> Denied {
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
    match denied(remove_regular_file(&link, ANY)) {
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
        denied(remove_regular_file(&dir, ANY)),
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
        denied(remove_regular_file(&fifo, ANY)),
        Denied::NotARegularFile { path: fifo.clone() }
    );
    assert!(fs::symlink_metadata(&fifo).is_ok());

    // A link to a directory on the path, in a world-writable directory:
    // refused by the walk.
    let shared = base.join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    symlink(&base, shared.join("up")).unwrap();
    match denied(remove_regular_file(&shared.join("up").join("victim"), ANY)) {
        Denied::Symlink { path, .. } => assert_eq!(path, shared.join("up")),
        other => panic!("{other:?}"),
    }
    assert_eq!(fs::read(&victim).unwrap(), b"victim");

    // The regular file itself goes.
    remove_regular_file(&victim, ANY).unwrap();
    assert!(fs::symlink_metadata(&victim).is_err());
    // ... and is then not found.
    assert!(matches!(remove_regular_file(&victim, ANY), Err(OpError::NotFound { path }) if path == victim));
}

#[test]
fn remove_regular_file_refuses_relative_and_parent_dir_paths() {
    for rel in ["x", "a/b", "./x"] {
        assert_eq!(
            denied(remove_regular_file(Path::new(rel), ANY)),
            Denied::RelativePath { path: rel.into() }
        );
    }
    for p in ["/a/../b", "../x"] {
        assert_eq!(
            denied(remove_regular_file(Path::new(p), ANY)),
            Denied::ParentDirComponent { path: p.into() }
        );
    }
    assert_eq!(
        denied(remove_regular_file(Path::new("/"), ANY)),
        Denied::NotARegularFile { path: "/".into() }
    );
    let (_tmp, base) = base();
    let missing = base.join("m1").join("m2").join("f");
    assert!(matches!(remove_regular_file(&missing, ANY), Err(OpError::NotFound { path }) if path == missing));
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
    remove_regular_file(&parent.join("f"), ANY).unwrap();
    drop(guard);
    assert!(fs::symlink_metadata(moved.join("f")).is_err(), "original removed");
    assert_eq!(fs::read_dir(&moved).unwrap().count(), 0);
    let after = fs::metadata(victim.join("f")).unwrap();
    assert_eq!(fs::read(victim.join("f")).unwrap(), b"victim");
    assert_eq!((after.ino(), after.nlink()), (victim_meta.ino(), victim_meta.nlink()));
    assert_eq!(fs::read_dir(&victim).unwrap().count(), 1);
    assert_eq!(fs::read_link(&parent).unwrap(), victim);
}

fn stamp(path: &Path) -> FileStamp {
    FileStamp::of(&fs::metadata(path).unwrap()).unwrap()
}

/// Wait past the coarsest `ctime` clock tick of the file systems the tests
/// run on, so a change made next gets a different change time.
fn past_ctime_tick() {
    std::thread::sleep(std::time::Duration::from_millis(50));
}

#[test]
fn remove_regular_file_refuses_file_replaced_after_scan() {
    let (_tmp, base) = base();
    let file = base.join("f");
    fs::write(&file, b"scanned").unwrap();
    let scanned = stamp(&file);
    // Just before the entry is checked, a new file is renamed onto the name
    // (an editor's atomic save).
    let new = base.join("new");
    fs::write(&new, b"clean data saved after the scan").unwrap();
    let (n, f) = (new, file.clone());
    let guard = set_hook(move |point| {
        if point == Hook::RemoveBeforeCheck {
            fs::rename(&n, &f)?;
        }
        Ok(())
    });
    let result = remove_regular_file(&file, Expect::Stamp(scanned));
    drop(guard);
    assert_eq!(denied(result), Denied::FileChanged { path: file.clone() });
    assert_eq!(fs::read(&file).unwrap(), b"clean data saved after the scan");
}

#[test]
fn remove_regular_file_refuses_rewrite_after_scan() {
    let (_tmp, base) = base();
    let file = base.join("f");
    fs::write(&file, b"scanned").unwrap();
    let scanned = stamp(&file);
    // Same inode, rewritten through a second handle with another size.
    fs::write(&file, b"rewritten with another length").unwrap();
    assert_eq!(stamp(&file).ino, scanned.ino, "same inode");
    assert_eq!(
        denied(remove_regular_file(&file, Expect::Stamp(scanned))),
        Denied::FileChanged { path: file.clone() }
    );
    assert_eq!(fs::read(&file).unwrap(), b"rewritten with another length");
}

#[test]
fn remove_regular_file_refuses_same_size_rewrite_after_scan() {
    let (_tmp, base) = base();
    let file = base.join("f");
    fs::write(&file, b"scanned!").unwrap();
    let scanned = stamp(&file);
    past_ctime_tick();
    {
        use std::io::Write as _;
        let mut f = fs::OpenOptions::new().write(true).open(&file).unwrap();
        f.write_all(b"REWRITE!").unwrap();
    }
    let after = stamp(&file);
    assert_eq!(
        (after.dev, after.ino, after.size),
        (scanned.dev, scanned.ino, scanned.size)
    );
    assert_ne!(
        (after.ctime_sec, after.ctime_nsec),
        (scanned.ctime_sec, scanned.ctime_nsec),
        "this file system did not change ctime on a write; the test cannot run here"
    );
    assert_eq!(
        denied(remove_regular_file(&file, Expect::Stamp(scanned))),
        Denied::FileChanged { path: file.clone() }
    );
    assert_eq!(fs::read(&file).unwrap(), b"REWRITE!");
}

#[test]
fn remove_regular_file_with_matching_stamp_removes() {
    let (_tmp, base) = base();
    let file = base.join("f");
    fs::write(&file, b"scanned").unwrap();
    let removed = remove_regular_file(&file, Expect::Stamp(stamp(&file))).unwrap();
    assert_eq!(
        removed,
        Removed {
            path: file.clone(),
            other_links: Some(0)
        }
    );
    assert!(fs::symlink_metadata(&file).is_err());
}

#[test]
fn remove_regular_file_any_regular_file_ignores_stamp() {
    let (_tmp, base) = base();
    let file = base.join("f");
    fs::write(&file, b"scanned").unwrap();
    fs::write(&file, b"changed since, any length").unwrap();
    remove_regular_file(&file, ANY).unwrap();
    assert!(fs::symlink_metadata(&file).is_err());
}

#[test]
fn remove_regular_file_reports_other_links() {
    let (_tmp, base) = base();
    let file = base.join("f");
    fs::write(&file, b"shared content").unwrap();
    let other = base.join("other");
    // The link is made before the stamp is taken: a new link changes ctime.
    fs::hard_link(&file, &other).unwrap();
    let removed = remove_regular_file(&file, Expect::Stamp(stamp(&file))).unwrap();
    assert_eq!(removed.other_links, Some(1));
    assert!(fs::symlink_metadata(&file).is_err());
    assert_eq!(fs::read(&other).unwrap(), b"shared content");
}

#[test]
fn remove_regular_file_refuses_trailing_slash_and_dot() {
    let (_tmp, base) = base();
    let file = base.join("x");
    fs::write(&file, b"inert").unwrap();
    for suffix in ["/", "/.", "//", "/./"] {
        let mut raw = file.clone().into_os_string();
        raw.push(suffix);
        let given = PathBuf::from(raw);
        assert_eq!(
            denied(remove_regular_file(&given, ANY)),
            Denied::NotARegularFile { path: given.clone() },
            "{suffix}"
        );
    }
    assert_eq!(fs::read(&file).unwrap(), b"inert");
    // `.` components elsewhere and repeated separators still name the file.
    let mut raw = base.into_os_string();
    raw.push("/.//x");
    remove_regular_file(Path::new(&raw), ANY).unwrap();
    assert!(fs::symlink_metadata(&file).is_err());
}

#[test]
fn make_absolute_pops_only_leading_parent_dirs() {
    assert_eq!(
        make_absolute_from(Path::new("../a"), Path::new("/w/x")),
        Path::new("/w/a")
    );
    assert_eq!(
        make_absolute_from(Path::new("../../a"), Path::new("/w")),
        Path::new("/a")
    );
    assert_eq!(
        make_absolute_from(Path::new("./../a"), Path::new("/w/x")),
        Path::new("/w/a")
    );
    assert_eq!(
        make_absolute_from(Path::new("a/b"), Path::new("/w")),
        Path::new("/w/a/b")
    );
    assert_eq!(
        make_absolute_from(Path::new("/abs/../p"), Path::new("/w")),
        Path::new("/abs/../p")
    );
    // A `..` after a normal component stays, and the helpers then refuse it.
    let kept = make_absolute_from(Path::new("a/../b"), Path::new("/w"));
    assert_eq!(kept, Path::new("/w/a/../b"));
    assert_eq!(
        denied(remove_regular_file(&kept, ANY)),
        Denied::ParentDirComponent { path: kept.clone() }
    );
}

/// Audit 1e-2b-2 F-1: a relative path ending in a separator or `/.` used to
/// come back from `make_absolute` as the plain file name, so the 14.6
/// refusal held only for absolute input.
#[test]
fn make_absolute_keeps_trailing_separator_refusal() {
    let (_tmp, base) = base();
    let file = base.join("x");
    fs::write(&file, b"keep").unwrap();
    for given in ["x/", "x/.", "./x/", "x//", "x/./"] {
        assert_eq!(
            denied(make_absolute(Path::new(given))),
            Denied::NotARegularFile {
                path: PathBuf::from(given)
            },
            "{given}"
        );
    }
    let mut absolute = file.clone().into_os_string();
    absolute.push("/");
    assert_eq!(
        denied(make_absolute(Path::new(&absolute))),
        Denied::NotARegularFile {
            path: PathBuf::from(&absolute)
        }
    );
    assert_eq!(fs::read(&file).unwrap(), b"keep");
    assert_eq!(make_absolute(Path::new("/w/x")).unwrap(), Path::new("/w/x"));
    assert!(make_absolute(Path::new("x")).unwrap().ends_with("x"));
}

#[test]
fn denied_display_never_contains_link_target() {
    let (_tmp, base) = base();
    let link = base.join("link");
    symlink("/SECRET-TARGET-7f3a", &link).unwrap();
    let err = remove_regular_file(&link, ANY).unwrap_err();
    let OpError::Denied(d) = &err else {
        panic!("expected a refusal, got {err:?}");
    };
    let Denied::Symlink { link: Some(info), .. } = d else {
        panic!("expected a link refusal with facts, got {d:?}");
    };
    assert_eq!(
        info.target,
        Path::new("/SECRET-TARGET-7f3a"),
        "the facts carry the target"
    );
    for shown in [err.to_string(), d.to_string()] {
        assert!(!shown.contains("SECRET-TARGET-7f3a"), "{shown}");
    }
}
