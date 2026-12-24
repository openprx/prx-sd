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
    {
        let _guard = crate::test_sync::ForkFlockGuard::lock();
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
    }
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

// ---------------------------------------------------------------------------
// Batch 1e-4: write_file_atomically, append_line_no_follow, read_regular_file
// (design 12.1, 13.2; mutation rows of 13.10). Inert test data only.
// ---------------------------------------------------------------------------

use std::ffi::OsString;
use std::time::Duration;

use super::{
    AppendOutcome, FORCED_TEMP_NAMES, ModeRule, OwnerRule, WriteAttrs, append_line_no_follow, append_skip,
    create_dir_all, read_regular_file, resolve_mode, resolve_owner, root_may_append, write_file_atomically,
};

const FIXED_0600: WriteAttrs = WriteAttrs {
    mode: ModeRule::Fixed(0o600),
    owner: OwnerRule::KeepExistingElseDirectory,
};

fn mkfifo(path: &Path) {
    let _guard = crate::test_sync::ForkFlockGuard::lock();
    assert!(
        std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .unwrap()
            .success()
    );
}

/// Run `f` on its own thread; fail if it does not return within 5 s (an
/// open of a FIFO without `O_NONBLOCK` would hang).
fn within_timeout<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_secs(5))
        .expect("did not return in time (blocked)")
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn mode_of(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

#[test]
fn write_atomically_parent_swapped_writes_only_original_dir() {
    // O_EXCL: a hard link to a file outside, planted at the temporary name
    // the write takes first, is never opened: the write takes another name,
    // the outside file keeps its content and does not become the result.
    let (_tmp, base) = base();
    let dir = base.join("d");
    fs::create_dir(&dir).unwrap();
    let outside = base.join("outside");
    fs::write(&outside, b"outside").unwrap();
    let planted = OsString::from(".prx-sd-planted.tmp");
    fs::hard_link(&outside, dir.join(&planted)).unwrap();
    FORCED_TEMP_NAMES.with(|n| n.borrow_mut().push_back(planted.clone()));
    write_file_atomically(&dir.join("f"), b"new", FIXED_0600).unwrap();
    assert_eq!(fs::read(&outside).unwrap(), b"outside");
    assert_eq!(fs::read(dir.join("f")).unwrap(), b"new");
    assert_ne!(
        fs::metadata(dir.join("f")).unwrap().ino(),
        fs::metadata(&outside).unwrap().ino()
    );
    assert_eq!(fs::metadata(&outside).unwrap().nlink(), 2);
    assert_eq!(names(&dir), vec![".prx-sd-planted.tmp".to_string(), "f".to_string()]);

    // The parent is moved away after the walk and replaced by a link to
    // `victim`, which holds a file of the same name: the write lands in the
    // walked directory, the victim's file stays.
    let shared = base.join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    let parent = shared.join("parent");
    fs::create_dir(&parent).unwrap();
    fs::write(parent.join("f"), b"old").unwrap();
    let victim = base.join("victim");
    fs::create_dir(&victim).unwrap();
    fs::write(victim.join("f"), b"victim").unwrap();
    let moved = shared.join("moved");
    let (p, m, v) = (parent.clone(), moved.clone(), victim.clone());
    let guard = set_hook(move |point| {
        if point == Hook::OpsAfterWalk {
            fs::rename(&p, &m)?;
            symlink(&v, &p)?;
        }
        Ok(())
    });
    write_file_atomically(&parent.join("f"), b"new", FIXED_0600).unwrap();
    drop(guard);
    assert_eq!(fs::read(moved.join("f")).unwrap(), b"new");
    assert_eq!(names(&moved), vec!["f".to_string()]);
    assert_eq!(fs::read(victim.join("f")).unwrap(), b"victim");
    assert_eq!(names(&victim), vec!["f".to_string()]);
}

#[test]
fn write_atomically_keeps_mode_0600() {
    let (_tmp, base) = base();
    // Replacing a 0644 file, and creating a new one: 0600 both times, the
    // process's owner, nothing left behind.
    let file = base.join("config.json");
    fs::write(&file, b"{}").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    write_file_atomically(&file, b"{\"a\":1}", FIXED_0600).unwrap();
    assert_eq!(mode_of(&file), 0o600);
    assert_eq!(fs::read(&file).unwrap(), b"{\"a\":1}");
    let fresh = base.join("fresh");
    write_file_atomically(&fresh, b"x", FIXED_0600).unwrap();
    assert_eq!(mode_of(&fresh), 0o600);
    assert_eq!(fs::metadata(&fresh).unwrap().uid(), rustix::process::geteuid().as_raw());
    assert_eq!(names(&base), vec!["config.json".to_string(), "fresh".to_string()]);

    // A missing parent is not created; a link at the name is replaced, never
    // written through.
    assert!(matches!(
        write_file_atomically(&base.join("missing").join("f"), b"x", FIXED_0600),
        Err(OpError::NotFound { .. })
    ));
    assert!(fs::symlink_metadata(base.join("missing")).is_err());
    let outside = base.join("outside");
    fs::write(&outside, b"keep").unwrap();
    let link = base.join("link");
    symlink(&outside, &link).unwrap();
    write_file_atomically(&link, b"new", FIXED_0600).unwrap();
    assert!(fs::symlink_metadata(&link).unwrap().is_file());
    assert_eq!(fs::read(&outside).unwrap(), b"keep");
}

#[test]
fn write_atomically_keep_existing_mode_masks_0o755() {
    let (_tmp, base) = base();
    let rule = WriteAttrs {
        mode: ModeRule::KeepExistingElse(0o644),
        owner: OwnerRule::KeepExistingElseDirectory,
    };
    // setuid and group and other write are never carried over.
    let file = base.join("lists");
    fs::write(&file, b"old").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o4777)).unwrap();
    write_file_atomically(&file, b"new", rule).unwrap();
    assert_eq!(mode_of(&file), 0o755);
    // An ordinary mode is kept.
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
    write_file_atomically(&file, b"newer", rule).unwrap();
    assert_eq!(mode_of(&file), 0o640);
    // No regular file at the name (nothing, or a link): the else mode.
    let fresh = base.join("fresh");
    write_file_atomically(&fresh, b"x", rule).unwrap();
    assert_eq!(mode_of(&fresh), 0o644);
    let target = base.join("target");
    fs::write(&target, b"t").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    let link = base.join("link");
    symlink(&target, &link).unwrap();
    write_file_atomically(&link, b"x", rule).unwrap();
    assert_eq!(mode_of(&link), 0o644);
    assert_eq!(mode_of(&target), 0o600);

    // The rule itself.
    assert_eq!(resolve_mode(ModeRule::KeepExistingElse(0o644), Some(0o100_4777)), 0o755);
    assert_eq!(resolve_mode(ModeRule::KeepExistingElse(0o644), Some(0o100_0664)), 0o644);
    assert_eq!(resolve_mode(ModeRule::KeepExistingElse(0o644), None), 0o644);
    assert_eq!(resolve_mode(ModeRule::Fixed(0o600), Some(0o100_0777)), 0o600);
}

#[test]
fn write_atomically_owner_rule() {
    let rule = OwnerRule::KeepExistingElseDirectory;
    // Root: the replaced file's owner, else the directory's.
    assert_eq!(resolve_owner(rule, 0, Some((1000, 1000)), (0, 0)), Some((1000, 1000)));
    assert_eq!(resolve_owner(rule, 0, None, (1000, 20)), Some((1000, 20)));
    // Other users and the process rule: no fchown.
    assert_eq!(resolve_owner(rule, 1000, Some((1000, 1000)), (1000, 20)), None);
    assert_eq!(
        resolve_owner(OwnerRule::Process, 0, Some((1000, 1000)), (1000, 20)),
        None
    );
}

#[test]
fn append_skips_hard_linked_file() {
    let (_tmp, base) = base();
    // A new file is created with the create mode and gets the line.
    let log = base.join("log");
    assert_eq!(
        append_line_no_follow(&log, "one", 0o600).unwrap(),
        AppendOutcome::Appended
    );
    assert_eq!(
        append_line_no_follow(&log, "two", 0o600).unwrap(),
        AppendOutcome::Appended
    );
    assert_eq!(fs::read(&log).unwrap(), b"one\ntwo\n");
    assert_eq!(mode_of(&log), 0o600);
    // A second name for it: skipped, nothing written to either name.
    let other = base.join("elsewhere");
    fs::hard_link(&log, &other).unwrap();
    assert_eq!(
        append_line_no_follow(&log, "three", 0o600).unwrap(),
        AppendOutcome::SkippedHardLinked { links: 2 }
    );
    assert_eq!(fs::read(&other).unwrap(), b"one\ntwo\n");
}

#[test]
fn append_root_policy_skips_foreign_owner() {
    // Root appends to its own files, and to the owner's file in a directory
    // only that owner can write.
    assert_eq!(append_skip(0, 1, 0, 1000, 0o40_1777), None);
    assert_eq!(append_skip(0, 1, 1000, 1000, 0o40_0755), None);
    // A file another user put into a shared directory (`/tmp`), or into a
    // directory that is not theirs, or into their own directory that others
    // can write: skipped.
    let foreign = Some(AppendOutcome::SkippedForeignOwner { uid: 1000 });
    assert_eq!(append_skip(0, 1, 1000, 0, 0o40_1777), foreign);
    assert_eq!(append_skip(0, 1, 1000, 1001, 0o40_0755), foreign);
    assert_eq!(append_skip(0, 1, 1000, 1000, 0o40_0775), foreign);
    // Other users: only the link count.
    assert_eq!(append_skip(1000, 1, 1001, 0, 0o40_1777), None);
    assert_eq!(
        append_skip(1000, 3, 1000, 1000, 0o40_0755),
        Some(AppendOutcome::SkippedHardLinked { links: 3 })
    );
    assert!(root_may_append(0, 5, 0o40_0777));
    assert!(!root_may_append(5, 5, 0o40_0757));
}

#[test]
fn append_refuses_symlink_and_fifo() {
    let (_tmp, base) = base();
    // A link to a regular file outside: refused, the file unchanged.
    let outside = base.join("outside");
    fs::write(&outside, b"keep\n").unwrap();
    let link = base.join("log");
    symlink(&outside, &link).unwrap();
    match denied(append_line_no_follow(&link, "x", 0o600)) {
        Denied::Symlink { reason, .. } => assert_eq!(reason, SymlinkReason::TargetIsLink),
        other => panic!("{other:?}"),
    }
    assert_eq!(fs::read(&outside).unwrap(), b"keep\n");
    // A dangling link: refused, its target not created.
    let dangling = base.join("dangling");
    symlink(base.join("created"), &dangling).unwrap();
    assert!(matches!(
        denied(append_line_no_follow(&dangling, "x", 0o600)),
        Denied::Symlink { .. }
    ));
    assert!(fs::symlink_metadata(base.join("created")).is_err());
    // A FIFO without a reader: refused at once.
    let fifo = base.join("fifo");
    mkfifo(&fifo);
    let f = fifo.clone();
    let result = within_timeout(move || append_line_no_follow(&f, "x", 0o600));
    assert_eq!(denied(result), Denied::NotARegularFile { path: fifo.clone() });
    // A FIFO with a reader opens, and the type check refuses it before any
    // write.
    let reader = {
        use std::os::unix::fs::OpenOptionsExt as _;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed())
            .open(&fifo)
            .unwrap()
    };
    let f = fifo.clone();
    let result = within_timeout(move || append_line_no_follow(&f, "x", 0o600));
    assert_eq!(denied(result), Denied::NotARegularFile { path: fifo });
    let mut got = Vec::new();
    let _ = std::io::Read::read_to_end(&mut &reader, &mut got);
    assert!(got.is_empty(), "written into the FIFO: {got:?}");
    // A directory.
    let dir = base.join("dir");
    fs::create_dir(&dir).unwrap();
    assert_eq!(
        denied(append_line_no_follow(&dir, "x", 0o600)),
        Denied::NotARegularFile { path: dir }
    );
}

#[test]
fn read_regular_file_refuses_fifo_symlink_and_oversize() {
    let (_tmp, base) = base();
    let file = base.join("f");
    // Absent, or below a missing directory: none.
    assert!(read_regular_file(&file, 16).unwrap().is_none());
    assert!(
        read_regular_file(&base.join("missing").join("f"), 16)
            .unwrap()
            .is_none()
    );
    // A regular file within the cap.
    fs::write(&file, b"content").unwrap();
    let read = read_regular_file(&file, 16).unwrap().unwrap();
    assert_eq!(read.bytes, b"content");
    assert!(read.metadata.is_file());
    // In place before the call: a link, a FIFO, an oversized file.
    let outside = base.join("outside");
    fs::write(&outside, b"secret").unwrap();
    let link = base.join("link");
    symlink(&outside, &link).unwrap();
    assert!(matches!(
        denied(read_regular_file(&link, 16)),
        Denied::Symlink {
            reason: SymlinkReason::TargetIsLink,
            ..
        }
    ));
    let fifo = base.join("fifo");
    mkfifo(&fifo);
    let f = fifo.clone();
    assert_eq!(
        denied(within_timeout(move || read_regular_file(&f, 16))),
        Denied::NotARegularFile { path: fifo }
    );
    let big = base.join("big");
    fs::write(&big, [b'x'; 17]).unwrap();
    assert_eq!(
        denied(read_regular_file(&big, 16)),
        Denied::TooLarge {
            path: big.clone(),
            len: 17,
            max: 16
        }
    );

    // Swapped after the pre-check, before the open: the open and the
    // descriptor checks hold on their own.
    let swap = |path: PathBuf, into: fn(&Path)| {
        within_timeout(move || {
            fs::write(&path, b"ok").unwrap();
            let p = path.clone();
            let _guard = set_hook(move |point| {
                if point == Hook::ReadBeforeOpen {
                    fs::remove_file(&p)?;
                    into(&p);
                }
                Ok(())
            });
            read_regular_file(&path, 16)
        })
    };
    let swapped = base.join("swapped-link");
    let result = swap(swapped, |p| {
        symlink(p.with_file_name("outside"), p).unwrap();
    });
    assert!(
        matches!(
            denied(result),
            Denied::Symlink {
                reason: SymlinkReason::TargetIsLink,
                ..
            }
        ),
        "a link swapped in is not followed"
    );
    let swapped = base.join("swapped-fifo");
    let result = swap(swapped.clone(), mkfifo);
    assert_eq!(denied(result), Denied::NotARegularFile { path: swapped });
    let swapped = base.join("swapped-big");
    let result = swap(swapped.clone(), |p| fs::write(p, [b'x'; 32]).unwrap());
    assert_eq!(
        denied(result),
        Denied::TooLarge {
            path: swapped,
            len: 32,
            max: 16
        }
    );
}

/// A FIFO already in place is never opened, not even non-blocking: a writer
/// blocked opening it stays blocked across the read (the `lstat` pre-check).
#[test]
fn read_regular_file_does_not_open_fifo() {
    let (_tmp, base) = base();
    let fifo = base.join("prx-sd.pid");
    mkfifo(&fifo);
    let (tx, rx) = std::sync::mpsc::channel();
    let writer_path = fifo.clone();
    let writer = std::thread::spawn(move || {
        let file = fs::OpenOptions::new().write(true).open(&writer_path);
        let _ = tx.send(());
        drop(file);
    });
    std::thread::sleep(Duration::from_millis(100));
    let f = fifo.clone();
    assert_eq!(
        denied(within_timeout(move || read_regular_file(&f, 64))),
        Denied::NotARegularFile { path: fifo.clone() }
    );
    assert!(
        rx.recv_timeout(Duration::from_millis(200)).is_err(),
        "the read end of the FIFO was opened"
    );
    // Release the writer.
    let reader = {
        use std::os::unix::fs::OpenOptionsExt as _;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed())
            .open(&fifo)
            .unwrap()
    };
    rx.recv_timeout(Duration::from_secs(5)).unwrap();
    drop(reader);
    writer.join().unwrap();
}

#[test]
fn create_dir_all_creates_private_levels_and_refuses_untrusted_links() {
    let (_tmp, base) = base();
    let deep = base.join("a").join("b");
    assert_eq!(create_dir_all(&deep).unwrap(), deep);
    assert_eq!(mode_of(&base.join("a")), 0o700);
    assert_eq!(mode_of(&deep), 0o700);
    // Existing: nothing changes.
    assert_eq!(create_dir_all(&deep).unwrap(), deep);
    // A link in a directory others can write is not followed.
    let shared = base.join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    let elsewhere = base.join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    symlink(&elsewhere, shared.join("l")).unwrap();
    assert!(matches!(
        denied(create_dir_all(&shared.join("l").join("x"))),
        Denied::Symlink { .. }
    ));
    assert_eq!(names(&elsewhere), Vec::<String>::new());
    assert!(matches!(
        denied(create_dir_all(Path::new("relative/dir"))),
        Denied::RelativePath { .. }
    ));
}

/// Root (container on the QA host): the replaced file's owner is kept, a
/// new file takes the directory's owner.
#[test]
#[ignore = "needs root"]
fn root_write_atomically_keeps_existing_owner() {
    let (_tmp, base) = base();
    let dir = base.join("user");
    fs::create_dir(&dir).unwrap();
    std::os::unix::fs::chown(&dir, Some(1000), Some(1000)).unwrap();
    let file = dir.join("config.json");
    fs::write(&file, b"{}").unwrap();
    std::os::unix::fs::chown(&file, Some(1001), Some(1001)).unwrap();
    write_file_atomically(&file, b"{\"a\":1}", FIXED_0600).unwrap();
    let meta = fs::metadata(&file).unwrap();
    assert_eq!((meta.uid(), meta.gid(), meta.mode() & 0o7777), (1001, 1001, 0o600));
    let fresh = dir.join("fresh");
    write_file_atomically(&fresh, b"x", FIXED_0600).unwrap();
    let meta = fs::metadata(&fresh).unwrap();
    assert_eq!((meta.uid(), meta.gid()), (1000, 1000));
}

/// Root: a file another user owns in a sticky world-writable directory is
/// skipped; root's own file there is written.
#[test]
#[ignore = "needs root"]
fn root_append_skips_foreign_owned_file() {
    let (_tmp, base) = base();
    let shared = base.join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
    let planted = shared.join("dns.log");
    fs::write(&planted, b"").unwrap();
    std::os::unix::fs::chown(&planted, Some(1000), Some(1000)).unwrap();
    assert_eq!(
        append_line_no_follow(&planted, "x", 0o600).unwrap(),
        AppendOutcome::SkippedForeignOwner { uid: 1000 }
    );
    assert_eq!(fs::read(&planted).unwrap(), b"");
    let own = shared.join("own.log");
    assert_eq!(
        append_line_no_follow(&own, "x", 0o600).unwrap(),
        AppendOutcome::Appended
    );
}
