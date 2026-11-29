use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};

use super::*;
use crate::hook::set_hook;
use crate::mount::{MountFacts, linux_fs_type_is_fuse, macos_fstypename_is_fuse, mount_trusted};

/// A temporary directory and its physical path (no links on the way, so
/// walks below it depend only on what the test creates).
fn base() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().canonicalize().unwrap();
    (tmp, path)
}

fn euid() -> u32 {
    effective_uid()
}

/// Whether directories under `path` can be trusted on this host: the test's
/// own temporary directory is owned by the test user with mode `0700`, so
/// this is the mount verdict (a `nosuid` `/tmp` on hardened Linux is not).
fn host_trusts(path: &Path) -> bool {
    let walked = walk(path, euid()).unwrap();
    walked.chain.last().unwrap().trusted()
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn mount_trust_refuses_nosuid_fuse_and_ignored_ownership() {
    let clean = MountFacts::default();
    assert!(mount_trusted(&clean));
    for facts in [
        MountFacts { nosuid: true, ..clean },
        MountFacts { fuse: true, ..clean },
        MountFacts {
            ignore_ownership: true,
            ..clean
        },
    ] {
        assert!(!mount_trusted(&facts), "{facts:?}");
    }

    // Linux `f_type`: FUSE magic in every integer width; a value that does
    // not convert to u64 counts as FUSE (fail closed).
    assert!(linux_fs_type_is_fuse(0x6573_5546_i64));
    assert!(linux_fs_type_is_fuse(0x6573_5546_u32));
    assert!(linux_fs_type_is_fuse(-1_i64));
    assert!(linux_fs_type_is_fuse(i32::MIN));
    assert!(!linux_fs_type_is_fuse(0xEF53_i64)); // ext4
    assert!(!linux_fs_type_is_fuse(0x0102_1994_u32)); // tmpfs

    // macOS `f_fstypename`.
    for name in [b"macfuse".as_slice(), b"osxfuse", b"fuse", b"fuse.sshfs"] {
        assert!(macos_fstypename_is_fuse(name), "{name:?}");
    }
    for name in [b"apfs".as_slice(), b"hfs", b"msdos", b"", b"nfs"] {
        assert!(!macos_fstypename_is_fuse(name), "{name:?}");
    }
}

#[test]
fn walk_trust_requires_trusted_mount() {
    // Root-owned 0755 on an untrusted mount is not trusted.
    assert!(!dir_trusted(0, 0o40755, false, 1000));
    assert!(dir_trusted(0, 0o40755, true, 1000));
    // The caller's own directory, likewise.
    assert!(dir_trusted(1000, 0o40700, true, 1000));
    assert!(!dir_trusted(1000, 0o40700, false, 1000));
    // Another user's directory, or one writable by group or others.
    assert!(!dir_trusted(1001, 0o40755, true, 1000));
    assert!(!dir_trusted(0, 0o40775, true, 0));
    assert!(!dir_trusted(0, 0o40757, true, 0));
    assert!(!dir_trusted(0, 0o41777, true, 0));
}

#[test]
fn created_dir_check_rejects_wrong_mode_or_entries() {
    assert!(made_dir_ok(501, 0o40700, 501, true));
    assert!(!made_dir_ok(502, 0o40700, 501, true), "other owner");
    assert!(!made_dir_ok(0, 0o40700, 501, true), "root-owned");
    assert!(!made_dir_ok(501, 0o40755, 501, true), "other mode");
    assert!(!made_dir_ok(501, 0o40777, 501, true), "world-writable");
    // Only the permission bits are compared (design 2.4): a directory made
    // in a setgid parent inherits setgid on Linux and is still ours.
    assert!(made_dir_ok(501, 0o42700, 501, true), "setgid inherited");
    assert!(!made_dir_ok(501, 0o40700, 501, false), "not empty");

    // The real check: a fresh directory passes, the same directory with an
    // entry in it does not.
    let (_tmp, base) = base();
    let (parent, _, _) = walk(&base, euid()).unwrap().into_deepest().unwrap();
    assert!(make_dir(&parent, OsStr::new("d")).unwrap());
    assert!(open_made_dir(&parent, OsStr::new("d"), euid()).is_ok());
    assert!(
        !make_dir(&parent, OsStr::new("d")).unwrap(),
        "EEXIST reported as not created"
    );
    fs::write(base.join("d").join("planted"), b"x").unwrap();
    assert!(matches!(
        open_made_dir(&parent, OsStr::new("d"), euid()),
        Err(OpenError::Changed)
    ));
}

#[test]
fn walk_refuses_symlink_in_untrusted_directory() {
    let (_tmp, base) = base();
    let victim = base.join("victim");
    fs::create_dir(&victim).unwrap();
    for (dir, mode) in [("world", 0o777), ("sticky", 0o1777), ("group", 0o770)] {
        let shared = base.join(dir);
        fs::create_dir(&shared).unwrap();
        set_mode(&shared, mode);
        let link = shared.join("link");
        symlink(&victim, &link).unwrap();
        match walk(&link.join("x"), euid()) {
            Err(WalkError::Symlink { at }) => assert_eq!(at, link),
            other => panic!("{dir}: {other:?}"),
        }
        // Plain descent into the untrusted directory is allowed.
        let walked = walk(&shared.join("new"), euid()).unwrap();
        assert_eq!(walked.physical, shared);
        assert_eq!(walked.missing, vec![OsString::from("new")]);
    }
}

#[test]
fn walk_follows_symlink_in_trusted_directory() {
    let (_tmp, base) = base();
    let real = base.join("real");
    fs::create_dir(&real).unwrap();
    let link = base.join("link");
    symlink(&real, &link).unwrap();
    let relative_link = base.join("relative");
    symlink("real", &relative_link).unwrap();
    for through in [&link, &relative_link] {
        let result = walk(&through.join("sub"), euid());
        if host_trusts(&base) {
            let walked = result.unwrap();
            assert_eq!(walked.physical, real);
            assert_eq!(walked.missing, vec![OsString::from("sub")]);
            assert_eq!(
                walked.chain.last().unwrap().id(),
                FileId::of(&fs::metadata(&real).unwrap())
            );
        } else {
            assert!(matches!(result, Err(WalkError::Symlink { .. })), "{result:?}");
        }
    }
}

#[test]
fn walk_refuses_dangling_symlink() {
    let (_tmp, base) = base();
    fs::create_dir(base.join("real")).unwrap();
    for (name, target) in [
        ("dangling", "nope"),
        ("deep", "real/nope/deeper"),
        ("abs", "/nonexistent-prx-sd"),
    ] {
        let link = base.join(name);
        symlink(target, &link).unwrap();
        match walk(&link.join("x"), euid()) {
            Err(WalkError::Symlink { at }) => assert_eq!(at, link, "{name}"),
            other => panic!("{name}: {other:?}"),
        }
        // Also as the last component of the walked path.
        assert!(matches!(walk(&link, euid()), Err(WalkError::Symlink { .. })));
    }
}

#[test]
fn walk_refuses_symlink_loop() {
    let (_tmp, base) = base();
    symlink("b", base.join("a")).unwrap();
    symlink("a", base.join("b")).unwrap();
    symlink("self", base.join("self")).unwrap();
    for name in ["a", "self"] {
        let result = walk(&base.join(name).join("x"), euid());
        if host_trusts(&base) {
            assert!(matches!(result, Err(WalkError::TooManyLinks { .. })), "{result:?}");
        } else {
            assert!(matches!(result, Err(WalkError::Symlink { .. })), "{result:?}");
        }
    }
}

#[test]
fn walk_resolves_dotdot_in_trusted_link_target() {
    let (_tmp, base) = base();
    let deep = base.join("a").join("b");
    fs::create_dir_all(&deep).unwrap();
    let c = base.join("c");
    fs::create_dir(&c).unwrap();
    symlink("../../c", deep.join("up")).unwrap();
    // `..` never goes above `/`.
    let rel_base = base.strip_prefix("/").unwrap();
    symlink(Path::new("/../../..").join(rel_base), base.join("above")).unwrap();

    let result = walk(&deep.join("up").join("new"), euid());
    if !host_trusts(&base) {
        assert!(matches!(result, Err(WalkError::Symlink { .. })), "{result:?}");
        return;
    }
    let walked = result.unwrap();
    assert_eq!(walked.physical, c);
    assert_eq!(walked.missing, vec![OsString::from("new")]);
    assert_eq!(
        walked.chain.last().unwrap().id(),
        FileId::of(&fs::metadata(&c).unwrap())
    );

    let walked = walk(&base.join("above").join("c"), euid()).unwrap();
    assert_eq!(walked.physical, c);
    assert_eq!(walked.missing, Vec::<OsString>::new());
}

#[test]
fn walk_reports_missing_components_and_refuses_files() {
    let (_tmp, base) = base();
    fs::write(base.join("file"), b"x").unwrap();
    let walked = walk(&base.join("m1").join(".").join("m2"), euid()).unwrap();
    assert_eq!(walked.physical, base);
    assert_eq!(walked.missing, vec![OsString::from("m1"), OsString::from("m2")]);
    assert_eq!(
        walked.chain.first().unwrap().id(),
        FileId::of(&fs::metadata("/").unwrap())
    );

    match walk(&base.join("file").join("x"), euid()) {
        Err(WalkError::NotADirectory { at }) => assert_eq!(at, base.join("file")),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        walk(Path::new("relative/x"), euid()),
        Err(WalkError::Io { .. })
    ));
    assert!(matches!(
        walk(&base.join("..").join("x"), euid()),
        Err(WalkError::Io { .. })
    ));
}

#[test]
fn walk_component_swapped_for_symlink_mid_walk_is_refused() {
    // The walk has entered `shared` (world-writable); just before it
    // inspects `d`, the attacker replaces `d` with a link to `victim`.
    let (_tmp, base) = base();
    let shared = base.join("shared");
    fs::create_dir(&shared).unwrap();
    set_mode(&shared, 0o777);
    let victim = base.join("victim");
    fs::create_dir(&victim).unwrap();
    let dir = shared.join("d");
    fs::create_dir(&dir).unwrap();
    // Hook indices count the normal components: those of `base`, then
    // `shared`, then `d`.
    let n = base.components().count() - 1; // index of the `shared` hook
    let (d, v) = (dir.clone(), victim.clone());
    let _guard = set_hook(move |point| {
        if point == Hook::BeforeComponent(n + 1) {
            fs::remove_dir(&d)?;
            symlink(&v, &d)?;
        }
        Ok(())
    });
    let result = walk(&dir.join("x"), euid());
    assert!(
        matches!(&result, Err(WalkError::Symlink { at }) if *at == dir),
        "{result:?}"
    );
    assert_eq!(fs::read_dir(&victim).unwrap().count(), 0);
}

#[test]
fn unlink_if_same_leaves_replaced_entry() {
    let (_tmp, base) = base();
    let (dir, _, _) = walk(&base, euid()).unwrap().into_deepest().unwrap();
    let name = OsStr::new("f");
    let held = create_file_exclusive(&dir, name).unwrap();
    assert_eq!(link_count(&held).unwrap(), 1);
    // Replaced by another file: left alone.
    fs::remove_file(base.join("f")).unwrap();
    fs::write(base.join("f"), b"other").unwrap();
    assert!(!unlink_if_same(&dir, name, &held).unwrap());
    assert_eq!(fs::read(base.join("f")).unwrap(), b"other");
    // Its own entry: removed.
    let own = create_file_exclusive(&dir, OsStr::new("g")).unwrap();
    assert!(unlink_if_same(&dir, OsStr::new("g"), &own).unwrap());
    assert!(!base.join("g").exists());
    // Missing: nothing to do.
    assert!(!unlink_if_same(&dir, OsStr::new("g"), &own).unwrap());
}

#[test]
fn create_file_exclusive_never_follows_or_reuses() {
    let (_tmp, base) = base();
    let (dir, _, _) = walk(&base, euid()).unwrap().into_deepest().unwrap();
    let victim = base.join("victim");
    fs::write(&victim, b"victim").unwrap();
    symlink(&victim, base.join("link")).unwrap();
    symlink(base.join("nowhere"), base.join("dangling")).unwrap();
    for name in ["link", "dangling", "victim"] {
        let err = create_file_exclusive(&dir, OsStr::new(name)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{name}");
    }
    assert_eq!(fs::read(&victim).unwrap(), b"victim");
    assert!(!base.join("nowhere").exists());
    let f = create_file_exclusive(&dir, OsStr::new("new")).unwrap();
    assert_eq!(f.metadata().unwrap().permissions().mode() & 0o077, 0);
}

#[test]
fn remove_dir_if_same_only_removes_own_empty_directory() {
    let (_tmp, base) = base();
    let (parent, _, _) = walk(&base, euid()).unwrap().into_deepest().unwrap();
    assert!(make_dir(&parent, OsStr::new("d")).unwrap());
    let d = open_made_dir(&parent, OsStr::new("d"), euid()).unwrap();
    fs::write(base.join("d").join("x"), b"x").unwrap();
    assert!(!remove_dir_if_same(&parent, OsStr::new("d"), &d).unwrap(), "not empty");
    fs::remove_file(base.join("d").join("x")).unwrap();
    fs::rename(base.join("d"), base.join("moved")).unwrap();
    fs::create_dir(base.join("d")).unwrap();
    assert!(!remove_dir_if_same(&parent, OsStr::new("d"), &d).unwrap(), "replaced");
    assert!(base.join("d").is_dir());
    fs::remove_dir(base.join("d")).unwrap();
    fs::rename(base.join("moved"), base.join("d")).unwrap();
    assert!(remove_dir_if_same(&parent, OsStr::new("d"), &d).unwrap());
    assert!(!base.join("d").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn walk_uses_o_path_for_search_only_directory() {
    let (_tmp, base) = base();
    let search_only = base.join("s");
    let child = search_only.join("child");
    fs::create_dir_all(&child).unwrap();
    set_mode(&search_only, 0o311);
    let result = walk(&child.join("new"), euid());
    let id = FileId::of(&fs::metadata(&search_only).unwrap());
    set_mode(&search_only, 0o700);
    let walked = result.unwrap();
    assert_eq!(walked.physical, child);
    let dir = walked.chain.iter().find(|d| d.id() == id).unwrap();
    if euid() != 0 {
        let flags = rustix::fs::fcntl_getfl(dir).unwrap();
        assert!(flags.contains(OFlags::PATH), "{flags:?}");
    }
}
