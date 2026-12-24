use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};

use super::*;
use crate::hook::set_hook;
use crate::mount::{
    MountFacts, linux_fs_type_is_fuse, linux_fs_type_is_network, macos_fstypename_is_fuse, macos_fstypename_is_network,
    mount_trusted,
};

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
    walk(path, euid()).unwrap().deepest.trusted()
}

fn set_mode(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A test that needs a mount-trusted temporary directory checks the
/// refusal instead and says so on stderr, outside the harness's capture.
fn skipped_untrusted() {
    use std::io::Write as _;
    let _ = writeln!(
        io::stderr(),
        "skipped: temporary directory is not mount-trusted on this host"
    );
}

/// A test that needs a non-root caller returns early as root; say so on
/// stderr, outside the test harness's capture, so a root run is visible.
#[cfg(target_os = "linux")]
fn skipped_as_root() {
    use std::io::Write as _;
    let _ = writeln!(io::stderr(), "skipped: running as root");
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

/// Design 13.7 row 6: the network fact only words `OwnershipNotApplied`;
/// it never changes the trust verdict.
#[test]
fn mount_facts_network_types() {
    // Linux `f_type`: NFS, SMB, CIFS, SMB2, in the integer widths of the
    // architectures (CIFS and SMB2 are above i32::MAX).
    for t in [0x6969_i64, 0x517B, 0xFF53_4D42, 0xFE53_4D42] {
        assert!(linux_fs_type_is_network(t), "{t:#x}");
    }
    assert!(linux_fs_type_is_network(0x6969_u32));
    assert!(linux_fs_type_is_network(0xFF53_4D42_u32));
    for t in [0xEF53_i64, 0x0102_1994, 0x6573_5546, 0x9123_683E, -1] {
        assert!(!linux_fs_type_is_network(t), "{t:#x}");
    }
    // A signed 32-bit `f_type` cannot hold CIFS: it counts as not network.
    assert!(!linux_fs_type_is_network(i32::MIN));

    // macOS `f_fstypename`, exact names.
    for name in [b"nfs".as_slice(), b"smbfs", b"afpfs", b"webdav"] {
        assert!(macos_fstypename_is_network(name), "{name:?}");
    }
    for name in [b"apfs".as_slice(), b"hfs", b"msdos", b"", b"macfuse", b"nfsx", b"smb"] {
        assert!(!macos_fstypename_is_network(name), "{name:?}");
    }

    // Informational only.
    let network = MountFacts {
        network: true,
        ..MountFacts::default()
    };
    assert!(mount_trusted(&network));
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
    // Design 13.6 item 1: owner bits are free (a umask may remove them),
    // group and other bits are not.
    for mode in [0o40700, 0o40500, 0o40300, 0o40000] {
        assert!(made_dir_ok(501, mode, 501, true), "{mode:o}");
    }
    for mode in [0o40750, 0o40705, 0o40770, 0o40755, 0o40777, 0o40710, 0o40701] {
        assert!(!made_dir_ok(501, mode, 501, true), "{mode:o}");
    }
    assert!(!made_dir_ok(502, 0o40700, 501, true), "other owner");
    assert!(!made_dir_ok(0, 0o40700, 501, true), "root-owned");
    // Only the permission bits are compared (design 2.4): a directory made
    // in a setgid parent inherits setgid on Linux and is still ours.
    assert!(made_dir_ok(501, 0o42700, 501, true), "setgid inherited");
    assert!(!made_dir_ok(501, 0o40700, 501, false), "not empty");

    // The real check: a fresh directory passes, the same directory with an
    // entry in it does not.
    let (_tmp, base) = base();
    let parent = walk(&base, euid()).unwrap().deepest;
    assert!(make_dir(&parent, OsStr::new("d")).unwrap());
    assert!(open_made_dir(&parent, OsStr::new("d"), euid()).is_ok());
    // Owner bits removed (as a umask would): accepted and set to 0700 on
    // the opened descriptor. Group or other bits: refused and left alone.
    assert!(make_dir(&parent, OsStr::new("u")).unwrap());
    set_mode(&base.join("u"), 0o500);
    let u = open_made_dir(&parent, OsStr::new("u"), euid()).unwrap();
    assert_eq!(u.mode() & 0o7777, 0o700);
    assert_eq!(fs::metadata(base.join("u")).unwrap().mode() & 0o7777, 0o700);
    assert!(make_dir(&parent, OsStr::new("g")).unwrap());
    set_mode(&base.join("g"), 0o750);
    assert!(matches!(
        open_made_dir(&parent, OsStr::new("g"), euid()),
        Err(OpenError::Changed)
    ));
    assert_eq!(fs::metadata(base.join("g")).unwrap().mode() & 0o7777, 0o750);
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
            Err(WalkError::Symlink { at, .. }) => assert_eq!(at, link),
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
            assert_eq!(walked.deepest.id(), FileId::of(&fs::metadata(&real).unwrap()));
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
            Err(WalkError::Symlink { at, .. }) => assert_eq!(at, link, "{name}"),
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
    assert_eq!(walked.deepest.id(), FileId::of(&fs::metadata(&c).unwrap()));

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
        walked.chain.first().unwrap().id,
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
        matches!(&result, Err(WalkError::Symlink { at, .. }) if *at == dir),
        "{result:?}"
    );
    assert_eq!(fs::read_dir(&victim).unwrap().count(), 0);
}

/// Hook index of the last component of `path` (every component after the
/// root counts, from 0).
fn step_of(path: &Path) -> usize {
    path.components().count() - 2
}

type Entry = (OsString, u32, u32, u64, Vec<u8>);
type DirState = (u32, u32, i64, i64, Vec<Entry>);

/// Everything observable about a directory and its direct entries: its own
/// mode, owner and modification time, and each entry's name, kind, size,
/// mode, owner and (for files) content. An entry added and removed again
/// still changes the modification time.
fn dir_state(dir: &Path) -> DirState {
    let meta = fs::symlink_metadata(dir).unwrap();
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            let m = fs::symlink_metadata(e.path()).unwrap();
            let content = if m.is_file() {
                fs::read(e.path()).unwrap()
            } else {
                Vec::new()
            };
            (e.file_name(), m.mode(), m.uid(), m.size(), content)
        })
        .collect();
    entries.sort();
    (meta.mode(), meta.uid(), meta.mtime(), meta.mtime_nsec(), entries)
}

/// Replace the directory `dir` with a symbolic link to `victim`, keeping the
/// directory at `store`.
fn replace_with_link(dir: &Path, store: &Path, victim: &Path) -> io::Result<()> {
    fs::rename(dir, store)?;
    symlink(victim, dir)
}

#[test]
fn walk_dir_swapped_for_symlink_after_inspection_is_refused() {
    // `statat` saw a real directory; before `openat` the attacker replaces
    // it with a link to `victim`. Only `O_NOFOLLOW` on the open stops the
    // walk from entering `victim`. The victim is an empty `0700` directory
    // of the test user, which passes every other check if it is reached.
    let (_tmp, base) = base();
    let shared = base.join("shared");
    fs::create_dir(&shared).unwrap();
    set_mode(&shared, 0o777);
    let victim = base.join("victim");
    fs::create_dir(&victim).unwrap();
    set_mode(&victim, 0o700);
    let victim_before = dir_state(&victim);

    // (directory swapped, walked path): a component in the trusted base and
    // in the untrusted `shared`, each in the middle of the walk and as its
    // final component.
    let cases = [
        (base.join("t1"), base.join("t1").join("x")),
        (base.join("t2"), base.join("t2")),
        (shared.join("u1"), shared.join("u1").join("x")),
        (shared.join("u2"), shared.join("u2")),
    ];
    for (dir, walked) in &cases {
        fs::create_dir(dir).unwrap();
        let parent = dir.parent().unwrap().to_path_buf();
        let store = parent.join("store");
        let step = step_of(dir);
        let (d, s, v) = (dir.clone(), store.clone(), victim.clone());
        let guard = set_hook(move |point| {
            if point == Hook::BeforeOpen(step) {
                replace_with_link(&d, &s, &v)?;
            }
            Ok(())
        });
        let result = walk(walked, euid());
        drop(guard);
        assert!(
            matches!(&result, Err(WalkError::Changed { at }) if at == dir),
            "{}: {result:?}",
            walked.display()
        );
        assert_eq!(dir_state(&victim), victim_before, "{}", walked.display());
        // The attacker's link and the moved directory stay as they are.
        assert_eq!(fs::read_link(dir).unwrap(), victim);
        assert_eq!(fs::read_dir(&store).unwrap().count(), 0);
        fs::remove_file(dir).unwrap();
        fs::remove_dir(&store).unwrap();
    }
}

#[cfg(target_os = "linux")]
#[test]
fn walk_search_only_dir_swapped_before_o_path_retry_is_refused() {
    // Linux `O_PATH` retry: the first open of the search-only directory
    // fails with `EACCES`; before the retry the attacker replaces it with a
    // link to `victim`. Root never gets `EACCES`, so the retry is not taken.
    if euid() == 0 {
        skipped_as_root();
        return;
    }
    let (_tmp, base) = base();
    let victim = base.join("victim");
    fs::create_dir(&victim).unwrap();
    set_mode(&victim, 0o700);
    let victim_before = dir_state(&victim);
    let dir = base.join("s");
    fs::create_dir(&dir).unwrap();
    set_mode(&dir, 0o311);
    let store = base.join("store");
    let (d, s, v) = (dir.clone(), store.clone(), victim.clone());
    let mut hits = 0usize;
    let guard = set_hook(move |point| {
        if point == Hook::BeforePathRetry {
            hits += 1;
            if hits == 1 {
                replace_with_link(&d, &s, &v)?;
            }
        }
        Ok(())
    });
    let result = walk(&dir.join("x"), euid());
    drop(guard);
    set_mode(&store, 0o700);
    assert!(
        matches!(&result, Err(WalkError::Changed { at }) if *at == dir),
        "{result:?}"
    );
    assert_eq!(dir_state(&victim), victim_before);
    assert_eq!(fs::read_link(&dir).unwrap(), victim);
    assert_eq!(fs::read_dir(&store).unwrap().count(), 0);
}

#[test]
fn unlink_if_same_leaves_replaced_entry() {
    let (_tmp, base) = base();
    let dir = walk(&base, euid()).unwrap().deepest;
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
    let dir = walk(&base, euid()).unwrap().deepest;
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
fn rename_within_noreplace_never_replaces() {
    let (_tmp, base) = base();
    let dir = walk(&base, euid()).unwrap().deepest;
    fs::write(base.join("a"), b"a").unwrap();
    fs::write(base.join("taken"), b"taken").unwrap();
    symlink(base.join("nowhere"), base.join("dangling")).unwrap();
    for name in ["taken", "dangling"] {
        let err = rename_within_noreplace(&dir, OsStr::new("a"), OsStr::new(name)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{name}");
    }
    assert_eq!(fs::read(base.join("taken")).unwrap(), b"taken");
    assert!(!base.join("nowhere").exists());
    rename_within_noreplace(&dir, OsStr::new("a"), OsStr::new("b")).unwrap();
    assert!(!base.join("a").exists());
    assert_eq!(fs::read(base.join("b")).unwrap(), b"a");
}

#[test]
fn remove_dir_if_same_only_removes_own_empty_directory() {
    let (_tmp, base) = base();
    let parent = walk(&base, euid()).unwrap().deepest;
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
    // Root never gets `EACCES`, so the `O_PATH` retry is not taken.
    if euid() == 0 {
        skipped_as_root();
        return;
    }
    let (_tmp, base) = base();
    let search_only = base.join("s");
    let child = search_only.join("child");
    fs::create_dir_all(&child).unwrap();
    set_mode(&search_only, 0o311);
    let id = FileId::of(&fs::metadata(&search_only).unwrap());
    // Through the search-only directory, and ending on it (the only
    // descriptor a walk returns is the deepest one).
    let through = walk(&child.join("new"), euid());
    let on = walk(&search_only.join("new"), euid());
    set_mode(&search_only, 0o700);
    let through = through.unwrap();
    assert_eq!(through.physical, child);
    assert!(through.chain.iter().any(|d| d.id == id));
    let on = on.unwrap();
    assert_eq!(on.deepest.id(), id);
    let flags = rustix::fs::fcntl_getfl(&on.deepest).unwrap();
    assert!(flags.contains(OFlags::PATH), "{flags:?}");
}

/// Environment marker of a test re-executed in a child process.
const CHILD_ENV: &str = "PRX_SD_SAFEFS_TEST_CHILD";

/// Run the ignored test `name` of this module in a child process of this
/// test binary (so that process-wide settings such as the descriptor limit
/// never reach the harness process), and assert that it ran and passed.
fn run_child(name: &str) {
    let module = module_path!();
    let in_crate = module.split_once("::").map_or(module, |(_, rest)| rest);
    let full = format!("{in_crate}::{name}");
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([full.as_str(), "--exact", "--ignored", "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "child {full} failed:\n{stdout}\n{stderr}");
    assert!(
        stdout.contains("test result: ok. 1 passed"),
        "child {full} did not run:\n{stdout}\n{stderr}"
    );
}

/// Lower the soft descriptor limit of this (child) process to `limit` and
/// check that it bites.
fn lower_fd_limit(limit: u64) {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    let current = getrlimit(Resource::Nofile);
    setrlimit(
        Resource::Nofile,
        Rlimit {
            current: Some(limit),
            maximum: current.maximum,
        },
    )
    .unwrap();
    let probe: Vec<_> = (0..limit).map_while(|_| File::open("/").ok()).collect();
    let opened = probe.len();
    drop(probe);
    assert!(
        opened < usize::try_from(limit).unwrap(),
        "descriptor limit not in force"
    );
}

const DEPTH: usize = 300;

#[test]
fn walk_descriptor_count_independent_of_depth() {
    let _guard = crate::test_sync::ForkFlockGuard::lock();
    run_child("child_walk_deep_tree_under_low_fd_limit");
}

#[test]
#[ignore = "run as a child process by walk_descriptor_count_independent_of_depth"]
fn child_walk_deep_tree_under_low_fd_limit() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    lower_fd_limit(32);
    let (_tmp, base) = base();
    // A tree of `DEPTH` levels built through descriptors, one held at a
    // time; `e` at level DEPTH - 3, and at the bottom a link whose target
    // climbs three levels to it.
    let mut cur = walk(&base, euid()).unwrap().deepest;
    let mut deep = base.clone();
    let mut e_id = None;
    for level in 1..=DEPTH {
        assert!(make_dir(&cur, OsStr::new("d")).unwrap());
        cur = open_existing_dir(&cur, OsStr::new("d"), euid()).unwrap();
        deep.push("d");
        if level == DEPTH - 3 {
            assert!(make_dir(&cur, OsStr::new("e")).unwrap());
            e_id = Some(open_existing_dir(&cur, OsStr::new("e"), euid()).unwrap().id());
        }
    }
    rustix::fs::symlinkat("../../../e", &cur, "up").unwrap();

    let walked = walk(&deep.join("new"), euid()).unwrap();
    assert_eq!(walked.physical, deep);
    assert_eq!(walked.missing, vec![OsString::from("new")]);
    assert_eq!(walked.deepest.id(), cur.id());
    assert_eq!(walked.chain.len(), base.components().count() + DEPTH);
    drop(walked);

    let result = walk(&deep.join("up").join("new"), euid());
    if host_trusts(&base) {
        let walked = result.unwrap();
        let mut expected = base;
        expected.extend(std::iter::repeat_n("d", DEPTH - 3));
        expected.push("e");
        assert_eq!(walked.physical, expected);
        assert_eq!(walked.missing, vec![OsString::from("new")]);
        assert_eq!(Some(walked.deepest.id()), e_id);
    } else {
        assert!(matches!(result, Err(WalkError::Symlink { .. })), "{result:?}");
    }
}

/// `base/a/b/up -> ../c` with `base/a/c`, and a victim directory that also
/// holds a `c`. Returns (a, b, c in a, victim).
fn dotdot_layout(base: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let a = base.join("a");
    let b = a.join("b");
    let c = a.join("c");
    let victim = base.join("victim");
    for d in [&b, &c, &victim.join("c")] {
        fs::create_dir_all(d).unwrap();
    }
    symlink("../c", b.join("up")).unwrap();
    (a, b, c, victim)
}

#[test]
fn walk_dotdot_in_link_target_returns_to_recorded_parent() {
    let (_tmp, base) = base();
    let (a, b, c, _victim) = dotdot_layout(&base);
    let result = walk(&b.join("up").join("new"), euid());
    if !host_trusts(&base) {
        assert!(matches!(result, Err(WalkError::Symlink { .. })), "{result:?}");
        return;
    }
    let walked = result.unwrap();
    assert_eq!(walked.physical, c);
    assert_eq!(walked.missing, vec![OsString::from("new")]);
    assert_eq!(walked.deepest.id(), FileId::of(&fs::metadata(&c).unwrap()));
    // The chain ends `.., a, c`: `b` was popped by the `..`.
    let ids: Vec<FileId> = walked.chain.iter().rev().take(2).map(|d| d.id).collect();
    assert_eq!(
        ids,
        vec![
            FileId::of(&fs::metadata(&c).unwrap()),
            FileId::of(&fs::metadata(&a).unwrap())
        ]
    );
}

#[test]
fn walk_dotdot_in_link_target_refuses_moved_parent() {
    // Just before the `..` of the link target is taken, the directory
    // holding the link is moved into `victim`. Its `..` is now `victim`,
    // not the recorded `a`: refused, never continued into `victim/c`.
    let (_tmp, base) = base();
    if !host_trusts(&base) {
        // Links are not followed here at all; the control test covers it.
        skipped_untrusted();
        return;
    }
    let (a, b, _c, victim) = dotdot_layout(&base);
    let victim_before = dir_state(&victim);
    let victim_c_before = dir_state(&victim.join("c"));
    let (from, to) = (b.clone(), victim.join("b"));
    let mut hits = 0usize;
    let guard = set_hook(move |point| {
        if let Hook::BeforeDotDot(_) = point {
            hits += 1;
            if hits == 1 {
                fs::rename(&from, &to)?;
            }
        }
        Ok(())
    });
    let result = walk(&b.join("up").join("new"), euid());
    drop(guard);
    assert!(
        matches!(&result, Err(WalkError::Changed { at }) if *at == a),
        "{result:?}"
    );
    // Only the move itself changed `victim`; nothing below it was touched.
    fs::rename(victim.join("b"), &b).unwrap();
    assert_eq!(dir_state(&victim.join("c")), victim_c_before);
    assert_eq!(dir_state(&victim).4, victim_before.4);
}

#[test]
fn accepted_dir_check_rejects_other_device_deny_identity_foreign_owner_and_group_write() {
    let parent = DirInfo {
        id: FileId { dev: 7, ino: 1 },
        uid: 1000,
        gid: 1000,
        mode: 0o40755,
        mount_trusted: true,
        trusted: true,
    };
    let ok = DirInfo {
        id: FileId { dev: 7, ino: 2 },
        uid: 1000,
        mode: 0o40700,
        ..parent
    };
    assert_eq!(accepted_dir_check(&parent, &ok, 1000, false), Ok(()));
    assert_eq!(
        accepted_dir_check(&parent, &DirInfo { mode: 0o40755, ..ok }, 1000, false),
        Ok(()),
        "0755 is not writable by others"
    );
    // Each property alone.
    let other_dev = DirInfo {
        id: FileId { dev: 8, ino: 2 },
        ..ok
    };
    assert_eq!(
        accepted_dir_check(&parent, &other_dev, 1000, false),
        Err(AcceptMismatch::OtherDevice)
    );
    assert_eq!(
        accepted_dir_check(&parent, &ok, 1000, true),
        Err(AcceptMismatch::DenyIdentity)
    );
    for uid in [0, 1001, 65534] {
        assert_eq!(
            accepted_dir_check(&parent, &DirInfo { uid, ..ok }, 1000, false),
            Err(AcceptMismatch::ForeignOwner),
            "{uid}"
        );
    }
    // The owner compared is the policy's, not the caller's (1e-3 plan owner).
    assert_eq!(accepted_dir_check(&parent, &DirInfo { uid: 0, ..ok }, 0, false), Ok(()));
    for mode in [0o40770, 0o40707, 0o40777, 0o41777, 0o40720, 0o40702] {
        assert_eq!(
            accepted_dir_check(&parent, &DirInfo { mode, ..ok }, 1000, false),
            Err(AcceptMismatch::WritableByOthers),
            "{mode:o}"
        );
    }
}

#[test]
fn walk_symlink_error_carries_reason_owner_target_and_resolution() {
    let (_tmp, base) = base();
    let trusted = host_trusts(&base);
    // A link in a world-writable directory owned by the test user.
    let shared = base.join("shared");
    fs::create_dir(&shared).unwrap();
    set_mode(&shared, 0o777);
    symlink("../real/./sub", shared.join("link")).unwrap();
    match walk(&shared.join("link").join("x").join("y"), euid()) {
        Err(WalkError::Symlink { at, reason, link }) => {
            assert_eq!(at, shared.join("link"));
            let expected = if trusted {
                SymlinkReason::WritableByOthers
            } else {
                SymlinkReason::UntrustedMount
            };
            assert_eq!(reason, expected);
            assert_eq!(
                link,
                Some(LinkInfo {
                    owner: euid(),
                    target: PathBuf::from("../real/./sub"),
                    resolved: Some(base.join("real").join("sub").join("x").join("y")),
                })
            );
        }
        other => panic!("{other:?}"),
    }
    // An absolute target replaces the directory; `..` never above `/`.
    symlink("/../../tmp", shared.join("abs")).unwrap();
    match walk(&shared.join("abs").join("x"), euid()) {
        Err(WalkError::Symlink { link: Some(info), .. }) => {
            assert_eq!(info.resolved, Some(PathBuf::from("/tmp/x")));
        }
        other => panic!("{other:?}"),
    }
    if !trusted {
        return;
    }
    // A dangling link in a trusted directory: followed, then refused.
    symlink("missing/deeper", base.join("dangling")).unwrap();
    match walk(&base.join("dangling").join("x"), euid()) {
        Err(WalkError::Symlink { at, reason, link }) => {
            assert_eq!(at, base.join("dangling"));
            assert_eq!(reason, SymlinkReason::Dangling);
            let link = link.unwrap();
            assert_eq!(link.owner, euid());
            assert_eq!(link.target, PathBuf::from("missing/deeper"));
            assert_eq!(link.resolved, Some(base.join("missing").join("deeper").join("x")));
        }
        other => panic!("{other:?}"),
    }
    // A link refused below another link's target: the remaining components
    // come from that link, so there is no resolution.
    let real = base.join("real");
    fs::create_dir(&real).unwrap();
    set_mode(&real, 0o777);
    symlink("elsewhere", real.join("inner")).unwrap();
    symlink("real/inner/z", base.join("outer")).unwrap();
    match walk(&base.join("outer"), euid()) {
        Err(WalkError::Symlink { at, reason, link }) => {
            assert_eq!(at, real.join("inner"));
            assert_eq!(reason, SymlinkReason::WritableByOthers);
            assert_eq!(link.unwrap().resolved, None);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn walk_symlink_reason_order() {
    // First reason that applies: mount, then owner, then mode.
    assert_eq!(
        untrusted_reason(1001, 0o40777, false, 1000),
        Some(SymlinkReason::UntrustedMount)
    );
    assert_eq!(
        untrusted_reason(1001, 0o40777, true, 1000),
        Some(SymlinkReason::UntrustedOwner)
    );
    assert_eq!(
        untrusted_reason(0, 0o41777, true, 1000),
        Some(SymlinkReason::WritableByOthers)
    );
    assert_eq!(untrusted_reason(1000, 0o40700, true, 1000), None);
    assert_eq!(untrusted_reason(0, 0o40755, true, 1000), None);
}

#[cfg(target_os = "linux")]
#[test]
fn walk_dotdot_reopen_uses_o_path_for_search_only_parent() {
    // `base/s` is search-only (`0311`); `s/a/up -> ../b`. The `..` reopen
    // from `a` gets `EACCES` on the read open of `s` and must retry with
    // `O_PATH`, then pass the identity check, and continue into `s/b`.
    if euid() == 0 {
        skipped_as_root();
        return;
    }
    let (_tmp, base) = base();
    let s = base.join("s");
    let a = s.join("a");
    let b = s.join("b");
    fs::create_dir_all(&a).unwrap();
    fs::create_dir(&b).unwrap();
    symlink("../b", a.join("up")).unwrap();
    set_mode(&s, 0o311);
    let retries = std::rc::Rc::new(std::cell::Cell::new(0usize));
    let counter = std::rc::Rc::clone(&retries);
    let guard = set_hook(move |point| {
        if point == Hook::BeforePathRetry {
            counter.set(counter.get() + 1);
        }
        Ok(())
    });
    let result = walk(&a.join("up").join("new"), euid());
    drop(guard);
    set_mode(&s, 0o700);
    if !host_trusts(&base) {
        assert!(matches!(result, Err(WalkError::Symlink { .. })), "{result:?}");
        skipped_untrusted();
        return;
    }
    let walked = result.unwrap();
    assert_eq!(walked.physical, b);
    assert_eq!(walked.deepest.id(), FileId::of(&fs::metadata(&b).unwrap()));
    // One retry descending into `s`, one for the `..` reopen of `s`.
    assert_eq!(retries.get(), 2);
}

#[test]
fn stamp_from_statat_equals_stamp_from_metadata() {
    let (_tmp, base) = base();
    fs::write(base.join("f"), b"content").unwrap();
    fs::create_dir(base.join("d")).unwrap();
    symlink(base.join("f"), base.join("l")).unwrap();
    let walked = walk(&base, euid()).unwrap();
    for (name, kind) in [
        ("f", EntryKind::RegularFile),
        ("d", EntryKind::Directory),
        ("l", EntryKind::Symlink),
    ] {
        let facts = entry_facts(&walked.deepest, OsStr::new(name)).unwrap().unwrap();
        let meta = fs::symlink_metadata(base.join(name)).unwrap();
        assert_eq!(facts.kind, kind, "{name}");
        assert_eq!(Some(facts.stamp), crate::FileStamp::of(&meta), "{name}");
        assert_eq!(facts.nlink, std::os::unix::fs::MetadataExt::nlink(&meta), "{name}");
        // Owner and mode of the entry itself (P008 design 16.4).
        assert_eq!(facts.uid, std::os::unix::fs::MetadataExt::uid(&meta), "{name}");
        assert_eq!(facts.mode, std::os::unix::fs::MetadataExt::mode(&meta), "{name}");
    }
    // The stamp of the opened descriptor equals the entry's.
    let file = open_file_nofollow(&walked.deepest, OsStr::new("f")).unwrap();
    let facts = entry_facts(&walked.deepest, OsStr::new("f")).unwrap().unwrap();
    assert_eq!(crate::FileStamp::of(&file.metadata().unwrap()), Some(facts.stamp));
    assert_eq!(entry_facts(&walked.deepest, OsStr::new("missing")).unwrap(), None);
}

#[test]
fn open_file_nofollow_refuses_link_and_opens_fifo_without_blocking() {
    let (_tmp, base) = base();
    fs::write(base.join("f"), b"content").unwrap();
    symlink(base.join("f"), base.join("l")).unwrap();
    let status = {
        let _guard = crate::test_sync::ForkFlockGuard::lock();
        std::process::Command::new("mkfifo")
            .arg(base.join("fifo"))
            .status()
            .unwrap()
    };
    assert!(status.success());
    let (tx, rx) = std::sync::mpsc::channel();
    let dir_path = base;
    std::thread::spawn(move || {
        let dir = walk(&dir_path, effective_uid()).unwrap().deepest;
        let link = matches!(open_file_nofollow(&dir, OsStr::new("l")), Err(OpenFileError::Symlink));
        let missing = matches!(
            open_file_nofollow(&dir, OsStr::new("none")),
            Err(OpenFileError::Missing)
        );
        let fifo = open_file_nofollow(&dir, OsStr::new("fifo"))
            .map(|f| std::os::unix::fs::FileTypeExt::is_fifo(&f.metadata().unwrap().file_type()));
        let _ = tx.send((link, missing, fifo.ok()));
    });
    let (link, missing, fifo) = rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("open of a FIFO blocked");
    assert!(link, "a link at the name is refused");
    assert!(missing);
    assert_eq!(
        fifo,
        Some(true),
        "the FIFO is opened without blocking; the caller checks its type"
    );
}

#[test]
fn list_names_reads_through_the_descriptor() {
    let (_tmp, base) = base();
    fs::create_dir(base.join("d")).unwrap();
    fs::write(base.join("d").join("a"), b"").unwrap();
    fs::write(base.join("d").join("b"), b"").unwrap();
    let dir = walk(&base.join("d"), euid()).unwrap().deepest;
    // The path now names another directory; the listing still comes from
    // the held one.
    fs::rename(base.join("d"), base.join("moved")).unwrap();
    fs::create_dir(base.join("d")).unwrap();
    fs::write(base.join("d").join("decoy"), b"").unwrap();
    let mut names = list_names(&dir).unwrap();
    names.sort();
    assert_eq!(names, vec![OsString::from("a"), OsString::from("b")]);
}

#[test]
fn list_names_limited_stops_past_the_bound() {
    let (_tmp, base) = base();
    fs::create_dir(base.join("d")).unwrap();
    for i in 0..5 {
        fs::write(base.join("d").join(format!("n{i}")), b"").unwrap();
    }
    let dir = walk(&base.join("d"), euid()).unwrap().deepest;
    let (names, more) = list_names_limited(&dir, 3).unwrap();
    assert_eq!((names.len(), more), (3, true));
    assert!(names.iter().all(|n| n.to_string_lossy().starts_with('n')), "no . or ..");
    let (names, more) = list_names_limited(&dir, 5).unwrap();
    assert_eq!((names.len(), more), (5, false), "exactly the bound is complete");
    let (names, more) = list_names_limited(&dir, 0).unwrap();
    assert_eq!((names.len(), more), (0, true));
    assert_eq!(list_names(&dir).unwrap().len(), 5);
}

#[test]
fn sync_dir_durable_syncs_and_reports_an_injected_error() {
    let (_tmp, base) = base();
    let dir = walk(&base, euid()).unwrap().deepest;
    sync_dir_durable(&dir).unwrap();
    let _guard = set_hook(|point| {
        if point == Hook::BeforeDurableSync {
            Err(io::Error::other("injected sync failure"))
        } else {
            Ok(())
        }
    });
    let err = sync_dir_durable(&dir).unwrap_err();
    assert_eq!(err.to_string(), "injected sync failure");
}

#[test]
fn lock_dir_exclusive_excludes_a_second_locker_until_dropped() {
    let _guard = crate::test_sync::ForkFlockGuard::lock();
    let (_tmp, base) = base();
    let dir = walk(&base, euid()).unwrap().deepest;
    let held = lock_dir_exclusive(&dir).unwrap();
    // A second descriptor of the same directory cannot take the lock.
    let other = rustix::fs::openat(
        &dir,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    assert_eq!(
        rustix::fs::flock(&other, rustix::fs::FlockOperation::NonBlockingLockExclusive),
        Err(Errno::WOULDBLOCK)
    );
    drop(held);
    rustix::fs::flock(&other, rustix::fs::FlockOperation::NonBlockingLockExclusive).unwrap();
}

#[test]
fn lock_unavailable_classifies_only_missing_lock_support() {
    for errno in [Errno::NOLCK, Errno::NOTSUP, Errno::OPNOTSUPP, Errno::BADF] {
        assert!(lock_unavailable(&io::Error::from(errno)), "{errno:?}");
    }
    for errno in [Errno::ACCESS, Errno::INTR, Errno::IO] {
        assert!(!lock_unavailable(&io::Error::from(errno)), "{errno:?}");
    }
}
