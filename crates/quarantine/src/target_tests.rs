//! Restore race tests with deterministic hooks (P002 batch 1e design 8.1).
//!
//! The "attacker" runs synchronously at a fixed point of the restore through
//! `prx_sd_safefs::hook`. A protected location is modelled by a `victim/`
//! directory holding a canary; the property asserted is S1: `victim/` is
//! unchanged afterwards and the payload exists at most in the walked
//! directory. An attacker-writable directory is modelled by a world-writable
//! `shared/` directory, which the walker does not trust.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

use prx_sd_safefs::hook::set_hook;

use super::*;
use crate::deny::{DenyList, deny_list};

const PAYLOAD: &[u8] = b"restored payload";

struct Fixture {
    _tmp: tempfile::TempDir,
    /// Physical path of the temporary directory.
    base: PathBuf,
    /// World-writable directory: links in it are never followed.
    shared: PathBuf,
    /// The protected location, with a canary file.
    victim: PathBuf,
}

fn fixture() -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let shared = base.join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    let victim = base.join("victim");
    fs::create_dir(&victim).unwrap();
    fs::write(victim.join("canary"), b"canary").unwrap();
    Fixture {
        _tmp: tmp,
        base,
        shared,
        victim,
    }
}

/// Every entry under `dir`: files with their content, links with their
/// target, directories as `None`.
fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            let value = if meta.file_type().is_symlink() {
                Some(fs::read_link(&path).unwrap().into_os_string().into_encoded_bytes())
            } else if meta.is_dir() {
                stack.push(path.clone());
                None
            } else {
                Some(fs::read(&path).unwrap())
            };
            out.insert(path, value);
        }
    }
    out
}

/// A second protected location that looks like a directory this restore
/// made: empty, mode `0700`, owned by the test user. If a link to it were
/// ever followed, the "is it ours" checks after `mkdirat` would accept it,
/// so only `O_NOFOLLOW` keeps a restore out of it.
fn lookalike(f: &Fixture) -> PathBuf {
    let dir = f.base.join("lookalike");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

type State = (BTreeMap<PathBuf, Option<Vec<u8>>>, u32, u32, i64, i64);

/// [`snapshot`] plus the directory's own mode, owner and modification time,
/// so that an entry added and removed again is still seen.
fn state(dir: &Path) -> State {
    let meta = fs::symlink_metadata(dir).unwrap();
    (snapshot(dir), meta.mode(), meta.uid(), meta.mtime(), meta.mtime_nsec())
}

/// Hook index of the last component of `path` in the walk of a restore
/// target's parent (every component after the root counts, from 0).
fn step_of(path: &Path) -> usize {
    path.components().count() - 2
}

fn request(overwrite: bool) -> Request<'static> {
    Request {
        euid: fsat::effective_uid(),
        deny: deny_list(),
        overwrite,
    }
}

fn restore(to: &Path, overwrite: bool) -> Result<RestoreReport> {
    let resolved = resolve(to, &request(overwrite))?;
    write(resolved, PAYLOAD)
}

fn denial(result: Result<RestoreReport>) -> RestoreDenied {
    let err = result.unwrap_err();
    err.downcast_ref::<RestoreDenied>()
        .cloned()
        .unwrap_or_else(|| panic!("expected a RestoreDenied refusal, got: {err:#}"))
}

/// Whether the host trusts directories under `path` (see the safefs tests).
fn host_trusts(path: &Path) -> bool {
    fsat::walk(path, fsat::effective_uid())
        .unwrap()
        .chain
        .last()
        .unwrap()
        .trusted()
}

fn temp_names(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.to_string_lossy().contains(".prx-sd-restore-"))
        .collect()
}

#[test]
fn resolve_refuses_relative_path_before_touching_the_filesystem() {
    for rel in ["notes.txt", "sub/notes.txt", "./notes.txt"] {
        let err = resolve(Path::new(rel), &request(false)).unwrap_err();
        assert_eq!(
            err.downcast_ref::<RestoreDenied>(),
            Some(&RestoreDenied::RelativePath {
                path: PathBuf::from(rel)
            })
        );
    }
}

#[test]
fn restore_parent_swapped_after_resolve_never_reaches_victim() {
    let f = fixture();
    let parent = f.shared.join("parent");
    fs::create_dir(&parent).unwrap();
    let moved = f.shared.join("moved");
    let before = snapshot(&f.victim);
    let (p, m, v) = (parent.clone(), moved.clone(), f.victim.clone());
    let _guard = set_hook(move |point| {
        if point == Hook::AfterResolve {
            fs::rename(&p, &m)?;
            symlink(&v, &p)?;
        }
        Ok(())
    });
    let report = restore(&parent.join("file"), false).unwrap();
    // The file lands in the directory object that was walked, at its new
    // location; the report names the path seen at walk time (design 2.4).
    assert_eq!(report.path, parent.join("file"));
    assert_eq!(fs::read(moved.join("file")).unwrap(), PAYLOAD);
    assert_eq!(snapshot(&f.victim), before);
}

/// Swap `parent` between a real directory and a link to the victim.
fn swap(parent: &Path, store: &Path, victim: &Path) -> io::Result<()> {
    if fs::symlink_metadata(parent)?.file_type().is_symlink() {
        fs::remove_file(parent)?;
        fs::rename(store, parent)
    } else {
        fs::rename(parent, store)?;
        symlink(victim, parent)
    }
}

#[test]
fn restore_alternating_parent_swaps_never_reach_victim() {
    let f = fixture();
    let parent = f.shared.join("parent");
    let store = f.shared.join("store");
    let before = snapshot(&f.victim);
    let mut outcomes = (0usize, 0usize);
    for target in [parent.join("file"), parent.join("sub").join("file")] {
        for period in 1..=3usize {
            for phase in 0..period {
                fs::create_dir(&parent).unwrap();
                let (p, s, v) = (parent.clone(), store.clone(), f.victim.clone());
                let mut calls = 0usize;
                let guard = set_hook(move |point| {
                    let Hook::BeforeComponent(_) = point else { return Ok(()) };
                    calls += 1;
                    if (calls - 1) % period == phase {
                        swap(&p, &s, &v)
                    } else {
                        Ok(())
                    }
                });
                let result = restore(&target, false);
                drop(guard);
                // Wherever the real directory is now, the file may only be
                // there; the victim never changes.
                let real = if fs::symlink_metadata(&parent).unwrap().file_type().is_symlink() {
                    store.clone()
                } else {
                    parent.clone()
                };
                match result {
                    Ok(report) => {
                        outcomes.0 += 1;
                        let below = report.path.strip_prefix(&parent).unwrap();
                        assert_eq!(fs::read(real.join(below)).unwrap(), PAYLOAD);
                    }
                    Err(err) => {
                        outcomes.1 += 1;
                        assert!(err.downcast_ref::<RestoreDenied>().is_some(), "{err:#}");
                    }
                }
                assert_eq!(snapshot(&f.victim), before, "period {period}, phase {phase}");
                if real == store {
                    fs::remove_file(&parent).unwrap();
                }
                fs::remove_dir_all(&real).unwrap();
            }
        }
    }
    // Both outcomes occur, so the swaps did hit the walk.
    assert!(outcomes.0 > 0 && outcomes.1 > 0, "{outcomes:?}");
}

#[test]
fn restore_missing_dir_replaced_by_symlink_is_refused() {
    // The directory this restore just created is replaced by a link between
    // `mkdirat` and the open. The lookalike victim passes the owner, mode
    // and emptiness checks, so only `O_NOFOLLOW` refuses it.
    let f = fixture();
    let lookalike = lookalike(&f);
    for (i, victim) in [f.victim.clone(), lookalike].iter().enumerate() {
        let new = f.shared.join(format!("new{i}"));
        let before = state(victim);
        let (n, v) = (new.clone(), victim.clone());
        let guard = set_hook(move |point| {
            if point == Hook::AfterMkdir(0) {
                fs::remove_dir(&n)?;
                symlink(&v, &n)?;
            }
            Ok(())
        });
        let reason = denial(restore(&new.join("file"), false));
        drop(guard);
        assert_eq!(reason, RestoreDenied::TargetChanged { path: new.clone() });
        assert_eq!(state(victim), before, "{}", victim.display());
        // Not ours: left in place.
        assert_eq!(fs::read_link(&new).unwrap(), *victim);
    }
}

#[test]
fn restore_dir_swapped_for_symlink_between_inspection_and_open_is_refused() {
    // The walk of the parent inspected a real directory; before it opens it,
    // the directory is replaced by a link to the victim. Cases: a directory
    // in the untrusted `shared` and one in the trusted base, each as the
    // deepest existing directory and with a missing directory below it.
    let f = fixture();
    let lookalike = lookalike(&f);
    for victim in [f.victim.clone(), lookalike] {
        for (i, (parent, below)) in [
            (f.shared.clone(), PathBuf::from("file")),
            (f.shared.clone(), Path::new("sub").join("file")),
            (f.base.clone(), PathBuf::from("file")),
            (f.base.clone(), Path::new("sub").join("file")),
        ]
        .into_iter()
        .enumerate()
        {
            let dir = parent.join(format!("d{i}"));
            fs::create_dir(&dir).unwrap();
            let store = parent.join(format!("store{i}"));
            let before = state(&victim);
            let step = step_of(&dir);
            let (d, s, v) = (dir.clone(), store.clone(), victim.clone());
            let guard = set_hook(move |point| {
                if point == Hook::BeforeOpen(step) {
                    fs::rename(&d, &s)?;
                    symlink(&v, &d)?;
                }
                Ok(())
            });
            let reason = denial(restore(&dir.join(&below), false));
            drop(guard);
            assert_eq!(reason, RestoreDenied::TargetChanged { path: dir.clone() });
            assert_eq!(state(&victim), before, "{}", dir.join(&below).display());
            assert_eq!(fs::read_link(&dir).unwrap(), victim);
            assert_eq!(fs::read_dir(&store).unwrap().count(), 0, "nothing created");
            fs::remove_file(&dir).unwrap();
            fs::remove_dir(&store).unwrap();
        }
    }
}

#[test]
fn restore_missing_dir_planted_as_symlink_before_mkdir_is_refused() {
    // After resolve, the attacker puts a link to the victim at the name of a
    // missing directory: `mkdirat` reports `EEXIST`, and the open of the
    // existing entry must refuse the link. An existing directory is accepted
    // whatever its owner and mode, so this holds for any victim.
    let f = fixture();
    let lookalike = lookalike(&f);
    for victim in [f.victim.clone(), lookalike] {
        for below in [PathBuf::from("file"), Path::new("sub").join("file")] {
            let new = f.shared.join("new");
            let before = state(&victim);
            let shared_before = snapshot(&f.shared);
            let (n, v) = (new.clone(), victim.clone());
            let mut hits = 0usize;
            let guard = set_hook(move |point| {
                if point == Hook::AfterResolve {
                    symlink(&v, &n)?;
                }
                if point == Hook::AfterMkdir(0) {
                    hits += 1;
                    if !fs::symlink_metadata(&n)?.file_type().is_symlink() || hits > 1 {
                        return Err(io::Error::other("mkdirat did not find the planted link"));
                    }
                }
                Ok(())
            });
            let reason = denial(restore(&new.join(&below), false));
            drop(guard);
            assert_eq!(reason, RestoreDenied::TargetChanged { path: new.clone() });
            assert_eq!(state(&victim), before, "{}", new.join(&below).display());
            // The link stays, and nothing else changed in `shared`.
            assert_eq!(fs::read_link(&new).unwrap(), victim);
            fs::remove_file(&new).unwrap();
            assert_eq!(snapshot(&f.shared), shared_before);
        }
    }
}

#[test]
fn restore_missing_dir_planted_as_real_dir_is_used_but_not_owned() {
    // Design 2.4 phase 2 step 1: a real directory created concurrently at a
    // missing name (`EEXIST`) is accepted, never chowned and never recorded
    // for cleanup. The file lands in it; the directory and its other
    // entries are left exactly as the other party made them.
    let f = fixture();
    let victim_before = state(&f.victim);
    for fail in [false, true] {
        let new = f.shared.join(if fail { "new-fail" } else { "new" });
        let n = new.clone();
        let guard = set_hook(move |point| match point {
            Hook::AfterResolve => {
                fs::create_dir(&n)?;
                fs::set_permissions(&n, fs::Permissions::from_mode(0o777))?;
                fs::write(n.join("theirs"), b"theirs")
            }
            Hook::AfterCreate if fail => Err(io::Error::other("injected write failure")),
            _ => Ok(()),
        });
        let result = restore(&new.join("file"), false);
        drop(guard);
        if fail {
            let err = result.unwrap_err();
            assert!(err.downcast_ref::<RestoreDenied>().is_none(), "{err:#}");
            assert!(!new.join("file").exists(), "own file removed");
        } else {
            let report = result.unwrap();
            assert_eq!(report.path, new.join("file"));
            assert_eq!(report.created_dirs, Vec::<PathBuf>::new(), "not recorded as ours");
            assert_eq!(fs::read(new.join("file")).unwrap(), PAYLOAD);
        }
        // Their directory: still there, mode unchanged, their entry intact.
        assert_eq!(fs::metadata(&new).unwrap().mode() & 0o7777, 0o777);
        assert_eq!(fs::read(new.join("theirs")).unwrap(), b"theirs");
        assert_eq!(fs::read_dir(&new).unwrap().count(), if fail { 1 } else { 2 });
    }
    assert_eq!(state(&f.victim), victim_before);
}

#[test]
fn restore_target_planted_as_file_after_resolve_is_refused() {
    // After resolve, the attacker puts an existing file at the target name:
    // their own file, or a hard link to a protected file. The exclusive
    // create refuses it; nothing is written into it and nothing removed.
    let f = fixture();
    let canary = f.victim.join("canary");
    let victim_before = state(&f.victim);
    let theirs: &[u8] = b"their file, longer than the payload written by restore";
    for hard_link in [false, true] {
        let target = f.shared.join(if hard_link { "linked" } else { "theirs" });
        let (t, c) = (target.clone(), canary.clone());
        let guard = set_hook(move |point| {
            if point == Hook::AfterResolve {
                if hard_link {
                    fs::hard_link(&c, &t)?;
                } else {
                    fs::write(&t, theirs)?;
                }
            }
            Ok(())
        });
        let reason = denial(restore(&target, false));
        drop(guard);
        assert_eq!(reason, RestoreDenied::AlreadyExists { path: target.clone() });
        let expected: &[u8] = if hard_link { b"canary" } else { theirs };
        assert_eq!(fs::read(&target).unwrap(), expected, "planted file left as it was");
        assert_eq!(state(&f.victim), victim_before);
    }
    assert_eq!(fs::metadata(&canary).unwrap().nlink(), 2);
}

#[test]
fn created_dir_replaced_before_open_is_refused_without_chown() {
    let f = fixture();
    let new = f.shared.join("new");
    let stolen = f.shared.join("stolen");
    let (n, s) = (new.clone(), stolen.clone());
    let _guard = set_hook(move |point| {
        if point == Hook::AfterMkdir(0) {
            // Another real directory, not empty, takes the name.
            fs::rename(&n, &s)?;
            fs::create_dir(&n)?;
            fs::write(n.join("theirs"), b"theirs")?;
        }
        Ok(())
    });
    let reason = denial(restore(&new.join("sub").join("file"), false));
    assert_eq!(reason, RestoreDenied::TargetChanged { path: new.clone() });
    // Nothing removed, nothing created inside, owner and mode untouched.
    let meta = fs::metadata(&new).unwrap();
    assert_eq!(meta.uid(), fsat::effective_uid());
    assert_eq!(fs::read_dir(&new).unwrap().count(), 1);
    assert_eq!(fs::read(new.join("theirs")).unwrap(), b"theirs");
    assert!(stolen.is_dir());
    assert_eq!(fs::read_dir(&stolen).unwrap().count(), 0);
}

#[test]
fn restore_target_planted_after_resolve_is_refused() {
    let f = fixture();
    let canary = f.victim.join("canary");
    let before = snapshot(&f.victim);

    // New file: a link planted at the name makes the exclusive create fail.
    let target = f.shared.join("file");
    let (t, c) = (target.clone(), canary.clone());
    let guard = set_hook(move |point| {
        if point == Hook::AfterResolve {
            symlink(&c, &t)?;
        }
        Ok(())
    });
    let reason = denial(restore(&target, false));
    drop(guard);
    assert_eq!(reason, RestoreDenied::AlreadyExists { path: target.clone() });
    assert!(fs::symlink_metadata(&target).unwrap().file_type().is_symlink());

    // Overwrite: the replaced file becomes a link before the rename.
    let existing = f.shared.join("existing");
    fs::write(&existing, b"old").unwrap();
    let (t, c) = (existing.clone(), canary);
    let guard = set_hook(move |point| {
        if point == Hook::AfterResolve {
            fs::remove_file(&t)?;
            symlink(&c, &t)?;
        }
        Ok(())
    });
    let reason = denial(restore(&existing, true));
    drop(guard);
    assert_eq!(reason, RestoreDenied::Symlink { path: existing.clone() });
    assert!(fs::symlink_metadata(&existing).unwrap().file_type().is_symlink());
    assert_eq!(temp_names(&f.shared), Vec::<PathBuf>::new(), "temporary file removed");
    assert_eq!(snapshot(&f.victim), before);
}

#[test]
fn restore_hard_link_before_write_writes_nothing() {
    let f = fixture();
    // New file: linked from the victim directory right after creation.
    let target = f.shared.join("file");
    let copy = f.victim.join("copy");
    let (t, c) = (target.clone(), copy.clone());
    let guard = set_hook(move |point| {
        if point == Hook::AfterCreate {
            fs::hard_link(&t, &c)?;
        }
        Ok(())
    });
    let reason = denial(restore(&target, false));
    drop(guard);
    assert_eq!(reason, RestoreDenied::TargetChanged { path: target.clone() });
    assert_eq!(
        fs::metadata(&copy).unwrap().len(),
        0,
        "content written through the link"
    );
    assert!(!target.exists(), "own entry removed by the identity-checked cleanup");

    // Overwrite: the temporary file is linked.
    let existing = f.shared.join("existing");
    fs::write(&existing, b"old").unwrap();
    let copy2 = f.victim.join("copy2");
    let (s, c) = (f.shared.clone(), copy2.clone());
    let guard = set_hook(move |point| {
        if point == Hook::AfterCreate {
            let temp = temp_names(&s).pop().ok_or_else(|| io::Error::other("no temp file"))?;
            fs::hard_link(&temp, &c)?;
        }
        Ok(())
    });
    let reason = denial(restore(&existing, true));
    drop(guard);
    assert_eq!(reason, RestoreDenied::TargetChanged { path: existing.clone() });
    assert_eq!(fs::metadata(&copy2).unwrap().len(), 0);
    assert_eq!(fs::read(&existing).unwrap(), b"old");
    assert_eq!(temp_names(&f.shared), Vec::<PathBuf>::new());
}

#[test]
fn restore_overwrite_target_replaced_by_directory_is_refused() {
    let f = fixture();
    let existing = f.shared.join("existing");
    fs::write(&existing, b"old").unwrap();
    let t = existing.clone();
    let _guard = set_hook(move |point| {
        if point == Hook::BeforeRename {
            fs::remove_file(&t)?;
            fs::create_dir(&t)?;
        }
        Ok(())
    });
    let reason = denial(restore(&existing, true));
    assert_eq!(reason, RestoreDenied::NotARegularFile { path: existing.clone() });
    assert!(existing.is_dir());
    assert_eq!(temp_names(&f.shared), Vec::<PathBuf>::new());
}

#[test]
fn restore_write_failure_removes_only_own_file() {
    let f = fixture();
    let dir = f.base.join("dir");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("keep"), b"keep").unwrap();
    let before_victim = snapshot(&f.victim);
    let _guard = set_hook(|point| {
        if point == Hook::AfterCreate {
            return Err(io::Error::other("injected write failure"));
        }
        Ok(())
    });
    let err = restore(&dir.join("file"), false).unwrap_err();
    assert!(format!("{err:#}").contains("injected write failure"), "{err:#}");
    assert!(err.downcast_ref::<RestoreDenied>().is_none());
    assert!(!dir.join("file").exists());
    assert_eq!(fs::read(dir.join("keep")).unwrap(), b"keep");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    assert_eq!(snapshot(&f.victim), before_victim);
}

#[test]
fn restore_cleanup_leaves_replaced_entry() {
    let f = fixture();
    let target = f.shared.join("file");
    let t = target.clone();
    let _guard = set_hook(move |point| {
        match point {
            Hook::AfterCreate => return Err(io::Error::other("injected write failure")),
            Hook::BeforeCleanup => {
                // Someone replaced the created file with their own.
                fs::remove_file(&t)?;
                fs::write(&t, b"theirs")?;
            }
            _ => {}
        }
        Ok(())
    });
    restore(&target, false).unwrap_err();
    assert_eq!(fs::read(&target).unwrap(), b"theirs");
}

#[test]
fn restore_cleanup_removes_only_own_empty_dirs() {
    let f = fixture();
    let pre = f.base.join("pre");
    fs::create_dir(&pre).unwrap();
    let a = pre.join("a");
    let b = a.join("b");

    // Without interference: both created directories go, `pre` stays.
    let guard = set_hook(|point| {
        if point == Hook::AfterCreate {
            return Err(io::Error::other("injected write failure"));
        }
        Ok(())
    });
    restore(&b.join("file"), false).unwrap_err();
    drop(guard);
    assert!(pre.is_dir());
    assert!(!a.exists());

    // Someone puts a file into `a` before cleanup: `b` goes, `a` stays.
    let other = a.join("other");
    let o = other.clone();
    let guard = set_hook(move |point| {
        match point {
            Hook::AfterCreate => return Err(io::Error::other("injected write failure")),
            Hook::BeforeCleanup => fs::write(&o, b"other")?,
            _ => {}
        }
        Ok(())
    });
    restore(&b.join("file"), false).unwrap_err();
    drop(guard);
    assert!(!b.exists());
    assert_eq!(fs::read(&other).unwrap(), b"other");
    assert_eq!(fs::read_dir(&a).unwrap().count(), 1);
}

#[test]
fn restore_deny_identity_through_trusted_symlink() {
    let f = fixture();
    let protected = f.base.join("protected");
    fs::create_dir(&protected).unwrap();
    // The rule names `alias`; only the identity matches what `link` reaches,
    // so a refusal proves the identity evaluation on the walked chain.
    let alias = f.base.join("alias");
    symlink(&protected, &alias).unwrap();
    let link = f.base.join("link");
    symlink(&protected, &link).unwrap();
    let deny = DenyList::from_rules(&[(&alias, true)]);
    let req = Request {
        euid: fsat::effective_uid(),
        deny: &deny,
        overwrite: false,
    };
    for to in [link.join("file"), link.join("sub").join("file")] {
        let reason = resolve(&to, &req).map(|_| ()).unwrap_err();
        let reason = reason.downcast_ref::<RestoreDenied>().unwrap();
        if host_trusts(&f.base) {
            assert!(
                matches!(reason, RestoreDenied::SystemDirectory { path } if path.starts_with(&protected)),
                "{reason:?}"
            );
        } else {
            assert!(matches!(reason, RestoreDenied::Symlink { .. }), "{reason:?}");
        }
    }
    assert_eq!(fs::read_dir(&protected).unwrap().count(), 0);
    // Control: the same list does not deny an unrelated directory.
    assert!(resolve(&f.base.join("other").join("file"), &req).is_ok());
}

#[test]
fn restore_reports_physical_path() {
    let f = fixture();
    let real = f.base.join("real");
    fs::create_dir(&real).unwrap();
    let link = f.base.join("link");
    symlink(&real, &link).unwrap();
    let euid = fsat::effective_uid();

    let result = restore(&link.join("new").join("file"), false);
    if !host_trusts(&f.base) {
        assert!(matches!(denial(result), RestoreDenied::Symlink { .. }));
        return;
    }
    let report = result.unwrap();
    assert_eq!(report.path, real.join("new").join("file"));
    assert_eq!(report.created_dirs, vec![real.join("new")]);
    assert_eq!((report.uid, report.mode), (Some(euid), Some(0o600)));
    assert_eq!(fs::read(&report.path).unwrap(), PAYLOAD);
    let file_mode = fs::metadata(&report.path).unwrap().mode() & 0o7777;
    assert_eq!(file_mode, 0o600);
    let dir_mode = fs::metadata(real.join("new")).unwrap().mode() & 0o7777;
    assert_eq!(dir_mode, 0o700);

    // Overwrite through the link: same physical path, no temporary left.
    let report = restore(&link.join("new").join("file"), true).unwrap();
    assert_eq!(report.path, real.join("new").join("file"));
    assert_eq!(report.created_dirs, Vec::<PathBuf>::new());
    assert_eq!(temp_names(&real.join("new")), Vec::<PathBuf>::new());
}

/// Mounts a tmpfs at `dir` and unmounts it when dropped.
#[cfg(target_os = "linux")]
struct Tmpfs(PathBuf);

#[cfg(target_os = "linux")]
impl Tmpfs {
    fn mount(dir: &Path, options: &str) -> Self {
        fs::create_dir(dir).unwrap();
        let status = std::process::Command::new("mount")
            .args(["-t", "tmpfs", "-o", options, "tmpfs"])
            .arg(dir)
            .status()
            .unwrap();
        assert!(
            status.success(),
            "mount -o {options} failed (needs root and CAP_SYS_ADMIN)"
        );
        Self(dir.to_path_buf())
    }
}

#[cfg(target_os = "linux")]
impl Drop for Tmpfs {
    fn drop(&mut self) {
        let _ = std::process::Command::new("umount").arg(&self.0).status();
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs root"]
fn root_walk_refuses_symlink_on_nosuid_mount() {
    let f = fixture();
    assert_eq!(fsat::effective_uid(), 0, "run as root");
    let before = snapshot(&f.victim);
    let mounts = [
        (Tmpfs::mount(&f.base.join("nosuid"), "nosuid,mode=0755"), false),
        (Tmpfs::mount(&f.base.join("suid"), "mode=0755"), true),
    ];
    for (mount, follows) in &mounts {
        // A root-owned 0755 directory holding a link to the victim.
        let d = mount.0.join("d");
        fs::create_dir(&d).unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&f.victim, d.join("link")).unwrap();
        let to = d.join("link").join("file");
        let result = restore(&to, false);
        if *follows {
            // Control: same layout on a mount without nosuid follows.
            assert_eq!(result.unwrap().path, f.victim.join("file"));
            fs::remove_file(f.victim.join("file")).unwrap();
        } else {
            assert_eq!(denial(result), RestoreDenied::Symlink { path: d.join("link") });
        }
        assert_eq!(snapshot(&f.victim), before);
    }
}
