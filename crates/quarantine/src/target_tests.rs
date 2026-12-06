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

/// A request as the vault builds it for an explicit path, from a trusted
/// vault, without a record.
fn request_with(deny: &DenyList, options: RestoreOptions) -> Request<'_> {
    Request {
        euid: fsat::effective_uid(),
        deny,
        options,
        original: false,
        vault_trusted: true,
        vault_path: Path::new("/nonexistent-vault"),
        record: None,
    }
}

fn request(overwrite: bool) -> Request<'static> {
    request_with(deny_list(), RestoreOptions::new().overwrite(overwrite))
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
    fsat::walk(path, fsat::effective_uid()).unwrap().deepest.trusted()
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
    // Design 2.4 phase 2 step 1 and 13.4: a real directory created
    // concurrently at a missing name (`EEXIST`) that matches the one this
    // restore would have made (same device, owned by the restoring user,
    // not writable by group or others) is accepted, never chowned and never
    // recorded for cleanup. The file lands in it; the directory and its
    // other entries are left exactly as the other party made them.
    let f = fixture();
    let victim_before = state(&f.victim);
    for fail in [false, true] {
        let new = f.shared.join(if fail { "new-fail" } else { "new" });
        let n = new.clone();
        let guard = set_hook(move |point| match point {
            Hook::AfterResolve => {
                fs::create_dir(&n)?;
                fs::set_permissions(&n, fs::Permissions::from_mode(0o700))?;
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
        assert_eq!(fs::metadata(&new).unwrap().mode() & 0o7777, 0o700);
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
    assert!(
        matches!(&reason, RestoreDenied::Symlink { path, reason: SymlinkReason::TargetIsLink, .. } if *path == existing),
        "{reason:?}"
    );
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
    let req = request_with(&deny, RestoreOptions::new());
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
            // Control: same layout on a mount without nosuid follows; the
            // root-owned victim directory needs its confirmation (design 4.3).
            let RestoreDenied::RootOwnedDirectory { confirm, .. } = denial(result) else {
                panic!("expected the root-owned directory question first");
            };
            let req = request_with(deny_list(), RestoreOptions::new().confirm_root_owned_directory(confirm));
            let report = write(resolve(&to, &req).unwrap(), PAYLOAD).unwrap();
            assert_eq!(report.path, f.victim.join("file"));
            fs::remove_file(f.victim.join("file")).unwrap();
        } else {
            let reason = denial(result);
            assert!(
                matches!(
                    &reason,
                    RestoreDenied::Symlink { path, reason: SymlinkReason::UntrustedMount, .. } if *path == d.join("link")
                ),
                "{reason:?}"
            );
        }
        assert_eq!(snapshot(&f.victim), before);
    }
}

/// A shared slot a hook fills with the state of what it planted.
type Slot = std::rc::Rc<std::cell::RefCell<Option<State>>>;

fn restore_with(to: &Path, deny: &DenyList) -> Result<RestoreReport> {
    let req = request_with(deny, RestoreOptions::new());
    write(resolve(to, &req)?, PAYLOAD)
}

#[test]
fn restore_eexist_dir_with_deny_identity_is_refused() {
    // After resolve, a directory that is a deny-rule location is renamed to
    // the missing name. It is owned by the test user, `0755` and on the same
    // device, so only the deny-identity check refuses it.
    let f = fixture();
    for below in [PathBuf::from("file"), Path::new("sub").join("file")] {
        let protected = f.base.join("protected");
        fs::create_dir(&protected).unwrap();
        fs::set_permissions(&protected, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(protected.join("canary"), b"canary").unwrap();
        let deny = DenyList::from_rules(&[(&protected, true)]);
        let new = f.shared.join("new");
        let planted: Slot = Slot::default();
        let (p, n, slot) = (protected, new.clone(), planted.clone());
        let guard = set_hook(move |point| {
            if point == Hook::AfterResolve {
                fs::rename(&p, &n)?;
                *slot.borrow_mut() = Some(state(&n));
            }
            Ok(())
        });
        let reason = denial(restore_with(&new.join(&below), &deny));
        drop(guard);
        assert_eq!(reason, RestoreDenied::TargetChanged { path: new.clone() });
        assert_eq!(Some(state(&new)), planted.borrow().clone(), "rule directory unchanged");
        assert_eq!(fs::read_dir(&new).unwrap().count(), 1, "nothing written into it");
        fs::remove_dir_all(&new).unwrap();
    }

    // Control: the same directory without the rule is accepted.
    let protected = f.base.join("protected");
    fs::create_dir(&protected).unwrap();
    fs::set_permissions(&protected, fs::Permissions::from_mode(0o755)).unwrap();
    let new = f.shared.join("new");
    let (p, n) = (protected, new.clone());
    let guard = set_hook(move |point| {
        if point == Hook::AfterResolve {
            fs::rename(&p, &n)?;
        }
        Ok(())
    });
    let report = restore_with(&new.join("file"), &DenyList::from_rules(&[])).unwrap();
    drop(guard);
    assert_eq!(report.created_dirs, Vec::<PathBuf>::new());
    assert_eq!(fs::read(new.join("file")).unwrap(), PAYLOAD);
}

#[test]
fn restore_eexist_dir_writable_by_others_is_refused() {
    // After resolve, the attacker plants their own `0777` directory at the
    // missing name: refused, nothing written into it, not removed.
    let f = fixture();
    let victim_before = state(&f.victim);
    for (i, below) in [PathBuf::from("file"), Path::new("sub").join("file")]
        .iter()
        .enumerate()
    {
        for mode in [0o777, 0o770, 0o1777] {
            let new = f.shared.join(format!("new{i}-{mode:o}"));
            let planted: Slot = Slot::default();
            let (n, slot) = (new.clone(), planted.clone());
            let guard = set_hook(move |point| {
                if point == Hook::AfterResolve {
                    fs::create_dir(&n)?;
                    fs::set_permissions(&n, fs::Permissions::from_mode(mode))?;
                    fs::write(n.join("theirs"), b"theirs")?;
                    *slot.borrow_mut() = Some(state(&n));
                }
                Ok(())
            });
            let reason = denial(restore(&new.join(below), false));
            drop(guard);
            assert_eq!(reason, RestoreDenied::TargetChanged { path: new.clone() });
            assert_eq!(Some(state(&new)), planted.borrow().clone(), "{}", new.display());
            assert_eq!(fs::metadata(&new).unwrap().mode() & 0o7777, mode);
        }
    }
    assert_eq!(state(&f.victim), victim_before);
}

#[test]
fn restore_eexist_dir_children_cleaned_but_dir_kept() {
    // Three missing levels; an acceptable directory is planted at the first
    // after resolve; the write fails. The two levels this restore created
    // below it are removed; the planted directory stays, also when it is
    // empty afterwards (it is not ours, whatever its state).
    let f = fixture();
    for with_entry in [false, true] {
        let new = f.base.join(if with_entry { "new-entry" } else { "new-empty" });
        let planted: Slot = Slot::default();
        let (n, slot) = (new.clone(), planted.clone());
        let guard = set_hook(move |point| match point {
            Hook::AfterResolve => {
                fs::create_dir(&n)?;
                fs::set_permissions(&n, fs::Permissions::from_mode(0o700))?;
                if with_entry {
                    fs::write(n.join("theirs"), b"theirs")?;
                }
                *slot.borrow_mut() = Some(state(&n));
                Ok(())
            }
            Hook::AfterCreate => Err(io::Error::other("injected write failure")),
            _ => Ok(()),
        });
        let err = restore(&new.join("a").join("b").join("file"), false).unwrap_err();
        drop(guard);
        assert!(format!("{err:#}").contains("injected write failure"), "{err:#}");
        assert!(err.downcast_ref::<RestoreDenied>().is_none());
        assert!(new.is_dir(), "planted directory kept");
        assert!(!new.join("a").exists(), "created levels removed");
        let (entries, mode, uid, _, _) = state(&new);
        let (planted_entries, planted_mode, planted_uid, _, _) = planted.borrow().clone().unwrap();
        assert_eq!((entries, mode, uid), (planted_entries, planted_mode, planted_uid));
    }
}

#[test]
fn restore_cleanup_ascent_stops_at_moved_directory() {
    // Missing `a/b`; the write fails; before cleanup, `a/b` is moved under a
    // decoy `E/a`. Cleanup removes its file, then finds that the parent of
    // `b` is no longer the `a` it created and stops: the decoy and `E` stay.
    let f = fixture();
    let p = f.base.join("p");
    fs::create_dir(&p).unwrap();
    let decoy = p.join("E").join("a");
    let (pp, d) = (p.clone(), decoy.clone());
    let guard = set_hook(move |point| {
        match point {
            Hook::AfterCreate => return Err(io::Error::other("injected write failure")),
            Hook::BeforeCleanup => {
                fs::create_dir_all(&d)?;
                fs::rename(pp.join("a").join("b"), d.join("b"))?;
            }
            _ => {}
        }
        Ok(())
    });
    let err = restore(&p.join("a").join("b").join("file"), false).unwrap_err();
    drop(guard);
    assert!(format!("{err:#}").contains("injected write failure"), "{err:#}");
    assert!(!decoy.join("b").join("file").exists(), "own file removed");
    assert!(decoy.is_dir(), "decoy E/a kept");
    assert!(p.join("E").is_dir(), "E kept");
    // The directory this restore created is left (and logged): the cleanup
    // could not reach it through a verified parent.
    assert!(p.join("a").is_dir());
}

/// Environment marker of a test re-executed in a child process.
const CHILD_ENV: &str = "PRX_SD_QUARANTINE_TEST_CHILD";

/// Run the ignored test `name` of this module in a child process of this
/// test binary, so that process-wide settings (descriptor limit, umask)
/// never reach the harness process; assert that it ran and passed.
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

const DEPTH: usize = 300;

#[test]
fn restore_deep_missing_tree_under_low_fd_limit() {
    run_child("child_restore_deep_tree_under_low_fd_limit");
}

#[test]
#[ignore = "run as a child process by restore_deep_missing_tree_under_low_fd_limit"]
fn child_restore_deep_tree_under_low_fd_limit() {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    let limit = 32;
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
    assert!(
        probe.len() < usize::try_from(limit).unwrap(),
        "descriptor limit not in force"
    );
    drop(probe);

    let f = fixture();
    let mut deep = f.base.join("d");
    for _ in 1..DEPTH {
        deep.push("d");
    }
    // 1. Every level missing: all created.
    let report = restore(&deep.join("file"), false).unwrap();
    assert_eq!(report.created_dirs.len(), DEPTH);
    assert_eq!(report.created_dirs.last(), Some(&deep));
    assert_eq!(fs::read(deep.join("file")).unwrap(), PAYLOAD);
    // 2. Every level present: walked.
    let report = restore(&deep.join("file2"), false).unwrap();
    assert_eq!(report.created_dirs, Vec::<PathBuf>::new());
    assert_eq!(fs::read(deep.join("file2")).unwrap(), PAYLOAD);
    // 3. Every level missing and the write fails: all of them removed again.
    let before = state(&f.base);
    let mut failing = f.base.join("f");
    for _ in 1..DEPTH {
        failing.push("d");
    }
    let guard = set_hook(|point| {
        if point == Hook::AfterCreate {
            return Err(io::Error::other("injected write failure"));
        }
        Ok(())
    });
    let err = restore(&failing.join("file"), false).unwrap_err();
    drop(guard);
    assert!(format!("{err:#}").contains("injected write failure"), "{err:#}");
    assert!(!f.base.join("f").exists(), "all created levels removed");
    assert_eq!(state(&f.base).0, before.0);
}

#[test]
fn restore_under_umask_0277_creates_usable_0700_dirs() {
    run_child("child_restore_under_umask_0277");
}

#[test]
#[ignore = "run as a child process by restore_under_umask_0277_creates_usable_0700_dirs"]
fn child_restore_under_umask_0277() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    let f = fixture();
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o277));
    let result = restore(&f.base.join("m1").join("m2").join("file"), false);
    let report = result.unwrap();
    assert_eq!(
        report.created_dirs,
        vec![f.base.join("m1"), f.base.join("m1").join("m2")]
    );
    for dir in &report.created_dirs {
        assert_eq!(fs::metadata(dir).unwrap().mode() & 0o7777, 0o700, "{}", dir.display());
    }
    assert_eq!(fs::read(&report.path).unwrap(), PAYLOAD);
}

// ---- Batch 1e-3: owner, mode and root policy (design 4.2, 4.3, 13.4, 13.7) ----

fn record(uid: u32, gid: u32, mode: u32) -> SourceAttributes {
    SourceAttributes {
        uid,
        gid,
        mode,
        mtime: None,
    }
}

fn dir_info(uid: u32, gid: u32, mode: u32, mount_trusted: bool) -> DirInfo {
    DirInfo {
        id: fsat::FileId { dev: 7, ino: 42 },
        uid,
        gid,
        mode: 0o040_000 | mode,
        mount_trusted,
        trusted: true,
    }
}

const DEEPEST: &str = "/home/user/dir";
const VAULT: &str = "/home/user/.prx-sd/quarantine";

/// The root policy for a request with the given facts (`euid` 0 unless a
/// test says otherwise).
fn policy(
    deepest: &DirInfo,
    record: Option<&SourceAttributes>,
    original: bool,
    vault_trusted: bool,
    options: &RestoreOptions,
) -> Result<OwnerPlan, RestoreDenied> {
    plan_owner(&PolicyInput {
        euid: 0,
        deepest,
        deepest_path: Path::new(DEEPEST),
        vault_trusted,
        vault_path: Path::new(VAULT),
        record,
        original,
        options,
    })
}

#[test]
fn restore_mode_strips_setid_sticky_and_other_write() {
    // Pure rule: every special bit and other-write go, whatever the group.
    let rec = record(1000, 100, 0o7777);
    assert_eq!(final_mode(Some(&rec), 100), 0o775);
    assert_eq!(final_mode(Some(&rec), 200), 0o755);
    assert_eq!(final_mode(Some(&record(1000, 100, 0o4755)), 100), 0o755);
    assert_eq!(final_mode(Some(&record(1000, 100, 0o2646)), 100), 0o644);
    // Real restore: the bits recorded are not the bits written.
    let f = fixture();
    let req = Request {
        record: Some(record(fsat::effective_uid(), 0, 0o7777)),
        ..request(false)
    };
    let report = write(resolve(&f.base.join("m.bin"), &req).unwrap(), PAYLOAD).unwrap();
    let mode = fs::metadata(&report.path).unwrap().mode() & 0o7777;
    assert_eq!(
        mode & 0o7002,
        0,
        "setuid, setgid, sticky and other-write stripped: {mode:o}"
    );
    assert_eq!(report.mode, Some(mode));
}

#[test]
fn restore_mode_keeps_group_write_only_for_recorded_group() {
    let rec = record(1000, 100, 0o664);
    assert_eq!(final_mode(Some(&rec), 100), 0o664, "recorded group keeps group-write");
    assert_eq!(final_mode(Some(&rec), 101), 0o644, "another group loses it");
    // Real restore into a directory whose group is the recorded one.
    let f = fixture();
    let gid = fs::metadata(&f.base).unwrap().gid();
    for rec_gid in [gid, gid.wrapping_add(1)] {
        let to = f.base.join(format!("g{rec_gid}"));
        let req = Request {
            record: Some(record(fsat::effective_uid(), rec_gid, 0o664)),
            ..request(false)
        };
        let report = write(resolve(&to, &req).unwrap(), PAYLOAD).unwrap();
        // The file's group is the directory's (BSD) or the process's (Linux).
        let file_gid = fs::metadata(&report.path).unwrap().gid();
        let expected = if file_gid == rec_gid { 0o664 } else { 0o644 };
        assert_eq!(
            fs::metadata(&report.path).unwrap().mode() & 0o7777,
            expected,
            "recorded gid {rec_gid}"
        );
    }
}

#[test]
fn root_policy_refuses_owner_change_for_unreadable_record() {
    let d = dir_info(1000, 1000, 0o755, true);
    let rec = record(0, 0, 0o600);
    let err = policy(&d, Some(&rec), false, true, &RestoreOptions::new()).unwrap_err();
    let RestoreDenied::OwnerChange {
        path,
        from,
        to,
        recorded_mode,
        reason,
        confirm,
    } = err
    else {
        panic!("expected OwnerChange, got {err:?}");
    };
    assert_eq!(path, PathBuf::from(DEEPEST));
    assert_eq!((from, to, recorded_mode), (Some(0), 1000, Some(0o600)));
    assert_eq!(reason, OwnerChangeReason::NotReadable);
    assert_eq!(
        confirm,
        OwnerChangeConfirmation {
            dev: 7,
            ino: 42,
            to_uid: 1000
        }
    );
    // With the token: the plan gives the file to the directory's owner.
    let plan = policy(
        &d,
        Some(&rec),
        false,
        true,
        &RestoreOptions::new().confirm_owner_change(confirm),
    )
    .unwrap();
    assert_eq!(plan.chown, Some((1000, 1000)));
    // Readable by others, or already the new owner's: no confirmation.
    for ok in [record(0, 0, 0o644), record(1000, 1000, 0o600)] {
        assert!(
            policy(&d, Some(&ok), false, true, &RestoreOptions::new()).is_ok(),
            "{ok:?}"
        );
    }
}

#[test]
fn root_policy_owner_change_for_missing_record() {
    let d = dir_info(1000, 1000, 0o755, true);
    let err = policy(&d, None, false, true, &RestoreOptions::new()).unwrap_err();
    assert!(
        matches!(
            err,
            RestoreDenied::OwnerChange {
                reason: OwnerChangeReason::NoRecord,
                from: None,
                recorded_mode: None,
                to: 1000,
                ..
            }
        ),
        "{err:?}"
    );
    // Into a root-owned sticky directory the file stays root's: no change.
    let sticky = dir_info(0, 0, 0o1777, true);
    assert!(policy(&sticky, None, false, true, &RestoreOptions::new()).is_ok());
}

#[test]
fn root_policy_owner_change_on_untrusted_mount() {
    // Untrusted mount, record not world-readable: confirmation needed, and
    // the plan never carries a `fchown`.
    for d in [dir_info(1000, 1000, 0o755, false), dir_info(0, 0, 0o755, false)] {
        for rec in [None, Some(record(0, 0, 0o640))] {
            let err = policy(&d, rec.as_ref(), false, true, &RestoreOptions::new()).unwrap_err();
            let RestoreDenied::OwnerChange { reason, confirm, .. } = err else {
                panic!("expected OwnerChange, got {err:?}");
            };
            assert_eq!(reason, OwnerChangeReason::UntrustedMount);
            let plan = policy(
                &d,
                rec.as_ref(),
                false,
                true,
                &RestoreOptions::new().confirm_owner_change(confirm),
            )
            .unwrap();
            assert_eq!(plan.chown, None, "no fchown on an untrusted mount");
            assert_eq!(plan.dir_owner, 0, "created directories stay root's");
        }
        // World-readable record: anyone could read it already.
        let plan = policy(&d, Some(&record(0, 0, 0o644)), false, true, &RestoreOptions::new()).unwrap();
        assert_eq!(plan.chown, None);
    }
}

#[test]
fn root_policy_ignores_confirmation_for_other_directory() {
    let d = dir_info(0, 0, 0o755, true);
    let RestoreDenied::RootOwnedDirectory { confirm, .. } =
        policy(&d, None, false, true, &RestoreOptions::new()).unwrap_err()
    else {
        panic!("expected RootOwnedDirectory");
    };
    for other in [DirConfirmation { dev: 8, ino: 42 }, DirConfirmation { dev: 7, ino: 43 }] {
        let err = policy(
            &d,
            None,
            false,
            true,
            &RestoreOptions::new().confirm_root_owned_directory(other),
        )
        .unwrap_err();
        assert!(matches!(err, RestoreDenied::RootOwnedDirectory { .. }), "{err:?}");
    }
    assert!(
        policy(
            &d,
            None,
            false,
            true,
            &RestoreOptions::new().confirm_root_owned_directory(confirm)
        )
        .is_ok()
    );
    // Owner change: the token binds dev, ino and the new owner.
    let user = dir_info(1000, 1000, 0o755, true);
    let base = OwnerChangeConfirmation {
        dev: 7,
        ino: 42,
        to_uid: 1000,
    };
    for other in [
        OwnerChangeConfirmation { dev: 8, ..base },
        OwnerChangeConfirmation { ino: 43, ..base },
        OwnerChangeConfirmation { to_uid: 1001, ..base },
    ] {
        let err = policy(
            &user,
            None,
            false,
            true,
            &RestoreOptions::new().confirm_owner_change(other),
        )
        .unwrap_err();
        assert!(matches!(err, RestoreDenied::OwnerChange { .. }), "{err:?}");
    }
    assert!(
        policy(
            &user,
            None,
            false,
            true,
            &RestoreOptions::new().confirm_owner_change(base)
        )
        .is_ok()
    );
}

#[cfg(target_os = "macos")]
#[test]
fn restore_sets_macos_quarantine_xattr() {
    let f = fixture();
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let report = restore(&f.base.join("x.bin"), false).unwrap();
    let out = std::process::Command::new("/usr/bin/xattr")
        .args(["-p", "com.apple.quarantine"])
        .arg(&report.path)
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let value = String::from_utf8(out.stdout).unwrap();
    let parts: Vec<&str> = value.trim_end().split(';').collect();
    let [flags, hex, agent, rest] = parts.as_slice() else {
        panic!("four fields expected: {value:?}");
    };
    assert_eq!(*flags, "0081");
    let secs = u64::from_str_radix(hex, 16).unwrap();
    assert_eq!(*hex, format!("{secs:x}"), "lowercase hex");
    assert!(secs >= before && secs <= before + 60, "{secs} vs {before}");
    assert_eq!(*agent, "prx-sd");
    assert_eq!(*rest, "");
}

#[test]
fn restore_old_entry_uses_0600() {
    let f = fixture();
    let report = restore(&f.base.join("old.bin"), false).unwrap();
    assert_eq!(fs::metadata(&report.path).unwrap().mode() & 0o7777, 0o600);
    assert_eq!(report.mode, Some(0o600));
}

#[test]
fn restore_applies_recorded_mtime() {
    let f = fixture();
    let mtime = chrono::DateTime::from_timestamp(1_500_000_000, 123_000_000).unwrap();
    let req = Request {
        record: Some(SourceAttributes {
            mtime: Some(mtime),
            ..record(fsat::effective_uid(), 0, 0o644)
        }),
        ..request(false)
    };
    let report = write(resolve(&f.base.join("t.bin"), &req).unwrap(), PAYLOAD).unwrap();
    let meta = fs::metadata(&report.path).unwrap();
    assert_eq!(meta.mtime(), 1_500_000_000);
    assert_eq!(meta.mtime_nsec(), 123_000_000);
}

#[test]
fn restore_created_dirs_are_0700() {
    let f = fixture();
    let report = restore(&f.base.join("c1").join("c2").join("file"), false).unwrap();
    assert_eq!(
        report.created_dirs,
        vec![f.base.join("c1"), f.base.join("c1").join("c2")]
    );
    for dir in &report.created_dirs {
        let meta = fs::metadata(dir).unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o700, "{}", dir.display());
        assert_eq!(meta.uid(), fsat::effective_uid());
    }
}

#[test]
fn user_restore_does_not_chown() {
    let euid = fsat::effective_uid();
    if euid == 0 {
        let _ = std::io::Write::write_all(&mut std::io::stderr(), b"skipped: runs as a non-root user\n");
        return;
    }
    // Pure: whatever the directory and record, a non-root plan has no chown.
    let d = dir_info(4242, 4242, 0o755, true);
    let plan = plan_owner(&PolicyInput {
        euid,
        deepest: &d,
        deepest_path: Path::new(DEEPEST),
        vault_trusted: false,
        vault_path: Path::new(VAULT),
        record: Some(&record(0, 0, 0o600)),
        original: true,
        options: &RestoreOptions::new(),
    })
    .unwrap();
    assert_eq!(
        plan,
        OwnerPlan {
            dir_owner: euid,
            chown: None
        }
    );
    let f = fixture();
    let report = restore(&f.base.join("d").join("u.bin"), false).unwrap();
    assert_eq!(report.uid, Some(euid));
    assert_eq!(fs::metadata(f.base.join("d")).unwrap().uid(), euid);
}

#[test]
fn root_policy_refuses_root_owned_directory_without_option() {
    let d = dir_info(0, 0, 0o755, true);
    let err = policy(&d, Some(&record(0, 0, 0o600)), false, true, &RestoreOptions::new()).unwrap_err();
    assert_eq!(
        err,
        RestoreDenied::RootOwnedDirectory {
            path: PathBuf::from(DEEPEST),
            confirm: DirConfirmation { dev: 7, ino: 42 },
        }
    );
    let plan = policy(
        &d,
        Some(&record(0, 0, 0o600)),
        false,
        true,
        &RestoreOptions::new().confirm_root_owned_directory(DirConfirmation { dev: 7, ino: 42 }),
    )
    .unwrap();
    assert_eq!(plan.chown, Some((0, 0)));
    // A root-owned directory on an untrusted mount is not "root-owned" in
    // this sense (its owner is not believed).
    let untrusted = dir_info(0, 0, 0o755, false);
    assert!(!matches!(
        policy(
            &untrusted,
            Some(&record(0, 0, 0o644)),
            false,
            true,
            &RestoreOptions::new()
        ),
        Err(RestoreDenied::RootOwnedDirectory { .. })
    ));
}

#[test]
fn root_policy_allows_sticky_world_writable_directory() {
    let d = dir_info(0, 0, 0o1777, true);
    let plan = policy(&d, Some(&record(0, 0, 0o600)), false, true, &RestoreOptions::new()).unwrap();
    assert_eq!(
        plan,
        OwnerPlan {
            dir_owner: 0,
            chown: Some((0, 0))
        }
    );
    // World-writable without sticky, or sticky without world-write: refused.
    for mode in [0o777, 0o1755] {
        let err = policy(&dir_info(0, 0, mode, true), None, false, true, &RestoreOptions::new()).unwrap_err();
        assert!(
            matches!(err, RestoreDenied::RootOwnedDirectory { .. }),
            "{mode:o}: {err:?}"
        );
    }
}

#[test]
fn root_policy_owner_is_directory_owner() {
    let d = dir_info(1000, 20, 0o755, true);
    let plan = policy(
        &d,
        Some(&record(1000, 1000, 0o600)),
        false,
        true,
        &RestoreOptions::new(),
    )
    .unwrap();
    assert_eq!(
        plan,
        OwnerPlan {
            dir_owner: 1000,
            chown: Some((1000, 20))
        }
    );
    // Root sticky directory: root owns the file, group from the directory.
    let sticky = dir_info(0, 50, 0o1777, true);
    let plan = policy(
        &sticky,
        Some(&record(1000, 1000, 0o600)),
        false,
        true,
        &RestoreOptions::new(),
    )
    .unwrap();
    assert_eq!(plan.chown, Some((0, 50)));
}

#[test]
fn root_policy_refuses_original_from_untrusted_vault() {
    let d = dir_info(1000, 1000, 0o755, true);
    let rec = record(1000, 1000, 0o644);
    let err = policy(&d, Some(&rec), true, false, &RestoreOptions::new()).unwrap_err();
    assert_eq!(
        err,
        RestoreDenied::UntrustedVault {
            path: PathBuf::from(VAULT)
        }
    );
    // No token unlocks it.
    let all = RestoreOptions::new()
        .confirm_root_owned_directory(DirConfirmation { dev: 7, ino: 42 })
        .confirm_owner_change(OwnerChangeConfirmation {
            dev: 7,
            ino: 42,
            to_uid: 1000,
        });
    assert!(matches!(
        policy(&d, Some(&rec), true, false, &all),
        Err(RestoreDenied::UntrustedVault { .. })
    ));
    // From root's own vault the original path is fine.
    assert!(policy(&d, Some(&rec), true, true, &RestoreOptions::new()).is_ok());
}

#[test]
fn resolve_applies_untrusted_vault_before_reading_the_original_path() {
    // Audit 1e-3 M-1: as root, a forged original path from a vault that is
    // not root's gives `UntrustedVault` and nothing else, whatever it runs
    // through. `euid` 0 is injected; the walk would refuse each of these
    // paths with a refusal that names it.
    let f = fixture();
    let real = f.base.join("real-target-m1");
    fs::create_dir(&real).unwrap();
    // A directory owned by this (non-root) user is not trusted for root.
    let user_dir = f.base.join("u-m1");
    fs::create_dir(&user_dir).unwrap();
    symlink(&real, user_dir.join("l")).unwrap();
    let file = f.base.join("file-m1");
    fs::write(&file, b"x").unwrap();
    let forged = [
        user_dir.join("l").join("s.txt"),
        file.join("s.txt"),
        PathBuf::from("/etc/forged-m1"),
        f.shared.join("missing-m1").join("s.txt"),
        PathBuf::from("relative-m1/s.txt"),
        PathBuf::from("/tmp/a/../forged-m1"),
    ];
    for to in &forged {
        let req = Request {
            euid: 0,
            deny: deny_list(),
            options: RestoreOptions::new().overwrite(true),
            original: true,
            vault_trusted: false,
            vault_path: Path::new(VAULT),
            record: Some(record(1000, 1000, 0o644)),
        };
        let err = resolve(to, &req).unwrap_err();
        let reason = err.downcast_ref::<RestoreDenied>().cloned();
        assert_eq!(
            reason,
            Some(RestoreDenied::UntrustedVault {
                path: PathBuf::from(VAULT)
            }),
            "{}",
            to.display()
        );
        let text = format!("{err:#}");
        assert!(!text.contains("m1"), "{text}");
        assert!(!text.contains("real-target"), "{text}");
        // The same request from root's own vault reaches the path.
        let trusted = Request {
            vault_trusted: true,
            ..req
        };
        assert!(
            !matches!(
                resolve(to, &trusted).map_err(|e| e.downcast_ref::<RestoreDenied>().cloned()),
                Err(Some(RestoreDenied::UntrustedVault { .. }))
            ),
            "{}",
            to.display()
        );
    }
    assert!(!real.join("s.txt").exists());
}

#[test]
fn root_policy_allows_explicit_path_from_untrusted_vault() {
    let d = dir_info(1000, 1000, 0o755, true);
    let plan = policy(
        &d,
        Some(&record(1000, 1000, 0o644)),
        false,
        false,
        &RestoreOptions::new(),
    )
    .unwrap();
    assert_eq!(plan.chown, Some((1000, 1000)));
}

#[test]
fn root_policy_accepted_dir_must_match_plan_owner() {
    // A directory planted at a missing name, owned by the walking user, is
    // accepted only when the plan's owner is that user (13.4 check 3).
    let euid = fsat::effective_uid();
    let f = fixture();
    let parent = f.base.join("p");
    fs::create_dir(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
    let plant = |n: PathBuf| {
        set_hook(move |point| {
            if point == Hook::BeforeMkdir(0) {
                fs::create_dir(&n)?;
                fs::set_permissions(&n, fs::Permissions::from_mode(0o755))?;
            }
            Ok(())
        })
    };
    let deny = DenyList::from_rules(&[]);
    let denies = |id| deny.denies_identity(id);
    let run = |owner: Option<u32>| {
        let walked = fsat::walk(&parent, euid).unwrap();
        let mut policy = CreatePolicy::new(euid, &denies);
        if let Some(uid) = owner {
            policy = policy.with_owner(uid, 0);
        }
        assert_eq!(policy.owner(), owner.unwrap_or(euid));
        fsat::create_missing_dirs(walked.deepest, &walked.physical, &[OsString::from("n")], &policy)
    };

    let guard = plant(parent.join("n"));
    let result = run(Some(euid.wrapping_add(1)));
    drop(guard);
    assert!(
        matches!(result, Err(CreateError::Changed { .. })),
        "{:?}",
        result.map(|_| ())
    );
    assert!(parent.join("n").is_dir(), "the planted directory is left");
    fs::remove_dir(parent.join("n")).unwrap();

    // Control: plan owner = the walking user, the same plant is accepted.
    let guard = plant(parent.join("n"));
    let result = run(None);
    drop(guard);
    let created = result.unwrap();
    assert!(created.levels().iter().all(|l| !l.ours));
}

#[test]
fn restore_symlink_refusal_suggests_resolved_path_for_own_link() {
    let f = fixture();
    let real = f.base.join("dest-q7");
    fs::create_dir(&real).unwrap();
    // Own link in a world-writable directory: not followed, but suggested.
    let link = f.shared.join("mine");
    symlink(&real, &link).unwrap();
    let reason = denial(restore(&link.join("file"), false));
    let RestoreDenied::Symlink {
        path,
        reason,
        link_owner,
        link_target,
        suggested,
    } = reason
    else {
        panic!("expected Symlink, got {reason:?}");
    };
    assert_eq!(path, link);
    assert_eq!(reason, SymlinkReason::WritableByOthers);
    assert_eq!(link_owner, Some(fsat::effective_uid()));
    assert_eq!(link_target, Some(real.clone()));
    assert_eq!(
        suggested,
        Some(real.join("file")),
        "the file's path under the resolved link"
    );
    assert!(!real.join("file").exists());
    // The Display text names neither the target nor the suggestion.
    let info = LinkInfo {
        owner: 0,
        target: real.clone(),
        resolved: Some(real),
    };
    let text = symlink_refusal(link, SymlinkReason::WritableByOthers, Some(info), 0).to_string();
    assert!(!text.contains("dest-q7"), "{text}");
}

#[test]
fn restore_symlink_refusal_has_no_suggestion_for_foreign_link() {
    let link = LinkInfo {
        owner: 1000,
        target: PathBuf::from("/tmp/elsewhere"),
        resolved: Some(PathBuf::from("/tmp/elsewhere")),
    };
    for euid in [0, 1001] {
        let r = symlink_refusal(
            PathBuf::from("/s/l"),
            SymlinkReason::WritableByOthers,
            Some(link.clone()),
            euid,
        );
        assert!(
            matches!(
                &r,
                RestoreDenied::Symlink {
                    suggested: None,
                    link_owner: Some(1000),
                    link_target: Some(_),
                    ..
                }
            ),
            "euid {euid}: {r:?}"
        );
    }
    let own = symlink_refusal(PathBuf::from("/s/l"), SymlinkReason::WritableByOthers, Some(link), 1000);
    assert!(matches!(own, RestoreDenied::Symlink { suggested: Some(_), .. }));
    assert!(suggestion_allowed(0, 0));
    assert!(!suggestion_allowed(0, 1000));
}

#[test]
fn restore_overwrite_temp_name_length_is_constant() {
    for _ in 0..8 {
        let name = temp_name();
        assert_eq!(name.len(), 48, "{name:?}");
        assert!(name.to_str().unwrap().starts_with(".prx-sd-restore-"));
    }
    // A long target name does not lengthen the temporary name.
    let f = fixture();
    let long = f.base.join("n".repeat(250));
    fs::write(&long, b"old").unwrap();
    let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let (dir, s) = (f.base.clone(), seen.clone());
    let base = f.base;
    let guard = set_hook(move |point| {
        if point == Hook::AfterCreate {
            s.borrow_mut().extend(temp_names(&dir));
        }
        Ok(())
    });
    restore(&long, true).unwrap();
    drop(guard);
    let seen = seen.borrow();
    let [temp] = seen.as_slice() else {
        panic!("one temporary file expected: {seen:?}");
    };
    assert_eq!(temp.file_name().unwrap().len(), 48);
    assert_eq!(temp.parent(), Some(base.as_path()));
    assert_eq!(fs::read(&long).unwrap(), PAYLOAD);
}

#[test]
fn restore_overwrite_report_verifies_renamed_entry() {
    let f = fixture();
    let target = f.base.join("over");
    fs::write(&target, b"old").unwrap();
    let t = target.clone();
    let guard = set_hook(move |point| {
        if point == Hook::AfterRename {
            fs::remove_file(&t)?;
            fs::write(&t, b"theirs")?;
        }
        Ok(())
    });
    let reason = denial(restore(&target, true));
    drop(guard);
    assert_eq!(reason, RestoreDenied::TargetChanged { path: target.clone() });
    assert_eq!(
        fs::read(&target).unwrap(),
        b"theirs",
        "the entry that is not ours is left"
    );
}

#[test]
fn ownership_not_applied_needs_root_network_fs_and_foreign_owner() {
    use prx_sd_safefs::fsat::ownership_not_applied as n;
    assert!(
        n(0, 65534, 0o700, true, true),
        "root, squashed owner, empty 0700, network"
    );
    assert!(!n(1000, 65534, 0o700, true, true), "not root");
    assert!(!n(0, 0, 0o700, true, true), "owner applied");
    assert!(!n(0, 65534, 0o700, true, false), "not a network file system");
    assert!(!n(0, 65534, 0o700, false, true), "not empty");
    assert!(!n(0, 65534, 0o750, true, true), "group bits");
    assert!(!n(0, 65534, 0o701, true, true), "other bits");
}
