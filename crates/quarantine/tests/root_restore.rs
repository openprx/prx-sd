//! Restore as root: owner, created directories and the root policy (P002
//! batch 1e-3, design 4.2, 4.3, 13.4). Every test needs root and is ignored
//! by default; run them in the root container with
//! `cargo test -p prx-sd-quarantine --test root_restore -- --ignored`.
//! The payload is inert text.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
use std::path::{Path, PathBuf};

use prx_sd_quarantine::{
    DirConfirmation, OwnerChangeReason, Quarantine, QuarantineId, RestoreDenied, RestoreOptions, RestoreReport,
    RestoreTo,
};
use prx_sd_safefs::hook::{Hook, set_hook};

const NOBODY: u32 = 65534;
const PAYLOAD: &[u8] = b"inert restore payload";

struct Fixture {
    _tmp: tempfile::TempDir,
    base: PathBuf,
    vault: Quarantine,
}

/// A root-owned vault and base directory; panics unless running as root.
fn fixture() -> Fixture {
    assert_eq!(prx_sd_safefs::fsat::effective_uid(), 0, "run as root");
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().canonicalize().unwrap();
    let vault = Quarantine::new(base.join("vault")).unwrap();
    Fixture { _tmp: tmp, base, vault }
}

/// Quarantine a root-owned file with `mode` at `path`.
fn add(f: &Fixture, path: &Path, mode: u32) -> QuarantineId {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, PAYLOAD).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    f.vault.quarantine(path, "Test.Inert").unwrap()
}

/// A directory with owner `uid:uid` and `mode`.
fn dir(path: &Path, uid: u32, mode: u32) {
    fs::create_dir_all(path).unwrap();
    chown(path, Some(uid), Some(uid)).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn restore(f: &Fixture, id: QuarantineId, to: RestoreTo<'_>, options: RestoreOptions) -> anyhow::Result<RestoreReport> {
    f.vault.restore_with_options(id, to, options)
}

fn denial(result: anyhow::Result<RestoreReport>) -> RestoreDenied {
    let err = result.unwrap_err();
    err.downcast_ref::<RestoreDenied>()
        .cloned()
        .unwrap_or_else(|| panic!("expected a RestoreDenied refusal, got: {err:#}"))
}

#[test]
#[ignore = "needs root"]
fn root_restore_into_user_dir_is_owned_by_dir_owner() {
    let f = fixture();
    let id = add(&f, &f.base.join("src").join("s.txt"), 0o644);
    let user = f.base.join("user");
    dir(&user, NOBODY, 0o755);
    let report = restore(&f, id, RestoreTo::Path(&user.join("s.txt")), RestoreOptions::new()).unwrap();
    let meta = fs::metadata(&report.path).unwrap();
    assert_eq!((meta.uid(), meta.gid()), (NOBODY, NOBODY));
    // Recorded group 0 is not the final group: group-write could not stay.
    assert_eq!(meta.mode() & 0o7777, 0o644);
    assert_eq!(
        (report.uid, report.gid, report.mode),
        (Some(NOBODY), Some(NOBODY), Some(0o644))
    );
    assert_eq!(fs::read(&report.path).unwrap(), PAYLOAD);
}

#[test]
#[ignore = "needs root"]
fn root_restore_created_dirs_owned_by_dir_owner() {
    let f = fixture();
    let id = add(&f, &f.base.join("src").join("s.txt"), 0o644);
    let user = f.base.join("user");
    dir(&user, NOBODY, 0o755);
    let to = user.join("a").join("b").join("s.txt");
    let report = restore(&f, id, RestoreTo::Path(&to), RestoreOptions::new()).unwrap();
    assert_eq!(report.created_dirs, vec![user.join("a"), user.join("a").join("b")]);
    for d in &report.created_dirs {
        let meta = fs::metadata(d).unwrap();
        assert_eq!(
            (meta.uid(), meta.gid(), meta.mode() & 0o7777),
            (NOBODY, NOBODY, 0o700),
            "{}",
            d.display()
        );
    }
    assert_eq!(fs::metadata(&to).unwrap().uid(), NOBODY);
}

#[test]
#[ignore = "needs root"]
fn root_restore_into_root_owned_dir_needs_option() {
    let f = fixture();
    let id = add(&f, &f.base.join("src").join("s.txt"), 0o600);
    let etcish = f.base.join("rootdir");
    dir(&etcish, 0, 0o755);
    let to = etcish.join("s.txt");
    let reason = denial(restore(&f, id, RestoreTo::Path(&to), RestoreOptions::new()));
    let RestoreDenied::RootOwnedDirectory { path, confirm } = reason else {
        panic!("expected RootOwnedDirectory, got {reason:?}");
    };
    assert_eq!(path, etcish);
    assert!(!to.exists(), "nothing written before the confirmation");
    let report = restore(
        &f,
        id,
        RestoreTo::Path(&to),
        RestoreOptions::new().confirm_root_owned_directory(confirm),
    )
    .unwrap();
    let meta = fs::metadata(&report.path).unwrap();
    assert_eq!((meta.uid(), meta.mode() & 0o7777), (0, 0o600));
}

#[test]
#[ignore = "needs root"]
fn root_restore_from_user_owned_vault_refuses_original() {
    let f = fixture();
    let original = f.base.join("orig").join("s.txt");
    let id = add(&f, &original, 0o644);
    // Hand the vault to another user, then reopen it as root.
    let vault_dir = f.vault.vault_dir().to_path_buf();
    for entry in [vault_dir.clone(), vault_dir.join("meta")] {
        for e in fs::read_dir(&entry).unwrap() {
            chown(e.unwrap().path(), Some(NOBODY), Some(NOBODY)).unwrap();
        }
        chown(&entry, Some(NOBODY), Some(NOBODY)).unwrap();
    }
    let vault = Quarantine::new(vault_dir.clone()).unwrap();
    let err = vault
        .restore_with_options(id, RestoreTo::Original, RestoreOptions::new())
        .unwrap_err();
    let reason = err.downcast_ref::<RestoreDenied>().cloned().unwrap();
    assert_eq!(reason, RestoreDenied::UntrustedVault { path: vault_dir });
    let text = format!("{err:#}");
    assert!(!text.contains(original.to_str().unwrap()), "{text}");
    assert!(!text.contains("s.txt"), "{text}");
    assert!(!original.exists());
    // An explicit path the caller chose is allowed.
    let user = f.base.join("user");
    dir(&user, NOBODY, 0o755);
    vault
        .restore_with_options(id, RestoreTo::Path(&user.join("s.txt")), RestoreOptions::new())
        .unwrap();
}

/// Rewrite the recorded original path of `id`, as the vault's owner could.
fn forge_original(vault_dir: &Path, id: QuarantineId, original: &Path) {
    let meta = vault_dir.join("meta").join(format!("{id}.json"));
    let mut value: serde_json::Value = serde_json::from_slice(&fs::read(&meta).unwrap()).unwrap();
    value["original_path"] = serde_json::Value::String(original.to_str().unwrap().to_string());
    fs::write(&meta, serde_json::to_vec(&value).unwrap()).unwrap();
}

/// Give the vault, its metadata directory and their files to `uid`.
fn hand_vault_to(vault_dir: &Path, uid: u32) {
    for entry in [vault_dir.to_path_buf(), vault_dir.join("meta")] {
        for e in fs::read_dir(&entry).unwrap() {
            chown(e.unwrap().path(), Some(uid), Some(uid)).unwrap();
        }
        chown(&entry, Some(uid), Some(uid)).unwrap();
    }
}

#[test]
#[ignore = "needs root"]
fn root_restore_forged_original_from_user_owned_vault_is_only_untrusted_vault() {
    // Audit 1e-3 M-1: the forged path is never walked, so the refusal is
    // `UntrustedVault` whatever the path runs through, and its text names
    // neither the path nor a link target.
    let f = fixture();
    let id = add(&f, &f.base.join("orig").join("s.txt"), 0o644);
    let real = f.base.join("real-target");
    dir(&real, NOBODY, 0o755);
    let u = f.base.join("u");
    dir(&u, NOBODY, 0o755);
    std::os::unix::fs::symlink(&real, u.join("l")).unwrap();
    std::os::unix::fs::lchown(u.join("l"), Some(NOBODY), Some(NOBODY)).unwrap();
    let file = f.base.join("plain-file");
    fs::write(&file, b"x").unwrap();
    let vault_dir = f.vault.vault_dir().to_path_buf();
    let forged = [
        u.join("l").join("s.txt"),
        file.join("s.txt"),
        PathBuf::from("/etc/forged-by-owner"),
    ];
    for original in &forged {
        forge_original(&vault_dir, id, original);
        hand_vault_to(&vault_dir, NOBODY);
        let vault = Quarantine::new(vault_dir.clone()).unwrap();
        let err = vault
            .restore_with_options(id, RestoreTo::Original, RestoreOptions::new().overwrite(true))
            .unwrap_err();
        let reason = err.downcast_ref::<RestoreDenied>().cloned();
        assert_eq!(
            reason,
            Some(RestoreDenied::UntrustedVault {
                path: vault_dir.clone()
            }),
            "{}",
            original.display()
        );
        let text = format!("{err:#}");
        for needle in ["s.txt", "real-target", "plain-file", "forged-by-owner", "/u/l"] {
            assert!(!text.contains(needle), "{needle} in {text}");
        }
        // Back to root for the next forgery.
        hand_vault_to(&vault_dir, 0);
    }
    assert!(!real.join("s.txt").exists());
}

#[test]
#[ignore = "needs root"]
fn root_restore_original_into_squatted_dir_needs_confirmation() {
    let f = fixture();
    let build = f.base.join("build");
    let original = build.join("x");
    let id = add(&f, &original, 0o600);
    // The directory is re-created by another user.
    fs::remove_dir(&build).unwrap();
    dir(&build, NOBODY, 0o755);
    let reason = denial(restore(&f, id, RestoreTo::Original, RestoreOptions::new()));
    let RestoreDenied::OwnerChange {
        path,
        from,
        to,
        recorded_mode,
        reason,
        confirm,
    } = reason
    else {
        panic!("expected OwnerChange, got {reason:?}");
    };
    assert_eq!(
        (path, from, to, recorded_mode),
        (build.clone(), Some(0), NOBODY, Some(0o600))
    );
    assert_eq!(reason, OwnerChangeReason::NotReadable);
    assert_eq!(fs::read_dir(&build).unwrap().count(), 0, "nothing created");
    let report = restore(
        &f,
        id,
        RestoreTo::Original,
        RestoreOptions::new().confirm_owner_change(confirm),
    )
    .unwrap();
    let meta = fs::metadata(&report.path).unwrap();
    assert_eq!((meta.uid(), meta.mode() & 0o7777), (NOBODY, 0o600));
}

#[test]
#[ignore = "needs root"]
fn root_restore_confirmation_bound_to_directory() {
    let f = fixture();
    let id = add(&f, &f.base.join("src").join("s.txt"), 0o600);
    let d = f.base.join("rootdir");
    dir(&d, 0, 0o755);
    let to = d.join("s.txt");
    let RestoreDenied::RootOwnedDirectory { confirm: first, .. } =
        denial(restore(&f, id, RestoreTo::Path(&to), RestoreOptions::new()))
    else {
        panic!("expected RootOwnedDirectory");
    };
    // Replace the directory with another root-owned one; keep the old inode
    // alive so it cannot be reused.
    fs::rename(&d, f.base.join("old-rootdir")).unwrap();
    dir(&d, 0, 0o755);
    let reason = denial(restore(
        &f,
        id,
        RestoreTo::Path(&to),
        RestoreOptions::new().confirm_root_owned_directory(first),
    ));
    let RestoreDenied::RootOwnedDirectory { confirm: second, .. } = reason else {
        panic!("expected RootOwnedDirectory again, got {reason:?}");
    };
    assert_ne!(first, second, "a new token for the new directory");
    assert!(!to.exists());
    let ino = fs::metadata(&d).unwrap().ino();
    assert_eq!(second, DirConfirmation { dev: second.dev, ino });
}

#[test]
#[ignore = "needs root"]
fn root_restore_planted_user_dir_under_sticky_parent_is_target_changed() {
    let f = fixture();
    let id = add(&f, &f.base.join("src").join("s.txt"), 0o644);
    let sticky = f.base.join("sticky");
    dir(&sticky, 0, 0o1777);
    let planted = sticky.join("n");
    let p = planted.clone();
    let guard = set_hook(move |point| {
        if point == Hook::BeforeMkdir(0) {
            fs::create_dir(&p)?;
            chown(&p, Some(NOBODY), Some(NOBODY))?;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    });
    let reason = denial(restore(
        &f,
        id,
        RestoreTo::Path(&planted.join("s.txt")),
        RestoreOptions::new(),
    ));
    drop(guard);
    assert!(matches!(reason, RestoreDenied::TargetChanged { .. }), "{reason:?}");
    let meta = fs::metadata(&planted).unwrap();
    assert_eq!(
        (meta.uid(), meta.mode() & 0o7777),
        (NOBODY, 0o700),
        "planted directory unchanged"
    );
    assert_eq!(fs::read_dir(&planted).unwrap().count(), 0, "nothing written into it");
}

#[test]
#[ignore = "needs root"]
fn root_restore_dirs_below_accepted_dir_follow_plan_owner() {
    let f = fixture();
    let id = add(&f, &f.base.join("src").join("s.txt"), 0o644);
    let user = f.base.join("user");
    dir(&user, NOBODY, 0o755);
    let n = user.join("n");
    let p = n.clone();
    let guard = set_hook(move |point| {
        if point == Hook::BeforeMkdir(0) {
            fs::create_dir(&p)?;
            chown(&p, Some(NOBODY), Some(NOBODY))?;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    });
    let to = n.join("m").join("s.txt");
    let report = restore(&f, id, RestoreTo::Path(&to), RestoreOptions::new()).unwrap();
    drop(guard);
    assert_eq!(
        report.created_dirs,
        vec![n.join("m")],
        "the accepted directory is not ours"
    );
    let m = fs::metadata(n.join("m")).unwrap();
    assert_eq!((m.uid(), m.gid(), m.mode() & 0o7777), (NOBODY, NOBODY, 0o700));
    assert_eq!(fs::metadata(&to).unwrap().uid(), NOBODY);
}
