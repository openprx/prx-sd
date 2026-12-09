//! Vault and add tests (P002 batch 1e design 2.5, 2.7, 4.1, 14.2 item 6,
//! 14.3, 14.8), with deterministic hooks where another process races.
//!
//! Every file is inert test data created by the test.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::time::Duration;

use prx_sd_safefs::fsat::{DirInfo, FileId};
use prx_sd_safefs::hook::{Hook, set_hook};

use sha2::{Digest, Sha256};

use super::*;
use crate::RestoreDenied;
use crate::store::{VaultOwnerFacts, hard_link_allowed, root_add_permitted, vault_trusted};

/// A temporary directory and its physical path.
fn base() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().canonicalize().unwrap();
    (tmp, path)
}

fn open_vault(base: &Path) -> Quarantine {
    Quarantine::new(base.join("vault")).unwrap()
}

fn denial(err: &anyhow::Error) -> QuarantineDenied {
    err.downcast_ref::<QuarantineDenied>()
        .cloned()
        .unwrap_or_else(|| panic!("expected a QuarantineDenied refusal, got: {err:#}"))
}

/// Every name in the vault and `meta/` except the key and `meta` itself.
fn vault_files(vault_dir: &Path) -> Vec<String> {
    let mut names = Vec::new();
    for dir in [vault_dir.to_path_buf(), vault_dir.join("meta")] {
        for entry in fs::read_dir(&dir).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            if name != ".key" && name != "meta" {
                names.push(name);
            }
        }
    }
    names.sort();
    names
}

fn write(path: &Path, data: &[u8]) {
    fs::write(path, data).unwrap();
}

fn mkfifo(path: &Path) {
    let status = std::process::Command::new("mkfifo").arg(path).status().unwrap();
    assert!(status.success(), "mkfifo failed");
}

/// Run `f` on another thread and fail when it does not return within 5 s
/// (an open of a FIFO without `O_NONBLOCK` would block forever).
fn within_5s<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_secs(5))
        .expect("the operation blocked (FIFO opened without O_NONBLOCK?)")
}

fn stamp(path: &Path) -> FileStamp {
    FileStamp::of(&fs::metadata(path).unwrap()).unwrap()
}

/// The single entry of the vault.
fn only_entry(v: &Quarantine) -> (QuarantineId, QuarantineMeta) {
    match v.list().unwrap().as_slice() {
        [one] => one.clone(),
        other => panic!("expected one entry, got {}", other.len()),
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

fn dir_info(uid: u32, mode: u32, mount_trusted: bool) -> DirInfo {
    DirInfo {
        id: FileId { dev: 1, ino: 2 },
        uid,
        gid: 0,
        mode: 0o040_000 | mode,
        mount_trusted,
        trusted: true,
    }
}

/// Install a hook that records whether an add read its source; the stamp
/// check after the open refuses before anything is read (design 14.2 item 6).
fn watch_read() -> (prx_sd_safefs::hook::HookGuard, std::rc::Rc<std::cell::Cell<bool>>) {
    let read = std::rc::Rc::new(std::cell::Cell::new(false));
    let seen = std::rc::Rc::clone(&read);
    let guard = set_hook(move |point| {
        if point == Hook::AddAfterRead {
            seen.set(true);
        }
        Ok(())
    });
    (guard, read)
}

/// Resets the source size limit override when dropped.
struct LimitOverride;

impl LimitOverride {
    fn set(limit: u64) -> Self {
        SOURCE_LIMIT_OVERRIDE.with(|l| l.set(Some(limit)));
        Self
    }
}

impl Drop for LimitOverride {
    fn drop(&mut self) {
        SOURCE_LIMIT_OVERRIDE.with(|l| l.set(None));
    }
}

/// Install a hook that records whether an add got past its open checks
/// (`AddAfterOpen`) or read its source (`AddAfterRead`).
fn watch_open_and_read() -> (prx_sd_safefs::hook::HookGuard, std::rc::Rc<std::cell::Cell<bool>>) {
    let reached = std::rc::Rc::new(std::cell::Cell::new(false));
    let seen = std::rc::Rc::clone(&reached);
    let guard = set_hook(move |point| {
        if matches!(point, Hook::AddAfterOpen | Hook::AddAfterRead) {
            seen.set(true);
        }
        Ok(())
    });
    (guard, reached)
}

/// Resets the free-space floor override when dropped.
struct FloorOverride;

impl FloorOverride {
    fn set(floor: u64) -> Self {
        FLOOR_OVERRIDE.with(|f| f.set(Some(floor)));
        Self
    }
}

impl Drop for FloorOverride {
    fn drop(&mut self) {
        FLOOR_OVERRIDE.with(|f| f.set(None));
    }
}

#[test]
fn add_refuses_symlink_source() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let outside = base.join("outside.txt");
    write(&outside, b"readable regular file outside");
    let dir = base.join("d");
    fs::create_dir(&dir).unwrap();
    let link = dir.join("link");
    symlink(&outside, &link).unwrap();

    let err = v.quarantine(&link, "Test.Link").unwrap_err();
    assert_eq!(denial(&err), QuarantineDenied::Symlink { path: link.clone() });
    assert_eq!(fs::read(&outside).unwrap(), b"readable regular file outside");
    assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
    assert!(v.list().unwrap().is_empty());
    assert_eq!(vault_files(v.vault_dir()), Vec::<String>::new());
}

#[test]
fn add_refuses_path_through_symlink_in_world_writable_dir() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let shared = base.join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    let real = base.join("real");
    fs::create_dir(&real).unwrap();
    write(&real.join("x"), b"x");
    symlink(&real, shared.join("l")).unwrap();

    let err = v.quarantine(&shared.join("l").join("x"), "Test").unwrap_err();
    assert_eq!(denial(&err), QuarantineDenied::Symlink { path: shared.join("l") });
    assert_eq!(fs::read(real.join("x")).unwrap(), b"x");
    assert!(v.list().unwrap().is_empty());
}

#[test]
fn add_refuses_fifo_without_blocking() {
    let (_tmp, base) = base();
    let fifo = base.join("fifo");
    mkfifo(&fifo);
    let (vault_base, target) = (base, fifo.clone());
    let (refusal, entries) = within_5s(move || {
        let v = open_vault(&vault_base);
        let refusal = v.quarantine(&target, "Test.Fifo").map_err(|e| denial(&e));
        (refusal, v.list().unwrap().len())
    });
    assert_eq!(refusal, Err(QuarantineDenied::NotARegularFile { path: fifo.clone() }));
    assert!(fs::symlink_metadata(&fifo).unwrap().file_type().is_fifo());
    assert_eq!(entries, 0);
}

#[test]
fn add_refuses_directory() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let dir = base.join("dir");
    fs::create_dir(&dir).unwrap();
    let err = v.quarantine(&dir, "Test").unwrap_err();
    assert_eq!(denial(&err), QuarantineDenied::NotARegularFile { path: dir.clone() });
    assert!(dir.is_dir());
}

#[test]
fn add_refuses_parent_dir_component() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("x");
    write(&file, b"x");
    let dotdot = base.join("d").join("..").join("x");
    let err = v.quarantine(&dotdot, "Test").unwrap_err();
    assert_eq!(denial(&err), QuarantineDenied::ParentDirComponent { path: dotdot });
    assert!(file.exists());
}

#[test]
fn add_parent_swapped_after_read_unlinks_only_original() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let parent = base.join("p");
    fs::create_dir(&parent).unwrap();
    write(&parent.join("x"), b"original");
    let (p, moved) = (parent.clone(), base.join("p_moved"));
    let moved_in_hook = moved.clone();
    let guard = set_hook(move |point| {
        if point == Hook::AddAfterRead {
            fs::rename(&p, &moved_in_hook)?;
            fs::create_dir(&p)?;
            fs::write(p.join("x"), b"decoy")?;
        }
        Ok(())
    });
    let report = v.add(&parent.join("x"), "Test.Swap", AddOptions::new()).unwrap();
    drop(guard);

    // The name was unlinked in the walked directory (now at p_moved); the
    // decoy at the path is untouched.
    assert!(!moved.join("x").exists());
    assert_eq!(fs::read(parent.join("x")).unwrap(), b"decoy");
    let (id, meta) = only_entry(&v);
    assert_eq!(id, report.id);
    assert_eq!(meta.sha256, sha256_hex(b"original"));
}

#[test]
fn add_source_replaced_after_read_rolls_back() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("x");
    write(&file, b"original");
    let (f, aside) = (file.clone(), base.join("x.orig"));
    let aside_in_hook = aside.clone();
    let guard = set_hook(move |point| {
        if point == Hook::AddBeforeUnlink {
            fs::rename(&f, &aside_in_hook)?;
            fs::write(&f, b"replacement")?;
        }
        Ok(())
    });
    let err = v.quarantine(&file, "Test.Replace").unwrap_err();
    drop(guard);

    assert_eq!(denial(&err), QuarantineDenied::SourceChanged { path: file.clone() });
    assert_eq!(fs::read(&aside).unwrap(), b"original");
    assert_eq!(fs::read(&file).unwrap(), b"replacement");
    assert!(v.list().unwrap().is_empty());
    assert_eq!(vault_files(v.vault_dir()), Vec::<String>::new());
}

#[test]
fn add_hard_link_policy_refuses_foreign_owner_as_root() {
    // Root, sticky world-writable root directory (/tmp), root file, 2 names.
    assert!(!hard_link_allowed(0, 0, 2, &dir_info(0, 0o1777, true)));
    // Root, root-owned group-writable directory.
    assert!(!hard_link_allowed(0, 0, 2, &dir_info(0, 0o775, true)));
    // Root, a file owned by someone other than the directory's owner.
    assert!(!hard_link_allowed(0, 1001, 2, &dir_info(1000, 0o755, true)));
    // Root, the owner's own file in a group-writable directory it owns.
    assert!(!hard_link_allowed(0, 1000, 2, &dir_info(1000, 0o775, true)));
    // Root, the owner's own file in a 0755 directory it owns: accepted.
    assert!(hard_link_allowed(0, 1000, 2, &dir_info(1000, 0o755, true)));
    // Root, a file with one name: no extra rule.
    assert!(hard_link_allowed(0, 0, 1, &dir_info(1000, 0o1777, true)));
    // Non-root callers are unaffected.
    assert!(hard_link_allowed(1000, 0, 2, &dir_info(0, 0o1777, true)));
}

#[test]
fn vault_refuses_fifo_key_without_blocking() {
    let (_tmp, base) = base();
    let vault_dir = base.join("vault");
    fs::create_dir_all(vault_dir.join("meta")).unwrap();
    mkfifo(&vault_dir.join(".key"));
    let err = within_5s(move || Quarantine::new(vault_dir).err().map(|e| format!("{e:#}")));
    let err = err.expect("a FIFO key is refused");
    assert!(err.contains("not a regular file"), "{err}");
    assert!(err.contains(".key"), "{err}");
}

#[test]
fn vault_refuses_symlinked_key() {
    let (_tmp, base) = base();
    let vault_dir = base.join("vault");
    fs::create_dir_all(vault_dir.join("meta")).unwrap();
    write(&base.join("other_key"), &[7u8; 32]);
    symlink(base.join("other_key"), vault_dir.join(".key")).unwrap();
    let err = format!("{:#}", Quarantine::new(vault_dir).err().unwrap());
    assert!(err.contains("symbolic link"), "{err}");
}

#[test]
fn vault_refuses_oversized_metadata() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("x");
    write(&file, b"payload");
    let id = v.quarantine(&file, "Test.Big").unwrap();
    let meta_path = v.vault_dir().join("meta").join(format!("{id}.json"));
    // Still valid JSON (trailing whitespace), but over the 1 MiB cap.
    let mut json = fs::read(&meta_path).unwrap();
    json.resize(usize::try_from(MAX_META_LEN).unwrap() + 1, b' ');
    write(&meta_path, &json);

    assert!(v.list().unwrap().is_empty(), "an oversized metadata file is skipped");
    let err = format!("{:#}", v.restore(id, &base.join("out")).unwrap_err());
    assert!(err.contains("larger than allowed"), "{err}");
    assert!(err.contains(&format!("{id}.json")), "{err}");
    assert!(!base.join("out").exists());
}

#[test]
fn vault_list_reads_through_held_descriptor() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("x");
    write(&file, b"payload");
    let id = v.quarantine(&file, "Test.Held").unwrap();
    let meta_dir = v.vault_dir().join("meta");
    let original = fs::read(meta_dir.join(format!("{id}.json"))).unwrap();

    // The path `meta` now names another directory with a forged entry.
    fs::rename(&meta_dir, v.vault_dir().join("meta.held")).unwrap();
    fs::create_dir(&meta_dir).unwrap();
    let forged = String::from_utf8(original).unwrap().replace("Test.Held", "Forged");
    write(&meta_dir.join(format!("{}.json", Uuid::new_v4())), forged.as_bytes());

    let (listed, meta) = only_entry(&v);
    assert_eq!(listed, id);
    assert_eq!(meta.threat_name, "Test.Held");
}

#[test]
fn vault_full_refuses_add_and_writes_nothing() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("x");
    write(&file, b"payload");
    let floor = FloorOverride::set(u64::MAX);
    let err = v.quarantine(&file, "Test.Full").unwrap_err();
    drop(floor);
    match denial(&err) {
        QuarantineDenied::VaultFull { path, .. } => assert_eq!(path, v.vault_dir()),
        other => panic!("{other:?}"),
    }
    assert_eq!(fs::read(&file).unwrap(), b"payload");
    assert!(v.list().unwrap().is_empty());
    assert_eq!(vault_files(v.vault_dir()), Vec::<String>::new());
    // Control: the same add with the real floor goes through.
    v.quarantine(&file, "Test.Full").unwrap();
}

#[test]
fn space_floor_is_five_percent_capped_at_one_gib() {
    assert_eq!(space_floor(0), 0);
    assert_eq!(space_floor(100 << 20), 5 << 20);
    assert_eq!(space_floor(20 << 30), 1 << 30);
    assert_eq!(space_floor(u64::MAX), 1 << 30);
}

#[test]
fn vault_trust_requires_trusted_mount() {
    let root = dir_info(0, 0o755, true);
    assert!(vault_trusted(0, &root, &root, 0));
    let untrusted_mount = dir_info(0, 0o755, false);
    assert!(!vault_trusted(0, &untrusted_mount, &root, 0));
    assert!(!vault_trusted(0, &root, &untrusted_mount, 0));
    assert!(!vault_trusted(0, &dir_info(1000, 0o755, true), &root, 0));
    assert!(!vault_trusted(0, &root, &dir_info(1000, 0o755, true), 0));
    assert!(!vault_trusted(0, &root, &root, 1000));
    assert!(!vault_trusted(0, &dir_info(0, 0o775, true), &root, 0));
    assert!(!vault_trusted(0, &root, &dir_info(0, 0o757, true), 0));
    // A non-root process trusts its own vault.
    assert!(vault_trusted(1000, &untrusted_mount, &untrusted_mount, 1000));
}

#[test]
fn add_records_source_attributes() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("x");
    write(&file, b"payload");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
    let before = fs::metadata(&file).unwrap();
    let id = v.quarantine(&file, "Test.Attrs").unwrap();
    let entries = v.list().unwrap();
    let (_, meta) = entries.iter().find(|(e, _)| *e == id).unwrap();
    assert_eq!(meta.format_version, META_FORMAT_VERSION);
    assert_eq!(
        meta.source,
        Some(SourceAttributes {
            uid: before.uid(),
            gid: before.gid(),
            mode: 0o640,
            mtime: Some(DateTime::<Utc>::from(before.modified().unwrap())),
        })
    );
    let json = fs::read_to_string(v.vault_dir().join("meta").join(format!("{id}.json"))).unwrap();
    assert!(json.contains("\"format_version\": 3"), "{json}");
}

#[test]
fn vault_writes_stay_in_vault_after_meta_swap() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let outside = base.join("outside");
    fs::create_dir(&outside).unwrap();
    let meta_dir = v.vault_dir().join("meta");
    fs::rename(&meta_dir, v.vault_dir().join("meta.held")).unwrap();
    symlink(&outside, &meta_dir).unwrap();

    let file = base.join("x");
    write(&file, b"payload");
    let id = v.quarantine(&file, "Test.Swap").unwrap();
    assert_eq!(
        fs::read_dir(&outside).unwrap().count(),
        0,
        "nothing written through the link"
    );
    assert!(v.vault_dir().join("meta.held").join(format!("{id}.json")).exists());
    assert_eq!(v.list().unwrap().len(), 1);
}

#[test]
fn vault_delete_unlinks_relative_to_vault_dir() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("x");
    write(&file, b"payload");
    let id = v.quarantine(&file, "Test.Delete").unwrap();
    let vault_dir = v.vault_dir().to_path_buf();
    let moved = base.join("vault_moved");
    fs::rename(&vault_dir, &moved).unwrap();
    // Decoys with the entry's names at the old path.
    fs::create_dir_all(vault_dir.join("meta")).unwrap();
    write(&vault_dir.join(format!("{id}.e3")), b"decoy");
    write(&vault_dir.join("meta").join(format!("{id}.json")), b"decoy");

    v.delete(id).unwrap();
    assert!(!moved.join(format!("{id}.e3")).exists());
    assert!(!moved.join("meta").join(format!("{id}.json")).exists());
    assert_eq!(fs::read(vault_dir.join(format!("{id}.e3"))).unwrap(), b"decoy");
    assert_eq!(
        fs::read(vault_dir.join("meta").join(format!("{id}.json"))).unwrap(),
        b"decoy"
    );
    // A second delete of the same id is not an error.
    v.delete(id).unwrap();
}

#[test]
fn load_meta_refuses_symlinked_metadata_file() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("x");
    write(&file, b"payload");
    let id = v.quarantine(&file, "Test.MetaLink").unwrap();
    let meta_file = v.vault_dir().join("meta").join(format!("{id}.json"));
    let outside = base.join("outside.json");
    fs::rename(&meta_file, &outside).unwrap();
    symlink(&outside, &meta_file).unwrap();
    let before = fs::read(&outside).unwrap();

    assert!(v.list().unwrap().is_empty(), "a linked metadata file is never read");
    let err = format!("{:#}", v.restore(id, &base.join("out")).unwrap_err());
    assert!(err.contains("symbolic link"), "{err}");
    assert!(!base.join("out").exists());
    assert_eq!(fs::read(&outside).unwrap(), before);
}

#[test]
fn vault_refuses_symlinked_encrypted_file() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("x");
    write(&file, b"payload");
    let id = v.quarantine(&file, "Test.EncLink").unwrap();
    let enc = v.vault_dir().join(format!("{id}.e3"));
    let outside = base.join("outside.e3");
    fs::rename(&enc, &outside).unwrap();
    symlink(&outside, &enc).unwrap();
    let err = format!("{:#}", v.restore(id, &base.join("out")).unwrap_err());
    assert!(err.contains("symbolic link"), "{err}");
    assert!(!base.join("out").exists());
}

#[test]
fn old_metadata_loads_as_format_v1() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = Uuid::new_v4();
    let old = r#"{"original_path":"/x","threat_name":"Old","quarantine_time":"2026-01-01T00:00:00Z",
        "sha256":"00","file_size":1,"nonce":[0,0,0,0,0,0,0,0,0,0,0,0]}"#;
    write(&v.vault_dir().join("meta").join(format!("{id}.json")), old.as_bytes());
    let entries = v.list().unwrap();
    let (_, meta) = entries.iter().find(|(e, _)| *e == id).unwrap();
    assert_eq!(meta.format_version, 1);
    assert_eq!(meta.source, None);
    // Written back, the record has the version and no `source`.
    let json = serde_json::to_value(meta).unwrap();
    assert_eq!(json.get("format_version"), Some(&serde_json::json!(1)));
    assert!(json.get("source").is_none());
}

#[test]
fn restore_refuses_newer_metadata_format() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("x");
    write(&file, b"payload");
    let id = v.quarantine(&file, "Test.Newer").unwrap();
    let meta_file = v.vault_dir().join("meta").join(format!("{id}.json"));
    let json = fs::read_to_string(&meta_file)
        .unwrap()
        .replace("\"format_version\": 3", "\"format_version\": 4");
    write(&meta_file, json.as_bytes());

    let out = base.join("out");
    let err = v.restore(id, &out).unwrap_err();
    assert_eq!(
        err.downcast_ref::<RestoreDenied>(),
        Some(&RestoreDenied::UnsupportedFormat {
            path: meta_file,
            version: 4
        })
    );
    assert!(!out.exists());
    assert_eq!(v.list().unwrap().len(), 1, "the entry is still listed");
}

#[test]
fn add_with_expected_stamp_refuses_replaced_file() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("x");
    write(&file, b"scanned");
    let scanned = stamp(&file);
    // An atomic save after the scan: a new inode at the name.
    write(&base.join("x.new"), b"saved later");
    fs::rename(base.join("x.new"), &file).unwrap();

    let (guard, read) = watch_read();
    let err = v.add(&file, "Test", AddOptions::new().expect(scanned)).unwrap_err();
    drop(guard);
    assert!(!read.get(), "refused before the file was read");
    assert_eq!(denial(&err), QuarantineDenied::SourceChanged { path: file.clone() });
    assert_eq!(fs::read(&file).unwrap(), b"saved later");
    assert!(v.list().unwrap().is_empty());
    assert_eq!(vault_files(v.vault_dir()), Vec::<String>::new());
}

#[test]
fn add_with_expected_stamp_refuses_rewritten_file() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("x");
    write(&file, b"scanned");
    let scanned = stamp(&file);
    // In place: same inode, other size.
    write(&file, b"rewritten in place");
    assert_eq!(stamp(&file).ino, scanned.ino);

    let (guard, read) = watch_read();
    let err = v.add(&file, "Test", AddOptions::new().expect(scanned)).unwrap_err();
    drop(guard);
    assert!(!read.get(), "refused before the file was read");
    assert_eq!(denial(&err), QuarantineDenied::SourceChanged { path: file.clone() });
    assert_eq!(fs::read(&file).unwrap(), b"rewritten in place");
    assert!(v.list().unwrap().is_empty());
    assert_eq!(vault_files(v.vault_dir()), Vec::<String>::new());
}

#[test]
fn add_with_expected_stamp_refuses_modification_during_read() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("x");
    write(&file, b"scanned");
    let scanned = stamp(&file);
    let f = file.clone();
    let guard = set_hook(move |point| {
        if point == Hook::AddAfterRead {
            fs::OpenOptions::new().append(true).open(&f)?.write_all(b" appended")?;
        }
        Ok(())
    });
    let err = v.add(&file, "Test", AddOptions::new().expect(scanned)).unwrap_err();
    drop(guard);
    assert_eq!(denial(&err), QuarantineDenied::SourceChanged { path: file.clone() });
    assert_eq!(fs::read(&file).unwrap(), b"scanned appended");
    assert!(v.list().unwrap().is_empty());
    assert_eq!(vault_files(v.vault_dir()), Vec::<String>::new());
}

#[test]
fn add_without_stamp_takes_file_modified_during_read() {
    // Control for the test above: an unbound add compares only the identity
    // (design 2.5 unchanged), so the same append does not refuse it.
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("x");
    write(&file, b"scanned");
    let f = file.clone();
    let guard = set_hook(move |point| {
        if point == Hook::AddAfterRead {
            fs::OpenOptions::new().append(true).open(&f)?.write_all(b" appended")?;
        }
        Ok(())
    });
    v.add(&file, "Test", AddOptions::new()).unwrap();
    drop(guard);
    assert!(!file.exists());
}

#[test]
fn add_with_matching_stamp_quarantines() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("x");
    write(&file, b"scanned");
    let report = v.add(&file, "Test", AddOptions::new().expect(stamp(&file))).unwrap();
    assert!(!file.exists());
    assert_eq!(report.other_links, 0);
    let (id, meta) = only_entry(&v);
    assert_eq!(id, report.id);
    assert_eq!(meta.sha256, sha256_hex(b"scanned"));
}

#[test]
fn add_reports_other_links_for_own_hard_link() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("x");
    write(&file, b"linked content");
    let other = base.join("y");
    fs::hard_link(&file, &other).unwrap();
    let report = v.add(&file, "Test.Linked", AddOptions::new()).unwrap();
    assert_eq!(report.other_links, 1);
    assert!(!file.exists());
    assert_eq!(fs::read(&other).unwrap(), b"linked content");
    assert_eq!(v.list().unwrap().len(), 1);
}

#[test]
fn vault_new_creates_missing_dirs_0700() {
    let (_tmp, base) = base();
    let vault_dir = base.join("a").join("b").join("vault");
    let v = Quarantine::new(vault_dir.clone()).unwrap();
    assert_eq!(v.vault_dir(), vault_dir);
    for dir in [
        base.join("a"),
        base.join("a").join("b"),
        vault_dir.clone(),
        vault_dir.join("meta"),
    ] {
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o7777, 0o700, "{}", dir.display());
    }
    assert_eq!(fs::metadata(vault_dir.join(".key")).unwrap().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(vault_dir.join(".key")).unwrap().len(), 32);
}

/// Install a hook that, at `point`, puts a directory with `mode` at `path`
/// (after removing the one `mkdirat` just made there, if any).
fn plant_dir_at(point: Hook, path: &Path, mode: u32) -> prx_sd_safefs::hook::HookGuard {
    let p = path.to_path_buf();
    let mut done = false;
    set_hook(move |at| {
        if at == point && !done {
            done = true;
            if p.exists() {
                fs::remove_dir(&p)?;
            }
            fs::create_dir(&p)?;
            fs::set_permissions(&p, fs::Permissions::from_mode(mode))?;
        }
        Ok(())
    })
}

#[test]
fn vault_new_eexist_dir_writable_by_others_is_refused() {
    // Another process puts a directory that others can write at the vault's
    // name: before `mkdirat` (the call sees EEXIST) and right after it (the
    // directory it made is replaced before it is opened).
    for point in [Hook::BeforeMkdir(0), Hook::AfterMkdir(0)] {
        let (_tmp, base) = base();
        let planted = base.join("vault");
        let guard = plant_dir_at(point, &planted, 0o777);
        let err = Quarantine::new(planted.clone()).err().map(|e| format!("{e:#}"));
        drop(guard);
        let err = err.unwrap_or_else(|| panic!("{point:?}: a planted directory writable by others is refused"));
        assert!(err.contains(&planted.display().to_string()), "{point:?}: {err}");
        assert!(planted.is_dir(), "{point:?}: the planted directory is not removed");
        assert_eq!(
            fs::metadata(&planted).unwrap().mode() & 0o777,
            0o777,
            "{point:?}: nor changed"
        );
        assert_eq!(
            fs::read_dir(&planted).unwrap().count(),
            0,
            "{point:?}: nothing written into it"
        );
    }
}

#[test]
fn vault_new_accepts_eexist_dir_like_its_own() {
    // Control: a 0700 directory of the same user, put at the name before
    // `mkdirat`, is used.
    let (_tmp, base) = base();
    let planted = base.join("vault");
    let guard = plant_dir_at(Hook::BeforeMkdir(0), &planted, 0o700);
    let v = Quarantine::new(planted.clone());
    drop(guard);
    let v = v.unwrap();
    assert_eq!(v.vault_dir(), planted);
    assert!(planted.join(".key").exists());
}

#[test]
fn vault_new_cleanup_removes_only_own_levels() {
    let (_tmp, base) = base();
    let parent = base.join("parent");
    fs::create_dir(&parent).unwrap();
    let guard = set_hook(|point| {
        if point == Hook::AfterCreate {
            return Err(std::io::Error::other("injected failure after the directories"));
        }
        Ok(())
    });
    let err = Quarantine::new(parent.join("a").join("b"))
        .err()
        .map(|e| format!("{e:#}"));
    drop(guard);
    let err = err.expect("the injected failure fails new");
    assert!(err.contains("injected failure"), "{err}");
    assert!(parent.is_dir(), "the pre-existing parent is kept");
    assert_eq!(fs::read_dir(&parent).unwrap().count(), 0, "both created levels removed");
}

#[test]
fn vault_new_keeps_existing_vault_after_failure() {
    // A failure in an existing vault removes nothing that was there.
    let (_tmp, base) = base();
    let vault_dir = base.join("vault");
    fs::create_dir_all(vault_dir.join("meta")).unwrap();
    let guard = set_hook(|point| {
        if point == Hook::AfterCreate {
            return Err(std::io::Error::other("injected"));
        }
        Ok(())
    });
    assert!(Quarantine::new(vault_dir.clone()).is_err());
    drop(guard);
    assert!(vault_dir.join("meta").is_dir());
    assert!(!vault_dir.join(".key").exists(), "the partly written key is removed");
}

#[test]
fn quarantine_restore_round_trip_on_descriptors() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("x");
    write(&file, b"round trip");
    let id = v.quarantine(&file, "Test.RoundTrip").unwrap();
    assert!(!file.exists());
    let report = v
        .restore_with_options(id, RestoreTo::Path(&file), RestoreOptions::new())
        .unwrap();
    assert_eq!(report.path, file);
    assert_eq!(fs::read(&file).unwrap(), b"round trip");
    // A second vault value on the same directory reads the same key.
    let again = Quarantine::new(base.join("vault")).unwrap();
    assert_eq!(again.list().unwrap().len(), 1);
}

#[cfg(target_os = "linux")]
fn root_fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let (tmp, base) = base();
    assert_eq!(prx_sd_safefs::fsat::effective_uid(), 0, "run as root");
    // A root-owned 0600 file in a root-only directory.
    let secret_dir = base.join("secret");
    fs::create_dir(&secret_dir).unwrap();
    fs::set_permissions(&secret_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let secret = secret_dir.join("s.txt");
    write(&secret, b"root secret");
    fs::set_permissions(&secret, fs::Permissions::from_mode(0o600)).unwrap();
    (tmp, base, secret)
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs root"]
fn root_add_refuses_hard_link_to_root_owned_file() {
    let (_tmp, base, secret) = root_fixture();
    let v = open_vault(&base);
    // A directory owned by an unprivileged user, holding a hard link to the
    // root-owned file.
    let user_dir = base.join("user");
    fs::create_dir(&user_dir).unwrap();
    std::os::unix::fs::chown(&user_dir, Some(65534), Some(65534)).unwrap();
    let link = user_dir.join("x");
    fs::hard_link(&secret, &link).unwrap();

    let err = v.quarantine(&link, "Test.Root").unwrap_err();
    assert_eq!(
        denial(&err),
        QuarantineDenied::HardLinked {
            path: link.clone(),
            links: 2
        }
    );
    assert_eq!(fs::read(&secret).unwrap(), b"root secret");
    assert!(link.exists());
    assert!(v.list().unwrap().is_empty());

    // Control: the user's own hard-linked file in their own 0755 directory.
    let own = user_dir.join("own");
    write(&own, b"own");
    std::os::unix::fs::chown(&own, Some(65534), Some(65534)).unwrap();
    fs::hard_link(&own, user_dir.join("own2")).unwrap();
    let report = v.add(&own, "Test.Own", AddOptions::new()).unwrap();
    assert_eq!(report.other_links, 1);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs root"]
fn root_add_refuses_root_owned_link_in_sticky_dir() {
    let (_tmp, base, secret) = root_fixture();
    let v = open_vault(&base);
    let sticky = base.join("sticky");
    fs::create_dir(&sticky).unwrap();
    fs::set_permissions(&sticky, fs::Permissions::from_mode(0o1777)).unwrap();
    let link = sticky.join("x");
    fs::hard_link(&secret, &link).unwrap();

    let err = v.quarantine(&link, "Test.Sticky").unwrap_err();
    assert_eq!(
        denial(&err),
        QuarantineDenied::HardLinked {
            path: link.clone(),
            links: 2
        }
    );
    assert_eq!(fs::read(&secret).unwrap(), b"root secret");
    assert!(link.exists());
    assert!(v.list().unwrap().is_empty());
}

#[test]
fn add_refuses_sparse_source_above_size_limit_before_reading() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("sparse");
    let f = fs::File::create(&file).unwrap();
    f.set_len(4097).unwrap(); // sparse: no data blocks written
    drop(f);
    let limit = LimitOverride::set(4096);
    let (guard, reached) = watch_open_and_read();
    let err = v.quarantine(&file, "Test.Big").unwrap_err();
    drop(guard);
    drop(limit);
    assert_eq!(
        denial(&err),
        QuarantineDenied::SourceTooLarge {
            path: file.clone(),
            size: 4097,
            limit: 4096
        }
    );
    assert!(!reached.get(), "refused before anything was read");
    assert_eq!(fs::metadata(&file).unwrap().len(), 4097, "the source stays");
    assert_eq!(vault_files(v.vault_dir()), Vec::<String>::new());
}

#[test]
fn add_size_limit_boundary() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let at = base.join("at");
    write(&at, &[b'a'; 100]);
    let over = base.join("over");
    write(&over, &[b'o'; 101]);
    let limit = LimitOverride::set(100);
    let accepted = v.quarantine(&at, "Test");
    let refused = v.quarantine(&over, "Test").map_err(|e| denial(&e));
    drop(limit);
    accepted.unwrap();
    assert!(!at.exists(), "a file exactly at the limit is quarantined");
    assert!(
        matches!(
            refused,
            Err(QuarantineDenied::SourceTooLarge {
                size: 101,
                limit: 100,
                ..
            })
        ),
        "{refused:?}"
    );
    assert!(over.exists());
    assert_eq!(v.list().unwrap().len(), 1);
    assert_eq!(
        MAX_SOURCE_LEN,
        MAX_ENCRYPTED_LEN - 16,
        "the real limit is what restore reads back"
    );
}

/// Change the source through another handle right after the add opened it.
fn change_after_open(file: &Path, change: fn(&Path) -> std::io::Result<()>) -> prx_sd_safefs::hook::HookGuard {
    let f = file.to_path_buf();
    set_hook(move |point| {
        if point == Hook::AddAfterOpen {
            change(&f)?;
        }
        Ok(())
    })
}

#[test]
fn add_source_grown_before_read_end_is_source_changed() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("x");
    write(&file, b"original");
    let guard = change_after_open(&file, |f| {
        fs::OpenOptions::new().append(true).open(f)?.write_all(b" grown")
    });
    let err = v.quarantine(&file, "Test").unwrap_err();
    drop(guard);
    assert_eq!(denial(&err), QuarantineDenied::SourceChanged { path: file.clone() });
    assert_eq!(fs::read(&file).unwrap(), b"original grown");
    assert_eq!(vault_files(v.vault_dir()), Vec::<String>::new());
}

#[test]
fn add_source_shrunk_before_read_end_is_source_changed() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("x");
    write(&file, b"original");
    let guard = change_after_open(&file, |f| fs::OpenOptions::new().write(true).open(f)?.set_len(3));
    let err = v.quarantine(&file, "Test").unwrap_err();
    drop(guard);
    assert_eq!(denial(&err), QuarantineDenied::SourceChanged { path: file.clone() });
    assert_eq!(fs::read(&file).unwrap(), b"ori");
    assert_eq!(vault_files(v.vault_dir()), Vec::<String>::new());
}

/// An endless source (a file that keeps growing while it is read) that counts
/// what it hands out and fails once a reader goes far past any sane bound, so
/// a missing bound shows up as a failure instead of an endless read.
struct EndlessSource {
    served: u64,
}

impl EndlessSource {
    const GIVE_UP: u64 = 1 << 20;
}

impl std::io::Read for EndlessSource {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.served >= Self::GIVE_UP {
            return Err(std::io::Error::other("read went past the bound"));
        }
        let n = std::io::repeat(0x41).read(buf)?;
        self.served += n as u64;
        Ok(n)
    }
}

/// Audit R2-MF-1: the add reads at most the opened size plus one byte, so a
/// source grown during the read is refused without being read into memory.
#[test]
fn add_read_of_growing_source_stops_after_size_plus_one() {
    let shown = Path::new("/vault-test/growing");
    let size = 8;
    let mut source = EndlessSource { served: 0 };
    let err = read_opened(&mut source, size, shown, &mut Vec::new()).unwrap_err();
    assert_eq!(
        denial(&err),
        QuarantineDenied::SourceChanged {
            path: shown.to_path_buf()
        }
    );
    assert_eq!(source.served, size + 1, "the read must stop after size + 1 bytes");
}

#[test]
fn add_refuses_source_under_missing_parent() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let parent = base.join("a");
    fs::create_dir(&parent).unwrap();
    let ancestor_file = parent.join("x");
    write(&ancestor_file, b"a different file of the same name");
    let err = v.quarantine(&parent.join("missing").join("x"), "Test").unwrap_err();
    let not_found = err
        .chain()
        .filter_map(|c| c.downcast_ref::<std::io::Error>())
        .any(|e| e.kind() == std::io::ErrorKind::NotFound);
    assert!(not_found, "{err:#}");
    assert_eq!(fs::read(&ancestor_file).unwrap(), b"a different file of the same name");
    assert!(v.list().unwrap().is_empty());
    assert_eq!(vault_files(v.vault_dir()), Vec::<String>::new());
}

#[test]
fn add_with_max_len_refuses_larger_source_before_reading() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("x");
    write(&file, b"eleven byte");
    let (guard, reached) = watch_open_and_read();
    let err = v.add(&file, "Test", AddOptions::new().max_len(10)).unwrap_err();
    drop(guard);
    assert_eq!(
        denial(&err),
        QuarantineDenied::SourceTooLarge {
            path: file.clone(),
            size: 11,
            limit: 10
        }
    );
    assert!(!reached.get(), "refused before anything was read");
    assert_eq!(fs::read(&file).unwrap(), b"eleven byte");
    assert_eq!(vault_files(v.vault_dir()), Vec::<String>::new());
    // At the limit: quarantined.
    v.add(&file, "Test", AddOptions::new().max_len(11)).unwrap();
    assert!(!file.exists());
}

#[test]
fn add_effective_limit_is_smaller_of_max_len_and_vault_limit() {
    assert_eq!(effective_limit(None, 100), 100);
    assert_eq!(effective_limit(Some(10), 100), 10);
    assert_eq!(effective_limit(Some(100), 100), 100);
    assert_eq!(effective_limit(Some(1000), 100), 100);
    assert_eq!(effective_limit(Some(u64::MAX), MAX_SOURCE_LEN), MAX_SOURCE_LEN);
    assert_eq!(effective_limit(Some(0), MAX_SOURCE_LEN), 0);
}

#[test]
fn add_buffer_reservation_failure_is_an_error() {
    let shown = Path::new("/vault-test/huge");
    // More than isize::MAX bytes can never be reserved: an error, no abort.
    let huge = u64::try_from(isize::MAX).unwrap() + 1;
    let err = reserve_add_buffer(huge, shown).unwrap_err();
    let text = format!("{err:#}");
    assert!(text.starts_with("not enough memory to quarantine"), "{text}");
    assert!(text.contains("left in place: /vault-test/huge"), "{text}");
    assert!(err.downcast_ref::<QuarantineDenied>().is_none(), "not a refusal");
    // A normal size reserves room for the plaintext and the tag, and nothing more.
    let ok = reserve_add_buffer(100, shown).unwrap();
    assert_eq!(ok.len(), 0);
    assert!(ok.capacity() >= 116);
}

#[test]
fn add_and_restore_roundtrip_after_in_place_encryption() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("x");
    let content: Vec<u8> = (0..=255u8).cycle().take(70_000).collect();
    write(&file, &content);
    let id = v.quarantine(&file, "Test.InPlace").unwrap();
    let (_, meta) = only_entry(&v);
    assert_eq!(meta.sha256, sha256_hex(&content));
    assert_eq!(meta.file_size, content.len() as u64);
    // The vault file is the ciphertext plus the 16-byte tag of its one
    // segment, not the plaintext.
    let enc = fs::read(v.vault_dir().join(format!("{id}.e3"))).unwrap();
    assert_eq!(enc.len(), content.len() + 16);
    assert_ne!(enc.get(..content.len()), Some(content.as_slice()));
    v.restore(id, &file).unwrap();
    let restored = fs::read(&file).unwrap();
    assert_eq!(restored, content);
    assert_eq!(sha256_hex(&restored), meta.sha256);
}

/// Audit 1e-2b-1 round 3 F3-1: the add's own read path stays bounded when
/// the source grows after the open (a sparse `set_len` far past the opened
/// size): `SourceChanged`, and exactly `size + 1` bytes were read.
#[test]
fn add_read_all_stays_bounded_when_source_grows_after_open() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("x");
    write(&file, b"ten bytes!");
    let guard = change_after_open(&file, |f| fs::OpenOptions::new().write(true).open(f)?.set_len(64 << 20));
    LAST_ADD_READ.with(|last| last.set(None));
    let err = v.quarantine(&file, "Test").unwrap_err();
    drop(guard);
    assert_eq!(denial(&err), QuarantineDenied::SourceChanged { path: file.clone() });
    assert_eq!(
        LAST_ADD_READ.with(std::cell::Cell::get),
        Some(11),
        "read at most size + 1 bytes"
    );
    assert_eq!(fs::metadata(&file).unwrap().len(), 64 << 20, "the source stays");
    assert_eq!(vault_files(v.vault_dir()), Vec::<String>::new());
}

#[test]
fn root_add_permitted_rule() {
    let facts = |vault: DirInfo, meta: DirInfo, key_uid| VaultOwnerFacts { vault, meta, key_uid };
    let trusted = facts(dir_info(0, 0o700, true), dir_info(0, 0o700, true), 0);
    let owned = facts(dir_info(1000, 0o700, true), dir_info(1000, 0o700, true), 1000);
    // Root into a vault it trusts: any source.
    assert_eq!(root_add_permitted(0, &trusted, 0), Ok(()));
    assert_eq!(root_add_permitted(0, &trusted, 1000), Ok(()));
    // Root into a vault with a single owner U: only U's files.
    assert_eq!(root_add_permitted(0, &owned, 1000), Ok(()));
    assert_eq!(root_add_permitted(0, &owned, 0), Err(Some(1000)));
    assert_eq!(root_add_permitted(0, &owned, 1001), Err(Some(1000)));
    // No single owner: refused, whatever the source.
    for no_owner in [
        facts(dir_info(1000, 0o700, true), dir_info(1000, 0o700, true), 0), // key root's
        facts(dir_info(1000, 0o700, true), dir_info(0, 0o700, true), 1000), // meta root's
        facts(dir_info(1000, 0o770, true), dir_info(1000, 0o700, true), 1000), // group-writable
        facts(dir_info(1000, 0o700, true), dir_info(1000, 0o702, true), 1000), // others-writable meta
        facts(dir_info(1000, 0o700, false), dir_info(1000, 0o700, true), 1000), // untrusted mount
        facts(dir_info(1000, 0o700, true), dir_info(1000, 0o700, false), 1000),
        facts(dir_info(0, 0o777, true), dir_info(0, 0o700, true), 0), // root-owned, writable by others
    ] {
        assert_eq!(root_add_permitted(0, &no_owner, 1000), Err(None), "{no_owner:?}");
        assert_eq!(crate::store::single_owner(&no_owner), None, "{no_owner:?}");
        // A non-root process is never limited by this rule.
        assert_eq!(root_add_permitted(1000, &no_owner, 1000), Ok(()));
        assert_eq!(root_add_permitted(1000, &no_owner, 0), Ok(()));
    }
    assert_eq!(crate::store::single_owner(&owned), Some(1000));
    assert_eq!(root_add_permitted(1000, &owned, 0), Ok(()));
}

/// Resets the injected effective uid of the root-add rule when dropped.
struct RuleEuid;

impl RuleEuid {
    fn set(euid: u32) -> Self {
        RULE_EUID_OVERRIDE.with(|e| e.set(Some(euid)));
        Self
    }
}

impl Drop for RuleEuid {
    fn drop(&mut self) {
        RULE_EUID_OVERRIDE.with(|e| e.set(None));
    }
}

/// The root-add rule is called by `add`, after the open and before anything
/// is read: driven without root by injecting euid 0 for the rule only.
#[test]
fn add_as_root_into_vault_without_single_owner_is_refused() {
    let (_tmp, base) = base();
    // A vault directory writable by its group has no single owner.
    let vault_dir = base.join("vault");
    fs::create_dir(&vault_dir).unwrap();
    fs::set_permissions(&vault_dir, fs::Permissions::from_mode(0o770)).unwrap();
    let v = Quarantine::new(vault_dir.clone()).unwrap();
    assert_eq!(v.single_owner(), None);
    let file = base.join("x");
    write(&file, b"inert");
    let uid = fs::metadata(&file).unwrap().uid();
    let euid = RuleEuid::set(0);
    let (guard, reached) = watch_open_and_read();
    let err = v.quarantine(&file, "Test").unwrap_err();
    drop(guard);
    drop(euid);
    assert_eq!(
        denial(&err),
        QuarantineDenied::UntrustedVault {
            path: vault_dir,
            file: file.clone(),
            source_uid: uid,
            vault_uid: None
        }
    );
    assert_eq!(denial(&err).kind(), "untrusted_vault");
    assert!(
        err.to_string().contains("has no single owner; it was left in place"),
        "{err}"
    );
    assert!(!reached.get(), "refused before anything was read");
    assert_eq!(fs::read(&file).unwrap(), b"inert");
    assert_eq!(vault_files(v.vault_dir()), Vec::<String>::new());

    // Control: without the injected euid the same add succeeds.
    v.quarantine(&file, "Test").unwrap();
    assert!(!file.exists());
}

/// Root-container fixture for design 15.3: a vault created by root, then
/// handed to uid 65534 (vault directory, `meta/` and, unless `key_stays_root`,
/// the key), reopened; and a root-owned `0600` source.
#[cfg(target_os = "linux")]
fn root_vault_owned_by_nobody(key_stays_root: bool) -> (tempfile::TempDir, PathBuf, Quarantine, PathBuf) {
    let (tmp, base, secret) = root_fixture();
    let vault_dir = base.join("vault");
    drop(Quarantine::new(vault_dir.clone()).unwrap());
    let chown = |p: &Path| std::os::unix::fs::chown(p, Some(65534), Some(65534)).unwrap();
    chown(&vault_dir);
    chown(&vault_dir.join("meta"));
    if !key_stays_root {
        chown(&vault_dir.join(".key"));
    }
    let v = Quarantine::new(vault_dir).unwrap();
    assert!(!v.is_trusted());
    (tmp, base, v, secret)
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs root"]
fn root_add_into_user_owned_vault_refuses_root_owned_file() {
    let (_tmp, _base, v, secret) = root_vault_owned_by_nobody(false);
    assert_eq!(
        v.single_owner(),
        Some(65534),
        "the test directory must be on a file system whose ownership is trusted"
    );
    let err = v.quarantine(&secret, "Test.Root").unwrap_err();
    assert_eq!(
        denial(&err),
        QuarantineDenied::UntrustedVault {
            path: v.vault_dir().to_path_buf(),
            file: secret.clone(),
            source_uid: 0,
            vault_uid: Some(65534)
        }
    );
    assert_eq!(fs::read(&secret).unwrap(), b"root secret");
    assert_eq!(vault_files(v.vault_dir()), Vec::<String>::new());
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs root"]
fn root_add_into_user_owned_vault_accepts_vault_owners_file() {
    let (_tmp, base, v, _secret) = root_vault_owned_by_nobody(false);
    assert_eq!(v.single_owner(), Some(65534));
    let own = base.join("own.bin");
    write(&own, b"the vault owner's file");
    std::os::unix::fs::chown(&own, Some(65534), Some(65534)).unwrap();
    v.quarantine(&own, "Test.Own").unwrap();
    assert!(!own.exists());
    assert_eq!(v.list().unwrap().len(), 1);
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs root"]
fn root_add_into_mixed_owner_vault_refuses_all() {
    let (_tmp, base, v, _secret) = root_vault_owned_by_nobody(true);
    assert_eq!(v.single_owner(), None, "the key is root's: no single owner");
    let own = base.join("own.bin");
    write(&own, b"the directory owner's file");
    std::os::unix::fs::chown(&own, Some(65534), Some(65534)).unwrap();
    let err = v.quarantine(&own, "Test.Mixed").unwrap_err();
    assert_eq!(
        denial(&err),
        QuarantineDenied::UntrustedVault {
            path: v.vault_dir().to_path_buf(),
            file: own.clone(),
            source_uid: 65534,
            vault_uid: None
        }
    );
    assert_eq!(fs::read(&own).unwrap(), b"the directory owner's file");
    assert_eq!(vault_files(v.vault_dir()), Vec::<String>::new());
}

// ---- Batch 1e-3: vault key (design 15.4), add stages (15.5), orphans ----

/// Temporary key names in `vault_dir` (none when it does not exist).
fn key_temps(vault_dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(vault_dir) else {
        return Vec::new();
    };
    entries
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with(".key.tmp-"))
        .collect()
}

#[test]
fn vault_key_created_through_temporary_link() {
    let (_tmp, base) = base();
    let vault_dir = base.join("vault");
    let seen = std::rc::Rc::new(std::cell::RefCell::new(None));
    let (dir, s) = (vault_dir.clone(), seen.clone());
    let guard = set_hook(move |point| {
        if point == Hook::BeforeLink {
            // The key is complete in the temporary file and not yet at `.key`.
            let temps = key_temps(&dir);
            let temp = dir.join(temps.first().unwrap());
            let meta = fs::metadata(&temp).unwrap();
            *s.borrow_mut() = Some((temps, meta.len(), meta.mode() & 0o777, dir.join(".key").exists()));
        }
        Ok(())
    });
    let v = Quarantine::new(vault_dir.clone()).unwrap();
    drop(guard);
    let (temps, len, mode, key_existed) = seen.borrow_mut().take().expect("BeforeLink reached");
    let [temp] = temps.as_slice() else {
        panic!("one temporary key expected: {temps:?}");
    };
    assert_eq!(temp.len(), ".key.tmp-".len() + 32, "{temps:?}");
    assert_eq!((len, mode, key_existed), (32, 0o600, false));
    assert_eq!(key_temps(&vault_dir), Vec::<String>::new(), "temporary name removed");
    let key = fs::metadata(vault_dir.join(".key")).unwrap();
    assert_eq!((key.len(), key.mode() & 0o777, key.nlink()), (32, 0o600, 1));
    // The key in memory is the key on disk: a second vault reads the entry.
    let file = base.join("x");
    write(&file, b"keyed");
    let id = v.quarantine(&file, "Test").unwrap();
    let again = Quarantine::new(vault_dir).unwrap();
    again.restore(id, &file).unwrap();
    assert_eq!(fs::read(&file).unwrap(), b"keyed");

    // A write that fails after the exclusive create leaves no `.key` and no
    // temporary file (design 15.4).
    let failed_dir = base.join("failed");
    fs::create_dir_all(failed_dir.join("meta")).unwrap();
    fs::set_permissions(&failed_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(failed_dir.join("meta"), fs::Permissions::from_mode(0o700)).unwrap();
    let guard = set_hook(|point| {
        if point == Hook::AfterCreate {
            return Err(std::io::Error::other("injected key write failure"));
        }
        Ok(())
    });
    assert!(Quarantine::new(failed_dir.clone()).is_err());
    drop(guard);
    assert!(!failed_dir.join(".key").exists(), "no partial key");
    assert!(failed_dir.is_dir(), "the existing vault directory is kept");
    assert_eq!(key_temps(&failed_dir), Vec::<String>::new(), "temporary key removed");
}

#[test]
fn vault_key_race_reads_winner() {
    let (_tmp, base) = base();
    let vault_dir = base.join("vault");
    // Another process links its key between our temporary write and link.
    let winner = Quarantine::new(base.join("winner")).unwrap();
    let winner_key = fs::read(base.join("winner").join(".key")).unwrap();
    let (dir, k) = (vault_dir.clone(), winner_key.clone());
    let guard = set_hook(move |point| {
        if point == Hook::BeforeLink {
            fs::write(dir.join(".key"), &k)?;
            fs::set_permissions(dir.join(".key"), fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    });
    let v = Quarantine::new(vault_dir.clone()).unwrap();
    drop(guard);
    assert_eq!(
        fs::read(vault_dir.join(".key")).unwrap(),
        winner_key,
        "the winner's key is kept"
    );
    assert_eq!(key_temps(&vault_dir), Vec::<String>::new(), "temporary name removed");
    // The loser uses the winner's key: an entry it writes is readable with it.
    let file = base.join("x");
    write(&file, b"raced");
    let id = v.quarantine(&file, "Test").unwrap();
    fs::copy(
        vault_dir.join(format!("{id}.e3")),
        base.join("winner").join(format!("{id}.e3")),
    )
    .unwrap();
    fs::copy(
        vault_dir.join("meta").join(format!("{id}.json")),
        base.join("winner").join("meta").join(format!("{id}.json")),
    )
    .unwrap();
    winner.restore(id, &file).unwrap();
    assert_eq!(fs::read(&file).unwrap(), b"raced");
}

#[test]
fn vault_key_short_error_names_recovery() {
    let (_tmp, base) = base();
    let vault_dir = base.join("vault");
    drop(Quarantine::new(vault_dir.clone()).unwrap());
    fs::write(vault_dir.join(".key"), [7u8; 16]).unwrap();
    let Err(err) = Quarantine::new(vault_dir.clone()) else {
        panic!("a short key must be refused");
    };
    let err = format!("{err:#}");
    assert!(err.contains("expected 32 bytes, got 16"), "{err}");
    assert!(err.contains(&vault_dir.join(".key").display().to_string()), "{err}");
    assert!(err.contains("`sd quarantine list` is empty"), "{err}");
    assert!(err.contains("remove this file and the key is created again"), "{err}");
    assert!(err.contains("restore it from a backup"), "{err}");
    assert_eq!(
        fs::read(vault_dir.join(".key")).unwrap(),
        [7u8; 16],
        "never regenerated"
    );
}

// ---- Design 15.4a: key creation without hard links, reader rules ----

/// An OS error as the file system would return it.
fn os_err(e: rustix::io::Errno) -> std::io::Error {
    std::io::Error::from_raw_os_error(e.raw_os_error())
}

/// An existing, empty vault directory with `meta/`, both `0700`.
fn empty_vault(base: &Path) -> PathBuf {
    let dir = base.join("vault");
    fs::create_dir_all(dir.join("meta")).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(dir.join("meta"), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

type Points = std::rc::Rc<std::cell::RefCell<Vec<Hook>>>;

/// Install a hook that records every key point and runs `act` on it.
fn key_hook(act: impl FnMut(Hook) -> std::io::Result<()> + 'static) -> (prx_sd_safefs::hook::HookGuard, Points) {
    let points: Points = Points::default();
    let seen = points.clone();
    let mut act = act;
    let guard = set_hook(move |point| {
        seen.borrow_mut().push(point);
        act(point)
    });
    (guard, points)
}

/// Force a rung: 1 as is, 2 with the link unsupported, 3 with the rename
/// unsupported too.
fn force_rung(rung: u8, point: Hook) -> std::io::Result<()> {
    match point {
        Hook::BeforeLink if rung >= 2 => Err(os_err(rustix::io::Errno::NOTSUP)),
        Hook::BeforeRenameNoReplace if rung >= 3 => Err(os_err(rustix::io::Errno::INVAL)),
        _ => Ok(()),
    }
}

/// The key `v` uses equals the key on disk: an entry it writes restores
/// through a fresh vault.
fn assert_key_is_disk_key(base: &Path, v: &Quarantine, vault_dir: &Path, tag: &str) {
    assert_eq!(
        v.store.key().as_slice(),
        fs::read(vault_dir.join(".key")).unwrap().as_slice(),
        "{tag}"
    );
    let file = base.join(format!("payload-{tag}"));
    write(&file, tag.as_bytes());
    let id = v.quarantine(&file, "Test").unwrap();
    Quarantine::new(vault_dir.to_path_buf())
        .unwrap()
        .restore(id, &file)
        .unwrap();
    assert_eq!(fs::read(&file).unwrap(), tag.as_bytes());
}

fn assert_good_key(vault_dir: &Path) {
    let key = fs::symlink_metadata(vault_dir.join(".key")).unwrap();
    assert!(key.is_file());
    assert_eq!((key.len(), key.mode() & 0o777, key.nlink()), (32, 0o600, 1));
    assert_eq!(key_temps(vault_dir), Vec::<String>::new(), "no temporary key left");
}

#[test]
fn vault_key_link_unsupported_falls_back_to_rename() {
    for errno in [rustix::io::Errno::NOTSUP, rustix::io::Errno::PERM] {
        let (_tmp, base) = base();
        let vault_dir = base.join("vault");
        let (guard, points) = key_hook(move |point| match point {
            Hook::BeforeLink => Err(os_err(errno)),
            _ => Ok(()),
        });
        let v = Quarantine::new(vault_dir.clone()).unwrap();
        drop(guard);
        let points = points.borrow().clone();
        assert!(points.contains(&Hook::BeforeRenameNoReplace), "{errno:?}: {points:?}");
        assert!(!points.contains(&Hook::BeforeKeyCreate), "{errno:?}: {points:?}");
        assert!(!points.contains(&Hook::KeyTaken), "{errno:?}: {points:?}");
        assert_good_key(&vault_dir);
        assert_key_is_disk_key(&base, &v, &vault_dir, "rename");
    }
}

#[test]
fn vault_key_rename_race_reads_winner() {
    let (_tmp, base) = base();
    let winner = Quarantine::new(base.join("winner")).unwrap();
    let winner_key = fs::read(base.join("winner").join(".key")).unwrap();
    let vault_dir = base.join("vault");
    let (dir, k) = (vault_dir.clone(), winner_key.clone());
    let (guard, points) = key_hook(move |point| match point {
        Hook::BeforeLink => Err(os_err(rustix::io::Errno::NOTSUP)),
        Hook::BeforeRenameNoReplace => {
            fs::write(dir.join(".key"), &k)?;
            fs::set_permissions(dir.join(".key"), fs::Permissions::from_mode(0o600))
        }
        _ => Ok(()),
    });
    let v = Quarantine::new(vault_dir.clone()).unwrap();
    drop(guard);
    assert!(points.borrow().contains(&Hook::KeyTaken));
    assert_eq!(
        fs::read(vault_dir.join(".key")).unwrap(),
        winner_key,
        "the winner's key is kept"
    );
    assert_eq!(key_temps(&vault_dir), Vec::<String>::new(), "temporary key removed");
    // An entry the loser writes restores from the winner's vault.
    let file = base.join("x");
    write(&file, b"raced rename");
    let id = v.quarantine(&file, "Test").unwrap();
    for name in [format!("{id}.e3"), format!("meta/{id}.json")] {
        fs::copy(vault_dir.join(&name), base.join("winner").join(&name)).unwrap();
    }
    winner.restore(id, &file).unwrap();
    assert_eq!(fs::read(&file).unwrap(), b"raced rename");
}

#[test]
fn vault_key_rename_unsupported_falls_back_to_exclusive_create() {
    for errno in [rustix::io::Errno::INVAL, rustix::io::Errno::NOTSUP] {
        let (_tmp, base) = base();
        let vault_dir = base.join("vault");
        let (guard, points) = key_hook(move |point| match point {
            Hook::BeforeLink => Err(os_err(rustix::io::Errno::NOTSUP)),
            Hook::BeforeRenameNoReplace => Err(os_err(errno)),
            _ => Ok(()),
        });
        let v = Quarantine::new(vault_dir.clone()).unwrap();
        drop(guard);
        let points = points.borrow().clone();
        assert!(points.contains(&Hook::BeforeKeyCreate), "{errno:?}: {points:?}");
        assert!(!points.contains(&Hook::KeyTaken), "{errno:?}: {points:?}");
        assert_good_key(&vault_dir);
        assert_key_is_disk_key(&base, &v, &vault_dir, "create");
    }
}

#[test]
fn vault_key_exclusive_create_race_reads_winner() {
    let (_tmp, base) = base();
    let vault_dir = base.join("vault");
    let winner_key = [0x42u8; 32];
    let dir = vault_dir.clone();
    let (guard, points) = key_hook(move |point| {
        if point == Hook::BeforeKeyCreate {
            fs::write(dir.join(".key"), winner_key)?;
        }
        force_rung(3, point)
    });
    let v = Quarantine::new(vault_dir.clone()).unwrap();
    drop(guard);
    assert!(points.borrow().contains(&Hook::KeyTaken));
    assert_eq!(
        fs::read(vault_dir.join(".key")).unwrap(),
        winner_key,
        "never truncated or replaced"
    );
    assert_eq!(v.store.key(), &winner_key);
    assert_eq!(key_temps(&vault_dir), Vec::<String>::new());
}

#[test]
fn vault_key_exclusive_create_write_failure_leaves_no_key() {
    let (_tmp, base) = base();
    let vault_dir = empty_vault(&base);
    let (guard, _points) = key_hook(|point| {
        if point == Hook::AfterKeyCreate {
            return Err(std::io::Error::other("injected key write failure"));
        }
        force_rung(3, point)
    });
    let result = Quarantine::new(vault_dir.clone());
    drop(guard);
    let Err(err) = result else {
        panic!("a failed rung-3 write must fail the open");
    };
    let text = format!("{err:#}");
    assert!(text.contains(&vault_dir.join(".key").display().to_string()), "{text}");
    assert!(!vault_dir.join(".key").exists(), "no partial key");
    assert_eq!(key_temps(&vault_dir), Vec::<String>::new());
    assert!(vault_dir.is_dir(), "the existing vault directory is kept");
}

#[test]
fn vault_key_other_link_error_fails() {
    let (_tmp, base) = base();
    let vault_dir = empty_vault(&base);
    let (guard, points) = key_hook(|point| match point {
        Hook::BeforeLink => Err(os_err(rustix::io::Errno::ACCESS)),
        _ => Ok(()),
    });
    let result = Quarantine::new(vault_dir.clone());
    drop(guard);
    let Err(err) = result else {
        panic!("EACCES from the link must fail the open");
    };
    let io = err.chain().find_map(|c| c.downcast_ref::<std::io::Error>()).unwrap();
    assert_eq!(
        io.raw_os_error(),
        Some(rustix::io::Errno::ACCESS.raw_os_error()),
        "{err:#}"
    );
    assert!(!points.borrow().contains(&Hook::BeforeRenameNoReplace), "no rung 2");
    assert!(!vault_dir.join(".key").exists());
    assert_eq!(key_temps(&vault_dir), Vec::<String>::new());
}

#[test]
fn vault_key_swapped_after_place_uses_disk_key() {
    // F-2: whatever rung placed the key, `.key` replaced before the check
    // means the key on disk is used, never the one in memory.
    for rung in 1..=3u8 {
        let (_tmp, base) = base();
        let vault_dir = base.join("vault");
        let dir = vault_dir.clone();
        let (guard, points) = key_hook(move |point| {
            if point == Hook::AfterPlace {
                fs::remove_file(dir.join(".key"))?;
                fs::write(dir.join(".key"), [rung; 32])?;
                fs::set_permissions(dir.join(".key"), fs::Permissions::from_mode(0o600))?;
            }
            force_rung(rung, point)
        });
        let v = Quarantine::new(vault_dir.clone()).unwrap();
        drop(guard);
        assert!(points.borrow().contains(&Hook::KeyTaken), "rung {rung}");
        assert_eq!(v.store.key(), &[rung; 32], "rung {rung}");
        assert_eq!(key_temps(&vault_dir), Vec::<String>::new(), "rung {rung}");
        assert_key_is_disk_key(&base, &v, &vault_dir, &format!("swap{rung}"));
    }
    // The audit probe: the temporary name is replaced before the link.
    let (_tmp, base) = base();
    let vault_dir = base.join("vault");
    let dir = vault_dir.clone();
    let (guard, _points) = key_hook(move |point| {
        if point == Hook::BeforeLink {
            let temp = dir.join(key_temps(&dir).first().unwrap());
            fs::remove_file(&temp)?;
            fs::write(&temp, [9u8; 32])?;
        }
        Ok(())
    });
    let v = Quarantine::new(vault_dir.clone()).unwrap();
    drop(guard);
    assert_eq!(v.store.key(), &[9u8; 32]);
    assert_key_is_disk_key(&base, &v, &vault_dir, "probe");
}

#[test]
fn vault_key_reader_waits_for_complete_key() {
    let (_tmp, base) = base();
    let vault_dir = empty_vault(&base);
    write(&vault_dir.join(".key"), b"");
    let full = [0x33u8; 32];
    let dir = vault_dir.clone();
    let (guard, points) = key_hook(move |point| {
        if point == Hook::KeyShortRetry(2) {
            fs::write(dir.join(".key"), full)?;
        }
        Ok(())
    });
    let v = Quarantine::new(vault_dir).unwrap();
    drop(guard);
    assert_eq!(v.store.key(), &full);
    let retries: Vec<Hook> = points
        .borrow()
        .iter()
        .copied()
        .filter(|p| matches!(p, Hook::KeyShortRetry(_)))
        .collect();
    assert_eq!(
        retries,
        vec![Hook::KeyShortRetry(0), Hook::KeyShortRetry(1), Hook::KeyShortRetry(2)]
    );
}

#[test]
fn vault_key_reader_gives_up_after_budget() {
    let (_tmp, base) = base();
    let vault_dir = empty_vault(&base);
    write(&vault_dir.join(".key"), b"");
    let before = fs::metadata(vault_dir.join(".key")).unwrap().ino();
    let (guard, points) = key_hook(|_| Ok(()));
    let started = std::time::Instant::now();
    let Err(err) = Quarantine::new(vault_dir.clone()) else {
        panic!("a key that stays empty must be refused");
    };
    let elapsed = started.elapsed();
    drop(guard);
    let text = format!("{err:#}");
    assert!(text.contains("expected 32 bytes, got 0"), "{text}");
    assert!(elapsed >= Duration::from_millis(900), "{elapsed:?}");
    // The schedule (10/20/40/80 ms, then 100 ms up to 1 s) is 13 retries; the
    // count is exact whatever the load. The time bound is only a backstop
    // against an unbounded retry, wide enough for a loaded CI runner.
    let retries: Vec<Hook> = points
        .borrow()
        .iter()
        .copied()
        .filter(|p| matches!(p, Hook::KeyShortRetry(_)))
        .collect();
    assert_eq!(retries, (0..13).map(Hook::KeyShortRetry).collect::<Vec<_>>());
    assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
    let after = fs::metadata(vault_dir.join(".key")).unwrap();
    assert_eq!((after.len(), after.ino()), (0, before), "the file is unchanged");
}

#[test]
fn vault_key_all_zero_refused() {
    let (_tmp, base) = base();
    let vault_dir = empty_vault(&base);
    write(&vault_dir.join(".key"), &[0u8; 32]);
    let Err(err) = Quarantine::new(vault_dir.clone()) else {
        panic!("an all-zero key must be refused");
    };
    let text = format!("{err:#}");
    assert!(text.contains("all bytes are zero"), "{text}");
    assert!(text.contains("remove this file and the key is created again"), "{text}");
    assert_eq!(fs::read(vault_dir.join(".key")).unwrap(), [0u8; 32]);
}

#[test]
fn add_refuses_trailing_separator_before_resolving() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("t");
    write(&file, b"kept");
    for given in [format!("{}/", file.display()), format!("{}/.", file.display())] {
        let err = v.quarantine(Path::new(&given), "Test").unwrap_err();
        assert_eq!(
            denial(&err),
            QuarantineDenied::NotARegularFile {
                path: PathBuf::from(&given)
            }
        );
    }
    assert_eq!(fs::read(&file).unwrap(), b"kept");
}

#[test]
fn add_errors_carry_their_stage() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    // Source: a missing file.
    let err = v.quarantine(&base.join("missing"), "Test").unwrap_err();
    assert_eq!(err.downcast_ref::<AddStage>(), Some(&AddStage::ReadSource), "{err:#}");
    let file = base.join("x");
    write(&file, b"inert");
    let fail_at = |at: Hook| {
        set_hook(move |point| {
            if point == at {
                return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
            }
            Ok(())
        })
    };
    for (at, stage) in [
        (Hook::AddAfterRead, AddStage::ReadSource),
        (Hook::AddBeforeUnlink, AddStage::RemoveOriginal),
    ] {
        let guard = fail_at(at);
        let err = v.quarantine(&file, "Test").unwrap_err();
        drop(guard);
        assert_eq!(err.downcast_ref::<AddStage>(), Some(&stage), "{at:?}: {err:#}");
        assert_eq!(fs::read(&file).unwrap(), b"inert");
        assert_eq!(
            vault_files(v.vault_dir()),
            Vec::<String>::new(),
            "{at:?}: entry rolled back"
        );
    }
    // Vault: `meta/` not writable (skipped as root, who may write anyway).
    if prx_sd_safefs::fsat::effective_uid() == 0 {
        let _ = writeln!(
            std::io::stderr(),
            "skipped: the vault write stage needs a non-root user"
        );
    } else {
        let meta = v.vault_dir().join("meta");
        fs::set_permissions(&meta, fs::Permissions::from_mode(0o500)).unwrap();
        let err = v.quarantine(&file, "Test").unwrap_err();
        fs::set_permissions(&meta, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(err.downcast_ref::<AddStage>(), Some(&AddStage::WriteVault), "{err:#}");
        assert_eq!(fs::read(&file).unwrap(), b"inert");
    }
    // A refusal carries no stage.
    let err = v.quarantine(&base, "Test").unwrap_err();
    assert!(err.downcast_ref::<QuarantineDenied>().is_some());
    assert_eq!(err.downcast_ref::<AddStage>(), None);
}

#[test]
fn orphaned_files_counted_and_removed() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("x");
    write(&file, b"kept entry");
    let kept = v.quarantine(&file, "Test").unwrap();
    let orphan = QuarantineId::new_v4();
    let vault_dir = v.vault_dir().to_path_buf();
    write(&vault_dir.join(format!("{orphan}.enc")), b"ciphertext");
    // Not orphans: other names, upper-case UUIDs, a link, a directory.
    write(&vault_dir.join("notes.enc"), b"x");
    write(
        &vault_dir.join(format!("{}.enc", QuarantineId::new_v4().to_string().to_uppercase())),
        b"x",
    );
    symlink(
        base.join("elsewhere"),
        vault_dir.join(format!("{}.enc", QuarantineId::new_v4())),
    )
    .unwrap();
    let dir_id = QuarantineId::new_v4();
    fs::create_dir(vault_dir.join(format!("{dir_id}.enc"))).unwrap();
    // Counted exactly as removed (audit 1e-3 F-4): the link and the
    // directory are neither.
    assert_eq!(v.stats().unwrap().orphaned_files, 1);
    assert_eq!(v.orphaned_files().unwrap(), vec![orphan]);
    assert_eq!(v.delete_orphaned_files().unwrap(), 1);
    assert_eq!(
        v.stats().unwrap().orphaned_files,
        0,
        "nothing the note promises is left"
    );
    assert!(!vault_dir.join(format!("{orphan}.enc")).exists());
    assert!(vault_dir.join(format!("{kept}.e3")).exists());
    assert!(vault_dir.join("notes.enc").exists());
    assert!(vault_dir.join(format!("{dir_id}.enc")).is_dir());
    assert_eq!(v.list().unwrap().len(), 1);
}

// ---- Design 15.4a: real FAT32 and exFAT images (macOS, opt-in) ----

/// A disk image attached at `mount`; detached with `-force` on drop.
#[cfg(target_os = "macos")]
struct Image {
    mount: PathBuf,
}

#[cfg(target_os = "macos")]
impl Image {
    /// Create a 40 MiB image with file system `fs` under `base` and attach
    /// it without showing it in the Finder. Fails with `hdiutil`'s output.
    fn attach(base: &Path, fs_name: &str) -> Self {
        let image = base.join("key.dmg");
        let mount = base.join("mnt");
        fs::create_dir(&mount).unwrap();
        let run = |args: &[&std::ffi::OsStr]| {
            let out = std::process::Command::new("hdiutil").args(args).output().unwrap();
            assert!(
                out.status.success(),
                "hdiutil {args:?}: {}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run(&[
            "create".as_ref(),
            "-size".as_ref(),
            "40m".as_ref(),
            "-fs".as_ref(),
            fs_name.as_ref(),
            "-volname".as_ref(),
            "PRXKEY".as_ref(),
            image.as_os_str(),
        ]);
        run(&[
            "attach".as_ref(),
            "-nobrowse".as_ref(),
            "-mountpoint".as_ref(),
            mount.as_os_str(),
            image.as_os_str(),
        ]);
        Self { mount }
    }
}

#[cfg(target_os = "macos")]
impl Drop for Image {
    fn drop(&mut self) {
        let _ = std::process::Command::new("hdiutil")
            .args(["detach", "-force"])
            .arg(&self.mount)
            .output();
    }
}

#[cfg(target_os = "macos")]
fn vault_key_on_image(fs_name: &str, expect_create: bool) {
    let (_tmp, base) = base();
    let image = Image::attach(&base, fs_name);
    vault_key_on_mount(&image.mount, fs_name, expect_create);
}

/// The assertions of design 15.4a for a vault on a mounted image: the rung
/// taken, no lost race on a single fresh open, a 32-byte key and no
/// temporary file, an add and restore on the image, the same key on a
/// second open, and eight racing opens of a fresh vault agreeing on one key.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn vault_key_on_mount(mount: &Path, fs_name: &str, expect_create: bool) {
    let vault_dir = mount.join("vault");
    let (guard, points) = key_hook(|_| Ok(()));
    let v = Quarantine::new(vault_dir.clone()).unwrap();
    drop(guard);
    let points = points.borrow().clone();
    assert!(points.contains(&Hook::BeforeRenameNoReplace), "{fs_name}: {points:?}");
    assert_eq!(
        points.contains(&Hook::BeforeKeyCreate),
        expect_create,
        "{fs_name}: {points:?}"
    );
    assert!(!points.contains(&Hook::KeyTaken), "{fs_name}: {points:?}");
    assert_eq!(fs::metadata(vault_dir.join(".key")).unwrap().len(), 32);
    assert_eq!(key_temps(&vault_dir), Vec::<String>::new());
    assert_eq!(
        v.store.key().as_slice(),
        fs::read(vault_dir.join(".key")).unwrap().as_slice()
    );

    let file = mount.join("payload.txt");
    write(&file, b"inert payload on an image");
    let id = v.quarantine(&file, "Test.Inert").unwrap();
    assert!(!file.exists());
    let again = Quarantine::new(vault_dir).unwrap();
    assert_eq!(
        again.store.key(),
        v.store.key(),
        "{fs_name}: the second open reads the same key"
    );
    // Design 4.3 rule 2: as root, a restore into a root-owned directory that
    // is not sticky and world-writable (the mount point) needs the token of
    // that directory. A non-root caller ignores it.
    let mount_meta = fs::metadata(mount).unwrap();
    let confirm = crate::DirConfirmation {
        dev: mount_meta.dev(),
        ino: mount_meta.ino(),
    };
    again
        .restore_with_options(
            id,
            RestoreTo::Path(&file),
            RestoreOptions::new().confirm_root_owned_directory(confirm),
        )
        .unwrap();
    assert_eq!(fs::read(&file).unwrap(), b"inert payload on an image");

    // The directories exist, so the eight opens race on the key alone (a
    // race on creating the vault directory itself is refused by design
    // 13.4: a directory this call made must still be empty).
    let race_dir = mount.join("race");
    fs::create_dir_all(race_dir.join("meta")).unwrap();
    fs::set_permissions(&race_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(race_dir.join("meta"), fs::Permissions::from_mode(0o700)).unwrap();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
    let mut threads = Vec::new();
    for _ in 0..8 {
        let (dir, barrier) = (race_dir.clone(), barrier.clone());
        threads.push(std::thread::spawn(move || {
            barrier.wait();
            *Quarantine::new(dir).unwrap().store.key()
        }));
    }
    let keys: Vec<[u8; 32]> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    let [first, ..] = keys.as_slice() else {
        panic!("eight keys expected");
    };
    assert!(keys.iter().all(|k| k == first), "{fs_name}: all racing opens agree");
    assert_eq!(fs::read(race_dir.join(".key")).unwrap(), first);
    assert_eq!(key_temps(&race_dir), Vec::<String>::new());
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "attaches disk images with hdiutil"]
fn vault_key_on_fat32_image() {
    vault_key_on_image("MS-DOS FAT32", false);
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "attaches disk images with hdiutil"]
fn vault_key_on_exfat_image() {
    vault_key_on_image("ExFAT", true);
}

/// A `vfat` image mounted through a loop device; unmounted on drop.
#[cfg(target_os = "linux")]
struct LoopMount {
    mount: PathBuf,
}

#[cfg(target_os = "linux")]
impl Drop for LoopMount {
    fn drop(&mut self) {
        let _ = std::process::Command::new("umount").arg(&self.mount).output();
    }
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "needs root and a loop device"]
fn root_vault_key_on_vfat_loop() {
    // Linux `vfat` refuses `linkat` with EPERM: rung 2 (design 15.4a).
    let (_tmp, base) = base();
    let image = base.join("key.img");
    let mount = base.join("mnt");
    fs::create_dir(&mount).unwrap();
    fs::File::create(&image).unwrap().set_len(40 << 20).unwrap();
    let run = |cmd: &str, args: &[&std::ffi::OsStr]| {
        let out = std::process::Command::new(cmd).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{cmd} {args:?}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run("mkfs.vfat", &[image.as_os_str()]);
    run(
        "mount",
        &[
            "-o".as_ref(),
            "loop,uid=0,gid=0,umask=077".as_ref(),
            image.as_os_str(),
            mount.as_os_str(),
        ],
    );
    let guard = LoopMount { mount: mount.clone() };
    vault_key_on_mount(&mount, "vfat", false);
    drop(guard);
}

/// Every path below `dir`, for comparing a tree before and after.
fn tree(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                stack.push(path.clone());
            }
            out.push(path);
        }
    }
    out.sort();
    out
}

#[test]
fn open_existing_creates_nothing() {
    let (_tmp, base) = base();
    assert!(Quarantine::open_existing(&base.join("vault")).unwrap().is_none());
    assert!(tree(&base).is_empty(), "{:?}", tree(&base));

    // A vault directory without meta/ and key is an error, and stays as it was.
    fs::create_dir(base.join("vault")).unwrap();
    let Err(err) = Quarantine::open_existing(&base.join("vault")) else {
        panic!("a vault without meta/ opened");
    };
    assert!(format!("{err:#}").contains("no metadata directory"), "{err:#}");
    fs::create_dir(base.join("vault/meta")).unwrap();
    assert!(Quarantine::open_existing(&base.join("vault")).is_err(), "no key");
    assert_eq!(tree(&base), [base.join("vault"), base.join("vault/meta")]);
}

#[test]
fn open_existing_lists_what_new_wrote() {
    let (_tmp, base) = base();
    let file = base.join("f.txt");
    write(&file, b"inert");
    let id = open_vault(&base).quarantine(&file, "Test").unwrap();
    let before = tree(&base);
    let read_only = Quarantine::open_existing(&base.join("vault")).unwrap().unwrap();
    let ids: Vec<QuarantineId> = read_only.list().unwrap().into_iter().map(|(id, _)| id).collect();
    assert_eq!(ids, [id]);
    assert_eq!(read_only.stats().unwrap().count, 1);
    assert_eq!(tree(&base), before);
}

#[test]
fn the_listing_bounds_follow_the_trust_decision_of_the_data_dir() {
    // Audit 2b-F2 F-3: the one choice of the CLI and the SDK.
    assert_eq!(ListLimits::for_data_dir(true), ListLimits::NONE);
    assert_eq!(ListLimits::for_data_dir(false), ListLimits::UNTRUSTED);
    assert_eq!(ListLimits::UNTRUSTED.max_names, 10_000);
    assert_eq!(ListLimits::UNTRUSTED.max_entries, 1_000);
    assert_eq!(ListLimits::UNTRUSTED.max_meta_len, 64 * 1024);
}

/// Audit FU-6: a bounded listing reads at most the names, records and
/// bytes per record its limits allow, says when it stopped, and counts the
/// records it skipped; the unbounded listing is unchanged.
#[test]
fn limited_listing_stops_at_its_bounds_and_counts_skipped_records() {
    let (_tmp, base) = base();
    let file = base.join("f.txt");
    write(&file, b"inert");
    let v = open_vault(&base);
    let id = v.quarantine(&file, "Test").unwrap();
    let meta_dir = base.join("vault/meta");
    let record = fs::read_to_string(meta_dir.join(format!("{id}.json"))).unwrap();
    for _ in 0..5 {
        write(&meta_dir.join(format!("{}.json", Uuid::new_v4())), record.as_bytes());
    }
    // A valid record larger than the bound below, and names that are not records.
    let padded = format!("{}{record}", " ".repeat(2048));
    write(&meta_dir.join(format!("{}.json", Uuid::new_v4())), padded.as_bytes());
    write(&meta_dir.join("notes.txt"), b"");
    write(&meta_dir.join("not-a-uuid.json"), b"{}");
    let limits = ListLimits {
        max_names: 100,
        max_entries: 100,
        max_meta_len: 1024,
    };

    let all = v.list_limited(limits).unwrap();
    assert_eq!((all.entries.len(), all.skipped, all.truncated), (6, 1, false));
    assert_eq!(
        v.list().unwrap().len(),
        7,
        "unbounded: the 1 MiB cap reads the padded record"
    );
    let none = v.list_limited(ListLimits::NONE).unwrap();
    assert_eq!((none.entries.len(), none.skipped, none.truncated), (7, 0, false));

    // At most three records are read.
    let few = v
        .list_limited(ListLimits {
            max_entries: 3,
            ..limits
        })
        .unwrap();
    assert!(few.truncated);
    assert_eq!(few.entries.len() as u64 + few.skipped, 3);

    // At most four of the nine names are read.
    let names = v.list_limited(ListLimits { max_names: 4, ..limits }).unwrap();
    assert!(names.truncated);
    assert!(names.entries.len() as u64 + names.skipped <= 4);

    // Exactly the number of names: complete.
    let exact = v.list_limited(ListLimits { max_names: 9, ..limits }).unwrap();
    assert!(!exact.truncated);
}

/// Audit FU-6: bounded statistics count what the bounded listing read, and
/// count orphaned files only when the metadata directory was read whole.
#[test]
fn limited_stats_count_orphans_only_with_the_whole_metadata_directory() {
    let (_tmp, base) = base();
    let file = base.join("f.txt");
    write(&file, b"inert");
    let v = open_vault(&base);
    v.quarantine(&file, "Test").unwrap();
    let orphan = Uuid::new_v4();
    write(&base.join(format!("vault/{orphan}.enc")), b"inert ciphertext");
    let limits = ListLimits {
        max_names: 100,
        max_entries: 100,
        max_meta_len: 1024 * 1024,
    };

    let (stats, listing) = v.stats_limited(limits).unwrap();
    assert_eq!((stats.count, stats.orphaned_files, listing.truncated), (1, 1, false));
    let whole = v.stats().unwrap();
    assert_eq!(
        (whole.count, whole.total_size, whole.orphaned_files),
        (1, stats.total_size, 1)
    );

    // meta/ holds more names than the bound: no orphan is counted.
    write(&base.join("vault/meta/notes.txt"), b"");
    let (stats, listing) = v.stats_limited(ListLimits { max_names: 1, ..limits }).unwrap();
    assert!(listing.truncated);
    assert_eq!(stats.orphaned_files, 0);

    // The vault directory holds more names than the bound (.key, the entry,
    // the orphan, meta): truncated, orphans counted among those read only.
    let (stats, listing) = v.stats_limited(ListLimits { max_names: 2, ..limits }).unwrap();
    assert!(listing.truncated);
    assert!(stats.orphaned_files <= 1);
}
