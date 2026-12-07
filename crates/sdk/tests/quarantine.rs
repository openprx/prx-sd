//! Quarantine through the SDK.

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::FileTypeExt as _;
use std::path::{Path, PathBuf};

use prx_sd_sdk::{QuarantineId, Refusal, RestoreOptions, RestoreTarget, Sdk, SdkError};

mod common;

const PAYLOAD: &[u8] = b"X5O!P%@AP-like test payload";

/// Quarantine a new file named `name` in the temporary directory.
#[allow(clippy::unwrap_used)]
async fn add(sdk: &Sdk, dir: &Path, name: &str) -> (QuarantineId, PathBuf) {
    let file = dir.join(name);
    common::write(&file, PAYLOAD);
    let id = sdk.quarantine_add(&file, "Test.Threat").await.unwrap();
    (id, file)
}

#[tokio::test]
async fn read_only_calls_do_not_create_vault() {
    let (_tmp, sdk) = common::sdk();
    let vault = sdk.data_paths().quarantine.as_path().to_path_buf();

    assert_eq!(sdk.quarantine_list().await.unwrap().len(), 0);
    assert_eq!(sdk.quarantine_stats().await.unwrap().count, 0);
    assert!(matches!(
        sdk.quarantine_resolve("abcd").await,
        Err(SdkError::NotFound { .. })
    ));
    assert!(sdk.engine_info().await.unwrap().quarantine.is_none());
    sdk.dashboard().await.unwrap();
    sdk.capabilities().await;
    assert!(!vault.exists(), "read-only calls created the vault");

    // First-run setup creates an empty vault directory without a key; reading
    // it must not create the key or the metadata directory either.
    fs::create_dir(&vault).unwrap();
    assert_eq!(sdk.quarantine_list().await.unwrap().len(), 0);
    assert_eq!(sdk.engine_info().await.unwrap().quarantine.map(|s| s.count), Some(0));
    assert!(!vault.join(".key").exists());
    assert!(!vault.join("meta").exists());
}

#[tokio::test]
async fn list_stats_and_entry_fields() {
    let (tmp, sdk) = common::sdk();
    let (id, original) = add(&sdk, tmp.path(), "a.bin").await;
    assert!(!original.exists());
    let entries = sdk.quarantine_list().await.unwrap();
    let [entry] = entries.as_slice() else {
        panic!("expected one entry, got {entries:?}");
    };
    assert_eq!(entry.id, id);
    assert_eq!(entry.original_path.as_path(), original);
    assert_eq!(entry.threat_name, "Test.Threat");
    assert_eq!(entry.size, u64::try_from(PAYLOAD.len()).unwrap());
    assert_eq!(entry.sha256.len(), 64);
    let stats = sdk.quarantine_stats().await.unwrap();
    assert_eq!((stats.count, stats.total_size), (1, entry.size));
}

#[tokio::test]
async fn restore_refuses_existing_target_without_overwrite() {
    let (tmp, sdk) = common::sdk();
    let (id, _) = add(&sdk, tmp.path(), "a.bin").await;
    let target = tmp.path().join("existing.txt");
    common::write(&target, b"keep");

    let err = sdk
        .quarantine_restore(id, RestoreTarget::Path(target.clone()), RestoreOptions::new())
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::AlreadyExists { .. }), "{err:?}");
    assert_eq!(fs::read(&target).unwrap(), b"keep");
    assert_eq!(sdk.quarantine_list().await.unwrap().len(), 1, "entry must stay");

    let written = sdk
        .quarantine_restore(
            id,
            RestoreTarget::Path(target.clone()),
            RestoreOptions::new().overwrite(true),
        )
        .await
        .unwrap();
    assert_eq!(fs::read(written.path.as_path()).unwrap(), PAYLOAD);
}

#[tokio::test]
async fn restore_refuses_parent_dir_component() {
    let (tmp, sdk) = common::sdk();
    let (id, _) = add(&sdk, tmp.path(), "a.bin").await;
    let target = tmp.path().join("sub").join("..").join("escape.bin");
    let err = sdk
        .quarantine_restore(id, RestoreTarget::Path(target.clone()), RestoreOptions::new())
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            SdkError::Refused {
                reason: Refusal::ParentDirComponent,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(!tmp.path().join("escape.bin").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn restore_refuses_system_directory() {
    let (tmp, sdk) = common::sdk();
    let (id, _) = add(&sdk, tmp.path(), "a.bin").await;
    for target in ["/etc/passwd", "/private/etc/passwd", "/root/.ssh/authorized_keys"] {
        let err = sdk
            .quarantine_restore(
                id,
                RestoreTarget::Path(PathBuf::from(target)),
                RestoreOptions::new().overwrite(true),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                SdkError::Refused {
                    reason: Refusal::SystemDirectory,
                    ..
                }
            ),
            "{target}: {err:?}"
        );
    }
    assert_eq!(sdk.quarantine_list().await.unwrap().len(), 1);
}

#[tokio::test]
async fn restore_refuses_relative_target_and_relative_original_path() {
    let (tmp, sdk) = common::sdk();
    let (id, original) = add(&sdk, tmp.path(), "a.bin").await;

    let err = sdk
        .quarantine_restore(
            id,
            RestoreTarget::Path(PathBuf::from("restored.bin")),
            RestoreOptions::new(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            SdkError::InvalidInput {
                field: "restore target",
                ..
            }
        ),
        "{err:?}"
    );
    assert!(!PathBuf::from("restored.bin").exists());

    // Metadata written by an older version may hold a relative original path.
    let meta_file = sdk
        .data_paths()
        .quarantine
        .as_path()
        .join("meta")
        .join(format!("{id}.json"));
    let mut meta: serde_json::Value = serde_json::from_str(&fs::read_to_string(&meta_file).unwrap()).unwrap();
    meta.as_object_mut()
        .unwrap()
        .insert("original_path".to_string(), serde_json::json!("relative/a.bin"));
    fs::write(&meta_file, meta.to_string()).unwrap();
    let err = sdk
        .quarantine_restore(id, RestoreTarget::Original, RestoreOptions::new())
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            SdkError::InvalidInput {
                field: "restore target",
                ..
            }
        ),
        "{err:?}"
    );
    assert!(!PathBuf::from("relative").exists());
    assert!(!original.exists());
    assert_eq!(sdk.quarantine_list().await.unwrap().len(), 1, "entry must stay");
}

#[tokio::test]
async fn restore_deletes_entry_after_success() {
    let (tmp, sdk) = common::sdk();
    let (id, original) = add(&sdk, tmp.path(), "a.bin").await;
    let written = sdk
        .quarantine_restore(id, RestoreTarget::Original, RestoreOptions::new())
        .await
        .unwrap();
    assert_eq!(
        written.path.as_path(),
        original.parent().unwrap().canonicalize().unwrap().join("a.bin")
    );
    assert_eq!(fs::read(&original).unwrap(), PAYLOAD);
    assert_eq!(sdk.quarantine_list().await.unwrap().len(), 0);
    assert!(matches!(
        sdk.quarantine_restore(id, RestoreTarget::Original, RestoreOptions::new())
            .await,
        Err(SdkError::NotFound { .. })
    ));
}

#[tokio::test]
async fn restore_creates_missing_parent_directories() {
    let (tmp, sdk) = common::sdk();
    let (id, _) = add(&sdk, tmp.path(), "a.bin").await;
    let target = tmp.path().join("x").join("y").join("z.bin");
    sdk.quarantine_restore(id, RestoreTarget::Path(target.clone()), RestoreOptions::new())
        .await
        .unwrap();
    assert_eq!(fs::read(&target).unwrap(), PAYLOAD);
}

/// A symbolic link in a directory others can write is never followed, even
/// when it points to a directory the caller could write to: the link could
/// be swapped at any time by whoever can write the parent.
#[cfg(unix)]
#[tokio::test]
async fn restore_refuses_symlink_in_world_writable_parent() {
    use std::os::unix::fs::PermissionsExt;

    let (tmp, sdk) = common::sdk();
    let (id, _) = add(&sdk, tmp.path(), "a.bin").await;
    let shared = tmp.path().join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
    let victim = tmp.path().join("victim");
    fs::create_dir(&victim).unwrap();
    std::os::unix::fs::symlink(&victim, shared.join("link")).unwrap();

    for target in [
        shared.join("link").join("x.bin"),
        shared.join("link").join("new").join("x.bin"),
    ] {
        let err = sdk
            .quarantine_restore(
                id,
                RestoreTarget::Path(target.clone()),
                RestoreOptions::new().overwrite(true),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                SdkError::Refused {
                    reason: Refusal::Symlink,
                    ..
                }
            ),
            "{}: {err:?}",
            target.display()
        );
    }
    assert_eq!(fs::read_dir(&victim).unwrap().count(), 0);
    assert_eq!(sdk.quarantine_list().await.unwrap().len(), 1, "entry must stay");

    // Plain descent into the same directory works.
    let written = sdk
        .quarantine_restore(id, RestoreTarget::Path(shared.join("x.bin")), RestoreOptions::new())
        .await
        .unwrap();
    assert_eq!(fs::read(written.path.as_path()).unwrap(), PAYLOAD);
}

#[tokio::test]
async fn resolve_prefix_ambiguous_and_not_found() {
    let (tmp, sdk) = common::sdk();
    let (id, _) = add(&sdk, tmp.path(), "a.bin").await;

    // Full id and unique prefix.
    let full = id.to_string();
    assert_eq!(sdk.quarantine_resolve(&full).await.unwrap(), id);
    assert_eq!(sdk.quarantine_resolve(full.get(..8).unwrap()).await.unwrap(), id);

    // A second entry sharing the first eight digits: copy the metadata under
    // a crafted id.
    let first8 = full.get(..8).unwrap();
    let last = full.chars().last().unwrap();
    let twin_last = if last == '0' { '1' } else { '0' };
    let twin = format!("{}{twin_last}", full.get(..35).unwrap());
    assert_ne!(twin, full);
    let meta_dir = sdk.data_paths().quarantine.as_path().join("meta");
    fs::copy(
        meta_dir.join(format!("{full}.json")),
        meta_dir.join(format!("{twin}.json")),
    )
    .unwrap();

    match sdk.quarantine_resolve(first8).await {
        Err(SdkError::Ambiguous { matches, .. }) => assert_eq!(matches, 2),
        other => panic!("expected Ambiguous, got {other:?}"),
    }
    assert_eq!(sdk.quarantine_resolve(&full).await.unwrap(), id);

    // A prefix matching neither.
    let first = full.chars().next().unwrap();
    let other = if first == 'f' { "0000" } else { "ffff" };
    assert!(matches!(
        sdk.quarantine_resolve(other).await,
        Err(SdkError::NotFound { .. })
    ));
    // Too short and not hexadecimal.
    assert!(matches!(
        sdk.quarantine_resolve("abc").await,
        Err(SdkError::InvalidInput { .. })
    ));
    assert!(matches!(
        sdk.quarantine_resolve("not-hex!").await,
        Err(SdkError::InvalidInput { .. })
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn quarantine_add_refuses_symlink() {
    let (tmp, sdk) = common::sdk();
    let victim = tmp.path().join("victim.bin");
    common::write(&victim, PAYLOAD);
    let link = tmp.path().join("link.bin");
    std::os::unix::fs::symlink(&victim, &link).unwrap();

    let err = sdk.quarantine_add(&link, "Test").await.unwrap_err();
    assert!(
        matches!(
            err,
            SdkError::Refused {
                reason: Refusal::Symlink,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(victim.exists());
    assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());

    let err = sdk.quarantine_add(tmp.path(), "Test").await.unwrap_err();
    assert!(
        matches!(
            err,
            SdkError::Refused {
                reason: Refusal::NotARegularFile,
                ..
            }
        ),
        "{err:?}"
    );
    let err = sdk
        .quarantine_add(&tmp.path().join("missing"), "Test")
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::NotFound { .. }), "{err:?}");
    assert_eq!(sdk.quarantine_list().await.unwrap().len(), 0);
}

#[cfg(unix)]
#[tokio::test]
async fn quarantine_add_refuses_fifo() {
    let (tmp, sdk) = common::sdk();
    let fifo = tmp.path().join("fifo");
    nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let result = tokio::time::timeout(std::time::Duration::from_secs(5), sdk.quarantine_add(&fifo, "Test"))
        .await
        .expect("quarantine_add blocked on a FIFO");
    let err = result.unwrap_err();
    assert!(
        matches!(
            err,
            SdkError::Refused {
                reason: Refusal::NotARegularFile,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(fs::symlink_metadata(&fifo).unwrap().file_type().is_fifo());
    assert_eq!(sdk.quarantine_list().await.unwrap().len(), 0);
}

#[cfg(unix)]
#[tokio::test]
async fn quarantine_add_records_original_owner_and_mode() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let (tmp, sdk) = common::sdk();
    let file = tmp.path().join("m.bin");
    common::write(&file, PAYLOAD);
    fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
    let uid = fs::metadata(&file).unwrap().uid();
    sdk.quarantine_add(&file, "Test").await.unwrap();
    let entries = sdk.quarantine_list().await.unwrap();
    let [entry] = entries.as_slice() else {
        panic!("expected one entry, got {entries:?}");
    };
    assert_eq!(entry.original_uid, Some(uid));
    assert_eq!(entry.original_mode, Some(0o640));
    assert!(entry.original_gid.is_some());
}

#[tokio::test]
async fn delete_and_delete_all() {
    let (tmp, sdk) = common::sdk();
    let (a, _) = add(&sdk, tmp.path(), "a.bin").await;
    add(&sdk, tmp.path(), "b.bin").await;
    add(&sdk, tmp.path(), "c.bin").await;

    sdk.quarantine_delete(a).await.unwrap();
    assert!(matches!(sdk.quarantine_delete(a).await, Err(SdkError::NotFound { .. })));
    let report = sdk.quarantine_delete_all().await.unwrap();
    assert_eq!(report.deleted, 2);
    assert_eq!(report.failed.len(), 0);
    assert_eq!(sdk.quarantine_list().await.unwrap().len(), 0);
}

/// Plant an encrypted entry file without metadata in the vault (a crash
/// between the two writes of an add, design 15.4).
#[allow(clippy::unwrap_used)]
fn plant_orphan(sdk: &Sdk) -> PathBuf {
    let vault = sdk.data_paths().quarantine.as_path().to_path_buf();
    let orphan = vault.join(format!("{}.enc", uuid::Uuid::new_v4().hyphenated()));
    common::write(&orphan, b"ciphertext without metadata");
    orphan
}

#[tokio::test]
async fn stats_counts_orphan_enc_files() {
    let (tmp, sdk) = common::sdk();
    let (_id, _) = add(&sdk, tmp.path(), "a.bin").await;
    plant_orphan(&sdk);
    plant_orphan(&sdk);
    let stats = sdk.quarantine_stats().await.unwrap();
    assert_eq!((stats.count, stats.orphaned_files), (1, 2));
    assert_eq!(
        sdk.engine_info().await.unwrap().quarantine.map(|s| s.orphaned_files),
        Some(2)
    );
}

#[tokio::test]
async fn delete_all_removes_orphan_enc_files() {
    let (tmp, sdk) = common::sdk();
    let (_id, _) = add(&sdk, tmp.path(), "a.bin").await;
    let orphan = plant_orphan(&sdk);
    let report = sdk.quarantine_delete_all().await.unwrap();
    assert_eq!(report.deleted, 2, "the entry and the orphan");
    assert!(report.failed.is_empty(), "{:?}", report.failed);
    assert!(!orphan.exists());
    let stats = sdk.quarantine_stats().await.unwrap();
    assert_eq!((stats.count, stats.orphaned_files), (0, 0));
}

#[tokio::test]
async fn delete_all_leaves_non_uuid_names() {
    let (tmp, sdk) = common::sdk();
    let (_id, _) = add(&sdk, tmp.path(), "a.bin").await;
    let vault = sdk.data_paths().quarantine.as_path().to_path_buf();
    let kept = [
        vault.join("notes.enc"),
        vault.join(format!("{}.enc", uuid::Uuid::new_v4().simple())),
        vault.join(format!(
            "{}.enc",
            uuid::Uuid::new_v4().hyphenated().to_string().to_uppercase()
        )),
        vault.join(format!("{}.enc.bak", uuid::Uuid::new_v4().hyphenated())),
    ];
    for name in &kept {
        common::write(name, b"not an entry");
    }
    let report = sdk.quarantine_delete_all().await.unwrap();
    assert_eq!(report.deleted, 1);
    for name in &kept {
        assert!(name.exists(), "{} was removed", name.display());
    }
    assert!(vault.join(".key").exists(), "the key is kept");
}

/// Copy the metadata record of `id` under `count` new IDs; returns them.
#[cfg(unix)]
#[allow(clippy::unwrap_used)]
fn plant_records(sdk: &Sdk, id: QuarantineId, count: usize) -> Vec<String> {
    let meta = sdk.data_paths().quarantine.as_path().join("meta");
    let record = fs::read(meta.join(format!("{id}.json"))).unwrap();
    (0..count)
        .map(|_| {
            let new = uuid::Uuid::new_v4().hyphenated().to_string();
            fs::write(meta.join(format!("{new}.json")), &record).unwrap();
            new
        })
        .collect()
}

/// Contract A32 (audit F-3): on a data directory that is not trusted, the
/// listing, the stats, the resolve and the quarantine figures of
/// `engine_info` read the vault within `ListLimits::UNTRUSTED` and say so;
/// on a trusted one they read it whole, as before.
#[cfg(unix)]
#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn an_untrusted_vault_is_listed_within_bounds_and_says_so() {
    use std::os::unix::fs::PermissionsExt as _;

    let (tmp, sdk) = common::sdk();
    let (id, _) = add(&sdk, tmp.path(), "a.bin").await;
    let planted = plant_records(&sdk, id, 1_100);
    let data_dir = common::data_dir(&sdk);

    let stats = sdk.quarantine_stats().await.unwrap();
    assert_eq!((stats.count, stats.truncated, stats.skipped), (1_101, false, 0));
    assert_eq!(sdk.quarantine_list().await.unwrap().len(), 1_101);

    fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o777)).unwrap();
    let listed = sdk.quarantine_list().await.unwrap();
    assert_eq!(listed.len(), 1_000, "at most 1 000 records are read");
    let stats = sdk.quarantine_stats().await.unwrap();
    assert!(stats.truncated, "{stats:?}");
    assert_eq!(stats.count, 1_000);
    let info = sdk.engine_info().await.unwrap().quarantine.unwrap();
    assert!(info.truncated && info.count == 1_000, "{info:?}");
    sdk.dashboard().await.unwrap();

    // Resolve searches only the entries read.
    let shown: std::collections::HashSet<String> = listed.iter().map(|e| e.id.to_string()).collect();
    let read = listed.first().unwrap().id;
    assert_eq!(sdk.quarantine_resolve(&read.to_string()).await.unwrap(), read);
    let unread = planted
        .iter()
        .chain(std::iter::once(&id.to_string()))
        .find(|candidate| !shown.contains(*candidate))
        .unwrap()
        .clone();
    assert!(
        matches!(sdk.quarantine_resolve(&unread).await, Err(SdkError::NotFound { .. })),
        "{unread} was not read but resolved"
    );
    fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).unwrap();
}

/// Contract A32: records of an untrusted vault that are larger than 64 KiB
/// or links are skipped and counted, and a complete listing is not
/// truncated.
#[cfg(unix)]
#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn skipped_records_of_an_untrusted_vault_are_counted() {
    use std::os::unix::fs::PermissionsExt as _;

    let (tmp, sdk) = common::sdk();
    let (id, _) = add(&sdk, tmp.path(), "a.bin").await;
    plant_records(&sdk, id, 2);
    let meta = sdk.data_paths().quarantine.as_path().join("meta");
    let record = fs::read_to_string(meta.join(format!("{id}.json"))).unwrap();
    let padded = format!("{}{record}", " ".repeat(65 * 1024));
    fs::write(meta.join(format!("{}.json", uuid::Uuid::new_v4().hyphenated())), padded).unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    fs::write(elsewhere.path().join("record.json"), &record).unwrap();
    std::os::unix::fs::symlink(
        elsewhere.path().join("record.json"),
        meta.join(format!("{}.json", uuid::Uuid::new_v4().hyphenated())),
    )
    .unwrap();
    let data_dir = common::data_dir(&sdk);
    fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o777)).unwrap();

    let stats = sdk.quarantine_stats().await.unwrap();
    assert_eq!(
        (stats.count, stats.truncated, stats.skipped),
        (3, false, 2),
        "{stats:?}"
    );
    assert_eq!(sdk.quarantine_list().await.unwrap().len(), 3);
    fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
#[allow(clippy::unwrap_used)]
fn quarantine_stats_read_without_the_bound_fields() {
    // Contract A32: `truncated` and `skipped` default when absent.
    let stats: prx_sd_sdk::QuarantineStats =
        serde_json::from_str(r#"{"count": 2, "total_size": 10, "orphaned_files": 0}"#).unwrap();
    assert_eq!((stats.count, stats.truncated, stats.skipped), (2, false, 0));
    // P010 C2-F: the legacy and damaged counts default too.
    assert_eq!((stats.legacy_entries, stats.damaged_entries), (0, 0));
    let back = serde_json::to_value(stats).unwrap();
    assert_eq!(back.get("legacy_entries"), Some(&serde_json::json!(0)), "{back}");
    assert_eq!(back.get("damaged_entries"), Some(&serde_json::json!(0)), "{back}");
    assert_eq!(back.get("truncated"), Some(&serde_json::json!(false)), "{back}");
    assert_eq!(back.get("skipped"), Some(&serde_json::json!(0)), "{back}");
}
