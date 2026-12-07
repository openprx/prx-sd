//! Settings in `config.json`.

use std::fs;

use prx_sd_sdk::{ConfigLayout, SdkError, SecretUpdate, SettingsPatch};
use serde_json::{Value, json};

mod common;

/// Set the value at `path` (object keys) inside `doc`.
#[allow(clippy::unwrap_used)]
fn set(doc: &mut Value, path: &[&str], value: Value) {
    let (last, parents) = path.split_last().unwrap();
    let mut cur = doc;
    for key in parents {
        cur = cur.get_mut(*key).unwrap();
    }
    cur.as_object_mut().unwrap().insert((*last).to_string(), value);
}

#[allow(clippy::unwrap_used)]
fn read_json(path: &std::path::Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

#[tokio::test]
async fn settings_reads_flat_nested_and_mixed_layouts() {
    let (_tmp, sdk) = common::sdk();
    let file = sdk.data_paths().config_file.as_path().to_path_buf();

    // Absent: defaults.
    let s = sdk.settings().await.unwrap();
    assert_eq!(s.source.layout, ConfigLayout::Absent);
    assert!(!s.source.exists);
    assert_eq!(s.heuristic_threshold, 60);
    assert!(!s.vt_api_key_set);

    // Flat, as first-run setup writes it.
    fs::write(
        &file,
        json!({"max_file_size": 2048, "scan_threads": 3, "heuristic_threshold": 70, "vt_api_key": "k"}).to_string(),
    )
    .unwrap();
    let s = sdk.settings().await.unwrap();
    assert_eq!(s.source.layout, ConfigLayout::Flat);
    assert_eq!((s.max_file_size, s.scan_threads, s.heuristic_threshold), (2048, 3, 70));
    assert!(s.vt_api_key_set);

    // Nested, as `sd config set` writes it (`scan.threads`, null url).
    fs::write(
        &file,
        json!({
            "scan": {"max_file_size": 4096, "threads": 5, "timeout_per_file_ms": 500,
                     "scan_archives": false, "max_archive_depth": 2, "heuristic_threshold": 40,
                     "exclude_paths": ["/proc"]},
            "update_server_url": null
        })
        .to_string(),
    )
    .unwrap();
    let s = sdk.settings().await.unwrap();
    assert_eq!(s.source.layout, ConfigLayout::Nested);
    assert_eq!((s.max_file_size, s.scan_threads, s.timeout_per_file_ms), (4096, 5, 500));
    assert_eq!(
        (s.scan_archives, s.max_archive_depth, s.heuristic_threshold),
        (false, 2, 40)
    );
    assert_eq!(s.exclude_paths, vec!["/proc".to_string()]);
    assert_eq!(s.update_server_url, None);

    // Mixed: top level wins, nested fills the gaps.
    fs::write(
        &file,
        json!({"heuristic_threshold": 90, "scan": {"heuristic_threshold": 10, "threads": 7},
               "update_server_url": "https://u.example.org"})
        .to_string(),
    )
    .unwrap();
    let s = sdk.settings().await.unwrap();
    assert_eq!(s.source.layout, ConfigLayout::Mixed);
    assert_eq!((s.heuristic_threshold, s.scan_threads), (90, 7));
    assert_eq!(s.update_server_url.as_deref(), Some("https://u.example.org"));
}

#[tokio::test]
async fn save_settings_preserves_unknown_keys_and_secrets() {
    let (_tmp, sdk) = common::sdk();
    let file = sdk.data_paths().config_file.as_path().to_path_buf();
    let original = json!({
        "max_file_size": 104_857_600_u64,
        "heuristic_threshold": 60,
        "vt_api_key": "SECRET-KEY-123",
        "update_server_url": "https://updates.example.org",
        "signatures_dir": "/data/signatures",
        "scan": {"heuristic_threshold": 60, "threads": null, "custom": [1, 2, 3]},
        "monitor": {"block_mode": false, "channel_capacity": 4096},
        "quarantine": {"auto_quarantine": false, "max_vault_size_mb": 1024},
        "unknown_key": {"nested": {"deep": "value", "n": 1.5}}
    });
    fs::write(&file, serde_json::to_string_pretty(&original).unwrap()).unwrap();

    let patch = SettingsPatch {
        heuristic_threshold: Some(75),
        scan_threads: Some(2),
        ..SettingsPatch::default()
    };
    let saved = sdk.save_settings(patch).await.unwrap();
    assert_eq!(saved.heuristic_threshold, 75);
    assert!(saved.vt_api_key_set);

    let mut expected = original;
    set(&mut expected, &["heuristic_threshold"], json!(75));
    set(&mut expected, &["scan_threads"], json!(2));
    // The nested copies of patched fields follow, so the layouts agree.
    set(&mut expected, &["scan", "heuristic_threshold"], json!(75));
    set(&mut expected, &["scan", "threads"], json!(2));
    assert_eq!(read_json(&file), expected);

    // Clearing the url and the key changes exactly those.
    let patch = SettingsPatch {
        update_server_url: Some(None),
        vt_api_key: Some(SecretUpdate::Clear),
        ..SettingsPatch::default()
    };
    let saved = sdk.save_settings(patch).await.unwrap();
    assert!(!saved.vt_api_key_set);
    assert_eq!(saved.update_server_url, None);
    set(&mut expected, &["update_server_url"], Value::Null);
    set(&mut expected, &["vt_api_key"], json!(""));
    assert_eq!(read_json(&file), expected);
}

#[tokio::test]
async fn save_settings_creates_a_full_flat_file_when_absent() {
    let (_tmp, sdk) = common::sdk();
    let file = sdk.data_paths().config_file.as_path().to_path_buf();
    let saved = sdk
        .save_settings(SettingsPatch {
            max_archive_depth: Some(5),
            ..SettingsPatch::default()
        })
        .await
        .unwrap();
    assert_eq!(saved.source.layout, ConfigLayout::Flat);
    let doc = read_json(&file);
    assert_eq!(doc.get("max_archive_depth"), Some(&json!(5)));
    assert!(doc.get("signatures_dir").is_some(), "{doc}");
    assert!(doc.get("quarantine_dir").is_some(), "{doc}");
}

#[tokio::test]
async fn save_settings_never_returns_api_key() {
    let (_tmp, sdk) = common::sdk();
    let key = "VT-KEY-0123456789abcdef";
    let saved = sdk
        .save_settings(SettingsPatch {
            vt_api_key: Some(SecretUpdate::Set(key.to_string())),
            ..SettingsPatch::default()
        })
        .await
        .unwrap();
    assert!(saved.vt_api_key_set);
    let read = sdk.settings().await.unwrap();
    assert!(read.vt_api_key_set);
    for settings in [&saved, &read] {
        assert!(!serde_json::to_string(settings).unwrap().contains(key));
        assert!(!format!("{settings:?}").contains(key));
    }
    // The patch's Debug output redacts it too.
    let patch = SettingsPatch {
        vt_api_key: Some(SecretUpdate::Set(key.to_string())),
        ..SettingsPatch::default()
    };
    assert!(!format!("{patch:?}").contains(key));
    // It is stored where the CLI reads it.
    let doc = read_json(sdk.data_paths().config_file.as_path());
    assert_eq!(doc.get("vt_api_key"), Some(&json!(key)));
}

#[tokio::test]
async fn save_settings_refuses_corrupt_file() {
    let (_tmp, sdk) = common::sdk();
    let file = sdk.data_paths().config_file.as_path().to_path_buf();
    for corrupt in ["{not json", "[1, 2]"] {
        fs::write(&file, corrupt).unwrap();
        assert!(matches!(sdk.settings().await, Err(SdkError::Corrupt { .. })));
        let err = sdk
            .save_settings(SettingsPatch {
                heuristic_threshold: Some(50),
                ..SettingsPatch::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(err, SdkError::Corrupt { .. }), "{err:?}");
        assert_eq!(fs::read_to_string(&file).unwrap(), corrupt);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn save_settings_writes_mode_0600() {
    use std::os::unix::fs::PermissionsExt;

    let (_tmp, sdk) = common::sdk();
    let file = sdk.data_paths().config_file.as_path().to_path_buf();
    fs::write(&file, "{}").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    sdk.save_settings(SettingsPatch {
        scan_archives: Some(false),
        ..SettingsPatch::default()
    })
    .await
    .unwrap();
    let mode = fs::metadata(&file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "mode {mode:o}");
    // No temporary file left behind.
    let names: Vec<String> = fs::read_dir(common::data_dir(&sdk))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["config.json".to_string()]);
}

#[tokio::test]
async fn save_settings_validates_limits() {
    let (_tmp, sdk) = common::sdk();
    let file = sdk.data_paths().config_file.as_path().to_path_buf();
    fs::write(&file, "{\"keep\": true}").unwrap();

    let cases: Vec<(&str, SettingsPatch)> = vec![
        (
            "heuristic_threshold",
            SettingsPatch {
                heuristic_threshold: Some(101),
                ..Default::default()
            },
        ),
        (
            "scan_threads",
            SettingsPatch {
                scan_threads: Some(0),
                ..Default::default()
            },
        ),
        (
            "scan_threads",
            SettingsPatch {
                scan_threads: Some(1025),
                ..Default::default()
            },
        ),
        (
            "max_archive_depth",
            SettingsPatch {
                max_archive_depth: Some(17),
                ..Default::default()
            },
        ),
        (
            "max_file_size",
            SettingsPatch {
                max_file_size: Some(1023),
                ..Default::default()
            },
        ),
        (
            "max_file_size",
            SettingsPatch {
                max_file_size: Some(4 * 1024 * 1024 * 1024 + 1),
                ..Default::default()
            },
        ),
        (
            "timeout_per_file_ms",
            SettingsPatch {
                timeout_per_file_ms: Some(99),
                ..Default::default()
            },
        ),
        (
            "timeout_per_file_ms",
            SettingsPatch {
                timeout_per_file_ms: Some(600_001),
                ..Default::default()
            },
        ),
        (
            "exclude_paths",
            SettingsPatch {
                exclude_paths: Some(vec![String::new()]),
                ..Default::default()
            },
        ),
        (
            "exclude_paths",
            SettingsPatch {
                exclude_paths: Some(vec!["a\0b".to_string()]),
                ..Default::default()
            },
        ),
        (
            "exclude_paths",
            SettingsPatch {
                exclude_paths: Some(vec!["x".repeat(4097)]),
                ..Default::default()
            },
        ),
        (
            "exclude_paths",
            SettingsPatch {
                exclude_paths: Some(vec!["x".to_string(); 1001]),
                ..Default::default()
            },
        ),
        (
            "update_server_url",
            SettingsPatch {
                update_server_url: Some(Some("http://example.org".to_string())),
                ..Default::default()
            },
        ),
        (
            "update_server_url",
            SettingsPatch {
                update_server_url: Some(Some("https://user:pw@example.org".to_string())),
                ..Default::default()
            },
        ),
        (
            "vt_api_key",
            SettingsPatch {
                vt_api_key: Some(SecretUpdate::Set(String::new())),
                ..Default::default()
            },
        ),
        (
            "vt_api_key",
            SettingsPatch {
                vt_api_key: Some(SecretUpdate::Set("a b".to_string())),
                ..Default::default()
            },
        ),
        (
            "vt_api_key",
            SettingsPatch {
                vt_api_key: Some(SecretUpdate::Set("k".repeat(257))),
                ..Default::default()
            },
        ),
    ];
    for (field, patch) in cases {
        match sdk.save_settings(patch).await {
            Err(SdkError::InvalidInput { field: got, .. }) => assert_eq!(got, field),
            other => panic!("{field}: expected InvalidInput, got {other:?}"),
        }
    }
    assert_eq!(fs::read_to_string(&file).unwrap(), "{\"keep\": true}");

    // Boundaries are accepted.
    sdk.save_settings(SettingsPatch {
        heuristic_threshold: Some(100),
        scan_threads: Some(1024),
        max_archive_depth: Some(0),
        max_file_size: Some(1024),
        timeout_per_file_ms: Some(600_000),
        update_server_url: Some(Some("http://127.0.0.1:9000/".to_string())),
        vt_api_key: Some(SecretUpdate::Set("k".repeat(256))),
        ..SettingsPatch::default()
    })
    .await
    .unwrap();
}

/// Contract A8 (design 6): as root, `save_settings` keeps the owner of an
/// existing `config.json` (uid/gid 1000 here) and gives a new one the data
/// directory's owner; the mode stays 0600 and no temporary file is left.
/// Root only (QA root run: `cargo test -p prx-sd-sdk -- --ignored root_`).
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "needs root"]
async fn root_save_settings_keeps_config_owner() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    assert!(nix::unistd::geteuid().is_root(), "run as root");
    let (_tmp, sdk) = common::sdk();
    let dd = common::data_dir(&sdk);
    let file = sdk.data_paths().config_file.as_path().to_path_buf();
    let patch = || SettingsPatch {
        scan_archives: Some(false),
        ..SettingsPatch::default()
    };

    // Existing file owned by 1000:1000 in a root-owned data directory.
    fs::write(&file, "{}").unwrap();
    std::os::unix::fs::chown(&file, Some(1000), Some(1000)).unwrap();
    sdk.save_settings(patch()).await.unwrap();
    let meta = fs::metadata(&file).unwrap();
    assert_eq!((meta.uid(), meta.gid()), (1000, 1000), "owner not kept");
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);

    // New file: the data directory's owner (root here).
    fs::remove_file(&file).unwrap();
    sdk.save_settings(patch()).await.unwrap();
    let meta = fs::metadata(&file).unwrap();
    let dir = fs::metadata(&dd).unwrap();
    assert_eq!((meta.uid(), meta.gid()), (dir.uid(), dir.gid()));
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);

    let names: Vec<String> = fs::read_dir(&dd)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["config.json".to_string()]);
}

/// Audit F-6: as root in a data directory owned by uid 1000 (`sudo sd tui`
/// on a user's directory), a new `config.json` gets the directory's owner
/// and an existing one keeps its owner, never root; mode 0600, no temporary
/// file left. Root only.
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "needs root"]
async fn root_save_settings_in_user_owned_dir_keeps_user_owner() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    assert!(nix::unistd::geteuid().is_root(), "run as root");
    let (_tmp, sdk) = common::sdk();
    let dd = common::data_dir(&sdk);
    std::os::unix::fs::chown(&dd, Some(1000), Some(1000)).unwrap();
    let file = sdk.data_paths().config_file.as_path().to_path_buf();
    let patch = |v: bool| SettingsPatch {
        scan_archives: Some(v),
        ..SettingsPatch::default()
    };

    // New file: the directory's owner.
    sdk.save_settings(patch(false)).await.unwrap();
    let meta = fs::metadata(&file).unwrap();
    assert_eq!(
        (meta.uid(), meta.gid()),
        (1000, 1000),
        "new config.json not given to the directory's owner"
    );
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);

    // Existing file of the user: kept.
    sdk.save_settings(patch(true)).await.unwrap();
    let meta = fs::metadata(&file).unwrap();
    assert_eq!((meta.uid(), meta.gid()), (1000, 1000), "owner not kept");
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    assert_eq!(read_json(&file).get("scan_archives"), Some(&json!(true)));

    let names: Vec<String> = fs::read_dir(&dd)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["config.json".to_string()]);
}
