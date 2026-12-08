//! The quarantine migration job and the legacy figures of the stats
//! (P010 C2-F), on the v1 vault fixture of `prx-sd-quarantine`: a vault
//! written before C2 holding the EICAR test file and an inert text file.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::panic)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use prx_sd_sdk::{
    JobKind, MigrationEvent, MigrationOutcome, MigrationRequest, QuarantineId, Refusal, RestoreOptions, RestoreTarget,
    Sdk, SdkError,
};

mod common;

const NOTES_ID: &str = "ba72f6a4-cf2d-4a24-883f-774944d16c38";
const EICAR_ID: &str = "c8a03a22-9971-4cba-883e-f2bed91cfedc";
const NOTES: &[u8] = b"PRX-SD vault v1 fixture: an inert text file.\nLine two.\n";

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../quarantine/tests/fixtures/vault-v1")
}

fn private(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// Copy the fixture vault into the SDK's quarantine directory.
fn plant_v1_vault(sdk: &Sdk) -> PathBuf {
    let vault = sdk.data_paths().quarantine.as_path().to_path_buf();
    fs::create_dir_all(vault.join("meta")).unwrap();
    private(&vault, 0o700);
    private(&vault.join("meta"), 0o700);
    fs::copy(fixture().join("key.bin"), vault.join(".key")).unwrap();
    private(&vault.join(".key"), 0o600);
    for id in [NOTES_ID, EICAR_ID] {
        for name in [format!("{id}.enc"), format!("meta/{id}.json")] {
            fs::copy(fixture().join(&name), vault.join(&name)).unwrap();
            private(&vault.join(&name), 0o600);
        }
    }
    vault
}

fn id(text: &str) -> QuarantineId {
    text.parse().unwrap()
}

/// Every file name under `dir`, recursively, with its length.
fn tree(dir: &Path) -> Vec<(PathBuf, u64)> {
    let mut out: Vec<(PathBuf, u64)> = walk(dir);
    out.sort();
    out
}

fn walk(dir: &Path) -> Vec<(PathBuf, u64)> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let meta = entry.metadata().unwrap();
        if meta.is_dir() {
            out.extend(walk(&entry.path()));
        } else {
            out.push((entry.path(), meta.len()));
        }
    }
    out
}

#[tokio::test]
async fn stats_count_legacy_entries_of_an_earlier_vault() {
    let (_tmp, sdk) = common::sdk();
    plant_v1_vault(&sdk);
    let stats = sdk.quarantine_stats().await.unwrap();
    assert_eq!(
        (stats.count, stats.legacy_entries, stats.damaged_entries),
        (2, 2, 0),
        "{stats:?}"
    );
}

#[tokio::test]
async fn stats_count_damaged_entries() {
    let (_tmp, sdk) = common::sdk();
    let vault = plant_v1_vault(&sdk);
    fs::remove_file(vault.join(format!("{EICAR_ID}.enc"))).unwrap();
    let stats = sdk.quarantine_stats().await.unwrap();
    assert_eq!((stats.legacy_entries, stats.damaged_entries), (1, 1), "{stats:?}");
}

#[tokio::test]
async fn migration_job_reseals_legacy_entries_with_progress() {
    let (tmp, sdk) = common::sdk();
    let vault = plant_v1_vault(&sdk);
    let mut job = sdk.start_quarantine_migration(MigrationRequest::new()).unwrap();
    let mut entries = Vec::new();
    let mut finished = None;
    while let Some(event) = job.next_event().await {
        match event {
            MigrationEvent::Entry {
                done,
                total,
                id,
                outcome,
            } => entries.push((done, total, id, outcome)),
            MigrationEvent::Finished(summary) => finished = Some(summary),
            other => panic!("{other:?}"),
        }
    }
    let summary = job.wait().await.unwrap();
    assert_eq!(finished.as_ref(), Some(&summary));
    assert_eq!((summary.migrated, summary.current, summary.kept.len()), (2, 0, 0));
    let mut ids: Vec<_> = vec![id(NOTES_ID), id(EICAR_ID)];
    ids.sort();
    assert_eq!(
        entries,
        vec![
            (1, 2, ids.first().copied().unwrap(), MigrationOutcome::Migrated),
            (2, 2, ids.last().copied().unwrap(), MigrationOutcome::Migrated),
        ]
    );
    for text in [NOTES_ID, EICAR_ID] {
        assert!(!vault.join(format!("{text}.enc")).exists());
        assert!(vault.join(format!("{text}.e3")).exists());
    }
    assert_eq!(sdk.quarantine_stats().await.unwrap().legacy_entries, 0);

    let out = tmp.path().join("notes.txt");
    sdk.quarantine_restore(id(NOTES_ID), RestoreTarget::Path(out.clone()), RestoreOptions::new())
        .await
        .unwrap();
    assert_eq!(fs::read(&out).unwrap(), NOTES);

    // A second run finds everything current.
    let again = sdk
        .start_quarantine_migration(MigrationRequest::new())
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!((again.migrated, again.current), (0, 1));
}

#[tokio::test]
async fn migration_job_is_busy_while_running_and_cancels_between_entries() {
    let (_tmp, sdk) = common::sdk();
    let vault = plant_v1_vault(&sdk);
    // The background run pauses one second after each entry it migrated.
    let mut job = sdk.start_quarantine_migration(MigrationRequest::background()).unwrap();
    assert!(matches!(
        sdk.start_quarantine_migration(MigrationRequest::new()),
        Err(SdkError::Busy {
            job: JobKind::QuarantineMigration
        })
    ));
    let first = tokio::time::timeout(Duration::from_secs(30), job.next_event())
        .await
        .unwrap();
    assert!(
        matches!(
            first,
            Some(MigrationEvent::Entry {
                done: 1,
                total: 2,
                outcome: MigrationOutcome::Migrated,
                ..
            })
        ),
        "{first:?}"
    );
    job.cancel();
    let result = tokio::time::timeout(Duration::from_secs(5), job.wait()).await.unwrap();
    assert!(matches!(result, Err(SdkError::Cancelled)), "{result:?}");
    // One entry migrated, the other untouched; both restore.
    let e3: Vec<_> = [NOTES_ID, EICAR_ID]
        .iter()
        .filter(|text| vault.join(format!("{text}.e3")).exists())
        .collect();
    assert_eq!(e3.len(), 1);
    assert_eq!(sdk.quarantine_stats().await.unwrap().legacy_entries, 1);

    // The slot is free again; a new run finishes the other entry.
    let summary = sdk
        .start_quarantine_migration(MigrationRequest::new())
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!((summary.migrated, summary.current), (1, 1));
}

#[tokio::test]
async fn migration_job_does_not_create_a_missing_vault() {
    let (_tmp, sdk) = common::sdk();
    let vault = sdk.data_paths().quarantine.as_path().to_path_buf();
    let summary = sdk
        .start_quarantine_migration(MigrationRequest::new())
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!((summary.migrated, summary.current, summary.kept.len()), (0, 0, 0));
    assert!(!vault.exists());
}

#[tokio::test]
async fn migration_job_refuses_an_untrusted_data_dir() {
    let (_tmp, sdk) = common::sdk();
    let vault = plant_v1_vault(&sdk);
    let before = tree(&vault);
    let data_dir = common::data_dir(&sdk);
    private(&data_dir, 0o777);
    let result = sdk
        .start_quarantine_migration(MigrationRequest::new())
        .unwrap()
        .wait()
        .await;
    private(&data_dir, 0o700);
    match result {
        Err(SdkError::Refused {
            reason: Refusal::DataDirNotTrusted,
            path,
            ..
        }) => assert_eq!(path.map(|p| p.as_path().to_path_buf()), Some(data_dir)),
        other => panic!("{other:?}"),
    }
    assert_eq!(tree(&vault), before, "nothing in the vault changed");
}
