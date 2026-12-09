// Clippy does not treat the `cfg(all(test, unix))` gate as a test context.
#![allow(clippy::unwrap_used)]

use std::fs;

use prx_sd_trust::{FsTable, Sha256};

use super::*;
use crate::SdkOptions;

fn sdk() -> (tempfile::TempDir, PathBuf, Sdk) {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().canonicalize().unwrap().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let sdk = Sdk::open(SdkOptions::new(data_dir.clone())).unwrap();
    (tmp, data_dir, sdk)
}

/// Records `path` as learned in the data directory's trust store, as the
/// baseline would, and saves the filesystem table.
fn learn(data_dir: &Path, path: &Path) -> prx_sd_trust::IdentityKey {
    let store = TrustStore::open(&explain::store_dir(data_dir)).unwrap();
    // The service saves the calibrated table (B0-L2); here, filesystem 1.
    let table = FsTable::new();
    {
        use std::os::unix::fs::MetadataExt;
        let dev = fs::metadata(path).unwrap().dev();
        table
            .bind_persistent(
                &store,
                dev,
                prx_sd_trust::FsEntry::from_calibration(1, 0, 0, Some([1; 16])).with_device([1; 32]),
            )
            .unwrap();
    }
    let id = table.identity(&fs::File::open(path).unwrap()).unwrap();
    let mut p = Provenance::untrusted(Origin::Baseline { baseline_id: 1 }, 1_765_000_000_000, path);
    p.trust = TrustClass::Learned;
    p.reason = TrustReason::Learned;
    p.sha256 = Some(Sha256::digest(&fs::read(path).unwrap()));
    p.bits = prx_sd_trust::provenance::bits::INTERP;
    store.put_provenance(id, &p).unwrap();
    store.put_fs_table(&table).unwrap();
    id
}

#[tokio::test]
async fn trust_explain_without_index_is_untrusted() {
    let (tmp, _data_dir, sdk) = sdk();
    let file = tmp.path().canonicalize().unwrap().join("tool");
    fs::write(&file, b"#!/bin/sh\n").unwrap();
    let e = sdk.trust_explain(&file).await.unwrap();
    assert_eq!(e.class, TrustClassView::Untrusted);
    assert_eq!(e.reason, "untrusted");
    assert!(e.index_missing);
    assert!(e.first_seen.is_none());
}

#[tokio::test]
async fn trust_explain_reads_the_index() {
    let (tmp, data_dir, sdk) = sdk();
    let file = tmp.path().canonicalize().unwrap().join("python3");
    fs::write(&file, b"\x7fELF python").unwrap();
    learn(&data_dir, &file);
    let e = sdk.trust_explain(&file).await.unwrap();
    assert_eq!(e.class, TrustClassView::Learned);
    assert_eq!(e.reason, "learned");
    assert_eq!(e.origin, OriginView::Baseline { baseline_id: 1 });
    assert_eq!(e.sha256, Some(Sha256::digest(b"\x7fELF python").to_hex()));
    assert_eq!(e.identity_bits, vec!["INTERP".to_owned()]);
    assert!(e.first_seen.is_some());
    assert!(!e.index_missing);
    // Changed content is a new identity: untrusted.
    std::thread::sleep(std::time::Duration::from_millis(20));
    fs::write(&file, b"\x7fELF swapped").unwrap();
    let e = sdk.trust_explain(&file).await.unwrap();
    assert_eq!(e.class, TrustClassView::Untrusted);
    assert_eq!(e.identity_bits, Vec::<String>::new());
}

#[tokio::test]
async fn trust_explain_refuses_relative_and_missing_paths() {
    let (tmp, _data_dir, sdk) = sdk();
    assert!(matches!(
        sdk.trust_explain(Path::new("relative")).await,
        Err(SdkError::InvalidInput { .. })
    ));
    let missing = tmp.path().canonicalize().unwrap().join("missing");
    assert!(matches!(sdk.trust_explain(&missing).await, Err(SdkError::Io { .. })));
}

#[tokio::test]
async fn trust_list_filtered_by_caller_uid() {
    let (tmp, data_dir, sdk) = sdk();
    let file = tmp.path().canonicalize().unwrap().join("tool");
    fs::write(&file, b"tool").unwrap();
    let id = learn(&data_dir, &file);
    let me = caller_uid();
    let other = me.wrapping_add(1).max(1);
    {
        let store = TrustStore::open(&explain::store_dir(&data_dir)).unwrap();
        let index = prx_sd_trust::TrustIndex::new(&store, ActiveAllowlist::default());
        index.grant(id, id, me, "mine", false).unwrap();
        index.grant(id, id, other, "theirs", false).unwrap();
    }
    let all = sdk.trust_list(TrustFilter::default()).await.unwrap();
    let granted: Vec<Option<u32>> = all.iter().filter_map(|e| e.granted_by.map(Some)).collect();
    if me == 0 {
        // Root sees every grant and every record.
        assert_eq!(granted.len(), 2);
        assert!(all.iter().any(|e| e.class == TrustClassView::Learned));
    } else {
        assert_eq!(granted, vec![Some(me)]);
        assert!(all.iter().all(|e| e.class == TrustClassView::UserAllowed));
    }
    let learned = sdk
        .trust_list(TrustFilter::default().with_class(TrustClassView::Learned))
        .await
        .unwrap();
    assert!(learned.iter().all(|e| e.class == TrustClassView::Learned));
    assert_eq!(
        sdk.trust_list(TrustFilter::default().with_limit(1))
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn trust_list_without_index_is_empty() {
    let (_tmp, _data_dir, sdk) = sdk();
    assert_eq!(
        sdk.trust_list(TrustFilter::default()).await.unwrap(),
        Vec::<TrustEntry>::new()
    );
}

#[test]
fn views_serialise_snake_case() {
    assert_eq!(
        serde_json::to_string(&TrustClassView::PackageVerified).unwrap(),
        "\"package_verified\""
    );
    let origin = OriginView::from(&Origin::Baseline { baseline_id: 3 });
    assert_eq!(
        serde_json::to_string(&origin).unwrap(),
        r#"{"kind":"baseline","baseline_id":3}"#
    );
    for class in TrustClass::ALL {
        let view = TrustClassView::from(class);
        assert_eq!(
            serde_json::to_value(view).unwrap(),
            serde_json::Value::String(class.as_str().replace('-', "_"))
        );
    }
}
