//! U1 signed-content transaction tests: offline directory source parity,
//! zero-disk-write `check_only`, empty required collection refusal, derived
//! LMDB isolation outside `tree/`, local overlay preservation across remote
//! revocations and rollbacks, and `reinstall_same_serial` semantics.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Duration as Days, TimeZone, Utc};
use parking_lot::Mutex;
use prx_sd_updater::{
    ClientInfo, Clock, ConsumerKind, Keyring, KindResult, ReloadLedger, ReloadState, RollbackOptions, Semver, SetKind,
    UpdateCoordinator, UpdateError, UpdateOptions, UpdatePipelineReceipt, UpdatePipelineStage, UpdateSource,
};

use common::{Built, Release, TestKeys};

struct TestClock(Mutex<DateTime<Utc>>);

impl TestClock {
    const fn new(dt: DateTime<Utc>) -> Self {
        Self(Mutex::new(dt))
    }

    fn advance(&self, delta: Days) {
        *self.0.lock() += delta;
    }
}

impl Clock for TestClock {
    fn now(&self) -> DateTime<Utc> {
        *self.0.lock()
    }
}

fn t(y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, mo, d, h, mi, s).unwrap()
}

/// Write a built release into an offline mirror directory layout (`v1/`).
fn write_offline_mirror(root: &Path, built: &Built) {
    let v1 = root.join("v1");
    let tag_dir = v1.join("tags").join(&built.tag);
    let asset_dir = v1.join("assets").join(&built.tag);
    fs::create_dir_all(&tag_dir).unwrap();
    fs::create_dir_all(&asset_dir).unwrap();
    fs::write(v1.join(format!("{}.manifest.json", built.kind)), &built.manifest).unwrap();
    fs::write(v1.join(format!("{}.manifest.tag", built.kind)), &built.tag).unwrap();
    fs::write(tag_dir.join(format!("{}.manifest.json.sig", built.kind)), &built.sig).unwrap();
    fs::write(asset_dir.join(&built.index_name), &built.index_zst).unwrap();
    fs::write(asset_dir.join(&built.full_name), &built.bundle).unwrap();
}

/// Snapshot every relative file path and byte content under `dir` (recursively).
fn snapshot_tree(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        let Ok(rd) = fs::read_dir(cur) else {
            return;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let rel = path.strip_prefix(base).unwrap().to_path_buf();
            if entry.file_type().unwrap().is_dir() {
                out.insert(rel, Vec::new());
                walk(base, &path, out);
            } else {
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

fn client_version() -> Semver {
    Semver::parse("0.2.3").unwrap()
}

#[test]
fn offline_directory_source_verifies_installs_and_rejects_tampering() {
    let keys = TestKeys::new();
    let keyring: Keyring = keys.keyring.clone();
    let clock = TestClock::new(t(2026, 12, 10, 12, 0, 0));

    let data_dir = tempfile::tempdir().unwrap();
    let mirror = tempfile::tempdir().unwrap();
    let coord = UpdateCoordinator::new(data_dir.path(), client_version());

    let rel1 = Release::new(SetKind::Signatures, t(2026, 12, 10, 11, 0, 0)).build_with(&keys.sig[0]);
    write_offline_mirror(mirror.path(), &rel1);

    let src = UpdateSource::Directory {
        root: mirror.path().to_path_buf(),
    };
    let opts = UpdateOptions {
        clock: &clock,
        ..UpdateOptions::default()
    };
    let report = coord
        .run(&keyring, &src, &[SetKind::Signatures], &opts, &|_| {})
        .unwrap();
    assert!(
        matches!(
            report.outcome(SetKind::Signatures),
            Some(KindResult::Updated { serial, from: None }) if serial.get() == rel1.serial
        ),
        "{report:?}"
    );

    // Active generation points to verified tree/ and sibling derived db/ outside tree/.
    let active = coord.active_generation(&keyring, SetKind::Signatures, &clock).unwrap();
    assert!(!active.builtin_fallback);
    assert_eq!(active.serial.map(prx_sd_updater::Serial::get), Some(rel1.serial));
    let tree = active.tree_path.unwrap();
    let db = active.db_path.unwrap();
    assert!(tree.is_dir());
    assert!(db.is_dir());
    assert!(!db.starts_with(&tree), "derived LMDB must live outside verified tree/");

    // Tamper the offline signature -> MUST be refused identically to network mirror.
    let sig_path = mirror
        .path()
        .join("v1")
        .join("tags")
        .join(&rel1.tag)
        .join("signatures.manifest.json.sig");
    let mut bad_sig = fs::read(&sig_path).unwrap();
    bad_sig[0] ^= 0xff;
    fs::write(&sig_path, &bad_sig).unwrap();
    let tampered = coord
        .run(&keyring, &src, &[SetKind::Signatures], &opts, &|_| {})
        .unwrap();
    assert!(
        matches!(
            tampered.outcome(SetKind::Signatures),
            Some(KindResult::Refused {
                error: UpdateError::SignatureRefused { .. }
            })
        ),
        "tampered offline signature must be refused: {tampered:?}"
    );
}

#[test]
fn check_only_writes_zero_bytes_to_empty_or_populated_data_dir() {
    let keys = TestKeys::new();
    let keyring: Keyring = keys.keyring.clone();
    let clock = TestClock::new(t(2026, 12, 10, 12, 0, 0));

    let data_dir = tempfile::tempdir().unwrap();
    let mirror = tempfile::tempdir().unwrap();
    let coord = UpdateCoordinator::new(data_dir.path(), client_version());

    let rel1 = Release::new(SetKind::Signatures, t(2026, 12, 10, 11, 0, 0)).build_with(&keys.sig[0]);
    write_offline_mirror(mirror.path(), &rel1);
    let src = UpdateSource::Directory {
        root: mirror.path().to_path_buf(),
    };

    // 1. Empty data dir: check_only reports UpdateAvailable and creates ZERO files/dirs.
    let before_empty = snapshot_tree(data_dir.path());
    let check_opts = UpdateOptions {
        check_only: true,
        clock: &clock,
        ..UpdateOptions::default()
    };
    let report = coord
        .run(&keyring, &src, &[SetKind::Signatures], &check_opts, &|_| {})
        .unwrap();
    assert!(matches!(
        report.outcome(SetKind::Signatures),
        Some(KindResult::UpdateAvailable { serial, from: None }) if serial.get() == rel1.serial
    ));
    assert_eq!(
        snapshot_tree(data_dir.path()),
        before_empty,
        "check_only modified an empty data directory"
    );

    // 2. Install rel1, then check_only against rel2: ZERO disk writes.
    let install_opts = UpdateOptions {
        clock: &clock,
        ..UpdateOptions::default()
    };
    coord
        .run(&keyring, &src, &[SetKind::Signatures], &install_opts, &|_| {})
        .unwrap();

    let rel2 = Release::new(SetKind::Signatures, t(2026, 12, 10, 11, 30, 0)).build_with(&keys.sig[0]);
    write_offline_mirror(mirror.path(), &rel2);

    let before_populated = snapshot_tree(data_dir.path());
    let report2 = coord
        .run(&keyring, &src, &[SetKind::Signatures], &check_opts, &|_| {})
        .unwrap();
    assert!(matches!(
        report2.outcome(SetKind::Signatures),
        Some(KindResult::UpdateAvailable { serial, from: Some(f) })
            if serial.get() == rel2.serial && f.get() == rel1.serial
    ));
    assert_eq!(
        snapshot_tree(data_dir.path()),
        before_populated,
        "check_only modified a populated data directory"
    );
}

#[test]
fn empty_signature_collection_is_refused_before_switch() {
    let keys = TestKeys::new();
    let keyring: Keyring = keys.keyring.clone();
    let clock = TestClock::new(t(2026, 12, 10, 12, 0, 0));

    let data_dir = tempfile::tempdir().unwrap();
    let mirror = tempfile::tempdir().unwrap();
    let coord = UpdateCoordinator::new(data_dir.path(), client_version());

    // Case 1: zero-file manifest is refused at manifest parse ("index file count").
    let mut empty_rel = Release::new(SetKind::Signatures, t(2026, 12, 10, 11, 0, 0));
    empty_rel.files.clear();
    let built = empty_rel.build_with(&keys.sig[0]);
    write_offline_mirror(mirror.path(), &built);

    let src = UpdateSource::Directory {
        root: mirror.path().to_path_buf(),
    };
    let opts = UpdateOptions {
        clock: &clock,
        ..UpdateOptions::default()
    };
    let report = coord
        .run(&keyring, &src, &[SetKind::Signatures], &opts, &|_| {})
        .unwrap();
    assert!(
        matches!(
            report.outcome(SetKind::Signatures),
            Some(KindResult::Refused {
                error: UpdateError::ManifestInvalid { .. }
            })
        ),
        "zero-file manifest must be refused: {report:?}"
    );

    // Case 2: manifest with a single empty hash file is refused at validation.
    let mut blank_rel = Release::new(SetKind::Signatures, t(2026, 12, 10, 11, 5, 0));
    blank_rel.files.clear();
    blank_rel
        .files
        .insert("hashes/sha256/empty.txt".into(), b"# only a comment\n".to_vec());
    let built_blank = blank_rel.build_with(&keys.sig[0]);
    write_offline_mirror(mirror.path(), &built_blank);
    let report2 = coord
        .run(&keyring, &src, &[SetKind::Signatures], &opts, &|_| {})
        .unwrap();
    assert!(
        matches!(
            report2.outcome(SetKind::Signatures),
            Some(KindResult::Refused {
                error: UpdateError::ValidationFailed { .. }
            })
        ),
        "empty hash-only signature set must be refused at validation: {report2:?}"
    );
    let active = coord.active_generation(&keyring, SetKind::Signatures, &clock).unwrap();
    assert!(active.builtin_fallback);
}

#[test]
fn local_overlay_survives_remote_revocation_and_rollback_and_reinstall_respects_blocked() {
    let keys = TestKeys::new();
    let keyring: Keyring = keys.keyring.clone();
    let clock = TestClock::new(t(2026, 12, 10, 12, 0, 0));

    let data_dir = tempfile::tempdir().unwrap();
    let mirror = tempfile::tempdir().unwrap();
    let coord = UpdateCoordinator::new(data_dir.path(), client_version());

    // Create operator local overlay files strictly outside sets/.
    let overlays = coord.local_overlays();
    fs::create_dir_all(&overlays.yara_local).unwrap();
    fs::create_dir_all(&overlays.hashes_local).unwrap();
    let local_rule = overlays.yara_local.join("org_custom.yar");
    let local_hash = overlays.hashes_local.join("org_hashes.txt");
    fs::write(&local_rule, "rule org_custom { condition: false }\n").unwrap();
    fs::write(&local_hash, "0".repeat(64) + " Org.Custom\n").unwrap();

    let src = UpdateSource::Directory {
        root: mirror.path().to_path_buf(),
    };
    let opts = UpdateOptions {
        clock: &clock,
        ..UpdateOptions::default()
    };

    // Generation 1 contains rule_a and rule_b.
    let mut r1 = Release::new(SetKind::Signatures, t(2026, 12, 10, 10, 0, 0));
    r1.files.insert(
        "yara/test/rule_a.yar".into(),
        b"rule rule_a { condition: false }\n".to_vec(),
    );
    let b1 = r1.build_with(&keys.sig[0]);
    write_offline_mirror(mirror.path(), &b1);
    coord
        .run(&keyring, &src, &[SetKind::Signatures], &opts, &|_| {})
        .unwrap();

    // Generation 2 revokes rule_a upstream (only marker.yar remains).
    let r2 = Release::new(SetKind::Signatures, t(2026, 12, 10, 11, 0, 0));
    let b2 = r2.build_with(&keys.sig[0]);
    write_offline_mirror(mirror.path(), &b2);
    coord
        .run(&keyring, &src, &[SetKind::Signatures], &opts, &|_| {})
        .unwrap();

    let active2 = coord.active_generation(&keyring, SetKind::Signatures, &clock).unwrap();
    assert_eq!(active2.serial.map(prx_sd_updater::Serial::get), Some(b2.serial));
    assert!(
        !active2.tree_path.unwrap().join("yara/test/rule_a.yar").exists(),
        "revoked upstream rule must be absent from generation 2"
    );
    // Local overlay MUST remain intact!
    assert_eq!(
        fs::read_to_string(&local_rule).unwrap(),
        "rule org_custom { condition: false }\n"
    );
    assert!(local_hash.exists());

    // reinstall_same_serial re-validates & re-installs b2 without error.
    let reinstall_opts = UpdateOptions {
        reinstall_same_serial: true,
        clock: &clock,
        ..UpdateOptions::default()
    };
    let reinstalled = coord
        .run(&keyring, &src, &[SetKind::Signatures], &reinstall_opts, &|_| {})
        .unwrap();
    assert!(matches!(
        reinstalled.outcome(SetKind::Signatures),
        Some(KindResult::Updated { serial, .. }) if serial.get() == b2.serial
    ));

    // Roll back from b2 -> b1 (which marks b2 blocked!).
    let rb = coord
        .rollback(
            &keyring,
            SetKind::Signatures,
            &RollbackOptions {
                clock: &clock,
                ..RollbackOptions::default()
            },
        )
        .unwrap();
    assert!(matches!(
        rb.result,
        KindResult::RolledBack { serial, .. } if serial.get() == b1.serial
    ));
    // Local overlay STILL intact after rollback.
    assert!(local_rule.exists());
    assert!(local_hash.exists());

    // Even with reinstall_same_serial=true (without force=true), blocked b2 is still refused!
    clock.advance(Days::seconds(10));
    let retry_blocked = coord
        .run(&keyring, &src, &[SetKind::Signatures], &reinstall_opts, &|_| {})
        .unwrap();
    assert!(
        matches!(
            retry_blocked.outcome(SetKind::Signatures),
            Some(KindResult::Refused {
                error: UpdateError::Blocked { serial }
            }) if *serial == b2.serial
        ),
        "reinstall_same_serial must not bypass blocked serial: {retry_blocked:?}"
    );
    let _ = ClientInfo {
        version: client_version(),
    };
}

#[test]
fn four_state_update_pipeline_receipt_separates_fetch_install_load_and_rollback() {
    let keys = TestKeys::new();
    let keyring: Keyring = keys.keyring.clone();
    let clock = TestClock::new(t(2026, 12, 12, 10, 0, 0));

    let data_dir = tempfile::tempdir().unwrap();
    let mirror = tempfile::tempdir().unwrap();
    let coord = UpdateCoordinator::new(data_dir.path(), client_version());
    let receipt_path = data_dir.path().join("audit").join("update_pipeline_receipt.json");

    // Stage 1 (Fetched): check_only verifies remote G1 without installing on disk.
    let g1 = Release::new(SetKind::Signatures, t(2026, 12, 12, 9, 0, 0)).build_with(&keys.sig[0]);
    write_offline_mirror(mirror.path(), &g1);
    let src = UpdateSource::Directory {
        root: mirror.path().to_path_buf(),
    };
    let check_opts = UpdateOptions {
        check_only: true,
        clock: &clock,
        ..UpdateOptions::default()
    };
    let checked = coord
        .run(&keyring, &src, &[SetKind::Signatures], &check_opts, &|_| {})
        .unwrap();
    assert!(matches!(
        checked.outcome(SetKind::Signatures),
        Some(KindResult::UpdateAvailable { serial, .. }) if serial.get() == g1.serial
    ));
    let fetched_receipt = UpdatePipelineReceipt::fetched(g1.serial.to_string(), None, clock.now());
    fetched_receipt.save_atomic(&receipt_path).unwrap();
    let reloaded = UpdatePipelineReceipt::load(&receipt_path).unwrap();
    assert_eq!(reloaded.stage, UpdatePipelineStage::Fetched);
    assert_eq!(reloaded.active_generation, None);

    // Stage 2 (InstalledAtomically): real install of G1 on disk, before consumer load.
    let apply_opts = UpdateOptions {
        clock: &clock,
        ..UpdateOptions::default()
    };
    let installed_g1 = coord
        .run(&keyring, &src, &[SetKind::Signatures], &apply_opts, &|_| {})
        .unwrap();
    assert!(matches!(
        installed_g1.outcome(SetKind::Signatures),
        Some(KindResult::Updated { serial, from: None }) if serial.get() == g1.serial
    ));
    let mut ledger = ReloadLedger::default();
    ledger.register_consumer(ConsumerKind::Daemon, None);
    ledger.register_consumer(ConsumerKind::Sdk, None);
    ledger.record_installed(g1.serial.to_string());
    // Negative control: before consumers load G1, EngineLoaded MUST NOT be constructed.
    assert!(UpdatePipelineReceipt::from_engine_loaded(&g1.serial.to_string(), None, &ledger, clock.now()).is_none());
    let installed_receipt = UpdatePipelineReceipt::installed_atomically(g1.serial.to_string(), None, clock.now());
    installed_receipt.save_atomic(&receipt_path).unwrap();
    assert_eq!(
        UpdatePipelineReceipt::load(&receipt_path).unwrap().stage,
        UpdatePipelineStage::InstalledAtomically
    );

    // Stage 3 (EngineLoaded): both registered consumers acknowledge G1.
    ledger.ack_loaded(ConsumerKind::Daemon, g1.serial.to_string(), clock.now());
    // Still partial -> EngineLoaded must remain None.
    assert!(UpdatePipelineReceipt::from_engine_loaded(&g1.serial.to_string(), None, &ledger, clock.now()).is_none());
    ledger.ack_loaded(ConsumerKind::Sdk, g1.serial.to_string(), clock.now());
    let loaded_receipt = UpdatePipelineReceipt::from_engine_loaded(&g1.serial.to_string(), None, &ledger, clock.now())
        .expect("all consumers loaded G1");
    loaded_receipt.save_atomic(&receipt_path).unwrap();
    let reloaded_g1 = UpdatePipelineReceipt::load(&receipt_path).unwrap();
    assert_eq!(reloaded_g1.stage, UpdatePipelineStage::EngineLoaded);
    assert_eq!(
        reloaded_g1.active_generation.as_deref(),
        Some(g1.serial.to_string().as_str())
    );
    assert_eq!(reloaded_g1.loaded_consumers.len(), 2);

    // Stage 4 Negative Control (RolledBack): install G2 atomically, simulate engine
    // reload failure on Daemon, then execute real UpdateCoordinator::rollback -> G1.
    clock.advance(Days::minutes(10));
    let g2 = Release::new(SetKind::Signatures, t(2026, 12, 12, 10, 5, 0)).build_with(&keys.sig[0]);
    write_offline_mirror(mirror.path(), &g2);
    let installed_g2 = coord
        .run(&keyring, &src, &[SetKind::Signatures], &apply_opts, &|_| {})
        .unwrap();
    assert!(matches!(
        installed_g2.outcome(SetKind::Signatures),
        Some(KindResult::Updated { serial, .. }) if serial.get() == g2.serial
    ));
    ledger.record_installed(g2.serial.to_string());
    ledger.ack_failed(ConsumerKind::Daemon, "engine_reload_failed", clock.now());
    assert_eq!(ledger.overall_state(), ReloadState::ReloadFailed);
    // Negative control: failed reload MUST NEVER construct EngineLoaded.
    assert!(
        UpdatePipelineReceipt::from_engine_loaded(
            &g2.serial.to_string(),
            Some(g1.serial.to_string()),
            &ledger,
            clock.now(),
        )
        .is_none()
    );

    let rb = coord
        .rollback(
            &keyring,
            SetKind::Signatures,
            &RollbackOptions {
                clock: &clock,
                ..RollbackOptions::default()
            },
        )
        .unwrap();
    assert!(matches!(
        rb.result,
        KindResult::RolledBack { serial, .. } if serial.get() == g1.serial
    ));
    let rollback_receipt = UpdatePipelineReceipt::rolled_back(
        g2.serial.to_string(),
        g1.serial.to_string(),
        vec![ConsumerKind::Daemon],
        "engine_reload_failed",
        clock.now(),
    );
    rollback_receipt.save_atomic(&receipt_path).unwrap();
    let reloaded_rb = UpdatePipelineReceipt::load(&receipt_path).unwrap();
    assert_eq!(reloaded_rb.stage, UpdatePipelineStage::RolledBack);
    assert_eq!(reloaded_rb.target_generation, g2.serial.to_string());
    assert_eq!(
        reloaded_rb.active_generation.as_deref(),
        Some(g1.serial.to_string().as_str())
    );
    assert_eq!(reloaded_rb.failed_consumers, vec![ConsumerKind::Daemon]);

    // Verify real on-disk active generation is back to G1.
    let active = coord.active_generation(&keyring, SetKind::Signatures, &clock).unwrap();
    assert_eq!(active.serial.map(prx_sd_updater::Serial::get), Some(g1.serial));
}
