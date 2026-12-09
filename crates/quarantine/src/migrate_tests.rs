//! Vault-level tests of format 3, the legacy path and the migration (P010
//! C0 design 4.3 to 4.5, batch C2). Every file is synthetic test data; a
//! crypto-v1 entry is written exactly as the vault wrote it before C2
//! (AES-256-GCM under `.key`, random nonce, empty AAD, format-2 or format-1
//! JSON).

use std::cell::RefCell;
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use prx_sd_crypto::CryptoError;
use prx_sd_safefs::hook::{Hook, MigrateStep, set_hook};
use uuid::Uuid;

use super::*;
use crate::RestoreDenied;
use crate::store::{VaultOwnerFacts, migrate_permitted};
use crate::vault::{
    INSPECT_FAILS_FOR, LOCK_UNAVAILABLE, ROOT_LOCK_RETRIES, ROOT_LOCK_RETRY_DELAY, RULE_EUID_OVERRIDE, SourceAttributes,
};

const MIB: usize = 1 << 20;

const ALL_STEPS: [MigrateStep; 9] = [
    MigrateStep::Classified,
    MigrateStep::LegacyVerified,
    MigrateStep::CiphertextWritten,
    MigrateStep::VaultSynced,
    MigrateStep::CiphertextVerified,
    MigrateStep::RecordSwitched,
    MigrateStep::PreDeleteChecked,
    MigrateStep::LegacyRemoved,
    MigrateStep::Finished,
];

fn base() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().canonicalize().unwrap();
    (tmp, path)
}

fn open_vault(base: &Path) -> Quarantine {
    Quarantine::new(base.join("vault")).unwrap()
}

/// Synthetic content of `len` bytes.
fn content(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from(i % 251).unwrap().wrapping_add(seed))
        .collect()
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = prx_sd_crypto::Hasher::new();
    hasher.update(data);
    crypto_v2::to_hex(&hasher.finish().unwrap())
}

fn write_private(path: &Path, data: &[u8]) {
    fs::write(path, data).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

/// Write a crypto-v1 entry of `format` (1 or 2) holding `data`, exactly as
/// the vault before C2 wrote one.
fn write_v1_entry(v: &Quarantine, data: &[u8], format: u32) -> QuarantineId {
    let id = Uuid::new_v4();
    let nonce = prx_sd_crypto::crypto().unwrap().random::<12>().unwrap();
    let ciphertext = crate::legacy_v1::encrypt_for_test(v.store.key(), &nonce, data);
    write_private(&v.vault_dir().join(format!("{id}.enc")), &ciphertext);
    let mut record = serde_json::json!({
        "original_path": "/var/tmp/prx-sd-test/original.bin",
        "threat_name": "Test.Legacy",
        "quarantine_time": "2026-11-30T10:20:30.123456Z",
        "sha256": sha256_hex(data),
        "file_size": data.len(),
        "nonce": nonce,
    });
    if format == 2 {
        put(&mut record, "format_version", serde_json::json!(2));
        put(
            &mut record,
            "source",
            serde_json::json!({
                "uid": 1000, "gid": 1000, "mode": 0o640, "mtime": "2026-11-30T10:20:00Z"
            }),
        );
    }
    let json = serde_json::to_vec_pretty(&record).unwrap();
    write_private(&v.vault_dir().join("meta").join(format!("{id}.json")), &json);
    id
}

fn meta_path(v: &Quarantine, id: QuarantineId) -> PathBuf {
    v.vault_dir().join("meta").join(format!("{id}.json"))
}

fn e3_path(v: &Quarantine, id: QuarantineId) -> PathBuf {
    v.vault_dir().join(format!("{id}.e3"))
}

fn enc_path(v: &Quarantine, id: QuarantineId) -> PathBuf {
    v.vault_dir().join(format!("{id}.enc"))
}

fn record(v: &Quarantine, id: QuarantineId) -> QuarantineMeta {
    serde_json::from_slice(&fs::read(meta_path(v, id)).unwrap()).unwrap()
}

/// A test edit of a record's JSON.
type Edit = fn(&mut serde_json::Value);

/// Sets the member `key` of the JSON object `json`, adding it when absent.
fn put(json: &mut serde_json::Value, key: &str, value: serde_json::Value) {
    json.as_object_mut().unwrap().insert(key.to_owned(), value);
}

/// Sets the value at the JSON pointer `path`, which must exist.
fn put_at(json: &mut serde_json::Value, path: &str, value: serde_json::Value) {
    *json.pointer_mut(path).unwrap() = value;
}

fn json_of(v: &Quarantine, id: QuarantineId) -> serde_json::Value {
    serde_json::from_slice(&fs::read(meta_path(v, id)).unwrap()).unwrap()
}

fn set_json(v: &Quarantine, id: QuarantineId, value: &serde_json::Value) {
    write_private(&meta_path(v, id), &serde_json::to_vec_pretty(value).unwrap());
}

/// Restore entry `id` to a fresh path under `base` and return its bytes.
fn restored(v: &Quarantine, id: QuarantineId, base: &Path) -> Vec<u8> {
    let out = base.join(format!("out-{}", Uuid::new_v4()));
    v.restore(id, &out).unwrap();
    fs::read(&out).unwrap()
}

/// Restore entry `id` expecting a refusal; nothing may be written.
fn restore_refused(v: &Quarantine, id: QuarantineId, base: &Path) -> anyhow::Error {
    let out = base.join(format!("out-{}", Uuid::new_v4()));
    let err = v.restore(id, &out).unwrap_err();
    assert!(!out.exists(), "nothing written on a refused restore");
    err
}

fn is_decrypt(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|c| c.downcast_ref::<CryptoError>() == Some(&CryptoError::Decrypt))
}

fn quarantine_bytes(v: &Quarantine, base: &Path, data: &[u8]) -> QuarantineId {
    let file = base.join(format!("src-{}", Uuid::new_v4()));
    fs::write(&file, data).unwrap();
    v.quarantine(&file, "Test.V3").unwrap()
}

/// A hook that stops the migration (as a crash) after `step`.
fn crash_after(step: MigrateStep) -> prx_sd_safefs::hook::HookGuard {
    set_hook(move |point| {
        if point == Hook::Migrate(step) {
            Err(io::Error::other("simulated crash"))
        } else {
            Ok(())
        }
    })
}

/// The entry is a finished format-3 entry: no legacy file, no legacy
/// parameters in its record (state R7).
fn assert_r7(v: &Quarantine, id: QuarantineId) {
    let meta = record(v, id);
    assert_eq!(meta.format_version, 3);
    assert_eq!(meta.nonce, None);
    assert_eq!(meta.migrated_from, None);
    assert!(meta.crypto.is_some());
    assert!(e3_path(v, id).exists());
    assert!(!enc_path(v, id).exists());
    assert!(!v.vault_dir().join("meta").join(format!("{id}.json.migrate")).exists());
}

// ---- Format 3 ----

#[test]
fn v2_entry_roundtrip() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let data = content(2 * MIB + 12_345, 1);
    let id = quarantine_bytes(&v, &base, &data);
    let meta = record(&v, id);
    assert_eq!(meta.format_version, META_FORMAT_VERSION);
    assert_eq!(meta.nonce, None);
    assert_eq!(meta.migrated_from, None);
    assert_eq!(meta.crypto.map(|c| (c.suite, c.segment_size)), Some((1, 1 << 20)));
    let json = fs::read_to_string(meta_path(&v, id)).unwrap();
    assert!(!json.contains("\"nonce\""), "{json}");
    assert!(json.contains("\"entry_salt\""), "{json}");
    assert_eq!(
        fs::metadata(e3_path(&v, id)).unwrap().len(),
        crypto_v2::sealed_len(data.len() as u64).unwrap()
    );
    assert!(!enc_path(&v, id).exists());
    assert_eq!(restored(&v, id, &base), data);
}

#[test]
fn empty_file_roundtrip() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = quarantine_bytes(&v, &base, b"");
    assert_eq!(fs::metadata(e3_path(&v, id)).unwrap().len(), 16);
    assert_eq!(restored(&v, id, &base), Vec::<u8>::new());
}

#[test]
fn swapped_ciphertext_between_entries_refused() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    // Same length, so only the binding can tell them apart.
    let a = quarantine_bytes(&v, &base, b"inert content A");
    let b = quarantine_bytes(&v, &base, b"inert content B");
    let (pa, pb) = (e3_path(&v, a), e3_path(&v, b));
    let held = base.join("held");
    fs::rename(&pa, &held).unwrap();
    fs::rename(&pb, &pa).unwrap();
    fs::rename(&held, &pb).unwrap();
    for id in [a, b] {
        let err = restore_refused(&v, id, &base);
        assert!(is_decrypt(&err), "{err:#}");
    }
    // Swapped back, both restore.
    fs::rename(&pa, &held).unwrap();
    fs::rename(&pb, &pa).unwrap();
    fs::rename(&held, &pb).unwrap();
    assert_eq!(restored(&v, a, &base), b"inert content A");
    assert_eq!(restored(&v, b, &base), b"inert content B");
}

#[test]
fn aad_binds_original_sha256() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let data = b"inert content".to_vec();
    let id = quarantine_bytes(&v, &base, &data);
    let original = record(&v, id);
    let other = sha256_hex(b"other content");

    // An edited hash is refused by restore, and nothing is written.
    let mut json = json_of(&v, id);
    put(&mut json, "sha256", serde_json::json!(other));
    set_json(&v, id, &json);
    let err = restore_refused(&v, id, &base);
    assert!(is_decrypt(&err), "{err:#}");

    // The refusal is the AEAD's, not only the final hash comparison: with
    // the bound metadata of the edited record and the true hash expected,
    // the segments do not authenticate.
    let edited = record(&v, id);
    let salt = edited.crypto.unwrap().entry_salt;
    let bound = crypto_v2::bound_meta(&id, &edited).unwrap();
    let entry = v.keys.entry(&id, &salt).unwrap();
    let true_sha = crypto_v2::parse_hex::<32>(&original.sha256).unwrap();
    let ct = fs::read(e3_path(&v, id)).unwrap();
    let err = crypto_v2::open_from(
        ct.as_slice(),
        ct.len() as u64,
        &entry,
        &bound,
        edited.file_size,
        &true_sha,
    )
    .unwrap_err();
    assert!(format!("{err:#}").contains("authentication failed"), "{err:#}");

    set_json(&v, id, &serde_json::to_value(&original).unwrap());
    assert_eq!(restored(&v, id, &base), data);
}

#[test]
fn edited_original_path_refused() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = quarantine_bytes(&v, &base, b"inert");
    let mut json = json_of(&v, id);
    put(
        &mut json,
        "original_path",
        serde_json::json!(base.join("elsewhere").display().to_string()),
    );
    set_json(&v, id, &json);
    let err = restore_refused(&v, id, &base);
    assert!(is_decrypt(&err), "{err:#}");
}

#[test]
fn edited_owner_mode_refused() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = quarantine_bytes(&v, &base, b"inert");
    for (field, value) in [("mode", 0o4755), ("uid", 0), ("gid", 0)] {
        let original = json_of(&v, id);
        let mut json = original.clone();
        if json.pointer(&format!("/source/{field}")) == Some(&serde_json::json!(value)) {
            continue;
        }
        put_at(&mut json, &format!("/source/{field}"), serde_json::json!(value));
        set_json(&v, id, &json);
        let err = restore_refused(&v, id, &base);
        assert!(is_decrypt(&err), "{field}: {err:#}");
        set_json(&v, id, &original);
    }
    // The threat name and size are bound too.
    let original = json_of(&v, id);
    let mut json = original.clone();
    put(&mut json, "threat_name", serde_json::json!("Renamed"));
    set_json(&v, id, &json);
    assert!(is_decrypt(&restore_refused(&v, id, &base)));
    set_json(&v, id, &original);
    assert_eq!(restored(&v, id, &base), b"inert");
}

#[test]
fn display_fields_are_not_bound() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = quarantine_bytes(&v, &base, b"inert");
    let mut json = json_of(&v, id);
    put_at(&mut json, "/source/mtime", serde_json::json!("2001-01-01T00:00:00Z"));
    set_json(&v, id, &json);
    assert_eq!(restored(&v, id, &base), b"inert");
}

#[test]
fn entry_from_other_vault_refused() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let other = Quarantine::new(base.join("other")).unwrap();
    let id = quarantine_bytes(&v, &base, b"inert");
    fs::copy(e3_path(&v, id), e3_path(&other, id)).unwrap();
    fs::copy(meta_path(&v, id), meta_path(&other, id)).unwrap();
    let err = restore_refused(&other, id, &base);
    assert!(is_decrypt(&err), "{err:#}");
}

#[test]
fn e3_length_must_equal_bound_size_on_restore() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = quarantine_bytes(&v, &base, b"inert content");
    let path = e3_path(&v, id);
    let original = fs::read(&path).unwrap();
    let mut longer = original.clone();
    longer.push(0);
    for bytes in [longer, original.get(..original.len() - 1).unwrap().to_vec()] {
        write_private(&path, &bytes);
        let err = restore_refused(&v, id, &base);
        assert!(is_decrypt(&err), "{err:#}");
        assert!(format!("{err:#}").contains("length"), "{err:#}");
    }
}

#[test]
fn bound_meta_built_from_reparsed_record() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let file = base.join("x");
    fs::write(&file, b"inert").unwrap();
    // JSON escapes these characters; the bound value is the parsed text.
    let id = v.quarantine(&file, "Name \"quoted\" \u{2028} \t \\ end").unwrap();
    let meta = record(&v, id);
    let reparsed: QuarantineMeta = serde_json::from_slice(&serde_json::to_vec_pretty(&meta).unwrap()).unwrap();
    assert_eq!(
        crypto_v2::bound_meta(&id, &meta).unwrap(),
        crypto_v2::bound_meta(&id, &reparsed).unwrap()
    );
    assert_eq!(restored(&v, id, &base), b"inert");
}

// ---- Record formats ----

#[test]
fn format_2_without_nonce_refused() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = write_v1_entry(&v, b"inert", 2);
    let mut json = json_of(&v, id);
    json.as_object_mut().unwrap().remove("nonce");
    set_json(&v, id, &json);
    let err = restore_refused(&v, id, &base);
    assert_eq!(
        err.downcast_ref::<RestoreDenied>(),
        Some(&RestoreDenied::UnsupportedFormat {
            path: meta_path(&v, id),
            version: 2
        })
    );
}

#[test]
fn format_3_with_top_level_nonce_refused() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = quarantine_bytes(&v, &base, b"inert");
    let original = json_of(&v, id);
    let edits: [(&str, Edit); 5] = [
        ("top-level nonce", |j| {
            put(j, "nonce", serde_json::json!([0u8; 12].to_vec()));
        }),
        ("no crypto", |j| {
            j.as_object_mut().unwrap().remove("crypto");
        }),
        ("suite 2", |j| put_at(j, "/crypto/suite", serde_json::json!(2))),
        ("segment size", |j| {
            put_at(j, "/crypto/segment_size", serde_json::json!(65_536));
        }),
        ("migrated_from format 3", |j| {
            put(
                j,
                "migrated_from",
                serde_json::json!({"format_version": 3, "nonce": "00".repeat(12)}),
            );
        }),
    ];
    for (what, edit) in edits {
        let mut json = original.clone();
        edit(&mut json);
        set_json(&v, id, &json);
        let err = restore_refused(&v, id, &base);
        assert_eq!(
            err.downcast_ref::<RestoreDenied>(),
            Some(&RestoreDenied::UnsupportedFormat {
                path: meta_path(&v, id),
                version: 3
            }),
            "{what}: {err:#}"
        );
    }
    set_json(&v, id, &original);
    assert_eq!(restored(&v, id, &base), b"inert");
}

#[test]
fn format_3_refused_by_format_2_reader() {
    /// The record type of the vault before C2: `nonce` is mandatory.
    #[derive(serde::Deserialize)]
    #[allow(dead_code)]
    struct Format2Meta {
        original_path: PathBuf,
        threat_name: String,
        sha256: String,
        file_size: u64,
        nonce: [u8; 12],
        format_version: u32,
    }
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = quarantine_bytes(&v, &base, b"inert");
    let err = serde_json::from_slice::<Format2Meta>(&fs::read(meta_path(&v, id)).unwrap())
        .err()
        .unwrap();
    assert!(err.to_string().contains("nonce"), "{err}");
}

// ---- Legacy path ----

#[test]
fn v1_entry_still_restores() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let two = write_v1_entry(&v, b"inert legacy format 2", 2);
    let one = write_v1_entry(&v, b"inert legacy format 1", 1);
    assert_eq!(record(&v, one).format_version, 1);
    assert_eq!(restored(&v, two, &base), b"inert legacy format 2");
    assert_eq!(restored(&v, one, &base), b"inert legacy format 1");
    let stats = v.stats().unwrap();
    assert_eq!((stats.count, stats.legacy_entries, stats.damaged_entries), (2, 2, 0));
}

#[test]
fn legacy_restore_checks_sha256() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = write_v1_entry(&v, b"inert legacy", 2);
    let mut json = json_of(&v, id);
    put(&mut json, "sha256", serde_json::json!(sha256_hex(b"something else")));
    set_json(&v, id, &json);
    let err = restore_refused(&v, id, &base);
    assert!(is_decrypt(&err), "{err:#}");
    assert!(format!("{err:#}").contains("SHA-256"), "{err:#}");
}

// ---- Migration ----

#[test]
fn migrate_reseals_v1_to_v2() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let two = write_v1_entry(&v, &content(MIB + 7, 3), 2);
    let one = write_v1_entry(&v, b"inert format 1", 1);
    let current = quarantine_bytes(&v, &base, b"already format 3");
    let before_two = record(&v, two);

    let report = v.migrate().unwrap();
    assert_eq!(report.migrated(), 2, "{report:?}");
    assert!(report.entries.contains(&(current, EntryOutcome::Current)));
    for id in [two, one] {
        assert_r7(&v, id);
    }
    let after_two = record(&v, two);
    assert_eq!(after_two.source, before_two.source);
    assert_eq!(after_two.sha256, before_two.sha256);
    assert_eq!(after_two.quarantine_time, before_two.quarantine_time);
    assert_eq!(after_two.original_path, before_two.original_path);
    assert_eq!(restored(&v, two, &base), content(MIB + 7, 3));
    assert_eq!(restored(&v, one, &base), b"inert format 1");
    let stats = v.stats().unwrap();
    assert_eq!((stats.legacy_entries, stats.damaged_entries), (0, 0));

    // A second run has nothing to do.
    let again = v.migrate().unwrap();
    assert_eq!(again.migrated(), 0);
    assert!(
        again.entries.iter().all(|(_, o)| *o == EntryOutcome::Current),
        "{again:?}"
    );
}

#[test]
fn migrate_step_order_is_fixed() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    write_v1_entry(&v, b"inert", 2);
    let seen = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::clone(&seen);
    let guard = set_hook(move |point| {
        if matches!(point, Hook::Migrate(_) | Hook::BeforeAreaSync { .. }) {
            log.borrow_mut().push(point);
        }
        Ok(())
    });
    v.migrate().unwrap();
    drop(guard);
    let vault_sync = Hook::BeforeAreaSync { meta: false };
    let meta_sync = Hook::BeforeAreaSync { meta: true };
    let m = Hook::Migrate;
    assert_eq!(
        *seen.borrow(),
        vec![
            m(MigrateStep::Classified),
            m(MigrateStep::LegacyVerified),
            m(MigrateStep::CiphertextWritten),
            vault_sync,
            m(MigrateStep::VaultSynced),
            m(MigrateStep::CiphertextVerified),
            meta_sync,
            m(MigrateStep::RecordSwitched),
            // M6 (I3a): redundant after a fresh M5, required on resume.
            meta_sync,
            m(MigrateStep::PreDeleteChecked),
            vault_sync,
            m(MigrateStep::LegacyRemoved),
            meta_sync,
            m(MigrateStep::Finished),
        ]
    );
}

#[test]
fn migrate_crash_at_every_step_keeps_entry_restorable() {
    for step in ALL_STEPS {
        let (_tmp, base) = base();
        let v = open_vault(&base);
        let data = content(MIB + 3, 9);
        let id = write_v1_entry(&v, &data, 2);
        let guard = crash_after(step);
        let err = v.migrate().unwrap_err();
        drop(guard);
        assert!(format!("{err:#}").contains("stopped after step"), "{step:?}: {err:#}");
        assert_eq!(restored(&v, id, &base), data, "{step:?}: restorable after the crash");
        let report = v.migrate().unwrap();
        assert!(
            matches!(
                report.entries.as_slice(),
                [(_, EntryOutcome::Migrated | EntryOutcome::Current)]
            ),
            "{step:?}: {report:?}"
        );
        assert_r7(&v, id);
        assert_eq!(
            restored(&v, id, &base),
            data,
            "{step:?}: restorable after the second run"
        );
    }
}

#[test]
fn migrate_crash_after_meta_switch_without_e3_keeps_v1_restorable() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = write_v1_entry(&v, b"inert", 2);
    let e3 = e3_path(&v, id);
    // After M5 the new ciphertext is lost (a file system that drops a
    // synced file), and the run stops.
    let guard = set_hook(move |point| {
        if point == Hook::Migrate(MigrateStep::RecordSwitched) {
            fs::remove_file(&e3)?;
            return Err(io::Error::other("simulated crash"));
        }
        Ok(())
    });
    v.migrate().unwrap_err();
    drop(guard);
    let meta = record(&v, id);
    assert_eq!(meta.format_version, 3);
    assert!(
        meta.migrated_from.is_some(),
        "the record still holds the legacy nonce (I2)"
    );
    assert!(enc_path(&v, id).exists());
    // State R4: restores through the legacy file and `migrated_from`.
    assert_eq!(v.stats().unwrap().legacy_entries, 1);
    assert_eq!(restored(&v, id, &base), b"inert");
    // Migrate reseals from the legacy file.
    let report = v.migrate().unwrap();
    assert_eq!(report.entries, vec![(id, EntryOutcome::Migrated)]);
    assert_r7(&v, id);
    assert_eq!(restored(&v, id, &base), b"inert");
}

#[test]
fn migrate_refuses_ciphertext_corrupted_before_verification() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = write_v1_entry(&v, b"inert", 2);
    let e3 = e3_path(&v, id);
    let guard = set_hook(move |point| {
        if point == Hook::Migrate(MigrateStep::CiphertextWritten) {
            let mut bytes = fs::read(&e3)?;
            if let Some(last) = bytes.last_mut() {
                *last ^= 0x01;
            }
            fs::write(&e3, bytes)?;
        }
        Ok(())
    });
    let report = v.migrate().unwrap();
    drop(guard);
    assert_eq!(report.entries, vec![(id, EntryOutcome::Kept(KeptReason::Corrupt))]);
    assert!(!e3_path(&v, id).exists(), "this run's .e3 removed (I4)");
    assert_eq!(record(&v, id).format_version, 2, "v1 record untouched");
    assert_eq!(restored(&v, id, &base), b"inert");
}

#[test]
fn migrate_stops_when_dir_sync_fails() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = write_v1_entry(&v, b"inert", 2);
    let before = fs::read(meta_path(&v, id)).unwrap();
    let guard = set_hook(|point| {
        if point == Hook::BeforeDurableSync {
            Err(io::Error::other("directory sync refused"))
        } else {
            Ok(())
        }
    });
    let report = v.migrate().unwrap();
    drop(guard);
    assert_eq!(report.entries, vec![(id, EntryOutcome::Kept(KeptReason::Durability))]);
    assert!(!e3_path(&v, id).exists());
    assert!(enc_path(&v, id).exists());
    assert_eq!(fs::read(meta_path(&v, id)).unwrap(), before);
    assert_eq!(v.stats().unwrap().legacy_entries, 1);
    assert_eq!(restored(&v, id, &base), b"inert");
}

#[test]
fn migrate_meta_tmp_stray_does_not_block() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = write_v1_entry(&v, b"inert", 2);
    let stray = v.vault_dir().join("meta").join(format!("{id}.json.migrate"));
    write_private(&stray, b"{\"partial\":");
    assert_eq!(v.list().unwrap().len(), 1, "the temporary name is not listed");
    let report = v.migrate().unwrap();
    assert_eq!(report.entries, vec![(id, EntryOutcome::Migrated)]);
    assert!(!stray.exists());
    assert_r7(&v, id);
}

#[test]
fn migrated_from_dropped_only_after_enc_gone() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = write_v1_entry(&v, b"inert", 2);
    let (meta, enc) = (meta_path(&v, id), enc_path(&v, id));
    let states = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::clone(&states);
    let guard = set_hook(move |point| {
        if let Hook::Migrate(step) = point {
            let json: serde_json::Value = serde_json::from_slice(&fs::read(&meta)?).map_err(io::Error::other)?;
            log.borrow_mut()
                .push((step, json.get("migrated_from").is_some(), enc.exists()));
        }
        Ok(())
    });
    v.migrate().unwrap();
    drop(guard);
    let switched = ALL_STEPS.iter().position(|s| *s == MigrateStep::RecordSwitched);
    for (step, has_from, enc_exists) in states.borrow().iter() {
        // Whenever a format-3 record exists while the legacy file does,
        // the record carries the legacy nonce.
        if *enc_exists && ALL_STEPS.iter().position(|s| s == step) >= switched {
            assert!(*has_from, "{step:?}");
        }
    }
    assert!(states.borrow().contains(&(MigrateStep::LegacyRemoved, true, false)));
    assert!(states.borrow().contains(&(MigrateStep::Finished, false, false)));
}

#[test]
fn restore_incomplete_migration_prefers_verified_e3_then_legacy() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = write_v1_entry(&v, b"inert", 2);
    let guard = crash_after(MigrateStep::RecordSwitched);
    v.migrate().unwrap_err();
    drop(guard);
    // State R3. With the legacy file corrupted, the restore uses the .e3.
    let enc = enc_path(&v, id);
    let legacy = fs::read(&enc).unwrap();
    let mut broken = legacy.clone();
    if let Some(first) = broken.first_mut() {
        *first ^= 0xff;
    }
    write_private(&enc, &broken);
    assert_eq!(restored(&v, id, &base), b"inert");
    // With the .e3 corrupted and the legacy file intact, it falls back.
    write_private(&enc, &legacy);
    let e3 = e3_path(&v, id);
    let mut bytes = fs::read(&e3).unwrap();
    if let Some(last) = bytes.last_mut() {
        *last ^= 0x01;
    }
    write_private(&e3, &bytes);
    assert_eq!(restored(&v, id, &base), b"inert");
}

#[test]
fn stray_enc_not_removed_when_e3_invalid() {
    let (_tmp, base) = base();
    let v = open_vault(&base);

    // R3 with an invalid .e3: the migration reseals from the legacy file.
    let r3 = write_v1_entry(&v, b"inert r3", 2);
    let guard = crash_after(MigrateStep::RecordSwitched);
    v.migrate().unwrap_err();
    drop(guard);
    let first_salt = record(&v, r3).crypto.unwrap().entry_salt;
    write_private(&e3_path(&v, r3), b"garbage");
    let report = v.migrate().unwrap();
    assert_eq!(report.entries, vec![(r3, EntryOutcome::Migrated)]);
    assert_r7(&v, r3);
    assert_ne!(
        record(&v, r3).crypto.unwrap().entry_salt,
        first_salt,
        "a fresh salt for the second seal"
    );
    assert_eq!(restored(&v, r3, &base), b"inert r3");

    // R6 with an invalid .e3: the stray legacy file is kept.
    let r6 = quarantine_bytes(&v, &base, b"inert r6");
    let stray = enc_path(&v, r6);
    write_private(&stray, b"legacy bytes");
    write_private(&e3_path(&v, r6), b"garbage");
    let report = v.migrate().unwrap();
    assert!(
        report.entries.contains(&(r6, EntryOutcome::Kept(KeptReason::Damaged))),
        "{report:?}"
    );
    assert!(stray.exists());
    assert_eq!(v.stats().unwrap().damaged_entries, 1);

    // R6 with a valid .e3: the stray legacy file is removed.
    let r6_valid = quarantine_bytes(&v, &base, b"inert r6 valid");
    write_private(&enc_path(&v, r6_valid), b"legacy bytes");
    let report = v.migrate().unwrap();
    assert!(
        report.entries.contains(&(r6_valid, EntryOutcome::StrayLegacyRemoved)),
        "{report:?}"
    );
    assert!(!enc_path(&v, r6_valid).exists());
    assert_eq!(restored(&v, r6_valid, &base), b"inert r6 valid");
}

#[test]
fn fresh_entry_salt_per_seal() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = write_v1_entry(&v, b"inert", 2);
    let mut salts = Vec::new();
    for _ in 0..3 {
        // Each run seals again: the previous run stopped before M5.
        let guard = crash_after(MigrateStep::CiphertextVerified);
        v.migrate().unwrap_err();
        drop(guard);
        let e3 = fs::read(e3_path(&v, id)).unwrap();
        salts.push(e3);
    }
    salts.dedup();
    assert_eq!(salts.len(), 3, "every seal of the same entry differs");
}

#[test]
fn damaged_entries_are_reported_not_removed() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let v1 = write_v1_entry(&v, b"inert", 2);
    fs::remove_file(enc_path(&v, v1)).unwrap();
    let v3 = quarantine_bytes(&v, &base, b"inert");
    fs::remove_file(e3_path(&v, v3)).unwrap();
    let stats = v.stats().unwrap();
    assert_eq!((stats.legacy_entries, stats.damaged_entries), (0, 2));
    let report = v.migrate().unwrap();
    assert_eq!(report.kept(), 2, "{report:?}");
    assert!(meta_path(&v, v1).exists() && meta_path(&v, v3).exists());
}

#[test]
fn delete_removes_e3_enc_and_tmp() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = write_v1_entry(&v, b"inert", 2);
    let guard = crash_after(MigrateStep::RecordSwitched);
    v.migrate().unwrap_err();
    drop(guard);
    let tmp_record = v.vault_dir().join("meta").join(format!("{id}.json.migrate"));
    write_private(&tmp_record, b"{}");
    assert!(e3_path(&v, id).exists() && enc_path(&v, id).exists());
    v.delete(id).unwrap();
    for path in [e3_path(&v, id), enc_path(&v, id), meta_path(&v, id), tmp_record] {
        assert!(!path.exists(), "{}", path.display());
    }
    assert_eq!(v.list().unwrap().len(), 0);
}

#[test]
fn delete_waits_for_migration_lock() {
    let (_tmp, base) = base();
    let vault_dir = base.join("vault");
    let v = Quarantine::new(vault_dir.clone()).unwrap();
    let id = write_v1_entry(&v, b"inert", 2);
    let (reached_tx, reached_rx) = std::sync::mpsc::channel();
    let migrating = std::thread::spawn(move || {
        let v = Quarantine::new(vault_dir).unwrap();
        let _guard = set_hook(move |point| {
            if point == Hook::Migrate(MigrateStep::CiphertextWritten) {
                let _ = reached_tx.send(());
                std::thread::sleep(Duration::from_millis(400));
            }
            Ok(())
        });
        v.migrate().unwrap()
    });
    reached_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let start = Instant::now();
    v.delete(id).unwrap();
    let waited = start.elapsed();
    let report = migrating.join().unwrap();
    // The migration finished its entry undisturbed, and only then did the
    // delete run (it waited out the paused step).
    assert_eq!(report.entries, vec![(id, EntryOutcome::Migrated)]);
    assert!(
        waited >= Duration::from_millis(300),
        "the delete waited for the lock: {waited:?}"
    );
    for path in [e3_path(&v, id), enc_path(&v, id), meta_path(&v, id)] {
        assert!(!path.exists(), "the entry did not come back: {}", path.display());
    }
}

/// Clears the lock-unavailable seam when dropped.
struct NoLock;

impl NoLock {
    fn set() -> Self {
        LOCK_UNAVAILABLE.with(|l| l.set(true));
        Self
    }
}

impl Drop for NoLock {
    fn drop(&mut self) {
        LOCK_UNAVAILABLE.with(|l| l.set(false));
    }
}

#[test]
fn background_migration_skips_without_lock() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = write_v1_entry(&v, b"inert", 2);
    let _no_lock = NoLock::set();
    let report = v.migrate_with(MigrateOptions::background()).unwrap();
    assert!(report.lock_unavailable);
    assert_eq!(report.entries, Vec::new());
    assert_eq!(record(&v, id).format_version, 2);
    assert!(!e3_path(&v, id).exists());
    // A foreground run proceeds without the lock.
    let report = v.migrate().unwrap();
    assert!(!report.lock_unavailable);
    assert_eq!(report.entries, vec![(id, EntryOutcome::Migrated)]);
    // Restore and delete proceed without it too.
    assert_eq!(restored(&v, id, &base), b"inert");
    v.delete(id).unwrap();
}

/// Resets the effective uid override when dropped.
struct EuidOverride;

impl EuidOverride {
    fn set(euid: u32) -> Self {
        RULE_EUID_OVERRIDE.with(|e| e.set(Some(euid)));
        Self
    }
}

impl Drop for EuidOverride {
    fn drop(&mut self) {
        RULE_EUID_OVERRIDE.with(|e| e.set(None));
    }
}

#[test]
fn root_does_not_migrate_user_vault() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = write_v1_entry(&v, b"inert", 2);
    let owner = fs::metadata(v.vault_dir()).unwrap().uid();
    // Root against a user's vault; when the test runs as root (the vault is
    // root's), any other uid stands in for the non-owner.
    let _euid = EuidOverride::set(if owner == 0 { 4242 } else { 0 });
    let err = v.migrate().unwrap_err();
    assert!(format!("{err:#}").contains("only the vault's owner"), "{err:#}");
    assert!(
        matches!(err.downcast_ref::<MigrateDenied>(), Some(MigrateDenied::NotOwner { owner: o, .. }) if *o == owner),
        "{err:#}"
    );
    assert_eq!(record(&v, id).format_version, 2);
    assert!(!e3_path(&v, id).exists());
}

#[test]
fn orphaned_files_counts_e3() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let kept = quarantine_bytes(&v, &base, b"kept");
    let orphan = Uuid::new_v4();
    write_private(&v.vault_dir().join(format!("{orphan}.e3")), b"ciphertext");
    write_private(&v.vault_dir().join(format!("{orphan}.enc")), b"ciphertext");
    let lone = Uuid::new_v4();
    write_private(&v.vault_dir().join(format!("{lone}.e3")), b"ciphertext");
    // Not orphans: an upper-case UUID, another suffix.
    write_private(
        &v.vault_dir()
            .join(format!("{}.e3", Uuid::new_v4().to_string().to_uppercase())),
        b"x",
    );
    write_private(&v.vault_dir().join(format!("{}.e4", Uuid::new_v4())), b"x");
    assert_eq!(v.stats().unwrap().orphaned_files, 3, "files, not ids");
    let mut expected = vec![orphan, lone];
    expected.sort_unstable();
    assert_eq!(v.orphaned_files().unwrap(), expected);
    assert_eq!(v.delete_orphaned_files().unwrap(), 3);
    assert_eq!(v.stats().unwrap().orphaned_files, 0);
    assert!(e3_path(&v, kept).exists());
    assert_eq!(v.list().unwrap().len(), 1);
}

#[test]
fn source_attributes_survive_migration_of_format_1() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = write_v1_entry(&v, b"inert", 1);
    v.migrate().unwrap();
    let meta = record(&v, id);
    assert_eq!(meta.source, None::<SourceAttributes>);
    assert_eq!(restored(&v, id, &base), b"inert");
}

// ---- Audit C2 fixes (Amendment C2-MF1) ----

/// Records the migration steps and the area syncs while it lives.
fn record_steps() -> (prx_sd_safefs::hook::HookGuard, Rc<RefCell<Vec<Hook>>>) {
    let seen = Rc::new(RefCell::new(Vec::new()));
    let log = Rc::clone(&seen);
    let guard = set_hook(move |point| {
        if matches!(point, Hook::Migrate(_) | Hook::BeforeAreaSync { .. }) {
            log.borrow_mut().push(point);
        }
        Ok(())
    });
    (guard, seen)
}

fn position(seen: &[Hook], point: Hook) -> Option<usize> {
    seen.iter().position(|p| *p == point)
}

/// A hook that fails every durable sync of `meta/`.
fn fail_meta_sync() -> prx_sd_safefs::hook::HookGuard {
    set_hook(|point| {
        if point == (Hook::BeforeAreaSync { meta: true }) {
            Err(io::Error::other("metadata directory sync refused"))
        } else {
            Ok(())
        }
    })
}

#[test]
fn r3_resume_syncs_meta_before_removing_legacy() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = write_v1_entry(&v, b"inert", 2);
    let guard = crash_after(MigrateStep::RecordSwitched);
    v.migrate().unwrap_err();
    drop(guard);
    // State R3 with a valid `.e3`: the resumed run continues at M6.
    let (guard, seen) = record_steps();
    let report = v.migrate().unwrap();
    drop(guard);
    assert_eq!(report.entries, vec![(id, EntryOutcome::Migrated)]);
    let seen = seen.borrow();
    let meta_sync = position(&seen, Hook::BeforeAreaSync { meta: true });
    let pre_delete = position(&seen, Hook::Migrate(MigrateStep::PreDeleteChecked));
    let removed = position(&seen, Hook::Migrate(MigrateStep::LegacyRemoved));
    assert!(
        meta_sync.is_some() && pre_delete.is_some() && removed.is_some(),
        "{seen:?}"
    );
    assert!(meta_sync < pre_delete && pre_delete < removed, "{seen:?}");
    assert_eq!(
        position(&seen, Hook::Migrate(MigrateStep::LegacyVerified)),
        None,
        "nothing resealed: {seen:?}"
    );
    assert_r7(&v, id);
}

#[test]
fn meta_sync_failure_never_removes_enc() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = write_v1_entry(&v, b"inert", 2);
    let guard = fail_meta_sync();
    // Run 1: the record is switched (M5) but its sync fails: state R3.
    let first = v.migrate().unwrap();
    // Run 2: the record read back is format 3 with a valid `.e3`, but it
    // is not durable; the legacy file stays.
    let second = v.migrate().unwrap();
    drop(guard);
    for report in [&first, &second] {
        assert_eq!(report.entries, vec![(id, EntryOutcome::Kept(KeptReason::Durability))]);
    }
    assert!(enc_path(&v, id).exists(), "the legacy file survives both runs");
    assert!(record(&v, id).migrated_from.is_some());
    assert_eq!(restored(&v, id, &base), b"inert");
}

#[test]
fn meta_sync_failure_keeps_entry_until_a_sync_succeeds() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = write_v1_entry(&v, b"inert", 2);
    let guard = fail_meta_sync();
    v.migrate().unwrap();
    drop(guard);
    assert!(enc_path(&v, id).exists());
    let report = v.migrate().unwrap();
    assert_eq!(report.entries, vec![(id, EntryOutcome::Migrated)]);
    assert_r7(&v, id);
    assert_eq!(restored(&v, id, &base), b"inert");
}

#[test]
fn r6_syncs_meta_before_removing_legacy() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = quarantine_bytes(&v, &base, b"inert r6");
    write_private(&enc_path(&v, id), b"legacy bytes");
    // A failing meta sync keeps the stray legacy file.
    let guard = fail_meta_sync();
    let report = v.migrate().unwrap();
    drop(guard);
    assert_eq!(report.entries, vec![(id, EntryOutcome::Kept(KeptReason::Durability))]);
    assert!(enc_path(&v, id).exists());
    // With the sync, it comes before the removal (whose vault sync follows).
    let (guard, seen) = record_steps();
    let report = v.migrate().unwrap();
    drop(guard);
    assert_eq!(report.entries, vec![(id, EntryOutcome::StrayLegacyRemoved)]);
    let seen = seen.borrow();
    let meta_sync = position(&seen, Hook::BeforeAreaSync { meta: true });
    let vault_sync = position(&seen, Hook::BeforeAreaSync { meta: false });
    assert!(meta_sync.is_some() && meta_sync < vault_sync, "{seen:?}");
    assert!(!enc_path(&v, id).exists());
    assert_eq!(restored(&v, id, &base), b"inert r6");
}

fn info(uid: u32, mode: u32, mount_trusted: bool) -> prx_sd_safefs::fsat::DirInfo {
    prx_sd_safefs::fsat::DirInfo {
        id: prx_sd_safefs::fsat::FileId { dev: 1, ino: 2 },
        uid,
        gid: 0,
        mode: 0o040_000 | mode,
        mount_trusted,
        trusted: true,
    }
}

#[test]
fn root_does_not_migrate_untrusted_root_vault() {
    let facts = |vault, meta, key_uid| VaultOwnerFacts { vault, meta, key_uid };
    // Root: only a vault it trusts as a whole.
    assert!(migrate_permitted(
        0,
        &facts(info(0, 0o700, true), info(0, 0o700, true), 0)
    ));
    for untrusted in [
        facts(info(0, 0o700, true), info(0, 0o777, true), 0), // meta writable by others
        facts(info(0, 0o700, true), info(1000, 0o700, true), 0), // meta another user's
        facts(info(0, 0o700, true), info(0, 0o700, true), 1000), // key another user's
        facts(info(0, 0o700, false), info(0, 0o700, true), 0), // untrusted mount
        facts(info(0, 0o770, true), info(0, 0o700, true), 0), // group-writable vault
        facts(info(1000, 0o700, true), info(1000, 0o700, true), 1000), // a user's vault
    ] {
        assert!(!migrate_permitted(0, &untrusted), "{untrusted:?}");
    }
    // Another process: only as the vault's single owner.
    let owned = facts(info(1000, 0o700, true), info(1000, 0o700, true), 1000);
    assert!(migrate_permitted(1000, &owned));
    assert!(!migrate_permitted(1001, &owned));
    assert!(!migrate_permitted(
        1000,
        &facts(info(1000, 0o700, true), info(1000, 0o777, true), 1000)
    ));
    assert!(!migrate_permitted(
        1000,
        &facts(info(1000, 0o700, true), info(0, 0o700, true), 1000)
    ));

    // Through the vault: its owner, as root or not, does not migrate it
    // while `meta/` is writable by others.
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = write_v1_entry(&v, b"inert", 2);
    let vault_uid = fs::metadata(v.vault_dir()).unwrap().uid();
    let meta_dir = v.vault_dir().join("meta");
    fs::set_permissions(&meta_dir, fs::Permissions::from_mode(0o777)).unwrap();
    let reopened = open_vault(&base);
    let _euid = EuidOverride::set(vault_uid);
    let err = reopened.migrate().unwrap_err();
    fs::set_permissions(&meta_dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(format!("{err:#}").contains("only the vault's owner"), "{err:#}");
    assert_eq!(record(&v, id).format_version, 2);
    assert!(!e3_path(&v, id).exists());
}

#[test]
fn format_2_with_crypto_or_migrated_from_refused() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    for format in [1, 2] {
        let id = write_v1_entry(&v, b"inert", format);
        let original = json_of(&v, id);
        let edits: [(&str, Edit); 2] = [
            ("crypto", |j| {
                put(
                    j,
                    "crypto",
                    serde_json::json!({"suite": 1, "segment_size": 1_048_576, "entry_salt": "00".repeat(32)}),
                );
            }),
            ("migrated_from", |j| {
                put(
                    j,
                    "migrated_from",
                    serde_json::json!({"format_version": 2, "nonce": "00".repeat(12)}),
                );
            }),
        ];
        for (what, edit) in edits {
            let mut json = original.clone();
            edit(&mut json);
            set_json(&v, id, &json);
            let err = restore_refused(&v, id, &base);
            assert_eq!(
                err.downcast_ref::<RestoreDenied>(),
                Some(&RestoreDenied::UnsupportedFormat {
                    path: meta_path(&v, id),
                    version: format
                }),
                "format {format} with {what}: {err:#}"
            );
            let report = v.migrate().unwrap();
            assert!(
                report
                    .entries
                    .contains(&(id, EntryOutcome::Kept(KeptReason::Unsupported))),
                "{report:?}"
            );
            assert!(enc_path(&v, id).exists());
        }
        set_json(&v, id, &original);
        assert_eq!(restored(&v, id, &base), b"inert");
    }
}

#[test]
fn add_holds_vault_lock() {
    let (_tmp, base) = base();
    let vault_dir = base.join("vault");
    let v = Quarantine::new(vault_dir.clone()).unwrap();
    let source = base.join("source.bin");
    fs::write(&source, b"inert content").unwrap();
    let held = v.lock().unwrap();
    let adding = {
        let source = source.clone();
        std::thread::spawn(move || Quarantine::new(vault_dir).unwrap().quarantine(&source, "Test.Lock"))
    };
    std::thread::sleep(Duration::from_millis(300));
    // While another holder has the lock, the add has written nothing.
    let names: Vec<String> = fs::read_dir(v.vault_dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| Path::new(n).extension().is_some_and(|e| e.eq_ignore_ascii_case("e3")))
        .collect();
    assert_eq!(names, Vec::<String>::new());
    assert!(source.exists());
    assert_eq!(v.list().unwrap().len(), 0);
    drop(held);
    let id = adding.join().unwrap().unwrap();
    assert!(e3_path(&v, id).exists() && meta_path(&v, id).exists());
    assert!(!source.exists());
}

#[test]
fn root_lock_on_foreign_vault_is_bounded() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = quarantine_bytes(&v, &base, b"inert");
    let owner = fs::metadata(v.vault_dir()).unwrap().uid();
    if owner == 0 {
        // As root the test vault is root's: there is no foreign vault here.
        return;
    }
    // The vault's owner holds the lock (another descriptor, another thread).
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let vault_dir = v.vault_dir().to_path_buf();
    let holder = std::thread::spawn(move || {
        let owner_view = Quarantine::new(vault_dir).unwrap();
        let lock = owner_view.lock().unwrap();
        locked_tx.send(()).unwrap();
        let _ = release_rx.recv_timeout(Duration::from_secs(30));
        drop(lock);
    });
    locked_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    // Root acting on it gives up after the bounded retry instead of waiting.
    let root = EuidOverride::set(0);
    let start = Instant::now();
    let err = v.delete(id).unwrap_err();
    let waited = start.elapsed();
    drop(root);
    release_tx.send(()).unwrap();
    holder.join().unwrap();
    let bound = ROOT_LOCK_RETRY_DELAY * ROOT_LOCK_RETRIES;
    assert!(waited >= bound, "retried for {waited:?}");
    assert!(waited < bound + Duration::from_secs(5), "bounded: {waited:?}");
    assert!(
        err.chain()
            .filter_map(|c| c.downcast_ref::<io::Error>())
            .any(|e| e.kind() == io::ErrorKind::WouldBlock),
        "{err:#}"
    );
    assert!(
        meta_path(&v, id).exists() && e3_path(&v, id).exists(),
        "nothing deleted"
    );
    // Once the lock is free, root's delete proceeds.
    let _euid = EuidOverride::set(0);
    v.delete(id).unwrap();
    assert!(!meta_path(&v, id).exists());
}

#[test]
fn stats_counts_uninspectable_entry_as_damaged() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    write_v1_entry(&v, b"inert", 2);
    let odd = write_v1_entry(&v, b"inert odd", 2);
    // Inspecting `odd` fails with an error other than "not found".
    INSPECT_FAILS_FOR.with(|c| c.set(Some(odd)));
    let stats = v.stats();
    INSPECT_FAILS_FOR.with(|c| c.set(None));
    let stats = stats.unwrap();
    assert_eq!(stats.count, 2);
    assert_eq!((stats.legacy_entries, stats.damaged_entries), (1, 1), "{stats:?}");
}

#[test]
fn migrate_reports_progress_per_entry() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let legacy = write_v1_entry(&v, b"inert legacy", 2);
    let current = quarantine_bytes(&v, &base, b"inert current");
    let mut seen = Vec::new();
    let report = v
        .migrate_observed(MigrateOptions::new(), &AtomicBool::new(false), &mut |p| {
            seen.push((p.done, p.total, p.id, p.outcome));
        })
        .unwrap();
    assert!(!report.cancelled);
    let expected: Vec<_> = report
        .entries
        .iter()
        .enumerate()
        .map(|(n, (id, outcome))| (n + 1, 2, *id, *outcome))
        .collect();
    assert_eq!(seen, expected);
    assert!(
        seen.iter()
            .any(|(_, _, id, o)| *id == legacy && *o == EntryOutcome::Migrated)
    );
    assert!(
        seen.iter()
            .any(|(_, _, id, o)| *id == current && *o == EntryOutcome::Current)
    );
}

#[test]
fn cancelled_migration_stops_between_entries() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let ids: Vec<_> = (0..3u8).map(|n| write_v1_entry(&v, &content(64, n), 2)).collect();
    let cancel = AtomicBool::new(false);
    let report = v
        .migrate_observed(MigrateOptions::new(), &cancel, &mut |p| {
            if p.done == 1 {
                cancel.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        })
        .unwrap();
    assert!(report.cancelled);
    assert_eq!(report.migrated(), 1, "{report:?}");
    assert_eq!(ids.iter().filter(|id| record(&v, **id).format_version == 3).count(), 1);
    // Every entry still restores, and a later run finishes the others.
    for (n, id) in ids.iter().enumerate() {
        assert_eq!(restored(&v, *id, &base), content(64, u8::try_from(n).unwrap()));
    }
}

#[test]
fn cancel_before_start_looks_at_nothing() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = write_v1_entry(&v, b"inert", 2);
    let report = v
        .migrate_observed(MigrateOptions::background(), &AtomicBool::new(true), &mut |_| {})
        .unwrap();
    assert!(report.cancelled);
    assert_eq!(report.entries, Vec::new());
    assert_eq!(record(&v, id).format_version, 2);
}

#[test]
fn cancel_during_pause_ends_the_run_early() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    write_v1_entry(&v, b"inert one", 2);
    write_v1_entry(&v, b"inert two", 2);
    let cancel = AtomicBool::new(false);
    let start = Instant::now();
    let report = v
        .migrate_observed(MigrateOptions::background(), &cancel, &mut |_| {
            cancel.store(true, std::sync::atomic::Ordering::SeqCst);
        })
        .unwrap();
    assert!(report.cancelled);
    assert_eq!(report.entries.len(), 1);
    assert!(
        start.elapsed() < Duration::from_millis(900),
        "the 1 s pause ended early: {:?}",
        start.elapsed()
    );
}

#[test]
fn background_pause_follows_only_entries_that_needed_work() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    for n in 0..3u8 {
        quarantine_bytes(&v, &base, &content(32, n));
    }
    let start = Instant::now();
    let report = v.migrate_with(MigrateOptions::background()).unwrap();
    assert_eq!(report.entries.len(), 3);
    assert!(report.entries.iter().all(|(_, o)| *o == EntryOutcome::Current));
    assert!(
        start.elapsed() < Duration::from_millis(900),
        "current entries cost no pause: {:?}",
        start.elapsed()
    );
}

#[test]
fn background_migration_does_not_wait_for_a_held_lock() {
    let (_tmp, base) = base();
    let v = open_vault(&base);
    let id = write_v1_entry(&v, b"inert", 2);
    // Another process (here: another descriptor on another thread) holds
    // the lock for longer than the bounded retry.
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let vault_dir = v.vault_dir().to_path_buf();
    let holder = std::thread::spawn(move || {
        let other = Quarantine::new(vault_dir).unwrap();
        let lock = other.lock().unwrap();
        locked_tx.send(()).unwrap();
        let _ = release_rx.recv_timeout(Duration::from_secs(30));
        drop(lock);
    });
    locked_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let start = Instant::now();
    let report = v.migrate_with(MigrateOptions::background()).unwrap();
    let waited = start.elapsed();
    release_tx.send(()).unwrap();
    holder.join().unwrap();
    assert_eq!(report.entries, vec![(id, EntryOutcome::Kept(KeptReason::Locked))]);
    let bound = ROOT_LOCK_RETRY_DELAY * ROOT_LOCK_RETRIES;
    assert!(waited >= bound && waited < bound + Duration::from_secs(5), "{waited:?}");
    assert_eq!(record(&v, id).format_version, 2, "the entry was not touched");
    assert!(enc_path(&v, id).exists() && !e3_path(&v, id).exists());
    // Once the lock is free, the next background run migrates it.
    let report = v.migrate_with(MigrateOptions::background()).unwrap();
    assert_eq!(report.entries, vec![(id, EntryOutcome::Migrated)]);
    assert_r7(&v, id);
}
