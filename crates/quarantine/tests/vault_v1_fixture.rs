//! Restore and migration of a vault written before batch C2 (P010 C0
//! design 4.5, C2 acceptance).
//!
//! `tests/fixtures/vault-v1/` is a crypto-v1 vault (metadata format 2,
//! AES-256-GCM under the vault key, empty AAD) written by the `sd` binary of
//! `next` before C2: `sd scan --auto-quarantine` quarantined the EICAR test
//! file and an inert text file (detected through an imported hash). Only
//! the recorded `original_path` values were rewritten afterwards to a
//! neutral directory; crypto-v1 records are not bound to their ciphertext,
//! so that edit changes nothing else. The key is stored as `key.bin` (the
//! repository ignores `*.key`) and copied to `.key` by the test.
#![cfg(unix)]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use prx_sd_quarantine::{EntryOutcome, Quarantine, QuarantineId};

/// The EICAR anti-virus test file (inert).
const EICAR: &[u8] = br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

/// The inert text file of the fixture.
const NOTES: &[u8] = b"PRX-SD vault v1 fixture: an inert text file.\nLine two.\n";

const EICAR_ID: &str = "c8a03a22-9971-4cba-883e-f2bed91cfedc";
const NOTES_ID: &str = "ba72f6a4-cf2d-4a24-883f-774944d16c38";

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/vault-v1")
}

fn private(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A copy of the fixture vault in a fresh temporary directory, with the
/// modes the vault writes (`0700` directories, `0600` files).
fn fixture_vault() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let vault = tmp.path().canonicalize().unwrap().join("vault");
    fs::create_dir_all(vault.join("meta")).unwrap();
    private(&vault, 0o700);
    private(&vault.join("meta"), 0o700);
    fs::copy(fixture().join("key.bin"), vault.join(".key")).unwrap();
    private(&vault.join(".key"), 0o600);
    for id in [EICAR_ID, NOTES_ID] {
        for name in [format!("{id}.enc"), format!("meta/{id}.json")] {
            fs::copy(fixture().join(&name), vault.join(&name)).unwrap();
            private(&vault.join(&name), 0o600);
        }
    }
    (tmp, vault)
}

fn id(text: &str) -> QuarantineId {
    text.parse().unwrap()
}

fn restore_bytes(v: &Quarantine, id: QuarantineId, dir: &Path) -> Vec<u8> {
    let out = dir.join(format!("restored-{id}"));
    v.restore(id, &out).unwrap();
    let data = fs::read(&out).unwrap();
    fs::remove_file(&out).unwrap();
    data
}

#[test]
fn v1_fixture_vault_created_before_c2_restores() {
    let (tmp, vault) = fixture_vault();
    let v = Quarantine::new(vault).unwrap();
    let entries = v.list().unwrap();
    assert_eq!(entries.len(), 2);
    for (_, meta) in &entries {
        assert_eq!(meta.format_version, 2);
        assert!(meta.nonce.is_some());
        assert_eq!(meta.crypto, None);
    }
    let stats = v.stats().unwrap();
    assert_eq!((stats.legacy_entries, stats.damaged_entries), (2, 0));
    assert_eq!(restore_bytes(&v, id(EICAR_ID), tmp.path()), EICAR);
    assert_eq!(restore_bytes(&v, id(NOTES_ID), tmp.path()), NOTES);
}

#[test]
fn v1_fixture_vault_migrates_and_still_restores() {
    let (tmp, vault) = fixture_vault();
    let v = Quarantine::new(vault.clone()).unwrap();
    let report = v.migrate().unwrap();
    let mut outcomes: Vec<_> = report.entries.iter().map(|(_, o)| *o).collect();
    outcomes.dedup();
    assert_eq!(outcomes, vec![EntryOutcome::Migrated], "{report:?}");
    for text in [EICAR_ID, NOTES_ID] {
        assert!(!vault.join(format!("{text}.enc")).exists());
        assert!(vault.join(format!("{text}.e3")).exists());
    }
    for (_, meta) in v.list().unwrap() {
        assert_eq!(meta.format_version, 3);
        assert_eq!(meta.nonce, None);
        assert_eq!(meta.migrated_from, None);
    }
    assert_eq!(v.stats().unwrap().legacy_entries, 0);
    assert_eq!(restore_bytes(&v, id(EICAR_ID), tmp.path()), EICAR);
    assert_eq!(restore_bytes(&v, id(NOTES_ID), tmp.path()), NOTES);
}
