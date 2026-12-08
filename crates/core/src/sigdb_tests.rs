//! Tests of the signature database gate (P008 batch 2 design 16.8, f3-1 to
//! f3-6). Inert data only: EICAR, canary files of known content and empty
//! directories in temporary directories.

// Test fixtures build signature databases directly; shipped code goes through prx_sd_core::open_signature_db.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::disallowed_methods,
    clippy::print_stderr
)]

use super::*;

#[test]
fn hash_db_state_serialises_like_the_exclusion_state() {
    assert_eq!(
        serde_json::to_value(HashDbState::Used).unwrap(),
        serde_json::json!("used")
    );
    let untrusted = HashDbState::NotUsed {
        reason: HashDbOffReason::DataDirUntrusted,
    };
    assert_eq!(
        serde_json::to_value(untrusted).unwrap(),
        serde_json::json!({"not_used": "data_dir_untrusted"})
    );
    let db = HashDbState::NotUsed {
        reason: HashDbOffReason::DatabaseUntrusted,
    };
    assert_eq!(
        serde_json::to_value(db).unwrap(),
        serde_json::json!({"not_used": "database_untrusted"})
    );
    for state in [HashDbState::Used, untrusted, db] {
        let back: HashDbState = serde_json::from_value(serde_json::to_value(state).unwrap()).unwrap();
        assert_eq!(back, state);
    }
    assert!(serde_json::from_value::<HashDbState>(serde_json::json!("other")).is_err());
    assert_eq!(HashDbState::default(), HashDbState::Used);
}

#[test]
fn problem_texts_are_those_of_the_design() {
    // Design 16.7.
    let cases = [
        (SignatureDbProblem::Symlink, "is a symbolic link"),
        (SignatureDbProblem::NotADirectory, "is not a directory"),
        (SignatureDbProblem::NotARegularFile, "is not a regular file"),
        (SignatureDbProblem::ForeignOwner { owner: 501 }, "belongs to uid 501"),
        (SignatureDbProblem::WritableByOthers, "is writable by group or others"),
        (
            SignatureDbProblem::UntrustedMount,
            "is on a file system whose ownership is not trusted",
        ),
        (SignatureDbProblem::HardLinked, "has other hard links"),
        (SignatureDbProblem::ReparsePoint, "is a reparse point"),
    ];
    for (problem, text) in cases {
        assert_eq!(problem.to_string(), text);
    }
    assert_eq!(
        describe_detail(("lock.mdb", SignatureDbProblem::HardLinked)),
        "signatures/lock.mdb has other hard links"
    );
    assert_eq!(
        describe_detail(("", SignatureDbProblem::WritableByOthers)),
        "signatures/ is writable by group or others"
    );
}

#[cfg(unix)]
#[test]
fn database_files_need_a_regular_file_of_root_or_the_user_and_one_link_for_root() {
    use prx_sd_safefs::fsat::EntryKind;
    let file = |kind, uid, mode, nlink, euid| db_file_problem(kind, uid, mode, nlink, euid);
    assert_eq!(file(EntryKind::RegularFile, 501, 0o100_600, 1, 501), None);
    assert_eq!(file(EntryKind::RegularFile, 0, 0o100_644, 1, 501), None);
    assert_eq!(file(EntryKind::RegularFile, 0, 0o100_600, 1, 0), None);
    assert_eq!(
        file(EntryKind::Symlink, 501, 0o120_777, 1, 501),
        Some(SignatureDbProblem::Symlink)
    );
    assert_eq!(
        file(EntryKind::Other, 501, 0o010_600, 1, 501),
        Some(SignatureDbProblem::NotARegularFile)
    );
    assert_eq!(
        file(EntryKind::Directory, 501, 0o040_700, 2, 501),
        Some(SignatureDbProblem::NotARegularFile)
    );
    assert_eq!(
        file(EntryKind::RegularFile, 502, 0o100_600, 1, 501),
        Some(SignatureDbProblem::ForeignOwner { owner: 502 })
    );
    assert_eq!(
        file(EntryKind::RegularFile, 501, 0o100_620, 1, 501),
        Some(SignatureDbProblem::WritableByOthers)
    );
    assert_eq!(
        file(EntryKind::RegularFile, 501, 0o100_602, 1, 501),
        Some(SignatureDbProblem::WritableByOthers)
    );
    // m-f3b: the link count is checked for root only (A28's rule).
    assert_eq!(
        file(EntryKind::RegularFile, 0, 0o100_600, 2, 0),
        Some(SignatureDbProblem::HardLinked)
    );
    assert_eq!(file(EntryKind::RegularFile, 1000, 0o100_600, 2, 1000), None);
}

#[cfg(unix)]
mod on_disk {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::config::ScanConfig;
    use crate::engine::ScanEngine;

    const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    const CANARY: &[u8] = b"CANARY-PRXSD-F3\n";

    fn euid() -> u32 {
        prx_sd_safefs::fsat::effective_uid()
    }

    /// A temporary directory trusted for this process (as root, below a
    /// directory only root can change); `None` when TMPDIR, HOME and the
    /// test binary's directory are all on paths another user can change.
    fn trusted_tempdir() -> Option<tempfile::TempDir> {
        let exe_dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
        [
            Some(std::env::temp_dir()),
            std::env::var_os("HOME").map(PathBuf::from),
            Some(exe_dir),
        ]
        .into_iter()
        .flatten()
        .filter(|base| DataDirTrust::assess(base).is_trusted())
        .find_map(|base| tempfile::tempdir_in(base).ok())
    }

    /// The environment variable QA sets so that a test which needs a
    /// trusted temporary directory fails instead of skipping (audit F-6).
    const REQUIRE_TRUSTED_TMP: &str = "PRXSD_REQUIRE_TRUSTED_TMP";

    /// [`trusted_tempdir`] for the trusted half of `test`. Without one it
    /// fails when [`REQUIRE_TRUSTED_TMP`] is set, and otherwise prints a
    /// skip line the QA runner can grep for (`SKIPPED-TRUSTED-TMP`) and
    /// returns `None`.
    fn trusted_tempdir_for(test: &str) -> Option<tempfile::TempDir> {
        let dir = trusted_tempdir();
        if dir.is_none() {
            assert!(
                std::env::var_os(REQUIRE_TRUSTED_TMP).is_none(),
                "{test}: no trusted temporary directory (TMPDIR, HOME and the test binary's directory can all be \
                 changed by another user), and {REQUIRE_TRUSTED_TMP} is set"
            );
            eprintln!("SKIPPED-TRUSTED-TMP: {test}: its trusted half did not run (no trusted temporary directory)");
        }
        dir
    }

    /// Content, size, modification time and inode of `path`.
    fn facts(path: &Path) -> (Vec<u8>, u64, std::time::SystemTime, u64) {
        use std::os::unix::fs::MetadataExt as _;
        let meta = std::fs::metadata(path).unwrap();
        (
            std::fs::read(path).unwrap(),
            meta.len(),
            meta.modified().unwrap(),
            meta.ino(),
        )
    }

    /// Every entry below `root` (links not followed), sorted.
    fn listing(root: &Path) -> Vec<String> {
        let mut out: Vec<String> = walkdir(root);
        out.sort();
        out
    }

    fn walkdir(root: &Path) -> Vec<String> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let entry = entry.unwrap();
                let meta = std::fs::symlink_metadata(entry.path()).unwrap();
                out.push(format!(
                    "{} {} {:o}",
                    entry.path().strip_prefix(root).unwrap().display(),
                    meta.len(),
                    meta.permissions().mode()
                ));
                if meta.is_dir() {
                    stack.push(entry.path());
                }
            }
        }
        out
    }

    /// An engine on the data directory `dir`.
    fn engine_on(dir: &Path) -> ScanEngine {
        ScanEngine::new(ScanConfig::default().with_product_data_dir(dir)).expect("engine")
    }

    fn assert_detects_eicar(engine: &ScanEngine) {
        let result = engine.scan_bytes(EICAR, "eicar");
        assert!(result.is_threat(), "{result:?}");
    }

    const UNTRUSTED: HashDbState = HashDbState::NotUsed {
        reason: HashDbOffReason::DataDirUntrusted,
    };
    const DB_UNTRUSTED: HashDbState = HashDbState::NotUsed {
        reason: HashDbOffReason::DatabaseUntrusted,
    };

    /// f3-1: in an untrusted data directory a hard link at `lock.mdb` or
    /// `data.mdb` to a canary outside it is never opened: the canary keeps
    /// its bytes, size and modification time, EICAR is still detected, and
    /// the engine reports the database as not used.
    #[test]
    fn untrusted_dir_hardlinked_lock_is_not_touched() {
        for name in ["lock.mdb", "data.mdb"] {
            let dir = tempfile::tempdir().unwrap();
            let outside = tempfile::tempdir().unwrap();
            let canary = outside.path().join("canary");
            std::fs::write(&canary, CANARY).unwrap();
            std::fs::create_dir(dir.path().join("signatures")).unwrap();
            std::fs::hard_link(&canary, dir.path().join("signatures").join(name)).unwrap();
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
            let before = facts(&canary);

            let engine = engine_on(dir.path());
            assert_eq!(engine.hash_db_state(), UNTRUSTED, "{name}");
            assert!(engine.signatures.as_database().is_none());
            assert_detects_eicar(&engine);
            assert_eq!(facts(&canary), before, "{name}: the canary changed");
            let other = if name == "lock.mdb" { "data.mdb" } else { "lock.mdb" };
            assert!(!dir.path().join("signatures").join(other).exists(), "{other} created");
            // The gate itself, on the engine's decision.
            let opened = open_signature_db(engine.data_dir_trust().unwrap()).unwrap();
            assert_eq!(opened.state(), UNTRUSTED);
            assert!(matches!(opened, SignatureDbOpen::NotUsed { detail: None, .. }));
        }
    }

    /// f3-2: a `signatures` link in an untrusted data directory to an empty
    /// directory leaves it empty, and without `signatures` the directory's
    /// listing is unchanged.
    #[test]
    fn untrusted_dir_symlinked_signatures_creates_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let empty = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(empty.path(), dir.path().join("signatures")).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let engine = engine_on(dir.path());
        assert_eq!(engine.hash_db_state(), UNTRUSTED);
        assert_detects_eicar(&engine);
        assert_eq!(
            std::fs::read_dir(empty.path()).unwrap().count(),
            0,
            "created through the link"
        );

        let bare = tempfile::tempdir().unwrap();
        std::fs::set_permissions(bare.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let before = listing(bare.path());
        let engine = engine_on(bare.path());
        assert_eq!(engine.hash_db_state(), UNTRUSTED);
        assert_eq!(listing(bare.path()), before, "the untrusted data directory changed");
    }

    /// The gate on `dir` in a thread, failing after 10 s (a FIFO must not
    /// hang it).
    fn gate_within_10s(dir: &Path) -> SignatureDbOpen {
        let trust = DataDirTrust::assess(dir);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(open_signature_db(&trust).map_err(|e| format!("{e:#}")));
        });
        rx.recv_timeout(Duration::from_secs(10))
            .expect("the gate hung")
            .expect("gate error")
    }

    fn detail_of(opened: &SignatureDbOpen) -> Option<SignatureDbDetail> {
        match opened {
            SignatureDbOpen::NotUsed { detail, .. } => *detail,
            SignatureDbOpen::Opened(_) => None,
        }
    }

    /// f3-3: in a trusted data directory the entry check refuses a
    /// `signatures/` writable by others (nothing created), a `data.mdb` that
    /// is a link to a canary (the canary unchanged; m-f3c), and a FIFO at
    /// `lock.mdb` (no hang).
    #[test]
    fn trusted_dir_entry_check() {
        let Some(dir) = trusted_tempdir_for("trusted_dir_entry_check") else {
            return;
        };
        let sig = dir.path().join("signatures");
        std::fs::create_dir(&sig).unwrap();

        std::fs::set_permissions(&sig, std::fs::Permissions::from_mode(0o777)).unwrap();
        let opened = gate_within_10s(dir.path());
        assert_eq!(opened.state(), DB_UNTRUSTED);
        assert_eq!(detail_of(&opened), Some(("", SignatureDbProblem::WritableByOthers)));
        // Audit F-2: the owner the gate read, here this process's.
        assert!(
            matches!(opened, SignatureDbOpen::NotUsed { owner: Some(o), .. } if o == euid()),
            "{opened:?}"
        );
        assert_eq!(std::fs::read_dir(&sig).unwrap().count(), 0, "created in signatures/");
        std::fs::set_permissions(&sig, std::fs::Permissions::from_mode(0o700)).unwrap();

        let outside = tempfile::tempdir().unwrap();
        let canary = outside.path().join("canary");
        std::fs::write(&canary, CANARY).unwrap();
        std::os::unix::fs::symlink(&canary, sig.join("data.mdb")).unwrap();
        let before = facts(&canary);
        let opened = gate_within_10s(dir.path());
        assert_eq!(detail_of(&opened), Some(("data.mdb", SignatureDbProblem::Symlink)));
        assert_eq!(facts(&canary), before, "the canary changed");
        assert!(!sig.join("lock.mdb").exists());
        // The engine on the same directory scans with the built-in hashes.
        let engine = engine_on(dir.path());
        assert_eq!(engine.hash_db_state(), DB_UNTRUSTED);
        assert_eq!(engine.hash_db_detail(), Some(("data.mdb", SignatureDbProblem::Symlink)));
        assert!(!engine.report_only(), "a trusted directory keeps its actions");
        assert_detects_eicar(&engine);
        assert_eq!(facts(&canary), before, "the canary changed");
        std::fs::remove_file(sig.join("data.mdb")).unwrap();

        let fifo = std::ffi::CString::new(sig.join("lock.mdb").to_str().unwrap()).unwrap();
        // SAFETY: `fifo` is a valid NUL-terminated path for the call.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let opened = gate_within_10s(dir.path());
        assert_eq!(
            detail_of(&opened),
            Some(("lock.mdb", SignatureDbProblem::NotARegularFile))
        );
        std::fs::remove_file(sig.join("lock.mdb")).unwrap();

        // A link where `signatures` belongs.
        std::fs::remove_dir(&sig).unwrap();
        let empty = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(empty.path(), &sig).unwrap();
        let opened = gate_within_10s(dir.path());
        assert_eq!(detail_of(&opened), Some(("", SignatureDbProblem::Symlink)));
        assert_eq!(std::fs::read_dir(empty.path()).unwrap().count(), 0);
        std::fs::remove_file(&sig).unwrap();

        // A plain file where `signatures/` belongs.
        std::fs::write(&sig, b"not a directory").unwrap();
        let opened = gate_within_10s(dir.path());
        assert_eq!(detail_of(&opened), Some(("", SignatureDbProblem::NotADirectory)));
        std::fs::remove_file(&sig).unwrap();

        // Everything in order: opened, and a missing `signatures/` created
        // with mode 0700 whatever the umask (audit F-5; the default umask
        // 022 would give 0755).
        let opened = gate_within_10s(dir.path());
        assert!(matches!(opened, SignatureDbOpen::Opened(_)), "{opened:?}");
        assert!(sig.join("data.mdb").is_file());
        assert_eq!(std::fs::metadata(&sig).unwrap().permissions().mode() & 0o777, 0o700);
    }

    /// Audit F-5: an engine without a data directory creates its missing
    /// signature directory, and the parents, with mode 0700.
    #[test]
    fn missing_signature_directories_are_created_private() {
        let base = tempfile::tempdir().unwrap();
        let sig = base.path().join("a").join("signatures");
        let opened = open_signature_db_without_data_dir(&sig).unwrap();
        assert!(matches!(opened, SignatureDbOpen::Opened(_)), "{opened:?}");
        for dir in [base.path().join("a"), sig] {
            assert_eq!(
                std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
                0o700,
                "{}",
                dir.display()
            );
        }
    }

    /// f3-4: as root, a `data.mdb` with two links in a root-owned data
    /// directory is refused (m-f3b); for another user the same layout is
    /// used (the link count is checked for root only).
    #[test]
    fn root_trusted_dir_hardlinked_db_refused() {
        let Some(dir) = trusted_tempdir_for("root_trusted_dir_hardlinked_db_refused") else {
            return;
        };
        let sig = dir.path().join("signatures");
        drop(SignatureDatabase::open(&sig).unwrap());
        std::fs::hard_link(sig.join("data.mdb"), dir.path().join("second-name")).unwrap();
        let opened = gate_within_10s(dir.path());
        if euid() == 0 {
            assert_eq!(opened.state(), DB_UNTRUSTED);
            assert_eq!(detail_of(&opened), Some(("data.mdb", SignatureDbProblem::HardLinked)));
        } else {
            assert_eq!(opened.state(), HashDbState::Used, "{opened:?}");
        }
    }

    /// f3-5: root on a data directory owned by uid 1000 never opens its
    /// LMDB files: a `lock.mdb` hard-linked to a root-owned canary stays
    /// unchanged. Root only.
    #[test]
    fn root_on_user_dir_never_opens_lmdb() {
        if euid() != 0 {
            return;
        }
        let Some(base) = trusted_tempdir() else {
            panic!("run as root, the test needs a temporary directory only root can change");
        };
        let canary = base.path().join("canary");
        std::fs::write(&canary, CANARY).unwrap();
        let dir = base.path().join("user-dir");
        std::fs::create_dir_all(dir.join("signatures")).unwrap();
        std::fs::hard_link(&canary, dir.join("signatures/lock.mdb")).unwrap();
        std::os::unix::fs::chown(&dir, Some(1000), Some(1000)).unwrap();
        std::os::unix::fs::chown(dir.join("signatures"), Some(1000), Some(1000)).unwrap();
        let before = facts(&canary);
        let engine = engine_on(&dir);
        assert_eq!(engine.hash_db_state(), UNTRUSTED);
        assert_detects_eicar(&engine);
        assert_eq!(facts(&canary), before, "root wrote the canary");
        assert!(!dir.join("signatures/data.mdb").exists());
    }

    /// f3-6: an untrusted engine reloads without creating anything, and a
    /// trusted `signatures/` made writable by others between build and
    /// reload is refused at the reload; the engine still scans (m-f3f).
    #[test]
    fn reload_follows_the_rule() {
        let untrusted = tempfile::tempdir().unwrap();
        std::fs::set_permissions(untrusted.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let before = listing(untrusted.path());
        let mut engine = engine_on(untrusted.path());
        engine.reload_signatures().unwrap();
        assert_eq!(engine.hash_db_state(), UNTRUSTED);
        assert_eq!(listing(untrusted.path()), before, "the reload created something");
        assert_detects_eicar(&engine);

        let Some(dir) = trusted_tempdir_for("reload_follows_the_rule") else {
            return;
        };
        let mut engine = engine_on(dir.path());
        assert_eq!(engine.hash_db_state(), HashDbState::Used);
        assert!(engine.signatures.as_database().is_some());
        let sig = dir.path().join("signatures");
        std::fs::set_permissions(&sig, std::fs::Permissions::from_mode(0o777)).unwrap();
        engine.reload_signatures().unwrap();
        assert_eq!(engine.hash_db_state(), DB_UNTRUSTED);
        assert_eq!(
            engine.hash_db_detail(),
            Some(("", SignatureDbProblem::WritableByOthers))
        );
        assert!(engine.signatures.as_database().is_none());
        assert_detects_eicar(&engine);
        // Fixed again: the next reload uses the database.
        std::fs::set_permissions(&sig, std::fs::Permissions::from_mode(0o700)).unwrap();
        engine.reload_signatures().unwrap();
        assert_eq!(engine.hash_db_state(), HashDbState::Used);
        let _ = Arc::clone(&engine.signatures);
    }

    const DATA_DIR_CHANGED: Option<SignatureDbDetail> = Some(("", SignatureDbProblem::DataDirChanged));

    /// Audit F-1 (next to f3-6): a reload checks the data directory itself
    /// again. Made writable by others, replaced by another directory at the
    /// same path, or gone since the engine's decision: the database is not
    /// opened, nothing is created, and the engine still scans; once the
    /// directory is back the next reload uses the database again.
    #[test]
    fn reload_rechecks_the_data_directory() {
        let Some(dir) = trusted_tempdir_for("reload_rechecks_the_data_directory") else {
            return;
        };
        let d = dir.path().to_path_buf();
        let mut engine = engine_on(&d);
        assert_eq!(engine.hash_db_state(), HashDbState::Used);

        // Writable by others.
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o777)).unwrap();
        engine.reload_signatures().unwrap();
        assert_eq!(engine.hash_db_state(), DB_UNTRUSTED);
        assert_eq!(engine.hash_db_detail(), DATA_DIR_CHANGED);
        assert!(engine.signatures.as_database().is_none());
        assert_detects_eicar(&engine);
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        engine.reload_signatures().unwrap();
        assert_eq!(engine.hash_db_state(), HashDbState::Used);

        // Replaced: another directory, trusted on its own, at the same path.
        let moved = d.with_extension("judged");
        std::fs::rename(&d, &moved).unwrap();
        std::fs::create_dir(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        engine.reload_signatures().unwrap();
        assert_eq!(engine.hash_db_detail(), DATA_DIR_CHANGED);
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0, "created in the replacement");
        std::fs::remove_dir(&d).unwrap();

        // Gone: nothing is recreated at the path.
        engine.reload_signatures().unwrap();
        assert_eq!(engine.hash_db_detail(), DATA_DIR_CHANGED);
        assert!(!d.exists(), "the data directory was recreated");
        assert_detects_eicar(&engine);

        // Back: the judged directory itself passes again.
        std::fs::rename(&moved, &d).unwrap();
        engine.reload_signatures().unwrap();
        assert_eq!(engine.hash_db_state(), HashDbState::Used);
        assert!(engine.signatures.as_database().is_some());
    }

    #[test]
    fn data_dir_changed_text_names_the_data_directory() {
        assert_eq!(
            describe_detail(("", SignatureDbProblem::DataDirChanged)),
            "the data directory is gone, was replaced, or can now be changed by another user"
        );
    }

    /// P002 batch 1e-4 (design 6, contract A6): the read-only statistics go
    /// through the same gate. An untrusted directory with a hard link at
    /// `lock.mdb` is not touched; a trusted one without a database gets
    /// nothing created; a `signatures/` writable by others is refused; an
    /// existing database is read; the engine's accessor hands out its
    /// handle.
    #[test]
    fn read_signature_stats_follows_the_gate() {
        let untrusted = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let canary = outside.path().join("canary");
        std::fs::write(&canary, CANARY).unwrap();
        std::fs::create_dir(untrusted.path().join("signatures")).unwrap();
        std::fs::hard_link(&canary, untrusted.path().join("signatures/lock.mdb")).unwrap();
        std::fs::set_permissions(untrusted.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        let before = facts(&canary);
        let read = read_signature_stats(&DataDirTrust::assess(untrusted.path())).unwrap();
        assert_eq!(read.state(), UNTRUSTED);
        assert_eq!(facts(&canary), before, "the canary changed");
        assert!(!untrusted.path().join("signatures/data.mdb").exists());

        let Some(dir) = trusted_tempdir_for("read_signature_stats_follows_the_gate") else {
            return;
        };
        let trust = DataDirTrust::assess(dir.path());
        let before = listing(dir.path());
        assert!(matches!(
            read_signature_stats(&trust).unwrap(),
            SignatureStatsRead::Read(None)
        ));
        assert_eq!(listing(dir.path()), before, "created something");
        let sig = dir.path().join("signatures");
        std::fs::create_dir(&sig).unwrap();
        std::fs::set_permissions(&sig, std::fs::Permissions::from_mode(0o777)).unwrap();
        let read = read_signature_stats(&trust).unwrap();
        assert_eq!(read.state(), DB_UNTRUSTED);
        assert!(matches!(
            read,
            SignatureStatsRead::NotUsed {
                detail: Some(("", SignatureDbProblem::WritableByOthers)),
                ..
            }
        ));
        std::fs::set_permissions(&sig, std::fs::Permissions::from_mode(0o700)).unwrap();
        let db = SignatureDatabase::open(&sig).unwrap();
        db.import_hashes(&[(prx_sd_signatures::hash::sha256_hash(b"x"), "Sig.X".into())])
            .unwrap();
        drop(db);
        match read_signature_stats(&trust).unwrap() {
            SignatureStatsRead::Read(Some(stats)) => assert_eq!(stats.hash_count, 1),
            other => panic!("{other:?}"),
        }
        let engine = engine_on(dir.path());
        let stats = engine
            .signature_db()
            .expect("the engine's database")
            .get_stats()
            .unwrap();
        assert_eq!(stats.hash_count, 1);
    }

    /// Audit MF-1: the read-only statistics close their environment, so the
    /// gate's read-write open right after them in the same process (an
    /// engine build, an update install) opens at once.
    #[test]
    fn status_read_then_gate_open_in_one_process() {
        let Some(dir) = trusted_tempdir_for("status_read_then_gate_open_in_one_process") else {
            return;
        };
        let trust = DataDirTrust::assess(dir.path());
        let sig = dir.path().join("signatures");
        std::fs::create_dir(&sig).unwrap();
        std::fs::set_permissions(&sig, std::fs::Permissions::from_mode(0o700)).unwrap();
        let db = SignatureDatabase::open(&sig).unwrap();
        db.import_hashes(&[(prx_sd_signatures::hash::sha256_hash(b"x"), "Sig.X".into())])
            .unwrap();
        assert!(db.close(), "the fixture's database did not close");
        match read_signature_stats(&trust).unwrap() {
            SignatureStatsRead::Read(Some(stats)) => assert_eq!(stats.hash_count, 1),
            other => panic!("{other:?}"),
        }
        let started = std::time::Instant::now();
        let opened = open_signature_db(&trust).unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the gate's open waited for the read-only handle"
        );
        match opened {
            SignatureDbOpen::Opened(db) => assert_eq!(db.get_stats().unwrap().hash_count, 1),
            other @ SignatureDbOpen::NotUsed { .. } => panic!("{other:?}"),
        }
    }
}
