//! Rollback, migration, opening, and the network rules
//! (P007-update-format 13.4, last groups).
#![allow(
    clippy::match_wildcard_for_single_variants,
    clippy::assert_is_empty,
    clippy::case_sensitive_file_extension_comparisons,
    clippy::format_collect,
    clippy::type_complexity,
    clippy::unused_self,
    clippy::redundant_closure_for_method_calls,
    clippy::map_unwrap_or,
    clippy::manual_ok_err,
    clippy::cast_possible_wrap,
    clippy::too_many_lines,
    clippy::doc_markdown,
    clippy::unreadable_literal,
    clippy::needless_pass_by_value,
    clippy::similar_names,
    clippy::items_after_statements,
    clippy::significant_drop_tightening,
    clippy::option_if_let_else,
    clippy::missing_panics_doc,
    clippy::semicolon_if_nothing_returned,
    clippy::disallowed_methods,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use chrono::Duration as Days;
use common::*;
use prx_sd_updater::{
    FailPoint, KindOutcome, KindResult, OpenSet, RollbackOptions, Serial, SetKind, TestHooks, UpdateError,
    UpdateOptions, Warning,
};
use serde_json::Value;

const S: SetKind = SetKind::Signatures;

fn serial(v: u64) -> Serial {
    Serial::new(v).unwrap()
}

fn install(env: &Env, ago: Days) -> Built {
    let b = env.publish(&env.release(S, ago));
    assert!(matches!(env.update(S), KindResult::Updated { .. }), "install");
    b
}

fn rollback_with(env: &Env, force: bool, fail_at: Option<FailPoint>) -> Result<KindOutcome, UpdateError> {
    let opts = RollbackOptions {
        force,
        clock: &env.clock,
        hooks: TestHooks {
            fail_at,
            free_space: None,
        },
    };
    prx_sd_updater::rollback(&env.data_dir(), &env.keys.keyring, S, &opts)
}

fn rollback(env: &Env) -> Result<KindOutcome, UpdateError> {
    rollback_with(env, false, None)
}

fn serials(v: &Value) -> Vec<u64> {
    v.as_array().unwrap().iter().map(|x| x.as_u64().unwrap()).collect()
}

fn forced(env: &Env) -> UpdateOptions<'_> {
    UpdateOptions {
        force: true,
        ..env.opts()
    }
}

fn open(env: &Env, kind: SetKind) -> OpenSet {
    prx_sd_updater::open_current(&env.data_dir(), &env.keys.keyring, kind, &env.clock).unwrap()
}

fn set_file(env: &Env, kind: SetKind, serial: u64, rel: &str) -> std::path::PathBuf {
    env.kind_dir(kind).join(serial.to_string()).join(rel)
}

#[test]
fn rollback_switches_to_previous_and_blocks_reinstall() {
    let env = Env::new();
    let a = install(&env, Days::hours(2));
    let b = install(&env, Days::hours(1));
    let out = rollback(&env).unwrap();
    assert_eq!(
        out.result,
        KindResult::RolledBack {
            serial: serial(a.serial),
            from: Some(serial(b.serial))
        }
    );
    assert_eq!(env.pointer(S), Some(a.serial.to_string()));
    let before = env.snapshot(S);
    assert_refused(&env.update(S), &UpdateError::Blocked { serial: b.serial });
    assert_active_set_unchanged(&before, &env.snapshot(S));
}

#[test]
fn rolled_back_serial_offered_again_is_blocked_not_serial_reuse() {
    let env = Env::new();
    install(&env, Days::hours(2));
    let b = install(&env, Days::hours(1));
    rollback(&env).unwrap();
    let ks = env.kind_state(S);
    assert_eq!(ks["highest_accepted"], b.serial, "rollback leaves the serial floor");
    let before = env.snapshot(S);
    env.server.publish(&b);
    let result = env.update(S);
    assert_refused(&result, &UpdateError::Blocked { serial: b.serial });
    assert_active_set_unchanged(&before, &env.snapshot(S));
}

#[test]
fn force_reinstalls_blocked_serial_from_kept_directory() {
    let env = Env::new();
    let a = install(&env, Days::hours(2));
    let b = install(&env, Days::hours(1));
    rollback(&env).unwrap();
    let requests_before = env.server.paths().len();
    let report = env.update_with(&[S], &forced(&env)).unwrap();
    assert_eq!(
        report.outcome(S).unwrap(),
        &KindResult::Updated {
            serial: serial(b.serial),
            from: Some(serial(a.serial))
        }
    );
    let new_requests = &env.server.paths()[requests_before..];
    assert!(
        !new_requests.iter().any(|p| p.contains("/v1/assets/")),
        "reinstalled from the kept directory: {new_requests:?}"
    );
    let ks = env.kind_state(S);
    assert!(serials(&ks["blocked"]).is_empty());
    assert_eq!(ks["current"], b.serial);
}

#[test]
fn rollback_target_failing_verification_is_refused() {
    let env = Env::new();
    let a = install(&env, Days::hours(2));
    install(&env, Days::hours(1));
    let manifest = set_file(&env, S, a.serial, "manifest.json");
    let mut bytes = std::fs::read(&manifest).unwrap();
    bytes.push(b' ');
    std::fs::write(&manifest, bytes).unwrap();
    let before = env.snapshot(S);
    assert_eq!(
        rollback(&env).unwrap_err(),
        UpdateError::NothingToRollBack {
            blocked_available: false
        }
    );
    assert_active_set_unchanged(&before, &env.snapshot(S));
}

#[test]
fn second_rollback_never_targets_blocked_serial() {
    let env = Env::new();
    let a = install(&env, Days::hours(3));
    let b = install(&env, Days::hours(2));
    let c = install(&env, Days::hours(1));
    let first = rollback(&env).unwrap();
    assert!(matches!(first.result, KindResult::RolledBack { serial: s, .. } if s.get() == b.serial));
    let second = rollback(&env).unwrap();
    assert_eq!(
        second.result,
        KindResult::RolledBack {
            serial: serial(a.serial),
            from: Some(serial(b.serial))
        }
    );
    let blocked = serials(&env.kind_state(S)["blocked"]);
    assert!(blocked.contains(&b.serial) && blocked.contains(&c.serial));
}

#[test]
fn rollback_with_only_blocked_kept_sets_is_nothing_to_roll_back() {
    let env = Env::new();
    install(&env, Days::hours(2));
    install(&env, Days::hours(1));
    rollback(&env).unwrap();
    let before = env.snapshot(S);
    assert_eq!(
        rollback(&env).unwrap_err(),
        UpdateError::NothingToRollBack {
            blocked_available: true
        }
    );
    assert_active_set_unchanged(&before, &env.snapshot(S));
}

#[test]
fn rollback_force_may_target_blocked_serial_and_unblocks_it() {
    let env = Env::new();
    let a = install(&env, Days::hours(2));
    let b = install(&env, Days::hours(1));
    rollback(&env).unwrap();
    let out = rollback_with(&env, true, None).unwrap();
    assert_eq!(
        out.result,
        KindResult::RolledBack {
            serial: serial(b.serial),
            from: Some(serial(a.serial))
        }
    );
    let blocked = serials(&env.kind_state(S)["blocked"]);
    assert_eq!(blocked, vec![a.serial]);
}

#[test]
fn crash_during_forced_rollback_completes_with_unblock() {
    let env = Env::new();
    let a = install(&env, Days::hours(2));
    let b = install(&env, Days::hours(1));
    rollback(&env).unwrap();
    assert!(rollback_with(&env, true, Some(FailPoint::AfterSwitch)).is_err());
    prx_sd_updater::recover(&env.data_dir(), &env.keys.keyring, &env.clock).unwrap();
    let ks = env.kind_state(S);
    assert!(ks["pending"].is_null());
    assert_eq!(ks["current"], b.serial);
    assert_eq!(serials(&ks["blocked"]), vec![a.serial]);
}

#[test]
fn epoch_advance_reinstall_from_kept_replaces_sig_and_opens() {
    let env = Env::new();
    install(&env, Days::hours(2));
    let b = install(&env, Days::hours(1));
    rollback(&env).unwrap();
    let resigned = b.resigned(&env.keys.sig[1]);
    env.server.publish(&resigned);
    let report = env.update_with(&[S], &forced(&env)).unwrap();
    assert!(matches!(report.outcome(S).unwrap(), KindResult::Updated { .. }));
    assert_eq!(
        std::fs::read(set_file(&env, S, b.serial, "manifest.json.sig")).unwrap(),
        resigned.sig
    );
    assert_eq!(env.kind_state(S)["epoch_floor"], 2);
    match open(&env, S) {
        OpenSet::Signed(set) => {
            assert_eq!(set.serial.get(), b.serial);
            assert_eq!(set.epoch, 2);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn reinstall_replaces_sig_only_for_higher_epoch() {
    let env = Env::new();
    install(&env, Days::hours(2));
    let b = install(&env, Days::hours(1));
    rollback(&env).unwrap();
    let sig_path = set_file(&env, S, b.serial, "manifest.json.sig");
    let stored = std::fs::read(&sig_path).unwrap();
    // The same key's signature in another valid encoding: kept as stored.
    let same_epoch = b.sig_reformatted();
    assert_ne!(same_epoch.sig, stored);
    env.server.publish(&same_epoch);
    let report = env.update_with(&[S], &forced(&env)).unwrap();
    assert!(matches!(report.outcome(S).unwrap(), KindResult::Updated { .. }));
    assert_eq!(std::fs::read(&sig_path).unwrap(), stored);
}

#[test]
fn rollback_leaves_time_floor_unchanged() {
    let env = Env::new();
    install(&env, Days::hours(2));
    install(&env, Days::hours(1));
    let before = env.kind_state(S);
    rollback(&env).unwrap();
    let after = env.kind_state(S);
    for field in ["time_floor", "highest_accepted", "highest_digest", "epoch_floor"] {
        assert_eq!(before[field], after[field], "{field}");
    }
}

#[test]
fn first_run_moves_legacy_trees_to_backup_and_loads_builtins_only() {
    let env = Env::new();
    std::fs::create_dir_all(env.data.join("yara/community")).unwrap();
    std::fs::write(env.data.join("yara/community/a.yar"), YARA_RULE).unwrap();
    std::fs::create_dir_all(env.data.join("ioc")).unwrap();
    std::fs::write(env.data.join("ioc/ip-blocklist.txt"), "192.0.2.1\n").unwrap();
    std::fs::create_dir_all(env.data.join("signatures")).unwrap();
    std::fs::write(env.data.join("signatures/commit_sha"), "abc\n").unwrap();
    std::fs::write(env.data.join("signatures/yara-installed.json"), "{}").unwrap();
    std::fs::write(env.data.join("signatures/data.mdb"), "db").unwrap();
    std::fs::create_dir_all(env.data.join(".update-staging-1234")).unwrap();
    let m = prx_sd_updater::migrate_legacy(&env.data_dir(), &env.clock).unwrap();
    assert!(m.moved_anything());
    let backup = env.data.join(m.backup.clone().unwrap());
    assert!(m.backup.as_deref().unwrap().starts_with("legacy-backup/2026-12-08"));
    assert!(backup.join("yara/community/a.yar").is_file());
    assert!(backup.join("ioc/ip-blocklist.txt").is_file());
    assert!(backup.join("signatures/commit_sha").is_file());
    assert!(backup.join("signatures/yara-installed.json").is_file());
    assert!(!env.data.join("yara").exists());
    assert!(!env.data.join("ioc").exists());
    assert!(
        env.data.join("signatures/data.mdb").is_file(),
        "the local database stays"
    );
    assert!(!env.data.join(".update-staging-1234").exists());
    assert_eq!(m.staging_removed, 1);
    assert!(!env.data.join("sets").exists(), "sets/ is not touched");
    match open(&env, S) {
        OpenSet::Builtin { kind, warning } => {
            assert_eq!(kind, S);
            assert_eq!(warning, Some(Warning::NoSignedSet { kind: S }));
        }
        other => panic!("{other:?}"),
    }
    // A second run the same day uses a fresh backup directory.
    std::fs::create_dir_all(env.data.join("yara")).unwrap();
    let m2 = prx_sd_updater::migrate_legacy(&env.data_dir(), &env.clock).unwrap();
    assert_eq!(m2.backup.as_deref(), Some("legacy-backup/2026-12-08-1"));
}

#[test]
fn top_level_yara_after_signed_install_is_not_migrated() {
    let env = Env::new();
    let a = install(&env, Days::hours(1));
    let state_before = std::fs::read(env.data.join("sets/state.json")).unwrap();
    let before = env.snapshot(S);
    std::fs::create_dir_all(env.data.join("yara")).unwrap();
    std::fs::write(env.data.join("yara/downgrade.yar"), YARA_RULE).unwrap();
    let m = prx_sd_updater::migrate_legacy(&env.data_dir(), &env.clock).unwrap();
    // Moved to the backup, never into a set; the set state is unchanged.
    assert_eq!(m.moved, vec!["yara".to_string()]);
    assert_eq!(std::fs::read(env.data.join("sets/state.json")).unwrap(), state_before);
    assert_active_set_unchanged(&before, &env.snapshot(S));
    match open(&env, S) {
        OpenSet::Signed(set) => {
            assert_eq!(set.serial.get(), a.serial);
            let tree = set.tree_path().canonicalize().unwrap();
            assert!(
                tree.starts_with(env.data.canonicalize().unwrap().join("sets")),
                "{tree:?}"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn failed_signed_set_never_falls_back_to_unsigned_data() {
    let env = Env::new();
    let a = install(&env, Days::hours(1));
    std::fs::create_dir_all(env.data.join("yara")).unwrap();
    std::fs::write(env.data.join("yara/unsigned.yar"), YARA_RULE).unwrap();
    std::fs::write(
        set_file(&env, S, a.serial, "tree/ioc/ip-blocklist.txt"),
        "192.0.2.1\n# x\n",
    )
    .unwrap();
    match open(&env, S) {
        OpenSet::Builtin { warning, .. } => assert_eq!(warning, Some(Warning::SetUnverified { kind: S })),
        other => panic!("{other:?}"),
    }
}

#[test]
fn builtin_only_state_reports_no_signed_set() {
    let env = Env::new();
    match open(&env, S) {
        OpenSet::Builtin { warning, .. } => assert_eq!(warning, Some(Warning::NoSignedSet { kind: S })),
        other => panic!("{other:?}"),
    }
    for kind in [SetKind::TrustData, SetKind::Models] {
        match open(&env, kind) {
            OpenSet::Builtin { warning, .. } => assert_eq!(warning, None, "{kind} is silent until accepted"),
            other => panic!("{other:?}"),
        }
    }
    assert!(!env.data.join("sets").exists(), "opening writes nothing");
}

fn assert_unverified(env: &Env, kind: SetKind) {
    match open(env, kind) {
        OpenSet::Builtin { warning, .. } => assert_eq!(warning, Some(Warning::SetUnverified { kind })),
        OpenSet::Signed(set) => panic!("opened a refused set: {set:?}"),
    }
}

#[test]
fn open_current_refuses_tampered_manifest() {
    let env = Env::new();
    let a = install(&env, Days::hours(1));
    let path = set_file(&env, S, a.serial, "manifest.json");
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(
        &path,
        text.replace("\"min_client\":\"0.1.0\"", "\"min_client\":\"0.1.1\""),
    )
    .unwrap();
    assert_unverified(&env, S);
}

#[test]
fn open_current_refuses_retired_key() {
    let env = Env::new();
    let a = install(&env, Days::hours(2));
    let b = env.release(S, Days::hours(1)).build_with(&env.keys.sig[1]);
    env.server.publish(&b);
    assert!(matches!(env.update(S), KindResult::Updated { .. }));
    std::fs::write(env.kind_dir(S).join("current"), format!("{}\n", a.serial)).unwrap();
    assert_unverified(&env, S);
}

#[test]
fn open_current_refuses_index_digest_mismatch() {
    let env = Env::new();
    let a = install(&env, Days::hours(1));
    let path = set_file(&env, S, a.serial, "index.json");
    let mut bytes = std::fs::read(&path).unwrap();
    bytes.push(b'\n');
    std::fs::write(&path, bytes).unwrap();
    assert_unverified(&env, S);
}

#[test]
fn open_current_refuses_missing_or_resized_file() {
    let env = Env::new();
    let a = install(&env, Days::hours(1));
    let ioc = set_file(&env, S, a.serial, "tree/ioc/ip-blocklist.txt");
    let original = std::fs::read(&ioc).unwrap();
    std::fs::remove_file(&ioc).unwrap();
    assert_unverified(&env, S);
    let mut longer = original.clone();
    longer.push(b'\n');
    std::fs::write(&ioc, longer).unwrap();
    assert_unverified(&env, S);
    std::fs::write(&ioc, original).unwrap();
    assert!(matches!(open(&env, S), OpenSet::Signed(_)));
}

#[test]
fn open_trust_data_refuses_same_size_modified_file() {
    let env = Env::new();
    let t = SetKind::TrustData;
    let b = env.publish(&env.release(t, Days::hours(1)));
    assert!(matches!(env.update(t), KindResult::Updated { .. }));
    assert!(matches!(open(&env, t), OpenSet::Signed(_)));
    let path = set_file(&env, t, b.serial, "tree/object-sets/default.json");
    std::fs::write(&path, "[]").unwrap();
    assert_unverified(&env, t);
}

#[test]
fn expired_set_stays_in_use_with_warning() {
    let env = Env::new();
    let a = install(&env, Days::hours(1));
    env.clock.advance(Days::days(15));
    match open(&env, S) {
        OpenSet::Signed(set) => {
            assert_eq!(set.serial.get(), a.serial);
            assert!(set.warnings.contains(&Warning::SetExpired { kind: S }));
            assert!(set.warnings.contains(&Warning::SetStale { kind: S }));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn redirect_to_http_is_refused() {
    let env = Env::new();
    let b = env.release(S, Days::hours(1)).build_with(&env.keys.sig[0]);
    env.server.publish(&b);
    env.server.set(
        "/v1/signatures.manifest.json",
        Route::Redirect(format!("http://192.0.2.1/v1/tags/{}/signatures.manifest.json", b.tag)),
    );
    assert_refused_matches(&env.update(S), |e| matches!(e, UpdateError::Network { .. }));
    assert_eq!(env.pointer(S), None);
}

#[test]
fn no_credentials_on_redirect() {
    let env = Env::new();
    let b = env.release(S, Days::hours(1)).build_with(&env.keys.sig[0]);
    env.server.publish(&b);
    assert!(matches!(env.update(S), KindResult::Updated { .. }));
    for r in env.server.requests.lock().iter() {
        for (k, v) in &r.headers {
            assert!(
                !matches!(k.as_str(), "authorization" | "cookie" | "proxy-authorization"),
                "{} sent {k}",
                r.path
            );
            if k == "user-agent" {
                assert!(v.starts_with("prx-sd/"), "{v}");
            }
        }
    }
    // A redirect carrying credentials is refused.
    let next = env.release(S, Days::minutes(30)).build_with(&env.keys.sig[0]);
    env.server.publish(&next);
    env.server.set(
        "/v1/signatures.manifest.json",
        Route::Redirect(format!(
            "http://user:secret@127.0.0.1:{}/v1/tags/{}/signatures.manifest.json",
            env.server.port, next.tag
        )),
    );
    let before = env.snapshot(S);
    assert_refused_matches(&env.update(S), |e| matches!(e, UpdateError::Network { .. }));
    assert_active_set_unchanged(&before, &env.snapshot(S));
}
