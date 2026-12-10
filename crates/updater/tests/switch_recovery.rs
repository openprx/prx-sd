//! Validation, switch and recovery (P007-update-format 13.4, fourth
//! group). Crashes are simulated with the `test-hooks` failure points: the
//! run stops where a crash would, without any clean-up.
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
    FailPoint, KindResult, OpenSet, RollbackOptions, SetKind, TestHooks, UpdateError, UpdateOptions, Validators,
};
use serde_json::Value;

const S: SetKind = SetKind::Signatures;

fn install(env: &Env, ago: Days) -> Built {
    let b = env.publish(&env.release(S, ago));
    assert!(matches!(env.update(S), KindResult::Updated { .. }), "install");
    b
}

fn failing(env: &Env, point: FailPoint) -> UpdateOptions<'_> {
    UpdateOptions {
        hooks: TestHooks {
            fail_at: Some(point),
            free_space: None,
            ..TestHooks::default()
        },
        ..env.opts()
    }
}

fn rollback_opts(env: &Env, force: bool, fail_at: Option<FailPoint>) -> RollbackOptions<'_> {
    RollbackOptions {
        force,
        clock: &env.clock,
        hooks: TestHooks {
            fail_at,
            free_space: None,
            ..TestHooks::default()
        },
    }
}

fn rollback(env: &Env, force: bool, fail_at: Option<FailPoint>) -> Result<prx_sd_updater::KindOutcome, UpdateError> {
    prx_sd_updater::rollback(
        &env.data_dir(),
        &env.keys.keyring,
        S,
        &rollback_opts(env, force, fail_at),
    )
}

fn recover(env: &Env) {
    prx_sd_updater::recover(&env.data_dir(), &env.keys.keyring, &env.clock).unwrap();
}

fn serials(v: &Value) -> Vec<u64> {
    v.as_array().unwrap().iter().map(|x| x.as_u64().unwrap()).collect()
}

#[test]
fn yara_compile_failure_keeps_previous_set() {
    let env = Env::new();
    install(&env, Days::hours(2));
    let before = env.snapshot(S);
    let mut r = env.release(S, Days::hours(1));
    r.files
        .insert("yara/test/broken.yar".into(), b"rule broken { condition: }\n".to_vec());
    env.server.publish(&r.build_with(&env.keys.sig[0]));
    assert_refused_matches(&env.update(S), |e| matches!(e, UpdateError::ValidationFailed { .. }));
    assert_active_set_unchanged(&before, &env.snapshot(S));
}

#[test]
fn malformed_hash_line_keeps_previous_set() {
    let env = Env::new();
    install(&env, Days::hours(2));
    let before = env.snapshot(S);
    let mut r = env.release(S, Days::hours(1));
    r.files
        .insert("hashes/sha256/broken.txt".into(), b"not-a-hash Name\n".to_vec());
    env.server.publish(&r.build_with(&env.keys.sig[0]));
    assert_refused_matches(&env.update(S), |e| matches!(e, UpdateError::ValidationFailed { .. }));
    assert_active_set_unchanged(&before, &env.snapshot(S));
}

#[test]
fn override_naming_rule_outside_set_is_refused() {
    // The override schema (P010 D7) is not defined yet: any file under
    // `overrides/` refuses the set (fail closed).
    let env = Env::new();
    install(&env, Days::hours(2));
    let before = env.snapshot(S);
    let mut r = env.release(S, Days::hours(1));
    r.files
        .insert("overrides/disable.json".into(), b"{\"rule\":\"elsewhere\"}".to_vec());
    env.server.publish(&r.build_with(&env.keys.sig[0]));
    assert_refused_matches(&env.update(S), |e| matches!(e, UpdateError::ValidationFailed { .. }));
    assert_active_set_unchanged(&before, &env.snapshot(S));
}

#[test]
fn kind_validator_failure_keeps_previous_set() {
    let env = Env::new();
    let t = SetKind::TrustData;
    env.publish(&env.release(t, Days::hours(2)));
    assert!(matches!(env.update(t), KindResult::Updated { .. }));
    let before = env.snapshot(t);
    env.publish(&env.release(t, Days::hours(1)));
    let opts = UpdateOptions {
        validators: Validators {
            trust_data: Some(&REFUSE),
            models: Some(&ACCEPT),
        },
        ..env.opts()
    };
    let report = env.update_with(&[t], &opts).unwrap();
    assert_refused_matches(report.outcome(t).unwrap(), |e| {
        matches!(e, UpdateError::ValidationFailed { .. })
    });
    assert_active_set_unchanged(&before, &env.snapshot(t));
    // No validator configured: refused as well.
    let opts = UpdateOptions {
        validators: Validators::default(),
        ..env.opts()
    };
    let report = env.update_with(&[t], &opts).unwrap();
    assert_refused_matches(report.outcome(t).unwrap(), |e| {
        matches!(e, UpdateError::ValidationFailed { .. })
    });
    assert_active_set_unchanged(&before, &env.snapshot(t));
}

#[test]
fn interrupted_switch_leaves_previous_set_active() {
    let env = Env::new();
    let a = install(&env, Days::hours(2));
    let before = env.snapshot(S);
    let b = env.publish(&env.release(S, Days::hours(1)));
    let report = env.update_with(&[S], &failing(&env, FailPoint::BeforeSwitch)).unwrap();
    assert_refused_matches(report.outcome(S).unwrap(), |e| matches!(e, UpdateError::Io { .. }));
    assert_active_set_unchanged(&before, &env.snapshot(S));
    assert!(
        !env.kind_state(S)["pending"].is_null(),
        "the crash left the pending record"
    );
    // The engine still opens the previous set.
    let open = prx_sd_updater::open_current(&env.data_dir(), &env.keys.keyring, S, &env.clock).unwrap();
    match open {
        OpenSet::Signed(set) => assert_eq!(set.serial.get(), a.serial),
        other => panic!("{other:?}"),
    }
    recover(&env);
    assert_active_set_unchanged(&before, &env.snapshot(S));
    let ks = env.kind_state(S);
    assert!(ks["pending"].is_null());
    assert_eq!(ks["current"], a.serial);
    assert!(
        !env.set_dirs(S).contains(&b.serial.to_string()),
        "abandoned set removed"
    );
    // The next run installs it normally.
    assert!(matches!(env.update(S), KindResult::Updated { .. }));
    assert_eq!(env.pointer(S), Some(b.serial.to_string()));
}

#[test]
fn crash_after_switch_before_state_commit_is_finished_on_recovery() {
    let env = Env::new();
    let a = install(&env, Days::hours(2));
    let b = env.publish(&env.release(S, Days::hours(1)));
    let _ = env.update_with(&[S], &failing(&env, FailPoint::AfterSwitch)).unwrap();
    assert_eq!(env.pointer(S), Some(b.serial.to_string()));
    assert_eq!(env.kind_state(S)["current"], a.serial);
    recover(&env);
    let ks = env.kind_state(S);
    assert!(ks["pending"].is_null());
    assert_eq!(ks["current"], b.serial);
    assert_eq!(ks["highest_accepted"], b.serial);
    assert_eq!(serials(&ks["kept"]), vec![a.serial]);
}

#[test]
fn crash_during_rollback_before_switch_keeps_target() {
    let env = Env::new();
    let a = install(&env, Days::hours(2));
    let b = install(&env, Days::hours(1));
    assert!(rollback(&env, false, Some(FailPoint::BeforeSwitch)).is_err());
    assert_eq!(env.pointer(S), Some(b.serial.to_string()));
    recover(&env);
    let ks = env.kind_state(S);
    assert!(ks["pending"].is_null());
    assert_eq!(ks["current"], b.serial);
    assert!(serials(&ks["kept"]).contains(&a.serial));
    assert!(serials(&ks["blocked"]).is_empty());
    assert!(env.set_dirs(S).contains(&a.serial.to_string()));
}

#[test]
fn crash_during_rollback_after_switch_keeps_block() {
    let env = Env::new();
    let a = install(&env, Days::hours(2));
    let b = install(&env, Days::hours(1));
    assert!(rollback(&env, false, Some(FailPoint::AfterSwitch)).is_err());
    assert_eq!(env.pointer(S), Some(a.serial.to_string()));
    recover(&env);
    let ks = env.kind_state(S);
    assert!(ks["pending"].is_null());
    assert_eq!(ks["current"], a.serial);
    assert_eq!(serials(&ks["blocked"]), vec![b.serial]);
    env.server.publish(&b);
    assert_refused(&env.update(S), &UpdateError::Blocked { serial: b.serial });
}

#[test]
fn crash_during_forced_reinstall_keeps_kept_set() {
    let env = Env::new();
    let a = install(&env, Days::hours(2));
    let b = install(&env, Days::hours(1));
    rollback(&env, false, None).unwrap();
    env.server.publish(&b);
    let opts = UpdateOptions {
        force: true,
        ..failing(&env, FailPoint::BeforeSwitch)
    };
    let _ = env.update_with(&[S], &opts).unwrap();
    assert_eq!(env.pointer(S), Some(a.serial.to_string()));
    recover(&env);
    let ks = env.kind_state(S);
    assert!(ks["pending"].is_null());
    assert_eq!(ks["current"], a.serial);
    assert!(serials(&ks["kept"]).contains(&b.serial));
    assert!(env.set_dirs(S).contains(&b.serial.to_string()), "the kept set survives");
}

#[test]
fn recovery_never_deletes_kept_or_previous_set() {
    let env = Env::new();
    let a = install(&env, Days::hours(3));
    let b = install(&env, Days::hours(2));
    env.publish(&env.release(S, Days::hours(1)));
    let _ = env.update_with(&[S], &failing(&env, FailPoint::BeforeSwitch)).unwrap();
    recover(&env);
    let dirs = env.set_dirs(S);
    assert!(dirs.contains(&a.serial.to_string()), "kept");
    assert!(dirs.contains(&b.serial.to_string()), "previous current");
    assert_eq!(env.pointer(S), Some(b.serial.to_string()));
}

#[test]
fn pointer_to_missing_set_falls_back_to_kept() {
    let env = Env::new();
    let a = install(&env, Days::hours(2));
    let b = install(&env, Days::hours(1));
    std::fs::remove_dir_all(env.kind_dir(S).join(b.serial.to_string())).unwrap();
    match prx_sd_updater::open_current(&env.data_dir(), &env.keys.keyring, S, &env.clock).unwrap() {
        OpenSet::Signed(set) => {
            assert_eq!(set.serial.get(), a.serial);
            assert!(
                set.warnings
                    .contains(&prx_sd_updater::Warning::SetUnverified { kind: S })
            );
        }
        other => panic!("{other:?}"),
    }
    let warnings = prx_sd_updater::recover(&env.data_dir(), &env.keys.keyring, &env.clock).unwrap();
    assert!(warnings.contains(&prx_sd_updater::Warning::SetUnverified { kind: S }));
    assert_eq!(env.pointer(S), Some(a.serial.to_string()));
    assert_eq!(env.kind_state(S)["current"], a.serial);
}

#[test]
fn pointer_file_strict_parse() {
    let env = Env::new();
    let a = install(&env, Days::hours(2));
    let b = install(&env, Days::hours(1));
    let pointer = env.kind_dir(S).join("current");
    for bad in [
        format!("{}", b.serial),
        format!("{}\r\n", b.serial),
        format!(" {}\n", b.serial),
        format!("{}\n\n", b.serial),
        format!("0{}\n", b.serial),
    ] {
        std::fs::write(&pointer, bad.as_bytes()).unwrap();
        match prx_sd_updater::open_current(&env.data_dir(), &env.keys.keyring, S, &env.clock).unwrap() {
            OpenSet::Signed(set) => {
                assert_eq!(set.serial.get(), a.serial, "{bad:?}");
                assert!(
                    set.warnings
                        .contains(&prx_sd_updater::Warning::SetUnverified { kind: S })
                );
            }
            other => panic!("{bad:?}: {other:?}"),
        }
    }
    std::fs::write(&pointer, format!("{}\n", b.serial)).unwrap();
    match prx_sd_updater::open_current(&env.data_dir(), &env.keys.keyring, S, &env.clock).unwrap() {
        OpenSet::Signed(set) => {
            assert_eq!(set.serial.get(), b.serial);
            assert!(set.warnings.is_empty());
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn staging_leftover_is_removed_under_lock() {
    let env = Env::new();
    install(&env, Days::hours(2));
    let leftover = env.kind_dir(S).join(".staging-20261208000000-0123456789abcdef");
    std::fs::create_dir_all(leftover.join("tree/yara")).unwrap();
    std::fs::write(leftover.join("tree/yara/x.yar"), YARA_RULE).unwrap();
    // A reader does not touch it.
    let _ = prx_sd_updater::open_current(&env.data_dir(), &env.keys.keyring, S, &env.clock).unwrap();
    assert!(leftover.exists());
    let _ = env.update_with(&[S], &env.opts()).unwrap();
    assert!(!leftover.exists());
}

#[test]
fn concurrent_update_is_busy() {
    let env = Env::new();
    install(&env, Days::hours(2));
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(env.data.join("sets/.lock"))
        .unwrap();
    lock.try_lock().unwrap();
    let before = env.snapshot(S);
    env.publish(&env.release(S, Days::hours(1)));
    assert_eq!(env.update_with(&[S], &env.opts()).unwrap_err(), UpdateError::Busy);
    assert_eq!(rollback(&env, false, None).unwrap_err(), UpdateError::Busy);
    assert_active_set_unchanged(&before, &env.snapshot(S));
    drop(lock);
    assert!(matches!(env.update(S), KindResult::Updated { .. }));
}

#[test]
fn keeps_current_and_two_previous_sets() {
    let env = Env::new();
    let built: Vec<Built> = (0..4).rev().map(|h| install(&env, Days::hours(h + 1))).collect();
    let dirs = env.set_dirs(S);
    let expected: Vec<String> = built[1..].iter().map(|b| b.serial.to_string()).collect();
    assert_eq!(dirs, expected);
    let ks = env.kind_state(S);
    assert_eq!(ks["current"], built[3].serial);
    assert_eq!(serials(&ks["kept"]).len(), 2);
}

#[test]
fn state_rebuild_keeps_floors_from_floor_json() {
    let env = Env::new();
    let b = env.release(S, Days::hours(2)).build_with(&env.keys.sig[1]);
    env.server.publish(&b);
    assert!(matches!(env.update(S), KindResult::Updated { .. }));
    std::fs::remove_file(env.data.join("sets/state.json")).unwrap();
    let before = env.snapshot(S);
    let old = env.release(S, Days::hours(1)).build_with(&env.keys.sig[0]);
    env.server.publish(&old);
    assert_refused(&env.update(S), &UpdateError::KeyRetired);
    assert_active_set_unchanged(&before, &env.snapshot(S));
    let ks = env.kind_state(S);
    assert_eq!(ks["current"], b.serial);
    assert_eq!(ks["epoch_floor"], 2);
    // An older serial under the same key is still a rollback.
    let older = env.release(S, Days::hours(3)).build_with(&env.keys.sig[1]);
    env.server.publish(&older);
    assert_refused_matches(&env.update(S), |e| matches!(e, UpdateError::Rollback { .. }));
}

#[test]
fn kept_set_failing_verification_is_replaced_on_reinstall() {
    let env = Env::new();
    let a = install(&env, Days::hours(2));
    let b = install(&env, Days::hours(1));
    rollback(&env, false, None).unwrap();
    // 7a raises the floor to epoch 2; the kept set's e1 signature no longer opens.
    env.server.publish(&a.resigned(&env.keys.sig[1]));
    assert!(matches!(env.update(S), KindResult::UpToDate { .. }));
    let resigned = b.resigned(&env.keys.sig[1]);
    env.server.publish(&resigned);
    let opts = UpdateOptions {
        force: true,
        ..env.opts()
    };
    let report = env.update_with(&[S], &opts).unwrap();
    assert!(
        matches!(report.outcome(S).unwrap(), KindResult::Updated { .. }),
        "{report:?}"
    );
    let set = env.kind_dir(S).join(b.serial.to_string());
    assert_eq!(std::fs::read(set.join("manifest.json.sig")).unwrap(), resigned.sig);
    match prx_sd_updater::open_current(&env.data_dir(), &env.keys.keyring, S, &env.clock).unwrap() {
        OpenSet::Signed(s) => assert_eq!((s.serial.get(), s.epoch), (b.serial, 2)),
        other => panic!("{other:?}"),
    }
    let leftovers: Vec<_> = std::fs::read_dir(env.kind_dir(S))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(".staging-"))
        .collect();
    assert!(leftovers.is_empty());
}
