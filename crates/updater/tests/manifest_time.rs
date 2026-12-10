//! Manifest and time checks (P007-update-format 13.4, second group).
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
use prx_sd_updater::{KindResult, Serial, SetKind, UpdateError, UpdateOptions, Warning};
use serde_json::json;

const S: SetKind = SetKind::Signatures;

fn serial(v: u64) -> Serial {
    Serial::new(v).unwrap()
}

/// Installs a first release created two hours ago and returns the snapshot.
fn installed(env: &Env) -> (Built, Snapshot) {
    let b = env.publish(&env.release(S, Days::hours(2)));
    assert!(matches!(env.update(S), KindResult::Updated { .. }));
    (b, env.snapshot(S))
}

/// Publishes `r` signed with the epoch-1 key, runs, and checks that the
/// active set did not change.
fn offer(env: &Env, before: &Snapshot, b: &Built) -> KindResult {
    env.server.publish(b);
    let result = env.update(S);
    assert_active_set_unchanged(before, &env.snapshot(S));
    result
}

fn time_floor(env: &Env, kind: SetKind) -> chrono::DateTime<chrono::Utc> {
    time(env.kind_state(kind)["time_floor"]["value"].as_str().unwrap())
}

#[test]
fn manifest_of_other_kind_is_refused() {
    let env = Env::new();
    let (_, before) = installed(&env);
    let models = env
        .release(SetKind::Models, Days::hours(1))
        .build_with(&env.keys.sig[0]);
    env.server.publish_as(&models, S);
    let result = env.update(S);
    assert_active_set_unchanged(&before, &env.snapshot(S));
    assert_refused(&result, &UpdateError::KindMismatch);
}

#[test]
fn unknown_manifest_field_is_refused() {
    let env = Env::new();
    let (_, before) = installed(&env);
    let b = env
        .release(S, Days::hours(1))
        .patch(|m| {
            m["extra"] = json!(1);
        })
        .build_with(&env.keys.sig[0]);
    assert_refused_matches(&offer(&env, &before, &b), |e| {
        matches!(e, UpdateError::ManifestInvalid { .. })
    });
}

#[test]
fn duplicate_json_key_is_refused() {
    let env = Env::new();
    let (_, before) = installed(&env);
    let b = env.release(S, Days::hours(1)).build_with(&env.keys.sig[0]);
    let mut dup = b"{\"product\":\"prx-sd\",".to_vec();
    dup.extend_from_slice(&b.manifest[1..]);
    let b = b.remanifest(dup, &env.keys.sig[0]);
    assert_refused_matches(&offer(&env, &before, &b), |e| {
        matches!(e, UpdateError::ManifestInvalid { .. })
    });
}

#[test]
fn asset_name_not_derived_from_serial_is_refused() {
    let env = Env::new();
    let (_, before) = installed(&env);
    let b = env
        .release(S, Days::hours(1))
        .patch(|m| {
            m["full"]["name"] = json!("signatures-latest.full.tar.zst");
        })
        .build_with(&env.keys.sig[0]);
    assert_refused_matches(&offer(&env, &before, &b), |e| {
        matches!(e, UpdateError::ManifestInvalid { .. })
    });
}

#[test]
fn expired_manifest_is_refused() {
    let env = Env::new();
    let (_, before) = installed(&env);
    let mut r = env.release(S, Days::days(15));
    r.expires = env.clock.get() - Days::hours(1);
    // Older than the installed set, but the time check comes first.
    let b = r.build_with(&env.keys.sig[0]);
    assert_refused(&offer(&env, &before, &b), &UpdateError::Expired);
}

#[test]
fn expired_manifest_refused_with_clock_set_back() {
    let env = Env::new();
    let (_, before) = installed(&env);
    let start = env.clock.get();
    let mut r = Release::new(S, start - Days::days(16));
    r.expires = start - Days::days(2);
    let b = r.build_with(&env.keys.sig[0]);
    // By the wall clock the manifest is valid; by the time floor it is not.
    env.clock.set(start - Days::days(10));
    assert_refused(&offer(&env, &before, &b), &UpdateError::Expired);
}

#[test]
fn manifest_created_in_future_is_refused() {
    let env = Env::new();
    let (_, before) = installed(&env);
    let b = env.release(S, -Days::hours(25)).build_with(&env.keys.sig[0]);
    assert_refused(&offer(&env, &before, &b), &UpdateError::NotYetValid);
}

#[test]
fn serial_not_matching_created_is_refused() {
    let env = Env::new();
    let (_, before) = installed(&env);
    let r = env.release(S, Days::hours(1));
    let created = serial_of(r.created);
    let b = r
        .patch(move |m| {
            m["serial"] = json!(created + 1);
            m["index"]["name"] = json!(format!("signatures-{}.index.json.zst", created + 1));
            m["full"]["name"] = json!(format!("signatures-{}.full.tar.zst", created + 1));
        })
        .build_with(&env.keys.sig[0]);
    assert_refused_matches(&offer(&env, &before, &b), |e| {
        matches!(e, UpdateError::ManifestInvalid { .. })
    });
}

#[test]
fn lifetime_over_kind_cap_is_refused() {
    let env = Env::new();
    let (_, before) = installed(&env);
    let mut r = env.release(S, Days::hours(1));
    r.expires = r.created + Days::days(31);
    let b = r.build_with(&env.keys.sig[0]);
    assert_refused_matches(&offer(&env, &before, &b), |e| {
        matches!(e, UpdateError::ManifestInvalid { .. })
    });
}

#[test]
fn older_version_is_refused() {
    let env = Env::new();
    let (installed_b, before) = installed(&env);
    let b = env.release(S, Days::hours(3)).build_with(&env.keys.sig[0]);
    assert_refused(
        &offer(&env, &before, &b),
        &UpdateError::Rollback {
            offered: b.serial,
            highest: installed_b.serial,
        },
    );
}

#[test]
fn same_serial_other_digest_is_refused() {
    let env = Env::new();
    let (installed_b, before) = installed(&env);
    let mut r = Release::new(S, env.clock.get() - Days::hours(2));
    r.files.insert("ioc/extra.txt".into(), b"198.51.100.7\n".to_vec());
    let b = r.build_with(&env.keys.sig[0]);
    assert_eq!(b.serial, installed_b.serial);
    assert_refused(&offer(&env, &before, &b), &UpdateError::SerialReuse);
}

#[test]
fn same_serial_same_digest_is_up_to_date() {
    let env = Env::new();
    let (b, before) = installed(&env);
    let result = offer(&env, &before, &b);
    assert_eq!(
        result,
        KindResult::UpToDate {
            serial: serial(b.serial)
        }
    );
}

#[test]
fn min_client_above_current_is_refused() {
    let env = Env::new();
    let (_, before) = installed(&env);
    let mut r = env.release(S, Days::hours(1));
    r.min_client = "9.0.0".into();
    let b = r.build_with(&env.keys.sig[0]);
    assert_refused(
        &offer(&env, &before, &b),
        &UpdateError::ClientTooOld {
            min_client: "9.0.0".into(),
        },
    );
}

#[test]
fn check_only_changes_nothing() {
    let env = Env::new();
    let (first, before) = installed(&env);
    let b = env.publish(&env.release(S, Days::hours(1)));
    let state_before = env.kind_state(S);
    let opts = UpdateOptions {
        check_only: true,
        ..env.opts()
    };
    let report = env.update_with(&[S], &opts).unwrap();
    assert_eq!(
        report.outcome(S).unwrap(),
        &KindResult::UpdateAvailable {
            serial: serial(b.serial),
            from: Some(serial(first.serial))
        }
    );
    assert_active_set_unchanged(&before, &env.snapshot(S));
    let state_after = env.kind_state(S);
    for field in [
        "current",
        "highest_accepted",
        "epoch_floor",
        "time_floor",
        "kept",
        "blocked",
    ] {
        assert_eq!(state_before[field], state_after[field], "{field}");
    }
    assert!(!env.server.paths().iter().any(|p| p.contains(&b.full_name)));
}

#[test]
fn clock_far_behind_time_floor_raises_clock_skew() {
    let env = Env::new();
    let (b, before) = installed(&env);
    env.clock.advance(-Days::days(3));
    let report = env.update_with(&[S], &env.opts()).unwrap();
    assert!(report.warnings.contains(&Warning::ClockSkew), "{report:?}");
    assert_active_set_unchanged(&before, &env.snapshot(S));
    let _ = b;
}

#[test]
fn time_floor_cannot_ratchet_past_wall_clock() {
    let env = Env::new();
    let wall = env.clock.get();
    let first = Release::new(S, wall + Days::hours(23)).build_with(&env.keys.sig[0]);
    env.server.publish(&first);
    assert!(matches!(env.update(S), KindResult::Updated { .. }));
    assert!(time_floor(&env, S) <= wall);
    let before = env.snapshot(S);
    let next = Release::new(S, wall + Days::hours(46)).build_with(&env.keys.sig[0]);
    assert_refused(&offer(&env, &before, &next), &UpdateError::NotYetValid);
    assert!(time_floor(&env, S) <= wall);
}

#[test]
fn forward_clock_once_does_not_freeze_updates() {
    let env = Env::new();
    let real = env.clock.get();
    env.publish(&Release::new(S, real - Days::hours(2)));
    env.clock.set(real + Days::days(365));
    // A year ahead every legitimate manifest has expired: refused, nothing
    // is raised by the wall clock.
    assert_refused(&env.update(S), &UpdateError::Expired);
    env.clock.set(real);
    assert!(matches!(env.update(S), KindResult::Updated { .. }));
    assert!(time_floor(&env, S) <= real);
    env.clock.set(real + Days::days(365));
    let _ = env.update_with(&[S], &env.opts()).unwrap();
    env.clock.set(real + Days::hours(1));
    env.publish(&Release::new(S, real));
    assert!(matches!(env.update(S), KindResult::Updated { .. }));
}

#[test]
fn not_yet_valid_uses_wall_clock_not_time_floor() {
    let env = Env::new();
    let (_, before) = installed(&env);
    let start = env.clock.get();
    env.clock.set(start - Days::days(2));
    // Within 24 h of the time floor but more than 24 h ahead of the wall clock.
    let b = Release::new(S, start - Days::hours(1)).build_with(&env.keys.sig[0]);
    assert_refused(&offer(&env, &before, &b), &UpdateError::NotYetValid);
}

#[test]
fn last_success_does_not_raise_time_floor() {
    let env = Env::new();
    let r = env.release(S, Days::days(5));
    let b = env.publish(&r);
    env.update(S);
    let floor = time_floor(&env, S);
    assert_eq!(floor, r.created);
    env.clock.advance(Days::days(3));
    assert_eq!(
        env.update(S),
        KindResult::UpToDate {
            serial: serial(b.serial)
        }
    );
    assert_eq!(time_floor(&env, S), floor);
    assert!(env.kind_state(S)["last_success"].is_string());
}

#[test]
fn forward_clock_plus_stolen_key_floor_reset_by_epoch_advance() {
    let env = Env::new();
    let real = env.clock.get();
    env.clock.set(real + Days::days(3650));
    let stolen = Release::new(S, real + Days::days(3650) - Days::hours(1)).build_with(&env.keys.sig[0]);
    env.server.publish(&stolen);
    assert!(matches!(env.update(S), KindResult::Updated { .. }));
    env.clock.set(real);
    let fresh = Release::new(S, real - Days::hours(1)).build_with(&env.keys.sig[1]);
    env.server.publish(&fresh);
    assert!(matches!(env.update(S), KindResult::Updated { .. }));
    assert!(time_floor(&env, S) <= real);
    assert_eq!(env.kind_state(S)["highest_accepted"], fresh.serial);
    assert_eq!(env.kind_state(S)["time_floor"]["epoch"], 2);
}

#[test]
fn resigned_epoch_advance_resets_serial_floor() {
    let env = Env::new();
    let a = env.publish(&env.release(S, Days::hours(3)));
    env.update(S);
    let poisoned = env.release(S, -Days::hours(23)).build_with(&env.keys.sig[0]);
    env.server.publish(&poisoned);
    assert!(matches!(env.update(S), KindResult::Updated { .. }));
    let rolled = prx_sd_updater::rollback(
        &env.data_dir(),
        &env.keys.keyring,
        S,
        &prx_sd_updater::RollbackOptions {
            clock: &env.clock,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(matches!(rolled.result, KindResult::RolledBack { .. }));
    // The publisher re-signs the current set with e + 1 (7a).
    env.server.publish(&a.resigned(&env.keys.sig[1]));
    assert_eq!(
        env.update(S),
        KindResult::UpToDate {
            serial: serial(a.serial)
        }
    );
    assert_eq!(env.kind_state(S)["highest_accepted"], a.serial);
    let next = env.release(S, Days::hours(1)).build_with(&env.keys.sig[1]);
    env.server.publish(&next);
    assert!(matches!(env.update(S), KindResult::Updated { .. }));
}

#[test]
fn state_rebuild_recovers_time_floor_per_kind() {
    let env = Env::new();
    let r = env.release(S, Days::hours(2));
    env.publish(&r);
    env.update(S);
    let m = env.release(SetKind::Models, Days::hours(5));
    env.publish(&m);
    env.update(SetKind::Models);
    std::fs::remove_file(env.data.join("sets/state.json")).unwrap();
    let before = env.snapshot(S);
    // Rebuilt from floor.json: a manifest that expired before the floor is
    // still refused with the clock set back.
    let start = env.clock.get();
    let mut old = Release::new(S, start - Days::days(16));
    old.expires = start - Days::days(2);
    env.clock.set(start - Days::days(10));
    assert_refused(
        &offer(&env, &before, &old.build_with(&env.keys.sig[0])),
        &UpdateError::Expired,
    );
    assert_eq!(time_floor(&env, S), r.created);
    assert_eq!(time_floor(&env, SetKind::Models), m.created);
}

#[test]
fn expiry_check_ignores_other_role_time_floor() {
    let env = Env::new();
    let start = env.clock.get();
    env.publish(&env.release(SetKind::TrustData, Days::hours(1)));
    assert!(matches!(env.update(SetKind::TrustData), KindResult::Updated { .. }));
    env.clock.set(start - Days::days(10));
    let mut r = Release::new(S, start - Days::days(20));
    r.expires = start - Days::days(6);
    env.server.publish(&r.build_with(&env.keys.sig[0]));
    assert!(matches!(env.update(S), KindResult::Updated { .. }));
}

#[test]
fn missing_kind_after_first_accept_raises_source_missing() {
    let env = Env::new();
    let m = SetKind::Models;
    assert_eq!(env.update(m), KindResult::Unavailable);
    env.publish(&env.release(m, Days::hours(1)));
    assert!(matches!(env.update(m), KindResult::Updated { .. }));
    let before = env.snapshot(m);
    env.server.remove("/v1/models.manifest.json");
    assert_refused(&env.update(m), &UpdateError::SourceMissingKind { kind: m });
    assert_active_set_unchanged(&before, &env.snapshot(m));
}
