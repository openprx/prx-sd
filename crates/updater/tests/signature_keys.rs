//! Signature, keys and epochs (P007-update-format 13.4, first group).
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
use prx_sd_crypto::Label;
use prx_sd_updater::{KindResult, Serial, SetKind, SigRefusal, UpdateError};

const S: SetKind = SetKind::Signatures;

fn serial(v: u64) -> Serial {
    Serial::new(v).unwrap()
}

#[test]
fn valid_release_installs_and_switches() {
    let env = Env::new();
    let b = env.publish(&env.release(S, Days::hours(1)));
    let result = env.update(S);
    assert_eq!(
        result,
        KindResult::Updated {
            serial: serial(b.serial),
            from: None
        }
    );
    assert_eq!(env.pointer(S), Some(b.serial.to_string()));
    let set = env.kind_dir(S).join(b.serial.to_string());
    for f in [
        "manifest.json",
        "manifest.json.sig",
        "index.json",
        "tree/yara/test/marker.yar",
    ] {
        assert!(set.join(f).is_file(), "{f}");
    }
    assert!(set.join("db").is_dir(), "the set database is built");
    assert_eq!(std::fs::read(set.join("manifest.json")).unwrap(), b.manifest);
    let ks = env.kind_state(S);
    assert_eq!(ks["current"], b.serial);
    assert_eq!(ks["highest_accepted"], b.serial);
    assert_eq!(ks["epoch_floor"], 1);
    assert!(ks["pending"].is_null());
    // No staging directory is left behind.
    let leftovers: Vec<_> = std::fs::read_dir(env.kind_dir(S))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with(".staging-"))
        .collect();
    assert!(leftovers.is_empty());
}

fn refused_after_install(env: &Env, change: impl FnOnce(&Env, &Built)) -> (Snapshot, KindResult) {
    env.publish(&env.release(S, Days::hours(2)));
    assert!(matches!(env.update(S), KindResult::Updated { .. }));
    let before = env.snapshot(S);
    let next = env.release(S, Days::hours(1)).build_with(&env.keys.sig[0]);
    env.server.publish(&next);
    change(env, &next);
    let result = env.update(S);
    assert_active_set_unchanged(&before, &env.snapshot(S));
    (before, result)
}

fn set_sig(env: &Env, b: &Built, sig: Vec<u8>) {
    env.server.set(
        &format!("/v1/tags/{}/{}.manifest.json.sig", b.tag, b.kind),
        Route::Body(200, sig),
    );
}

#[test]
fn missing_signature_file_changes_nothing() {
    let env = Env::new();
    let (_, r) = refused_after_install(&env, |env, b| {
        env.server
            .remove(&format!("/v1/tags/{}/{}.manifest.json.sig", b.tag, b.kind));
    });
    assert_refused(
        &r,
        &UpdateError::SignatureRefused {
            reason: SigRefusal::Malformed,
        },
    );
}

#[test]
fn bad_signature_changes_nothing() {
    let env = Env::new();
    let (_, r) = refused_after_install(&env, |env, b| {
        let mut tampered = b.manifest.clone();
        let pos = tampered.iter().position(|&c| c == b'0').unwrap();
        tampered[pos] = b'1';
        let sig_for_other = sign_file(&env.keys.sig[0], Label::SignaturesManifest, &tampered);
        set_sig(env, b, sig_for_other);
    });
    assert_refused(
        &r,
        &UpdateError::SignatureRefused {
            reason: SigRefusal::BadSignature,
        },
    );
    // The pair was fetched once more before the error was reported.
    let sig_fetches = env.server.paths().iter().filter(|p| p.ends_with(".sig")).count();
    assert!(
        sig_fetches >= 3,
        "first install, the bad pair, and its one retry: {sig_fetches}"
    );
}

#[test]
fn unknown_key_id_is_refused() {
    let env = Env::new();
    let (_, r) = refused_after_install(&env, |env, b| {
        set_sig(
            env,
            b,
            sign_file(&env.keys.unpinned, Label::SignaturesManifest, &b.manifest),
        );
    });
    assert_refused(
        &r,
        &UpdateError::SignatureRefused {
            reason: SigRefusal::KeyNotPinned,
        },
    );
}

#[test]
fn key_of_other_role_is_refused() {
    let env = Env::new();
    let (_, r) = refused_after_install(&env, |env, b| {
        set_sig(
            env,
            b,
            sign_file(&env.keys.releases, Label::SignaturesManifest, &b.manifest),
        );
    });
    assert_refused(
        &r,
        &UpdateError::SignatureRefused {
            reason: SigRefusal::RoleMismatch,
        },
    );
}

#[test]
fn label_mismatch_is_refused() {
    let env = Env::new();
    let (_, r) = refused_after_install(&env, |env, b| {
        set_sig(env, b, sign_file(&env.keys.sig[0], Label::ModelManifest, &b.manifest));
    });
    assert_refused(
        &r,
        &UpdateError::SignatureRefused {
            reason: SigRefusal::LabelMismatch,
        },
    );
}

#[test]
fn trust_data_signed_with_signatures_key_is_refused() {
    let env = Env::new();
    let b = env
        .release(SetKind::TrustData, Days::hours(1))
        .build_with(&env.keys.sig[0]);
    env.server.publish(&b);
    let r = env.update(SetKind::TrustData);
    assert_refused(
        &r,
        &UpdateError::SignatureRefused {
            reason: SigRefusal::RoleMismatch,
        },
    );
    assert_eq!(env.pointer(SetKind::TrustData), None);
}

#[test]
fn sig_file_over_4_kib_is_refused() {
    let env = Env::new();
    let (_, r) = refused_after_install(&env, |env, b| {
        let mut big = b.sig.clone();
        big.truncate(big.len() - 1);
        big.extend(std::iter::repeat_n(b' ', 4097));
        big.push(b'}');
        set_sig(env, b, big);
    });
    assert_refused(
        &r,
        &UpdateError::SignatureRefused {
            reason: SigRefusal::Malformed,
        },
    );
}

#[test]
fn manifest_over_cap_is_refused() {
    let env = Env::new();
    let (_, r) = refused_after_install(&env, |env, b| {
        let mut big = b.manifest.clone();
        big.extend(std::iter::repeat_n(b' ', 1024 * 1024));
        env.server.set(
            &format!("/v1/tags/{}/{}.manifest.json", b.tag, b.kind),
            Route::Body(200, big),
        );
    });
    assert_refused(&r, &UpdateError::ManifestTooLarge);
}

#[test]
fn signature_fetched_from_manifest_tag() {
    let env = Env::new();
    let b = env.publish(&env.release(S, Days::hours(1)));
    // A newer publication's signature at the untagged path must never be used.
    env.server.set(
        "/v1/signatures.manifest.json.sig",
        Route::Body(200, b"not a signature".to_vec()),
    );
    assert!(matches!(env.update(S), KindResult::Updated { .. }));
    let paths = env.server.paths();
    assert!(paths.contains(&format!("/v1/tags/{}/signatures.manifest.json.sig", b.tag)));
    assert!(!paths.contains(&"/v1/signatures.manifest.json.sig".to_string()));
}

#[test]
fn next_key_signed_set_raises_kind_epoch_floor() {
    let env = Env::new();
    env.publish(&env.release(S, Days::hours(2)));
    env.update(S);
    let next = env.release(S, Days::hours(1)).build_with(&env.keys.sig[1]);
    env.server.publish(&next);
    assert!(matches!(env.update(S), KindResult::Updated { .. }));
    assert_eq!(env.kind_state(S)["epoch_floor"], 2);
    assert_eq!(env.kind_state(S)["current_epoch"], 2);
}

#[test]
fn lower_epoch_manifest_is_key_retired_for_that_kind() {
    let env = Env::new();
    let first = env.release(S, Days::hours(3)).build_with(&env.keys.sig[1]);
    env.server.publish(&first);
    env.update(S);
    let before = env.snapshot(S);
    let old_key = env.release(S, Days::hours(1)).build_with(&env.keys.sig[0]);
    env.server.publish(&old_key);
    assert_refused(&env.update(S), &UpdateError::KeyRetired);
    assert_active_set_unchanged(&before, &env.snapshot(S));
    // Another kind of the same role keeps its own floor: models signed by
    // epoch 1 still install.
    env.publish(&env.release(SetKind::Models, Days::hours(1)));
    assert!(matches!(env.update(SetKind::Models), KindResult::Updated { .. }));
}

#[test]
fn epoch_advance_resets_serial_floor_per_kind() {
    let env = Env::new();
    // A far-future but accepted serial (23 h ahead) poisons the floor.
    let poisoned = env.release(S, -Days::hours(23)).build_with(&env.keys.sig[0]);
    env.server.publish(&poisoned);
    assert!(matches!(env.update(S), KindResult::Updated { .. }));
    let older = env.release(S, Days::hours(1)).build_with(&env.keys.sig[0]);
    env.server.publish(&older);
    assert_refused_matches(&env.update(S), |e| matches!(e, UpdateError::Rollback { .. }));
    // The same content under the next key is an epoch advance and installs.
    let advanced = env.release(S, Days::hours(1)).build_with(&env.keys.sig[1]);
    env.server.publish(&advanced);
    assert!(matches!(env.update(S), KindResult::Updated { .. }));
    assert_eq!(env.kind_state(S)["highest_accepted"], advanced.serial);
}

#[test]
fn models_poisoned_serial_reset_by_its_own_epoch_advance() {
    let env = Env::new();
    let m = SetKind::Models;
    let poisoned = env.release(m, -Days::hours(23)).build_with(&env.keys.sig[0]);
    env.server.publish(&poisoned);
    env.update(m);
    env.publish(&env.release(S, Days::hours(1)));
    env.update(S);
    let fresh = env.release(m, Days::hours(1)).build_with(&env.keys.sig[1]);
    env.server.publish(&fresh);
    assert!(matches!(env.update(m), KindResult::Updated { .. }));
    assert_eq!(env.kind_state(m)["highest_accepted"], fresh.serial);
    assert_eq!(env.kind_state(m)["epoch_floor"], 2);
    // The signatures kind is untouched by the models advance.
    assert_eq!(env.kind_state(S)["epoch_floor"], 1);
}

#[test]
fn role_floor_waits_for_both_signatures_kinds() {
    let env = Env::new();
    env.publish(&env.release(S, Days::hours(2)));
    env.publish(&env.release(SetKind::Models, Days::hours(2)));
    env.update_with(&[S, SetKind::Models], &env.opts()).unwrap();
    let next = env.release(S, Days::hours(1)).build_with(&env.keys.sig[1]);
    env.server.publish(&next);
    env.update(S);
    let floors = prx_sd_updater::role_floors(&env.data_dir(), &env.keys.keyring, &env.clock).unwrap();
    assert_eq!(floors.signatures, Some(1), "models is still on epoch 1");
    let next_models = env
        .release(SetKind::Models, Days::hours(1))
        .build_with(&env.keys.sig[1]);
    env.server.publish(&next_models);
    env.update(SetKind::Models);
    let floors = prx_sd_updater::role_floors(&env.data_dir(), &env.keys.keyring, &env.clock).unwrap();
    assert_eq!(floors.signatures, Some(2));
    let for_use = env.keys.keyring.for_use(crypto(), &floors).unwrap();
    let old_id = crypto().key_id(&env.keys.sig[0].public_key()).unwrap();
    assert_eq!(
        for_use.pinned().role_of(old_id.as_bytes()),
        None,
        "epoch 1 retired for consumers"
    );
    assert_eq!(for_use.len(), env.keys.keyring.len() - 1);
}

#[test]
fn resigned_unchanged_manifest_replaces_sig_and_raises_floor() {
    let env = Env::new();
    let b = env.publish(&env.release(S, Days::hours(1)));
    env.update(S);
    let resigned = b.resigned(&env.keys.sig[1]);
    env.server.publish(&resigned);
    let before = env.snapshot(S);
    assert_eq!(
        env.update(S),
        KindResult::UpToDate {
            serial: serial(b.serial)
        }
    );
    let set = env.kind_dir(S).join(b.serial.to_string());
    assert_eq!(std::fs::read(set.join("manifest.json.sig")).unwrap(), resigned.sig);
    assert_eq!(std::fs::read(set.join("manifest.json")).unwrap(), b.manifest);
    assert_eq!(env.kind_state(S)["epoch_floor"], 2);
    assert_eq!(env.kind_state(S)["current_epoch"], 2);
    // Only the signature file changed.
    let after = env.snapshot(S);
    let changed: Vec<_> = before
        .files
        .iter()
        .filter(|(k, v)| after.files.get(*k) != Some(*v))
        .map(|(k, _)| k.clone())
        .collect();
    assert_eq!(changed, vec!["manifest.json.sig".to_string()]);
    // The old key is now retired for this kind.
    let old = env.release(S, Days::minutes(30)).build_with(&env.keys.sig[0]);
    env.server.publish(&old);
    assert_refused(&env.update(S), &UpdateError::KeyRetired);
}

#[test]
fn resigned_expired_manifest_is_refused_before_7a() {
    let env = Env::new();
    let b = env.publish(&env.release(S, Days::hours(1)));
    env.update(S);
    env.clock.advance(Days::days(15));
    env.server.publish(&b.resigned(&env.keys.sig[1]));
    let before = env.snapshot(S);
    assert_refused(&env.update(S), &UpdateError::Expired);
    assert_active_set_unchanged(&before, &env.snapshot(S));
    assert_eq!(env.kind_state(S)["epoch_floor"], 1);
}

#[test]
fn epoch_advance_installs_fresh_manifest_over_identical_bundle() {
    let env = Env::new();
    let r = env.release(S, Days::hours(2));
    let b = r.build_with(&env.keys.sig[0]);
    env.server.publish(&b);
    env.update(S);
    // Revocation: a fresh manifest with a new serial over the same content.
    env.clock.advance(Days::days(20));
    let mut fresh = env.release(S, Days::hours(1));
    fresh.files.clone_from(&r.files);
    let fb = fresh.build_with(&env.keys.sig[1]);
    env.server.publish(&fb);
    assert!(matches!(env.update(S), KindResult::Updated { .. }));
    assert_eq!(env.kind_state(S)["epoch_floor"], 2);
    assert_eq!(env.kind_state(S)["highest_accepted"], fb.serial);
}

#[test]
fn compiled_keys_refuse_every_signature_until_the_ceremony() {
    // The compiled table is empty until P007-2: fail closed.
    let env = Env::new();
    env.publish(&env.release(S, Days::hours(1)));
    let compiled = prx_sd_updater::keys::compiled(crypto()).unwrap();
    assert!(compiled.is_empty());
    let report = prx_sd_updater::update(
        &env.data_dir(),
        &compiled,
        &env.source(),
        &env.client(),
        &[S],
        &env.opts(),
        &|_| {},
    )
    .unwrap();
    assert_refused(
        report.outcome(S).unwrap(),
        &UpdateError::SignatureRefused {
            reason: SigRefusal::KeyNotPinned,
        },
    );
}
