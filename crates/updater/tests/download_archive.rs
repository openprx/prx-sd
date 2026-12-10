//! Download, index and archive checks (P007-update-format 13.4, third
//! group). Every fixture is inert.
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
    clippy::missing_const_for_fn,
    clippy::byte_char_slices,
    clippy::disallowed_methods,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use chrono::Duration as Days;
use common::*;
use prx_sd_updater::{KindResult, SetKind, TestHooks, UpdateError, UpdateOptions};
use serde_json::{Value, json};

const S: SetKind = SetKind::Signatures;

fn installed(env: &Env) -> Snapshot {
    env.publish(&env.release(S, Days::hours(2)));
    assert!(matches!(env.update(S), KindResult::Updated { .. }));
    env.snapshot(S)
}

fn offer(env: &Env, before: &Snapshot, b: &Built) -> KindResult {
    env.server.publish(b);
    let result = env.update(S);
    assert_active_set_unchanged(before, &env.snapshot(S));
    let staging: Vec<_> = std::fs::read_dir(env.kind_dir(S))
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(".staging-"))
        .collect();
    assert!(staging.is_empty(), "staging left behind: {staging:?}");
    result
}

fn serve_bundle(env: &Env, b: &Built, bytes: Vec<u8>) {
    env.server.set(
        &format!("/v1/assets/{}/{}", b.tag, b.full_name),
        Route::Body(200, bytes),
    );
}

fn is_asset_mismatch(e: &UpdateError) -> bool {
    *e == UpdateError::AssetMismatch
}

fn is_index_invalid(e: &UpdateError) -> bool {
    *e == UpdateError::IndexInvalid
}

fn is_entry_refused(e: &UpdateError) -> bool {
    matches!(e, UpdateError::ArchiveEntryRefused { .. })
}

#[test]
fn oversized_download_is_refused() {
    let env = Env::new();
    let before = installed(&env);
    let b = env.release(S, Days::hours(1)).build_with(&env.keys.sig[0]);
    env.server.publish(&b);
    let mut big = b.bundle.clone();
    big.extend(std::iter::repeat_n(0u8, 4096));
    serve_bundle(&env, &b, big);
    assert_refused_matches(&env.update(S), is_asset_mismatch);
    assert_active_set_unchanged(&before, &env.snapshot(S));
    // A declared size over the kind cap is refused before any download.
    let huge = env
        .release(S, Days::minutes(30))
        .patch(|m| {
            m["full"]["size"] = json!(10u64 << 30);
        })
        .build_with(&env.keys.sig[0]);
    assert_refused_matches(&offer(&env, &before, &huge), |e| {
        matches!(e, UpdateError::ManifestInvalid { .. })
    });
}

#[test]
fn short_download_is_refused() {
    let env = Env::new();
    let before = installed(&env);
    let b = env.release(S, Days::hours(1)).build_with(&env.keys.sig[0]);
    env.server.publish(&b);
    serve_bundle(&env, &b, b.bundle[..b.bundle.len() - 10].to_vec());
    assert_refused_matches(&env.update(S), is_asset_mismatch);
    assert_active_set_unchanged(&before, &env.snapshot(S));
}

#[test]
fn hash_mismatch_changes_nothing() {
    let env = Env::new();
    let before = installed(&env);
    let b = env.release(S, Days::hours(1)).build_with(&env.keys.sig[0]);
    env.server.publish(&b);
    let mut bad = b.bundle.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0xff;
    serve_bundle(&env, &b, bad);
    assert_refused_matches(&env.update(S), is_asset_mismatch);
    assert_active_set_unchanged(&before, &env.snapshot(S));
}

#[test]
fn bundle_not_decompressed_before_hash_match() {
    let env = Env::new();
    let before = installed(&env);
    let b = env.release(S, Days::hours(1)).build_with(&env.keys.sig[0]);
    env.server.publish(&b);
    // Same length, not a zstd frame at all.
    serve_bundle(&env, &b, vec![0xAA; b.bundle.len()]);
    assert_refused(&env.update(S), &UpdateError::AssetMismatch);
    assert_active_set_unchanged(&before, &env.snapshot(S));
}

#[test]
fn insufficient_space_is_refused_before_download() {
    let env = Env::new();
    let before = installed(&env);
    let b = env.release(S, Days::hours(1)).build_with(&env.keys.sig[0]);
    env.server.publish(&b);
    let opts = UpdateOptions {
        hooks: TestHooks {
            free_space: Some(16),
            ..TestHooks::default()
        },
        ..env.opts()
    };
    let report = env.update_with(&[S], &opts).unwrap();
    assert_refused(report.outcome(S).unwrap(), &UpdateError::InsufficientSpace);
    assert_active_set_unchanged(&before, &env.snapshot(S));
    let paths = env.server.paths();
    assert!(
        !paths
            .iter()
            .any(|p| p.ends_with(&b.index_name) || p.ends_with(&b.full_name))
    );
}

#[test]
fn index_digest_mismatch_is_refused() {
    let env = Env::new();
    let before = installed(&env);
    let b = env
        .release(S, Days::hours(1))
        .patch(|m| {
            m["index"]["digest"] = json!("11".repeat(32));
        })
        .build_with(&env.keys.sig[0]);
    assert_refused_matches(&offer(&env, &before, &b), is_index_invalid);
}

fn with_index(env: &Env, change: impl Fn(&mut Vec<Value>)) -> Built {
    let mut r = env.release(S, Days::hours(1));
    let mut index = r.index_value();
    change(index["files"].as_array_mut().unwrap());
    r.index_json = Some(serde_json::to_vec(&index).unwrap());
    r.build_with(&env.keys.sig[0])
}

#[test]
fn index_unsorted_or_duplicate_paths_is_refused() {
    let env = Env::new();
    let before = installed(&env);
    let unsorted = with_index(&env, |files| files.reverse());
    assert_refused_matches(&offer(&env, &before, &unsorted), is_index_invalid);
    let duplicate = with_index(&env, |files| {
        let first = files[0].clone();
        files.insert(0, first);
    });
    assert_refused_matches(&offer(&env, &before, &duplicate), is_index_invalid);
}

fn release_with_files(env: &Env, ago: Days, files: &[(&str, &[u8])]) -> Built {
    let mut r = env.release(S, ago);
    for (p, d) in files {
        r.files.insert((*p).to_string(), d.to_vec());
    }
    r.build_with(&env.keys.sig[0])
}

#[test]
fn index_case_colliding_paths_is_refused() {
    let env = Env::new();
    let before = installed(&env);
    let b = release_with_files(
        &env,
        Days::hours(1),
        &[("ioc/Extra.txt", b"192.0.2.9\n"), ("ioc/extra.txt", b"192.0.2.9\n")],
    );
    assert_refused_matches(&offer(&env, &before, &b), is_index_invalid);
    let dirs = release_with_files(
        &env,
        Days::minutes(50),
        &[
            ("yara/A/x.yar", YARA_RULE.as_bytes()),
            ("yara/a/x.yar", YARA_RULE.as_bytes()),
        ],
    );
    assert_refused_matches(&offer(&env, &before, &dirs), is_index_invalid);
}

#[test]
fn index_trailing_dot_component_is_refused() {
    let env = Env::new();
    let before = installed(&env);
    for (i, path) in ["yara/test./x.yar", "ioc/list.txt.", "ioc/list.txt "]
        .iter()
        .enumerate()
    {
        let b = release_with_files(&env, Days::minutes(50 - i as i64), &[(path, b"x\n")]);
        assert_refused_matches(&offer(&env, &before, &b), is_index_invalid);
    }
}

#[test]
fn index_file_and_directory_prefix_is_refused() {
    let env = Env::new();
    let before = installed(&env);
    let b = release_with_files(
        &env,
        Days::hours(1),
        &[("ioc/lists", b"x\n"), ("ioc/lists/a.txt", b"192.0.2.3\n")],
    );
    assert_refused_matches(&offer(&env, &before, &b), is_index_invalid);
}

#[test]
fn index_counts_differ_from_manifest_is_refused() {
    let env = Env::new();
    let before = installed(&env);
    let files = env
        .release(S, Days::hours(1))
        .patch(|m| {
            let n = m["index"]["files"].as_u64().unwrap();
            m["index"]["files"] = json!(n + 1);
        })
        .build_with(&env.keys.sig[0]);
    assert_refused_matches(&offer(&env, &before, &files), is_index_invalid);
    let size = env
        .release(S, Days::minutes(50))
        .patch(|m| {
            let n = m["index"]["unpacked_size"].as_u64().unwrap();
            m["index"]["unpacked_size"] = json!(n + 1);
        })
        .build_with(&env.keys.sig[0]);
    assert_refused_matches(&offer(&env, &before, &size), is_index_invalid);
}

/// A release whose tar holds the default files plus `extra` entries.
fn with_entries(env: &Env, ago: Days, extra: Vec<TarEntry>) -> Built {
    let mut r = env.release(S, ago);
    let mut entries: Vec<TarEntry> = r
        .files
        .iter()
        .map(|(p, d)| TarEntry::File(p.as_bytes().to_vec(), d.clone()))
        .collect();
    entries.extend(extra);
    r.entries = Some(entries);
    r.build_with(&env.keys.sig[0])
}

#[test]
fn tar_with_absolute_path_or_dotdot_or_link_is_refused() {
    let env = Env::new();
    let before = installed(&env);
    let cases = vec![
        TarEntry::File(b"/etc/prx-sd-test".to_vec(), b"x".to_vec()),
        TarEntry::File(b"yara/../../escape.yar".to_vec(), b"x".to_vec()),
        TarEntry::Raw(
            b"yara/test/link.yar".to_vec(),
            b'2',
            Vec::new(),
            b"/etc/passwd".to_vec(),
        ),
        TarEntry::Raw(
            b"yara/test/hard.yar".to_vec(),
            b'1',
            Vec::new(),
            b"yara/test/marker.yar".to_vec(),
        ),
    ];
    for (i, entry) in cases.into_iter().enumerate() {
        let b = with_entries(&env, Days::minutes(50 - i as i64), vec![entry]);
        assert_refused_matches(&offer(&env, &before, &b), is_entry_refused);
    }
    assert!(!env.tmp.path().join("escape.yar").exists());
}

#[test]
fn tar_directory_entry_is_ignored() {
    let env = Env::new();
    installed(&env);
    let entry = TarEntry::Raw(b"yara/test/sub".to_vec(), b'5', Vec::new(), Vec::new());
    env.server.publish(&with_entries(&env, Days::hours(1), vec![entry]));
    assert!(matches!(env.update(S), KindResult::Updated { .. }));
    assert!(!env.snapshot(S).files.keys().any(|k| k.contains("sub")));
}

#[test]
fn tar_with_device_or_fifo_or_sparse_is_refused() {
    let env = Env::new();
    let before = installed(&env);
    for (i, kind) in [b'3', b'4', b'6', b'S', b'7'].into_iter().enumerate() {
        let entry = TarEntry::Raw(b"ioc/odd.txt".to_vec(), kind, Vec::new(), Vec::new());
        let b = with_entries(&env, Days::minutes(50 - i as i64), vec![entry]);
        assert_refused_matches(&offer(&env, &before, &b), is_entry_refused);
    }
}

#[test]
fn tar_with_pax_global_header_is_refused() {
    let env = Env::new();
    let before = installed(&env);
    let mut r = env.release(S, Days::hours(1));
    let mut entries = vec![TarEntry::PaxGlobal];
    entries.extend(
        r.files
            .iter()
            .map(|(p, d)| TarEntry::File(p.as_bytes().to_vec(), d.clone())),
    );
    r.entries = Some(entries);
    let b = r.build_with(&env.keys.sig[0]);
    assert_refused_matches(&offer(&env, &before, &b), is_entry_refused);
}

#[test]
fn tar_entry_not_in_index_is_refused() {
    let env = Env::new();
    let before = installed(&env);
    let b = with_entries(
        &env,
        Days::hours(1),
        vec![TarEntry::File(b"ioc/unlisted.txt".to_vec(), Vec::new())],
    );
    assert_refused_matches(&offer(&env, &before, &b), is_entry_refused);
}

#[test]
fn tar_duplicate_entry_is_refused() {
    let env = Env::new();
    let before = installed(&env);
    let r = env.release(S, Days::hours(1));
    let (p, d) = r.files.iter().next().map(|(p, d)| (p.clone(), d.clone())).unwrap();
    let b = with_entries(&env, Days::hours(1), vec![TarEntry::File(p.into_bytes(), d)]);
    assert_refused_matches(&offer(&env, &before, &b), is_entry_refused);
}

#[test]
fn path_with_backslash_or_nul_or_reserved_name_is_refused() {
    let env = Env::new();
    let before = installed(&env);
    let bad_paths = [
        "ioc\\a.txt",
        "ioc/a\u{0}.txt",
        "ioc/CON.txt",
        "ioc/aux",
        "yara/test/x:y.yar",
    ];
    for (i, path) in bad_paths.iter().enumerate() {
        let b = release_with_files(&env, Days::minutes(50 - i as i64), &[(path, b"x\n")]);
        assert_refused_matches(&offer(&env, &before, &b), is_index_invalid);
    }
    // In the archive only (the index is clean): refused at the entry.
    let b = with_entries(
        &env,
        Days::minutes(30),
        vec![TarEntry::File(b"ioc\\b.txt".to_vec(), Vec::new())],
    );
    assert_refused_matches(&offer(&env, &before, &b), is_entry_refused);
    // A pax path overriding the header name is checked like any path.
    let b = with_entries(
        &env,
        Days::minutes(29),
        vec![TarEntry::PaxPath("../pax-escape.txt".into(), Vec::new())],
    );
    assert_refused_matches(&offer(&env, &before, &b), is_entry_refused);
}

#[test]
fn index_mismatch_after_unpack_is_refused() {
    let env = Env::new();
    let before = installed(&env);
    // Same size, other content.
    let mut r = env.release(S, Days::hours(1));
    let entries: Vec<TarEntry> = r
        .files
        .iter()
        .map(|(p, d)| {
            let mut d = d.clone();
            if p.starts_with("ioc/") {
                d[0] = b'9';
            }
            TarEntry::File(p.as_bytes().to_vec(), d)
        })
        .collect();
    r.entries = Some(entries);
    let b = r.build_with(&env.keys.sig[0]);
    assert_refused(&offer(&env, &before, &b), &UpdateError::IndexMismatch);
    // A listed file missing from the archive.
    let mut r = env.release(S, Days::minutes(50));
    let entries: Vec<TarEntry> = r
        .files
        .iter()
        .filter(|(p, _)| !p.starts_with("ioc/"))
        .map(|(p, d)| TarEntry::File(p.as_bytes().to_vec(), d.clone()))
        .collect();
    r.entries = Some(entries);
    let b = r.build_with(&env.keys.sig[0]);
    assert_refused(&offer(&env, &before, &b), &UpdateError::IndexMismatch);
}

#[test]
fn unpacked_size_over_index_total_is_refused() {
    // Every listed file is within the single-file cap (256 MiB), but their
    // total is over the kind's unpacked cap (2 GiB): refused from the signed
    // manifest, before the index or the bundle is fetched.
    let env = Env::new();
    let before = installed(&env);
    let mut r = env.release(S, Days::hours(1));
    let file_size: u64 = 256 << 20;
    let count: u64 = 9;
    let mut index = r.index_value();
    let files: Vec<Value> = (0..count)
        .map(|i| json!({"path": format!("hashes/sha256/part{i}.txt"), "size": file_size, "sha256": "00".repeat(32)}))
        .collect();
    index["files"] = json!(files);
    r.index_json = Some(serde_json::to_vec(&index).unwrap());
    let b = r
        .patch(move |m| {
            m["index"]["files"] = json!(count);
            m["index"]["unpacked_size"] = json!(file_size * count);
        })
        .build_with(&env.keys.sig[0]);
    assert!(file_size * count > 2 << 30);
    let result = offer(&env, &before, &b);
    assert_refused_matches(&result, |e| matches!(e, UpdateError::ManifestInvalid { .. }));
    let paths = env.server.paths();
    assert!(
        !paths
            .iter()
            .any(|p| p.ends_with(&b.index_name) || p.ends_with(&b.full_name))
    );
}

#[test]
fn archive_entry_over_index_size_is_refused() {
    let env = Env::new();
    let before = installed(&env);
    let mut r = env.release(S, Days::hours(1));
    let entries: Vec<TarEntry> = r
        .files
        .iter()
        .map(|(p, d)| {
            let mut d = d.clone();
            if p.starts_with("ioc/") {
                d.extend(std::iter::repeat_n(b'\n', 1000));
            }
            TarEntry::File(p.as_bytes().to_vec(), d)
        })
        .collect();
    r.entries = Some(entries);
    let b = r.build_with(&env.keys.sig[0]);
    assert_refused(&offer(&env, &before, &b), &UpdateError::IndexMismatch);
}

#[test]
fn zstd_window_over_limit_is_refused() {
    let env = Env::new();
    let before = installed(&env);
    let mut r = env.release(S, Days::hours(1));
    let entries: Vec<TarEntry> = r
        .files
        .iter()
        .map(|(p, d)| TarEntry::File(p.as_bytes().to_vec(), d.clone()))
        .collect();
    let tar = tar_bundle(&entries);
    let mut enc = zstd::stream::Encoder::new(Vec::new(), 3).unwrap();
    enc.window_log(30).unwrap();
    enc.long_distance_matching(true).unwrap();
    std::io::Write::write_all(&mut enc, &tar).unwrap();
    r.bundle = Some(enc.finish().unwrap());
    let b = r.build_with(&env.keys.sig[0]);
    assert_refused_matches(&offer(&env, &before, &b), is_entry_refused);
}

/// A release whose bundle holds `prefix` entries, then one file entry
/// named `header_name` carrying the data of index path `path`.
fn with_extension(env: &Env, ago: Days, path: &str, prefix: Vec<TarEntry>, header_name: &[u8]) -> Built {
    let mut r = env.release(S, ago);
    r.files.insert(path.to_string(), b"192.0.2.44\n".to_vec());
    let mut entries: Vec<TarEntry> = r
        .files
        .iter()
        .filter(|(p, _)| p.as_str() != path)
        .map(|(p, d)| TarEntry::File(p.as_bytes().to_vec(), d.clone()))
        .collect();
    entries.extend(prefix);
    entries.push(TarEntry::File(header_name.to_vec(), b"192.0.2.44\n".to_vec()));
    r.entries = Some(entries);
    r.build_with(&env.keys.sig[0])
}

fn long_name_entry(name: &[u8]) -> TarEntry {
    let mut payload = name.to_vec();
    payload.push(0);
    TarEntry::Raw(b"././@LongLink".to_vec(), b'L', payload, Vec::new())
}

fn pax_entry(records: Vec<u8>) -> TarEntry {
    TarEntry::Raw(b"PaxHeader".to_vec(), b'x', records, Vec::new())
}

#[test]
fn tar_oversized_long_name_or_pax_header_is_refused() {
    let env = Env::new();
    let before = installed(&env);
    let path = "ioc/listed.txt";
    // A GNU long name over 4 KiB.
    let b = with_extension(
        &env,
        Days::minutes(50),
        path,
        vec![long_name_entry(&vec![b'a'; 5000])],
        b"placeholder",
    );
    assert_refused(
        &offer(&env, &before, &b),
        &UpdateError::ArchiveEntryRefused {
            reason: "long name over the cap".into(),
        },
    );
    // A pax header over 8 KiB.
    let mut records = format!("path={path}").into_bytes();
    records.extend(std::iter::repeat_n(b' ', 9000));
    let mut record = format!("{} ", records.len() + 6).into_bytes();
    record.extend(records);
    record.push(b'\n');
    let b = with_extension(&env, Days::minutes(49), path, vec![pax_entry(record)], b"placeholder");
    assert_refused(
        &offer(&env, &before, &b),
        &UpdateError::ArchiveEntryRefused {
            reason: "pax header over the cap".into(),
        },
    );
    // A long name with no entry after it.
    let mut r = env.release(S, Days::minutes(48));
    let mut entries: Vec<TarEntry> = r
        .files
        .iter()
        .map(|(p, d)| TarEntry::File(p.as_bytes().to_vec(), d.clone()))
        .collect();
    entries.push(long_name_entry(b"ioc/dangling.txt"));
    r.entries = Some(entries);
    let b = r.build_with(&env.keys.sig[0]);
    assert_refused(
        &offer(&env, &before, &b),
        &UpdateError::ArchiveEntryRefused {
            reason: "extension header without an entry".into(),
        },
    );
    // A pax size that disagrees with the header.
    let b = with_extension(
        &env,
        Days::minutes(47),
        path,
        vec![pax_entry(b"12 size=999\n".to_vec())],
        path.as_bytes(),
    );
    assert_refused(
        &offer(&env, &before, &b),
        &UpdateError::ArchiveEntryRefused {
            reason: "pax size differs from the header".into(),
        },
    );
}

#[test]
fn tar_long_name_and_pax_path_within_caps_are_accepted() {
    // The names come from the extension headers, not the placeholder
    // header names, which are not in the index.
    let env = Env::new();
    installed(&env);
    let long = format!("ioc/{}.txt", "l".repeat(120));
    let b = with_extension(
        &env,
        Days::minutes(50),
        &long,
        vec![long_name_entry(long.as_bytes())],
        b"placeholder",
    );
    env.server.publish(&b);
    assert!(matches!(env.update(S), KindResult::Updated { .. }), "long name");
    assert!(env.snapshot(S).files.contains_key(&format!("tree/{long}")));
    let path = "ioc/from-pax.txt";
    let record = format!("path={path}\n");
    let record = format!("{} {record}", record.len() + 3).into_bytes();
    let b = with_extension(&env, Days::minutes(40), path, vec![pax_entry(record)], b"placeholder");
    env.server.publish(&b);
    assert!(matches!(env.update(S), KindResult::Updated { .. }), "pax path");
    assert!(env.snapshot(S).files.contains_key(&format!("tree/{path}")));
}
