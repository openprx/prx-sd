//! Tests of the default exclusions and the self-match cap (P008 batch 2
//! design 8.1). Inert data only: rule text, buffers built from a rule's own
//! strings, temporary data directories.

// Test fixtures build signature databases directly; shipped code goes through prx_sd_core::open_signature_db.
#![allow(
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::disallowed_methods
)]

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use crate::config::ScanConfig;
use crate::engine::ScanEngine;
use crate::exclusions::{self, ExclusionOffReason, ExclusionState, apple};
use crate::result::{
    Detection, DetectionType, ExclusionArea, LevelSource, SELF_MATCH_DETAIL, ScanResult, Severity, SkipReason,
    ThreatLevel,
};

/// A critical rule whose pattern literal is its own trigger.
const RULE: &str = "rule Self_Test_Rule {\n    meta:\n        severity = \"critical\"\n    strings:\n        \
                    $a = \"SELF_TEST_PAYLOAD_MARK\"\n    condition:\n        $a\n}\n";

/// Text that the rule detects, and nothing else does.
const PAYLOAD: &str = "inert marker SELF_TEST_PAYLOAD_MARK for the test rule\n";

/// A condition-only rule: matches files that start with `----`.
const COND_RULE: &str = "rule Cond_Only_Test {\n    meta:\n        severity = \"critical\"\n    condition:\n        \
                         uint32(0) == 0x2D2D2D2D\n}\n";

fn write(path: &Path, content: impl AsRef<[u8]>) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    std::fs::write(path, content).expect("write");
}

#[cfg(unix)]
fn chmod(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
}

/// A temporary directory holding a data directory `d` with `files`.
struct Fixture {
    tmp: tempfile::TempDir,
}

impl Fixture {
    fn new(files: &[(&str, &str)]) -> Self {
        let tmp = tempfile::tempdir().expect("temp dir");
        let fixture = Self { tmp };
        std::fs::create_dir_all(fixture.d().join("signatures")).expect("signatures");
        for (rel, content) in files {
            write(&fixture.d().join(rel), content);
        }
        fixture
    }

    /// The default fixture: one compiled rule file in `yara/`.
    fn with_rule() -> Self {
        Self::new(&[("yara/r.yar", RULE)])
    }

    fn root(&self) -> &Path {
        self.tmp.path()
    }

    fn d(&self) -> PathBuf {
        self.tmp.path().join("d")
    }

    fn engine(&self) -> ScanEngine {
        engine_for(&self.d())
    }

    fn engine_with(&self, edit: impl FnOnce(&mut ScanConfig)) -> ScanEngine {
        let mut config = ScanConfig::default().with_product_data_dir(self.d());
        edit(&mut config);
        ScanEngine::new(config).expect("engine")
    }
}

fn engine_for(d: &Path) -> ScanEngine {
    ScanEngine::new(ScanConfig::default().with_product_data_dir(d)).expect("engine")
}

fn scan(engine: &ScanEngine, path: &Path) -> ScanResult {
    let rt = tokio::runtime::Builder::new_current_thread().build().expect("rt");
    rt.block_on(engine.scan_file(path)).expect("scan")
}

fn skip(engine: &ScanEngine, path: &Path) -> Option<SkipReason> {
    scan(engine, path).skipped
}

const RULES: Option<SkipReason> = Some(SkipReason::DefaultExclusion {
    area: ExclusionArea::Rules,
});

fn walk(engine: &ScanEngine, root: &Path) -> crate::scanner::WalkPlan {
    let never = AtomicBool::new(false);
    let mut plan = None;
    engine.scan_directory_with(root, None, &never, |p| plan = Some(p), |_| {});
    plan.expect("planned")
}

/// A Malicious result from the test rule, not capped.
fn assert_full_severity(result: &ScanResult) {
    assert_eq!(result.threat_level, ThreatLevel::Malicious, "{result:?}");
    assert!(!result.signature_source, "{result:?}");
    assert!(result.skipped.is_none());
    let d = result
        .detections
        .iter()
        .find(|d| d.name == "Self_Test_Rule")
        .expect("detection");
    assert_eq!(d.severity, Severity::Critical);
    assert!(!d.capped);
}

/// A Suspicious result whose test-rule detection the self-match cap lowered.
fn assert_capped(result: &ScanResult) {
    assert_eq!(result.threat_level, ThreatLevel::Suspicious, "{result:?}");
    assert!(result.signature_source, "{result:?}");
    assert!(result.details.iter().any(|d| d == SELF_MATCH_DETAIL), "{result:?}");
    let d = result
        .detections
        .iter()
        .find(|d| d.name == "Self_Test_Rule")
        .expect("detection");
    assert_eq!(d.severity, Severity::Medium);
    assert!(d.capped);
    assert!(d.self_match);
    assert_eq!(d.uncapped_severity, Some(Severity::Critical));
    assert!(!result.permits_automatic_action());
    assert_eq!(result.action_basis().level, ThreatLevel::Clean);
}

// ---- Location and trust ---------------------------------------------------------

#[test]
fn rule_file_in_data_dir_is_default_excluded() {
    let f = Fixture::new(&[
        ("yara/r.yar", RULE),
        ("yara-local/l.yar", "rule Local_Test { condition: false }"),
    ]);
    let engine = f.engine();
    assert_eq!(engine.exclusion_state(), ExclusionState::Active);
    assert_eq!(skip(&engine, &f.d().join("yara/r.yar")), RULES);
    assert_eq!(skip(&engine, &f.d().join("yara-local/l.yar")), RULES);
    let plan = walk(&engine, &f.d());
    assert_eq!(plan.skipped_default_exclusion, 2);
}

#[test]
fn sibling_sharing_prefix_is_scanned() {
    let f = Fixture::with_rule();
    let sibling = f.root().join("d2/yara/r.yar");
    write(&sibling, RULE);
    let engine = f.engine();
    let result = scan(&engine, &sibling);
    assert!(result.skipped.is_none(), "{result:?}");
    // A byte copy of a loaded rule file: capped, not skipped.
    assert_capped(&result);
    assert_eq!(walk(&engine, &f.root().join("d2")).skipped_default_exclusion, 0);
    // A file that arrives after the build and compiles alone is skipped
    // inside an area (R1 (b)) ...
    let late_rule = "rule Late_Sibling { strings: $a = \"LATE_SIBLING\" condition: $a }";
    let inside = f.d().join("yara/late.yar");
    write(&inside, late_rule);
    assert_eq!(skip(&engine, &inside), RULES);
    // ... while the same file under names that share a string prefix with
    // the data directory or an area is not in it.
    for rel in [
        "d2/yara/late.yar",
        "dyara/late.yar",
        "d/yara2/late.yar",
        "d/yara-old/late.yar",
    ] {
        let late = f.root().join(rel);
        write(&late, late_rule);
        assert_eq!(skip(&engine, &late), None, "{rel}");
    }
}

#[cfg(unix)]
#[test]
fn symlinked_data_dir_is_recognised() {
    let f = Fixture::with_rule();
    let link = f.root().join("link");
    std::os::unix::fs::symlink(f.d(), &link).expect("symlink");
    // The engine is built on the link; the file is named through it or not.
    let engine = engine_for(&link);
    assert_eq!(skip(&engine, &link.join("yara/r.yar")), RULES);
    assert_eq!(skip(&engine, &f.d().join("yara/r.yar")), RULES);
    let engine = f.engine();
    assert_eq!(skip(&engine, &link.join("yara/r.yar")), RULES);
}

#[cfg(unix)]
#[test]
fn walk_from_symlinked_root_is_recognised() {
    let f = Fixture::with_rule();
    let link = f.root().join("link");
    std::os::unix::fs::symlink(f.d(), &link).expect("symlink");
    let rules_link = f.root().join("rules-link");
    std::os::unix::fs::symlink(f.d().join("yara"), &rules_link).expect("symlink");
    let engine = f.engine();
    for root in [&link, &rules_link] {
        let plan = walk(&engine, root);
        assert_eq!(plan.skipped_default_exclusion, 1, "{root:?}");
    }
    assert_eq!(walk(&engine, &rules_link).files, 0);
}

#[test]
fn unknown_directory_in_data_dir_is_scanned() {
    let f = Fixture::new(&[("yara/r.yar", RULE), ("other/r.yar", RULE), ("r.yar", RULE)]);
    let engine = f.engine();
    for rel in ["other/r.yar", "r.yar"] {
        let result = scan(&engine, &f.d().join(rel));
        assert!(result.skipped.is_none(), "{rel}");
        assert_capped(&result);
    }
}

#[test]
fn ioc_and_quarantine_files_are_scanned() {
    let f = Fixture::new(&[
        ("yara/r.yar", RULE),
        ("ioc/list.txt", PAYLOAD),
        ("quarantine/x.meta.json", PAYLOAD),
        ("adblock/list.txt", PAYLOAD),
        ("config.json", PAYLOAD),
    ]);
    let engine = f.engine();
    for rel in [
        "ioc/list.txt",
        "quarantine/x.meta.json",
        "adblock/list.txt",
        "config.json",
    ] {
        assert_full_severity(&scan(&engine, &f.d().join(rel)));
    }
    let plan = walk(&engine, &f.d());
    assert_eq!(plan.skipped_default_exclusion, 1);
}

#[cfg(unix)]
#[test]
fn untrusted_data_dir_disables_exclusion() {
    let f = Fixture::with_rule();
    chmod(&f.d(), 0o777);
    let engine = f.engine();
    assert_eq!(
        engine.exclusion_state(),
        ExclusionState::Off {
            reason: ExclusionOffReason::DataDirUntrusted
        }
    );
    assert_eq!(skip(&engine, &f.d().join("yara/r.yar")), None);
    assert_eq!(walk(&engine, &f.d()).skipped_default_exclusion, 0);
}

#[cfg(unix)]
#[test]
fn writable_ancestor_without_sticky_disables_exclusion() {
    let tmp = tempfile::tempdir().expect("temp dir");
    let open = tmp.path().join("open");
    let d = open.join("d");
    write(&d.join("yara/r.yar"), RULE);
    std::fs::create_dir_all(d.join("signatures")).expect("signatures");
    chmod(&open, 0o777);
    let engine = engine_for(&d);
    assert!(matches!(engine.exclusion_state(), ExclusionState::Off { .. }));
    assert_eq!(skip(&engine, &d.join("yara/r.yar")), None);
    // With the sticky bit, the same ancestor is acceptable.
    chmod(&open, 0o1777);
    let engine = engine_for(&d);
    assert_eq!(engine.exclusion_state(), ExclusionState::Active);
    assert_eq!(skip(&engine, &d.join("yara/r.yar")), RULES);
}

#[cfg(unix)]
#[test]
fn untrusted_subdirectory_is_not_excluded() {
    let f = Fixture::new(&[("yara/x/r.yar", RULE)]);
    let engine = f.engine();
    assert_eq!(skip(&engine, &f.d().join("yara/x/r.yar")), RULES);
    // The compiled file stays the same; its directory becomes writable by
    // others after the build.
    chmod(&f.d().join("yara/x"), 0o777);
    assert_eq!(skip(&engine, &f.d().join("yara/x/r.yar")), None);
    assert_eq!(walk(&engine, &f.d()).skipped_default_exclusion, 0);
}

#[cfg(unix)]
#[test]
fn walked_entry_must_be_the_file_classified() {
    // Audit F3: a walked entry is classified only when the file opened
    // relative to the data directory is the one the walk saw.
    let f = Fixture::with_rule();
    let engine = f.engine();
    let canonical = f.d().canonicalize().expect("canonical").join("yara/r.yar");
    let seen = crate::exclusions::dir_key(&std::fs::metadata(&canonical).expect("metadata"));
    let session = engine
        .exclusions
        .session(&engine.yara, engine.yara_built_at_ns)
        .expect("session");
    assert_eq!(session.classify_walked(&canonical, seen), Some(ExclusionArea::Rules));
    let other = seen.map(|(dev, ino)| (dev, ino.wrapping_add(1)));
    assert_eq!(session.classify_walked(&canonical, other), None);
}

#[test]
fn replaced_data_dir_disables_exclusion() {
    let f = Fixture::with_rule();
    let engine = f.engine();
    assert_eq!(skip(&engine, &f.d().join("yara/r.yar")), RULES);
    // A new directory at the judged location, holding the very rule
    // directory (and compiled file) of the old one.
    let fresh = f.root().join("fresh");
    std::fs::create_dir(&fresh).expect("fresh");
    std::fs::rename(f.d().join("yara"), fresh.join("yara")).expect("move yara");
    std::fs::rename(f.d(), f.root().join("old")).expect("move d");
    std::fs::rename(&fresh, f.d()).expect("replace d");
    assert_eq!(skip(&engine, &f.d().join("yara/r.yar")), None);
    assert_eq!(
        engine.exclusion_state(),
        ExclusionState::Off {
            reason: ExclusionOffReason::DataDirReplaced
        }
    );
}

#[cfg(unix)]
#[test]
fn explicit_link_classified_by_target() {
    let f = Fixture::with_rule();
    let outside = f.root().join("out/r.yar");
    write(&outside, RULE);
    // A link in the rule area pointing outside: classified by its target.
    let inside_link = f.d().join("yara/link.yar");
    std::os::unix::fs::symlink(&outside, &inside_link).expect("symlink");
    let engine = f.engine();
    let result = scan(&engine, &inside_link);
    assert!(result.skipped.is_none());
    // A link outside pointing at the compiled file: classified by its target.
    let outside_link = f.root().join("out/to-rule.yar");
    std::os::unix::fs::symlink(f.d().join("yara/r.yar"), &outside_link).expect("symlink");
    assert_eq!(skip(&engine, &outside_link), RULES);
}

// ---- Content rules ---------------------------------------------------------------

#[test]
fn shell_script_named_yar_is_scanned() {
    let script = format!("#!/bin/sh\necho {PAYLOAD}");
    let f = Fixture::new(&[("yara/r.yar", RULE), ("yara/x.yar", &script)]);
    let engine = f.engine();
    assert_full_severity(&scan(&engine, &f.d().join("yara/x.yar")));
    assert_eq!(walk(&engine, &f.d()).skipped_default_exclusion, 1);
}

#[test]
fn compiled_rule_file_is_excluded() {
    let f = Fixture::new(&[("yara/r.yar", RULE), ("yara/sub/s.yara", COND_RULE)]);
    let engine = f.engine();
    assert_eq!(skip(&engine, &f.d().join("yara/r.yar")), RULES);
    assert_eq!(skip(&engine, &f.d().join("yara/sub/s.yara")), RULES);
    // Candidate extensions compare case-insensitively (a later arrival that
    // compiles alone).
    write(
        &f.d().join("yara/sub/late.YAR"),
        COND_RULE.replace("Cond_Only_Test", "Late_Upper"),
    );
    assert_eq!(skip(&engine, &f.d().join("yara/sub/late.YAR")), RULES);
    // Not a candidate extension: scanned.
    write(&f.d().join("yara/notes.txt"), RULE);
    assert_eq!(skip(&engine, &f.d().join("yara/notes.txt")), None);
}

#[test]
fn rule_file_changed_after_build_and_not_yara_is_scanned() {
    let f = Fixture::with_rule();
    let engine = f.engine();
    let late = f.d().join("yara/late.yar");
    write(&late, format!("#!/bin/sh\necho {PAYLOAD}"));
    assert_full_severity(&scan(&engine, &late));
    // Parses, but does not compile alone (audit N3): scanned.
    write(&late, format!("/* {PAYLOAD} */\nrule Late {{ condition: $x }}\n"));
    assert_full_severity(&scan(&engine, &late));
}

#[test]
fn compiling_file_at_superseded_or_legacy_path_older_than_build_is_scanned() {
    // The loader never compiles files at the superseded and legacy built-in
    // paths, so neither R1 (a) nor R1 (b) skips one that compiles alone (a
    // sh/YARA polyglot, inert here).
    let polyglot = polyglot("Poly_Superseded");
    let f = Fixture::new(&[
        ("yara/r.yar", RULE),
        ("yara/builtin/eicar.yar", &polyglot),
        ("yara/test/eicar.yar", &polyglot),
    ]);
    let engine = f.engine();
    let report = engine.yara.load_report();
    assert!(
        report.superseded_files.iter().any(|p| p == "builtin/eicar.yar"),
        "{report:?}"
    );
    assert!(
        report.legacy_files_ignored.iter().any(|p| p == "test/eicar.yar"),
        "{report:?}"
    );
    assert!(prx_sd_signatures::compiles_alone(polyglot.as_bytes()));
    for rel in ["yara/builtin/eicar.yar", "yara/test/eicar.yar"] {
        assert_full_severity(&scan(&engine, &f.d().join(rel)));
    }
    assert_eq!(walk(&engine, &f.d()).skipped_default_exclusion, 1);
}

/// A file that compiles alone and carries the test payload (a sh/YARA
/// polyglot; inert, never executed).
fn polyglot(rule: &str) -> String {
    format!("//bin/true; echo {PAYLOAD}rule {rule} {{ condition: false }}\n")
}

#[test]
fn compiling_file_older_than_build_is_scanned() {
    // Audit MF-4: in a loadable rule area, only R1 (b)'s "changed after the
    // engine was built" condition keeps a compiling file the build did not
    // compile from being skipped.
    let f = Fixture::with_rule();
    let engine = f.engine();
    let late = f.d().join("yara/vendor/late.yar");
    write(&late, polyglot("Poly_Late"));
    let canonical = late.canonicalize().expect("canonical");
    let session = |built_at_ns| engine.exclusions.session(&engine.yara, built_at_ns).expect("session");
    // Written after the build: skipped.
    assert_eq!(
        session(engine.yara_built_at_ns).classify(&canonical),
        Some(ExclusionArea::Rules)
    );
    // The same file judged by an engine built after it changed: scanned.
    assert_eq!(session(i64::MAX).classify(&canonical), None);
}

#[test]
fn compiling_file_at_superseded_path_newer_than_build_is_scanned() {
    // Amendment N10 (closes F4): R1 (b) never applies at a superseded or
    // legacy path, even for a file written after the build.
    let f = Fixture::with_rule();
    let engine = f.engine();
    for rel in ["yara/builtin/eicar.yar", "yara/test/eicar.yar"] {
        let path = f.d().join(rel);
        write(&path, polyglot("Poly_Newer"));
        assert!(exclusions::never_loaded_rule_path(Path::new(rel)), "{rel}");
        assert_eq!(skip(&engine, &path), None, "{rel}");
        assert_full_severity(&scan(&engine, &path));
    }
    // An ordinary path in the same directory still has R1 (b).
    let other = f.d().join("yara/builtin/extra.yar");
    write(&other, polyglot("Poly_Extra"));
    assert!(!exclusions::never_loaded_rule_path(Path::new("yara/builtin/extra.yar")));
    assert_eq!(skip(&engine, &other), RULES);
    for not_managed in [
        "yara-local/builtin/eicar.yar",
        "builtin/eicar.yar",
        "yara/../yara/test/eicar.yar",
    ] {
        assert!(
            !exclusions::never_loaded_rule_path(Path::new(not_managed)),
            "{not_managed}"
        );
    }
}

#[test]
fn rule_identity_without_file_id_requires_content_hash() {
    // Amendment N10 (audit MF-1): without a file id (Windows), size and
    // times are forgeable; only the content's SHA-256 pins a compiled file.
    let compiled_bytes = RULE.as_bytes();
    let compiled_sha: [u8; 32] = prx_sd_signatures::hash::sha256_hash(compiled_bytes)
        .try_into()
        .expect("sha256");
    let tmp = tempfile::NamedTempFile::new().expect("temp file");
    let mut no_id = prx_sd_signatures::FileIdentity::of(&tmp.as_file().metadata().expect("metadata"));
    no_id.dev = 0;
    no_id.ino = 0;
    no_id.size = compiled_bytes.len() as u64;
    // The identity recorded for the compiled file is exactly this one.
    let identity_compiled = |id: &prx_sd_signatures::FileIdentity| *id == no_id;
    let sha_compiled = |sha: &[u8; 32]| *sha == compiled_sha;
    let mut forged = format!("echo {PAYLOAD}").into_bytes();
    forged.resize(compiled_bytes.len(), b'#');
    assert!(!exclusions::compiled_by_this_build(
        &no_id,
        identity_compiled,
        sha_compiled,
        || Some(forged.clone())
    ));
    assert!(exclusions::compiled_by_this_build(
        &no_id,
        identity_compiled,
        sha_compiled,
        || Some(compiled_bytes.to_vec())
    ));
    assert!(!exclusions::compiled_by_this_build(
        &no_id,
        identity_compiled,
        sha_compiled,
        || None
    ));
    // With a file id the stat identity decides, without reading.
    let mut with_id = no_id;
    with_id.dev = 1;
    with_id.ino = 2;
    assert!(exclusions::compiled_by_this_build(
        &with_id,
        |id| *id == with_id,
        |_| false,
        || panic!("not read")
    ));
    assert!(!exclusions::compiled_by_this_build(
        &with_id,
        |_| false,
        |_| true,
        || panic!("not read")
    ));
}

#[cfg(unix)]
#[test]
fn rule_file_the_loader_refuses_is_scanned() {
    // P008 2b-F F4: a rule file writable by group or others is not loaded,
    // so it is never skipped as product data, compiled before or not.
    let f = Fixture::with_rule();
    let engine = f.engine();
    let late = f.d().join("yara/vendor/late.yar");
    write(&late, "rule Late_Test { strings: $a = \"LATE_MARK\" condition: $a }");
    assert_eq!(skip(&engine, &late), RULES);
    for mode in [0o664, 0o646] {
        chmod(&late, mode);
        assert_eq!(skip(&engine, &late), None, "{mode:o}");
    }
    let compiled = f.d().join("yara/r.yar");
    assert_eq!(skip(&engine, &compiled), RULES);
    chmod(&compiled, 0o666);
    // Scanned; its bytes are still the compiled text, so the cap applies.
    assert_capped(&scan(&engine, &compiled));
    // Owned by neither root nor the directory's owner: refused too.
    assert!(prx_sd_signatures::rule_walk::file_refusal(4242, 0o644, 501).is_some());
    assert!(prx_sd_signatures::rule_walk::file_refusal(0, 0o644, 501).is_none());
}

#[test]
fn rule_file_without_file_id_installed_after_build_is_excluded() {
    // Audit R2-F1: without a file id, a failed content-hash check has read
    // the handle already; R1 (b) must still read the file from its start.
    let f = Fixture::with_rule();
    let engine = f.engine();
    let late = f.d().join("yara/vendor/late.yar");
    write(&late, "rule Late_Test { strings: $a = \"LATE_MARK\" condition: $a }");
    let file = std::fs::File::open(&late).expect("open");
    let mut identity = prx_sd_signatures::FileIdentity::of(&file.metadata().expect("metadata"));
    identity.dev = 0;
    identity.ino = 0;
    let session = engine
        .exclusions
        .session(&engine.yara, engine.yara_built_at_ns)
        .expect("session");
    let rel = Path::new("yara/vendor/late.yar");
    assert!(session.rule_file_ok(rel, &identity, &file));
    // Not valid YARA: the same path is scanned.
    write(&late, format!("echo {PAYLOAD}"));
    let file = std::fs::File::open(&late).expect("open");
    assert!(!session.rule_file_ok(rel, &identity, &file));
}

#[cfg(windows)]
#[test]
fn windows_forged_size_and_mtime_is_scanned() {
    let f = Fixture::with_rule();
    let engine = f.engine();
    let compiled = f.d().join("yara/r.yar");
    let modified = std::fs::metadata(&compiled)
        .expect("metadata")
        .modified()
        .expect("mtime");
    let forged = f.d().join("yara/forged.yar");
    let mut content = format!("echo {PAYLOAD}").into_bytes();
    content.resize(RULE.len(), b'#');
    write(&forged, &content);
    std::fs::File::options()
        .write(true)
        .open(&forged)
        .expect("open")
        .set_modified(modified)
        .expect("set mtime");
    assert_eq!(skip(&engine, &forged), None);
    let copy = f.d().join("yara/copy.yar");
    write(&copy, RULE);
    std::fs::File::options()
        .write(true)
        .open(&copy)
        .expect("open")
        .set_modified(modified)
        .expect("set mtime");
    assert_eq!(skip(&engine, &copy), RULES);
}

#[test]
fn rule_file_installed_after_build_and_valid_yara_is_excluded() {
    let f = Fixture::with_rule();
    let engine = f.engine();
    let late = f.d().join("yara/vendor/late.yar");
    write(&late, "rule Late_Test { strings: $a = \"LATE_MARK\" condition: $a }");
    assert_eq!(skip(&engine, &late), RULES);
}

#[cfg(unix)]
#[test]
fn staging_dir_older_than_an_hour_is_scanned() {
    let minute = std::time::Duration::from_secs(60);
    assert!(exclusions::staging_dir_ok(501, 501, Some(minute * 10)));
    assert!(!exclusions::staging_dir_ok(501, 501, Some(minute * 61)));
    assert!(!exclusions::staging_dir_ok(501, 501, Some(minute * 120)));
    assert!(
        !exclusions::staging_dir_ok(501, 501, None),
        "a birth time in the future"
    );
    // A fresh staging directory of this user: its rule files are skipped.
    let f = Fixture::with_rule();
    let staged = f.d().join(".update-staging-abc/yara/vendor/x.yar");
    write(&staged, "rule Staged_Test { strings: $a = \"STAGED\" condition: $a }");
    let engine = f.engine();
    assert_eq!(
        skip(&engine, &staged),
        Some(SkipReason::DefaultExclusion {
            area: ExclusionArea::UpdateStaging
        })
    );
    // Not valid YARA: scanned.
    let script = f.d().join(".update-staging-abc/yara/run.yar");
    write(&script, format!("#!/bin/sh\necho {PAYLOAD}"));
    assert_full_severity(&scan(&engine, &script));
    // The same directory measured an hour later, through the classifier:
    // not fresh, so its rule file is scanned (audit F1).
    let session = engine
        .exclusions
        .session(&engine.yara, engine.yara_built_at_ns)
        .expect("session");
    let canonical = f
        .d()
        .canonicalize()
        .expect("canonical")
        .join(".update-staging-abc/yara/vendor/x.yar");
    let now = std::time::SystemTime::now();
    let session = session.at(now + exclusions::STAGING_MAX_AGE - std::time::Duration::from_secs(60));
    assert_eq!(session.classify(&canonical), Some(ExclusionArea::UpdateStaging));
    let session = session.at(now + exclusions::STAGING_MAX_AGE + std::time::Duration::from_secs(60));
    assert_eq!(session.classify(&canonical), None);
    // The prefix alone is not a staging directory.
    write(&f.d().join(".update-staging-/x.yar"), RULE);
    assert_eq!(skip(&engine, &f.d().join(".update-staging-/x.yar")), None);
}

#[cfg(unix)]
#[test]
fn staging_dir_link_or_foreign_owner_is_scanned() {
    assert!(!exclusions::staging_dir_ok(
        0,
        501,
        Some(std::time::Duration::from_secs(1))
    ));
    assert!(!exclusions::staging_dir_ok(
        502,
        501,
        Some(std::time::Duration::from_secs(1))
    ));
    let f = Fixture::with_rule();
    let real = f.root().join("elsewhere");
    write(&real.join("x.yar"), RULE);
    std::os::unix::fs::symlink(&real, f.d().join(".update-staging-link")).expect("symlink");
    let engine = f.engine();
    let result = scan(&engine, &f.d().join(".update-staging-link/x.yar"));
    assert!(result.skipped.is_none());
    // The classifier itself never follows the link, even when handed a
    // path through it (a link swapped in after the path was resolved).
    let canonical_d = f.d().canonicalize().expect("canonical");
    write(&canonical_d.join(".update-staging-real/x.yar"), RULE);
    let session = engine
        .exclusions
        .session(&engine.yara, engine.yara_built_at_ns)
        .expect("session");
    assert_eq!(session.classify(&canonical_d.join(".update-staging-link/x.yar")), None);
    // Control: a real staging directory with the same file is skipped.
    assert_eq!(
        session.classify(&canonical_d.join(".update-staging-real/x.yar")),
        Some(ExclusionArea::UpdateStaging)
    );
    // A staging directory writable by others: scanned.
    let open = f.d().join(".update-staging-open/x.yar");
    write(&open, "rule Open_Test { strings: $a = \"OPEN\" condition: $a }");
    chmod(&f.d().join(".update-staging-open"), 0o777);
    assert_eq!(skip(&engine, &open), None);
}

#[test]
fn staging_txt_is_scanned() {
    let f = Fixture::new(&[("yara/r.yar", RULE), (".update-staging-abc/ioc/list.txt", PAYLOAD)]);
    let engine = f.engine();
    assert_full_severity(&scan(&engine, &f.d().join(".update-staging-abc/ioc/list.txt")));
}

/// Write an audit log in `d/audit/` with the product's writer: one record
/// naming the built-in Kinsing rule, with `path` as the file path.
fn write_audit(d: &Path, path: &str) -> PathBuf {
    let logger = prx_sd_remediation::audit::AuditLogger::new(d.join("audit")).expect("logger");
    let record = prx_sd_remediation::ThreatAuditRecord::new(
        Path::new(path),
        "Linux_Trojan_Kinsing",
        "malicious",
        "YaraRule",
        Vec::new(),
    );
    logger.log(&record).expect("log");
    let name = format!("audit-{}.jsonl", record.timestamp.format("%Y-%m-%d"));
    d.join("audit").join(name)
}

const AUDIT: Option<SkipReason> = Some(SkipReason::DefaultExclusion {
    area: ExclusionArea::AuditLog,
});

#[test]
fn audit_log_with_records_is_excluded() {
    let f = Fixture::with_rule();
    let log = write_audit(&f.d(), "/tmp/kdevtmpfsi");
    write_audit(&f.d(), "/tmp/other SELF_TEST_PAYLOAD_MARK");
    let engine = f.engine();
    assert_eq!(skip(&engine, &log), AUDIT);
    // Not a candidate extension: scanned.
    write(&f.d().join("audit/notes.txt"), PAYLOAD);
    assert_full_severity(&scan(&engine, &f.d().join("audit/notes.txt")));
    // Empty: nothing to skip, scanned.
    write(&f.d().join("audit/empty.jsonl"), "");
    assert_eq!(skip(&engine, &f.d().join("audit/empty.jsonl")), None);
}

#[test]
fn audit_record_with_dollar_in_path_stays_excluded() {
    // Audit N4: the writer escapes what R3 refuses raw.
    let f = Fixture::with_rule();
    let log = write_audit(&f.d(), "/tmp/a$(id)`x`;b|c&d<e>f\u{1b}[2J SELF_TEST_PAYLOAD_MARK");
    assert_eq!(skip(&f.engine(), &log), AUDIT);
}

#[test]
fn audit_log_with_shell_metacharacter_is_scanned() {
    let f = Fixture::with_rule();
    let log = write_audit(&f.d(), "/tmp/x SELF_TEST_PAYLOAD_MARK");
    let text = std::fs::read_to_string(&log).expect("read");
    for (from, to) in [
        ("/tmp/x", "/tmp/$(x)"),
        ("/tmp/x", "/tmp/x;y"),
        ("/tmp/x", "/tmp/x\\u0007`y`"),
    ] {
        write(&log, text.replacen(from, to, 1));
        assert!(serde_json::from_str::<serde_json::Value>(text.replacen(from, to, 1).trim()).is_ok());
        assert_full_severity(&scan(&f.engine(), &log));
    }
}

#[test]
fn audit_log_with_foreign_line_is_scanned() {
    let f = Fixture::with_rule();
    let log = write_audit(&f.d(), "/tmp/x SELF_TEST_PAYLOAD_MARK");
    let text = std::fs::read_to_string(&log).expect("read");
    write(&log, format!("{text}{{\"note\": \"SELF_TEST_PAYLOAD_MARK\"}}\n"));
    assert_full_severity(&scan(&f.engine(), &log));
    // A record with an extra field is foreign too.
    write(&log, text.replacen('{', "{\"cmd\":\"x\",", 1));
    assert_full_severity(&scan(&f.engine(), &log));
}

// ---- Apple rule stores -----------------------------------------------------------

fn root_dir() -> apple::ComponentFacts {
    apple::ComponentFacts {
        is_dir: true,
        is_link: false,
        uid: 0,
        mode: 0o40755,
        acl_entries: 0,
    }
}

#[test]
fn apple_store_requires_root_owned_chain() {
    let chain = vec![root_dir(); 6];
    assert!(apple::chain_trusted(&chain));
    let mut foreign = chain.clone();
    foreign[2].uid = 501;
    assert!(!apple::chain_trusted(&foreign));
    let mut link = chain.clone();
    link[1].is_link = true;
    assert!(!apple::chain_trusted(&link));
    let mut file = chain;
    file[0].is_dir = false;
    assert!(!apple::chain_trusted(&file));
    assert!(!apple::chain_trusted(&[]));
    // The file itself: no execute bit, no NUL in the header, at most 4 MiB.
    assert!(apple::file_ok(1000, 0o100_644, false));
    assert!(!apple::file_ok(1000, 0o100_755, false));
    assert!(!apple::file_ok(1000, 0o100_644, true));
    assert!(!apple::file_ok(exclusions::MAX_RULE_TEXT + 1, 0o100_644, false));
}

#[test]
fn apple_store_group_writable_component_is_scanned() {
    for mode in [0o40775, 0o40757, 0o40777, 0o40770] {
        let mut chain = vec![root_dir(); 4];
        chain[3].mode = mode;
        assert!(!apple::chain_trusted(&chain), "{mode:o}");
    }
}

#[test]
fn apple_store_acl_entry_fails_closed() {
    let mut chain = vec![root_dir(); 4];
    chain[1].acl_entries = 1;
    assert!(!apple::chain_trusted(&chain));
    chain[1].acl_entries = 3;
    assert!(!apple::chain_trusted(&chain));
}

#[test]
fn apple_store_inner_directory_checked() {
    let file = Path::new("/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Resources/XProtect.yara");
    let chain = apple::chain_of(file);
    let bundle = "/Library/Apple/System/Library/CoreServices/XProtect.bundle";
    for dir in [
        "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Resources",
        "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents",
        bundle,
        "/Library/Apple",
        "/",
    ] {
        assert!(chain.contains(&Path::new(dir)), "{dir} not checked");
    }
    assert!(!chain.contains(&file));
    // A failing inner directory fails the chain.
    let mut facts = vec![root_dir(); chain.len()];
    facts[0].uid = 501;
    assert!(!apple::chain_trusted(&facts));
}

#[cfg(not(target_os = "macos"))]
#[test]
fn apple_exclusion_absent_on_other_platforms() {
    assert_eq!(apple::APPLE_RULE_STORES, &[] as &[&str]);
    let f = Fixture::with_rule();
    let similar = f
        .root()
        .join("Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Resources/XProtect.yara");
    write(&similar, RULE);
    let result = scan(&f.engine(), &similar);
    assert!(result.skipped.is_none());
}

// ---- Skips -------------------------------------------------------------------------

#[test]
fn default_exclusions_off_scans_product_areas() {
    let f = Fixture::with_rule();
    let log = write_audit(&f.d(), "/tmp/x SELF_TEST_PAYLOAD_MARK");
    let engine = f.engine_with(|c| c.default_exclusions = false);
    assert_eq!(
        engine.exclusion_state(),
        ExclusionState::Off {
            reason: ExclusionOffReason::DisabledForRun
        }
    );
    // The rule file is scanned; the self-match cap still applies.
    assert_capped(&scan(&engine, &f.d().join("yara/r.yar")));
    assert_full_severity(&scan(&engine, &log));
    assert_eq!(walk(&engine, &f.d()).skipped_default_exclusion, 0);
}

#[test]
fn scan_file_reports_skip_reason() {
    let f = Fixture::with_rule();
    let result = scan(&f.engine(), &f.d().join("yara/r.yar"));
    assert_eq!(result.skipped, RULES);
    assert_eq!(result.threat_level, ThreatLevel::Clean);
    assert_eq!(result.detections.len(), 0);
    let json = serde_json::to_value(&result).expect("json");
    assert_eq!(
        json.get("skipped"),
        Some(&serde_json::json!({"reason": "default_exclusion", "area": "rules"}))
    );
    // A scanned file has no `skipped` key.
    let other = f.root().join("plain.txt");
    write(&other, "plain");
    let json = serde_json::to_value(scan(&f.engine(), &other)).expect("json");
    assert!(json.get("skipped").is_none());
    assert!(json.get("signature_source").is_none());
}

#[test]
fn walk_plan_counts_skips() {
    let f = Fixture::new(&[
        ("yara/r.yar", RULE),
        ("yara-local/l.yar", COND_RULE),
        ("ioc/list.txt", "inert"),
        ("excluded/x.txt", "inert"),
        ("big.bin", "this file is larger than the limit set below"),
    ]);
    write_audit(&f.d(), "/tmp/x");
    let engine = f.engine_with(|c| {
        c.exclude_paths = vec!["/excluded/".to_string(), "/signatures/".to_string()];
        c.max_file_size = 40;
    });
    let plan = walk(&engine, &f.d());
    assert_eq!(plan.skipped_default_exclusion, 3, "{plan:?}");
    // `excluded/x.txt` and the two LMDB files.
    assert_eq!(plan.skipped_user_exclusion, 3, "{plan:?}");
    assert_eq!(plan.skipped_too_large, 1, "{plan:?}");
    assert_eq!(plan.files, 1, "{plan:?}");
    // The remaining file is scanned: the IOC list.
    let (results, counted) = engine.scan_directory_counted(&f.d());
    assert_eq!(counted, plan);
    assert_eq!(results.len(), plan.files);
    assert!(results.iter().all(|r| r.skipped.is_none()));
    assert!(results.iter().any(|r| r.path.ends_with("ioc/list.txt")));
    // An explicit target over the limit is reported as skipped.
    assert_eq!(
        skip(&engine, &f.d().join("big.bin")),
        Some(SkipReason::TooLarge { limit: 40 })
    );
}

#[test]
fn monitor_path_classifies() {
    // The monitor, the daemon and the eBPF trigger call `scan_file` with the
    // event path; product data is classified there, not only in a walk.
    let f = Fixture::with_rule();
    let log = write_audit(&f.d(), "/tmp/x");
    let engine = f.engine();
    let rt = tokio::runtime::Builder::new_current_thread().build().expect("rt");
    for (path, expected) in [(f.d().join("yara/r.yar"), RULES), (log, AUDIT)] {
        let result = rt.block_on(engine.scan_file(&path)).expect("scan");
        assert_eq!(result.skipped, expected);
        assert!(!result.permits_automatic_action());
    }
}

// ---- Self-match ----------------------------------------------------------------------

#[test]
fn copy_of_loaded_rule_file_is_capped() {
    let f = Fixture::with_rule();
    let copy = f.root().join("copies/r.yar");
    write(&copy, RULE);
    assert_capped(&scan(&f.engine(), &copy));
    // Copies of the built-in rule files (compiled from the binary) too: no
    // YARA detection stays above medium, and at least one was lowered.
    let engine = f.engine();
    let mut lowered = 0;
    for builtin in prx_sd_signatures::EMBEDDED_RULE_FILES {
        let copy = f.root().join("copies").join(builtin.rel_path);
        write(&copy, builtin.content);
        let result = scan(&engine, &copy);
        assert!(
            result
                .detections
                .iter()
                .all(|d| d.layer != DetectionType::YaraRule || d.severity <= Severity::Medium),
            "{result:?}"
        );
        assert!(!result.permits_automatic_action(), "{result:?}");
        lowered += usize::from(result.signature_source);
    }
    assert!(lowered > 0);
}

#[test]
fn rule_text_embedded_in_larger_file_is_capped() {
    let f = Fixture::with_rule();
    let notes = f.root().join("notes.md");
    write(
        &notes,
        format!("# Notes\n\nThe rule we use:\n\n{RULE}\n// end of the rule\nMore notes.\n"),
    );
    assert_capped(&scan(&f.engine(), &notes));
}

#[test]
fn edited_pattern_is_not_capped_for_that_rule() {
    let f = Fixture::with_rule();
    let edited = f.root().join("edited.yar");
    write(
        &edited,
        RULE.replace("SELF_TEST_PAYLOAD_MARK", "SELF_TEST_PAYLOAD_MARK_EDITED"),
    );
    assert_full_severity(&scan(&f.engine(), &edited));
}

#[test]
fn polyglot_comment_payload_keeps_full_severity() {
    // Audit probe 1, inert: lines meant for a shell sit in a YARA comment
    // with a detected payload; the rule text itself is byte-exact.
    let f = Fixture::with_rule();
    let polyglot = f.root().join("polyglot.yar");
    write(&polyglot, format!("/*\necho start\n{PAYLOAD}*/\n{RULE}"));
    let result = scan(&f.engine(), &polyglot);
    assert_full_severity(&result);
    // Containment rejects it before a re-scan is paid for.
    assert_eq!(result.self_match_rescans, 0);
}

#[test]
fn polyglot_literal_payload_keeps_full_severity() {
    // Audit probe 2, inert: `$(...)` inside a string literal of the rule.
    let f = Fixture::with_rule();
    let polyglot = f.root().join("literal.yar");
    let with_meta = RULE.replace(
        "severity = \"critical\"",
        "severity = \"critical\"\n        description = \"$(echo SELF_TEST_PAYLOAD_MARK)\"",
    );
    write(&polyglot, with_meta);
    assert_full_severity(&scan(&f.engine(), &polyglot));
}

#[test]
fn payload_outside_verified_region_keeps_full_severity() {
    let f = Fixture::with_rule();
    let file = f.root().join("two.yar");
    write(
        &file,
        format!("{RULE}\nrule Not_Loaded {{ strings: $x = \"SELF_TEST_PAYLOAD_MARK\" condition: $x }}\n"),
    );
    let result = scan(&f.engine(), &file);
    assert_full_severity(&result);
    assert_eq!(result.self_match_rescans, 0);
}

#[test]
fn condition_only_match_is_not_capped() {
    let f = Fixture::new(&[("yara/c.yar", COND_RULE)]);
    let file = f.root().join("cond.txt");
    write(&file, format!("----\n{COND_RULE}"));
    let result = scan(&f.engine(), &file);
    assert_eq!(result.threat_level, ThreatLevel::Malicious, "{result:?}");
    assert!(!result.signature_source);
    // No pattern matched: not a candidate, no re-scan.
    assert_eq!(result.self_match_rescans, 0);
}

#[test]
fn self_match_skipped_over_4_mib() {
    let f = Fixture::with_rule();
    let big = f.root().join("big.yar");
    let mut content = RULE.as_bytes().to_vec();
    content.resize(crate::selfmatch::MAX_SELF_MATCH_SIZE + 1, b' ');
    write(&big, &content);
    assert_full_severity(&scan(&f.engine(), &big));
    // At the limit, the same text is capped.
    content.truncate(crate::selfmatch::MAX_SELF_MATCH_SIZE);
    write(&big, &content);
    assert_capped(&scan(&f.engine(), &big));
}

#[test]
fn self_match_requires_utf8_without_nul() {
    let f = Fixture::with_rule();
    let file = f.root().join("nul.yar");
    write(&file, format!("{RULE}\0"));
    assert_full_severity(&scan(&f.engine(), &file));
    let mut bytes = format!("// \u{fffd}\n{RULE}").into_bytes();
    bytes[3] = 0xFF;
    write(&file, &bytes);
    assert_full_severity(&scan(&f.engine(), &file));
}

#[test]
fn hash_match_on_rule_copy_stays_malicious() {
    let f = Fixture::with_rule();
    let db = prx_sd_signatures::SignatureDatabase::open(&f.d().join("signatures")).expect("db");
    db.import_hashes(&[(
        prx_sd_signatures::hash::sha256_hash(RULE.as_bytes()),
        "Test.Hash.RuleCopy".to_string(),
    )])
    .expect("import");
    drop(db);
    let copy = f.root().join("copy.yar");
    write(&copy, RULE);
    let result = scan(&f.engine(), &copy);
    assert_eq!(result.threat_level, ThreatLevel::Malicious);
    assert_eq!(result.detection_type, Some(DetectionType::Hash));
    assert!(!result.signature_source);
    assert!(result.permits_automatic_action());
}

#[test]
fn capped_result_never_permits_automatic_action() {
    let f = Fixture::with_rule();
    let copy = f.root().join("copy.yar");
    write(&copy, RULE);
    let result = scan(&f.engine(), &copy);
    assert_capped(&result);
    assert!(!result.permits_automatic_action());
    // A result marked as a self-match whose only detection is the capped
    // YARA one never permits an action, whatever its level says.
    let mut capped = Detection::new(
        DetectionType::YaraRule,
        Severity::Medium,
        LevelSource::RuleSeverity,
        "Self_Test_Rule",
    );
    capped.capped = true;
    capped.self_match = true;
    capped.uncapped_severity = Some(Severity::Critical);
    let mut forged = ScanResult::detected(
        "/x",
        ThreatLevel::Malicious,
        DetectionType::YaraRule,
        "Self_Test_Rule",
        vec![],
        0,
    )
    .with_detection(capped);
    forged.signature_source = true;
    assert!(!forged.permits_automatic_action());
    // A payload detection beside the self-match still acts.
    let mut with_payload = forged.clone();
    with_payload.detections.push(Detection::new(
        DetectionType::Heuristic,
        Severity::High,
        LevelSource::HeuristicScore,
        "Heuristic.Score.80",
    ));
    assert!(with_payload.permits_automatic_action());
    // Other caps (P008 1s) do not change what is acted on.
    let mut source_capped = forged;
    source_capped.signature_source = false;
    assert!(source_capped.permits_automatic_action());
}

#[test]
fn fast_path_does_not_cap_same_named_rule_from_other_namespace() {
    // Audit N1: a loaded file in another namespace defines a rule with the
    // same name (never matching) and carries the payload in a comment.
    let evil = format!("/* {PAYLOAD} */\nrule Self_Test_Rule {{ condition: false }}\n");
    let f = Fixture::new(&[("yara/r.yar", RULE), ("yara-local/evil.yar", &evil)]);
    let engine = f.engine();
    let copy = f.root().join("run.sh");
    write(&copy, &evil);
    assert_full_severity(&scan(&engine, &copy));
}

#[test]
fn polyglot_in_rule_area_is_skipped_but_scanned_elsewhere_at_full_severity() {
    // The stated residual (design 4.3, 12): a compiling polyglot in the
    // user's own rule area is skipped there; its copy elsewhere is not a
    // self-match for the payload's detection.
    let poly = format!("/* {PAYLOAD} */\nrule Poly_Test {{ condition: false }}\n");
    let f = Fixture::new(&[("yara/r.yar", RULE), ("yara-local/poly.yar", &poly)]);
    let engine = f.engine();
    assert_eq!(skip(&engine, &f.d().join("yara-local/poly.yar")), RULES);
    let copy = f.root().join("poly.sh");
    write(&copy, &poly);
    assert_full_severity(&scan(&engine, &copy));
}

#[test]
fn every_detection_layer_is_a_record_word() {
    // R3 accepts the layer words the CLI and the daemon write (`{:?}` of the
    // detection type); a new layer must be added there too (audit F2).
    for layer in [
        DetectionType::Hash,
        DetectionType::YaraRule,
        DetectionType::Heuristic,
        DetectionType::Behavioral,
    ] {
        let word = format!("{layer:?}");
        assert!(
            prx_sd_remediation::audit::RECORD_DETECTION_TYPES.contains(&word.as_str()),
            "{word}"
        );
    }
}

// ---- Self-match: masked re-scan (amendment N10, audit MF-3) ---------------------------

/// The auditor's demo: the rule fires through its literal or through a
/// header term that needs no pattern.
const OR_RULE: &str = "rule PRXSD_Audit_Or_Demo {\n    meta:\n        severity = \"critical\"\n    strings:\n        \
                       $a = \"PRXSD_AUDIT_MARKER_A\"\n    condition:\n        $a or uint32(0) == 0x41444150\n}\n";

/// The detection named `name` in `result`.
fn detection<'a>(result: &'a ScanResult, name: &str) -> &'a Detection {
    result
        .detections
        .iter()
        .find(|d| d.name == name)
        .unwrap_or_else(|| panic!("{name} in {result:?}"))
}

/// Malicious through `name` at critical, not capped.
fn assert_rule_full(result: &ScanResult, name: &str) {
    assert_eq!(result.threat_level, ThreatLevel::Malicious, "{result:?}");
    assert!(!result.signature_source, "{result:?}");
    let d = detection(result, name);
    assert_eq!(d.severity, Severity::Critical, "{result:?}");
    assert!(!d.capped && !d.self_match, "{result:?}");
}

/// `name` capped as a self-match.
fn assert_rule_capped(result: &ScanResult, name: &str) {
    assert!(result.signature_source, "{result:?}");
    let d = detection(result, name);
    assert_eq!(d.severity, Severity::Medium, "{result:?}");
    assert!(d.capped && d.self_match, "{result:?}");
}

#[test]
fn or_term_self_match_keeps_full_severity() {
    let f = Fixture::new(&[("yara/or.yar", OR_RULE)]);
    let engine = f.engine();
    let poly = f.root().join("poly.txt");
    write(&poly, format!("PADA inert payload line\n{OR_RULE}"));
    let result = scan(&engine, &poly);
    assert_rule_full(&result, "PRXSD_Audit_Or_Demo");
    assert_eq!(result.self_match_rescans, 1);
    // Control: the rule text alone (not byte-identical: a leading newline).
    let control = f.root().join("control.txt");
    write(&control, format!("\n{OR_RULE}"));
    let result = scan(&engine, &control);
    assert_eq!(result.threat_level, ThreatLevel::Suspicious, "{result:?}");
    assert_rule_capped(&result, "PRXSD_Audit_Or_Demo");
    assert_eq!(result.self_match_rescans, 1);
    // A byte copy takes the fast path: capped without a re-scan.
    let copy = f.root().join("copy.yar");
    write(&copy, OR_RULE);
    let result = scan(&engine, &copy);
    assert_rule_capped(&result, "PRXSD_Audit_Or_Demo");
    assert_eq!(result.self_match_rescans, 0);
}

#[test]
fn rule_reference_term_keeps_full_severity() {
    let rules = "private rule PRXSD_Audit_Helper { strings: $h = \"PRXSD_AUDIT_HELPER_MARK\" condition: $h }\n\
                 rule PRXSD_Audit_Ref_Demo {\n    meta:\n        severity = \"critical\"\n    strings:\n        \
                 $a = \"PRXSD_AUDIT_MARKER_B\"\n    condition:\n        $a or PRXSD_Audit_Helper\n}\n";
    let f = Fixture::new(&[("yara/ref.yar", rules)]);
    let file = f.root().join("ref.txt");
    write(&file, format!("inert PRXSD_AUDIT_HELPER_MARK line\n{rules}"));
    assert_rule_full(&scan(&f.engine(), &file), "PRXSD_Audit_Ref_Demo");
    // Without the payload line the rule text alone is capped.
    write(&file, format!("\n{rules}"));
    assert_rule_capped(&scan(&f.engine(), &file), "PRXSD_Audit_Ref_Demo");
}

#[test]
fn filesize_term_self_match_keeps_full_severity() {
    // The rule fires on any file at least as long as the scanned one; the
    // bound is written as fixed-width hex, so it does not change the length.
    let template = "rule PRXSD_Audit_Size_Demo {\n    meta:\n        severity = \"critical\"\n    strings:\n        \
                    $a = \"PRXSD_AUDIT_MARKER_C\"\n    condition:\n        $a or filesize >= 0xNNNNNNNN\n}\n";
    let total = template.len() + 1;
    let rule = template.replace("NNNNNNNN", &format!("{total:08X}"));
    assert_eq!(rule.len(), template.len());
    let f = Fixture::new(&[("yara/size.yar", rule.as_str())]);
    let file = f.root().join("size.txt");
    write(&file, format!("\n{rule}"));
    assert_rule_full(&scan(&f.engine(), &file), "PRXSD_Audit_Size_Demo");
}

#[test]
fn conjunctive_header_term_is_capped() {
    let rule = OR_RULE
        .replace("PRXSD_Audit_Or_Demo", "PRXSD_Audit_And_Demo")
        .replace("$a or", "$a and");
    let f = Fixture::new(&[("yara/and.yar", rule.as_str())]);
    let file = f.root().join("and.txt");
    write(&file, format!("PADA\n{rule}"));
    let result = scan(&f.engine(), &file);
    assert_eq!(result.threat_level, ThreatLevel::Suspicious, "{result:?}");
    assert_rule_capped(&result, "PRXSD_Audit_And_Demo");
}

#[test]
fn two_verified_rules_are_masked_together() {
    // R's literal also occurs inside S's literal; S is low, so only R is a
    // candidate, and the mask must cover S's text too.
    let rules = "rule PRXSD_Two_R {\n    meta:\n        severity = \"critical\"\n    strings:\n        \
                 $a = \"PRXSD_TWO_SHARED_MARK\"\n    condition:\n        $a\n}\n\
                 rule PRXSD_Two_S {\n    meta:\n        severity = \"low\"\n    strings:\n        \
                 $b = \"PRXSD_TWO_SHARED_MARK_AND_MORE\"\n    condition:\n        $b\n}\n";
    let f = Fixture::new(&[("yara/two.yar", rules)]);
    let file = f.root().join("two.txt");
    write(&file, format!("\n{rules}"));
    assert_rule_capped(&scan(&f.engine(), &file), "PRXSD_Two_R");
}

#[test]
fn disk_tier_candidate_rescans_disk_tier() {
    let f = Fixture::new(&[("yara-local/or.yar", OR_RULE)]);
    let engine = f.engine();
    assert!(
        engine
            .yara
            .scan_tier(prx_sd_signatures::yara::RuleTier::Builtin, b"", None)
            .is_some()
    );
    assert!(
        engine
            .yara
            .scan_tier(prx_sd_signatures::yara::RuleTier::Disk, b"", None)
            .is_some()
    );
    let poly = f.root().join("poly.txt");
    write(&poly, format!("PADA inert payload line\n{OR_RULE}"));
    let result = scan(&engine, &poly);
    assert_rule_full(&result, "PRXSD_Audit_Or_Demo");
    assert_eq!(
        detection(&result, "PRXSD_Audit_Or_Demo").source.as_deref(),
        Some("local")
    );
}

/// The text of rule `name` in the built-in file `rel_path`: from its
/// `rule` keyword to the next rule or the end of the file.
fn builtin_rule_text(rel_path: &str, name: &str) -> String {
    let file = prx_sd_signatures::EMBEDDED_RULE_FILES
        .iter()
        .find(|e| e.rel_path == rel_path)
        .expect("built-in file");
    let start = file.content.find(&format!("rule {name}")).expect("rule");
    let rest = &file.content[start..];
    let end = rest[1..].find("\nrule ").map_or(rest.len(), |i| i + 2);
    rest[..end].to_string()
}

#[test]
fn capped_builtin_match_does_not_hide_disk_match() {
    // A disk rule with the source and identifier of a built-in rule, at a
    // path that is not superseded, detecting a payload the built-in rule's
    // text sits beside.
    let name = "XPlat_Cobalt_Strike_Payload";
    let disk = format!(
        "rule {name} {{\n    meta:\n        severity = \"critical\"\n    strings:\n        \
         $a = \"PRXSD_DUP_DISK_MARK\"\n    condition:\n        $a\n}}\n"
    );
    let f = Fixture::new(&[("yara/builtin/dup.yar", disk.as_str())]);
    let engine = f.engine();
    let builtin = builtin_rule_text("malware/cross_platform.yar", name);
    let file = f.root().join("dup.txt");
    write(&file, format!("inert PRXSD_DUP_DISK_MARK line\n{builtin}"));
    let result = scan(&engine, &file);
    assert_eq!(result.threat_level, ThreatLevel::Malicious, "{result:?}");
    let named: Vec<&Detection> = result.detections.iter().filter(|d| d.name == name).collect();
    assert_eq!(named.len(), 2, "{result:?}");
    assert!(named.iter().any(|d| d.capped && d.self_match), "{result:?}");
    assert!(
        named
            .iter()
            .any(|d| !d.capped && d.severity == Severity::Critical && d.source.as_deref() == Some("builtin")),
        "{result:?}"
    );
    assert!(result.permits_automatic_action());
    // Without the payload the built-in text alone is capped, and the disk
    // rule does not fire: reported once.
    write(&file, format!("\n{builtin}"));
    let result = scan(&engine, &file);
    assert_rule_capped(&result, name);
    assert_eq!(result.detections.iter().filter(|d| d.name == name).count(), 1);
}

/// Notes around a byte copy of [`RULE`]: every match lies inside verified
/// rule text, so the check caps when its budget allows.
fn rule_in_notes() -> Vec<u8> {
    format!("# Notes\n\nThe rule we use:\n\n{RULE}\n// end of the rule\nMore notes.\n").into_bytes()
}

/// The disk-tier matches of `Self_Test_Rule` on `data`.
fn self_test_matches(engine: &ScanEngine, data: &[u8]) -> Vec<prx_sd_signatures::YaraMatch> {
    let scan = engine.yara.scan(data, &engine.scan_limits(data.len()));
    let disk = scan
        .tiers
        .iter()
        .find(|t| t.tier == prx_sd_signatures::yara::RuleTier::Disk)
        .expect("disk tier");
    disk.matches
        .iter()
        .filter(|m| m.name == "Self_Test_Rule")
        .cloned()
        .collect()
}

/// A budget that answers from a script, one answer per question.
struct ScriptedBudget(std::cell::RefCell<Vec<crate::selfmatch::RescanLimit>>);

impl crate::selfmatch::Budget for ScriptedBudget {
    fn limit(&self, _tier: prx_sd_signatures::yara::RuleTier) -> crate::selfmatch::RescanLimit {
        let mut answers = self.0.borrow_mut();
        assert!(!answers.is_empty(), "asked more often than scripted");
        answers.remove(0)
    }
}

/// Audit F2 (2c): with tier 2's budget spent, the self-match check runs no
/// definition check and no re-scan and caps nothing; the same file with a
/// fresh budget is capped through one re-scan.
#[test]
fn spent_tier2_budget_skips_definition_check_and_caps_nothing() {
    use crate::selfmatch::{CheckBudget, DefinitionCache, self_matches};
    use prx_sd_signatures::yara::RuleTier;
    let f = Fixture::with_rule();
    let engine = f.engine();
    let data = rule_in_notes();
    let matches = self_test_matches(&engine, &data);
    let candidates: Vec<&prx_sd_signatures::YaraMatch> = matches.iter().collect();
    assert_eq!(candidates.len(), 1);
    let limits = engine.scan_limits(data.len());
    let disk = limits.disk.expect("disk limit");

    let fresh = CheckBudget {
        limits,
        tier2_started: std::time::Instant::now(),
    };
    let check = self_matches(
        &engine.yara,
        RuleTier::Disk,
        &data,
        &candidates,
        true,
        &fresh,
        &mut DefinitionCache::default(),
    );
    assert!(check.definition_checked);
    assert_eq!((check.parses, check.rescans, check.found.len()), (1, 1, 1));

    let spent = CheckBudget {
        limits,
        tier2_started: std::time::Instant::now().checked_sub(disk).expect("clock"),
    };
    let check = self_matches(
        &engine.yara,
        RuleTier::Disk,
        &data,
        &candidates,
        true,
        &spent,
        &mut DefinitionCache::default(),
    );
    assert!(!check.definition_checked, "no definition check with the budget spent");
    assert_eq!((check.parses, check.rescans), (0, 0));
    assert!(check.found.is_empty(), "no cap without a re-scan");
}

/// Audit F2 (2c): the budget is asked again before the re-scan; when the
/// definition check used it up, there is no re-scan and no cap. With time
/// left, the re-scan gets exactly the limit the budget gives.
#[test]
fn budget_spent_during_definition_check_gives_no_rescan() {
    use crate::selfmatch::{DefinitionCache, RescanLimit, self_matches};
    use prx_sd_signatures::yara::RuleTier;
    let f = Fixture::with_rule();
    let engine = f.engine();
    let data = rule_in_notes();
    let matches = self_test_matches(&engine, &data);
    let candidates: Vec<&prx_sd_signatures::YaraMatch> = matches.iter().collect();
    let secs = std::time::Duration::from_secs;

    let used_up = ScriptedBudget(std::cell::RefCell::new(vec![
        RescanLimit::Within(secs(1)),
        RescanLimit::Exhausted,
    ]));
    let check = self_matches(
        &engine.yara,
        RuleTier::Disk,
        &data,
        &candidates,
        true,
        &used_up,
        &mut DefinitionCache::default(),
    );
    assert!(check.definition_checked);
    assert_eq!((check.parses, check.rescans), (1, 0));
    assert!(check.found.is_empty());
    assert!(
        used_up.0.borrow().is_empty(),
        "asked before the parse and before the re-scan"
    );

    let left = ScriptedBudget(std::cell::RefCell::new(vec![
        RescanLimit::Within(secs(1)),
        RescanLimit::Within(secs(1)),
    ]));
    let check = self_matches(
        &engine.yara,
        RuleTier::Disk,
        &data,
        &candidates,
        true,
        &left,
        &mut DefinitionCache::default(),
    );
    assert_eq!((check.rescans, check.found.len()), (1, 1));
}

/// Audit F3: the definition check parses a file once; a second tier's check
/// on the same file reuses the parse and reaches the same decision.
#[test]
fn definition_check_parses_once_per_file() {
    use crate::selfmatch::{CheckBudget, DefinitionCache, self_matches};
    use prx_sd_signatures::yara::RuleTier;
    let f = Fixture::with_rule();
    let engine = f.engine();
    let data = rule_in_notes();
    let matches = self_test_matches(&engine, &data);
    let candidates: Vec<&prx_sd_signatures::YaraMatch> = matches.iter().collect();
    let budget = CheckBudget {
        limits: engine.scan_limits(data.len()),
        tier2_started: std::time::Instant::now(),
    };
    let mut cache = DefinitionCache::default();
    let first = self_matches(
        &engine.yara,
        RuleTier::Disk,
        &data,
        &candidates,
        true,
        &budget,
        &mut cache,
    );
    let second = self_matches(
        &engine.yara,
        RuleTier::Disk,
        &data,
        &candidates,
        true,
        &budget,
        &mut cache,
    );
    assert_eq!((first.parses, second.parses), (1, 0));
    assert!(second.definition_checked);
    assert_eq!(first.found, second.found);
    assert_eq!(second.found.len(), 1);
}
