//! Integration test: YARA rule severity with the real built-in rule files
//! (`signatures-db/yara`), laid out the way `write_embedded_rules` and
//! `sd update` lay them out (`test/`, `malware/`, `packer/`, `pua/`, all
//! reported as source `builtin`).
// Test fixtures build signature databases directly; shipped code goes through prx_sd_core::open_signature_db.
#![allow(clippy::disallowed_methods)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::fs;
use std::path::{Path, PathBuf};

use prx_sd_core::{DetectionType, LevelSource, ScanConfig, ScanEngine, ScanResult, Severity, ThreatLevel};
use prx_sd_signatures::SignatureDatabase;

const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

/// A critical rule next to the built-in ones. On this base no built-in
/// critical rule compiles yet (P008 batch 1 repairs them), so the critical
/// path is exercised with this fixture in the same `builtin` layout.
const CRITICAL_FIXTURE: &str = r#"
rule Fixture_Critical_Family
{
    meta:
        description = "Test fixture for a critical built-in rule"
        severity = "critical"
    strings:
        $m = "FIXTURE_CRITICAL_FAMILY_MARKER_7f3a"
    condition:
        $m
}
"#;

fn repo_rules_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../signatures-db/yara")
}

/// Set `path` to `mode` (Unix), whatever the umask or the checkout gave it.
fn set_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
    #[cfg(not(unix))]
    let _ = (path, mode);
}

/// Copy the tree `from` to `to`: directories mode 0755, files 0644, whatever
/// the checkout or the umask gave the source (a tree unpacked from
/// `git archive` as root has 0775 and 0664). The loader skips a rule
/// directory and refuses a rule file writable by group or others.
fn copy_tree(from: &Path, to: &Path) {
    for entry in walkdir::WalkDir::new(from) {
        let entry = entry.unwrap();
        let rel = entry.path().strip_prefix(from).unwrap();
        let dest = to.join(rel);
        if entry.file_type().is_dir() {
            fs::create_dir_all(&dest).unwrap();
            set_mode(&dest, 0o755);
        } else if entry.file_type().is_file() {
            fs::copy(entry.path(), &dest).unwrap();
            set_mode(&dest, 0o644);
        }
    }
}

fn engine() -> (tempfile::TempDir, ScanEngine) {
    let tmp = tempfile::tempdir().unwrap();
    let sig_dir = tmp.path().join("signatures");
    let yara_dir = tmp.path().join("yara");
    fs::create_dir_all(&sig_dir).unwrap();
    copy_tree(&repo_rules_dir(), &yara_dir);
    fs::write(
        yara_dir.join("malware").join("zz_fixture_critical.yar"),
        CRITICAL_FIXTURE,
    )
    .unwrap();

    // Known-bad hash for the hash-layer check.
    let db = SignatureDatabase::open(&sig_dir).unwrap();
    db.import_hashes(&[(
        prx_sd_signatures::hash::sha256_hash(b"severity-test hash payload"),
        "Test.Hash.Severity".to_string(),
    )])
    .unwrap();
    drop(db);

    let config = ScanConfig::default()
        .with_signatures_dir(sig_dir)
        .with_yara_rules_dir(yara_dir)
        .with_quarantine_dir(tmp.path().join("quarantine"))
        .with_scan_threads(1);
    let engine = ScanEngine::new(config).unwrap();
    (tmp, engine)
}

/// A buffer with an MZ header, zero padding, and `body` after the header.
fn mz_with(body: &[u8]) -> Vec<u8> {
    let mut data = vec![0u8; 256];
    data[0] = b'M';
    data[1] = b'Z';
    data.extend_from_slice(body);
    data.extend_from_slice(&[0u8; 64]);
    data
}

fn yara_detections(r: &ScanResult) -> Vec<(String, Severity, LevelSource, Option<String>)> {
    r.detections
        .iter()
        .filter(|d| d.layer == DetectionType::YaraRule)
        .map(|d| (d.name.clone(), d.severity, d.level_source, d.source.clone()))
        .collect()
}

#[test]
fn pecompact_match_is_clean_with_one_info_detection() {
    let (_tmp, engine) = engine();
    let r = engine.scan_bytes(&mz_with(b"PECompact2"), "pecompact.exe");
    assert_eq!(r.threat_level, ThreatLevel::Clean, "{r:?}");
    assert!(!r.permits_automatic_action());
    assert_eq!(
        yara_detections(&r),
        [(
            "PECompact_Packed".to_string(),
            Severity::Info,
            LevelSource::RuleSeverity,
            Some("builtin".to_string())
        )]
    );
    assert!(r.details.iter().any(|d| d == "yara rule: PECompact_Packed (info)"));
    assert_eq!(r.threat_name, None);
}

#[test]
fn upx_sample_is_clean() {
    let (_tmp, engine) = engine();
    let r = engine.scan_bytes(&mz_with(b"UPX0\0\0\0\0UPX1\0\0\0\0UPX!"), "upx.exe");
    assert_eq!(r.threat_level, ThreatLevel::Clean, "{r:?}");
    // Every YARA detection on it is an observation.
    for (name, severity, _, _) in yara_detections(&r) {
        assert_eq!(severity, Severity::Info, "{name}");
    }
}

#[test]
fn pua_remote_admin_tool_sample_is_suspicious() {
    let (_tmp, engine) = engine();
    let r = engine.scan_bytes(b"MZ TeamViewer launcher, silent install, CreateService", "rat.bin");
    assert_eq!(r.threat_level, ThreatLevel::Suspicious, "{r:?}");
    assert_eq!(r.detection_type, Some(DetectionType::YaraRule));
    assert_eq!(r.threat_name.as_deref(), Some("PUA_Remote_Admin_Tool"));
    assert!(!r.permits_automatic_action());
    assert!(yara_detections(&r).contains(&(
        "PUA_Remote_Admin_Tool".to_string(),
        Severity::Low,
        LevelSource::RuleSeverity,
        Some("builtin".to_string())
    )));
}

#[test]
fn eicar_is_malicious_with_rule_severity() {
    let (_tmp, engine) = engine();
    let r = engine.scan_bytes(EICAR, "eicar.com");
    assert_eq!(r.threat_level, ThreatLevel::Malicious, "{r:?}");
    assert!(r.permits_automatic_action());
    let found = yara_detections(&r);
    assert!(found.iter().any(|(name, severity, source, _)| name == "EICAR_Test_File"
        && *severity == Severity::High
        && *source == LevelSource::RuleSeverity));
}

#[test]
fn high_and_critical_builtin_rules_are_malicious() {
    let (_tmp, engine) = engine();
    let r = engine.scan_bytes(b"mimikatz sekurlsa lsadump::sam", "mimi.bin");
    assert_eq!(r.threat_level, ThreatLevel::Malicious, "{r:?}");
    assert_eq!(r.threat_name.as_deref(), Some("PUA_HackTool_Mimikatz"));

    let r = engine.scan_bytes(b"..FIXTURE_CRITICAL_FAMILY_MARKER_7f3a..", "family.bin");
    assert_eq!(r.threat_level, ThreatLevel::Malicious, "{r:?}");
    assert_eq!(r.threat_name.as_deref(), Some("Fixture_Critical_Family"));
    assert_eq!(r.detections[0].severity, Severity::Critical);
    assert!(r.permits_automatic_action());
}

#[test]
fn hash_hit_is_malicious_with_hash_match_detection() {
    let (_tmp, engine) = engine();
    let r = engine.scan_bytes(b"severity-test hash payload", "hash.bin");
    assert_eq!(r.threat_level, ThreatLevel::Malicious);
    assert_eq!(r.detection_type, Some(DetectionType::Hash));
    assert_eq!(r.detections.len(), 1);
    assert_eq!(r.detections[0].level_source, LevelSource::HashMatch);
    assert_eq!(r.detections[0].severity, Severity::High);
    assert_eq!(r.detections[0].name, "Test.Hash.Severity");
}

/// A `critical` rule matching `marker`.
fn critical_rule(name: &str, marker: &str) -> String {
    format!("rule {name} {{ meta: severity = \"critical\" strings: $m = \"{marker}\" condition: $m }}")
}

#[test]
fn shipped_caps_decide_by_source_directory_in_the_engine() {
    let tmp = tempfile::tempdir().unwrap();
    let sig_dir = tmp.path().join("signatures");
    let yara_dir = tmp.path().join("yara");
    fs::create_dir_all(&sig_dir).unwrap();
    for (rel, name, marker) in [
        (
            "yara-rules/community.yar",
            "Community_Critical",
            "CAP_MARKER_COMMUNITY_41d2",
        ),
        ("inquest/feed.yar", "Feed_Critical", "CAP_MARKER_FEED_41d2"),
        ("eset/family.yar", "Vendor_Critical", "CAP_MARKER_VENDOR_41d2"),
        // A subdirectory whose name is not a valid source name.
        ("My Rules/pack.yar", "Invalid_Dir_Critical", "CAP_MARKER_INVALID_41d2"),
        // O5: a downloaded built-in file held at medium.
        (
            "builtin/macos/macos_malware.yar",
            "Builtin_Download_Critical",
            "CAP_MARKER_O5_41d2",
        ),
    ] {
        let path = yara_dir.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, critical_rule(name, marker)).unwrap();
    }
    let config = ScanConfig::default()
        .with_signatures_dir(sig_dir)
        .with_yara_rules_dir(yara_dir)
        .with_quarantine_dir(tmp.path().join("quarantine"))
        .with_scan_threads(1);
    let engine = ScanEngine::new(config).unwrap();

    for (marker, source, name, level_source) in [
        (
            "CAP_MARKER_COMMUNITY_41d2",
            "yara-rules",
            "Community_Critical",
            LevelSource::ShippedOverride,
        ),
        (
            "CAP_MARKER_FEED_41d2",
            "inquest",
            "Feed_Critical",
            LevelSource::ShippedOverride,
        ),
        (
            "CAP_MARKER_INVALID_41d2",
            "(unattributed)",
            "Invalid_Dir_Critical",
            LevelSource::ShippedOverride,
        ),
    ] {
        let r = engine.scan_bytes(marker.as_bytes(), "capped.bin");
        assert_eq!(r.threat_level, ThreatLevel::Suspicious, "{r:?}");
        assert!(!r.permits_automatic_action());
        let d = &r.detections[0];
        assert_eq!(
            (
                d.name.as_str(),
                d.source.as_deref(),
                d.severity,
                d.level_source,
                d.capped,
                d.uncapped_severity
            ),
            (
                name,
                Some(source),
                Severity::Medium,
                level_source,
                true,
                Some(Severity::Critical)
            )
        );
    }

    let r = engine.scan_bytes(b"CAP_MARKER_VENDOR_41d2", "vendor.bin");
    assert_eq!(r.threat_level, ThreatLevel::Malicious, "{r:?}");
    assert!(r.permits_automatic_action());
    assert_eq!(
        (
            r.detections[0].severity,
            r.detections[0].capped,
            r.detections[0].uncapped_severity
        ),
        (Severity::Critical, false, None)
    );

    let r = engine.scan_bytes(b"CAP_MARKER_O5_41d2", "o5.bin");
    assert_eq!(r.threat_level, ThreatLevel::Suspicious, "{r:?}");
    assert!(!r.permits_automatic_action());
    let d = &r.detections[0];
    assert_eq!(
        (d.source.as_deref(), d.severity, d.level_source, d.capped),
        (Some("builtin"), Severity::Medium, LevelSource::ShippedOverride, false)
    );
}
