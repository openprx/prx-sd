//! Integration tests for the `sd` CLI binary.
//!
//! These tests spawn the actual binary and verify command-line behavior.
// Test fixtures build signature databases directly; shipped code goes through prx_sd_core::open_signature_db.
#![allow(clippy::disallowed_methods)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
use assert_cmd::Command;
use predicates::prelude::*;
use sha2::{Digest, Sha256};
use std::fs;

/// Helper: create a temp data directory with the minimal structure
/// the engine requires (signatures LMDB + empty yara dir).
fn setup_data_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let sig_dir = dir.path().join("signatures");
    let yara_dir = dir.path().join("yara");
    let quarantine_dir = dir.path().join("quarantine");
    fs::create_dir_all(&sig_dir).unwrap();
    fs::create_dir_all(&yara_dir).unwrap();
    fs::create_dir_all(&quarantine_dir).unwrap();

    // Open the LMDB env so the directories are properly initialised.
    let _db = prx_sd_signatures::SignatureDatabase::open(&sig_dir).unwrap();

    // Write a trivial YARA rule so the yara dir is non-empty and
    // first_run_setup is skipped.
    fs::write(yara_dir.join("stub.yar"), r"rule Stub { condition: false }").unwrap();

    // Write a minimal config.json so first-run setup is skipped.
    let config = serde_json::json!({});
    fs::write(
        dir.path().join("config.json"),
        serde_json::to_string_pretty(&config).unwrap(),
    )
    .unwrap();

    dir
}

fn sd_cmd() -> Command {
    let mut cmd = Command::cargo_bin("sd").unwrap();
    cmd.env_remove("JOURNAL_STREAM");
    cmd
}

/// Compute the SHA-256 hex digest of the given data.
fn sha256_hex(data: &[u8]) -> String {
    use std::fmt::Write;
    let hash = Sha256::digest(data);
    hash.iter().fold(String::new(), |mut acc, b| {
        let _ = write!(acc, "{b:02x}");
        acc
    })
}

#[test]
fn scan_clean_file_exits_success() {
    let data_dir = setup_data_dir();
    let file = data_dir.path().join("clean.txt");
    fs::write(&file, "This is a clean file.").unwrap();

    sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "scan",
            file.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Clean"));
}

#[test]
fn scan_nonexistent_file_fails() {
    let data_dir = setup_data_dir();

    sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "scan",
            "/tmp/__sd_test_nonexistent_file_xyz__",
        ])
        .assert()
        .failure();
}

#[test]
fn scan_directory_exits_success() {
    let data_dir = setup_data_dir();
    let scan_dir = data_dir.path().join("target_dir");
    fs::create_dir_all(&scan_dir).unwrap();
    fs::write(scan_dir.join("a.txt"), "alpha").unwrap();
    fs::write(scan_dir.join("b.txt"), "bravo").unwrap();

    sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "scan",
            scan_dir.to_str().unwrap(),
        ])
        .assert()
        .success();
}

#[test]
fn scan_json_output_is_valid_json() {
    let data_dir = setup_data_dir();
    let file = data_dir.path().join("test.txt");
    fs::write(&file, "test content").unwrap();

    let output = sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "scan",
            "--json",
            file.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(parsed.is_array());
    let arr = parsed.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["threat_level"], "Clean");
}

#[test]
fn info_command_exits_success() {
    let data_dir = setup_data_dir();

    sd_cmd()
        .args(["--data-dir", data_dir.path().to_str().unwrap(), "info"])
        .assert()
        .success();
}

#[test]
fn import_valid_blocklist() {
    let data_dir = setup_data_dir();

    // Create a blocklist file with one valid entry.
    let blocklist = data_dir.path().join("blocklist.txt");
    // SHA-256 of "malware_test" (64 hex chars).
    let hash_hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    fs::write(&blocklist, format!("{hash_hex} Test.Malware.Import\n")).unwrap();

    sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "import",
            blocklist.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Imported"));
}

/// P007 batch 3: `sd import` routes each hash by its hex length and counts
/// the lines it rejects; a file listed by its MD5 alone is then detected.
#[test]
fn import_routes_md5_and_sha1_and_counts_rejected_lines() {
    let data_dir = setup_data_dir();
    let dd = data_dir.path().to_str().unwrap();
    let md5_sample = b"synthetic_cli_md5_listed_sample";
    let sha1_sample = b"synthetic_cli_sha1_listed_sample";
    let blocklist = data_dir.path().join("routed.txt");
    fs::write(
        &blocklist,
        format!(
            "{} Test.Cli.Md5\n{} Test.Cli.Sha1\n{} Test.Cli.Rejected\n",
            prx_sd_signatures::hash::md5_hex(md5_sample),
            prx_sd_signatures::hash::sha1_hex(sha1_sample),
            "a".repeat(48),
        ),
    )
    .unwrap();

    sd_cmd()
        .args(["--data-dir", dd, "import", blocklist.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("Imported 2 hash entries"))
        .stdout(predicate::str::contains("SHA-256: 0, SHA-1: 1, MD5: 1"))
        .stderr(predicate::str::contains("skipped 1 line(s)"));

    for (sample, name) in [(&md5_sample[..], "Test.Cli.Md5"), (&sha1_sample[..], "Test.Cli.Sha1")] {
        let file = data_dir.path().join(format!("{name}.bin"));
        fs::write(&file, sample).unwrap();
        sd_cmd()
            .args(["--data-dir", dd, "scan", file.to_str().unwrap()])
            .assert()
            .success()
            .stdout(predicate::str::contains("MALICIOUS"))
            .stdout(predicate::str::contains(name));
    }
}

#[test]
fn import_nonexistent_file_fails() {
    let data_dir = setup_data_dir();

    sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "import",
            "/tmp/__sd_test_no_such_blocklist__",
        ])
        .assert()
        .failure();
}

#[test]
fn quarantine_list_exits_success() {
    let data_dir = setup_data_dir();

    sd_cmd()
        .args(["--data-dir", data_dir.path().to_str().unwrap(), "quarantine", "list"])
        .assert()
        .success();
}

/// `sd quarantine stats` reports the entries of a vault written before the
/// vault format 3 (the fixture of `prx-sd-quarantine`: a text file and the
/// EICAR test file), `sd quarantine migrate` reseals them, and they still
/// restore.
#[cfg(unix)]
#[test]
fn quarantine_migrate_reseals_a_vault_of_an_earlier_version() {
    use std::os::unix::fs::PermissionsExt;

    let data_dir = setup_data_dir();
    let dd = data_dir.path().to_str().unwrap();
    let vault = data_dir.path().join("quarantine");
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../quarantine/tests/fixtures/vault-v1");
    fs::create_dir_all(vault.join("meta")).unwrap();
    fs::set_permissions(&vault, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(vault.join("meta"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::copy(fixture.join("key.bin"), vault.join(".key")).unwrap();
    let notes = "ba72f6a4-cf2d-4a24-883f-774944d16c38";
    for id in [notes, "c8a03a22-9971-4cba-883e-f2bed91cfedc"] {
        for name in [format!("{id}.enc"), format!("meta/{id}.json")] {
            fs::copy(fixture.join(&name), vault.join(&name)).unwrap();
            fs::set_permissions(vault.join(&name), fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    fs::set_permissions(vault.join(".key"), fs::Permissions::from_mode(0o600)).unwrap();

    sd_cmd()
        .args(["--data-dir", dd, "quarantine", "stats"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Legacy:       2"));
    sd_cmd()
        .args(["--data-dir", dd, "quarantine", "migrate"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Migrated 2 quarantine entr(ies)"));
    sd_cmd()
        .args(["--data-dir", dd, "quarantine", "stats"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Legacy:").not());
    assert!(!vault.join(format!("{notes}.enc")).exists());

    let out = data_dir.path().join("notes-restored.txt");
    sd_cmd()
        .args([
            "--data-dir",
            dd,
            "quarantine",
            "restore",
            &notes[..8],
            "--to",
            out.to_str().unwrap(),
        ])
        .assert()
        .success();
    assert_eq!(
        fs::read(&out).unwrap(),
        b"PRX-SD vault v1 fixture: an inert text file.\nLine two.\n"
    );
}

// ──────────────────────────────────────────────────────────────────────
// End-to-end business flow tests
// ──────────────────────────────────────────────────────────────────────

/// 1. Import a hash, create a file with that content, scan it, verify MALICIOUS.
#[test]
fn scan_detects_malicious_file_by_hash() {
    let data_dir = setup_data_dir();

    // Compute a SHA-256 of known content and import it as malicious.
    let malware_content = b"this_is_definitely_malware_content_unique_12345";
    let hash = sha256_hex(malware_content);
    let blocklist = data_dir.path().join("mal.txt");
    fs::write(&blocklist, format!("{hash} Test.Trojan.E2E\n")).unwrap();

    sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "import",
            blocklist.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Imported"));

    // Write the "malware" file and scan it.
    let malfile = data_dir.path().join("malware.bin");
    fs::write(&malfile, malware_content).unwrap();

    sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "scan",
            malfile.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("MALICIOUS"))
        .stdout(predicate::str::contains("Test.Trojan.E2E"));
}

/// 2. Import hash, create malware, scan with --auto-quarantine, verify quarantine list.
#[test]
fn scan_with_auto_quarantine() {
    let data_dir = setup_data_dir();

    let malware_content = b"auto_quarantine_test_payload_e2e_unique";
    let hash = sha256_hex(malware_content);
    let blocklist = data_dir.path().join("aq_mal.txt");
    fs::write(&blocklist, format!("{hash} Test.Quarantine.AQ\n")).unwrap();

    sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "import",
            blocklist.to_str().unwrap(),
        ])
        .assert()
        .success();

    let malfile = data_dir.path().join("aq_malware.bin");
    fs::write(&malfile, malware_content).unwrap();

    // Scan with auto-quarantine.
    sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "scan",
            "--auto-quarantine",
            malfile.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Quarantined"));

    // The quarantine list should now show the entry.
    sd_cmd()
        .args(["--data-dir", data_dir.path().to_str().unwrap(), "quarantine", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Test.Quarantine.AQ"));
}

/// 3. Import hash, scan with --json, verify JSON has `threat_level` "Malicious".
#[test]
fn scan_with_json_output_contains_threat() {
    let data_dir = setup_data_dir();

    let malware_content = b"json_output_malware_test_payload_unique_xyz";
    let hash = sha256_hex(malware_content);
    let blocklist = data_dir.path().join("json_mal.txt");
    fs::write(&blocklist, format!("{hash} Test.JSON.Mal\n")).unwrap();

    sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "import",
            blocklist.to_str().unwrap(),
        ])
        .assert()
        .success();

    let malfile = data_dir.path().join("json_malware.bin");
    fs::write(&malfile, malware_content).unwrap();

    let output = sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "scan",
            "--json",
            malfile.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let arr = parsed.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["threat_level"], "Malicious");
    assert_eq!(arr[0]["threat_name"], "Test.JSON.Mal");
    // The identity of the scanned file (P002 batch 1e design 14.2 item 3).
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::metadata(&malfile).unwrap();
        assert_eq!(arr[0]["file_stamp"]["ino"], meta.ino());
        assert_eq!(arr[0]["file_stamp"]["size"], meta.size());
    }
}

/// P002 batch 1e design 14.6: `sd scan <relative dir> --remediate` with a
/// `Delete` policy deletes the detected file; the relative result path is
/// made absolute against the physical working directory before the delete.
#[test]
fn scan_remediate_relative_path_deletes_detected_file() {
    let data_dir = setup_data_dir();
    let blocklist = data_dir.path().join("eicar_hash.txt");
    fs::write(&blocklist, format!("{} Test.EICAR.Relative\n", sha256_hex(EICAR))).unwrap();
    sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "import",
            blocklist.to_str().unwrap(),
        ])
        .assert()
        .success();
    let policy = serde_json::json!({
        "on_malicious": ["Delete"],
        "on_suspicious": ["Report"],
        "whitelist_hashes": [],
        "whitelist_paths": [],
        "kill_processes": false,
        "clean_persistence": false,
        "network_isolation": false,
        "audit_logging": true
    });
    fs::write(data_dir.path().join("remediation_policy.json"), policy.to_string()).unwrap();

    let work = data_dir.path().join("work");
    let detected = work.join("rel").join("dir").join("eicar.com");
    fs::create_dir_all(detected.parent().unwrap()).unwrap();
    fs::write(&detected, EICAR).unwrap();
    let data = data_dir.path().canonicalize().unwrap();

    sd_cmd()
        .current_dir(&work)
        .args(["--data-dir", data.to_str().unwrap(), "scan", "rel/dir", "--remediate"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Test.EICAR.Relative"))
        .stdout(predicate::str::contains("Deleted"))
        .stdout(predicate::str::contains("FAIL").not());
    assert!(!detected.exists(), "the detected file is deleted");
}

/// 4. Scan a directory and generate an HTML report via --report.
#[test]
fn scan_with_report_generates_html() {
    let data_dir = setup_data_dir();
    let scan_dir = data_dir.path().join("report_target");
    fs::create_dir_all(&scan_dir).unwrap();
    fs::write(scan_dir.join("file1.txt"), "alpha content").unwrap();
    fs::write(scan_dir.join("file2.txt"), "bravo content").unwrap();

    let report_path = data_dir.path().join("report.html");

    sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "scan",
            "--report",
            report_path.to_str().unwrap(),
            scan_dir.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Report saved to"));

    // Verify the report file exists and contains expected HTML.
    assert!(report_path.exists(), "HTML report file must exist");
    let html = fs::read_to_string(&report_path).unwrap();
    assert!(html.contains("<!DOCTYPE html>"), "report must be HTML");
    assert!(html.contains("Sylvode SD Scan Report"), "report must have title");
    assert!(html.contains("Total Files"), "report must show summary stats");
}

/// 5. Policy show → set → show (verify change) → reset.
#[test]
fn policy_show_set_reset_flow() {
    let data_dir = setup_data_dir();
    let dd = data_dir.path().to_str().unwrap();

    // Show default policy.
    sd_cmd()
        .args(["--data-dir", dd, "policy", "show"])
        .assert()
        .success()
        .stdout(predicate::str::contains("on_malicious"));

    // Set on_malicious to "kill,quarantine".
    sd_cmd()
        .args(["--data-dir", dd, "policy", "set", "on_malicious", "kill,quarantine"])
        .assert()
        .success()
        .stdout(predicate::str::contains("policy updated"));

    // Show again — verify new value is persisted.
    sd_cmd()
        .args(["--data-dir", dd, "policy", "show"])
        .assert()
        .success()
        .stdout(predicate::str::contains("KillProcess"))
        .stdout(predicate::str::contains("Quarantine"));

    // Reset to defaults.
    sd_cmd()
        .args(["--data-dir", dd, "policy", "reset"])
        .assert()
        .success()
        .stdout(predicate::str::contains("reset to defaults"));
}

/// 6. Config set and show.
#[test]
fn config_set_and_show() {
    let data_dir = setup_data_dir();
    let dd = data_dir.path().to_str().unwrap();

    // Set a config key.
    sd_cmd()
        .args(["--data-dir", dd, "config", "set", "vt_api_key", "test123"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Set"));

    // Show — credentials are redacted in output while persisted on disk.
    sd_cmd()
        .args(["--data-dir", dd, "config", "show"])
        .assert()
        .success()
        .stdout(predicate::str::contains("[SET]"))
        .stdout(predicate::str::contains("test123").not());
    let stored = fs::read_to_string(data_dir.path().join("config.json")).unwrap();
    assert!(stored.contains("test123"));

    // Negative control (T-13): corrupted config.json must fail closed and never be overwritten.
    let corrupted = "{ not valid json";
    fs::write(data_dir.path().join("config.json"), corrupted).unwrap();
    sd_cmd()
        .args(["--data-dir", dd, "config", "set", "scan_threads", "2"])
        .assert()
        .failure();
    assert_eq!(
        fs::read_to_string(data_dir.path().join("config.json")).unwrap(),
        corrupted
    );
}

/// 7. Import `ClamAV` .hdb file with synthetic MD5 entries.
#[test]
fn import_clamav_with_synthetic_hdb() {
    let data_dir = setup_data_dir();

    // Create a .hdb file (ClamAV MD5 hash signature format):
    //   md5_hex:filesize:name
    let hdb_content = "\
aabbccddaabbccddaabbccddaabbccdd:1024:Test.ClamAV.HDB-1\n\
11223344112233441122334411223344:*:Test.ClamAV.HDB-2\n";

    let hdb_path = data_dir.path().join("test.hdb");
    fs::write(&hdb_path, hdb_content).unwrap();

    sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "import-clamav",
            hdb_path.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("ClamAV import complete"))
        .stdout(predicate::str::contains("MD5"));
}

/// 8. Quarantine full lifecycle: import → scan --auto-quarantine → list → restore → list empty.
#[test]
fn quarantine_full_lifecycle() {
    let data_dir = setup_data_dir();
    let dd = data_dir.path().to_str().unwrap();

    // Import a malicious hash.
    let malware_content = b"quarantine_lifecycle_test_content_unique_abcdef";
    let hash = sha256_hex(malware_content);
    let blocklist = data_dir.path().join("ql_mal.txt");
    fs::write(&blocklist, format!("{hash} Test.QLF.Trojan\n")).unwrap();

    sd_cmd()
        .args(["--data-dir", dd, "import", blocklist.to_str().unwrap()])
        .assert()
        .success();

    // Write malware file and scan with auto-quarantine.
    let malfile = data_dir.path().join("ql_malware.bin");
    fs::write(&malfile, malware_content).unwrap();

    sd_cmd()
        .args(["--data-dir", dd, "scan", "--auto-quarantine", malfile.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("Quarantined"));

    // Quarantine list should show the entry.
    let list_output = sd_cmd()
        .args(["--data-dir", dd, "quarantine", "list"])
        .output()
        .unwrap();
    assert!(list_output.status.success());
    let list_stdout = String::from_utf8_lossy(&list_output.stdout);
    assert!(
        list_stdout.contains("Test.QLF.Trojan"),
        "quarantine list must show the threat name"
    );

    // Extract the quarantine ID (first 8 chars of UUID shown in the table).
    let id = list_stdout
        .lines()
        .find(|line| line.contains("Test.QLF.Trojan"))
        .expect("must find entry line")
        .split_whitespace()
        .next()
        .expect("must have ID column")
        .to_string();

    // Restore the file to a safe temp location.
    let restore_target = data_dir.path().join("restored_malware.bin");
    sd_cmd()
        .args([
            "--data-dir",
            dd,
            "quarantine",
            "restore",
            &id,
            "--to",
            restore_target.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Restored"));

    // Verify the restored file has the original content.
    let restored = fs::read(&restore_target).unwrap();
    assert_eq!(restored, malware_content);

    // Quarantine list should now be empty (restore deletes the entry).
    sd_cmd()
        .args(["--data-dir", dd, "quarantine", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("No quarantined files"));
}

/// 8b. `quarantine restore --to <relative>` resolves against the caller's
/// current directory (the vault itself refuses relative targets).
#[test]
fn quarantine_restore_to_relative_path() {
    let data_dir = setup_data_dir();
    let dd = data_dir.path().to_str().unwrap();

    let malware_content = b"quarantine_relative_restore_unique_123456";
    let blocklist = data_dir.path().join("rel_mal.txt");
    fs::write(&blocklist, format!("{} Test.Rel.Trojan\n", sha256_hex(malware_content))).unwrap();
    sd_cmd()
        .args(["--data-dir", dd, "import", blocklist.to_str().unwrap()])
        .assert()
        .success();

    let malfile = data_dir.path().join("rel_malware.bin");
    fs::write(&malfile, malware_content).unwrap();
    sd_cmd()
        .args(["--data-dir", dd, "scan", "--auto-quarantine", malfile.to_str().unwrap()])
        .assert()
        .success();

    let list_output = sd_cmd()
        .args(["--data-dir", dd, "quarantine", "list"])
        .output()
        .unwrap();
    let list_stdout = String::from_utf8_lossy(&list_output.stdout);
    let id = list_stdout
        .lines()
        .find(|line| line.contains("Test.Rel.Trojan"))
        .and_then(|line| line.split_whitespace().next())
        .expect("quarantine entry id")
        .to_string();

    let work = data_dir.path().join("work");
    fs::create_dir(&work).unwrap();
    sd_cmd()
        .current_dir(&work)
        .args([
            "--data-dir",
            dd,
            "quarantine",
            "restore",
            &id,
            "--to",
            "restored_rel.bin",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Restored"));
    assert_eq!(fs::read(work.join("restored_rel.bin")).unwrap(), malware_content);
}

/// Quarantine `content` through `import` and `scan --auto-quarantine` and
/// return the entry id prefix shown by `quarantine list`.
fn quarantine_through_scan(data_dir: &tempfile::TempDir, content: &[u8], name: &str) -> String {
    let file = data_dir.path().join(format!("{name}.bin"));
    quarantine_file_through_scan(data_dir, content, name, &file)
}

/// As [`quarantine_through_scan`], for the file at `file`.
fn quarantine_file_through_scan(
    data_dir: &tempfile::TempDir,
    content: &[u8],
    name: &str,
    file: &std::path::Path,
) -> String {
    let dd = data_dir.path().to_str().unwrap();
    let blocklist = data_dir.path().join(format!("{name}.txt"));
    fs::write(&blocklist, format!("{} {name}\n", sha256_hex(content))).unwrap();
    sd_cmd()
        .args(["--data-dir", dd, "import", blocklist.to_str().unwrap()])
        .assert()
        .success();
    fs::write(file, content).unwrap();
    sd_cmd()
        .args(["--data-dir", dd, "scan", "--auto-quarantine", file.to_str().unwrap()])
        .assert()
        .success();
    let list = sd_cmd()
        .args(["--data-dir", dd, "quarantine", "list"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&list.stdout)
        .lines()
        .find(|line| line.contains(name))
        .and_then(|line| line.split_whitespace().next())
        .expect("quarantine entry id")
        .to_string()
}

/// 8c. An existing target without `--overwrite`: refused, naming the flag.
#[test]
fn quarantine_restore_existing_target_names_overwrite_flag() {
    let data_dir = setup_data_dir();
    let dd = data_dir.path().to_str().unwrap();
    let id = quarantine_through_scan(&data_dir, b"restore_existing_target_unique_7c1", "Test.Exist.One");
    let target = data_dir.path().join("existing.txt");
    fs::write(&target, b"keep me").unwrap();
    sd_cmd()
        .write_stdin("y\n")
        .args([
            "--data-dir",
            dd,
            "quarantine",
            "restore",
            &id,
            "--to",
            target.to_str().unwrap(),
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "already exists. Use --overwrite to replace it.",
        ));
    assert_eq!(fs::read(&target).unwrap(), b"keep me");
}

/// 8d. `--overwrite --yes` replaces the existing file without asking.
#[test]
fn quarantine_restore_overwrite_with_yes_replaces() {
    let data_dir = setup_data_dir();
    let dd = data_dir.path().to_str().unwrap();
    let content = b"restore_overwrite_yes_unique_9d2";
    let id = quarantine_through_scan(&data_dir, content, "Test.Exist.Two");
    let target = data_dir.path().join("existing.txt");
    fs::write(&target, b"old").unwrap();
    sd_cmd()
        .write_stdin("")
        .args([
            "--data-dir",
            dd,
            "quarantine",
            "restore",
            &id,
            "--to",
            target.to_str().unwrap(),
            "--overwrite",
            "--yes",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Restored").and(predicate::str::contains(", mode 0")));
    assert_eq!(fs::read(&target).unwrap(), content);
}

/// 8e. `--overwrite` without a terminal and without `--yes`: refused.
#[test]
fn quarantine_restore_overwrite_without_tty_or_yes_refuses() {
    let data_dir = setup_data_dir();
    let dd = data_dir.path().to_str().unwrap();
    let id = quarantine_through_scan(&data_dir, b"restore_overwrite_no_tty_unique_4e3", "Test.Exist.Three");
    let target = data_dir.path().join("existing.txt");
    fs::write(&target, b"keep me").unwrap();
    // Standard input is a pipe, not a terminal; an answer on it is not read.
    sd_cmd()
        .write_stdin("y\n")
        .args([
            "--data-dir",
            dd,
            "quarantine",
            "restore",
            &id,
            "--to",
            target.to_str().unwrap(),
            "--overwrite",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("run on a terminal or add --yes"));
    assert_eq!(fs::read(&target).unwrap(), b"keep me");
    // The entry is still in the vault.
    sd_cmd()
        .args(["--data-dir", dd, "quarantine", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Test.Exist.Three"));
}

/// 8f. The original path's parent replaced by the user's own symbolic link
/// to another directory of theirs after the quarantine: the link is in a
/// directory only the user can change, so the walk follows it (design 2.2
/// rule 2) and the restore succeeds into the link's target, saying so.
#[cfg(unix)]
#[test]
fn quarantine_restore_through_own_symlinked_parent_says_so() {
    let data_dir = setup_data_dir();
    let dd = data_dir.path().to_str().unwrap();
    let base = data_dir.path().canonicalize().unwrap();
    let orig = base.join("orig");
    let other = base.join("other");
    fs::create_dir(&orig).unwrap();
    fs::create_dir(&other).unwrap();
    let file = orig.join("payload.bin");
    let id = quarantine_file_through_scan(
        &data_dir,
        b"restore_own_symlink_parent_unique_8f1",
        "Test.Link.One",
        &file,
    );
    assert!(!file.exists(), "quarantined");
    fs::remove_dir_all(&orig).unwrap();
    std::os::unix::fs::symlink("other", &orig).unwrap();
    let out = sd_cmd()
        .args(["--data-dir", dd, "quarantine", "restore", &id])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}{}", String::from_utf8_lossy(&out.stderr));
    let written = other.join("payload.bin");
    assert_eq!(fs::read(&written).unwrap(), b"restore_own_symlink_parent_unique_8f1");
    assert!(
        stdout.contains(&format!("-> \"{}\"", written.display())),
        "the physical path is reported: {stdout}"
    );
    assert!(
        stdout.contains(&format!("\"{}\" leads there through a symbolic link", file.display())),
        "the link is named: {stdout}"
    );
}

/// 9. YARA rule detection: write a custom rule, create matching file, scan.
#[test]
fn scan_yara_rule_detection() {
    let data_dir = setup_data_dir();
    let yara_dir = data_dir.path().join("yara");

    // Write a YARA rule that matches a specific string.
    let rule = r#"
rule E2E_Test_Malware {
    meta:
        description = "E2E test rule"
        threat_name = "Test.YARA.E2E"
    strings:
        $magic = "YARA_E2E_DETECTION_MARKER_XYZ_42"
    condition:
        $magic
}
"#;
    fs::write(yara_dir.join("e2e_test.yar"), rule).unwrap();

    // Create a file containing the matching string.
    let target = data_dir.path().join("yara_target.bin");
    fs::write(&target, b"some preamble YARA_E2E_DETECTION_MARKER_XYZ_42 some epilogue").unwrap();

    sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "scan",
            target.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("E2E_Test_Malware"));
}

/// 10. Webhook add → list → remove → list (empty).
#[test]
fn webhook_add_list_remove() {
    let data_dir = setup_data_dir();
    let dd = data_dir.path().to_str().unwrap();

    // Add a webhook.
    sd_cmd()
        .args([
            "--data-dir",
            dd,
            "webhook",
            "add",
            "test-hook",
            "https://example.com/hook",
            "--format",
            "generic",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Added webhook"));

    // List webhooks — should show test-hook.
    sd_cmd()
        .args(["--data-dir", dd, "webhook", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("test-hook"))
        .stdout(predicate::str::contains("https://example.com/hook"));

    // Remove the webhook.
    sd_cmd()
        .args(["--data-dir", dd, "webhook", "remove", "test-hook"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Removed webhook"));

    // List again — should be empty.
    sd_cmd()
        .args(["--data-dir", dd, "webhook", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("No webhook endpoints configured"));
}

/// 11. Scan with --exclude pattern: .log files should be skipped.
#[test]
fn scan_excludes_pattern() {
    let data_dir = setup_data_dir();
    let scan_dir = data_dir.path().join("exclude_target");
    fs::create_dir_all(&scan_dir).unwrap();
    fs::write(scan_dir.join("normal.txt"), "normal content").unwrap();
    fs::write(scan_dir.join("debug.log"), "log content").unwrap();

    let output = sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "scan",
            "--json",
            "--exclude",
            "*.log",
            scan_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let arr = parsed.as_array().unwrap();

    // The .log file should not appear in results.
    let paths: Vec<String> = arr
        .iter()
        .map(|v| v["path"].as_str().unwrap_or("").to_string())
        .collect();
    assert!(
        !paths.iter().any(|p| std::path::Path::new(p)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("log"))),
        "excluded .log file should not appear in scan results: {paths:?}"
    );
    assert!(
        paths.iter().any(|p| p.ends_with("normal.txt")),
        "non-excluded file must appear in results: {paths:?}"
    );
}

/// 12. Info command shows database stats after importing hashes.
#[test]
fn info_command_shows_database_stats() {
    let data_dir = setup_data_dir();
    let dd = data_dir.path().to_str().unwrap();

    // Import a few hashes.
    let blocklist = data_dir.path().join("info_test.txt");
    let content = format!(
        "{} Info.Test.One\n{} Info.Test.Two\n{} Info.Test.Three\n",
        sha256_hex(b"info_test_one"),
        sha256_hex(b"info_test_two"),
        sha256_hex(b"info_test_three"),
    );
    fs::write(&blocklist, content).unwrap();

    sd_cmd()
        .args(["--data-dir", dd, "import", blocklist.to_str().unwrap()])
        .assert()
        .success();

    // Info should show the hash count.
    sd_cmd()
        .args(["--data-dir", dd, "info"])
        .assert()
        .success()
        .stdout(predicate::str::contains("SHA-256 hash count"))
        .stdout(predicate::str::contains("3"));
}

/// 13. Import `ClamAV` synthetic CVD file (512-byte header + tar.gz with .hdb).
#[test]
fn import_clamav_with_synthetic_cvd() {
    use flate2::Compression;
    use flate2::write::GzEncoder;

    let data_dir = setup_data_dir();

    // Build the .hdb content (ClamAV MD5 format: md5:size:name).
    let hdb_content = "\
aabbccddaabbccddaabbccddaabbccdd:1024:CVD.Test.Malware-1\n\
11223344112233441122334411223344:*:CVD.Test.Malware-2\n\
deadbeefdeadbeefdeadbeefdeadbeef:512:CVD.Test.Malware-3\n";

    // Build a tar.gz containing the .hdb file.
    let mut tar_buf = Vec::new();
    {
        let gz = GzEncoder::new(&mut tar_buf, Compression::fast());
        let mut tar_builder = tar::Builder::new(gz);

        let data = hdb_content.as_bytes();
        let mut header = tar::Header::new_gnu();
        header.set_path("test.hdb").unwrap();
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        tar_builder.append(&header, data).unwrap();
        tar_builder.finish().unwrap();
    }

    // Build a CVD: 512-byte header + tar.gz payload.
    let header_str = "ClamAV-VDB:01 Jan 2025:999:3:90:abc123hash:testbuilder:0";
    let mut cvd_data = vec![0u8; 512];
    cvd_data[..header_str.len()].copy_from_slice(header_str.as_bytes());
    cvd_data.extend_from_slice(&tar_buf);

    let cvd_path = data_dir.path().join("test.cvd");
    fs::write(&cvd_path, &cvd_data).unwrap();

    sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "import-clamav",
            cvd_path.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("ClamAV import complete"))
        .stdout(predicate::str::contains("MD5"));
}

// ── adblock log: no write through links, FIFOs or devices ───────────────────

/// A data directory whose adblock cache blocks `ads.example.com` without any
/// network access (fresh cached list, long sync interval).
fn adblock_data_dir() -> tempfile::TempDir {
    let dir = setup_data_dir();
    let ab = dir.path().join("adblock");
    fs::create_dir_all(ab.join("lists")).unwrap();
    let config = serde_json::json!({
        "sources": [{"name": "Local", "url": "https://lists.invalid/l.txt", "category": "Ads", "enabled": true}],
        "sync_interval_secs": 999_999,
        "enabled": true
    });
    fs::write(ab.join("adblock_config.json"), config.to_string()).unwrap();
    fs::write(ab.join("lists/Local.txt"), "||ads.example.com^\n").unwrap();
    dir
}

fn adblock_check_blocked(dir: &tempfile::TempDir) {
    sd_cmd()
        .args([
            "--data-dir",
            dir.path().to_str().unwrap(),
            "adblock",
            "check",
            "ads.example.com",
        ])
        .timeout(std::time::Duration::from_secs(60))
        .assert()
        .success()
        .stdout(predicate::str::contains("BLOCKED"));
}

#[test]
fn adblock_check_appends_to_the_log_and_log_reads_it() {
    let dir = adblock_data_dir();
    adblock_check_blocked(&dir);
    adblock_check_blocked(&dir);
    let log = fs::read_to_string(dir.path().join("adblock/blocked_log.jsonl")).unwrap();
    assert_eq!(log.lines().count(), 2);
    assert!(log.contains("ads.example.com"));
    sd_cmd()
        .args(["--data-dir", dir.path().to_str().unwrap(), "adblock", "log"])
        .assert()
        .success()
        .stdout(predicate::str::contains("ads.example.com"));
}

#[cfg(unix)]
#[test]
fn adblock_log_is_not_written_through_a_symlink() {
    for existing in [true, false] {
        let dir = adblock_data_dir();
        let outside = dir.path().join("outside.txt");
        if existing {
            fs::write(&outside, "keep").unwrap();
        }
        std::os::unix::fs::symlink(&outside, dir.path().join("adblock/blocked_log.jsonl")).unwrap();
        adblock_check_blocked(&dir);
        if existing {
            assert_eq!(fs::read_to_string(&outside).unwrap(), "keep");
        } else {
            assert!(!outside.exists());
        }
    }
}

#[cfg(unix)]
#[test]
fn adblock_log_fifo_does_not_hang_the_command() {
    let dir = adblock_data_dir();
    let fifo = dir.path().join("adblock/blocked_log.jsonl");
    // The mkfifo tool is on every Unix; the CLI crate has no nix "fs" feature.
    let status = std::process::Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(status.success());
    adblock_check_blocked(&dir); // assert_cmd timeout fails the test on a hang
}

// ── YARA rule severity (P008 batch 1s-1) ────────────────────────────────────

const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

/// Data directory with the real built-in rule files that load on this base
/// (EICAR, packers, PUA), in the layout `write_embedded_rules` uses.
fn setup_data_dir_with_builtin_rules() -> tempfile::TempDir {
    let data_dir = setup_data_dir();
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../signatures-db/yara");
    let yara_dir = data_dir.path().join("yara");
    for rel in [
        "test/eicar.yar",
        "packer/common_packers.yar",
        "pua/potentially_unwanted.yar",
    ] {
        copy_rule_file(&src.join(rel), &yara_dir.join(rel));
    }
    data_dir
}

/// Set `path` to `mode` (Unix), whatever the umask or the checkout gave it.
fn set_mode(path: &std::path::Path, mode: u32) {
    #[cfg(unix)]
    fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
    #[cfg(not(unix))]
    let _ = (path, mode);
}

/// Create the rule directory `dir` with every missing parent, each mode
/// 0755. The rule loader skips a directory writable by group or others, and
/// a source tree unpacked from `git archive` as root has mode 0775.
fn create_rule_dir(dir: &std::path::Path) {
    let missing: Vec<_> = dir
        .ancestors()
        .take_while(|d| !d.exists())
        .map(std::path::Path::to_path_buf)
        .collect();
    fs::create_dir_all(dir).unwrap();
    for created in missing {
        set_mode(&created, 0o755);
    }
}

/// Copy the rule file `from` to `to` (parents created by
/// [`create_rule_dir`]) with mode 0644: the rule loader refuses a rule file
/// writable by group or others, and `fs::copy` keeps the source's mode,
/// which is 0664 in a source tree unpacked from `git archive` as root.
fn copy_rule_file(from: &std::path::Path, to: &std::path::Path) {
    create_rule_dir(to.parent().unwrap());
    fs::copy(from, to).unwrap();
    set_mode(to, 0o644);
}

/// A buffer with an MZ header that satisfies `PECompact_Packed` (info).
fn pecompact_sample() -> Vec<u8> {
    let mut data = vec![0u8; 256];
    data[0] = b'M';
    data[1] = b'Z';
    data.extend_from_slice(b"PECompact2");
    data.extend_from_slice(&[0u8; 64]);
    data
}

/// Satisfies `PUA_Remote_Admin_Tool` (low): the rule needs a PE header.
const PUA_SAMPLE: &[u8] = b"MZ TeamViewer launcher, silent install, CreateService";

fn scan_json(data_dir: &std::path::Path, target: &std::path::Path) -> Vec<serde_json::Value> {
    // Default log level: log lines go to stderr, stdout is the JSON alone.
    let output = sd_in(data_dir)
        .args(["scan", "--json", target.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    parsed.as_array().unwrap().clone()
}

#[test]
fn scan_json_reports_detections_and_info_stays_clean() {
    let data_dir = setup_data_dir_with_builtin_rules();
    let file = data_dir.path().join("t64.exe");
    fs::write(&file, pecompact_sample()).unwrap();

    let results = scan_json(data_dir.path(), &file);
    assert_eq!(results.len(), 1);
    let r = &results[0];
    // Existing fields keep their names and forms.
    assert_eq!(r["threat_level"], "Clean");
    assert_eq!(r["detection_type"], serde_json::Value::Null);
    assert_eq!(r["threat_name"], serde_json::Value::Null);
    assert_eq!(r["details"], serde_json::json!(["yara rule: PECompact_Packed (info)"]));
    // The new field.
    assert_eq!(
        r["detections"],
        serde_json::json!([{
            "layer": "YaraRule",
            "severity": "info",
            "level_source": "rule_severity",
            "name": "PECompact_Packed",
            "source": "builtin",
            "namespace": "builtin/packer/common_packers",
            "capped": false,
            "engine": "yara-x",
            "origin": "host"
        }])
    );

    // EICAR: Malicious, with the rule's severity.
    let eicar = data_dir.path().join("eicar.com");
    fs::write(&eicar, EICAR).unwrap();
    let results = scan_json(data_dir.path(), &eicar);
    assert_eq!(results[0]["threat_level"], "Malicious");
    assert_eq!(results[0]["detection_type"], "YaraRule");
    let detections = results[0]["detections"].as_array().unwrap();
    assert!(
        detections
            .iter()
            .all(|d| d["severity"] == "high" && d["level_source"] == "rule_severity")
    );

    // Text output: the info-only file is not listed as a threat, and the
    // summary counts it as an observation.
    sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "scan",
            file.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Observations (info only): 1"))
        .stdout(predicate::str::contains("PECompact_Packed").not());
}

#[test]
fn auto_quarantine_leaves_info_and_suspicious_rule_matches_in_place() {
    let data_dir = setup_data_dir_with_builtin_rules();
    let target = data_dir.path().join("targets");
    fs::create_dir_all(&target).unwrap();
    let info_file = target.join("w64.exe");
    let pua_file = target.join("remote_admin.bin");
    let eicar_file = target.join("eicar.com");
    fs::write(&info_file, pecompact_sample()).unwrap();
    fs::write(&pua_file, PUA_SAMPLE).unwrap();
    fs::write(&eicar_file, EICAR).unwrap();

    sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "scan",
            "--auto-quarantine",
            target.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("quarantining 1 malicious file(s)"))
        .stdout(predicate::str::contains("SUSPICIOUS"))
        .stdout(predicate::str::contains("PUA_Remote_Admin_Tool"));

    assert!(info_file.exists(), "info-only match must not be quarantined");
    assert!(pua_file.exists(), "suspicious (low) match must not be quarantined");
    assert!(!eicar_file.exists(), "EICAR must be quarantined");

    sd_cmd()
        .args(["--data-dir", data_dir.path().to_str().unwrap(), "quarantine", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("EICAR_Test_File"));
}

#[test]
fn yara_levels_override_in_config_json_applies() {
    let data_dir = setup_data_dir_with_builtin_rules();
    fs::write(
        data_dir.path().join("config.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "yara_levels": {
                "rules": {
                    "EICAR_Test_File": "info",
                    "builtin:EICAR_Test_File_Anywhere": "info",
                    "Bad*Wildcard": "info",
                    "PUA_Remote_Admin_Tool": "off"
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    let eicar = data_dir.path().join("eicar.com");
    fs::write(&eicar, EICAR).unwrap();

    let results = scan_json(data_dir.path(), &eicar);
    assert_eq!(results[0]["threat_level"], "Clean");
    let detections = results[0]["detections"].as_array().unwrap();
    assert_eq!(detections.len(), 2);
    for d in detections {
        assert_eq!(d["severity"], "info");
        assert_eq!(d["level_source"], "user_override");
    }

    // Invalid entries are skipped, each with a warning; the rule keeps its level.
    let pua = data_dir.path().join("remote_admin.bin");
    fs::write(&pua, PUA_SAMPLE).unwrap();
    sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "scan",
            pua.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains("Bad*Wildcard"))
        .stderr(predicate::str::contains("yara_levels.rules.\"PUA_Remote_Admin_Tool\""))
        .stdout(predicate::str::contains("SUSPICIOUS"))
        .stdout(predicate::str::contains("Bad*Wildcard").not());
    let results = scan_json(data_dir.path(), &pua);
    assert_eq!(results[0]["threat_level"], "Suspicious");
    assert_eq!(results[0]["detections"][0]["level_source"], "rule_severity");
}

#[test]
fn scan_json_stdout_is_pure_json_and_warnings_go_to_stderr() {
    let data_dir = setup_data_dir_with_builtin_rules();
    fs::write(
        data_dir.path().join("config.json"),
        r#"{"yara_levels": {"rules": {"Bad*Wildcard": "info"}}}"#,
    )
    .unwrap();
    let file = data_dir.path().join("eicar.com");
    fs::write(&file, EICAR).unwrap();

    // Default log level (warn): the invalid entry produces a WARN.
    let output = sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "scan",
            "--json",
            file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("{e}: {stdout}"));
    assert_eq!(parsed[0]["threat_level"], "Malicious");
    assert!(stderr.contains("WARN"), "{stderr}");
    assert!(stderr.contains("Bad*Wildcard"), "{stderr}");
}

#[test]
fn unparsable_config_json_is_warned_and_its_overrides_are_not_applied() {
    let data_dir = setup_data_dir_with_builtin_rules();
    // Trailing comma: not valid JSON.
    fs::write(
        data_dir.path().join("config.json"),
        r#"{"yara_levels": {"rules": {"EICAR_Test_File": "info",}}}"#,
    )
    .unwrap();
    let file = data_dir.path().join("eicar.com");
    fs::write(&file, EICAR).unwrap();

    let output = sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "scan",
            "--json",
            file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("config.json"), "{stderr}");
    assert!(stderr.contains("not valid JSON"), "{stderr}");
    assert!(stderr.contains("line 1 column"), "{stderr}");
    assert!(stderr.contains("yara_levels included, are not applied"), "{stderr}");
    // Defaults apply: the override did not lower EICAR.
    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(parsed[0]["threat_level"], "Malicious");
}

#[test]
fn same_stem_in_two_directories_loads_without_mixed_warning() {
    // Namespaces are relative paths (P008 batch 2 design 5.3): two files
    // named `shared.yar` under different sources no longer share one.
    let data_dir = setup_data_dir();
    let yara_dir = data_dir.path().join("yara");
    for (dir, rule) in [("eset", "Mixed_One"), ("icewater", "Mixed_Two")] {
        fs::create_dir_all(yara_dir.join(dir)).unwrap();
        fs::write(
            yara_dir.join(dir).join("shared.yar"),
            format!("rule {rule} {{ strings: $m = \"{rule}_MARKER\" condition: $m }}"),
        )
        .unwrap();
    }
    let file = data_dir.path().join("marked.txt");
    fs::write(&file, "Mixed_One_MARKER Mixed_Two_MARKER").unwrap();

    let output = sd_in(data_dir.path())
        .args(["scan", "--json", file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("is fed by rule files of sources"), "{stderr}");
    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let mut seen: Vec<(String, String)> = parsed[0]["detections"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            (
                d["namespace"].as_str().unwrap().to_string(),
                d["source"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    seen.sort();
    assert_eq!(
        seen,
        [
            ("eset/shared".to_string(), "eset".to_string()),
            ("icewater/shared".to_string(), "icewater".to_string())
        ]
    );
}

// ── sd tui: no writes before the terminal checks, none with --read-only ──

/// Every entry under `root` (the root included) with its kind, size and
/// modification time, sorted; empty when `root` does not exist.
fn tree_listing(root: &std::path::Path) -> Vec<String> {
    fn walk(path: &std::path::Path, root: &std::path::Path, out: &mut Vec<String>) {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return;
        };
        let rel = path.strip_prefix(root).unwrap().display().to_string();
        let mtime = meta.modified().unwrap().duration_since(std::time::UNIX_EPOCH).unwrap();
        let kind = if meta.is_dir() { "d" } else { "f" };
        out.push(format!("{kind} {rel:?} {} {}", meta.len(), mtime.as_nanos()));
        if meta.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                walk(&entry.unwrap().path(), root, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

/// `sd --data-dir <dir> tui [extra]` with standard input and output not a
/// terminal: refused with exit code 2 and the English refusal.
fn sd_tui_refused(dir: &std::path::Path, extra: &[&str]) {
    let output = std::process::Command::new(assert_cmd::cargo::cargo_bin("sd"))
        .arg("--data-dir")
        .arg(dir)
        .arg("tui")
        .args(extra)
        .env("LC_ALL", "C")
        .env("TERM", "xterm-256color")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("interactive terminal"), "{stderr}");
    assert!(!stderr.contains("Welcome"), "first-run set-up ran: {stderr}");
}

#[test]
fn tui_refusal_on_fresh_path_creates_nothing() {
    for extra in [&[][..], &["--read-only"][..]] {
        let parent = tempfile::tempdir().unwrap();
        let fresh = parent.path().join("fresh");
        let before = tree_listing(parent.path());
        sd_tui_refused(&fresh, extra);
        assert!(!fresh.exists(), "{extra:?}");
        assert_eq!(tree_listing(parent.path()), before, "{extra:?}");
    }
}

#[test]
fn tui_refusal_on_initialised_dir_changes_nothing() {
    for extra in [&[][..], &["--read-only"][..]] {
        let data_dir = tempfile::tempdir().unwrap();
        // Initialise it as any other command does.
        sd_cmd()
            .args(["--data-dir", data_dir.path().to_str().unwrap(), "info"])
            .assert()
            .success();
        assert!(data_dir.path().join("signatures").is_dir());
        let before = tree_listing(data_dir.path());
        sd_tui_refused(data_dir.path(), extra);
        assert_eq!(tree_listing(data_dir.path()), before, "{extra:?}");
    }
}

// ── Shipped severity caps (P008 batch 1s-1b) ────────────────────────────────

/// `sd` with a temporary `HOME` inside `data_dir`.
fn sd_in(data_dir: &std::path::Path) -> Command {
    let home = data_dir.join("home");
    fs::create_dir_all(&home).unwrap();
    let mut cmd = sd_cmd();
    cmd.env("HOME", &home).args(["--data-dir", data_dir.to_str().unwrap()]);
    cmd
}

const CAPPED_MARKER: &str = "CAPPED_SOURCE_MARKER_5be1";

/// Data directory with the built-in rules and a `critical` rule under
/// `yara/<source>/`.
fn setup_data_dir_with_critical_rule_in(source: &str) -> tempfile::TempDir {
    let data_dir = setup_data_dir_with_builtin_rules();
    let dir = data_dir.path().join("yara").join(source);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("t.yar"),
        format!(
            "rule Capped_Source_Critical {{ meta: severity = \"critical\" strings: $m = \"{CAPPED_MARKER}\" condition: $m }}"
        ),
    )
    .unwrap();
    data_dir
}

fn write_config(data_dir: &std::path::Path, config: &serde_json::Value) {
    fs::write(
        data_dir.join("config.json"),
        serde_json::to_string_pretty(config).unwrap(),
    )
    .unwrap();
}

fn capped_detection(results: &[serde_json::Value]) -> serde_json::Value {
    results[0]["detections"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == "Capped_Source_Critical")
        .cloned()
        .unwrap()
}

#[test]
fn auto_quarantine_leaves_file_matched_only_by_capped_source() {
    let data_dir = setup_data_dir_with_critical_rule_in("yara-rules");
    let dd = data_dir.path();
    let target = dd.join("targets");
    fs::create_dir_all(&target).unwrap();
    let marked = target.join("marked.bin");
    let eicar = target.join("eicar.com");
    fs::write(&marked, CAPPED_MARKER).unwrap();
    fs::write(&eicar, EICAR).unwrap();

    // The JSON fields of the capped detection.
    let results = scan_json(dd, &marked);
    assert_eq!(results[0]["threat_level"], "Suspicious");
    assert_eq!(
        capped_detection(&results),
        serde_json::json!({
            "layer": "YaraRule",
            "severity": "medium",
            "level_source": "shipped_override",
            "name": "Capped_Source_Critical",
            "source": "yara-rules",
            "namespace": "yara-rules/t",
            "capped": true,
            "uncapped_severity": "critical",
            "engine": "yara-x",
            "origin": "host"
        })
    );

    sd_in(dd)
        .args(["scan", "--auto-quarantine", target.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("quarantining 1 malicious file(s)"))
        .stdout(predicate::str::contains("SUSPICIOUS"))
        .stdout(predicate::str::contains("Capped_Source_Critical"));
    assert!(marked.exists(), "a match by a capped source must not be quarantined");
    assert!(!eicar.exists(), "EICAR must be quarantined");

    // The user lifts the cap: the file is quarantined, and the lift says so.
    write_config(
        dd,
        &serde_json::json!({ "yara_levels": { "sources": { "yara-rules": { "max": "critical" } } } }),
    );
    let results = scan_json(dd, &marked);
    assert_eq!(results[0]["threat_level"], "Malicious");
    let d = capped_detection(&results);
    assert_eq!(d["severity"], "critical");
    assert_eq!(d["level_source"], "user_override");
    assert_eq!(d["capped"], false);
    assert!(d.get("uncapped_severity").is_none(), "{d}");

    let output = sd_in(dd)
        .args([
            "--log-level",
            "info",
            "scan",
            "--auto-quarantine",
            marked.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("yara_levels: source yara-rules cap raised from medium to critical by config.json"),
        "{stderr}"
    );
    assert!(stderr.contains("named sources capped"), "{stderr}");
    assert!(!marked.exists(), "a lifted source acts again");
}

#[test]
fn same_critical_rule_under_vendor_source_is_quarantined() {
    let data_dir = setup_data_dir_with_critical_rule_in("eset");
    let dd = data_dir.path();
    let marked = dd.join("marked.bin");
    fs::write(&marked, CAPPED_MARKER).unwrap();
    let results = scan_json(dd, &marked);
    assert_eq!(results[0]["threat_level"], "Malicious");
    let d = capped_detection(&results);
    assert_eq!(
        (d["severity"].as_str(), d["capped"].as_bool()),
        (Some("critical"), Some(false))
    );
    sd_in(dd)
        .args(["scan", "--auto-quarantine", marked.to_str().unwrap()])
        .assert()
        .success();
    assert!(!marked.exists(), "a vendor critical rule acts");
}

#[test]
fn auto_quarantine_leaves_file_matched_by_rule_in_invalid_directory_name() {
    let long = "a".repeat(65);
    for dir in ["My Rules", "eset ", "\u{435}set", long.as_str()] {
        let data_dir = setup_data_dir_with_critical_rule_in(dir);
        let dd = data_dir.path();
        let marked = dd.join("marked.bin");
        fs::write(&marked, CAPPED_MARKER).unwrap();
        let results = scan_json(dd, &marked);
        assert_eq!(results[0]["threat_level"], "Suspicious", "{dir:?}");
        let d = capped_detection(&results);
        assert_eq!(d["source"], "(unattributed)", "{dir:?}");
        assert_eq!(d["severity"], "medium", "{dir:?}");
        assert_eq!(d["capped"], true, "{dir:?}");
        assert_eq!(d["uncapped_severity"], "critical", "{dir:?}");
        sd_in(dd)
            .args(["scan", "--auto-quarantine", marked.to_str().unwrap()])
            .assert()
            .success()
            .stdout(predicate::str::contains("SUSPICIOUS"));
        assert!(marked.exists(), "{dir:?}: must not be quarantined");
        sd_in(dd)
            .args(["quarantine", "list"])
            .assert()
            .success()
            .stdout(predicate::str::contains("No quarantined files."));
    }
}

#[test]
fn info_shows_shipped_and_raised_caps() {
    let data_dir = setup_data_dir();
    let dd = data_dir.path();
    sd_in(dd)
        .arg("info")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "medium for yara-rules, icewater, signature-base, mixed, (unattributed), other sources",
        ))
        .stdout(predicate::str::contains("YARA severity caps:"))
        .stdout(predicate::str::contains("raised in config.json").not());

    write_config(
        dd,
        &serde_json::json!({
            "yara_levels": {
                "sources": {
                    "yara-rules": { "max": "critical" },
                    "eset": { "max": "low" },
                    "icewater": { "default": "high" },
                    "mixed": { "max": "critical" }
                }
            }
        }),
    );
    sd_in(dd)
        .arg("info")
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "raised in config.json: yara-rules -> critical",
        ))
        .stdout(predicate::str::contains("lowered in config.json: eset -> low"))
        .stdout(predicate::str::contains(
            "default above cap in config.json: icewater (default high, capped at medium)",
        ))
        .stdout(predicate::str::contains("mixed -> critical").not())
        .stderr(predicate::str::contains("mixed cannot be configured"));
}

// ── Built-in rules from the binary, counts, untrusted data directory (P008 batch 2b) ──

/// Every file under `root` with a YARA rule extension.
fn rule_files_under(root: &std::path::Path) -> Vec<String> {
    tree_listing(root).into_iter().filter(|l| l.contains(".yar")).collect()
}

#[test]
fn first_run_writes_no_rule_files() {
    let parent = tempfile::tempdir().unwrap();
    let dd = parent.path().join("fresh");
    let output = sd_in(&dd).arg("info").output().unwrap();
    assert!(output.status.success(), "{output:?}");
    for sub in ["signatures", "yara", "yara-local", "quarantine"] {
        assert!(dd.join(sub).is_dir(), "{sub}");
    }
    assert!(dd.join("config.json").is_file());
    assert_eq!(rule_files_under(&dd), Vec::<String>::new());
    // The built-in rules still detect, from memory (a prefix keeps the
    // embedded hash list from matching first).
    let file = parent.path().join("eicar.txt");
    fs::write(&file, [&b"prefix "[..], EICAR].concat()).unwrap();
    let results = scan_json(&dd, &file);
    assert!(
        results[0]["detections"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["namespace"] == "builtin/test/eicar"),
        "{results:?}"
    );
    assert_eq!(rule_files_under(&dd), Vec::<String>::new());
}

#[test]
fn first_run_runs_once() {
    let parent = tempfile::tempdir().unwrap();
    let dd = parent.path().join("d");
    let first = sd_in(&dd).arg("info").output().unwrap();
    assert!(String::from_utf8_lossy(&first.stderr).contains("Welcome"));
    // Done once config.json and signatures/ exist, even with an empty yara/.
    let second = sd_in(&dd).arg("info").output().unwrap();
    assert!(second.status.success());
    assert!(
        !String::from_utf8_lossy(&second.stderr).contains("Welcome"),
        "{second:?}"
    );
}

/// Audit F1: first-run setup writes nothing into an untrusted data
/// directory, and in particular does not create the target of a dangling
/// `config.json` link there (as root that target could be any file, for
/// example `/etc/nologin`).
#[cfg(unix)]
#[test]
fn first_run_skips_untrusted_data_dir_and_dangling_config_link() {
    use std::os::unix::fs::PermissionsExt as _;
    let parent = tempfile::tempdir().unwrap();
    let dd = parent.path().join("open");
    let home = parent.path().join("home");
    fs::create_dir_all(&dd).unwrap();
    fs::create_dir_all(&home).unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let target = elsewhere.path().join("created-through-the-link");
    std::os::unix::fs::symlink(&target, dd.join("config.json")).unwrap();
    fs::set_permissions(&dd, fs::Permissions::from_mode(0o777)).unwrap();
    let before = tree_listing(&dd);
    let output = sd_cmd()
        .env("HOME", &home)
        .args(["--data-dir", dd.to_str().unwrap(), "info"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("Welcome"),
        "{output:?}"
    );
    assert!(fs::symlink_metadata(&target).is_err(), "link target created");
    assert_eq!(tree_listing(&dd), before, "untrusted data directory changed");
    assert_eq!(fs::read_dir(elsewhere.path()).unwrap().count(), 0);

    // The directory itself is the user's and closed, but the one above it
    // is open to everyone: untrusted as well, nothing written.
    let inner = dd.join("inner");
    fs::create_dir(&inner).unwrap();
    fs::set_permissions(&inner, fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(&target, inner.join("config.json")).unwrap();
    let before = tree_listing(&inner);
    let output = sd_cmd()
        .env("HOME", &home)
        .args(["--data-dir", inner.to_str().unwrap(), "info"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(tree_listing(&inner), before, "data directory below an open one changed");
    assert!(fs::symlink_metadata(&target).is_err(), "link target created");
}

/// Audit F1: in a trusted data directory, setup creates its entries but
/// never writes through a link: a dangling `config.json` link stays a
/// dangling link, and a link where `signatures/` belongs is not followed
/// (the hash import would otherwise create a database at its target).
#[cfg(unix)]
#[test]
fn first_run_never_writes_through_links() {
    let parent = tempfile::tempdir().unwrap();
    let home = parent.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let target = elsewhere.path().join("created-through-the-link");
    // `quarantine list` does not open the signature database itself, so
    // whatever appears at a link's target was written by setup.
    let run = |dd: &std::path::Path| {
        let output = sd_cmd()
            .env("HOME", &home)
            .args(["--data-dir", dd.to_str().unwrap(), "quarantine", "list"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8_lossy(&output.stderr).into_owned()
    };

    // A dangling config.json link: reported, left as it is, nothing created
    // at its target; the directories are made.
    let dd = parent.path().join("d1");
    fs::create_dir_all(&dd).unwrap();
    std::os::unix::fs::symlink(&target, dd.join("config.json")).unwrap();
    let stderr = run(&dd);
    assert!(stderr.contains("Welcome"), "{stderr}");
    assert!(
        stderr.contains("config.json is a symbolic link; left as it is"),
        "{stderr}"
    );
    assert!(fs::symlink_metadata(&target).is_err(), "link target created");
    assert!(
        fs::symlink_metadata(dd.join("config.json"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    for sub in ["signatures", "yara", "yara-local", "quarantine"] {
        assert!(!dd.join(sub).is_symlink() && dd.join(sub).is_dir(), "{sub}");
    }

    // A link where signatures/ belongs: setup stops there and nothing is
    // written at the link's target.
    let dd = parent.path().join("d2");
    fs::create_dir_all(&dd).unwrap();
    std::os::unix::fs::symlink(elsewhere.path(), dd.join("signatures")).unwrap();
    let stderr = run(&dd);
    assert!(
        stderr.contains("first-run setup incomplete") && stderr.contains("signatures"),
        "{stderr}"
    );
    assert!(
        fs::symlink_metadata(dd.join("signatures"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(!dd.join("config.json").exists());
    assert_eq!(
        fs::read_dir(elsewhere.path()).unwrap().count(),
        0,
        "written through a link"
    );
}

/// Audit F1: a missing data directory below a directory others can change
/// is not created.
#[cfg(unix)]
#[test]
fn first_run_does_not_create_data_dir_below_untrusted_parent() {
    use std::os::unix::fs::PermissionsExt as _;
    let parent = tempfile::tempdir().unwrap();
    let open = parent.path().join("open");
    let home = parent.path().join("home");
    fs::create_dir_all(&open).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
    let dd = open.join("d");
    let output = sd_cmd()
        .env("HOME", &home)
        .args(["--data-dir", dd.to_str().unwrap(), "info"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(!dd.exists(), "data directory created below an untrusted parent");
}

/// `sd info` (text) in `dd`, with `extra` flags.
fn info_text(dd: &std::path::Path, extra: &[&str]) -> String {
    let output = sd_in(dd).arg("info").args(extra).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// `sd info --json` in `dd`.
fn info_json(dd: &std::path::Path) -> serde_json::Value {
    let output = sd_in(dd).args(["info", "--json"]).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn info_reports_compiled_and_failed_counts() {
    let data_dir = setup_data_dir();
    let dd = data_dir.path();
    let elastic = dd.join("yara/elastic");
    fs::create_dir_all(&elastic).unwrap();
    fs::write(
        elastic.join("good.yar"),
        "rule Good_One { strings: $m = \"GOOD_MARK\" condition: $m }",
    )
    .unwrap();
    fs::write(
        elastic.join("bad.yar"),
        "rule Bad_One { strings: $a = \"x\" $b = \"y\" condition: $a }",
    )
    .unwrap();
    // Not yet counted.
    assert!(info_text(dd, &[]).contains("not yet counted"), "{}", info_text(dd, &[]));
    assert_eq!(info_json(dd)["yara"], serde_json::Value::Null);

    // Built-in 5 + stub.yar + good.yar compile; bad.yar fails.
    let text = info_text(dd, &["--refresh"]);
    assert!(text.contains("rules in 7 files (5 built-in)"), "{text}");
    assert!(text.contains("(advisory)"), "{text}");
    assert!(text.contains("YARA rule failures:"), "{text}");
    assert!(text.contains("1 file(s)"), "{text}");
    assert!(text.contains("yara/elastic/bad.yar: "), "{text}");

    let json = info_json(dd);
    for key in [
        "version",
        "data_dir",
        "signature_db",
        "signatures_commit",
        "yara_rule_files",
        "yara",
        "quarantine",
        "platform",
    ] {
        assert!(json.get(key).is_some(), "{key}: {json}");
    }
    assert_eq!(json["yara_rule_files"], 3);
    assert_eq!(json["yara"]["compiled_files"], 7);
    assert_eq!(json["yara"]["embedded_files"], 5);
    assert_eq!(json["yara"]["failed_count"], 1);
    assert_eq!(json["yara"]["failed_files"][0]["path"], "yara/elastic/bad.yar");
    assert_eq!(json["yara"]["stale"], false);
    assert_eq!(json["yara"]["untrusted_data_dir"], false);
    // Audit F-d: the O5 holds are listed.
    let holds: Vec<&str> = json["yara_severity_holds"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|h| h["file"].as_str())
        .collect();
    assert_eq!(holds, ["builtin/macos_malware", "builtin/worm"]);
}

#[test]
fn info_lists_superseded_and_legacy_paths() {
    let data_dir = setup_data_dir_with_builtin_rules();
    let dd = data_dir.path();
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../signatures-db/yara");
    copy_rule_file(&src.join("test/eicar.yar"), &dd.join("yara/builtin/eicar.yar"));
    let text = info_text(dd, &["--refresh"]);
    assert!(text.contains("Superseded:"), "{text}");
    assert!(text.contains("builtin/eicar.yar"), "{text}");
    assert!(text.contains("Legacy copies:"), "{text}");
    assert!(text.contains("packer/common_packers.yar"), "{text}");
    assert!(text.contains("test/eicar.yar"), "{text}");
    assert!(text.contains("safe to delete"), "{text}");
}

#[test]
fn info_marks_stale_summary() {
    let data_dir = setup_data_dir();
    let dd = data_dir.path();
    // Any scan writes the counts.
    let file = dd.join("clean.txt");
    fs::write(&file, "clean").unwrap();
    scan_json(dd, &file);
    assert!(dd.join("yara-summary.json").is_file());
    let text = info_text(dd, &[]);
    assert!(text.contains("counted ") && !text.contains("changed since"), "{text}");
    // A rule file added to yara-local/ makes them stale.
    fs::create_dir_all(dd.join("yara-local")).unwrap();
    fs::write(dd.join("yara-local/mine.yar"), "rule Mine { condition: false }").unwrap();
    let text = info_text(dd, &[]);
    assert!(text.contains("rule files changed since (advisory)"), "{text}");
    assert_eq!(info_json(dd)["yara"]["stale"], true);
}

#[test]
fn info_refresh_rewrites_summary() {
    let data_dir = setup_data_dir();
    let dd = data_dir.path();
    info_text(dd, &["--refresh"]);
    let before = info_json(dd)["yara"]["compiled_files"].clone();
    assert_eq!(before, 6);
    fs::create_dir_all(dd.join("yara-local")).unwrap();
    fs::write(dd.join("yara-local/mine.yar"), "rule Mine { condition: false }").unwrap();
    let text = info_text(dd, &["--refresh"]);
    assert!(!text.contains("changed since"), "{text}");
    let json = info_json(dd);
    assert_eq!(json["yara"]["compiled_files"], 7);
    assert_eq!(json["yara"]["stale"], false);
}

/// A data directory writable by group and others: not trusted (design 4.4).
#[cfg(unix)]
fn untrusted_data_dir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt as _;
    let data_dir = setup_data_dir();
    let elastic = data_dir.path().join("yara/elastic");
    fs::create_dir_all(&elastic).unwrap();
    fs::write(
        elastic.join("planted.yar"),
        "rule Planted_Rule { meta: severity = \"critical\" strings: $m = \"PLANTED_MARK\" condition: $m }",
    )
    .unwrap();
    fs::set_permissions(data_dir.path(), fs::Permissions::from_mode(0o777)).unwrap();
    data_dir
}

#[cfg(unix)]
const UNTRUSTED_MESSAGE: &str = "is not trusted for this user; automatic actions are off. Run as its owner, or pass \
                                 --data-dir with a directory owned by you";

#[cfg(unix)]
#[test]
fn auto_quarantine_refused_for_untrusted_data_dir() {
    let data_dir = untrusted_data_dir();
    let dd = data_dir.path();
    let file = dd.join("eicar.com");
    fs::write(&file, EICAR).unwrap();
    let path = file.to_str().unwrap();
    for args in [
        &["scan", "--auto-quarantine", path][..],
        &["scan", "--remediate", path][..],
        &["scan-usb", "--auto-quarantine"][..],
        &["monitor", "--block", path][..],
    ] {
        let output = sd_in(dd).args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(UNTRUSTED_MESSAGE), "{args:?}: {stderr}");
        assert!(file.exists(), "{args:?}");
    }
    // A plain scan reports, report-only, with the built-in rules only and
    // no counts written.
    let output = sd_in(dd).args(["scan", "--json", path]).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let results: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(results[0]["threat_level"], "Malicious");
    assert_eq!(results[0]["report_only"], true);
    let planted = dd.join("planted.txt");
    fs::write(&planted, "PLANTED_MARK").unwrap();
    let results = scan_json(dd, &planted);
    assert_eq!(results[0]["threat_level"], "Clean", "{results:?}");
    let text = sd_in(dd).args(["scan", path]).output().unwrap();
    assert!(
        String::from_utf8_lossy(&text.stdout).contains("Rules from untrusted data directory not loaded"),
        "{text:?}"
    );
    assert!(!dd.join("yara-summary.json").exists());
    // sd info says so too, and --refresh writes nothing.
    let info = info_text(dd, &["--refresh"]);
    assert!(
        info.contains("Rules from untrusted data directory not loaded"),
        "{info}"
    );
    assert_eq!(info_json(dd)["yara"]["untrusted_data_dir"], true);
    assert!(!dd.join("yara-summary.json").exists());
}

#[cfg(unix)]
#[test]
fn update_refused_for_untrusted_data_dir() {
    let data_dir = untrusted_data_dir();
    let dd = data_dir.path();
    let before = tree_listing(dd);
    for args in [&["update"][..], &["update", "--server-url", "http://127.0.0.1:9"][..]] {
        let output = sd_in(dd).args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(UNTRUSTED_MESSAGE),
            "{output:?}"
        );
    }
    // Only the HOME directory sd_in creates is new.
    let outside_home = |l: &String| !l.contains("\"home");
    assert_eq!(
        tree_listing(dd).iter().filter(|l| outside_home(l)).count(),
        before.iter().filter(|l| outside_home(l)).count()
    );
}

// ---- P008 batch 2b-F3: the signature database gate (design 16) ----------------

/// A payload only the data directory's own signature database lists.
#[cfg(unix)]
const LISTED_PAYLOAD: &[u8] = b"prx-sd f3 payload listed only by the data directory's hash database";

/// Note T1 of design 16.7, without the directory and the reason.
#[cfg(unix)]
const T1_TAIL: &str = "its signature database and rule files are not used. This scan uses only the built-in rules and \
                       hashes, and results are reported, never acted on.";

/// `setup_data_dir` whose signature database lists [`LISTED_PAYLOAD`].
#[cfg(unix)]
fn data_dir_listing_payload() -> tempfile::TempDir {
    let data_dir = setup_data_dir();
    let db = prx_sd_signatures::SignatureDatabase::open(&data_dir.path().join("signatures")).unwrap();
    db.import_hashes(&[(
        prx_sd_signatures::hash::sha256_hash(LISTED_PAYLOAD),
        "Test.Listed".to_string(),
    )])
    .unwrap();
    data_dir
}

/// [`tree_listing`] without the `home` directory `sd_in` gives the command.
#[cfg(unix)]
fn listing_outside_home(dd: &std::path::Path) -> Vec<String> {
    tree_listing(dd).into_iter().filter(|l| !l.contains("\"home")).collect()
}

/// `sd` with colours off, so that lines can be matched as text.
#[cfg(unix)]
fn sd_plain(dd: &std::path::Path) -> Command {
    let mut cmd = sd_in(dd);
    cmd.env("NO_COLOR", "1")
        .env("CLICOLOR", "0")
        .env_remove("CLICOLOR_FORCE");
    cmd
}

/// f3-8 (design 16.5 and 16.8): a scan of an untrusted data directory says
/// once, on standard error, that its signature database is not used (also
/// with `--json` and `--json-object`), does not find what only that
/// database lists, still finds EICAR, and its JSON summary carries
/// `hash_db`. A trusted data directory whose `signatures/` fails the entry
/// check gets note T3, line S2 and `database_untrusted`, and keeps its
/// automatic actions.
#[cfg(unix)]
#[test]
fn scan_untrusted_data_dir_notes_and_json() {
    use std::os::unix::fs::PermissionsExt as _;
    let data_dir = data_dir_listing_payload();
    let dd = data_dir.path();
    let target = tempfile::tempdir().unwrap();
    fs::write(target.path().join("listed.bin"), LISTED_PAYLOAD).unwrap();
    fs::write(target.path().join("eicar.com"), EICAR).unwrap();
    let t = target.path().to_str().unwrap();

    // Control: trusted, the database is used.
    let output = sd_plain(dd).args(["scan", "--json-object", t]).output().unwrap();
    let doc: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(doc["summary"]["hash_db"], "used", "{doc}");
    assert_eq!(doc["summary"]["malicious"], 2, "{doc}");
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("signature database"),
        "{output:?}"
    );

    // Untrusted, with `lock.mdb` hard-linked to a canary outside it.
    let outside = tempfile::tempdir().unwrap();
    let canary = outside.path().join("canary");
    fs::write(&canary, b"CANARY-PRXSD-F3\n").unwrap();
    fs::remove_file(dd.join("signatures/lock.mdb")).unwrap();
    fs::hard_link(&canary, dd.join("signatures/lock.mdb")).unwrap();
    let canary_facts = || {
        let meta = fs::metadata(&canary).unwrap();
        (fs::read(&canary).unwrap(), meta.len(), meta.modified().unwrap())
    };
    let canary_before = canary_facts();
    fs::create_dir_all(dd.join("home")).unwrap();
    fs::set_permissions(dd, fs::Permissions::from_mode(0o777)).unwrap();
    let output = sd_plain(dd).args(["scan", "--json-object", t]).output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(stderr.matches(T1_TAIL).count(), 1, "{stderr}");
    assert_eq!(canary_facts(), canary_before, "the canary changed");
    assert!(stderr.contains("note: Data directory "), "{stderr}");
    let doc: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        doc["summary"]["hash_db"],
        serde_json::json!({"not_used": "data_dir_untrusted"}),
        "{doc}"
    );
    let level_of = |name: &str| {
        doc["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["path"].as_str().unwrap().ends_with(name))
            .map(|r| r["threat_level"].clone())
            .unwrap()
    };
    assert_eq!(
        level_of("listed.bin"),
        "Clean",
        "the untrusted database was used: {doc}"
    );
    assert_eq!(level_of("eicar.com"), "Malicious", "{doc}");

    let output = sd_plain(dd).args(["scan", "--json", t]).output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&output.stderr).matches(T1_TAIL).count(),
        1,
        "{output:?}"
    );
    let output = sd_plain(dd).args(["scan", t]).output().unwrap();
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains("Signature database not used: data directory not trusted (built-in hashes only)"),
        "{output:?}"
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stderr).matches(T1_TAIL).count(),
        1,
        "{output:?}"
    );
    assert_eq!(canary_facts(), canary_before, "the canary changed");

    // Trusted again, but `signatures/` is writable by others.
    fs::set_permissions(dd, fs::Permissions::from_mode(0o700)).unwrap();
    fs::remove_file(dd.join("signatures/lock.mdb")).unwrap();
    fs::set_permissions(dd.join("signatures"), fs::Permissions::from_mode(0o777)).unwrap();
    let output = sd_plain(dd).args(["scan", "--json-object", t]).output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(
            "is not opened: signatures/ is writable by group or others. This scan uses the built-in hashes; fix the \
             entry or run sd update as the directory's owner."
        ),
        "{stderr}"
    );
    assert!(!stderr.contains(T1_TAIL), "{stderr}");
    let doc: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        doc["summary"]["hash_db"],
        serde_json::json!({"not_used": "database_untrusted"}),
        "{doc}"
    );
    // `report_only` is written only when true (`skip_serializing_if`), so a
    // result of a trusted directory carries no such key.
    for r in doc["results"].as_array().unwrap() {
        assert!(
            r.get("report_only").is_none(),
            "a trusted directory keeps its actions: {r}"
        );
    }
    let output = sd_plain(dd).args(["scan", t]).output().unwrap();
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .contains("Signature database not used: signatures/ is writable by group or others (built-in hashes only)"),
        "{output:?}"
    );
}

/// f3-9 (design 16.5 and 16.8): `sd info` on an untrusted data directory
/// opens no signature database (a `lock.mdb` hard-linked to a canary keeps
/// the canary unchanged), reads no vault and counts no rule file, reads the
/// commit through the guarded, capped read, and changes nothing. On a
/// trusted one whose `signatures/` fails the entry check, `sd info` and
/// `sd status` say `not opened (<problem>)`.
#[cfg(unix)]
#[test]
fn info_untrusted_data_dir_reads_nothing() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let data_dir = untrusted_data_dir();
    let dd = data_dir.path();
    fs::set_permissions(dd, fs::Permissions::from_mode(0o700)).unwrap();
    let sig = dd.join("signatures");
    fs::remove_file(sig.join("lock.mdb")).unwrap();
    let outside = tempfile::tempdir().unwrap();
    let canary = outside.path().join("canary");
    fs::write(&canary, b"CANARY-PRXSD-F3\n").unwrap();
    fs::hard_link(&canary, sig.join("lock.mdb")).unwrap();
    fs::write(sig.join("commit_sha"), "abc\u{1b}[31mdef\n").unwrap();
    fs::create_dir_all(dd.join("quarantine/vault")).unwrap();
    fs::write(dd.join("quarantine/vault/blob"), b"inert").unwrap();
    fs::create_dir_all(dd.join("home")).unwrap();
    fs::set_permissions(dd, fs::Permissions::from_mode(0o777)).unwrap();
    let facts = || {
        let meta = fs::metadata(&canary).unwrap();
        (
            fs::read(&canary).unwrap(),
            meta.len(),
            meta.modified().unwrap(),
            meta.ino(),
        )
    };
    let before = facts();
    let tree_before = listing_outside_home(dd);

    let json = info_json(dd);
    assert!(json["signature_db"].is_null(), "{json}");
    assert!(json["quarantine"].is_null(), "{json}");
    assert_eq!(json["yara_rule_files"], 0, "{json}");
    assert_eq!(
        json["hash_db"],
        serde_json::json!({"not_used": "data_dir_untrusted"}),
        "{json}"
    );
    let commit = json["signatures_commit"].as_str().unwrap();
    assert!(commit.starts_with("abc") && commit.ends_with("def"), "{commit:?}");
    assert!(!commit.contains('\u{1b}'), "{commit:?}");

    let output = sd_plain(dd).arg("info").output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        text.matches("not read (data directory not trusted)").count(),
        3,
        "{text}"
    );
    for label in ["Signature database:", "Rule files on disk:", "Quarantine:"] {
        assert!(text.contains(label), "{label}: {text}");
    }
    assert_eq!(facts(), before, "the canary changed");
    assert_eq!(
        listing_outside_home(dd),
        tree_before,
        "sd info changed the data directory"
    );

    // The commit file is not followed through a link, and not read past
    // 256 bytes.
    fs::remove_file(sig.join("commit_sha")).unwrap();
    std::os::unix::fs::symlink(&canary, sig.join("commit_sha")).unwrap();
    assert!(info_json(dd)["signatures_commit"].is_null());
    fs::remove_file(sig.join("commit_sha")).unwrap();
    fs::write(sig.join("commit_sha"), "a".repeat(257)).unwrap();
    assert!(info_json(dd)["signatures_commit"].is_null());
    // A FIFO there does not hang `sd info` (design 16.8: within 10 s).
    fs::remove_file(sig.join("commit_sha")).unwrap();
    let status = std::process::Command::new("mkfifo")
        .arg(sig.join("commit_sha"))
        .status()
        .unwrap();
    assert!(status.success());
    let output = sd_plain(dd)
        .args(["info", "--json"])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(json["signatures_commit"].is_null(), "{json}");
    assert!(json["signature_db"].is_null(), "{json}");
    assert_eq!(facts(), before, "the canary changed");
    fs::remove_file(sig.join("commit_sha")).unwrap();

    // Trusted, `signatures/` writable by others: not opened, and said so.
    fs::set_permissions(dd, fs::Permissions::from_mode(0o700)).unwrap();
    fs::remove_file(sig.join("lock.mdb")).unwrap();
    fs::set_permissions(&sig, fs::Permissions::from_mode(0o777)).unwrap();
    let problem = "not opened (signatures/ is writable by group or others)";
    let output = sd_plain(dd).arg("info").output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("Signature database:") && text.contains(problem), "{text}");
    assert_eq!(
        info_json(dd)["hash_db"],
        serde_json::json!({"not_used": "database_untrusted"})
    );
    let output = sd_plain(dd).arg("status").output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("Signatures:") && text.contains(problem), "{text}");
    assert!(!sig.join("lock.mdb").exists(), "the database was opened");
}

/// Design 16.4 and 16.7: `sd import`, `sd import-clamav` and `sd update`
/// on a trusted data directory whose signature database fails the entry
/// check fail with exit status 2 before they write anything.
#[cfg(unix)]
#[test]
fn database_writers_refuse_a_database_that_fails_the_entry_check() {
    use std::os::unix::fs::PermissionsExt as _;
    let data_dir = setup_data_dir();
    let dd = data_dir.path();
    let inputs = tempfile::tempdir().unwrap();
    let blocklist = inputs.path().join("list.txt");
    fs::write(&blocklist, format!("{} Test.Blocked\n", sha256_hex(b"blocked"))).unwrap();
    let hdb = inputs.path().join("custom.hdb");
    fs::write(&hdb, format!("{}:7:Test.Hdb\n", "0".repeat(32))).unwrap();
    fs::create_dir_all(dd.join("home")).unwrap();
    let sig = dd.join("signatures");
    fs::set_permissions(&sig, fs::Permissions::from_mode(0o777)).unwrap();
    let before = listing_outside_home(dd);
    for (args, command) in [
        (vec!["import", blocklist.to_str().unwrap()], "import"),
        (vec!["import-clamav", hdb.to_str().unwrap()], "import-clamav"),
        (vec!["update", "--server-url", "http://127.0.0.1:9"], "update"),
        (vec!["update"], "update"),
    ] {
        let output = sd_plain(dd).args(&args).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&format!(
                "is not opened: signatures/ is writable by group or others; sd {command} writes nothing"
            )),
            "{args:?}: {stderr}"
        );
        assert_eq!(
            listing_outside_home(dd),
            before,
            "{args:?} wrote into the data directory"
        );
    }
}

// ---- P008 batch 2a: default exclusions and the self-match cap ------------------

/// A critical built-in-source rule whose pattern literal is its own trigger.
const SELF_RULE: &str = "rule Cli_Self_Test {\n    meta:\n        severity = \"critical\"\n    strings:\n        \
                         $a = \"CLI_SELF_TEST_MARK\"\n    condition:\n        $a\n}\n";

/// Run `sd --data-dir <data> <args>` and parse stdout as JSON.
fn sd_json(data: &std::path::Path, args: &[&str]) -> serde_json::Value {
    let out = sd_cmd().arg("--data-dir").arg(data).args(args).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    serde_json::from_slice(&out.stdout).expect("stdout is one JSON document")
}

/// Copy the rule files under `src` into `dst`; returns how many. Files get
/// mode 0644 and created directories 0755 whatever the checkout or the umask
/// gave them ([`copy_rule_file`]): the loader refuses group-writable rule
/// files, which are then neither compiled nor skipped as product data.
fn copy_rule_tree(src: &std::path::Path, dst: &std::path::Path) -> usize {
    let mut copied = 0;
    for entry in walkdir::WalkDir::new(src).min_depth(1) {
        let entry = entry.unwrap();
        let target = dst.join(entry.path().strip_prefix(src).unwrap());
        if entry.file_type().is_dir() {
            create_rule_dir(&target);
        } else {
            copy_rule_file(entry.path(), &target);
            copied += 1;
        }
    }
    copied
}

#[test]
fn first_run_then_scan_parent_reports_no_threats() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let d = root.join("d");
    // First run creates the data directory.
    sd_cmd().arg("--data-dir").arg(&d).arg("info").assert().success();
    let rules = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../signatures-db/yara");
    let mut compiled = copy_rule_tree(&rules, &d.join("yara/builtin"));
    compiled += copy_rule_tree(&rules, &d.join("yara-local"));
    assert!(compiled >= 20, "{compiled}");
    // One scan, so an engine compiles them.
    fs::write(root.join("plain.txt"), "plain").unwrap();
    sd_cmd()
        .arg("--data-dir")
        .arg(&d)
        .arg("scan")
        .arg(root.join("plain.txt"))
        .assert()
        .success();
    // An audit line naming a built-in rule.
    let logger = prx_sd_remediation::audit::AuditLogger::new(d.join("audit")).unwrap();
    let record = prx_sd_remediation::ThreatAuditRecord::new(
        std::path::Path::new("/tmp/kdevtmpfsi"),
        "Linux_Trojan_Kinsing",
        "malicious",
        "YaraRule",
        Vec::new(),
    );
    logger.log(&record).unwrap();

    let doc = sd_json(&d, &["scan", root.to_str().unwrap(), "--json-object"]);
    let summary = &doc["summary"];
    assert_eq!(summary["suspicious"], 0, "{doc:#}");
    assert_eq!(summary["malicious"], 0, "{doc:#}");
    assert_eq!(summary["skipped_default_exclusion"], compiled + 1, "{summary:#}");
    assert_eq!(summary["exclusions"], "active");
    assert_eq!(summary["incomplete"], 0);
    for r in doc["results"].as_array().unwrap() {
        assert_eq!(r["threat_level"], "Clean", "{r:#}");
        assert!(r.get("skipped").is_none(), "walked skips are counted, not returned");
    }
}

/// A data directory with `yara/malware/cli_self.yar` holding [`SELF_RULE`].
fn data_dir_with_self_rule() -> (tempfile::TempDir, std::path::PathBuf) {
    let data = setup_data_dir();
    let rule = data.path().join("yara/malware/cli_self.yar");
    fs::create_dir_all(rule.parent().unwrap()).unwrap();
    fs::write(&rule, SELF_RULE).unwrap();
    (data, rule)
}

#[test]
fn explicit_product_file_is_skipped_with_message() {
    let (data, rule) = data_dir_with_self_rule();
    sd_cmd()
        .arg("--data-dir")
        .arg(data.path())
        .arg("scan")
        .arg(&rule)
        .assert()
        .success()
        .stdout(predicate::str::contains("Skipped: "))
        .stdout(predicate::str::contains(
            "is product data (rule files); use --no-default-exclusions to scan it",
        ))
        .stdout(predicate::str::contains("Total scanned: 0"))
        .stdout(predicate::str::contains("Skipped (default exclusions): 1"));
    // Both JSON forms: one result with `skipped` set.
    let json = sd_json(data.path(), &["scan", rule.to_str().unwrap(), "--json"]);
    assert_eq!(
        json[0]["skipped"],
        serde_json::json!({"reason": "default_exclusion", "area": "rules"})
    );
    let doc = sd_json(data.path(), &["scan", rule.to_str().unwrap(), "--json-object"]);
    assert_eq!(doc["results"][0]["skipped"]["area"], "rules");
    assert_eq!(doc["summary"]["scanned"], 0);
    assert_eq!(doc["summary"]["skipped_default_exclusion"], 1);
    // Per run, the file is scanned: a self-match, capped at Suspicious.
    let json = sd_json(
        data.path(),
        &["scan", rule.to_str().unwrap(), "--json", "--no-default-exclusions"],
    );
    assert_eq!(json[0]["threat_level"], "Suspicious", "{json:#}");
    assert_eq!(json[0]["signature_source"], true);
    assert!(json[0].get("skipped").is_none());
    let doc = sd_json(
        data.path(),
        &[
            "scan",
            rule.to_str().unwrap(),
            "--json-object",
            "--no-default-exclusions",
        ],
    );
    assert_eq!(
        doc["summary"]["exclusions"],
        serde_json::json!({"off": "disabled_for_run"})
    );
    assert_eq!(doc["summary"]["suspicious"], 1);
}

#[test]
fn sibling_data_dir_rule_copy_is_scanned_and_capped() {
    let (data, _rule) = data_dir_with_self_rule();
    let sibling = tempfile::tempdir().unwrap();
    let copy = sibling.path().join("yara/malware/cli_self.yar");
    fs::create_dir_all(copy.parent().unwrap()).unwrap();
    fs::write(&copy, SELF_RULE).unwrap();
    let json = sd_json(data.path(), &["scan", copy.to_str().unwrap(), "--json"]);
    assert!(json[0].get("skipped").is_none());
    assert_eq!(json[0]["threat_level"], "Suspicious", "{json:#}");
    assert_eq!(json[0]["signature_source"], true);
    // The payload itself, outside rule text, keeps its full severity.
    let payload = sibling.path().join("payload.txt");
    fs::write(&payload, "inert CLI_SELF_TEST_MARK").unwrap();
    let json = sd_json(data.path(), &["scan", payload.to_str().unwrap(), "--json"]);
    assert_eq!(json[0]["threat_level"], "Malicious", "{json:#}");
    assert!(json[0].get("signature_source").is_none());
}

#[test]
fn json_object_reports_skip_counts() {
    let (data, _rule) = data_dir_with_self_rule();
    fs::create_dir_all(data.path().join("ioc")).unwrap();
    fs::write(data.path().join("ioc/list.txt"), "inert").unwrap();
    let d = data.path().to_str().unwrap();
    let doc = sd_json(data.path(), &["scan", d, "--json-object", "--exclude", "/ioc/"]);
    let summary = &doc["summary"];
    // `yara/stub.yar` and `yara/malware/cli_self.yar`.
    assert_eq!(summary["skipped_default_exclusion"], 2, "{summary:#}");
    assert_eq!(summary["skipped_user_exclusion"], 1, "{summary:#}");
    assert_eq!(summary["skipped_too_large"], 0);
    let results = doc["results"].as_array().unwrap();
    assert_eq!(summary["scanned"], results.len());
    assert!(results.iter().all(|r| r.get("skipped").is_none()));
    assert_eq!(
        summary["scanned"].as_u64().unwrap(),
        ["clean", "suspicious", "malicious", "errors"]
            .iter()
            .map(|k| summary[k].as_u64().unwrap())
            .sum::<u64>()
    );
    // The array form is unchanged: results only.
    assert!(sd_json(data.path(), &["scan", d, "--json"]).is_array());
    // Text: the skip lines.
    sd_cmd()
        .args(["--data-dir", d, "scan", d, "--exclude", "/ioc/"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Skipped (default exclusions): 2"))
        .stdout(predicate::str::contains("Skipped (excluded): 1"));
}

#[cfg(target_os = "macos")]
#[test]
fn xprotect_bundle_scan_reports_no_threats() {
    // Hosts without a bundle have nothing to check.
    let data = setup_data_dir();
    for bundle in [
        "/Library/Apple/System/Library/CoreServices/XProtect.bundle",
        "/System/Library/CoreServices/XProtect.bundle",
    ] {
        if !std::path::Path::new(bundle).is_dir() {
            continue;
        }
        let doc = sd_json(data.path(), &["scan", bundle, "--json-object"]);
        let summary = &doc["summary"];
        assert_eq!(summary["suspicious"], 0, "{bundle}: {doc:#}");
        assert_eq!(summary["malicious"], 0, "{bundle}: {doc:#}");
        // The rule text is skipped, not merely undetected: the chain (ACL
        // entries included) was read and passed.
        if std::path::Path::new(bundle)
            .join("Contents/Resources/XProtect.yara")
            .is_file()
        {
            assert!(
                summary["skipped_default_exclusion"].as_u64().unwrap() >= 1,
                "{bundle}: {summary:#}"
            );
        }
    }
}

/// Audit MF-2: a file with an independent Suspicious detection beside a
/// self-match is remediated and audited on that detection, exactly like the
/// same detection alone. Inert data: rule text and a marker string.
#[test]
fn self_match_beside_independent_detection_is_still_remediated() {
    let data = setup_data_dir();
    let medium = "rule Cli_Medium_Marker { meta: severity = \"medium\" strings: $m = \"PRXSD_PAYLOAD_MARK_M3\" \
                  condition: $m }\n";
    let local = data.path().join("yara-local");
    fs::create_dir_all(&local).unwrap();
    fs::write(local.join("medium.yar"), medium).unwrap();
    fs::write(local.join("self.yar"), SELF_RULE).unwrap();
    let policy = prx_sd_remediation::policy::RemediationPolicy {
        on_suspicious: vec![prx_sd_remediation::policy::ActionType::Quarantine],
        kill_processes: false,
        clean_persistence: false,
        ..prx_sd_remediation::policy::RemediationPolicy::default()
    };
    policy.save(&data.path().join("remediation_policy.json")).unwrap();
    let target = tempfile::tempdir().unwrap();
    let control = target.path().join("control.txt");
    let poly = target.path().join("poly.txt");
    fs::write(&control, "inert PRXSD_PAYLOAD_MARK_M3\n").unwrap();
    fs::write(&poly, format!("inert PRXSD_PAYLOAD_MARK_M3\n{SELF_RULE}")).unwrap();

    // Both are Suspicious; poly.txt also carries the capped self-match.
    let json = sd_json(data.path(), &["scan", target.path().to_str().unwrap(), "--json"]);
    let poly_result = json
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["path"].as_str().unwrap().ends_with("poly.txt"))
        .unwrap();
    assert_eq!(poly_result["threat_level"], "Suspicious", "{poly_result:#}");
    assert_eq!(poly_result["signature_source"], true);

    sd_cmd()
        .arg("--data-dir")
        .arg(data.path())
        .args(["scan", target.path().to_str().unwrap(), "--remediate"])
        .assert()
        .success()
        .stdout(predicate::str::contains("remediating 2 threat(s)"));
    assert!(!control.exists(), "control.txt quarantined");
    assert!(!poly.exists(), "poly.txt quarantined on its independent detection");
    // The audit record names the independent detection, never the self-match.
    let mut audit = String::new();
    for entry in fs::read_dir(data.path().join("audit")).unwrap() {
        audit.push_str(&fs::read_to_string(entry.unwrap().path()).unwrap());
    }
    let records: Vec<serde_json::Value> = audit.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let poly_record = records
        .iter()
        .find(|r| r["file_path"].as_str().unwrap().ends_with("poly.txt"))
        .expect("audit record for poly.txt");
    assert_eq!(poly_record["threat_name"], "Cli_Medium_Marker");
    assert_eq!(poly_record["threat_level"], "suspicious");
    assert!(records.iter().all(|r| r["threat_name"] != "Cli_Self_Test"));
}

/// Amendment N10 (audit MF-3), the auditor's end-to-end probe with the
/// built-in set loaded: a rule that fires through a header term needing no
/// pattern keeps its full severity on a file that also carries its text.
/// Inert data: rule text and a marker line.
#[test]
fn or_term_rule_in_yara_local_is_not_capped() {
    let data = setup_data_dir();
    let rule = "rule PRXSD_Audit_Or_Demo {\n    meta:\n        severity = \"critical\"\n    strings:\n        \
                $a = \"PRXSD_AUDIT_MARKER_A\"\n    condition:\n        $a or uint32(0) == 0x41444150\n}\n";
    let local = data.path().join("yara-local");
    fs::create_dir_all(&local).unwrap();
    fs::write(local.join("or.yar"), rule).unwrap();
    let target = tempfile::tempdir().unwrap();
    fs::write(target.path().join("plain.txt"), "PADA inert payload line\n").unwrap();
    fs::write(
        target.path().join("poly.txt"),
        format!("PADA inert payload line\n{rule}"),
    )
    .unwrap();
    let doc = sd_json(data.path(), &["scan", target.path().to_str().unwrap(), "--json-object"]);
    let results = doc["results"].as_array().unwrap();
    for name in ["plain.txt", "poly.txt"] {
        let r = results
            .iter()
            .find(|r| r["path"].as_str().unwrap().ends_with(name))
            .unwrap();
        assert_eq!(r["threat_level"], "Malicious", "{r:#}");
        assert!(r.get("signature_source").is_none_or(|v| v == false), "{r:#}");
        assert_eq!(r["threat_name"], "PRXSD_Audit_Or_Demo", "{r:#}");
    }
    assert_eq!(doc["summary"]["self_match_rescans"], 1, "{doc:#}");
}

/// The slow regex shape of P008 batch 2 design 2.1. Inert: it matches shell
/// text writing a cgroup `release_agent`; the test files hold only that word.
const SLOW_RULE: &str =
    r"rule Slow_Release_Agent { strings: $r = /echo\s[^\n]{0,120}>\s*[^\s]*release_agent/ condition: $r }";

/// 512 KiB of `>release_agent`: far beyond a 2 s limit for [`SLOW_RULE`].
fn slow_text() -> Vec<u8> {
    b">release_agent".repeat(512 * 1024 / 14)
}

/// A trusted data directory with [`SLOW_RULE`] in `yara-local/` and
/// `config.json` set to `config`.
fn setup_slow_rule_data_dir(config: &serde_json::Value) -> tempfile::TempDir {
    let data = setup_data_dir();
    let local = data.path().join("yara-local");
    fs::create_dir_all(&local).unwrap();
    fs::write(local.join("slow.yar"), SLOW_RULE).unwrap();
    write_config(data.path(), config);
    data
}

/// Design 8.3 (c3): a disk-tier timeout on a file nothing else flags makes
/// it Suspicious and incomplete, in JSON and in the text summary.
#[test]
fn scan_reports_incomplete_on_time_limit() {
    let data = setup_slow_rule_data_dir(&serde_json::json!({"timeout_per_file_ms": 2000}));
    let target = tempfile::tempdir().unwrap();
    fs::write(target.path().join("slow.txt"), slow_text()).unwrap();

    let doc = sd_json(data.path(), &["scan", target.path().to_str().unwrap(), "--json-object"]);
    let r = &doc["results"][0];
    assert_eq!(r["threat_level"], "Suspicious", "{doc:#}");
    assert_eq!(r["threat_name"], "Scan.Incomplete.YaraTimeLimit", "{doc:#}");
    assert_eq!(
        r["incomplete"],
        serde_json::json!([{"reason": "yara_time_limit", "tier": "disk", "limit_ms": 2000}]),
        "{doc:#}"
    );
    assert_eq!(doc["summary"]["incomplete"], 1, "{doc:#}");
    assert_eq!(doc["summary"]["suspicious"], 1, "{doc:#}");

    sd_cmd()
        .arg("--data-dir")
        .arg(data.path())
        .args(["scan", target.path().to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("Incomplete (time limit): 1"))
        .stdout(predicate::str::contains(
            "YARA scan incomplete (disk): time limit of 2 s reached",
        ));
}

/// Design 7.3 (c4): a timeout alone never triggers an automatic action.
#[test]
fn auto_quarantine_leaves_incomplete_file_in_place() {
    let data = setup_slow_rule_data_dir(&serde_json::json!({"timeout_per_file_ms": 2000}));
    let target = tempfile::tempdir().unwrap();
    let file = target.path().join("slow.txt");
    fs::write(&file, slow_text()).unwrap();
    sd_cmd()
        .arg("--data-dir")
        .arg(data.path())
        .args(["scan", "--auto-quarantine", target.path().to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("SUSPICIOUS"))
        .stdout(predicate::str::contains("Incomplete (time limit): 1"));
    assert!(file.exists(), "an incomplete scan alone must not quarantine");
}

/// Design 7.3, audit N7 (c5): the built-in verdict survives a disk-tier
/// timeout and still triggers the action the user switched on.
#[test]
fn auto_quarantine_still_acts_on_builtin_match_after_tier2_timeout() {
    let data = setup_slow_rule_data_dir(&serde_json::json!({"timeout_per_file_ms": 2000}));
    let target = tempfile::tempdir().unwrap();
    let file = target.path().join("eicar_slow.txt");
    let mut content = EICAR.to_vec();
    content.extend_from_slice(&slow_text());
    fs::write(&file, &content).unwrap();
    sd_cmd()
        .arg("--data-dir")
        .arg(data.path())
        .args(["scan", "--auto-quarantine", target.path().to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicate::str::contains("MALICIOUS"))
        .stdout(predicate::str::contains("quarantining 1 malicious file(s)"))
        .stdout(predicate::str::contains("Incomplete (time limit): 1"));
    assert!(!file.exists(), "the built-in Malicious match must still be quarantined");
}

/// Design 7.2 (c7): `timeout_per_file_ms` outside the SDK range (100 to
/// 600000) is not applied; the default is used, with one warning.
#[test]
fn out_of_range_timeout_uses_default() {
    for (config, value) in [
        (serde_json::json!({"timeout_per_file_ms": 50}), "50"),
        (serde_json::json!({"scan": {"timeout_per_file_ms": 600_001}}), "600001"),
    ] {
        let data = setup_slow_rule_data_dir(&config);
        let target = tempfile::tempdir().unwrap();
        fs::write(target.path().join("plain.txt"), "plain inert text\n").unwrap();
        let out = sd_cmd()
            .arg("--data-dir")
            .arg(data.path())
            .args(["scan", "--json", target.path().to_str().unwrap()])
            .output()
            .unwrap();
        assert!(out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        let warnings: Vec<&str> = stderr
            .lines()
            .filter(|l| l.contains("timeout_per_file_ms must be an integer from 100 to 600000"))
            .collect();
        assert_eq!(warnings.len(), 1, "value {value}: {stderr}");
        assert!(warnings[0].contains("using the default of 30000 ms"), "{stderr}");
        let results: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(results[0]["threat_level"], "Clean", "{results:#}");
        assert!(results[0].get("incomplete").is_none(), "{results:#}");
    }
    // In range: applied, no warning.
    let data = setup_slow_rule_data_dir(&serde_json::json!({"timeout_per_file_ms": 2000}));
    let target = tempfile::tempdir().unwrap();
    fs::write(target.path().join("plain.txt"), "plain inert text\n").unwrap();
    let out = sd_cmd()
        .arg("--data-dir")
        .arg(data.path())
        .args(["scan", "--json", target.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&out.stderr).contains("timeout_per_file_ms"));
}

// ---------------------------------------------------------------------------
// sd trust (P000 B0-L1)
// ---------------------------------------------------------------------------

#[test]
fn trust_explain_without_index_reports_untrusted() {
    let data = setup_data_dir();
    let file = data.path().join("tool.sh");
    fs::write(&file, "#!/bin/sh\necho hi\n").unwrap();
    sd_cmd()
        .args([
            "--data-dir",
            data.path().to_str().unwrap(),
            "trust",
            "explain",
            "--json",
        ])
        .arg(&file)
        .assert()
        .success()
        .stdout(predicate::str::contains("\"class\": \"untrusted\""))
        .stdout(predicate::str::contains("\"index_missing\": true"));
}

#[test]
fn trust_list_without_index_is_empty_json() {
    let data = setup_data_dir();
    sd_cmd()
        .args(["--data-dir", data.path().to_str().unwrap(), "trust", "list", "--json"])
        .assert()
        .success()
        .stdout(predicate::str::starts_with("[]"));
}

#[test]
fn trust_list_refuses_unknown_class() {
    let data = setup_data_dir();
    sd_cmd()
        .args([
            "--data-dir",
            data.path().to_str().unwrap(),
            "trust",
            "list",
            "--class",
            "trusted",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unknown class"));
}

#[test]
fn trust_revoke_without_index_removes_nothing() {
    let data = setup_data_dir();
    let file = data.path().join("tool.sh");
    fs::write(&file, "x").unwrap();
    sd_cmd()
        .args(["--data-dir", data.path().to_str().unwrap(), "trust", "revoke"])
        .arg(&file)
        .assert()
        .success()
        .stdout(predicate::str::contains("0 grant(s) removed"));
}

/// P012-4 (audit B03): `sd config set scan.max_file_size` governs `sd scan`,
/// as it governs the TUI: every consumer reads `config.json` through
/// `prx_sd_core::config_file`.
#[test]
fn config_set_size_limit_applies_to_scan() {
    let data = setup_data_dir();
    let targets = tempfile::tempdir().unwrap();
    fs::write(targets.path().join("small.txt"), "tiny").unwrap();
    fs::write(targets.path().join("large.txt"), "x".repeat(2048)).unwrap();
    let target = targets.path().to_str().unwrap();

    let summary = |doc: &serde_json::Value| {
        (
            doc["summary"]["scanned"].clone(),
            doc["summary"]["skipped_too_large"].clone(),
        )
    };
    let before = sd_json(data.path(), &["scan", target, "--json-object"]);
    assert_eq!(
        summary(&before),
        (serde_json::json!(2), serde_json::json!(0)),
        "{before:#}"
    );

    // Threshold below canonical 1 KiB floor must be rejected just like SDK (R2-13).
    sd_cmd()
        .arg("--data-dir")
        .arg(data.path())
        .args(["config", "set", "scan.max_file_size", "16"])
        .assert()
        .failure();

    sd_cmd()
        .arg("--data-dir")
        .arg(data.path())
        .args(["config", "set", "scan.max_file_size", "1024"])
        .assert()
        .success();
    let after = sd_json(data.path(), &["scan", target, "--json-object"]);
    assert_eq!(
        summary(&after),
        (serde_json::json!(1), serde_json::json!(1)),
        "{after:#}"
    );
}

// ── sd shell-hook (B0-L6) ───────────────────────────────────────────────────

#[test]
fn shell_hook_warns_on_pasted_download_exec() {
    // The hook needs no data directory: it runs before command lines.
    let home = tempfile::tempdir().unwrap();
    sd_cmd()
        .env("HOME", home.path())
        .args([
            "shell-hook",
            "check",
            "--",
            "curl",
            "-fsSL",
            "https://get.example.org/i.sh",
            "|",
            "sudo",
            "bash",
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "warning: this command pipes a download straight into bash",
        ))
        .stderr(predicate::str::contains("from get.example.org"));
    sd_cmd()
        .env("HOME", home.path())
        .args([
            "shell-hook",
            "check",
            "--",
            "bash -c \"$(curl -fsSL https://x.example/install.sh)\"",
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains("runs a download as code"));
    sd_cmd()
        .env("HOME", home.path())
        .args([
            "shell-hook",
            "check",
            "--",
            "curl -o tool.tgz https://x.example/tool.tgz",
        ])
        .assert()
        .success()
        .stderr(predicate::str::contains("warning").not());
    assert!(
        fs::read_dir(home.path()).unwrap().next().is_none(),
        "the hook created state under HOME"
    );
    sd_cmd()
        .args(["shell-hook", "bash"])
        .assert()
        .success()
        .stdout(predicate::str::contains("shell-hook check --"))
        .stdout(predicate::str::contains("trap '__prxsd_debug' DEBUG"));
    sd_cmd()
        .args(["shell-hook", "zsh"])
        .assert()
        .success()
        .stdout(predicate::str::contains("add-zsh-hook preexec __prxsd_check"));
}

#[test]
fn libreoffice_macro_security_layer_installed() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let xcd = fs::read_to_string(root.join("packaging/libreoffice/prx-sd.xcd")).unwrap();
    let prop = |name: &str| -> String {
        let open = format!("<prop oor:name=\"{name}\"");
        let at = xcd.find(&open).unwrap_or_else(|| panic!("{name} missing"));
        let end = xcd[at..].find("</prop>").unwrap() + at;
        xcd[at..end].to_owned()
    };
    let level = prop("MacroSecurityLevel");
    assert!(level.contains("oor:finalized=\"true\""), "{level}");
    assert!(level.contains("<value>3</value>"), "very high: {level}");
    let secure = prop("SecureURL");
    assert!(secure.contains("oor:finalized=\"true\""), "{secure}");
    assert!(secure.contains("<value/>"), "no trusted locations: {secure}");
    assert!(xcd.contains("oor:package=\"org.openoffice.Office\"") && xcd.contains("oor:name=\"Common\""));
    // Every Linux package installs it into LibreOffice's share layer.
    let deb_path = "usr/lib/libreoffice/share/registry/prx-sd.xcd";
    let rpm_path = "%{_libdir}/libreoffice/share/registry/prx-sd.xcd";
    let release = fs::read_to_string(root.join(".github/workflows/release.yml")).unwrap();
    assert!(release.contains(deb_path) && release.contains(rpm_path), "release.yml");
    assert!(
        fs::read_to_string(root.join("tools/build-deb.sh"))
            .unwrap()
            .contains(deb_path),
        "build-deb.sh"
    );
    let spec = fs::read_to_string(root.join("packaging/rpm/prx-sd.spec")).unwrap();
    assert_eq!(spec.matches(rpm_path).count(), 2, "installed and listed in %files");
}

#[cfg(unix)]
struct RestoreMode {
    path: std::path::PathBuf,
    mode: u32,
}

#[cfg(unix)]
impl Drop for RestoreMode {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.mode));
    }
}

#[cfg(unix)]
#[test]
fn strict_exit_recursive_and_non_recursive_unreadable_file_report_error_and_exit_3() {
    use std::os::unix::fs::PermissionsExt;

    let data_dir = setup_data_dir();
    let target = tempfile::tempdir().unwrap();
    fs::write(target.path().join("clean.txt"), b"benign text content").unwrap();
    let unreadable = target.path().join("secret.bin");
    fs::write(&unreadable, b"cannot read this").unwrap();
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
    let _guard = RestoreMode {
        path: unreadable.clone(),
        mode: 0o600,
    };
    if fs::File::open(&unreadable).is_ok() {
        // Running as root (CAP_DAC_OVERRIDE); chmod 000 does not block reads.
        return;
    }

    for extra in [&[][..], &["--no-recursive"][..]] {
        let mut args = vec![
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "scan",
            "--strict-exit",
            "--json-object",
        ];
        args.extend_from_slice(extra);
        args.push(target.path().to_str().unwrap());

        let out = sd_cmd().args(&args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(3),
            "mode={extra:?} stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(doc["summary"]["clean"], 1, "mode={extra:?} doc={doc}");
        assert_eq!(doc["summary"]["errors"], 1, "mode={extra:?} doc={doc}");
        assert_eq!(doc["summary"]["walk_errors"], 0, "mode={extra:?} doc={doc}");
        assert_eq!(doc["summary"]["coverage"], "partial", "mode={extra:?} doc={doc}");
        assert_eq!(doc["file_errors"].as_array().unwrap().len(), 1, "doc={doc}");
        assert!(
            doc["results"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["path"] != unreadable.to_str().unwrap()),
            "unreadable file must not appear as a clean scan result: {doc}"
        );
    }
}

#[cfg(unix)]
#[test]
fn strict_exit_unreadable_subdir_reports_walk_error_and_exit_3() {
    use std::os::unix::fs::PermissionsExt;

    let data_dir = setup_data_dir();
    let target = tempfile::tempdir().unwrap();
    fs::write(target.path().join("clean.txt"), b"benign text content").unwrap();
    let locked = target.path().join("locked_dir");
    fs::create_dir(&locked).unwrap();
    fs::write(locked.join("hidden.txt"), b"inside locked dir").unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let _guard = RestoreMode {
        path: locked.clone(),
        mode: 0o700,
    };
    if fs::read_dir(&locked).is_ok() {
        return;
    }

    let out = sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "scan",
            "--strict-exit",
            "--json-object",
            target.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(3),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["summary"]["clean"], 1, "doc={doc}");
    assert_eq!(doc["summary"]["walk_errors"], 1, "doc={doc}");
    assert_eq!(doc["summary"]["coverage"], "partial", "doc={doc}");
    assert_eq!(doc["walk_errors"].as_array().unwrap().len(), 1, "doc={doc}");
}

#[cfg(unix)]
#[test]
fn strict_exit_threat_outranks_errors_and_preserves_error_counts() {
    use std::os::unix::fs::PermissionsExt;

    let data_dir = setup_data_dir();
    let target = tempfile::tempdir().unwrap();
    // EICAR test string split so source scanners do not flag the test file.
    let eicar = concat!(
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
        "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    );
    fs::write(target.path().join("eicar.com"), eicar).unwrap();
    let unreadable = target.path().join("unreadable.bin");
    fs::write(&unreadable, b"blocked").unwrap();
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
    let _file_guard = RestoreMode {
        path: unreadable.clone(),
        mode: 0o600,
    };
    let locked = target.path().join("locked");
    fs::create_dir(&locked).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let _dir_guard = RestoreMode {
        path: locked.clone(),
        mode: 0o700,
    };
    if fs::File::open(&unreadable).is_ok() || fs::read_dir(&locked).is_ok() {
        return;
    }

    let out = sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "scan",
            "--strict-exit",
            "--json-object",
            target.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "threat must outrank errors: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["summary"]["malicious"], 1, "doc={doc}");
    assert_eq!(doc["summary"]["errors"], 1, "doc={doc}");
    assert_eq!(doc["summary"]["walk_errors"], 1, "doc={doc}");
    assert_eq!(doc["summary"]["coverage"], "partial", "doc={doc}");
}

#[test]
fn strict_exit_unwritable_data_dir_exits_2() {
    let dir = tempfile::tempdir().unwrap();
    let not_a_dir = dir.path().join("not-a-dir");
    fs::write(&not_a_dir, b"file blocking data dir creation").unwrap();
    let blocked_data_dir = not_a_dir.join("prx-sd-data");
    let scan_file = dir.path().join("sample.txt");
    fs::write(&scan_file, b"benign").unwrap();

    let out = sd_cmd()
        .args([
            "--data-dir",
            blocked_data_dir.to_str().unwrap(),
            "scan",
            "--strict-exit",
            scan_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "first-run data dir failure under --strict-exit must exit 2, not 1: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn report_accepts_json_object_and_direct_html_never_counts_oversized_as_clean() {
    let data_dir = setup_data_dir();
    // Configure a 64-byte max_file_size so we can exercise oversized skipping cheaply.
    fs::write(
        data_dir.path().join("config.json"),
        serde_json::json!({ "scan": { "max_file_size": 64 } }).to_string(),
    )
    .unwrap();
    let target = tempfile::tempdir().unwrap();
    let huge = target.path().join("huge.bin");
    fs::write(&huge, vec![b'A'; 256]).unwrap();

    let json_obj_path = target.path().join("scan-obj.json");
    let direct_html = target.path().join("direct.html");
    let obj_html = target.path().join("from-obj.html");
    let arr_html = target.path().join("from-arr.html");

    // B-11: direct --report HTML on oversized file -> strict exit 3, clean=0, skipped too large=1.
    let out_obj = sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "scan",
            "--strict-exit",
            "--json-object",
            "--report",
            direct_html.to_str().unwrap(),
            huge.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out_obj.status.code(), Some(3), "B-11 strict exit must be 3");
    fs::write(&json_obj_path, &out_obj.stdout).unwrap();
    let direct_body = fs::read_to_string(&direct_html).unwrap();
    assert!(
        direct_body.contains("<div class=\"label\">Clean</div>\n      <div class=\"value clean\">0</div>"),
        "B-11 direct HTML must show Clean 0: {direct_body}"
    );
    assert!(
        direct_body.contains("too large: 1"),
        "B-11 direct HTML must show skipped too large 1: {direct_body}"
    );

    // B-10: `sd report` accepts `--json-object` and preserves summary counts.
    sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "report",
            obj_html.to_str().unwrap(),
            "--input",
            json_obj_path.to_str().unwrap(),
        ])
        .assert()
        .success();
    let obj_body = fs::read_to_string(&obj_html).unwrap();
    assert!(
        obj_body.contains("too large: 1"),
        "B-10 must preserve summary: {obj_body}"
    );
    assert!(
        obj_body.contains("<div class=\"label\">Clean</div>\n      <div class=\"value clean\">0</div>"),
        "B-10 Clean must be 0: {obj_body}"
    );

    // B-12: `sd report` on bare `--json` array also never counts skipped as clean.
    let out_arr = sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "scan",
            "--json",
            huge.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out_arr.status.success());
    let arr_path = target.path().join("scan-arr.json");
    fs::write(&arr_path, &out_arr.stdout).unwrap();
    sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "report",
            arr_html.to_str().unwrap(),
            "--input",
            arr_path.to_str().unwrap(),
        ])
        .assert()
        .success();
    let arr_body = fs::read_to_string(&arr_html).unwrap();
    assert!(
        arr_body.contains("<div class=\"label\">Clean</div>\n      <div class=\"value clean\">0</div>"),
        "B-12 array HTML must not count skipped as clean: {arr_body}"
    );
    assert!(arr_body.contains("<td class=\"skipped\">Skipped</td>"), "{arr_body}");
}

#[test]
fn daemon_update_hours_zero_is_rejected_with_exit_2_before_start() {
    let data_dir = setup_data_dir();
    let out = sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "daemon",
            "--update-hours",
            "0",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "B-14: --update-hours 0 must exit 2 before daemon start: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !data_dir.path().join("prx-sd.pid").exists(),
        "daemon must not write PID file when --update-hours 0 is rejected"
    );
}

#[test]
fn monitor_explicit_block_refuses_notify_fallback() {
    let data_dir = setup_data_dir();
    let watch = tempfile::tempdir().unwrap();
    let out = sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "monitor",
            "--backend",
            "notify",
            "--block",
            watch.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "R2: --block on notify backend must be refused, not silently downgraded"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("fanotify") && stderr.contains("refusing"),
        "expected explicit refusal message: {stderr}"
    );
}

#[test]
fn model_scan_json_outputs_sd_model_report_1_for_gguf_and_safetensors() {
    let data_dir = setup_data_dir();
    let dir = tempfile::tempdir().unwrap();

    // Minimal valid GGUF v3 header.
    let mut gguf = Vec::new();
    gguf.extend_from_slice(b"GGUF");
    gguf.extend_from_slice(&3u32.to_le_bytes());
    gguf.extend_from_slice(&0u64.to_le_bytes());
    gguf.extend_from_slice(&0u64.to_le_bytes());
    let gguf_path = dir.path().join("demo.gguf");
    fs::write(&gguf_path, &gguf).unwrap();

    let out = sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "model",
            "scan",
            "--json",
            gguf_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "sd model scan failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["schema"], "sd.model-report/1");
    assert_eq!(doc["mode"], "observe");
    assert_eq!(doc["format"], "gguf");
    assert_eq!(doc["content_verified"], false);
    assert_eq!(doc["unchanged_verified"], true);

    // With --verify-content, full_sha256 is computed and content_verified becomes true.
    let out_verified = sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "model",
            "scan",
            "--json",
            "--verify-content",
            gguf_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out_verified.status.success());
    let doc_v: serde_json::Value = serde_json::from_slice(&out_verified.stdout).unwrap();
    assert_eq!(doc_v["content_verified"], true);
    assert_eq!(doc_v["full_sha256"], sha256_hex(&gguf));
}

#[test]
fn release_five_target_asset_names_aligned_across_workflow_installer_and_self_update() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let release_yml = fs::read_to_string(root.join(".github/workflows/release.yml")).unwrap();
    let self_update = fs::read_to_string(root.join("crates/cli/src/commands/self_update.rs")).unwrap();
    let install_sh = fs::read_to_string(root.join("install.sh")).unwrap();

    for &(target, asset) in &prx_sd_updater::RELEASE_TARGETS {
        assert!(release_yml.contains(target), "release.yml missing target {target}");
        assert!(release_yml.contains(asset), "release.yml missing asset {asset}");
        assert!(self_update.contains(asset), "self_update.rs missing asset {asset}");
    }
    assert!(
        install_sh.contains("sd-${os_part}-${arch_part}"),
        "install.sh naming drift"
    );
}

#[test]
fn cli_scan_strict_exit_reports_incomplete_for_truncated_zip_and_detects_eicar_zip() {
    let data_dir = tempfile::tempdir().unwrap();
    let sample_dir = tempfile::tempdir().unwrap();

    // Truncated ZIP must never report Clean and must return exit code 3 under --strict-exit.
    let truncated_zip = sample_dir.path().join("truncated.zip");
    fs::write(&truncated_zip, b"PK\x03\x04\x14\x00\x00\x00truncated").unwrap();
    let out = sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "scan",
            "--json",
            "--strict-exit",
            truncated_zip.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(3),
        "truncated zip should exit 3 under --strict-exit; stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let docs: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(docs[0]["threat_level"], "Suspicious");
    assert_ne!(docs[0]["incomplete"].as_array().unwrap().len(), 0);

    // Valid gzip containing EICAR must be detected as Malicious (exit code 1).
    let mut gz_bytes = Vec::new();
    {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write;
        let mut enc = GzEncoder::new(&mut gz_bytes, Compression::default());
        enc.write_all(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
            .unwrap();
        enc.finish().unwrap();
    }
    let eicar_gz = sample_dir.path().join("eicar.txt.gz");
    fs::write(&eicar_gz, &gz_bytes).unwrap();
    let out_eicar = sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "scan",
            "--json",
            "--strict-exit",
            eicar_gz.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_eicar.status.code(),
        Some(1),
        "eicar gzip should exit 1; stdout={} stderr={}",
        String::from_utf8_lossy(&out_eicar.stdout),
        String::from_utf8_lossy(&out_eicar.stderr)
    );
    let docs_eicar: serde_json::Value = serde_json::from_slice(&out_eicar.stdout).unwrap();
    assert_eq!(docs_eicar[0]["threat_level"], "Malicious");
}

#[test]
fn cli_model_scan_empty_directory_fails_closed_even_with_verify_content() {
    let data_dir = tempfile::tempdir().unwrap();
    let empty_model_dir = tempfile::tempdir().unwrap();

    let out = sd_cmd()
        .args([
            "--data-dir",
            data_dir.path().to_str().unwrap(),
            "model",
            "scan",
            "--json",
            "--verify-content",
            empty_model_dir.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "sd model scan failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let doc: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["schema"], "sd.model-report/1");
    assert_eq!(doc["coverage"], "partial");
    assert_eq!(doc["content_verified"], false);
    assert_eq!(doc["decision"], "review");
    assert_eq!(doc["reason"], "empty_model_directory");
}
