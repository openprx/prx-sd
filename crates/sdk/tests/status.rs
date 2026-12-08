//! Engine info, service status, alert history and dashboard.

use std::fs;
use std::io::Write;

use chrono::{Duration, NaiveTime, Utc};
use prx_sd_remediation::audit::AuditLogger;
use prx_sd_remediation::{RemediationAction, RemediationResult, ThreatAuditRecord};
use prx_sd_sdk::{ActionTaken, AlertQuery, HashDbOffReason, HashDbState, HealthWarning, ServiceState, Verdict};

mod common;

#[allow(clippy::unwrap_used)]
fn record(days_ago: i64, hour: u32, level: &str, name: &str) -> ThreatAuditRecord {
    let day = Utc::now().date_naive() - Duration::days(days_ago);
    let timestamp = day.and_time(NaiveTime::from_hms_opt(hour, 0, 0).unwrap()).and_utc();
    ThreatAuditRecord {
        id: format!("{name}-{days_ago}-{hour}"),
        timestamp,
        file_path: format!("/tmp/{name}\u{1b}[31m"),
        threat_name: name.to_string(),
        threat_level: level.to_string(),
        detection_type: "Hash".to_string(),
        actions_taken: vec![
            RemediationResult::success(RemediationAction::Quarantined {
                quarantine_id: "q1".to_string(),
            }),
            RemediationResult::failure(
                RemediationAction::ProcessKilled {
                    pid: 7,
                    name: "evil".to_string(),
                },
                "no such process".to_string(),
            ),
        ],
        platform: "test".to_string(),
        hostname: "host".to_string(),
    }
}

#[allow(clippy::unwrap_used)]
fn log(sdk: &prx_sd_sdk::Sdk, records: &[ThreatAuditRecord]) {
    let dir = sdk.data_paths().audit.as_path().to_path_buf();
    let logger = AuditLogger::new(dir).unwrap();
    for r in records {
        logger.log(r).unwrap();
    }
}

#[tokio::test]
async fn alert_history_reads_typed_audit_records() {
    let (_tmp, sdk) = common::sdk();
    assert_eq!(sdk.alert_history(AlertQuery::default()).await.unwrap().len(), 0);

    log(
        &sdk,
        &[
            record(1, 10, "malicious", "Older"),
            record(0, 9, "Suspicious", "Newer"),
            record(40, 9, "malicious", "OutOfWindow"),
        ],
    );
    // An unparseable line is skipped.
    let today_file = sdk
        .data_paths()
        .audit
        .as_path()
        .join(format!("audit-{}.jsonl", Utc::now().date_naive()));
    let mut f = fs::OpenOptions::new().append(true).open(today_file).unwrap();
    writeln!(f, "{{not json").unwrap();

    let alerts = sdk.alert_history(AlertQuery::default()).await.unwrap();
    let names: Vec<&str> = alerts.iter().map(|a| a.threat_name.as_str()).collect();
    assert_eq!(names, ["Newer", "Older"]);
    let newer = alerts.first().unwrap();
    assert_eq!(newer.verdict, Verdict::Suspicious);
    assert_eq!(newer.detection, "Hash");
    assert_eq!(newer.hostname, "host");
    assert_eq!(newer.file_path.to_string_lossy(), "/tmp/Newer\u{1b}[31m");
    let [quarantined, killed] = newer.actions.as_slice() else {
        panic!("{:?}", newer.actions);
    };
    assert_eq!(
        quarantined.action,
        ActionTaken::Quarantined {
            quarantine_id: "q1".to_string()
        }
    );
    assert!(quarantined.success);
    assert!(!killed.success);
    assert_eq!(killed.error.as_deref(), Some("no such process"));
    assert_eq!(alerts.get(1).unwrap().verdict, Verdict::Malicious);

    // Explicit window and limit.
    let q = AlertQuery {
        since: Some(Utc::now().date_naive() - Duration::days(60)),
        until: None,
        limit: 2,
    };
    let alerts = sdk.alert_history(q).await.unwrap();
    assert_eq!(alerts.len(), 2);
    let q = AlertQuery {
        since: Some(Utc::now().date_naive() - Duration::days(60)),
        until: None,
        limit: 10,
    };
    assert_eq!(sdk.alert_history(q).await.unwrap().len(), 3);
    // An ancient `since` is fine (starts at the first file).
    let q = AlertQuery {
        since: Some(chrono::NaiveDate::MIN),
        until: None,
        limit: 10,
    };
    assert_eq!(sdk.alert_history(q).await.unwrap().len(), 3);
}

#[tokio::test]
async fn dashboard_counts_threat_records_by_day() {
    let (_tmp, sdk) = common::sdk();
    log(
        &sdk,
        &[
            record(0, 1, "malicious", "A"),
            record(0, 2, "malicious", "B"),
            record(2, 3, "suspicious", "C"),
            record(6, 4, "malicious", "D"),
            record(7, 4, "malicious", "E"),
            record(20, 5, "malicious", "F"),
        ],
    );
    let dash = sdk.dashboard().await.unwrap();
    let today = Utc::now().date_naive();
    let days: Vec<(chrono::NaiveDate, u64)> = dash.threat_records_by_day.iter().map(|d| (d.date, d.count)).collect();
    let expected: Vec<(chrono::NaiveDate, u64)> = (0..7)
        .rev()
        .map(|back| {
            let count = match back {
                0 => 2,
                2 | 6 => 1,
                _ => 0,
            };
            (today - Duration::days(back), count)
        })
        .collect();
    assert_eq!(days, expected);

    let recent: Vec<&str> = dash.recent_threats.iter().map(|a| a.threat_name.as_str()).collect();
    assert_eq!(recent, ["B", "A", "C", "D", "E", "F"]);

    assert!(!dash.adblock_enabled);
    assert_eq!(dash.service.state, ServiceState::NotDetected);
    assert!(dash.health.contains(&HealthWarning::ServiceNotDetected));
    assert!(dash.health.contains(&HealthWarning::SignaturesNeverUpdated));
    // The built-in rules compile in every engine build.
    assert!(!dash.health.contains(&HealthWarning::NoYaraRules));
    assert!(!dash.health.contains(&HealthWarning::DataDirNotWritable));
}

#[tokio::test]
async fn dashboard_limits_recent_threats_to_ten() {
    let (_tmp, sdk) = common::sdk();
    let records: Vec<_> = (0..15).map(|h| record(0, h, "malicious", &format!("T{h}"))).collect();
    log(&sdk, &records);
    let dash = sdk.dashboard().await.unwrap();
    assert_eq!(dash.recent_threats.len(), 10);
    assert_eq!(dash.recent_threats.first().unwrap().threat_name, "T14");
    assert_eq!(dash.threat_records_by_day.last().unwrap().count, 15);
}

#[tokio::test]
async fn service_status_detects_stale_pid_file() {
    let (_tmp, sdk) = common::sdk();
    let pid_file = sdk.data_paths().pid_file.as_path().to_path_buf();

    assert_eq!(sdk.service_status().await.unwrap().state, ServiceState::NotDetected);

    // No process can have this PID (above pid_max on Linux and macOS).
    fs::write(&pid_file, "2000000000\n").unwrap();
    let status = sdk.service_status().await.unwrap();
    assert_eq!(status.pid_file.as_path(), pid_file);
    #[cfg(unix)]
    {
        assert_eq!(status.state, ServiceState::StalePidFile { pid: 2_000_000_000 });
        let dash = sdk.dashboard().await.unwrap();
        assert!(
            dash.health
                .contains(&HealthWarning::StalePidFile { pid: 2_000_000_000 })
        );

        fs::write(&pid_file, std::process::id().to_string()).unwrap();
        match sdk.service_status().await.unwrap().state {
            ServiceState::Running { pid, since } => {
                assert_eq!(pid, std::process::id());
                assert!(since.is_some());
            }
            other => panic!("expected Running, got {other:?}"),
        }
    }

    for garbage in ["", "abc", "0", "-5", "99999999999"] {
        fs::write(&pid_file, garbage).unwrap();
        assert_eq!(
            sdk.service_status().await.unwrap().state,
            ServiceState::NotDetected,
            "{garbage:?}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn dashboard_survives_unreadable_pid_file() {
    use std::os::unix::fs::PermissionsExt;

    let (_tmp, sdk) = common::sdk();
    if sdk.privilege() == prx_sd_sdk::Privilege::Root {
        // Root reads any file; the condition cannot be produced.
        return;
    }
    let pid_file = sdk.data_paths().pid_file.as_path().to_path_buf();
    fs::write(&pid_file, std::process::id().to_string()).unwrap();
    fs::set_permissions(&pid_file, fs::Permissions::from_mode(0o000)).unwrap();

    let err = sdk.service_status().await.unwrap_err();
    assert!(matches!(err, prx_sd_sdk::SdkError::PermissionDenied { .. }), "{err:?}");
    let dash = sdk.dashboard().await.unwrap();
    assert_eq!(dash.service.state, ServiceState::NotDetected);

    fs::set_permissions(&pid_file, fs::Permissions::from_mode(0o600)).unwrap();
}

/// The PID file is read like any file a user other than the caller may
/// control (the TUI polls it every 5 s, possibly as root): a FIFO is not
/// opened and the call returns at once, a symbolic link is not followed and
/// its target's content does not appear, an oversize file is rejected before
/// it is read; a regular PID file still works.
#[cfg(unix)]
#[tokio::test]
async fn service_status_pid_file_refuses_fifo_symlink_and_oversize() {
    use prx_sd_sdk::{Refusal, SdkError};

    let (_tmp, sdk) = common::sdk();
    let pid_file = sdk.data_paths().pid_file.as_path().to_path_buf();
    let deadline = std::time::Duration::from_secs(5);

    // FIFO with no writer: returns at once, refused. Asked on a runtime of
    // its own on another thread, so that a blocked read fails this test at
    // the deadline instead of hanging it in the runtime shutdown.
    nix::unistd::mkfifo(&pid_file, nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let probe = sdk.clone();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _ = tx.send(runtime.block_on(probe.service_status()));
        // A blocked read would keep this thread (and only it) alive.
        std::mem::forget(runtime);
    });
    let err = rx
        .recv_timeout(deadline)
        .expect("service_status blocked on a FIFO")
        .unwrap_err();
    assert!(
        matches!(
            err,
            SdkError::Refused {
                reason: Refusal::NotARegularFile,
                ..
            }
        ),
        "{err:?}"
    );
    fs::remove_file(&pid_file).unwrap();

    // Symbolic link to a file holding a live PID: not followed.
    let elsewhere = tempfile::tempdir().unwrap();
    let target = elsewhere.path().join("other.pid");
    let pid = std::process::id().to_string();
    fs::write(&target, &pid).unwrap();
    std::os::unix::fs::symlink(&target, &pid_file).unwrap();
    let err = tokio::time::timeout(deadline, sdk.service_status())
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(
            err,
            SdkError::Refused {
                reason: Refusal::Symlink,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(!format!("{err:?} {err}").contains(&pid), "{err:?}");
    // Symbolic link to /dev/zero: refused without reading.
    fs::remove_file(&pid_file).unwrap();
    std::os::unix::fs::symlink("/dev/zero", &pid_file).unwrap();
    let err = tokio::time::timeout(deadline, sdk.service_status())
        .await
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(
            err,
            SdkError::Refused {
                reason: Refusal::Symlink,
                ..
            }
        ),
        "{err:?}"
    );
    fs::remove_file(&pid_file).unwrap();

    // Oversize (sparse, 1 GiB): rejected from the metadata, at once.
    let file = fs::File::create(&pid_file).unwrap();
    file.set_len(1 << 30).unwrap();
    drop(file);
    let err = tokio::time::timeout(deadline, sdk.service_status())
        .await
        .unwrap()
        .unwrap_err();
    assert!(matches!(err, SdkError::Corrupt { .. }), "{err:?}");
    // 65 bytes is already too large; the dashboard degrades to NotDetected.
    fs::write(&pid_file, format!("{pid:>65}")).unwrap();
    assert!(matches!(
        sdk.service_status().await.unwrap_err(),
        SdkError::Corrupt { .. }
    ));
    assert_eq!(sdk.dashboard().await.unwrap().service.state, ServiceState::NotDetected);

    // A regular PID file still works.
    fs::write(&pid_file, format!("{pid}\n")).unwrap();
    assert!(matches!(
        sdk.service_status().await.unwrap().state,
        ServiceState::Running { .. }
    ));
}

#[tokio::test]
async fn engine_info_reports_rules_commit_and_database() {
    let (_tmp, sdk) = common::sdk();
    let info = sdk.engine_info().await.unwrap();
    assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
    assert!(info.signature_db.is_none());
    assert!(info.signatures_commit.is_none());
    assert_eq!(info.yara_rule_files, 0);
    assert!(
        !sdk.data_paths().signatures.as_path().exists(),
        "engine_info created signatures/"
    );

    let yara = sdk.data_paths().yara.as_path().to_path_buf();
    fs::create_dir_all(yara.join("sub")).unwrap();
    fs::write(yara.join("a.yar"), "").unwrap();
    fs::write(yara.join("sub").join("b.YARA"), "").unwrap();
    fs::write(yara.join("c.txt"), "").unwrap();
    let sig = sdk.data_paths().signatures.as_path().to_path_buf();
    fs::create_dir_all(&sig).unwrap();
    fs::write(sig.join("commit_sha"), "abc123\n").unwrap();

    let info = sdk.engine_info().await.unwrap();
    assert_eq!(info.yara_rule_files, 2);
    assert_eq!(info.signatures_commit.as_deref(), Some("abc123"));
    // An empty `signatures/` has no database, and the read-only status
    // read does not create one (contract A6).
    assert!(info.signature_db.is_none());
    assert!(!sig.join("data.mdb").exists(), "engine_info created data.mdb");
    // The engine build opens (and creates) it; the status read then uses
    // the engine's handle.
    sdk.warm_up().await.unwrap();
    let db = sdk.engine_info().await.unwrap().signature_db.unwrap();
    assert_eq!((db.sha256_count, db.md5_count), (0, 0));

    let dash = sdk.dashboard().await.unwrap();
    assert!(!dash.health.contains(&HealthWarning::SignaturesNeverUpdated));
    assert!(!dash.health.contains(&HealthWarning::NoYaraRules));
}

// ── YARA counts (P008 batch 2b) ─────────────────────────────────────────────

const SUMMARY_FILE: &str = "yara-summary.json";

#[tokio::test]
async fn engine_info_reports_rule_summary() {
    let (_tmp, sdk) = common::sdk();
    assert_eq!(sdk.engine_info().await.unwrap().yara, None);
    // The cached engine build writes the counts.
    sdk.warm_up().await.unwrap();
    let yara = sdk.engine_info().await.unwrap().yara.unwrap();
    assert_eq!((yara.compiled_files, yara.embedded_files, yara.failed_count), (5, 5, 0));
    assert!(yara.compiled_rules >= 5);
    assert!(!yara.stale && !yara.untrusted_data_dir);
    assert!((Utc::now() - yara.counted_at).num_minutes() < 5);
}

#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn engine_info_carries_every_skip_counter() {
    use prx_sd_signatures::summary::{self, PRODUCT_VERSION, YaraSummary};
    let (_tmp, sdk) = common::sdk();
    let dd = common::data_dir(&sdk);
    let fingerprint = summary::fingerprint(
        PRODUCT_VERSION,
        prx_sd_signatures::EMBEDDED_RULE_FILES,
        Some(&dd.join("yara")),
        Some(&dd.join("yara-local")),
    );
    let mut report = prx_sd_signatures::YaraLoadReport::default();
    report.compiled_rules = 11;
    report.compiled_files = 9;
    report.embedded_files = 5;
    report.superseded_files = vec!["builtin/eicar.yar".to_string()];
    report.legacy_files_ignored = vec!["test/eicar.yar".to_string()];
    report.legacy_files_modified = 1;
    report.index_files_skipped = 2;
    report.symlinks_skipped = 3;
    report.untrusted_dirs_skipped = 4;
    assert!(summary::write_summary(&dd, true, &YaraSummary::new(report, fingerprint)).unwrap());
    let yara = sdk.engine_info().await.unwrap().yara.unwrap();
    assert_eq!(
        (yara.compiled_rules, yara.compiled_files, yara.embedded_files),
        (11, 9, 5)
    );
    assert_eq!(yara.superseded_files, ["builtin/eicar.yar"]);
    assert_eq!(yara.legacy_files_ignored, ["test/eicar.yar"]);
    assert_eq!(
        (
            yara.legacy_files_modified,
            yara.index_files_skipped,
            yara.symlinks_skipped,
            yara.untrusted_dirs_skipped
        ),
        (1, 2, 3, 4)
    );
    assert!(!yara.stale);
}

#[tokio::test]
async fn fresh_data_dir_with_builtin_rules_has_no_no_yara_rules_warning() {
    let (_tmp, sdk) = common::sdk();
    // Nothing on disk, no summary yet: the built-in set is counted.
    assert_eq!(sdk.engine_info().await.unwrap().yara_rule_files, 0);
    let health = sdk.dashboard().await.unwrap().health;
    assert!(!health.contains(&HealthWarning::NoYaraRules), "{health:?}");
    // After an engine build: the compiled counts of both sets.
    sdk.warm_up().await.unwrap();
    assert!(sdk.engine_info().await.unwrap().yara.unwrap().compiled_rules > 0);
    let health = sdk.dashboard().await.unwrap().health;
    assert!(!health.contains(&HealthWarning::NoYaraRules), "{health:?}");
}

#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn health_warns_when_no_rule_compiled() {
    use prx_sd_signatures::summary::{self, PRODUCT_VERSION, YaraSummary};
    let (_tmp, sdk) = common::sdk();
    let dd = common::data_dir(&sdk);
    // Rule files on disk do not count; the loader's compiled count does.
    let yara = sdk.data_paths().yara.as_path().to_path_buf();
    fs::create_dir_all(&yara).unwrap();
    fs::write(yara.join("broken.yar"), "rule {").unwrap();
    let fingerprint = summary::fingerprint(
        PRODUCT_VERSION,
        prx_sd_signatures::EMBEDDED_RULE_FILES,
        Some(&dd.join("yara")),
        Some(&dd.join("yara-local")),
    );
    let mut report = prx_sd_signatures::YaraLoadReport::default();
    report.failed_count = 1;
    assert!(summary::write_summary(&dd, true, &YaraSummary::new(report, fingerprint)).unwrap());
    assert_eq!(sdk.engine_info().await.unwrap().yara_rule_files, 1);
    let health = sdk.dashboard().await.unwrap().health;
    assert!(health.contains(&HealthWarning::NoYaraRules), "{health:?}");
}

#[tokio::test]
async fn health_warns_on_failed_rule_files() {
    let (_tmp, sdk) = common::sdk();
    let yara = sdk.data_paths().yara.as_path().to_path_buf();
    fs::create_dir_all(yara.join("elastic")).unwrap();
    fs::write(
        yara.join("elastic").join("bad.yar"),
        "rule Bad { strings: $a = \"x\" $b = \"y\" condition: $a }",
    )
    .unwrap();
    sdk.warm_up().await.unwrap();
    let info = sdk.engine_info().await.unwrap().yara.unwrap();
    assert_eq!(info.failed_count, 1);
    assert_eq!(
        info.failed_files.first().map(|f| f.path.as_str()),
        Some("yara/elastic/bad.yar")
    );
    let dash = sdk.dashboard().await.unwrap();
    assert!(
        dash.health.contains(&HealthWarning::YaraRuleFilesFailed { count: 1 }),
        "{:?}",
        dash.health
    );
}

#[tokio::test]
async fn health_warns_on_stale_or_missing_counts() {
    let (_tmp, sdk) = common::sdk();
    let health = sdk.dashboard().await.unwrap().health;
    assert!(health.contains(&HealthWarning::YaraCountsMissing), "{health:?}");
    sdk.warm_up().await.unwrap();
    let health = sdk.dashboard().await.unwrap().health;
    assert!(!health.contains(&HealthWarning::YaraCountsMissing), "{health:?}");
    assert!(!health.contains(&HealthWarning::YaraCountsStale), "{health:?}");
    let local = common::data_dir(&sdk).join("yara-local");
    fs::create_dir_all(&local).unwrap();
    fs::write(local.join("mine.yar"), "rule Mine { condition: false }").unwrap();
    let health = sdk.dashboard().await.unwrap().health;
    assert!(health.contains(&HealthWarning::YaraCountsStale), "{health:?}");
    assert!(sdk.engine_info().await.unwrap().yara.unwrap().stale);
}

#[cfg(unix)]
#[tokio::test]
async fn health_warns_on_untrusted_data_dir() {
    use std::os::unix::fs::PermissionsExt as _;
    let (_tmp, sdk) = common::sdk();
    let dd = common::data_dir(&sdk);
    fs::write(
        dd.join("config.json"),
        r#"{"exclude_paths": ["/"], "yara_levels": {"rules": {"R": "info"}}}"#,
    )
    .unwrap();
    fs::set_permissions(&dd, fs::Permissions::from_mode(0o777)).unwrap();
    let dash = sdk.dashboard().await.unwrap();
    assert!(
        dash.health.contains(&HealthWarning::DataDirUntrusted),
        "{:?}",
        dash.health
    );
    let yara = sdk.engine_info().await.unwrap().yara.unwrap();
    assert!(yara.untrusted_data_dir);
    assert_eq!((yara.compiled_files, yara.embedded_files), (5, 5));
    // The engine built for it writes no counts.
    sdk.warm_up().await.unwrap();
    assert!(!dd.join(SUMMARY_FILE).exists());
}

/// f3-10 (P008 design 16.8, contract A33): `engine_info` and `dashboard` on
/// an untrusted data directory open no LMDB file (a `lock.mdb` hard-linked
/// to a canary keeps the canary unchanged and no `data.mdb` appears),
/// count no rule file, read the commit through the guarded read, and
/// report `hash_db` as not used without an error.
#[cfg(unix)]
#[tokio::test]
async fn probe_untrusted_data_dir_opens_no_lmdb() {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let (tmp, sdk) = common::sdk();
    let dd = common::data_dir(&sdk);
    let sig = dd.join("signatures");
    fs::create_dir_all(&sig).unwrap();
    fs::create_dir_all(dd.join("yara")).unwrap();
    fs::write(dd.join("yara").join("planted.yar"), "rule P { condition: false }").unwrap();
    fs::write(sig.join("commit_sha"), "abc123\n").unwrap();
    let canary = tmp.path().join("canary");
    fs::write(&canary, b"CANARY-PRXSD-F3\n").unwrap();
    fs::hard_link(&canary, sig.join("lock.mdb")).unwrap();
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
    fs::set_permissions(&dd, fs::Permissions::from_mode(0o777)).unwrap();

    let info = sdk.engine_info().await.unwrap();
    assert!(info.signature_db.is_none());
    assert_eq!(info.yara_rule_files, 0, "rule files of an untrusted directory counted");
    assert_eq!(info.signatures_commit.as_deref(), Some("abc123"));
    assert_eq!(
        info.hash_db,
        HashDbState::NotUsed {
            reason: HashDbOffReason::DataDirUntrusted
        }
    );
    let dash = sdk.dashboard().await.unwrap();
    assert!(
        dash.health.contains(&HealthWarning::DataDirUntrusted),
        "{:?}",
        dash.health
    );
    assert!(
        !dash.health.contains(&HealthWarning::SignatureDbUnreadable),
        "{:?}",
        dash.health
    );
    assert!(
        !dash.health.contains(&HealthWarning::SignatureDbUntrusted),
        "{:?}",
        dash.health
    );
    assert_eq!(facts(), before, "the canary changed");
    assert!(!sig.join("data.mdb").exists(), "data.mdb created");

    // The commit is read without following a link, and only up to 256 bytes.
    fs::remove_file(sig.join("commit_sha")).unwrap();
    std::os::unix::fs::symlink(&canary, sig.join("commit_sha")).unwrap();
    assert!(sdk.engine_info().await.unwrap().signatures_commit.is_none());
    fs::remove_file(sig.join("commit_sha")).unwrap();
    fs::write(sig.join("commit_sha"), "a".repeat(257)).unwrap();
    assert!(sdk.engine_info().await.unwrap().signatures_commit.is_none());
}

/// Contract A33: a trusted data directory whose `signatures/` is writable by
/// others is not opened; `engine_info` does not fail, and the dashboard
/// raises `SignatureDbUntrusted` instead of `SignatureDbUnreadable`.
#[cfg(unix)]
#[tokio::test]
async fn probe_refuses_a_database_that_fails_the_entry_check() {
    use std::os::unix::fs::PermissionsExt as _;
    let (_tmp, sdk) = common::sdk();
    let sig = sdk.data_paths().signatures.as_path().to_path_buf();
    fs::create_dir_all(&sig).unwrap();
    assert_eq!(sdk.engine_info().await.unwrap().hash_db, HashDbState::Used);
    fs::set_permissions(&sig, fs::Permissions::from_mode(0o777)).unwrap();
    let info = sdk.engine_info().await.unwrap();
    assert!(info.signature_db.is_none());
    assert_eq!(
        info.hash_db,
        HashDbState::NotUsed {
            reason: HashDbOffReason::DatabaseUntrusted
        }
    );
    let health = sdk.dashboard().await.unwrap().health;
    assert!(health.contains(&HealthWarning::SignatureDbUntrusted), "{health:?}");
    assert!(!health.contains(&HealthWarning::SignatureDbUnreadable), "{health:?}");
}

#[tokio::test]
async fn engine_info_never_writes_summary() {
    let (_tmp, sdk) = common::sdk();
    let dd = common::data_dir(&sdk);
    sdk.engine_info().await.unwrap();
    sdk.dashboard().await.unwrap();
    assert!(!dd.join(SUMMARY_FILE).exists());
    // A stale summary is reported, not rewritten.
    sdk.warm_up().await.unwrap();
    let before = fs::read(dd.join(SUMMARY_FILE)).unwrap();
    fs::create_dir_all(dd.join("yara-local")).unwrap();
    fs::write(dd.join("yara-local").join("x.yar"), "rule X { condition: false }").unwrap();
    sdk.engine_info().await.unwrap();
    sdk.dashboard().await.unwrap();
    assert_eq!(fs::read(dd.join(SUMMARY_FILE)).unwrap(), before);
}

// ── Read-only status paths (P002 batch 1e-4) ────────────────────────────────

/// Every entry below `root` with its size, modification time and mode
/// (links not followed), sorted.
#[cfg(unix)]
#[allow(clippy::unwrap_used)]
fn tree(root: &std::path::Path) -> Vec<String> {
    use std::os::unix::fs::MetadataExt as _;
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let meta = fs::symlink_metadata(&path).unwrap();
            out.push(format!(
                "{} {} {} {} {:o}",
                path.strip_prefix(root).unwrap().display(),
                meta.len(),
                meta.mtime(),
                meta.mtime_nsec(),
                meta.mode()
            ));
            if meta.is_dir() {
                stack.push(path);
            }
        }
    }
    out.sort();
    out
}

/// Contract A6: with an empty `signatures/` (and without one), neither
/// `engine_info` nor the dashboard creates anything in the data directory:
/// no `data.mdb`, no `lock.mdb`.
#[cfg(unix)]
#[tokio::test]
async fn engine_info_creates_nothing_in_empty_signatures_dir() {
    let (_tmp, sdk) = common::sdk();
    let dd = common::data_dir(&sdk);
    let before = tree(&dd);
    sdk.engine_info().await.unwrap();
    sdk.dashboard().await.unwrap();
    assert_eq!(tree(&dd), before, "created something without signatures/");
    let sig = sdk.data_paths().signatures.as_path().to_path_buf();
    fs::create_dir(&sig).unwrap();
    let before = tree(&dd);
    let info = sdk.engine_info().await.unwrap();
    assert!(info.signature_db.is_none());
    assert_eq!(info.hash_db, HashDbState::Used);
    sdk.dashboard().await.unwrap();
    assert_eq!(tree(&dd), before, "created something in an empty signatures/");
    // `data.mdb` without `lock.mdb`: LMDB is not reached (it would create
    // the lock file).
    fs::write(sig.join("data.mdb"), b"").unwrap();
    let before = tree(&dd);
    assert!(sdk.engine_info().await.unwrap().signature_db.is_none());
    assert_eq!(tree(&dd), before, "lock.mdb created");
}

/// Contract A6: an existing database is read without writing it: the bytes
/// and modification time of `data.mdb` stay, and no file appears.
#[cfg(unix)]
#[tokio::test]
#[allow(clippy::disallowed_methods)] // test fixture: builds the database directly
async fn engine_info_leaves_database_files_unchanged() {
    use prx_sd_signatures::SignatureDatabase;
    let (_tmp, sdk) = common::sdk();
    let sig = sdk.data_paths().signatures.as_path().to_path_buf();
    {
        let db = SignatureDatabase::open(&sig).unwrap();
        db.import_hashes(&[(prx_sd_signatures::hash::sha256_hash(b"inert"), "Test.Inert".into())])
            .unwrap();
    }
    let dd = common::data_dir(&sdk);
    let data = fs::read(sig.join("data.mdb")).unwrap();
    let before = tree(&dd);
    let info = sdk.engine_info().await.unwrap();
    let db = info.signature_db.unwrap();
    assert_eq!(db.sha256_count, 1);
    assert!(db.last_update.is_some());
    let dash = sdk.dashboard().await.unwrap();
    assert_eq!(dash.engine.signature_db.map(|d| d.sha256_count), Some(1));
    assert_eq!(fs::read(sig.join("data.mdb")).unwrap(), data, "data.mdb rewritten");
    // `lock.mdb` may have its reader table touched by LMDB; its size and
    // every other entry stay.
    let strip_lock_times = |t: Vec<String>| -> Vec<String> {
        t.into_iter()
            .map(|line| {
                if line.starts_with("signatures/lock.mdb ") {
                    line.split(' ').take(2).collect::<Vec<_>>().join(" ")
                } else {
                    line
                }
            })
            .collect()
    };
    assert_eq!(strip_lock_times(tree(&dd)), strip_lock_times(before));
}

/// Contract A6: without `commit_sha`, a database that records an update
/// time does not raise `SignaturesNeverUpdated`.
#[tokio::test]
#[allow(clippy::disallowed_methods)] // test fixture: builds the database directly
async fn health_no_never_updated_warning_with_db_last_update() {
    let (_tmp, sdk) = common::sdk();
    let health = sdk.dashboard().await.unwrap().health;
    assert!(health.contains(&HealthWarning::SignaturesNeverUpdated), "{health:?}");
    let sig = sdk.data_paths().signatures.as_path().to_path_buf();
    {
        // An import records the update time (no `commit_sha` written).
        let db = prx_sd_signatures::SignatureDatabase::open(&sig).unwrap();
        db.import_hashes(&[(prx_sd_signatures::hash::sha256_hash(b"inert"), "Test.Inert".into())])
            .unwrap();
    }
    let dash = sdk.dashboard().await.unwrap();
    assert!(dash.engine.signatures_commit.is_none());
    assert!(dash.engine.signature_db.unwrap().last_update.is_some());
    assert!(
        !dash.health.contains(&HealthWarning::SignaturesNeverUpdated),
        "{:?}",
        dash.health
    );
}

/// Contract A10: a vault directory with its key and `meta/` that cannot be
/// opened (a key of the wrong size) raises `QuarantineUnavailable`, not
/// `QuarantineUnreadable`, and nothing in the vault changes.
#[cfg(unix)]
#[tokio::test]
async fn health_warns_quarantine_unavailable() {
    let (_tmp, sdk) = common::sdk();
    let vault = sdk.data_paths().quarantine.as_path().to_path_buf();
    fs::create_dir_all(vault.join("meta")).unwrap();
    fs::write(vault.join(".key"), b"short").unwrap();
    let before = tree(&vault);
    let health = sdk.dashboard().await.unwrap().health;
    assert!(health.contains(&HealthWarning::QuarantineUnavailable), "{health:?}");
    assert!(!health.contains(&HealthWarning::QuarantineUnreadable), "{health:?}");
    assert!(sdk.engine_info().await.is_err());
    assert_eq!(tree(&vault), before);
}

/// Contract A7: the newest records first, at most `limit`, across days.
#[tokio::test]
async fn alert_history_returns_newest_up_to_limit() {
    let (_tmp, sdk) = common::sdk();
    let mut records = Vec::new();
    for days_ago in 0..4 {
        for hour in [3, 9, 1, 20] {
            records.push(record(days_ago, hour, "malicious", &format!("D{days_ago}H{hour}")));
        }
    }
    log(&sdk, &records);
    let q = |limit| AlertQuery {
        limit,
        ..AlertQuery::default()
    };
    let names =
        |alerts: Vec<prx_sd_sdk::AlertRecord>| -> Vec<String> { alerts.into_iter().map(|a| a.threat_name).collect() };
    assert_eq!(names(sdk.alert_history(q(1)).await.unwrap()), ["D0H20"]);
    assert_eq!(
        names(sdk.alert_history(q(6)).await.unwrap()),
        ["D0H20", "D0H9", "D0H3", "D0H1", "D1H20", "D1H9"]
    );
    let all = sdk.alert_history(q(100)).await.unwrap();
    assert_eq!(all.len(), 16);
    assert!(
        all.iter()
            .zip(all.iter().skip(1))
            .all(|(newer, older)| newer.timestamp >= older.timestamp),
        "alert history is not ordered newest first"
    );
}

/// Contract A7: a line over 64 KiB is skipped and the records around it
/// are read.
#[tokio::test]
async fn alert_history_skips_overlong_lines() {
    let (_tmp, sdk) = common::sdk();
    log(&sdk, &[record(0, 1, "malicious", "Before")]);
    let today_file = sdk
        .data_paths()
        .audit
        .as_path()
        .join(format!("audit-{}.jsonl", Utc::now().date_naive()));
    let mut f = fs::OpenOptions::new().append(true).open(&today_file).unwrap();
    writeln!(f, "{}", "x".repeat(64 * 1024 + 1)).unwrap();
    drop(f);
    log(&sdk, &[record(0, 2, "malicious", "After")]);
    let names: Vec<String> = sdk
        .alert_history(AlertQuery::default())
        .await
        .unwrap()
        .into_iter()
        .map(|a| a.threat_name)
        .collect();
    assert_eq!(names, ["After", "Before"]);
}

/// Design 15.6: an `audit/` this user cannot read (as a root service leaves
/// it, root-owned `0700`; here mode `0000`) is `PermissionDenied` with the
/// hint naming the root service. Not as root, who reads it anyway.
#[cfg(unix)]
#[tokio::test]
async fn alert_history_root_owned_audit_dir_maps_to_permission_denied() {
    use std::os::unix::fs::PermissionsExt as _;
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let (_tmp, sdk) = common::sdk();
    log(&sdk, &[record(0, 1, "malicious", "Hidden")]);
    let audit = sdk.data_paths().audit.as_path().to_path_buf();
    fs::set_permissions(&audit, fs::Permissions::from_mode(0o000)).unwrap();
    let result = sdk.alert_history(AlertQuery::default()).await;
    fs::set_permissions(&audit, fs::Permissions::from_mode(0o700)).unwrap();
    match result {
        Err(prx_sd_sdk::SdkError::PermissionDenied { operation, hint, .. }) => {
            assert_eq!(operation, prx_sd_sdk::Operation::ReadDataDir);
            assert_eq!(
                hint,
                "the audit log was written by a root service; run with sudo to read it"
            );
        }
        other => panic!("expected PermissionDenied, got {other:?}"),
    }
}
