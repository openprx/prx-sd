//! Engine info, service status, alert history and dashboard.

use std::fs;
use std::io::Write;

use chrono::{Duration, NaiveTime, Utc};
use prx_sd_remediation::audit::AuditLogger;
use prx_sd_remediation::{RemediationAction, RemediationResult, ThreatAuditRecord};
use prx_sd_sdk::{ActionTaken, AlertQuery, HealthWarning, ServiceState, Verdict};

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
    assert!(dash.health.contains(&HealthWarning::NoYaraRules));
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
    let db = info.signature_db.unwrap();
    assert_eq!((db.sha256_count, db.md5_count), (0, 0));

    let dash = sdk.dashboard().await.unwrap();
    assert!(!dash.health.contains(&HealthWarning::SignaturesNeverUpdated));
    assert!(!dash.health.contains(&HealthWarning::NoYaraRules));
}
