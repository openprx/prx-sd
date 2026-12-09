//! The session monitor through the SDK: `start_session_monitor` and its job.
//!
//! Inert data only: the EICAR test string and plain text files.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use prx_sd_sdk::{
    JobKind, MonitorEvent, MonitorJob, MonitorRequest, MonitorSummary, Sdk, SdkError, SdkOptions, Verdict,
};
use prx_sd_signatures::SignatureDatabase;

/// The EICAR test string, assembled at run time so the repository holds no
/// file that other scanners flag.
fn eicar() -> Vec<u8> {
    let head = ["X5O!P%@AP[4", "\\PZX54(P^)7CC)7}$"].concat();
    let tail = ["EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!$H+H*"].concat();
    [head, tail].concat().into_bytes()
}

/// Generous bound for anything that must finish; CI runners are slow.
const LIMIT: Duration = Duration::from_secs(120);

/// The acceptance bound from a write to its `Threat`.
const THREAT_DEADLINE: Duration = Duration::from_secs(5);

/// A data directory with an empty YARA directory and a signature database
/// listing the EICAR string. Returns the temporary root, the SDK and an
/// empty directory to watch (canonical, as the watcher reports paths).
#[allow(clippy::unwrap_used)]
fn fixture() -> (tempfile::TempDir, Sdk, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let data_dir = root.join("data");
    fs::create_dir_all(data_dir.join("yara")).unwrap();
    fs::create_dir_all(data_dir.join("signatures")).unwrap();
    {
        #[expect(
            clippy::disallowed_methods,
            reason = "test fixture: seeds the database of a private temporary data directory"
        )]
        let db = SignatureDatabase::open(&data_dir.join("signatures")).unwrap();
        db.import_hashes(&[(
            prx_sd_signatures::hash::sha256_hash(&eicar()),
            "EICAR-Test-File".to_string(),
        )])
        .unwrap();
    }
    let watched = root.join("watched");
    fs::create_dir(&watched).unwrap();
    let sdk = Sdk::open(SdkOptions::new(data_dir)).unwrap();
    (tmp, sdk, watched)
}

#[allow(clippy::unwrap_used)]
fn write(path: &Path, contents: &[u8]) {
    fs::write(path, contents).unwrap();
}

fn request(path: &Path, auto_quarantine: bool) -> MonitorRequest {
    MonitorRequest {
        paths: vec![path.to_path_buf()],
        auto_quarantine,
    }
}

/// Build the engine, start a monitor and read its `Watching` event.
#[allow(clippy::unwrap_used, clippy::panic)] // Test helper.
async fn start(sdk: &Sdk, req: MonitorRequest) -> MonitorJob {
    sdk.warm_up().await.unwrap();
    let expected = req.paths.clone();
    let mut job = sdk.start_session_monitor(req).unwrap();
    match tokio::time::timeout(LIMIT, job.next_event()).await.unwrap() {
        Some(MonitorEvent::Watching { paths, backend }) => {
            let paths: Vec<PathBuf> = paths.into_iter().map(prx_sd_sdk::SdkPath::into_path_buf).collect();
            assert_eq!(paths, expected);
            assert_eq!(backend, "notify");
        }
        other => panic!("expected Watching first, got {other:?}"),
    }
    job
}

/// Read events, with their arrival times, until one matches `pred` or
/// `deadline` passes; returns everything read and whether one matched.
async fn read_until(
    job: &mut MonitorJob,
    deadline: Duration,
    pred: impl Fn(&MonitorEvent) -> bool + Send,
) -> (Vec<(Instant, MonitorEvent)>, bool) {
    let end = Instant::now() + deadline;
    let mut events = Vec::new();
    loop {
        let left = end.saturating_duration_since(Instant::now());
        match tokio::time::timeout(left, job.next_event()).await {
            Ok(Some(ev)) => {
                let hit = pred(&ev);
                events.push((Instant::now(), ev));
                if hit {
                    return (events, true);
                }
            }
            Ok(None) | Err(_) => return (events, false),
        }
    }
}

/// Cancel the job and read its remaining events; `Stopped` must come last
/// and carry the value `wait` returns. Returns the events before `Stopped`
/// and the summary.
#[allow(clippy::unwrap_used, clippy::panic)] // Test helper.
async fn stop(mut job: MonitorJob) -> (Vec<MonitorEvent>, MonitorSummary) {
    job.cancel();
    let mut events = Vec::new();
    while let Some(ev) = tokio::time::timeout(LIMIT, job.next_event()).await.unwrap() {
        events.push(ev);
    }
    let Some(MonitorEvent::Stopped(summary)) = events.pop() else {
        panic!("the last event is not Stopped: {events:?}");
    };
    let waited = tokio::time::timeout(LIMIT, job.wait()).await.unwrap().unwrap();
    assert_eq!(waited, summary);
    assert_eq!(
        summary.scanned,
        summary.clean + summary.suspicious + summary.malicious + summary.errors
    );
    assert_eq!(summary.clean, summary.clean_reported + summary.clean_unreported);
    (events, summary)
}

/// Every audit record in the SDK's audit log (UTC yesterday to tomorrow, so a
/// run across midnight still finds its record).
#[allow(clippy::unwrap_used)] // Test helper.
fn audit_records(sdk: &Sdk) -> Vec<prx_sd_remediation::ThreatAuditRecord> {
    let today = chrono::Utc::now().date_naive();
    prx_sd_remediation::audit::AuditLogger::new(sdk.data_paths().audit.as_path().to_path_buf())
        .unwrap()
        .query(today.pred_opt().unwrap(), today.succ_opt().unwrap())
        .unwrap()
}

/// The one audit record of `file`, with its one action: a successful
/// quarantine into entry `id`, with the fields `sd daemon` writes.
#[allow(clippy::panic)] // Test helper.
fn assert_quarantine_audited(sdk: &Sdk, file: &Path, id: &str) {
    let records = audit_records(sdk);
    let matching: Vec<_> = records
        .iter()
        .filter(|r| r.file_path == file.to_string_lossy())
        .collect();
    let [record] = matching.as_slice() else {
        panic!("expected one audit record for {}, got {records:?}", file.display());
    };
    assert_eq!(record.threat_name, "EICAR-Test-File");
    assert_eq!(record.threat_level, "malicious");
    assert_eq!(record.detection_type, "Hash");
    let [action] = record.actions_taken.as_slice() else {
        panic!("expected one action: {record:?}");
    };
    assert!(action.success, "{action:?}");
    assert!(
        matches!(
            &action.action,
            prx_sd_remediation::RemediationAction::Quarantined { quarantine_id } if quarantine_id == id
        ),
        "{action:?}"
    );
}

fn is_threat_for(ev: &MonitorEvent, path: &Path) -> bool {
    matches!(ev, MonitorEvent::Threat(f) if f.path.as_path() == path)
}

#[tokio::test]
async fn eicar_written_into_a_watched_directory_is_a_threat_within_5_s() {
    let (_tmp, sdk, watched) = fixture();
    let mut job = start(&sdk, request(&watched, false)).await;

    let file = watched.join("eicar.com");
    let written = Instant::now();
    write(&file, &eicar());
    let (events, found) = read_until(&mut job, THREAT_DEADLINE, |ev| is_threat_for(ev, &file)).await;
    assert!(found, "no Threat within {THREAT_DEADLINE:?}: {events:?}");
    let Some((at, MonitorEvent::Threat(finding))) = events.last() else {
        panic!("read_until ends on the match");
    };
    assert!(at.duration_since(written) <= THREAT_DEADLINE);
    assert_eq!(finding.verdict, Verdict::Malicious);
    // The scan result that preceded it is never dropped either.
    assert!(
        events.iter().any(|(_, ev)| matches!(
            ev,
            MonitorEvent::FileScanned { path, verdict: Verdict::Malicious } if path.as_path() == file
        )),
        "{events:?}"
    );
    // Without auto-quarantine the file stays.
    assert!(file.exists());

    let (_, summary) = stop(job).await;
    assert!(summary.malicious >= 1, "{summary:?}");
    assert_eq!(summary.quarantined, 0);
}

#[tokio::test]
async fn auto_quarantine_quarantines_the_threat_and_the_file_is_gone() {
    let (_tmp, sdk, watched) = fixture();
    let mut job = start(&sdk, request(&watched, true)).await;

    let file = watched.join("eicar.com");
    write(&file, &eicar());
    let (events, found) = read_until(
        &mut job,
        LIMIT,
        |ev| matches!(ev, MonitorEvent::Quarantined { path, .. } if path.as_path() == file),
    )
    .await;
    assert!(found, "no Quarantined: {events:?}");
    let threat_at = events.iter().position(|(_, ev)| is_threat_for(ev, &file));
    assert!(
        threat_at.is_some_and(|i| i + 1 < events.len()),
        "Threat must come first: {events:?}"
    );
    let Some((_, MonitorEvent::Quarantined { id, .. })) = events.last() else {
        panic!("read_until ends on the match");
    };
    let id = *id;
    assert_eq!(
        fs::symlink_metadata(&file).map_err(|e| e.kind()).err(),
        Some(std::io::ErrorKind::NotFound),
        "the file is still there"
    );
    let vault = sdk.quarantine_list().await.unwrap();
    assert!(vault.iter().any(|entry| entry.id == id), "{vault:?}");

    let (rest, summary) = stop(job).await;
    assert_eq!(summary.quarantined, 1, "{summary:?}");
    assert_eq!(summary.quarantine_failed, 0);
    assert!(
        rest.iter().all(|ev| !matches!(ev, MonitorEvent::Warning { .. })),
        "{rest:?}"
    );
}

/// 5 000 clean writes: at most 20 clean `FileScanned` per second, and the
/// `Stopped` counts match the events. An EICAR file written last shows that
/// a threat is never dropped while clean events are throttled, and, because
/// paths are scanned in arrival order, that every clean file was scanned by
/// the time its threat arrives. A burst like this can make the watcher drop
/// events (`FSEvents` on macOS); the monitor then rescans, queues the files
/// it missed in the order they changed before any later change, and counts
/// the notice in `rescans`, so the same holds and nothing is lost.
#[tokio::test]
async fn clean_writes_are_throttled_and_the_summary_counts_match() {
    const FILES: u64 = 5_000;
    let (_tmp, sdk, watched) = fixture();
    let mut job = start(&sdk, request(&watched, false)).await;

    let started = Instant::now();
    let last = watched.join("zz-last.com");
    let writer = {
        let watched = watched.clone();
        let last = last.clone();
        tokio::task::spawn_blocking(move || {
            for i in 0..FILES {
                write(
                    &watched.join(format!("clean-{i}.txt")),
                    format!("clean file {i}\n").as_bytes(),
                );
            }
            write(&last, &eicar());
        })
    };
    let (events, found) = read_until(&mut job, LIMIT * 3, |ev| is_threat_for(ev, &last)).await;
    assert!(found, "no Threat for the last file");
    writer.await.unwrap();
    let (rest, summary) = stop(job).await;
    let elapsed = started.elapsed();

    let clean_times: Vec<Instant> = events
        .iter()
        .filter(|(_, ev)| {
            matches!(
                ev,
                MonitorEvent::FileScanned {
                    verdict: Verdict::Clean,
                    ..
                }
            )
        })
        .map(|(at, _)| *at)
        .collect();
    let clean_after = rest
        .iter()
        .filter(|ev| {
            matches!(
                ev,
                MonitorEvent::FileScanned {
                    verdict: Verdict::Clean,
                    ..
                }
            )
        })
        .count();

    // At most 20 per second: over the whole run, and between any event and
    // the 20th after it (with slack for the consumer's scheduling).
    let received = u64::try_from(clean_times.len() + clean_after).unwrap();
    assert!(
        received <= 20 * (elapsed.as_secs() + 2),
        "{received} clean events in {elapsed:?}"
    );
    for (first, twenty_first) in clean_times.iter().zip(clean_times.iter().skip(20)) {
        assert!(
            twenty_first.duration_since(*first) >= Duration::from_millis(500),
            "21 clean events within {:?}",
            twenty_first.duration_since(*first)
        );
    }

    // The counts match the events.
    assert_eq!(summary.clean_reported, received);
    assert!(summary.clean_unreported > 0, "{summary:?}");
    assert!(summary.clean >= FILES, "not every clean file was scanned: {summary:?}");
    assert!(summary.malicious >= 1, "{summary:?}");
    assert_eq!(summary.errors, 0, "{summary:?}");
    // Every loss the watcher reported was recovered by its rescan.
    assert_eq!(summary.events_lost, 0, "{summary:?}");
}

/// Cancel stops the watcher: `Stopped` ends the job without a warning that
/// the watcher did not stop, nothing follows it, the slot is free again,
/// and a write into the old directory reaches no monitor.
#[tokio::test]
async fn cancel_stops_the_watcher() {
    let (tmp, sdk, watched) = fixture();
    let mut job = start(&sdk, request(&watched, false)).await;

    let before = watched.join("before.txt");
    write(&before, b"seen while watching\n");
    let (events, found) = read_until(
        &mut job,
        LIMIT,
        |ev| matches!(ev, MonitorEvent::FileScanned { path, .. } if path.as_path() == before),
    )
    .await;
    assert!(found, "{events:?}");

    let (rest, summary) = stop(job).await;
    assert!(
        rest.iter().all(|ev| !matches!(ev, MonitorEvent::Warning { .. })),
        "{rest:?}"
    );
    assert!(summary.clean >= 1, "{summary:?}");

    // A new monitor on another directory starts (the slot is free) and
    // sees its own directory but nothing written into the old one.
    let other = tmp.path().canonicalize().unwrap().join("other");
    fs::create_dir(&other).unwrap();
    let mut next = start(&sdk, request(&other, false)).await;
    let old = watched.join("after.com");
    write(&old, &eicar());
    let marker = other.join("marker.txt");
    write(&marker, b"marker\n");
    let (events, found) = read_until(
        &mut next,
        LIMIT,
        |ev| matches!(ev, MonitorEvent::FileScanned { path, .. } if path.as_path() == marker),
    )
    .await;
    assert!(found, "{events:?}");
    // Give a stray watcher time to report the old write.
    let (late, _) = read_until(&mut next, Duration::from_secs(2), |_| false).await;
    let all: Vec<&MonitorEvent> = events.iter().chain(late.iter()).map(|(_, ev)| ev).collect();
    assert!(
        all.iter().all(|ev| !matches!(ev, MonitorEvent::Threat(_))),
        "a write into the old directory was reported: {all:?}"
    );
    let (_, summary) = stop(next).await;
    assert_eq!(summary.malicious, 0, "{summary:?}");
}

#[tokio::test]
async fn second_start_returns_busy_until_the_first_ends() {
    let (tmp, sdk, watched) = fixture();
    let job = start(&sdk, request(&watched, false)).await;

    let busy = sdk.start_session_monitor(request(tmp.path(), false));
    assert!(
        matches!(
            busy,
            Err(SdkError::Busy {
                job: JobKind::SessionMonitor
            })
        ),
        "{busy:?}"
    );

    // Dropping the job stops it and frees the slot.
    drop(job);
    let again = tokio::time::timeout(LIMIT, async {
        loop {
            match sdk.start_session_monitor(request(&watched, false)) {
                Err(SdkError::Busy { .. }) => tokio::time::sleep(Duration::from_millis(20)).await,
                other => return other,
            }
        }
    })
    .await
    .unwrap();
    let (_, summary) = stop(again.unwrap()).await;
    assert_eq!(summary.scanned, 0, "{summary:?}");
}

/// 4e-F1: the monitor's automatic quarantine is recorded in the audit log
/// as `sd daemon` records it.
#[tokio::test]
async fn auto_quarantine_writes_an_audit_record() {
    let (_tmp, sdk, watched) = fixture();
    let mut job = start(&sdk, request(&watched, true)).await;

    let file = watched.join("eicar.com");
    write(&file, &eicar());
    let (events, found) = read_until(
        &mut job,
        LIMIT,
        |ev| matches!(ev, MonitorEvent::Quarantined { path, .. } if path.as_path() == file),
    )
    .await;
    assert!(found, "no Quarantined: {events:?}");
    let Some((_, MonitorEvent::Quarantined { id, .. })) = events.last() else {
        panic!("read_until ends on the match");
    };
    let id = id.to_string();
    let (_, summary) = stop(job).await;
    assert_eq!(summary.quarantined, 1, "{summary:?}");

    assert_quarantine_audited(&sdk, &file, &id);
}
