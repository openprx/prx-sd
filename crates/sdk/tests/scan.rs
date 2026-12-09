//! Scanning through the SDK: `warm_up`, `start_scan` and the scan job.
// Test fixtures build signature databases directly; shipped code goes through prx_sd_core::open_signature_db.
#![allow(clippy::disallowed_methods)]

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use prx_sd_sdk::{
    DetectionKind, EVENT_CAPACITY, JobKind, ScanEvent, ScanJob, ScanRequest, ScanSummary, Sdk, SdkError, SdkOptions,
    SettingsPatch, Verdict,
};
use prx_sd_signatures::SignatureDatabase;

/// The EICAR test string, assembled at run time so the repository holds no
/// file that other scanners flag.
fn eicar() -> Vec<u8> {
    let head = ["X5O!P%@AP[4", "\\PZX54(P^)7CC)7}$"].concat();
    let tail = ["EICAR-STANDARD-", "ANTIVIRUS-TEST-FILE!$H+H*"].concat();
    [head, tail].concat().into_bytes()
}

/// A payload whose hash the fixture database lists.
const PAYLOAD: &[u8] = b"prx-sd sdk scan test payload, listed by hash";

/// A 2 KiB payload whose hash the fixture database lists.
fn big_payload() -> Vec<u8> {
    let mut data = b"prx-sd sdk oversized payload ".to_vec();
    data.resize(2048, b'z');
    data
}

/// Generous bound for anything that must finish; CI runners are slow.
const LIMIT: Duration = Duration::from_secs(120);

/// A data directory with an empty YARA directory and a signature database
/// listing the EICAR string, [`PAYLOAD`] and [`big_payload`]; `config` is
/// written as `config.json` when given. Returns the temporary root, the SDK
/// and an empty directory to scan.
#[allow(clippy::unwrap_used)]
fn fixture(config: Option<&str>) -> (tempfile::TempDir, Sdk, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let data_dir = root.join("data");
    fs::create_dir_all(data_dir.join("yara")).unwrap();
    fs::create_dir_all(data_dir.join("signatures")).unwrap();
    {
        let db = SignatureDatabase::open(&data_dir.join("signatures")).unwrap();
        let hash = prx_sd_signatures::hash::sha256_hash;
        db.import_hashes(&[
            (hash(&eicar()), "EICAR-Test-File".to_string()),
            (hash(PAYLOAD), "Test.Payload".to_string()),
            (hash(&big_payload()), "Test.Big".to_string()),
        ])
        .unwrap();
    }
    if let Some(json) = config {
        fs::write(data_dir.join("config.json"), json).unwrap();
    }
    let target = root.join("target");
    fs::create_dir(&target).unwrap();
    let sdk = Sdk::open(SdkOptions::new(data_dir)).unwrap();
    (tmp, sdk, target)
}

#[allow(clippy::unwrap_used)]
fn write(path: &Path, contents: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, contents).unwrap();
}

fn request(targets: &[&Path]) -> ScanRequest {
    ScanRequest {
        targets: targets.iter().map(|t| t.to_path_buf()).collect(),
        ..ScanRequest::default()
    }
}

/// Every event with its arrival time, the `Finished` summary, and the
/// result of `wait`.
struct Run {
    events: Vec<(Instant, ScanEvent)>,
    finished: ScanSummary,
}

impl Run {
    fn findings(&self) -> Vec<&prx_sd_sdk::Finding> {
        self.events
            .iter()
            .filter_map(|(_, e)| match e {
                ScanEvent::Finding(f) => Some(f),
                _ => None,
            })
            .collect()
    }

    fn planned(&self) -> Vec<(PathBuf, u64)> {
        self.events
            .iter()
            .filter_map(|(_, e)| match e {
                ScanEvent::Planned { target, files } => Some((target.as_path().to_path_buf(), *files)),
                _ => None,
            })
            .collect()
    }
}

/// Read every event (sleeping `delay` after each one), check that
/// `Finished` comes last and matches `wait`.
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // Test helper.
async fn drain(mut job: ScanJob, delay: Duration) -> Run {
    let run = async {
        let mut events = Vec::new();
        while let Some(ev) = job.next_event().await {
            events.push((Instant::now(), ev));
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
        }
        let finished = match events.last() {
            Some((_, ScanEvent::Finished(s))) => s.clone(),
            other => panic!("last event is not Finished: {other:?}"),
        };
        let finished_count = events
            .iter()
            .filter(|(_, e)| matches!(e, ScanEvent::Finished(_)))
            .count();
        assert_eq!(finished_count, 1);
        let waited = job.wait().await.unwrap();
        assert_eq!(waited, finished);
        Run { events, finished }
    };
    tokio::time::timeout(LIMIT, run)
        .await
        .expect("scan did not finish in time")
}

fn assert_counts_add_up(s: &ScanSummary) {
    assert_eq!(s.scanned, s.clean + s.suspicious + s.malicious + s.errors, "{s:?}");
}

#[tokio::test]
async fn eicar_yields_one_finding_and_matching_summary() {
    let (_tmp, sdk, target) = fixture(None);
    let eicar_file = target.join("sub").join("eicar.com");
    write(&eicar_file, &eicar());
    for i in 0..9 {
        write(
            &target.join(format!("clean{i}.txt")),
            format!("clean file {i}").as_bytes(),
        );
    }

    let run = drain(sdk.start_scan(request(&[&target])).unwrap(), Duration::ZERO).await;

    let findings = run.findings();
    assert_eq!(findings.len(), 1, "{findings:?}");
    let finding = findings.first().unwrap();
    assert_eq!(finding.verdict, Verdict::Malicious);
    assert_eq!(finding.detection, Some(DetectionKind::Hash));
    assert_eq!(finding.path.as_path(), eicar_file);
    assert_eq!(finding.threat_name.as_deref(), Some("EICAR-Test-File"));

    assert_eq!(run.planned(), vec![(target.clone(), 10)]);
    let s = &run.finished;
    assert_eq!(
        (s.scanned, s.clean, s.malicious, s.suspicious, s.errors),
        (10, 9, 1, 0, 0)
    );
    assert!(!s.cancelled);
    assert_eq!(s.targets.len(), 1);
    assert_eq!(s.targets.first().unwrap().as_path(), target);
    let expected_bytes: u64 = 68 + (0..9).map(|i| format!("clean file {i}").len() as u64).sum::<u64>();
    assert_eq!(s.bytes, expected_bytes);
    assert_counts_add_up(s);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_consumer_loses_no_finding_and_progress_is_throttled() {
    let (_tmp, sdk, target) = fixture(None);
    // 1 500 findings: more than the channel holds, so the scan threads wait
    // on the consumer.
    let mut threats = HashSet::new();
    for i in 0..2000 {
        let path = target.join(format!("d{}", i % 10)).join(format!("f{i}.bin"));
        if i % 4 == 3 {
            write(&path, format!("clean {i}").as_bytes());
        } else {
            write(&path, PAYLOAD);
            threats.insert(path);
        }
    }
    assert_eq!(threats.len(), 1500);

    let started = Instant::now();
    let run = drain(sdk.start_scan(request(&[&target])).unwrap(), Duration::from_millis(1)).await;
    let elapsed = started.elapsed();

    let found: HashSet<PathBuf> = run.findings().iter().map(|f| f.path.as_path().to_path_buf()).collect();
    assert_eq!(run.findings().len(), 1500, "duplicate or lost findings");
    assert_eq!(found, threats);
    let s = &run.finished;
    assert_eq!((s.scanned, s.malicious, s.clean, s.errors), (2000, 1500, 500, 0));
    assert_counts_add_up(s);

    // Progress gets through although the channel is full most of the time.
    let progress: Vec<(Instant, u64)> = run
        .events
        .iter()
        .filter_map(|(t, e)| match e {
            ScanEvent::Progress { scanned, .. } => Some((*t, *scanned)),
            _ => None,
        })
        .collect();
    assert!(!progress.is_empty(), "no progress while the consumer was behind");
    // At most one per 100 ms over the job's lifetime, plus one of tolerance
    // for the rounding at both ends.
    let allowed = u64::try_from(elapsed.as_millis() / 100).unwrap() + 1;
    assert!(
        progress.len() as u64 <= allowed,
        "{} progress events in {elapsed:?}",
        progress.len()
    );
    // The first one is sent no earlier than one interval after the start.
    let (first, _) = progress.first().unwrap();
    assert!(first.duration_since(started) >= Duration::from_millis(100));
    // No per-pair arrival-gap check: `Progress` carries no send-side
    // timestamp, and arrival times at the consumer depend on scheduling, so
    // gaps between arrivals are not guaranteed. The throttle is asserted by
    // the count bound above (and the first-arrival bound, which can only be
    // later than the send time).
    // Counters never go backwards.
    for pair in progress.windows(2) {
        let (a, b) = (pair.first().unwrap(), pair.get(1).unwrap());
        assert!(a.1 <= b.1);
    }
    assert!(progress.iter().all(|(_, scanned)| *scanned <= 2000));
}

#[tokio::test]
async fn cancel_after_first_event_finishes_cancelled() {
    // One scan thread, so the scan is slow enough to be cut short.
    let (_tmp, sdk, target) = fixture(Some(r#"{"scan_threads": 1}"#));
    for i in 0..3000 {
        write(&target.join(format!("f{i}.txt")), format!("clean {i}").as_bytes());
    }
    // Every clean file is an event, and nothing is read between the first
    // event and the cancel: once the channel is full the single scan thread
    // waits on its send, so it can finish at most one file more than the
    // channel holds, whatever the timing.
    let mut req = request(&[&target]);
    req.report_clean = true;
    let mut job = sdk.start_scan(req).unwrap();
    let first = tokio::time::timeout(LIMIT, job.next_event()).await.unwrap().unwrap();
    assert!(matches!(first, ScanEvent::Planned { files: 3000, .. }), "{first:?}");
    job.cancel();

    let run = drain(job, Duration::ZERO).await;
    let s = &run.finished;
    assert!(s.cancelled);
    let bound = u64::try_from(EVENT_CAPACITY).unwrap() + 1;
    assert!(s.scanned <= bound, "cancel did not stop the scan early: {s:?}");
    assert_counts_add_up(s);

    // The slot is free again.
    let again = drain(
        sdk.start_scan(request(&[&target.join("f1.txt")])).unwrap(),
        Duration::ZERO,
    )
    .await;
    assert_eq!(again.finished.scanned, 1);
    assert!(!again.finished.cancelled);
}

#[tokio::test]
async fn second_scan_while_one_runs_is_busy() {
    let (_tmp, sdk, target) = fixture(None);
    for i in 0..200 {
        write(&target.join(format!("f{i}.txt")), b"clean");
    }
    let first = sdk.start_scan(request(&[&target])).unwrap();
    let second = sdk.start_scan(request(&[&target]));
    assert!(
        matches!(second, Err(SdkError::Busy { job: JobKind::Scan })),
        "{second:?}"
    );
    first.cancel();
    let run = drain(first, Duration::ZERO).await;
    assert_counts_add_up(&run.finished);
    let third = drain(sdk.start_scan(request(&[&target])).unwrap(), Duration::ZERO).await;
    assert_eq!(third.finished.scanned, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_a_job_blocked_on_a_full_channel_cancels_it() {
    let (_tmp, sdk, target) = fixture(None);
    for i in 0..1500 {
        write(&target.join(format!("f{i}.bin")), PAYLOAD);
    }
    let job = sdk.start_scan(request(&[&target])).unwrap();
    // Nobody reads: the channel fills and the scan threads wait.
    tokio::time::sleep(Duration::from_millis(500)).await;
    drop(job);
    tokio::time::timeout(LIMIT, async {
        loop {
            match sdk.start_scan(request(&[&target.join("f1.bin")])) {
                Err(SdkError::Busy { .. }) => tokio::time::sleep(Duration::from_millis(10)).await,
                Ok(job) => break job.wait().await.unwrap(),
                Err(e) => panic!("unexpected error: {e}"),
            }
        }
    })
    .await
    .expect("dropped scan did not end");
}

#[tokio::test]
async fn settings_exclude_paths_and_max_file_size_are_applied() {
    let (_tmp, sdk, target) = fixture(Some(r#"{"exclude_paths": ["skip_me"], "max_file_size": 1024}"#));
    write(&target.join("skip_me").join("eicar.com"), &eicar());
    write(&target.join("big.bin"), &big_payload());
    write(&target.join("small.txt"), b"small");

    let run = drain(sdk.start_scan(request(&[&target])).unwrap(), Duration::ZERO).await;
    // The excluded file and the oversized one are not scanned, and are
    // counted as skipped, not as clean (contract P008-A15, A23).
    assert_eq!(run.planned(), vec![(target.clone(), 1)]);
    assert_eq!(run.findings().len(), 0);
    let s = &run.finished;
    assert_eq!((s.scanned, s.clean, s.malicious), (1, 1, 0));
    assert_eq!((s.skipped_user_exclusion, s.skipped_too_large), (1, 1));
    assert_eq!(s.skipped_default_exclusion, 0);
    assert_eq!(s.bytes, 5);

    // extra_excludes add to the settings for one job.
    let mut req = request(&[&target]);
    req.extra_excludes = vec!["small".to_string()];
    let run = drain(sdk.start_scan(req).unwrap(), Duration::ZERO).await;
    assert_eq!(run.planned(), vec![(target.clone(), 0)]);
    assert_eq!(run.finished.skipped_user_exclusion, 2);

    // Without the limits both threats are found (control).
    let (_tmp2, plain, target2) = fixture(None);
    write(&target2.join("skip_me").join("eicar.com"), &eicar());
    write(&target2.join("big.bin"), &big_payload());
    let run = drain(plain.start_scan(request(&[&target2])).unwrap(), Duration::ZERO).await;
    assert_eq!(run.finished.malicious, 2);
}

/// Contract A33: the summary says whether the data directory's signature
/// database was used; on an untrusted data directory it is not opened, the
/// hash it lists is not found, and EICAR is still found by the built-in
/// rules and hashes.
#[cfg(unix)]
#[tokio::test]
async fn scan_summary_reports_the_hash_database_state() {
    use std::os::unix::fs::PermissionsExt as _;
    let (_tmp, sdk, target) = fixture(None);
    write(&target.join("payload.bin"), PAYLOAD);
    write(&target.join("eicar.com"), &eicar());
    let run = drain(sdk.start_scan(request(&[&target])).unwrap(), Duration::ZERO).await;
    assert_eq!(run.finished.hash_db, prx_sd_sdk::HashDbState::Used);
    assert_eq!(run.finished.malicious, 2);

    let (tmp, sdk, target) = fixture(None);
    write(&target.join("payload.bin"), PAYLOAD);
    write(&target.join("eicar.com"), &eicar());
    let data_dir = tmp.path().canonicalize().unwrap().join("data");
    fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o777)).unwrap();
    let run = drain(sdk.start_scan(request(&[&target])).unwrap(), Duration::ZERO).await;
    assert_eq!(
        run.finished.hash_db,
        prx_sd_sdk::HashDbState::NotUsed {
            reason: prx_sd_sdk::HashDbOffReason::DataDirUntrusted
        }
    );
    let names: Vec<_> = run.findings().iter().map(|f| f.path.as_path().to_path_buf()).collect();
    assert_eq!(names, vec![target.join("eicar.com")], "the planted hash was used");

    // A summary without the field (an older producer) reads as "used".
    let mut json = serde_json::to_value(&run.finished).unwrap();
    json.as_object_mut().unwrap().remove("hash_db");
    let old: ScanSummary = serde_json::from_value(json).unwrap();
    assert_eq!(old.hash_db, prx_sd_sdk::HashDbState::Used);
}

#[tokio::test]
async fn scan_summary_counts_default_exclusions() {
    // Contract P008-A15, A23: product data of the SDK's own data directory
    // is skipped and counted; a target inside an area yields no files.
    let (tmp, sdk, _target) = fixture(None);
    let data_dir = tmp.path().canonicalize().unwrap().join("data");
    let rule =
        "rule Sdk_Self_Test { meta: severity = \"critical\" strings: $a = \"SDK_SELF_TEST_MARK\" condition: $a }";
    write(&data_dir.join("yara").join("sdk.yar"), rule.as_bytes());
    write(&data_dir.join("ioc").join("list.txt"), b"inert SDK_SELF_TEST_MARK");
    let run = drain(sdk.start_scan(request(&[&data_dir])).unwrap(), Duration::ZERO).await;
    let s = &run.finished;
    assert_eq!(s.skipped_default_exclusion, 1, "{s:?}");
    assert_eq!(s.scanned, s.clean + s.suspicious + s.malicious + s.errors);
    // The IOC list is scanned and detected.
    assert_eq!(s.malicious, 1, "{s:?}");
    let rules = data_dir.join("yara");
    let run = drain(sdk.start_scan(request(&[&rules])).unwrap(), Duration::ZERO).await;
    assert_eq!(run.planned(), vec![(rules.clone(), 0)]);
    assert_eq!(run.finished.skipped_default_exclusion, 1);
    assert_eq!(run.finished.scanned, 0);
}

#[tokio::test]
async fn save_settings_invalidates_cached_engine() {
    let (_tmp, sdk, target) = fixture(None);
    write(&target.join("eicar.com"), &eicar());
    sdk.warm_up().await.unwrap();
    let run = drain(sdk.start_scan(request(&[&target])).unwrap(), Duration::ZERO).await;
    assert_eq!(run.findings().len(), 1);

    let patch = SettingsPatch {
        exclude_paths: Some(vec!["eicar".to_string()]),
        ..SettingsPatch::default()
    };
    sdk.save_settings(patch).await.unwrap();
    let run = drain(sdk.start_scan(request(&[&target])).unwrap(), Duration::ZERO).await;
    assert_eq!(run.planned(), vec![(target.clone(), 0)]);
    assert_eq!(run.finished.scanned, 0);
}

#[tokio::test]
async fn targets_in_order_non_recursive_and_report_clean() {
    let (_tmp, sdk, target) = fixture(None);
    let a = target.join("a");
    let b = target.join("b");
    write(&a.join("top.txt"), b"top");
    write(&a.join("deep").join("below.txt"), b"below");
    write(&b.join("one.txt"), b"one");
    let file = target.join("single.bin");
    write(&file, PAYLOAD);

    let req = ScanRequest {
        targets: vec![b.clone(), a.clone(), file.clone()],
        recursive: false,
        report_clean: true,
        ..ScanRequest::default()
    };
    let run = drain(sdk.start_scan(req).unwrap(), Duration::ZERO).await;
    assert_eq!(run.planned(), vec![(b.clone(), 1), (a.clone(), 1), (file.clone(), 1)]);
    let clean: Vec<PathBuf> = run
        .events
        .iter()
        .filter_map(|(_, e)| match e {
            ScanEvent::Clean { path } => Some(path.as_path().to_path_buf()),
            _ => None,
        })
        .collect();
    assert_eq!(clean, vec![b.join("one.txt"), a.join("top.txt")]);
    assert_eq!(run.findings().len(), 1);
    let s = &run.finished;
    assert_eq!((s.scanned, s.clean, s.malicious), (3, 2, 1));
    let targets: Vec<&Path> = s.targets.iter().map(prx_sd_sdk::SdkPath::as_path).collect();
    assert_eq!(targets, vec![b.as_path(), a.as_path(), file.as_path()]);
}

#[cfg(unix)]
#[tokio::test]
async fn unreadable_file_is_reported_as_file_error() {
    use std::os::unix::fs::PermissionsExt;

    let (_tmp, sdk, target) = fixture(None);
    let locked = target.join("locked.bin");
    write(&locked, b"secret");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let readable = fs::read(&locked).is_ok(); // true when running as root

    let run = drain(sdk.start_scan(request(&[&target])).unwrap(), Duration::ZERO).await;
    let errors: Vec<(PathBuf, String)> = run
        .events
        .iter()
        .filter_map(|(_, e)| match e {
            ScanEvent::FileError { path, message } => Some((path.as_path().to_path_buf(), message.clone())),
            _ => None,
        })
        .collect();
    if readable {
        assert_eq!(errors.len(), 0);
        assert_eq!(run.finished.clean, 1);
    } else {
        assert_eq!(errors.len(), 1, "{errors:?}");
        let (path, message) = errors.first().unwrap();
        assert_eq!(path, &locked);
        assert!(message.contains("cannot read"), "{message}");
        assert_eq!(run.finished.errors, 1);
    }
    assert_counts_add_up(&run.finished);
}

#[tokio::test]
async fn engine_load_failure_fails_the_job() {
    // A missing yara/ is no longer an error (P008 batch 2 design 5.2): the
    // built-in rules compile from the binary. A signature database that
    // passes the entry check of design 16.4 but that LMDB cannot open still
    // fails the engine build: here `data.mdb` is a regular file of the
    // caller's that holds no LMDB header.
    //
    // Not built on `fixture`: heed keeps every environment it opened in a
    // process-wide table, keyed by path, until the process exits, and hands
    // the cached one to a later open of the same path without reading the
    // files. A database the fixture opened would therefore still "open"
    // after its files were replaced. Nothing in this process opens this
    // directory before the engine does.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let data_dir = root.join("data");
    fs::create_dir_all(data_dir.join("yara")).unwrap();
    write(&data_dir.join("signatures").join("data.mdb"), &[0xAB; 16 * 1024]);
    let target = root.join("target");
    write(&target.join("x.txt"), b"x");
    let sdk = Sdk::open(SdkOptions::new(data_dir)).unwrap();

    let mut job = sdk.start_scan(request(&[&target])).unwrap();
    assert!(tokio::time::timeout(LIMIT, job.next_event()).await.unwrap().is_none());
    let err = job.wait().await.unwrap_err();
    assert!(matches!(err, SdkError::Engine { .. } | SdkError::Io { .. }), "{err:?}");
    assert!(sdk.warm_up().await.is_err());
}

/// P008 batch 2 design 16.4 and contract A33: a plain file where
/// `signatures/` belongs fails the entry check. That is not an engine
/// failure: the scan runs on the built-in hashes and its summary says the
/// database was not used.
#[tokio::test]
async fn signatures_that_is_a_file_scans_on_the_built_in_hashes() {
    let (_tmp, sdk, target) = fixture(None);
    write(&target.join("payload.bin"), PAYLOAD);
    write(&target.join("eicar.com"), &eicar());
    let signatures = sdk.data_paths().signatures.as_path().to_path_buf();
    fs::remove_dir_all(&signatures).unwrap();
    write(&signatures, b"not a database directory");
    let run = drain(sdk.start_scan(request(&[&target])).unwrap(), Duration::ZERO).await;
    assert_eq!(
        run.finished.hash_db,
        prx_sd_sdk::HashDbState::NotUsed {
            reason: prx_sd_sdk::HashDbOffReason::DatabaseUntrusted
        }
    );
    let names: Vec<_> = run.findings().iter().map(|f| f.path.as_path().to_path_buf()).collect();
    assert_eq!(names, vec![target.join("eicar.com")], "the database's hash was used");
    assert_eq!(fs::read(&signatures).unwrap(), b"not a database directory");
}

/// Scan `file` alone and return its finding.
#[allow(clippy::unwrap_used, clippy::panic)]
async fn finding_of(sdk: &Sdk, file: &Path) -> prx_sd_sdk::Finding {
    let run = drain(sdk.start_scan(request(&[file])).unwrap(), Duration::ZERO).await;
    match run.findings().as_slice() {
        [one] => (*one).clone(),
        other => panic!("expected one finding, got {other:?}"),
    }
}

#[cfg(unix)]
#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn finding_carries_file_token() {
    use std::os::unix::fs::MetadataExt;
    let (_tmp, sdk, target) = fixture(None);
    let file = target.join("eicar.com");
    write(&file, &eicar());
    let finding = finding_of(&sdk, &file).await;
    let token = finding.file_token.unwrap();
    let meta = fs::metadata(&file).unwrap();
    assert_eq!(
        (token.dev, token.ino, token.size),
        (meta.dev(), meta.ino(), meta.size())
    );
    assert_eq!((token.ctime_sec, token.ctime_nsec), (meta.ctime(), meta.ctime_nsec()));
    // Serialised with the finding; old JSON without it still parses.
    let mut json = serde_json::to_value(&finding).unwrap();
    assert!(json.get("file_token").is_some());
    json.as_object_mut().unwrap().remove("file_token");
    let old: prx_sd_sdk::Finding = serde_json::from_value(json).unwrap();
    assert_eq!(old.file_token, None);
}

#[cfg(unix)]
#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn quarantine_finding_refuses_replaced_file() {
    let (_tmp, sdk, target) = fixture(None);
    let file = target.join("eicar.com");
    write(&file, &eicar());
    let finding = finding_of(&sdk, &file).await;
    // A clean file is saved at the name after the scan.
    let saved = target.join("saved.tmp");
    write(&saved, b"clean data saved after the scan");
    fs::rename(&saved, &file).unwrap();
    let err = sdk.quarantine_finding(&finding).await.unwrap_err();
    match err {
        SdkError::Refused { reason, path, .. } => {
            assert_eq!(reason, prx_sd_sdk::Refusal::TargetChanged);
            assert_eq!(path.unwrap().as_path(), file);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(fs::read(&file).unwrap(), b"clean data saved after the scan");
    assert_eq!(sdk.quarantine_list().await.unwrap().len(), 0);
}

#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn quarantine_finding_matching_token_quarantines() {
    let (_tmp, sdk, target) = fixture(None);
    let file = target.join("eicar.com");
    write(&file, &eicar());
    let finding = finding_of(&sdk, &file).await;
    let id = sdk.quarantine_finding(&finding).await.unwrap();
    assert!(!file.exists());
    let entries = sdk.quarantine_list().await.unwrap();
    let [entry] = entries.as_slice() else {
        panic!("expected one entry, got {entries:?}");
    };
    assert_eq!(entry.id, id);
    assert_eq!(entry.original_path.as_path(), file);
    assert_eq!(entry.threat_name, "EICAR-Test-File");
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

/// 4e-F1: `quarantine_finding` is recorded in the audit log as `sd daemon`
/// records a quarantine.
#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn quarantine_finding_writes_an_audit_record() {
    let (_tmp, sdk, target) = fixture(None);
    let file = target.join("eicar.com");
    write(&file, &eicar());
    let finding = finding_of(&sdk, &file).await;
    let id = sdk.quarantine_finding(&finding).await.unwrap();
    assert!(!file.exists());
    assert_quarantine_audited(&sdk, &file, &id.to_string());
}

/// Contract A25: a file larger than the scan configuration's
/// `max_file_size` has grown since it was scanned and is refused unread.
#[tokio::test]
#[allow(clippy::unwrap_used)]
async fn quarantine_finding_refuses_file_larger_than_scan_limit() {
    let (_tmp, sdk, target) = fixture(Some(r#"{"max_file_size": 1024}"#));
    let file = target.join("eicar.com");
    write(&file, &eicar());
    let finding = finding_of(&sdk, &file).await;
    // The same finding without a token (as from a scan whose file changed
    // during the read), for a file that is now larger than the limit.
    let mut json = serde_json::to_value(&finding).unwrap();
    json.as_object_mut().unwrap().remove("file_token");
    let unbound: prx_sd_sdk::Finding = serde_json::from_value(json).unwrap();
    let mut grown = eicar();
    grown.resize(2048, b' ');
    write(&file, &grown);
    let err = sdk.quarantine_finding(&unbound).await.unwrap_err();
    assert!(
        matches!(
            err,
            SdkError::Refused {
                reason: prx_sd_sdk::Refusal::TooLarge,
                ..
            }
        ),
        "{err:?}"
    );
    assert_eq!(fs::read(&file).unwrap(), grown);
    // `quarantine_add` keeps the vault's own limit.
    sdk.quarantine_add(&file, "Test").await.unwrap();
    assert!(!file.exists());
}

/// Contract P008-A17, A23: a file whose disk-rule scan hit the time limit
/// is a Suspicious finding, counted in `incomplete` and `suspicious`, never
/// in `clean`. Inert data: the slow regex shape of P008 batch 2 design 2.1 on
/// repeated text.
#[tokio::test]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
async fn incomplete_yara_scan_is_counted_and_never_clean() {
    let slow = r"rule Slow_Release_Agent { strings: $r = /echo\s[^\n]{0,120}>\s*[^\s]*release_agent/ condition: $r }";
    let (tmp, sdk, target) = fixture(Some(r#"{"timeout_per_file_ms": 2000}"#));
    let data_dir = tmp.path().canonicalize().unwrap().join("data");
    write(&data_dir.join("yara-local").join("slow.yar"), slow.as_bytes());
    write(&target.join("slow.txt"), &b">release_agent".repeat(512 * 1024 / 14));
    write(&target.join("plain.txt"), b"plain inert text");

    let run = drain(sdk.start_scan(request(&[&target])).unwrap(), Duration::ZERO).await;
    let s = &run.finished;
    assert_eq!((s.scanned, s.clean, s.suspicious, s.incomplete), (2, 1, 1, 1), "{s:?}");
    let findings = run.findings();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].verdict, Verdict::Suspicious);
    assert_eq!(
        findings[0].threat_name.as_deref(),
        Some("Scan.Incomplete.YaraTimeLimit")
    );
    assert!(
        findings[0]
            .details
            .iter()
            .any(|d| d == "YARA scan incomplete (disk): time limit of 2 s reached"),
        "{:?}",
        findings[0].details
    );
}
