//! Status socket of the root service (contract A29, plan batch 4g).
//!
//! Server and probe run in a temporary directory with the test's own uid as
//! the expected owner and peer uid; the checks vary the expected uids
//! independently. Only `root_beacon_verified_for_root_and_nobody` needs
//! root (ignored; run in the root container).

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use prx_sd_sdk::{
    B0Cell, B0Tier, BeaconBackend, BeaconInfo, DegradedRow, DetectOnlyReason, Enforcement, EnforcementCell,
    HealthWarning, Heartbeat, Sdk, SdkOptions, ServiceBeacon, ServiceLink, ServiceProof, ServiceProofFailure,
    ServiceState, SystemService,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{UnixListener, UnixStream};

const REQUEST: &[u8] = b"PRXSD-STATUS 1\n";

/// A temporary tree: `data/` exists, `run/` does not yet.
struct Fixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    data: PathBuf,
    run: PathBuf,
}

fn fixture() -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let data = root.join("data");
    std::fs::create_dir(&data).unwrap();
    let run = root.join("run");
    Fixture {
        _tmp: tmp,
        root,
        data,
        run,
    }
}

fn own_uid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

/// Owner and peer expected to be the test's own uid.
fn own_link(dir: &Path) -> ServiceLink {
    ServiceLink::at(dir, own_uid(), own_uid())
}

fn sdk_for(data: &Path, link: ServiceLink) -> Sdk {
    Sdk::open(SdkOptions::new(data).with_service_link(link)).unwrap()
}

async fn start_beacon(link: &ServiceLink, data: &Path) -> ServiceBeacon {
    ServiceBeacon::start_at(link, BeaconInfo::new(data, 3, BeaconBackend::Notify), Heartbeat::new())
        .await
        .unwrap()
}

async fn system_service(data: &Path, link: ServiceLink) -> SystemService {
    sdk_for(data, link).service_status().await.unwrap().system_service
}

const fn untrusted(reason: ServiceProofFailure) -> SystemService {
    SystemService::Untrusted { reason }
}

fn set_mode(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn mkdir_private(dir: &Path) {
    std::fs::create_dir(dir).unwrap();
    set_mode(dir, 0o700);
}

/// A well-formed reply line with the given fields.
fn reply(pid: u32, data_dir: &Path, magic: &str, proto: u32, heartbeat_age_secs: u64, version: &str) -> Vec<u8> {
    let mut line = serde_json::to_vec(&serde_json::json!({
        "magic": magic,
        "proto": proto,
        "pid": pid,
        "started_at": "2026-12-06T10:00:00Z",
        "heartbeat_age_secs": heartbeat_age_secs,
        "version": version,
        "data_dir": data_dir.to_str().unwrap(),
        "watching": 1,
        "backend": "notify",
    }))
    .unwrap();
    line.push(b'\n');
    line
}

fn good_reply(data_dir: &Path) -> Vec<u8> {
    reply(std::process::id(), data_dir, "prx-sd-status", 1, 0, "0.0.0")
}

/// A good reply with the fields of `extra` added.
fn reply_with(data_dir: &Path, extra: &serde_json::Value) -> Vec<u8> {
    let mut value: serde_json::Value =
        serde_json::from_slice(good_reply(data_dir).strip_suffix(b"\n").unwrap()).unwrap();
    let object = value.as_object_mut().unwrap();
    for (key, field) in extra.as_object().unwrap() {
        object.insert(key.clone(), field.clone());
    }
    let mut line = serde_json::to_vec(&value).unwrap();
    line.push(b'\n');
    line
}

/// The proof the probe gives, or a failure naming what it got.
fn verified(found: SystemService, what: &str) -> ServiceProof {
    match found {
        SystemService::Verified(proof) => proof,
        other => panic!("{what}: expected Verified, got {other:?}"),
    }
}

/// A server in this process that reads the request line and writes `bytes`,
/// at `dir/status.sock` (the directory is created, mode 0700).
fn fake_server(dir: &Path, bytes: Vec<u8>) -> tokio::task::JoinHandle<()> {
    mkdir_private(dir);
    let listener = UnixListener::bind(dir.join("status.sock")).unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let bytes = bytes.clone();
            tokio::spawn(async move {
                let mut request = [0_u8; 15];
                let _ = stream.read_exact(&mut request).await;
                let _ = stream.write_all(&bytes).await;
                let _ = stream.shutdown().await;
            });
        }
    })
}

/// Read what the server sends until it closes, within `limit`.
async fn read_all(stream: &mut UnixStream, limit: Duration) -> Vec<u8> {
    let mut bytes = Vec::new();
    tokio::time::timeout(limit, stream.read_to_end(&mut bytes))
        .await
        .expect("the server did not close the connection in time")
        .unwrap_or(0);
    bytes
}

/// A beacon built from a trust decision reports the directory the decision
/// judged, as it is: neither the given link nor the judged path is resolved
/// again when the beacon starts, though both have moved since. A beacon
/// given the path resolves it at start (P008 batch 2b, audit M1).
#[tokio::test]
async fn judged_beacon_reports_the_judged_data_dir() {
    let fx = fixture();
    let other = fx.root.join("other");
    mkdir_private(&other);
    let given = fx.root.join("given");
    symlink(&fx.data, &given).unwrap();
    let trust = prx_sd_core::DataDirTrust::assess(&given);
    assert_eq!(trust.work_dir(), Some(fx.data.as_path()));
    // The enforcement a caller sets is carried as with `BeaconInfo::new`.
    let info = BeaconInfo::judged(&trust, 1, BeaconBackend::Fanotify)
        .with_enforcement(EnforcementCell::detect_only(DetectOnlyReason::BlockOff));
    std::fs::remove_file(&given).unwrap();
    symlink(&other, &given).unwrap();
    std::fs::rename(&fx.data, fx.root.join("moved")).unwrap();
    symlink(&other, &fx.data).unwrap();

    let link = own_link(&fx.run);
    let beacon = ServiceBeacon::start_at(&link, info, Heartbeat::new()).await.unwrap();
    match system_service(&other, link.clone()).await {
        SystemService::Verified(proof) => {
            assert_eq!(proof.data_dir.as_path(), fx.data);
            assert_eq!(proof.backend, "fanotify");
            assert_eq!(proof.enforcement, Enforcement::DetectOnly);
            assert_eq!(proof.detect_only_reason, Some(DetectOnlyReason::BlockOff));
        }
        other => panic!("expected Verified, got {other:?}"),
    }
    drop(beacon);

    // Without `with_enforcement` the judged beacon fails safe like a new one.
    let beacon = ServiceBeacon::start_at(
        &link,
        BeaconInfo::judged(&trust, 1, BeaconBackend::Notify),
        Heartbeat::new(),
    )
    .await
    .unwrap();
    match system_service(&other, link.clone()).await {
        SystemService::Verified(proof) => {
            assert_eq!(proof.enforcement, Enforcement::DetectOnly);
            assert_eq!(proof.detect_only_reason, Some(DetectOnlyReason::NoAuthSource));
        }
        other => panic!("expected Verified, got {other:?}"),
    }
    drop(beacon);

    let beacon = ServiceBeacon::start_at(
        &link,
        BeaconInfo::new(&given, 1, BeaconBackend::Notify),
        Heartbeat::new(),
    )
    .await
    .unwrap();
    match system_service(&other, link).await {
        SystemService::Verified(proof) => {
            assert_eq!(proof.data_dir.as_path(), other);
            assert!(proof.data_dir_matches);
        }
        other => panic!("expected Verified, got {other:?}"),
    }
    drop(beacon);
}

#[tokio::test]
async fn service_link_round_trip_reports_pid_start_and_data_dir() {
    let fx = fixture();
    let link = own_link(&fx.run);
    let before = chrono::Utc::now() - chrono::Duration::seconds(1);
    let beacon = start_beacon(&link, &fx.data).await;
    let after = chrono::Utc::now() + chrono::Duration::seconds(1);

    // The beacon created the directory 0755 and opened the socket to all.
    assert_eq!(beacon.socket_path(), fx.run.join("status.sock"));
    let dir_mode = std::fs::metadata(&fx.run).unwrap().permissions().mode() & 0o7777;
    assert_eq!(dir_mode, 0o755);
    let socket_mode = std::fs::symlink_metadata(beacon.socket_path())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(socket_mode, 0o666);

    let sdk = sdk_for(&fx.data, link.clone());
    match sdk.service_status().await.unwrap().system_service {
        SystemService::Verified(proof) => {
            assert_eq!(proof.pid, std::process::id());
            assert!(proof.started_at >= before && proof.started_at <= after, "{proof:?}");
            assert_eq!(proof.data_dir.as_path(), fx.data);
            assert!(proof.data_dir_matches);
            assert_eq!(proof.watching, 3);
            assert_eq!(proof.backend, "notify");
            assert_eq!(proof.version, env!("CARGO_PKG_VERSION"));
            // Without `with_enforcement` the beacon fails safe (A29b C5).
            assert_eq!(proof.enforcement, Enforcement::DetectOnly);
            assert_eq!(proof.detect_only_reason, Some(DetectOnlyReason::NoAuthSource));
        }
        other => panic!("expected Verified, got {other:?}"),
    }
    let dash = sdk.dashboard().await.unwrap();
    assert!(matches!(dash.service.system_service, SystemService::Verified(_)));
    assert!(
        !dash.health.iter().any(|w| matches!(
            w,
            HealthWarning::ServiceNotDetected
                | HealthWarning::ServiceNotVerified { .. }
                | HealthWarning::ServiceUsesOtherDataDir { .. }
        )),
        "{:?}",
        dash.health
    );

    // A second beacon finds the socket in use and leaves it alone.
    let err = ServiceBeacon::start_at(
        &link,
        BeaconInfo::new(&fx.data, 1, BeaconBackend::Notify),
        Heartbeat::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
    assert!(matches!(
        system_service(&fx.data, link.clone()).await,
        SystemService::Verified(_)
    ));

    // Shutdown removes the socket.
    drop(beacon);
    assert!(!fx.run.join("status.sock").exists());
    assert_eq!(system_service(&fx.data, link).await, SystemService::Absent);
}

#[tokio::test]
async fn service_probe_rejects_peer_with_other_uid() {
    let fx = fixture();
    let _beacon = start_beacon(&own_link(&fx.run), &fx.data).await;
    let link = ServiceLink::at(&fx.run, own_uid(), own_uid() + 1);
    assert_eq!(
        system_service(&fx.data, link).await,
        untrusted(ServiceProofFailure::PeerNotRoot)
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn service_probe_rejects_pid_mismatch() {
    let fx = fixture();
    let wrong = fx.root.join("wrong");
    let _wrong = fake_server(
        &wrong,
        reply(std::process::id() + 1, &fx.data, "prx-sd-status", 1, 0, "0.0.0"),
    );
    assert_eq!(
        system_service(&fx.data, own_link(&wrong)).await,
        untrusted(ServiceProofFailure::PeerPidMismatch)
    );
    // The same server with the right pid is accepted.
    let _right = fake_server(&fx.run, good_reply(&fx.data));
    assert!(matches!(
        system_service(&fx.data, own_link(&fx.run)).await,
        SystemService::Verified(_)
    ));
}

#[tokio::test]
async fn service_probe_rejects_untrusted_directory() {
    let fx = fixture();
    let link = own_link(&fx.run);
    let _beacon = start_beacon(&link, &fx.data).await;
    let not_trusted = untrusted(ServiceProofFailure::DirectoryNotTrusted);

    for mode in [0o775, 0o757, 0o722] {
        set_mode(&fx.run, mode);
        assert_eq!(
            system_service(&fx.data, link.clone()).await,
            not_trusted,
            "mode {mode:o}"
        );
    }
    set_mode(&fx.run, 0o700);
    assert!(matches!(
        system_service(&fx.data, link.clone()).await,
        SystemService::Verified(_)
    ));

    // A link to the good directory.
    let alias = fx.root.join("alias");
    symlink(&fx.run, &alias).unwrap();
    assert_eq!(system_service(&fx.data, own_link(&alias)).await, not_trusted);

    // Another owner than the expected one.
    let other_owner = ServiceLink::at(&fx.run, own_uid() + 1, own_uid());
    assert_eq!(system_service(&fx.data, other_owner).await, not_trusted);

    // Not a directory.
    let file = fx.root.join("file");
    std::fs::write(&file, b"").unwrap();
    assert_eq!(system_service(&fx.data, own_link(&file)).await, not_trusted);

    // The server refuses such a directory as well.
    let open = fx.root.join("open");
    std::fs::create_dir(&open).unwrap();
    set_mode(&open, 0o777);
    let err = ServiceBeacon::start_at(
        &own_link(&open),
        BeaconInfo::new(&fx.data, 1, BeaconBackend::Notify),
        Heartbeat::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(!open.join("status.sock").exists());
}

#[tokio::test]
async fn service_probe_rejects_symlinked_or_non_socket_path() {
    let fx = fixture();
    let _beacon = start_beacon(&own_link(&fx.run), &fx.data).await;
    let not_trusted = untrusted(ServiceProofFailure::SocketNotTrusted);

    // A link to the live, good socket.
    let linked = fx.root.join("linked");
    mkdir_private(&linked);
    symlink(fx.run.join("status.sock"), linked.join("status.sock")).unwrap();
    assert_eq!(system_service(&fx.data, own_link(&linked)).await, not_trusted);

    // A regular file.
    let regular = fx.root.join("regular");
    mkdir_private(&regular);
    std::fs::write(regular.join("status.sock"), good_reply(&fx.data)).unwrap();
    assert_eq!(system_service(&fx.data, own_link(&regular)).await, not_trusted);

    // The socket itself is accepted.
    assert!(matches!(
        system_service(&fx.data, own_link(&fx.run)).await,
        SystemService::Verified(_)
    ));
}

#[tokio::test]
async fn service_probe_rejects_bad_magic_and_oversize_reply() {
    let fx = fixture();
    let pid = std::process::id();
    let huge = "x".repeat(1 << 20);
    let cases = [
        ("magic", reply(pid, &fx.data, "prx-sd-statuz", 1, 0, "0.0.0")),
        ("proto", reply(pid, &fx.data, "prx-sd-status", 2, 0, "0.0.0")),
        ("oversize", reply(pid, &fx.data, "prx-sd-status", 1, 0, &huge)),
        ("not json", b"hello\n".to_vec()),
        ("empty", Vec::new()),
    ];
    for (name, bytes) in cases {
        let dir = fx.root.join(name.replace(' ', "_"));
        let _server = fake_server(&dir, bytes);
        let started = Instant::now();
        assert_eq!(
            system_service(&fx.data, own_link(&dir)).await,
            untrusted(ServiceProofFailure::BadReply),
            "{name}"
        );
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "{name}: {:?}",
            started.elapsed()
        );
    }
}

#[tokio::test]
async fn service_probe_times_out_on_silent_server() {
    let fx = fixture();
    mkdir_private(&fx.run);
    let listener = UnixListener::bind(fx.run.join("status.sock")).unwrap();
    let _server = tokio::spawn(async move {
        // Accept and hold every connection without a word.
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
        drop(held);
    });
    let started = Instant::now();
    let result = tokio::time::timeout(Duration::from_secs(5), system_service(&fx.data, own_link(&fx.run)))
        .await
        .expect("the probe has no deadline");
    assert_eq!(result, untrusted(ServiceProofFailure::Timeout));
    assert!(started.elapsed() < Duration::from_secs(1), "{:?}", started.elapsed());
}

#[tokio::test]
async fn service_probe_treats_refused_socket_as_absent() {
    let fx = fixture();
    mkdir_private(&fx.run);
    // A socket nobody listens on any more, as a crashed service leaves it.
    drop(std::os::unix::net::UnixListener::bind(fx.run.join("status.sock")).unwrap());
    assert!(fx.run.join("status.sock").exists());
    let sdk = sdk_for(&fx.data, own_link(&fx.run));
    assert_eq!(
        sdk.service_status().await.unwrap().system_service,
        SystemService::Absent
    );
    let health = sdk.dashboard().await.unwrap().health;
    assert!(health.contains(&HealthWarning::ServiceNotDetected), "{health:?}");
    // A new beacon replaces the stale socket.
    let _beacon = start_beacon(&own_link(&fx.run), &fx.data).await;
    assert!(matches!(
        sdk.service_status().await.unwrap().system_service,
        SystemService::Verified(_)
    ));
}

#[tokio::test]
async fn service_probe_rejects_stalled_heartbeat() {
    let fx = fixture();
    let pid = std::process::id();
    let stalled = fx.root.join("stalled");
    let _stalled = fake_server(&stalled, reply(pid, &fx.data, "prx-sd-status", 1, 31, "0.0.0"));
    assert_eq!(
        system_service(&fx.data, own_link(&stalled)).await,
        untrusted(ServiceProofFailure::Stalled)
    );
    let _fresh = fake_server(&fx.run, reply(pid, &fx.data, "prx-sd-status", 1, 30, "0.0.0"));
    assert!(matches!(
        system_service(&fx.data, own_link(&fx.run)).await,
        SystemService::Verified(_)
    ));
}

#[tokio::test]
async fn service_beacon_ignores_unknown_request_and_bounds_connections() {
    let fx = fixture();
    let link = own_link(&fx.run);
    let beacon = start_beacon(&link, &fx.data).await;
    let socket = beacon.socket_path().to_path_buf();

    // Anything but the request line is closed without a reply.
    let long = [b'P'; 40];
    for request in [&b"PRXSD-STATUS 2\n"[..], b"HELLO\n", b"PRXSD-STATUS 1 \n", &long[..]] {
        let mut stream = UnixStream::connect(&socket).await.unwrap();
        let _ = stream.write_all(request).await;
        assert!(
            read_all(&mut stream, Duration::from_secs(3)).await.is_empty(),
            "{:?}",
            String::from_utf8_lossy(request)
        );
    }
    // The request line itself is answered.
    let mut stream = UnixStream::connect(&socket).await.unwrap();
    stream.write_all(REQUEST).await.unwrap();
    let answer = read_all(&mut stream, Duration::from_secs(3)).await;
    assert!(answer.starts_with(b"{\"magic\":\"prx-sd-status\""), "{answer:?}");
    assert!(answer.ends_with(b"\n") && answer.len() <= 1024);

    // Eight silent connections take every slot; a ninth is closed at once.
    let mut idle = Vec::new();
    for _ in 0..8 {
        idle.push(UnixStream::connect(&socket).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut ninth = UnixStream::connect(&socket).await.unwrap();
    let started = Instant::now();
    let _ = ninth.write_all(REQUEST).await;
    assert_eq!(read_all(&mut ninth, Duration::from_millis(900)).await, b"");
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "{:?}",
        started.elapsed()
    );

    // The slots come back once the silent connections are gone.
    drop(idle);
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if matches!(system_service(&fx.data, link.clone()).await, SystemService::Verified(_)) {
            break;
        }
        assert!(Instant::now() < deadline, "the beacon did not recover its slots");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// A beacon dropped after its socket was replaced leaves the new socket in
/// place (audit F3: the identity check of the removal).
#[tokio::test]
async fn service_beacon_drop_removes_only_its_own_socket() {
    let fx = fixture();
    let beacon = start_beacon(&own_link(&fx.run), &fx.data).await;
    let socket = beacon.socket_path().to_path_buf();
    std::fs::remove_file(&socket).unwrap();
    let replacement = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    drop(beacon);
    assert!(
        std::fs::symlink_metadata(&socket).is_ok(),
        "the beacon removed a socket it did not bind"
    );
    drop(replacement);
}

/// A connection that sends nothing and never closes loses its slot after
/// 1 s: the server closes it, and the slots serve probes again (audit F3:
/// the per-connection deadline).
#[tokio::test]
async fn service_beacon_closes_silent_connection_after_one_second() {
    let fx = fixture();
    let link = own_link(&fx.run);
    let beacon = start_beacon(&link, &fx.data).await;
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(UnixStream::connect(beacon.socket_path()).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        system_service(&fx.data, link.clone()).await,
        untrusted(ServiceProofFailure::BadReply),
        "all slots should be taken"
    );
    // The server closes every silent connection within the deadline, while
    // the client keeps its end open.
    let started = Instant::now();
    for stream in &mut held {
        assert_eq!(read_all(stream, Duration::from_secs(3)).await, b"");
    }
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "{:?}",
        started.elapsed()
    );
    assert!(matches!(
        system_service(&fx.data, link).await,
        SystemService::Verified(_)
    ));
    drop(held);
}

/// A data directory whose path would push the reply over 1 KiB is refused
/// when the beacon starts, and nothing is bound (audit F3).
#[tokio::test]
async fn service_beacon_refuses_reply_over_1_kib_at_start() {
    let fx = fixture();
    let mut long = fx.root.clone();
    while long.as_os_str().len() < 900 {
        long.push("d".repeat(100));
    }
    std::fs::create_dir_all(&long).unwrap();
    let err = ServiceBeacon::start_at(
        &own_link(&fx.run),
        BeaconInfo::new(&long, 1, BeaconBackend::Notify),
        Heartbeat::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{err}");
    assert!(!fx.run.join("status.sock").exists());
}

/// Contract A29b C3: a reply whose `enforcement` is absent, `null`, a
/// number, an object or an unknown string is verified with `Unknown` and no
/// reason, never refused as a bad reply.
#[tokio::test]
async fn service_probe_defaults_missing_enforcement_to_unknown() {
    let fx = fixture();
    let cases = [
        ("absent", serde_json::json!({})),
        ("null", serde_json::json!({"enforcement": null})),
        ("number", serde_json::json!({"enforcement": 7})),
        ("object", serde_json::json!({"enforcement": {}})),
        ("string", serde_json::json!({"enforcement": "maybe"})),
        (
            "unknown with a reason",
            serde_json::json!({"enforcement": "maybe", "detect_only_reason": "block_off"}),
        ),
        (
            "absent with a reason",
            serde_json::json!({"detect_only_reason": "verdict_unavailable"}),
        ),
    ];
    for (name, extra) in cases {
        let dir = fx.root.join(name.replace(' ', "_"));
        let _server = fake_server(&dir, reply_with(&fx.data, &extra));
        let proof = verified(system_service(&fx.data, own_link(&dir)).await, name);
        assert_eq!(proof.enforcement, Enforcement::Unknown, "{name}");
        assert_eq!(proof.detect_only_reason, None, "{name}");
        // The health says the service does not report it, never nothing.
        let health = sdk_for(&fx.data, own_link(&dir)).dashboard().await.unwrap().health;
        assert!(
            health.contains(&HealthWarning::ServiceDetectOnly {
                reason: DetectOnlyReason::NotReported
            }),
            "{name}: {health:?}"
        );
    }
}

/// Contracts A29b C1 and C3 and A29c: `blocking`, and `detect_only` with
/// each wire reason, are read as sent; `detect_only` without a known reason
/// is `Unspecified`; a reason sent with `blocking` is dropped.
#[tokio::test]
async fn service_probe_reads_enforcement_and_reason() {
    use DetectOnlyReason as R;
    let fx = fixture();
    let mut cases = vec![
        (
            "blocking".to_string(),
            serde_json::json!({"enforcement": "blocking"}),
            Enforcement::Blocking,
            None,
        ),
        (
            "blocking with a reason".to_string(),
            serde_json::json!({"enforcement": "blocking", "detect_only_reason": "block_off"}),
            Enforcement::Blocking,
            None,
        ),
        (
            "detect only without a reason".to_string(),
            serde_json::json!({"enforcement": "detect_only"}),
            Enforcement::DetectOnly,
            Some(R::Unspecified),
        ),
    ];
    for (reason, unknown) in [
        (serde_json::json!("other"), "other"),
        (serde_json::json!(null), "null"),
        (serde_json::json!(3), "number"),
        (serde_json::json!("not_reported"), "client name"),
        (serde_json::json!("unspecified"), "client name 2"),
    ] {
        cases.push((
            format!("detect only with reason {unknown}"),
            serde_json::json!({"enforcement": "detect_only", "detect_only_reason": reason}),
            Enforcement::DetectOnly,
            Some(R::Unspecified),
        ));
    }
    for (wire, reason) in [
        ("no_auth_source", R::NoAuthSource),
        ("block_off", R::BlockOff),
        ("verdict_unavailable", R::VerdictUnavailable),
        ("partial_coverage", R::PartialCoverage),
        ("unconfined_workers", R::UnconfinedWorkers),
        ("default_protection_off", R::DefaultProtectionOff),
        ("baseline_pending", R::BaselinePending),
    ] {
        cases.push((
            format!("detect only {wire}"),
            serde_json::json!({"enforcement": "detect_only", "detect_only_reason": wire}),
            Enforcement::DetectOnly,
            Some(reason),
        ));
    }
    for (i, (name, extra, enforcement, reason)) in cases.into_iter().enumerate() {
        let dir = fx.root.join(format!("case{i}"));
        let _server = fake_server(&dir, reply_with(&fx.data, &extra));
        let proof = verified(system_service(&fx.data, own_link(&dir)).await, &name);
        assert_eq!(proof.enforcement, enforcement, "{name}");
        assert_eq!(proof.detect_only_reason, reason, "{name}");
    }
}

/// Contract A29b C5: the beacon reads its enforcement cell at reply time, so
/// consecutive probes see each state the service sets, each with its own
/// reason, and a reply never pairs one state with another's reason, even
/// while the state flips under the probes.
#[tokio::test]
async fn service_beacon_reports_enforcement_changes() {
    let fx = fixture();
    let link = own_link(&fx.run);
    let cell = EnforcementCell::detect_only(DetectOnlyReason::BlockOff);
    let _beacon = ServiceBeacon::start_at(
        &link,
        BeaconInfo::new(&fx.data, 1, BeaconBackend::Fanotify).with_enforcement(cell.clone()),
        Heartbeat::new(),
    )
    .await
    .unwrap();
    let state = |proof: &ServiceProof| (proof.enforcement, proof.detect_only_reason);
    let probe = || async { verified(system_service(&fx.data, link.clone()).await, "probe") };

    assert_eq!(
        state(&probe().await),
        (Enforcement::DetectOnly, Some(DetectOnlyReason::BlockOff))
    );
    cell.set_detect_only(DetectOnlyReason::VerdictUnavailable);
    assert_eq!(
        state(&probe().await),
        (Enforcement::DetectOnly, Some(DetectOnlyReason::VerdictUnavailable))
    );
    cell.set_blocking();
    assert_eq!(state(&probe().await), (Enforcement::Blocking, None));
    let health = sdk_for(&fx.data, link.clone()).dashboard().await.unwrap().health;
    assert!(
        !health
            .iter()
            .any(|w| matches!(w, HealthWarning::ServiceDetectOnly { .. })),
        "{health:?}"
    );
    cell.set_detect_only(DetectOnlyReason::NoAuthSource);
    assert_eq!(
        state(&probe().await),
        (Enforcement::DetectOnly, Some(DetectOnlyReason::NoAuthSource))
    );

    // Flip as fast as possible while probing: every reply is one whole state.
    // The probes start only once the flipper has replaced the state set
    // above, so from then on the cell holds one of the two flipped states.
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (flipping_tx, flipping) = tokio::sync::oneshot::channel();
    let flipper = {
        let cell = cell.clone();
        let stop = std::sync::Arc::clone(&stop);
        std::thread::spawn(move || {
            cell.set_blocking();
            let _ = flipping_tx.send(());
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                cell.set_detect_only(DetectOnlyReason::PartialCoverage);
                cell.set_blocking();
            }
        })
    };
    tokio::time::timeout(Duration::from_secs(30), flipping)
        .await
        .expect("flipper never started")
        .unwrap();
    let mut seen = std::collections::HashSet::new();
    for _ in 0..50 {
        let got = state(&probe().await);
        assert!(
            got == (Enforcement::Blocking, None)
                || got == (Enforcement::DetectOnly, Some(DetectOnlyReason::PartialCoverage)),
            "{got:?}"
        );
        seen.insert(got);
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    flipper.join().unwrap();
    assert!(!seen.is_empty());
}

/// Length of the template reply the beacon size-checks at start, for a data
/// directory path of `path_len` bytes, a start time of `time_len` bytes and,
/// when `reason` is given, `detect_only` with that reason. The B0 fields are
/// always there, at their longest (contract A29d).
fn template_len(path_len: usize, time_len: usize, reason: Option<&str>) -> usize {
    let mut value = serde_json::json!({
        "magic": "prx-sd-status",
        "proto": 1,
        "pid": u32::MAX,
        "started_at": "t".repeat(time_len),
        "heartbeat_age_secs": u64::MAX,
        "version": env!("CARGO_PKG_VERSION"),
        "data_dir": "d".repeat(path_len),
        "watching": u32::MAX,
        "backend": "notify",
        "b0_tier": "t1_fmod_ret",
        "b0_degraded": u32::MAX,
    });
    if let Some(reason) = reason {
        let object = value.as_object_mut().unwrap();
        object.insert("enforcement".into(), serde_json::json!("detect_only"));
        object.insert("detect_only_reason".into(), serde_json::json!(reason));
    }
    serde_json::to_vec(&value).unwrap().len() + 1
}

/// A directory under `root` whose path is exactly `len` bytes long.
fn dir_of_len(root: &Path, len: usize) -> PathBuf {
    let mut path = root.to_path_buf();
    while path.as_os_str().len() < len {
        // Each step adds a separator and up to 200 bytes, leaving at least
        // two bytes for the next step.
        let left = len - path.as_os_str().len() - 1;
        let take = if left > 200 { 200.min(left - 2) } else { left };
        path.push("d".repeat(take));
    }
    assert_eq!(path.as_os_str().len(), len);
    std::fs::create_dir_all(&path).unwrap();
    path
}

/// Contract A29b C5 and A29c: the start-time size check of the reply is
/// made with `detect_only` and the longest wire reason, computed over every
/// wire value, so a later change of the cell can never push a reply over
/// 1 KiB. A data directory whose reply fits without the two fields but not
/// with them makes the start fail; one that fits with them starts.
#[tokio::test]
async fn service_beacon_template_fits_longest_enforcement() {
    use DetectOnlyReason as R;
    let fx = fixture();
    let wire: Vec<String> = [
        R::NoAuthSource,
        R::BlockOff,
        R::VerdictUnavailable,
        R::PartialCoverage,
        R::UnconfinedWorkers,
        R::DefaultProtectionOff,
        R::BaselinePending,
    ]
    .into_iter()
    .map(|reason| serde_json::to_value(reason).unwrap().as_str().unwrap().to_string())
    .collect();
    let longest = wire.iter().max_by_key(|w| w.len()).unwrap();
    // chrono writes the start time with 0, 3, 6 or 9 fractional digits.
    let (short_time, long_time) = ("2026-12-07T10:00:00Z".len(), "2026-12-07T10:00:00.123456789Z".len());

    // Shortest path whose reply with the fields cannot fit at any time...
    let too_long = (1..1024)
        .find(|&len| template_len(len, short_time, Some(longest)) > 1024)
        .unwrap();
    // ...while the reply without them fits even at the longest time.
    assert!(template_len(too_long, long_time, None) <= 1024, "no window");
    let refused = dir_of_len(&fx.root.join("refused"), too_long);
    let err = ServiceBeacon::start_at(
        &own_link(&fx.run),
        BeaconInfo::new(&refused, 1, BeaconBackend::Notify).with_enforcement(EnforcementCell::blocking()),
        Heartbeat::new(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{err}");
    assert!(!fx.run.join("status.sock").exists());

    // Longest path whose reply with the fields fits at any time: starts, and
    // answers in every state of the cell.
    let fits = (1..1024)
        .rev()
        .find(|&len| template_len(len, long_time, Some(longest)) <= 1024)
        .unwrap();
    let accepted = dir_of_len(&fx.root.join("accepted"), fits);
    let cell = EnforcementCell::blocking();
    let link = own_link(&fx.run);
    let _beacon = ServiceBeacon::start_at(
        &link,
        BeaconInfo::new(&accepted, 1, BeaconBackend::Notify).with_enforcement(cell.clone()),
        Heartbeat::new(),
    )
    .await
    .unwrap();
    let reasons = [
        R::NoAuthSource,
        R::BlockOff,
        R::VerdictUnavailable,
        R::PartialCoverage,
        R::UnconfinedWorkers,
        R::DefaultProtectionOff,
        R::BaselinePending,
    ];
    for reason in reasons {
        cell.set_detect_only(reason);
        let proof = verified(system_service(&accepted, link.clone()).await, "accepted");
        assert_eq!(proof.detect_only_reason, Some(reason));
    }
}

/// Contract A29d: the reply carries the tier and the degraded rows the
/// service's B0 cell holds at reply time; every wire tier and the high row
/// bits survive the round trip.
#[tokio::test]
async fn status_reply_carries_b0_tier_and_degraded() {
    let fx = fixture();
    let link = own_link(&fx.run);
    let b0 = B0Cell::off();
    let _beacon = ServiceBeacon::start_at(
        &link,
        BeaconInfo::new(&fx.data, 1, BeaconBackend::Fanotify)
            .with_enforcement(EnforcementCell::detect_only(DetectOnlyReason::DefaultProtectionOff))
            .with_b0(b0.clone()),
        Heartbeat::new(),
    )
    .await
    .unwrap();
    let probe = || async { verified(system_service(&fx.data, link.clone()).await, "probe") };

    let proof = probe().await;
    assert_eq!((proof.b0_tier, proof.b0_degraded), (B0Tier::Off, 0));
    assert!(!proof.b0_degraded_unknown);
    assert_eq!(proof.detect_only_reason, Some(DetectOnlyReason::DefaultProtectionOff));

    let rows = DegradedRow::TaintedRootT2.mask() | DegradedRow::OtherNamespaces.mask() | (1 << 31);
    for tier in B0Tier::WIRE {
        b0.set(tier, rows);
        let proof = probe().await;
        assert_eq!((proof.b0_tier, proof.b0_degraded), (tier, rows), "{tier:?}");
        assert!(!proof.b0_degraded_unknown);
        // Rows outside the core never add a health warning of their own.
        let health = sdk_for(&fx.data, link.clone()).dashboard().await.unwrap().health;
        assert!(
            health.contains(&HealthWarning::ServiceDetectOnly {
                reason: DetectOnlyReason::DefaultProtectionOff
            }),
            "{health:?}"
        );
    }
    assert_eq!(
        DegradedRow::from_bits(rows),
        vec![DegradedRow::TaintedRootT2, DegradedRow::OtherNamespaces]
    );
}

/// Contract A29d, lenient parse: an absent or malformed `b0_tier` is
/// `Unknown`; an absent or malformed `b0_degraded` is 0 with
/// `b0_degraded_unknown`. Neither is refused as a bad reply.
#[tokio::test]
async fn service_probe_defaults_missing_b0_to_unknown() {
    let fx = fixture();
    let cases = [
        ("absent", serde_json::json!({}), B0Tier::Unknown, 0, true),
        (
            "malformed",
            serde_json::json!({"b0_tier": 3, "b0_degraded": "x"}),
            B0Tier::Unknown,
            0,
            true,
        ),
        (
            "unknown tier",
            serde_json::json!({"b0_tier": "t0", "b0_degraded": 5}),
            B0Tier::Unknown,
            5,
            false,
        ),
        (
            "negative rows",
            serde_json::json!({"b0_tier": "t2", "b0_degraded": -1}),
            B0Tier::T2,
            0,
            true,
        ),
        (
            "rows above u32",
            serde_json::json!({"b0_tier": "off", "b0_degraded": 4_294_967_296_u64}),
            B0Tier::Off,
            0,
            true,
        ),
        (
            "well formed",
            serde_json::json!({"b0_tier": "t1_lsm", "b0_degraded": 65_536}),
            B0Tier::T1Lsm,
            65_536,
            false,
        ),
    ];
    for (name, extra, tier, rows, unknown) in cases {
        let dir = fx.root.join(name.replace(' ', "_"));
        let _server = fake_server(&dir, reply_with(&fx.data, &extra));
        let proof = verified(system_service(&fx.data, own_link(&dir)).await, name);
        assert_eq!(proof.b0_tier, tier, "{name}");
        assert_eq!(proof.b0_degraded, rows, "{name}");
        assert_eq!(proof.b0_degraded_unknown, unknown, "{name}");
    }
}

/// Contract A29b C7: with a verified service, an unreadable PID file no
/// longer fails `service_status`; the state is `NotDetected`. Without one it
/// still fails. Skipped as root, who reads a file of mode 000.
#[tokio::test]
async fn service_status_verified_ignores_unreadable_pid_file() {
    if nix::unistd::geteuid().is_root() {
        return;
    }
    let fx = fixture();
    let link = own_link(&fx.run);
    let sdk = sdk_for(&fx.data, link.clone());
    let pid_file = sdk.data_paths().pid_file.as_path().to_path_buf();
    std::fs::write(&pid_file, std::process::id().to_string()).unwrap();
    set_mode(&pid_file, 0o000);
    assert!(std::fs::read(&pid_file).is_err(), "the PID file is readable");

    let beacon = start_beacon(&link, &fx.data).await;
    let status = sdk.service_status().await.unwrap();
    assert!(matches!(status.system_service, SystemService::Verified(_)));
    assert_eq!(status.state, ServiceState::NotDetected);

    // Without the verified service the unreadable PID file is an error, as
    // before.
    drop(beacon);
    assert!(sdk.service_status().await.is_err());
    set_mode(&pid_file, 0o600);
}

#[tokio::test]
async fn health_warns_service_not_verified_for_pid_file_alone() {
    let fx = fixture();
    // No beacon at this location.
    let sdk = sdk_for(&fx.data, own_link(&fx.run));
    let pid = std::process::id();
    std::fs::write(sdk.data_paths().pid_file.as_path(), pid.to_string()).unwrap();

    let status = sdk.service_status().await.unwrap();
    assert!(matches!(status.state, ServiceState::Running { pid: p, .. } if p == pid));
    assert_eq!(status.system_service, SystemService::Absent);
    let health = sdk.dashboard().await.unwrap().health;
    assert!(
        health.contains(&HealthWarning::ServiceNotVerified { pid: Some(pid) }),
        "{health:?}"
    );
    assert!(!health.contains(&HealthWarning::ServiceNotDetected), "{health:?}");

    // An untrusted socket and no PID file: not verified, not "not detected".
    std::fs::remove_file(sdk.data_paths().pid_file.as_path()).unwrap();
    mkdir_private(&fx.run);
    set_mode(&fx.run, 0o777);
    let health = sdk.dashboard().await.unwrap().health;
    assert!(
        health.contains(&HealthWarning::ServiceNotVerified { pid: None }),
        "{health:?}"
    );
    assert!(!health.contains(&HealthWarning::ServiceNotDetected), "{health:?}");
}

#[tokio::test]
async fn health_warns_other_data_dir_for_verified_service() {
    let fx = fixture();
    let link = own_link(&fx.run);
    let _beacon = start_beacon(&link, &fx.data).await;
    let other = fx.root.join("other");
    std::fs::create_dir(&other).unwrap();

    let sdk = sdk_for(&other, link.clone());
    let dash = sdk.dashboard().await.unwrap();
    match &dash.service.system_service {
        SystemService::Verified(proof) => {
            assert!(!proof.data_dir_matches);
            assert_eq!(proof.data_dir.as_path(), fx.data);
        }
        other => panic!("expected Verified, got {other:?}"),
    }
    assert!(
        dash.health.contains(&HealthWarning::ServiceUsesOtherDataDir {
            data_dir: fx.data.clone().into(),
        }),
        "{:?}",
        dash.health
    );
    assert!(
        !dash.health.iter().any(|w| matches!(
            w,
            HealthWarning::ServiceNotVerified { .. } | HealthWarning::ServiceNotDetected
        )),
        "{:?}",
        dash.health
    );

    // The same service seen from its own data directory: no service warning,
    // whatever the PID file says.
    let own = sdk_for(&fx.data, link);
    std::fs::write(own.data_paths().pid_file.as_path(), "2000000000").unwrap();
    let health = own.dashboard().await.unwrap().health;
    assert!(
        !health.iter().any(|w| matches!(
            w,
            HealthWarning::ServiceNotDetected
                | HealthWarning::ServiceNotVerified { .. }
                | HealthWarning::ServiceUsesOtherDataDir { .. }
                | HealthWarning::StalePidFile { .. }
        )),
        "{health:?}"
    );
}

/// Contract A29a: once the source's stamp is dropped, the beacon reports
/// `u64::MAX` and the probe says `Stalled`, however fresh the loop stamp is.
#[tokio::test]
async fn heartbeat_reports_dead_source_as_stalled() {
    let fx = fixture();
    let link = own_link(&fx.run);
    let (stamp, source) = prx_sd_realtime::liveness::source_liveness(false);
    let heartbeat = Heartbeat::with_source(source);
    let _beacon = ServiceBeacon::start_at(
        &link,
        BeaconInfo::new(&fx.data, 1, BeaconBackend::Notify),
        heartbeat.clone(),
    )
    .await
    .unwrap();
    assert!(matches!(
        system_service(&fx.data, link.clone()).await,
        SystemService::Verified(_)
    ));

    drop(stamp);
    heartbeat.stamp();
    assert_eq!(
        system_service(&fx.data, link.clone()).await,
        untrusted(ServiceProofFailure::Stalled)
    );
    let mut stream = UnixStream::connect(link.socket_path()).await.unwrap();
    stream.write_all(REQUEST).await.unwrap();
    let bytes = read_all(&mut stream, Duration::from_secs(2)).await;
    let reply: serde_json::Value = serde_json::from_slice(bytes.strip_suffix(b"\n").unwrap()).unwrap();
    assert_eq!(reply.get("heartbeat_age_secs"), Some(&serde_json::json!(u64::MAX)));
}

/// Contract A29a: a verified service for this data directory that watches
/// nothing gets `ServiceWatchesNothing`, so the health is not empty.
#[tokio::test]
async fn health_warns_service_watches_nothing() {
    let fx = fixture();
    let link = own_link(&fx.run);
    let _beacon = ServiceBeacon::start_at(
        &link,
        BeaconInfo::new(&fx.data, 0, BeaconBackend::Ebpf),
        Heartbeat::new(),
    )
    .await
    .unwrap();
    let dash = sdk_for(&fx.data, link).dashboard().await.unwrap();
    match &dash.service.system_service {
        SystemService::Verified(proof) => {
            assert!(proof.data_dir_matches);
            assert_eq!(proof.watching, 0);
        }
        other => panic!("expected Verified, got {other:?}"),
    }
    assert_ne!(dash.health, Vec::new());
    assert!(
        dash.health.contains(&HealthWarning::ServiceWatchesNothing),
        "{:?}",
        dash.health
    );
    assert!(
        !dash.health.iter().any(|w| matches!(
            w,
            HealthWarning::ServiceNotVerified { .. }
                | HealthWarning::ServiceNotDetected
                | HealthWarning::ServiceUsesOtherDataDir { .. }
        )),
        "{:?}",
        dash.health
    );
}

/// Set in the child that probes as `nobody`; holds the data directory.
#[cfg(target_os = "linux")]
const CHILD_ENV: &str = "PRXSD_BEACON_PROBE_CHILD";

/// Kills and reaps a child process on every exit path, so that a failing
/// assertion never leaves `sd` running (and holding the output pipe open).
#[cfg(target_os = "linux")]
struct Reaped(std::process::Child);

#[cfg(target_os = "linux")]
impl Drop for Reaped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Wait for the child to exit, at most `limit`.
#[cfg(target_os = "linux")]
fn wait_with_deadline(child: &mut Reaped, limit: Duration, what: &str) -> std::process::ExitStatus {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            return status;
        }
        assert!(Instant::now() < deadline, "{what} did not exit within {limit:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The last lines of a log file, for failure messages.
#[cfg(target_os = "linux")]
fn log_tail(path: &Path) -> String {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    lines
        .iter()
        .skip(lines.len().saturating_sub(40))
        .copied()
        .collect::<Vec<_>>()
        .join("\n")
}

/// Root container only.
///
/// The real `sd monitor` as root on a temporary data
/// directory, then the probe of the system location as root and, through
/// `setpriv`, as `nobody`; finally SIGTERM, which must take the shutdown
/// path and remove the socket.
///
/// Prerequisites:
/// - a Linux container run as root (`podman run --rm --user 0:0`), with the
///   worktree read-only and the target directory and `TMPDIR` inside the
///   container; `--cap-add SYS_ADMIN` lets `sd monitor` use fanotify, without
///   it the monitor falls back to notify (both are accepted);
/// - nothing else serving `/run/prx-sd/status.sock`;
/// - the `sd` binary: `PRXSD_SD_BIN`, or `debug/sd` in the target directory
///   (`cargo build -p sd` first);
/// - `setpriv` (util-linux) on `PATH`;
/// - the test binary, its directories and `TMPDIR` readable and searchable by
///   `nobody` (uid and gid 65534), since the second probe re-runs this test
///   binary as `nobody`.
///
/// Every wait has a deadline and `sd` is killed on every exit path; its
/// stderr goes to `sd.log` in the temporary directory and is quoted in
/// failure messages.
#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "needs root and the sd binary: run in the root container"]
async fn root_beacon_verified_for_root_and_nobody() {
    use std::io::Write as _;

    if let Some(data) = std::env::var_os(CHILD_ENV) {
        // The child: probe as whoever this is and report.
        let found = system_service(Path::new(&data), ServiceLink::system()).await;
        let mut out = std::io::stdout().lock();
        writeln!(out, "SYSTEM_SERVICE={}", serde_json::to_string(&found).unwrap()).unwrap();
        out.flush().unwrap();
        return;
    }
    assert!(nix::unistd::geteuid().is_root(), "run as root");
    let socket = ServiceLink::system().socket_path();
    assert!(!socket.exists(), "{} already exists", socket.display());

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    set_mode(&root, 0o755);
    let data = root.join("data");
    let watched = root.join("watched");
    for dir in [&data, &watched] {
        std::fs::create_dir(dir).unwrap();
        set_mode(dir, 0o755);
    }
    let log = root.join("sd.log");

    let mut sd = Reaped(
        std::process::Command::new(sd_binary())
            .arg("--data-dir")
            .arg(&data)
            .args(["--log-level", "info", "monitor"])
            .arg(&watched)
            // No fanotify marks: the test checks only the beacon, and an
            // exec-permission mark would cover the whole TMPDIR file system.
            .args(["--backend", "notify"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::fs::File::create(&log).unwrap())
            .spawn()
            .unwrap(),
    );
    let sd_pid = sd.0.id();

    let deadline = Instant::now() + Duration::from_secs(120);
    let as_root = loop {
        let found = system_service(&data, ServiceLink::system()).await;
        if matches!(found, SystemService::Verified(_)) || Instant::now() > deadline {
            break found;
        }
        if let Some(status) = sd.0.try_wait().unwrap() {
            panic!("sd exited early with {status:?}:\n{}", log_tail(&log));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let check = |found: &SystemService, who: &str| match found {
        SystemService::Verified(proof) => {
            assert_eq!(proof.pid, sd_pid, "{who}");
            assert_eq!(proof.data_dir.as_path(), data, "{who}");
            assert!(proof.data_dir_matches, "{who}");
            // Until P010 L2, no back end blocks (A29b C6): notify reports no
            // authorisation source, fanotify without --block blocking off.
            assert_eq!(proof.enforcement, Enforcement::DetectOnly, "{who}");
            let expected = if proof.backend == "fanotify" {
                DetectOnlyReason::BlockOff
            } else {
                DetectOnlyReason::NoAuthSource
            };
            assert_eq!(proof.detect_only_reason, Some(expected), "{who}: {proof:?}");
        }
        other => panic!("{who}: expected Verified, got {other:?}\n{}", log_tail(&log)),
    };
    check(&as_root, "root");

    let child_out = root.join("nobody.out");
    let mut child = Reaped(
        std::process::Command::new("setpriv")
            .args(["--reuid", "65534", "--regid", "65534", "--clear-groups"])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "root_beacon_verified_for_root_and_nobody",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, &data)
            .stdin(std::process::Stdio::null())
            .stdout(std::fs::File::create(&child_out).unwrap())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let status = wait_with_deadline(&mut child, Duration::from_secs(60), "the nobody probe");
    let stdout = std::fs::read_to_string(&child_out).unwrap_or_default();
    let line = stdout
        .lines()
        // libtest may print "test <name> ... " on the same line first.
        .find_map(|l| l.split_once("SYSTEM_SERVICE=").map(|(_, report)| report))
        .unwrap_or_else(|| panic!("no report from the nobody probe ({status:?}): {stdout}"));
    let as_nobody: SystemService = serde_json::from_str(line).unwrap();
    check(&as_nobody, "nobody");

    // SIGTERM, as a service manager stops the service, takes the shutdown
    // path and removes the socket.
    let pid = nix::unistd::Pid::from_raw(i32::try_from(sd_pid).unwrap());
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).unwrap();
    let status = wait_with_deadline(&mut sd, Duration::from_secs(30), "sd after SIGTERM");
    assert!(status.success(), "{status:?}\n{}", log_tail(&log));
    assert!(!socket.exists(), "the socket survived SIGTERM");
}

#[cfg(target_os = "linux")]
fn sd_binary() -> PathBuf {
    if let Some(path) = std::env::var_os("PRXSD_SD_BIN") {
        return PathBuf::from(path);
    }
    let target = std::env::var_os("CARGO_TARGET_DIR").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"),
        PathBuf::from,
    );
    let path = target.join("debug/sd");
    assert!(
        path.exists(),
        "no sd binary at {}: build it or set PRXSD_SD_BIN",
        path.display()
    );
    path
}
