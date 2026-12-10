//! `sd monitor --backend fanotify` end to end (P010 batch L1).
//!
//! One post
//! scan per write and none while idle (no self-loop), and a close-write of
//! a malicious file quarantined under the automatic-action gate with
//! `--block`.
//!
//! Root only and Linux only: run in the disposable VM lane with
//! `cargo test -p sd --test root_fanotify_parity -- --ignored`. Inert data
//! only (the EICAR test string and a plain text sample). The marks cover a
//! whole superblock, with program-start permission events, so each test
//! watches a tmpfs it mounted itself ([`support::DedicatedFs`]). The tests
//! start one `sd` each and share the status socket path, so they take a
//! process-wide lock and stop `sd` with SIGTERM, which removes the socket.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "../../realtime/tests/support/mod.rs"]
mod support;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
/// Satisfies `PUA_Remote_Admin_Tool` (low): Suspicious, below the gate.
const PUA_SAMPLE: &[u8] = b"MZ TeamViewer launcher, silent install, CreateService";

fn wait_until(limit: Duration, mut ready: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if ready() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    ready()
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

/// A watched directory and a trusted data directory with the built-in
/// EICAR and PUA rules, on the marked tmpfs; output files outside it.
struct Setup {
    _fs: support::DedicatedFs,
    data: PathBuf,
    watched: PathBuf,
    _out_dir: tempfile::TempDir,
    stdout: PathBuf,
    stderr: PathBuf,
}

impl Setup {
    fn new() -> Self {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        assert_eq!(fs::metadata("/proc/self").unwrap().uid(), 0, "run as root");
        let marked = support::DedicatedFs::new();
        let root = marked.path().to_path_buf();
        let data = root.join("data");
        let watched = root.join("watched");
        fs::create_dir(&watched).unwrap();
        support::refuse_shared_fs(&watched);
        for dir in ["signatures", "yara", "quarantine"] {
            fs::create_dir_all(data.join(dir)).unwrap();
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "test fixture: creates an empty database in a private temporary data directory"
        )]
        let _db = prx_sd_signatures::SignatureDatabase::open(&data.join("signatures")).unwrap();
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../signatures-db/yara");
        for rel in ["test/eicar.yar", "pua/potentially_unwanted.yar"] {
            let dest = data.join("yara").join(rel);
            fs::create_dir_all(dest.parent().unwrap()).unwrap();
            fs::copy(src.join(rel), &dest).unwrap();
            // The loader does not load a rule file writable by group or others.
            fs::set_permissions(&dest, fs::Permissions::from_mode(0o644)).unwrap();
        }
        fs::write(data.join("config.json"), b"{}").unwrap();
        // Output lives outside the marked tmpfs.
        let out_dir = tempfile::Builder::new().tempdir_in("/var/tmp").unwrap();
        let stdout = out_dir.path().join("sd.out");
        let stderr = out_dir.path().join("sd.err");
        Self {
            _fs: marked,
            data,
            watched,
            _out_dir: out_dir,
            stdout,
            stderr,
        }
    }

    /// Start `sd monitor --backend fanotify` on the watched directory and
    /// wait until it watches.
    fn start(&self, block: bool) -> Monitor {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sd"));
        cmd.arg("--data-dir")
            .arg(&self.data)
            .args(["--log-level", "info", "monitor"])
            .arg(&self.watched)
            .args(["--backend", "fanotify"]);
        if block {
            cmd.arg("--block");
        }
        let child = cmd
            .env("NO_COLOR", "1")
            .env("PRX_SD_LOG_PATHS", "1")
            .stdin(Stdio::null())
            .stdout(fs::File::create(&self.stdout).unwrap())
            .stderr(fs::File::create(&self.stderr).unwrap())
            .spawn()
            .unwrap();
        let mut monitor = Monitor(Some(child));
        assert!(
            wait_until(Duration::from_secs(120), || read(&self.stdout)
                .contains("Monitoring active")
                || monitor.exited()),
            "sd did not start:\n{}",
            read(&self.stderr)
        );
        assert!(!monitor.exited(), "sd exited early:\n{}", read(&self.stderr));
        monitor
    }

    /// Post-scan lines of the monitor that name `path`.
    fn scans_of(&self, path: &Path) -> usize {
        let needle = path.display().to_string();
        read(&self.stdout)
            .lines()
            .filter(|l| l.contains("[FANOTIFY]") && l.contains(&needle))
            .count()
    }

    fn all_scans(&self) -> usize {
        read(&self.stdout).lines().filter(|l| l.contains("[FANOTIFY]")).count()
    }
}

/// A running `sd`; stopped with SIGTERM (the shutdown path removes the
/// status socket), killed only if it does not stop.
struct Monitor(Option<Child>);

impl Monitor {
    fn exited(&mut self) -> bool {
        self.0.as_mut().is_none_or(|c| c.try_wait().unwrap().is_some())
    }

    fn stop(&mut self) {
        let Some(mut child) = self.0.take() else {
            return;
        };
        let _ = Command::new("kill").args(["-TERM", &child.id().to_string()]).status();
        if !wait_until(Duration::from_secs(10), || child.try_wait().unwrap().is_some()) {
            let _ = child.kill();
        }
        let _ = child.wait();
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.stop();
    }
}

#[test]
#[ignore = "root only: fanotify permission marks; run in the VM lane"]
fn fanotify_close_write_malicious_is_quarantined_under_gate() {
    let _serial = SERIAL.blocking_lock();
    let setup = Setup::new();

    // --block: the malicious write is quarantined, the suspicious one stays.
    let mut monitor = setup.start(true);
    let eicar = setup.watched.join("eicar.com");
    let pua = setup.watched.join("remote_admin.bin");
    fs::write(&pua, PUA_SAMPLE).unwrap();
    fs::write(&eicar, EICAR).unwrap();
    assert!(
        wait_until(Duration::from_secs(10), || !eicar.exists()),
        "EICAR was not quarantined:\n{}\n{}",
        read(&setup.stdout),
        read(&setup.stderr)
    );
    assert!(
        wait_until(Duration::from_secs(10), || setup.scans_of(&pua) >= 1),
        "the suspicious file was not scanned:\n{}",
        read(&setup.stdout)
    );
    assert!(pua.exists(), "a suspicious result was acted on");
    assert!(
        read(&setup.stderr).contains("threat quarantined"),
        "{}",
        read(&setup.stderr)
    );
    monitor.stop();
    let vault = prx_sd_quarantine::Quarantine::new(setup.data.join("quarantine")).unwrap();
    assert_eq!(vault.list().unwrap().len(), 1, "exactly the EICAR file is in the vault");

    // Without --block: scanned and reported, left in place.
    let mut monitor = setup.start(false);
    let eicar2 = setup.watched.join("eicar2.com");
    fs::write(&eicar2, EICAR).unwrap();
    assert!(
        wait_until(Duration::from_secs(10), || setup.scans_of(&eicar2) >= 1),
        "EICAR was not scanned without --block:\n{}",
        read(&setup.stdout)
    );
    assert!(read(&setup.stdout).contains("MALICIOUS"), "{}", read(&setup.stdout));
    std::thread::sleep(Duration::from_secs(1));
    assert!(eicar2.exists(), "a file was acted on without --block");
    monitor.stop();
}

/// EICAR written once and read 1000 times gives exactly one post scan.
///
/// L0 amendment L1-A1 11.2: the reads come from another process, and no written
/// or started file was dropped from the event channel (`post_dropped=0` at
/// stop).
#[test]
#[ignore = "root only: fanotify permission marks; run in the VM lane"]
fn reads_are_not_scanned_and_writes_are_scanned_once() {
    let _serial = SERIAL.blocking_lock();
    let setup = Setup::new();
    let mut monitor = setup.start(false);
    let eicar = setup.watched.join("read-often.com");
    fs::write(&eicar, EICAR).unwrap();
    assert!(
        wait_until(Duration::from_secs(10), || setup.scans_of(&eicar) >= 1),
        "no scan of the write:\n{}",
        read(&setup.stdout)
    );
    let status = Command::new("/bin/sh")
        .args([
            "-c",
            "i=0; while [ $i -lt 1000 ]; do cat \"$0\" > /dev/null || exit 1; i=$((i+1)); done",
        ])
        .arg(&eicar)
        .status()
        .unwrap();
    assert!(status.success(), "the reads failed");
    std::thread::sleep(Duration::from_secs(5));
    assert_eq!(
        setup.scans_of(&eicar),
        1,
        "reads were scanned, or the write more than once:\n{}",
        read(&setup.stdout)
    );
    monitor.stop();
    let out = read(&setup.stdout);
    assert!(
        out.contains("post_dropped=0"),
        "events were dropped or no stop line:\n{out}"
    );
}

/// L1 acceptance: EICAR written once gives exactly one post scan; the
/// service's own scan and quarantine work raise none.
#[test]
#[ignore = "root only: fanotify permission marks; run in the VM lane"]
fn root_sd_monitor_eicar_write_scanned_once() {
    let _serial = SERIAL.blocking_lock();
    let setup = Setup::new();
    for block in [false, true] {
        let mut monitor = setup.start(block);
        let eicar = setup.watched.join(format!("once-{block}.com"));
        fs::write(&eicar, EICAR).unwrap();
        assert!(
            wait_until(Duration::from_secs(10), || setup.scans_of(&eicar) >= 1),
            "no scan of the write (block={block}):\n{}",
            read(&setup.stdout)
        );
        std::thread::sleep(Duration::from_secs(10));
        assert_eq!(
            setup.scans_of(&eicar),
            1,
            "not exactly one scan per write (block={block}):\n{}",
            read(&setup.stdout)
        );
        monitor.stop();
    }
}

/// L1 acceptance: a 60 s idle run scans nothing.
#[test]
#[ignore = "root only: fanotify permission marks; run in the VM lane"]
fn root_sd_monitor_idle_run_scans_nothing() {
    let _serial = SERIAL.blocking_lock();
    let setup = Setup::new();
    fs::write(setup.watched.join("present.txt"), b"inert, written before the start").unwrap();
    let mut monitor = setup.start(true);
    std::thread::sleep(Duration::from_secs(60));
    assert!(!monitor.exited(), "sd exited:\n{}", read(&setup.stderr));
    assert_eq!(setup.all_scans(), 0, "scans while idle:\n{}", read(&setup.stdout));
    monitor.stop();
}
