//! B0-L5 group B: the permission group holds opens of other processes and
//! answers them by the policy (quick on the reader, decide on the pool);
//! the FID notification group reports names and objects of creations,
//! moves, deletions and closes after writing.
//!
//! Root only (fanotify filesystem marks), so every test is ignored and runs
//! in the rootful lane on qa-vm:
//!
//! ```text
//! cargo test -p prx-sd-realtime --test b0_groupb -- --ignored --test-threads=1
//! ```
//!
//! Inert: `cat` and `sh` on files the test writes on a tmpfs it mounts
//! itself; the marks cover only that tmpfs. Each test holds a 60 s
//! watchdog that aborts the test process, which closes its fanotify groups
//! and so answers every open still held.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::print_stderr)]

use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use prx_sd_realtime::groupb::{ChangeKind, HeldOpen, NotifyGroup, OpenAnswer, OpenPolicy, PermGroup};

struct Scratch {
    dir: PathBuf,
    mounted: bool,
    _tmp: tempfile::TempDir,
}

/// Aborts the process after 60 s unless dropped first.
struct Watchdog(Arc<std::sync::atomic::AtomicBool>);

impl Watchdog {
    fn arm() -> Self {
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let d = Arc::clone(&done);
        std::thread::spawn(move || {
            let until = Instant::now() + Duration::from_secs(60);
            while Instant::now() < until {
                if d.load(Ordering::Acquire) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            eprintln!("WATCHDOG: test ran past 60 s, aborting");
            std::process::abort();
        });
        Self(done)
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

impl Scratch {
    fn tmpfs() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("fs");
        std::fs::create_dir(&dir).unwrap();
        let ok = Command::new("mount")
            .args(["-t", "tmpfs", "-o", "size=16m", "tmpfs"])
            .arg(&dir)
            .status()
            .is_ok_and(|s| s.success());
        assert!(ok, "mount a tmpfs (root needed)");
        Self {
            dir,
            mounted: true,
            _tmp: tmp,
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if self.mounted {
            let _ = Command::new("umount").arg("-l").arg(&self.dir).status();
        }
    }
}

fn path_of(open: &HeldOpen) -> PathBuf {
    std::fs::read_link(format!("/proc/self/fd/{}", open.file.as_raw_fd())).unwrap_or_default()
}

struct NamePolicy {
    decided: AtomicUsize,
}

impl OpenPolicy for NamePolicy {
    fn quick(&self, open: &HeldOpen) -> Option<OpenAnswer> {
        let p = path_of(open);
        let name = p.file_name().map_or_default(|n| n.to_string_lossy().into_owned());
        if name.starts_with("pool-") {
            None
        } else if name.ends_with("deny.txt") {
            Some(OpenAnswer::Deny)
        } else {
            Some(OpenAnswer::Allow)
        }
    }

    fn decide(&self, open: &HeldOpen) -> OpenAnswer {
        self.decided.fetch_add(1, Ordering::Relaxed);
        if path_of(open).to_string_lossy().ends_with("deny.txt") {
            OpenAnswer::Deny
        } else {
            OpenAnswer::Allow
        }
    }
}

fn cat(path: &Path) -> bool {
    Command::new("cat")
        .arg(path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[test]
#[ignore = "root only: fanotify filesystem marks; run in the rootful container"]
fn held_opens_are_answered_by_the_policy() {
    let _w = Watchdog::arm();
    let s = Scratch::tmpfs();
    for name in ["a-allow.txt", "a-deny.txt", "pool-allow.txt", "pool-deny.txt"] {
        std::fs::write(s.dir.join(name), b"x").unwrap();
    }
    let policy = Arc::new(NamePolicy {
        decided: AtomicUsize::new(0),
    });
    let mut g = PermGroup::start(Arc::clone(&policy) as Arc<dyn OpenPolicy>, 2).unwrap();
    g.mark_filesystem(&s.dir).unwrap();

    assert!(cat(&s.dir.join("a-allow.txt")), "quick allow");
    assert!(!cat(&s.dir.join("a-deny.txt")), "quick deny");
    assert!(cat(&s.dir.join("pool-allow.txt")), "pool allow");
    assert!(!cat(&s.dir.join("pool-deny.txt")), "pool deny");
    assert_eq!(policy.decided.load(Ordering::Relaxed), 2);
    // The service's own opens are never held.
    assert_eq!(std::fs::read(s.dir.join("a-deny.txt")).unwrap(), b"x");
    assert!(!g.liveness().is_dead());
    g.stop();
    drop(g);
    // Closed group: nothing is held any more.
    assert!(cat(&s.dir.join("a-deny.txt")));
}

#[test]
#[ignore = "root only: fanotify filesystem marks; run in the rootful container"]
fn changes_carry_names_and_objects() {
    let _w = Watchdog::arm();
    let (mut g, rx) = NotifyGroup::start().unwrap();
    let s = Scratch::tmpfs();
    g.mark_filesystem(&s.dir).unwrap();
    let ok = Command::new("sh")
        .arg("-c")
        .arg("echo one > a.txt && mv a.txt b.txt && rm b.txt && mkdir d && rmdir d")
        .current_dir(&s.dir)
        .status()
        .unwrap()
        .success();
    assert!(ok);
    let mut seen: Vec<(ChangeKind, String, bool)> = Vec::new();
    let mut dirs: Vec<(ChangeKind, String)> = Vec::new();
    let until = Instant::now() + Duration::from_secs(3);
    while Instant::now() < until {
        let Ok(c) = rx.recv_timeout(Duration::from_millis(100)) else {
            continue;
        };
        let name = c.name.as_ref().map_or_default(|n| n.to_string_lossy().into_owned());
        if c.is_dir {
            dirs.push((c.kind, name.clone()));
        }
        seen.push((c.kind, name, c.obj.is_some() || c.dir.is_some()));
    }
    let has = |k: ChangeKind, n: &str| seen.iter().any(|(kk, nn, _)| *kk == k && nn == n);
    assert!(has(ChangeKind::Create, "a.txt"), "{seen:?}");
    assert!(has(ChangeKind::MovedFrom, "a.txt"), "{seen:?}");
    assert!(has(ChangeKind::MovedTo, "b.txt"), "{seen:?}");
    assert!(has(ChangeKind::Delete, "b.txt"), "{seen:?}");
    assert!(
        seen.iter().any(|(k, _, h)| *k == ChangeKind::CloseWrite && *h),
        "{seen:?}"
    );
    assert!(
        seen.iter().all(|(_, _, h)| *h),
        "every change carries a handle: {seen:?}"
    );
    assert!(dirs.contains(&(ChangeKind::Create, "d".to_owned())), "{dirs:?}");
    assert!(dirs.contains(&(ChangeKind::Delete, "d".to_owned())), "{dirs:?}");
    assert!(
        dirs.iter().all(|(_, n)| n == "d"),
        "only the directory is a directory: {dirs:?}"
    );
    assert_eq!(g.dropped(), 0);
    g.stop();
}
