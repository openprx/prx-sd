//! Notices for the people whose programs default protection acted on
//! (design 5.1, B0-L7 first slice: notification only, no prompts).
//!
//! The service appends one JSON line per notice to
//! `/run/prx-sd/notices/<uid>.jsonl`, owned by root and readable by the
//! user's primary group only; `sd agent`, running in the user's session,
//! shows new lines as desktop notifications. A governed process of that
//! user can read its notices but cannot write one, so it cannot forge a
//! security message.

use std::collections::HashMap;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};
use serde::{Deserialize, Serialize};

/// The directory of the notice files.
pub const DIR: &str = "/run/prx-sd/notices";
/// A notice file is rotated (to `<uid>.jsonl.1`) past this size.
const MAX_FILE: u64 = 256 << 10;
/// One notice per user, kind, tree and rule in this window.
const QUIET: Duration = Duration::from_secs(60);
/// Entries the rate limiter keeps.
const KEYS_MAX: usize = 4096;

/// What default protection did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// An open by a governed program was refused.
    Refused,
    /// A governed program was stopped.
    Stopped,
    /// A change was undone.
    Reverted,
    /// Files a stopped program changed were put back.
    Restored,
}

/// One notice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notice {
    pub at_ms: i64,
    pub kind: Kind,
    /// The program, as a path (empty when unknown).
    #[serde(default)]
    pub program: String,
    /// The object, as a path (empty when none).
    #[serde(default)]
    pub path: String,
    /// The rule (`A1` to `A6`) or the stop cause (`rule_m`, `persistence`, ...).
    #[serde(default)]
    pub rule: String,
    /// How many files (restores).
    #[serde(default)]
    pub count: u64,
    /// The process tree.
    #[serde(default)]
    pub tree: u64,
}

impl Notice {
    pub fn new(kind: Kind, tree: u64) -> Self {
        Self {
            at_ms: chrono::Utc::now().timestamp_millis(),
            kind,
            program: String::new(),
            path: String::new(),
            rule: String::new(),
            count: 0,
            tree,
        }
    }

    #[must_use]
    pub fn program(mut self, p: &Path) -> Self {
        p.display().to_string().clone_into(&mut self.program);
        self
    }

    #[must_use]
    pub fn path(mut self, p: &Path) -> Self {
        p.display().to_string().clone_into(&mut self.path);
        self
    }

    #[must_use]
    pub fn rule(mut self, r: &str) -> Self {
        r.clone_into(&mut self.rule);
        self
    }

    #[must_use]
    pub const fn count(mut self, n: u64) -> Self {
        self.count = n;
        self
    }

    /// Title and body of the desktop notification (plain text).
    pub fn text(&self) -> (String, String) {
        let prog = if self.program.is_empty() {
            "A program".to_owned()
        } else {
            self.program.clone()
        };
        match self.kind {
            Kind::Refused => {
                let what = match self.rule.as_str() {
                    "A1" => "read your passwords, keys or other secrets",
                    "A2" => "change your backups or a disk",
                    "A3" => "make itself start automatically",
                    "A5" => "change the kernel or its settings",
                    "A6" => "change a security tool",
                    "SVC" => "talk to a protected system service",
                    _ => "access a protected file",
                };
                let at = if self.path.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", self.path)
                };
                let allow = if self.program.is_empty() {
                    String::new()
                } else {
                    format!(" If you trust this program: sudo sd trust allow {}", self.program)
                };
                (
                    "PRX-SD blocked a program".to_owned(),
                    format!("{prog} tried to {what}{at}.{allow}"),
                )
            }
            Kind::Stopped => {
                let why = match self.rule.as_str() {
                    "rule_m" => "it was destroying files",
                    "persistence" => "it tried to install itself to run at start-up",
                    "rule_k" => "it tried to take over another program",
                    _ => "it broke a protection rule",
                };
                (
                    "PRX-SD stopped a program".to_owned(),
                    format!(
                        "{prog} was stopped: {why}. Its changes can be undone with: sudo sd recover --tree {}",
                        self.tree
                    ),
                )
            }
            Kind::Reverted => (
                "PRX-SD undid a change".to_owned(),
                format!("{prog} changed {}; the earlier version is back.", self.path),
            ),
            Kind::Restored => (
                "PRX-SD restored your files".to_owned(),
                format!("{} file(s) changed by {prog} were put back.", self.count),
            ),
        }
    }
}

/// The notice file of `uid` in `dir`.
pub fn file_of(dir: &Path, uid: u32) -> PathBuf {
    dir.join(format!("{uid}.jsonl"))
}

/// Rate limit: whether a notice for `key` may go out now.
#[derive(Default)]
struct Limiter {
    last: HashMap<(u32, Kind, u64, String), Instant>,
}

impl Limiter {
    fn allow(&mut self, key: (u32, Kind, u64, String), now: Instant) -> bool {
        if self.last.len() >= KEYS_MAX {
            self.last.retain(|_, t| now.duration_since(*t) < QUIET);
            if self.last.len() >= KEYS_MAX {
                self.last.clear();
            }
        }
        match self.last.get(&key) {
            Some(t) if now.duration_since(*t) < QUIET => false,
            _ => {
                self.last.insert(key, now);
                true
            }
        }
    }
}

static LIMITER: std::sync::LazyLock<parking_lot::Mutex<Limiter>> =
    std::sync::LazyLock::new(|| parking_lot::Mutex::new(Limiter::default()));

/// Posts a notice for `uid` (best effort; at most one per user, kind, tree
/// and rule a minute).
pub fn post(uid: u32, n: &Notice) {
    let key = (uid, n.kind, n.tree, n.rule.clone());
    if !LIMITER.lock().allow(key, Instant::now()) {
        return;
    }
    if let Err(e) = append(Path::new(DIR), uid, n, gid_of(uid)) {
        tracing::debug!(uid, "notice not written: {e:#}");
    }
}

/// The primary gid of `uid` from `/etc/passwd`.
fn gid_of(uid: u32) -> Option<u32> {
    let text = std::fs::read_to_string("/etc/passwd").ok()?;
    gid_in(&text, uid)
}

fn gid_in(passwd: &str, uid: u32) -> Option<u32> {
    passwd.lines().find_map(|l| {
        let mut f = l.split(':');
        let (_, _, u, g) = (f.next()?, f.next()?, f.next()?, f.next()?);
        (u.parse::<u32>().ok()? == uid).then(|| g.parse().ok()).flatten()
    })
}

/// Makes `dir` (0711, root-owned when sd is root) and refuses one that is
/// a link, not a directory, or writable by others.
fn ensure_dir(dir: &Path) -> Result<()> {
    if let Some(parent) = dir.parent()
        && !parent.exists()
    {
        std::fs::DirBuilder::new().mode(0o755).recursive(true).create(parent)?;
    }
    match std::fs::DirBuilder::new().mode(0o711).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e).context("create the notice directory"),
    }
    let md = std::fs::symlink_metadata(dir)?;
    if !md.is_dir() || md.uid() != prx_sd_safefs::fsat::effective_uid() || md.mode() & 0o022 != 0 {
        bail!("{} is not a directory of sd's own", dir.display());
    }
    Ok(())
}

/// Appends `n` to the notice file of `uid` in `dir`: created 0640 with the
/// group `gid` (no group: 0600), rotated past [`MAX_FILE`].
fn append(dir: &Path, uid: u32, n: &Notice, gid: Option<u32>) -> Result<()> {
    ensure_dir(dir)?;
    let path = file_of(dir, uid);
    if let Ok(md) = std::fs::symlink_metadata(&path) {
        if !md.is_file() {
            bail!("{} is not a regular file", path.display());
        }
        if md.len() > MAX_FILE {
            std::fs::rename(&path, path.with_extension("jsonl.1")).context("rotate")?;
        }
    }
    let created = !path.exists();
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .mode(if gid.is_some() { 0o640 } else { 0o600 })
        .open(&path)
        .context("open the notice file")?;
    if created {
        if let Some(g) = gid {
            std::os::unix::fs::fchown(&f, None, Some(g)).context("give the file to the user's group")?;
        }
        f.set_permissions(std::fs::Permissions::from_mode(if gid.is_some() {
            0o640
        } else {
            0o600
        }))?;
    }
    let line = serde_json::to_string(n)? + "\n";
    f.write_all(line.as_bytes()).context("write the notice")?;
    Ok(())
}

/// The notices in `text` (one JSON object per line; others skipped).
pub fn parse(text: &str) -> Vec<Notice> {
    text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn notices_round_trip_and_read_as_plain_text() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("notices");
        let n = Notice::new(Kind::Refused, 7)
            .program(Path::new("/home/a/Downloads/tool"))
            .path(Path::new("/home/a/.ssh/id_ed25519"))
            .rule("A1");
        append(&dir, 1000, &n, None).unwrap();
        let s = Notice::new(Kind::Stopped, 7).rule("rule_m");
        append(&dir, 1000, &s, None).unwrap();
        let file = file_of(&dir, 1000);
        assert_eq!(std::fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o711);
        let back = parse(&std::fs::read_to_string(&file).unwrap());
        assert_eq!(back, vec![n.clone(), s.clone()]);
        let (title, body) = n.text();
        assert_eq!(title, "PRX-SD blocked a program");
        assert!(body.contains("passwords, keys or other secrets"));
        assert!(body.ends_with("sudo sd trust allow /home/a/Downloads/tool"));
        assert!(s.text().1.contains("sudo sd recover --tree 7"));
        let bare = Notice::new(Kind::Refused, 1).rule("A6").text().1;
        assert_eq!(bare, "A program tried to change a security tool.");
    }

    #[test]
    fn a_large_notice_file_is_rotated() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("notices");
        ensure_dir(&dir).unwrap();
        let file = file_of(&dir, 5);
        std::fs::write(&file, vec![b'x'; usize::try_from(MAX_FILE).unwrap() + 1]).unwrap();
        append(&dir, 5, &Notice::new(Kind::Reverted, 1), None).unwrap();
        assert_eq!(parse(&std::fs::read_to_string(&file).unwrap()).len(), 1);
        assert!(file.with_extension("jsonl.1").exists());
    }

    #[test]
    fn a_link_in_place_of_the_file_is_refused() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("notices");
        ensure_dir(&dir).unwrap();
        std::os::unix::fs::symlink(t.path().join("elsewhere"), file_of(&dir, 9)).unwrap();
        assert!(append(&dir, 9, &Notice::new(Kind::Refused, 1), None).is_err());
        assert!(!t.path().join("elsewhere").exists());
    }

    #[test]
    fn the_same_notice_goes_out_once_a_minute() {
        let mut l = Limiter::default();
        let now = Instant::now();
        let k = (1000, Kind::Refused, 3, "A1".to_owned());
        assert!(l.allow(k.clone(), now));
        assert!(!l.allow(k.clone(), now + Duration::from_secs(10)));
        assert!(l.allow((1000, Kind::Refused, 4, "A1".to_owned()), now));
        assert!(l.allow(k, now + QUIET));
    }

    #[test]
    fn the_primary_group_comes_from_passwd() {
        let p = "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:100::/home/bob:/bin/sh\n";
        assert_eq!(gid_in(p, 1001), Some(100));
        assert_eq!(gid_in(p, 0), Some(0));
        assert_eq!(gid_in(p, 1002), None);
    }
}
