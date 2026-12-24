//! `sd agent`: the per-user side of default protection's notices (design
//! 5.1, B0-L7 first slice). It runs in the user's session (the autostart
//! entry `/etc/xdg/autostart/prx-sd-agent.desktop`), reads the user's
//! notice file that the service writes, and shows each new notice as a
//! desktop notification. `--list` prints the recent notices instead.
//!
//! A refusal of a named program carries a button: it asks for an
//! administrator's password (`pkexec`) and runs `sd trust allow` (or
//! `--send`) for this user, bound to the program's SHA-256 as the agent
//! read it, so a program that changed since is not allowed. Prompts held
//! open by the service, the channel to it and the bus filtering of the full
//! design come later.

use std::io::{Read as _, Seek as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Context as _, Result};

use prx_sd_tui::NoticeText;

use super::b0::notices::{self, Notice};

/// How often the notice file is read.
const POLL: Duration = Duration::from_secs(2);
/// Notifications shown in one round; the rest are summed up in one.
const SHOW_MAX: usize = 4;
/// Notifications with a button waiting at once; past this they come
/// without one.
const OFFERS_MAX: usize = 4;
/// At the very first start, notices older than this are not shown.
const FIRST_START_WINDOW_MS: i64 = 3600 * 1000;

/// Where the agent is in the notice file: its inode and the bytes read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Position {
    ino: u64,
    offset: u64,
}

impl Position {
    fn parse(text: &str) -> Option<Self> {
        let mut it = text.split_whitespace();
        Some(Self {
            ino: it.next()?.parse().ok()?,
            offset: it.next()?.parse().ok()?,
        })
    }

    fn render(self) -> String {
        format!("{} {}\n", self.ino, self.offset)
    }

    /// Where to read from in a file of inode `ino` and length `len`: from
    /// the start when it is another file or shorter than what was read.
    const fn start(self, ino: u64, len: u64) -> u64 {
        if self.ino == ino && self.offset <= len {
            self.offset
        } else {
            0
        }
    }
}

fn state_file() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state")))?;
    Some(base.join("prx-sd").join("agent.pos"))
}

/// Text for a notification server: the body may be read as markup.
fn escape_markup(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Deliver a desktop notification via `notify-send` and report whether the
/// notification server actually accepted it (`status.success()`, R2-11).
fn notify(title: &str, body: &str) -> bool {
    match std::process::Command::new("notify-send")
        .args([
            "--app-name=Sylvode SD",
            "--icon=security-high",
            title,
            &escape_markup(body),
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
    {
        Ok(status) if status.success() => true,
        Ok(status) => {
            tracing::debug!(code = ?status.code(), "notify-send exited non-zero");
            false
        }
        Err(e) => {
            tracing::debug!("notify-send: {e}");
            false
        }
    }
}

/// A notification with the grant button, waited on by its own thread.
struct Offer {
    title: String,
    body: String,
    label: String,
    program: PathBuf,
    send: bool,
    /// The installed package (name, version) the program came with: the
    /// button trusts the whole package.
    package: Option<(String, String)>,
    done: String,
    failed: String,
}

/// Shows `offer` and confirms delivery through `tx` before waiting for button clicks (R2-11).
/// Falls back to a plain notification where `notify-send` has no buttons.
fn offer_confirmed(o: &Offer, tx: &std::sync::mpsc::SyncSender<bool>) -> bool {
    let spawned = std::process::Command::new("notify-send")
        .args([
            "--app-name=Sylvode SD",
            "--icon=security-high",
            &format!("--action=allow={}", o.label),
            &o.title,
            &escape_markup(&o.body),
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn();
    spawned.map_or_else(
        |_| {
            let ok = notify(&o.title, &o.body);
            let _ = tx.send(ok);
            ok
        },
        |child| {
            let _ = tx.send(true);
            match child.wait_with_output() {
                Ok(out) if out.status.success() => {
                    if String::from_utf8_lossy(&out.stdout).trim() == "allow" {
                        let ok = match &o.package {
                            Some((name, version)) => grant_package(name, version),
                            None => grant(&o.program, o.send),
                        };
                        let _ = notify(&o.title, if ok { &o.done } else { &o.failed });
                    }
                    true
                }
                _ => notify(&o.title, &o.body),
            }
        },
    )
}

/// The first 16 hex characters of the program's SHA-256, as read now.
fn fingerprint(program: &Path) -> Option<String> {
    let f = std::fs::File::open(program).ok()?;
    let sha = prx_sd_trust::index::hash_file(&f).ok()?.sha256.to_hex();
    sha.get(..16).map(str::to_owned)
}

/// `pkexec sd trust allow [--send] --user <me> --fingerprint <fp> <program>`:
/// the system asks for an administrator's password; true when granted.
fn grant(program: &Path, send: bool) -> bool {
    let (Some(fp), Ok(exe)) = (fingerprint(program), std::env::current_exe()) else {
        return false;
    };
    let mut cmd = std::process::Command::new("pkexec");
    cmd.arg(exe).args(["trust", "allow"]);
    if send {
        cmd.arg("--send");
    }
    cmd.args(["--user", &my_uid().to_string(), "--fingerprint", &fp])
        .arg(program)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    cmd.status().is_ok_and(|s| s.success())
}

/// `pkexec sd trust allow --package <name> --package-version <version>
/// --user <me>`: every program file of the package as installed now; true
/// when granted.
fn grant_package(name: &str, version: &str) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    std::process::Command::new("pkexec")
        .arg(exe)
        .args(["trust", "allow", "--package", name, "--package-version", version])
        .args(["--user", &my_uid().to_string()])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Output of a package query with a cleared environment; `None` when it
/// fails or the tool is absent.
fn query(tool: &str, args: &[&std::ffi::OsStr]) -> Option<String> {
    if !Path::new(tool).is_file() {
        return None;
    }
    std::process::Command::new(tool)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin:/bin")
        .args(args)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
}

/// The installed package (name, version) that owns `program`, from dpkg or
/// rpm.
fn package_of(program: &Path) -> Option<(String, String)> {
    use std::ffi::OsStr;
    let dpkg = "/usr/bin/dpkg-query";
    if let Some(out) = query(dpkg, &[OsStr::new("-S"), OsStr::new("--"), program.as_os_str()]) {
        let (names, _) = out.lines().next()?.split_once(": ")?;
        let name = names.split(':').next()?.trim();
        if names.contains(',') || !crate::commands::trust::package_name_ok(name) {
            return None;
        }
        let version = query(
            dpkg,
            &[
                OsStr::new("-W"),
                OsStr::new("-f=${Version}"),
                OsStr::new("--"),
                OsStr::new(name),
            ],
        )?;
        return Some((name.to_owned(), version.trim().to_owned())).filter(|(_, v)| !v.is_empty());
    }
    let out = query(
        "/usr/bin/rpm",
        &[
            OsStr::new("-qf"),
            OsStr::new("--qf"),
            OsStr::new("%{NAME}\\n%{VERSION}-%{RELEASE}\\n"),
            OsStr::new("--"),
            program.as_os_str(),
        ],
    )?;
    let mut lines = out.lines();
    let (name, version) = (lines.next()?.trim(), lines.next()?.trim());
    (lines.next().is_none() && crate::commands::trust::package_name_ok(name) && !version.is_empty())
        .then(|| (name.to_owned(), version.to_owned()))
}

/// The installed package of a program, or none.
type PackageOf<'a> = &'a dyn Fn(&Path) -> Option<(String, String)>;

/// The button of notice `n`, when it offers one: trust the program's
/// package when it came with one (not for a send refusal, whose grant is
/// narrower), else the program.
fn offer_of(words: &NoticeText, n: &Notice, owner: PackageOf<'_>) -> Option<Offer> {
    let program = PathBuf::from(&n.program);
    if !program.is_absolute() {
        return None;
    }
    let (label, send) = words.allow_action(&n.facts())?;
    let (title, body) = words.text(&n.facts());
    let package = if send { None } else { owner(&program) };
    let (label, shown) = match &package {
        Some((name, _)) => (words.allow_package_action(name), name.as_str()),
        None => (label, n.program.as_str()),
    };
    Some(Offer {
        title,
        body: body.join("\n"),
        label,
        done: words.allow_result(shown, true),
        failed: words.allow_result(shown, false),
        program,
        send,
        package,
    })
}

/// One notification of a round.
enum Shown {
    Plain(String, String),
    Offer(Box<Offer>),
}

/// Shows the notices of one round ([`rounds`]); both plain and interactive
/// button notifications must confirm launch/delivery before the caller advances
/// the read cursor (R2-11 / R5). Spawning a thread alone never counts as delivery.
fn show(words: &NoticeText, shown: &[Notice], waiting: &Arc<AtomicUsize>) -> bool {
    let free = OFFERS_MAX.saturating_sub(waiting.load(Ordering::Acquire));
    let mut all_delivered = true;
    for s in rounds(words, shown, free, &package_of) {
        match s {
            Shown::Plain(title, body) => {
                if !notify(&title, &body) {
                    all_delivered = false;
                }
            }
            Shown::Offer(o) => {
                waiting.fetch_add(1, Ordering::AcqRel);
                let w = Arc::clone(waiting);
                let (title, body) = (o.title.clone(), o.body.clone());
                let (tx, rx) = std::sync::mpsc::sync_channel::<bool>(1);
                let spawned = std::thread::Builder::new()
                    .name("sd-agent-offer".into())
                    .spawn(move || {
                        let delivered = offer_confirmed(&o, &tx);
                        let _ = tx.send(delivered);
                        w.fetch_sub(1, Ordering::AcqRel);
                    });
                if spawned.is_ok() {
                    // Wait boundedly for the notification command to actually
                    // spawn/confirm delivery rather than assuming thread creation
                    // succeeded (R2-11).
                    let confirmed = rx.recv_timeout(std::time::Duration::from_secs(2)).unwrap_or(false);
                    if !confirmed {
                        all_delivered = false;
                    }
                } else {
                    waiting.fetch_sub(1, Ordering::AcqRel);
                    if !notify(&title, &body) {
                        all_delivered = false;
                    }
                }
            }
        }
    }
    all_delivered
}

/// Reads what is new in `file` after `pos`; returns the notices and the
/// new position.
fn read_new(file: &Path, pos: Position) -> Result<(Vec<Notice>, Position)> {
    let mut f = std::fs::File::open(file).context("open the notice file")?;
    let md = f.metadata()?;
    let from = pos.start(md.ino(), md.len());
    f.seek(std::io::SeekFrom::Start(from))?;
    let mut buf = Vec::new();
    f.take(md.len().saturating_sub(from)).read_to_end(&mut buf)?;
    // Only whole lines: a line being written is read next time.
    let whole = buf.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    let text = String::from_utf8_lossy(buf.get(..whole).unwrap_or_default());
    let read = u64::try_from(whole).unwrap_or(0);
    Ok((
        notices::parse(&text),
        Position {
            ino: md.ino(),
            offset: from + read,
        },
    ))
}

/// The notices of one round as notifications: at most [`SHOW_MAX`], the
/// first `offers` of those that offer a grant with their button, then one
/// that counts the rest.
fn rounds(text: &NoticeText, new: &[Notice], mut offers: usize, owner: PackageOf<'_>) -> Vec<Shown> {
    let mut out: Vec<Shown> = new
        .iter()
        .take(SHOW_MAX)
        .map(|n| {
            if let Some(o) = (offers > 0).then(|| offer_of(text, n, owner)).flatten() {
                offers -= 1;
                return Shown::Offer(Box::new(o));
            }
            let (title, body) = text.text(&n.facts());
            Shown::Plain(title, body.join("\n"))
        })
        .collect();
    if new.len() > SHOW_MAX {
        let (title, body) = text.more(u64::try_from(new.len() - SHOW_MAX).unwrap_or(u64::MAX));
        out.push(Shown::Plain(title, body));
    }
    out
}

fn my_uid() -> u32 {
    prx_sd_safefs::fsat::effective_uid()
}

/// `sd agent --list`: the recent notices of this user.
pub fn run_list() -> Result<()> {
    let file = notices::file_of(Path::new(notices::DIR), my_uid());
    let text = match std::fs::read_to_string(&file) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("No protection notices.");
            return Ok(());
        }
        Err(e) => return Err(e).context("cannot read the notices"),
    };
    let all = notices::parse(&text);
    let words = NoticeText::from_environment();
    for n in all.iter().rev().take(50).rev() {
        let at = chrono::DateTime::from_timestamp_millis(n.at_ms)
            .map_or_default(|t| t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string());
        let (title, body) = words.text(&n.facts());
        println!("{at}  {title}");
        for line in body {
            println!("    {line}");
        }
    }
    if all.is_empty() {
        println!("No protection notices.");
    }
    Ok(())
}

/// `sd agent`: shows new notices until it is stopped.
pub fn run() -> Result<()> {
    let file = notices::file_of(Path::new(notices::DIR), my_uid());
    let state = state_file();
    let saved = state
        .as_ref()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|t| Position::parse(&t));
    let first_start = saved.is_none();
    let words = NoticeText::from_environment();
    tracing::debug!(locale = words.locale_tag(), "protection agent started");
    let mut pos = saved.unwrap_or_default();
    let waiting = Arc::new(AtomicUsize::new(0));
    loop {
        if file.exists() {
            match read_new(&file, pos) {
                Ok((new, next)) => {
                    let cut = chrono::Utc::now().timestamp_millis() - FIRST_START_WINDOW_MS;
                    let recent = first_start && pos == Position::default();
                    let shown: Vec<Notice> = new.into_iter().filter(|n| !recent || n.at_ms >= cut).collect();
                    let delivered = show(&words, &shown, &waiting);
                    if delivered && next != pos {
                        pos = next;
                        save(state.as_deref(), pos);
                    }
                }
                Err(e) => tracing::debug!("notices: {e:#}"),
            }
        }
        std::thread::sleep(POLL);
    }
}

fn save(state: Option<&Path>, pos: Position) {
    let Some(p) = state else { return };
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let _ = std::fs::write(p, pos.render());
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::commands::b0::notices::Kind;
    use std::io::Write as _;

    fn line(kind: Kind, tree: u64) -> String {
        serde_json::to_string(&Notice::new(kind, tree)).unwrap() + "\n"
    }

    /// New whole lines are read once; a half-written line waits; a new
    /// file (rotation) is read from its start.
    #[test]
    fn new_notices_are_read_once() {
        let t = tempfile::tempdir().unwrap();
        let file = t.path().join("1000.jsonl");
        std::fs::write(&file, line(Kind::Refused, 1) + &line(Kind::Stopped, 1)).unwrap();
        let (n, pos) = read_new(&file, Position::default()).unwrap();
        assert_eq!(n.len(), 2);
        let (n, same) = read_new(&file, pos).unwrap();
        assert_eq!((n.len(), same), (0, pos));
        let mut f = std::fs::OpenOptions::new().append(true).open(&file).unwrap();
        let half = line(Kind::Restored, 2);
        f.write_all(half.as_bytes().get(..10).unwrap()).unwrap();
        let (n, p2) = read_new(&file, pos).unwrap();
        assert_eq!((n.len(), p2), (0, pos), "a partial line is not consumed");
        f.write_all(half.as_bytes().get(10..).unwrap()).unwrap();
        let (n, p3) = read_new(&file, p2).unwrap();
        assert_eq!(n.len(), 1);
        assert_eq!(n.first().map(|x| x.kind), Some(Kind::Restored));
        std::fs::rename(&file, t.path().join("1000.jsonl.1")).unwrap();
        std::fs::write(&file, line(Kind::Reverted, 3)).unwrap();
        let (n, _) = read_new(&file, p3).unwrap();
        assert_eq!(n.first().map(|x| x.kind), Some(Kind::Reverted));
    }

    #[test]
    fn positions_round_trip() {
        let p = Position { ino: 42, offset: 7 };
        assert_eq!(Position::parse(&p.render()), Some(p));
        assert_eq!(Position::parse("x"), None);
        assert_eq!(p.start(42, 10), 7);
        assert_eq!(p.start(42, 3), 0, "shorter than read: rewritten");
        assert_eq!(p.start(43, 10), 0, "another file");
    }

    #[test]
    fn a_burst_is_summed_up() {
        let many: Vec<Notice> = (0..7).map(|i| Notice::new(Kind::Refused, i)).collect();
        let en = NoticeText::for_tag("en");
        let shown = rounds(&en, &many, OFFERS_MAX, &no_package);
        assert_eq!(shown.len(), SHOW_MAX + 1);
        assert!(matches!(shown.last(), Some(Shown::Plain(_, body)) if body.starts_with("3 more")));
        assert_eq!(rounds(&en, many.get(..2).unwrap(), OFFERS_MAX, &no_package).len(), 2);
    }

    /// A refusal of a named program gets the button while buttons are
    /// free; one without a program, or past the free ones, is plain.
    #[test]
    fn refusals_of_named_programs_offer_the_grant() {
        let en = NoticeText::for_tag("en");
        let mut named = Notice::new(Kind::Refused, 1).rule("P1");
        named.program = "/home/a/Downloads/upl".to_owned();
        let bare = Notice::new(Kind::Refused, 2).rule("P1");
        let round = [named.clone(), bare, named];
        let shown = rounds(&en, &round, 1, &no_package);
        assert!(matches!(shown.first(), Some(Shown::Offer(o)) if o.send && o.label == "Let it send…"));
        assert!(matches!(shown.get(1), Some(Shown::Plain(..))));
        assert!(matches!(shown.get(2), Some(Shown::Plain(..))), "no button left");
        let mut relative = Notice::new(Kind::Refused, 3);
        relative.program = "tool".to_owned();
        assert!(matches!(
            rounds(&en, &[relative], 1, &no_package).first(),
            Some(Shown::Plain(..))
        ));
    }

    fn no_package(_: &Path) -> Option<(String, String)> {
        None
    }

    /// A refused program that came with an installed package offers the
    /// whole package; a send refusal keeps the narrower per-program grant.
    #[test]
    fn programs_of_packages_offer_the_package() {
        let en = NoticeText::for_tag("en");
        let owner =
            |p: &Path| (p == Path::new("/opt/chromey/chromey")).then(|| ("chromey".to_owned(), "1.2-1".to_owned()));
        let mut a3 = Notice::new(Kind::Refused, 1).rule("A3");
        a3.program = "/opt/chromey/chromey".to_owned();
        let mut p1 = a3.clone();
        p1.rule = "P1".to_owned();
        let mut other = a3.clone();
        other.program = "/home/a/Downloads/tool".to_owned();
        let shown = rounds(&en, &[a3, p1, other], 3, &owner);
        assert!(matches!(shown.first(), Some(Shown::Offer(o))
            if o.label == "Trust chromey…" && o.package == Some(("chromey".to_owned(), "1.2-1".to_owned()))
                && o.done.contains("chromey")));
        assert!(matches!(shown.get(1), Some(Shown::Offer(o)) if o.send && o.package.is_none()));
        assert!(
            matches!(shown.get(2), Some(Shown::Offer(o)) if o.package.is_none() && o.label == "Trust this program…")
        );
    }

    #[test]
    fn markup_in_names_is_shown_as_text() {
        assert_eq!(escape_markup("<a href=x>&</a>"), "&lt;a href=x&gt;&amp;&lt;/a&gt;");
    }
}
