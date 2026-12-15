//! `sd agent`: the per-user side of default protection's notices (design
//! 5.1, B0-L7 first slice). It runs in the user's session (the autostart
//! entry `/etc/xdg/autostart/prx-sd-agent.desktop`), reads the user's
//! notice file that the service writes, and shows each new notice as a
//! desktop notification. `--list` prints the recent notices instead.
//!
//! Prompts (Allow / Not now), the channel to the service and the bus
//! filtering of the full design come later; this agent only tells.

use std::io::{Read as _, Seek as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result};

use prx_sd_tui::NoticeText;

use super::b0::notices::{self, Notice};

/// How often the notice file is read.
const POLL: Duration = Duration::from_secs(2);
/// Notifications shown in one round; the rest are summed up in one.
const SHOW_MAX: usize = 4;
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

fn notify(title: &str, body: &str) {
    let r = std::process::Command::new("notify-send")
        .args(["--app-name=PRX-SD", "--icon=security-high", title, &escape_markup(body)])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    if let Err(e) = r {
        tracing::debug!("notify-send: {e}");
    }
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

/// The notices of one round as notifications: at most [`SHOW_MAX`], then
/// one that counts the rest.
fn rounds(text: &NoticeText, new: &[Notice]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = new
        .iter()
        .take(SHOW_MAX)
        .map(|n| {
            let (title, body) = text.text(&n.facts());
            (title, body.join("\n"))
        })
        .collect();
    if new.len() > SHOW_MAX {
        out.push(text.more(u64::try_from(new.len() - SHOW_MAX).unwrap_or(u64::MAX)));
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
    loop {
        if file.exists() {
            match read_new(&file, pos) {
                Ok((new, next)) => {
                    let cut = chrono::Utc::now().timestamp_millis() - FIRST_START_WINDOW_MS;
                    let recent = first_start && pos == Position::default();
                    let shown: Vec<Notice> = new.into_iter().filter(|n| !recent || n.at_ms >= cut).collect();
                    for (title, body) in rounds(&words, &shown) {
                        notify(&title, &body);
                    }
                    if next != pos {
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
        let shown = rounds(&en, &many);
        assert_eq!(shown.len(), SHOW_MAX + 1);
        assert!(shown.last().unwrap().1.starts_with("3 more"));
        assert_eq!(rounds(&en, many.get(..2).unwrap()).len(), 2);
    }

    #[test]
    fn markup_in_names_is_shown_as_text() {
        assert_eq!(escape_markup("<a href=x>&</a>"), "&lt;a href=x&gt;&amp;&lt;/a&gt;");
    }
}
