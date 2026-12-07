//! The harness logger format for `run.log` (design 11.6).
//!
//! One line per event: `<iso8601> <level> <event>( <key>=<value>)*`, where
//! the level is `info`, `warn` or `error`, the event and keys are
//! `[a-z0-9_]{1,40}` and the values `[A-Za-z0-9._:/+-]{1,80}`. Lines are at
//! most 300 bytes and a file holds at most 10 000 lines. `export` accepts
//! `run.log` only if every line matches, so no free text (stderr, matched
//! data, member names) can travel in it.

use std::fmt::Write as _;

use detection_bench_schema::forms::Timestamp;

pub const MAX_LINE: usize = 300;
pub const MAX_LINES: usize = 10_000;

fn is_word(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn is_value(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 80
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'+' | b'-'))
}

/// True if `line` (without its newline) is a valid log line.
pub fn valid_line(line: &str) -> bool {
    if line.len() > MAX_LINE {
        return false;
    }
    let mut parts = line.split(' ');
    let (Some(ts), Some(level), Some(event)) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    Timestamp::new(ts).is_ok()
        && matches!(level, "info" | "warn" | "error")
        && is_word(event)
        && parts.all(|kv| kv.split_once('=').is_some_and(|(k, v)| is_word(k) && is_value(v)))
}

/// Checks a whole `run.log`.
pub fn valid_file(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    if text.is_empty() {
        return true;
    }
    let Some(body) = text.strip_suffix('\n') else {
        return false;
    };
    let lines: Vec<&str> = body.split('\n').collect();
    lines.len() <= MAX_LINES && lines.iter().all(|l| valid_line(l))
}

/// Collects log lines in memory; a value outside the form is replaced by
/// `invalid`, and lines past [`MAX_LINES`] are dropped (counted in the last
/// line written by [`RunLog::finish`]).
#[derive(Debug, Default)]
pub struct RunLog {
    lines: Vec<String>,
    dropped: u64,
}

impl RunLog {
    pub fn event(&mut self, now: &Timestamp, level: &str, event: &str, kv: &[(&str, String)]) {
        if self.lines.len() + 1 >= MAX_LINES {
            self.dropped += 1;
            return;
        }
        let level = if matches!(level, "info" | "warn" | "error") {
            level
        } else {
            "error"
        };
        let event = if is_word(event) { event } else { "invalid" };
        let mut line = format!("{now} {level} {event}");
        for (k, v) in kv {
            let k = if is_word(k) { *k } else { "invalid" };
            let v = if is_value(v) { v.as_str() } else { "invalid" };
            if line.len() + k.len() + v.len() + 2 > MAX_LINE {
                break;
            }
            let _ = write!(line, " {k}={v}");
        }
        self.lines.push(line);
    }

    /// The file contents.
    pub fn finish(mut self, now: &Timestamp) -> Vec<u8> {
        if self.dropped > 0 {
            self.lines
                .push(format!("{now} warn log_truncated dropped={}", self.dropped));
        }
        let mut out = String::new();
        for l in &self.lines {
            out.push_str(l);
            out.push('\n');
        }
        out.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_follow_the_format() {
        let ts = Timestamp::new("2026-12-08T03:00:00Z").unwrap();
        let mut log = RunLog::default();
        log.event(
            &ts,
            "info",
            "batch_done",
            &[("objects", "500".into()), ("split", "all".into())],
        );
        log.event(&ts, "info", "member", &[("name", "../../etc/passwd now".into())]);
        let bytes = log.finish(&ts);
        assert!(valid_file(&bytes));
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("name=invalid"));
        assert!(!valid_line("2026-12-08T03:00:00Z info x free text here"));
        assert!(!valid_line("2026-12-08T03:00:00Z debug x"));
        assert!(!valid_file(b"2026-12-08T03:00:00Z info x"));
    }
}
