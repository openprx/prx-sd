//! `clamscan` driver and strict output parser (design 9.2 step 6).
//!
//! Only lines of exactly the form
//! `^/work/[0-9a-f]{64}: (OK|[A-Za-z0-9._:/-]{1,128} FOUND)$` are accepted.
//! Any other line, including a second verdict for the same object, is
//! counted as `clamav_unparsed` and dropped, so a file name or a signature
//! name crafted to look like a verdict cannot add or change a result.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::hashstore::is_hex64;
use crate::proc::{Captured, run_captured};

/// `ClamAV`'s verdict on one object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClamVerdict {
    Clean,
    Found(String),
}

/// Parsed `clamscan` output.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ClamOutput {
    pub verdicts: BTreeMap<String, ClamVerdict>,
    pub unparsed: u64,
}

const fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-')
}

/// Parses one line; `None` if it does not match the strict pattern.
fn parse_line(line: &str) -> Option<(String, ClamVerdict)> {
    let rest = line.strip_prefix("/work/")?;
    let hash = rest.get(..64)?;
    if !is_hex64(hash) {
        return None;
    }
    let verdict = rest.get(64..)?.strip_prefix(": ")?;
    if verdict == "OK" {
        return Some((hash.to_owned(), ClamVerdict::Clean));
    }
    let name = verdict.strip_suffix(" FOUND")?;
    if name.is_empty() || name.len() > 128 || !name.bytes().all(is_name_byte) {
        return None;
    }
    Some((hash.to_owned(), ClamVerdict::Found(name.to_owned())))
}

/// Parses the whole stdout of one `clamscan` run.
pub fn parse_output(stdout: &[u8]) -> ClamOutput {
    let mut out = ClamOutput::default();
    let mut seen: BTreeMap<String, u32> = BTreeMap::new();
    for raw in stdout.split(|&b| b == b'\n') {
        if raw.is_empty() {
            continue;
        }
        let parsed = std::str::from_utf8(raw).ok().and_then(parse_line);
        match parsed {
            Some((hash, verdict)) => {
                *seen.entry(hash.clone()).or_default() += 1;
                out.verdicts.insert(hash, verdict);
            }
            None => out.unparsed += 1,
        }
    }
    // A second verdict for one object is itself suspicious: drop both.
    for (hash, n) in seen {
        if n > 1 {
            out.verdicts.remove(&hash);
            out.unparsed += u64::from(n);
        }
    }
    out
}

/// Runs `clamscan` over the work directory.
pub fn run(clamscan: &Path, database: &Path, work: &Path, timeout: Duration) -> anyhow::Result<(ClamOutput, Captured)> {
    let mut cmd = Command::new(clamscan);
    cmd.arg(format!("--database={}", database.display()))
        .args(["--no-summary", "--stdout", "-r"])
        .arg(work)
        .stdin(Stdio::null());
    let captured = run_captured(cmd, timeout)?;
    Ok((parse_output(&captured.stdout), captured))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(c: char) -> String {
        std::iter::repeat_n(c, 64).collect()
    }

    #[test]
    fn clamscan_parser_ignores_injected_lines() {
        let a = h('a');
        let b = h('b');
        let c = h('c');
        let d = h('d');
        let text = format!(
            "/work/{a}: OK\n\
             /work/{b}: Unix.Trojan.Mirai-123 FOUND\n\
             /work/{a}/../x: Fake FOUND\n\
             /work/{c}: Win.Test FOUND extra\n\
             /work/{c}: has space FOUND\n\
             /work/{}: OK\n\
             /work/{d}: OK\n\
             /work/{d}: Injected.Second FOUND\n\
             LibClamAV Warning: something\n\
             /work/{}: OK\n\
             /other/{a}: OK\n\
             /work/{b}: {} FOUND\n",
            h('A'),
            &h('e')[..63],
            "X".repeat(129)
        );
        let out = parse_output(text.as_bytes());
        assert_eq!(out.verdicts.len(), 2);
        assert_eq!(out.verdicts.get(&a), Some(&ClamVerdict::Clean));
        // The over-long name line for b is unparsed, so b keeps its one
        // valid verdict.
        assert_eq!(
            out.verdicts.get(&b),
            Some(&ClamVerdict::Found("Unix.Trojan.Mirai-123".into()))
        );
        assert!(!out.verdicts.contains_key(&c));
        assert!(!out.verdicts.contains_key(&d), "a duplicated verdict is dropped");
        assert_eq!(out.unparsed, 10);
    }

    #[test]
    fn invalid_utf8_line_is_unparsed() {
        let mut text = b"/work/".to_vec();
        text.extend_from_slice(&[0xff; 64]);
        text.extend_from_slice(b": OK\n");
        assert_eq!(parse_output(&text).unparsed, 1);
    }
}
