//! `sd` driver, result filter and bisection (design 9.2 steps 4 and 5).
//!
//! `sd --data-dir <split dir> scan <dir> --json --threads <n>` runs as a
//! child process. Its JSON is parsed into a struct that has only the fields
//! the harness keeps: `path`, `threat_level`, `scan_time_ms`, and per
//! detection `layer`, `severity`, `level_source`, `name` and `source`.
//! `details`, `threat_name` and every other field are never even
//! deserialised, and standard error is kept only as a byte count (F7, 11.1).
//!
//! Only results whose `path` is exactly `<scanned dir>/<64 hex>` are kept;
//! every other path is counted as `unexpected_path` and dropped.
//!
//! A missing result, a non-zero exit, a signal or a timeout starts a
//! bisection down to the single object, which is then recorded as `crash`,
//! `timeout` or `missing`. Subsets are scanned from hard-linked copies in a
//! fresh directory under the work directory, so every scanned path stays a
//! hash name.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use detection_bench_schema::enums::{Level, ObjectStatus};
use detection_bench_schema::forms::{Label, Name};
use detection_bench_schema::results::Detection;
use serde::Deserialize;

use crate::hashstore::is_hex64;
use crate::proc::{Captured, Ending, run_captured};

#[derive(Debug, Deserialize)]
struct RawDetection {
    layer: String,
    severity: String,
    level_source: String,
    name: String,
    #[serde(default)]
    source: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawResult {
    path: String,
    threat_level: String,
    scan_time_ms: u64,
    #[serde(default)]
    detections: Vec<RawDetection>,
}

/// The kept part of one `sd` result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    pub level: Level,
    pub detections: Vec<Detection>,
    pub elapsed_us: u64,
}

/// Parsed output of one `sd` run.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Parsed {
    pub results: BTreeMap<String, Kept>,
    pub unexpected_path: u64,
    /// Results that could not be mapped (unknown level), dropped.
    pub unmapped: u64,
}

fn level_of(s: &str) -> Option<Level> {
    match s {
        "Clean" => Some(Level::Clean),
        "Suspicious" => Some(Level::Suspicious),
        "Malicious" => Some(Level::Malicious),
        _ => None,
    }
}

fn layer_of(s: &str) -> Label {
    let mapped = match s {
        "Hash" => "hash",
        "YaraRule" => "yara",
        "Heuristic" => "heuristic",
        "Behavioral" => "behavioral",
        other => return Label::from_source(&other.to_ascii_lowercase()),
    };
    Label::from_source(mapped)
}

fn detection_of(raw: &RawDetection) -> Detection {
    Detection {
        layer: layer_of(&raw.layer),
        name: Name::from_source(&raw.name),
        severity: Label::from_source(&raw.severity),
        source: Label::from_source(raw.source.as_deref().unwrap_or(detection_bench_schema::forms::UNKNOWN)),
        level_source: Label::from_source(&raw.level_source),
    }
}

/// The hash of `path` if it is exactly `<dir>/<64 hex>`.
fn hash_of_path<'a>(path: &'a str, dir: &str) -> Option<&'a str> {
    let rest = path.strip_prefix(dir)?.strip_prefix('/')?;
    is_hex64(rest).then_some(rest)
}

/// Parses `sd scan --json` output for a scan of `dir`.
pub fn parse_output(stdout: &[u8], dir: &str) -> Result<Parsed, serde_json::Error> {
    let raw: Vec<RawResult> = serde_json::from_slice(stdout)?;
    let mut out = Parsed::default();
    for r in raw {
        let Some(hash) = hash_of_path(&r.path, dir) else {
            out.unexpected_path += 1;
            continue;
        };
        let Some(level) = level_of(&r.threat_level) else {
            out.unmapped += 1;
            continue;
        };
        let mut detections: Vec<Detection> = r.detections.iter().map(detection_of).collect();
        detections.sort();
        out.results.insert(
            hash.to_owned(),
            Kept {
                level,
                detections,
                elapsed_us: r.scan_time_ms.saturating_mul(1000),
            },
        );
    }
    Ok(out)
}

/// How to run `sd`.
#[derive(Debug, Clone)]
pub struct SdRunner {
    pub sd: PathBuf,
    pub data_dir: PathBuf,
    pub threads: u32,
}

/// Wall-clock limit per run: `max(120 s, 2 s × files)`.
pub fn time_limit(files: usize) -> Duration {
    Duration::from_secs(120.max(2 * u64::try_from(files).unwrap_or(u64::MAX / 4)))
}

impl SdRunner {
    fn run_dir(&self, dir: &Path, files: usize) -> std::io::Result<Captured> {
        let mut cmd = Command::new(&self.sd);
        cmd.arg("--data-dir")
            .arg(&self.data_dir)
            .arg("scan")
            .arg(dir)
            .arg("--json")
            .arg("--threads")
            .arg(self.threads.to_string())
            .env_clear()
            .env("HOME", &self.data_dir)
            .env("TMPDIR", std::env::var_os("TMPDIR").unwrap_or_else(|| "/tmp".into()));
        run_captured(cmd, time_limit(files))
    }
}

/// Outcome of scanning one batch in one split.
#[derive(Debug, Default)]
pub struct BatchOutcome {
    pub results: BTreeMap<String, Kept>,
    pub failed: BTreeMap<String, ObjectStatus>,
    pub unexpected_path: u64,
    pub runs: u64,
}

/// Something that scans a set of hash-named files in a directory. The real
/// implementation is [`SdRunner`]; tests use a fake.
pub trait Scanner {
    /// Scans `dir` (which holds `files`) and returns how the run ended and
    /// its parsed output (empty when the output could not be parsed).
    fn scan(&mut self, dir: &Path, files: usize) -> std::io::Result<(Ending, Parsed)>;
}

impl Scanner for SdRunner {
    fn scan(&mut self, dir: &Path, files: usize) -> std::io::Result<(Ending, Parsed)> {
        let captured = self.run_dir(dir, files)?;
        let dir_str = dir.to_string_lossy();
        let parsed = if captured.stdout_truncated {
            Parsed::default()
        } else {
            parse_output(&captured.stdout, &dir_str).unwrap_or_default()
        };
        Ok((captured.ending, parsed))
    }
}

const fn status_for(ending: Ending) -> ObjectStatus {
    match ending {
        Ending::Signal(_) => ObjectStatus::Crash,
        Ending::Timeout => ObjectStatus::Timeout,
        Ending::Exit(_) => ObjectStatus::Missing,
    }
}

/// Scans `hashes` (all present in `work`), bisecting on failure.
pub fn scan_batch<S: Scanner>(
    scanner: &mut S,
    work: &Path,
    hashes: &BTreeSet<String>,
) -> std::io::Result<BatchOutcome> {
    let mut out = BatchOutcome::default();
    let mut counter = 0u64;
    scan_subset(scanner, work, work, hashes, &mut out, &mut counter)?;
    Ok(out)
}

fn scan_subset<S: Scanner>(
    scanner: &mut S,
    work: &Path,
    dir: &Path,
    hashes: &BTreeSet<String>,
    out: &mut BatchOutcome,
    counter: &mut u64,
) -> std::io::Result<()> {
    if hashes.is_empty() {
        return Ok(());
    }
    out.runs += 1;
    let (ending, parsed) = scanner.scan(dir, hashes.len())?;
    out.unexpected_path += parsed.unexpected_path;
    let ok = matches!(ending, Ending::Exit(0));
    let mut missing = BTreeSet::new();
    for h in hashes {
        match parsed.results.get(h) {
            Some(k) if ok => {
                out.results.insert(h.clone(), k.clone());
            }
            _ => {
                missing.insert(h.clone());
            }
        }
    }
    if missing.is_empty() {
        return Ok(());
    }
    if hashes.len() == 1 {
        for h in missing {
            out.failed
                .insert(h, if ok { ObjectStatus::Missing } else { status_for(ending) });
        }
        return Ok(());
    }
    // Bisect the objects without a trusted result.
    let list: Vec<String> = missing.into_iter().collect();
    let (left, right) = list.split_at(list.len() / 2);
    for half in <[&[String]; 2]>::from((left, right)) {
        if half.is_empty() {
            continue;
        }
        *counter += 1;
        let sub = work.join(format!(".bisect-{counter}"));
        std::fs::create_dir(&sub)?;
        for h in half {
            std::fs::hard_link(work.join(h), sub.join(h))?;
        }
        let set: BTreeSet<String> = half.iter().cloned().collect();
        let r = scan_subset(scanner, work, &sub, &set, out, counter);
        std::fs::remove_dir_all(&sub)?;
        r?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn h(c: char) -> String {
        std::iter::repeat_n(c, 64).collect()
    }

    const SAMPLE: &str = r#"[
      {"path":"/work/AAAA","threat_level":"Clean","detection_type":null,"threat_name":null,"details":[],"scan_time_ms":1,"detections":[]},
      {"path":"/work/HASH","threat_level":"Malicious","detection_type":"YaraRule","threat_name":"SECRET-THREAT-NAME",
       "details":["heuristic: matched string SECRETDETAIL at 0x10"],"scan_time_ms":4,
       "detections":[{"layer":"YaraRule","severity":"high","level_source":"rule_severity","name":"EICAR_Test","source":"builtin",
                      "namespace":"SECRETNS","score":90,"capped":false,"matched":"SECRETMATCH"}],
       "file_stamp":{"dev":1}},
      {"path":"/work/HASH/../../etc/passwd","threat_level":"Malicious","detection_type":null,"threat_name":null,"details":[],"scan_time_ms":1,"detections":[]},
      {"path":"/other/HASH","threat_level":"Clean","detection_type":null,"threat_name":null,"details":[],"scan_time_ms":1,"detections":[]},
      {"path":"/work/HASH2","threat_level":"Suspicious","detection_type":"Heuristic","threat_name":"x","details":["scan error: boom"],"scan_time_ms":2,
       "detections":[{"layer":"Heuristic","severity":"medium","level_source":"heuristic_score","name":"Bad Name With Spaces"}]}
    ]"#;

    fn sample() -> String {
        SAMPLE
            .replace("HASH2", &h('b'))
            .replace("HASH", &h('a'))
            .replace("AAAA", "not-a-hash")
    }

    #[test]
    fn sd_details_and_threat_name_never_written() {
        let parsed = parse_output(sample().as_bytes(), "/work").unwrap();
        let debug = format!("{parsed:?}");
        for secret in [
            "SECRET-THREAT-NAME",
            "SECRETDETAIL",
            "SECRETMATCH",
            "scan error",
            "boom",
            "SECRETNS",
        ] {
            assert!(!debug.contains(secret), "{secret} leaked into the kept result");
        }
        let a = &parsed.results[&h('a')];
        assert_eq!(a.level, Level::Malicious);
        assert_eq!(a.elapsed_us, 4000);
        assert_eq!(a.detections.len(), 1);
        let d = &a.detections[0];
        assert_eq!(
            (d.layer.as_str(), d.name.as_str(), d.severity.as_str()),
            ("yara", "EICAR_Test", "high")
        );
        assert_eq!(
            (d.source.as_str(), d.level_source.as_str()),
            ("builtin", "rule_severity")
        );
        // A name outside the form becomes `invalid`, never a partial copy.
        let b = &parsed.results[&h('b')];
        assert_eq!(b.detections[0].name.as_str(), "invalid");
        assert_eq!(b.detections[0].source.as_str(), "unknown");
    }

    #[test]
    fn unexpected_path_dropped() {
        let parsed = parse_output(sample().as_bytes(), "/work").unwrap();
        assert_eq!(parsed.results.len(), 2);
        assert_eq!(parsed.unexpected_path, 3);
        assert!(parsed.results.keys().all(|k| is_hex64(k)));
    }

    /// Fake scanner: crashes whenever `poison` is in the scanned directory,
    /// times out on `slow`, and omits `ghost` from its output.
    struct Fake {
        poison: String,
        slow: String,
        ghost: String,
        runs: Vec<usize>,
    }

    impl Scanner for Fake {
        fn scan(&mut self, dir: &Path, files: usize) -> std::io::Result<(Ending, Parsed)> {
            self.runs.push(files);
            let names: Vec<String> = std::fs::read_dir(dir)?
                .filter_map(|e| e.ok()?.file_name().into_string().ok())
                .filter(|n| is_hex64(n))
                .collect();
            if names.contains(&self.poison) {
                return Ok((Ending::Signal(11), Parsed::default()));
            }
            if names.contains(&self.slow) {
                return Ok((Ending::Timeout, Parsed::default()));
            }
            let mut p = Parsed::default();
            for n in names {
                if n != self.ghost {
                    p.results.insert(
                        n,
                        Kept {
                            level: Level::Clean,
                            detections: vec![],
                            elapsed_us: 1,
                        },
                    );
                }
            }
            Ok((Ending::Exit(0), p))
        }
    }

    #[test]
    fn bisection_isolates_crash_timeout_and_missing() {
        let dir = tempfile::tempdir().unwrap();
        let mut all = BTreeSet::new();
        for c in "0123456789abcdef".chars() {
            std::fs::write(dir.path().join(h(c)), c.to_string()).unwrap();
            all.insert(h(c));
        }
        let mut fake = Fake {
            poison: h('3'),
            slow: h('c'),
            ghost: h('7'),
            runs: vec![],
        };
        let out = scan_batch(&mut fake, dir.path(), &all).unwrap();
        assert_eq!(out.failed.get(&h('3')), Some(&ObjectStatus::Crash));
        assert_eq!(out.failed.get(&h('c')), Some(&ObjectStatus::Timeout));
        assert_eq!(out.failed.get(&h('7')), Some(&ObjectStatus::Missing));
        assert_eq!(out.results.len(), 13);
        assert_eq!(out.failed.len(), 3);
        // Subset directories are gone again.
        let left: Vec<_> = std::fs::read_dir(dir.path()).unwrap().collect();
        assert_eq!(left.len(), 16);
    }

    #[test]
    fn time_limit_formula() {
        assert_eq!(time_limit(10), Duration::from_secs(120));
        assert_eq!(time_limit(500), Duration::from_secs(1000));
    }
}
