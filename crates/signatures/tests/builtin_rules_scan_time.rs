//! Scan-time bounds for the built-in YARA rules.
//!
//! YARA-X searches every pattern before it evaluates any condition, and it
//! verifies a regex from its best literal (its atom), backwards and
//! forwards. A pattern without a good atom, or with a repetition next to
//! its atom that can run across earlier copies of the atom, costs time on
//! every scanned file whatever its rule's condition says.
//!
//! The adversarial buffers are built from the rules themselves: every
//! literal of every string in every built-in file (text strings whole,
//! regexes as their literal runs of three bytes or more, see
//! `support/rule_source.rs`) is repeated on one line to fill a buffer, once
//! with no separator and once with each single-byte filler in `FILLERS`,
//! and scanned with the file that owns the string. A new rule is covered
//! without editing this test. Every buffer must scan within `BOUND`.
//!
//! Measured in a debug build on the shared development host (load average
//! 30 to 40; round 3 of P008 batch 1): with the round 2 rules, the
//! `authorized_keys` and `release_agent` buffers hit the 10 s scanner
//! timeout already at 64 KiB; with the bounded rules the slowest of the
//! 4,950 buffers took 0.40 s (`.ssh/id_` followed by a space, scanned with
//! `cross_platform.yar`), so `BOUND` (2.5 s) leaves six times headroom. The
//! whole test took 51 s in debug.
//!
//! Re-scan rule: each buffer is scanned once, and only when that first scan
//! exceeds `BOUND` is it scanned again, up to two more times; the buffer is
//! judged on the minimum of its measured times. A load spike on a shared
//! host (two gate jobs in parallel pushed five buffers to 3 to 5 s while
//! the same test passed elsewhere) rarely hits the same buffer three scans
//! in a row, whereas a pathological pattern stays slow on every scan, so
//! the bound still catches it. Any scan that times out fails the buffer at
//! once, with no re-scan. The slowest list shows the minimum times and how
//! many buffers needed a re-scan.

#![allow(clippy::expect_used, clippy::panic, clippy::print_stdout)]

#[path = "support/rule_source.rs"]
#[allow(dead_code)]
mod rule_source;

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use prx_sd_signatures::{ScanLimits, YaraEngine};
use rule_source::{Kind, builtin_rule_files, builtin_yara_dir, parse_rules, regex_literals, text_bytes};

/// Size of each per-literal buffer.
const DENSE_SIZE: usize = 64 * 1024;

/// Size of each generic buffer.
const GENERIC_SIZE: usize = 8 * 1024 * 1024;

/// Bound for any single buffer.
const BOUND: Duration = Duration::from_millis(2500);

/// The scanner gives up here, so a stalling pattern fails the test quickly
/// instead of running for minutes.
const SCAN_TIMEOUT: Duration = Duration::from_secs(10);

/// Bytes placed between the repeats of a literal: none, a letter, a path
/// separator, a dot, an equals sign and a space, which between them cover
/// the classes the built-in regexes accept between their literals.
const FILLERS: &[&[u8]] = &[b"", b"a", b"/", b".", b"=", b" "];

const B64_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// A deterministic byte stream (xorshift64), so a failure reproduces.
fn pseudo_random(len: usize) -> Vec<u8> {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

fn base64_text(len: usize) -> Vec<u8> {
    pseudo_random(len)
        .into_iter()
        .map(|b| {
            B64_ALPHABET
                .get(usize::from(b) % B64_ALPHABET.len())
                .copied()
                .unwrap_or(b'A')
        })
        .collect()
}

/// `unit` repeated up to `len` bytes.
fn repeated(unit: &[u8], len: usize) -> Vec<u8> {
    unit.iter().copied().cycle().take(len).collect()
}

/// Seconds for one scan, or `None` when the scanner timed out.
fn scan_seconds(rules: &yara_x::Rules, data: &[u8]) -> Option<f64> {
    let mut scanner = yara_x::Scanner::new(rules);
    scanner.set_timeout(SCAN_TIMEOUT);
    let t = Instant::now();
    match scanner.scan(data) {
        Ok(_) => Some(t.elapsed().as_secs_f64()),
        Err(yara_x::ScanError::Timeout) => None,
        Err(e) => panic!("scan failed: {e}"),
    }
}

/// Scans allowed per buffer when the first one is over `BOUND`.
const MAX_SCANS: usize = 3;

/// Minimum time over up to `MAX_SCANS` scans of `scan`, which returns `None`
/// on a scanner timeout. Later scans run only while the best time so far is
/// over `BOUND`. Returns the best time (`None` when any scan timed out) and
/// whether a re-scan was needed.
fn min_of_rescans(mut scan: impl FnMut() -> Option<f64>) -> (Option<f64>, bool) {
    let Some(mut best) = scan() else {
        return (None, false);
    };
    let mut rescanned = false;
    for _ in 1..MAX_SCANS {
        if best <= BOUND.as_secs_f64() {
            break;
        }
        rescanned = true;
        let Some(secs) = scan() else {
            return (None, true);
        };
        best = best.min(secs);
    }
    (Some(best), rescanned)
}

/// The distinct literals of every string in one rule file.
fn file_literals(source: &str) -> (BTreeSet<Vec<u8>>, Vec<String>) {
    let mut literals = BTreeSet::new();
    let mut without = Vec::new();
    for rule in parse_rules(source) {
        for p in &rule.patterns {
            let found = match p.kind {
                Kind::Text => vec![text_bytes(&p.body)],
                Kind::Regex => regex_literals(&p.body, 3),
                Kind::Hex => continue,
            };
            if found.is_empty() {
                without.push(format!("{} ${}", rule.name, p.id));
            }
            literals.extend(found);
        }
    }
    (literals, without)
}

#[test]
fn every_regex_has_a_literal_for_the_dense_buffers() {
    let mut without = Vec::new();
    let mut regexes = 0usize;
    for path in builtin_rule_files() {
        let source = std::fs::read_to_string(&path).expect("read rule file");
        regexes += parse_rules(&source)
            .iter()
            .flat_map(|r| r.patterns.iter())
            .filter(|p| p.kind == Kind::Regex)
            .count();
        without.extend(file_literals(&source).1);
    }
    assert!(regexes >= 40, "the reader found only {regexes} regexes");
    assert_eq!(without, Vec::<String>::new(), "regexes with no literal of 3+ bytes");
}

#[test]
fn dense_literal_buffers_scan_in_bounded_time() {
    let mut failures = Vec::new();
    let mut worst: Vec<(f64, String)> = Vec::new();
    let mut buffers = 0usize;
    let mut rescanned = 0usize;
    for path in builtin_rule_files() {
        let source = std::fs::read_to_string(&path).expect("read rule file");
        let mut compiler = yara_x::Compiler::new();
        compiler.add_source(source.as_str()).expect("compile rule file");
        let rules = compiler.build();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        for literal in file_literals(&source).0 {
            for filler in FILLERS {
                let mut unit = literal.clone();
                unit.extend_from_slice(filler);
                let data = repeated(&unit, DENSE_SIZE);
                buffers += 1;
                let shape = format!(
                    "{name}: {:?} + {:?}",
                    String::from_utf8_lossy(&literal),
                    String::from_utf8_lossy(filler)
                );
                let (best, again) = min_of_rescans(|| scan_seconds(&rules, &data));
                rescanned += usize::from(again);
                match best {
                    Some(secs) => {
                        if secs > BOUND.as_secs_f64() {
                            failures.push(format!("{shape}: {secs:.2}s"));
                        }
                        worst.push((secs, shape));
                    }
                    None => failures.push(format!("{shape}: timed out after {}s", SCAN_TIMEOUT.as_secs())),
                }
            }
        }
    }
    worst.sort_by(|a, b| b.0.total_cmp(&a.0));
    println!(
        "{buffers} dense buffers of {} KiB, {rescanned} needed a re-scan; slowest (minimum times):",
        DENSE_SIZE / 1024
    );
    for (secs, shape) in worst.iter().take(10) {
        println!("  {secs:.3}s {shape}");
    }
    assert!(buffers > 500, "only {buffers} dense buffers were built");
    assert_eq!(
        failures,
        Vec::<String>::new(),
        "{} buffer(s) over {:?} after up to {MAX_SCANS} scans",
        failures.len(),
        BOUND
    );
}

#[test]
fn generic_adversarial_buffers_scan_in_bounded_time() {
    let all = YaraEngine::load_rules(&builtin_yara_dir()).expect("load built-in rules");
    let mut run_of_199 = base64_text(199);
    run_of_199.push(b'-');
    let buffers: [(&str, Vec<u8>); 3] = [
        ("runs of 199 base64 characters", repeated(&run_of_199, GENERIC_SIZE)),
        ("one unbroken base64 run", base64_text(GENERIC_SIZE)),
        ("pseudo-random bytes", pseudo_random(GENERIC_SIZE)),
    ];
    let mut failures = Vec::new();
    for (name, data) in &buffers {
        let (best, again) = min_of_rescans(|| {
            let t = Instant::now();
            let _ = all.scan(data, &ScanLimits::default());
            Some(t.elapsed().as_secs_f64())
        });
        let secs = best.unwrap_or(f64::INFINITY);
        println!("{name}: {secs:.3}s (minimum; re-scanned: {again})");
        if secs > BOUND.as_secs_f64() {
            failures.push(format!("{name}: {secs:.2}s"));
        }
    }
    assert_eq!(
        failures,
        Vec::<String>::new(),
        "buffer(s) over {BOUND:?} after up to {MAX_SCANS} scans"
    );
}

/// The slowest dense buffer of `size` bytes over `literals` and `FILLERS`,
/// best of five scans each (the minimum filters out preemption on a shared
/// host), with a description of its shape and its repeated unit.
fn worst_dense_cost(rules: &yara_x::Rules, literals: &[Vec<u8>], size: usize) -> (f64, String, Vec<u8>) {
    let mut worst = (0.0_f64, String::new(), Vec::new());
    for literal in literals {
        for filler in FILLERS {
            let mut unit = literal.clone();
            unit.extend_from_slice(filler);
            let data = repeated(&unit, size);
            let secs = (0..5)
                .map(|_| scan_seconds(rules, &data).unwrap_or(f64::INFINITY))
                .fold(f64::INFINITY, f64::min);
            if secs > worst.0 {
                let shape = format!(
                    "{:?}+{:?}",
                    String::from_utf8_lossy(literal),
                    String::from_utf8_lossy(filler)
                );
                worst = (secs, shape, unit);
            }
        }
    }
    worst
}

/// Release-build cost report, one regex at a time.
///
/// For each regex in the
/// built-in files, every dense buffer of its literals at 1 MiB, scanned
/// with a rule that holds only that regex. Prints seconds per MiB for the
/// worst buffer and fails above `PER_REGEX_BUDGET`. Then the ten most
/// expensive of those buffers are scanned with the full rule set (all
/// built-in files through the product loader) and must stay within
/// `FULL_SET_BUDGET`. Run by hand:
///
/// ```text
/// cargo test --release -p prx-sd-signatures --test builtin_rules_scan_time -- --ignored --nocapture
/// ```
#[test]
#[ignore = "release-build cost report; run by hand"]
fn per_regex_cost_report() {
    const MIB: usize = 1024 * 1024;
    const PER_REGEX_BUDGET: f64 = 0.1;
    const FULL_SET_BUDGET: f64 = 0.25;
    let mut over = Vec::new();
    let mut shapes: Vec<(f64, String, Vec<u8>)> = Vec::new();
    for path in builtin_rule_files() {
        let source = std::fs::read_to_string(&path).expect("read rule file");
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        for rule in parse_rules(&source) {
            for p in rule.patterns.iter().filter(|p| p.kind == Kind::Regex) {
                let single = format!("rule t {{ strings: $x = {} condition: $x }}", p.decl);
                let mut compiler = yara_x::Compiler::new();
                compiler.add_source(single.as_str()).expect("compile single regex");
                let rules = compiler.build();
                let worst = worst_dense_cost(&rules, &regex_literals(&p.body, 3), MIB);
                println!("cost\t{:.4}\t{name}\t${}\t{}", worst.0, p.id, worst.1);
                if worst.0 > PER_REGEX_BUDGET {
                    over.push(format!("{name} ${}: {:.3} s/MiB on {}", p.id, worst.0, worst.1));
                }
                shapes.push(worst);
            }
        }
    }
    shapes.sort_by(|a, b| b.0.total_cmp(&a.0));
    let all = YaraEngine::load_rules(&builtin_yara_dir()).expect("load built-in rules");
    for (_, shape, unit) in shapes.iter().take(10) {
        let data = repeated(unit, MIB);
        let secs = (0..5)
            .map(|_| {
                let t = Instant::now();
                let _ = all.scan(&data, &ScanLimits::default());
                t.elapsed().as_secs_f64()
            })
            .fold(f64::INFINITY, f64::min);
        println!("fullset\t{secs:.4}\t{shape}");
        if secs > FULL_SET_BUDGET {
            over.push(format!("full set: {secs:.3} s/MiB on {shape}"));
        }
    }
    assert!(over.is_empty(), "over budget:\n{}", over.join("\n"));
}
