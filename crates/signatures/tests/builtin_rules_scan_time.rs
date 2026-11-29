//! Scan-time budget for the built-in YARA rules.
//!
//! YARA-X searches every pattern before it evaluates any condition, so a
//! pattern without a good literal atom (a bare run of a character class, a
//! regex that starts with a class) costs time on every scanned file whatever
//! its rule's condition says. This test builds adversarial buffers at run
//! time and requires that scanning them with every built-in rule file stays
//! within a multiple of scanning them with `eicar.yar` alone (one literal
//! pattern), with an absolute floor so a loaded machine does not make it
//! flaky. A further buffer packs the literal anchors of the built-in regexes
//! back to back to bound their verification cost; only the floor applies
//! to it.
//!
//! Measured on round 1's rules (release build, 8 MiB): 23.5 s for the
//! 199-character runs and 6.6 s for the unbroken run, against a 4 s floor.

#![allow(clippy::expect_used, clippy::panic, clippy::print_stdout)]

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use prx_sd_signatures::YaraEngine;

/// Size of each adversarial buffer.
const BUFFER_SIZE: usize = 8 * 1024 * 1024;

/// Size of the dense-anchors buffer. It holds nothing but regex anchors, so
/// it measures verification cost, not the search; `eicar.yar` has no regex,
/// so for this buffer only the floor applies.
const DENSE_SIZE: usize = 1024 * 1024;

/// Allowed ratio of the full rule set to `eicar.yar` alone.
const MAX_RATIO: u32 = 5;

/// Below this the full rule set always passes: fixed costs and the ordinary
/// work of a few hundred literal patterns, in a debug build on a busy runner.
const FLOOR: Duration = Duration::from_secs(4);

const B64_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn builtin_yara_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../signatures-db/yara")
}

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

/// Runs of 199 base64 characters, each ended by a byte outside the alphabet:
/// one short of the 200 a bare `[A-Za-z0-9+/=]{200}` needs, so such a
/// pattern is retried at every position and never matches.
fn runs_of_199() -> Vec<u8> {
    let mut unit = base64_text(199);
    unit.push(b'-');
    repeated(&unit, BUFFER_SIZE)
}

/// The literal anchors of every built-in regex, packed without line breaks
/// and each followed by base64 text, so each anchor's verification runs as
/// far as the pattern allows.
fn dense_anchors() -> Vec<u8> {
    let anchors: &[&[u8]] = &[
        b"eval(atob(\"",
        b"exec(base64.b64decode(b'",
        b"| base64 -d | ",
        b"curl -F ",
        b"wget --post-file=",
        b"tar czf - ",
        b"nslookup $(",
        b"nsenter -t 1 ",
        b"echo 1 > release_agent",
        b"mount /dev/sda1 ",
        b"-v /:/",
        b"os.dup2(s.fileno(), ",
        b"open(STDIN, \">&",
        b"socat tcp-connect:",
        b".gets IO.popen(",
        b"preg_replace(\"/",
        b"proc_open($_GET",
        b"system($_POST",
        b"* * * * ",
        b"@reboot ",
        b"ExecStart=",
        b"echo ssh-rsa AAAA",
        b"ssh-rsa AAAA",
        b"chattr +i ",
        b"sed -i ",
        b"useradd -o ",
        b"> /var/log/",
        b"security find-generic-password ",
        b"security dump-keychain ",
        b"cp Keychains/login.keychain",
        b"launchctl setenv ",
        b"DYLD_INSERT_LIBRARIES=",
        b"scp -r ",
        b"zip -r ",
    ];
    let filler = base64_text(64);
    let mut unit = Vec::new();
    for a in anchors {
        unit.extend_from_slice(a);
        unit.extend_from_slice(&filler);
        unit.push(b' ');
    }
    repeated(&unit, DENSE_SIZE)
}

fn best_of_two(engine: &YaraEngine, data: &[u8]) -> Duration {
    (0..2)
        .map(|_| {
            let t = Instant::now();
            let _ = engine.scan(data);
            t.elapsed()
        })
        .min()
        .unwrap_or_default()
}

#[test]
fn builtin_rules_scan_adversarial_buffers_in_bounded_time() {
    let all = YaraEngine::load_rules(&builtin_yara_dir()).expect("load built-in rules");

    let eicar_dir = tempfile::tempdir().expect("temp dir");
    std::fs::copy(
        builtin_yara_dir().join("test/eicar.yar"),
        eicar_dir.path().join("eicar.yar"),
    )
    .expect("copy eicar.yar");
    let eicar = YaraEngine::load_rules(eicar_dir.path()).expect("load eicar.yar");
    assert_eq!(eicar.rule_count(), 1);

    let buffers: [(&str, Vec<u8>); 4] = [
        ("runs of 199 base64 characters", runs_of_199()),
        ("one unbroken base64 run", base64_text(BUFFER_SIZE)),
        ("pseudo-random bytes", pseudo_random(BUFFER_SIZE)),
        ("dense regex anchors", dense_anchors()),
    ];

    let mut failures = Vec::new();
    for (name, data) in &buffers {
        let base = best_of_two(&eicar, data);
        let full = best_of_two(&all, data);
        let budget = (base * MAX_RATIO).max(FLOOR);
        println!(
            "{name}: all rules {:.3}s, eicar.yar {:.3}s, ratio {:.1}, budget {:.3}s",
            full.as_secs_f64(),
            base.as_secs_f64(),
            full.as_secs_f64() / base.as_secs_f64().max(f64::EPSILON),
            budget.as_secs_f64()
        );
        if full > budget {
            failures.push(format!(
                "{name}: {:.3}s with all rules, budget {:.3}s",
                full.as_secs_f64(),
                budget.as_secs_f64()
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
