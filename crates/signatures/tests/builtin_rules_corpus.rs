//! False-positive corpus scan for the built-in YARA rules. Not a CI test.
//!
//! Loads every file under `signatures-db/yara` through the product loader
//! (`YaraEngine::load_rules`), scans every regular file up to the product's
//! default size limit, and prints one line per match with the rule's
//! `severity` meta (read from the match metadata, as the scanner does):
//!
//! ```text
//! match<TAB>severity<TAB>rule<TAB>path
//! excluded<TAB>severity<TAB>rule<TAB>path
//! ```
//!
//! Inputs, at least one of:
//! - `PRX_SD_CORPUS_DIRS`: directories to walk, separated like `PATH`;
//! - `PRX_SD_CORPUS_LIST`: a file with one path per line (a corpus built
//!   with `find`), scanned as one set.
//!
//! `PRX_SD_CORPUS_EXCLUDE` (separated like `PATH`) lists path prefixes whose
//! matches are printed as `excluded` and never fail the run: the product's
//! own rule files, documents that quote rules, Apple's `XProtect` bundle.
//!
//! It also prints `files<TAB>count<TAB>set` per set, `skipped<TAB>dir` for a
//! directory that does not exist, `slow<TAB>seconds<TAB>path` for a file that
//! took longer than one second, and a count per severity. The test fails only
//! on a match at high or critical (or the EICAR `test` level, which counts as
//! high) outside the excluded prefixes; medium, low and info matches are
//! listed for review.
//!
//! Run it in release mode (YARA-X is slow in debug builds):
//!
//! ```text
//! PRX_SD_CORPUS_DIRS=/usr/bin:/usr/share \
//!   cargo test --release -p prx-sd-signatures --test builtin_rules_corpus -- --ignored --nocapture
//! ```
//!
//! `PRX_SD_CORPUS_TIME_LIMIT_SECS` bounds the run: once it is exceeded no new
//! file is started, and the output says how many files were left out.

#![allow(clippy::expect_used, clippy::panic, clippy::print_stdout)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use prx_sd_signatures::yara::RuleMetaValue;
use prx_sd_signatures::{ScanLimits, YaraEngine};
use walkdir::WalkDir;

/// The product's default `max_file_size` (`ScanConfig`), 100 MiB.
const MAX_FILE_SIZE: u64 = 100 * 1024 * 1024;

fn builtin_yara_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../signatures-db/yara")
}

/// The `severity` meta of a match, lower-cased; `none` when absent.
fn severity_of(m: &prx_sd_signatures::YaraMatch) -> String {
    m.meta.iter().find(|(k, _)| k == "severity").map_or_else(
        || "none".to_string(),
        |(_, v)| match v {
            RuleMetaValue::Text(t) => t.to_lowercase(),
            RuleMetaValue::Integer(i) => i.to_string(),
            RuleMetaValue::Float(f) => f.to_string(),
            RuleMetaValue::Bool(b) => b.to_string(),
        },
    )
}

/// Severities that make a file Malicious: high, critical, and the EICAR
/// rules' `test`, which the product classifies as high.
fn is_acting(severity: &str) -> bool {
    matches!(severity, "high" | "critical" | "test")
}

fn regular_files(dir: &Path) -> Vec<PathBuf> {
    WalkDir::new(dir)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .filter(|e| e.metadata().is_ok_and(|m| m.len() > 0 && m.len() <= MAX_FILE_SIZE))
        .map(walkdir::DirEntry::into_path)
        .collect()
}

/// Shared state of one directory scan.
struct Walk<'a> {
    engine: &'a YaraEngine,
    files: &'a [PathBuf],
    exclude: &'a [PathBuf],
    next: AtomicUsize,
    scanned: AtomicUsize,
    out_of_time: AtomicBool,
    started: Instant,
    limit: Option<Duration>,
}

impl Walk<'_> {
    /// Scan files until none is left or the time limit is reached, sending
    /// one output line per match and per slow file.
    fn work(&self, tx: &mpsc::Sender<String>) {
        loop {
            if self.limit.is_some_and(|l| self.started.elapsed() > l) {
                self.out_of_time.store(true, Ordering::Relaxed);
                return;
            }
            let Some(path) = self.files.get(self.next.fetch_add(1, Ordering::Relaxed)) else {
                return;
            };
            let Ok(data) = std::fs::read(path) else {
                continue;
            };
            let t = Instant::now();
            let matches = self.engine.scan(&data, &ScanLimits::default()).matches();
            let secs = t.elapsed().as_secs_f64();
            self.scanned.fetch_add(1, Ordering::Relaxed);
            if secs > 1.0 {
                let _ = tx.send(format!("slow\t{secs:.2}\t{}", path.display()));
            }
            let kind = if self.exclude.iter().any(|e| path.starts_with(e)) {
                "excluded"
            } else {
                "match"
            };
            for m in matches {
                let _ = tx.send(format!("{kind}\t{}\t{}\t{}", severity_of(&m), m.name, path.display()));
            }
        }
    }
}

#[test]
#[ignore = "scans local directories and file lists; run by hand"]
fn builtin_rules_quiet_on_local_corpus() {
    let split = |name: &str| -> Vec<PathBuf> {
        std::env::var_os(name).map_or_else(Vec::new, |v| std::env::split_paths(&v).collect())
    };
    let dirs = split("PRX_SD_CORPUS_DIRS");
    let exclude = split("PRX_SD_CORPUS_EXCLUDE");
    let list = std::env::var_os("PRX_SD_CORPUS_LIST").map(PathBuf::from);
    assert!(
        !dirs.is_empty() || list.is_some(),
        "set PRX_SD_CORPUS_DIRS or PRX_SD_CORPUS_LIST"
    );
    let limit = std::env::var("PRX_SD_CORPUS_TIME_LIMIT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .map(Duration::from_secs);

    let mut sets: Vec<(String, Vec<PathBuf>)> = Vec::new();
    for dir in dirs {
        if dir.is_dir() {
            sets.push((dir.display().to_string(), regular_files(&dir)));
        } else {
            println!("skipped\t{}", dir.display());
        }
    }
    if let Some(list) = list {
        let text = std::fs::read_to_string(&list).expect("read PRX_SD_CORPUS_LIST");
        let files = text
            .lines()
            .filter(|l| !l.is_empty())
            .map(PathBuf::from)
            .filter(|p| {
                std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file() && m.len() > 0 && m.len() <= MAX_FILE_SIZE)
            })
            .collect();
        sets.push((list.display().to_string(), files));
    }

    let engine = YaraEngine::load_rules(&builtin_yara_dir()).expect("load built-in rules");
    let started = Instant::now();
    let threads = std::thread::available_parallelism().map_or(4, std::num::NonZero::get);
    let mut acting = 0usize;
    let mut by_severity: std::collections::BTreeMap<(String, String), usize> = std::collections::BTreeMap::new();

    for (label, files) in sets {
        let walk = Walk {
            engine: &engine,
            files: &files,
            exclude: &exclude,
            next: AtomicUsize::new(0),
            scanned: AtomicUsize::new(0),
            out_of_time: AtomicBool::new(false),
            started,
            limit,
        };
        let (tx, rx) = mpsc::channel::<String>();
        std::thread::scope(|s| {
            for _ in 0..threads {
                let tx = tx.clone();
                let walk = &walk;
                s.spawn(move || walk.work(&tx));
            }
            drop(tx);
            for line in rx {
                let mut fields = line.split('\t');
                let kind = fields.next().unwrap_or_default().to_string();
                if kind == "match" || kind == "excluded" {
                    let severity = fields.next().unwrap_or_default().to_string();
                    if kind == "match" && is_acting(&severity) {
                        acting += 1;
                    }
                    *by_severity.entry((kind, severity)).or_default() += 1;
                }
                println!("{line}");
            }
        });
        let done = walk.scanned.load(Ordering::Relaxed);
        println!("files\t{done}\t{label}");
        if walk.out_of_time.load(Ordering::Relaxed) {
            println!(
                "time limit reached\t{} of {} files not scanned\t{label}",
                files.len().saturating_sub(done),
                files.len()
            );
        }
    }
    for ((kind, severity), count) in &by_severity {
        println!("count\t{kind}\t{severity}\t{count}");
    }
    println!("elapsed\t{:.1}s", started.elapsed().as_secs_f64());
    assert_eq!(
        acting, 0,
        "{acting} match(es) at high or critical outside the excluded paths"
    );
}
