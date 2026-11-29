//! False-positive corpus scan for the built-in YARA rules. Not a CI test.
//!
//! Loads every file under `signatures-db/yara` through the product loader
//! (`YaraEngine::load_rules`), walks the directories named in
//! `PRX_SD_CORPUS_DIRS` (separated like `PATH`), scans every regular file up
//! to the product's default size limit, and prints one line per match:
//!
//! ```text
//! match<TAB>rule<TAB>path
//! ```
//!
//! It also prints `files<TAB>count<TAB>dir` per directory, `skipped<TAB>dir`
//! for a directory that does not exist, and `slow<TAB>seconds<TAB>path` for a
//! file that took longer than one second. The test fails if anything matched.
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

use prx_sd_signatures::YaraEngine;
use walkdir::WalkDir;

/// The product's default `max_file_size` (`ScanConfig`), 100 MiB.
const MAX_FILE_SIZE: u64 = 100 * 1024 * 1024;

fn builtin_yara_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../signatures-db/yara")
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
            let matches = self.engine.scan(&data);
            let secs = t.elapsed().as_secs_f64();
            self.scanned.fetch_add(1, Ordering::Relaxed);
            if secs > 1.0 {
                let _ = tx.send(format!("slow\t{secs:.2}\t{}", path.display()));
            }
            for m in matches {
                let _ = tx.send(format!("match\t{}\t{}", m.name, path.display()));
            }
        }
    }
}

#[test]
#[ignore = "scans local directories named in PRX_SD_CORPUS_DIRS; run by hand"]
fn builtin_rules_quiet_on_local_corpus() {
    let dirs: Vec<PathBuf> =
        std::env::var_os("PRX_SD_CORPUS_DIRS").map_or_else(Vec::new, |v| std::env::split_paths(&v).collect());
    assert!(!dirs.is_empty(), "set PRX_SD_CORPUS_DIRS to the directories to scan");
    let limit = std::env::var("PRX_SD_CORPUS_TIME_LIMIT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .map(Duration::from_secs);

    let engine = YaraEngine::load_rules(&builtin_yara_dir()).expect("load built-in rules");
    let started = Instant::now();
    let threads = std::thread::available_parallelism().map_or(4, std::num::NonZero::get);
    let mut total_matches = 0usize;

    for dir in dirs {
        if !dir.is_dir() {
            println!("skipped\t{}", dir.display());
            continue;
        }
        let files = regular_files(&dir);
        let walk = Walk {
            engine: &engine,
            files: &files,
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
                if line.starts_with("match\t") {
                    total_matches += 1;
                }
                println!("{line}");
            }
        });
        let done = walk.scanned.load(Ordering::Relaxed);
        println!("files\t{done}\t{}", dir.display());
        if walk.out_of_time.load(Ordering::Relaxed) {
            println!(
                "time limit reached\t{} of {} files not scanned\t{}",
                files.len().saturating_sub(done),
                files.len(),
                dir.display()
            );
        }
    }
    println!("elapsed\t{:.1}s", started.elapsed().as_secs_f64());
    assert_eq!(
        total_matches, 0,
        "{total_matches} built-in rule match(es) on the corpus"
    );
}
