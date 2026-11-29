//! Every built-in YARA rule file under `signatures-db/yara` must compile with
//! YARA-X, on its own and through the product loader, with no errors and no
//! warnings. Files are found by walking the directory, so a new rule file is
//! covered without touching this test.

#![allow(clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};

use prx_sd_signatures::YaraEngine;
use walkdir::WalkDir;

fn builtin_yara_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../signatures-db/yara")
}

fn builtin_rule_files() -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = WalkDir::new(builtin_yara_dir())
        .into_iter()
        .map(|e| e.expect("walk signatures-db/yara"))
        .filter(|e| e.file_type().is_file())
        .map(walkdir::DirEntry::into_path)
        .filter(|p| matches!(p.extension().and_then(|e| e.to_str()), Some("yar" | "yara" | "rule")))
        .collect();
    files.sort();
    files
}

#[test]
fn builtin_rule_directory_is_not_empty() {
    assert!(
        builtin_rule_files().len() >= 12,
        "expected at least 12 rule files under {}",
        builtin_yara_dir().display()
    );
}

#[test]
fn every_builtin_rule_file_compiles_on_its_own() {
    let mut failures = Vec::new();
    for path in builtin_rule_files() {
        let source = std::fs::read_to_string(&path).expect("read rule file");
        let mut compiler = yara_x::Compiler::new();
        if let Err(e) = compiler.add_source(source.as_str()) {
            failures.push(format!("{}: {e}", path.display()));
            continue;
        }
        // Every warning fails, slow_pattern included: patterns are searched
        // before conditions are evaluated, so a pattern without a good atom
        // costs scan time on every file whatever the condition says.
        for w in compiler.warnings() {
            failures.push(format!("{}: warning: {w}", path.display()));
        }
        let rules = compiler.build();
        if rules.iter().len() == 0 {
            failures.push(format!("{}: no rules", path.display()));
        }
    }
    assert!(
        failures.is_empty(),
        "{} built-in rule file problem(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn product_loader_compiles_every_builtin_rule_file() {
    let files = builtin_rule_files();
    let engine = YaraEngine::load_rules(&builtin_yara_dir()).expect("load built-in rules");
    assert_eq!(
        engine.rule_count(),
        files.len(),
        "YaraEngine::load_rules skipped {} of {} built-in rule files",
        files.len().saturating_sub(engine.rule_count()),
        files.len()
    );
}
