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

#[path = "support/rule_source.rs"]
#[allow(dead_code)]
mod rule_source;

/// Every repetition in a built-in regex is bounded. YARA-X verifies a regex
/// from its atom; an unbounded `*`, `+` or `{n,}` next to the atom can run
/// across every earlier copy of the atom, which makes a crafted file cost
/// quadratic time.
#[test]
fn builtin_regexes_have_no_unbounded_repetition() {
    let mut found = Vec::new();
    let mut regexes = 0usize;
    for path in builtin_rule_files() {
        let source = std::fs::read_to_string(&path).expect("read rule file");
        for rule in rule_source::parse_rules(&source) {
            for p in rule.patterns.iter().filter(|p| p.kind == rule_source::Kind::Regex) {
                regexes += 1;
                for at in rule_source::unbounded_quantifiers(&p.body) {
                    found.push(format!("{} {} ${}: ...{at}", path.display(), rule.name, p.id));
                }
            }
        }
    }
    assert!(regexes >= 40, "the reader found only {regexes} regexes");
    assert!(found.is_empty(), "unbounded repetition in:\n{}", found.join("\n"));
}

/// Every `$prefix*` set selects only what its name promises: identifiers
/// whose remainder after the prefix is digits (or nothing), unless the
/// prefix ends in `_`, which marks a deliberate family (`$act_*`).
/// `$lib*` selecting `$libc1` is the mistake this catches.
#[test]
fn wildcard_sets_select_only_numbered_members() {
    let mut wrong = Vec::new();
    let mut sets = 0usize;
    for path in builtin_rule_files() {
        let source = std::fs::read_to_string(&path).expect("read rule file");
        for rule in rule_source::parse_rules(&source) {
            for prefix in rule_source::wildcard_prefixes(&rule.condition) {
                sets += 1;
                if prefix.ends_with('_') {
                    continue;
                }
                for p in rule.patterns.iter().filter(|p| p.id.starts_with(&prefix)) {
                    let rest = p.id.get(prefix.len()..).unwrap_or_default();
                    if !rest.chars().all(|c| c.is_ascii_digit()) {
                        wrong.push(format!(
                            "{} {}: ${prefix}* selects ${}",
                            path.display(),
                            rule.name,
                            p.id
                        ));
                    }
                }
            }
        }
    }
    assert!(sets >= 100, "the reader found only {sets} wildcard sets");
    assert!(
        wrong.is_empty(),
        "wildcard sets select unintended patterns:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn wildcard_guard_catches_a_prefix_collision() {
    let source = "rule t\n{\n    strings:\n        $lib1 = \"a\"\n        $libc1 = \"b\"\n    condition:\n        1 of ($lib*)\n}\n";
    let rules = rule_source::parse_rules(source);
    let rule = rules.first().expect("one rule");
    assert_eq!(rule_source::wildcard_prefixes(&rule.condition), vec!["lib".to_string()]);
    assert_eq!(rule.patterns.len(), 2);
    let selected: Vec<&str> = rule
        .patterns
        .iter()
        .map(|p| p.id.as_str())
        .filter(|id| id.starts_with("lib"))
        .collect();
    assert_eq!(selected, vec!["lib1", "libc1"]);
}

#[test]
fn unbounded_quantifier_check_sees_through_classes_and_escapes() {
    assert_eq!(
        rule_source::unbounded_quantifiers(r"a[+*]{0,4}\+\*b{1,2}"),
        Vec::<String>::new()
    );
    assert_eq!(rule_source::unbounded_quantifiers(r"a\s*b").len(), 1);
    assert_eq!(rule_source::unbounded_quantifiers(r"(x[^\n]+)").len(), 1);
    assert_eq!(rule_source::unbounded_quantifiers(r"a{3,}").len(), 1);
    assert_eq!(
        rule_source::regex_literals(r"curl\s.{0,40}--upload-file", 3),
        vec![b"curl".to_vec(), b"--upload-file".to_vec()]
    );
    assert_eq!(
        rule_source::regex_literals(r"\/release_agent\b", 3),
        vec![b"/release_agent".to_vec()]
    );
    assert_eq!(
        rule_source::regex_literals(r"python[0-9.]{0,4}x", 3),
        vec![b"python".to_vec()]
    );
    assert_eq!(rule_source::regex_literals(r"abcd?e", 3), vec![b"abc".to_vec()]);
}
