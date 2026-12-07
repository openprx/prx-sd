//! Licence and provenance checks over the crate's own sources (design 12).
//!
//! - `notices_cover_every_ported_file`: every file whose header says
//!   "Adapted from" is listed in the repository's `THIRD_PARTY_NOTICES.md`,
//!   either by path or by a `<dir>/*.<ext>` pattern, and its upstream commit
//!   is named there.
//! - `no_idea_only_source_copied`: projects credited for ideas only (fickling,
//!   weight-inspect) leave no identifiers or file names of theirs in the crate.

use std::fs;
use std::path::{Path, PathBuf};

/// Lines at the top of a file searched for the "Adapted from" header.
const HEADER_LINES: usize = 5;
const HEADER_PREFIX: &str = "Adapted from ";

/// Distinctive identifiers of fickling and weight-inspect. Generic words
/// (pickle opcode names, Python standard library names) are facts and are not
/// listed.
const IDEA_ONLY_IDENTIFIERS: &[&str] = &[
    // fickling
    "FicklingMLUnpickler",
    "NonStandardImports",
    "OvertlyBadEvals",
    "UnusedVariables",
    "DuplicateProtoAnalysis",
    "MisplacedProtoAnalysis",
    "ExpansionAttackAnalysis",
    "OpcodeCrossesFrame",
    "FrameReopened",
    "MLAllowlist",
    "InterpreterLimits",
    "BadCalls",
    "DottedGlobals",
    "check_safety",
    // weight-inspect
    "compute_structural_hash",
    "CanonicalSerializer",
    "CanonicalValue",
    "GGUFParserError",
    "SafetensorsParserError",
    "OnnxParserError",
    "TensorChange",
    "MetadataChange",
];

/// Source file names of those projects.
const IDEA_ONLY_FILE_NAMES: &[&str] = &[
    "fickle.py",
    "polyglot.py",
    "import_hook.py",
    "analysis.py",
    "ml_allowlist.py",
];

/// This file names the identifiers above and is exempt from the scan.
const SELF: &str = "tests/notices.rs";

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Every file under `dir`, skipping build output, fuzz corpora and hidden directories.
fn files_under(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if entry.file_type()?.is_dir() {
            if matches!(name.as_ref(), "target" | "corpus" | "artifacts" | "coverage") || name.starts_with('.') {
                continue;
            }
            files_under(&path, out)?;
        } else {
            out.push(path);
        }
    }
    Ok(())
}

/// Path relative to the repository root, with `/` separators.
fn repo_path(path: &Path) -> Option<String> {
    let root = crate_dir().parent()?.parent()?.to_path_buf();
    let rel = path.strip_prefix(root).ok()?;
    Some(
        rel.components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/"),
    )
}

/// The "Adapted from" header of `text`: the rest of the line after the prefix.
fn ported_header(text: &str) -> Option<&str> {
    text.lines().take(HEADER_LINES).find_map(|line| {
        line.find(HEADER_PREFIX)
            .map(|at| line.get(at + HEADER_PREFIX.len()..).unwrap_or_default())
    })
}

/// The upstream commit named in a header: the word after " at ".
fn header_commit(header: &str) -> Option<&str> {
    let rest = header.split(" at ").nth(1)?;
    rest.split_whitespace().next()
}

/// Whether the notice lists `path` itself or a `<dir>/*.<ext>` pattern covering it.
fn notice_covers(notice: &str, path: &str) -> bool {
    if notice.contains(&format!("`{path}`")) {
        return true;
    }
    let Some((dir, file)) = path.rsplit_once('/') else {
        return false;
    };
    let Some((_, ext)) = file.rsplit_once('.') else {
        return false;
    };
    notice.contains(&format!("`{dir}/*.{ext}`"))
}

/// Problems with one ported file, empty when it is covered.
fn coverage_problems(notice: &str, path: &str, text: &str) -> Vec<String> {
    let Some(header) = ported_header(text) else {
        return Vec::new();
    };
    let mut problems = Vec::new();
    if !notice_covers(notice, path) {
        problems.push(format!("{path}: not listed in THIRD_PARTY_NOTICES.md"));
    }
    if !header.contains("See THIRD_PARTY_NOTICES.md") {
        problems.push(format!("{path}: header does not point to THIRD_PARTY_NOTICES.md"));
    }
    match header_commit(header) {
        Some(commit) if notice.contains(&format!("`{commit}`")) => {}
        Some(commit) => problems.push(format!("{path}: commit {commit} not named in THIRD_PARTY_NOTICES.md")),
        None => problems.push(format!("{path}: header names no commit")),
    }
    problems
}

/// Identifiers and file names of idea-only projects found in one file.
fn idea_only_hits(path: &str, text: &str) -> Vec<String> {
    let mut hits: Vec<String> = IDEA_ONLY_IDENTIFIERS
        .iter()
        .filter(|id| text.contains(*id))
        .map(|id| format!("{path}: contains `{id}`"))
        .collect();
    let file = path.rsplit('/').next().unwrap_or(path);
    if IDEA_ONLY_FILE_NAMES.contains(&file) {
        hits.push(format!("{path}: file named like an idea-only upstream source"));
    }
    hits
}

#[test]
fn notices_cover_every_ported_file() {
    let root = crate_dir().parent().unwrap().parent().unwrap().to_path_buf();
    let notice = fs::read_to_string(root.join("THIRD_PARTY_NOTICES.md")).unwrap();
    for section in [
        "## ModelAudit",
        "## picklescan",
        "## gguf-radar",
        "## canary",
        "## Credits without code",
    ] {
        assert!(notice.contains(section), "THIRD_PARTY_NOTICES.md lacks {section}");
    }
    assert!(notice.contains("Copyright (c) 2025 Promptfoo, Inc."));
    assert!(notice.contains("Permission is hereby granted, free of charge"));

    let mut files = Vec::new();
    files_under(&crate_dir(), &mut files).unwrap();
    let mut problems = Vec::new();
    for file in files {
        let Ok(text) = fs::read_to_string(&file) else {
            continue; // binary data has no header
        };
        let path = repo_path(&file).unwrap();
        if path.ends_with(SELF) {
            continue;
        }
        problems.extend(coverage_problems(&notice, &path, &text));
    }
    assert!(problems.is_empty(), "{problems:#?}");
}

#[test]
fn notice_matcher_accepts_paths_and_patterns_and_reports_gaps() {
    let notice = "- Commit: `8d394c4`\n- Files: `crates/models/src/pickle/vm/*.rs`, `crates/models/src/x.rs`\n";
    let ported =
        "// Adapted from promptfoo/modelaudit packages/a.rs at 8d394c4 (MIT). See THIRD_PARTY_NOTICES.md.\nfn f() {}\n";
    assert_eq!(
        coverage_problems(notice, "crates/models/src/pickle/vm/stack.rs", ported),
        Vec::<String>::new()
    );
    assert_eq!(
        coverage_problems(notice, "crates/models/src/x.rs", ported),
        Vec::<String>::new()
    );
    // Not listed, and a pattern for another extension does not cover it.
    assert_eq!(
        coverage_problems(notice, "crates/models/src/pickle/vm/stack.py", ported).len(),
        1
    );
    assert_eq!(coverage_problems(notice, "crates/models/src/y.rs", ported).len(), 1);
    // Unknown commit and missing pointer are reported.
    let other = "// Adapted from x/y z.rs at 1234567 (MIT).\n";
    assert_eq!(coverage_problems(notice, "crates/models/src/x.rs", other).len(), 2);
    // A header below the first lines is not a header; plain files pass.
    let late = format!("{}// Adapted from x at 1 (MIT).\n", "\n".repeat(HEADER_LINES));
    assert_eq!(
        coverage_problems(notice, "crates/models/src/z.rs", &late),
        Vec::<String>::new()
    );
    assert_eq!(
        coverage_problems(notice, "crates/models/src/z.rs", "fn main() {}\n"),
        Vec::<String>::new()
    );
}

#[test]
fn no_idea_only_source_copied() {
    let mut files = Vec::new();
    files_under(&crate_dir(), &mut files).unwrap();
    let mut hits = Vec::new();
    for file in files {
        let path = repo_path(&file).unwrap();
        if path.ends_with(SELF) {
            continue;
        }
        let text = fs::read(&file)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .unwrap();
        hits.extend(idea_only_hits(&path, &text));
    }
    assert_eq!(hits, Vec::<String>::new());
}

#[test]
fn idea_only_scan_finds_identifiers_and_file_names() {
    assert_eq!(
        idea_only_hits("crates/models/src/a.rs", "struct OvertlyBadEvals;").len(),
        1
    );
    assert_eq!(idea_only_hits("crates/models/src/polyglot.py", "").len(), 1);
    assert_eq!(
        idea_only_hits("crates/models/src/detect/mod.rs", "polyglot ranking of readings"),
        Vec::<String>::new()
    );
}
