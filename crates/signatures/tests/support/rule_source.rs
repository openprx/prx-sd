//! A small, deliberately limited reader for the built-in YARA rule sources,
//! shared by the rule tests. It understands only what the built-in files
//! use: one `rule NAME` block per rule, one string declaration per line in
//! the `strings:` section (`$id = "text" mods`, `$id = /regex/ mods` or
//! `$id = { hex }`), and a `condition:` section that runs to the closing `}`
//! at the start of a line. It is not a YARA parser; the tests that use it
//! fail loudly when it finds nothing to work on.

use std::path::{Path, PathBuf};

use walkdir::WalkDir;

pub fn builtin_yara_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../signatures-db/yara")
}

pub fn builtin_rule_files() -> Vec<PathBuf> {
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Text,
    Regex,
    Hex,
}

/// One string declaration of a rule.
#[derive(Debug, Clone)]
pub struct Pattern {
    pub id: String,
    pub kind: Kind,
    /// The text between the quotes or slashes, as written in the source.
    pub body: String,
    /// The whole right-hand side, modifiers included.
    pub decl: String,
    /// The modifier letters right after a regex's closing slash (`is` in
    /// `/x/is nocase`); empty for text and hex strings.
    pub flags: String,
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub name: String,
    /// The `severity` value in the `meta:` section, if any.
    pub severity: Option<String>,
    pub patterns: Vec<Pattern>,
    pub condition: String,
}

/// Every rule in `source`.
pub fn parse_rules(source: &str) -> Vec<Rule> {
    let mut rules = Vec::new();
    let mut current: Option<Rule> = None;
    let mut in_condition = false;
    for line in source.lines() {
        let trimmed = line.trim();
        if let Some(rest) = line.strip_prefix("rule ") {
            let name = rest.split_whitespace().next().unwrap_or_default().to_string();
            current = Some(Rule {
                name,
                severity: None,
                patterns: Vec::new(),
                condition: String::new(),
            });
            in_condition = false;
            continue;
        }
        let Some(rule) = current.as_mut() else {
            continue;
        };
        if line.starts_with('}') {
            if let Some(done) = current.take() {
                rules.push(done);
            }
            in_condition = false;
            continue;
        }
        if trimmed == "condition:" {
            in_condition = true;
            continue;
        }
        if in_condition {
            let code = trimmed.split("//").next().unwrap_or_default();
            rule.condition.push_str(code);
            rule.condition.push('\n');
            continue;
        }
        if let Some(value) = trimmed.strip_prefix("severity = ") {
            rule.severity = Some(value.trim_matches('"').to_string());
            continue;
        }
        if let Some(p) = parse_pattern(trimmed) {
            rule.patterns.push(p);
        }
    }
    rules
}

fn parse_pattern(line: &str) -> Option<Pattern> {
    let rest = line.strip_prefix('$')?;
    let (id, value) = rest.split_once('=')?;
    let id = id.trim().to_string();
    let decl = value.trim().to_string();
    let (kind, close) = match decl.chars().next()? {
        '"' => (Kind::Text, '"'),
        '/' => (Kind::Regex, '/'),
        '{' => (Kind::Hex, '}'),
        _ => return None,
    };
    let inner = decl.get(1..)?;
    let mut end = None;
    let mut escaped = false;
    for (i, c) in inner.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' && kind != Kind::Hex {
            escaped = true;
        } else if c == close {
            end = Some(i);
            break;
        }
    }
    let end = end?;
    let body = inner.get(..end)?.to_string();
    let flags = if kind == Kind::Regex {
        inner
            .get(end + 1..)
            .unwrap_or_default()
            .chars()
            .take_while(char::is_ascii_alphabetic)
            .collect()
    } else {
        String::new()
    };
    Some(Pattern {
        id,
        kind,
        body,
        decl,
        flags,
    })
}

/// The bytes of a text string, with YARA's escapes resolved.
pub fn text_bytes(body: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            let mut buf = [0_u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            continue;
        }
        match chars.next() {
            Some('n') => out.push(b'\n'),
            Some('r') => out.push(b'\r'),
            Some('t') => out.push(b'\t'),
            Some('x') => {
                let hex: String = chars.by_ref().take(2).collect();
                out.push(u8::from_str_radix(&hex, 16).unwrap_or(0));
            }
            Some(other) => {
                let mut buf = [0_u8; 4];
                out.extend_from_slice(other.encode_utf8(&mut buf).as_bytes());
            }
            None => out.push(b'\\'),
        }
    }
    out
}

/// Every run of at least `min` literal bytes in a regex, in order. A byte
/// that a quantifier makes optional or repeatable ends the run before it;
/// classes, groups, alternation, anchors and class escapes (`\s`, `\d`, ...)
/// end a run.
pub fn regex_literals(body: &str, min: usize) -> Vec<Vec<u8>> {
    let mut runs = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    let mut last_was_literal = false;
    let flush = |cur: &mut Vec<u8>, runs: &mut Vec<Vec<u8>>| {
        if cur.len() >= min {
            runs.push(cur.clone());
        }
        cur.clear();
    };
    let chars: Vec<char> = body.chars().collect();
    let mut i = 0;
    while let Some(&c) = chars.get(i) {
        i += 1;
        match c {
            '\\' => {
                let Some(&e) = chars.get(i) else { break };
                i += 1;
                match e {
                    'd' | 'D' | 'w' | 'W' | 's' | 'S' | 'b' | 'B' => {
                        flush(&mut cur, &mut runs);
                        last_was_literal = false;
                    }
                    'n' => {
                        cur.push(b'\n');
                        last_was_literal = true;
                    }
                    't' => {
                        cur.push(b'\t');
                        last_was_literal = true;
                    }
                    'r' => {
                        cur.push(b'\r');
                        last_was_literal = true;
                    }
                    'x' => {
                        let hex: String = chars.iter().skip(i).take(2).collect();
                        i += 2;
                        cur.push(u8::from_str_radix(&hex, 16).unwrap_or(0));
                        last_was_literal = true;
                    }
                    other => {
                        let mut buf = [0_u8; 4];
                        cur.extend_from_slice(other.encode_utf8(&mut buf).as_bytes());
                        last_was_literal = true;
                    }
                }
            }
            '[' => {
                flush(&mut cur, &mut runs);
                i = class_end(&chars, i);
                last_was_literal = false;
            }
            '(' | ')' | '|' | '.' | '^' | '$' => {
                flush(&mut cur, &mut runs);
                if c == '(' && chars.get(i) == Some(&'?') {
                    i += 2;
                }
                last_was_literal = false;
            }
            '?' | '*' | '+' | '{' => {
                if c == '{' {
                    while let Some(&q) = chars.get(i) {
                        i += 1;
                        if q == '}' {
                            break;
                        }
                    }
                }
                if last_was_literal {
                    cur.pop();
                }
                flush(&mut cur, &mut runs);
                last_was_literal = false;
            }
            other => {
                let mut buf = [0_u8; 4];
                cur.extend_from_slice(other.encode_utf8(&mut buf).as_bytes());
                last_was_literal = true;
            }
        }
    }
    flush(&mut cur, &mut runs);
    runs
}

/// Index just past the `]` that closes a class opened before `start`.
fn class_end(chars: &[char], start: usize) -> usize {
    let mut i = start;
    if chars.get(i) == Some(&'^') {
        i += 1;
    }
    if chars.get(i) == Some(&']') {
        i += 1;
    }
    while let Some(&c) = chars.get(i) {
        i += 1;
        match c {
            '\\' => i += 1,
            ']' => return i,
            _ => {}
        }
    }
    i
}

/// The unbounded repetitions (`*`, `+`, `{n,}`) in a regex, outside
/// classes and escapes, as the text that carries them.
pub fn unbounded_quantifiers(body: &str) -> Vec<String> {
    let chars: Vec<char> = body.chars().collect();
    let mut found = Vec::new();
    let mut i = 0;
    while let Some(&c) = chars.get(i) {
        i += 1;
        match c {
            '\\' => i += 1,
            '[' => i = class_end(&chars, i),
            '*' | '+' => found.push(context(&chars, i)),
            '{' => {
                let mut quant = String::new();
                while let Some(&q) = chars.get(i) {
                    i += 1;
                    if q == '}' {
                        break;
                    }
                    quant.push(q);
                }
                if quant.ends_with(',') {
                    found.push(context(&chars, i));
                }
            }
            _ => {}
        }
    }
    found
}

fn context(chars: &[char], end: usize) -> String {
    let start = end.saturating_sub(16);
    chars.iter().skip(start).take(end - start).collect()
}

/// The prefixes of every `$prefix*` set in a condition.
pub fn wildcard_prefixes(condition: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = condition;
    while let Some(pos) = rest.find('$') {
        let after = rest.get(pos + 1..).unwrap_or_default();
        let name: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let tail = after.get(name.len()..).unwrap_or_default();
        if tail.starts_with('*') {
            out.push(name);
        }
        rest = tail;
    }
    out
}
