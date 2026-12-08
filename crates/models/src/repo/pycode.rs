//! A small Python token scanner and the code rules built on it: the
//! primitives of repository code referenced by `auto_map` (PM-REPO-003) and
//! the TorchScript code members of an archive (PM-REPO-009, PM-REPO-013).
//!
//! Nothing is parsed into a syntax tree and nothing is run. The scanner splits
//! each line into dotted names, punctuation, numbers and strings; strings and
//! comments are skipped, so a word in a docstring or a comment is not a hit.

use crate::budget::{Budget, Limit, StepKind};

/// One token of a line. Dotted names are kept whole (`os.system`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tok<'a> {
    Chain(&'a str),
    Punct(u8),
    Num,
    Str,
}

/// A string literal that continues over lines.
#[derive(Debug, Clone, Copy, Default)]
struct Triple(Option<u8>);

const fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c >= 0x80
}

const fn is_ident(c: u8) -> bool {
    is_ident_start(c) || c.is_ascii_digit()
}

fn is_prefix(word: &str) -> bool {
    word.len() <= 2
        && !word.is_empty()
        && word
            .bytes()
            .all(|c| matches!(c.to_ascii_lowercase(), b'r' | b'b' | b'f' | b'u'))
}

/// Finds the end of a string body that starts at `from`; the index after the
/// closing quote, or `None` when the line ends first.
fn string_end(bytes: &[u8], from: usize, quote: u8, triple: bool) -> Option<usize> {
    let mut i = from;
    while let Some(&c) = bytes.get(i) {
        if c == b'\\' {
            i = i.saturating_add(2);
            continue;
        }
        if c == quote {
            if !triple {
                return Some(i.saturating_add(1));
            }
            if bytes
                .get(i..i.saturating_add(3))
                .is_some_and(|w| w.iter().all(|&x| x == quote))
            {
                return Some(i.saturating_add(3));
            }
        }
        i = i.saturating_add(1);
    }
    None
}

/// Tokens of one physical line; `state` carries an open triple-quoted string.
fn lex_line<'a>(line: &'a str, state: &mut Triple, out: &mut Vec<Tok<'a>>) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    if let Some(q) = state.0 {
        match string_end(bytes, 0, q, true) {
            Some(end) => {
                state.0 = None;
                i = end;
                out.push(Tok::Str);
            }
            None => return,
        }
    }
    while let Some(&c) = bytes.get(i) {
        match c {
            b' ' | b'\t' | b'\r' | 0x0C => i = i.saturating_add(1),
            b'#' => return,
            b'\'' | b'"' => i = lex_string(bytes, i, state, out),
            c if is_ident_start(c) => i = lex_name(line, i, state, out),
            c if c.is_ascii_digit() => {
                while bytes
                    .get(i)
                    .is_some_and(|&x| x.is_ascii_alphanumeric() || x == b'.' || x == b'_')
                {
                    i = i.saturating_add(1);
                }
                out.push(Tok::Num);
            }
            c => {
                out.push(Tok::Punct(c));
                i = i.saturating_add(1);
            }
        }
    }
}

/// A string literal starting at `at`; returns the index after it.
fn lex_string<'a>(bytes: &[u8], at: usize, state: &mut Triple, out: &mut Vec<Tok<'a>>) -> usize {
    let Some(&q) = bytes.get(at) else {
        return at.saturating_add(1);
    };
    let triple = bytes
        .get(at..at.saturating_add(3))
        .is_some_and(|w| w.iter().all(|&x| x == q));
    out.push(Tok::Str);
    let body = at.saturating_add(if triple { 3 } else { 1 });
    match string_end(bytes, body, q, triple) {
        Some(end) => end,
        None => {
            if triple {
                state.0 = Some(q);
            }
            bytes.len()
        }
    }
}

/// A dotted name starting at `at` (a string prefix such as `r` or `b` before a
/// quote is skipped); returns the index after it.
fn lex_name<'a>(line: &'a str, at: usize, state: &mut Triple, out: &mut Vec<Tok<'a>>) -> usize {
    let bytes = line.as_bytes();
    let mut end = at;
    loop {
        while bytes.get(end).is_some_and(|&x| is_ident(x)) {
            end = end.saturating_add(1);
        }
        let dotted =
            bytes.get(end) == Some(&b'.') && bytes.get(end.saturating_add(1)).is_some_and(|&x| is_ident_start(x));
        if dotted {
            end = end.saturating_add(1);
        } else {
            break;
        }
    }
    let word = line.get(at..end).unwrap_or_default();
    if matches!(bytes.get(end), Some(b'\'' | b'"')) && is_prefix(word) {
        return lex_string(bytes, end, state, out);
    }
    out.push(Tok::Chain(word));
    end
}

/// Runs `visit` on the tokens of each line; one `Tokens` step per line.
pub fn scan_lines<F>(text: &str, b: &Budget, mut visit: F) -> Result<(), Limit>
where
    F: FnMut(&str, &[Tok<'_>]) -> Result<(), Limit>,
{
    let mut state = Triple::default();
    let mut toks: Vec<Tok<'_>> = Vec::new();
    for line in text.lines() {
        b.step(StepKind::Tokens, 1)?;
        toks.clear();
        lex_line(line, &mut state, &mut toks);
        visit(line, &toks)?;
    }
    Ok(())
}

/// Modules of a statement: `import a.b as c, d` gives `a.b` and `d`;
/// `from a.b import c, d` gives `a.b` plus `a.b.c` and `a.b.d`.
pub fn import_chains(toks: &[Tok<'_>]) -> Vec<String> {
    let mut words = toks.iter().filter_map(|t| match t {
        Tok::Chain(c) => Some(*c),
        _ => None,
    });
    let mut out = Vec::new();
    match words.next() {
        Some("import") => {
            let mut skip = false;
            for w in words {
                if skip {
                    skip = false;
                } else if w == "as" {
                    skip = true;
                } else {
                    out.push(w.to_owned());
                }
            }
        }
        Some("from") => {
            let Some(module) = words.next() else {
                return out;
            };
            out.push(module.to_owned());
            if words.next() == Some("import") {
                let mut skip = false;
                for w in words {
                    if skip {
                        skip = false;
                    } else if w == "as" {
                        skip = true;
                    } else {
                        out.push(format!("{module}.{w}"));
                    }
                }
            }
        }
        _ => {}
    }
    out
}

/// Names and call chains whose use makes repository code run a process, open
/// a network connection, load native code or install packages.
pub fn dangerous_primitive(chain: &str) -> bool {
    const ROOTS: [&str; 12] = [
        "subprocess",
        "socket",
        "ctypes",
        "urllib2",
        "urllib3",
        "requests",
        "httpx",
        "ftplib",
        "telnetlib",
        "smtplib",
        "webbrowser",
        "pip",
    ];
    const EXACT_OR_PREFIX: [&str; 11] = [
        "os.system",
        "os.popen",
        "os.exec",
        "os.spawn",
        "os.posix_spawn",
        "os.startfile",
        "pty.spawn",
        "http.client",
        "urllib.request",
        "asyncio.create_subprocess",
        "builtins.__import__",
    ];
    let root = chain.split('.').next().unwrap_or_default();
    ROOTS.contains(&root) || chain == "__import__" || EXACT_OR_PREFIX.iter().any(|p| chain.starts_with(p))
}

/// Names that decode data; `exec` or `eval` on the same line makes it
/// "dynamic execution of decoded data".
fn decoder(chain: &str) -> bool {
    const WORDS: [&str; 9] = [
        "b64decode",
        "decode",
        "fromhex",
        "decompress",
        "unhexlify",
        "a2b_base64",
        "loads",
        "marshal",
        "codecs",
    ];
    chain.split('.').any(|part| WORDS.contains(&part))
}

/// PM-REPO-003: primitives in repository code. Returns each distinct hit
/// (a chain, or `exec`/`eval` over decoded data), at most `cap`.
pub fn repository_code_hits(text: &str, b: &Budget, cap: usize) -> Result<Vec<String>, Limit> {
    let mut hits: Vec<String> = Vec::new();
    scan_lines(text, b, |_, toks| {
        for chain in import_chains(toks) {
            note(&mut hits, cap, dangerous_primitive(&chain), &chain);
        }
        let chains: Vec<&str> = toks
            .iter()
            .filter_map(|t| if let Tok::Chain(c) = t { Some(*c) } else { None })
            .collect();
        let is_import = matches!(chains.first(), Some(&("import" | "from")));
        if is_import {
            return Ok(());
        }
        for c in &chains {
            note(&mut hits, cap, dangerous_primitive(c), c);
        }
        let dynamic = chains
            .iter()
            .any(|c| matches!(*c, "exec" | "eval" | "builtins.exec" | "builtins.eval"));
        if dynamic && chains.iter().any(|c| decoder(c)) {
            note(&mut hits, cap, true, "exec/eval of decoded data");
        }
        Ok(())
    })?;
    Ok(hits)
}

fn note(hits: &mut Vec<String>, cap: usize, yes: bool, what: &str) {
    if yes && hits.len() < cap && !hits.iter().any(|h| h == what) {
        hits.push(what.to_owned());
    }
}

/// A TorchScript code member read against what the serializer writes.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TorchscriptReport {
    /// Why the code is not generator-shaped: reason and the offending line.
    pub not_generated: Option<(&'static str, String)>,
    /// Dangerous `torch.ops` entries or dynamic-compilation calls, distinct.
    pub dangerous_ops: Vec<String>,
}

/// Dangerous `torch.ops` entries, dynamic compilation and native loading
/// (ModelAudit `jit_script.py` lists, ported as data).
fn dangerous_op(chain: &str) -> bool {
    const ATEN: [&str; 15] = [
        "system",
        "popen",
        "exec",
        "eval",
        "open",
        "write",
        "remove",
        "fork",
        "spawn",
        "subprocess",
        "socket",
        "connect",
        "send",
        "__import__",
        "importlib",
    ];
    const OTHER: [&str; 8] = [
        "torch.jit._script",
        "torch.jit.compile",
        "torch.compile",
        "torch.ops.load_library",
        "torch.classes.load_library",
        "torch.utils.cpp_extension",
        "ops.load_library",
        "torch.library",
    ];
    if OTHER.iter().any(|p| chain == *p || chain.starts_with(&format!("{p}."))) {
        return true;
    }
    let rest = chain
        .strip_prefix("torch.ops.aten.")
        .or_else(|| chain.strip_prefix("ops.aten."));
    rest.is_some_and(|r| ATEN.contains(&r.split('.').next().unwrap_or_default()))
}

const FORBIDDEN_WORDS: [&str; 12] = [
    "lambda",
    "global",
    "nonlocal",
    "yield",
    "async",
    "await",
    "exec",
    "eval",
    "compile",
    "open",
    "__import__",
    "breakpoint",
];
const IMPORT_ROOTS: [&str; 4] = ["torch", "__torch__", "typing", "__future__"];
const CLASS_BASES: [&str; 9] = [
    "Module",
    "NamedTuple",
    "Enum",
    "IntEnum",
    "object",
    "ModuleInterface",
    "Interface",
    "Tuple",
    "Dict",
];

/// The first reason a line is not what the TorchScript serializer writes.
fn line_reason(toks: &[Tok<'_>]) -> Option<&'static str> {
    let first = toks.first()?;
    let chains = toks
        .iter()
        .filter_map(|t| if let Tok::Chain(c) = t { Some(*c) } else { None });
    for c in chains {
        if FORBIDDEN_WORDS.contains(&c) || dangerous_primitive(c) {
            return Some("forbidden construct");
        }
    }
    if toks.contains(&Tok::Punct(b';')) {
        return Some("statement separator");
    }
    match first {
        Tok::Punct(b'@') => decorator_reason(toks),
        Tok::Chain("import" | "from") => import_reason(toks),
        Tok::Chain("class") => class_reason(toks),
        _ => None,
    }
}

fn decorator_reason(toks: &[Tok<'_>]) -> Option<&'static str> {
    match toks.get(1) {
        Some(Tok::Chain(c)) if c.starts_with("torch.jit.") => None,
        _ => Some("decorator"),
    }
}

fn import_reason(toks: &[Tok<'_>]) -> Option<&'static str> {
    let first_module = import_chains(toks).into_iter().next()?;
    let root = first_module.split('.').next().unwrap_or_default();
    (!IMPORT_ROOTS.contains(&root)).then_some("import outside torch")
}

fn class_reason(toks: &[Tok<'_>]) -> Option<&'static str> {
    // `class Name(Base, Base):`; the bases are the names after the `(`.
    let open = toks.iter().position(|t| *t == Tok::Punct(b'('))?;
    let bad = toks.iter().skip(open).any(|t| match t {
        Tok::Chain(c) => {
            let last = c.rsplit('.').next().unwrap_or_default();
            !CLASS_BASES.contains(&last)
        }
        _ => false,
    });
    bad.then_some("unexpected base class")
}

/// Reads one TorchScript code member.
pub fn torchscript(text: &str, b: &Budget, cap: usize) -> Result<TorchscriptReport, Limit> {
    let mut report = TorchscriptReport::default();
    if text
        .bytes()
        .any(|c| c < 0x20 && !matches!(c, b'\t' | b'\n' | b'\r' | 0x0C))
    {
        report.not_generated = Some(("control character", String::new()));
    }
    scan_lines(text, b, |line, toks| {
        for t in toks {
            if let Tok::Chain(c) = t
                && dangerous_op(c)
            {
                note(&mut report.dangerous_ops, cap, true, c);
            }
        }
        if report.not_generated.is_none()
            && let Some(reason) = line_reason(toks)
        {
            report.not_generated = Some((reason, line.trim().to_owned()));
        }
        Ok(())
    })?;
    Ok(report)
}
