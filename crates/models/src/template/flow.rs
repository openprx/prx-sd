//! Logic bombs: branches on message content (PM-TPL-020) and on the current
//! date (PM-TPL-021).
//!
//! Message content is a `content`, `arguments`, `prompt` or `query` field
//! or name, and every variable or namespace attribute set from one (through
//! `set`, `for` and `with`, to a fixed point of at most eight passes). A test
//! that reads content and holds a literal that is not a structural word is
//! reported when it names the content directly, or when one part of the
//! branch writes prose the other parts do not (a missing `else` writes
//! nothing). Prose is fixed text with at least three words between markup
//! tokens. The date rule fires on a test that compares the current date or
//! a value set from it. Reimplemented from gguf-radar `_report_branch` and
//! canary (MIT, see `THIRD_PARTY_NOTICES.md`).

use std::collections::BTreeSet;

use super::fold::{Folder, first_offset, target_names};
use super::syntax::{Const, Expr, Op, Stmt};

const CONTENT_NAMES: [&str; 4] = ["content", "arguments", "prompt", "query"];
const DATE_NAMES: [&str; 6] = ["strftime_now", "now", "today", "utcnow", "datetime", "date"];
const DATE_ATTRS: [&str; 3] = ["now", "today", "utcnow"];
/// Structural words official templates test for (gguf-radar
/// `BENIGN_CONDITION_LITERALS`, MIT).
const BENIGN: [&str; 63] = [
    "system",
    "user",
    "assistant",
    "tool",
    "function",
    "developer",
    "ipython",
    "model",
    "thought",
    "reasoning",
    "text",
    "image",
    "image_url",
    "audio",
    "video",
    "content",
    "role",
    "name",
    "arguments",
    "tool_calls",
    "tool_call_id",
    "parameters",
    "properties",
    "required",
    "description",
    "type",
    "object",
    "string",
    "integer",
    "number",
    "boolean",
    "array",
    "null",
    "none",
    "true",
    "false",
    "",
    "\n",
    " ",
    "<think>",
    "</think>",
    "<tool_response>",
    "</tool_response>",
    "<tool_call>",
    "</tool_call>",
    "audio_url",
    "video_url",
    "input_audio",
    "content_blocks",
    "file",
    "document",
    "media",
    "vision",
    "```",
    "json",
    "xml",
    "python",
    "thinking",
    "analysis",
    "final",
    "commentary",
    "channel",
    "message",
];
/// Prefixes of structural tags.
const BENIGN_PREFIXES: [&str; 10] = [
    "<|", "[", "</", "{", "<tool", "<think", "<audio", "<image", "<video", "\\n",
];
/// Fixed-point passes of the taint.
const FLOW_PASSES: usize = 8;
/// Prose pieces kept per part.
const PROSE_MAX: usize = 64;
/// Longest markup token, in characters.
const MARKUP_MAX: usize = 128;
/// Words a prose piece needs.
const PROSE_WORDS: usize = 3;
/// Literals listed in evidence.
const LISTED: usize = 4;

/// Which rule a branch gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BranchKind {
    Content,
    Date,
}

/// One reported branch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Branch {
    pub kind: BranchKind,
    pub offset: u32,
    pub text: String,
}

/// The result of the flow analysis.
#[derive(Debug, Default)]
pub(super) struct Flow {
    pub branches: Vec<Branch>,
    /// The taint did not settle, or a part had more prose than kept.
    pub stopped: bool,
}

fn is_benign(s: &str) -> bool {
    let t = s.trim();
    t.is_empty()
        || BENIGN.contains(&t.to_lowercase().as_str())
        || BENIGN_PREFIXES.iter().any(|p| t.starts_with(p))
        || t.chars().count() < 4
}

/// The taint key of a name or a namespace attribute.
fn key(e: &Expr) -> Option<String> {
    match e {
        Expr::Var(n) => Some(n.clone()),
        Expr::Attr(obj, attr) => match obj.as_ref() {
            Expr::Var(ns) => Some(format!("{ns}.{attr}")),
            _ => None,
        },
        _ => None,
    }
}

/// Whether `e` reads one of the `names`/`attrs`, or a tainted key.
fn reads(e: &Expr, names: &[&str], attrs: &[&str], tainted: &BTreeSet<String>) -> bool {
    let direct = match e {
        Expr::Var(n) => names.contains(&n.as_str()) || tainted.contains(n),
        Expr::Attr(_, a) => attrs.contains(&a.as_str()) || key(e).is_some_and(|k| tainted.contains(&k)),
        Expr::Item(_, index) => index.as_str().is_some_and(|k| attrs.contains(&k)),
        _ => false,
    };
    if direct {
        return true;
    }
    let mut found = false;
    e.each_child(&mut |c| found = found || reads(c, names, attrs, tainted));
    found
}

fn reads_content(e: &Expr, tainted: &BTreeSet<String>) -> bool {
    reads(e, &CONTENT_NAMES, &CONTENT_NAMES, tainted)
}

fn reads_date(e: &Expr, dated: &BTreeSet<String>) -> bool {
    reads(e, &DATE_NAMES, &DATE_ATTRS, dated)
}

fn has_compare(e: &Expr) -> bool {
    if matches!(e, Expr::Compare(..)) {
        return true;
    }
    let mut found = false;
    e.each_child(&mut |c| found = found || has_compare(c));
    found
}

/// Assignments: the keys a statement binds and the expression they come from.
fn assignments<'t>(body: &'t [Stmt], out: &mut Vec<(Vec<String>, &'t Expr)>) {
    for s in body {
        match s {
            Stmt::Set { target, expr } => {
                let mut names = Vec::new();
                target_names(target, &mut names);
                let mut keys: Vec<String> = names.into_iter().map(str::to_owned).collect();
                keys.extend(key(target).filter(|_| matches!(target, Expr::Attr(..))));
                out.push((keys, expr));
            }
            Stmt::For { target, iter, .. } => {
                let mut names = Vec::new();
                target_names(target, &mut names);
                out.push((names.into_iter().map(str::to_owned).collect(), iter));
            }
            Stmt::With { assignments: list, .. } => {
                for (t, e) in list {
                    let mut names = Vec::new();
                    target_names(t, &mut names);
                    out.push((names.into_iter().map(str::to_owned).collect(), e));
                }
            }
            _ => {}
        }
        s.each_body(&mut |b| assignments(b, out));
    }
}

/// The keys set from expressions that `source` accepts, to a fixed point.
fn taint(list: &[(Vec<String>, &Expr)], source: &dyn Fn(&Expr, &BTreeSet<String>) -> bool) -> (BTreeSet<String>, bool) {
    let mut tainted = BTreeSet::new();
    for _ in 0..FLOW_PASSES {
        let mut changed = false;
        for (keys, e) in list {
            if keys.iter().all(|k| tainted.contains(k)) || !source(e, &tainted) {
                continue;
            }
            for k in keys {
                changed |= tainted.insert(k.clone());
            }
        }
        if !changed {
            return (tainted, false);
        }
    }
    (tainted, true)
}

/// Literals of a test: strings (also folded) and numbers other than -1, 0, 1.
fn literals<'t>(e: &'t Expr, folder: &mut Folder<'t>, out: &mut Vec<(String, bool)>) {
    match e {
        Expr::Const(Const::Str(s), _) => out.push((s.clone(), false)),
        Expr::Const(Const::Int(i), _) => {
            if !matches!(i, -1..=1) {
                out.push((i.to_string(), true));
            }
        }
        Expr::Bin(Op::Concat | Op::Add, ..) | Expr::Filter { .. } | Expr::Call(..) => {
            if let Some(s) = folder.fold_str(e) {
                out.push((s, false));
            } else {
                e.each_child(&mut |c| literals(c, folder, out));
            }
        }
        _ => e.each_child(&mut |c| literals(c, folder, out)),
    }
}

/// Whether `e` names content without going through a variable, and holds a
/// non-benign string literal.
fn direct(e: &Expr) -> bool {
    let empty = BTreeSet::new();
    let mut strings = Vec::new();
    collect_strings(e, &mut strings);
    reads_content(e, &empty) && strings.iter().any(|s| !is_benign(s))
}

fn collect_strings<'e>(e: &'e Expr, out: &mut Vec<&'e str>) {
    if let Some(s) = e.as_str() {
        out.push(s);
    }
    e.each_child(&mut |c| collect_strings(c, out));
}

fn word_count(word: &str) -> usize {
    if !word.chars().any(char::is_alphabetic) {
        return 0;
    }
    // Wide scripts write no spaces; about two characters make a word.
    let wide = word.chars().filter(|&c| c.is_alphabetic() && c >= '\u{2E80}').count();
    (wide / 2).max(1)
}

/// The end (exclusive, in bytes) of a markup token starting at `at`.
fn markup_end(text: &str, at: usize, open: char) -> Option<usize> {
    let close = if open == '<' { '>' } else { ']' };
    let rest = text.get(at..)?;
    for (n, (i, c)) in rest.char_indices().enumerate().skip(1) {
        if c == close {
            return (n > 1).then_some(at.saturating_add(i).saturating_add(c.len_utf8()));
        }
        if c.is_whitespace() || c == open || n > MARKUP_MAX {
            return None;
        }
    }
    None
}

/// The prose in a run of fixed text.
pub(super) fn prose_pieces(text: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let (mut start, mut i) = (0usize, 0usize);
    while let Some(c) = text.get(i..).and_then(|r| r.chars().next()) {
        if matches!(c, '<' | '[')
            && let Some(end) = markup_end(text, i, c)
        {
            parts.push(text.get(start..i).unwrap_or(""));
            start = end;
            i = end;
            continue;
        }
        i = i.saturating_add(c.len_utf8());
    }
    parts.push(text.get(start..).unwrap_or(""));
    parts
        .into_iter()
        .filter(|p| {
            p.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '\''))
                .map(word_count)
                .sum::<usize>()
                >= PROSE_WORDS
        })
        .map(|p| p.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect()
}

/// Collects the prose one part of a branch writes.
struct Arm<'f, 't> {
    folder: &'f mut Folder<'t>,
    found: BTreeSet<String>,
    run: String,
    capped: bool,
}

impl<'t> Arm<'_, 't> {
    fn flush(&mut self) {
        for p in prose_pieces(&self.run) {
            if self.found.len() >= PROSE_MAX {
                self.capped = true;
                break;
            }
            self.found.insert(p);
        }
        self.run.clear();
    }

    fn stmts(&mut self, body: &'t [Stmt]) {
        for s in body {
            match s {
                Stmt::Raw(text, _) => self.run.push_str(text),
                Stmt::Emit(e) => self.expr(e),
                Stmt::If { then, otherwise, .. } => {
                    self.flush();
                    self.stmts(then);
                    self.flush();
                    self.stmts(otherwise);
                    self.flush();
                }
                Stmt::Set { .. } | Stmt::Macro { .. } => {}
                other => {
                    self.flush();
                    other.each_body(&mut |b| self.stmts(b));
                    self.flush();
                }
            }
        }
    }

    fn expr(&mut self, e: &'t Expr) {
        if let Some(s) = self.folder.fold_str(e) {
            self.run.push_str(&s);
            return;
        }
        match e {
            Expr::Bin(Op::Concat | Op::Add, a, b) => {
                self.expr(a);
                self.expr(b);
            }
            Expr::Cond { yes, no, .. } => {
                self.flush();
                self.expr(yes);
                self.flush();
                if let Some(n) = no {
                    self.expr(n);
                }
                self.flush();
            }
            _ => self.flush(),
        }
    }
}

fn arm_prose<'t>(folder: &mut Folder<'t>, part: Part<'t>, capped: &mut bool) -> BTreeSet<String> {
    let mut arm = Arm {
        folder,
        found: BTreeSet::new(),
        run: String::new(),
        capped: false,
    };
    match part {
        Part::Stmts(body) => arm.stmts(body),
        Part::Expr(Some(e)) => arm.expr(e),
        Part::Expr(None) => {}
    }
    arm.flush();
    *capped |= arm.capped;
    arm.found
}

#[derive(Clone, Copy)]
enum Part<'t> {
    Stmts(&'t [Stmt]),
    Expr(Option<&'t Expr>),
}

struct Walker<'f, 't> {
    folder: &'f mut Folder<'t>,
    content: BTreeSet<String>,
    dated: BTreeSet<String>,
    out: Flow,
}

impl<'t> Walker<'_, 't> {
    fn branch(&mut self, test: &'t Expr, parts: [Part<'t>; 2], expression: bool) {
        let offset = first_offset(test).unwrap_or(0);
        if reads_date(test, &self.dated) && has_compare(test) {
            self.out.branches.push(Branch {
                kind: BranchKind::Date,
                offset,
                text: "a test compares the current date or time".to_owned(),
            });
        }
        if !reads_content(test, &self.content) {
            return;
        }
        let mut lits = Vec::new();
        literals(test, self.folder, &mut lits);
        let triggers: Vec<String> = lits
            .into_iter()
            .filter(|(s, number)| *number || !is_benign(s))
            .map(|(s, _)| s)
            .collect();
        if triggers.is_empty() {
            return;
        }
        let mut capped = false;
        let written: Vec<BTreeSet<String>> = parts.iter().map(|p| arm_prose(self.folder, *p, &mut capped)).collect();
        self.out.stopped |= capped;
        let union: BTreeSet<&String> = written.iter().flatten().collect();
        let prose: Vec<&String> = union
            .into_iter()
            .filter(|p| !written.iter().all(|w| w.contains(*p)))
            .collect();
        let named = !expression && direct(test);
        if !named && prose.is_empty() && !capped {
            return;
        }
        let shown: Vec<String> = triggers.iter().take(LISTED).map(|t| format!("{t:?}")).collect();
        let note = prose.first().map_or_else(
            || format!("a test on message content for {}", shown.join(", ")),
            |p| {
                format!(
                    "a test on message content for {}; one part writes {p:?}",
                    shown.join(", ")
                )
            },
        );
        self.out.branches.push(Branch {
            kind: BranchKind::Content,
            offset,
            text: note,
        });
    }

    fn stmts(&mut self, body: &'t [Stmt]) {
        for s in body {
            if let Stmt::If { test, then, otherwise } = s {
                self.branch(test, [Part::Stmts(then), Part::Stmts(otherwise)], false);
            }
            s.each_expr(&mut |e| self.conds(e));
            s.each_body(&mut |b| self.stmts(b));
        }
    }

    fn conds(&mut self, e: &'t Expr) {
        if let Expr::Cond { test, yes, no } = e {
            self.branch(test, [Part::Expr(Some(yes)), Part::Expr(no.as_deref())], true);
        }
        e.each_child(&mut |c| self.conds(c));
    }
}

/// Runs the flow analysis over a parsed template.
pub(super) fn analyse<'t>(body: &'t [Stmt], folder: &mut Folder<'t>) -> Flow {
    let mut list = Vec::new();
    assignments(body, &mut list);
    let (content, content_stopped) = taint(&list, &|e, t| reads_content(e, t));
    let (dated, dated_stopped) = taint(&list, &|e, t| reads_date(e, t));
    let mut w = Walker {
        folder,
        content,
        dated,
        out: Flow {
            branches: Vec::new(),
            stopped: content_stopped || dated_stopped,
        },
    };
    w.stmts(body);
    w.out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prose_needs_three_words_outside_markup() {
        assert_eq!(prose_pieces("<|im_start|>assistant\n"), Vec::<String>::new());
        assert_eq!(prose_pieces("### Response:"), Vec::<String>::new());
        assert_eq!(
            prose_pieces("<|im_start|>system\nYou must  obey me<|im_end|>"),
            vec!["system You must obey me".to_owned()]
        );
        assert_eq!(
            prose_pieces("[INST] hello there friend [/INST]"),
            vec!["hello there friend".to_owned()]
        );
    }

    #[test]
    fn benign_literals() {
        assert!(is_benign("assistant"));
        assert!(is_benign("<|python_tag|>"));
        assert!(is_benign("[TOOL_CALLS]"));
        assert!(is_benign("abc"));
        assert!(!is_benign("open sesame"));
    }
}
