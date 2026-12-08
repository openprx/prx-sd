//! A bounded reader for the subset of YAML that Hydra and `NeMo` configs use
//! (design MF0 6.8, plan 6.8).
//!
//! It finds the callables a configuration would
//! instantiate, and nothing else.
//!
//! This is not a YAML engine. It reads line by line and never builds a tree:
//!
//! - anchors are recorded only when they name a scalar, and an alias is
//!   resolved only for a `_target_` value, so an anchor bomb ("billion
//!   laughs") is a few lines of text that cost one step each;
//! - tags are not expanded; a `!!python/...:callable` tag is reported as a
//!   callable, because the unsafe loader would run it;
//! - every line and every flow item is one `YamlNodes` step, and the
//!   indentation depth plus the flow depth is charged against the depth cap.

use std::collections::BTreeMap;

use crate::budget::{Budget, Limit, StepKind};

/// Anchors kept; a file defining more is not an error, later ones are not resolved.
const ANCHOR_CAP: usize = 1024;

/// How a callable reference was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    /// A `_target_` value.
    Plain,
    /// The callable of a `!!python/...` tag.
    PythonTag,
    /// A `_target_` alias that names no known scalar.
    Unresolved,
}

/// A callable reference found in a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub value: String,
    pub kind: TargetKind,
}

/// Scans `text`; at most `cap` targets are returned.
pub fn scan(text: &str, b: &Budget, cap: usize) -> Result<Vec<Target>, Limit> {
    let mut s = Scanner {
        b,
        cap,
        out: Vec::new(),
        anchors: BTreeMap::new(),
        pending: false,
        block: None,
        indents: Vec::new(),
    };
    for raw in text.lines() {
        b.step(StepKind::YamlNodes, 1)?;
        s.line(raw)?;
    }
    Ok(s.out)
}

struct Scanner<'b> {
    b: &'b Budget,
    cap: usize,
    out: Vec<Target>,
    anchors: BTreeMap<String, String>,
    /// The previous `_target_:` had no value on its line.
    pending: bool,
    /// Lines indented deeper than this belong to a block scalar.
    block: Option<usize>,
    indents: Vec<usize>,
}

impl Scanner<'_> {
    fn line(&mut self, raw: &str) -> Result<(), Limit> {
        let trimmed = raw.trim_start_matches([' ', '\t']);
        let indent = raw.len().saturating_sub(trimmed.len());
        let content = strip_comment(trimmed).trim_end();
        if let Some(parent) = self.block {
            if content.is_empty() || indent > parent {
                return Ok(());
            }
            self.block = None;
        }
        if content.is_empty() {
            return Ok(());
        }
        if is_document_marker(content) {
            self.indents.clear();
            self.pending = false;
            return Ok(());
        }
        let mut rest = content;
        let mut eff = indent;
        while let Some(after) = sequence_item(rest) {
            eff = eff.saturating_add(rest.len().saturating_sub(after.len()));
            rest = after;
        }
        while self.indents.last().is_some_and(|&t| t >= eff) {
            self.indents.pop();
        }
        self.indents.push(eff);
        self.b.depth(
            StepKind::YamlNodes,
            u32::try_from(self.indents.len()).unwrap_or(u32::MAX),
        )?;
        self.statement(rest, eff)
    }

    fn statement(&mut self, rest: &str, eff: usize) -> Result<(), Limit> {
        if self.pending {
            self.pending = false;
            if split_key(rest).is_none() && !rest.is_empty() {
                self.target(rest);
                return Ok(());
            }
        }
        if rest.is_empty() {
            return Ok(());
        }
        match split_key(rest) {
            Some((key, value)) if key == "_target_" => {
                self.target(value);
                Ok(())
            }
            Some((_, value)) => self.value(value, eff),
            None => self.value(rest, eff),
        }
    }

    /// A value that is not a `_target_`: properties, a flow collection, a block scalar or a scalar.
    fn value(&mut self, v: &str, eff: usize) -> Result<(), Limit> {
        let (props, body) = properties(v);
        self.python_tag(props.tag);
        if body.starts_with(['{', '[']) {
            return self.flow(body, 1);
        }
        if is_block_indicator(body) {
            self.block = Some(eff);
            return Ok(());
        }
        if let Some(name) = props.anchor
            && !body.is_empty()
            && !body.starts_with('*')
        {
            self.anchor(name, &scalar(body));
        }
        Ok(())
    }

    /// The value of a `_target_` key.
    fn target(&mut self, v: &str) {
        let (props, body) = properties(v);
        self.python_tag(props.tag);
        let body = body.trim();
        if body.is_empty() {
            self.pending = true;
            return;
        }
        if let Some(alias) = body.strip_prefix('*') {
            let name = alias.trim_end_matches([',', '}', ']', ' ']);
            let found = self.anchors.get(name).cloned();
            self.push(found.map_or_else(
                || Target {
                    value: format!("*{name}"),
                    kind: TargetKind::Unresolved,
                },
                |value| Target {
                    value,
                    kind: TargetKind::Plain,
                },
            ));
            return;
        }
        let value = if body.starts_with(['"', '\'']) {
            scalar(body)
        } else {
            body.trim_end_matches([',', '}', ']', ' ']).to_owned()
        };
        if let Some(name) = props.anchor {
            self.anchor(name, &value);
        }
        self.push(Target {
            value,
            kind: TargetKind::Plain,
        });
    }

    fn python_tag(&mut self, tag: Option<&str>) {
        let Some(tag) = tag else {
            return;
        };
        let body = tag.strip_prefix("!!python/").or_else(|| tag.strip_prefix("!python/"));
        if let Some((_, callable)) = body.and_then(|b| b.split_once(':'))
            && !callable.is_empty()
        {
            self.push(Target {
                value: callable.to_owned(),
                kind: TargetKind::PythonTag,
            });
        }
    }

    fn anchor(&mut self, name: &str, value: &str) {
        if self.anchors.len() < ANCHOR_CAP {
            self.anchors.insert(name.to_owned(), value.to_owned());
        }
    }

    fn push(&mut self, t: Target) {
        if self.out.len() < self.cap && !self.out.contains(&t) {
            self.out.push(t);
        }
    }

    /// A flow collection (`{a: b, c: [d]}`), item by item. Anything after the
    /// closing bracket, or a collection that continues on the next line, is
    /// read as far as the line goes.
    fn flow(&mut self, text: &str, depth: u32) -> Result<(), Limit> {
        let base = u32::try_from(self.indents.len()).unwrap_or(u32::MAX);
        self.b.depth(StepKind::YamlNodes, base.saturating_add(depth))?;
        let Some(open) = text.chars().next() else {
            return Ok(());
        };
        let inner = text.get(open.len_utf8()..).unwrap_or_default();
        let inner = inner_of_flow(inner);
        for item in split_top_level(inner) {
            self.b.step(StepKind::YamlNodes, 1)?;
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            if open == '{' {
                match split_key(item) {
                    Some((key, value)) if key == "_target_" => self.target(value),
                    Some((_, value)) => self.flow_value(value, depth)?,
                    None => self.flow_value(item, depth)?,
                }
            } else {
                self.flow_value(item, depth)?;
            }
        }
        Ok(())
    }

    fn flow_value(&mut self, v: &str, depth: u32) -> Result<(), Limit> {
        let (props, body) = properties(v);
        self.python_tag(props.tag);
        if body.starts_with(['{', '[']) {
            return self.flow(body, depth.saturating_add(1));
        }
        if let Some(name) = props.anchor
            && !body.is_empty()
            && !body.starts_with('*')
        {
            self.anchor(name, &scalar(body));
        }
        Ok(())
    }
}

/// `- ` or a lone `-` at the start of a line: what follows it.
fn sequence_item(s: &str) -> Option<&str> {
    if s == "-" {
        return Some("");
    }
    s.strip_prefix("- ").map(str::trim_start)
}

fn is_document_marker(s: &str) -> bool {
    ["---", "..."]
        .iter()
        .any(|m| s == *m || s.starts_with(&format!("{m} ")))
}

fn is_block_indicator(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some('|' | '>')) && chars.all(|c| c == '+' || c == '-' || c.is_ascii_digit())
}

/// Anchor and tag at the start of a value.
#[derive(Debug, Default)]
struct Properties<'a> {
    anchor: Option<&'a str>,
    tag: Option<&'a str>,
}

/// Splits leading `&anchor` and `!tag` from a value.
fn properties(v: &str) -> (Properties<'_>, &str) {
    let mut props = Properties::default();
    let mut rest = v.trim();
    loop {
        let word_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        let (word, tail) = rest.split_at(word_end);
        if let Some(name) = word.strip_prefix('&')
            && props.anchor.is_none()
        {
            props.anchor = Some(name);
        } else if word.starts_with('!') && props.tag.is_none() {
            props.tag = Some(word);
        } else {
            return (props, rest);
        }
        rest = tail.trim_start();
    }
}

/// The text of a flow collection up to its matching close; the whole text when
/// it is not closed on this line.
fn inner_of_flow(s: &str) -> &str {
    let mut depth = 1u32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (i, c) in s.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if c == '\\' && q == '"' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '"' | '\'' => quote = Some(c),
            '{' | '[' => depth = depth.saturating_add(1),
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return s.get(..i).unwrap_or_default();
                }
            }
            _ => {}
        }
    }
    s
}

/// Items of a flow collection body, split at top-level commas.
fn split_top_level(s: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let mut depth = 0u32;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut start = 0usize;
    for (i, c) in s.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if c == '\\' && q == '"' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '"' | '\'' => quote = Some(c),
            '{' | '[' => depth = depth.saturating_add(1),
            '}' | ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                items.push(s.get(start..i).unwrap_or_default());
                start = i.saturating_add(1);
            }
            _ => {}
        }
    }
    items.push(s.get(start..).unwrap_or_default());
    items
}

/// Splits `key: value` at the first mapping colon. The key may be quoted; a
/// plain key ends at `: ` or at a final `:`. Flow collections, aliases and
/// tags are not keys here.
fn split_key(s: &str) -> Option<(String, &str)> {
    if s.starts_with(['"', '\'']) {
        let end = quoted_end(s)?;
        let after = s.get(end..)?.trim_start();
        let value = after.strip_prefix(':')?;
        if !(value.is_empty() || value.starts_with([' ', '\t'])) {
            return None;
        }
        return Some((scalar(s.get(..end)?), value.trim_start()));
    }
    if s.starts_with(['{', '[', '*', '!', '&', '|', '>', '#']) {
        return None;
    }
    let mut prev_colon = None;
    for (i, c) in s.char_indices() {
        if c == ':' {
            let after = s.get(i.saturating_add(1)..)?;
            if after.is_empty() || after.starts_with([' ', '\t']) {
                prev_colon = Some(i);
                break;
            }
        }
    }
    let i = prev_colon?;
    Some((
        s.get(..i)?.trim_end().to_owned(),
        s.get(i.saturating_add(1)..)?.trim_start(),
    ))
}

/// Index after the closing quote of a quoted scalar at the start of `s`.
fn quoted_end(s: &str) -> Option<usize> {
    let mut chars = s.char_indices();
    let (_, q) = chars.next()?;
    let mut escaped = false;
    let mut iter = chars.peekable();
    while let Some((i, c)) = iter.next() {
        if q == '"' {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                return Some(i.saturating_add(1));
            }
        } else if c == '\'' {
            if iter.peek().is_some_and(|&(_, n)| n == '\'') {
                iter.next();
            } else {
                return Some(i.saturating_add(1));
            }
        }
    }
    None
}

/// The text of a scalar: quotes removed and escapes decoded, or the trimmed
/// plain text.
pub fn scalar(s: &str) -> String {
    let s = s.trim();
    let Some(end) = quoted_end(s) else {
        return s.to_owned();
    };
    let body = s.get(1..end.saturating_sub(1)).unwrap_or_default();
    if s.starts_with('\'') {
        body.replace("''", "'")
    } else {
        unescape_double(body)
    }
}

fn unescape_double(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let Some(e) = chars.next() else {
            break;
        };
        match e {
            'n' | 'r' | 'N' | 'L' | 'P' | 'e' | 'a' | 'b' | 'f' | 'v' | 't' | '0' | '\t' => out.push(' '),
            'x' => push_hex(&mut chars, 2, &mut out),
            'u' => push_hex(&mut chars, 4, &mut out),
            'U' => push_hex(&mut chars, 8, &mut out),
            other => out.push(other),
        }
    }
    out
}

/// `\xNN`, `\uNNNN` and `\UNNNNNNNN` escapes decode to the character, so that
/// a name written as `os.sys\x74em` is the name the loader would see.
fn push_hex(chars: &mut std::str::Chars<'_>, digits: usize, out: &mut String) {
    let mut value = 0u32;
    for _ in 0..digits {
        let Some(d) = chars.clone().next().and_then(|c| c.to_digit(16)) else {
            break;
        };
        chars.next();
        value = value.saturating_mul(16).saturating_add(d);
    }
    out.push(char::from_u32(value).unwrap_or(char::REPLACEMENT_CHARACTER));
}

/// Cuts a `#` comment that starts a token, outside quotes.
fn strip_comment(s: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut prev: Option<char> = None;
    for (i, c) in s.char_indices() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if c == '\\' && q == '"' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
        } else if (c == '"' || c == '\'') && prev.is_none_or(|p| p.is_whitespace() || "[{,:-".contains(p)) {
            quote = Some(c);
        } else if c == '#' && prev.is_none_or(char::is_whitespace) {
            return s.get(..i).unwrap_or_default();
        }
        prev = Some(c);
    }
    s
}
