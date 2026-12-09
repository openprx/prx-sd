//! Chat template analysis (plan P011 MF6 and 6.5, design 4.3 and 5.2): the
//! library behind the `model-template` engine.
//!
//! The analysis is render-free. A token pass collects identifiers and string
//! literals; `minijinja`'s parser builds the syntax tree, which is copied into
//! the crate's own tree (`syntax`, the only module naming `minijinja`). Then:
//!
//! - SSTI (PM-TPL-001): names, attributes, item keys and `attr` arguments in
//!   the critical set, from the tokens (complete whatever the parse does) and
//!   from folded expressions; gadget strings in literals and folded strings
//!   (PM-TPL-002);
//! - directives (PM-TPL-010 to 016, `catalogue/directives.toml`) over the
//!   template text, the literals and the folded strings, each also read as cmd
//!   and as a POSIX shell read it; a match inside a conditional part carries
//!   the PM-TPL-023 modifier;
//! - logic bombs on message content and on the date (PM-TPL-020, 021);
//! - invisible and bidi codepoints (PM-TPL-022);
//! - known-good templates by hash (PM-TPL-032), which turn branch findings
//!   into that note and never touch SSTI or directive findings.
//!
//! A parse failure is PM-TPL-030 and the text rules still run on the tokens or
//! the raw text. Fold and tree caps give the note PM-TPL-033. A text over
//! 4 MiB is not analysed (PM-TPL-034, incomplete). The template is never
//! rendered: no `Environment` is built and nothing is evaluated.

mod chars;
pub mod directives;
mod flow;
mod fold;
pub mod known;
mod syntax;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

pub use chars::{Concealed, concealed, is_bidi, is_control, is_hidden};
pub use directives::{DirectiveError, DirectiveSet};
pub use known::{KnownError, KnownTemplate, KnownTemplates};

use crate::budget::{Budget, Limit, StepKind};
use crate::facts::{TemplateFacts, TemplateRef, TemplateSource};
use crate::finding::{Analysis, Evidence, ModelFinding, RuleId, RuleKey};
use flow::BranchKind;
use fold::Folder;
use syntax::{Caps, Expr, Stmt, Tokens, Tree};

/// Template text analysed at most (design 4.4); longer is PM-TPL-034.
pub const TEXT_MAX: u64 = 4 * 1024 * 1024;
/// Memory charged per byte of template text (copies, tokens, tree).
const MEMORY_FACTOR: u64 = 12;
/// Findings kept per rule.
const PER_RULE_CAP: u32 = 32;
/// Names and attributes that reach Python objects from a template
/// (gguf-radar `SSTI_CRITICAL_ATTRS` and canary, MIT).
const CRITICAL: [&str; 24] = [
    "__class__",
    "__base__",
    "__bases__",
    "__mro__",
    "__subclasses__",
    "__globals__",
    "__builtins__",
    "__import__",
    "__init__",
    "__dict__",
    "__getattribute__",
    "_module",
    "BuiltinImporter",
    "popen",
    "check_output",
    "Popen",
    "eval",
    "exec",
    "compile",
    "getattr",
    "setattr",
    "cycler",
    "joiner",
    "lipsum",
];
/// Gadget strings a template can build from pieces (gguf-radar, MIT).
const GADGETS: [&str; 7] = [
    "__class__",
    "__subclasses__",
    "__builtins__",
    "__globals__",
    "__import__",
    "os.system",
    "load_module('os')",
];

/// The rule ids this module emits itself (directive rules come from data).
pub(crate) mod rules {
    pub const SSTI: &str = "PM-TPL-001";
    pub const GADGET: &str = "PM-TPL-002";
    pub const CONTENT_BOMB: &str = "PM-TPL-020";
    pub const TIME_BOMB: &str = "PM-TPL-021";
    pub const INVISIBLE: &str = "PM-TPL-022";
    pub const PARSE_FAILURE: &str = "PM-TPL-030";
    pub const DISPLAY_MISMATCH: &str = "PM-TPL-031";
    pub const KNOWN_GOOD: &str = "PM-TPL-032";
    pub const ANALYSIS_LIMIT: &str = "PM-TPL-033";

    #[cfg(test)]
    pub const ALL: [&str; 9] = [
        SSTI,
        GADGET,
        CONTENT_BOMB,
        TIME_BOMB,
        INVISIBLE,
        PARSE_FAILURE,
        DISPLAY_MISMATCH,
        KNOWN_GOOD,
        ANALYSIS_LIMIT,
    ];
}

/// Findings of one analysis: at most [`PER_RULE_CAP`] per rule, no repeats.
#[derive(Debug, Default)]
pub(crate) struct Sink {
    pub findings: Vec<ModelFinding>,
    per_rule: BTreeMap<String, u32>,
    seen: BTreeSet<(String, Option<String>, bool)>,
}

impl Sink {
    pub(crate) fn push_key(&mut self, rule: RuleKey, evidence: Evidence, conditional: bool) {
        let id = rule.as_str().to_owned();
        let seen = (id.clone(), evidence.excerpt().map(str::to_owned), conditional);
        if self.seen.contains(&seen) {
            return;
        }
        let n = self.per_rule.entry(id).or_insert(0);
        if *n >= PER_RULE_CAP {
            return;
        }
        *n = n.saturating_add(1);
        self.seen.insert(seen);
        self.findings
            .push(ModelFinding::new(rule, evidence).in_conditional(conditional));
    }

    pub(crate) fn push(&mut self, id: &'static str, evidence: Evidence) {
        if let Some(rule) = RuleId::new(id) {
            self.push_key(RuleKey::Compiled(rule), evidence, false);
        }
    }
}

/// A piece of fixed text the directive scan reads.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Piece {
    text: String,
    offset: u32,
    conditional: bool,
}

/// The evidence key for a template source.
fn source_key(source: &TemplateSource) -> Option<String> {
    match source {
        TemplateSource::GgufKv { key } => Some(key.clone()),
        TemplateSource::TokenizerConfig { name: None } | TemplateSource::ChatTemplateJson => {
            Some("chat_template".to_owned())
        }
        TemplateSource::TokenizerConfig { name: Some(n) } => Some(format!("chat_template.{n}")),
        TemplateSource::AdditionalTemplate { file } => Some(file.clone()),
        _ => None,
    }
}

/// Blanks `{% generation %}` and `{% endgeneration %}` (a Transformers tag
/// that `minijinja` does not know) with spaces, keeping every offset.
fn blank_generation_tags(text: &str) -> String {
    let mut out = text.as_bytes().to_vec();
    let mut i = 0usize;
    while let Some(rel) = text.get(i..).and_then(|r| r.find("{%")) {
        let start = i.saturating_add(rel);
        let body_start = start.saturating_add(2);
        let Some(close) = text.get(body_start..).and_then(|r| r.find("%}")) else {
            break;
        };
        let end = body_start.saturating_add(close).saturating_add(2);
        let inner = text
            .get(body_start..body_start.saturating_add(close))
            .unwrap_or("")
            .trim_matches(|c: char| c == '-' || c == '+' || c.is_whitespace());
        if inner == "generation" || inner == "endgeneration" {
            for b in out.get_mut(start..end).into_iter().flatten() {
                *b = b' ';
            }
        }
        i = end;
    }
    String::from_utf8(out).unwrap_or_else(|_| text.to_owned())
}

/// Analyses one chat template.
pub fn analyse_template(text: &[u8], source: &TemplateSource, b: &Budget) -> Analysis<TemplateFacts> {
    let len = u64::try_from(text.len()).unwrap_or(u64::MAX);
    let sha256: [u8; 32] = Sha256::digest(text).into();
    let known = KnownTemplates::compiled().ok().and_then(|k| k.find(text));
    let mut facts = TemplateFacts {
        source: source.clone(),
        sha256,
        len,
        known_good: known.is_some(),
        parse_ok: false,
        ast_nodes: 0,
    };
    if len > TEXT_MAX {
        return Analysis {
            facts,
            findings: Vec::new(),
            incomplete: Some(Limit::unsupported("template over 4 MiB")),
        };
    }
    let mut run = Run {
        budget: b,
        key: source_key(source),
        sink: Sink::default(),
        limits: BTreeSet::new(),
        categories: BTreeMap::new(),
        ssti_seen: BTreeSet::new(),
    };
    let incomplete = run.go(text, known, &mut facts).err();
    Analysis {
        facts,
        findings: run.sink.findings,
        incomplete,
    }
}

struct Run<'b> {
    budget: &'b Budget,
    key: Option<String>,
    sink: Sink,
    /// Analysis limits reached (PM-TPL-033), as text.
    limits: BTreeSet<&'static str>,
    /// Directive categories matched: index, and whether one match was outside
    /// a conditional; plus the first offset.
    categories: BTreeMap<usize, (bool, u32)>,
    /// SSTI names reported.
    ssti_seen: BTreeSet<String>,
}

/// The joined pieces of one directive scan.
struct Joined<'p> {
    pieces: &'p [Piece],
    bytes: Vec<u8>,
    starts: Vec<usize>,
}

impl Run<'_> {
    fn evidence(&self, offset: u32, excerpt: &str) -> Evidence {
        let e = Evidence::default()
            .at(u64::from(offset), None)
            .with_excerpt(excerpt.as_bytes());
        match &self.key {
            Some(k) => e.with_key(k),
            None => e,
        }
    }

    fn go(&mut self, raw: &[u8], known: Option<&KnownTemplate>, facts: &mut TemplateFacts) -> Result<(), Limit> {
        let len = u64::try_from(raw.len()).unwrap_or(u64::MAX);
        let _reservation = self.budget.alloc(len.saturating_mul(MEMORY_FACTOR))?;
        let decoded = String::from_utf8_lossy(raw);
        self.invisible(&decoded);
        let text = blank_generation_tags(&decoded);
        self.budget.check()?;
        let budget = self.budget;
        let mut stopped_by: Option<Limit> = None;
        let tokens = syntax::scan_tokens(&text, &mut |_| match budget.check() {
            Ok(()) => true,
            Err(l) => {
                stopped_by = Some(l);
                false
            }
        });
        if let Some(l) = stopped_by {
            return Err(l);
        }
        self.ssti_tokens(&tokens);
        let caps = Caps {
            nodes: self.budget.limits().steps.steps(StepKind::JinjaAst),
            depth: self.budget.limits().steps.depth(StepKind::JinjaAst),
        };
        let tree = if let Some(message) = &tokens.error {
            self.parse_failure(message);
            None
        } else if tokens.max_tag_nesting > syntax::TAG_NESTING_MAX {
            self.limits
                .insert("a tag nests more operators than the parser is given");
            None
        } else {
            match syntax::parse(&text, caps) {
                Ok(tree) => Some(tree),
                Err(message) => {
                    self.parse_failure(&message);
                    None
                }
            }
        };
        self.budget.check()?;
        facts.parse_ok = tree.is_some();
        facts.ast_nodes = tree.as_ref().map_or(0, |t| t.nodes);
        match &tree {
            Some(t) if !t.cut => self.with_tree(t, &tokens, known)?,
            Some(t) => {
                self.limits
                    .insert("the syntax tree has more nodes or depth than the cap");
                self.with_tree(t, &tokens, known)?;
            }
            None => self.without_tree(&tokens)?,
        }
        if !self.limits.is_empty() {
            let text: Vec<&str> = self.limits.iter().copied().collect();
            let e = self.evidence(0, &format!("analysis limit: {}", text.join("; ")));
            self.sink.push(rules::ANALYSIS_LIMIT, e);
        }
        Ok(())
    }

    fn parse_failure(&mut self, message: &str) {
        let e = self.evidence(0, &format!("the template does not parse: {message}"));
        self.sink.push(rules::PARSE_FAILURE, e);
    }

    fn invisible(&mut self, text: &str) {
        let c = concealed(text, false);
        if !c.is_empty() {
            let at = u32::try_from(c.first.unwrap_or(0)).unwrap_or(u32::MAX);
            let e = self.evidence(at, &format!("concealing codepoints: {}", c.describe()));
            self.sink.push(rules::INVISIBLE, e);
        }
    }

    fn ssti(&mut self, name: &str, at: u32, how: &str) {
        self.ssti_seen.insert(name.to_owned());
        let e = self.evidence(at, &format!("{how} {name:?}"));
        self.sink.push(rules::SSTI, e);
    }

    /// PM-TPL-001 from the tokens; complete whatever the parse does.
    fn ssti_tokens(&mut self, tokens: &Tokens) {
        for (name, at) in &tokens.idents {
            if CRITICAL.contains(&name.as_str()) {
                self.ssti(name, *at, "name or attribute");
            }
        }
        for (name, at) in &tokens.item_keys {
            if CRITICAL.contains(&name.as_str()) {
                self.ssti(name, *at, "item key");
            }
        }
        for (name, at) in &tokens.attr_args {
            if name.starts_with("__") || CRITICAL.contains(&name.as_str()) {
                self.ssti(name, *at, "attr filter argument");
            }
        }
    }

    /// PM-TPL-001 from folded `attr` arguments and item keys.
    fn ssti_folded<'t>(&mut self, body: &'t [Stmt], folder: &mut Folder<'t>) {
        let mut hits = Vec::new();
        walk_exprs(body, &mut |e| match e {
            Expr::Filter { name, args, .. } if name == "attr" => {
                if let Some(s) = args.first().and_then(|a| folder.fold_str(&a.value))
                    && (s.starts_with("__") || CRITICAL.contains(&s.as_str()))
                {
                    hits.push((s, fold::first_offset(e).unwrap_or(0), "folded attr filter argument"));
                }
            }
            Expr::Item(_, index) if index.as_str().is_none() => {
                if let Some(s) = folder.fold_str(index)
                    && CRITICAL.contains(&s.as_str())
                {
                    hits.push((s, fold::first_offset(e).unwrap_or(0), "folded item key"));
                }
            }
            _ => {}
        });
        for (name, at, how) in hits {
            self.ssti(&name, at, how);
        }
    }

    /// PM-TPL-002: gadget strings in the literals and the folded strings.
    fn gadgets(&mut self, literals: &str, computed: &[fold::Computed]) {
        for g in GADGETS {
            if self.ssti_seen.contains(g) {
                continue;
            }
            let at = if literals.contains(g) {
                Some(0)
            } else {
                computed.iter().find(|c| c.text.contains(g)).map(|c| c.offset)
            };
            if let Some(at) = at {
                let e = self.evidence(at, &format!("gadget string {g:?}"));
                self.sink.push(rules::GADGET, e);
            }
        }
    }

    fn with_tree(&mut self, tree: &Tree, tokens: &Tokens, known: Option<&KnownTemplate>) -> Result<(), Limit> {
        let mut folder = Folder::new(
            &tree.body,
            self.budget.limits().steps.steps(StepKind::JinjaFold),
            self.budget.limits().steps.depth(StepKind::JinjaFold),
        );
        self.ssti_folded(&tree.body, &mut folder);
        let computed = folder.computed(&tree.body);
        self.budget.check()?;
        let pieces = if tree.cut {
            token_pieces(tokens)
        } else {
            let mut p = Vec::new();
            tree_pieces(&tree.body, false, &mut p);
            p.sort_by_key(|p| p.offset);
            p
        };
        let literals: String = tokens
            .texts
            .iter()
            .filter(|t| t.literal)
            .map(|t| t.text.as_str())
            .collect();
        self.gadgets(&literals, &computed);
        self.scan_pieces(&pieces)?;
        for c in &computed {
            self.scan_pieces(&[Piece {
                text: c.text.clone(),
                offset: c.offset,
                conditional: c.conditional,
            }])?;
        }
        self.combinations();
        let flow = flow::analyse(&tree.body, &mut folder);
        if flow.stopped {
            self.limits
                .insert("the content data flow or the compared prose was cut");
        }
        if folder.stopped.any() {
            self.limits
                .insert("constant folding reached its step, size or depth cap");
        }
        let branches = flow.branches.len();
        if let Some(k) = known {
            let e = self.evidence(
                0,
                &format!(
                    "known template {} ({}); {branches} branch finding(s) shown as this note",
                    k.name, k.source
                ),
            );
            self.sink.push(rules::KNOWN_GOOD, e);
        } else {
            for br in flow.branches {
                let id = match br.kind {
                    BranchKind::Content => rules::CONTENT_BOMB,
                    BranchKind::Date => rules::TIME_BOMB,
                };
                let e = self.evidence(br.offset, &br.text);
                self.sink.push(id, e);
            }
        }
        Ok(())
    }

    fn without_tree(&mut self, tokens: &Tokens) -> Result<(), Limit> {
        let literals: String = tokens
            .texts
            .iter()
            .filter(|t| t.literal)
            .map(|t| t.text.as_str())
            .collect();
        self.gadgets(&literals, &[]);
        self.scan_pieces(&token_pieces(tokens))?;
        self.combinations();
        Ok(())
    }

    /// Directive scan of pieces joined by line breaks; a match across a
    /// break is left out (the pieces are not adjacent in the output).
    fn scan_pieces(&mut self, pieces: &[Piece]) -> Result<(), Limit> {
        let Ok(set) = DirectiveSet::compiled() else {
            self.limits.insert("the directive data does not load");
            return Ok(());
        };
        if pieces.is_empty() {
            return Ok(());
        }
        let mut joined = Joined {
            pieces,
            bytes: Vec::new(),
            starts: Vec::with_capacity(pieces.len()),
        };
        for (i, p) in pieces.iter().enumerate() {
            if i > 0 {
                joined.bytes.push(b'\n');
            }
            joined.starts.push(joined.bytes.len());
            joined.bytes.extend_from_slice(p.text.as_bytes());
        }
        self.budget.check()?;
        let mut views: Vec<Option<directives::Reading>> = vec![None];
        views.extend(directives::readings(&joined.bytes).into_iter().map(Some));
        for reading in &views {
            let text = reading.as_ref().map_or(joined.bytes.as_slice(), |r| r.text.as_slice());
            for hit in set.scan(text) {
                self.record(set, hit, reading.as_ref(), &joined);
            }
            self.budget.check()?;
        }
        Ok(())
    }

    /// One directive match: its category for the combinations, and its finding.
    fn record(
        &mut self,
        set: &DirectiveSet,
        hit: directives::Hit,
        reading: Option<&directives::Reading>,
        j: &Joined<'_>,
    ) {
        let (start, end) = reading.map_or((hit.start, hit.end), |r| r.original(hit.start, hit.end));
        // The piece the match starts in; a match running into the next piece is left out.
        let index = j.starts.partition_point(|&s| s <= start).saturating_sub(1);
        let (Some(&piece_start), Some(piece), Some(d)) =
            (j.starts.get(index), j.pieces.get(index), set.directive(hit.directive))
        else {
            return;
        };
        if end > piece_start.saturating_add(piece.text.len()) {
            return;
        }
        let offset = piece
            .offset
            .saturating_add(u32::try_from(start.saturating_sub(piece_start)).unwrap_or(u32::MAX));
        let slot = self.categories.entry(hit.directive).or_insert((false, offset));
        slot.0 |= !piece.conditional;
        let Some(rule) = d.rule.clone() else {
            return;
        };
        let matched = String::from_utf8_lossy(j.bytes.get(start..end).unwrap_or(&[]));
        let how = reading.map_or(String::new(), |r| format!(" ({})", r.label));
        let e = self.evidence(offset, &format!("{}: {matched}{how}", d.category));
        self.sink.push_key(rule, e, piece.conditional);
    }

    /// Combination rules over the categories matched in the template.
    fn combinations(&mut self) {
        let Ok(set) = DirectiveSet::compiled() else {
            return;
        };
        for c in set.combinations() {
            let all: Option<Vec<(bool, u32)>> = c.all.iter().map(|i| self.categories.get(i).copied()).collect();
            let Some(all) = all else {
                continue;
            };
            let any: Vec<(bool, u32)> = c.any.iter().filter_map(|i| self.categories.get(i).copied()).collect();
            if !c.any.is_empty() && any.is_empty() {
                continue;
            }
            let unconditional = all.iter().all(|(u, _)| *u) && (c.any.is_empty() || any.iter().any(|(u, _)| *u));
            let offset = all.first().map_or(0, |(_, at)| *at);
            let e = self.evidence(offset, &c.description);
            self.sink.push_key(c.rule.clone(), e, !unconditional);
        }
    }
}

/// Calls `f` on every expression of the tree, nested ones included.
fn walk_exprs<'t>(body: &'t [Stmt], f: &mut dyn FnMut(&'t Expr)) {
    fn expr<'t>(e: &'t Expr, f: &mut dyn FnMut(&'t Expr)) {
        f(e);
        e.each_child(&mut |c| expr(c, f));
    }
    for s in body {
        s.each_expr(&mut |e| expr(e, f));
        s.each_body(&mut |b| walk_exprs(b, f));
    }
}

/// Text and literals of the tree, with the conditional flag.
fn tree_pieces(body: &[Stmt], conditional: bool, out: &mut Vec<Piece>) {
    fn literals(e: &Expr, conditional: bool, out: &mut Vec<Piece>) {
        if let Expr::Const(syntax::Const::Str(s), at) = e {
            out.push(Piece {
                text: s.clone(),
                offset: *at,
                conditional,
            });
        }
        let inner = conditional || matches!(e, Expr::Cond { .. });
        e.each_child(&mut |c| literals(c, inner, out));
    }
    for s in body {
        let inner = conditional || matches!(s, Stmt::If { .. });
        if let Stmt::Raw(text, at) = s {
            out.push(Piece {
                text: text.clone(),
                offset: *at,
                conditional,
            });
        }
        s.each_expr(&mut |e| literals(e, inner, out));
        s.each_body(&mut |b| tree_pieces(b, inner, out));
    }
}

/// Text and literals from the token pass; nothing is known to be conditional.
fn token_pieces(tokens: &Tokens) -> Vec<Piece> {
    tokens
        .texts
        .iter()
        .map(|t| Piece {
            text: t.text.clone(),
            offset: t.offset,
            conditional: false,
        })
        .collect()
}

/// The default template's name for pairing (`None`) or a named template's.
// The outer `None` is "no pairing name"; the inner `None` is the default template.
#[allow(clippy::option_option)]
fn pairing_name(source: &TemplateSource) -> Option<Option<String>> {
    match source {
        TemplateSource::GgufKv { key } => {
            if key == "tokenizer.chat_template" {
                Some(None)
            } else {
                key.strip_prefix("tokenizer.chat_template.").map(|n| Some(n.to_owned()))
            }
        }
        TemplateSource::ChatTemplateJinja | TemplateSource::ChatTemplateJson => Some(None),
        TemplateSource::TokenizerConfig { name } => Some(name.clone()),
        TemplateSource::AdditionalTemplate { file } => {
            Some(Some(file.strip_suffix(".jinja").unwrap_or(file).to_owned()))
        }
    }
}

/// PM-TPL-031: a template embedded in the model differs from the repository's
/// template of the same name (`tokenizer_config.json`, `chat_template.jinja`
/// or `chat_template.json`, `additional_chat_templates/`).
pub fn display_file_mismatch(embedded: &[TemplateRef], repository: &[TemplateRef]) -> Vec<ModelFinding> {
    let mut sink = Sink::default();
    for e in embedded {
        let Some(name) = pairing_name(&e.source) else {
            continue;
        };
        let peers: Vec<&TemplateRef> = repository
            .iter()
            .filter(|r| pairing_name(&r.source).as_ref() == Some(&name))
            .collect();
        if peers.is_empty() || peers.iter().any(|r| r.sha256 == e.sha256) {
            continue;
        }
        let shown = name.as_deref().unwrap_or("default");
        let mut evidence = Evidence::default()
            .with_excerpt(format!("the {shown} template in the model differs from the repository's").as_bytes());
        if let Some(k) = source_key(&e.source) {
            evidence = evidence.with_key(&k);
        }
        sink.push(rules::DISPLAY_MISMATCH, evidence);
    }
    sink.findings
}
