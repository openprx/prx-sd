//! The template syntax tree: the only module that names `minijinja`.
//!
//! `minijinja`'s machinery (exact pin, design 2.2) lexes and parses the text;
//! nothing renders it. The parse result is copied into the small tree below,
//! so a machinery change touches this file only. Before parsing, a token pass
//! collects the identifiers and string constants (the SSTI pass works on it,
//! so it stays complete whatever happens to the parse) and measures each tag:
//! operator chains and unary minus are nested without a recursion guard in
//! the parser, so a tag with more such tokens than [`TAG_NESTING_MAX`] is not
//! parsed at all.

use minijinja::machinery::{self, Token, ast};
use minijinja::syntax::SyntaxConfig;
use minijinja::value::{Value, ValueKind};

/// Operator and bracket tokens allowed in one tag before the parse is skipped.
pub(super) const TAG_NESTING_MAX: u32 = 512;
/// Bytes of a parser message kept.
const MESSAGE_MAX: usize = 200;

/// A constant of the template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Const {
    Str(String),
    Int(i64),
    Bool(bool),
    None,
    Other(String),
}

/// A comparison operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Cmp {
    Eq,
    Ne,
    Order,
    In,
    NotIn,
}

/// An arithmetic or logical operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Op {
    Concat,
    Add,
    Mul,
    And,
    Or,
    Other,
}

/// A call or filter argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Arg {
    pub name: Option<String>,
    pub value: Expr,
}

/// An expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Expr {
    Var(String),
    /// A constant and the template offset of its literal.
    Const(Const, u32),
    Attr(Box<Self>, String),
    Item(Box<Self>, Box<Self>),
    Slice {
        obj: Box<Self>,
        start: Option<Box<Self>>,
        stop: Option<Box<Self>>,
        step: Option<Box<Self>>,
    },
    Not(Box<Self>),
    Neg(Box<Self>),
    Bin(Op, Box<Self>, Box<Self>),
    Compare(Box<Self>, Vec<(Cmp, Self)>),
    Cond {
        test: Box<Self>,
        yes: Box<Self>,
        no: Option<Box<Self>>,
    },
    Filter {
        name: String,
        expr: Option<Box<Self>>,
        args: Vec<Arg>,
    },
    Test {
        name: String,
        expr: Box<Self>,
        args: Vec<Arg>,
    },
    Call(Box<Self>, Vec<Arg>),
    List(Vec<Self>),
    Map(Vec<(Self, Self)>),
    /// Left out: the node or depth cap was reached.
    Cut,
}

impl Expr {
    /// Calls `f` on every direct child.
    pub(super) fn each_child<'s>(&'s self, f: &mut dyn FnMut(&'s Self)) {
        match self {
            Self::Var(_) | Self::Const(..) | Self::Cut => {}
            Self::Attr(e, _) | Self::Not(e) | Self::Neg(e) => f(e),
            Self::Item(a, b) | Self::Bin(_, a, b) => {
                f(a);
                f(b);
            }
            Self::Slice { obj, start, stop, step } => {
                f(obj);
                for e in [start, stop, step].into_iter().flatten() {
                    f(e);
                }
            }
            Self::Compare(first, rest) => {
                f(first);
                for (_, e) in rest {
                    f(e);
                }
            }
            Self::Cond { test, yes, no } => {
                f(test);
                f(yes);
                if let Some(n) = no {
                    f(n);
                }
            }
            Self::Filter { expr, args, .. } => {
                if let Some(e) = expr {
                    f(e);
                }
                for a in args {
                    f(&a.value);
                }
            }
            Self::Test { expr, args, .. } => {
                f(expr);
                for a in args {
                    f(&a.value);
                }
            }
            Self::Call(func, args) => {
                f(func);
                for a in args {
                    f(&a.value);
                }
            }
            Self::List(items) => {
                for e in items {
                    f(e);
                }
            }
            Self::Map(pairs) => {
                for (k, v) in pairs {
                    f(k);
                    f(v);
                }
            }
        }
    }

    /// The constant string, when this is one.
    pub(super) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Const(Const::Str(s), _) => Some(s),
            _ => None,
        }
    }
}

/// A statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Stmt {
    /// Template text and its offset.
    Raw(String, u32),
    Emit(Expr),
    For {
        target: Expr,
        iter: Expr,
        filter: Option<Expr>,
        body: Vec<Self>,
        else_body: Vec<Self>,
    },
    If {
        test: Expr,
        then: Vec<Self>,
        otherwise: Vec<Self>,
    },
    With {
        assignments: Vec<(Expr, Expr)>,
        body: Vec<Self>,
    },
    Set {
        target: Expr,
        expr: Expr,
    },
    SetBlock {
        target: Expr,
        filter: Option<Expr>,
        body: Vec<Self>,
    },
    /// A block, an autoescape block or a filter block (its filter in `head`).
    Group {
        head: Option<Expr>,
        body: Vec<Self>,
    },
    Macro {
        name: String,
        args: Vec<Expr>,
        defaults: Vec<Expr>,
        body: Vec<Self>,
    },
    CallBlock {
        call: Expr,
        body: Vec<Self>,
    },
    Do(Expr),
    /// `include`, `import`, `from ... import`, `extends`: the template name.
    Load(Expr),
    /// `break` and `continue`.
    Jump,
    Cut,
}

impl Stmt {
    /// The expressions directly in this statement (not in nested statements).
    pub(super) fn each_expr<'s>(&'s self, f: &mut dyn FnMut(&'s Expr)) {
        match self {
            Self::Raw(..) | Self::Jump | Self::Cut => {}
            Self::Emit(e) | Self::Do(e) | Self::Load(e) => f(e),
            Self::For {
                target, iter, filter, ..
            } => {
                f(target);
                f(iter);
                if let Some(e) = filter {
                    f(e);
                }
            }
            Self::If { test, .. } => f(test),
            Self::With { assignments, .. } => {
                for (t, e) in assignments {
                    f(t);
                    f(e);
                }
            }
            Self::Set { target, expr } => {
                f(target);
                f(expr);
            }
            Self::SetBlock { target, filter, .. } => {
                f(target);
                if let Some(e) = filter {
                    f(e);
                }
            }
            Self::Group { head, .. } => {
                if let Some(e) = head {
                    f(e);
                }
            }
            Self::Macro { args, defaults, .. } => {
                for e in args.iter().chain(defaults) {
                    f(e);
                }
            }
            Self::CallBlock { call, .. } => f(call),
        }
    }

    /// The nested statement lists.
    pub(super) fn each_body<'s>(&'s self, f: &mut dyn FnMut(&'s [Self])) {
        match self {
            Self::For { body, else_body, .. } => {
                f(body);
                f(else_body);
            }
            Self::If { then, otherwise, .. } => {
                f(then);
                f(otherwise);
            }
            Self::With { body, .. }
            | Self::SetBlock { body, .. }
            | Self::Group { body, .. }
            | Self::Macro { body, .. }
            | Self::CallBlock { body, .. } => f(body),
            _ => {}
        }
    }
}

/// A parsed template.
#[derive(Debug, Default)]
pub(super) struct Tree {
    pub body: Vec<Stmt>,
    /// Nodes converted (including the ones cut).
    pub nodes: u64,
    /// A cap left nodes out.
    pub cut: bool,
}

/// A piece of fixed text found by the token pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TokenText {
    pub text: String,
    pub offset: u32,
    /// A string literal (otherwise template text).
    pub literal: bool,
}

/// What the token pass found.
#[derive(Debug, Default)]
pub(super) struct Tokens {
    /// Identifiers in the order of the text, with their offsets.
    pub idents: Vec<(String, u32)>,
    /// String literals used as an item key (`x['...']`).
    pub item_keys: Vec<(String, u32)>,
    /// First string argument of an `attr` filter.
    pub attr_args: Vec<(String, u32)>,
    pub texts: Vec<TokenText>,
    /// Most operator and bracket tokens in one tag.
    pub max_tag_nesting: u32,
    pub count: u64,
    /// A lexer error (the template does not parse either).
    pub error: Option<String>,
}

fn message(e: &minijinja::Error) -> String {
    let text = e.detail().map_or_else(|| e.kind().to_string(), str::to_owned);
    let line = e.line().map(|l| format!(" (line {l})")).unwrap_or_default();
    let mut out = format!("{text}{line}");
    if out.len() > MESSAGE_MAX {
        let mut cut = MESSAGE_MAX;
        while !out.is_char_boundary(cut) {
            cut = cut.saturating_sub(1);
        }
        out.truncate(cut);
    }
    out
}

const fn nests(t: &Token<'_>) -> bool {
    matches!(
        t,
        Token::Plus
            | Token::Minus
            | Token::Mul
            | Token::Div
            | Token::FloorDiv
            | Token::Pow
            | Token::Mod
            | Token::Dot
            | Token::Tilde
            | Token::Pipe
            | Token::Eq
            | Token::Ne
            | Token::Gt
            | Token::Gte
            | Token::Lt
            | Token::Lte
            | Token::BracketOpen
            | Token::ParenOpen
            | Token::BraceOpen
    )
}

fn literal(t: &Token<'_>) -> Option<String> {
    match t {
        Token::Str(s) => Some((*s).to_owned()),
        Token::String(s) => Some(s.to_string()),
        _ => None,
    }
}

/// Lexes `source` and collects identifiers, literals and tag nesting.
/// `step` is called every 4096 tokens and stops the pass when it fails.
pub(super) fn scan_tokens(source: &str, step: &mut dyn FnMut(u64) -> bool) -> Tokens {
    let mut out = Tokens::default();
    let mut in_tag = 0u32;
    let mut prev: Option<Token<'_>> = None;
    let mut before_prev: Option<Token<'_>> = None;
    for item in machinery::tokenize(source, false, SyntaxConfig::default()) {
        let (token, span) = match item {
            Ok(t) => t,
            Err(e) => {
                out.error = Some(message(&e));
                break;
            }
        };
        out.count = out.count.saturating_add(1);
        if out.count.is_multiple_of(4096) && !step(out.count) {
            break;
        }
        let at = span.start_offset;
        match &token {
            Token::VariableStart | Token::BlockStart => in_tag = 0,
            Token::TemplateData(s) => out.texts.push(TokenText {
                text: (*s).to_owned(),
                offset: at,
                literal: false,
            }),
            Token::Ident(name) => {
                if matches!(*name, "not" | "and" | "or" | "is" | "in" | "if") {
                    in_tag = in_tag.saturating_add(1);
                }
                out.idents.push(((*name).to_owned(), at));
            }
            t if nests(t) => in_tag = in_tag.saturating_add(1),
            _ => {}
        }
        out.max_tag_nesting = out.max_tag_nesting.max(in_tag);
        if let Some(s) = literal(&token) {
            if matches!(prev, Some(Token::BracketOpen)) {
                out.item_keys.push((s.clone(), at));
            }
            if matches!(prev, Some(Token::ParenOpen)) && matches!(before_prev, Some(Token::Ident("attr"))) {
                out.attr_args.push((s.clone(), at));
            }
            out.texts.push(TokenText {
                text: s,
                offset: at,
                literal: true,
            });
        }
        before_prev = prev.take();
        prev = Some(token);
    }
    out
}

/// Caps of the conversion.
#[derive(Debug, Clone, Copy)]
pub(super) struct Caps {
    pub nodes: u64,
    pub depth: u32,
}

/// Parses `source` into a [`Tree`]; the error is the parser's message.
pub(super) fn parse(source: &str, caps: Caps) -> Result<Tree, String> {
    let parsed = machinery::parse(source, "template", SyntaxConfig::default()).map_err(|e| message(&e))?;
    let mut conv = Conv {
        caps,
        nodes: 0,
        depth: 0,
        cut: false,
    };
    let body = match &parsed {
        ast::Stmt::Template(t) => conv.stmts(&t.children),
        other => vec![conv.stmt(other)],
    };
    Ok(Tree {
        body,
        nodes: conv.nodes,
        cut: conv.cut,
    })
}

struct Conv {
    caps: Caps,
    nodes: u64,
    depth: u32,
    cut: bool,
}

fn konst(v: &Value) -> Const {
    match v.kind() {
        ValueKind::String => Const::Str(v.as_str().unwrap_or_default().to_owned()),
        ValueKind::Number => v.as_i64().map_or_else(|| Const::Other(v.to_string()), Const::Int),
        ValueKind::Bool => Const::Bool(v.is_true()),
        ValueKind::None | ValueKind::Undefined => Const::None,
        _ => Const::Other(v.to_string()),
    }
}

const fn cmp(op: ast::CompareOpKind) -> Cmp {
    match op {
        ast::CompareOpKind::Eq => Cmp::Eq,
        ast::CompareOpKind::Ne => Cmp::Ne,
        ast::CompareOpKind::Lt | ast::CompareOpKind::Lte | ast::CompareOpKind::Gt | ast::CompareOpKind::Gte => {
            Cmp::Order
        }
        ast::CompareOpKind::In => Cmp::In,
        ast::CompareOpKind::NotIn => Cmp::NotIn,
    }
}

/// A binary operator: a comparison, or an arithmetic or logical operator.
const fn bin(op: ast::BinOpKind) -> Result<Cmp, Op> {
    match op {
        ast::BinOpKind::Eq => Ok(Cmp::Eq),
        ast::BinOpKind::Ne => Ok(Cmp::Ne),
        ast::BinOpKind::Lt | ast::BinOpKind::Lte | ast::BinOpKind::Gt | ast::BinOpKind::Gte => Ok(Cmp::Order),
        ast::BinOpKind::In => Ok(Cmp::In),
        ast::BinOpKind::ScAnd => Err(Op::And),
        ast::BinOpKind::ScOr => Err(Op::Or),
        ast::BinOpKind::Add => Err(Op::Add),
        ast::BinOpKind::Mul => Err(Op::Mul),
        ast::BinOpKind::Concat => Err(Op::Concat),
        ast::BinOpKind::Sub
        | ast::BinOpKind::Div
        | ast::BinOpKind::FloorDiv
        | ast::BinOpKind::Rem
        | ast::BinOpKind::Pow => Err(Op::Other),
    }
}

impl Conv {
    /// Counts a node; `false` when it is to be cut.
    fn enter(&mut self) -> bool {
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > self.caps.nodes || self.depth >= self.caps.depth {
            self.cut = true;
            return false;
        }
        true
    }

    fn stmts(&mut self, list: &[ast::Stmt<'_>]) -> Vec<Stmt> {
        list.iter().map(|s| self.stmt(s)).collect()
    }

    fn stmt(&mut self, s: &ast::Stmt<'_>) -> Stmt {
        if !self.enter() {
            return Stmt::Cut;
        }
        self.depth = self.depth.saturating_add(1);
        let out = self.stmt_inner(s);
        self.depth = self.depth.saturating_sub(1);
        out
    }

    fn opt(&mut self, e: Option<&ast::Expr<'_>>) -> Option<Expr> {
        e.map(|e| self.expr(e))
    }

    fn stmt_inner(&mut self, s: &ast::Stmt<'_>) -> Stmt {
        match s {
            ast::Stmt::Template(t) => Stmt::Group {
                head: None,
                body: self.stmts(&t.children),
            },
            ast::Stmt::EmitExpr(e) => Stmt::Emit(self.expr(&e.expr)),
            ast::Stmt::EmitRaw(r) => Stmt::Raw(r.raw.to_owned(), r.span().start_offset),
            ast::Stmt::ForLoop(f) => Stmt::For {
                target: self.expr(&f.target),
                iter: self.expr(&f.iter),
                filter: self.opt(f.filter_expr.as_ref()),
                body: self.stmts(&f.body),
                else_body: self.stmts(&f.else_body),
            },
            ast::Stmt::IfCond(c) => Stmt::If {
                test: self.expr(&c.expr),
                then: self.stmts(&c.true_body),
                otherwise: self.stmts(&c.false_body),
            },
            ast::Stmt::WithBlock(w) => Stmt::With {
                assignments: w
                    .assignments
                    .iter()
                    .map(|(t, e)| (self.expr(t), self.expr(e)))
                    .collect(),
                body: self.stmts(&w.body),
            },
            ast::Stmt::Set(set) => Stmt::Set {
                target: self.expr(&set.target),
                expr: self.expr(&set.expr),
            },
            ast::Stmt::SetBlock(set) => Stmt::SetBlock {
                target: self.expr(&set.target),
                filter: self.opt(set.filter.as_ref()),
                body: self.stmts(&set.body),
            },
            ast::Stmt::AutoEscape(a) => Stmt::Group {
                head: Some(self.expr(&a.enabled)),
                body: self.stmts(&a.body),
            },
            ast::Stmt::FilterBlock(fb) => Stmt::Group {
                head: Some(self.expr(&fb.filter)),
                body: self.stmts(&fb.body),
            },
            ast::Stmt::Block(b) => Stmt::Group {
                head: None,
                body: self.stmts(&b.body),
            },
            ast::Stmt::Import(i) => Stmt::Load(self.expr(&i.expr)),
            ast::Stmt::FromImport(i) => Stmt::Load(self.expr(&i.expr)),
            ast::Stmt::Extends(e) => Stmt::Load(self.expr(&e.name)),
            ast::Stmt::Include(i) => Stmt::Load(self.expr(&i.name)),
            ast::Stmt::Macro(m) => Stmt::Macro {
                name: m.name.to_owned(),
                args: m.args.iter().map(|e| self.expr(e)).collect(),
                defaults: m.defaults.iter().map(|e| self.expr(e)).collect(),
                body: self.stmts(&m.body),
            },
            ast::Stmt::CallBlock(c) => Stmt::CallBlock {
                call: self.call(&c.call.expr, &c.call.args),
                body: self.stmts(&c.macro_decl.body),
            },
            ast::Stmt::Continue(_) | ast::Stmt::Break(_) => Stmt::Jump,
            ast::Stmt::Do(d) => Stmt::Do(self.call(&d.call.expr, &d.call.args)),
        }
    }

    fn args(&mut self, args: &[ast::CallArg<'_>]) -> Vec<Arg> {
        args.iter()
            .map(|a| match a {
                ast::CallArg::Pos(e) | ast::CallArg::PosSplat(e) | ast::CallArg::KwargSplat(e) => Arg {
                    name: None,
                    value: self.expr(e),
                },
                ast::CallArg::Kwarg(name, e) => Arg {
                    name: Some((*name).to_owned()),
                    value: self.expr(e),
                },
            })
            .collect()
    }

    fn call(&mut self, func: &ast::Expr<'_>, args: &[ast::CallArg<'_>]) -> Expr {
        Expr::Call(Box::new(self.expr(func)), self.args(args))
    }

    fn boxed(&mut self, e: &ast::Expr<'_>) -> Box<Expr> {
        Box::new(self.expr(e))
    }

    fn opt_boxed(&mut self, e: Option<&ast::Expr<'_>>) -> Option<Box<Expr>> {
        e.map(|e| self.boxed(e))
    }

    fn expr(&mut self, e: &ast::Expr<'_>) -> Expr {
        if !self.enter() {
            return Expr::Cut;
        }
        self.depth = self.depth.saturating_add(1);
        let out = self.expr_inner(e);
        self.depth = self.depth.saturating_sub(1);
        out
    }

    fn expr_inner(&mut self, e: &ast::Expr<'_>) -> Expr {
        match e {
            ast::Expr::Var(v) => Expr::Var(v.id.to_owned()),
            ast::Expr::Const(c) => Expr::Const(konst(&c.value), c.span().start_offset),
            ast::Expr::Slice(s) => Expr::Slice {
                obj: self.boxed(&s.expr),
                start: self.opt_boxed(s.start.as_ref()),
                stop: self.opt_boxed(s.stop.as_ref()),
                step: self.opt_boxed(s.step.as_ref()),
            },
            ast::Expr::UnaryOp(u) => match u.op {
                ast::UnaryOpKind::Not => Expr::Not(self.boxed(&u.expr)),
                ast::UnaryOpKind::Neg => Expr::Neg(self.boxed(&u.expr)),
            },
            ast::Expr::BinOp(b) => {
                let (l, r) = (self.boxed(&b.left), self.boxed(&b.right));
                match bin(b.op) {
                    Ok(kind) => Expr::Compare(l, vec![(kind, *r)]),
                    Err(op) => Expr::Bin(op, l, r),
                }
            }
            ast::Expr::Compare(c) => Expr::Compare(
                self.boxed(&c.expr),
                c.ops.iter().map(|o| (cmp(o.op), self.expr(&o.expr))).collect(),
            ),
            ast::Expr::IfExpr(i) => Expr::Cond {
                test: self.boxed(&i.test_expr),
                yes: self.boxed(&i.true_expr),
                no: self.opt_boxed(i.false_expr.as_ref()),
            },
            ast::Expr::Filter(f) => Expr::Filter {
                name: f.name.to_owned(),
                expr: self.opt_boxed(f.expr.as_ref()),
                args: self.args(&f.args),
            },
            ast::Expr::Test(t) => Expr::Test {
                name: t.name.to_owned(),
                expr: self.boxed(&t.expr),
                args: self.args(&t.args),
            },
            ast::Expr::GetAttr(a) => Expr::Attr(self.boxed(&a.expr), a.name.to_owned()),
            ast::Expr::GetItem(i) => Expr::Item(self.boxed(&i.expr), self.boxed(&i.subscript_expr)),
            ast::Expr::Call(c) => self.call(&c.expr, &c.args),
            ast::Expr::List(l) => Expr::List(l.items.iter().map(|e| self.expr(e)).collect()),
            ast::Expr::Tuple(t) => Expr::List(t.items.iter().map(|e| self.expr(e)).collect()),
            ast::Expr::Map(m) => Expr::Map(
                m.keys
                    .iter()
                    .zip(m.values.iter())
                    .map(|(k, v)| (self.expr(k), self.expr(v)))
                    .collect(),
            ),
        }
    }
}
