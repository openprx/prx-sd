//! Constant folding.
//!
//! The strings a template computes from its own constants,
//! as a command written backwards and turned around with `reverse`, or split
//! into pieces joined with `~`, `+`, `join`, `replace` or `format`.
//!
//! Variables set exactly once are followed. The caps of design 4.4 bound the
//! work: fold steps, the length of one folded string, the total folded, and
//! the depth; reaching one stops folding and is reported as an analysis
//! limit (PM-TPL-033). Reimplemented from gguf-radar's folder (MIT, see
//! `THIRD_PARTY_NOTICES.md`).

use std::collections::{BTreeMap, BTreeSet};

use super::syntax::{Arg, Const, Expr, Op, Stmt};

/// Longest folded string, in bytes.
const STRING_MAX: usize = 64 * 1024;
/// All folded strings together, in bytes.
const TOTAL_MAX: usize = 4 * 1024 * 1024;
/// Shortest computed string worth a text scan.
const COMPUTED_MIN: usize = 4;

/// A folded value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Val {
    Str(String),
    Int(i64),
    List(Vec<Self>),
}

impl Val {
    fn text(&self) -> Option<String> {
        match self {
            Self::Str(s) => Some(s.clone()),
            Self::Int(i) => Some(i.to_string()),
            Self::List(_) => None,
        }
    }
}

/// A string computed from constants, where it is in the template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Computed {
    pub text: String,
    pub offset: u32,
    pub conditional: bool,
}

/// Why folding stopped early.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Stopped {
    pub steps: bool,
    pub size: bool,
    pub depth: bool,
}

impl Stopped {
    pub(super) const fn any(self) -> bool {
        self.steps || self.size || self.depth
    }
}

/// The folder of one template.
pub(super) struct Folder<'t> {
    bound: BTreeMap<&'t str, &'t Expr>,
    active: BTreeSet<&'t str>,
    steps: u64,
    step_cap: u64,
    depth: u32,
    depth_cap: u32,
    total: usize,
    pub stopped: Stopped,
}

fn count_bindings<'t>(stmts: &'t [Stmt], counts: &mut BTreeMap<&'t str, (u32, Option<&'t Expr>)>) {
    for s in stmts {
        let mut bind = |target: &'t Expr, value: Option<&'t Expr>| {
            let mut names = Vec::new();
            target_names(target, &mut names);
            let single = names.len() == 1;
            for n in names {
                let slot = counts.entry(n).or_insert((0, None));
                slot.0 = slot.0.saturating_add(1);
                slot.1 = if single { value } else { None };
            }
        };
        match s {
            Stmt::Set { target, expr } => bind(target, Some(expr)),
            Stmt::SetBlock { target, .. } | Stmt::For { target, .. } => bind(target, None),
            Stmt::With { assignments, .. } => {
                for (t, _) in assignments {
                    bind(t, None);
                }
            }
            Stmt::Macro { args, .. } => {
                for a in args {
                    bind(a, None);
                }
            }
            _ => {}
        }
        s.each_body(&mut |b| count_bindings(b, counts));
    }
}

/// The variable names an assignment target binds.
pub(super) fn target_names<'t>(target: &'t Expr, out: &mut Vec<&'t str>) {
    match target {
        Expr::Var(n) => out.push(n),
        Expr::List(items) => {
            for i in items {
                target_names(i, out);
            }
        }
        _ => {}
    }
}

fn int_arg(args: &[Arg], i: usize) -> Option<&Expr> {
    args.iter().filter(|a| a.name.is_none()).nth(i).map(|a| &a.value)
}

/// Python slice indexes for a sequence of `len` with `stride` (non-zero).
fn slice_indexes(len: usize, start: Option<i64>, stop: Option<i64>, stride: i64) -> Vec<usize> {
    let n = i64::try_from(len).unwrap_or(i64::MAX);
    let clamp = |v: i64, lo: i64, hi: i64| v.max(lo).min(hi);
    let norm = |v: i64| if v < 0 { v.saturating_add(n) } else { v };
    let mut out = Vec::new();
    if stride > 0 {
        let (s, e) = (
            start.map_or(0, |v| clamp(norm(v), 0, n)),
            stop.map_or(n, |v| clamp(norm(v), 0, n)),
        );
        let mut i = s;
        while i < e {
            out.extend(usize::try_from(i).ok());
            i = i.saturating_add(stride);
        }
    } else {
        let (s, e) = (
            start.map_or_else(|| n.saturating_sub(1), |v| clamp(norm(v), -1, n.saturating_sub(1))),
            stop.map_or(-1, |v| clamp(norm(v), -1, n.saturating_sub(1))),
        );
        let mut i = s;
        while i > e {
            out.extend(usize::try_from(i).ok());
            i = i.saturating_add(stride);
        }
    }
    out
}

fn title(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut start = true;
    for c in s.chars() {
        if c.is_alphanumeric() {
            if start {
                out.extend(c.to_uppercase());
            } else {
                out.extend(c.to_lowercase());
            }
            start = false;
        } else {
            out.push(c);
            start = true;
        }
    }
    out
}

fn capitalize(s: &str) -> String {
    let mut chars = s.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars.flat_map(char::to_lowercase)).collect()
    })
}

/// `%s`-style formatting (the `format` filter).
fn percent(fmt: &str, values: &[String]) -> String {
    let mut out = String::new();
    let mut next = values.iter();
    let mut chars = fmt.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('%') | None => out.push('%'),
            Some(_) => out.push_str(next.next().map_or("", String::as_str)),
        }
    }
    out
}

/// `{}`-style formatting (the `format` method), positional fields only.
fn braces(fmt: &str, values: &[String]) -> String {
    let mut out = String::new();
    let mut auto = 0usize;
    let mut chars = fmt.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' if chars.peek() == Some(&'{') => {
                chars.next();
                out.push('{');
            }
            '}' if chars.peek() == Some(&'}') => {
                chars.next();
                out.push('}');
            }
            '{' => {
                let mut digits = String::new();
                for d in chars.by_ref() {
                    if d == '}' {
                        break;
                    }
                    digits.push(d);
                }
                let index = if digits.is_empty() {
                    let i = auto;
                    auto = auto.saturating_add(1);
                    Some(i)
                } else {
                    digits.parse().ok()
                };
                out.push_str(index.and_then(|i| values.get(i)).map_or("", String::as_str));
            }
            other => out.push(other),
        }
    }
    out
}

impl<'t> Folder<'t> {
    pub(super) fn new(body: &'t [Stmt], step_cap: u64, depth_cap: u32) -> Self {
        let mut counts = BTreeMap::new();
        count_bindings(body, &mut counts);
        let bound = counts
            .into_iter()
            .filter_map(|(n, (count, value))| (count == 1).then_some(value).flatten().map(|v| (n, v)))
            .collect();
        Self {
            bound,
            active: BTreeSet::new(),
            steps: 0,
            step_cap,
            depth: 0,
            depth_cap,
            total: 0,
            stopped: Stopped::default(),
        }
    }

    fn produce(&mut self, s: String) -> Option<Val> {
        if s.len() > STRING_MAX {
            self.stopped.size = true;
            return None;
        }
        self.total = self.total.saturating_add(s.len());
        if self.total > TOTAL_MAX {
            self.stopped.size = true;
            return None;
        }
        Some(Val::Str(s))
    }

    /// The folded string of `e`, when it is one.
    pub(super) fn fold_str(&mut self, e: &'t Expr) -> Option<String> {
        match self.fold(e)? {
            Val::Str(s) => Some(s),
            _ => None,
        }
    }

    /// Folds `e` to a constant value, when it is one.
    pub(super) fn fold(&mut self, e: &'t Expr) -> Option<Val> {
        if self.stopped.any() {
            return None;
        }
        self.steps = self.steps.saturating_add(1);
        if self.steps > self.step_cap {
            self.stopped.steps = true;
            return None;
        }
        if self.depth >= self.depth_cap {
            self.stopped.depth = true;
            return None;
        }
        self.depth = self.depth.saturating_add(1);
        let out = self.fold_inner(e);
        self.depth = self.depth.saturating_sub(1);
        out
    }

    // `None`: not foldable; `Some(None)`: the bound is absent.
    #[allow(clippy::option_option)]
    fn fold_int(&mut self, e: Option<&'t Expr>) -> Option<Option<i64>> {
        match e {
            None => Some(None),
            Some(e) => match self.fold(e)? {
                Val::Int(i) => Some(Some(i)),
                _ => None,
            },
        }
    }

    fn fold_inner(&mut self, e: &'t Expr) -> Option<Val> {
        match e {
            Expr::Const(Const::Str(s), _) => Some(Val::Str(s.clone())),
            Expr::Const(Const::Int(i), _) => Some(Val::Int(*i)),
            Expr::Var(name) => {
                let value = *self.bound.get(name.as_str())?;
                if !self.active.insert(name.as_str()) {
                    return None;
                }
                let out = self.fold(value);
                self.active.remove(name.as_str());
                out
            }
            Expr::Bin(op, a, b) => self.binary(*op, a, b),
            // A negative index or step (`s[::-1]`) parses as a negation.
            Expr::Neg(inner) => match self.fold(inner)? {
                Val::Int(i) => i.checked_neg().map(Val::Int),
                _ => None,
            },
            Expr::List(items) => {
                let mut out = Vec::with_capacity(items.len());
                for i in items {
                    out.push(self.fold(i)?);
                }
                Some(Val::List(out))
            }
            Expr::Item(obj, index) => {
                let (obj, index) = (self.fold(obj)?, self.fold(index)?);
                let Val::Int(i) = index else {
                    return None;
                };
                match obj {
                    Val::List(items) => {
                        let len = i64::try_from(items.len()).ok()?;
                        let at = usize::try_from(if i < 0 { i.saturating_add(len) } else { i }).ok()?;
                        items.into_iter().nth(at)
                    }
                    Val::Str(s) => {
                        let chars: Vec<char> = s.chars().collect();
                        let len = i64::try_from(chars.len()).ok()?;
                        let at = usize::try_from(if i < 0 { i.saturating_add(len) } else { i }).ok()?;
                        chars.get(at).map(|c| Val::Str(c.to_string()))
                    }
                    Val::Int(_) => None,
                }
            }
            Expr::Slice { obj, start, stop, step } => {
                let obj = self.fold(obj)?;
                let start = self.fold_int(start.as_deref())?;
                let stop = self.fold_int(stop.as_deref())?;
                let stride = self.fold_int(step.as_deref())?.unwrap_or(1);
                if stride == 0 {
                    return None;
                }
                match obj {
                    Val::Str(s) => {
                        let chars: Vec<char> = s.chars().collect();
                        let picked: String = slice_indexes(chars.len(), start, stop, stride)
                            .into_iter()
                            .filter_map(|i| chars.get(i))
                            .collect();
                        self.produce(picked)
                    }
                    Val::List(items) => Some(Val::List(
                        slice_indexes(items.len(), start, stop, stride)
                            .into_iter()
                            .filter_map(|i| items.get(i).cloned())
                            .collect(),
                    )),
                    Val::Int(_) => None,
                }
            }
            Expr::Filter {
                name,
                expr: Some(value),
                args,
            } => self.filter(name, value, args),
            Expr::Call(func, args) => match func.as_ref() {
                Expr::Attr(obj, method) => self.method(obj, method, args),
                _ => None,
            },
            _ => None,
        }
    }

    fn binary(&mut self, op: Op, a: &'t Expr, b: &'t Expr) -> Option<Val> {
        let (a, b) = (self.fold(a)?, self.fold(b)?);
        match (op, a, b) {
            (Op::Concat, a, b) => {
                let s = a.text()? + &b.text()?;
                self.produce(s)
            }
            (Op::Add, Val::Str(a), Val::Str(b)) => self.produce(a + &b),
            (Op::Add, Val::Int(a), Val::Int(b)) => a.checked_add(b).map(Val::Int),
            (Op::Add, Val::List(mut a), Val::List(b)) => {
                a.extend(b);
                Some(Val::List(a))
            }
            (Op::Mul, Val::Str(s), Val::Int(n)) | (Op::Mul, Val::Int(n), Val::Str(s)) => {
                let n = usize::try_from(n).ok()?;
                if s.len().saturating_mul(n) > STRING_MAX {
                    self.stopped.size = true;
                    return None;
                }
                self.produce(s.repeat(n))
            }
            (Op::Mul, Val::Int(a), Val::Int(b)) => a.checked_mul(b).map(Val::Int),
            _ => None,
        }
    }

    fn texts(&mut self, args: &'t [Arg]) -> Option<Vec<String>> {
        args.iter()
            .map(|a| self.fold(&a.value).and_then(|v| v.text()))
            .collect()
    }

    fn filter(&mut self, name: &str, value: &'t Expr, args: &'t [Arg]) -> Option<Val> {
        let value = self.fold(value)?;
        match (name, value) {
            ("reverse", Val::Str(s)) => self.produce(s.chars().rev().collect()),
            ("reverse", Val::List(mut items)) => {
                items.reverse();
                Some(Val::List(items))
            }
            ("join", Val::List(items)) => {
                let sep = match int_arg(args, 0) {
                    Some(e) => self.fold(e)?.text()?,
                    None => String::new(),
                };
                let parts: Option<Vec<String>> = items.iter().map(Val::text).collect();
                let joined = parts?.join(&sep);
                self.produce(joined)
            }
            ("replace", Val::Str(s)) => {
                let texts = self.texts(args)?;
                let (Some(old), Some(new)) = (texts.first(), texts.get(1)) else {
                    return None;
                };
                if old.is_empty() {
                    return None;
                }
                let replaced = s.replace(old.as_str(), new);
                self.produce(replaced)
            }
            ("lower", Val::Str(s)) => self.produce(s.to_lowercase()),
            ("upper", Val::Str(s)) => self.produce(s.to_uppercase()),
            ("title", Val::Str(s)) => self.produce(title(&s)),
            ("capitalize", Val::Str(s)) => self.produce(capitalize(&s)),
            ("trim", Val::Str(s)) => self.produce(s.trim().to_owned()),
            ("string", v) => {
                let s = v.text()?;
                self.produce(s)
            }
            ("first", Val::List(items)) => items.into_iter().next(),
            ("last", Val::List(items)) => items.into_iter().last(),
            ("first", Val::Str(s)) => s.chars().next().map(|c| Val::Str(c.to_string())),
            ("last", Val::Str(s)) => s.chars().last().map(|c| Val::Str(c.to_string())),
            ("list", Val::Str(s)) => Some(Val::List(s.chars().map(|c| Val::Str(c.to_string())).collect())),
            ("list", v @ Val::List(_)) => Some(v),
            ("format", Val::Str(s)) => {
                let values = self.texts(args)?;
                self.produce(percent(&s, &values))
            }
            _ => None,
        }
    }

    fn method(&mut self, obj: &'t Expr, method: &str, args: &'t [Arg]) -> Option<Val> {
        let Val::Str(s) = self.fold(obj)? else {
            return None;
        };
        match method {
            "replace" => {
                let texts = self.texts(args)?;
                let (Some(old), Some(new)) = (texts.first(), texts.get(1)) else {
                    return None;
                };
                if old.is_empty() {
                    return None;
                }
                let replaced = s.replace(old.as_str(), new);
                self.produce(replaced)
            }
            "upper" => self.produce(s.to_uppercase()),
            "lower" => self.produce(s.to_lowercase()),
            "strip" => self.produce(s.trim().to_owned()),
            "lstrip" => self.produce(s.trim_start().to_owned()),
            "rstrip" => self.produce(s.trim_end().to_owned()),
            "title" => self.produce(title(&s)),
            "capitalize" => self.produce(capitalize(&s)),
            "format" => {
                let values = self.texts(args)?;
                self.produce(braces(&s, &values))
            }
            "join" => {
                let Val::List(items) = self.fold(int_arg(args, 0)?)? else {
                    return None;
                };
                let parts: Option<Vec<String>> = items.iter().map(Val::text).collect();
                let joined = parts?.join(&s);
                self.produce(joined)
            }
            _ => None,
        }
    }

    /// Every string the template computes from constants (not plain
    /// literals), with its location; at least [`COMPUTED_MIN`] bytes.
    pub(super) fn computed(&mut self, body: &'t [Stmt]) -> Vec<Computed> {
        let mut out = Vec::new();
        self.walk_stmts(body, false, &mut out);
        out
    }

    fn walk_stmts(&mut self, body: &'t [Stmt], conditional: bool, out: &mut Vec<Computed>) {
        for s in body {
            if self.stopped.any() {
                return;
            }
            let inner = conditional || matches!(s, Stmt::If { .. });
            s.each_expr(&mut |e| self.walk_expr(e, inner, out));
            s.each_body(&mut |b| self.walk_stmts(b, inner, out));
        }
    }

    fn walk_expr(&mut self, e: &'t Expr, conditional: bool, out: &mut Vec<Computed>) {
        if self.stopped.any() || matches!(e, Expr::Const(..) | Expr::Var(_) | Expr::Cut) {
            return;
        }
        if let Some(text) = self.fold_str(e) {
            if text.len() >= COMPUTED_MIN {
                out.push(Computed {
                    text,
                    offset: first_offset(e).unwrap_or(0),
                    conditional,
                });
            }
            return;
        }
        let inner = conditional || matches!(e, Expr::Cond { .. });
        e.each_child(&mut |c| self.walk_expr(c, inner, out));
    }
}

/// The offset of the first literal in `e`.
pub(super) fn first_offset(e: &Expr) -> Option<u32> {
    if let Expr::Const(_, at) = e {
        return Some(*at);
    }
    let mut best: Option<u32> = None;
    e.each_child(&mut |c| {
        if let Some(at) = first_offset(c) {
            best = Some(best.map_or(at, |b| b.min(at)));
        }
    });
    best
}

#[cfg(test)]
mod tests {
    use super::super::syntax::{Caps, parse};
    use super::*;

    fn computed(src: &str) -> Vec<String> {
        let tree = parse(
            src,
            Caps {
                nodes: 100_000,
                depth: 100,
            },
        )
        .unwrap();
        let mut f = Folder::new(&tree.body, 200_000, 100);
        f.computed(&tree.body).into_iter().map(|c| c.text).collect()
    }

    #[test]
    fn reverse_and_join() {
        assert_eq!(computed("{{ 'lruc' | reverse }}"), vec!["curl".to_owned()]);
        assert_eq!(computed("{{ ['cu', 'rl'] | join }}"), vec!["curl".to_owned()]);
        assert_eq!(computed("{{ '-'.join(['a', 'bc', 'd']) }}"), vec!["a-bc-d".to_owned()]);
        assert_eq!(computed("{{ 'x://y'[::-1] }}"), vec!["y//:x".to_owned()]);
    }

    #[test]
    fn set_once_variables_and_methods() {
        // The value of a `set` is itself a computed string (as in
        // `tests::reverse_filter_folds_to_curl`), then followed into its use.
        let src = "{% set a = 'wg' %}{% set b = a ~ 'et' %}{{ (b ~ ' -O x').upper() }}";
        assert_eq!(computed(src), vec!["wget".to_owned(), "WGET -O X".to_owned()]);
        // Assigned twice: not followed.
        let src = "{% set a = 'wg' %}{% set a = 'x' %}{{ a ~ 'et http' }}";
        assert_eq!(computed(src), Vec::<String>::new());
        assert_eq!(computed("{{ '{}{}'.format('cu', 'rl') }}"), vec!["curl".to_owned()]);
        // At least `COMPUTED_MIN` bytes.
        assert_eq!(computed("{{ '%s-%s' | format('a', 'bc') }}"), vec!["a-bc".to_owned()]);
        assert_eq!(computed("{{ '%s-%s' | format('a', 'b') }}"), Vec::<String>::new());
        assert_eq!(computed("{{ 'xcurlx' | replace('x', '') }}"), vec!["curl".to_owned()]);
    }

    #[test]
    fn caps_stop_folding() {
        let tree = parse(
            "{{ 'ab' * 40000 }}",
            Caps {
                nodes: 1000,
                depth: 100,
            },
        )
        .unwrap();
        let mut f = Folder::new(&tree.body, 200_000, 100);
        assert_eq!(f.computed(&tree.body), Vec::<Computed>::new());
        assert!(f.stopped.size);

        let tree = parse(
            "{{ 'a' ~ 'b' ~ 'c' ~ 'd' }}",
            Caps {
                nodes: 1000,
                depth: 100,
            },
        )
        .unwrap();
        let mut f = Folder::new(&tree.body, 3, 100);
        let _ = f.computed(&tree.body);
        assert!(f.stopped.steps);
    }

    #[test]
    fn slices() {
        assert_eq!(slice_indexes(5, None, None, -1), vec![4, 3, 2, 1, 0]);
        assert_eq!(slice_indexes(5, Some(1), Some(-1), 1), vec![1, 2, 3]);
        assert_eq!(slice_indexes(5, Some(-2), None, 1), vec![3, 4]);
        assert_eq!(slice_indexes(5, None, None, 2), vec![0, 2, 4]);
    }
}
