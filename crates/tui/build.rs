//! Build step of the catalogue layer (plan section 6.10).
//!
//! - Parses every `locales/<locale>/<area>.ftl` and fails the build on any
//!   parse error, naming file, line and column.
//! - Checks the `en` source catalogue: every message has a translator comment
//!   that declares each of its variables as `$name (Number)` or
//!   `$name (Text)`. Every locale uses only the constructs the access layer
//!   supports (no terms, attributes, references or function calls).
//! - Generates `$OUT_DIR/messages.rs`: one typed function per `en` message
//!   (`Number` becomes `u64`, `Text` becomes `&SafeText`), so a misspelt key
//!   or a wrong argument is a compile error and an unused message is a
//!   `dead_code` error under the CI gate.
//! - Generates the pseudo-locale `en-XA` from `en` and
//!   `$OUT_DIR/catalog_sources.rs`, the list of every catalogue source.
//!
//! A malformed catalogue fails the build with a message of the form
//! `locales/en/common.ftl:12:5: <problem>`.

use std::collections::BTreeSet;
use std::fmt::{self, Write as _};
use std::path::{Path, PathBuf};

use fluent_syntax::ast;

/// The source locale; the generated functions come from it.
const SOURCE_LOCALE: &str = "en";
/// The generated pseudo-locale.
const PSEUDO_LOCALE: &str = "en-XA";

/// A build failure with a readable message (`main` prints it with `Debug`).
struct BuildError(String);

impl fmt::Debug for BuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\n")?;
        f.write_str(&self.0)
    }
}

impl From<std::io::Error> for BuildError {
    fn from(e: std::io::Error) -> Self {
        Self(format!("I/O error: {e}"))
    }
}

impl From<fmt::Error> for BuildError {
    fn from(e: fmt::Error) -> Self {
        Self(format!("formatting error: {e}"))
    }
}

/// One catalogue file.
struct Source {
    locale: String,
    area: String,
    path: PathBuf,
    /// Path relative to the crate, for messages.
    display: String,
    text: String,
}

/// Type of a message variable.
#[derive(Clone, Copy, PartialEq, Eq)]
enum VarType {
    Number,
    Text,
}

/// A generated message function.
struct MessageSpec {
    key: String,
    vars: Vec<(String, VarType)>,
}

fn main() -> Result<(), BuildError> {
    let manifest =
        std::env::var_os("CARGO_MANIFEST_DIR").ok_or_else(|| BuildError("CARGO_MANIFEST_DIR not set".into()))?;
    let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").ok_or_else(|| BuildError("OUT_DIR not set".into()))?);
    let locales_dir = Path::new(&manifest).join("locales");
    println_rerun(&locales_dir);

    let sources = read_sources(&locales_dir)?;
    let mut messages = Vec::new();
    let mut pseudo = Vec::new();
    for source in &sources {
        let resource = parse(source)?;
        if source.locale == SOURCE_LOCALE {
            messages.extend(check_source_messages(source, &resource)?);
            pseudo.push((source.area.clone(), pseudo_localise(resource)));
        } else {
            check_translation_constructs(source, &resource)?;
        }
    }
    if messages.is_empty() {
        return Err(BuildError(format!("no messages in locales/{SOURCE_LOCALE}")));
    }

    std::fs::write(out_dir.join("messages.rs"), generate_messages(&messages)?)?;
    let mut list = String::from("pub const SOURCES: &[(&str, &str, &str)] = &[\n");
    for source in &sources {
        let path = source
            .path
            .to_str()
            .ok_or_else(|| BuildError(format!("{}: path is not UTF-8", source.display)))?;
        writeln!(
            list,
            "    ({:?}, {:?}, include_str!({:?})),",
            source.locale, source.area, path
        )?;
    }
    for (area, text) in &pseudo {
        let file = out_dir.join(format!("{PSEUDO_LOCALE}-{area}.ftl"));
        std::fs::write(&file, text)?;
        let path = file
            .to_str()
            .ok_or_else(|| BuildError("OUT_DIR path is not UTF-8".into()))?;
        writeln!(list, "    ({PSEUDO_LOCALE:?}, {area:?}, include_str!({path:?})),")?;
    }
    list.push_str("];\n");
    std::fs::write(out_dir.join("catalog_sources.rs"), list)?;
    Ok(())
}

/// Tell Cargo to rerun when a catalogue changes. Build scripts talk to Cargo
/// through standard output; the workspace lints deny `println!`, so this
/// writes the lines directly.
#[expect(
    clippy::disallowed_methods,
    reason = "the build script talks to Cargo, not to a terminal, through standard output"
)]
fn println_rerun(path: &Path) {
    use std::io::Write as _;
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "cargo::rerun-if-changed={}", path.display());
    // `src/gate_probe.rs` is compiled only by `tools/gate-probe.sh`.
    let _ = writeln!(out, "cargo::rustc-check-cfg=cfg(gate_probe)");
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            let p = entry.path();
            let _ = writeln!(out, "cargo::rerun-if-changed={}", p.display());
            if let Some(files) = p.is_dir().then(|| std::fs::read_dir(&p).ok()).flatten() {
                for file in files.flatten() {
                    let _ = writeln!(out, "cargo::rerun-if-changed={}", file.path().display());
                }
            }
        }
    }
}

/// Every `.ftl` file under `locales/<locale>/`, sorted by locale and area.
fn read_sources(locales_dir: &Path) -> Result<Vec<Source>, BuildError> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(locales_dir)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    let mut sources = Vec::new();
    for dir in dirs {
        let locale = file_name(&dir)?;
        if locale == PSEUDO_LOCALE {
            return Err(BuildError(format!(
                "locales/{PSEUDO_LOCALE} is generated by the build; remove the directory"
            )));
        }
        let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "ftl"))
            .collect();
        files.sort();
        for path in files {
            let area = path
                .file_stem()
                .and_then(|s| s.to_str())
                .ok_or_else(|| BuildError(format!("{}: file name is not UTF-8", path.display())))?
                .to_string();
            let display = format!("locales/{locale}/{area}.ftl");
            let text = std::fs::read_to_string(&path).map_err(|e| BuildError(format!("{display}: {e}")))?;
            sources.push(Source {
                locale: locale.clone(),
                area,
                path,
                display,
                text,
            });
        }
    }
    Ok(sources)
}

fn file_name(path: &Path) -> Result<String, BuildError> {
    path.file_name()
        .and_then(|s| s.to_str())
        .map(str::to_string)
        .ok_or_else(|| BuildError(format!("{}: name is not UTF-8", path.display())))
}

/// Line and column (1-based) of a byte offset.
fn line_col(text: &str, offset: usize) -> (usize, usize) {
    let before = text.get(..offset).unwrap_or(text);
    let line = before.matches('\n').count() + 1;
    let col = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
    (line, col)
}

/// Parse one file; any error or junk fails the build.
fn parse(source: &Source) -> Result<ast::Resource<String>, BuildError> {
    match fluent_syntax::parser::parse(source.text.clone()) {
        Ok(resource) => Ok(resource),
        Err((_, errors)) => {
            let mut msg = String::new();
            for err in errors {
                let (line, col) = line_col(&source.text, err.pos.start);
                writeln!(msg, "{}:{line}:{col}: Fluent parse error: {}", source.display, err.kind)?;
            }
            Err(BuildError(msg))
        }
    }
}

/// Offset of an entry in its source, for messages.
fn position_of(source: &Source, key: &str) -> (usize, usize) {
    let needle = format!("\n{key} =");
    source
        .text
        .find(&needle)
        .map_or((1, 1), |off| line_col(&source.text, off + 1))
}

/// Check the `en` messages of one file and return their specs.
fn check_source_messages(source: &Source, resource: &ast::Resource<String>) -> Result<Vec<MessageSpec>, BuildError> {
    let mut specs = Vec::new();
    let mut problems = String::new();
    for entry in &resource.body {
        match entry {
            ast::Entry::Message(message) => {
                let key = message.id.name.clone();
                let (line, col) = position_of(source, &key);
                let at = format!("{}:{line}:{col}", source.display);
                match check_message(message) {
                    Ok(vars) => specs.push(MessageSpec { key, vars }),
                    Err(problem) => writeln!(problems, "{at}: message `{key}`: {problem}")?,
                }
            }
            ast::Entry::Term(term) => writeln!(
                problems,
                "{}: term `-{}`: terms are not supported by the catalogue layer",
                source.display, term.id.name
            )?,
            ast::Entry::Junk { content } => {
                writeln!(problems, "{}: unparsable content: {content:?}", source.display)?;
            }
            ast::Entry::Comment(_) | ast::Entry::GroupComment(_) | ast::Entry::ResourceComment(_) => {}
        }
    }
    if problems.is_empty() {
        Ok(specs)
    } else {
        Err(BuildError(problems))
    }
}

/// Check a translation for the constructs the access layer does not support
/// (terms, attributes, references to messages or terms, function calls),
/// as `check_source_messages` does for `en`. Comments are not required.
fn check_translation_constructs(source: &Source, resource: &ast::Resource<String>) -> Result<(), BuildError> {
    let mut problems = String::new();
    for entry in &resource.body {
        match entry {
            ast::Entry::Message(message) => {
                let key = &message.id.name;
                let (line, col) = position_of(source, key);
                let at = format!("{}:{line}:{col}", source.display);
                let mut unused = BTreeSet::new();
                let result = if message.attributes.is_empty() {
                    message
                        .value
                        .as_ref()
                        .map_or(Ok(()), |value| collect_pattern(value, &mut unused))
                } else {
                    Err("attributes are not supported by the catalogue layer".into())
                };
                if let Err(problem) = result {
                    writeln!(problems, "{at}: message `{key}`: {problem}")?;
                }
            }
            ast::Entry::Term(term) => writeln!(
                problems,
                "{}: term `-{}`: terms are not supported by the catalogue layer",
                source.display, term.id.name
            )?,
            ast::Entry::Junk { content } => {
                writeln!(problems, "{}: unparsable content: {content:?}", source.display)?;
            }
            ast::Entry::Comment(_) | ast::Entry::GroupComment(_) | ast::Entry::ResourceComment(_) => {}
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(BuildError(problems))
    }
}

/// Validate one `en` message; returns its declared variables in comment order.
fn check_message(message: &ast::Message<String>) -> Result<Vec<(String, VarType)>, String> {
    let key = &message.id.name;
    if !key.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        || !key
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err("keys are kebab-case: lower-case letters, digits and '-'".into());
    }
    if !message.attributes.is_empty() {
        return Err("attributes are not supported by the catalogue layer".into());
    }
    let value = message.value.as_ref().ok_or("the message has no value")?;
    let comment = message
        .comment
        .as_ref()
        .ok_or("no translator comment (a `#` line directly above the message)")?;
    let mut declared: Vec<(String, VarType)> = Vec::new();
    for line in &comment.content {
        if let Some((name, ty)) = parse_var_line(line) {
            if declared.iter().any(|(n, _)| *n == name) {
                return Err(format!("variable ${name} declared twice in the comment"));
            }
            declared.push((name, ty));
        }
    }
    let mut used = BTreeSet::new();
    collect_pattern(value, &mut used)?;
    for name in &used {
        if !declared.iter().any(|(n, _)| n == name) {
            return Err(format!(
                "variable ${name} has no comment line `# ${name} (Number)` or `# ${name} (Text)`"
            ));
        }
    }
    for (name, _) in &declared {
        if !used.contains(name) {
            return Err(format!("the comment declares ${name}, which the message does not use"));
        }
    }
    Ok(declared)
}

/// Parse a comment line of the form `$name (Number) meaning` or
/// `$name (Text) meaning`.
fn parse_var_line(line: &str) -> Option<(String, VarType)> {
    let rest = line.trim_start().strip_prefix('$')?;
    let (name, rest) = rest.split_once(' ')?;
    let ty = if rest.starts_with("(Number)") {
        VarType::Number
    } else if rest.starts_with("(Text)") {
        VarType::Text
    } else {
        return None;
    };
    let valid = name.chars().next().is_some_and(|c| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    valid.then(|| (name.to_string(), ty))
}

fn collect_pattern(pattern: &ast::Pattern<String>, used: &mut BTreeSet<String>) -> Result<(), String> {
    for element in &pattern.elements {
        if let ast::PatternElement::Placeable { expression } = element {
            collect_expression(expression, used)?;
        }
    }
    Ok(())
}

fn collect_expression(expression: &ast::Expression<String>, used: &mut BTreeSet<String>) -> Result<(), String> {
    match expression {
        ast::Expression::Select { selector, variants } => {
            collect_inline(selector, used)?;
            for variant in variants {
                collect_pattern(&variant.value, used)?;
            }
            Ok(())
        }
        ast::Expression::Inline(inline) => collect_inline(inline, used),
    }
}

fn collect_inline(inline: &ast::InlineExpression<String>, used: &mut BTreeSet<String>) -> Result<(), String> {
    match inline {
        ast::InlineExpression::VariableReference { id } => {
            used.insert(id.name.clone());
            Ok(())
        }
        ast::InlineExpression::StringLiteral { .. } | ast::InlineExpression::NumberLiteral { .. } => Ok(()),
        ast::InlineExpression::Placeable { expression } => collect_expression(expression, used),
        ast::InlineExpression::FunctionReference { .. } => {
            Err("function calls are not supported by the catalogue layer".into())
        }
        ast::InlineExpression::MessageReference { .. } | ast::InlineExpression::TermReference { .. } => {
            Err("references to other messages or terms are not supported by the catalogue layer".into())
        }
    }
}

/// The Rust function generated for each `en` message.
fn generate_messages(messages: &[MessageSpec]) -> Result<String, BuildError> {
    let mut out = String::from("// Generated by build.rs from locales/en; do not edit.\n");
    for spec in messages {
        let name = spec.key.replace('-', "_");
        let params: Vec<String> = spec
            .vars
            .iter()
            .map(|(var, ty)| match ty {
                VarType::Number => format!("{var}: u64"),
                VarType::Text => format!("{var}: &SafeText"),
            })
            .collect();
        let args: Vec<String> = spec
            .vars
            .iter()
            .map(|(var, ty)| match ty {
                VarType::Number => format!("MsgArg::number({var:?}, {var})"),
                VarType::Text => format!("MsgArg::text({var:?}, {var})"),
            })
            .collect();
        writeln!(out, "\n// `{}`", spec.key)?;
        if args.is_empty() {
            writeln!(out, "pub const fn {name}() -> Msg {{")?;
            writeln!(out, "    Msg::new({:?}, Vec::new())", spec.key)?;
        } else {
            writeln!(out, "pub fn {name}({}) -> Msg {{", params.join(", "))?;
            writeln!(out, "    Msg::new({:?}, vec![{}])", spec.key, args.join(", "))?;
        }
        writeln!(out, "}}")?;
    }
    Ok(out)
}

/// Accented letters of display width 1 for the pseudo-locale, `a` to `z`.
const PSEUDO_LOWER: [char; 26] = [
    '\u{e1}', '\u{180}', '\u{e7}', '\u{111}', '\u{e9}', '\u{192}', '\u{11d}', '\u{125}', '\u{ed}', '\u{135}',
    '\u{137}', '\u{142}', '\u{271}', '\u{f1}', '\u{f3}', '\u{fe}', '\u{1eb}', '\u{155}', '\u{161}', '\u{167}',
    '\u{fa}', '\u{1e7d}', '\u{175}', '\u{1e8b}', '\u{fd}', '\u{17e}',
];
/// Accented letters of display width 1 for the pseudo-locale, `A` to `Z`.
const PSEUDO_UPPER: [char; 26] = [
    '\u{c1}', '\u{181}', '\u{c7}', '\u{110}', '\u{c9}', '\u{191}', '\u{11c}', '\u{124}', '\u{cd}', '\u{134}',
    '\u{136}', '\u{141}', '\u{1e40}', '\u{d1}', '\u{d3}', '\u{de}', '\u{1ea}', '\u{154}', '\u{160}', '\u{166}',
    '\u{da}', '\u{1e7c}', '\u{174}', '\u{1e8a}', '\u{dd}', '\u{17d}',
];

fn pseudo_char(c: char) -> char {
    let table = if c.is_ascii_lowercase() {
        &PSEUDO_LOWER
    } else if c.is_ascii_uppercase() {
        &PSEUDO_UPPER
    } else {
        return c;
    };
    let idx = usize::from(c.to_ascii_lowercase() as u8 - b'a');
    table.get(idx).copied().unwrap_or(c)
}

fn pseudo_text(text: &str) -> String {
    text.chars().map(pseudo_char).collect()
}

/// Turn an `en` resource into `en-XA`: only text changes (placeables,
/// selectors and variant keys stay), letters become accented, each message
/// is padded by 40 percent of its length with `~` and wrapped in `⟦` `⟧`.
fn pseudo_localise(mut resource: ast::Resource<String>) -> String {
    resource.body.retain(|e| matches!(e, ast::Entry::Message(_)));
    for entry in &mut resource.body {
        if let ast::Entry::Message(message) = entry {
            message.comment = None;
            if let Some(value) = message.value.as_mut() {
                let len = pseudo_pattern(value);
                let pad = (len * 2).div_ceil(5);
                value.elements.insert(
                    0,
                    ast::PatternElement::TextElement {
                        value: "\u{27e6}".to_string(),
                    },
                );
                value.elements.push(ast::PatternElement::TextElement {
                    value: format!("{}\u{27e7}", "~".repeat(pad)),
                });
            }
        }
    }
    fluent_syntax::serializer::serialize(&resource)
}

/// Transform the text of a pattern; returns the length in characters of its
/// text (default variants only).
fn pseudo_pattern(pattern: &mut ast::Pattern<String>) -> usize {
    let mut len = 0;
    for element in &mut pattern.elements {
        match element {
            ast::PatternElement::TextElement { value } => {
                len += value.chars().count();
                *value = pseudo_text(value);
            }
            ast::PatternElement::Placeable { expression } => len += pseudo_expression(expression),
        }
    }
    len
}

fn pseudo_expression(expression: &mut ast::Expression<String>) -> usize {
    match expression {
        ast::Expression::Select { variants, .. } => {
            let mut len = 0;
            for variant in variants {
                let l = pseudo_pattern(&mut variant.value);
                if variant.default {
                    len = l;
                }
            }
            len
        }
        ast::Expression::Inline(ast::InlineExpression::StringLiteral { value }) if !value.contains('\\') => {
            *value = pseudo_text(value);
            value.chars().count()
        }
        ast::Expression::Inline(_) => 0,
    }
}
