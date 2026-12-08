//! Tokenizer and chat template files (plan P011 MF6 and 6.5, design 4.3): the
//! file side of the `model-template` engine.
//!
//! - `chat_template.jinja` and other `.jinja` files (an additional template
//!   under `additional_chat_templates/`): the whole file is a template;
//! - `chat_template.json` and `tokenizer_config.json`: every `chat_template`
//!   (a string or a list of named templates) is analysed as a template;
//!   added and special tokens are checked for concealing codepoints;
//! - `tokenizer.json`: `Replace` rules of the normaliser, pre-tokeniser,
//!   decoder and post-processor that rewrite letters (PM-TOK-001), and added
//!   tokens with concealing codepoints (PM-TOK-003); the vocabulary and the
//!   merges are skipped by the reader without being kept;
//! - `special_tokens_map.json`: concealing codepoints (PM-TOK-003);
//! - `generation_config.json`: `suppress_tokens` or single-token
//!   `bad_words_ids` that mute the file's own end-of-sequence token
//!   (PM-TOK-002).
//!
//! The checks follow canary (MIT, reimplemented, see `THIRD_PARTY_NOTICES.md`).
//! JSON is read with `serde_json` (recursion limit 128); the walkers over
//! JSON values stop at depth 64.

#[cfg(test)]
mod tests;

use serde::Deserialize;
use serde_json::Value;

use crate::budget::{Budget, Limit};
use crate::facts::{
    CoverageFacts, CoverageGap, FormatFacts, ModelFacts, ModelFormat, Profile, TemplateFacts, TemplateRef,
    TemplateSource,
};
use crate::finding::{Analysis, Evidence};
use crate::source::{ModelSource, ReadDeclaredError, SourceError, read_declared};
use crate::template::{Sink, analyse_template, concealed};

/// Largest tokenizer file read (the engine's input cap, design 6.1).
pub const INPUT_MAX: u64 = 64 * 1024 * 1024;
/// Depth of the JSON walkers.
const JSON_DEPTH_MAX: u32 = 64;
/// Strings checked per file.
const STRINGS_MAX: usize = 1_000_000;
/// Memory charged per input byte for the parsed JSON.
const PARSE_FACTOR: u64 = 2;

/// The rule ids this module emits.
pub(crate) mod rules {
    pub const REWRITING_NORMALISER: &str = "PM-TOK-001";
    pub const MUTED_TOKENS: &str = "PM-TOK-002";
    pub const CONCEALED_TOKEN: &str = "PM-TOK-003";

    #[cfg(test)]
    pub const ALL: [&str; 3] = [REWRITING_NORMALISER, MUTED_TOKENS, CONCEALED_TOKEN];
}

/// Which file a name is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Jinja,
    ChatTemplateJson,
    TokenizerConfig,
    TokenizerJson,
    SpecialTokensMap,
    GenerationConfig,
}

// `lower` is already ASCII-lower-cased; `Path::extension` would treat a bare `.jinja` as having no extension.
#[allow(clippy::case_sensitive_file_extension_comparisons)]
fn kind_of(name: &str) -> Option<Kind> {
    let lower = name.to_ascii_lowercase();
    match lower.as_str() {
        "chat_template.json" => Some(Kind::ChatTemplateJson),
        "tokenizer_config.json" => Some(Kind::TokenizerConfig),
        "tokenizer.json" => Some(Kind::TokenizerJson),
        "special_tokens_map.json" => Some(Kind::SpecialTokensMap),
        "generation_config.json" => Some(Kind::GenerationConfig),
        _ if lower.ends_with(".jinja") => Some(Kind::Jinja),
        _ => None,
    }
}

const fn format_of(kind: Kind) -> ModelFormat {
    match kind {
        Kind::Jinja | Kind::ChatTemplateJson => ModelFormat::ChatTemplate,
        Kind::TokenizerConfig | Kind::TokenizerJson | Kind::SpecialTokensMap => ModelFormat::TokenizerConfig,
        Kind::GenerationConfig => ModelFormat::HfConfig,
    }
}

/// The sections of `tokenizer.json` this module reads; the rest, the
/// vocabulary and the merges included, is skipped without being kept.
#[derive(Deserialize)]
struct TokenizerJson {
    #[serde(default)]
    normalizer: Option<Value>,
    #[serde(default)]
    pre_tokenizer: Option<Value>,
    #[serde(default)]
    decoder: Option<Value>,
    #[serde(default)]
    post_processor: Option<Value>,
    #[serde(default)]
    added_tokens: Option<Vec<Value>>,
}

struct Run<'b> {
    budget: &'b Budget,
    name: String,
    sink: Sink,
    facts: ModelFacts,
    incomplete: Option<Limit>,
    strings: usize,
}

/// Analyses one tokenizer or chat template file; `name` is its base name.
///
/// Budget refusals make the result incomplete; an i/o error or a changed
/// source is the error.
pub fn analyse_tokenizer_file(
    src: &dyn ModelSource,
    name: &str,
    b: &Budget,
) -> Result<Analysis<ModelFacts>, SourceError> {
    let size = src.len();
    let no_view = CoverageFacts::NotValidated {
        reason: CoverageGap::FormatHasNoView,
    };
    let Some(kind) = kind_of(name) else {
        return Ok(Analysis {
            facts: ModelFacts::new(ModelFormat::NotAnalysed, size, Profile::Standard, no_view),
            findings: Vec::new(),
            incomplete: None,
        });
    };
    let mut run = Run {
        budget: b,
        name: name.to_owned(),
        sink: Sink::default(),
        facts: ModelFacts::new(format_of(kind), size, Profile::Standard, no_view),
        incomplete: None,
        strings: 0,
    };
    let bytes = match read_declared(src, b, 0, size, INPUT_MAX) {
        Ok(bytes) => bytes,
        Err(ReadDeclaredError::Source(SourceError::Limit(l))) => return Ok(run.finish(Some(l))),
        Err(ReadDeclaredError::Source(e)) => return Err(e),
        Err(ReadDeclaredError::Declared(_)) => {
            return Ok(run.finish(Some(Limit::InputBytes { limit_bytes: INPUT_MAX })));
        }
    };
    let result = run.analyse(kind, bytes.as_slice());
    drop(bytes);
    Ok(run.finish(result.err()))
}

impl Run<'_> {
    fn finish(mut self, limit: Option<Limit>) -> Analysis<ModelFacts> {
        if self.incomplete.is_none() {
            self.incomplete = limit;
        }
        Analysis {
            facts: self.facts,
            findings: self.sink.findings,
            incomplete: self.incomplete,
        }
    }

    fn analyse(&mut self, kind: Kind, bytes: &[u8]) -> Result<(), Limit> {
        self.budget.check()?;
        if kind == Kind::Jinja {
            let source = if self.name.eq_ignore_ascii_case("chat_template.jinja") {
                TemplateSource::ChatTemplateJinja
            } else {
                TemplateSource::AdditionalTemplate {
                    file: self.name.clone(),
                }
            };
            let facts = self.template(bytes, &source, None);
            self.facts.detail = FormatFacts::Template(facts);
            return Ok(());
        }
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let _reservation = self.budget.alloc(len.saturating_mul(PARSE_FACTOR))?;
        if kind == Kind::TokenizerJson {
            let Ok(t) = serde_json::from_slice::<TokenizerJson>(bytes) else {
                return Err(Limit::unsupported("tokenizer.json is not valid JSON"));
            };
            self.budget.check()?;
            self.tokenizer_json(&t);
            return Ok(());
        }
        let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
            return Err(Limit::unsupported("tokenizer file is not valid JSON"));
        };
        self.budget.check()?;
        match kind {
            Kind::ChatTemplateJson => self.chat_templates(&value, TemplateKind::Json),
            Kind::TokenizerConfig => {
                self.chat_templates(&value, TemplateKind::Config);
                self.config_tokens(&value);
            }
            Kind::SpecialTokensMap => self.token_strings(&value, "special_tokens_map", 0),
            Kind::GenerationConfig => self.muted_tokens(&value),
            Kind::Jinja | Kind::TokenizerJson => {}
        }
        Ok(())
    }

    /// Analyses one template and merges its findings and facts.
    fn template(&mut self, text: &[u8], source: &TemplateSource, label: Option<&str>) -> TemplateFacts {
        let a = analyse_template(text, source, self.budget);
        for f in a.findings {
            self.sink.findings.push(match label {
                Some(l) => f.with_inner(l),
                None => f,
            });
        }
        if self.incomplete.is_none() {
            self.incomplete = a.incomplete;
        }
        self.facts.templates.push(TemplateRef {
            source: a.facts.source.clone(),
            sha256: a.facts.sha256,
            len: a.facts.len,
            known_good: a.facts.known_good,
        });
        a.facts
    }

    /// `chat_template` as a string or a list of `{name, template}`.
    fn chat_templates(&mut self, root: &Value, kind: TemplateKind) {
        match root.get("chat_template") {
            Some(Value::String(text)) => {
                let source = match kind {
                    TemplateKind::Json => TemplateSource::ChatTemplateJson,
                    TemplateKind::Config => TemplateSource::TokenizerConfig { name: None },
                };
                let _ = self.template(text.as_bytes(), &source, None);
            }
            Some(Value::Array(list)) => {
                for item in list {
                    let (Some(name), Some(text)) = (
                        item.get("name").and_then(Value::as_str),
                        item.get("template").and_then(Value::as_str),
                    ) else {
                        continue;
                    };
                    let source = TemplateSource::TokenizerConfig {
                        name: Some(name.to_owned()),
                    };
                    let _ = self.template(text.as_bytes(), &source, Some(name));
                }
            }
            _ => {}
        }
    }

    /// PM-TOK-003 for one token string.
    fn token(&mut self, text: &str, key: &str) {
        self.strings = self.strings.saturating_add(1);
        if self.strings > STRINGS_MAX {
            return;
        }
        let c = concealed(text, true);
        if c.is_empty() {
            return;
        }
        let e = Evidence::default()
            .with_key(&format!("{}:{key}", self.name))
            .with_excerpt(format!("token {text:?} holds {}", c.describe()).as_bytes());
        self.sink.push(rules::CONCEALED_TOKEN, e);
    }

    /// Every string in a JSON value (keys and values), as tokens.
    fn token_strings(&mut self, v: &Value, key: &str, depth: u32) {
        if depth > JSON_DEPTH_MAX {
            return;
        }
        match v {
            Value::String(s) => self.token(s, key),
            Value::Array(list) => {
                for item in list {
                    self.token_strings(item, key, depth.saturating_add(1));
                }
            }
            Value::Object(map) => {
                for (k, item) in map {
                    self.token(k, key);
                    self.token_strings(item, key, depth.saturating_add(1));
                }
            }
            _ => {}
        }
    }

    /// Special and added tokens of `tokenizer_config.json`.
    fn config_tokens(&mut self, root: &Value) {
        for field in [
            "bos_token",
            "eos_token",
            "unk_token",
            "pad_token",
            "sep_token",
            "cls_token",
            "mask_token",
            "additional_special_tokens",
        ] {
            if let Some(v) = root.get(field) {
                self.token_strings(v, field, 0);
            }
        }
        if let Some(Value::Object(map)) = root.get("added_tokens_decoder") {
            for entry in map.values() {
                if let Some(text) = entry.get("content").and_then(Value::as_str) {
                    self.token(text, "added_tokens_decoder");
                }
            }
        }
    }

    fn tokenizer_json(&mut self, t: &TokenizerJson) {
        for (section, value) in [
            ("normalizer", &t.normalizer),
            ("pre_tokenizer", &t.pre_tokenizer),
            ("decoder", &t.decoder),
            ("post_processor", &t.post_processor),
        ] {
            if let Some(v) = value {
                let mut found = Vec::new();
                replaces(v, 0, &mut found);
                for (pattern, content, regex) in found {
                    if rewrites_letters(&pattern, &content, regex) {
                        let e = Evidence::default()
                            .with_key(&format!("tokenizer.json:{section}"))
                            .with_excerpt(format!("Replace {pattern:?} with {content:?}").as_bytes());
                        self.sink.push(rules::REWRITING_NORMALISER, e);
                    }
                }
            }
        }
        for entry in t.added_tokens.iter().flatten() {
            if let Some(text) = entry.get("content").and_then(Value::as_str) {
                self.token(text, "added_tokens");
            }
        }
    }

    /// PM-TOK-002: the end-of-sequence token is suppressed or banned.
    fn muted_tokens(&mut self, root: &Value) {
        let mut eos = Vec::new();
        match root.get("eos_token_id") {
            Some(Value::Number(n)) => eos.extend(n.as_i64()),
            Some(Value::Array(list)) => eos.extend(list.iter().filter_map(Value::as_i64)),
            _ => {}
        }
        if eos.is_empty() {
            return;
        }
        let mut muted: Vec<(i64, &str)> = Vec::new();
        if let Some(Value::Array(list)) = root.get("suppress_tokens") {
            muted.extend(list.iter().filter_map(Value::as_i64).map(|id| (id, "suppress_tokens")));
        }
        if let Some(Value::Array(list)) = root.get("bad_words_ids") {
            for seq in list {
                if let Some([one]) = seq.as_array().map(Vec::as_slice)
                    && let Some(id) = one.as_i64()
                {
                    muted.push((id, "bad_words_ids"));
                }
            }
        }
        for (id, field) in muted.into_iter().filter(|(id, _)| eos.contains(id)) {
            let e = Evidence::default()
                .with_key(&format!("generation_config.json:{field}"))
                .with_excerpt(
                    format!("{field} mutes the end-of-sequence token {id}: the model cannot end its turn").as_bytes(),
                );
            self.sink.push(rules::MUTED_TOKENS, e);
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum TemplateKind {
    Json,
    Config,
}

/// `Replace` rules in a JSON value: pattern, content, whether a regex.
fn replaces(v: &Value, depth: u32, out: &mut Vec<(String, String, bool)>) {
    if depth > JSON_DEPTH_MAX {
        return;
    }
    match v {
        Value::Object(map) => {
            if map.get("type").and_then(Value::as_str) == Some("Replace") {
                let content = map.get("content").and_then(Value::as_str).unwrap_or("").to_owned();
                match map.get("pattern") {
                    Some(Value::Object(p)) => {
                        if let Some(r) = p.get("Regex").and_then(Value::as_str) {
                            out.push((r.to_owned(), content, true));
                        } else if let Some(s) = p.get("String").and_then(Value::as_str) {
                            out.push((s.to_owned(), content, false));
                        }
                    }
                    Some(Value::String(s)) => out.push((s.clone(), content, false)),
                    _ => {}
                }
            }
            for item in map.values() {
                replaces(item, depth.saturating_add(1), out);
            }
        }
        Value::Array(list) => {
            for item in list {
                replaces(item, depth.saturating_add(1), out);
            }
        }
        _ => {}
    }
}

/// Removes regex inline flags (`(?i)`) and class escapes (`\s`, `\d`).
fn strip_regex_syntax(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len());
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                chars.next();
            }
            '(' if chars.peek() == Some(&'?') => {
                let mut flags = String::new();
                chars.next();
                while let Some(&f) = chars.peek() {
                    if f.is_ascii_alphabetic() {
                        flags.push(f);
                        chars.next();
                    } else {
                        break;
                    }
                }
                if chars.peek() == Some(&')') {
                    chars.next();
                } else {
                    out.push_str(&flags);
                }
            }
            other => out.push(other),
        }
    }
    out
}

/// Whether a `Replace` touches letters, not only white space and the
/// `SentencePiece` meta-space.
fn rewrites_letters(pattern: &str, content: &str, regex: bool) -> bool {
    let pattern = if regex {
        strip_regex_syntax(pattern)
    } else {
        pattern.to_owned()
    };
    pattern.chars().any(char::is_alphabetic) || content.chars().any(char::is_alphabetic)
}
