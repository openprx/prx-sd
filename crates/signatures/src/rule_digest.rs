//! Rule definitions of a YARA source and their definition digests (P008
//! batch 2 design 4.7).
//!
//! A source is parsed with `yara_x_parser` (no compile, no include
//! resolution). For every rule the *covered spans* are the exact source
//! bytes of its identifier, each tag, each metadata entry, each pattern
//! definition and its condition; the definition digest is SHA-256 over those
//! spans in source order, each preceded by its length as a little-endian
//! `u64`. Bytes between the spans (whitespace, comments, braces, section
//! keywords) are not covered.

use std::ops::Range;

use sha2::{Digest, Sha256};
use yara_x_parser::ast::{AST, Item, Rule, WithSpan};

/// One rule definition found in a source.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RuleDefinition {
    /// The rule identifier.
    pub identifier: String,
    /// The definition digest.
    pub digest: [u8; 32],
    /// The covered spans (byte ranges into the source), in source order.
    pub spans: Vec<Range<usize>>,
}

/// What parsing one source found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ParsedRuleSource {
    /// Every rule whose covered spans all lie inside the source, in source
    /// order. A rule with a span the parser reports outside the source is
    /// left out, so it is never treated as verified rule text.
    pub definitions: Vec<RuleDefinition>,
    /// Number of `include` statements.
    pub includes: usize,
    /// Number of rules the parser found, including any left out of
    /// `definitions`.
    pub rules: usize,
    /// Number of `import` statements.
    pub imports: usize,
    /// Whether the parser reported any error.
    pub has_errors: bool,
}

impl ParsedRuleSource {
    /// A file whose parse yields only `include` items and no rule: an index
    /// file (design 5.2).
    pub const fn is_index_only(&self) -> bool {
        !self.has_errors && self.rules == 0 && self.imports == 0 && self.includes > 0
    }
}

/// Parse `src` and compute the definition digest of every rule in it.
pub fn parse_rule_source(src: &[u8]) -> ParsedRuleSource {
    let ast = AST::from(src);
    let mut parsed = ParsedRuleSource {
        has_errors: !ast.errors().is_empty(),
        ..ParsedRuleSource::default()
    };
    for item in ast.items() {
        match item {
            Item::Import(_) => parsed.imports += 1,
            Item::Include(_) => parsed.includes += 1,
            Item::Rule(rule) => {
                parsed.rules += 1;
                if let Some(definition) = definition_of(src, rule) {
                    parsed.definitions.push(definition);
                }
            }
        }
    }
    parsed
}

/// The covered spans of `rule`, sorted by start.
fn covered_spans(rule: &Rule<'_>) -> Vec<Range<usize>> {
    let mut spans = vec![rule.identifier.span().range()];
    if let Some(tags) = &rule.tags {
        spans.extend(tags.iter().map(|t| t.span().range()));
    }
    if let Some(meta) = &rule.meta {
        spans.extend(meta.iter().map(|m| m.span().range()));
    }
    if let Some(patterns) = &rule.patterns {
        spans.extend(patterns.iter().map(|p| p.span().range()));
    }
    spans.push(rule.condition.span().range());
    spans.sort_by_key(|r| (r.start, r.end));
    spans
}

/// The definition of `rule`, or `None` when a span does not lie inside
/// `src`.
fn definition_of(src: &[u8], rule: &Rule<'_>) -> Option<RuleDefinition> {
    let spans = covered_spans(rule);
    let mut hasher = Sha256::new();
    for span in &spans {
        let bytes = src.get(span.clone())?;
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    }
    Some(RuleDefinition {
        identifier: rule.identifier.name.to_string(),
        digest: hasher.finalize().into(),
        spans,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const RULE: &str = r#"
// leading comment
rule R1 : t1 t2 {
    meta:
        severity = "high"
    strings:
        $a = "MARKER_ONE"
    condition:
        $a
}

rule R2 { condition: false }
"#;

    fn digest(src: &str, name: &str) -> [u8; 32] {
        parse_rule_source(src.as_bytes())
            .definitions
            .into_iter()
            .find(|d| d.identifier == name)
            .unwrap()
            .digest
    }

    #[test]
    fn every_rule_gets_a_digest_and_spans_in_order() {
        let parsed = parse_rule_source(RULE.as_bytes());
        assert!(!parsed.has_errors);
        assert_eq!(parsed.rules, 2);
        assert_eq!(parsed.definitions.len(), 2);
        let r1 = &parsed.definitions[0];
        assert_eq!(r1.identifier, "R1");
        // identifier, two tags, one meta entry, one pattern, condition
        assert_eq!(r1.spans.len(), 6);
        assert!(r1.spans.windows(2).all(|w| w[0].start <= w[1].start));
        let covered: Vec<&str> = r1.spans.iter().map(|s| &RULE[s.clone()]).collect();
        assert_eq!(
            covered,
            ["R1", "t1", "t2", "severity = \"high\"", "$a = \"MARKER_ONE\"", "$a"]
        );
    }

    #[test]
    fn digest_ignores_comments_and_whitespace_but_not_definitions() {
        let base = digest(RULE, "R1");
        let reformatted = RULE.replace("// leading comment", "/* other comment */\n\n");
        assert_eq!(digest(&reformatted, "R1"), base);
        let spaced = RULE.replace("    condition:\n        $a", "    condition:   $a  // trailing");
        assert_eq!(digest(&spaced, "R1"), base);
        for (from, to) in [
            ("MARKER_ONE", "MARKER_TWO"),
            ("\"high\"", "\"low\""),
            (": t1 t2", ": t1 t3"),
            ("rule R1", "rule R9"),
        ] {
            let changed = RULE.replace(from, to);
            let name = if from == "rule R1" { "R9" } else { "R1" };
            assert_ne!(digest(&changed, name), base, "{from} -> {to}");
        }
    }

    #[test]
    fn index_only_file_is_recognised() {
        let parsed = parse_rule_source(b"include \"a.yar\"\ninclude \"b.yar\"\n");
        assert!(parsed.is_index_only());
        assert_eq!(parsed.includes, 2);
        assert!(!parse_rule_source(b"include \"a.yar\"\nrule X { condition: true }").is_index_only());
        assert!(!parse_rule_source(b"").is_index_only());
        assert!(!parse_rule_source(b"include \"a.yar\"\nrule {").is_index_only());
    }
}
