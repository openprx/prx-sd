//! Rule identities, findings, evidence and sanitisation (design P011 MF0 4.2).
//!
//! Findings carry no severity: the adapter takes it from the catalogue, so
//! calibration and signed sets change data, not code, and the worker cannot
//! choose a severity a rule does not have. Every string that leaves the
//! library in [`Evidence`] passes [`sanitise`] first.

use std::fmt::Write as _;

use crate::budget::Limit;

/// `PM-<ENG>-<NNN>`; validated against `^PM-[A-Z]{2,5}-[0-9]{3}$` here and
/// against the catalogue at load.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RuleId(&'static str);

/// Whether `s` matches `^PM-[A-Z]{2,5}-[0-9]{3}$`.
pub const fn is_rule_id(s: &str) -> bool {
    let [b'P', b'M', b'-', rest @ ..] = s.as_bytes() else {
        return false;
    };
    let mut rest = rest;
    let mut letters = 0u32;
    while let [c, tail @ ..] = rest {
        if !c.is_ascii_uppercase() {
            break;
        }
        letters += 1;
        rest = tail;
    }
    if letters < 2 || letters > 5 {
        return false;
    }
    let [b'-', d1, d2, d3] = rest else {
        return false;
    };
    d1.is_ascii_digit() && d2.is_ascii_digit() && d3.is_ascii_digit()
}

impl RuleId {
    /// A compiled rule id, or `None` when `s` is not `^PM-[A-Z]{2,5}-[0-9]{3}$`.
    pub const fn new(s: &'static str) -> Option<Self> {
        if is_rule_id(s) { Some(Self(s)) } else { None }
    }

    pub const fn as_str(&self) -> &'static str {
        self.0
    }
}

impl std::fmt::Display for RuleId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

/// Rule of a finding: compiled rules use [`RuleId`]; rules added by a signed
/// set (data-driven engines only) are `PM-<ENG>-5NN`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RuleKey {
    Compiled(RuleId),
    Set(Box<str>),
}

impl RuleKey {
    /// A set rule key; `None` unless `s` is a rule id whose number is 500 to 599.
    pub fn set(s: &str) -> Option<Self> {
        let number = s.rsplit('-').next()?;
        (is_rule_id(s) && number.starts_with('5')).then(|| Self::Set(s.into()))
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Compiled(id) => id.as_str(),
            Self::Set(s) => s,
        }
    }
}

/// One finding of a native analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ModelFinding {
    pub rule: RuleKey,
    pub evidence: Evidence,
    /// PM-TPL-023: a directive match inside a conditional is reported one step lower.
    pub in_conditional: bool,
    /// Lineage inside the analysed object (nested pickle, zip member), sanitised labels.
    pub inner: Vec<String>,
}

/// Longest lineage label kept in [`ModelFinding::inner`].
pub const INNER_LABEL_MAX_BYTES: usize = 256;

impl ModelFinding {
    pub const fn new(rule: RuleKey, evidence: Evidence) -> Self {
        Self {
            rule,
            evidence,
            in_conditional: false,
            inner: Vec::new(),
        }
    }

    #[must_use]
    pub const fn in_conditional(mut self, yes: bool) -> Self {
        self.in_conditional = yes;
        self
    }

    /// Appends a lineage label, sanitised and capped.
    #[must_use]
    pub fn with_inner(mut self, label: &str) -> Self {
        self.inner
            .push(sanitise(label, LengthCap::Bytes(INNER_LABEL_MAX_BYTES)));
        self
    }
}

/// Caps of the [`Evidence`] fields.
pub const TENSOR_MAX_BYTES: usize = 256;
pub const KEY_MAX_BYTES: usize = 256;
pub const EXCERPT_MAX_CHARS: usize = 160;

/// Where a finding is in the object. Mirrors E0 15.3 `Evidence`.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct Evidence {
    pub offset: Option<u64>,
    pub length: Option<u64>,
    /// At most 256 bytes.
    pub tensor: Option<String>,
    /// At most 256 bytes (KV key, JSON key, member name, global "module.name").
    pub key: Option<String>,
    /// At most 160 characters.
    pub excerpt: Option<String>,
    /// 64 lower-case hex.
    pub region_sha256: Option<String>,
}

impl Evidence {
    #[must_use]
    pub const fn at(mut self, offset: u64, length: Option<u64>) -> Self {
        self.offset = Some(offset);
        self.length = length;
        self
    }

    #[must_use]
    pub fn with_tensor(mut self, tensor: &str) -> Self {
        self.tensor = Some(sanitise(tensor, LengthCap::Bytes(TENSOR_MAX_BYTES)));
        self
    }

    #[must_use]
    pub fn with_key(mut self, key: &str) -> Self {
        self.key = Some(sanitise(key, LengthCap::Bytes(KEY_MAX_BYTES)));
        self
    }

    /// Excerpt from file bytes: lossy UTF-8, sanitised, at most 160 characters.
    #[must_use]
    pub fn with_excerpt(mut self, bytes: &[u8]) -> Self {
        self.excerpt = Some(sanitise_bytes(bytes, LengthCap::Chars(EXCERPT_MAX_CHARS)));
        self
    }

    #[must_use]
    pub fn with_region_sha256(mut self, digest: &[u8; 32]) -> Self {
        let mut hex = String::with_capacity(64);
        for byte in digest {
            // Writing into a String cannot fail.
            let _ = write!(hex, "{byte:02x}");
        }
        self.region_sha256 = Some(hex);
        self
    }
}

/// What every analysis returns: facts, findings so far, and the limit that cut it short.
#[derive(Debug)]
pub struct Analysis<F> {
    pub facts: F,
    pub findings: Vec<ModelFinding>,
    pub incomplete: Option<Limit>,
}

/// Length cap applied by [`sanitise`] after escaping, on a character boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LengthCap {
    Bytes(usize),
    Chars(usize),
}

/// Characters [`sanitise`] escapes: C0, DEL, C1, bidi controls, zero-width
/// and format characters.
const fn must_escape(c: char) -> bool {
    matches!(
        c,
        '\u{0}'..='\u{1F}'
            | '\u{7F}'..='\u{9F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}

/// Escapes control characters (C0, C1, DEL), bidi controls (U+202A..U+202E,
/// U+2066..U+2069), zero-width and format characters (U+200B..U+200F,
/// U+2060..U+2064, U+FEFF) as `\u{XXXX}`, then applies `cap` on a character
/// boundary. ANSI escape sequences are neutralised because their introducer
/// (ESC, U+001B) is escaped. An escape is never cut in half: when the next
/// piece does not fit, the output ends before it.
pub fn sanitise(input: &str, cap: LengthCap) -> String {
    let mut out = String::with_capacity(input.len().min(match cap {
        LengthCap::Bytes(n) => n,
        LengthCap::Chars(n) => n.saturating_mul(4),
    }));
    let mut chars_out = 0usize;
    let mut piece = String::with_capacity(8);
    for c in input.chars() {
        piece.clear();
        if must_escape(c) {
            let _ = write!(piece, "\\u{{{:04X}}}", u32::from(c));
        } else {
            piece.push(c);
        }
        let piece_chars = piece.chars().count();
        let fits = match cap {
            LengthCap::Bytes(n) => out.len().saturating_add(piece.len()) <= n,
            LengthCap::Chars(n) => chars_out.saturating_add(piece_chars) <= n,
        };
        if !fits {
            break;
        }
        out.push_str(&piece);
        chars_out = chars_out.saturating_add(piece_chars);
    }
    out
}

/// [`sanitise`] over file bytes decoded as lossy UTF-8.
pub fn sanitise_bytes(input: &[u8], cap: LengthCap) -> String {
    sanitise(&String::from_utf8_lossy(input), cap)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_id_format_enforced() {
        for ok in ["PM-GGUF-012", "PM-ST-005", "PM-TPL-034", "PM-PROV-008", "PM-ABCDE-999"] {
            assert!(is_rule_id(ok), "{ok}");
            assert!(RuleId::new(ok).is_some(), "{ok}");
        }
        for bad in [
            "",
            "PM-G-012",
            "PM-ABCDEF-012",
            "PM-gguf-012",
            "PM-GGUF-12",
            "PM-GGUF-0123",
            "PX-GGUF-012",
            "PM_GGUF-012",
            "PM-GGUF_012",
            "PM-GG1F-012",
            "PM-GGUF-01a",
            " PM-GGUF-012",
            "PM-GGUF-012 ",
            "PM-ÄÖ-012",
        ] {
            assert!(!is_rule_id(bad), "{bad:?}");
            assert!(RuleId::new(bad).is_none(), "{bad:?}");
        }
        assert_eq!(RuleId::new("PM-CTR-012").map(|r| r.as_str()), Some("PM-CTR-012"));
        // Set rules: only PM-<ENG>-5NN.
        assert!(RuleKey::set("PM-TPL-501").is_some());
        assert!(RuleKey::set("PM-TPL-012").is_none());
        assert!(RuleKey::set("PM-TPL-5").is_none());
        assert!(RuleKey::set("not-a-rule-5").is_none());
    }

    #[test]
    fn sanitise_escapes_bidi_and_ansi() {
        let cap = LengthCap::Bytes(1024);
        assert_eq!(sanitise("\u{1b}[31mred\u{1b}[0m", cap), "\\u{001B}[31mred\\u{001B}[0m");
        assert_eq!(
            sanitise("a\u{202E}b\u{2066}c\u{2069}", cap),
            "a\\u{202E}b\\u{2066}c\\u{2069}"
        );
        assert_eq!(
            sanitise("x\u{200B}\u{200F}\u{2060}\u{2064}\u{FEFF}y", cap),
            "x\\u{200B}\\u{200F}\\u{2060}\\u{2064}\\u{FEFF}y"
        );
        assert_eq!(
            sanitise("\0\t\n\r\u{7F}\u{80}\u{9F}", cap),
            "\\u{0000}\\u{0009}\\u{000A}\\u{000D}\\u{007F}\\u{0080}\\u{009F}"
        );
        // Untouched: printable ASCII, other scripts, U+2065 (unassigned, between the ranges), U+202F.
        assert_eq!(
            sanitise("os.system é 漢 \u{202F}\u{2065}", cap),
            "os.system é 漢 \u{202F}\u{2065}"
        );
    }

    #[test]
    fn sanitise_cap_on_character_boundary_and_never_splits_escapes() {
        // Byte cap: a three-byte character that does not fit is dropped whole.
        assert_eq!(sanitise("ab漢", LengthCap::Bytes(4)), "ab");
        // Escape of 8 bytes does not fit into 5 remaining bytes.
        assert_eq!(sanitise("abc\u{1b}def", LengthCap::Bytes(8)), "abc");
        // Character cap counts characters of the output.
        assert_eq!(sanitise("漢漢漢", LengthCap::Chars(2)), "漢漢");
        let long = "é".repeat(500);
        let out = sanitise(&long, LengthCap::Chars(EXCERPT_MAX_CHARS));
        assert_eq!(out.chars().count(), EXCERPT_MAX_CHARS);
        let out = sanitise(&long, LengthCap::Bytes(KEY_MAX_BYTES));
        assert!(out.len() <= KEY_MAX_BYTES);
    }

    #[test]
    fn evidence_builders_sanitise_and_cap() {
        let e = Evidence::default()
            .at(10, Some(4))
            .with_key(&"k\u{202E}".repeat(200))
            .with_tensor("t\u{1b}")
            .with_excerpt(b"\xff\xfeabc\x1b")
            .with_region_sha256(&[0xAB; 32]);
        assert_eq!(e.offset, Some(10));
        assert_eq!(e.length, Some(4));
        assert!(
            e.key
                .as_deref()
                .is_some_and(|k| k.len() <= KEY_MAX_BYTES && !k.contains('\u{202E}'))
        );
        assert_eq!(e.tensor.as_deref(), Some("t\\u{001B}"));
        assert_eq!(e.excerpt.as_deref(), Some("\u{FFFD}\u{FFFD}abc\\u{001B}"));
        assert_eq!(e.region_sha256.as_deref(), Some("ab".repeat(32).as_str()));
        let f = ModelFinding::new(RuleKey::Compiled(RuleId::new("PM-GGUF-012").unwrap()), e).with_inner("member\n");
        assert_eq!(f.inner, vec!["member\\u{000A}".to_string()]);
    }
}
