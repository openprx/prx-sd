//! Rule identities, findings, evidence and sanitisation (design P011 MF0 4.2).
//!
//! Findings carry no severity: the adapter takes it from the catalogue, so
//! calibration and signed sets change data, not code, and the worker cannot
//! choose a severity a rule does not have. Every string in [`Evidence`] and
//! [`ModelFinding`] passes [`sanitise`]: the fields are private, the builders
//! sanitise, and deserialised evidence is sanitised again (audit F-5).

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
    Set(SetRuleId),
}

/// A validated set rule id (`PM-<ENG>-5NN`), built only by [`RuleKey::set`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SetRuleId(Box<str>);

impl SetRuleId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl RuleKey {
    /// A set rule key; `None` unless `s` is a rule id whose number is 500 to 599.
    pub fn set(s: &str) -> Option<Self> {
        let number = s.rsplit('-').next()?;
        (is_rule_id(s) && number.starts_with('5')).then(|| Self::Set(SetRuleId(s.into())))
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Compiled(id) => id.as_str(),
            Self::Set(s) => s.as_str(),
        }
    }
}

/// One finding of a native analysis. Fields are private so that every
/// string in it went through [`sanitise`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelFinding {
    rule: RuleKey,
    evidence: Evidence,
    /// PM-TPL-023: a directive match inside a conditional is reported one step lower.
    in_conditional: bool,
    /// Lineage inside the analysed object (nested pickle, zip member), sanitised labels.
    inner: Vec<String>,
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

    pub const fn rule(&self) -> &RuleKey {
        &self.rule
    }

    pub const fn evidence(&self) -> &Evidence {
        &self.evidence
    }

    /// Whether the match sits inside a template conditional (PM-TPL-023).
    pub const fn is_in_conditional(&self) -> bool {
        self.in_conditional
    }

    /// Lineage labels, outermost first, each sanitised.
    pub fn inner(&self) -> &[String] {
        &self.inner
    }
}

/// Caps of the [`Evidence`] fields.
pub const TENSOR_MAX_BYTES: usize = 256;
pub const KEY_MAX_BYTES: usize = 256;
pub const EXCERPT_MAX_CHARS: usize = 160;

/// Where a finding is in the object. Mirrors E0 15.3 `Evidence`.
///
/// Fields are private: the builders sanitise and cap every string, and
/// deserialisation goes through the same builders, so evidence read from a
/// worker message is sanitised again and a malformed digest is dropped.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(from = "EvidenceWire")]
pub struct Evidence {
    offset: Option<u64>,
    length: Option<u64>,
    /// At most 256 bytes.
    tensor: Option<String>,
    /// At most 256 bytes (KV key, JSON key, member name, global "module.name").
    key: Option<String>,
    /// At most 160 characters.
    excerpt: Option<String>,
    /// 64 lower-case hex.
    region_sha256: Option<String>,
}

/// The serialised shape of [`Evidence`], before sanitisation.
#[derive(serde::Deserialize)]
struct EvidenceWire {
    offset: Option<u64>,
    length: Option<u64>,
    tensor: Option<String>,
    key: Option<String>,
    excerpt: Option<String>,
    region_sha256: Option<String>,
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl From<EvidenceWire> for Evidence {
    fn from(w: EvidenceWire) -> Self {
        Self {
            offset: w.offset,
            length: w.length,
            tensor: w.tensor.map(|t| sanitise(&t, LengthCap::Bytes(TENSOR_MAX_BYTES))),
            key: w.key.map(|k| sanitise(&k, LengthCap::Bytes(KEY_MAX_BYTES))),
            excerpt: w.excerpt.map(|e| sanitise(&e, LengthCap::Chars(EXCERPT_MAX_CHARS))),
            region_sha256: w.region_sha256.filter(|h| is_sha256_hex(h)),
        }
    }
}

impl Evidence {
    pub const fn offset(&self) -> Option<u64> {
        self.offset
    }

    pub const fn length(&self) -> Option<u64> {
        self.length
    }

    pub fn tensor(&self) -> Option<&str> {
        self.tensor.as_deref()
    }

    pub fn key(&self) -> Option<&str> {
        self.key.as_deref()
    }

    pub fn excerpt(&self) -> Option<&str> {
        self.excerpt.as_deref()
    }

    pub fn region_sha256(&self) -> Option<&str> {
        self.region_sha256.as_deref()
    }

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

/// Characters [`sanitise`] escapes: C0, DEL, C1, bidi controls and marks
/// (including U+061C ARABIC LETTER MARK), zero-width and format characters,
/// the line and paragraph separators U+2028 and U+2029, and the tag block
/// U+E0000..U+E007F (invisible text, audit F-4).
const fn must_escape(c: char) -> bool {
    matches!(
        c,
        '\u{0}'..='\u{1F}'
            | '\u{7F}'..='\u{9F}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Escapes characters that could hide or reorder text, then applies a cap.
///
/// Escaped are control characters (C0, C1, DEL), bidi controls and marks
/// (U+061C, U+202A..U+202E, U+2066..U+2069), zero-width and format characters
/// (U+200B..U+200F, U+2060..U+2064, U+FEFF), the separators U+2028 and U+2029
/// and the tag characters U+E0000..U+E007F as `\u{XXXX}`, then applies `cap`
/// on a character boundary. ANSI escape sequences are neutralised because
/// their introducer (ESC, U+001B) is escaped. An escape is never cut in half:
/// when the next piece does not fit, the output ends before it.
pub fn sanitise(input: &str, cap: LengthCap) -> String {
    sanitise_chars(input.chars(), input.len(), cap)
}

/// [`sanitise`] over file bytes decoded as lossy UTF-8.
///
/// Each invalid sequence
/// becomes U+FFFD, as `String::from_utf8_lossy` does). The input is decoded
/// lazily and decoding stops at the cap, so a large input is never copied
/// whole.
pub fn sanitise_bytes(input: &[u8], cap: LengthCap) -> String {
    let chars = input.utf8_chunks().flat_map(|chunk| {
        let replacement = (!chunk.invalid().is_empty()).then_some(char::REPLACEMENT_CHARACTER);
        chunk.valid().chars().chain(replacement)
    });
    sanitise_chars(chars, input.len(), cap)
}

/// The escaping and capping loop; `len_hint` bounds the initial capacity.
fn sanitise_chars(chars: impl Iterator<Item = char>, len_hint: usize, cap: LengthCap) -> String {
    let mut out = String::with_capacity(len_hint.min(match cap {
        LengthCap::Bytes(n) => n,
        LengthCap::Chars(n) => n.saturating_mul(4),
    }));
    let mut chars_out = 0usize;
    let mut piece = String::with_capacity(12);
    for c in chars {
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
        assert_eq!(e.offset(), Some(10));
        assert_eq!(e.length(), Some(4));
        assert!(
            e.key()
                .is_some_and(|k| k.len() <= KEY_MAX_BYTES && !k.contains('\u{202E}'))
        );
        assert_eq!(e.tensor(), Some("t\\u{001B}"));
        assert_eq!(e.excerpt(), Some("\u{FFFD}\u{FFFD}abc\\u{001B}"));
        assert_eq!(e.region_sha256(), Some("ab".repeat(32).as_str()));
        let f = ModelFinding::new(RuleKey::Compiled(RuleId::new("PM-GGUF-012").unwrap()), e.clone())
            .with_inner("member\n")
            .in_conditional(true);
        assert_eq!(f.inner(), ["member\\u{000A}".to_string()]);
        assert_eq!(f.evidence(), &e);
        assert_eq!(f.rule().as_str(), "PM-GGUF-012");
        assert!(f.is_in_conditional());
    }

    #[test]
    fn sanitise_escapes_alm_separators_and_tag_characters() {
        let cap = LengthCap::Bytes(1024);
        assert_eq!(sanitise("a\u{061C}b", cap), "a\\u{061C}b");
        assert_eq!(sanitise("l1\u{2028}l2\u{2029}", cap), "l1\\u{2028}l2\\u{2029}");
        // Tag characters: "ignore" smuggled as invisible tags, and the block ends.
        assert_eq!(
            sanitise("x\u{E0069}\u{E0067}y\u{E0000}\u{E007F}", cap),
            "x\\u{E0069}\\u{E0067}y\\u{E0000}\\u{E007F}"
        );
        // Neighbours stay: U+061B, U+2027, U+E0080 (variation selectors supplement starts at U+E0100).
        assert_eq!(sanitise("\u{061B}\u{2027}\u{E0080}", cap), "\u{061B}\u{2027}\u{E0080}");
    }

    #[test]
    fn sanitise_bytes_matches_lossy_decoding_and_stops_at_the_cap() {
        let inputs: [&[u8]; 6] = [
            b"plain ascii",
            b"\xff\xfeabc\x1b",
            "ab漢字\u{202E}".as_bytes(),
            b"ab\xf0\x9f\x98",    // truncated four-byte sequence at the end
            b"\xe6\xbcx\xc3\xa9", // truncated three-byte sequence, then é
            "\u{E0041}tag".as_bytes(),
        ];
        for input in inputs {
            for cap in [
                LengthCap::Bytes(0),
                LengthCap::Bytes(5),
                LengthCap::Chars(3),
                LengthCap::Bytes(256),
            ] {
                assert_eq!(
                    sanitise_bytes(input, cap),
                    sanitise(&String::from_utf8_lossy(input), cap),
                    "{input:?} {cap:?}"
                );
            }
        }
        // A large input yields a capped excerpt; decoding stops at the cap.
        let big = vec![b'a'; 8 << 20];
        assert_eq!(
            sanitise_bytes(&big, LengthCap::Chars(EXCERPT_MAX_CHARS)).len(),
            EXCERPT_MAX_CHARS
        );
    }

    #[test]
    fn deserialised_evidence_is_sanitised_and_bad_digest_dropped() {
        let raw = evidence_toml("k\u{202E}\u{1b}", "t", &"x".repeat(400), "not-hex");
        let e: Evidence = toml::from_str(&raw).unwrap();
        assert_eq!(e.key(), Some("k\\u{202E}\\u{001B}"));
        assert_eq!(e.tensor(), Some("t"));
        assert_eq!(e.excerpt().map(|x| x.chars().count()), Some(EXCERPT_MAX_CHARS));
        assert_eq!(e.region_sha256(), None);
        assert_eq!(e.offset(), Some(7));
        // Round trip of builder output is stable (sanitising is idempotent).
        let built = Evidence::default().with_key("a\u{2066}b").with_region_sha256(&[1; 32]);
        let back: Evidence = toml::from_str(&toml::to_string(&built).unwrap()).unwrap();
        assert_eq!(back, built);
    }

    /// A TOML document with the serialised field names of [`Evidence`].
    fn evidence_toml(key: &str, tensor: &str, excerpt: &str, digest: &str) -> String {
        let q = |s: &str| toml::Value::String(s.to_string()).to_string();
        format!(
            "offset = 7\nkey = {}\ntensor = {}\nexcerpt = {}\nregion_sha256 = {}\n",
            q(key),
            q(tensor),
            q(excerpt),
            q(digest)
        )
    }
}
