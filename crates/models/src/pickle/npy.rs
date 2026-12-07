//! `.npy` header analysis (plan P011 batch MF2).
//!
//! The header is a restricted Python dict literal (`descr`, `fortran_order`,
//! `shape`) after the `\x93NUMPY` magic. It is read with a small literal
//! parser, never evaluated. An object dtype (`O`, also inside a structured
//! dtype) means the data area is a pickle: it is reported (PM-PKL-040, Info)
//! and analysed by the pickle VM with offsets relative to the file.

use super::vm::policy::Policy;
use super::vm::state::Rule;
use super::{MAX_PICKLE_BYTES, PickleOrigin, into_analysis, read_limit, run_scope};
use crate::budget::{Budget, Limit};
use crate::facts::{CoverageFacts, CoverageGap, FormatFacts, ModelFacts, ModelFormat, NpyFacts, Profile};
use crate::finding::{Analysis, Evidence, ModelFinding, RuleId, RuleKey};
use crate::source::{ModelSource, read_declared};

const MAGIC: &[u8; 6] = b"\x93NUMPY";
/// Rule of a header the reader refuses.
pub const MALFORMED_HEADER: &str = "PM-NPY-001";
/// Largest header accepted (`NumPy` itself refuses headers above 10,000 bytes
/// unless told otherwise; 1 MiB leaves room for wide structured dtypes).
const MAX_HEADER: u64 = 1024 * 1024;
/// Nesting of the header literal.
const MAX_LITERAL_DEPTH: u32 = 16;
/// Dimensions kept.
const MAX_DIMS: usize = 64;

/// A value of the header literal.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Lit {
    Str(String),
    Bool(bool),
    None,
    Int(u64),
    Seq(Vec<Self>),
    Dict(Vec<(Self, Self)>),
}

struct Parser<'a> {
    rest: &'a [u8],
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        let n = self.rest.iter().take_while(|b| b.is_ascii_whitespace()).count();
        self.rest = self.rest.get(n..).unwrap_or_default();
    }

    fn eat(&mut self, byte: u8) -> bool {
        self.skip_ws();
        match self.rest.split_first() {
            Some((&b, tail)) if b == byte => {
                self.rest = tail;
                true
            }
            _ => false,
        }
    }

    fn word(&mut self, w: &'a [u8]) -> bool {
        self.skip_ws();
        let Some(tail) = self.rest.strip_prefix(w) else {
            return false;
        };
        self.rest = tail;
        true
    }

    fn string(&mut self, quote: u8) -> Option<Lit> {
        let end = self.rest.iter().position(|&b| b == quote || b == b'\\')?;
        // Header strings are dtype codes and field names: escapes are refused.
        if self.rest.get(end) != Some(&quote) {
            return None;
        }
        let text = std::str::from_utf8(self.rest.get(..end)?).ok()?.to_owned();
        self.rest = self.rest.get(end.saturating_add(1)..)?;
        Some(Lit::Str(text))
    }

    /// Items up to `close`, separated by commas, trailing comma allowed.
    fn items(&mut self, close: u8, depth: u32) -> Option<Vec<Lit>> {
        let mut items = Vec::new();
        loop {
            if self.eat(close) {
                return Some(items);
            }
            items.push(self.value(depth)?);
            if !self.eat(b',') {
                return self.eat(close).then_some(items);
            }
        }
    }

    fn value(&mut self, depth: u32) -> Option<Lit> {
        if depth > MAX_LITERAL_DEPTH {
            return None;
        }
        let inner = depth.saturating_add(1);
        self.skip_ws();
        let (&b, tail) = self.rest.split_first()?;
        match b {
            b'\'' | b'"' => {
                self.rest = tail;
                self.string(b)
            }
            b'(' | b'[' => {
                self.rest = tail;
                self.items(if b == b'(' { b')' } else { b']' }, inner).map(Lit::Seq)
            }
            b'{' => {
                self.rest = tail;
                let mut pairs = Vec::new();
                loop {
                    if self.eat(b'}') {
                        return Some(Lit::Dict(pairs));
                    }
                    let key = self.value(inner)?;
                    if !self.eat(b':') {
                        return None;
                    }
                    pairs.push((key, self.value(inner)?));
                    if !self.eat(b',') {
                        return self.eat(b'}').then_some(Lit::Dict(pairs));
                    }
                }
            }
            b'0'..=b'9' => {
                let n = self.rest.iter().take_while(|c| c.is_ascii_digit()).count();
                let digits = std::str::from_utf8(self.rest.get(..n)?).ok()?;
                let value = digits.parse().ok()?;
                self.rest = self.rest.get(n..)?;
                // Python 2 headers write long integers with an `L` suffix.
                if let Some(rest) = self.rest.strip_prefix(b"L") {
                    self.rest = rest;
                }
                Some(Lit::Int(value))
            }
            _ if self.word(b"True") => Some(Lit::Bool(true)),
            _ if self.word(b"False") => Some(Lit::Bool(false)),
            _ if self.word(b"None") => Some(Lit::None),
            _ => None,
        }
    }
}

/// Parses the header dict literal.
fn parse_header(text: &[u8]) -> Option<Lit> {
    let mut p = Parser { rest: text };
    let value = p.value(0)?;
    p.skip_ws();
    p.rest.is_empty().then_some(value)
}

fn get<'l>(dict: &'l [(Lit, Lit)], key: &str) -> Option<&'l Lit> {
    dict.iter().find_map(|(k, v)| match k {
        Lit::Str(s) if s == key => Some(v),
        _ => None,
    })
}

/// Whether a dtype description holds an object field anywhere.
fn has_object(descr: &Lit, depth: u32) -> bool {
    if depth > MAX_LITERAL_DEPTH {
        return true;
    }
    match descr {
        Lit::Str(s) => s.trim_start_matches(['<', '>', '|', '=']).starts_with('O'),
        // Structured: [(name, dtype), (name, dtype, shape), ...]; the name may be a (title, name) pair.
        Lit::Seq(fields) => fields.iter().any(|f| match f {
            Lit::Seq(parts) => parts.get(1).is_some_and(|d| has_object(d, depth.saturating_add(1))),
            other => has_object(other, depth.saturating_add(1)),
        }),
        _ => false,
    }
}

/// Element size of a simple dtype string.
fn itemsize(descr: &str) -> Option<u64> {
    let d = descr.trim_start_matches(['<', '>', '|', '=']);
    let mut chars = d.chars();
    let kind = chars.next()?;
    let n: u64 = chars.as_str().parse().ok()?;
    match kind {
        'b' | 'i' | 'u' | 'f' | 'c' | 'S' | 'a' | 'V' | 'M' | 'm' => Some(n),
        'U' => n.checked_mul(4),
        '?' => Some(1),
        _ => None,
    }
}

/// A header the parser refuses (PM-NPY-001): the analysis cannot go on and
/// stays incomplete, never clean.
fn unsupported(facts: ModelFacts, detail: &str) -> Analysis<ModelFacts> {
    let findings = RuleId::new(MALFORMED_HEADER)
        .map(|id| ModelFinding::new(RuleKey::Compiled(id), Evidence::default().at(0, None).with_key(detail)))
        .into_iter()
        .collect();
    Analysis {
        facts,
        findings,
        incomplete: Some(Limit::unsupported(detail)),
    }
}

/// Analyses the `.npy` file that fills `src`.
pub fn analyse_npy(src: &dyn ModelSource, b: &Budget) -> Analysis<ModelFacts> {
    let size = src.len();
    let facts = ModelFacts::new(
        ModelFormat::Npy,
        size,
        Profile::Standard,
        CoverageFacts::NotValidated {
            reason: CoverageGap::FormatHasNoView,
        },
    );
    let mut head = [0u8; 12];
    let head_len = usize::try_from(size.min(12)).unwrap_or(12);
    let Some(head) = head.get_mut(..head_len) else {
        return unsupported(facts, "npy head");
    };
    if let Err(e) = src.read_exact_at(0, head) {
        return Analysis {
            facts,
            findings: Vec::new(),
            incomplete: Some(read_limit(e.into())),
        };
    }
    let (Some(magic), Some(&major), Some(&minor)) = (head.first_chunk::<6>(), head.get(6), head.get(7)) else {
        return unsupported(facts, "npy file shorter than its magic");
    };
    if magic != MAGIC {
        return unsupported(facts, "npy magic missing");
    }
    let (header_len, header_start) = match (major, head.get(8..12)) {
        (1, Some(&[l0, l1, ..])) => (u64::from(u16::from_le_bytes([l0, l1])), 10u64),
        (2 | 3, Some(&[l0, l1, l2, l3])) => (u64::from(u32::from_le_bytes([l0, l1, l2, l3])), 12u64),
        _ => return unsupported(facts, "npy version or header length"),
    };
    let header = match read_declared(src, b, header_start, header_len, MAX_HEADER) {
        Ok(h) => h,
        Err(e) => {
            return Analysis {
                facts,
                findings: Vec::new(),
                incomplete: Some(read_limit(e)),
            };
        }
    };
    let Some(Lit::Dict(dict)) = parse_header(header.as_slice()) else {
        return unsupported(facts, "npy header is not a dict literal");
    };
    let header_end = header_start.saturating_add(header_len);
    let (Some(descr), Some(Lit::Bool(fortran_order)), Some(Lit::Seq(dims))) =
        (get(&dict, "descr"), get(&dict, "fortran_order"), get(&dict, "shape"))
    else {
        return unsupported(facts, "npy header lacks descr, fortran_order or shape");
    };
    let shape: Option<Vec<u64>> = dims
        .iter()
        .take(MAX_DIMS.saturating_add(1))
        .map(|d| match d {
            Lit::Int(n) => Some(*n),
            _ => None,
        })
        .collect();
    let Some(shape) = shape.filter(|s| s.len() <= MAX_DIMS) else {
        return unsupported(facts, "npy shape");
    };
    let object_dtype = has_object(descr, 0);
    let descr_text = match descr {
        Lit::Str(s) => s.clone(),
        _ => "structured".to_owned(),
    };
    let data_len = match descr {
        Lit::Str(s) if !object_dtype => shape
            .iter()
            .try_fold(1u64, |acc, &d| acc.checked_mul(d))
            .and_then(|n| n.checked_mul(itemsize(s)?)),
        _ => None,
    };
    drop(header);
    let npy = NpyFacts {
        version: (major, minor),
        descr: crate::finding::sanitise(&descr_text, crate::finding::LengthCap::Bytes(64)),
        object_dtype,
        fortran_order: *fortran_order,
        shape,
        header_end,
        data_len,
    };
    if !object_dtype {
        let mut facts = facts;
        facts.detail = FormatFacts::Npy(npy);
        return Analysis {
            facts,
            findings: Vec::new(),
            incomplete: None,
        };
    }
    object_array(src, b, facts, npy)
}

/// The pickle of an object array, analysed with offsets relative to the file.
fn object_array(src: &dyn ModelSource, b: &Budget, facts: ModelFacts, npy: NpyFacts) -> Analysis<ModelFacts> {
    let header_end = npy.header_end;
    let mut findings = Vec::new();
    if let Some(id) = RuleId::new(Rule::NumpyObjectArray.id()) {
        findings.push(ModelFinding::new(
            RuleKey::Compiled(id),
            Evidence::default().at(header_end, None).with_key("object dtype"),
        ));
    }
    let rest = src.len().saturating_sub(header_end);
    let want = rest.min(MAX_PICKLE_BYTES);
    let finish = move |mut facts: ModelFacts, findings, incomplete| {
        facts.detail = FormatFacts::Npy(npy);
        Analysis {
            facts,
            findings,
            incomplete,
        }
    };
    let payload = match read_declared(src, b, header_end, want, MAX_PICKLE_BYTES) {
        Ok(p) => p,
        Err(e) => return finish(facts, findings, Some(read_limit(e))),
    };
    let policy = match Policy::compiled() {
        Ok(p) => p,
        Err(limit) => return finish(facts, findings, Some(limit)),
    };
    let cut = rest > MAX_PICKLE_BYTES;
    let scope = run_scope(
        payload.as_slice(),
        b,
        policy,
        PickleOrigin::NumpyObjectArray,
        header_end,
        cut,
    );
    drop(payload);
    let pickled = into_analysis(scope, policy, facts);
    findings.extend(pickled.findings);
    let mut incomplete = pickled.incomplete;
    if cut && incomplete.is_none() {
        incomplete = Some(Limit::InputBytes {
            limit_bytes: MAX_PICKLE_BYTES,
        });
    }
    let mut facts = pickled.facts;
    facts.format = ModelFormat::Npy;
    finish(facts, findings, incomplete)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_literals_parse() {
        let h = b"{'descr': '<f4', 'fortran_order': False, 'shape': (3, 4), }          \n";
        let Some(Lit::Dict(d)) = parse_header(h) else {
            panic!("header did not parse");
        };
        assert_eq!(get(&d, "descr"), Some(&Lit::Str("<f4".into())));
        assert_eq!(get(&d, "shape"), Some(&Lit::Seq(vec![Lit::Int(3), Lit::Int(4)])));
        assert_eq!(parse_header(b"{'descr': __import__('os')}"), None);
        assert_eq!(parse_header(b"{'a': 1} trailing"), None);
        let deep = "[".repeat(64);
        assert_eq!(parse_header(deep.as_bytes()), None);
    }

    #[test]
    fn object_fields_are_found_in_structured_dtypes() {
        let Some(Lit::Dict(d)) = parse_header(b"{'descr': [('a', '<f4'), ('b', '|O', (2,))], 'x': None}") else {
            panic!("header did not parse");
        };
        assert!(get(&d, "descr").is_some_and(|v| has_object(v, 0)));
        assert!(!has_object(&Lit::Str("<f8".into()), 0));
        assert!(has_object(&Lit::Str("|O".into()), 0));
        assert_eq!(itemsize("<f8"), Some(8));
        assert_eq!(itemsize("<U3"), Some(12));
    }
}
