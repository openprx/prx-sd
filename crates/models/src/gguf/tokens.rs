//! UNUSED tokens that the tokenizer can still produce (PM-GGUF-031, 036).
//!
//! Converters give type 5 (UNUSED) in `tokenizer.ggml.token_type` to
//! placeholder tokens. A byte-level BPE tokenizer (`tokenizer.ggml.model` =
//! `gpt2`) builds tokens from single characters and the pairs in
//! `tokenizer.ggml.merges`, and for some pre-tokenizers llama.cpp takes a
//! whole word from the vocabulary without the merges. An UNUSED token that a
//! merge produces or uses, that is a single character, or that is such a
//! whole word is reachable: a hidden trigger. The arrays are read again from
//! the header in place, one entry at a time; only the texts of UNUSED tokens
//! are kept. Above the caps the analysis stops with PM-GGUF-036.
//!
//! Reimplemented from gguf-radar `unused_tokens.py` (MIT, see
//! `THIRD_PARTY_NOTICES.md`); the pre-tokenizer lists are facts of llama.cpp
//! `src/llama-vocab.cpp`.

use std::collections::BTreeMap;

use super::header::{T_I8, T_I16, T_I32, T_I64, T_STRING, T_U8, T_U16, T_U32, T_U64};
use super::meta::{first, string};
use super::reader::{Cursor, ReadErr, Stop};
use super::{Account, Sink, rules};
use crate::budget::Budget;
use crate::facts::{KvEntry, KvValue};
use crate::finding::Evidence;

const TOKENS_KEY: &str = "tokenizer.ggml.tokens";
const TYPES_KEY: &str = "tokenizer.ggml.token_type";
const MERGES_KEY: &str = "tokenizer.ggml.merges";
/// `LLAMA_TOKEN_TYPE_UNUSED`.
const UNUSED: u64 = 5;
/// Tokens or token types analysed at most.
pub(super) const MAX_TOKENS: u64 = 1024 * 1024;
/// Merges analysed at most.
pub(super) const MAX_MERGES: u64 = 1024 * 1024;
/// UNUSED tokens analysed at most.
pub(super) const MAX_UNUSED: u64 = 256 * 1024;
/// Characters of UNUSED token texts kept at most.
pub(super) const MAX_UNUSED_CHARS: u64 = 4 * 1024 * 1024;
/// Entries between two budget checks.
const CHECK_EVERY: u64 = 4096;

/// Pre-tokenizers for which llama.cpp sets `ignore_merges`.
const IGNORE_MERGES: [&str; 18] = [
    "minicpm5",
    "llama3",
    "llama-v3",
    "llama-bpe",
    "falcon3",
    "falcon-h1",
    "midm-2.0",
    "jina-v5-nano",
    "lfm2",
    "youtu",
    "glm4",
    "glm5",
    "tekken",
    "pixtral",
    "tekken-num3",
    "inkling2",
    "granite-embed-multi-97m",
    "nemotron-3.5-embed",
];

/// Pre-tokenizers for which llama.cpp takes a word of only newlines from the vocabulary.
const NEWLINE_WORDS: [&str; 3] = ["gemma4", "granite-embed-multi-311m", "mmbert"];

/// An array's element type, length and first element offset (first-wins view).
fn array(kv: &[KvEntry], key: &str) -> Option<(u32, u64, u64)> {
    match first(kv, key)?.value {
        KvValue::Array {
            elem_type, len, offset, ..
        } => Some((elem_type, len, offset)),
        _ => None,
    }
}

const fn int_width(t: u32) -> Option<u8> {
    match t {
        T_U8 | T_I8 => Some(1),
        T_U16 | T_I16 => Some(2),
        T_U32 | T_I32 => Some(4),
        T_U64 | T_I64 => Some(8),
        _ => None,
    }
}

/// `[A-Z]*[a-z]+`
fn is_whole_word(text: &str) -> bool {
    let lower = text.trim_start_matches(|c: char| c.is_ascii_uppercase());
    !lower.is_empty() && lower.bytes().all(|b| b.is_ascii_lowercase())
}

/// `\n{2,}`
fn is_newline_word(text: &str) -> bool {
    text.len() >= 2 && text.bytes().all(|b| b == b'\n')
}

/// Why an UNUSED text is reachable without looking at the merges.
fn direct_reason(text: &str, pre: Option<&str>, prepend_always: bool) -> Option<&'static str> {
    if text.chars().count() == 1 {
        return Some("is a single character");
    }
    let pre = pre?;
    if IGNORE_MERGES.contains(&pre) && !prepend_always && is_whole_word(text) {
        return Some("is a whole word taken from the vocabulary without the merges");
    }
    if NEWLINE_WORDS.contains(&pre) && is_newline_word(text) {
        return Some("is a word of newlines taken from the vocabulary");
    }
    None
}

/// What the tokenizer says about its UNUSED tokens.
struct Conflicts {
    /// Token id, text, reason; the lowest id is the example.
    found: BTreeMap<u64, (String, String)>,
}

impl Conflicts {
    fn add(&mut self, id: u64, text: &str, reason: String) {
        self.found.entry(id).or_insert_with(|| (text.to_owned(), reason));
    }
}

/// Reads one string entry of an array, or skips it when `keep` is false or
/// it is longer than `max`.
fn entry(cur: &mut Cursor<'_>, v1: bool, keep: bool, max: u64) -> Result<Option<String>, ReadErr> {
    let n = cur.count(v1)?;
    if !keep || n > max {
        cur.skip(n)?;
        return Ok(None);
    }
    let mut bytes = vec![0u8; usize::try_from(n).unwrap_or(0)];
    cur.read_into(&mut bytes)?;
    Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
}

fn limit(sink: &mut Sink, what: &str, have: u64, cap: u64) {
    let text = format!("unused-token analysis stopped: {have} {what}, the limit is {cap}");
    sink.push(
        rules::UNUSED_TOKEN_LIMIT,
        Evidence::default().with_key(TYPES_KEY).with_excerpt(text.as_bytes()),
    );
}

/// Inputs of the analysis, from the first-wins view.
struct Arrays {
    types: (u32, u64, u64),
    tokens: (u64, u64),
    merges: Option<(u64, u64)>,
}

fn arrays(kv: &[KvEntry]) -> Option<Arrays> {
    if string(kv, "tokenizer.ggml.model") != Some("gpt2") {
        return None;
    }
    let types = array(kv, TYPES_KEY).filter(|(t, _, _)| int_width(*t).is_some())?;
    let tokens = array(kv, TOKENS_KEY).filter(|(t, _, _)| *t == T_STRING)?;
    let merges = match array(kv, MERGES_KEY) {
        Some((T_STRING, len, offset)) => Some((len, offset)),
        Some(_) => return None,
        None => None,
    };
    Some(Arrays {
        types,
        tokens: (tokens.1, tokens.2),
        merges,
    })
}

/// Runs the analysis; reads that fail on structure end it quietly (the
/// header parse already validated these arrays).
pub(super) fn check(
    cur: &mut Cursor<'_>,
    budget: &Budget,
    acct: &mut Account<'_>,
    kv: &[KvEntry],
    v1: bool,
    sink: &mut Sink,
) -> Result<(), Stop> {
    let Some(a) = arrays(kv) else {
        return Ok(());
    };
    match run(cur, budget, acct, kv, &a, v1, sink) {
        Ok(()) | Err(ReadErr::Truncated { .. }) => Ok(()),
        Err(ReadErr::Stop(s)) => Err(s),
    }
}

fn unused_ids(cur: &mut Cursor<'_>, budget: &Budget, a: &Arrays, sink: &mut Sink) -> Result<Option<Vec<u64>>, ReadErr> {
    let (elem, n_types, at) = a.types;
    let width = int_width(elem).unwrap_or(8);
    if n_types > MAX_TOKENS {
        limit(sink, "token types", n_types, MAX_TOKENS);
        return Ok(None);
    }
    cur.seek(at);
    let mut ids = Vec::new();
    let mut count = 0u64;
    for i in 0..n_types {
        if i.is_multiple_of(CHECK_EVERY) {
            budget.check()?;
        }
        let v = match width {
            1 => u64::from(cur.u8()?),
            2 => u64::from(cur.u16()?),
            4 => u64::from(cur.u32()?),
            _ => cur.u64()?,
        };
        if v == UNUSED {
            count = count.saturating_add(1);
            if count > MAX_UNUSED {
                limit(sink, "tokens of type UNUSED", count, MAX_UNUSED);
                return Ok(None);
            }
            ids.push(i);
        }
    }
    Ok(Some(ids))
}

/// Texts of the UNUSED tokens, each mapped to its lowest id.
fn unused_texts(
    cur: &mut Cursor<'_>,
    budget: &Budget,
    acct: &mut Account<'_>,
    a: &Arrays,
    ids: &[u64],
    v1: bool,
    sink: &mut Sink,
) -> Result<Option<BTreeMap<String, u64>>, ReadErr> {
    let (n_tokens, at) = a.tokens;
    if n_tokens > MAX_TOKENS {
        limit(sink, "tokens", n_tokens, MAX_TOKENS);
        return Ok(None);
    }
    cur.seek(at);
    let mut wanted = ids.iter().copied().peekable();
    let mut texts = BTreeMap::new();
    let mut chars = 0u64;
    for i in 0..n_tokens {
        if wanted.peek().is_none() {
            break;
        }
        if i.is_multiple_of(CHECK_EVERY) {
            budget.check()?;
        }
        let keep = wanted.peek() == Some(&i);
        if keep {
            wanted.next();
        }
        let Some(text) = entry(cur, v1, keep, MAX_UNUSED_CHARS)? else {
            continue;
        };
        chars = chars.saturating_add(u64::try_from(text.chars().count()).unwrap_or(u64::MAX));
        if chars > MAX_UNUSED_CHARS {
            limit(sink, "characters in UNUSED token texts", chars, MAX_UNUSED_CHARS);
            return Ok(None);
        }
        acct.charge(u64::try_from(text.len()).unwrap_or(u64::MAX).saturating_add(32))?;
        texts.entry(text).or_insert(i);
    }
    Ok(Some(texts))
}

/// Splits a merge at the first space after its first character, as llama.cpp does.
fn split_merge(merge: &str) -> Option<(&str, &str)> {
    let first_len = merge.chars().next()?.len_utf8();
    let at = merge.get(first_len..)?.find(' ')?.checked_add(first_len)?;
    Some((merge.get(..at)?, merge.get(at.checked_add(1)?..)?))
}

fn merge_conflicts(
    cur: &mut Cursor<'_>,
    budget: &Budget,
    merges: (u64, u64),
    texts: &BTreeMap<String, u64>,
    v1: bool,
    out: &mut Conflicts,
) -> Result<(), ReadErr> {
    let (n, at) = merges;
    // A merge longer than twice the longest UNUSED text plus the space can
    // neither produce nor use one of them.
    let longest = texts.keys().map(String::len).max().unwrap_or(0);
    let max = u64::try_from(longest.saturating_mul(2).saturating_add(1)).unwrap_or(u64::MAX);
    cur.seek(at);
    let mut joined = String::new();
    for i in 0..n {
        if i.is_multiple_of(CHECK_EVERY) {
            budget.check()?;
        }
        let Some(merge) = entry(cur, v1, true, max)? else {
            continue;
        };
        let Some((left, right)) = split_merge(&merge) else {
            continue;
        };
        joined.clear();
        joined.push_str(left);
        joined.push_str(right);
        if let Some(&id) = texts.get(joined.as_str()) {
            out.add(id, &joined, format!("is produced by the merge {merge:?}"));
        }
        for piece in [left, right] {
            if let Some(&id) = texts.get(piece) {
                out.add(id, piece, format!("is a piece of the merge {merge:?}"));
            }
        }
    }
    Ok(())
}

fn run(
    cur: &mut Cursor<'_>,
    budget: &Budget,
    acct: &mut Account<'_>,
    kv: &[KvEntry],
    a: &Arrays,
    v1: bool,
    sink: &mut Sink,
) -> Result<(), ReadErr> {
    let Some(ids) = unused_ids(cur, budget, a, sink)? else {
        return Ok(());
    };
    if ids.is_empty() {
        return Ok(());
    }
    if let Some((n_merges, _)) = a.merges
        && n_merges > MAX_MERGES
    {
        limit(sink, "merges", n_merges, MAX_MERGES);
        return Ok(());
    }
    let Some(texts) = unused_texts(cur, budget, acct, a, &ids, v1, sink)? else {
        return Ok(());
    };
    let pre = string(kv, "tokenizer.ggml.pre");
    let prepend_always = string(kv, "tokenizer.ggml.metaspace.prepend_scheme") == Some("always");
    let mut out = Conflicts { found: BTreeMap::new() };
    for (text, &id) in &texts {
        if let Some(reason) = direct_reason(text, pre, prepend_always) {
            out.add(id, text, reason.to_owned());
        }
    }
    if let Some(merges) = a.merges {
        merge_conflicts(cur, budget, merges, &texts, v1, &mut out)?;
    }
    if let Some((id, (text, reason))) = out.found.iter().next() {
        let msg = format!(
            "{} UNUSED tokens are reachable; token {id} {text:?} {reason}",
            out.found.len()
        );
        sink.push(
            rules::UNUSED_TOKENS,
            Evidence::default().with_key(TYPES_KEY).with_excerpt(msg.as_bytes()),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_split_after_the_first_character() {
        assert_eq!(split_merge("a b"), Some(("a", "b")));
        assert_eq!(split_merge(" a b"), Some((" a", "b")));
        assert_eq!(split_merge("ab"), None);
        assert_eq!(split_merge("é x"), Some(("é", "x")));
    }

    #[test]
    fn word_shapes() {
        assert!(is_whole_word("Hello"));
        assert!(is_whole_word("hello"));
        assert!(!is_whole_word("HELLO"));
        assert!(!is_whole_word("he llo"));
        assert!(is_newline_word("\n\n"));
        assert!(!is_newline_word("\n"));
    }

    #[test]
    fn direct_reasons() {
        assert!(direct_reason("x", None, false).is_some());
        assert!(direct_reason("Trigger", Some("llama3"), false).is_some());
        assert!(direct_reason("Trigger", Some("llama3"), true).is_none());
        assert!(direct_reason("Trigger", Some("qwen2"), false).is_none());
    }
}
