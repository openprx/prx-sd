//! Metadata checks: metadata against tensor shapes (PM-GGUF-030), unsafe key
//! names (PM-GGUF-033), chat template references and the summary.
//!
//! The consistency checks follow canary (MIT, reimplemented, see
//! `THIRD_PARTY_NOTICES.md`). Metadata is read through the first-wins view,
//! which is what llama.cpp's key lookup returns.

use super::types::TypeTable;
use super::{Sink, rules};
use crate::facts::{KvEntry, KvValue, SummaryFacts, TemplateRef, TemplateSource, TensorEntry};
use crate::finding::{Evidence, LengthCap, sanitise};

/// Longest architecture name kept in the summary.
const ARCHITECTURE_MAX: usize = 64;
/// Most quantisation type names kept in the summary.
const QUANT_TYPES_MAX: usize = 16;

/// The first entry with `key` (llama.cpp's lookup).
pub(super) fn first<'a>(kv: &'a [KvEntry], key: &str) -> Option<&'a KvEntry> {
    kv.iter().find(|e| e.key == key)
}

/// The last entry with `key`.
pub(super) fn last<'a>(kv: &'a [KvEntry], key: &str) -> Option<&'a KvEntry> {
    kv.iter().rev().find(|e| e.key == key)
}

/// First-wins integer value.
pub(super) fn int(kv: &[KvEntry], key: &str) -> Option<i128> {
    match first(kv, key)?.value {
        KvValue::Int(v) => Some(v),
        _ => None,
    }
}

/// First-wins string value (its kept prefix).
pub(super) fn string<'a>(kv: &'a [KvEntry], key: &str) -> Option<&'a str> {
    match &first(kv, key)?.value {
        KvValue::Str { prefix, .. } => Some(prefix),
        _ => None,
    }
}

/// First-wins array length.
fn array_len(kv: &[KvEntry], key: &str) -> Option<u64> {
    match first(kv, key)?.value {
        KvValue::Array { len, .. } => Some(len),
        _ => None,
    }
}

/// A value as written, for evidence.
pub(super) fn show(v: &KvValue) -> String {
    match v {
        KvValue::Int(i) => i.to_string(),
        KvValue::Float(bits) => f64::from_bits(*bits).to_string(),
        KvValue::Bool(b) => b.to_string(),
        KvValue::Str { len, prefix, .. } => format!("string of {len} bytes {prefix:?}"),
        KvValue::Array { elem_type, len, .. } => format!("array of {len} elements of type {elem_type}"),
    }
}

/// The layer index of a `blk.<n>.` tensor name.
fn layer_of(name: &str) -> Option<u64> {
    let rest = name.strip_prefix("blk.")?;
    let (digits, _) = rest.split_once('.')?;
    digits.parse().ok()
}

/// First-wins tensor by name.
fn tensor<'a>(tensors: &'a [TensorEntry], name: &str) -> Option<&'a TensorEntry> {
    tensors.iter().find(|t| t.name == name)
}

fn dim(t: &TensorEntry, i: usize) -> Option<i128> {
    t.dims.get(i).map(|&d| i128::from(d))
}

struct Mismatch<'a> {
    key: String,
    tensor: Option<&'a str>,
    text: String,
}

fn push(sink: &mut Sink, m: &Mismatch<'_>) {
    let mut e = Evidence::default().with_key(&m.key).with_excerpt(m.text.as_bytes());
    if let Some(t) = m.tensor {
        e = e.with_tensor(t);
    }
    sink.push(rules::METADATA_MISMATCH, e);
}

/// Compares a metadata value with a tensor dimension.
fn compare_dim<'a>(
    out: &mut Vec<Mismatch<'a>>,
    kv: &[KvEntry],
    key: &str,
    tensors: &'a [TensorEntry],
    name: &'static str,
    index: usize,
) {
    let (Some(value), Some(t)) = (int(kv, key), tensor(tensors, name)) else {
        return;
    };
    if let Some(d) = dim(t, index)
        && d != value
    {
        out.push(Mismatch {
            key: key.to_owned(),
            tensor: Some(name),
            text: format!("{key} = {value} but {name} dimension {index} is {d}"),
        });
    }
}

fn block_count<'a>(out: &mut Vec<Mismatch<'a>>, kv: &[KvEntry], arch: &str, tensors: &'a [TensorEntry]) {
    let key = format!("{arch}.block_count");
    let Some(declared) = int(kv, &key) else {
        return;
    };
    let Some(top) = tensors.iter().filter_map(|t| layer_of(&t.name)).max() else {
        return;
    };
    let layers = i128::from(top).saturating_add(1);
    if layers != declared {
        out.push(Mismatch {
            key,
            tensor: None,
            text: format!("block_count = {declared} but the tensors name {layers} layers"),
        });
    }
}

fn heads(out: &mut Vec<Mismatch<'_>>, kv: &[KvEntry], arch: &str) {
    let embd_key = format!("{arch}.embedding_length");
    let heads_key = format!("{arch}.attention.head_count");
    let kv_heads_key = format!("{arch}.attention.head_count_kv");
    let Some(heads) = int(kv, &heads_key).filter(|&h| h > 0) else {
        return;
    };
    // An explicit key length makes the head size independent of the embedding.
    if first(kv, &format!("{arch}.attention.key_length")).is_none()
        && let Some(embd) = int(kv, &embd_key)
        && embd % heads != 0
    {
        out.push(Mismatch {
            key: heads_key.clone(),
            tensor: None,
            text: format!("embedding_length {embd} is not divisible by head_count {heads}"),
        });
    }
    if let Some(kv_heads) = int(kv, &kv_heads_key).filter(|&h| h > 0)
        && heads % kv_heads != 0
    {
        out.push(Mismatch {
            key: kv_heads_key,
            tensor: None,
            text: format!("head_count {heads} is not divisible by head_count_kv {kv_heads}"),
        });
    }
}

fn vocabulary<'a>(out: &mut Vec<Mismatch<'a>>, kv: &[KvEntry], tensors: &'a [TensorEntry]) {
    let Some(n_vocab) = array_len(kv, "tokenizer.ggml.tokens").map(i128::from) else {
        return;
    };
    for name in ["token_embd.weight", "output.weight"] {
        if let Some(t) = tensor(tensors, name)
            && let Some(rows) = dim(t, 1)
            && rows != n_vocab
        {
            out.push(Mismatch {
                key: "tokenizer.ggml.tokens".to_owned(),
                tensor: Some(name),
                text: format!("{n_vocab} tokens but {name} has {rows} rows"),
            });
        }
    }
    for e in kv {
        if e.key.starts_with("tokenizer.ggml.")
            && e.key.ends_with("_token_id")
            && let KvValue::Int(id) = e.value
            && (id < 0 || id >= n_vocab)
        {
            out.push(Mismatch {
                key: e.key.clone(),
                tensor: None,
                text: format!("token id {id} is outside the vocabulary of {n_vocab}"),
            });
        }
    }
}

/// PM-GGUF-030: metadata against tensor shapes.
pub(super) fn consistency(kv: &[KvEntry], tensors: &[TensorEntry], sink: &mut Sink) {
    let mut out = Vec::new();
    if let Some(arch) = string(kv, "general.architecture") {
        block_count(&mut out, kv, arch, tensors);
        compare_dim(
            &mut out,
            kv,
            &format!("{arch}.embedding_length"),
            tensors,
            "token_embd.weight",
            0,
        );
        heads(&mut out, kv, arch);
        let ff = format!("{arch}.feed_forward_length");
        compare_dim(&mut out, kv, &ff, tensors, "blk.0.ffn_up.weight", 1);
        compare_dim(&mut out, kv, &ff, tensors, "blk.0.ffn_gate.weight", 1);
        compare_dim(&mut out, kv, &ff, tensors, "blk.0.ffn_down.weight", 0);
    }
    vocabulary(&mut out, kv, tensors);
    for m in &out {
        push(sink, m);
    }
}

/// Whether a key name has control characters, path separators or traversal.
fn unsafe_key(key: &str) -> bool {
    key.chars().any(|c| c.is_control() || c == '/' || c == '\\') || key.contains("..")
}

/// PM-GGUF-033: unsafe key names.
pub(super) fn key_names(kv: &[KvEntry], sink: &mut Sink) {
    for e in kv.iter().filter(|e| unsafe_key(&e.key)) {
        sink.push(
            rules::UNSAFE_KEY,
            Evidence::default()
                .at(e.offset, None)
                .with_key(&e.key)
                .with_excerpt(b"control character, path separator or traversal in a key name"),
        );
    }
}

/// Chat templates held in key-value entries, as references.
pub(super) fn templates(kv: &[KvEntry]) -> Vec<TemplateRef> {
    kv.iter()
        .filter(|e| e.key == "tokenizer.chat_template" || e.key.starts_with("tokenizer.chat_template."))
        .filter_map(|e| match &e.value {
            KvValue::Str { len, sha256, .. } => Some(TemplateRef {
                source: TemplateSource::GgufKv {
                    key: sanitise(&e.key, LengthCap::Bytes(crate::finding::KEY_MAX_BYTES)),
                },
                sha256: *sha256,
                len: *len,
                known_good: false,
            }),
            _ => None,
        })
        .collect()
}

/// Elements of a tensor, `None` on overflow.
pub(super) fn elements(dims: &[u64]) -> Option<u64> {
    dims.iter().try_fold(1u64, |acc, &d| acc.checked_mul(d))
}

/// The summary facts.
pub(super) fn summary(kv: &[KvEntry], tensors: &[TensorEntry], n_tensors: u64, types: &TypeTable) -> SummaryFacts {
    let mut quant_types: Vec<String> = Vec::new();
    for t in tensors {
        if quant_types.len() >= QUANT_TYPES_MAX {
            break;
        }
        if let Some(ty) = types.get(t.ggml_type)
            && !quant_types.iter().any(|n| *n == ty.name)
        {
            quant_types.push(ty.name.clone());
        }
    }
    SummaryFacts {
        architecture: string(kv, "general.architecture").map(|a| sanitise(a, LengthCap::Bytes(ARCHITECTURE_MAX))),
        parameter_count: tensors
            .iter()
            .try_fold(0u64, |acc, t| elements(&t.dims).and_then(|n| acc.checked_add(n))),
        quant_types,
        tensor_count: Some(n_tensors),
    }
}
