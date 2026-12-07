//! Model identity: the `prx-fp/1` fingerprint, `prx-model-manifest/1`
//! reference manifests, their labelled signatures, the diff, and the PM-FP
//! rules (plan P011 9.1, MF9; design MF0 4.5).
//!
//! One construction, no tree of its own (design MF0 4.5.1): every digest here
//! is a `prx-sd-crypto` content tree ([`prx_sd_crypto::TreeHasher`], RFC 6962
//! over 1 MiB chunks, product suite 1), the model root is the labelled hash
//! `"model fingerprint"` of the root record ([`prx_sd_crypto::Crypto::hash_labeled`]),
//! the file identity is plain streaming SHA-256 ([`prx_sd_crypto::Hasher`]),
//! and Sylvode manifests are checked with
//! [`prx_sd_crypto::Crypto::verify_labeled`] under the label `model-manifest`.
//! This module has no Merkle code, no leaf or node prefix bytes and no direct
//! SHA-256.
//!
//! | Value | Content tree over |
//! |---|---|
//! | per-tensor digest | the tensor bytes |
//! | records digest | the `TensorRecord`s, sorted by name bytes, ties in file order |
//! | layout digest | format, count, and per tensor name, dtype and shape |
//! | physical digest | format, file size, alignment, the counted tensor extents in file order, the counted regions |
//! | metadata digest | the key-value list in file order, duplicates included |
//!
//! The root covers the format, the tensor count, the records and the
//! metadata. It leaves the physical digest out on purpose: a re-pack that
//! changes no tensor and no metadata keeps the root, and the diff reports it
//! as re-packed. A match therefore never says "verified file" (4.5.5).
//!
//! Formats in this batch: GGUF and safetensors. Other formats end as
//! `Unsupported` (no fingerprint, never a match).

pub(crate) mod encode;
mod manifest;
mod rules;
mod sweep;
mod verify;

#[cfg(test)]
mod tests;

pub use encode::{DTYPE_MAX, NAME_MAX, NDIM_MAX};
pub use manifest::{DigestRef, Hex32, MANIFEST_MAX, MANIFEST_SCHEMA, Manifest, ManifestTensor, SourceRef};
pub use prx_sd_crypto::ContentDigest;
pub use rules::{Comparison, DeltaKind, FingerprintDiff, TensorDelta, applies, compare, diff};
pub use verify::{
    DataDirTrust, ManifestError, Reference, ReferenceOrigin, SIG_FILE_MAX, SIG_FORMAT, TrustedKeys, VerifiedManifest,
    verify_reference,
};

use prx_sd_crypto::{Crypto, CryptoError};

use crate::budget::{Budget, Limit};
use crate::facts::{FormatFacts, GgufFacts, ModelFacts, ModelFormat, RegionKind, SafetensorsFacts};
use crate::source::{ModelSource, SourceError};
use encode::{PhysicalExtent, Stream, metadata_head, physical_stream, push_v, region_kind};
use sweep::{Extent, sweep};

/// Why no fingerprint was computed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum FingerprintError {
    /// A budget limit, or input the fingerprint cannot cover
    /// ([`Limit::Unsupported`]): the result is incomplete, never a match.
    #[error(transparent)]
    Limit(#[from] Limit),
    /// An i/o error or a changed source.
    #[error(transparent)]
    Source(SourceError),
    /// The crypto provider failed.
    #[error("crypto provider: {0}")]
    Crypto(#[from] CryptoError),
}

impl From<SourceError> for FingerprintError {
    fn from(e: SourceError) -> Self {
        match e {
            SourceError::Limit(l) => Self::Limit(l),
            other => Self::Source(other),
        }
    }
}

/// One tensor of a fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TensorPrint {
    pub name: String,
    /// Canonical dtype name: the ggml type table name or the safetensors dtype.
    pub dtype: String,
    pub shape: Vec<u64>,
    /// `ContentDigest.length` of the tensor bytes.
    pub len: u64,
    /// `ContentDigest.root` of the tensor bytes.
    pub digest: [u8; 32],
}

/// The fingerprint of one model object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    pub format: ModelFormat,
    /// Plain SHA-256 of the whole file (equal to external identifiers).
    pub file_sha256: [u8; 32],
    pub layout: ContentDigest,
    pub physical: ContentDigest,
    pub metadata: ContentDigest,
    pub records: ContentDigest,
    /// The model fingerprint (manifest `root`).
    pub root: [u8; 32],
    /// Record order: sorted by name bytes, ties in file order.
    pub tensors: Vec<TensorPrint>,
    /// Names that occur more than once (all occurrences are kept).
    pub duplicate_names: Vec<String>,
    /// A byte after the header and outside every tensor (padding, gaps,
    /// overlay) is non-zero.
    pub outside_nonzero: bool,
}

fn unsupported(what: &str) -> FingerprintError {
    FingerprintError::Limit(Limit::unsupported(what))
}

/// A tensor as the format describes it, in file order.
struct Planned {
    name: String,
    dtype: String,
    shape: Vec<u64>,
    offset: u64,
    len: u64,
}

/// What a format contributes before the pass over the file.
struct Plan {
    tensors: Vec<Planned>,
    alignment: u32,
    metadata: ContentDigest,
}

/// Computes the fingerprint of the object `facts` describe.
///
/// `facts` must come from a complete analysis of `src`. Reads every byte once
/// (whole-file SHA-256 and the tensor trees share the pass) and re-reads the
/// header for the metadata stream.
pub fn fingerprint(
    crypto: &Crypto,
    src: &dyn ModelSource,
    budget: &Budget,
    facts: &ModelFacts,
) -> Result<Fingerprint, FingerprintError> {
    if facts.truncated {
        return Err(unsupported("facts are cut at a cap"));
    }
    if src.len() != facts.file_size {
        return Err(FingerprintError::Source(SourceError::Changed));
    }
    let plan = match (&facts.detail, facts.format) {
        (FormatFacts::Gguf(g), ModelFormat::Gguf) => plan_gguf(crypto, src, budget, g)?,
        (FormatFacts::Safetensors(s), ModelFormat::Safetensors) => plan_safetensors(crypto, s)?,
        _ => return Err(unsupported("format has no fingerprint in this version")),
    };
    let extents: Vec<Extent> = plan
        .tensors
        .iter()
        .map(|t| Extent {
            offset: t.offset,
            len: t.len,
        })
        .collect();
    let swept = sweep(crypto, src, budget, &extents, header_end(facts))?;
    let physical = physical_digest(crypto, facts, &plan)?;
    let mut tensors: Vec<TensorPrint> = plan
        .tensors
        .into_iter()
        .zip(swept.digests)
        .map(|(t, d)| TensorPrint {
            name: t.name,
            dtype: t.dtype,
            shape: t.shape,
            len: d.length,
            digest: d.root,
        })
        .collect();
    encode::record_order(&mut tensors);
    let derived = encode::derive(crypto, facts.format, &tensors, &plan.metadata)?;
    Ok(Fingerprint {
        format: facts.format,
        file_sha256: swept.file_sha256,
        layout: derived.layout,
        physical,
        metadata: plan.metadata,
        records: derived.records,
        root: derived.root,
        duplicate_names: duplicates(&tensors),
        tensors,
        outside_nonzero: swept.outside_nonzero,
    })
}

/// Names that occur more than once, in record order.
fn duplicates(tensors: &[TensorPrint]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for pair in tensors.windows(2) {
        if let [a, b] = pair
            && a.name == b.name
            && out.last() != Some(&a.name)
        {
            out.push(a.name.clone());
        }
    }
    out
}

/// End of the header: the end of the last `Header` region.
fn header_end(facts: &ModelFacts) -> u64 {
    facts
        .regions
        .iter()
        .filter(|r| r.kind == RegionKind::Header)
        .map(|r| r.offset.saturating_add(r.len))
        .max()
        .unwrap_or(0)
}

/// The physical stream: the tensors in file order, then the regions in offset
/// order, each list preceded by its count.
fn physical_digest(crypto: &Crypto, facts: &ModelFacts, plan: &Plan) -> Result<ContentDigest, FingerprintError> {
    let format = encode::format_name(facts.format)?;
    let tensors: Vec<PhysicalExtent<'_>> = plan
        .tensors
        .iter()
        .map(|t| PhysicalExtent {
            label: t.name.as_bytes(),
            offset: t.offset,
            len: t.len,
        })
        .collect();
    let mut regions: Vec<PhysicalExtent<'_>> = facts
        .regions
        .iter()
        .map(|r| PhysicalExtent {
            label: region_kind(r.kind).as_bytes(),
            offset: r.offset,
            len: r.len,
        })
        .collect();
    regions.sort_by_key(|r| (r.offset, r.len));
    let mut stream = Stream::new(crypto);
    physical_stream(
        &format,
        facts.file_size,
        plan.alignment,
        &tensors,
        &regions,
        &mut |bytes: &[u8]| stream.put(bytes),
    )?;
    stream.finish()
}

fn plan_gguf(crypto: &Crypto, src: &dyn ModelSource, budget: &Budget, g: &GgufFacts) -> Result<Plan, FingerprintError> {
    let types = crate::gguf::compiled_types().map_err(|_| unsupported("ggml type table does not load"))?;
    let mut tensors = Vec::with_capacity(g.tensors.len());
    for t in &g.tensors {
        let len = t.byte_len.ok_or_else(|| unsupported("unknown tensor type"))?;
        let dtype = types
            .get(t.ggml_type)
            .ok_or_else(|| unsupported("unknown tensor type"))?
            .name
            .clone();
        tensors.push(Planned {
            name: t.name.clone(),
            dtype,
            shape: t.dims.clone(),
            offset: t.offset,
            len,
        });
    }
    let alignment = u32::try_from(g.alignment).map_err(|_| unsupported("alignment above 2^32"))?;
    let mut stream = Stream::new(crypto);
    stream.put(&metadata_head(&encode::format_name(ModelFormat::Gguf)?, g.n_kv)?)?;
    crate::gguf::canon::metadata_stream(src, budget, g, &mut |bytes: &[u8]| stream.put(bytes))?;
    Ok(Plan {
        tensors,
        alignment,
        metadata: stream.finish()?,
    })
}

/// Safetensors from its facts: offsets relative to the data area, the
/// `__metadata__` pairs as the facts keep them. The format has no alignment
/// field; the physical stream records 0.
fn plan_safetensors(crypto: &Crypto, s: &SafetensorsFacts) -> Result<Plan, FingerprintError> {
    let base = s.data_area.0;
    let mut tensors = Vec::with_capacity(s.tensors.len());
    for t in &s.tensors {
        let len = t
            .end
            .checked_sub(t.start)
            .ok_or_else(|| unsupported("tensor ends before it starts"))?;
        let offset = base
            .checked_add(t.start)
            .ok_or_else(|| unsupported("tensor offset overflows"))?;
        tensors.push(Planned {
            name: t.name.clone(),
            dtype: t.dtype.clone(),
            shape: t.shape.clone(),
            offset,
            len,
        });
    }
    let mut stream = Stream::new(crypto);
    let format = encode::format_name(ModelFormat::Safetensors)?;
    stream.put(&metadata_head(&format, s.metadata.len() as u64)?)?;
    for (key, value) in &s.metadata {
        let mut entry = Vec::with_capacity(key.len().saturating_add(value.len()).saturating_add(8));
        push_v(&mut entry, key.as_bytes())?;
        push_v(&mut entry, value.as_bytes())?;
        stream.put(&entry)?;
    }
    Ok(Plan {
        tensors,
        alignment: 0,
        metadata: stream.finish()?,
    })
}
