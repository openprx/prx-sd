//! The shard index `model.safetensors.index.json` against its folder
//! (PM-ST-010): shards the folder lacks, tensors a shard does not hold,
//! tensors in two shards, and shard names that leave the folder.

use std::collections::{BTreeMap, BTreeSet};

use super::header::{self, HeaderError, Item};
use super::{Stop, evidence, name_of};
use crate::budget::{Budget, Limit};
use crate::facts::{CoverageFacts, CoverageGap, ModelFacts, ModelFormat, Profile};
use crate::finding::Analysis;
use crate::repo::Sink;
use crate::source::{ModelSource, ReadDeclaredError, SourceError, read_declared};

/// Largest index read (design 6.6: 16 MiB of sibling context).
const INDEX_MAX: u64 = 16 * 1024 * 1024;
const JSON_FACTOR: u64 = 4;

/// The tensors one shard file holds (from its own analysis).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardTensors {
    pub file: String,
    pub tensors: Vec<String>,
}

/// What the caller knows about the folder; every field is optional and a
/// check that needs a missing one is skipped.
#[derive(Debug, Clone, Default)]
pub struct ShardContext {
    /// Names of the folder's top-level entries.
    pub entries: Option<Vec<String>>,
    /// The tensors of the shards that were analysed.
    pub shards: Option<Vec<ShardTensors>>,
}

/// Whether a shard name would be opened outside the folder.
fn leaves_folder(name: &str) -> bool {
    let n = name.replace('\\', "/");
    n.starts_with('/') || n.split('/').any(|c| c == "..") || n.contains(':') || n.contains('\0')
}

/// Analyses a shard index. A file that is not a JSON object with a
/// `weight_map` object is incomplete, never clean.
pub fn analyse_safetensors_index(
    src: &dyn ModelSource,
    ctx: &ShardContext,
    b: &Budget,
) -> Result<Analysis<ModelFacts>, SourceError> {
    let mut facts = ModelFacts::new(
        ModelFormat::SafetensorsIndex,
        src.len(),
        Profile::Standard,
        CoverageFacts::NotValidated {
            reason: CoverageGap::FormatHasNoView,
        },
    );
    let mut sink = Sink::default();
    let mut incomplete = None;
    match run(src, ctx, b, &mut sink, &mut facts) {
        Ok(()) => {}
        Err(Stop::Limit(l)) => incomplete = Some(l),
        Err(Stop::Source(e)) => return Err(e),
    }
    Ok(Analysis {
        facts,
        findings: sink.findings,
        incomplete,
    })
}

fn run(
    src: &dyn ModelSource,
    ctx: &ShardContext,
    b: &Budget,
    sink: &mut Sink,
    facts: &mut ModelFacts,
) -> Result<(), Stop> {
    let bytes = read_declared(src, b, 0, src.len(), INDEX_MAX).map_err(|e| match e {
        ReadDeclaredError::Source(e) => Stop::from(e),
        ReadDeclaredError::Declared(_) => Stop::Limit(Limit::InputBytes { limit_bytes: INDEX_MAX }),
    })?;
    let _dom = b.alloc(bytes.reserved().saturating_mul(JSON_FACTOR))?;
    let entries = match header::parse(bytes.as_slice(), false) {
        Ok(e) => e,
        Err(HeaderError::Padding { .. } | HeaderError::NotObject | HeaderError::Json) => {
            return Err(Stop::Limit(Limit::unsupported("index is not a JSON object")));
        }
    };
    let Some((_, Item::Map(map))) = entries.0.into_iter().rev().find(|(k, _)| k == "weight_map") else {
        return Err(Stop::Limit(Limit::unsupported("index has no weight_map object")));
    };
    facts.summary.tensor_count = u64::try_from(map.len()).ok();
    let mut weights: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for (tensor, shard) in &map {
        match shard.as_str() {
            Some(s) => {
                weights.entry(tensor.as_str()).or_default().insert(s);
            }
            None => sink.push(
                "PM-ST-010",
                evidence(&name_of(tensor), "weight_map value is not a file name"),
            ),
        }
    }
    for (tensor, shards) in &weights {
        if shards.len() > 1 {
            sink.push(
                "PM-ST-010",
                evidence(&name_of(tensor), "tensor listed in more than one shard"),
            );
        }
    }
    let files: BTreeSet<&str> = weights.values().flatten().copied().collect();
    for f in &files {
        if leaves_folder(f) {
            sink.push(
                "PM-ST-010",
                evidence("weight_map", &format!("shard name leaves the folder: {}", name_of(f))),
            );
        }
    }
    shard_files(ctx, &files, sink);
    shard_tensors(ctx, &weights, sink);
    Ok(())
}

/// Shards the folder lacks.
fn shard_files(ctx: &ShardContext, files: &BTreeSet<&str>, sink: &mut Sink) {
    let Some(entries) = &ctx.entries else {
        return;
    };
    for f in files.iter().filter(|f| !leaves_folder(f)) {
        if !entries.iter().any(|e| e == f) {
            sink.push(
                "PM-ST-010",
                evidence("weight_map", &format!("shard missing from the folder: {}", name_of(f))),
            );
        }
    }
}

/// Tensors a shard does not hold, and tensors held by two shards.
fn shard_tensors(ctx: &ShardContext, weights: &BTreeMap<&str, BTreeSet<&str>>, sink: &mut Sink) {
    let Some(shards) = &ctx.shards else {
        return;
    };
    let held: BTreeMap<&str, BTreeSet<&str>> = shards
        .iter()
        .map(|s| (s.file.as_str(), s.tensors.iter().map(String::as_str).collect()))
        .collect();
    for (tensor, listed) in weights {
        for shard in listed {
            if held.get(shard).is_some_and(|h| !h.contains(tensor)) {
                sink.push(
                    "PM-ST-010",
                    evidence(
                        &name_of(tensor),
                        &format!("shard {} does not hold this tensor", name_of(shard)),
                    ),
                );
            }
        }
    }
    let mut owners: BTreeMap<&str, u32> = BTreeMap::new();
    for h in held.values() {
        for t in h {
            let n = owners.entry(t).or_insert(0);
            *n = n.saturating_add(1);
        }
    }
    for (tensor, n) in owners {
        if n > 1 {
            sink.push(
                "PM-ST-010",
                evidence(&name_of(tensor), "tensor held by more than one shard"),
            );
        }
    }
    // Reverse check (M2 / R4-06 / M5-02): flag tensors physically present in a
    // shard header that are not declared in weight_map so silent extra weights
    // cannot slip past an index-based inspection.
    for (shard, shard_tensors) in &held {
        for tensor in shard_tensors {
            if !weights.contains_key(tensor) {
                sink.push(
                    "PM-ST-010",
                    evidence(
                        &name_of(tensor),
                        &format!("tensor present in shard {} is not listed in weight_map", name_of(shard)),
                    ),
                );
            }
        }
    }
}
