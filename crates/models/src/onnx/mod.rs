//! ONNX analysis (plan P011 MF7, design 5.2 and 6.6): the parser behind the
//! `model-onnx` engine.
//!
//! An own protobuf wire walker ([`wire`]) reads `ModelProto`: the opset
//! imports, `metadata_props`, every node's `op_type` and domain (in graphs,
//! subgraphs and local functions), and each tensor's `external_data` entries.
//! `TensorProto.raw_data` and every other bulk field are skipped by length, so
//! a multi-gigabyte model is never held in memory; the extents of the
//! `raw_data` payloads are kept for the view provider. Nothing is generated
//! from `proto/onnx.proto` at build time; the file is vendored as the
//! reference for the field numbers the walker uses.
//!
//! The model directory enters through [`DirContext`], built from E0 context or,
//! on Unix, from a descriptor with [`DirContext::read`]. A check that needs it
//! and did not get it is listed in `context_checks_skipped`.

mod dir;
#[cfg(test)]
mod tests;
mod wire;

use std::collections::BTreeSet;

pub use dir::{DirContext, DirEntry, DirEntryKind};

use crate::budget::{Budget, Limit};
use crate::facts::{CoverageFacts, CoverageGap, FormatFacts, ModelFacts, ModelFormat, OnnxFacts, Profile};
use crate::finding::{Analysis, Evidence, LengthCap, sanitise};
use crate::repo::Sink;
use crate::safetensors::command_pattern;
use crate::source::{ModelSource, SourceError};
use wire::{Collected, Stop, Walker};

const MIB: u64 = 1024 * 1024;
/// The view (every byte but the `raw_data` payloads) is complete only up to this size.
const VIEW_CAP: u64 = 64 * MIB;

/// Operator domains that need no native library.
const STANDARD_DOMAINS: [&str; 4] = ["", "ai.onnx", "ai.onnx.ml", "ai.onnx.preview.training"];
/// Contrib operators ONNX Runtime's optimiser emits in public exports
/// (`ModelAudit` low-noise list): exempt from PM-ONNX-003.
const COMMON_CONTRIB: [(&str, &str); 2] = [
    ("com.microsoft", "FastGelu"),
    ("com.microsoft", "SkipLayerNormalization"),
];

/// Analyses an ONNX object.
///
/// Budget refusals and malformed nesting make the result incomplete with the
/// facts and findings so far; an i/o error or a changed source is the error.
pub fn analyse_onnx(src: &dyn ModelSource, b: &Budget, ctx: &DirContext) -> Result<Analysis<ModelFacts>, SourceError> {
    let mut facts = ModelFacts::new(
        ModelFormat::Onnx,
        src.len(),
        Profile::Standard,
        CoverageFacts::NotValidated {
            reason: CoverageGap::StructureInvalid,
        },
    );
    let mut walker = match Walker::new(src, b) {
        Ok(w) => w,
        Err(l) => {
            facts.coverage = CoverageFacts::NotValidated {
                reason: CoverageGap::AnalysisLimit,
            };
            return Ok(Analysis {
                facts,
                findings: Vec::new(),
                incomplete: Some(l),
            });
        }
    };
    let mut incomplete = None;
    let mut gap = None;
    match walker.run() {
        Ok(()) => {}
        Err(Stop::Limit(l)) => {
            gap = Some(CoverageGap::AnalysisLimit);
            incomplete = Some(l);
        }
        Err(Stop::Malformed(why)) => {
            gap = Some(CoverageGap::StructureInvalid);
            incomplete = Some(Limit::unsupported(why));
        }
        Err(Stop::Source(e)) => return Err(e),
    }
    let c = std::mem::take(&mut walker.c);
    let mut sink = Sink::default();
    let mut skipped = BTreeSet::new();
    rules(&c, ctx, &mut sink, &mut skipped);
    if c.truncated {
        gap.get_or_insert(CoverageGap::AnalysisLimit);
        facts.truncated = true;
    }
    facts.coverage = coverage(&c, gap, src.len());
    facts.summary.tensor_count = None;
    facts.detail = FormatFacts::Onnx(onnx_facts(c, skipped));
    Ok(Analysis {
        facts,
        findings: sink.findings,
        incomplete,
    })
}

fn onnx_facts(c: Collected, skipped: BTreeSet<&'static str>) -> OnnxFacts {
    let Collected {
        ir_version,
        opsets,
        nodes,
        external,
        props,
        raw,
        raw_count,
        max_depth,
        ..
    } = c;
    let cap = |s: &str| sanitise(s, LengthCap::Bytes(256));
    OnnxFacts {
        ir_version,
        opsets: opsets.into_iter().map(|(d, v)| (cap(&d), v)).collect(),
        op_types: nodes.into_iter().map(|((d, o), n)| (cap(&d), cap(&o), n)).collect(),
        external_data: external.into_iter().map(|r| cap(&r.location)).collect(),
        metadata_props: props
            .into_iter()
            .map(|(k, v)| (cap(&k), sanitise(&v, LengthCap::Bytes(4096))))
            .collect(),
        raw_data_ranges: raw_count,
        max_depth,
        raw_data: raw,
        context_checks_skipped: skipped.into_iter().map(str::to_owned).collect(),
    }
}

/// The view is every byte but the `raw_data` payloads.
fn coverage(c: &Collected, gap: Option<CoverageGap>, size: u64) -> CoverageFacts {
    if let Some(reason) = gap {
        return CoverageFacts::NotValidated { reason };
    }
    let mut view = Vec::with_capacity(c.raw.len().saturating_add(1));
    let mut cursor = 0u64;
    let mut raw_bytes = 0u64;
    for &(start, len) in &c.raw {
        if start > cursor {
            view.push((cursor, start - cursor));
        }
        cursor = start.saturating_add(len);
        raw_bytes = raw_bytes.saturating_add(len);
    }
    if size > cursor {
        view.push((cursor, size - cursor));
    }
    let view_bytes: u64 = view.iter().map(|(_, l)| *l).sum();
    if view_bytes > VIEW_CAP {
        return CoverageFacts::NotValidated {
            reason: CoverageGap::HeaderOverViewCap,
        };
    }
    CoverageFacts::Validated {
        tensor_bytes: raw_bytes,
        view,
        delegated: Vec::new(),
    }
}

/// `PyFunc`, `PythonOp` and kin, case-insensitively, with an optional `V<n>` suffix.
fn is_python_op(op: &str) -> bool {
    let lower = op.to_ascii_lowercase();
    let base = lower
        .rsplit_once('v')
        .filter(|(_, d)| !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit()));
    let name = base.map_or(lower.as_str(), |(b, _)| b);
    matches!(
        name,
        "pyop" | "pyfunc" | "pyfuncstateless" | "eagerpyfunc" | "python" | "pythonop"
    )
}

fn evidence(key: &str, text: &str) -> Evidence {
    Evidence::default().with_key(key).with_excerpt(text.as_bytes())
}

fn rules(c: &Collected, ctx: &DirContext, sink: &mut Sink, skipped: &mut BTreeSet<&'static str>) {
    let shown = |s: &str| sanitise(s, LengthCap::Bytes(256));
    let mut domains: BTreeSet<&str> = BTreeSet::new();
    for (domain, op) in c.nodes.keys() {
        if is_python_op(op) {
            sink.push(
                "PM-ONNX-002",
                evidence(&shown(op), &format!("domain {}", shown(domain))),
            );
        }
        let common = COMMON_CONTRIB.contains(&(domain.as_str(), op.as_str()));
        if !STANDARD_DOMAINS.contains(&domain.as_str()) && !c.function_domains.contains(domain) && !common {
            domains.insert(domain);
        }
    }
    for d in domains {
        sink.push("PM-ONNX-003", evidence("domain", &shown(d)));
    }
    for (k, v) in &c.props {
        if let Some(p) = command_pattern(v) {
            sink.push(
                "PM-ONNX-004",
                evidence(&shown(k), &format!("command or download pattern: {p}")),
            );
        }
    }
    for r in &c.external {
        for (rule, text) in dir::judge(r, ctx, skipped) {
            sink.push(rule, evidence(&shown(&r.location), &text));
        }
    }
}
