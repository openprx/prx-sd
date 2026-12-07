//! Pickle analysis (plan P011 batch MF2, design MF0 5.2).
//!
//! [`analyse_pickle`] runs the symbolic VM of [`vm`] over a pickle payload:
//! every stream, every global, every call site, nested pickles in literals,
//! expansion shapes and frame or protocol tampering. Nothing is unpickled,
//! imported or called. [`analyse_npy`] reads a `.npy` header and hands object
//! arrays to the same VM.
//!
//! A cap reached anywhere (opcodes, stack, memo, nested depth or size, memory,
//! time, input bytes) sets [`Analysis::incomplete`]; findings made before it
//! are kept, and a budget stop is never reported as clean.

mod npy;
mod vm;

#[cfg(test)]
mod tests;

pub use npy::analyse_npy;

use crate::budget::{Budget, Limit};
use crate::facts::{CoverageFacts, CoverageGap, FormatFacts, GlobalRef, ModelFacts, ModelFormat, PickleFacts, Profile};
use crate::finding::Analysis;
use crate::source::{ModelSource, ReadDeclaredError, SourceError, read_declared};
use vm::policy::{Policy, Use};
use vm::state::Scope;

/// Largest pickle payload read into memory (design 4.4: inflated bytes per pickle member).
pub const MAX_PICKLE_BYTES: u64 = 256 * 1024 * 1024;
/// Globals kept in [`PickleFacts::globals`]; more set [`ModelFacts::truncated`].
pub const MAX_FACT_GLOBALS: usize = 10_000;
/// Pickles of the legacy `PyTorch` layout: magic, protocol, system info, object, storage keys.
const LEGACY_STREAMS: u32 = 5;

/// Where the pickle came from; selects layout expectations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PickleOrigin {
    /// A plain pickle file.
    Raw,
    /// A pickle member of an archive (`data.pkl` of a `PyTorch` zip, joblib).
    Archive,
    /// A legacy (pre-zip) `PyTorch` file: five pickles, the first of which
    /// must be the magic number (PM-PKL-041), then raw storage bytes.
    LegacyPytorchMagic,
    /// The data of a `.npy` object array.
    NumpyObjectArray,
}

/// Options of one pickle analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PickleContext {
    pub profile: Profile,
    pub origin: PickleOrigin,
}

impl PickleContext {
    pub const fn new(profile: Profile, origin: PickleOrigin) -> Self {
        Self { profile, origin }
    }
}

/// The limit a failed read stands for.
fn read_limit(e: ReadDeclaredError) -> Limit {
    match e {
        ReadDeclaredError::Source(SourceError::Limit(l)) => l,
        ReadDeclaredError::Source(_) => Limit::unsupported("pickle payload could not be read"),
        ReadDeclaredError::Declared(_) => Limit::unsupported("pickle payload length is invalid"),
    }
}

/// Analyses the pickle that fills `src`.
pub fn analyse_pickle(src: &dyn ModelSource, b: &Budget, ctx: PickleContext) -> Analysis<ModelFacts> {
    let size = src.len();
    let mut facts = ModelFacts::new(
        ModelFormat::Pickle,
        size,
        ctx.profile,
        CoverageFacts::NotValidated {
            reason: CoverageGap::FormatHasNoView,
        },
    );
    let want = size.min(MAX_PICKLE_BYTES);
    let payload = match read_declared(src, b, 0, want, MAX_PICKLE_BYTES) {
        Ok(p) => p,
        Err(e) => {
            facts.detail = FormatFacts::Pickle(empty_facts());
            return Analysis {
                facts,
                findings: Vec::new(),
                incomplete: Some(read_limit(e)),
            };
        }
    };
    let policy = match Policy::compiled() {
        Ok(p) => p,
        Err(limit) => {
            facts.detail = FormatFacts::Pickle(empty_facts());
            return Analysis {
                facts,
                findings: Vec::new(),
                incomplete: Some(limit),
            };
        }
    };
    let cut = size > MAX_PICKLE_BYTES;
    let scope = run_scope(payload.as_slice(), b, policy, ctx.origin, 0, cut);
    drop(payload);
    let mut analysis = into_analysis(scope, policy, facts);
    if cut && analysis.incomplete.is_none() {
        analysis.incomplete = Some(Limit::InputBytes {
            limit_bytes: MAX_PICKLE_BYTES,
        });
    }
    analysis
}

/// Runs the VM over `payload`, whose first byte is at `base` in the analysed object.
fn run_scope<'b>(
    payload: &[u8],
    b: &'b Budget,
    policy: &'static Policy,
    origin: PickleOrigin,
    base: u64,
    cut: bool,
) -> Scope<'b> {
    let mut scope = Scope::new(b, policy, 0, base);
    let legacy = origin == PickleOrigin::LegacyPytorchMagic;
    scope.run(payload, legacy, cut, legacy.then_some(LEGACY_STREAMS));
    scope.finish();
    scope
}

const fn empty_facts() -> PickleFacts {
    PickleFacts {
        protocol: None,
        streams: 0,
        globals: Vec::new(),
        persistent_ids: Vec::new(),
        opcodes: 0,
        broken_tail: false,
    }
}

/// Facts, findings and limit of a finished scope.
fn into_analysis(scope: Scope<'_>, policy: &Policy, mut facts: ModelFacts) -> Analysis<ModelFacts> {
    let mut globals = Vec::with_capacity(scope.globals.len().min(MAX_FACT_GLOBALS));
    for g in scope.globals.iter().take(MAX_FACT_GLOBALS) {
        globals.push(GlobalRef {
            module: g.module.clone(),
            name: g.name.clone(),
            called: g.max_use == Use::Call,
            allowlisted: policy.allowed(&g.module, &g.name, g.max_use),
            denylisted: policy.denied(&g.module, &g.name),
            offset: g.offset,
        });
    }
    facts.truncated = scope.truncated || scope.globals.len() > MAX_FACT_GLOBALS;
    facts.detail = FormatFacts::Pickle(PickleFacts {
        protocol: scope.protocol,
        streams: scope.streams,
        globals,
        persistent_ids: scope.persistent_ids,
        opcodes: scope.opcodes,
        broken_tail: scope.broken_tail,
    });
    Analysis {
        facts,
        findings: scope.findings.into_list(),
        incomplete: scope.limit,
    }
}
