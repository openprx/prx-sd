//! `prx-sd-engine`: the engine contract of Sylvode SD (P010 E0).
//!
//! The traits every engine implements ([`EngineCore`], [`Detector`]), the
//! object it examines ([`ScanObject`]) and the budget it runs under
//! ([`EngineCtx`], [`Limit`]), the result types of a scan ([`result`]), and
//! the pure verdict merge ([`merge`]).
//!
//! The crate depends on no other internal crate except the leaf
//! `prx-sd-safefs` (for the file stamp), and contains no `unsafe` code, so
//! that plugin and model engines can depend on it without pulling in the
//! scan engine.

pub mod annotation;
pub mod budget;
pub mod ctx;
pub mod descriptor;
pub mod id;
pub mod merge;
pub mod object;
pub mod outcome;
pub mod result;

#[cfg(test)]
mod merge_tests;

pub use annotation::{Annotation, TrustClass};
pub use budget::{BudgetLimits, BudgetUsage, ObjectNodeId, SharedBudget};
pub use ctx::{EngineCtx, Limit};
pub use descriptor::{
    Artefact, Claim, Claims, Detector, EngineCore, EngineDescriptor, EngineState, FileKind, Gate, InputMode, Limits,
    Platform,
};
pub use id::{Authority, CostClass, ENGINE_API, EngineId, EngineIdError, EngineKind, Placement};
pub use merge::{EngineNotes, MAX_LISTED_CHILDREN, MergeInputs, MergePolicy, merge};
pub use object::{ObjectIdentity, ObjectReader, PREFIX_LEN, ScanObject, SourceKind};
pub use outcome::{DetectOutcome, EngineError, EngineRun, OutcomeKind, RunStatus};
pub use result::RuleTier;
