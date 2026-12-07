//! Native analysis of AI model files for PRX-SD (plan P011, design MF0).
//!
//! This crate parses model formats without running them: no Python, no
//! unpickler, no template rendering, no deserialiser of a machine-learning
//! framework. Every analysis reads through a bounded [`source::ModelSource`],
//! charges its work to a [`budget::Budget`], and returns facts and findings
//! ([`finding::Analysis`]); exceeding a budget makes the analysis incomplete,
//! never clean.
//!
//! MF1 provides the foundation every format batch builds on:
//!
//! - [`source`]: positional readers ([`source::FdSource`],
//!   [`source::SliceSource`], [`source::WindowSource`]), the page cache, and
//!   the declared-length read that checks a length before allocating;
//! - [`budget`]: time, memory, input, step and depth accounts;
//! - [`facts`]: the shared parsed result of one object;
//! - [`finding`]: rule ids, findings, evidence and sanitisation;
//! - [`catalogue`]: the rule catalogue (`catalogue/rules.toml`) and its invariants;
//! - [`detect`]: identification, polyglot ranking, and the excluded-region
//!   check the view providers run (design 6.2.1).
//!
//! Format batches add one module each: [`gguf`] (MF5). Model identity is
//! [`fingerprint`] (MF9, feature `crypto`, on by default): `prx-fp/1` on the
//! `prx-sd-crypto` content tree, reference manifests and their signatures.
//!
//! The engine adapters (MF11) map these types onto the P010 engine contract;
//! the library itself does not depend on the engine crate.
#![forbid(unsafe_code)]

pub mod budget;
pub mod catalogue;
pub mod detect;
pub mod facts;
pub mod finding;
#[cfg(feature = "crypto")]
pub mod fingerprint;
pub mod gguf;
pub mod source;

#[cfg(test)]
mod testutil;
