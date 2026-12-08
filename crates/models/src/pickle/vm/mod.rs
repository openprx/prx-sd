//! The symbolic pickle VM, ported from `ModelAudit` (`VENDORED.md`).
//!
//! [`state::Scope`] interprets one payload; [`policy::Policy`] holds the
//! allow and deny lists; the other modules are the opcode decoder, the value
//! model, and the expansion, nested-pickle and post-budget analyses.

pub mod expansion;
pub mod nested;
pub mod opcode;
pub mod policy;
pub mod post_budget;
pub mod stack;
pub mod state;
