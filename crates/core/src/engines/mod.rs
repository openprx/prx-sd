//! The built-in engines of the scan pipeline, in plan order (P010 E1): the
//! hash lookup, the YARA rule tiers and the heuristic score.

mod hash;
mod heuristic;
mod yara;

pub use hash::HashEngine;
pub use heuristic::HeuristicDetector;
pub use yara::YaraXEngine;
#[cfg(test)]
pub(crate) use yara::{disk_elapsed, tier2_started};
