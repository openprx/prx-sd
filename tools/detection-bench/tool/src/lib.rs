//! `prx-bench-tool` library: import, export, host import, validation,
//! baselines, comparison, reports, retention, sweep and leak scan (design
//! P010-H 11, 12, 17). No zip, no aes and no HTTP client (design 4.4).
pub mod baseline;
pub mod compare;
#[cfg(test)]
pub(crate) mod fixtures;
pub mod report;
pub mod runlog;
pub mod waivers;
