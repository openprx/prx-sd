//! Shared types of the PRX-SD detection-quality harness (design P010-H, revision 4).
//!
//! - [`forms`]: the allowed string forms of every `prx-bench*` schema (11.1);
//! - [`canonical`]: the canonical JSON writer (sorted keys, two-space indentation, no floats);
//! - [`manifest`], [`resolved`], [`results`], [`model`], [`baseline`], [`delta`]: the file schemas;
//! - [`sources`]: the fixed schema of the `SOURCES.md` front matter;
//! - [`frame`]: the one length-prefixed stdin frame reader for `key`, `patterns` and `hashes` (15.2).
//!
//! This package holds no archive, decryption or HTTP code (4.3), so every harness binary may depend on it.

pub mod baseline;
pub mod canonical;
pub mod delta;
pub mod enums;
pub mod error;
pub mod forms;
#[cfg(unix)]
pub mod frame;
pub mod manifest;
pub mod model;
pub mod resolved;
pub mod results;
pub mod sources;

pub use error::SchemaError;
