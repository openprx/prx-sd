//! Shared types of the Sylvode SD detection-quality harness (design P010-H, revision 4).
//!
//! - [`forms`]: the allowed string forms of every `prx-bench*` schema (11.1);
//! - [`canonical`]: the canonical JSON writer (sorted keys, two-space indentation, no floats);
//! - [`manifest`], [`resolved`], [`results`], [`model`], [`baseline`], [`delta`], [`rootfs`]: the file schemas;
//! - [`sources`]: the fixed schema of the `SOURCES.md` front matter;
//! - [`pins`], [`aliases`]: the clean pins files and the family alias table the importer and its readers share.
//!
//! This package is data only: no I/O, no archive, decryption or HTTP code (4.3), so every harness binary may
//! depend on it. The stdin frame reader is in `detection-bench-frame`.

pub mod aliases;
pub mod baseline;
pub mod canonical;
pub mod delta;
pub mod enums;
pub mod error;
pub mod forms;
pub mod manifest;
pub mod model;
pub mod pins;
pub mod resolved;
pub mod results;
pub mod rootfs;
pub mod sources;

pub use error::SchemaError;
