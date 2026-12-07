//! Engine identity, kind, placement, cost and authority (P010 E0 contract
//! section 3.1).

use serde::{Deserialize, Serialize};

use crate::result::Severity;

/// Bumped on any breaking change to the traits or the types in this crate.
pub const ENGINE_API: u32 = 1;

/// Longest engine identifier, in bytes.
const MAX_ID_LEN: usize = 48;

/// Stable engine identifier: `[a-z0-9][a-z0-9-]{1,47}`.
///
/// Compiled engines use fixed ids (`"hash"`, `"yara-x"`, `"heuristic"`, ...);
/// WASM plugins appear as `"plugin-<plugin id>"`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct EngineId(Box<str>);

/// Why a string is not an [`EngineId`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EngineIdError {
    /// Shorter than 2 or longer than 48 bytes.
    #[error("engine id must be 2 to 48 characters long, got {len}")]
    Length { len: usize },
    /// A character outside `[a-z0-9-]`, or a leading `-`.
    #[error("engine id must match [a-z0-9][a-z0-9-]*")]
    Character,
}

impl EngineId {
    /// Validate `id` against the pattern.
    pub fn new(id: &str) -> Result<Self, EngineIdError> {
        let len = id.len();
        if !(2..=MAX_ID_LEN).contains(&len) {
            return Err(EngineIdError::Length { len });
        }
        let mut chars = id.chars();
        let first_ok = chars
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
        let rest_ok = chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if first_ok && rest_ok {
            Ok(Self(id.into()))
        } else {
            Err(EngineIdError::Character)
        }
    }

    /// The identifier text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for EngineId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for EngineId {
    type Error = EngineIdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(&value)
    }
}

impl From<EngineId> for String {
    fn from(id: EngineId) -> Self {
        id.0.into()
    }
}

/// The three kinds of engine. A detector emits findings, an extractor emits
/// child objects, a context engine emits annotations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum EngineKind {
    Detector,
    Extractor,
    Context,
}

/// Where an engine may run. `HostOnly`: never inside a scan worker (network
/// access, or state the worker must not hold).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Placement {
    Anywhere,
    HostOnly,
}

/// Rough cost of one run; orders the plan (section 5.1) and decides what the
/// short-circuit may skip (section 5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CostClass {
    Cheap,
    Moderate,
    Expensive,
}

/// Severity ceiling an engine's findings can reach on their own, and whether
/// the engine may only raise (section 6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Authority {
    /// Findings above this severity are lowered to it by the merge and
    /// marked `capped`.
    pub max_severity: Severity,
    /// True for WASM plugins, ML and sandbox behaviour: such findings never
    /// trigger the short-circuit.
    pub raise_only: bool,
}

impl Authority {
    /// An authority with the given ceiling and raise-only flag.
    pub const fn new(max_severity: Severity, raise_only: bool) -> Self {
        Self {
            max_severity,
            raise_only,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_id_pattern() {
        for ok in ["hash", "yara-x", "heuristic", "plugin-foo-bar", "ml-elf", "a1", "0x"] {
            assert_eq!(EngineId::new(ok).map(|id| id.as_str().to_owned()), Ok(ok.to_owned()));
        }
        assert_eq!(EngineId::new("a"), Err(EngineIdError::Length { len: 1 }));
        assert_eq!(EngineId::new(""), Err(EngineIdError::Length { len: 0 }));
        let long = "a".repeat(49);
        assert_eq!(EngineId::new(&long), Err(EngineIdError::Length { len: 49 }));
        assert!(EngineId::new(&"a".repeat(48)).is_ok());
        for bad in ["-ab", "Hash", "yara_x", "yara x", "ab/", "é1"] {
            assert_eq!(EngineId::new(bad), Err(EngineIdError::Character), "{bad}");
        }
    }

    #[test]
    fn engine_id_serde_is_a_validated_string() {
        let id = EngineId::new("yara-x").expect("valid");
        assert_eq!(serde_json::to_string(&id).expect("json"), "\"yara-x\"");
        let back: EngineId = serde_json::from_str("\"yara-x\"").expect("parse");
        assert_eq!(back, id);
        assert!(serde_json::from_str::<EngineId>("\"Bad Id\"").is_err());
    }
}
