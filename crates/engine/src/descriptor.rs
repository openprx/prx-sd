//! Input modes, claims, limits, the engine descriptor and the engine traits
//! (P010 E0 contract sections 3.2 and 3.3).

use serde::{Deserialize, Serialize};

use crate::ctx::EngineCtx;
use crate::id::{Authority, CostClass, ENGINE_API, EngineId, EngineKind, Placement};
use crate::object::ScanObject;
use crate::outcome::DetectOutcome;

/// How an engine reads an object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
#[non_exhaustive]
pub enum InputMode {
    /// A bounded in-memory slice of the whole object; objects above
    /// `max_bytes` make this engine `Incomplete { Size }` without running it.
    Buffer { max_bytes: u64 },
    /// Sequential reads through [`ScanObject::reader`]; any size within the
    /// budget.
    Stream,
    /// Positional reads through [`ScanObject::read_at`]; any size within the
    /// budget.
    RandomAccess,
}

/// What an engine handles. The orchestrator runs an engine on an object only
/// when the object matches at least one claim (or the claim is `All`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "claims", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Claims {
    All,
    Of(Vec<Claim>),
}

/// One claim of an engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Claim {
    /// Objects of this kind.
    FileType { kind: FileKind },
    /// Magic bytes at an offset inside the first 64 KiB (`prefix()`), at
    /// most 32 bytes.
    Magic { offset: u16, bytes: Vec<u8> },
    /// Lower-case file-name suffix, e.g. `".gguf"`; a hint only: used when no
    /// magic matched (`FileKind::Unknown`), never to skip a magic match.
    NameSuffix { suffix: String },
}

/// Longest magic claim, in bytes.
const MAX_MAGIC_LEN: usize = 32;

impl Claims {
    /// Whether an object of `kind`, starting with `prefix` and named `name`
    /// (the base name, if known), is claimed.
    pub fn matches(&self, kind: FileKind, prefix: &[u8], name: Option<&str>) -> bool {
        match self {
            Self::All => true,
            Self::Of(claims) => claims.iter().any(|claim| claim.matches(kind, prefix, name)),
        }
    }
}

impl Claim {
    fn matches(&self, kind: FileKind, prefix: &[u8], name: Option<&str>) -> bool {
        match self {
            Self::FileType { kind: claimed } => *claimed == kind,
            Self::Magic { offset, bytes } => {
                let start = usize::from(*offset);
                !bytes.is_empty()
                    && bytes.len() <= MAX_MAGIC_LEN
                    && start
                        .checked_add(bytes.len())
                        .and_then(|end| prefix.get(start..end))
                        .is_some_and(|window| window == bytes.as_slice())
            }
            Self::NameSuffix { suffix } => {
                kind == FileKind::Unknown && name.is_some_and(|n| n.to_ascii_lowercase().ends_with(suffix.as_str()))
            }
        }
    }
}

/// Object types the orchestrator knows. Extends the core `magic::FileType`
/// and `prx_sd_parsers::FileType`; new variants come with the engines that
/// claim them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum FileKind {
    Pe,
    Elf,
    MachO,
    MachOFat,
    Pdf,
    Zip,
    SevenZip,
    Tar,
    Gzip,
    Xz,
    Bzip2,
    Zstd,
    Cpio,
    OfficeLegacy,
    Ooxml,
    Script,
    Deb,
    Rpm,
    AppImage,
    Xar,
    Udif,
    Gguf,
    Safetensors,
    Pickle,
    Unknown,
}

/// Shared artefacts an engine reads from the object instead of recomputing
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Artefact {
    FileKind,
    Hashes,
    Parsed,
}

/// Operating systems an engine is built for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Platform {
    Linux,
    MacOs,
    Windows,
}

impl Platform {
    /// Every platform.
    pub const ALL: [Self; 3] = [Self::Linux, Self::MacOs, Self::Windows];

    /// The platform this build runs on; `None` on any other system.
    pub const fn current() -> Option<Self> {
        if cfg!(target_os = "linux") {
            Some(Self::Linux)
        } else if cfg!(target_os = "macos") {
            Some(Self::MacOs)
        } else if cfg!(target_os = "windows") {
            Some(Self::Windows)
        } else {
            None
        }
    }
}

/// Per-engine limits. `0` in `max_input_bytes` means "no byte cap" (Stream
/// and `RandomAccess` only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Limits {
    /// Base deadline for one object.
    pub timeout_ms: u64,
    /// Size-proportional allowance per GiB; 0 = none.
    pub per_gib_ms: u64,
    /// Accounted allocations for one object.
    pub memory_bytes: u64,
    /// Bytes the engine may read from one object; 0 = no cap.
    pub max_input_bytes: u64,
}

impl Limits {
    /// Limits with the given values.
    pub const fn new(timeout_ms: u64, per_gib_ms: u64, memory_bytes: u64, max_input_bytes: u64) -> Self {
        Self {
            timeout_ms,
            per_gib_ms,
            memory_bytes,
            max_input_bytes,
        }
    }
}

/// Gate evaluated by the orchestrator before the engine runs (section 5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Gate {
    Always,
    /// Run only when no finding at or above Low exists for this object yet.
    OnlyIfNoFinding,
}

/// The state of a loaded engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
#[non_exhaustive]
pub enum EngineState {
    Ready,
    /// Runs, with reduced coverage.
    Degraded {
        reason: String,
    },
    /// Does not run; the orchestrator records `EngineUnavailable`.
    Failed {
        reason: String,
    },
}

/// What an engine is, what it handles and what it may do.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EngineDescriptor {
    pub id: EngineId,
    pub kind: EngineKind,
    /// [`ENGINE_API`] the engine was built against.
    pub api: u32,
    /// Engine code version.
    pub version: semver::Version,
    pub input: InputMode,
    pub claims: Claims,
    pub needs: Vec<Artefact>,
    pub platforms: Vec<Platform>,
    pub placement: Placement,
    pub cost: CostClass,
    /// Detector only; extractors and context engines: Info, raise-only.
    pub authority: Authority,
    pub default_limits: Limits,
    /// Disabling or losing this engine removes PROTECTED (`hash`, `yara-x`).
    pub mandatory: bool,
    /// Gate evaluated by the orchestrator before the engine runs.
    pub gate: Gate,
}

impl EngineDescriptor {
    /// A descriptor built against this [`ENGINE_API`] that claims every
    /// object, needs no artefact, runs on every platform and anywhere, is not
    /// mandatory and has no gate. The builder methods change those defaults.
    pub fn new(
        id: EngineId,
        kind: EngineKind,
        version: semver::Version,
        input: InputMode,
        cost: CostClass,
        authority: Authority,
        default_limits: Limits,
    ) -> Self {
        Self {
            id,
            kind,
            api: ENGINE_API,
            version,
            input,
            claims: Claims::All,
            needs: Vec::new(),
            platforms: Platform::ALL.to_vec(),
            placement: Placement::Anywhere,
            cost,
            authority,
            default_limits,
            mandatory: false,
            gate: Gate::Always,
        }
    }

    /// Builder: the claims.
    #[must_use]
    pub fn with_claims(mut self, claims: Claims) -> Self {
        self.claims = claims;
        self
    }

    /// Builder: the shared artefacts the engine reads.
    #[must_use]
    pub fn with_needs(mut self, needs: Vec<Artefact>) -> Self {
        self.needs = needs;
        self
    }

    /// Builder: where the engine may run.
    #[must_use]
    pub const fn with_placement(mut self, placement: Placement) -> Self {
        self.placement = placement;
        self
    }

    /// Builder: the gate.
    #[must_use]
    pub const fn with_gate(mut self, gate: Gate) -> Self {
        self.gate = gate;
        self
    }

    /// Builder: mark the engine mandatory.
    #[must_use]
    pub const fn mandatory(mut self) -> Self {
        self.mandatory = true;
        self
    }
}

/// What every engine offers, whatever its kind.
pub trait EngineCore: Send + Sync {
    /// The engine's descriptor.
    fn descriptor(&self) -> &EngineDescriptor;
    /// The engine's current state.
    fn state(&self) -> EngineState;
    /// Rule digest, signature-set version or model hash of the loaded
    /// content; `None` when there is none.
    fn content_version(&self) -> Option<String>;
}

/// An engine that emits findings.
pub trait Detector: EngineCore {
    /// Examine `obj` within the budget of `ctx`.
    fn detect(&self, obj: &ScanObject, ctx: &mut EngineCtx<'_>) -> DetectOutcome;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(claims: Vec<Claim>) -> Claims {
        Claims::Of(claims)
    }

    #[test]
    fn claims_match_kind_magic_and_suffix() {
        assert!(Claims::All.matches(FileKind::Unknown, b"", None));
        let elf = of(vec![Claim::FileType { kind: FileKind::Elf }]);
        assert!(elf.matches(FileKind::Elf, b"\x7fELF", None));
        assert!(!elf.matches(FileKind::Pe, b"MZ", None));

        let gguf = of(vec![Claim::Magic {
            offset: 0,
            bytes: b"GGUF".to_vec(),
        }]);
        assert!(gguf.matches(FileKind::Unknown, b"GGUF\x03\x00", None));
        assert!(!gguf.matches(FileKind::Unknown, b"GGU", None));
        let late = of(vec![Claim::Magic {
            offset: 4,
            bytes: b"ab".to_vec(),
        }]);
        assert!(late.matches(FileKind::Unknown, b"xxxxab", None));
        assert!(!late.matches(FileKind::Unknown, b"xxxxa", None));
        let empty = of(vec![Claim::Magic {
            offset: 0,
            bytes: Vec::new(),
        }]);
        assert!(!empty.matches(FileKind::Unknown, b"anything", None));

        let suffix = of(vec![Claim::NameSuffix {
            suffix: ".gguf".to_owned(),
        }]);
        assert!(suffix.matches(FileKind::Unknown, b"", Some("Model.GGUF")));
        assert!(
            !suffix.matches(FileKind::Elf, b"", Some("model.gguf")),
            "only without a magic match"
        );
        assert!(!suffix.matches(FileKind::Unknown, b"", None));
    }

    #[test]
    fn descriptor_defaults_and_builders() {
        let id = EngineId::new("test-engine").expect("id");
        let d = EngineDescriptor::new(
            id,
            EngineKind::Detector,
            semver::Version::new(1, 0, 0),
            InputMode::Stream,
            CostClass::Cheap,
            Authority::new(crate::result::Severity::Critical, false),
            Limits::new(1, 0, 1, 0),
        );
        assert_eq!(d.api, ENGINE_API);
        assert_eq!(d.claims, Claims::All);
        assert_eq!(d.platforms, Platform::ALL.to_vec());
        assert!(!d.mandatory);
        assert_eq!(d.gate, Gate::Always);
        let d = d.mandatory().with_gate(Gate::OnlyIfNoFinding);
        assert!(d.mandatory);
        assert_eq!(d.gate, Gate::OnlyIfNoFinding);
    }
}
