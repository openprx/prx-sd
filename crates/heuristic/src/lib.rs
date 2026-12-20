//! # prx-sd-heuristic
//!
//! Heuristic / static analysis engine for antivirus detection. Analyses binary
//! structure, entropy, import tables, packer signatures, and other indicators
//! to produce a composite threat score without relying on hash or signature
//! databases.

pub mod ab_eval;
pub mod entropy;
pub mod ml_behavior;
pub mod ml_features;
pub mod ml_model;
pub mod packer;
pub mod scoring;
pub mod suspicious_api;

use serde::{Deserialize, Serialize};
use tracing::{debug, trace};

use prx_sd_parsers::ParsedFile;

use crate::entropy::shannon_entropy;
use crate::packer::{check_entry_point_anomaly, detect_packer};
use crate::scoring::aggregate_score;
use crate::suspicious_api::{ApiCategory, check_suspicious_imports};

// ─── Public types ────────────────────────────────────────────────────────────

/// A single heuristic observation about a file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Finding {
    /// Overall file entropy exceeds the suspicion threshold (typically >7.2).
    HighEntropy(f64),
    /// A named PE section has suspiciously high entropy, suggesting packing or
    /// encryption.
    PackedSection { name: String, entropy: f64 },
    /// A suspicious API or string was found in a PE or ELF file (Mach-O files report
    /// [`Finding::MachOImport`] and [`Finding::MachOString`] instead).
    SuspiciousApi(String),
    /// The PE timestamp is zero (often zeroed by malware authors).
    ZeroTimestamp,
    /// Anti-debugging API imports were detected.
    AntiDebug,
    /// The binary appears to contain self-modifying code (writable + executable
    /// section attributes combined with high entropy).
    SelfModifying,
    /// UPX packer specifically detected (subset of `PackerDetected` kept for
    /// backwards compatibility / granularity).
    UPXPacked,
    /// Unusually high number of imports (may indicate API-hashing unpacker stub).
    HighImportCount,
    /// A section with a suspicious name was found (e.g. non-standard, packer-like).
    SuspiciousSection(String),
    /// A code section (`IMAGE_SCN_CNT_CODE` or `IMAGE_SCN_MEM_EXECUTE`) is also
    /// writable (`IMAGE_SCN_MEM_WRITE`), which is abnormal for legitimate software.
    WritableCodeSection,
    /// The PE has zero imports, suggesting manual API resolution or packing.
    NoImports,
    /// A resource anomaly was detected (e.g. suspiciously large resource, or
    /// resource with high entropy).
    ResourceAnomaly(String),
    /// A known packer was detected by name.
    PackerDetected(String),
    /// Office document contains VBA macros.
    OfficeMacros,
    /// Office VBA macro with auto-execution trigger (e.g. `AutoOpen`).
    OfficeAutoExecMacro(String),
    /// Office VBA macro contains shell execution calls.
    OfficeShellExecution,
    /// Office VBA macro contains network access calls.
    OfficeNetworkAccess,
    /// Office document contains DDE (Dynamic Data Exchange).
    OfficeDde,
    /// Office VBA macro shows obfuscation patterns.
    OfficeObfuscation(u32),
    /// Office macro aggregate threat score.
    OfficeMacroThreatScore(u32),
    /// PDF contains embedded JavaScript.
    PdfJavaScript,
    /// PDF contains a Launch/SubmitForm/ImportData action.
    PdfLaunchAction,
    /// PDF auto-executes JavaScript via `OpenAction`.
    PdfAutoExecJavaScript,
    /// A known CVE exploit pattern was detected in a PDF.
    PdfCvePattern(String),
    /// PDF threat score from exploit analysis.
    PdfThreatScore(u32),
    /// The parser stopped at a safety limit or could not read part of the file's
    /// structure, so the other checks saw only part of it (the value names the format).
    /// Weighted at the Suspicious floor so a partial parse never reads as Clean, and
    /// never Malicious on its own. The P010 E1 port maps this finding to the
    /// `Incomplete` verdict.
    StructureTruncated(String),
    /// A listed Mach-O import (the symbol as imported, e.g. `_OBJC_CLASS_$_NSTask`).
    /// Reported evidence with weight 0; behaviour is scored by [`Finding::MachOBehaviour`].
    MachOImport { symbol: String, category: MachOCategory },
    /// A listed byte string found in a Mach-O file. Reported evidence with weight 0.
    MachOString { text: String, category: MachOCategory },
    /// The strongest behaviour shape a Mach-O file matched (P010 D-4); weighs `points`.
    MachOBehaviour { shape: MachOShape, points: u32 },
}

/// The behaviour category of a listed Mach-O import or string (P010 D-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MachOCategory {
    /// Loading code at run time (`dlopen`).
    CodeLoading,
    /// Running other programs (`NSTask`, `system`, `popen`, `osascript`).
    ProcessExecution,
    /// Injecting libraries into other processes (`DYLD_INSERT_LIBRARIES`).
    Injection,
    /// Writing or managing launchd jobs (`LaunchAgents`, `LaunchDaemons`).
    Persistence,
    /// Anti-debugging (`ptrace`).
    AntiDebug,
    /// `IOKit` hardware lookups (fingerprinting, VM detection).
    Fingerprinting,
    /// Keychain access (`SecKeychainCopyDefault`).
    CredentialAccess,
    /// Removing the quarantine attribute (`com.apple.quarantine`, `xattr -d`).
    QuarantineRemoval,
    /// Screen or camera capture.
    Surveillance,
    /// A command line used by attackers (`security find-generic-pass`,
    /// `spctl --master-disable`).
    AttackCommand,
    /// A listed indicator without a category row. No rule reads it.
    Unclassified,
}

impl std::fmt::Display for MachOCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::CodeLoading => "code loading",
            Self::ProcessExecution => "process execution",
            Self::Injection => "dylib injection",
            Self::Persistence => "persistence",
            Self::AntiDebug => "anti-debugging",
            Self::Fingerprinting => "hardware fingerprinting",
            Self::CredentialAccess => "credential access",
            Self::QuarantineRemoval => "quarantine removal",
            Self::Surveillance => "surveillance",
            Self::AttackCommand => "attack command",
            Self::Unclassified => "unclassified",
        })
    }
}

/// A Mach-O behaviour shape: a combination of categories scored once (P010 D-4, rows R1
/// to R6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MachOShape {
    /// R1: an attack command line.
    AttackCommand,
    /// R2: persistence with process execution, surveillance or credential access.
    PersistenceWithAction,
    /// R3: dylib injection with persistence.
    InjectionWithPersistence,
    /// R4: quarantine removal with process execution.
    QuarantineRemovalWithExecution,
    /// R5: anti-debugging or injection in an obfuscated file.
    EvasionWithObfuscation,
    /// R6: a capability next to packer structure.
    CapabilityUnderPackerStructure,
}

impl std::fmt::Display for MachOShape {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::AttackCommand => "attack command",
            Self::PersistenceWithAction => "persistence with execution, surveillance or credential access",
            Self::InjectionWithPersistence => "dylib injection with persistence",
            Self::QuarantineRemovalWithExecution => "quarantine removal with process execution",
            Self::EvasionWithObfuscation => "anti-debugging or injection with obfuscation",
            Self::CapabilityUnderPackerStructure => "capability under packer structure",
        })
    }
}

impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HighEntropy(e) => write!(f, "High overall entropy: {e:.2}"),
            Self::PackedSection { name, entropy } => {
                write!(f, "Packed section '{name}' (entropy {entropy:.2})")
            }
            Self::SuspiciousApi(api) => write!(f, "Suspicious API import: {api}"),
            Self::ZeroTimestamp => write!(f, "PE timestamp is zero"),
            Self::AntiDebug => write!(f, "Anti-debug API imports detected"),
            Self::SelfModifying => write!(f, "Self-modifying code indicators"),
            Self::UPXPacked => write!(f, "UPX packer detected"),
            Self::HighImportCount => write!(f, "Unusually high import count"),
            Self::SuspiciousSection(name) => write!(f, "Suspicious section: {name}"),
            Self::WritableCodeSection => write!(f, "Writable code section (W+X)"),
            Self::NoImports => write!(f, "No imports found"),
            Self::ResourceAnomaly(desc) => write!(f, "Resource anomaly: {desc}"),
            Self::PackerDetected(name) => write!(f, "Packer detected: {name}"),
            Self::OfficeMacros => write!(f, "Office document contains VBA macros"),
            Self::OfficeAutoExecMacro(name) => {
                write!(f, "Office auto-exec macro: {name}")
            }
            Self::OfficeShellExecution => {
                write!(f, "Office macro contains shell execution")
            }
            Self::OfficeNetworkAccess => {
                write!(f, "Office macro contains network access")
            }
            Self::OfficeDde => write!(f, "Office document contains DDE"),
            Self::OfficeObfuscation(score) => {
                write!(f, "Office macro obfuscation (score: {score})")
            }
            Self::OfficeMacroThreatScore(s) => {
                write!(f, "Office macro threat score: {s}")
            }
            Self::PdfJavaScript => write!(f, "PDF contains JavaScript"),
            Self::PdfLaunchAction => write!(f, "PDF contains Launch action"),
            Self::PdfAutoExecJavaScript => {
                write!(f, "PDF auto-executes JavaScript")
            }
            Self::PdfCvePattern(cve) => write!(f, "PDF CVE pattern: {cve}"),
            Self::PdfThreatScore(s) => write!(f, "PDF threat score: {s}"),
            Self::StructureTruncated(format) => {
                write!(f, "{format} structure truncated or malformed")
            }
            Self::MachOImport { symbol, category } => write!(f, "Mach-O import ({category}): {symbol}"),
            Self::MachOString { text, category } => write!(f, "Mach-O string ({category}): {text}"),
            Self::MachOBehaviour { shape, .. } => write!(f, "Mach-O behaviour: {shape}"),
        }
    }
}

/// Threat severity derived from the aggregate heuristic score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ThreatLevel {
    /// Score < 30: no significant indicators.
    Clean,
    /// Score 30..=59: suspicious but not conclusive.
    Suspicious,
    /// Score >= 60: strong malicious indicators.
    Malicious,
}

impl ThreatLevel {
    /// Map a numeric heuristic score to a threat level.
    ///
    /// * `0..=29`  -> `Clean`
    /// * `30..=59` -> `Suspicious`
    /// * `60..`    -> `Malicious`
    pub const fn from_score(score: u32) -> Self {
        match score {
            0..=29 => Self::Clean,
            30..=59 => Self::Suspicious,
            _ => Self::Malicious,
        }
    }
}

impl std::fmt::Display for ThreatLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Clean => write!(f, "Clean"),
            Self::Suspicious => write!(f, "Suspicious"),
            Self::Malicious => write!(f, "Malicious"),
        }
    }
}

/// The complete result of running heuristic analysis on a file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeuristicResult {
    /// Aggregate score in the range 0..=100.
    pub score: u32,
    /// Threat classification derived from `score`.
    pub threat_level: ThreatLevel,
    /// Individual findings that contributed to the score.
    pub findings: Vec<Finding>,
}

// ─── Mach-O scoring policy ───────────────────────────────────────────────────

/// A Mach-O section with entropy at or above this value is packed-grade. It sits 0.25
/// above the highest legitimate code section measured on macOS (SIMD-heavy codecs reach
/// 7.25) and below the entropy of random data of any size above 512 bytes.
const MACHO_PACKED_ENTROPY: f64 = 7.5;
/// A packed-grade section must also be larger than this many bytes.
const MACHO_PACKED_MIN_SIZE: u64 = 512;
/// Sections below this entropy (zero fill, padding, ranges the parser could not read and
/// reports as 0.0) are left out of the bytes a packed-grade section is measured against,
/// so padding cannot dilute a packed slice.
const MACHO_PADDING_ENTROPY: f64 = 1.0;

/// The category of each entry of [`prx_sd_parsers::macho::SUSPICIOUS_IMPORTS`] (P010 D-4).
const MACHO_IMPORT_CATEGORIES: &[(&str, MachOCategory)] = &[
    ("dlopen", MachOCategory::CodeLoading),
    ("NSTask", MachOCategory::ProcessExecution),
    ("system", MachOCategory::ProcessExecution),
    ("popen", MachOCategory::ProcessExecution),
    ("ptrace", MachOCategory::AntiDebug),
    ("IOServiceGetMatchingService", MachOCategory::Fingerprinting),
    ("SecKeychainCopyDefault", MachOCategory::CredentialAccess),
];

/// Byte strings searched for in the whole of a Mach-O file, with their category.
const MACHO_STRING_CATEGORIES: &[(&[u8], MachOCategory)] = &[
    (b"osascript", MachOCategory::ProcessExecution),
    (b"DYLD_INSERT_LIBRARIES", MachOCategory::Injection),
    (b"LaunchAgents", MachOCategory::Persistence),
    (b"LaunchDaemons", MachOCategory::Persistence),
    (b"security find-generic-pass", MachOCategory::AttackCommand),
    (b"spctl --master-disable", MachOCategory::AttackCommand),
    (b"com.apple.quarantine", MachOCategory::QuarantineRemoval),
    (b"xattr -d", MachOCategory::QuarantineRemoval),
    (b"screencapture", MachOCategory::Surveillance),
    (b"AVCaptureSession", MachOCategory::Surveillance),
    (b"CGWindowListCreateImage", MachOCategory::Surveillance),
];

// Behaviour points per shape (P010 D-4 interim values, before the H2 detection numbers).
// R6 must stay at most 34, or a packed section plus R6 alone reaches Malicious.
const MACHO_ATTACK_COMMAND_POINTS: u32 = 40;
const MACHO_PERSISTENCE_WITH_ACTION_POINTS: u32 = 40;
const MACHO_INJECTION_WITH_PERSISTENCE_POINTS: u32 = 40;
const MACHO_QUARANTINE_REMOVAL_WITH_EXECUTION_POINTS: u32 = 40;
const MACHO_EVASION_WITH_OBFUSCATION_POINTS: u32 = 30;
const MACHO_CAPABILITY_UNDER_PACKER_STRUCTURE_POINTS: u32 = 20;

/// The highest score of a Mach-O file without packer structure (no `PackedSection`,
/// `WritableCodeSection` or `NoImports`): import and string evidence alone is never
/// Malicious (P010 D-4, W-5).
const MACHO_UNCORROBORATED_MAX: u32 = 59;

/// The category of a [`prx_sd_parsers::macho::SUSPICIOUS_IMPORTS`] entry.
fn macho_import_category(entry: &str) -> MachOCategory {
    MACHO_IMPORT_CATEGORIES
        .iter()
        .find(|(name, _)| *name == entry)
        .map_or(MachOCategory::Unclassified, |(_, category)| *category)
}

/// A packer-structure finding of a Mach-O file.
const fn is_macho_structure(finding: &Finding) -> bool {
    matches!(
        finding,
        Finding::PackedSection { .. } | Finding::WritableCodeSection | Finding::NoImports
    )
}

/// The strongest behaviour shape matched by a Mach-O file with the indicator
/// `categories`, and its points (P010 D-4, rows R1 to R6). Rows are never added; a tie
/// goes to the lowest row.
fn macho_behaviour(
    categories: &[MachOCategory],
    structure: bool,
    obfuscated: bool,
    executable: bool,
) -> Option<(MachOShape, u32)> {
    use MachOCategory as C;

    let has = |category: MachOCategory| categories.contains(&category);
    let capability = categories
        .iter()
        .any(|category| !matches!(category, C::CodeLoading | C::Unclassified));
    let rows = [
        (
            MachOShape::AttackCommand,
            MACHO_ATTACK_COMMAND_POINTS,
            has(C::AttackCommand),
        ),
        (
            MachOShape::PersistenceWithAction,
            MACHO_PERSISTENCE_WITH_ACTION_POINTS,
            has(C::Persistence) && (has(C::ProcessExecution) || has(C::Surveillance) || has(C::CredentialAccess)),
        ),
        (
            MachOShape::InjectionWithPersistence,
            MACHO_INJECTION_WITH_PERSISTENCE_POINTS,
            has(C::Injection) && has(C::Persistence),
        ),
        (
            MachOShape::QuarantineRemovalWithExecution,
            MACHO_QUARANTINE_REMOVAL_WITH_EXECUTION_POINTS,
            has(C::QuarantineRemoval) && has(C::ProcessExecution),
        ),
        (
            MachOShape::EvasionWithObfuscation,
            MACHO_EVASION_WITH_OBFUSCATION_POINTS,
            obfuscated && (has(C::AntiDebug) || has(C::Injection)),
        ),
        (
            MachOShape::CapabilityUnderPackerStructure,
            MACHO_CAPABILITY_UNDER_PACKER_STRUCTURE_POINTS,
            structure && (capability || (has(C::CodeLoading) && executable)),
        ),
    ];
    rows.into_iter()
        .filter(|&(_, points, matched)| matched && points > 0)
        .fold(None, |best, (shape, points, _)| match best {
            Some((_, best_points)) if best_points >= points => best,
            _ => Some((shape, points)),
        })
}

/// One measured part of a Mach-O slice: a section, or an extent (MS-8).
#[derive(Debug, Clone, Copy)]
struct MachOUnit<'a> {
    name: &'a str,
    bytes: u64,
    entropy: f64,
    /// A section (or a section extent), not a run of bytes no section owns.
    in_section: bool,
}

impl<'a> MachOUnit<'a> {
    fn from_extent(extent: &'a prx_sd_parsers::macho::MachOExtent) -> Self {
        Self {
            name: &extent.name,
            bytes: extent.bytes,
            entropy: extent.entropy,
            in_section: extent.section.is_some(),
        }
    }
}

/// The units a slice is measured in: its extents, or, when it has none (hand-built
/// values and data from before MS-8), its sections whose entropy was computed.
fn macho_slice_units<'a>(
    macho: &'a prx_sd_parsers::macho::MachOInfo,
    slice: &'a prx_sd_parsers::macho::MachOSlice,
    skipped: &std::collections::HashSet<usize>,
) -> Vec<MachOUnit<'a>> {
    if slice.extents.is_empty() {
        let end = slice.first_section.saturating_add(slice.section_count);
        macho
            .sections
            .iter()
            .enumerate()
            .take(end)
            .skip(slice.first_section)
            .filter(|(index, _)| !skipped.contains(index))
            .map(|(_, section)| MachOUnit {
                name: &section.name,
                bytes: section.raw_size,
                entropy: section.entropy,
                in_section: true,
            })
            .collect()
    } else {
        slice.extents.iter().map(MachOUnit::from_extent).collect()
    }
}

/// The packed-grade units of one group (a slice, or a fat file's remainder) that may
/// score: all of them when packed-grade bytes make up at least half of the group's
/// measured bytes (units below [`MACHO_PADDING_ENTROPY`] are not measured), else, when
/// the group is `structural`, its packed-grade sections, else none.
fn macho_qualifying_units<'a>(units: &[MachOUnit<'a>], structural: bool, group: &str) -> Vec<MachOUnit<'a>> {
    let mut measured: u64 = 0;
    let mut packed_bytes: u64 = 0;
    let mut packed: Vec<MachOUnit<'a>> = Vec::new();
    for unit in units {
        if unit.entropy >= MACHO_PADDING_ENTROPY {
            measured = measured.saturating_add(unit.bytes);
        }
        if unit.entropy >= MACHO_PACKED_ENTROPY && unit.bytes > MACHO_PACKED_MIN_SIZE {
            packed_bytes = packed_bytes.saturating_add(unit.bytes);
            packed.push(*unit);
        }
    }
    if packed.is_empty() {
        return packed;
    }
    let dominant = packed_bytes.saturating_mul(2) >= measured;
    if dominant {
        return packed;
    }
    if structural {
        packed.retain(|unit| unit.in_section);
        if !packed.is_empty() {
            return packed;
        }
    }
    debug!(
        group,
        packed_bytes, measured, "packed-grade Mach-O bytes in a group they do not dominate; not scored"
    );
    Vec::new()
}

// ─── Engine ──────────────────────────────────────────────────────────────────

/// The heuristic analysis engine.
///
/// Holds an optional ML model for enhanced detection. Instantiate with
/// [`HeuristicEngine::new`] and call [`HeuristicEngine::analyze`] to scan a
/// file.
pub struct HeuristicEngine {
    ml_model: ml_model::MlModel,
}

impl HeuristicEngine {
    /// Create a new heuristic engine instance with fallback ML model.
    pub fn new() -> Self {
        Self {
            ml_model: ml_model::MlModel::new_fallback(),
        }
    }

    /// Create a new engine, attempting to load ONNX models from `model_dir`.
    ///
    /// Falls back to the heuristic scorer if model files are not found.
    pub fn with_models(model_dir: &std::path::Path) -> Self {
        let ml_model = ml_model::MlModel::load(model_dir).unwrap_or_else(|e| {
            debug!("failed to load ML models: {e}, using fallback");
            ml_model::MlModel::new_fallback()
        });
        Self { ml_model }
    }

    /// Run all heuristic checks against `data` (the raw file bytes) and
    /// `parsed` (the structured parse result from `prx_sd_parsers`).
    ///
    /// Returns a [`HeuristicResult`] containing the aggregate score, threat
    /// level, and individual findings.
    pub fn analyze(&self, data: &[u8], parsed: &ParsedFile) -> HeuristicResult {
        let mut findings = Vec::new();

        // ── (a) Overall entropy check ────────────────────────────────
        let overall_entropy = shannon_entropy(data);
        trace!(overall_entropy, "computed overall entropy");

        if overall_entropy > 7.2 {
            debug!(overall_entropy, "high overall entropy detected");
            findings.push(Finding::HighEntropy(overall_entropy));
        }

        // ── (b) Format-specific checks ─────────────────────────────────
        if let Some(pe) = parsed.as_pe() {
            self.analyze_pe(pe, data, &mut findings);
        }
        if let Some(elf) = parsed.as_elf() {
            self.analyze_elf(elf, data, &mut findings);
        }
        if let Some(macho) = parsed.as_macho() {
            self.analyze_macho(macho, data, &mut findings);
        }
        if parsed.as_pdf().is_some() {
            self.analyze_pdf_exploits(data, &mut findings);
        }
        if parsed.as_office().is_some() {
            self.analyze_office_macros(data, &mut findings);
        }

        // ── (b1) Suppress false positives ────────────────────────────
        // Principle: a single indicator alone should not cause detection.
        // Entropy alone is never enough — legitimate compressed/crypto
        // libraries (libc, libssl, .gz archives) always have high entropy.

        let non_entropy_findings = findings
            .iter()
            .filter(|f| !matches!(f, Finding::HighEntropy(_)))
            .count();

        // If HighEntropy is the ONLY finding, suppress it regardless of
        // file type — entropy alone is not a reliable malware indicator.
        if non_entropy_findings == 0 && findings.iter().any(|f| matches!(f, Finding::HighEntropy(_))) {
            debug!("suppressing lone HighEntropy finding (need corroborating evidence)");
            findings.clear();
        }

        // ELF shared libraries (DYN type) contain many "suspicious" strings
        // as legitimate standard library functions (ptrace, execve, getdents,
        // /bin/sh are all normal in libc/glibc). Only flag ELF DYN if there
        // are truly anomalous indicators like packers or no imports.
        if let Some(elf) = parsed.as_elf()
            && elf.elf_type == "DYN"
        {
            let has_packer = findings.iter().any(|f| {
                matches!(
                    f,
                    Finding::PackerDetected(_) | Finding::NoImports | Finding::SelfModifying
                )
            });
            if !has_packer {
                debug!("suppressing findings on ELF shared library (normal APIs)");
                findings.clear();
            }
        }

        // ELF EXEC: suppress if findings are only common system strings.
        // Binaries like bash, coreutils naturally contain these strings.
        if let Some(elf) = parsed.as_elf()
            && elf.elf_type == "EXEC"
        {
            let generic_apis = [
                "/bin/sh",
                "/bin/bash",
                "socket",
                "connect",
                "execve",
                "ptrace",
                "dup2",
                "getdents",
                "/etc/shadow",
                "reverse",
                "crontab",
                "authorized_keys",
            ];
            let has_non_generic = findings.iter().any(|f| match f {
                Finding::SuspiciousApi(api) => !generic_apis.iter().any(|g| api.contains(g)),
                Finding::HighEntropy(_) | Finding::PackedSection { .. } => false,
                _ => true, // Packer, NoImports, etc. are always non-generic
            });
            if !has_non_generic {
                debug!("suppressing generic system API findings on ELF EXEC");
                findings.clear();
            }
        }

        // Non-PE/non-ELF files with only HighEntropy (archives, compressed)
        // should not be flagged.
        if parsed.as_pe().is_none()
            && parsed.as_elf().is_none()
            && parsed.as_macho().is_none()
            && parsed.as_pdf().is_none()
            && parsed.as_office().is_none()
        {
            let only_entropy = findings.iter().all(|f| matches!(f, Finding::HighEntropy(_)));
            if only_entropy && !findings.is_empty() {
                debug!("suppressing HighEntropy on non-executable file");
                findings.clear();
            }
        }

        // ── (b2) ML-based scoring ───────────────────────────────────
        let ml_prediction = self.ml_score(data, parsed);

        // ── (c) Aggregate score ──────────────────────────────────────
        let (mut score, _) = aggregate_score(&findings);

        // Blend ML prediction into the heuristic score.
        // The ML score can boost or confirm the heuristic score.
        if let Some(pred) = &ml_prediction {
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            let ml_contribution = (pred.malicious_probability * 30.0 * pred.confidence) as u32;
            score = (score + ml_contribution).min(100);
            if pred.malicious_probability > 0.7 {
                debug!(
                    prob = pred.malicious_probability,
                    model = pred.model_type,
                    "ML model indicates high malicious probability"
                );
            }
        }

        // W-5: a Mach-O file without packer structure is never Malicious.
        if parsed.as_macho().is_some() && !findings.iter().any(is_macho_structure) {
            score = score.min(MACHO_UNCORROBORATED_MAX);
        }
        let threat_level = ThreatLevel::from_score(score);

        debug!(
            score,
            %threat_level,
            finding_count = findings.len(),
            "heuristic analysis complete"
        );

        HeuristicResult {
            score,
            threat_level,
            findings,
        }
    }

    /// Run ML-based scoring on the parsed file, returning a prediction
    /// if the file type is supported (PE or ELF).
    #[allow(clippy::option_if_let_else)] // Chained if-let-else is clearer than map_or_else here
    pub fn ml_score(&self, data: &[u8], parsed: &ParsedFile) -> Option<ml_model::MlPrediction> {
        if let Some(pe) = parsed.as_pe() {
            let features = ml_features::extract_pe_features(pe, data);
            Some(self.ml_model.predict_pe(&features))
        } else if let Some(elf) = parsed.as_elf() {
            let features = ml_features::extract_elf_features(elf, data);
            Some(self.ml_model.predict_elf(&features))
        } else {
            None
        }
    }

    /// PE-specific heuristic checks.
    #[allow(clippy::unused_self)] // Method for future ML model integration
    fn analyze_pe(&self, pe: &prx_sd_parsers::pe::PeInfo, data: &[u8], findings: &mut Vec<Finding>) {
        // PE section characteristics bit flags (from the PE/COFF specification).
        const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
        const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
        const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;

        for section in &pe.sections {
            // High-entropy section (>7.0) is a packing indicator.
            if section.entropy > 7.0 && section.raw_size > 0 {
                debug!(
                    section = %section.name,
                    entropy = section.entropy,
                    "high entropy section"
                );
                findings.push(Finding::PackedSection {
                    name: section.name.clone(),
                    entropy: section.entropy,
                });
            }

            // Writable + executable section is suspicious.
            let is_code = section.characteristics & IMAGE_SCN_CNT_CODE != 0
                || section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0;
            let is_writable = section.characteristics & IMAGE_SCN_MEM_WRITE != 0;

            if is_code && is_writable {
                debug!(section = %section.name, "writable code section");
                findings.push(Finding::WritableCodeSection);
            }

            // Self-modifying code: writable + executable + high entropy.
            if is_code && is_writable && section.entropy > 6.5 {
                findings.push(Finding::SelfModifying);
            }
        }

        // ── Suspicious API imports ───────────────────────────────────
        let api_hits = check_suspicious_imports(&pe.imports);
        let mut has_anti_debug = false;

        for (category, api_name, _weight) in &api_hits {
            trace!(api = %api_name, category = %category, "suspicious API hit");
            findings.push(Finding::SuspiciousApi(api_name.clone()));

            if *category == ApiCategory::AntiDebug && !has_anti_debug {
                has_anti_debug = true;
                findings.push(Finding::AntiDebug);
            }
        }

        // ── Raw byte scan for suspicious API strings ────────────────
        // Synthetic or packed PEs may not have a real import table, so
        // also scan raw bytes for well-known injection/evasion strings.
        let suspicious_pe_strings: &[&[u8]] = &[
            b"VirtualAllocEx",
            b"WriteProcessMemory",
            b"CreateRemoteThread",
            b"NtCreateThread",
            b"RtlCreateUserThread",
            b"IsDebuggerPresent",
            b"CheckRemoteDebuggerPresent",
            b"InternetOpenA",
            b"URLDownloadToFile",
            b"cmd.exe",
            b"powershell",
            b"RegSetValueEx",
            b"CreateService",
        ];
        for pattern in suspicious_pe_strings {
            if data.windows(pattern.len()).any(|w| w == *pattern) {
                let name = String::from_utf8_lossy(pattern).to_string();
                // Avoid duplicates from the import-table scan above.
                // Strip trailing A/W suffix for comparison, because imports
                // like VirtualAllocExW and raw strings VirtualAllocEx refer
                // to the same API.
                let name_base = name
                    .strip_suffix('A')
                    .or_else(|| name.strip_suffix('W'))
                    .unwrap_or(&name);
                let already_found = findings.iter().any(|f| {
                    if let Finding::SuspiciousApi(n) = f {
                        let n_base = n.strip_suffix('A').or_else(|| n.strip_suffix('W')).unwrap_or(n);
                        n_base.eq_ignore_ascii_case(name_base)
                    } else {
                        false
                    }
                });
                if !already_found {
                    findings.push(Finding::SuspiciousApi(name));
                }
            }
        }

        // ── Packer detection ─────────────────────────────────────────
        if let Some(packer) = detect_packer(pe) {
            let name = packer.to_string();
            debug!(%name, "packer detected");
            findings.push(Finding::PackerDetected(name));

            if matches!(packer, packer::PackerType::UPX) {
                findings.push(Finding::UPXPacked);
            }
        }

        // ── Entry point anomaly ──────────────────────────────────────
        if check_entry_point_anomaly(pe) {
            debug!("entry point anomaly detected");
            // Entry point anomalies strengthen packer suspicion. If no packer
            // was detected by section name, record a suspicious section.
            if !findings.iter().any(|f| matches!(f, Finding::PackerDetected(_))) {
                findings.push(Finding::SuspiciousSection("EP anomaly".to_string()));
            }
        }

        // ── Timestamp check ──────────────────────────────────────────
        if pe.timestamp == 0 {
            debug!("PE timestamp is zero");
            findings.push(Finding::ZeroTimestamp);
        }

        // ── No imports ───────────────────────────────────────────────
        let total_imports: usize = pe.imports.iter().map(|i| i.functions.len()).sum();
        if total_imports == 0 {
            debug!("PE has no imports");
            findings.push(Finding::NoImports);
        }

        // ── Unusually high import count ──────────────────────────────
        // Very high import counts (>1000 unique functions) can indicate
        // API-hash resolvers that import everything.
        if total_imports > 1000 {
            debug!(total_imports, "unusually high import count");
            findings.push(Finding::HighImportCount);
        }
    }

    /// ELF-specific heuristic checks (Linux malware detection).
    #[allow(clippy::unused_self)] // Method for future ML model integration
    fn analyze_elf(&self, elf: &prx_sd_parsers::elf::ElfInfo, data: &[u8], findings: &mut Vec<Finding>) {
        // High-entropy ELF sections (packed/encrypted)
        for section in &elf.sections {
            if section.entropy > 7.0 && section.raw_size > 512 {
                findings.push(Finding::PackedSection {
                    name: section.name.clone(),
                    entropy: section.entropy,
                });
            }
        }

        // Suspicious strings in ELF binaries
        let suspicious_patterns: &[&[u8]] = &[
            b"/dev/tcp/",       // bash reverse shell
            b"LD_PRELOAD",      // rootkit injection
            b"/proc/self/exe",  // self-replication
            b"ptrace",          // anti-debug (was ptrace(PTRACE_ — too specific)
            b"getdents",        // directory listing hook — matches getdents and getdents64
            b"/etc/shadow",     // credential theft
            b"authorized_keys", // SSH backdoor
            b"crontab",         // persistence
            b"/etc/systemd",    // systemd persistence (was /etc/systemd/system — too specific)
            b"stratum+tcp",     // cryptominer (was stratum+tcp:// — too specific)
            b"kdevtmpfsi",      // Kinsing miner
            b"xmrig",           // cryptominer
            b"rootkit",         // explicit rootkit string
            b"hide_pid",        // rootkit indicator
            b"sys_call_table",  // rootkit indicator
            b"module_hide",     // rootkit indicator
            b"/bin/sh",         // shell access
            b"reverse",         // reverse shell
            b"backdoor",        // explicit backdoor string
        ];

        for pattern in suspicious_patterns {
            if data.windows(pattern.len()).any(|w| w == *pattern) {
                let name = String::from_utf8_lossy(pattern).to_string();
                findings.push(Finding::SuspiciousApi(name));
            }
        }

        // No symbols at all in a dynamically linked ELF is suspicious
        if elf.symbols.is_empty() && !elf.dynamic_libs.is_empty() {
            findings.push(Finding::NoImports);
        }

        // Statically linked + high entropy = likely packed malware
        if elf.dynamic_libs.is_empty() && elf.interpreter.is_none() {
            let overall = crate::entropy::shannon_entropy(data);
            if overall > 6.8 {
                findings.push(Finding::PackerDetected("static+packed ELF".to_string()));
            }
        }
    }

    /// Mach-O-specific heuristic checks (macOS malware detection).
    #[allow(clippy::unused_self)] // Method for future ML model integration
    fn analyze_macho(&self, macho: &prx_sd_parsers::macho::MachOInfo, data: &[u8], findings: &mut Vec<Finding>) {
        // A partial parse must not read as clean (P010: Incomplete is never Clean).
        if macho.truncated {
            findings.push(Finding::StructureTruncated("Mach-O".to_string()));
        }

        Self::analyze_macho_structure(macho, findings);

        // Indicators (P010 D-4): listed strings and imports are reported with their
        // category and weigh nothing; behaviour is scored once, by shape, below.
        let mut categories: Vec<MachOCategory> = Vec::new();
        for &(pattern, category) in MACHO_STRING_CATEGORIES {
            if data.windows(pattern.len()).any(|w| w == pattern) {
                findings.push(Finding::MachOString {
                    text: String::from_utf8_lossy(pattern).into_owned(),
                    category,
                });
                categories.push(category);
            }
        }

        // Imports: exact symbol names (leading underscore and `$`/`@` suffix removed, see
        // `prx_sd_parsers::macho::suspicious_import`), one finding per listed API however
        // many spellings or architectures import it; the first spelling is kept.
        let mut matched: Vec<&str> = Vec::new();
        for imp in &macho.imports {
            if let Some(entry) = prx_sd_parsers::macho::suspicious_import(imp)
                && !matched.contains(&entry)
            {
                matched.push(entry);
                let category = macho_import_category(entry);
                findings.push(Finding::MachOImport {
                    symbol: imp.clone(),
                    category,
                });
                categories.push(category);
            }
        }

        // `HighEntropy` was pushed by `analyze` before the format checks.
        let structure = findings.iter().any(is_macho_structure);
        let obfuscated = findings
            .iter()
            .any(|f| matches!(f, Finding::HighEntropy(_) | Finding::PackedSection { .. }));
        let executable = if macho.slices.is_empty() {
            macho.file_type == "execute"
        } else {
            macho.slices.iter().any(|slice| slice.file_type == "execute")
        };

        // W-4: high file entropy corroborates packer structure, not imports or strings.
        if !structure {
            findings.retain(|f| !matches!(f, Finding::HighEntropy(_)));
        }

        if let Some((shape, points)) = macho_behaviour(&categories, structure, obfuscated, executable) {
            debug!(%shape, points, "Mach-O behaviour shape");
            findings.push(Finding::MachOBehaviour { shape, points });
        }
    }

    /// Mach-O packed-section and structural checks (P010 Mach-O scoring amendment, MS-1
    /// to MS-4 and MS-8).
    ///
    /// Section entropy is corroborating evidence, not a verdict per section: legitimate
    /// code reaches 7.25 and small high-entropy data (images, constant tables) sits in
    /// ordinary binaries, while a packer or an encrypted payload is the bulk of its image.
    /// Each slice is measured in its extents (MS-8: every byte once, sections and the runs
    /// no section owns), or in its sections when it has no extents (hand-built values and
    /// data from before them). A packed-grade unit ([`MACHO_PACKED_ENTROPY`],
    /// [`MACHO_PACKED_MIN_SIZE`]) qualifies when packed-grade bytes make up at least half
    /// of its slice's measured bytes. When the slice carries a structural packer indicator
    /// (a W+X segment outside `MH_OBJECT`; an `MH_EXECUTE` with a thread command, or with
    /// segments and no dylib command), a packed-grade section qualifies without that, but
    /// an unsectioned run does not (code signatures in `__LINKEDIT` reach 7.75). The bytes
    /// of a fat file outside its slices are one more group, with no structural facts. At
    /// most one `PackedSection` is reported per file, the highest-entropy qualifying unit.
    fn analyze_macho_structure(macho: &prx_sd_parsers::macho::MachOInfo, findings: &mut Vec<Finding>) {
        use prx_sd_parsers::macho::MachOSlice;

        let skipped: std::collections::HashSet<usize> = macho.entropy_skipped.iter().copied().collect();
        // Hand-built values and data serialised before `slices` existed: all sections are
        // one slice with the file's type and no structural facts.
        let whole;
        let slices: &[MachOSlice] = if macho.slices.is_empty() {
            whole = [MachOSlice {
                cpu_type: macho.cpu_type.clone(),
                file_type: macho.file_type.clone(),
                first_section: 0,
                section_count: macho.sections.len(),
                ..MachOSlice::default()
            }];
            &whole
        } else {
            &macho.slices
        };

        let mut qualifying: Vec<MachOUnit<'_>> = Vec::new();
        let mut writable_code = false;
        let mut no_imports = false;
        for slice in slices {
            let wx = slice.has_wx_segment && slice.file_type != "object";
            let bare_execute = slice.file_type == "execute" && slice.segment_count > 0 && slice.dylib_count == 0;
            writable_code |= wx;
            no_imports |= bare_execute;

            let units = macho_slice_units(macho, slice, &skipped);
            let structural = wx || (slice.file_type == "execute" && (slice.has_thread_command || bare_execute));
            qualifying.extend(macho_qualifying_units(&units, structural, &slice.cpu_type));
        }
        let remainder: Vec<MachOUnit<'_>> = macho.unmapped.iter().map(MachOUnit::from_extent).collect();
        qualifying.extend(macho_qualifying_units(&remainder, false, "fat remainder"));

        let best = qualifying
            .iter()
            .copied()
            .reduce(|best, unit| if unit.entropy > best.entropy { unit } else { best });
        if let Some(unit) = best {
            findings.push(Finding::PackedSection {
                name: unit.name.to_string(),
                entropy: unit.entropy,
            });
        }
        if writable_code {
            findings.push(Finding::WritableCodeSection);
        }
        if no_imports {
            findings.push(Finding::NoImports);
        }
    }

    /// Office-specific macro analysis.
    #[allow(clippy::unused_self)] // Method for future ML model integration
    fn analyze_office_macros(&self, data: &[u8], findings: &mut Vec<Finding>) {
        let analysis = match prx_sd_parsers::office::analyze_office(data) {
            Ok(a) => a,
            Err(e) => {
                debug!("Office macro analysis failed: {e}");
                return;
            }
        };

        if analysis.has_macros {
            findings.push(Finding::OfficeMacros);
        }

        for trigger in &analysis.auto_exec_macros {
            findings.push(Finding::OfficeAutoExecMacro(trigger.clone()));
        }

        let has_shell = analysis.suspicious_functions.iter().any(|f| {
            matches!(
                f.category,
                prx_sd_parsers::MacroThreatCategory::ShellExecution
                    | prx_sd_parsers::MacroThreatCategory::ProcessCreation
            )
        });
        if has_shell {
            findings.push(Finding::OfficeShellExecution);
        }

        let has_network = analysis
            .suspicious_functions
            .iter()
            .any(|f| f.category == prx_sd_parsers::MacroThreatCategory::Network);
        if has_network {
            findings.push(Finding::OfficeNetworkAccess);
        }

        if analysis.has_dde {
            findings.push(Finding::OfficeDde);
        }

        if analysis.obfuscation_score > 15 {
            findings.push(Finding::OfficeObfuscation(analysis.obfuscation_score));
        }

        if analysis.threat_score > 0 {
            findings.push(Finding::OfficeMacroThreatScore(analysis.threat_score));
        }
    }

    /// PDF-specific exploit analysis.
    #[allow(clippy::unused_self)] // Method for future ML model integration
    fn analyze_pdf_exploits(&self, data: &[u8], findings: &mut Vec<Finding>) {
        let analysis = match prx_sd_parsers::pdf::analyze_pdf(data) {
            Ok(a) => a,
            Err(e) => {
                debug!("PDF exploit analysis failed: {e}");
                return;
            }
        };

        if analysis.has_javascript {
            debug!(count = analysis.javascript_count, "PDF contains JavaScript");
            findings.push(Finding::PdfJavaScript);
        }

        if analysis.has_launch_action {
            debug!("PDF contains Launch action");
            findings.push(Finding::PdfLaunchAction);
        }

        if analysis.has_open_action && analysis.has_javascript {
            debug!("PDF auto-executes JavaScript");
            findings.push(Finding::PdfAutoExecJavaScript);
        }

        // Report individual CVE patterns
        for pattern in &analysis.suspicious_patterns {
            if pattern.pattern_name.starts_with("CVE-") {
                debug!(cve = %pattern.pattern_name, "PDF CVE pattern detected");
                findings.push(Finding::PdfCvePattern(pattern.pattern_name.clone()));
            }
        }

        // Contribute the PDF-specific threat score to the overall heuristic
        if analysis.threat_score > 0 {
            findings.push(Finding::PdfThreatScore(analysis.threat_score));
        }
    }
}

impl Default for HeuristicEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[allow(
    clippy::indexing_slicing,
    clippy::float_cmp,
    clippy::expect_used,
    clippy::unreadable_literal,
    clippy::needless_collect,
    clippy::cast_possible_truncation
)]
mod tests {
    use super::*;
    use prx_sd_parsers::pe::{ImportInfo, PeInfo, SectionInfo};

    fn make_pe(sections: Vec<SectionInfo>, imports: Vec<ImportInfo>, timestamp: u32) -> ParsedFile {
        ParsedFile::PE(PeInfo {
            is_64bit: false,
            is_dll: false,
            entry_point: 0x1000,
            timestamp,
            sections,
            imports,
            exports: vec![],
            imphash: String::new(),
            debug_info: None,
        })
    }

    #[test]
    fn clean_pe_scores_low() {
        let parsed = make_pe(
            vec![SectionInfo {
                name: ".text".to_string(),
                virtual_size: 0x5000,
                raw_size: 0x4800,
                entropy: 6.2,
                characteristics: 0x6000_0020, // CODE | EXECUTE | READ
            }],
            vec![ImportInfo {
                dll: "kernel32.dll".to_string(),
                functions: vec!["GetProcAddress".to_string(), "LoadLibraryA".to_string()],
            }],
            0x6000_0000,
        );

        let engine = HeuristicEngine::new();
        let result = engine.analyze(&[0u8; 100], &parsed);

        assert_eq!(result.threat_level, ThreatLevel::Clean);
        assert!(result.score < 30);
    }

    #[test]
    fn packed_pe_scores_high() {
        let parsed = make_pe(
            vec![
                SectionInfo {
                    name: "UPX0".to_string(),
                    virtual_size: 0x10000,
                    raw_size: 0,
                    entropy: 0.0,
                    characteristics: 0xE000_0020,
                },
                SectionInfo {
                    name: "UPX1".to_string(),
                    virtual_size: 0x8000,
                    raw_size: 0x7000,
                    entropy: 7.8,
                    characteristics: 0xE000_0020,
                },
            ],
            vec![],
            0,
        );

        // Simulate high-entropy data.
        let mut data = Vec::with_capacity(256 * 40);
        for _ in 0..40 {
            for b in 0u8..=255 {
                data.push(b);
            }
        }

        let engine = HeuristicEngine::new();
        let result = engine.analyze(&data, &parsed);

        assert!(result.score >= 60, "expected malicious score, got {}", result.score);
        assert_eq!(result.threat_level, ThreatLevel::Malicious);

        // Should have packer-related findings.
        assert!(result.findings.iter().any(|f| matches!(f, Finding::PackerDetected(_))));
        assert!(result.findings.iter().any(|f| matches!(f, Finding::UPXPacked)));
        assert!(result.findings.iter().any(|f| matches!(f, Finding::NoImports)));
    }

    #[test]
    fn suspicious_api_detection() {
        let parsed = make_pe(
            vec![SectionInfo {
                name: ".text".to_string(),
                virtual_size: 0x5000,
                raw_size: 0x4800,
                entropy: 6.0,
                characteristics: 0x6000_0020,
            }],
            vec![ImportInfo {
                dll: "kernel32.dll".to_string(),
                functions: vec![
                    "VirtualAllocEx".to_string(),
                    "WriteProcessMemory".to_string(),
                    "CreateRemoteThread".to_string(),
                ],
            }],
            0x6000_0000,
        );

        let engine = HeuristicEngine::new();
        let result = engine.analyze(&[0u8; 100], &parsed);

        let api_findings: Vec<_> = result
            .findings
            .iter()
            .filter(|f| matches!(f, Finding::SuspiciousApi(_)))
            .collect();
        assert_eq!(api_findings.len(), 3);
    }

    #[test]
    fn zero_timestamp_detected() {
        let parsed = make_pe(
            vec![SectionInfo {
                name: ".text".to_string(),
                virtual_size: 0x1000,
                raw_size: 0x1000,
                entropy: 5.0,
                characteristics: 0x6000_0020,
            }],
            vec![ImportInfo {
                dll: "kernel32.dll".to_string(),
                functions: vec!["GetProcAddress".to_string()],
            }],
            0, // zero timestamp
        );

        let engine = HeuristicEngine::new();
        let result = engine.analyze(&[0u8; 100], &parsed);

        assert!(result.findings.contains(&Finding::ZeroTimestamp));
    }

    #[test]
    fn writable_code_section_detected() {
        let parsed = make_pe(
            vec![SectionInfo {
                name: ".text".to_string(),
                virtual_size: 0x5000,
                raw_size: 0x4800,
                entropy: 6.0,
                // CODE | EXECUTE | READ | WRITE
                characteristics: 0xE000_0020,
            }],
            vec![ImportInfo {
                dll: "kernel32.dll".to_string(),
                functions: vec!["GetProcAddress".to_string()],
            }],
            0x6000_0000,
        );

        let engine = HeuristicEngine::new();
        let result = engine.analyze(&[0u8; 100], &parsed);

        assert!(result.findings.contains(&Finding::WritableCodeSection));
    }

    #[test]
    fn threat_level_display() {
        assert_eq!(ThreatLevel::Clean.to_string(), "Clean");
        assert_eq!(ThreatLevel::Suspicious.to_string(), "Suspicious");
        assert_eq!(ThreatLevel::Malicious.to_string(), "Malicious");
    }

    #[test]
    fn threat_level_from_score_boundaries() {
        assert_eq!(ThreatLevel::from_score(0), ThreatLevel::Clean);
        assert_eq!(ThreatLevel::from_score(29), ThreatLevel::Clean);
        assert_eq!(ThreatLevel::from_score(30), ThreatLevel::Suspicious);
        assert_eq!(ThreatLevel::from_score(59), ThreatLevel::Suspicious);
        assert_eq!(ThreatLevel::from_score(60), ThreatLevel::Malicious);
        assert_eq!(ThreatLevel::from_score(100), ThreatLevel::Malicious);
    }

    #[test]
    fn finding_display() {
        let f = Finding::HighEntropy(7.85);
        assert_eq!(f.to_string(), "High overall entropy: 7.85");

        let f = Finding::PackerDetected("UPX".to_string());
        assert_eq!(f.to_string(), "Packer detected: UPX");
    }

    #[test]
    fn engine_default() {
        let engine = HeuristicEngine::default();
        let parsed = make_pe(
            vec![],
            vec![ImportInfo {
                dll: "kernel32.dll".to_string(),
                functions: vec!["GetProcAddress".to_string()],
            }],
            0x6000_0000,
        );
        let result = engine.analyze(&[0u8; 10], &parsed);
        assert_eq!(result.threat_level, ThreatLevel::Clean);
    }

    #[test]
    fn engine_initialises_without_onnx_models() {
        // Default engine should work in fallback mode
        let engine = HeuristicEngine::new();
        assert!(!engine.ml_model.has_onnx_models());
    }

    #[test]
    fn ml_score_returns_prediction_for_pe() {
        let parsed = make_pe(
            vec![SectionInfo {
                name: ".text".to_string(),
                virtual_size: 0x5000,
                raw_size: 0x4800,
                entropy: 6.2,
                characteristics: 0x6000_0020,
            }],
            vec![ImportInfo {
                dll: "kernel32.dll".to_string(),
                functions: vec!["GetProcAddress".to_string()],
            }],
            0x6000_0000,
        );

        let engine = HeuristicEngine::new();
        let pred = engine.ml_score(&[0u8; 100], &parsed);
        assert!(pred.is_some());
        let pred = pred.unwrap();
        assert!(pred.malicious_probability >= 0.0);
        assert!(pred.malicious_probability <= 1.0);
        assert_eq!(pred.model_type, "heuristic_fallback");
    }

    #[test]
    fn ml_score_returns_none_for_unparsed() {
        let parsed = ParsedFile::Unparsed {
            file_type: prx_sd_parsers::FileType::Unknown,
            size: 100,
        };
        let engine = HeuristicEngine::new();
        let pred = engine.ml_score(&[0u8; 100], &parsed);
        assert!(pred.is_none());
    }

    #[test]
    fn with_models_nonexistent_path() {
        let engine = HeuristicEngine::with_models(std::path::Path::new("/nonexistent"));
        assert!(!engine.ml_model.has_onnx_models());
        // Should still work
        let parsed = make_pe(vec![], vec![], 0);
        let result = engine.analyze(&[0u8; 10], &parsed);
        assert!(result.score <= 100);
    }

    fn make_macho(sections: Vec<SectionInfo>, truncated: bool, entropy_skipped: Vec<usize>) -> ParsedFile {
        ParsedFile::MachO(prx_sd_parsers::macho::MachOInfo {
            is_64bit: true,
            cpu_type: "arm64".to_string(),
            file_type: "execute".to_string(),
            sections,
            imports: vec!["_printf".to_string()],
            truncated,
            entropy_skipped,
            slices: vec![],
            unmapped: vec![],
        })
    }

    fn high_entropy_section() -> SectionInfo {
        SectionInfo {
            name: "__DATA,__packed".to_string(),
            virtual_size: 4096,
            raw_size: 4096,
            entropy: 7.9,
            characteristics: 0,
        }
    }

    /// A truncated Mach-O parse alone is Suspicious (at least 30, below 60), never
    /// Clean and never Malicious.
    #[test]
    fn truncated_macho_alone_is_suspicious_not_malicious() {
        let parsed = make_macho(vec![], true, vec![]);
        let result = HeuristicEngine::new().analyze(&[0u8; 256], &parsed);
        assert!(
            result
                .findings
                .contains(&Finding::StructureTruncated("Mach-O".to_string())),
            "{:?}",
            result.findings
        );
        assert_eq!(result.findings.len(), 1, "{:?}", result.findings);
        assert!((30..60).contains(&result.score), "score {}", result.score);
        assert_eq!(result.threat_level, ThreatLevel::Suspicious);
    }

    #[test]
    fn complete_macho_has_no_truncation_finding() {
        let parsed = make_macho(vec![], false, vec![]);
        let result = HeuristicEngine::new().analyze(&[0u8; 256], &parsed);
        assert!(
            !result
                .findings
                .iter()
                .any(|f| matches!(f, Finding::StructureTruncated(_))),
            "{:?}",
            result.findings
        );
        assert_eq!(result.threat_level, ThreatLevel::Clean);
    }

    /// A section whose entropy the parser skipped is left out of the entropy check; the
    /// same section with a computed entropy is reported.
    #[test]
    fn macho_entropy_skipped_sections_are_left_out() {
        let skipped = make_macho(vec![high_entropy_section()], true, vec![0]);
        let result = HeuristicEngine::new().analyze(&[0u8; 256], &skipped);
        assert!(
            !result
                .findings
                .iter()
                .any(|f| matches!(f, Finding::PackedSection { .. })),
            "{:?}",
            result.findings
        );

        let computed = make_macho(vec![high_entropy_section()], false, vec![]);
        let result = HeuristicEngine::new().analyze(&[0u8; 256], &computed);
        assert!(
            result
                .findings
                .iter()
                .any(|f| matches!(f, Finding::PackedSection { .. })),
            "{:?}",
            result.findings
        );
    }

    #[test]
    fn structure_truncated_display() {
        assert_eq!(
            Finding::StructureTruncated("Mach-O".to_string()).to_string(),
            "Mach-O structure truncated or malformed"
        );
    }

    // ── Round 3: fat scoring, exact import names, junk imports ──

    fn put32(b: &mut [u8], off: usize, v: u32) {
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// A thin 64-bit Mach-O with one `__TEXT,__const` section of 1 KiB at 0x1000 whose
    /// bytes have entropy 8.0, in an otherwise zero 8 KiB file (low overall entropy).
    fn thin_with_packed_section() -> Vec<u8> {
        let mut b = vec![0u8; 0x2000];
        put32(&mut b, 0, 0xFEED_FACF);
        put32(&mut b, 4, 0x0100_000C);
        put32(&mut b, 8, 0);
        put32(&mut b, 12, 2);
        put32(&mut b, 16, 1);
        put32(&mut b, 20, 72 + 80);
        put32(&mut b, 32, 0x19);
        put32(&mut b, 36, 72 + 80);
        b[40..46].copy_from_slice(b"__TEXT");
        put32(&mut b, 32 + 64, 1);
        let s = 32 + 72;
        b[s..s + 7].copy_from_slice(b"__const");
        b[s + 16..s + 22].copy_from_slice(b"__TEXT");
        b[s + 40..s + 48].copy_from_slice(&1024u64.to_le_bytes());
        put32(&mut b, s + 48, 0x1000);
        for (i, byte) in b[0x1000..0x1400].iter_mut().enumerate() {
            *byte = i as u8;
        }
        b
    }

    fn fat_of(images: &[&[u8]], stride: usize) -> Vec<u8> {
        let mut b = vec![0u8; stride * (images.len() + 1)];
        b[0..4].copy_from_slice(&0xCAFE_BABEu32.to_be_bytes());
        b[4..8].copy_from_slice(&(images.len() as u32).to_be_bytes());
        for (i, img) in images.iter().enumerate() {
            let e = 8 + 20 * i;
            let off = stride * (i + 1);
            b[e..e + 4].copy_from_slice(&0x0100_000Cu32.to_be_bytes());
            b[e + 8..e + 12].copy_from_slice(&(off as u32).to_be_bytes());
            b[e + 12..e + 16].copy_from_slice(&(img.len() as u32).to_be_bytes());
            b[off..off + img.len()].copy_from_slice(img);
        }
        b
    }

    fn analyze_bytes(data: &[u8]) -> HeuristicResult {
        let parsed = ParsedFile::MachO(prx_sd_parsers::macho::parse_macho(data).expect("synthetic Mach-O"));
        HeuristicEngine::new().analyze(data, &parsed)
    }

    fn packed_count(result: &HeuristicResult) -> usize {
        result
            .findings
            .iter()
            .filter(|f| matches!(f, Finding::PackedSection { .. }))
            .count()
    }

    /// R2-2: a two-architecture fat binary whose slices carry the same high-entropy
    /// section scores exactly like one slice on its own.
    #[test]
    fn fat_binary_with_identical_packed_section_scores_like_its_slice() {
        let thin = thin_with_packed_section();
        let fat = fat_of(&[&thin, &thin], 0x4000);
        let parsed = prx_sd_parsers::macho::parse_macho(&fat).expect("synthetic fat");
        assert_eq!(parsed.sections.len(), 2, "both slices are read");

        let thin_result = analyze_bytes(&thin);
        let fat_result = analyze_bytes(&fat);
        assert_eq!(packed_count(&thin_result), 1, "{:?}", thin_result.findings);
        assert_eq!(packed_count(&fat_result), 1, "{:?}", fat_result.findings);
        assert_eq!(fat_result.score, thin_result.score);
        assert_eq!(fat_result.threat_level, thin_result.threat_level);
    }

    /// F10: suspicious imports match exact symbol names, not substrings.
    #[test]
    fn macho_suspicious_imports_match_exact_names() {
        let with_imports = |imports: &[&str]| {
            ParsedFile::MachO(prx_sd_parsers::macho::MachOInfo {
                is_64bit: true,
                cpu_type: "arm64".to_string(),
                file_type: "execute".to_string(),
                sections: vec![],
                imports: imports.iter().map(|s| (*s).to_string()).collect(),
                truncated: false,
                entropy_skipped: vec![],
                slices: vec![],
                unmapped: vec![],
            })
        };
        let api_findings = |parsed: &ParsedFile| {
            HeuristicEngine::new()
                .analyze(&[0u8; 64], parsed)
                .findings
                .into_iter()
                .filter(|f| matches!(f, Finding::MachOImport { .. }))
                .collect::<Vec<_>>()
        };
        let import = |symbol: &str, category: MachOCategory| Finding::MachOImport {
            symbol: symbol.to_string(),
            category,
        };

        assert_eq!(
            api_findings(&with_imports(&[
                "_sqlite3_system_errno",
                "_IOServiceGetMatchingServicesX"
            ])),
            []
        );
        assert_eq!(
            api_findings(&with_imports(&["_system"])),
            [import("_system", MachOCategory::ProcessExecution)]
        );
        // Two spellings of one API give one finding.
        assert_eq!(
            api_findings(&with_imports(&["_popen", "_popen$UNIX2003"])),
            [import("_popen", MachOCategory::ProcessExecution)]
        );
        assert_eq!(
            api_findings(&with_imports(&[
                "_IOServiceGetMatchingService",
                "_IOServiceGetMatchingServices"
            ])),
            [import("_IOServiceGetMatchingService", MachOCategory::Fingerprinting)]
        );
    }

    /// F11: 70,000 junk imports ahead of `_ptrace` still yield the ptrace finding.
    #[test]
    fn junk_imports_do_not_hide_ptrace() {
        let junk = 70_000usize;
        let mut strtab = vec![0u8];
        let mut strx = Vec::with_capacity(junk + 1);
        for i in 0..junk {
            strx.push(strtab.len());
            strtab.extend_from_slice(format!("_junk{i:06}").as_bytes());
            strtab.push(0);
        }
        strx.push(strtab.len());
        strtab.extend_from_slice(b"_ptrace\0");
        let symoff = 0x100;
        let stroff = symoff + 16 * strx.len();
        let mut b = vec![0u8; stroff + strtab.len()];
        put32(&mut b, 0, 0xFEED_FACF);
        put32(&mut b, 4, 0x0100_000C);
        put32(&mut b, 12, 2);
        put32(&mut b, 16, 1);
        put32(&mut b, 20, 24);
        put32(&mut b, 32, 2);
        put32(&mut b, 36, 24);
        put32(&mut b, 40, symoff as u32);
        put32(&mut b, 44, strx.len() as u32);
        put32(&mut b, 48, stroff as u32);
        put32(&mut b, 52, strtab.len() as u32);
        for (i, &x) in strx.iter().enumerate() {
            put32(&mut b, symoff + 16 * i, x as u32);
            b[symoff + 16 * i + 4] = 0x01;
        }
        b[stroff..].copy_from_slice(&strtab);

        let result = analyze_bytes(&b);
        assert!(
            result.findings.contains(&Finding::MachOImport {
                symbol: "_ptrace".to_string(),
                category: MachOCategory::AntiDebug,
            }),
            "{:?}",
            result.findings
        );
    }

    // ── Round 4: Mach-O scoring amendment (MS-1 to MS-4) ──

    use prx_sd_parsers::macho::{MachOInfo, MachOSlice};

    fn sec(name: &str, raw_size: u64, entropy: f64) -> SectionInfo {
        SectionInfo {
            name: name.to_string(),
            virtual_size: raw_size,
            raw_size,
            entropy,
            characteristics: 0,
        }
    }

    /// Load-command facts of one hand-built slice.
    #[derive(Clone, Copy)]
    struct Facts {
        segments: usize,
        dylibs: usize,
        thread: bool,
        wx: bool,
    }

    /// An ordinary linked image: segments, libSystem, no thread command, no W+X.
    const LINKED: Facts = Facts {
        segments: 3,
        dylibs: 1,
        thread: false,
        wx: false,
    };

    fn slice_of(file_type: &str, first: usize, count: usize, facts: Facts) -> MachOSlice {
        MachOSlice {
            cpu_type: "arm64".to_string(),
            file_type: file_type.to_string(),
            first_section: first,
            section_count: count,
            segment_count: facts.segments,
            dylib_count: facts.dylibs,
            has_thread_command: facts.thread,
            has_wx_segment: facts.wx,
            extents: vec![],
        }
    }

    /// A thin Mach-O value with one slice holding `sections`.
    fn thin_info(file_type: &str, sections: Vec<SectionInfo>, facts: Facts, imports: &[&str]) -> ParsedFile {
        ParsedFile::MachO(thin_value(file_type, sections, facts, imports))
    }

    fn thin_value(file_type: &str, sections: Vec<SectionInfo>, facts: Facts, imports: &[&str]) -> MachOInfo {
        let slices = vec![slice_of(file_type, 0, sections.len(), facts)];
        MachOInfo {
            is_64bit: true,
            cpu_type: "arm64".to_string(),
            file_type: file_type.to_string(),
            sections,
            imports: imports.iter().map(|s| (*s).to_string()).collect(),
            truncated: false,
            entropy_skipped: vec![],
            slices,
            unmapped: vec![],
        }
    }

    /// Low-entropy file bytes (no `HighEntropy` finding) carrying `strings`.
    fn plain_bytes(strings: &[&str]) -> Vec<u8> {
        let mut b = vec![0u8; 4096];
        for s in strings {
            b.extend_from_slice(s.as_bytes());
            b.push(0);
        }
        b
    }

    fn analyze_parsed(data: &[u8], parsed: &ParsedFile) -> HeuristicResult {
        HeuristicEngine::new().analyze(data, parsed)
    }

    fn has_packed(result: &HeuristicResult) -> bool {
        packed_count(result) > 0
    }

    /// H1 (`screencapture`): six small random image sections, 3.5 % of a slice with
    /// 500 KiB of ordinary code, plus the `screencapture` string.
    #[test]
    fn macho_small_image_sections_in_a_code_slice_score_nothing() {
        let mut sections = vec![sec("__TEXT,__text", 500 * 1024, 6.2)];
        for (i, size) in [1024u64, 1536, 2048, 2560, 3072, 4096].into_iter().enumerate() {
            sections.push(sec(&format!("_TEXT,{i}.png"), size, 7.95));
        }
        let parsed = thin_info("execute", sections, LINKED, &["_CGImageCreate"]);
        let result = analyze_parsed(&plain_bytes(&["screencapture"]), &parsed);
        assert!(!has_packed(&result), "{:?}", result.findings);
        assert!(result.score < 30, "score {} {:?}", result.score, result.findings);
    }

    /// H2 (Sparkle `Autoupdate`): a 2 KiB constant table at 7.9 (0.8 % of the slice),
    /// `NSTask` and the quarantine string: 40, Suspicious.
    #[test]
    fn macho_sparkle_autoupdate_profile_is_suspicious_not_malicious() {
        let sections = vec![
            sec("__TEXT,__text", 200 * 1024, 6.1),
            sec("__TEXT,__const", 2048, 7.9),
            sec("__DATA,__data", 48 * 1024, 3.0),
        ];
        let parsed = thin_info("execute", sections, LINKED, &["_OBJC_CLASS_$_NSTask"]);
        let result = analyze_parsed(&plain_bytes(&["com.apple.quarantine"]), &parsed);
        assert!(!has_packed(&result), "{:?}", result.findings);
        assert_eq!(result.score, 40, "{:?}", result.findings);
        assert_eq!(result.threat_level, ThreatLevel::Suspicious);
    }

    /// H3 (`BKAgentService`): 445 KiB of code at 7.01 and 14 KiB at 7.75, `dlopen` and
    /// `IOServiceGetMatchingServices`: below Malicious, no packed section.
    #[test]
    fn macho_dense_code_with_a_small_packed_table_stays_below_malicious() {
        let sections = vec![
            sec("__TEXT,__text", 445 * 1024, 7.01),
            sec("__TEXT,__const", 14 * 1024, 7.75),
            sec("__DATA,__data", 4096, 2.5),
        ];
        let parsed = thin_info(
            "execute",
            sections,
            LINKED,
            &["_dlopen", "_IOServiceGetMatchingServices"],
        );
        let result = analyze_parsed(&plain_bytes(&[]), &parsed);
        assert!(!has_packed(&result), "{:?}", result.findings);
        assert!(result.score < 60, "score {} {:?}", result.score, result.findings);
    }

    /// H4 (`pingsender`): a 12 KiB table at 7.57, 25 % of the slice, and `dlopen`.
    #[test]
    fn macho_quarter_share_packed_section_is_not_scored() {
        let sections = vec![
            sec("__TEXT,__text", 30 * 1024, 6.0),
            sec("__TEXT,__const", 12 * 1024, 7.57),
            sec("__DATA,__data", 6 * 1024, 3.0),
        ];
        let parsed = thin_info("execute", sections, LINKED, &["_dlopen"]);
        let result = analyze_parsed(&plain_bytes(&[]), &parsed);
        assert!(result.score < 30, "score {} {:?}", result.score, result.findings);
    }

    /// H5 (`VCPRealtimeEncoder`): a code section at 7.04 making 87 % of the slice, and
    /// `IOServiceGetMatchingService`.
    #[test]
    fn macho_dense_code_section_is_not_packed_grade() {
        let sections = vec![
            sec("__TEXT,__text", 1536 * 1024, 7.04),
            sec("__DATA,__data", 230 * 1024, 4.0),
        ];
        let parsed = thin_info("execute", sections, LINKED, &["_IOServiceGetMatchingService"]);
        let result = analyze_parsed(&plain_bytes(&[]), &parsed);
        assert!(result.score < 30, "score {} {:?}", result.score, result.findings);
    }

    /// H6 (D-4d, the MS-7 residuals `bputil` and `ktrace` retired): `NSTask` and
    /// `IOServiceGetMatchingService` match no shape and score nothing; both imports are
    /// reported with their category.
    #[test]
    fn macho_capability_imports_without_a_shape_score_nothing() {
        let parsed = thin_info(
            "execute",
            vec![sec("__TEXT,__text", 64 * 1024, 6.0)],
            LINKED,
            &["_OBJC_CLASS_$_NSTask", "_IOServiceGetMatchingService"],
        );
        let result = analyze_parsed(&plain_bytes(&[]), &parsed);
        assert_eq!(
            result.findings,
            [
                Finding::MachOImport {
                    symbol: "_OBJC_CLASS_$_NSTask".to_string(),
                    category: MachOCategory::ProcessExecution,
                },
                Finding::MachOImport {
                    symbol: "_IOServiceGetMatchingService".to_string(),
                    category: MachOCategory::Fingerprinting,
                },
            ]
        );
        assert_eq!(result.score, 0, "{:?}", result.findings);
        assert_eq!(result.threat_level, ThreatLevel::Clean);
    }

    // Byte-level fixtures.

    /// Fixed-seed xorshift64 bytes, each masked with `mask` (0xFF: random data at
    /// entropy close to 8; 0x0F: 16 symbols, entropy close to 4).
    fn noise(len: usize, seed: u64, mask: u8) -> Vec<u8> {
        let mut x = seed;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x >> 24) as u8 & mask
            })
            .collect()
    }

    const CPU_X86_64: u32 = 0x0100_0007;
    const CPU_ARM64: u32 = 0x0100_000C;
    const MH_OBJECT: u32 = 1;
    const MH_EXECUTE: u32 = 2;
    const MH_DYLIB: u32 = 6;

    struct Seg {
        name: &'static str,
        initprot: u32,
        sections: Vec<(&'static str, Vec<u8>)>,
        /// Extra section headers `(name, k, shift)` over this segment's section `k`,
        /// shifted by `shift` bytes (F2 fixtures).
        repeats: Vec<(String, usize, usize)>,
        /// Mark the sections zero-fill (`S_ZEROFILL`) while their bytes stay in the file.
        zerofill: bool,
        /// Bytes after the sections that no section covers.
        extra: Vec<u8>,
    }

    struct Img {
        cputype: u32,
        filetype: u32,
        segments: Vec<Seg>,
        dylibs: usize,
        thread: bool,
        main: bool,
        imports: Vec<&'static str>,
        /// Bytes after everything else, outside every segment.
        overlay: Vec<u8>,
    }

    impl Img {
        const fn new(cputype: u32, filetype: u32) -> Self {
            Self {
                cputype,
                filetype,
                segments: Vec::new(),
                dylibs: 0,
                thread: false,
                main: false,
                imports: Vec::new(),
                overlay: Vec::new(),
            }
        }

        fn seg(mut self, name: &'static str, initprot: u32, sections: Vec<(&'static str, Vec<u8>)>) -> Self {
            self.segments.push(Seg {
                name,
                initprot,
                sections,
                repeats: Vec::new(),
                zerofill: false,
                extra: Vec::new(),
            });
            self
        }

        fn last_seg(&mut self) -> &mut Seg {
            self.segments.last_mut().expect("a segment")
        }

        /// A 64-bit little-endian image: header, load commands, then each segment's
        /// section bytes and extra bytes in order (the segment's file range), then the
        /// symbol table, then the overlay.
        fn build(&self) -> Vec<u8> {
            let symtab = !self.imports.is_empty();
            let seg_sizes: Vec<usize> = self
                .segments
                .iter()
                .map(|s| 72 + 80 * (s.sections.len() + s.repeats.len()))
                .collect();
            let sizeofcmds = seg_sizes.iter().sum::<usize>()
                + 56 * self.dylibs
                + if self.thread { 184 } else { 0 }
                + if self.main { 24 } else { 0 }
                + if symtab { 24 } else { 0 };
            let ncmds = self.segments.len()
                + self.dylibs
                + usize::from(self.thread)
                + usize::from(self.main)
                + usize::from(symtab);
            let data_start = (32 + sizeofcmds + 15) & !15;
            let mut b = vec![0u8; data_start];
            put32(&mut b, 0, 0xFEED_FACF);
            put32(&mut b, 4, self.cputype);
            put32(&mut b, 12, self.filetype);
            put32(&mut b, 16, ncmds as u32);
            put32(&mut b, 20, sizeofcmds as u32);
            let mut o = 32;
            for (seg, &size) in self.segments.iter().zip(&seg_sizes) {
                let fileoff = b.len();
                put32(&mut b, o, 0x19);
                put32(&mut b, o + 4, size as u32);
                b[o + 8..o + 8 + seg.name.len()].copy_from_slice(seg.name.as_bytes());
                put32(&mut b, o + 56, 7);
                put32(&mut b, o + 60, seg.initprot);
                put32(&mut b, o + 64, (seg.sections.len() + seg.repeats.len()) as u32);
                let flags = u32::from(seg.zerofill);
                let mut placed = Vec::new();
                for (i, (name, bytes)) in seg.sections.iter().enumerate() {
                    let s = o + 72 + 80 * i;
                    let at = b.len();
                    b[s..s + name.len()].copy_from_slice(name.as_bytes());
                    b[s + 16..s + 16 + seg.name.len()].copy_from_slice(seg.name.as_bytes());
                    b[s + 40..s + 48].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
                    put32(&mut b, s + 48, at as u32);
                    put32(&mut b, s + 64, flags);
                    placed.push((at, bytes.len()));
                    b.extend_from_slice(bytes);
                }
                for (j, (name, k, shift)) in seg.repeats.iter().enumerate() {
                    let s = o + 72 + 80 * (seg.sections.len() + j);
                    let (at, len) = placed[*k];
                    b[s..s + name.len()].copy_from_slice(name.as_bytes());
                    b[s + 16..s + 16 + seg.name.len()].copy_from_slice(seg.name.as_bytes());
                    b[s + 40..s + 48].copy_from_slice(&(len as u64).to_le_bytes());
                    put32(&mut b, s + 48, (at + shift) as u32);
                }
                b.extend_from_slice(&seg.extra);
                let filesize = b.len() - fileoff;
                // Mapped at the usual image base plus the file offset, as a linker lays it
                // out (a `vmaddr` below `fileoff` is the goblin overflow case, see
                // `macho_unmappable_entry_point_is_partial_not_a_panic`).
                b[o + 24..o + 32].copy_from_slice(&(0x1_0000_0000 + fileoff as u64).to_le_bytes());
                b[o + 32..o + 40].copy_from_slice(&(filesize as u64).to_le_bytes());
                b[o + 40..o + 48].copy_from_slice(&(fileoff as u64).to_le_bytes());
                b[o + 48..o + 56].copy_from_slice(&(filesize as u64).to_le_bytes());
                o += size;
            }
            for _ in 0..self.dylibs {
                put32(&mut b, o, 0xC);
                put32(&mut b, o + 4, 56);
                put32(&mut b, o + 8, 24);
                b[o + 24..o + 50].copy_from_slice(b"/usr/lib/libSystem.B.dylib");
                o += 56;
            }
            if self.thread {
                put32(&mut b, o, 0x5);
                put32(&mut b, o + 4, 184);
                put32(&mut b, o + 8, 4);
                put32(&mut b, o + 12, 42);
                o += 184;
            }
            if self.main {
                put32(&mut b, o, 0x8000_0028);
                put32(&mut b, o + 4, 24);
                o += 24;
            }
            if symtab {
                let symoff = b.len();
                let stroff = symoff + 16 * self.imports.len();
                let mut strtab = vec![0u8];
                let mut records = Vec::new();
                for name in &self.imports {
                    let mut r = [0u8; 16];
                    put32(&mut r, 0, strtab.len() as u32);
                    r[4] = 0x01;
                    records.extend_from_slice(&r);
                    strtab.extend_from_slice(name.as_bytes());
                    strtab.push(0);
                }
                put32(&mut b, o, 2);
                put32(&mut b, o + 4, 24);
                put32(&mut b, o + 8, symoff as u32);
                put32(&mut b, o + 12, self.imports.len() as u32);
                put32(&mut b, o + 16, stroff as u32);
                put32(&mut b, o + 20, strtab.len() as u32);
                b.extend_from_slice(&records);
                b.extend_from_slice(&strtab);
            }
            b.extend_from_slice(&self.overlay);
            b
        }
    }

    fn has_high_entropy(result: &HeuristicResult) -> bool {
        result.findings.iter().any(|f| matches!(f, Finding::HighEntropy(_)))
    }

    /// H7: a UPX-style packed executable (thread command, no dylib command, rwx
    /// `__TEXT`, one 64 KiB random section) is Malicious on structure plus entropy.
    #[test]
    fn macho_upx_style_packed_executable_is_malicious() {
        let mut img = Img::new(CPU_X86_64, MH_EXECUTE).seg("__TEXT", 7, vec![("__text", noise(64 * 1024, 7, 0xFF))]);
        img.thread = true;
        let data = img.build();
        let result = analyze_bytes(&data);
        assert!(has_high_entropy(&result), "{:?}", result.findings);
        assert_eq!(packed_count(&result), 1, "{:?}", result.findings);
        assert!(
            result.findings.contains(&Finding::WritableCodeSection),
            "{:?}",
            result.findings
        );
        assert!(result.findings.contains(&Finding::NoImports), "{:?}", result.findings);
        assert_eq!(result.threat_level, ThreatLevel::Malicious, "{:?}", result.findings);
    }

    /// H8: an encrypted payload in an otherwise normal image (`LC_MAIN`, libSystem, r-x
    /// `__TEXT`), the payload over 60 % of the section bytes, importing `dlopen` (R6 20,
    /// executable).
    #[test]
    fn macho_dominant_encrypted_payload_in_a_normal_image_is_malicious() {
        let mut img = Img::new(CPU_X86_64, MH_EXECUTE)
            .seg("__TEXT", 5, vec![("__text", noise(16 * 1024, 11, 0x3F))])
            .seg("__DATA", 3, vec![("__data", noise(40 * 1024, 13, 0xFF))]);
        img.main = true;
        img.dylibs = 1;
        img.imports = vec!["_dlopen"];
        let data = img.build();
        let parsed = prx_sd_parsers::macho::parse_macho(&data).expect("synthetic Mach-O");
        assert_eq!(parsed.slices[0].dylib_count, 1);
        assert!(!parsed.slices[0].has_wx_segment);
        let result = analyze_bytes(&data);
        assert!(has_high_entropy(&result), "{:?}", result.findings);
        assert_eq!(packed_count(&result), 1, "{:?}", result.findings);
        assert!(!result.findings.contains(&Finding::NoImports), "{:?}", result.findings);
        assert_eq!(result.threat_level, ThreatLevel::Malicious, "{:?}", result.findings);
    }

    /// H9: a dropper (`NSTask` plus the quarantine string) is Suspicious 40 (R4). With
    /// `xattr -d` it is still 40 (D-4b: no packer structure, so never Malicious); with a
    /// W+X segment as well it is 60, Malicious.
    #[test]
    fn macho_dropper_strings_and_imports_still_score() {
        let sections = vec![sec("__TEXT,__text", 64 * 1024, 6.0)];
        let parsed = thin_info("execute", sections.clone(), LINKED, &["_OBJC_CLASS_$_NSTask"]);
        let result = analyze_parsed(&plain_bytes(&["com.apple.quarantine"]), &parsed);
        assert!(result.score >= 30, "score {} {:?}", result.score, result.findings);
        assert_eq!(result.score, 40, "{:?}", result.findings);
        let result = analyze_parsed(&plain_bytes(&["com.apple.quarantine", "xattr -d"]), &parsed);
        assert_eq!(result.score, 40, "{:?}", result.findings);
        assert_eq!(result.threat_level, ThreatLevel::Suspicious);

        let wx = Facts { wx: true, ..LINKED };
        let parsed = thin_info("execute", sections, wx, &["_OBJC_CLASS_$_NSTask"]);
        let result = analyze_parsed(&plain_bytes(&["com.apple.quarantine", "xattr -d"]), &parsed);
        assert_eq!(result.score, 60, "{:?}", result.findings);
        assert_eq!(result.threat_level, ThreatLevel::Malicious);
    }

    /// H10: a large low-entropy `x86_64` slice does not dilute a packed `arm64` slice; the
    /// share is measured per slice.
    #[test]
    fn macho_fat_benign_slice_does_not_dilute_a_packed_slice() {
        let mut benign = Img::new(CPU_X86_64, MH_DYLIB).seg("__TEXT", 5, vec![("__text", noise(128 * 1024, 17, 0x0F))]);
        benign.dylibs = 1;
        let mut packed = Img::new(CPU_ARM64, MH_DYLIB)
            .seg("__TEXT", 5, vec![("__text", noise(1024, 19, 0x0F))])
            .seg("__DATA", 3, vec![("__data", noise(16 * 1024, 23, 0xFF))]);
        packed.dylibs = 1;
        let (benign, packed) = (benign.build(), packed.build());
        let data = fat_of(&[&benign, &packed], 0x24000);
        let parsed = prx_sd_parsers::macho::parse_macho(&data).expect("synthetic fat");
        assert_eq!(parsed.slices.len(), 2);
        let result = analyze_bytes(&data);
        assert_eq!(packed_count(&result), 1, "{:?}", result.findings);
    }

    /// H11: zero padding does not dilute a packed slice: 50 KiB random beside 200 KiB of
    /// zeros is still dominated.
    #[test]
    fn macho_zero_padding_does_not_dilute_a_packed_slice() {
        let mut img = Img::new(CPU_X86_64, MH_DYLIB).seg(
            "__DATA",
            3,
            vec![("__data", noise(50 * 1024, 29, 0xFF)), ("__pad", vec![0u8; 200 * 1024])],
        );
        img.dylibs = 1;
        let result = analyze_bytes(&img.build());
        assert_eq!(packed_count(&result), 1, "{:?}", result.findings);
    }

    /// H12: at most one packed section per file, the highest-entropy one.
    #[test]
    fn macho_reports_one_packed_section_per_file() {
        let sections = vec![
            sec("__DATA,__a", 8192, 7.80),
            sec("__DATA,__b", 8192, 7.97),
            sec("__DATA,__c", 8192, 7.90),
        ];
        let parsed = thin_info("dylib", sections, LINKED, &[]);
        let result = analyze_parsed(&plain_bytes(&[]), &parsed);
        let packed: Vec<&Finding> = result
            .findings
            .iter()
            .filter(|f| matches!(f, Finding::PackedSection { .. }))
            .collect();
        assert_eq!(
            packed,
            [&Finding::PackedSection {
                name: "__DATA,__b".to_string(),
                entropy: 7.97
            }]
        );
    }

    /// H13: a W+X segment makes a packed-grade section count even when it does not
    /// dominate its slice.
    #[test]
    fn macho_structural_indicator_scores_a_non_dominant_packed_section() {
        let sections = vec![sec("__TEXT,__text", 100 * 1024, 6.0), sec("__DATA,__blob", 8192, 7.9)];
        let facts = Facts { wx: true, ..LINKED };
        let parsed = thin_info("dylib", sections.clone(), facts, &[]);
        let result = analyze_parsed(&plain_bytes(&[]), &parsed);
        assert_eq!(packed_count(&result), 1, "{:?}", result.findings);
        assert!(result.findings.contains(&Finding::WritableCodeSection));

        let parsed = thin_info("dylib", sections, LINKED, &[]);
        let result = analyze_parsed(&plain_bytes(&[]), &parsed);
        assert_eq!(packed_count(&result), 0, "{:?}", result.findings);
    }

    /// H13 (thread command): an `MH_EXECUTE` thread command corroborates a non-dominant
    /// packed-grade section but scores nothing alone.
    #[test]
    fn macho_thread_command_corroborates_but_does_not_score_alone() {
        let sections = vec![sec("__TEXT,__text", 100 * 1024, 6.0), sec("__DATA,__blob", 8192, 7.9)];
        let facts = Facts { thread: true, ..LINKED };
        let parsed = thin_info("execute", sections, facts, &[]);
        let result = analyze_parsed(&plain_bytes(&[]), &parsed);
        assert_eq!(packed_count(&result), 1, "{:?}", result.findings);

        let parsed = thin_info("execute", vec![sec("__TEXT,__text", 100 * 1024, 6.0)], facts, &[]);
        let result = analyze_parsed(&plain_bytes(&[]), &parsed);
        assert_eq!(result.findings, Vec::<Finding>::new());
    }

    /// F5 T1: a thread command corroborates only in an `MH_EXECUTE`; in an `MH_DYLIB` or
    /// `MH_BUNDLE` a non-dominant packed-grade section still scores nothing.
    #[test]
    fn macho_thread_command_corroborates_only_executables() {
        let facts = Facts { thread: true, ..LINKED };
        for file_type in ["dylib", "bundle"] {
            let sections = vec![sec("__TEXT,__text", 100 * 1024, 6.0), sec("__DATA,__blob", 8192, 7.9)];
            let parsed = thin_info(file_type, sections, facts, &[]);
            let result = analyze_parsed(&plain_bytes(&[]), &parsed);
            assert_eq!(packed_count(&result), 0, "{file_type}: {:?}", result.findings);
        }
    }

    /// H14: an `MH_OBJECT` with an rwx segment (normal for relocatable objects) gives no
    /// `WritableCodeSection` (bytes and hand-built).
    #[test]
    fn macho_object_rwx_segment_is_not_writable_code() {
        let img = Img::new(CPU_X86_64, MH_OBJECT).seg("", 7, vec![("__text", noise(4096, 31, 0x0F))]);
        let result = analyze_bytes(&img.build());
        assert!(
            !result.findings.contains(&Finding::WritableCodeSection),
            "{:?}",
            result.findings
        );

        let facts = Facts { wx: true, ..LINKED };
        let parsed = thin_info("object", vec![], facts, &[]);
        let result = analyze_parsed(&plain_bytes(&[]), &parsed);
        assert!(
            !result.findings.contains(&Finding::WritableCodeSection),
            "{:?}",
            result.findings
        );

        let parsed = thin_info("dylib", vec![], facts, &[]);
        let result = analyze_parsed(&plain_bytes(&[]), &parsed);
        assert!(
            result.findings.contains(&Finding::WritableCodeSection),
            "{:?}",
            result.findings
        );
    }

    /// H15: `MH_DYLIB` and `MH_BUNDLE` with no dylib command give no `NoImports`; an
    /// `MH_EXECUTE` does.
    #[test]
    fn macho_no_imports_only_for_executables() {
        let facts = Facts { dylibs: 0, ..LINKED };
        for file_type in ["dylib", "bundle"] {
            let parsed = thin_info(file_type, vec![], facts, &[]);
            let result = analyze_parsed(&plain_bytes(&[]), &parsed);
            assert!(
                !result.findings.contains(&Finding::NoImports),
                "{file_type}: {:?}",
                result.findings
            );
        }
        let parsed = thin_info("execute", vec![], facts, &[]);
        let result = analyze_parsed(&plain_bytes(&[]), &parsed);
        assert_eq!(result.findings, [Finding::NoImports]);
    }

    /// H16: a header-only `MH_EXECUTE` (no load commands, so no segments) gives no
    /// `NoImports` and stays Clean.
    #[test]
    fn macho_header_only_executable_is_clean() {
        let mut padded = Img::new(CPU_X86_64, MH_EXECUTE).build();
        padded.resize(4096, 0);
        let parsed = prx_sd_parsers::macho::parse_macho(&padded).expect("header-only Mach-O");
        assert_eq!(parsed.slices[0].segment_count, 0);
        let result = analyze_bytes(&padded);
        assert!(!result.findings.contains(&Finding::NoImports), "{:?}", result.findings);
        assert_eq!(result.threat_level, ThreatLevel::Clean);
    }

    // ── MS-8: every byte of a slice measured once (audit F2, F3) ──

    /// The H8 image (`LC_MAIN`, libSystem, r-x `__TEXT` with 16 KiB of code at about 6
    /// bits), with `payload` placed by `place`, and `_dlopen` imported when `dlopen`.
    fn ms8_image(dlopen: bool, place: impl FnOnce(Img, Vec<u8>) -> Img) -> Vec<u8> {
        let img = Img::new(CPU_X86_64, MH_EXECUTE).seg("__TEXT", 5, vec![("__text", noise(16 * 1024, 11, 0x3F))]);
        let mut img = place(img, noise(40 * 1024, 13, 0xFF));
        img.main = true;
        img.dylibs = 1;
        if dlopen {
            img.imports = vec!["_dlopen"];
        }
        img.build()
    }

    /// Scores of `ms8_image` without and with `_dlopen`: 55 and 75 (`HighEntropy` 30,
    /// one `PackedSection` 25, R6 20, executable), with exactly one `PackedSection`.
    fn assert_ms8_scores(place: impl Fn(Img, Vec<u8>) -> Img) -> HeuristicResult {
        let plain = analyze_bytes(&ms8_image(false, &place));
        assert_eq!(packed_count(&plain), 1, "{:?}", plain.findings);
        assert_eq!(plain.score, 55, "{:?}", plain.findings);
        let with_dlopen = analyze_bytes(&ms8_image(true, &place));
        assert_eq!(packed_count(&with_dlopen), 1, "{:?}", with_dlopen.findings);
        assert_eq!(with_dlopen.score, 75, "{:?}", with_dlopen.findings);
        plain
    }

    fn packed_name(result: &HeuristicResult) -> Option<&str> {
        result.findings.iter().find_map(|f| match f {
            Finding::PackedSection { name, .. } => Some(name.as_str()),
            _ => None,
        })
    }

    /// M1 (F2, repeat): ten more section headers over `__text` own no bytes, so they
    /// do not dilute the payload's share.
    #[test]
    fn macho_repeated_section_headers_do_not_dilute_the_share() {
        let result = assert_ms8_scores(|img, payload| {
            let mut img = img;
            for i in 0..10 {
                img.last_seg().repeats.push((format!("__r{i}"), 0, 0));
            }
            img.seg("__DATA", 3, vec![("__data", payload)])
        });
        assert_eq!(packed_name(&result), Some("__DATA,__data"));
    }

    /// M2 (F2, shift): ten headers shifted over `__text` own only bytes no earlier
    /// section claims, so the payload keeps its share and is the one `PackedSection`.
    ///
    /// Each shifted header is a distinct 16 KiB range, so the section entropy pass would
    /// read about 216 KiB from a file of about 57 KiB. Its byte budget (the file length)
    /// runs out and the parse is partial (`StructureTruncated` 30), on top of the 55 and
    /// 75 the share gives (capped at 100). The extents have their own budget and still
    /// measure every byte once.
    #[test]
    fn macho_shifted_section_headers_do_not_dilute_the_share() {
        let place = |img: Img, payload: Vec<u8>| {
            let mut img = img;
            for i in 1..=10 {
                img.last_seg().repeats.push((format!("__t{i}"), 0, 64 * i));
            }
            img.seg("__DATA", 3, vec![("__data", payload)])
        };
        for (dlopen, score) in [(false, 85), (true, 100)] {
            let data = ms8_image(dlopen, place);
            let parsed = prx_sd_parsers::macho::parse_macho(&data).expect("shifted section headers");
            assert!(parsed.truncated, "the section entropy budget runs out");
            assert_ne!(parsed.entropy_skipped, [] as [usize; 0]);
            let result = analyze_bytes(&data);
            assert_eq!(packed_count(&result), 1, "{:?}", result.findings);
            assert_eq!(packed_name(&result), Some("__DATA,__data"));
            assert!(
                result
                    .findings
                    .contains(&Finding::StructureTruncated("Mach-O".to_string()))
            );
            assert_eq!(result.score, score, "{:?}", result.findings);
        }
    }

    /// M3 (F3): a payload in a segment without sections is measured.
    #[test]
    fn macho_payload_in_a_sectionless_segment_is_measured() {
        let result = assert_ms8_scores(|img, payload| {
            let mut img = img.seg("__PAY", 3, vec![]);
            img.last_seg().extra = payload;
            img
        });
        assert_eq!(packed_name(&result), Some("__PAY,(no section)"));
    }

    /// M4 (F3): a payload under a zero-fill section header is measured as the
    /// segment's unsectioned bytes.
    #[test]
    fn macho_payload_under_a_zero_fill_header_is_measured() {
        let result = assert_ms8_scores(|img, payload| {
            let mut img = img.seg("__DATA", 3, vec![("__bss", payload)]);
            img.last_seg().zerofill = true;
            img
        });
        assert_eq!(packed_name(&result), Some("__DATA,(no section)"));
    }

    /// M5 (F3): a payload after the last segment (overlay) is measured.
    #[test]
    fn macho_overlay_payload_is_measured() {
        let result = assert_ms8_scores(|img, payload| {
            let mut img = img;
            img.overlay = payload;
            img
        });
        assert_eq!(packed_name(&result), Some("(no segment)"));
    }

    /// M6: the structural path rescues section extents only. A W+X slice with a
    /// non-dominant high-entropy run outside sections gets no `PackedSection`; the same
    /// bytes as a section do.
    #[test]
    fn macho_structural_path_does_not_rescue_unsectioned_runs() {
        let blob = noise(8 * 1024, 17, 0xFF);
        let mut run = Img::new(CPU_X86_64, MH_DYLIB)
            .seg("__TEXT", 7, vec![("__text", noise(100 * 1024, 19, 0x3F))])
            .seg("__BLOB", 1, vec![]);
        run.last_seg().extra = blob.clone();
        run.dylibs = 1;
        let result = analyze_bytes(&run.build());
        assert!(
            result.findings.contains(&Finding::WritableCodeSection),
            "{:?}",
            result.findings
        );
        assert_eq!(packed_count(&result), 0, "{:?}", result.findings);

        let mut section = Img::new(CPU_X86_64, MH_DYLIB)
            .seg("__TEXT", 7, vec![("__text", noise(100 * 1024, 19, 0x3F))])
            .seg("__BLOB", 1, vec![("__blob", blob)]);
        section.dylibs = 1;
        let result = analyze_bytes(&section.build());
        assert_eq!(packed_count(&result), 1, "{:?}", result.findings);
    }

    /// M7: a 40 KiB payload with a 14 KiB zero tail in a sectionless segment is packed:
    /// the zero edge is split off and left out of the share. (The zero tail pulls the
    /// file's entropy below the `HighEntropy` line, so only the packed finding is pinned.)
    #[test]
    fn macho_zero_tail_is_split_off_an_unsectioned_payload() {
        let data = ms8_image(false, |img, payload| {
            let mut img = img.seg("__LINKEDIT", 1, vec![]);
            let mut extra = payload;
            extra.extend(std::iter::repeat_n(0u8, 14 * 1024));
            img.last_seg().extra = extra;
            img
        });
        let parsed = prx_sd_parsers::macho::parse_macho(&data).expect("synthetic Mach-O");
        let zero_edge = parsed.slices[0]
            .extents
            .iter()
            .any(|e| e.name == "__LINKEDIT,(no section)" && e.entropy == 0.0 && e.bytes >= 14 * 1024);
        assert!(zero_edge, "{:?}", parsed.slices[0].extents);
        let result = analyze_bytes(&data);
        assert_eq!(packed_count(&result), 1, "{:?}", result.findings);
        assert_eq!(packed_name(&result), Some("__LINKEDIT,(no section)"));
    }

    /// M8: random bytes in a fat file outside every slice (the fat remainder) score.
    #[test]
    fn macho_fat_remainder_blob_is_measured() {
        let mut benign = Img::new(CPU_ARM64, MH_DYLIB).seg("__TEXT", 5, vec![("__text", noise(16 * 1024, 23, 0x0F))]);
        benign.dylibs = 1;
        let benign = benign.build();
        let mut data = fat_of(&[&benign], 0x8000);
        let clean = analyze_bytes(&data);
        assert_eq!(packed_count(&clean), 0, "{:?}", clean.findings);
        data.extend_from_slice(&noise(64 * 1024, 29, 0xFF));
        let result = analyze_bytes(&data);
        assert_eq!(packed_name(&result), Some("(fat remainder)"), "{:?}", result.findings);
    }

    /// M9 (audit F-1): random bytes in an archive entry beside a Mach-O slice are
    /// measured with the fat remainder and score.
    #[test]
    fn macho_fat_archive_entry_payload_is_measured() {
        let mut benign = Img::new(CPU_ARM64, MH_DYLIB).seg("__TEXT", 5, vec![("__text", noise(16 * 1024, 23, 0x0F))]);
        benign.dylibs = 1;
        let benign = benign.build();
        let mut archive = b"!<arch>\n".to_vec();
        archive.extend_from_slice(&noise(64 * 1024, 29, 0xFF));
        let data = fat_of(&[&benign, &archive], 0x20000);
        let result = analyze_bytes(&data);
        assert_eq!(packed_name(&result), Some("(fat remainder)"), "{:?}", result.findings);
    }

    /// An `LC_MAIN` image whose `__TEXT` `vmaddr` lies below its `fileoff` drives
    /// goblin's unchecked entry-point arithmetic. It is a partial parse, Suspicious and
    /// not Clean, and no panic or wrapped value is involved.
    #[test]
    fn macho_unmappable_entry_point_is_partial_not_a_panic() {
        let mut img = Img::new(CPU_X86_64, MH_EXECUTE).seg("__TEXT", 5, vec![("__text", noise(16 * 1024, 11, 0x3F))]);
        img.main = true;
        img.dylibs = 1;
        let mut data = img.build();
        // The first load command is the `__TEXT` segment: vmaddr at 24, vmsize at 32,
        // fileoff at 40, filesize at 48. Four distinct values, with only the true fileoff
        // above vmaddr (audit F-5).
        let field = |data: &[u8], at: usize| u64::from_le_bytes(data[32 + at..32 + at + 8].try_into().unwrap());
        let (fileoff, filesize) = (field(&data, 40), field(&data, 48));
        assert!(
            fileoff > 0x40 && filesize > fileoff,
            "fileoff {fileoff:#x}, filesize {filesize:#x}"
        );
        data[32 + 24..32 + 32].copy_from_slice(&(fileoff - 0x10).to_le_bytes());
        data[32 + 32..32 + 40].copy_from_slice(&0x20u64.to_le_bytes());
        let parsed = prx_sd_parsers::macho::parse_macho(&data).expect("parsed without the entry point");
        assert!(parsed.truncated);
        let result = analyze_bytes(&data);
        assert!(
            result
                .findings
                .iter()
                .any(|f| matches!(f, Finding::StructureTruncated(_))),
            "{:?}",
            result.findings
        );
        assert_ne!(result.threat_level, ThreatLevel::Clean);
    }

    fn packed_in(sections: Vec<SectionInfo>) -> bool {
        let parsed = thin_info("dylib", sections, LINKED, &[]);
        has_packed(&analyze_parsed(&plain_bytes(&[]), &parsed))
    }

    /// H17: the boundaries of MS-1 and MS-2.
    #[test]
    fn macho_packed_section_boundaries() {
        // Entropy: 7.5 is packed-grade, 7.49 is not.
        assert!(packed_in(vec![sec("__DATA,__x", 4096, 7.5)]));
        assert!(!packed_in(vec![sec("__DATA,__x", 4096, 7.49)]));
        // Size: above 512 bytes.
        assert!(packed_in(vec![sec("__DATA,__x", 513, 7.9)]));
        assert!(!packed_in(vec![sec("__DATA,__x", 512, 7.9)]));
        // Share: exactly half counts, one measured byte more does not.
        assert!(packed_in(vec![
            sec("__DATA,__x", 1000, 7.9),
            sec("__TEXT,__text", 1000, 5.0)
        ]));
        assert!(!packed_in(vec![
            sec("__DATA,__x", 1000, 7.9),
            sec("__TEXT,__text", 1001, 5.0)
        ]));
        // Padding: below 1.0 bit is out of the denominator, 1.0 is in.
        assert!(packed_in(vec![
            sec("__DATA,__x", 1000, 7.9),
            sec("__DATA,__pad", 1001, 0.99)
        ]));
        assert!(!packed_in(vec![
            sec("__DATA,__x", 1000, 7.9),
            sec("__DATA,__pad", 1001, 1.0)
        ]));
    }

    /// Without `slices` (hand-built or old data) all sections are one slice with no
    /// structural facts.
    #[test]
    fn macho_without_slices_is_one_slice_without_structure() {
        let parsed = ParsedFile::MachO(MachOInfo {
            is_64bit: true,
            cpu_type: "arm64".to_string(),
            file_type: "execute".to_string(),
            sections: vec![sec("__TEXT,__text", 100 * 1024, 6.0), sec("__DATA,__blob", 8192, 7.9)],
            imports: vec![],
            truncated: false,
            entropy_skipped: vec![],
            slices: vec![],
            unmapped: vec![],
        });
        let result = analyze_parsed(&plain_bytes(&[]), &parsed);
        assert_eq!(result.findings, Vec::<Finding>::new());
    }

    /// A packed-grade section in the second slice of a two-slice value counts against
    /// that slice's bytes only.
    #[test]
    fn macho_slice_ranges_select_the_sections_measured() {
        let sections = vec![
            sec("__TEXT,__text", 512 * 1024, 6.0),
            sec("__TEXT,__text", 1024, 6.0),
            sec("__DATA,__blob", 8192, 7.9),
        ];
        let slices = vec![slice_of("dylib", 0, 1, LINKED), slice_of("dylib", 1, 2, LINKED)];
        let parsed = ParsedFile::MachO(MachOInfo {
            is_64bit: true,
            cpu_type: "x86_64".to_string(),
            file_type: "dylib".to_string(),
            sections,
            imports: vec![],
            truncated: false,
            entropy_skipped: vec![],
            slices,
            unmapped: vec![],
        });
        let result = analyze_parsed(&plain_bytes(&[]), &parsed);
        assert_eq!(packed_count(&result), 1, "{:?}", result.findings);
    }

    // ── P010 D-4: interim Mach-O weights (amendment section 17) ──

    /// The behaviour finding of `result`, if any.
    fn behaviour_of(result: &HeuristicResult) -> Option<(MachOShape, u32)> {
        result.findings.iter().find_map(|f| match f {
            Finding::MachOBehaviour { shape, points } => Some((*shape, *points)),
            _ => None,
        })
    }

    /// An ordinary linked thin image of `file_type`: 64 KiB of code at 6 bits.
    fn plain_image(file_type: &str, imports: &[&str]) -> ParsedFile {
        thin_info(file_type, vec![sec("__TEXT,__text", 64 * 1024, 6.0)], LINKED, imports)
    }

    /// A linked thin image of `file_type` whose 16 KiB `__DATA,__data` at 7.9 dominates
    /// its 4 KiB of code (one `PackedSection`, 25).
    fn packed_image(file_type: &str, imports: &[&str]) -> ParsedFile {
        let sections = vec![sec("__TEXT,__text", 4096, 6.0), sec("__DATA,__data", 16 * 1024, 7.9)];
        thin_info(file_type, sections, LINKED, imports)
    }

    /// File bytes with entropy above 7.2 (64 KiB of random data) carrying `strings`.
    fn noisy_bytes(strings: &[&str]) -> Vec<u8> {
        let mut b = noise(64 * 1024, 37, 0xFF);
        for s in strings {
            b.extend_from_slice(s.as_bytes());
            b.push(0);
        }
        b
    }

    /// A plain executable with `imports` whose low-entropy bytes carry `strings`.
    fn plain_score(imports: &[&str], strings: &[&str]) -> HeuristicResult {
        analyze_parsed(&plain_bytes(strings), &plain_image("execute", imports))
    }

    /// The score and behaviour shape of `plain_score(imports, strings)`.
    fn assert_plain(imports: &[&str], strings: &[&str], score: u32, shape: Option<MachOShape>) {
        let result = plain_score(imports, strings);
        assert_eq!(result.score, score, "{imports:?} {strings:?}: {:?}", result.findings);
        assert_eq!(
            behaviour_of(&result).map(|(found, _)| found),
            shape,
            "{imports:?} {strings:?}"
        );
    }

    fn count_of(result: &HeuristicResult, wanted: fn(&Finding) -> bool) -> usize {
        result.findings.iter().filter(|f| wanted(f)).count()
    }

    /// D1: every listed import and string has its category of 17.3.1, and a Mach-O file
    /// never yields `SuspiciousApi`.
    #[test]
    fn macho_indicator_tables_are_complete() {
        use MachOCategory as C;
        let imports = [
            ("ptrace", C::AntiDebug),
            ("dlopen", C::CodeLoading),
            ("NSTask", C::ProcessExecution),
            ("system", C::ProcessExecution),
            ("popen", C::ProcessExecution),
            ("SecKeychainCopyDefault", C::CredentialAccess),
            ("IOServiceGetMatchingService", C::Fingerprinting),
        ];
        assert_eq!(prx_sd_parsers::macho::SUSPICIOUS_IMPORTS.len(), imports.len());
        for entry in prx_sd_parsers::macho::SUSPICIOUS_IMPORTS {
            assert!(
                MACHO_IMPORT_CATEGORIES.iter().any(|(name, _)| name == entry),
                "{entry} has no category row"
            );
        }
        for (entry, category) in imports {
            assert_eq!(macho_import_category(entry), category, "{entry}");
        }
        for (alias, entry) in prx_sd_parsers::macho::SUSPICIOUS_IMPORT_ALIASES {
            assert_ne!(macho_import_category(entry), C::Unclassified, "{alias}");
        }
        assert_eq!(macho_import_category("unlisted"), C::Unclassified);

        let strings: [(&[u8], C); 11] = [
            (b"osascript", C::ProcessExecution),
            (b"DYLD_INSERT_LIBRARIES", C::Injection),
            (b"LaunchAgents", C::Persistence),
            (b"LaunchDaemons", C::Persistence),
            (b"security find-generic-pass", C::AttackCommand),
            (b"spctl --master-disable", C::AttackCommand),
            (b"com.apple.quarantine", C::QuarantineRemoval),
            (b"xattr -d", C::QuarantineRemoval),
            (b"screencapture", C::Surveillance),
            (b"AVCaptureSession", C::Surveillance),
            (b"CGWindowListCreateImage", C::Surveillance),
        ];
        assert_eq!(MACHO_STRING_CATEGORIES, &strings[..]);

        let all_strings: Vec<&str> = MACHO_STRING_CATEGORIES
            .iter()
            .map(|(bytes, _)| std::str::from_utf8(bytes).expect("ASCII pattern"))
            .collect();
        let all_imports = [
            "_ptrace",
            "_dlopen",
            "_OBJC_CLASS_$_NSTask",
            "_system$UNIX2003",
            "_popen",
            "_SecKeychainCopyDefault",
            "_IOServiceGetMatchingServices",
        ];
        for result in [
            plain_score(&all_imports, &all_strings),
            analyze_parsed(&noisy_bytes(&all_strings), &packed_image("dylib", &all_imports)),
        ] {
            assert_eq!(
                count_of(&result, |f| matches!(f, Finding::SuspiciousApi(_) | Finding::AntiDebug)),
                0,
                "{:?}",
                result.findings
            );
            assert_eq!(count_of(&result, |f| matches!(f, Finding::MachOString { .. })), 11);
            assert_eq!(count_of(&result, |f| matches!(f, Finding::MachOImport { .. })), 7);
            assert_eq!(count_of(&result, |f| matches!(f, Finding::MachOBehaviour { .. })), 1);
        }
    }

    /// D2: each category alone (one indicator, no structure) scores 0, its indicator is
    /// the only finding and no `MachOBehaviour` is emitted. An attack command alone is
    /// row R1 (D4), so it is not a capability here.
    #[test]
    fn macho_each_category_alone_scores_nothing() {
        for (name, category) in MACHO_IMPORT_CATEGORIES {
            let symbol = format!("_{name}");
            let result = plain_score(&[symbol.as_str()], &[]);
            assert_eq!(result.score, 0, "{symbol}: {:?}", result.findings);
            assert_eq!(result.threat_level, ThreatLevel::Clean);
            assert_eq!(
                result.findings,
                [Finding::MachOImport {
                    symbol,
                    category: *category,
                }]
            );
        }
        for (bytes, category) in MACHO_STRING_CATEGORIES {
            if *category == MachOCategory::AttackCommand {
                continue;
            }
            let text = std::str::from_utf8(bytes).expect("ASCII pattern");
            let result = plain_score(&[], &[text]);
            assert_eq!(result.score, 0, "{text}: {:?}", result.findings);
            assert_eq!(result.threat_level, ThreatLevel::Clean);
            assert_eq!(
                result.findings,
                [Finding::MachOString {
                    text: text.to_string(),
                    category: *category,
                }]
            );
        }
    }

    /// D3: legitimate host profiles score exactly 0. `hdiutil` has four listed imports,
    /// so a leak of the 3-API bonus would make it 15.
    #[test]
    fn macho_host_profiles_score_nothing() {
        let profiles: [(&str, &str, &[&str], &[&str]); 6] = [
            ("ssh", "execute", &["_dlopen", "_popen", "_system"], &[]),
            (
                "hdiutil",
                "execute",
                &["_IOServiceGetMatchingService", "_dlopen", "_popen", "_system"],
                &[],
            ),
            (
                "mDNSResponder",
                "execute",
                &["_IOServiceGetMatchingServices", "_SecKeychainCopyDefault", "_dlopen"],
                &[],
            ),
            (
                "kextcache",
                "execute",
                &["_IOServiceGetMatchingService", "_OBJC_CLASS_$_NSTask", "_dlopen"],
                &[],
            ),
            (
                "asan runtime",
                "dylib",
                &["_dlopen", "_popen"],
                &["DYLD_INSERT_LIBRARIES"],
            ),
            (
                "screen sharing",
                "dylib",
                &["_IOServiceGetMatchingService", "_dlopen", "_popen"],
                &["screencapture", "AVCaptureSession", "CGWindowListCreateImage"],
            ),
        ];
        for (name, file_type, imports, strings) in profiles {
            let result = analyze_parsed(&plain_bytes(strings), &plain_image(file_type, imports));
            assert_eq!(result.score, 0, "{name}: {:?}", result.findings);
            assert_eq!(result.threat_level, ThreatLevel::Clean, "{name}");
            assert_eq!(behaviour_of(&result), None, "{name}");
            assert_eq!(
                count_of(&result, |f| matches!(f, Finding::SuspiciousApi(_))),
                0,
                "{name}"
            );
            assert_eq!(result.findings.len(), imports.len() + strings.len(), "{name}");
        }
    }

    /// D4: R1, an attack command alone is 40, and still 40 with `osascript`.
    #[test]
    fn macho_attack_command_alone_is_suspicious() {
        for command in ["security find-generic-pass", "spctl --master-disable"] {
            for strings in [vec![command], vec![command, "osascript"]] {
                let result = plain_score(&[], &strings);
                assert_eq!(result.score, 40, "{strings:?}: {:?}", result.findings);
                assert_eq!(result.threat_level, ThreatLevel::Suspicious);
                assert_eq!(behaviour_of(&result), Some((MachOShape::AttackCommand, 40)));
            }
        }
    }

    /// D5: R2, persistence with execution, surveillance or credential access.
    #[test]
    fn macho_persistence_with_action_is_suspicious() {
        let r2 = Some(MachOShape::PersistenceWithAction);
        assert_plain(&["_OBJC_CLASS_$_NSTask"], &["LaunchAgents"], 40, r2);
        assert_plain(&["_system"], &["LaunchDaemons"], 40, r2);
        assert_plain(&[], &["LaunchAgents", "screencapture"], 40, r2);
        assert_plain(&["_SecKeychainCopyDefault"], &["LaunchAgents"], 40, r2);
        assert_plain(&[], &["LaunchAgents"], 0, None);
        assert_plain(&["_ptrace"], &["LaunchAgents"], 0, None);
    }

    /// D6: R3, injection with persistence. `DYLD_INSERT_LIBRARIES` with `dlopen` is 0
    /// (D-4a), and `dlopen` is neither execution nor injection.
    #[test]
    fn macho_injection_with_persistence_is_suspicious() {
        let r3 = Some(MachOShape::InjectionWithPersistence);
        assert_plain(&[], &["DYLD_INSERT_LIBRARIES", "LaunchAgents"], 40, r3);
        assert_plain(&["_dlopen"], &["DYLD_INSERT_LIBRARIES", "LaunchAgents"], 40, r3);
        assert_plain(&["_dlopen"], &["DYLD_INSERT_LIBRARIES"], 0, None);
        assert_plain(&["_dlopen"], &["LaunchAgents"], 0, None);
        assert_plain(&["_dlopen"], &["com.apple.quarantine"], 0, None);
    }

    /// D7: R4, quarantine removal with execution.
    #[test]
    fn macho_quarantine_removal_with_execution_is_suspicious() {
        let r4 = Some(MachOShape::QuarantineRemovalWithExecution);
        assert_plain(&["_OBJC_CLASS_$_NSTask"], &["com.apple.quarantine"], 40, r4);
        assert_plain(&["_popen"], &["xattr -d"], 40, r4);
        assert_plain(&[], &["com.apple.quarantine"], 0, None);
    }

    /// D8: R5, anti-debugging or injection with obfuscation. High file entropy counts as
    /// obfuscation but leaves no `HighEntropy` finding without structure; a packed
    /// section counts as obfuscation, and R5 beats R6.
    #[test]
    fn macho_evasion_with_obfuscation() {
        let below_packed_grade = || {
            vec![
                sec("__TEXT,__text", 64 * 1024, 7.1),
                sec("__TEXT,__const", 16 * 1024, 7.45),
            ]
        };
        let r5 = Some((MachOShape::EvasionWithObfuscation, 30));

        let fairplay = thin_info(
            "execute",
            below_packed_grade(),
            LINKED,
            &["_ptrace", "_IOServiceGetMatchingService", "_dlopen"],
        );
        let result = analyze_parsed(&noisy_bytes(&[]), &fairplay);
        assert_eq!(result.score, 30, "{:?}", result.findings);
        assert_eq!(result.threat_level, ThreatLevel::Suspicious);
        assert!(!has_high_entropy(&result), "{:?}", result.findings);
        assert!(!has_packed(&result), "{:?}", result.findings);
        assert_eq!(behaviour_of(&result), r5);

        let injector = thin_info("execute", below_packed_grade(), LINKED, &["_dlopen"]);
        let result = analyze_parsed(&noisy_bytes(&["DYLD_INSERT_LIBRARIES"]), &injector);
        assert_eq!(result.score, 30, "{:?}", result.findings);
        assert_eq!(behaviour_of(&result), r5);

        assert_plain(&["_ptrace"], &[], 0, None);

        let result = analyze_parsed(&plain_bytes(&[]), &packed_image("execute", &["_ptrace"]));
        assert!(!has_high_entropy(&result), "{:?}", result.findings);
        assert_eq!(result.score, 55, "{:?}", result.findings);
        assert_eq!(behaviour_of(&result), r5);
    }

    /// D9: R6 and W-3. `dlopen` counts under packer structure only in an executable.
    #[test]
    fn macho_capability_under_packer_structure() {
        /// File type, import, high entropy, expected score, expected behaviour.
        type Case = (&'static str, &'static str, bool, u32, Option<(MachOShape, u32)>);
        let r6 = Some((MachOShape::CapabilityUnderPackerStructure, 20));
        let cases: [Case; 5] = [
            ("dylib", "_OBJC_CLASS_$_NSTask", false, 45, r6),
            ("dylib", "_dlopen", false, 25, None),
            // The Widevine CDM profile.
            ("dylib", "_dlopen", true, 55, None),
            ("execute", "_dlopen", true, 75, r6),
            // The `mds` profile.
            ("execute", "_IOServiceGetMatchingService", false, 45, r6),
        ];
        for (file_type, import, high_entropy, score, behaviour) in cases {
            let data = if high_entropy {
                noisy_bytes(&[])
            } else {
                plain_bytes(&[])
            };
            let result = analyze_parsed(&data, &packed_image(file_type, &[import]));
            assert_eq!(result.score, score, "{file_type} {import}: {:?}", result.findings);
            assert_eq!(behaviour_of(&result), behaviour, "{file_type} {import}");
            assert_eq!(has_high_entropy(&result), high_entropy, "{:?}", result.findings);
        }

        // S1d at byte level: the H8 image with `DYLD_INSERT_LIBRARIES` and `dlopen`.
        let data = ms8_image(true, |img, payload| {
            let mut img = img.seg("__DATA", 3, vec![("__data", payload)]);
            img.overlay = b"DYLD_INSERT_LIBRARIES\0".to_vec();
            img
        });
        let result = analyze_bytes(&data);
        assert_eq!(packed_name(&result), Some("__DATA,__data"), "{:?}", result.findings);
        assert!(has_high_entropy(&result), "{:?}", result.findings);
        assert_eq!(result.score, 85, "{:?}", result.findings);
        assert_eq!(behaviour_of(&result), Some((MachOShape::EvasionWithObfuscation, 30)));
    }

    /// D10: rows do not add. The scenario 23 indicators match R1, R2 and R3 and score
    /// exactly 40, named by the lowest row.
    #[test]
    fn macho_behaviour_rows_do_not_add() {
        let result = plain_score(
            &["_dlopen", "_system", "_ptrace"],
            &[
                "DYLD_INSERT_LIBRARIES",
                "LaunchAgents",
                "security find-generic-pass",
                "spctl --master-disable",
                "osascript",
            ],
        );
        assert_eq!(result.score, 40, "{:?}", result.findings);
        assert_eq!(result.threat_level, ThreatLevel::Suspicious);
        assert_eq!(count_of(&result, |f| matches!(f, Finding::MachOBehaviour { .. })), 1);
        assert_eq!(behaviour_of(&result), Some((MachOShape::AttackCommand, 40)));
    }

    /// D11: the cap of 59 applies without packer structure only.
    #[test]
    fn macho_uncorroborated_score_is_capped() {
        let sections = || vec![sec("__TEXT,__text", 64 * 1024, 6.0)];
        let data = plain_bytes(&["LaunchAgents"]);

        let mut info = thin_value("execute", sections(), LINKED, &["_OBJC_CLASS_$_NSTask"]);
        info.truncated = true;
        let result = analyze_parsed(&data, &ParsedFile::MachO(info));
        assert_eq!(result.score, 59, "{:?}", result.findings);
        assert_eq!(result.threat_level, ThreatLevel::Suspicious);
        assert_eq!(behaviour_of(&result), Some((MachOShape::PersistenceWithAction, 40)));

        let wx = Facts { wx: true, ..LINKED };
        let mut info = thin_value("execute", sections(), wx, &["_OBJC_CLASS_$_NSTask"]);
        info.truncated = true;
        let result = analyze_parsed(&data, &ParsedFile::MachO(info));
        assert_eq!(result.score, 90, "{:?}", result.findings);
        assert_eq!(result.threat_level, ThreatLevel::Malicious);

        let dropper = thin_info("execute", sections(), wx, &["_OBJC_CLASS_$_NSTask"]);
        let result = analyze_parsed(&plain_bytes(&["com.apple.quarantine", "xattr -d"]), &dropper);
        assert_eq!(result.score, 60, "{:?}", result.findings);
        assert_eq!(result.threat_level, ThreatLevel::Malicious);
    }

    /// D12: W-4. Without packer structure high file entropy leaves no `HighEntropy`;
    /// with a dominant packed section it stays.
    #[test]
    fn macho_high_entropy_needs_packer_structure() {
        let result = analyze_parsed(&noisy_bytes(&["LaunchAgents"]), &plain_image("execute", &[]));
        assert_eq!(
            result.findings,
            [Finding::MachOString {
                text: "LaunchAgents".to_string(),
                category: MachOCategory::Persistence,
            }]
        );
        assert_eq!(result.score, 0);

        let result = analyze_parsed(&noisy_bytes(&[]), &packed_image("dylib", &[]));
        assert!(has_high_entropy(&result), "{:?}", result.findings);
        assert_eq!(result.score, 55, "{:?}", result.findings);
    }

    /// D13: `executable` is any slice of type `execute`, or the file type when there are
    /// no slices.
    #[test]
    fn macho_executable_reads_every_slice() {
        let two_slices = |second: &str| {
            let sections = vec![
                sec("__TEXT,__text", 4096, 6.0),
                sec("__DATA,__data", 16 * 1024, 7.9),
                sec("__TEXT,__text", 64 * 1024, 6.0),
            ];
            ParsedFile::MachO(MachOInfo {
                is_64bit: true,
                cpu_type: "arm64".to_string(),
                file_type: "dylib".to_string(),
                sections,
                imports: vec!["_dlopen".to_string()],
                truncated: false,
                entropy_skipped: vec![],
                slices: vec![slice_of("dylib", 0, 2, LINKED), slice_of(second, 2, 1, LINKED)],
                unmapped: vec![],
            })
        };
        let sliceless = |file_type: &str| {
            ParsedFile::MachO(MachOInfo {
                is_64bit: true,
                cpu_type: "arm64".to_string(),
                file_type: file_type.to_string(),
                sections: vec![sec("__TEXT,__text", 4096, 6.0), sec("__DATA,__data", 16 * 1024, 7.9)],
                imports: vec!["_dlopen".to_string()],
                truncated: false,
                entropy_skipped: vec![],
                slices: vec![],
                unmapped: vec![],
            })
        };
        let r6 = Some((MachOShape::CapabilityUnderPackerStructure, 20));
        for (parsed, score, behaviour) in [
            (two_slices("execute"), 45, r6),
            (two_slices("dylib"), 25, None),
            (sliceless("execute"), 45, r6),
            (sliceless("dylib"), 25, None),
        ] {
            let result = analyze_parsed(&plain_bytes(&[]), &parsed);
            assert_eq!(packed_count(&result), 1, "{:?}", result.findings);
            assert_eq!(result.score, score, "{:?}", result.findings);
            assert_eq!(behaviour_of(&result), behaviour);
        }
    }

    /// D14: the display texts of the new findings, every shape and every category.
    #[test]
    fn macho_finding_display_texts() {
        let import = Finding::MachOImport {
            symbol: "_OBJC_CLASS_$_NSTask".to_string(),
            category: MachOCategory::ProcessExecution,
        };
        assert_eq!(
            import.to_string(),
            "Mach-O import (process execution): _OBJC_CLASS_$_NSTask"
        );
        let string = Finding::MachOString {
            text: "LaunchDaemons".to_string(),
            category: MachOCategory::Persistence,
        };
        assert_eq!(string.to_string(), "Mach-O string (persistence): LaunchDaemons");
        let behaviour = Finding::MachOBehaviour {
            shape: MachOShape::PersistenceWithAction,
            points: 40,
        };
        assert_eq!(
            behaviour.to_string(),
            "Mach-O behaviour: persistence with execution, surveillance or credential access"
        );

        let shapes = [
            (MachOShape::AttackCommand, "attack command"),
            (
                MachOShape::PersistenceWithAction,
                "persistence with execution, surveillance or credential access",
            ),
            (MachOShape::InjectionWithPersistence, "dylib injection with persistence"),
            (
                MachOShape::QuarantineRemovalWithExecution,
                "quarantine removal with process execution",
            ),
            (
                MachOShape::EvasionWithObfuscation,
                "anti-debugging or injection with obfuscation",
            ),
            (
                MachOShape::CapabilityUnderPackerStructure,
                "capability under packer structure",
            ),
        ];
        for (shape, text) in shapes {
            assert_eq!(shape.to_string(), text);
        }

        let categories = [
            (MachOCategory::CodeLoading, "code loading"),
            (MachOCategory::ProcessExecution, "process execution"),
            (MachOCategory::Injection, "dylib injection"),
            (MachOCategory::Persistence, "persistence"),
            (MachOCategory::AntiDebug, "anti-debugging"),
            (MachOCategory::Fingerprinting, "hardware fingerprinting"),
            (MachOCategory::CredentialAccess, "credential access"),
            (MachOCategory::QuarantineRemoval, "quarantine removal"),
            (MachOCategory::Surveillance, "surveillance"),
            (MachOCategory::AttackCommand, "attack command"),
            (MachOCategory::Unclassified, "unclassified"),
        ];
        for (category, text) in categories {
            assert_eq!(category.to_string(), text);
        }
    }

    /// D15: the new variants survive a serde round trip, and a result serialised
    /// without them still deserialises.
    #[test]
    fn macho_findings_serde_round_trip() {
        let result = HeuristicResult {
            score: 40,
            threat_level: ThreatLevel::Suspicious,
            findings: vec![
                Finding::MachOImport {
                    symbol: "_OBJC_CLASS_$_NSTask".to_string(),
                    category: MachOCategory::ProcessExecution,
                },
                Finding::MachOString {
                    text: "com.apple.quarantine".to_string(),
                    category: MachOCategory::QuarantineRemoval,
                },
                Finding::MachOBehaviour {
                    shape: MachOShape::QuarantineRemovalWithExecution,
                    points: 40,
                },
            ],
        };
        let json = serde_json::to_string(&result).expect("serialise");
        let back: HeuristicResult = serde_json::from_str(&json).expect("deserialise");
        assert_eq!(back.score, result.score);
        assert_eq!(back.threat_level, result.threat_level);
        assert_eq!(back.findings, result.findings);

        let old = r#"{"score":85,"threat_level":"Malicious","findings":[{"HighEntropy":7.5},
            {"SuspiciousApi":"_ptrace"},{"PackedSection":{"name":"__DATA,__data","entropy":7.9}},
            "NoImports",{"StructureTruncated":"Mach-O"}]}"#;
        let old: HeuristicResult = serde_json::from_str(old).expect("result without the new variants");
        assert_eq!(old.score, 85);
        assert_eq!(old.findings.len(), 5);
        assert_eq!(old.findings[1], Finding::SuspiciousApi("_ptrace".to_string()));
    }
}
