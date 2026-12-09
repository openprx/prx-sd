//! The orchestrator: plans the engines for one object, runs them, and merges
//! their outputs (P010 E0 contract section 5).
//!
//! Batch E1 runs every engine in process and in sequence. The plan is the
//! engines whose claims match the object's kind, whose state is not
//! `Failed` and whose platform matches, ordered by cost (cheap first);
//! engines gated `OnlyIfNoFinding` run last. A `Buffer` engine meets an
//! object above its limit with `Incomplete { Size }` without running, and the
//! object then carries `Incomplete::Object { Size }`: never Clean (contract
//! 6.5 as amended by R-1). A panic inside an engine is caught and recorded as
//! a failed run (contract 5.2). Per-engine deadlines (R1), scan workers (R2),
//! extractors (D1) and context engines arrive in later batches.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::{Duration, Instant};

use prx_sd_engine::{
    CostClass, DetectOutcome, Detector, EngineCtx, EngineError, EngineNotes, EngineRun, EngineState, FileKind, Gate,
    InputMode, Limit, MergeInputs, MergePolicy, OutcomeKind, Platform, RunStatus, ScanObject, merge,
};
use prx_sd_safefs::FileStamp;
use tracing::{debug, warn};

use crate::magic::{self, FileType};
use crate::result::{Detection, EvidenceOrigin, Incomplete, LevelSource, ScanResult, Severity};

/// The longest an engine may run on one object in batch E1: the host
/// maximum of contract 7.1 (1 h). Tighter per-engine deadlines are R1.
const HOST_MAX_ENGINE: Duration = Duration::from_secs(3600);

/// How one object is scanned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ScanOptions {
    /// Skip Expensive detectors after a decisive finding (contract 5.4);
    /// false for an all-engines scan and the harness.
    pub short_circuit: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self { short_circuit: true }
    }
}

/// Plans, runs and merges the engines for each object.
pub struct Orchestrator {
    detectors: Vec<Arc<dyn Detector>>,
}

impl std::fmt::Debug for Orchestrator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ids: Vec<&str> = self.detectors.iter().map(|d| d.descriptor().id.as_str()).collect();
        f.debug_struct("Orchestrator").field("detectors", &ids).finish()
    }
}

/// What the runs of one object produced so far.
#[derive(Default)]
struct Collected {
    runs: Vec<EngineRun>,
    findings: Vec<Detection>,
    notes: Vec<EngineNotes>,
    incompletes: Vec<Incomplete>,
    /// The largest `Buffer` limit an engine was skipped or stopped at for
    /// size, if any.
    size_limit: Option<u64>,
    /// The largest size an engine saw when it stopped for size: more than
    /// the size at open when the file grew while it was read.
    size_seen: u64,
}

impl Orchestrator {
    /// An orchestrator over `detectors`, in registration order (the order
    /// within one cost class).
    pub const fn new(detectors: Vec<Arc<dyn Detector>>) -> Self {
        Self { detectors }
    }

    /// Scan `obj`: classify it, run the planned engines, merge.
    pub fn scan(&self, obj: &mut ScanObject, opts: ScanOptions) -> ScanResult {
        let start = Instant::now();
        let kind = file_kind(magic::detect_magic(obj.prefix()));
        obj.classify(kind);
        let obj: &ScanObject = obj;
        let size = obj.identity().size;
        let plan = self.plan(obj);
        debug!(path = %obj.identity().display_path.display(), ?kind, engines = plan.len(), "scan plan");
        prefetch(obj, &plan);

        let mut collected = Collected::default();
        let (gated, ungated): (Vec<_>, Vec<_>) =
            plan.iter().partition(|d| d.descriptor().gate == Gate::OnlyIfNoFinding);
        for detector in ungated {
            let descriptor = detector.descriptor();
            if opts.short_circuit && descriptor.cost == CostClass::Expensive && self.decisive(&collected.findings) {
                collected.runs.push(skipped(detector.as_ref()));
                continue;
            }
            run_one(detector.as_ref(), obj, size, &mut collected);
        }
        for detector in gated {
            if collected.findings.iter().any(|d| d.severity >= Severity::Low) {
                collected.runs.push(skipped(detector.as_ref()));
            } else {
                run_one(detector.as_ref(), obj, size, &mut collected);
            }
        }

        if let Some(limit) = collected.size_limit {
            collected.incompletes.push(Incomplete::Object {
                limit: Limit::Size {
                    size: size.max(collected.size_seen),
                    limit,
                },
            });
        }
        let mut identity = obj.identity().clone();
        if identity.stamp.is_some() {
            identity.stamp = FileStamp::stable(identity.stamp, obj.current_stamp());
            if identity.stamp.is_none() {
                debug!(path = %identity.display_path.display(), "file changed while it was scanned; no identity recorded for it");
            }
        }
        let policy = self.policy();
        merge(
            &MergeInputs {
                object: &identity,
                runs: &collected.runs,
                findings: &collected.findings,
                notes: &collected.notes,
                annotations: &[],
                incompletes: &collected.incompletes,
                children: &[],
                scan_time_ms: elapsed_ms(start),
            },
            &policy,
        )
    }

    /// The engines for `obj`: claims match, state not `Failed`, platform
    /// matches; cheap before moderate before expensive, registration order
    /// within a class.
    fn plan(&self, obj: &ScanObject) -> Vec<Arc<dyn Detector>> {
        let platform = Platform::current();
        let mut plan: Vec<Arc<dyn Detector>> = self
            .detectors
            .iter()
            .filter(|d| {
                let descriptor = d.descriptor();
                descriptor.claims.matches(obj.file_kind(), obj.prefix(), obj.name())
                    && !matches!(d.state(), EngineState::Failed { .. })
                    && platform.is_none_or(|p| descriptor.platforms.contains(&p))
            })
            .cloned()
            .collect();
        plan.sort_by_key(|d| d.descriptor().cost);
        plan
    }

    /// The short-circuit predicate (contract 5.4): a finding at High or
    /// above from an engine that is not raise-only, whose level source is a
    /// hash match or an uncapped YARA source.
    fn decisive(&self, findings: &[Detection]) -> bool {
        findings.iter().any(|d| {
            let raise_only = self
                .detectors
                .iter()
                .find(|det| Some(&det.descriptor().id) == d.engine.as_ref())
                .is_none_or(|det| det.descriptor().authority.raise_only);
            let source_decisive = match d.level_source {
                LevelSource::HashMatch => true,
                LevelSource::RuleSeverity
                | LevelSource::RuleScore
                | LevelSource::RuleThreatLevel
                | LevelSource::RuleCategory
                | LevelSource::RuleTag
                | LevelSource::SourceDefault
                | LevelSource::ShippedOverride
                | LevelSource::UserOverride => !d.capped,
                _ => false,
            };
            d.severity >= Severity::High && !raise_only && source_decisive
        })
    }

    /// The merge policy: every engine's authority, and the mandatory engines
    /// that failed to load.
    fn policy(&self) -> MergePolicy {
        self.detectors.iter().fold(MergePolicy::new(), |policy, d| {
            let descriptor = d.descriptor();
            let policy = policy.with_engine(descriptor.id.clone(), descriptor.authority);
            if descriptor.mandatory && matches!(d.state(), EngineState::Failed { .. }) {
                policy.with_unavailable(descriptor.id.clone())
            } else {
                policy
            }
        })
    }
}

/// Run `detector` on `obj` and record what it produced.
fn run_one(detector: &dyn Detector, obj: &ScanObject, size: u64, collected: &mut Collected) {
    let descriptor = detector.descriptor();
    let id = descriptor.id.clone();
    let started = Instant::now();
    let mut ctx = EngineCtx::new(HOST_MAX_ENGINE, descriptor.default_limits.max_input_bytes, None);
    let too_large = match descriptor.input {
        InputMode::Buffer { max_bytes } if size > max_bytes => Some(max_bytes),
        _ => None,
    };
    let outcome = too_large.map_or_else(
        || {
            catch_unwind(AssertUnwindSafe(|| detector.detect(obj, &mut ctx))).unwrap_or_else(|_| {
                warn!(engine = %id, path = %obj.identity().display_path.display(), "engine panicked");
                DetectOutcome::failed(EngineError::Internal {
                    detail: "engine panicked".to_owned(),
                })
            })
        },
        |limit| DetectOutcome::stopped(Limit::Size { size, limit }),
    );
    // Skipped for size, or cut short by growth past the limit.
    if let RunStatus::Incomplete {
        limit: Limit::Size { size: seen, limit },
    } = &outcome.status
    {
        collected.size_limit = collected.size_limit.max(Some(*limit));
        collected.size_seen = collected.size_seen.max(*seen);
    }
    collected.runs.push(EngineRun::new(
        id.clone(),
        descriptor.version.to_string(),
        detector.content_version(),
        if too_large.is_some() {
            OutcomeKind::Skipped
        } else {
            OutcomeKind::Findings
        },
        outcome.status.clone(),
        elapsed_ms(started),
        ctx.bytes_read(),
    ));
    collected.findings.extend(outcome.findings.into_iter().map(|mut d| {
        d.engine = Some(id.clone());
        d.origin = EvidenceOrigin::Host;
        d
    }));
    // Only the yara-x engine may report its own (P008 tier) entries.
    collected.incompletes.extend(outcome.incomplete.into_iter().filter(|e| {
        id.as_str() == "yara-x" && matches!(e, Incomplete::YaraTimeLimit { .. } | Incomplete::YaraError { .. })
    }));
    collected.notes.push(EngineNotes::new(
        id,
        outcome.details,
        outcome.self_match_rescans,
        outcome.self_match_rescan_ms,
    ));
}

/// Read the object once for the `Buffer` engines that will run on it. The
/// stream engines then read the same bytes from memory, so every engine
/// sees one content and the file is read once, as before the port.
fn prefetch(obj: &ScanObject, plan: &[Arc<dyn Detector>]) {
    let size = obj.identity().size;
    let limit = plan
        .iter()
        .filter_map(|d| match d.descriptor().input {
            InputMode::Buffer { max_bytes } if size <= max_bytes => Some(max_bytes),
            _ => None,
        })
        .max();
    if let Some(limit) = limit {
        let mut ctx = EngineCtx::new(HOST_MAX_ENGINE, 0, None);
        if let Err(limit) = obj.buffer(&mut ctx, limit) {
            debug!(path = %obj.identity().display_path.display(), ?limit, "object not read for the buffer engines");
        }
    }
}

/// The record of a run that was skipped (short-circuit or gate).
fn skipped(detector: &dyn Detector) -> EngineRun {
    let descriptor = detector.descriptor();
    EngineRun::new(
        descriptor.id.clone(),
        descriptor.version.to_string(),
        detector.content_version(),
        OutcomeKind::Skipped,
        RunStatus::Complete,
        0,
        0,
    )
}

/// The object kind of a magic-byte file type.
pub const fn file_kind(file_type: FileType) -> FileKind {
    match file_type {
        FileType::PE => FileKind::Pe,
        FileType::ELF => FileKind::Elf,
        FileType::MachO => FileKind::MachO,
        FileType::PDF => FileKind::Pdf,
        FileType::Zip => FileKind::Zip,
        FileType::SevenZip => FileKind::SevenZip,
        FileType::Tar => FileKind::Tar,
        FileType::Gzip => FileKind::Gzip,
        FileType::Office => FileKind::OfficeLegacy,
        FileType::Script => FileKind::Script,
        FileType::Unknown => FileKind::Unknown,
    }
}

/// Milliseconds elapsed since `start`.
fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}
