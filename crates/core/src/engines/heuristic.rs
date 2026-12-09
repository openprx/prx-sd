//! Engine `heuristic`: format parsing and the heuristic score, with the
//! fixed score mapping (30 Suspicious, 60 Malicious; P010 E0 section 1).

use std::sync::Arc;

use prx_sd_engine::{
    Artefact, Authority, CostClass, DetectOutcome, Detector, EngineCore, EngineCtx, EngineDescriptor, EngineId,
    EngineIdError, EngineKind, EngineState, InputMode, Limits, RunStatus, ScanObject,
};
use prx_sd_heuristic::HeuristicEngine;

use crate::result::{Detection, DetectionType, LevelSource, Severity, ThreatLevel};

/// The heuristic layer; reads the object as one buffer of at most
/// `max_file_size` bytes.
pub struct HeuristicDetector {
    descriptor: EngineDescriptor,
    heuristic: Arc<HeuristicEngine>,
    max_file_size: u64,
}

impl HeuristicDetector {
    /// The engine over `heuristic`.
    pub fn new(heuristic: Arc<HeuristicEngine>, max_file_size: u64) -> Result<Self, EngineIdError> {
        let descriptor = EngineDescriptor::new(
            EngineId::new("heuristic")?,
            EngineKind::Detector,
            semver::Version::new(1, 0, 0),
            InputMode::Buffer {
                max_bytes: max_file_size,
            },
            CostClass::Moderate,
            Authority::new(Severity::High, false),
            Limits::new(5_000, 0, 64 * 1024 * 1024, max_file_size),
        )
        .with_needs(vec![Artefact::FileKind, Artefact::Parsed]);
        Ok(Self {
            descriptor,
            heuristic,
            max_file_size,
        })
    }
}

impl EngineCore for HeuristicDetector {
    fn descriptor(&self) -> &EngineDescriptor {
        &self.descriptor
    }

    fn state(&self) -> EngineState {
        EngineState::Ready
    }

    fn content_version(&self) -> Option<String> {
        None
    }
}

impl Detector for HeuristicDetector {
    fn detect(&self, obj: &ScanObject, ctx: &mut EngineCtx<'_>) -> DetectOutcome {
        let data = match obj.buffer(ctx, self.max_file_size) {
            Ok(data) => data,
            Err(limit) => return DetectOutcome::stopped(limit),
        };
        // The type comes from the whole buffer, not from the object's kind:
        // that kind is decided from the first `PREFIX_LEN` bytes, and a fat
        // Mach-O with `JAVA_MIN_MAJOR` or more entries is recognised only from
        // slice offsets that may lie past them (`magic::detect_magic`). A
        // parse failure is unparsed data, except a Mach-O, which is scored as
        // a partial parse (`crate::scanner::heuristic_input`).
        let (_, parsed) = crate::scanner::heuristic_input(&data);
        let heur = self.heuristic.analyze(&data, &parsed);
        let level = ThreatLevel::from_score(heur.score);
        if level == ThreatLevel::Clean {
            return DetectOutcome::nothing();
        }
        let details = heur.findings.iter().map(|f| format!("heuristic: {f}")).collect();
        let name = format!("Heuristic.Score.{}", heur.score);
        let severity = if level == ThreatLevel::Malicious {
            Severity::High
        } else {
            Severity::Medium
        };
        let mut detection = Detection::new(DetectionType::Heuristic, severity, LevelSource::HeuristicScore, &name);
        detection.score = Some(heur.score);
        DetectOutcome::new(vec![detection], details, RunStatus::Complete)
    }
}
