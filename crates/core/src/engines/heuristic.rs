//! Engine `heuristic`: format parsing and the heuristic score, with the
//! fixed score mapping (30 Suspicious, 60 Malicious; P010 E0 section 1).

use std::sync::Arc;

use prx_sd_engine::{
    Artefact, Authority, CostClass, DetectOutcome, Detector, EngineCore, EngineCtx, EngineDescriptor, EngineId,
    EngineIdError, EngineKind, EngineState, FileKind, InputMode, Limits, RunStatus, ScanObject,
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
        let parsed = prx_sd_parsers::parse(&data, parser_type(obj.file_kind()));
        // A minimal `ParsedFile::Unparsed` when parsing failed.
        let unparsed = prx_sd_parsers::ParsedFile::Unparsed {
            file_type: prx_sd_parsers::FileType::Unknown,
            size: data.len(),
        };
        let heur = self.heuristic.analyze(&data, parsed.as_ref().unwrap_or(&unparsed));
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

/// The parser crate's file type for an object kind.
const fn parser_type(kind: FileKind) -> prx_sd_parsers::FileType {
    match kind {
        FileKind::Pe => prx_sd_parsers::FileType::PE,
        FileKind::Elf => prx_sd_parsers::FileType::ELF,
        FileKind::MachO => prx_sd_parsers::FileType::MachO,
        FileKind::Pdf => prx_sd_parsers::FileType::PDF,
        FileKind::Zip => prx_sd_parsers::FileType::Zip,
        FileKind::Gzip => prx_sd_parsers::FileType::Gzip,
        FileKind::Tar => prx_sd_parsers::FileType::Tar,
        FileKind::OfficeLegacy => prx_sd_parsers::FileType::OfficeLegacy,
        FileKind::Script => prx_sd_parsers::FileType::Script,
        FileKind::SevenZip => prx_sd_parsers::FileType::SevenZip,
        _ => prx_sd_parsers::FileType::Unknown,
    }
}
