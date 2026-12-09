//! Engine `hash`: MD5, SHA-1 and SHA-256 of the object, looked up in the
//! hash signatures (P010 E0 section 1, today's hash layer; P007 batch 3
//! hash model).

use std::sync::Arc;

use prx_sd_engine::{
    Authority, CostClass, DetectOutcome, Detector, EngineCore, EngineCtx, EngineDescriptor, EngineError, EngineId,
    EngineIdError, EngineKind, EngineState, InputMode, Limits, Placement, RunStatus, ScanObject,
};
use prx_sd_signatures::{DigestStream, HashSignatures};
use tracing::debug;

use crate::result::{Detection, DetectionType, LevelSource, Severity};

/// Bytes hashed per read.
const CHUNK: usize = 1024 * 1024;

/// Known-bad hash lookup. Mandatory; runs first (cheap) and over a stream,
/// so it also covers objects too large for the buffer engines.
pub struct HashEngine {
    descriptor: EngineDescriptor,
    signatures: Arc<HashSignatures>,
}

impl HashEngine {
    /// The engine over `signatures`.
    pub fn new(signatures: Arc<HashSignatures>) -> Result<Self, EngineIdError> {
        let descriptor = EngineDescriptor::new(
            EngineId::new("hash")?,
            EngineKind::Detector,
            semver::Version::new(1, 0, 0),
            InputMode::Stream,
            CostClass::Cheap,
            Authority::new(Severity::Critical, false),
            Limits::new(10_000, 4_000, 1024 * 1024, 0),
        )
        .with_placement(Placement::HostOnly)
        .mandatory();
        Ok(Self { descriptor, signatures })
    }
}

impl EngineCore for HashEngine {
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

impl Detector for HashEngine {
    fn detect(&self, obj: &ScanObject, ctx: &mut EngineCtx<'_>) -> DetectOutcome {
        let mut digests = DigestStream::new();
        let mut chunk = vec![0u8; CHUNK];
        let mut reader = obj.reader(ctx);
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => digests.update(chunk.get(..n).unwrap_or_default()),
                Err(limit) => return DetectOutcome::stopped(limit),
            }
        }
        // The size of a sized MD5 or SHA-1 entry is the number of bytes read.
        let size = digests.len();
        match self.signatures.lookup_digests(&digests.finish(), size) {
            Ok(Some(name)) => {
                debug!(path = %obj.identity().display_path.display(), threat = %name, "hash match");
                let detection = Detection::new(DetectionType::Hash, Severity::High, LevelSource::HashMatch, &name);
                DetectOutcome::new(
                    vec![detection],
                    vec![format!("hash match: {name}")],
                    RunStatus::Complete,
                )
            }
            Ok(None) => DetectOutcome::nothing(),
            Err(err) => DetectOutcome::failed(EngineError::Io {
                detail: EngineError::capped_detail(&format!("{err:#}")),
            }),
        }
    }
}
