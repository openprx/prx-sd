//! The ML-use gate shared by `prx-bench-scan` (the purpose gate of design
//! 5.4) and `prx-bench-tool check-features` (the training-input check).

use detection_bench_schema::enums::MlUse;
use detection_bench_schema::manifest::{Delivery, ManifestRecord};
use detection_bench_schema::sources::SourcesFile;

/// Sources whose terms need a recorded consent before any ML use.
pub fn needs_consent(source: &str) -> bool {
    matches!(source, "mb" | "mb-daily")
}

/// True if the delivery may be used for any ML purpose: its own terms and its
/// source record both say `allowed` (and a consent reference exists where the
/// source requires one).
pub fn ml_engine_allowed(delivery: &Delivery, sources: &SourcesFile) -> bool {
    let source = delivery.source.as_str();
    let own = delivery.terms.ml_use.permits_ml();
    let record = sources
        .get(source)
        .and_then(|s| s.ml_use)
        .unwrap_or(MlUse::Unknown)
        .permits_ml();
    let consent = !needs_consent(source) || delivery.terms.consent_ref.is_some();
    own && record && consent
}

/// True if at least one delivery of the record passes the gate.
pub fn record_allows_ml(record: &ManifestRecord, sources: &SourcesFile) -> bool {
    record.deliveries.iter().any(|d| ml_engine_allowed(d, sources))
}
