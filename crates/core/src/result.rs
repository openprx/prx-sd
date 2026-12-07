//! Result types of a scan. Defined in `prx-sd-engine` since P010 batch E1
//! and re-exported here unchanged, so every caller keeps its imports.

pub use prx_sd_engine::result::*;
use prx_sd_signatures::yara::YaraScanStatus;

/// The entry for the scan of one YARA tier that ended with `status`; `None`
/// when it completed.
pub const fn incomplete_of_tier(tier: RuleTier, status: &YaraScanStatus) -> Option<Incomplete> {
    match status {
        YaraScanStatus::Complete => None,
        YaraScanStatus::TimedOut { limit_secs } => Some(Incomplete::YaraTimeLimit {
            tier,
            limit_ms: limit_secs.saturating_mul(1000),
        }),
        _ => Some(Incomplete::YaraError { tier }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incomplete_of_tier_maps_each_status() {
        assert_eq!(incomplete_of_tier(RuleTier::Disk, &YaraScanStatus::Complete), None);
        assert_eq!(
            incomplete_of_tier(RuleTier::Disk, &YaraScanStatus::TimedOut { limit_secs: 2 }),
            Some(Incomplete::YaraTimeLimit {
                tier: RuleTier::Disk,
                limit_ms: 2000
            })
        );
        assert_eq!(
            incomplete_of_tier(RuleTier::Builtin, &YaraScanStatus::Failed { error: "x".into() }),
            Some(Incomplete::YaraError {
                tier: RuleTier::Builtin
            })
        );
    }

    /// P010 E0 section 12: the moved types are reachable at their old paths
    /// (a compile test).
    #[test]
    fn result_types_reexported_from_core() {
        let d: crate::result::Detection = crate::Detection::new(
            crate::DetectionType::Hash,
            crate::Severity::High,
            crate::LevelSource::HashMatch,
            "H",
        );
        let r: crate::result::ScanResult = crate::ScanResult::clean("/x", 0).with_detection(d);
        let _: Option<crate::result::SkipReason> = r.skipped.clone();
        let _: Vec<crate::Incomplete> = r.incomplete.clone();
        let _: crate::result::ActionBasis<'_> = r.action_basis();
        let _: crate::result::ExclusionArea = crate::ExclusionArea::Rules;
        let _: crate::RuleTier = prx_sd_signatures::yara::RuleTier::Builtin;
        assert_eq!(r.threat_level, crate::ThreatLevel::Clean);
    }
}
