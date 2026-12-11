//! What the service reports about default protection (contract A29d): the
//! tier, the degraded rows and the reason it does not block, from the
//! service's phase and the reports of its components. Portable, so the
//! rules are tested on every platform.

use prx_sd_realtime::taint::{Refusal, Tier, TierDecision};
use prx_sd_sdk::{B0Tier, DegradedRow, DetectOnlyReason};

/// A rule of the B0 core (acceptance 6): PROTECTED needs every one of them
/// enforcing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CoreRule {
    /// A1, credential and secret stores.
    A1,
    /// A3, persistence locations.
    A3,
    /// A6, security tools and sd itself.
    A6,
    /// V1, versioned modification of pre-existing files.
    V1,
    /// Rule M, the stop of a tree on mass destruction.
    M,
}

impl CoreRule {
    /// Every core rule.
    pub const ALL: [Self; 5] = [Self::A1, Self::A3, Self::A6, Self::V1, Self::M];
}

/// What one component of the service reports.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ComponentReport {
    /// The core rules the component enforces now.
    pub enforcing: Vec<CoreRule>,
    /// The degraded rows the component states now (`DegradedRow` bits).
    pub degraded: u32,
    /// The component failed (attach, ready or its worker): what it enforces
    /// no longer counts.
    pub failed: bool,
}

impl ComponentReport {
    /// A report of a component that failed.
    pub fn failed() -> Self {
        Self {
            failed: true,
            ..Self::default()
        }
    }
}

/// Where the service is with default protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Default protection does not run: not root, not built with eBPF, not
    /// Linux, the probes chose tier off, or the start failed.
    Off,
    /// The programs are attached but not active yet: the kernel trust map
    /// is being filled from the trust index.
    Starting,
    /// The first-run baseline is running (P000-D8): nothing is governed
    /// before it ends.
    BaselinePending,
    /// The programs act.
    Active,
}

/// The status the beacon reports for B0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct B0Status {
    pub tier: B0Tier,
    pub degraded: u32,
    /// Why B0 does not let the service block; `None` when the core is up.
    pub reason: Option<DetectOnlyReason>,
}

impl B0Status {
    /// Default protection off.
    pub const OFF: Self = Self {
        tier: B0Tier::Off,
        degraded: 0,
        reason: Some(DetectOnlyReason::DefaultProtectionOff),
    };
}

/// The wire tier of a probe decision.
pub const fn wire_tier(decision: &TierDecision) -> B0Tier {
    match (decision.tier, decision.refusal) {
        (Tier::Tier1, Some(Refusal::Lsm)) => B0Tier::T1Lsm,
        (Tier::Tier1, Some(Refusal::FmodRet)) => B0Tier::T1FmodRet,
        // Tier 1 without a refusal path cannot refuse in the kernel: it is
        // reported as what it does, tier 2.
        (Tier::Tier1, None) | (Tier::Tier2, _) => B0Tier::T2,
        (Tier::Off, _) => B0Tier::Off,
    }
}

/// The degraded rows that follow from the tier alone (design 1.9), which the
/// service core states itself: D-NS always; D-A2a and D-V1 in tier 2 or
/// without the tier 1 path hooks; D-MAP in tier 2; D-ROOT in tier 2 while a
/// governed process has root credentials. The rows of a layer that is not
/// running are not stated: its core rule is then not enforcing, which
/// already keeps the service from PROTECTED.
pub const fn core_rows(decision: &TierDecision, governed_root: bool) -> u32 {
    let mut rows = DegradedRow::OtherNamespaces.mask();
    let tier2 = matches!(wire_tier(decision), B0Tier::T2);
    if tier2 || !decision.path_rows {
        rows |= DegradedRow::A2RootUnlink.mask() | DegradedRow::V1PathTruncate.mask();
    }
    if tier2 {
        rows |= DegradedRow::MappedTrustedWrite.mask();
        if governed_root {
            rows |= DegradedRow::TaintedRootT2.mask();
        }
    }
    rows
}

/// The status of B0 for a phase, the probe decision and the component
/// reports. The tier is reported once the programs are attached; PROTECTED
/// (no reason) only when the programs act and every core rule is enforced
/// by a component that has not failed.
pub fn status(phase: Phase, decision: &TierDecision, core_degraded: u32, reports: &[ComponentReport]) -> B0Status {
    let tier = wire_tier(decision);
    if phase == Phase::Off || tier == B0Tier::Off {
        return B0Status::OFF;
    }
    let live = reports.iter().filter(|r| !r.failed);
    let degraded = live.clone().fold(core_degraded, |acc, r| acc | r.degraded);
    let reason = match phase {
        Phase::Off | Phase::Starting => Some(DetectOnlyReason::DefaultProtectionOff),
        Phase::BaselinePending => Some(DetectOnlyReason::BaselinePending),
        Phase::Active => {
            let enforced = |rule: &CoreRule| live.clone().any(|r| r.enforcing.contains(rule));
            (!CoreRule::ALL.iter().all(enforced)).then_some(DetectOnlyReason::DefaultProtectionOff)
        }
    };
    B0Status { tier, degraded, reason }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decision(tier: Tier, refusal: Option<Refusal>, path_rows: bool) -> TierDecision {
        TierDecision {
            tier,
            refusal,
            off_reason: None,
            task_storage: true,
            persistent: true,
            path_rows,
            btrfs_key: true,
            cgroup_freeze: true,
        }
    }

    fn all_core() -> ComponentReport {
        ComponentReport {
            enforcing: CoreRule::ALL.to_vec(),
            ..ComponentReport::default()
        }
    }

    #[test]
    fn wire_tier_follows_the_probe_decision() {
        let cases = [
            (Tier::Tier1, Some(Refusal::Lsm), B0Tier::T1Lsm),
            (Tier::Tier1, Some(Refusal::FmodRet), B0Tier::T1FmodRet),
            (Tier::Tier1, None, B0Tier::T2),
            (Tier::Tier2, None, B0Tier::T2),
            (Tier::Tier2, Some(Refusal::Lsm), B0Tier::T2),
            (Tier::Off, None, B0Tier::Off),
        ];
        for (tier, refusal, wire) in cases {
            assert_eq!(wire_tier(&decision(tier, refusal, true)), wire, "{tier:?} {refusal:?}");
        }
    }

    #[test]
    fn core_rows_follow_tier_and_tainted_root() {
        use DegradedRow as R;
        let t1 = decision(Tier::Tier1, Some(Refusal::Lsm), true);
        assert_eq!(core_rows(&t1, true), R::OtherNamespaces.mask());
        let t1_no_path = decision(Tier::Tier1, Some(Refusal::Lsm), false);
        assert_eq!(
            core_rows(&t1_no_path, false),
            R::OtherNamespaces.mask() | R::A2RootUnlink.mask() | R::V1PathTruncate.mask()
        );
        let t2 = decision(Tier::Tier2, None, false);
        let base = R::OtherNamespaces.mask()
            | R::A2RootUnlink.mask()
            | R::V1PathTruncate.mask()
            | R::MappedTrustedWrite.mask();
        assert_eq!(core_rows(&t2, false), base);
        assert_eq!(core_rows(&t2, true), base | R::TaintedRootT2.mask());
    }

    /// Off, or not started: tier off and `default_protection_off`, never a
    /// silent pass.
    #[test]
    fn status_off_whatever_the_components_say() {
        let t1 = decision(Tier::Tier1, Some(Refusal::Lsm), true);
        assert_eq!(status(Phase::Off, &t1, 0, &[all_core()]), B0Status::OFF);
        let off = decision(Tier::Off, None, false);
        for phase in [Phase::Starting, Phase::BaselinePending, Phase::Active] {
            assert_eq!(status(phase, &off, 1, &[all_core()]), B0Status::OFF, "{phase:?}");
        }
    }

    #[test]
    fn status_reason_follows_the_phase() {
        let t2 = decision(Tier::Tier2, None, true);
        let rows = DegradedRow::OtherNamespaces.mask();
        assert_eq!(
            status(Phase::Starting, &t2, rows, &[all_core()]),
            B0Status {
                tier: B0Tier::T2,
                degraded: rows,
                reason: Some(DetectOnlyReason::DefaultProtectionOff)
            }
        );
        assert_eq!(
            status(Phase::BaselinePending, &t2, rows, &[all_core()]).reason,
            Some(DetectOnlyReason::BaselinePending)
        );
        assert_eq!(status(Phase::Active, &t2, rows, &[all_core()]).reason, None);
    }

    /// PROTECTED needs every core rule from a live component; a failed
    /// component's rules and rows do not count; rows are the union.
    #[test]
    fn status_protected_only_with_every_core_rule() {
        let t1 = decision(Tier::Tier1, Some(Refusal::FmodRet), true);
        assert_eq!(
            status(Phase::Active, &t1, 0, &[]).reason,
            Some(DetectOnlyReason::DefaultProtectionOff)
        );
        let partial = ComponentReport {
            enforcing: vec![CoreRule::A1, CoreRule::A3, CoreRule::A6, CoreRule::V1],
            degraded: DegradedRow::SessionBus.mask(),
            failed: false,
        };
        let m = ComponentReport {
            enforcing: vec![CoreRule::M],
            degraded: DegradedRow::X11Session.mask(),
            failed: false,
        };
        assert_eq!(
            status(Phase::Active, &t1, 0, std::slice::from_ref(&partial)).reason,
            Some(DetectOnlyReason::DefaultProtectionOff)
        );
        let both = status(Phase::Active, &t1, 1, &[partial.clone(), m.clone()]);
        assert_eq!(both.reason, None);
        assert_eq!(both.tier, B0Tier::T1FmodRet);
        assert_eq!(
            both.degraded,
            1 | DegradedRow::SessionBus.mask() | DegradedRow::X11Session.mask()
        );
        let failed_m = ComponentReport { failed: true, ..m };
        let down = status(Phase::Active, &t1, 0, &[partial, failed_m]);
        assert_eq!(down.reason, Some(DetectOnlyReason::DefaultProtectionOff));
        assert_eq!(down.degraded, DegradedRow::SessionBus.mask());
    }
}
