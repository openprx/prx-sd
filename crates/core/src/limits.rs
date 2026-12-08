//! Time limits of a memory scan (P008 batch 2 design 7.2 and 7.3).
//!
//! Every region gets the per-file limits of [`ScanLimits::for_scan`]; a
//! process has a budget of four times tier 2's limit. A region whose YARA
//! tier stopped, and the regions not reached within the budget, make the
//! process result incomplete, and an incomplete result is never Clean.
//! Kept apart from the Linux-only memory scanner so the fold is tested on
//! every platform.

use std::time::Duration;

use prx_sd_signatures::yara::{RuleTier, YaraScan, YaraScanStatus, disk_limit_secs};
use prx_sd_signatures::{ScanLimits, YaraEngine};

use crate::result::{Incomplete, ThreatLevel, incomplete_name};

/// Tier 2's limits per process in a memory scan (design 7.2).
pub const PROCESS_BUDGET_FACTOR: u64 = 4;

/// The time limits of the memory scan of one process, and what it did not
/// cover.
#[derive(Debug, Clone)]
pub struct ProcessScanLimits {
    timeout_per_file_ms: u64,
    budget: Duration,
    incomplete: Vec<Incomplete>,
}

impl ProcessScanLimits {
    /// The limits for `timeout_per_file_ms` (`ScanConfig`): a budget of
    /// [`PROCESS_BUDGET_FACTOR`] times tier 2's limit.
    pub const fn new(timeout_per_file_ms: u64) -> Self {
        Self {
            timeout_per_file_ms,
            budget: Duration::from_secs(disk_limit_secs(timeout_per_file_ms).saturating_mul(PROCESS_BUDGET_FACTOR)),
            incomplete: Vec::new(),
        }
    }

    /// The process budget.
    pub const fn budget(&self) -> Duration {
        self.budget
    }

    /// The YARA limits of a region of `len` bytes.
    pub fn region_limits(&self, len: usize) -> ScanLimits {
        ScanLimits::for_scan(u64::try_from(len).unwrap_or(u64::MAX), self.timeout_per_file_ms)
    }

    /// Whether the next region may still be scanned, `elapsed` after the
    /// process scan started. Once the budget is spent the process is marked
    /// incomplete ([`Incomplete::ProcessBudget`]) and every later region is
    /// refused.
    pub fn admit(&mut self, elapsed: Duration) -> bool {
        if elapsed < self.budget {
            return true;
        }
        self.add(Incomplete::ProcessBudget {
            limit_ms: u64::try_from(self.budget.as_millis()).unwrap_or(u64::MAX),
        });
        false
    }

    /// Scan one region of `data` with `yara` under [`Self::region_limits`],
    /// and record how each tier ended ([`Self::record_region`]).
    pub fn scan_region(&mut self, yara: &YaraEngine, data: &[u8]) -> YaraScan {
        let scan = yara.scan(data, &self.region_limits(data.len()));
        self.record_region(scan.tiers.iter().map(|t| (t.tier, &t.status)));
        scan
    }

    /// Record how each YARA tier of one region's scan ended.
    pub fn record_region<'a>(&mut self, tiers: impl IntoIterator<Item = (RuleTier, &'a YaraScanStatus)>) {
        for (tier, status) in tiers {
            if let Some(entry) = crate::result::incomplete_of_tier(tier, status) {
                self.add(entry);
            }
        }
    }

    /// Add `entry` once.
    fn add(&mut self, entry: Incomplete) {
        if !self.incomplete.contains(&entry) {
            self.incomplete.push(entry);
        }
    }

    /// The process verdict and threat name from the folded region matches
    /// (`level`, `name`), and the incomplete entries. An incomplete process
    /// is never Clean: it becomes Suspicious with the incomplete name; a
    /// verdict from the regions that were scanned stands.
    pub fn finish(self, level: ThreatLevel, name: Option<String>) -> (ThreatLevel, Option<String>, Vec<Incomplete>) {
        if self.incomplete.is_empty() || level != ThreatLevel::Clean {
            return (level, name, self.incomplete);
        }
        let name = incomplete_name(&self.incomplete).to_string();
        (ThreatLevel::Suspicious, Some(name), self.incomplete)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::result::{INCOMPLETE_ERROR_NAME, INCOMPLETE_TIME_LIMIT_NAME};

    #[test]
    fn region_timeout_marks_process_incomplete() {
        let mut limits = ProcessScanLimits::new(30_000);
        let complete = YaraScanStatus::Complete;
        let timed_out = YaraScanStatus::TimedOut { limit_secs: 30 };
        limits.record_region([(RuleTier::Builtin, &complete), (RuleTier::Disk, &complete)]);
        limits.record_region([(RuleTier::Builtin, &complete), (RuleTier::Disk, &timed_out)]);
        // The same stop in a later region is recorded once.
        limits.record_region([(RuleTier::Builtin, &complete), (RuleTier::Disk, &timed_out)]);
        let (level, name, incomplete) = limits.finish(ThreatLevel::Clean, None);
        assert_eq!(level, ThreatLevel::Suspicious);
        assert_eq!(name.as_deref(), Some(INCOMPLETE_TIME_LIMIT_NAME));
        assert_eq!(
            incomplete,
            [Incomplete::YaraTimeLimit {
                tier: RuleTier::Disk,
                limit_ms: 30_000
            }]
        );

        // A Malicious region verdict stands beside the stop.
        let mut limits = ProcessScanLimits::new(30_000);
        limits.record_region([(RuleTier::Disk, &timed_out)]);
        let (level, name, incomplete) = limits.finish(ThreatLevel::Malicious, Some("EICAR_Test_File".into()));
        assert_eq!(
            (level, name.as_deref()),
            (ThreatLevel::Malicious, Some("EICAR_Test_File"))
        );
        assert_eq!(incomplete.len(), 1);

        // A failed tier alone gives the error name.
        let mut limits = ProcessScanLimits::new(30_000);
        let failed = YaraScanStatus::Failed { error: "x".into() };
        limits.record_region([(RuleTier::Builtin, &failed)]);
        let (level, name, _) = limits.finish(ThreatLevel::Clean, None);
        assert_eq!(
            (level, name.as_deref()),
            (ThreatLevel::Suspicious, Some(INCOMPLETE_ERROR_NAME))
        );

        // Every region complete: Clean stays Clean.
        let mut limits = ProcessScanLimits::new(30_000);
        limits.record_region([(RuleTier::Builtin, &complete), (RuleTier::Disk, &complete)]);
        assert_eq!(
            limits.finish(ThreatLevel::Clean, None),
            (ThreatLevel::Clean, None, Vec::new())
        );
    }

    #[test]
    #[allow(clippy::unwrap_used, clippy::expect_used)]
    fn region_scan_uses_the_per_file_limits() {
        // Audit F2 (2c): a memory region is scanned under the per-file
        // limits, so a region the disk rules cannot finish stops at L and
        // marks the process incomplete. Inert: the slow regex shape of
        // design 2.1 on repeated text. On a thread, so a scan without a
        // limit fails the test after 10 s instead of running for hours.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("slow.yar"),
            r"rule Slow_Release_Agent { strings: $r = /echo\s[^\n]{0,120}>\s*[^\s]*release_agent/ condition: $r }",
        )
        .unwrap();
        let yara = YaraEngine::load_rules(dir.path()).unwrap();
        let region = b">release_agent".repeat(2 * 1024 * 1024 / 14);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut limits = ProcessScanLimits::new(2000);
            let scan = limits.scan_region(&yara, &region);
            let _ = tx.send((scan, limits));
        });
        let (scan, limits) = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the region scan must stop at its 2 s limit");
        let disk = scan.tiers.iter().find(|t| t.tier == RuleTier::Disk).expect("disk tier");
        assert_eq!(disk.status, YaraScanStatus::TimedOut { limit_secs: 2 });
        let (level, _, incomplete) = limits.finish(ThreatLevel::Clean, None);
        assert_eq!(level, ThreatLevel::Suspicious);
        assert_eq!(
            incomplete,
            [Incomplete::YaraTimeLimit {
                tier: RuleTier::Disk,
                limit_ms: 2000
            }]
        );
    }

    #[test]
    fn process_budget_marks_incomplete() {
        // 4 × L: L = 2 s for 1500 ms, so the budget is 8 s.
        let mut limits = ProcessScanLimits::new(1500);
        assert_eq!(limits.budget(), Duration::from_secs(8));
        assert_eq!(ProcessScanLimits::new(30_000).budget(), Duration::from_secs(120));
        assert!(limits.admit(Duration::ZERO));
        assert!(limits.admit(Duration::from_millis(7_999)));
        assert!(!limits.admit(Duration::from_secs(8)));
        assert!(!limits.admit(Duration::from_secs(9)));
        let (level, name, incomplete) = limits.finish(ThreatLevel::Clean, None);
        assert_eq!(level, ThreatLevel::Suspicious);
        assert_eq!(name.as_deref(), Some(INCOMPLETE_TIME_LIMIT_NAME));
        assert_eq!(incomplete, [Incomplete::ProcessBudget { limit_ms: 8_000 }]);
        // Regions get the per-file limits.
        let limits = ProcessScanLimits::new(1500);
        let region = limits.region_limits(16 * 1024 * 1024);
        assert_eq!(region.builtin, Some(Duration::from_secs(8)));
        assert_eq!(region.disk, Some(Duration::from_secs(2)));
    }
}
