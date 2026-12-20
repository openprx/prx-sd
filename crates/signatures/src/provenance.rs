//! Rule source provenance ledger, license distribution gate, `ClamAV` import
//! accounting, and Wilson 95% confidence interval helpers (Q2).

use serde::{Deserialize, Serialize};

/// License verification state of a rule or signature feed.
///
/// Only `Verified` sources may be included in distributable signature bundles;
/// `PendingReview` and `Restricted` sources remain quarantined from release
/// packaging.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenseStatus {
    Verified,
    PendingReview,
    Restricted,
}

/// Provenance record for one upstream rule or hash source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSourceProvenance {
    pub source_id: String,
    pub upstream_version: String,
    pub fetched_at: String,
    pub author: String,
    pub content_sha256: String,
    pub license_status: LicenseStatus,
    pub license_evidence: String,
    pub distributable_scope: String,
    pub revocation_method: String,
    pub owner: String,
}

impl RuleSourceProvenance {
    /// Whether this source is permitted into a distributable signature bundle.
    ///
    /// An author string alone never substitutes for verified license evidence.
    #[must_use]
    pub fn is_distributable(&self) -> bool {
        self.license_status == LicenseStatus::Verified
            && !self.license_evidence.trim().is_empty()
            && !self.revocation_method.trim().is_empty()
            && !self.owner.trim().is_empty()
            && self.content_sha256.len() == 64
    }
}

/// Accounting of a `ClamAV` signature import (Q2).
///
/// Unloaded `.ndb` / `.ldb` records are tracked explicitly and excluded from
/// [`Self::effective_count`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClamAvImportLedger {
    pub declared: usize,
    pub imported: usize,
    pub skipped: usize,
    pub parse_failed: usize,
    pub unloaded_ndb_ldb: usize,
}

impl ClamAvImportLedger {
    /// Effective active signature count (strictly imported entries; never
    /// counts unloaded NDB/LDB or skipped entries).
    #[must_use]
    pub const fn effective_count(&self) -> usize {
        self.imported
    }
}

/// Compute the 95% Wilson score confidence interval for `successes / total`.
///
/// Returns `None` when `total == 0` (denominators of zero are reported as `N/A`).
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn wilson_ci_95(successes: u64, total: u64) -> Option<(f64, f64)> {
    if total == 0 || successes > total {
        return None;
    }
    let z = 1.959_963_984_540_054_f64;
    let z2 = z * z;
    let n = total as f64;
    let p = (successes as f64) / n;
    let denom = 1.0 + z2 / n;
    let center = (p + z2 / (2.0 * n)) / denom;
    let half = (z * (p.mul_add(1.0 - p, z2 / (4.0 * n)) / n).sqrt()) / denom;
    Some(((center - half).max(0.0), (center + half).min(1.0)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn pending_license_cannot_distribute_even_with_author() {
        let mut src = RuleSourceProvenance {
            source_id: "community-yara".into(),
            upstream_version: "2026-12-01".into(),
            fetched_at: "2026-12-20T00:00:00Z".into(),
            author: "Some Author".into(),
            content_sha256: "a".repeat(64),
            license_status: LicenseStatus::PendingReview,
            license_evidence: String::new(),
            distributable_scope: "internal-only".into(),
            revocation_method: "remove-from-manifest".into(),
            owner: "sec-eng".into(),
        };
        assert!(!src.is_distributable());

        src.license_status = LicenseStatus::Verified;
        assert!(
            !src.is_distributable(),
            "empty license evidence must still block distribution"
        );

        src.license_evidence = "Apache-2.0 LICENSE file SHA256".into();
        assert!(src.is_distributable());
    }

    #[test]
    fn clamav_effective_count_excludes_unloaded_ndb_ldb_and_wilson_handles_zero() {
        let ledger = ClamAvImportLedger {
            declared: 100,
            imported: 60,
            skipped: 10,
            parse_failed: 5,
            unloaded_ndb_ldb: 25,
        };
        assert_eq!(ledger.effective_count(), 60);
        assert_eq!(wilson_ci_95(0, 0), None);
        let (lo, hi) = wilson_ci_95(5, 100).unwrap();
        assert!(lo > 0.01 && lo < 0.05 && hi > 0.05 && hi < 0.12, "lo={lo} hi={hi}");
    }
}
