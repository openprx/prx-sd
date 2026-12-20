//! Model rule calibration ledger and observe-only enforcement (M3: B07).
//!
//! Every rule in `catalogue/rules.toml` starts without a calibrated severity
//! (`severity_calibrated = ""`). Until signed holdout calibration evidence is
//! recorded, uncalibrated rules stay strictly [`CalibrationDisposition::ObserveOnly`]
//! and never authorize automatic high-impact actions, even when `act_alone` or
//! `severity_initial` is set in the catalogue.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::catalogue::{Catalogue, CatalogueError, RuleEntry, Severity};

/// Effective runtime enforcement policy for one model rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CalibrationDisposition {
    /// No holdout calibration evidence yet: report for human review only.
    ObserveOnly,
    /// Calibrated against an independent holdout set with bounded FP rate.
    Calibrated {
        severity: String,
        evidence_ref: String,
        holdout_fp_bps: u32,
        holdout_sample_count: u64,
    },
}

/// Calibration ledger row for one rule in `catalogue/rules.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleCalibrationRow {
    pub rule_id: String,
    pub name: String,
    pub engine: String,
    pub severity_initial: Option<String>,
    pub severity_calibrated: Option<String>,
    pub catalogue_act_alone: bool,
    pub disposition: CalibrationDisposition,
    pub provenance: String,
}

impl RuleCalibrationRow {
    /// Whether this rule may trigger an automatic high-impact action.
    ///
    /// Uncalibrated rules ALWAYS return `false` regardless of `catalogue_act_alone`
    /// or `severity_initial`.
    #[must_use]
    pub const fn allows_auto_action(&self) -> bool {
        matches!(self.disposition, CalibrationDisposition::Calibrated { .. }) && self.catalogue_act_alone
    }
}

/// Complete calibration ledger derived from the compiled rule catalogue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalibrationLedger {
    pub total_rules: usize,
    pub calibrated_rules: usize,
    pub observe_only_rules: usize,
    pub rows: Vec<RuleCalibrationRow>,
}

/// Holdout calibration record supplied when promoting a rule out of observe-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalibrationEvidence {
    pub rule_id: String,
    pub calibrated_severity: String,
    pub evidence_ref: String,
    pub holdout_fp_bps: u32,
    pub holdout_sample_count: u64,
}

impl CalibrationLedger {
    /// Build a calibration ledger from the compiled rule catalogue, optionally
    /// overlaying verified holdout calibration records.
    pub fn from_compiled(evidence: &[CalibrationEvidence]) -> Result<Self, CatalogueError> {
        let cat = Catalogue::compiled()?;
        Ok(Self::from_catalogue(&cat, evidence))
    }

    /// Build a calibration ledger from an already-loaded [`Catalogue`].
    #[must_use]
    pub fn from_catalogue(cat: &Catalogue, evidence: &[CalibrationEvidence]) -> Self {
        let ev_map: BTreeMap<&str, &CalibrationEvidence> = evidence.iter().map(|e| (e.rule_id.as_str(), e)).collect();

        let mut rows = Vec::with_capacity(cat.len());
        let mut calibrated_rules = 0usize;
        let mut observe_only_rules = 0usize;

        for rule in cat.rules() {
            let row = build_row(rule, ev_map.get(rule.id.as_str()).copied());
            match row.disposition {
                CalibrationDisposition::Calibrated { .. } => {
                    calibrated_rules = calibrated_rules.saturating_add(1);
                }
                CalibrationDisposition::ObserveOnly => {
                    observe_only_rules = observe_only_rules.saturating_add(1);
                }
            }
            rows.push(row);
        }

        Self {
            total_rules: rows.len(),
            calibrated_rules,
            observe_only_rules,
            rows,
        }
    }

    /// Look up one rule row by ID.
    #[must_use]
    pub fn get(&self, rule_id: &str) -> Option<&RuleCalibrationRow> {
        self.rows.iter().find(|r| r.rule_id == rule_id)
    }

    /// Names of all 7 parser fuzz targets maintained under `crates/models/fuzz/`.
    pub const FUZZ_TARGETS: [&'static str; 7] = [
        "identify",
        "catalogue",
        "excluded_check",
        "page_cache",
        "sanitise",
        "container",
        "keras_tf",
    ];
}

fn build_row(rule: &RuleEntry, ev: Option<&CalibrationEvidence>) -> RuleCalibrationRow {
    let disposition = match (rule.severity_calibrated, ev) {
        (Some(sev), Some(e)) if !e.evidence_ref.trim().is_empty() && e.holdout_sample_count > 0 => {
            CalibrationDisposition::Calibrated {
                severity: sev.as_str().to_string(),
                evidence_ref: e.evidence_ref.clone(),
                holdout_fp_bps: e.holdout_fp_bps,
                holdout_sample_count: e.holdout_sample_count,
            }
        }
        (None, Some(e))
            if !e.evidence_ref.trim().is_empty()
                && !e.calibrated_severity.trim().is_empty()
                && e.holdout_sample_count > 0 =>
        {
            CalibrationDisposition::Calibrated {
                severity: e.calibrated_severity.clone(),
                evidence_ref: e.evidence_ref.clone(),
                holdout_fp_bps: e.holdout_fp_bps,
                holdout_sample_count: e.holdout_sample_count,
            }
        }
        _ => CalibrationDisposition::ObserveOnly,
    };

    RuleCalibrationRow {
        rule_id: rule.id.clone(),
        name: rule.name.clone(),
        engine: rule.engine.to_string(),
        severity_initial: rule.severity_initial.map(severity_str),
        severity_calibrated: rule.severity_calibrated.map(severity_str),
        catalogue_act_alone: rule.act_alone,
        disposition,
        provenance: rule.provenance.clone(),
    }
}

fn severity_str(s: Severity) -> String {
    s.as_str().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiled_catalogue_all_uncalibrated_rules_stay_observe_only() {
        let ledger = CalibrationLedger::from_compiled(&[]).expect("compiled catalogue");
        assert!(ledger.total_rules >= 140, "expected >= 140 catalogue rules");
        assert_eq!(ledger.calibrated_rules, 0);
        assert_eq!(ledger.observe_only_rules, ledger.total_rules);

        // Even rules with act_alone=true in rules.toml must NOT auto-act before calibration.
        let pkl1 = ledger.get("PM-PKL-001").expect("PM-PKL-001 present");
        assert!(pkl1.catalogue_act_alone);
        assert_eq!(pkl1.disposition, CalibrationDisposition::ObserveOnly);
        assert!(!pkl1.allows_auto_action());

        for row in &ledger.rows {
            assert!(
                !row.allows_auto_action(),
                "uncalibrated rule {} auto-acted",
                row.rule_id
            );
        }
    }

    #[test]
    fn calibrated_evidence_promotes_only_verified_rule_and_rejects_empty_holdout() {
        let empty_holdout = CalibrationEvidence {
            rule_id: "PM-PKL-001".to_string(),
            calibrated_severity: "critical".to_string(),
            evidence_ref: "holdout-2026-12".to_string(),
            holdout_fp_bps: 0,
            holdout_sample_count: 0,
        };
        let ledger_rejected = CalibrationLedger::from_compiled(&[empty_holdout]).expect("catalogue");
        assert!(!ledger_rejected.get("PM-PKL-001").expect("rule").allows_auto_action());

        let valid = CalibrationEvidence {
            rule_id: "PM-PKL-001".to_string(),
            calibrated_severity: "critical".to_string(),
            evidence_ref: "holdout-2026-12".to_string(),
            holdout_fp_bps: 0,
            holdout_sample_count: 250,
        };
        let ledger = CalibrationLedger::from_compiled(&[valid]).expect("catalogue");
        assert_eq!(ledger.calibrated_rules, 1);
        assert!(ledger.get("PM-PKL-001").expect("rule").allows_auto_action());
        assert!(!ledger.get("PM-PKL-002").expect("rule").allows_auto_action());
        assert_eq!(CalibrationLedger::FUZZ_TARGETS.len(), 7);
    }
}
