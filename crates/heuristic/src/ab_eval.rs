//! Holdout A/B evaluation harness for optional ONNX inference (L3: D06).
//!
//! Compares the built-in heuristic scorer against an optional ONNX candidate on
//! the exact same holdout sample set. Reports engine and model versions,
//! false-positive rate, recall, latency, and explicit fallback state when an
//! ONNX model is unavailable. Never promotes the candidate as default unless
//! recall improves with zero false-positive regression and a real model ran.

use serde::{Deserialize, Serialize};

/// Inference backend used for one evaluation run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InferenceBackendInfo {
    BaselineHeuristic {
        engine_version: String,
    },
    OnnxCandidate {
        runtime_version: String,
        model_version: String,
    },
}

/// One labelled holdout sample scored by baseline and (optionally) candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoldoutEvalSample {
    pub sample_id: String,
    pub is_malicious: bool,
    pub baseline_score: u32,
    pub candidate_score: Option<u32>,
    pub baseline_latency_us: u64,
    pub candidate_latency_us: Option<u64>,
}

/// Aggregate metrics for one side of the A/B comparison.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvalSideMetrics {
    pub sample_count: usize,
    pub positives: usize,
    pub negatives: usize,
    pub true_positives: usize,
    pub false_positives: usize,
    pub recall: f64,
    pub fp_rate: f64,
    pub p95_latency_us: u64,
}

/// Full A/B holdout comparison report (D06).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AbComparisonReport {
    pub threshold: u32,
    pub baseline_backend: InferenceBackendInfo,
    pub candidate_backend: InferenceBackendInfo,
    pub fallback_used: bool,
    pub fallback_reason: Option<String>,
    pub baseline: EvalSideMetrics,
    pub candidate: EvalSideMetrics,
    pub recall_delta: f64,
    pub fp_rate_delta: f64,
    pub promote_candidate: bool,
}

/// Evaluate baseline vs optional ONNX candidate on a shared holdout set.
///
/// When `candidate_available` is `false` (model missing or runtime disabled),
/// candidate scores explicitly fall back to baseline scores, `fallback_used` is
/// set to `true`, and `promote_candidate` is forced to `false`.
#[must_use]
pub fn evaluate_holdout_ab(
    samples: &[HoldoutEvalSample],
    threshold: u32,
    baseline_backend: InferenceBackendInfo,
    candidate_backend: InferenceBackendInfo,
    candidate_available: bool,
    fallback_reason: Option<String>,
) -> AbComparisonReport {
    let baseline = compute_side(samples, threshold, true);
    let fallback_used = !candidate_available || samples.iter().any(|s| s.candidate_score.is_none());
    let candidate = if fallback_used {
        baseline.clone()
    } else {
        compute_side(samples, threshold, false)
    };
    let recall_delta = candidate.recall - baseline.recall;
    let fp_rate_delta = candidate.fp_rate - baseline.fp_rate;
    let promote_candidate = !fallback_used
        && baseline.positives > 0
        && baseline.negatives > 0
        && recall_delta > 0.0
        && fp_rate_delta <= 0.0;

    AbComparisonReport {
        threshold,
        baseline_backend,
        candidate_backend,
        fallback_used,
        fallback_reason: if fallback_used {
            fallback_reason.or_else(|| Some("ONNX model unavailable; fell back to baseline heuristic".to_string()))
        } else {
            None
        },
        baseline,
        candidate,
        recall_delta,
        fp_rate_delta,
        promote_candidate,
    }
}

#[allow(clippy::cast_precision_loss)]
fn compute_side(samples: &[HoldoutEvalSample], threshold: u32, is_baseline: bool) -> EvalSideMetrics {
    let mut positives = 0usize;
    let mut negatives = 0usize;
    let mut true_positives = 0usize;
    let mut false_positives = 0usize;
    let mut latencies = Vec::with_capacity(samples.len());

    for s in samples {
        let score = if is_baseline {
            s.baseline_score
        } else {
            s.candidate_score.unwrap_or(s.baseline_score)
        };
        let latency = if is_baseline {
            s.baseline_latency_us
        } else {
            s.candidate_latency_us.unwrap_or(s.baseline_latency_us)
        };
        latencies.push(latency);
        let flagged = score >= threshold;
        if s.is_malicious {
            positives = positives.saturating_add(1);
            if flagged {
                true_positives = true_positives.saturating_add(1);
            }
        } else {
            negatives = negatives.saturating_add(1);
            if flagged {
                false_positives = false_positives.saturating_add(1);
            }
        }
    }

    latencies.sort_unstable();
    let p95_latency_us = if latencies.is_empty() {
        0
    } else {
        let idx = latencies.len().saturating_mul(95).div_ceil(100).saturating_sub(1);
        latencies.get(idx).copied().unwrap_or(0)
    };

    let recall = if positives == 0 {
        0.0
    } else {
        (true_positives as f64) / (positives as f64)
    };
    let fp_rate = if negatives == 0 {
        0.0
    } else {
        (false_positives as f64) / (negatives as f64)
    };

    EvalSideMetrics {
        sample_count: samples.len(),
        positives,
        negatives,
        true_positives,
        false_positives,
        recall,
        fp_rate,
        p95_latency_us,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_holdout() -> Vec<HoldoutEvalSample> {
        vec![
            HoldoutEvalSample {
                sample_id: "benign-1".to_string(),
                is_malicious: false,
                baseline_score: 10,
                candidate_score: Some(12),
                baseline_latency_us: 100,
                candidate_latency_us: Some(400),
            },
            HoldoutEvalSample {
                sample_id: "benign-2".to_string(),
                is_malicious: false,
                baseline_score: 20,
                candidate_score: Some(25),
                baseline_latency_us: 120,
                candidate_latency_us: Some(450),
            },
            HoldoutEvalSample {
                sample_id: "mal-1".to_string(),
                is_malicious: true,
                baseline_score: 70,
                candidate_score: Some(85),
                baseline_latency_us: 110,
                candidate_latency_us: Some(420),
            },
            HoldoutEvalSample {
                sample_id: "mal-2".to_string(),
                is_malicious: true,
                baseline_score: 40,
                candidate_score: Some(75),
                baseline_latency_us: 130,
                candidate_latency_us: Some(500),
            },
        ]
    }

    #[test]
    fn d06_missing_model_falls_back_transparently_and_never_promotes() {
        let report = evaluate_holdout_ab(
            &sample_holdout(),
            60,
            InferenceBackendInfo::BaselineHeuristic {
                engine_version: "0.2.3".to_string(),
            },
            InferenceBackendInfo::OnnxCandidate {
                runtime_version: "tract-onnx-0.21".to_string(),
                model_version: "missing".to_string(),
            },
            false,
            Some("model weights not installed".to_string()),
        );
        assert!(report.fallback_used);
        assert!(!report.promote_candidate);
        assert_eq!(report.baseline.true_positives, report.candidate.true_positives);
    }

    #[test]
    fn d06_candidate_promotes_only_when_recall_improves_without_fp_regression() {
        let report = evaluate_holdout_ab(
            &sample_holdout(),
            60,
            InferenceBackendInfo::BaselineHeuristic {
                engine_version: "0.2.3".to_string(),
            },
            InferenceBackendInfo::OnnxCandidate {
                runtime_version: "tract-onnx-0.21".to_string(),
                model_version: "candidate-v1".to_string(),
            },
            true,
            None,
        );
        assert!(!report.fallback_used);
        assert!(report.recall_delta > 0.0);
        assert!(report.fp_rate_delta <= 0.0);
        assert!(report.promote_candidate);

        // Negative control: FP regression blocks promotion even if recall improves.
        let mut fp_regressed = sample_holdout();
        if let Some(first) = fp_regressed.first_mut() {
            first.candidate_score = Some(90);
        }
        let regressed = evaluate_holdout_ab(
            &fp_regressed,
            60,
            InferenceBackendInfo::BaselineHeuristic {
                engine_version: "0.2.3".to_string(),
            },
            InferenceBackendInfo::OnnxCandidate {
                runtime_version: "tract-onnx-0.21".to_string(),
                model_version: "candidate-v2".to_string(),
            },
            true,
            None,
        );
        assert!(regressed.fp_rate_delta > 0.0);
        assert!(!regressed.promote_candidate);
    }
}
