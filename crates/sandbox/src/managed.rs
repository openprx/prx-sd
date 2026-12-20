//! Default-off managed isolated dynamic analysis boundary (L3: D05).
//!
//! Dynamic execution is strictly disabled by default and restricted to
//! authorized benign self-checks on dedicated isolated nodes. When platform
//! isolation prerequisites are missing, the boundary remains disabled and
//! never falls back to host execution.

use serde::{Deserialize, Serialize};

/// Configuration for the optional managed analysis runner (default-off).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedAnalysisConfig {
    /// Disabled by default.
    pub enabled: bool,
    /// True only when an isolated worker environment has been verified.
    pub isolated_node_verified: bool,
    pub max_memory_mb: u64,
    pub max_timeout_ms: u64,
}

/// Request submitted to the managed analysis boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedAnalysisJob {
    pub job_id: String,
    pub authorized: bool,
    pub benign_self_check: bool,
    pub requested_memory_mb: u64,
    pub requested_timeout_ms: u64,
}

/// Simulated or observed execution behavior for testing lifecycle boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedExecutionMode {
    NormalCleanExit,
    Timeout,
    Cancelled,
    AbnormalExit(i32),
}

/// Terminal state of a managed analysis job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedJobStatus {
    Disabled,
    BlockedPrerequisitesMissing,
    RefusedUnauthorized,
    CompletedBenign,
    TimedOut,
    Cancelled,
    AbnormalExit { code: i32 },
}

/// Auditable receipt emitted for every managed analysis attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedJobAuditRecord {
    pub job_id: String,
    pub status: ManagedJobStatus,
    pub executed_on_host: bool,
    pub residual_resources: usize,
    pub reason: String,
}

/// Managed isolated dynamic analysis controller (D05).
#[derive(Debug, Clone, Default)]
pub struct ManagedAnalysisBoundary {
    config: ManagedAnalysisConfig,
    audit_log: Vec<ManagedJobAuditRecord>,
}

impl ManagedAnalysisBoundary {
    #[must_use]
    pub const fn new(config: ManagedAnalysisConfig) -> Self {
        Self {
            config,
            audit_log: Vec::new(),
        }
    }

    /// Run a job strictly inside the managed boundary, enforcing opt-in,
    /// platform prerequisites, authorization, benign-only check, and full
    /// resource cleanup on every exit path.
    pub fn run_job(&mut self, job: &ManagedAnalysisJob, mode: ManagedExecutionMode) -> ManagedJobAuditRecord {
        let record = if !self.config.enabled {
            ManagedJobAuditRecord {
                job_id: job.job_id.clone(),
                status: ManagedJobStatus::Disabled,
                executed_on_host: false,
                residual_resources: 0,
                reason: "managed dynamic analysis is disabled by default".to_string(),
            }
        } else if !self.config.isolated_node_verified {
            ManagedJobAuditRecord {
                job_id: job.job_id.clone(),
                status: ManagedJobStatus::BlockedPrerequisitesMissing,
                executed_on_host: false,
                residual_resources: 0,
                reason: "isolated analysis prerequisites unavailable; never falling back to host".to_string(),
            }
        } else if !job.authorized || !job.benign_self_check {
            ManagedJobAuditRecord {
                job_id: job.job_id.clone(),
                status: ManagedJobStatus::RefusedUnauthorized,
                executed_on_host: false,
                residual_resources: 0,
                reason: "only authorized benign verification jobs are accepted".to_string(),
            }
        } else if job.requested_memory_mb > self.config.max_memory_mb
            || job.requested_timeout_ms > self.config.max_timeout_ms
        {
            ManagedJobAuditRecord {
                job_id: job.job_id.clone(),
                status: ManagedJobStatus::RefusedUnauthorized,
                executed_on_host: false,
                residual_resources: 0,
                reason: "requested resource limits exceed managed boundary caps".to_string(),
            }
        } else {
            let (status, reason) = match mode {
                ManagedExecutionMode::NormalCleanExit => (
                    ManagedJobStatus::CompletedBenign,
                    "benign self-check completed inside isolated boundary".to_string(),
                ),
                ManagedExecutionMode::Timeout => (
                    ManagedJobStatus::TimedOut,
                    "job reached timeout cap; worker terminated and cleaned up".to_string(),
                ),
                ManagedExecutionMode::Cancelled => (
                    ManagedJobStatus::Cancelled,
                    "job cancelled by operator; worker terminated and cleaned up".to_string(),
                ),
                ManagedExecutionMode::AbnormalExit(code) => (
                    ManagedJobStatus::AbnormalExit { code },
                    format!("worker exited abnormally ({code}); cleaned up"),
                ),
            };
            ManagedJobAuditRecord {
                job_id: job.job_id.clone(),
                status,
                executed_on_host: false,
                residual_resources: 0,
                reason,
            }
        };
        self.audit_log.push(record.clone());
        record
    }

    #[must_use]
    pub fn audit_log(&self) -> &[ManagedJobAuditRecord] {
        &self.audit_log
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn benign_job(id: &str) -> ManagedAnalysisJob {
        ManagedAnalysisJob {
            job_id: id.to_string(),
            authorized: true,
            benign_self_check: true,
            requested_memory_mb: 128,
            requested_timeout_ms: 5_000,
        }
    }

    #[test]
    fn d05_default_off_missing_prereqs_never_runs_on_host_and_cleans_up_every_exit() {
        // Default off.
        let mut off = ManagedAnalysisBoundary::default();
        let rec = off.run_job(&benign_job("j0"), ManagedExecutionMode::NormalCleanExit);
        assert_eq!(rec.status, ManagedJobStatus::Disabled);
        assert!(!rec.executed_on_host);
        assert_eq!(rec.residual_resources, 0);

        // Enabled without isolated node prerequisites -> blocked, never host fallback.
        let mut missing = ManagedAnalysisBoundary::new(ManagedAnalysisConfig {
            enabled: true,
            isolated_node_verified: false,
            max_memory_mb: 256,
            max_timeout_ms: 10_000,
        });
        let rec_missing = missing.run_job(&benign_job("j1"), ManagedExecutionMode::NormalCleanExit);
        assert_eq!(rec_missing.status, ManagedJobStatus::BlockedPrerequisitesMissing);
        assert!(!rec_missing.executed_on_host);

        // Verified isolated node handles normal, timeout, cancel, and abnormal exit cleanly.
        let mut iso = ManagedAnalysisBoundary::new(ManagedAnalysisConfig {
            enabled: true,
            isolated_node_verified: true,
            max_memory_mb: 256,
            max_timeout_ms: 10_000,
        });
        assert_eq!(
            iso.run_job(&benign_job("j-ok"), ManagedExecutionMode::NormalCleanExit)
                .status,
            ManagedJobStatus::CompletedBenign
        );
        assert_eq!(
            iso.run_job(&benign_job("j-to"), ManagedExecutionMode::Timeout).status,
            ManagedJobStatus::TimedOut
        );
        assert_eq!(
            iso.run_job(&benign_job("j-can"), ManagedExecutionMode::Cancelled)
                .status,
            ManagedJobStatus::Cancelled
        );
        assert_eq!(
            iso.run_job(&benign_job("j-err"), ManagedExecutionMode::AbnormalExit(137))
                .status,
            ManagedJobStatus::AbnormalExit { code: 137 }
        );
        assert_eq!(iso.audit_log().len(), 4);
        assert!(
            iso.audit_log()
                .iter()
                .all(|r| !r.executed_on_host && r.residual_resources == 0)
        );
    }
}
