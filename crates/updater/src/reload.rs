//! Post-install reload coordination and per-consumer generation acknowledgements.
//!
//! Tracks `desired`, `installed`, and per-consumer `loaded` generations across
//! `daemon`, `monitor`, `sdk`, and `dns-proxy`, with exponential backoff on
//! failed reloads and detection of externally installed generations.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

/// Base backoff delay after the first failed reload attempt.
const BASE_BACKOFF_SECS: i64 = 30;
/// Maximum backoff delay between retries (30 minutes).
const MAX_BACKOFF_SECS: i64 = 1800;

/// Resident or interactive consumer that loads signature/rule generations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConsumerKind {
    Daemon,
    Monitor,
    Sdk,
    DnsProxy,
}

/// Overall convergence state across tracked consumers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReloadState {
    /// Every tracked consumer has loaded the currently installed generation.
    Current,
    /// Installed generation is newer than at least one consumer; reload pending.
    PendingReload,
    /// Some consumers loaded the new generation while others still run an older one.
    PartialApply,
    /// At least one lagging consumer failed its last reload attempt.
    ReloadFailed,
}

/// Per-consumer reload status and retry schedule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsumerAck {
    pub consumer: ConsumerKind,
    pub loaded_generation: Option<String>,
    pub last_attempt_at: Option<DateTime<Utc>>,
    pub consecutive_failures: u32,
    pub next_retry_at: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    /// Last error recorded against a previous generation before a new
    /// generation was installed (preserved for operator audit, R3-05).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_error: Option<String>,
    /// Generation against which `consecutive_failures` applies (R3-05).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failed_generation: Option<String>,
}

impl ConsumerAck {
    /// Create a fresh consumer acknowledgement entry.
    #[must_use]
    pub const fn new(consumer: ConsumerKind) -> Self {
        Self {
            consumer,
            loaded_generation: None,
            last_attempt_at: None,
            consecutive_failures: 0,
            next_retry_at: None,
            last_error: None,
            prior_error: None,
            failed_generation: None,
        }
    }
}

/// Coordinates desired, installed, and per-consumer loaded generations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadLedger {
    pub desired_generation: Option<String>,
    pub installed_generation: Option<String>,
    pub consumers: BTreeMap<ConsumerKind, ConsumerAck>,
}

impl ReloadLedger {
    /// Record the latest remote/desired generation observed by an update check.
    pub fn record_desired(&mut self, generation: impl Into<String>) {
        self.desired_generation = Some(generation.into());
    }

    /// Record a generation successfully committed to disk.
    pub fn record_installed(&mut self, generation: impl Into<String>) {
        let gen_id = generation.into();
        let changed = self.installed_generation.as_deref() != Some(gen_id.as_str());
        if self.desired_generation.is_none() {
            self.desired_generation = Some(gen_id.clone());
        }
        self.installed_generation = Some(gen_id);
        // Reset per-generation retry/failure state when a newer generation
        // arrives on disk so consumers start in PendingReload before their
        // first attempt while preserving prior errors for audit (R3-05).
        for ack in self.consumers.values_mut() {
            ack.next_retry_at = None;
            if changed {
                if let Some(prev_err) = ack.last_error.clone() {
                    ack.prior_error = Some(prev_err);
                }
                ack.consecutive_failures = 0;
                ack.failed_generation = None;
            }
        }
    }

    /// Detect an external install (e.g. `sd update` run while `sd daemon` is
    /// active). Returns `true` if `disk_generation` differs from the ledger's
    /// previously recorded `installed_generation`.
    pub fn detect_external_install(&mut self, disk_generation: &str) -> bool {
        if self.installed_generation.as_deref() == Some(disk_generation) {
            return false;
        }
        self.record_installed(disk_generation);
        true
    }

    /// Register a consumer so it participates in convergence calculations.
    pub fn register_consumer(&mut self, consumer: ConsumerKind, initial_loaded: Option<String>) {
        let entry = self
            .consumers
            .entry(consumer)
            .or_insert_with(|| ConsumerAck::new(consumer));
        if initial_loaded.is_some() {
            entry.loaded_generation = initial_loaded;
        }
    }

    /// Whether `consumer` should attempt a reload at `now`.
    #[must_use]
    pub fn needs_reload(&self, consumer: ConsumerKind, now: DateTime<Utc>) -> bool {
        let Some(installed) = self.installed_generation.as_deref() else {
            return false;
        };
        let Some(ack) = self.consumers.get(&consumer) else {
            return true;
        };
        if ack.loaded_generation.as_deref() == Some(installed) {
            return false;
        }
        ack.next_retry_at.is_none_or(|retry| now >= retry)
    }

    /// Record that `consumer` successfully loaded `generation` at `now`.
    ///
    /// Stale out-of-order acknowledgements with an earlier timestamp or an
    /// older generation after the installed generation was already confirmed
    /// are ignored so delayed messages never regress convergence state (R3-04).
    pub fn ack_loaded(&mut self, consumer: ConsumerKind, generation: impl Into<String>, now: DateTime<Utc>) {
        let gen_id = generation.into();
        let installed = self.installed_generation.clone();
        let entry = self
            .consumers
            .entry(consumer)
            .or_insert_with(|| ConsumerAck::new(consumer));
        if let Some(prev_at) = entry.last_attempt_at
            && now < prev_at
        {
            return;
        }
        if installed.is_some()
            && entry.loaded_generation == installed
            && entry.loaded_generation.as_deref() != Some(gen_id.as_str())
        {
            return;
        }
        entry.loaded_generation = Some(gen_id);
        entry.last_attempt_at = Some(now);
        entry.consecutive_failures = 0;
        entry.next_retry_at = None;
        entry.last_error = None;
        entry.failed_generation = None;
    }

    /// Record a failed reload for `consumer` at `now`, keeping its previously
    /// loaded snapshot intact and scheduling an exponential backoff retry.
    pub fn ack_failed(&mut self, consumer: ConsumerKind, error: impl Into<String>, now: DateTime<Utc>) {
        let installed = self.installed_generation.clone();
        let entry = self
            .consumers
            .entry(consumer)
            .or_insert_with(|| ConsumerAck::new(consumer));
        entry.last_attempt_at = Some(now);
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        let shift = entry.consecutive_failures.saturating_sub(1).min(10);
        let secs = BASE_BACKOFF_SECS.saturating_mul(1_i64 << shift).min(MAX_BACKOFF_SECS);
        entry.next_retry_at = Some(now + Duration::seconds(secs));
        entry.last_error = Some(error.into());
        entry.failed_generation = installed;
    }

    /// Compute the aggregate convergence state across all registered consumers.
    #[must_use]
    pub fn overall_state(&self) -> ReloadState {
        let Some(installed) = self.installed_generation.as_deref() else {
            return ReloadState::Current;
        };
        if self.consumers.is_empty() {
            return ReloadState::PendingReload;
        }
        let mut matched = 0usize;
        let mut lagging = 0usize;
        let mut failed = 0usize;
        for ack in self.consumers.values() {
            if ack.loaded_generation.as_deref() == Some(installed) {
                matched += 1;
            } else {
                lagging += 1;
                if ack.consecutive_failures > 0 {
                    failed += 1;
                }
            }
        }
        if lagging == 0 {
            ReloadState::Current
        } else if failed > 0 {
            ReloadState::ReloadFailed
        } else if matched > 0 {
            ReloadState::PartialApply
        } else {
            ReloadState::PendingReload
        }
    }
}

/// Strict 4-state pipeline stage separating artifact acquisition, atomic
/// on-disk installation, live engine loading, and failure rollback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdatePipelineStage {
    /// Remote or offline release artifact fetched and verified, not yet installed.
    Fetched,
    /// Generation atomically switched on disk, not yet loaded by running engines.
    InstalledAtomically,
    /// Active generation confirmed loaded by every registered running consumer.
    EngineLoaded,
    /// Candidate generation failed reload/verification and rolled back to a prior generation.
    RolledBack,
}

/// Durable on-disk receipt recording the exact 4-state update pipeline outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdatePipelineReceipt {
    /// Schema identifier (`"sd.update-pipeline-receipt/1"`).
    pub schema: String,
    /// Strict 4-state pipeline stage.
    pub stage: UpdatePipelineStage,
    /// Candidate generation targeted by this update attempt.
    pub target_generation: String,
    /// Generation currently active on disk after this transition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_generation: Option<String>,
    /// Prior generation active before this transition (populated on switch/rollback).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_generation: Option<String>,
    /// Consumers confirmed to have loaded `active_generation`.
    #[serde(default)]
    pub loaded_consumers: Vec<ConsumerKind>,
    /// Consumers that failed to load `target_generation`.
    #[serde(default)]
    pub failed_consumers: Vec<ConsumerKind>,
    /// Failure or rollback reason when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// UTC timestamp of this transition.
    pub timestamp: DateTime<Utc>,
}

/// Schema version for [`UpdatePipelineReceipt`].
pub const UPDATE_PIPELINE_RECEIPT_SCHEMA: &str = "sd.update-pipeline-receipt/1";

impl UpdatePipelineReceipt {
    /// Record stage 1: artifact fetched and verified, not yet installed.
    #[must_use]
    pub fn fetched(
        target_generation: impl Into<String>,
        active_generation: Option<String>,
        now: DateTime<Utc>,
    ) -> Self {
        Self {
            schema: UPDATE_PIPELINE_RECEIPT_SCHEMA.to_string(),
            stage: UpdatePipelineStage::Fetched,
            target_generation: target_generation.into(),
            active_generation,
            previous_generation: None,
            loaded_consumers: Vec::new(),
            failed_consumers: Vec::new(),
            reason: None,
            timestamp: now,
        }
    }

    /// Record stage 2: generation atomically switched on disk; running engines
    /// have NOT yet confirmed loading it.
    #[must_use]
    pub fn installed_atomically(
        target_generation: impl Into<String>,
        previous_generation: Option<String>,
        now: DateTime<Utc>,
    ) -> Self {
        let gen_id = target_generation.into();
        Self {
            schema: UPDATE_PIPELINE_RECEIPT_SCHEMA.to_string(),
            stage: UpdatePipelineStage::InstalledAtomically,
            target_generation: gen_id.clone(),
            active_generation: Some(gen_id),
            previous_generation,
            loaded_consumers: Vec::new(),
            failed_consumers: Vec::new(),
            reason: None,
            timestamp: now,
        }
    }

    /// Record stage 3: every registered consumer in `ledger` confirmed loading
    /// `target_generation`. Returns `None` if any consumer has not yet loaded
    /// `target_generation`, preventing premature `EngineLoaded` claims.
    #[must_use]
    pub fn from_engine_loaded(
        target_generation: &str,
        previous_generation: Option<String>,
        ledger: &ReloadLedger,
        now: DateTime<Utc>,
    ) -> Option<Self> {
        if ledger.installed_generation.as_deref() != Some(target_generation)
            || ledger.overall_state() != ReloadState::Current
            || ledger.consumers.is_empty()
        {
            return None;
        }
        let loaded_consumers: Vec<ConsumerKind> = ledger
            .consumers
            .iter()
            .filter_map(|(&kind, ack)| (ack.loaded_generation.as_deref() == Some(target_generation)).then_some(kind))
            .collect();
        if loaded_consumers.len() != ledger.consumers.len() {
            return None;
        }
        Some(Self {
            schema: UPDATE_PIPELINE_RECEIPT_SCHEMA.to_string(),
            stage: UpdatePipelineStage::EngineLoaded,
            target_generation: target_generation.to_string(),
            active_generation: Some(target_generation.to_string()),
            previous_generation,
            loaded_consumers,
            failed_consumers: Vec::new(),
            reason: None,
            timestamp: now,
        })
    }

    /// Record stage 4: candidate `failed_generation` rolled back to
    /// `restored_generation`.
    #[must_use]
    pub fn rolled_back(
        failed_generation: impl Into<String>,
        restored_generation: impl Into<String>,
        failed_consumers: Vec<ConsumerKind>,
        reason: impl Into<String>,
        now: DateTime<Utc>,
    ) -> Self {
        let restored = restored_generation.into();
        Self {
            schema: UPDATE_PIPELINE_RECEIPT_SCHEMA.to_string(),
            stage: UpdatePipelineStage::RolledBack,
            target_generation: failed_generation.into(),
            active_generation: Some(restored.clone()),
            previous_generation: Some(restored),
            loaded_consumers: Vec::new(),
            failed_consumers,
            reason: Some(reason.into()),
            timestamp: now,
        }
    }

    /// Atomically persist this receipt to `path` via a sibling temporary file
    /// and rename so readers never observe a half-written JSON document.
    pub fn save_atomic(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let payload =
            serde_json::to_vec_pretty(self).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let tmp_name = format!(
            ".{}.tmp-{}",
            path.file_name().and_then(|n| n.to_str()).unwrap_or("receipt"),
            std::process::id()
        );
        let tmp_path = path.with_file_name(tmp_name);
        {
            let mut f = std::fs::File::create(&tmp_path)?;
            f.write_all(&payload)?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    }

    /// Load a persisted receipt from `path`.
    pub fn load(path: &Path) -> std::io::Result<Self> {
        let bytes = std::fs::read(path)?;
        serde_json::from_slice(&bytes).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_tracks_partial_apply_backoff_retry_and_external_install() {
        let t0 = Utc::now();
        let mut ledger = ReloadLedger::default();
        ledger.register_consumer(ConsumerKind::Daemon, Some("gen-1".into()));
        ledger.register_consumer(ConsumerKind::Monitor, Some("gen-1".into()));
        ledger.record_installed("gen-1");
        assert_eq!(ledger.overall_state(), ReloadState::Current);
        assert!(!ledger.needs_reload(ConsumerKind::Daemon, t0));

        // External `sd update` installs gen-2.
        assert!(ledger.detect_external_install("gen-2"));
        assert!(!ledger.detect_external_install("gen-2"));
        assert_eq!(ledger.overall_state(), ReloadState::PendingReload);
        assert!(ledger.needs_reload(ConsumerKind::Daemon, t0));
        assert!(ledger.needs_reload(ConsumerKind::Monitor, t0));

        // Daemon reloads successfully, monitor has not yet -> PartialApply.
        ledger.ack_loaded(ConsumerKind::Daemon, "gen-2", t0);
        assert_eq!(ledger.overall_state(), ReloadState::PartialApply);

        // Monitor fails reload -> keeps gen-1, schedules 30s backoff, state ReloadFailed.
        ledger.ack_failed(ConsumerKind::Monitor, "transient I/O", t0);
        assert_eq!(ledger.overall_state(), ReloadState::ReloadFailed);
        assert_eq!(
            ledger
                .consumers
                .get(&ConsumerKind::Monitor)
                .unwrap()
                .loaded_generation
                .as_deref(),
            Some("gen-1")
        );
        assert!(!ledger.needs_reload(ConsumerKind::Monitor, t0 + Duration::seconds(10)));
        assert!(ledger.needs_reload(ConsumerKind::Monitor, t0 + Duration::seconds(30)));

        // Retry succeeds -> Current.
        ledger.ack_loaded(ConsumerKind::Monitor, "gen-2", t0 + Duration::seconds(30));
        assert_eq!(ledger.overall_state(), ReloadState::Current);
    }

    #[test]
    fn r3_04_and_r3_05_stale_ack_and_new_generation_pending_state() {
        let t0 = Utc::now();
        let t1 = t0 + Duration::seconds(5);
        let mut ledger = ReloadLedger::default();
        for kind in [
            ConsumerKind::Daemon,
            ConsumerKind::Monitor,
            ConsumerKind::Sdk,
            ConsumerKind::DnsProxy,
        ] {
            ledger.register_consumer(kind, Some("g1".into()));
        }
        ledger.record_desired("g2");
        ledger.record_installed("g2");

        // R3-05: g2 reload fails, then g3 is installed -> before g3 is attempted,
        // overall state MUST be PendingReload (not inherited ReloadFailed),
        // retry is due immediately, and historical error remains inspectable.
        ledger.ack_failed(ConsumerKind::Monitor, "g2 read failed", t0);
        assert_eq!(ledger.overall_state(), ReloadState::ReloadFailed);
        ledger.record_desired("g3");
        ledger.record_installed("g3");
        assert_eq!(ledger.overall_state(), ReloadState::PendingReload);
        assert!(ledger.needs_reload(ConsumerKind::Monitor, t0));
        assert_eq!(
            ledger
                .consumers
                .get(&ConsumerKind::Monitor)
                .and_then(|c| c.prior_error.as_deref()),
            Some("g2 read failed")
        );

        // R3-04: all four consumers confirm g3 at t1 -> Current.
        // A delayed older g2 ack with earlier timestamp t0 MUST NOT regress to PartialApply.
        for kind in [
            ConsumerKind::Daemon,
            ConsumerKind::Monitor,
            ConsumerKind::Sdk,
            ConsumerKind::DnsProxy,
        ] {
            ledger.ack_loaded(kind, "g3", t1);
        }
        assert_eq!(ledger.overall_state(), ReloadState::Current);
        ledger.ack_loaded(ConsumerKind::Monitor, "g2", t0);
        assert_eq!(ledger.overall_state(), ReloadState::Current);
        assert_eq!(
            ledger
                .consumers
                .get(&ConsumerKind::Monitor)
                .and_then(|c| c.loaded_generation.as_deref()),
            Some("g3")
        );
        assert!(UpdatePipelineReceipt::from_engine_loaded("g3", Some("g2".into()), &ledger, t1).is_some());
    }
}
