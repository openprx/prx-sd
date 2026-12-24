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
    /// Monotonic reload attempt identifier for this consumer (R4-04 / H5-04).
    #[serde(default)]
    pub active_attempt_id: u64,
    /// Generation bound to `active_attempt_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_attempt_generation: Option<String>,
    /// Update identifier correlated with the latest acknowledgement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_id: Option<String>,
}

/// Append-only audit entry for a consumer reload acknowledgement or late arrival (R4-04 / H5-04).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadAttemptEvent {
    pub consumer: ConsumerKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_id: Option<String>,
    pub generation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_id: Option<u64>,
    pub succeeded: bool,
    pub applied_to_current: bool,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub timestamp: DateTime<Utc>,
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
            active_attempt_id: 0,
            active_attempt_generation: None,
            update_id: None,
        }
    }
}

/// Coordinates desired, installed, and per-consumer loaded generations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadLedger {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_update_id: Option<String>,
    pub desired_generation: Option<String>,
    pub installed_generation: Option<String>,
    pub consumers: BTreeMap<ConsumerKind, ConsumerAck>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reload_history: Vec<ReloadAttemptEvent>,
}

impl ReloadLedger {
    /// Record the latest remote/desired generation observed by an update check.
    pub fn record_desired(&mut self, generation: impl Into<String>) {
        self.desired_generation = Some(generation.into());
    }

    /// Record a generation successfully committed to disk with an explicit `update_id`.
    pub fn record_installed_with_id(&mut self, update_id: impl Into<String>, generation: impl Into<String>) {
        self.current_update_id = Some(update_id.into());
        self.record_installed(generation);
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
                ack.active_attempt_generation = None;
            }
        }
    }

    /// Begin a tracked reload attempt for `consumer` against the currently
    /// installed generation, returning `(generation, attempt_id)` to bind both
    /// success and failure acknowledgements (R4-04 / H5-04).
    pub fn begin_reload_attempt(&mut self, consumer: ConsumerKind, now: DateTime<Utc>) -> Option<(String, u64)> {
        let installed = self.installed_generation.clone()?;
        let entry = self
            .consumers
            .entry(consumer)
            .or_insert_with(|| ConsumerAck::new(consumer));
        entry.active_attempt_id = entry.active_attempt_id.saturating_add(1);
        entry.active_attempt_generation = Some(installed.clone());
        entry.last_attempt_at = Some(now);
        Some((installed, entry.active_attempt_id))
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
        let _ = self.ack_loaded_for(consumer, &gen_id, None, None, now);
    }

    /// Record a generation- and attempt-bound successful reload for `consumer` (R4-04 / H5-04).
    ///
    /// Returns `true` if this acknowledgement updated the consumer's current state,
    /// or `false` if it was recorded as historical-only because it belonged to a
    /// stale generation, stale attempt, or earlier timestamp.
    pub fn ack_loaded_for(
        &mut self,
        consumer: ConsumerKind,
        generation: &str,
        attempt_id: Option<u64>,
        update_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> bool {
        let installed = self.installed_generation.clone();
        let entry = self
            .consumers
            .entry(consumer)
            .or_insert_with(|| ConsumerAck::new(consumer));
        let stale_time = entry.last_attempt_at.is_some_and(|prev_at| now < prev_at);
        let stale_attempt = attempt_id.is_some_and(|aid| aid < entry.active_attempt_id);
        let stale_gen_after_current = installed.is_some()
            && entry.loaded_generation == installed
            && entry.loaded_generation.as_deref() != Some(generation);
        let stale_gen_vs_installed =
            attempt_id.is_some() && installed.as_deref().is_some_and(|inst| inst != generation);
        if stale_time || stale_attempt || stale_gen_after_current || stale_gen_vs_installed {
            self.reload_history.push(ReloadAttemptEvent {
                consumer,
                update_id: update_id.map(str::to_string),
                generation: generation.to_string(),
                attempt_id,
                succeeded: true,
                applied_to_current: false,
                outcome: "stale_loaded_ignored".to_string(),
                error: None,
                timestamp: now,
            });
            return false;
        }
        entry.loaded_generation = Some(generation.to_string());
        entry.last_attempt_at = Some(now);
        entry.consecutive_failures = 0;
        entry.next_retry_at = None;
        entry.last_error = None;
        entry.failed_generation = None;
        if let Some(aid) = attempt_id {
            entry.active_attempt_id = entry.active_attempt_id.max(aid);
            entry.active_attempt_generation = Some(generation.to_string());
        }
        if let Some(uid) = update_id {
            entry.update_id = Some(uid.to_string());
        }
        self.reload_history.push(ReloadAttemptEvent {
            consumer,
            update_id: update_id.map(str::to_string),
            generation: generation.to_string(),
            attempt_id,
            succeeded: true,
            applied_to_current: true,
            outcome: "loaded".to_string(),
            error: None,
            timestamp: now,
        });
        true
    }

    /// Record a failed reload for `consumer` at `now`, keeping its previously
    /// loaded snapshot intact and scheduling an exponential backoff retry.
    pub fn ack_failed(&mut self, consumer: ConsumerKind, error: impl Into<String>, now: DateTime<Utc>) {
        let installed = self
            .installed_generation
            .clone()
            .unwrap_or_else(|| "unknown".to_string());
        let _ = self.ack_failed_for(consumer, &installed, None, None, error, now);
    }

    /// Record a generation- and attempt-bound reload failure for `consumer` (R4-04 / H5-04).
    ///
    /// A delayed failure targeting an older generation (e.g. `g3` arriving after
    /// `g4` is installed) or a superseded attempt id is preserved in
    /// `reload_history` without mutating the active generation's failure count,
    /// backoff clock, or `overall_state()`.
    pub fn ack_failed_for(
        &mut self,
        consumer: ConsumerKind,
        generation: &str,
        attempt_id: Option<u64>,
        update_id: Option<&str>,
        error: impl Into<String>,
        now: DateTime<Utc>,
    ) -> bool {
        let err_msg = error.into();
        let installed = self.installed_generation.clone();
        let entry = self
            .consumers
            .entry(consumer)
            .or_insert_with(|| ConsumerAck::new(consumer));

        let stale_gen = installed.as_deref().is_some_and(|inst| inst != generation);
        let stale_attempt = attempt_id.is_some_and(|aid| aid < entry.active_attempt_id);
        let stale_time = entry.last_attempt_at.is_some_and(|prev_at| now < prev_at);
        let already_loaded_installed =
            installed.as_deref() == Some(generation) && entry.loaded_generation.as_deref() == Some(generation);

        if stale_gen || stale_attempt || stale_time || already_loaded_installed {
            if stale_gen {
                entry.prior_error = Some(err_msg.clone());
            }
            let outcome = if stale_gen {
                "stale_generation_failure_ignored"
            } else if stale_attempt {
                "stale_attempt_failure_ignored"
            } else {
                "stale_failure_ignored"
            };
            self.reload_history.push(ReloadAttemptEvent {
                consumer,
                update_id: update_id.map(str::to_string),
                generation: generation.to_string(),
                attempt_id,
                succeeded: false,
                applied_to_current: false,
                outcome: outcome.to_string(),
                error: Some(err_msg),
                timestamp: now,
            });
            return false;
        }

        entry.last_attempt_at = Some(now);
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        let shift = entry.consecutive_failures.saturating_sub(1).min(10);
        let secs = BASE_BACKOFF_SECS.saturating_mul(1_i64 << shift).min(MAX_BACKOFF_SECS);
        entry.next_retry_at = Some(now + Duration::seconds(secs));
        entry.last_error = Some(err_msg.clone());
        entry.failed_generation = Some(generation.to_string());
        if let Some(aid) = attempt_id {
            entry.active_attempt_id = entry.active_attempt_id.max(aid);
            entry.active_attempt_generation = Some(generation.to_string());
        }
        if let Some(uid) = update_id {
            entry.update_id = Some(uid.to_string());
        }
        self.reload_history.push(ReloadAttemptEvent {
            consumer,
            update_id: update_id.map(str::to_string),
            generation: generation.to_string(),
            attempt_id,
            succeeded: false,
            applied_to_current: true,
            outcome: "reload_failed".to_string(),
            error: Some(err_msg),
            timestamp: now,
        });
        true
    }

    /// Atomically persist this ledger to `path`.
    pub fn save_atomic(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let payload =
            serde_json::to_vec_pretty(self).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let tmp_name = format!(
            ".{}.tmp-{}",
            path.file_name().and_then(|n| n.to_str()).unwrap_or("ledger"),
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

    /// Load a persisted ledger from `path`.
    pub fn load(path: &Path) -> std::io::Result<Self> {
        let bytes = std::fs::read(path)?;
        serde_json::from_slice(&bytes).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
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

    #[test]
    fn r4_04_h5_04_late_prior_generation_failure_never_mutates_active_generation() {
        let t0 = Utc::now();
        let t1 = t0 + Duration::seconds(10);
        let t2 = t0 + Duration::seconds(20);
        let t3 = t0 + Duration::seconds(30);

        let mut ledger = ReloadLedger::default();
        ledger.register_consumer(ConsumerKind::Daemon, Some("g2".into()));
        ledger.register_consumer(ConsumerKind::Monitor, Some("g2".into()));
        ledger.record_desired("g3");
        ledger.record_installed_with_id("upd-3", "g3");
        let (gen3, attempt3) = ledger
            .begin_reload_attempt(ConsumerKind::Daemon, t0)
            .expect("g3 attempt");
        assert_eq!(gen3, "g3");

        // Before Daemon reports g3 failure, g4 is installed on disk.
        ledger.record_desired("g4");
        ledger.record_installed_with_id("upd-4", "g4");
        assert_eq!(ledger.overall_state(), ReloadState::PendingReload);
        assert!(ledger.needs_reload(ConsumerKind::Daemon, t1));

        // H5-04: delayed g3 failure arrives at t1 (after g4 install).
        // It MUST be recorded in history only and MUST NOT mutate g4 retry clock or state.
        let applied = ledger.ack_failed_for(
            ConsumerKind::Daemon,
            "g3",
            Some(attempt3),
            Some("upd-3"),
            "g3 mmap failed",
            t1,
        );
        assert!(!applied);
        assert_eq!(ledger.overall_state(), ReloadState::PendingReload);
        assert!(ledger.needs_reload(ConsumerKind::Daemon, t1));
        let daemon_ack = ledger.consumers.get(&ConsumerKind::Daemon).expect("daemon ack");
        assert_eq!(daemon_ack.consecutive_failures, 0);
        assert!(daemon_ack.next_retry_at.is_none());
        assert_eq!(daemon_ack.prior_error.as_deref(), Some("g3 mmap failed"));
        assert!(
            ledger
                .reload_history
                .iter()
                .any(|e| e.generation == "g3" && !e.succeeded && !e.applied_to_current)
        );

        // Now begin g4 attempt #1 and #2; a late failure from attempt #1 MUST NOT override attempt #2.
        let (gen4, a1) = ledger.begin_reload_attempt(ConsumerKind::Daemon, t2).expect("g4 a1");
        assert_eq!(gen4, "g4");
        let (_, a2) = ledger
            .begin_reload_attempt(ConsumerKind::Daemon, t2 + Duration::seconds(1))
            .expect("g4 a2");
        assert!(a2 > a1);
        assert!(!ledger.ack_failed_for(
            ConsumerKind::Daemon,
            "g4",
            Some(a1),
            Some("upd-4"),
            "stale attempt 1",
            t3,
        ));
        assert_eq!(
            ledger
                .consumers
                .get(&ConsumerKind::Daemon)
                .expect("daemon")
                .consecutive_failures,
            0
        );
        // Active attempt a2 succeeds -> Daemon loaded g4; Monitor loads g4 -> Current.
        assert!(ledger.ack_loaded_for(ConsumerKind::Daemon, "g4", Some(a2), Some("upd-4"), t3));
        assert!(ledger.ack_loaded_for(ConsumerKind::Monitor, "g4", None, Some("upd-4"), t3));
        assert_eq!(ledger.overall_state(), ReloadState::Current);

        // Persistence round-trip preserves full history and attempt bindings.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("reload-ledger.json");
        ledger.save_atomic(&path).expect("save");
        let reloaded = ReloadLedger::load(&path).expect("load");
        assert_eq!(reloaded, ledger);
    }
}
