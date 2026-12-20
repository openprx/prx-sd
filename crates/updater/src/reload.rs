//! Post-install reload coordination and per-consumer generation acknowledgements.
//!
//! Tracks `desired`, `installed`, and per-consumer `loaded` generations across
//! `daemon`, `monitor`, `sdk`, and `dns-proxy`, with exponential backoff on
//! failed reloads and detection of externally installed generations.

use std::collections::BTreeMap;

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
        if self.desired_generation.is_none() {
            self.desired_generation = Some(gen_id.clone());
        }
        self.installed_generation = Some(gen_id);
        // Reset backoff timers when a newer generation arrives on disk so
        // consumers attempt to load it immediately.
        for ack in self.consumers.values_mut() {
            ack.next_retry_at = None;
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
    pub fn ack_loaded(&mut self, consumer: ConsumerKind, generation: impl Into<String>, now: DateTime<Utc>) {
        let entry = self
            .consumers
            .entry(consumer)
            .or_insert_with(|| ConsumerAck::new(consumer));
        entry.loaded_generation = Some(generation.into());
        entry.last_attempt_at = Some(now);
        entry.consecutive_failures = 0;
        entry.next_retry_at = None;
        entry.last_error = None;
    }

    /// Record a failed reload for `consumer` at `now`, keeping its previously
    /// loaded snapshot intact and scheduling an exponential backoff retry.
    pub fn ack_failed(&mut self, consumer: ConsumerKind, error: impl Into<String>, now: DateTime<Utc>) {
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
}
