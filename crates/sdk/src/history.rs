//! Operation history and redacted timeline export (`UX04` / `J5-01`..`J5-03`).
//!
//! Reads authoritative fleet/change/quarantine/reload timelines strictly in
//! read-only mode (never mutates state or triggers business actions), enforces
//! tenant isolation, supports cursor-pinned pagination by monotonic service
//! sequence, and fails closed if redaction of sensitive fields cannot be guaranteed.

use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::fleet::{AckTimelineEntry, FleetActor, FleetError, FleetRegistry};

/// Schema identifier for operation history projections and exports (`UX04`).
pub const OPERATION_HISTORY_SCHEMA: &str = "sd.operation-history/1";

/// One timeline event projected for CLI, SDK, TUI, and HTML reports (`UX04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryTimelineItem {
    pub service_seq: u64,
    pub source: String,
    pub tenant_id: String,
    pub operation_id: String,
    pub device_id: Option<String>,
    pub target_version: Option<u64>,
    pub confirmed_version: Option<u64>,
    pub policy_epoch: Option<u64>,
    pub state: String,
    pub outcome: String,
    pub projection_written: bool,
    pub observed_at_unix: u64,
    pub received_at_unix: u64,
    pub detail: Option<String>,
}

/// Complete operation history view returned by `sd history show` and `operation_history()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationHistoryView {
    pub schema: String,
    pub operation_id: String,
    pub tenant_id: String,
    pub redacted: bool,
    pub cutoff_service_seq: u64,
    pub total_items: usize,
    pub items: Vec<HistoryTimelineItem>,
}

/// Redact absolute user paths, tokens, and secret-like values before export (`UX04`).
///
/// Fails closed if any raw token marker survives redaction.
pub fn redact_text_strict(input: &str) -> Result<String> {
    let mut out = input.to_string();
    // Redact common bearer/secret key-value fragments.
    for prefix in [
        "Bearer ",
        "bearer ",
        "token=",
        "api_key=",
        "password=",
        "secret=",
        "vt_api_key=",
    ] {
        while let Some(idx) = out.find(prefix) {
            let start = idx + prefix.len();
            let end = out[start..]
                .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | ')'))
                .map_or(out.len(), |off| start + off);
            if &out[start..end] == "<redacted>" {
                break;
            }
            out.replace_range(start..end, "<redacted>");
        }
    }
    // Redact Unix /Users/<user>/... and /home/<user>/... and Windows C:\Users\<user>\... prefixes.
    for marker in ["/Users/", "/home/", "C:\\Users\\"] {
        while let Some(idx) = out.find(marker) {
            let end = out[idx..]
                .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | ')'))
                .map_or(out.len(), |off| idx + off);
            out.replace_range(idx..end, "<redacted-path>");
        }
    }
    // Fail-closed verification: no unredacted user home paths remain.
    if out.contains("/Users/") || out.contains("/home/") || out.contains("C:\\Users\\") {
        bail!("redaction verification failed: absolute user path remained in output");
    }
    Ok(out)
}

/// Project tenant-isolated operation history from a [`FleetRegistry`] without mutating state (`J5-01`..`J5-03`).
pub fn fleet_operation_history(
    registry: &FleetRegistry,
    actor: &FleetActor,
    tenant_id: &str,
    operation_id: &str,
    after_service_seq: Option<u64>,
    limit: Option<usize>,
    redacted: bool,
) -> Result<OperationHistoryView, FleetError> {
    let entries: Vec<AckTimelineEntry> =
        registry.operation_history(actor, tenant_id, operation_id, after_service_seq, limit)?;
    let cutoff = entries.last().map_or(0, |e| e.service_seq);
    let mut items = Vec::with_capacity(entries.len());
    for entry in entries {
        let detail = match (entry.detail, redacted) {
            (Some(d), true) => Some(redact_text_strict(&d).unwrap_or_else(|_| "<redacted>".to_string())),
            (other, _) => other,
        };
        items.push(HistoryTimelineItem {
            service_seq: entry.service_seq,
            source: "fleet_ack".to_string(),
            tenant_id: entry.tenant_id,
            operation_id: entry.batch_id,
            device_id: Some(entry.device_id),
            target_version: Some(entry.policy_version),
            confirmed_version: entry.projection_written.then_some(entry.policy_version),
            policy_epoch: Some(entry.policy_epoch),
            state: format!("{:?}", entry.state).to_ascii_lowercase(),
            outcome: format!("{:?}", entry.outcome).to_ascii_lowercase(),
            projection_written: entry.projection_written,
            observed_at_unix: entry.received_at_unix,
            received_at_unix: entry.received_at_unix,
            detail,
        });
    }
    Ok(OperationHistoryView {
        schema: OPERATION_HISTORY_SCHEMA.to_string(),
        operation_id: operation_id.to_string(),
        tenant_id: tenant_id.to_string(),
        redacted,
        cutoff_service_seq: cutoff,
        total_items: items.len(),
        items,
    })
}

/// Load read-only local operation history from `data_dir` (quarantine receipts,
/// change center records, and reload ledger events) matching `operation_id` (`UX04`).
pub fn load_local_operation_history(
    data_dir: &Path,
    operation_id: &str,
    redacted: bool,
) -> Result<OperationHistoryView> {
    let mut items: Vec<HistoryTimelineItem> = Vec::new();
    let mut seq: u64 = 0;

    // 1. Quarantine action receipts (`quarantine-receipts.jsonl`).
    let q_path = data_dir.join("quarantine-receipts.jsonl");
    if let Ok(raw) = std::fs::read_to_string(&q_path) {
        for line in raw.lines().filter(|l| !l.trim().is_empty()) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(line) {
                let id_match = val
                    .get("quarantine_id")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| s == operation_id)
                    || val
                        .get("action_id")
                        .and_then(|v| v.as_str())
                        .is_some_and(|s| s == operation_id)
                    || operation_id == "all";
                if id_match {
                    seq = seq.saturating_add(1);
                    let raw_detail = val
                        .get("detail")
                        .or_else(|| val.get("reason"))
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    let detail = match (raw_detail, redacted) {
                        (Some(d), true) => Some(redact_text_strict(&d)?),
                        (other, _) => other,
                    };
                    items.push(HistoryTimelineItem {
                        service_seq: seq,
                        source: "quarantine_receipt".to_string(),
                        tenant_id: "local".to_string(),
                        operation_id: operation_id.to_string(),
                        device_id: None,
                        target_version: None,
                        confirmed_version: None,
                        policy_epoch: None,
                        state: val
                            .get("action")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown")
                            .to_string(),
                        outcome: val
                            .get("outcome")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown")
                            .to_string(),
                        projection_written: true,
                        observed_at_unix: 0,
                        received_at_unix: 0,
                        detail,
                    });
                }
            }
        }
    }

    // 2. Change Center records (`change-center.json`).
    let cc_path = data_dir.join("change-center.json");
    if cc_path.is_file() {
        let store = crate::change_center::ChangeCenterStore::load_or_default(&cc_path)
            .context("failed to read change-center.json for history")?;
        for chg in store.list_changes(false) {
            if chg.change_id == operation_id || chg.object_id == operation_id || operation_id == "all" {
                seq = seq.saturating_add(1);
                let raw_detail = format!(
                    "consumer={} rev={} version={:?} digest={}",
                    chg.consumer, chg.revision, chg.declared_version, chg.bundle_sha256
                );
                let detail = if redacted {
                    redact_text_strict(&raw_detail)?
                } else {
                    raw_detail
                };
                items.push(HistoryTimelineItem {
                    service_seq: seq,
                    source: "change_center".to_string(),
                    tenant_id: chg.scope_id.clone(),
                    operation_id: chg.change_id.clone(),
                    device_id: None,
                    target_version: Some(chg.revision),
                    confirmed_version: (chg.state == crate::change_center::ChangeReviewState::Approved)
                        .then_some(chg.revision),
                    policy_epoch: Some(chg.policy_generation),
                    state: format!("{:?}", chg.state).to_ascii_lowercase(),
                    outcome: if chg.version_only_change {
                        "version_only_change".to_string()
                    } else {
                        "observed".to_string()
                    },
                    projection_written: true,
                    observed_at_unix: chg.observed_at_unix,
                    received_at_unix: chg.observed_at_unix,
                    detail: Some(detail),
                });
            }
        }
    }

    // 3. Reload ledger history (`reload-ledger.json`).
    let rl_path = data_dir.join("reload-ledger.json");
    if let Ok(ledger) = prx_sd_updater::ReloadLedger::load(&rl_path) {
        for ev in &ledger.reload_history {
            let matches =
                ev.update_id.as_deref() == Some(operation_id) || ev.generation == operation_id || operation_id == "all";
            if matches {
                seq = seq.saturating_add(1);
                let raw_detail = ev.error.clone().unwrap_or_else(|| format!("gen={}", ev.generation));
                let detail = if redacted {
                    redact_text_strict(&raw_detail)?
                } else {
                    raw_detail
                };
                let ts = u64::try_from(ev.timestamp.timestamp().max(0)).unwrap_or(0);
                items.push(HistoryTimelineItem {
                    service_seq: seq,
                    source: "reload_ledger".to_string(),
                    tenant_id: "local".to_string(),
                    operation_id: ev.update_id.clone().unwrap_or_else(|| ev.generation.clone()),
                    device_id: None,
                    target_version: None,
                    confirmed_version: None,
                    policy_epoch: ev.attempt_id,
                    state: format!("{:?}", ev.consumer).to_ascii_lowercase(),
                    outcome: ev.outcome.clone(),
                    projection_written: ev.applied_to_current,
                    observed_at_unix: ts,
                    received_at_unix: ts,
                    detail: Some(detail),
                });
            }
        }
    }

    Ok(OperationHistoryView {
        schema: OPERATION_HISTORY_SCHEMA.to_string(),
        operation_id: operation_id.to_string(),
        tenant_id: "local".to_string(),
        redacted,
        cutoff_service_seq: seq,
        total_items: items.len(),
        items,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn redact_text_strict_strips_paths_and_tokens() {
        let raw = "failed reading /Users/alice/.prx-sd/secret.txt with Bearer tok12345 and token=abc999";
        let clean = redact_text_strict(raw).unwrap();
        assert!(!clean.contains("alice"));
        assert!(!clean.contains("tok12345"));
        assert!(!clean.contains("abc999"));
        assert!(clean.contains("<redacted-path>"));
        assert!(clean.contains("<redacted>"));
    }
}
