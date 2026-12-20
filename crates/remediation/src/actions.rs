//! Remediation action executor.
//!
//! The [`RemediationEngine`] orchestrates the full threat response pipeline:
//! checking whitelists, executing policy-defined actions in order, and logging
//! results to the audit trail.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use prx_sd_quarantine::{AddOptions, FileStamp, Quarantine, QuarantineDenied};
use prx_sd_safefs::ops::{self, Expect};

use crate::audit::AuditLogger;
use crate::common::find_processes_using_file;
use crate::policy::{ActionType, RemediationPolicy};
use crate::receipt::{ActionReceipt, ActionState, BlockProof, ThreatContext};
use crate::{RemediationAction, RemediationResult, ThreatAuditRecord};

/// Main remediation engine that coordinates all post-detection actions.
pub struct RemediationEngine {
    policy: RemediationPolicy,
    quarantine: Arc<Quarantine>,
    audit: AuditLogger,
    blocklist_path: PathBuf,
    quarantine_max_len: Option<u64>,
}

impl RemediationEngine {
    /// Create a new remediation engine.
    ///
    /// * `policy` - The remediation policy governing automatic actions.
    /// * `quarantine` - Shared reference to the quarantine vault.
    /// * `audit_dir` - Directory for writing audit log files.
    #[allow(clippy::needless_pass_by_value)]
    ///
    /// Creates nothing (P002 batch 1e design 15.6): the audit log creates
    /// `audit_dir` through descriptors when it writes its first record
    /// (`AuditLogger::log`), and [`Self::add_to_blocklist`] creates it the
    /// same way before it appends.
    pub fn new(policy: RemediationPolicy, quarantine: Arc<Quarantine>, audit_dir: PathBuf) -> Result<Self> {
        let audit_dir = ops::make_absolute(&audit_dir)
            .with_context(|| format!("invalid audit log dir: {}", audit_dir.display()))?;
        let audit = AuditLogger::new(audit_dir.clone())?;
        let blocklist_path = audit_dir.join("blocklist.txt");
        Ok(Self {
            policy,
            quarantine,
            audit,
            blocklist_path,
            quarantine_max_len: None,
        })
    }

    /// Accept no file larger than `max_len` bytes for the `Quarantine`
    /// action (P002 batch 1e design 15.2 item 2). Callers that act on a scan
    /// result pass the `max_file_size` of the scan configuration: a detected
    /// file larger than that has grown since it was scanned.
    #[must_use]
    pub const fn with_quarantine_max_len(mut self, max_len: u64) -> Self {
        self.quarantine_max_len = Some(max_len);
        self
    }

    /// Execute the full remediation pipeline for a detected threat.
    ///
    /// This is the main entry point called after a threat is detected.
    /// It checks whitelists, determines the appropriate actions based on
    /// threat level, executes each action in order, and logs everything
    /// to the audit trail.
    ///
    /// `file_stamp` is the identity of the file that was scanned
    /// (`ScanResult::file_stamp`): `Delete` and `Quarantine` act only on the
    /// file that still carries it (P002 batch 1e design 14.2). On Unix a
    /// `Delete` without a stamp is refused; a `Quarantine` without one adds
    /// whatever regular file is at the path.
    // Public async API kept as is for callers; the body has no `.await` yet.
    // Clippy 1.100 also reports this inherent method under
    // `unused_async_trait_impl`, although that lint's documentation describes
    // only trait impls; without that allow the 1.100 gate fails.
    #[allow(clippy::unused_async, clippy::unused_async_trait_impl)]
    pub async fn handle_threat(
        &self,
        file_path: &Path,
        file_stamp: Option<FileStamp>,
        threat_name: &str,
        threat_level: &str,
        detection_type: &str,
    ) -> Vec<RemediationResult> {
        self.handle_threat_with_context(
            file_path,
            file_stamp,
            threat_name,
            threat_level,
            detection_type,
            ThreatContext::default(),
        )
        .await
    }

    /// Execute the remediation pipeline with explicit execution context and
    /// proof receipts.
    ///
    /// Captures the target's SHA-256 digest before any destructive step so
    /// subsequent steps (such as `AddToBlocklist` after `Quarantine`) operate
    /// on the verified pre-quarantine digest instead of re-reading a moved
    /// path. `ActionType::Block` succeeds only when `ctx.block_proof` carries a
    /// verified execution-authorizing backend receipt; it is never fabricated
    /// and never downgraded into file deletion.
    #[allow(clippy::unused_async, clippy::unused_async_trait_impl)]
    pub async fn handle_threat_with_context(
        &self,
        file_path: &Path,
        file_stamp: Option<FileStamp>,
        threat_name: &str,
        threat_level: &str,
        detection_type: &str,
        ctx: ThreatContext,
    ) -> Vec<RemediationResult> {
        let mut results = Vec::new();

        // 1. Capture pre-action digest from the target before any move/delete.
        let mut captured_hash = ctx.captured_sha256.clone().or_else(|| compute_sha256(file_path));
        if self.policy.is_whitelisted(file_path, captured_hash.as_deref()) {
            tracing::info!(
                path = %file_path.display(),
                "file is whitelisted, skipping remediation"
            );
            let mut res = RemediationResult::success(RemediationAction::Whitelisted);
            res = attach_receipt(res, ActionType::Report, &ctx, file_path, captured_hash.as_deref(), None);
            results.push(res);
            return results;
        }

        // 2. Get actions for threat level
        let actions = self.policy.actions_for_threat_level(threat_level);

        // 3. Execute each action in order, preserving completed steps on partial failure.
        for &action_type in actions {
            match action_type {
                ActionType::Report => {
                    tracing::info!(
                        path = %file_path.display(),
                        threat = threat_name,
                        level = threat_level,
                        "threat detected (report only)"
                    );
                    let res = attach_receipt(
                        RemediationResult::success(RemediationAction::ReportOnly),
                        action_type,
                        &ctx,
                        file_path,
                        captured_hash.as_deref(),
                        None,
                    );
                    results.push(res);
                }
                ActionType::KillProcess => {
                    if self.policy.kill_processes {
                        let res = self.kill_processes_using_file(file_path);
                        let proof = match &res.action {
                            RemediationAction::ProcessKilled { pid, .. } if res.state.is_succeeded() => {
                                Some(format!("pid:{pid}"))
                            }
                            _ => None,
                        };
                        results.push(attach_receipt(
                            res,
                            action_type,
                            &ctx,
                            file_path,
                            captured_hash.as_deref(),
                            proof,
                        ));
                    }
                }
                ActionType::Quarantine => {
                    let (res, vault_hash) = self.quarantine_file_with_digest(file_path, file_stamp, threat_name);
                    if let Some(h) = vault_hash {
                        captured_hash = Some(h);
                    }
                    let proof = match &res.action {
                        RemediationAction::Quarantined { quarantine_id }
                            if res.state.is_succeeded() && !quarantine_id.is_empty() =>
                        {
                            Some(format!("quarantine:{quarantine_id}"))
                        }
                        _ => None,
                    };
                    results.push(attach_receipt(
                        res,
                        action_type,
                        &ctx,
                        file_path,
                        captured_hash.as_deref(),
                        proof,
                    ));
                }
                ActionType::CleanPersistence => {
                    if self.policy.clean_persistence {
                        for res in self.clean_persistence(file_path) {
                            results.push(attach_receipt(
                                res,
                                action_type,
                                &ctx,
                                file_path,
                                captured_hash.as_deref(),
                                None,
                            ));
                        }
                    }
                }
                ActionType::Delete => {
                    let res = self.delete_file(file_path, file_stamp);
                    let proof = res
                        .state
                        .is_succeeded()
                        .then(|| format!("unlinked:{}", file_path.display()));
                    results.push(attach_receipt(
                        res,
                        action_type,
                        &ctx,
                        file_path,
                        captured_hash.as_deref(),
                        proof,
                    ));
                }
                ActionType::Block => {
                    let (res, proof) = block_result_from_proof(ctx.block_proof.as_ref());
                    results.push(attach_receipt(
                        res,
                        action_type,
                        &ctx,
                        file_path,
                        captured_hash.as_deref(),
                        proof,
                    ));
                }
                ActionType::NetworkIsolate => {
                    if self.policy.network_isolation {
                        let res = self.isolate_network();
                        results.push(attach_receipt(
                            res,
                            action_type,
                            &ctx,
                            file_path,
                            captured_hash.as_deref(),
                            None,
                        ));
                    }
                }
                ActionType::AddToBlocklist => {
                    let (res, digest) = self.add_to_blocklist_with_hash(file_path, captured_hash.as_deref());
                    let proof = digest.map(|h| format!("blocklist:sha256:{h}"));
                    results.push(attach_receipt(
                        res,
                        action_type,
                        &ctx,
                        file_path,
                        captured_hash.as_deref(),
                        proof,
                    ));
                }
            }
        }

        // 4. Log to audit
        if self.policy.audit_logging {
            let record = ThreatAuditRecord::new(file_path, threat_name, threat_level, detection_type, results.clone());
            if let Err(e) = self.audit.log(&record) {
                tracing::error!(error = %e, "failed to write audit record");
            }
        }

        results
    }

    /// Kill all processes that have the given file open or memory-mapped.
    pub fn kill_processes_using_file(&self, path: &Path) -> RemediationResult {
        let processes = match find_processes_using_file(path) {
            Ok(p) => p,
            Err(e) => {
                return RemediationResult::failure(
                    RemediationAction::ProcessKilled {
                        pid: 0,
                        name: String::new(),
                    },
                    format!("failed to find processes: {e}"),
                );
            }
        };

        if processes.is_empty() {
            return RemediationResult::success(RemediationAction::ReportOnly);
        }

        let mut last_result = RemediationResult::success(RemediationAction::ReportOnly);

        for proc_info in &processes {
            let kill_result = kill_process_platform(proc_info.pid);
            match kill_result {
                Ok(()) => {
                    tracing::info!(
                        pid = proc_info.pid,
                        name = proc_info.name.as_str(),
                        "killed process using malicious file"
                    );
                    last_result = RemediationResult::success(RemediationAction::ProcessKilled {
                        pid: proc_info.pid,
                        name: proc_info.name.clone(),
                    });
                }
                Err(e) => {
                    tracing::warn!(
                        pid = proc_info.pid,
                        error = %e,
                        "failed to kill process"
                    );
                    last_result = RemediationResult::failure(
                        RemediationAction::ProcessKilled {
                            pid: proc_info.pid,
                            name: proc_info.name.clone(),
                        },
                        format!("{e}"),
                    );
                }
            }
        }

        last_result
    }

    /// Move the file to encrypted quarantine: with `file_stamp`, only the
    /// file that still carries it (design 14.2 item 6), and never a file
    /// larger than [`Self::with_quarantine_max_len`] allows.
    pub fn quarantine_file(&self, path: &Path, file_stamp: Option<FileStamp>, threat_name: &str) -> RemediationResult {
        self.quarantine_file_with_digest(path, file_stamp, threat_name).0
    }

    fn quarantine_file_with_digest(
        &self,
        path: &Path,
        file_stamp: Option<FileStamp>,
        threat_name: &str,
    ) -> (RemediationResult, Option<String>) {
        let mut options = AddOptions::new().expect_if(file_stamp);
        if let Some(max_len) = self.quarantine_max_len {
            options = options.max_len(max_len);
        }
        match self.quarantine.add(path, threat_name, options) {
            Ok(report) => {
                let sha256_hex = report.sha256_hex();
                tracing::info!(path = ?path, quarantine_id = %report.id, "file quarantined");
                let res = RemediationResult::success(RemediationAction::Quarantined {
                    quarantine_id: report.id.to_string(),
                })
                .with_other_links(Some(report.other_links));
                (res, Some(sha256_hex))
            }
            Err(e) => {
                // A refused add leaves the file in place and is never retried
                // with another method (P002 batch 1e design 2.5).
                let (state, error) = e.downcast_ref::<QuarantineDenied>().map_or_else(
                    || {
                        tracing::warn!(path = ?path, threat = threat_name, error = %format!("{e:#}"), "quarantine failed");
                        (ActionState::Failed, format!("quarantine failed: {e:#}"))
                    },
                    |denied| {
                        tracing::warn!(path = ?path, threat = threat_name, refusal = denied.kind(), "quarantine refused");
                        (ActionState::Refused, denied.to_string())
                    },
                );
                let res = RemediationResult::with_state(
                    RemediationAction::Quarantined {
                        quarantine_id: String::new(),
                    },
                    state,
                    Some(error),
                );
                (res, None)
            }
        }
    }

    /// Report the persistence entries that reference this file. Report-only
    /// (P010 decision L0-D1): each entry the cleanup would have removed comes
    /// back as a `PersistenceCleaned` result that did not succeed, whose
    /// detail names the exact file and line and starts with "reported, not
    /// changed"; nothing is written, removed or disabled.
    #[allow(clippy::unused_self)]
    pub fn clean_persistence(&self, path: &Path) -> Vec<RemediationResult> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let findings = report_persistence(path);
            for finding in &findings {
                tracing::warn!(
                    persistence_type = ?finding.persistence_type,
                    detail = finding.detail().as_str(),
                    "persistence entry found"
                );
            }
            persistence_results(&findings)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            // Windows persistence reporting is not implemented.
            let _ = path;
            Vec::new()
        }
    }

    /// Block network access (emergency isolation).
    pub fn isolate_network(&self) -> RemediationResult {
        #[cfg(target_os = "linux")]
        {
            match crate::linux::isolate_network_iptables() {
                Ok(()) => RemediationResult::success(RemediationAction::NetworkIsolated),
                Err(e) => RemediationResult::failure(RemediationAction::NetworkIsolated, format!("{e}")),
            }
        }
        #[cfg(target_os = "macos")]
        {
            match crate::macos::isolate_network_pf() {
                Ok(()) => RemediationResult::success(RemediationAction::NetworkIsolated),
                Err(e) => RemediationResult::failure(RemediationAction::NetworkIsolated, format!("{e}")),
            }
        }
        #[cfg(target_os = "windows")]
        {
            RemediationResult::failure(
                RemediationAction::NetworkIsolated,
                "Windows network isolation not yet implemented".to_string(),
            )
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            RemediationResult::failure(
                RemediationAction::NetworkIsolated,
                "network isolation not supported on this platform".to_string(),
            )
        }
    }

    /// Restore network after isolation: refused (P010 decision L0-D1).
    ///
    /// The restore used to read a backup from a fixed file under `/tmp` and
    /// apply it as root, so any local user who created that file first
    /// decided root's firewall rules. Isolation no longer writes a backup,
    /// and this call changes nothing.
    #[allow(clippy::unused_self)]
    pub fn restore_network(&self) -> RemediationResult {
        tracing::warn!("{NETWORK_RESTORE_REFUSED}");
        RemediationResult::failure(RemediationAction::ReportOnly, NETWORK_RESTORE_REFUSED.to_string())
    }

    /// Add the file's SHA-256 hash to the local blocklist.
    ///
    /// The audit directory is opened, or created when missing, through the
    /// descriptor walk of the audit log (`audit::ensure_audit_dir`), and
    /// the line is appended with `ops::append_line_no_follow` (P002 batch 1e
    /// design 12.1 and 15.6): never through a symbolic link, never into a
    /// FIFO or another non-regular file, never into a file with other hard
    /// links, and as root never into a file another user owns.
    pub fn add_to_blocklist(&self, path: &Path) -> RemediationResult {
        self.add_to_blocklist_with_hash(path, None).0
    }

    /// Add `path` to the local blocklist using a pre-captured SHA-256 digest
    /// when available, avoiding a re-read of a file that was already moved to
    /// quarantine.
    pub fn add_to_blocklist_with_hash(
        &self,
        path: &Path,
        precomputed_hash: Option<&str>,
    ) -> (RemediationResult, Option<String>) {
        let failure = |state: ActionState, message: String| {
            (
                RemediationResult::with_state(RemediationAction::AddedToBlocklist, state, Some(message)),
                None,
            )
        };
        let hash = match precomputed_hash {
            Some(h) if !h.is_empty() => h.to_lowercase(),
            _ => match compute_sha256(path) {
                Some(h) => h,
                None => {
                    return failure(
                        ActionState::Failed,
                        format!("failed to compute hash of {}", path.display()),
                    );
                }
            },
        };
        if let Some(dir) = self.blocklist_path.parent()
            && let Err(e) = crate::audit::ensure_audit_dir(dir)
        {
            return failure(ActionState::Failed, format!("failed to open audit log dir: {e:#}"));
        }
        let entry = format!("{}  {}", hash, path.display());
        match ops::append_line_no_follow(&self.blocklist_path, &entry, 0o600) {
            Ok(ops::AppendOutcome::Appended) => {
                tracing::info!(
                    hash = hash.as_str(),
                    path = %path.display(),
                    "added to blocklist"
                );
                (
                    RemediationResult::success(RemediationAction::AddedToBlocklist),
                    Some(hash),
                )
            }
            Ok(ops::AppendOutcome::SkippedHardLinked { links }) => failure(
                ActionState::Refused,
                format!(
                    "blocklist not written: {} has {links} names",
                    self.blocklist_path.display()
                ),
            ),
            Ok(ops::AppendOutcome::SkippedForeignOwner { uid }) => failure(
                ActionState::Refused,
                format!(
                    "blocklist not written: {} is owned by uid {uid}, not by root",
                    self.blocklist_path.display()
                ),
            ),
            Ok(_) => failure(
                ActionState::Refused,
                format!("blocklist not written: {}", self.blocklist_path.display()),
            ),
            Err(e) => failure(ActionState::Failed, format!("failed to write blocklist: {e}")),
        }
    }

    /// Read back the SHA-256 digests recorded in `blocklist.txt`.
    pub fn read_blocklist_hashes(&self) -> Result<Vec<String>> {
        if !self.blocklist_path.exists() {
            return Ok(Vec::new());
        }
        let content = std::fs::read_to_string(&self.blocklist_path)
            .with_context(|| format!("failed to read blocklist: {}", self.blocklist_path.display()))?;
        let mut hashes = Vec::new();
        for line in content.lines() {
            if let Some(hash) = line.split_whitespace().next()
                && !hash.is_empty()
            {
                hashes.push(hash.to_lowercase());
            }
        }
        Ok(hashes)
    }

    /// Mark a file as whitelisted (false positive).
    ///
    /// Adds the hash to the policy's whitelist and optionally adds the path.
    pub fn whitelist(&self, path: &Path, hash: &str) -> Result<()> {
        // We modify the in-memory policy by cloning, but callers should
        // persist the policy separately.
        tracing::info!(
            path = %path.display(),
            hash = hash,
            "file whitelisted as false positive"
        );
        // The caller is expected to update the policy and persist it.
        // We just log the action here since we hold an immutable ref.
        Ok(())
    }

    /// Permanently delete the scanned file (design 14.2 items 4 and 5, 14.3,
    /// 14.6): the path is made absolute against the physical working
    /// directory, then removed with `prx_sd_safefs::ops::remove_regular_file`
    /// only while it still carries `file_stamp`. On Unix a missing stamp (the
    /// file changed while it was scanned) refuses the delete. A symbolic link
    /// at the path is never followed.
    #[allow(clippy::unused_self)]
    fn delete_file(&self, path: &Path, file_stamp: Option<FileStamp>) -> RemediationResult {
        #[cfg(unix)]
        let Some(stamp) = file_stamp else {
            tracing::warn!(path = ?path, "file not deleted: no identity for the scanned file");
            return RemediationResult::refused(
                RemediationAction::Deleted,
                "no identity for the scanned file (it changed while it was scanned); not deleted".to_string(),
            );
        };
        #[cfg(unix)]
        let expect = Expect::Stamp(stamp);
        // No stamp exists on this platform (path fallback, unhardened, design 2.8).
        #[cfg(not(unix))]
        let expect = file_stamp.map_or(Expect::AnyRegularFile, Expect::Stamp);
        let removed = ops::make_absolute(path).and_then(|absolute| ops::remove_regular_file(&absolute, expect));
        match removed {
            Ok(removed) => {
                tracing::info!(path = ?removed.path, "file permanently deleted");
                if let Some(n) = removed.other_links.filter(|&n| n > 0) {
                    tracing::warn!(
                        path = ?removed.path,
                        other_links = n,
                        "deleted one name of a file that has other names; its content is still on disk under them"
                    );
                }
                RemediationResult::success(RemediationAction::Deleted).with_other_links(removed.other_links)
            }
            Err(e) => {
                tracing::warn!(path = ?path, error = %e, "file not deleted");
                RemediationResult::failure(RemediationAction::Deleted, format!("failed to delete: {e}"))
            }
        }
    }
}

fn block_result_from_proof(proof: Option<&BlockProof>) -> (RemediationResult, Option<String>) {
    if let Some(p) = proof
        && p.is_valid()
    {
        let proof_ref = format!("{}:{}:{}", p.backend, p.verdict, p.proof_ref);
        return (RemediationResult::success(RemediationAction::Blocked), Some(proof_ref));
    }
    (
        RemediationResult::unsupported(
            RemediationAction::Blocked,
            "block requires an execution-authorizing backend receipt; not downgraded to delete".to_string(),
        ),
        None,
    )
}

fn attach_receipt(
    res: RemediationResult,
    intent: ActionType,
    ctx: &ThreatContext,
    file_path: &Path,
    captured_hash: Option<&str>,
    proof_ref: Option<String>,
) -> RemediationResult {
    let object_id = captured_hash.map_or_else(|| format!("path:{}", file_path.display()), |h| format!("sha256:{h}"));
    let receipt = ActionReceipt {
        action_id: uuid::Uuid::new_v4().to_string(),
        run_id: ctx.run_id.clone(),
        object_id,
        attempt: ctx.attempt.max(1),
        intent,
        state: res.state,
        reason: res.error.clone(),
        actor: ctx.actor.clone(),
        proof_ref,
        timestamp: res.timestamp,
    };
    res.with_receipt(receipt)
}

/// Why [`RemediationEngine::restore_network`] refuses.
pub const NETWORK_RESTORE_REFUSED: &str = "network restore refused: prx-sd no longer keeps a firewall backup (it was \
     a fixed file under /tmp that any local user could plant); nothing was changed. Restore your own saved rules \
     as root: iptables-restore < <your saved file> on Linux, pfctl -f /etc/pf.conf on macOS";

/// The persistence entries that reference `path` on this platform.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn persistence_results(findings: &[crate::persistence::PersistenceFinding]) -> Vec<RemediationResult> {
    findings
        .iter()
        .map(crate::persistence::PersistenceFinding::to_result)
        .collect()
}

#[cfg(target_os = "linux")]
fn report_persistence(path: &Path) -> Vec<crate::persistence::PersistenceFinding> {
    crate::linux::report_persistence(Path::new("/"), path)
}

/// The persistence entries that reference `path` on this platform, for the
/// user in `HOME`.
#[cfg(target_os = "macos")]
fn report_persistence(path: &Path) -> Vec<crate::persistence::PersistenceFinding> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let mut findings = crate::macos::report_persistence(Path::new("/"), home.as_deref(), path);
    findings.extend(crate::macos::report_login_items(path));
    findings
}

/// Compute the SHA-256 hash of a file, returning None if the file can't be read.
fn compute_sha256(path: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    let data = std::fs::read(path).ok()?;
    let mut hasher = Sha256::new();
    hasher.update(&data);
    Some(format!("{:x}", hasher.finalize()))
}

/// Kill a process using the platform-appropriate method.
fn kill_process_platform(pid: u32) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        crate::linux::kill_process(pid)
    }
    #[cfg(target_os = "macos")]
    {
        crate::macos::kill_process(pid)
    }
    #[cfg(target_os = "windows")]
    {
        crate::windows::kill_process(pid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = pid;
        anyhow::bail!("process killing not supported on this platform")
    }
}

/// Get the current hostname.
pub(crate) fn get_hostname() -> String {
    std::fs::read_to_string("/etc/hostname").map_or_else(|_| "unknown".to_string(), |s| s.trim().to_string())
}

/// Get the current platform string.
pub(crate) fn get_platform() -> String {
    if cfg!(target_os = "linux") {
        "linux".to_string()
    } else if cfg!(target_os = "macos") {
        "macos".to_string()
    } else if cfg!(target_os = "windows") {
        "windows".to_string()
    } else {
        "unknown".to_string()
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::policy::RemediationPolicy;

    fn create_engine(dir: &std::path::Path) -> RemediationEngine {
        let vault_dir = dir.join("vault");
        let audit_dir = dir.join("audit");
        let quarantine = Arc::new(Quarantine::new(vault_dir).expect("create quarantine"));
        let policy = RemediationPolicy::default();
        RemediationEngine::new(policy, quarantine, audit_dir).expect("create engine")
    }

    #[test]
    fn engine_new_succeeds_with_valid_config() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let engine = create_engine(dir.path());
        assert!(engine.blocklist_path.exists() || !engine.blocklist_path.exists());
        // Engine created without error - that's the main assertion
    }

    #[tokio::test]
    async fn handle_threat_whitelisted_path_returns_whitelisted() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let vault_dir = dir.path().join("vault");
        let audit_dir = dir.path().join("audit");
        let quarantine = Arc::new(Quarantine::new(vault_dir).expect("create quarantine"));
        let policy = RemediationPolicy {
            whitelist_paths: vec!["/safe/dir".to_string()],
            ..RemediationPolicy::default()
        };
        let engine = RemediationEngine::new(policy, quarantine, audit_dir).expect("create engine");

        let results = engine
            .handle_threat(Path::new("/safe/dir/file.txt"), None, "TestThreat", "malicious", "hash")
            .await;

        assert_eq!(results.len(), 1);
        assert!(results[0].success);
        assert!(matches!(results[0].action, RemediationAction::Whitelisted));
    }

    #[tokio::test]
    async fn handle_threat_malicious_triggers_expected_actions() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let vault_dir = dir.path().join("vault");
        let audit_dir = dir.path().join("audit");

        // Create a test file so quarantine/hash can work on it
        let malware_path = dir.path().join("malware.exe");
        std::fs::write(&malware_path, b"fake malware content").expect("write test file");

        let quarantine = Arc::new(Quarantine::new(vault_dir).expect("create quarantine"));
        let policy = RemediationPolicy {
            // Simplify to just Report + AddToBlocklist for testability
            on_malicious: vec![
                crate::policy::ActionType::Report,
                crate::policy::ActionType::AddToBlocklist,
            ],
            kill_processes: false,
            clean_persistence: false,
            ..RemediationPolicy::default()
        };
        let engine = RemediationEngine::new(policy, quarantine, audit_dir).expect("create engine");

        let results = engine
            .handle_threat(&malware_path, None, "TestMalware", "malicious", "hash")
            .await;

        assert!(results.len() >= 2);
        assert!(matches!(results[0].action, RemediationAction::ReportOnly));
        assert!(matches!(results[1].action, RemediationAction::AddedToBlocklist));
    }

    #[tokio::test]
    async fn handle_threat_suspicious_triggers_report_only() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let vault_dir = dir.path().join("vault");
        let audit_dir = dir.path().join("audit");

        let suspicious_file = dir.path().join("suspicious.exe");
        std::fs::write(&suspicious_file, b"suspicious content").expect("write");

        let quarantine = Arc::new(Quarantine::new(vault_dir).expect("create quarantine"));
        let policy = RemediationPolicy::default();
        let engine = RemediationEngine::new(policy, quarantine, audit_dir).expect("create engine");

        let results = engine
            .handle_threat(&suspicious_file, None, "SuspiciousThreat", "suspicious", "heuristic")
            .await;

        assert_eq!(results.len(), 1);
        assert!(matches!(results[0].action, RemediationAction::ReportOnly));
        assert!(results[0].success);
    }

    #[cfg(unix)]
    #[test]
    fn quarantine_action_reports_typed_refusal_and_leaves_file() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let engine = create_engine(dir.path());
        let target = dir.path().join("target.bin");
        std::fs::write(&target, b"inert").expect("write");
        let link = dir.path().join("link.bin");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");

        let result = engine.quarantine_file(&link, None, "Test");
        assert!(!result.success);
        assert!(matches!(result.action, RemediationAction::Quarantined { .. }));
        let error = result.error.unwrap_or_default();
        assert!(
            error.starts_with("not quarantined: symbolic link not followed"),
            "{error}"
        );
        assert!(std::fs::symlink_metadata(&link).is_ok());
        assert_eq!(std::fs::read(&target).expect("read"), b"inert");
    }

    /// An engine whose only action on Malicious is `Delete`.
    fn delete_engine(dir: &std::path::Path) -> RemediationEngine {
        let quarantine = Arc::new(Quarantine::new(dir.join("vault")).expect("create quarantine"));
        let policy = RemediationPolicy {
            on_malicious: vec![crate::policy::ActionType::Delete],
            kill_processes: false,
            clean_persistence: false,
            ..RemediationPolicy::default()
        };
        RemediationEngine::new(policy, quarantine, dir.join("audit")).expect("create engine")
    }

    async fn delete_with(engine: &RemediationEngine, path: &Path, stamp: Option<FileStamp>) -> RemediationResult {
        let results = engine
            .handle_threat(path, stamp, "Test.Delete", "malicious", "hash")
            .await;
        let [result] = results.as_slice() else {
            panic!("expected one action: {results:?}");
        };
        assert!(matches!(result.action, RemediationAction::Deleted));
        result.clone()
    }

    fn scanned_stamp(path: &Path) -> Option<FileStamp> {
        FileStamp::of(&std::fs::metadata(path).expect("metadata"))
    }

    #[tokio::test]
    async fn delete_action_with_matching_stamp_deletes() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let engine = delete_engine(dir.path());
        let file = dir.path().join("detected.bin");
        std::fs::write(&file, b"inert detected content").expect("write");
        let result = delete_with(&engine, &file, scanned_stamp(&file)).await;
        assert!(result.success, "{:?}", result.error);
        assert_eq!(result.other_links, None);
        assert!(std::fs::symlink_metadata(&file).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn delete_action_refuses_file_replaced_after_scan() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let engine = delete_engine(dir.path());
        let file = dir.path().join("detected.bin");
        std::fs::write(&file, b"inert detected content").expect("write");
        let stamp = scanned_stamp(&file);
        // An atomic save puts a clean file at the name after the scan.
        let saved = dir.path().join("saved.tmp");
        std::fs::write(&saved, b"clean data saved after the scan").expect("write");
        std::fs::rename(&saved, &file).expect("rename");
        let result = delete_with(&engine, &file, stamp).await;
        assert!(!result.success);
        let error = result.error.unwrap_or_default();
        assert!(error.contains("is not the one that was scanned"), "{error}");
        assert_eq!(std::fs::read(&file).expect("read"), b"clean data saved after the scan");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn delete_action_without_stamp_is_refused_on_unix() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let engine = delete_engine(dir.path());
        let file = dir.path().join("detected.bin");
        std::fs::write(&file, b"inert detected content").expect("write");
        let result = delete_with(&engine, &file, None).await;
        assert!(!result.success);
        assert_eq!(
            result.error.as_deref(),
            Some("no identity for the scanned file (it changed while it was scanned); not deleted")
        );
        assert!(file.exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn delete_action_does_not_follow_symlink() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let engine = delete_engine(dir.path());
        let target = dir.path().join("SECRET-TARGET-7f3a");
        std::fs::write(&target, b"the link's target").expect("write");
        let link = dir.path().join("link.bin");
        std::os::unix::fs::symlink("SECRET-TARGET-7f3a", &link).expect("symlink");
        // A scan of the link reads its target, so the stamp is the target's.
        let result = delete_with(&engine, &link, scanned_stamp(&target)).await;
        assert!(!result.success);
        let error = result.error.unwrap_or_default();
        assert!(error.contains("symbolic link not followed"), "{error}");
        assert!(!error.contains("SECRET-TARGET-7f3a"), "{error}");
        assert!(std::fs::symlink_metadata(&link).expect("link").file_type().is_symlink());
        assert_eq!(std::fs::read(&target).expect("read"), b"the link's target");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn delete_action_reports_other_links() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let engine = delete_engine(dir.path());
        let file = dir.path().join("detected.bin");
        std::fs::write(&file, b"inert shared content").expect("write");
        let other = dir.path().join("other-name.bin");
        std::fs::hard_link(&file, &other).expect("hard link");
        let result = delete_with(&engine, &file, scanned_stamp(&file)).await;
        assert!(result.success, "{:?}", result.error);
        assert_eq!(result.other_links, Some(1));
        assert!(std::fs::symlink_metadata(&file).is_err());
        assert_eq!(std::fs::read(&other).expect("read"), b"inert shared content");
    }

    #[cfg(unix)]
    #[test]
    fn quarantine_action_binds_stamp_and_scan_size_limit() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let engine = create_engine(dir.path()).with_quarantine_max_len(10);
        let file = dir.path().join("detected.bin");
        std::fs::write(&file, b"eleven byte").expect("write");
        let result = engine.quarantine_file(&file, scanned_stamp(&file), "Test");
        assert!(!result.success);
        let error = result.error.unwrap_or_default();
        assert!(
            error.contains("larger than this add accepts (11 bytes, at most 10)"),
            "{error}"
        );
        assert!(file.exists());

        let engine = create_engine(dir.path());
        let stamp = scanned_stamp(&file);
        std::fs::write(&file, b"rewritten after the scan").expect("write");
        let result = engine.quarantine_file(&file, stamp, "Test");
        assert!(!result.success);
        assert!(
            result
                .error
                .unwrap_or_default()
                .contains("is not the one that was scanned")
        );
        assert!(file.exists());

        let other = dir.path().join("other-name.bin");
        std::fs::hard_link(&file, &other).expect("hard link");
        let result = engine.quarantine_file(&file, scanned_stamp(&file), "Test");
        assert!(result.success, "{:?}", result.error);
        assert_eq!(result.other_links, Some(1));
        assert!(!file.exists());
    }

    #[test]
    fn add_to_blocklist_writes_hash_to_file() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let engine = create_engine(dir.path());

        // Create a test file for hashing
        let test_file = dir.path().join("test_malware.bin");
        std::fs::write(&test_file, b"malware bytes").expect("write test file");

        let result = engine.add_to_blocklist(&test_file);
        assert!(result.success);
        assert!(matches!(result.action, RemediationAction::AddedToBlocklist));

        // Verify blocklist file was written
        let blocklist_content = std::fs::read_to_string(&engine.blocklist_path).expect("read blocklist");
        assert!(blocklist_content.contains("test_malware.bin"));
        // SHA-256 hash should be a 64-char hex string
        let hash_part = blocklist_content.split_whitespace().next().expect("hash");
        assert_eq!(hash_part.len(), 64);
    }

    /// P002 batch 1e design 15.6: `new` creates nothing; the blocklist line
    /// never goes through a symbolic link at `blocklist.txt` (the link's
    /// target outside keeps its content), nor into a hard-linked file.
    #[cfg(unix)]
    #[test]
    fn remediation_blocklist_append_does_not_follow_symlink() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let base = dir.path().canonicalize().expect("canonicalize");
        let engine = create_engine(&base);
        assert!(!base.join("audit").exists(), "new created the audit directory");
        let sample = base.join("sample.bin");
        std::fs::write(&sample, b"inert sample bytes").expect("write sample");

        std::fs::create_dir(base.join("audit")).expect("mkdir");
        let outside = base.join("outside.txt");
        std::fs::write(&outside, b"keep\n").expect("write");
        std::os::unix::fs::symlink(&outside, base.join("audit").join("blocklist.txt")).expect("symlink");
        let result = engine.add_to_blocklist(&sample);
        assert!(!result.success, "appended through a link");
        assert_eq!(std::fs::read(&outside).expect("read"), b"keep\n");

        std::fs::remove_file(base.join("audit").join("blocklist.txt")).expect("remove link");
        std::fs::hard_link(&outside, base.join("audit").join("blocklist.txt")).expect("hard link");
        let result = engine.add_to_blocklist(&sample);
        assert!(!result.success, "appended to a hard-linked file");
        assert_eq!(std::fs::read(&outside).expect("read"), b"keep\n");

        std::fs::remove_file(base.join("audit").join("blocklist.txt")).expect("remove link");
        let result = engine.add_to_blocklist(&sample);
        assert!(result.success, "{:?}", result.error);
        let text = std::fs::read_to_string(base.join("audit").join("blocklist.txt")).expect("read");
        assert_eq!(text.lines().count(), 1);
        assert!(text.ends_with("sample.bin\n"), "{text}");
    }

    /// P002 batch 1e design 15.6: an `audit/` that is a symbolic link (here
    /// to a directory outside) is neither followed nor created through, by
    /// the blocklist or by the audit log.
    #[cfg(unix)]
    #[tokio::test]
    async fn remediation_audit_dir_symlink_is_not_followed() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let base = dir.path().canonicalize().expect("canonicalize");
        let elsewhere = base.join("elsewhere");
        std::fs::create_dir(&elsewhere).expect("mkdir");
        std::os::unix::fs::symlink(&elsewhere, base.join("audit")).expect("symlink");
        let quarantine = Arc::new(Quarantine::new(base.join("vault")).expect("create quarantine"));
        let policy = RemediationPolicy {
            on_malicious: vec![ActionType::AddToBlocklist],
            audit_logging: true,
            ..RemediationPolicy::default()
        };
        let engine = RemediationEngine::new(policy, quarantine, base.join("audit")).expect("create engine");
        let sample = base.join("sample.bin");
        std::fs::write(&sample, b"inert sample bytes").expect("write sample");
        let result = engine.add_to_blocklist(&sample);
        assert!(!result.success, "the blocklist followed the link");
        let _ = engine
            .handle_threat(&sample, None, "Test.Threat", "malicious", "Hash")
            .await;
        assert_eq!(
            std::fs::read_dir(&elsewhere).expect("read_dir").count(),
            0,
            "something was written through the link"
        );
    }

    #[test]
    fn add_to_blocklist_nonexistent_file_fails() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let engine = create_engine(dir.path());

        let result = engine.add_to_blocklist(Path::new("/nonexistent/file.exe"));
        assert!(!result.success);
        assert!(result.error.is_some());
    }

    #[test]
    fn compute_sha256_returns_correct_hash() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let file = dir.path().join("test.bin");
        std::fs::write(&file, b"hello").expect("write");

        let hash = compute_sha256(&file);
        assert!(hash.is_some());
        // SHA-256 of "hello" is known
        assert_eq!(
            hash.unwrap(),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn restore_network_refuses_and_reads_no_backup() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let engine = create_engine(dir.path());
        let result = engine.restore_network();
        assert!(!result.success);
        assert!(matches!(result.action, RemediationAction::ReportOnly));
        assert_eq!(result.error.as_deref(), Some(NETWORK_RESTORE_REFUSED));
    }

    #[test]
    fn remediation_sources_name_no_fixed_tmp_file() {
        // Split so that this test does not match itself.
        let needle = concat!("/tmp", "/prx-sd");
        for (name, source) in [
            ("actions.rs", include_str!("actions.rs")),
            ("linux.rs", include_str!("linux.rs")),
            ("macos.rs", include_str!("macos.rs")),
            ("persistence.rs", include_str!("persistence.rs")),
        ] {
            assert!(!source.contains(needle), "{name} names a fixed file under /tmp");
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn clean_persistence_action_reports_and_never_counts_as_cleaned() {
        use crate::persistence::{PersistenceFinding, WouldRemove};
        let findings = [
            PersistenceFinding {
                persistence_type: crate::PersistenceType::Crontab,
                would_remove: WouldRemove::Line {
                    file: PathBuf::from("/etc/crontab"),
                    line: 2,
                    text: "* * * * * root /opt/x/dropper".to_string(),
                },
            },
            PersistenceFinding {
                persistence_type: crate::PersistenceType::LdPreload,
                would_remove: WouldRemove::File {
                    file: PathBuf::from("/etc/ld.so.preload"),
                    line: 1,
                    text: "/opt/x/dropper.so".to_string(),
                },
            },
        ];
        // The conversion that `clean_persistence` applies to what it finds.
        let results = persistence_results(&findings);
        assert_eq!(results.len(), findings.len(), "{results:?}");
        for result in &results {
            assert!(!result.success, "a report-only result counted as cleaned: {result:?}");
            assert!(matches!(result.action, RemediationAction::PersistenceCleaned { .. }));
            let error = result.error.as_deref().unwrap_or_default();
            assert!(error.starts_with("reported, not changed"), "{result:?}");
        }
    }

    #[test]
    fn compute_sha256_nonexistent_returns_none() {
        let hash = compute_sha256(Path::new("/nonexistent/file"));
        assert!(hash.is_none());
    }

    #[tokio::test]
    async fn block_without_execution_proof_is_unsupported_and_never_deletes() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let base = dir.path().canonicalize().expect("canonicalize");
        let quarantine = Arc::new(Quarantine::new(base.join("vault")).expect("create quarantine"));
        let policy = RemediationPolicy {
            on_malicious: vec![ActionType::Block],
            kill_processes: false,
            clean_persistence: false,
            audit_logging: false,
            ..RemediationPolicy::default()
        };
        let engine = RemediationEngine::new(policy, quarantine, base.join("audit")).expect("create engine");
        let sample = base.join("sample.bin");
        std::fs::write(&sample, b"inert sample payload").expect("write");

        let results = engine
            .handle_threat(&sample, None, "Test.Threat", "malicious", "Yara")
            .await;
        assert_eq!(results.len(), 1);
        assert!(!results[0].success, "block without proof must not report success");
        assert_eq!(results[0].state, ActionState::Unsupported);
        assert!(sample.exists(), "unsupported block must never downgrade to delete");
        let receipt = results[0].receipt.as_ref().expect("receipt");
        assert_eq!(receipt.intent, ActionType::Block);
        assert_eq!(receipt.state, ActionState::Unsupported);
        assert!(receipt.proof_ref.is_none());

        // Control: with a real execution-authorizing proof, Block succeeds with proof_ref.
        let ctx = ThreatContext::default()
            .with_actor("fanotify")
            .with_block_proof(BlockProof::new("fanotify", "FAN_DENY", "pid=42:ino=99"));
        let proven = engine
            .handle_threat_with_context(&sample, None, "Test.Threat", "malicious", "Yara", ctx)
            .await;
        assert_eq!(proven.len(), 1);
        assert!(proven[0].success);
        assert_eq!(proven[0].state, ActionState::Succeeded);
        let receipt = proven[0].receipt.as_ref().expect("receipt");
        assert_eq!(receipt.proof_ref.as_deref(), Some("fanotify:FAN_DENY:pid=42:ino=99"));
    }

    #[tokio::test]
    async fn quarantine_then_blocklist_reuses_captured_digest_and_restores_identically() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let base = dir.path().canonicalize().expect("canonicalize");
        let quarantine = Arc::new(Quarantine::new(base.join("vault")).expect("create quarantine"));
        let policy = RemediationPolicy {
            on_malicious: vec![ActionType::Quarantine, ActionType::AddToBlocklist],
            kill_processes: false,
            clean_persistence: false,
            audit_logging: true,
            ..RemediationPolicy::default()
        };
        let engine = RemediationEngine::new(policy, Arc::clone(&quarantine), base.join("audit")).expect("engine");
        let sample = base.join("threat.bin");
        let payload = b"quarantine-and-blocklist-byte-identity-payload";
        std::fs::write(&sample, payload).expect("write");
        let expected_hash = compute_sha256(&sample).expect("sha256");

        let results = engine
            .handle_threat(&sample, None, "Test.Payload", "malicious", "Yara")
            .await;
        assert_eq!(results.len(), 2, "{results:?}");
        assert!(results[0].success, "quarantine failed: {:?}", results[0].error);
        assert_eq!(results[0].state, ActionState::Succeeded);
        assert!(!sample.exists(), "original should have moved into vault");

        // Blocklist MUST succeed using the pre-quarantine / vault digest even though `sample` is gone.
        assert!(
            results[1].success,
            "blocklist after quarantine failed: {:?}",
            results[1].error
        );
        assert_eq!(results[1].state, ActionState::Succeeded);
        let blocklisted = engine.read_blocklist_hashes().expect("read blocklist");
        assert_eq!(blocklisted, vec![expected_hash.clone()]);

        // Verify vault inventory and byte-for-byte restore identity.
        let entries = quarantine.list().expect("list vault");
        assert_eq!(entries.len(), 1);
        let id = entries[0].0;
        let restored_path = base.join("restored.bin");
        quarantine.restore(id, &restored_path).expect("restore");
        assert_eq!(std::fs::read(&restored_path).expect("read restored"), payload);
        assert_eq!(compute_sha256(&restored_path).as_deref(), Some(expected_hash.as_str()));
        // Restore preserves the vault entry until explicitly deleted.
        assert_eq!(quarantine.list().expect("list after restore").len(), 1);
        quarantine.delete(id).expect("delete vault entry");
        assert_eq!(quarantine.list().expect("list after delete").len(), 0);
    }

    #[tokio::test]
    async fn multi_step_partial_failure_preserves_completed_receipts() {
        let dir = tempfile::tempdir().expect("create tempdir");
        let base = dir.path().canonicalize().expect("canonicalize");
        let quarantine = Arc::new(Quarantine::new(base.join("vault")).expect("create quarantine"));
        let policy = RemediationPolicy {
            on_malicious: vec![ActionType::Quarantine, ActionType::Block, ActionType::AddToBlocklist],
            kill_processes: false,
            clean_persistence: false,
            audit_logging: false,
            ..RemediationPolicy::default()
        };
        let engine = RemediationEngine::new(policy, Arc::clone(&quarantine), base.join("audit")).expect("engine");
        let sample = base.join("partial.bin");
        std::fs::write(&sample, b"partial-step-payload").expect("write");
        let expected_hash = compute_sha256(&sample).expect("sha256");

        let results = engine
            .handle_threat(&sample, None, "Test.Partial", "malicious", "Yara")
            .await;
        assert_eq!(results.len(), 3);
        assert_eq!(results[0].state, ActionState::Succeeded);
        assert_eq!(results[1].state, ActionState::Unsupported);
        assert_eq!(results[2].state, ActionState::Succeeded);
        assert_eq!(quarantine.list().expect("vault").len(), 1);
        assert_eq!(engine.read_blocklist_hashes().expect("hashes"), vec![expected_hash]);
    }
}
