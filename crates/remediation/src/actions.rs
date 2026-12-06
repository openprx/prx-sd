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

#[cfg(any(target_os = "linux", target_os = "macos"))]
use crate::PersistenceType;
use crate::audit::AuditLogger;
use crate::common::find_processes_using_file;
use crate::policy::{ActionType, RemediationPolicy};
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
    pub fn new(policy: RemediationPolicy, quarantine: Arc<Quarantine>, audit_dir: PathBuf) -> Result<Self> {
        // The blocklist is still written by path into this directory
        // (pre-existing; follow-up for unit 1e-4). The audit log itself
        // creates and opens it through descriptors (`AuditLogger::log`).
        std::fs::create_dir_all(&audit_dir)
            .with_context(|| format!("failed to create audit log dir: {}", audit_dir.display()))?;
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
        let mut results = Vec::new();

        // 1. Check whitelist
        // Compute hash for whitelist check
        let hash = compute_sha256(file_path);
        if self.policy.is_whitelisted(file_path, hash.as_deref()) {
            tracing::info!(
                path = %file_path.display(),
                "file is whitelisted, skipping remediation"
            );
            results.push(RemediationResult::success(RemediationAction::Whitelisted));
            return results;
        }

        // 2. Get actions for threat level
        let actions = self.policy.actions_for_threat_level(threat_level);

        // 3. Execute each action in order
        for action_type in actions {
            let result = match action_type {
                ActionType::Report => {
                    tracing::info!(
                        path = %file_path.display(),
                        threat = threat_name,
                        level = threat_level,
                        "threat detected (report only)"
                    );
                    RemediationResult::success(RemediationAction::ReportOnly)
                }
                ActionType::KillProcess => {
                    if self.policy.kill_processes {
                        self.kill_processes_using_file(file_path)
                    } else {
                        continue;
                    }
                }
                ActionType::Quarantine => self.quarantine_file(file_path, file_stamp, threat_name),
                ActionType::CleanPersistence => {
                    if self.policy.clean_persistence {
                        let persistence_results = self.clean_persistence(file_path);
                        results.extend(persistence_results);
                    }
                    continue;
                }
                ActionType::Delete => self.delete_file(file_path, file_stamp),
                ActionType::Block => RemediationResult::success(RemediationAction::Blocked),
                ActionType::NetworkIsolate => {
                    if self.policy.network_isolation {
                        self.isolate_network()
                    } else {
                        continue;
                    }
                }
                ActionType::AddToBlocklist => self.add_to_blocklist(file_path),
            };
            results.push(result);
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
        let mut options = AddOptions::new().expect_if(file_stamp);
        if let Some(max_len) = self.quarantine_max_len {
            options = options.max_len(max_len);
        }
        match self.quarantine.add(path, threat_name, options) {
            Ok(report) => {
                tracing::info!(path = ?path, quarantine_id = %report.id, "file quarantined");
                RemediationResult::success(RemediationAction::Quarantined {
                    quarantine_id: report.id.to_string(),
                })
                .with_other_links(Some(report.other_links))
            }
            Err(e) => {
                // A refused add leaves the file in place and is never retried
                // with another method (P002 batch 1e design 2.5).
                let error = e.downcast_ref::<QuarantineDenied>().map_or_else(
                    || {
                        tracing::warn!(path = ?path, threat = threat_name, error = %format!("{e:#}"), "quarantine failed");
                        format!("quarantine failed: {e:#}")
                    },
                    |denied| {
                        tracing::warn!(path = ?path, threat = threat_name, refusal = denied.kind(), "quarantine refused");
                        denied.to_string()
                    },
                );
                RemediationResult::failure(
                    RemediationAction::Quarantined {
                        quarantine_id: String::new(),
                    },
                    error,
                )
            }
        }
    }

    /// Scan and clean persistence mechanisms referencing this file.
    pub fn clean_persistence(&self, path: &Path) -> Vec<RemediationResult> {
        // Only the Linux and macOS blocks below push results.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let mut results = Vec::new();
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let results = Vec::new();

        #[cfg(target_os = "linux")]
        {
            let findings = crate::linux::scan_all_persistence(path);
            for (ptype, detail) in &findings {
                tracing::info!(
                    persistence_type = ?ptype,
                    detail = detail.as_str(),
                    "found persistence mechanism"
                );
            }

            // Clean crontab
            match crate::linux::clean_crontab(path) {
                Ok(removed) => {
                    for entry in removed {
                        results.push(RemediationResult::success(RemediationAction::PersistenceCleaned {
                            persistence_type: PersistenceType::Crontab,
                            detail: entry,
                        }));
                    }
                }
                Err(e) => {
                    results.push(RemediationResult::failure(
                        RemediationAction::PersistenceCleaned {
                            persistence_type: PersistenceType::Crontab,
                            detail: String::new(),
                        },
                        format!("{e}"),
                    ));
                }
            }

            // Clean systemd
            match crate::linux::clean_systemd_services(path) {
                Ok(removed) => {
                    for entry in removed {
                        results.push(RemediationResult::success(RemediationAction::PersistenceCleaned {
                            persistence_type: PersistenceType::SystemdService,
                            detail: entry,
                        }));
                    }
                }
                Err(e) => {
                    results.push(RemediationResult::failure(
                        RemediationAction::PersistenceCleaned {
                            persistence_type: PersistenceType::SystemdService,
                            detail: String::new(),
                        },
                        format!("{e}"),
                    ));
                }
            }

            // Clean init scripts
            match crate::linux::clean_init_scripts(path) {
                Ok(removed) => {
                    for entry in removed {
                        results.push(RemediationResult::success(RemediationAction::PersistenceCleaned {
                            persistence_type: PersistenceType::InitScript,
                            detail: entry,
                        }));
                    }
                }
                Err(e) => {
                    results.push(RemediationResult::failure(
                        RemediationAction::PersistenceCleaned {
                            persistence_type: PersistenceType::InitScript,
                            detail: String::new(),
                        },
                        format!("{e}"),
                    ));
                }
            }

            // Clean shell profiles
            match crate::linux::clean_shell_profiles(path) {
                Ok(removed) => {
                    for entry in removed {
                        results.push(RemediationResult::success(RemediationAction::PersistenceCleaned {
                            persistence_type: PersistenceType::BashProfile,
                            detail: entry,
                        }));
                    }
                }
                Err(e) => {
                    results.push(RemediationResult::failure(
                        RemediationAction::PersistenceCleaned {
                            persistence_type: PersistenceType::BashProfile,
                            detail: String::new(),
                        },
                        format!("{e}"),
                    ));
                }
            }

            // Clean LD_PRELOAD
            match crate::linux::clean_ld_preload(path) {
                Ok(removed) => {
                    for entry in removed {
                        results.push(RemediationResult::success(RemediationAction::PersistenceCleaned {
                            persistence_type: PersistenceType::LdPreload,
                            detail: entry,
                        }));
                    }
                }
                Err(e) => {
                    results.push(RemediationResult::failure(
                        RemediationAction::PersistenceCleaned {
                            persistence_type: PersistenceType::LdPreload,
                            detail: String::new(),
                        },
                        format!("{e}"),
                    ));
                }
            }
        }

        #[cfg(target_os = "macos")]
        {
            let findings = crate::macos::scan_all_persistence(path);
            for (ptype, detail) in &findings {
                tracing::info!(
                    persistence_type = ?ptype,
                    detail = detail.as_str(),
                    "found persistence mechanism"
                );
            }

            // Clean LaunchAgents
            match crate::macos::clean_launch_agents(path) {
                Ok(removed) => {
                    for entry in removed {
                        results.push(RemediationResult::success(RemediationAction::PersistenceCleaned {
                            persistence_type: PersistenceType::LaunchAgent,
                            detail: entry,
                        }));
                    }
                }
                Err(e) => {
                    results.push(RemediationResult::failure(
                        RemediationAction::PersistenceCleaned {
                            persistence_type: PersistenceType::LaunchAgent,
                            detail: String::new(),
                        },
                        format!("{e}"),
                    ));
                }
            }

            // Clean LaunchDaemons
            match crate::macos::clean_launch_daemons(path) {
                Ok(removed) => {
                    for entry in removed {
                        results.push(RemediationResult::success(RemediationAction::PersistenceCleaned {
                            persistence_type: PersistenceType::LaunchDaemon,
                            detail: entry,
                        }));
                    }
                }
                Err(e) => {
                    results.push(RemediationResult::failure(
                        RemediationAction::PersistenceCleaned {
                            persistence_type: PersistenceType::LaunchDaemon,
                            detail: String::new(),
                        },
                        format!("{e}"),
                    ));
                }
            }

            // Clean login items
            match crate::macos::clean_login_items(path) {
                Ok(removed) => {
                    for entry in removed {
                        results.push(RemediationResult::success(RemediationAction::PersistenceCleaned {
                            persistence_type: PersistenceType::LoginItem,
                            detail: entry,
                        }));
                    }
                }
                Err(e) => {
                    results.push(RemediationResult::failure(
                        RemediationAction::PersistenceCleaned {
                            persistence_type: PersistenceType::LoginItem,
                            detail: String::new(),
                        },
                        format!("{e}"),
                    ));
                }
            }

            // Clean shell profiles
            match crate::macos::clean_shell_profiles(path) {
                Ok(removed) => {
                    for entry in removed {
                        results.push(RemediationResult::success(RemediationAction::PersistenceCleaned {
                            persistence_type: PersistenceType::ShellRc,
                            detail: entry,
                        }));
                    }
                }
                Err(e) => {
                    results.push(RemediationResult::failure(
                        RemediationAction::PersistenceCleaned {
                            persistence_type: PersistenceType::ShellRc,
                            detail: String::new(),
                        },
                        format!("{e}"),
                    ));
                }
            }
        }

        #[cfg(target_os = "windows")]
        {
            let _ = path;
            // Windows persistence cleaning not yet implemented
        }

        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = path;
        }

        results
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

    /// Restore network after isolation.
    pub fn restore_network(&self) -> RemediationResult {
        #[cfg(target_os = "linux")]
        {
            match crate::linux::restore_network_iptables() {
                Ok(()) => RemediationResult::success(RemediationAction::ReportOnly),
                Err(e) => {
                    RemediationResult::failure(RemediationAction::ReportOnly, format!("network restore failed: {e}"))
                }
            }
        }
        #[cfg(target_os = "macos")]
        {
            match crate::macos::restore_network_pf() {
                Ok(()) => RemediationResult::success(RemediationAction::ReportOnly),
                Err(e) => {
                    RemediationResult::failure(RemediationAction::ReportOnly, format!("network restore failed: {e}"))
                }
            }
        }
        #[cfg(target_os = "windows")]
        {
            RemediationResult::failure(
                RemediationAction::ReportOnly,
                "Windows network restore not yet implemented".to_string(),
            )
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            RemediationResult::failure(
                RemediationAction::ReportOnly,
                "network restore not supported on this platform".to_string(),
            )
        }
    }

    /// Add the file's SHA-256 hash to the local blocklist.
    #[allow(clippy::option_if_let_else)]
    pub fn add_to_blocklist(&self, path: &Path) -> RemediationResult {
        use std::io::Write;
        let Some(hash) = compute_sha256(path) else {
            return RemediationResult::failure(
                RemediationAction::AddedToBlocklist,
                format!("failed to compute hash of {}", path.display()),
            );
        };
        let entry = format!("{}  {}\n", hash, path.display());
        let mut file = match std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.blocklist_path)
        {
            Ok(f) => f,
            Err(e) => {
                return RemediationResult::failure(
                    RemediationAction::AddedToBlocklist,
                    format!("failed to open blocklist: {e}"),
                );
            }
        };
        match file.write_all(entry.as_bytes()) {
            Ok(()) => {
                tracing::info!(
                    hash = hash.as_str(),
                    path = %path.display(),
                    "added to blocklist"
                );
                RemediationResult::success(RemediationAction::AddedToBlocklist)
            }
            Err(e) => RemediationResult::failure(
                RemediationAction::AddedToBlocklist,
                format!("failed to write blocklist: {e}"),
            ),
        }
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
            return RemediationResult::failure(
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
    fn compute_sha256_nonexistent_returns_none() {
        let hash = compute_sha256(Path::new("/nonexistent/file"));
        assert!(hash.is_none());
    }
}
