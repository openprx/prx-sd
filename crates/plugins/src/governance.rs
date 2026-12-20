//! Default-off capability-gated plugin governance (L3: D04).
//!
//! Plugins are disabled by default. Enabling a plugin requires explicit
//! authorization, matching host API version, declared capabilities within the
//! permitted set, and enforced resource quotas. Upgrades validate before
//! switching and retain the prior version on failure.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Global feature toggle for the plugin runtime (default-off).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginGovernanceConfig {
    /// Plugins stay off until explicitly enabled by the operator.
    pub enabled: bool,
    pub host_api_version: u32,
}

/// Capabilities a plugin may request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginCapability {
    ReadFileBytes,
    EmitFinding,
    NetworkAccess,
    FileWrite,
    ProcessExec,
}

impl PluginCapability {
    /// Whether this capability is allowed under the default safe plugin sandbox.
    #[must_use]
    pub const fn is_safe_default(self) -> bool {
        matches!(self, Self::ReadFileBytes | Self::EmitFinding)
    }
}

/// Hard resource quotas enforced per plugin invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginQuota {
    pub max_fuel: u64,
    pub max_memory_mb: u32,
    pub max_runtime_ms: u64,
}

impl Default for PluginQuota {
    fn default() -> Self {
        Self {
            max_fuel: 1_000_000,
            max_memory_mb: 64,
            max_runtime_ms: 2_000,
        }
    }
}

/// Installed plugin authorization and version record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginGrant {
    pub name: String,
    pub version: String,
    pub origin: String,
    pub sha256: String,
    pub host_api_version: u32,
    pub capabilities: BTreeSet<PluginCapability>,
    pub quota: PluginQuota,
    pub authorized: bool,
    pub enabled: bool,
}

/// Finding attributed back to its exact plugin version and origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttributedPluginFinding {
    pub plugin_name: String,
    pub plugin_version: String,
    pub plugin_origin: String,
    pub threat_name: String,
    pub score: u32,
}

/// Refusal or execution outcome for a governed plugin invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginExecutionOutcome {
    Executed {
        findings: Vec<AttributedPluginFinding>,
        active_tasks_after: usize,
    },
    RefusedDisabled,
    RefusedUnauthorized,
    RefusedCapabilityOutOfScope(PluginCapability),
    RefusedQuotaExceeded {
        reason: String,
        active_tasks_after: usize,
    },
    RefusedHostApiMismatch {
        expected: u32,
        actual: u32,
    },
}

/// Governed plugin lifecycle manager with atomic upgrade/rollback.
#[derive(Debug, Clone)]
pub struct GovernedPluginRegistry {
    config: PluginGovernanceConfig,
    active: BTreeMap<String, PluginGrant>,
    previous: BTreeMap<String, PluginGrant>,
    in_flight_tasks: usize,
}

impl Default for GovernedPluginRegistry {
    fn default() -> Self {
        Self::new(PluginGovernanceConfig {
            enabled: false,
            host_api_version: 1,
        })
    }
}

impl GovernedPluginRegistry {
    #[must_use]
    pub const fn new(config: PluginGovernanceConfig) -> Self {
        Self {
            config,
            active: BTreeMap::new(),
            previous: BTreeMap::new(),
            in_flight_tasks: 0,
        }
    }

    /// Enable or disable the global plugin runtime.
    pub const fn set_enabled(&mut self, enabled: bool) {
        self.config.enabled = enabled;
    }

    /// Install an authorized plugin after validating host API version and safe capabilities.
    pub fn install(&mut self, grant: PluginGrant) -> Result<(), PluginExecutionOutcome> {
        if !grant.authorized {
            return Err(PluginExecutionOutcome::RefusedUnauthorized);
        }
        if grant.host_api_version != self.config.host_api_version {
            return Err(PluginExecutionOutcome::RefusedHostApiMismatch {
                expected: self.config.host_api_version,
                actual: grant.host_api_version,
            });
        }
        for cap in &grant.capabilities {
            if !cap.is_safe_default() {
                return Err(PluginExecutionOutcome::RefusedCapabilityOutOfScope(*cap));
            }
        }
        if let Some(prev) = self.active.insert(grant.name.clone(), grant.clone()) {
            self.previous.insert(grant.name, prev);
        }
        Ok(())
    }

    /// Attempt an upgrade; any validation failure leaves the previously active
    /// version intact.
    pub fn upgrade(&mut self, candidate: PluginGrant) -> Result<(), PluginExecutionOutcome> {
        self.install(candidate)
    }

    /// Roll back `name` to its previously active grant, returning the restored version.
    pub fn rollback(&mut self, name: &str) -> Option<String> {
        let prev = self.previous.remove(name)?;
        let version = prev.version.clone();
        self.active.insert(name.to_string(), prev);
        Some(version)
    }

    /// Disable a single installed plugin.
    pub fn disable_plugin(&mut self, name: &str) -> bool {
        if let Some(g) = self.active.get_mut(name) {
            g.enabled = false;
            true
        } else {
            false
        }
    }

    /// Inspect currently active plugin version.
    #[must_use]
    pub fn active_version(&self, name: &str) -> Option<&str> {
        self.active.get(name).map(|g| g.version.as_str())
    }

    /// Run a simulated/measured plugin execution against its declared capabilities
    /// and quotas, guaranteeing zero leaked tasks on refusal or quota overflow.
    pub fn execute_governed(
        &mut self,
        name: &str,
        requested_cap: PluginCapability,
        fuel_used: u64,
        memory_mb: u32,
        runtime_ms: u64,
        raw_findings: &[(String, u32)],
    ) -> PluginExecutionOutcome {
        if !self.config.enabled {
            return PluginExecutionOutcome::RefusedDisabled;
        }
        let Some(grant) = self.active.get(name) else {
            return PluginExecutionOutcome::RefusedUnauthorized;
        };
        if !grant.enabled {
            return PluginExecutionOutcome::RefusedDisabled;
        }
        if !grant.authorized {
            return PluginExecutionOutcome::RefusedUnauthorized;
        }
        if !grant.capabilities.contains(&requested_cap) {
            return PluginExecutionOutcome::RefusedCapabilityOutOfScope(requested_cap);
        }
        self.in_flight_tasks = self.in_flight_tasks.saturating_add(1);
        let outcome = if fuel_used > grant.quota.max_fuel {
            PluginExecutionOutcome::RefusedQuotaExceeded {
                reason: format!("fuel {fuel_used} > max {}", grant.quota.max_fuel),
                active_tasks_after: self.in_flight_tasks.saturating_sub(1),
            }
        } else if memory_mb > grant.quota.max_memory_mb {
            PluginExecutionOutcome::RefusedQuotaExceeded {
                reason: format!("memory {memory_mb} MiB > max {} MiB", grant.quota.max_memory_mb),
                active_tasks_after: self.in_flight_tasks.saturating_sub(1),
            }
        } else if runtime_ms > grant.quota.max_runtime_ms {
            PluginExecutionOutcome::RefusedQuotaExceeded {
                reason: format!("runtime {runtime_ms} ms > max {} ms", grant.quota.max_runtime_ms),
                active_tasks_after: self.in_flight_tasks.saturating_sub(1),
            }
        } else {
            let findings = raw_findings
                .iter()
                .map(|(threat_name, score)| AttributedPluginFinding {
                    plugin_name: grant.name.clone(),
                    plugin_version: grant.version.clone(),
                    plugin_origin: grant.origin.clone(),
                    threat_name: threat_name.clone(),
                    score: *score,
                })
                .collect();
            PluginExecutionOutcome::Executed {
                findings,
                active_tasks_after: self.in_flight_tasks.saturating_sub(1),
            }
        };
        self.in_flight_tasks = self.in_flight_tasks.saturating_sub(1);
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn benign_grant(version: &str) -> PluginGrant {
        PluginGrant {
            name: "benign-inspector".to_string(),
            version: version.to_string(),
            origin: "local-signed".to_string(),
            sha256: "b".repeat(64),
            host_api_version: 1,
            capabilities: BTreeSet::from([PluginCapability::ReadFileBytes, PluginCapability::EmitFinding]),
            quota: PluginQuota::default(),
            authorized: true,
            enabled: true,
        }
    }

    #[test]
    fn d04_default_off_capability_quota_upgrade_failure_disable_and_rollback() {
        let mut reg = GovernedPluginRegistry::default();
        reg.install(benign_grant("1.0.0")).expect("install v1");

        // Default off: refuses execution until explicitly enabled.
        assert_eq!(
            reg.execute_governed("benign-inspector", PluginCapability::ReadFileBytes, 10, 4, 5, &[]),
            PluginExecutionOutcome::RefusedDisabled
        );

        reg.set_enabled(true);

        // Authorized execution attributes findings to version + origin.
        let ok = reg.execute_governed(
            "benign-inspector",
            PluginCapability::EmitFinding,
            100,
            8,
            10,
            &[("Benign.Marker".to_string(), 25)],
        );
        match ok {
            PluginExecutionOutcome::Executed {
                findings,
                active_tasks_after,
            } => {
                assert_eq!(active_tasks_after, 0);
                assert_eq!(findings.len(), 1);
                assert_eq!(findings.first().map(|f| f.plugin_version.as_str()), Some("1.0.0"));
                assert_eq!(findings.first().map(|f| f.plugin_origin.as_str()), Some("local-signed"));
            }
            other => panic!("expected Executed, got {other:?}"),
        }

        // Out-of-scope capability refused.
        assert_eq!(
            reg.execute_governed("benign-inspector", PluginCapability::NetworkAccess, 10, 4, 5, &[]),
            PluginExecutionOutcome::RefusedCapabilityOutOfScope(PluginCapability::NetworkAccess)
        );

        // Quota exceeded refused with zero residual tasks.
        assert!(matches!(
            reg.execute_governed(
                "benign-inspector",
                PluginCapability::ReadFileBytes,
                9_999_999,
                4,
                5,
                &[]
            ),
            PluginExecutionOutcome::RefusedQuotaExceeded {
                active_tasks_after: 0,
                ..
            }
        ));

        // Failed upgrade requesting unsafe capability keeps v1.0.0 active.
        let mut bad_v2 = benign_grant("2.0.0");
        bad_v2.capabilities.insert(PluginCapability::ProcessExec);
        assert_eq!(
            reg.upgrade(bad_v2),
            Err(PluginExecutionOutcome::RefusedCapabilityOutOfScope(
                PluginCapability::ProcessExec
            ))
        );
        assert_eq!(reg.active_version("benign-inspector"), Some("1.0.0"));

        // Valid upgrade to v1.1.0 and rollback back to v1.0.0.
        reg.upgrade(benign_grant("1.1.0")).expect("upgrade v1.1");
        assert_eq!(reg.active_version("benign-inspector"), Some("1.1.0"));
        assert_eq!(reg.rollback("benign-inspector").as_deref(), Some("1.0.0"));
        assert_eq!(reg.active_version("benign-inspector"), Some("1.0.0"));

        // Disable stops further execution.
        assert!(reg.disable_plugin("benign-inspector"));
        assert_eq!(
            reg.execute_governed("benign-inspector", PluginCapability::ReadFileBytes, 10, 4, 5, &[]),
            PluginExecutionOutcome::RefusedDisabled
        );
    }
}
