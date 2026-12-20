//! Capability-driven resident backend selection and coverage tracking.
//!
//! Separates `requested`, `available`, and `active` capabilities across
//! `file_observe`, `exec_block`, `telemetry`, and `policy_enforce` so that
//! telemetry-only eBPF never reports active file protection and an explicit
//! `--block` request is refused instead of silently downgrading to `notify`.

use serde::{Deserialize, Serialize};

/// Individual protection or observation capabilities of a resident backend.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct BackendCapabilities {
    /// Directory / file write observation (`notify`, `fanotify`).
    pub file_observe: bool,
    /// Pre-execution / permission-event blocking (`fanotify` with `CAP_SYS_ADMIN`).
    pub exec_block: bool,
    /// Kernel process / syscall telemetry (`ebpf`).
    pub telemetry: bool,
    /// Policy-driven enforcement (`ebpf` with policy or `fanotify` blocking).
    pub policy_enforce: bool,
}

impl BackendCapabilities {
    /// Capabilities provided by the cross-platform `notify` watcher.
    #[must_use]
    pub const fn notify() -> Self {
        Self {
            file_observe: true,
            exec_block: false,
            telemetry: false,
            policy_enforce: false,
        }
    }

    /// Capabilities provided by Linux `fanotify` (`blocking` enables `exec_block`).
    #[must_use]
    pub const fn fanotify(blocking: bool) -> Self {
        Self {
            file_observe: true,
            exec_block: blocking,
            telemetry: false,
            policy_enforce: blocking,
        }
    }

    /// Capabilities provided by Linux `ebpf` (`with_policy` enables policy enforcement,
    /// but telemetry-only eBPF never claims `file_observe` on its own).
    #[must_use]
    pub const fn ebpf(with_policy: bool) -> Self {
        Self {
            file_observe: false,
            exec_block: false,
            telemetry: true,
            policy_enforce: with_policy,
        }
    }

    /// Combine two backends' capabilities (for example eBPF telemetry paired
    /// with a directory watcher).
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self {
            file_observe: self.file_observe || other.file_observe,
            exec_block: self.exec_block || other.exec_block,
            telemetry: self.telemetry || other.telemetry,
            policy_enforce: self.policy_enforce || other.policy_enforce,
        }
    }

    /// Whether `self` satisfies every capability set in `required`.
    #[must_use]
    pub const fn satisfies(self, required: Self) -> bool {
        (!required.file_observe || self.file_observe)
            && (!required.exec_block || self.exec_block)
            && (!required.telemetry || self.telemetry)
            && (!required.policy_enforce || self.policy_enforce)
    }
}

/// Requested backend preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackendChoice {
    Auto,
    Fanotify,
    Ebpf,
    Notify,
}

/// Concrete resident backend selected for execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActiveBackend {
    Fanotify,
    EbpfWithNotify,
    EbpfTelemetryOnly,
    Notify,
}

/// Explicit coverage gap observed during resident monitoring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CoverageGap {
    QueueOverflow { dropped_events: u64 },
    WatchLost { path: String, reason: String },
    UnattributedProcess { detail: String },
}

/// Snapshot of requested, available, and active backend capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitySnapshot {
    pub requested: BackendCapabilities,
    pub available: BackendCapabilities,
    pub active: BackendCapabilities,
    pub selected_backend: ActiveBackend,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coverage_gaps: Vec<CoverageGap>,
}

/// Host probe of which backends are available right now.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct AvailableBackends {
    pub fanotify_available: bool,
    pub fanotify_blocking_available: bool,
    pub ebpf_available: bool,
    pub notify_available: bool,
}

impl AvailableBackends {
    /// Combined capability ceiling across all available backends.
    #[must_use]
    pub const fn capabilities(self, has_ebpf_policy: bool) -> BackendCapabilities {
        let mut caps = BackendCapabilities {
            file_observe: false,
            exec_block: false,
            telemetry: false,
            policy_enforce: false,
        };
        if self.notify_available {
            caps = caps.union(BackendCapabilities::notify());
        }
        if self.fanotify_available {
            caps = caps.union(BackendCapabilities::fanotify(self.fanotify_blocking_available));
        }
        if self.ebpf_available {
            caps = caps.union(BackendCapabilities::ebpf(has_ebpf_policy));
        }
        caps
    }
}

/// Select a resident backend strictly matching `requested` capabilities.
///
/// Refuses with a descriptive error when an explicit execution-authorizing
/// capability (`exec_block` / `--block`) or explicit backend cannot be
/// satisfied, rather than silently downgrading to `notify`.
pub fn select_backend(
    choice: BackendChoice,
    requested: BackendCapabilities,
    avail: AvailableBackends,
    has_ebpf_policy: bool,
) -> Result<CapabilitySnapshot, String> {
    let available = avail.capabilities(has_ebpf_policy);
    if requested.exec_block && !avail.fanotify_blocking_available {
        return Err(
            "blocking mode (--block) requires Linux fanotify permission decisions (CAP_SYS_ADMIN); refusing to silently fall back to notify"
                .to_string(),
        );
    }

    let (selected_backend, active) = match choice {
        BackendChoice::Fanotify => {
            if !avail.fanotify_available {
                return Err("fanotify backend requested but unavailable on this host".to_string());
            }
            (
                ActiveBackend::Fanotify,
                BackendCapabilities::fanotify(requested.exec_block && avail.fanotify_blocking_available),
            )
        }
        BackendChoice::Ebpf => {
            if !avail.ebpf_available {
                return Err("eBPF backend requested but unavailable on this host".to_string());
            }
            let ebpf_caps = BackendCapabilities::ebpf(has_ebpf_policy);
            if requested.file_observe {
                if avail.notify_available {
                    (
                        ActiveBackend::EbpfWithNotify,
                        ebpf_caps.union(BackendCapabilities::notify()),
                    )
                } else {
                    return Err(
                        "eBPF telemetry does not observe watched directories and notify watcher is unavailable"
                            .to_string(),
                    );
                }
            } else {
                (ActiveBackend::EbpfTelemetryOnly, ebpf_caps)
            }
        }
        BackendChoice::Notify => {
            if !avail.notify_available {
                return Err("notify backend requested but unavailable".to_string());
            }
            (ActiveBackend::Notify, BackendCapabilities::notify())
        }
        BackendChoice::Auto => {
            if requested.exec_block && avail.fanotify_blocking_available {
                (ActiveBackend::Fanotify, BackendCapabilities::fanotify(true))
            } else if has_ebpf_policy && avail.ebpf_available {
                if requested.file_observe && avail.notify_available {
                    (
                        ActiveBackend::EbpfWithNotify,
                        BackendCapabilities::ebpf(true).union(BackendCapabilities::notify()),
                    )
                } else if !requested.file_observe {
                    (ActiveBackend::EbpfTelemetryOnly, BackendCapabilities::ebpf(true))
                } else {
                    return Err("eBPF policy mode requires a companion file watcher for watched paths".to_string());
                }
            } else if avail.fanotify_available {
                (ActiveBackend::Fanotify, BackendCapabilities::fanotify(false))
            } else if avail.notify_available {
                (ActiveBackend::Notify, BackendCapabilities::notify())
            } else if avail.ebpf_available && !requested.file_observe {
                (
                    ActiveBackend::EbpfTelemetryOnly,
                    BackendCapabilities::ebpf(has_ebpf_policy),
                )
            } else {
                return Err("no resident monitoring backend satisfies the requested capabilities".to_string());
            }
        }
    };

    if !active.satisfies(requested) {
        return Err(format!(
            "selected backend {selected_backend:?} does not satisfy requested capabilities"
        ));
    }

    Ok(CapabilitySnapshot {
        requested,
        available,
        active,
        selected_backend,
        coverage_gaps: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_block_without_fanotify_is_refused_never_downgraded() {
        let req = BackendCapabilities {
            file_observe: true,
            exec_block: true,
            telemetry: false,
            policy_enforce: true,
        };
        let avail = AvailableBackends {
            fanotify_available: false,
            fanotify_blocking_available: false,
            ebpf_available: true,
            notify_available: true,
        };
        let err = select_backend(BackendChoice::Auto, req, avail, false).unwrap_err();
        assert!(err.contains("refusing to silently fall back"), "{err}");
    }

    #[test]
    fn ebpf_telemetry_only_never_reports_file_observe_active() {
        let req = BackendCapabilities {
            file_observe: false,
            exec_block: false,
            telemetry: true,
            policy_enforce: false,
        };
        let avail = AvailableBackends {
            fanotify_available: false,
            fanotify_blocking_available: false,
            ebpf_available: true,
            notify_available: false,
        };
        let snap = select_backend(BackendChoice::Ebpf, req, avail, false).unwrap();
        assert_eq!(snap.selected_backend, ActiveBackend::EbpfTelemetryOnly);
        assert!(snap.active.telemetry);
        assert!(!snap.active.file_observe);
        assert!(!snap.active.exec_block);

        // If file_observe IS requested without notify, eBPF telemetry alone refuses.
        let req_files = BackendCapabilities {
            file_observe: true,
            ..req
        };
        assert!(select_backend(BackendChoice::Ebpf, req_files, avail, false).is_err());
    }

    #[test]
    fn auto_with_fanotify_blocking_satisfies_exec_block() {
        let req = BackendCapabilities {
            file_observe: true,
            exec_block: true,
            telemetry: false,
            policy_enforce: true,
        };
        let avail = AvailableBackends {
            fanotify_available: true,
            fanotify_blocking_available: true,
            ebpf_available: false,
            notify_available: true,
        };
        let snap = select_backend(BackendChoice::Auto, req, avail, false).unwrap();
        assert_eq!(snap.selected_backend, ActiveBackend::Fanotify);
        assert!(snap.active.exec_block);
        assert!(snap.active.file_observe);
    }
}
