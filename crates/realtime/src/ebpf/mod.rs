//! eBPF-based runtime telemetry for Linux.
//!
//! This module provides kernel-level process, file, and network event
//! collection via eBPF tracepoints, consumed through a ring buffer and
//! delivered as [`RuntimeEvent`]s to the async event pipeline.
//!
//! # Feature gate
//!
//! All code in this module requires the `ebpf` cargo feature and
//! `target_os = "linux"`.

pub mod actions;
pub mod correlate;
pub mod events;
pub mod libbpf_log;
pub mod loader;
pub mod metrics;
pub mod net_loader;
pub mod pin;
pub mod pipeline;
pub mod policy;
pub mod probe;
pub mod rule_k;
pub mod state;
pub mod stop;
#[cfg(feature = "test-hooks")]
pub mod sweep;

pub use actions::{
    AUTOMATIC_ACTION_DISABLED, ActionDispatcher, ActionExecutor, ActionResult, ActionSender, DispatcherConfig,
    not_executed,
};
pub use correlate::{AlertRule, AlertSeverity, CorrelationAlert, Correlator};
pub use events::{RuntimeEvent, RuntimeEventKind};
pub use loader::{
    CtlOutcome, EbpfRuntime, GOV_RECOVERED, MemLink, MemService, MemServiceConfig, NameLoad, TaintMaps, TaintOptions,
    TaintRuntime, TaintService,
};
pub use metrics::EbpfMetrics;
pub use net_loader::{KernelClients, NetMaps, NetOptions, NetRuntime, NetService};
pub use pin::{
    ArmAt, Armed, Copier, MountAlert, ReconReport, SelfProtMaps, SelfProtection, SetReport, SpStatus, StopRequeue,
};
pub use pipeline::{EbpfPipeline, PipelineOutput, PolicyConfig};
pub use policy::{PolicyAction, PolicyEngine, PolicyMatch, PolicyRule, PolicySeverity};
pub use state::{ProcessCache, TreeAction, TreeTable};
pub use stop::{StopOptions, StopRuntime, TaintTreeSource, spawn_stop_worker, stop_config};
