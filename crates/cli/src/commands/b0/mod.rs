//! Default protection (B0) in the root service (`sd monitor`, design 1.10).
//!
//! [`B0Service::start`] runs before the monitor's back ends: on Linux with
//! the `ebpf` feature, as root, with a trusted data directory, it probes the
//! kernel, opens the trust index, loads the taint programs, calibrates the
//! filesystem table, consumes the critical ring (tree table, `gov_written`,
//! audit trail), runs the first-run baseline when none has finished, fills
//! the kernel trust map from the index and keeps it in step, and lets the
//! layers registered as [`component::B0Component`]s plug in. Everywhere
//! else it reports default protection off.
//!
//! The beacon reports what [`B0Service::cell`] holds (tier and degraded
//! rows, contract A29d), and each back end's enforcement cell is bound with
//! [`B0Service::bind`], which combines the back end's own reason with B0's
//! by the A29d precedence whenever either changes.

// The portable parts of the Linux service: built and tested everywhere,
// used only where `linux` is built.
#[cfg_attr(not(all(target_os = "linux", feature = "ebpf")), allow(dead_code))]
pub mod audit;
#[cfg_attr(not(all(target_os = "linux", feature = "ebpf")), allow(dead_code))]
pub mod cmdpat;
#[cfg_attr(not(all(target_os = "linux", feature = "ebpf")), allow(dead_code))]
pub mod component;
#[cfg(all(target_os = "linux", feature = "ebpf"))]
mod docmarks;
#[cfg_attr(not(all(target_os = "linux", feature = "ebpf")), allow(dead_code))]
pub mod events;
#[cfg(unix)]
#[cfg_attr(not(all(target_os = "linux", feature = "ebpf")), allow(dead_code))]
pub mod images;
#[cfg(all(target_os = "linux", feature = "ebpf"))]
pub mod linux;
#[cfg_attr(not(all(target_os = "linux", feature = "ebpf")), allow(dead_code))]
pub mod model;
#[cfg(unix)]
#[cfg_attr(not(all(target_os = "linux", feature = "ebpf")), allow(dead_code))]
pub mod notices;
#[cfg_attr(not(all(target_os = "linux", feature = "ebpf")), allow(dead_code))]
pub mod pkgstale;
#[cfg_attr(not(all(target_os = "linux", feature = "ebpf")), allow(dead_code))]
pub mod rule_m;
#[cfg(all(target_os = "linux", feature = "ebpf"))]
mod sendprompt;
#[cfg_attr(not(all(target_os = "linux", feature = "ebpf")), allow(dead_code))]
pub mod sets;
#[cfg(unix)]
#[cfg_attr(not(all(target_os = "linux", feature = "ebpf")), allow(dead_code))]
pub mod setview;
#[cfg(all(target_os = "linux", feature = "ebpf"))]
mod successor;
#[cfg_attr(not(all(target_os = "linux", feature = "ebpf")), allow(dead_code))]
pub mod sync;
#[cfg(all(target_os = "linux", feature = "ebpf"))]
mod versioning;
#[cfg(unix)]
#[cfg_attr(not(all(target_os = "linux", feature = "ebpf")), allow(dead_code))]
pub mod versions;

use std::sync::Arc;

use parking_lot::Mutex;
use prx_sd_core::DataDirTrust;
use prx_sd_realtime::SourceLiveness;
use prx_sd_realtime::memory::{MemScanSink, ScanRequest, ScanVerdict};
use prx_sd_sdk::{B0Cell, DetectOnlyReason, EnforcementCell};

pub use component::StopKind;
use model::B0Status;

/// The cell a back end reports through and the reason it alone gives.
#[derive(Debug)]
struct Binding {
    cell: EnforcementCell,
    own: Option<DetectOnlyReason>,
}

impl Binding {
    fn apply(&self, b0: Option<DetectOnlyReason>) {
        match DetectOnlyReason::first_of(self.own, b0) {
            None => self.cell.set_blocking(),
            Some(reason) => self.cell.set_detect_only(reason),
        }
    }
}

#[derive(Debug)]
struct Inner {
    status: B0Status,
    bindings: Vec<Binding>,
}

/// The memory scanner the monitor supplies once its engine is loaded; until
/// then a memory trigger is only counted (design 2.6).
#[derive(Default)]
pub struct MemScannerSlot(parking_lot::RwLock<Option<Arc<dyn MemScanSink>>>);

impl std::fmt::Debug for MemScannerSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.read().is_some() { "set" } else { "unset" })
    }
}

/// Scans the content of an open file (the monitor's engine).
pub type FileScan = Arc<dyn Fn(&std::fs::File, &std::path::Path) -> prx_sd_trust::baseline::ScanOutcome + Send + Sync>;

/// The file scanner the monitor supplies once its engine is loaded; until
/// then every file scans as incomplete.
#[derive(Default)]
pub struct FileScannerSlot(parking_lot::RwLock<Option<FileScan>>);

impl std::fmt::Debug for FileScannerSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.read().is_some() { "set" } else { "unset" })
    }
}

/// What the B0 service publishes: its status into the beacon's B0 cell and
/// into every bound enforcement cell.
#[derive(Debug)]
pub struct Shared {
    b0: B0Cell,
    inner: Mutex<Inner>,
    mem_scanner: MemScannerSlot,
    file_scanner: FileScannerSlot,
}

impl MemScanSink for Shared {
    fn scan(&self, req: &ScanRequest) -> ScanVerdict {
        let scanner = self.mem_scanner.0.read().clone();
        scanner.map_or_else(ScanVerdict::default, |s| s.scan(req))
    }
}

impl Shared {
    /// The scanner's verdict on an open file; incomplete until the monitor
    /// supplied its engine.
    #[cfg_attr(not(all(target_os = "linux", feature = "ebpf")), allow(dead_code))]
    pub fn scan_file(&self, file: &std::fs::File, path: &std::path::Path) -> prx_sd_trust::baseline::ScanOutcome {
        let scanner = self.file_scanner.0.read().clone();
        scanner.map_or(prx_sd_trust::baseline::ScanOutcome::Incomplete, |s| s(file, path))
    }

    /// Publishes default protection off until told otherwise.
    pub fn new() -> Arc<Self> {
        let shared = Self {
            b0: B0Cell::off(),
            inner: Mutex::new(Inner {
                status: B0Status::OFF,
                bindings: Vec::new(),
            }),
            mem_scanner: MemScannerSlot::default(),
            file_scanner: FileScannerSlot::default(),
        };
        shared.b0.set(B0Status::OFF.tier, B0Status::OFF.degraded);
        Arc::new(shared)
    }

    /// Publishes `status`: the B0 cell, then every bound cell.
    pub fn publish(&self, status: B0Status) {
        let mut inner = self.inner.lock();
        if inner.status == status {
            return;
        }
        inner.status = status;
        self.b0.set(status.tier, status.degraded);
        for binding in &inner.bindings {
            binding.apply(status.reason);
        }
    }

    /// The status published now.
    pub fn status(&self) -> B0Status {
        self.inner.lock().status
    }

    /// Binds a back end's enforcement cell; `own` is the reason the back end
    /// alone gives (`None` when it could block).
    pub fn bind(&self, cell: &EnforcementCell, own: Option<DetectOnlyReason>) {
        let mut inner = self.inner.lock();
        let binding = Binding {
            cell: cell.clone(),
            own,
        };
        binding.apply(inner.status.reason);
        inner.bindings.push(binding);
    }

    /// The beacon's B0 cell.
    pub fn cell(&self) -> B0Cell {
        self.b0.clone()
    }
}

/// Default protection in the service.
pub struct B0Service {
    shared: Arc<Shared>,
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    running: Mutex<Option<linux::Running>>,
}

impl std::fmt::Debug for B0Service {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("B0Service")
            .field("status", &self.shared.status())
            .finish_non_exhaustive()
    }
}

impl B0Service {
    /// Default protection off, with the reason logged.
    pub fn off(why: &str) -> Self {
        tracing::warn!("default protection is off: {why}");
        Self {
            shared: Shared::new(),
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            running: Mutex::new(None),
        }
    }

    /// Starts default protection for the data directory `trust` judged.
    /// Returns once the trust index is open and the programs are attached
    /// (or B0 is off), so the monitor's fanotify groups start after it
    /// (design 1.3); the baseline and the fill go on in the background.
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub fn start(trust: &DataDirTrust) -> Self {
        if super::effective_uid() != 0 {
            return Self::off("the service does not run as root");
        }
        let Some(data_dir) = trust.trusted_dir() else {
            return Self::off("the data directory is not trusted");
        };
        let shared = Shared::new();
        let config = linux::Config::system(data_dir);
        match linux::Running::start(config, Arc::clone(&shared), linux::registered_components()) {
            Ok(running) => Self {
                shared,
                running: Mutex::new(Some(running)),
            },
            Err(e) => Self::off(&format!("{e:#}")),
        }
    }

    /// Default protection needs Linux and the `ebpf` feature.
    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    pub fn start(trust: &DataDirTrust) -> Self {
        let _ = trust;
        Self::off("this build has no eBPF support (Linux with the `ebpf` feature)")
    }

    /// The beacon's B0 cell.
    pub fn cell(&self) -> B0Cell {
        self.shared.cell()
    }

    /// Supplies the memory scanner (the monitor's engine); it replaces the
    /// one before.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn set_mem_scanner(&self, scanner: Arc<dyn MemScanSink>) {
        *self.shared.mem_scanner.0.write() = Some(scanner);
    }

    /// Supplies the file scanner (the monitor's engine); it replaces the one
    /// before.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn set_file_scanner(&self, scanner: FileScan) {
        *self.shared.file_scanner.0.write() = Some(scanner);
    }

    /// Binds a back end's enforcement cell (see [`Shared::bind`]).
    pub fn bind(&self, cell: &EnforcementCell, own: Option<DetectOnlyReason>) {
        self.shared.bind(cell, own);
    }

    /// The service watches B0's worker: when it ends, the service ends (a
    /// restart reloads B0 on its pinned state). `None` when B0 is off.
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub fn sidecar(&self) -> Option<(&'static str, SourceLiveness, bool)> {
        self.running
            .lock()
            .as_ref()
            .map(|running| ("default protection", running.liveness(), true))
    }

    /// Without eBPF there is no worker to watch.
    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    #[expect(clippy::unused_self, reason = "the same call as on Linux with eBPF")]
    pub const fn sidecar(&self) -> Option<(&'static str, SourceLiveness, bool)> {
        None
    }

    /// What rule K gets from B0 (identities, governed trees, the tree stop);
    /// `None` when B0 is off.
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub fn rule_k(&self) -> Option<prx_sd_realtime::rule_k::B0RuleK> {
        self.running.lock().as_ref().and_then(linux::Running::rule_k)
    }

    /// Without eBPF there is no B0 side of rule K.
    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    #[expect(clippy::unused_self, reason = "the same call as on Linux with eBPF")]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub const fn rule_k(&self) -> Option<prx_sd_realtime::rule_k::B0RuleK> {
        None
    }

    /// The monitor's marks are in place: components may arm.
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    pub fn monitor_ready(&self) {
        if let Some(running) = self.running.lock().as_ref() {
            running.monitor_ready();
        }
    }

    /// Without eBPF there are no components to arm.
    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    #[expect(clippy::unused_self, reason = "the same call as on Linux with eBPF")]
    pub const fn monitor_ready(&self) {}

    /// Stops the components and the worker. The kernel programs and maps
    /// stay pinned (design 1.11): taint survives the restart.
    pub fn stop(&self, kind: StopKind) {
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        {
            let running = self.running.lock().take();
            if let Some(mut running) = running {
                running.stop(kind);
            }
        }
        let _ = kind;
        self.shared.publish(B0Status::OFF);
    }
}

impl Drop for B0Service {
    fn drop(&mut self) {
        self.stop(StopKind::Deliberate);
    }
}

#[cfg(test)]
mod tests {
    use prx_sd_sdk::{B0Tier, DegradedRow, Enforcement};

    use super::*;

    /// A bound cell follows B0 by the A29d precedence, in both directions,
    /// and the B0 cell carries the tier and rows; binding late applies the
    /// current status at once.
    #[test]
    fn bound_cells_follow_the_b0_status() {
        use DetectOnlyReason as R;
        let shared = Shared::new();
        assert_eq!(shared.cell().load(), (B0Tier::Off, 0));
        let fanotify = EnforcementCell::detect_only(R::VerdictUnavailable);
        let notify = EnforcementCell::detect_only(R::NoAuthSource);
        let could_block = EnforcementCell::blocking();
        shared.bind(&fanotify, Some(R::VerdictUnavailable));
        shared.bind(&notify, Some(R::NoAuthSource));
        shared.bind(&could_block, None);
        assert_eq!(
            fanotify.load(),
            (Enforcement::DetectOnly, Some(R::DefaultProtectionOff))
        );
        assert_eq!(notify.load(), (Enforcement::DetectOnly, Some(R::NoAuthSource)));
        assert_eq!(
            could_block.load(),
            (Enforcement::DetectOnly, Some(R::DefaultProtectionOff))
        );

        let rows = DegradedRow::OtherNamespaces.mask();
        shared.publish(B0Status {
            tier: B0Tier::T2,
            degraded: rows,
            reason: Some(R::BaselinePending),
        });
        assert_eq!(shared.cell().load(), (B0Tier::T2, rows));
        assert_eq!(fanotify.load(), (Enforcement::DetectOnly, Some(R::BaselinePending)));
        assert_eq!(could_block.load(), (Enforcement::DetectOnly, Some(R::BaselinePending)));

        shared.publish(B0Status {
            tier: B0Tier::T1Lsm,
            degraded: rows,
            reason: None,
        });
        assert_eq!(fanotify.load(), (Enforcement::DetectOnly, Some(R::VerdictUnavailable)));
        assert_eq!(notify.load(), (Enforcement::DetectOnly, Some(R::NoAuthSource)));
        assert_eq!(could_block.load(), (Enforcement::Blocking, None));

        let late = EnforcementCell::blocking();
        shared.bind(&late, Some(R::BlockOff));
        assert_eq!(late.load(), (Enforcement::DetectOnly, Some(R::BlockOff)));
    }

    /// Off: nothing is started, the status is off, there is no sidecar,
    /// and stopping twice is harmless.
    #[test]
    fn off_service_reports_off() {
        let b0 = B0Service::off("test");
        assert_eq!(b0.shared.status(), B0Status::OFF);
        assert!(b0.sidecar().is_none());
        b0.monitor_ready();
        b0.stop(StopKind::Deliberate);
        b0.stop(StopKind::Failure);
        assert_eq!(b0.cell().load(), (B0Tier::Off, 0));
    }
}
