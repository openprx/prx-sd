//! Default protection in the service on Linux with the `ebpf` feature
//! (design 1.3, 1.10, 1.11).
//!
//! One worker thread owns the kernel side. Stage 1, before
//! [`Running::start`] returns: the probes choose the tier, the trust store
//! opens, the taint programs load without acting (`activate = false`), the
//! filesystem table is calibrated from the mounts, the taint service starts
//! and the components attach. Then the main loop: the first-run baseline
//! (P000-D8) or the fill of the kernel trust map from the index, the
//! activation, the components' `ready` once the monitor's marks are in place,
//! and every 50 ms the critical ring (`gov_written` into the index, the audit
//! trail, the components), retired filesystem numbers, the status, grant
//! changes, package re-imports and an hourly resynchronisation.
//!
//! Single-indexer rule: the baseline and the package re-import run on one
//! indexer thread, one job at a time, and the fill or resynchronisation runs
//! on the main loop only while no job runs (write-generation reservations
//! are released only by the thread that made them).

use std::collections::HashSet;
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result};
use prx_sd_realtime::SourceLiveness;
use prx_sd_realtime::cgroup::{CgroupLayout, PlacementMode, TreePlacer};
use prx_sd_realtime::ebpf::loader::{GOV_RECOVERED, TaintService};
use prx_sd_realtime::ebpf::{Copier, TaintMaps, TaintOptions, TaintRuntime, probe};
use prx_sd_realtime::liveness::source_liveness;
use prx_sd_realtime::selfprot::StartKind;
use prx_sd_realtime::taint::{self, PT_ROOTCRED, TaintEvent, Tier, TierDecision, TrustRec, WriteSnapshot, decide_tier};
use prx_sd_trust::baseline;
use prx_sd_trust::index::{ActiveAllowlist, TrustIndex};
use prx_sd_trust::key::KeyError;
use prx_sd_trust::pattern::Homes;
use prx_sd_trust::pkgdb::{ArchiveLinks, IndexMode};
use prx_sd_trust::records::{BaselineRecord, DbWriter};
use prx_sd_trust::writegen::WriteGenSource;
use prx_sd_trust::{FsEntry, FsTable, IdentityKey, ObjKey as StoredKey, TrustStore};
use serde_json::json;

use super::Shared;
use super::audit::{self, AuditLog, GovRecord};
use super::component::{B0Component, B0Registry, StopKind, TrustChange};
use super::events::{self, kernel_form};
use super::model::{self, ComponentReport, CoreRule, Phase};
use super::{pkgstale, sets, sync};
use crate::commands::trust::{BaselineJob, baseline_blocking, baseline_engine, effective_sets, reindex_options};

const _: () = assert!(GOV_RECOVERED == audit::GOV_RECOVERED_AUX);

/// How long [`Running::start`] waits for stage 1.
const START_WAIT: Duration = Duration::from_secs(30);
/// The main loop's period.
const TICK: Duration = Duration::from_millis(50);
/// Status publication.
const STATUS_EVERY: Duration = Duration::from_secs(1);
/// Grant, governed-root and package-database checks.
const CHECK_EVERY: Duration = Duration::from_secs(5);
/// A full resynchronisation of the kernel trust map.
const RESYNC_EVERY: Duration = Duration::from_secs(3600);
/// The object sets are resolved again (new homes, new set objects).
const SETS_EVERY: Duration = Duration::from_secs(300);
/// Filesystems whose objects carry trust (design 1.2).
const TRUST_FS: [&str; 6] = ["ext2", "ext3", "ext4", "xfs", "btrfs", "tmpfs"];

/// Where default protection runs.
#[derive(Debug, Clone)]
pub struct Config {
    /// The trusted data directory.
    pub data_dir: PathBuf,
    /// The pin directory of the kernel state.
    pub pin_dir: PathBuf,
    /// Only processes in this cgroup are governed (tests); `None`: all.
    pub scope_cgroup: Option<PathBuf>,
    /// The cgroup tree of the per-tree cgroups.
    pub cgroup: CgroupLayout,
    /// Never use `fmod_ret` refusal (a kernel where it misbehaves).
    pub disable_fmod_ret: bool,
    /// The root the object sets are resolved under (`/`).
    pub root: PathBuf,
}

impl Config {
    /// The production configuration.
    pub fn system(data_dir: &Path) -> Self {
        Self {
            data_dir: data_dir.to_path_buf(),
            pin_dir: TaintOptions::system_pin_dir(),
            scope_cgroup: None,
            cgroup: CgroupLayout::system(),
            disable_fmod_ret: false,
            root: PathBuf::from("/"),
        }
    }
}

/// What the components work on.
pub struct B0Context {
    pub runtime: TaintRuntime,
    pub decision: TierDecision,
    pub store: Arc<TrustStore>,
    pub table: Arc<FsTable>,
    pub data_dir: PathBuf,
    pub root: PathBuf,
    /// `(baseline id, kernel entries)` once the kernel trust map is filled.
    pub trust_loaded: Option<(u64, usize)>,
}

/// One registered layer.
pub type Component = Box<dyn B0Component<B0Context>>;

/// The layers of default protection, in start order.
pub fn registered_components() -> Vec<Component> {
    vec![
        Box::new(SetsComponent::default()),
        Box::new(SelfProtComponent::default()),
    ]
}

enum Cmd {
    MonitorReady,
    Stop(StopKind),
}

/// Default protection running in the service.
pub struct Running {
    cmd: mpsc::Sender<Cmd>,
    handle: Option<std::thread::JoinHandle<()>>,
    liveness: SourceLiveness,
}

impl Running {
    /// Starts the worker and waits for stage 1 (programs loaded, table
    /// calibrated, components attached). An error, or tier off, leaves
    /// default protection off.
    pub fn start(config: Config, shared: Arc<Shared>, components: Vec<Component>) -> Result<Self> {
        let (stamp, liveness) = source_liveness(false);
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::channel::<Result<()>>();
        let handle = std::thread::Builder::new()
            .name("b0-service".into())
            .spawn(move || {
                let _stamp = stamp;
                match Worker::stage1(&config, shared, components) {
                    Ok(mut worker) => {
                        let _ = ready_tx.send(Ok(()));
                        worker.run(&cmd_rx);
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                    }
                }
            })
            .context("spawn the B0 worker")?;
        match ready_rx.recv_timeout(START_WAIT) {
            Ok(Ok(())) => Ok(Self {
                cmd: cmd_tx,
                handle: Some(handle),
                liveness,
            }),
            Ok(Err(e)) => {
                let _ = handle.join();
                Err(e)
            }
            Err(_) => {
                let _ = cmd_tx.send(Cmd::Stop(StopKind::Failure));
                anyhow::bail!("default protection did not start within {} s", START_WAIT.as_secs())
            }
        }
    }

    /// The worker's liveness (death only).
    pub fn liveness(&self) -> SourceLiveness {
        self.liveness.clone()
    }

    /// The monitor's marks are in place.
    pub fn monitor_ready(&self) {
        let _ = self.cmd.send(Cmd::MonitorReady);
    }

    /// Stops the worker and waits for it. The kernel state stays pinned.
    pub fn stop(&mut self, kind: StopKind) {
        let _ = self.cmd.send(Cmd::Stop(kind));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop(StopKind::Deliberate);
    }
}

// ── Write generations for the indexer (TR-7) ───────────────────────────────

/// The kernel's write generations, for the baseline and the re-import.
#[derive(Clone)]
struct KernelWriteGen(TaintMaps);

impl std::fmt::Debug for KernelWriteGen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KernelWriteGen")
    }
}

fn io_err(e: &anyhow::Error) -> std::io::Error {
    std::io::Error::other(format!("{e:#}"))
}

impl WriteGenSource for KernelWriteGen {
    fn generation(&self, file: &File, _obj: StoredKey) -> std::io::Result<Option<u64>> {
        self.0.write_gen_for_file(file).map_err(|e| io_err(&e))
    }

    fn writers_open(&self, file: &File, _obj: StoredKey) -> std::io::Result<bool> {
        self.0.writers_open(file).map_err(|e| io_err(&e))
    }

    fn lookup_generation(&self, file: &File, _obj: StoredKey) -> std::io::Result<Option<u64>> {
        self.0
            .object_key(file)
            .map_err(|e| io_err(&e))?
            .map_or(Ok(None), |k| self.0.write_gen_of(&k).map(Some).map_err(|e| io_err(&e)))
    }

    fn release_unused(&self, file: &File, _obj: StoredKey) {
        if let Ok(Some(key)) = self.0.object_key(file) {
            let snap = WriteSnapshot {
                key,
                ..WriteSnapshot::default()
            };
            let _ = self.0.release_reservation(&snap);
        }
    }
}

// ── The indexer thread ─────────────────────────────────────────────────────

enum Job {
    Baseline,
    Reindex(pkgstale::Fingerprint),
}

enum Done {
    Baseline(Result<BaselineRecord>),
    Reindex(pkgstale::Fingerprint, Result<BaselineRecord>),
}

fn spawn_indexer(
    store: Arc<TrustStore>,
    table: Arc<FsTable>,
    data_dir: PathBuf,
    write_gen: KernelWriteGen,
) -> Result<(mpsc::Sender<Job>, mpsc::Receiver<Done>)> {
    let (job_tx, job_rx) = mpsc::channel::<Job>();
    let (done_tx, done_rx) = mpsc::channel::<Done>();
    std::thread::Builder::new()
        .name("b0-indexer".into())
        .spawn(move || {
            let job = BaselineJob {
                trust_dir: data_dir.clone(),
                root: true,
                homes: Homes::system().homes.into_iter().map(PathBuf::from).collect(),
                write_gen: Arc::new(write_gen),
            };
            for j in job_rx {
                let done = match j {
                    Job::Baseline => Done::Baseline(
                        baseline_engine(&data_dir)
                            .and_then(|engine| baseline_blocking(&store, &table, &engine, &job, &mut |_| {})),
                    ),
                    Job::Reindex(fp) => {
                        let sets = effective_sets();
                        let opts = reindex_options(&job);
                        let links = ArchiveLinks::default();
                        let mode = IndexMode::Change {
                            writer: DbWriter::Trusted,
                            writer_tgid: 0,
                            links: &links,
                        };
                        let r = baseline::reindex_system_packages(&store, &table, &sets, &opts, &mode)
                            .map_err(anyhow::Error::from);
                        Done::Reindex(fp, r)
                    }
                };
                if done_tx.send(done).is_err() {
                    break;
                }
            }
        })
        .context("spawn the B0 indexer")?;
    Ok((job_tx, done_rx))
}

// ── Filesystem table ───────────────────────────────────────────────────────

/// A mount point as `mountinfo` prints it, with its octal escapes decoded.
fn unescape(field: &str) -> PathBuf {
    use std::os::unix::ffi::OsStringExt as _;
    let b = field.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        let oct = b
            .get(i + 1..i + 4)
            .filter(|d| c == b'\\' && d.iter().all(|x| (b'0'..=b'7').contains(x)))
            .and_then(|d| u8::from_str_radix(std::str::from_utf8(d).ok()?, 8).ok());
        if let Some(v) = oct {
            out.push(v);
            i += 4;
        } else {
            out.push(c);
            i += 1;
        }
    }
    PathBuf::from(std::ffi::OsString::from_vec(out))
}

/// Binds the filesystem of `file` from the kernel's calibration.
fn bind_file(maps: &TaintMaps, store: &TrustStore, table: &FsTable, file: &File) -> Result<bool> {
    let Some((fs, subvol, flags, uuid)) = maps.fs_calibration(file)? else {
        return Ok(false);
    };
    let entry = FsEntry::from_calibration(fs, subvol, flags, uuid);
    table
        .bind_calibrated(store, file, entry)
        .map_err(|e| anyhow::anyhow!("bind filesystem {fs}: {e}"))?;
    Ok(true)
}

/// Binds every mounted filesystem that carries trust and saves the table.
fn calibrate(maps: &TaintMaps, store: &TrustStore, table: &FsTable) -> Result<usize> {
    let text = std::fs::read_to_string("/proc/self/mountinfo").context("read mountinfo")?;
    let mut bound = 0;
    for rec in text.lines().filter_map(taint::parse_mountinfo_line) {
        if !TRUST_FS.contains(&rec.fstype.as_str()) {
            continue;
        }
        let Ok(dir) = File::open(unescape(&rec.mount_point)) else {
            continue;
        };
        let Ok(meta) = dir.metadata() else { continue };
        if table.entry(meta.dev()).is_some() {
            continue;
        }
        match bind_file(maps, store, table, &dir) {
            Ok(true) => bound += 1,
            Ok(false) => {}
            Err(e) => tracing::warn!(mount = %rec.mount_point, "filesystem not bound: {e:#}"),
        }
    }
    store.put_fs_table(table).context("save the filesystem table")?;
    Ok(bound)
}

// ── Kernel trust map (design 1.3) ──────────────────────────────────────────

/// What one fill or resynchronisation did.
#[derive(Debug, Default)]
struct SyncOutcome {
    change: Option<TrustChange>,
    loaded: usize,
    failed: usize,
    unmapped: u64,
}

fn grant_set(store: &TrustStore) -> Result<Vec<(IdentityKey, u32)>> {
    let mut g: Vec<(IdentityKey, u32)> = store
        .grants(usize::MAX)?
        .into_iter()
        .map(|(id, uid, _)| (id, uid))
        .collect();
    g.sort_unstable_by_key(|(id, uid)| (*id, *uid));
    Ok(g)
}

/// Brings `trusted_inode` in step with the index.
fn resync(ctx: &B0Context, registry: &B0Registry<B0Context>, full: bool) -> Result<SyncOutcome> {
    let store = &ctx.store;
    let table = &ctx.table;
    let maps = ctx.runtime.maps();
    let grants = grant_set(store)?;
    let granted: HashSet<IdentityKey> = grants.iter().map(|(id, _)| *id).collect();
    let mut candidates = Vec::new();
    store.for_each_provenance(|id, p| {
        if p.trust.is_trusted() || granted.contains(&id) {
            candidates.push(sync::Candidate {
                id,
                bits: p.bits,
                path: PathBuf::from(p.first_path.as_str()),
            });
        }
    })?;
    let index = TrustIndex::new(store, ActiveAllowlist::default());
    let wants = sync::wants(candidates, &grants, |id, uid| index.classify(id, uid).map(|c| c.class))?;
    let kernel = maps.trusted_entries()?;
    let word = |w: &sync::Want| {
        registry
            .kernel_word(&w.path, w.bits)
            .unwrap_or_else(|| u32::from(w.bits))
    };
    let plan = sync::plan(
        &wants,
        &kernel,
        |k| maps.write_gen_of(k).ok(),
        |k| table.stored_key(kernel_form(k)),
        word,
    );
    let mut out = SyncOutcome {
        unmapped: plan.unmapped,
        ..SyncOutcome::default()
    };
    let mut inserted = 0u64;
    let mut removed = 0u64;
    for (key, val) in &plan.update {
        if maps.insert_trusted(key, val).is_ok() {
            inserted += 1;
        }
    }
    for key in &plan.remove {
        if maps.remove_trusted(key).is_ok() {
            removed += 1;
        }
    }
    let mut generations: Vec<(IdentityKey, u64)> = Vec::new();
    for group in &plan.load {
        let Some(first) = group.first().and_then(|i| wants.get(*i)) else {
            continue;
        };
        match load_one(ctx, &wants, group, &first.path, &word) {
            Ok(Some((id, wgen))) => {
                generations.push((id, wgen));
                out.loaded += 1;
                inserted += 1;
            }
            Ok(None) => {}
            Err(e) => {
                out.failed += 1;
                tracing::debug!(path = %first.path.display(), "trusted identity not loaded: {e:#}");
            }
        }
    }
    if !generations.is_empty() {
        store.set_write_generations(generations)?;
    }
    out.change = Some(TrustChange {
        inserted,
        removed,
        full,
    });
    Ok(out)
}

/// Opens the recorded path of one object and loads the wanted identity
/// that is there now, with a fresh write-generation snapshot.
fn load_one(
    ctx: &B0Context,
    wants: &[sync::Want],
    group: &[usize],
    path: &Path,
    word: &dyn Fn(&sync::Want) -> u32,
) -> Result<Option<(IdentityKey, u64)>> {
    let maps = ctx.runtime.maps();
    let (file, _) = prx_sd_trust::fsutil::open_regular(path)?;
    let id = match ctx.table.identity(&file) {
        Ok(id) => id,
        Err(KeyError::UnknownFilesystem) => {
            if !bind_file(maps, &ctx.store, &ctx.table, &file)? {
                return Ok(None);
            }
            ctx.table.identity(&file)?
        }
        Err(e) => return Err(e.into()),
    };
    let Some(want) = group.iter().filter_map(|i| wants.get(*i)).find(|w| w.id == id) else {
        return Ok(None);
    };
    let snap = maps.write_snapshot(&file)?;
    let same =
        ctx.table.stored_key(kernel_form(snap.key)) == Some(id.obj) && snap.identity_matches(id.ctime_ns, id.size);
    if !same {
        let _ = maps.release_reservation(&snap);
        return Ok(None);
    }
    match maps.trust_file(&file, &snap, want.class, word(want), want.uid) {
        Ok(_) => Ok(Some((id, snap.wgen))),
        Err(e) => {
            let _ = maps.release_reservation(&snap);
            Err(e)
        }
    }
}

// ── The worker ─────────────────────────────────────────────────────────────

#[expect(
    clippy::struct_excessive_bools,
    reason = "independent conditions of the main loop, each read where it is set"
)]
struct Worker {
    ctx: B0Context,
    registry: B0Registry<B0Context>,
    shared: Arc<Shared>,
    service: TaintService,
    events: mpsc::Receiver<TaintEvent>,
    retired: mpsc::Receiver<Vec<u32>>,
    jobs: mpsc::Sender<Job>,
    done: mpsc::Receiver<Done>,
    job_running: bool,
    audit: AuditLog,
    phase: Phase,
    monitor_ready: bool,
    readied: bool,
    governed_root: bool,
    grants: Vec<(IdentityKey, u32)>,
    pkg_watch: pkgstale::Watch,
    resync_due: bool,
    last_status: Instant,
    last_check: Instant,
    last_resync: Instant,
}

impl Worker {
    fn stage1(config: &Config, shared: Arc<Shared>, components: Vec<Component>) -> Result<Self> {
        let report = probe::run_probes();
        let decision = decide_tier(&report, config.disable_fmod_ret);
        if decision.tier == Tier::Off {
            anyhow::bail!("the kernel offers no B0 tier ({:?})", decision.off_reason);
        }
        let store_dir = prx_sd_trust::explain::store_dir(&config.data_dir);
        let store = Arc::new(
            TrustStore::open(&store_dir).with_context(|| format!("open the trust store {}", store_dir.display()))?,
        );
        let table = Arc::new(FsTable::new());
        let mut opts = TaintOptions::from_decision(&decision);
        opts.pin_dir.clone_from(&config.pin_dir);
        opts.scope_cgroup.clone_from(&config.scope_cgroup);
        opts.activate = false;
        let runtime = TaintRuntime::start(&opts).context("load the taint programs")?;
        let maps = runtime.maps().clone();
        let bound = calibrate(&maps, &store, &table)?;
        let mode = if decision.tier == Tier::Tier1 {
            PlacementMode::Leaf
        } else {
            PlacementMode::Slice
        };
        let placer = TreePlacer::new(config.cgroup.clone(), mode).context("tree cgroups")?;
        let (ev_tx, ev_rx) = mpsc::channel();
        let (ret_tx, ret_rx) = mpsc::channel();
        let service = TaintService::start_with_retired(maps.clone(), placer, Some(ev_tx), Some(ret_tx))?;
        let (jobs, done) = spawn_indexer(
            Arc::clone(&store),
            Arc::clone(&table),
            config.data_dir.clone(),
            KernelWriteGen(maps),
        )?;
        let mut ctx = B0Context {
            runtime,
            decision,
            store,
            table,
            data_dir: config.data_dir.clone(),
            root: config.root.clone(),
            trust_loaded: None,
        };
        let mut registry = B0Registry::new();
        for c in components {
            registry.register(c);
        }
        registry.attach_all(&mut ctx);
        let mut audit = AuditLog::new(&config.data_dir);
        let components: Vec<String> = registry
            .states()
            .into_iter()
            .map(|(name, state)| format!("{name}: {state:?}"))
            .collect();
        audit.service(
            "start",
            json!({
                "tier": format!("{:?}", model::wire_tier(decision)),
                "filesystems": bound,
                "start_kind": format!("{:?}", ctx.runtime.start_kind()),
                "components": components,
            }),
        );
        tracing::info!(audit = %audit.path().display(), ?components, "default protection attached");
        let stamp = pkgstale::stamp_path(&config.data_dir);
        let now = Instant::now();
        let mut worker = Self {
            ctx,
            registry,
            shared,
            service,
            events: ev_rx,
            retired: ret_rx,
            jobs,
            done,
            job_running: false,
            audit,
            phase: Phase::Starting,
            monitor_ready: false,
            readied: false,
            governed_root: false,
            grants: Vec::new(),
            pkg_watch: pkgstale::Watch::new(pkgstale::load(&stamp)),
            resync_due: false,
            last_status: now,
            last_check: now,
            last_resync: now,
        };
        worker.begin()?;
        worker.publish();
        Ok(worker)
    }

    /// Fill and activate when a baseline finished; else start one.
    fn begin(&mut self) -> Result<()> {
        let finished = self.ctx.store.baseline()?.and_then(|b| b.finished_ms.map(|_| b.id));
        if let Some(id) = finished {
            self.fill_and_activate(u64::from(id))?;
            self.check_packages(Instant::now());
        } else {
            self.phase = Phase::BaselinePending;
            self.start_job(Job::Baseline);
        }
        Ok(())
    }

    fn start_job(&mut self, job: Job) {
        if self.jobs.send(job).is_ok() {
            self.job_running = true;
        } else {
            tracing::error!("the B0 indexer thread is gone");
        }
    }

    fn fill_and_activate(&mut self, baseline: u64) -> Result<()> {
        self.grants = grant_set(&self.ctx.store)?;
        let out = resync(&self.ctx, &self.registry, true)?;
        let held = self.ctx.runtime.maps().trusted_entries().map_or(0, |e| e.len());
        self.ctx.trust_loaded = Some((baseline, held));
        self.after_sync(&out, "fill");
        self.ctx.runtime.activate().context("activate the taint programs")?;
        self.phase = Phase::Active;
        self.last_resync = Instant::now();
        self.audit.service("active", json!({ "trusted": held }));
        self.maybe_ready();
        Ok(())
    }

    fn after_sync(&mut self, out: &SyncOutcome, step: &str) {
        if let Some(change) = out.change {
            self.registry.on_trust_change(&mut self.ctx, &change);
            self.audit.service(
                step,
                json!({
                    "inserted": change.inserted,
                    "removed": change.removed,
                    "loaded": out.loaded,
                    "failed": out.failed,
                    "unmapped": out.unmapped,
                }),
            );
        }
    }

    fn maybe_ready(&mut self) {
        if self.phase == Phase::Active && self.monitor_ready && !self.readied {
            self.readied = true;
            self.registry.ready_all(&mut self.ctx);
        }
    }

    fn publish(&self) {
        let rows = model::core_rows(self.ctx.decision, self.governed_root);
        let status = model::status(self.phase, self.ctx.decision, rows, &self.registry.reports());
        self.shared.publish(status);
    }

    fn run(&mut self, cmd: &mpsc::Receiver<Cmd>) {
        let kind = loop {
            match cmd.recv_timeout(TICK) {
                Ok(Cmd::Stop(kind)) => break kind,
                Ok(Cmd::MonitorReady) => {
                    self.monitor_ready = true;
                    self.maybe_ready();
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => break StopKind::Deliberate,
            }
            if let Err(e) = self.step() {
                tracing::error!("default protection failed: {e:#}");
                break StopKind::Failure;
            }
            if self.service.liveness().is_dead() {
                tracing::error!("the B0 taint service ended");
                break StopKind::Failure;
            }
        };
        self.registry.stop_all(&mut self.ctx, kind);
        self.service.stop();
        self.audit.service("stop", json!({ "kind": format!("{kind:?}") }));
        self.shared.publish(model::B0Status::OFF);
    }

    fn step(&mut self) -> Result<()> {
        self.drain_events();
        self.drain_retired();
        self.drain_jobs()?;
        let now = Instant::now();
        if now.duration_since(self.last_check) >= CHECK_EVERY {
            self.last_check = now;
            self.governed_root = self
                .ctx
                .runtime
                .maps()
                .members()
                .is_ok_and(|m| m.iter().any(|r| taint::governed(r.flags) && r.flags & PT_ROOTCRED != 0));
            if self.phase == Phase::Active {
                let grants = grant_set(&self.ctx.store)?;
                if grants != self.grants {
                    self.grants = grants;
                    self.resync_due = true;
                }
                self.check_packages(now);
            }
        }
        if self.phase == Phase::Active && now.duration_since(self.last_resync) >= RESYNC_EVERY {
            self.resync_due = true;
        }
        if self.resync_due && !self.job_running && self.phase == Phase::Active {
            self.resync_due = false;
            self.last_resync = now;
            let out = resync(&self.ctx, &self.registry, true)?;
            self.after_sync(&out, "resync");
        }
        self.registry.tick(&mut self.ctx);
        if now.duration_since(self.last_status) >= STATUS_EVERY {
            self.last_status = now;
            self.publish();
        }
        Ok(())
    }

    fn check_packages(&mut self, now: Instant) {
        if self.job_running {
            return;
        }
        let fp = pkgstale::fingerprint(&self.ctx.root);
        if self.pkg_watch.due(fp.clone(), now) {
            self.start_job(Job::Reindex(fp));
        }
    }

    fn drain_events(&mut self) {
        let now_ms = prx_sd_trust::now_ms();
        while let Ok(ev) = self.events.try_recv() {
            let gov = events::record_gov_written(&self.ctx.store, &self.ctx.table, &ev, now_ms);
            if gov == Some(GovRecord::Recorded) {
                let _ = self.ctx.runtime.maps().remove_trusted(&ev.obj);
            }
            self.audit.event(&ev, gov);
            self.registry.on_taint_event(&mut self.ctx, &ev);
        }
    }

    fn drain_retired(&self) {
        let mut changed = false;
        while let Ok(batch) = self.retired.try_recv() {
            for fs in batch {
                changed |= !self.ctx.table.retire(fs).is_empty();
            }
        }
        if changed && let Err(e) = self.ctx.store.put_fs_table(&self.ctx.table) {
            tracing::warn!("filesystem table not saved: {e}");
        }
    }

    fn drain_jobs(&mut self) -> Result<()> {
        while let Ok(done) = self.done.try_recv() {
            self.job_running = false;
            match done {
                Done::Baseline(Ok(rec)) => {
                    self.audit.service(
                        "baseline",
                        json!({ "learned": rec.learned, "package_verified": rec.package_verified }),
                    );
                    let fp = pkgstale::fingerprint(&self.ctx.root);
                    if let Err(e) = pkgstale::save(&pkgstale::stamp_path(&self.ctx.data_dir), &fp) {
                        tracing::warn!("package fingerprint not saved: {e:#}");
                    }
                    self.pkg_watch.imported(fp);
                    self.fill_and_activate(u64::from(rec.id))?;
                }
                Done::Baseline(Err(e)) => {
                    // Nothing is governed without a baseline (P000-D8): the
                    // service stays in BaselinePending and reports it.
                    tracing::error!("the first-run baseline failed: {e:#}");
                    self.audit.service("baseline_failed", json!({}));
                }
                Done::Reindex(fp, Ok(rec)) => {
                    self.audit
                        .service("reindex", json!({ "package_verified": rec.package_verified }));
                    if let Err(e) = pkgstale::save(&pkgstale::stamp_path(&self.ctx.data_dir), &fp) {
                        tracing::warn!("package fingerprint not saved: {e:#}");
                    }
                    self.pkg_watch.imported(fp);
                    self.resync_due = true;
                }
                Done::Reindex(fp, Err(e)) => {
                    tracing::warn!("package re-import failed: {e:#}");
                    // Retried at the next change, not in a loop.
                    self.pkg_watch.imported(fp);
                }
            }
        }
        Ok(())
    }
}

// ── Object sets (B0-L3) ────────────────────────────────────────────────────

/// Loads the object sets into the self-protection object and keeps them
/// current: tier 1 refusals A1, A2, A3, A5, A6 for governed processes.
#[derive(Default)]
#[expect(clippy::struct_excessive_bools, reason = "independent facts the report combines")]
struct SetsComponent {
    loaded: bool,
    partial: bool,
    tier1: bool,
    whole: bool,
    last: Option<Instant>,
}

impl SetsComponent {
    fn load(&mut self, ctx: &B0Context) -> Result<()> {
        let sp = ctx
            .runtime
            .selfprot()
            .context("the self-protection object, which carries the set programs, is not loaded")?;
        let (_, plan) = sets::host_plan(&effective_sets(), &ctx.root, &[]);
        let report = sp.maps().load_sets(ctx.runtime.maps(), &plan)?;
        if report.partial() && !self.partial {
            tracing::warn!(
                unresolved = report.unresolved.len(),
                truncated = report.truncated,
                "object sets: partial coverage"
            );
        }
        self.partial = report.partial();
        self.loaded = true;
        self.whole = sp.attached();
        self.last = Some(Instant::now());
        tracing::info!(
            members = report.members,
            dirs = report.dirs,
            names = report.names,
            "object sets loaded into the kernel"
        );
        Ok(())
    }
}

impl B0Component<B0Context> for SetsComponent {
    fn name(&self) -> &'static str {
        "object-sets"
    }

    fn attach(&mut self, ctx: &mut B0Context) -> Result<()> {
        self.tier1 = model::wire_tier(ctx.decision) != prx_sd_sdk::B0Tier::T2;
        self.load(ctx)
    }

    fn tick(&mut self, ctx: &mut B0Context) {
        if self.last.is_some_and(|t| t.elapsed() >= SETS_EVERY)
            && let Err(e) = self.load(ctx)
        {
            tracing::warn!("object sets not reloaded: {e:#}");
            self.last = Some(Instant::now());
        }
    }

    fn report(&self) -> ComponentReport {
        // Tier 2 answers set accesses through fanotify (group B), which is
        // not wired yet: the rules count only where the kernel refuses.
        let enforcing = if self.loaded && self.tier1 && self.whole {
            vec![CoreRule::A1, CoreRule::A3, CoreRule::A6]
        } else {
            Vec::new()
        };
        ComponentReport {
            enforcing,
            degraded: 0,
            failed: false,
        }
    }
}

// ── Self-protection (B0-L2S) ───────────────────────────────────────────────

/// Arms self-protection once the programs act, reconstructs the trees of a
/// start without pinned state, and leaves absent mode in force on a
/// deliberate exit.
#[derive(Default)]
struct SelfProtComponent {
    armed: bool,
    rows: u32,
}

impl B0Component<B0Context> for SelfProtComponent {
    fn name(&self) -> &'static str {
        "self-protection"
    }

    fn ready(&mut self, ctx: &mut B0Context) -> Result<()> {
        let fresh = ctx.runtime.start_kind() == StartKind::Fresh;
        let loaded = ctx.trust_loaded;
        let copies = ctx.data_dir.join("versions").join("absent");
        let sp = ctx.runtime.selfprot_mut().context("self-protection is not loaded")?;
        if let Some((generation, count)) = loaded {
            sp.set_trust_loaded(generation, count);
        }
        let armed = sp.arm(absent_copier(copies))?;
        if !armed.held.is_empty() {
            tracing::warn!(held = ?armed.held, "processes stopped while sd was away stay stopped: their open files could not be copied");
        }
        if fresh {
            match sp.reconstruct() {
                Ok(r) => tracing::info!(
                    governed = r.governed,
                    trees = r.roots,
                    "running processes reconstructed"
                ),
                Err(e) => tracing::warn!("conservative reconstruction not run: {e:#}"),
            }
        }
        self.armed = true;
        self.rows = ctx.runtime.selfprot_degraded().rows();
        Ok(())
    }

    fn tick(&mut self, ctx: &mut B0Context) {
        self.rows = ctx.runtime.selfprot_degraded().rows();
    }

    fn report(&self) -> ComponentReport {
        ComponentReport {
            enforcing: Vec::new(),
            degraded: self.rows,
            failed: false,
        }
    }

    fn stop(&mut self, ctx: &mut B0Context, kind: StopKind) {
        if kind == StopKind::Deliberate
            && self.armed
            && let Some(sp) = ctx.runtime.selfprot_mut()
            && let Err(e) = sp.deliberate_exit()
        {
            tracing::warn!("absent mode not recorded at exit: {e:#}");
        }
    }
}

/// Largest file the copier keeps, and the most the copies may take.
const COPY_FILE_MAX: u64 = 256 << 20;
const COPY_DIR_MAX: u64 = 4 << 30;

/// Copies the regular files a process stopped by absent mode holds open
/// for writing, before it is resumed (design 1.11, MF-3): its writes after
/// the resume then have a restore point. `false` when any copy failed (the
/// process stays stopped).
fn absent_copier(dir: PathBuf) -> Copier {
    Box::new(move |rec: &TrustRec| {
        copy_open_files(&dir, rec.tgid).unwrap_or_else(|e| {
            tracing::warn!(tgid = rec.tgid, "open files of a stopped process not copied: {e:#}");
            false
        })
    })
}

fn dir_size(dir: &Path) -> u64 {
    std::fs::read_dir(dir).map_or(0, |rd| {
        rd.filter_map(Result::ok)
            .filter_map(|e| e.metadata().ok())
            .map(|m| m.len())
            .sum()
    })
}

fn write_open(tgid: u32, fd: &str) -> bool {
    let info = std::fs::read_to_string(format!("/proc/{tgid}/fdinfo/{fd}")).unwrap_or_default();
    info.lines()
        .find_map(|l| l.strip_prefix("flags:"))
        .and_then(|v| u32::from_str_radix(v.trim(), 8).ok())
        .is_some_and(|f| f & 3 != 0)
}

fn copy_open_files(dir: &Path, tgid: u32) -> Result<bool> {
    let fds = std::fs::read_dir(format!("/proc/{tgid}/fd"))?;
    let mut ok = true;
    for e in fds.filter_map(Result::ok) {
        let name = e.file_name().to_string_lossy().into_owned();
        if !write_open(tgid, &name) {
            continue;
        }
        let Ok(mut src) = File::open(e.path()) else {
            ok = false;
            continue;
        };
        let Ok(meta) = src.metadata() else {
            ok = false;
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        if meta.len() > COPY_FILE_MAX || dir_size(dir).saturating_add(meta.len()) > COPY_DIR_MAX {
            ok = false;
            continue;
        }
        prx_sd_safefs::ops::create_dir_all(dir)?;
        let dest = dir.join(format!(
            "{}-{tgid}-{}-{}",
            prx_sd_trust::now_ms(),
            meta.dev(),
            meta.ino()
        ));
        let copied = (|| -> std::io::Result<()> {
            let mut out = std::fs::OpenOptions::new().write(true).create_new(true).open(&dest)?;
            let mut buf = vec![0u8; 1 << 16];
            loop {
                let n = src.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                out.write_all(buf.get(..n).unwrap_or_default())?;
            }
            out.sync_all()
        })();
        if copied.is_err() {
            let _ = std::fs::remove_file(&dest);
            ok = false;
        }
    }
    Ok(ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_points_are_unescaped() {
        assert_eq!(unescape("/mnt/my\\040disk"), PathBuf::from("/mnt/my disk"));
        assert_eq!(unescape("/a\\134b"), PathBuf::from("/a\\b"));
        assert_eq!(unescape("/plain"), PathBuf::from("/plain"));
        assert_eq!(unescape("/end\\04"), PathBuf::from("/end\\04"));
    }
}
